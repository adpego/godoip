package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/adpego/godoip/internal/config"
	"github.com/adpego/godoip/internal/doip"
	"github.com/adpego/godoip/internal/uds"
	"github.com/adpego/godoip/internal/uds/services"
)

const (
	version    = 0x02
	ecuAddr    = 0x0E80
	clientAddr = 0x0E00
	funcAddr   = 0xE400
)

func testEntity() *Entity {
	sync := uint8(0x00)
	return NewEntity(EntityConfig{
		DoIPVersion:    version,
		LogicalAddress: ecuAddr,
		VIN:            "WBA12345678901234",
		EID:            [6]byte{1, 2, 3, 4, 5, 6},
		GID:            [6]byte{1, 2, 3, 4, 5, 7},
		SyncStatus:     &sync,
		NodeType:       doip.NodeTypeNode,
		MaxSockets:     2,
		MaxDataSize:    64,
		PowerMode:      doip.PowerModeReady,
	})
}

// --- TCP ---

func newTCPServer(t *testing.T, entity *Entity) *TCPServer {
	t.Helper()
	ecu, err := services.New(config.ECU{Services: config.Services{
		TesterPresent: &config.Service{},
		ECUReset: &config.ECUResetService{Service: config.Service{
			ResponsePending: &config.ResponsePending{Count: 2, IntervalMs: 20},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return NewTCPServer(TCPConfig{
		FunctionalAddress: funcAddr,
		ClientAddrMin:     0x0E00,
		ClientAddrMax:     0x0E0F,
		InitialInactivity: 200 * time.Millisecond,
		AliveCheckTimeout: 100 * time.Millisecond,
	}, entity, map[uint16]*uds.ECU{ecuAddr: ecu})
}

// dial connects a client to the server over loopback TCP, starting the
// server listener on first use.
func dial(t *testing.T, s *TCPServer) net.Conn {
	t.Helper()
	addr, ok := listeners[s]
	if !ok {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go s.Serve(ln)
		t.Cleanup(func() { ln.Close(); delete(listeners, s) })
		addr = ln.Addr().String()
		listeners[s] = addr
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

var listeners = map[*TCPServer]string{}

func send(t *testing.T, c net.Conn, payloadType uint16, payload []byte) {
	t.Helper()
	msg := append(doip.BuildHeader(version, payloadType, uint32(len(payload))), payload...)
	c.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// expect reads one DoIP message and checks it byte for byte.
func expect(t *testing.T, c net.Conn, want []byte) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	hdr, err := doip.ReadHeader(c)
	if err != nil {
		t.Fatalf("read header: %v (want % X)", err, want)
	}
	payload := make([]byte, hdr.PayloadLen)
	if _, err := io.ReadFull(c, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	got := append(doip.BuildHeader(hdr.Version, hdr.PayloadType, hdr.PayloadLen), payload...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got % X, want % X", got, want)
	}
}

// expectClosed checks that the server closed the connection.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	// EOF, or a reset when the server closed with unread data.
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("expected the server to close the connection, got %v", err)
	}
}

func activation(addr uint16, activationType uint8) []byte {
	p := make([]byte, 7)
	binary.BigEndian.PutUint16(p, addr)
	p[2] = activationType
	return p
}

func activate(t *testing.T, c net.Conn, addr uint16) {
	t.Helper()
	send(t, c, doip.RoutingActivationReq, activation(addr, 0x00))
	expect(t, c, doip.BuildRoutingActivationResponse(version, addr, ecuAddr, doip.ActivationSuccess))
}

func diag(src, target uint16, uds ...byte) []byte {
	p := binary.BigEndian.AppendUint16(nil, src)
	p = binary.BigEndian.AppendUint16(p, target)
	return append(p, uds...)
}

func TestRoutingActivationAndDiagnostic(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	activate(t, c, clientAddr)

	send(t, c, doip.DiagnosticMessage, diag(clientAddr, ecuAddr, 0x3E, 0x00))
	expect(t, c, doip.BuildDiagnosticAck(version, ecuAddr, clientAddr))
	expect(t, c, doip.BuildDiagnosticMsg(version, ecuAddr, clientAddr, []byte{0x7E, 0x00}))

	// Re-activating the same address on the same socket is accepted.
	activate(t, c, clientAddr)
}

func TestResponsePending(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	activate(t, c, clientAddr)
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, ecuAddr, 0x11, 0x81))
	expect(t, c, doip.BuildDiagnosticAck(version, ecuAddr, clientAddr))
	pending := doip.BuildDiagnosticMsg(version, ecuAddr, clientAddr, []byte{0x7F, 0x11, 0x78})
	expect(t, c, pending)
	expect(t, c, pending)
	// Sent despite the suppress bit because 0x78 was sent.
	expect(t, c, doip.BuildDiagnosticMsg(version, ecuAddr, clientAddr, []byte{0x51, 0x01}))
}

func TestFunctionalDiagnostic(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	activate(t, c, clientAddr)
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, funcAddr, 0x3E, 0x00))
	expect(t, c, doip.BuildDiagnosticAck(version, funcAddr, clientAddr))
	expect(t, c, doip.BuildDiagnosticMsg(version, ecuAddr, clientAddr, []byte{0x7E, 0x00}))

	// Suppressed response: only the ACK is sent.
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, funcAddr, 0x3E, 0x80))
	expect(t, c, doip.BuildDiagnosticAck(version, funcAddr, clientAddr))
	send(t, c, doip.AliveCheckReq, nil)
	expect(t, c, doip.BuildAliveCheckResponse(version, ecuAddr))
}

func TestRoutingActivationDenied(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
		code    uint8
	}{
		{"unknown source", activation(0x0F00, 0x00), doip.ActivationDeniedUnknownSrc},
		{"unsupported type", activation(clientAddr, 0xE0), doip.ActivationDeniedUnsupportedType},
	}
	for _, tc := range cases {
		c := dial(t, newTCPServer(t, testEntity()))
		send(t, c, doip.RoutingActivationReq, tc.payload)
		addr := binary.BigEndian.Uint16(tc.payload)
		expect(t, c, doip.BuildRoutingActivationResponse(version, addr, ecuAddr, tc.code))
		expectClosed(t, c)
	}
}

func TestRoutingActivationSAMismatch(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	activate(t, c, clientAddr)
	send(t, c, doip.RoutingActivationReq, activation(clientAddr+1, 0x00))
	expect(t, c, doip.BuildRoutingActivationResponse(version, clientAddr+1, ecuAddr, doip.ActivationDeniedSAMismatch))
	expectClosed(t, c)
}

// answerAliveChecks makes c answer every alive check request with addr.
func answerAliveChecks(t *testing.T, c net.Conn, addr uint16) {
	go func() {
		for {
			hdr, err := doip.ReadHeader(c)
			if err != nil {
				return
			}
			io.CopyN(io.Discard, c, int64(hdr.PayloadLen))
			if hdr.PayloadType == doip.AliveCheckReq {
				c.Write(doip.BuildAliveCheckResponse(version, addr))
			}
		}
	}()
}

func TestAlreadyActiveAliveClientKeepsAddress(t *testing.T) {
	s := newTCPServer(t, testEntity())
	c1 := dial(t, s)
	activate(t, c1, clientAddr)
	answerAliveChecks(t, c1, clientAddr)

	c2 := dial(t, s)
	send(t, c2, doip.RoutingActivationReq, activation(clientAddr, 0x00))
	expect(t, c2, doip.BuildRoutingActivationResponse(version, clientAddr, ecuAddr, doip.ActivationDeniedSAAlreadyActive))
	expectClosed(t, c2)
}

func TestAlreadyActiveDeadClientIsReplaced(t *testing.T) {
	s := newTCPServer(t, testEntity())
	c1 := dial(t, s)
	activate(t, c1, clientAddr) // c1 never answers alive checks

	c2 := dial(t, s)
	activate(t, c2, clientAddr)
	expect(t, c1, doip.BuildAliveCheckRequest(version))
	expectClosed(t, c1)
}

func TestNoFreeSocketsAliveCheck(t *testing.T) {
	s := newTCPServer(t, testEntity()) // max 2 sockets
	c1 := dial(t, s)
	activate(t, c1, clientAddr)
	answerAliveChecks(t, c1, clientAddr)
	c2 := dial(t, s)
	activate(t, c2, clientAddr+1)
	answerAliveChecks(t, c2, clientAddr+1)

	// Both sockets answer: no slot is freed.
	c3 := dial(t, s)
	send(t, c3, doip.RoutingActivationReq, activation(clientAddr+2, 0x00))
	expect(t, c3, doip.BuildRoutingActivationResponse(version, clientAddr+2, ecuAddr, doip.ActivationDeniedNoFreeSockets))
	expectClosed(t, c3)

}

func TestNoFreeSocketsDeadClientLosesSlot(t *testing.T) {
	s := newTCPServer(t, testEntity()) // max 2 sockets
	c1 := dial(t, s)
	activate(t, c1, clientAddr)
	answerAliveChecks(t, c1, clientAddr)
	c2 := dial(t, s)
	activate(t, c2, clientAddr+1) // open but never answers

	c3 := dial(t, s)
	activate(t, c3, clientAddr+2)
	expect(t, c2, doip.BuildAliveCheckRequest(version))
	expectClosed(t, c2)
}

func TestDiagnosticBeforeActivationClosesSocket(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, ecuAddr, 0x3E, 0x00))
	expect(t, c, doip.BuildDiagnosticNack(version, ecuAddr, clientAddr, doip.DiagNackInvalidSourceAddress))
	expectClosed(t, c)
}

func TestDiagnosticWrongSourceClosesSocket(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	activate(t, c, clientAddr)
	send(t, c, doip.DiagnosticMessage, diag(clientAddr+1, ecuAddr, 0x3E, 0x00))
	expect(t, c, doip.BuildDiagnosticNack(version, ecuAddr, clientAddr+1, doip.DiagNackInvalidSourceAddress))
	expectClosed(t, c)
}

func TestDiagnosticUnknownTarget(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	activate(t, c, clientAddr)
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, 0x1234, 0x3E, 0x00))
	expect(t, c, doip.BuildDiagnosticNack(version, 0x1234, clientAddr, doip.DiagNackUnknownTargetAddress))
	// The socket stays open.
	send(t, c, doip.AliveCheckReq, nil)
	expect(t, c, doip.BuildAliveCheckResponse(version, ecuAddr))
}

func TestGenericNackKeepsSocket(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	activate(t, c, clientAddr)

	send(t, c, 0x1234, []byte{1, 2, 3})
	expect(t, c, doip.BuildGenericNack(version, doip.NackUnknownPayloadType))

	send(t, c, doip.DiagnosticMessage, diag(clientAddr, ecuAddr, make([]byte, 100)...))
	expect(t, c, doip.BuildGenericNack(version, doip.NackMessageTooLarge))

	// The discarded payloads do not corrupt the stream.
	send(t, c, doip.AliveCheckReq, nil)
	expect(t, c, doip.BuildAliveCheckResponse(version, ecuAddr))
}

func TestGenericNackClosesSocket(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	send(t, c, doip.RoutingActivationReq, []byte{0x0E, 0x00, 0x00})
	expect(t, c, doip.BuildGenericNack(version, doip.NackInvalidPayloadLength))
	expectClosed(t, c)

	c = dial(t, newTCPServer(t, testEntity()))
	c.Write([]byte{0x02, 0x00, 0x00, 0x05, 0, 0, 0, 7})
	expect(t, c, doip.BuildGenericNack(version, doip.NackIncorrectPattern))
	expectClosed(t, c)
}

func TestInitialInactivityClosesSocket(t *testing.T) {
	c := dial(t, newTCPServer(t, testEntity()))
	time.Sleep(300 * time.Millisecond)
	expectClosed(t, c)
}

func TestOpenSocketsCount(t *testing.T) {
	entity := testEntity()
	s := newTCPServer(t, entity)
	c := dial(t, s)
	activate(t, c, clientAddr)
	if n := entity.Status().OpenSockets; n != 1 {
		t.Errorf("open sockets: got %d, want 1", n)
	}
	c.Close()
	time.Sleep(50 * time.Millisecond)
	if n := entity.Status().OpenSockets; n != 0 {
		t.Errorf("open sockets after close: got %d, want 0", n)
	}
}

func TestTCPServeAndClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newTCPServer(t, testEntity())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	activate(t, c, clientAddr)

	ln.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve: got %v", err)
	}
}

// --- UDP ---

type udpTest struct {
	client net.PacketConn
	server net.Addr
}

func startUDP(t *testing.T, entity *Entity, announce AnnouncementConfig) *udpTest {
	t.Helper()
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if announce.Address == "" {
		announce.Address = client.LocalAddr().String()
	}
	go NewUDPServer(0, entity, announce).Serve(serverConn)
	t.Cleanup(func() { client.Close(); serverConn.Close() })
	return &udpTest{client: client, server: serverConn.LocalAddr()}
}

func (u *udpTest) request(t *testing.T, msg []byte) []byte {
	t.Helper()
	if _, err := u.client.WriteTo(msg, u.server); err != nil {
		t.Fatal(err)
	}
	return u.receive(t, 300*time.Millisecond)
}

func (u *udpTest) receive(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	buf := make([]byte, 1024)
	u.client.SetReadDeadline(time.Now().Add(timeout))
	n, _, err := u.client.ReadFrom(buf)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		t.Fatal(err)
	}
	return buf[:n]
}

func udpMsg(v uint8, payloadType uint16, payload []byte) []byte {
	return append(doip.BuildHeader(v, payloadType, uint32(len(payload))), payload...)
}

func TestVehicleIdentification(t *testing.T) {
	entity := testEntity()
	u := startUDP(t, entity, AnnouncementConfig{})
	want := doip.BuildAnnouncement(entity.Announcement())

	cases := []struct {
		name string
		msg  []byte
		want []byte
	}{
		{"generic", udpMsg(version, doip.VehicleIdentRequest, nil), want},
		{"default version", udpMsg(0xFF, doip.VehicleIdentRequest, nil), want},
		{"eid match", udpMsg(version, doip.VehicleIdentRequestEID, []byte{1, 2, 3, 4, 5, 6}), want},
		{"eid mismatch", udpMsg(version, doip.VehicleIdentRequestEID, []byte{9, 9, 9, 9, 9, 9}), nil},
		{"vin match", udpMsg(version, doip.VehicleIdentRequestVIN, []byte("WBA12345678901234")), want},
		{"vin mismatch", udpMsg(version, doip.VehicleIdentRequestVIN, []byte("XXXXXXXXXXXXXXXXX")), nil},
	}
	for _, c := range cases {
		if got := u.request(t, c.msg); !bytes.Equal(got, c.want) {
			t.Errorf("%s: got % X, want % X", c.name, got, c.want)
		}
	}
}

func TestEntityStatusAndPowerMode(t *testing.T) {
	u := startUDP(t, testEntity(), AnnouncementConfig{})
	got := u.request(t, udpMsg(version, doip.EntityStatusReq, nil))
	want := doip.BuildEntityStatusResponse(version, doip.EntityStatus{NodeType: doip.NodeTypeNode, MaxSockets: 2, MaxDataSize: 64})
	if !bytes.Equal(got, want) {
		t.Errorf("entity status: got % X, want % X", got, want)
	}
	got = u.request(t, udpMsg(version, doip.DiagnosticPowerModeReq, nil))
	if !bytes.Equal(got, doip.BuildPowerModeResponse(version, doip.PowerModeReady)) {
		t.Errorf("power mode: got % X", got)
	}
}

func TestUDPGenericNack(t *testing.T) {
	u := startUDP(t, testEntity(), AnnouncementConfig{})
	cases := []struct {
		name string
		msg  []byte
		code uint8
	}{
		{"bad pattern", []byte{0x02, 0x00, 0x00, 0x01, 0, 0, 0, 0}, doip.NackIncorrectPattern},
		{"unknown type", udpMsg(version, doip.RoutingActivationReq, make([]byte, 7)), doip.NackUnknownPayloadType},
		{"bad length", udpMsg(version, doip.VehicleIdentRequestEID, []byte{1}), doip.NackInvalidPayloadLength},
		{"length mismatch", append(doip.BuildHeader(version, doip.VehicleIdentRequest, 0), 0x00), doip.NackInvalidPayloadLength},
	}
	for _, c := range cases {
		if got := u.request(t, c.msg); !bytes.Equal(got, doip.BuildGenericNack(version, c.code)) {
			t.Errorf("%s: got % X", c.name, got)
		}
	}
	// Announcements from other entities and garbage are ignored.
	if got := u.request(t, doip.BuildAnnouncement(doip.AnnouncePayload{Version: version})); got != nil {
		t.Errorf("announcement: got % X, want no response", got)
	}
	if got := u.request(t, []byte{0x01, 0x02}); got != nil {
		t.Errorf("garbage: got % X, want no response", got)
	}
}

func TestAnnouncements(t *testing.T) {
	entity := testEntity()
	u := startUDP(t, entity, AnnouncementConfig{Enabled: true, Count: 2, Interval: 20 * time.Millisecond})
	want := doip.BuildAnnouncement(entity.Announcement())
	for i := 0; i < 2; i++ {
		if got := u.receive(t, time.Second); !bytes.Equal(got, want) {
			t.Fatalf("announcement %d: got % X, want % X", i+1, got, want)
		}
	}
	if got := u.receive(t, 100*time.Millisecond); got != nil {
		t.Errorf("unexpected extra announcement: % X", got)
	}
}

func TestAnnouncementsDisabled(t *testing.T) {
	u := startUDP(t, testEntity(), AnnouncementConfig{Enabled: false, Count: 3})
	if got := u.receive(t, 200*time.Millisecond); got != nil {
		t.Errorf("got % X, want no announcement", got)
	}
}

// --- Several ECUs behind the entity ---

const gearboxAddr = 0x0E81

// newGatewayServer serves two ECUs: the engine at the entity address, with
// only TesterPresent, and a gearbox that also supports session control.
func newGatewayServer(t *testing.T) *TCPServer {
	t.Helper()
	engine, err := services.New(config.ECU{Services: config.Services{TesterPresent: &config.Service{}}})
	if err != nil {
		t.Fatal(err)
	}
	gearbox, err := services.New(config.ECU{Services: config.Services{
		TesterPresent: &config.Service{},
		DiagnosticSessionControl: &config.SessionControlService{Sessions: []config.Session{
			{ID: 0x01}, {ID: 0x03},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return NewTCPServer(TCPConfig{
		FunctionalAddress: funcAddr,
		ClientAddrMin:     0x0E00,
		ClientAddrMax:     0x0E0F,
	}, testEntity(), map[uint16]*uds.ECU{ecuAddr: engine, gearboxAddr: gearbox})
}

// readDiag reads one diagnostic message and returns its source and UDS data.
func readDiag(t *testing.T, c net.Conn) (uint16, []byte) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	hdr, err := doip.ReadHeader(c)
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	payload := make([]byte, hdr.PayloadLen)
	if _, err := io.ReadFull(c, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if hdr.PayloadType != doip.DiagnosticMessage {
		t.Fatalf("got payload type 0x%04X % X, want a diagnostic message", hdr.PayloadType, payload)
	}
	msg, err := doip.ParseDiagnosticMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	if msg.TargetAddress != clientAddr {
		t.Fatalf("response target 0x%04X, want the tester", msg.TargetAddress)
	}
	return msg.SourceAddress, msg.UserData
}

func TestGatewayRoutesByTargetAddress(t *testing.T) {
	c := dial(t, newGatewayServer(t))
	activate(t, c, clientAddr)

	// Each ECU answers from its own address.
	for _, addr := range []uint16{ecuAddr, gearboxAddr} {
		send(t, c, doip.DiagnosticMessage, diag(clientAddr, addr, 0x3E, 0x00))
		expect(t, c, doip.BuildDiagnosticAck(version, addr, clientAddr))
		expect(t, c, doip.BuildDiagnosticMsg(version, addr, clientAddr, []byte{0x7E, 0x00}))
	}

	// Each ECU has its own services...
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, ecuAddr, 0x10, 0x03))
	expect(t, c, doip.BuildDiagnosticAck(version, ecuAddr, clientAddr))
	expect(t, c, doip.BuildDiagnosticMsg(version, ecuAddr, clientAddr, []byte{0x7F, 0x10, 0x11}))

	send(t, c, doip.DiagnosticMessage, diag(clientAddr, gearboxAddr, 0x10, 0x03))
	expect(t, c, doip.BuildDiagnosticAck(version, gearboxAddr, clientAddr))
	if src, data := readDiag(t, c); src != gearboxAddr || !bytes.HasPrefix(data, []byte{0x50, 0x03}) {
		t.Fatalf("gearbox session control: src 0x%04X % X", src, data)
	}

	// ...and an unknown address is rejected without closing the socket.
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, 0x0E82, 0x3E, 0x00))
	expect(t, c, doip.BuildDiagnosticNack(version, 0x0E82, clientAddr, doip.DiagNackUnknownTargetAddress))
	send(t, c, doip.AliveCheckReq, nil)
	expect(t, c, doip.BuildAliveCheckResponse(version, ecuAddr))
}

func TestGatewayFunctionalReachesEveryECU(t *testing.T) {
	c := dial(t, newGatewayServer(t))
	activate(t, c, clientAddr)

	send(t, c, doip.DiagnosticMessage, diag(clientAddr, funcAddr, 0x3E, 0x00))
	expect(t, c, doip.BuildDiagnosticAck(version, funcAddr, clientAddr))
	got := map[uint16][]byte{}
	for range 2 {
		src, data := readDiag(t, c)
		got[src] = data
	}
	for _, addr := range []uint16{ecuAddr, gearboxAddr} {
		if !bytes.Equal(got[addr], []byte{0x7E, 0x00}) {
			t.Errorf("ECU 0x%04X: got % X", addr, got[addr])
		}
	}

	// A service only the gearbox supports: the engine stays silent (NRC 0x11
	// is suppressed on functional requests).
	send(t, c, doip.DiagnosticMessage, diag(clientAddr, funcAddr, 0x10, 0x03))
	expect(t, c, doip.BuildDiagnosticAck(version, funcAddr, clientAddr))
	if src, data := readDiag(t, c); src != gearboxAddr || !bytes.HasPrefix(data, []byte{0x50, 0x03}) {
		t.Fatalf("functional session control: src 0x%04X % X", src, data)
	}
	send(t, c, doip.AliveCheckReq, nil)
	expect(t, c, doip.BuildAliveCheckResponse(version, ecuAddr))
}
