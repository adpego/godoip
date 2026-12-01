package main

import (
	"testing"
	"time"

	"github.com/adpego/godoip/internal/config"
	"github.com/adpego/godoip/internal/doip"
)

// TestExampleConfig makes sure the shipped configurations are always valid.
func TestExampleConfig(t *testing.T) {
	for _, path := range []string{"../../config.yaml", "../../tests/e2e/config.yaml"} {
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("%s: load: %v", path, err)
		}
		if _, err := buildECUs(cfg); err != nil {
			t.Fatalf("%s: buildECUs: %v", path, err)
		}
		if _, err := buildEntityConfig(cfg); err != nil {
			t.Fatalf("%s: buildEntityConfig: %v", path, err)
		}
		if tcp := buildTCPConfig(cfg); tcp.FunctionalAddress == 0 {
			t.Errorf("%s: unexpected TCP config: %+v", path, tcp)
		}
	}
}

func baseConfig() *config.Config {
	return &config.Config{Server: config.ServerConfig{
		UDPPort: 13400,
		EID:     "00:00:00:00:00:01",
		GID:     "00:00:00:00:00:02",
	}}
}

func TestAnnouncementVINFallsBackToDID(t *testing.T) {
	cfg := baseConfig()
	cfg.ECU.DIDs = []config.DID{{ID: vinDID, Data: config.Data{ASCII: "VF1AAAAA555555555"}}}

	e, err := buildEntityConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.VIN != "VF1AAAAA555555555" {
		t.Errorf("VIN: got %q", e.VIN)
	}

	cfg.Server.VIN = "WBA12345678901234"
	if e, _ := buildEntityConfig(cfg); e.VIN != "WBA12345678901234" {
		t.Errorf("configured VIN should win, got %q", e.VIN)
	}
}

func TestEntityConfigDefaultsAndOptions(t *testing.T) {
	cfg := baseConfig()
	e, err := buildEntityConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.NodeType != doip.NodeTypeNode || e.PowerMode != doip.PowerModeReady || e.SyncStatus != nil {
		t.Errorf("defaults: %+v", e)
	}

	mode, sync := uint8(0x00), uint8(0x10)
	cfg.Server.NodeType = "gateway"
	cfg.Server.PowerMode = &mode
	cfg.Server.VINGIDSyncStatus = &sync
	e, err = buildEntityConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.NodeType != doip.NodeTypeGateway || e.PowerMode != 0x00 || *e.SyncStatus != 0x10 {
		t.Errorf("options: %+v", e)
	}

	for name, bad := range map[string]func(*config.Config){
		"node type": func(c *config.Config) { c.Server.NodeType = "router" },
		"eid":       func(c *config.Config) { c.Server.EID = "nope" },
		"gid":       func(c *config.Config) { c.Server.GID = "00:00:00:00:00:00:00:01" },
	} {
		c := baseConfig()
		bad(c)
		if _, err := buildEntityConfig(c); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestAnnouncementConfig(t *testing.T) {
	cfg := baseConfig()
	a := buildAnnouncementConfig(cfg)
	if !a.Enabled || a.Count != 3 || a.Interval != 500*time.Millisecond || a.Address != "255.255.255.255:13400" {
		t.Errorf("defaults: %+v", a)
	}

	disabled := false
	cfg.Server.Announcement = config.Announcement{
		Enabled: &disabled, Count: 1, IntervalMs: 100, InitialDelayMs: 50, Address: "127.0.0.1", Port: 13401,
	}
	a = buildAnnouncementConfig(cfg)
	if a.Enabled || a.Count != 1 || a.Interval != 100*time.Millisecond || a.InitialDelay != 50*time.Millisecond || a.Address != "127.0.0.1:13401" {
		t.Errorf("custom: %+v", a)
	}
}

func TestServerDefaults(t *testing.T) {
	cfg, err := config.Parse([]byte("server:\n  logical_address: 0x0E80\n"))
	if err != nil {
		t.Fatal(err)
	}
	applyServerDefaults(&cfg.Server)
	s := cfg.Server
	if s.TCPPort != 13400 || s.UDPPort != 13400 || s.DoIPVersion != 0x02 ||
		s.ClientLogicalAddressMin != 0x0E00 || s.ClientLogicalAddressMax != 0x0FFF {
		t.Errorf("defaults: %+v", s)
	}
	e, err := buildEntityConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.EID != [6]byte{} || e.GID != [6]byte{} {
		t.Errorf("EID/GID default to zeros: %+v", e)
	}

	cfg.Server = config.ServerConfig{TCPPort: 1, UDPPort: 2, DoIPVersion: 0x03, ClientLogicalAddressMax: 0x0E10}
	applyServerDefaults(&cfg.Server)
	if s := cfg.Server; s.TCPPort != 1 || s.UDPPort != 2 || s.DoIPVersion != 0x03 ||
		s.ClientLogicalAddressMin != 0 || s.ClientLogicalAddressMax != 0x0E10 {
		t.Errorf("configured values must be kept: %+v", s)
	}
}

func TestBuildECUs(t *testing.T) {
	cfg := baseConfig()
	cfg.Server.LogicalAddress = 0x0E80
	ecus, err := buildECUs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ecus) != 1 || ecus[0x0E80] == nil {
		t.Errorf("single ECU at the entity address: %v", ecus)
	}

	cfg.ECUs = []config.ECU{{Name: "engine", LogicalAddress: 0x0E80}, {Name: "gearbox", LogicalAddress: 0x0E81}}
	ecus, err = buildECUs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ecus) != 2 || ecus[0x0E80] == nil || ecus[0x0E81] == nil {
		t.Errorf("two ECUs: %v", ecus)
	}

	for name, bad := range map[string][]config.ECU{
		"functional address": {{LogicalAddress: 0xE400}},
		"duplicate":          {{LogicalAddress: 1}, {LogicalAddress: 1}},
		"invalid ECU":        {{LogicalAddress: 1, DIDs: []config.DID{{ID: 1}, {ID: 1}}}},
	} {
		c := baseConfig()
		c.ECUs = bad
		if _, err := buildECUs(c); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestGatewayEntityConfig(t *testing.T) {
	cfg := baseConfig()
	cfg.Server.LogicalAddress = 0x0E81
	vin := func(v string) []config.DID { return []config.DID{{ID: vinDID, Data: config.Data{ASCII: v}}} }
	cfg.ECUs = []config.ECU{
		{LogicalAddress: 0x0E80, DIDs: vin("FIRST000000000000")},
		{LogicalAddress: 0x0E81, DIDs: vin("ENTITY00000000000")},
	}
	e, err := buildEntityConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.VIN != "ENTITY00000000000" {
		t.Errorf("VIN of the ECU at the entity address first, got %q", e.VIN)
	}
	if cfg.ECUs[0].LogicalAddress != 0x0E80 {
		t.Error("the configuration must not be reordered")
	}
	if e.NodeType != doip.NodeTypeGateway {
		t.Errorf("several ECUs default to a gateway, got 0x%02X", e.NodeType)
	}

	cfg.Server.LogicalAddress = 0x1000
	if e, _ := buildEntityConfig(cfg); e.VIN != "FIRST000000000000" {
		t.Errorf("otherwise the first ECU with a VIN, got %q", e.VIN)
	}
	cfg.Server.NodeType = "node"
	if e, _ := buildEntityConfig(cfg); e.NodeType != doip.NodeTypeNode {
		t.Error("configured node_type must win")
	}
}
