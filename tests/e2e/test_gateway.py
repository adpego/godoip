"""Several ECUs behind one DoIP entity (`ecus` in gateway.yaml): requests are
routed by target address and functional requests reach every ECU."""

import pytest
from doipclient import DoIPClient
from doipclient.messages import DiagnosticMessage

from conftest import CLIENT_ADDRESS, DOIP_VERSION, FUNCTIONAL_ADDRESS, TCP_PORT, UDP_PORT, nrc

ENGINE = 0x0E80
GEARBOX = 0x0E81


@pytest.fixture
def gateway(start_server):
    start_server(config_file="gateway.yaml")
    client = DoIPClient(
        "127.0.0.1", ENGINE,
        tcp_port=TCP_PORT, udp_port=UDP_PORT,
        protocol_version=DOIP_VERSION,
        client_logical_address=CLIENT_ADDRESS,
    )
    yield client
    client.close()


def request(client, target, data, timeout=1.0):
    """Sends a UDS request to target and returns its response data, checking
    it comes from target (doipclient's receive_diagnostic only accepts
    responses from the address the client was created with)."""
    client.send_diagnostic_to_address(target, bytes(data))
    resp = responses(client, 1, timeout)
    assert list(resp) == [target]
    return resp[target]


def responses(client, count, timeout=1.0):
    """Reads count diagnostic responses: {source address: data}."""
    out = {}
    while len(out) < count:
        msg = client.read_doip(timeout=timeout)
        if isinstance(msg, DiagnosticMessage):
            assert msg.target_address == CLIENT_ADDRESS
            out[msg.source_address] = bytes(msg.user_data)
    return out


def test_each_ecu_has_its_own_data(gateway):
    assert request(gateway, ENGINE, [0x22, 0xF1, 0x8C]) == b"\x62\xF1\x8C" + b"ENGINE"
    assert request(gateway, GEARBOX, [0x22, 0xF1, 0x8C]) == b"\x62\xF1\x8C" + b"GEARBOX"
    # DID 0xF190 only exists in the engine.
    assert request(gateway, GEARBOX, [0x22, 0xF1, 0x90]) == nrc(0x22, 0x31)


def test_each_ecu_has_its_own_services_and_state(gateway):
    assert request(gateway, ENGINE, [0x10, 0x03]) == nrc(0x10, 0x11)
    assert request(gateway, GEARBOX, [0x10, 0x03])[:2] == b"\x50\x03"


def test_responses_come_from_the_target_ecu(gateway):
    gateway.send_diagnostic_to_address(GEARBOX, b"\x3E\x00")
    assert responses(gateway, 1) == {GEARBOX: b"\x7E\x00"}


def test_unknown_target_address_is_nacked(gateway):
    with pytest.raises(IOError):
        gateway.send_diagnostic_to_address(0x0E82, b"\x3E\x00")
    # The connection stays usable.
    assert request(gateway, ENGINE, [0x3E, 0x00]) == b"\x7E\x00"


def test_functional_request_reaches_every_ecu(gateway):
    gateway.send_diagnostic_to_address(FUNCTIONAL_ADDRESS, b"\x22\xF1\x8C")
    assert responses(gateway, 2) == {
        ENGINE: b"\x62\xF1\x8C" + b"ENGINE",
        GEARBOX: b"\x62\xF1\x8C" + b"GEARBOX",
    }


def test_functional_request_unsupported_by_one_ecu(gateway):
    # The engine does not support 0x10: NRC 0x11 is suppressed on functional
    # requests, so only the gearbox answers.
    gateway.send_diagnostic_to_address(FUNCTIONAL_ADDRESS, b"\x10\x03")
    resp = responses(gateway, 1)
    assert list(resp) == [GEARBOX] and resp[GEARBOX][:2] == b"\x50\x03"
    with pytest.raises(TimeoutError):
        gateway.read_doip(timeout=0.3)


def test_vehicle_identification_reports_gateway(gateway):
    entity = gateway.request_entity_status()
    assert entity.node_type == 0  # 0 = gateway
    announcement = gateway.request_vehicle_identification()
    assert announcement.logical_address == ENGINE
    assert announcement.vin == "WBA12345678901234"
