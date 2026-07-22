"""Unit tests for modules/lldp/parser.py."""

from __future__ import annotations

import struct
from unittest.mock import MagicMock, patch

import pytest

from modules.lldp.parser import LLDPNeighbor, LLDPParser, LLDPResult, _decode_id


# ── _decode_id tests ──────────────────────────────────────────────────────────


def test_decode_id_mac():
    data = bytes.fromhex("aabbccddeeff")
    assert _decode_id(data) == "aa:bb:cc:dd:ee:ff"


def test_decode_id_string():
    data = b"GigabitEthernet0/1"
    assert _decode_id(data) == "GigabitEthernet0/1"


# ── LLDPNeighbor tests ────────────────────────────────────────────────────────


def test_lldp_neighbor_to_dict():
    n = LLDPNeighbor(
        chassis_id="00:11:22:33:44:55",
        port_id="Gi0/1",
        system_name="core-sw01",
        vlan_id=10,
        protocol="LLDP",
    )
    d = n.to_dict()
    assert d["system_name"] == "core-sw01"
    assert d["vlan_id"] == 10
    assert d["protocol"] == "LLDP"


# ── _parse_lldp tests ─────────────────────────────────────────────────────────


def _build_lldp_pdu(tlvs: list[tuple[int, bytes]]) -> bytes:
    """Build a minimal LLDP PDU from a list of (type, value) tuples."""
    buf = b""
    for tlv_type, value in tlvs:
        header = ((tlv_type & 0x7F) << 9) | (len(value) & 0x01FF)
        buf += struct.pack(">H", header) + value
    # End TLV
    buf += struct.pack(">H", 0)
    return buf


def test_parse_lldp_system_name():
    name = b"test-switch"
    pdu = _build_lldp_pdu([
        (1, b"\x04" + b"\xaa\xbb\xcc\xdd\xee\xff"),  # chassis-id (MAC subtype=4)
        (2, b"\x05" + b"Gi0/1"),                       # port-id
        (3, struct.pack(">H", 120)),                    # TTL
        (5, name),                                      # system-name
    ])
    neighbor = LLDPParser._parse_lldp(pdu)
    assert neighbor.system_name == "test-switch"
    assert neighbor.ttl == 120


def test_parse_lldp_vlan():
    """Org-specific TLV with IEEE 802.1 OUI and VLAN sub-type."""
    import struct as s
    oui = b"\x00\x80\xc2"
    subtype = b"\x03"
    vlan_bytes = s.pack(">H", 200)
    # value layout: OUI(3) + subtype(1) + VLAN-ID(2) = 6 bytes
    org_value = oui + subtype + vlan_bytes

    pdu = _build_lldp_pdu([
        (1, b"\x04" + bytes(6)),
        (2, b"\x05" + b"eth0"),
        (3, s.pack(">H", 30)),
        (127, org_value),
    ])
    neighbor = LLDPParser._parse_lldp(pdu)
    assert neighbor.vlan_id == 200


# ── LLDPResult tests ──────────────────────────────────────────────────────────


def test_lldp_result_to_dict():
    r = LLDPResult(interface="eth0", lldp_frames=5, cdp_frames=0)
    r.neighbors.append(LLDPNeighbor(system_name="sw1"))
    d = r.to_dict()
    assert d["lldp_frames"] == 5
    assert len(d["neighbors"]) == 1


# ── LLDPParser.run (mocked) ───────────────────────────────────────────────────


@patch("modules.lldp.parser.AsyncSniffer")
@patch("modules.lldp.parser.time.sleep")
def test_parser_run_no_frames(mock_sleep, mock_sniffer_cls):
    mock_sniffer = MagicMock()
    mock_sniffer.results = []
    mock_sniffer_cls.return_value = mock_sniffer

    result = LLDPParser("eth0").run(timeout=0.01)
    assert result.lldp_frames == 0
    assert result.cdp_frames == 0
    assert result.neighbors == []
