"""Unit tests for modules/vlan/detector.py."""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

import pytest

from modules.vlan.detector import VLANDetector, VLANFrame, VLANResult


# ── VLANFrame tests ───────────────────────────────────────────────────────────


def test_vlan_frame_tagged_to_dict():
    frame = VLANFrame(
        src_mac="aa:bb:cc:dd:ee:ff",
        dst_mac="ff:ff:ff:ff:ff:ff",
        tagged=True,
        vlan_id=100,
        timestamp=0.0,
    )
    d = frame.to_dict()
    assert d["tagged"] is True
    assert d["vlan_id"] == 100
    assert d["double_tagged"] is False


def test_vlan_frame_untagged_to_dict():
    frame = VLANFrame(
        src_mac="aa:bb:cc:dd:ee:ff",
        dst_mac="ff:ff:ff:ff:ff:ff",
        tagged=False,
        vlan_id=None,
        timestamp=0.0,
    )
    d = frame.to_dict()
    assert d["tagged"] is False
    assert d["vlan_id"] is None


def test_vlan_frame_double_tagged():
    frame = VLANFrame(
        src_mac="aa:bb:cc:dd:ee:ff",
        dst_mac="ff:ff:ff:ff:ff:ff",
        tagged=True,
        vlan_id=200,
        double_tagged=True,
        outer_vlan_id=100,
        timestamp=0.0,
    )
    d = frame.to_dict()
    assert d["double_tagged"] is True
    assert d["outer_vlan_id"] == 100


# ── VLANResult tests ──────────────────────────────────────────────────────────


def test_vlan_result_to_dict_empty():
    r = VLANResult(interface="eth0")
    d = r.to_dict()
    assert d["interface"] == "eth0"
    assert d["vlan_ids"] == []
    assert d["tagged_count"] == 0
    assert d["untagged_count"] == 0
    assert d["suspected_port_security"] is False


def test_vlan_result_to_dict_with_frames():
    r = VLANResult(
        interface="eth0",
        vlan_ids=[10, 20, 10],
        tagged_count=3,
        untagged_count=1,
    )
    d = r.to_dict()
    # Deduplicated and sorted
    assert d["vlan_ids"] == [10, 20]


# ── VLANDetector._parse_frame tests ──────────────────────────────────────────


def _make_mock_pkt(has_ether: bool, has_dot1q: bool, vlan_id: int = 0, ether_type: int = 0x0800):
    """Build a mock Scapy packet for testing _parse_frame."""
    from scapy.layers.l2 import Ether

    pkt = MagicMock()
    pkt.haslayer = lambda cls: (
        (cls.__name__ == "Ether" and has_ether)
        or (cls.__name__ == "Dot1Q" and has_dot1q)
    )

    ether = MagicMock()
    ether.src = "aa:bb:cc:dd:ee:ff"
    ether.dst = "ff:ff:ff:ff:ff:ff"
    ether.type = ether_type
    pkt.__getitem__ = lambda self, cls: ether if cls.__name__ == "Ether" else MagicMock(vlan=vlan_id)

    return pkt


def test_parse_frame_no_ether():
    pkt = MagicMock()
    pkt.haslayer = lambda cls: False
    result = VLANDetector._parse_frame(pkt)
    assert result is None


def test_parse_frame_untagged():
    """A plain Ethernet frame with no Dot1Q layer returns an untagged VLANFrame."""
    from scapy.layers.l2 import Ether

    pkt = Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff") / (b"\x00" * 20)
    frame = VLANDetector._parse_frame(pkt)
    assert frame is not None
    assert frame.tagged is False
    assert frame.vlan_id is None


def test_parse_frame_tagged():
    """A Dot1Q-tagged frame returns a tagged VLANFrame with the correct VLAN ID."""
    from scapy.layers.l2 import Dot1Q, Ether

    pkt = (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff")
        / Dot1Q(vlan=42)
        / (b"\x00" * 10)
    )
    frame = VLANDetector._parse_frame(pkt)
    assert frame is not None
    assert frame.tagged is True
    assert frame.vlan_id == 42


# ── VLANDetector.run (mocked) ─────────────────────────────────────────────────


@patch("modules.vlan.detector.AsyncSniffer")
def test_detector_run_no_frames(mock_sniffer_cls):
    """When no frames are captured, suspected_port_security is True."""
    mock_sniffer = MagicMock()
    mock_sniffer.results = []
    mock_sniffer_cls.return_value = mock_sniffer

    with patch("modules.vlan.detector.time.sleep"):
        result = VLANDetector("eth0").run(timeout=0.01)

    assert result.suspected_port_security is True
    assert result.tagged_count == 0
    assert result.untagged_count == 0


@patch("modules.vlan.detector.AsyncSniffer")
def test_detector_run_with_tagged_frame(mock_sniffer_cls):
    """Captured Dot1Q frames are counted and VLAN IDs recorded."""
    from scapy.layers.l2 import Dot1Q, Ether

    pkt = Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff") / Dot1Q(vlan=99)

    mock_sniffer = MagicMock()
    mock_sniffer.results = [pkt]
    mock_sniffer_cls.return_value = mock_sniffer

    with patch("modules.vlan.detector.time.sleep"):
        result = VLANDetector("eth0").run(timeout=0.01)

    assert result.tagged_count == 1
    assert 99 in result.vlan_ids
    assert result.suspected_port_security is False
