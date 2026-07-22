"""Unit tests for modules/dhcp/analyzer.py."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from modules.dhcp.analyzer import DHCPAnalyzer, DHCPResult


# ── DHCPResult tests ──────────────────────────────────────────────────────────


def test_dhcp_result_defaults():
    r = DHCPResult(interface="eth0")
    assert r.dhcp_blocked is False
    assert r.offer_received is False
    assert r.dns_servers == []


def test_dhcp_result_to_dict():
    r = DHCPResult(
        interface="eth0",
        offered_ip="192.168.1.100",
        server_ip="192.168.1.1",
        dhcp_blocked=False,
        offer_received=True,
        ack_received=True,
        duration_s=1.234,
    )
    d = r.to_dict()
    assert d["offered_ip"] == "192.168.1.100"
    assert d["server_ip"] == "192.168.1.1"
    assert d["dhcp_blocked"] is False
    assert d["duration_s"] == 1.234


# ── _parse_options tests ──────────────────────────────────────────────────────


def test_parse_options_no_dhcp_layer():
    pkt = MagicMock()
    pkt.haslayer = lambda cls: False
    opts = DHCPAnalyzer._parse_options(pkt)
    assert opts == {}


def test_parse_options_extracts_keys():
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Ether

    pkt = (
        Ether()
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(xid=12345)
        / DHCP(
            options=[
                ("message-type", 2),
                ("subnet_mask", "255.255.255.0"),
                "end",
            ]
        )
    )
    opts = DHCPAnalyzer._parse_options(pkt)
    assert opts.get("message-type") == 2
    assert opts.get("subnet_mask") == "255.255.255.0"


# ── DHCPAnalyzer.run (mocked) ─────────────────────────────────────────────────


@patch("modules.dhcp.analyzer.sendp")
@patch("modules.dhcp.analyzer.AsyncSniffer")
@patch("modules.dhcp.analyzer.get_if_hwaddr", return_value="aa:bb:cc:dd:ee:ff")
def test_analyzer_run_no_offer(mock_hwaddr, mock_sniffer_cls, mock_sendp):
    """When no DHCP Offer is received, dhcp_blocked is set to True."""
    mock_sniffer = MagicMock()
    mock_sniffer.results = []
    mock_sniffer_cls.return_value = mock_sniffer

    # timeout=0 → deadline == t0 → while loop exits immediately
    result = DHCPAnalyzer("eth0").run(timeout=0)

    assert result.dhcp_blocked is True
    assert result.offer_received is False


@patch("modules.dhcp.analyzer.time.sleep")
@patch("modules.dhcp.analyzer.sendp")
@patch("modules.dhcp.analyzer.AsyncSniffer")
@patch("modules.dhcp.analyzer.get_if_hwaddr", return_value="aa:bb:cc:dd:ee:ff")
def test_analyzer_run_with_offer(mock_hwaddr, mock_sniffer_cls, mock_sendp, mock_sleep):
    """A valid DHCP Offer packet is detected and the result populated."""
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Ether

    xid_val = 0xDEADBEEF
    offer_pkt = (
        Ether()
        / IP()
        / UDP(sport=67, dport=68)
        / BOOTP(xid=xid_val, yiaddr="10.0.0.50", siaddr="10.0.0.1")
        / DHCP(
            options=[
                ("message-type", 2),
                ("subnet_mask", "255.255.255.0"),
                "end",
            ]
        )
    )

    mock_sniffer = MagicMock()
    mock_sniffer.results = [offer_pkt]
    mock_sniffer_cls.return_value = mock_sniffer

    analyzer = DHCPAnalyzer("eth0")
    analyzer._xid = xid_val
    # The analyzer breaks out of the while loop on first OFFER, so timeout only
    # matters if no offer arrives. Use a small value to keep the test fast.
    result = analyzer.run(timeout=5)

    assert result.offer_received is True
    assert result.offered_ip == "10.0.0.50"
