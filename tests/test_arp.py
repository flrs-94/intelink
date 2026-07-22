"""Unit tests for modules/arp/scanner.py."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from modules.arp.scanner import ARPHost, ARPResult, ARPScanner, lookup_vendor


# ── ARPHost tests ─────────────────────────────────────────────────────────────


def test_arp_host_to_dict():
    h = ARPHost(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff", vendor="Cisco")
    d = h.to_dict()
    assert d["ip"] == "192.168.1.1"
    assert d["mac"] == "aa:bb:cc:dd:ee:ff"
    assert d["vendor"] == "Cisco"


def test_arp_host_no_vendor():
    h = ARPHost(ip="10.0.0.1", mac="00:11:22:33:44:55")
    d = h.to_dict()
    assert d["vendor"] is None


# ── ARPResult tests ───────────────────────────────────────────────────────────


def test_arp_result_to_dict():
    r = ARPResult(interface="eth0", target="192.168.1.0/24", duration_s=1.5)
    r.hosts.append(ARPHost(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff"))
    d = r.to_dict()
    assert d["host_count"] == 1
    assert d["duration_s"] == 1.5
    assert len(d["hosts"]) == 1


# ── lookup_vendor tests ───────────────────────────────────────────────────────


@patch("modules.arp.scanner.requests.get")
def test_lookup_vendor_success(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = "Cisco Systems"
    mock_get.return_value = mock_resp

    vendor = lookup_vendor("aa:bb:cc:dd:ee:ff")
    assert vendor == "Cisco Systems"


@patch("modules.arp.scanner.requests.get", side_effect=Exception("timeout"))
def test_lookup_vendor_exception(mock_get):
    vendor = lookup_vendor("aa:bb:cc:dd:ee:ff")
    assert vendor is None


@patch("modules.arp.scanner.requests.get")
def test_lookup_vendor_404(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_get.return_value = mock_resp

    vendor = lookup_vendor("aa:bb:cc:dd:ee:ff")
    assert vendor is None


# ── ARPScanner.run (mocked) ───────────────────────────────────────────────────


@patch("modules.arp.scanner.srp")
def test_scanner_run_no_replies(mock_srp):
    mock_srp.return_value = ([], [])
    result = ARPScanner("eth0", vendor_lookup=False).run(target="10.0.0.0/24")
    assert result.hosts == []


@patch("modules.arp.scanner.lookup_vendor", return_value="Acme Inc.")
@patch("modules.arp.scanner.srp")
def test_scanner_run_with_replies(mock_srp, mock_vendor):
    from scapy.layers.l2 import ARP

    recv = MagicMock()
    recv.__getitem__ = lambda self, cls: MagicMock(hwsrc="aa:bb:cc:dd:ee:ff", psrc="10.0.0.5")

    mock_srp.return_value = ([(MagicMock(), recv)], [])

    result = ARPScanner("eth0", vendor_lookup=True).run(target="10.0.0.0/24")
    assert len(result.hosts) == 1
    assert result.hosts[0].ip == "10.0.0.5"
    assert result.hosts[0].vendor == "Acme Inc."
