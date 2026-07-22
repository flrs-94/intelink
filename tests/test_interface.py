"""Unit tests for modules/interface/analyzer.py."""

from __future__ import annotations

from unittest.mock import MagicMock, mock_open, patch

import pytest

from modules.interface.analyzer import InterfaceAnalyzer, InterfaceStatus, _read_sysfs


# ── _read_sysfs tests ─────────────────────────────────────────────────────────


def test_read_sysfs_success():
    with patch("builtins.open", mock_open(read_data="up\n")):
        val = _read_sysfs("eth0", "operstate")
    assert val == "up"


def test_read_sysfs_missing_file():
    with patch("builtins.open", side_effect=OSError("no file")):
        val = _read_sysfs("eth0", "operstate")
    assert val is None


# ── InterfaceStatus tests ─────────────────────────────────────────────────────


def test_interface_status_to_dict():
    s = InterfaceStatus(
        name="eth0",
        link_state="up",
        carrier=True,
        speed_mbps=1000,
        duplex="full",
        mtu=1500,
        mac_address="aa:bb:cc:dd:ee:ff",
    )
    d = s.to_dict()
    assert d["name"] == "eth0"
    assert d["link_state"] == "up"
    assert d["carrier"] is True
    assert d["speed_mbps"] == 1000
    assert d["duplex"] == "full"


# ── InterfaceAnalyzer tests ───────────────────────────────────────────────────


def _sysfs_side_effect(iface, key):
    """Mock _read_sysfs for a healthy 1G/full-duplex eth0."""
    mapping = {
        "operstate": "up",
        "carrier": "1",
        "speed": "1000",
        "duplex": "full",
        "mtu": "1500",
        "address": "aa:bb:cc:dd:ee:ff",
        "statistics/rx_bytes": "12345678",
        "statistics/tx_bytes": "87654321",
        "statistics/rx_errors": "0",
        "statistics/tx_errors": "0",
        "statistics/rx_dropped": "0",
        "statistics/tx_dropped": "0",
    }
    return mapping.get(key)


@patch("modules.interface.analyzer._ethtool_info", return_value={"auto-negotiation": "on"})
@patch("modules.interface.analyzer._read_sysfs", side_effect=_sysfs_side_effect)
def test_analyze_healthy_interface(mock_sysfs, mock_ethtool):
    status = InterfaceAnalyzer().analyze("eth0")
    assert status.link_state == "up"
    assert status.carrier is True
    assert status.speed_mbps == 1000
    assert status.duplex == "full"
    assert status.autoneg is True
    assert status.mac_address == "aa:bb:cc:dd:ee:ff"


@patch("modules.interface.analyzer._ethtool_info", return_value={})
@patch("modules.interface.analyzer._read_sysfs", return_value=None)
def test_analyze_missing_sysfs(mock_sysfs, mock_ethtool):
    """When sysfs returns None for all keys, fields stay as defaults."""
    status = InterfaceAnalyzer().analyze("eth0")
    assert status.link_state == "unknown"
    assert status.carrier is False
    assert status.speed_mbps is None


@patch("modules.interface.analyzer._read_sysfs")
def test_list_interfaces(mock_sysfs):
    import os
    with patch("os.listdir", return_value=["eth0", "lo", "wlan0"]):
        with patch("os.path.isdir", return_value=True):
            ifaces = InterfaceAnalyzer.list_interfaces()
    assert "eth0" in ifaces
    assert "lo" in ifaces
