"""Unit tests for modules/discovery/host_discovery.py."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from modules.arp.scanner import ARPHost
from modules.discovery.host_discovery import DiscoveryResult, HostDiscovery


# ── DiscoveryResult tests ─────────────────────────────────────────────────────


def test_discovery_result_to_dict():
    r = DiscoveryResult(
        interface="eth0",
        subnets_inferred=["192.168.1.0/24"],
        duration_s=2.5,
    )
    r.hosts.append(ARPHost(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff"))
    d = r.to_dict()
    assert d["host_count"] == 1
    assert "192.168.1.0/24" in d["subnets_inferred"]
    assert d["duration_s"] == 2.5


# ── _infer_subnets tests ──────────────────────────────────────────────────────


def test_infer_subnets_basic():
    subnets = HostDiscovery._infer_subnets(["192.168.1.10", "192.168.1.20"])
    assert subnets == ["192.168.1.0/24"]


def test_infer_subnets_multiple():
    subnets = HostDiscovery._infer_subnets(
        ["10.0.0.1", "10.0.0.2", "192.168.1.5"]
    )
    assert "10.0.0.0/24" in subnets
    assert "192.168.1.0/24" in subnets


def test_infer_subnets_empty():
    assert HostDiscovery._infer_subnets([]) == []


def test_infer_subnets_invalid_ip():
    subnets = HostDiscovery._infer_subnets(["not.an.ip"])
    assert subnets == []


# ── HostDiscovery.run (mocked) ────────────────────────────────────────────────


@patch("modules.discovery.host_discovery.HostDiscovery._active_scan", return_value={})
@patch("modules.discovery.host_discovery.HostDiscovery._passive_sniff", return_value={})
def test_run_no_hosts(mock_passive, mock_active):
    result = HostDiscovery("eth0", vendor_lookup=False).run(
        passive_timeout=0.01, active_timeout=0.01
    )
    assert result.hosts == []
    assert result.subnets_inferred == []


@patch("modules.discovery.host_discovery.lookup_vendor", return_value=None)
@patch(
    "modules.discovery.host_discovery.HostDiscovery._active_scan",
    return_value={"10.0.0.2": "bb:cc:dd:ee:ff:00"},
)
@patch(
    "modules.discovery.host_discovery.HostDiscovery._passive_sniff",
    return_value={"10.0.0.1": "aa:bb:cc:dd:ee:ff"},
)
def test_run_with_hosts(mock_passive, mock_active, mock_vendor):
    result = HostDiscovery("eth0", vendor_lookup=True).run(
        passive_timeout=0.01, active_timeout=0.01
    )
    ips = [h.ip for h in result.hosts]
    assert "10.0.0.1" in ips
    assert "10.0.0.2" in ips
    assert "10.0.0.0/24" in result.subnets_inferred
