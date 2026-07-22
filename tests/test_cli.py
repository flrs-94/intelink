"""CLI tests – exercises all Click commands using the test runner."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cli.main import cli


# ── Fixtures ──────────────────────────────────────────────────────────────────


@pytest.fixture()
def runner():
    return CliRunner()


# ── --help / version ──────────────────────────────────────────────────────────


def test_cli_help(runner):
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "intellink" in result.output.lower()


def test_vlan_help(runner):
    result = runner.invoke(cli, ["vlan", "--help"])
    assert result.exit_code == 0


def test_dhcp_help(runner):
    result = runner.invoke(cli, ["dhcp", "--help"])
    assert result.exit_code == 0


def test_lldp_help(runner):
    result = runner.invoke(cli, ["lldp", "--help"])
    assert result.exit_code == 0


def test_arp_help(runner):
    result = runner.invoke(cli, ["arp", "--help"])
    assert result.exit_code == 0


def test_portsec_help(runner):
    result = runner.invoke(cli, ["portsec", "--help"])
    assert result.exit_code == 0


def test_interface_help(runner):
    result = runner.invoke(cli, ["interface", "--help"])
    assert result.exit_code == 0


def test_discover_help(runner):
    result = runner.invoke(cli, ["discover", "--help"])
    assert result.exit_code == 0


def test_scan_help(runner):
    result = runner.invoke(cli, ["scan", "--help"])
    assert result.exit_code == 0


# ── interface command ─────────────────────────────────────────────────────────


@patch("cli.main.InterfaceAnalyzer")
def test_interface_command_json(mock_cls, runner):
    mock_status = MagicMock()
    mock_status.to_dict.return_value = {"name": "eth0", "link_state": "up"}
    mock_cls.return_value.analyze.return_value = mock_status

    result = runner.invoke(cli, ["interface", "-i", "eth0", "--json"])
    assert result.exit_code == 0
    assert "eth0" in result.output


# ── vlan command ──────────────────────────────────────────────────────────────


@patch("cli.main.VLANDetector")
def test_vlan_command_json(mock_cls, runner):
    mock_result = MagicMock()
    mock_result.to_dict.return_value = {
        "interface": "eth0",
        "vlan_ids": [10],
        "tagged_count": 1,
        "untagged_count": 0,
        "suspected_port_security": False,
        "frames": [],
    }
    mock_cls.return_value.run.return_value = mock_result

    result = runner.invoke(cli, ["vlan", "-i", "eth0", "--json"])
    assert result.exit_code == 0
    assert "eth0" in result.output


# ── arp command ───────────────────────────────────────────────────────────────


@patch("cli.main.ARPScanner")
def test_arp_command_json(mock_cls, runner):
    mock_result = MagicMock()
    mock_result.to_dict.return_value = {
        "interface": "eth0",
        "target": "10.0.0.0/24",
        "host_count": 0,
        "duration_s": 0.1,
        "hosts": [],
    }
    mock_cls.return_value.run.return_value = mock_result

    result = runner.invoke(cli, ["arp", "-i", "eth0", "--json", "10.0.0.0/24"])
    assert result.exit_code == 0


# ── portsec command ───────────────────────────────────────────────────────────


@patch("cli.main.PortSecDetector")
@patch("cli.main.LLDPParser")
@patch("cli.main.DHCPAnalyzer")
@patch("cli.main.VLANDetector")
def test_portsec_command_json(mock_vlan, mock_dhcp, mock_lldp, mock_ps, runner):
    _mock_module(mock_vlan, {
        "frames": [], "tagged_count": 0, "untagged_count": 0,
        "vlan_ids": [], "suspected_port_security": False
    })
    _mock_module(mock_dhcp, {"dhcp_blocked": False, "interface": "eth0"})
    _mock_module(mock_lldp, {"neighbors": [], "lldp_frames": 0, "cdp_frames": 0})

    ps_result = MagicMock()
    ps_result.suspected = False
    ps_result.confidence.value = "low"
    ps_result.score = 0
    ps_result.reasons = []
    ps_result.to_dict.return_value = {
        "suspected": False, "confidence": "low", "score": 0, "reasons": []
    }

    mock_ps.return_value.evaluate.return_value = ps_result

    # Mock neighbors as a list with len()
    mock_lldp.return_value.run.return_value.neighbors = []

    result = runner.invoke(cli, ["portsec", "-i", "eth0", "--json"])
    assert result.exit_code == 0


def _mock_module(mock_cls, dict_val):
    m = MagicMock()
    m.to_dict.return_value = dict_val
    # For attribute access used in the command
    for k, v in dict_val.items():
        setattr(m, k, v)
    mock_cls.return_value.run.return_value = m
