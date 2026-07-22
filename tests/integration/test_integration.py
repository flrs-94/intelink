"""Integration tests – verify module interaction without network access.

These tests exercise the full data pipeline (detector → result → CLI output)
using lightweight mocks that avoid actual packet capture.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cli.main import cli
from modules.portsec.detector import PortSecDetector, PortSecEvidence


# ── Port security pipeline ────────────────────────────────────────────────────


def test_portsec_pipeline_no_network():
    """Full evidence → PortSecDetector → result chain works without network."""
    evidence = PortSecEvidence(
        no_arp_replies=True,
        no_dhcp_response=True,
        lldp_present=True,
        frames_dropped=True,
        total_frames_captured=0,
    )
    result = PortSecDetector().evaluate(evidence)
    assert result.suspected is True
    assert result.score > 0
    d = result.to_dict()
    assert isinstance(d["reasons"], list)
    assert len(d["reasons"]) > 0


# ── Scan command with all modules mocked ─────────────────────────────────────


@patch("cli.main.PortSecDetector")
@patch("cli.main.LLDPParser")
@patch("cli.main.DHCPAnalyzer")
@patch("cli.main.VLANDetector")
@patch("cli.main.InterfaceAnalyzer")
def test_scan_integration(mock_iface, mock_vlan, mock_dhcp, mock_lldp, mock_ps):
    """intellink scan --json produces valid JSON output with all sections."""
    import json

    runner = CliRunner()

    # Interface mock
    iface_status = MagicMock()
    iface_status.carrier = True
    iface_status.to_dict.return_value = {"name": "eth0", "link_state": "up", "carrier": True}
    mock_iface.return_value.analyze.return_value = iface_status

    # VLAN mock
    vlan_result = MagicMock()
    vlan_result.suspected_port_security = False
    vlan_result.frames = []
    vlan_result.vlan_ids = [10, 20]
    vlan_result.tagged_count = 5
    vlan_result.untagged_count = 2
    vlan_result.to_dict.return_value = {
        "interface": "eth0", "vlan_ids": [10, 20],
        "tagged_count": 5, "untagged_count": 2,
        "suspected_port_security": False, "frames": []
    }
    mock_vlan.return_value.run.return_value = vlan_result

    # DHCP mock
    dhcp_result = MagicMock()
    dhcp_result.dhcp_blocked = False
    dhcp_result.to_dict.return_value = {
        "interface": "eth0", "offered_ip": "10.0.0.5",
        "dhcp_blocked": False, "offer_received": True, "ack_received": True,
        "duration_s": 0.3
    }
    mock_dhcp.return_value.run.return_value = dhcp_result

    # LLDP mock
    lldp_result = MagicMock()
    lldp_result.neighbors = []
    lldp_result.to_dict.return_value = {
        "interface": "eth0", "lldp_frames": 0, "cdp_frames": 0, "neighbors": []
    }
    mock_lldp.return_value.run.return_value = lldp_result

    # Port-sec mock
    ps_result = MagicMock()
    ps_result.suspected = False
    ps_result.confidence.value = "low"
    ps_result.score = 0
    ps_result.reasons = []
    ps_result.to_dict.return_value = {
        "suspected": False, "confidence": "low", "score": 0, "reasons": []
    }
    mock_ps.return_value.evaluate.return_value = ps_result

    result = runner.invoke(cli, ["scan", "-i", "eth0", "--json"])
    assert result.exit_code == 0

    data = json.loads(result.output)
    assert "interface" in data
    assert "vlan" in data
    assert "dhcp" in data
    assert "lldp" in data
    assert "port_security" in data
    assert data["vlan"]["vlan_ids"] == [10, 20]
