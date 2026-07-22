"""Unit tests for modules/portsec/detector.py."""

from __future__ import annotations

import pytest

from modules.portsec.detector import (
    Confidence,
    PortSecDetector,
    PortSecEvidence,
    PortSecResult,
)


# ── PortSecResult tests ───────────────────────────────────────────────────────


def test_portsec_result_to_dict():
    r = PortSecResult(
        suspected=True,
        confidence=Confidence.HIGH,
        score=7,
        reasons=["reason A", "reason B"],
    )
    d = r.to_dict()
    assert d["suspected"] is True
    assert d["confidence"] == "high"
    assert d["score"] == 7
    assert len(d["reasons"]) == 2


# ── PortSecDetector.evaluate tests ───────────────────────────────────────────


def test_evaluate_no_evidence():
    """No indicators → not suspected, low confidence."""
    evidence = PortSecEvidence(total_frames_captured=100)
    result = PortSecDetector().evaluate(evidence)
    assert result.suspected is False
    assert result.confidence == Confidence.LOW
    assert result.score == 0


def test_evaluate_full_evidence():
    """All indicators present → suspected, high confidence."""
    evidence = PortSecEvidence(
        no_arp_replies=True,
        no_dhcp_response=True,
        lldp_present=True,
        frames_dropped=True,
        total_frames_captured=2,
    )
    result = PortSecDetector().evaluate(evidence)
    assert result.suspected is True
    assert result.confidence == Confidence.HIGH
    assert result.score >= 4


def test_evaluate_only_dhcp_blocked():
    """Only DHCP blocked (and normal traffic) → medium confidence (score 2)."""
    evidence = PortSecEvidence(no_dhcp_response=True, total_frames_captured=100)
    result = PortSecDetector().evaluate(evidence)
    assert result.suspected is True
    assert result.confidence == Confidence.MEDIUM
    assert result.score == 2


def test_evaluate_only_arp_no_replies():
    """Only ARP silent → medium confidence (score 2)."""
    evidence = PortSecEvidence(no_arp_replies=True, total_frames_captured=100)
    result = PortSecDetector().evaluate(evidence)
    assert result.suspected is True
    assert result.confidence == Confidence.MEDIUM


def test_evaluate_lldp_with_no_traffic():
    """LLDP present, ARP + DHCP silent → high confidence."""
    evidence = PortSecEvidence(
        no_arp_replies=True,
        no_dhcp_response=True,
        lldp_present=True,
        total_frames_captured=0,
    )
    result = PortSecDetector().evaluate(evidence)
    assert result.suspected is True
    assert result.confidence == Confidence.HIGH


def test_evaluate_reasons_populated():
    evidence = PortSecEvidence(no_dhcp_response=True)
    result = PortSecDetector().evaluate(evidence)
    assert any("DHCP" in r for r in result.reasons)
