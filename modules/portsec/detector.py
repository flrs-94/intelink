"""Port security detector – heuristic analysis of port-security indicators.

Combines evidence from VLAN, DHCP, LLDP and ARP modules to assess the
probability that port-security is active on the connected switch port.

Typical usage::

    from modules.portsec.detector import PortSecDetector, PortSecEvidence

    evidence = PortSecEvidence(
        no_arp_replies=True,
        no_dhcp_response=True,
        lldp_present=True,
        frames_dropped=True,
    )
    result = PortSecDetector().evaluate(evidence)
    print(result.suspected, result.confidence, result.reasons)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List


# ── Evidence container ────────────────────────────────────────────────────────


@dataclass
class PortSecEvidence:
    """All observable signals that feed into the port-security heuristic."""

    no_arp_replies: bool = False
    """No ARP replies received during scan."""

    no_dhcp_response: bool = False
    """DHCP Discover sent but no Offer received."""

    lldp_present: bool = False
    """LLDP frames received (switch is alive, link is up)."""

    frames_dropped: bool = False
    """Tagged/untagged frame ratio suggests frames are being dropped."""

    total_frames_captured: int = 0
    """Total frames seen during VLAN capture."""

    arp_hosts_found: int = 0
    """Hosts discovered during ARP scan."""


# ── Confidence enum ───────────────────────────────────────────────────────────


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# ── Result ────────────────────────────────────────────────────────────────────


@dataclass
class PortSecResult:
    """Outcome of the port-security heuristic."""

    suspected: bool
    confidence: Confidence
    score: int
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "suspected": self.suspected,
            "confidence": self.confidence.value,
            "score": self.score,
            "reasons": self.reasons,
        }


# ── Detector ──────────────────────────────────────────────────────────────────

_THRESHOLD_SUSPECTED = 2
_THRESHOLD_HIGH_CONFIDENCE = 4


class PortSecDetector:
    """Evaluate port-security likelihood from observed evidence.

    Each observable indicator contributes a score.  The final score is mapped
    to a :class:`Confidence` level and a ``suspected`` flag.

    Scoring table
    -------------
    * LLDP frames present *and* no ARP/DHCP responses: +3
    * No DHCP response: +2
    * No ARP replies: +2
    * Very few frames captured (< 5 total): +1
    * Frames-dropped heuristic: +1
    """

    def evaluate(self, evidence: PortSecEvidence) -> PortSecResult:
        """Return a :class:`PortSecResult` for the given *evidence*."""
        score = 0
        reasons: List[str] = []

        if evidence.lldp_present and evidence.no_arp_replies and evidence.no_dhcp_response:
            score += 3
            reasons.append(
                "LLDP frames received but ARP and DHCP are silent "
                "(switch alive, traffic filtered)"
            )

        if evidence.no_dhcp_response:
            score += 2
            reasons.append("No DHCP Offer – DHCP may be blocked")

        if evidence.no_arp_replies:
            score += 2
            reasons.append("No ARP replies – ARP may be filtered")

        if evidence.total_frames_captured < 5:
            score += 1
            reasons.append(f"Very few frames captured ({evidence.total_frames_captured})")

        if evidence.frames_dropped:
            score += 1
            reasons.append("Frame-drop heuristic triggered")

        suspected = score >= _THRESHOLD_SUSPECTED

        if score >= _THRESHOLD_HIGH_CONFIDENCE:
            confidence = Confidence.HIGH
        elif score >= _THRESHOLD_SUSPECTED:
            confidence = Confidence.MEDIUM
        else:
            confidence = Confidence.LOW

        return PortSecResult(
            suspected=suspected,
            confidence=confidence,
            score=score,
            reasons=reasons,
        )
