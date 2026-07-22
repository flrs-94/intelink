"""VLAN detector – 802.1Q / QinQ tag analysis.

Uses Scapy to capture frames on a given interface and identifies:

* Tagged / untagged frames
* VLAN IDs present in traffic
* Potential frame drops caused by port-security (no tagged replies)

Typical usage::

    from modules.vlan.detector import VLANDetector

    results = VLANDetector(iface="eth0").run(timeout=10)
    for r in results.frames:
        print(r.vlan_id, r.tagged)
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import List, Optional

from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer

from core.config import DOT1Q_ETHER_TYPE, QINQ_ETHER_TYPE
from core.logger import get_logger

log = get_logger(__name__)


# ── Data classes ──────────────────────────────────────────────────────────────


@dataclass
class VLANFrame:
    """Metadata extracted from a single captured frame."""

    src_mac: str
    dst_mac: str
    tagged: bool
    vlan_id: Optional[int]
    double_tagged: bool = False
    outer_vlan_id: Optional[int] = None
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "tagged": self.tagged,
            "vlan_id": self.vlan_id,
            "double_tagged": self.double_tagged,
            "outer_vlan_id": self.outer_vlan_id,
            "timestamp": self.timestamp,
        }


@dataclass
class VLANResult:
    """Aggregate result of a VLAN detection run."""

    interface: str
    frames: List[VLANFrame] = field(default_factory=list)
    vlan_ids: List[int] = field(default_factory=list)
    untagged_count: int = 0
    tagged_count: int = 0
    suspected_port_security: bool = False

    def to_dict(self) -> dict:
        return {
            "interface": self.interface,
            "vlan_ids": sorted(set(self.vlan_ids)),
            "untagged_count": self.untagged_count,
            "tagged_count": self.tagged_count,
            "suspected_port_security": self.suspected_port_security,
            "frames": [f.to_dict() for f in self.frames],
        }


# ── Detector ──────────────────────────────────────────────────────────────────


class VLANDetector:
    """Capture and analyse 802.1Q / QinQ frames.

    Parameters
    ----------
    iface:
        Network interface to capture on (e.g. ``"eth0"``).
    """

    def __init__(self, iface: str) -> None:
        self.iface = iface

    # ── Internal helpers ──────────────────────────────────────────────────────

    @staticmethod
    def _parse_frame(pkt: Packet) -> Optional[VLANFrame]:
        """Extract VLAN metadata from a Scapy packet."""
        if not pkt.haslayer(Ether):
            return None

        ether = pkt[Ether]
        src_mac: str = ether.src
        dst_mac: str = ether.dst

        # QinQ (outer tag)
        if ether.type == QINQ_ETHER_TYPE and pkt.haslayer(Dot1Q):
            outer = pkt[Dot1Q]
            inner_vlan: Optional[int] = None
            if outer.payload and hasattr(outer.payload, "vlan"):
                inner_vlan = outer.payload.vlan
            return VLANFrame(
                src_mac=src_mac,
                dst_mac=dst_mac,
                tagged=True,
                vlan_id=inner_vlan,
                double_tagged=True,
                outer_vlan_id=outer.vlan,
            )

        # 802.1Q single tag
        if pkt.haslayer(Dot1Q):
            dot1q = pkt[Dot1Q]
            return VLANFrame(
                src_mac=src_mac,
                dst_mac=dst_mac,
                tagged=True,
                vlan_id=dot1q.vlan,
            )

        # Untagged
        return VLANFrame(
            src_mac=src_mac,
            dst_mac=dst_mac,
            tagged=False,
            vlan_id=None,
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self, timeout: float = 10.0) -> VLANResult:
        """Capture frames and return a :class:`VLANResult`.

        Parameters
        ----------
        timeout:
            Capture duration in seconds.
        """
        result = VLANResult(interface=self.iface)
        log.info("Starting VLAN capture on %s for %.1fs", self.iface, timeout)

        sniffer = AsyncSniffer(iface=self.iface, prn=None, store=True)
        sniffer.start()
        time.sleep(timeout)
        sniffer.stop()

        for pkt in sniffer.results:
            frame = self._parse_frame(pkt)
            if frame is None:
                continue
            result.frames.append(frame)
            if frame.tagged:
                result.tagged_count += 1
                if frame.vlan_id is not None:
                    result.vlan_ids.append(frame.vlan_id)
            else:
                result.untagged_count += 1

        # Heuristic: if we see zero frames at all, port-security may be active
        if len(result.frames) == 0:
            result.suspected_port_security = True
            log.warning("No frames captured – possible port-security lock")

        log.info(
            "VLAN capture complete: %d tagged, %d untagged, VLANs %s",
            result.tagged_count,
            result.untagged_count,
            sorted(set(result.vlan_ids)),
        )
        return result
