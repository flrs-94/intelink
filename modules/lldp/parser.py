"""LLDP / CDP parser – link-layer discovery frame analysis.

Captures and parses LLDP (802.1AB) and Cisco CDP frames to extract:

* Switch model / system name
* Port description
* VLAN assignment
* Management address

Typical usage::

    from modules.lldp.parser import LLDPParser

    result = LLDPParser(iface="eth0").run(timeout=30)
    for n in result.neighbors:
        print(n.system_name, n.port_id)
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from typing import List, Optional

from scapy.layers.l2 import Ether
from scapy.sendrecv import AsyncSniffer

from core.config import CDP_SNAP_OUI, LLDP_ETHER_TYPE, LLDP_TIMEOUT
from core.logger import get_logger

log = get_logger(__name__)

# ── LLDP TLV types ────────────────────────────────────────────────────────────

TLV_CHASSIS_ID = 1
TLV_PORT_ID = 2
TLV_TTL = 3
TLV_PORT_DESC = 4
TLV_SYSTEM_NAME = 5
TLV_SYSTEM_DESC = 6
TLV_SYSTEM_CAPS = 7
TLV_MGMT_ADDR = 8
TLV_ORG_SPECIFIC = 127

# IEEE 802.1 OUI for VLAN sub-type
IEEE_802_1_OUI = b"\x00\x80\xc2"
IEEE_802_1_VLAN_SUBTYPE = 0x03


# ── Data classes ──────────────────────────────────────────────────────────────


@dataclass
class LLDPNeighbor:
    """Information extracted from a single LLDP or CDP frame."""

    chassis_id: Optional[str] = None
    port_id: Optional[str] = None
    ttl: Optional[int] = None
    port_desc: Optional[str] = None
    system_name: Optional[str] = None
    system_desc: Optional[str] = None
    mgmt_address: Optional[str] = None
    vlan_id: Optional[int] = None
    protocol: str = "LLDP"  # or "CDP"
    raw_tlvs: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "protocol": self.protocol,
            "chassis_id": self.chassis_id,
            "port_id": self.port_id,
            "ttl": self.ttl,
            "port_desc": self.port_desc,
            "system_name": self.system_name,
            "system_desc": self.system_desc,
            "mgmt_address": self.mgmt_address,
            "vlan_id": self.vlan_id,
        }


@dataclass
class LLDPResult:
    """Aggregate result of an LLDP/CDP capture run."""

    interface: str
    neighbors: List[LLDPNeighbor] = field(default_factory=list)
    lldp_frames: int = 0
    cdp_frames: int = 0

    def to_dict(self) -> dict:
        return {
            "interface": self.interface,
            "lldp_frames": self.lldp_frames,
            "cdp_frames": self.cdp_frames,
            "neighbors": [n.to_dict() for n in self.neighbors],
        }


# ── Parser ────────────────────────────────────────────────────────────────────


class LLDPParser:
    """Capture and parse LLDP / CDP frames.

    Parameters
    ----------
    iface:
        Network interface to capture on.
    """

    def __init__(self, iface: str) -> None:
        self.iface = iface

    # ── LLDP ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_lldp(payload: bytes) -> LLDPNeighbor:
        """Parse raw LLDP PDU bytes into an :class:`LLDPNeighbor`."""
        neighbor = LLDPNeighbor(protocol="LLDP")
        pos = 0
        while pos + 2 <= len(payload):
            header = struct.unpack(">H", payload[pos : pos + 2])[0]
            tlv_type = (header >> 9) & 0x7F
            tlv_len = header & 0x01FF
            pos += 2
            if tlv_type == 0:  # End of LLDPDU
                break
            value = payload[pos : pos + tlv_len]
            pos += tlv_len

            if tlv_type == TLV_CHASSIS_ID and tlv_len > 1:
                neighbor.chassis_id = _decode_id(value[1:])
            elif tlv_type == TLV_PORT_ID and tlv_len > 1:
                neighbor.port_id = _decode_id(value[1:])
            elif tlv_type == TLV_TTL and tlv_len == 2:
                neighbor.ttl = struct.unpack(">H", value)[0]
            elif tlv_type == TLV_PORT_DESC:
                neighbor.port_desc = value.decode("utf-8", errors="replace")
            elif tlv_type == TLV_SYSTEM_NAME:
                neighbor.system_name = value.decode("utf-8", errors="replace")
            elif tlv_type == TLV_SYSTEM_DESC:
                neighbor.system_desc = value.decode("utf-8", errors="replace")
            elif tlv_type == TLV_MGMT_ADDR and tlv_len >= 5:
                addr_len = value[0]
                addr_subtype = value[1]
                addr_bytes = value[2 : 2 + addr_len - 1]
                if addr_subtype == 1 and len(addr_bytes) == 4:
                    import socket
                    neighbor.mgmt_address = socket.inet_ntoa(addr_bytes)
            elif tlv_type == TLV_ORG_SPECIFIC and tlv_len >= 4:
                oui = value[:3]
                subtype = value[3]
                if oui == IEEE_802_1_OUI and subtype == IEEE_802_1_VLAN_SUBTYPE and tlv_len >= 6:
                    neighbor.vlan_id = struct.unpack(">H", value[4:6])[0]

        return neighbor

    @staticmethod
    def _is_lldp(pkt) -> bool:
        return pkt.haslayer(Ether) and pkt[Ether].type == LLDP_ETHER_TYPE

    @staticmethod
    def _is_cdp(pkt) -> bool:
        """Detect CDP inside a SNAP-encapsulated LLC frame."""
        if not pkt.haslayer(Ether):
            return False
        raw = bytes(pkt[Ether].payload)
        # CDP: LLC (AA AA 03) + SNAP OUI (00 00 0c) + PID (20 00)
        if len(raw) >= 8 and raw[:3] == b"\xaa\xaa\x03" and raw[3:6] == CDP_SNAP_OUI:
            return True
        return False

    @staticmethod
    def _parse_cdp(raw: bytes) -> LLDPNeighbor:
        """Parse raw CDP TLV bytes (after LLC+SNAP header)."""
        neighbor = LLDPNeighbor(protocol="CDP")
        # Skip LLC (3) + OUI (3) + PID (2) + CDP version (1) + TTL (1) + checksum (2)
        pos = 12
        while pos + 4 <= len(raw):
            tlv_type, tlv_len = struct.unpack(">HH", raw[pos : pos + 4])
            pos += 4
            if tlv_len < 4:
                break
            value = raw[pos : pos + tlv_len - 4]
            pos += tlv_len - 4
            if tlv_type == 0x0001:
                neighbor.system_name = value.decode("utf-8", errors="replace")
            elif tlv_type == 0x0003:
                neighbor.port_id = value.decode("utf-8", errors="replace")
            elif tlv_type == 0x0005:
                neighbor.system_desc = value.decode("utf-8", errors="replace")
        return neighbor

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self, timeout: float = LLDP_TIMEOUT) -> LLDPResult:
        """Capture LLDP/CDP frames and return a :class:`LLDPResult`.

        Parameters
        ----------
        timeout:
            Capture duration in seconds.
        """
        result = LLDPResult(interface=self.iface)
        log.info("Starting LLDP/CDP capture on %s for %.1fs", self.iface, timeout)

        sniffer = AsyncSniffer(iface=self.iface, store=True)
        sniffer.start()
        time.sleep(timeout)
        sniffer.stop()

        seen_chassis: set = set()

        for pkt in sniffer.results:
            if self._is_lldp(pkt):
                result.lldp_frames += 1
                payload = bytes(pkt[Ether].payload)
                neighbor = self._parse_lldp(payload)
                key = neighbor.chassis_id or f"lldp_{result.lldp_frames}"
                if key not in seen_chassis:
                    seen_chassis.add(key)
                    result.neighbors.append(neighbor)
                    log.debug("LLDP neighbor: %s / %s", neighbor.system_name, neighbor.port_id)

            elif self._is_cdp(pkt):
                result.cdp_frames += 1
                raw = bytes(pkt[Ether].payload)
                neighbor = self._parse_cdp(raw)
                key = neighbor.system_name or f"cdp_{result.cdp_frames}"
                if key not in seen_chassis:
                    seen_chassis.add(key)
                    result.neighbors.append(neighbor)
                    log.debug("CDP neighbor: %s / %s", neighbor.system_name, neighbor.port_id)

        log.info(
            "LLDP/CDP capture done: %d LLDP, %d CDP frames, %d unique neighbors",
            result.lldp_frames,
            result.cdp_frames,
            len(result.neighbors),
        )
        return result


# ── Helpers ───────────────────────────────────────────────────────────────────


def _decode_id(data: bytes) -> str:
    """Try to decode a chassis/port ID as a MAC or UTF-8 string."""
    if len(data) == 6:
        return ":".join(f"{b:02x}" for b in data)
    return data.decode("utf-8", errors="replace")
