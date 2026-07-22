"""Interface status analyser – reads link state, speed, duplex and counters.

Uses ``/sys/class/net`` and ``pyroute2`` to collect interface information
without requiring extra tools like ``ethtool`` (though ethtool is used as an
optional fallback for autonegotiation info).

Typical usage::

    from modules.interface.analyzer import InterfaceAnalyzer

    result = InterfaceAnalyzer().analyze(iface="eth0")
    print(result.speed_mbps, result.duplex, result.link_state)
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from typing import Dict, Optional

from core.logger import get_logger

log = get_logger(__name__)

_SYS_NET = "/sys/class/net"


# ── Data class ────────────────────────────────────────────────────────────────


@dataclass
class InterfaceStatus:
    """Status information for a single network interface."""

    name: str
    link_state: str = "unknown"       # "up" | "down" | "unknown"
    carrier: bool = False             # physical link detected
    speed_mbps: Optional[int] = None  # None when unknown
    duplex: Optional[str] = None      # "full" | "half" | None
    autoneg: Optional[bool] = None    # None when unknown
    mtu: Optional[int] = None
    mac_address: Optional[str] = None
    rx_bytes: Optional[int] = None
    tx_bytes: Optional[int] = None
    rx_errors: Optional[int] = None
    tx_errors: Optional[int] = None
    rx_dropped: Optional[int] = None
    tx_dropped: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "link_state": self.link_state,
            "carrier": self.carrier,
            "speed_mbps": self.speed_mbps,
            "duplex": self.duplex,
            "autoneg": self.autoneg,
            "mtu": self.mtu,
            "mac_address": self.mac_address,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "rx_errors": self.rx_errors,
            "tx_errors": self.tx_errors,
            "rx_dropped": self.rx_dropped,
            "tx_dropped": self.tx_dropped,
        }


# ── Helpers ───────────────────────────────────────────────────────────────────


def _read_sysfs(iface: str, filename: str) -> Optional[str]:
    """Read a single value from ``/sys/class/net/<iface>/<filename>``."""
    path = os.path.join(_SYS_NET, iface, filename)
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def _read_int(iface: str, filename: str) -> Optional[int]:
    val = _read_sysfs(iface, filename)
    if val is None:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def _ethtool_info(iface: str) -> Dict[str, str]:
    """Run ethtool and return a key→value dict (best-effort)."""
    info: Dict[str, str] = {}
    try:
        out = subprocess.check_output(
            ["ethtool", iface],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode(errors="replace")
        for line in out.splitlines():
            if ":" in line:
                key, _, val = line.partition(":")
                info[key.strip().lower()] = val.strip()
    except Exception:
        pass
    return info


# ── Analyser ──────────────────────────────────────────────────────────────────


class InterfaceAnalyzer:
    """Read interface status from sysfs and optionally ethtool."""

    @staticmethod
    def list_interfaces() -> list[str]:
        """Return names of all network interfaces available on this host."""
        try:
            return [
                entry
                for entry in os.listdir(_SYS_NET)
                if os.path.isdir(os.path.join(_SYS_NET, entry))
            ]
        except OSError:
            return []

    def analyze(self, iface: str) -> InterfaceStatus:
        """Return an :class:`InterfaceStatus` for *iface*.

        Parameters
        ----------
        iface:
            Interface name, e.g. ``"eth0"``.
        """
        status = InterfaceStatus(name=iface)

        operstate = _read_sysfs(iface, "operstate") or "unknown"
        status.link_state = operstate.lower()

        carrier_val = _read_int(iface, "carrier")
        status.carrier = bool(carrier_val) if carrier_val is not None else False

        status.speed_mbps = _read_int(iface, "speed")
        duplex_raw = _read_sysfs(iface, "duplex")
        status.duplex = duplex_raw.lower() if duplex_raw else None

        status.mtu = _read_int(iface, "mtu")
        status.mac_address = _read_sysfs(iface, "address")

        # RX/TX statistics
        status.rx_bytes = _read_int(iface, "statistics/rx_bytes")
        status.tx_bytes = _read_int(iface, "statistics/tx_bytes")
        status.rx_errors = _read_int(iface, "statistics/rx_errors")
        status.tx_errors = _read_int(iface, "statistics/tx_errors")
        status.rx_dropped = _read_int(iface, "statistics/rx_dropped")
        status.tx_dropped = _read_int(iface, "statistics/tx_dropped")

        # Autoneg via ethtool (best-effort)
        ethtool = _ethtool_info(iface)
        if "auto-negotiation" in ethtool:
            status.autoneg = ethtool["auto-negotiation"].lower() == "on"

        log.debug(
            "Interface %s: state=%s carrier=%s speed=%s duplex=%s",
            iface,
            status.link_state,
            status.carrier,
            status.speed_mbps,
            status.duplex,
        )
        return status
