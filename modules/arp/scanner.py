"""ARP scanner – Layer-2 host discovery without prior IP knowledge.

Sends ARP-Who-Has requests to a target range and collects replies.
Also performs optional OUI (MAC vendor) lookups via the macvendors.com API.

Typical usage::

    from modules.arp.scanner import ARPScanner

    result = ARPScanner(iface="eth0").run(target="192.168.1.0/24")
    for host in result.hosts:
        print(host.ip, host.mac, host.vendor)
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import List, Optional

import requests
from scapy.layers.inet import IP
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

from core.config import ARP_RETRY, ARP_TIMEOUT, OUI_API_URL, OUI_REQUEST_TIMEOUT
from core.logger import get_logger

log = get_logger(__name__)


# ── Data classes ──────────────────────────────────────────────────────────────


@dataclass
class ARPHost:
    """A single host discovered via ARP."""

    ip: str
    mac: str
    vendor: Optional[str] = None

    def to_dict(self) -> dict:
        return {"ip": self.ip, "mac": self.mac, "vendor": self.vendor}


@dataclass
class ARPResult:
    """Result of an ARP scan."""

    interface: str
    target: str
    hosts: List[ARPHost] = field(default_factory=list)
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "interface": self.interface,
            "target": self.target,
            "host_count": len(self.hosts),
            "duration_s": round(self.duration_s, 3),
            "hosts": [h.to_dict() for h in self.hosts],
        }


# ── OUI lookup ────────────────────────────────────────────────────────────────


def lookup_vendor(mac: str) -> Optional[str]:
    """Query macvendors.com for the vendor of *mac*.

    Returns ``None`` on any error or if the API is unreachable.
    """
    try:
        resp = requests.get(
            f"{OUI_API_URL}{mac}",
            timeout=OUI_REQUEST_TIMEOUT,
        )
        if resp.status_code == 200:
            return resp.text.strip()
    except Exception:
        pass
    return None


# ── Scanner ───────────────────────────────────────────────────────────────────


class ARPScanner:
    """Send ARP requests and collect replies.

    Parameters
    ----------
    iface:
        Network interface to use.
    vendor_lookup:
        When ``True``, query macvendors.com for each discovered MAC.
    """

    def __init__(self, iface: str, vendor_lookup: bool = True) -> None:
        self.iface = iface
        self.vendor_lookup = vendor_lookup

    def run(self, target: str, timeout: float = ARP_TIMEOUT, retry: int = ARP_RETRY) -> ARPResult:
        """Perform an ARP scan of *target* and return an :class:`ARPResult`.

        Parameters
        ----------
        target:
            CIDR notation target range, e.g. ``"192.168.1.0/24"``.
        timeout:
            Per-packet reply timeout in seconds.
        retry:
            Number of retransmissions per packet.
        """
        result = ARPResult(interface=self.iface, target=target)
        log.info("ARP scan on %s: %s (timeout=%.1fs, retry=%d)", self.iface, target, timeout, retry)

        t0 = time.time()
        probe = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)

        answered, _ = srp(
            probe,
            iface=self.iface,
            timeout=timeout,
            retry=retry,
            verbose=False,
        )
        result.duration_s = time.time() - t0

        for sent, received in answered:
            mac = received[ARP].hwsrc
            ip = received[ARP].psrc
            vendor: Optional[str] = None
            if self.vendor_lookup:
                vendor = lookup_vendor(mac)
            host = ARPHost(ip=ip, mac=mac, vendor=vendor)
            result.hosts.append(host)
            log.debug("ARP reply: %s → %s (%s)", ip, mac, vendor or "unknown")

        log.info("ARP scan complete: %d hosts in %.2fs", len(result.hosts), result.duration_s)
        return result
