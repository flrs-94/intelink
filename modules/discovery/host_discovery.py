"""Host discovery – passive ARP observation and active scanning.

Combines passive ARP sniffing with active ARP probes to enumerate all
reachable hosts on the local Layer-2 segment, even without prior subnet
knowledge.

Typical usage::

    from modules.discovery.host_discovery import HostDiscovery

    result = HostDiscovery(iface="eth0").run()
    for host in result.hosts:
        print(host.ip, host.mac)
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import AsyncSniffer, srp

from core.config import DISCOVERY_TIMEOUT
from core.logger import get_logger
from modules.arp.scanner import ARPHost, lookup_vendor

log = get_logger(__name__)


# ── Data classes ──────────────────────────────────────────────────────────────


@dataclass
class DiscoveryResult:
    """Result of a host discovery run."""

    interface: str
    hosts: List[ARPHost] = field(default_factory=list)
    subnets_inferred: List[str] = field(default_factory=list)
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "interface": self.interface,
            "host_count": len(self.hosts),
            "subnets_inferred": self.subnets_inferred,
            "duration_s": round(self.duration_s, 3),
            "hosts": [h.to_dict() for h in self.hosts],
        }


# ── Discovery ─────────────────────────────────────────────────────────────────


class HostDiscovery:
    """Discover hosts via passive ARP sniffing + optional active ARP probes.

    Parameters
    ----------
    iface:
        Network interface to use.
    vendor_lookup:
        When ``True``, look up vendor names for each discovered MAC.
    """

    def __init__(self, iface: str, vendor_lookup: bool = True) -> None:
        self.iface = iface
        self.vendor_lookup = vendor_lookup

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _passive_sniff(self, timeout: float) -> Dict[str, str]:
        """Sniff ARP traffic passively; return {ip: mac} dict."""
        hosts: Dict[str, str] = {}
        log.debug("Passive ARP sniff on %s for %.1fs", self.iface, timeout)

        sniffer = AsyncSniffer(
            iface=self.iface,
            filter="arp",
            store=True,
        )
        sniffer.start()
        time.sleep(timeout)
        sniffer.stop()

        for pkt in sniffer.results:
            if pkt.haslayer(ARP) and pkt[ARP].op in (1, 2):  # who-has or is-at
                ip = pkt[ARP].psrc
                mac = pkt[ARP].hwsrc
                if ip and mac and ip != "0.0.0.0":
                    hosts[ip] = mac

        log.debug("Passive sniff found %d hosts", len(hosts))
        return hosts

    @staticmethod
    def _infer_subnets(ips: List[str]) -> List[str]:
        """Derive /24 subnets from a list of IP addresses."""
        nets: set = set()
        for ip in ips:
            try:
                net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                nets.add(str(net))
            except ValueError:
                pass
        return sorted(nets)

    def _active_scan(self, subnets: List[str], timeout: float) -> Dict[str, str]:
        """Send ARP probes to *subnets*; return {ip: mac}."""
        hosts: Dict[str, str] = {}
        for subnet in subnets:
            log.debug("Active ARP probe: %s", subnet)
            probe = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
            answered, _ = srp(probe, iface=self.iface, timeout=timeout, verbose=False)
            for _, recv in answered:
                ip = recv[ARP].psrc
                mac = recv[ARP].hwsrc
                hosts[ip] = mac
        return hosts

    # ── Public API ────────────────────────────────────────────────────────────

    def run(
        self,
        passive_timeout: float = DISCOVERY_TIMEOUT,
        active_timeout: float = 3.0,
    ) -> DiscoveryResult:
        """Run discovery and return a :class:`DiscoveryResult`.

        Phase 1: passive ARP sniff for *passive_timeout* seconds.
        Phase 2: infer subnets from observed IPs.
        Phase 3: active ARP scan of inferred subnets.

        Parameters
        ----------
        passive_timeout:
            Duration of the passive sniff phase.
        active_timeout:
            Per-packet timeout for active ARP probes.
        """
        result = DiscoveryResult(interface=self.iface)
        t0 = time.time()

        log.info("Host discovery on %s", self.iface)

        # Phase 1 – passive
        hosts: Dict[str, str] = self._passive_sniff(passive_timeout)

        # Phase 2 – subnet inference
        subnets = self._infer_subnets(list(hosts.keys()))
        result.subnets_inferred = subnets
        log.info("Inferred subnets: %s", subnets)

        # Phase 3 – active scan
        if subnets:
            active_hosts = self._active_scan(subnets, active_timeout)
            hosts.update(active_hosts)

        # Build result
        for ip, mac in sorted(hosts.items()):
            vendor: Optional[str] = None
            if self.vendor_lookup:
                vendor = lookup_vendor(mac)
            result.hosts.append(ARPHost(ip=ip, mac=mac, vendor=vendor))

        result.duration_s = time.time() - t0
        log.info("Discovery complete: %d hosts in %.2fs", len(result.hosts), result.duration_s)
        return result
