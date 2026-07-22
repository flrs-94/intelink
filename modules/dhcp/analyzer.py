"""DHCP analyser – Discover / Offer / ACK flow analysis.

Sends a DHCP Discover on *iface* and analyses the resulting Offer/ACK
replies.  Detects DHCP options, timeouts and signs of blocked DHCP.

Typical usage::

    from modules.dhcp.analyzer import DHCPAnalyzer

    result = DHCPAnalyzer(iface="eth0").run(timeout=10)
    print(result.offered_ip, result.server_ip)
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from scapy.arch import get_if_hwaddr
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.sendrecv import AsyncSniffer, sendp

from core.config import DHCP_TIMEOUT
from core.logger import get_logger

log = get_logger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

DHCP_DISCOVER = 1
DHCP_OFFER = 2
DHCP_REQUEST = 3
DHCP_ACK = 5
DHCP_SERVER_PORT = 67
DHCP_CLIENT_PORT = 68


# ── Data classes ──────────────────────────────────────────────────────────────


@dataclass
class DHCPResult:
    """Result of a DHCP Discover probe."""

    interface: str
    offered_ip: Optional[str] = None
    server_ip: Optional[str] = None
    subnet_mask: Optional[str] = None
    gateway: Optional[str] = None
    dns_servers: List[str] = field(default_factory=list)
    lease_time: Optional[int] = None
    options: Dict[str, object] = field(default_factory=dict)
    dhcp_blocked: bool = False
    offer_received: bool = False
    ack_received: bool = False
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "interface": self.interface,
            "offered_ip": self.offered_ip,
            "server_ip": self.server_ip,
            "subnet_mask": self.subnet_mask,
            "gateway": self.gateway,
            "dns_servers": self.dns_servers,
            "lease_time": self.lease_time,
            "options": {str(k): str(v) for k, v in self.options.items()},
            "dhcp_blocked": self.dhcp_blocked,
            "offer_received": self.offer_received,
            "ack_received": self.ack_received,
            "duration_s": round(self.duration_s, 3),
        }


# ── Analyser ──────────────────────────────────────────────────────────────────


class DHCPAnalyzer:
    """Send DHCP Discover and capture Offer/ACK.

    Parameters
    ----------
    iface:
        Network interface to use.
    """

    def __init__(self, iface: str) -> None:
        self.iface = iface
        self._xid = random.randint(1, 0xFFFFFFFF)

    # ── Packet builders ───────────────────────────────────────────────────────

    def _build_discover(self, mac: str) -> Ether:
        return (
            Ether(dst="ff:ff:ff:ff:ff:ff", src=mac)
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=DHCP_CLIENT_PORT, dport=DHCP_SERVER_PORT)
            / BOOTP(chaddr=bytes.fromhex(mac.replace(":", "")), xid=self._xid)
            / DHCP(options=[("message-type", DHCP_DISCOVER), "end"])
        )

    # ── Option parser ─────────────────────────────────────────────────────────

    @staticmethod
    def _parse_options(pkt) -> Dict[str, object]:
        opts: Dict[str, object] = {}
        if not pkt.haslayer(DHCP):
            return opts
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and len(opt) >= 2:
                opts[str(opt[0])] = opt[1]
        return opts

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self, timeout: float = DHCP_TIMEOUT) -> DHCPResult:
        """Perform DHCP Discover and return a :class:`DHCPResult`.

        Parameters
        ----------
        timeout:
            Maximum time to wait for Offer/ACK in seconds.
        """
        result = DHCPResult(interface=self.iface)
        mac = get_if_hwaddr(self.iface)
        log.info("DHCP Discover on %s (MAC %s)", self.iface, mac)

        # Start sniffer *before* sending so we don't miss fast replies
        sniffer = AsyncSniffer(
            iface=self.iface,
            filter=f"udp and (port {DHCP_CLIENT_PORT} or port {DHCP_SERVER_PORT})",
            store=True,
        )
        sniffer.start()
        t0 = time.time()

        discover_pkt = self._build_discover(mac)
        sendp(discover_pkt, iface=self.iface, verbose=False)
        log.debug("DHCP Discover sent (xid=0x%08x)", self._xid)

        # Wait for Offer / ACK
        deadline = t0 + timeout
        while time.time() < deadline:
            time.sleep(0.2)
            for pkt in sniffer.results:
                if not pkt.haslayer(BOOTP):
                    continue
                bootp = pkt[BOOTP]
                if bootp.xid != self._xid:
                    continue
                opts = self._parse_options(pkt)
                msg_type = opts.get("message-type")
                if msg_type == DHCP_OFFER and not result.offer_received:
                    result.offer_received = True
                    result.offered_ip = bootp.yiaddr
                    result.server_ip = bootp.siaddr or opts.get("server_id")
                    result.subnet_mask = opts.get("subnet_mask")
                    result.gateway = opts.get("router")
                    dns_raw = opts.get("name_server")
                    if dns_raw:
                        result.dns_servers = (
                            list(dns_raw) if not isinstance(dns_raw, str) else [dns_raw]
                        )
                    result.lease_time = opts.get("lease_time")
                    result.options = opts
                    log.info("DHCP Offer received: %s from %s", result.offered_ip, result.server_ip)

                elif msg_type == DHCP_ACK and not result.ack_received:
                    result.ack_received = True
                    log.info("DHCP ACK received")

            # Exit as soon as we have the offer (ACK may follow in a subsequent packet)
            if result.offer_received:
                break

        sniffer.stop()
        result.duration_s = time.time() - t0

        if not result.offer_received:
            result.dhcp_blocked = True
            log.warning("No DHCP Offer received – DHCP may be blocked on this port")

        return result
