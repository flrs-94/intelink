"""Central configuration for Intellink.

All tuneable constants live here.  Import this module everywhere instead of
scattering magic numbers throughout the code-base.
"""

from __future__ import annotations

import os

# ── Network defaults ──────────────────────────────────────────────────────────

DEFAULT_INTERFACE: str = os.environ.get("INTELLINK_IFACE", "eth0")

# Timeouts (seconds)
DHCP_TIMEOUT: float = float(os.environ.get("INTELLINK_DHCP_TIMEOUT", "10"))
LLDP_TIMEOUT: float = float(os.environ.get("INTELLINK_LLDP_TIMEOUT", "30"))
ARP_TIMEOUT: float = float(os.environ.get("INTELLINK_ARP_TIMEOUT", "3"))
DISCOVERY_TIMEOUT: float = float(os.environ.get("INTELLINK_DISCOVERY_TIMEOUT", "5"))

# ARP scan
ARP_RETRY: int = int(os.environ.get("INTELLINK_ARP_RETRY", "2"))

# OUI lookup
OUI_API_URL: str = "https://api.macvendors.com/"
OUI_REQUEST_TIMEOUT: float = 3.0

# LLDP / CDP Ethernet type
LLDP_ETHER_TYPE: int = 0x88CC
CDP_SNAP_OUI: bytes = b"\x00\x00\x0c"

# VLAN
DOT1Q_ETHER_TYPE: int = 0x8100
QINQ_ETHER_TYPE: int = 0x88A8

# Logging
LOG_LEVEL: str = os.environ.get("INTELLINK_LOG_LEVEL", "INFO")
LOG_FILE: str | None = os.environ.get("INTELLINK_LOG_FILE")
