"""Intellink CLI – entry point for all sub-commands.

Usage::

    intellink [OPTIONS] COMMAND [ARGS]...

    Commands:
      scan       Run all modules and display a full report.
      vlan       Detect 802.1Q VLAN tags on the interface.
      dhcp       Analyse DHCP Discover/Offer/ACK exchange.
      lldp       Capture and parse LLDP/CDP neighbour frames.
      arp        Perform an ARP scan of a target range.
      portsec    Evaluate port-security heuristics.
      interface  Show interface link status and statistics.
      discover   Discover hosts via passive+active ARP.
"""

from __future__ import annotations

import sys
from typing import Optional

import click

from core.config import (
    ARP_TIMEOUT,
    DEFAULT_INTERFACE,
    DHCP_TIMEOUT,
    DISCOVERY_TIMEOUT,
    LLDP_TIMEOUT,
)
from core.logger import get_logger
from core.output import (
    print_error,
    print_info,
    print_json,
    print_section,
    print_success,
    print_table,
    print_warning,
    to_json,
)
from modules.arp.scanner import ARPScanner
from modules.dhcp.analyzer import DHCPAnalyzer
from modules.discovery.host_discovery import HostDiscovery
from modules.interface.analyzer import InterfaceAnalyzer
from modules.lldp.parser import LLDPParser
from modules.portsec.detector import PortSecDetector, PortSecEvidence
from modules.vlan.detector import VLANDetector

log = get_logger("intellink.cli")

# ── Shared options ────────────────────────────────────────────────────────────

_iface_option = click.option(
    "-i",
    "--iface",
    default=DEFAULT_INTERFACE,
    show_default=True,
    help="Network interface to use.",
)

_json_option = click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Output results as JSON.",
)


# ── Root group ────────────────────────────────────────────────────────────────


@click.group()
@click.version_option(package_name="intellink")
def cli() -> None:
    """Intellink – automatic network analysis on LAN cable plug-in."""


# ── scan ──────────────────────────────────────────────────────────────────────


@cli.command()
@_iface_option
@click.option("--timeout", default=10.0, show_default=True, help="Per-module timeout (s).")
@_json_option
def scan(iface: str, timeout: float, as_json: bool) -> None:
    """Run all modules and display a combined report."""
    if not as_json:
        print_section(f"Intellink – Full Scan ({iface})")

    # Interface
    iface_status = InterfaceAnalyzer().analyze(iface)
    if not iface_status.carrier:
        print_error("No carrier detected on %s – is the cable plugged in?" % iface)
        sys.exit(1)

    # VLAN
    vlan_result = VLANDetector(iface).run(timeout=timeout)
    # DHCP
    dhcp_result = DHCPAnalyzer(iface).run(timeout=timeout)
    # LLDP
    lldp_result = LLDPParser(iface).run(timeout=min(timeout, LLDP_TIMEOUT))

    # Port-sec heuristic
    evidence = PortSecEvidence(
        no_arp_replies=False,
        no_dhcp_response=dhcp_result.dhcp_blocked,
        lldp_present=len(lldp_result.neighbors) > 0,
        frames_dropped=vlan_result.suspected_port_security,
        total_frames_captured=len(vlan_result.frames),
    )
    portsec_result = PortSecDetector().evaluate(evidence)

    report = {
        "interface": iface_status.to_dict(),
        "vlan": vlan_result.to_dict(),
        "dhcp": dhcp_result.to_dict(),
        "lldp": lldp_result.to_dict(),
        "port_security": portsec_result.to_dict(),
    }

    if as_json:
        click.echo(to_json(report))
        return

    _print_interface(iface_status)
    _print_vlan(vlan_result)
    _print_dhcp(dhcp_result)
    _print_lldp(lldp_result)
    _print_portsec(portsec_result)


# ── vlan ──────────────────────────────────────────────────────────────────────


@cli.command()
@_iface_option
@click.option("--timeout", default=10.0, show_default=True, help="Capture duration (s).")
@_json_option
def vlan(iface: str, timeout: float, as_json: bool) -> None:
    """Detect 802.1Q VLAN tags on the interface."""
    if not as_json:
        print_section(f"VLAN Detection – {iface}")
    result = VLANDetector(iface).run(timeout=timeout)

    if as_json:
        click.echo(to_json(result.to_dict()))
        return

    _print_vlan(result)


# ── dhcp ──────────────────────────────────────────────────────────────────────


@cli.command()
@_iface_option
@click.option("--timeout", default=DHCP_TIMEOUT, show_default=True, help="DHCP timeout (s).")
@_json_option
def dhcp(iface: str, timeout: float, as_json: bool) -> None:
    """Analyse DHCP Discover/Offer/ACK exchange."""
    if not as_json:
        print_section(f"DHCP Analysis – {iface}")
    result = DHCPAnalyzer(iface).run(timeout=timeout)

    if as_json:
        click.echo(to_json(result.to_dict()))
        return

    _print_dhcp(result)


# ── lldp ──────────────────────────────────────────────────────────────────────


@cli.command()
@_iface_option
@click.option("--timeout", default=LLDP_TIMEOUT, show_default=True, help="Capture duration (s).")
@_json_option
def lldp(iface: str, timeout: float, as_json: bool) -> None:
    """Capture and parse LLDP/CDP neighbour frames."""
    if not as_json:
        print_section(f"LLDP/CDP – {iface}")
    result = LLDPParser(iface).run(timeout=timeout)

    if as_json:
        click.echo(to_json(result.to_dict()))
        return

    _print_lldp(result)


# ── arp ───────────────────────────────────────────────────────────────────────


@cli.command()
@_iface_option
@click.argument("target")
@click.option("--timeout", default=ARP_TIMEOUT, show_default=True, help="Reply timeout (s).")
@_json_option
def arp(iface: str, target: str, timeout: float, as_json: bool) -> None:
    """Perform an ARP scan of TARGET (e.g. 192.168.1.0/24)."""
    if not as_json:
        print_section(f"ARP Scan – {iface} → {target}")
    result = ARPScanner(iface).run(target=target, timeout=timeout)

    if as_json:
        click.echo(to_json(result.to_dict()))
        return

    print_info(f"Scanned {target} in {result.duration_s:.2f}s, found {len(result.hosts)} host(s).")
    if result.hosts:
        print_table(
            "Discovered Hosts",
            ["IP", "MAC", "Vendor"],
            [(h.ip, h.mac, h.vendor or "–") for h in result.hosts],
        )
    else:
        print_warning("No hosts responded.")


# ── portsec ───────────────────────────────────────────────────────────────────


@cli.command()
@_iface_option
@click.option("--timeout", default=10.0, show_default=True, help="Probe timeout (s).")
@_json_option
def portsec(iface: str, timeout: float, as_json: bool) -> None:
    """Evaluate port-security heuristics."""
    if not as_json:
        print_section(f"Port-Security – {iface}")

    vlan_result = VLANDetector(iface).run(timeout=timeout)
    dhcp_result = DHCPAnalyzer(iface).run(timeout=timeout)
    lldp_result = LLDPParser(iface).run(timeout=min(timeout, LLDP_TIMEOUT))

    evidence = PortSecEvidence(
        no_arp_replies=False,
        no_dhcp_response=dhcp_result.dhcp_blocked,
        lldp_present=len(lldp_result.neighbors) > 0,
        frames_dropped=vlan_result.suspected_port_security,
        total_frames_captured=len(vlan_result.frames),
    )
    result = PortSecDetector().evaluate(evidence)

    if as_json:
        click.echo(to_json(result.to_dict()))
        return

    _print_portsec(result)


# ── interface ─────────────────────────────────────────────────────────────────


@cli.command(name="interface")
@_iface_option
@_json_option
def interface_cmd(iface: str, as_json: bool) -> None:
    """Show interface link status and statistics."""
    if not as_json:
        print_section(f"Interface – {iface}")
    result = InterfaceAnalyzer().analyze(iface)

    if as_json:
        click.echo(to_json(result.to_dict()))
        return

    _print_interface(result)


# ── discover ──────────────────────────────────────────────────────────────────


@cli.command()
@_iface_option
@click.option("--passive-timeout", default=DISCOVERY_TIMEOUT, show_default=True, help="Passive sniff duration (s).")
@click.option("--active-timeout", default=3.0, show_default=True, help="Active ARP timeout (s).")
@_json_option
def discover(iface: str, passive_timeout: float, active_timeout: float, as_json: bool) -> None:
    """Discover hosts via passive + active ARP."""
    if not as_json:
        print_section(f"Host Discovery – {iface}")
    result = HostDiscovery(iface).run(
        passive_timeout=passive_timeout,
        active_timeout=active_timeout,
    )

    if as_json:
        click.echo(to_json(result.to_dict()))
        return

    print_info(
        f"Found {len(result.hosts)} host(s) in {result.duration_s:.2f}s. "
        f"Subnets: {result.subnets_inferred or ['none inferred']}"
    )
    if result.hosts:
        print_table(
            "Discovered Hosts",
            ["IP", "MAC", "Vendor"],
            [(h.ip, h.mac, h.vendor or "–") for h in result.hosts],
        )
    else:
        print_warning("No hosts discovered.")


# ── Output helpers (shared between scan and individual commands) ───────────────


def _print_interface(status) -> None:
    from modules.interface.analyzer import InterfaceStatus

    state_style = "green" if status.link_state == "up" else "red"
    print_table(
        "Interface Status",
        ["Property", "Value"],
        [
            ("Name", status.name),
            ("Link State", f"[{state_style}]{status.link_state}[/{state_style}]"),
            ("Carrier", "✔" if status.carrier else "✖"),
            ("Speed", f"{status.speed_mbps} Mbps" if status.speed_mbps else "–"),
            ("Duplex", status.duplex or "–"),
            ("Autoneg", str(status.autoneg) if status.autoneg is not None else "–"),
            ("MTU", str(status.mtu) if status.mtu else "–"),
            ("MAC", status.mac_address or "–"),
            ("RX Errors", str(status.rx_errors) if status.rx_errors is not None else "–"),
            ("TX Errors", str(status.tx_errors) if status.tx_errors is not None else "–"),
        ],
    )


def _print_vlan(result) -> None:
    vlan_ids = sorted(set(result.vlan_ids))
    print_info(
        f"Tagged: {result.tagged_count}  Untagged: {result.untagged_count}  "
        f"VLAN IDs: {vlan_ids or ['none']}"
    )
    if result.suspected_port_security:
        print_warning("No frames captured – possible port-security")


def _print_dhcp(result) -> None:
    if result.dhcp_blocked:
        print_warning("DHCP blocked – no Offer received")
    else:
        print_success(f"DHCP Offer: {result.offered_ip} from {result.server_ip}")
        print_table(
            "DHCP Details",
            ["Option", "Value"],
            [
                ("Offered IP", result.offered_ip or "–"),
                ("Server IP", result.server_ip or "–"),
                ("Subnet Mask", result.subnet_mask or "–"),
                ("Gateway", result.gateway or "–"),
                ("DNS", ", ".join(result.dns_servers) or "–"),
                ("Lease Time", f"{result.lease_time}s" if result.lease_time else "–"),
                ("ACK", "✔" if result.ack_received else "pending"),
                ("Duration", f"{result.duration_s:.2f}s"),
            ],
        )


def _print_lldp(result) -> None:
    if not result.neighbors:
        print_warning("No LLDP/CDP neighbours found.")
        return
    print_success(f"Found {len(result.neighbors)} neighbour(s).")
    print_table(
        "LLDP/CDP Neighbours",
        ["Proto", "System Name", "Port", "VLAN", "Mgmt Addr"],
        [
            (
                n.protocol,
                n.system_name or "–",
                n.port_id or "–",
                str(n.vlan_id) if n.vlan_id else "–",
                n.mgmt_address or "–",
            )
            for n in result.neighbors
        ],
    )


def _print_portsec(result) -> None:
    if result.suspected:
        print_warning(
            f"Port-security [bold red]SUSPECTED[/bold red] "
            f"(confidence: {result.confidence.value}, score: {result.score})"
        )
        for reason in result.reasons:
            print_warning(f"  • {reason}")
    else:
        print_success("No port-security indicators detected.")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    cli()
