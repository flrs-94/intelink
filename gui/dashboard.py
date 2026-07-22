"""Intellink GTK Dashboard – optional GUI module.

Requires ``PyGObject`` (``python3-gi``) and GTK 4 / 3.

Launch with::

    python -m gui.dashboard

Or via the CLI helper (not wired to the main ``intellink`` entry point by
default – install the ``[gui]`` extra to pull in ``PyGObject``)::

    intellink-gui

Architecture
------------
The dashboard is a single :class:`IntelinkWindow` that contains:

* **Interface** tab – link state, speed, duplex
* **VLAN** tab – detected VLAN IDs and frame counts
* **DHCP** tab – offered IP, server, options
* **LLDP** tab – neighbour table
* **Port Security** tab – heuristic result with confidence bar
* **Discovery** tab – scrollable host list

All network operations run in background threads so the UI stays responsive.
"""

from __future__ import annotations

import threading
from typing import Callable

try:
    import gi

    gi.require_version("Gtk", "3.0")
    from gi.repository import GLib, Gtk
except ImportError as exc:
    raise ImportError(
        "PyGObject is required for the GUI module.  "
        "Install it with: sudo apt install python3-gi python3-gi-cairo gir1.2-gtk-3.0"
    ) from exc

from core.config import DEFAULT_INTERFACE
from core.logger import get_logger

log = get_logger(__name__)


# ── Worker thread helper ──────────────────────────────────────────────────────


def _run_in_thread(fn: Callable, callback: Callable) -> None:
    """Run *fn* in a daemon thread; schedule *callback(result)* on the GTK main loop."""

    def _worker() -> None:
        try:
            result = fn()
        except Exception as exc:
            log.exception("Background task failed: %s", exc)
            result = None
        GLib.idle_add(callback, result)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()


# ── Main window ───────────────────────────────────────────────────────────────


class IntelinkWindow(Gtk.Window):
    """Main application window."""

    def __init__(self, iface: str = DEFAULT_INTERFACE) -> None:
        super().__init__(title=f"Intellink – {iface}")
        self.iface = iface
        self.set_default_size(900, 600)
        self.connect("destroy", Gtk.main_quit)

        # ── Layout ────────────────────────────────────────────────────────────
        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        vbox.set_margin_top(8)
        vbox.set_margin_bottom(8)
        vbox.set_margin_start(8)
        vbox.set_margin_end(8)
        self.add(vbox)

        # Toolbar
        toolbar = self._build_toolbar()
        vbox.pack_start(toolbar, False, False, 0)

        # Notebook
        self.notebook = Gtk.Notebook()
        vbox.pack_start(self.notebook, True, True, 0)

        self._status_label = Gtk.Label(label="Ready")
        self._status_label.set_xalign(0)
        vbox.pack_start(self._status_label, False, False, 0)

        # ── Tabs ──────────────────────────────────────────────────────────────
        self._interface_tv = self._add_kv_tab("Interface")
        self._vlan_tv = self._add_kv_tab("VLAN")
        self._dhcp_tv = self._add_kv_tab("DHCP")
        self._lldp_tv = self._add_kv_tab("LLDP/CDP")
        self._portsec_tv = self._add_kv_tab("Port Security")
        self._discovery_tv = self._add_host_tab("Discovery")

        self.show_all()

    # ── Toolbar ───────────────────────────────────────────────────────────────

    def _build_toolbar(self) -> Gtk.Box:
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)

        self._iface_entry = Gtk.Entry()
        self._iface_entry.set_text(self.iface)
        self._iface_entry.set_width_chars(12)
        box.pack_start(self._iface_entry, False, False, 0)

        scan_btn = Gtk.Button(label="▶ Scan All")
        scan_btn.connect("clicked", self._on_scan_all)
        box.pack_start(scan_btn, False, False, 0)

        return box

    # ── Tab builders ──────────────────────────────────────────────────────────

    def _add_kv_tab(self, label: str) -> Gtk.TreeView:
        """Create a two-column (Key / Value) tab and return its TreeView."""
        store = Gtk.ListStore(str, str)
        tv = Gtk.TreeView(model=store)
        tv.append_column(
            Gtk.TreeViewColumn("Property", Gtk.CellRendererText(), text=0)
        )
        tv.append_column(
            Gtk.TreeViewColumn("Value", Gtk.CellRendererText(), text=1)
        )
        scroll = Gtk.ScrolledWindow()
        scroll.add(tv)
        self.notebook.append_page(scroll, Gtk.Label(label=label))
        return tv

    def _add_host_tab(self, label: str) -> Gtk.TreeView:
        """Create a three-column (IP / MAC / Vendor) tab and return its TreeView."""
        store = Gtk.ListStore(str, str, str)
        tv = Gtk.TreeView(model=store)
        for i, col in enumerate(["IP", "MAC", "Vendor"]):
            tv.append_column(
                Gtk.TreeViewColumn(col, Gtk.CellRendererText(), text=i)
            )
        scroll = Gtk.ScrolledWindow()
        scroll.add(tv)
        self.notebook.append_page(scroll, Gtk.Label(label=label))
        return tv

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _populate_kv(tv: Gtk.TreeView, rows: list[tuple[str, str]]) -> None:
        store: Gtk.ListStore = tv.get_model()
        store.clear()
        for key, val in rows:
            store.append([key, val])

    @staticmethod
    def _populate_hosts(tv: Gtk.TreeView, hosts: list) -> None:
        store: Gtk.ListStore = tv.get_model()
        store.clear()
        for h in hosts:
            store.append([h.ip, h.mac, h.vendor or "–"])

    def _set_status(self, msg: str) -> None:
        self._status_label.set_text(msg)

    def _current_iface(self) -> str:
        return self._iface_entry.get_text().strip() or DEFAULT_INTERFACE

    # ── Scan all ──────────────────────────────────────────────────────────────

    def _on_scan_all(self, _btn) -> None:
        iface = self._current_iface()
        self._set_status(f"Scanning {iface}…")
        _run_in_thread(
            lambda: self._do_scan(iface),
            self._on_scan_done,
        )

    def _do_scan(self, iface: str) -> dict:
        from modules.dhcp.analyzer import DHCPAnalyzer
        from modules.discovery.host_discovery import HostDiscovery
        from modules.interface.analyzer import InterfaceAnalyzer
        from modules.lldp.parser import LLDPParser
        from modules.portsec.detector import PortSecDetector, PortSecEvidence
        from modules.vlan.detector import VLANDetector

        iface_status = InterfaceAnalyzer().analyze(iface)
        vlan_result = VLANDetector(iface).run(timeout=10)
        dhcp_result = DHCPAnalyzer(iface).run(timeout=10)
        lldp_result = LLDPParser(iface).run(timeout=10)
        disc_result = HostDiscovery(iface).run()

        evidence = PortSecEvidence(
            no_dhcp_response=dhcp_result.dhcp_blocked,
            lldp_present=len(lldp_result.neighbors) > 0,
            frames_dropped=vlan_result.suspected_port_security,
            total_frames_captured=len(vlan_result.frames),
        )
        ps_result = PortSecDetector().evaluate(evidence)

        return {
            "iface": iface_status,
            "vlan": vlan_result,
            "dhcp": dhcp_result,
            "lldp": lldp_result,
            "portsec": ps_result,
            "discovery": disc_result,
        }

    def _on_scan_done(self, data: dict | None) -> None:
        if data is None:
            self._set_status("Scan failed – check logs")
            return

        iface = data["iface"]
        vlan = data["vlan"]
        dhcp = data["dhcp"]
        lldp = data["lldp"]
        ps = data["portsec"]
        disc = data["discovery"]

        self._populate_kv(
            self._interface_tv,
            [
                ("Name", iface.name),
                ("Link State", iface.link_state),
                ("Carrier", str(iface.carrier)),
                ("Speed (Mbps)", str(iface.speed_mbps or "–")),
                ("Duplex", iface.duplex or "–"),
                ("MAC", iface.mac_address or "–"),
                ("MTU", str(iface.mtu or "–")),
            ],
        )

        self._populate_kv(
            self._vlan_tv,
            [
                ("Tagged Frames", str(vlan.tagged_count)),
                ("Untagged Frames", str(vlan.untagged_count)),
                ("VLAN IDs", str(sorted(set(vlan.vlan_ids)))),
                ("Port-Security?", str(vlan.suspected_port_security)),
            ],
        )

        self._populate_kv(
            self._dhcp_tv,
            [
                ("Blocked", str(dhcp.dhcp_blocked)),
                ("Offered IP", dhcp.offered_ip or "–"),
                ("Server IP", dhcp.server_ip or "–"),
                ("Subnet Mask", dhcp.subnet_mask or "–"),
                ("Gateway", dhcp.gateway or "–"),
                ("DNS", ", ".join(dhcp.dns_servers) or "–"),
                ("Lease Time", f"{dhcp.lease_time}s" if dhcp.lease_time else "–"),
            ],
        )

        lldp_rows = []
        for n in lldp.neighbors:
            lldp_rows.append(("Protocol", n.protocol))
            lldp_rows.append(("System Name", n.system_name or "–"))
            lldp_rows.append(("Port ID", n.port_id or "–"))
            lldp_rows.append(("VLAN", str(n.vlan_id) if n.vlan_id else "–"))
            lldp_rows.append(("---", "---"))
        self._populate_kv(self._lldp_tv, lldp_rows or [("Neighbours", "none")])

        self._populate_kv(
            self._portsec_tv,
            [
                ("Suspected", str(ps.suspected)),
                ("Confidence", ps.confidence.value),
                ("Score", str(ps.score)),
                ("Reasons", " | ".join(ps.reasons) or "–"),
            ],
        )

        self._populate_hosts(self._discovery_tv, disc.hosts)

        self._set_status(
            f"Scan complete – {len(disc.hosts)} host(s) discovered, "
            f"port-sec={'suspected' if ps.suspected else 'unlikely'}"
        )


# ── Entry point ───────────────────────────────────────────────────────────────


def main() -> None:
    """Launch the Intellink GTK dashboard."""
    win = IntelinkWindow()
    win.show_all()
    Gtk.main()


if __name__ == "__main__":
    main()
