# Architecture

## Overview

Intellink is structured as a set of independent analysis modules orchestrated by a CLI entry point.
Each module encapsulates a single network probe, exposes a typed result dataclass, and can run standalone or as part of the full `scan` pipeline.

```
┌─────────────────────────────────────────────┐
│                  cli/main.py                │
│  intellink scan | vlan | dhcp | lldp | …    │
└──────────┬──────────────────────────────────┘
           │ orchestrates
    ┌──────▼──────────────────────────────────┐
    │             Module Layer                │
    │  vlan  dhcp  lldp  arp  portsec         │
    │  interface  discovery                   │
    └──────┬──────────────────────────────────┘
           │ uses
    ┌──────▼──────────────────────────────────┐
    │              Core Layer                 │
    │  config  logger  output                 │
    └─────────────────────────────────────────┘
```

## Module Design

Every module follows the same pattern:

```python
class XAnalyzer:
    def __init__(self, iface: str) -> None: ...
    def run(self, **kwargs) -> XResult: ...

@dataclass
class XResult:
    def to_dict(self) -> dict: ...
```

This ensures:
- Consistent API surface
- Serialisable results (JSON export via `to_dict`)
- Easy mocking in tests

## Data Flow

```
Cable plug-in
  └─ InterfaceAnalyzer.analyze()    – link-up check
  └─ VLANDetector.run()             – capture frames
  └─ DHCPAnalyzer.run()             – send Discover, capture Offer/ACK
  └─ LLDPParser.run()               – capture LLDP/CDP frames
  └─ ARPScanner.run()               – active ARP probe
  └─ HostDiscovery.run()            – passive + active host enumeration
  └─ PortSecDetector.evaluate()     – heuristic scoring
  └─ CLI output / JSON export
```

## Threading

The GUI module (`gui/dashboard.py`) runs all network probes in background daemon threads
using `threading.Thread`, posting results back to the GTK main loop via `GLib.idle_add`.

## Configuration

All tuneable constants are in `core/config.py`.
They can be overridden via environment variables (see README).

## Snap Confinement

The Snap package uses **strict confinement** with the following plugs:

- `network` – outbound network access (OUI lookup, etc.)
- `network-bind` – bind raw sockets
- `network-observe` – read network state
- `hardware-observe` – read hardware/device info
- `desktop` / `x11` / `opengl` – GUI only
