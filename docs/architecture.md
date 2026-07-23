# Architecture

## Overview

Intellink is structured as a set of independent analysis modules orchestrated by a CLI entry point.
Each module encapsulates a single network probe, exposes a typed result dataclass, and can run standalone or as part of the full `scan` pipeline.

```
┌─────────────────────────────────────────────┐
│                  src/main.rs                │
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
    │  config  output (serde JSON)             │
    └─────────────────────────────────────────┘
```

## Module Design

Every module follows the same pattern:

```rust
pub fn run(iface: &str) -> Result;
#[derive(Serialize)]
pub struct Result { /* module-specific fields */ }
```

This ensures:
- Consistent API surface
- Serialisable results (JSON export via `to_dict`)
- Easy mocking in tests

## Data Flow

```
Cable plug-in
  └─ interface::analyze()           – link-up check and sysfs statistics
  └─ vlan::run()                    – frame/tag analysis
  └─ dhcp::run()                    – DHCP result model
  └─ lldp::parse()                  – LLDP TLV decoding
  └─ arp::run()                     – ARP result model
  └─ discovery::run()               – host discovery result model
  └─ portsec::evaluate()            – heuristic scoring
  └─ CLI output / JSON export
```

## Threading

The GUI module (`gui/dashboard.py`) runs all network probes in background daemon threads
using `threading.Thread`, posting results back to the GTK main loop via `GLib.idle_add`.

## Configuration

All tuneable constants are exposed by `src/lib.rs::config`.
They can be overridden via environment variables (see README).

## Snap Confinement

The Snap package uses **strict confinement** with the following plugs:

- `network` – outbound network access (OUI lookup, etc.)
- `network-bind` – bind raw sockets
- `network-observe` – read network state
- `hardware-observe` – read hardware/device info
- `desktop` / `x11` / `opengl` – GUI only
