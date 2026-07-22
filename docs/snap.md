# Snap Packaging

## Overview

Intellink ships as a strict-confinement Snap using **core22** as base.

## Build

```bash
snapcraft
```

## Install (local build)

```bash
sudo snap install intellink_0.1.0_amd64.snap --dangerous
```

## Interfaces

The snap declares the following plugs:

| Plug | Why |
|------|-----|
| `network` | OUI / macvendors.com lookup |
| `network-bind` | Raw socket binding for Scapy |
| `network-observe` | Read interface state from netlink |
| `hardware-observe` | Read `/sys/class/net` device info |
| `desktop` / `x11` / `opengl` | GUI module only |

Connect manually if auto-connect is not available:

```bash
sudo snap connect intellink:network
sudo snap connect intellink:network-bind
sudo snap connect intellink:network-observe
sudo snap connect intellink:hardware-observe
```

## Hooks

The `configure` hook (in `snap/hooks/configure`) is reserved for future
runtime configuration (e.g. setting `INTELLINK_IFACE`).

## Apps

| App | Command |
|-----|---------|
| `intellink` | CLI entry point |
| `intellink-gui` | GTK dashboard (requires `[gui]` extra) |

## Environment

The snap sets `PYTHONPATH` and `GI_TYPELIB_PATH` for the GUI app so that
GTK introspection files are found inside the snap bundle.
