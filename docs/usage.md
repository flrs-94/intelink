# Usage Guide

## Prerequisites

- Root privileges or `CAP_NET_RAW` capability
- Physical LAN cable connected
- Python ≥ 3.10, `libpcap`

## Installation

```bash
pip install -e .
```

## Commands

### `intellink scan`

Run all modules and display a combined report.

```bash
sudo intellink scan -i eth0
sudo intellink scan -i eth0 --timeout 15 --json
```

Options:

| Flag | Default | Description |
|------|---------|-------------|
| `-i / --iface` | `eth0` | Network interface |
| `--timeout` | `10.0` | Per-module probe timeout (s) |
| `--json` | off | Output as JSON |

### `intellink interface`

Show link status, speed, duplex and error counters.

```bash
sudo intellink interface -i eth0
sudo intellink interface -i eth0 --json
```

### `intellink vlan`

Capture 802.1Q frames and list VLAN IDs.

```bash
sudo intellink vlan -i eth0 --timeout 10
```

### `intellink dhcp`

Send DHCP Discover and analyse the Offer/ACK.

```bash
sudo intellink dhcp -i eth0 --timeout 15
```

### `intellink lldp`

Capture LLDP and Cisco CDP frames.

```bash
sudo intellink lldp -i eth0 --timeout 30
```

### `intellink arp`

Active ARP scan of a subnet.

```bash
sudo intellink arp -i eth0 192.168.1.0/24
sudo intellink arp -i eth0 192.168.1.0/24 --json | jq .hosts
```

### `intellink portsec`

Evaluate port-security heuristics.

```bash
sudo intellink portsec -i eth0 --timeout 10
```

### `intellink discover`

Discover hosts via passive ARP + active ARP probe.

```bash
sudo intellink discover -i eth0 --passive-timeout 5 --active-timeout 3
```

## JSON Output

Every command supports `--json`.  The output is a single JSON object
suitable for piping into `jq` or other tools.

```bash
sudo intellink scan -i eth0 --json | jq .port_security.suspected
sudo intellink arp -i eth0 10.0.0.0/24 --json | jq '[.hosts[] | .ip]'
```

## GUI

```bash
sudo intellink-gui
```

The GTK dashboard shows all results in tabs and auto-updates on scan.
