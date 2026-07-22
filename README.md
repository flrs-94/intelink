# Intellink

Automatic port analysis: detects VLANs, DHCP, LLDP, MAC locks and hosts directly on LAN cable plug-in.

## Overview

Intellink is a Linux/Snap-based tool that automatically analyses a newly connected LAN port.
On startup (or manual invocation) it runs a pipeline of network probes and outputs a structured report:

| Module | Detects |
|--------|---------|
| `interface` | Link state, speed, duplex, autoneg, counters |
| `vlan` | 802.1Q / QinQ VLAN IDs, tagged vs. untagged frames |
| `dhcp` | DHCP Discover/Offer/ACK, options, timeout |
| `lldp` | LLDP / CDP neighbour frames (switch model, port, VLAN) |
| `arp` | ARP scan – all MAC addresses on the segment + OUI lookup |
| `portsec` | Port-security heuristic score and confidence |
| `discovery` | Host discovery via passive ARP + active ARP scan |

## Requirements

- Python ≥ 3.10
- Linux (requires raw socket access – run as root or with `CAP_NET_RAW`)
- `libpcap` / `python3-pcap` for Scapy packet capture

## Installation

```bash
pip install -e .
```

For GUI support:

```bash
sudo apt install python3-gi python3-gi-cairo gir1.2-gtk-3.0
pip install -e ".[gui]"
```

### Snap

```bash
snapcraft
sudo snap install intellink_0.1.0_amd64.snap --dangerous
```

## Usage

```bash
# Full scan (all modules)
sudo intellink scan -i eth0

# Individual modules
sudo intellink interface -i eth0
sudo intellink vlan -i eth0 --timeout 10
sudo intellink dhcp -i eth0
sudo intellink lldp -i eth0 --timeout 30
sudo intellink arp -i eth0 192.168.1.0/24
sudo intellink portsec -i eth0
sudo intellink discover -i eth0

# JSON output
sudo intellink scan -i eth0 --json
sudo intellink arp -i eth0 192.168.1.0/24 --json | jq .hosts

# GUI
sudo intellink-gui
```

## Project Structure

```
intellink/
├── core/           – config, logger, output helpers
├── modules/
│   ├── vlan/       – 802.1Q VLAN detector
│   ├── dhcp/       – DHCP analyser
│   ├── lldp/       – LLDP/CDP parser
│   ├── arp/        – ARP scanner
│   ├── portsec/    – port-security heuristic
│   ├── interface/  – interface status
│   └── discovery/  – host discovery
├── cli/            – Click CLI entry point
├── gui/            – optional GTK dashboard
├── snap/           – Snapcraft configuration
├── docs/           – documentation
└── tests/          – pytest unit + integration tests
```

## Development

```bash
pip install -e ".[dev]"
pytest tests/
```

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `INTELLINK_IFACE` | `eth0` | Default network interface |
| `INTELLINK_DHCP_TIMEOUT` | `10` | DHCP timeout (seconds) |
| `INTELLINK_LLDP_TIMEOUT` | `30` | LLDP capture duration |
| `INTELLINK_ARP_TIMEOUT` | `3` | ARP reply timeout |
| `INTELLINK_LOG_LEVEL` | `INFO` | Log level |
| `INTELLINK_LOG_FILE` | — | Optional log file path |

## License

See [LICENSE](LICENSE).
