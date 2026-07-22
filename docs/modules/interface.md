# Module: interface

Reads network interface status from `/sys/class/net` and optionally `ethtool`.

## Class: `InterfaceAnalyzer`

```python
from modules.interface.analyzer import InterfaceAnalyzer

status = InterfaceAnalyzer().analyze("eth0")
ifaces = InterfaceAnalyzer.list_interfaces()
```

## Data Sources

| Field | Source |
|-------|--------|
| `link_state` | `/sys/class/net/<iface>/operstate` |
| `carrier` | `/sys/class/net/<iface>/carrier` |
| `speed_mbps` | `/sys/class/net/<iface>/speed` |
| `duplex` | `/sys/class/net/<iface>/duplex` |
| `mtu` | `/sys/class/net/<iface>/mtu` |
| `mac_address` | `/sys/class/net/<iface>/address` |
| `rx_bytes` | `/sys/class/net/<iface>/statistics/rx_bytes` |
| `tx_bytes` | `/sys/class/net/<iface>/statistics/tx_bytes` |
| `rx_errors` | `/sys/class/net/<iface>/statistics/rx_errors` |
| `tx_errors` | `/sys/class/net/<iface>/statistics/tx_errors` |
| `rx_dropped` | `/sys/class/net/<iface>/statistics/rx_dropped` |
| `tx_dropped` | `/sys/class/net/<iface>/statistics/tx_dropped` |
| `autoneg` | `ethtool <iface>` (best-effort) |

## Error Handling

Missing sysfs entries return `None` (not an error).
`ethtool` failures are silently ignored.
