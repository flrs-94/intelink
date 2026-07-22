# Module: discovery

Host discovery combining passive ARP observation with active ARP probing.

## Class: `HostDiscovery`

```python
from modules.discovery.host_discovery import HostDiscovery

result = HostDiscovery("eth0").run(
    passive_timeout=5.0,
    active_timeout=3.0,
)
for host in result.hosts:
    print(host.ip, host.mac, host.vendor)
```

## Algorithm

**Phase 1 – Passive ARP sniff**

Listen for ARP traffic for `passive_timeout` seconds.
Collect `{ip: mac}` mappings from ARP `who-has` and `is-at` frames.

**Phase 2 – Subnet inference**

Derive `/24` subnets from all observed IPs:

```
10.0.0.1  →  10.0.0.0/24
10.0.0.5  →  10.0.0.0/24  (same subnet, deduplicated)
192.168.2.3  →  192.168.2.0/24
```

**Phase 3 – Active ARP scan**

Run `ARP who-has` probes against all inferred subnets with `active_timeout`.
Merge results into the host map from Phase 1.

## Result Fields

| Field | Description |
|-------|-------------|
| `hosts` | Merged host list (sorted by IP) |
| `subnets_inferred` | Subnets derived from passive phase |
| `duration_s` | Total wall-clock duration |

## Notes

- Vendor lookup uses the macvendors.com API (same as `ARPScanner`).
- Passive phase may find no hosts on a quiet network; active phase covers that.
- Set `vendor_lookup=False` for faster scans without API calls.
