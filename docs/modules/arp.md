# Module: arp

ARP-based Layer-2 host scanner with optional OUI vendor lookup.

## Class: `ARPScanner`

```python
from modules.arp.scanner import ARPScanner

result = ARPScanner("eth0").run(target="192.168.1.0/24")
for host in result.hosts:
    print(host.ip, host.mac, host.vendor)
```

## Algorithm

1. Build an `ARP who-has` broadcast with the target CIDR as `pdst`.
2. Send via `scapy.sendrecv.srp` with `retry` and `timeout`.
3. Collect replies and optionally query `api.macvendors.com` for each MAC.

## OUI Lookup

Set `vendor_lookup=False` to skip the API call:

```python
ARPScanner("eth0", vendor_lookup=False).run("10.0.0.0/24")
```

The lookup uses `https://api.macvendors.com/<mac>` with a 3-second HTTP timeout.
Network errors are silently ignored (vendor stays `None`).

## Result Fields

| Field | Description |
|-------|-------------|
| `hosts` | List of `ARPHost` (ip, mac, vendor) |
| `target` | CIDR target passed to the scan |
| `duration_s` | Wall-clock scan duration |
