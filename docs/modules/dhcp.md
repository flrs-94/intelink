# Module: dhcp

Sends a DHCP Discover and analyses the resulting Offer/ACK.

## Class: `DHCPAnalyzer`

```python
from modules.dhcp.analyzer import DHCPAnalyzer

result = DHCPAnalyzer("eth0").run(timeout=10)
if result.dhcp_blocked:
    print("DHCP is blocked on this port")
else:
    print(f"Offered IP: {result.offered_ip}, Server: {result.server_ip}")
```

## Algorithm

1. Retrieve interface MAC via `scapy.arch.get_if_hwaddr`.
2. Start `AsyncSniffer` on UDP ports 67/68.
3. Send `DHCP Discover` broadcast.
4. Poll `sniffer.results` every 0.2 s until `deadline = now + timeout`.
5. Parse each BOOTP reply matching `xid`:
   - `message-type == 2` (OFFER) → populate `offered_ip`, `server_ip`, options.
   - `message-type == 5` (ACK) → set `ack_received = True`.
6. Break out of the loop as soon as an OFFER is received.
7. If no OFFER: set `dhcp_blocked = True`.

## Result Fields

| Field | Description |
|-------|-------------|
| `offered_ip` | IP address offered by the DHCP server |
| `server_ip` | DHCP server address |
| `subnet_mask` | Option 1 |
| `gateway` | Option 3 (router) |
| `dns_servers` | Option 6 |
| `lease_time` | Option 51 (seconds) |
| `dhcp_blocked` | True if no Offer received before timeout |
| `offer_received` | DHCP Offer was captured |
| `ack_received` | DHCP ACK was captured |

## Timeout Handling

Set `INTELLINK_DHCP_TIMEOUT` environment variable (default: 10 s).
