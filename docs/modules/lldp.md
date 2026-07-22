# Module: lldp

Captures and parses LLDP (IEEE 802.1AB) and Cisco CDP frames.

## Class: `LLDPParser`

```python
from modules.lldp.parser import LLDPParser

result = LLDPParser("eth0").run(timeout=30)
for n in result.neighbors:
    print(n.system_name, n.port_id, n.vlan_id)
```

## Algorithm

1. Start `AsyncSniffer` on the interface.
2. After `timeout` seconds, stop the sniffer.
3. For each frame:
   - EtherType `0x88CC` → LLDP: parse TLV chain.
   - LLC `AA AA 03` + SNAP OUI `00 00 0C` → CDP: parse TLV chain.
4. De-duplicate neighbors by chassis-ID / system-name.

## LLDP TLV Parsing

| TLV Type | Field |
|----------|-------|
| 1 | chassis_id |
| 2 | port_id |
| 3 | ttl |
| 4 | port_desc |
| 5 | system_name |
| 6 | system_desc |
| 8 | mgmt_address |
| 127 (IEEE 802.1 OUI + subtype 3) | vlan_id |

## CDP Parsing

| TLV Type | Field |
|----------|-------|
| 0x0001 | system_name |
| 0x0003 | port_id |
| 0x0005 | system_desc |

## Result Fields

| Field | Description |
|-------|-------------|
| `neighbors` | Unique neighbor list |
| `lldp_frames` | Total LLDP frames captured |
| `cdp_frames` | Total CDP frames captured |
