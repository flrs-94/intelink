# Module: vlan

Detects 802.1Q and QinQ VLAN tags from raw Ethernet frames.

## Class: `VLANDetector`

```python
from modules.vlan.detector import VLANDetector

result = VLANDetector("eth0").run(timeout=10)
print(result.vlan_ids)
print(result.suspected_port_security)
```

## Algorithm

1. Start `AsyncSniffer` on the interface.
2. After `timeout` seconds, stop the sniffer.
3. For each captured packet:
   - Check for `Dot1Q` layer → tagged, extract VLAN ID.
   - Check for QinQ outer type `0x88A8` → double-tagged.
   - Otherwise → untagged.
4. If zero frames captured: set `suspected_port_security = True`.

## Result Fields

| Field | Description |
|-------|-------------|
| `vlan_ids` | All VLAN IDs seen (duplicates included) |
| `tagged_count` | Number of 802.1Q-tagged frames |
| `untagged_count` | Number of untagged frames |
| `suspected_port_security` | True if no frames captured |

## Port-Security Heuristic

When `suspected_port_security` is True, pass this flag to `PortSecDetector` via
`PortSecEvidence.frames_dropped`.
