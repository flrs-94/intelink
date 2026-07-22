# Module: portsec

Heuristic port-security detector that combines evidence from multiple modules.

## Class: `PortSecDetector`

```python
from modules.portsec.detector import PortSecDetector, PortSecEvidence

evidence = PortSecEvidence(
    no_arp_replies=True,
    no_dhcp_response=True,
    lldp_present=True,
    frames_dropped=True,
    total_frames_captured=0,
)
result = PortSecDetector().evaluate(evidence)
print(result.suspected, result.confidence.value, result.score)
```

## Scoring Table

| Condition | Score |
|-----------|-------|
| LLDP present AND no ARP AND no DHCP | +3 |
| No DHCP response | +2 |
| No ARP replies | +2 |
| Total frames < 5 | +1 |
| Frame-drop heuristic | +1 |

## Confidence Mapping

| Score | Confidence | Suspected |
|-------|------------|-----------|
| 0–1 | low | False |
| 2–3 | medium | True |
| ≥ 4 | high | True |

## Evidence Fields

| Field | Source |
|-------|--------|
| `no_arp_replies` | `ARPScanner.run()` returns empty `hosts` |
| `no_dhcp_response` | `DHCPResult.dhcp_blocked` |
| `lldp_present` | `len(LLDPResult.neighbors) > 0` |
| `frames_dropped` | `VLANResult.suspected_port_security` |
| `total_frames_captured` | `len(VLANResult.frames)` |
