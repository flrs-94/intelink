# API Reference

All public classes follow the same two-method pattern:

```python
class XAnalyzer:
    def __init__(self, iface: str) -> None: ...
    def run(self, **kwargs) -> XResult: ...

@dataclass
class XResult:
    def to_dict(self) -> dict: ...
```

---

## `modules.vlan.detector`

### `VLANDetector(iface)`

```python
result: VLANResult = VLANDetector("eth0").run(timeout=10.0)
```

**`VLANResult`** fields:

| Field | Type | Description |
|-------|------|-------------|
| `interface` | str | Interface name |
| `frames` | list[VLANFrame] | All captured frames |
| `vlan_ids` | list[int] | Observed VLAN IDs (with duplicates) |
| `untagged_count` | int | Untagged frame count |
| `tagged_count` | int | Tagged frame count |
| `suspected_port_security` | bool | True if no frames captured |

---

## `modules.dhcp.analyzer`

### `DHCPAnalyzer(iface)`

```python
result: DHCPResult = DHCPAnalyzer("eth0").run(timeout=10.0)
```

**`DHCPResult`** fields:

| Field | Type | Description |
|-------|------|-------------|
| `offered_ip` | str | IP offered by server |
| `server_ip` | str | DHCP server IP |
| `subnet_mask` | str | Option 1 |
| `gateway` | str | Option 3 |
| `dns_servers` | list[str] | Option 6 |
| `lease_time` | int | Option 51 (seconds) |
| `dhcp_blocked` | bool | True if no Offer received |
| `offer_received` | bool | Offer received |
| `ack_received` | bool | ACK received |

---

## `modules.lldp.parser`

### `LLDPParser(iface)`

```python
result: LLDPResult = LLDPParser("eth0").run(timeout=30.0)
```

**`LLDPResult`** fields:

| Field | Type | Description |
|-------|------|-------------|
| `neighbors` | list[LLDPNeighbor] | Unique neighbors |
| `lldp_frames` | int | LLDP frames seen |
| `cdp_frames` | int | CDP frames seen |

**`LLDPNeighbor`** fields: `chassis_id`, `port_id`, `ttl`, `port_desc`, `system_name`, `system_desc`, `mgmt_address`, `vlan_id`, `protocol`.

---

## `modules.arp.scanner`

### `ARPScanner(iface, vendor_lookup=True)`

```python
result: ARPResult = ARPScanner("eth0").run(target="192.168.1.0/24")
```

**`ARPResult`** fields:

| Field | Type | Description |
|-------|------|-------------|
| `hosts` | list[ARPHost] | Responding hosts |
| `duration_s` | float | Scan duration |

**`ARPHost`** fields: `ip`, `mac`, `vendor`.

---

## `modules.portsec.detector`

### `PortSecDetector()`

```python
from modules.portsec.detector import PortSecDetector, PortSecEvidence

evidence = PortSecEvidence(
    no_arp_replies=True,
    no_dhcp_response=True,
    lldp_present=True,
    total_frames_captured=0,
)
result: PortSecResult = PortSecDetector().evaluate(evidence)
```

**`PortSecResult`** fields: `suspected` (bool), `confidence` (Confidence enum), `score` (int), `reasons` (list[str]).

---

## `modules.interface.analyzer`

### `InterfaceAnalyzer()`

```python
result: InterfaceStatus = InterfaceAnalyzer().analyze("eth0")
ifaces: list[str] = InterfaceAnalyzer.list_interfaces()
```

**`InterfaceStatus`** fields: `name`, `link_state`, `carrier`, `speed_mbps`, `duplex`, `autoneg`, `mtu`, `mac_address`, `rx_bytes`, `tx_bytes`, `rx_errors`, `tx_errors`, `rx_dropped`, `tx_dropped`.

---

## `modules.discovery.host_discovery`

### `HostDiscovery(iface, vendor_lookup=True)`

```python
result: DiscoveryResult = HostDiscovery("eth0").run(
    passive_timeout=5.0,
    active_timeout=3.0,
)
```

**`DiscoveryResult`** fields: `hosts` (list[ARPHost]), `subnets_inferred` (list[str]), `duration_s` (float).
