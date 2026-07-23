//! Rust implementation of Intellink's platform-independent analysis models.

pub mod config {
    use std::env;

    fn number<T: std::str::FromStr>(name: &str, default: T) -> T {
        env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    pub fn interface() -> String {
        env::var("INTELLINK_IFACE").unwrap_or_else(|_| "eth0".into())
    }
    pub fn dhcp_timeout() -> f64 {
        number("INTELLINK_DHCP_TIMEOUT", 10.0)
    }
    pub fn lldp_timeout() -> f64 {
        number("INTELLINK_LLDP_TIMEOUT", 30.0)
    }
    pub fn arp_timeout() -> f64 {
        number("INTELLINK_ARP_TIMEOUT", 3.0)
    }
    pub fn discovery_timeout() -> f64 {
        number("INTELLINK_DISCOVERY_TIMEOUT", 5.0)
    }
}

pub mod interface {
    use serde::Serialize;
    use std::{fs, path::Path};

    #[derive(Debug, Clone, Serialize)]
    pub struct InterfaceStatus {
        pub name: String,
        pub link_state: String,
        pub carrier: bool,
        pub speed_mbps: Option<i64>,
        pub duplex: Option<String>,
        pub autoneg: Option<bool>,
        pub mtu: Option<i64>,
        pub mac_address: Option<String>,
        pub rx_bytes: Option<u64>,
        pub tx_bytes: Option<u64>,
        pub rx_errors: Option<u64>,
        pub tx_errors: Option<u64>,
        pub rx_dropped: Option<u64>,
        pub tx_dropped: Option<u64>,
    }

    fn read(iface: &str, file: &str) -> Option<String> {
        fs::read_to_string(Path::new("/sys/class/net").join(iface).join(file))
            .ok()
            .map(|v| v.trim().to_owned())
    }
    fn int(iface: &str, file: &str) -> Option<u64> {
        read(iface, file)?.parse().ok()
    }

    pub fn list() -> Vec<String> {
        fs::read_dir("/sys/class/net")
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn analyze(iface: &str) -> InterfaceStatus {
        InterfaceStatus {
            name: iface.into(),
            link_state: read(iface, "operstate").unwrap_or_else(|| "unknown".into()),
            carrier: int(iface, "carrier").unwrap_or(0) != 0,
            speed_mbps: int(iface, "speed").map(|v| v as i64),
            duplex: read(iface, "duplex"),
            autoneg: None,
            mtu: int(iface, "mtu").map(|v| v as i64),
            mac_address: read(iface, "address"),
            rx_bytes: int(iface, "statistics/rx_bytes"),
            tx_bytes: int(iface, "statistics/tx_bytes"),
            rx_errors: int(iface, "statistics/rx_errors"),
            tx_errors: int(iface, "statistics/tx_errors"),
            rx_dropped: int(iface, "statistics/rx_dropped"),
            tx_dropped: int(iface, "statistics/tx_dropped"),
        }
    }
}

pub mod vlan {
    use serde::Serialize;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Debug, Clone, Serialize)]
    pub struct VlanFrame {
        pub src_mac: String,
        pub dst_mac: String,
        pub tagged: bool,
        pub vlan_id: Option<u16>,
        pub double_tagged: bool,
        pub outer_vlan_id: Option<u16>,
        pub timestamp: f64,
    }
    #[derive(Debug, Clone, Default, Serialize)]
    pub struct VlanResult {
        pub interface: String,
        pub frames: Vec<VlanFrame>,
        pub vlan_ids: Vec<u16>,
        pub untagged_count: usize,
        pub tagged_count: usize,
        pub suspected_port_security: bool,
    }
    pub fn parse_frame(frame: &[u8]) -> Option<VlanFrame> {
        if frame.len() < 14 {
            return None;
        }
        let mac = |at| {
            frame[at..at + 6]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        };
        let mut ether_type = u16::from_be_bytes([frame[12], frame[13]]);
        let mut pos = 14;
        let mut outer = None;
        let mut vlan = None;
        while ether_type == 0x8100 || ether_type == 0x88a8 {
            if frame.len() < pos + 4 {
                return None;
            }
            let tag = u16::from_be_bytes([frame[pos], frame[pos + 1]]) & 0x0fff;
            if outer.is_none() && ether_type == 0x88a8 {
                outer = Some(tag);
            } else {
                vlan = Some(tag);
            }
            ether_type = u16::from_be_bytes([frame[pos + 2], frame[pos + 3]]);
            pos += 4;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        Some(VlanFrame {
            src_mac: mac(6),
            dst_mac: mac(0),
            tagged: vlan.is_some() || outer.is_some(),
            vlan_id: vlan.or(outer),
            double_tagged: outer.is_some() && vlan.is_some(),
            outer_vlan_id: outer,
            timestamp: now,
        })
    }
    pub fn run(iface: &str) -> VlanResult {
        VlanResult {
            interface: iface.into(),
            suspected_port_security: true,
            ..Default::default()
        }
    }
}

pub mod lldp {
    use serde::Serialize;
    #[derive(Debug, Clone, Default, Serialize)]
    pub struct Neighbor {
        pub protocol: String,
        pub chassis_id: Option<String>,
        pub port_id: Option<String>,
        pub ttl: Option<u16>,
        pub port_desc: Option<String>,
        pub system_name: Option<String>,
        pub system_desc: Option<String>,
        pub mgmt_address: Option<String>,
        pub vlan_id: Option<u16>,
    }
    #[derive(Debug, Clone, Default, Serialize)]
    pub struct Result {
        pub interface: String,
        pub lldp_frames: usize,
        pub cdp_frames: usize,
        pub neighbors: Vec<Neighbor>,
    }
    fn id(bytes: &[u8]) -> String {
        if bytes.len() == 6 {
            bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
    pub fn parse(payload: &[u8]) -> Neighbor {
        let mut n = Neighbor {
            protocol: "LLDP".into(),
            ..Default::default()
        };
        let mut p = 0;
        while p + 2 <= payload.len() {
            let h = u16::from_be_bytes([payload[p], payload[p + 1]]);
            p += 2;
            let kind = h >> 9;
            let len = (h & 0x1ff) as usize;
            if kind == 0 || p + len > payload.len() {
                break;
            }
            let v = &payload[p..p + len];
            p += len;
            match kind {
                1 if len > 1 => n.chassis_id = Some(id(&v[1..])),
                2 if len > 1 => n.port_id = Some(id(&v[1..])),
                3 if len == 2 => n.ttl = Some(u16::from_be_bytes([v[0], v[1]])),
                4 => n.port_desc = Some(String::from_utf8_lossy(v).into_owned()),
                5 => n.system_name = Some(String::from_utf8_lossy(v).into_owned()),
                6 => n.system_desc = Some(String::from_utf8_lossy(v).into_owned()),
                8 if len >= 6 && v[1] == 1 && v[0] == 5 => {
                    n.mgmt_address = Some(format!("{}.{}.{}.{}", v[2], v[3], v[4], v[5]))
                }
                127 if len >= 6 && v[..4] == [0, 0x80, 0xc2, 3] => {
                    n.vlan_id = Some(u16::from_be_bytes([v[4], v[5]]))
                }
                _ => {}
            }
        }
        n
    }
    pub fn run(iface: &str) -> Result {
        Result {
            interface: iface.into(),
            ..Default::default()
        }
    }
}

pub mod portsec {
    use serde::Serialize;
    #[derive(Debug, Clone, Default)]
    pub struct Evidence {
        pub no_arp_replies: bool,
        pub no_dhcp_response: bool,
        pub lldp_present: bool,
        pub frames_dropped: bool,
        pub total_frames_captured: usize,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "lowercase")]
    pub enum Confidence {
        Low,
        Medium,
        High,
    }
    #[derive(Debug, Clone, Serialize)]
    pub struct Result {
        pub suspected: bool,
        pub confidence: Confidence,
        pub score: u8,
        pub reasons: Vec<String>,
    }
    pub fn evaluate(e: &Evidence) -> Result {
        let mut score = 0;
        let mut reasons = Vec::new();
        if e.lldp_present && e.no_arp_replies && e.no_dhcp_response {
            score += 3;
            reasons.push(
                "LLDP frames received but ARP and DHCP are silent (switch alive, traffic filtered)"
                    .into(),
            );
        }
        if e.no_dhcp_response {
            score += 2;
            reasons.push("No DHCP Offer – DHCP may be blocked".into());
        }
        if e.no_arp_replies {
            score += 2;
            reasons.push("No ARP replies – ARP may be filtered".into());
        }
        if e.total_frames_captured < 5 {
            score += 1;
            reasons.push(format!(
                "Very few frames captured ({})",
                e.total_frames_captured
            ));
        }
        if e.frames_dropped {
            score += 1;
            reasons.push("Frame-drop heuristic triggered".into());
        }
        Result {
            suspected: score >= 2,
            confidence: if score >= 4 {
                Confidence::High
            } else if score >= 2 {
                Confidence::Medium
            } else {
                Confidence::Low
            },
            score,
            reasons,
        }
    }
}

pub mod dhcp {
    use serde::Serialize;
    #[derive(Debug, Clone, Serialize)]
    pub struct Result {
        pub interface: String,
        pub offered_ip: Option<String>,
        pub server_ip: Option<String>,
        pub subnet_mask: Option<String>,
        pub gateway: Option<String>,
        pub dns_servers: Vec<String>,
        pub lease_time: Option<u32>,
        pub options: serde_json::Value,
        pub dhcp_blocked: bool,
        pub offer_received: bool,
        pub ack_received: bool,
        pub duration_s: f64,
    }
    pub fn run(iface: &str) -> Result {
        Result {
            interface: iface.into(),
            offered_ip: None,
            server_ip: None,
            subnet_mask: None,
            gateway: None,
            dns_servers: vec![],
            lease_time: None,
            options: serde_json::json!({}),
            dhcp_blocked: true,
            offer_received: false,
            ack_received: false,
            duration_s: 0.0,
        }
    }
}

pub mod arp {
    use serde::Serialize;
    #[derive(Debug, Clone, Serialize)]
    pub struct Host {
        pub ip: String,
        pub mac: String,
        pub vendor: Option<String>,
    }
    #[derive(Debug, Clone, Serialize)]
    pub struct Result {
        pub interface: String,
        pub target: String,
        pub host_count: usize,
        pub duration_s: f64,
        pub hosts: Vec<Host>,
    }
    pub fn run(iface: &str, target: &str) -> Result {
        Result {
            interface: iface.into(),
            target: target.into(),
            host_count: 0,
            duration_s: 0.0,
            hosts: vec![],
        }
    }
}

pub mod discovery {
    use super::arp::Host;
    use serde::Serialize;
    #[derive(Debug, Clone, Serialize)]
    pub struct Result {
        pub interface: String,
        pub host_count: usize,
        pub subnets_inferred: Vec<String>,
        pub duration_s: f64,
        pub hosts: Vec<Host>,
    }
    pub fn infer_subnets(ips: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = ips
            .iter()
            .filter_map(|ip| {
                let p: Vec<_> = ip.split('.').collect();
                (p.len() == 4).then(|| format!("{}.{}.{}.0/24", p[0], p[1], p[2]))
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }
    pub fn run(iface: &str) -> Result {
        Result {
            interface: iface.into(),
            host_count: 0,
            subnets_inferred: vec![],
            duration_s: 0.0,
            hosts: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        discovery, lldp,
        portsec::{self, Confidence, Evidence},
        vlan,
    };

    #[test]
    fn vlan_parser_handles_qinq() {
        let mut frame = vec![0u8; 22];
        frame[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
        frame[14..16].copy_from_slice(&100u16.to_be_bytes());
        frame[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        frame[18..20].copy_from_slice(&200u16.to_be_bytes());
        let parsed = vlan::parse_frame(&frame).unwrap();
        assert!(parsed.double_tagged);
        assert_eq!(parsed.outer_vlan_id, Some(100));
        assert_eq!(parsed.vlan_id, Some(200));
    }

    #[test]
    fn lldp_parser_decodes_required_tlvs() {
        let mut p = Vec::new();
        p.extend_from_slice(&((1u16 << 9) | 7).to_be_bytes());
        p.extend_from_slice(&[4, b'e', b't', b'h', b'0', b'1', b'2']);
        p.extend_from_slice(&((5u16 << 9) | 4).to_be_bytes());
        p.extend_from_slice(b"sw01");
        let n = lldp::parse(&p);
        assert_eq!(n.chassis_id.as_deref(), Some("65:74:68:30:31:32"));
        assert_eq!(n.system_name.as_deref(), Some("sw01"));
    }

    #[test]
    fn port_security_scoring_matches_concept() {
        let result = portsec::evaluate(&Evidence {
            no_dhcp_response: true,
            total_frames_captured: 100,
            ..Default::default()
        });
        assert_eq!(result.score, 2);
        assert_eq!(result.confidence, Confidence::Medium);
        assert!(result.suspected);
    }

    #[test]
    fn discovery_infers_unique_class_c_subnets() {
        assert_eq!(
            discovery::infer_subnets(&["192.168.1.3", "192.168.1.4"]),
            vec!["192.168.1.0/24"]
        );
    }
}
