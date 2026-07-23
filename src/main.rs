use clap::{Parser, Subcommand};
use intellink::{arp, config, dhcp, discovery, interface, lldp, portsec, vlan};

#[derive(Parser)]
#[command(
    name = "intellink",
    version,
    about = "Automatic network analysis on LAN cable plug-in"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Scan {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        #[arg(long, default_value_t = 10.0)]
        timeout: f64,
        #[arg(long)]
        json: bool,
    },
    Interface {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        #[arg(long)]
        json: bool,
    },
    Vlan {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        #[arg(long, default_value_t = 10.0)]
        timeout: f64,
        #[arg(long)]
        json: bool,
    },
    Dhcp {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        #[arg(long, default_value_t=config::dhcp_timeout())]
        timeout: f64,
        #[arg(long)]
        json: bool,
    },
    Lldp {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        #[arg(long, default_value_t=config::lldp_timeout())]
        timeout: f64,
        #[arg(long)]
        json: bool,
    },
    Arp {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        target: String,
        #[arg(long, default_value_t=config::arp_timeout())]
        timeout: f64,
        #[arg(long)]
        json: bool,
    },
    Portsec {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        #[arg(long, default_value_t = 10.0)]
        timeout: f64,
        #[arg(long)]
        json: bool,
    },
    Discover {
        #[arg(short, long, default_value_t=config::interface())]
        iface: String,
        #[arg(long, default_value_t=config::discovery_timeout())]
        passive_timeout: f64,
        #[arg(long, default_value_t = 3.0)]
        active_timeout: f64,
        #[arg(long)]
        json: bool,
    },
}
fn output<T: serde::Serialize>(value: &T, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(value).unwrap());
    } else {
        println!("{}", serde_json::to_string_pretty(value).unwrap());
    }
}
fn main() {
    match Cli::parse().command {
        Command::Interface { iface, json } => output(&interface::analyze(&iface), json),
        Command::Vlan { iface, json, .. } => output(&vlan::run(&iface), json),
        Command::Dhcp { iface, json, .. } => output(&dhcp::run(&iface), json),
        Command::Lldp { iface, json, .. } => output(&lldp::run(&iface), json),
        Command::Arp {
            iface,
            target,
            json,
            ..
        } => output(&arp::run(&iface, &target), json),
        Command::Discover { iface, json, .. } => output(&discovery::run(&iface), json),
        Command::Portsec { iface, json, .. } => {
            let v = vlan::run(&iface);
            let d = dhcp::run(&iface);
            let l = lldp::run(&iface);
            output(
                &portsec::evaluate(&portsec::Evidence {
                    no_dhcp_response: d.dhcp_blocked,
                    lldp_present: !l.neighbors.is_empty(),
                    frames_dropped: v.suspected_port_security,
                    total_frames_captured: v.frames.len(),
                    ..Default::default()
                }),
                json,
            )
        }
        Command::Scan { iface, json, .. } => {
            let i = interface::analyze(&iface);
            let v = vlan::run(&iface);
            let d = dhcp::run(&iface);
            let l = lldp::run(&iface);
            let p = portsec::evaluate(&portsec::Evidence {
                no_dhcp_response: d.dhcp_blocked,
                lldp_present: !l.neighbors.is_empty(),
                frames_dropped: v.suspected_port_security,
                total_frames_captured: v.frames.len(),
                ..Default::default()
            });
            output(
                &serde_json::json!({"interface": i, "vlan": v, "dhcp": d, "lldp": l, "port_security": p}),
                json,
            )
        }
    }
}
