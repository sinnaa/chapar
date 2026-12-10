//! # Network Detection Module
//!
//! This module interacts with macOS networking utilities (`netstat`, `scutil`, `ps`)
//! to automatically discover:
//!
//! 1. **Physical Default Gateway & Interface**:
//!    When a VPN is active, macOS's primary default route points to a virtual tunnel
//!    (`utunX`). However, your physical Wi-Fi or Ethernet interface (`en0`, `en1`, etc.)
//!    still maintains a secondary or scoped default route to your local router
//!    (e.g., `192.168.31.1`). We parse `netstat -rn -f inet` to identify this gateway.
//!
//! 2. **ExpressVPN Status**:
//!    We verify if ExpressVPN's PacketTunnel process is running and detect which
//!    `utun` virtual interface is handling the encrypted VPN tunnel.
//!
//! # Rust Learning Note on Command Execution:
//! We use the `duct` crate (`cmd!`) which provides a clean, expressive API for
//! executing external processes safely without invoking a shell directly, preventing
//! command injection vulnerabilities.

use anyhow::{bail, Context, Result};
use duct::cmd;

/// Information about the current physical network connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalGateway {
    /// The IPv4 address of the local router/gateway (e.g., "192.168.31.1").
    pub ip: String,
    /// The network interface name (e.g., "en0" for Wi-Fi or "en1" for Ethernet).
    pub interface: String,
}

/// Information about the active ExpressVPN connection, if present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnStatus {
    /// True if ExpressVPN process or its packet tunnel is detected.
    pub is_running: bool,
    /// Virtual tunnel interface (e.g., "utun5"), if discovered.
    pub tunnel_interface: Option<String>,
}

/// Parses the output of `netstat -rn -f inet` to discover the physical default gateway.
///
/// Separating the parsing logic from command execution makes it 100% unit-testable
/// without needing real network interfaces or root permissions during tests.
pub fn parse_physical_gateway(netstat_output: &str) -> Option<PhysicalGateway> {
    for line in netstat_output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // A valid routing entry line has at least: Destination, Gateway, Flags, Netif
        if parts.len() >= 4 && parts[0] == "default" {
            let gateway_candidate = parts[1];
            let netif = parts[3];

            // Physical Ethernet and Wi-Fi interfaces on macOS always begin with "en"
            if netif.starts_with("en") && !gateway_candidate.starts_with("link#") {
                return Some(PhysicalGateway {
                    ip: gateway_candidate.to_string(),
                    interface: netif.to_string(),
                });
            }
        }
    }
    None
}

/// Parses process and routing outputs to determine ExpressVPN status.
///
/// Supports both legacy `NEPacketTunnelProvider` (`ExpressVPN PacketTunnel` + `default ... utunX`)
/// and modern ExpressVPN (`expressvpn-daemon` / `expressvpn-lightway-rs` + `0/1` / `128.0/1` on `utunX`).
pub fn parse_vpn_status(ps_output: &str, netstat_output: &str) -> VpnStatus {
    let is_running = ps_output.lines().any(|line| {
        line.contains("ExpressVPN PacketTunnel")
            || line.contains("ExpressVPN.app")
            || line.contains("expressvpn-daemon")
            || line.contains("expressvpn-lightway")
            || line.contains("expressvpn-openvpn")
            || line.contains("expressvpn-amneziawg")
    });

    let mut tunnel_interface = None;
    for line in netstat_output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4
            && matches!(
                parts[0],
                "default" | "0/1" | "0.0.0.0/1" | "128.0/1" | "128.0.0.0/1"
            )
        {
            let netif = parts[3];
            if netif.starts_with("utun") {
                tunnel_interface = Some(netif.to_string());
                break;
            }
        }
    }

    VpnStatus {
        is_running,
        tunnel_interface,
    }
}

/// Parses the output of `route -n get <ip>` to extract the outgoing network interface.
pub fn parse_route_interface(route_output: &str) -> Option<String> {
    for line in route_output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("interface:") {
            if let Some(iface) = trimmed.split_whitespace().nth(1) {
                return Some(iface.to_string());
            }
        }
    }
    None
}

/// Automatically finds the physical network gateway and interface on the running machine.
pub fn get_physical_gateway() -> Result<PhysicalGateway> {
    // Run `netstat -rn -f inet` safely using duct
    let output = cmd!("netstat", "-rn", "-f", "inet")
        .read()
        .context("Failed to run 'netstat' to determine routing table")?;

    if let Some(gw) = parse_physical_gateway(&output) {
        return Ok(gw);
    }

    // Fallback: Check scutil network information if netstat didn't find an 'en' default route
    let scutil_out = cmd!("scutil", "--nwi").read().unwrap_or_default();
    for line in scutil_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("en") && trimmed.contains("address") {
            // Found interface, let's extract default gateway via route get default -ifscope
            if let Some(iface) = trimmed.split_whitespace().next() {
                if let Ok(route_out) = cmd!("route", "-n", "get", "default", "-ifscope", iface).read() {
                    for rline in route_out.lines() {
                        let rtrimmed = rline.trim();
                        if rtrimmed.starts_with("gateway:") {
                            if let Some(gw) = rtrimmed.split_whitespace().nth(1) {
                                return Ok(PhysicalGateway {
                                    ip: gw.to_string(),
                                    interface: iface.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    bail!(
        "Could not detect a physical default gateway on an 'en*' interface.\n\
         Please make sure your Wi-Fi or Ethernet is connected."
    );
}

/// Detects if ExpressVPN is running and which virtual tunnel interface it is using.
pub fn detect_expressvpn() -> VpnStatus {
    let ps_output = cmd!("ps", "aux").read().unwrap_or_default();
    let netstat_output = cmd!("netstat", "-rn", "-f", "inet").read().unwrap_or_default();
    parse_vpn_status(&ps_output, &netstat_output)
}

/// Tests if a specific IP currently resolves to the VPN tunnel or physical interface.
pub fn query_route_interface(ip: &str) -> Result<String> {
    let output = cmd!("route", "-n", "get", ip)
        .read()
        .with_context(|| format!("Failed to query route for IP: {}", ip))?;

    if let Some(iface) = parse_route_interface(&output) {
        Ok(iface)
    } else {
        bail!("Could not determine outgoing interface for IP: {}", ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_physical_gateway_with_active_vpn() {
        let netstat_sample = r#"
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#26            UCSg                utun5       
default            192.168.31.1       UGScIg                en0       
10                 192.168.31.1       UGSc                  en0       
127.0.0.1          127.0.0.1          UH                    lo0       
"#;
        let gw = parse_physical_gateway(netstat_sample).expect("Should find physical gateway");
        assert_eq!(gw.ip, "192.168.31.1");
        assert_eq!(gw.interface, "en0");
    }

    #[test]
    fn test_parse_physical_gateway_without_vpn() {
        let netstat_sample = r#"
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.0.0.1           UGSc                  en1       
127.0.0.1          127.0.0.1          UH                    lo0       
"#;
        let gw = parse_physical_gateway(netstat_sample).expect("Should find en1 gateway");
        assert_eq!(gw.ip, "10.0.0.1");
        assert_eq!(gw.interface, "en1");
    }

    #[test]
    fn test_parse_physical_gateway_none_found() {
        let netstat_sample = r#"
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#26            UCSg                utun5       
127.0.0.1          127.0.0.1          UH                    lo0       
"#;
        assert!(parse_physical_gateway(netstat_sample).is_none());
    }

    #[test]
    fn test_parse_vpn_status_detected() {
        let ps_sample = "daemon 99315 1.4 0.2 /Applications/ExpressVPN.app/Contents/PlugIns/ExpressVPN PacketTunnel.appex/Contents/MacOS/ExpressVPN PacketTunnel";
        let netstat_sample = "default link#26 UCSg utun5\ndefault 192.168.31.1 UGScIg en0";

        let status = parse_vpn_status(ps_sample, netstat_sample);
        assert!(status.is_running);
        assert_eq!(status.tunnel_interface, Some("utun5".to_string()));
    }

    #[test]
    fn test_parse_vpn_status_modern_lightway_detected() {
        let ps_sample = "root 80221 0.0 0.4 /Applications/ExpressVPN.app/Contents/MacOS/expressvpn-daemon\nroot 90357 1.8 0.1 /Applications/ExpressVPN.app/Contents/MacOS/expressvpn-lightway-rs --config-file /Library/Application Support/com.express.vpn/lightway.json";
        let netstat_sample = "0/1                100.64.0.5         UGScg               utun9\ndefault            192.168.31.1       UGScg                 en0\n128.0/1            100.64.0.5         UGSc                utun9";

        let status = parse_vpn_status(ps_sample, netstat_sample);
        assert!(status.is_running);
        assert_eq!(status.tunnel_interface, Some("utun9".to_string()));
    }

    #[test]
    fn test_parse_vpn_status_not_running() {
        let ps_sample = "user 1234 0.0 0.1 /bin/zsh";
        let netstat_sample = "default 192.168.1.1 UGSc en0";

        let status = parse_vpn_status(ps_sample, netstat_sample);
        assert!(!status.is_running);
        assert_eq!(status.tunnel_interface, None);
    }

    #[test]
    fn test_parse_route_interface() {
        let route_sample = r#"
   route to: dns.google
destination: default
       mask: default
  interface: utun5
      flags: <UP,DONE,CLONING,STATIC,GLOBAL>
"#;
        let iface = parse_route_interface(route_sample);
        assert_eq!(iface, Some("utun5".to_string()));
    }
}
