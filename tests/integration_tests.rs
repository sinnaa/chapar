//! # Integration Tests for Iran VPN Bypass
//!
//! Tests the interaction between rules parsing, network parsing, and state persistence.

use chapar::network::{parse_physical_gateway, parse_vpn_status, PhysicalGateway};
use chapar::rules::parse_cidr_text;
use chapar::state::BypassState;
use tempfile::NamedTempFile;

#[test]
fn test_rules_and_state_integration() {
    let raw_rules = r#"
# IRNIC Subnets
2.57.3.0/24
2.144.0.0/14
5.1.43.0/24
# Domestic CDNs
185.143.232.0/22
185.188.104.0/22
"#;
    let cidrs = parse_cidr_text(raw_rules);
    assert_eq!(cidrs.len(), 5);

    let temp_state_file = NamedTempFile::new().expect("Failed to create temp file");
    let state = BypassState {
        active: true,
        gateway: "192.168.31.1".to_string(),
        interface: "en0".to_string(),
        vpn_interface: Some("utun5".to_string()),
        route_count: cidrs.len(),
        activated_at: BypassState::current_timestamp(),
        routes: cidrs.clone(),
        split_dns_active: true,
        pf_bypass_active: false,
    };

    // Save and verify reloading
    state.save_to_path(temp_state_file.path()).expect("Failed to save state");
    let loaded = BypassState::load_from_path(temp_state_file.path()).expect("Failed to load state");

    assert_eq!(loaded.route_count, 5);
    assert!(loaded.active);
    assert_eq!(loaded.routes, cidrs);
    assert_eq!(loaded.gateway, "192.168.31.1");
}

#[test]
fn test_network_discovery_and_state_pipeline() {
    let mock_netstat = r#"
Destination        Gateway            Flags               Netif Expire
default            link#26            UCSg                utun5       
default            192.168.1.254      UGScIg                en0       
"#;
    let mock_ps = "user 1234 1.0 0.1 ExpressVPN PacketTunnel.appex";

    let gw = parse_physical_gateway(mock_netstat).expect("Physical gateway should be discovered");
    let vpn = parse_vpn_status(mock_ps, mock_netstat);

    assert_eq!(
        gw,
        PhysicalGateway {
            ip: "192.168.1.254".to_string(),
            interface: "en0".to_string(),
        }
    );
    assert!(vpn.is_running);
    assert_eq!(vpn.tunnel_interface, Some("utun5".to_string()));

    let mut state = BypassState::default();
    state.gateway = gw.ip;
    state.interface = gw.interface;
    state.vpn_interface = vpn.tunnel_interface;

    assert_eq!(state.gateway, "192.168.1.254");
    assert_eq!(state.interface, "en0");
    assert_eq!(state.vpn_interface, Some("utun5".to_string()));
}
