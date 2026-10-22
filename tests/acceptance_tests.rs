//! Acceptance Tests for Chapar
//!
//! Validates business requirements and acceptance criteria:
//! 1. Raycast scripts meet all Raycast metadata standards and execute cleanly.
//! 2. Key Iranian platforms (Digikala, Aparat, Snapp, Shaparak) are verified to match
//!    the repository's CIDR subnets.
//! 3. Foreign IPs (Google, Cloudflare, GitHub) are verified to NOT match the subnets.

use chapar::rules::fetch_and_merge_rules;
use duct::cmd;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// Helper function to check if an IPv4 address falls within a CIDR subnet.
fn ip_in_cidr(ip_str: &str, cidr_str: &str) -> bool {
    let ip: Ipv4Addr = match ip_str.parse() {
        Ok(addr) => addr,
        Err(_) => return false,
    };
    let parts: Vec<&str> = cidr_str.split('/').collect();
    if parts.len() != 2 {
        return false;
    }
    let net: Ipv4Addr = match parts[0].parse() {
        Ok(addr) => addr,
        Err(_) => return false,
    };
    let prefix: u32 = match parts[1].parse() {
        Ok(p) if p <= 32 => p,
        _ => return false,
    };

    let mask = if prefix == 0 {
        0u32
    } else {
        !((1u32 << (32 - prefix)) - 1)
    };

    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

#[test]
fn test_acceptance_raycast_script_metadata() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let raycast_dir = manifest_dir.join("scripts").join("raycast");

    let toggle_script = raycast_dir.join("chapar-toggle.sh");
    let status_script = raycast_dir.join("chapar-status.sh");
    let control_script = raycast_dir.join("chapar-control.sh");

    assert!(toggle_script.exists(), "Toggle script must exist");
    assert!(status_script.exists(), "Status script must exist");
    assert!(control_script.exists(), "Control script must exist");

    let toggle_content = fs::read_to_string(&toggle_script).unwrap();
    assert!(toggle_content.contains("@raycast.schemaVersion 1"));
    assert!(toggle_content.contains("@raycast.title Toggle Chapar"));
    assert!(toggle_content.contains("@raycast.mode silent"));

    let status_content = fs::read_to_string(&status_script).unwrap();
    assert!(status_content.contains("@raycast.schemaVersion 1"));
    assert!(status_content.contains("@raycast.title Chapar Status"));
    assert!(status_content.contains("@raycast.mode inline"));

    let control_content = fs::read_to_string(&control_script).unwrap();
    assert!(control_content.contains("@raycast.schemaVersion 1"));
    assert!(control_content.contains("@raycast.title Chapar Control"));
    assert!(control_content.contains("@raycast.mode compact"));
}

#[test]
fn test_acceptance_raycast_status_script_execution() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("scripts").join("raycast").join("chapar-status.sh");

    let output = cmd!("bash", script)
        .read()
        .expect("Failed to execute Raycast status script");

    let trimmed = output.trim();
    assert!(!trimmed.is_empty());
    assert!(trimmed.contains("Active:") || trimmed.contains("Inactive:") || trimmed.contains("Not Installed"));
}

#[test]
fn test_acceptance_iran_critical_services_subnet_coverage() {
    let cidrs = fetch_and_merge_rules(false, |_| {}).expect("Should load CIDR rules");
    assert!(cidrs.len() > 1000, "Should have over 1000 Iranian CIDR blocks");

    let services = [
        ("Digikala", "185.188.104.10"),
        ("Aparat", "185.147.179.11"),
        ("Snapp", "185.143.233.122"),
        ("Shaparak", "185.167.73.34"),
    ];

    for (name, ip) in services {
        let covered = cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr));
        assert!(
            covered,
            "Acceptance failure: Critical Iranian service {} ({}) is NOT covered by Iranian CIDR rules!",
            name, ip
        );
    }

    let foreign = [
        ("Google DNS", "8.8.8.8"),
        ("Cloudflare DNS", "1.1.1.1"),
        ("GitHub", "140.82.121.4"),
    ];

    for (name, ip) in foreign {
        let accidentally_covered = cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr));
        assert!(
            !accidentally_covered,
            "Acceptance failure: Foreign service {} ({}) was incorrectly classified as Iranian!",
            name, ip
        );
    }
}
