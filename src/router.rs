//! # Router Module
//!
//! This module interacts directly with the macOS kernel routing table and the system
//! DNS resolver subsystem.
//!
//! ### Key Responsibilities:
//! 1. **Batch Route Injection (`route add`)**:
//!    Applies thousands of CIDR blocks to point to the local router gateway (e.g. `192.168.31.1`).
//!    We leverage `rayon`'s work-stealing thread pool to execute these additions concurrently,
//!    reducing what would normally take ~10-15 seconds down to ~1-2 seconds.
//!
//! 2. **Batch Route Deletion (`route delete`)**:
//!    Concurrently flushes added routes when `stop` is called.
//!
//! 3. **macOS Split DNS Resolver (`/etc/resolver/ir`)**:
//!    macOS features a native per-domain DNS resolver architecture. By placing a file at
//!    `/etc/resolver/<domain>`, macOS directs all DNS lookups for that domain to the
//!    specified nameserver. We set `/etc/resolver/ir` to query the physical gateway / local ISP,
//!    ensuring `.ir` domain lookups bypass ExpressVPN's DNS.
//!
//! # Rust Learning Note on Thread-Safe Counters:
//! When running operations across multiple threads with `rayon::par_iter()`, we cannot simply
//! mutate a standard integer `count += 1` without causing data races. Instead, we use
//! `std::sync::atomic::AtomicUsize`, which provides lock-free, atomic operations via hardware
//! primitives (`fetch_add`).

use anyhow::{bail, Context, Result};
use duct::cmd;
use rayon::prelude::*;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const RESOLVER_DIR: &str = "/etc/resolver";
pub const RESOLVER_IR_FILE: &str = "/etc/resolver/ir";
pub const PF_ANCHOR_NAME: &str = "chapar";
pub const PF_TABLE_NAME: &str = "chapar_domestic";

/// Checks whether the current process is running with root (`sudo`) privileges.
/// Modifying the macOS kernel routing table requires root (UID 0).
pub fn check_is_root() -> bool {
    // libc::geteuid() returns the Effective User ID of the process.
    // An ID of 0 signifies superuser (root).
    unsafe { libc::geteuid() == 0 }
}

/// Applies a list of CIDR routes to the macOS routing table via the specified gateway.
///
/// # Arguments
/// * `cidrs` - The slice of CIDR strings to add (e.g., `["2.57.3.0/24", ...]`).
/// * `gateway` - The physical gateway IP address (e.g., `"192.168.31.1"`).
/// * `progress_callback` - A closure reporting progress milestones.
pub fn apply_routes<F>(cidrs: &[String], gateway: &str, mut progress_callback: F) -> Result<usize>
where
    F: FnMut(&str),
{
    if !check_is_root() {
        bail!(
            "Administrator (sudo) privileges are required to modify network routing tables.\n\
             Please re-run this command with: sudo iran-vpn-bypass start"
        );
    }

    progress_callback(&format!(
        "Adding {} routes via gateway {} in parallel...",
        cidrs.len(),
        gateway
    ));

    let success_count = AtomicUsize::new(0);
    let skipped_or_error_count = AtomicUsize::new(0);

    // Parallel processing with Rayon:
    // `par_iter()` splits the collection across all available CPU cores.
    cidrs.par_iter().for_each(|cidr| {
        // macOS BSD route syntax:
        // `route -q -n add -net <CIDR> <GATEWAY>`
        // -q: Quiet mode (suppress output)
        // -n: Numeric only (do not attempt slow DNS reverse-lookups)
        // -net: Specify network destination
        let res = cmd!("route", "-q", "-n", "add", "-net", cidr, gateway)
            .stdout_null()
            .stderr_null()
            .run();

        match res {
            Ok(_) => {
                success_count.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                // If a route already exists (e.g. from an earlier partial run),
                // macOS returns code 1. We treat this gracefully.
                skipped_or_error_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let installed = success_count.load(Ordering::Relaxed);
    let existing_or_err = skipped_or_error_count.load(Ordering::Relaxed);

    progress_callback(&format!(
        "Installed {} new routes ({} already existed or skipped).",
        installed, existing_or_err
    ));

    Ok(installed + existing_or_err)
}

/// Concurrently removes the specified list of CIDR routes from the macOS routing table.
pub fn delete_routes<F>(cidrs: &[String], mut progress_callback: F) -> Result<usize>
where
    F: FnMut(&str),
{
    if !check_is_root() {
        bail!(
            "Administrator (sudo) privileges are required to modify network routing tables.\n\
             Please re-run this command with: sudo iran-vpn-bypass stop"
        );
    }

    progress_callback(&format!("Flushing {} routes in parallel...", cidrs.len()));

    let deleted_count = AtomicUsize::new(0);

    cidrs.par_iter().for_each(|cidr| {
        // macOS BSD route syntax for deletion:
        // `route -q -n delete -net <CIDR>`
        let res = cmd!("route", "-q", "-n", "delete", "-net", cidr)
            .stdout_null()
            .stderr_null()
            .run();

        if res.is_ok() {
            deleted_count.fetch_add(1, Ordering::Relaxed);
        }
    });

    let total = deleted_count.load(Ordering::Relaxed);
    progress_callback(&format!("Successfully removed {} routes.", total));

    Ok(total)
}

/// Formats the configuration file contents for macOS `/etc/resolver/ir`.
pub fn format_resolver_content(gateway_or_dns: &str) -> String {
    format!(
        "# Generated automatically by chapar\n\
         # Directs .ir domain lookups to the local gateway/DNS\n\
         nameserver {}\n",
        gateway_or_dns
    )
}

/// Configures macOS split DNS for `.ir` domains via `/etc/resolver/ir`.
pub fn setup_split_dns(gateway_or_dns: &str) -> Result<()> {
    if !check_is_root() {
        bail!("Root privileges required to configure /etc/resolver");
    }

    let dir = Path::new(RESOLVER_DIR);
    if !dir.exists() {
        fs::create_dir_all(dir).context("Failed to create /etc/resolver directory")?;
    }

    let content = format_resolver_content(gateway_or_dns);

    fs::write(RESOLVER_IR_FILE, content)
        .with_context(|| format!("Failed to write split DNS configuration to {}", RESOLVER_IR_FILE))?;

    Ok(())
}

/// Removes the `/etc/resolver/ir` split DNS configuration.
pub fn remove_split_dns() -> Result<()> {
    if !check_is_root() {
        bail!("Root privileges required to remove /etc/resolver/ir");
    }

    let file = Path::new(RESOLVER_IR_FILE);
    if file.exists() {
        fs::remove_file(file)
            .with_context(|| format!("Failed to remove {}", RESOLVER_IR_FILE))?;
    }

    Ok(())
}

/// Checks whether `pfctl -s info` reports PF as enabled.
pub fn is_pf_enabled(pf_info_output: &str) -> bool {
    pf_info_output
        .lines()
        .any(|line| line.trim().starts_with("Status: Enabled"))
}

/// Formats PF anchor rules allowing domestic CIDRs and local `.ir` DNS queries
/// to bypass VPN firewall anchors (such as `com.express.vpn`).
pub fn format_pf_anchor_rules(cidrs: &[String], interface: &str, gateway: &str) -> String {
    let mut rules = String::new();
    if !cidrs.is_empty() {
        rules.push_str(&format!(
            "table <{}> persist {{ {} }}\n",
            PF_TABLE_NAME,
            cidrs.join(", ")
        ));
        rules.push_str(&format!(
            "pass out quick on {} inet from any to <{}> keep state\n",
            interface, PF_TABLE_NAME
        ));
    }
    rules.push_str(&format!(
        "pass out quick on {} inet proto {{ udp, tcp }} from any to {} port 53 keep state\n",
        interface, gateway
    ));
    rules
}

/// Inserts `anchor "<anchor_name>" all` before `com.express.vpn` (preserving
/// ExpressVPN's requirement that its anchor remain the last filter rule),
/// or appends it at the end if `com.express.vpn` is not present.
/// Any existing `<anchor_name>` anchor lines are stripped first for idempotency.
pub fn insert_pf_anchor_into_ruleset(current_rules: &str, anchor_name: &str) -> String {
    let target_marker = format!("\"{}\"", anchor_name);
    let anchor_line = format!("anchor \"{}\" all", anchor_name);

    let mut result: Vec<String> = Vec::new();
    let mut inserted = false;

    for line in current_rules.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains(&target_marker) {
            continue;
        }
        if !inserted && trimmed.contains("com.express.vpn") {
            result.push(anchor_line.clone());
            inserted = true;
        }
        result.push(line.to_string());
    }

    if !inserted {
        result.push(anchor_line);
    }

    let mut out = result.join("\n");
    out.push('\n');
    out
}

/// Removes any line referencing `anchor "<anchor_name>"` from the PF filter ruleset.
pub fn remove_pf_anchor_from_ruleset(current_rules: &str, anchor_name: &str) -> String {
    let target_marker = format!("\"{}\"", anchor_name);
    let kept: Vec<&str> = current_rules
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.contains(&target_marker)
        })
        .collect();

    if kept.is_empty() {
        String::new()
    } else {
        let mut out = kept.join("\n");
        out.push('\n');
        out
    }
}

/// Configures a PF anchor (`chapar`) so bypassed domestic traffic and local DNS
/// queries are permitted when a VPN firewall (e.g. ExpressVPN Network Lock) is active.
///
/// Returns `Ok(true)` if PF is enabled and the anchor was installed, or `Ok(false)`
/// if PF is currently disabled.
pub fn setup_pf_bypass(cidrs: &[String], interface: &str, gateway: &str) -> Result<bool> {
    if !check_is_root() {
        bail!("Root privileges required to configure PF firewall bypass");
    }

    let info = cmd!("pfctl", "-s", "info")
        .stderr_to_stdout()
        .read()
        .unwrap_or_default();

    if !is_pf_enabled(&info) {
        return Ok(false);
    }

    let current_rules = cmd!("pfctl", "-sr")
        .stderr_null()
        .read()
        .unwrap_or_default();

    let updated_rules = insert_pf_anchor_into_ruleset(&current_rules, PF_ANCHOR_NAME);
    cmd!("pfctl", "-R", "-f", "-")
        .stdin_bytes(updated_rules)
        .stdout_null()
        .stderr_null()
        .run()
        .context("Failed to register chapar anchor in PF filter ruleset")?;

    let anchor_rules = format_pf_anchor_rules(cidrs, interface, gateway);
    cmd!("pfctl", "-a", PF_ANCHOR_NAME, "-f", "-")
        .stdin_bytes(anchor_rules)
        .stdout_null()
        .stderr_null()
        .run()
        .context("Failed to load PF bypass rules into chapar anchor")?;

    Ok(true)
}

/// Flushes the `chapar` PF anchor and removes it from the main PF filter ruleset.
pub fn remove_pf_bypass() -> Result<()> {
    if !check_is_root() {
        bail!("Root privileges required to remove PF firewall bypass");
    }

    let _ = cmd!("pfctl", "-a", PF_ANCHOR_NAME, "-F", "all")
        .stdout_null()
        .stderr_null()
        .run();

    if let Ok(current_rules) = cmd!("pfctl", "-sr").stderr_null().read() {
        if current_rules.contains(PF_ANCHOR_NAME) {
            let cleaned = remove_pf_anchor_from_ruleset(&current_rules, PF_ANCHOR_NAME);
            let _ = cmd!("pfctl", "-R", "-f", "-")
                .stdin_bytes(cleaned)
                .stdout_null()
                .stderr_null()
                .run();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_resolver_content() {
        let content = format_resolver_content("192.168.31.1");
        assert!(content.contains("nameserver 192.168.31.1"));
        assert!(content.contains("# Generated automatically by chapar"));
    }

    #[test]
    fn test_root_check_returns_bool() {
        // Just verify check_is_root executes without crashing
        let _ = check_is_root();
    }

    #[test]
    fn test_is_pf_enabled() {
        assert!(is_pf_enabled("Status: Enabled for 0 days 00:42:10\nDebug: Urgent\n"));
        assert!(!is_pf_enabled("Status: Disabled\n"));
    }

    #[test]
    fn test_format_pf_anchor_rules() {
        let cidrs = vec!["2.57.3.0/24".to_string(), "185.188.104.0/22".to_string()];
        let rules = format_pf_anchor_rules(&cidrs, "en0", "192.168.31.1");
        assert!(rules.contains("table <chapar_domestic> persist { 2.57.3.0/24, 185.188.104.0/22 }"));
        assert!(rules.contains("pass out quick on en0 inet from any to <chapar_domestic> keep state"));
        assert!(rules.contains("pass out quick on en0 inet proto { udp, tcp } from any to 192.168.31.1 port 53 keep state"));
    }

    #[test]
    fn test_insert_pf_anchor_before_expressvpn() {
        let current = "anchor \"com.apple/*\" all\nanchor \"com.express.vpn/*\" all\n";
        let updated = insert_pf_anchor_into_ruleset(current, "chapar");
        assert_eq!(
            updated,
            "anchor \"com.apple/*\" all\nanchor \"chapar\" all\nanchor \"com.express.vpn/*\" all\n"
        );
        // Idempotent when run twice
        let updated_twice = insert_pf_anchor_into_ruleset(&updated, "chapar");
        assert_eq!(updated_twice, updated);
    }

    #[test]
    fn test_remove_pf_anchor_from_ruleset() {
        let current = "anchor \"com.apple/*\" all\nanchor \"chapar\" all\nanchor \"com.express.vpn/*\" all\n";
        let cleaned = remove_pf_anchor_from_ruleset(current, "chapar");
        assert_eq!(
            cleaned,
            "anchor \"com.apple/*\" all\nanchor \"com.express.vpn/*\" all\n"
        );
    }
}
