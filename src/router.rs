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
}
