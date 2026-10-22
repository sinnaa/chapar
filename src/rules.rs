//! # Rules Manager Module
//!
//! This module downloads, parses, and caches the Iranian IP routing lists from
//! the official [Iran-v2ray-rules](https://github.com/chocolate4u/Iran-v2ray-rules) repository.
//!
//! The repository generates updated releases daily. We combine:
//! 1. `text/ir.txt` - Comprehensive Iranian IP allocations (NIC / RIPE NCC).
//! 2. `text/arvancloud.txt` - ArvanCloud domestic CDN edge and hosting IP ranges.
//! 3. `text/derakcloud.txt` - DerakCloud domestic CDN IP ranges.
//! 4. `text/iranserver.txt` - IranServer datacenter IP blocks.
//! 5. `text/parspack.txt` - ParsPack cloud and datacenter IP blocks.
//!
//! By merging these sources into a deduplicated set of CIDRs, we cover nearly 100%
//! of all Iranian internet infrastructure, hosting, and banking services.
//!
//! # Rust Learning Note on Collections & Deduplication:
//! We use a `BTreeSet<String>` to collect CIDRs. Unlike a `Vec`, a `BTreeSet`:
//! - Guarantees all elements are unique (automatic deduplication).
//! - Keeps elements in sorted order.
//! - Has $O(\log n)$ insertion time.

use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use crate::state::get_cache_dir;

/// List of remote URLs from the `release` branch of `Chocolate4U/Iran-v2ray-rules`.
const RULE_URLS: &[(&str, &str)] = &[
    ("Iran GeoIP Subnets", "https://raw.githubusercontent.com/chocolate4u/Iran-v2ray-rules/release/text/ir.txt"),
    ("ArvanCloud CDN", "https://raw.githubusercontent.com/chocolate4u/Iran-v2ray-rules/release/text/arvancloud.txt"),
    ("DerakCloud CDN", "https://raw.githubusercontent.com/chocolate4u/Iran-v2ray-rules/release/text/derakcloud.txt"),
    ("IranServer Datacenters", "https://raw.githubusercontent.com/chocolate4u/Iran-v2ray-rules/release/text/iranserver.txt"),
    ("ParsPack Datacenters", "https://raw.githubusercontent.com/chocolate4u/Iran-v2ray-rules/release/text/parspack.txt"),
];

/// Returns the path to the cached CIDR list file (`~/.cache/iran-vpn-bypass/cidrs.txt`).
fn get_cache_file_path() -> Result<PathBuf> {
    let dir = get_cache_dir()?;
    Ok(dir.join("cidrs.txt"))
}

/// Validates whether a string is a valid IPv4 CIDR block (e.g., "185.143.232.0/22").
///
/// In Rust, standard library `std::net::Ipv4Addr` provides parsing for IP addresses.
pub fn is_valid_ipv4_cidr(cidr: &str) -> bool {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        return false;
    }

    // Validate the IP portion
    if parts[0].parse::<Ipv4Addr>().is_err() {
        return false;
    }

    // Validate the prefix length (0 to 32)
    match parts[1].parse::<u8>() {
        Ok(prefix) => prefix <= 32,
        Err(_) => false,
    }
}

/// Parses a multiline text block, filtering out comments and blank lines,
/// validating IPv4 CIDRs, and returning a deduplicated, sorted list.
pub fn parse_cidr_text(text: &str) -> Vec<String> {
    let mut unique = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if is_valid_ipv4_cidr(trimmed) {
            unique.insert(trimmed.to_string());
        }
    }
    unique.into_iter().collect()
}

/// Downloads and merges all CIDR rules from GitHub.
///
/// # Arguments
/// * `force_refresh` - If false and a local cache exists, loads from the cache immediately.
/// * `progress_callback` - A closure to report progress messages to the CLI or UI.
pub fn fetch_and_merge_rules<F>(force_refresh: bool, mut progress_callback: F) -> Result<Vec<String>>
where
    F: FnMut(&str),
{
    let cache_file = get_cache_file_path()?;

    // If cache exists and force_refresh is false, read directly from disk
    if !force_refresh && cache_file.exists() {
        progress_callback("Loading cached Iranian CIDR rules from disk...");
        let content = fs::read_to_string(&cache_file)
            .with_context(|| format!("Failed to read cache file at {}", cache_file.display()))?;

        let cidrs = parse_cidr_text(&content);
        if !cidrs.is_empty() {
            progress_callback(&format!("Loaded {} cached CIDRs successfully.", cidrs.len()));
            return Ok(cidrs);
        }
    }

    // Download rules over HTTPS using `ureq`
    progress_callback("Fetching latest routing rules from GitHub (Iran-v2ray-rules)...");
    let mut unique_cidrs = BTreeSet::new();

    // Create a reusable ureq HTTP agent with standard timeouts
    let agent = ureq::AgentBuilder::new()
        .timeout_read(std::time::Duration::from_secs(15))
        .timeout_write(std::time::Duration::from_secs(15))
        .build();

    for (label, url) in RULE_URLS {
        progress_callback(&format!("Downloading {}...", label));
        match agent.get(url).call() {
            Ok(response) => {
                if let Ok(text) = response.into_string() {
                    let parsed = parse_cidr_text(&text);
                    let count = parsed.len();
                    for cidr in parsed {
                        unique_cidrs.insert(cidr);
                    }
                    progress_callback(&format!("  -> Processed {} entries from {}", count, label));
                }
            }
            Err(err) => {
                // If one CDN list fails (e.g. intermittent GitHub CDN issue), log and continue
                progress_callback(&format!("  [!] Warning: Failed to fetch {}: {}", label, err));
            }
        }
    }

    if unique_cidrs.is_empty() {
        // If download failed but we have a cache file, fall back to it
        if cache_file.exists() {
            progress_callback("Network fetch returned empty list; falling back to existing cache...");
            return fetch_and_merge_rules(false, progress_callback);
        }
        anyhow::bail!("No CIDRs could be retrieved. Please check your internet connection.");
    }

    // Convert BTreeSet into a Vec<String>
    let cidrs_vec: Vec<String> = unique_cidrs.into_iter().collect();

    // Save to cache file for fast offline use next time
    let serialized = cidrs_vec.join("\n");
    if let Err(e) = fs::write(&cache_file, serialized) {
        progress_callback(&format!("  [!] Warning: Failed to write cache: {}", e));
    } else {
        progress_callback(&format!(
            "Cached {} unique CIDR routes to {}",
            cidrs_vec.len(),
            cache_file.display()
        ));
    }

    Ok(cidrs_vec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_ipv4_cidrs() {
        assert!(is_valid_ipv4_cidr("0.0.0.0/0"));
        assert!(is_valid_ipv4_cidr("185.188.104.0/22"));
        assert!(is_valid_ipv4_cidr("10.0.0.1/32"));
        assert!(is_valid_ipv4_cidr("2.57.3.0/24"));
        assert!(is_valid_ipv4_cidr("192.168.1.0/16"));
    }

    #[test]
    fn test_invalid_ipv4_cidrs() {
        assert!(!is_valid_ipv4_cidr("256.0.0.1/24")); // Octet > 255
        assert!(!is_valid_ipv4_cidr("1.2.3.4/33")); // Prefix > 32
        assert!(!is_valid_ipv4_cidr("1.2.3.4/-1")); // Negative prefix
        assert!(!is_valid_ipv4_cidr("not-an-ip/24")); // Non-numeric
        assert!(!is_valid_ipv4_cidr("1.2.3.4")); // Missing slash
        assert!(!is_valid_ipv4_cidr("1.2.3.4/")); // Missing prefix number
        assert!(!is_valid_ipv4_cidr("2001:db8::/32")); // IPv6 should be rejected for IPv4 route table
        assert!(!is_valid_ipv4_cidr("")); // Empty string
    }

    #[test]
    fn test_parse_cidr_text_filtering_and_deduplication() {
        let raw = r#"
# Comment header
2.57.3.0/24
2.57.3.0/24  
   5.1.43.0/24   
# Intermediate comment

invalid-ip/24
256.1.1.1/24
2001:470:d:9bd::/64
5.1.43.0/24
"#;
        let parsed = parse_cidr_text(raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed, vec!["2.57.3.0/24", "5.1.43.0/24"]);
    }
}
