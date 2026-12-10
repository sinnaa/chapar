//! # State Management Module
//!
//! This module handles persisting and retrieving the runtime state of the
//! Iran VPN Bypass tool. When routes are injected into the macOS kernel
//! routing table, we record:
//!
//! 1. Whether the bypass is currently enabled.
//! 2. Which physical gateway IP (e.g., `192.168.31.1`) and network interface (e.g., `en0`) were used.
//! 3. The exact list of CIDR subnets that were added, so that `stop` can cleanly remove them.
//! 4. Timestamps for monitoring and Raycast UI display.
//!
//! In Rust, `serde` (serialization/deserialization) makes it trivial to convert
//! our strongly typed struct `BypassState` to and from a JSON file on disk.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Global path to the temporary runtime state file.
/// We store this in `/tmp/` so that both non-root users (like Raycast or normal terminal shells)
/// and root (`sudo`) can read and write the state without permission conflicts.
pub const STATE_FILE_PATH: &str = "/tmp/chapar-state.json";
pub const LEGACY_STATE_FILE_PATH: &str = "/tmp/iran-vpn-bypass-state.json";

/// Represents the active state of the VPN bypass.
///
/// `#[derive(Debug, Clone, Serialize, Deserialize)]` tells Rust's compiler
/// to automatically generate implementations for:
/// - `Debug`: Printable via `println!("{:?}", state)`
/// - `Clone`: Can be duplicated with `.clone()`
/// - `Serialize`: Can be converted into JSON/YAML/etc.
/// - `Deserialize`: Can be parsed from JSON/YAML/etc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassState {
    /// True if routes are currently installed in the macOS kernel routing table.
    pub active: bool,

    /// The physical gateway IP address used as the next-hop router (e.g. "192.168.31.1").
    pub gateway: String,

    /// The physical network interface connected to the local router (e.g. "en0").
    pub interface: String,

    /// The ExpressVPN tunnel interface detected at activation (e.g. "utun5").
    pub vpn_interface: Option<String>,

    /// Count of total active CIDR routes injected.
    pub route_count: usize,

    /// Unix timestamp (seconds) when the bypass was activated.
    pub activated_at: u64,

    /// The exact list of CIDRs installed. Retaining this list ensures that `stop`
    /// removes exactly the routes that were added, preventing stray routing entries.
    pub routes: Vec<String>,

    /// Whether split DNS (`/etc/resolver/ir`) is currently active.
    pub split_dns_active: bool,

    /// Whether a PF firewall bypass anchor (`chapar`) is active.
    #[serde(default)]
    pub pf_bypass_active: bool,
}

impl Default for BypassState {
    /// Returns a default inactive state.
    /// In Rust, implementing `Default` is an idiomatic way to provide standard initial values.
    fn default() -> Self {
        Self {
            active: false,
            gateway: String::new(),
            interface: String::new(),
            vpn_interface: None,
            route_count: 0,
            activated_at: 0,
            routes: Vec::new(),
            split_dns_active: false,
            pf_bypass_active: false,
        }
    }
}

impl BypassState {
    /// Loads the current state from disk.
    /// If the state file does not exist, checks for legacy state file, otherwise returns default.
    pub fn load() -> Result<Self> {
        let path = Path::new(STATE_FILE_PATH);
        if path.exists() {
            return Self::load_from_path(path);
        }
        let legacy = Path::new(LEGACY_STATE_FILE_PATH);
        if legacy.exists() {
            if let Ok(st) = Self::load_from_path(legacy) {
                let _ = st.save();
                return Ok(st);
            }
        }
        Ok(Self::default())
    }

    /// Loads the state from a specific path. Useful for tests.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }

        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read state file at {}", path.display()))?;

        let state: Self = serde_json::from_str(&content)
            .with_context(|| "Failed to parse state JSON file")?;

        Ok(state)
    }

    /// Saves the current state to disk as formatted JSON.
    pub fn save(&self) -> Result<()> {
        self.save_to_path(Path::new(STATE_FILE_PATH))
    }

    /// Saves the state to a specific path. Useful for tests.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .with_context(|| "Failed to serialize state to JSON")?;

        fs::write(path, json)
            .with_context(|| format!("Failed to write state file at {}", path.display()))?;

        Ok(())
    }

    /// Resets the state file to inactive and removes state files.
    pub fn clear() -> Result<()> {
        let _ = fs::remove_file(STATE_FILE_PATH);
        let _ = fs::remove_file(LEGACY_STATE_FILE_PATH);
        Ok(())
    }

    /// Returns the current Unix timestamp in seconds.
    pub fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Formats the uptime or duration since activation as a human-readable string.
    pub fn uptime_formatted(&self) -> String {
        if !self.active || self.activated_at == 0 {
            return "Inactive".to_string();
        }

        let now = Self::current_timestamp();
        let elapsed = now.saturating_sub(self.activated_at);

        let hours = elapsed / 3600;
        let minutes = (elapsed % 3600) / 60;
        let seconds = elapsed % 60;

        if hours > 0 {
            format!("{}h {}m {}s", hours, minutes, seconds)
        } else if minutes > 0 {
            format!("{}m {}s", minutes, seconds)
        } else {
            format!("{}s", seconds)
        }
    }
}

/// Helper function to resolve the application cache directory (`~/.cache/iran-vpn-bypass`).
pub fn get_cache_dir() -> Result<PathBuf> {
    let home = std::env::var("HOME").context("HOME environment variable is not set")?;
    let cache_dir = PathBuf::from(home).join(".cache").join("chapar");
    if !cache_dir.exists() {
        fs::create_dir_all(&cache_dir)
            .with_context(|| format!("Failed to create cache directory at {}", cache_dir.display()))?;
    }
    Ok(cache_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_state_default() {
        let state = BypassState::default();
        assert!(!state.active);
        assert_eq!(state.route_count, 0);
        assert!(state.routes.is_empty());
        assert_eq!(state.gateway, "");
        assert_eq!(state.uptime_formatted(), "Inactive");
    }

    #[test]
    fn test_serialization_roundtrip() {
        let state = BypassState {
            active: true,
            gateway: "192.168.31.1".to_string(),
            interface: "en0".to_string(),
            vpn_interface: Some("utun5".to_string()),
            route_count: 2,
            activated_at: 1700000000,
            routes: vec!["2.57.3.0/24".to_string(), "5.1.43.0/24".to_string()],
            split_dns_active: true,
            pf_bypass_active: true,
        };

        let json = serde_json::to_string(&state).expect("Serialization failed");
        let deserialized: BypassState = serde_json::from_str(&json).expect("Deserialization failed");
        assert_eq!(state, deserialized);
    }

    #[test]
    fn test_save_and_load_from_path() {
        let temp_file = NamedTempFile::new().expect("Failed to create temp file");
        let path = temp_file.path();

        let state = BypassState {
            active: true,
            gateway: "10.0.0.1".to_string(),
            interface: "en1".to_string(),
            vpn_interface: None,
            route_count: 1,
            activated_at: BypassState::current_timestamp(),
            routes: vec!["185.188.104.0/22".to_string()],
            split_dns_active: true,
            pf_bypass_active: false,
        };

        state.save_to_path(path).expect("Save to path failed");
        let loaded = BypassState::load_from_path(path).expect("Load from path failed");
        assert_eq!(state, loaded);
    }

    #[test]
    fn test_load_non_existent_file_returns_default() {
        let non_existent = Path::new("/tmp/non_existent_state_file_test_12345.json");
        let loaded = BypassState::load_from_path(non_existent).expect("Should succeed with default");
        assert_eq!(loaded, BypassState::default());
    }

    #[test]
    fn test_uptime_formatting() {
        let mut state = BypassState::default();
        assert_eq!(state.uptime_formatted(), "Inactive");

        state.active = true;
        let now = BypassState::current_timestamp();

        // 10 seconds ago
        state.activated_at = now - 10;
        assert_eq!(state.uptime_formatted(), "10s");

        // 2 minutes and 30 seconds ago
        state.activated_at = now - 150;
        assert_eq!(state.uptime_formatted(), "2m 30s");

        // 1 hour, 15 minutes, 5 seconds ago
        state.activated_at = now - (3600 + 15 * 60 + 5);
        assert_eq!(state.uptime_formatted(), "1h 15m 5s");
    }
}
