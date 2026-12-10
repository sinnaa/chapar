//! System Tests for Chapar
//!
//! Tests the compiled executable end-to-end via CLI process invocation.

use duct::cmd;
use serde_json::Value;
use std::path::PathBuf;

/// Locates the compiled test binary.
fn get_binary_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let debug_bin = manifest_dir.join("target").join("debug").join("chapar");
    if debug_bin.exists() {
        return debug_bin;
    }
    let release_bin = manifest_dir.join("target").join("release").join("chapar");
    if release_bin.exists() {
        return release_bin;
    }
    panic!("Could not find compiled binary in target/debug or target/release");
}

#[test]
fn test_cli_help_flag() {
    let bin = get_binary_path();
    let output = cmd!(bin, "--help")
        .read()
        .expect("Failed to execute binary with --help");

    assert!(output.contains("Usage: chapar"));
    assert!(output.contains("start"));
    assert!(output.contains("stop"));
    assert!(output.contains("status"));
    assert!(output.contains("toggle"));
    assert!(output.contains("update"));
}

#[test]
fn test_cli_version_flag() {
    let bin = get_binary_path();
    let output = cmd!(bin, "--version")
        .read()
        .expect("Failed to execute binary with --version");

    assert!(output.contains(concat!("chapar ", env!("CARGO_PKG_VERSION"))));
}

#[test]
fn test_cli_status_human_output() {
    let bin = get_binary_path();
    let output = cmd!(bin, "status")
        .read()
        .expect("Failed to execute binary with status");

    assert!(output.contains("Chapar Status:"));
    assert!(output.contains("Split Tunnel:"));
    assert!(output.contains("ExpressVPN:"));
}

#[test]
fn test_cli_status_json_schema() {
    let bin = get_binary_path();
    let output = cmd!(bin, "status", "--json")
        .read()
        .expect("Failed to execute binary with status --json");

    let parsed: Value = serde_json::from_str(&output)
        .expect("status --json must return valid JSON");

    assert!(parsed.is_object());
    assert!(parsed.get("active").is_some());
    assert!(parsed.get("gateway").is_some());
    assert!(parsed.get("interface").is_some());
    assert!(parsed.get("route_count").is_some());
    assert!(parsed.get("vpn_running").is_some());
    assert!(parsed.get("vpn_interface").is_some());
    assert!(parsed.get("split_dns").is_some());
}

#[test]
fn test_cli_invalid_command() {
    let bin = get_binary_path();
    let result = cmd!(bin, "non-existent-subcommand")
        .stderr_to_stdout()
        .run();

    assert!(result.is_err() || !result.unwrap().status.success());
}

#[test]
fn test_cli_start_requires_root() {
    if unsafe { libc::geteuid() != 0 } {
        let bin = get_binary_path();
        let result = cmd!(bin, "start")
            .stderr_to_stdout()
            .unchecked()
            .run()
            .expect("Failed to launch command");

        assert_eq!(result.status.code(), Some(1));
    }
}
