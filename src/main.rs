//! Chapar - Split-tunneling utility for macOS.
//!
//! Routes domestic Iranian network prefixes outside VPN tunnels via the physical
//! gateway, while preserving VPN routing for general internet traffic.

use chapar::network::{detect_expressvpn, get_physical_gateway, query_route_interface};
use chapar::router::{
    apply_routes, check_is_root, delete_routes, remove_pf_bypass, remove_split_dns,
    setup_pf_bypass, setup_split_dns,
};
use chapar::rules::fetch_and_merge_rules;
use chapar::state::BypassState;

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "chapar",
    version = env!("CARGO_PKG_VERSION"),
    about = "Split-tunneling utility for macOS to route domestic traffic outside VPN tunnels",
    long_about = "Injects Iranian CIDR subnets from Iran-v2ray-rules into the macOS kernel routing table\n\
                  so domestic traffic bypasses the VPN tunnel and exits directly via the physical gateway."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start split tunneling (apply routes and configure split DNS)
    Start {
        /// Force re-download the latest CIDR rules from upstream
        #[arg(short, long)]
        refresh: bool,
    },

    /// Stop split tunneling (flush applied routes and restore DNS)
    Stop,

    /// Toggle split tunneling state
    Toggle,

    /// Display current routing and VPN tunnel status
    Status {
        /// Output status in JSON format
        #[arg(short, long)]
        json: bool,
    },

    /// Update cached routing rules from upstream
    Update,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Start { refresh } => handle_start(refresh),
        Commands::Stop => handle_stop(),
        Commands::Toggle => handle_toggle(),
        Commands::Status { json } => handle_status(json),
        Commands::Update => handle_update(),
    }
}

fn handle_start(force_refresh: bool) -> Result<()> {
    if !check_is_root() {
        eprintln!(
            "{}: Administrator privileges required to modify routing tables.",
            "error".bold().red()
        );
        eprintln!("Run with: {}", "sudo chapar start".bold().yellow());
        std::process::exit(1);
    }

    let start_time = Instant::now();

    // 1. Detect physical gateway
    let gateway = get_physical_gateway()?;
    println!(
        "Detected physical gateway: {} ({})",
        gateway.ip.bold().green(),
        gateway.interface.bold().green()
    );

    // 2. Detect VPN status
    let vpn_info = detect_expressvpn();
    if vpn_info.is_running {
        println!(
            "Detected VPN tunnel: {} ({})",
            "Active".bold().green(),
            vpn_info.tunnel_interface.as_deref().unwrap_or("unknown").bold().yellow()
        );
    } else {
        println!("Note: ExpressVPN is not currently running. Applying routes to physical gateway.");
    }

    // 3. Download/load rules
    let spinner = ProgressBar::new_spinner();
    spinner.set_style(
        ProgressStyle::default_spinner()
            .tick_chars("-\\|/")
            .template("{spinner} {msg}")?,
    );
    spinner.enable_steady_tick(std::time::Duration::from_millis(80));

    let cidrs = fetch_and_merge_rules(force_refresh, |msg| {
        spinner.set_message(msg.to_string());
    })?;
    spinner.finish_and_clear();
    println!("Loaded {} unique domestic CIDR subnets.", cidrs.len());

    // 4. Inject routes in parallel
    let applied = apply_routes(&cidrs, &gateway.ip, |msg| {
        println!("  {}", msg);
    })?;

    // 5. Setup split DNS for .ir
    if let Err(e) = setup_split_dns(&gateway.ip) {
        eprintln!("Warning: Failed to configure /etc/resolver/ir: {}", e);
    } else {
        println!("Configured split DNS for *.ir via {}", gateway.ip.green());
    }

    // 6. Configure PF firewall bypass if PF is active (e.g. ExpressVPN Network Lock)
    let pf_bypass_active = match setup_pf_bypass(&cidrs, &gateway.interface, &gateway.ip) {
        Ok(true) => {
            println!(
                "Configured PF firewall bypass on {} ({}).",
                gateway.interface.green(),
                "chapar anchor".green()
            );
            true
        }
        Ok(false) => false,
        Err(e) => {
            eprintln!("Warning: Failed to configure PF firewall bypass: {}", e);
            false
        }
    };

    // Save runtime state
    let state = BypassState {
        active: true,
        gateway: gateway.ip.clone(),
        interface: gateway.interface.clone(),
        vpn_interface: vpn_info.tunnel_interface,
        route_count: applied,
        activated_at: BypassState::current_timestamp(),
        routes: cidrs,
        split_dns_active: true,
        pf_bypass_active,
    };
    state.save()?;

    // Self-test route verification
    let test_ir_ip = "185.188.104.10";
    if let Ok(iface) = query_route_interface(test_ir_ip) {
        let mode = if iface == gateway.interface {
            "DIRECT (Bypassing VPN)".green()
        } else {
            "TUNNELED".yellow()
        };
        println!("Route check [{}]: egress via {} [{}]", test_ir_ip, iface, mode);
    }

    let test_vpn_ip = "8.8.8.8";
    if let Ok(iface) = query_route_interface(test_vpn_ip) {
        let mode = if iface.starts_with("utun") {
            "TUNNELED (Protected by VPN)".green()
        } else {
            "DIRECT".yellow()
        };
        println!("Route check [{}]: egress via {} [{}]", test_vpn_ip, iface, mode);
    }

    println!(
        "Split tunneling activated successfully in {:.2}s.",
        start_time.elapsed().as_secs_f64()
    );
    Ok(())
}

fn handle_stop() -> Result<()> {
    if !check_is_root() {
        eprintln!(
            "{}: Administrator privileges required to modify routing tables.",
            "error".bold().red()
        );
        eprintln!("Run with: {}", "sudo chapar stop".bold().yellow());
        std::process::exit(1);
    }

    let state = BypassState::load()?;
    let routes_to_delete = if !state.routes.is_empty() {
        state.routes.clone()
    } else {
        fetch_and_merge_rules(false, |_| {}).unwrap_or_default()
    };

    let resolver_exists = std::path::Path::new("/etc/resolver/ir").exists();
    if routes_to_delete.is_empty() && !resolver_exists && !state.pf_bypass_active {
        println!("Split tunneling is already inactive.");
        return Ok(());
    }

    let flushed = if !routes_to_delete.is_empty() {
        delete_routes(&routes_to_delete, |msg| {
            println!("  {}", msg);
        })?
    } else {
        0
    };

    let _ = remove_pf_bypass();
    let _ = remove_split_dns();
    BypassState::clear()?;

    println!("Split tunneling stopped. Flushed {} routes. All traffic returned to VPN.", flushed);
    Ok(())
}

fn handle_toggle() -> Result<()> {
    let state = BypassState::load().unwrap_or_default();
    let probe_ip = "185.188.104.10";
    let probe_iface = query_route_interface(probe_ip).unwrap_or_default();
    let resolver_exists = std::path::Path::new("/etc/resolver/ir").exists();
    let kernel_active = (!probe_iface.is_empty() && !probe_iface.starts_with("utun")) || resolver_exists;

    if state.active || kernel_active {
        handle_stop()
    } else {
        handle_start(false)
    }
}

fn handle_status(json_mode: bool) -> Result<()> {
    let mut state = BypassState::load().unwrap_or_default();
    let vpn_info = detect_expressvpn();

    // Verify against kernel routing table reality
    let probe_ip = "185.188.104.10";
    let probe_iface = query_route_interface(probe_ip).unwrap_or_default();
    let resolver_exists = std::path::Path::new("/etc/resolver/ir").exists();
    let physical_gw = get_physical_gateway().ok();

    let kernel_active = if let Some(ref gw) = physical_gw {
        probe_iface == gw.interface || resolver_exists
    } else {
        resolver_exists
    };

    let is_active = state.active || kernel_active;
    if !state.active && kernel_active {
        state.active = true;
        if let Some(ref gw) = physical_gw {
            state.gateway = gw.ip.clone();
            state.interface = gw.interface.clone();
        }
        state.split_dns_active = resolver_exists;
    }

    if json_mode {
        let json_output = serde_json::json!({
            "active": is_active,
            "route_count": state.route_count,
            "gateway": state.gateway,
            "interface": state.interface,
            "uptime": state.uptime_formatted(),
            "vpn_running": vpn_info.is_running,
            "vpn_interface": vpn_info.tunnel_interface,
            "split_dns": state.split_dns_active,
            "pf_bypass": state.pf_bypass_active,
        });
        println!("{}", serde_json::to_string_pretty(&json_output)?);
        return Ok(());
    }

    println!("Chapar Status:");
    println!(
        "  Split Tunnel:     {}",
        if is_active {
            "Active".bold().green()
        } else {
            "Inactive".bold().red()
        }
    );
    println!(
        "  ExpressVPN:       {}",
        if vpn_info.is_running {
            "Running".bold().green()
        } else {
            "Not Running".yellow()
        }
    );
    if let Some(tunnel) = vpn_info.tunnel_interface {
        println!("  VPN Tunnel:       {}", tunnel);
    }
    if is_active {
        println!("  Physical Gateway: {} ({})", state.gateway.bold(), state.interface);
        if state.route_count > 0 {
            println!("  Domestic Routes:  {}", state.route_count.to_string().bold().green());
        }
        println!(
            "  Split DNS:        {}",
            if state.split_dns_active {
                "Active (/etc/resolver/ir)".green()
            } else {
                "Disabled".yellow()
            }
        );
        if state.pf_bypass_active {
            println!("  PF Bypass:        {}", "Active (chapar anchor)".green());
        }
        println!("  Uptime:           {}", state.uptime_formatted());
    } else if let Some(ref gw) = physical_gw {
        println!("  Physical Gateway: {} ({})", gw.ip, gw.interface);
    }

    Ok(())
}

fn handle_update() -> Result<()> {
    println!("Updating domestic routing rules from upstream repository...");
    let cidrs = fetch_and_merge_rules(true, |msg| println!("  {}", msg))?;
    println!("Successfully updated and cached {} subnets.", cidrs.len());

    let state = BypassState::load().unwrap_or_default();
    if state.active {
        println!("Re-applying updated routes...");
        handle_start(false)?;
    }

    Ok(())
}
