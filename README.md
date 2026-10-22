# Chapar

Chapar is a kernel-level split-tunneling utility for macOS designed to route domestic network traffic outside VPN tunnels (such as ExpressVPN) directly through your local ISP gateway, while preserving encrypted VPN routing for all international traffic.

---

## Background

On macOS 11 (Big Sur) and later, Apple deprecated legacy network kernel extensions (`kexts`) in favor of the `NetworkExtension` API. VPN providers such as ExpressVPN utilize `NEPacketTunnelProvider`, creating a virtual tunnel interface (`utun`) and setting a default route (`0.0.0.0/0`). ExpressVPN does not offer split-tunneling capabilities on macOS.

This routing behavior forces all outbound traffic through remote VPN exit nodes, which causes several issues for domestic services:
- Payment gateways and banking portals block non-domestic IP addresses.
- Government and administrative portals reject foreign connections.
- Domestic media and commercial platforms experience connection latency or access restrictions.

---

## How It Works

Chapar solves this at Layer 3 and Layer 7 using macOS native routing primitives:

### 1. Kernel Routing (Longest Prefix Match)
BSD kernel routing tables strictly enforce Longest Prefix Match (LPM). A route with a more specific subnet mask (`/12` through `/24`) takes precedence over the default route (`/0`).

When ExpressVPN is running, Chapar:
1. Identifies your physical network interface (e.g., `en0`) and local gateway IP (e.g., `192.168.1.1`).
2. Retrieves aggregated CIDR blocks from the upstream [Iran-v2ray-rules](https://github.com/chocolate4u/Iran-v2ray-rules) dataset (covering domestic ISP allocations and local CDN infrastructure).
3. Injects these routes into the macOS routing table concurrently using worker threads.

Packets addressed to domestic destinations exit directly through your physical gateway, completely bypassing the VPN. All other traffic remains routed through the VPN tunnel.

### 2. Split DNS Resolution
ExpressVPN routes DNS requests through its internal resolver (`100.64.100.3`). Certain domestic domains fail to resolve or resolve to foreign CDN edges when queried from outside.

Chapar creates a configuration at `/etc/resolver/ir` pointing to your local network resolver, ensuring `*.ir` domain lookups bypass VPN DNS and resolve through your local ISP.

---

## Installation

### Homebrew (Recommended)

```bash
brew tap sinnaa/tap
brew install chapar
```

Or install directly from the formula URL without tapping:

```bash
brew install https://raw.githubusercontent.com/sinnaa/homebrew-tap/main/Formula/chapar.rb
```

### From Source (Cargo)

Prerequisites: Rust toolchain (1.75+).

```bash
git clone https://github.com/sinnaa/chapar.git
cd chapar
cargo build --release
cp target/release/chapar /usr/local/bin/
```

Or install directly via Cargo:

```bash
cargo install --git https://github.com/sinnaa/chapar.git
```

---

## CLI Usage

### Check Status

Inspect whether split tunneling is active, check active route counts, and verify VPN status:

```bash
chapar status
```

For programmatic integrations (scripts, monitoring, Alfred, Raycast):

```bash
chapar status --json
```

### Start Split Tunneling

Applies domestic routes and split DNS:

```bash
sudo chapar start
```

Use `--refresh` to force re-downloading upstream rules rather than using the local cache:

```bash
sudo chapar start --refresh
```

### Stop Split Tunneling

Flushes all injected routes from the routing table and removes `/etc/resolver/ir`:

```bash
sudo chapar stop
```

### Toggle

Switches between active and inactive states:

```bash
sudo chapar toggle
```

### Update Cached Rules

Fetches the latest subnets from upstream without modifying current routes:

```bash
chapar update
```

---

## Raycast Integration

Chapar provides native Raycast Script Commands in `scripts/raycast/`:

| Command | File | Mode | Description |
| :--- | :--- | :--- | :--- |
| **Toggle Chapar** | `chapar-toggle.sh` | Silent | One-click toggle with HUD status confirmation |
| **Chapar Status** | `chapar-status.sh` | Inline | Displays real-time status badge in search bar |
| **Chapar Control** | `chapar-control.sh` | Compact | Dropdown menu for all operations |

### Setup in Raycast:
1. Open Raycast Preferences (`Cmd + ,`) and navigate to **Extensions**.
2. Click **Add Extension** (`+`) -> **Add Script Directory**.
3. Select the `scripts/raycast` directory from this repository.

### Optional: Passwordless Execution
Modifying kernel routing tables requires root privileges. By default, Raycast triggers macOS's native administrator prompt. To allow Chapar to toggle silently without password prompts, add an entry to `/etc/sudoers.d/`:

```bash
sudo visudo -f /etc/sudoers.d/chapar
```

Add the following rule (replace `<username>` with your macOS user):

```sudoers
<username> ALL=(ALL) NOPASSWD: /usr/local/bin/chapar, /Users/<username>/.local/bin/chapar
```

---

## Architecture

```
chapar/
├── src/
│   ├── main.rs      # CLI parsing, subcommands, output formatting
│   ├── network.rs   # Physical interface discovery and VPN detection
│   ├── router.rs    # Parallel route injection and /etc/resolver configuration
│   ├── rules.rs     # Upstream rule fetching, caching, and CIDR validation
│   └── state.rs     # Runtime state serialization and persistence
├── tests/
│   ├── integration_tests.rs
│   ├── system_tests.rs
│   └── acceptance_tests.rs
├── scripts/raycast/
│   ├── chapar-toggle.sh
│   ├── chapar-status.sh
│   └── chapar-control.sh
└── Formula/
    └── chapar.rb
```

---

## Testing

Chapar includes a test suite spanning unit tests, integration tests, system tests, and acceptance tests.

Run the test suite:

```bash
cargo test
```

Test coverage includes:
- Subnet validation and CIDR parsing logic
- Routing table string formatting and privilege verification
- Network interface and VPN process parsing
- State file serialization roundtrips
- Upstream subnet containment benchmarks for critical domestic platforms (Digikala, Aparat, Snapp, Shaparak)
- Negative classification checks ensuring foreign endpoints (Google, Cloudflare, GitHub) are excluded

---

## License

MIT License. See [LICENSE](LICENSE) for details.
