# sandmac

Isolated Apple Silicon Micro-VM and Sandbox engine for AI agents (`Virtualization.framework` + APFS Copy-on-Write + `VirtioSocket`).

## Architecture

- **Host VMM (`crates/sandmac`)**: Single Rust binary with a thin Objective-C `Virtualization.framework` bridge (`objc/vz_bridge.m`), signed with `com.apple.security.virtualization`.
- **APFS CoW Disks & Snapshots**: Base ext4 rootfs cloned per VM and snapshotted/rolled back in O(1) via `clonefile(2)`.
- **Guest Agent (`crates/sandmac-guest`)**: Static `aarch64-unknown-linux-musl` PID 1 init and `AF_VSOCK` (port 5000) agent for streaming `exec`, file transfer (`put`/`get`), `git diff`/`apply` patches, wall-clock sync, and `escape-check`.
- **Built-in Stdio MCP Server (`sandmac mcp`)**: Exposes 12 sandbox tools over JSON-RPC 2.0 (`vm_run`, `vm_up`, `vm_exec`, `vm_put`, `vm_get`, `vm_patch`, `vm_diff`, `vm_snapshot`, `vm_rollback`, `vm_escape_check`, `vm_ls`, `vm_down`).
- **Zero-Leak Host Defaults**:
  - Air-Gapped by default (zero NICs). Optional `--net-allow <domain>` attaches `VZFileHandleNetworkDeviceAttachment` to a host-side Rust `smoltcp` Egress proxy that enforces domain allowlisting, blocks RFC1918/localhost/CGNAT/link-local IPs, and logs every DNS/TCP attempt to `egress.jsonl`.
  - Zero home directory sharing (`~`, `/`, `~/.ssh`, `~/.aws`, etc. rejected by host guard).
  - Zero audio, graphics, USB, keyboard/pointer, or clipboard sync.

## Build & Setup

```bash
# 1. Cross-compile static Linux ARM64 guest agent (requires rustup + zig)
./scripts/build-guest.sh

# 2. Build and sign host binary
cargo build --release --bin sandmac
./scripts/codesign.sh ./target/release/sandmac

# 3. Build Ubuntu 24.04 minimal ARM64 direct-boot base image (requires brew install e2fsprogs)
SANDMAC_BIN=./target/release/sandmac ./scripts/build-image.sh ubuntu-24
```

## Usage

```bash
# Start an Air-Gapped Micro-VM (sub-second cold boot)
./target/release/sandmac up agent-1

# Execute commands over VirtioSocket
./target/release/sandmac exec agent-1 -- uname -a

# Copy files or apply git patches without mounting host home
./target/release/sandmac put agent-1 ./local.txt /tmp/local.txt
./target/release/sandmac get agent-1 /tmp/local.txt ./out.txt

# O(1) APFS CoW rootfs snapshots and rollback
./target/release/sandmac snapshot agent-1 clean
./target/release/sandmac rollback agent-1 clean

# Run automated guest isolation probes + host lsof check
./target/release/sandmac escape-check agent-1

# Start a VM with allowlisted Egress only
./target/release/sandmac up net-1 --net-allow api.github.com

# Start the 12-tool stdio MCP server
./target/release/sandmac mcp

# Stop and delete cloned disk
./target/release/sandmac down agent-1
```

## License

[AGPL-3.0](LICENSE)
