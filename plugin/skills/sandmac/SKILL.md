---
name: sandmac
description: Run untrusted code, third-party packages, and destructive experiments inside isolated Apple Silicon Linux ARM64 micro-VMs via the sandmac MCP server (APFS CoW snapshots/rollback, Air-Gapped by default, Egress domain allowlist, VirtioSocket exec/file/patch).
---

# sandmac Usage Guide

`sandmac` boots headless Linux ARM64 micro-VMs on Apple Silicon (`Virtualization.framework`) in ~620ms using APFS Copy-on-Write (`clonefile(2)`). VMs are **Air-Gapped by default** with zero host filesystem access unless explicitly mounted.

## MCP Tools

| Tool | Purpose | Key Args |
| :--- | :--- | :--- |
| `vm_run` | One-shot ephemeral boot -> optional inline `files` -> exec -> destroy | `cmd` (`string[]`), `files?`, `timeout_secs?` (`60`), `cwd?`, `env?`, `net_allow?`, `workspace?`, `workspace_ro?` (`true`) |
| `vm_up` | APFS-clone base image and boot persistent VM | `name`, `image?` (`ubuntu-24`), `cpus?` (`4`), `ram?` (`2048`), `workspace?`, `workspace_ro?` (`true`), `net_allow?` (`[]`) |
| `vm_exec` | Run command inside VM over VirtioSocket with timeout | `name`, `cmd` (`string[]`), `cwd?`, `env?`, `timeout_secs?` (`60`), `max_output_bytes?` |
| `vm_put` | Copy host file (`src`) or inline text (`content`) into guest | `name`, `dst`, `src?`, `content?`, `mode?` (`"644"`) |
| `vm_get` | Read guest file inline or write to safe host path (`dst`) | `name`, `src`, `dst?` |
| `vm_patch` | Apply unified git diff inside guest directory | `name`, `cwd?` (`"/workspace"`), `patch?`, `patch_file?` |
| `vm_diff` | Export `git diff --binary` from guest directory | `name`, `cwd?` (`"/workspace"`) |
| `vm_snapshot` | Create O(1) APFS CoW ext4 snapshot (clean sync + reboot) | `name`, `snapshot` |
| `vm_rollback` | Restore VM ext4 rootfs from saved APFS snapshot | `name`, `snapshot` |
| `vm_escape_check` | Run guest isolation probes + host `lsof` audit | `name` |
| `vm_ls` | List VMs, running state, net mode, and snapshots | *(none)* |
| `vm_down` | Stop VM and delete APFS clone (unless `keep: true`) | `name`, `keep?` (`false`) |

## Standard Workflows

1. **Run untrusted code (Air-Gapped):**
   - `vm_up { name: "sandbox-1" }`
   - `vm_put { name: "sandbox-1", dst: "/tmp/script.py", content: "..." }`
   - `vm_exec { name: "sandbox-1", cmd: ["python3", "/tmp/script.py"] }`
   - `vm_down { name: "sandbox-1" }`
2. **Checkpoint and rollback risky experiments:**
   - `vm_snapshot { name: "sandbox-1", snapshot: "clean" }`
   - Run mutating commands with `vm_exec`.
   - `vm_rollback { name: "sandbox-1", snapshot: "clean" }` to reset disk state cleanly in ~620ms.
3. **Verify zero-leak isolation:**
   - Call `vm_escape_check { name: "sandbox-1" }` to confirm outbound network, host home, symlink escape, and host `lsof` FDs all pass.
