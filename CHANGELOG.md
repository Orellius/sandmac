# Changelog

All notable changes to `sandmac` are documented in this file.
Versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## 0.2.0 (2026-12-26)

### Added
- Guest PID 1 (`sandmac-guest`) best-effort `/proc/sys` tuning at boot (`fs.inotify.max_user_watches=524288`, `fs.inotify.max_user_instances=1024`, `vm.max_map_count=1048576`, and `kernel.apparmor_restrict_unprivileged_userns=0` / `kernel.apparmor_restrict_unprivileged_unconfined=0` for unprivileged Chrome/Playwright/Electron/`bwrap` sandboxes inside Ubuntu 24.04).
- Guest PID 1 `RLIMIT_NOFILE` raise (soft `65536`, hard `1048576`, clamped safely to `/proc/sys/fs/nr_open`) inherited by all spawned guest commands.
- Socket-bound ephemeral VM lifecycle (`lease.sock` + `VmLease`): optional `ephemeral: true` on MCP `vm_up` (persistent by default) and automatic lease binding on one-shot `vm_run`, so client crashes or `SIGKILL` cleanly power off and destroy owned ephemeral VMs with zero zombies.

### Changed
- Bounded guest `/tmp` tmpfs mount to `size=25%,mode=1777` so runaway `/tmp` writes hit `ENOSPC` instead of OOM-freezing small-RAM micro-VMs.
- Hardened host `ctrl.sock` liveness detection with `symlink_metadata` + active Unix socket connect + same-UID/`LOCAL_PEERPID` peer verification, cleanly recovering stale sockets and refusing symlinks without risking PID-reuse `SIGTERM` bugs.
