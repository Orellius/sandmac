//! Fast APFS Copy-on-Write (`clonefile(2)`) VM disk snapshots and rollbacks.
//!
//! To guarantee a clean, crash-consistent `ext4` filesystem image on disk, live
//! VMs perform a graceful guest `sync()` + `poweroff()` before cloning, then
//! reboot from the cloned disk (~620ms on Apple Silicon).

use std::fs;
use std::path::PathBuf;
use std::time::{Instant, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::clone::{apfs_clone, snapshot_path, snapshots_dir, vm_dir};
use crate::daemon::{restart_existing_vm_detached, stop_vm, vm_pid};

/// Metadata for a saved VM snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotInfo {
    pub name: String,
    pub size_bytes: u64,
    pub modified_unix_secs: u64,
}

/// Result of creating an APFS CoW snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotOutcome {
    pub vm: String,
    pub snapshot: String,
    pub path: PathBuf,
    pub restarted: bool,
    pub pid: Option<u32>,
    pub boot_ms: Option<u128>,
    pub total_ms: u128,
}

/// Result of rolling a VM back to a saved APFS CoW snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct RollbackOutcome {
    pub vm: String,
    pub snapshot: String,
    pub restarted: bool,
    pub pid: Option<u32>,
    pub boot_ms: Option<u128>,
    pub total_ms: u128,
}

/// Create (or overwrite) an APFS CoW snapshot of `vm_name`'s `rootfs.ext4`.
pub fn create_snapshot(vm_name: &str, snap_name: &str) -> Result<SnapshotOutcome> {
    let t0 = Instant::now();
    let dir = vm_dir(vm_name)?;
    let rootfs = dir.join("rootfs.ext4");
    if !rootfs.exists() {
        bail!(
            "VM '{vm_name}' does not exist (missing {})",
            rootfs.display()
        );
    }
    let dst = snapshot_path(vm_name, snap_name)?;
    let was_running = vm_pid(vm_name)?.is_some();

    if was_running {
        // Graceful guest sync() + poweroff() guarantees a clean ext4 image on disk.
        stop_vm(vm_name, false)?;
    }

    apfs_clone(&rootfs, &dst)?;

    let (pid, boot_ms) = if was_running {
        let (new_pid, boot_dur) = restart_existing_vm_detached(vm_name)?;
        (Some(new_pid), Some(boot_dur.as_millis()))
    } else {
        (None, None)
    };

    Ok(SnapshotOutcome {
        vm: vm_name.to_owned(),
        snapshot: snap_name.to_owned(),
        path: dst,
        restarted: was_running,
        pid,
        boot_ms,
        total_ms: t0.elapsed().as_millis(),
    })
}

/// Roll `vm_name`'s `rootfs.ext4` back to a previously saved APFS CoW snapshot.
pub fn rollback_snapshot(vm_name: &str, snap_name: &str) -> Result<RollbackOutcome> {
    let t0 = Instant::now();
    let dir = vm_dir(vm_name)?;
    let rootfs = dir.join("rootfs.ext4");
    let src = snapshot_path(vm_name, snap_name)?;
    if !src.exists() {
        bail!(
            "snapshot '{snap_name}' not found for VM '{vm_name}' (expected {})",
            src.display()
        );
    }

    let was_running = vm_pid(vm_name)?.is_some();
    if was_running {
        stop_vm(vm_name, false)?;
    }

    apfs_clone(&src, &rootfs)?;

    let (pid, boot_ms) = if was_running {
        let (new_pid, boot_dur) = restart_existing_vm_detached(vm_name)?;
        (Some(new_pid), Some(boot_dur.as_millis()))
    } else {
        (None, None)
    };

    Ok(RollbackOutcome {
        vm: vm_name.to_owned(),
        snapshot: snap_name.to_owned(),
        restarted: was_running,
        pid,
        boot_ms,
        total_ms: t0.elapsed().as_millis(),
    })
}

/// List all saved snapshots for `vm_name`, sorted alphabetically by name.
pub fn list_snapshots(vm_name: &str) -> Result<Vec<SnapshotInfo>> {
    let dir = vm_dir(vm_name)?;
    if !dir.exists() {
        bail!("VM '{vm_name}' does not exist");
    }
    let snaps_dir = snapshots_dir(vm_name)?;
    if !snaps_dir.exists() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    for entry in fs::read_dir(&snaps_dir)
        .with_context(|| format!("reading snapshots directory {}", snaps_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(name) = file_name.strip_suffix(".ext4") else {
            continue;
        };
        let meta = entry.metadata()?;
        let modified_unix_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        items.push(SnapshotInfo {
            name: name.to_owned(),
            size_bytes: meta.len(),
            modified_unix_secs,
        });
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serialize tests that mutate SANDMAC_HOME in the process environment.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn stopped_vm_snapshot_and_rollback_roundtrip() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        let tmp = std::env::temp_dir().join(format!("sandmac-snap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let vm_root = tmp.join("vms").join("box1");
        fs::create_dir_all(&vm_root).expect("create vm dir");
        let rootfs = vm_root.join("rootfs.ext4");
        fs::write(&rootfs, b"clean-state-v1").expect("write rootfs");

        // SAFETY: Serialized by ENV_LOCK within unit tests only.
        unsafe {
            std::env::set_var("SANDMAC_HOME", &tmp);
        }

        let snap = create_snapshot("box1", "clean").expect("create snapshot");
        assert_eq!(snap.snapshot, "clean");
        assert!(!snap.restarted);
        assert!(snap.path.exists());

        let snaps = list_snapshots("box1").expect("list snapshots");
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].name, "clean");

        // Mutate the VM disk and roll back.
        fs::write(&rootfs, b"corrupted-experiment-v2").expect("mutate rootfs");
        assert_eq!(
            fs::read(&rootfs).expect("read mutated"),
            b"corrupted-experiment-v2"
        );

        let rb = rollback_snapshot("box1", "clean").expect("rollback snapshot");
        assert!(!rb.restarted);
        assert_eq!(fs::read(&rootfs).expect("read restored"), b"clean-state-v1");

        // Missing snapshot must error cleanly.
        assert!(rollback_snapshot("box1", "nonexistent").is_err());

        // Invalid snapshot name must be rejected.
        assert!(create_snapshot("box1", "../escape").is_err());

        // SAFETY: Restoring test environment.
        unsafe {
            std::env::remove_var("SANDMAC_HOME");
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
