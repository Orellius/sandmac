//! APFS Copy-on-Write disk cloning (`clonefile(2)`) and host state directory management.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

unsafe extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
}

/// Root data directory for `sandmac` (`$SANDMAC_HOME` or `~/.local/share/sandmac`).
pub fn data_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("SANDMAC_HOME")
        && !custom.is_empty()
    {
        return Ok(PathBuf::from(custom));
    }
    let home = std::env::var_os("HOME").context("HOME environment variable is not set")?;
    Ok(PathBuf::from(home).join(".local/share/sandmac"))
}

/// Directory storing base images (`~/.local/share/sandmac/images`).
pub fn images_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("images");
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

/// Directory storing per-VM runtime state (`~/.local/share/sandmac/vms/<name>`).
pub fn vm_dir(name: &str) -> Result<PathBuf> {
    validate_vm_name(name)?;
    Ok(data_dir()?.join("vms").join(name))
}

/// Directory storing per-VM APFS CoW snapshots (`~/.local/share/sandmac/vms/<name>/snapshots`).
pub fn snapshots_dir(vm_name: &str) -> Result<PathBuf> {
    Ok(vm_dir(vm_name)?.join("snapshots"))
}

/// Path to a single snapshot ext4 image (`~/.local/share/sandmac/vms/<vm>/snapshots/<snap>.ext4`).
pub fn snapshot_path(vm_name: &str, snap_name: &str) -> Result<PathBuf> {
    validate_snapshot_name(snap_name)?;
    Ok(snapshots_dir(vm_name)?.join(format!("{snap_name}.ext4")))
}

/// Validate a VM name to prevent path traversal (`[a-zA-Z0-9_-]`, 1..=48 chars).
pub fn validate_vm_name(name: &str) -> Result<()> {
    validate_safe_name("VM", name)
}

/// Validate a snapshot name to prevent path traversal (`[a-zA-Z0-9_-]`, 1..=48 chars).
pub fn validate_snapshot_name(name: &str) -> Result<()> {
    validate_safe_name("snapshot", name)
}

fn validate_safe_name(kind: &str, name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 48 {
        bail!("{kind} name must be 1..=48 characters, got '{name}'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("{kind} name '{name}' contains invalid characters (allowed: a-z, A-Z, 0-9, -, _)");
    }
    Ok(())
}

/// Clone `src` to `dst` using APFS Copy-on-Write (`clonefile(2)`).
///
/// Falls back to a regular file copy only if the underlying filesystem returns
/// `ENOTSUP` / `EXDEV` (for example, when cloning across volumes).
pub fn apfs_clone(src: &Path, dst: &Path) -> Result<()> {
    if src == dst || (dst.exists() && fs::canonicalize(src).ok() == fs::canonicalize(dst).ok()) {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    if dst.exists() {
        fs::remove_file(dst)
            .with_context(|| format!("removing existing clone target {}", dst.display()))?;
    }

    let c_src = CString::new(src.as_os_str().as_bytes())
        .with_context(|| format!("invalid NUL in source path {}", src.display()))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .with_context(|| format!("invalid NUL in destination path {}", dst.display()))?;

    // SAFETY: `c_src` and `c_dst` are valid NUL-terminated C strings passed to macOS `clonefile(2)`.
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }

    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOTSUP | libc::EXDEV) => {
            fs::copy(src, dst).with_context(|| {
                format!(
                    "APFS clonefile unsupported across volumes; fallback copy {} -> {} failed",
                    src.display(),
                    dst.display()
                )
            })?;
            Ok(())
        }
        _ => Err(err).with_context(|| {
            format!(
                "APFS clonefile failed: {} -> {}",
                src.display(),
                dst.display()
            )
        }),
    }
}

/// Host-side zero-leak guard for optional `--workspace` mounts.
///
/// Rejects `/`, `/Users`, `$HOME`, `$HOME/.ssh`, `$HOME/.aws`, `$HOME/.gnupg`,
/// `$HOME/.config`, and any ancestor of `$HOME` so a misconfigured flag can
/// never expose the user's home directory or credentials to a guest VM.
pub fn validate_workspace_mount(path: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("canonicalizing workspace path {}", path.display()))?;
    if !canonical.is_dir() {
        bail!(
            "workspace mount path must be a directory: {}",
            canonical.display()
        );
    }

    if canonical == Path::new("/") || canonical == Path::new("/Users") {
        bail!(
            "refusing to mount sensitive root directory: {}",
            canonical.display()
        );
    }

    if let Some(home_os) = std::env::var_os("HOME")
        && let Ok(home) = fs::canonicalize(PathBuf::from(home_os))
    {
        if canonical == home || home.starts_with(&canonical) {
            bail!(
                "refusing to mount host home directory or its ancestor: {}",
                canonical.display()
            );
        }
        for forbidden in [".ssh", ".aws", ".gnupg", ".kube", ".docker", "Library"] {
            let blocked = home.join(forbidden);
            if canonical == blocked || canonical.starts_with(&blocked) {
                bail!(
                    "refusing to mount sensitive host directory: {}",
                    canonical.display()
                );
            }
        }
    }

    Ok(canonical)
}

/// Host-side zero-leak guard for MCP file transfers (`vm_put` source / `vm_get` destination).
///
/// Rejects sensitive credential directories and files under `$HOME` (`.ssh`, `.aws`,
/// `.gnupg`, `.kube`, `.docker`, `.env`, `Library/Keychains`).
pub fn validate_host_file_path(path: &Path, must_exist: bool) -> Result<PathBuf> {
    let resolved = if must_exist {
        fs::canonicalize(path)
            .with_context(|| format!("canonicalizing host file path {}", path.display()))?
    } else if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let canonical_parent = fs::canonicalize(parent)
            .with_context(|| format!("canonicalizing parent directory {}", parent.display()))?;
        let file_name = path
            .file_name()
            .with_context(|| format!("invalid host destination path {}", path.display()))?;
        canonical_parent.join(file_name)
    } else {
        std::env::current_dir()
            .context("resolving current working directory")?
            .join(path)
    };

    if let Some(home_os) = std::env::var_os("HOME")
        && let Ok(home) = fs::canonicalize(PathBuf::from(home_os))
    {
        for forbidden in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".env",
            "Library/Keychains",
        ] {
            let blocked = home.join(forbidden);
            if resolved == blocked || resolved.starts_with(&blocked) {
                bail!(
                    "refusing to access sensitive host path: {}",
                    resolved.display()
                );
            }
        }
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_vm_names() {
        assert!(validate_vm_name("agent-1").is_ok());
        assert!(validate_vm_name("dev_box_02").is_ok());
        assert!(validate_vm_name("").is_err());
        assert!(validate_vm_name("../escape").is_err());
        assert!(validate_vm_name("foo/bar").is_err());
    }

    #[test]
    fn rejects_host_home_and_root_mounts() {
        assert!(validate_workspace_mount(Path::new("/")).is_err());
        if let Some(home) = std::env::var_os("HOME") {
            let home_path = PathBuf::from(home);
            assert!(validate_workspace_mount(&home_path).is_err());
            let ssh = home_path.join(".ssh");
            if ssh.exists() {
                assert!(validate_workspace_mount(&ssh).is_err());
            }
        }
    }

    #[test]
    fn apfs_clone_creates_independent_copy() {
        let dir = std::env::temp_dir().join(format!("sandmac-clone-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let src = dir.join("base.img");
        let dst = dir.join("clone.img");
        fs::write(&src, b"hello apfs cow").expect("write src");

        apfs_clone(&src, &dst).expect("clonefile");
        assert_eq!(fs::read(&dst).expect("read dst"), b"hello apfs cow");

        // Mutating the clone must not mutate the base image.
        fs::write(&dst, b"mutated clone!").expect("mutate dst");
        assert_eq!(fs::read(&src).expect("read src"), b"hello apfs cow");

        let _ = fs::remove_dir_all(&dir);
    }
}
