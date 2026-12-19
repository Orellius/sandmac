//! Base image store management (`~/.local/share/sandmac/images/<name>/`).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::clone::{apfs_clone, images_dir, validate_vm_name};

/// Resolved file paths for a base Linux ARM64 image.
#[derive(Debug, Clone)]
pub struct ImagePaths {
    pub name: String,
    pub dir: PathBuf,
    pub kernel: PathBuf,
    pub initrd: Option<PathBuf>,
    pub rootfs: PathBuf,
}

/// Resolve an installed base image by name.
pub fn resolve_image(name: &str) -> Result<ImagePaths> {
    validate_vm_name(name)?;
    let dir = images_dir()?.join(name);
    let kernel = dir.join("kernel");
    let rootfs = dir.join("rootfs.ext4");
    let initrd_candidate = dir.join("initrd");
    let initrd = initrd_candidate.exists().then_some(initrd_candidate);

    if !kernel.exists() {
        bail!(
            "image '{name}' missing kernel at {} (run `sandmac image import` or `scripts/build-debian-image.sh`)",
            kernel.display()
        );
    }
    if !rootfs.exists() {
        bail!(
            "image '{name}' missing rootfs at {} (run `sandmac image import` or `scripts/build-debian-image.sh`)",
            rootfs.display()
        );
    }

    Ok(ImagePaths {
        name: name.to_owned(),
        dir,
        kernel,
        initrd,
        rootfs,
    })
}

/// Import a kernel, optional initrd, and ext4 rootfs into the base image store.
pub fn import_image(
    name: &str,
    kernel_src: &Path,
    initrd_src: Option<&Path>,
    rootfs_src: &Path,
) -> Result<ImagePaths> {
    validate_vm_name(name)?;
    if !kernel_src.exists() {
        bail!("kernel not found: {}", kernel_src.display());
    }
    if !rootfs_src.exists() {
        bail!("rootfs not found: {}", rootfs_src.display());
    }

    let dir = images_dir()?.join(name);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    let kernel = dir.join("kernel");
    let rootfs = dir.join("rootfs.ext4");
    apfs_clone(kernel_src, &kernel)?;
    apfs_clone(rootfs_src, &rootfs)?;

    let initrd = if let Some(src) = initrd_src {
        if !src.exists() {
            bail!("initrd not found: {}", src.display());
        }
        let dst = dir.join("initrd");
        apfs_clone(src, &dst)?;
        Some(dst)
    } else {
        None
    };

    Ok(ImagePaths {
        name: name.to_owned(),
        dir,
        kernel,
        initrd,
        rootfs,
    })
}

/// List all installed base image names.
pub fn list_images() -> Result<Vec<String>> {
    let dir = images_dir()?;
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        if entry.path().is_dir()
            && entry.path().join("kernel").exists()
            && entry.path().join("rootfs.ext4").exists()
            && let Some(name) = entry.file_name().to_str()
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}
