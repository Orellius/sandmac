#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SANDMAC_BIN="${SANDMAC_BIN:-$REPO_ROOT/target/debug/sandmac}"
GUEST_BIN="$REPO_ROOT/target/aarch64-unknown-linux-musl/release/sandmac-guest"
MKE2FS="/opt/homebrew/opt/e2fsprogs/sbin/mke2fs"

IMAGE_NAME="${1:-ubuntu-24}"
CACHE_DIR="${SANDMAC_HOME:-$HOME/.local/share/sandmac}/cache"
WORK_DIR="$CACHE_DIR/${IMAGE_NAME}-work"
ROOTFS_TAR="$CACHE_DIR/ubuntu-24.04-minimal-cloudimg-arm64-root.tar.xz"
KERNEL_GZ="$CACHE_DIR/ubuntu-24.04-minimal-cloudimg-arm64-vmlinuz-generic"

ROOTFS_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-arm64-root.tar.xz"
KERNEL_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release/unpacked/ubuntu-24.04-minimal-cloudimg-arm64-vmlinuz-generic"

if [[ ! -x "$MKE2FS" ]]; then
    echo "error: e2fsprogs mke2fs not found at $MKE2FS (run: brew install e2fsprogs)" >&2
    exit 1
fi

if [[ ! -x "$GUEST_BIN" ]]; then
    echo "building sandmac-guest..."
    "$REPO_ROOT/scripts/build-guest.sh"
fi

mkdir -p "$CACHE_DIR" "$WORK_DIR"

if [[ ! -f "$ROOTFS_TAR" ]]; then
    echo "downloading Ubuntu 24.04 minimal ARM64 rootfs (~71 MB)..."
    curl -fL --progress-bar -o "$ROOTFS_TAR.tmp" "$ROOTFS_URL"
    mv "$ROOTFS_TAR.tmp" "$ROOTFS_TAR"
fi

if [[ ! -f "$KERNEL_GZ" ]]; then
    echo "downloading Ubuntu 24.04 minimal ARM64 kernel (~18 MB)..."
    curl -fL --progress-bar -o "$KERNEL_GZ.tmp" "$KERNEL_URL"
    mv "$KERNEL_GZ.tmp" "$KERNEL_GZ"
fi

echo "decompressing ARM64 Linux kernel Image..."
gzip -dc "$KERNEL_GZ" > "$WORK_DIR/kernel"

ROOTFS_DIR="$WORK_DIR/rootfs"
if [[ -d "$ROOTFS_DIR" ]]; then
    chmod -R u+rwX "$ROOTFS_DIR" 2>/dev/null || true
    rm -rf "$ROOTFS_DIR"
fi
mkdir -p "$ROOTFS_DIR"

echo "extracting minimal rootfs..."
# Exclude device nodes that require root privileges on macOS (devtmpfs provides /dev at boot)
tar -xJf "$ROOTFS_TAR" -C "$ROOTFS_DIR" --exclude='./dev/*' --exclude='dev/*' 2>/dev/null || true
mkdir -p "$ROOTFS_DIR/dev" "$ROOTFS_DIR/proc" "$ROOTFS_DIR/sys" "$ROOTFS_DIR/tmp" "$ROOTFS_DIR/run" "$ROOTFS_DIR/workspace"

KVER=$(strings "$WORK_DIR/kernel" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic' | head -n 1)
if [[ -n "$KVER" ]]; then
    MOD_DEB=$(find "$CACHE_DIR" -maxdepth 1 -name "linux-modules-${KVER}_*_arm64.deb" | head -n 1 || true)
    if [[ -z "$MOD_DEB" ]]; then
        MOD_DEB_NAME=$(curl -fsSL "https://ports.ubuntu.com/ubuntu-ports/pool/main/l/linux/" \
            | grep -oE "linux-modules-${KVER}_[^\"]+_arm64\.deb" | head -n 1 || true)
        if [[ -n "$MOD_DEB_NAME" ]]; then
            MOD_DEB="$CACHE_DIR/$MOD_DEB_NAME"
            echo "downloading matching kernel modules ($MOD_DEB_NAME)..."
            curl -fL --progress-bar -o "$MOD_DEB.tmp" \
                "https://ports.ubuntu.com/ubuntu-ports/pool/main/l/linux/$MOD_DEB_NAME"
            mv "$MOD_DEB.tmp" "$MOD_DEB"
        fi
    fi
    if [[ -n "$MOD_DEB" && -f "$MOD_DEB" ]]; then
        echo "extracting kernel modules for $KVER from $(basename "$MOD_DEB")..."
        MOD_TMP="$WORK_DIR/mod-deb"
        rm -rf "$MOD_TMP"
        mkdir -p "$MOD_TMP"
        (cd "$MOD_TMP" && ar x "$MOD_DEB")
        if [[ -f "$MOD_TMP/data.tar.zst" ]]; then
            zstd -dc "$MOD_TMP/data.tar.zst" | tar -xf - -C "$MOD_TMP"
        elif [[ -f "$MOD_TMP/data.tar.xz" ]]; then
            tar -xJf "$MOD_TMP/data.tar.xz" -C "$MOD_TMP"
        elif [[ -f "$MOD_TMP/data.tar" ]]; then
            tar -xf "$MOD_TMP/data.tar" -C "$MOD_TMP"
        fi
        mkdir -p "$ROOTFS_DIR/usr/lib/modules"
        if [[ -d "$MOD_TMP/lib/modules/$KVER" ]]; then
            cp -R "$MOD_TMP/lib/modules/$KVER" "$ROOTFS_DIR/usr/lib/modules/"
        elif [[ -d "$MOD_TMP/usr/lib/modules/$KVER" ]]; then
            cp -R "$MOD_TMP/usr/lib/modules/$KVER" "$ROOTFS_DIR/usr/lib/modules/"
        else
            echo "error: expected modules dir for $KVER not found in $MOD_DEB" >&2
            exit 1
        fi
        rm -rf "$MOD_TMP"
    else
        echo "error: could not locate kernel modules deb for $KVER" >&2
        exit 1
    fi
fi

echo "injecting /usr/sbin/sandmac-guest..."
mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/workspace"
cp "$GUEST_BIN" "$ROOTFS_DIR/usr/sbin/sandmac-guest"
chmod 0755 "$ROOTFS_DIR/usr/sbin/sandmac-guest"
# Ensure non-root mke2fs can traverse all extracted directories on macOS
chmod -R u+rX "$ROOTFS_DIR"

echo "building sparse ext4 rootfs image (2 GiB)..."
rm -f "$WORK_DIR/rootfs.ext4"
truncate -s 2G "$WORK_DIR/rootfs.ext4"
"$MKE2FS" -q -t ext4 -L sandmac-root -d "$ROOTFS_DIR" "$WORK_DIR/rootfs.ext4"

echo "importing '$IMAGE_NAME' into sandmac image store..."
"$SANDMAC_BIN" image import "$IMAGE_NAME" \
    --kernel "$WORK_DIR/kernel" \
    --rootfs "$WORK_DIR/rootfs.ext4"

rm -rf "$ROOTFS_DIR"
echo "done: image '$IMAGE_NAME' ready (direct kernel boot, zero initrd)."
