#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="aarch64-unknown-linux-musl"

if ! rustup target list --installed | grep -q "^${TARGET}$"; then
    echo "installing rustup target ${TARGET}..."
    rustup target add "${TARGET}"
fi

ZIG_CC_WRAPPER="$REPO_ROOT/target/zig-cc-aarch64-musl.sh"
mkdir -p "$REPO_ROOT/target"
cat > "$ZIG_CC_WRAPPER" <<'EOF'
#!/usr/bin/env bash
args=()
for arg in "$@"; do
    [[ "$arg" == "-Wl,--fix-cortex-a53-843419" ]] && continue
    args+=("$arg")
done
exec zig cc -target aarch64-linux-musl "${args[@]}"
EOF
chmod +x "$ZIG_CC_WRAPPER"

RUSTUP_RUSTC="$(rustup which --toolchain stable rustc)"
RUSTUP_CARGO="$(rustup which --toolchain stable cargo)"

RUSTC="$RUSTUP_RUSTC" \
RUSTFLAGS="-C link-self-contained=no" \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$ZIG_CC_WRAPPER" \
    "$RUSTUP_CARGO" build \
        --manifest-path "$REPO_ROOT/Cargo.toml" \
        --package sandmac-guest \
        --target "$TARGET" \
        --release

OUT="$REPO_ROOT/target/$TARGET/release/sandmac-guest"
ls -lh "$OUT"
