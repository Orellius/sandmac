#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$REPO_ROOT/target/debug/sandmac}"
ENTITLEMENTS="$REPO_ROOT/entitlements.plist"

if [[ ! -f "$BIN" ]]; then
    echo "error: binary not found at $BIN" >&2
    exit 1
fi

codesign --force --sign - --entitlements "$ENTITLEMENTS" "$BIN"
codesign --display --entitlements :- "$BIN" >/dev/null
echo "signed $BIN with com.apple.security.virtualization"
