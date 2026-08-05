#!/bin/bash

# KeeStart macOS install — builds and installs to ~/Applications
set -euo pipefail

LOGFILE="$(cd "$(dirname "$0")" && pwd)/install.log"
log()  { echo "$@" | tee -a "$LOGFILE"; }
err()  { echo "ERROR: $@" | tee -a "$LOGFILE" >&2; }
ok()   { echo "✓ $@" | tee -a "$LOGFILE"; }
warn() { echo "⚠ $@" | tee -a "$LOGFILE"; }

: > "$LOGFILE"
log "KeeStart macOS install — $(date)"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  KeeStart — macOS install"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_NAME="KeeStart.app"
INSTALL_DIR="$HOME/Applications"
INSTALL_PATH="$INSTALL_DIR/$APP_NAME"

# Step 1: Run setup.sh
if [[ -x "$SCRIPT_DIR/setup.sh" ]]; then
    log "Running setup.sh …"
    bash "$SCRIPT_DIR/setup.sh"
fi

# Step 2: Build release + bundle + sign
echo ""
log "Building release + bundle + signing …"
cd "$PROJECT_DIR"
cargo build --release 2>&1 | tail -5 | tee -a "$LOGFILE"

# Run post_build for .app creation
cargo post build --package keestart 2>&1 | tail -5 | tee -a "$LOGFILE" || true

# Find the .app bundle
BUNDLE_PATH=$(find "$PROJECT_DIR/target/release" -name "KeeStart.app" -type d 2>/dev/null | head -1)
if [[ -z "$BUNDLE_PATH" ]]; then
    err "Could not find KeeStart.app in target/release"
    exit 1
fi
ok "App bundle found at $BUNDLE_PATH"

# Step 3: Install to ~/Applications
mkdir -p "$INSTALL_DIR"
if [[ -d "$INSTALL_PATH" ]]; then
    rm -rf "$INSTALL_PATH"
fi
cp -R "$BUNDLE_PATH" "$INSTALL_PATH"
ok "Installed to $INSTALL_PATH"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Install complete."
echo ""
echo "  Run:    open $INSTALL_PATH"
echo "  Log:    $LOGFILE"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
log "Install finished — $(date)"
