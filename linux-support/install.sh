#!/bin/bash

# KeeStart Linux install — installs the binary and sets up desktop integration.
#
# Works in two modes:
#   - Bundled-artifact mode: when a prebuilt `keestart` binary sits next to this
#     script (the release tarball layout), it is installed directly with NO
#     compile step (setup.sh + cargo build are skipped).
#   - Source-build mode: otherwise (checked-out repo), runs setup.sh then
#     `cargo build --release` and installs the freshly built binary.
set -euo pipefail

LOGFILE="$(cd "$(dirname "$0")" && pwd)/install.log"
log()  { echo "$@" | tee -a "$LOGFILE"; }
err()  { echo "ERROR: $@" | tee -a "$LOGFILE" >&2; }
ok()   { echo "✓ $@" | tee -a "$LOGFILE"; }
warn() { echo "⚠ $@" | tee -a "$LOGFILE"; }

: > "$LOGFILE"
log "KeeStart Linux install — $(date)"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  KeeStart — Linux install"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

INSTALL_DIR="$HOME/.local/bin"
INSTALL_PATH="$INSTALL_DIR/keestart"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SHARE_DIR="$HOME/.local/share"

# Detect whether a prebuilt binary ships next to this script (release
# tarball layout). If so, install it directly — no toolchain, no compile.
BUNDLED_BIN="$SCRIPT_DIR/keestart"

if [[ -f "$BUNDLED_BIN" && -x "$BUNDLED_BIN" ]]; then
    log "Prebuilt binary detected — installing without compiling"
    echo "Using prebuilt binary from $BUNDLED_BIN"

    # Step 1: Install binary
    mkdir -p "$INSTALL_DIR"
    cp "$BUNDLED_BIN" "$INSTALL_PATH"
    chmod +x "$INSTALL_PATH"
    ok "Binary installed to $INSTALL_PATH"
else
    # Source-build mode.
    log "No bundled binary found — building from source"

    # Step 1: Run setup.sh if needed
    if [[ -x "$SCRIPT_DIR/setup.sh" ]]; then
        log "Running setup.sh …"
        bash "$SCRIPT_DIR/setup.sh"
    fi

    # Step 2: Build release
    echo ""
    log "Building release binary …"
    cd "$PROJECT_DIR"
    cargo build --release 2>&1 | tail -5 | tee -a "$LOGFILE"

    if [[ ! -f "$PROJECT_DIR/target/release/keestart" ]]; then
        err "Build failed — binary not found"
        exit 1
    fi
    ok "Release binary built"

    # Step 3: Install binary
    mkdir -p "$INSTALL_DIR"
    cp "$PROJECT_DIR/target/release/keestart" "$INSTALL_PATH"
    chmod +x "$INSTALL_PATH"
    ok "Binary installed to $INSTALL_PATH"
fi

# Step 4: Install desktop icon
log "Installing desktop icon …"
# In the artifact layout the icon sits next to this script; in the source
# layout it's generated at keestart/KeeStartLogo.png.
if [[ -f "$SCRIPT_DIR/KeeStartLogo.png" ]]; then
    ICON_SRC="$SCRIPT_DIR/KeeStartLogo.png"
else
    ICON_SRC="$PROJECT_DIR/keestart/KeeStartLogo.png"
fi
ICON_DIR="$SHARE_DIR/icons/hicolor/512x512/apps"
ICON_DEST="$ICON_DIR/keestart.png"
if [[ -f "$ICON_SRC" ]]; then
    mkdir -p "$ICON_DIR"
    cp "$ICON_SRC" "$ICON_DEST"
    ok "Icon installed to $ICON_DEST"

    if command -v gtk-update-icon-cache &>/dev/null; then
        gtk-update-icon-cache "$SHARE_DIR/icons/hicolor" 2>/dev/null || true
        ok "GTK icon cache updated"
    fi
else
    warn "Icon source not found"
fi

# Step 5: Install .desktop file
log "Installing .desktop file …"
DESKTOP_DIR="$SHARE_DIR/applications"
DESKTOP_DEST="$DESKTOP_DIR/keestart.desktop"
mkdir -p "$DESKTOP_DIR"
cat > "$DESKTOP_DEST" << EOF
[Desktop Entry]
Type=Application
Name=KeeStart
Comment=Hardware-backed KeePassXC auto-unlock
Icon=keestart
Exec=$INSTALL_PATH
Categories=Utility;Security;
Terminal=false
EOF
ok ".desktop file installed to $DESKTOP_DEST"

# Step 6: TPM capability
# Delegated to the shared setup-caps.sh helper (single source of truth for the
# setcap logic — also used by bare-binary users who don't run install.sh).
echo ""
log "Setting TPM capability …"
if "$SCRIPT_DIR/setup-caps.sh" "$INSTALL_PATH" >/dev/null 2>&1; then
    ok "cap_dac_override set on $INSTALL_PATH"
else
    warn "Could not set TPM capability — run: sudo setcap cap_dac_override=ep $INSTALL_PATH"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Install complete."
echo ""
echo "  Run:    keestart"
echo "  Log:    $LOGFILE"
echo ""
echo "  If 'keestart' is not found, restart your shell"
echo "  or add ~/.local/bin to your PATH."
echo ""
echo "  If TPM access still fails at runtime (cap is set above),"
echo "  also add your user to the 'tss' group:"
echo "    sudo usermod -aG tss \$USER && newgrp tss"
echo ""
echo "  To remove: run the bundled uninstall.sh"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
log "Install finished — $(date)"
