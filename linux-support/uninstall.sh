#!/bin/bash

# KeeStart Linux uninstall — removes binary, desktop integration, optionally workdir
set -euo pipefail

LOGFILE="$(cd "$(dirname "$0")" && pwd)/uninstall.log"
log()  { echo "$@" | tee -a "$LOGFILE"; }
err()  { echo "ERROR: $@" | tee -a "$LOGFILE" >&2; }
ok()   { echo "✓ $@" | tee -a "$LOGFILE"; }
warn() { echo "⚠ $@" | tee -a "$LOGFILE"; }

: > "$LOGFILE"
log "KeeStart Linux uninstall — $(date)"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  KeeStart — Linux uninstall"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

INSTALL_DIR="$HOME/.local/bin"
INSTALL_PATH="$INSTALL_DIR/keestart"
WORKDIR="$HOME/.local/share/keestart"
AUTOSTART_FILE="$HOME/.config/autostart/keestart.desktop"
SHARE_DIR="$HOME/.local/share"

# Step 0: Run keestart --uninstall BEFORE removing the binary so it can delete
# the TPM persistent handles and the private store. Best-effort — if the binary
# is already gone or fails, the file cleanup below still runs.
if [[ -x "$INSTALL_PATH" ]]; then
    log "Running keestart --uninstall (TPM key + private store reset) …"
    "$INSTALL_PATH" --uninstall || warn "keestart --uninstall reported errors (continuing)"
else
    log "Installed binary not found — skipping hardware key reset (leftover TPM handles may remain)"
fi

# Step 1: Remove autostart entry
if [[ -f "$AUTOSTART_FILE" ]]; then
    rm -f "$AUTOSTART_FILE"
    ok "Autostart entry removed"
else
    ok "No autostart entry found"
fi

# Step 2: Remove .desktop file (launcher entry)
DESKTOP_FILE="$SHARE_DIR/applications/keestart.desktop"
if [[ -f "$DESKTOP_FILE" ]]; then
    rm -f "$DESKTOP_FILE"
    ok ".desktop file removed"
else
    ok "No .desktop file found"
fi

# Step 3: Remove desktop icon
ICON_FILE="$SHARE_DIR/icons/hicolor/512x512/apps/keestart.png"
if [[ -f "$ICON_FILE" ]]; then
    rm -f "$ICON_FILE"
    ok "Desktop icon removed"
    if command -v gtk-update-icon-cache &>/dev/null; then
        gtk-update-icon-cache "$SHARE_DIR/icons/hicolor" 2>/dev/null || true
    fi
else
    ok "No desktop icon found"
fi

# Step 4: Remove installed binary
if [[ -f "$INSTALL_PATH" ]]; then
    rm -f "$INSTALL_PATH"
    ok "Binary removed from $INSTALL_PATH"
else
    ok "Binary not found at $INSTALL_PATH"
fi

# Step 5: Working directory (with confirmation)
echo ""
if [[ -d "$WORKDIR" ]]; then
    echo "Working directory: $WORKDIR"
    echo "This contains your private credential store and hardware-protected secret."
    read -rp "Delete workdir? (y/N): " confirm
    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        rm -rf "$WORKDIR"
        ok "Working directory deleted"
    else
        ok "Working directory kept at $WORKDIR"
    fi
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Uninstall complete."
echo "  Log: $LOGFILE"
echo ""
echo "  Your KeePassXC database files are NOT affected."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
log "Uninstall finished — $(date)"
