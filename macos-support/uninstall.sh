#!/bin/bash

# KeeStart macOS uninstall — removes app and optionally working directory
set -euo pipefail

LOGFILE="$(cd "$(dirname "$0")" && pwd)/uninstall.log"
log()  { echo "$@" | tee -a "$LOGFILE"; }
err()  { echo "ERROR: $@" | tee -a "$LOGFILE" >&2; }
ok()   { echo "✓ $@" | tee -a "$LOGFILE"; }
warn() { echo "⚠ $@" | tee -a "$LOGFILE"; }

: > "$LOGFILE"
log "KeeStart macOS uninstall — $(date)"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  KeeStart — macOS uninstall"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

APP_PATH="$HOME/Applications/keestart.app"
WORKDIR="$HOME/Library/Application Support/KeeStart"
AUTOSTART_PLIST="$HOME/Library/LaunchAgents/org.keestart.keestart.plist"

# Step 1: Remove autostart LaunchAgent
if [[ -f "$AUTOSTART_PLIST" ]]; then
    launchctl bootout gui/$(id -u) "$AUTOSTART_PLIST" 2>/dev/null || true
    rm -f "$AUTOSTART_PLIST"
    ok "LaunchAgent removed"
else
    ok "No LaunchAgent found"
fi

# Step 2: Remove installed app
if [[ -d "$APP_PATH" ]]; then
    rm -rf "$APP_PATH"
    ok "App removed from $APP_PATH"
else
    ok "App not found at $APP_PATH"
fi

# Step 3: Working directory (with confirmation)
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
