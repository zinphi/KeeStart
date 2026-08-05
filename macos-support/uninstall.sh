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

WORKDIR="$HOME/Library/Application Support/KeeStart"
AUTOSTART_PLIST="$HOME/Library/LaunchAgents/org.keestart.keestart.plist"

# Locate KeeStart.app in the standard locations. Finder's Applications folder
# is `/Applications`; `macos-support/install.sh` (and single-user setups) use
# `~/Applications`. Search both, plus the versioned subfolder layout.
APP_PATH=""
for dir in "/Applications" "$HOME/Applications"; do
    if [[ -d "$dir/KeeStart.app" ]]; then
        APP_PATH="$dir/KeeStart.app"
        break
    fi
done

# Step 0: Run keestart --uninstall BEFORE removing the .app so it can delete
# the Secure Enclave keychain item (requires the app's keychain-access-groups
# entitlement) and the private store. Best-effort — if the app is already gone
# or fails, the file cleanup below still runs.
if [[ -n "$APP_PATH" ]]; then
    APP_BIN="$APP_PATH/Contents/MacOS/keestart"
    if [[ -x "$APP_BIN" ]]; then
        log "Running keestart --uninstall (Secure Enclave key + private store reset) …"
        "$APP_BIN" --uninstall || warn "keestart --uninstall reported errors (continuing)"
    else
        warn "App bundle found but binary missing — skipping hardware key reset (leftover Secure Enclave key may remain)"
    fi
else
    log "KeeStart.app not found in /Applications or ~/Applications — skipping hardware key reset (leftover Secure Enclave key may remain)"
fi

# Step 1: Remove autostart LaunchAgent
if [[ -f "$AUTOSTART_PLIST" ]]; then
    launchctl bootout gui/$(id -u) "$AUTOSTART_PLIST" 2>/dev/null || true
    rm -f "$AUTOSTART_PLIST"
    ok "LaunchAgent removed"
else
    ok "No LaunchAgent found"
fi

# Step 2: Remove installed app
if [[ -n "$APP_PATH" && -d "$APP_PATH" ]]; then
    rm -rf "$APP_PATH"
    ok "App removed from $APP_PATH"
else
    ok "App not found in /Applications or ~/Applications"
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
