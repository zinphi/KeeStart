#!/bin/bash

# KeeStart macOS uninstall — removes app, working directory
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
# entitlement), the private store, and the autostart LaunchAgent.
# Best-effort — if the app is already gone or fails, the file cleanup below
# still runs.
if [[ -n "$APP_PATH" ]]; then
    APP_BIN="$APP_PATH/Contents/MacOS/keestart"
    if [[ -x "$APP_BIN" ]]; then
        log "Running keestart --uninstall (Secure Enclave key + private store + autostart reset) …"
        "$APP_BIN" --uninstall || warn "keestart --uninstall reported errors (continuing)"
    else
        warn "App bundle found but binary missing — skipping hardware key reset (leftover Secure Enclave key may remain)"
    fi
else
    log "KeeStart.app not found in /Applications or ~/Applications — skipping hardware key reset (leftover Secure Enclave key may remain)"
fi

# Step 1: Remove installed app
if [[ -n "$APP_PATH" && -d "$APP_PATH" ]]; then
    rm -rf "$APP_PATH"
    ok "App removed from $APP_PATH"
else
    ok "App not found in /Applications or ~/Applications"
fi

# Step 2: Remove working directory (already emptied by keestart --uninstall)
if [[ -d "$WORKDIR" ]]; then
    rm -rf "$WORKDIR"
    ok "Working directory removed"
else
    ok "No working directory found"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Uninstall complete."
echo "  Log: $LOGFILE"
echo ""
echo "  Your KeePassXC database files are NOT affected."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
log "Uninstall finished — $(date)"
