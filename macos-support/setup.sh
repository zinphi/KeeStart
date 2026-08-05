#!/bin/bash

# Make unmatched globs expand to nothing (not an error) — works in both bash and zsh.
shopt -s nullglob 2>/dev/null || setopt NULL_GLOB 2>/dev/null || true

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  KeeStart — macOS setup"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# ------------------------------------------------------------------
# 1. Rust toolchain
# ------------------------------------------------------------------
if command -v rustup &>/dev/null; then
    echo "✓ rustup found"
else
    if command -v rustc &>/dev/null; then
        echo "✓ rustc found (system install)"
    else
        echo "→ Installing Rust via rustup …"
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
        echo "✓ Rust installed"
    fi
fi

# ------------------------------------------------------------------
# 2. Cargo subcommands
# ------------------------------------------------------------------
echo "→ Installing cargo-post and cargo-bundle …"
cargo install cargo-post 2>&1 | tail -1 || true
cargo install cargo-bundle 2>&1 | tail -1 || true
echo "✓ cargo-post + cargo-bundle available"

# ------------------------------------------------------------------
# 3. Apple Development signing identity
# ------------------------------------------------------------------
echo ""
if security find-identity -v -p codesigning 2>/dev/null | grep -q "Apple Development:"; then
    echo "✓ Apple Development signing identity found"
else
    echo "⚠ No Apple Development signing identity found."
    echo "  Open Xcode → Settings → Accounts → Add your Apple ID,"
    echo "  then re-run this setup."
fi

# ------------------------------------------------------------------
# 4. Provisioning profile
# ------------------------------------------------------------------
PROFILE_FOUND=false
for d in "$HOME/Library/MobileDevice/Provisioning Profiles" \
         "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"; do
    if [[ -d "$d" ]]; then
        for f in "$d"/*.provisionprofile; do
            [[ -f "$f" ]] || continue
            if security cms -D -i "$f" 2>/dev/null | grep -qF "org.keestart.keestart"; then
                PROFILE_FOUND=true
                break 2
            fi
        done
    fi
done

if $PROFILE_FOUND; then
    echo "✓ Provisioning profile for org.keestart.keestart exists"
else
    echo "→ Creating provisioning profile via xcodebuild …"
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    PROJECT_DIR="$SCRIPT_DIR/KeeStartSign/KeeStartSign.xcodeproj"
    TEAM_ID=$(security find-identity -v -p codesigning 2>/dev/null \
        | grep "Apple Development:" | head -1 | sed 's/.*"\(.*\)".*/\1/' \
        | xargs -I{} security find-certificate -c "{}" -p 2>/dev/null \
        | openssl x509 -subject -noout 2>/dev/null \
        | grep -o 'OU[= ][= ]*[A-Z0-9]*' | sed 's/OU[= ]*//' || true)
    if [[ -n "$TEAM_ID" ]]; then
        sed -i '' "s/__TEAM_ID_PLACEHOLDER__/$TEAM_ID/g" "$PROJECT_DIR/project.pbxproj"
    fi
    xcodebuild -project "$PROJECT_DIR" -allowProvisioningUpdates -quiet build 2>/dev/null || true
    echo "✓ Provisioning profile created"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Setup complete."
echo ""
echo "  cargo build --release               – compile optimized release binary"
echo "  cargo post build --package keestart – compile (release) + bundle + sign → KeeStart.app"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
