#!/bin/bash

# Make unmatched globs expand to nothing (not an error) — works in both bash and zsh.
shopt -s nullglob 2>/dev/null || setopt NULL_GLOB 2>/dev/null || true

set -euo pipefail

# ------------------------------------------------------------------
# Logging helpers
# ------------------------------------------------------------------
LOGFILE="$(cd "$(dirname "$0")" && pwd)/setup.log"
log()  { echo "$@" | tee -a "$LOGFILE"; }
err()  { echo "ERROR: $@" | tee -a "$LOGFILE" >&2; }
ok()   { echo "✓ $@" | tee -a "$LOGFILE"; }
warn() { echo "⚠ $@" | tee -a "$LOGFILE"; }
step() { echo "→ $@" | tee -a "$LOGFILE"; }

# Start fresh log
: > "$LOGFILE"
log "KeeStart Linux setup — $(date)"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  KeeStart — Linux setup"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Detect package manager
detect_pkg_manager() {
    if command -v apt-get &>/dev/null; then
        echo "apt"
    elif command -v dnf &>/dev/null; then
        echo "dnf"
    elif command -v pacman &>/dev/null; then
        echo "pacman"
    elif command -v zypper &>/dev/null; then
        echo "zypper"
    else
        echo ""
    fi
}

PKG_MGR=$(detect_pkg_manager)
if [[ -z "$PKG_MGR" ]]; then
    warn "Could not detect package manager. Supported: apt, dnf, pacman, zypper."
    warn "You'll need to install dependencies manually."
else
    ok "Package manager: $PKG_MGR"
fi

# ------------------------------------------------------------------
# 1. Rust toolchain
# ------------------------------------------------------------------
echo ""
if command -v rustup &>/dev/null; then
    ok "rustup found — $(rustup --version | head -1)"
else
    if command -v rustc &>/dev/null; then
        ok "rustc found (system install) — $(rustc --version)"
    else
        step "Installing Rust via rustup …"
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
        ok "Rust installed — $(rustc --version)"
    fi
fi

# ------------------------------------------------------------------
# 2. System dependencies (TPM2 libraries + build tools)
# ------------------------------------------------------------------
echo ""
step "Checking system dependencies …"

MISSING_DEPS=""

# Check for pkg-config (needed by tss-esapi build)
if ! command -v pkg-config &>/dev/null; then
    MISSING_DEPS="$MISSING_DEPS pkg-config"
fi

# Check for TSS2 library (needed at runtime AND build time)
TSS_LIB_FOUND=false
if ldconfig -p 2>/dev/null | grep -q "libtss2-esys"; then
    TSS_LIB_FOUND=true
elif find /usr/lib* /usr/local/lib* -name "libtss2-esys.so*" 2>/dev/null | grep -q .; then
    TSS_LIB_FOUND=true
fi
if ! $TSS_LIB_FOUND; then
    MISSING_DEPS="$MISSING_DEPS libtss2-dev"
fi

# Check for a C compiler (gcc or clang)
if ! command -v gcc &>/dev/null && ! command -v clang &>/dev/null; then
    MISSING_DEPS="$MISSING_DEPS gcc"
fi

if [[ -n "${MISSING_DEPS# }" ]]; then
    warn "Missing dependencies:${MISSING_DEPS}"
    step "Attempting to install …"

    if [[ "$PKG_MGR" == "apt" ]]; then
        sudo apt-get update -qq
        sudo apt-get install -y $MISSING_DEPS
    elif [[ "$PKG_MGR" == "dnf" ]]; then
        sudo dnf install -y $MISSING_DEPS
    elif [[ "$PKG_MGR" == "pacman" ]]; then
        sudo pacman -S --noconfirm $MISSING_DEPS
    elif [[ "$PKG_MGR" == "zypper" ]]; then
        sudo zypper install -y $MISSING_DEPS
    else
        err "Cannot install dependencies automatically. Please install:${MISSING_DEPS}"
        exit 1
    fi
    ok "System dependencies installed"
else
    ok "All system dependencies present"
fi

# ------------------------------------------------------------------
# 3. TPM 2.0 verification
# ------------------------------------------------------------------
echo ""
step "Checking TPM 2.0 availability …"

TPM_DEV=""
if [[ -e "/dev/tpmrm0" ]]; then
    TPM_DEV="/dev/tpmrm0"
elif [[ -e "/dev/tpm0" ]]; then
    TPM_DEV="/dev/tpm0"
fi

if [[ -z "$TPM_DEV" ]]; then
    warn "No TPM device found (/dev/tpm0 or /dev/tpmrm0)."
    warn "KeeStart requires a TPM 2.0 chip. If this is a VM,"
    warn "ensure vTPM is enabled in your hypervisor settings."
else
    ok "TPM device found: $TPM_DEV"

    # Check TPM version via sysfs if available
    if [[ -f "/sys/class/tpm/tpm0/tpm_version_major" ]]; then
        TPM_MAJOR=$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null || echo "?")
        if [[ "$TPM_MAJOR" == "2" ]]; then
            ok "TPM version: 2.0"
        else
            warn "TPM version: $TPM_MAJOR (2.0 required)"
        fi
    fi
fi

# ------------------------------------------------------------------
# 4. TPM permissions (group membership + device access)
# ------------------------------------------------------------------
echo ""
step "Checking TPM permissions …"

# Check if the tss group exists
if getent group tss &>/dev/null; then
    if groups "$USER" | grep -qw tss; then
        ok "User '$USER' is in 'tss' group"
    else
        warn "User '$USER' is NOT in 'tss' group."
        step "Run: sudo usermod -aG tss $USER && newgrp tss  (or re-login)"
    fi
else
    warn "'tss' group does not exist. TPM device access may be restricted."
    step "You may need: sudo usermod -a -G tss \$USER  (after creating the group)"
fi

# Try to read the TPM device via tss2 tools if available
if command -v tpm2_getcap &>/dev/null && [[ -n "$TPM_DEV" ]]; then
    if tpm2_getcap properties-fixed 2>/dev/null | grep -q "TPM2_PT"; then
        ok "TPM is accessible via tpm2-tools"
    else
        warn "TPM is NOT accessible via tpm2-tools."
        warn "You may need: sudo setcap cap_dac_override=ep /path/to/keestart"
    fi
fi

# ------------------------------------------------------------------
# 5. KeePassXC detection
# ------------------------------------------------------------------
echo ""
step "Checking KeePassXC …"

KX_FOUND=false
for candidate in \
    "/usr/bin/keepassxc" \
    "/usr/local/bin/keepassxc" \
    "/snap/bin/keepassxc" \
    "/var/lib/flatpak/exports/bin/org.keepassxc.KeePassXC"; do
    if [[ -x "$candidate" ]]; then
        ok "KeePassXC found: $candidate"
        KX_FOUND=true
        break
    fi
done

if ! $KX_FOUND; then
    warn "KeePassXC not found in known locations."
    warn "Install via your package manager or from https://keepassxc.org"
fi

# ------------------------------------------------------------------
# 6. Cargo subcommands (optional — for advanced builds)
# ------------------------------------------------------------------
echo ""
step "Checking cargo subcommands …"

if command -v cargo-post &>/dev/null; then
    ok "cargo-post available"
else
    warn "cargo-post not found (optional, for post-build hooks)"
fi

if command -v cargo-bundle &>/dev/null; then
    ok "cargo-bundle available"
else
    warn "cargo-bundle not found (optional, for .app bundling — macOS only)"
fi

# ------------------------------------------------------------------
# 7. setcap capability (guided, optional)
# ------------------------------------------------------------------
echo ""
step "Checking TPM capability workaround …"

BINARY_PATH="${1:-}"
if [[ -z "$BINARY_PATH" ]]; then
    BINARY_PATH="./target/release/keestart"
fi

if [[ -f "$BINARY_PATH" ]]; then
    if getcap "$BINARY_PATH" 2>/dev/null | grep -q "cap_dac_override"; then
        ok "cap_dac_override already set on $BINARY_PATH"
    else
        warn "cap_dac_override NOT set on $BINARY_PATH"
        warn "Without this capability, TPM access may fail on modern kernels (5.10+)."
        step "Run (as root): sudo setcap cap_dac_override=ep $BINARY_PATH"
    fi
else
    warn "Binary not found at $BINARY_PATH (build first, then re-run with path)"
fi

# ------------------------------------------------------------------
# Summary
# ------------------------------------------------------------------
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Setup complete."
echo ""
echo "  Log:       $LOGFILE"
echo "  Build:     cargo build --release"
echo "  Run:       ./target/release/keestart"
echo "  Autostart: ./target/release/keestart --autostart"
echo ""
echo "  If TPM access fails at runtime, run (as root):"
echo "    sudo setcap cap_dac_override=ep $(realpath "${BINARY_PATH}")"
echo "    # OR"
echo "    sudo usermod -aG tss \$USER && newgrp tss"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

log "Setup finished successfully — $(date)"
