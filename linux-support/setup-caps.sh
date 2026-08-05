#!/bin/bash

# KeeStart Linux — set TPM capability on the keestart binary.
# Run once after installing/extracting the binary:
#   ./setup-caps.sh /path/to/keestart

set -euo pipefail

BIN="${1:-$HOME/.local/bin/keestart}"

if [[ ! -f "$BIN" ]]; then
    echo "ERROR: binary not found at: $BIN" >&2
    echo "Usage: $0 /path/to/keestart" >&2
    exit 1
fi

if command -v setcap &>/dev/null; then
    if sudo setcap cap_dac_override=ep "$BIN"; then
        echo "✓ cap_dac_override set on $BIN"
    else
        echo "ERROR: could not set capability (is sudo available?)" >&2
        exit 1
    fi
else
    echo "ERROR: 'setcap' not found (install libcap2-bin on Debian/Ubuntu, libcap-progs on Fedora)" >&2
    exit 1
fi
