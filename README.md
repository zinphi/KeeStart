# KeeStart

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/zinphi/KeeStart/actions/workflows/ci.yml/badge.svg)](https://github.com/zinphi/KeeStart/actions/workflows/ci.yml)

Passwordless KeePassXC auto-open via hardware-backed authentication.

KeeStart sets up automatic opening of a KeePassXC main database at login, protected by your device's hardware authentication:

- **Windows** — Windows Hello (PIN / biometric, TPM-backed)
- **macOS** — Touch ID / device passcode (Secure Enclave)
- **Linux** — TPM 2.0 + PIN (hardware anti-hammering)

Your database credentials are stored in a private, tool-owned KDBX vault, encrypted by a master secret that is **wrapped by your device's hardware key**.

## Screenshots

| Lock Screen | Main Screen | Initialize |
|:---:|:---:|:---:|
| ![Unlock with PIN/biometric](png/LockScreen.png) | ![Entry management + autostart](png/MainScreen.png) | ![First-run setup](png/InitScreen.png) |
| Unlock with PIN/biometric | Entry management + autostart | First-run setup |

*(Screenshots from Linux; macOS and Windows may look slightly different.)*

## How It Works

1. **Add your database** — KeeStart verifies your credentials and stores them in its private vault
2. **Mark as active** — One database at a time is the active one for auto-open
3. **Enable autostart** — KeeStart registers to run at login
4. **At login** — Authenticate with your biometric/PIN → KeePassXC opens with your database

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full architecture and security design.

## Getting Started

### Workflow Overview

All three platforms follow the same build pipeline. Each step builds on the previous one:

| Step | Command | When | Does |
|------|---------|------|------|
| 1. Setup | `./*-support/setup.{sh,ps1}` | Once, first time | Checks TPM/SEP/Hello, installs system deps, finds KeePassXC |
| 2. Build | `cargo build --release` | Every code change | Compiles optimized binary, embeds logo, generates platform icons |
| 3. Post-build | `cargo post build --package keestart` | macOS: required | Bundles + signs .app (macOS); sets TPM capability on build output (Linux) |
| 4. Install | `./*-support/install.{sh,ps1}` | Recommended for daily use | Copies to PATH, desktop icon + .desktop/launcher, production setcap |

Steps 1-2 are required on all platforms. Step 3 is **required on macOS** (creates the .app bundle for code signing), **optional on Linux** (dev convenience for TPM access). Step 4 is recommended for a permanent installation.

### Platform-Specific Requirements

**Linux:** TPM 2.0, KeePassXC, Rust toolchain, libtss2-dev
**macOS:** Secure Enclave (all modern Macs), KeePassXC, Xcode (for signing)
**Windows:** Windows Hello (enrolled PIN/biometric), KeePassXC, Rust toolchain, Visual Studio Build Tools

After installation, run `keestart` from your terminal (or `keestart.exe` on Windows) and follow the GUI to add your first database.

## Troubleshooting

### Linux

**TPM device not found**
- Ensure TPM 2.0 is enabled in your BIOS/UEFI settings
- For virtual machines: enable vTPM in your hypervisor (VirtualBox, QEMU, VMware all support it)
- Check with: `ls /dev/tpm*`

**TPM permission denied**
- Option A (recommended): `sudo usermod -aG tss $USER` then log out and back in
- Option B (workaround): `sudo setcap cap_dac_override=ep ./target/release/keestart` (or let `install.sh` handle it)
- `cargo post build` and `install.sh` both attempt to set this automatically

**Autostart not working**
- Check that `~/.config/autostart/keestart.desktop` exists
- Verify an active entry is set in the KeeStart GUI (use "Set active" button)

**PIN lockout (too many wrong attempts)**
- The TPM will refuse further attempts for a recovery period (typically ~30s)
- Wait and retry with the correct PIN — the sealed secret is NOT deleted
- If you forgot your PIN, use the "Reset all" button on the Locked screen

### macOS

**"No Apple Development certificate found"**
- Open Xcode → Settings → Accounts → sign in with your Apple ID
- A free Apple Developer account is sufficient (no paid membership needed)
- Re-run `./macos-support/setup.sh` after signing in

**"keestart.app is damaged" (Gatekeeper)**
- Run: `xattr -cr /path/to/keestart.app` to remove the quarantine attribute
- Building with `cargo post build` properly signs it with your development certificate

**Touch ID not responding**
- Verify Touch ID is enrolled: System Settings → Touch ID & Password
- Ensure you're running from a signed `.app` bundle (bare binary = session-only SEP key)

### Windows

**"No usable hardware-backed authentication was found"**
- Windows Hello must be enrolled: Settings → Accounts → Sign-in options → set up a PIN or biometric
- Windows Hello may show as "Unavailable" over Remote Desktop — use a local/console session

**KeePassXC not detected**
- Install from [keepassxc.org](https://keepassxc.org)
- Use the "Re-detect" button in the KeeStart GUI to scan PATH and known locations

**Build fails with "link.exe not found"**
- Install Visual Studio Build Tools → select "Desktop development with C++"
- Restart your terminal after installation

**Autostart not working**
- Check `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` for the KeeStart entry
- Verify an active entry is set in the KeeStart GUI

## Security

- **Secrets via stdin only** to KeePassXC — never as command-line arguments
- **Master secret** is CSPRNG (≥256-bit), stored only as a hardware-wrapped blob
- **Mandatory hardware-throttled auth** — no software fallback
- **No network, telemetry, or IPC** — minimal attack surface
- See [SECURITY.md](SECURITY.md) for vulnerability reporting and the threat model

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Architecture, security model, and implementation phases
- [SECURITY.md](SECURITY.md) — Security policy and threat model
- [CONTRIBUTING.md](CONTRIBUTING.md) — Build workflow and coding standards
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

MIT — see [LICENSE](LICENSE)
