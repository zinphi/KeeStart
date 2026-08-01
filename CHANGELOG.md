# Changelog

## [0.1.0] — Unreleased

### Added
- Linux `--autostart` mode (GUI PIN prompt at login → spawn KeePassXC → exit)
- Platform environment checks (TPM availability and permissions)
- Linux setup script with distro auto-detection
- Cross-platform module for per-OS environment checks
- Enter key handling in PIN fields
- Auto-focus on PIN fields
- KeePassXC actions row (Open / Close / Restart)
- Set active button (persist without opening)
- Setup/uninstall scripts for Linux, macOS, Windows

### Fixed
- Zombie process detection for close flow
- Performance: throttled expensive scans to ~1 Hz
- Error screen crash from TPM lockout polling
- Autostart auto-enable only on first entry
- Set active button disabled when already active
- Notification wording ("Switched to" → "Opening KeePassXC with")

### Changed
- UI reorganization: KeePassXC actions moved to KeePassXC section
- Linux autostart: `.desktop` uses `--autostart` instead of `--open`
- Autostart auto-unregister when all entries deleted
- Active entry invariant maintained (always exists when entries present)

### Security
- Zombie-aware process checking for correct close detection
- Autostart auto-deregistration prevents silent login failures
