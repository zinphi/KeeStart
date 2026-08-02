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
- High CPU usage: removed all per-frame TPM polling (Main screen now does zero TPM I/O; Locked screen queries lockout state only on entry and after a failed auth attempt)
- High CPU usage: autostart checkbox now reads a cached state instead of querying the OS every frame
- High CPU usage: `store.kdbx` existence check throttled to ~1 Hz on the Main screen
- High CPU usage: macOS code-signing validity queries throttled to once per minute on the Locked screen
- High CPU usage: TPM slot scan on the Initialize screen runs at most once per screen entry
- Build warning: unused `std::fs` import in `post_build.rs` on Linux (now macOS-gated)
- High CPU usage (Linux): `keepassxc::is_running()` now reuses a cached `sysinfo::System`
  (processes-only refresh — no `new_all()` flood, no per-call process-table drop churn)
- Performance: passive KeePassXC-status + `store.kdbx` existence polling reduced from ~1 s to
  ~5 s on the Main screen

### Changed
- Documented residual idle CPU on Linux/Wayland: upstream winit/eframe `wl_display` read-spin
  (mitigation: run with `WINIT_UNIX_BACKEND=x11`)
- UI reorganization: KeePassXC actions moved to KeePassXC section
- Linux autostart: `.desktop` uses `--autostart` instead of `--open`
- Autostart auto-unregister when all entries deleted
- Active entry invariant maintained (always exists when entries present)

### Security
- Zombie-aware process checking for correct close detection
- Autostart auto-deregistration prevents silent login failures
