# Changelog

## [0.8.9] — 2026-11-19

### Fixed
- **Non-ASCII passwords (e.g. German umlauts) no longer fail at login.** KeePassXC 2.8.0
  migrated to Qt 6, whose `QTextStream` decodes `--pw-stdin` as **UTF-8** (Qt 5 used the
  locale/ANSI code page). KeeStart's Windows-only ANSI-code-page conversion is removed
  (`keepassxc::to_ansi` deleted), so the password is always piped as verbatim UTF-8 bytes.
  This also drops the silent `?` substitution that broke unencodable characters under Qt 5.
  Regression test: `keepassxc::tests::spawn_writes_non_ascii_password_as_utf8_bytes`.
  KeeStart now **requires KeePassXC >= 2.8.0** (documented in README + ARCHITECTURE).
- **Linux/Wayland idle CPU** (~70 % of a core on an idle window): fixed upstream by
  `eframe` 0.36.2 (egui #8398, closing #8326 — `ControlFlow::Poll` was never reset after
  the last scheduled repaint). The documented `WINIT_UNIX_BACKEND=x11` mitigation is
  obsolete; no KeeStart code change was needed.

### Changed
- Dependency updates: `eframe`/`egui` 0.35 → 0.37, `keepass` 0.13 → 0.17,
  `sysinfo` 0.39 → 0.40, `rfd` 0.17 → 0.18, build-deps `icns` 0.4 → 0.5 and `ico` 0.5 → 0.6,
  plus patch bumps (`uuid`, `zeroize`, `thiserror`, `security-framework-sys`, `fastrand`,
  `aes-gcm`, `sha2`, `core-foundation`, `rpassword`, `hex`). `tss-esapi` stays on 7.7
  (only a pre-release 8.0.0-alpha exists).
  - `sysinfo` 0.40 made `System::new()`/`new_all()` fallible: process lookups now degrade
    to "not running" / "not exited" instead of assuming construction succeeds.
  - `sysinfo` 0.40 also changed `refresh_processes` to refresh `exe` with
    `UpdateKind::OnlyIfNotSet`. On macOS a reused PID can keep the *previous* process's
    executable path, which made a running KeePassXC invisible to the GUI's "currently open"
    detection until it was restarted. `keepassxc::is_running` now refreshes executable paths
    with `UpdateKind::Always`.
  - macOS test helper: the copied `/bin/sleep` used by the process-detection tests is now
    re-signed ad-hoc, because macOS asynchronously kills copies of platform binaries —
    which made `is_running_detects_a_running_process_by_exe_path` flaky.
  - `egui` 0.37: `Id::new` → `Id::unique` (identical hashing, no behavior change);
    `eframe` 0.37's default `system_fonts` feature adds `fontique`/`skrifa`/`harfrust` so
    system glyphs and colored emoji can be rendered.
- Removed the now-unused `Win32_Globalization` feature from `keestart-core`'s `windows`
  dependency, and the `aes-gcm`/`sha2` entries from its macOS dependency set (both are only
  used by the Windows Hello backend). `cargo build` is now warning-free; removed the
  unused `authors` workspace-package field that newer Cargo warns about.
- `post_build.rs`: the macOS step counter now increments for the Xcode-project copy, so the
  three steps report `[1/3]`, `[2/3]`, `[3/3]` (previously step 2 never printed a banner and
  the numbering was off by one).
- Documentation lints (`RUSTDOCFLAGS=-D warnings`) are clean again: no private intra-doc
  link in `workdir`, no `<title>` HTML-tag error in `keepassxc`, no `[1]`/`[2]` intra-doc
  link errors in `initialize`.
- `#[derive(Debug, thiserror::Error)]` and other derive macros no longer show
  editor errors ("proc macro server error … unsupported metadata version 11"): that was
  rust-analyzer's bundled server being older than the pinned toolchain's `rustc`, not a
  code problem. See the new "IDE setup" section in `CONTRIBUTING.md` (install the
  `rust-analyzer` rustup component and point `rust-analyzer.server.path` at the rustup
  shim). Also removed the one real rust-analyzer hint (redundant `else` in
  `keepassxc::lock_with_timeout`) and silenced rust-analyzer's `inactive_code` weak
  warning for this per-OS codebase in `.vscode/settings.json`.

### Security
- Removed the `RUSTSEC-2026-0194` / `-0195` (quick-xml DoS) ignores — fixed upstream:
  `wayland-scanner` 0.31.11 now uses `quick-xml >= 0.41`, and `keepass` 0.17 uses 0.42.
- `.cargo/audit.toml` / `SECURITY.md`: documented the remaining *unmaintained-crate*
  warnings (`ttf-parser` via `sctk-adwaita` 0.10, `chrono` via `keepass`,
  `zbus_names`/`zvariant` via the Linux D-Bus stack). None is a known vulnerability and
  none is reachable on the login path.

### Docs
- `ARCHITECTURE.md`: autostart launches `--autostart` (not `--open`); `--open` is not a
  separate GUI-less build; KeePassXC credential-forwarding PR #12166 retargeted to v2.9.0;
  corrected inactivity-timeout description (numeric field, 0/30–900 s); **Set active** and
  **Restart** are separate buttons; removed the non-existent `is_persistent()` claims
  (macOS has no session-only SEP mode — unsigned builds are refused); Wayland section
  rewritten as fixed-upstream; noted that `handover::open_active_entry` is currently
  test-only (the login flow lives in `main.rs`).
- `.github/copilot-instructions.md` / `CONTRIBUTING.md`: corrected the login dataflow,
  documented all four CLI modes, added the "password always UTF-8 / KeePassXC >= 2.8.0"
  rule, removed the dead `CodingStyleChecklist.md` references.
- `README.md`: KeePassXC 2.8.0+ requirement plus a login troubleshooting entry.

## [0.8.8] — 2026-08-07

### Fixed
- **macOS release build**: the DMG is now created **manually** via `hdiutil` in
  `release.yml` (instead of by cargo-bundle). `cargo bundle` produces only the `.app`
  (with `--format osx`), and `post_build.rs` copies the Xcode project **and**
  `uninstall.sh` into `Contents/Resources/` before the DMG is assembled — so the DMG's
  embedded `.app` is complete and functional for runtime self-signing. The DMG also
  includes a `/Applications` symlink for the standard drag-and-drop install.

## [0.8.7] — 2026-08-07

### Changed
- Version bump to 0.8.7 (no functional changes).

## [0.8.6] — 2026-08-07

### Changed
- Version bump to 0.8.6 (no functional changes).

## [0.8.5] — 2026-08-06

### Fixed
- **Windows "Reset all" crash**: the Initialize screen unconditionally requested focus on
  the `init_pin` widget even on Windows/macOS where no PIN field is rendered, leaving a
  dangling focus ID that made accesskit panic ("Focused ID is not in the node list").
  The focus request is now guarded by `is_pin`, matching the Locked screen pattern.
- **Windows autostart delay**: the `StartupApproved\Run` blob was written with first byte
  `0x00`, which is not a valid "enabled" value — Windows treated the entry as delayed.
  Now writes `0x02` (enabled, immediate) so KeeStart launches at login without the
  per-app delayed-startup treatment. (The Windows 11 system-wide `Serialize` delay is
  deliberately left untouched — that would affect all startup apps.)
- **Add form Enter-to-submit**: pressing Enter in the Add form's password field now
  submits the form (same pattern as the Lock screen's PIN field). egui's TextEdit
  surrenders focus on Enter, so detection uses `has_focus() || lost_focus()`.

### Added
- **Panic hook** (`keestart/src/main.rs`): writes panic message + backtrace to
  `%LOCALAPPDATA%\KeeStart\panic.log` on Windows, where the GUI-subsystem build has no
  console and panics would otherwise be completely silent.

### Changed
- **macOS release artifact is now a DMG** (`KeeStart-macOS-<ver>.dmg`) instead of a
  tar.gz. `cargo bundle` no longer passes `--format osx`, so cargo-bundle produces the
  `.dmg` (in `bundle/macos/`) alongside the `.app` (in `bundle/osx/`). The DMG contains
  `KeeStart.app` + the standard `/Applications` drag-and-drop symlink.
- **`uninstall.sh` is now bundled inside the `.app`** at `Contents/Resources/` (copied by
  cargo-bundle via the `resources` metadata in `keestart/Cargo.toml`, so it is present
  before the `.dmg` is assembled), and travels with the app when the user drags it to
  `/Applications` — always available for a clean uninstall.

## [0.8.4] — 2026-08-06

### Fixed
- **Reset-all regression (Linux)**: `TpmPinProtector::delete()` now reads the base handle
  from the sealed blob payload (the authoritative source of the active slot) instead of
  relying on `chosen_base`, which could be stale or unset on the Locked screen. This
  ensures the correct TPM slot is evicted during "Reset all" and `--uninstall`.
- **`Protector::delete()` trait signature** now accepts `Option<&SealedBlob>` so each
  backend can locate its key using its own identifier (Linux TPM reads the slot handle
  from the blob; Windows Hello / macOS use `key_id` as before)

### Changed
- **Slot status reorganization**: `Sealed` → `Mine` (matching system+user tags),
  `Orphaned` → `OtherOS` (different OS install). Removed `LegacyKeeStart` (no longer
  exists), `Provisioned` (single-step setup), and the dead `Orphaned` enum variant
  (the GUI derives "Orphaned" from `Mine` + `active_slot_base`)
- **Slot Manager display**: shows "Me" (green) for the active slot, "Orphaned" (red)
  for matching-tags-but-not-active, "thisOS"/"me" (green) for matching machine/user,
  other OS (orange), other user (orange), occupied-other (blue), empty (gray) with
  human-readable labels instead of raw hex/uid values
- **Uninstall scripts homogenized** across all platforms: removed redundant autostart
  removal (already handled by `keestart --uninstall`) and the workdir confirmation
  prompt (workdir is already emptied by `keestart --uninstall`)
- **README.md**: added Features section, updated macOS troubleshooting for runtime
  self-signing, added legal disclaimer

## [0.8.3] — 2026-08-05

### Added
- **`keestart --uninstall` CLI mode**: performs the same full hardware reset as the
  GUI's "Reset all" — deregister autostart, delete the hardware-backed Protector key
  (Linux TPM persistent handles / macOS Secure Enclave keychain item / Windows Hello
  credential), and remove the private store files
- All three **uninstall scripts** now invoke `keestart --uninstall` BEFORE removing the
  binary/app, so no stale TPM/SEP/Hello hardware keys are left behind
- macOS uninstall script now locates `KeeStart.app` in **either** `/Applications`
  (Finder's default) or `~/Applications` (install.sh's location)

### Changed
- **macOS bundle renamed to `KeeStart.app`** — the display name in Applications/Finder
  is now correctly capitalized, while the internal executable stays `keestart`
- **GitHub Actions Node 24**: `actions/checkout@v5`, `actions/upload-artifact@v6`,
  `softprops/action-gh-release@v3`, and `cargo audit`/`cargo deny` via
  `taiki-e/install-action` — no more Node-20 deprecation warnings
- `deny.toml`: added `allow-wildcard-paths = true` so the path-only workspace
  dependency (`keestart-core`) doesn't trip the wildcard ban

## [0.8.0] — 2026-08-05

### Added
- **GitHub Actions release workflow** (`.github/workflows/release.yml`): tag-triggered
  (`v*`) 3-OS matrix that builds single-file artifacts — macOS unsigned `KeeStart.app`,
  Windows `keestart.exe`, Linux binary + install helper — and publishes them to the
  GitHub Release
- **Autostart self-heal** (`keestart-core::autostart`): `status(exe_path)` and
  `auto_reroute(exe_path)` compare the OS autostart entry's stored binary path against
  `current_exe()`; stale entries are re-registered on next launch after the app is moved.
  The GUI shows a one-shot notification; `--open` logs it to `login.log`
- **macOS runtime Team-ID injection**: `macos_cert.rs::inject_team_id` substitutes the
  runtime user's own Team ID into the bundled pbxproj before xcodebuild, so a single
  distributed unsigned `.app` self-signs with each user's Apple Development identity on
  first launch
- Autostart checkbox is now seeded from path-aware status (reflects reality after a move)

### Changed
- `post_build.rs` no longer looks up a Team ID or injects it into the bundled Xcode
  project — it just assembles the unsigned `.app` and copies the `KeeStartSign` project
  in. Signing now happens entirely at runtime (`macos_cert.rs::sign_or_renew`)
- **CI slimming**: added `Swatinem/rust-cache`; dropped the redundant debug+release
  `cargo build` steps (clippy + test already compile the debug profile); replaced
  `cargo install cargo-deny` with a prebuilt binary via `taiki-e/install-action` — much
  lower per-push compile cost with the same checks
- Linux Refused screen now shows the exact `sudo setcap` command with the real binary
  path (from `current_exe()`) instead of a `/path/to/keestart` placeholder
- New `linux-support/setup-caps.sh` helper: single-sudo-prompt setcap for artifact users;
  included in the Linux release tarball
- `release.yml` no longer carries an unused `artifact_name` matrix field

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
- Windows autostart now launches the headless `--open` login launcher (not the full GUI),
  matching the macOS LaunchAgent and the documented architecture
- `KEESTART_HOME` override is now honored only in tests, never in the production path
  (removes a local-process store-redirection vector)
- Linux autostart `.desktop` `Exec=` path is now quoted per the XDG spec (spaces in the
  binary path are handled correctly)
- Add/Modify entry forms now require an absolute main-DB path; `--open` re-validates the
  main-DB and keyfile paths are absolute before spawning (defense-in-depth)
- `cargo audit` cleared: bumped `event-listener` 5.4.1 → 5.4.2 (RUSTSEC-2026-0221); added
  documented ignores for the two Linux-only build-time Wayland advisories
  (`quick-xml` RUSTSEC-2026-0194/0195, `ttf-parser` RUSTSEC-2026-0192) in `.cargo/audit.toml`
- `cargo deny` license check: added BSL-1.0, OFL-1.1, Ubuntu-font-1.0, CC0-1.0, MPL-2.0 to
  the allowlist (GUI-stack licenses)
- Bumped `keepass` 0.13.17 → 0.13.20 (direct dependency; kept latest — all direct deps now
  current per `cargo outdated`)
- Windows: embedded the KeeStart logo into the `.exe` via `winres` (build.rs) so the icon
  shows in Explorer, the taskbar, Alt-Tab, and the Start Menu
- Windows: the binary now uses the GUI subsystem (`#![windows_subsystem = "windows"]`), so
  launching it from the Start Menu / Explorer no longer opens a console window
- Windows: autostart now writes the `StartupApproved` entry as "enabled, immediate", so
  KeeStart runs at login without the delayed-startup treatment (and deregisters it cleanly)
- Windows/macOS: the Locked screen now auto-focuses the Authenticate button, so the user
  can press Enter to trigger Windows Hello / Touch ID
- `--autostart` is now the universal auto-open login launcher on all platforms (Windows,
  macOS, Linux): the GUI Locked screen appears in an always-on-top window so the unlock
  prompt is never missed among other login windows; `--open` remains as the non-interactive
  CLI login launcher
- Enabling autostart now shows an info notification advising the user to disable KeePassXC's
  own autostart to avoid a collision at login
- Windows: install script now creates a per-user Start Menu `KeeStart.lnk` shortcut;
  uninstall removes it
- Windows install setup/uninstall scripts: fixed UTF-8 encoding errors that caused PowerShell
  parse failures on non-UTF-8 code pages
- Windows install script: `cargo build` now runs via `cmd /c` so its normal stderr progress
  output isn't wrapped as PowerShell `NativeCommandError` records (no more misleading red
  errors); build success is checked via `$LASTEXITCODE`
- Windows setup script: Windows Hello detection now checks the per-user NGC credential store
  (`HKCU:\Software\Microsoft\NGC`) instead of unreliable WinBio hardware / PassportForWork
  policy keys, so it no longer wrongly warns when Hello is enrolled
- Fixed Windows Hello / macOS crash when transitioning to the Locked screen (pressing
  "Lock") and on other screen transitions: the auto-focus on the PIN field is now only
  requested when the PIN field is actually rendered (Linux TPM), and focus is cleared on
  every screen transition (including the TPM Working → Main path) — this prevents
  accesskit's "Focused ID is not in the node list" panic
- Clippy warnings: removed redundant `#[must_use]` from the platform env-check functions
  (Windows, macOS); wired Windows env check through the per-platform function; documented
  the `check_environment` public API as prepared for future use
- CI: updated `cargo-deny-action` to `@v2` (its older `@v1` bundled an SPDX parser that
  didn't recognize `Ubuntu-font-1.0`, failing the license check on Linux CI)
- CI: fixed flaky `keepassxc` tests that checked `is_running` immediately after spawning a
  process — added a `wait_for_running` poll helper so the process table has time to catch up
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
