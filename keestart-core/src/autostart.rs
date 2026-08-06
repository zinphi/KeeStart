//! Per-OS autostart (login item) registration — no admin required.
//!
//! Autostart status is always queried LIVE from the OS, never cached in the
//! private store (see ARCHITECTURE.md's Working directory & data model). Registers
//! `keestart --autostart` to run at login — the GUI auto-open mode that shows
//! the Locked screen (window stays on top) and spawns KeePassXC on unlock.
//! This module only decides WHERE and HOW the OS launches the binary.
//!
//! Autostart is made resilient to the binary's location changing: [`status`]
//! distinguishes "not registered" from "registered at a different path",
//! and [`auto_reroute`] re-registers with the current executable path when
//! the stored entry points elsewhere (e.g. the user moved the binary/app
//! between launches).

use std::path::Path;

/// Errors from registering/querying/deregistering the autostart entry.
#[derive(Debug, thiserror::Error)]
pub enum AutostartError {
    /// An I/O error occurred writing/reading/removing the autostart entry.
    #[error("autostart I/O error")]
    Io(#[from] std::io::Error),
    /// The per-user autostart location could not be determined.
    #[error("could not determine the per-user autostart location")]
    Unresolvable,
    /// An underlying platform API call failed.
    #[error("autostart backend error: {0}")]
    Backend(String),
}

/// The current autostart state relative to a given executable path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartStatus {
    /// No autostart entry exists at all.
    NotRegistered,
    /// Autostart is registered and points at the given executable path.
    RegisteredHere,
    /// Autostart is registered but points at a different executable path.
    RegisteredElsewhere,
}

/// The outcome of a self-healing [`auto_reroute`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RerouteOutcome {
    /// No change was needed: either not registered, or already registered here.
    NoChange,
    /// A stale autostart entry was found at another path and re-registered here.
    ReRegistered,
}

/// Register `keestart` (found at `exe_path`) to launch at login.
///
/// # Errors
/// Returns an error if the per-OS autostart mechanism cannot be written to.
pub fn register(exe_path: &Path) -> Result<(), AutostartError> {
    platform::register(exe_path)
}

/// Remove the autostart registration. Safe to call when not registered.
///
/// # Errors
/// Returns an error if the per-OS autostart mechanism exists but cannot be removed.
pub fn deregister() -> Result<(), AutostartError> {
    platform::deregister()
}

/// Query the autostart state relative to `exe_path`, live from the OS.
///
/// Distinguishes "not registered" from "registered at a different path" so
/// callers can detect stale entries after the binary/app has moved.
///
/// # Errors
/// Returns an error if the per-OS autostart mechanism cannot be queried.
pub fn status(exe_path: &Path) -> Result<AutostartStatus, AutostartError> {
    platform::status(exe_path)
}

/// Self-heal: if autostart is enabled but points at a path other than
/// `exe_path`, re-register it at `exe_path`.
///
/// This keeps autostart working when the user moves the binary/app, and also
/// after macOS first-run signing re-execs from a bare binary into the `.app`
/// bundle (the executable path changes).
///
/// Returns [`RerouteOutcome::ReRegistered`] when a stale entry was repaired.
///
/// # Errors
/// Returns an error if a stale entry exists but could not be re-registered.
pub fn auto_reroute(exe_path: &Path) -> Result<RerouteOutcome, AutostartError> {
    match platform::status(exe_path)? {
        AutostartStatus::RegisteredHere | AutostartStatus::NotRegistered => {
            Ok(RerouteOutcome::NoChange)
        }
        AutostartStatus::RegisteredElsewhere => {
            platform::register(exe_path)?;
            Ok(RerouteOutcome::ReRegistered)
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::{AutostartError, AutostartStatus};
    use std::path::{Path, PathBuf};
    use winreg::enums::{RegType, KEY_READ, KEY_SET_VALUE};
    use winreg::{RegValue, HKCU};

    const RUN_KEY_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const RUN_VALUE_NAME: &str = "KeeStart";
    // Controls whether a Run-key entry is run immediately or delayed at login.
    // `Run`-key entries are governed by the per-entry binary blob in this key.
    const STARTUP_APPROVED_KEY_PATH: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
    // The first DWORD of the StartupApproved blob determines the entry's state:
    //   0x02 = enabled (immediate)
    //   0x06 = enabled (delayed) — the "delayed startup" treatment
    //   0x03 = disabled (remaining 8 bytes = FILETIME of when it was disabled)
    // We write 0x02 so KeeStart runs at login immediately, without the Windows
    // "delayed startup" treatment. (0x00 is NOT a valid "enabled" value — writing
    // it caused Windows to treat the entry as delayed.)
    const STARTUP_APPROVED_ENABLED_IMMEDIATE: u8 = 0x02;
    // NOTE: Windows 11 also applies a SYSTEM-WIDE startup delay (all startup apps
    // wait until the system is "idle"), controlled by the global
    // `HKCU\...\Explorer\Serialize` key (`WaitForIdleState` / `StartupDelayInMSec`).
    // We deliberately do NOT modify that key — it changes behavior for ALL startup
    // apps on the machine, which is out of scope. The per-app StartupApproved flag
    // above is the only thing KeeStart touches.

    /// Write a string value to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
    /// The path is quoted so spaces in the binary path are handled correctly.
    pub(super) fn register(exe_path: &Path) -> Result<(), AutostartError> {
        // Open (or create) the Windows Run registry key.
        let (key, _disposition) = HKCU
            .create_subkey(RUN_KEY_PATH)
            .map_err(|e| AutostartError::Backend(e.to_string()))?;
        // Quoted so a path containing spaces is launched as a single argument.
        // `--autostart` launches the GUI auto-open mode (the window stays on
        // top so the unlock prompt is always visible) — the universal auto-open
        // mode on all platforms.
        let command = format!("\"{}\" --autostart", exe_path.display());
        // Write the command string under the KeeStart value name.
        key.set_value(RUN_VALUE_NAME, &command)
            .map_err(|e| AutostartError::Backend(e.to_string()))?;

        // Mark the entry as "enabled, immediate" in the StartupApproved list so
        // Windows runs it at login without the delayed-startup treatment. This
        // also overrides any previous "delayed"/"disabled" state the user may
        // have set via Task Manager's Startup tab.
        let (approved_key, _) = HKCU
            .create_subkey(STARTUP_APPROVED_KEY_PATH)
            .map_err(|e| AutostartError::Backend(e.to_string()))?;
        // 12-byte blob: first DWORD = status flag (0x02 = enabled immediate),
        // remaining 8 bytes = padding/FILETIME (all zeros for enabled).
        let mut blob = vec![0u8; 12];
        blob[0] = STARTUP_APPROVED_ENABLED_IMMEDIATE;
        approved_key
            .set_raw_value(
                RUN_VALUE_NAME,
                &RegValue {
                    bytes: std::borrow::Cow::Owned(blob),
                    vtype: RegType::REG_BINARY,
                },
            )
            .map_err(|e| AutostartError::Backend(e.to_string()))?;

        // NOTE: We intentionally do NOT touch the Windows 11 system-wide startup
        // delay (`HKCU\...\Explorer\Serialize` — `WaitForIdleState` /
        // `StartupDelayInMSec`). That would change startup behavior for ALL apps
        // on the machine, which is out of scope. The per-app StartupApproved flag
        // above is the only thing KeeStart modifies.
        Ok(())
    }

    /// Delete the registry value. If the key or value doesn't exist, treat it
    /// as success (idempotent — deregistering twice is a no-op).
    pub(super) fn deregister() -> Result<(), AutostartError> {
        // `open_subkey` only grants read access; deleting a value needs
        // KEY_SET_VALUE explicitly.
        let Ok(key) = HKCU.open_subkey_with_flags(RUN_KEY_PATH, KEY_SET_VALUE) else {
            return Ok(()); // Key doesn't exist → nothing to deregister.
        };
        match key.delete_value(RUN_VALUE_NAME) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()), // Already gone.
            Err(e) => Err(AutostartError::Backend(e.to_string())),
        }?;

        // Also remove the StartupApproved entry so no stale "delayed"/"disabled"
        // state lingers after we've unregistered.
        if let Ok(approved_key) =
            HKCU.open_subkey_with_flags(STARTUP_APPROVED_KEY_PATH, KEY_SET_VALUE)
        {
            let _ = approved_key.delete_value(RUN_VALUE_NAME);
        }
        Ok(())
    }

    /// Read the stored executable path from the Run key, if any.
    fn stored_exe_path() -> Option<PathBuf> {
        // If the Run key itself doesn't exist, we're definitely not registered.
        let Ok(key) = HKCU.open_subkey_with_flags(RUN_KEY_PATH, KEY_READ) else {
            return None;
        };
        let Ok(value) = key.get_value::<String, _>(RUN_VALUE_NAME) else {
            return None;
        };
        // The stored value is `"<path>" --autostart`. Extract the quoted path.
        value
            .strip_prefix('"')
            .and_then(|rest| rest.split('"').next())
            .map(PathBuf::from)
    }

    /// Compare the stored autostart path against `exe_path`.
    pub(super) fn status(exe_path: &Path) -> Result<AutostartStatus, AutostartError> {
        match stored_exe_path() {
            None => Ok(AutostartStatus::NotRegistered),
            Some(stored) => {
                // Normalize both to absolute paths before comparing.
                let stored_abs = stored.canonicalize().unwrap_or(stored);
                let exe_abs = exe_path
                    .canonicalize()
                    .unwrap_or_else(|_| exe_path.to_path_buf());
                // Windows paths are case-insensitive.
                if stored_abs.to_string_lossy().to_ascii_lowercase()
                    == exe_abs.to_string_lossy().to_ascii_lowercase()
                {
                    Ok(AutostartStatus::RegisteredHere)
                } else {
                    Ok(AutostartStatus::RegisteredElsewhere)
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{AutostartError, AutostartStatus};
    use std::path::{Path, PathBuf};

    const LABEL: &str = "org.keestart.keestart";

    /// Build the path to the LaunchAgent plist:
    /// `~/Library/LaunchAgents/org.keestart.keestart.plist`
    fn plist_path() -> Result<PathBuf, AutostartError> {
        let dirs = directories::BaseDirs::new().ok_or(AutostartError::Unresolvable)?;
        Ok(dirs
            .home_dir()
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LABEL}.plist")))
    }

    /// Write a LaunchAgent plist that runs `keestart --autostart` at login.
    pub(super) fn register(exe_path: &Path) -> Result<(), AutostartError> {
        // Resolve and ensure the LaunchAgents directory exists.
        let path = plist_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Build a standard LaunchAgent plist with RunAtLoad=true.
        let contents = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key>\n\
    <string>{LABEL}</string>\n\
    <key>ProgramArguments</key>\n\
    <array>\n\
        <string>{}</string>\n\
        <string>--autostart</string>\n\
    </array>\n\
    <key>RunAtLoad</key>\n\
    <true/>\n\
</dict>\n\
</plist>\n",
            exe_path.display(),
        );
        // Write the plist file to disk.
        std::fs::write(path, contents)?;
        Ok(())
    }

    /// Remove the LaunchAgent plist. Treats "file not found" as success.
    pub(super) fn deregister() -> Result<(), AutostartError> {
        let path = plist_path()?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Read the stored executable path from the plist's ProgramArguments.
    fn stored_exe_path() -> Option<PathBuf> {
        let path = plist_path().ok()?;
        let contents = std::fs::read_to_string(path).ok()?;
        // The plist looks like:
        //   <key>Label</key>
        //   <string>org.keestart.keestart</string>
        //   <key>ProgramArguments</key>
        //   <array>
        //       <string>/abs/path/to/keestart</string>
        //       <string>--autostart</string>
        //   </array>
        // Skip the Label value by anchoring on the ProgramArguments key,
        // then extract the first <string> that follows it (the binary path).
        let pa_pos = contents.find("<key>ProgramArguments</key>")?;
        let rest = &contents[pa_pos..];
        let marker = "<string>";
        let start = rest.find(marker)? + marker.len();
        let end_rest = &rest[start..];
        let end = end_rest.find("</string>")?;
        Some(PathBuf::from(&end_rest[..end]))
    }

    /// Compare the stored autostart path against `exe_path`.
    pub(super) fn status(exe_path: &Path) -> Result<AutostartStatus, AutostartError> {
        match stored_exe_path() {
            None => Ok(AutostartStatus::NotRegistered),
            Some(stored) => {
                // Normalize both to absolute paths before comparing.
                let stored_abs = stored.canonicalize().unwrap_or_else(|_| stored.clone());
                let exe_abs = exe_path
                    .canonicalize()
                    .unwrap_or_else(|_| exe_path.to_path_buf());
                if stored_abs == exe_abs {
                    Ok(AutostartStatus::RegisteredHere)
                } else {
                    Ok(AutostartStatus::RegisteredElsewhere)
                }
            }
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use super::{AutostartError, AutostartStatus};
    use std::path::{Path, PathBuf};

    /// Build the path to the XDG autostart desktop entry:
    /// `~/.config/autostart/keestart.desktop`
    fn desktop_entry_path() -> Result<PathBuf, AutostartError> {
        let dirs = directories::BaseDirs::new().ok_or(AutostartError::Unresolvable)?;
        Ok(dirs.config_dir().join("autostart").join("keestart.desktop"))
    }

    /// Quote a single argument for the XDG desktop-entry `Exec=` field.
    ///
    /// Per the desktop-entry spec, arguments containing whitespace must be
    /// wrapped in double quotes (with `\"` and `\\` escaped). The `--autostart`
    /// flag is appended separately and never needs quoting.
    fn quote_desktop_arg(arg: &str) -> String {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }

    /// Write an XDG Autostart `.desktop` file that launches `keestart` at login.
    pub(super) fn register(exe_path: &Path) -> Result<(), AutostartError> {
        // Resolve and ensure the autostart directory exists.
        let path = desktop_entry_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Build a minimal desktop entry file with icon reference.
        // The Exec path is quoted (per the XDG desktop-entry spec) so a binary
        // path containing spaces is parsed as a single argument.
        let contents = format!(
            "[Desktop Entry]\n\
Type=Application\n\
Name=KeeStart\n\
Icon=keestart\n\
Exec={} --autostart\n\
X-GNOME-Autostart-enabled=true\n",
            quote_desktop_arg(&exe_path.display().to_string()),
        );
        // Write the desktop entry file to disk.
        std::fs::write(path, contents)?;
        Ok(())
    }

    /// Remove the desktop entry file. Treats "file not found" as success.
    pub(super) fn deregister() -> Result<(), AutostartError> {
        let path = desktop_entry_path()?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Read the stored executable path from the desktop entry's `Exec=` line.
    fn stored_exe_path() -> Option<PathBuf> {
        let path = desktop_entry_path().ok()?;
        let contents = std::fs::read_to_string(path).ok()?;
        let line = contents.lines().find(|l| l.starts_with("Exec="))?;
        let value = &line["Exec=".len()..];
        // The value is `"/path/to/keestart" --autostart`. Extract the quoted
        // (or unquoted, if no spaces) binary path.
        if let Some(rest) = value.strip_prefix('"') {
            Some(PathBuf::from(rest.split('"').next()?.replace("\\\"", "\"")))
        } else {
            // Unquoted: path ends at the first space (start of --autostart).
            let path_str = value.split_whitespace().next()?;
            Some(PathBuf::from(path_str))
        }
    }

    /// Compare the stored autostart path against `exe_path`.
    pub(super) fn status(exe_path: &Path) -> Result<AutostartStatus, AutostartError> {
        match stored_exe_path() {
            None => Ok(AutostartStatus::NotRegistered),
            Some(stored) => {
                // Normalize both to absolute paths before comparing.
                let stored_abs = stored.canonicalize().unwrap_or(stored);
                let exe_abs = exe_path
                    .canonicalize()
                    .unwrap_or_else(|_| exe_path.to_path_buf());
                if stored_abs == exe_abs {
                    Ok(AutostartStatus::RegisteredHere)
                } else {
                    Ok(AutostartStatus::RegisteredElsewhere)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A single test, not several: register/deregister touch one shared,
    // real, per-user OS resource (a registry value / a fixed file path), so
    // running multiple such tests in parallel (cargo test's default) would
    // race on that shared state.
    #[test]
    fn register_deregister_and_idempotency() {
        let exe = std::env::current_exe().expect("current exe");

        // Start from a clean slate in case a previous run left state behind.
        deregister().expect("clean deregister");
        assert_eq!(
            status(&exe).expect("query before register"),
            AutostartStatus::NotRegistered
        );

        register(&exe).expect("register");
        assert_eq!(
            status(&exe).expect("query after register"),
            AutostartStatus::RegisteredHere
        );

        // A different (bogus) path reports "registered elsewhere".
        let other = std::env::temp_dir().join("keestart-nonexistent");
        assert_eq!(
            status(&other).expect("query with different path"),
            AutostartStatus::RegisteredElsewhere
        );

        // auto_reroute with the correct path is a no-op.
        assert_eq!(
            auto_reroute(&exe).expect("auto_reroute same path"),
            RerouteOutcome::NoChange
        );

        // auto_reroute with a different path re-registers it there.
        assert_eq!(
            auto_reroute(&other).expect("auto_reroute different path"),
            RerouteOutcome::ReRegistered
        );
        assert_eq!(
            status(&other).expect("query after auto_reroute"),
            AutostartStatus::RegisteredHere
        );

        // Clean up: deregister (from the new path's registration).
        deregister().expect("deregister");
        deregister().expect("deregister again is a no-op");
        assert_eq!(
            status(&exe).expect("query after deregister"),
            AutostartStatus::NotRegistered
        );
    }
}
