//! Per-OS autostart (login item) registration — no admin required.
//!
//! Autostart status is always queried LIVE from the OS, never cached in the
//! private store (see ARCHITECTURE.md's Working directory & data model). Registers
//! `keestart --autostart` to run at login — the GUI auto-open mode that shows
//! the Locked screen (window stays on top) and spawns KeePassXC on unlock.
//! This module only decides WHERE and HOW the OS launches the binary.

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

/// Register `keestart-open` (found at `exe_path`) to launch at login.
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

/// Whether `keestart-open` is currently registered to autostart, queried live from the OS.
///
/// # Errors
/// Returns an error if the per-OS autostart mechanism cannot be queried.
pub fn is_registered() -> Result<bool, AutostartError> {
    platform::is_registered()
}

#[cfg(target_os = "windows")]
mod platform {
    use super::AutostartError;
    use std::path::Path;
    use winreg::enums::{RegType, KEY_SET_VALUE};
    use winreg::{RegValue, HKCU};

    const RUN_KEY_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const RUN_VALUE_NAME: &str = "KeeStart";
    // Controls whether a Run-key entry is run immediately or delayed at login.
    // `Run`-key entries are governed by the per-entry binary blob in this key.
    const STARTUP_APPROVED_KEY_PATH: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
    // Byte 0 of the StartupApproved blob: 0x00 = enabled (immediate), 0x01 = disabled,
    // 0x02 = enabled (delayed). We write 0x00 so KeeStart runs at login without the
    // Windows "delayed startup" treatment.
    const STARTUP_APPROVED_ENABLED_IMMEDIATE: u8 = 0x00;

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
        // 12-byte blob: byte 0 = status flag, bytes 1..11 = padding/NTFS timestamp.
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

    /// Check if the registry value exists under the Run key.
    pub(super) fn is_registered() -> Result<bool, AutostartError> {
        // If the Run key itself doesn't exist, we're definitely not registered.
        let Ok(key) = HKCU.open_subkey(RUN_KEY_PATH) else {
            return Ok(false);
        };
        // If the value can be read as a string, we're registered.
        Ok(key.get_value::<String, _>(RUN_VALUE_NAME).is_ok())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::AutostartError;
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

    /// Check if the LaunchAgent plist file exists.
    pub(super) fn is_registered() -> Result<bool, AutostartError> {
        Ok(plist_path()?.is_file())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use super::AutostartError;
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

    /// Check if the desktop entry file exists.
    pub(super) fn is_registered() -> Result<bool, AutostartError> {
        Ok(desktop_entry_path()?.is_file())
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
        assert!(!is_registered().expect("query before register"));

        register(&exe).expect("register");
        assert!(is_registered().expect("query after register"));

        // Deregistering twice is a safe no-op, not an error.
        deregister().expect("deregister");
        deregister().expect("deregister again is a no-op");
        assert!(!is_registered().expect("query after deregister"));
    }
}
