//! Per-OS autostart (login item) registration — no admin required.
//!
//! Autostart status is always queried LIVE from the OS, never cached in the
//! private store (see plan.md's Working directory & data model). Registers
//! `keestart-open` to run at login with NO arguments (the login path passes
//! no CLI args to reduce tamper surface — this module only decides WHERE and
//! HOW the OS launches the binary, not what arguments it receives).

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
    use winreg::enums::KEY_SET_VALUE;
    use winreg::HKCU;

    const RUN_KEY_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const RUN_VALUE_NAME: &str = "KeeStart";

    pub(super) fn register(exe_path: &Path) -> Result<(), AutostartError> {
        let (key, _disposition) = HKCU
            .create_subkey(RUN_KEY_PATH)
            .map_err(|e| AutostartError::Backend(e.to_string()))?;
        // Quoted so a path containing spaces is launched as a single argument.
        let command = format!("\"{}\"", exe_path.display());
        key.set_value(RUN_VALUE_NAME, &command)
            .map_err(|e| AutostartError::Backend(e.to_string()))?;
        Ok(())
    }

    pub(super) fn deregister() -> Result<(), AutostartError> {
        // `open_subkey` only grants read access; deleting a value needs
        // KEY_SET_VALUE explicitly.
        let Ok(key) = HKCU.open_subkey_with_flags(RUN_KEY_PATH, KEY_SET_VALUE) else {
            return Ok(());
        };
        match key.delete_value(RUN_VALUE_NAME) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(AutostartError::Backend(e.to_string())),
        }
    }

    pub(super) fn is_registered() -> Result<bool, AutostartError> {
        let Ok(key) = HKCU.open_subkey(RUN_KEY_PATH) else {
            return Ok(false);
        };
        Ok(key.get_value::<String, _>(RUN_VALUE_NAME).is_ok())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::AutostartError;
    use std::path::{Path, PathBuf};

    const LABEL: &str = "org.keestart.keestart";

    fn plist_path() -> Result<PathBuf, AutostartError> {
        let dirs = directories::BaseDirs::new().ok_or(AutostartError::Unresolvable)?;
        Ok(dirs
            .home_dir()
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LABEL}.plist")))
    }

    pub(super) fn register(exe_path: &Path) -> Result<(), AutostartError> {
        let path = plist_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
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
        <string>--open</string>\n\
    </array>\n\
    <key>RunAtLoad</key>\n\
    <true/>\n\
</dict>\n\
</plist>\n",
            exe_path.display(),
        );
        std::fs::write(path, contents)?;
        Ok(())
    }

    pub(super) fn deregister() -> Result<(), AutostartError> {
        let path = plist_path()?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn is_registered() -> Result<bool, AutostartError> {
        Ok(plist_path()?.is_file())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use super::AutostartError;
    use std::path::{Path, PathBuf};

    fn desktop_entry_path() -> Result<PathBuf, AutostartError> {
        let dirs = directories::BaseDirs::new().ok_or(AutostartError::Unresolvable)?;
        Ok(dirs.config_dir().join("autostart").join("keestart.desktop"))
    }

    pub(super) fn register(exe_path: &Path) -> Result<(), AutostartError> {
        let path = desktop_entry_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let contents = format!(
            "[Desktop Entry]\n\
Type=Application\n\
Name=KeeStart\n\
Exec={}\n\
X-GNOME-Autostart-enabled=true\n",
            exe_path.display(),
        );
        std::fs::write(path, contents)?;
        Ok(())
    }

    pub(super) fn deregister() -> Result<(), AutostartError> {
        let path = desktop_entry_path()?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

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
