//! `keestart-open`: the login launcher.
//!
//! GUI-less, minimal-dependency binary invoked by autostart with no
//! arguments. One-shot: unwrap the sealed secret, open the private store,
//! resolve the active entry, and spawn ONE `keepassxc` process, then exit.
//! Never retries and never takes forceful action on failure — it only logs
//! (redacted) and exits (see plan.md's `keestart-open` dataflow).

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use keestart_core::handover;
use keestart_core::protector::Protector;
#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
use keestart_core::protector::{ProtectorError, SealedBlob};
#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
use keestart_core::secret::MasterSecret;
use keestart_core::workdir::Workdir;

/// Placeholder `Protector` for Linux: TPM2+PIN is real, hardware-gated
/// work that needs a spike on real hardware before shipping (see plan.md's
/// Phase 3). This type NEVER wraps or unwraps anything — it only ever fails
/// closed, exactly as required on a machine with no usable TPM. It is
/// intentionally NOT a software-KDF fallback.
#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
struct NoProtectorAvailable;

#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
impl Protector for NoProtectorAvailable {
    fn capability(&self) -> Result<(), ProtectorError> {
        Err(ProtectorError::Unavailable)
    }

    fn provision(&self, _key_id: &str) -> Result<(), ProtectorError> {
        Err(ProtectorError::Unavailable)
    }

    fn wrap(&self, _key_id: &str, _secret: &MasterSecret) -> Result<SealedBlob, ProtectorError> {
        Err(ProtectorError::Unavailable)
    }

    fn unwrap(&self, _key_id: &str, _blob: &SealedBlob) -> Result<MasterSecret, ProtectorError> {
        Err(ProtectorError::Unavailable)
    }

    fn delete(&self, _key_id: &str) -> Result<(), ProtectorError> {
        Err(ProtectorError::Unavailable)
    }
}

fn main() {
    let workdir = match Workdir::resolve() {
        Ok(workdir) => workdir,
        Err(err) => {
            // Nothing to log INTO yet if we can't even resolve the working
            // directory; stderr only, then exit quietly.
            eprintln!("keestart-open: could not resolve working directory: {err}");
            std::process::exit(1);
        }
    };

    #[cfg(target_os = "windows")]
    let protector = keestart_core::windows_hello::WindowsHelloProtector::new();
    #[cfg(target_os = "macos")]
    let protector = keestart_core::mac_secure_enclave::MacSecureEnclaveProtector::new();
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    let protector = NoProtectorAvailable;

    // On macOS without codesigning entitlements, the SEP key is session-only
    // (in-memory) — it cannot be shared across processes.  If the GUI created
    // a key in its own process, keestart-open (a separate process) won't find
    // it, and even if it provisions a new key that new key won't decrypt the
    // existing sealed blob.  Log this clearly instead of failing silently.
    if !protector.is_persistent() {
        log_status(
            &workdir,
            "session-only keychain — auto-open at login requires codesigning with keychain-access-groups entitlement",
        );
        std::process::exit(0);
    }

    match handover::open_active_entry(&protector, &workdir) {
        Ok(()) => {
            log_status(&workdir, "opened active entry");
        }
        Err(err) => {
            // Redacted: every error's Display impl here is a structural
            // failure reason, never a secret (password/key) value.
            log_status(&workdir, &format!("failed: {err}"));
            std::process::exit(1);
        }
    }
}

/// Append a redacted status line to `<workdir>/login.log`, and to stderr.
///
/// Only ever appends to the logfile if the working directory already
/// exists (created by the `keestart` GUI on first run) — `keestart-open`
/// does not create/write the working directory itself, only this one
/// diagnostic file inside it, per plan.md's diagnostics requirement.
fn log_status(workdir: &Workdir, message: &str) {
    eprintln!("keestart-open: {message}");
    if !workdir.root().is_dir() {
        return;
    }
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(workdir.root().join("login.log"))
    {
        let _ = writeln!(file, "{timestamp} {message}");
    }
}
