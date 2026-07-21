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
#[cfg(not(target_os = "windows"))]
use keestart_core::protector::{Protector, ProtectorError, SealedBlob};
#[cfg(not(target_os = "windows"))]
use keestart_core::secret::MasterSecret;
use keestart_core::workdir::Workdir;

/// Placeholder `Protector`: no real hardware-backed backend is implemented
/// yet for this OS. macOS Secure Enclave / Linux TPM2+PIN are real,
/// hardware-gated work that needs a spike on real hardware before shipping
/// (see plan.md's Phase 3; Windows Hello is done — see
/// `keestart_core::windows_hello`). This type NEVER wraps or unwraps
/// anything — it only ever fails closed, exactly as required on a machine
/// with no usable TPM/SEP. It is intentionally NOT a software-KDF fallback.
#[cfg(not(target_os = "windows"))]
struct NoProtectorAvailable;

#[cfg(not(target_os = "windows"))]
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
    #[cfg(not(target_os = "windows"))]
    let protector = NoProtectorAvailable;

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
