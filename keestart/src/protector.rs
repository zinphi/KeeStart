//! Per-platform protector subsystem: factory, initialization, and integrity.
//!
//! This module owns all platform-specific concerns related to the hardware-backed
//! protector subsystem. It provides:
//!
//! - `make_protector()` — factory for the per-OS Protector backend (unchanged)
//! - `ensure_ready()` — platform-specific prerequisite checks before protector use
//!   (macOS PIDODE: code signing cert verification + renewal; other platforms: no-op)
//! - Integrity status queries (`take_signing_status`, `take_signing_error`,
//!   `cert_remaining_secs_only`, `profile_remaining_secs_only`,
//!   `renew_certificate`) — cross-platform APIs that delegate to macOS cert
//!   logic or return None/Err on other platforms.
//!
//! All other modules (main.rs, app/mod.rs) call these functions without any
//! `#[cfg(target_os)]` awareness.

use keestart_core::protector::Protector;

/// Build the `Protector` backend appropriate for the OS this binary was
/// built for.
///
/// Returns a boxed trait object so the GUI code can use the same
/// `Protector` interface regardless of which OS it runs on.
#[must_use]
pub fn make_protector() -> Box<dyn Protector> {
    // Windows: use the real Windows Hello backend (TPM-backed).
    #[cfg(target_os = "windows")]
    {
        Box::new(keestart_core::windows_hello::WindowsHelloProtector::new())
    }
    // macOS: use the real Secure Enclave backend (Touch ID / passcode).
    #[cfg(target_os = "macos")]
    {
        Box::new(keestart_core::mac_secure_enclave::MacSecureEnclaveProtector::new())
    }
    // Linux: use the real TPM2+PIN backend.
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    {
        Box::new(keestart_core::tpm_pin::TpmPinProtector::new())
    }
}

// ---------------------------------------------------------------------------
// PIN prompt for Linux TPM2+PIN — login launcher (--open) path
// ---------------------------------------------------------------------------

/// Read a PIN from `/dev/tty` with echo disabled, then set it on the
/// protector via [`Protector::set_pin`].
///
/// On non-Linux platforms this is a no-op — Windows Hello and macOS
/// Secure Enclave backends handle auth prompts internally and the
/// default `set_pin` no-op implementation is sufficient.
pub fn prompt_pin_for_login(protector: &dyn Protector) {
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    {
        let pin = read_pin_from_tty("KeeStart PIN: ");
        protector.set_pin(pin);
    }
    #[cfg(not(all(unix, not(target_os = "macos"), not(target_os = "windows"))))]
    {
        let _ = protector;
    }
}

/// Read a PIN from the terminal with echo disabled.
///
/// Uses `rpassword` which is a cross-platform, pure-Rust alternative to
/// `libc::tcgetattr`/`tcsetattr` — safe in both senses (memory and Rust's
/// `#![forbid(unsafe_code)]`). Falls back to plain stdin if `/dev/tty` is
/// unavailable (e.g. headless or piped).
#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
fn read_pin_from_tty(prompt: &str) -> secrecy::SecretString {
    let pin = rpassword::prompt_password(prompt).unwrap_or_else(|_| {
        eprintln!("keestart: /dev/tty not available, reading PIN from stdin (echo visible)");
        let mut buf = String::new();
        std::io::stdin().read_line(&mut buf).expect("read PIN");
        buf.trim_end_matches(['\n', '\r']).to_string()
    });
    secrecy::SecretString::from(pin)
}

// ---------------------------------------------------------------------------
// Platform initialization — called from main.rs before GUI or --open mode
// ---------------------------------------------------------------------------

/// Ensure the platform environment is ready for the protector subsystem.
///
/// On macOS, this checks code signing certificate validity, renews if needed,
/// and may re-exec into a signed `.app` bundle. On other platforms this is a
/// no-op (placeholder for future Hello enrollment / TPM availability checks).
///
/// Must run on the main thread before creating the protector, because macOS
/// `exec()` replaces the entire process.
pub fn ensure_ready(args: &[String]) {
    #[cfg(target_os = "macos")]
    {
        // Certificate check + auto-renew + re-exec if needed.
        let cert_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::macos_cert::check_and_renew_if_needed(args);
        }));
        if let Err(panic) = cert_result {
            eprintln!("keestart: certificate check panicked: {panic:?}");
        }
        // If we're running from a bare binary next to a signed .app,
        // exec the .app's binary instead so SEP key persistence works.
        crate::macos_cert::reroute_to_signed_app_if_available();
    }
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    {
        // On Linux, check TPM availability and permissions before the GUI
        // or --open mode tries to use the protector. If the check fails,
        // show a clear error and exit rather than confusing TPM errors later.
        if let Err(msg) = crate::platform::check_environment() {
            eprintln!("keestart: environment check: {msg}");
            std::process::exit(1);
        }
        let _ = args;
    }
    #[cfg(not(any(
        target_os = "macos",
        all(unix, not(target_os = "macos"), not(target_os = "windows"))
    )))]
    {
        let _ = args; // No-op on Windows.
    }
}

// ---------------------------------------------------------------------------
// Integrity status queries — cross-platform, called from app/mod.rs
// ---------------------------------------------------------------------------

/// Check whether code signing was performed during this launch.
/// Returns a one-shot notification message including the injected Team ID,
/// or `None`.
#[must_use]
pub fn take_signing_status() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let team_id = crate::macos_cert::take_signing_team_id();
        let team_suffix = team_id.map_or_else(String::new, |id| format!(" (Team ID: {id})"));
        if crate::macos_cert::take_signing_initial() {
            return Some(format!(
                "Initial code signing performed successfully{team_suffix}"
            ));
        }
        if crate::macos_cert::take_signing_performed() {
            return Some(format!("Code signing was renewed{team_suffix}"));
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Retrieve any stored code signing error (macOS only; returns `None` on
/// other platforms).
#[must_use]
pub fn take_signing_error() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_cert::take_signing_error()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Get the remaining seconds for the certificate only.
#[must_use]
pub fn cert_remaining_secs_only() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_cert::cert_remaining_secs_only()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Get the remaining seconds for the provisioning profile only.
#[must_use]
pub fn profile_remaining_secs_only() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_cert::profile_remaining_secs_only()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Check whether the autostart self-heal ran during this launch and
/// re-registered the OS autostart entry. Returns a one-shot notification
/// message, or `None`.
#[must_use]
pub fn take_autostart_heal_status() -> Option<String> {
    if std::env::var_os("KEESTART_AUTOSTART_HEALED").is_some() {
        std::env::remove_var("KEESTART_AUTOSTART_HEALED");
        Some(
            "Auto-open was updated to the current app location because \
             the app was moved or the signed bundle path changed."
                .to_string(),
        )
    } else {
        None
    }
}

/// Trigger a manual code signing renewal. On macOS success, restarts the
/// app into the signed bundle (does NOT return). On non-macOS, returns an
/// error.
///
/// # Errors
/// Returns a descriptive error string if code signing is not supported on
/// this platform or if the renewal pipeline fails.
pub fn renew_certificate() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let app = crate::macos_cert::find_app_bundle()
            .ok_or_else(|| "Not inside an .app bundle".to_string())?;
        std::env::set_var("KEESTART_MANUAL_RENEW", "1");
        let result = crate::macos_cert::sign_or_renew(&app).map(|_| ());
        std::env::remove_var("KEESTART_MANUAL_RENEW");
        if result.is_ok() {
            // Set env var so the re-execed process shows the signing notification.
            std::env::set_var("KEESTART_SIGNING_PERFORMED", "1");
            // Collect args and restart into the signed bundle.
            let args: Vec<String> = std::env::args().collect();
            crate::macos_cert::reexec_into_app(&app, &args);
        }
        result
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("Code signing is only available on macOS".to_string())
    }
}
