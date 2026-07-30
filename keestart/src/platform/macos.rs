//! macOS environment checks.
//!
//! On macOS, `protector::ensure_ready()` already handles all critical
//! checks (code signing, re-exec into signed .app bundle, and SEP
//! availability). This module provides a thin no-op wrapper.

/// macOS environment is verified by `ensure_ready()` upstream.
#[must_use]
pub fn check_macos_environment() -> Result<(), String> {
    Ok(())
}
