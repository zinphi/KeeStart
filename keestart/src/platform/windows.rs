//! Windows environment checks.
//!
//! On Windows, Windows Hello is always available if the user has
//! enrolled a PIN or biometric. The capability probe in
//! `windows_hello.rs` already provides clear error messages so
//! no additional environment checks are needed.

/// Windows environment is verified by the protector capability probe.
#[must_use]
pub fn check_windows_environment() -> Result<(), String> {
    Ok(())
}
