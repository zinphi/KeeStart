//! Platform-specific environment checks and setup guidance.
//!
//! Each platform module provides startup checks that run before the
//! protector subsystem is initialized — verifying system dependencies,
//! TPM/SEP availability, permissions, and offering actionable guidance
//! when something is missing.
//!
//! The public API is a single function per platform:
//! - `check_environment()` — returns `Ok(())` if ready, or a
//!   human-readable error/setup message.

#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub mod windows;

/// Run the platform-specific environment check.
///
/// Returns `Ok(())` if the system is ready for KeeStart, or a
/// human-readable error message with setup instructions.
///
/// # Errors
/// Returns a description of what's missing and how to fix it.
///
/// Currently only wired into the protector startup path on Linux; the
/// macOS and Windows paths are prepared for future use.
#[allow(dead_code)]
pub fn check_environment() -> Result<(), String> {
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    {
        linux::check_linux_environment()
    }
    #[cfg(target_os = "macos")]
    {
        macos::check_macos_environment()
    }
    #[cfg(target_os = "windows")]
    {
        windows::check_windows_environment()
    }
}
