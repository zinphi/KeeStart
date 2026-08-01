//! `keestart-core`: shared library for KeeStart.
//!
//! Holds the private KDBX store, the hardware-backed secret protector, the
//! master-secret generator, secret-handling wrappers, the tool-owned working
//! directory, keepassxc process integration, autostart registration, and the
//! one-shot "handover" login flow. See `ARCHITECTURE.md` in the repository root for
//! the full architecture and security rationale.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod autostart;
pub mod handover;
pub mod kdbx;
pub mod keepassxc;
pub mod protector;
pub mod pwgen;
pub mod secret;
pub mod workdir;

// The Windows Hello backend necessarily uses `unsafe` for its platform FFI
// calls (AllowSetForegroundWindow et al.). It scopes `#[allow(unsafe_code)]`
// to the smallest possible function-level granularity with safety justifications;
// the crate-level `#![deny]` is intentionally relaxed nowhere else.
// The macOS Secure Enclave backend uses only safe wrappers (security-framework v3).
// The Linux TPM2+PIN backend uses a closure-based RefCell pattern — 100% safe.
#[cfg(target_os = "macos")]
pub mod mac_secure_enclave;
#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
pub mod tpm_pin;
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
pub mod windows_hello;
