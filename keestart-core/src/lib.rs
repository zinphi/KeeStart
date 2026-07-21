//! `keestart-core`: shared library for KeeStart.
//!
//! Holds the private KDBX store, the hardware-backed secret protector, the
//! master-secret generator, secret-handling wrappers, the tool-owned working
//! directory, keepassxc process integration, autostart registration, and the
//! one-shot "handover" login flow. See `plan.md` in the repository root for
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

#[cfg(target_os = "windows")]
pub mod windows_hello;
