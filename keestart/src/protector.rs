//! Constructs the real per-OS `Protector` backend for this GUI binary.
//!
//! Mirrors `keestart --open`'s pattern: on platforms without a real
//! hardware-gated backend yet (Linux TPM2+PIN is still pending a hardware
//! spike, see plan.md's Phase 3), this always fails closed rather than
//! falling back to a software KDF.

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
    // Linux: TPM2+PIN backend not yet implemented — fail closed.
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    {
        Box::new(NoProtectorAvailable)
    }
}

/// No real hardware-backed backend is implemented yet for this OS (Linux
/// TPM2+PIN is still pending a hardware spike, see plan.md's Phase 3).
/// Never wraps/unwraps anything; always fails closed with `Unavailable`.
#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
struct NoProtectorAvailable;

#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
impl Protector for NoProtectorAvailable {
    /// Always reports unavailable — no TPM2 backend compiled in.
    fn capability(&self) -> Result<(), keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    /// Always fails — no TPM2 backend compiled in.
    fn provision(&self, _key_id: &str) -> Result<(), keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    /// Always fails — no TPM2 backend compiled in.
    fn wrap(
        &self,
        _key_id: &str,
        _secret: &keestart_core::secret::MasterSecret,
    ) -> Result<keestart_core::protector::SealedBlob, keestart_core::protector::ProtectorError>
    {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    /// Always fails — no TPM2 backend compiled in.
    fn unwrap(
        &self,
        _key_id: &str,
        _blob: &keestart_core::protector::SealedBlob,
    ) -> Result<keestart_core::secret::MasterSecret, keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    /// Always fails — no TPM2 backend compiled in.
    fn delete(&self, _key_id: &str) -> Result<(), keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }
}
