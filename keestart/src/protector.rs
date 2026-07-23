//! Constructs the real per-OS `Protector` backend for this GUI binary.
//!
//! Mirrors `keestart-open`'s placeholder pattern: on platforms without a
//! real hardware-gated backend yet (macOS Secure Enclave / Linux TPM2+PIN
//! are still pending a hardware spike, see plan.md's Phase 3), this always
//! fails closed rather than falling back to a software KDF.

use keestart_core::protector::Protector;

/// Build the `Protector` backend appropriate for the OS this binary was
/// built for.
#[must_use]
pub fn make_protector() -> Box<dyn Protector> {
    #[cfg(target_os = "windows")]
    {
        Box::new(keestart_core::windows_hello::WindowsHelloProtector::new())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(keestart_core::mac_secure_enclave::MacSecureEnclaveProtector::new())
    }
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
    {
        Box::new(NoProtectorAvailable)
    }
}

/// No real hardware-backed backend is implemented yet for this OS (Linux
/// TPM2+PIN is still pending a hardware spike, see plan.md's Phase 3).
/// Never wraps/unwraps anything; always fails closed.
#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
struct NoProtectorAvailable;

#[cfg(all(unix, not(target_os = "macos"), not(target_os = "windows")))]
impl Protector for NoProtectorAvailable {
    fn capability(&self) -> Result<(), keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    fn provision(&self, _key_id: &str) -> Result<(), keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    fn wrap(
        &self,
        _key_id: &str,
        _secret: &keestart_core::secret::MasterSecret,
    ) -> Result<keestart_core::protector::SealedBlob, keestart_core::protector::ProtectorError>
    {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    fn unwrap(
        &self,
        _key_id: &str,
        _blob: &keestart_core::protector::SealedBlob,
    ) -> Result<keestart_core::secret::MasterSecret, keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }

    fn delete(&self, _key_id: &str) -> Result<(), keestart_core::protector::ProtectorError> {
        Err(keestart_core::protector::ProtectorError::Unavailable)
    }
}
