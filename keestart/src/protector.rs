//! Constructs the real per-OS `Protector` backend for this GUI binary.
//!
//! Mirrors `keestart-open`'s placeholder pattern: on platforms without a
//! real hardware-gated backend yet (macOS Secure Enclave / Linux TPM2+PIN
//! are still pending a hardware spike, see plan.md's Phase 3), this always
//! fails closed rather than falling back to a software KDF.

use keestart_core::protector::Protector;
#[cfg(not(target_os = "windows"))]
use keestart_core::protector::{ProtectorError, SealedBlob};
#[cfg(not(target_os = "windows"))]
use keestart_core::secret::MasterSecret;

/// Build the `Protector` backend appropriate for the OS this binary was
/// built for.
#[must_use]
pub fn make_protector() -> Box<dyn Protector> {
    #[cfg(target_os = "windows")]
    {
        Box::new(keestart_core::windows_hello::WindowsHelloProtector::new())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Box::new(NoProtectorAvailable)
    }
}

/// No real hardware-backed backend is implemented yet for this OS. Never
/// wraps/unwraps anything; always fails closed (see `keestart-open`'s
/// identical placeholder for the same rationale).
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
