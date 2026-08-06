//! Windows Hello `Protector` backend (`KeyCredentialManager`), TPM-backed.
//!
//! Windows Hello's public API only exposes a SIGNING primitive
//! (`KeyCredential::RequestSignAsync`), not direct encrypt/decrypt. To wrap
//! an arbitrary secret we derive a symmetric AES-256-GCM key from
//! SHA-256(signature over a FIXED, non-secret challenge). This design only
//! works if signing the same challenge with the same Hello-gated key
//! deterministically reproduces the same signature bytes every time — this
//! is empirically verified against real Windows Hello hardware by the
//! `#[ignore]`d `provision_wrap_unwrap_roundtrip_against_real_windows_hello`
//! test below (run manually, interactively: it needs a real Windows Hello
//! prompt completed 3 times). See ARCHITECTURE.md's Phase 3 spike.
//!
//! `sign_challenge` auto-provisions the key if it doesn't exist yet, so
//! callers only need to call `wrap` (not `provision` + `wrap`) — one
//! Windows Hello prompt covers both creation and signing.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use windows::core::HSTRING;
use windows::Security::Credentials::{
    KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Storage::Streams::IBuffer;
use windows::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

use crate::protector::{Backend, Protector, ProtectorError, SealedBlob};
use crate::secret::MasterSecret;

/// Fixed, non-secret challenge signed to derive the wrapping key. Public by
/// design: the security property comes from the private key never leaving
/// the TPM and every signature requiring the Hello auth prompt, not from
/// challenge secrecy.
const CHALLENGE: &[u8] = b"org.keestart.protector.windows-hello.v1";
const NONCE_LEN: usize = 12;

/// The Windows Hello `Protector` backend.
#[derive(Debug, Default)]
pub struct WindowsHelloProtector;

impl WindowsHelloProtector {
    /// Construct the backend. Stateless; safe to construct unconditionally —
    /// call [`Protector::capability`] before relying on it.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Protector for WindowsHelloProtector {
    fn capability(&self) -> Result<(), ProtectorError> {
        let supported = KeyCredentialManager::IsSupportedAsync()
            .map_err(to_backend_error)?
            .join()
            .map_err(to_backend_error)?;
        if supported {
            Ok(())
        } else {
            Err(ProtectorError::Unavailable)
        }
    }

    fn provision(&self, key_id: &str) -> Result<(), ProtectorError> {
        let name = HSTRING::from(key_id);
        allow_foreground_steal();
        let result = KeyCredentialManager::RequestCreateAsync(
            &name,
            KeyCredentialCreationOption::ReplaceExisting,
        )
        .map_err(to_backend_error)?
        .join()
        .map_err(to_backend_error)?;
        status_to_result(result.Status().map_err(to_backend_error)?)
    }

    fn wrap(&self, key_id: &str, secret: &MasterSecret) -> Result<SealedBlob, ProtectorError> {
        let signature = sign_challenge(key_id)?;
        let cipher = derive_cipher(&signature);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|e| ProtectorError::Backend(e.to_string()))?;
        let nonce = Nonce::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(&nonce, secret.expose_secret().as_slice())
            .map_err(|e| ProtectorError::Backend(e.to_string()))?;

        let mut payload = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        Ok(SealedBlob::new(Backend::WindowsHello, payload))
    }

    fn unwrap(&self, key_id: &str, blob: &SealedBlob) -> Result<MasterSecret, ProtectorError> {
        if blob.backend() != Backend::WindowsHello {
            return Err(ProtectorError::InvalidBlob);
        }
        let payload = blob.payload();
        if payload.len() <= NONCE_LEN {
            return Err(ProtectorError::InvalidBlob);
        }
        let (nonce_bytes, ciphertext) = payload.split_at(NONCE_LEN);
        let nonce_array: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| ProtectorError::InvalidBlob)?;

        let signature = sign_challenge(key_id)?;
        let cipher = derive_cipher(&signature);
        let nonce = Nonce::from(nonce_array);

        let plaintext = cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| ProtectorError::AuthFailed)?;
        let bytes: [u8; 32] = plaintext
            .try_into()
            .map_err(|_| ProtectorError::InvalidBlob)?;
        Ok(secrecy::SecretBox::new(Box::new(bytes)))
    }

    fn delete(&self, key_id: &str, _blob: Option<&SealedBlob>) -> Result<(), ProtectorError> {
        let name = HSTRING::from(key_id);
        KeyCredentialManager::DeleteAsync(&name)
            .map_err(to_backend_error)?
            .join()
            .map_err(to_backend_error)
    }

    fn display_name(&self) -> &'static str {
        "Windows Hello"
    }
    fn auth_prompt_kind(&self) -> crate::protector::AuthPromptKind {
        crate::protector::AuthPromptKind::OsProvided
    }
    fn needs_two_step_init(&self) -> bool {
        true
    }
    fn step1_label(&self) -> &'static str {
        "Create a Windows Hello key for this device"
    }
    fn step1_tooltip(&self) -> &'static str {
        "Prompts Windows Hello to create a hardware-backed key bound to this device."
    }
    fn step2_label(&self) -> &'static str {
        "Seal the master secret with that key"
    }
    fn step2_tooltip(&self) -> &'static str {
        "Prompts Windows Hello to unlock the key and seal the master secret."
    }
    fn threat_description(&self) -> &'static str {
        "Hardware-backed authentication via Windows Hello (TPM-protected PIN/biometric).\n\
         The secret is bound to this device — no offline brute force possible.\n\
         Anti-hammering: after repeated wrong attempts, the TPM locks out temporarily.\n\
         Does NOT protect against another process running as the same OS user."
    }
    fn single_step_description(&self) -> &'static str {
        "Windows Hello requires separate key creation and sealing steps."
    }
}

/// Open the named credential and sign the fixed [`CHALLENGE`], returning the
/// raw signature bytes. Requires the real Windows Hello auth prompt.
///
/// If the key doesn't exist yet, it is created first in a single combined
/// flow — so callers only need one prompt for both creation and signing.
fn sign_challenge(key_id: &str) -> Result<Vec<u8>, ProtectorError> {
    let name = HSTRING::from(key_id);
    let open_result = KeyCredentialManager::OpenAsync(&name)
        .map_err(to_backend_error)?
        .join()
        .map_err(to_backend_error)?;
    let status = open_result.Status().map_err(to_backend_error)?;

    let credential = if status == KeyCredentialStatus::NotFound {
        // Key doesn't exist yet — create it first, then open again.
        allow_foreground_steal();
        KeyCredentialManager::RequestCreateAsync(
            &name,
            KeyCredentialCreationOption::ReplaceExisting,
        )
        .map_err(to_backend_error)?
        .join()
        .map_err(to_backend_error)?;

        let open_again = KeyCredentialManager::OpenAsync(&name)
            .map_err(to_backend_error)?
            .join()
            .map_err(to_backend_error)?;
        status_to_result(open_again.Status().map_err(to_backend_error)?)?;
        open_again.Credential().map_err(to_backend_error)?
    } else {
        status_to_result(status)?;
        open_result.Credential().map_err(to_backend_error)?
    };

    let challenge_buffer = bytes_to_ibuffer(CHALLENGE).map_err(to_backend_error)?;
    allow_foreground_steal();
    let sign_result = credential
        .RequestSignAsync(&challenge_buffer)
        .map_err(to_backend_error)?
        .join()
        .map_err(to_backend_error)?;
    status_to_result(sign_result.Status().map_err(to_backend_error)?)?;
    let signature_buffer = sign_result.Result().map_err(to_backend_error)?;
    ibuffer_to_bytes(&signature_buffer).map_err(to_backend_error)
}

/// Grant whichever process shows the next Windows Hello prompt permission
/// to bring its own window to the foreground.
///
/// Without this, the prompt can appear BEHIND the app's own window: our
/// click handler runs several winit/egui event-loop iterations removed from
/// the raw input message that triggered it, so by the time this WinRT call
/// fires we may have already lost the OS's implicit "just had input focus"
/// allowance that `SetForegroundWindow` normally requires. `ASFW_ANY`
/// (rather than a specific PID) is the documented way to pre-authorize
/// whichever process ends up calling it next — the security-critical
/// Hello dialog itself, not an arbitrary caller.
#[allow(unsafe_code, reason = "no safe wrapper for AllowSetForegroundWindow")]
fn allow_foreground_steal() {
    // SAFETY: `AllowSetForegroundWindow` only adjusts an OS-internal
    // focus-stealing permission for the next call; it has no memory-safety
    // preconditions. A failure here is non-fatal (worst case: the prompt
    // may appear behind another window), so the result is intentionally
    // ignored.
    let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
}

fn derive_cipher(signature: &[u8]) -> Aes256Gcm {
    let key_bytes: [u8; 32] = Sha256::digest(signature).into();
    Aes256Gcm::new(&Key::<Aes256Gcm>::from(key_bytes))
}

fn bytes_to_ibuffer(bytes: &[u8]) -> windows::core::Result<IBuffer> {
    CryptographicBuffer::CreateFromByteArray(bytes)
}

fn ibuffer_to_bytes(buffer: &IBuffer) -> windows::core::Result<Vec<u8>> {
    let hex = CryptographicBuffer::EncodeToHexString(buffer)?;
    Ok(decode_hex(&hex.to_string()))
}

/// Decode a hex string produced by our own [`ibuffer_to_bytes`] round-trip
/// (via `CryptographicBuffer::EncodeToHexString`) back into raw bytes.
fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .filter_map(|i| {
            hex.get(i..i + 2)
                .and_then(|byte| u8::from_str_radix(byte, 16).ok())
        })
        .collect()
}

fn status_to_result(status: KeyCredentialStatus) -> Result<(), ProtectorError> {
    if status == KeyCredentialStatus::Success {
        Ok(())
    } else if status == KeyCredentialStatus::UserCanceled {
        Err(ProtectorError::AuthFailed)
    } else if status == KeyCredentialStatus::NotFound {
        Err(ProtectorError::Backend(
            "Windows Hello key not found".to_string(),
        ))
    } else {
        Err(ProtectorError::AuthFailed)
    }
}

fn to_backend_error(e: windows::core::Error) -> ProtectorError {
    ProtectorError::Backend(format!("Windows Hello error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_roundtrips_encode_to_hex_string_format() {
        let original = b"hello world";
        let hex_encoded: String = original.iter().map(|b| format!("{:02x}", b)).collect();
        let decoded = decode_hex(&hex_encoded);
        assert_eq!(decoded, original);
    }

    #[test]
    #[ignore = "requires real Windows Hello hardware and interactive auth prompts"]
    fn provision_wrap_unwrap_roundtrip_against_real_windows_hello() {
        let backend = WindowsHelloProtector::new();
        let key_id = "test_provision_wrap_unwrap";

        // Clean up from any previous failed run.
        let _ = backend.delete(key_id, None);

        // Single prompt: wrap auto-provisions + signs.
        let secret = MasterSecret::new(Box::new([0xABu8; 32]));
        let blob = backend
            .wrap(key_id, &secret)
            .expect("wrap should prompt and succeed");

        // Second prompt: unwrap opens + signs.
        let unwrapped = backend
            .unwrap(key_id, &blob)
            .expect("unwrap should prompt and succeed");
        assert_eq!(unwrapped.expose_secret(), secret.expose_secret());

        // Clean up.
        backend.delete(key_id, None).expect("delete should succeed");
    }
}
