//! macOS Secure Enclave `Protector` backend — Touch ID / device-passcode-gated.
//!
//! Uses the Secure Enclave's native asymmetric encryption (ECIES):
//!
//! **Wrap:**   SEP public key  → `encrypt_data(ECIES, secret)` → sealed blob.
//!             No auth required — public-key encryption is unauthenticated.
//!
//! **Unwrap:** SEP private key → `decrypt_data(ECIES, ciphertext)` → secret.
//!             Touch ID / passcode gate enforced by `SecAccessControl`.
//!
//! ## Key lifecycle
//!
//! The SEP key is created with `DataProtectionKeychain` location so it
//! survives process restarts and can be shared between the `keestart` GUI
//! and `keestart --open` login launcher. This requires the binary to be
//! codesigned with the `keychain-access-groups` entitlement and a valid
//! provisioning profile.
//!
//! When running unsigned (e.g. `cargo run`), `SecKey::new()` returns
//! `errSecMissingEntitlement (-34018)`. The backend's `capability()` method
//! probes for this and returns `Unavailable`, so the GUI shows the `Refused`
//! screen — no silent fallback or session-only mode.

use std::cell::RefCell;

use secrecy::ExposeSecret;
use security_framework::access_control::SecAccessControl;
use security_framework::item::{
    ItemClass, ItemSearchOptions, KeyClass, Location, Reference, SearchResult,
};
use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};
use security_framework_sys::access_control::{
    kSecAccessControlPrivateKeyUsage, kSecAccessControlUserPresence,
};

use crate::protector::{Backend, Protector, ProtectorError, SealedBlob};
use crate::secret::MasterSecret;

/// Error code returned by `SecKey::new()` when the process lacks the
/// `keychain-access-groups` entitlement (i.e. unsigned or signed without
/// a provisioning profile).
const ERR_MISSING_ENTITLEMENT: isize = -34018;

/// The macOS Secure Enclave `Protector` backend.
///
/// Caches the SEP key in a `RefCell` so `provision`, `wrap`, and `unwrap`
/// all operate on the same key within a single process lifetime. Not `Sync`
/// (only used on the GUI's main thread / single-threaded login binary).
///
/// Requires the process to be codesigned with the `keychain-access-groups`
/// entitlement for persistent key storage. Unsigned processes will fail
/// `capability()` with `Unavailable`.
#[derive(Debug, Default)]
pub struct MacSecureEnclaveProtector {
    key: RefCell<Option<SecKey>>,
}

impl MacSecureEnclaveProtector {
    /// Construct the backend. Stateless; safe to construct unconditionally —
    /// call [`Protector::capability`] before relying on it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Protector for MacSecureEnclaveProtector {
    fn capability(&self) -> Result<(), ProtectorError> {
        // Try to create a probe key with DataProtectionKeychain to
        // determine whether the process has the necessary entitlements.
        let name = format!("org.keestart.probe.{}", fastrand::u64(..));
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec())
            .set_size_in_bits(256)
            .set_label(&name)
            .set_token(Token::SecureEnclave)
            .set_location(Location::DataProtectionKeychain);
        match SecKey::new(&options) {
            Ok(key) => {
                let _ = key.delete();
                // DataProtectionKeychain works — fully capable.
                Ok(())
            }
            Err(e) if e.code() == ERR_MISSING_ENTITLEMENT => {
                // Missing codesigning entitlements — refuse entirely.
                Err(ProtectorError::Unavailable)
            }
            Err(e) => Err(ProtectorError::Backend(format!(
                "Secure Enclave probe failed: {e}"
            ))),
        }
    }

    fn provision(&self, key_id: &str) -> Result<(), ProtectorError> {
        let _ = delete_key(key_id);
        let new_key = create_sep_key(key_id)?;
        self.key.replace(Some(new_key));
        Ok(())
    }

    fn wrap(&self, key_id: &str, secret: &MasterSecret) -> Result<SealedBlob, ProtectorError> {
        let sep_key = self.get_or_create_cached_key(key_id)?;

        let pub_key = sep_key
            .public_key()
            .ok_or_else(|| ProtectorError::Backend("SEP key has no public key".to_string()))?;

        let ciphertext = pub_key
            .encrypt_data(
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM,
                secret.expose_secret().as_slice(),
            )
            .map_err(|e| ProtectorError::Backend(format!("ECIES encryption failed: {e}")))?;

        Ok(SealedBlob::new(Backend::MacSecureEnclave, ciphertext))
    }

    fn unwrap(&self, key_id: &str, blob: &SealedBlob) -> Result<MasterSecret, ProtectorError> {
        if blob.backend() != Backend::MacSecureEnclave {
            return Err(ProtectorError::InvalidBlob);
        }

        let sep_key = self.get_or_create_cached_key(key_id)?;

        let plaintext = sep_key
            .decrypt_data(
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM,
                blob.payload(),
            )
            .map_err(|e| classify_sep_error(e, "decryption"))?;

        let bytes: [u8; 32] = plaintext
            .try_into()
            .map_err(|_| ProtectorError::InvalidBlob)?;
        Ok(secrecy::SecretBox::new(Box::new(bytes)))
    }

    fn delete(&self, key_id: &str, _blob: Option<&SealedBlob>) -> Result<(), ProtectorError> {
        let _ = delete_key(key_id);
        self.key.take();
        Ok(())
    }

    fn display_name(&self) -> &'static str {
        "Touch ID / Passcode"
    }
    fn auth_prompt_kind(&self) -> crate::protector::AuthPromptKind {
        crate::protector::AuthPromptKind::OsProvided
    }
    fn needs_two_step_init(&self) -> bool {
        false
    }
    fn step1_label(&self) -> &'static str {
        "Create a Secure Enclave key for this device"
    }
    fn step1_tooltip(&self) -> &'static str {
        "Creates a Secure Enclave key on this device. No auth prompt — the key is created \
         silently and will trigger Touch ID / passcode only when it is used to decrypt."
    }
    fn step2_label(&self) -> &'static str {
        "Encrypt the master secret with that key"
    }
    fn step2_tooltip(&self) -> &'static str {
        "Encrypts the master secret with the Secure Enclave public key. No auth prompt — \
         public-key encryption does not require authentication."
    }
    fn threat_description(&self) -> &'static str {
        "Hardware-backed authentication via macOS Touch ID or device passcode.\n\
         Backed by the Secure Enclave — no offline brute force possible.\n\
         Anti-hammering: the Secure Enclave enforces escalating delays.\n\
         Does NOT protect against another process running as the same OS user."
    }
    fn single_step_description(&self) -> &'static str {
        "This will create a Secure Enclave key and encrypt the master secret in one step.\n\
         No auth prompt is shown during setup — Touch ID or device passcode will be\n\
         required when unlocking KeeStart later."
    }
}

// ---------------------------------------------------------------------------
// Cached-key lookup
// ---------------------------------------------------------------------------

impl MacSecureEnclaveProtector {
    /// Return the cached SEP key, or find/create one.
    fn get_or_create_cached_key(&self, key_id: &str) -> Result<SecKey, ProtectorError> {
        if let Some(key) = self.key.borrow().as_ref() {
            return Ok(key.clone());
        }
        if let Some(key) = find_key(key_id) {
            self.key.replace(Some(key.clone()));
            return Ok(key);
        }
        let new_key = create_sep_key(key_id)?;
        self.key.replace(Some(new_key.clone()));
        Ok(new_key)
    }
}

// ---------------------------------------------------------------------------
// Key creation and management helpers
// ---------------------------------------------------------------------------

/// Create a Secure Enclave key with DataProtectionKeychain persistence,
/// requiring a properly codesigned binary with keychain-access-groups
/// entitlement.
fn create_sep_key(key_id: &str) -> Result<SecKey, ProtectorError> {
    let options = make_key_options(key_id);
    match SecKey::new(&options) {
        Ok(key) => Ok(key),
        Err(e) if e.code() == ERR_MISSING_ENTITLEMENT => Err(ProtectorError::Unavailable),
        Err(e) => Err(ProtectorError::Backend(format!(
            "could not create Secure Enclave key: {e}"
        ))),
    }
}

fn make_key_options(label: &str) -> GenerateKeyOptions {
    let access = build_access_control();
    let mut options = GenerateKeyOptions::default();
    options
        .set_key_type(KeyType::ec())
        .set_size_in_bits(256)
        .set_label(label)
        .set_token(Token::SecureEnclave)
        .set_access_control(access)
        .set_location(Location::DataProtectionKeychain);
    options
}

fn build_access_control() -> SecAccessControl {
    use security_framework::access_control::ProtectionMode;

    let protection = ProtectionMode::AccessibleWhenUnlocked;
    let flags: core_foundation::base::CFOptionFlags =
        kSecAccessControlUserPresence | kSecAccessControlPrivateKeyUsage;

    SecAccessControl::create_with_protection(Some(protection), flags)
        .expect("valid access control flags")
}

fn find_key(label: &str) -> Option<SecKey> {
    let results = ItemSearchOptions::new()
        .class(ItemClass::key())
        .key_class(KeyClass::private())
        .label(label)
        .load_refs(true)
        .limit(1)
        .search()
        .ok()?;
    for result in results {
        if let SearchResult::Ref(Reference::Key(sec_key)) = result {
            return Some(sec_key);
        }
    }
    None
}

fn delete_key(label: &str) -> Result<(), ProtectorError> {
    if let Some(key) = find_key(label) {
        match key.delete() {
            Ok(()) => {}
            Err(e) if e.code() == -25300 => {}
            Err(e) => {
                return Err(ProtectorError::Backend(format!(
                    "could not delete SEP key: {e}"
                )));
            }
        }
    }
    Ok(())
}

fn classify_sep_error(e: core_foundation::error::CFError, operation: &str) -> ProtectorError {
    let desc = e.to_string();
    if desc.contains("-25293") || desc.contains("-128") || desc.contains("UserCanceled") {
        ProtectorError::AuthFailed
    } else {
        ProtectorError::Backend(format!("Secure Enclave {operation} failed: {desc}"))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Non-interactive: encrypt with public key, decrypt with private key.
    /// Uses a SEP key without UserPresence (no Touch ID prompt) to verify
    /// the full ECIES pipeline on real hardware.
    #[test]
    fn sep_ecies_pipeline_smoke_test() {
        use security_framework::access_control::ProtectionMode;

        let name = format!("org.keestart.smoke.{}", fastrand::u64(..));

        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlocked),
            kSecAccessControlPrivateKeyUsage,
        )
        .expect("access control");

        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec())
            .set_size_in_bits(256)
            .set_label(&name)
            .set_token(Token::SecureEnclave)
            .set_access_control(access);
        let sep_key = SecKey::new(&options).expect("SEP key creation");

        let pub_key = sep_key.public_key().expect("SEP public key");

        let plain = b"org.keestart.ecies-pipe.v1";

        let ciphertext = pub_key
            .encrypt_data(Algorithm::ECIESEncryptionStandardX963SHA256AESGCM, plain)
            .expect("public-key encrypt");

        let decrypted = sep_key
            .decrypt_data(
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM,
                &ciphertext,
            )
            .expect("private-key decrypt");

        assert_eq!(decrypted, plain, "ECIES encrypt/decrypt roundtrip");

        let ciphertext2 = pub_key
            .encrypt_data(Algorithm::ECIESEncryptionStandardX963SHA256AESGCM, plain)
            .expect("second encrypt");
        assert_ne!(ciphertext, ciphertext2, "ECIES is non-deterministic");

        let _ = sep_key.delete();
    }

    /// Interactive: Touch ID-gated ECIES decrypt on real SEP hardware.
    #[test]
    #[ignore = "requires real macOS Secure Enclave hardware and interactive Touch ID / passcode auth prompt"]
    fn sep_ecies_touch_id_decrypt_test() {
        use security_framework::access_control::ProtectionMode;

        let name = format!("org.keestart.touchid.{}", fastrand::u64(..));

        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlocked),
            kSecAccessControlUserPresence | kSecAccessControlPrivateKeyUsage,
        )
        .expect("access control");

        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec())
            .set_size_in_bits(256)
            .set_label(&name)
            .set_token(Token::SecureEnclave)
            .set_access_control(access);
        let sep_key = SecKey::new(&options).expect("SEP key creation");

        let pub_key = sep_key.public_key().expect("public key");
        let secret = [0xABu8; 32];

        let ciphertext = pub_key
            .encrypt_data(Algorithm::ECIESEncryptionStandardX963SHA256AESGCM, &secret)
            .expect("public-key encrypt (no prompt)");

        eprintln!("\n>>> Touch ID prompt should appear now for decryption...");

        let plaintext = sep_key
            .decrypt_data(
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM,
                &ciphertext,
            )
            .expect("private-key decrypt (touch ID)");

        assert_eq!(
            plaintext, secret,
            "ECIES encrypt/decrypt roundtrip with Touch ID gate"
        );
        eprintln!(">>> Touch ID authentication succeeded — encrypt/decrypt roundtrip verified.");

        let _ = sep_key.delete();
    }
}
