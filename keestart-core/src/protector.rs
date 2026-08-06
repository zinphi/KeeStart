//! `Protector`: the mandatory hardware-throttled secret wrapper.
//!
//! Defines the cross-platform abstraction and the on-disk sealed-blob wire
//! format; see `ARCHITECTURE.md`'s "Protection model" section for the full security
//! rationale. Concrete per-OS backends (Windows Hello / macOS Secure Enclave
//! / Linux TPM2+PIN) are real, hardware-gated work landing in a later step —
//! each needs a spike on real hardware before shipping (Phase 3 in
//! `ARCHITECTURE.md`), so none is implemented here yet. This module only provides the
//! trait, the fixed key id, and the self-describing sealed-blob format that
//! every backend will produce/consume.

use crate::secret::MasterSecret;

/// Information about the TPM's Dictionary Attack lockout state.
#[derive(Debug, Clone)]
pub struct LockoutStatus {
    /// How many wrong attempts remain before DA lockout triggers.
    pub remaining_attempts: u32,
    /// The total number of allowed attempts before lockout.
    pub max_attempts: u32,
    /// The lockout recovery time in seconds, if the chip reports it.
    pub recovery_time_secs: Option<u32>,
    /// A security warning, shown during initialization if the Lockout
    /// hierarchy was already locked by another service (see ARCHITECTURE.md).
    pub lockout_warning: Option<String>,
}

/// Fixed, deterministic per-user Protector key identifier.
///
/// Intentionally NOT derived from a hostname or machine id: the working
/// directory (and thus this key) is per-machine and non-roaming already (see
/// `workdir`), so there is nothing to disambiguate by. OS need not be stored
/// since the sealed blob is self-describing (see [`SealedBlob`]).
pub const KEY_ID: &str = "org.keestart.store";

/// Current sealed-blob wire format version.
/// v1: [version][tag][TpmsContext bytes] (context_save approach, deprecated)
/// v2: [version][tag][base_handle u32 LE] (persistent handle approach)
const BLOB_FORMAT_VERSION: u8 = 2;

/// Which hardware-backed mechanism sealed a given blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Windows Hello (`KeyCredentialManager`), TPM-backed.
    WindowsHello,
    /// macOS Secure Enclave (`SecAccessControl`).
    MacSecureEnclave,
    /// Linux TPM2 seal with an auth-value PIN (`tss-esapi`).
    TpmPin,
}

impl Backend {
    /// The backend appropriate for the OS this binary was built for.
    #[must_use]
    pub const fn for_current_os() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::WindowsHello
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacSecureEnclave
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Self::TpmPin
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::WindowsHello => 1,
            Self::MacSecureEnclave => 2,
            Self::TpmPin => 3,
        }
    }

    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::WindowsHello),
            2 => Some(Self::MacSecureEnclave),
            3 => Some(Self::TpmPin),
            _ => None,
        }
    }
}

/// Errors from provisioning, wrapping, unwrapping, or deleting a Protector key.
#[derive(Debug, thiserror::Error)]
pub enum ProtectorError {
    /// No usable hardware-backed mechanism is present (no TPM 2.0/Secure
    /// Enclave, or Hello/biometrics not enrolled). Setup must refuse rather
    /// than fall back to a software KDF.
    #[error("no usable hardware-backed authentication mechanism is available")]
    Unavailable,
    /// The auth prompt was cancelled or the wrong PIN/biometric was provided.
    #[error("hardware-backed authentication failed: wrong PIN or cancelled")]
    AuthFailed,
    /// The TPM has entered Dictionary Attack lockout. The sealed secret is
    /// NOT destroyed — authentication will work again after the lockout
    /// period expires (typically 60–600 seconds, reboot-persistent).
    #[error(
        "TPM is in Dictionary Attack lockout — wait for the lockout period to expire and try again"
    )]
    Lockout,
    /// A sealed blob was malformed, truncated, or produced by a different backend.
    #[error("sealed blob is malformed or was not produced by this backend")]
    InvalidBlob,
    /// The TPM device exists but the process does not have permission to access
    /// it. The binary needs the `cap_dac_override` capability set (or the user
    /// needs to be a member of the `tss` group).
    #[error(
        "TPM device exists but is not accessible.\n\
         Grant access by running (once after each update):\n\
         sudo setcap cap_dac_override=ep {}",
        std::env::current_exe().unwrap_or_default().display(),
    )]
    PrivilegeRequired,
    /// An underlying platform API call failed.
    #[error("Protector backend error: {0}")]
    Backend(String),
}

/// Opaque, self-describing wrapped-secret blob: backend tag + payload.
///
/// The payload's internal structure is entirely backend-defined (e.g. a TPM2
/// sealed-object public/private blob pair, or a Windows Hello signature
/// wrapping a key). `workdir` only ever handles this as raw bytes; only the
/// backend that produced a blob knows how to unwrap it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlob {
    backend: Backend,
    payload: Vec<u8>,
}

impl SealedBlob {
    /// Wrap raw backend-defined payload bytes with a backend tag.
    #[must_use]
    pub fn new(backend: Backend, payload: Vec<u8>) -> Self {
        Self { backend, payload }
    }

    /// Which backend produced this blob.
    #[must_use]
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// The backend-defined payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Serialize to the on-disk wire format: `[version][backend tag][payload]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(2 + self.payload.len());
        bytes.push(BLOB_FORMAT_VERSION);
        bytes.push(self.backend.tag());
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    /// Parse the on-disk wire format produced by [`Self::to_bytes`].
    ///
    /// # Errors
    /// Returns [`ProtectorError::InvalidBlob`] if the bytes are too short,
    /// carry an unknown format version, or an unknown backend tag.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtectorError> {
        let [version, tag, payload @ ..] = bytes else {
            return Err(ProtectorError::InvalidBlob);
        };
        if *version != BLOB_FORMAT_VERSION {
            return Err(ProtectorError::InvalidBlob);
        }
        let backend = Backend::from_tag(*tag).ok_or(ProtectorError::InvalidBlob)?;
        Ok(Self {
            backend,
            payload: payload.to_vec(),
        })
    }
}

/// What kind of user interaction the protector needs for authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPromptKind {
    /// No user input needed in the GUI — the OS handles the prompt natively
    /// (e.g. Windows Hello biometric/PIN dialog, macOS Touch ID / passcode).
    OsProvided,
    /// The GUI must show a PIN text field and pass the value via `set_pin()`
    /// before calling `provision()`, `wrap()`, or `unseal()`.
    Pin,
}

/// Decoded marker information from a primary key's authPolicy digest.
/// Currently only populated by the Linux TPM backend, but defined here
/// as part of the platform-neutral Protector API.
#[derive(Debug, Clone)]
pub struct MarkerInfo {
    /// Marker layout version (currently 1).
    pub version: u8,
    /// Flags bitmap: bit 0 = provisioned, bit 1 = sealed, bit 2 = lockout_set.
    pub flags: u8,
    /// Machine-id derived tag for detecting orphaned slots.
    pub system_tag: u32,
    /// Unix epoch seconds when the slot was provisioned.
    pub timestamp: u64,
    /// UID-derived tag for per-user slot disambiguation.
    pub user_tag: u16,
}

/// Status of a TPM persistent handle pair (base+0 = primary, base+1 = sealed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotStatus {
    /// Both handles are free.
    Empty,
    /// KeeStart slot with matching system+user tags.
    Mine,
    /// KeeStart slot but created under a different OS install (system_tag mismatch).
    OtherOS,
    /// KeeStart slot but created by a different user (user_tag mismatch).
    OtherUser,
    /// Handle occupied but not a KeeStart key (no marker in authPolicy).
    OccupiedOther,
}

/// Decoded information about a single TPM slot (pair of persistent handles).
#[derive(Debug, Clone)]
pub struct SlotInfo {
    /// The base persistent handle (primary key at base+0, sealed at base+1).
    pub base_handle: u32,
    /// Current status of the slot.
    pub status: SlotStatus,
    /// Marker metadata decoded from the primary key's authPolicy, if it's a KeeStart slot.
    pub marker: Option<MarkerInfo>,
}

/// A hardware-backed mechanism that wraps/unwraps the store's master secret,
/// gating every unwrap behind mandatory, anti-hammered user authentication.
///
/// Exactly one backend is compiled in per OS (see [`Backend::for_current_os`]).
/// There is deliberately no software-KDF/no-prompt fallback anywhere in this
/// trait's contract: if [`Self::capability`] fails, setup must refuse.
pub trait Protector {
    /// Probe whether a usable hardware-backed mechanism is present AND
    /// enrolled (e.g. TPM 2.0 present, or Windows Hello/Touch ID set up) —
    /// not just that the chip exists. Called at first GUI launch, before any
    /// Add-DB UI, so an unsupported machine is told immediately.
    ///
    /// # Errors
    /// Returns [`ProtectorError::Unavailable`] if no usable mechanism exists.
    fn capability(&self) -> Result<(), ProtectorError>;

    /// Create the device-bound key identified by `key_id` (see [`KEY_ID`]).
    ///
    /// # Errors
    /// Returns [`ProtectorError::Unavailable`] if capability was never
    /// confirmed, or [`ProtectorError::Backend`] on a platform API failure.
    fn provision(&self, key_id: &str) -> Result<(), ProtectorError>;

    /// Wrap `secret`, requiring the hardware-gated auth prompt.
    ///
    /// # Errors
    /// Returns [`ProtectorError::AuthFailed`] if auth is cancelled/fails.
    fn wrap(&self, key_id: &str, secret: &MasterSecret) -> Result<SealedBlob, ProtectorError>;

    /// Unwrap a previously-sealed blob, requiring the hardware-gated auth prompt.
    ///
    /// # Errors
    /// Returns [`ProtectorError::AuthFailed`] if auth is cancelled/fails, or
    /// [`ProtectorError::InvalidBlob`] if `blob` was sealed by a different backend.
    fn unwrap(&self, key_id: &str, blob: &SealedBlob) -> Result<MasterSecret, ProtectorError>;

    /// Deprovision (delete) the device-bound key, e.g. as part of "Reset all".
    ///
    /// `blob` is the sealed blob from disk (if available). Backends that need
    /// additional context to locate their key (e.g. Linux TPM reads the base
    /// handle from the blob payload) use it; others ignore it and rely on
    /// `key_id` alone.
    ///
    /// # Errors
    /// Returns [`ProtectorError::Backend`] on a platform API failure.
    fn delete(&self, key_id: &str, blob: Option<&SealedBlob>) -> Result<(), ProtectorError>;

    /// Set a PIN for the next auth-gated operation (Linux TPM2+PIN only).
    ///
    /// On platforms where the auth prompt is handled internally by the OS
    /// (Windows Hello, macOS Touch ID / passcode), this is a no-op. On
    /// Linux, the PIN collected from the user (via terminal or GUI) is
    /// handed to the backend here before `provision`, `wrap`, or `unwrap`.
    fn set_pin(&self, _pin: secrecy::SecretString) {
        // Default: no-op for backends that handle auth internally.
    }

    /// Query the TPM's Dictionary Attack lockout status (Linux TPM2+PIN only).
    ///
    /// Returns `None` on other platforms or if the TPM is unreachable.
    fn lockout_status(&self) -> Option<LockoutStatus> {
        None
    }

    /// Human-readable name for this protector backend (e.g. "TPM 2.0 + PIN").
    fn display_name(&self) -> &'static str;

    /// What kind of auth prompt this backend requires.
    fn auth_prompt_kind(&self) -> AuthPromptKind;

    /// Whether initialization needs two separate steps (provision then wrap).
    ///
    /// Returns `true` for Windows Hello (two auth prompts), `false` for
    /// macOS (no prompt) and Linux TPM (same PIN reused).
    fn needs_two_step_init(&self) -> bool;

    /// Label for the first setup step (or the single step on platforms
    /// where `needs_two_step_init()` is false).
    fn step1_label(&self) -> &'static str;

    /// Tooltip for the first setup step.
    fn step1_tooltip(&self) -> &'static str;

    /// Label for the second setup step (or the single-step explanation).
    fn step2_label(&self) -> &'static str;

    /// Tooltip for the second setup step (or the single-step explanation).
    fn step2_tooltip(&self) -> &'static str;

    /// Detailed security explanation describing the hardware binding,
    /// brute-force resistance, and anti-hammering mechanism.
    fn threat_description(&self) -> &'static str;

    /// Description shown during single-step initialization explaining
    /// what will happen when the user clicks the setup button.
    fn single_step_description(&self) -> &'static str;

    /// Whether this backend supports slot management (TPM Manager UI).
    /// Only Linux TPM returns `true`.
    fn slot_management_capable(&self) -> bool {
        false
    }

    /// Scan all available TPM persistent handle pairs and return their status.
    /// Returns an empty vector for non-TPM backends.
    fn scan_slots(&self) -> Result<Vec<SlotInfo>, ProtectorError> {
        Ok(vec![])
    }

    /// Set a preferred slot base handle for the next `provision()` call.
    /// If set, `provision()` uses this handle instead of auto-scanning.
    fn set_preferred_slot(&self, _base_handle: u32) {}

    /// Delete a specific slot by evicting base+0 and base+1.
    fn delete_slot(&self, _base_handle: u32) -> Result<(), ProtectorError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_blob_roundtrips_through_wire_format() {
        let blob = SealedBlob::new(Backend::TpmPin, vec![1, 2, 3, 4, 5]);
        let bytes = blob.to_bytes();
        let parsed = SealedBlob::from_bytes(&bytes).expect("parse");
        assert_eq!(parsed, blob);
        assert_eq!(parsed.backend(), Backend::TpmPin);
        assert_eq!(parsed.payload(), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn empty_payload_roundtrips() {
        let blob = SealedBlob::new(Backend::WindowsHello, Vec::new());
        let parsed = SealedBlob::from_bytes(&blob.to_bytes()).expect("parse");
        assert_eq!(parsed, blob);
    }

    #[test]
    fn rejects_too_short_bytes() {
        assert!(matches!(
            SealedBlob::from_bytes(&[BLOB_FORMAT_VERSION]),
            Err(ProtectorError::InvalidBlob)
        ));
        assert!(matches!(
            SealedBlob::from_bytes(&[]),
            Err(ProtectorError::InvalidBlob)
        ));
    }

    #[test]
    fn rejects_unknown_version_and_backend_tag() {
        assert!(matches!(
            SealedBlob::from_bytes(&[BLOB_FORMAT_VERSION + 1, Backend::TpmPin.tag(), 0xAA]),
            Err(ProtectorError::InvalidBlob)
        ));
        assert!(matches!(
            SealedBlob::from_bytes(&[BLOB_FORMAT_VERSION, 0xFF, 0xAA]),
            Err(ProtectorError::InvalidBlob)
        ));
    }

    #[test]
    fn current_os_backend_is_one_of_the_three() {
        let backend = Backend::for_current_os();
        assert!(matches!(
            backend,
            Backend::WindowsHello | Backend::MacSecureEnclave | Backend::TpmPin
        ));
    }

    /// A software-only, non-hardware-throttled `Protector`, used ONLY to
    /// verify the trait's contract shape end-to-end. Never shipped: real
    /// backends (Phase 3) are the only ones compiled into release binaries.
    struct FakeProtector {
        provisioned: std::cell::RefCell<bool>,
    }

    impl Protector for FakeProtector {
        fn capability(&self) -> Result<(), ProtectorError> {
            Ok(())
        }

        fn provision(&self, _key_id: &str) -> Result<(), ProtectorError> {
            *self.provisioned.borrow_mut() = true;
            Ok(())
        }

        fn wrap(&self, _key_id: &str, secret: &MasterSecret) -> Result<SealedBlob, ProtectorError> {
            if !*self.provisioned.borrow() {
                return Err(ProtectorError::Backend("not provisioned".to_string()));
            }
            use secrecy::ExposeSecret;
            Ok(SealedBlob::new(
                Backend::TpmPin,
                secret.expose_secret().to_vec(),
            ))
        }

        fn unwrap(&self, _key_id: &str, blob: &SealedBlob) -> Result<MasterSecret, ProtectorError> {
            if blob.backend() != Backend::TpmPin {
                return Err(ProtectorError::InvalidBlob);
            }
            let bytes: [u8; 32] = blob
                .payload()
                .try_into()
                .map_err(|_| ProtectorError::InvalidBlob)?;
            Ok(secrecy::SecretBox::new(Box::new(bytes)))
        }

        fn delete(&self, _key_id: &str, _blob: Option<&SealedBlob>) -> Result<(), ProtectorError> {
            *self.provisioned.borrow_mut() = false;
            Ok(())
        }

        fn display_name(&self) -> &'static str {
            "Fake Protector"
        }
        fn auth_prompt_kind(&self) -> AuthPromptKind {
            AuthPromptKind::Pin
        }
        fn needs_two_step_init(&self) -> bool {
            false
        }
        fn step1_label(&self) -> &'static str {
            "Create a test key"
        }
        fn step1_tooltip(&self) -> &'static str {
            "Creates a test key"
        }
        fn step2_label(&self) -> &'static str {
            "Seal the master secret"
        }
        fn step2_tooltip(&self) -> &'static str {
            "Seals the master secret"
        }
        fn threat_description(&self) -> &'static str {
            "Software-only test protector."
        }
        fn single_step_description(&self) -> &'static str {
            "Sets up software protection in one step."
        }
    }

    #[test]
    fn fake_protector_wrap_unwrap_roundtrip() {
        use secrecy::ExposeSecret;

        let protector = FakeProtector {
            provisioned: std::cell::RefCell::new(false),
        };
        let secret = crate::pwgen::generate_master_secret().expect("generate secret");

        // Wrapping before provisioning fails closed.
        assert!(protector.wrap(KEY_ID, &secret).is_err());

        protector.provision(KEY_ID).expect("provision");
        let blob = protector.wrap(KEY_ID, &secret).expect("wrap");
        let round_tripped = protector.unwrap(KEY_ID, &blob).expect("unwrap");
        assert_eq!(round_tripped.expose_secret(), secret.expose_secret());

        protector.delete(KEY_ID, None).expect("delete");
        assert!(protector.wrap(KEY_ID, &secret).is_err());
    }
}
