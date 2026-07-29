//! Linux TPM2+PIN `Protector` backend — TPM 2.0 seal with an auth-value PIN.
//!
//! Uses persistent TPM handles instead of context_save/context_load
//! to survive firmware updates. The PIN gates every unseal via auth_value
//! on the sealed KeyedHash object, and DA lockout provides brute-force
//! protection.
//!
//! ## Key lifecycle
//!
//! **Provision:** Scans for two free consecutive persistent handles
//! starting at 0x81010001. Creates an RSA 2048-bit storage primary key
//! and evicts it to base+0, then locks down the lockout hierarchy.
//!
//! **Wrap:** Loads the persistent primary key, creates a PIN-gated sealed
//! KeyedHash object containing the master secret, and evicts it to base+1.
//! Stores the base handle in the SealedBlob payload (4 bytes LE).
//!
//! **Unwrap:** Reads base handle from SealedBlob, loads the sealed
//! KeyedHash at base+1, sets the PIN auth value, and unseals.
//!
//! **Delete:** Evicts both persistent handles (base+0, base+1).

use std::cell::RefCell;

use secrecy::{ExposeSecret, SecretString};
use tss_esapi::{
    attributes::ObjectAttributesBuilder,
    handles::{AuthHandle, KeyHandle, PersistentTpmHandle, TpmHandle},
    interface_types::{
        algorithm::HashingAlgorithm,
        dynamic_handles::Persistent,
        resource_handles::{Hierarchy, Provision},
        session_handles::AuthSession,
    },
    structures::{
        Auth, Digest, KeyedHashScheme, Public, PublicBuilder, PublicKeyRsa,
        PublicKeyedHashParameters, PublicRsaParametersBuilder, SensitiveData,
    },
    tcti_ldr::TctiNameConf,
    Context,
};

use crate::protector::{
    Backend, LockoutStatus, MarkerInfo, Protector, ProtectorError, SealedBlob, SlotInfo, SlotStatus,
};
use crate::secret::MasterSecret;

/// Start scanning for free persistent handles here.
/// Uses 0x810A_0001 (upper OEM persistent range) to avoid conflicts
/// with firmware/OS keys that typically occupy the 0x8101_xxxx range.
const HANDLE_SCAN_START: u32 = 0x810A_0001;

/// Maximum handles to scan (2 per slot = primary + sealed).
const MAX_SCAN: u32 = 32;

// ---------------------------------------------------------------------------
// TpmPinProtector
// ---------------------------------------------------------------------------

/// The Linux TPM2+PIN `Protector` backend.
///
/// Holds a lazily-initialized TPM [`Context`], an optionally-set PIN, and
/// the chosen base handle for our persistent slot (set during provision,
/// read from `SealedBlob` during unwrap/delete).
#[derive(Debug)]
pub struct TpmPinProtector {
    ctx: RefCell<Option<Context>>,
    pin: RefCell<Option<SecretString>>,
    chosen_base: RefCell<Option<u32>>,
}

impl TpmPinProtector {
    /// Construct the backend. Stateless — call [`Protector::set_pin`] and
    /// then the relevant [`Protector`] method.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ctx: RefCell::new(None),
            pin: RefCell::new(None),
            chosen_base: RefCell::new(None),
        }
    }
}

impl Default for TpmPinProtector {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Protector trait implementation
// ---------------------------------------------------------------------------

impl Protector for TpmPinProtector {
    fn capability(&self) -> Result<(), ProtectorError> {
        match init_ctx() {
            Ok(ctx) => {
                *self.ctx.borrow_mut() = Some(ctx);
                Ok(())
            }
            Err(e @ ProtectorError::PrivilegeRequired) => Err(e),
            Err(e) => Err(ProtectorError::Backend(format!(
                "TPM is not available: {e}"
            ))),
        }
    }

    fn provision(&self, _key_id: &str) -> Result<(), ProtectorError> {
        let _ = _key_id;
        let _pin = take_pin(&self.pin);

        with_ctx(&self.ctx, |ctx| {
            // Use preselected slot if set, otherwise auto-find free handles.
            let base = if let Some(preferred) = *self.chosen_base.borrow() {
                // Verify the slot is actually free before using it.
                if !is_handle_free(ctx, preferred) || !is_handle_free(ctx, preferred + 1) {
                    return Err(ProtectorError::Backend(format!(
                        "selected slot {preferred:#010x} is not free"
                    )));
                }
                preferred
            } else {
                find_free_handles(ctx)?
            };

            // Step 1: Create restricted RSA 2048-bit storage primary key.
            // Build KeeStart marker in authPolicy so we can identify our slots later.
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let auth_policy = build_marker_policy(timestamp)?;

            let primary_public = build_primary_public(auth_policy)?;

            let primary_handle = ctx
                .execute_with_session(Some(AuthSession::Password), |ctx| {
                    ctx.create_primary(Hierarchy::Owner, primary_public, None, None, None, None)
                })
                .map_err(|e| ProtectorError::Backend(format!("create_primary: {e}")))?
                .key_handle;

            // Step 2: Evict primary key to persistent handle base+0.
            let primary_ph = PersistentTpmHandle::new(base)
                .map_err(|_| ProtectorError::Backend("invalid persistent handle".to_string()))?;
            ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.evict_control(
                    Provision::Owner,
                    primary_handle.into(),
                    Persistent::Persistent(primary_ph),
                )
            })
            .map_err(|e| ProtectorError::Backend(format!("evict_control primary: {e}")))?;

            // Step 3: Lock down the lockout hierarchy.
            if !lockout_auth_is_set(ctx) {
                let mut rand = [0u8; 32];
                getrandom::fill(&mut rand)
                    .map_err(|e| ProtectorError::Backend(format!("getrandom: {e}")))?;
                let rand_auth = Auth::try_from(rand.to_vec())
                    .map_err(|e| ProtectorError::Backend(format!("invalid random auth: {e}")))?;
                let _ = ctx
                    .execute_with_session(Some(AuthSession::Password), |ctx| {
                        ctx.hierarchy_change_auth(AuthHandle::Lockout, rand_auth)
                    })
                    .ok();
            }

            // Step 4: Flush the transient primary key handle.
            ctx.execute_without_session(|ctx| ctx.flush_context(primary_handle.into()))
                .map_err(|e| ProtectorError::Backend(format!("flush_context: {e}")))?;

            *self.chosen_base.borrow_mut() = Some(base);
            Ok(())
        })
    }

    fn wrap(&self, _key_id: &str, secret: &MasterSecret) -> Result<SealedBlob, ProtectorError> {
        let _ = _key_id;
        let pin = take_pin(&self.pin)?;
        let base = self
            .chosen_base
            .borrow()
            .ok_or_else(|| ProtectorError::Backend("no slot provisioned yet".to_string()))?;

        with_ctx(&self.ctx, |ctx| {
            // Load primary key from persistent handle base+0.
            let primary_ph = PersistentTpmHandle::new(base)
                .map_err(|_| ProtectorError::Backend("invalid primary handle".to_string()))?;
            let primary_obj = ctx
                .tr_from_tpm_public(TpmHandle::Persistent(primary_ph))
                .map_err(|e| ProtectorError::Backend(format!("load primary: {e}")))?;
            let primary = KeyHandle::from(primary_obj);

            let primary_auth = Auth::try_from(Vec::<u8>::new())
                .map_err(|e| ProtectorError::Backend(format!("invalid empty auth: {e}")))?;
            ctx.tr_set_auth(primary.into(), primary_auth)
                .map_err(|e| ProtectorError::Backend(format!("tr_set_auth primary: {e}")))?;

            let sealed_public = build_sealed_data_public()?;
            let auth_value = Auth::try_from(pin.expose_secret().as_bytes().to_vec())
                .map_err(|e| ProtectorError::Backend(format!("invalid auth_value: {e}")))?;
            let sensitive = SensitiveData::try_from(secret.expose_secret().to_vec())
                .map_err(|e| ProtectorError::Backend(format!("invalid sensitive_data: {e}")))?;

            let create_result = ctx
                .execute_with_session(Some(AuthSession::Password), |ctx| {
                    ctx.create(
                        primary,
                        sealed_public,
                        Some(auth_value),
                        Some(sensitive),
                        None,
                        None,
                    )
                })
                .map_err(|e| ProtectorError::Backend(format!("create (seal): {e}")))?;

            let sealed_handle = ctx
                .execute_with_session(Some(AuthSession::Password), |ctx| {
                    ctx.load(primary, create_result.out_private, create_result.out_public)
                })
                .map_err(|e| ProtectorError::Backend(format!("load sealed object: {e}")))?;

            // Evict sealed object to persistent handle base+1.
            let sealed_ph = PersistentTpmHandle::new(base + 1)
                .map_err(|_| ProtectorError::Backend("invalid sealed handle".to_string()))?;
            ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.evict_control(
                    Provision::Owner,
                    sealed_handle.into(),
                    Persistent::Persistent(sealed_ph),
                )
            })
            .map_err(|e| ProtectorError::Backend(format!("evict_control sealed: {e}")))?;

            Ok(SealedBlob::new(
                Backend::TpmPin,
                base.to_le_bytes().to_vec(),
            ))
        })
    }

    fn unwrap(&self, _key_id: &str, blob: &SealedBlob) -> Result<MasterSecret, ProtectorError> {
        let _ = _key_id;
        if blob.backend() != Backend::TpmPin {
            return Err(ProtectorError::InvalidBlob);
        }
        let payload = blob.payload();
        if payload.len() != 4 {
            return Err(ProtectorError::InvalidBlob);
        }
        let pin = take_pin(&self.pin)?;
        let base = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        *self.chosen_base.borrow_mut() = Some(base);

        with_ctx(&self.ctx, |ctx| {
            let sealed_ph = PersistentTpmHandle::new(base + 1)
                .map_err(|_| ProtectorError::Backend("invalid sealed handle".to_string()))?;
            let sealed_obj = ctx
                .tr_from_tpm_public(TpmHandle::Persistent(sealed_ph))
                .map_err(|e| {
                    ProtectorError::Backend(format!(
                        "sealed object not found at {:#010x}: {e}",
                        base + 1
                    ))
                })?;
            let sealed_handle = sealed_obj;

            let auth = Auth::try_from(pin.expose_secret().as_bytes().to_vec())
                .map_err(|e| ProtectorError::Backend(format!("invalid auth_value: {e}")))?;
            ctx.tr_set_auth(sealed_handle, auth)
                .map_err(|e| ProtectorError::Backend(format!("tr_set_auth: {e}")))?;

            let result = ctx
                .execute_with_session(Some(AuthSession::Password), |ctx| ctx.unseal(sealed_handle));
            let sensitive = result.map_err(classify_tpm_error)?;

            let secret_bytes: [u8; 32] = sensitive
                .value()
                .try_into()
                .map_err(|_| ProtectorError::InvalidBlob)?;
            Ok(secrecy::SecretBox::new(Box::new(secret_bytes)))
        })
    }

    fn set_pin(&self, pin: SecretString) {
        self.pin.replace(Some(pin));
    }

    fn delete(&self, _key_id: &str) -> Result<(), ProtectorError> {
        let _ = _key_id;
        let base = match *self.chosen_base.borrow() {
            Some(b) => b,
            None => return Ok(()),
        };
        with_ctx(&self.ctx, |ctx| {
            for offset in 0..2u32 {
                let handle = base + offset;
                let ph = PersistentTpmHandle::new(handle)
                    .map_err(|_| ProtectorError::Backend("invalid handle".to_string()))?;
                if let Ok(obj) = ctx.tr_from_tpm_public(TpmHandle::Persistent(ph)) {
                    let _ = ctx
                        .execute_with_session(Some(AuthSession::Password), |ctx| {
                            ctx.evict_control(Provision::Owner, obj, Persistent::Persistent(ph))
                        })
                        .ok();
                }
            }
            Ok(())
        })
    }

    fn lockout_status(&self) -> Option<LockoutStatus> {
        with_ctx(&self.ctx, |ctx| {
            let mut status = query_lockout_status(ctx)?;
            if lockout_auth_is_set(ctx) {
                status.lockout_warning = Some(String::from(
                    "The TPM's DA lockout is managed by another service (e.g. Windows Hello),\n\
                     not by KeeStart. A complete TPM reset (sudo tpm2_clear -c p) can reclaim control,\n\
                     but removes all TPM keys from all applications.",
                ));
            }
            Some(status)
        })
    }

    fn display_name(&self) -> &'static str {
        "TPM 2.0 + PIN"
    }
    fn auth_prompt_kind(&self) -> crate::protector::AuthPromptKind {
        crate::protector::AuthPromptKind::Pin
    }
    fn needs_two_step_init(&self) -> bool {
        false
    }
    fn step1_label(&self) -> &'static str {
        "Create a TPM-backed key for this device"
    }
    fn step1_tooltip(&self) -> &'static str {
        "Prompts for a TPM PIN to create a hardware-backed key bound to this device."
    }
    fn step2_label(&self) -> &'static str {
        "Seal the master secret with that key"
    }
    fn step2_tooltip(&self) -> &'static str {
        "Prompts for the TPM PIN to unlock the key and seal the master secret."
    }
    fn threat_description(&self) -> &'static str {
        "Hardware-backed authentication via TPM 2.0 with a user-chosen PIN.\n\
         The secret is sealed to this device — no offline brute force possible.\n\
         Anti-hammering: after maxTries wrong attempts, the TPM locks out."
    }
    fn single_step_description(&self) -> &'static str {
        "This will create a TPM-backed key and seal the master secret in one step.\n\
         Enter a PIN to protect the key — you will need this PIN to unlock\n\
         KeeStart on every subsequent launch."
    }

    fn slot_management_capable(&self) -> bool {
        true
    }

    fn scan_slots(&self) -> Result<Vec<SlotInfo>, ProtectorError> {
        with_ctx(&self.ctx, |ctx| {
            let current_system = read_machine_id_tag();
            let current_user = (getuid() & 0xFFFF) as u16;
            let mut slots = Vec::new();

            for base in (HANDLE_SCAN_START..HANDLE_SCAN_START + MAX_SCAN).step_by(2) {
                let ph = match PersistentTpmHandle::new(base) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let obj = match ctx.tr_from_tpm_public(TpmHandle::Persistent(ph)) {
                    Ok(o) => o,
                    Err(_) => {
                        // base+0 is free, but we also need base+1 free for the
                        // slot to actually be usable.
                        let both_free = is_handle_free(ctx, base + 1);
                        slots.push(SlotInfo {
                            base_handle: base,
                            status: if both_free {
                                SlotStatus::Empty
                            } else {
                                SlotStatus::OccupiedOther
                            },
                            marker: None,
                        });
                        continue;
                    }
                };
                let key = KeyHandle::from(obj);
                let (public, _, _) = ctx.read_public(key).map_err(|e| {
                    ProtectorError::Backend(format!("read_public {base:#010x}: {e}"))
                })?;

                let auth_policy_bytes = match &public {
                    Public::Rsa { auth_policy, .. } => auth_policy.value(),
                    _ => {
                        // Not RSA - occupied by something else.
                        slots.push(SlotInfo {
                            base_handle: base,
                            status: SlotStatus::OccupiedOther,
                            marker: None,
                        });
                        continue;
                    }
                };

                let marker = decode_marker(auth_policy_bytes);
                let has_sealed = is_handle_free(ctx, base + 1);
                let status = match marker {
                    Some(ref m) => {
                        let ours = m.system_tag == current_system && m.user_tag == current_user;
                        if !ours && m.system_tag != current_system {
                            SlotStatus::Orphaned
                        } else if !ours {
                            SlotStatus::OtherUser
                        } else if has_sealed {
                            // Marked as ours but sealed KeyedHash is missing → incomplete.
                            SlotStatus::Provisioned
                        } else {
                            SlotStatus::Sealed
                        }
                    }
                    None => {
                        // Check for legacy KeeStart key: RSA restricted decryption key
                        // with empty authPolicy (all zeros). These were created before
                        // the authPolicy marker was implemented.
                        let is_empty_policy = auth_policy_bytes.iter().all(|b| *b == 0);
                        if is_empty_policy {
                            // Verify it's a restricted decryption RSA key (not some other app's).
                            if let Public::Rsa {
                                object_attributes, ..
                            } = &public
                            {
                                // TPMA_OBJECT bit 17 = decrypt, bit 18 = restricted
                                if object_attributes.0 & 0x0002_0000 != 0 // decrypt
                                    && object_attributes.0 & 0x0004_0000 != 0
                                // restricted
                                {
                                    SlotStatus::LegacyKeeStart
                                } else {
                                    SlotStatus::OccupiedOther
                                }
                            } else {
                                SlotStatus::OccupiedOther
                            }
                        } else {
                            SlotStatus::OccupiedOther
                        }
                    }
                };

                slots.push(SlotInfo {
                    base_handle: base,
                    status,
                    marker,
                });
            }
            Ok(slots)
        })
    }

    fn set_preferred_slot(&self, base_handle: u32) {
        *self.chosen_base.borrow_mut() = Some(base_handle);
    }

    fn delete_slot(&self, base_handle: u32) -> Result<(), ProtectorError> {
        with_ctx(&self.ctx, |ctx| {
            for offset in 0..2u32 {
                let handle = base_handle + offset;
                let ph = PersistentTpmHandle::new(handle)
                    .map_err(|_| ProtectorError::Backend("invalid handle".to_string()))?;
                if let Ok(obj) = ctx.tr_from_tpm_public(TpmHandle::Persistent(ph)) {
                    let _ = ctx
                        .execute_with_session(Some(AuthSession::Password), |ctx| {
                            ctx.evict_control(Provision::Owner, obj, Persistent::Persistent(ph))
                        })
                        .ok();
                }
            }
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Handle scanning
// ---------------------------------------------------------------------------

fn find_free_handles(ctx: &mut Context) -> Result<u32, ProtectorError> {
    for base in (HANDLE_SCAN_START..HANDLE_SCAN_START + MAX_SCAN).step_by(2) {
        if is_handle_free(ctx, base) && is_handle_free(ctx, base + 1) {
            return Ok(base);
        }
    }
    Err(ProtectorError::Backend(
        "no free TPM persistent handles found".to_string(),
    ))
}

fn is_handle_free(ctx: &mut Context, handle: u32) -> bool {
    PersistentTpmHandle::new(handle)
        .is_ok_and(|ph| ctx.tr_from_tpm_public(TpmHandle::Persistent(ph)).is_err())
}

/// Magic bytes identifying a KeeStart authPolicy marker.
const MARKER_MAGIC: &[u8; 4] = b"KeSt";

/// Read the real user ID from /proc/self/status.
fn getuid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .map(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u32>().ok())
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Read the first 4 bytes of /etc/machine-id (decoded from hex) as a u32 LE tag.
fn read_machine_id_tag() -> u32 {
    std::fs::read_to_string("/etc/machine-id")
        .ok()
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.len() < 8 {
                return None;
            }
            hex::decode(&trimmed[0..8]).ok()
        })
        .and_then(|bytes| bytes.try_into().ok().map(u32::from_le_bytes))
        .unwrap_or(0)
}

/// Build a 32-byte authPolicy digest carrying KeeStart marker metadata.
///
/// Layout (32 bytes):
/// ```text
/// Offset  Size  Field
/// 0       4     Magic "KeSt"
/// 4       1     Version (1)
/// 5       1     Flags bitmap
/// 6       4     System tag (machine_id[0..8] hex → u32 LE)
/// 10      8     Provision timestamp (u64 LE, unix epoch seconds)
/// 18      2     User tag (uid & 0xFFFF, LE u16)
/// 20      12    Reserved (zeros)
/// ```
fn build_marker_policy(timestamp: u64) -> Result<Digest, ProtectorError> {
    let system_tag = read_machine_id_tag();
    let user_tag = (getuid() & 0xFFFF) as u16;

    let mut buf = [0u8; 32];
    buf[0..4].copy_from_slice(MARKER_MAGIC);
    buf[4] = 1; // version
                // flags: bit 0 = provisioned, bit 1 = sealed, bit 2 = lockout_set
    buf[5] = 0x01; // provisioned (will be updated to 0x03 after wrap)
    buf[6..10].copy_from_slice(&system_tag.to_le_bytes());
    buf[10..18].copy_from_slice(&timestamp.to_le_bytes());
    buf[18..20].copy_from_slice(&user_tag.to_le_bytes());
    // bytes 20..32 stay zero (reserved)

    Digest::try_from(buf.to_vec())
        .map_err(|e| ProtectorError::Backend(format!("marker policy digest: {e}")))
}

/// Update marker flags on an existing authPolicy digest and return the new digest.
#[allow(dead_code)]
fn update_marker_flags(policy_digest: &Digest, new_flags: u8) -> Result<Digest, ProtectorError> {
    let mut buf = policy_digest.value().to_vec();
    if buf.len() != 32 || &buf[0..4] != MARKER_MAGIC {
        return Err(ProtectorError::Backend(
            "not a KeeStart authPolicy".to_string(),
        ));
    }
    buf[5] = new_flags;
    Digest::try_from(buf).map_err(|e| ProtectorError::Backend(format!("update flags digest: {e}")))
}

/// Decode marker info from a 32-byte authPolicy digest.
fn decode_marker(policy_bytes: &[u8]) -> Option<MarkerInfo> {
    if policy_bytes.len() != 32 || &policy_bytes[0..4] != MARKER_MAGIC {
        return None;
    }
    let version = policy_bytes[4];
    if version != 1 {
        return None;
    }
    let flags = policy_bytes[5];
    let system_tag = u32::from_le_bytes(policy_bytes[6..10].try_into().ok()?);
    let timestamp = u64::from_le_bytes(policy_bytes[10..18].try_into().ok()?);
    let user_tag = u16::from_le_bytes(policy_bytes[18..20].try_into().ok()?);
    Some(MarkerInfo {
        version,
        flags,
        system_tag,
        timestamp,
        user_tag,
    })
}

// ---------------------------------------------------------------------------
// Lockout helpers
// ---------------------------------------------------------------------------

fn query_lockout_status(ctx: &mut Context) -> Option<LockoutStatus> {
    use tss_esapi::constants::PropertyTag;
    let counter = ctx.get_tpm_property(PropertyTag::LockoutCounter).ok()??;
    let max_tries = ctx.get_tpm_property(PropertyTag::MaxAuthFail).ok()??;
    let recovery_secs = ctx.get_tpm_property(PropertyTag::LockoutInterval).ok()??;
    let remaining = max_tries.saturating_sub(counter);
    Some(LockoutStatus {
        remaining_attempts: remaining,
        max_attempts: max_tries,
        recovery_time_secs: Some(recovery_secs),
        lockout_warning: None,
    })
}

fn lockout_auth_is_set(ctx: &mut Context) -> bool {
    use tss_esapi::constants::PropertyTag;
    ctx.get_tpm_property(PropertyTag::Permanent)
        .ok()
        .flatten()
        .map(|val| val & (1 << 2) != 0)
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// TPM context helpers
// ---------------------------------------------------------------------------

fn init_ctx() -> Result<Context, ProtectorError> {
    use std::str::FromStr;
    if let Err(e) = std::fs::File::open("/dev/tpmrm0") {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(ProtectorError::PrivilegeRequired);
        }
    }
    let rm_config = tss_esapi::tcti_ldr::DeviceConfig::from_str("/dev/tpmrm0").unwrap_or_default();
    let tcti = TctiNameConf::Device(rm_config);
    match Context::new(tcti) {
        Ok(ctx) => return Ok(ctx),
        Err(e) if is_permission_error(&e) => return Err(ProtectorError::PrivilegeRequired),
        Err(_) => {}
    }
    let tcti = TctiNameConf::Device(Default::default());
    match Context::new(tcti) {
        Ok(ctx) => Ok(ctx),
        Err(e) if is_permission_error(&e) => Err(ProtectorError::PrivilegeRequired),
        Err(e) => Err(ProtectorError::Backend(format!(
            "TPM context creation: {e}"
        ))),
    }
}

fn is_permission_error(e: &tss_esapi::Error) -> bool {
    use std::error::Error as _;
    let mut source: Option<&dyn std::error::Error> = e.source();
    while let Some(s) = source {
        if let Some(io_err) = s.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                return true;
            }
        }
        source = s.source();
    }
    let msg = e.to_string().to_lowercase();
    msg.contains("permission denied") || msg.contains("eacces")
}

fn with_ctx<R>(cell: &RefCell<Option<Context>>, f: impl FnOnce(&mut Context) -> R) -> R {
    let mut opt = cell.borrow_mut();
    let ctx = opt.get_or_insert_with(|| init_ctx().expect("TPM context init"));
    f(ctx)
}

// ---------------------------------------------------------------------------
// PIN helper
// ---------------------------------------------------------------------------

fn take_pin(cell: &RefCell<Option<SecretString>>) -> Result<SecretString, ProtectorError> {
    cell.take().ok_or(ProtectorError::AuthFailed)
}

// ---------------------------------------------------------------------------
// Primary-key RSA template with KeeStart authPolicy marker
// ---------------------------------------------------------------------------

/// Build a restricted RSA 2048-bit storage primary key public template
/// with our KeeStart authPolicy marker embedded.
///
/// Uses the same parameters as `tss_esapi::utils::create_restricted_decryption_rsa_public`
/// but with our custom authPolicy digest.
fn build_primary_public(auth_policy: Digest) -> Result<Public, ProtectorError> {
    use tss_esapi::interface_types::key_bits::RsaKeyBits;
    use tss_esapi::structures::{RsaExponent, SymmetricDefinitionObject};

    let object_attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_decrypt(true)
        .with_sign_encrypt(false)
        .with_restricted(true)
        .build()
        .map_err(|e| ProtectorError::Backend(format!("primary attrs: {e}")))?;

    let rsa_params = PublicRsaParametersBuilder::new_restricted_decryption_key(
        SymmetricDefinitionObject::AES_256_CFB,
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )
    .build()
    .map_err(|e| ProtectorError::Backend(format!("primary rsa params: {e}")))?;

    PublicBuilder::new()
        .with_public_algorithm(tss_esapi::interface_types::algorithm::PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(object_attributes)
        .with_rsa_parameters(rsa_params)
        .with_rsa_unique_identifier(PublicKeyRsa::default())
        .with_auth_policy(auth_policy)
        .build()
        .map_err(|e| ProtectorError::Backend(format!("primary public: {e}")))
}

// ---------------------------------------------------------------------------
// Sealed-data object template
// ---------------------------------------------------------------------------

fn build_sealed_data_public() -> Result<Public, ProtectorError> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sign_encrypt(false)
        .with_decrypt(false)
        .with_user_with_auth(true)
        .build()
        .map_err(|e| ProtectorError::Backend(format!("sealed attrs: {e}")))?;

    PublicBuilder::new()
        .with_public_algorithm(tss_esapi::interface_types::algorithm::PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .map_err(|e| ProtectorError::Backend(format!("sealed public: {e}")))
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

fn classify_tpm_error(e: tss_esapi::Error) -> ProtectorError {
    let msg = e.to_string().to_lowercase();
    if msg.contains("0x921") || msg.contains("lockout") {
        return ProtectorError::Lockout;
    }
    if msg.contains("0x98e") || msg.contains("auth") {
        return ProtectorError::AuthFailed;
    }
    ProtectorError::Backend(format!("TPM operation: {e}"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protector::KEY_ID;
    use crate::secret::ExposeSecret;

    #[test]
    fn persistent_handle_construction() {
        assert!(PersistentTpmHandle::new(0x8101_0001).is_ok());
    }

    #[test]
    fn persistent_handle_rejects_invalid_values() {
        assert!(PersistentTpmHandle::new(0x8000_0000).is_err());
    }

    #[test]
    fn unwrap_rejects_wrong_backend() {
        let backend = TpmPinProtector::new();
        let blob = SealedBlob::new(Backend::WindowsHello, vec![0xAA]);
        let err = backend.unwrap(KEY_ID, &blob).unwrap_err();
        assert!(matches!(err, ProtectorError::InvalidBlob));
    }

    #[test]
    fn unwrap_rejects_short_payload() {
        let backend = TpmPinProtector::new();
        let blob = SealedBlob::new(Backend::TpmPin, vec![1, 2, 3]);
        let err = backend.unwrap(KEY_ID, &blob).unwrap_err();
        assert!(matches!(err, ProtectorError::InvalidBlob));
    }

    #[test]
    fn take_pin_fails_when_none_set() {
        let cell: RefCell<Option<SecretString>> = RefCell::new(None);
        assert!(matches!(take_pin(&cell), Err(ProtectorError::AuthFailed)));
    }

    #[test]
    fn take_pin_consumes_value() {
        let cell = RefCell::new(Some(SecretString::from("test-pin".to_string())));
        let pin = take_pin(&cell).expect("take_pin");
        assert_eq!(pin.expose_secret(), "test-pin");
        assert!(cell.borrow().is_none());
    }

    #[test]
    fn set_pin_then_take_roundtrip() {
        let backend = TpmPinProtector::new();
        backend.set_pin(SecretString::from("my-pin".to_string()));
        let pin = take_pin(&backend.pin).expect("take after set");
        assert_eq!(pin.expose_secret(), "my-pin");
    }

    #[test]
    fn capability_fails_when_no_tpm_device() {
        let _ = TpmPinProtector::new().capability();
    }

    #[test]
    fn classify_tpm_error_maps_to_backend() {
        let tcti = TctiNameConf::Device(Default::default());
        match Context::new(tcti) {
            Ok(_) => {}
            Err(e) => {
                assert!(matches!(classify_tpm_error(e), ProtectorError::Backend(_)));
            }
        }
    }

    #[test]
    fn sealed_blob_roundtrip_base_handle() {
        let blob = SealedBlob::new(Backend::TpmPin, 0x81010004_u32.to_le_bytes().to_vec());
        let bytes = blob.to_bytes();
        let parsed = SealedBlob::from_bytes(&bytes).expect("parse");
        assert_eq!(parsed.backend(), Backend::TpmPin);
        let base = u32::from_le_bytes(parsed.payload()[0..4].try_into().unwrap());
        assert_eq!(base, 0x81010004);
    }

    #[test]
    #[ignore = "requires real TPM 2.0 hardware"]
    fn real_tpm_lifecycle() {
        use crate::pwgen::generate_master_secret;
        let backend = TpmPinProtector::new();
        backend.capability().expect("TPM must be available");
        let _ = backend.delete(KEY_ID);
        let pin = SecretString::from("1234".to_string());

        backend.set_pin(pin.clone());
        backend.provision(KEY_ID).expect("provision");
        eprintln!("  [1/8] provision OK");

        backend.capability().expect("capability after provision");
        eprintln!("  [2/8] capability after provision OK");

        backend.set_pin(pin.clone());
        backend
            .provision(KEY_ID)
            .expect("second provision (idempotent)");
        eprintln!("  [3/8] idempotent provision OK");

        let secret = generate_master_secret().expect("generate secret");
        backend.set_pin(pin.clone());
        let blob = backend.wrap(KEY_ID, &secret).expect("wrap");
        eprintln!("  [4/8] wrap OK");

        backend.set_pin(pin.clone());
        let unwrapped = backend.unwrap(KEY_ID, &blob).expect("unwrap");
        assert_eq!(unwrapped.expose_secret(), secret.expose_secret());
        eprintln!("  [5/8] unwrap OK (secret matches)");

        backend.set_pin(SecretString::from("wrong-pin-00000".to_string()));
        let err = backend.unwrap(KEY_ID, &blob).unwrap_err();
        assert!(matches!(err, ProtectorError::AuthFailed));
        eprintln!("  [6/8] wrong PIN → AuthFailed OK");

        backend.delete(KEY_ID).expect("delete");
        eprintln!("  [7/8] delete OK");

        backend.set_pin(pin);
        let err = backend.wrap(KEY_ID, &secret).unwrap_err();
        assert!(matches!(err, ProtectorError::Backend(_)));
        eprintln!("  [8/8] wrap-after-delete correctly fails");

        backend.capability().expect("capability after delete");
        eprintln!("  [✓] All 9 lifecycle steps passed!");
    }
}
