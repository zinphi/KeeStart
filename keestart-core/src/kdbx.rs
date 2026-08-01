//! The private, tool-owned KDBX store: a flat list of main-DB entries plus a
//! reserved settings record. Never opened by real KeePassXC.
//!
//! Settings (the validated `keepassxc` path, schema version, and the single
//! `active_entry` pointer) live in the database's `Meta::custom_data`, which
//! is integrity-protected by the same KDBX HMAC as the entries.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use keepass::config::KdfConfig;
use keepass::db::{
    fields, CustomDataItem, CustomDataValue, Database as KpDatabase, DatabaseOpenError,
    DatabaseSaveError, EntryId,
};
use keepass::DatabaseKey;
use uuid::Uuid;

use crate::secret::{ExposeSecret, SecretString};

const FIELD_MAIN_DB_PATH: &str = "keestart:main_db_path";
const FIELD_KEYFILE_PATH: &str = "keestart:keyfile_path";
const SETTING_KEEPASSXC_PATH: &str = "keestart:keepassxc_path";
const SETTING_SCHEMA_VERSION: &str = "keestart:schema_version";
const SETTING_ACTIVE_ENTRY: &str = "keestart:active_entry";
const SETTING_TIMEOUT_SECS: &str = "keestart:timeout_secs";

/// Current on-disk schema version of the private store.
pub const SCHEMA_VERSION: &str = "1";

/// Errors from operating on the private store.
#[derive(Debug, thiserror::Error)]
pub enum KdbxError {
    /// The store failed to decrypt/parse (wrong password, corrupt file, ...).
    #[error("failed to open the private store")]
    Open(#[from] DatabaseOpenError),
    /// The store failed to encrypt/serialize.
    #[error("failed to save the private store")]
    Save(#[from] DatabaseSaveError),
    /// The given absolute main-DB path is already registered under another entry.
    #[error("a main database entry with this path is already registered")]
    DuplicatePath,
    /// The given title is already used by another entry.
    #[error("a main database entry with this name is already registered")]
    DuplicateTitle,
    /// No entry exists for the given identifier.
    #[error("no matching entry found in the private store")]
    EntryNotFound,
}

/// A main-DB entry's non-secret fields, safe to display in the GUI's entry list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    /// Stable identifier for this entry, used as the `active_entry` pointer.
    pub id: Uuid,
    /// User-facing title.
    pub title: String,
    /// Absolute path to the main KeePassXC database this entry unlocks.
    pub main_db_path: PathBuf,
    /// Absolute path to an optional keyfile paired with the main database.
    pub keyfile_path: Option<PathBuf>,
}

/// The private, tool-owned KDBX store.
pub struct Store {
    db: KpDatabase,
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

impl Store {
    /// Create a new, empty store with a modest (low-cost) Argon2id KDF.
    ///
    /// A low KDF cost is safe here because the wrapped key is a full-entropy
    /// 256-bit CSPRNG secret, not a human-chosen password; an expensive KDF
    /// would only add login latency for no real gain (see `ARCHITECTURE.md`).
    #[must_use]
    pub fn new() -> Self {
        let mut db = KpDatabase::new();
        db.config.kdf_config = KdfConfig::Argon2id {
            iterations: 3,
            memory: 19 * 1024,
            parallelism: 1,
            version: argon2::Version::Version13,
        };
        let mut store = Self { db };
        store.set_custom_data_string(SETTING_SCHEMA_VERSION, SCHEMA_VERSION.to_string());
        store
    }

    /// Open an existing store from a reader, decrypting it with `password`.
    ///
    /// # Errors
    /// Returns an error if the password is wrong or the data is corrupt/tampered.
    pub fn open(source: &mut dyn Read, password: &SecretString) -> Result<Self, KdbxError> {
        let key = DatabaseKey::new().with_password(password.expose_secret());
        let db = KpDatabase::open(source, key)?;
        Ok(Self { db })
    }

    /// Encrypt and serialize the store to a writer, protected by `password`.
    ///
    /// # Errors
    /// Returns an error if serialization or encryption fails.
    pub fn save(
        &self,
        destination: &mut dyn Write,
        password: &SecretString,
    ) -> Result<(), KdbxError> {
        let key = DatabaseKey::new().with_password(password.expose_secret());
        self.db.save(destination, key)?;
        Ok(())
    }

    /// Add a new main-DB entry.
    ///
    /// Rejects a duplicate `main_db_path` (same absolute path already
    /// registered is almost certainly a mistake) and a duplicate `title`
    /// (same name already used by another entry). The first entry ever added
    /// to a fresh store automatically becomes the active entry.
    ///
    /// # Errors
    /// Returns [`KdbxError::DuplicatePath`] if `main_db_path` is already registered,
    /// or [`KdbxError::DuplicateTitle`] if `title` is already used.
    pub fn add_entry(
        &mut self,
        title: &str,
        main_db_path: &Path,
        keyfile_path: Option<&Path>,
        password: &SecretString,
    ) -> Result<Uuid, KdbxError> {
        if self.entries().any(|e| e.main_db_path == main_db_path) {
            return Err(KdbxError::DuplicatePath);
        }
        if self.entries().any(|e| e.title == title) {
            return Err(KdbxError::DuplicateTitle);
        }
        let was_empty = self.db.num_entries() == 0;
        let id = {
            let mut root = self.db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected(fields::TITLE, title);
            entry.set_unprotected(FIELD_MAIN_DB_PATH, path_to_string(main_db_path));
            if let Some(keyfile) = keyfile_path {
                entry.set_unprotected(FIELD_KEYFILE_PATH, path_to_string(keyfile));
            }
            entry.set_protected(fields::PASSWORD, password.expose_secret());
            entry.id().uuid()
        };
        if was_empty {
            self.set_active_entry(Some(id));
        }
        Ok(id)
    }

    /// Update an existing entry's fields in place, keeping its id (and the
    /// `active_entry` pointer, if it points at this entry) intact.
    ///
    /// Rejects a `main_db_path` already registered under a DIFFERENT entry
    /// (re-registering the same path on the same entry is of course fine),
    /// and a `title` already used by a DIFFERENT entry.
    /// A `None` keyfile clears any previously stored one.
    ///
    /// # Errors
    /// Returns [`KdbxError::DuplicatePath`] if `main_db_path` is registered
    /// under another entry, [`KdbxError::DuplicateTitle`] if `title` is used
    /// by another entry, or [`KdbxError::EntryNotFound`] if `id` is unknown.
    pub fn update_entry(
        &mut self,
        id: Uuid,
        title: &str,
        main_db_path: &Path,
        keyfile_path: Option<&Path>,
        password: &SecretString,
    ) -> Result<(), KdbxError> {
        if self
            .entries()
            .any(|e| e.id != id && e.main_db_path == main_db_path)
        {
            return Err(KdbxError::DuplicatePath);
        }
        if self.entries().any(|e| e.id != id && e.title == title) {
            return Err(KdbxError::DuplicateTitle);
        }
        let mut entry = self
            .db
            .entry_mut(EntryId::from_uuid(id))
            .ok_or(KdbxError::EntryNotFound)?;
        entry.set_unprotected(fields::TITLE, title);
        entry.set_unprotected(FIELD_MAIN_DB_PATH, path_to_string(main_db_path));
        if let Some(keyfile) = keyfile_path {
            entry.set_unprotected(FIELD_KEYFILE_PATH, path_to_string(keyfile));
        } else {
            entry.fields.remove(FIELD_KEYFILE_PATH);
        }
        entry.set_protected(fields::PASSWORD, password.expose_secret());
        Ok(())
    }

    /// Remove an entry. If it was the active entry, `active_entry` is cleared
    /// too (never left dangling).
    ///
    /// # Errors
    /// Returns [`KdbxError::EntryNotFound`] if no such entry exists.
    pub fn remove_entry(&mut self, id: Uuid) -> Result<(), KdbxError> {
        let entry = self
            .db
            .entry_mut(EntryId::from_uuid(id))
            .ok_or(KdbxError::EntryNotFound)?;
        entry.remove();
        if self.active_entry() == Some(id) {
            self.set_active_entry(None);
        }
        Ok(())
    }

    /// Iterate over all registered main-DB entries (titles/paths only, no passwords).
    pub fn entries(&self) -> impl Iterator<Item = EntrySummary> + '_ {
        self.db.iter_all_entries().map(|entry| EntrySummary {
            id: entry.id().uuid(),
            title: entry.get_title().unwrap_or_default().to_string(),
            main_db_path: entry
                .get(FIELD_MAIN_DB_PATH)
                .map(PathBuf::from)
                .unwrap_or_default(),
            keyfile_path: entry.get(FIELD_KEYFILE_PATH).map(PathBuf::from),
        })
    }

    /// Fetch the password for a specific entry, for spawning `keepassxc`.
    ///
    /// An entry whose Password field is MISSING yields an empty password, not
    /// an error: keepass-rs does not round-trip empty protected values, so a
    /// keyfile-only entry (empty password written at Add time) comes back
    /// without the field. This is lossless — KeePassXC itself treats an empty
    /// password and no password identically (no password key component).
    ///
    /// # Errors
    /// Returns [`KdbxError::EntryNotFound`] if no such entry exists.
    pub fn entry_password(&self, id: Uuid) -> Result<SecretString, KdbxError> {
        let entry = self
            .db
            .entry(EntryId::from_uuid(id))
            .ok_or(KdbxError::EntryNotFound)?;
        Ok(SecretString::from(
            entry.get_password().unwrap_or_default().to_string(),
        ))
    }

    /// The currently active entry, if any is configured.
    #[must_use]
    pub fn active_entry(&self) -> Option<Uuid> {
        self.get_custom_data_string(SETTING_ACTIVE_ENTRY)
            .and_then(|s| Uuid::parse_str(&s).ok())
    }

    /// Set (or clear) the active entry.
    pub fn set_active_entry(&mut self, id: Option<Uuid>) {
        match id {
            Some(id) => self.set_custom_data_string(SETTING_ACTIVE_ENTRY, id.to_string()),
            None => self.clear_custom_data(SETTING_ACTIVE_ENTRY),
        }
    }

    /// The validated absolute path to `keepassxc`, if resolved yet.
    #[must_use]
    pub fn keepassxc_path(&self) -> Option<PathBuf> {
        self.get_custom_data_string(SETTING_KEEPASSXC_PATH)
            .map(PathBuf::from)
    }

    /// Persist the validated absolute path to `keepassxc`.
    pub fn set_keepassxc_path(&mut self, path: &Path) {
        self.set_custom_data_string(SETTING_KEEPASSXC_PATH, path_to_string(path));
    }

    /// The on-disk schema version recorded in this store.
    #[must_use]
    pub fn schema_version(&self) -> Option<String> {
        self.get_custom_data_string(SETTING_SCHEMA_VERSION)
    }

    /// The inactivity timeout in seconds, or `0` if auto-lock is disabled.
    #[must_use]
    pub fn timeout_secs(&self) -> u64 {
        self.get_custom_data_string(SETTING_TIMEOUT_SECS)
            .and_then(|s| s.parse().ok())
            .unwrap_or(60)
    }

    /// Persist the inactivity timeout in seconds. `0` means disabled.
    pub fn set_timeout_secs(&mut self, secs: u64) {
        self.set_custom_data_string(SETTING_TIMEOUT_SECS, secs.to_string());
    }

    /// Read a string value from the KDBX database's custom data (metadata).
    /// Returns `None` if the key doesn't exist or contains binary data.
    fn get_custom_data_string(&self, key: &str) -> Option<String> {
        match self.db.meta.custom_data.get(key)?.value.as_ref()? {
            CustomDataValue::String(s) => Some(s.clone()),
            CustomDataValue::Binary(_) => None, // Binary values are not used in keestart.
        }
    }

    /// Store a string value in the KDBX database's custom data (metadata).
    /// Used for settings like keepassxc path, active entry, timeout, and schema version.
    fn set_custom_data_string(&mut self, key: &str, value: String) {
        self.db.meta.custom_data.insert(
            key.to_string(),
            CustomDataItem {
                value: Some(CustomDataValue::String(value)),
                last_modification_time: None, // Not needed for keestart's use case.
            },
        );
    }

    /// Remove a key from the KDBX database's custom data (metadata).
    fn clear_custom_data(&mut self, key: &str) {
        self.db.meta.custom_data.remove(key);
    }
}

/// Verify that `password` (and optional `keyfile_path`) actually opens the
/// real main KeePassXC database at `main_db_path`, without modifying it.
///
/// Used by the GUI's Add-main-DB flow to fail fast on bad credentials rather
/// than storing them unverified (see ARCHITECTURE.md's security requirement #5).
/// Main databases protected by a hardware challenge-response key are
/// unsupported by this tool and are not specially detected here — opening
/// one will simply fail the same way wrong credentials would.
///
/// An EMPTY `password` is valid input and means "no password component at
/// all" — this is KeePassXC's own semantic (its unlock dialog and
/// `--pw-stdin` treat an empty password identically), and is how keyfile-only
/// databases are verified. Feeding SHA-256("") into the composite key instead
/// would never match such a database. (Databases with neither password nor
/// keyfile are unsupported: keepass-rs refuses an empty composite key.)
///
/// # Errors
/// Returns [`KdbxError::Open`] if the main database (or keyfile) cannot be
/// read, or cannot be decrypted with the given credentials.
pub fn verify_main_db_credentials(
    main_db_path: &Path,
    keyfile_path: Option<&Path>,
    password: &SecretString,
) -> Result<(), KdbxError> {
    let mut key = DatabaseKey::new();
    let password_str = password.expose_secret();
    if !password_str.is_empty() {
        key = key.with_password(password_str);
    }
    if let Some(keyfile_path) = keyfile_path {
        let mut keyfile = File::open(keyfile_path).map_err(DatabaseOpenError::from)?;
        key = key
            .with_keyfile(&mut keyfile)
            .map_err(DatabaseOpenError::from)?;
    }
    let mut source = File::open(main_db_path).map_err(DatabaseOpenError::from)?;
    KpDatabase::open(&mut source, key)?;
    Ok(())
}

/// Convert a path to a lossy UTF-8 string for persistent storage.
///
/// Used when storing file paths in KDBX entry fields. The `to_string_lossy()`
/// conversion handles non-UTF-8 paths gracefully (replacing invalid bytes with
/// the Unicode replacement character). On all modern systems, paths are UTF-8,
/// so this is effectively lossless.
fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use std::path::PathBuf;

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    #[test]
    fn add_first_entry_becomes_active() {
        let mut store = Store::new();
        let id = store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                None,
                &pw("hunter2"),
            )
            .expect("add entry");
        assert_eq!(store.active_entry(), Some(id));
        assert_eq!(store.schema_version().as_deref(), Some(SCHEMA_VERSION));
    }

    #[test]
    fn update_entry_changes_fields_and_keeps_id_and_active_pointer() {
        let mut store = Store::new();
        let id = store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                None,
                &pw("hunter2"),
            )
            .expect("add entry");
        store
            .update_entry(
                id,
                "Work 2",
                &PathBuf::from("/dbs/work2.kdbx"),
                Some(&PathBuf::from("/dbs/work2.keyx")),
                &pw("hunter3"),
            )
            .expect("update entry");
        let entry = store.entries().find(|e| e.id == id).expect("entry present");
        assert_eq!(entry.title, "Work 2");
        assert_eq!(entry.main_db_path, PathBuf::from("/dbs/work2.kdbx"));
        assert_eq!(entry.keyfile_path, Some(PathBuf::from("/dbs/work2.keyx")));
        assert_eq!(store.entry_password(id).unwrap().expose_secret(), "hunter3");
        assert_eq!(store.active_entry(), Some(id));
    }

    #[test]
    fn update_entry_rejects_a_path_used_by_another_entry() {
        let mut store = Store::new();
        store
            .add_entry("Work", &PathBuf::from("/dbs/work.kdbx"), None, &pw("a"))
            .expect("add entry");
        let second = store
            .add_entry(
                "Personal",
                &PathBuf::from("/dbs/personal.kdbx"),
                None,
                &pw("b"),
            )
            .expect("add entry");
        let err = store
            .update_entry(
                second,
                "Personal",
                &PathBuf::from("/dbs/work.kdbx"),
                None,
                &pw("b"),
            )
            .unwrap_err();
        assert!(matches!(err, KdbxError::DuplicatePath));
        // Keeping the SAME path on the SAME entry is not a duplicate.
        store
            .update_entry(
                second,
                "Personal renamed",
                &PathBuf::from("/dbs/personal.kdbx"),
                None,
                &pw("b"),
            )
            .expect("same-path update on the same entry is allowed");
    }

    #[test]
    fn update_entry_can_clear_the_keyfile() {
        let mut store = Store::new();
        let id = store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                Some(&PathBuf::from("/dbs/work.keyx")),
                &pw("a"),
            )
            .expect("add entry");
        store
            .update_entry(id, "Work", &PathBuf::from("/dbs/work.kdbx"), None, &pw("a"))
            .expect("update entry");
        let entry = store.entries().find(|e| e.id == id).expect("entry present");
        assert_eq!(entry.keyfile_path, None);
    }

    #[test]
    fn update_entry_unknown_id_is_entry_not_found() {
        let mut store = Store::new();
        let err = store
            .update_entry(
                Uuid::new_v4(),
                "X",
                &PathBuf::from("/dbs/x.kdbx"),
                None,
                &pw("a"),
            )
            .unwrap_err();
        assert!(matches!(err, KdbxError::EntryNotFound));
    }

    #[test]
    fn rejects_duplicate_main_db_path() {
        let mut store = Store::new();
        let path = PathBuf::from("/dbs/work.kdbx");
        store
            .add_entry("Work", &path, None, &pw("hunter2"))
            .expect("add entry");
        let err = store
            .add_entry("Work again", &path, None, &pw("hunter2"))
            .unwrap_err();
        assert!(matches!(err, KdbxError::DuplicatePath));
    }

    #[test]
    fn removing_active_entry_clears_pointer() {
        let mut store = Store::new();
        let id = store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                None,
                &pw("hunter2"),
            )
            .expect("add entry");
        store.remove_entry(id).expect("remove entry");
        assert_eq!(store.active_entry(), None);
        assert_eq!(store.entries().count(), 0);
    }

    #[test]
    fn removing_non_active_entry_keeps_pointer() {
        let mut store = Store::new();
        let first = store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                None,
                &pw("hunter2"),
            )
            .expect("add entry");
        let second = store
            .add_entry(
                "Personal",
                &PathBuf::from("/dbs/personal.kdbx"),
                None,
                &pw("hunter3"),
            )
            .expect("add entry");
        store.remove_entry(second).expect("remove entry");
        assert_eq!(store.active_entry(), Some(first));
    }

    #[test]
    fn entry_password_roundtrips() {
        let mut store = Store::new();
        let id = store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                Some(&PathBuf::from("/dbs/work.keyx")),
                &pw("hunter2"),
            )
            .expect("add entry");
        assert_eq!(store.entry_password(id).unwrap().expose_secret(), "hunter2");
        let entry = store.entries().find(|e| e.id == id).expect("entry present");
        assert_eq!(entry.keyfile_path, Some(PathBuf::from("/dbs/work.keyx")));
    }

    #[test]
    fn save_and_open_roundtrip_preserves_entries_and_settings() {
        let mut store = Store::new();
        let id = store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                None,
                &pw("hunter2"),
            )
            .expect("add entry");
        store.set_keepassxc_path(&PathBuf::from("/usr/bin/keepassxc"));

        let master = pw("store-master-secret");
        let mut buf = Vec::new();
        store.save(&mut buf, &master).expect("save store");

        let mut cursor = std::io::Cursor::new(buf);
        let reopened = Store::open(&mut cursor, &master).expect("open store");

        assert_eq!(reopened.active_entry(), Some(id));
        assert_eq!(reopened.schema_version().as_deref(), Some(SCHEMA_VERSION));
        assert_eq!(
            reopened.keepassxc_path(),
            Some(PathBuf::from("/usr/bin/keepassxc"))
        );
        let entries: Vec<_> = reopened.entries().collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Work");
        assert_eq!(
            reopened.entry_password(id).unwrap().expose_secret(),
            "hunter2"
        );
    }

    #[test]
    fn tampering_with_saved_bytes_fails_to_open() {
        let mut store = Store::new();
        store
            .add_entry(
                "Work",
                &PathBuf::from("/dbs/work.kdbx"),
                None,
                &pw("hunter2"),
            )
            .expect("add entry");
        let master = pw("store-master-secret");
        let mut buf = Vec::new();
        store.save(&mut buf, &master).expect("save store");

        // Flip a byte roughly in the middle of the encrypted payload.
        let mid = buf.len() / 2;
        buf[mid] ^= 0xFF;

        let mut cursor = std::io::Cursor::new(buf);
        assert!(Store::open(&mut cursor, &master).is_err());
    }

    #[test]
    fn verify_main_db_credentials_accepts_correct_and_rejects_wrong_password() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let main_db_path = tmp.path().join("main.kdbx");
        let main_db = Store::new();
        let mut file = File::create(&main_db_path).expect("create main db file");
        main_db
            .save(&mut file, &pw("correct-horse"))
            .expect("save main db");
        drop(file);

        verify_main_db_credentials(&main_db_path, None, &pw("correct-horse"))
            .expect("correct password should verify");
        let err =
            verify_main_db_credentials(&main_db_path, None, &pw("wrong-password")).unwrap_err();
        assert!(matches!(err, KdbxError::Open(_)));
    }

    #[test]
    fn verify_main_db_credentials_supports_keyfile_only_databases() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // A 32-byte raw keyfile (one of the keyfile formats KeePassXC supports).
        let keyfile_path = tmp.path().join("main.keyx");
        std::fs::write(&keyfile_path, [42u8; 32]).expect("write keyfile");

        let main_db_path = tmp.path().join("main.kdbx");
        let mut keyfile = File::open(&keyfile_path).expect("open keyfile");
        let write_key = DatabaseKey::new()
            .with_keyfile(&mut keyfile)
            .expect("read keyfile");
        let main_db = KpDatabase::new();
        let mut file = File::create(&main_db_path).expect("create main db file");
        main_db.save(&mut file, write_key).expect("save main db");
        drop(file);

        // KeePassXC semantics: an empty password means NO password component,
        // which is exactly how a keyfile-only database must be opened.
        verify_main_db_credentials(&main_db_path, Some(&keyfile_path), &pw(""))
            .expect("keyfile-only database should verify with an empty password");
        assert!(
            verify_main_db_credentials(&main_db_path, Some(&keyfile_path), &pw("nope")).is_err(),
            "a bogus password on top of the keyfile must still fail"
        );
        assert!(
            verify_main_db_credentials(&main_db_path, None, &pw("")).is_err(),
            "the keyfile alone is required; no credentials must fail"
        );
    }

    #[test]
    fn empty_entry_password_roundtrips_through_save_and_open() {
        let mut store = Store::new();
        let id = store
            .add_entry(
                "Keyfile-only",
                &PathBuf::from("/dbs/keyfile-only.kdbx"),
                Some(&PathBuf::from("/dbs/main.keyx")),
                &pw(""),
            )
            .expect("add entry");

        let master = pw("store-master-secret");
        let mut buf = Vec::new();
        store.save(&mut buf, &master).expect("save store");
        let mut cursor = std::io::Cursor::new(buf);
        let reopened = Store::open(&mut cursor, &master).expect("open store");

        assert_eq!(reopened.entry_password(id).unwrap().expose_secret(), "");
    }
}
