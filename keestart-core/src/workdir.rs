//! The tool-owned working directory: a standard per-OS, non-roaming data
//! directory holding exactly `store.kdbx` and the sealed secret blob.
//!
//! Resolved via the `directories` crate; overridable via `KEESTART_HOME` for
//! tests only. Perms: dir 0700 / files 0600 on Unix. On Windows we rely on
//! `%LOCALAPPDATA%`'s default owner-only NTFS ACL rather than pre-building
//! custom ACL-hardening code against an unconfirmed premise (see ARCHITECTURE.md's
//! "Windows working-dir ACL" note) — a one-time `icacls` check belongs here
//! before any such code is added.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::kdbx::{KdbxError, Store};
use crate::secret::SecretString;

const QUALIFIER: &str = "org";
const ORGANIZATION: &str = "keestart";
const APPLICATION: &str = "KeeStart";
const STORE_FILE_NAME: &str = "store.kdbx";
const SEALED_BLOB_FILE_NAME: &str = "secret.sealed";

/// Environment variable used to override the working directory, for tests only.
pub const HOME_OVERRIDE_VAR: &str = "KEESTART_HOME";

/// Errors from resolving or accessing the working directory.
#[derive(Debug, thiserror::Error)]
pub enum WorkdirError {
    /// The per-OS data directory could not be determined for this platform/user.
    #[error("could not determine the per-OS data directory")]
    Unresolvable,
    /// An I/O error occurred creating or accessing the working directory.
    #[error("working directory I/O error: {0}")]
    Io(#[from] io::Error),
    /// The private store failed to serialize while being written.
    #[error("failed to save the private store: {0}")]
    StoreSave(#[from] KdbxError),
}

/// The tool-owned working directory.
pub struct Workdir {
    root: PathBuf,
}

impl Workdir {
    /// Resolve (but do not create) the working directory.
    ///
    /// Resolves the standard per-OS, non-roaming data directory (e.g.
    /// `%LOCALAPPDATA%\KeeStart` on Windows, `~/.local/share/keestart` on
    /// Linux, `~/Library/Application Support/KeeStart` on macOS).
    ///
    /// The `KEESTART_HOME` override is intentionally NOT honored here: it is
    /// a test-only mechanism, and honoring an environment variable in the
    /// production path would let a local process redirect where the private
    /// store is read/written. Tests use [`Self::resolve_with_override`] directly.
    ///
    /// # Errors
    /// Returns [`WorkdirError::Unresolvable`] if no data directory can be
    /// determined for this platform/user.
    pub fn resolve() -> Result<Self, WorkdirError> {
        Self::resolve_with_override(None)
    }

    /// Same as [`Self::resolve`] but with the override value passed in
    /// directly, so tests never need to touch real process environment state.
    pub(crate) fn resolve_with_override(
        override_path: Option<OsString>,
    ) -> Result<Self, WorkdirError> {
        if let Some(path) = override_path {
            return Ok(Self {
                root: PathBuf::from(path),
            });
        }
        let dirs = directories::ProjectDirs::from(QUALIFIER, ORGANIZATION, APPLICATION)
            .ok_or(WorkdirError::Unresolvable)?;
        Ok(Self {
            root: dirs.data_dir().to_path_buf(),
        })
    }

    /// Ensure the working directory exists with restrictive permissions
    /// (0700 on Unix; relies on the default owner-only NTFS ACL on Windows).
    ///
    /// # Errors
    /// Returns an error if the directory cannot be created or its
    /// permissions cannot be tightened.
    pub fn ensure_created(&self) -> Result<(), WorkdirError> {
        fs::create_dir_all(&self.root)?;
        tighten_dir_permissions(&self.root)?;
        Ok(())
    }

    /// Absolute path to the root of the working directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Absolute path to the private KDBX store.
    #[must_use]
    pub fn store_path(&self) -> PathBuf {
        self.root.join(STORE_FILE_NAME)
    }

    /// Absolute path to the Protector-wrapped sealed secret blob.
    #[must_use]
    pub fn sealed_blob_path(&self) -> PathBuf {
        self.root.join(SEALED_BLOB_FILE_NAME)
    }

    /// Read the sealed secret blob's raw, opaque bytes.
    ///
    /// # Errors
    /// Returns an error if the file does not exist or cannot be read.
    pub fn read_sealed_blob(&self) -> Result<Vec<u8>, WorkdirError> {
        Ok(fs::read(self.sealed_blob_path())?)
    }

    /// Write the sealed secret blob's raw, opaque bytes, tightening file
    /// permissions (0600 on Unix) afterward.
    ///
    /// # Errors
    /// Returns an error if the file cannot be written.
    pub fn write_sealed_blob(&self, bytes: &[u8]) -> Result<(), WorkdirError> {
        let path = self.sealed_blob_path();
        fs::write(&path, bytes)?;
        tighten_file_permissions(&path)?;
        Ok(())
    }

    /// Encrypt and write the private store with `password`, tightening file
    /// permissions (0600 on Unix) afterward. Only `keestart` (the GUI) ever
    /// calls this — `keestart-open` only reads the working directory.
    ///
    /// # Errors
    /// Returns [`WorkdirError::StoreSave`] if the store fails to serialize,
    /// or [`WorkdirError::Io`] if the file cannot be written.
    pub fn write_store(&self, store: &Store, password: &SecretString) -> Result<(), WorkdirError> {
        let path = self.store_path();
        let mut file = fs::File::create(&path)?;
        store.save(&mut file, password)?;
        drop(file);
        tighten_file_permissions(&path)?;
        Ok(())
    }
}

/// Tighten directory permissions to owner-only (0700) on Unix.
///
/// On non-Unix targets this is a no-op — Windows relies on the default
/// owner-only NTFS ACL of `%LOCALAPPDATA%` instead.
#[cfg(unix)]
fn tighten_dir_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Set directory mode to 0700: owner r/w/x only.
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// No-op on non-Unix: Windows ACLs are handled by the OS default.
#[cfg(not(unix))]
fn tighten_dir_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Tighten file permissions to owner-only (0600) on Unix.
///
/// On non-Unix targets this is a no-op — Windows relies on the default
/// owner-only NTFS ACL of `%LOCALAPPDATA%` instead.
#[cfg(unix)]
fn tighten_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Set file mode to 0600: owner read/write only.
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// No-op on non-Unix: Windows ACLs are handled by the OS default.
#[cfg(not(unix))]
fn tighten_file_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_from_override() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let workdir = Workdir::resolve_with_override(Some(tmp.path().as_os_str().to_owned()))
            .expect("resolve");
        assert_eq!(workdir.root(), tmp.path());
    }

    #[test]
    fn resolves_real_platform_dir_without_override() {
        let workdir = Workdir::resolve_with_override(None).expect("resolve");
        assert!(workdir.root().is_absolute());
    }

    #[test]
    fn ensure_created_and_sealed_blob_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let nested = tmp.path().join("nested").join("KeeStart");
        let workdir =
            Workdir::resolve_with_override(Some(nested.as_os_str().to_owned())).expect("resolve");

        workdir.ensure_created().expect("create working dir");
        assert!(workdir.root().is_dir());

        workdir
            .write_sealed_blob(b"sealed-bytes")
            .expect("write blob");
        let read_back = workdir.read_sealed_blob().expect("read blob");
        assert_eq!(read_back, b"sealed-bytes");

        assert_eq!(workdir.store_path(), workdir.root().join("store.kdbx"));
    }

    #[test]
    fn write_store_roundtrips_and_can_be_reopened() {
        use crate::secret::ExposeSecret;

        let tmp = tempfile::tempdir().expect("tempdir");
        let workdir = Workdir::resolve_with_override(Some(tmp.path().as_os_str().to_owned()))
            .expect("resolve");
        workdir.ensure_created().expect("create working dir");

        let password = SecretString::from("store-master-secret".to_string());
        let mut store = Store::new();
        store
            .add_entry(
                "Work",
                Path::new("/dbs/work.kdbx"),
                None,
                &SecretString::from("hunter2".to_string()),
            )
            .expect("add entry");
        workdir.write_store(&store, &password).expect("write store");

        let mut file = fs::File::open(workdir.store_path()).expect("open store file");
        let reopened = Store::open(&mut file, &password).expect("reopen store");
        assert_eq!(reopened.entries().count(), 1);
        assert_eq!(
            reopened
                .entry_password(reopened.active_entry().unwrap())
                .unwrap()
                .expose_secret(),
            "hunter2"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_permissions_are_tightened() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let workdir = Workdir::resolve_with_override(Some(tmp.path().as_os_str().to_owned()))
            .expect("resolve");
        workdir.ensure_created().expect("create working dir");
        workdir
            .write_sealed_blob(b"sealed-bytes")
            .expect("write blob");

        let dir_mode = fs::metadata(workdir.root()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(workdir.sealed_blob_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
    }
}
