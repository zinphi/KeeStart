//! The one-shot "handover" login logic: unwrap the sealed secret, open the
//! private store, resolve the active entry, and spawn exactly ONE
//! `keepassxc` process. Shared by `keestart --open` and the GUI's initial
//! "Open now" — the GUI's attended Switch Active DB flow layers on top of
//! this rather than living inside it (see ARCHITECTURE.md).

use std::fs::File;

use crate::kdbx::{self, Store};
use crate::keepassxc::{self, KeepassxcError};
use crate::protector::{Protector, ProtectorError, SealedBlob, KEY_ID};
use crate::secret::master_secret_to_password;
use crate::workdir::{Workdir, WorkdirError};

/// Errors from the one-shot handover flow. Every variant is a legitimate,
/// expected "nothing to do" or "fail closed" outcome at login — the login
/// path logs these (redacted) and exits quietly rather than retrying or
/// taking any forceful action (see ARCHITECTURE.md's `keestart --open` dataflow).
#[derive(Debug, thiserror::Error)]
pub enum HandoverError {
    /// The working directory or sealed blob could not be read.
    #[error(transparent)]
    Workdir(#[from] WorkdirError),
    /// The sealed blob failed to unwrap (wrong/cancelled auth, DA lockout, malformed blob).
    #[error(transparent)]
    Protector(#[from] ProtectorError),
    /// The private store failed to open (wrong derived password, corrupt/tampered file).
    #[error(transparent)]
    Kdbx(#[from] kdbx::KdbxError),
    /// No active main-DB entry is configured in the store.
    #[error("no active main-DB entry is configured")]
    NoActiveEntry,
    /// No validated `keepassxc` path is recorded in the store's settings.
    #[error("no keepassxc path is configured")]
    NoKeepassxcPath,
    /// The `keepassxc` process could not be spawned or fed its password.
    #[error(transparent)]
    Keepassxc(#[from] KeepassxcError),
}

/// Run the one-shot login flow.
///
/// Steps: read the sealed blob → `protector.unwrap` (the one auth prompt) →
/// open `store.kdbx` in-process → resolve the active entry and the
/// validated `keepassxc` path from its settings → spawn ONE
/// `keepassxc --pw-stdin [--keyfile <kf>] <maindb>`. Returns once the
/// process has been spawned; does not wait for it to exit, and never
/// retries or takes forceful action on failure.
///
/// # Errors
/// Returns the first failing step's error; see [`HandoverError`].
pub fn open_active_entry(
    protector: &dyn Protector,
    workdir: &Workdir,
) -> Result<(), HandoverError> {
    // Step 1: Read the sealed blob from disk and parse its wire format.
    let sealed = SealedBlob::from_bytes(&workdir.read_sealed_blob()?)?;

    // Step 2: Unwrap the master secret via the hardware auth prompt.
    // This is the one and only auth prompt the user sees at login.
    let master_secret = protector.unwrap(KEY_ID, &sealed)?;

    // Step 3: Convert the 256-bit master secret to a KDBX password (lowercase hex).
    let store_password = master_secret_to_password(&master_secret);

    // Step 4: Open the private store.kdbx in-process using the keepass crate.
    let mut file = File::open(workdir.store_path()).map_err(WorkdirError::from)?;
    let store = Store::open(&mut file, &store_password)?;

    // Step 5: Resolve the active entry from the store's settings record.
    let active_id = store.active_entry().ok_or(HandoverError::NoActiveEntry)?;
    let entry = store
        .entries()
        .find(|entry| entry.id == active_id)
        .ok_or(HandoverError::NoActiveEntry)?;

    // Step 6: Read the validated keepassxc absolute path from the settings record.
    let keepassxc_path = store
        .keepassxc_path()
        .ok_or(HandoverError::NoKeepassxcPath)?;

    // Step 7: Read the entry's password from the store.
    let password = store.entry_password(active_id)?;

    // Step 8: Spawn exactly ONE keepassxc process with --pw-stdin and optional --keyfile.
    // The password is piped via stdin, NEVER as a command-line argument.
    keepassxc::spawn(
        &keepassxc_path,
        &entry.main_db_path,
        entry.keyfile_path.as_deref(),
        &password,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protector::Backend;
    use crate::secret::{ExposeSecret, SecretString};
    use std::path::{Path, PathBuf};

    /// A software-only, non-hardware-throttled `Protector` used ONLY to
    /// exercise `handover`'s control flow. Never shipped (see `protector`'s
    /// own `FakeProtector` for the same caveat).
    struct FakeProtector {
        secret_bytes: [u8; 32],
        should_fail: bool,
    }

    impl Protector for FakeProtector {
        fn capability(&self) -> Result<(), ProtectorError> {
            Ok(())
        }

        fn provision(&self, _key_id: &str) -> Result<(), ProtectorError> {
            Ok(())
        }

        fn wrap(
            &self,
            _key_id: &str,
            secret: &crate::secret::MasterSecret,
        ) -> Result<SealedBlob, ProtectorError> {
            Ok(SealedBlob::new(
                Backend::TpmPin,
                secret.expose_secret().to_vec(),
            ))
        }

        fn unwrap(
            &self,
            _key_id: &str,
            _blob: &SealedBlob,
        ) -> Result<crate::secret::MasterSecret, ProtectorError> {
            if self.should_fail {
                return Err(ProtectorError::AuthFailed);
            }
            Ok(secrecy::SecretBox::new(Box::new(self.secret_bytes)))
        }

        fn delete(&self, _key_id: &str, _blob: Option<&SealedBlob>) -> Result<(), ProtectorError> {
            Ok(())
        }

        fn display_name(&self) -> &'static str {
            "Fake Protector"
        }
        fn auth_prompt_kind(&self) -> crate::protector::AuthPromptKind {
            crate::protector::AuthPromptKind::Pin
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

    /// Create a temporary working directory with a store containing one entry.
    /// `active_entry` controls whether the entry is marked active.
    /// `with_keepassxc_path` controls whether a keepassxc path is stored.
    /// `fake_keepassxc` is the path to a fake keepassxc script.
    fn setup_workdir_with_store(
        tmp: &Path,
        active_entry: bool,
        with_keepassxc_path: bool,
        fake_keepassxc: &Path,
    ) -> (Workdir, [u8; 32]) {
        let workdir = Workdir::resolve_with_override(Some(tmp.as_os_str().to_owned()))
            .expect("resolve workdir");
        workdir.ensure_created().expect("create working dir");

        let secret_bytes = [0x42u8; 32];
        let master_secret: crate::secret::MasterSecret =
            secrecy::SecretBox::new(Box::new(secret_bytes));
        let store_password = master_secret_to_password(&master_secret);

        let mut store = Store::new();
        if with_keepassxc_path {
            store.set_keepassxc_path(fake_keepassxc);
        }
        store
            .add_entry(
                "Work",
                &tmp.join("main.kdbx"),
                None,
                &SecretString::from("main-db-password".to_string()),
            )
            .expect("add entry");
        if !active_entry {
            store.set_active_entry(None);
        }

        let mut file = std::fs::File::create(workdir.store_path()).expect("create store file");
        store.save(&mut file, &store_password).expect("save store");

        (workdir, secret_bytes)
    }

    /// Write a fake keepassxc script that reads one line from stdin and exits.
    fn write_fake_keepassxc(dir: &Path) -> PathBuf {
        #[cfg(unix)]
        {
            let script = dir.join("fake_keepassxc.sh");
            std::fs::write(&script, "#!/bin/sh\nread PW\nexit 0\n").expect("write fake keepassxc");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
            script
        }
        #[cfg(windows)]
        {
            let script = dir.join("fake_keepassxc.bat");
            std::fs::write(&script, "@echo off\r\nset /p PW=\r\nexit /b 0\r\n")
                .expect("write fake keepassxc");
            script
        }
    }

    #[test]
    fn open_active_entry_spawns_keepassxc_end_to_end() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_keepassxc = write_fake_keepassxc(tmp.path());
        let (workdir, secret_bytes) =
            setup_workdir_with_store(tmp.path(), true, true, &fake_keepassxc);
        workdir
            .write_sealed_blob(&SealedBlob::new(Backend::TpmPin, Vec::new()).to_bytes())
            .expect("write sealed blob");

        let protector = FakeProtector {
            secret_bytes,
            should_fail: false,
        };
        open_active_entry(&protector, &workdir).expect("handover should succeed");
    }

    #[test]
    fn open_active_entry_fails_when_no_active_entry() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_keepassxc = write_fake_keepassxc(tmp.path());
        let (workdir, secret_bytes) =
            setup_workdir_with_store(tmp.path(), false, true, &fake_keepassxc);
        workdir
            .write_sealed_blob(&SealedBlob::new(Backend::TpmPin, Vec::new()).to_bytes())
            .expect("write sealed blob");

        let protector = FakeProtector {
            secret_bytes,
            should_fail: false,
        };
        let err = open_active_entry(&protector, &workdir).unwrap_err();
        assert!(matches!(err, HandoverError::NoActiveEntry));
    }

    #[test]
    fn open_active_entry_fails_when_no_keepassxc_path_configured() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_keepassxc = write_fake_keepassxc(tmp.path());
        let (workdir, secret_bytes) =
            setup_workdir_with_store(tmp.path(), true, false, &fake_keepassxc);
        workdir
            .write_sealed_blob(&SealedBlob::new(Backend::TpmPin, Vec::new()).to_bytes())
            .expect("write sealed blob");

        let protector = FakeProtector {
            secret_bytes,
            should_fail: false,
        };
        let err = open_active_entry(&protector, &workdir).unwrap_err();
        assert!(matches!(err, HandoverError::NoKeepassxcPath));
    }

    #[test]
    fn open_active_entry_fails_closed_on_auth_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_keepassxc = write_fake_keepassxc(tmp.path());
        let (workdir, secret_bytes) =
            setup_workdir_with_store(tmp.path(), true, true, &fake_keepassxc);
        workdir
            .write_sealed_blob(&SealedBlob::new(Backend::TpmPin, Vec::new()).to_bytes())
            .expect("write sealed blob");

        let protector = FakeProtector {
            secret_bytes,
            should_fail: true,
        };
        let err = open_active_entry(&protector, &workdir).unwrap_err();
        assert!(matches!(
            err,
            HandoverError::Protector(ProtectorError::AuthFailed)
        ));
    }

    /// Real-hardware, interactive end-to-end test of the EXACT code path
    /// `keestart --open`'s real `main()` runs: unwrap the sealed blob (real
    /// Windows Hello) → open the private store → resolve the active entry →
    /// spawn `keepassxc` (a fake script standing in for the real binary,
    /// since no real KeePassXC install is required to verify this chain).
    /// Needs the real Windows Hello auth prompt completed up to 3 times
    /// (provision, wrap, unwrap-inside-`open_active_entry`). Run manually:
    ///   cargo test -p keestart-core --lib -- --ignored --nocapture windows_hello
    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "requires real Windows Hello hardware and interactive auth prompts"]
    fn open_active_entry_end_to_end_with_real_windows_hello() {
        use crate::pwgen::generate_master_secret;
        use crate::windows_hello::WindowsHelloProtector;

        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_keepassxc = write_fake_keepassxc(tmp.path());
        let workdir = Workdir::resolve_with_override(Some(tmp.path().as_os_str().to_owned()))
            .expect("resolve workdir");
        workdir.ensure_created().expect("create working dir");

        let protector = WindowsHelloProtector::new();
        protector
            .capability()
            .expect("Windows Hello must be supported/enrolled to run this test");
        protector.delete(KEY_ID, None).ok(); // clean slate; ignore "not found"
        protector
            .provision(KEY_ID)
            .expect("provision (complete the Hello prompt)");

        let secret = generate_master_secret().expect("generate secret");
        let sealed = protector
            .wrap(KEY_ID, &secret)
            .expect("wrap (complete the Hello prompt)");
        workdir
            .write_sealed_blob(&sealed.to_bytes())
            .expect("write sealed blob");

        let store_password = master_secret_to_password(&secret);
        let mut store = Store::new();
        store.set_keepassxc_path(&fake_keepassxc);
        store
            .add_entry(
                "Work",
                &tmp.path().join("main.kdbx"),
                None,
                &SecretString::from("main-db-password".to_string()),
            )
            .expect("add entry");
        let mut file = std::fs::File::create(workdir.store_path()).expect("create store file");
        store.save(&mut file, &store_password).expect("save store");

        open_active_entry(&protector, &workdir)
            .expect("end-to-end handover should succeed (complete the Hello prompt)");

        protector.delete(KEY_ID, None).expect("delete");
    }
}
