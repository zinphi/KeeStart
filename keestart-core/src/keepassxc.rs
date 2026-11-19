//! Resolve, validate, and spawn `keepassxc`.
//!
//! The graceful-terminate primitive used only by the GUI's switch-active-DB
//! flow (SIGTERM on Unix / `WM_CLOSE` on Windows) is in this module and
//! structurally excluded from the `keestart --open` login path (see ARCHITECTURE.md's
//! Architecture section — the single-binary design means `--open` simply
//! never calls these functions).

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::secret::{ExposeSecret, SecretString};

/// The keepassxc binary name, platform-dependent.
#[cfg(target_os = "windows")]
const BINARY_NAME: &str = "keepassxc.exe";
#[cfg(not(target_os = "windows"))]
const BINARY_NAME: &str = "keepassxc";

/// Errors from resolving the `keepassxc` binary, spawning it, or communicating
/// with it.
#[derive(Debug, thiserror::Error)]
pub enum KeepassxcError {
    /// No `keepassxc` binary was found on `PATH`, in known install
    /// locations, or at the given override path.
    #[error("could not find a keepassxc binary on PATH or in known install locations")]
    NotFound,
    /// An I/O error occurred while validating a candidate path, spawning the
    /// process, or writing to its stdin.
    #[error("keepassxc I/O error")]
    Io(#[from] std::io::Error),
    /// `keepassxc` itself reported failure (e.g. `--lock` exited non-zero).
    #[error("keepassxc process error: {0}")]
    Backend(String),
    /// The `--lock` command timed out.
    #[error("keepassxc --lock timed out after {0}s")]
    LockTimeout(u64),
}

/// Resolve `keepassxc`'s validated absolute path.
///
/// Resolution order: an explicit `override_path` (e.g. a previously
/// persisted, user-confirmed path) first, then `PATH`, then known per-OS
/// install locations. Meant to be called ONCE at setup and the result
/// persisted into the private store's settings record (see `kdbx`), never
/// re-resolved implicitly at login.
///
/// # Errors
/// Returns [`KeepassxcError::NotFound`] if no candidate resolves to an
/// existing file, or [`KeepassxcError::Io`] if canonicalizing a candidate fails.
pub fn resolve_path(override_path: Option<&Path>) -> Result<PathBuf, KeepassxcError> {
    resolve_path_with(
        override_path,
        std::env::var_os("PATH"),
        known_install_locations(),
    )
}

/// Core resolution logic, parameterized for testability.
///
/// Resolution order:
/// 1. `override_path` (user-confirmed, e.g. browsed or previously persisted)
/// 2. `PATH` environment variable
/// 3. `known_locations` (per-OS hardcoded install paths)
fn resolve_path_with(
    override_path: Option<&Path>,
    path_env: Option<OsString>,
    known_locations: Vec<PathBuf>,
) -> Result<PathBuf, KeepassxcError> {
    // Check override path first (user-confirmed or persisted).
    if let Some(path) = override_path {
        return validate(path);
    }
    // Search each directory on PATH for the keepassxc binary.
    if let Some(path_env) = path_env {
        if let Some(found) = std::env::split_paths(&path_env)
            .map(|dir| dir.join(BINARY_NAME))
            .find(|candidate| candidate.is_file())
        {
            return validate(&found);
        }
    }
    // Fall back to known install locations (per-OS).
    for candidate in known_locations {
        if candidate.is_file() {
            return validate(&candidate);
        }
    }
    Err(KeepassxcError::NotFound)
}

/// Known install locations for Windows (Program Files).
#[cfg(target_os = "windows")]
fn known_install_locations() -> Vec<PathBuf> {
    ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|base| PathBuf::from(base).join("KeePassXC").join(BINARY_NAME))
        .collect()
}

/// Known install location for macOS (/Applications).
#[cfg(target_os = "macos")]
fn known_install_locations() -> Vec<PathBuf> {
    vec![PathBuf::from(
        "/Applications/KeePassXC.app/Contents/MacOS/KeePassXC",
    )]
}

/// Known install locations for Linux (usr/bin, flatpak, snap).
#[cfg(all(unix, not(target_os = "macos")))]
fn known_install_locations() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/bin/keepassxc"),
        PathBuf::from("/usr/local/bin/keepassxc"),
        PathBuf::from("/var/lib/flatpak/exports/bin/org.keepassxc.KeePassXC"),
        PathBuf::from("/snap/bin/keepassxc"),
    ]
}

/// Validate that a candidate path points to an existing file and return
/// its canonicalized absolute form.
fn validate(path: &Path) -> Result<PathBuf, KeepassxcError> {
    let absolute = path.canonicalize()?;
    if absolute.is_file() {
        Ok(absolute)
    } else {
        Err(KeepassxcError::NotFound)
    }
}

/// Spawn exactly one `keepassxc --pw-stdin [--keyfile <kf>] <maindb>`,
/// piping `password` to its stdin as a single line and then closing stdin.
/// The password is NEVER passed as an argument (argv is world-visible).
///
/// Does not wait for the child to exit; the login path never waits at all,
/// and the GUI's switch flow only uses this as a live credential check (a
/// failed open surfaces as an early exit/error from the child, see ARCHITECTURE.md).
///
/// # Errors
/// Returns [`KeepassxcError::Io`] if the process cannot be spawned or its
/// stdin cannot be written.
pub fn spawn(
    keepassxc_path: &Path,
    main_db_path: &Path,
    keyfile_path: Option<&Path>,
    password: &SecretString,
) -> Result<Child, KeepassxcError> {
    let mut command = Command::new(keepassxc_path);
    // --pw-stdin: read the password from stdin (never from argv).
    command.arg("--pw-stdin");
    // --keyfile: optional, only added if a keyfile path was provided.
    if let Some(keyfile) = keyfile_path {
        command.arg("--keyfile").arg(keyfile);
    }
    // Positional: the main database file to open.
    command.arg(main_db_path).stdin(Stdio::piped());

    // Detach KeePassXC from our process group so it survives our exit.
    // On Unix, process_group(0) creates a new process group — the child
    // won't receive SIGHUP when the parent exits. On Windows,
    // CREATE_NEW_PROCESS_GROUP prevents the child from being killed when
    // the parent terminates.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
        command.creation_flags(DETACHED_PROCESS.0 | CREATE_NEW_PROCESS_GROUP.0);
    }

    // Spawn the child process with a piped stdin.
    let mut child = command.spawn()?;
    // Guaranteed Some: we set `Stdio::piped()` immediately above.
    let mut stdin = child
        .stdin
        .take()
        .expect("stdin is Some because Stdio::piped() was set");

    // Write the password as a single UTF-8 line to the child's stdin.
    //
    // KeePassXC decodes `--pw-stdin` with a Qt `QTextStream`: Qt5 (KeePassXC
    // <= 2.7.x) defaulted to the *locale* codec (the ANSI code page on
    // Windows), Qt6 (KeePassXC >= 2.8.0) defaults to UTF-8. KeeStart requires
    // >= 2.8.0 and therefore always writes UTF-8 — converting to the ANSI code
    // page (as KeeStart did for the Qt5 era) corrupts non-ASCII passwords
    // (e.g. German umlauts) and silently substitutes unencodable characters.
    stdin.write_all(password.expose_secret().as_bytes())?;
    stdin.write_all(b"\n")?;

    // Close stdin so KeePassXC knows there's no more input.
    drop(stdin);
    Ok(child)
}

/// Send `keepassxc --lock`.
///
/// Safe to call unconditionally: if no instance is running, `keepassxc`
/// itself treats this as a harmless no-op and exits successfully (confirmed
/// in `keepassxc`'s own source — see ARCHITECTURE.md's "Verified KeePassXC
/// CLI/process mechanics").
///
/// # Errors
/// Returns [`KeepassxcError::Io`] if the process cannot be spawned/waited on,
/// or [`KeepassxcError::Backend`] if it exits with a non-zero status.
pub fn lock(keepassxc_path: &Path) -> Result<(), KeepassxcError> {
    let status = Command::new(keepassxc_path)
        .arg("--lock")
        .stdin(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(KeepassxcError::Backend(format!(
            "--lock exited with {status}"
        )))
    }
}

/// Send `keepassxc --lock` with a timeout.
///
/// Same semantics as [`lock`], but the subprocess is killed if it does not
/// exit within `timeout`. This prevents the `--lock` command from blocking
/// the caller indefinitely when KeePassXC is unresponsive.
///
/// # Errors
/// Returns [`KeepassxcError::LockTimeout`] if the subprocess does not exit
/// within `timeout`, or the same errors as [`lock`] otherwise.
pub fn lock_with_timeout(keepassxc_path: &Path, timeout: Duration) -> Result<(), KeepassxcError> {
    let mut child = Command::new(keepassxc_path)
        .arg("--lock")
        .stdin(Stdio::null())
        .spawn()?;

    // Poll the child process until it exits or the deadline expires.
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(KeepassxcError::Backend(format!(
                    "--lock exited with {status}"
                )));
            }
            Ok(None) => {
                // Still running; check timeout.
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(KeepassxcError::LockTimeout(timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(KeepassxcError::Io(e)),
        }
    }
}

/// The PID of a running `keepassxc` process, re-exported from `sysinfo` so
/// callers don't need a direct dependency on it.
pub use sysinfo::Pid;

/// Process-table cache shared across `is_running()` calls.
///
/// Reused so the passive "currently open" status poll doesn't rebuild and
/// drop a full `sysinfo::System` (with its per-PID memory/stat/argument
/// allocations) on every call. Only the process table is ever refreshed.
/// Uncontended in practice — both the GUI and `keestart --open` are
/// single-threaded with respect to this call — so a plain `Mutex` suffices.
/// `None` until construction succeeds: `sysinfo` 0.40 made `System::new()`
/// fallible, so construction is retried on the next call instead of caching
/// a permanent failure.
static SYSTEM: OnceLock<Mutex<Option<sysinfo::System>>> = OnceLock::new();

/// Detect whether `keepassxc` (at the given validated absolute path) is
/// currently running for the current user, returning its PID if so.
///
/// Used by the GUI's switch-active-DB flow and by its passive "currently
/// open: `<title>`" status indicator (see ARCHITECTURE.md). Never used by
/// `keestart --open`, which never needs to discover or touch other processes.
///
/// On Linux, matches by process name (`keepassxc`) first because reading
/// `/proc/<pid>/exe` requires `CAP_SYS_PTRACE` or `ptrace_scope=0` on
/// modern kernels (which may not be available). Falls back to full executable
/// path comparison when `exe()` succeeds.
#[must_use]
pub fn is_running(keepassxc_path: &Path) -> Option<Pid> {
    // Reuse a cached `System` and refresh only the process table. This avoids
    // the expensive `new_all()` flood (memory/cpu/disk/netstat categories we
    // never read) and the per-call allocation/drop of every `Process`
    // (per-PID stat/args churn that dominated profiling of the idle Main
    // screen under the old once-a-second `new_all()` + full re-scan).
    let mut guard = SYSTEM
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // `System::new()` is fallible since sysinfo 0.40; retry until it succeeds.
    if guard.is_none() {
        *guard = sysinfo::System::new().ok();
    }
    let Some(system) = guard.as_mut() else {
        // The platform's process table cannot be read at all — report
        // "not running" rather than blocking the caller.
        return None;
    };
    // `true` removes PIDs that have exited, so a quit keepassxc is detected.
    // Always re-read each process's executable path. sysinfo 0.40 refreshes
    // `exe` with `UpdateKind::OnlyIfNotSet` by default, and on macOS a PID
    // reused by a new process can keep the previous process's stale path (the
    // new process's first BSD-info lookup transiently fails right after spawn),
    // which would make a running KeePassXC invisible until it restarts.
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
    );

    system
        .processes()
        .values()
        .find(|process| {
            // A zombie or dead process is not "running" — it has terminated
            // and merely hasn't been reaped yet. Without this filter, after
            // SIGTERM the GUI's passive status indicator would still show
            // KeePassXC as "currently open" because the zombie is still
            // visible by process name in /proc/<pid>/comm.
            use sysinfo::ProcessStatus;
            if matches!(
                process.status(),
                ProcessStatus::Zombie | ProcessStatus::Dead
            ) {
                return false;
            }
            // On Linux, match by process name only — reading /proc/<pid>/exe
            // requires CAP_SYS_PTRACE or ptrace_scope=0 which is rarely available.
            // The name check is reliable (reads /proc/<pid>/comm) and there is
            // exactly one main KeePassXC binary named "keepassxc".
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                if process.name() == std::ffi::OsStr::new("keepassxc") {
                    return true;
                }
            }
            // On macOS and Windows, compare executable paths.
            process
                .exe()
                .is_some_and(|exe| same_executable(exe, keepassxc_path))
        })
        .map(sysinfo::Process::pid)
}

/// Check whether a process with the given PID is still alive.
///
/// Uses `System::new()` (empty) + targeted refresh rather than
/// `System::new_all()` (full scan) to avoid a race where a stale snapshot
/// from the initial full scan makes an already-exited process appear to
/// still be alive — the targeted refresh only adds the process if it
/// actually exists at refresh time.
///
/// Additionally filters out zombie and dead processes: after SIGTERM a
/// process may briefly linger as a zombie that `sysinfo` still reports
/// as present (its `/proc/<pid>/` directory remains readable). A zombie
/// is not a live process and must not be treated as "still running".
#[must_use]
pub fn is_running_by_pid(pid: Pid) -> bool {
    // Fallible since sysinfo 0.40: with no process table we cannot observe the
    // PID, so report "not running" (fail closed — callers treat this as exit).
    let Ok(mut system) = sysinfo::System::new() else {
        return false;
    };
    system.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
    system.process(pid).is_some_and(|p| {
        use sysinfo::ProcessStatus;
        !matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead)
    })
}

/// Compares two executable paths for identity, tolerating platform-specific
/// cosmetic differences that `Path`'s `PartialEq` treats as distinct but
/// that refer to the same file: on Windows, `Path::canonicalize` prepends
/// the `\\?\` extended-length prefix, but process-inspection APIs (as
/// exposed by `sysinfo`) report the plain DOS path, and Windows paths are
/// case-insensitive. On macOS, `/private` is a symlink prefix that may or
/// may not be resolved.
fn same_executable(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        // Canonicalize both paths first: this resolves short (8.3) names,
        // the \\?\ extended-length prefix, and any other normalization the
        // OS applies, so a process's reported exe path matches the path we
        // stored even when one side uses a short name (common on CI runners
        // with long temp paths). Fall back to the raw path if canonicalize
        // fails (e.g. the process exited between enumeration and compare).
        fn normalize(path: &Path) -> String {
            let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            let raw = canonical.to_string_lossy();
            let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
            stripped.to_ascii_lowercase()
        }
        normalize(a) == normalize(b)
    }
    #[cfg(target_os = "macos")]
    {
        // Strip /private prefix from both paths before comparing.
        fn normalize(path: &Path) -> &Path {
            let s = path.as_os_str().as_encoded_bytes();
            if s.starts_with(b"/private/") {
                Path::new(std::str::from_utf8(&s[8..]).unwrap_or("/"))
            } else {
                path
            }
        }
        normalize(a) == normalize(b)
    }
    // On Linux, paths are case-sensitive and no normalizing needed.
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        a == b
    }
}

/// Request a graceful close of the process at `pid` (SIGTERM on Unix,
/// `WM_CLOSE` on Windows) and poll for its exit up to `timeout`.
///
/// Returns `true` if the process exited within `timeout`, `false` otherwise.
/// Deliberately does NOT escalate to a forceful kill on timeout — a forced
/// kill risks data loss and is a second, less-safe code path for marginal
/// benefit (see ARCHITECTURE.md's Switch active DB flow: fail closed, not forceful).
///
/// Treats zombie/dead processes the same as fully-gone processes: a zombie
/// is a terminated process that simply hasn't been reaped yet — it is NOT
/// "still running" and must not keep the caller waiting.
#[must_use]
pub fn graceful_terminate(pid: Pid, timeout: std::time::Duration) -> bool {
    // Send the graceful close signal (fire-and-forget).
    request_graceful_close(pid);

    // Poll for process exit until the deadline.
    let deadline = std::time::Instant::now() + timeout;
    // `new_all()` is fallible since sysinfo 0.40; without a process table we
    // cannot observe the exit, so reports "not exited" (fail closed).
    let Ok(mut system) = sysinfo::System::new_all() else {
        return false;
    };
    loop {
        system.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
        let status_ok = system.process(pid).is_some_and(|p| {
            use sysinfo::ProcessStatus;
            !matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead)
        });
        if !status_ok {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Send a graceful close request to the process at `pid` without waiting.
/// This is a fire-and-forget signal: SIGTERM on Unix, WM_CLOSE on Windows.
/// The caller should then poll `is_running_by_pid` to detect when the process exits.
pub fn request_close(pid: Pid) {
    request_graceful_close(pid);
}

/// Per-OS graceful close implementation (Unix: SIGTERM).
#[cfg(unix)]
fn request_graceful_close(pid: Pid) {
    // `new_all()` is fallible since sysinfo 0.40; with no process table there
    // is nothing to signal (the signal is best-effort by contract).
    let Ok(mut system) = sysinfo::System::new_all() else {
        return;
    };
    system.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
    if let Some(process) = system.process(pid) {
        // SIGTERM is caught by KeePassXC's own signal handler which
        // triggers a graceful Qt quit (confirmed in source).
        process.kill_with(sysinfo::Signal::Term);
    }
}

/// Windows graceful-close primitive: posts `WM_CLOSE` to every top-level
/// window owned by `pid`'s process.
///
/// The FFI here is isolated to this function with safety justifications on
/// every `unsafe` block. `TerminateProcess` is deliberately never used.
#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Win32 window enumeration/messaging has no safe wrapper"
)]
fn request_graceful_close(pid: Pid) {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    // State passed to the EnumWindows callback via LPARAM.
    struct SearchState {
        target_pid: u32,
    }

    /// Callback invoked by EnumWindows for each top-level window.
    /// Posts WM_CLOSE to any window whose PID matches the target.
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
        // SAFETY: `lparam` was set by `EnumWindows` below to a valid,
        // still-alive `*const SearchState` for the duration of this call.
        let state = unsafe { &*(lparam.0 as *const SearchState) };
        let mut window_pid = 0u32;
        // SAFETY: `hwnd` is a valid window handle supplied by `EnumWindows`;
        // `window_pid` is a valid, writable `u32` out-parameter.
        unsafe { GetWindowThreadProcessId(hwnd, Some(&mut window_pid)) };
        if window_pid == state.target_pid {
            // SAFETY: `hwnd` is a valid window handle for this call's duration.
            let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
        }
        true.into()
    }

    let state = SearchState {
        target_pid: pid.as_u32(),
    };
    // SAFETY: `enum_proc` only reads `state` through the raw pointer passed
    // as `lparam`, and `state` outlives this call (it's a local that isn't
    // dropped until after `EnumWindows` returns).
    let _ = unsafe { EnumWindows(Some(enum_proc), LPARAM(std::ptr::addr_of!(state) as isize)) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Create a dummy executable file at `path` for testing.
    fn touch_executable(path: &Path) {
        fs::write(path, b"#!/bin/sh\n").expect("write fake binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
    }

    #[test]
    fn override_path_wins_and_is_validated() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = tmp.path().join(BINARY_NAME);
        touch_executable(&bin);

        let resolved = resolve_path_with(Some(&bin), None, Vec::new()).expect("resolve");
        assert_eq!(resolved, bin.canonicalize().unwrap());
    }

    #[test]
    fn found_via_path_env_when_no_override() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = tmp.path().join(BINARY_NAME);
        touch_executable(&bin);
        let path_env = std::env::join_paths([tmp.path()]).expect("join paths");

        let resolved = resolve_path_with(None, Some(path_env), Vec::new()).expect("resolve");
        assert_eq!(resolved, bin.canonicalize().unwrap());
    }

    #[test]
    fn found_via_known_install_locations_as_last_resort() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = tmp.path().join(BINARY_NAME);
        touch_executable(&bin);

        let resolved = resolve_path_with(None, None, vec![bin.clone()]).expect("resolve");
        assert_eq!(resolved, bin.canonicalize().unwrap());
    }

    #[test]
    fn not_found_when_nothing_matches() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path_env = std::env::join_paths([tmp.path()]).expect("join paths");

        let err = resolve_path_with(None, Some(path_env), Vec::new()).unwrap_err();
        assert!(matches!(err, KeepassxcError::NotFound));
    }

    /// Write a fake `keepassxc` script into `dir` that records its argv and
    /// the one line it reads from stdin into `capture_path`, then exits 0
    /// (or non-zero if invoked with a lone `--lock` and `FAIL_LOCK` is baked
    /// in, used by the `--lock`-failure test).
    fn write_fake_keepassxc(dir: &Path, capture_path: &Path, fail: bool) -> PathBuf {
        #[cfg(unix)]
        {
            let script = dir.join("fake_keepassxc.sh");
            let exit_code = i32::from(fail);
            fs::write(
                &script,
                format!(
                    "#!/bin/sh\necho \"ARGV=$*\" > \"{}\"\nread PW\necho \"STDIN=$PW\" >> \"{}\"\nexit {exit_code}\n",
                    capture_path.display(),
                    capture_path.display(),
                ),
            )
            .expect("write fake keepassxc script");
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
            script
        }
        #[cfg(windows)]
        {
            let script = dir.join("fake_keepassxc.bat");
            let exit_code = i32::from(fail);
            fs::write(
                &script,
                format!(
                    "@echo off\r\n(echo ARGV=%*)> \"{}\"\r\nset /p PW=\r\n(echo STDIN=%PW%)>> \"{}\"\r\nexit /b {exit_code}\r\n",
                    capture_path.display(),
                    capture_path.display(),
                ),
            )
            .expect("write fake keepassxc script");
            script
        }
    }

    #[test]
    fn spawn_pipes_password_via_stdin_never_argv() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("capture.txt");
        let script = write_fake_keepassxc(tmp.path(), &capture, false);
        let main_db = tmp.path().join("main.kdbx");
        let keyfile = tmp.path().join("main.keyx");

        let password = SecretString::from("hunter2".to_string());
        let mut child = spawn(&script, &main_db, Some(&keyfile), &password).expect("spawn");
        let status = child.wait().expect("wait");
        assert!(status.success());

        let captured = fs::read_to_string(&capture).expect("read capture");
        assert!(captured.contains("--pw-stdin"));
        assert!(captured.contains("--keyfile"));
        assert!(captured.contains(&main_db.display().to_string()));
        assert!(captured.contains(&keyfile.display().to_string()));
        assert!(captured.contains("STDIN=hunter2"));
        // The password must never appear as part of the recorded argv line.
        let argv_line = captured.lines().next().expect("argv line");
        assert!(!argv_line.contains("hunter2"));
    }

    /// Regression test for the KeePassXC 2.8.0 (Qt6) stdin encoding change:
    /// `--pw-stdin` is decoded as UTF-8, so KeeStart must pipe the password's
    /// UTF-8 bytes verbatim. The earlier Windows-only ANSI-code-page
    /// conversion mangled non-ASCII passwords (e.g. German umlauts).
    #[cfg(unix)]
    #[test]
    fn spawn_writes_non_ascii_password_as_utf8_bytes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("stdin.bin");
        // A script that byte-copies everything it receives on stdin to a file.
        let script = tmp.path().join("capture_stdin.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\ncat > \"{}\"\n", capture.display()),
        )
        .expect("write stdin capture script");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");

        let main_db = tmp.path().join("main.kdbx");
        let password = SecretString::from("Grüße-äöü-ß-€".to_string());
        let mut child = spawn(&script, &main_db, None, &password).expect("spawn");
        child.wait().expect("wait");

        let written = fs::read(&capture).expect("read captured stdin");
        let expected = "Grüße-äöü-ß-€\n".as_bytes();
        assert_eq!(
            written, expected,
            "password must reach keepassxc as verbatim UTF-8 bytes"
        );
    }

    #[test]
    fn spawn_without_keyfile_omits_the_flag() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("capture.txt");
        let script = write_fake_keepassxc(tmp.path(), &capture, false);
        let main_db = tmp.path().join("main.kdbx");

        let password = SecretString::from("hunter2".to_string());
        let mut child = spawn(&script, &main_db, None, &password).expect("spawn");
        child.wait().expect("wait");

        let captured = fs::read_to_string(&capture).expect("read capture");
        assert!(!captured.lines().next().unwrap().contains("--keyfile"));
    }

    #[test]
    fn lock_succeeds_when_process_reports_success() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("capture.txt");
        let script = write_fake_keepassxc(tmp.path(), &capture, false);

        // `lock` doesn't feed stdin, so the fake script's `read` gets EOF
        // immediately; that's still a clean (empty) read, not an error.
        lock(&script).expect("lock should succeed");
    }

    #[test]
    fn lock_surfaces_a_backend_error_on_nonzero_exit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("capture.txt");
        let script = write_fake_keepassxc(tmp.path(), &capture, true);

        let err = lock(&script).unwrap_err();
        assert!(matches!(err, KeepassxcError::Backend(_)));
    }

    #[test]
    fn lock_with_timeout_succeeds_when_process_exits_quickly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("capture.txt");
        let script = write_fake_keepassxc(tmp.path(), &capture, false);

        lock_with_timeout(&script, Duration::from_secs(5)).expect("lock should succeed");
    }

    #[test]
    fn lock_with_timeout_surfaces_backend_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let capture = tmp.path().join("capture.txt");
        let script = write_fake_keepassxc(tmp.path(), &capture, true);

        let err = lock_with_timeout(&script, Duration::from_secs(5)).unwrap_err();
        assert!(matches!(err, KeepassxcError::Backend(_)));
    }

    /// Spawns a real, long-lived, native (non-shell-wrapped) OS executable
    /// from a fresh per-call copy so `Process::exe()` reports a stable,
    /// comparable, test-unique path: a shell script would actually run
    /// under an interpreter (whose exe path wouldn't match the script
    /// path), and reusing the shared system binary path directly would let
    /// parallel tests observe each other's processes.
    #[cfg(windows)]
    fn spawn_long_lived_process() -> (std::process::Child, tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dest = tmp.path().join("keestart_test_ping.exe");
        fs::copy(r"C:\Windows\System32\PING.EXE", &dest).expect("copy ping.exe");
        let child = Command::new(&dest)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn ping");
        (
            child,
            tmp,
            dest.canonicalize().expect("canonicalize ping path"),
        )
    }

    #[cfg(unix)]
    fn spawn_long_lived_process() -> (std::process::Child, tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dest = tmp.path().join("keestart_test_sleep");
        std::fs::copy("/bin/sleep", &dest).expect("copy sleep");
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&dest).expect("metadata").permissions();
            if perms.mode() & 0o111 == 0 {
                perms.set_mode(0o755);
                std::fs::set_permissions(&dest, perms).expect("chmod +x");
            }
        }
        // macOS asynchronously kills *copies* of platform binaries such as
        // /bin/sleep (the platform-identifier check is enforced shortly after
        // exec), so the child could vanish before the poll loop below observed
        // it. Re-signing the copy ad-hoc turns it into an ordinary binary that
        // keeps running.
        #[cfg(target_os = "macos")]
        {
            let status = Command::new("codesign")
                .args(["--force", "--sign", "-"])
                .arg(&dest)
                .status();
            assert!(
                status.is_ok_and(|s| s.success()),
                "codesign --force --sign - failed on the test binary copy"
            );
        }
        // Retry on ETXTBUSY — the kernel may not have released the copied
        // inode for exec yet (this is a transient race, not a permanent error).
        let mut attempts = 0;
        let child = loop {
            match Command::new(&dest).arg("30").spawn() {
                Ok(child) => break child,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 5 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => panic!("spawn sleep: {e}"),
            }
        };
        (
            child,
            tmp,
            dest.canonicalize().expect("canonicalize sleep path"),
        )
    }

    /// Poll `is_running` until the freshly-spawned process shows up in the
    /// process table (or a timeout elapses). On slow CI machines the process
    /// may not be visible immediately after `spawn()`, which made these tests
    /// flaky.
    fn wait_for_running(exe_path: &std::path::Path) -> Option<Pid> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(pid) = is_running(exe_path) {
                return Some(pid);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn is_running_detects_a_running_process_by_exe_path() {
        let (mut child, _tmp, exe_path) = spawn_long_lived_process();

        let pid = wait_for_running(&exe_path).expect("process should be detected as running");
        assert_eq!(pid.as_u32(), child.id());

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn is_running_returns_none_for_a_path_nothing_is_running_from() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = tmp.path().join(BINARY_NAME);
        touch_executable(&bin);

        assert!(is_running(&bin).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn graceful_terminate_succeeds_via_sigterm() {
        let (mut child, _tmp, exe_path) = spawn_long_lived_process();
        let pid = wait_for_running(&exe_path).expect("process should be running");

        let exited = graceful_terminate(pid, std::time::Duration::from_secs(5));
        assert!(
            exited,
            "SIGTERM should gracefully stop a plain `sleep` process"
        );

        let _ = child.wait();
    }

    #[cfg(windows)]
    #[test]
    fn graceful_terminate_times_out_for_a_windowless_console_process() {
        let (mut child, _tmp, _exe_path) = spawn_long_lived_process();
        // This test exercises `graceful_terminate`, not `is_running`, so use
        // the child's own PID directly — no dependency on exe-path matching.
        let pid = Pid::from_u32(child.id());

        // A console-only process (no top-level window) can never receive
        // WM_CLOSE, so this must fail closed (time out) rather than
        // escalate to a forceful kill.
        let exited = graceful_terminate(pid, std::time::Duration::from_millis(500));
        assert!(
            !exited,
            "a windowless console process has no window to receive WM_CLOSE"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    // ── is_running_by_pid tests ──────────────────────────────────────

    /// Helper: spawn a short-lived process that exits quickly, then reap it
    /// to avoid zombies. Returns the PID.
    fn spawn_quick_exit() -> (std::process::Child, Pid) {
        #[cfg(unix)]
        {
            let child = Command::new("/usr/bin/true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn true");
            let pid = Pid::from_u32(child.id());
            (child, pid)
        }
        #[cfg(windows)]
        {
            let child = Command::new("cmd")
                .args(["/c", "exit", "0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn cmd exit");
            let pid = Pid::from_u32(child.id());
            (child, pid)
        }
    }

    #[test]
    fn is_running_by_pid_detects_live_process() {
        let (mut child, _tmp, _exe_path) = spawn_long_lived_process();
        let pid = Pid::from_u32(child.id());

        assert!(
            is_running_by_pid(pid),
            "a live process must be detected as running"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn is_running_by_pid_returns_false_after_process_has_exited_and_been_reaped() {
        let (mut child, pid) = spawn_quick_exit();
        // Wait for the process to fully exit (reap the zombie).
        child.wait().expect("reap child");

        // Give the OS a tick to clean up /proc/<pid>.
        std::thread::sleep(Duration::from_millis(50));

        assert!(
            !is_running_by_pid(pid),
            "a reaped process must not be detected as running"
        );
    }

    #[test]
    fn is_running_by_pid_returns_false_after_sigkill_and_reap() {
        let (mut child, _tmp, _exe_path) = spawn_long_lived_process();
        let pid = Pid::from_u32(child.id());
        assert!(
            is_running_by_pid(pid),
            "process should be running before kill"
        );

        child.kill().expect("kill");
        child.wait().expect("reap");
        std::thread::sleep(Duration::from_millis(50));

        assert!(
            !is_running_by_pid(pid),
            "a killed-and-reaped process must not be detected as running"
        );
    }

    #[test]
    fn is_running_by_pid_returns_false_for_nonexistent_pid() {
        // Use a very high PID that almost certainly doesn't exist.
        // PIDs on Linux max at 2^22 (~4M), so 0x7FFF_FFFF is safely invalid.
        let bogus = Pid::from_u32(0x7FFF_FFFF);
        assert!(
            !is_running_by_pid(bogus),
            "a non-existent PID must not be detected as running"
        );
    }

    /// On Linux, spawn a child, kill it WITHOUT reaping, and check that
    /// `is_running_by_pid` returns false even while the process is a zombie
    /// (i.e. `/proc/<pid>/` still exists but the process is dead).
    ///
    /// This is the scenario that causes the real-world bug: KeePassXC (spawned
    /// by `keestart --open` which detached and exited) gets SIGTERM, exits,
    /// becomes a zombie handled by PID 1, and KeeStart's GUI polls
    /// `is_running_by_pid` — which must NOT report a zombie as "still running".
    #[cfg(unix)]
    #[test]
    fn is_running_by_pid_returns_false_for_a_zombie() {
        use std::process::Command as StdCommand;

        // Spawn a short-lived child that we will NOT reap.
        let mut child = StdCommand::new("/bin/sleep")
            .arg("10")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = Pid::from_u32(child.id());

        // Verify the process is alive.
        assert!(
            is_running_by_pid(pid),
            "process must be detected as running before kill"
        );

        // Kill it WITHOUT reaping — this creates a zombie.
        child.kill().expect("kill");

        // Give the kernel a moment to deliver SIGKILL and transition to zombie.
        std::thread::sleep(Duration::from_millis(100));

        // The process is now a zombie (or been reaped by a fast PID 1).
        // Either way, is_running_by_pid MUST return false — it is no longer
        // a live process that we care about.
        assert!(
            !is_running_by_pid(pid),
            "a zombie (or already-reaped) process must not be detected as running"
        );

        // Clean up: reap the zombie to avoid PID 1 doing it later.
        let _ = child.wait();
    }
}
