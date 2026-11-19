//! macOS code signing and certificate renewal.
//!
//! On every GUI launch, checks whether the `.app` bundle is signed with a
//! valid Apple Development certificate. If not (first launch after build)
//! or the certificate has expired (7-day private-team certs), it runs
//! `xcodebuild -allowProvisioningUpdates` to obtain a fresh certificate and
//! provisioning profile, then re-signs the `.app` and re-execs itself.
//!
//! The `--open` login-launcher mode skips this check entirely (the login
//! path must stay fast).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BUNDLE_ID: &str = "org.keestart.keestart";
const PROFILE_DIRS: &[&str] = &[
    "Library/MobileDevice/Provisioning Profiles",
    "Library/Developer/Xcode/UserData/Provisioning Profiles",
];

// ---------------------------------------------------------------------------
// Signing error reporting — stored as env var, shown in the Refused screen
// ---------------------------------------------------------------------------

const SIGNING_ERROR_ENV: &str = "KEESTART_SIGNING_ERROR";
const SIGNING_PERFORMED_ENV: &str = "KEESTART_SIGNING_PERFORMED";
const SIGNING_INITIAL_ENV: &str = "KEESTART_SIGNING_INITIAL";
const SIGNING_TEAM_ID_ENV: &str = "KEESTART_SIGNING_TEAM_ID";

/// Append a message to the signing error log, visible in the GUI's Refused
/// screen. Also logs to stderr for terminal debugging.
fn log_signing_error(msg: &str) {
    eprintln!("keestart: {msg}");
    let existing = std::env::var(SIGNING_ERROR_ENV).unwrap_or_default();
    let new = if existing.is_empty() {
        msg.to_string()
    } else {
        format!("{existing}\n{msg}")
    };
    std::env::set_var(SIGNING_ERROR_ENV, &new);
}

/// Read and clear the stored signing error. Called by `App::new()` to show
/// the error in the Refused screen.
pub fn take_signing_error() -> Option<String> {
    let val = std::env::var(SIGNING_ERROR_ENV).ok();
    if val.is_some() {
        std::env::remove_var(SIGNING_ERROR_ENV);
    }
    val
}

/// Check whether a signing was performed during this launch (before re-exec).
/// Returns `true` if the `KEESTART_SIGNING_PERFORMED` env var is set, and
/// clears it so it's only reported once.
pub fn take_signing_performed() -> bool {
    let performed = std::env::var(SIGNING_PERFORMED_ENV).is_ok();
    if performed {
        std::env::remove_var(SIGNING_PERFORMED_ENV);
    }
    performed
}

/// Check whether an initial signing (first-time) was performed.
/// Returns `true` if the `KEESTART_SIGNING_INITIAL` env var is set, and
/// clears it so it's only reported once.
pub fn take_signing_initial() -> bool {
    let initial = std::env::var(SIGNING_INITIAL_ENV).is_ok();
    if initial {
        std::env::remove_var(SIGNING_INITIAL_ENV);
    }
    initial
}

/// Read and clear the Team ID that was injected during the signing/renewal.
/// Set by `sign_or_renew` just before re-exec (env vars survive `exec()`),
/// so the newly-launched process can include it in the signing notification.
pub fn take_signing_team_id() -> Option<String> {
    let val = std::env::var(SIGNING_TEAM_ID_ENV).ok();
    if val.is_some() {
        std::env::remove_var(SIGNING_TEAM_ID_ENV);
    }
    val
}

/// Get the certificate remaining validity in seconds.
pub fn cert_remaining_secs_only() -> Option<u64> {
    let now = SystemTime::now();
    find_identity_name()
        .and_then(|id| cert_expiry(&id))
        .and_then(|expiry| expiry.duration_since(now).ok())
        .map(|d| d.as_secs())
}

/// Get the provisioning profile remaining validity in seconds.
pub fn profile_remaining_secs_only() -> Option<u64> {
    let now = SystemTime::now();
    find_profile_path()
        .and_then(|path| profile_expiry(&path))
        .and_then(|expiry| expiry.duration_since(now).ok())
        .map(|d| d.as_secs())
}

/// Extract the expiration date from a provisioning profile.
fn profile_expiry(path: &Path) -> Option<SystemTime> {
    let output = Command::new("security")
        .args(["cms", "-D", "-i"])
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Find ExpirationDate in the XML plist.
    let lines: Vec<&str> = stdout.lines().collect();
    let pos = lines
        .iter()
        .position(|l| l.trim().starts_with("<key>ExpirationDate</key>"))?;
    let date_line = lines.get(pos + 1)?.trim();
    let date_str = date_line.strip_prefix("<date>")?.strip_suffix("</date>")?;
    parse_iso_date(date_str)
}

/// Parse an ISO 8601 date like "2026-06-30T12:00:00Z".
fn parse_iso_date(s: &str) -> Option<SystemTime> {
    let output = Command::new("date")
        .env("TZ", "UTC")
        .args(["-j", "-f", "%Y-%m-%dT%H:%M:%SZ", s.trim(), "+%s"])
        .output()
        .ok()?;
    let secs: u64 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .ok()?;
    Some(UNIX_EPOCH + Duration::from_secs(secs))
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Check the code signing certificate status and renew if needed.
///
/// Called from `main.rs` before the GUI launches. If the `.app` is unsigned
/// or the certificate has expired, runs the full signing pipeline and then
/// re-execs into the signed `.app` bundle. If signing fails, the error is
/// stored in `KEESTART_SIGNING_ERROR` and shown in the Refused screen.
///
/// `args` should be `std::env::args().collect()` — passed through to the
/// new process on re-exec, preserving e.g. `--open`.
#[cfg(target_os = "macos")]
pub fn check_and_renew_if_needed(args: &[String]) {
    // Find the .app bundle by walking up from the current executable.
    let app = match find_app_bundle() {
        Some(a) => a,
        None => {
            log_signing_error("Not inside an .app bundle — skipping code signing check");
            return;
        }
    };

    match cert_status(&app) {
        CertStatus::Valid => {
            // Nothing to do — app is properly signed.
        }
        CertStatus::ExpiringSoon => match sign_or_renew(&app) {
            Ok(true) => {
                std::env::set_var(SIGNING_PERFORMED_ENV, "1");
                reexec_into_app(&app, args);
            }
            Ok(false) => log_signing_error("Signing returned false (unexpected)"),
            Err(e) => log_signing_error(&e),
        },
        CertStatus::Missing => {
            match sign_or_renew(&app) {
                Ok(true) => {
                    // Initial signing (not renewal).
                    std::env::set_var(SIGNING_INITIAL_ENV, "1");
                    // Signing succeeded — re-exec into the signed .app bundle
                    // so the new process has the valid entitlements.
                    reexec_into_app(&app, args);
                }
                Ok(false) => log_signing_error("Signing returned false (unexpected)"),
                Err(e) => log_signing_error(&e),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Certificate status check
// ---------------------------------------------------------------------------

enum CertStatus {
    /// Certificate is valid and not expiring within 24 hours.
    Valid,
    /// Certificate is valid but expires within 24 hours.
    ExpiringSoon,
    /// No valid certificate or the app is unsigned.
    Missing,
}

/// Check whether the `.app` at `app_path` is signed with a valid Apple
/// Development certificate that has the `keychain-access-groups` entitlement.
fn cert_status(app_path: &Path) -> CertStatus {
    // Step 1: Check if the app is signed and has keychain-access-groups.
    let output = Command::new("codesign")
        .args(["-d", "--entitlements", "-"])
        .arg(app_path)
        .output();
    let has_entitlement = match output {
        Ok(o) if o.status.success() => {
            String::from_utf8_lossy(&o.stdout).contains("keychain-access-groups")
        }
        Ok(o) => {
            log_signing_error(&format!(
                "codesign check failed (exit: {}): {}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
            ));
            false
        }
        Err(e) => {
            log_signing_error(&format!("codesign check failed: {e}"));
            false
        }
    };
    if !has_entitlement {
        return CertStatus::Missing;
    }

    // Step 2: Find the signing identity (stripped of keychain ID suffix).
    let identity = match find_identity_name() {
        Some(id) => id,
        None => {
            log_signing_error("Could not find Apple Development signing identity in keychain");
            return CertStatus::Missing;
        }
    };

    // Step 3: Get the certificate's expiration date.
    let cert_expiry = match cert_expiry(&identity) {
        Some(e) => e,
        None => {
            log_signing_error("Could not determine certificate expiration date");
            return CertStatus::Missing;
        }
    };

    // Step 4: Get the provisioning profile's expiration date.
    let profile_expiry = find_profile_path().and_then(|path| profile_expiry(&path));

    let now = SystemTime::now();

    // Use the EARLIER of certificate and profile expiry.
    let expiry = match (cert_expiry, profile_expiry) {
        (c, Some(p)) => c.min(p),
        (c, None) => c,
    };

    if expiry <= now {
        CertStatus::Missing // expired
    } else if expiry
        .duration_since(now)
        .ok()
        .is_some_and(|d| d < Duration::from_secs(86400))
    {
        CertStatus::ExpiringSoon // less than 24h left
    } else {
        CertStatus::Valid
    }
}

/// Find the Apple Development signing identity name from the keychain.
///
/// Returns the identity name WITHOUT the parenthesized keychain ID suffix,
/// e.g. `"Apple Development: user@example.com"` (not `"(GHZA6YCU7B)"`).
/// The suffix is stripped because `security find-certificate -c` does not
/// match when it's included.
fn find_identity_name() -> Option<String> {
    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .map_err(|e| log_signing_error(&format!("security find-identity failed: {e}")))
        .ok()?;
    if !output.status.success() {
        log_signing_error(&format!(
            "security find-identity exited with status: {}",
            output.status
        ));
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().find(|l| l.contains("Apple Development:"))?;
    // If no Apple Development identity is found, log the available identities.
    if !stdout.contains("Apple Development:") {
        log_signing_error("No Apple Development signing identity found in keychain");
        log_signing_error(&format!("Available identities:\n{stdout}"));
    }
    // Extract identity name from between quotes.
    let start = line.find('"')?;
    let rest = &line[start + 1..];
    let end = rest.find('"')?;
    let name = rest[..end].to_string();
    // Strip the parenthesized keychain ID suffix.
    Some(name.split(" (").next().unwrap_or(&name).to_string())
}

/// Extract the Team ID from the certificate's subject (OU field).
///
/// This is the REAL Team ID (e.g. `PBGCKVANB7`), not the short identifier
/// shown in parentheses by `security find-identity`. The OU field is
/// extracted from the certificate subject via `openssl x509 -subject`.
fn find_team_id(identity: &str) -> Option<String> {
    let cert_output = Command::new("security")
        .args(["find-certificate", "-c", identity, "-p"])
        .output()
        .map_err(|e| log_signing_error(&format!("security find-certificate failed: {e}")))
        .ok()?;
    if !cert_output.status.success() {
        log_signing_error(&format!(
            "security find-certificate exited with status: {}",
            cert_output.status
        ));
        return None;
    }
    if cert_output.stdout.is_empty() {
        log_signing_error(&format!(
            "security find-certificate returned no certificate for identity: {identity}"
        ));
        return None;
    }
    let pem = String::from_utf8_lossy(&cert_output.stdout);

    // Pipe the PEM certificate to openssl to extract the subject.
    let mut child = Command::new("openssl")
        .args(["x509", "-subject", "-noout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    use std::io::Write;
    child.stdin.take()?.write_all(pem.as_bytes()).ok()?;
    let output = child.wait_with_output().ok()?;
    let subject_str = String::from_utf8_lossy(&output.stdout);

    // Extract OU= from subject (e.g. "/OU=PBGCKVANB7/").
    // OpenSSL uses / as separator on macOS, not comma.
    for part in subject_str.split('/') {
        let trimmed = part.trim();
        if let Some(val) = trimmed
            .strip_prefix("OU=")
            .or_else(|| trimmed.strip_prefix("OU = "))
        {
            let tid = val.to_string();
            if !tid.is_empty() {
                return Some(tid);
            }
        }
    }
    None
}

/// Replace `__TEAM_ID_PLACEHOLDER__` in the bundled Xcode project's pbxproj
/// with the runtime user's actual Team ID.
///
/// For a distributed `.app` (assembled in CI), the pbxproj still holds the
/// placeholder marker because CI has no signing identity. This substitution
/// runs at runtime so xcodebuild uses the end user's own development team when
/// generating the provisioning profile. Idempotent for local dev builds where
/// the value is already real.
fn inject_team_id(xcodeproj: &Path, team_id: &str) -> Result<(), String> {
    let pbxproj = xcodeproj.join("project.pbxproj");
    let content = std::fs::read_to_string(&pbxproj).map_err(|e| format!("read pbxproj: {e}"))?;
    if !content.contains("__TEAM_ID_PLACEHOLDER__") {
        return Ok(()); // Already injected (local dev build).
    }
    let content = content.replace("__TEAM_ID_PLACEHOLDER__", team_id);
    std::fs::write(&pbxproj, content).map_err(|e| format!("write pbxproj: {e}"))?;
    Ok(())
}

/// Get the certificate's `notAfter` date as `SystemTime`.
fn cert_expiry(identity: &str) -> Option<SystemTime> {
    let pem_output = Command::new("security")
        .args(["find-certificate", "-c", identity, "-p"])
        .output()
        .map_err(|e| {
            log_signing_error(&format!("security find-certificate for expiry failed: {e}"))
        })
        .ok()?;
    if !pem_output.status.success() {
        log_signing_error(&format!(
            "security find-certificate for expiry exited with status: {}",
            pem_output.status
        ));
        return None;
    }
    if pem_output.stdout.is_empty() {
        log_signing_error("security find-certificate returned no certificate for expiry check");
        return None;
    }

    let mut child = Command::new("openssl")
        .args(["x509", "-enddate", "-noout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    use std::io::Write;
    child.stdin.take()?.write_all(&pem_output.stdout).ok()?;
    let output = child.wait_with_output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let date_str = stdout.strip_prefix("notAfter=")?.trim();
    parse_date(date_str)
}

/// Parse an OpenSSL date string like `"Jun 30 12:00:00 2026 GMT"`.
fn parse_date(s: &str) -> Option<SystemTime> {
    let output = Command::new("date")
        .env("TZ", "UTC")
        .args(["-j", "-f", "%b %d %T %Y %Z", s, "+%s"])
        .output()
        .map_err(|e| log_signing_error(&format!("date command failed: {e}")))
        .ok()?;
    if !output.status.success() {
        log_signing_error(&format!(
            "date command exited with status: {}",
            output.status
        ));
        return None;
    }
    let secs: u64 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .map_err(|e| {
            log_signing_error(&format!(
                "could not parse date output '{}': {e}",
                String::from_utf8_lossy(&output.stdout).trim()
            ))
        })
        .ok()?;
    Some(UNIX_EPOCH + Duration::from_secs(secs))
}

// ---------------------------------------------------------------------------
// Sign or renew — the full signing pipeline
// ---------------------------------------------------------------------------

/// Sign the `.app` if unsigned, or renew the certificate and re-sign if
/// expired. Returns `true` if the app was signed (caller should re-exec).
///
/// Pipeline (9 steps):
/// 1. Find existing identity + Team ID (may not exist on first launch)
/// 2. Inject Team ID into Xcode project (or leave placeholder)
/// 3. Run `xcodebuild -allowProvisioningUpdates` if no profile exists
/// 4. After xcodebuild, find identity + Team ID (now should exist)
/// 5. Find the provisioning profile
/// 6. Embed the profile into the .app
/// 7. Generate entitlements plist with correct Team ID
/// 8. Codesign with `--force --deep --entitlements`
/// 9. Clean up temp files
pub fn sign_or_renew(app_path: &Path) -> Result<bool, String> {
    // The Xcode project is at Contents/Resources/keestart/keestart.xcodeproj
    // (the entire macos-support/keestart directory is copied there by post_build.rs).
    let xcodeproj = app_path.join("Contents/Resources/KeeStartSign/KeeStartSign.xcodeproj");
    if !xcodeproj.is_dir() {
        return Err("KeeStartSign.xcodeproj not found in app bundle".into());
    }

    // ------------------------------------------------------------------
    // 1.  Try to find existing identity + Team ID (may not exist yet on
    //     first launch when the cert hasn't been created).
    // ------------------------------------------------------------------
    let identity = find_identity_name();
    let team_id = identity.as_ref().and_then(|id| find_team_id(id));

    // ------------------------------------------------------------------
    // 2.  Ensure provisioning profile exists. If not, run xcodebuild
    //     which creates both a new certificate and a provisioning profile.
    //     When called from the manual "Renew" button, always run xcodebuild
    //     to force a fresh certificate and profile.
    //
    //     The Team ID in the bundled Xcode project's pbxproj is always the
    //     RUNTIME user's own Team ID — for a distributed `.app` (built in CI)
    //     the file still holds the `__TEAM_ID_PLACEHOLDER__` marker, so we
    //     substitute the runtime identity here. Idempotent for local dev
    //     builds where post_build used to inject the same value.
    // ------------------------------------------------------------------
    let is_manual_renew = std::env::var("KEESTART_MANUAL_RENEW").is_ok();

    // Inject the runtime user's Team ID into the pbxproj before xcodebuild
    // so profile generation uses the correct development team. Best-effort
    // when the identity is already known; the final team_id (step 3) is
    // re-injected below for the "cert created by xcodebuild" edge case.
    if let Some(ref tid) = team_id {
        if let Err(e) = inject_team_id(&xcodeproj, tid) {
            log_signing_error(&e);
        }
    }

    // Figure out what needs renewal.  The certificate (1 year) and
    // provisioning profile (7 days) have independent lifetimes.
    // xcodebuild alone only refreshes the profile — to get a new
    // certificate we must delete the old one first.
    let cert_expired = identity
        .as_ref()
        .and_then(|id| cert_expiry(id))
        .map(|expiry| {
            let now = SystemTime::now();
            expiry <= now
                || expiry
                    .duration_since(now)
                    .ok()
                    .is_some_and(|d| d < Duration::from_secs(86400))
        })
        .unwrap_or(false);

    let profile_expired = find_profile_path()
        .and_then(|path| profile_expiry(&path))
        .map(|expiry| {
            let now = SystemTime::now();
            expiry <= now
                || expiry
                    .duration_since(now)
                    .ok()
                    .is_some_and(|d| d < Duration::from_secs(86400))
        })
        .unwrap_or(true); // absent = treat as expired

    let need_xcodebuild = is_manual_renew || cert_expired || profile_expired;

    if need_xcodebuild {
        // CERTIFICATE renewal: only when the cert itself is expired or
        // the user asked for a full manual refresh.  Normal profile-only
        // refreshes must NOT delete the certificate.
        if is_manual_renew || cert_expired {
            if let Some(ref id) = identity {
                delete_certificate(id);
            }
        }
        // PROFILE renewal: delete old profiles whenever we run xcodebuild
        // so a fresh one is always created.
        delete_existing_profiles();
        let mut child = Command::new("xcodebuild")
            .args([
                "-project",
                &xcodeproj.display().to_string(),
                "-allowProvisioningUpdates",
                "-quiet",
                "build",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("xcodebuild failed to start: {e}"))?;

        // Wait with 30-second timeout to prevent hanging.
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(30);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err("xcodebuild timed out after 30 seconds".to_string());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                Err(e) => {
                    let _ = child.kill();
                    break Err(format!("xcodebuild wait failed: {e}"));
                }
            }
        };

        let status = status?;
        if !status.success() {
            let output = child.wait_with_output().ok();
            let stderr = output
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stderr).to_string())
                .unwrap_or_default();
            return Err(format!("xcodebuild failed.\nstderr: {stderr}"));
        }

        // Clean up build artifacts created by xcodebuild.
        let build_dir = xcodeproj.parent().unwrap_or(&xcodeproj).join("build");
        if build_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&build_dir);
        }
    }

    // ------------------------------------------------------------------
    // 3.  After xcodebuild, find identity + Team ID (now should exist).
    //     If we already had them from step 1, reuse them.
    // ------------------------------------------------------------------
    let (identity, team_id) = match (identity, team_id) {
        (Some(id), Some(tid)) => (id, tid),
        _ => {
            let id = find_identity_name()
                .ok_or_else(|| "No Apple Development signing identity found".to_string())?;
            let tid = find_team_id(&id)
                .ok_or_else(|| "Could not extract Team ID from certificate".to_string())?;
            (id, tid)
        }
    };

    // ------------------------------------------------------------------
    // 4.  Re-inject the resolved Team ID into the pbxproj.  Covers the
    //     case where the identity was freshly created by xcodebuild in
    //     step 2 (no Team ID was known before).
    // ------------------------------------------------------------------
    if let Err(e) = inject_team_id(&xcodeproj, &team_id) {
        log_signing_error(&e);
    }

    // ------------------------------------------------------------------
    // 5.  Find the provisioning profile for our bundle ID.
    // ------------------------------------------------------------------
    let profile_path = find_profile_path()
        .ok_or_else(|| "No provisioning profile found for org.keestart.keestart".to_string())?;

    // ------------------------------------------------------------------
    // 6.  Embed the provisioning profile into the .app bundle.
    // ------------------------------------------------------------------
    std::fs::copy(
        &profile_path,
        app_path.join("Contents/embedded.provisionprofile"),
    )
    .map_err(|e| format!("Could not embed provisioning profile: {e}"))?;

    // ------------------------------------------------------------------
    // 7.  Generate the entitlements plist with the correct Team ID.
    // ------------------------------------------------------------------
    let entitlements_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>com.apple.application-identifier</key>\n\
             <string>{team_id}.{bundle_id}</string>\n\
             <key>keychain-access-groups</key>\n\
             <array>\n\
                 <string>{team_id}.{bundle_id}</string>\n\
             </array>\n\
         </dict>\n\
         </plist>\n",
        team_id = team_id,
        bundle_id = BUNDLE_ID,
    );
    let ent_path = app_path.join("Contents/Resources/keestart-entitlements.plist");
    std::fs::write(&ent_path, entitlements_xml.as_bytes())
        .map_err(|e| format!("Could not write entitlements: {e}"))?;

    // ------------------------------------------------------------------
    // 8.  Codesign the .app bundle with the entitlements.
    // ------------------------------------------------------------------
    let status = Command::new("codesign")
        .args(["--force", "--deep", "--entitlements"])
        .arg(&ent_path)
        .args(["--identifier", BUNDLE_ID])
        .args(["--sign", &identity])
        .arg(app_path)
        .status()
        .map_err(|e| format!("codesign failed: {e}"))?;
    if !status.success() {
        return Err("codesign failed".into());
    }

    // Clean up the temporary entitlements file.
    let _ = std::fs::remove_file(&ent_path);

    // Record the injected Team ID so the post-re-exec process can include it
    // in the signing notification. The env var survives `exec()`.
    std::env::set_var(SIGNING_TEAM_ID_ENV, &team_id);
    Ok(true)
}

// ---------------------------------------------------------------------------
// Provisioning profile helpers
// ---------------------------------------------------------------------------

/// Delete the Apple Development certificate identified by `identity`.
///
/// Uses `security find-certificate -c <name> -Z` to get the SHA-1 hash,
/// then `security delete-certificate -Z <hash>` to remove it from the
/// keychain. This forces `xcodebuild` to create a fresh certificate.
fn delete_certificate(identity: &str) {
    // Get the SHA-1 hash of the certificate.
    let output = Command::new("security")
        .args(["find-certificate", "-c", identity, "-Z"])
        .output();
    let hash = match output {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            // The SHA-1 hash is on a line containing "SHA-1 hash:".
            stdout
                .lines()
                .find(|l| l.contains("SHA-1 hash:"))
                .and_then(|l| l.trim().strip_prefix("SHA-1 hash:"))
                .map(|s| s.trim().to_string())
        }
        _ => None,
    };

    if let Some(h) = hash {
        eprintln!("keestart: deleting old certificate (SHA-1: {h})");
        let status = Command::new("security")
            .args(["delete-certificate", "-Z", &h])
            .status();
        match status {
            Ok(s) if s.success() => {
                eprintln!("keestart: deleted certificate '{identity}'");
            }
            Ok(s) => {
                log_signing_error(&format!("Could not delete old certificate (exit: {})", s));
            }
            Err(e) => {
                log_signing_error(&format!("Could not delete old certificate: {e}"));
            }
        }
    } else {
        log_signing_error(&format!(
            "Could not find SHA-1 hash for certificate '{identity}' — certificate was not deleted"
        ));
    }
}

/// Delete all provisioning profiles for our bundle ID.
fn delete_existing_profiles() {
    let home_dir = std::env::var("HOME").unwrap_or_default();
    let home = Path::new(&home_dir);
    for dir_rel in PROFILE_DIRS {
        let dir = home.join(dir_rel);
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()).unwrap_or("") != "provisionprofile" {
                continue;
            }
            let Ok(output) = Command::new("security")
                .args(["cms", "-D", "-i"])
                .arg(&path)
                .output()
            else {
                continue;
            };
            if String::from_utf8_lossy(&output.stdout).contains(BUNDLE_ID) {
                let _ = std::fs::remove_file(&path);
                eprintln!("keestart: deleted old profile: {}", path.display());
            }
        }
    }
}

/// Find the path to the provisioning profile for our bundle ID.
///
/// Searches the standard macOS provisioning profile directories:
/// - `~/Library/MobileDevice/Provisioning Profiles/`
/// - `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`
///
/// Returns the path of the first profile found that contains our bundle ID.
fn find_profile_path() -> Option<PathBuf> {
    let home_dir = std::env::var("HOME").unwrap_or_default();
    let home = Path::new(&home_dir);
    for dir_rel in PROFILE_DIRS {
        let dir = home.join(dir_rel);
        if !dir.is_dir() {
            log_signing_error(&format!("Profile directory not found: {}", dir_rel));
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                log_signing_error(&format!(
                    "Could not read profile directory {}: {e}",
                    dir.display()
                ));
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()).unwrap_or("") != "provisionprofile" {
                continue;
            }
            // Parse the profile with security cms to check the bundle ID.
            let output = match Command::new("security")
                .args(["cms", "-D", "-i"])
                .arg(&path)
                .output()
            {
                Ok(o) => o,
                Err(e) => {
                    log_signing_error(&format!("security cms failed for {}: {e}", path.display()));
                    continue;
                }
            };
            if !output.status.success() {
                log_signing_error(&format!(
                    "security cms exited with status {} for {}",
                    output.status,
                    path.display()
                ));
                continue;
            }
            if String::from_utf8_lossy(&output.stdout).contains(BUNDLE_ID) {
                return Some(path);
            }
        }
    }
    log_signing_error("No provisioning profile found for org.keestart.keestart");
    None
}

// ---------------------------------------------------------------------------
// App bundle discovery and re-exec
// ---------------------------------------------------------------------------

/// Re-exec into the `.app` bundle's binary so the new process has the
/// valid code signature and entitlements. Replaces the current process
/// via `exec()` — only returns on error.
pub fn reexec_into_app(app: &Path, args: &[String]) -> ! {
    use std::os::unix::process::CommandExt;

    let app_binary = app.join("Contents/MacOS/keestart");
    if !app_binary.is_file() {
        eprintln!("keestart: app binary not found at {}", app_binary.display());
        std::process::exit(1);
    }
    let err = std::process::Command::new(&app_binary)
        .env(SIGNING_PERFORMED_ENV, "1")
        .args(&args[1..]) // skip argv[0]
        .exec();
    eprintln!("keestart: could not re-exec: {err}");
    std::process::exit(1);
}

/// Find the `.app` bundle root directory.
///
/// Resolution order:
/// 1. Walk up from `current_exe()` looking for a `Contents/` ancestor
/// 2. Fallback: look for `KeeStart.app` next to the executable
pub fn find_app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;

    // Walk up from current exe looking for Contents/ directory.
    for ancestor in exe.ancestors() {
        if ancestor.file_name().is_some_and(|n| n == "Contents") {
            if let Some(parent) = ancestor.parent() {
                return Some(parent.to_path_buf());
            }
        }
    }

    // Fallback: look for .app next to the exe (e.g. when running bare binary).
    let exe_dir = exe.parent()?;
    let candidate = exe_dir.join("KeeStart.app");
    if candidate.is_dir() {
        return Some(candidate);
    }

    None
}

/// If the current process is running from a bare (unsigned) binary but a
/// signed `.app` bundle with the required provisioning profile exists in the
/// same directory, automatically exec the `.app` bundle's binary instead so
/// the user always gets a persistent, entitlement-backed SEP key without
/// manual .app launching.
///
/// The check avoids re-execing if we're already inside `Contents/MacOS`,
/// which would indicate we're already running from the .app bundle.
pub fn reroute_to_signed_app_if_available() {
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    let Ok(exe) = std::env::current_exe() else {
        return;
    };

    // If we're already inside Contents/MacOS, we're running from the .app
    // bundle — nothing to do.
    if exe
        .ancestors()
        .any(|a| a.file_name().is_some_and(|n| n == "Contents"))
    {
        return;
    }

    // Look for KeeStart.app next to the bare binary's directory.
    let app = exe.parent().unwrap_or(Path::new(".")).join("KeeStart.app");
    let app_binary = app.join("Contents/MacOS/keestart");
    if !app_binary.is_file() {
        return;
    }

    // Quick check: does the bundle have the required entitlements?
    let has_entitlement = Command::new("codesign")
        .args(["-d", "--entitlements", "-"])
        .arg(&app)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("keychain-access-groups"))
        .unwrap_or(false);

    if has_entitlement {
        eprintln!("keestart: auto-rerouting to signed KeeStart.app");
        // exec() replaces the current process — only returns on error.
        let err = Command::new(&app_binary)
            .args(std::env::args().skip(1))
            .exec();
        eprintln!("keestart: could not exec KeeStart.app: {err}");
        std::process::exit(1);
    }
    // No signed app bundle found — stay on the current binary, which will fail
    // the SEP capability probe and show the Refused screen.
}
