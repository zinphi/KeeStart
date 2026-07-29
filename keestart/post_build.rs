//! `post_build.rs` — macOS app bundling for keestart.
//!
//! Run via `cargo post build` (requires `cargo-post` and `cargo-bundle`).
//! 1. Finds the Team ID (from existing cert or placeholder).
//! 2. Calls `cargo bundle` to create the `.app` bundle.
//! 3. Copies the Xcode project into the `.app` for runtime code signing.
//! 4. Injects Team ID into the project.pbxproj INSIDE the .app bundle.
//!
//! Actual code signing happens at runtime in `macos_cert.rs`.

fn main() {
    if let Err(e) = run() {
        eprintln!("[ERROR] Failed: {e}");
        std::process::exit(1);
    }
    eprintln!("[OK] Done");
}

fn run() -> Result<(), String> {
    // ── Dispatch by target OS ──────────────────────────────────────────
    #[cfg(target_os = "macos")]
    {
        macos_post_build()?;
    }

    #[cfg(target_os = "linux")]
    {
        linux_post_build()?;
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        eprintln!("[SKIP] No post-build steps for this target OS");
    }

    Ok(())
}

// -----------------------------------------------------------------------
// macOS: app bundling + code signing project injection
// -----------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn macos_post_build() -> Result<(), String> {
    use std::env;
    use std::path::PathBuf;
    use std::process::Command;

    let total_steps = 4u32;
    let mut step = 0u32;

    // 1/4  Find Team ID
    step += 1;
    eprintln!("[{step}/{total_steps}] Finding Team ID...");
    let team_id = find_team_id().unwrap_or_else(|_| "__TEAM_ID_PLACEHOLDER__".to_string());
    eprintln!("  -> Team ID: {team_id}");

    let manifest_dir = PathBuf::from(
        env::var("CRATE_MANIFEST_DIR")
            .or_else(|_| env::var("CARGO_MANIFEST_DIR"))
            .unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string()),
    );

    // 2/4  cargo bundle
    step += 1;
    eprintln!("[{step}/{total_steps}] Running cargo bundle...");
    let build_cmd = env::var("CRATE_BUILD_COMMAND").unwrap_or_else(|_| "cargo build".to_string());
    let mut bundle_args: Vec<&str> = vec!["bundle", "--format", "osx"];
    if build_cmd.contains("--release") {
        bundle_args.push("--release");
    }
    let status = Command::new("cargo")
        .args(&bundle_args)
        .current_dir(&manifest_dir)
        .status()
        .map_err(|e| format!("cargo bundle failed: {e}"))?;
    if !status.success() {
        return Err("cargo bundle failed".to_string());
    }
    eprintln!("  -> Bundle created");

    // 3/4  Copy Xcode project into .app for runtime signing
    step += 1;
    eprintln!("[{step}/{total_steps}] Copying Xcode project into .app bundle...");
    let out_dir = env::var("CRATE_OUT_DIR").unwrap_or_else(|_| {
        let target_dir = env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_string());
        let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
        format!("{target_dir}/{profile}")
    });
    let out_path = PathBuf::from(&out_dir);
    let app_dir = out_path.join("bundle/osx/keestart.app");
    if !app_dir.is_dir() {
        return Err(format!("bundle not found at {}", app_dir.display()));
    }

    let macos_support_dir = manifest_dir.join("../macos-support/KeeStartSign");
    let resources_dir = app_dir.join("Contents/Resources");
    let resources_keestart_dir = resources_dir.join("KeeStartSign");
    let _ = std::fs::remove_dir_all(&resources_keestart_dir);

    copy_dir_recursively(&macos_support_dir, &resources_keestart_dir)?;

    let pbxproj_check = resources_keestart_dir.join("KeeStartSign.xcodeproj/project.pbxproj");
    if !pbxproj_check.is_file() {
        return Err(format!(
            "project.pbxproj not found at {}",
            pbxproj_check.display()
        ));
    }
    let _ = std::fs::remove_dir_all(resources_keestart_dir.join("KeeStartSign.xcodeproj/build"));
    eprintln!("  -> Project copied");

    // 4/4  Inject Team ID into project.pbxproj INSIDE the .app bundle.
    step += 1;
    eprintln!("[{step}/{total_steps}] Injecting Team ID into bundled project...");
    let bundle_pbxproj =
        app_dir.join("Contents/Resources/KeeStartSign/KeeStartSign.xcodeproj/project.pbxproj");
    let template = std::fs::read_to_string(&bundle_pbxproj).map_err(|e| e.to_string())?;
    if template.contains("__TEAM_ID_PLACEHOLDER__") {
        let patched = template.replace("__TEAM_ID_PLACEHOLDER__", &team_id);
        std::fs::write(&bundle_pbxproj, patched.as_bytes()).map_err(|e| e.to_string())?;
        eprintln!("  -> Placeholder replaced in bundled project");
    } else {
        eprintln!("  -> Team ID already set, skipping");
    }

    eprintln!("  -> Bundled at {}", app_dir.display());
    Ok(())
}

// -----------------------------------------------------------------------
// Linux: set setgid bit for TPM access + install desktop icon
// -----------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn linux_post_build() -> Result<(), String> {
    use std::env;
    use std::path::PathBuf;
    use std::process::Command;

    eprintln!("[1/2] Setting capability for TPM access...");

    // Resolve the output directory (CRATE_OUT_DIR from cargo-post, or fallback).
    let out_dir = env::var("CRATE_OUT_DIR").unwrap_or_else(|_| {
        let target_dir = env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_string());
        let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
        format!("{target_dir}/{profile}")
    });
    let binary_path = PathBuf::from(&out_dir).join("keestart");

    if !binary_path.is_file() {
        eprintln!("  [WARN] Binary not found at {}", binary_path.display());
        eprintln!("  [INFO] To enable TPM access without extra privileges, run:");
        eprintln!(
            "         sudo setcap cap_dac_override=ep {}",
            binary_path.display()
        );
        return Ok(());
    }

    // Use Linux capabilities instead of setgid:
    //   cap_dac_override=ep — bypass file read/write DAC checks.
    // This grants /dev/tpmrm0 access WITHOUT changing the effective GID,
    // so D-Bus (xdg-desktop-portal) file dialogs still work correctly.

    // Check if the capability is already set.
    let getcap = Command::new("getcap")
        .arg(&binary_path)
        .output()
        .map_err(|e| format!("getcap failed: {e}"))?;

    let already_set = String::from_utf8_lossy(&getcap.stdout)
        .lines()
        .any(|line| line.contains("cap_dac_override=ep"));

    if already_set {
        eprintln!("  -> capability already set on {}", binary_path.display());
    } else {
        // Try setcap directly first, then via sudo if that fails.
        let setcap = Command::new("setcap")
            .args(["cap_dac_override=ep", &binary_path.to_string_lossy()])
            .stderr(std::process::Stdio::null())
            .status()
            .ok();

        if setcap.map_or(false, |s| s.success()) {
            eprintln!("  -> capability set on {}", binary_path.display());
        } else {
            // Try via sudo (will prompt for password via inherited tty).
            let sudo_setcap = Command::new("sudo")
                .args([
                    "setcap",
                    "cap_dac_override=ep",
                    &binary_path.to_string_lossy(),
                ])
                .spawn()
                .and_then(|mut child| child.wait());

            if sudo_setcap.map_or(false, |s| s.success()) {
                eprintln!(
                    "  -> capability set on {} (via sudo)",
                    binary_path.display()
                );
            } else {
                eprintln!("  [INFO] Run once to enable TPM access without extra privileges:");
                eprintln!(
                    "         sudo setcap cap_dac_override=ep {}",
                    binary_path.display()
                );
            }
        }
    }

    // ── 2/2 Install desktop icon + .desktop file ───────────────────
    eprintln!("[2/2] Installing desktop icon and .desktop file...");

    // The build.rs generates KeeStartLogo.png inside CRATE_MANIFEST_DIR.
    // CRATE_MANIFEST_DIR is set by cargo-post to the actual source manifest dir.
    let manifest_dir = env::var("CRATE_MANIFEST_DIR")
        .or_else(|_| env::var("CARGO_MANIFEST_DIR"))
        .map(PathBuf::from)
        .map_err(|_| "neither CRATE_MANIFEST_DIR nor CARGO_MANIFEST_DIR is set".to_string())?;
    let icon_src = manifest_dir.join("KeeStartLogo.png");

    if !icon_src.is_file() {
        eprintln!(
            "  [INFO] KeeStartLogo.png not found at {}",
            icon_src.display()
        );
        eprintln!("  (the build script should generate it — run `cargo build` first)");
        return Ok(());
    }

    // XDG icon destination: ~/.local/share/icons/hicolor/512x512/apps/
    let home = env::var("HOME").map_err(|_| "HOME not set".to_string())?;
    let share_dir = PathBuf::from(&home).join(".local").join("share");

    let icon_dir = share_dir
        .join("icons")
        .join("hicolor")
        .join("512x512")
        .join("apps");
    let icon_dest = icon_dir.join("keestart.png");
    std::fs::create_dir_all(&icon_dir).map_err(|e| format!("create icon dir: {e}"))?;
    std::fs::copy(&icon_src, &icon_dest).map_err(|e| format!("copy icon: {e}"))?;
    eprintln!("  -> Icon installed to {}", icon_dest.display());

    // Install a .desktop file so Nautilus shows the icon for the binary.
    let apps_dir = share_dir.join("applications");
    let desktop_dest = apps_dir.join("keestart.desktop");

    // Resolve a canonical absolute path for Exec (follow symlinks).
    let exe_canonical = binary_path.canonicalize().unwrap_or(binary_path.clone());
    let desktop_contents = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=KeeStart\n\
         Comment=Hardware-backed KeePassXC auto-unlock\n\
         Icon=keestart\n\
         Exec={}\n\
         Categories=Utility;Security;\n\
         Terminal=false\n",
        exe_canonical.display(),
    );

    std::fs::create_dir_all(&apps_dir).map_err(|e| format!("create apps dir: {e}"))?;
    std::fs::write(&desktop_dest, &desktop_contents)
        .map_err(|e| format!("write .desktop file: {e}"))?;
    eprintln!("  -> .desktop file installed to {}", desktop_dest.display());

    Ok(())
}

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

#[cfg(target_os = "macos")]
/// Recursively copy a directory tree using only Rust's std::fs.
///
/// Creates the destination directory if it doesn't exist, then iterates
/// over all entries in the source. Directories are recursively copied;
/// regular files are copied directly. No symlink handling — the Xcode
/// project template doesn't contain symlinks.
fn copy_dir_recursively(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!("source not a directory: {}", src.display()));
    }
    // Ensure the destination directory exists before copying contents.
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;

    // Iterate over all entries in the source directory.
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let file_type = entry.file_type().map_err(|e| e.to_string())?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_dir() {
            // Recurse into subdirectories (handles xcodeproj/xcworkspace nesting).
            copy_dir_recursively(&src_path, &dst_path)?;
        } else {
            // Copy regular files.
            std::fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
/// Extract the Apple Development Team ID from the code signing certificate.
///
/// Uses `security find-identity` to list signing identities, locates the
/// first "Apple Development:" entry, then pipes the certificate through
/// `openssl x509 -subject` to extract the `OU=` field (the Team ID).
///
/// If no Apple Development identity is found, returns a descriptive error
/// asking the user to add their Apple ID in Xcode Preferences.
fn find_team_id() -> Result<String, String> {
    use std::process::Command;

    // ── List code signing identities ──────────────────────────────────
    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout);

    // ── Find the first Apple Development identity ────────────────────
    // The output format is: 1) HASH "Apple Development: email@example.com (TEAMID)"
    // We extract the name between the quotes.
    let identity = stdout
        .lines()
        .find(|l| l.contains("Apple Development:"))
        .and_then(|l| {
            let start = l.find('"')?;
            let rest = &l[start + 1..];
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        })
        .ok_or_else(|| {
            "No Apple Development signing identity found.\n\
             Open Xcode → Preferences → Accounts → add your Apple ID."
                .to_string()
        })?;

    // ── Export the certificate in PEM format ─────────────────────────
    let cert_output = Command::new("security")
        .args(["find-certificate", "-c", &identity, "-p"])
        .output()
        .map_err(|e| e.to_string())?;
    let pem = String::from_utf8_lossy(&cert_output.stdout);

    // ── Pipe PEM to openssl to read the subject ──────────────────────
    let subject = Command::new("openssl")
        .args(["x509", "-subject", "-noout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())
        .and_then(|mut child| {
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(pem.as_bytes())
                .map_err(|e| e.to_string())?;
            child.wait_with_output().map_err(|e| e.to_string())
        })?;

    // ── Extract OU= field from subject (e.g. "OU=PBGCKVANB7") ───────
    let subject_str = String::from_utf8_lossy(&subject.stdout);
    subject_str
        .split(',')
        .find_map(|part| {
            let trimmed = part.trim();
            trimmed
                .strip_prefix("OU=")
                .or_else(|| trimmed.strip_prefix("OU = "))
        })
        .map(|s| s.to_string())
        .ok_or_else(|| "could not extract Team ID from certificate".to_string())
}
