//! `post_build.rs` — macOS code-signing for keestart.
//!
//! Run via `cargo post build` (requires `cargo-post` and `cargo-bundle`).
//! 1. Checks for Apple Development certificate + extracts Team ID.
//! 2. Injects Team ID into `macos-support/keestart/keestart.xcodeproj`.
//! 3. Ensures a provisioning profile exists (creates one via xcodebuild if needed).
//! 4. Calls `cargo bundle` to create the `.app` bundle.
//! 5. Embeds the provisioning profile + entitlements plist.
//! 6. Codesigns the `.app` with `keychain-access-groups`.

fn main() {
    if let Err(e) = run() {
        eprintln!("post_build: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    use std::env;
    use std::path::PathBuf;
    use std::process::Command;

    // ------------------------------------------------------------------
    // 1.  Cert check + Team ID
    // ------------------------------------------------------------------
    let team_id = find_team_id()?;

    // ------------------------------------------------------------------
    // 2.  Inject Team ID into Xcode project template
    // ------------------------------------------------------------------
    // cargo-post sets CRATE_MANIFEST_DIR to the package root.
    let manifest_dir = PathBuf::from(
        env::var("CRATE_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string()),
    );
    let xcode_project = manifest_dir.join("../macos-support/keestart/keestart.xcodeproj");
    let pbxproj = xcode_project.join("project.pbxproj");
    let template = std::fs::read_to_string(&pbxproj).map_err(|e| e.to_string())?;
    if template.contains("__TEAM_ID_PLACEHOLDER__") {
        let patched = template.replace("__TEAM_ID_PLACEHOLDER__", &team_id);
        std::fs::write(&pbxproj, patched.as_bytes()).map_err(|e| e.to_string())?;
    }

    // ------------------------------------------------------------------
    // 3.  Provisioning profile
    // ------------------------------------------------------------------
    if !provisioning_profile_exists() {
        println!("post_build: creating provisioning profile via xcodebuild...");
        let status = Command::new("xcodebuild")
            .args([
                "-project",
                &xcode_project.display().to_string(),
                "-allowProvisioningUpdates",
                "-quiet",
                "build",
            ])
            .stderr(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("xcodebuild failed: {e}"))?;
        if !status.success() {
            return Err("xcodebuild failed — sign into Xcode → Preferences → Accounts".into());
        }
        let build_dir = xcode_project
            .parent()
            .unwrap_or(&xcode_project)
            .join("build");
        if build_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&build_dir);
        }
    }

    // ------------------------------------------------------------------
    // 4.  cargo bundle
    // ------------------------------------------------------------------
    println!("post_build: running cargo bundle...");
    let status = Command::new("cargo")
        .args(["bundle", "--format", "osx"])
        .current_dir(&manifest_dir)
        .status()
        .map_err(|e| format!("cargo bundle failed: {e}"))?;
    if !status.success() {
        return Err("cargo bundle failed".into());
    }

    // ------------------------------------------------------------------
    // 5.  Find the bundled .app and the provisioning profile
    // ------------------------------------------------------------------
    let profile_path = find_profile_path()
        .ok_or_else(|| "no provisioning profile found for org.keestart.keestart".to_string())?;

    // cargo-bundle puts the .app in target/debug/bundle/osx/ or target/release/bundle/osx/
    let target_dir = manifest_dir.join("../target");
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".into());
    let app_dir = target_dir.join(&profile).join("bundle/osx/keestart.app");
    if !app_dir.is_dir() {
        return Err(format!("bundle not found at {}", app_dir.display()));
    }

    // ------------------------------------------------------------------
    // 6.  Embed provisioning profile
    // ------------------------------------------------------------------
    std::fs::copy(
        &profile_path,
        app_dir.join("Contents/embedded.provisionprofile"),
    )
    .map_err(|e| format!("could not embed provisioning profile: {e}"))?;

    // ------------------------------------------------------------------
    // 7.  Entitlements plist
    // ------------------------------------------------------------------
    let bundle_id = "org.keestart.keestart";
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
         </plist>\n"
    );
    let ent_path = target_dir
        .join(&profile)
        .join("keestart-entitlements.plist");
    std::fs::write(&ent_path, entitlements_xml.as_bytes())
        .map_err(|e| format!("could not write entitlements: {e}"))?;

    // ------------------------------------------------------------------
    // 8.  Codesign
    // ------------------------------------------------------------------
    let identity = find_identity()?;
    println!("post_build: signing {}...", app_dir.display());
    let status = Command::new("codesign")
        .args(["--force", "--deep", "--entitlements"])
        .arg(&ent_path)
        .args(["--identifier", bundle_id])
        .args(["--sign", &identity])
        .arg(&app_dir)
        .status()
        .map_err(|e| format!("codesign failed: {e}"))?;
    if !status.success() {
        return Err("codesign failed".into());
    }

    let _ = std::fs::remove_file(&ent_path);
    println!("post_build: signed {}", app_dir.display());
    Ok(())
}

// -----------------------------------------------------------------------
// Helpers (same logic that was in build.rs)
// -----------------------------------------------------------------------

fn find_identity() -> Result<String, String> {
    use std::process::Command;
    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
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
        })
}

fn find_team_id() -> Result<String, String> {
    use std::process::Command;

    let identity = find_identity()?;
    let cert_output = Command::new("security")
        .args(["find-certificate", "-c", &identity, "-p"])
        .output()
        .map_err(|e| e.to_string())?;
    let pem = String::from_utf8_lossy(&cert_output.stdout);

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

fn provisioning_profile_exists() -> bool {
    use std::path::Path;
    use std::process::Command;

    let home_dir = std::env::var("HOME").unwrap_or_default();
    let home = Path::new(&home_dir);
    let dirs = [
        home.join("Library/MobileDevice/Provisioning Profiles"),
        home.join("Library/Developer/Xcode/UserData/Provisioning Profiles"),
    ];

    for dir in &dirs {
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
            if String::from_utf8_lossy(&output.stdout).contains("org.keestart.keestart") {
                return true;
            }
        }
    }
    false
}

fn find_profile_path() -> Option<std::path::PathBuf> {
    use std::path::Path;
    use std::process::Command;

    let home_dir = std::env::var("HOME").unwrap_or_default();
    let home = Path::new(&home_dir);
    let dirs = [
        home.join("Library/MobileDevice/Provisioning Profiles"),
        home.join("Library/Developer/Xcode/UserData/Provisioning Profiles"),
    ];

    for dir in &dirs {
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
            if String::from_utf8_lossy(&output.stdout).contains("org.keestart.keestart") {
                return Some(path);
            }
        }
    }
    None
}
