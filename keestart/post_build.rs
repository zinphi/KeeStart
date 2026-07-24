//! `post_build.rs` — macOS app bundling for keestart.
//!
//! Run via `cargo post build` (requires `cargo-post` and `cargo-bundle`).
//! 1. Finds the Team ID (from existing cert or placeholder).
//! 2. Injects Team ID into `macos-support/keestart/keestart.xcodeproj`.
//! 3. Calls `cargo bundle` to create the `.app` bundle.
//! 4. Copies the Xcode project into the `.app` for runtime code signing.
//!
//! Actual code signing happens at runtime in `macos_cert.rs`.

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
    // 1.  Find Team ID
    // ------------------------------------------------------------------
    let team_id = find_team_id().unwrap_or_else(|_| "__TEAM_ID_PLACEHOLDER__".to_string());

    // ------------------------------------------------------------------
    // 2.  Inject Team ID into Xcode project template
    // ------------------------------------------------------------------
    let manifest_dir = PathBuf::from(
        env::var("CRATE_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string()),
    );
    let macos_support_dir = manifest_dir.join("../macos-support/keestart");
    let xcode_project = macos_support_dir.join("keestart.xcodeproj");
    let pbxproj = xcode_project.join("project.pbxproj");
    let template = std::fs::read_to_string(&pbxproj).map_err(|e| e.to_string())?;
    if template.contains("__TEAM_ID_PLACEHOLDER__") {
        let patched = template.replace("__TEAM_ID_PLACEHOLDER__", &team_id);
        std::fs::write(&pbxproj, patched.as_bytes()).map_err(|e| e.to_string())?;
    }

    // ------------------------------------------------------------------
    // 3.  cargo bundle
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
    // 4.  Copy Xcode project into .app for runtime signing
    // ------------------------------------------------------------------
    let target_dir = manifest_dir.join("../target");
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".into());
    let app_dir = target_dir.join(&profile).join("bundle/osx/keestart.app");
    if !app_dir.is_dir() {
        return Err(format!("bundle not found at {}", app_dir.display()));
    }

    let resources_dir = app_dir.join("Contents/Resources");
    let resources_keestart_dir = resources_dir.join("keestart");
    // Remove old copy if present.
    let _ = std::fs::remove_dir_all(&resources_keestart_dir);

    println!("post_build: copying Xcode project directory...");
    println!("  from: {}", macos_support_dir.display());
    println!("  to:   {}", resources_keestart_dir.display());

    // Copy the entire macos-support/keestart directory (contains .xcodeproj + Swift sources).
    copy_dir_recursively(&macos_support_dir, &resources_keestart_dir)?;

    // Verify the copy worked.
    let pbxproj_check = resources_keestart_dir.join("keestart.xcodeproj/project.pbxproj");
    if !pbxproj_check.is_file() {
        return Err(format!(
            "Xcode project copy verification failed: {} not found",
            pbxproj_check.display()
        ));
    }

    // Remove any build artifacts from the copied project.
    let _ = std::fs::remove_dir_all(resources_keestart_dir.join("keestart.xcodeproj/build"));

    println!("post_build: bundled at {}", app_dir.display());
    Ok(())
}

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

/// Recursively copy a directory using Rust's std::fs.
fn copy_dir_recursively(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!("source not a directory: {}", src.display()));
    }
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let file_type = entry.file_type().map_err(|e| e.to_string())?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursively(&src_path, &dst_path)?;
        } else {
            std::fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn find_team_id() -> Result<String, String> {
    use std::process::Command;

    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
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
