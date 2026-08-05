//! `post_build.rs` — macOS app bundling + Linux TPM capability for keestart.
//!
//! Run via `cargo post build` (requires `cargo-post` and `cargo-bundle`).
//! macOS: bundles .app, copies Xcode project, injects Team ID.
//! Linux: sets TPM capabilities on the built binary for immediate dev use.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

// `std::fs` is only used by the macOS bundling/codesign steps.
#[cfg(target_os = "macos")]
use std::fs;

fn main() {
    if let Err(e) = run() {
        eprintln!("[ERROR] Failed: {e}");
        std::process::exit(1);
    }
    eprintln!("[OK] Done");
}

fn run() -> Result<(), String> {
    let manifest_dir = env::var("CRATE_MANIFEST_DIR")
        .or_else(|_| env::var("CARGO_MANIFEST_DIR"))
        .map(PathBuf::from)
        .map_err(|_| "neither CRATE_MANIFEST_DIR nor CARGO_MANIFEST_DIR is set".to_string())?;

    #[cfg(target_os = "macos")]
    {
        macos_post_build(&manifest_dir)?;
    }

    #[cfg(target_os = "linux")]
    {
        linux_post_build(&manifest_dir)?;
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
fn macos_post_build(manifest_dir: &Path) -> Result<(), String> {
    let total_steps = 4u32;
    let mut step = 0u32;

    // 1/4  Find Team ID
    step += 1;
    eprintln!("[{step}/{total_steps}] Finding Team ID...");
    let team_id = find_team_id().unwrap_or_else(|_| "__TEAM_ID_PLACEHOLDER__".to_string());
    eprintln!("  -> Team ID: {team_id}");

    // 2/4  cargo bundle — `--format osx` produces only the .app bundle.
    // Without it, cargo-bundle also creates a .dmg (invoking `hdiutil`,
    // whose verbose partition-table output isn't needed here).
    step += 1;
    eprintln!("[{step}/{total_steps}] Running cargo bundle...");
    {
        let status = Command::new("cargo")
            .args(["bundle", "--release", "--format", "osx"])
            .current_dir(manifest_dir)
            .status()
            .map_err(|e| format!("cargo bundle: {e}"))?;
        if !status.success() {
            return Err("cargo bundle failed".to_string());
        }
    }

    // 3/4  Copy Xcode project into .app bundle
    step += 1;
    eprintln!("[{step}/{total_steps}] Copying Xcode project into .app...");
    // In a Cargo workspace, the target directory lives at the workspace root,
    // not at the member crate's manifest dir — `cargo bundle` resolves the
    // workspace root internally, so we must too when locating the produced .app.
    let app_dir = find_workspace_root(manifest_dir)
        .join("target")
        .join("release")
        .join("bundle")
        .join("osx")
        .join("keestart.app");
    if !app_dir.is_dir() {
        return Err(format!("App bundle not found at {}", app_dir.display()));
    }
    let src_xcode = manifest_dir
        .parent()
        .unwrap()
        .join("macos-support")
        .join("KeeStartSign");
    let dst_xcode = app_dir
        .join("Contents")
        .join("Resources")
        .join("KeeStartSign");
    copy_dir_recursively(&src_xcode, &dst_xcode)?;

    // 4/4  Inject Team ID into project.pbxproj inside .app
    step += 1;
    eprintln!("[{step}/{total_steps}] Injecting Team ID into project.pbxproj...");
    let pbxproj = dst_xcode
        .join("KeeStartSign.xcodeproj")
        .join("project.pbxproj");
    let content = fs::read_to_string(&pbxproj).map_err(|e| format!("read pbxproj: {e}"))?;
    let content = content.replace("__TEAM_ID_PLACEHOLDER__", &team_id);
    fs::write(&pbxproj, &content).map_err(|e| format!("write pbxproj: {e}"))?;

    Ok(())
}

// -----------------------------------------------------------------------
// Linux: TPM capabilities on the built binary (dev convenience)
// -----------------------------------------------------------------------
// Desktop integration (icons, .desktop file, gtk icon cache) is handled
// by linux-support/install.sh — not here. This function only sets TPM
// capabilities so the binary works immediately after `cargo build`
// without requiring `sudo` on every run.

#[cfg(target_os = "linux")]
fn linux_post_build(manifest_dir: &Path) -> Result<(), String> {
    let _ = manifest_dir;
    eprintln!("[1/1] Setting TPM capabilities...");

    let out_dir = env::var("CRATE_OUT_DIR").unwrap_or_else(|_| {
        let target_dir = env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_string());
        let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
        format!("{target_dir}/{profile}")
    });
    let binary_path = PathBuf::from(&out_dir).join("keestart");

    if !binary_path.is_file() {
        eprintln!("  [WARN] Binary not found at {}", binary_path.display());
        return Ok(());
    }

    let getcap = Command::new("getcap")
        .arg(&binary_path)
        .output()
        .map_err(|e| format!("getcap failed: {e}"))?;
    let already_set = String::from_utf8_lossy(&getcap.stdout)
        .lines()
        .any(|l| l.contains("cap_dac_override=ep"));

    if already_set {
        eprintln!("  -> capability already set on {}", binary_path.display());
        return Ok(());
    }

    let setcap = Command::new("setcap")
        .args(["cap_dac_override=ep", &binary_path.to_string_lossy()])
        .stderr(std::process::Stdio::null())
        .status()
        .ok();

    if setcap.map_or(false, |s| s.success()) {
        eprintln!("  -> capability set on {}", binary_path.display());
        return Ok(());
    }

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

    Ok(())
}

// -----------------------------------------------------------------------
// Helpers (macOS only)
// -----------------------------------------------------------------------

#[cfg(target_os = "macos")]
/// Find the workspace root containing `manifest_dir`.
///
/// Walks up from `manifest_dir` looking for a `Cargo.toml` that declares a
/// `[workspace]` section; if none is found, `manifest_dir` itself is the
/// workspace root (a standalone crate is its own implicit workspace).
fn find_workspace_root(manifest_dir: &Path) -> PathBuf {
    let mut dir = Some(manifest_dir);
    while let Some(d) = dir {
        let cargo_toml = d.join("Cargo.toml");
        if cargo_toml.is_file() {
            if let Ok(content) = fs::read_to_string(&cargo_toml) {
                if content.contains("[workspace]") {
                    return d.to_path_buf();
                }
            }
        }
        dir = d.parent();
    }
    manifest_dir.to_path_buf()
}

#[cfg(target_os = "macos")]
/// Recursively copy a directory tree using only Rust's std::fs.
fn copy_dir_recursively(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!("source not a directory: {}", src.display()));
    }
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let file_type = entry.file_type().map_err(|e| e.to_string())?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursively(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
/// Extract the Apple Development Team ID from the code signing certificate.
fn find_team_id() -> Result<String, String> {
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
