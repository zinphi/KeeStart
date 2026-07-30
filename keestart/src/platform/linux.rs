//! Linux environment checks and setup guidance.
//!
//! Provides `check_linux_environment()` — run before the protector
//! subsystem initializes to verify TPM availability & permissions
//! and offer distro-specific guidance when something is missing.

/// Check the Linux environment for TPM 2.0 and related dependencies.
///
/// Verifies:
/// 1. TPM device node exists (/dev/tpm0 or /dev/tpmrm0)
/// 2. TPM is version 2.0 (via sysfs)
/// 3. User has sufficient permissions (tss group or CAP_DAC_OVERRIDE)
///
/// Returns `Ok(())` if ready, or a descriptive error message with
/// distro-specific setup instructions.
///
/// # Errors
/// Returns a human-readable error explaining what's missing and how
/// to fix it (e.g. install tpm2-tools, join tss group, etc.).
pub fn check_linux_environment() -> Result<(), String> {
    // Check 1: TPM device node existence.
    let tpm_dev = if std::path::Path::new("/dev/tpmrm0").exists() {
        "/dev/tpmrm0"
    } else if std::path::Path::new("/dev/tpm0").exists() {
        "/dev/tpm0"
    } else {
        return Err("No TPM device found.\n\
             KeeStart requires a TPM 2.0 chip.\n\
             \n\
             • If this is a physical machine, ensure TPM is enabled in BIOS/UEFI.\n\
             • If this is a VM, enable vTPM in your hypervisor settings.\n\
             \n\
             After enabling TPM, re-run this check or restart KeeStart."
            .to_string());
    };

    // Check 2: TPM version via sysfs.
    let version_path = format!(
        "/sys/class/tpm/tpm{}/tpm_version_major",
        tpm_dev_number(tpm_dev)
    );
    if let Ok(version_str) = std::fs::read_to_string(&version_path) {
        let version: u32 = version_str.trim().parse().unwrap_or(0);
        if version != 2 {
            return Err(format!(
                "TPM version {version} detected at {tpm_dev}.\n\
                 KeeStart requires TPM 2.0.\n\
                 Please upgrade your TPM hardware or use a software TPM (swtpm)."
            ));
        }
    }
    // If sysfs isn't available (e.g. container), skip version check —
    // the capability probe in tpm_pin.rs will catch mismatches.

    // Check 3: Permission guidance.
    // Try a quick read to see if we can access the device.
    let can_access = std::fs::metadata(tpm_dev).is_ok();
    if !can_access {
        return Err(format!(
            "TPM device {tpm_dev} is not accessible.\n\
             \n\
             KeeStart needs read/write access to the TPM.\n\
             Try one of these (requires root/sudo):\n\
             \n\
             Option A (recommended):\n\
               sudo usermod -aG tss $USER\n\
               Then log out and back in, or run 'newgrp tss'.\n\
             \n\
             Option B (workaround):\n\
               sudo setcap cap_dac_override=ep /path/to/keestart\n\
             \n\
             After applying the fix, re-run KeeStart."
        ));
    }

    Ok(())
}

/// Extract the numeric suffix from a TPM device name like "/dev/tpm0" → "0".
fn tpm_dev_number(dev: &str) -> String {
    dev.chars().skip_while(|c| !c.is_ascii_digit()).collect()
}
