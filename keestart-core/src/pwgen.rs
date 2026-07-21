//! CSPRNG generation of the store's master secret.

use secrecy::SecretBox;

use crate::secret::MasterSecret;

/// Failed to gather enough operating-system randomness.
#[derive(Debug, thiserror::Error)]
#[error("failed to generate random bytes")]
pub struct PwgenError(#[from] getrandom::Error);

/// Generate a new CSPRNG (`OsRng`-equivalent), full-entropy 256-bit master
/// secret for `store.kdbx`.
///
/// # Errors
/// Returns an error if the operating system's random source could not be read.
pub fn generate_master_secret() -> Result<MasterSecret, PwgenError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(SecretBox::new(Box::new(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn generates_distinct_full_length_secrets() {
        let a = generate_master_secret().expect("random secret");
        let b = generate_master_secret().expect("random secret");
        assert_ne!(a.expose_secret(), b.expose_secret());
        assert_eq!(a.expose_secret().len(), 32);
    }
}
