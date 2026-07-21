//! Secret-handling wrappers built on `secrecy`/`zeroize`.
//!
//! Anything that must never be logged or leaked (the store's master secret,
//! main-DB/keyfile passwords) is carried in these types rather than plain
//! `String`/`Vec<u8>`.

use secrecy::SecretBox;

pub use secrecy::{ExposeSecret, SecretString};

/// The store's master secret: a CSPRNG-derived, full-entropy 256-bit key.
///
/// This is never stored in plaintext; it only ever exists wrapped by a
/// hardware-backed Protector (introduced in a later phase).
pub type MasterSecret = SecretBox<[u8; 32]>;

/// Encode the master secret as a KDBX password string (lowercase hex).
///
/// `keepass`'s `DatabaseKey` only accepts a `&str` password, so the raw
/// 256-bit CSPRNG secret needs a text encoding to be usable as the private
/// store's KDF input. The store's KDF cost is deliberately low precisely
/// because this string is already full-entropy, not human-chosen (see
/// `kdbx::Store::new`).
#[must_use]
pub fn master_secret_to_password(secret: &MasterSecret) -> SecretString {
    use std::fmt::Write as _;
    let hex = secret
        .expose_secret()
        .iter()
        .fold(String::with_capacity(64), |mut acc, byte| {
            let _ = write!(acc, "{byte:02x}");
            acc
        });
    SecretString::from(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_all_32_bytes_as_lowercase_hex() {
        let secret: MasterSecret = SecretBox::new(Box::new([0xABu8; 32]));
        let password = master_secret_to_password(&secret);
        assert_eq!(password.expose_secret(), "ab".repeat(32));
    }
}
