//! An RSA-2048 public key in ADB's text form, as the phone stores and shows
//! it: AOSP's `RSAPublicKey` structure (`android_pubkey_encode`) in base64,
//! then a space and a label. Only the public key is encoded; nothing here
//! ever sees a private key.
use base64::Engine;

/// Bytes in the modulus of the only key size ADB accepts.
pub const MODULUS_BYTES: usize = 256;
const WORDS: usize = MODULUS_BYTES / 4;

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Not a 2048-bit odd modulus.
    Modulus,
}

/// ADB's text form of the public key with this big-endian modulus and
/// exponent, followed by `label`.
pub fn public_key_text(modulus_be: &[u8], exponent: u32, label: &str) -> Result<String, KeyError> {
    let modulus = modulus_words(modulus_be)?;
    let mut out = Vec::with_capacity(8 + 2 * MODULUS_BYTES + 4);
    out.extend_from_slice(&(WORDS as u32).to_le_bytes());
    out.extend_from_slice(&n0inv(modulus[0]).to_le_bytes());
    for word in modulus {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for word in rr(&modulus) {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(&exponent.to_le_bytes());
    Ok(format!(
        "{} {label}",
        base64::engine::general_purpose::STANDARD.encode(out)
    ))
}

/// The modulus as little-endian 32-bit words, refusing anything but an odd
/// number of exactly 2048 bits (a leading zero byte is allowed).
fn modulus_words(modulus_be: &[u8]) -> Result<[u32; WORDS], KeyError> {
    let bytes = match modulus_be {
        [0, rest @ ..] if rest.len() == MODULUS_BYTES => rest,
        bytes if bytes.len() == MODULUS_BYTES => bytes,
        _ => return Err(KeyError::Modulus),
    };
    if bytes[0] & 0x80 == 0 || bytes[MODULUS_BYTES - 1] & 1 == 0 {
        return Err(KeyError::Modulus);
    }
    let mut words = [0u32; WORDS];
    for (index, chunk) in bytes.rchunks(4).enumerate() {
        words[index] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    Ok(words)
}

/// -1 / n0 mod 2^32, for an odd n0 (Newton's iteration doubles the correct
/// bits each round: 3, 6, 12, 24, 48).
fn n0inv(n0: u32) -> u32 {
    let mut inverse = n0;
    for _ in 0..4 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inverse)));
    }
    inverse.wrapping_neg()
}

/// (2^2048)^2 mod n, by doubling 1 four thousand and ninety-six times.
fn rr(modulus: &[u32; WORDS]) -> [u32; WORDS] {
    let mut value = [0u32; WORDS];
    value[0] = 1;
    for _ in 0..(2 * MODULUS_BYTES * 8) {
        let mut carry = 0u32;
        for word in value.iter_mut() {
            let next = *word >> 31;
            *word = (*word << 1) | carry;
            carry = next;
        }
        if carry == 1 || !less(&value, modulus) {
            subtract(&mut value, modulus);
        }
    }
    value
}

fn less(a: &[u32; WORDS], b: &[u32; WORDS]) -> bool {
    for index in (0..WORDS).rev() {
        if a[index] != b[index] {
            return a[index] < b[index];
        }
    }
    false
}

fn subtract(a: &mut [u32; WORDS], b: &[u32; WORDS]) {
    let mut borrow = 0u64;
    for index in 0..WORDS {
        let difference = (a[index] as u64)
            .wrapping_sub(b[index] as u64)
            .wrapping_sub(borrow);
        a[index] = difference as u32;
        borrow = (difference >> 63) & 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed odd 2048-bit number standing in for a modulus.
    fn modulus() -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..MODULUS_BYTES).map(|i| (i * 7 + 13) as u8).collect();
        bytes[0] |= 0x80;
        bytes[MODULUS_BYTES - 1] |= 1;
        bytes
    }

    #[test]
    fn n0inv_is_minus_the_inverse() {
        for n0 in [1u32, 3, 0xffff_ffff, 0x1234_5679, 0x8000_0001] {
            assert_eq!(n0.wrapping_mul(n0inv(n0)), u32::MAX, "{n0:#x}");
        }
    }

    #[test]
    fn matches_an_independent_encoder() {
        // Computed with Python integers from AOSP's android_pubkey_encode:
        // words=64, n0inv=-n^-1 mod 2^32, n little-endian, rr=2^4096 mod n
        // little-endian, exponent 65537.
        let text = public_key_text(&modulus(), 65537, "enigm-scan").unwrap();
        assert_eq!(text, include_str!("key_vector.txt").trim_end());
    }

    #[test]
    fn refuses_moduli_adb_does_not_accept() {
        let mut even = modulus();
        even[MODULUS_BYTES - 1] &= !1;
        assert_eq!(public_key_text(&even, 65537, "x"), Err(KeyError::Modulus));
        let mut short = modulus();
        short[0] &= 0x7f;
        assert_eq!(public_key_text(&short, 65537, "x"), Err(KeyError::Modulus));
        assert_eq!(
            public_key_text(&modulus()[1..], 65537, "x"),
            Err(KeyError::Modulus)
        );
        let mut padded = vec![0u8];
        padded.extend(modulus());
        assert_eq!(
            public_key_text(&padded, 65537, "x").unwrap(),
            public_key_text(&modulus(), 65537, "x").unwrap()
        );
    }
}
