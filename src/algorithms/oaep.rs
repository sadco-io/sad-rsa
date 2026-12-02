//! Encryption and Decryption using [OAEP padding](https://datatracker.ietf.org/doc/html/rfc8017#section-7.1).
//!
use alloc::boxed::Box;
use alloc::vec::Vec;

use crypto_bigint::{Choice, CtAssign, CtEq, CtSelect};
use digest::{Digest, FixedOutputReset};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use super::mgf::{mgf1_xor, mgf1_xor_digest};
use crate::errors::{Error, Result};

/// Maximum label size (2^64 bits) for SHA-1 and SHA-256 hash functions.
///
/// In theory, other hash functions (e.g. SHA-512 and SHA-3) can process longer labels,
/// but such huge inputs are practically impossible on one machine, so we use this limit
/// for all hash functions.
const MAX_LABEL_LEN: u64 = 1 << 61;

#[inline]
fn encrypt_internal<R: TryCryptoRng + ?Sized, MGF: FnMut(&mut [u8], &mut [u8])>(
    rng: &mut R,
    msg: &[u8],
    p_hash: &[u8],
    h_size: usize,
    k: usize,
    mut mgf: MGF,
) -> Result<Zeroizing<Vec<u8>>> {
    if msg.len() + 2 * h_size + 2 > k {
        return Err(Error::MessageTooLong);
    }

    let mut em = Zeroizing::new(vec![0u8; k]);

    let (_, payload) = em.split_at_mut(1);
    let (seed, db) = payload.split_at_mut(h_size);
    rng.try_fill_bytes(seed).map_err(|_| Error::Rng)?;

    // Data block DB =  pHash || PS || 01 || M
    let db_len = k - h_size - 1;

    db[0..h_size].copy_from_slice(p_hash);
    db[db_len - msg.len() - 1] = 1;
    db[db_len - msg.len()..].copy_from_slice(msg);

    mgf(seed, db);

    Ok(em)
}

/// Encrypts the given message with RSA and the padding scheme from
/// [PKCS#1 OAEP].
///
/// The message must be no longer than the length of the public modulus minus
/// `2 + (2 * hash.size())`.
///
/// [PKCS#1 OAEP]: https://datatracker.ietf.org/doc/html/rfc8017#section-7.1
#[inline]
pub(crate) fn oaep_encrypt<R, D, MGD>(
    rng: &mut R,
    msg: &[u8],
    digest: &mut D,
    mgf_digest: &mut MGD,
    label: Option<Box<[u8]>>,
    k: usize,
) -> Result<Zeroizing<Vec<u8>>>
where
    R: TryCryptoRng + ?Sized,
    D: Digest + FixedOutputReset,
    MGD: Digest + FixedOutputReset,
{
    let h_size = <D as Digest>::output_size();

    let label = label.unwrap_or_default();
    if label.len() as u64 >= MAX_LABEL_LEN {
        return Err(Error::LabelTooLong);
    }

    Digest::update(digest, &label);
    let p_hash = digest.finalize_reset();

    encrypt_internal(rng, msg, &p_hash, h_size, k, |seed, db| {
        mgf1_xor(db, mgf_digest, seed);
        mgf1_xor(seed, mgf_digest, db);
    })
}

/// Encrypts the given message with RSA and the padding scheme from
/// [PKCS#1 OAEP].
///
/// The message must be no longer than the length of the public modulus minus
/// `2 + (2 * hash.size())`.
///
/// [PKCS#1 OAEP]: https://datatracker.ietf.org/doc/html/rfc8017#section-7.1
#[inline]
pub(crate) fn oaep_encrypt_digest<R, D, MGD>(
    rng: &mut R,
    msg: &[u8],
    label: Option<Box<[u8]>>,
    k: usize,
) -> Result<Zeroizing<Vec<u8>>>
where
    R: TryCryptoRng + ?Sized,
    D: Digest,
    MGD: Digest + FixedOutputReset,
{
    let h_size = <D as Digest>::output_size();

    let label = label.unwrap_or_default();
    if label.len() as u64 >= MAX_LABEL_LEN {
        return Err(Error::LabelTooLong);
    }

    let p_hash = D::digest(&label);

    encrypt_internal(rng, msg, &p_hash, h_size, k, |seed, db| {
        let mut mgf_digest = MGD::new();
        mgf1_xor_digest(db, &mut mgf_digest, seed);
        mgf1_xor_digest(seed, &mut mgf_digest, db);
    })
}

///Decrypts OAEP padding.
///
/// Note that whether this function returns an error or not discloses secret
/// information. If an attacker can cause this function to run repeatedly and
/// learn whether each instance returned an error then they can decrypt and
/// forge signatures as if they had the private key.
///
/// See `decrypt_session_key` for a way of solving this problem.
///
/// [PKCS#1 OAEP]: https://datatracker.ietf.org/doc/html/rfc8017#section-7.1
#[inline]
pub(crate) fn oaep_decrypt<D, MGD>(
    em: &mut [u8],
    digest: &mut D,
    mgf_digest: &mut MGD,
    label: Option<Box<[u8]>>,
    k: usize,
) -> Result<Vec<u8>>
where
    D: Digest + FixedOutputReset,
    MGD: Digest + FixedOutputReset,
{
    let h_size = <D as Digest>::output_size();

    let label = label.unwrap_or_default();
    if label.len() as u64 >= MAX_LABEL_LEN {
        return Err(Error::Decryption);
    }

    Digest::update(digest, &label);

    let expected_p_hash = digest.finalize_reset();

    decrypt_inner(em, h_size, &expected_p_hash, k, |seed, db| {
        mgf1_xor(seed, mgf_digest, db);
        mgf1_xor(db, mgf_digest, seed);
    })
}

///Decrypts OAEP padding.
///
/// Note that whether this function returns an error or not discloses secret
/// information. If an attacker can cause this function to run repeatedly and
/// learn whether each instance returned an error then they can decrypt and
/// forge signatures as if they had the private key.
///
/// See `decrypt_session_key` for a way of solving this problem.
///
/// [PKCS#1 OAEP]: https://datatracker.ietf.org/doc/html/rfc8017#section-7.1
#[inline]
pub(crate) fn oaep_decrypt_digest<D, MGD>(
    em: &mut [u8],
    label: Option<Box<[u8]>>,
    k: usize,
) -> Result<Vec<u8>>
where
    D: Digest,
    MGD: Digest + FixedOutputReset,
{
    let h_size = <D as Digest>::output_size();

    let label = label.unwrap_or_default();
    if label.len() as u64 >= MAX_LABEL_LEN {
        return Err(Error::LabelTooLong);
    }

    let expected_p_hash = D::digest(&label);

    decrypt_inner(em, h_size, &expected_p_hash, k, |seed, db| {
        let mut mgf_digest = MGD::new();
        mgf1_xor_digest(seed, &mut mgf_digest, db);
        mgf1_xor_digest(db, &mut mgf_digest, seed);
    })
}

/// Decrypts OAEP padding, unmasking `em` in place. The caller owns `em` and wipes it.
///
/// Up to the final decision, a valid and a rejected block take the same steps: both allocate
/// the same buffers, copy and shift the same range, mask the result and wipe the working copy.
/// No allocation size, loop bound or address depends on the message or its length. The returned
/// vector has a capacity of at least `k`, and the bytes past the message are zero.
///
/// One branch on validity remains, because the result is either a message or an error.
#[inline]
fn decrypt_inner<MGF: FnMut(&mut [u8], &mut [u8])>(
    em: &mut [u8],
    h_size: usize,
    expected_p_hash: &[u8],
    k: usize,
    mgf: MGF,
) -> Result<Vec<u8>> {
    if k < 11 || k < h_size * 2 + 2 || em.len() != k {
        return Err(Error::Decryption);
    }

    let (mut out, msg_len, valid) = decode(em, h_size, expected_p_hash, k, mgf);

    if !valid.to_bool() {
        return Err(Error::Decryption);
    }

    // `truncate` keeps the allocation, so what is freed later does not depend on the length.
    out.truncate(msg_len);
    Ok(out)
}

/// Unmasks and checks `em` in place, and copies the message to the front of a new buffer of `k`
/// bytes. Returns that buffer, the message length and whether the block is valid.
///
/// The buffer holds only zeros if the block is not valid, so it needs no wiping in that case. The
/// message length has a meaning only if the block is valid. The caller checks the sizes first.
#[inline]
fn decode<MGF: FnMut(&mut [u8], &mut [u8])>(
    em: &mut [u8],
    h_size: usize,
    expected_p_hash: &[u8],
    k: usize,
    mut mgf: MGF,
) -> (Vec<u8>, usize, Choice) {
    let first_byte_is_zero = em[0].ct_eq(&0u8);

    let (_, payload) = em.split_at_mut(1);
    let (seed, db) = payload.split_at_mut(h_size);

    mgf(seed, db);

    let hash_are_equal = db[0..h_size].ct_eq(expected_p_hash);

    // The remainder of the plaintext must be zero or more 0x00, followed
    // by 0x01, followed by the message.
    //   looking_for_index: 1 if we are still looking for the 0x01
    //   index: the offset of the first 0x01 byte
    //   zero_before_one: 1 if we saw a non-zero byte before the 1
    let mut looking_for_index = Choice::TRUE;
    let mut index = 0u32;
    let mut nonzero_before_one = Choice::FALSE;

    for (i, el) in db.iter().skip(h_size).enumerate() {
        let equals0 = el.ct_eq(&0u8);
        let equals1 = el.ct_eq(&1u8);
        index.ct_assign(&(i as u32), looking_for_index & equals1);
        looking_for_index &= !equals1;
        nonzero_before_one |= looking_for_index & !equals0;
    }

    let valid = first_byte_is_zero & hash_are_equal & !nonzero_before_one & !looking_for_index;

    // A message of maximum length starts right after the 0x01 at index 0. A shorter one starts
    // `index` bytes later, so shifting by `index` moves it to the front of the buffer.
    let max_message_length = k - 2 * h_size - 2;

    // Working copy of the message. It is wiped below on both paths.
    let mut work = Zeroizing::new(vec![0u8; k]);
    work[..max_message_length].copy_from_slice(&em[k - max_message_length..]);
    ct_shift_left(&mut work[..max_message_length], index);

    // The result holds the message if the block is valid and only zeros if it is not, so it
    // needs no wiping when the block is rejected. The choice becomes a byte mask once, so the
    // loop has no optimisation barrier in it and can be vectorised.
    let valid_mask = u8::ct_select(&0, &0xff, valid);
    let mut out = vec![0u8; k];
    for (out_byte, work_byte) in out.iter_mut().zip(work.iter()) {
        *out_byte = work_byte & valid_mask;
    }
    drop(work);

    // `index` is at most `max_message_length`, also when the block is not valid.
    (out, max_message_length - index as usize, valid)
}

/// Moves the contents of `buf` `shift` bytes towards the front and fills the end with zeros.
///
/// `shift` is secret and must not exceed `buf.len()`. The buffer is shifted by each power of
/// two in turn, and every byte is rewritten each time whether or not that bit of `shift` is
/// set, so all addresses and loop bounds depend only on `buf.len()`.
#[inline]
fn ct_shift_left(buf: &mut [u8], shift: u32) {
    let len = buf.len();
    // This compares the secret `shift`, so debug builds branch on it. Release builds do not
    // contain the check.
    debug_assert!(shift as usize <= len);

    for bit in 0..usize::BITS - len.leading_zeros() {
        // `step` is at most `len`, because `bit` is less than the bit length of `len`.
        let step = 1usize << bit;
        let bit_is_set = Choice::from_u8_lsb(((shift >> bit) & 1) as u8);
        // 0xff if this bit of `shift` is set, else 0x00. It is made once per pass, so the loops
        // below have no optimisation barrier in them and can be vectorised.
        let mask = u8::ct_select(&0, &0xff, bit_is_set);

        // `step` and `len` are public. Each byte reads a byte that is later in the buffer and
        // not yet rewritten in this pass.
        for i in 0..len - step {
            let shifted = buf[i + step];
            buf[i] ^= mask & (buf[i] ^ shifted);
        }
        // The last `step` bytes take the zeros that are shifted in.
        for byte in &mut buf[len - step..] {
            *byte &= !mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha1::Sha1;
    use sha2::Sha256;

    const H: usize = 32;
    const LABEL: &[u8] = b"label";

    /// Masks an encoded message given in the clear as `00 || seed || DB`.
    fn mask(mut em: Vec<u8>) -> Vec<u8> {
        let (seed, db) = em[1..].split_at_mut(H);
        mgf1_xor_digest(db, &mut Sha1::new(), seed);
        mgf1_xor_digest(seed, &mut Sha1::new(), db);
        em
    }

    /// Returns a valid encoded message before masking.
    fn clear_em(msg: &[u8], k: usize) -> Vec<u8> {
        let mut em = vec![0u8; k];
        em[1..1 + H].fill(0x5a);
        em[1 + H..1 + 2 * H].copy_from_slice(&Sha256::digest(LABEL));
        em[k - msg.len() - 1] = 1;
        em[k - msg.len()..].copy_from_slice(msg);
        em
    }

    /// Decrypts with both entry points, which must agree.
    fn decrypt(em: &[u8], label: &[u8], k: usize) -> Result<Vec<u8>> {
        let mut em1 = em.to_vec();
        let mut em2 = em.to_vec();
        let a = oaep_decrypt(
            &mut em1,
            &mut Sha256::new(),
            &mut Sha1::new(),
            Some(label.into()),
            k,
        );
        let b = oaep_decrypt_digest::<Sha256, Sha1>(&mut em2, Some(label.into()), k);
        assert_eq!(a, b);
        a
    }

    /// Runs only the decoding step, which comes before the branch on validity. Returns the
    /// output buffer, the message length and whether the block is valid.
    fn decode_only(em: &[u8], label: &[u8], k: usize) -> (Vec<u8>, usize, bool) {
        let mut em = em.to_vec();
        let (out, len, valid) = decode(&mut em, H, &Sha256::digest(label), k, |seed, db| {
            mgf1_xor_digest(seed, &mut Sha1::new(), db);
            mgf1_xor_digest(db, &mut Sha1::new(), seed);
        });
        (out, len, valid.to_bool())
    }

    #[test]
    fn shift_left_matches_plain_shift() {
        for len in 0..=70usize {
            let input: Vec<u8> = (0..len).map(|i| i as u8 + 1).collect();
            for shift in 0..=len {
                let mut expected = input[shift..].to_vec();
                expected.resize(len, 0);
                let mut buf = input.clone();
                ct_shift_left(&mut buf, shift as u32);
                assert_eq!(buf, expected, "len {len}, shift {shift}");
            }
        }
    }

    #[test]
    fn decrypts_every_message_length() {
        // The smallest size has room only for the empty message.
        for k in [2 * H + 2, 2 * H + 3, 128, 129, 256] {
            for len in 0..=k - 2 * H - 2 {
                // 0x00 and 0x01 inside the message must not be taken for padding.
                let msg: Vec<u8> = (0..len).map(|i| (i % 3) as u8).collect();
                let out = decrypt(&mask(clear_em(&msg, k)), LABEL, k).unwrap();
                assert_eq!(out, msg, "k {k}, len {len}");
            }
        }
    }

    #[test]
    fn output_capacity_does_not_depend_on_message_length() {
        let k = 256;
        for len in [0, 1, 32, k - 2 * H - 2] {
            let out = decrypt(&mask(clear_em(&vec![7; len], k)), LABEL, k).unwrap();
            assert_eq!(out.len(), len);
            assert_eq!(out.capacity(), k);
        }
    }

    #[test]
    fn decoded_buffer_is_message_then_zeros() {
        for k in [2 * H + 2, 128, 256] {
            for len in [0, 1, 32, k - 2 * H - 2] {
                if len > k - 2 * H - 2 {
                    continue;
                }
                let msg = vec![7; len];
                let (out, out_len, valid) = decode_only(&mask(clear_em(&msg, k)), LABEL, k);
                assert!(valid, "k {k}, len {len}");
                assert_eq!(out_len, len, "k {k}, len {len}");
                let mut expected = msg;
                expected.resize(k, 0);
                assert_eq!(out, expected, "k {k}, len {len}");
            }
        }
    }

    #[test]
    fn rejects_every_kind_of_invalid_block() {
        let k = 256;
        for len in [0, 1, 32, k - 2 * H - 2] {
            let good = clear_em(&vec![7; len], k);
            let one = k - len - 1;
            assert!(decrypt(&mask(good.clone()), LABEL, k).is_ok());

            // Also checks the output mask: before the branch on validity, a rejected block
            // must give a buffer of zeros.
            let reject_with_label = |em: Vec<u8>, label: &[u8], what: &str| {
                let em = mask(em);
                assert_eq!(
                    decrypt(&em, label, k),
                    Err(Error::Decryption),
                    "{what}, len {len}"
                );
                let (out, _, valid) = decode_only(&em, label, k);
                assert!(!valid, "{what}, len {len}");
                assert_eq!(out, vec![0; k], "{what}, len {len}: output not masked");
            };
            let reject = |em: Vec<u8>, what: &str| reject_with_label(em, LABEL, what);

            let mut em = good.clone();
            em[0] = 1;
            reject(em, "first byte");

            for i in [1 + H, 2 * H] {
                let mut em = good.clone();
                em[i] ^= 1;
                reject(em, "label hash");
            }

            let mut em = good.clone();
            em[one] = 2;
            reject(em, "wrong separator");

            let mut em = good.clone();
            em[1 + 2 * H..].fill(0);
            reject(em, "no separator");

            if one > 1 + 2 * H {
                for i in [1 + 2 * H, one - 1] {
                    let mut em = good.clone();
                    em[i] = 2;
                    reject(em, "nonzero padding");
                }
            }

            reject_with_label(good, b"other", "wrong label");
        }
    }

    #[test]
    fn rejects_bad_sizes() {
        for k in [0, 1, 10, 11, 2 * H + 1] {
            assert_eq!(decrypt(&vec![0; k], LABEL, k), Err(Error::Decryption));
        }
        // buffer and modulus sizes disagree
        for len in [255, 257] {
            assert_eq!(decrypt(&vec![0; len], LABEL, 256), Err(Error::Decryption));
        }
    }
}
