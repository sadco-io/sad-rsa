//! Mask generation function common to both PSS and OAEP padding
//!
//! In OAEP the seed is secret, and so is every hash output derived from it. Both functions wipe
//! the copies of these that they make. The hasher also keeps the last block that it hashed in its
//! buffer. The `zeroize` feature of `digest`, which this crate enables, makes hashers built on
//! `digest` wipe that buffer when they are dropped.

use digest::{Digest, FixedOutputReset, Output};
use zeroize::{Zeroize, Zeroizing};

/// Mask generation function.
///
/// Panics if out is larger than 2**32. This is in accordance with RFC 8017 - PKCS #1 B.2.1
pub(crate) fn mgf1_xor<D>(out: &mut [u8], digest: &mut D, seed: &[u8])
where
    D: Digest + FixedOutputReset,
{
    let mut counter = [0u8; 4];
    let mut i = 0;
    // Holds a hash of the seed; wiped below.
    let mut digest_output = Output::<D>::default();

    const MAX_LEN: u64 = u32::MAX as u64 + 1;
    assert!(out.len() as u64 <= MAX_LEN);

    while i < out.len() {
        // Holds a copy of the seed, which is secret in OAEP; wiped when dropped.
        let mut digest_input = Zeroizing::new(vec![0u8; seed.len() + 4]);
        digest_input[0..seed.len()].copy_from_slice(seed);
        digest_input[seed.len()..].copy_from_slice(&counter);

        Digest::update(digest, digest_input.as_slice());
        Digest::finalize_into_reset(digest, &mut digest_output);
        let mut j = 0;
        loop {
            if j >= digest_output.len() || i >= out.len() {
                break;
            }

            out[i] ^= digest_output[j];
            j += 1;
            i += 1;
        }
        inc_counter(&mut counter);
    }

    digest_output.as_mut_slice().zeroize();
}

/// Mask generation function.
///
/// Panics if out is larger than 2**32. This is in accordance with RFC 8017 - PKCS #1 B.2.1
pub(crate) fn mgf1_xor_digest<D>(out: &mut [u8], digest: &mut D, seed: &[u8])
where
    D: Digest + FixedOutputReset,
{
    let mut counter = [0u8; 4];
    let mut i = 0;
    // Holds a hash of the seed; wiped below.
    let mut digest_output = Output::<D>::default();

    const MAX_LEN: u64 = u32::MAX as u64 + 1;
    assert!(out.len() as u64 <= MAX_LEN);

    while i < out.len() {
        Digest::update(digest, seed);
        Digest::update(digest, counter);

        Digest::finalize_into_reset(digest, &mut digest_output);
        let mut j = 0;
        loop {
            if j >= digest_output.len() || i >= out.len() {
                break;
            }

            out[i] ^= digest_output[j];
            j += 1;
            i += 1;
        }
        inc_counter(&mut counter);
    }

    digest_output.as_mut_slice().zeroize();
}
fn inc_counter(counter: &mut [u8; 4]) {
    for i in (0..4).rev() {
        counter[i] = counter[i].wrapping_add(1);
        if counter[i] != 0 {
            // No overflow
            return;
        }
    }
}
