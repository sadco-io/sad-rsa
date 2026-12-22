//! Generic RSA implementation

use core::cmp::Ordering;

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{
    BoxedUint, CheckedAdd, CheckedSub, ConcatenatingMul, ConcatenatingSquare, Gcd, NonZero, Odd,
    RandomMod, Resize,
};
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{Error, Result};
use crate::traits::keys::{PrivateKeyParts, PublicKeyParts};

/// ⚠️ Raw RSA encryption of m with the public key. No padding is performed.
///
/// # ☢️️ WARNING: HAZARDOUS API ☢️
///
/// Use this function with great care! Raw RSA should never be used without an appropriate padding
/// or signature scheme. See the [module-level documentation][crate::hazmat] for more information.
#[inline]
pub fn rsa_encrypt<K: PublicKeyParts>(key: &K, m: &BoxedUint) -> Result<BoxedUint> {
    let res = pow_mod_public(m, key.e(), key.n_params());
    Ok(res)
}

/// ⚠️ Performs raw RSA decryption with no padding or error checking.
///
/// Returns a plaintext `BoxedUint`. Performs RSA blinding if an `Rng` is passed.
///
/// # ☢️️ WARNING: HAZARDOUS API ☢️
///
/// Use this function with great care! Raw RSA should never be used without an appropriate padding
/// or signature scheme. See the [module-level documentation][crate::hazmat] for more information.
#[inline]
pub fn rsa_decrypt<R: TryCryptoRng + ?Sized>(
    rng: Option<&mut R>,
    priv_key: &impl PrivateKeyParts,
    c: &BoxedUint,
) -> Result<BoxedUint> {
    let n = priv_key.n();
    let d = priv_key.d();

    if c.bits_precision() != n.as_ref().bits_precision() {
        return Err(Error::Decryption);
    }

    if c >= n.as_ref() {
        return Err(Error::Decryption);
    }

    let mut ir = None;

    let n_params = priv_key.n_params();
    let bits = d.bits_precision();

    let c = if let Some(rng) = rng {
        let (blinded, unblinder) = blind(rng, priv_key, c, n_params)?;
        ir = Some(unblinder);
        blinded.try_resize(bits).ok_or(Error::Internal)?
    } else {
        c.try_resize(bits).ok_or(Error::Internal)?
    };

    let is_multiprime = priv_key.primes().len() > 2;

    let m = match (
        priv_key.dp(),
        priv_key.dq(),
        priv_key.qinv(),
        priv_key.p_params(),
        priv_key.q_params(),
    ) {
        (Some(dp), Some(dq), Some(qinv), Some(p_params), Some(q_params)) if !is_multiprime => {
            // We have the precalculated values needed for the CRT.

            let q = &priv_key.primes()[1];

            // precomputed: dP = (1/e) mod (p-1) = d mod (p-1)
            // precomputed: dQ = (1/e) mod (q-1) = d mod (q-1)

            // TODO: it may be faster to convert to and from Montgomery with prepared parameters
            // (modulo `p` and `q`) rather than calculating the remainder directly.

            // The intermediate values below are copies of the primes or parts of the
            // result, so they are wiped once they are no longer needed. Wiping does not
            // depend on the values.

            // m1 = c^dP mod p
            let p_wide = Zeroizing::new(p_params.modulus().resize_unchecked(c.bits_precision()));
            let c_mod_dp = (&c % p_wide.as_nz_ref()).resize_unchecked(dp.bits_precision());
            let mut cp = BoxedMontyForm::new(c_mod_dp, p_params);
            let mut m1 = cp.pow(dp);
            cp.zeroize();
            // m2 = c^dQ mod q
            let q_wide = Zeroizing::new(q_params.modulus().resize_unchecked(c.bits_precision()));
            let c_mod_dq = (&c % q_wide.as_nz_ref()).resize_unchecked(dq.bits_precision());
            let mut cq = BoxedMontyForm::new(c_mod_dq, q_params);
            let mut m2_monty = cq.pow(dq);
            cq.zeroize();
            let m2 = Zeroizing::new(m2_monty.retrieve());
            m2_monty.zeroize();

            // Note that since `p` and `q` may have different `bits_precision`,
            // it may be different for `m1` and `m2` as well.

            // (m1 - m2) mod p = (m1 mod p) - (m2 mod p) mod p
            let m2_mod_p = match p_params.bits_precision().cmp(&q_params.bits_precision()) {
                Ordering::Less => {
                    let p_wide = Zeroizing::new(
                        p_params
                            .modulus()
                            .as_nz_ref()
                            .resize_unchecked(q_params.bits_precision()),
                    );
                    let rem = Zeroizing::new(&*m2 % &*p_wide);
                    (&*rem).resize_unchecked(p_params.bits_precision())
                }
                Ordering::Greater => (&*m2).resize_unchecked(p_params.bits_precision()),
                Ordering::Equal => (*m2).clone(),
            };
            let mut m2r = BoxedMontyForm::new(m2_mod_p, p_params);
            m1 -= &m2r;
            m2r.zeroize();

            // precomputed: qInv = (1/q) mod p

            // h = qInv.(m1 - m2) mod p
            let mut h_monty = qinv * &m1;
            m1.zeroize();
            let h = Zeroizing::new(h_monty.retrieve());
            h_monty.zeroize();

            // m = m2 + h.q
            let m2 = Zeroizing::new(
                (&*m2)
                    .try_resize(n.bits_precision())
                    .ok_or(Error::Internal)?,
            );
            let hq_wide = Zeroizing::new(h.concatenating_mul(q));
            let hq = Zeroizing::new(
                (&*hq_wide)
                    .try_resize(n.bits_precision())
                    .ok_or(Error::Internal)?,
            );
            m2.wrapping_add(&*hq)
        }
        _ => {
            // c^d (mod n)
            pow_mod_params(&c, d, n_params)
        }
    };

    match ir {
        Some(mut ir) => {
            // unblind; the blinded result and the unblinding factor together give the
            // result, so wipe both.
            let mut m = m;
            let res = unblind(&m, &ir, n_params);
            m.zeroize();
            ir.zeroize();
            Ok(res)
        }
        None => Ok(m),
    }
}

/// ⚠️ Performs raw RSA decryption with no padding.
///
/// Returns a plaintext `BoxedUint`. Performs RSA blinding if an `Rng` is passed.  This will also
/// check for errors in the CRT computation.
///
/// `c` must have the same `bits_precision` as the RSA key modulus.
///
/// # ☢️️ WARNING: HAZARDOUS API ☢️
///
/// Use this function with great care! Raw RSA should never be used without an appropriate padding
/// or signature scheme. See the [module-level documentation][crate::hazmat] for more information.
#[inline]
pub fn rsa_decrypt_and_check<R: TryCryptoRng + ?Sized>(
    priv_key: &impl PrivateKeyParts,
    rng: Option<&mut R>,
    c: &BoxedUint,
) -> Result<BoxedUint> {
    let m = rsa_decrypt(rng, priv_key, c)?;

    // In order to defend against errors in the CRT computation, m^e is
    // calculated, which should match the original ciphertext.
    let check = rsa_encrypt(priv_key, &m)?;

    if c != &check {
        return Err(Error::Internal);
    }

    Ok(m)
}

/// Checks a signature against RFC 8017 § 8.1.2 / § 8.2.2 step 1 (the signature is exactly `k`
/// octets long) and RSAVP1 step 1 (the signature representative is below the modulus).
///
/// Every signature verification path goes through this check, so that a signature with its
/// leading zero octets removed, or with the modulus added to it, is rejected everywhere.
///
/// Returns the signature representative with the precision of the modulus.
pub(crate) fn signature_representative<K: PublicKeyParts>(
    key: &K,
    sig: &BoxedUint,
    sig_len: usize,
) -> Result<BoxedUint> {
    if sig_len != key.size() || sig >= key.n().as_ref() {
        return Err(Error::Verification);
    }

    sig.try_resize(key.n_bits_precision())
        .ok_or(Error::Verification)
}

/// Returns the blinded c, along with the unblinding factor.
fn blind<R: TryCryptoRng + ?Sized, K: PublicKeyParts>(
    rng: &mut R,
    key: &K,
    c: &BoxedUint,
    n_params: &BoxedMontyParams,
) -> Result<(BoxedUint, BoxedUint)> {
    // Blinding involves multiplying c by r^e.
    // Then the decryption operation performs (m^e * r^e)^d mod n
    // which equals mr mod n. The factor of r can then be removed
    // by multiplying by the multiplicative inverse of r.
    debug_assert_eq!(&key.n().clone().get(), n_params.modulus());
    let bits = key.n_bits_precision();

    let mut r: BoxedUint = BoxedUint::one_with_precision(bits);
    let mut ir: Option<BoxedUint> = None;
    while ir.is_none() {
        r = BoxedUint::try_random_mod_vartime(rng, key.n()).map_err(|_| Error::Rng)?;
        if r.is_zero().into() {
            r = BoxedUint::one_with_precision(bits);
        }

        // r^-1 (mod n)
        ir = r.invert_mod(key.n()).into();
    }

    let blinded = {
        // r^e (mod n)
        let mut rpowe = pow_mod_public(&r, key.e(), n_params);
        // c * r^e (mod n)
        let c = c.mul_mod(&rpowe, n_params.modulus().as_nz_ref());
        rpowe.zeroize();

        c
    };

    // The blinding factor is no longer needed; only its inverse is returned.
    r.zeroize();

    let ir = ir.expect("loop exited");
    debug_assert_eq!(blinded.bits_precision(), bits);
    debug_assert_eq!(ir.bits_precision(), bits);

    Ok((blinded, ir))
}

/// Given an m and unblinding factor, unblind the m.
fn unblind(m: &BoxedUint, unblinder: &BoxedUint, n_params: &BoxedMontyParams) -> BoxedUint {
    // m * r^-1 (mod n)
    debug_assert_eq!(
        m.bits_precision(),
        unblinder.bits_precision(),
        "invalid unblinder"
    );

    debug_assert_eq!(
        m.bits_precision(),
        n_params.bits_precision(),
        "invalid n_params"
    );

    m.mul_mod(unblinder, n_params.modulus().as_nz_ref())
}

/// Computes `base.pow_mod(exp, n)` with precomputed `n_params`.
///
/// Runs over the full precision of `exp`, so it is the one to use for secret exponents.
fn pow_mod_params(base: &BoxedUint, exp: &BoxedUint, n_params: &BoxedMontyParams) -> BoxedUint {
    let base = reduce_vartime(base, n_params);
    base.pow(exp).retrieve()
}

/// Computes `base.pow_mod(e, n)` with precomputed `n_params`, where `e` is the **public** exponent.
///
/// Only the significant bits of `e` are processed rather than its full precision, which leaks
/// the bit length of `e` through timing. Never pass a secret exponent (`d`, `dp`, `dq`): use
/// [`pow_mod_params`] for those. The computation stays constant-time with respect to `base`.
fn pow_mod_public(base: &BoxedUint, e: &BoxedUint, n_params: &BoxedMontyParams) -> BoxedUint {
    let base = reduce_vartime(base, n_params);
    base.pow_bounded_exp(e, e.bit_width_vartime()).retrieve()
}

fn reduce_vartime(n: &BoxedUint, p: &BoxedMontyParams) -> BoxedMontyForm {
    let modulus = p.modulus().as_nz_ref().clone();
    let n_reduced = n.rem_vartime(&modulus).resize_unchecked(p.bits_precision());
    BoxedMontyForm::new(n_reduced, p)
}

/// The following (deterministic) algorithm also recovers the prime factors `p` and `q` of a modulus `n`, given the
/// public exponent `e` and private exponent `d` using the method described in
/// [NIST 800-56B Appendix C.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf).
pub fn recover_primes(
    n: &NonZero<BoxedUint>,
    e: &BoxedUint,
    d: &BoxedUint,
) -> Result<(BoxedUint, BoxedUint)> {
    // Check precondition

    // Note: because e is at most u64::MAX, it is already
    // known to be < 2**256
    if e <= &BoxedUint::from(2u64.pow(16)) || bool::from(d.is_zero()) {
        return Err(Error::InvalidArguments);
    }

    // 1. Let a = (de – 1) × GCD(n – 1, de – 1).
    let operand_bits = d
        .bits_precision()
        .max(e.bits_precision())
        .max(n.bits_precision());
    let bits = operand_bits.checked_mul(2).ok_or(Error::InvalidArguments)?;
    let one = BoxedUint::one_with_precision(bits);
    let e = e.resize_unchecked(operand_bits);
    let n = n.resize_unchecked(bits);

    // Every value below that depends on `d` gives away the factors, so each is held in a wrapper
    // that wipes it. They are passed by reference: an operation that takes such a value by value,
    // including `resize_unchecked`, frees it without wiping it.
    let d = Zeroizing::new(d.resize_unchecked(operand_bits));

    let de = Zeroizing::new(d.concatenating_mul(e));
    let a1 = Zeroizing::new(
        de.checked_sub(&one)
            .into_option()
            .ok_or(Error::InvalidArguments)?,
    );
    let n_minus_1 = n
        .as_ref()
        .checked_sub(&one)
        .into_option()
        .ok_or(Error::InvalidArguments)?;
    let a2 = Zeroizing::new(n_minus_1.gcd(&*a1));
    let a = Zeroizing::new(a1.concatenating_mul(&*a2));
    let n = n.resize_unchecked(a.bits_precision());

    // 2. Let m = floor(a /n) and r = a – m n, so that a = m n + r and 0 ≤ r < n.
    let a_prec = a.bits_precision();
    let m = Zeroizing::new(&*a / &n);
    let mn_wide = Zeroizing::new(m.concatenating_mul(n.as_ref()));
    let mn = Zeroizing::new((&*mn_wide).resize_unchecked(a_prec));
    let r = Zeroizing::new(
        a.checked_sub(&*mn)
            .into_option()
            .ok_or(Error::InvalidArguments)?,
    );
    let n = n.get();

    // 3. Let b = ( (n – r)/(m + 1) ) + 1; if b is not an integer or b^2 ≤ 4n, then output an error indicator,
    //    and exit without further processing.
    let one_a = BoxedUint::one_with_precision(a_prec);
    let n_minus_r = Zeroizing::new(
        n.checked_sub(&*r)
            .into_option()
            .ok_or(Error::InvalidArguments)?,
    );
    let m_plus_1 = Zeroizing::new(
        m.checked_add(&one_a)
            .into_option()
            .and_then(|v| NonZero::new(v).into_option())
            .ok_or(Error::InvalidArguments)?,
    );
    let modulus_check = Zeroizing::new(&*n_minus_r % &*m_plus_1);
    if (!modulus_check.is_zero()).into() {
        return Err(Error::InvalidArguments);
    }
    let b_minus_1 = Zeroizing::new(&*n_minus_r / &*m_plus_1);
    let b = Zeroizing::new(
        b_minus_1
            .checked_add(&one_a)
            .into_option()
            .ok_or(Error::InvalidArguments)?,
    );

    let four = BoxedUint::from(4u32);
    let b_squared = Zeroizing::new(b.concatenating_square());
    let four_n = n
        .concatenating_mul(four)
        .resize_unchecked(b_squared.bits_precision());

    if *b_squared <= four_n {
        return Err(Error::InvalidArguments);
    }
    let b_squared_minus_four_n = Zeroizing::new(
        b_squared
            .checked_sub(&four_n)
            .into_option()
            .ok_or(Error::InvalidArguments)?,
    );

    // 4. Let ϒ be the positive square root of b^2 – 4n; if ϒ is not an integer,
    //    then output an error indicator, and exit without further processing.
    let y = Zeroizing::new(b_squared_minus_four_n.floor_sqrt());

    let y_squared = Zeroizing::new(y.concatenating_square());
    let sqrt_is_whole_number = *y_squared == *b_squared_minus_four_n;
    if !sqrt_is_whole_number {
        return Err(Error::InvalidArguments);
    }

    let bits = core::cmp::max(b.bits_precision(), y.bits_precision());
    let b_wide = Zeroizing::new((&*b).resize_unchecked(bits));
    let y_wide = Zeroizing::new((&*y).resize_unchecked(bits));
    let two = NonZero::new(BoxedUint::from(2u64))
        .into_option()
        .ok_or(Error::Internal)?
        .resize_unchecked(bits);
    let b_plus_y = Zeroizing::new(
        b_wide
            .checked_add(&*y_wide)
            .into_option()
            .ok_or(Error::InvalidArguments)?,
    );
    let b_minus_y = Zeroizing::new(
        b_wide
            .checked_sub(&*y_wide)
            .into_option()
            .ok_or(Error::InvalidArguments)?,
    );
    let p = &*b_plus_y / &two;
    let q = &*b_minus_y / &two;

    Ok((p, q))
}

/// Compute the modulus of a key from its primes.
pub(crate) fn compute_modulus(primes: &[BoxedUint]) -> Result<Odd<BoxedUint>> {
    let mut primes = primes.iter();
    // The partial products are as secret as the primes (the first one is a copy of `p`), so each
    // one is wiped when the next one replaces it. Only the complete product is public.
    let mut out = Zeroizing::new(primes.next().ok_or(Error::NprimesTooSmall)?.clone());
    for p in primes {
        out = Zeroizing::new(out.concatenating_mul(p));
    }
    Odd::new(core::mem::take(&mut *out))
        .into_option()
        .ok_or(Error::InvalidPrime)
}

/// Compute the private exponent from its primes (p and q) and public exponent
/// This uses Euler's totient function
#[inline]
pub(crate) fn compute_private_exponent_euler_totient(
    primes: &[BoxedUint],
    exp: &BoxedUint,
) -> Result<BoxedUint> {
    if primes.len() < 2 {
        return Err(Error::InvalidPrime);
    }
    let bits = primes[0].bits_precision();
    let mut totient = Zeroizing::new(BoxedUint::one_with_precision(bits));

    // `prime - 1` and every partial product are as secret as the primes.
    for prime in primes {
        let one = BoxedUint::one_with_precision(prime.bits_precision());
        let p_minus_1 = Zeroizing::new(
            prime
                .checked_sub(&one)
                .into_option()
                .ok_or(Error::InvalidPrime)?,
        );
        totient = Zeroizing::new(totient.concatenating_mul(&*p_minus_1));
    }
    let exp = exp.resize_unchecked(totient.bits_precision());

    // NOTE: `mod_inverse` checks if `exp` evenly divides `totient` and returns `None` if so.
    // This ensures that `exp` is not a factor of any `(prime - 1)`.
    let totient = Zeroizing::new(
        NonZero::new(core::mem::take(&mut *totient))
            .into_option()
            .ok_or(Error::InvalidPrime)?,
    );
    match exp.invert_mod(&totient).into_option() {
        Some(res) => Ok(res),
        None => Err(Error::InvalidPrime),
    }
}

/// Compute the private exponent from its primes (p and q) and public exponent
///
/// This is using the method defined by
/// [NIST 800-56B Section 6.2.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf#page=47).
/// (Carmichael function)
///
/// FIPS 186-4 **requires** the private exponent to be less than λ(n), which would
/// make Euler's totiem unreliable.
#[inline]
pub(crate) fn compute_private_exponent_carmicheal(
    p: &BoxedUint,
    q: &BoxedUint,
    exp: &BoxedUint,
) -> Result<BoxedUint> {
    let p_one = BoxedUint::one_with_precision(p.bits_precision());
    let q_one = BoxedUint::one_with_precision(q.bits_precision());
    // These values are as secret as the primes. They are wiped when they are dropped, and passed
    // by reference because an operation that takes them by value frees them without wiping them.
    let p1 = Zeroizing::new(
        p.checked_sub(&p_one)
            .into_option()
            .ok_or(Error::InvalidPrime)?,
    );
    let q1 = Zeroizing::new(
        q.checked_sub(&q_one)
            .into_option()
            .ok_or(Error::InvalidPrime)?,
    );

    // LCM inlined
    let gcd = Zeroizing::new(
        NonZero::new(p1.gcd(&*q1))
            .into_option()
            .ok_or(Error::InvalidPrime)?,
    );
    let p1_div_gcd = Zeroizing::new(&*p1 / &*gcd);
    let lcm = Zeroizing::new(
        NonZero::new(p1_div_gcd.concatenating_mul(&*q1))
            .into_option()
            .ok_or(Error::InvalidPrime)?,
    );
    let exp = exp.resize_unchecked(lcm.bits_precision());
    if let Some(d) = exp.invert_mod(&lcm).into() {
        Ok(d)
    } else {
        // `exp` evenly divides `lcm`
        Err(Error::InvalidPrime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_mod_public_matches_pow_mod_params() {
        let bits = 256;
        let n = BoxedUint::from_be_hex(
            "c3a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a7",
            bits,
        )
        .unwrap();
        let n_params = BoxedMontyParams::new(Odd::new(n).unwrap());
        let bases = [
            BoxedUint::zero_with_precision(bits),
            BoxedUint::one_with_precision(bits),
            BoxedUint::from_be_slice(&[0x5a; 31], bits).unwrap(),
            // Not reduced modulo `n`.
            BoxedUint::from_be_slice(&[0xff; 32], bits).unwrap(),
        ];
        // Exponents at several precisions, including ones much wider than their value.
        let exponents = [
            BoxedUint::from(0u64),
            BoxedUint::from(1u64),
            BoxedUint::from(2u64),
            BoxedUint::from(3u64),
            BoxedUint::from(65_537u64),
            BoxedUint::from_be_slice(&[0x01, 0x00, 0x01], 24).unwrap(),
            BoxedUint::from(65_537u64).resize_unchecked(bits),
            BoxedUint::from((1u64 << 33) - 1),
            BoxedUint::from(u64::MAX),
            BoxedUint::from_be_slice(&[0xa5; 32], bits).unwrap(),
        ];

        for base in &bases {
            for e in &exponents {
                assert_eq!(
                    pow_mod_public(base, e, &n_params),
                    pow_mod_params(base, e, &n_params),
                    "base={base} e={e}"
                );
            }
        }
    }

    #[test]
    fn recover_primes_works() {
        let bits = 2048;

        let n = BoxedUint::from_be_hex(
            concat!(
                "d397b84d98a4c26138ed1b695a8106ead91d553bf06041b62d3fdc50a041e222",
                "b8f4529689c1b82c5e71554f5dd69fa2f4b6158cf0dbeb57811a0fc327e1f28e",
                "74fe74d3bc166c1eabdc1b8b57b934ca8be5b00b4f29975bcc99acaf415b59bb",
                "28a6782bb41a2c3c2976b3c18dbadef62f00c6bb226640095096c0cc60d22fe7",
                "ef987d75c6a81b10d96bf292028af110dc7cc1bbc43d22adab379a0cd5d8078c",
                "c780ff5cd6209dea34c922cf784f7717e428d75b5aec8ff30e5f0141510766e2",
                "e0ab8d473c84e8710b2b98227c3db095337ad3452f19e2b9bfbccdd8148abf67",
                "76fa552775e6e75956e45229ae5a9c46949bab1e622f0e48f56524a84ed3483b"
            ),
            bits,
        )
        .unwrap();
        let e = BoxedUint::from(65_537u64);
        let d = BoxedUint::from_be_hex(
            concat!(
                "c4e70c689162c94c660828191b52b4d8392115df486a9adbe831e458d7395832",
                "0dc1b755456e93701e9702d76fb0b92f90e01d1fe248153281fe79aa9763a92f",
                "ae69d8d7ecd144de29fa135bd14f9573e349e45031e3b76982f583003826c552",
                "e89a397c1a06bd2163488630d92e8c2bb643d7abef700da95d685c941489a46f",
                "54b5316f62b5d2c3a7f1bbd134cb37353a44683fdc9d95d36458de22f6c44057",
                "fe74a0a436c4308f73f4da42f35c47ac16a7138d483afc91e41dc3a1127382e0",
                "c0f5119b0221b4fc639d6b9c38177a6de9b526ebd88c38d7982c07f98a0efd87",
                "7d508aae275b946915c02e2e1106d175d74ec6777f5e80d12c053d9c7be1e341"
            ),
            bits,
        )
        .unwrap();
        let p = BoxedUint::from_be_hex(
            concat!(
                "f827bbf3a41877c7cc59aebf42ed4b29c32defcb8ed96863d5b090a05a8930dd",
                "624a21c9dcf9838568fdfa0df65b8462a5f2ac913d6c56f975532bd8e78fb07b",
                "d405ca99a484bcf59f019bbddcb3933f2bce706300b4f7b110120c5df9018159",
                "067c35da3061a56c8635a52b54273b31271b4311f0795df6021e6355e1a42e61"
            ),
            bits / 2,
        )
        .unwrap();
        let q = BoxedUint::from_be_hex(
            concat!(
                "da4817ce0089dd36f2ade6a3ff410c73ec34bf1b4f6bda38431bfede11cef1f7",
                "f6efa70e5f8063a3b1f6e17296ffb15feefa0912a0325b8d1fd65a559e717b5b",
                "961ec345072e0ec5203d03441d29af4d64054a04507410cf1da78e7b6119d909",
                "ec66e6ad625bf995b279a4b3c5be7d895cd7c5b9c4c497fde730916fcdb4e41b"
            ),
            bits / 2,
        )
        .unwrap();

        let (mut p1, mut q1) = recover_primes(&NonZero::new(n).unwrap(), &e, &d).unwrap();

        if p1 < q1 {
            std::mem::swap(&mut p1, &mut q1);
        }
        assert_eq!(p, p1);
        assert_eq!(q, q1);
    }
}
