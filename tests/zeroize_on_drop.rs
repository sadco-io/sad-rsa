//! Checks that private keys leave no secret in freed heap memory, when they are dropped and while
//! they are constructed and validated.
//!
//! The global allocator of this test scans each block at the moment it is freed, while its
//! contents are still valid, for part of one secret. Only blocks freed by the current thread while
//! it runs the code under test are scanned, so tests can run in parallel.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use crypto_bigint::{BoxedUint, ConcatenatingMul, Gcd, NonZero, Resize};
use rand::rngs::ChaCha8Rng;
use rand_core::SeedableRng;
use sad_rsa::{
    traits::{PrivateKeyParts, PublicKeyParts},
    Error, RsaPrivateKey,
};

const NEEDLE_LEN: usize = 32;

thread_local! {
    /// Secret to look for, while the code under test runs.
    static NEEDLE: Cell<Option<[u8; NEEDLE_LEN]>> = const { Cell::new(None) };
    /// Number of freed blocks that contained the secret.
    static HITS: Cell<usize> = const { Cell::new(0) };
}

struct ScanningAllocator;

// SAFETY: allocation and deallocation are forwarded to the system allocator. Memory is zeroed on
// allocation, so a block is always initialized when it is scanned.
unsafe impl GlobalAlloc for ScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(needle) = NEEDLE.get() {
            let block = std::slice::from_raw_parts(ptr, layout.size());
            if block.windows(NEEDLE_LEN).any(|window| window == needle) {
                HITS.set(HITS.get() + 1);
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: ScanningAllocator = ScanningAllocator;

fn generate_key(seed: u8) -> RsaPrivateKey {
    let mut rng = ChaCha8Rng::from_seed([seed; 32]);
    RsaPrivateKey::new(&mut rng, 1024).expect("key generation")
}

/// Runs `f`, and returns its result and the number of blocks it freed that still held `secret`.
fn scan<T>(secret: &BoxedUint, f: impl FnOnce() -> T) -> (T, usize) {
    // Bytes 8..40: past the lowest limb, and within the 64 bytes of every value tested.
    let mut needle = [0; NEEDLE_LEN];
    needle.copy_from_slice(&secret.to_le_bytes()[8..8 + NEEDLE_LEN]);

    HITS.set(0);
    NEEDLE.set(Some(needle));
    let result = f();
    NEEDLE.set(None);
    (result, HITS.get())
}

/// Generates a key and returns the number of freed blocks that still held the value picked by
/// `secret` while `release` disposed of the key.
fn unwiped_blocks(
    secret: impl Fn(&RsaPrivateKey) -> BoxedUint,
    release: impl Fn(RsaPrivateKey),
) -> usize {
    let key = generate_key(42);
    scan(&secret(&key), || release(key)).1
}

/// Fails if the scan cannot find a secret that is there, which would make the other tests pass
/// without checking anything.
#[test]
fn scan_finds_an_unwiped_value() {
    let hits = unwiped_blocks(|key| key.d().clone(), |key| drop(key.d().clone()));
    assert_eq!(hits, 1);
}

#[test]
fn drop_wipes_exponent_and_crt_values() {
    let d = unwiped_blocks(|key| key.d().clone(), drop);
    let dp = unwiped_blocks(|key| key.dp().unwrap().clone(), drop);
    let dq = unwiped_blocks(|key| key.dq().unwrap().clone(), drop);
    let qinv = unwiped_blocks(|key| key.qinv().unwrap().to_montgomery(), drop);

    assert_eq!([d, dp, dq, qinv], [0; 4], "[d, dp, dq, qinv]");
}

/// The key wipes its own copies of the primes; the only copy left is the one in the Montgomery
/// parameters, which `sad-rsa` cannot reach. Guards against adding further unwiped copies.
#[test]
fn drop_wipes_primes_outside_montgomery_params() {
    let p = unwiped_blocks(|key| key.primes()[0].clone(), drop);
    let q = unwiped_blocks(|key| key.primes()[1].clone(), drop);

    assert!(p <= 1 && q <= 1, "unwiped copies: p: {p}, q: {q}");
}

/// Enable, and delete `drop_wipes_primes_outside_montgomery_params`, when #53 is resolved.
#[test]
#[ignore = "blocked on crypto-bigint, see issue #53"]
fn drop_wipes_montgomery_params() {
    type Release = fn(RsaPrivateKey);
    let releases: [(&str, Release); 3] = [
        ("drop", drop),
        ("clear_precomputed", |mut key| key.clear_precomputed()),
        ("drop of two clones", |key| drop((key.clone(), key))),
    ];

    for (name, release) in releases {
        let p = unwiped_blocks(|key| key.primes()[0].clone(), release);
        let q = unwiped_blocks(|key| key.primes()[1].clone(), release);
        let one = unwiped_blocks(
            |key| key.p_params().unwrap().as_ref().one().clone(),
            release,
        );
        let r2 = unwiped_blocks(|key| key.p_params().unwrap().as_ref().r2().clone(), release);

        assert_eq!(
            [p, q, one, r2],
            [0; 4],
            "{name}: [p, q, R mod p, R^2 mod p]"
        );
    }
}

/// The product of the first prime factors is secret unless it covers all of them: the first
/// partial product is `p`, and for a key with three factors the second one is `n / r`.
#[test]
fn validate_wipes_partial_products() {
    let key = generate_key(42);
    let (result, hits) = scan(&key.primes()[0], || key.validate());
    assert_eq!((result, hits), (Ok(()), 0), "p");

    let key = three_prime_key();
    let pq = key.primes()[0].concatenating_mul(&key.primes()[1]);
    let (result, hits) = scan(&pq, || key.validate());
    assert_eq!((result, hits), (Ok(()), 0), "p * q");
}

/// Looks for `p * q` in a key with three factors. Looking for `p` would also find the temporary
/// copies that crypto-bigint makes to compute `qInv`, which `sad-rsa` cannot reach.
#[test]
fn from_components_wipes_partial_products() {
    let key = three_prime_key();
    let pq = key.primes()[0].concatenating_mul(&key.primes()[1]);
    let (n, e, d, primes) = components(&key);

    let (result, hits) = scan(&pq, || RsaPrivateKey::from_components(n, e, d, primes));
    assert_eq!((result.is_ok(), hits), (true, 0));
}

/// Factors that do not match the modulus are rejected before `qInv` is computed, so `p` itself can
/// be looked for here.
#[test]
fn from_components_wipes_partial_products_on_error() {
    let key = generate_key(42);
    let (n, e, d, mut primes) = components(&key);
    primes[1] = generate_key(43).primes()[1].clone();

    let (result, hits) = scan(&key.primes()[0], || {
        RsaPrivateKey::from_components(n, e, d, primes)
    });
    assert_eq!((result, hits), (Err(Error::InvalidModulus), 0));
}

/// An even exponent has no inverse, so construction stops after the modulus and the private
/// exponent are computed from the factors, before crypto-bigint copies `p` to compute `qInv`.
fn even_exponent() -> BoxedUint {
    BoxedUint::from(65_536u64)
}

/// `p - 1` and `q - 1` differ from `p` and `q` in the lowest limb only, so looking for `p` and `q`
/// finds them too.
#[test]
fn from_primes_wipes_intermediate_values() {
    let key = generate_key(42);
    let (p, q) = (&key.primes()[0], &key.primes()[1]);
    let totient = minus_one(p).concatenating_mul(minus_one(q));

    for (name, secret) in [("p", p), ("q", q), ("totient", &totient)] {
        let primes = key.primes().to_vec();
        let (result, hits) = scan(secret, || {
            RsaPrivateKey::from_primes(primes, even_exponent())
        });
        assert_eq!((result, hits), (Err(Error::InvalidPrime), 0), "{name}");
    }
}

#[test]
fn from_primes_wipes_partial_products() {
    let key = three_prime_key();
    let (p, q) = (&key.primes()[0], &key.primes()[1]);
    let pq = p.concatenating_mul(q);
    let partial_totient = minus_one(p).concatenating_mul(minus_one(q));

    for (name, secret) in [("p * q", pq), ("(p - 1) * (q - 1)", partial_totient)] {
        let (primes, e) = (key.primes().to_vec(), key.e().clone());
        let (result, hits) = scan(&secret, || RsaPrivateKey::from_primes(primes, e));
        assert_eq!((result.is_ok(), hits), (true, 0), "{name}");
    }
}

#[test]
fn from_p_q_wipes_intermediate_values() {
    let key = generate_key(42);
    let (p, q) = (&key.primes()[0], &key.primes()[1]);
    let (p1, q1) = (minus_one(p), minus_one(q));
    let gcd = NonZero::new(p1.gcd(&q1)).unwrap();
    let quotient = &p1 / &gcd;
    let lcm = quotient.concatenating_mul(&q1);

    for (name, secret) in [
        ("p", p),
        ("q", q),
        ("(p - 1) / gcd", &quotient),
        ("lcm", &lcm),
    ] {
        // Copies that crypto-bigint makes of its operands, which `sad-rsa` cannot reach.
        let (_, unreachable) = scan(secret, || p1.gcd(&q1));

        let (p, q) = (p.clone(), q.clone());
        let (result, hits) = scan(secret, || RsaPrivateKey::from_p_q(p, q, even_exponent()));
        assert_eq!(
            (result, hits),
            (Err(Error::InvalidPrime), unreachable),
            "{name}"
        );
    }
}

/// Recomputes the intermediate values of the factor recovery (NIST SP 800-56B Rev. 2, Appendix
/// C.2) to look for each of them.
#[test]
fn prime_recovery_wipes_intermediate_values() {
    let key = generate_key(42);
    let (n, e, d, primes) = components(&key);
    let wide = |x: &BoxedUint| -> BoxedUint { x.resize_unchecked(4096) };
    let one = wide(&BoxedUint::one());

    let a1 = wide(&d).wrapping_mul(&e).wrapping_sub(&one);
    let n_minus_1 = wide(&minus_one(&n));
    let a = a1.wrapping_mul(n_minus_1.gcd(&a1));
    let wide_n = NonZero::new(wide(&n)).unwrap();
    let m = &a / &wide_n;
    let mn = m.wrapping_mul(&n);
    let r = a.wrapping_sub(&mn);
    let n_minus_r = wide(&n).wrapping_sub(&r);
    let m_plus_1 = NonZero::new(m.wrapping_add(&one)).unwrap();
    let b = wide(&primes[0]).wrapping_add(&primes[1]);
    let b_squared = b.wrapping_square();
    let y = {
        let (large, small) = if primes[0] > primes[1] {
            (0, 1)
        } else {
            (1, 0)
        };
        wide(&primes[large]).wrapping_sub(&primes[small])
    };
    let y_squared = y.wrapping_square();
    let two_p = wide(&primes[0]).wrapping_add(&primes[0]);
    let two_q = wide(&primes[1]).wrapping_add(&primes[1]);

    for (name, secret) in [
        ("d", &d),
        ("d * e - 1", &a1),
        ("a", &a),
        ("m * n", &mn),
        ("r", &r),
        ("n - r", &n_minus_r),
        ("b", &b),
        ("b^2", &b_squared),
        ("b^2 - 4 * n", &y_squared),
        ("y", &y),
        ("2 * p", &two_p),
        ("2 * q", &two_q),
    ] {
        // Copies that crypto-bigint makes while it computes the same steps, which `sad-rsa`
        // cannot reach. The results are returned, so that they are not counted.
        let (_, unreachable) = scan(secret, || {
            (
                n_minus_1.gcd(&a1),
                &a / &wide_n,
                &n_minus_r % &m_plus_1,
                &n_minus_r / &m_plus_1,
                y_squared.floor_sqrt(),
            )
        });

        let (n, e, d) = (n.clone(), e.clone(), d.clone());
        let (result, hits) = scan(secret, || RsaPrivateKey::from_components(n, e, d, vec![]));
        assert!(result.is_ok());
        assert!(
            hits <= unreachable,
            "{name}: {hits} unwiped, {unreachable} unreachable"
        );
    }
}

fn minus_one(x: &BoxedUint) -> BoxedUint {
    x.wrapping_sub(BoxedUint::one())
}

fn three_prime_key() -> RsaPrivateKey {
    let (a, b) = (generate_key(42), generate_key(43));
    let primes = vec![
        a.primes()[0].clone(),
        a.primes()[1].clone(),
        b.primes()[0].clone(),
    ];
    RsaPrivateKey::from_primes(primes, a.e().clone()).expect("valid key")
}

fn components(key: &RsaPrivateKey) -> (BoxedUint, BoxedUint, BoxedUint, Vec<BoxedUint>) {
    (
        key.n().as_ref().clone(),
        key.e().clone(),
        key.d().clone(),
        key.primes().to_vec(),
    )
}
