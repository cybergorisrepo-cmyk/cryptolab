//! Known-answer and error-path tests for the public API of `cryptolab-core`.
//!
//! The unit tests inside each module cover the happy paths; this file pins down the *exact*
//! values the GUI and the Notebook show to learners (textbook examples whose answers can be
//! checked by hand) and the error cases that user input can reach. Everything here is
//! deterministic: no assertion depends on a random value.

use cryptolab_core::{ec, lattice, nt, toy};
use num_bigint::{BigInt, BigUint};

/// `BigUint` from a small literal.
fn u(n: u64) -> BigUint {
    BigUint::from(n)
}

/// `BigInt` from a small literal.
fn i(n: i64) -> BigInt {
    BigInt::from(n)
}

/// A list of `BigInt`s from small literals (for CRT inputs and remainder tables).
fn ints(ns: &[i64]) -> Vec<BigInt> {
    ns.iter().copied().map(i).collect()
}

/// The textbook curve y² = x³ + 2x + 2 over F₁₇ (19 points, generator (5, 1)).
fn textbook_curve() -> ec::FpCurve {
    ec::FpCurve::new(17, 2, 2).expect("textbook curve is valid")
}

/// The Wikipedia RSA example: p = 61, q = 53, e = 17 (n = 3233, φ = 3120, d = 2753).
fn wikipedia_rsa() -> toy::RsaToy {
    toy::RsaToy::from_primes(&u(61), &u(53), &u(17)).expect("valid textbook key")
}

/// Textbook RSA with the Wikipedia primes and a custom public exponent.
fn rsa_with_e(e: u64) -> Result<toy::RsaToy, String> {
    toy::RsaToy::from_primes(&u(61), &u(53), &u(e))
}

/// Toy Diffie–Hellman from small literals.
fn dh(p: u64, g: u64, a: u64, b: u64) -> Result<toy::DhToy, String> {
    toy::DhToy::run(&u(p), &u(g), &u(a), &u(b))
}

// ---------------------------------------------------------------------------------------------
// nt: parsing and modular arithmetic
// ---------------------------------------------------------------------------------------------

#[test]
fn parse_biguint_accepts_hex_prefixes_spaces_and_underscores() {
    assert_eq!(nt::parse_biguint("0XFF"), Ok(u(255)));
    assert_eq!(nt::parse_biguint("  1 000 000 "), Ok(u(1_000_000)));
    assert_eq!(nt::parse_biguint("0x_dead_beef"), Ok(u(0xdead_beef)));
    for bad in ["", "   ", "-1", "0x", "12a", "1.5"] {
        assert!(nt::parse_biguint(bad).is_err(), "{bad:?} should be rejected");
    }
}

#[test]
fn parse_bigint_handles_negative_hex() {
    assert_eq!(nt::parse_bigint("-0x10"), Ok(i(-16)));
    assert_eq!(nt::parse_bigint("  -7 "), Ok(i(-7)));
    assert!(nt::parse_bigint("--7").is_err());
    assert!(nt::parse_bigint("-").is_err());
}

#[test]
fn modulo_is_always_non_negative() {
    assert_eq!(nt::modulo(&i(-7), &i(3)), i(2));
    assert_eq!(nt::modulo(&i(7), &i(3)), i(1));
    assert_eq!(nt::modulo(&i(-9), &i(3)), i(0));
}

#[test]
fn to_nonneg_rejects_negatives() {
    assert_eq!(nt::to_nonneg(&i(42)), Ok(u(42)));
    assert_eq!(nt::to_nonneg(&i(0)), Ok(u(0)));
    assert!(nt::to_nonneg(&i(-1)).is_err());
}

#[test]
fn gcd_steps_match_the_textbook_table() {
    // 1071 = 2·462 + 147, 462 = 3·147 + 21, 147 = 7·21 + 0  ⇒  gcd = 21.
    let (g, steps) = nt::gcd_steps(&u(1071), &u(462));
    assert_eq!(g, u(21));
    let rows: Vec<_> = steps
        .iter()
        .map(|s| (s.a.clone(), s.b.clone(), s.q.clone(), s.r.clone()))
        .collect();
    assert_eq!(
        rows,
        vec![
            (u(1071), u(462), u(2), u(147)),
            (u(462), u(147), u(3), u(21)),
            (u(147), u(21), u(7), u(0)),
        ]
    );
    // gcd(a, 0) = a with no division steps.
    assert_eq!(nt::gcd_steps(&u(5), &u(0)), (u(5), vec![]));
}

#[test]
fn egcd_matches_the_textbook_table() {
    // 240 and 46: remainders 240, 46, 10, 6, 4, 2, 0 and Bézout coefficients −9·240 + 47·46 = 2.
    let e = nt::egcd(&i(240), &i(46));
    assert_eq!((&e.g, &e.x, &e.y), (&i(2), &i(-9), &i(47)));
    let remainders: Vec<_> = e.rows.iter().map(|r| r.r.clone()).collect();
    assert_eq!(remainders, ints(&[240, 46, 10, 6, 4, 2, 0]));
    // Every row satisfies r = s·a + t·b, and only the two seed rows lack a quotient.
    for row in &e.rows {
        assert_eq!(&row.s * 240 + &row.t * 46, row.r);
    }
    assert_eq!(e.rows.iter().filter(|r| r.q.is_none()).count(), 2);
}

#[test]
fn lcm_known_values() {
    assert_eq!(nt::lcm(&u(4), &u(6)), u(12));
    assert_eq!(nt::lcm(&u(21), &u(6)), u(42));
    assert_eq!(nt::lcm(&u(0), &u(5)), u(0));
    assert_eq!(nt::lcm(&u(7), &u(0)), u(0));
}

#[test]
fn mod_inverse_edge_cases() {
    assert_eq!(nt::mod_inverse(&u(3), &u(0)), None);
    assert_eq!(nt::mod_inverse(&u(0), &u(7)), None);
    // Inputs larger than the modulus are reduced first: 14 ≡ 3 (mod 11), and 3·4 ≡ 1.
    assert_eq!(nt::mod_inverse(&u(14), &u(11)), Some(u(4)));
}

#[test]
fn modpow_steps_record_each_exponent_bit() {
    // 117 = 0b111_0101, processed from the most significant bit.
    let (r, steps) = nt::modpow_steps(&u(5), &u(117), &u(19));
    assert_eq!(r, u(1));
    let bits: Vec<bool> = steps.iter().map(|s| s.bit).collect();
    assert_eq!(bits, vec![true, true, true, false, true, false, true]);
    // A multiply happens exactly on the 1 bits.
    assert!(steps.iter().all(|s| s.bit == s.after_multiply.is_some()));
}

#[test]
fn modpow_steps_edge_cases() {
    // x^0 = 1 with no steps; everything is 0 mod 1.
    let (r, steps) = nt::modpow_steps(&u(9), &u(0), &u(7));
    assert_eq!(r, u(1));
    assert!(steps.is_empty());
    assert_eq!(nt::modpow_steps(&u(9), &u(5), &u(1)).0, u(0));
}

#[test]
#[should_panic(expected = "modulus must be > 0")]
fn modpow_steps_rejects_zero_modulus() {
    let _ = nt::modpow_steps(&u(2), &u(3), &u(0));
}

// ---------------------------------------------------------------------------------------------
// nt: primality, factoring, orders
// ---------------------------------------------------------------------------------------------

#[test]
fn miller_rabin_round_exposes_carmichael_561() {
    // 560 = 2⁴ · 35. Base 2: 2³⁵ ≡ 263, then 166, 67, 1 — hits 1 without passing −1 ⇒ composite.
    let t = nt::miller_rabin_round(&u(561), &u(2));
    assert_eq!((t.s, t.d.clone()), (4, u(35)));
    assert_eq!(t.sequence, vec![u(263), u(166), u(67), u(1)]);
    assert!(!t.passed);
}

#[test]
fn miller_rabin_round_strong_liar_and_witness_for_221() {
    // 221 = 13 · 17, 220 = 2² · 55. Base 174 is a strong liar, base 137 a witness.
    let liar = nt::miller_rabin_round(&u(221), &u(174));
    assert_eq!(liar.sequence, vec![u(47), u(220)]);
    assert!(liar.passed);
    let witness = nt::miller_rabin_round(&u(221), &u(137));
    assert_eq!(witness.sequence, vec![u(188), u(205)]);
    assert!(!witness.passed);
    // The full test is not fooled by one liar.
    assert!(!nt::is_probable_prime(&u(221)));
}

#[test]
fn primality_edge_cases() {
    assert!(!nt::is_probable_prime(&u(0)));
    assert!(!nt::is_probable_prime(&u(1)));
    assert!(nt::is_probable_prime(&u(3)));
    // Strong pseudoprime to bases 2, 3, 5 and 7: 3215031751 = 151 · 751 · 28351.
    assert!(!nt::is_probable_prime(&u(3_215_031_751)));
    // Largest prime below 2⁶⁴.
    assert!(nt::is_probable_prime(&u(18_446_744_073_709_551_557)));
}

#[test]
fn next_and_prev_prime_edge_cases() {
    assert_eq!(nt::next_prime(&u(0)), u(2));
    assert_eq!(nt::next_prime(&u(2)), u(3));
    assert_eq!(nt::next_prime(&u(13)), u(17));
    assert_eq!(nt::prev_prime(&u(2)), None);
    assert_eq!(nt::prev_prime(&u(3)), Some(u(2)));
    assert_eq!(nt::prev_prime(&u(0)), None);
}

#[test]
fn random_prime_has_the_requested_size() {
    for bits in [2u64, 3, 8, 16] {
        let p = nt::random_prime(bits);
        assert_eq!(p.bits(), bits, "{p} should have {bits} bits");
        assert!(nt::is_probable_prime(&p));
    }
}

#[test]
fn sieve_edge_cases_and_count() {
    assert!(nt::sieve(0).is_empty());
    assert!(nt::sieve(1).is_empty());
    assert_eq!(nt::sieve(2), vec![2]);
    // π(100) = 25, and they are exactly SMALL_PRIMES.
    let small: Vec<u64> = nt::SMALL_PRIMES.iter().map(|&p| u64::from(p)).collect();
    assert_eq!(nt::sieve(100), small);
    // π(10⁴) = 1229.
    assert_eq!(nt::sieve(10_000).len(), 1229);
}

#[test]
fn factorize_edge_cases() {
    assert!(nt::factorize(&u(0)).is_err());
    assert_eq!(nt::factorize(&u(1)), Ok(vec![]));
    assert_eq!(nt::factorize(&u(97)), Ok(vec![(u(97), 1)]));
    assert_eq!(nt::factorize(&u(1 << 20)), Ok(vec![(u(2), 20)]));
    // RSA's textbook n.
    assert_eq!(nt::factorize(&u(3233)), Ok(vec![(u(53), 1), (u(61), 1)]));
}

#[test]
fn euler_phi_known_values() {
    assert_eq!(nt::euler_phi(&u(1)), Ok(u(1)));
    assert_eq!(nt::euler_phi(&u(97)), Ok(u(96)));
    assert_eq!(nt::euler_phi(&u(3233)), Ok(u(3120)));
    assert!(nt::euler_phi(&u(0)).is_err());
}

#[test]
fn multiplicative_order_known_values() {
    assert_eq!(nt::multiplicative_order(&u(3), &u(7)), Ok(Some(u(6))));
    assert_eq!(nt::multiplicative_order(&u(10), &u(7)), Ok(Some(u(6))));
    assert_eq!(nt::multiplicative_order(&u(1), &u(7)), Ok(Some(u(1))));
    // No order when gcd(a, n) ≠ 1.
    assert_eq!(nt::multiplicative_order(&u(6), &u(9)), Ok(None));
}

#[test]
fn primitive_root_known_values_and_errors() {
    assert_eq!(nt::primitive_root(&u(2)), Ok(u(1)));
    assert_eq!(nt::primitive_root(&u(7)), Ok(u(3)));
    assert_eq!(nt::primitive_root(&u(3329)), Ok(u(3))); // ML-KEM's q
    assert!(nt::primitive_root(&u(15)).is_err());
}

#[test]
fn crt_rejects_bad_systems() {
    assert!(nt::crt(&[], &[]).is_err());
    assert!(nt::crt(&ints(&[1, 2]), &ints(&[3])).is_err());
    assert!(nt::crt(&ints(&[1]), &ints(&[0])).is_err());
    assert!(nt::crt(&ints(&[1]), &ints(&[-5])).is_err());
    // x ≡ 1 (mod 4) and x ≡ 2 (mod 6) disagree mod gcd(4, 6) = 2.
    assert!(nt::crt(&ints(&[1, 2]), &ints(&[4, 6])).is_err());
}

#[test]
fn crt_non_coprime_moduli_and_negative_residues() {
    // x ≡ 3 (mod 4), x ≡ 5 (mod 6)  ⇒  x ≡ 11 (mod 12).
    assert_eq!(nt::crt(&ints(&[3, 5]), &ints(&[4, 6])), Ok((i(11), i(12))));
    // x ≡ −1 (mod 5)  ⇒  x = 4.
    assert_eq!(nt::crt(&ints(&[-1]), &ints(&[5])), Ok((i(4), i(5))));
}

#[test]
fn discrete_log_edge_cases() {
    // g^0 = 1.
    assert_eq!(nt::discrete_log_bsgs(2, 1, 1_000_003).map(|(x, _)| x), Some(0));
    // 4 generates only {1, 2, 4} mod 7, so 3 has no logarithm.
    assert_eq!(nt::discrete_log_bsgs(4, 3, 7), None);
    assert_eq!(nt::discrete_log_bsgs(2, 1, 1), None);
    assert_eq!(nt::discrete_log_brute(4, 3, 7, 100), (None, vec![1, 4, 2, 1, 4, 2, 1]));
    assert_eq!(nt::discrete_log_brute(5, 8, 23, 0), (None, vec![]));
    assert_eq!(nt::discrete_log_brute(5, 8, 1, 10), (None, vec![]));
}

// ---------------------------------------------------------------------------------------------
// toy: textbook RSA and Diffie–Hellman
// ---------------------------------------------------------------------------------------------

#[test]
fn rsa_walkthrough_has_every_step() {
    let k = wikipedia_rsa();
    assert_eq!((k.n.clone(), k.phi.clone()), (u(3233), u(3120)));
    assert_eq!(k.steps.len(), 7);
    assert!(k.steps[1].detail.contains("n = 3233"));
    assert!(k.steps[4].detail.contains("2753"));
    let (m, crt_steps) = k.decrypt_crt(&u(2790));
    assert_eq!(m, u(65));
    assert_eq!(crt_steps.len(), 4);
}

#[test]
fn rsa_rejects_out_of_range_exponents_and_messages() {
    assert!(rsa_with_e(1).is_err());
    assert!(rsa_with_e(3120).is_err()); // e = φ(n)
    assert!(rsa_with_e(3121).is_err()); // e > φ(n)
    assert!(rsa_with_e(65).is_err()); // gcd(65, 3120) = 5
    assert!(rsa_with_e(7).is_ok());
    let not_prime = toy::RsaToy::from_primes(&u(60), &u(53), &u(17)).unwrap_err();
    assert!(not_prime.starts_with("p = 60"), "{not_prime}");
    let k = wikipedia_rsa();
    assert!(k.encrypt(&u(3233)).is_err()); // m = n
    assert!(k.encrypt(&u(3232)).is_ok());
}

#[test]
fn textbook_rsa_is_malleable() {
    // E(a)·E(b) = E(a·b): an attacker can multiply ciphertexts without the key.
    let k = wikipedia_rsa();
    let (ca, cb) = (k.encrypt(&u(2)).unwrap(), k.encrypt(&u(65)).unwrap());
    let forged = (ca * cb) % &k.n;
    assert_eq!(k.decrypt(&forged), u(130));
}

#[test]
fn rsa_signatures_reduce_mod_n() {
    let k = wikipedia_rsa();
    assert_eq!(k.sign(&u(123)), k.sign(&u(123 + 3233)));
    assert!(k.verify(&u(123 + 3233), &k.sign(&u(123))));
}

#[test]
fn rsa_generate_produces_a_consistent_key() {
    let k = toy::RsaToy::generate(16);
    assert_ne!(k.p, k.q);
    assert_eq!(&k.p * &k.q, k.n);
    assert_eq!((&k.e * &k.d) % &k.phi, u(1));
}

#[test]
fn text_integer_encoding() {
    assert_eq!(toy::text_to_int("A"), u(65));
    assert_eq!(toy::text_to_int("hi"), u(0x6869));
    assert_eq!(toy::text_to_int(""), u(0));
    assert_eq!(toy::int_to_text(&u(0)), "");
    assert_eq!(toy::int_to_text(&toy::text_to_int("CryptoLab ✓")), "CryptoLab ✓");
}

#[test]
fn dh_rejects_bad_parameters() {
    assert!(dh(24, 5, 6, 15).is_err()); // p not prime
    assert!(dh(23, 1, 6, 15).is_err()); // g < 2
    assert!(dh(23, 23, 6, 15).is_err()); // g ≥ p
    assert!(dh(23, 5, 0, 15).is_err()); // a = 0
    assert!(dh(23, 5, 6, 0).is_err()); // b = 0
}

#[test]
fn dh_walkthrough_has_every_step() {
    let d = dh(23, 5, 6, 15).expect("textbook DH");
    assert_eq!(d.steps.len(), 7);
    assert!(d.steps[6].detail.contains("s = 2"), "{}", d.steps[6].detail);
}

// ---------------------------------------------------------------------------------------------
// ec: u64 helpers and the small-field curve
// ---------------------------------------------------------------------------------------------

#[test]
fn is_prime_u64_known_values() {
    for p in [
        2u64,
        3,
        37,
        41,
        65_539,
        1_000_003,
        (1 << 61) - 1,
        18_446_744_073_709_551_557,
    ] {
        assert!(ec::is_prime_u64(p), "{p} is prime");
    }
    for c in [0u64, 1, 4, 561, 3_215_031_751, u64::MAX] {
        assert!(!ec::is_prime_u64(c), "{c} is not prime");
    }
}

#[test]
fn mul_mod_and_pow_mod_do_not_overflow() {
    assert_eq!(ec::mul_mod(u64::MAX, u64::MAX, 1_000_000_007), 114_944_269);
    assert_eq!(ec::pow_mod(2, 10, 1000), 24);
    assert_eq!(ec::pow_mod(5, 0, 7), 1);
    assert_eq!(ec::pow_mod(5, 3, 1), 0);
    // Fermat: a^(p−1) ≡ 1 for the largest u64 prime.
    let p = 18_446_744_073_709_551_557;
    assert_eq!(ec::pow_mod(3, p - 1, p), 1);
}

#[test]
fn factor_u64_known_values() {
    assert_eq!(ec::factor_u64(360), vec![(2, 3), (3, 2), (5, 1)]);
    assert_eq!(ec::factor_u64(97), vec![(97, 1)]);
    assert_eq!(ec::factor_u64(1), vec![]);
    assert_eq!(ec::factor_u64(1 << 40), vec![(2, 40)]);
}

#[test]
fn fp_curve_reduces_coefficients_and_checks_hasse() {
    // a = 19 ≡ 2 and b = 36 ≡ 2 (mod 17): the same textbook curve.
    assert_eq!(ec::FpCurve::new(17, 19, 36), Ok(textbook_curve()));
    let c = textbook_curve();
    // 2√17 ≈ 8.25  ⇒  #E ∈ [10, 26].
    assert_eq!(c.hasse_interval(), (10, 26));
    assert!(c.hasse_ok(10) && c.hasse_ok(26));
    assert!(!c.hasse_ok(9) && !c.hasse_ok(27));
    assert_ne!(c.discriminant_mod_p(), 0);
    assert_eq!(c.rhs(5), 1); // 125 + 10 + 2 = 137 ≡ 1 = 1²
}

#[test]
fn fp_doubling_slope_matches_hand_calculation() {
    // 2·(5, 1): λ = (3·5² + 2) / (2·1) = 77/2 ≡ 9 · 9 ≡ 13 (mod 17), result (6, 3).
    let c = textbook_curve();
    assert_eq!(c.add_with_lambda(Some((5, 1)), Some((5, 1))), (Some((6, 3)), Some(13)));
    // Adding 𝒪 or −P has no slope.
    assert_eq!(c.add_with_lambda(None, Some((5, 1))), (Some((5, 1)), None));
    assert_eq!(c.add_with_lambda(Some((5, 1)), Some((5, 16))), (None, None));
    assert!(!c.is_on_curve(Some((5, 2))));
    assert!(!c.is_on_curve(Some((17, 1))), "coordinates must be reduced mod p");
}

#[test]
fn fp_curve_limits_and_degenerate_keys() {
    // Enumeration is capped at MAX_ENUM_P.
    let big = ec::FpCurve::new(1_000_033, 1, 1).expect("valid curve");
    assert!(big.points().is_err());
    // k = 0 gives the point at infinity, with an empty trace.
    let kp = ec::toy_keypair(&textbook_curve(), Some((5, 1)), 0);
    assert_eq!(kp.public_q, None);
    assert!(kp.trace.is_empty());
    assert_eq!(textbook_curve().point_order(None), 1);
}

#[test]
fn fmt_point_formats_both_cases() {
    assert_eq!(ec::fmt_point(Some((5, 1))), "(5, 1)");
    assert!(ec::fmt_point(None).contains("infinity"));
}

// ---------------------------------------------------------------------------------------------
// lattice: modular helpers and the linear-algebra attack
// ---------------------------------------------------------------------------------------------

#[test]
fn lattice_modular_helpers() {
    assert_eq!(lattice::modq(-1, 7), 6);
    assert_eq!(lattice::modq(14, 7), 0);
    assert_eq!(lattice::centered(3, 7), 3);
    assert_eq!(lattice::centered(4, 7), -3);
    assert_eq!(lattice::mod_inverse(-3, 97), Some(32)); // −3 ≡ 94, 94·32 ≡ 1
    assert_eq!(lattice::mod_inverse(6, 9), None);
    assert!(!lattice::is_prime(1) && !lattice::is_prime(-7));
    assert_eq!(lattice::next_prime(-5), 2);
    assert_eq!(lattice::next_prime(3329), 3329);
}

#[test]
fn solve_mod_q_solves_square_systems() {
    // [1 2; 3 4]·(3, 5) = (13, 29) ≡ (6, 1) mod 7.
    let a = vec![vec![1, 2], vec![3, 4]];
    assert_eq!(lattice::solve_mod_q(&a, &[6, 1], 7), Some(vec![3, 5]));
    // Negative inputs are reduced first.
    assert_eq!(lattice::solve_mod_q(&a, &[-1, -6], 7), Some(vec![3, 5]));
}

#[test]
fn solve_mod_q_rejects_bad_systems() {
    let singular = vec![vec![1, 2], vec![2, 4]];
    assert_eq!(lattice::solve_mod_q(&singular, &[1, 2], 7), None);
    // Overdetermined and inconsistent (a third, contradicting equation x + y = 0).
    let tall = vec![vec![1, 2], vec![3, 4], vec![1, 1]];
    assert_eq!(lattice::solve_mod_q(&tall, &[6, 1, 0], 7), None);
    // ...but consistent when the third equation agrees: 3 + 5 = 8 ≡ 1.
    assert_eq!(lattice::solve_mod_q(&tall, &[6, 1, 1], 7), Some(vec![3, 5]));
    // Fewer equations than unknowns, mismatched lengths, empty input.
    assert_eq!(lattice::solve_mod_q(&[vec![1, 2]], &[3], 7), None);
    assert_eq!(lattice::solve_mod_q(&[vec![1]], &[1, 2], 7), None);
    assert_eq!(lattice::solve_mod_q(&[], &[], 7), None);
}

#[test]
fn sample_noise_with_zero_sigma_is_exactly_zero() {
    let mut rng = lattice::lab_rng(1);
    assert!((0..100).all(|_| lattice::sample_noise(&mut rng, 0.0) == 0));
    assert!((0..100).all(|_| lattice::sample_noise(&mut rng, -1.0) == 0));
}
