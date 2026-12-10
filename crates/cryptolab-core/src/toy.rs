//! Step-by-step "textbook" RSA and Diffie–Hellman.
//!
//! ⚠ EXPERIMENTAL — educational only, not for production.
//! Textbook RSA has no padding (malleable, deterministic) and toy DH groups are
//! tiny. Real systems use RSA-OAEP/PSS, X25519, and post-quantum ML-KEM.

use crate::nt::{egcd, is_probable_prime, mod_inverse, random_prime};
use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, Zero};

/// A labelled line in a walkthrough ("Step 3: compute φ(n)", value).
#[derive(Clone, Debug)]
pub struct Step {
    /// Short heading, e.g. `"3. Euler's totient"`.
    pub title: String,
    /// Multi-line explanation with the concrete values.
    pub detail: String,
}

/// Shorthand constructor for a [`Step`].
fn step(title: impl Into<String>, detail: impl Into<String>) -> Step {
    Step {
        title: title.into(),
        detail: detail.into(),
    }
}

/// A textbook RSA key pair with every intermediate value kept for display.
/// **EXPERIMENTAL — no padding, educational only.**
#[derive(Clone, Debug)]
pub struct RsaToy {
    /// First secret prime.
    pub p: BigUint,
    /// Second secret prime.
    pub q: BigUint,
    /// Public modulus `n = p·q`.
    pub n: BigUint,
    /// Euler's totient `φ(n) = (p−1)(q−1)`.
    pub phi: BigUint,
    /// Public exponent.
    pub e: BigUint,
    /// Private exponent `d = e⁻¹ mod φ(n)`.
    pub d: BigUint,
    /// Key-generation walkthrough.
    pub steps: Vec<Step>,
}

impl RsaToy {
    /// Build an RSA key from explicit primes and public exponent.
    ///
    /// # Errors
    ///
    /// Returns a message if `p` or `q` is not prime, `p == q`, or `e` is not a valid exponent
    /// (`1 < e < φ(n)` and `gcd(e, φ(n)) = 1`).
    pub fn from_primes(p: &BigUint, q: &BigUint, e: &BigUint) -> Result<Self, String> {
        if !is_probable_prime(p) {
            return Err(format!("p = {p} is not prime"));
        }
        if !is_probable_prime(q) {
            return Err(format!("q = {q} is not prime"));
        }
        if p == q {
            return Err("p and q must be different (otherwise n = p² is trivially factored)".into());
        }
        let n = p * q;
        let phi = (p - 1u32) * (q - 1u32);
        if *e <= BigUint::one() || *e >= phi {
            return Err(format!("e must satisfy 1 < e < φ(n) = {phi}"));
        }
        let g = e.gcd(&phi);
        if !g.is_one() {
            return Err(format!("gcd(e, φ(n)) = {g}, must be 1 — pick a different e"));
        }
        let d = mod_inverse(e, &phi).ok_or("no inverse")?;
        let eg = egcd(&BigInt::from(e.clone()), &BigInt::from(phi.clone()));
        let steps = vec![
            step("1. Pick two secret primes", format!("p = {p}\nq = {q}")),
            step("2. Public modulus n = p·q", format!("n = {n}   ({} bits)", n.bits())),
            step(
                "3. Euler's totient φ(n) = (p−1)(q−1)",
                format!("φ(n) = {} · {} = {phi}", p - 1u32, q - 1u32),
            ),
            step(
                "4. Choose public exponent e with gcd(e, φ) = 1",
                format!("e = {e}, gcd(e, φ) = 1 ✓"),
            ),
            step(
                "5. Private exponent d = e⁻¹ mod φ(n) (extended Euclid)",
                format!(
                    "Extended Euclid gives ({})·e + ({})·φ = 1\n⇒ d ≡ {} (mod φ) = {d}\ncheck: e·d mod φ = {}",
                    eg.x,
                    eg.y,
                    eg.x,
                    (e * &d) % &phi
                ),
            ),
            step("Public key", format!("(n, e) = ({n}, {e})")),
            step(
                "Private key",
                format!("(n, d) = ({n}, {d})   — keep p, q, φ, d secret!"),
            ),
        ];
        Ok(Self {
            p: p.clone(),
            q: q.clone(),
            n,
            phi,
            e: e.clone(),
            d,
            steps,
        })
    }

    /// Generate random primes of `bits` each (at least 3), with the first of
    /// `e = 65537, 257, 17, 5, 3` that is valid for the resulting `φ(n)`.
    pub fn generate(bits: u64) -> Self {
        // With 2-bit primes ({2, 3}) φ(n) = 2 and no exponent is valid, so the loop
        // below would never terminate. 3 bits ({5, 7}) is the smallest size that works.
        let bits = bits.max(3);
        loop {
            let p = random_prime(bits);
            let q = random_prime(bits);
            if p == q {
                continue;
            }
            let phi = (&p - 1u32) * (&q - 1u32);
            for e in [65537u32, 257, 17, 5, 3] {
                let e = BigUint::from(e);
                if e < phi
                    && e.gcd(&phi).is_one()
                    && let Ok(k) = Self::from_primes(&p, &q, &e)
                {
                    return k;
                }
            }
        }
    }

    /// Textbook encryption `c = m^e mod n`.
    ///
    /// # Errors
    ///
    /// Returns a message if `m >= n` (the message would be reduced and lost).
    pub fn encrypt(&self, m: &BigUint) -> Result<BigUint, String> {
        if m >= &self.n {
            return Err(format!(
                "message m must be < n ({}); use bigger primes or a shorter message",
                self.n
            ));
        }
        Ok(m.modpow(&self.e, &self.n))
    }

    /// Textbook decryption `m = c^d mod n`.
    pub fn decrypt(&self, c: &BigUint) -> BigUint {
        c.modpow(&self.d, &self.n)
    }

    /// Decrypt via CRT (how real implementations speed things up ~4×).
    pub fn decrypt_crt(&self, c: &BigUint) -> (BigUint, Vec<Step>) {
        let dp = &self.d % (&self.p - 1u32);
        let dq = &self.d % (&self.q - 1u32);
        let qinv = mod_inverse(&self.q, &self.p).unwrap_or_default();
        let m1 = c.modpow(&dp, &self.p);
        let m2 = c.modpow(&dq, &self.q);
        let diff = (BigInt::from(m1.clone()) - BigInt::from(m2.clone())) * BigInt::from(qinv.clone());
        let h = crate::nt::modulo(&diff, &BigInt::from(self.p.clone()))
            .to_biguint()
            .unwrap_or_default();
        let m = &m2 + &h * &self.q;
        let steps = vec![
            step("dp = d mod (p−1), dq = d mod (q−1)", format!("dp = {dp}, dq = {dq}")),
            step("m1 = c^dp mod p, m2 = c^dq mod q", format!("m1 = {m1}, m2 = {m2}")),
            step(
                "qinv = q⁻¹ mod p, h = qinv·(m1−m2) mod p",
                format!("qinv = {qinv}, h = {h}"),
            ),
            step("m = m2 + h·q", format!("m = {m}")),
        ];
        (m, steps)
    }

    /// Textbook signature `s = m^d mod n` (no hashing or padding).
    pub fn sign(&self, m: &BigUint) -> BigUint {
        (m % &self.n).modpow(&self.d, &self.n)
    }

    /// Check `s^e ≡ m (mod n)`.
    pub fn verify(&self, m: &BigUint, s: &BigUint) -> bool {
        s.modpow(&self.e, &self.n) == m % &self.n
    }
}

/// Encode UTF-8 text as a big-endian integer (how textbook demos map text → m).
pub fn text_to_int(s: &str) -> BigUint {
    BigUint::from_bytes_be(s.as_bytes())
}

/// Decode a big-endian integer back to text (lossy).
pub fn int_to_text(n: &BigUint) -> String {
    if n.is_zero() {
        return String::new();
    }
    String::from_utf8_lossy(&n.to_bytes_be()).into_owned()
}

/// A finite-field Diffie–Hellman exchange with every value kept for display.
/// **EXPERIMENTAL — toy group sizes, educational only.**
#[derive(Clone, Debug)]
pub struct DhToy {
    /// Public prime modulus.
    pub p: BigUint,
    /// Public generator.
    pub g: BigUint,
    /// Alice's secret exponent.
    pub a: BigUint,
    /// Bob's secret exponent.
    pub b: BigUint,
    /// Alice's public value `A = g^a mod p`.
    pub big_a: BigUint,
    /// Bob's public value `B = g^b mod p`.
    pub big_b: BigUint,
    /// `B^a mod p`, computed by Alice.
    pub shared_alice: BigUint,
    /// `A^b mod p`, computed by Bob.
    pub shared_bob: BigUint,
    /// Exchange walkthrough.
    pub steps: Vec<Step>,
}

impl DhToy {
    /// Run the exchange with public `(p, g)` and secrets `a`, `b`.
    ///
    /// # Errors
    ///
    /// Returns a message if `p` is not prime, `g` is outside `2..p`, or a secret is zero.
    pub fn run(p: &BigUint, g: &BigUint, a: &BigUint, b: &BigUint) -> Result<Self, String> {
        if !is_probable_prime(p) {
            return Err(format!("p = {p} must be prime"));
        }
        if *g < BigUint::from(2u32) || g >= p {
            return Err("g must satisfy 2 ≤ g < p".into());
        }
        if a.is_zero() || b.is_zero() {
            return Err("secrets a and b must be ≥ 1".into());
        }
        let big_a = g.modpow(a, p);
        let big_b = g.modpow(b, p);
        let shared_alice = big_b.modpow(a, p);
        let shared_bob = big_a.modpow(b, p);
        let steps = vec![
            step(
                "1. Agree on public parameters",
                format!("prime p = {p}\ngenerator g = {g}"),
            ),
            step(
                "2. Alice picks secret a, Bob picks secret b",
                format!("a = {a}   (never sent)\nb = {b}   (never sent)"),
            ),
            step("3. Alice sends A = gᵃ mod p", format!("A = {g}^{a} mod {p} = {big_a}")),
            step("4. Bob sends B = gᵇ mod p", format!("B = {g}^{b} mod {p} = {big_b}")),
            step(
                "5. Alice computes s = Bᵃ mod p",
                format!("s = {big_b}^{a} mod {p} = {shared_alice}"),
            ),
            step(
                "6. Bob computes s = Aᵇ mod p",
                format!("s = {big_a}^{b} mod {p} = {shared_bob}"),
            ),
            step(
                "Result",
                if shared_alice == shared_bob {
                    format!("Both sides share s = {shared_alice} ✓ — Eve saw only p, g, A, B")
                } else {
                    "Mismatch?! (should never happen)".into()
                },
            ),
        ];
        Ok(Self {
            p: p.clone(),
            g: g.clone(),
            a: a.clone(),
            b: b.clone(),
            big_a,
            big_b,
            shared_alice,
            shared_bob,
            steps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_rsa_example() {
        // Wikipedia example: p=61, q=53, e=17 → d=2753
        let k = RsaToy::from_primes(&BigUint::from(61u32), &BigUint::from(53u32), &BigUint::from(17u32)).unwrap();
        assert_eq!(k.n, BigUint::from(3233u32));
        assert_eq!(k.d, BigUint::from(2753u32));
        let c = k.encrypt(&BigUint::from(65u32)).unwrap();
        assert_eq!(c, BigUint::from(2790u32));
        assert_eq!(k.decrypt(&c), BigUint::from(65u32));
        assert_eq!(k.decrypt_crt(&c).0, BigUint::from(65u32));
        let s = k.sign(&BigUint::from(123u32));
        assert!(k.verify(&BigUint::from(123u32), &s));
        assert!(!k.verify(&BigUint::from(124u32), &s));
    }

    #[test]
    fn rsa_rejects_bad_input() {
        let p = BigUint::from(61u32);
        assert!(RsaToy::from_primes(&p, &p, &BigUint::from(17u32)).is_err());
        assert!(RsaToy::from_primes(&p, &BigUint::from(55u32), &BigUint::from(17u32)).is_err());
        assert!(RsaToy::from_primes(&p, &BigUint::from(53u32), &BigUint::from(4u32)).is_err());
    }

    #[test]
    fn rsa_generated_roundtrip_text() {
        let k = RsaToy::generate(128);
        let m = text_to_int("hi bank");
        let c = k.encrypt(&m).unwrap();
        assert_eq!(int_to_text(&k.decrypt(&c)), "hi bank");
    }

    #[test]
    fn rsa_generate_tiny_sizes_terminate() {
        // Regression: 2-bit primes used to loop forever (no valid e for φ(n) = 2).
        for bits in [0, 1, 2, 3] {
            let k = RsaToy::generate(bits);
            let m = BigUint::from(2u32);
            assert_eq!(k.decrypt(&k.encrypt(&m).unwrap()), m);
        }
    }

    #[test]
    fn dh_shared_secret() {
        let d = DhToy::run(
            &BigUint::from(23u32),
            &BigUint::from(5u32),
            &BigUint::from(6u32),
            &BigUint::from(15u32),
        )
        .unwrap();
        assert_eq!(d.big_a, BigUint::from(8u32));
        assert_eq!(d.big_b, BigUint::from(19u32));
        assert_eq!(d.shared_alice, BigUint::from(2u32));
        assert_eq!(d.shared_alice, d.shared_bob);
    }
}
