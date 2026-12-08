# Glossary

Short definitions of the terms used in CryptoLab and its documentation. Section links point to the
[cryptography primer](CRYPTO_PRIMER.md) for more context.

| Term | Meaning |
|---|---|
| **AEAD** | Authenticated Encryption with Associated Data: encryption that also detects tampering, e.g. AES-256-GCM, ChaCha20-Poly1305. ([§ 7](CRYPTO_PRIMER.md#7-symmetric-block-ciphers-spn-feistel-arx)) |
| **AES** | Advanced Encryption Standard (FIPS 197), the standard 128-bit block cipher; keys of 128, 192 or 256 bits. |
| **Affine (over GF(2))** | A function built only from XOR and fixed bit rearrangements plus a constant. An affine cipher is broken by linear algebra. ([§ 8](CRYPTO_PRIMER.md#8-avalanche-and-statistical-tests)) |
| **Argon2id** | Memory-hard password hashing function (RFC 9106); the recommended way to store passwords. ([§ 13](CRYPTO_PRIMER.md#13-password-hashing)) |
| **ARX** | Cipher design using only Addition, Rotation and XOR (ChaCha20, Speck). |
| **Asymmetric cryptography** | Public-key cryptography: a public key that anyone may use and a private key kept secret. ([§ 9](CRYPTO_PRIMER.md#9-symmetric-vs-asymmetric-and-hybrid-encryption)) |
| **Avalanche effect** | A small input change (one bit) changes about half of the output bits. |
| **Baby-step giant-step** | Generic discrete-log algorithm needing about √n time and memory. Used by the Notebook's `dlog`. |
| **Birthday bound** | Collisions among `n`-bit values appear after about `2^(n/2)` random samples. ([§ 6](CRYPTO_PRIMER.md#6-hash-functions)) |
| **Block cipher** | Keyed permutation of fixed-size blocks (e.g. 128 bits for AES). |
| **Carmichael number** | Composite number that passes the Fermat primality test for every coprime base (e.g. 561). |
| **Chosen/known-plaintext attack** | Attack in which the adversary sees (or chooses) plaintext–ciphertext pairs. |
| **Collision** | Two different inputs with the same hash value. |
| **Constant-time code** | Code whose running time and memory access pattern do not depend on secret data, so timing does not leak secrets. CryptoLab's toy math is *not* constant-time. ([FAQ](FAQ.md#is-cryptolab-constant-time)) |
| **CRT** | Chinese Remainder Theorem: combine `x mod mᵢ` for several moduli into `x mod M`. ([§ 2](CRYPTO_PRIMER.md#2-modular-arithmetic)) |
| **CTR mode** | Counter mode: encrypt 0, 1, 2, … to produce a keystream that is XORed with the data. The emulator test bench tests your cipher's CTR keystream. |
| **CVP / SVP** | Closest Vector Problem / Shortest Vector Problem on lattices. ([§ 11](CRYPTO_PRIMER.md#11-lattices-and-learning-with-errors)) |
| **DDT / LAT** | Difference Distribution Table / Linear Approximation Table of an S-box; measure resistance to differential / linear cryptanalysis. |
| **Diffie–Hellman (DH)** | Key-agreement protocol based on the discrete logarithm problem. ([§ 5](CRYPTO_PRIMER.md#5-diffiehellman-and-the-discrete-logarithm)) |
| **Diffusion / confusion** | Shannon's two goals for ciphers: spread each input bit's influence widely / make the key–ciphertext relation complex. |
| **Digital signature** | Value produced with a private key that anyone can check with the public key (RSA-PSS, ECDSA, Ed25519, ML-DSA, SLH-DSA). |
| **Discrete logarithm** | Given `g` and `h = gˣ` in a group, find `x`. Hard in well-chosen groups. |
| **ECDH / ECDSA** | Diffie–Hellman / DSA over an elliptic curve. |
| **Elliptic curve** | Points satisfying `y² = x³ + ax + b` with a group law; basis of X25519, ECDSA, Ed25519. ([§ 10](CRYPTO_PRIMER.md#10-elliptic-curves)) |
| **Entropy (Shannon)** | Average information per symbol; for bytes at most 8 bits. Shown for keystreams in the Emulator. |
| **Euler's totient φ(n)** | Number of integers in `1..n` coprime to `n`. |
| **EXPERIMENTAL** | CryptoLab's label for toy or user-designed constructions: "educational only, not for production". ([ADR 0006](adr/0006-experimental-labelling-policy.md)) |
| **Extended Euclidean algorithm** | Computes `gcd(a, b)` and `x, y` with `ax + by = gcd(a, b)`; gives modular inverses. |
| **Feistel network** | Cipher structure `L ← L ⊕ F(R, k)`, swap; invertible for any round function `F`. ([§ 7](CRYPTO_PRIMER.md#7-symmetric-block-ciphers-spn-feistel-arx)) |
| **FIPS** | US Federal Information Processing Standards published by NIST (e.g. FIPS 197 = AES, FIPS 203 = ML-KEM). |
| **GCM** | Galois/Counter Mode (NIST SP 800-38D): CTR encryption plus a GHASH authentication tag. |
| **GF(2)** | The field with two elements {0, 1}, where addition is XOR and multiplication is AND. |
| **Grover's algorithm** | Quantum search giving a square-root speed-up for brute force; halves the effective bits of symmetric keys. |
| **Harvest now, decrypt later** | Recording encrypted traffic today to decrypt it once quantum computers exist. ([§ 12](CRYPTO_PRIMER.md#12-post-quantum-migration)) |
| **Hash function** | Maps any input to a fixed-size digest; preimage-, second-preimage- and collision-resistant. |
| **HKDF / HMAC** | HMAC-based key derivation function (RFC 5869) / keyed-hash message authentication code (RFC 2104). |
| **Hybrid encryption** | Public-key crypto agrees a symmetric key that encrypts the data. Also: *hybrid PQ*, combining a classical and a post-quantum algorithm (X25519MLKEM768). |
| **KEM** | Key Encapsulation Mechanism: the sender encapsulates a fresh shared secret to a public key (ML-KEM). |
| **Kerckhoffs's principle** | A system should be secure even if everything except the key is public. |
| **Key schedule** | Algorithm that derives round keys from the master key. |
| **Lattice** | All integer combinations of a set of basis vectors. |
| **LWE** | Learning With Errors: recover `s` from `b = A·s + e mod q` with small noise `e`. Basis of ML-KEM and ML-DSA. |
| **MAC** | Message Authentication Code: a keyed checksum that proves integrity and authenticity (HMAC, GMAC, Poly1305). |
| **Miller–Rabin** | Probabilistic primality test; each round catches a composite with probability ≥ 3/4. |
| **ML-KEM / ML-DSA / SLH-DSA** | NIST post-quantum standards FIPS 203 (KEM, lattice), FIPS 204 (signature, lattice), FIPS 205 (signature, hash-based). |
| **Modular inverse** | `x` with `a·x ≡ 1 (mod m)`; exists iff `gcd(a, m) = 1`. |
| **MSRV** | Minimum Supported Rust Version (1.95 for CryptoLab). |
| **Nonce** | "Number used once": a value that must never repeat for the same key (e.g. GCM's 96-bit IV). |
| **Padding (RSA)** | Randomised encoding (OAEP for encryption, PSS for signatures) that makes RSA secure; textbook RSA lacks it. |
| **Passkey** | Phishing-resistant login credential based on a per-site key pair (WebAuthn/FIDO2). ([§ 14](CRYPTO_PRIMER.md#14-passkeys)) |
| **PBKDF2** | Password-based key derivation by iterating HMAC (NIST SP 800-132); slower than a plain hash but not memory-hard. |
| **Post-quantum cryptography (PQC)** | Public-key algorithms believed secure against quantum computers (ML-KEM, ML-DSA, SLH-DSA). |
| **Primitive root** | A generator `g` modulo a prime `p`: its powers produce every non-zero residue. |
| **p-value** | Probability that a truly random source would look at least this extreme in a statistical test; CryptoLab passes a test when p ≥ 0.01. |
| **Rainbow table** | Precomputed table for reversing unsalted password hashes. Defeated by salts. |
| **Round / round key** | One repetition of a cipher's basic transformation / the key material used in that round. |
| **RSA** | Public-key system based on the difficulty of factoring `n = p·q`. ([§ 4](CRYPTO_PRIMER.md#4-rsa)) |
| **S-box** | Substitution box: a small non-linear lookup table (e.g. PRESENT's 4-bit S-box, AES's 8-bit S-box). |
| **SAC** | Strict Avalanche Criterion: every output bit flips with probability ½ when any one input bit flips. |
| **Salt** | Random per-user value hashed together with a password so equal passwords get different hashes. |
| **SBOM** | Software Bill of Materials: list of every component in a build (CryptoLab publishes CycloneDX SBOMs). |
| **Security level** | Approximate log₂ of the work needed for the best known attack ("128-bit security"). |
| **SHA-2 / SHA-3** | Standard hash families (FIPS 180-4 / FIPS 202). |
| **Shor's algorithm** | Quantum algorithm that factors and solves discrete logs efficiently; breaks RSA, DH and ECC. |
| **Side channel** | Leakage through timing, power, cache behaviour, etc., rather than the algorithm's outputs. |
| **SPN** | Substitution–Permutation Network: rounds of key addition, S-boxes and bit permutation (AES, PRESENT). |
| **Square-and-multiply** | Fast modular exponentiation using the binary digits of the exponent. |
| **STRIDE** | Threat categories: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege. |
| **Symmetric cryptography** | Encryption and MACs where both sides share the same secret key. |
| **Textbook RSA** | RSA without padding — deterministic and malleable; for teaching only. |
| **Toy** | A deliberately small or simplified construction for learning; always labelled EXPERIMENTAL in CryptoLab. |
| **X25519** | Elliptic-curve Diffie–Hellman on Curve25519 (RFC 7748). |
| **X25519MLKEM768** | Hybrid TLS 1.3 key-exchange group combining X25519 and ML-KEM-768. |
