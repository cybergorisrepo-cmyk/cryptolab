//! Hippo Coins: a tiny **pretend** blockchain for learning how coins are minted, sent and secured.
//!
//! Everything here lives in memory only: no network, no files, no real wallet, no real token.
//! The coins ([`TICKER`]) are play money for the lesson and are worth nothing.
//!
//! What it teaches, with real building blocks:
//!
//! * **Wallets** are key pairs. Each pretend wallet has a real ECDSA P-256 key, derived from a
//!   seed so the lesson is repeatable; its address is a hash of the public key.
//! * **Minting** creates new coins. Only the mint wallet may sign a mint, and there is a supply cap.
//! * **Sending** is a signed message "pay N coins from A to B, payment number k". Signatures stop
//!   forgery; the payment number (nonce) stops someone replaying or double-spending a payment.
//! * **Blocks** bundle payments and link to the previous block's hash. **Mining** searches for a
//!   nonce that gives the block hash enough leading zero bits (proof of work).
//! * **Tampering** with any old payment changes that block's hash, which breaks every link after
//!   it; an attacker would have to redo the proof of work for the whole rest of the chain.
//!
//! EXPERIMENTAL — educational only. Real blockchains add peer-to-peer networking, consensus among
//! thousands of nodes, fee markets, and much more careful engineering.

use std::fmt;

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// The pretend ticker. Deliberately not "HIPPO", which is a real, unrelated token.
pub const TICKER: &str = "PLAYHIPPO";

/// Shown wherever the lesson appears.
pub const DISCLAIMER: &str = "Pretend coins for learning only. Not a real cryptocurrency: worth nothing, never leaves \
                              this window, and not connected to any network, exchange or token.";

/// The most coins that may ever be minted on the practice chain.
pub const MAX_SUPPLY: u64 = 1_000_000;

/// Allowed proof-of-work difficulty (leading zero bits of the block hash).
pub const DIFFICULTY_RANGE: std::ops::RangeInclusive<u32> = 4..=18;

/// A 32-byte SHA-256 hash.
pub type Hash = [u8; 32];

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

/// Lower-case hex of `bytes`.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// First `n` hex characters of a hash followed by "…" (for compact display).
#[must_use]
pub fn short(hash: &Hash, n: usize) -> String {
    let h = to_hex(hash);
    format!("{}…", &h[..n.min(h.len())])
}

/// Number of leading zero bits in `hash`.
#[must_use]
pub fn leading_zero_bits(hash: &Hash) -> u32 {
    let mut bits = 0;
    for b in hash {
        if *b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// A pretend wallet: a name, a real P-256 signing key and the address derived from it.
#[derive(Clone)]
pub struct Wallet {
    /// Friendly name shown in the lesson.
    pub name: String,
    key: SigningKey,
    /// Address = first 20 bytes of SHA-256(uncompressed public key), in hex.
    pub address: String,
}

impl fmt::Debug for Wallet {
    // Never print the secret key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wallet")
            .field("name", &self.name)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Wallet {
    /// A repeatable wallet: the secret key is SHA-256(`"playhippo-wallet" ‖ name ‖ seed`).
    ///
    /// # Panics
    /// Never in practice: a SHA-256 output is a valid P-256 secret key except with probability ≈ 2⁻¹²⁸,
    /// and the loop rehashes in that case.
    #[must_use]
    pub fn from_seed(name: &str, seed: u64) -> Self {
        let mut material = sha256(format!("playhippo-wallet|{name}|{seed}").as_bytes());
        let key = loop {
            if let Ok(k) = SigningKey::from_slice(&material) {
                break k;
            }
            material = sha256(&material);
        };
        let address = address_of(key.verifying_key());
        Self {
            name: name.to_string(),
            key,
            address,
        }
    }

    /// The public key (uncompressed SEC1 bytes).
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    /// Sign a mint of `amount` coins to `to` (only meaningful for the mint wallet).
    #[must_use]
    pub fn mint(&self, to: &str, amount: u64, nonce: u64) -> Tx {
        self.sign(TxKind::Mint, to, amount, nonce)
    }

    /// Sign a payment of `amount` coins from this wallet to `to`, as this wallet's payment number `nonce`.
    #[must_use]
    pub fn pay(&self, to: &str, amount: u64, nonce: u64) -> Tx {
        self.sign(TxKind::Transfer, to, amount, nonce)
    }

    fn sign(&self, kind: TxKind, to: &str, amount: u64, nonce: u64) -> Tx {
        let mut tx = Tx {
            kind,
            from: self.address.clone(),
            to: to.to_string(),
            amount,
            nonce,
            public_key: self.public_key(),
            signature: Vec::new(),
        };
        let sig: Signature = self.key.sign(&tx.signing_bytes());
        tx.signature = sig.to_bytes().to_vec();
        tx
    }
}

fn address_of(vk: &VerifyingKey) -> String {
    to_hex(&sha256(vk.to_sec1_point(false).as_bytes())[..20])
}

/// What a transaction does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKind {
    /// Create new coins (signed by the mint wallet).
    Mint,
    /// Move coins from one wallet to another.
    Transfer,
}

/// A signed transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    /// Mint or transfer.
    pub kind: TxKind,
    /// Signer's address (for a mint: the mint wallet).
    pub from: String,
    /// Receiver's address.
    pub to: String,
    /// Whole coins.
    pub amount: u64,
    /// The signer's payment number: 0, 1, 2, … (stops replays and double-spends).
    pub nonce: u64,
    /// Signer's public key (SEC1).
    pub public_key: Vec<u8>,
    /// ECDSA P-256 signature over [`Tx::signing_bytes`].
    pub signature: Vec<u8>,
}

impl Tx {
    /// The exact bytes that are signed (and hashed into the block).
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let kind = match self.kind {
            TxKind::Mint => "mint",
            TxKind::Transfer => "pay",
        };
        format!(
            "{TICKER}|{kind}|{}|{}|{}|{}",
            self.from, self.to, self.amount, self.nonce
        )
        .into_bytes()
    }

    /// Does the signature verify, and does the public key belong to `from`?
    #[must_use]
    pub fn signature_ok(&self) -> bool {
        let Ok(vk) = VerifyingKey::from_sec1_bytes(&self.public_key) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&self.signature) else {
            return false;
        };
        address_of(&vk) == self.from && vk.verify(&self.signing_bytes(), &sig).is_ok()
    }
}

/// Why a transaction or the chain was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// Amount was zero.
    ZeroAmount,
    /// The signature is missing, forged, or the message was changed after signing.
    BadSignature,
    /// Someone other than the mint wallet tried to mint.
    NotMinter,
    /// Minting would pass [`MAX_SUPPLY`].
    SupplyCap {
        /// Coins that could still be minted.
        remaining: u64,
    },
    /// The sender does not have enough coins (counting payments still waiting to be mined).
    InsufficientFunds {
        /// Coins available to spend.
        available: u64,
        /// Coins requested.
        wanted: u64,
    },
    /// Payment number already used (a replay or double-spend) or skipped.
    WrongNonce {
        /// The payment number the chain expected.
        expected: u64,
        /// The payment number in the transaction.
        got: u64,
    },
    /// Sending to yourself.
    SelfPayment,
    /// No waiting payments to put in a block.
    NothingToMine,
    /// Mining gave up after the try limit.
    MiningGaveUp {
        /// Nonces tried.
        tries: u64,
    },
    /// Block's stored hash does not match its contents (it was edited).
    BadHash {
        /// Block index.
        block: usize,
    },
    /// Block does not point at the previous block's hash.
    BrokenLink {
        /// Block index.
        block: usize,
    },
    /// Block hash lacks the required leading zero bits.
    NotEnoughWork {
        /// Block index.
        block: usize,
    },
    /// A transaction inside a block breaks the rules.
    BadTxInBlock {
        /// Block index.
        block: usize,
        /// Position in the block.
        tx: usize,
        /// What was wrong.
        reason: Box<ChainError>,
    },
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroAmount => write!(f, "the amount must be at least 1 {TICKER}"),
            Self::BadSignature => write!(f, "the signature does not match: forged or changed after signing"),
            Self::NotMinter => write!(f, "only the mint wallet may create new coins"),
            Self::SupplyCap { remaining } => {
                write!(
                    f,
                    "that passes the supply cap: only {remaining} {TICKER} can still be minted"
                )
            }
            Self::InsufficientFunds { available, wanted } => {
                write!(f, "not enough coins: has {available} {TICKER}, tried to send {wanted}")
            }
            Self::WrongNonce { expected, got } => write!(
                f,
                "payment number {got} rejected (expected {expected}): that is a replay or double-spend"
            ),
            Self::SelfPayment => write!(f, "sending coins to yourself does nothing"),
            Self::NothingToMine => write!(f, "no waiting payments to put in a block"),
            Self::MiningGaveUp { tries } => write!(f, "gave up after {tries} tries; lower the difficulty"),
            Self::BadHash { block } => write!(f, "block {block} was edited: its hash no longer matches its contents"),
            Self::BrokenLink { block } => write!(f, "block {block} no longer links to the block before it"),
            Self::NotEnoughWork { block } => write!(f, "block {block} has no valid proof of work"),
            Self::BadTxInBlock { block, tx, reason } => write!(f, "block {block}, payment {tx}: {reason}"),
        }
    }
}

impl std::error::Error for ChainError {}

/// One block: payments plus a link to the previous block and a proof of work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Height (0 = genesis).
    pub index: usize,
    /// Hash of the previous block (all zeros for genesis).
    pub prev_hash: Hash,
    /// Payments in this block.
    pub txs: Vec<Tx>,
    /// Difficulty (leading zero bits) this block was mined at.
    pub difficulty: u32,
    /// Proof-of-work nonce.
    pub nonce: u64,
    /// Stored hash (what the next block links to).
    pub hash: Hash,
}

impl Block {
    /// SHA-256 over the header and every transaction (recomputed, not the stored [`Block::hash`]).
    #[must_use]
    pub fn compute_hash(&self) -> Hash {
        let mut h = Sha256::new();
        h.update(self.index.to_le_bytes());
        h.update(self.prev_hash);
        h.update(self.difficulty.to_le_bytes());
        h.update(self.nonce.to_le_bytes());
        for tx in &self.txs {
            let body = tx.signing_bytes();
            h.update((body.len() as u64).to_le_bytes());
            h.update(&body);
            h.update(&tx.signature);
        }
        h.finalize().into()
    }

    /// Search nonces from 0 until the hash has `difficulty` leading zero bits.
    ///
    /// # Errors
    /// [`ChainError::MiningGaveUp`] after `max_tries` nonces.
    pub fn mine(&mut self, max_tries: u64) -> Result<u64, ChainError> {
        for tries in 1..=max_tries {
            self.nonce = tries - 1;
            let h = self.compute_hash();
            if leading_zero_bits(&h) >= self.difficulty {
                self.hash = h;
                return Ok(tries);
            }
        }
        Err(ChainError::MiningGaveUp { tries: max_tries })
    }
}

/// Result of mining one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MineReport {
    /// Height of the new block.
    pub index: usize,
    /// Nonces tried (≈ 2^difficulty on average).
    pub tries: u64,
    /// The winning hash.
    pub hash: Hash,
}

/// Safety limit for one block: far above 2^18 expected tries at the top difficulty.
pub const MAX_TRIES: u64 = 1 << 26;

/// The practice chain: mined blocks, waiting payments, the mint wallet's address and the difficulty.
#[derive(Clone, Debug)]
pub struct Chain {
    /// Mined blocks, genesis first.
    pub blocks: Vec<Block>,
    /// Payments waiting for the next block (the "mempool").
    pub pending: Vec<Tx>,
    /// The only address allowed to mint.
    pub minter: String,
    /// Leading zero bits required for new blocks.
    pub difficulty: u32,
}

impl Chain {
    /// A new chain with an empty genesis block, mined at `difficulty`.
    ///
    /// # Panics
    /// Never in practice (genesis mining at ≤ 18 bits finishes far below [`MAX_TRIES`]).
    #[must_use]
    pub fn new(minter: &str, difficulty: u32) -> Self {
        let difficulty = difficulty.clamp(*DIFFICULTY_RANGE.start(), *DIFFICULTY_RANGE.end());
        let mut genesis = Block {
            index: 0,
            prev_hash: [0; 32],
            txs: Vec::new(),
            difficulty,
            nonce: 0,
            hash: [0; 32],
        };
        genesis.mine(MAX_TRIES).expect("genesis mines quickly");
        Self {
            blocks: vec![genesis],
            pending: Vec::new(),
            minter: minter.to_string(),
            difficulty,
        }
    }

    /// Coins ever minted in mined blocks.
    #[must_use]
    pub fn supply(&self) -> u64 {
        self.blocks
            .iter()
            .flat_map(|b| &b.txs)
            .filter(|t| t.kind == TxKind::Mint)
            .map(|t| t.amount)
            .sum()
    }

    /// Confirmed balance of `address` (mined blocks only).
    #[must_use]
    pub fn balance(&self, address: &str) -> u64 {
        Ledger::replay(self.blocks.iter().flat_map(|b| &b.txs)).balance(address)
    }

    /// Balance of `address` counting waiting payments too (what it can still spend).
    #[must_use]
    pub fn spendable(&self, address: &str) -> u64 {
        self.ledger_with_pending().balance(address)
    }

    /// The next payment number `address` must use.
    #[must_use]
    pub fn next_nonce(&self, address: &str) -> u64 {
        self.ledger_with_pending().nonce(address)
    }

    fn ledger_with_pending(&self) -> Ledger {
        Ledger::replay(self.blocks.iter().flat_map(|b| &b.txs).chain(&self.pending))
    }

    /// Check `tx` against the rules and add it to the waiting payments.
    ///
    /// # Errors
    /// The first rule `tx` breaks (see [`ChainError`]).
    pub fn submit(&mut self, tx: Tx) -> Result<(), ChainError> {
        let mut ledger = self.ledger_with_pending();
        ledger.apply(&tx, &self.minter)?;
        self.pending.push(tx);
        Ok(())
    }

    /// Mine the waiting payments into a new block at the current difficulty.
    ///
    /// # Errors
    /// [`ChainError::NothingToMine`] with no waiting payments; [`ChainError::MiningGaveUp`] after [`MAX_TRIES`].
    ///
    /// # Panics
    /// Never: the chain always has a genesis block.
    pub fn mine_pending(&mut self) -> Result<MineReport, ChainError> {
        if self.pending.is_empty() {
            return Err(ChainError::NothingToMine);
        }
        let prev = self.blocks.last().expect("genesis exists");
        let mut block = Block {
            index: prev.index + 1,
            prev_hash: prev.hash,
            txs: self.pending.clone(),
            difficulty: self.difficulty,
            nonce: 0,
            hash: [0; 32],
        };
        let tries = block.mine(MAX_TRIES)?;
        let report = MineReport {
            index: block.index,
            tries,
            hash: block.hash,
        };
        self.blocks.push(block);
        self.pending.clear();
        Ok(report)
    }

    /// Check the whole chain in two passes: first every block's stored hash, link and proof of work,
    /// then every transaction (signatures, balances, payment numbers, minting rights, supply cap)
    /// replayed from the start.
    ///
    /// # Errors
    /// The first problem found, earliest block first (structure before transactions).
    pub fn validate(&self) -> Result<(), ChainError> {
        for (i, b) in self.blocks.iter().enumerate() {
            if b.compute_hash() != b.hash {
                return Err(ChainError::BadHash { block: i });
            }
            let expected_prev = if i == 0 { [0; 32] } else { self.blocks[i - 1].hash };
            if b.prev_hash != expected_prev {
                return Err(ChainError::BrokenLink { block: i });
            }
            if leading_zero_bits(&b.hash) < b.difficulty {
                return Err(ChainError::NotEnoughWork { block: i });
            }
        }
        let mut ledger = Ledger::default();
        for (i, b) in self.blocks.iter().enumerate() {
            for (j, tx) in b.txs.iter().enumerate() {
                ledger.apply(tx, &self.minter).map_err(|e| ChainError::BadTxInBlock {
                    block: i,
                    tx: j,
                    reason: Box::new(e),
                })?;
            }
        }
        Ok(())
    }

    /// Attack demo: rewrite the amount of payment `tx` in block `block` **without** re-signing or
    /// re-mining. Returns `false` if there is no such payment.
    pub fn tamper_amount(&mut self, block: usize, tx: usize, amount: u64) -> bool {
        match self.blocks.get_mut(block).and_then(|b| b.txs.get_mut(tx)) {
            Some(t) => {
                t.amount = amount;
                true
            }
            None => false,
        }
    }

    /// Attack demo: after tampering, redo the proof of work for block `from` and every block after
    /// it (relinking them). Returns the total nonces tried: the work an attacker must redo, while
    /// honest miners keep adding blocks.
    ///
    /// The forged payment's signature still fails, so [`Chain::validate`] still rejects the chain.
    ///
    /// # Errors
    /// [`ChainError::MiningGaveUp`] if a block cannot be mined within [`MAX_TRIES`].
    pub fn remine_from(&mut self, from: usize) -> Result<u64, ChainError> {
        let mut total = 0;
        for i in from..self.blocks.len() {
            if i > 0 {
                self.blocks[i].prev_hash = self.blocks[i - 1].hash;
            }
            total += self.blocks[i].mine(MAX_TRIES)?;
        }
        Ok(total)
    }
}

/// Balances and next payment numbers, built by replaying transactions in order.
#[derive(Clone, Debug, Default)]
struct Ledger {
    balances: std::collections::HashMap<String, u64>,
    nonces: std::collections::HashMap<String, u64>,
    supply: u64,
}

impl Ledger {
    /// Replay already-accepted transactions (no checks: they were checked when submitted).
    fn replay<'a>(txs: impl IntoIterator<Item = &'a Tx>) -> Self {
        let mut l = Self::default();
        for tx in txs {
            l.commit(tx);
        }
        l
    }

    fn balance(&self, address: &str) -> u64 {
        self.balances.get(address).copied().unwrap_or(0)
    }

    fn nonce(&self, address: &str) -> u64 {
        self.nonces.get(address).copied().unwrap_or(0)
    }

    /// Check `tx` against the rules, then apply it.
    fn apply(&mut self, tx: &Tx, minter: &str) -> Result<(), ChainError> {
        if tx.amount == 0 {
            return Err(ChainError::ZeroAmount);
        }
        if !tx.signature_ok() {
            return Err(ChainError::BadSignature);
        }
        let expected = self.nonce(&tx.from);
        if tx.nonce != expected {
            return Err(ChainError::WrongNonce {
                expected,
                got: tx.nonce,
            });
        }
        match tx.kind {
            TxKind::Mint => {
                if tx.from != minter {
                    return Err(ChainError::NotMinter);
                }
                let remaining = MAX_SUPPLY - self.supply;
                if tx.amount > remaining {
                    return Err(ChainError::SupplyCap { remaining });
                }
            }
            TxKind::Transfer => {
                if tx.from == tx.to {
                    return Err(ChainError::SelfPayment);
                }
                let available = self.balance(&tx.from);
                if tx.amount > available {
                    return Err(ChainError::InsufficientFunds {
                        available,
                        wanted: tx.amount,
                    });
                }
            }
        }
        self.commit(tx);
        Ok(())
    }

    fn commit(&mut self, tx: &Tx) {
        match tx.kind {
            TxKind::Mint => self.supply += tx.amount,
            TxKind::Transfer => {
                let from = self.balances.entry(tx.from.clone()).or_default();
                *from = from.saturating_sub(tx.amount);
            }
        }
        *self.balances.entry(tx.to.clone()).or_default() += tx.amount;
        *self.nonces.entry(tx.from.clone()).or_default() += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: u32 = 8;

    fn setup() -> (Wallet, Wallet, Wallet, Chain) {
        let mint = Wallet::from_seed("Hippo Mint", 1);
        let momo = Wallet::from_seed("Momo", 1);
        let pip = Wallet::from_seed("Pip", 1);
        let chain = Chain::new(&mint.address, D);
        (mint, momo, pip, chain)
    }

    #[test]
    fn wallets_are_repeatable_and_distinct() {
        let a = Wallet::from_seed("Momo", 7);
        assert_eq!(a.address, Wallet::from_seed("Momo", 7).address);
        assert_ne!(a.address, Wallet::from_seed("Momo", 8).address);
        assert_ne!(a.address, Wallet::from_seed("Pip", 7).address);
        assert_eq!(a.address.len(), 40);
        assert!(
            !format!("{a:?}").contains("key"),
            "debug output must not show the secret key"
        );
    }

    #[test]
    fn mint_send_mine_and_balances() {
        let (mint, momo, pip, mut chain) = setup();
        chain.submit(mint.mint(&momo.address, 100, 0)).unwrap();
        assert_eq!(chain.balance(&momo.address), 0, "not confirmed until mined");
        assert_eq!(chain.spendable(&momo.address), 100);
        chain.submit(momo.pay(&pip.address, 30, 0)).unwrap();
        let r = chain.mine_pending().unwrap();
        assert_eq!(r.index, 1);
        assert!(leading_zero_bits(&r.hash) >= D);
        assert_eq!(chain.balance(&momo.address), 70);
        assert_eq!(chain.balance(&pip.address), 30);
        assert_eq!(chain.supply(), 100);
        assert_eq!(chain.next_nonce(&momo.address), 1);
        chain.validate().unwrap();
    }

    #[test]
    fn rules_reject_bad_payments() {
        let (mint, momo, pip, mut chain) = setup();
        assert_eq!(chain.submit(momo.mint(&momo.address, 5, 0)), Err(ChainError::NotMinter));
        assert_eq!(
            chain.submit(mint.mint(&momo.address, 0, 0)),
            Err(ChainError::ZeroAmount)
        );
        assert_eq!(
            chain.submit(mint.mint(&momo.address, MAX_SUPPLY + 1, 0)),
            Err(ChainError::SupplyCap { remaining: MAX_SUPPLY })
        );
        chain.submit(mint.mint(&momo.address, 50, 0)).unwrap();
        assert_eq!(
            chain.submit(momo.pay(&pip.address, 51, 0)),
            Err(ChainError::InsufficientFunds {
                available: 50,
                wanted: 51
            })
        );
        assert_eq!(
            chain.submit(momo.pay(&momo.address, 1, 0)),
            Err(ChainError::SelfPayment)
        );
        // Forgery: Pip signs a payment claiming to come from Momo.
        let mut forged = pip.pay(&pip.address, 10, 0);
        forged.from = momo.address.clone();
        assert_eq!(chain.submit(forged), Err(ChainError::BadSignature));
        // Changing the amount after signing breaks the signature.
        let mut edited = momo.pay(&pip.address, 1, 0);
        edited.amount = 40;
        assert_eq!(chain.submit(edited), Err(ChainError::BadSignature));
    }

    #[test]
    fn double_spend_and_replay_are_rejected() {
        let (mint, momo, pip, mut chain) = setup();
        let mallory = Wallet::from_seed("Mallory", 1);
        chain.submit(mint.mint(&momo.address, 10, 0)).unwrap();
        chain.mine_pending().unwrap();
        // Spend all 10 coins twice with the same payment number.
        chain.submit(momo.pay(&pip.address, 10, 0)).unwrap();
        assert_eq!(
            chain.submit(momo.pay(&mallory.address, 10, 0)),
            Err(ChainError::WrongNonce { expected: 1, got: 0 })
        );
        // A fresh payment number does not help: the coins are already spent.
        assert_eq!(
            chain.submit(momo.pay(&mallory.address, 10, 1)),
            Err(ChainError::InsufficientFunds {
                available: 0,
                wanted: 10
            })
        );
        chain.mine_pending().unwrap();
        // Replaying the mined payment is rejected too.
        let replay = chain.blocks[2].txs[0].clone();
        assert!(matches!(chain.submit(replay), Err(ChainError::WrongNonce { .. })));
        chain.validate().unwrap();
    }

    #[test]
    fn tampering_breaks_the_chain_and_remining_does_not_fix_it() {
        let (mint, momo, pip, mut chain) = setup();
        chain.submit(mint.mint(&momo.address, 100, 0)).unwrap();
        chain.mine_pending().unwrap();
        chain.submit(momo.pay(&pip.address, 5, 0)).unwrap();
        chain.mine_pending().unwrap();
        chain.validate().unwrap();

        assert!(chain.tamper_amount(2, 0, 95));
        assert!(!chain.tamper_amount(9, 0, 1));
        assert_eq!(chain.validate(), Err(ChainError::BadHash { block: 2 }));

        // Re-mining repairs hashes and links, but the signature still exposes the edit.
        let work = chain.remine_from(2).unwrap();
        assert!(work >= 1);
        assert_eq!(
            chain.validate(),
            Err(ChainError::BadTxInBlock {
                block: 2,
                tx: 0,
                reason: Box::new(ChainError::BadSignature)
            })
        );
    }

    #[test]
    fn editing_an_early_block_breaks_every_link_after_it() {
        let (mint, momo, _pip, mut chain) = setup();
        for n in 0..3 {
            chain.submit(mint.mint(&momo.address, 1, n)).unwrap();
            chain.mine_pending().unwrap();
        }
        // Edit block 1 and fix only its own hash: block 2 no longer links to it.
        chain.tamper_amount(1, 0, 2);
        chain.blocks[1].mine(MAX_TRIES).unwrap();
        assert_eq!(chain.validate(), Err(ChainError::BrokenLink { block: 2 }));
    }

    #[test]
    fn mining_needs_work_and_difficulty_is_clamped() {
        let (mint, momo, _pip, mut chain) = setup();
        assert_eq!(chain.mine_pending(), Err(ChainError::NothingToMine));
        chain.submit(mint.mint(&momo.address, 1, 0)).unwrap();
        chain.mine_pending().unwrap();
        // A block whose hash is valid but without the zero bits is rejected.
        let b = chain.blocks.last_mut().unwrap();
        b.difficulty = 255;
        b.hash = b.compute_hash();
        assert!(matches!(chain.validate(), Err(ChainError::NotEnoughWork { .. })));
        assert_eq!(Chain::new("x", 1).difficulty, *DIFFICULTY_RANGE.start());
        assert_eq!(Chain::new("x", 99).difficulty, *DIFFICULTY_RANGE.end());
        let mut b = Block {
            index: 0,
            prev_hash: [0; 32],
            txs: vec![],
            difficulty: 64,
            nonce: 0,
            hash: [0; 32],
        };
        assert_eq!(b.mine(10), Err(ChainError::MiningGaveUp { tries: 10 }));
    }

    #[test]
    fn helpers() {
        let mut h = [0xffu8; 32];
        assert_eq!(leading_zero_bits(&h), 0);
        h[0] = 0;
        h[1] = 0x10;
        assert_eq!(leading_zero_bits(&h), 11);
        assert_eq!(leading_zero_bits(&[0; 32]), 256);
        assert_eq!(short(&[0xab; 32], 4), "abab…");
        assert!(
            ChainError::WrongNonce { expected: 1, got: 0 }
                .to_string()
                .contains("double-spend")
        );
        assert!(!TICKER.eq_ignore_ascii_case("HIPPO"));
    }
}
