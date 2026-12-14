//! Hippo Coins — a pretend blockchain lesson.
//!
//! Mint play coins, send them between three pretend wallets, mine blocks, then play the attacker:
//! edit an old payment, try a double-spend, try to re-mine the chain. Everything stays in memory in
//! this window; nothing is saved, sent or connected to any network.
//!
//! All the logic lives in `cryptolab_core::chain`; this file only draws it.

use cryptolab_core::chain::{self, Chain, ChainError, DIFFICULTY_RANGE, TICKER, TxKind, Wallet};
use egui::{Color32, RichText, Ui};

use crate::widgets::{self, MUTED, TextPalette, WARN};

/// Wallet names, in order: index 0 is the mint.
const NAMES: [&str; 3] = ["Hippo Mint", "Momo", "Pip"];
/// Seed for the pretend wallets (fixed, so the lesson looks the same every time).
const SEED: u64 = 2026;
/// Starting difficulty: about 1,000 tries per block (instant on any computer).
const START_DIFFICULTY: u32 = 10;

/// What the last button press did.
type Outcome = Option<Result<String, String>>;

/// Which section's buttons produced the last outcome (it is shown right under them).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Place {
    #[default]
    Actions,
    Mine,
    Attack,
}

/// The lesson's stages, played in order like game levels: (title, goal, what it teaches).
const STAGES: [(&str, &str, &str); 5] = [
    (
        "Coin Maker",
        "Mint some coins to Momo or Pip.",
        "New coins come from a signed mint: only the mint's key can make them.",
    ),
    (
        "Block Miner",
        "Press the ⛏ button to mine a block.",
        "Mining seals waiting payments into a block with proof of work.",
    ),
    (
        "Big Spender",
        "Send coins between wallets, then mine them into a block.",
        "A payment is a signed message; it is final once it is in a block.",
    ),
    (
        "Double-Spend Stopper",
        "Attacker tools unlocked: spend the same coins twice.",
        "Payment numbers stop the same coins being spent twice.",
    ),
    (
        "Chain Detective",
        "Change an old payment, then redo the mining after it.",
        "Even re-mined, an edited payment fails its signature check.",
    ),
];

/// Level at which the attacker section unlocks (after Big Spender).
const ATTACK_LEVEL: usize = 3;

/// State of the Hippo Coins tab.
pub struct HippoCoinsTab {
    wallets: Vec<Wallet>,
    chain: Chain,
    difficulty: u32,
    mint_to: usize,
    mint_amount: u64,
    pay_from: usize,
    pay_to: usize,
    pay_amount: u64,
    outcome: Outcome,
    /// Where [`Self::outcome`] is shown.
    outcome_at: Place,
    /// The chain has been tampered with (the attacker section shows the result).
    tampered: bool,
    /// Stage 4 done: a double-spend was attempted and rejected.
    caught_double_spend: bool,
    /// Stage 5 done: an edited chain was re-mined and still rejected.
    caught_tamper: bool,
    /// Highest level reached; a rise shows the LEVEL UP banner.
    level_seen: usize,
    /// LEVEL UP banner to show (the level just reached), until dismissed or the next level.
    celebrate: Option<usize>,
}

impl Default for HippoCoinsTab {
    fn default() -> Self {
        let wallets: Vec<Wallet> = NAMES.iter().map(|n| Wallet::from_seed(n, SEED)).collect();
        let chain = Chain::new(&wallets[0].address, START_DIFFICULTY);
        let mut tab = Self {
            wallets,
            chain,
            difficulty: START_DIFFICULTY,
            mint_to: 1,
            mint_amount: 100,
            pay_from: 1,
            pay_to: 2,
            pay_amount: 25,
            outcome: None,
            outcome_at: Place::Actions,
            tampered: false,
            caught_double_spend: false,
            caught_tamper: false,
            level_seen: 0,
            celebrate: None,
        };
        // Optional start state (used for screenshots): CRYPTOLAB_COINS_MODE=demo|attack.
        match std::env::var("CRYPTOLAB_COINS_MODE").as_deref() {
            Ok("demo") => tab.fill_demo(),
            Ok("attack") => {
                tab.fill_demo();
                tab.chain.tamper_amount(1, 0, 999_999);
                tab.tampered = true;
            }
            _ => {}
        }
        tab.level_seen = tab.level();
        tab
    }
}

impl HippoCoinsTab {
    /// Draw the tab (called every frame).
    pub fn ui(&mut self, ui: &mut Ui) {
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            widgets::header(
                ui,
                "Hippo Coins (practice blockchain)",
                "Mint pretend coins, send them, mine blocks, then try to cheat — and watch the math stop you",
            );
            disclaimer(ui);
            widgets::experimental_banner(ui);
            ui.add_space(4.0);
            self.progress_ui(ui);
            self.wallets_ui(ui);
            self.actions_ui(ui);
            self.mine_ui(ui);
            self.explorer_ui(ui);
            self.attacker_ui(ui);
            lessons_ui(ui);
        });
    }

    /// Show the last outcome if it belongs to section `at`.
    fn show_outcome(&self, ui: &mut Ui, at: Place) {
        if self.outcome_at == at {
            widgets::status_line(ui, &self.outcome);
        }
    }

    /// A small example history: two mined blocks with a mint and two payments.
    fn fill_demo(&mut self) {
        let [mint, momo, pip] = [&self.wallets[0], &self.wallets[1], &self.wallets[2]];
        let steps = [mint.mint(&momo.address, 100, 0), momo.pay(&pip.address, 25, 0)];
        for tx in steps {
            let _ = self.chain.submit(tx);
        }
        let _ = self.chain.mine_pending();
        let _ = self.chain.submit(pip.pay(&momo.address, 5, 0));
        let _ = self.chain.mine_pending();
    }

    /// Is stage `i` (0-based) complete? Checked from the chain itself plus two attack flags.
    fn stage_done(&self, i: usize) -> bool {
        let mined = || self.chain.blocks.iter().flat_map(|b| &b.txs);
        match i {
            0 => mined().chain(&self.chain.pending).any(|t| t.kind == TxKind::Mint),
            1 => self.chain.blocks.len() >= 2,
            2 => mined().any(|t| t.kind == TxKind::Transfer),
            3 => self.caught_double_spend,
            4 => self.caught_tamper,
            _ => false,
        }
    }

    /// Current level = stages cleared in order (0 … 5), like levels in a game.
    fn level(&self) -> usize {
        (0..STAGES.len()).take_while(|&i| self.stage_done(i)).count()
    }

    /// Level bar, LEVEL UP banner and the stage list (done, current, locked).
    fn progress_ui(&mut self, ui: &mut Ui) {
        let level = self.level();
        if level > self.level_seen {
            self.celebrate = Some(level);
            self.level_seen = level;
        }
        let pal = TextPalette::for_ui(ui);
        widgets::card(ui)
            .stroke(egui::Stroke::new(1.0, pal.accent))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Level {level} of {}", STAGES.len()))
                            .strong()
                            .size(16.0),
                    );
                    ui.add(
                        egui::ProgressBar::new(level as f32 / STAGES.len() as f32)
                            .desired_width(260.0)
                            .text(format!("{} XP", level * 100)),
                    );
                });
                if let Some(l) = self.celebrate {
                    ui.horizontal(|ui| {
                        let text = if l == STAGES.len() {
                            "🏆 ALL STAGES CLEARED! You earned the Coin Detective badge (free, no cash value)."
                                .to_string()
                        } else {
                            format!(
                                "★ LEVEL UP! Stage {l} cleared: {}. {}",
                                STAGES[l - 1].0,
                                STAGES[l - 1].2
                            )
                        };
                        ui.label(RichText::new(text).strong().color(WARN).size(15.0));
                        if ui.small_button("OK").clicked() {
                            self.celebrate = None;
                        }
                    });
                }
                for (i, (title, goal, _)) in STAGES.iter().enumerate() {
                    let (mark, color, detail) = if i < level {
                        ("✔", pal.ok, String::new())
                    } else if i == level {
                        ("▶", pal.accent, format!(" — {goal}"))
                    } else {
                        ("🔒", MUTED, String::new())
                    };
                    let text = format!("{mark} Stage {}: {title}{detail}", i + 1);
                    let rich = RichText::new(text).color(color);
                    ui.label(if i == level { rich.strong() } else { rich });
                }
            });
    }

    fn name_of(&self, address: &str) -> String {
        self.wallets
            .iter()
            .find(|w| w.address == address)
            .map_or_else(|| format!("{}…", &address[..8.min(address.len())]), |w| w.name.clone())
    }

    fn wallets_ui(&self, ui: &mut Ui) {
        widgets::section(ui, "1 · Pretend wallets");
        ui.label(
            RichText::new(
                "A wallet is a key pair. The secret key signs payments; the address is a hash of the public key. \
                 Only Hippo Mint may create new coins.",
            )
            .color(MUTED),
        );
        egui::Grid::new("hc_wallets").striped(true).show(ui, |ui| {
            widgets::table_header(ui, &["Wallet", "Address", "Confirmed", "After waiting payments"]);
            for w in &self.wallets {
                ui.label(RichText::new(&w.name).strong());
                ui.label(RichText::new(format!("{}…", &w.address[..16])).monospace())
                    .on_hover_text(&w.address);
                ui.label(format!("{} {TICKER}", self.chain.balance(&w.address)));
                ui.label(format!("{} {TICKER}", self.chain.spendable(&w.address)));
                ui.end_row();
            }
        });
        ui.label(
            RichText::new(format!(
                "Supply minted: {} of {} {TICKER}",
                self.chain.supply(),
                chain::MAX_SUPPLY
            ))
            .color(MUTED),
        );
    }

    fn actions_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "2 · Mint and send");
        let names: Vec<String> = self.wallets.iter().map(|w| w.name.clone()).collect();
        ui.horizontal(|ui| {
            ui.label("Mint");
            ui.add(egui::DragValue::new(&mut self.mint_amount).range(1..=chain::MAX_SUPPLY))
                .on_hover_text("coins to create");
            wallet_picker(ui, "hc_mint_to", &format!("{TICKER} to"), &names, &mut self.mint_to);
            if ui.button("Mint coins").clicked() {
                let seq = self.chain.next_seq(&self.wallets[0].address);
                let tx = self.wallets[0].mint(&self.wallets[self.mint_to].address, self.mint_amount, seq);
                self.outcome_at = Place::Actions;
                self.outcome = Some(
                    self.chain
                        .submit(tx)
                        .map(|()| {
                            format!(
                                "Hippo Mint signed a mint of {} {TICKER} for {}. It waits for the next block.",
                                self.mint_amount, names[self.mint_to]
                            )
                        })
                        .map_err(|e| format!("Rejected: {e}")),
                );
            }
        });
        ui.horizontal(|ui| {
            ui.label("Send");
            ui.add(egui::DragValue::new(&mut self.pay_amount).range(1..=chain::MAX_SUPPLY))
                .on_hover_text("coins to send");
            wallet_picker(ui, "hc_pay_from", &format!("{TICKER} from"), &names, &mut self.pay_from);
            wallet_picker(ui, "hc_pay_to", "to", &names, &mut self.pay_to);
            if ui.button("Sign and send").clicked() {
                let from = &self.wallets[self.pay_from];
                let seq = self.chain.next_seq(&from.address);
                let tx = from.pay(&self.wallets[self.pay_to].address, self.pay_amount, seq);
                self.outcome_at = Place::Actions;
                self.outcome = Some(
                    self.chain
                        .submit(tx)
                        .map(|()| {
                            format!(
                                "{} signed payment #{seq}: {} {TICKER} to {}. It waits for the next block.",
                                names[self.pay_from], self.pay_amount, names[self.pay_to]
                            )
                        })
                        .map_err(|e| format!("Rejected: {e}")),
                );
            }
        });
        if !self.chain.pending.is_empty() {
            ui.label(RichText::new(format!("Waiting payments ({}):", self.chain.pending.len())).strong());
            for tx in &self.chain.pending {
                ui.label(RichText::new(self.describe(tx)).monospace());
            }
        }
        self.show_outcome(ui, Place::Actions);
    }

    fn describe(&self, tx: &chain::Tx) -> String {
        match tx.kind {
            TxKind::Mint => format!("  mint  {:>7} {TICKER} → {}", tx.amount, self.name_of(&tx.to)),
            TxKind::Transfer => format!(
                "  pay   {:>7} {TICKER}   {} → {}  (payment #{})",
                tx.amount,
                self.name_of(&tx.from),
                self.name_of(&tx.to),
                tx.seq
            ),
        }
    }

    fn mine_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "3 · Mine a block (proof of work)");
        ui.label(
            RichText::new(
                "Mining bundles the waiting payments into a block that links to the previous block's hash, then \
                 tries nonce after nonce until the block's SHA-256 hash starts with enough zero bits.",
            )
            .color(MUTED),
        );
        ui.horizontal(|ui| {
            ui.label("Difficulty (zero bits):");
            ui.add(egui::Slider::new(&mut self.difficulty, DIFFICULTY_RANGE))
                .on_hover_text("each extra bit doubles the work");
            ui.label(RichText::new(format!("≈ {} tries per block", 1u64 << self.difficulty)).color(MUTED));
            if ui
                .add_enabled(!self.chain.pending.is_empty(), egui::Button::new("⛏ Mine block"))
                .clicked()
            {
                self.chain.difficulty = self.difficulty;
                self.outcome_at = Place::Mine;
                self.outcome = Some(
                    self.chain
                        .mine_pending()
                        .map(|r| {
                            format!(
                                "Block {} mined after {} tries. Hash {}",
                                r.index,
                                r.tries,
                                chain::short(&r.hash, 20)
                            )
                        })
                        .map_err(|e| e.to_string()),
                );
            }
        });
        self.show_outcome(ui, Place::Mine);
    }

    fn explorer_ui(&self, ui: &mut Ui) {
        widgets::section(ui, "4 · The chain");
        let pal = TextPalette::for_ui(ui);
        let check = self.chain.validate();
        ui.label(match &check {
            Ok(()) => RichText::new(format!(
                "✔ Every block checks out ({} blocks).",
                self.chain.blocks.len()
            ))
            .color(pal.ok)
            .strong(),
            Err(e) => RichText::new(format!("✖ Chain rejected: {e}"))
                .color(pal.danger)
                .strong(),
        });
        let bad_block = match &check {
            Err(
                ChainError::BadHash { block }
                | ChainError::BrokenLink { block }
                | ChainError::NotEnoughWork { block }
                | ChainError::BadTxInBlock { block, .. },
            ) => Some(*block),
            _ => None,
        };
        for b in self.chain.blocks.iter().rev() {
            let broken = bad_block.is_some_and(|i| b.index >= i);
            let stroke = if broken {
                pal.danger
            } else {
                ui.visuals().widgets.noninteractive.bg_stroke.color
            };
            widgets::card(ui).stroke(egui::Stroke::new(1.0, stroke)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let title = if b.index == 0 {
                        "Block 0 (genesis)".to_string()
                    } else {
                        format!("Block {}", b.index)
                    };
                    ui.label(RichText::new(title).strong().color(pal.accent));
                    ui.label(
                        RichText::new(format!("nonce {} · {} zero bits", b.pow_counter, b.difficulty)).color(MUTED),
                    );
                    if broken {
                        ui.label(RichText::new("✖ broken").color(pal.danger));
                    }
                });
                ui.label(
                    RichText::new(format!("prev {}", chain::short(&b.prev_hash, 24)))
                        .monospace()
                        .small(),
                );
                ui.label(
                    RichText::new(format!("hash {}", chain::short(&b.hash, 24)))
                        .monospace()
                        .small(),
                );
                for tx in &b.txs {
                    ui.label(RichText::new(self.describe(tx)).monospace());
                }
            });
            ui.add_space(2.0);
        }
    }

    fn attacker_ui(&mut self, ui: &mut Ui) {
        widgets::section(ui, "5 · Be the attacker");
        if self.level() < ATTACK_LEVEL {
            ui.label(
                RichText::new(format!(
                    "🔒 Unlocks at Level {ATTACK_LEVEL} (clear Stage {ATTACK_LEVEL}: {}).",
                    STAGES[ATTACK_LEVEL - 1].0
                ))
                .color(MUTED),
            );
            if ui.button("↺ Start over").clicked() {
                *self = Self::default();
            }
            return;
        }
        ui.label(RichText::new("Try the classic cheats. Each button explains what happened and why.").color(MUTED));
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Edit an old payment")
                .on_hover_text("change the amount of the first payment in block 1, without re-signing or re-mining")
                .clicked()
            {
                self.outcome_at = Place::Attack;
                self.outcome = Some(if self.chain.tamper_amount(1, 0, 999_999) {
                    self.tampered = true;
                    Ok(
                        "Block 1's first payment now says 999999. Look at the chain: its hash no longer matches, \
                        so every block after it is cut off."
                            .to_string(),
                    )
                } else {
                    Err("Mine at least one block with a payment first.".to_string())
                });
            }
            if ui
                .add_enabled(self.tampered, egui::Button::new("Re-mine everything after it"))
                .on_hover_text("redo the proof of work for the edited block and every block after it")
                .clicked()
            {
                self.outcome_at = Place::Attack;
                self.outcome = Some(
                    self.chain
                        .remine_from(1)
                        .map(|work| {
                            if self.chain.validate().is_err() {
                                self.caught_tamper = true;
                            }
                            format!(
                                "Re-mined with {work} tries. Hashes and links look fine again, but the edited \
                                 payment's signature no longer matches, so the chain is still rejected. On a real \
                                 network you would also have to out-mine everyone else."
                            )
                        })
                        .map_err(|e| e.to_string()),
                );
            }
            if ui
                .button("Try a double-spend")
                .on_hover_text("Momo signs two payments with the same payment number")
                .clicked()
            {
                self.outcome_at = Place::Attack;
                self.outcome = Some(Err(self.double_spend()));
            }
            if ui
                .button("Try to forge a mint")
                .on_hover_text("Pip pretends to be the mint")
                .clicked()
            {
                let seq = self.chain.next_seq(&self.wallets[2].address);
                let tx = self.wallets[2].mint(&self.wallets[2].address, 1_000, seq);
                self.outcome_at = Place::Attack;
                self.outcome = Some(match self.chain.submit(tx) {
                    Ok(()) => Ok("Unexpected: the forged mint was accepted.".to_string()),
                    Err(e) => Err(format!("Rejected: {e}.")),
                });
            }
            if ui.button("↺ Start over").clicked() {
                *self = Self::default();
            }
        });
        self.show_outcome(ui, Place::Attack);
    }

    /// Momo signs two payments with the same payment number; returns what happened.
    fn double_spend(&mut self) -> String {
        let momo = &self.wallets[1];
        let seq = self.chain.next_seq(&momo.address);
        let first = momo.pay(&self.wallets[2].address, 1, seq);
        let second = momo.pay(&self.wallets[0].address, 1, seq);
        match self.chain.submit(first) {
            Err(e) => format!("Momo's first payment was rejected ({e}). Mint Momo some coins first."),
            Ok(()) => match self.chain.submit(second) {
                Err(e) => {
                    self.caught_double_spend = true;
                    format!("First payment #{seq} to Pip accepted. Second payment #{seq} rejected: {e}.")
                }
                Ok(()) => "Unexpected: both payments were accepted.".to_string(),
            },
        }
    }
}

/// The ever-present "pretend money" notice.
fn disclaimer(ui: &mut Ui) {
    egui::Frame::new()
        .fill(Color32::from_rgb(0x4a, 0x2e, 0x0a))
        .stroke(egui::Stroke::new(1.0, WARN))
        .corner_radius(6.0)
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.label(RichText::new(format!("⚠ {}", chain::DISCLAIMER)).color(WARN).strong());
        });
}

/// A label followed by a wallet drop-down that screen readers announce with that label.
fn wallet_picker(ui: &mut Ui, id: &str, label: &str, names: &[String], selected: &mut usize) {
    let label_id = ui.label(label).id;
    egui::ComboBox::from_id_salt(id)
        .selected_text(names[*selected].as_str())
        .show_ui(ui, |ui| {
            for (i, n) in names.iter().enumerate() {
                ui.selectable_value(selected, i, n.as_str());
            }
        })
        .response
        .labelled_by(label_id);
}

fn lessons_ui(ui: &mut Ui) {
    widgets::section(ui, "What this shows about real coins");
    for line in [
        "Signatures stop forgery: nobody can spend from a wallet without its secret key.",
        "Payment numbers stop replays and double-spends inside one chain.",
        "Hash links make history tamper-evident; proof of work makes rewriting it expensive.",
        "Anyone can create a new coin in minutes, exactly as you just did. A new coin having a name, a logo \
         and a blockchain says nothing about its value: \"get in early\" pitches for new tokens are a classic scam.",
        "Real networks add thousands of independent nodes, consensus rules and audited code. Never use this \
         toy for anything real.",
    ] {
        ui.label(format!("• {line}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_spend_needs_coins_then_is_rejected() {
        let mut tab = HippoCoinsTab::default();
        assert!(tab.double_spend().contains("Mint Momo some coins first"));
        let mint = &tab.wallets[0];
        tab.chain.submit(mint.mint(&tab.wallets[1].address, 10, 0)).unwrap();
        tab.chain.mine_pending().unwrap();
        assert!(tab.double_spend().contains("double-spend"));
        assert!(tab.chain.validate().is_ok());
    }

    #[test]
    fn demo_history_is_valid() {
        let mut tab = HippoCoinsTab::default();
        tab.fill_demo();
        assert_eq!(tab.chain.blocks.len(), 3);
        assert!(tab.chain.validate().is_ok());
        assert_eq!(tab.chain.balance(&tab.wallets[2].address), 20);
    }

    #[test]
    fn stages_level_up_in_order() {
        let mut tab = HippoCoinsTab::default();
        assert_eq!(tab.level(), 0);
        let (mint, momo, pip) = (tab.wallets[0].clone(), tab.wallets[1].clone(), tab.wallets[2].clone());
        tab.chain.submit(mint.mint(&momo.address, 50, 0)).unwrap();
        assert_eq!(tab.level(), 1, "Coin Maker");
        tab.chain.mine_pending().unwrap();
        assert_eq!(tab.level(), 2, "Block Miner");
        tab.chain.submit(momo.pay(&pip.address, 5, 0)).unwrap();
        assert_eq!(tab.level(), 2, "payment not mined yet");
        tab.chain.mine_pending().unwrap();
        assert_eq!(tab.level(), 3, "Big Spender");
        // Stage 5 done early does not skip stage 4.
        tab.caught_tamper = true;
        assert_eq!(tab.level(), 3);
        tab.double_spend();
        assert!(tab.caught_double_spend);
        assert_eq!(tab.level(), 5);
    }

    #[test]
    fn names_resolve() {
        let tab = HippoCoinsTab::default();
        assert_eq!(tab.name_of(&tab.wallets[2].address), "Pip");
        assert_eq!(tab.name_of("0123456789abcdef"), "01234567…");
    }
}
