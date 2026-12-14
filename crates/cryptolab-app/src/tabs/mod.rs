//! One module per workspace tab.
//!
//! Each module exposes one `…Tab` struct that implements `Default` (the demo state shown on first
//! open) and `ui(&mut self, ui)` (draw one frame). Slow work goes through [`crate::job`]; shared
//! look-and-feel comes from [`crate::widgets`].

pub mod benchmark;
pub mod cipher_sandbox;
pub mod elliptic;
pub mod emulator;
pub mod hash_lab;
pub mod hippo_coins;
pub mod lattice;
pub mod notebook;
pub mod number_theory;
pub mod threat_map;
