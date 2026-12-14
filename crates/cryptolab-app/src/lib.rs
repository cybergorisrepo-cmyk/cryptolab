//! `CryptoLab` desktop app (egui).
//!
//! The binary (`main.rs`) only parses the command line and opens the window; everything else
//! lives in this library so it can be exercised by the GUI tests in `tests/`.
//!
//! * [`app`] — top-level app: tab bar, status bar, About/help window, shortcuts, saved state.
//! * [`tabs`] — one module per workspace tab.
//! * [`widgets`] — shared UI helpers (headers, banners, cards, result lines, colours).
//! * [`job`] — background threads for slow computations, so the window never freezes.
//! * [`files`] — open/save dialogs and size-limited, panic-free file I/O.
//! * [`startup`] — log file, friendly problem messages and the launch splash.

#![warn(missing_docs)]

pub mod app;
pub mod files;
pub mod job;
pub mod startup;
pub mod tabs;
pub mod widgets;
