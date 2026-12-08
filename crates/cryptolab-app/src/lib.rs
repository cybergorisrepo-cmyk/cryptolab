//! CryptoLab desktop app (egui).
//!
//! The binary (`main.rs`) only parses the command line and opens the window; everything else
//! lives in this library so it can be exercised by the GUI tests in `tests/`.
//!
//! * [`app`] — top-level app: tab bar, status bar, About/help window, shortcuts, saved state.
//! * [`tabs`] — one module per workspace tab.
//! * [`widgets`] — shared UI helpers (headers, banners, colours).

pub mod app;
pub mod tabs;
pub mod widgets;
