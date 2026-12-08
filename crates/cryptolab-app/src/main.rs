//! CryptoLab — "MATLAB for security and cryptography".
//!
//! Run:  cargo run --release
//! Open a specific tab:  cargo run --release -- --tab notebook

// Hide the console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod tabs;
mod widgets;

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    let tab = args
        .iter()
        .position(|a| a == "--tab")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| app::Tab::from_arg(s))
        .unwrap_or(app::Tab::NumberTheory);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CryptoLab — MATLAB for security & cryptography")
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "CryptoLab",
        options,
        Box::new(move |cc| Ok(Box::new(app::CryptoLabApp::new(cc, tab)))),
    )
}
