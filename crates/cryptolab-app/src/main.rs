//! `CryptoLab` — "MATLAB for security and cryptography".
//!
//! This binary only parses the command line and opens the window; the app itself lives in the
//! `cryptolab_app` library.
//!
//! ```text
//! cargo run --release                     # run
//! cargo run --release -- --tab notebook   # open a specific tab
//! cargo run --release -- --reset          # start fresh
//! ```

// Hide the console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use cryptolab_app::app::{CryptoLabApp, Launch, Tab};

const HELP: &str = "CryptoLab — MATLAB for security & cryptography (educational)

USAGE:
    cryptolab-app [--tab <TAB>] [--reset]

OPTIONS:
    --tab <TAB>   open on a tab: nt, notebook, cipher, emu, hash, bench, ec, lattice, threat, coins
    --reset       start fresh and erase saved work (tab, theme, Notebook history, Emulator program)
    --light       start in the light theme (--dark for dark)
    --version     print the version
    --help        print this help

ENVIRONMENT:
    CRYPTOLAB_NO_PERSIST=1   don't load or save your work (used for screenshots and tests);
                             window size and egui UI memory may still be saved by eframe";

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cryptolab {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let tab = args
        .iter()
        .position(|a| a == "--tab")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| Tab::from_arg(s));
    let no_persist = std::env::var("CRYPTOLAB_NO_PERSIST").is_ok_and(|v| !v.is_empty() && v != "0");
    let dark = if args.iter().any(|a| a == "--light") {
        Some(false)
    } else if args.iter().any(|a| a == "--dark") {
        Some(true)
    } else {
        None
    };
    let launch = Launch {
        tab,
        fresh: no_persist || args.iter().any(|a| a == "--reset"),
        persist: !no_persist,
        dark,
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("CryptoLab — MATLAB for security & cryptography")
        .with_app_id("cryptolab")
        .with_inner_size([1280.0, 820.0])
        .with_min_inner_size([900.0, 600.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        persist_window: !no_persist,
        ..Default::default()
    };
    eframe::run_native(
        "CryptoLab",
        options,
        Box::new(move |cc| Ok(Box::new(CryptoLabApp::new(cc, launch)))),
    )
}
