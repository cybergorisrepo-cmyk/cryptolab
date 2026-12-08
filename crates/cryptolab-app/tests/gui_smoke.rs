//! GUI smoke tests: render every tab headlessly with `egui_kittest` and query the accessibility
//! tree for the texts a user should see.
//!
//! No GPU is needed: these tests never render pixels (no wgpu snapshots), they only run egui's
//! layout and look at the AccessKit tree, so they work on any CI runner.
//!
//! Some tabs start background threads on their first frame (e.g. the benchmark); the tests do not
//! wait for them.

use cryptolab_app::app::{CryptoLabApp, Tab, apply_style};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

/// Frames to run per test: enough for layout to settle (first frame measures, later frames place).
const FRAMES: usize = 4;

/// Build a harness that owns the app, sized like a laptop window, in the requested theme.
fn harness(tab: Tab, dark: bool) -> Harness<'static, CryptoLabApp> {
    build(tab, dark, false)
}

/// Like [`harness`], optionally with egui_kittest's accessibility check (every input widget must
/// have an accessible name) turned on. It is off for the smoke tests and audited separately in
/// [`every_input_widget_has_an_accessible_name`].
fn build(tab: Tab, dark: bool, check_accessibility: bool) -> Harness<'static, CryptoLabApp> {
    let mut app = CryptoLabApp::with_state(Some(tab), None, false);
    app.dark = dark;
    let mut h = Harness::builder()
        .with_accessibility_check(check_accessibility)
        .with_size(egui::vec2(1400.0, 900.0))
        // The test harness only loads egui's minimal font set (no emoji font), while the real app
        // window has the full set; draw missing symbols like 🔐 as boxes instead of panicking.
        .allow_missing_glyphs()
        .with_context_setup(move |ctx| apply_style(ctx, dark))
        .build_ui_state(|ui, app: &mut CryptoLabApp| app.ui_body(ui), app);
    h.run_steps(FRAMES);
    h
}

/// Is `text` shown anywhere? (A button and the label inside it are both nodes, so a text can
/// legitimately match several nodes; `get_by_*` would panic on that.)
fn has(h: &Harness<'_, CryptoLabApp>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

/// Click the (first) widget whose label contains `text`, then let the UI settle.
fn click(h: &mut Harness<'_, CryptoLabApp>, text: &str) {
    match h.query_all_by_label_contains(text).next() {
        Some(node) => node.click(),
        None => panic!("nothing to click with label containing {text:?}"),
    }
    h.run_steps(FRAMES);
}

/// Text that must appear somewhere on each tab (its title, or a stable heading on it).
fn expected_text(tab: Tab) -> &'static str {
    match tab {
        Tab::NumberTheory => "Number Theory Lab",
        Tab::Notebook => "MATLAB-style command window",
        Tab::Cipher => "EXPERIMENTAL — educational only",
        Tab::Emulator => "Algorithm Emulator",
        Tab::HashLab => "Hash",
        Tab::Benchmark => "Algorithm Benchmark",
        Tab::Elliptic => "Elliptic Curve Explorer",
        Tab::Lattice => "Lattice Lab",
        Tab::Threats => "Threat Map",
    }
}

/// Things that are on screen no matter which tab is open.
fn assert_chrome(h: &Harness<'_, CryptoLabApp>) {
    // App title and every tab button in the top bar.
    assert!(has(h, "CryptoLab"), "missing {:?}", "CryptoLab");
    for t in Tab::ALL {
        assert!(has(h, t.label()), "tab button {:?} ({}) is missing", t, t.label());
    }
    // The status bar always reminds the user that toy constructions are experimental.
    assert!(
        has(h, "toy constructions are EXPERIMENTAL"),
        "missing {:?}",
        "toy constructions are EXPERIMENTAL"
    );
    assert!(has(h, "Help / About"), "missing {:?}", "Help / About");
}

fn check_every_tab(dark: bool) {
    for tab in Tab::ALL {
        let h = harness(tab, dark);
        assert_eq!(h.state().tab, tab);
        assert_eq!(h.state().dark, dark);
        assert_eq!(
            h.ctx.global_style().visuals.dark_mode,
            dark,
            "theme not applied for {tab:?}"
        );
        assert_chrome(&h);
        assert!(
            has(&h, expected_text(tab)),
            "{tab:?} ({} theme): expected text {:?} not found",
            if dark { "dark" } else { "light" },
            expected_text(tab)
        );
    }
}

#[test]
fn every_tab_renders_in_dark_theme() {
    check_every_tab(true);
}

#[test]
fn every_tab_renders_in_light_theme() {
    check_every_tab(false);
}

#[test]
fn toy_tabs_show_the_experimental_banner() {
    // Hard rule: toy / user-designed crypto always carries the EXPERIMENTAL warning on the tab itself
    // (not just in the status bar).
    for tab in [Tab::Cipher, Tab::Emulator] {
        let h = harness(tab, true);
        assert!(
            has(&h, cryptolab_core::EXPERIMENTAL),
            "{tab:?} must show the experimental banner"
        );
    }
}

#[test]
fn clicking_a_tab_button_switches_tabs() {
    let mut h = harness(Tab::NumberTheory, true);
    for target in [Tab::Lattice, Tab::Threats, Tab::Notebook, Tab::NumberTheory] {
        click(&mut h, target.label());
        assert_eq!(
            h.state().tab,
            target,
            "clicking {:?} did not switch the tab",
            target.label()
        );
        assert!(
            has(&h, expected_text(target)),
            "after switching to {target:?}, its content is not shown"
        );
    }
}

#[test]
fn theme_button_toggles_light_and_dark() {
    let mut h = harness(Tab::Threats, true);
    click(&mut h, "Light");
    assert!(!h.state().dark);
    assert!(!h.ctx.global_style().visuals.dark_mode);
    click(&mut h, "Dark");
    assert!(h.state().dark);
    assert!(h.ctx.global_style().visuals.dark_mode);
}

#[test]
fn help_window_opens_from_the_status_bar() {
    let mut h = harness(Tab::NumberTheory, true);
    assert!(!has(&h, "Keyboard shortcuts"));
    click(&mut h, "Help / About");
    assert!(has(&h, "Keyboard shortcuts"), "missing {:?}", "Keyboard shortcuts");
    assert!(
        has(&h, cryptolab_core::EXPERIMENTAL),
        "missing {:?}",
        cryptolab_core::EXPERIMENTAL
    );
}

#[test]
fn saved_state_survives_a_gui_session() {
    // Switch tab + theme through the GUI, then rebuild the app from its saved state.
    let mut h = harness(Tab::NumberTheory, true);
    click(&mut h, Tab::Elliptic.label());
    click(&mut h, "Light");
    let saved = h.state().saved_state();
    let back = CryptoLabApp::with_state(None, Some(saved), false);
    assert_eq!(back.tab, Tab::Elliptic);
    assert!(!back.dark);
}

/// Accessibility audit: screen readers (and `get_by_label` in tests) can only reach input widgets
/// that have a name. Tie a text field to its label with `.labelled_by(label.id)`, give it a
/// `.hint_text(..)`, or add `.on_hover_text(..)`; give a ComboBox a label.
#[test]
fn every_input_widget_has_an_accessible_name() {
    let mut problems = Vec::new();
    for tab in Tab::ALL {
        let h = build(tab, true, false);
        for w in h.unnamed_widgets() {
            problems.push(format!("{tab:?}: {w}"));
        }
    }
    assert!(
        problems.is_empty(),
        "{} unlabelled input widget(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
}
