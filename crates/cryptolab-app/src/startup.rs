//! Quiet start-up support: a small log file, a friendly message when something goes wrong, and
//! the short branded splash shown while the window settles.
//!
//! The release builds have no console window on Windows, so anything printed to the terminal is
//! invisible to most people. Instead:
//!
//! * problems are written to a log file in `CryptoLab`'s own data folder (see [`log_file`]);
//! * if the window can't open, or the app crashes, a plain-language message box says so, names
//!   the log file and offers to open its folder ([`show_problem`]);
//! * the splash ([`Splash`]) shows the app icon and "Getting `CryptoLab` ready…" for well under a
//!   second while the first frames are laid out, then fades into the app. It never blocks input.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Name used for the data folder (must match the app name passed to `eframe::run_native`).
pub const APP_NAME: &str = "CryptoLab";

/// The log is rotated to `cryptolab.old.log` once it grows past this size, so it never fills a disk.
const MAX_LOG_BYTES: u64 = 512 * 1024;

/// Folder that holds `cryptolab.log`: next to `CryptoLab`'s saved work, or the temp folder if the
/// system has no per-user data folder.
///
/// * Windows: `%APPDATA%\CryptoLab\data\logs`
/// * macOS: `~/Library/Application Support/CryptoLab/logs`
/// * Linux: `~/.local/share/cryptolab/logs`
#[must_use]
pub fn log_dir() -> PathBuf {
    eframe::storage_dir(APP_NAME)
        .unwrap_or_else(|| std::env::temp_dir().join(APP_NAME))
        .join("logs")
}

/// Full path of the log file.
#[must_use]
pub fn log_file() -> PathBuf {
    log_dir().join("cryptolab.log")
}

/// Append one timestamped line (or block) to the log. Never fails loudly: logging must not be
/// able to break the app, so I/O errors are ignored.
pub fn log(message: &str) {
    let dir = log_dir();
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("cryptolab.log");
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let _ = fs::rename(&path, dir.join("cryptolab.old.log"));
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{}] {message}", utc_timestamp(SystemTime::now()));
    }
}

/// Record the start of a session (version and OS) so a log sent with a bug report has context.
pub fn log_session_start() {
    log(&format!(
        "CryptoLab {} starting on {} ({})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
}

/// Install a panic hook that writes the crash and a backtrace to the log, then runs the default
/// hook (which prints to the terminal, if there is one).
///
/// Panics in background workers are expected to be handled by [`crate::job`]; they are logged too,
/// which helps when someone reports a "this result says crashed" problem.
pub fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("unnamed");
        let backtrace = std::backtrace::Backtrace::force_capture();
        log(&format!("Problem (panic) in thread '{name}': {info}\n{backtrace}"));
        default_hook(info);
    }));
}

/// Show a friendly message box: a headline, one or two plain sentences, where the log is, and a
/// button that opens the log's folder. Also writes `technical` to the log.
pub fn show_problem(headline: &str, advice: &str, technical: &str) {
    log(&format!("{headline} Details: {technical}"));
    let description = format!(
        "{advice}\n\nIf it keeps happening, please email koolhippollc@gmail.com and attach this file:\n{}",
        log_file().display()
    );
    let open = "Open log folder".to_string();
    let result = rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Warning)
        .set_title(APP_NAME)
        .set_description(format!("{headline}\n\n{description}"))
        .set_buttons(rfd::MessageButtons::OkCancelCustom(open.clone(), "Close".to_string()))
        .show();
    if result == rfd::MessageDialogResult::Custom(open) {
        open_folder(&log_dir());
    }
}

/// Open a folder in the system file manager (Explorer, Finder, or the Linux default).
fn open_folder(dir: &std::path::Path) {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    if let Err(e) = std::process::Command::new(program).arg(dir).spawn() {
        log(&format!("Could not open the log folder with {program}: {e}"));
    }
}

/// `2026-12-14 09:51:21Z`-style UTC time, without pulling in a date library.
#[must_use]
pub fn utc_timestamp(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm), proleptic Gregorian calendar.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let mut s = String::with_capacity(20);
    let _ = write!(
        s,
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    );
    s
}

/// The app icon (the `KoolHippo` hippo with `CryptoLab`'s padlock) as an egui texture, with mipmaps
/// so it stays crisp when drawn small (tab bar, About window, splash).
#[must_use]
pub fn load_icon(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let d = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png")).ok()?;
    let image = egui::ColorImage::from_rgba_unmultiplied([d.width as usize, d.height as usize], &d.rgba);
    let options = egui::TextureOptions {
        mipmap_mode: Some(egui::TextureFilter::Linear),
        ..egui::TextureOptions::LINEAR
    };
    Some(ctx.load_texture("cryptolab-icon", image, options))
}

/// How long the splash stays fully visible, then how long it takes to fade out.
const SPLASH_HOLD: Duration = Duration::from_millis(450);
const SPLASH_FADE: Duration = Duration::from_millis(350);

/// The brief branded splash painted over the first frames: app icon, name and
/// "Getting `CryptoLab` ready…". It is drawn on top of the real app (which is already usable
/// underneath) and fades out on its own.
pub struct Splash {
    /// Set on the first painted frame, so a slow first frame doesn't eat into the splash time.
    started: Option<Instant>,
    icon: Option<egui::TextureHandle>,
}

impl Splash {
    /// Prepare the splash (decodes the bundled 256 px icon once).
    #[must_use]
    pub fn new(ctx: &egui::Context) -> Self {
        Self {
            started: None,
            icon: load_icon(ctx),
        }
    }

    /// Opacity at `elapsed` since start: 1.0 while holding, then a linear fade to 0.0.
    #[must_use]
    pub fn opacity(elapsed: Duration) -> f32 {
        if elapsed <= SPLASH_HOLD {
            1.0
        } else {
            let fade = (elapsed - SPLASH_HOLD).as_secs_f32() / SPLASH_FADE.as_secs_f32();
            (1.0 - fade).clamp(0.0, 1.0)
        }
    }

    /// Paint the splash. Returns `false` once it has fully faded and can be dropped.
    pub fn paint(&mut self, ctx: &egui::Context) -> bool {
        let alpha = Self::opacity(self.started.get_or_insert_with(Instant::now).elapsed());
        if alpha <= 0.0 {
            return false;
        }
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::unique("cryptolab-splash"),
        ));
        let screen = ctx.content_rect();
        let visuals = ctx.global_style().visuals.clone();
        painter.rect_filled(screen, 0.0, visuals.panel_fill.gamma_multiply(alpha));

        let center = screen.center();
        if let Some(icon) = &self.icon {
            let rect = egui::Rect::from_center_size(center - egui::vec2(0.0, 40.0), egui::vec2(112.0, 112.0));
            painter.image(
                icon.id(),
                rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE.gamma_multiply(alpha),
            );
        }
        painter.text(
            center + egui::vec2(0.0, 40.0),
            egui::Align2::CENTER_CENTER,
            APP_NAME,
            egui::FontId::proportional(26.0),
            visuals.strong_text_color().gamma_multiply(alpha),
        );
        painter.text(
            center + egui::vec2(0.0, 72.0),
            egui::Align2::CENTER_CENTER,
            "Getting CryptoLab ready…",
            egui::FontId::proportional(15.0),
            visuals.weak_text_color().gamma_multiply(alpha),
        );
        ctx.request_repaint();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_utc_calendar_dates() {
        assert_eq!(utc_timestamp(UNIX_EPOCH), "1970-01-01 00:00:00Z");
        // 2026-12-14 09:51:21 UTC
        let t = UNIX_EPOCH + Duration::from_secs(1_797_241_881);
        assert_eq!(utc_timestamp(t), "2026-12-14 09:51:21Z");
        // Leap day.
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(utc_timestamp(t), "2000-02-29 00:00:00Z");
    }

    #[test]
    fn splash_holds_then_fades_out() {
        assert!((Splash::opacity(Duration::ZERO) - 1.0).abs() < f32::EPSILON);
        assert!((Splash::opacity(SPLASH_HOLD) - 1.0).abs() < f32::EPSILON);
        let mid = Splash::opacity(SPLASH_HOLD + SPLASH_FADE / 2);
        assert!(mid > 0.4 && mid < 0.6, "{mid}");
        assert!(Splash::opacity(SPLASH_HOLD + SPLASH_FADE).abs() < f32::EPSILON);
        assert!(Splash::opacity(Duration::from_secs(5)).abs() < f32::EPSILON);
    }

    #[test]
    fn log_dir_is_inside_the_app_folder() {
        assert!(log_dir().ends_with("logs"));
        assert_eq!(log_file().file_name().and_then(|n| n.to_str()), Some("cryptolab.log"));
    }
}
