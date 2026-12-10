//! Opening and saving user files (Notebook scripts, Emulator programs, Markdown reports).
//!
//! The native dialogs are blocking, which is fine from a button click. Every failure is turned
//! into a short, human-readable message for the tab's status line: file I/O never panics.

use std::io::Read;
use std::path::{Path, PathBuf};

/// File-dialog filter for Markdown documents (reports, transcripts).
pub const MARKDOWN: (&str, &[&str]) = ("Markdown", &["md"]);

/// Ask the user for a file to open. `filter` is a description plus extensions (without dots);
/// an "All files" filter is always offered too. `None` if the dialog was cancelled.
#[must_use]
pub fn pick_open(filter: (&str, &[&str])) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter(filter.0, filter.1)
        .add_filter("All files", &["*"])
        .pick_file()
}

/// Ask the user where to save, suggesting `file_name`. `None` if the dialog was cancelled.
#[must_use]
pub fn pick_save(filter: (&str, &[&str]), file_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter(filter.0, filter.1)
        .set_file_name(file_name)
        .save_file()
}

/// Read a UTF-8 text file of at most `max_bytes` bytes.
///
/// The limit is checked while reading, so a huge (or growing) file is never loaded into memory.
///
/// # Errors
///
/// A message naming the file if it cannot be opened or read, is larger than `max_bytes`, or is
/// not valid UTF-8.
pub fn read_text(path: &Path, max_bytes: u64) -> Result<String, String> {
    let shown = path.display();
    let file = std::fs::File::open(path).map_err(|e| format!("could not open {shown}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("could not read {shown}: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{shown} is too large (the limit is {} KB)", max_bytes / 1024));
    }
    String::from_utf8(bytes).map_err(|_| format!("could not read {shown}: it is not a UTF-8 text file"))
}

/// Write `contents` to `path` (replacing it).
///
/// # Errors
///
/// A message naming the file if it cannot be written.
pub fn write_text(path: &Path, contents: &str) -> Result<(), String> {
    std::fs::write(path, contents).map_err(|e| format!("could not save {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_then_read_round_trips() {
        let path = std::env::temp_dir().join(format!("cryptolab_files_test_{}.txt", std::process::id()));
        write_text(&path, "a = 1\n").expect("temp dir is writable");
        assert_eq!(read_text(&path, 1024).as_deref(), Ok("a = 1\n"));
        // Over the limit: refused, not truncated.
        let err = read_text(&path, 3).expect_err("file is larger than 3 bytes");
        assert!(err.contains("too large"), "{err}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn errors_name_the_file_instead_of_panicking() {
        let bad = Path::new("/nonexistent-dir-cryptolab/x.cln");
        assert!(write_text(bad, "x").is_err_and(|e| e.contains("x.cln")));
        assert!(read_text(bad, 1024).is_err_and(|e| e.contains("x.cln")));
    }
}
