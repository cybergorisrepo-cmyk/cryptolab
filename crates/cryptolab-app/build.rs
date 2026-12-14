//! Build script: give the Windows `.exe` its icon and "Details" info (product name, publisher,
//! version, copyright), so Explorer, the taskbar and the installer show `CryptoLab`'s icon instead of
//! a blank program icon.
//!
//! Does nothing when building for macOS or Linux (their icons live in the app bundle / `.desktop`
//! file). On Windows it needs a resource compiler: `rc.exe` (Windows SDK) for the MSVC toolchain or
//! `windres` (MinGW) for the GNU toolchain. If neither is installed, the build still succeeds and
//! prints a warning — unless `CRYPTOLAB_REQUIRE_ICON=1` is set, as the release workflow does, so a
//! published `.exe` can never ship without its icon.

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-env-changed=CRYPTOLAB_REQUIRE_ICON");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon.ico")
        .set("ProductName", "CryptoLab")
        .set("FileDescription", "CryptoLab")
        .set("CompanyName", "KoolHippo LLC")
        .set(
            "LegalCopyright",
            "Copyright (C) 2026 KoolHippo LLC and CryptoLab contributors. GPL-3.0-or-later.",
        )
        .set("OriginalFilename", "CryptoLab.exe");
    if let Err(e) = res.compile() {
        assert!(
            std::env::var("CRYPTOLAB_REQUIRE_ICON").as_deref() != Ok("1"),
            "could not embed the Windows icon: {e}"
        );
        println!("cargo:warning=CryptoLab.exe will have no icon (no Windows resource compiler found: {e})");
    }
}
