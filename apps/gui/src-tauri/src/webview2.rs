//! WebView2 Runtime check before any window is created (P6-6).
//!
//! Windows 11 ships the Evergreen WebView2 Runtime, but it can be removed or broken. Without it Tauri fails while
//! creating the main window and the release build (no console) just vanishes. So `main` asks the WebView2 loader
//! for the installed version first and, if there is none, shows a Vietnamese dialog pointing at Microsoft's
//! download page, then exits with [`EXIT_NO_WEBVIEW2`]. Reading the version writes nothing to the machine.

/// Exit code when the WebView2 Runtime is missing (0 = normal exit; a Tauri start failure panics).
pub const EXIT_NO_WEBVIEW2: i32 = 3;

/// Microsoft's official WebView2 page (download the "Evergreen Bootstrapper" there).
pub const DOWNLOAD_URL: &str = "https://developer.microsoft.com/microsoft-edge/webview2/";

#[cfg_attr(not(windows), allow(dead_code))] // only the Windows dialog shows it; tests read it everywhere
const TITLE: &str = "Không mở được Transfer OS";

#[cfg_attr(not(windows), allow(dead_code))] // only the Windows dialog shows it; tests read it everywhere
const MESSAGE: &str = "Máy này thiếu Microsoft Edge WebView2 Runtime, hoặc bản cài đã hỏng. \
Transfer OS cần thành phần này để hiện giao diện.

Cách sửa:
1. Mở trang chính thức của Microsoft: https://developer.microsoft.com/microsoft-edge/webview2/
2. Tải và chạy \"Evergreen Bootstrapper\".
3. Cài xong, mở lại Transfer OS.";

#[cfg(windows)]
const OPEN: &str = "Mở trang tải về";
#[cfg(windows)]
const CLOSE: &str = "Đóng";

/// What the WebView2 loader reported.
#[derive(Debug, PartialEq, Eq)]
pub enum Runtime {
    /// Installed; holds the version, e.g. `"143.0.3650.80"`.
    Ready(String),
    Missing,
}

/// Decide from the loader's answer (`None` = the loader returned an error).
///
/// The loader returns `a.b.c.d`, followed by the channel name for preview channels (`"144.0.3700.0 beta"`).
/// Anything else, an empty string or an all-zero version (`"0.0.0.0"`, left in the registry by a broken
/// uninstall) counts as missing.
pub fn decide(version: Option<&str>) -> Runtime {
    let Some(v) = version.and_then(|v| v.split_whitespace().next()) else {
        return Runtime::Missing;
    };
    let parts: Option<Vec<u32>> = v.split('.').map(|p| p.parse().ok()).collect();
    match parts {
        Some(p) if p.len() == 4 && p.iter().any(|&n| n != 0) => Runtime::Ready(v.to_string()),
        _ => Runtime::Missing,
    }
}

/// `Err(exit code)` when the runtime is missing; the user has already been told.
#[cfg(windows)]
pub fn ensure() -> Result<(), i32> {
    let reported = tauri::webview_version().ok();
    match decide(reported.as_deref()) {
        Runtime::Ready(_) => Ok(()),
        Runtime::Missing => {
            eprintln!("tos: WebView2 Runtime not found");
            let choice = rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Error)
                .set_title(TITLE)
                .set_description(MESSAGE)
                .set_buttons(rfd::MessageButtons::OkCancelCustom(
                    OPEN.into(),
                    CLOSE.into(),
                ))
                .show();
            if choice == rfd::MessageDialogResult::Custom(OPEN.into()) {
                open_download_page();
            }
            Err(EXIT_NO_WEBVIEW2)
        }
    }
}

/// Exit code when this run's WebView2 data folder cannot be created in `%TEMP%` (ADR 0018 mục 1).
#[cfg(windows)]
pub const EXIT_NO_DATA_DIR: i32 = 4;

#[cfg(windows)]
const NO_DATA_DIR: &str = "Transfer OS không tạo được thư mục tạm cho phần hiển thị giao diện (trong thư mục \
TEMP của tài khoản này). Hãy kiểm tra ổ C còn chỗ trống, rồi mở lại Transfer OS.";

/// Tell the user the data folder could not be created; returns [`EXIT_NO_DATA_DIR`]. No webview starts without
/// it: the default folder would write to `%LOCALAPPDATA%` of the old machine.
#[cfg(windows)]
pub fn no_data_dir() -> i32 {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title(TITLE)
        .set_description(NO_DATA_DIR)
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
    EXIT_NO_DATA_DIR
}

#[cfg(not(windows))]
pub fn ensure() -> Result<(), i32> {
    Ok(())
}

/// Open [`DOWNLOAD_URL`] in the default browser. Full path to explorer.exe: `Command` also searches the exe's own
/// folder (the USB stick) first.
#[cfg(windows)]
fn open_download_page() {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let explorer = std::path::Path::new(&root).join("explorer.exe");
    if std::process::Command::new(explorer)
        .arg(DOWNLOAD_URL)
        .spawn()
        .is_err()
    {
        eprintln!("tos: could not open the browser");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_when_loader_fails_or_version_is_empty() {
        assert_eq!(decide(None), Runtime::Missing);
        assert_eq!(decide(Some("")), Runtime::Missing);
        assert_eq!(decide(Some("   ")), Runtime::Missing);
    }

    #[test]
    fn missing_when_version_is_all_zero() {
        assert_eq!(decide(Some("0.0.0.0")), Runtime::Missing);
        assert_eq!(decide(Some("0.0.0.0 beta")), Runtime::Missing);
    }

    #[test]
    fn missing_when_version_is_malformed() {
        for v in [
            "abc",
            "143",
            "143.0.3650",
            "143.0.3650.80.1",
            "143.0.x.80",
            "-1.0.0.0",
            "143..3650.80",
        ] {
            assert_eq!(decide(Some(v)), Runtime::Missing, "{v}");
        }
    }

    #[test]
    fn ready_with_a_valid_version() {
        assert_eq!(
            decide(Some("143.0.3650.80")),
            Runtime::Ready("143.0.3650.80".into())
        );
        assert_eq!(
            decide(Some(" 144.0.3700.0 beta")),
            Runtime::Ready("144.0.3700.0".into())
        );
    }

    #[test]
    fn message_points_at_the_official_page() {
        assert!(DOWNLOAD_URL.starts_with("https://developer.microsoft.com/"));
        assert!(MESSAGE.contains(DOWNLOAD_URL));
        assert!(!TITLE.is_empty());
    }
}
