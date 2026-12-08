// Release builds run as a GUI app without a console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use tauri::Manager;

/// Windows appearance the webview cannot read from CSS on its own.
/// Light/dark, High Contrast (`forced-colors`) and reduced motion come from CSS media queries.
#[derive(Serialize, Clone, Default)]
struct Appearance {
    /// Glass is on: "Transparency effects" is on, High Contrast is off and Mica/Acrylic applied.
    glass: bool,
    /// Windows accent color as `#rrggbb`, if readable.
    accent: Option<String>,
}

#[tauri::command]
fn appearance(state: tauri::State<'_, Appearance>) -> Appearance {
    state.inner().clone()
}

// shortcut: read once at startup; re-read on WM_SETTINGCHANGE when the shell is built (P3-1).
#[cfg(windows)]
fn read_appearance(window: &tauri::WebviewWindow) -> Appearance {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let transparency = hkcu
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|k| k.get_value::<u32, _>("EnableTransparency"))
        .map_or(true, |v| v != 0);
    // HCF_HIGHCONTRASTON = 1
    let high_contrast = hkcu
        .open_subkey(r"Control Panel\Accessibility\HighContrast")
        .and_then(|k| k.get_value::<String, _>("Flags"))
        .is_ok_and(|f| f.parse::<u32>().is_ok_and(|f| f & 1 != 0));
    // AccentPalette holds 8 RGBA colors from lightest to darkest; index 3 is the system accent.
    let accent = hkcu
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent")
        .and_then(|k| k.get_raw_value("AccentPalette"))
        .ok()
        .and_then(|v| {
            v.bytes
                .get(12..15)
                .map(|c| format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2]))
        });
    let glass = transparency && !high_contrast && apply_glass(window);
    Appearance { glass, accent }
}

#[cfg(not(windows))]
fn read_appearance(_window: &tauri::WebviewWindow) -> Appearance {
    Appearance::default()
}

/// Mica needs Windows 11; Acrylic covers Windows 10 1809+.
#[cfg(windows)]
fn apply_glass(window: &tauri::WebviewWindow) -> bool {
    use window_vibrancy::{apply_acrylic, apply_mica};
    apply_mica(window, None)
        .or_else(|_| apply_acrylic(window, None))
        .is_ok()
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let window = app
                .get_webview_window("main")
                .expect("tauri.conf.json defines the main window");
            app.manage(read_appearance(&window));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![appearance])
        .run(tauri::generate_context!())
        .expect("failed to start Transfer OS");
}
