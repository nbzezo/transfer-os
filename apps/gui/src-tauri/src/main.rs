// Release builds run as a GUI app without a console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agent;
#[cfg(windows)]
mod data_dir;
mod install_tree;
mod ui_state;
mod user_task;
mod webview2;

use std::sync::Mutex;

use serde::Serialize;
use tauri::{Emitter, Manager};

/// One call to the agent (`src/ipc` in the webview). Runs off the UI thread: the first call waits for UAC,
/// and calls such as `scan` take minutes.
#[tauri::command]
async fn ipc_call(app: tauri::AppHandle, call: tos_ipc::Call) -> agent::Answer {
    tauri::async_runtime::spawn_blocking(move || {
        let events = app.clone();
        app.state::<agent::AgentLink>().call(call, move |e| {
            let _ = events.emit("ipc-event", e);
        })
    })
    .await
    .unwrap_or_else(|e| {
        Err(agent::failed(format!(
            "Lệnh gửi agent bị dừng giữa chừng: {e}"
        )))
    })
}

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
fn appearance(state: tauri::State<'_, Mutex<Appearance>>) -> Appearance {
    state.lock().expect("appearance lock").clone()
}

/// Appearance-related Windows settings, compared to spot a change.
#[derive(PartialEq, Clone, Default)]
struct Settings {
    transparency: bool,
    high_contrast: bool,
    accent: Option<String>,
}

#[cfg(windows)]
fn read_settings() -> Settings {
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
    Settings {
        transparency,
        high_contrast,
        accent,
    }
}

#[cfg(not(windows))]
fn read_settings() -> Settings {
    Settings::default()
}

/// Turn Mica/Acrylic on or off to match `s`; returns what the webview should show.
fn apply(window: &tauri::WebviewWindow, s: &Settings) -> Appearance {
    let glass = s.transparency && !s.high_contrast && set_glass(window, true);
    if !glass {
        set_glass(window, false);
    }
    Appearance {
        glass,
        accent: s.accent.clone(),
    }
}

/// Mica needs Windows 11; Acrylic covers Windows 10 1809+.
#[cfg(windows)]
fn set_glass(window: &tauri::WebviewWindow, on: bool) -> bool {
    use window_vibrancy::{apply_acrylic, apply_mica, clear_acrylic, clear_mica};
    if on {
        apply_mica(window, None)
            .or_else(|_| apply_acrylic(window, None))
            .is_ok()
    } else {
        // Only one of them was applied; clearing the other fails harmlessly.
        let _ = clear_mica(window);
        let _ = clear_acrylic(window);
        false
    }
}

#[cfg(not(windows))]
fn set_glass(_window: &tauri::WebviewWindow, _on: bool) -> bool {
    false
}

/// Follow changes made in Windows Settings while the app is open, then tell the webview ("appearance" event).
// shortcut: polls the registry every 2 s; switch to a WM_SETTINGCHANGE hook once tos-win offers a safe
// window-subclass wrapper (unsafe stays out of apps/, AGENTS.md).
fn watch_settings(window: tauri::WebviewWindow, mut last: Settings) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let now = read_settings();
            if now == last {
                continue;
            }
            last = now.clone();
            let w = window.clone();
            let _ = window.run_on_main_thread(move || {
                let a = apply(&w, &now);
                *w.state::<Mutex<Appearance>>()
                    .lock()
                    .expect("appearance lock") = a.clone();
                let _ = w.emit("appearance", a);
            });
        }
    });
}

/// Build `main` from its `tauri.conf.json` entry (`"create": false`), with this run's WebView2 data folder.
/// Release builds turn off the browser keys (F5, Ctrl+R, Ctrl+P, DevTools): a reload is not a user path there.
fn build_main(app: &tauri::App) -> tauri::Result<tauri::WebviewWindow> {
    let conf = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == "main")
        .expect("tauri.conf.json defines the main window")
        .clone();
    let builder = tauri::WebviewWindowBuilder::from_config(app.handle(), &conf)?
        .browser_accelerator_keys(cfg!(debug_assertions));
    #[cfg(windows)]
    let builder = builder.data_directory(app.state::<data_dir::Shutdown>().path());
    builder.build()
}

fn main() {
    // Before any window: without the WebView2 Runtime Tauri fails with no visible message (P6-6).
    if let Err(code) = webview2::ensure() {
        std::process::exit(code);
    }
    // No webview may start before its data folder exists (ADR 0018 mục 1).
    #[cfg(windows)]
    let shutdown = match data_dir::prepare() {
        Ok(dir) => data_dir::Shutdown::new(dir),
        Err(e) => {
            eprintln!("tos: cannot create the WebView2 data folder: {e}");
            std::process::exit(webview2::no_data_dir());
        }
    };
    let builder = tauri::Builder::default();
    #[cfg(windows)]
    let builder = builder.manage(shutdown);
    let app = builder
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(ui_state::UiState::default()))
        .setup(|app| {
            let window = build_main(app)?;
            #[cfg(windows)]
            data_dir::Shutdown::watch(&window);
            let settings = read_settings();
            app.manage(Mutex::new(apply(&window, &settings)));
            app.manage(agent::AgentLink::default());
            watch_settings(window, settings);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            appearance,
            install_tree::install_trees_of,
            ipc_call,
            ui_state::ui_state_get,
            ui_state::ui_state_set
        ])
        .build(tauri::generate_context!())
        .expect("failed to start Transfer OS");
    app.run(|_app, _event| {
        #[cfg(windows)]
        data_dir::Shutdown::on_run_event(_app, &_event);
    });
}
