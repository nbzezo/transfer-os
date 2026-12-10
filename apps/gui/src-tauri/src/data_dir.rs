//! WebView2 data folder of this run (ADR 0018 mục 1): `%TEMP%\tos-wv-<32 hex>`, never the default
//! `%LOCALAPPDATA%\com.transferos.gui\EBWebView`, deleted when the app closes.
//!
//! - Start: [`prepare`] cleans folders left by earlier runs (killed, or timed out while closing), then creates this
//!   run's folder before any webview exists. `main` is built with it in `setup` (`"create": false` in
//!   `tauri.conf.json`).
//! - Close: [`Shutdown::on_run_event`] holds the exit (`prevent_exit`) until WebView2 reports that its browser
//!   process has exited (it then no longer uses the folder), deletes the folder and exits. After 10 s it exits
//!   anyway and leaves the folder to the next start.
//!
//! Folder creation, ACL, the `.lock` file and deletion by handle live in `tos_win::webview_data`; the COM call
//! in `tos_win::webview2` (`unsafe` stays in tos-win, AGENTS.md).

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tauri::{AppHandle, Manager, RunEvent, WebviewWindow};
use tos_win::webview_data::{WebviewDataDir, cleanup_stale};

/// Longest wait for the browser process after the last window closed (ADR 0018 mục 1).
const EXIT_WAIT: Duration = Duration::from_secs(10);

/// Clean up earlier runs' folders, then create this run's folder in `%TEMP%`.
pub fn prepare() -> tos_win::Result<WebviewDataDir> {
    let temp = std::env::temp_dir();
    for e in cleanup_stale(&temp) {
        eprintln!("tos: WebView2 folder from an earlier run not removed: {e}");
    }
    WebviewDataDir::create(&temp)
}

/// Exit handling around this run's data folder (managed state).
pub struct Shutdown {
    dir: Mutex<Option<WebviewDataDir>>,
    /// WebView2 reported that the browser process exited.
    browser_exited: AtomicBool,
    /// Waiting for the browser process is possible (event registered).
    can_wait: AtomicBool,
    /// The last window closed and the exit is on hold.
    leaving: AtomicBool,
    /// The wait timed out: exit without deleting.
    gave_up: AtomicBool,
}

impl Shutdown {
    pub fn new(dir: WebviewDataDir) -> Self {
        Self {
            dir: Mutex::new(Some(dir)),
            browser_exited: AtomicBool::new(false),
            can_wait: AtomicBool::new(false),
            leaving: AtomicBool::new(false),
            gave_up: AtomicBool::new(false),
        }
    }

    pub fn path(&self) -> PathBuf {
        self.dir
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|d| d.path().to_path_buf())
            .unwrap_or_default()
    }

    /// Ask WebView2 to report when the browser process of `window` exits. Without it (runtime too old) the app
    /// exits at once and the folder waits for the next start.
    pub fn watch(window: &WebviewWindow) {
        let app = window.app_handle().clone();
        let registered = window.with_webview(move |wv| {
            let exited = app.clone();
            match tos_win::webview2::on_browser_process_exited(&wv.environment(), move || {
                exited.state::<Shutdown>().on_browser_exited(&exited)
            }) {
                Ok(()) => app
                    .state::<Shutdown>()
                    .can_wait
                    .store(true, Ordering::SeqCst),
                Err(e) => eprintln!("tos: cannot wait for the WebView2 browser process: {e}"),
            }
        });
        if let Err(e) = registered {
            eprintln!("tos: cannot reach the webview: {e}");
        }
    }

    /// UI thread, from WebView2: the folder is free now.
    fn on_browser_exited(&self, app: &AppHandle) {
        self.browser_exited.store(true, Ordering::SeqCst);
        if self.leaving.load(Ordering::SeqCst) {
            self.remove_dir();
            app.exit(0);
        }
    }

    fn remove_dir(&self) {
        let dir = self.dir.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(Err(errors)) = dir.map(WebviewDataDir::remove) {
            for e in errors {
                eprintln!("tos: WebView2 folder not removed, the next start retries: {e}");
            }
        }
    }

    /// From `App::run`: hold the exit until the browser process has exited, at most [`EXIT_WAIT`].
    pub fn on_run_event(app: &AppHandle, event: &RunEvent) {
        let RunEvent::ExitRequested { api, .. } = event else {
            return;
        };
        let this = app.state::<Shutdown>();
        if this.browser_exited.load(Ordering::SeqCst) {
            this.remove_dir();
            return;
        }
        if !this.can_wait.load(Ordering::SeqCst) || this.gave_up.load(Ordering::SeqCst) {
            return;
        }
        api.prevent_exit();
        if this.leaving.swap(true, Ordering::SeqCst) {
            return;
        }
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(EXIT_WAIT);
            let this = app.state::<Shutdown>();
            if !this.browser_exited.load(Ordering::SeqCst) {
                eprintln!("tos: WebView2 did not exit in time; the next start removes its folder");
                this.gave_up.store(true, Ordering::SeqCst);
                app.exit(0);
            }
        });
    }
}
