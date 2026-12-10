//! Chờ trình duyệt WebView2 thoát hẳn trước khi xóa thư mục dữ liệu tạm (ADR 0018 mục 1).
//!
//! Chỉ có khi bật feature `webview2` (chỉ GUI bật). `webview2-com` phải đúng bản `wry` của Tauri đang dùng, để
//! [`Environment`] là cùng một kiểu với `tauri::webview::PlatformWebview::environment()`.
//!
//! `ICoreWebView2Environment5::BrowserProcessExited` báo khi tiến trình trình duyệt và các tiến trình con của nó
//! đã thoát và đã nhả mọi tài nguyên, kể cả thư mục dữ liệu; tiến trình trình duyệt tự thoát khi mọi webview
//! của môi trường đã đóng.
//! <https://learn.microsoft.com/microsoft-edge/webview2/reference/win32/icorewebview2environment5#add_browserprocessexited>

use webview2_com::BrowserProcessExitedEventHandler;
use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment5;
use windows::core::Interface;

use crate::{Ctx, Result};

/// Môi trường WebView2 của một webview (`PlatformWebview::environment()` trong Tauri).
pub use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment as Environment;

/// Gọi `f` một lần khi tiến trình trình duyệt của `env` đã thoát hẳn. Gọi trên luồng giao diện (luồng tạo
/// webview); `f` chạy trên chính luồng đó khi vòng sự kiện còn bơm. Runtime quá cũ (không có
/// `ICoreWebView2Environment5`) → lỗi, bên gọi không chờ được.
pub fn on_browser_process_exited(env: &Environment, f: impl FnOnce() + 'static) -> Result<()> {
    let env5: ICoreWebView2Environment5 = env
        .cast()
        .ctx("WebView2 Runtime không có ICoreWebView2Environment5")?;
    // Handler giữ một tham chiếu tới môi trường tới khi sự kiện đến: webview đóng thì Tauri nhả môi trường, mà
    // môi trường phải còn sống để báo sự kiện. Nhả sau lần gọi đầu, phá vòng tham chiếu môi trường ↔ handler.
    let mut pending = Some((f, env5.clone()));
    let handler = BrowserProcessExitedEventHandler::create(Box::new(move |_env, _args| {
        if let Some((f, keep)) = pending.take() {
            f();
            drop(keep);
        }
        Ok(())
    }));
    let mut token = 0i64;
    // SAFETY: `env5` is a live COM interface; `handler` is a valid COM object that the environment AddRefs and
    // keeps; `token` is a local the call writes once.
    unsafe { env5.add_BrowserProcessExited(&handler, &mut token) }
        .ctx("đăng ký BrowserProcessExited")
}
