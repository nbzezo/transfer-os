//! Nối runner thật của `tos-win` (P6-3 I-2) vào [`WingetRunner`] và [`ManifestFetch`] của [`crate::install`].
//!
//! Nằm ở `tos-apps` (không ở `tos-win`) vì `tos-apps` phụ thuộc `tos-win`, không ngược lại: `tos-win` chỉ có kiểu
//! riêng ([`tos_win::winget::Ran`]), lớp này đổi sang [`RunEnd`] và dựng đối số `download`. Như `scan::WinExportFiles`.

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tos_model::UninstallEntry;
use tos_win::winget::{self as win, DownloadDir, Ran, Winget};

use crate::install::{
    CodeGroup, CommandScope, ManifestFetch, RUN_TIMEOUT, RunEnd, WingetCommand, WingetRunner,
    code_group, download_args,
};

/// Phiên bản App Installer tối thiểu: 1.21 đi kèm winget 1.6 (`--scope` cho `list`/`uninstall`, ADR 0013 mục 4.3).
pub const MIN_APP_INSTALLER: win::PackageVersion = [1, 21, 0, 0];

/// Bước kiểm cờ hủy khi chờ trước lần thử lại.
const WAIT_STEP: Duration = Duration::from_millis(200);

/// Đổi kết thúc của `tos-win` sang [`RunEnd`].
pub fn run_end(r: Ran) -> RunEnd {
    match r {
        Ran::Exited(c) => RunEnd::Exited(c),
        Ran::TimedOut => RunEnd::TimedOut,
        Ran::NotStarted => RunEnd::NotStarted,
        Ran::Lost => RunEnd::Lost,
    }
}

/// Runner thật trong tiến trình hiện tại: agent (app `Machine`, có [`DownloadDir`]) hay GUI (app `User`, không tải
/// manifest). `cancel` bật ⇒ lệnh đang chạy dừng như quá hạn, chờ thử lại kết thúc sớm.
pub struct WinRunner<'a> {
    winget: Winget,
    download: Option<&'a DownloadDir>,
    cancel: &'a AtomicBool,
}

impl<'a> WinRunner<'a> {
    /// Phân giải `winget.exe` (App Installer ≥ [`MIN_APP_INSTALLER`]); `None` = không dùng được winget trong ngữ cảnh
    /// này. `download`: chỉ agent.
    pub fn resolve(download: Option<&'a DownloadDir>, cancel: &'a AtomicBool) -> Option<Self> {
        Some(Self {
            winget: Winget::resolve(MIN_APP_INSTALLER)?,
            download,
            cancel,
        })
    }
}

impl WingetRunner for WinRunner<'_> {
    fn run(&mut self, args: &[OsString], timeout: Duration) -> RunEnd {
        run_end(self.winget.run(args, timeout, self.cancel))
    }

    fn uninstall_entries(&mut self, scope: CommandScope) -> Option<Vec<UninstallEntry>> {
        win::uninstall_entries(scope == CommandScope::Machine)
    }

    fn wait(&mut self, d: Duration) {
        let until = Instant::now() + d;
        while !self.cancel.load(Ordering::Relaxed) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(WAIT_STEP));
        }
    }

    fn wait_installer_idle(&mut self, max: Duration) {
        win::wait_msi_idle(max, self.cancel);
    }
}

impl ManifestFetch for WinRunner<'_> {
    fn manifest(&mut self, id: &str, version: &str) -> Option<Vec<u8>> {
        let run = self.download?.new_run().ok()?;
        let args = download_args(id, version, run.path()).ok()?;
        let end = self.winget.run(&args, RUN_TIMEOUT, self.cancel);
        let ok = matches!(end, Ran::Exited(c) if code_group(WingetCommand::Download, c) == CodeGroup::Success);
        if !ok {
            return None;
        }
        // Đọc rồi bỏ `run` ⇒ xóa thư mục con.
        run.single_yaml()
    }
}
