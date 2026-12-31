//! Hạ tầng lúc chạy (P1-10): nhật ký `tracing` ra file, chống ngủ máy.

use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Mutex;

use tos_model::ModelError;
use tracing::level_filters::LevelFilter;

use crate::agent_log::{log_filter, tos_level};

/// Ghi log `tracing` nối vào cuối file `path`: crate `tos-*` mức INFO (`debug`: DEBUG), crate khác WARN. Không đọc
/// `RUST_LOG` (CP-6, [`crate::agent_log::log_filter`]). Gọi một lần lúc khởi động `tos-cli`.
pub fn init_file_log(path: &Path, debug: bool) -> Result<(), ModelError> {
    // Một cấp (CP-7): `logs` của thư mục dữ liệu do `open_data_root` tạo trước; thư mục gói trên ổ rời do `export`.
    if let Some(dir) = path.parent() {
        crate::create_one(dir)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(crate::journal::io_at(path))?;
    let filter = log_filter(tos_level(debug), LevelFilter::WARN);
    tracing_subscriber::fmt()
        .with_writer(Mutex::new(file))
        .with_ansi(false)
        .with_env_filter(filter)
        .try_init()
        .map_err(|e| ModelError::Other(format!("không mở được nhật ký: {e}")))
}

/// Ghi log `tracing` ra màn hình (stderr): mức WARN (`debug`: crate `tos-*` mức DEBUG, crate khác vẫn WARN). Không đọc
/// `RUST_LOG`. Dùng trên máy cũ, nơi không được ghi gì lên ổ của máy (`scan`, `send`).
pub fn init_screen_log(debug: bool) -> Result<(), ModelError> {
    let tos = if debug {
        tos_level(true)
    } else {
        LevelFilter::WARN
    };
    let filter = log_filter(tos, LevelFilter::WARN);
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init()
        .map_err(|e| ModelError::Other(format!("không mở được nhật ký: {e}")))
}

/// Giữ máy không ngủ. tos-win: `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)`;
/// trạng thái này gắn với luồng gọi nên `block` và `release` phải chạy trên cùng một luồng.
pub trait SleepBlocker {
    fn block(&self) -> Result<(), ModelError>;
    fn release(&self);
}

/// Bật chống ngủ khi tạo, tự tắt khi rời phạm vi (kể cả khi lỗi giữa chừng).
pub struct AwakeGuard<'a>(&'a dyn SleepBlocker);

impl<'a> AwakeGuard<'a> {
    pub fn new(blocker: &'a dyn SleepBlocker) -> Result<Self, ModelError> {
        blocker.block()?;
        Ok(Self(blocker))
    }
}

impl Drop for AwakeGuard<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[derive(Default)]
    struct Count(Cell<i32>);

    impl SleepBlocker for Count {
        fn block(&self) -> Result<(), ModelError> {
            self.0.set(self.0.get() + 1);
            Ok(())
        }
        fn release(&self) {
            self.0.set(self.0.get() - 1);
        }
    }

    #[test]
    fn guard_releases_on_drop() {
        let c = Count::default();
        {
            let _g = AwakeGuard::new(&c).unwrap();
            assert_eq!(c.0.get(), 1);
        }
        assert_eq!(c.0.get(), 0);
    }

    /// Nhật ký `tos-cli` ra file (CP-6 mục 7): `RUST_LOG=trace` không có tác dụng; `--log-debug` chỉ nâng crate
    /// `tos-*` lên DEBUG, crate ngoài vẫn WARN. Chạy trong tiến trình con (subscriber toàn cục, biến môi trường).
    #[test]
    fn log_goes_to_file() {
        const CHILD: &str = "TOS_RUN_LOG_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            let debug = std::env::var("TOS_RUN_LOG_DEBUG").is_ok();
            init_file_log(Path::new(&path), debug).unwrap();
            tracing::info!(item = 3, "đã chép");
            tracing::debug!("DEBUG-tos");
            tracing::trace!("TRACE-tos");
            tracing::info!(target: "rustls", "INFO-ngoai");
            tracing::warn!(target: "rustls", "WARN-ngoai");
            return;
        }
        for debug in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("logs").join("tos.log");
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "run::tests::log_goes_to_file",
                "--test-threads=1",
            ])
            .env(CHILD, &path)
            .env("RUST_LOG", "trace");
            if debug {
                cmd.env("TOS_RUN_LOG_DEBUG", "1");
            }
            assert!(cmd.status().unwrap().success());
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                text.contains("đã chép") && text.contains("item=3") && text.contains("WARN-ngoai"),
                "{text}"
            );
            assert_eq!(text.contains("DEBUG-tos"), debug, "{text}");
            for no in ["TRACE-tos", "INFO-ngoai"] {
                assert!(!text.contains(no), "{no}: {text}");
            }
        }
    }
}
