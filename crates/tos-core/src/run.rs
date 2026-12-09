//! Hạ tầng lúc chạy (P1-10): nhật ký `tracing` ra file, chống ngủ máy.

use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Mutex;

use tos_model::ModelError;

/// Ghi log `tracing` (mức INFO trở lên, hoặc theo `RUST_LOG`) nối vào cuối file `path`.
/// Gọi một lần lúc khởi động `tos-cli`/`tos-agent`.
pub fn init_file_log(path: &Path) -> Result<(), ModelError> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(crate::journal::io_at(dir))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(crate::journal::io_at(path))?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_writer(Mutex::new(file))
        .with_ansi(false)
        .with_env_filter(filter)
        .try_init()
        .map_err(|e| ModelError::Other(format!("không mở được nhật ký: {e}")))
}

/// Ghi log `tracing` ra màn hình (stderr), mức WARN trở lên hoặc theo `RUST_LOG`. Dùng trên máy cũ,
/// nơi không được ghi gì lên ổ của máy (`scan`, `send`).
pub fn init_screen_log() -> Result<(), ModelError> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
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

    #[test]
    fn log_goes_to_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs").join("tos.log");
        init_file_log(&path).unwrap();
        tracing::info!(item = 3, "đã chép");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("đã chép") && text.contains("item=3"),
            "{text}"
        );
    }
}
