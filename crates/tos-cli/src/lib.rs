//! Luồng chuyển hồ sơ người dùng của `tos-cli` (Phase 1, P1-11). Làn C.
//!
//! - Máy cũ ([`source`]): quét hồ sơ → manifest → bản chụp VSS → đóng gói vào ổ rời
//!   ([`source::export`]) hoặc gửi qua mạng ([`source::send`]).
//! - Máy mới ([`target`]): đọc gói → kiểm tra trước, ánh xạ user → áp + journal → báo cáo
//!   ([`target::import`], [`target::receive`]); [`target::rollback`], [`target::accept`],
//!   [`target::report`].
//!
//! `main.rs` chỉ đọc tham số, kiểm quyền admin và đổi lỗi thành mã thoát.

pub mod settings;
pub mod source;
pub mod target;

use std::any::Any;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use tos_core::TargetMachine;
use tos_model::UserProfile;

/// Mã thoát (ngoài 0 = xong, 1 = lỗi khác, 2 = sai tham số do clap trả).
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_NOT_ADMIN: i32 = 3;
/// Kiểm tra trước không đạt hoặc còn lần chuyển khác chưa xong: chưa thay đổi gì.
pub const EXIT_BLOCKED: i32 = 4;
/// Người dùng trả lời "n" (mã ghép đôi, xác nhận chép/hoàn tác).
pub const EXIT_DECLINED: i32 = 5;
/// Chép xong nhưng có mục lỗi (xem báo cáo); máy cũ: gửi/đóng gói xong nhưng bỏ qua file đọc lỗi.
pub const EXIT_PARTIAL: i32 = 6;
/// Người dùng bấm Ctrl+C (quy ước 128 + SIGINT).
pub const EXIT_CANCELLED: i32 = 130;

/// Lỗi kèm mã thoát riêng; thông báo tiếng Việt cho người dùng.
#[derive(Debug)]
pub struct Fail {
    pub code: i32,
    pub msg: String,
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Fail {}

pub fn fail(code: i32, msg: impl Into<String>) -> anyhow::Error {
    Fail {
        code,
        msg: msg.into(),
    }
    .into()
}

/// Mã thoát của một lỗi: `Fail` mang mã riêng, lỗi khác là 1.
pub fn exit_code(e: &anyhow::Error) -> i32 {
    e.downcast_ref::<Fail>().map_or(EXIT_ERROR, |f| f.code)
}

/// Câu hỏi có/không cho người dùng (mã ghép đôi, xác nhận). `true` = đồng ý.
pub type Ask = Box<dyn FnMut(&str) -> bool + Send>;

/// Nơi in cảnh báo cố định cho người dùng: máy thật in ra stderr, test thu lại để kiểm.
pub type Warn = Box<dyn FnMut(&str) + Send>;

/// Mở nhật ký: `Some(file)` = ghi vào file, `None` = chỉ ra màn hình (máy cũ chỉ được đọc).
pub type OpenLog = Box<dyn FnMut(Option<&Path>) + Send>;

/// Cảnh báo khi ghi gói xuống đĩa (`export` ra ổ rời, `receive` vào `incoming\`), cho tới khi gói
/// được mã hóa (P6-2). ADR 0008 mục 5: luôn hiện, không dò nội dung gói, không chặn chuyển.
pub const PACKAGE_UNENCRYPTED_WARNING: &str = "Cảnh báo: gói chuyển máy CHƯA được mã hóa và có thể \
     chứa mật khẩu Wi-Fi, token đăng nhập. Hãy giữ ổ đĩa và thư mục chứa gói cẩn thận, và xóa gói \
     sau khi chuyển xong.";

pub struct Env {
    /// `%ProgramData%\TransferOS`: `journal\`, `reports\<gói>\`, `incoming\`, `logs\`.
    pub data_dir: PathBuf,
    /// `None` = máy thật (luôn như vậy trong `tos-cli.exe`).
    pub test: Option<TestMachine>,
    pub ask: Ask,
    /// Cảnh báo cố định ([`PACKAGE_UNENCRYPTED_WARNING`]); máy thật: `eprintln!`.
    pub warn: Warn,
    /// Mỗi lệnh gọi đúng một lần. Máy thật: `tracing` ra file hoặc stderr.
    pub log: OpenLog,
}

/// Cấu hình thử cho test tích hợp không cần admin: hồ sơ nguồn/đích là thư mục tạm; bỏ VSS (trừ khi
/// `vss`), tường lửa, bật đặc quyền, tạo hồ sơ. **Không có trong bản phát hành**: `tos-cli.exe`
/// luôn dựng `Env` với `test: None`, không cờ hay biến môi trường nào bật được nó.
#[derive(Clone)]
pub struct TestMachine {
    pub source_users: Vec<UserProfile>,
    pub target: TargetMachine,
    pub vss: bool,
    /// Giả lập mất điện/Ctrl+C khi áp: dừng (lỗi) ngay trước mục thứ `n` (đếm từ 0).
    pub stop_after: Option<usize>,
    /// Collector cài đặt chạy trên máy cũ (máy thật: Wi-Fi, biến môi trường, cấu hình lập trình).
    pub collectors: Vec<settings::SharedCollector>,
    /// Applier cài đặt trên máy mới (ngoài `FileApplier`).
    pub appliers: Vec<settings::SharedApplier>,
    /// Thư mục đồng bộ đám mây của user máy cũ (máy thật: dò từ registry và file cấu hình).
    pub cloud: Vec<tos_win::settings::cloud::CloudFolder>,
}

impl Env {
    /// Máy thật: dữ liệu của tos-cli trong `%ProgramData%\TransferOS`.
    pub fn real(ask: Ask) -> Self {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        Self {
            data_dir: PathBuf::from(base).join("TransferOS"),
            test: None,
            ask,
            warn: Box::new(|m| eprintln!("{m}")),
            log: Box::new(|file| {
                let r = match file {
                    Some(f) => tos_core::init_file_log(f),
                    None => tos_core::init_screen_log(),
                };
                if let Err(e) = r {
                    eprintln!("Cảnh báo: {e}");
                }
                tracing::info!(version = env!("CARGO_PKG_VERSION"), "tos-cli start");
            }),
        }
    }

    /// Nhật ký của máy mới: `logs\tos.log` trong thư mục dữ liệu.
    fn log_to_data_dir(&mut self) {
        let f = self.data_dir.join("logs").join("tos.log");
        (self.log)(Some(&f));
    }

    pub fn journal_dir(&self) -> PathBuf {
        self.data_dir.join("journal")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }

    /// Gói nhận qua mạng nằm ở đây (`incoming\<package_id>\`).
    pub fn incoming_dir(&self) -> PathBuf {
        self.data_dir.join("incoming")
    }

    fn ask(&mut self, question: &str) -> bool {
        (self.ask)(question)
    }

    /// In cảnh báo gói chưa mã hóa, ngay trước khi bắt đầu ghi gói xuống đĩa.
    fn warn_unencrypted_package(&mut self) {
        (self.warn)(PACKAGE_UNENCRYPTED_WARNING)
    }
}

/// Việc phải làm nếu người dùng bấm Ctrl+C (gỡ luật tường lửa tạm...). Ctrl+C kết thúc tiến trình
/// mà không chạy `Drop`, nên handler Ctrl+C gọi [`cancel_cleanup`] trước khi thoát.
static ON_CANCEL: Mutex<Vec<(u64, Box<dyn Any + Send>)>> = Mutex::new(Vec::new());
static NEXT_CANCEL: AtomicU64 = AtomicU64::new(0);

/// Giữ `value` tới khi guard bị drop (bình thường) hoặc tới khi [`cancel_cleanup`] chạy (Ctrl+C);
/// cả hai cách đều drop `value` đúng một lần.
pub struct CancelGuard(u64);

pub fn drop_on_cancel<T: Send + 'static>(value: T) -> CancelGuard {
    let id = NEXT_CANCEL.fetch_add(1, Ordering::Relaxed);
    lock_cancel().push((id, Box::new(value)));
    CancelGuard(id)
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let mut list = lock_cancel();
        let taken = list
            .iter()
            .position(|(id, _)| *id == self.0)
            .map(|i| list.remove(i));
        drop(list); // drop giá trị ngoài khóa
        drop(taken);
    }
}

/// Drop mọi giá trị đang giữ bằng [`drop_on_cancel`]. Handler Ctrl+C gọi rồi thoát.
pub fn cancel_cleanup() {
    let all = std::mem::take(&mut *lock_cancel());
    drop(all);
}

fn lock_cancel() -> std::sync::MutexGuard<'static, Vec<(u64, Box<dyn Any + Send>)>> {
    ON_CANCEL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Tên tài khoản không kèm máy/domain: `MAY\an` → `an`.
pub fn short_name(account: &str) -> &str {
    account.rsplit('\\').next().unwrap_or(account)
}

/// `an` khớp `MAY\an`; có `\` ở cả hai thì so nguyên (không phân biệt hoa thường).
pub fn same_name(a: &str, b: &str) -> bool {
    if a.contains('\\') && b.contains('\\') {
        a.eq_ignore_ascii_case(b)
    } else {
        short_name(a).to_lowercase() == short_name(b).to_lowercase()
    }
}

/// Đọc câu trả lời y/n từ bàn phím; hết dữ liệu vào (EOF) = không.
pub fn ask_stdin(question: &str) -> bool {
    use std::io::Write;
    loop {
        print!("{question} (y/n): ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        match line.trim().to_lowercase().as_str() {
            "y" | "yes" | "c" | "có" => return true,
            "n" | "no" | "k" | "không" => return false,
            _ => println!("Gõ y (đồng ý) hoặc n (không)."),
        }
    }
}

/// Mã gói ngẫu nhiên 32 ký tự hex (không phải bí mật; chỉ cần không trùng).
fn new_package_id() -> String {
    use std::hash::{BuildHasher, RandomState};
    let a = RandomState::new().hash_one(std::time::SystemTime::now());
    let b = RandomState::new().hash_one(std::process::id());
    format!("{a:016x}{b:016x}")
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_ids() {
        assert!(same_name("an", r"MAY\An"));
        assert!(same_name(r"may\an", r"MAY\AN"));
        assert!(!same_name(r"A\an", r"B\an"));
        assert!(!same_name("an", "anh"));
        let (a, b) = (new_package_id(), new_package_id());
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        tos_transport::file::check_package_id(&a).unwrap();
    }

    /// Ctrl+C: giá trị giữ bằng `drop_on_cancel` bị drop đúng một lần, kể cả khi guard drop sau đó.
    #[test]
    fn cancel_drops_held_values_once() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;
        struct Rule(Arc<AtomicUsize>);
        impl Drop for Rule {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (a, b) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let normal = drop_on_cancel(Rule(a.clone()));
        drop(normal);
        assert_eq!(a.load(Ordering::SeqCst), 1, "drop bình thường gỡ luật");
        let held = drop_on_cancel(Rule(b.clone()));
        cancel_cleanup(); // như handler Ctrl+C
        assert_eq!(b.load(Ordering::SeqCst), 1, "Ctrl+C gỡ luật");
        drop(held);
        assert_eq!(b.load(Ordering::SeqCst), 1, "không gỡ lần hai");
    }

    /// ADR 0008 mục 5: nội dung cảnh báo gói chưa mã hóa.
    #[test]
    fn package_warning_text() {
        let w = PACKAGE_UNENCRYPTED_WARNING;
        for part in [
            "CHƯA được mã hóa",
            "mật khẩu Wi-Fi",
            "token",
            "cẩn thận",
            "xóa gói",
        ] {
            assert!(w.contains(part), "thiếu \"{part}\": {w}");
        }
    }
}
