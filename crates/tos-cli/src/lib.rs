//! Luồng chuyển hồ sơ người dùng của `tos-cli` (Phase 1, P1-11). Làn C.
//!
//! - Máy cũ ([`source`]): quét hồ sơ → manifest → bản chụp VSS → đóng gói vào ổ rời
//!   ([`source::export`]) hoặc gửi qua mạng ([`source::send`]).
//! - Máy mới ([`target`]): đọc gói → kiểm tra trước, ánh xạ user → áp + journal → báo cáo
//!   ([`target::import`], [`target::receive`]); [`target::rollback`], [`target::accept`],
//!   [`target::report`].
//!
//! - IT ([`run`]): `tos-cli run --config <file.toml>` đọc [`config`] rồi gọi đúng một lệnh trên,
//!   chạy được không người (ADR 0017).
//!
//! Tệp chạy (`main.rs`, lệnh ở `cli.rs`) chỉ đọc tham số, kiểm quyền admin và đổi lỗi thành mã thoát.

// Chỉ có trên Windows: mọi lệnh dùng tos-win, mà tos-win chỉ khai cho đích Windows (Cargo.toml). Ngoài Windows crate
// rỗng, để workspace kiểm được trên Linux.
#![cfg(windows)]

pub mod config;
pub mod run;
pub mod secret;
pub mod settings;
pub mod source;
pub mod target;

use std::any::Any;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use tos_core::TargetMachine;
use tos_model::{Sid, UserProfile};

/// Mã thoát (ADR 0017 mục 7; 0 = xong).
pub const EXIT_ERROR: i32 = 1;
/// Sai tham số (clap cũng trả 2), file cấu hình sai, hoặc lựa chọn chưa hỗ trợ.
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_NOT_ADMIN: i32 = 3;
/// Kiểm tra trước không đạt hoặc còn lần chuyển khác chưa xong: chưa thay đổi gì.
pub const EXIT_BLOCKED: i32 = 4;
/// Người dùng trả lời "n" (mã ghép đôi, xác nhận chép/hoàn tác).
pub const EXIT_DECLINED: i32 = 5;
/// Chép xong nhưng có mục lỗi (xem báo cáo); máy cũ: gửi/đóng gói xong nhưng bỏ qua file đọc lỗi.
pub const EXIT_PARTIAL: i32 = 6;
/// Cần mật khẩu gói, sai mật khẩu, hoặc không đọc được file mật khẩu (dành cho P6-2c).
pub const EXIT_PASSWORD: i32 = 7;
/// Hết thời gian chờ (mạng; đồng bộ đám mây sau P6-3).
pub const EXIT_TIMEOUT: i32 = 8;
/// Gói hỏng hoặc không hợp lệ.
pub const EXIT_BAD_PACKAGE: i32 = 9;
/// Cần người trả lời nhưng đang chạy không người (`run --non-interactive`, `unattended = true`).
pub const EXIT_NEEDS_HUMAN: i32 = 10;
/// Thư mục dữ liệu `%ProgramData%\TransferOS` (hay một mục con có sẵn) không đạt mẫu chỉ admin hoặc là liên kết:
/// không ghi gì. IT xóa thư mục bằng quyền quản trị rồi chạy lại (CP-7, ADR 0018 mục 9).
pub const EXIT_DATA_DIR: i32 = 11;
/// Người dùng bấm Ctrl+C (quy ước 128 + SIGINT).
pub const EXIT_CANCELLED: i32 = 130;

/// Câu của [`EXIT_DATA_DIR`]: đường dẫn cố định, không đường dẫn của người dùng; nói đúng việc IT phải làm.
pub const DATA_DIR_UNTRUSTED_MSG: &str = "thư mục dữ liệu %ProgramData%\\TransferOS có quyền không đúng (không chỉ \
     quản trị viên, hoặc là liên kết). Nhờ IT xóa thư mục này bằng quyền quản trị (xem HUONG-DAN-IT mục 7, mã 11) \
     rồi chạy lại lệnh.";

/// Lỗi kèm mã thoát riêng; thông báo tiếng Việt cho người dùng.
#[derive(Debug)]
pub struct Fail {
    pub code: i32,
    pub msg: String,
    /// Dòng ghi nhật ký thay cho `msg` khi `msg` có đường dẫn hay giá trị không được vào log (vd. lỗi gói nền: chỉ mã
    /// gói và loại lỗi). `None` → nhật ký ghi `msg`.
    pub log: Option<String>,
}

impl Fail {
    /// Dòng nhật ký của lỗi `e`: `Fail::log` nếu có, không thì cả chuỗi lỗi.
    pub fn log_line(e: &anyhow::Error) -> String {
        e.downcast_ref::<Fail>()
            .and_then(|f| f.log.clone())
            .unwrap_or_else(|| format!("{e:#}"))
    }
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
        log: None,
    }
    .into()
}

/// Như [`fail`], nhật ký chỉ ghi `log` (xem [`Fail::log`]).
pub fn fail_logged(code: i32, msg: impl Into<String>, log: impl Into<String>) -> anyhow::Error {
    Fail {
        code,
        msg: msg.into(),
        log: Some(log.into()),
    }
    .into()
}

/// Mã thoát của một lỗi: `Fail` mang mã riêng; không có thì theo nguyên nhân trong chuỗi lỗi
/// (thư mục dữ liệu lệch mẫu chỉ admin → 11, hết giờ → 8, gói hỏng → 9); còn lại 1.
pub fn exit_code(e: &anyhow::Error) -> i32 {
    if let Some(f) = e.downcast_ref::<Fail>() {
        return f.code;
    }
    for cause in e.chain() {
        if let Some(t) = cause.downcast_ref::<tos_transport::Error>() {
            match t {
                tos_transport::Error::Timeout(_) => return EXIT_TIMEOUT,
                tos_transport::Error::HashMismatch(_) => return EXIT_BAD_PACKAGE,
                _ => {}
            }
        }
        match cause.downcast_ref::<tos_model::ModelError>() {
            Some(tos_model::ModelError::InvalidPackage(_)) => return EXIT_BAD_PACKAGE,
            Some(tos_model::ModelError::DataDirUntrusted) => return EXIT_DATA_DIR,
            _ => {}
        }
        match cause.downcast_ref::<tos_win::WinError>() {
            Some(tos_win::WinError::DataDirUntrusted) => return EXIT_DATA_DIR,
            Some(tos_win::WinError::NotElevated) => return EXIT_NOT_ADMIN,
            _ => {}
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::TimedOut
        {
            return EXIT_TIMEOUT;
        }
    }
    EXIT_ERROR
}

/// Câu hỏi có/không cho người dùng (mã ghép đôi, xác nhận). `true` = đồng ý.
pub type Ask = Box<dyn FnMut(&str) -> bool + Send>;

/// Nơi in cảnh báo cố định cho người dùng: máy thật in ra stderr, test thu lại để kiểm.
pub type Warn = Box<dyn FnMut(&str) + Send>;

/// Mở nhật ký: `Some(file)` = ghi vào file, `None` = chỉ ra màn hình (máy cũ chỉ được đọc).
pub type OpenLog = Box<dyn FnMut(Option<&Path>) + Send>;

/// Cảnh báo khi gói **không mã hóa** (`export`/`send --no-encrypt`, gói rõ nhận qua mạng; ADR 0008 mục 5, ADR 0015
/// mục 7 (b)): luôn hiện, không dò nội dung gói, không chặn chuyển.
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
    /// Nguồn mật khẩu gói và lựa chọn mã hóa (P6-2c).
    pub secrets: secret::Secrets,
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
    /// User đích đang đăng nhập (máy thật: hive đã nạp ở `HKEY_USERS\<SID>`).
    pub signed_in: Vec<Sid>,
    /// Mở gốc dữ liệu bằng `tos_win::data_root` thật (CP-7). `false`: bản giả `plain_data_root`, vì test dựng sẵn
    /// từng phần thư mục dữ liệu bằng std fs (ACL kế thừa), bản thật sẽ từ chối.
    pub real_data_root: bool,
}

impl Env {
    /// Máy thật: dữ liệu của tos-cli trong `<ProgramData>\TransferOS`, `ProgramData` lấy từ known folder, không từ
    /// biến môi trường (CP-7); không có tham số nào đổi được thư mục này. `log_debug`: `--log-debug` (crate `tos-*`
    /// mức DEBUG; mức không bao giờ lấy từ `RUST_LOG`).
    pub fn real(ask: Ask, log_debug: bool) -> anyhow::Result<Self> {
        Ok(Self {
            data_dir: tos_win::data_root::default_data_dir()?,
            test: None,
            ask,
            warn: Box::new(|m| eprintln!("{m}")),
            log: Box::new(move |file| {
                let r = match file {
                    Some(f) => tos_core::init_file_log(f, log_debug),
                    None => tos_core::init_screen_log(log_debug),
                };
                if let Err(e) = r {
                    eprintln!("Cảnh báo: {e}");
                }
                tracing::info!(version = env!("CARGO_PKG_VERSION"), "tos-cli start");
            }),
            secrets: secret::Secrets::keyboard(),
        })
    }

    /// Lần ghi đầu của máy mới: mở/tạo gốc dữ liệu và sáu mục con chỉ admin (CP-7, ADR 0018 mục 9; test chạy không
    /// admin thì theo chính sách của `WinFs::protect_dir`), rồi mở nhật ký `logs\tos.log`. Gốc lệch mẫu hay là liên
    /// kết → [`EXIT_DATA_DIR`], không ghi gì, kể cả nhật ký.
    fn enter_data_dir(&mut self) -> anyhow::Result<()> {
        if self.test.as_ref().is_some_and(|t| !t.real_data_root) {
            tos_core::plain_data_root(&self.data_dir)?;
        } else {
            match tos_win::data_root::open_data_root(&self.data_dir) {
                Ok(()) => {}
                Err(tos_win::WinError::DataDirUntrusted) => {
                    return Err(fail(EXIT_DATA_DIR, DATA_DIR_UNTRUSTED_MSG));
                }
                Err(e) => return Err(anyhow::Error::new(e).context("mở thư mục dữ liệu")),
            }
        }
        let f = self.data_dir.join("logs").join("tos.log");
        (self.log)(Some(&f));
        Ok(())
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

/// Mã gói: 16 byte từ nguồn ngẫu nhiên của hệ điều hành, 32 ký tự hex thường (ADR 0015 mục 2).
/// Mã gói nằm trong dữ liệu xác thực của gói mã hóa nên phải không đoán trước được.
fn new_package_id() -> anyhow::Result<String> {
    let mut b = [0u8; 16];
    // Không lùi về nguồn yếu hơn (ADR 0017 mục 8).
    getrandom::fill(&mut b).map_err(|_| {
        fail(
            EXIT_ERROR,
            "không lấy được số ngẫu nhiên của hệ điều hành để tạo mã gói",
        )
    })?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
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
        let (a, b) = (new_package_id().unwrap(), new_package_id().unwrap());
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

    /// ADR 0017 mục 7: mã thoát theo nguyên nhân trong chuỗi lỗi; `Fail` thắng.
    #[test]
    fn exit_codes_follow_cause() {
        use anyhow::Context;
        let timeout: anyhow::Result<()> = Err(tos_transport::Error::Timeout("bắt tay").into());
        assert_eq!(
            exit_code(&timeout.context("gửi gói").unwrap_err()),
            EXIT_TIMEOUT
        );
        let io: anyhow::Result<()> = Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
        assert_eq!(exit_code(&io.context("nối lại").unwrap_err()), EXIT_TIMEOUT);
        let bad: anyhow::Result<()> =
            Err(tos_model::ModelError::InvalidPackage("thiếu khối".into()).into());
        assert_eq!(
            exit_code(&bad.context("đọc gói").unwrap_err()),
            EXIT_BAD_PACKAGE
        );
        let hash = anyhow::Error::from(tos_transport::Error::HashMismatch("chunks/1".into()));
        assert_eq!(exit_code(&hash), EXIT_BAD_PACKAGE);
        let other = anyhow::anyhow!("lỗi khác");
        assert_eq!(exit_code(&other), EXIT_ERROR);
        let other_io = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(exit_code(&other_io), EXIT_ERROR);
        let wrapped = fail(EXIT_BLOCKED, "chặn").context(tos_transport::Error::Timeout("x"));
        assert_eq!(exit_code(&wrapped), EXIT_BLOCKED, "Fail trong chuỗi thắng");
        assert_eq!(
            [
                EXIT_USAGE,
                EXIT_PASSWORD,
                EXIT_TIMEOUT,
                EXIT_BAD_PACKAGE,
                EXIT_NEEDS_HUMAN,
                EXIT_DATA_DIR
            ],
            [2, 7, 8, 9, 10, 11]
        );
        for e in [
            anyhow::Error::new(tos_model::ModelError::DataDirUntrusted).context("mở journal"),
            anyhow::Error::new(tos_win::WinError::DataDirUntrusted).context("mở nhật ký"),
        ] {
            assert_eq!(exit_code(&e), EXIT_DATA_DIR, "{e:#}");
        }
        let e = anyhow::Error::new(tos_win::WinError::NotElevated).context("mở thư mục dữ liệu");
        assert_eq!(exit_code(&e), EXIT_NOT_ADMIN, "{e:#}");
        assert!(DATA_DIR_UNTRUSTED_MSG.contains(r"%ProgramData%\TransferOS"));
        assert!(DATA_DIR_UNTRUSTED_MSG.contains("Nhờ IT xóa thư mục này bằng quyền quản trị"));
        assert!(
            !DATA_DIR_UNTRUSTED_MSG.contains("  "),
            "một dấu cách giữa các từ"
        );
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
