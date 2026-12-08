//! Luồng chuyển hồ sơ người dùng của `tos-cli` (Phase 1, P1-11). Làn C.
//!
//! - Máy cũ ([`source`]): quét hồ sơ → manifest → bản chụp VSS → đóng gói vào ổ rời
//!   ([`source::export`]) hoặc gửi qua mạng ([`source::send`]).
//! - Máy mới ([`target`]): đọc gói → kiểm tra trước, ánh xạ user → áp + journal → báo cáo
//!   ([`target::import`], [`target::receive`]); [`target::rollback`], [`target::accept`],
//!   [`target::report`].
//!
//! `main.rs` chỉ đọc tham số, kiểm quyền admin và đổi lỗi thành mã thoát.

pub mod source;
pub mod target;

use std::fmt;
use std::path::PathBuf;

use tos_core::TargetMachine;
use tos_model::UserProfile;

/// Mã thoát (ngoài 0 = xong, 1 = lỗi khác, 2 = sai tham số do clap trả).
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_NOT_ADMIN: i32 = 3;
/// Kiểm tra trước không đạt hoặc còn lần chuyển khác chưa xong: chưa thay đổi gì.
pub const EXIT_BLOCKED: i32 = 4;
/// Người dùng trả lời "n" (mã ghép đôi, xác nhận chép/hoàn tác).
pub const EXIT_DECLINED: i32 = 5;
/// Chép xong nhưng có mục lỗi (xem báo cáo).
pub const EXIT_PARTIAL: i32 = 6;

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

pub struct Env {
    /// `%ProgramData%\TransferOS`: `journal\`, `reports\<gói>\`, `incoming\`, `logs\`.
    pub data_dir: PathBuf,
    /// `None` = máy thật (luôn như vậy trong `tos-cli.exe`).
    pub test: Option<TestMachine>,
    pub ask: Ask,
}

/// Cấu hình thử cho test tích hợp không cần admin: hồ sơ nguồn/đích là thư mục tạm; bỏ VSS (trừ khi
/// `vss`), tường lửa, bật đặc quyền, tạo hồ sơ. **Không có trong bản phát hành**: `tos-cli.exe`
/// luôn dựng `Env` với `test: None`, không cờ hay biến môi trường nào bật được nó.
#[derive(Clone)]
pub struct TestMachine {
    pub source_users: Vec<UserProfile>,
    pub target: TargetMachine,
    pub vss: bool,
}

impl Env {
    /// Máy thật: dữ liệu của tos-cli trong `%ProgramData%\TransferOS`.
    pub fn real(ask: Ask) -> Self {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        Self {
            data_dir: PathBuf::from(base).join("TransferOS"),
            test: None,
            ask,
        }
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
}
