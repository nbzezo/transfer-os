//! Gói nền của lần xuất tăng dần ra ổ rời (hợp đồng P6-3 (a2) mục 2, ADR 0016 mục 4, 6): một chỗ kiểm cho cả
//! `tos-cli export --base <thư mục>` và agent `ExportTo { base_dir }`. Không ghi gì vào thư mục gói nền.
//!
//! Thứ tự: tên thư mục là mã gói → không liên kết (thư mục và thư mục cha) → có `manifest.json` → `index.json` đúng
//! mã đó (trước Argon2) → mở bằng `BaseInput` thật (mã hóa của gói mới theo gói nền thật, không theo
//! `tos_package::encryption`) → khối nền **có mặt và đúng cỡ** theo index nền. Kiểm khối không phải kiểm toàn vẹn: máy
//! mới băm lại mọi khối mượn trước khi áp (ADR 0016 mục 4); kiểm liên kết chỉ là kiểm lúc mở, toàn vẹn dựa vào băm
//! `BaseRef` trong gói mới, không dựa vào đường dẫn.

use std::fmt;
use std::path::{Path, PathBuf};

use tos_package::{
    BaseInput, INDEX, MANIFEST, PackageIndex, PackageSource, Password, UnlockError, chunk_name,
};
use tos_transport::file::{FileSource, check_package_id};

use crate::received::is_link;

/// Vì sao không dùng được gói nền. Câu không chứa mật khẩu; CLI và agent ánh xạ sang mã thoát / `ErrorCode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportBaseError {
    /// Tên thư mục không phải mã gói, hay thư mục (hoặc thư mục cha) là liên kết. CLI mã 2, agent `BadRequest`.
    BadDir(String),
    /// Gói nền và lần xuất này không cùng có hay cùng không mã hóa. CLI mã 2, agent `BadRequest`.
    Mixed(String),
    /// Gói nền mã hóa, lần xuất không có mật khẩu. CLI mã 7, agent `PasswordRequired`.
    PasswordRequired(String),
    /// Mật khẩu của lần xuất không mở được gói nền (hoặc thông tin khóa của gói nền hỏng). CLI mã 7, agent
    /// `WrongPassword`.
    WrongPassword(String),
    /// Không có gói nền xuất xong ở đó, hay thiếu/sai cỡ khối nền. CLI mã 9, agent `BaseMissing`.
    Missing(String),
    /// Gói nền hỏng, là gói tăng dần, hay mã trong gói khác tên thư mục. CLI mã 9, agent `BaseMismatch`.
    Bad(String),
}

impl ExportBaseError {
    /// Loại lỗi, không đường dẫn hay giá trị: để ghi nhật ký (câu đầy đủ chỉ cho lời đáp IPC và màn hình CLI).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::BadDir(_) => "bad_dir",
            Self::Mixed(_) => "mixed_encryption",
            Self::PasswordRequired(_) => "password_required",
            Self::WrongPassword(_) => "wrong_password",
            Self::Missing(_) => "missing",
            Self::Bad(_) => "bad_package",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::BadDir(m)
            | Self::Mixed(m)
            | Self::PasswordRequired(m)
            | Self::WrongPassword(m)
            | Self::Missing(m)
            | Self::Bad(m) => m,
        }
    }
}

impl fmt::Display for ExportBaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ExportBaseError {}

/// Mã gói nền (viết thường) theo tên thư mục `base_dir`, và thư mục cha (nơi tìm gói theo mã). Chỉ kiểm tên, không
/// đọc gì.
pub fn export_base_id(base_dir: &Path) -> Result<(String, PathBuf), ExportBaseError> {
    let abs = std::path::absolute(base_dir).map_err(|e| {
        ExportBaseError::BadDir(format!("đường dẫn gói nền {}: {e}", base_dir.display()))
    })?;
    let bad_name = || {
        ExportBaseError::BadDir(format!(
            "{} không phải thư mục gói: tên thư mục gói nền phải là mã gói (như lúc xuất); không đổi tên thư mục gói",
            base_dir.display()
        ))
    };
    let id = abs
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| check_package_id(n).is_ok())
        .ok_or_else(bad_name)?
        .to_ascii_lowercase();
    let parent = abs.parent().ok_or_else(bad_name)?.to_path_buf();
    Ok((id, parent))
}

/// Mở gói nền ở `base_dir` cho lần xuất tăng dần, mật khẩu `password` là mật khẩu của **lần xuất này** (`None` = gói
/// mới không mã hóa). Trả mã gói nền (viết thường) và `BaseInput` để ghi bằng `source::pack(.., Some(&base))`.
/// Đọc `index.json`, `manifest.json` và siêu dữ liệu khối; Argon2 một lần nếu gói nền mã hóa.
pub fn open_export_base(
    base_dir: &Path,
    password: Option<&Password>,
) -> Result<(String, BaseInput), ExportBaseError> {
    let (id, parent) = export_base_id(base_dir)?;
    let dir = parent.join(&id);
    for d in [parent.as_path(), dir.as_path()] {
        if is_link(d).unwrap_or(false) {
            return Err(ExportBaseError::BadDir(format!(
                "{} là liên kết; chọn thư mục thật",
                d.display()
            )));
        }
    }
    let missing = |why: String| ExportBaseError::Missing(format!("gói nền {id}: {why}"));
    let bad = |why: String| ExportBaseError::Bad(format!("gói nền {id}: {why}"));
    if !dir.join(MANIFEST).is_file() {
        return Err(missing(format!(
            "không thấy gói đã xuất xong trong {} (thiếu {MANIFEST})",
            parent.display()
        )));
    }
    let mut src = FileSource::open(&parent, &id).map_err(|e| missing(e.to_string()))?;
    // Mã trong index trước Argon2: thư mục đổi tên không tốn một lần suy khóa.
    let index: PackageIndex = src
        .get(INDEX)
        .map_err(|e| missing(format!("không đọc được {INDEX} ({:?})", e.kind())))
        // Chỉ loại lỗi và vị trí: câu lỗi của serde có thể chép lại giá trị trong file (AGENTS.md).
        .and_then(|b| {
            serde_json::from_slice(&b).map_err(|e| {
                bad(format!(
                    "{INDEX} hỏng ({:?}, dòng {}, cột {})",
                    e.classify(),
                    e.line(),
                    e.column()
                ))
            })
        })?;
    if !index.package_id.eq_ignore_ascii_case(&id) {
        return Err(bad(other_package(&index.package_id)));
    }
    let base = match password {
        Some(pw) => BaseInput::open_encrypted(&mut src, pw).map_err(|e| match e {
            UnlockError::NotEncrypted => ExportBaseError::Mixed(format!(
                "gói nền {id} không mã hóa, lần xuất này có mã hóa: gói tăng dần và gói nền phải cùng có hay cùng \
                 không mã hóa"
            )),
            UnlockError::WrongPassword => ExportBaseError::WrongPassword(format!(
                "mật khẩu này không mở được gói nền {id} (mật khẩu khác, hoặc thông tin khóa của gói nền hỏng): \
                 gói tăng dần dùng đúng mật khẩu của gói nền"
            )),
            e => from_package(&id, e),
        })?,
        None => BaseInput::open(&mut src).map_err(|e| {
            let encrypted = matches!(
                tos_package::encryption(&mut src),
                Ok(tos_package::Encryption::Encrypted { .. })
            );
            if encrypted {
                ExportBaseError::PasswordRequired(format!(
                    "gói nền {id} đã mã hóa: lần xuất tăng dần cần đúng mật khẩu của gói nền"
                ))
            } else {
                from_package(&id, e.into())
            }
        })?,
    };
    if !base.package_id().eq_ignore_ascii_case(&id) {
        return Err(bad(other_package(base.package_id())));
    }
    for c in &base.index().chunks {
        let ok = std::fs::symlink_metadata(dir.join(chunk_name(c.n)))
            .is_ok_and(|m| m.is_file() && m.len() == c.stored_size);
        if !ok {
            return Err(missing(format!(
                "thiếu hoặc sai cỡ khối {}; chép lại đủ thư mục gói nền",
                c.n
            )));
        }
    }
    Ok((id, base))
}

/// Mã gói đọc từ file chỉ được in khi là một mã gói hợp lệ; khác thì câu cố định (không chép giá trị trong file).
fn other_package(found: &str) -> String {
    let which = if check_package_id(found).is_ok() {
        format!("gói {found}")
    } else {
        "gói khác".to_owned()
    };
    format!("thư mục mang tên mã này nhưng chứa {which}; không đổi tên thư mục gói")
}

/// Lỗi của tos-package khi mở gói nền → câu **cố định** theo loại: câu gốc có thể chép giá trị trong `index.json` /
/// `manifest.json` (tên luồng, đường dẫn mục, …), nên không chuyển tiếp. Lỗi nhập/xuất chỉ giữ loại lỗi.
fn from_package(id: &str, e: UnlockError) -> ExportBaseError {
    let why = match e {
        UnlockError::Io(e) => {
            return ExportBaseError::Missing(format!(
                "gói nền {id}: không đọc được ({:?}); chép lại đủ thư mục gói nền",
                e.kind()
            ));
        }
        UnlockError::BaseMissing(_) => {
            return ExportBaseError::Missing(format!(
                "gói nền {id}: thiếu {INDEX} hoặc {MANIFEST}; chép lại đủ thư mục gói nền"
            ));
        }
        UnlockError::BaseMismatch(_) => {
            "là gói tăng dần (gói nền chỉ một tầng) hoặc không khớp; chọn bản gửi trước hay gói đầy đủ"
        }
        UnlockError::Corrupt(_) | UnlockError::BaseWrongPassword(_) => {
            "gói hỏng (index.json, manifest.json hoặc thông tin khóa không hợp lệ)"
        }
        UnlockError::NotEncrypted | UnlockError::WrongPassword => "không mở được",
    };
    ExportBaseError::Bad(format!("gói nền {id}: {why}"))
}
