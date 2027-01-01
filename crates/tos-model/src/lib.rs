//! Kiểu dữ liệu chung (Manifest, Item, AppRecord, Plan, Report) và trait Collector/Applier/Journal —
//! hợp đồng giữa các crate. Làn M. Đổi gì ở đây phải qua ADR (xem `docs/adr/0001-hop-dong.md`).

use std::path::PathBuf;

mod apply;
mod apps;
mod manifest;
pub mod name;
mod narrow;
mod path;
mod plan;
mod redacted;
mod sddl;

pub use apply::*;
pub use manifest::*;
pub use narrow::{INSTALL_TREE_INCOMPLETE, INSTALL_TREE_REFUSED};
pub use path::*;
pub use plan::*;
pub use sddl::remap_sddl;

/// Câu cố định khi gốc dữ liệu `%ProgramData%\TransferOS` (hay mục con có sẵn) không đạt mẫu chỉ admin (CP-7, ADR 0018
/// mục 9). GUI hiện nguyên văn (mã IPC `data_dir_untrusted`); tos-cli thêm cách xử lý và mã thoát riêng.
pub const DATA_DIR_UNTRUSTED: &str = "Thư mục dữ liệu của Transfer OS có quyền không đúng. Nhờ IT xóa thư mục bằng \
     quyền quản trị rồi chạy lại.";

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("đường dẫn không hợp lệ: {0}")]
    InvalidPath(String),
    #[error("{0}")]
    Unmapped(String),
    #[error("gói không hợp lệ: {0}")]
    InvalidPackage(String),
    #[error("lỗi nhập/xuất: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
    /// `undo` không gỡ được vì thứ còn sống đang dùng các đường dẫn này (tuyệt đối, đã chuẩn hóa). Lõi không hoàn tác
    /// các bản ghi file cũ hơn nằm dưới `keep`, mọi bản ghi khác vẫn hoàn tác (ADR 0014 mục 2.4).
    #[error("{reason}")]
    UndoBlocked { reason: String, keep: Vec<PathBuf> },
    /// Gói tăng dần cần gói nền mà bên gọi không đưa, hoặc không tìm thấy `index.json`/`manifest.json` của gói nền
    /// (ADR 0016 mục 4). Làn C ánh xạ sang `ErrorCode::BaseMissing`. Nội dung: lý do cố định hoặc mã gói.
    #[error("thiếu gói nền: {0}")]
    BaseMissing(String),
    /// Gói nền có mà không đúng gói tăng dần tham chiếu (sai băm `index.json`/`manifest.json`, sai mã gói, hoặc
    /// gói nền lại là gói tăng dần). Ánh xạ sang `ErrorCode::BaseMismatch`.
    #[error("gói nền không khớp với gói tăng dần: {0}")]
    BaseMismatch(String),
    /// Gốc dữ liệu không đạt mẫu chỉ admin (CP-7, ADR 0018 mục 9). Agent ánh xạ sang `ErrorCode::DataDirUntrusted`,
    /// tos-cli sang `EXIT_DATA_DIR`. Câu cố định [`DATA_DIR_UNTRUSTED`], không đường dẫn.
    #[error("{}", DATA_DIR_UNTRUSTED)]
    DataDirUntrusted,
}

/// `u64` ghi dạng chuỗi thập phân trong JSON (số > 2^53 mất chính xác trong JavaScript).
pub mod u64_str {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
