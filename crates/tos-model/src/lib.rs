//! Kiểu dữ liệu chung (Manifest, Item, AppRecord, Plan, Report) và trait Collector/Applier/Journal —
//! hợp đồng giữa các crate. Làn M. Đổi gì ở đây phải qua ADR (xem `docs/adr/0001-hop-dong.md`).

use std::path::PathBuf;

mod apply;
mod apps;
mod manifest;
mod narrow;
mod path;
mod plan;
mod redacted;
mod sddl;

pub use apply::*;
pub use manifest::*;
pub use path::*;
pub use plan::*;
pub use sddl::remap_sddl;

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
