//! Đường truyền: NetTransport (TCP+TLS+mDNS) và FileTransport (ổ rời; thư mục đồng bộ OneDrive/Google
//! Drive qua [`cloud`]), tiếp tục khi đứt. Làn T.
//!
//! Hợp đồng (ADR 0001): đồng bộ, theo blob. Khối 64 MB đủ lớn để chi phí gọi không đáng kể;
//! NetTransport tự chạy tokio bên trong. Mọi tên blob phải qua `check_blob_name`.
//! Mỗi sink/source gắn với **một** `package_id` khi tạo; blob của gói khác không bao giờ được tính.

// Test được gọi `Command::new` (clippy.toml `disallowed-methods`); bản lib không cfg(test) vẫn bị `clippy --all-targets` kiểm.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

use std::io;

pub mod cloud;
pub mod file;
pub mod net;

pub use file::{FileSink, FileSource};
pub use net::{NetReceiver, NetSender, NetSink};

/// Blob lớn nhất nhận/đọc (index của gói rất lớn; khối 64 MB đã nén thì nhỏ hơn nhiều).
pub const MAX_BLOB: u64 = 1 << 30;

/// Lỗi riêng của đường truyền. Trait trả `io::Error`; lấy lại bằng
/// `e.get_ref().and_then(|e| e.downcast_ref::<Error>())`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("tên gói không hợp lệ: {0:?}")]
    BadPackageId(String),
    #[error("ổ đích không đủ chỗ trống: cần {need_mb} MB, còn {free_mb} MB")]
    NoSpace { need_mb: u64, free_mb: u64 },
    #[error("blob {0} sai băm")]
    HashMismatch(String),
    #[error("đã ghép đôi thất bại {0} lần; hãy kiểm tra đúng máy rồi bắt đầu lại")]
    PairingLimit(u32),
    #[error("máy bên kia không phải máy đã ghép đôi (chứng chỉ khác)")]
    PeerChanged,
    #[error("ghép đôi bị từ chối: {0}")]
    Rejected(String),
    #[error("hết thời gian chờ: {0}")]
    Timeout(&'static str),
    #[error("bên kia gửi sai giao thức: {0}")]
    Protocol(String),
    #[error("máy nhận báo lỗi: {0}")]
    Remote(String),
    /// Hủy bằng [`net::CancelHandle`] ở máy này.
    #[error("đã hủy ghép đôi")]
    Cancelled,
    /// Máy bên kia gửi thông điệp hủy ghép đôi (ADR 0009 mục 2).
    #[error("máy bên kia đã hủy ghép đôi ({0})")]
    PeerCancelled(String),
    /// Máy nhận không cho dùng gói nền này (`fetch`, `open` tăng dần; ADR 0016 mục 6).
    #[error("{0}")]
    BaseRefused(net::FetchRefusal),
    /// Máy nhận không dọn khối thừa của lần ghi trước (`prune`, ADR 0015 mục 7); kết nối đã đóng.
    #[error("máy nhận từ chối dọn khối cũ: {0}")]
    PruneRefused(net::PruneRefusal),
    /// Máy nhận không nhận gói mã này lúc này (`open`, ADR 0016 mục 5); kết nối đã đóng.
    #[error("{0}")]
    OpenRefused(net::OpenRefusal),
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        use io::ErrorKind as K;
        let kind = match e {
            Error::BadPackageId(_) => K::InvalidInput,
            Error::NoSpace { .. } => K::StorageFull,
            Error::HashMismatch(_) | Error::Protocol(_) => K::InvalidData,
            Error::PairingLimit(_)
            | Error::PeerChanged
            | Error::Rejected(_)
            | Error::PeerCancelled(_)
            | Error::BaseRefused(_)
            | Error::PruneRefused(_)
            | Error::OpenRefused(_) => K::PermissionDenied,
            Error::Cancelled => K::Interrupted,
            Error::Timeout(_) => K::TimedOut,
            Error::Remote(_) => K::Other,
        };
        io::Error::new(kind, e)
    }
}

/// Trait nằm ở `tos-package` để writer/reader dùng thẳng (ADR 0006); đường dẫn này vẫn dùng được.
pub use tos_package::{Completeness, PackageSink, PackageSource};

/// Byte gốc (trước nén) của blob, để tính tiến độ (ADR 0011 mục 2; trait `PackageSink` không mang
/// cỡ gốc): `tos_package::blob_raw_len` đọc header `TOSENC01` của khối mã hóa hoặc đầu khung zstd
/// của khối rõ (ADR 0015 mục 6), tối đa `CHUNK_SIZE`; `manifest.json`/`index.json`: 0.
pub(crate) fn raw_len_of(name: &str, data: &[u8]) -> u64 {
    tos_package::blob_raw_len(name, data)
}

/// Kiểm tên blob ở ranh giới tin cậy; mọi implementation gọi hàm này trước khi đụng đĩa.
pub fn check_blob_name(name: &str) -> io::Result<()> {
    if tos_package::is_valid_blob_name(name) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tên blob không hợp lệ: {name:?}"),
        ))
    }
}
