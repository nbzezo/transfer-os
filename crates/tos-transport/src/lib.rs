//! Đường truyền: NetTransport (TCP+TLS+mDNS) và FileTransport (ổ rời), tiếp tục khi đứt. Làn T.
//!
//! Hợp đồng (ADR 0001): đồng bộ, theo blob. Khối 64 MB đủ lớn để chi phí gọi không đáng kể;
//! NetTransport tự chạy tokio bên trong. Mọi tên blob phải qua `check_blob_name`.
//! Mỗi sink/source gắn với **một** `package_id` khi tạo; blob của gói khác không bao giờ được tính.

use std::io;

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
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        use io::ErrorKind as K;
        let kind = match e {
            Error::BadPackageId(_) => K::InvalidInput,
            Error::NoSpace { .. } => K::StorageFull,
            Error::HashMismatch(_) | Error::Protocol(_) => K::InvalidData,
            Error::PairingLimit(_) | Error::PeerChanged | Error::Rejected(_) => K::PermissionDenied,
            Error::Timeout(_) => K::TimedOut,
            Error::Remote(_) => K::Other,
        };
        io::Error::new(kind, e)
    }
}

/// Phía gửi ghi blob vào đây (thư mục trên ổ rời, hoặc kết nối mạng tới máy đích).
pub trait PackageSink {
    /// Chỉ trả `Ok` khi bên nhận đã kiểm blake3 và đã flush blob xuống đĩa.
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()>;
    /// Bên nhận đã có blob này **với đúng băm** `blake3` (hex) → bỏ qua khi gửi lại.
    /// Cùng tên mà khác băm (lần đóng gói trước) = chưa có.
    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool>;
    /// Báo đã gửi đủ.
    fn finish(&mut self) -> io::Result<()>;
}

/// Phía nhận/áp đọc blob từ đây.
pub trait PackageSource {
    fn list(&mut self) -> io::Result<Vec<String>>;
    /// Bên gọi tự kiểm băm theo index trước khi giải nén.
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>>;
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
