//! Đường truyền: NetTransport (TCP+TLS+mDNS) và FileTransport (ổ rời), tiếp tục khi đứt. Làn T.
//!
//! Hợp đồng (ADR 0001): đồng bộ, theo blob. Khối 64 MB đủ lớn để chi phí gọi không đáng kể;
//! NetTransport tự chạy tokio bên trong. Mọi tên blob phải qua `check_blob_name`.
//! Mỗi sink/source gắn với **một** `package_id` khi tạo; blob của gói khác không bao giờ được tính.

use std::io;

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
