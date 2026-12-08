//! Đường truyền: NetTransport (TCP+TLS+mDNS) và FileTransport (ổ rời), tiếp tục khi đứt. Làn T.
//!
//! Hợp đồng (ADR 0001): đồng bộ, theo blob. Khối 64 MB đủ lớn để chi phí gọi không đáng kể;
//! NetTransport tự chạy tokio bên trong. Mọi tên blob phải qua `check_blob_name`.
//! Mỗi sink/source gắn với **một** `package_id` khi tạo; blob của gói khác không bao giờ được tính.

use std::io;

/// Trait nằm ở `tos-package` để writer/reader dùng thẳng (ADR 0006); đường dẫn này vẫn dùng được.
pub use tos_package::{PackageSink, PackageSource};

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
