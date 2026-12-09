//! Chỗ đứng cho dữ liệu bị che trong `Debug` viết tay (ADR 0008): chỉ in độ dài, không in nội dung.

use std::fmt;

/// In `<ẩn>`.
pub(crate) struct Hidden;

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<ẩn>")
    }
}

/// Chuỗi: in số ký tự.
pub(crate) struct Chars<'a>(pub &'a str);

impl fmt::Debug for Chars<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<ẩn, {} ký tự>", self.0.chars().count())
    }
}

/// Danh sách chuỗi (`REG_MULTI_SZ`): in số chuỗi.
pub(crate) struct Strings<'a>(pub &'a [String]);

impl fmt::Debug for Strings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<ẩn, {} chuỗi>", self.0.len())
    }
}

/// Byte ghi dạng hex: in số byte.
pub(crate) struct HexBytes<'a>(pub &'a str);

impl fmt::Debug for HexBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<ẩn, {} byte>", self.0.len() / 2)
    }
}
