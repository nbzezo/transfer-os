//! Mã winget: kiểm dạng mã, tra bảng `rules/winget-map.json`, tìm mờ, chấm độ tin cậy (P4-2).

/// Mã winget dạng `Hãng.Tên` (có thể nhiều đoạn), không khoảng trắng.
pub fn is_winget_id(id: &str) -> bool {
    id.contains('.')
        && !id.starts_with('.')
        && !id.ends_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))
}
