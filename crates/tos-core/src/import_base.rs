//! Máy mới: gói nền của gói tăng dần trên ổ rời (hợp đồng P6-3 (a2) mục 3, ADR 0016 mục 4, 7). Một chỗ tìm cho cả
//! `tos-cli import --from` và agent `ImportFrom { base_dir }`. Không ghi, không xóa gì trên ổ rời.
//!
//! Gói nền mặc định nằm **cạnh** gói tăng dần: `<thư mục cha của gói>\<mã gói nền>`, mã lấy từ `manifest.base` đã xác
//! thực (gói mã hóa: sau Argon2 lần một, trong `unlock_find_base`; gói rõ: `plain_pin`). Toàn vẹn dựa vào băm `BaseRef`
//! và băm lại mọi khối mượn (`check_complete_with_base_pinned`), không dựa vào đường dẫn; kiểm liên kết chỉ là kiểm lúc
//! mở. Câu lỗi chỉ kèm mã gói nền (đã kiểm hợp lệ), không đường dẫn hay giá trị khác trong file gói.

use std::path::Path;

use tos_model::ModelError;
use tos_package::UnlockError;
use tos_transport::file::{FileSource, check_package_id};

use crate::received::is_link;

/// Nguồn gói nền `base` (mã trong `manifest.base`) của gói tăng dần nằm trong `pkg_root` (thư mục cha của gói).
/// `base_dir`: thư mục gói nền bên gọi chỉ rõ (agent `ImportFrom.base_dir`); tên thư mục phải là mã gói nền (không phân
/// biệt hoa thường), khác → `BaseMismatch`. Mã gói nền không hợp lệ hay thư mục là liên kết → `BaseMismatch`; không
/// có thư mục → `BaseMissing`.
pub fn find_base(
    pkg_root: &Path,
    base_dir: Option<&Path>,
    base: &str,
) -> Result<FileSource, UnlockError> {
    if check_package_id(base).is_err() {
        return Err(UnlockError::BaseMismatch(
            "mã gói nền ghi trong gói không hợp lệ".into(),
        ));
    }
    let (root, name) = match base_dir {
        None => (pkg_root, base),
        Some(d) => {
            let name = d.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let root = d.parent().filter(|_| name.eq_ignore_ascii_case(base));
            let Some(root) = root else {
                return Err(UnlockError::BaseMismatch(format!(
                    "thư mục gói nền đã chọn không phải gói nền {base} của gói này"
                )));
            };
            (root, name)
        }
    };
    let missing = || {
        UnlockError::BaseMissing(match base_dir {
            None => format!("không thấy gói nền {base} cùng thư mục với gói tăng dần"),
            Some(_) => format!("không thấy gói nền {base} ở thư mục đã chọn"),
        })
    };
    let dir = root.join(name);
    match is_link(&dir) {
        Ok(false) => {}
        Ok(true) => {
            return Err(UnlockError::BaseMismatch(format!(
                "thư mục gói nền {base} là liên kết"
            )));
        }
        Err(_) => return Err(missing()),
    }
    if !dir.is_dir() {
        return Err(missing());
    }
    FileSource::open(root, name).map_err(|_| missing())
}

/// Câu cố định cho lỗi đọc hay kiểm gói tăng dần trên ổ rời (`check_complete_with_base_pinned`, `open_*_pinned`): lỗi
/// gói nền giữ lý do của tos-package (câu cố định, chỉ kèm số khối), còn lại không chép gì từ file gói (lý do của
/// `validate` có thể mang tên luồng hay đường dẫn trong manifest). IO chỉ kèm loại lỗi.
pub fn read_error_line(id: &str, e: &ModelError) -> String {
    match e {
        ModelError::BaseMissing(why) | ModelError::BaseMismatch(why) => format!("gói {id}: {why}"),
        ModelError::Io(e) => format!("gói {id}: không đọc được gói ({:?})", e.kind()),
        _ => format!("gói {id} chưa đủ hoặc hỏng"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn finds_base_beside_or_in_named_dir_only() {
        let tmp = tempfile::tempdir().unwrap();
        let usb = tmp.path();
        fs::create_dir_all(usb.join("nen-1")).unwrap();
        assert!(find_base(usb, None, "NEN-1").is_ok());
        assert!(find_base(usb, Some(&usb.join("NEN-1")), "nen-1").is_ok());
        let msg = |e: UnlockError| e.to_string();
        let e = find_base(usb, None, "nen-2").err().unwrap();
        assert!(matches!(e, UnlockError::BaseMissing(_)), "{e}");
        assert!(msg(e).contains("nen-2"));
        // Tên thư mục chọn khác mã gói nền trong gói.
        fs::create_dir_all(usb.join("khac")).unwrap();
        let e = find_base(usb, Some(&usb.join("khac")), "nen-1")
            .err()
            .unwrap();
        assert!(matches!(e, UnlockError::BaseMismatch(_)), "{e}");
        assert!(!msg(e).contains("khac"), "không chép đường dẫn");
        // Mã gói nền lạ trong gói: không chép giá trị.
        let e = find_base(usb, None, r"..\BI MAT").err().unwrap();
        assert!(matches!(e, UnlockError::BaseMismatch(_)));
        assert!(!msg(e).contains("BI MAT"));
    }

    #[test]
    #[cfg(windows)]
    fn linked_base_dir_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("that");
        fs::create_dir_all(&real).unwrap();
        let link = tmp.path().join("nen-1");
        let ok = tos_win::child_command("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J");
        let e = find_base(tmp.path(), None, "nen-1").err().unwrap();
        assert!(matches!(e, UnlockError::BaseMismatch(_)), "{e}");
    }

    #[test]
    fn read_errors_do_not_copy_file_values() {
        let secret = r"C:\BI-MAT\luong";
        for e in [
            ModelError::InvalidPackage(format!("tên luồng {secret} không hợp lệ")),
            ModelError::Other(secret.into()),
        ] {
            let line = read_error_line("tang-1", &e);
            assert!(!line.contains("BI-MAT"), "{line}");
        }
        let line = read_error_line(
            "tang-1",
            &ModelError::BaseMismatch("khối nền 3 sai băm".into()),
        );
        assert!(line.contains("khối nền 3 sai băm"));
    }
}
