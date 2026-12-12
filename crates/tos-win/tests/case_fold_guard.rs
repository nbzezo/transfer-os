//! P6-3 (ADR 0014 mục 2.2b): mã không phải test của `src/settings` không tự gấp chữ (`to_lowercase`,
//! `to_uppercase`) để so đường dẫn: so đường dẫn đi qua `tos_model::name` (bậc chặt cho chỗ cấp lòng tin,
//! bậc lỏng cho chỗ chặn), và không bao giờ **mở** chuỗi đã gấp. Mỗi chỗ còn gấp chữ phải nằm trong
//! [`ALLOWED`] kèm lý do (không phải đường dẫn, hoặc so đường dẫn không quyết định lòng tin và đã ghi thành
//! việc sau). Thêm chỗ mới → test đỏ; chỗ trong danh sách biến mất → test đỏ (danh sách không cũ).
//!
//! Phần test bị bỏ: từ dòng `#[cfg(test)]` có `mod` ngay sau trở đi. Chú thích dòng bị bỏ.

use std::fs;
use std::path::Path;

/// (file, đoạn mã sau khi bỏ khoảng trắng đầu dòng, lý do).
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "classes.rs",
        "let lower = key.path.to_lowercase();",
        "đường dẫn khóa registry, không phải tệp",
    ),
    (
        "classes.rs",
        "let lname = nv.name.to_lowercase();",
        "tên giá trị registry",
    ),
    (
        "classes.rs",
        "let mine = |n: &str| ours.contains(&n.to_lowercase());",
        "tên khóa lớp (ProgID/CLSID) trong registry",
    ),
    (
        "classes.rs",
        "conv.insert(root.to_lowercase(), c);",
        "tên khóa lớp trong registry",
    ),
    (
        "classes.rs",
        "let refs: Vec<String> = c.refs.iter().map(|r| r.to_lowercase()).collect();",
        "tham chiếu giữa các khóa lớp trong registry",
    ),
    (
        "classes.rs",
        ".get(&r.to_lowercase())",
        "tham chiếu giữa các khóa lớp trong registry",
    ),
    (
        "classes.rs",
        ".filter(|_| ours.contains(&r.to_lowercase()))",
        "tham chiếu giữa các khóa lớp trong registry",
    ),
    (
        "cloud.rs",
        "let (rel, own_rel) = (path.rel.to_lowercase(), own.rel.to_lowercase());",
        "thư mục dữ liệu trong thư mục đồng bộ (bảng P6-3 #24): loại trừ dữ liệu, không an ninh; việc sau",
    ),
    (
        "credential.rs",
        "let t = target.to_lowercase();",
        "tên đích của Credential Manager",
    ),
    (
        "devconfig.rs",
        "let wanted: Vec<String> = names.iter().map(|n| rel_of(n).to_lowercase()).collect();",
        "chọn tệp cấu hình dev để chép (bảng P6-3 #33, KHÁC); việc sau",
    ),
    (
        "devconfig.rs",
        ".filter(|r| !wanted.contains(&r.to_lowercase()))",
        "chọn tệp cấu hình dev để chép (bảng P6-3 #33, KHÁC); việc sau",
    ),
    (
        "devconfig.rs",
        ".to_lowercase();",
        "chọn tệp cấu hình dev để chép (bảng P6-3 #33, KHÁC); việc sau",
    ),
    (
        "drive.rs",
        "a.to_uppercase() == b.to_uppercase()",
        "`\\\\máy\\chia-sẻ` của ổ mạng: máy chủ SMB tự so (bảng P6-3 #32, KHÁC)",
    ),
    (
        "env.rs",
        "e.trim().trim_end_matches('\\\\').to_lowercase()",
        "mục PATH đã có hay chưa (bảng P6-3 #28, KHÁC)",
    ),
    (
        "guard.rs",
        "let stem = stem.to_lowercase();",
        "tên exe so với danh sách trình thông dịch ASCII (chặn; bảng P6-3 #7)",
    ),
    (
        "printer.rs",
        "a.to_uppercase() == b.to_uppercase()",
        "tên máy in",
    ),
    (
        "printer.rs",
        "}) || p.name.to_uppercase().contains(\"ONENOTE\")",
        "tên máy in",
    ),
    (
        "service.rs",
        "|| !seen.insert(v.name.to_lowercase())",
        "tên giá trị registry của `Parameters`",
    ),
];

/// Mã không phải test của `text`: cắt ở `#[cfg(test)]` đứng ngay trước một `mod`.
fn non_test(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let mut end = lines.len();
    for (i, l) in lines.iter().enumerate() {
        if l.trim() == "#[cfg(test)]"
            && lines.get(i + 1).is_some_and(|n| {
                n.trim_start().starts_with("mod ") || n.trim_start().starts_with("pub mod ")
            })
        {
            end = i;
            break;
        }
    }
    lines[..end].to_vec()
}

#[test]
fn settings_do_not_fold_case_on_paths() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("settings");
    let mut found: Vec<(String, String)> = Vec::new();
    for e in fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !name.ends_with(".rs") || name.ends_with("tests.rs") {
            continue;
        }
        let text = fs::read_to_string(&p).unwrap();
        for line in non_test(&text) {
            let code = line.split("//").next().unwrap_or("").trim();
            if code.contains("to_lowercase") || code.contains("to_uppercase") {
                found.push((name.clone(), code.to_string()));
            }
        }
    }
    assert!(!found.is_empty() || ALLOWED.is_empty());
    let new: Vec<_> = found
        .iter()
        .filter(|(f, c)| !ALLOWED.iter().any(|(af, ac, _)| af == f && ac == c))
        .collect();
    assert!(
        new.is_empty(),
        "gấp chữ mới trong src/settings (dùng tos_model::name, hoặc thêm vào ALLOWED kèm lý do): {new:#?}"
    );
    let stale: Vec<_> = ALLOWED
        .iter()
        .filter(|(af, ac, _)| !found.iter().any(|(f, c)| af == f && ac == c))
        .collect();
    assert!(
        stale.is_empty(),
        "mục ALLOWED không còn trong mã: {stale:#?}"
    );
}
