//! `tos_apps::never::parts` với chữ nhiều byte. Biến được so theo độ dài byte (`%APPDATA%` 9 byte, `%LOCALAPPDATA%`
//! 14, `HKEY_CURRENT_USER` 17, `HKEY_LOCAL_MACHINE` 18): cắt ở đúng chỗ đó mà rơi giữa một chữ nhiều byte (`é`) thì
//! trước đây panic. Nay: không panic, không khớp biến, trả thành phần chữ thường như mọi đường dẫn khác.

use tos_apps::never::{NEVER_DIRS, NEVER_KEYS, hits, overlaps, parts};

/// Kết quả mong đợi khi không có biến nào ở đầu: tách theo `\`, bỏ thành phần rỗng, chữ thường.
fn plain(path: &str) -> Vec<String> {
    path.replace('/', r"\")
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

#[test]
fn cut_inside_multibyte_char_does_not_panic() {
    // Byte 9 (độ dài `%APPDATA%`) rơi giữa `é` (byte 8–9).
    assert!(!"aaaaaaaaé.pst".is_char_boundary(9));
    assert_eq!(parts("aaaaaaaaé.pst"), ["aaaaaaaaé.pst"]);
    // Cùng kiểu cho `%LOCALAPPDATA%`, `HKEY_CURRENT_USER`, `HKEY_LOCAL_MACHINE`.
    for (n, path) in [
        (14, r"aaaaaaaaaaaaaé\x.pst"),
        (17, r"aaaaaaaaaaaaaaaaé\Software"),
        (18, r"aaaaaaaaaaaaaaaaaÉ\SOFTWARE"),
    ] {
        assert!(!path.is_char_boundary(n), "{path}");
        assert_eq!(parts(path), plain(path), "{path}");
    }
    assert_eq!(
        parts(r"aaaaaaaaaaaaaaaaaÉ\SOFTWARE"),
        ["aaaaaaaaaaaaaaaaaé", "software"]
    );
    // Chuỗi ngắn hơn biến, chuỗi rỗng, chỉ có chữ nhiều byte.
    for path in [
        "",
        "é",
        "éé",
        "%",
        "%APPDATé",
        "Ổ đĩa\\Tài liệu",
        "日本語\\ファイル.pst",
    ] {
        assert_eq!(parts(path), plain(path), "{path}");
    }
}

#[test]
fn every_cut_position_around_multibyte_chars() {
    // Đặt chữ 2, 3, 4 byte ở mọi vị trí từ 0 tới 20 byte: không panic, không biến nào bị nhận nhầm.
    for c in ["é", "Đ", "ệ", "語", "😀"] {
        for n in 0..=20 {
            let path = format!("{}{c}\\Sub\\file.pst", "a".repeat(n));
            assert_eq!(parts(&path), plain(&path), "{path}");
            let _ = hits(&path, NEVER_DIRS);
            let _ = hits(&path, NEVER_KEYS);
        }
    }
}

#[test]
fn variables_still_expand_with_multibyte_rest() {
    // Biến ở đầu (không phân biệt hoa thường) vẫn được quy về `%USERPROFILE%`, phần sau có dấu giữ nguyên, chữ thường.
    assert_eq!(
        parts(r"%APPDATA%\é.pst"),
        ["%userprofile%", "appdata", "roaming", "é.pst"]
    );
    assert_eq!(
        parts("%AppData%/Thư mục/Ảnh.PST"),
        ["%userprofile%", "appdata", "roaming", "thư mục", "ảnh.pst"]
    );
    assert_eq!(
        parts(r"%localappdata%\Microsoft\Outlook\Hộp thư.ost"),
        [
            "%userprofile%",
            "appdata",
            "local",
            "microsoft",
            "outlook",
            "hộp thư.ost"
        ]
    );
    assert_eq!(
        parts(r"HKEY_CURRENT_USER\Software\Phần mềm"),
        ["hkcu", "software", "phần mềm"]
    );
    assert_eq!(
        parts(r"hkey_local_machine\SOFTWARE\Ứng dụng"),
        ["hklm", "software", "ứng dụng"]
    );
    // Biến chỉ khớp ở đầu và trọn tên: chữ có dấu ngay sau tên biến (không có `\`) vẫn được thay.
    assert_eq!(
        parts("%APPDATA%é"),
        ["%userprofile%", "appdata", "roamingé"]
    );
    assert_eq!(parts(r"x%APPDATA%\é"), ["x%appdata%", "é"]);
}

#[test]
fn overlap_with_multibyte_paths() {
    // Đường dẫn có dấu dưới thư mục cấm vẫn trúng; tên gần giống có dấu thì không.
    assert!(overlaps(
        r"%USERPROFILE%\AppData\Local\Microsoft\Outlook",
        r"%LOCALAPPDATA%\Microsoft\Outlook\Hộp thư.ost"
    ));
    assert!(!overlaps(
        r"%USERPROFILE%\AppData\Local\Microsoft\Outlook",
        r"%LOCALAPPDATA%\Microsoft\Outlooké\"
    ));
    assert!(hits("aaaaaaaaé.pst", NEVER_DIRS).is_empty());
}
