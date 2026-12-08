//! Đổi đường dẫn hồ sơ cũ → mới trong file cấu hình dạng văn bản.

/// Đuôi file cấu hình được đổi đường dẫn. File khác (tài liệu, ảnh, `.txt`...) giữ nguyên byte.
const CONFIG_EXTENSIONS: &[&str] = &[
    "ini",
    "cfg",
    "conf",
    "config",
    "json",
    "xml",
    "yaml",
    "yml",
    "toml",
    "properties",
];

/// File lớn hơn thì không đọc vào bộ nhớ để đổi (file cấu hình thật nhỏ hơn nhiều).
pub const MAX_REWRITE_BYTES: u64 = 16 * 1024 * 1024;

pub fn is_config_file(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && CONFIG_EXTENSIONS
                .iter()
                .any(|e| e.eq_ignore_ascii_case(ext))
    })
}

/// Thay mọi chỗ xuất hiện của `from` (không phân biệt hoa thường ASCII, như đường dẫn Windows)
/// bằng `to`, chỉ khi `from` kết thúc ở ranh giới tên: `C:\Users\an` không khớp vào `C:\Users\anh`.
/// `None` = không đổi gì.
pub fn rewrite_paths(text: &str, rewrites: &[(String, String)]) -> Option<String> {
    let mut sorted: Vec<&(String, String)> =
        rewrites.iter().filter(|(f, _)| !f.is_empty()).collect();
    sorted.sort_by_key(|(f, _)| std::cmp::Reverse(f.len()));

    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut i = 0;
    'outer: while i < text.len() {
        for (from, to) in &sorted {
            let end = i + from.len();
            if text
                .get(i..end)
                .is_some_and(|s| s.eq_ignore_ascii_case(from))
                && text[end..].chars().next().is_none_or(is_boundary)
            {
                out.push_str(to);
                i = end;
                changed = true;
                continue 'outer;
            }
        }
        let ch = text[i..]
            .chars()
            .next()
            .expect("i nằm trên ranh giới ký tự");
        out.push(ch);
        i += ch.len_utf8();
    }
    changed.then_some(out)
}

fn is_boundary(c: char) -> bool {
    !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Đổi đường dẫn trong nội dung file `name`: UTF-8 (có/không BOM) hoặc UTF-16LE có BOM.
/// `None` = không đổi gì hoặc mã hóa khác (ANSI...) nên giữ nguyên byte.
///
/// Không BOM mà chuỗi mới có ký tự ngoài ASCII: chỉ đổi khi định dạng chắc chắn là UTF-8
/// (json/yaml/toml, xml khai báo utf-8 hoặc không khai báo). File ini/cfg không BOM thường là
/// ANSI tình cờ toàn ASCII; ghi chữ UTF-8 vào đó làm hỏng file.
pub fn rewrite_bytes(bytes: &[u8], rewrites: &[(String, String)], name: &str) -> Option<Vec<u8>> {
    if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if body.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16(&units).ok()?;
        let new = rewrite_paths(&text, rewrites)?;
        let mut out = vec![0xFF, 0xFE];
        out.extend(new.encode_utf16().flat_map(u16::to_le_bytes));
        return Some(out);
    }
    let (bom, body) = match bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        Some(body) => (&bytes[..3], body),
        None => (&bytes[..0], bytes),
    };
    let text = std::str::from_utf8(body).ok()?;
    let new = rewrite_paths(text, rewrites)?;
    if bom.is_empty() && !new.is_ascii() && text.is_ascii() {
        let ext = name
            .rsplit_once('.')
            .map_or("", |(_, e)| e)
            .to_ascii_lowercase();
        let utf8_format = match ext.as_str() {
            "json" | "yaml" | "yml" | "toml" => true,
            "xml" => xml_is_utf8(text),
            _ => false,
        };
        if !utf8_format {
            tracing::warn!(
                file = name,
                "rewrite skipped: non-ASCII path in file of unknown encoding"
            );
            return None;
        }
    }
    Some([bom, new.as_bytes()].concat())
}

/// Khai báo `<?xml ... encoding="utf-8"?>` hoặc không khai báo encoding (mặc định của XML là UTF-8).
fn xml_is_utf8(text: &str) -> bool {
    let decl = text
        .strip_prefix("<?xml")
        .and_then(|r| r.split_once("?>"))
        .map_or("", |(d, _)| d)
        .to_ascii_lowercase();
    match decl.split_once("encoding") {
        None => true,
        Some((_, rest)) => rest
            .trim_start_matches([' ', '='])
            .trim_start_matches(['"', '\''])
            .starts_with("utf-8"),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn rw() -> Vec<(String, String)> {
        vec![
            (r"C:\Users\an".into(), r"C:\Users\anh.tuan".into()),
            (r"C:\\Users\\an".into(), r"C:\\Users\\anh.tuan".into()),
            ("C:/Users/an".into(), "C:/Users/anh.tuan".into()),
        ]
    }

    #[test]
    fn rewrites_all_forms_case_insensitive() {
        let text =
            "a=C:\\Users\\an\\x\nb=\"c:\\\\users\\\\AN\\\\y\"\nc=C:/Users/an/z\nd=C:\\Users\\an";
        assert_eq!(
            rewrite_paths(text, &rw()).unwrap(),
            "a=C:\\Users\\anh.tuan\\x\nb=\"C:\\\\Users\\\\anh.tuan\\\\y\"\nc=C:/Users/anh.tuan/z\nd=C:\\Users\\anh.tuan"
        );
    }

    #[test]
    fn no_partial_name_match() {
        for t in [
            r"C:\Users\anh\x",
            r"C:\Users\an.old",
            r"C:\Users\an_2",
            r"C:\Users\an-x",
            r"D:\Users\an1",
        ] {
            assert_eq!(rewrite_paths(t, &rw()), None, "{t}");
        }
    }

    #[test]
    fn encodings() {
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(
            "p=C:\\Users\\an\\ở"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        let out = rewrite_bytes(&utf16, &rw(), "a.ini").unwrap();
        let units: Vec<u16> = out[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        assert_eq!(
            String::from_utf16(&units).unwrap(),
            "p=C:\\Users\\anh.tuan\\ở"
        );

        let bom = [&[0xEF, 0xBB, 0xBF][..], b"C:/Users/an/"].concat();
        assert_eq!(
            rewrite_bytes(&bom, &rw(), "a.ini").unwrap(),
            [&[0xEF, 0xBB, 0xBF][..], b"C:/Users/anh.tuan/"].concat()
        );
        // ANSI (không phải UTF-8): giữ nguyên.
        assert_eq!(rewrite_bytes(b"C:\\Users\\an\\\xE0", &rw(), "a.ini"), None);
    }

    /// Không BOM, chuỗi mới có dấu: chỉ đổi khi định dạng chắc chắn UTF-8.
    #[test]
    fn non_ascii_replacement_needs_known_utf8() {
        let rw = vec![(r"C:\Users\an".to_string(), r"C:\Users\Tuấn".to_string())];
        let ascii = br"p=C:\Users\an\x";
        assert_eq!(rewrite_bytes(ascii, &rw, "a.ini"), None);
        assert_eq!(rewrite_bytes(ascii, &rw, "a.cfg"), None);
        for name in ["a.json", "a.yaml", "a.toml"] {
            assert!(rewrite_bytes(ascii, &rw, name).is_some(), "{name}");
        }
        let xml = |decl: &str| format!(r"{decl}<p>C:\Users\an\x</p>").into_bytes();
        assert!(
            rewrite_bytes(
                &xml(r#"<?xml version="1.0" encoding="UTF-8"?>"#),
                &rw,
                "a.xml"
            )
            .is_some()
        );
        assert!(rewrite_bytes(&xml(r#"<?xml version="1.0"?>"#), &rw, "a.xml").is_some());
        assert_eq!(
            rewrite_bytes(
                &xml(r#"<?xml version="1.0" encoding="windows-1258"?>"#),
                &rw,
                "a.xml"
            ),
            None
        );
        // Đã có chữ UTF-8 ngoài ASCII trong file, hoặc có BOM: chắc là UTF-8.
        assert!(rewrite_bytes(r"đ=C:\Users\an\x".as_bytes(), &rw, "a.ini").is_some());
        let bom = [&[0xEF, 0xBB, 0xBF][..], ascii].concat();
        assert!(rewrite_bytes(&bom, &rw, "a.ini").is_some());
    }

    #[test]
    fn config_extensions() {
        assert!(is_config_file("settings.JSON"));
        assert!(is_config_file("a.b.ini"));
        assert!(!is_config_file("notes.txt"));
        assert!(!is_config_file(".json"));
        assert!(!is_config_file("json"));
    }

    proptest! {
        /// Chèn đường dẫn cũ vào văn bản bất kỳ: sau khi đổi không còn đường dẫn cũ đứng ở ranh giới,
        /// phần văn bản xung quanh giữ nguyên.
        #[test]
        fn replaces_inserted_paths(
            parts in prop::collection::vec("[a-zA-Z0-9 =;\"\\n\\\\ởđ]{0,12}", 1..6),
            tail in "[\\\\;\" \\n]",
        ) {
            let old = r"C:\Users\an";
            let new = r"C:\Users\anh.tuan";
            let rw = vec![(old.to_string(), new.to_string())];
            let clean: Vec<String> = parts.iter().map(|p| p.replace(old, "")).collect();
            let joined = |p: &str| clean.iter().map(|c| format!("{c}{p}{tail}")).collect::<String>();
            let text = joined(old);
            let expected = joined(new);
            // Phần chữ ngẫu nhiên có thể tự tạo ra "C:\Users\an" khi ghép; chỉ kiểm khi không.
            prop_assume!(text.matches(old).count() == clean.len());
            prop_assert_eq!(rewrite_paths(&text, &rw).unwrap(), expected);
        }

        /// Văn bản không chứa đường dẫn cũ thì không bị đổi; tên dài hơn (an + chữ) không bị khớp.
        #[test]
        fn leaves_other_text(text in "[a-zA-Z0-9:\\\\/ .ở]{0,40}", suffix in "[a-z0-9_.-]") {
            let rw = vec![(r"C:\Users\an".to_string(), r"C:\Users\b".to_string())];
            let text = text.to_lowercase().replace(r"c:\users\an", "");
            prop_assume!(!text.to_lowercase().contains(r"c:\users\an"));
            prop_assert_eq!(rewrite_paths(&text, &rw), None);
            let longer = format!("{text}C:\\Users\\an{suffix}");
            prop_assert_eq!(rewrite_paths(&longer, &rw), None);
        }

        /// Đổi qua rồi đổi lại (khi tên mới không chứa tên cũ) ra đúng văn bản ban đầu.
        #[test]
        fn round_trip(parts in prop::collection::vec("[a-z =;\\n\\\\]{0,10}", 1..5)) {
            let a = r"C:\Users\olduser".to_string();
            let b = r"C:\Users\Người Mới".to_string();
            let text = parts.join(&format!("{a}\\"));
            prop_assume!(!text.to_lowercase().contains("người mới"));
            let there = rewrite_paths(&text, &[(a.clone(), b.clone())]).unwrap_or(text.clone());
            let back = rewrite_paths(&there, &[(b, a)]).unwrap_or(there.clone());
            prop_assert_eq!(back, text);
        }
    }
}
