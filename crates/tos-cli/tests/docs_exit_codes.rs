//! Bảng mã thoát trong tài liệu IT (`docs/HUONG-DAN-IT.md` mục 7, P6-7) khớp các hằng `EXIT_*` của `tos-cli`: cùng
//! tập mã, mỗi mã đúng tên hằng. Thêm, bớt hay đổi số một mã mà không sửa tài liệu thì test này hỏng.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tos_cli::{
    EXIT_BAD_PACKAGE, EXIT_BLOCKED, EXIT_CANCELLED, EXIT_DATA_DIR, EXIT_DECLINED, EXIT_ERROR,
    EXIT_NEEDS_HUMAN, EXIT_NOT_ADMIN, EXIT_PARTIAL, EXIT_PASSWORD, EXIT_TIMEOUT, EXIT_USAGE,
};

/// Tiêu đề mục chứa bảng; bảng kết thúc ở tiêu đề `## ` kế tiếp.
const SECTION: &str = "## 7. Mã thoát";

/// Mã thoát → tên hằng (`None` cho mã 0, không có hằng), đọc từ các dòng bảng `| <mã> | <hằng> | … |` của mục 7.
fn documented(doc: &str) -> BTreeMap<i32, Option<String>> {
    let start = doc.find(SECTION).expect("tài liệu IT có mục 7 Mã thoát");
    let body = &doc[start + SECTION.len()..];
    let body = &body[..body.find("\n## ").unwrap_or(body.len())];
    let mut out = BTreeMap::new();
    for line in body.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // `| 4 | `EXIT_BLOCKED` | … |` → ["", "4", "`EXIT_BLOCKED`", …]
        let Some(code) = cells.get(1).and_then(|c| c.parse::<i32>().ok()) else {
            continue;
        };
        let name = cells
            .get(2)
            .map(|c| c.trim_matches('`'))
            .filter(|c| c.starts_with("EXIT_"))
            .map(str::to_owned);
        assert!(
            out.insert(code, name).is_none(),
            "mã {code} ghi hai lần trong bảng"
        );
    }
    out
}

#[test]
fn exit_code_table_matches_constants() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/HUONG-DAN-IT.md");
    let doc = fs::read_to_string(&path).expect("đọc docs/HUONG-DAN-IT.md");
    let constants = [
        ("EXIT_ERROR", EXIT_ERROR),
        ("EXIT_USAGE", EXIT_USAGE),
        ("EXIT_NOT_ADMIN", EXIT_NOT_ADMIN),
        ("EXIT_BLOCKED", EXIT_BLOCKED),
        ("EXIT_DECLINED", EXIT_DECLINED),
        ("EXIT_PARTIAL", EXIT_PARTIAL),
        ("EXIT_PASSWORD", EXIT_PASSWORD),
        ("EXIT_TIMEOUT", EXIT_TIMEOUT),
        ("EXIT_BAD_PACKAGE", EXIT_BAD_PACKAGE),
        ("EXIT_NEEDS_HUMAN", EXIT_NEEDS_HUMAN),
        ("EXIT_DATA_DIR", EXIT_DATA_DIR),
        ("EXIT_CANCELLED", EXIT_CANCELLED),
    ];
    let mut expected: BTreeMap<i32, Option<String>> = BTreeMap::from([(0, None)]);
    for (name, code) in constants {
        assert!(
            expected.insert(code, Some(name.to_owned())).is_none(),
            "{name} trùng số với hằng khác"
        );
    }
    assert_eq!(
        documented(&doc),
        expected,
        "bảng mã thoát trong docs/HUONG-DAN-IT.md lệch với các hằng EXIT_*"
    );
}

#[test]
fn table_reader_sees_a_changed_row() {
    let doc = format!(
        "{SECTION}\n\n| Mã | Hằng |\n|---|---|\n| 0 | — |\n| 4 | `EXIT_USAGE` |\n\n## 8. Khác\n| 5 | `EXIT_DECLINED` |\n"
    );
    assert_eq!(
        documented(&doc),
        BTreeMap::from([(0, None), (4, Some("EXIT_USAGE".to_owned()))]),
        "đọc đúng tên hằng của từng mã, dừng ở mục kế tiếp"
    );
}
