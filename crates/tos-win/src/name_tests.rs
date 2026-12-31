//! Đối chiếu `tos_model::name` với Windows (P6-3, ADR 0014 mục 2.2b):
//! - bậc chặt ⊆ `CompareStringOrdinal(…, TRUE)` trên toàn bộ BMP;
//! - bậc lỏng ⊇ `CompareStringOrdinal(…, TRUE)` (gom nhóm bằng chính comparator của Windows);
//! - bộ ca bắt buộc trên `$UpCase` của ổ thật (tạo tệp trong thư mục tạm của ổ hệ thống).

use std::cmp::Ordering;
use std::fs::OpenOptions;
use std::io::ErrorKind;

use tos_model::name::{eq_name, eq_name_loose, upcase_unit};
use windows::Win32::Globalization::{CSTR_EQUAL, CSTR_GREATER_THAN, CompareStringOrdinal};

fn ordinal_eq(a: &[u16], b: &[u16]) -> bool {
    // SAFETY: hai lát cắt hợp lệ, hàm chỉ đọc.
    unsafe { CompareStringOrdinal(a, b, true) == CSTR_EQUAL }
}

fn ordinal_cmp(a: u16, b: u16) -> Ordering {
    // SAFETY: như trên.
    match unsafe { CompareStringOrdinal(&[a], &[b], true) } {
        CSTR_EQUAL => Ordering::Equal,
        CSTR_GREATER_THAN => Ordering::Greater,
        _ => Ordering::Less,
    }
}

fn is_surrogate(u: u16) -> bool {
    (0xD800..=0xDFFF).contains(&u)
}

/// Mọi cặp bậc chặt coi là bằng thì Windows cũng coi là bằng. Đủ để kiểm từng `u` với ảnh của nó:
/// bậc chặt bằng ⇔ cùng ảnh `upcase_unit`, và Windows so qua bảng upcase nên cùng ảnh ⇒ bằng.
#[test]
fn name_matches_compare_string_ordinal() {
    let bad: Vec<String> = (0..=u16::MAX)
        .filter(|&u| upcase_unit(u) != u && !ordinal_eq(&[u], &[upcase_unit(u)]))
        .map(|u| format!("{u:04X}->{:04X}", upcase_unit(u)))
        .collect();
    assert!(bad.is_empty(), "bậc chặt gấp mà Windows không: {bad:?}");
}

/// Mọi cặp Windows coi là bằng thì bậc lỏng cũng coi là bằng: sắp toàn bộ BMP (trừ surrogate) bằng
/// comparator của Windows, mỗi nhóm liền kề bằng nhau phải bằng nhau từng cặp theo bậc lỏng.
#[test]
fn loose_covers_compare_string_ordinal() {
    let mut units: Vec<u16> = (0..=u16::MAX).filter(|&u| !is_surrogate(u)).collect();
    units.sort_by(|&a, &b| ordinal_cmp(a, b).then(a.cmp(&b)));
    let mut bad = Vec::new();
    let mut start = 0;
    while start < units.len() {
        let mut end = start + 1;
        while end < units.len() && ordinal_cmp(units[start], units[end]) == Ordering::Equal {
            end += 1;
        }
        let group: Vec<String> = units[start..end]
            .iter()
            .map(|&u| String::from_utf16(&[u]).unwrap())
            .collect();
        for a in &group {
            for b in &group {
                if !eq_name_loose(a, b) {
                    bad.push(format!("{a:?}/{b:?}"));
                }
            }
        }
        start = end;
    }
    assert!(
        bad.is_empty(),
        "Windows coi là một mà bậc lỏng tách: {bad:?}"
    );
}

/// Bộ ca bắt buộc và cặp nghi vấn (Codex): (a, b).
const PAIRS: &[(&str, &str)] = &[
    ("\u{212A}", "k"),
    ("\u{212A}", "K"),
    ("\u{130}", "i"),
    ("\u{130}", "I"),
    ("\u{131}", "i"),
    ("\u{131}", "I"),
    ("ß", "\u{1E9E}"),
    ("ς", "σ"),
    ("ς", "Σ"),
    ("σ", "Σ"),
    ("\u{FF21}", "A"),
    ("\u{FF41}", "\u{FF21}"),
    ("\u{1F80}", "\u{1F88}"),
    ("\u{1C5}", "\u{1C4}"),
    ("\u{1C6}", "\u{1C4}"),
    ("\u{3F3}", "\u{37F}"),
    ("\u{371}", "\u{370}"),
    ("\u{4CF}", "\u{4C0}"),
    ("\u{1EFB}", "\u{1EFA}"),
    ("\u{10428}", "\u{10400}"),
    ("ứ", "Ứ"),
    ("đ", "Đ"),
    ("a", "A"),
];

#[test]
fn required_pairs_agree_with_windows() {
    for &(a, b) in PAIRS {
        let (wa, wb): (Vec<u16>, Vec<u16>) =
            (a.encode_utf16().collect(), b.encode_utf16().collect());
        let win = ordinal_eq(&wa, &wb);
        if eq_name(a, b) {
            assert!(win, "chặt bằng mà Windows khác: {a:?} {b:?}");
        }
        if win {
            assert!(
                eq_name_loose(a, b),
                "Windows bằng mà lỏng khác: {a:?} {b:?}"
            );
        }
    }
    // Lone surrogate: so từng đơn vị, không lỗi.
    assert!(ordinal_eq(&[0xD800], &[0xD800]));
    assert!(!ordinal_eq(&[0xD800], &[0xD801]));
}

/// `$UpCase` của ổ hệ thống thật: tạo tệp tên `a`, rồi tạo mới tên `b` trong cùng thư mục. `AlreadyExists`
/// ⇒ ổ coi là một. Lỗi IO khác làm test đỏ (không bỏ qua). Thư mục tạm riêng, xóa khi xong.
#[test]
fn required_pairs_agree_with_the_system_volume() {
    let tmp = crate::TempDir::new("tos-test-name-ntfs").unwrap();
    for (n, &(a, b)) in PAIRS.iter().enumerate() {
        let dir = tmp.0.join(n.to_string());
        std::fs::create_dir(&dir).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(format!("{a}.t")))
            .unwrap_or_else(|e| panic!("tạo {a:?}: {e}"));
        let same = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(format!("{b}.t")))
        {
            Ok(_) => false,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => true,
            Err(e) => panic!("tạo {b:?}: {e}"),
        };
        if eq_name(a, b) {
            assert!(same, "chặt bằng mà ổ coi là hai tệp: {a:?} {b:?}");
        }
        if same {
            assert!(
                eq_name_loose(a, b),
                "ổ coi là một mà lỏng khác: {a:?} {b:?}"
            );
        }
    }
    // Chiều chốt của lead chính: Kelvin và `k` là hai tệp trên ổ hệ thống.
    let dir = tmp.0.join("kelvin");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("\u{212A}app.exe"), b"1").unwrap();
    std::fs::write(dir.join("kapp.exe"), b"2").unwrap();
    assert_eq!(std::fs::read(dir.join("\u{212A}app.exe")).unwrap(), b"1");
}
