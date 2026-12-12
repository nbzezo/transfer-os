use super::*;
use crate::PathRoot;

fn u(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// (a, b, bậc chặt, bậc lỏng). Cột NTFS (đo trên ổ thật, Win11 26300) ghi trong chú thích khi khác bậc chặt.
const CASES: &[(&str, &str, bool, bool)] = &[
    // Kelvin `\u{212A}`: NTFS khác `k`/`K`.
    ("\u{212A}", "k", false, true),
    ("\u{212A}", "K", false, true),
    ("\u{212A}app", "KAPP", false, true),
    ("\u{212A}app", "kapp", false, true),
    ("kapp", "KAPP", true, true),
    // `İ` U+0130, `ı` U+0131.
    ("\u{130}", "I", false, false),
    ("\u{130}", "i", false, false),
    ("\u{130}", "i\u{307}", false, true),
    ("\u{131}", "I", false, true),
    ("\u{131}", "i", false, true),
    ("i", "I", true, true),
    // `ß`, `ẞ` U+1E9E.
    ("ß", "SS", false, false),
    ("ß", "ss", false, false),
    ("ß", "\u{1E9E}", false, true),
    // Sigma.
    ("σ", "Σ", true, true),
    ("ς", "Σ", false, true),
    ("ς", "σ", false, true),
    ("ΑΣ", "ασ", true, true),
    ("ΑΣ", "ας", false, true),
    // `ᾀ`/`ᾈ`: NTFS bằng; bậc chặt tách (an toàn: Manual).
    ("\u{1F80}", "\u{1F88}", false, true),
    // `ǅ` titlecase: NTFS khác `Ǆ`; `ǆ` bằng `Ǆ`.
    ("\u{1C5}", "\u{1C4}", false, true),
    ("\u{1C6}", "\u{1C4}", true, true),
    // `ſ`, `µ`.
    ("\u{17F}", "s", false, true),
    ("\u{17F}", "S", false, true),
    ("µ", "\u{39C}", false, true),
    // Toàn độ rộng.
    ("\u{FF21}pp", "App", false, false),
    ("\u{FF41}", "\u{FF21}", true, true),
    // Ngoài khối gấp / bảng loại trừ.
    ("\u{A7C0}", "\u{A7C1}", false, true),
    ("\u{10D0}", "\u{1C90}", false, true),
    ("\u{3F3}", "\u{37F}", false, true),
    // Ngoài BMP (Deseret): NTFS không gấp.
    ("\u{10428}", "\u{10400}", false, true),
    // Tiếng Việt.
    ("Ứng Dụng", "ứng dụng", true, true),
    ("TIẾNG VIỆT", "tiếng việt", true, true),
    ("Đ", "đ", true, true),
    // Tiền tố thiết bị và dấu phân cách: hàm so tên không chuẩn hóa cú pháp.
    (r"\\?\C:\A", r"C:\a", false, false),
    ("C:/a", r"C:\a", false, false),
];

#[test]
fn required_cases() {
    for &(a, b, strict, loose) in CASES {
        assert_eq!(eq_name(a, b), strict, "chặt {a:?} {b:?}");
        assert_eq!(eq_name(b, a), strict, "chặt {b:?} {a:?}");
        assert_eq!(eq_units(&u(a), &u(b)), strict, "đơn vị {a:?} {b:?}");
        assert_eq!(strict_key(a) == strict_key(b), strict, "khóa {a:?} {b:?}");
        assert_eq!(eq_name_loose(a, b), loose, "lỏng {a:?} {b:?}");
        assert_eq!(eq_name_loose(b, a), loose, "lỏng {b:?} {a:?}");
    }
}

#[test]
fn lone_surrogates_compare_unit_by_unit() {
    let lone = [0xD800u16, 0x61];
    assert!(eq_units(&lone, &lone));
    assert!(eq_units(&lone, &[0xD800, 0x41]));
    assert!(!eq_units(&lone, &[0xD801, 0x61]));
    assert!(!eq_units(&lone, &[0xFFFD, 0x61]));
    assert!(!eq_units(&[0xDC00], &[0xD800]));
    for s in 0xD800..=0xDFFFu16 {
        assert_eq!(upcase_unit(s), s);
    }
}

#[test]
fn equality_needs_same_unit_count() {
    assert!(!eq_units(&u("ab"), &u("a")));
    assert!(!eq_name("a", "a\u{0}"));
    assert!(!eq_name("", "a"));
    assert!(eq_name("", ""));
}

/// Ghim bảng gấp: nâng phiên bản Rust làm đổi bảng Unicode trong [`STABLE`] thì test này đỏ; phải chạy lại test đối
/// chiếu Windows (`tos-win`, `name_matches_compare_string_ordinal`) rồi mới đổi hai hằng số.
#[test]
fn fold_table_is_pinned() {
    let (mut count, mut fnv) = (0u32, 0xcbf2_9ce4_8422_2325u64);
    for x in 0..=u16::MAX {
        let up = upcase_unit(x);
        if up != x {
            count += 1;
            for b in x.to_le_bytes().into_iter().chain(up.to_le_bytes()) {
                fnv = (fnv ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    assert_eq!(
        (count, fnv),
        (633, 13_456_298_391_035_507_094),
        "số đơn vị gấp, tổng kiểm FNV-1a"
    );
}

#[test]
fn fold_is_an_involution_pair() {
    // Mỗi lớp tương đương của bậc chặt có tối đa hai đơn vị {u, U}, và U gấp về chính nó.
    for x in 0..=u16::MAX {
        let up = upcase_unit(x);
        assert_eq!(upcase_unit(up), up, "{x:04X}");
    }
}

/// Sinh số giả ngẫu nhiên hạt cố định (LCG), không thêm thư viện.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn unit(&mut self) -> u16 {
        const PICK: &[u16] = &[
            0x41, 0x61, 0x4B, 0x6B, 0x212A, 0x130, 0x131, 0x49, 0x69, 0xDF, 0x1E9E, 0x3C3, 0x3C2,
            0x3A3, 0x1F80, 0x1F88, 0xFF21, 0xFF41, 0xD800, 0xDC00, 0x5C, 0x1EE8, 0x1EE9,
        ];
        match self.next() % 3 {
            0 => PICK[(self.next() as usize) % PICK.len()],
            1 => (0x20 + self.next() % 0x60) as u16,
            _ => self.next() as u16,
        }
    }

    fn units(&mut self) -> Vec<u16> {
        let n = (self.next() % 6) as usize;
        (0..n).map(|_| self.unit()).collect()
    }

    /// Biến thể hoa/thường của `v`: đổi ngẫu nhiên từng đơn vị sang ảnh gấp của nó.
    fn variant(&mut self, v: &[u16]) -> Vec<u16> {
        v.iter()
            .map(|&x| {
                if self.next().is_multiple_of(2) {
                    upcase_unit(x)
                } else {
                    x
                }
            })
            .collect()
    }
}

#[test]
fn property_equal_means_same_length_and_is_an_equivalence() {
    let mut g = Lcg(0x5EED);
    for _ in 0..10_000 {
        let a = g.units();
        let b = if g.next().is_multiple_of(2) {
            g.variant(&a)
        } else {
            g.units()
        };
        let c = g.variant(&b);
        let eq = eq_units(&a, &b);
        if eq {
            assert_eq!(a.len(), b.len(), "{a:04X?} {b:04X?}");
        }
        assert!(eq_units(&a, &a));
        assert_eq!(eq, eq_units(&b, &a));
        if eq && eq_units(&b, &c) {
            assert!(eq_units(&a, &c), "bắc cầu {a:04X?} {b:04X?} {c:04X?}");
        }
        let fa: Vec<u16> = a.iter().map(|&x| upcase_unit(x)).collect();
        let fb: Vec<u16> = b.iter().map(|&x| upcase_unit(x)).collect();
        assert_eq!(eq, fa == fb);
        if let (Ok(sa), Ok(sb)) = (String::from_utf16(&a), String::from_utf16(&b)) {
            assert_eq!(eq_name(&sa, &sb), eq);
            if eq {
                assert_eq!(sa.encode_utf16().count(), sb.encode_utf16().count());
                assert!(eq_name_loose(&sa, &sb), "chặt ⇒ lỏng {sa:?} {sb:?}");
                assert_eq!(strict_key(&sa), strict_key(&sb));
            }
        }
    }
}

/// Bậc lỏng không bắc cầu: `İ` ~ `i̇` (chữ thường cả chuỗi), `i̇` ~ `ı̇` (hoa từng ký tự), nhưng `İ` ≁ `ı̇`.
#[test]
fn loose_is_not_transitive() {
    assert!(eq_name_loose("\u{130}", "i\u{307}"));
    assert!(eq_name_loose("i\u{307}", "\u{131}\u{307}"));
    assert!(!eq_name_loose("\u{130}", "\u{131}\u{307}"));
}

#[test]
fn rel_paths() {
    assert!(rel_under(r"A\b", "a"));
    assert!(rel_under(r"a", "A"));
    assert!(rel_under(r"a\", "A"));
    assert!(rel_under(r"a", r"A\"));
    assert!(rel_under(r"C:\A\b", r"C:\a"));
    assert!(rel_under(r"C:\x", r"C:\"));
    assert!(rel_under("anything", ""));
    assert!(!rel_under(r"Ab", "a"));
    assert!(!rel_under(r"a", r"a\b"));
    assert!(!rel_under("C:/a/b", r"C:\a"));
    assert!(!rel_under(r"\\?\C:\a\b", r"C:\a"));
    assert!(!rel_under("\u{212A}app\\x", "kapp"));
    assert!(rel_under_loose("\u{212A}app\\x", "kapp"));
    assert!(rel_strictly_under(r"a\b", "A"));
    assert!(!rel_strictly_under(r"a", "A"));
    assert_eq!(depth(r"a\b\"), 2);
    assert_eq!(depth(""), 0);
}

#[test]
fn logical_paths() {
    let p = |rel: &str| LogicalPath {
        root: PathRoot::Drive('C'),
        rel: rel.into(),
    };
    let other = LogicalPath {
        root: PathRoot::Drive('D'),
        rel: "ứng".into(),
    };
    // Cùng độ sâu: không phải "hẳn dưới" dù chỉ khác hoa thường.
    assert!(!path_strictly_under_loose(&p("Ứng"), &p("ứng")));
    assert!(path_strictly_under_loose(&p(r"ứng\bin"), &p("Ứng")));
    assert!(path_strictly_under_loose(&p(r"ασ\bin"), &p("ΑΣ")));
    assert!(path_strictly_under_loose(
        &p(r"kapp\bin"),
        &p("\u{212A}app")
    ));
    assert!(!path_strictly_under_loose(&p("\u{212A}app"), &p("Kapp")));
    assert!(!path_under_loose(&other, &p("ứng")));
    assert!(path_under(&p(r"Ứng\x.exe"), &p("ứng")));
    assert!(!path_under(&p(r"kapp\x.exe"), &p("\u{212A}app")));
    assert!(same_path(&p("Ứng"), &p("ứng")));
    assert!(!same_path(&p("kapp"), &p("\u{212A}app")));
    assert!(same_path_loose(&p("kapp"), &p("\u{212A}app")));
}
