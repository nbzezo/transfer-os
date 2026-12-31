//! So tên tệp và đường dẫn không phân biệt hoa thường như NTFS (P6-3, ADR 0014 mục 2.2b).
//!
//! NTFS so tên bằng bảng `$UpCase` của ổ: **mỗi đơn vị UTF-16 → đúng một đơn vị**, không mở rộng (`ß` không thành
//! `SS`, `İ` giữ nguyên), không đổi độ dài, surrogate (kể cả lẻ) giữ nguyên. Đo trên ổ NTFS thật (Win11 26300):
//! `ı`/`I`, `ς`/`Σ`, `ſ`/`s`, `µ`/`Μ`, `ǅ`/`Ǆ`, Kelvin `\u{212A}`/`K` là **khác**; `σ`/`Σ`, `ǆ`/`Ǆ`, `ᾀ`/`ᾈ` là
//! **bằng**. Quy tắc khớp số đo: `u` gấp về `U` khi `U` là chữ hoa (một ký tự) của `u` **và** chữ thường của `U` quay
//! về đúng `u` (đi-về).
//!
//! Hai bậc, chọn theo hướng sai an toàn của chỗ gọi:
//! - **chặt** ([`eq_name`], [`rel_under`], [`path_under`], [`strict_key`]): chỗ "khớp = cấp lòng tin" (trong thư mục
//!   cài, thuộc `app_files`, dưới gốc được phép). Mọi cặp bằng theo bậc này Windows cũng coi là bằng (test đối chiếu
//!   `CompareStringOrdinal` ở tos-win). So sai chỉ ra "khác" → Manual/từ chối. Quan hệ tương đương: dùng làm khóa được.
//! - **lỏng** ([`LooseKeys`], [`eq_name_loose`], [`path_under_loose`]): chỗ "khớp = chặn/giữ lại/loại". Gồm mọi cặp
//!   NTFS coi là bằng và mọi cặp `str::to_lowercase` cũ coi là bằng, nên không chặn ít hơn trước. **Không bắc cầu**:
//!   không dùng làm `Eq`/`Ord`/khóa map; phát hiện trùng bằng ba tập, mỗi tập một khóa ([`LooseKeys::keys`]).
//!
//! Chỉ dùng để **so**; không bao giờ dựng đường dẫn để mở từ chuỗi đã gấp. Hàm ở đây không bỏ tiền tố `\\?\`, không
//! đổi `/` thành `\`: bên gọi chuẩn hóa cú pháp trước.
//!
//! Rust thuần, không gọi Win API (job linux build tos-model).

use crate::LogicalPath;

/// Các khối gấp chữ (BMP). Ngoài các khối này không gấp: chữ mới hơn bảng `$UpCase` của ổ (Georgian Mtavruli, U+A7C0…)
/// thì Rust gấp mà ổ không. Cam kết chỉ cho ổ format bằng Windows 10/11 (ADR 0014 mục 2.2b).
const STABLE: &[(u16, u16)] = &[
    (0x0000, 0x024F), // Latin, Latin-1, Latin mở rộng A, B
    (0x0370, 0x03FF), // Hy Lạp
    (0x0400, 0x04FF), // Kirin
    (0x0531, 0x0587), // Armenia
    (0x1E00, 0x1EFF), // Latin mở rộng thêm (tiếng Việt)
    (0x1F00, 0x1FFF), // Hy Lạp mở rộng
    (0xFF21, 0xFF3A), // Latin hoa toàn độ rộng
    (0xFF41, 0xFF5A), // Latin thường toàn độ rộng
];

/// Đơn vị trong [`STABLE`] mà Windows không gấp dù thỏa quy tắc đi-về (đo bằng `CompareStringOrdinal`): `ϳ` U+03F3 và
/// `Ϳ` U+037F (Unicode 7.0).
const NOT_NTFS: &[u16] = &[0x03F3, 0x037F];

fn foldable(u: u16) -> bool {
    STABLE.iter().any(|&(a, b)| (a..=b).contains(&u)) && !NOT_NTFS.contains(&u)
}

/// Một đơn vị UTF-16 theo bảng hoa/thường kiểu NTFS (một-một). Surrogate giữ nguyên.
pub fn upcase_unit(u: u16) -> u16 {
    if !foldable(u) {
        return u;
    }
    let Some(c) = char::from_u32(u32::from(u)) else {
        return u;
    };
    let mut up = c.to_uppercase();
    let (Some(upper), None) = (up.next(), up.next()) else {
        return u;
    };
    let Ok(upper16) = u16::try_from(u32::from(upper)) else {
        return u;
    };
    if upper == c || !foldable(upper16) {
        return u;
    }
    let mut low = upper.to_lowercase();
    match (low.next(), low.next()) {
        (Some(l), None) if l == c => upper16,
        _ => u,
    }
}

/// Bằng nhau theo NTFS (bậc chặt): cùng số đơn vị UTF-16, từng cặp [`upcase_unit`] bằng nhau.
pub fn eq_units(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(&x, &y)| x == y || upcase_unit(x) == upcase_unit(y))
}

/// [`eq_units`] trên chuỗi (so song song hai dãy UTF-16, không cấp phát).
pub fn eq_name(a: &str, b: &str) -> bool {
    let (mut x, mut y) = (a.encode_utf16(), b.encode_utf16());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(p), Some(q)) if p == q || upcase_unit(p) == upcase_unit(q) => {}
            _ => return false,
        }
    }
}

/// Khóa bậc chặt: mỗi đơn vị qua [`upcase_unit`]. `strict_key(a) == strict_key(b)` ⇔ [`eq_name`]`(a, b)`; bắc cầu,
/// dùng làm khóa map để tra cứu. Chỉ để so, không để mở.
pub fn strict_key(s: &str) -> String {
    s.chars()
        .map(|c| match u16::try_from(u32::from(c)) {
            // `upcase_unit` của đơn vị không phải surrogate là chữ trong [`STABLE`], không phải surrogate.
            Ok(u) => char::from_u32(u32::from(upcase_unit(u))).unwrap_or(c),
            Err(_) => c,
        })
        .collect()
}

/// Ba khóa của bậc lỏng: `str::to_lowercase` (như bản cũ), và từng ký tự `to_uppercase`/`to_lowercase` khi ra đúng một
/// ký tự (không thì giữ, nên `ß` khác `SS`). Hai chuỗi bằng nhau theo bậc lỏng khi **một** khóa bằng nhau.
#[derive(Clone, Debug)]
pub struct LooseKeys([String; 3]);

fn per_char(s: &str, f: impl Fn(char) -> Option<char>) -> String {
    s.chars().map(|c| f(c).unwrap_or(c)).collect()
}

fn single(mut it: impl Iterator<Item = char>) -> Option<char> {
    match (it.next(), it.next()) {
        (Some(c), None) => Some(c),
        _ => None,
    }
}

impl LooseKeys {
    pub fn new(s: &str) -> Self {
        Self([
            s.to_lowercase(),
            per_char(s, |c| single(c.to_uppercase())),
            per_char(s, |c| single(c.to_lowercase())),
        ])
    }

    /// Ba khóa, để phát hiện trùng bằng ba tập (quan hệ lỏng không bắc cầu, không dùng một khóa duy nhất).
    pub fn keys(&self) -> &[String; 3] {
        &self.0
    }

    /// Bằng nhau theo bậc lỏng.
    pub fn same(&self, other: &Self) -> bool {
        self.0.iter().zip(&other.0).any(|(a, b)| a == b)
    }

    /// `self` (đường dẫn tương đối, phân cách `\`) nằm dưới hoặc bằng `dir` theo bậc lỏng: với một khóa, khóa của `dir`
    /// là tiền tố của khóa của `self` theo ranh giới `\`. `dir` rỗng = gốc.
    pub fn under(&self, dir: &Self) -> bool {
        self.0
            .iter()
            .zip(&dir.0)
            .any(|(p, d)| prefix_at_boundary(p, d))
    }
}

/// Bằng nhau theo bậc lỏng (xem [`LooseKeys`]).
pub fn eq_name_loose(a: &str, b: &str) -> bool {
    LooseKeys::new(a).same(&LooseKeys::new(b))
}

/// Bỏ đúng một `\` cuối (`C:\` → `C:`; `a\b\` → `a\b`).
fn trim_sep(s: &str) -> &str {
    s.strip_suffix('\\').unwrap_or(s)
}

fn prefix_at_boundary(path: &str, dir: &str) -> bool {
    let (path, dir) = (trim_sep(path), trim_sep(dir));
    dir.is_empty() || path == dir || path.strip_prefix(dir).is_some_and(|r| r.starts_with('\\'))
}

/// Số thành phần (bỏ thành phần rỗng).
pub fn depth(rel: &str) -> usize {
    rel.split('\\').filter(|s| !s.is_empty()).count()
}

/// `path` nằm dưới hoặc bằng `dir` theo thành phần, bậc chặt. `dir` rỗng = gốc.
pub fn rel_under(path: &str, dir: &str) -> bool {
    let (path, dir) = (trim_sep(path), trim_sep(dir));
    if dir.is_empty() {
        return true;
    }
    let (p, d): (Vec<&str>, Vec<&str>) = (path.split('\\').collect(), dir.split('\\').collect());
    p.len() >= d.len() && p.iter().zip(&d).all(|(a, b)| eq_name(a, b))
}

/// `path` nằm **hẳn** dưới `dir` (có thêm ít nhất một thành phần), bậc chặt.
pub fn rel_strictly_under(path: &str, dir: &str) -> bool {
    rel_under(path, dir) && depth(path) > depth(dir)
}

/// `path` nằm dưới hoặc bằng `dir` theo bậc lỏng.
pub fn rel_under_loose(path: &str, dir: &str) -> bool {
    LooseKeys::new(path).under(&LooseKeys::new(dir))
}

/// `p` nằm dưới hoặc bằng `dir`: cùng gốc, bậc chặt.
pub fn path_under(p: &LogicalPath, dir: &LogicalPath) -> bool {
    p.root == dir.root && rel_under(&p.rel, &dir.rel)
}

/// `p` nằm dưới hoặc bằng `dir`: cùng gốc, bậc lỏng.
pub fn path_under_loose(p: &LogicalPath, dir: &LogicalPath) -> bool {
    p.root == dir.root && rel_under_loose(&p.rel, &dir.rel)
}

/// `p` nằm **hẳn** dưới `dir`: cùng gốc, tiền tố bậc lỏng, và `p` có nhiều thành phần hơn. Không dùng
/// "khác nhau ∧ là tiền tố": mở rộng phép "bằng" sẽ làm nhánh phủ định bớt chặn.
pub fn path_strictly_under_loose(p: &LogicalPath, dir: &LogicalPath) -> bool {
    path_under_loose(p, dir) && depth(&p.rel) > depth(&dir.rel)
}

/// Cùng đường dẫn, bậc lỏng.
pub fn same_path_loose(a: &LogicalPath, b: &LogicalPath) -> bool {
    a.root == b.root && eq_name_loose(&a.rel, &b.rel)
}

/// Cùng đường dẫn, bậc chặt.
pub fn same_path(a: &LogicalPath, b: &LogicalPath) -> bool {
    a.root == b.root && eq_name(&a.rel, &b.rel)
}

#[cfg(test)]
#[path = "name_tests.rs"]
mod tests;
