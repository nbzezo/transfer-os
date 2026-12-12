//! Mã winget: kiểm dạng mã, tra bảng `rules/winget-map.json`, tìm mờ, chấm độ tin cậy (P4-2).
//!
//! Đầu vào cho một app: tên hiển thị, publisher (nếu có), `winget_id` của quy tắc đã khớp (nếu có), tập
//! `PackageIdentifier` mà `winget export` trên máy nguồn báo, và bảng [`WingetMap`]. Đầu ra: [`find_winget`] trả
//! [`WingetCandidate`] theo thứ tự ưu tiên sau (dừng ở bậc đầu tiên có kết quả):
//!
//! | Bậc | Điều kiện | `how` | Điểm |
//! |---|---|---|---|
//! | 1 | quy tắc có `winget_id` và id đó có trong tập `winget export` | [`WingetHow::Catalog`] | 100 |
//! | 2 | bảng map khớp chính xác tên chuẩn hóa, id đó có trong tập `winget export` | [`WingetHow::Catalog`] | 100 |
//! | 3 | quy tắc có `winget_id` | [`WingetHow::Rule`] | 90 |
//! | 4 | bảng map khớp chính xác tên chuẩn hóa | [`WingetHow::Map`] | 85 |
//! | 5 | tìm mờ trên khóa bảng map | [`WingetHow::Fuzzy`] | [`FUZZY_MIN`]–[`FUZZY_MAX`] |
//!
//! Tìm mờ không bao giờ đạt [`WINGET_CONFIDENT`]: planner không tự đề xuất cài lại theo kết quả mờ, GUI ghi "đoán".
//! Ngay cả khi id tìm mờ có trong tập `winget export` cũng không nâng điểm: app khác cùng hãng (ví dụ Teams) có thể đã
//! cài từ winget trong khi app đang xét chỉ là phần bổ trợ của nó.
//!
//! Mọi hàm ở đây thuần, không gọi winget, không mạng, chạy trên mọi nền tảng. Tên dài hơn [`MAX_NAME_CHARS`] ký tự
//! bị cắt trước khi xử lý.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Ngưỡng tin cậy và cách tìm mã: kiểu của hợp đồng (ADR 0013 mục 1).
pub use tos_model::{WINGET_CONFIDENT, WingetHow, WingetMatch};
/// Điểm khi winget trên máy nguồn báo chính id này (bậc 1, 2).
pub const CONFIDENCE_INSTALLED: u8 = 100;
/// Điểm khi id lấy từ quy tắc `rules/apps` (bậc 3).
pub const CONFIDENCE_RULE: u8 = 90;
/// Điểm khi bảng map khớp chính xác (bậc 4).
pub const CONFIDENCE_MAP: u8 = 85;
/// Điểm cao nhất của tìm mờ; luôn nhỏ hơn [`WINGET_CONFIDENT`].
pub const FUZZY_MAX: u8 = 79;
/// Điểm thấp nhất để tìm mờ trả kết quả; dưới mức này coi như không tìm thấy.
pub const FUZZY_MIN: u8 = 50;
/// Tên (và publisher) dài hơn số ký tự này bị cắt trước khi chuẩn hóa.
pub const MAX_NAME_CHARS: usize = 256;
/// Kích thước tối đa của file bảng map.
pub const MAX_MAP_BYTES: u64 = 1 << 20;

const _: () = assert!(FUZZY_MAX < WINGET_CONFIDENT && FUZZY_MIN <= FUZZY_MAX);

/// Mã winget dạng `Hãng.Tên` (có thể nhiều đoạn), không khoảng trắng.
pub fn is_winget_id(id: &str) -> bool {
    id.contains('.')
        && !id.starts_with('.')
        && !id.ends_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))
}

/// Mã winget đề xuất cho một app, kèm cách tìm và độ tin cậy 0–100.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WingetCandidate {
    pub id: String,
    pub how: WingetHow,
    pub confidence: u8,
}

impl WingetCandidate {
    /// Đủ tin cậy để đề xuất cài lại tự động (≥ [`WINGET_CONFIDENT`]).
    pub fn is_confident(&self) -> bool {
        self.confidence >= WINGET_CONFIDENT
    }

    /// Phần ghi vào `AppRecord::winget_match` (mã đi vào `AppRecord::winget_id`).
    pub fn to_match(&self) -> WingetMatch {
        WingetMatch {
            how: self.how,
            confidence: self.confidence,
        }
    }
}

/// Lỗi đọc bảng map. Không chứa nguyên văn lỗi giải mã JSON, chỉ dòng/cột (ADR 0008).
#[derive(Debug)]
pub enum WingetMapError {
    Read {
        file: PathBuf,
        source: std::io::Error,
    },
    TooLarge {
        file: PathBuf,
        bytes: u64,
    },
    Json {
        file: PathBuf,
        line: usize,
        column: usize,
        kind: JsonErrorKind,
    },
    EmptyKey {
        file: PathBuf,
        key: String,
    },
    BadId {
        file: PathBuf,
        key: String,
        id: String,
    },
    Conflict {
        file: PathBuf,
        key: String,
    },
}

/// Loại lỗi JSON (theo `serde_json::error::Category`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonErrorKind {
    Syntax,
    Data,
    Eof,
    Io,
}

impl WingetMapError {
    /// Tên file gây lỗi.
    pub fn file(&self) -> &Path {
        match self {
            Self::Read { file, .. }
            | Self::TooLarge { file, .. }
            | Self::Json { file, .. }
            | Self::EmptyKey { file, .. }
            | Self::BadId { file, .. }
            | Self::Conflict { file, .. } => file,
        }
    }
}

impl fmt::Display for WingetMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let file = self.file().display();
        match self {
            Self::Read { .. } => write!(f, "{file}: không đọc được bảng mã winget"),
            Self::TooLarge { bytes, .. } => write!(
                f,
                "{file}: bảng mã winget quá lớn ({bytes} byte, tối đa {MAX_MAP_BYTES} byte)"
            ),
            Self::Json {
                line, column, kind, ..
            } => {
                let kind = match kind {
                    JsonErrorKind::Syntax => "lỗi cú pháp JSON",
                    JsonErrorKind::Data => "JSON sai kiểu dữ liệu",
                    JsonErrorKind::Eof => "JSON kết thúc đột ngột",
                    JsonErrorKind::Io => "lỗi đọc JSON",
                };
                write!(f, "{file}: {kind} ở dòng {line}, cột {column}")
            }
            Self::EmptyKey { key, .. } => {
                write!(
                    f,
                    "{file}: tên \"{key}\" không còn ký tự nào sau khi chuẩn hóa"
                )
            }
            Self::BadId { key, id, .. } => {
                write!(
                    f,
                    "{file}: tên \"{key}\" có mã winget không hợp lệ: \"{id}\""
                )
            }
            Self::Conflict { key, .. } => write!(
                f,
                "{file}: có nhiều tên cùng thành \"{key}\" sau khi chuẩn hóa nhưng mang mã winget khác nhau"
            ),
        }
    }
}

impl std::error::Error for WingetMapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Bảng `rules/winget-map.json`: tên (chữ thường) → mã winget. Khóa được chuẩn hóa khi đọc.
#[derive(Clone, Debug, Default)]
pub struct WingetMap {
    /// Khóa đã làm sạch (giữ số phiên bản) → mã.
    exact: BTreeMap<String, String>,
    /// Dạng dùng cho tìm mờ, theo thứ tự của `exact`.
    fuzzy: Vec<FuzzyKey>,
}

#[derive(Clone, Debug)]
struct FuzzyKey {
    tokens: Vec<(String, u32)>,
    compact: String,
    id: String,
}

impl WingetMap {
    /// Đọc và kiểm bảng từ file.
    pub fn load(path: &Path) -> Result<Self, WingetMapError> {
        let read = |source| WingetMapError::Read {
            file: path.to_path_buf(),
            source,
        };
        let bytes = std::fs::metadata(path).map_err(read)?.len();
        if bytes > MAX_MAP_BYTES {
            return Err(WingetMapError::TooLarge {
                file: path.to_path_buf(),
                bytes,
            });
        }
        let text = std::fs::read_to_string(path).map_err(read)?;
        Self::parse(&text, path)
    }

    /// Đọc và kiểm bảng từ chuỗi JSON; lỗi mang tên file `winget-map.json`.
    pub fn from_json(text: &str) -> Result<Self, WingetMapError> {
        Self::parse(text, Path::new("winget-map.json"))
    }

    fn parse(text: &str, file: &Path) -> Result<Self, WingetMapError> {
        let file_buf = || file.to_path_buf();
        let bytes = text.len() as u64;
        if bytes > MAX_MAP_BYTES {
            return Err(WingetMapError::TooLarge {
                file: file_buf(),
                bytes,
            });
        }
        let raw: BTreeMap<String, String> = serde_json::from_str(text).map_err(|e| {
            use serde_json::error::Category;
            WingetMapError::Json {
                file: file_buf(),
                line: e.line(),
                column: e.column(),
                kind: match e.classify() {
                    Category::Syntax => JsonErrorKind::Syntax,
                    Category::Data => JsonErrorKind::Data,
                    Category::Eof => JsonErrorKind::Eof,
                    Category::Io => JsonErrorKind::Io,
                },
            }
        })?;
        let mut exact = BTreeMap::new();
        for (key, id) in raw {
            let short = |s: &str| s.chars().take(128).collect::<String>();
            if !is_winget_id(&id) {
                return Err(WingetMapError::BadId {
                    file: file_buf(),
                    key: short(&key),
                    id: short(&id),
                });
            }
            let clean = clean_tokens(&key).join(" ");
            if clean.is_empty() {
                return Err(WingetMapError::EmptyKey {
                    file: file_buf(),
                    key: short(&key),
                });
            }
            match exact.get(&clean) {
                Some(old) if old != &id => {
                    return Err(WingetMapError::Conflict {
                        file: file_buf(),
                        key: clean,
                    });
                }
                Some(_) => {}
                None => {
                    exact.insert(clean, id);
                }
            }
        }
        let fuzzy = exact
            .iter()
            .map(|(key, id)| {
                let tokens = fuzzy_tokens(key);
                FuzzyKey {
                    compact: tokens.iter().map(|(t, _)| compact(t)).collect(),
                    tokens,
                    id: id.clone(),
                }
            })
            .collect();
        Ok(Self { exact, fuzzy })
    }

    /// Số khóa (sau chuẩn hóa).
    pub fn len(&self) -> usize {
        self.exact.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }

    /// Khớp chính xác: thử tên đã làm sạch (giữ số phiên bản, để "Visual Studio 2022", "Microsoft 365" khớp đúng
    /// khóa), rồi tới [`normalize_name`] (bỏ số phiên bản ở cuối).
    pub fn exact(&self, name: &str) -> Option<&str> {
        let clean = clean_tokens(name).join(" ");
        self.exact
            .get(&clean)
            .or_else(|| self.exact.get(&normalize_name(name)))
            .map(String::as_str)
    }

    /// Các khóa (tên đã làm sạch) trỏ tới đúng mã `id` (so không phân biệt hoa thường ASCII, như winget), theo thứ tự
    /// khóa. Máy đích dùng làm tiêu chí khớp app khi xác minh mã bằng bảng (ADR 0013 mục 4.3 (a), 4.4).
    pub fn names_for(&self, id: &str) -> Vec<String> {
        self.exact
            .iter()
            .filter(|(_, v)| v.eq_ignore_ascii_case(id))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Tìm mờ trên khóa của bảng: trả (mã, điểm) với điểm trong [`FUZZY_MIN`]..=[`FUZZY_MAX`].
    ///
    /// Điểm = độ giống Jaccard có trọng số trên token (token thường nặng 4, từ phụ như "pro", "edition", số trơn nặng
    /// 1, từ nối và số phiên bản có dấu chấm bỏ qua; tên viết liền trùng khóa, ví dụ "Bandi Zip" với "bandizip", tính
    /// 95%) × [`FUZZY_MAX`], cộng 5 nếu publisher khớp hãng trong mã, trừ 15 nếu
    /// publisher có mà không khớp. Loại khóa nếu tên chứa từ chỉ thành phần/biến thể ("add-in", "plugin", "host",
    /// "beta", "runtime"...) mà khóa không có. Hai mã khác nhau cùng điểm cao nhất → không trả (mơ hồ).
    pub fn fuzzy(&self, name: &str, publisher: Option<&str>) -> Option<(&str, u8)> {
        let name_tokens = fuzzy_tokens(&normalize_name(name));
        if !name_tokens.iter().any(|(_, w)| *w == W_NORMAL) {
            return None;
        }
        let name_compact: String = name_tokens.iter().map(|(t, _)| compact(t)).collect();
        let publisher = publisher.map(publisher_tokens);
        let mut best: Option<(&str, u8)> = None;
        let mut tie = false;
        for key in &self.fuzzy {
            let Some(score) = score_key(&name_tokens, &name_compact, key, publisher.as_deref())
            else {
                continue;
            };
            match best {
                Some((id, s)) if score == s && id != key.id => tie = true,
                Some((_, s)) if score <= s => {}
                _ => {
                    best = Some((&key.id, score));
                    tie = false;
                }
            }
        }
        if tie {
            return None;
        }
        best.filter(|(_, s)| *s >= FUZZY_MIN)
    }
}

/// Tìm mã winget cho một app theo thứ tự ưu tiên ghi ở đầu module.
///
/// - `name`, `publisher`: `DisplayName`, `Publisher` của app trên máy nguồn.
/// - `rule_id`: `winget_id` của quy tắc `rules/apps` đã khớp (P4-3); id sai dạng bị bỏ qua.
/// - `exported`: `PackageIdentifier` trong file `winget export` của máy nguồn (P4-1); so không phân biệt hoa thường,
///   kết quả `Installed` dùng cách viết trong tập này.
pub fn find_winget(
    name: &str,
    publisher: Option<&str>,
    rule_id: Option<&str>,
    exported: &BTreeSet<String>,
    map: &WingetMap,
) -> Option<WingetCandidate> {
    let rule_id = rule_id.filter(|id| is_winget_id(id));
    let map_id = map.exact(name);
    let installed = |id: &str| {
        exported
            .iter()
            .find(|e| e.eq_ignore_ascii_case(id))
            .map(|e| candidate(e, WingetHow::Catalog, CONFIDENCE_INSTALLED))
    };
    rule_id
        .and_then(installed)
        .or_else(|| map_id.and_then(installed))
        .or_else(|| rule_id.map(|id| candidate(id, WingetHow::Rule, CONFIDENCE_RULE)))
        .or_else(|| map_id.map(|id| candidate(id, WingetHow::Map, CONFIDENCE_MAP)))
        .or_else(|| {
            map.fuzzy(name, publisher)
                .map(|(id, score)| candidate(id, WingetHow::Fuzzy, score))
        })
}

fn candidate(id: &str, how: WingetHow, confidence: u8) -> WingetCandidate {
    WingetCandidate {
        id: id.to_string(),
        how,
        confidence,
    }
}

/// Chuẩn hóa tên hiển thị để tra bảng map: chữ thường; bỏ dấu câu thừa (ngoặc, phẩy, ®, ™, gạch đứng riêng...);
/// bỏ hậu tố kiến trúc ("x64", "(64-bit)", "x86", "-x64" dính vào token...); bỏ mã ngôn ngữ/thị trường dạng
/// "en-us", "vi-vn"; bỏ phạm vi cài trong ngoặc ("(user)", "(current user)", "(all users)", "(machine)"); rồi bỏ số phiên bản ở cuối (có dấu chấm như "23.01", hoặc dạng
/// "v2"), kèm chữ "version"/"release"/"build" đứng ngay trước nó. Số trơn ở cuối được giữ vì thường là tên sản phẩm ("Microsoft 365", "Visual Studio 2022", "PowerShell 7").
///
/// "7-Zip 23.01 (x64)" → "7-zip". Tên dài hơn [`MAX_NAME_CHARS`] ký tự bị cắt.
pub fn normalize_name(name: &str) -> String {
    let mut tokens = clean_tokens(name);
    while tokens.len() > 1 && tokens.last().is_some_and(|t| is_version(t)) {
        tokens.pop();
        // "Git version 2.45.1", "PuTTY release 0.81": bỏ luôn chữ dẫn trước số phiên bản.
        if tokens.len() > 1
            && tokens
                .last()
                .is_some_and(|t| matches!(t.as_str(), "version" | "release" | "build" | "ver"))
        {
            tokens.pop();
        }
    }
    tokens.join(" ")
}

/// Token đã làm sạch, chưa bỏ số phiên bản.
fn clean_tokens(name: &str) -> Vec<String> {
    let lower: String = name
        .chars()
        .take(MAX_NAME_CHARS)
        .collect::<String>()
        .to_lowercase();
    let mut raw: Vec<(String, bool)> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0u32;
    let flush = |cur: &mut String, raw: &mut Vec<(String, bool)>, in_paren: bool| {
        if let Some(t) = tidy_token(cur) {
            raw.push((t, in_paren));
        }
        cur.clear();
    };
    for c in lower.chars() {
        match c {
            '(' | '[' | '{' => {
                flush(&mut cur, &mut raw, depth > 0);
                depth = depth.saturating_add(1);
            }
            ')' | ']' | '}' => {
                flush(&mut cur, &mut raw, depth > 0);
                depth = depth.saturating_sub(1);
            }
            '\'' | '\u{2019}' | '®' | '™' | '©' => {}
            c if c.is_whitespace()
                || ",;:!?\"`|/\\*\u{2013}\u{2014}\u{2026}\u{201c}\u{201d}".contains(c) =>
            {
                flush(&mut cur, &mut raw, depth > 0);
            }
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut raw, depth > 0);

    raw.into_iter()
        .enumerate()
        .filter(|(i, (t, in_paren))| {
            !(is_locale(t)
                || (*i > 0 && is_arch(t))
                || (*in_paren
                    && matches!(
                        t.as_str(),
                        "user"
                            | "users"
                            | "current"
                            | "all"
                            | "machine"
                            | "per-user"
                            | "per-machine"
                    )))
        })
        .map(|(_, (t, _))| t)
        .collect()
}

/// Cắt dấu câu ở hai đầu token, tách hậu tố kiến trúc dính ("7-x64" → "7"); bỏ token không có chữ/số.
fn tidy_token(token: &str) -> Option<String> {
    let mut t = token
        .trim_end_matches(['.', '-', '_'])
        .trim_start_matches(['-', '_']);
    if t == "&" {
        return Some("and".into());
    }
    for suffix in [
        "-x64", "_x64", "-x86", "_x86", "-arm64", "-amd64", "-64bit", "-32bit",
    ] {
        if let Some(rest) = t.strip_suffix(suffix)
            && !rest.is_empty()
        {
            t = rest;
            break;
        }
    }
    t.chars().any(char::is_alphanumeric).then(|| t.to_string())
}

fn is_arch(t: &str) -> bool {
    matches!(
        t,
        "x64"
            | "x86"
            | "x86_64"
            | "x64-bit"
            | "64-bit"
            | "32-bit"
            | "64bit"
            | "32bit"
            | "amd64"
            | "arm64"
            | "win64"
            | "win32"
    )
}

/// Mã ngôn ngữ/thị trường dạng "en-us".
fn is_locale(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 5 && b[2] == b'-' && [b[0], b[1], b[3], b[4]].iter().all(u8::is_ascii_lowercase)
}

/// Số phiên bản: "23.01", "126.0.6478.127", "v2", "v1.2". Số trơn ("365", "2022") không tính.
fn is_version(t: &str) -> bool {
    let digits = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_digit())
            && s.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    match t.strip_prefix('v') {
        Some(rest) => digits(rest),
        None => digits(t) && t.contains('.'),
    }
}

const W_NORMAL: u32 = 4;
const W_WEAK: u32 = 1;

/// Từ nối: bỏ khi so mờ.
const STOP_WORDS: &[&str] = &["and", "for", "the", "of", "by"];

/// Từ phụ: ấn bản. Nặng ít khi so mờ.
const WEAK_WORDS: &[&str] = &[
    "pro",
    "professional",
    "standard",
    "enterprise",
    "community",
    "edition",
    "home",
    "business",
    "ultimate",
    "personal",
    "premium",
    "free",
    "plus",
    "version",
    "app",
    "apps",
];

/// Từ chỉ thành phần/biến thể của một app khác: tên có mà khóa không có thì không ghép.
const COMPONENT_WORDS: &[&str] = &[
    "add-in",
    "addin",
    "add-ins",
    "add-on",
    "addon",
    "plugin",
    "plug-in",
    "plugins",
    "extension",
    "extensions",
    "helper",
    "host",
    "service",
    "updater",
    "update",
    "launcher",
    "runtime",
    "redistributable",
    "redist",
    "driver",
    "drivers",
    "sdk",
    "beta",
    "dev",
    "canary",
    "nightly",
    "insider",
    "preview",
    "installer",
    "server",
    "connector",
    "toolbar",
    "proofing",
];

/// Hậu tố pháp nhân/từ chung trong publisher, bỏ khi so với hãng trong mã.
const PUBLISHER_NOISE: &[&str] = &[
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "co",
    "gmbh",
    "software",
    "technologies",
    "limited",
    "company",
    "foundation",
    "the",
    "sa",
    "ag",
    "bv",
];

fn fuzzy_tokens(normalized: &str) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = Vec::new();
    for t in normalized.split(' ').filter(|t| !t.is_empty()) {
        if is_version(t) || STOP_WORDS.contains(&t) || out.iter().any(|(o, _)| o == t) {
            continue;
        }
        let weak = WEAK_WORDS.contains(&t) || t.chars().all(|c| c.is_ascii_digit());
        out.push((t.to_string(), if weak { W_WEAK } else { W_NORMAL }));
    }
    out
}

/// Chỉ chữ và số, chữ thường.
fn compact(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect()
}

fn token_eq(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (ca, cb) = (compact(a), compact(b));
    ca.chars().count() >= 3 && ca == cb
}

fn publisher_tokens(publisher: &str) -> Vec<String> {
    clean_tokens(publisher)
        .iter()
        .map(|t| compact(t))
        .filter(|t| t.len() >= 3 && !PUBLISHER_NOISE.contains(&t.as_str()))
        .collect()
}

/// Publisher khớp hãng (đoạn đầu của mã winget)?
fn publisher_matches(publisher: &[String], id: &str) -> bool {
    let vendor = compact(&id.split('.').next().unwrap_or_default().to_lowercase());
    if vendor.len() < 3 {
        return false;
    }
    publisher
        .iter()
        .any(|t| *t == vendor || vendor.starts_with(t.as_str()) || t.starts_with(&vendor))
}

fn score_key(
    name: &[(String, u32)],
    name_compact: &str,
    key: &FuzzyKey,
    publisher: Option<&[String]>,
) -> Option<u8> {
    let has = |tokens: &[(String, u32)], t: &str| tokens.iter().any(|(k, _)| token_eq(k, t));
    // Tên là phần bổ trợ/biến thể mà khóa không nói tới: không phải cùng app.
    if name
        .iter()
        .any(|(t, _)| COMPONENT_WORDS.contains(&t.as_str()) && !has(&key.tokens, t))
    {
        return None;
    }
    // Phần trăm giống, 0–100.
    let similarity = if name_compact.chars().count() >= 4 && *name_compact == key.compact {
        95
    } else {
        let mut common = 0;
        let mut strong = false;
        for (t, w) in name {
            if has(&key.tokens, t) {
                common += w;
                strong |= *w == W_NORMAL;
            }
        }
        if !strong {
            return None;
        }
        let total: u32 = name.iter().chain(&key.tokens).map(|(_, w)| w).sum();
        let union = total - common;
        common * 100 / union.max(1)
    };
    let mut score = i64::from(similarity) * i64::from(FUZZY_MAX) / 100;
    if let Some(p) = publisher.filter(|p| !p.is_empty()) {
        score += if publisher_matches(p, &key.id) {
            5
        } else {
            -15
        };
    }
    u8::try_from(score.clamp(0, i64::from(FUZZY_MAX))).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_and_locale_tokens() {
        assert!(is_version("23.01") && is_version("v2") && is_version("126.0.6478.127"));
        assert!(!is_version("365") && !is_version("7-zip") && !is_version("vlc"));
        assert!(is_locale("en-us") && is_locale("vi-vn") && !is_locale("cpu-z"));
    }

    #[test]
    fn publisher_vendor_match() {
        let p = publisher_tokens("Zoom Video Communications, Inc.");
        assert!(publisher_matches(&p, "Zoom.Zoom"));
        assert!(!publisher_matches(&p, "Microsoft.Teams"));
        let p = publisher_tokens("AnyDesk Software GmbH");
        assert!(publisher_matches(&p, "AnyDeskSoftware.AnyDesk"));
        // "git" nằm trong "digital" nhưng không phải cùng hãng.
        assert!(!publisher_matches(
            &publisher_tokens("Digital Ltd"),
            "Git.Git"
        ));
    }
}
