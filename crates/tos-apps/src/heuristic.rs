//! P4-4: heuristic cho app chưa có quy tắc: khớp Publisher/DisplayName với thư mục AppData/ProgramData
//! và `HKCU\Software\<Publisher>`.
//!
//! Hàm thuần: tầng gọi liệt kê tên thư mục con (hai cấp) của `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%` và tên
//! khóa con (hai cấp) của `HKCU\Software` trên máy nguồn ([`Listing`]); module này chọn tên nào **có thể** thuộc app
//! ([`guess`]) và dựng một [`AppRule`] đoán ([`guess_rule`]) để engine quy tắc (P4-3) giải theo từng user như quy tắc
//! thường. Mọi mục sinh ra từ quy tắc đoán vào `AppRecord::guessed`: máy nguồn mặc định không tích, GUI ghi "đoán"
//! (ADR 0013 mục 1). Nối vào luồng dựng manifest là việc của làn C.
//!
//! Khớp theo **dãy từ nguyên vẹn**, không khớp chuỗi con, không ghép từ: tên được tách thành từ (chữ, số, dấu kết hợp,
//! `+`, `#`; chữ thường) rồi so cả dãy. Vì vậy `Git` không khớp `GitHub`, `Zoom` không khớp `ZoomIt`, `Visual Studio
//! Code` không khớp `Code`, `Notepad` không khớp `Notepad++`, `Foo Bar` không khớp `FooBar`. Tên app và tên thư mục
//! giữ đủ mọi từ; chỉ `Publisher` bỏ hậu tố pháp nhân ([`LEGAL_SUFFIXES`]: `Inc.`, `LLC`, `Công ty Cổ phần`…).
//!
//! Một thư mục/khóa (cấp một) được chọn khi:
//! 1. **Tên app**: dãy từ của nó bằng dãy từ của `DisplayName` (đã bỏ phiên bản, kiến trúc: `normalize_name`).
//! 2. **Con của thư mục hãng**: thư mục cấp một là **hãng** (dãy từ bằng `Publisher`, hoặc là phần đầu của **cả**
//!    `Publisher` lẫn `DisplayName`), và **con** của nó có tên là tên app, hoặc phần còn lại của tên app sau tên hãng
//!    (`Mozilla\Firefox` cho `Mozilla Firefox`). Chỉ con đó được chọn. **Không bao giờ** chọn cả thư mục hãng: nó có thể
//!    chứa dữ liệu của app khác cùng hãng hay bí mật dùng chung (Codex P4-4 vòng 1).
//!
//! Không bao giờ chọn: tên có tổng dưới [`MIN_KEY_CHARS`] ký tự chữ; tên mà dãy từ ghép lại nằm trong
//! [`EXCLUDED_NAMES`] (`Microsoft`, `Windows`, `Packages`, `Temp`, `Programs`, `Classes`, `Policies`, `Wow6432Node`…), ở
//! cả hai cấp. Mọi mẫu `BLOCKED_KEYS` dưới `Software` của hive user (`tos-win::regkey`) đều nằm dưới `Software\Classes`,
//! `Software\Policies` hay `Software\Microsoft`, nên không khóa đoán nào chạm tới (test đối chiếu `blocked_reason` trên
//! Windows); bộ áp vẫn tự chặn khi ghi. Tên app chứa `*` không có quy tắc đoán (`display_match` là mẫu glob, không có
//! cách thoát `*`).
//!
//! Hạn chế: không chuẩn hóa Unicode (NFC/NFD khác nhau), như `glob_match`; chữ hoa/thường theo `to_lowercase` của Rust.
//!
//! Không đọc máy, không log tên app hay tên thư mục (ADR 0013 mục 9).

use crate::rules::AppRule;
use crate::scan::normalize_name;

/// Tên có tổng số ký tự chữ (mọi từ) dưới mức này không bao giờ được chọn.
pub const MIN_KEY_CHARS: usize = 3;
/// Số mục đoán tối đa cho một app (thừa thì bỏ phần sau, theo thứ tự [`guess`]).
pub const MAX_GUESSES: usize = 8;
/// Nguồn ghi vào [`AppRule::source`] của quy tắc đoán.
pub const HEURISTIC_SOURCE: &str = "tos-heuristic";

/// Tên (các từ ghép lại, chữ thường) không bao giờ được chọn, ở mọi cấp: thư mục và khóa của Windows hay dùng chung.
pub const EXCLUDED_NAMES: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "temp",
    "tmp",
    "programs",
    "classes",
    "policies",
    "wow6432node",
    "appdata",
    "local",
    "locallow",
    "roaming",
    "cache",
    "caches",
    "crashdumps",
    "virtualstore",
    "commonfiles",
    "installer",
    "packagecache",
    "clients",
    "registeredapplications",
];

/// Hậu tố pháp nhân bỏ khỏi `Publisher` (chỉ `Publisher`, không bỏ khỏi tên app hay tên thư mục).
pub const LEGAL_SUFFIXES: &[&str] = &[
    "the",
    "inc",
    "corp",
    "corporation",
    "co",
    "company",
    "ltd",
    "limited",
    "llc",
    "plc",
    "gmbh",
    "ag",
    "bv",
    "srl",
    "pty",
    "jsc",
    "công",
    "ty",
    "cổ",
    "phần",
    "tnhh",
];

/// Gốc của một mục đoán.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Base {
    /// `%APPDATA%` (AppData\Roaming) của từng user.
    Roaming,
    /// `%LOCALAPPDATA%` của từng user.
    Local,
    /// `%PROGRAMDATA%`.
    ProgramData,
    /// `HKCU\Software` của từng user.
    HkcuSoftware,
}

/// Một thư mục/khóa con trực tiếp của gốc, kèm tên các con của nó (cấp hai).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub children: Vec<String>,
}

impl Entry {
    pub fn new(name: &str, children: &[&str]) -> Self {
        Self {
            name: name.into(),
            children: children.iter().map(|c| c.to_string()).collect(),
        }
    }
}

/// Tên thư mục/khóa thấy trên máy nguồn (hợp của mọi user nguồn), theo gốc.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub roaming: Vec<Entry>,
    pub local: Vec<Entry>,
    pub program_data: Vec<Entry>,
    pub hkcu_software: Vec<Entry>,
}

/// Vì sao chọn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Tên thư mục/khóa cấp một là tên app.
    Name,
    /// Con (cấp hai) mang tên app, dưới thư mục/khóa của hãng.
    BrandChild,
}

/// Một mục đoán: `rel` là một hoặc hai tên, đúng chữ như trên máy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guess {
    pub base: Base,
    pub rel: Vec<String>,
    pub via: Via,
}

fn is_word_char(c: char) -> bool {
    // Dấu kết hợp (U+0300–U+036F) thuộc từ: chữ Việt dạng NFD không bị cắt đôi.
    c.is_alphanumeric() || matches!(c, '+' | '#' | '\u{300}'..='\u{36f}')
}

/// Tách thành từ chữ thường. Giữ mọi từ (không bỏ từ nào).
pub fn tokens(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !is_word_char(c))
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Từ của `Publisher`, đã bỏ [`LEGAL_SUFFIXES`].
pub fn publisher_tokens(s: &str) -> Vec<String> {
    tokens(s)
        .into_iter()
        .filter(|t| !LEGAL_SUFFIXES.contains(&t.as_str()))
        .collect()
}

/// Dãy từ dùng được để so: đủ dài, không bị loại.
fn usable(t: &[String]) -> bool {
    let key = t.concat();
    key.chars().filter(|c| c.is_alphanumeric()).count() >= MIN_KEY_CHARS
        && !EXCLUDED_NAMES.contains(&key.as_str())
}

fn proper_prefix(long: &[String], short: &[String]) -> bool {
    !short.is_empty() && long.len() > short.len() && long[..short.len()] == *short
}

struct App {
    name: Vec<String>,
    publisher: Vec<String>,
}

impl App {
    fn new(display_name: &str, publisher: Option<&str>) -> Self {
        Self {
            name: tokens(&normalize_name(display_name)),
            publisher: publisher.map(publisher_tokens).unwrap_or_default(),
        }
    }

    /// Dãy từ `t` là tên app.
    fn is_name(&self, t: &[String]) -> bool {
        usable(t) && usable(&self.name) && t == self.name.as_slice()
    }

    /// `t` là tên hãng: trả phần còn lại của tên app sau tên hãng (có thể rỗng).
    fn brand_rest(&self, t: &[String]) -> Option<&[String]> {
        if !usable(t) {
            return None;
        }
        let is_publisher = !self.publisher.is_empty() && t == self.publisher.as_slice();
        let prefix_of_both = proper_prefix(&self.publisher, t) && proper_prefix(&self.name, t);
        if !is_publisher && !prefix_of_both {
            return None;
        }
        Some(if proper_prefix(&self.name, t) {
            &self.name[t.len()..]
        } else {
            &[]
        })
    }

    /// Con `c` của thư mục hãng mang tên app (`rest` = phần tên app sau tên hãng).
    fn is_child(&self, c: &[String], rest: &[String]) -> bool {
        self.is_name(c) || (usable(c) && usable(rest) && c == rest)
    }
}

/// Mục đoán cho app `display_name` (`publisher` nếu có), theo thứ tự gốc `Roaming`, `Local`, `ProgramData`,
/// `HkcuSoftware` rồi thứ tự trong `listing`; không trùng (không phân biệt hoa thường); tối đa [`MAX_GUESSES`].
pub fn guess(display_name: &str, publisher: Option<&str>, listing: &Listing) -> Vec<Guess> {
    guess_up_to(display_name, publisher, listing, MAX_GUESSES)
}

fn guess_up_to(
    display_name: &str,
    publisher: Option<&str>,
    listing: &Listing,
    cap: usize,
) -> Vec<Guess> {
    let app = App::new(display_name, publisher);
    let mut out: Vec<Guess> = Vec::new();
    let mut push = |g: Guess| {
        let dup = out.iter().any(|o| {
            o.base == g.base
                && o.rel.len() == g.rel.len()
                && o.rel
                    .iter()
                    .zip(&g.rel)
                    .all(|(a, b)| a.to_lowercase() == b.to_lowercase())
        });
        if !dup && out.len() < cap {
            out.push(g);
        }
    };
    let bases = [
        (Base::Roaming, &listing.roaming),
        (Base::Local, &listing.local),
        (Base::ProgramData, &listing.program_data),
        (Base::HkcuSoftware, &listing.hkcu_software),
    ];
    for (base, entries) in bases {
        for e in entries.iter() {
            let t = tokens(&e.name);
            if app.is_name(&t) {
                push(Guess {
                    base,
                    rel: vec![e.name.clone()],
                    via: Via::Name,
                });
                continue;
            }
            let Some(rest) = app.brand_rest(&t) else {
                continue;
            };
            for c in &e.children {
                if app.is_child(&tokens(c), rest) {
                    push(Guess {
                        base,
                        rel: vec![e.name.clone(), c.clone()],
                        via: Via::BrandChild,
                    });
                }
            }
        }
    }
    out
}

/// Chuỗi quy tắc của một mục đoán (`%APPDATA%\A\B\`, `HKCU\Software\A\B`); [`guess_rule`] kiểm bằng
/// [`AppRule::validate`] trước khi dùng.
fn rule_text(g: &Guess) -> String {
    let rel = g.rel.join("\\");
    match g.base {
        Base::Roaming => format!("%APPDATA%\\{rel}\\"),
        Base::Local => format!("%LOCALAPPDATA%\\{rel}\\"),
        Base::ProgramData => format!("%PROGRAMDATA%\\{rel}\\"),
        Base::HkcuSoftware => format!("HKCU\\Software\\{rel}"),
    }
}

fn rule_with(name: &str, files: Vec<String>, registry: Vec<String>) -> AppRule {
    AppRule {
        name: name.to_string(),
        category: "Guessed".into(),
        display_match: vec![name.to_string()],
        always: false,
        winget_id: None,
        files,
        exclude: vec![],
        registry,
        sensitive: false,
        stop_processes: vec![],
        notes: vec![],
        license: None,
        post: vec![],
        source: HEURISTIC_SOURCE.into(),
    }
}

/// Quy tắc đoán cho app: mỗi mục đoán (như [`guess`]) thành một dòng `files`/`registry`. Mục nào có tên thành phần rỗng,
/// chứa `\` hay không qua [`AppRule::validate`] (tên lạ trên đĩa) thì bỏ; giới hạn [`MAX_GUESSES`] áp **sau** khi bỏ, nên
/// mục hỏng không đẩy mục hợp lệ ra ngoài. `None` khi không còn mục nào, hay tên app chứa `*`
/// (không biểu diễn được đúng tên trong `display_match`) hoặc không dùng được làm mẫu.
pub fn guess_rule(
    display_name: &str,
    publisher: Option<&str>,
    listing: &Listing,
) -> Option<AppRule> {
    let name = display_name.trim();
    if name.contains('*') {
        return None;
    }
    let mut files = Vec::new();
    let mut registry = Vec::new();
    for g in guess_up_to(name, publisher, listing, usize::MAX) {
        if files.len() + registry.len() >= MAX_GUESSES {
            break;
        }
        if g.rel
            .iter()
            .any(|r| r.trim().is_empty() || r.contains('\\'))
        {
            continue;
        }
        let text = rule_text(&g);
        let key = g.base == Base::HkcuSoftware;
        let one = if key {
            rule_with(name, vec![], vec![text.clone()])
        } else {
            rule_with(name, vec![text.clone()], vec![])
        };
        if one.validate().is_err() {
            continue;
        }
        if key {
            registry.push(text);
        } else {
            files.push(text);
        }
    }
    let rule = rule_with(name, files, registry);
    rule.validate().is_ok().then_some(rule)
}
