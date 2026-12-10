//! P4-4: heuristic cho app chưa có quy tắc: khớp Publisher/DisplayName với thư mục AppData/ProgramData
//! và `HKCU\Software\<Publisher>`.
//!
//! Hàm thuần: tầng gọi liệt kê tên thư mục con (hai cấp) của `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%` và tên
//! khóa con (hai cấp) của `HKCU\Software` trên máy nguồn ([`Listing`]); module này chọn tên nào **có thể** thuộc app
//! ([`guess`]) và dựng một [`AppRule`] đoán ([`guess_rule`]) để engine quy tắc (P4-3) giải theo từng user như quy tắc
//! thường. Mọi mục sinh ra từ quy tắc đoán vào `AppRecord::guessed`: máy nguồn mặc định không tích, GUI ghi "đoán"
//! (ADR 0013 mục 1).
//!
//! Khớp theo **từ nguyên vẹn** (không khớp chuỗi con): tên được tách thành từ (chữ/số), bỏ từ vô nghĩa của tên công
//! ty ([`NOISE_TOKENS`]) rồi so cả dãy từ. Vì vậy `Git` không khớp `GitHub`, `Zoom` không khớp `ZoomIt`, `Visual Studio
//! Code` không khớp `Code`.
//!
//! Một tên thư mục/khóa khớp app khi:
//! 1. **Tên app**: dãy từ của nó bằng dãy từ của `DisplayName` (đã bỏ phiên bản, kiến trúc: `normalize_name`).
//! 2. **Thương hiệu**: dãy từ của nó bằng dãy từ của `Publisher`, hoặc là phần đầu của **cả** `Publisher` lẫn
//!    `DisplayName` (thư mục `Zoom` cho app `Zoom Workplace` của `Zoom Video Communications`). Khi đó xét tiếp các con:
//!    con có tên là tên app, hoặc phần còn lại của tên app sau thương hiệu (`Mozilla\Firefox` cho `Mozilla Firefox`),
//!    được chọn thay cho cả thư mục thương hiệu; không con nào khớp thì chọn cả thư mục thương hiệu.
//!
//! Không bao giờ chọn: tên ngắn hơn [`MIN_KEY_CHARS`] ký tự sau khi ghép; tên trong [`EXCLUDED_NAMES`] (`Microsoft`,
//! `Windows`, `Packages`, `Temp`, `Programs`, `Classes`, `Policies`, `Wow6432Node`…). Mọi khóa trong `BLOCKED_KEYS`
//! dưới `Software` của hive user (`tos-win::regkey`) đều nằm dưới `Software\Classes`, `Software\Policies` hay
//! `Software\Microsoft`, nên không khóa đoán nào chạm tới (test kiểm); bộ áp vẫn tự chặn khi ghi.
//!
//! Không đọc máy, không log tên app hay tên thư mục (ADR 0013 mục 9).

use crate::rules::AppRule;
use crate::scan::normalize_name;

/// Tên ghép (bỏ dấu cách) ngắn hơn mức này không bao giờ được chọn.
pub const MIN_KEY_CHARS: usize = 3;
/// Số mục đoán tối đa cho một app (thừa thì bỏ phần sau, theo thứ tự [`guess`]).
pub const MAX_GUESSES: usize = 8;
/// Nguồn ghi vào [`AppRule::source`] của quy tắc đoán.
pub const HEURISTIC_SOURCE: &str = "tos-heuristic";

/// Tên (đã ghép, chữ thường) không bao giờ được chọn, ở mọi cấp: thư mục và khóa của Windows hay dùng chung.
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

/// Từ vô nghĩa trong tên công ty, bỏ trước khi so (mọi phía: tên app, publisher, thư mục).
pub const NOISE_TOKENS: &[&str] = &[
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
    "software",
    "technologies",
    "technology",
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
    /// Tên thư mục/khóa là tên app.
    Name,
    /// Thư mục/khóa thương hiệu, con mang tên app.
    BrandChild,
    /// Cả thư mục/khóa thương hiệu (không con nào mang tên app).
    Brand,
}

/// Một mục đoán: `rel` là một hoặc hai tên, đúng chữ như trên máy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guess {
    pub base: Base,
    pub rel: Vec<String>,
    pub via: Via,
}

/// Tách thành từ chữ thường (chữ/số Unicode), bỏ [`NOISE_TOKENS`].
pub fn tokens(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty() && !NOISE_TOKENS.contains(t))
        .map(str::to_string)
        .collect()
}

/// Tên dùng được để so: đủ dài, không bị loại. `None` = không bao giờ chọn.
fn usable(t: &[String]) -> Option<String> {
    let key = t.concat();
    (key.chars().count() >= MIN_KEY_CHARS && !EXCLUDED_NAMES.contains(&key.as_str())).then_some(key)
}

fn starts_with(long: &[String], short: &[String]) -> bool {
    !short.is_empty() && long.len() > short.len() && long[..short.len()] == *short
}

struct App {
    name: Vec<String>,
    name_key: Option<String>,
    publisher: Vec<String>,
}

impl App {
    fn new(display_name: &str, publisher: Option<&str>) -> Self {
        let name = tokens(&normalize_name(display_name));
        let name_key = usable(&name);
        Self {
            name,
            name_key,
            publisher: publisher.map(tokens).unwrap_or_default(),
        }
    }

    fn is_name(&self, t: &[String]) -> bool {
        self.name_key.is_some() && usable(t) == self.name_key
    }

    /// Thư mục thương hiệu: trả phần còn lại của tên app sau thương hiệu (có thể rỗng).
    fn brand_rest(&self, t: &[String]) -> Option<Vec<String>> {
        usable(t)?;
        let is_publisher = !self.publisher.is_empty() && t == self.publisher.as_slice();
        let prefix_of_both = starts_with(&self.publisher, t) && starts_with(&self.name, t);
        if !is_publisher && !prefix_of_both {
            return None;
        }
        let rest = if starts_with(&self.name, t) {
            self.name[t.len()..].to_vec()
        } else if starts_with(&self.name, &self.publisher) {
            self.name[self.publisher.len()..].to_vec()
        } else {
            vec![]
        };
        Some(rest)
    }
}

/// Mục đoán cho app `display_name` (`publisher` nếu có), theo thứ tự gốc `Roaming`, `Local`, `ProgramData`,
/// `HkcuSoftware` rồi thứ tự trong `listing`; không trùng (không phân biệt hoa thường); tối đa [`MAX_GUESSES`].
pub fn guess(display_name: &str, publisher: Option<&str>, listing: &Listing) -> Vec<Guess> {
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
        if !dup && out.len() < MAX_GUESSES {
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
            let rest_key = usable(&rest);
            let kids: Vec<&String> = e
                .children
                .iter()
                .filter(|c| {
                    let ct = tokens(c);
                    app.is_name(&ct) || (rest_key.is_some() && usable(&ct) == rest_key)
                })
                .collect();
            if kids.is_empty() {
                push(Guess {
                    base,
                    rel: vec![e.name.clone()],
                    via: Via::Brand,
                });
            }
            for c in kids {
                push(Guess {
                    base,
                    rel: vec![e.name.clone(), c.clone()],
                    via: Via::BrandChild,
                });
            }
        }
    }
    out
}

/// Chuỗi quy tắc của một mục đoán (`%APPDATA%\A\B\`, `HKCU\Software\A\B`).
pub fn rule_text(g: &Guess) -> String {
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

/// Quy tắc đoán cho app: mỗi mục của [`guess`] thành một dòng `files`/`registry`; mục nào không qua
/// [`AppRule::validate`] (tên lạ trên đĩa) thì bỏ. `None` khi không còn mục nào hay tên app không dùng được làm mẫu.
pub fn guess_rule(
    display_name: &str,
    publisher: Option<&str>,
    listing: &Listing,
) -> Option<AppRule> {
    let name = display_name.trim();
    let mut files = Vec::new();
    let mut registry = Vec::new();
    for g in guess(name, publisher, listing) {
        let text = rule_text(&g);
        let (f, r) = if g.base == Base::HkcuSoftware {
            (vec![], vec![text.clone()])
        } else {
            (vec![text.clone()], vec![])
        };
        if rule_with(name, f, r).validate().is_err() {
            continue;
        }
        if g.base == Base::HkcuSoftware {
            registry.push(text);
        } else {
            files.push(text);
        }
    }
    let rule = rule_with(name, files, registry);
    rule.validate().is_ok().then_some(rule)
}
