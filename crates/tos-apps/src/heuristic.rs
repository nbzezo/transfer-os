//! P4-4: heuristic cho app chưa có quy tắc: khớp Publisher/DisplayName với thư mục AppData/ProgramData
//! và `HKCU\Software\<Publisher>`.
//!
//! Hàm thuần: tầng gọi liệt kê tên thư mục con (hai cấp) của `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%` và tên
//! khóa con (hai cấp) của `HKCU\Software` trên máy nguồn ([`Listing`]); module này chọn tên nào **có thể** thuộc app
//! ([`guess`]) và dựng một [`AppRule`] đoán ([`guess_rule`]) để engine quy tắc (P4-3) giải theo từng user như quy tắc
//! thường. Mọi mục sinh ra từ quy tắc đoán vào `AppRecord::guessed`: máy nguồn mặc định không tích, GUI ghi "đoán"
//! (ADR 0013 mục 1). Nối vào luồng dựng manifest là việc của làn C.
//!
//! Khớp theo **dãy từ nguyên vẹn**, không khớp chuỗi con, không ghép từ: tên được tách thành từ ở khoảng trắng và
//! [`SEPARATORS`] (mọi ký tự khác thuộc từ, kể cả `.`, `+`, `#`, dấu kết hợp; chữ thường) rồi so cả dãy. Vì vậy `Git`
//! không khớp `GitHub`, `Zoom` không khớp `ZoomIt`, `Visual Studio Code` không khớp `Code`, `Notepad` không khớp
//! `Notepad++`, `.NET` không khớp `NET`, `Foo Bar` không khớp `FooBar`. Tên app và tên thư mục giữ đủ mọi từ; chỉ
//! `Publisher` bỏ từ pháp nhân ở đầu và cuối ([`LEGAL_SUFFIXES`]: `The`, `Inc.`, `LLC`, `Công ty Cổ phần`…).
//!
//! Một thư mục/khóa (cấp một) được chọn khi:
//! 1. **Tên app**: dãy từ của nó bằng dãy từ của `DisplayName` (đã bỏ phiên bản, kiến trúc: `normalize_name`).
//!    Thư mục **có thể là của hãng** không bao giờ được lấy nguyên, kể cả khi tên app trùng: dãy từ (đã bỏ từ pháp
//!    nhân) của nó là một đoạn liên tiếp của `Publisher` (`Acme` với `Acme Software Inc.`), hay chỉ gồm từ pháp nhân.
//! 2. **Con của thư mục hãng**: thư mục cấp một là **hãng** (dãy từ bằng `Publisher`, hoặc là phần đầu của **cả**
//!    `Publisher` lẫn `DisplayName`), và **con** của nó có tên là tên app, hoặc phần còn lại của tên app sau tên hãng
//!    (`Mozilla\Firefox` cho `Mozilla Firefox`). Chỉ con đó được chọn. **Không bao giờ** chọn cả thư mục hãng: nó có thể
//!    chứa dữ liệu của app khác cùng hãng hay bí mật dùng chung (Codex P4-4 vòng 1).
//!
//! Không bao giờ chọn: tên có tổng dưới [`MIN_KEY_CHARS`] ký tự chữ; tên mà dãy từ ghép lại nằm trong
//! [`EXCLUDED_NAMES`] (`Microsoft`, `Windows`, `Packages`, `Temp`, `Programs`, `Classes`, `Policies`, `Wow6432Node`…), ở
//! cả hai cấp, nên khóa đoán không bao giờ nằm dưới `Software\Classes`, `Software\Policies` hay `Software\Microsoft` —
//! nơi các mẫu `BLOCKED_KEYS` hiện có dưới `Software` của hive user (`tos-win::regkey`). Test đối chiếu `blocked_reason`
//! trên Windows với các khóa đoán mẫu; danh sách chặn đổi thì bộ áp vẫn tự chặn khi ghi. Tên app chứa `*` không có quy tắc đoán (`display_match` là mẫu glob, không có
//! cách thoát `*`).
//!
//! Đánh đổi có chủ ý (thận trọng): app cùng tên với hãng hay phần đầu tên hãng (`Notepad++` của `Notepad++ Team`,
//! `Slack` của `Slack Technologies`) không được lấy nguyên thư mục cùng tên, vì thư mục đó có thể chứa dữ liệu app khác
//! cùng hãng; chỉ con mang tên app được chọn. App phổ biến loại này cần quy tắc riêng trong `rules/apps/`.
//!
//! Hạn chế: không chuẩn hóa Unicode (NFC/NFD khác nhau), như `glob_match`; chữ hoa/thường theo `to_lowercase` của Rust.
//!
//! Không đọc máy, không log tên app hay tên thư mục (ADR 0013 mục 9).

use std::collections::HashSet;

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

/// Dấu tách từ (ngoài khoảng trắng). Mọi ký tự khác thuộc từ, kể cả `.`, `+`, `#` và dấu kết hợp: `.NET` khác `NET`,
/// `Notepad++` khác `Notepad`, chữ Việt dạng NFD không bị cắt đôi.
pub const SEPARATORS: &[char] = &[
    '-', '_', ',', ';', ':', '(', ')', '[', ']', '{', '}', '/', '\\', '|', '"', '!', '?',
];

fn is_separator(c: char) -> bool {
    c.is_whitespace() || c.is_control() || SEPARATORS.contains(&c)
}

/// Tách thành từ chữ thường. Giữ mọi từ (không bỏ từ nào).
pub fn tokens(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(is_separator)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn legal(t: &str) -> bool {
    LEGAL_SUFFIXES.contains(&t.trim_end_matches('.'))
}

/// Bỏ các từ pháp nhân ([`LEGAL_SUFFIXES`], có hay không dấu `.` cuối) ở **đầu** và **cuối** dãy từ; từ pháp nhân nằm
/// giữa và mọi từ khác giữ nguyên chữ (kể cả dấu).
fn strip_legal(t: &[String]) -> &[String] {
    let start = t.iter().position(|w| !legal(w)).unwrap_or(t.len());
    let end = t.iter().rposition(|w| !legal(w)).map_or(start, |i| i + 1);
    &t[start..end.max(start)]
}

/// Từ của `Publisher`, đã bỏ các từ pháp nhân ở đầu và cuối (`The …`, `Công ty Cổ phần …`, `… Inc.`, `… Co., Ltd.`).
pub fn publisher_tokens(s: &str) -> Vec<String> {
    strip_legal(&tokens(s)).to_vec()
}

/// Dãy từ dùng được để so: đủ chữ/số, không bị loại (so loại trên phần chữ/số ghép lại, nên `Microsoft.` hay
/// `Wow6432Node` cũng bị loại).
fn usable(t: &[String]) -> bool {
    let key: String = t.concat().chars().filter(|c| c.is_alphanumeric()).collect();
    key.chars().count() >= MIN_KEY_CHARS && !EXCLUDED_NAMES.contains(&key.as_str())
}

fn proper_prefix(long: &[String], short: &[String]) -> bool {
    !short.is_empty() && long.len() > short.len() && long[..short.len()] == *short
}

struct App {
    name: Vec<String>,
    /// Publisher đã bỏ từ pháp nhân ở đầu/cuối (có thể rỗng: publisher `Company`).
    publisher: Vec<String>,
    /// Publisher nguyên từ.
    publisher_raw: Vec<String>,
}

impl App {
    fn new(display_name: &str, publisher: Option<&str>) -> Self {
        Self {
            name: tokens(&normalize_name(display_name)),
            publisher: publisher.map(publisher_tokens).unwrap_or_default(),
            publisher_raw: publisher.map(tokens).unwrap_or_default(),
        }
    }

    /// `t` là tên hãng (publisher), so sau khi bỏ từ pháp nhân ở **cả hai** phía: thư mục `Acme Inc.` là thư mục của
    /// hãng `Acme`, `Acme LLC` hay `Acme Inc.`; hoặc bằng nguyên từ publisher. Publisher chỉ gồm từ pháp nhân
    /// (`Company`, `The Company`) rút thành rỗng: khi đó mọi `t` là một đoạn liên tiếp của publisher gốc, hay cũng chỉ
    /// gồm từ pháp nhân (`Company LLC`), đều là thư mục hãng (không lấy nguyên, chỉ xét con mang tên app).
    fn is_publisher(&self, t: &[String]) -> bool {
        if t.is_empty() || self.publisher_raw.is_empty() {
            return false;
        }
        if self.publisher.is_empty() {
            return strip_legal(t).is_empty()
                || self.publisher_raw.windows(t.len()).any(|w| w == t);
        }
        strip_legal(t) == self.publisher.as_slice() || t == self.publisher_raw.as_slice()
    }

    /// `t` **có thể** là thư mục hãng, nên không bao giờ được lấy nguyên: (khi có publisher) dãy từ đã bỏ pháp nhân
    /// của nó là một đoạn liên tiếp của publisher gốc (`Acme` với `Acme Software Inc.`), hay chỉ gồm từ pháp nhân
    /// (`Company LLC`); hoặc [`App::is_publisher`].
    fn brand_like(&self, t: &[String]) -> bool {
        if self.publisher_raw.is_empty() {
            return false;
        }
        let st = strip_legal(t);
        st.is_empty()
            || self.publisher_raw.windows(st.len()).any(|w| w == st)
            || self.is_publisher(t)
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
        let is_publisher = self.is_publisher(t);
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
    guess_where(display_name, publisher, listing, |_| true)
}

/// Như [`guess`] nhưng chỉ nhận mục qua `accept`; dừng ngay khi đủ [`MAX_GUESSES`] mục được nhận.
fn guess_where(
    display_name: &str,
    publisher: Option<&str>,
    listing: &Listing,
    accept: impl Fn(&Guess) -> bool,
) -> Vec<Guess> {
    let app = App::new(display_name, publisher);
    let mut out: Vec<Guess> = Vec::new();
    let mut seen: HashSet<(Base, Vec<String>)> = HashSet::new();
    // Trả `false` khi đã đủ.
    let mut push = |g: Guess| {
        if out.len() >= MAX_GUESSES {
            return false;
        }
        let key = (g.base, g.rel.iter().map(|r| r.to_lowercase()).collect());
        if !seen.contains(&key) && accept(&g) {
            seen.insert(key);
            out.push(g);
        }
        out.len() < MAX_GUESSES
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
            // Thư mục có thể là của hãng (kể cả khi tên app trùng) không bao giờ được lấy nguyên.
            if app.is_name(&t) && !app.brand_like(&t) {
                if !push(Guess {
                    base,
                    rel: vec![e.name.clone()],
                    via: Via::Name,
                }) {
                    return out;
                }
                continue;
            }
            let Some(rest) = app.brand_rest(&t) else {
                continue;
            };
            for c in &e.children {
                if app.is_child(&tokens(c), rest)
                    && !push(Guess {
                        base,
                        rel: vec![e.name.clone(), c.clone()],
                        via: Via::BrandChild,
                    })
                {
                    return out;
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
    let valid = |g: &Guess| {
        if g.rel
            .iter()
            .any(|r| r.trim().is_empty() || r.contains('\\'))
        {
            return false;
        }
        let text = rule_text(g);
        let one = if g.base == Base::HkcuSoftware {
            rule_with(name, vec![], vec![text])
        } else {
            rule_with(name, vec![text], vec![])
        };
        one.validate().is_ok()
    };
    let mut files = Vec::new();
    let mut registry = Vec::new();
    for g in guess_where(name, publisher, listing, valid) {
        if g.base == Base::HkcuSoftware {
            registry.push(rule_text(&g));
        } else {
            files.push(rule_text(&g));
        }
    }
    let rule = rule_with(name, files, registry);
    rule.validate().is_ok().then_some(rule)
}
