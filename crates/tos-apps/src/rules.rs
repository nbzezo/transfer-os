//! Quy tắc ứng dụng (`rules/apps/*.json`) và engine dùng chúng trên máy nguồn (P4-3):
//!
//! - [`AppRule`]: định dạng một quy tắc, [`AppRule::validate`] kiểm từng trường.
//! - [`RuleSet`]: mọi quy tắc đã đọc; [`RuleSet::match_app`] chọn quy tắc cho tên hiển thị của một app.
//! - [`AppRule::resolve`]: giải biến đường dẫn và khóa registry thành [`RuleTargets`] theo từng user nguồn.
//!
//! Module này không đọc đĩa hay registry của máy (trừ thư mục `rules/`): tầng gọi duyệt file thật
//! (`tos-win::walk`) và đọc khóa (`regkey` của làn W) theo [`RuleTargets`].

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tos_model::{LogicalPath, PathRoot, RegHive, RegView, Sid, UserProfile};

use crate::winget::is_winget_id;

/// Biến được phép ở đầu đường dẫn trong quy tắc. Máy nguồn tự giải theo hồ sơ của từng user.
pub const PATH_VARS: [&str; 6] = [
    "%USERPROFILE%",
    "%APPDATA%",
    "%LOCALAPPDATA%",
    "%PROGRAMDATA%",
    "%PROGRAMFILES%",
    "%PROGRAMFILES(X86)%",
];

/// Số tên tối đa trong `stop_processes` (như `AppRecord::stop_processes`, ADR 0013 mục 1).
pub const MAX_STOP_PROCESSES: usize = 8;
/// Tiến trình hệ thống không bao giờ được đóng: `stop_processes` chứa một tên này (không phân biệt hoa thường)
/// là quy tắc hỏng (ADR 0013 mục 4.7).
pub const SYSTEM_PROCESSES: [&str; 12] = [
    "explorer.exe",
    "svchost.exe",
    "winlogon.exe",
    "csrss.exe",
    "lsass.exe",
    "dwm.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "sihost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
];
/// Số câu tối đa trong `notes`, `post`.
pub const MAX_TEXTS: usize = 8;
/// Số ký tự tối đa của một câu trong `notes`, `post`, `license`.
pub const MAX_TEXT_CHARS: usize = 500;

/// Một quy tắc: app này có những thư mục, khóa registry nào cần mang sang.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AppRule {
    pub name: String,
    /// Nhóm (tiếng Anh, GUI dịch khi hiển thị), ví dụ "Browser".
    pub category: String,
    /// Mẫu `*` khớp toàn bộ `DisplayName` trong khóa Uninstall, không phân biệt hoa thường. Xem [`glob_match`].
    #[serde(default)]
    pub display_match: Vec<String>,
    /// Không gắn với app đã cài (ví dụ khóa SSH): luôn đề xuất nếu thư mục tồn tại.
    #[serde(default)]
    pub always: bool,
    #[serde(default)]
    pub winget_id: Option<String>,
    /// Thư mục/file, bắt đầu bằng một biến trong `PATH_VARS`; kết thúc bằng `\` là thư mục.
    #[serde(default)]
    pub files: Vec<String>,
    /// Đường dẫn con bỏ khỏi `files` (cache, log, bộ nhớ đệm GPU), cùng quy ước biến; phải nằm hẳn dưới
    /// một thư mục trong `files`. Bỏ cả mục đó lẫn mọi thứ bên dưới.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Khóa registry, bắt đầu bằng `HKCU\` hoặc `HKLM\`. `*` là tên khóa thật (ví dụ `Classes\*`), không phải ký tự đại diện.
    #[serde(default)]
    pub registry: Vec<String>,
    /// Chứa bí mật (khóa riêng, token): mặc định không tích, hỏi người dùng.
    #[serde(default)]
    pub sensitive: bool,
    /// Tên file exe (không đường dẫn) phải đóng trên máy đích trước khi chép cài đặt, ví dụ `Zalo.exe`.
    /// Chỉ nằm trong quy tắc, không vào manifest: máy đích tra quy tắc theo tên. Không được là [`SYSTEM_PROCESSES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stop_processes: Vec<String>,
    /// Ghi chú chung cho người dùng (tiếng Việt).
    #[serde(default)]
    pub notes: Vec<String>,
    /// Ghi chú bản quyền/kích hoạt (tiếng Việt), GUI hiện riêng.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Việc người dùng làm tay sau khi chuyển (tiếng Việt), ví dụ "Đăng nhập lại Zalo bằng mã QR.".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post: Vec<String>,
    /// Nguồn của quy tắc, ví dụ "win11migrator@<commit>" hoặc "tos".
    pub source: String,
}

impl AppRule {
    /// Kiểm một quy tắc; trả lý do sai đầu tiên.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.category.trim().is_empty() {
            return Err("thiếu name hoặc category".into());
        }
        if !self.always && self.display_match.is_empty() {
            return Err("cần display_match hoặc always".into());
        }
        for m in &self.display_match {
            if m.replace('*', "").trim().is_empty() || m.chars().any(char::is_control) {
                return Err(format!("mẫu display_match không hợp lệ: {m:?}"));
            }
        }
        // Quy tắc chỉ hướng dẫn (dữ liệu nằm trong token, CSDL của app...): không chép gì, chỉ báo
        // việc làm tay. Khi đó bắt buộc có `post`, để quy tắc không bao giờ rỗng nghĩa.
        if self.files.is_empty() && self.registry.is_empty() && self.post.is_empty() {
            return Err("không có files, registry lẫn post".into());
        }
        let files = self
            .files
            .iter()
            .map(|f| RulePath::parse(f))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(f) = files.iter().find(|f| f.rel.is_empty()) {
            return Err(format!("đường dẫn quá rộng (cả thư mục gốc): {}", f.text));
        }
        for x in &self.exclude {
            let x = RulePath::parse(x)?;
            if !files.iter().any(|f| f.contains(&x)) {
                return Err(format!(
                    "exclude phải nằm dưới một thư mục trong files: {}",
                    x.text
                ));
            }
        }
        for r in &self.registry {
            RuleKey::parse(r)?;
        }
        if let Some(id) = &self.winget_id
            && !is_winget_id(id)
        {
            return Err(format!("winget_id không hợp lệ: {id}"));
        }
        check_processes(&self.stop_processes)?;
        check_texts("notes", &self.notes)?;
        check_texts("post", &self.post)?;
        check_texts("license", self.license.as_slice())?;
        Ok(())
    }

    /// Giải `files`, `exclude`, `registry` thành đường dẫn logic và khóa theo từng user của máy nguồn.
    ///
    /// - `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%` và `HKCU\`: mỗi user trong `users` một mục, theo thứ tự
    ///   của `users`. `%APPDATA%` = `AppData\Roaming`, `%LOCALAPPDATA%` = `AppData\Local` trong hồ sơ.
    /// - `known`: vị trí thật của AppData theo SID khi khác mặc định. Thư mục AppData chuyển chỗ bằng chính sách
    ///   (Folder Redirection) hay khóa Known Folder (`User Shell Folders`) là việc của tầng gọi: tầng gọi đọc
    ///   rồi truyền vào đây; `None` hoặc SID không có trong bản đồ = vị trí mặc định trong hồ sơ.
    ///   Đường dẫn mạng (UNC) không biểu diễn được bằng `LogicalPath`, tầng gọi tự quyết (bỏ hoặc cảnh báo).
    /// - `%PROGRAMDATA%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%` và `HKLM\`: một mục, không gắn user.
    /// - `HKLM\SOFTWARE\WOW6432Node\X` thành `SOFTWARE\X` ở nhánh `RegView::Wow64_32`.
    ///
    /// Mục trùng nhau hoặc nằm trong một thư mục khác của cùng quy tắc bị gộp (không chép hai lần).
    /// Quy tắc không hợp lệ trả lỗi của [`AppRule::validate`].
    pub fn resolve(
        &self,
        users: &[UserProfile],
        known: Option<&KnownFolders>,
    ) -> Result<RuleTargets, String> {
        self.validate()?;
        let mut files: Vec<FileTarget> = Vec::new();
        for f in &self.files {
            let f = RulePath::parse(f)?;
            for (path, owner) in f.resolve(users, known)? {
                files.push(FileTarget {
                    path,
                    is_dir: f.is_dir,
                    owner,
                });
            }
        }
        let files = collapse(files);

        let mut excludes: Vec<LogicalPath> = Vec::new();
        for x in &self.exclude {
            for (path, _) in RulePath::parse(x)?.resolve(users, known)? {
                if !excludes.iter().any(|e| same_path(e, &path)) {
                    excludes.push(path);
                }
            }
        }

        let mut registry: Vec<RegTarget> = Vec::new();
        for r in &self.registry {
            let k = RuleKey::parse(r)?;
            let targets: Vec<RegTarget> = if k.user {
                users
                    .iter()
                    .map(|u| RegTarget {
                        hive: RegHive::User(u.sid.clone()),
                        key: k.key.clone(),
                        view: k.view,
                        owner: Some(u.sid.clone()),
                    })
                    .collect()
            } else {
                vec![RegTarget {
                    hive: RegHive::LocalMachine,
                    key: k.key,
                    view: k.view,
                    owner: None,
                }]
            };
            for t in targets {
                if !registry.contains(&t) {
                    registry.push(t);
                }
            }
        }

        Ok(RuleTargets {
            rule: self.name.clone(),
            files,
            excludes,
            registry,
            sensitive: self.sensitive,
            stop_processes: self.stop_processes.clone(),
            notes: self.notes.clone(),
            post: self.post.clone(),
            license: self.license.clone(),
        })
    }

    /// Mẫu cụ thể nhất của quy tắc khớp tên này; `None` = không khớp.
    fn best_match(&self, display_name: &str) -> Option<Specificity> {
        self.display_match
            .iter()
            .filter(|p| glob_match(p, display_name))
            .map(|p| Specificity::of(p))
            .max()
    }
}

/// Vị trí thật của AppData của một user trên máy nguồn khi khác mặc định (`None` = mặc định trong hồ sơ).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppDataDirs {
    /// `%APPDATA%` (Known Folder `RoamingAppData`).
    pub roaming: Option<LogicalPath>,
    /// `%LOCALAPPDATA%` (Known Folder `LocalAppData`).
    pub local: Option<LogicalPath>,
}

/// Bản đồ Known Folder thật theo SID, do tầng gọi đọc từ máy nguồn. Xem [`AppRule::resolve`].
pub type KnownFolders = BTreeMap<Sid, AppDataDirs>;

/// Kết quả giải một quy tắc trên máy nguồn: những gì tầng gọi cần duyệt/đọc cho app này.
#[derive(Clone, Debug, PartialEq)]
pub struct RuleTargets {
    /// `AppRule::name`.
    pub rule: String,
    pub files: Vec<FileTarget>,
    /// Bỏ chính đường dẫn này và mọi thứ bên dưới khi duyệt `files`.
    pub excludes: Vec<LogicalPath>,
    pub registry: Vec<RegTarget>,
    pub sensitive: bool,
    pub stop_processes: Vec<String>,
    pub notes: Vec<String>,
    pub post: Vec<String>,
    pub license: Option<String>,
}

/// Một file hoặc thư mục cần mang sang.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTarget {
    pub path: LogicalPath,
    /// Thư mục (quy tắc kết thúc bằng `\`): chép cả cây, trừ `excludes`.
    pub is_dir: bool,
    /// User sở hữu (mục giải từ biến hồ sơ); `None` = mục chung của máy.
    pub owner: Option<Sid>,
}

/// Một khóa registry cần đọc (cả cây con).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegTarget {
    pub hive: RegHive,
    /// Đường dẫn khóa trong hive, không có `\` ở đầu/cuối, ví dụ `SOFTWARE\7-Zip`.
    pub key: String,
    pub view: RegView,
    /// User sở hữu (khóa `HKCU`); `None` = `HKLM`.
    pub owner: Option<Sid>,
}

/// Mọi quy tắc đã đọc, sắp theo tên.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuleSet {
    rules: Vec<AppRule>,
}

impl From<Vec<AppRule>> for RuleSet {
    fn from(mut rules: Vec<AppRule>) -> Self {
        rules.sort_by(|a, b| a.name.cmp(&b.name));
        Self { rules }
    }
}

impl RuleSet {
    /// Đọc và kiểm thư mục `rules/apps` (như [`load_rules`]).
    pub fn load(dir: &Path) -> Result<Self, String> {
        load_rules(dir).map(Self::from)
    }

    pub fn rules(&self) -> &[AppRule] {
        &self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Quy tắc theo `AppRule::name` (đúng chữ), ví dụ máy đích tra `stop_processes` theo `AppRecord::rule`.
    pub fn by_name(&self, name: &str) -> Option<&AppRule> {
        self.rules.iter().find(|r| r.name == name)
    }

    /// Quy tắc cho app có tên hiển thị này (`DisplayName` trong khóa Uninstall); `None` = không có quy tắc.
    ///
    /// Nhiều quy tắc cùng khớp thì chọn quy tắc có mẫu cụ thể nhất: nhiều ký tự thường (không phải `*`) nhất,
    /// rồi ít `*` nhất, hòa thì tên quy tắc nhỏ hơn. Mẫu đúng nguyên tên (không `*`) luôn thắng.
    pub fn match_app(&self, display_name: &str) -> Option<&AppRule> {
        self.matching(display_name).into_iter().next()
    }

    /// Mọi quy tắc khớp tên này, cụ thể nhất trước (thứ tự như [`RuleSet::match_app`]).
    pub fn matching(&self, display_name: &str) -> Vec<&AppRule> {
        let mut hits: Vec<(Specificity, &AppRule)> = self
            .rules
            .iter()
            .filter_map(|r| r.best_match(display_name).map(|s| (s, r)))
            .collect();
        hits.sort_by(|(sa, a), (sb, b)| sb.cmp(sa).then_with(|| a.name.cmp(&b.name)));
        hits.into_iter().map(|(_, r)| r).collect()
    }

    /// Quy tắc `always = true`: không gắn với app đã cài, luôn đề xuất nếu thư mục/khóa tồn tại.
    pub fn always_rules(&self) -> impl Iterator<Item = &AppRule> {
        self.rules.iter().filter(|r| r.always)
    }
}

/// Độ cụ thể của một mẫu: nhiều ký tự thường hơn rồi ít `*` hơn là cụ thể hơn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Specificity {
    literals: usize,
    stars: usize,
}

impl Specificity {
    fn of(pattern: &str) -> Self {
        let stars = pattern.chars().filter(|&c| c == '*').count();
        Self {
            literals: pattern.chars().count() - stars,
            stars,
        }
    }
}

impl Ord for Specificity {
    fn cmp(&self, other: &Self) -> Ordering {
        self.literals
            .cmp(&other.literals)
            .then_with(|| other.stars.cmp(&self.stars))
    }
}

impl PartialOrd for Specificity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Mẫu `*` (không hoặc nhiều ký tự bất kỳ) khớp **toàn bộ** `text`, không phân biệt hoa thường theo Unicode
/// (`Ứ` khớp `ứ`). Chỉ `*` là ký tự đại diện. Khoảng trắng ở hai đầu `text` bị bỏ.
/// Không chuẩn hóa Unicode: chữ dựng sẵn và chữ tổ hợp dấu (NFC/NFD) khác nhau.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let t: Vec<char> = text.trim().chars().flat_map(char::to_lowercase).collect();
    let (mut pi, mut ti) = (0, 0);
    // Vị trí `*` gần nhất và chỗ trong `text` mà nó đang nuốt tới, để lùi lại khi lệch.
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Gốc của một biến đường dẫn trong quy tắc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Base {
    Profile,
    Roaming,
    Local,
    ProgramData,
    ProgramFiles,
    ProgramFilesX86,
}

const ROAMING: &str = r"AppData\Roaming";
const LOCAL: &str = r"AppData\Local";

/// Một mục `files`/`exclude` đã tách biến.
struct RulePath<'a> {
    text: &'a str,
    base: Base,
    /// Sau biến, không có `\` ở đầu/cuối; rỗng = chính thư mục của biến.
    rel: &'a str,
    is_dir: bool,
}

impl<'a> RulePath<'a> {
    fn parse(text: &'a str) -> Result<Self, String> {
        let bases = [
            ("%USERPROFILE%", Base::Profile),
            ("%APPDATA%", Base::Roaming),
            ("%LOCALAPPDATA%", Base::Local),
            ("%PROGRAMDATA%", Base::ProgramData),
            ("%PROGRAMFILES%", Base::ProgramFiles),
            ("%PROGRAMFILES(X86)%", Base::ProgramFilesX86),
        ];
        let Some((base, rest)) = bases
            .iter()
            .find_map(|(v, b)| text.strip_prefix(v).map(|rest| (*b, rest)))
        else {
            return Err(format!("đường dẫn phải bắt đầu bằng biến cho phép: {text}"));
        };
        let bad = || format!("đường dẫn không hợp lệ: {text}");
        let rest = match rest {
            "" => "",
            r => r.strip_prefix('\\').ok_or_else(bad)?,
        };
        let (rel, is_dir) = match rest.strip_suffix('\\') {
            Some(r) => (r, true),
            None => (rest, rest.is_empty()),
        };
        // Cùng luật với `LogicalPath` (không `..`, ký tự cấm, tên thiết bị...), để giải ra luôn hợp lệ.
        LogicalPath::new(PathRoot::ProgramData, rel).map_err(|_| bad())?;
        Ok(Self {
            text,
            base,
            rel,
            is_dir,
        })
    }

    /// Gốc chung và các thành phần chữ thường theo bố cục mặc định (`%APPDATA%` = `%USERPROFILE%\AppData\Roaming`),
    /// để so mục này nằm dưới mục kia.
    fn canonical(&self) -> (Base, Vec<String>) {
        let (base, prefix) = match self.base {
            Base::Roaming => (Base::Profile, ROAMING),
            Base::Local => (Base::Profile, LOCAL),
            b => (b, ""),
        };
        let parts = prefix
            .split('\\')
            .chain(self.rel.split('\\'))
            .filter(|p| !p.is_empty())
            .map(str::to_lowercase)
            .collect();
        (base, parts)
    }

    /// `other` nằm hẳn dưới thư mục này.
    fn contains(&self, other: &RulePath) -> bool {
        let (b, parts) = self.canonical();
        let (ob, oparts) = other.canonical();
        self.is_dir && b == ob && oparts.len() > parts.len() && oparts.starts_with(&parts)
    }

    /// Một đường dẫn logic cho mỗi user (biến hồ sơ) hoặc một cho cả máy.
    fn resolve(
        &self,
        users: &[UserProfile],
        known: Option<&KnownFolders>,
    ) -> Result<Vec<(LogicalPath, Option<Sid>)>, String> {
        let machine = match self.base {
            Base::ProgramData => Some(PathRoot::ProgramData),
            Base::ProgramFiles => Some(PathRoot::ProgramFiles),
            Base::ProgramFilesX86 => Some(PathRoot::ProgramFilesX86),
            Base::Profile | Base::Roaming | Base::Local => None,
        };
        if let Some(root) = machine {
            let path = LogicalPath::new(root, self.rel).map_err(|e| e.to_string())?;
            return Ok(vec![(path, None)]);
        }
        let mut out = Vec::new();
        for u in users {
            let dirs = known.and_then(|k| k.get(&u.sid));
            let base = match self.base {
                Base::Roaming => dirs.and_then(|d| d.roaming.clone()),
                Base::Local => dirs.and_then(|d| d.local.clone()),
                _ => None,
            };
            let base = base.unwrap_or_else(|| LogicalPath {
                root: PathRoot::Profile(u.sid.clone()),
                rel: match self.base {
                    Base::Roaming => ROAMING.into(),
                    Base::Local => LOCAL.into(),
                    _ => String::new(),
                },
            });
            let rel = match (base.rel.as_str(), self.rel) {
                (b, "") => b.to_string(),
                ("", r) => r.to_string(),
                (b, r) => format!(r"{b}\{r}"),
            };
            let path = LogicalPath::new(base.root, rel).map_err(|e| e.to_string())?;
            out.push((path, Some(u.sid.clone())));
        }
        Ok(out)
    }
}

/// Một mục `registry` đã tách hive.
struct RuleKey {
    /// `HKCU` (mỗi user một khóa) hay `HKLM`.
    user: bool,
    key: String,
    view: RegView,
}

impl RuleKey {
    fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("khóa registry không hợp lệ: {text}");
        let (user, key) = if let Some(k) = text.strip_prefix(r"HKCU\") {
            (true, k)
        } else if let Some(k) = text.strip_prefix(r"HKLM\") {
            (false, k)
        } else {
            return Err(bad());
        };
        if key
            .split('\\')
            .any(|p| p.is_empty() || p.contains('/') || p.chars().any(char::is_control))
        {
            return Err(bad());
        }
        let parts: Vec<&str> = key.split('\\').collect();
        let wow = !user
            && parts.len() >= 2
            && parts[0].eq_ignore_ascii_case("SOFTWARE")
            && parts[1].eq_ignore_ascii_case("WOW6432Node");
        if !wow {
            return Ok(Self {
                user,
                key: key.to_string(),
                view: RegView::Native,
            });
        }
        if parts.len() == 2 {
            return Err(format!("cần khóa con dưới WOW6432Node: {text}"));
        }
        let mut native = vec![parts[0]];
        native.extend(&parts[2..]);
        Ok(Self {
            user,
            key: native.join(r"\"),
            view: RegView::Wow64_32,
        })
    }
}

fn check_processes(names: &[String]) -> Result<(), String> {
    if names.len() > MAX_STOP_PROCESSES {
        return Err(format!(
            "stop_processes tối đa {MAX_STOP_PROCESSES} tên, có {}",
            names.len()
        ));
    }
    for (i, n) in names.iter().enumerate() {
        let len = n.chars().count();
        let exe = n.len() > 4 && n.to_ascii_lowercase().ends_with(".exe");
        let bad_char = n
            .chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c));
        if !(1..=64).contains(&len) || !exe || bad_char || n.trim() != n {
            return Err(format!("tên tiến trình không hợp lệ: {n:?}"));
        }
        if SYSTEM_PROCESSES.iter().any(|s| s.eq_ignore_ascii_case(n)) {
            return Err(format!("không được đóng tiến trình hệ thống: {n}"));
        }
        if names[..i].iter().any(|m| m.eq_ignore_ascii_case(n)) {
            return Err(format!("tên tiến trình trùng: {n}"));
        }
    }
    Ok(())
}

fn check_texts(field: &str, texts: &[String]) -> Result<(), String> {
    if texts.len() > MAX_TEXTS {
        return Err(format!(
            "{field} tối đa {MAX_TEXTS} câu, có {}",
            texts.len()
        ));
    }
    for t in texts {
        if t.trim().is_empty()
            || t.chars().count() > MAX_TEXT_CHARS
            || t.chars().any(char::is_control)
        {
            return Err(format!(
                "{field}: mỗi câu phải có chữ, tối đa {MAX_TEXT_CHARS} ký tự, không có ký tự điều khiển"
            ));
        }
    }
    Ok(())
}

/// Hai đường dẫn logic trỏ cùng chỗ (Windows không phân biệt hoa thường).
fn same_path(a: &LogicalPath, b: &LogicalPath) -> bool {
    a.root == b.root && a.rel.to_lowercase() == b.rel.to_lowercase()
}

/// `inner` nằm hẳn dưới thư mục `outer`.
fn is_under(outer: &LogicalPath, inner: &LogicalPath) -> bool {
    let (o, i) = (outer.rel.to_lowercase(), inner.rel.to_lowercase());
    outer.root == inner.root
        && i.len() > o.len()
        && (o.is_empty() || (i.starts_with(&o) && i[o.len()..].starts_with('\\')))
}

/// Bỏ mục trùng và mục nằm trong một thư mục khác của cùng danh sách; giữ thứ tự.
fn collapse(targets: Vec<FileTarget>) -> Vec<FileTarget> {
    let mut out: Vec<FileTarget> = Vec::new();
    for (i, t) in targets.iter().enumerate() {
        let covered = targets
            .iter()
            .any(|d| d.is_dir && is_under(&d.path, &t.path))
            || targets[..i].iter().any(|d| same_path(&d.path, &t.path));
        if !covered {
            out.push(t.clone());
        }
    }
    out
}

/// Tên file của quy tắc: chữ thường, chữ số, `-`.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

/// Đọc và kiểm mọi quy tắc trong thư mục `rules/apps`, sắp theo tên. Xem thêm [`RuleSet::load`].
pub fn load_rules(dir: &Path) -> Result<Vec<AppRule>, String> {
    let mut rules = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let at = |e: String| format!("{}: {e}", path.display());
        let text = std::fs::read_to_string(&path).map_err(|e| at(e.to_string()))?;
        let rule: AppRule = serde_json::from_str(&text).map_err(|e| at(e.to_string()))?;
        rule.validate().map_err(at)?;
        let want = format!("{}.json", slug(&rule.name));
        if path.file_name().and_then(|n| n.to_str()) != Some(want.as_str()) {
            return Err(at(format!("tên file phải là {want}")));
        }
        rules.push(rule);
    }
    rules.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> AppRule {
        AppRule {
            name: "Zalo".into(),
            category: "Communication".into(),
            display_match: vec!["Zalo*".into()],
            always: false,
            winget_id: Some("VNG.ZaloPC".into()),
            files: vec![r"%APPDATA%\ZaloPC\".into()],
            exclude: vec![],
            registry: vec![r"HKCU\Software\Zalo".into()],
            sensitive: false,
            stop_processes: vec![],
            notes: vec![],
            license: None,
            post: vec![],
            source: "tos".into(),
        }
    }

    #[test]
    fn slug_names() {
        assert_eq!(slug("Visual Studio Code"), "visual-studio-code");
        assert_eq!(slug("Notepad++ (x64)"), "notepad-x64");
        assert_eq!(slug("7-Zip Settings"), "7-zip-settings");
    }

    #[test]
    fn validate_catches_bad_rules() {
        rule().validate().unwrap();
        let bad: [fn(&mut AppRule); 7] = [
            |r| r.files = vec![r"C:\Users\x\AppData".into()],
            |r| r.files = vec![r"%APPDATA%\..\..\Windows".into()],
            |r| r.files = vec![r"%APPDATA%x".into()],
            |r| r.registry = vec![r"HKCU:\Software\X".into()],
            |r| r.display_match = vec![],
            |r| r.winget_id = Some("not an id".into()),
            |r| {
                r.files.clear();
                r.registry.clear()
            },
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut r = rule();
            f(&mut r);
            assert!(r.validate().is_err(), "case {i}");
        }
    }

    #[test]
    fn specificity_prefers_literals_then_fewer_stars() {
        let s = Specificity::of;
        assert!(s("*Chrome Remote Desktop*") > s("*Chrome*"));
        assert!(s("*Zalo PC Desktop*") > s("Zalo*"));
        assert!(s("Zalo") > s("*Zalo*"));
        assert!(s("Zalo") > s("Zal*o"));
        assert_eq!(s("Tiếng*").literals, 5);
    }
}
