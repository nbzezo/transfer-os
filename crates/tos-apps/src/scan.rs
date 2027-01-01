//! P4-1: quét ứng dụng đã cài trên máy nguồn (chỉ đọc).
//!
//! Nguồn:
//! - khóa Uninstall `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` (nhánh 64-bit, kiến trúc
//!   máy), `HKLM\SOFTWARE\WOW6432Node\…\Uninstall` (app 32-bit), `HKCU\Software\…\Uninstall` của **mọi**
//!   user có hồ sơ;
//! - MSI: mục Uninstall có `WindowsInstaller = 1` (không gọi `MsiEnumProductsEx`);
//! - Store/Appx: kho gói trong hive `Classes` của từng user (đọc registry, không WinRT);
//! - `winget export`: chỉ lấy tập `PackageIdentifier` ([`ScanResult::winget_installed`]), không ghép
//!   với app ở đây (P4-2 dùng để nâng độ tin cậy). Chạy bằng exe tuyệt đối do bên gọi phân giải, file
//!   tạm trong `%TEMP%\TransferOS-export` (DACL bảo vệ), chỉ nhận gói của nguồn `winget` chính thức.
//!
//! Bỏ: không có `DisplayName`, `SystemComponent = 1`, có `ParentKeyName` (bản vá), `ReleaseType` là bản
//! cập nhật, tên dạng bản cập nhật KB, khớp mẫu trong `rules/excluded.json`; gói Appx framework, gói tài
//! nguyên, gói hệ thống.
//!
//! Khử trùng: mục Uninstall cùng phạm vi ([`Scope`]), cùng [`normalize_name`] + [`normalize_publisher`]
//! và phiên bản không mâu thuẫn → một [`ScannedApp`], gộp `sources` và `uninstall_keys`. App cài cho các
//! user khác nhau, hoặc cho cả máy và cho một user, là các bản ghi khác nhau.
//!
//! Phần logic (lọc, khử trùng, chuẩn hóa, đọc `excluded.json`, đọc JSON của winget) là hàm thuần trên
//! [`Inventory`]; phần đọc Windows là [`read_inventory`] và [`scan`] (chỉ có trên Windows).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tos_model::{AppSource, Arch, Sid};

/// Đường dẫn khóa Uninstall dạng quy tắc (`HKLM\…`, `HKCU\…`), dùng trong [`ScannedApp::uninstall_keys`].
const KEY_MACHINE_64: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const KEY_MACHINE_32: &str =
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
const KEY_USER: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall";

/// Thời gian chờ mặc định cho `winget export`. Đo trên máy dev: lần đầu (cập nhật nguồn) mất ~160 s.
pub const WINGET_TIMEOUT: Duration = Duration::from_secs(300);

/// Đuôi các cảnh báo winget.
const SKIP_WINGET: &str = "Bỏ qua danh sách ứng dụng cài qua winget.";

/// Gói Appx bỏ qua theo tên định danh (mẫu `*`, không phân biệt hoa thường): framework, runtime,
/// thành phần Windows, codec và app có sẵn trong Windows 11. Gói trong `C:\Windows\SystemApps` và gói đặt ngoài
/// `WindowsApps` (gói "sparse" của app Win32, đã có trong khóa Uninstall) bị bỏ theo thư mục.
const APPX_SYSTEM: &[&str] = &[
    "Microsoft.Windows.*",
    "MicrosoftWindows.*",
    "Windows.*",
    "Microsoft.VCLibs*",
    "Microsoft.NET.*",
    "Microsoft.UI.Xaml*",
    "Microsoft.WindowsAppRuntime*",
    "Microsoft.WinAppRuntime*",
    "MicrosoftCorporationII.WinAppRuntime*",
    "Microsoft.DirectX*",
    "Microsoft.Services.Store.Engagement*",
    "Microsoft.Advertising.Xaml*",
    "Microsoft.LanguageExperiencePack*",
    "Microsoft.Ink.Handwriting*",
    "Microsoft.Winget.Source*",
    "Microsoft.DesktopAppInstaller",
    "Microsoft.WindowsStore",
    "Microsoft.StorePurchaseApp",
    "Microsoft.SecHealthUI",
    "Microsoft.WidgetsPlatformRuntime",
    "Microsoft.ApplicationCompatibilityEnhancements",
    "Microsoft.*VideoExtension*",
    "Microsoft.*ImageExtension*",
    "Microsoft.WebMediaExtensions*",
    // App có sẵn trong Windows 11 (máy đích đã có): Máy tính, Notepad, Paint, Đồng hồ, Camera...
    "Microsoft.WindowsCalculator",
    "Microsoft.WindowsNotepad",
    "Microsoft.Paint",
    "Microsoft.WindowsAlarms",
    "Microsoft.WindowsCamera",
    "Microsoft.WindowsSoundRecorder",
    "Microsoft.WindowsTerminal",
    "Microsoft.WindowsFeedbackHub",
    "Microsoft.WindowsMaps",
    "Microsoft.WindowsCommunicationsApps",
    "Microsoft.ZuneMusic",
    "Microsoft.ZuneVideo",
    "Microsoft.YourPhone",
    "Microsoft.ScreenSketch",
    "Microsoft.MicrosoftStickyNotes",
    "Microsoft.MicrosoftSolitaireCollection",
    "Microsoft.MicrosoftOfficeHub",
    "Microsoft.StartExperiencesApp",
    "Microsoft.Xbox*",
    "Microsoft.GamingApp",
    "Microsoft.GetHelp",
    "Microsoft.Getstarted",
    "Microsoft.People",
    "Microsoft.Todos",
    "Microsoft.PowerAutomateDesktop",
    "Microsoft.Bing*",
    "Microsoft.Copilot",
    "Microsoft.549981C3F5F10",
    "Microsoft.6365217CE6EB4",
    "MicrosoftCorporationII.QuickAssist",
    "MicrosoftCorporationII.MicrosoftFamily",
    "Clipchamp.Clipchamp",
];

// ---------------------------------------------------------------------------------------------
// Kết quả

/// App cài cho cả máy hay cho một user (cùng nghĩa với `InstallScope` của ADR 0013).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// Khóa Uninstall dưới HKLM.
    Machine,
    /// Khóa Uninstall trong HKCU của user này, hoặc gói Appx đăng ký cho user này.
    User(Sid),
}

/// Một app đã cài trên máy nguồn sau khi lọc và khử trùng.
#[derive(Clone, Debug, PartialEq)]
pub struct ScannedApp {
    /// `DisplayName` (gói Appx có tên dạng `ms-resource` thì là tên định danh của gói).
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    /// `InstallLocation` hoặc thư mục gói Appx, chuỗi thật trên máy nguồn (P4-3/P5-1 đổi sang
    /// `LogicalPath`).
    pub install_location: Option<String>,
    /// Nguồn đã thấy app, không trùng: `UninstallKey`, `Msi` (mục có `WindowsInstaller = 1`), `Appx`.
    pub sources: Vec<AppSource>,
    pub scope: Scope,
    /// Nhánh WOW6432Node → `X86`; nhánh 64-bit → kiến trúc máy; Appx theo tên gói (`neutral` → `None`);
    /// HKCU → `None` (không biết).
    pub arch: Option<Arch>,
    /// Mọi khóa Uninstall đã gộp vào bản ghi này, dạng `HKLM\…\Uninstall\<tên khóa>` hoặc
    /// `HKCU\…\Uninstall\<tên khóa>` (HKCU của user trong `scope`). Rỗng với gói Appx.
    pub uninstall_keys: Vec<String>,
    /// `UninstallString`: chỉ lưu để tham khảo, không bao giờ chạy.
    pub uninstall_string: Option<String>,
    /// Tên khóa Uninstall dạng GUID `{…}` của mục MSI (`WindowsInstaller = 1`), chữ hoa.
    pub msi_product_code: Option<String>,
    /// `PackageFullName` của gói Appx.
    pub package_full_name: Option<String>,
    /// `PackageFamilyName` (`Tên_IdHãng`) của gói Appx.
    pub package_family: Option<String>,
    /// `EstimatedSize` (KB).
    pub estimated_size_kb: Option<u64>,
    /// `DisplayIcon` của khóa Uninstall, chuỗi thô (có thể có ngoặc kép, hậu tố `,<số>`). P5-1 dùng để tìm exe chính
    /// (`tier_b::parse_display_icon`); không bao giờ chạy. `None` với gói Appx.
    pub display_icon: Option<String>,
}

/// Kết quả quét.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanResult {
    /// Sắp theo tên (không phân biệt hoa thường) rồi phạm vi.
    pub apps: Vec<ScannedApp>,
    /// `PackageIdentifier` mà `winget export` báo là cài từ nguồn `winget` trên máy này.
    pub winget_installed: BTreeSet<String>,
    /// Cảnh báo cho người dùng (tiếng Việt): phần không đọc được, winget lỗi. Không làm hỏng kết quả.
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("không đọc được danh sách ứng dụng loại trừ {path}: {reason}")]
    Excluded { path: PathBuf, reason: String },
    #[cfg(windows)]
    #[error("không đọc được danh sách ứng dụng đã cài của máy: {0}")]
    Registry(#[from] tos_win::WinError),
}

// ---------------------------------------------------------------------------------------------
// Dữ liệu thô (đầu vào của phần thuần)

/// Value registry đủ cho quét app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawValue {
    Str(String),
    Num(u64),
    Other,
}

/// Một khóa con (mục Uninstall hoặc gói Appx) và các value của nó.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawKey {
    pub name: String,
    pub values: Vec<(String, RawValue)>,
}

impl RawKey {
    /// Value theo tên, không phân biệt hoa thường (như registry).
    fn get(&self, name: &str) -> Option<&RawValue> {
        self.values
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Chuỗi đã bỏ khoảng trắng hai đầu, rỗng → `None`.
    fn text(&self, name: &str) -> Option<String> {
        match self.get(name)? {
            RawValue::Str(s) => Some(s.trim()).filter(|s| !s.is_empty()).map(String::from),
            RawValue::Num(n) => Some(n.to_string()),
            RawValue::Other => None,
        }
    }

    fn num(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            RawValue::Num(n) => Some(*n),
            RawValue::Str(s) => s.trim().parse().ok(),
            RawValue::Other => None,
        }
    }

    fn flag(&self, name: &str) -> bool {
        self.num(name) == Some(1)
    }
}

/// Nơi đọc được một mục Uninstall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UninstallHive {
    /// `HKLM\SOFTWARE\…\Uninstall` (nhánh gốc của máy).
    Machine64,
    /// `HKLM\SOFTWARE\WOW6432Node\…\Uninstall`.
    Machine32,
    /// `HKCU\Software\…\Uninstall` của user này.
    User(Sid),
}

/// Toàn bộ dữ liệu thô đọc từ máy: đầu vào của [`build`]. Test dựng bằng tay.
#[derive(Clone, Debug, PartialEq)]
pub struct Inventory {
    /// Kiến trúc của máy (cho mục ở nhánh 64-bit).
    pub machine_arch: Arch,
    pub uninstall: Vec<(UninstallHive, RawKey)>,
    /// Khóa gói trong kho Appx của từng user (tên khóa = `PackageFullName`).
    pub packages: Vec<(Sid, RawKey)>,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Danh sách loại trừ

/// Mẫu tên app bỏ qua (`rules/excluded.json`): `*` khớp chuỗi bất kỳ, không phân biệt hoa thường,
/// khớp cả tên.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Excluded(Vec<Vec<char>>);

impl Excluded {
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Self {
        Self(
            patterns
                .iter()
                .map(|p| p.as_ref().trim())
                .filter(|p| !p.is_empty())
                .map(fold)
                .collect(),
        )
    }

    /// Đọc file JSON dạng mảng chuỗi.
    pub fn load(path: &Path) -> Result<Self, ScanError> {
        let err = |reason: String| ScanError::Excluded {
            path: path.to_path_buf(),
            reason,
        };
        let text = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
        let patterns: Vec<String> = serde_json::from_str(&text).map_err(|e| {
            err(format!(
                "JSON không hợp lệ ({:?}, dòng {}, cột {})",
                e.classify(),
                e.line(),
                e.column()
            ))
        })?;
        Ok(Self::new(&patterns))
    }

    pub fn matches(&self, name: &str) -> bool {
        let name = fold(name.trim());
        self.0.iter().any(|p| wildcard(p, &name))
    }
}

/// Chữ thường (Unicode) thành dãy ký tự để so mẫu.
fn fold(s: &str) -> Vec<char> {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// `*` khớp dãy ký tự bất kỳ (kể cả rỗng); ký tự khác khớp đúng nó. Quay lui tuyến tính.
fn wildcard(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] != '*' && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn matches_any(patterns: &[&str], name: &str) -> bool {
    let name = fold(name);
    patterns.iter().any(|p| wildcard(&fold(p), &name))
}

// ---------------------------------------------------------------------------------------------
// Chuẩn hóa tên

/// Tên để so trùng: chữ thường, gộp khoảng trắng, bỏ hậu tố kiến trúc/ngôn ngữ (`(x64)`, `64-bit`,
/// `(x64 en-US)`) và số phiên bản cuối có dấu chấm (`23.01`, `v8.0`). Số trơn giữ nguyên
/// ("Microsoft 365" không thành "microsoft").
pub fn normalize_name(name: &str) -> String {
    let mut s = collapse(&name.to_lowercase());
    loop {
        let before = s.len();
        s = s
            .trim_end_matches(|c: char| c.is_whitespace() || "-–,:;".contains(c))
            .to_string();
        if let Some(open) = trailing_group(&s) {
            let inner = &s[open + 1..s.len() - 1];
            let tokens: Vec<&str> = inner
                .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
                .filter(|t| !t.is_empty())
                .collect();
            if !tokens.is_empty()
                && tokens
                    .iter()
                    .all(|t| is_arch_token(t) || is_group_word(t) || is_locale(t) || is_version(t))
            {
                s.truncate(open);
            }
        } else if let Some(pos) = s.rfind(' ') {
            let last = &s[pos + 1..];
            if is_arch_token(last) || is_version(last) {
                s.truncate(pos);
            }
        }
        if s.len() == before {
            return s.trim().to_string();
        }
    }
}

/// Hãng để so trùng: chữ thường, bỏ dấu câu, bỏ đuôi pháp nhân (`Inc.`, `LLC`, `Corporation`...).
pub fn normalize_publisher(publisher: &str) -> String {
    const SUFFIXES: &[&str] = &[
        "inc",
        "llc",
        "ltd",
        "limited",
        "corporation",
        "corp",
        "co",
        "company",
        "gmbh",
        "ag",
        "sa",
        "bv",
        "plc",
        "srl",
        "jsc",
    ];
    let cleaned: String = publisher
        .to_lowercase()
        .chars()
        .map(|c| if ".,()".contains(c) { ' ' } else { c })
        .collect();
    let mut words: Vec<&str> = cleaned.split_whitespace().collect();
    while words.len() > 1 && words.last().is_some_and(|w| SUFFIXES.contains(w)) {
        words.pop();
    }
    words.join(" ")
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Vị trí `(`/`[` mở nhóm cuối nếu chuỗi kết thúc bằng `)`/`]`.
fn trailing_group(s: &str) -> Option<usize> {
    let open = match s.chars().last()? {
        ')' => '(',
        ']' => '[',
        _ => return None,
    };
    s.rfind(open)
}

fn is_arch_token(t: &str) -> bool {
    matches!(
        t,
        "x64"
            | "x86"
            | "x86_64"
            | "x86-64"
            | "amd64"
            | "arm64"
            | "win64"
            | "win32"
            | "64-bit"
            | "32-bit"
            | "64bit"
            | "32bit"
    )
}

/// Từ chỉ được bỏ khi nằm trong nhóm ngoặc toàn hậu tố, ví dụ `(64 bit)`.
fn is_group_word(t: &str) -> bool {
    matches!(t, "64" | "32" | "bit")
}

/// `en-us`, `vi-vn`.
fn is_locale(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 5
        && b[2] == b'-'
        && b[..2].iter().all(u8::is_ascii_lowercase)
        && b[3..].iter().all(u8::is_ascii_lowercase)
}

/// `1.2`, `23.01`, `2.45.1.0`, `v8.0`, `v2`: có dấu chấm, hoặc có tiền tố `v`.
fn is_version(t: &str) -> bool {
    let (body, prefixed) = match t.strip_prefix('v') {
        Some(rest) => (rest, true),
        None => (t, false),
    };
    !body.is_empty()
        && body
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && (prefixed || body.contains('.'))
}

/// Tên dạng bản cập nhật Windows/Office: có mã `KB` + 6–8 chữ số, hoặc bắt đầu bằng "Update for",
/// "Security Update for", "Hotfix for".
fn is_update_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    if ["update for ", "security update for ", "hotfix for "]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return true;
    }
    let b = lower.as_bytes();
    (0..b.len().saturating_sub(1)).any(|i| {
        b[i] == b'k' && b[i + 1] == b'b' && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) && {
            let digits = b[i + 2..].iter().take_while(|c| c.is_ascii_digit()).count();
            (6..=8).contains(&digits)
                && b.get(i + 2 + digits)
                    .is_none_or(|c| !c.is_ascii_alphanumeric())
        }
    })
}

fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && b[1..37].iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

// ---------------------------------------------------------------------------------------------
// Gói Appx

/// Các phần của `PackageFullName` = `Tên_PhiênBản_KiếnTrúc_IdTàiNguyên_IdHãng`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageId<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub arch: &'a str,
    pub resource_id: &'a str,
    pub publisher_id: &'a str,
}

impl PackageId<'_> {
    /// `Tên_IdHãng`.
    pub fn family(&self) -> String {
        format!("{}_{}", self.name, self.publisher_id)
    }
}

/// Tách `PackageFullName`; sai dạng → `None`.
pub fn parse_package_full_name(full: &str) -> Option<PackageId<'_>> {
    let parts: Vec<&str> = full.split('_').collect();
    let [name, version, arch, resource_id, publisher_id] = parts[..] else {
        return None;
    };
    (!name.is_empty() && !version.is_empty() && !arch.is_empty() && !publisher_id.is_empty())
        .then_some(PackageId {
            name,
            version,
            arch,
            resource_id,
            publisher_id,
        })
}

/// Kiến trúc theo phần kiến trúc của tên gói; `neutral` (chạy mọi nơi) và lạ → `None`.
pub fn package_arch(arch: &str) -> Option<Arch> {
    match arch.to_ascii_lowercase().as_str() {
        "x64" => Some(Arch::X64),
        "arm64" => Some(Arch::Arm64),
        "x86" => Some(Arch::X86),
        _ => None,
    }
}

/// So phiên bản dạng `a.b.c.d` theo số.
fn version_key(v: &str) -> Vec<u64> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// Gói Appx thành app, hoặc `None` nếu là framework/tài nguyên/hệ thống/gói sparse/bị loại trừ.
fn package_app(sid: &Sid, key: &RawKey, excluded: &Excluded) -> Option<ScannedApp> {
    let id = parse_package_full_name(&key.name)?;
    if key.flag("Framework") || !(id.resource_id.is_empty() || id.resource_id == "~") {
        return None;
    }
    let root = key.text("PackageRootFolder")?;
    if !root.to_lowercase().contains(r"\windowsapps\") || matches_any(APPX_SYSTEM, id.name) {
        return None;
    }
    let name = key
        .text("DisplayName")
        .filter(|n| !(n.starts_with("@{") || n.to_lowercase().starts_with("ms-resource:")))
        .unwrap_or_else(|| id.name.to_string());
    if excluded.matches(&name) || excluded.matches(id.name) {
        return None;
    }
    Some(ScannedApp {
        name,
        version: Some(id.version.to_string()),
        publisher: None,
        install_location: Some(root),
        sources: vec![AppSource::Appx],
        scope: Scope::User(sid.clone()),
        arch: package_arch(id.arch),
        uninstall_keys: Vec::new(),
        uninstall_string: None,
        msi_product_code: None,
        package_full_name: Some(key.name.clone()),
        package_family: Some(id.family()),
        estimated_size_kb: None,
        display_icon: None,
    })
}

// ---------------------------------------------------------------------------------------------
// Mục Uninstall

/// Lý do bỏ một mục Uninstall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SkipReason {
    NoDisplayName,
    SystemComponent,
    /// Có `ParentKeyName`: bản vá/thành phần của app khác.
    Patch,
    /// `ReleaseType` là Update/Hotfix/Security Update, hoặc tên dạng KB.
    Update,
    Excluded,
}

/// Một mục Uninstall đã đọc và qua lọc.
fn uninstall_app(
    hive: &UninstallHive,
    key: &RawKey,
    machine_arch: Arch,
    excluded: &Excluded,
) -> Result<ScannedApp, SkipReason> {
    let name = key
        .text("DisplayName")
        .map(|n| collapse(&n))
        .ok_or(SkipReason::NoDisplayName)?;
    if key.flag("SystemComponent") {
        return Err(SkipReason::SystemComponent);
    }
    if key.text("ParentKeyName").is_some() {
        return Err(SkipReason::Patch);
    }
    let release = key.text("ReleaseType").unwrap_or_default().to_lowercase();
    if ["update", "hotfix", "security update"].contains(&release.as_str()) || is_update_name(&name)
    {
        return Err(SkipReason::Update);
    }
    if excluded.matches(&name) {
        return Err(SkipReason::Excluded);
    }
    let msi = key.flag("WindowsInstaller");
    let (base, scope, arch) = match hive {
        UninstallHive::Machine64 => (KEY_MACHINE_64, Scope::Machine, Some(machine_arch)),
        UninstallHive::Machine32 => (KEY_MACHINE_32, Scope::Machine, Some(Arch::X86)),
        UninstallHive::User(sid) => (KEY_USER, Scope::User(sid.clone()), None),
    };
    let mut sources = vec![AppSource::UninstallKey];
    if msi {
        sources.push(AppSource::Msi);
    }
    Ok(ScannedApp {
        name,
        version: key.text("DisplayVersion"),
        publisher: key.text("Publisher").map(|p| collapse(&p)),
        install_location: key.text("InstallLocation"),
        sources,
        scope,
        arch,
        uninstall_keys: vec![format!(r"{base}\{}", key.name)],
        uninstall_string: key.text("UninstallString"),
        msi_product_code: (msi && is_guid(&key.name)).then(|| key.name.to_uppercase()),
        package_full_name: None,
        package_family: None,
        estimated_size_kb: key.num("EstimatedSize").filter(|&n| n > 0),
        display_icon: key.text("DisplayIcon"),
    })
}

/// Gộp `other` vào `app` (cùng app): thêm nguồn, khóa; điền trường còn thiếu.
fn merge(app: &mut ScannedApp, other: ScannedApp) {
    for s in other.sources {
        if !app.sources.contains(&s) {
            app.sources.push(s);
        }
    }
    for k in other.uninstall_keys {
        if !app.uninstall_keys.contains(&k) {
            app.uninstall_keys.push(k);
        }
    }
    app.version = app.version.take().or(other.version);
    app.publisher = app.publisher.take().or(other.publisher);
    app.install_location = app.install_location.take().or(other.install_location);
    app.uninstall_string = app.uninstall_string.take().or(other.uninstall_string);
    app.msi_product_code = app.msi_product_code.take().or(other.msi_product_code);
    app.arch = app.arch.or(other.arch);
    app.estimated_size_kb = app.estimated_size_kb.or(other.estimated_size_kb);
    app.display_icon = app.display_icon.take().or(other.display_icon);
}

/// Khóa so trùng: phạm vi, tên chuẩn hóa, hãng chuẩn hóa.
fn dedup_key(app: &ScannedApp) -> (Scope, String, String) {
    (
        app.scope.clone(),
        normalize_name(&app.name),
        app.publisher
            .as_deref()
            .map(normalize_publisher)
            .unwrap_or_default(),
    )
}

/// Phiên bản không mâu thuẫn: bằng nhau hoặc một bên không có. Hai bản khác phiên bản (Python 3.11
/// và 3.12 cài song song) là hai app.
fn same_version(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => true,
    }
}

// ---------------------------------------------------------------------------------------------
// Ghép kết quả

/// Lọc, khử trùng, ghép dữ liệu thô với tập winget. Hàm thuần.
///
/// Thứ tự ưu tiên khi gộp (tên, kiến trúc hiển thị lấy từ mục đầu): theo thứ tự trong
/// `inv.uninstall` (đọc nhánh 64-bit trước WOW6432Node).
pub fn build(inv: Inventory, excluded: &Excluded, winget: WingetScan) -> ScanResult {
    let mut apps: Vec<ScannedApp> = Vec::new();
    let mut keys: Vec<(Scope, String, String)> = Vec::new();
    for (hive, key) in &inv.uninstall {
        let Ok(app) = uninstall_app(hive, key, inv.machine_arch, excluded) else {
            continue;
        };
        let k = dedup_key(&app);
        match (0..apps.len())
            .find(|&i| keys[i] == k && same_version(&apps[i].version, &app.version))
        {
            Some(i) => merge(&mut apps[i], app),
            None => {
                keys.push(k);
                apps.push(app);
            }
        }
    }

    // Appx: một bản ghi mỗi (user, họ gói), giữ phiên bản cao nhất (kho có thể còn bản cũ). Gói
    // trùng tên với một mục Uninstall của cùng user là cùng một app (PWA do Edge/Chrome đóng gói,
    // app Win32 có gói định danh): giữ mục Uninstall, bỏ gói.
    let win32: BTreeSet<(Scope, String)> = apps
        .iter()
        .map(|a| (a.scope.clone(), normalize_name(&a.name)))
        .collect();
    let mut packages: Vec<ScannedApp> = Vec::new();
    for (sid, key) in &inv.packages {
        let Some(app) = package_app(sid, key, excluded) else {
            continue;
        };
        if win32.contains(&(app.scope.clone(), normalize_name(&app.name))) {
            continue;
        }
        match packages
            .iter_mut()
            .find(|p| p.scope == app.scope && p.package_family == app.package_family)
        {
            Some(p) => {
                let newer = version_key(app.version.as_deref().unwrap_or(""))
                    > version_key(p.version.as_deref().unwrap_or(""));
                if newer {
                    *p = app;
                }
            }
            None => packages.push(app),
        }
    }
    apps.extend(packages);
    apps.sort_by(|a, b| {
        (a.name.to_lowercase(), &a.scope, &a.version).cmp(&(
            b.name.to_lowercase(),
            &b.scope,
            &b.version,
        ))
    });

    let mut warnings = inv.warnings;
    warnings.extend(winget.warnings);
    ScanResult {
        apps,
        winget_installed: winget.ids,
        warnings,
    }
}

// ---------------------------------------------------------------------------------------------
// winget export

/// Nguồn cộng đồng `winget` chính thức, như `SourceDetails` trong file `winget export`. Chỉ nhận mã
/// gói của nguồn khớp đủ 4 trường.
pub const WINGET_SOURCE_NAME: &str = "winget";
pub const WINGET_SOURCE_IDENTIFIER: &str = "Microsoft.Winget.Source_8wekyb3d8bbwe";
pub const WINGET_SOURCE_TYPE: &str = "Microsoft.PreIndexed.Package";
pub const WINGET_SOURCE_ARGUMENT: &str = "https://cdn.winget.microsoft.com/cache";

/// Kết thúc một lần chạy lệnh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    /// Mã thoát (HRESULT của winget là số âm).
    Exited(i32),
    /// Quá thời gian chờ; tiến trình đã bị dừng.
    TimedOut,
}

/// Chạy một chương trình theo đường dẫn tuyệt đối, mảng đối số, không qua shell; chờ tối đa
/// `timeout`, bỏ chữ in ra. Test thay bằng runner giả.
pub trait CommandRunner: Sync {
    /// Lỗi `NotFound` = không có chương trình.
    fn run(&self, program: &Path, args: &[OsString], timeout: Duration) -> io::Result<RunStatus>;
}

/// Chạy tiến trình thật: không cửa sổ, stdin/stdout/stderr bỏ đi; quá hạn thì dừng tiến trình.
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &Path, args: &[OsString], timeout: Duration) -> io::Result<RunStatus> {
        #[cfg(windows)]
        let mut cmd = tos_win::child_command(program);
        // `tos-win` chỉ có trên Windows; ngoài Windows (test trên Linux) bỏ biến mật khẩu gói giống `child_command`.
        #[cfg(not(windows))]
        let mut cmd = {
            // Thay `child_command` ngoài Windows (clippy.toml `disallowed-methods`): bỏ biến mật khẩu gói ngay sau đó.
            #[allow(clippy::disallowed_methods)]
            let mut c = std::process::Command::new(program);
            c.env_remove("TOS_PACKAGE_PASSWORD");
            c
        };
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(RunStatus::Exited(status.code().unwrap_or(-1)));
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(RunStatus::TimedOut);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Nơi đặt file tạm của `winget export`. Trên Windows là [`tos_win::apps::ExportDir`] (DACL bảo vệ,
/// không theo liên kết); test dùng thư mục thường.
pub trait ExportFiles: Sync {
    /// Đường dẫn tuyệt đối cho một file mới (chưa tạo), tên không đoán trước được.
    fn new_file(&self) -> io::Result<PathBuf>;
    /// Nội dung file do `new_file` cấp; chưa có → `None`.
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>>;
    /// Xóa file do `new_file` cấp; không có → `Ok`.
    fn remove(&self, path: &Path) -> io::Result<()>;
}

/// Tập mã winget đã cài và cảnh báo khi không lấy được.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WingetScan {
    pub ids: BTreeSet<String>,
    pub warnings: Vec<String>,
}

/// File tạm, xóa khi drop (kể cả khi lỗi giữa chừng).
struct TempFile<'a> {
    files: &'a dyn ExportFiles,
    path: PathBuf,
}

impl Drop for TempFile<'_> {
    fn drop(&mut self) {
        let _ = self.files.remove(&self.path);
    }
}

/// Cảnh báo khi không có winget (không truyền đường dẫn, hoặc đường dẫn không chạy được).
const NO_WINGET: &str = "Máy này chưa có winget nên chưa biết ứng dụng nào được cài qua winget. Việc tìm cách cài lại ứng dụng vẫn chạy nhưng kém chắc chắn hơn.";

/// `<winget> export -o <file tạm> --accept-source-agreements --disable-interactivity` (ADR 0013
/// mục 6). `winget` là đường dẫn exe tuyệt đối do bên gọi phân giải; `None` hoặc không tuyệt đối →
/// bỏ nguồn này. Chỉ dùng mã thoát và file JSON ([`parse_winget_export`] kiểm nguồn); file tạm bị
/// xóa ngay. Mọi lỗi (không có winget, mã thoát khác 0, quá hạn, nguồn lạ, JSON hỏng) → tập rỗng +
/// một cảnh báo, không lỗi. Cảnh báo chỉ có mã và số, không có tên app, mã gói hay đường dẫn.
pub fn winget_installed(
    winget: Option<&Path>,
    runner: &dyn CommandRunner,
    files: &dyn ExportFiles,
    timeout: Duration,
) -> WingetScan {
    let warn = |w: String| WingetScan {
        ids: BTreeSet::new(),
        warnings: vec![w],
    };
    let Some(winget) = winget.filter(|p| p.is_absolute()) else {
        return warn(NO_WINGET.into());
    };
    let file = match files.new_file() {
        Ok(path) => TempFile { files, path },
        Err(e) => {
            return warn(format!(
                "Không tạo được file tạm cho winget (lỗi {:?}). {SKIP_WINGET}",
                e.kind()
            ));
        }
    };
    let args: Vec<OsString> = vec![
        "export".into(),
        "-o".into(),
        file.path.clone().into_os_string(),
        "--accept-source-agreements".into(),
        "--disable-interactivity".into(),
    ];
    match runner.run(winget, &args, timeout) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => warn(NO_WINGET.into()),
        Err(e) => warn(format!(
            "Không chạy được winget (lỗi {:?}). {SKIP_WINGET}",
            e.kind()
        )),
        Ok(RunStatus::TimedOut) => warn(format!(
            "winget chạy quá {} giây nên đã bị dừng. {SKIP_WINGET}",
            timeout.as_secs()
        )),
        Ok(RunStatus::Exited(0)) => match files.read(&file.path) {
            Ok(Some(bytes)) => match parse_winget_export(&String::from_utf8_lossy(&bytes)) {
                Ok(ids) => WingetScan {
                    ids,
                    warnings: Vec::new(),
                },
                Err(e) => warn(e),
            },
            Ok(None) => warn(format!("winget không tạo ra file danh sách. {SKIP_WINGET}")),
            Err(e) => warn(format!(
                "Không đọc được file danh sách do winget xuất ra (lỗi {:?}). {SKIP_WINGET}",
                e.kind()
            )),
        },
        Ok(RunStatus::Exited(code)) => warn(format!(
            "winget báo lỗi (mã 0x{:08X}). {SKIP_WINGET}",
            code as u32
        )),
    }
}

#[derive(Deserialize)]
struct Export {
    #[serde(rename = "Sources", default)]
    sources: Vec<ExportSource>,
}

#[derive(Deserialize)]
struct ExportSource {
    #[serde(rename = "Packages", default)]
    packages: Vec<ExportPackage>,
    #[serde(rename = "SourceDetails")]
    details: Option<ExportDetails>,
}

#[derive(Deserialize)]
struct ExportDetails {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Identifier")]
    identifier: Option<String>,
    #[serde(rename = "Type")]
    kind: Option<String>,
    #[serde(rename = "Argument")]
    argument: Option<String>,
}

#[derive(Deserialize)]
struct ExportPackage {
    #[serde(rename = "PackageIdentifier")]
    id: String,
}

impl ExportDetails {
    fn is_official(&self) -> bool {
        self.name.as_deref() == Some(WINGET_SOURCE_NAME)
            && self.identifier.as_deref() == Some(WINGET_SOURCE_IDENTIFIER)
            && self.kind.as_deref() == Some(WINGET_SOURCE_TYPE)
            && self.argument.as_deref() == Some(WINGET_SOURCE_ARGUMENT)
    }
}

/// Mã gói của nguồn `winget` chính thức trong file `winget export`.
///
/// - Nguồn có `SourceDetails` khớp đủ `Name`, `Identifier`, `Type`, `Argument` (các hằng
///   `WINGET_SOURCE_*`) → lấy mã gói của nó (mã sai dạng bị bỏ). Nguồn khác (`msstore`, nguồn
///   riêng) bị bỏ: máy đích cài bằng `--source winget`.
/// - Có nguồn tên `winget` mà lệch bất kỳ trường nào (nguồn bị thay) → lỗi, bỏ cả tập.
/// - Không có nguồn `winget`, hoặc JSON hỏng → lỗi.
///
/// Lỗi là câu cảnh báo tiếng Việt, không chứa chữ của `serde_json` hay nội dung file.
pub fn parse_winget_export(json: &str) -> Result<BTreeSet<String>, String> {
    let export: Export = serde_json::from_str(json.trim_start_matches('\u{feff}')).map_err(|e| {
        format!(
            "Không đọc được file danh sách do winget xuất ra (lỗi {:?}, dòng {}, cột {}). {SKIP_WINGET}",
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    let mut official = Vec::new();
    for s in export.sources {
        let Some(d) = &s.details else {
            continue;
        };
        let named_winget = d
            .name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(WINGET_SOURCE_NAME));
        if d.is_official() {
            official.push(s);
        } else if named_winget {
            return Err(format!(
                "Nguồn winget trên máy này khác nguồn chính thức của Microsoft. {SKIP_WINGET}"
            ));
        }
    }
    if official.is_empty() {
        return Err(format!(
            "Danh sách do winget xuất ra không có nguồn winget. {SKIP_WINGET}"
        ));
    }
    Ok(official
        .into_iter()
        .flat_map(|s| s.packages)
        .map(|p| p.id)
        .filter(|id| crate::winget::is_winget_id(id))
        .collect())
}

// ---------------------------------------------------------------------------------------------
// Windows

/// Đọc dữ liệu thô của máy này: HKLM (64-bit, WOW6432Node), HKCU và kho Appx của từng user trong
/// `users`. Không đọc được phần của một user (thiếu quyền admin cho user chưa đăng nhập) → cảnh báo
/// (tên tài khoản, không có chi tiết lỗi hay đường dẫn).
#[cfg(windows)]
pub fn read_inventory(users: &[tos_model::UserProfile]) -> Result<Inventory, ScanError> {
    use tos_win::apps::{self, SubkeyValues};

    fn raw(k: SubkeyValues) -> RawKey {
        RawKey {
            name: k.name,
            values: k
                .values
                .into_iter()
                .map(|(n, v)| {
                    let v = match v {
                        apps::RegData::Str(s) => RawValue::Str(s),
                        apps::RegData::Num(n) => RawValue::Num(n),
                        apps::RegData::Other => RawValue::Other,
                    };
                    (n, v)
                })
                .collect(),
        }
    }

    let mut inv = Inventory {
        machine_arch: tos_win::system::machine_info()?.arch,
        uninstall: Vec::new(),
        packages: Vec::new(),
        warnings: Vec::new(),
    };
    for (hive, path) in [
        (UninstallHive::Machine64, apps::UNINSTALL),
        (UninstallHive::Machine32, apps::UNINSTALL_WOW),
    ] {
        for k in apps::machine_subkeys(path)? {
            inv.uninstall.push((hive.clone(), raw(k)));
        }
    }
    for user in users {
        match apps::user_uninstall(user) {
            Ok(keys) => inv.uninstall.extend(
                keys.into_iter()
                    .map(|k| (UninstallHive::User(user.sid.clone()), raw(k))),
            ),
            Err(_) => inv.warnings.push(format!(
                "Không đọc được danh sách ứng dụng cài riêng cho tài khoản {} (cần quyền quản trị để đọc tài khoản chưa đăng nhập).",
                user.account
            )),
        }
        match apps::user_packages(user) {
            Ok(keys) => inv
                .packages
                .extend(keys.into_iter().map(|k| (user.sid.clone(), raw(k)))),
            Err(_) => inv.warnings.push(format!(
                "Không đọc được danh sách ứng dụng Store của tài khoản {} (cần quyền quản trị để đọc tài khoản chưa đăng nhập).",
                user.account
            )),
        }
    }
    Ok(inv)
}

/// [`ExportFiles`] trên [`tos_win::apps::ExportDir`]: chỉ nhận đường dẫn của file trong thư mục đó.
#[cfg(windows)]
struct WinExportFiles(tos_win::apps::ExportDir);

#[cfg(windows)]
impl WinExportFiles {
    fn name_of<'a>(&self, path: &'a Path) -> io::Result<&'a str> {
        match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
            (Some(dir), Some(name)) if dir == self.0.path() => Ok(name),
            _ => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        }
    }
}

#[cfg(windows)]
fn win_io(e: tos_win::WinError) -> io::Error {
    match e {
        tos_win::WinError::Io { source, .. } => source,
        _ => io::Error::other("winget export"),
    }
}

#[cfg(windows)]
impl ExportFiles for WinExportFiles {
    fn new_file(&self) -> io::Result<PathBuf> {
        Ok(self.0.path().join(self.0.new_name().map_err(win_io)?))
    }

    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        self.0.read(self.name_of(path)?).map_err(win_io)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.0.remove(self.name_of(path)?).map_err(win_io)
    }
}

/// Quét app đã cài của máy này cho các user `users`, bỏ theo file loại trừ `excluded`
/// (`rules/excluded.json`), chạy `winget export` thật bằng exe `winget` (đường dẫn tuyệt đối do
/// bên gọi phân giải; `None` → bỏ nguồn winget + cảnh báo), chờ tối đa [`WINGET_TIMEOUT`].
#[cfg(windows)]
pub fn scan(
    users: &[tos_model::UserProfile],
    excluded: &Path,
    winget: Option<&Path>,
) -> Result<ScanResult, ScanError> {
    scan_with(users, excluded, winget, &SystemRunner, WINGET_TIMEOUT)
}

/// Như [`scan`] nhưng tiêm runner cho winget (test dùng runner giả). File tạm nằm trong
/// `%TEMP%\TransferOS-export` ([`tos_win::apps::ExportDir`]), chỉ tạo khi có winget để chạy; file sót của lần
/// chạy trước bị dọn trước. winget chạy song song với đọc registry.
#[cfg(windows)]
pub fn scan_with(
    users: &[tos_model::UserProfile],
    excluded: &Path,
    winget: Option<&Path>,
    runner: &dyn CommandRunner,
    winget_timeout: Duration,
) -> Result<ScanResult, ScanError> {
    scan_in(
        users,
        excluded,
        winget,
        runner,
        winget_timeout,
        &std::env::temp_dir(),
    )
}

/// [`scan_with`] với thư mục gốc của file tạm `temp_root` (test tiêm thư mục tạm riêng).
#[cfg(windows)]
fn scan_in(
    users: &[tos_model::UserProfile],
    excluded: &Path,
    winget: Option<&Path>,
    runner: &dyn CommandRunner,
    winget_timeout: Duration,
    temp_root: &Path,
) -> Result<ScanResult, ScanError> {
    let excluded = Excluded::load(excluded)?;
    let mut early = Vec::new();
    // ADR 0018 mục 3: không có winget (hay đường không tuyệt đối) thì không tạo thư mục tạm nào trên máy nguồn.
    let files = winget.filter(|p| p.is_absolute()).map(|_| {
        tos_win::apps::ExportDir::open(temp_root).map(|dir| {
            let (_, failed) = dir.cleanup();
            if failed > 0 {
                early.push(format!(
                    "Còn {failed} file tạm cũ của winget chưa xóa được."
                ));
            }
            WinExportFiles(dir)
        })
    });
    let (inv, mut winget) = std::thread::scope(|s| {
        let winget = s.spawn(|| match &files {
            Some(Ok(files)) => winget_installed(winget, runner, files, winget_timeout),
            Some(Err(_)) => WingetScan {
                ids: BTreeSet::new(),
                warnings: vec![format!(
                    "Không tạo được thư mục tạm cho winget. {SKIP_WINGET}"
                )],
            },
            // Như `winget_installed` khi không có winget.
            None => WingetScan {
                ids: BTreeSet::new(),
                warnings: vec![NO_WINGET.into()],
            },
        });
        let inv = read_inventory(users);
        let winget = winget.join().unwrap_or_else(|_| WingetScan {
            ids: BTreeSet::new(),
            warnings: vec![format!(
                "Lỗi nội bộ khi đọc danh sách winget. {SKIP_WINGET}"
            )],
        });
        (inv, winget)
    });
    early.append(&mut winget.warnings);
    winget.warnings = early;
    Ok(build(inv?, &excluded, winget))
}

// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Lead chính đọc #241 (ADR 0018 mục 3): không có winget (hay đường không tuyệt đối) → không tạo thư mục file tạm
    /// nào, không chạy gì, vẫn cảnh báo `NO_WINGET`. Có winget → thư mục tạm được tạo dưới gốc tiêm.
    #[cfg(windows)]
    #[test]
    fn no_winget_creates_no_temp_dir() {
        struct NeverRun;
        impl CommandRunner for NeverRun {
            fn run(&self, _: &Path, _: &[OsString], _: Duration) -> io::Result<RunStatus> {
                panic!("không được chạy gì khi không có winget")
            }
        }
        struct Tmp(PathBuf);
        impl Drop for Tmp {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp =
            Tmp(std::env::temp_dir()
                .join(format!("tos-apps-no-export-{}-{nanos}", std::process::id())));
        let root = tmp.0.join("temp");
        std::fs::create_dir_all(&root).unwrap();
        let excluded = tmp.0.join("excluded.json");
        std::fs::write(&excluded, b"[]").unwrap();
        for winget in [None, Some(Path::new(r"winget.exe"))] {
            let r = scan_in(
                &[],
                &excluded,
                winget,
                &NeverRun,
                Duration::from_secs(1),
                &root,
            )
            .unwrap();
            assert!(r.warnings.iter().any(|w| w == NO_WINGET), "{winget:?}");
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "{winget:?}");
        }
    }

    #[test]
    fn wildcard_matching() {
        let m = |p: &str, t: &str| wildcard(&fold(p), &fold(t));
        assert!(m("Microsoft .NET*", "Microsoft .NET Runtime - 8.0"));
        assert!(m("*runtime*", "Java Runtime"));
        assert!(m("a*b*c", "aXbYc"));
        assert!(m("a*b*c", "abc"));
        assert!(!m("a*b*c", "acb"));
        assert!(m("*", ""));
        assert!(!m("abc", "abcd"));
        assert!(m("ĐẠI*", "đại lý"));
    }

    #[test]
    fn group_and_trailing_tokens() {
        assert!(is_version("23.01"));
        assert!(is_version("v8.0"));
        assert!(is_version("v2"));
        assert!(!is_version("365"));
        assert!(!is_version("3d"));
        assert!(is_locale("en-us"));
        assert!(!is_locale("x64"));
        assert!(is_guid("{23170F69-40C1-2702-2301-000001000000}"));
        assert!(!is_guid("{23170F69-40C1-2702-2301-000001000000}_is1"));
    }
}
