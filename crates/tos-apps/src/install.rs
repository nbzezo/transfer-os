//! P4-6: cài lại app trên máy đích bằng winget (ADR 0013 mục 4). Phần **logic thuần**: dựng đối số, bảng mã thoát
//! từng lệnh, dò trước khi cài, bảng quyết định sau cài, điều kiện tự hoàn tác (a)–(f), thử lại, hoàn tác
//! `AppInstalled`; và trình tự cài/gỡ qua [`WingetRunner`] tiêm được (test dùng runner giả).
//!
//! Chưa có ở đây (việc sau): phân giải `winget.exe` theo danh tính gói App Installer và kiểm nguồn (làn W), chạy
//! tiến trình thật có thời gian chờ và dừng cây tiến trình, đọc ảnh chụp khóa Uninstall, nối vào planner/agent (làn C),
//! đóng app trước khi chép (mục 4.7), GUI (P4-10). **Đọc manifest YAML** cho điều kiện (f): [`read_manifest_codes_for`]
//! (bộ đọc `serde_norway`, chỉ các trường cần, có giới hạn kích thước và số installer).
//!
//! Quyết định chỉ bằng mã thoát và dữ liệu cấu trúc, không đọc chữ in ra của winget. Không log tên app, mã winget,
//! khóa hay đường dẫn (ADR 0013 mục 9).

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use tos_model::{AppOutcome, Arch, InstallScope, JournalAction, UninstallEntry};

use crate::rules::glob_match;
use crate::scan::normalize_name;
use crate::winget::is_winget_id;

// ---------------------------------------------------------------------------------------------
// Hằng (ADR 0013 mục 4.6, 4.5 (f))

/// Thời gian chờ một lần chạy winget.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// Chờ Windows Installer rảnh (`Global\_MSIExecute`) tối đa, sau khi dừng winget quá hạn hay trước khi gỡ.
pub const MSI_IDLE_WAIT: Duration = Duration::from_secs(10 * 60);
/// Số lần chạy `install` tối đa (lần đầu + thử lại).
pub const MAX_ATTEMPTS: u32 = 3;
/// Chờ trước lần thử lại thứ `n` = `RETRY_BASE × n`.
pub const RETRY_BASE: Duration = Duration::from_secs(30);
/// Manifest YAML lớn hơn mức này ⇒ (f) không đạt.
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
/// Manifest có nhiều mục installer hơn mức này ⇒ (f) không đạt.
pub const MAX_MANIFEST_INSTALLERS: usize = 64;
/// Phiên bản winget dài hơn mức này ⇒ không dùng `--version`.
pub const MAX_VERSION_CHARS: usize = 128;

// ---------------------------------------------------------------------------------------------
// Bảng mã thoát (returnCodes.md của winget-cli, bản 2026-05-13)

/// Lệnh winget mà Transfer OS chạy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WingetCommand {
    List,
    Install,
    Download,
    Uninstall,
}

/// Nhóm mã thoát. Mỗi mã thuộc đúng một nhóm trong bảng của từng lệnh; mã ngoài bảng là [`CodeGroup::Other`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodeGroup {
    /// Thành công; với `list` nghĩa là **thấy** app.
    Success,
    /// Thành công, cần khởi động lại để xong.
    SuccessReboot,
    /// Đã có (phiên bản này hay khác).
    AlreadyInstalled,
    /// Không tìm thấy gói / app.
    NotFound,
    /// Không áp được cho scope/kiến trúc này, hay đòi (hoặc cấm) nâng quyền.
    NotApplicable,
    /// Lỗi tạm: mạng, tải, trình cài bận, file đang dùng.
    Transient,
    /// Còn lại, kể cả mã ngoài bảng.
    Other,
}

const OK: u32 = 0;
const NO_APPLICABLE_INSTALLER: u32 = 0x8A15_0010;
const NO_APPLICATIONS_FOUND: u32 = 0x8A15_0014;
const NO_MANIFEST_FOUND: u32 = 0x8A15_0017;
const COMMAND_REQUIRES_ADMIN: u32 = 0x8A15_0019;
const DOWNLOAD_FAILED: u32 = 0x8A15_0008;
const UPDATE_NOT_APPLICABLE: u32 = 0x8A15_002B;
const DOWNLOAD_SIZE_MISMATCH: u32 = 0x8A15_002E;
const UPGRADE_VERSION_NOT_NEWER: u32 = 0x8A15_004F;
const INSTALLER_PROHIBITS_ELEVATION: u32 = 0x8A15_0056;
const PACKAGE_ALREADY_INSTALLED: u32 = 0x8A15_0061;
const DOWNLOAD_DEPENDENCIES: u32 = 0x8A15_006B;
const SERVICE_UNAVAILABLE: u32 = 0x8A15_006D;
const ADMIN_CONTEXT_ACTION_PROHIBITED: u32 = 0x8A15_007D;
const INSTALLER_ZERO_BYTE_FILE: u32 = 0x8A15_0086;
const INSTALL_PACKAGE_IN_USE: u32 = 0x8A15_0101;
const INSTALL_INSTALL_IN_PROGRESS: u32 = 0x8A15_0102;
const INSTALL_FILE_IN_USE: u32 = 0x8A15_0103;
const INSTALL_NO_NETWORK: u32 = 0x8A15_0107;
const INSTALL_REBOOT_REQUIRED_TO_FINISH: u32 = 0x8A15_0109;
const INSTALL_REBOOT_INITIATED: u32 = 0x8A15_010B;
const INSTALL_ALREADY_INSTALLED: u32 = 0x8A15_010D;
const INSTALL_DOWNGRADE: u32 = 0x8A15_010E;
const INSTALL_PACKAGE_IN_USE_BY_APPLICATION: u32 = 0x8A15_0111;
const INSTALL_SYSTEM_NOT_SUPPORTED: u32 = 0x8A15_0113;

/// Bảng `list --id … --exact`: chỉ hai nhóm "thấy"/"không thấy"; mã khác (nguồn lỗi, quyền) là `Other`.
pub const LIST_CODES: &[(u32, CodeGroup)] = &[
    (OK, CodeGroup::Success),
    (NO_APPLICATIONS_FOUND, CodeGroup::NotFound),
];

/// Bảng `install`.
pub const INSTALL_CODES: &[(u32, CodeGroup)] = &[
    (OK, CodeGroup::Success),
    (INSTALL_REBOOT_REQUIRED_TO_FINISH, CodeGroup::SuccessReboot),
    (INSTALL_REBOOT_INITIATED, CodeGroup::SuccessReboot),
    (PACKAGE_ALREADY_INSTALLED, CodeGroup::AlreadyInstalled),
    (INSTALL_ALREADY_INSTALLED, CodeGroup::AlreadyInstalled),
    (INSTALL_DOWNGRADE, CodeGroup::AlreadyInstalled),
    (UPDATE_NOT_APPLICABLE, CodeGroup::AlreadyInstalled),
    (UPGRADE_VERSION_NOT_NEWER, CodeGroup::AlreadyInstalled),
    (NO_APPLICATIONS_FOUND, CodeGroup::NotFound),
    (NO_MANIFEST_FOUND, CodeGroup::NotFound),
    (NO_APPLICABLE_INSTALLER, CodeGroup::NotApplicable),
    (INSTALL_SYSTEM_NOT_SUPPORTED, CodeGroup::NotApplicable),
    (COMMAND_REQUIRES_ADMIN, CodeGroup::NotApplicable),
    (INSTALLER_PROHIBITS_ELEVATION, CodeGroup::NotApplicable),
    (ADMIN_CONTEXT_ACTION_PROHIBITED, CodeGroup::NotApplicable),
    (DOWNLOAD_FAILED, CodeGroup::Transient),
    (DOWNLOAD_SIZE_MISMATCH, CodeGroup::Transient),
    (DOWNLOAD_DEPENDENCIES, CodeGroup::Transient),
    (INSTALLER_ZERO_BYTE_FILE, CodeGroup::Transient),
    (INSTALL_NO_NETWORK, CodeGroup::Transient),
    (SERVICE_UNAVAILABLE, CodeGroup::Transient),
    (INSTALL_PACKAGE_IN_USE, CodeGroup::Transient),
    (INSTALL_INSTALL_IN_PROGRESS, CodeGroup::Transient),
    (INSTALL_FILE_IN_USE, CodeGroup::Transient),
    (INSTALL_PACKAGE_IN_USE_BY_APPLICATION, CodeGroup::Transient),
];

/// Bảng `download` (lấy manifest cho (f)): mọi lỗi chỉ làm `reversible = false`, không chặn việc cài.
pub const DOWNLOAD_CODES: &[(u32, CodeGroup)] = &[
    (OK, CodeGroup::Success),
    (NO_APPLICATIONS_FOUND, CodeGroup::NotFound),
    (NO_MANIFEST_FOUND, CodeGroup::NotFound),
    (NO_APPLICABLE_INSTALLER, CodeGroup::NotApplicable),
    (DOWNLOAD_FAILED, CodeGroup::Transient),
    (DOWNLOAD_SIZE_MISMATCH, CodeGroup::Transient),
    (INSTALLER_ZERO_BYTE_FILE, CodeGroup::Transient),
    (SERVICE_UNAVAILABLE, CodeGroup::Transient),
];

/// Bảng `uninstall --product-code`.
pub const UNINSTALL_CODES: &[(u32, CodeGroup)] = &[
    (OK, CodeGroup::Success),
    (INSTALL_REBOOT_REQUIRED_TO_FINISH, CodeGroup::SuccessReboot),
    (INSTALL_REBOOT_INITIATED, CodeGroup::SuccessReboot),
    (NO_APPLICATIONS_FOUND, CodeGroup::NotFound),
    (COMMAND_REQUIRES_ADMIN, CodeGroup::NotApplicable),
    (SERVICE_UNAVAILABLE, CodeGroup::Transient),
    (INSTALL_PACKAGE_IN_USE, CodeGroup::Transient),
    (INSTALL_INSTALL_IN_PROGRESS, CodeGroup::Transient),
    (INSTALL_FILE_IN_USE, CodeGroup::Transient),
    (INSTALL_PACKAGE_IN_USE_BY_APPLICATION, CodeGroup::Transient),
];

/// Bảng mã của một lệnh.
pub fn code_table(cmd: WingetCommand) -> &'static [(u32, CodeGroup)] {
    match cmd {
        WingetCommand::List => LIST_CODES,
        WingetCommand::Install => INSTALL_CODES,
        WingetCommand::Download => DOWNLOAD_CODES,
        WingetCommand::Uninstall => UNINSTALL_CODES,
    }
}

/// Nhóm của mã thoát `code` (HRESULT dạng `i32`) theo bảng của `cmd`. Mã ngoài bảng là [`CodeGroup::Other`].
pub fn code_group(cmd: WingetCommand, code: i32) -> CodeGroup {
    let code = code as u32;
    code_table(cmd)
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(CodeGroup::Other, |(_, g)| *g)
}

// ---------------------------------------------------------------------------------------------
// Dựng đối số (mục 4.3)

/// Scope của lệnh; luôn có trên dòng lệnh, không bao giờ bỏ để winget tự chọn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandScope {
    Machine,
    User,
}

impl CommandScope {
    pub fn of(scope: &InstallScope) -> Self {
        if scope.is_machine() {
            Self::Machine
        } else {
            Self::User
        }
    }

    fn arg(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::User => "user",
        }
    }
}

/// Lý do không dựng được đối số. Không chứa giá trị đầu vào (mục 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgError {
    WingetId,
    Version,
    ProductCode,
    DownloadDir,
    /// `uninstall` chỉ cho app `Machine` (app `User` không tự hoàn tác).
    UserUninstall,
}

impl std::fmt::Display for ArgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::WingetId => "mã winget không hợp lệ",
            Self::Version => "phiên bản winget không hợp lệ",
            Self::ProductCode => "mã sản phẩm không dùng được để gỡ",
            Self::DownloadDir => "thư mục tải không hợp lệ",
            Self::UserUninstall => "không tự gỡ app cài cho một user",
        })
    }
}

/// Phiên bản dùng được với `--version`: không rỗng, ≤ [`MAX_VERSION_CHARS`], không bắt đầu bằng `-`, chỉ chữ số
/// ASCII, chữ, `.`, `-`, `+`, `_`.
pub fn is_winget_version(v: &str) -> bool {
    !v.is_empty()
        && v.chars().count() <= MAX_VERSION_CHARS
        && !v.starts_with('-')
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+_".contains(c))
}

fn common(scope: CommandScope) -> [&'static str; 7] {
    [
        "--exact",
        "--source",
        "winget",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--scope",
        scope.arg(),
    ]
}

fn build(head: &[&str], tail: Vec<OsString>, scope: CommandScope) -> Vec<OsString> {
    let mut out: Vec<OsString> = head.iter().map(OsString::from).collect();
    out.extend(tail);
    out.extend(common(scope).iter().map(OsString::from));
    out
}

fn check_id(id: &str) -> Result<(), ArgError> {
    if is_winget_id(id) {
        Ok(())
    } else {
        Err(ArgError::WingetId)
    }
}

fn check_version(v: Option<&str>) -> Result<(), ArgError> {
    match v {
        Some(v) if !is_winget_version(v) => Err(ArgError::Version),
        _ => Ok(()),
    }
}

/// `list --id <id>` (dò trước và sau cài).
pub fn list_args(id: &str, scope: CommandScope) -> Result<Vec<OsString>, ArgError> {
    check_id(id)?;
    Ok(build(&["list", "--id", id], vec![], scope))
}

/// `install --id <id> [--version V] --silent --accept-package-agreements`.
pub fn install_args(
    id: &str,
    version: Option<&str>,
    scope: CommandScope,
) -> Result<Vec<OsString>, ArgError> {
    check_id(id)?;
    check_version(version)?;
    let mut tail = Vec::new();
    if let Some(v) = version {
        tail.push("--version".into());
        tail.push(v.into());
    }
    tail.push("--silent".into());
    tail.push("--accept-package-agreements".into());
    Ok(build(&["install", "--id", id], tail, scope))
}

/// `download --id <id> --version V --download-directory <dir>`: chỉ để lấy manifest V cho (f), app `Machine`.
/// File installer tải về không bao giờ được chạy hay dùng lại.
pub fn download_args(id: &str, version: &str, dir: &Path) -> Result<Vec<OsString>, ArgError> {
    check_id(id)?;
    check_version(Some(version))?;
    let d = dir.as_os_str();
    if !dir.is_absolute() || d.to_string_lossy().starts_with('-') {
        return Err(ArgError::DownloadDir);
    }
    let tail = vec![
        "--version".into(),
        version.into(),
        "--download-directory".into(),
        d.to_owned(),
    ];
    Ok(build(
        &["download", "--id", id],
        tail,
        CommandScope::Machine,
    ))
}

/// `uninstall --product-code <mã> --silent`: chỉ agent, chỉ app `Machine`; không bao giờ gỡ theo `--id`.
pub fn uninstall_args(product_code: &str, scope: CommandScope) -> Result<Vec<OsString>, ArgError> {
    if scope != CommandScope::Machine {
        return Err(ArgError::UserUninstall);
    }
    if !tos_ipc::is_product_code(product_code) {
        return Err(ArgError::ProductCode);
    }
    Ok(build(
        &["uninstall", "--product-code", product_code],
        vec!["--silent".into()],
        scope,
    ))
}

// ---------------------------------------------------------------------------------------------
// Khớp app, so ảnh chụp khóa Uninstall (mục 4.4, 4.5)

/// Mục Uninstall khớp app: tên hiển thị khớp một mẫu `display_match` của quy tắc máy đích, hoặc trùng tên chuẩn hóa.
pub fn entry_matches(entry: &UninstallEntry, match_names: &[String]) -> bool {
    let norm = normalize_name(&entry.display_name);
    match_names.iter().any(|m| {
        glob_match(m, &entry.display_name) || (!norm.is_empty() && normalize_name(m) == norm)
    })
}

/// Tên khóa (thành phần cuối của đường dẫn): `ProductCode` winget dùng cho ARP.
pub fn key_name(entry: &UninstallEntry) -> &str {
    entry.key.rsplit('\\').next().unwrap_or("")
}

fn same_key(a: &UninstallEntry, b: &UninstallEntry) -> bool {
    a.key.eq_ignore_ascii_case(&b.key)
}

fn unchanged(a: &UninstallEntry, b: &UninstallEntry) -> bool {
    a.display_version == b.display_version && a.last_write == b.last_write
}

/// Số mục trong `entries` có tên khóa trùng `name` (không phân biệt hoa thường), mọi view.
pub fn key_name_count(entries: &[UninstallEntry], name: &str) -> usize {
    entries
        .iter()
        .filter(|e| key_name(e).eq_ignore_ascii_case(name))
        .count()
}

/// So ảnh trước/sau của cả scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotDiff {
    /// Khóa không có trong ảnh trước.
    pub new: Vec<UninstallEntry>,
    /// Khóa của ảnh trước bị mất, hay đổi `display_version`/`last_write`.
    pub changed: usize,
}

pub fn diff(before: &[UninstallEntry], after: &[UninstallEntry]) -> SnapshotDiff {
    let new = after
        .iter()
        .filter(|a| !before.iter().any(|b| same_key(a, b)))
        .cloned()
        .collect();
    let changed = before
        .iter()
        .filter(|b| !after.iter().any(|a| same_key(a, b) && unchanged(a, b)))
        .count();
    SnapshotDiff { new, changed }
}

// ---------------------------------------------------------------------------------------------
// Dò trước khi cài (mục 4.4)

/// Kết quả dò của một ngữ cảnh: mã `list` (`None` = quá hạn) và ảnh chụp (`None` = đọc khóa lỗi).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeResult {
    pub list_exit_code: Option<i32>,
    pub entries: Option<Vec<UninstallEntry>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreCheck {
    /// `list` không thấy và không mục nào khớp: cài; đồng thời đạt điều kiện (b).
    Install,
    AlreadyInstalled,
    /// Dò lỗi (quá hạn, đọc khóa lỗi, nguồn lỗi, quyền): việc làm tay.
    Manual,
}

/// Lỗi dò (quá hạn, đọc khóa lỗi, mã `list` ngoài hai nhóm "thấy"/"không thấy") xét **trước**: dò lỗi thì không kết
/// luận "đã có" dù một nửa kia thấy app.
pub fn pre_check(probe: &ProbeResult, match_names: &[String]) -> PreCheck {
    let Some(entries) = probe.entries.as_deref() else {
        return PreCheck::Manual;
    };
    let seen = match probe
        .list_exit_code
        .map(|c| code_group(WingetCommand::List, c))
    {
        Some(CodeGroup::Success) => true,
        Some(CodeGroup::NotFound) => false,
        _ => return PreCheck::Manual,
    };
    if seen || entries.iter().any(|e| entry_matches(e, match_names)) {
        PreCheck::AlreadyInstalled
    } else {
        PreCheck::Install
    }
}

// ---------------------------------------------------------------------------------------------
// Điều kiện (f): mã khai trong manifest của đúng phiên bản V

/// Scope khai trong một mục installer của manifest (`None` = không khai).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestScope {
    Machine,
    User,
}

/// Một mục installer của manifest V, phần cần cho (f). Bộ đọc YAML phải áp giá trị kế thừa từ gốc manifest (`Scope`,
/// `ProductCode`, `AppsAndFeaturesEntries` khai ở gốc) vào từng installer **trước** khi dựng kiểu này.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestInstaller {
    pub scope: Option<ManifestScope>,
    pub arch: Option<Arch>,
    /// `ProductCode` và `AppsAndFeaturesEntries[].ProductCode` của installer này.
    pub product_codes: Vec<String>,
}

/// Mã khai theo từng installer trong manifest của đúng phiên bản V (do `winget download` ghi ra).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestCodes {
    pub installers: Vec<ManifestInstaller>,
}

/// Phần của manifest YAML mà (f) cần. Các trường khác của winget bị bỏ qua; khai trùng một trường ⇒ lỗi (mơ hồ).
#[derive(serde::Deserialize)]
struct RawManifest {
    #[serde(rename = "PackageIdentifier")]
    package_identifier: String,
    /// Chuỗi YAML thường như `1.10` vẫn được đọc nguyên chữ (không qua số), có test.
    #[serde(rename = "PackageVersion")]
    package_version: String,
    #[serde(rename = "Scope")]
    scope: Option<String>,
    #[serde(rename = "ProductCode")]
    product_code: Option<String>,
    #[serde(rename = "AppsAndFeaturesEntries")]
    apps_and_features_entries: Option<Vec<RawArpEntry>>,
    #[serde(rename = "Installers")]
    installers: Vec<RawInstaller>,
}

#[derive(serde::Deserialize)]
struct RawInstaller {
    #[serde(rename = "Architecture")]
    architecture: String,
    #[serde(rename = "Scope")]
    scope: Option<String>,
    #[serde(rename = "ProductCode")]
    product_code: Option<String>,
    #[serde(rename = "AppsAndFeaturesEntries")]
    apps_and_features_entries: Option<Vec<RawArpEntry>>,
}

#[derive(serde::Deserialize)]
struct RawArpEntry {
    #[serde(rename = "ProductCode")]
    product_code: Option<String>,
}

fn parse_scope(s: &str) -> Option<Option<ManifestScope>> {
    match s {
        "machine" => Some(Some(ManifestScope::Machine)),
        "user" => Some(Some(ManifestScope::User)),
        _ => None,
    }
}

/// Kiến trúc winget → [`Arch`]. `arm`, `neutral` hợp lệ nhưng không bao giờ khớp kiến trúc đã cài (`Some(None)`);
/// giá trị lạ ⇒ `None` (manifest bị từ chối).
fn parse_arch(s: &str) -> Option<Option<Arch>> {
    match s {
        "x64" => Some(Some(Arch::X64)),
        "x86" => Some(Some(Arch::X86)),
        "arm64" => Some(Some(Arch::Arm64)),
        "arm" | "neutral" => Some(None),
        _ => None,
    }
}

fn arp_codes(entries: &[RawArpEntry]) -> impl Iterator<Item = &String> {
    entries.iter().filter_map(|e| e.product_code.as_ref())
}

/// Manifest V đã đọc: mã winget, phiên bản và mã theo từng installer.
struct ParsedManifest {
    id: String,
    version: String,
    codes: ManifestCodes,
}

fn parse_manifest(yaml: &[u8]) -> Option<ParsedManifest> {
    if yaml.is_empty() || yaml.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    // Lỗi cú pháp, kiểu sai, trường trùng, nhiều tài liệu ⇒ `None`. Không log lỗi: nó có thể chứa nội dung (mục 9).
    let raw: RawManifest = serde_norway::from_slice(yaml).ok()?;
    if raw.installers.is_empty() || raw.installers.len() > MAX_MANIFEST_INSTALLERS {
        return None;
    }
    if raw.package_identifier.is_empty() || raw.package_version.is_empty() {
        return None;
    }
    let root_scope = match raw.scope.as_deref() {
        Some(s) => parse_scope(s)?,
        None => None,
    };
    let mut installers = Vec::with_capacity(raw.installers.len());
    for i in &raw.installers {
        let scope = match i.scope.as_deref() {
            Some(s) => parse_scope(s)?,
            None => root_scope,
        };
        let arch = parse_arch(&i.architecture)?;
        // Khai ở installer thì thay giá trị ở gốc (luật kế thừa của winget), từng trường riêng.
        let code = i.product_code.as_ref().or(raw.product_code.as_ref());
        let arp = i
            .apps_and_features_entries
            .as_deref()
            .or(raw.apps_and_features_entries.as_deref())
            .unwrap_or_default();
        let mut product_codes: Vec<String> = Vec::new();
        for c in code.into_iter().chain(arp_codes(arp)) {
            if c.trim().is_empty() {
                return None;
            }
            if !product_codes.contains(c) {
                product_codes.push(c.clone());
            }
        }
        installers.push(ManifestInstaller {
            scope,
            arch,
            product_codes,
        });
    }
    Some(ParsedManifest {
        id: raw.package_identifier,
        version: raw.package_version,
        codes: ManifestCodes { installers },
    })
}

/// Đọc manifest YAML của V (do `winget download` ghi ra), không kiểm mã gói hay phiên bản. Dùng
/// [`read_manifest_codes_for`] khi biết gói và V (luôn đúng ở (f)).
///
/// `None` (⇒ (f) không đạt) khi: rỗng hay quá [`MAX_MANIFEST_BYTES`]; YAML lỗi, nhiều tài liệu, kiểu sai hay khai trùng
/// trường; thiếu `PackageIdentifier`, `PackageVersion` hay `Installers`; không có hoặc quá
/// [`MAX_MANIFEST_INSTALLERS`] installer; `Scope` hay `Architecture` có giá trị lạ; một `ProductCode` rỗng. `Scope`,
/// `ProductCode`, `AppsAndFeaturesEntries` ở gốc được áp vào installer không tự khai trường đó.
pub fn read_manifest_codes(yaml: &[u8]) -> Option<ManifestCodes> {
    parse_manifest(yaml).map(|m| m.codes)
}

/// Như [`read_manifest_codes`], thêm: `PackageIdentifier` phải bằng `winget_id` (không phân biệt hoa thường ASCII, như
/// winget) và `PackageVersion` phải bằng đúng `version`; lệch ⇒ `None`.
pub fn read_manifest_codes_for(
    yaml: &[u8],
    winget_id: &str,
    version: &str,
) -> Option<ManifestCodes> {
    let m = parse_manifest(yaml)?;
    if !m.id.eq_ignore_ascii_case(winget_id) || m.version != version {
        return None;
    }
    Some(m.codes)
}

/// Mã của các installer khớp scope `Machine` và kiến trúc `arch` đã cài. Khớp nghĩa là **đã khai và bằng**: installer
/// không khai scope hay kiến trúc, hoặc không biết kiến trúc đã cài, không chứng minh được gì nên không khớp. `None`
/// (⇒ (f) không đạt) khi: quá [`MAX_MANIFEST_INSTALLERS`] mục; không installer nào khớp; installer khớp không khai mã; hay
/// nhiều installer khớp mà khai mã khác nhau.
pub fn machine_codes(manifest: &ManifestCodes, arch: Option<Arch>) -> Option<Vec<String>> {
    if manifest.installers.len() > MAX_MANIFEST_INSTALLERS {
        return None;
    }
    let mut sets: Vec<Vec<String>> = manifest
        .installers
        .iter()
        .filter(|i| i.scope == Some(ManifestScope::Machine))
        .filter(|i| i.arch.is_some() && i.arch == arch)
        .map(|i| {
            let mut c: Vec<String> = i.product_codes.iter().map(|s| s.to_lowercase()).collect();
            c.sort();
            c.dedup();
            c
        })
        .collect();
    let first = sets.pop()?;
    if first.is_empty() || sets.iter().any(|s| *s != first) {
        return None;
    }
    Some(first)
}

// ---------------------------------------------------------------------------------------------
// Bảng quyết định sau cài (mục 4.5)

/// Những gì biết về app khi cài, đủ để quyết định.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallFacts {
    pub scope: InstallScope,
    /// (a) mã winget đã xác minh trong bộ quy tắc của máy đích.
    pub verified: bool,
    /// Tiêu chí khớp app (mẫu `display_match` hay tên chuẩn hóa của bảng map).
    pub match_names: Vec<String>,
    /// Ảnh chụp cả scope trước khi cài (đã dò: [`PreCheck::Install`] ⇒ (b) đạt).
    pub before: Vec<UninstallEntry>,
    /// (f) mã của installer khớp scope/kiến trúc trong manifest V ([`machine_codes`]); `None` = không có.
    pub manifest_codes: Option<Vec<String>>,
}

/// Kết quả một lần cài.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Dòng 1, 2, 5, 6.
    Uncertain,
    /// Dòng 3, 4. `proof` có (đúng một mục) khi tự hoàn tác được: ghi `AppInstalled`.
    Installed {
        reboot: bool,
        proof: Option<UninstallEntry>,
    },
    /// Dòng 7.
    Manual,
    /// Dòng 8: lỗi tạm, dò thấy chưa có app.
    Retry,
    /// Dòng 9.
    Failed,
}

/// Điều kiện (a), (d)–(f) trên ảnh sau cài. Trả mục mới khi đạt và scope `Machine`. **Tiền điều kiện** (người gọi bảo
/// đảm): (b) `facts.before` lấy từ lần dò trả [`PreCheck::Install`]; (c) `list` sau cài thấy app ([`decide`] kiểm).
pub fn proof_of_install(facts: &InstallFacts, after: &[UninstallEntry]) -> Option<UninstallEntry> {
    if !facts.scope.is_machine() || !facts.verified || facts.match_names.is_empty() {
        return None;
    }
    let d = diff(&facts.before, after);
    // (d) đúng một mục mới trong cả scope, khớp app, không mục cũ nào đổi.
    if d.new.len() != 1 || d.changed != 0 || !entry_matches(&d.new[0], &facts.match_names) {
        return None;
    }
    let entry = d.new.into_iter().next()?;
    let name = key_name(&entry);
    // (e) tên khóa duy nhất mọi view, dùng được làm bộ chọn gỡ.
    if key_name_count(after, name) != 1 || !tos_ipc::is_product_code(name) {
        return None;
    }
    // (f) manifest V khai đúng mã này.
    let codes = facts.manifest_codes.as_ref()?;
    if !codes.iter().any(|c| c.eq_ignore_ascii_case(name)) {
        return None;
    }
    Some(entry)
}

/// Bảng quyết định, xét theo thứ tự (dòng đầu tiên khớp thắng).
pub fn decide(install_exit: Option<i32>, after: &ProbeResult, facts: &InstallFacts) -> Decision {
    // 1. Quá hạn hay hủy.
    let Some(code) = install_exit else {
        return Decision::Uncertain;
    };
    // 2. Dò sau cài lỗi.
    let Some(entries) = after.entries.as_deref() else {
        return Decision::Uncertain;
    };
    let seen = match after
        .list_exit_code
        .map(|c| code_group(WingetCommand::List, c))
    {
        Some(CodeGroup::Success) => true,
        Some(CodeGroup::NotFound) => false,
        _ => return Decision::Uncertain,
    };
    let group = code_group(WingetCommand::Install, code);
    let success = matches!(group, CodeGroup::Success | CodeGroup::SuccessReboot);
    if success {
        if !seen {
            // 5.
            return Decision::Uncertain;
        }
        // 3, 4.
        return Decision::Installed {
            reboot: group == CodeGroup::SuccessReboot,
            proof: proof_of_install(facts, entries),
        };
    }
    // 6. Mã khác thành công nhưng có dấu hiệu biến động.
    let d = diff(&facts.before, entries);
    let new_match = d.new.iter().any(|e| entry_matches(e, &facts.match_names));
    if seen || new_match || d.changed != 0 {
        return Decision::Uncertain;
    }
    match group {
        // 7.
        CodeGroup::NotApplicable => Decision::Manual,
        // 8.
        CodeGroup::Transient => Decision::Retry,
        // 9.
        _ => Decision::Failed,
    }
}

/// Chờ trước lần chạy thứ `next_attempt` (2, 3, …); `None` khi đã hết lượt.
pub fn retry_delay(next_attempt: u32) -> Option<Duration> {
    (2..=MAX_ATTEMPTS)
        .contains(&next_attempt)
        .then(|| RETRY_BASE * (next_attempt - 1))
}

// ---------------------------------------------------------------------------------------------
// Hoàn tác `AppInstalled` (mục 4.5)

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UndoDecision {
    /// Gỡ bằng `--product-code` với tên khóa đã ghi trong journal.
    Uninstall { product_code: String },
    /// Mục đã mất: xong (lặp lại được).
    Done,
    /// Không gỡ: việc làm tay.
    Manual,
}

/// Quyết định trước khi gỡ, từ journal (`scope`, `installed`, `match_names`) và ảnh chụp hiện tại của cả scope
/// (`None` = đọc khóa lỗi).
pub fn undo_decision(
    scope: &InstallScope,
    installed: &[UninstallEntry],
    match_names: &[String],
    current: Option<&[UninstallEntry]>,
) -> UndoDecision {
    // Kiểm rỗng trước mọi phép "mọi mục…".
    if installed.len() != 1 || match_names.is_empty() || !scope.is_machine() {
        return UndoDecision::Manual;
    }
    let Some(current) = current else {
        return UndoDecision::Manual;
    };
    let recorded = &installed[0];
    let name = key_name(recorded);
    let Some(now) = current.iter().find(|e| same_key(e, recorded)) else {
        return UndoDecision::Done;
    };
    let others_match = current
        .iter()
        .any(|e| !same_key(e, recorded) && entry_matches(e, match_names));
    if !unchanged(now, recorded)
        || key_name_count(current, name) != 1
        || !tos_ipc::is_product_code(name)
        || others_match
    {
        return UndoDecision::Manual;
    }
    UndoDecision::Uninstall {
        product_code: name.to_string(),
    }
}

/// Sau `uninstall`: xong chỉ khi mục đã mất (mã "không tìm thấy" cũng vậy); quá hạn hay mục còn ⇒ việc làm tay.
pub fn after_uninstall(
    exit_code: Option<i32>,
    recorded: &UninstallEntry,
    current: Option<&[UninstallEntry]>,
) -> UndoDecision {
    match (exit_code, current) {
        (Some(_), Some(cur)) if !cur.iter().any(|e| same_key(e, recorded)) => UndoDecision::Done,
        _ => UndoDecision::Manual,
    }
}

// ---------------------------------------------------------------------------------------------
// Trình tự qua runner tiêm được

/// Chạy winget và đọc ảnh chụp khóa Uninstall trong một ngữ cảnh (agent cho `Machine`, GUI cho `User`).
pub trait WingetRunner {
    /// Chạy `winget.exe` (đường dẫn tuyệt đối đã phân giải) với mảng đối số; `None` = quá hạn hay bị hủy (đã dừng cây
    /// tiến trình và chờ Installer rảnh).
    fn run(&mut self, args: &[OsString], timeout: Duration) -> Option<i32>;
    /// Ảnh chụp khóa Uninstall của cả scope, mọi view; `None` = đọc lỗi.
    fn uninstall_entries(&mut self, scope: CommandScope) -> Option<Vec<UninstallEntry>>;
    /// Chờ trước lần thử lại.
    fn wait(&mut self, d: Duration);
    /// Chờ Windows Installer rảnh (`Global\_MSIExecute`) tối đa `max`, chỉ để tránh chạy chồng, không phải bằng chứng.
    fn wait_installer_idle(&mut self, max: Duration);
}

/// Yêu cầu cài một app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallRequest {
    pub winget_id: String,
    /// Phiên bản V (đã chọn cho (f)); `None` = cài bản mặc định, khi đó (f) không đạt.
    pub version: Option<String>,
    pub scope: InstallScope,
    pub verified: bool,
    pub match_names: Vec<String>,
    /// (f) đã tính bằng [`machine_codes`]; bỏ qua khi `version` là `None`.
    pub manifest_codes: Option<Vec<String>>,
}

/// Kết quả cài một app, cho `AppResult`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReport {
    pub outcome: AppOutcome,
    pub reversible: bool,
    pub attempts: u32,
    pub exit_code: Option<i32>,
    /// Câu tiếng Việt cho người dùng, không chứa chữ in ra của winget.
    pub message: Option<String>,
}

fn report(outcome: AppOutcome, attempts: u32, exit_code: Option<i32>, msg: &str) -> InstallReport {
    InstallReport {
        outcome,
        reversible: false,
        attempts,
        exit_code,
        message: (!msg.is_empty()).then(|| msg.to_string()),
    }
}

fn probe(r: &mut dyn WingetRunner, id: &str, scope: CommandScope) -> ProbeResult {
    let list_exit_code = match list_args(id, scope) {
        Ok(a) => r.run(&a, RUN_TIMEOUT),
        Err(_) => None,
    };
    ProbeResult {
        list_exit_code,
        entries: r.uninstall_entries(scope),
    }
}

/// Cài một app: dò, ghi `AppInstallStarted`, chạy `install` (thử lại lỗi tạm), hậu kiểm, ghi `AppInstalled` khi
/// chứng minh được. Hợp đồng của `journal`: chỉ trả `Ok` sau khi dòng đã ghi **và flush** xuống đĩa (ADR 0013 mục 4.5);
/// trả lỗi ⇒ dừng an toàn (không cài, hoặc cài được mà `reversible = false`).
pub fn install_app(
    runner: &mut dyn WingetRunner,
    req: &InstallRequest,
    journal: &mut dyn FnMut(JournalAction) -> Result<(), String>,
) -> InstallReport {
    let scope = CommandScope::of(&req.scope);
    let args = match install_args(&req.winget_id, req.version.as_deref(), scope) {
        Ok(a) => a,
        Err(_) => {
            return report(
                AppOutcome::Manual,
                0,
                None,
                "Mã winget không hợp lệ: cài tay.",
            );
        }
    };
    let before = probe(runner, &req.winget_id, scope);
    match pre_check(&before, &req.match_names) {
        PreCheck::AlreadyInstalled => return report(AppOutcome::AlreadyInstalled, 0, None, ""),
        PreCheck::Manual => {
            return report(
                AppOutcome::Manual,
                0,
                None,
                "Không dò được app trên máy mới: kiểm tra và cài tay nếu cần.",
            );
        }
        PreCheck::Install => {}
    }
    let facts = InstallFacts {
        scope: req.scope.clone(),
        verified: req.verified,
        match_names: req.match_names.clone(),
        before: before.entries.unwrap_or_default(),
        manifest_codes: req.version.as_ref().and(req.manifest_codes.clone()),
    };
    if journal(JournalAction::AppInstallStarted {
        winget_id: req.winget_id.clone(),
        scope: req.scope.clone(),
    })
    .is_err()
    {
        return report(
            AppOutcome::Failed,
            0,
            None,
            "Không ghi được nhật ký hoàn tác: chưa cài.",
        );
    }
    let mut attempt = 1;
    loop {
        let exit = runner.run(&args, RUN_TIMEOUT);
        if exit.is_none() {
            // Dòng 1: runner đã dừng cây tiến trình và chờ Installer rảnh; dò thêm không đổi kết quả.
            return report(
                AppOutcome::Uncertain,
                attempt,
                None,
                "Quá thời gian chờ khi cài: kiểm tra app trên máy mới.",
            );
        }
        let after = probe(runner, &req.winget_id, scope);
        match decide(exit, &after, &facts) {
            Decision::Uncertain => {
                return report(
                    AppOutcome::Uncertain,
                    attempt,
                    exit,
                    "Không xác định được app đã cài hay chưa: kiểm tra trên máy mới.",
                );
            }
            Decision::Manual => {
                return report(
                    AppOutcome::Manual,
                    attempt,
                    exit,
                    "Không cài tự động được cho tài khoản này: cài tay.",
                );
            }
            Decision::Failed => {
                return report(AppOutcome::Failed, attempt, exit, "Cài không thành công.");
            }
            Decision::Retry => match retry_delay(attempt + 1) {
                Some(d) => {
                    runner.wait(d);
                    attempt += 1;
                }
                None => {
                    return report(
                        AppOutcome::Failed,
                        attempt,
                        exit,
                        "Cài không thành công sau nhiều lần thử (mạng hoặc trình cài bận).",
                    );
                }
            },
            Decision::Installed { reboot, proof } => {
                let outcome = if reboot {
                    AppOutcome::InstalledRebootRequired
                } else {
                    AppOutcome::Installed
                };
                let reversible = proof.is_some_and(|entry| {
                    journal(JournalAction::AppInstalled {
                        winget_id: req.winget_id.clone(),
                        scope: req.scope.clone(),
                        installed: vec![entry],
                        match_names: req.match_names.clone(),
                    })
                    .is_ok()
                });
                let mut r = report(
                    outcome,
                    attempt,
                    exit,
                    if reversible {
                        ""
                    } else {
                        "Hoàn tác sẽ không tự gỡ app này: gỡ tay nếu không cần."
                    },
                );
                r.reversible = reversible;
                return r;
            }
        }
    }
}

/// Hoàn tác `AppInstalled`: dò, gỡ bằng `--product-code` khi đủ điều kiện, dò lại. Không bao giờ chạy lệnh gỡ cho
/// app `User` hay khi journal thiếu danh tính.
pub fn undo_app(
    runner: &mut dyn WingetRunner,
    scope: &InstallScope,
    installed: &[UninstallEntry],
    match_names: &[String],
) -> UndoDecision {
    let cmd_scope = CommandScope::of(scope);
    // Journal thiếu danh tính hay tiêu chí: không chờ, không đọc khóa.
    if !scope.is_machine() || installed.len() != 1 || match_names.is_empty() {
        return UndoDecision::Manual;
    }
    // Chờ Installer rảnh **trước** khi chụp và kiểm danh tính: không gỡ theo kết quả kiểm đã cũ.
    runner.wait_installer_idle(MSI_IDLE_WAIT);
    let current = runner.uninstall_entries(cmd_scope);
    match undo_decision(scope, installed, match_names, current.as_deref()) {
        UndoDecision::Uninstall { product_code } => {
            let Ok(args) = uninstall_args(&product_code, cmd_scope) else {
                return UndoDecision::Manual;
            };
            let exit = runner.run(&args, RUN_TIMEOUT);
            let after = runner.uninstall_entries(cmd_scope);
            after_uninstall(exit, &installed[0], after.as_deref())
        }
        other => other,
    }
}
