//! Service Win32 của app tầng B (P5-2, ADR 0014 mục 2–3, **bản nháp**).
//!
//! Lớp API Windows với kiểu nội bộ: `SettingKind::Service` và các trường mới của `ApplyContext`
//! (`run_id`, `app_files`) chưa có trong `tos-model`, nên ở đây chưa có cặp `Collector`/`Applier`.
//! Wrapper `Applier` (đọc `SettingItem.payload` bằng `common::decode`, ghi
//! `JournalAction::Setting { kind: service, name, undo }` qua `Journal`) sẽ nối khi PR cài ADR 0014
//! vào `tos-model` gộp; lõi áp đã nhận closure `record` thay cho journal.
//!
//! - Thu (máy nguồn, chỉ đọc): [`collect_services`] mở SCM bằng `SC_MANAGER_ENUMERATE_SERVICE`,
//!   service bằng `SERVICE_QUERY_CONFIG`, khóa `Parameters` bằng `KEY_READ`. Không bao giờ thu
//!   driver; chỉ thu service có exe (tách từ ImagePath) nằm trong một thư mục cài của app và đổi
//!   được sang `LogicalPath` theo bảng gốc của máy nguồn. [`kernel_drivers_in`] cho P5-5.
//! - Áp (máy đích, admin): [`apply_service`] theo thứ tự ADR mục 3; dấu sở hữu
//!   `TransferOS:<run_id>` ghi vào giá trị [`MARKER_VALUE`] của khóa service. **Không khởi
//!   động** service.
//! - Hoàn tác: [`undo_service`] chỉ gỡ service còn mang đúng dấu.
//! - SCM đi qua trait [`Scm`] để test logic bằng bản giả; bản thật là [`Win32Scm`].
//! - Log chỉ tên service (ADR 0008): không log đối số, giá trị `Parameters`.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tos_model::{
    ApplyContext, ItemStatus, LogicalPath, MAX_SETTING_PAYLOAD, ModelError, PathRoot, RegData,
    RegValue,
};
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, WIN32_ERROR,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceStatus, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO,
    SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_DISABLED, SERVICE_DRIVER, SERVICE_ERROR,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_REQUIRED_PRIVILEGES_INFOW,
    SERVICE_SID_INFO, SERVICE_START_TYPE, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STOP,
    SERVICE_STOPPED, SERVICE_WIN32, SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, RegType};

use crate::Ctx;
use crate::nofollow::{Stat, stat_beneath};

/// snake_case của `SettingKind::Service` (ADR 0014 mục 1); sẽ là `Applier::name()`.
pub const NAME: &str = "service";
/// Thời gian chờ service dừng khi hoàn tác (ADR 0014 mục 3).
pub const STOP_TIMEOUT: Duration = Duration::from_secs(30);
/// Giá trị REG_SZ trong khóa service mang dấu sở hữu (SCM bỏ qua giá trị lạ).
pub const MARKER_VALUE: &str = "TransferOSMarker";
/// Khóa service dưới HKLM.
const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";
/// Độ dài tối đa (ký tự) của tên service, tên hiển thị, tên phụ thuộc (giới hạn của SCM).
const MAX_NAME_CHARS: usize = 256;
/// Độ dài tối đa (ký tự) của tên value registry.
const MAX_VALUE_NAME_CHARS: usize = 16_383;
/// Cờ cũ `SERVICE_INTERACTIVE_PROCESS` (không có trong `windows` 0.62): bỏ qua khi thu.
const SERVICE_INTERACTIVE_PROCESS: u32 = 0x100;
/// `SERVICE_SID_TYPE_RESTRICTED` (không có trong `windows` 0.62).
const SID_TYPE_RESTRICTED: u32 = 3;
/// Quyền chuẩn `DELETE` trên handle service.
const DELETE_ACCESS: u32 = 0x0001_0000;
/// `REG_LINK`: không bao giờ ghi.
const REG_LINK: u32 = 6;

// ---------------------------------------------------------------------------------------------
// Payload và undo (gom một chỗ: tên trường còn có thể đổi theo bản duyệt ADR 0014)
// ---------------------------------------------------------------------------------------------

/// Payload của một service (ADR 0014 mục 3). JSON mẫu:
///
/// ```json
/// {"name":"AcmeSync","display_name":"Acme Sync Service","description":"Đồng bộ dữ liệu Acme",
///  "service_type":"own_process","start":"auto_delayed","error_control":"normal",
///  "exe":{"root":{"kind":"program_files"},"rel":"Acme\\AcmeSvc.exe"},"args":"-service",
///  "load_order_group":null,"dependencies":["Tcpip"],
///  "account":{"kind":"local_system"},"sid_type":"unrestricted","required_privileges":[],
///  "parameters":[{"name":"Port","data":{"type":"dword","value":8080}}],"parameters_truncated":false}
/// ```
///
/// - `name`: tên khóa dưới `Services` (không phải tên hiển thị), cũng là `SettingItem.name`.
/// - `exe`: exe (host) của service theo gốc máy nguồn; `args`: phần còn lại của ImagePath,
///   giữ nguyên. Applier tự dựng lệnh `"<exe>" <args>`.
/// - `parameters`: giá trị trực tiếp của `Services\<name>\Parameters`; có khóa con hoặc giá trị
///   không chép được → `parameters_truncated: true`.
///
/// `Debug` không in `args`, `description`, `parameters` (có thể chứa token; ADR 0014 mục 2.7).
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServicePayload {
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    pub service_type: ServiceType,
    pub start: StartType,
    pub error_control: ErrorControl,
    pub exe: LogicalPath,
    pub args: String,
    pub load_order_group: Option<String>,
    pub dependencies: Vec<String>,
    pub account: ServiceAccount,
    pub sid_type: SidType,
    pub required_privileges: Vec<String>,
    pub parameters: Vec<RegValue>,
    #[serde(default)]
    pub parameters_truncated: bool,
}

impl fmt::Debug for ServicePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServicePayload")
            .field("name", &self.name)
            .field("service_type", &self.service_type)
            .field("start", &self.start)
            .field("exe", &self.exe)
            .field("args", &format_args!("<ẩn>"))
            .field("account", &self.account.kind)
            .field(
                "parameters",
                &format_args!("<ẩn, {} giá trị>", self.parameters.len()),
            )
            .field("parameters_truncated", &self.parameters_truncated)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceType {
    OwnProcess,
    /// Chỉ khi exe host nằm trong thư mục cài của app (không bao giờ `svchost.exe` của Windows).
    ShareProcess,
}

/// Không có `boot`/`system`: chỉ dành cho driver.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartType {
    Auto,
    AutoDelayed,
    Demand,
    Disabled,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorControl {
    Ignore,
    Normal,
    Severe,
    Critical,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SidType {
    None,
    Unrestricted,
    Restricted,
}

/// Tài khoản chạy service: `{"kind":"local_system"}` hoặc `{"kind":"user","account":"MAY\\ten"}`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccount {
    pub kind: AccountKind,
    /// Chỉ có (và bắt buộc) khi `kind = user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    LocalSystem,
    LocalService,
    NetworkService,
    /// `NT SERVICE\<tên service>`.
    Virtual,
    /// Tài khoản user (`MAY\ten`, `DOMAIN\ten`): mật khẩu không đọc được → applier trả `Manual`.
    User,
}

/// `undo` của `JournalAction::Setting { kind: service, … }`:
/// `{"name":"AcmeSync","marker":"TransferOS:<run_id>"}`. Hoàn tác chỉ gỡ khi giá trị
/// [`MARKER_VALUE`] của service còn đúng bằng `marker`. Không có trường bí mật.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceUndo {
    pub name: String,
    pub marker: String,
}

/// Kết quả áp một service (sẽ thành `ItemResult` trong wrapper `Applier`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceApplyOutcome {
    pub status: ItemStatus,
    /// Tiếng Việt; chỉ có tên service/tài khoản/phụ thuộc, không có đối số hay giá trị.
    pub message: String,
}

fn invalid(msg: String) -> ModelError {
    ModelError::Other(msg)
}

fn no_control(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

/// Tên service: 1–256 ký tự, không `\`, `/`, ký tự điều khiển.
fn check_service_name(name: &str) -> Result<(), ModelError> {
    let n = name.chars().count();
    if n == 0 || n > MAX_NAME_CHARS || name.contains(['\\', '/']) || !no_control(name) {
        return Err(invalid("tên service trong gói không hợp lệ".into()));
    }
    Ok(())
}

/// Dấu sở hữu của lần chạy: `TransferOS:<run_id>`; `run_id` 1–64 ký tự chữ/số/`-`.
pub fn marker_for(run_id: &str) -> Result<String, ModelError> {
    if run_id.is_empty()
        || run_id.len() > 64
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(invalid("mã lần chạy (run_id) không hợp lệ".into()));
    }
    Ok(format!("TransferOS:{run_id}"))
}

impl ServicePayload {
    /// Kiểm payload (manifest không tin cậy). Lỗi không chứa dữ liệu ngoài tên service.
    pub fn validate(&self) -> Result<(), ModelError> {
        check_service_name(&self.name)?;
        let name = &self.name;
        let bad = |what: &str| Err(invalid(format!("service {name}: {what} không hợp lệ")));
        if self.display_name.chars().count() > MAX_NAME_CHARS || !no_control(&self.display_name) {
            return bad("tên hiển thị");
        }
        if self
            .description
            .as_deref()
            .is_some_and(|d| d.contains('\0'))
        {
            return bad("mô tả");
        }
        if self.exe.rel.is_empty() || self.exe.validate().is_err() {
            return bad("đường dẫn chương trình");
        }
        if !no_control(&self.args) {
            return bad("đối số");
        }
        if self
            .load_order_group
            .as_deref()
            .is_some_and(|g| g.chars().count() > MAX_NAME_CHARS || !no_control(g))
        {
            return bad("nhóm nạp");
        }
        for d in &self.dependencies {
            if check_service_name(d.strip_prefix('+').unwrap_or(d)).is_err() {
                return bad("danh sách phụ thuộc");
            }
        }
        match (self.account.kind, &self.account.account) {
            (AccountKind::User, Some(a))
                if !a.is_empty() && a.chars().count() <= MAX_NAME_CHARS && no_control(a) => {}
            (AccountKind::User, _) | (_, Some(_)) => return bad("tài khoản"),
            (_, None) => {}
        }
        for p in &self.required_privileges {
            let ok = p.len() > 2
                && p.len() <= 64
                && p.starts_with("Se")
                && p.bytes().all(|b| b.is_ascii_alphanumeric());
            if !ok {
                return bad("đặc quyền");
            }
        }
        let mut seen = BTreeSet::new();
        for v in &self.parameters {
            if v.name.chars().count() > MAX_VALUE_NAME_CHARS
                || v.name.contains('\0')
                || !seen.insert(v.name.to_lowercase())
                || reg_data_to_raw(&v.data).is_err()
            {
                return bad("giá trị trong Parameters");
            }
        }
        if payload_size(self) > MAX_SETTING_PAYLOAD {
            return bad("kích thước dữ liệu");
        }
        Ok(())
    }
}

fn payload_size(p: &ServicePayload) -> usize {
    serde_json::to_vec(p).map_or(usize::MAX, |b| b.len())
}

impl ServiceUndo {
    pub fn validate(&self) -> Result<(), ModelError> {
        check_service_name(&self.name)?;
        if !self.marker.starts_with("TransferOS:") || !no_control(&self.marker) {
            return Err(invalid(format!(
                "bản ghi hoàn tác service {}: dấu sở hữu không hợp lệ",
                self.name
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Đường dẫn: giải ImagePath, tách exe, so thư mục, đổi sang LogicalPath (hàm thuần)
// ---------------------------------------------------------------------------------------------

/// Thay `%TÊN%` bằng `lookup(TÊN)`; biến không có giữ nguyên.
pub(crate) fn expand_env(s: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) if j > 0 => {
                let name = &after[..j];
                match lookup(name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[j + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Bỏ tiền tố `\??\`, `\SystemRoot\` → `%SystemRoot%\`, giải biến môi trường.
pub(crate) fn normalize_image_path(raw: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest;
    }
    let s = match s.get(..12) {
        Some(head) if head.eq_ignore_ascii_case(r"\SystemRoot\") => {
            format!(r"%SystemRoot%\{}", &s[12..])
        }
        _ => s.to_string(),
    };
    expand_env(&s, lookup)
}

/// Tách dòng lệnh thành `(exe, phần còn lại)`. Có ngoặc kép → exe trong ngoặc. Không ngoặc →
/// tới hết `.exe` đầu tiên đứng trước khoảng trắng/cuối chuỗi (đường dẫn có dấu cách không
/// ngoặc), không có `.exe` thì tới khoảng trắng đầu tiên.
pub fn split_image_path(cmd: &str) -> (&str, &str) {
    let s = cmd.trim_start();
    if let Some(inner) = s.strip_prefix('"') {
        return match inner.find('"') {
            Some(end) => (&inner[..end], &inner[end + 1..]),
            None => (inner, ""),
        };
    }
    let lower = s.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(".exe") {
        let end = from + i + 4;
        if lower[end..].chars().next().is_none_or(char::is_whitespace) {
            return (&s[..end], &s[end..]);
        }
        from = end;
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    (&s[..end], &s[end..])
}

/// Đường dẫn tuyệt đối cục bộ `X:\…`: không UNC, không `\\?\`, không `/`, không thành phần rỗng,
/// `.`, `..`.
pub(crate) fn is_local_absolute(path: &str) -> bool {
    let b = path.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    !path.contains(['/', '"'])
        && no_control(path)
        && path[3..]
            .split('\\')
            .all(|p| !p.is_empty() && p != "." && p != "..")
}

/// Thành phần của đường dẫn để so (bỏ `\\?\`, `\` cuối); `None` nếu rỗng hoặc có `.`/`..`.
fn components(s: &str) -> Option<Vec<&str>> {
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let s = s.trim_end_matches(['\\', '/']);
    if s.is_empty() {
        return None;
    }
    let parts: Vec<&str> = s.split(['\\', '/']).collect();
    if parts.iter().skip(1).any(|p| *p == "." || *p == "..") {
        return None;
    }
    Some(parts)
}

/// Phần tương đối của `path` bên trong `dir` (so từng thành phần, không phân biệt hoa thường);
/// `None` nếu không nằm bên trong (kể cả `path == dir`).
pub(crate) fn rel_under(path: &str, dir: &str) -> Option<String> {
    let (p, d) = (components(path)?, components(dir)?);
    let inside = p.len() > d.len()
        && p.iter()
            .zip(&d)
            .all(|(a, b)| a.to_lowercase() == b.to_lowercase());
    inside.then(|| p[d.len()..].join("\\"))
}

/// `path` nằm **bên trong** `dir` (theo ranh giới thư mục, không phân biệt hoa thường).
pub fn is_under(path: &str, dir: &str) -> bool {
    rel_under(path, dir).is_some()
}

fn under_any(path: &str, dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|d| is_under(path, &d.to_string_lossy()))
}

/// Đường dẫn thật của máy nguồn → `LogicalPath` theo gốc sâu nhất chứa nó; `None` nếu không
/// gốc nào chứa (ổ khác, `%SystemRoot%`, mạng) hoặc phần tương đối không hợp lệ.
pub fn to_logical(path: &str, source_roots: &[(PathRoot, PathBuf)]) -> Option<LogicalPath> {
    if !is_local_absolute(path) {
        return None;
    }
    source_roots
        .iter()
        .filter_map(|(root, dir)| {
            let dir = dir.to_string_lossy();
            let rel = rel_under(path, &dir)?;
            Some((components(&dir)?.len(), root, rel))
        })
        .max_by_key(|(depth, _, _)| *depth)
        .and_then(|(_, root, rel)| LogicalPath::new(root.clone(), rel).ok())
}

/// Gốc `ProgramFiles`, `ProgramFilesX86`, `ProgramData` của máy đang chạy (biến môi trường),
/// dùng làm bảng gốc nguồn cho [`collect_services`].
pub fn machine_roots() -> Vec<(PathRoot, PathBuf)> {
    [
        (PathRoot::ProgramFiles, "ProgramFiles"),
        (PathRoot::ProgramFilesX86, "ProgramFiles(x86)"),
        (PathRoot::ProgramData, "ProgramData"),
    ]
    .into_iter()
    .filter_map(|(root, var)| Some((root, PathBuf::from(std::env::var_os(var)?))))
    .collect()
}

/// Dạng chuẩn của đường dẫn file để so với `app_files` (ADR 0014 mục 2.2): bỏ `\\?\`, `/` → `\`,
/// chữ thường. Lõi dùng cùng hàm khi điền `app_files`.
pub fn normalize_file_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_lowercase()
}

fn service_type_of(raw: u32) -> Option<ServiceType> {
    if raw & SERVICE_DRIVER.0 != 0 {
        return None;
    }
    match raw & !SERVICE_INTERACTIVE_PROCESS {
        t if t == SERVICE_WIN32_OWN_PROCESS.0 => Some(ServiceType::OwnProcess),
        t if t == SERVICE_WIN32_SHARE_PROCESS.0 => Some(ServiceType::ShareProcess),
        // User service (0x40), bản theo user (0x80), loại lạ: không thu.
        _ => None,
    }
}

/// `(exe, args)` của service Win32 nếu là service của app: không phải driver/user service, exe
/// tuyệt đối cục bộ nằm trong một `install_dirs`. `args` đã bỏ khoảng trắng đầu.
pub(crate) fn app_command(
    service_type: u32,
    binary_path: &str,
    install_dirs: &[PathBuf],
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<(String, String)> {
    service_type_of(service_type)?;
    let cmd = normalize_image_path(binary_path, lookup);
    let (exe, args) = split_image_path(&cmd);
    (is_local_absolute(exe) && under_any(exe, install_dirs))
        .then(|| (exe.to_string(), args.trim_start().to_string()))
}

/// Đường dẫn file `.sys` của driver: ImagePath rỗng → `System32\drivers\<tên>.sys`; đường dẫn
/// tương đối tính từ `%SystemRoot%` (như trình nạp driver).
pub(crate) fn driver_file(
    name: &str,
    binary_path: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> String {
    let raw = if binary_path.trim().is_empty() {
        format!(r"System32\drivers\{name}.sys")
    } else {
        binary_path.to_string()
    };
    // ImagePath của driver là đường dẫn file, không có đối số (có thể có dấu cách, không ngoặc).
    let cmd = normalize_image_path(&raw, lookup);
    let file = cmd.trim().trim_matches('"').trim_start_matches('\\');
    if file.as_bytes().get(1) == Some(&b':') {
        file.to_string()
    } else {
        let root = lookup("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        format!(r"{}\{file}", root.trim_end_matches('\\'))
    }
}

fn env_lookup(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

// ---------------------------------------------------------------------------------------------
// Chuyển cấu hình Win32 → payload (hàm thuần)
// ---------------------------------------------------------------------------------------------

/// Cấu hình đọc từ SCM (`QueryServiceConfigW` + `QueryServiceConfig2W`) và registry.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RawService {
    pub name: String,
    pub display_name: String,
    pub service_type: u32,
    pub start_type: u32,
    pub error_control: u32,
    pub binary_path: String,
    pub load_order_group: String,
    pub dependencies: Vec<String>,
    /// `lpServiceStartName`; rỗng = LocalSystem.
    pub start_name: String,
    pub description: Option<String>,
    pub delayed_auto_start: bool,
    pub sid_type: u32,
    pub required_privileges: Vec<String>,
    pub parameters: Vec<RegValue>,
    pub parameters_truncated: bool,
}

fn account_of(start_name: &str, service: &str) -> ServiceAccount {
    let s = start_name.trim();
    let eq = |a: &str| s.eq_ignore_ascii_case(a);
    let kind = if s.is_empty() || eq("LocalSystem") || eq(r".\LocalSystem") {
        AccountKind::LocalSystem
    } else if eq(r"NT AUTHORITY\LocalService") || eq(r"NT AUTHORITY\Local Service") {
        AccountKind::LocalService
    } else if eq(r"NT AUTHORITY\NetworkService") || eq(r"NT AUTHORITY\Network Service") {
        AccountKind::NetworkService
    } else if eq(&format!(r"NT SERVICE\{service}")) {
        AccountKind::Virtual
    } else {
        return ServiceAccount {
            kind: AccountKind::User,
            account: Some(s.to_string()),
        };
    };
    ServiceAccount {
        kind,
        account: None,
    }
}

/// Kết quả đổi một service sang payload.
#[derive(Debug, PartialEq)]
pub(crate) enum Converted {
    Service(Box<ServicePayload>),
    /// Payload hoàn chỉnh vượt `MAX_SETTING_PAYLOAD` (ADR 0014 mục 2.6).
    TooLarge,
    /// Không thu: driver, user service, exe ngoài thư mục cài hoặc không đổi được sang
    /// `LogicalPath`, kiểu khởi động `boot`/`system`, giá trị lạ, payload không hợp lệ.
    Skip,
}

pub(crate) fn to_payload(
    raw: &RawService,
    install_dirs: &[PathBuf],
    source_roots: &[(PathRoot, PathBuf)],
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Converted {
    let Some(service_type) = service_type_of(raw.service_type) else {
        return Converted::Skip;
    };
    let Some((exe, args)) = app_command(raw.service_type, &raw.binary_path, install_dirs, lookup)
    else {
        return Converted::Skip;
    };
    let Some(exe) = to_logical(&exe, source_roots) else {
        tracing::debug!(service = %raw.name, "service exe outside source roots, skipped");
        return Converted::Skip;
    };
    let start = match SERVICE_START_TYPE(raw.start_type) {
        SERVICE_AUTO_START if raw.delayed_auto_start => StartType::AutoDelayed,
        SERVICE_AUTO_START => StartType::Auto,
        SERVICE_DEMAND_START => StartType::Demand,
        SERVICE_DISABLED => StartType::Disabled,
        _ => return Converted::Skip,
    };
    let error_control = match raw.error_control {
        0 => ErrorControl::Ignore,
        1 => ErrorControl::Normal,
        2 => ErrorControl::Severe,
        3 => ErrorControl::Critical,
        _ => return Converted::Skip,
    };
    let sid_type = match raw.sid_type {
        0 => SidType::None,
        1 => SidType::Unrestricted,
        SID_TYPE_RESTRICTED => SidType::Restricted,
        _ => return Converted::Skip,
    };
    let display_name = if raw.display_name.is_empty() {
        raw.name.clone()
    } else {
        raw.display_name.clone()
    };
    let p = ServicePayload {
        name: raw.name.clone(),
        display_name,
        description: raw.description.clone().filter(|d| !d.is_empty()),
        service_type,
        start,
        error_control,
        exe,
        args,
        load_order_group: Some(raw.load_order_group.clone()).filter(|g| !g.is_empty()),
        dependencies: raw.dependencies.clone(),
        account: account_of(&raw.start_name, &raw.name),
        sid_type,
        required_privileges: raw.required_privileges.clone(),
        parameters: raw.parameters.clone(),
        parameters_truncated: raw.parameters_truncated,
    };
    if payload_size(&p) > MAX_SETTING_PAYLOAD {
        tracing::warn!(service = %p.name, "service payload too large, not collected");
        return Converted::TooLarge;
    }
    match p.validate() {
        Ok(()) => Converted::Service(Box::new(p)),
        Err(_) => {
            tracing::warn!(service = %p.name, "service config not transferable, skipped");
            Converted::Skip
        }
    }
}

// ---------------------------------------------------------------------------------------------
// RegData ↔ byte registry
// ---------------------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

fn utf16_units(bytes: &[u8]) -> Option<Vec<u16>> {
    bytes.len().is_multiple_of(2).then(|| {
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect()
    })
}

/// Chuỗi REG_SZ: bỏ NUL cuối; NUL ở giữa, UTF-16 hỏng → `None` (giữ dạng `Other`).
fn decode_sz(bytes: &[u8]) -> Option<String> {
    let mut u = utf16_units(bytes)?;
    while u.last() == Some(&0) {
        u.pop();
    }
    if u.contains(&0) {
        return None;
    }
    String::from_utf16(&u).ok()
}

fn decode_multi_sz(bytes: &[u8]) -> Option<Vec<String>> {
    let mut u = utf16_units(bytes)?;
    while u.last() == Some(&0) {
        u.pop();
    }
    if u.is_empty() {
        return Some(vec![]);
    }
    u.split(|&c| c == 0)
        .map(|part| {
            if part.is_empty() {
                None
            } else {
                String::from_utf16(part).ok()
            }
        })
        .collect()
}

/// `RegData` từ kiểu + byte thô; dữ liệu không khớp kiểu giữ nguyên dạng `Other`.
pub(crate) fn reg_data_from_raw(vtype: u32, bytes: &[u8]) -> RegData {
    let other = || RegData::Other {
        reg_type: vtype,
        hex: hex(bytes),
    };
    match vtype {
        0 if bytes.is_empty() => RegData::None,
        1 => decode_sz(bytes).map_or_else(other, RegData::Sz),
        2 => decode_sz(bytes).map_or_else(other, RegData::ExpandSz),
        3 => RegData::Binary(hex(bytes)),
        4 => match bytes {
            [a, b, c, d] => RegData::Dword(u32::from_le_bytes([*a, *b, *c, *d])),
            _ => other(),
        },
        7 => decode_multi_sz(bytes).map_or_else(other, RegData::MultiSz),
        11 => match <[u8; 8]>::try_from(bytes) {
            Ok(b) => RegData::Qword(u64::from_le_bytes(b)),
            Err(_) => other(),
        },
        _ => other(),
    }
}

fn sz_bytes(s: &str) -> Option<Vec<u8>> {
    (!s.contains('\0')).then(|| {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    })
}

fn reg_type(t: u32) -> Option<RegType> {
    use winreg::enums::RegType::*;
    Some(match t {
        0 => REG_NONE,
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        5 => REG_DWORD_BIG_ENDIAN,
        7 => REG_MULTI_SZ,
        8 => REG_RESOURCE_LIST,
        9 => REG_FULL_RESOURCE_DESCRIPTOR,
        10 => REG_RESOURCE_REQUIREMENTS_LIST,
        11 => REG_QWORD,
        // REG_LINK (6) và kiểu tùy biến > 11: không ghi.
        _ => return None,
    })
}

/// Kiểu + byte để ghi; lỗi nếu chuỗi có NUL, chuỗi rỗng trong MULTI_SZ, hex hỏng, kiểu cấm.
pub(crate) fn reg_data_to_raw(d: &RegData) -> Result<(RegType, Vec<u8>), ModelError> {
    let bad = || invalid("giá trị registry không hợp lệ".into());
    Ok(match d {
        RegData::Sz(s) => (RegType::REG_SZ, sz_bytes(s).ok_or_else(bad)?),
        RegData::ExpandSz(s) => (RegType::REG_EXPAND_SZ, sz_bytes(s).ok_or_else(bad)?),
        RegData::MultiSz(v) => {
            let mut out = Vec::new();
            for s in v {
                if s.is_empty() {
                    return Err(bad());
                }
                out.extend(sz_bytes(s).ok_or_else(bad)?);
            }
            out.extend([0, 0]);
            (RegType::REG_MULTI_SZ, out)
        }
        RegData::Dword(v) => (RegType::REG_DWORD, v.to_le_bytes().to_vec()),
        RegData::Qword(v) => (RegType::REG_QWORD, v.to_le_bytes().to_vec()),
        RegData::Binary(h) => (RegType::REG_BINARY, unhex(h).ok_or_else(bad)?),
        RegData::None => (RegType::REG_NONE, vec![]),
        RegData::Other { reg_type: t, hex } if *t != REG_LINK => {
            (reg_type(*t).ok_or_else(bad)?, unhex(hex).ok_or_else(bad)?)
        }
        RegData::Other { .. } => return Err(bad()),
    })
}

/// Giá trị trực tiếp của khóa; `true` nếu có khóa con hoặc giá trị không đọc/không chép được.
pub(crate) fn read_values(key: &RegKey) -> (Vec<RegValue>, bool) {
    let mut truncated = key.enum_keys().next().is_some();
    let mut out = Vec::new();
    for v in key.enum_values() {
        match v {
            Ok((name, value)) => {
                let data = reg_data_from_raw(value.vtype as u32, &value.bytes);
                if reg_data_to_raw(&data).is_ok() {
                    out.push(RegValue { name, data });
                } else {
                    truncated = true;
                }
            }
            Err(_) => truncated = true,
        }
    }
    (out, truncated)
}

pub(crate) fn write_values(key: &RegKey, values: &[RegValue]) -> Result<(), ModelError> {
    for v in values {
        let (vtype, bytes) = reg_data_to_raw(&v.data)?;
        key.set_raw_value(
            &v.name,
            &winreg::RegValue {
                bytes: bytes.into(),
                vtype,
            },
        )
        .ctx("ghi giá trị Parameters của service")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// SCM: trait + bản Win32
// ---------------------------------------------------------------------------------------------

/// `CreateServiceW` có tạo được không.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateOutcome {
    Created,
    /// `ERROR_SERVICE_EXISTS` / `ERROR_SERVICE_MARKED_FOR_DELETE`: bên khác có trước.
    AlreadyExists,
}

/// Trạng thái service khi hoàn tác.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceState {
    /// Không có, hoặc đã đánh dấu xóa.
    Absent,
    /// Có; `marker` = giá trị [`MARKER_VALUE`] (`None` = không có).
    Present { marker: Option<String> },
}

/// Truy cập Service Control Manager của máy đích (bản thật [`Win32Scm`], test dùng bản giả).
pub trait Scm {
    /// `OpenServiceW(name)` thấy service (kể cả khi không đủ quyền đọc).
    fn exists(&self, name: &str) -> Result<bool, ModelError>;
    /// `CreateServiceW` theo payload với dòng lệnh `command`; không khởi động.
    fn create(&self, p: &ServicePayload, command: &str) -> Result<CreateOutcome, ModelError>;
    /// Ghi dấu sở hữu [`MARKER_VALUE`] vào khóa service.
    fn set_marker(&self, name: &str, marker: &str) -> Result<(), ModelError>;
    /// `ChangeServiceConfig2W`: mô tả, delayed auto-start, SID type, required privileges.
    fn configure(&self, p: &ServicePayload) -> Result<(), ModelError>;
    /// Ghi `Services\<name>\Parameters` (rỗng → không làm gì).
    fn write_parameters(&self, name: &str, values: &[RegValue]) -> Result<(), ModelError>;
    /// Trạng thái và dấu sở hữu (hoàn tác).
    fn state(&self, name: &str) -> Result<ServiceState, ModelError>;
    /// Đang chạy/đang dừng → STOP, chờ `STOPPED` tối đa `timeout`. `true` = đã dừng.
    fn stop(&self, name: &str, timeout: Duration) -> Result<bool, ModelError>;
    /// `DeleteService` rồi đóng handle; đã không còn hoặc đã đánh dấu xóa → `Ok`.
    fn delete(&self, name: &str) -> Result<(), ModelError>;
}

/// SCM thật của máy đang chạy (cần quyền admin cho việc ghi).
#[derive(Clone, Copy, Debug, Default)]
pub struct Win32Scm;

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW/OpenServiceW/CreateServiceW and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_manager(access: u32) -> crate::Result<ScHandle> {
    // SAFETY: null machine/database names select the local active database.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(ScHandle)
        .ctx("mở Service Control Manager")
}

fn open_service(scm: &ScHandle, name: &str, access: u32) -> windows::core::Result<ScHandle> {
    // SAFETY: `scm` is a live SCM handle; the HSTRING is NUL-terminated and outlives the call.
    unsafe { OpenServiceW(scm.0, &HSTRING::from(name), access) }.map(ScHandle)
}

fn is_err(e: &windows::core::Error, code: WIN32_ERROR) -> bool {
    e.code() == code.to_hresult()
}

fn api_err(e: windows::core::Error, what: String) -> ModelError {
    crate::WinError::Api { what, source: e }.into()
}

fn io_err(e: io::Error, what: String) -> ModelError {
    crate::WinError::Io { what, source: e }.into()
}

/// Bộ đệm căn 8 byte cho các struct SCM (có con trỏ).
struct AlignedBuf(Vec<u64>);

impl AlignedBuf {
    fn new(bytes: usize) -> Self {
        Self(vec![0; bytes.div_ceil(8).max(1)])
    }

    fn byte_len(&self) -> usize {
        self.0.len() * 8
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        let len = self.byte_len();
        // SAFETY: any u64 storage is valid as u8 (alignment 1, no invalid values); the slice
        // covers exactly the Vec's initialized elements and borrows it mutably.
        unsafe { std::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast::<u8>(), len) }
    }

    fn ptr<T>(&self) -> *const T {
        self.0.as_ptr().cast()
    }

    fn mut_ptr<T>(&mut self) -> *mut T {
        self.0.as_mut_ptr().cast()
    }
}

/// Chuỗi từ `PWSTR` của SCM (null → rỗng).
///
/// # Safety
/// `p` là null hoặc trỏ tới chuỗi kết thúc NUL còn sống.
unsafe fn wide(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: caller guarantees a live NUL-terminated string.
    String::from_utf16_lossy(unsafe { p.as_wide() })
}

/// Danh sách chuỗi kết thúc bằng hai NUL (null → rỗng).
///
/// # Safety
/// `p` là null hoặc trỏ tới danh sách MULTI_SZ còn sống, kết thúc bằng chuỗi rỗng.
unsafe fn multi_sz(p: PWSTR) -> Vec<String> {
    let mut out = Vec::new();
    if p.is_null() {
        return out;
    }
    let mut cur = PCWSTR(p.0.cast_const());
    loop {
        // SAFETY: `cur` points at an entry or the terminating empty string of the caller's list.
        let part = unsafe { cur.as_wide() };
        if part.is_empty() {
            return out;
        }
        out.push(String::from_utf16_lossy(part));
        // SAFETY: skipping the entry and its NUL stays inside the list (another entry or the
        // final empty string follows).
        cur = PCWSTR(unsafe { cur.0.add(part.len() + 1) });
    }
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// MULTI_SZ cho SCM: mỗi chuỗi + NUL, thêm NUL cuối. Danh sách rỗng → `None` (con trỏ null).
fn multi_sz_buf(items: &[String]) -> Option<Vec<u16>> {
    if items.is_empty() {
        return None;
    }
    let mut v: Vec<u16> = items
        .iter()
        .flat_map(|s| s.encode_utf16().chain([0]))
        .collect();
    v.push(0);
    Some(v)
}

struct ScConfig {
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path: String,
    load_order_group: String,
    dependencies: Vec<String>,
    start_name: String,
    display_name: String,
}

fn query_config(h: &ScHandle) -> windows::core::Result<ScConfig> {
    let mut needed = 0u32;
    // SAFETY: no buffer (size 0): the call only reports the needed size.
    match unsafe { QueryServiceConfigW(h.0, None, 0, &mut needed) } {
        Err(e) if is_err(&e, ERROR_INSUFFICIENT_BUFFER) => {}
        Err(e) => return Err(e),
        Ok(()) => {}
    }
    let mut buf = AlignedBuf::new(needed as usize);
    let len = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
    // SAFETY: the buffer is 8-byte aligned and `len` bytes long.
    unsafe {
        QueryServiceConfigW(
            h.0,
            Some(buf.mut_ptr::<QUERY_SERVICE_CONFIGW>()),
            len,
            &mut needed,
        )
    }?;
    // SAFETY: the call wrote a QUERY_SERVICE_CONFIGW at the buffer start; its string pointers
    // point into `buf`, which stays alive until this function returns.
    let c = unsafe { &*buf.ptr::<QUERY_SERVICE_CONFIGW>() };
    // SAFETY (each block below): the pointer is null or a NUL-terminated string / double-NUL
    // list written by QueryServiceConfigW inside `buf`.
    Ok(ScConfig {
        service_type: c.dwServiceType.0,
        start_type: c.dwStartType.0,
        error_control: c.dwErrorControl.0,
        binary_path: unsafe { wide(c.lpBinaryPathName) },
        load_order_group: unsafe { wide(c.lpLoadOrderGroup) },
        dependencies: unsafe { multi_sz(c.lpDependencies) },
        start_name: unsafe { wide(c.lpServiceStartName) },
        display_name: unsafe { wide(c.lpDisplayName) },
    })
}

fn config2(h: &ScHandle, level: SERVICE_CONFIG) -> windows::core::Result<AlignedBuf> {
    let mut needed = 0u32;
    // SAFETY: no buffer: the call only reports the needed size.
    match unsafe { QueryServiceConfig2W(h.0, level, None, &mut needed) } {
        Err(e) if is_err(&e, ERROR_INSUFFICIENT_BUFFER) => {}
        Err(e) => return Err(e),
        Ok(()) => {}
    }
    let mut buf = AlignedBuf::new((needed as usize).max(16));
    // SAFETY: the slice is valid for its whole length; `needed` is an out-pointer.
    unsafe { QueryServiceConfig2W(h.0, level, Some(buf.bytes_mut()), &mut needed) }?;
    Ok(buf)
}

struct ScConfig2 {
    description: Option<String>,
    delayed: bool,
    sid_type: u32,
    privileges: Vec<String>,
}

/// Phần `QueryServiceConfig2W`: mô tả, delayed auto-start, SID type, required privileges.
fn query_config2(h: &ScHandle) -> windows::core::Result<ScConfig2> {
    let d = config2(h, SERVICE_CONFIG_DESCRIPTION)?;
    // SAFETY: the buffer holds a SERVICE_DESCRIPTIONW whose string (or null) lies inside `d`.
    let description = unsafe {
        let p = (*d.ptr::<SERVICE_DESCRIPTIONW>()).lpDescription;
        (!p.is_null()).then(|| wide(p))
    };
    let delayed = config2(h, SERVICE_CONFIG_DELAYED_AUTO_START_INFO)?;
    // SAFETY: the buffer holds a SERVICE_DELAYED_AUTO_START_INFO.
    let delayed =
        unsafe { (*delayed.ptr::<SERVICE_DELAYED_AUTO_START_INFO>()).fDelayedAutostart }.as_bool();
    let sid = config2(h, SERVICE_CONFIG_SERVICE_SID_INFO)?;
    // SAFETY: the buffer holds a SERVICE_SID_INFO.
    let sid_type = unsafe { (*sid.ptr::<SERVICE_SID_INFO>()).dwServiceSidType };
    let privs = config2(h, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO)?;
    // SAFETY: the buffer holds a SERVICE_REQUIRED_PRIVILEGES_INFOW whose MULTI_SZ (or null)
    // lies inside `privs`.
    let privileges = unsafe {
        multi_sz((*privs.ptr::<SERVICE_REQUIRED_PRIVILEGES_INFOW>()).pmszRequiredPrivileges)
    };
    Ok(ScConfig2 {
        description,
        delayed,
        sid_type,
        privileges,
    })
}

/// Tên mọi service loại `kind` (`SERVICE_WIN32` hoặc `SERVICE_DRIVER`).
fn enum_services(scm: &ScHandle, kind: ENUM_SERVICE_TYPE) -> crate::Result<Vec<String>> {
    let mut names = Vec::new();
    let mut buf = AlignedBuf::new(64 * 1024);
    let mut resume = 0u32;
    loop {
        let (mut needed, mut count) = (0u32, 0u32);
        // SAFETY: the slice is valid for its length; out-pointers are live locals; null group
        // name means all groups.
        let r = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                kind,
                SERVICE_STATE_ALL,
                Some(buf.bytes_mut()),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        // SAFETY: on success or ERROR_MORE_DATA the buffer starts with `count` entries whose
        // strings lie inside `buf`; on other errors `count` stays 0.
        let entries = unsafe {
            std::slice::from_raw_parts(buf.ptr::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize)
        };
        for e in entries {
            // SAFETY: lpServiceName points to a NUL-terminated string inside `buf`.
            names.push(unsafe { wide(e.lpServiceName) });
        }
        match r {
            Ok(()) => return Ok(names),
            Err(e) if is_err(&e, ERROR_MORE_DATA) => {
                if count == 0 {
                    buf = AlignedBuf::new((needed as usize).max(buf.byte_len() * 2));
                }
            }
            Err(e) => return Err(e).ctx("liệt kê service"),
        }
    }
}

fn service_key(name: &str) -> String {
    format!(r"{SERVICES_KEY}\{name}")
}

/// Đọc `HKLM\…\Services\<name>\Parameters` bằng `KEY_READ`.
fn read_parameters(name: &str) -> (Vec<RegValue>, bool) {
    let path = format!(r"{}\Parameters", service_key(name));
    match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ) {
        Ok(k) => read_values(&k),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (vec![], false),
        Err(_) => {
            tracing::debug!(service = %name, "service Parameters not readable");
            (vec![], true)
        }
    }
}

/// Kết quả thu service của máy nguồn.
#[derive(Debug, Default)]
pub struct CollectedServices {
    pub services: Vec<ServicePayload>,
    /// Tên service bị bỏ vì payload vượt `MAX_SETTING_PAYLOAD` (ADR 0014 mục 2.6): P5-1 ghi vào
    /// ghi chú của app ("tạo lại bằng tay").
    pub too_large: Vec<String>,
}

/// Thu service Win32 của app trên máy nguồn (chỉ đọc). Chỉ service `own_process`/`share_process`
/// có exe nằm trong một `install_dirs` (ranh giới thư mục, không phân biệt hoa thường) và đổi
/// được sang `LogicalPath` theo `source_roots` (gốc của máy nguồn, ví dụ [`machine_roots`]);
/// không bao giờ thu driver. Service không đọc được (thiếu quyền) bị bỏ qua, ghi log theo tên.
pub fn collect_services(
    install_dirs: &[PathBuf],
    source_roots: &[(PathRoot, PathBuf)],
) -> crate::Result<CollectedServices> {
    let mut out = CollectedServices::default();
    if install_dirs.is_empty() {
        return Ok(out);
    }
    let scm = open_manager(SC_MANAGER_ENUMERATE_SERVICE)?;
    for name in enum_services(&scm, SERVICE_WIN32)? {
        let Ok(h) = open_service(&scm, &name, SERVICE_QUERY_CONFIG) else {
            tracing::debug!(service = %name, "service not readable, skipped");
            continue;
        };
        let Ok(c) = query_config(&h) else {
            tracing::debug!(service = %name, "service config not readable, skipped");
            continue;
        };
        if app_command(c.service_type, &c.binary_path, install_dirs, &env_lookup).is_none() {
            continue;
        }
        let Ok(c2) = query_config2(&h) else {
            tracing::warn!(service = %name, "service extended config not readable, skipped");
            continue;
        };
        let (parameters, parameters_truncated) = read_parameters(&name);
        let raw = RawService {
            name,
            display_name: c.display_name,
            service_type: c.service_type,
            start_type: c.start_type,
            error_control: c.error_control,
            binary_path: c.binary_path,
            load_order_group: c.load_order_group,
            dependencies: c.dependencies,
            start_name: c.start_name,
            description: c2.description,
            delayed_auto_start: c2.delayed,
            sid_type: c2.sid_type,
            required_privileges: c2.privileges,
            parameters,
            parameters_truncated,
        };
        match to_payload(&raw, install_dirs, source_roots, &env_lookup) {
            Converted::Service(p) => out.services.push(*p),
            Converted::TooLarge => out.too_large.push(raw.name),
            Converted::Skip => {}
        }
    }
    Ok(out)
}

/// Tên các driver (`SERVICE_DRIVER`: kernel, file system) có file `.sys` nằm trong một
/// `install_dirs` (P5-5, lý do chặn driver). Chỉ đọc.
pub fn kernel_drivers_in(install_dirs: &[PathBuf]) -> crate::Result<Vec<String>> {
    if install_dirs.is_empty() {
        return Ok(vec![]);
    }
    let scm = open_manager(SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut out = Vec::new();
    for name in enum_services(&scm, SERVICE_DRIVER)? {
        let Ok(c) = open_service(&scm, &name, SERVICE_QUERY_CONFIG).and_then(|h| query_config(&h))
        else {
            tracing::debug!(service = %name, "driver config not readable, skipped");
            continue;
        };
        if under_any(
            &driver_file(&name, &c.binary_path, &env_lookup),
            install_dirs,
        ) {
            out.push(name);
        }
    }
    Ok(out)
}

/// App có driver trong thư mục cài không (xem [`kernel_drivers_in`]).
pub fn has_kernel_driver_in(install_dirs: &[PathBuf]) -> crate::Result<bool> {
    Ok(!kernel_drivers_in(install_dirs)?.is_empty())
}

fn account_name(p: &ServicePayload) -> Option<String> {
    match p.account.kind {
        AccountKind::LocalSystem => None,
        AccountKind::LocalService => Some(r"NT AUTHORITY\LocalService".into()),
        AccountKind::NetworkService => Some(r"NT AUTHORITY\NetworkService".into()),
        AccountKind::Virtual => Some(format!(r"NT SERVICE\{}", p.name)),
        AccountKind::User => p.account.account.clone(),
    }
}

fn opt_pcwstr(v: Option<&Vec<u16>>) -> PCWSTR {
    v.map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()))
}

fn change_config2<T>(
    h: &ScHandle,
    level: SERVICE_CONFIG,
    info: &T,
    name: &str,
) -> crate::Result<()> {
    // SAFETY: `info` is a live struct of the type `level` expects; the strings it points to are
    // owned by the caller and outlive the call.
    unsafe { ChangeServiceConfig2W(h.0, level, Some((info as *const T).cast())) }
        .ctx(format!("cấu hình service {name}"))
}

impl Scm for Win32Scm {
    fn exists(&self, name: &str) -> Result<bool, ModelError> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        match open_service(&scm, name, SERVICE_QUERY_STATUS) {
            Ok(_) => Ok(true),
            Err(e) if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(false),
            // Có service nhưng không mở được (quyền, đang đánh dấu xóa...): coi như đã có.
            Err(_) => Ok(true),
        }
    }

    fn create(&self, p: &ServicePayload, command: &str) -> Result<CreateOutcome, ModelError> {
        let scm = open_manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        let service_type = match p.service_type {
            ServiceType::OwnProcess => SERVICE_WIN32_OWN_PROCESS,
            ServiceType::ShareProcess => SERVICE_WIN32_SHARE_PROCESS,
        };
        let start = match p.start {
            StartType::Auto | StartType::AutoDelayed => SERVICE_AUTO_START,
            StartType::Demand => SERVICE_DEMAND_START,
            StartType::Disabled => SERVICE_DISABLED,
        };
        let error = SERVICE_ERROR(match p.error_control {
            ErrorControl::Ignore => 0,
            ErrorControl::Normal => 1,
            ErrorControl::Severe => 2,
            ErrorControl::Critical => 3,
        });
        let group = p
            .load_order_group
            .as_deref()
            .filter(|g| !g.is_empty())
            .map(wide_nul);
        let deps = multi_sz_buf(&p.dependencies);
        let account = account_name(p).map(|a| wide_nul(&a));
        // SAFETY: every string is NUL-terminated (dependencies double-NUL) and owned by locals
        // that outlive the call; tag id and password are null (built-in and virtual accounts
        // need no password).
        let r = unsafe {
            CreateServiceW(
                scm.0,
                &HSTRING::from(p.name.as_str()),
                &HSTRING::from(p.display_name.as_str()),
                SERVICE_QUERY_STATUS,
                service_type,
                start,
                error,
                &HSTRING::from(command),
                opt_pcwstr(group.as_ref()),
                None,
                opt_pcwstr(deps.as_ref()),
                opt_pcwstr(account.as_ref()),
                PCWSTR::null(),
            )
        };
        match r {
            Ok(h) => {
                drop(ScHandle(h));
                Ok(CreateOutcome::Created)
            }
            Err(e)
                if is_err(&e, ERROR_SERVICE_EXISTS)
                    || is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) =>
            {
                Ok(CreateOutcome::AlreadyExists)
            }
            Err(e) => Err(api_err(e, format!("tạo service {}", p.name))),
        }
    }

    fn set_marker(&self, name: &str, marker: &str) -> Result<(), ModelError> {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(service_key(name), KEY_SET_VALUE)
            .ctx(format!("mở khóa registry của service {name}"))?;
        key.set_value(MARKER_VALUE, &marker)
            .ctx(format!("ghi dấu sở hữu của service {name}"))?;
        Ok(())
    }

    fn configure(&self, p: &ServicePayload) -> Result<(), ModelError> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let h = open_service(&scm, &p.name, SERVICE_CHANGE_CONFIG)
            .ctx(format!("mở service {}", p.name))?;
        if let Some(d) = &p.description {
            let mut w = wide_nul(d);
            let info = SERVICE_DESCRIPTIONW {
                lpDescription: PWSTR(w.as_mut_ptr()),
            };
            change_config2(&h, SERVICE_CONFIG_DESCRIPTION, &info, &p.name)?;
        }
        if p.start == StartType::AutoDelayed {
            let info = SERVICE_DELAYED_AUTO_START_INFO {
                fDelayedAutostart: true.into(),
            };
            change_config2(&h, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &info, &p.name)?;
        }
        let sid = match p.sid_type {
            SidType::None => 0,
            SidType::Unrestricted => 1,
            SidType::Restricted => SID_TYPE_RESTRICTED,
        };
        if sid != 0 {
            let info = SERVICE_SID_INFO {
                dwServiceSidType: sid,
            };
            change_config2(&h, SERVICE_CONFIG_SERVICE_SID_INFO, &info, &p.name)?;
        }
        if let Some(mut w) = multi_sz_buf(&p.required_privileges) {
            let info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
                pmszRequiredPrivileges: PWSTR(w.as_mut_ptr()),
            };
            change_config2(&h, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &info, &p.name)?;
        }
        Ok(())
    }

    fn write_parameters(&self, name: &str, values: &[RegValue]) -> Result<(), ModelError> {
        if values.is_empty() {
            return Ok(());
        }
        let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .create_subkey_with_flags(
                format!(r"{}\Parameters", service_key(name)),
                KEY_READ | KEY_WRITE,
            )
            .ctx(format!("tạo khóa Parameters của service {name}"))?;
        write_values(&key, values)
    }

    fn state(&self, name: &str) -> Result<ServiceState, ModelError> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        match open_service(&scm, name, SERVICE_QUERY_STATUS) {
            Ok(_) => {}
            Err(e)
                if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST)
                    || is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) =>
            {
                return Ok(ServiceState::Absent);
            }
            Err(e) => return Err(api_err(e, format!("mở service {name}"))),
        }
        let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(service_key(name), KEY_READ)
        {
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ServiceState::Absent),
            Err(e) => return Err(io_err(e, format!("mở khóa registry của service {name}"))),
        };
        // Service đã `DeleteService` nhưng còn handle mở: SCM đặt `DeleteFlag`.
        if key.get_value::<u32, _>("DeleteFlag").is_ok_and(|f| f != 0) {
            return Ok(ServiceState::Absent);
        }
        Ok(ServiceState::Present {
            marker: key.get_value::<String, _>(MARKER_VALUE).ok(),
        })
    }

    fn stop(&self, name: &str, timeout: Duration) -> Result<bool, ModelError> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let h = match open_service(&scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS) {
            Ok(h) => h,
            Err(e) if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(true),
            Err(e) => return Err(api_err(e, format!("mở service {name}"))),
        };
        let mut status = SERVICE_STATUS::default();
        // SAFETY: live handle with SERVICE_QUERY_STATUS; `status` is a local out-pointer.
        unsafe { QueryServiceStatus(h.0, &mut status) }
            .ctx(format!("đọc trạng thái service {name}"))?;
        if status.dwCurrentState == SERVICE_STOPPED {
            return Ok(true);
        }
        // SAFETY: live handle with SERVICE_STOP; `status` is a local out-pointer.
        if let Err(e) = unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut status) }
            && is_err(&e, ERROR_SERVICE_NOT_ACTIVE)
        {
            return Ok(true);
        }
        // Lỗi khác (đang dừng sẵn, service phụ thuộc đang chạy...): chờ trạng thái thật.
        let deadline = Instant::now() + timeout;
        loop {
            // SAFETY: live handle with SERVICE_QUERY_STATUS; `status` is a local out-pointer.
            unsafe { QueryServiceStatus(h.0, &mut status) }
                .ctx(format!("đọc trạng thái service {name}"))?;
            if status.dwCurrentState == SERVICE_STOPPED {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn delete(&self, name: &str) -> Result<(), ModelError> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let h = match open_service(&scm, name, DELETE_ACCESS) {
            Ok(h) => h,
            Err(e)
                if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST)
                    || is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) =>
            {
                return Ok(());
            }
            Err(e) => return Err(api_err(e, format!("mở service {name}"))),
        };
        // SAFETY: live handle opened with DELETE access.
        let r = unsafe { DeleteService(h.0) };
        // Đóng handle ngay: SCM chỉ gỡ service khi mọi handle đã đóng.
        drop(h);
        match r {
            Ok(()) => Ok(()),
            Err(e) if is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => Ok(()),
            Err(e) => Err(api_err(e, format!("xóa service {name}"))),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Áp và hoàn tác
// ---------------------------------------------------------------------------------------------

/// Dòng lệnh dựng từ exe đã giải: exe trong ngoặc kép, rồi đối số (nếu có).
pub fn command_line(exe: &Path, args: &str) -> String {
    if args.is_empty() {
        format!("\"{}\"", exe.display())
    } else {
        format!("\"{}\" {args}", exe.display())
    }
}

fn outcome(status: ItemStatus, message: String) -> ServiceApplyOutcome {
    ServiceApplyOutcome { status, message }
}

/// Đầu vào của lần áp ngoài payload (sẽ lấy từ `ApplyContext` khi ADR 0014 gộp).
#[derive(Clone, Copy, Debug)]
pub struct ServiceEnv<'a> {
    /// Đường dẫn thật đã chuẩn hóa ([`normalize_file_path`]) của các file thuộc app đang áp mà lần
    /// chạy này đã ghi xong (ADR 0014 mục 2.2; sẽ là `ApplyContext::app_files`).
    pub app_files: &'a BTreeSet<String>,
    /// Mã lần chạy (sẽ là `ApplyContext::run_id`); dấu sở hữu = `TransferOS:<run_id>`.
    pub run_id: &'a str,
    /// Tên (chữ thường) các service khác có trong gói: coi là phụ thuộc có.
    pub package_services: &'a BTreeSet<String>,
    /// Kết quả kiểm ACL cả cây chương trình (ADR 0014 mục 2.2a: DACL không null, chủ sở hữu
    /// SYSTEM/Administrators/TrustedInstaller, không ACE ghi cho SID khác, trên thư mục cài, các
    /// cha tới gốc và mọi file của app). Hàm kiểm do việc W2 cung cấp; `false` → `Manual`.
    pub program_tree_secure: bool,
}

/// Áp một service lên máy đích (ADR 0014 mục 3), chạy với quyền admin.
///
/// Thứ tự: kiểm payload → giải `exe` bằng `ctx.resolve` (phải thuộc `env.app_files`, nếu không →
/// `Failed`; gốc khác `ProgramFiles`/`ProgramFilesX86` → `Manual`; file phải có thật và không
/// phải reparse point, kiểm từng cấp bằng `nofollow`) → cây chương trình không an toàn
/// (`env.program_tree_secure = false`) → `Manual` → đã có service cùng tên → `Skipped` →
/// tài khoản `user` → `Manual` → phụ thuộc không có trên máy đích và không có trong
/// `env.package_services` → `Failed` → `record(ServiceUndo { name, marker })` (journal **trước**)
/// → `create` (đã có → `Skipped`) → `set_marker` → `configure` → `write_parameters`.
/// Không khởi động service.
pub fn apply_service(
    scm: &dyn Scm,
    payload: &ServicePayload,
    ctx: &ApplyContext,
    env: &ServiceEnv<'_>,
    record: &mut dyn FnMut(ServiceUndo) -> Result<(), ModelError>,
) -> ServiceApplyOutcome {
    match apply_inner(scm, payload, ctx, env, record) {
        Ok(o) => o,
        Err(e) => outcome(ItemStatus::Failed, e.to_string()),
    }
}

/// Exe trên máy đích; `Ok(Err(outcome))` = dừng với `Manual`.
fn resolve_exe(
    p: &ServicePayload,
    ctx: &ApplyContext,
    env: &ServiceEnv<'_>,
) -> Result<Result<PathBuf, ServiceApplyOutcome>, ModelError> {
    let name = &p.name;
    let exe = ctx.resolve(&p.exe)?;
    if !env.app_files.contains(&normalize_file_path(&exe)) {
        return Err(invalid(format!(
            "Tệp chương trình của dịch vụ {name} chưa được chép sang máy mới, nên Transfer OS \
             không tạo dịch vụ này."
        )));
    }
    if !matches!(
        p.exe.root,
        PathRoot::ProgramFiles | PathRoot::ProgramFilesX86
    ) {
        return Ok(Err(outcome(
            ItemStatus::Manual,
            format!(
                "Chương trình của dịch vụ {name} nằm ngoài thư mục Program Files, nên để an toàn \
                 Transfer OS không tự tạo dịch vụ này. Hãy cài lại ứng dụng hoặc tạo dịch vụ \
                 bằng tay."
            ),
        )));
    }
    let root = ctx.roots.get(&p.exe.root).ok_or_else(|| {
        ModelError::Unmapped(format!("chưa có thư mục đích cho {:?}", p.exe.root))
    })?;
    match stat_beneath(Path::new(root), Path::new(&p.exe.rel))? {
        Some(Stat::File(_)) => {}
        _ => {
            return Err(invalid(format!(
                "Không tìm thấy tệp chương trình của dịch vụ {name} trên máy mới (hoặc tệp là \
                 liên kết), nên Transfer OS không tạo dịch vụ này."
            )));
        }
    }
    if !env.program_tree_secure {
        return Ok(Err(outcome(
            ItemStatus::Manual,
            format!(
                "Transfer OS không tự tạo dịch vụ {name} vì quyền tệp chương trình cho phép \
                 người dùng thường sửa. Hãy cài lại ứng dụng hoặc tạo dịch vụ bằng tay."
            ),
        )));
    }
    Ok(Ok(exe))
}

fn apply_inner(
    scm: &dyn Scm,
    p: &ServicePayload,
    ctx: &ApplyContext,
    env: &ServiceEnv<'_>,
    record: &mut dyn FnMut(ServiceUndo) -> Result<(), ModelError>,
) -> Result<ServiceApplyOutcome, ModelError> {
    p.validate()?;
    let marker = marker_for(env.run_id)?;
    let name = &p.name;
    let exe = match resolve_exe(p, ctx, env)? {
        Ok(exe) => exe,
        Err(o) => return Ok(o),
    };
    let skipped = || {
        outcome(
            ItemStatus::Skipped,
            format!("Máy mới đã có dịch vụ {name} nên giữ nguyên, không thay đổi."),
        )
    };
    if scm.exists(name)? {
        return Ok(skipped());
    }
    if p.account.kind == AccountKind::User {
        let account = p.account.account.as_deref().unwrap_or_default();
        return Ok(outcome(
            ItemStatus::Manual,
            format!(
                "Dịch vụ {name} chạy bằng tài khoản {account}. Transfer OS không chuyển được \
                 mật khẩu của tài khoản này, nên bạn cần tự tạo lại dịch vụ và nhập mật khẩu."
            ),
        ));
    }
    for dep in &p.dependencies {
        // Nhóm (`+…`) không kiểm được qua SCM: Windows báo khi khởi động.
        if dep.starts_with('+') || env.package_services.contains(&dep.to_lowercase()) {
            continue;
        }
        if !scm.exists(dep)? {
            return Err(invalid(format!(
                "Dịch vụ {name} cần dịch vụ {dep} để chạy, nhưng máy mới không có dịch vụ đó."
            )));
        }
    }
    record(ServiceUndo {
        name: name.clone(),
        marker: marker.clone(),
    })?;
    if scm.create(p, &command_line(&exe, &p.args))? == CreateOutcome::AlreadyExists {
        return Ok(skipped());
    }
    scm.set_marker(name, &marker)?;
    scm.configure(p)?;
    scm.write_parameters(name, &p.parameters)?;
    tracing::info!(service = %name, "service created (not started)");
    let mut message = format!(
        "Đã tạo dịch vụ {name} nhưng chưa chạy. Dịch vụ sẽ tự chạy khi bạn khởi động lại máy \
         hoặc mở ứng dụng. Các thiết lập khác của dịch vụ (xử lý khi lỗi, quyền truy cập, điều \
         kiện tự chạy) dùng mặc định của Windows."
    );
    if p.parameters_truncated {
        message.push_str(
            " Một phần cấu hình của dịch vụ (khóa Parameters) không chép được; hãy kiểm tra lại \
             ứng dụng.",
        );
    }
    Ok(outcome(ItemStatus::Done, message))
}

/// Hoàn tác (lặp lại được): service không còn/đã đánh dấu xóa → `Ok`; dấu mất hoặc khác
/// `undo.marker` → `Ok`, không đụng, `tracing::warn!` theo tên; dấu khớp → dừng (chờ tối đa
/// [`STOP_TIMEOUT`]); vẫn chạy → `Err` (chạy lại được); đã dừng → `DeleteService`.
pub fn undo_service(scm: &dyn Scm, undo: &ServiceUndo) -> Result<(), ModelError> {
    undo.validate()?;
    let name = &undo.name;
    match scm.state(name)? {
        ServiceState::Absent => Ok(()),
        ServiceState::Present { marker } if marker.as_deref() == Some(undo.marker.as_str()) => {
            if !scm.stop(name, STOP_TIMEOUT)? {
                return Err(invalid(format!(
                    "Dịch vụ {name} vẫn đang chạy sau {} giây nên chưa gỡ được. Hãy dừng dịch vụ \
                     này (và các dịch vụ phụ thuộc vào nó) rồi hoàn tác lại.",
                    STOP_TIMEOUT.as_secs()
                )));
            }
            scm.delete(name)
        }
        ServiceState::Present { .. } => {
            tracing::warn!(service = %name, "service not created by this transfer, left untouched");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs;

    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::TestKey;

    fn sample_json() -> serde_json::Value {
        serde_json::json!({"name":"AcmeSync","display_name":"Acme Sync Service",
            "description":"Đồng bộ dữ liệu Acme",
            "service_type":"own_process","start":"auto_delayed","error_control":"normal",
            "exe":{"root":{"kind":"program_files"},"rel":"Acme\\AcmeSvc.exe"},"args":"-service",
            "load_order_group":null,"dependencies":["Tcpip"],
            "account":{"kind":"local_system"},"sid_type":"unrestricted","required_privileges":[],
            "parameters":[{"name":"Port","data":{"type":"dword","value":8080}}],
            "parameters_truncated":false})
    }

    fn sample() -> ServicePayload {
        serde_json::from_value(sample_json()).unwrap()
    }

    fn lookup(name: &str) -> Option<String> {
        [
            ("SystemRoot", r"C:\Windows"),
            ("ProgramFiles", r"C:\Program Files"),
        ]
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.to_string())
    }

    fn source_roots() -> Vec<(PathRoot, PathBuf)> {
        vec![
            (PathRoot::ProgramFiles, r"C:\Program Files".into()),
            (PathRoot::ProgramFilesX86, r"C:\Program Files (x86)".into()),
            (PathRoot::ProgramData, r"C:\ProgramData".into()),
        ]
    }

    #[test]
    fn adr_sample_parses_validates_and_hides_secrets() {
        let p = sample();
        p.validate().unwrap();
        assert_eq!(p.start, StartType::AutoDelayed);
        assert_eq!(p.account.kind, AccountKind::LocalSystem);
        assert_eq!(serde_json::to_value(&p).unwrap(), sample_json());
        let mut j = sample_json();
        j.as_object_mut().unwrap().remove("parameters_truncated");
        assert!(
            !serde_json::from_value::<ServicePayload>(j)
                .unwrap()
                .parameters_truncated
        );
        let user: ServiceAccount =
            serde_json::from_value(serde_json::json!({"kind":"user","account":r"MAY\ten"}))
                .unwrap();
        assert_eq!(user.account.as_deref(), Some(r"MAY\ten"));

        let mut secret = sample();
        secret.args = "--token=test-secret-123".into();
        secret.description = Some("test-secret-789".into());
        secret.parameters.push(RegValue {
            name: "ApiKey".into(),
            data: RegData::Sz("test-secret-456".into()),
        });
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("test-secret"), "{dbg}");
        assert!(dbg.contains("AcmeSync"));
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        let mut j = sample_json();
        j["image_path"] = serde_json::json!("x");
        assert!(serde_json::from_value::<ServicePayload>(j).is_err());
        let mut j = sample_json();
        j["account"] = serde_json::json!({"kind":"local_system","x":1});
        assert!(serde_json::from_value::<ServicePayload>(j).is_err());
        let mut j = sample_json();
        j["start"] = serde_json::json!("boot");
        assert!(serde_json::from_value::<ServicePayload>(j).is_err());
        let mut j = sample_json();
        j["service_type"] = serde_json::json!("kernel_driver");
        assert!(serde_json::from_value::<ServicePayload>(j).is_err());

        let check = |f: &dyn Fn(&mut ServicePayload)| {
            let mut p = sample();
            f(&mut p);
            p.validate()
        };
        assert!(check(&|p| p.name = String::new()).is_err());
        assert!(check(&|p| p.name = "a".repeat(257)).is_err());
        assert!(check(&|p| p.name = "a".repeat(256)).is_ok());
        assert!(check(&|p| p.name = r"a\b".into()).is_err());
        assert!(check(&|p| p.name = "a/b".into()).is_err());
        assert!(check(&|p| p.name = "a\0b".into()).is_err());
        assert!(check(&|p| p.exe.rel = String::new()).is_err());
        assert!(check(&|p| p.exe.rel = r"..\Windows\x.exe".into()).is_err());
        assert!(check(&|p| p.args = "a\nb".into()).is_err());
        assert!(check(&|p| p.dependencies = vec![String::new()]).is_err());
        assert!(check(&|p| p.dependencies = vec!["+NetworkProvider".into()]).is_ok());
        assert!(check(&|p| p.account.kind = AccountKind::User).is_err());
        assert!(check(&|p| p.account.account = Some("x".into())).is_err());
        assert!(
            check(&|p| {
                p.account = ServiceAccount {
                    kind: AccountKind::User,
                    account: Some(r"MAY\ten".into()),
                }
            })
            .is_ok()
        );
        assert!(check(&|p| p.required_privileges = vec!["SeChangeNotifyPrivilege".into()]).is_ok());
        assert!(check(&|p| p.required_privileges = vec!["Bad Priv".into()]).is_err());
        let dup = RegValue {
            name: "port".into(),
            data: RegData::Dword(1),
        };
        assert!(
            check(&|p| p.parameters.push(dup.clone())).is_err(),
            "trùng tên"
        );
        let link = RegValue {
            name: "L".into(),
            data: RegData::Other {
                reg_type: 6,
                hex: "00".into(),
            },
        };
        assert!(
            check(&|p| p.parameters.push(link.clone())).is_err(),
            "REG_LINK"
        );
        let big = RegValue {
            name: "Big".into(),
            data: RegData::Binary("ab".repeat(MAX_SETTING_PAYLOAD)),
        };
        assert!(
            check(&|p| p.parameters.push(big.clone())).is_err(),
            "quá trần"
        );
        assert!(marker_for("").is_err() && marker_for("a b").is_err());
        assert_eq!(marker_for("0a1b").unwrap(), "TransferOS:0a1b");
    }

    #[test]
    fn splits_image_paths() {
        assert_eq!(
            split_image_path(r#""C:\Program Files\Acme\svc.exe" -service -x"#),
            (r"C:\Program Files\Acme\svc.exe", " -service -x")
        );
        assert_eq!(
            split_image_path(r"C:\Program Files\Acme\svc.EXE -service"),
            (r"C:\Program Files\Acme\svc.EXE", " -service")
        );
        assert_eq!(
            split_image_path(r"C:\Program Files\Acme.exes\svc.exe"),
            (r"C:\Program Files\Acme.exes\svc.exe", "")
        );
        assert_eq!(
            split_image_path(r"C:\Acme\svc.com /run"),
            (r"C:\Acme\svc.com", " /run")
        );
        assert_eq!(split_image_path(r#""C:\open"#), (r"C:\open", ""));
        assert_eq!(
            normalize_image_path(r"%SystemRoot%\System32\svchost.exe -k netsvcs", &lookup),
            r"C:\Windows\System32\svchost.exe -k netsvcs"
        );
        assert_eq!(
            normalize_image_path(r"%programfiles%\Acme\a.exe %UNKNOWN% 50%", &lookup),
            r"C:\Program Files\Acme\a.exe %UNKNOWN% 50%"
        );
        assert_eq!(
            normalize_image_path(r"\SystemRoot\System32\drivers\x.sys", &lookup),
            r"C:\Windows\System32\drivers\x.sys"
        );
        assert_eq!(
            normalize_image_path(r"\??\C:\Program Files\Acme\x.sys", &lookup),
            r"C:\Program Files\Acme\x.sys"
        );
        assert_eq!(
            command_line(Path::new(r"D:\Apps\Acme\a.exe"), "-x"),
            r#""D:\Apps\Acme\a.exe" -x"#
        );
        assert_eq!(
            command_line(Path::new(r"D:\Apps\Acme\a.exe"), ""),
            r#""D:\Apps\Acme\a.exe""#
        );
    }

    #[test]
    fn paths_under_dirs_and_to_logical() {
        let d = r"C:\Program Files\Acme";
        assert!(is_under(r"c:\program files\ACME\svc.exe", d));
        assert!(is_under(
            r"C:\Program Files\Acme\bin\svc.exe",
            r"C:\Program Files\Acme\"
        ));
        assert!(is_under(r"\\?\C:\Program Files\Acme\svc.exe", d));
        assert!(!is_under(r"C:\Program Files\AcmeX\svc.exe", d));
        assert!(!is_under(r"C:\Program Files\Acme", d));
        assert!(!is_under(r"C:\Program Files\Acme\..\Other\svc.exe", d));
        assert!(is_local_absolute(r"C:\Program Files\Acme\svc.exe"));
        for bad in [
            r"\\server\share\svc.exe",
            r"Acme\svc.exe",
            r"C:\Acme\..\svc.exe",
            r"C:\Acme\\svc.exe",
            "C:/Acme/svc.exe",
            r"\\?\C:\Acme\svc.exe",
        ] {
            assert!(!is_local_absolute(bad), "{bad}");
        }

        let roots = source_roots();
        let lp = |root, rel: &str| Some(LogicalPath::new(root, rel).unwrap());
        assert_eq!(
            to_logical(r"C:\Program Files (x86)\Acme\a.exe", &roots),
            lp(PathRoot::ProgramFilesX86, r"Acme\a.exe")
        );
        assert_eq!(
            to_logical(r"c:\program files\Acme\a.exe", &roots),
            lp(PathRoot::ProgramFiles, r"Acme\a.exe")
        );
        for none in [
            r"C:\Windows\System32\svchost.exe",
            r"D:\Tools\a.exe",
            r"\\srv\share\a.exe",
            r"C:\Program Files\CON\a.exe",
            r"C:\Program Files",
        ] {
            assert_eq!(to_logical(none, &roots), None, "{none}");
        }
        // Gốc lồng nhau: chọn gốc sâu nhất.
        let mut nested = roots.clone();
        nested.push((PathRoot::Drive('C'), r"C:\".into()));
        assert_eq!(
            to_logical(r"C:\Program Files\Acme\a.exe", &nested),
            lp(PathRoot::ProgramFiles, r"Acme\a.exe")
        );
        assert_eq!(
            to_logical(r"C:\Tools\a.exe", &nested),
            lp(PathRoot::Drive('C'), r"Tools\a.exe")
        );
        assert_eq!(
            normalize_file_path(Path::new(r"\\?\C:\Program Files/Acme\A.EXE")),
            r"c:\program files\acme\a.exe"
        );
    }

    fn raw(name: &str, service_type: u32, path: &str) -> RawService {
        RawService {
            name: name.into(),
            display_name: format!("{name} display"),
            service_type,
            start_type: SERVICE_AUTO_START.0,
            error_control: 1,
            binary_path: path.into(),
            ..Default::default()
        }
    }

    fn convert(r: &RawService, dirs: &[PathBuf]) -> Option<ServicePayload> {
        match to_payload(r, dirs, &source_roots(), &lookup) {
            Converted::Service(p) => Some(*p),
            _ => None,
        }
    }

    #[test]
    fn converts_and_filters_by_install_dir() {
        let dirs = [PathBuf::from(r"C:\Program Files\Acme")];
        let own = 0x10;
        let mut r = raw(
            "AcmeSync",
            own,
            r#""%ProgramFiles%\Acme\AcmeSvc.exe" -service"#,
        );
        r.delayed_auto_start = true;
        r.sid_type = 1;
        r.start_name = r"NT SERVICE\AcmeSync".into();
        r.dependencies = vec!["Tcpip".into()];
        r.parameters = vec![RegValue {
            name: "Port".into(),
            data: RegData::Dword(8080),
        }];
        let p = convert(&r, &dirs).unwrap();
        assert_eq!(
            p.exe,
            LogicalPath::new(PathRoot::ProgramFiles, r"Acme\AcmeSvc.exe").unwrap()
        );
        assert_eq!(p.args, "-service");
        assert_eq!(p.start, StartType::AutoDelayed);
        assert_eq!(p.account.kind, AccountKind::Virtual);
        assert_eq!(p.sid_type, SidType::Unrestricted);
        assert_eq!(p.load_order_group, None);
        assert_eq!(p.description, None);
        p.validate().unwrap();

        // Ngoài thư mục cài, thư mục anh em cùng tiền tố: không thu.
        assert!(convert(&raw("X", own, r"C:\Program Files\AcmeX\x.exe"), &dirs).is_none());
        // Trong thư mục cài nhưng ngoài gốc nguồn (ổ khác): không thu.
        let d_dirs = [PathBuf::from(r"D:\Tools\Acme")];
        assert!(convert(&raw("D", own, r"D:\Tools\Acme\a.exe"), &d_dirs).is_none());
        // svchost của Windows (share_process): không thu.
        let svchost = raw("Y", 0x20, r"%SystemRoot%\System32\svchost.exe -k netsvcs");
        assert!(convert(&svchost, &dirs).is_none());
        // share_process với host của app: thu.
        let shared = convert(
            &raw("Z", 0x20, r"C:\Program Files\Acme\host.exe -k z"),
            &dirs,
        )
        .unwrap();
        assert_eq!(shared.service_type, ServiceType::ShareProcess);
        assert_eq!(shared.args, "-k z");
        // Driver (kernel, file system), user service: không bao giờ thu.
        for t in [0x1, 0x2, 0x50, 0x60, 0xD0] {
            let r = raw("D", t, r"C:\Program Files\Acme\d.exe");
            assert!(convert(&r, &dirs).is_none(), "{t:#x}");
        }
        // Kiểu khởi động của driver: không thu.
        let mut boot = raw("B", own, r"C:\Program Files\Acme\b.exe");
        boot.start_type = 0;
        assert!(convert(&boot, &dirs).is_none());
        // Tài khoản.
        for (start_name, kind) in [
            ("", AccountKind::LocalSystem),
            ("LocalSystem", AccountKind::LocalSystem),
            (r"NT AUTHORITY\LocalService", AccountKind::LocalService),
            (r"nt authority\networkservice", AccountKind::NetworkService),
            (r"NT SERVICE\Other", AccountKind::User),
            (r".\svcuser", AccountKind::User),
        ] {
            let mut r = raw("A", own, r"C:\Program Files\Acme\a.exe");
            r.start_name = start_name.into();
            assert_eq!(
                convert(&r, &dirs).unwrap().account.kind,
                kind,
                "{start_name}"
            );
        }
        // Payload hoàn chỉnh quá trần: không thu, báo tên.
        let mut big = raw("Big", own, r"C:\Program Files\Acme\a.exe");
        big.parameters = vec![RegValue {
            name: "Blob".into(),
            data: RegData::Binary("00".repeat(MAX_SETTING_PAYLOAD)),
        }];
        assert_eq!(
            to_payload(&big, &dirs, &source_roots(), &lookup),
            Converted::TooLarge
        );
    }

    #[test]
    fn driver_files_resolve_like_loader() {
        let d = |name, path| driver_file(name, path, &lookup);
        let sys = r"C:\Windows\System32\drivers\x.sys";
        assert_eq!(d("x", r"System32\drivers\x.sys"), sys);
        assert_eq!(d("x", r"\SystemRoot\System32\drivers\x.sys"), sys);
        assert_eq!(d("x", ""), sys);
        let app = d("x", r"\??\C:\Program Files\Acme\x.sys");
        assert_eq!(app, r"C:\Program Files\Acme\x.sys");
        assert!(is_under(&app, r"C:\Program Files\Acme"));
    }

    #[test]
    fn reg_data_roundtrip() {
        let cases = [
            RegData::Sz("Xin chào".into()),
            RegData::ExpandSz(r"%ProgramData%\Acme".into()),
            RegData::MultiSz(vec!["a".into(), "bc".into()]),
            RegData::MultiSz(vec![]),
            RegData::Dword(8080),
            RegData::Qword(u64::MAX),
            RegData::Binary("00ff10".into()),
            RegData::None,
        ];
        for d in cases {
            let (t, bytes) = reg_data_to_raw(&d).unwrap();
            assert_eq!(reg_data_from_raw(t as u32, &bytes), d);
        }
        // Dữ liệu không khớp kiểu: giữ nguyên dạng Other.
        assert_eq!(
            reg_data_from_raw(4, &[1, 2, 3]),
            RegData::Other {
                reg_type: 4,
                hex: "010203".into()
            }
        );
        assert_eq!(
            reg_data_from_raw(1, &[b'a', 0, 0, 0, b'b', 0, 0, 0]),
            RegData::Other {
                reg_type: 1,
                hex: "6100000062000000".into()
            }
        );
        assert!(reg_data_to_raw(&RegData::Sz("a\0b".into())).is_err());
        assert!(reg_data_to_raw(&RegData::MultiSz(vec![String::new()])).is_err());
        assert!(reg_data_to_raw(&RegData::Binary("abc".into())).is_err());
        for t in [6, 99] {
            let d = RegData::Other {
                reg_type: t,
                hex: String::new(),
            };
            assert!(reg_data_to_raw(&d).is_err(), "{t}");
        }
    }

    #[test]
    fn parameters_write_and_read_back() {
        let tk = TestKey::new("service-params");
        let key = tk.key("Parameters");
        let values = vec![
            RegValue {
                name: "Port".into(),
                data: RegData::Dword(8080),
            },
            RegValue {
                name: "Dir".into(),
                data: RegData::ExpandSz(r"%ProgramData%\Acme".into()),
            },
            RegValue {
                name: String::new(),
                data: RegData::Sz("mặc định".into()),
            },
        ];
        write_values(&key, &values).unwrap();
        let (mut got, truncated) = read_values(&key);
        assert!(!truncated);
        got.sort_by(|a, b| a.name.cmp(&b.name));
        let mut want = values.clone();
        want.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(got, want);
        tk.key(r"Parameters\Sub");
        assert!(read_values(&key).1, "có khóa con → truncated");
    }

    // ---- áp/hoàn tác với SCM giả ----

    /// SCM giả: tên (chữ thường) → dấu sở hữu; ghi lại thứ tự gọi.
    struct FakeScm {
        services: RefCell<BTreeMap<String, Option<String>>>,
        commands: RefCell<Vec<String>>,
        log: RefCell<Vec<String>>,
        fail_create: bool,
        /// Mất điện giả sau `CreateServiceW`, trước khi ghi dấu.
        fail_marker: bool,
        /// Bên khác tạo service cùng tên giữa `exists` và `create`.
        race: bool,
        stops: bool,
    }

    impl FakeScm {
        fn new() -> Self {
            let f = Self {
                services: RefCell::default(),
                commands: RefCell::default(),
                log: RefCell::default(),
                fail_create: false,
                fail_marker: false,
                race: false,
                stops: true,
            };
            f.add("Tcpip", None);
            f
        }

        fn add(&self, name: &str, marker: Option<&str>) {
            self.services
                .borrow_mut()
                .insert(name.to_lowercase(), marker.map(str::to_string));
        }

        fn push(&self, s: String) {
            self.log.borrow_mut().push(s);
        }

        fn calls(&self) -> Vec<String> {
            self.log.borrow().clone()
        }
    }

    impl Scm for FakeScm {
        fn exists(&self, name: &str) -> Result<bool, ModelError> {
            Ok(self.services.borrow().contains_key(&name.to_lowercase()))
        }
        fn create(&self, p: &ServicePayload, command: &str) -> Result<CreateOutcome, ModelError> {
            self.push(format!("create {}", p.name));
            if self.fail_create {
                return Err(ModelError::Other("giả lỗi tạo".into()));
            }
            if self.race {
                self.add(&p.name, None);
                return Ok(CreateOutcome::AlreadyExists);
            }
            self.commands.borrow_mut().push(command.into());
            self.add(&p.name, None);
            Ok(CreateOutcome::Created)
        }
        fn set_marker(&self, name: &str, marker: &str) -> Result<(), ModelError> {
            self.push(format!("marker {name}"));
            if self.fail_marker {
                return Err(ModelError::Other("giả mất điện".into()));
            }
            self.add(name, Some(marker));
            Ok(())
        }
        fn configure(&self, p: &ServicePayload) -> Result<(), ModelError> {
            self.push(format!("configure {}", p.name));
            Ok(())
        }
        fn write_parameters(&self, name: &str, values: &[RegValue]) -> Result<(), ModelError> {
            self.push(format!("parameters {name} {}", values.len()));
            Ok(())
        }
        fn state(&self, name: &str) -> Result<ServiceState, ModelError> {
            Ok(match self.services.borrow().get(&name.to_lowercase()) {
                None => ServiceState::Absent,
                Some(m) => ServiceState::Present { marker: m.clone() },
            })
        }
        fn stop(&self, name: &str, _: Duration) -> Result<bool, ModelError> {
            self.push(format!("stop {name}"));
            Ok(self.stops)
        }
        fn delete(&self, name: &str) -> Result<(), ModelError> {
            self.push(format!("delete {name}"));
            self.services.borrow_mut().remove(&name.to_lowercase());
            Ok(())
        }
    }

    /// Máy đích giả: gốc ProgramFiles/ProgramData trong thư mục tạm, exe của app đã chép.
    struct Target {
        _tmp: TempDir,
        ctx: ApplyContext,
        files: BTreeSet<String>,
        exe: PathBuf,
    }

    fn target() -> Target {
        let tmp = TempDir::new("tos-service").unwrap();
        let (pf, pd) = (tmp.0.join("PF"), tmp.0.join("PD"));
        let mut files = BTreeSet::new();
        for root in [&pf, &pd] {
            fs::create_dir_all(root.join("Acme")).unwrap();
            let exe = root.join(r"Acme\AcmeSvc.exe");
            fs::write(&exe, b"MZ").unwrap();
            files.insert(normalize_file_path(&exe));
        }
        let ctx = ApplyContext {
            roots: BTreeMap::from([
                (PathRoot::ProgramFiles, pf.to_string_lossy().into_owned()),
                (PathRoot::ProgramData, pd.to_string_lossy().into_owned()),
            ]),
            ..Default::default()
        };
        Target {
            exe: pf.join(r"Acme\AcmeSvc.exe"),
            _tmp: tmp,
            ctx,
            files,
        }
    }

    const RUN: &str = "0123abcd";
    static NO_SERVICES: BTreeSet<String> = BTreeSet::new();

    /// Môi trường áp chuẩn: exe của app đã chép, cây chương trình an toàn.
    fn env(t: &Target) -> ServiceEnv<'_> {
        ServiceEnv {
            app_files: &t.files,
            run_id: RUN,
            package_services: &NO_SERVICES,
            program_tree_secure: true,
        }
    }

    fn run_env(
        scm: &FakeScm,
        p: &ServicePayload,
        t: &Target,
        env: &ServiceEnv<'_>,
    ) -> (ServiceApplyOutcome, Vec<ServiceUndo>) {
        let mut undos = Vec::new();
        let o = apply_service(scm, p, &t.ctx, env, &mut |u| {
            scm.push(format!("journal {}", u.name));
            undos.push(u);
            Ok(())
        });
        (o, undos)
    }

    fn run_with(
        scm: &FakeScm,
        p: &ServicePayload,
        t: &Target,
        package: &BTreeSet<String>,
    ) -> (ServiceApplyOutcome, Vec<ServiceUndo>) {
        let env = ServiceEnv {
            package_services: package,
            ..env(t)
        };
        run_env(scm, p, t, &env)
    }

    fn run(
        scm: &FakeScm,
        p: &ServicePayload,
        t: &Target,
    ) -> (ServiceApplyOutcome, Vec<ServiceUndo>) {
        run_env(scm, p, t, &env(t))
    }

    #[test]
    fn apply_records_journal_before_creating() {
        let t = target();
        let scm = FakeScm::new();
        let (o, undos) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        assert_eq!(
            scm.calls(),
            [
                "journal AcmeSync",
                "create AcmeSync",
                "marker AcmeSync",
                "configure AcmeSync",
                "parameters AcmeSync 1"
            ]
        );
        assert_eq!(
            undos,
            [ServiceUndo {
                name: "AcmeSync".into(),
                marker: format!("TransferOS:{RUN}"),
            }]
        );
        assert_eq!(
            *scm.commands.borrow(),
            [format!("\"{}\" -service", t.exe.display())]
        );
        assert_eq!(
            scm.state("acmesync").unwrap(),
            ServiceState::Present {
                marker: Some(format!("TransferOS:{RUN}"))
            }
        );
        assert!(!o.message.contains("-service"), "{}", o.message);

        let mut p = sample();
        p.parameters_truncated = true;
        let (o, _) = run(&FakeScm::new(), &p, &t);
        assert!(o.message.contains("Parameters"), "{}", o.message);
    }

    #[test]
    fn apply_skips_existing_and_defers_user_accounts() {
        let t = target();
        let scm = FakeScm::new();
        scm.add("AcmeSync", None);
        let (o, undos) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Skipped);
        assert!(undos.is_empty() && scm.calls().is_empty());

        let mut p = sample();
        p.account = ServiceAccount {
            kind: AccountKind::User,
            account: Some(r"MAY\svc".into()),
        };
        let scm = FakeScm::new();
        let (o, undos) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Manual);
        assert!(undos.is_empty() && scm.calls().is_empty());
    }

    #[test]
    fn apply_requires_copied_app_exe_under_program_files() {
        let t = target();
        let scm = FakeScm::new();
        // Exe ngoài app_files (exe có sẵn của app khác / file hệ thống): Failed.
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Other\Other.exe").unwrap();
        fs::create_dir_all(t.exe.parent().unwrap().with_file_name("Other")).unwrap();
        fs::write(
            t.exe
                .parent()
                .unwrap()
                .with_file_name("Other")
                .join("Other.exe"),
            b"MZ",
        )
        .unwrap();
        let (o, undos) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("chưa được chép"), "{}", o.message);
        assert!(undos.is_empty() && scm.calls().is_empty());

        // Trong app_files nhưng file không còn trên đĩa: Failed.
        let mut missing = t.files.clone();
        let gone = t.exe.with_file_name("Gone.exe");
        missing.insert(normalize_file_path(&gone));
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Acme\Gone.exe").unwrap();
        let env_missing = ServiceEnv {
            app_files: &missing,
            ..env(&t)
        };
        let (o, undos) = run_env(&scm, &p, &t, &env_missing);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(undos.is_empty() && scm.calls().is_empty());

        // Dưới ProgramData (tài khoản máy): Manual.
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramData, r"Acme\AcmeSvc.exe").unwrap();
        let (o, undos) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(undos.is_empty() && scm.calls().is_empty());

        // Gốc chưa ánh xạ, run_id hỏng: Failed.
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFilesX86, r"Acme\AcmeSvc.exe").unwrap();
        assert_eq!(run(&scm, &p, &t).0.status, ItemStatus::Failed);
        let bad_run = ServiceEnv {
            run_id: "",
            ..env(&t)
        };
        assert_eq!(
            run_env(&scm, &sample(), &t, &bad_run).0.status,
            ItemStatus::Failed
        );
        assert!(scm.calls().is_empty());
    }

    #[test]
    fn insecure_program_tree_is_manual() {
        let t = target();
        let scm = FakeScm::new();
        let insecure = ServiceEnv {
            program_tree_secure: false,
            ..env(&t)
        };
        let (o, undos) = run_env(&scm, &sample(), &t, &insecure);
        assert_eq!(o.status, ItemStatus::Manual);
        assert!(
            o.message
                .contains("quyền tệp chương trình cho phép người dùng thường sửa"),
            "{}",
            o.message
        );
        assert!(undos.is_empty() && scm.calls().is_empty());
        assert!(!scm.exists("AcmeSync").unwrap());
    }

    #[test]
    fn apply_checks_dependencies() {
        let t = target();
        let mut p = sample();
        p.dependencies = vec!["Tcpip".into(), "AcmeHelper".into(), "+SomeGroup".into()];
        let scm = FakeScm::new();
        let (o, undos) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("AcmeHelper"), "{}", o.message);
        assert!(undos.is_empty() && scm.calls().is_empty());

        // Phụ thuộc có trong gói: được.
        let package = BTreeSet::from(["acmehelper".to_string()]);
        let (o, _) = run_with(&FakeScm::new(), &p, &t, &package);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        // Phụ thuộc đã có trên máy đích: được.
        let scm = FakeScm::new();
        scm.add("AcmeHelper", None);
        assert_eq!(run(&scm, &p, &t).0.status, ItemStatus::Done);
    }

    #[test]
    fn apply_failures_keep_undo_harmless() {
        let t = target();
        // Journal lỗi: không tạo.
        let scm = FakeScm::new();
        let o = apply_service(&scm, &sample(), &t.ctx, &env(&t), &mut |_| {
            Err(ModelError::Other("journal hỏng".into()))
        });
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(scm.calls().is_empty());

        // Tạo lỗi sau khi đã ghi journal: Failed; hoàn tác vô hại.
        let scm = FakeScm {
            fail_create: true,
            ..FakeScm::new()
        };
        let (o, undos) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert_eq!(scm.calls(), ["journal AcmeSync", "create AcmeSync"]);
        undo_service(&scm, &undos[0]).unwrap();
        assert_eq!(scm.calls().len(), 2);
    }

    #[test]
    fn power_loss_before_marker_leaves_service_alone() {
        let t = target();
        let scm = FakeScm {
            fail_marker: true,
            ..FakeScm::new()
        };
        let (o, undos) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(scm.exists("AcmeSync").unwrap());
        scm.log.borrow_mut().clear();
        undo_service(&scm, &undos[0]).unwrap();
        assert!(scm.calls().is_empty(), "không dấu → không đụng");
        assert!(scm.exists("AcmeSync").unwrap());
    }

    #[test]
    fn race_on_create_is_skipped_and_never_undone() {
        let t = target();
        let scm = FakeScm {
            race: true,
            ..FakeScm::new()
        };
        let (o, undos) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert_eq!(scm.calls(), ["journal AcmeSync", "create AcmeSync"]);
        scm.log.borrow_mut().clear();
        undo_service(&scm, &undos[0]).unwrap();
        assert!(scm.calls().is_empty());
        assert!(scm.exists("AcmeSync").unwrap());
    }

    #[test]
    fn undo_is_repeatable_and_checks_marker() {
        let t = target();
        let scm = FakeScm::new();
        let (_, undos) = run(&scm, &sample(), &t);
        let u = &undos[0];
        scm.log.borrow_mut().clear();
        undo_service(&scm, u).unwrap();
        assert_eq!(scm.calls(), ["stop AcmeSync", "delete AcmeSync"]);
        assert_eq!(scm.state("AcmeSync").unwrap(), ServiceState::Absent);
        // Lần hai: không còn → Ok, không gọi gì.
        scm.log.borrow_mut().clear();
        undo_service(&scm, u).unwrap();
        assert!(scm.calls().is_empty());

        // Người dùng tạo lại cùng tên (dấu khác hoặc không dấu): không đụng.
        for other in [Some("TransferOS:ffff"), None] {
            let scm = FakeScm::new();
            scm.add("AcmeSync", other);
            undo_service(&scm, u).unwrap();
            assert!(scm.calls().is_empty());
            assert!(scm.exists("AcmeSync").unwrap());
        }

        // Không dừng kịp: lỗi, không xóa; chạy lại khi đã dừng thì xóa.
        let scm = FakeScm {
            stops: false,
            ..FakeScm::new()
        };
        scm.add("AcmeSync", Some(&u.marker));
        let e = undo_service(&scm, u).unwrap_err().to_string();
        assert!(e.contains("AcmeSync"), "{e}");
        assert_eq!(scm.calls(), ["stop AcmeSync"]);
        assert!(scm.exists("AcmeSync").unwrap());
        let scm = FakeScm { stops: true, ..scm };
        undo_service(&scm, u).unwrap();
        assert!(!scm.exists("AcmeSync").unwrap());

        // Undo hỏng: lỗi, không gọi SCM.
        let bad = ServiceUndo {
            name: r"a\b".into(),
            marker: "TransferOS:1".into(),
        };
        assert!(undo_service(&scm, &bad).is_err());
        let bad = ServiceUndo {
            name: "a".into(),
            marker: "khác".into(),
        };
        assert!(undo_service(&scm, &bad).is_err());
        let j = serde_json::json!({"name":"a","marker":"TransferOS:1","extra":1});
        assert!(serde_json::from_value::<ServiceUndo>(j).is_err());
    }

    // ---- máy thật ----

    /// Chỉ đọc, không cần admin: liệt kê service thật của Windows (`%SystemRoot%` làm "thư mục
    /// cài", gốc ổ hệ thống làm gốc nguồn) và driver trong `System32\drivers`.
    #[test]
    fn reads_real_services_read_only() {
        let windir = PathBuf::from(std::env::var("SystemRoot").unwrap());
        let drive = windir.to_string_lossy().chars().next().unwrap();
        let roots = [(PathRoot::Drive(drive), PathBuf::from(format!(r"{drive}:\")))];
        let found = collect_services(std::slice::from_ref(&windir), &roots).unwrap();
        assert!(
            !found.services.is_empty(),
            "máy Windows phải có service trong %SystemRoot%"
        );
        for p in &found.services {
            p.validate().unwrap();
            assert_eq!(p.exe.root, PathRoot::Drive(drive), "{}", p.name);
            let real = p.exe.resolve(&format!(r"{drive}:\")).unwrap();
            assert!(is_under(&real.to_string_lossy(), &windir.to_string_lossy()));
        }
        // Không có bảng gốc nguồn: không thu gì.
        let none = collect_services(std::slice::from_ref(&windir), &[]).unwrap();
        assert!(none.services.is_empty());
        assert!(has_kernel_driver_in(std::slice::from_ref(&windir)).unwrap());
        let tmp = TempDir::new("tos-service-none").unwrap();
        let empty = collect_services(std::slice::from_ref(&tmp.0), &machine_roots()).unwrap();
        assert!(empty.services.is_empty());
        assert!(!has_kernel_driver_in(std::slice::from_ref(&tmp.0)).unwrap());
        assert!(collect_services(&[], &roots).unwrap().services.is_empty());
    }

    #[test]
    #[ignore = "chỉ chạy trên VM: tạo service thật, cần admin"]
    fn creates_and_deletes_real_service() {
        let pf = std::env::var("ProgramFiles").unwrap();
        let dir_name = format!("TransferOS-test-{}", std::process::id());
        let dir = Path::new(&pf).join(&dir_name);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("svc.exe");
        fs::write(&exe, b"MZ").unwrap();
        let name = format!("TransferOSTest{}", std::process::id());
        let p = ServicePayload {
            name: name.clone(),
            display_name: "Transfer OS test".into(),
            description: Some("Service thử của Transfer OS".into()),
            service_type: ServiceType::OwnProcess,
            start: StartType::AutoDelayed,
            error_control: ErrorControl::Normal,
            exe: LogicalPath::new(PathRoot::ProgramFiles, format!(r"{dir_name}\svc.exe")).unwrap(),
            args: "-service".into(),
            load_order_group: None,
            dependencies: vec!["Tcpip".into()],
            account: ServiceAccount {
                kind: AccountKind::Virtual,
                account: None,
            },
            sid_type: SidType::Unrestricted,
            required_privileges: vec!["SeChangeNotifyPrivilege".into()],
            parameters: vec![RegValue {
                name: "Port".into(),
                data: RegData::Dword(8080),
            }],
            parameters_truncated: false,
        };
        let ctx = ApplyContext {
            roots: BTreeMap::from([(PathRoot::ProgramFiles, pf.clone())]),
            ..Default::default()
        };
        let files = BTreeSet::from([normalize_file_path(&exe)]);
        // Kiểm ACL thật (W2) chưa có: thư mục thử dưới Program Files do admin tạo.
        let env = ServiceEnv {
            app_files: &files,
            run_id: RUN,
            package_services: &NO_SERVICES,
            program_tree_secure: true,
        };
        let mut undos = Vec::new();
        let o = apply_service(&Win32Scm, &p, &ctx, &env, &mut |u| {
            undos.push(u);
            Ok(())
        });
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        assert_eq!(
            Win32Scm.state(&name).unwrap(),
            ServiceState::Present {
                marker: Some(undos[0].marker.clone())
            }
        );
        assert_eq!(read_parameters(&name).0, p.parameters);
        let again = apply_service(&Win32Scm, &p, &ctx, &env, &mut |_| Ok(()));
        assert_eq!(again.status, ItemStatus::Skipped);
        undo_service(&Win32Scm, &undos[0]).unwrap();
        undo_service(&Win32Scm, &undos[0]).unwrap();
        assert_eq!(Win32Scm.state(&name).unwrap(), ServiceState::Absent);
        fs::remove_dir_all(&dir).unwrap();
    }
}
