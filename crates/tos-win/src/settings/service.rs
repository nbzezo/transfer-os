//! Service Win32 của app tầng B (P5-2, ADR 0014 mục 2–3, bản đã duyệt 4e15f6f).
//!
//! Lớp API Windows với kiểu nội bộ: `SettingKind::Service`, các trường mới của `ApplyContext`
//! (`run_id`, `app_files`, `install_dir`, `phase`) và `ModelError::UndoBlocked` chưa có trong
//! `tos-model`, nên ở đây chưa có cặp `Collector`/`Applier`. Wrapper `Applier` (đọc
//! `SettingItem.payload` bằng `common::decode`, ghi `JournalAction::Setting { kind: service, name,
//! undo }` qua `Journal`, đổi [`ServiceUndoError::Blocked`] sang `ModelError::UndoBlocked`) sẽ nối
//! khi PR cài ADR 0014 vào `tos-model` gộp; lõi áp đã nhận closure `record` thay cho journal.
//!
//! - Thu (máy nguồn, chỉ đọc): [`collect_services`] mở SCM bằng `SC_MANAGER_ENUMERATE_SERVICE`,
//!   service bằng `SERVICE_QUERY_CONFIG`, khóa `Parameters` bằng `KEY_READ`. Không bao giờ thu
//!   driver; chỉ thu service có exe (tách từ ImagePath) nằm trong một thư mục cài của app và đổi
//!   được sang `LogicalPath` theo bảng gốc của máy nguồn; đối số tách theo `CommandLineToArgvW`
//!   thành [`ArgToken`]. [`kernel_drivers_in`] cho P5-5.
//! - Áp (máy đích, admin), hai pha (ADR mục 2.10): [`apply_service`] (pha `Create`) tạo service ở
//!   trạng thái **tắt** và ghi dấu sở hữu `TransferOS:<run_id>` vào giá trị [`MARKER_VALUE`] của
//!   khóa service; [`activate_service`] (pha `Activate`) đặt kiểu khởi động thật. **Không khởi
//!   động** service ở pha nào. Service cùng tên có sẵn luôn là xung đột (`Manual`, ADR mục 2.3).
//! - Hoàn tác: [`undo_service`] chỉ gỡ service còn mang đúng dấu; không chứng minh được thì trả
//!   [`ServiceUndoError::Blocked`] giữ thư mục cài (ADR mục 2.4).
//! - Phụ thuộc giữa các service (thứ tự, chu trình, thiếu) và nhóm `+…` do lõi xử lý (ADR mục
//!   2.10); applier không kiểm.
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
    ERROR_DEPENDENT_SERVICES_RUNNING, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
    ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::GetLongPathNameW;
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE,
    EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfig2W, QueryServiceConfigW, QueryServiceStatus, SC_ENUM_PROCESS_INFO, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG,
    SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_DISABLED,
    SERVICE_DRIVER, SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_SID_INFO, SERVICE_START_TYPE, SERVICE_STATE_ALL,
    SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_WIN32, SERVICE_WIN32_OWN_PROCESS,
    SERVICE_WIN32_SHARE_PROCESS,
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
///  "exe":{"root":{"kind":"program_files"},"rel":"Acme\\AcmeSvc.exe"},
///  "args":[{"type":"text","value":"-service"}],
///  "load_order_group":null,"dependencies":["Tcpip"],
///  "account":{"kind":"local_system"},"sid_type":"unrestricted","required_privileges":[],
///  "parameters":[{"name":"Port","data":{"type":"dword","value":8080}}],"parameters_truncated":false}
/// ```
///
/// - `name`: tên khóa dưới `Services` (không phải tên hiển thị), cũng là `SettingItem.name`.
/// - `exe`: exe (host) của service theo gốc máy nguồn; `args`: đối số sau exe, tách theo
///   `CommandLineToArgvW` thành [`ArgToken`] (ADR mục 2.1). Applier tự dựng dòng lệnh bằng
///   [`build_command_line`].
/// - `dependencies`: tên service; `+…` là nhóm. Lõi sắp thứ tự và kiểm (ADR mục 2.10).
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
    pub args: Vec<ArgToken>,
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
            .field("args", &format_args!("<ẩn, {} token>", self.args.len()))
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

/// Một token đối số (ADR 0014 mục 2.1): `{"type":"text","value":"-service"}` hoặc
/// `{"type":"path","path":{"root":…,"rel":…}}`. `Debug` không in giá trị (có thể chứa token bí mật).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArgToken {
    /// Chữ giữ nguyên (không được trông như đường dẫn, xem [`looks_like_path`]).
    Text { value: String },
    /// Đường dẫn tuyệt đối của máy nguồn đã đổi sang `LogicalPath`; applier giải bằng
    /// `ApplyContext::resolve`.
    Path { path: LogicalPath },
}

impl fmt::Debug for ArgToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { .. } => f.write_str("Text(<ẩn>)"),
            Self::Path { path } => write!(f, "Path({:?}, <ẩn>)", path.root),
        }
    }
}

/// `undo` của service do applier tạo (`JournalAction::Setting { kind: service, … }`):
/// `{"name":"AcmeSync","marker":"TransferOS:<run_id>","install_dir":"c:\\program files\\acme"}`.
/// Hoàn tác chỉ gỡ khi giá trị [`MARKER_VALUE`] của service còn đúng bằng `marker`; `install_dir`
/// (đã chuẩn hóa) để biết service còn trỏ vào thư mục cài không và giữ nó khi bị chặn. Không có
/// trường bí mật.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceUndo {
    pub name: String,
    pub marker: String,
    pub install_dir: String,
}

/// Bản ghi bảo vệ khi gặp xung đột lúc áp (ADR 0014 mục 2.3): `{"guard":"AcmeSync",
/// "install_dir":"…"}`. Không nhận sở hữu; hoàn tác không bao giờ xóa gì, chỉ chặn việc gỡ thư mục
/// cài khi service có sẵn còn trỏ vào đó.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceGuard {
    pub guard: String,
    pub install_dir: String,
}

/// Một bản ghi journal của service: sở hữu ([`ServiceUndo`]) hoặc bảo vệ ([`ServiceGuard`]),
/// phân biệt theo trường (`name`/`guard`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum ServiceRecord {
    Owned(ServiceUndo),
    Guard(ServiceGuard),
}

/// Lỗi hoàn tác service.
#[derive(Debug, thiserror::Error)]
pub enum ServiceUndoError {
    /// Không gỡ được vì service còn sống (hoặc không chứng minh được gì) đang dùng `keep` (thư mục
    /// cài). Sẽ đổi sang `ModelError::UndoBlocked { reason, keep: vec![keep] }` khi PR M gộp.
    #[error("{reason}")]
    Blocked { reason: String, keep: PathBuf },
    /// Bản ghi hoàn tác hỏng (không gọi SCM).
    #[error(transparent)]
    Invalid(#[from] ModelError),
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
        for a in &self.args {
            let ok = match a {
                ArgToken::Text { value } => no_control(value),
                ArgToken::Path { path } => !path.rel.is_empty() && path.validate().is_ok(),
            };
            if !ok {
                return bad("đối số");
            }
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

/// Thư mục cài trong bản ghi/môi trường áp: tuyệt đối cục bộ `X:\…` (ADR 0014 mục 2.2).
fn check_install_dir(name: &str, dir: &str) -> Result<(), ModelError> {
    let d = dir.trim_end_matches('\\');
    if is_local_absolute(d) {
        Ok(())
    } else {
        Err(invalid(format!(
            "service {name}: thư mục cài của ứng dụng không hợp lệ"
        )))
    }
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
        check_install_dir(&self.name, &self.install_dir)
    }
}

impl ServiceGuard {
    pub fn validate(&self) -> Result<(), ModelError> {
        check_service_name(&self.guard)?;
        check_install_dir(&self.guard, &self.install_dir)
    }
}

impl ServiceRecord {
    /// Tên service của bản ghi.
    pub fn name(&self) -> &str {
        match self {
            Self::Owned(u) => &u.name,
            Self::Guard(g) => &g.guard,
        }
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
/// tuyệt đối cục bộ nằm trong một `install_dirs`. Exe tách bằng [`split_image_path`] (SCM chạy
/// được cả ImagePath cũ không ngoặc có dấu cách); `args` (đã bỏ khoảng trắng đầu) tách tiếp bằng
/// [`split_args`].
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
// Dòng lệnh: tách theo `CommandLineToArgvW`, dựng ngược lại (ADR 0014 mục 2.1)
// ---------------------------------------------------------------------------------------------

/// Token **trông như đường dẫn** (ADR 0014 mục 2.1): chứa `:\`, `:/` hoặc `%`, hay bắt đầu bằng
/// `\\` hoặc `//`.
pub fn looks_like_path(s: &str) -> bool {
    s.contains(":\\")
        || s.contains(":/")
        || s.contains('%')
        || s.starts_with("\\\\")
        || s.starts_with("//")
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Tách phần đối số (sau tên chương trình) theo quy tắc `CommandLineToArgvW`: cách nhau bởi dấu
/// cách/tab ngoài ngoặc kép; 2n dấu `\` trước `"` → n dấu `\` và `"` bật/tắt ngoặc; 2n+1 dấu `\`
/// trước `"` → n dấu `\` và `"` thường; `\` không đứng trước `"` giữ nguyên; trong ngoặc, `""` →
/// một `"` và hết ngoặc (bảng "Parsing C command-line arguments" của Microsoft).
pub fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while chars.next_if(|c| is_blank(*c)).is_some() {}
        if chars.peek().is_none() {
            return out;
        }
        let mut cur = String::new();
        let mut quoted = false;
        while let Some(&c) = chars.peek() {
            if is_blank(c) && !quoted {
                break;
            }
            chars.next();
            match c {
                '\\' => {
                    let mut n = 1;
                    while chars.next_if_eq(&'\\').is_some() {
                        n += 1;
                    }
                    if chars.peek() == Some(&'"') {
                        cur.extend(std::iter::repeat_n('\\', n / 2));
                        if n % 2 == 1 {
                            chars.next();
                            cur.push('"');
                        }
                    } else {
                        cur.extend(std::iter::repeat_n('\\', n));
                    }
                }
                '"' if quoted && chars.peek() == Some(&'"') => {
                    chars.next();
                    cur.push('"');
                    quoted = false;
                }
                '"' => quoted = !quoted,
                c => cur.push(c),
            }
        }
        out.push(cur);
    }
}

/// Tách cả dòng lệnh theo `CommandLineToArgvW`: phần tử đầu là tên chương trình (trong ngoặc kép
/// thì tới dấu `"` kế tiếp, không xử lý `\`; không ngoặc thì tới dấu cách/tab đầu tiên), sau đó là
/// [`split_args`]. `None` khi không tách chắc chắn được: rỗng, có NUL, ngoặc của tên chương trình
/// không đóng hoặc dính liền ký tự sau.
pub fn split_command_line(cmd: &str) -> Option<Vec<String>> {
    let s = cmd.trim_start_matches(is_blank);
    if s.is_empty() || s.contains('\0') {
        return None;
    }
    let (exe, rest) = match s.strip_prefix('"') {
        Some(inner) => {
            let end = inner.find('"')?;
            let rest = &inner[end + 1..];
            if rest.chars().next().is_some_and(|c| !is_blank(c)) {
                return None;
            }
            (&inner[..end], rest)
        }
        None => {
            let end = s.find(is_blank).unwrap_or(s.len());
            (&s[..end], &s[end..])
        }
    };
    let mut out = vec![exe.to_string()];
    out.extend(split_args(rest));
    Some(out)
}

/// Thêm một token vào dòng lệnh sao cho [`split_args`] tách lại ra đúng nó (ADR 0014 mục 2.1):
/// rỗng → `""`; không có dấu cách, tab, `"` → giữ nguyên; còn lại bọc `"…"`, n dấu `\` trước `"`
/// thành 2n+1 dấu `\` rồi `"`, n dấu `\` cuối token thành 2n, `\` khác giữ nguyên.
fn push_arg(out: &mut String, t: &str) {
    if t.is_empty() {
        out.push_str("\"\"");
        return;
    }
    if !t.contains([' ', '\t', '"']) {
        out.push_str(t);
        return;
    }
    out.push('"');
    let mut slashes = 0;
    for c in t.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', 2 * slashes + 1));
                out.push('"');
                slashes = 0;
            }
            c => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', 2 * slashes));
    out.push('"');
}

/// Dòng lệnh của service: exe luôn trong ngoặc kép (đường dẫn Windows không chứa `"`), rồi từng
/// token theo [`push_arg`].
pub fn build_command_line(exe: &Path, tokens: &[String]) -> String {
    let mut s = format!("\"{}\"", exe.display());
    for t in tokens {
        s.push(' ');
        push_arg(&mut s, t);
    }
    s
}

/// Đối số của máy nguồn → token (ADR 0014 mục 2.1): đường dẫn tuyệt đối đổi được sang
/// `LogicalPath` → `Path`; trông như đường dẫn mà không đổi được → `None` (không thu service);
/// còn lại → `Text`.
pub(crate) fn arg_tokens(
    args: &str,
    source_roots: &[(PathRoot, PathBuf)],
) -> Option<Vec<ArgToken>> {
    split_args(args)
        .into_iter()
        .map(|t| {
            if let Some(path) = to_logical(&t, source_roots) {
                Some(ArgToken::Path { path })
            } else if looks_like_path(&t) {
                None
            } else {
                Some(ArgToken::Text { value: t })
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Phép "trỏ vào thư mục cài" (ADR 0014 mục 2.4). Tạm ở đây; thay bằng hàm chung của
// `settings/guard.rs` ở W0.
// ---------------------------------------------------------------------------------------------

/// Tên dài của đường dẫn có thật (`GetLongPathNameW`); `None` nếu không có hoặc lỗi.
fn long_path_name(path: &str) -> Option<String> {
    let w = HSTRING::from(path);
    // SAFETY: no buffer: the call only reports the needed size (in UTF-16 units, with NUL).
    let needed = unsafe { GetLongPathNameW(&w, None) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` is a live, writable slice of the reported size.
    let len = unsafe { GetLongPathNameW(&w, Some(&mut buf)) } as usize;
    (len > 0 && len < buf.len()).then(|| String::from_utf16_lossy(&buf[..len]))
}

/// Mở rộng tên ngắn 8.3 bằng `long`: thử cả đường dẫn, không có thì thử cha gần nhất có thật rồi
/// nối phần còn lại. Không phần nào có thật → giữ nguyên.
fn expand_long(prefix: &str, parts: &[String], long: &dyn Fn(&str) -> Option<String>) -> String {
    for keep in (0..=parts.len()).rev() {
        let head = if keep == 0 {
            format!("{prefix}\\")
        } else {
            format!("{prefix}\\{}", parts[..keep].join("\\"))
        };
        if let Some(l) = long(&head) {
            let mut out = l.trim_end_matches('\\').to_string();
            for p in &parts[keep..] {
                out.push('\\');
                out.push_str(p);
            }
            return out;
        }
    }
    format!("{prefix}\\{}", parts.join("\\"))
}

/// Dạng so sánh của một đường dẫn: giải biến môi trường, bỏ `\\?\`/`\??\`, `/` → `\`, gộp `.`/`..`
/// và thành phần rỗng, bỏ dấu chấm/cách cuối thành phần, mở rộng 8.3, chữ thường; trả các thành
/// phần (phần tử đầu là `x:` hoặc `\\máy\chia-sẻ`). `None` khi không chuẩn hóa được: còn `%`,
/// không tuyệt đối, `..` vượt gốc.
fn canonical_parts(
    path: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    long: &dyn Fn(&str) -> Option<String>,
) -> Option<Vec<String>> {
    let s = expand_env(path.trim(), lookup);
    if s.contains('%') || s.contains('\0') {
        return None;
    }
    let s = s.replace('/', "\\");
    let s = if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{r}")
    } else if let Some(r) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix(r"\??\")) {
        r.to_string()
    } else {
        s
    };
    let b = s.as_bytes();
    let (prefix, rest) = if b.len() >= 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\" {
        (s[..2].to_string(), &s[3..])
    } else {
        let unc = s.strip_prefix(r"\\")?;
        let mut it = unc.splitn(3, '\\');
        let (server, share) = (it.next()?, it.next()?);
        if server.is_empty() || share.is_empty() {
            return None;
        }
        (format!(r"\\{server}\{share}"), it.next().unwrap_or(""))
    };
    let mut clean: Vec<String> = Vec::new();
    for p in rest.split('\\') {
        match p {
            "" | "." => {}
            ".." => {
                clean.pop()?;
            }
            _ => {
                let t = p.trim_end_matches(['.', ' ']);
                if t.is_empty() {
                    return None;
                }
                clean.push(t.to_string());
            }
        }
    }
    let full = expand_long(&prefix, &clean, long).to_lowercase();
    let (head, tail) = match full.strip_prefix(r"\\") {
        Some(unc) => {
            let mut it = unc.splitn(3, '\\');
            let (server, share) = (it.next()?, it.next()?);
            (format!(r"\\{server}\{share}"), it.next().unwrap_or(""))
        }
        None => (full.get(..2)?.to_string(), full.get(2..)?),
    };
    let mut out = vec![head];
    out.extend(
        tail.split('\\')
            .filter(|p| !p.is_empty())
            .map(str::to_string),
    );
    Some(out)
}

/// `path` nằm trong hoặc bằng `dir` (cả hai đã qua [`canonical_parts`]).
fn within(path: &[String], dir: &[String]) -> bool {
    path.len() >= dir.len() && path.iter().zip(dir).all(|(a, b)| a == b)
}

/// Phép "trỏ vào thư mục cài" của ImagePath (ADR 0014 mục 2.4; **thay bằng hàm chung của
/// `guard.rs` ở W0**). `true` khi:
/// - không chuẩn hóa được `install_dir`, không tách được ImagePath ([`split_command_line`]) hay
///   không chuẩn hóa được exe — không bao giờ kết luận "của bên khác" khi chưa chứng minh được;
/// - exe (phần tử đầu, hoặc với ImagePath không ngoặc: mọi tiền tố tới dấu cách mà
///   `CreateProcess` sẽ thử) nằm trong `install_dir`;
/// - một đối số chứa đường dẫn tuyệt đối (từ `X:\`, `X:/`, `\\`) nằm trong `install_dir`.
///
/// So theo thành phần, không phân biệt hoa thường, sau khi giải biến môi trường, bỏ `\\?\`, mở
/// rộng tên 8.3 ([`canonical_parts`]): `C:\App` không chứa `C:\App2`.
fn points_into_with(
    image_path: &str,
    install_dir: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    long: &dyn Fn(&str) -> Option<String>,
) -> bool {
    let Some(dir) = canonical_parts(install_dir, lookup, long) else {
        return true;
    };
    let cmd = normalize_image_path(image_path, lookup);
    let Some(tokens) = split_command_line(&cmd) else {
        return true;
    };
    let inside = |p: &str| canonical_parts(p, lookup, long).is_some_and(|c| within(&c, &dir));
    match canonical_parts(&tokens[0], lookup, long) {
        None => return true,
        Some(c) if within(&c, &dir) => return true,
        Some(_) => {}
    }
    let s = cmd.trim_start_matches(is_blank);
    if !s.starts_with('"') {
        let prefixes = s
            .char_indices()
            .filter(|(_, c)| is_blank(*c))
            .map(|(i, _)| &s[..i])
            .chain([s]);
        for p in prefixes {
            if inside(p) {
                return true;
            }
        }
    }
    tokens[1..].iter().any(|t| {
        t.char_indices().any(|(i, _)| {
            let tail = &t[i..];
            let b = tail.as_bytes();
            let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':';
            let start = (drive && (b[2] == b'\\' || b[2] == b'/'))
                || (i == 0 && (tail.starts_with(r"\\") || tail.starts_with("//")));
            start && inside(tail)
        })
    })
}

/// [`points_into_with`] với biến môi trường và `GetLongPathNameW` của máy đang chạy.
fn points_into(image_path: &str, install_dir: &str) -> bool {
    points_into_with(image_path, install_dir, &env_lookup, &long_path_name)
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
    /// `LogicalPath`, đối số trông như đường dẫn mà không đổi được, kiểu khởi động
    /// `boot`/`system`, giá trị lạ, payload không hợp lệ.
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
    let Some(args) = arg_tokens(&args, source_roots) else {
        tracing::debug!(service = %raw.name, "service argument path not transferable, skipped");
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

/// Service khi kiểm (hoàn tác, pha `Activate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Probe {
    /// `OpenServiceW` trả `ERROR_SERVICE_DOES_NOT_EXIST`.
    Absent,
    /// Có; `marker` = giá trị [`MARKER_VALUE`] (`None` = không có), `image_path` = ImagePath thô.
    Present {
        marker: Option<String>,
        image_path: String,
    },
}

/// Kết quả mở lại service (`SERVICE_QUERY_STATUS`) sau `DeleteService`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recheck {
    /// `ERROR_SERVICE_DOES_NOT_EXIST`: đã gỡ hẳn.
    Absent,
    /// Mở được, `STOPPED`: SCM gỡ hẳn khi handle cuối đóng.
    Stopped,
    /// Mở được, trạng thái khác `STOPPED`.
    NotStopped,
}

/// Lỗi một lời gọi API khi hoàn tác/kiểm: thao tác (tiếng Việt, ví dụ "mở được") và mã lỗi
/// (HRESULT). Không mang dữ liệu khác.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmError {
    pub action: &'static str,
    pub code: u32,
}

impl ScmError {
    fn win(action: &'static str, e: &windows::core::Error) -> Self {
        Self {
            action,
            code: e.code().0 as u32,
        }
    }

    fn io(action: &'static str, e: &io::Error) -> Self {
        let code = e
            .raw_os_error()
            .map_or(0x8000_4005, |c| WIN32_ERROR(c as u32).to_hresult().0 as u32);
        Self { action, code }
    }
}

/// Truy cập Service Control Manager của máy đích (bản thật [`Win32Scm`], test dùng bản giả).
pub trait Scm {
    /// `OpenServiceW(name)` thấy service (kể cả khi không đủ quyền đọc hay đã đánh dấu xóa).
    fn exists(&self, name: &str) -> Result<bool, ModelError>;
    /// `CreateServiceW` theo payload với dòng lệnh `command`, **luôn** `SERVICE_DISABLED` (ADR
    /// mục 2.10, xem [`create_flags`]); không khởi động.
    fn create(&self, p: &ServicePayload, command: &str) -> Result<CreateOutcome, ModelError>;
    /// Ghi dấu sở hữu [`MARKER_VALUE`] vào khóa service.
    fn set_marker(&self, name: &str, marker: &str) -> Result<(), ModelError>;
    /// `ChangeServiceConfig2W`: mô tả, delayed auto-start, SID type, required privileges.
    fn configure(&self, p: &ServicePayload) -> Result<(), ModelError>;
    /// Ghi `Services\<name>\Parameters` (rỗng → không làm gì).
    fn write_parameters(&self, name: &str, values: &[RegValue]) -> Result<(), ModelError>;
    /// `ChangeServiceConfigW(dwStartType)` (pha `Activate`); không khởi động.
    fn set_start(&self, name: &str, start: StartType) -> Result<(), ModelError>;
    /// Mở theo tên (`SERVICE_QUERY_CONFIG`), đọc ImagePath và dấu sở hữu.
    fn probe(&self, name: &str) -> Result<Probe, ScmError>;
    /// Đang chạy/đang dừng → STOP, chờ `STOPPED` tối đa `timeout`. `true` = đã dừng (hoặc đã không
    /// còn); `false` = còn chạy (kể cả khi service phụ thuộc đang chạy).
    fn stop(&self, name: &str, timeout: Duration) -> Result<bool, ScmError>;
    /// `DeleteService` rồi đóng handle. Không còn, hoặc đã đánh dấu xóa → `Ok` (bước
    /// [`Scm::recheck`] quyết định).
    fn delete(&self, name: &str) -> Result<(), ScmError>;
    /// Mở lại bằng `SERVICE_QUERY_STATUS` sau `delete`. `ERROR_SERVICE_MARKED_FOR_DELETE` và lỗi
    /// khác → `Err` (không có handle để xác minh).
    fn recheck(&self, name: &str) -> Result<Recheck, ScmError>;
}

/// Loại, kiểu khởi động, mức lỗi cho `CreateServiceW`: kiểu khởi động **luôn**
/// `SERVICE_DISABLED` bất kể `p.start` (pha `Create`, ADR 0014 mục 2.10).
pub fn create_flags(p: &ServicePayload) -> (ENUM_SERVICE_TYPE, SERVICE_START_TYPE, SERVICE_ERROR) {
    let service_type = match p.service_type {
        ServiceType::OwnProcess => SERVICE_WIN32_OWN_PROCESS,
        ServiceType::ShareProcess => SERVICE_WIN32_SHARE_PROCESS,
    };
    let error = SERVICE_ERROR(match p.error_control {
        ErrorControl::Ignore => 0,
        ErrorControl::Normal => 1,
        ErrorControl::Severe => 2,
        ErrorControl::Critical => 3,
    });
    (service_type, SERVICE_DISABLED, error)
}

/// Kiểu khởi động thật cho pha `Activate`; `None` với `disabled` (bỏ qua).
fn start_flag(start: StartType) -> Option<SERVICE_START_TYPE> {
    match start {
        StartType::Auto | StartType::AutoDelayed => Some(SERVICE_AUTO_START),
        StartType::Demand => Some(SERVICE_DEMAND_START),
        StartType::Disabled => None,
    }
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

fn open_manager_raw(access: u32) -> windows::core::Result<ScHandle> {
    // SAFETY: null machine/database names select the local active database.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }.map(ScHandle)
}

fn open_manager(access: u32) -> crate::Result<ScHandle> {
    open_manager_raw(access).ctx("mở Service Control Manager")
}

/// SCM cho các bước kiểm khi hoàn tác.
fn connect() -> Result<ScHandle, ScmError> {
    open_manager_raw(SC_MANAGER_CONNECT)
        .map_err(|e| ScmError::win("kết nối được tới trình quản lý dịch vụ để kiểm", &e))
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
        let (service_type, start, error) = create_flags(p);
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

    fn set_start(&self, name: &str, start: StartType) -> Result<(), ModelError> {
        let Some(start) = start_flag(start) else {
            return Ok(());
        };
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let h = open_service(&scm, name, SERVICE_CHANGE_CONFIG)
            .map_err(|e| api_err(e, format!("mở service {name}")))?;
        // SAFETY: live handle with SERVICE_CHANGE_CONFIG; SERVICE_NO_CHANGE keeps type and error
        // control; null strings and tag id keep every other field.
        unsafe {
            ChangeServiceConfigW(
                h.0,
                ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                start,
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                PCWSTR::null(),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        }
        .map_err(|e| api_err(e, format!("bật service {name}")))
    }

    fn probe(&self, name: &str) -> Result<Probe, ScmError> {
        let scm = connect()?;
        let h = match open_service(&scm, name, SERVICE_QUERY_CONFIG) {
            Ok(h) => h,
            Err(e) if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(Probe::Absent),
            Err(e) => return Err(ScmError::win("mở được", &e)),
        };
        let image_path = query_config(&h)
            .map_err(|e| ScmError::win("đọc được cấu hình của", &e))?
            .binary_path;
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(service_key(name), KEY_READ)
            .map_err(|e| ScmError::io("đọc được dấu sở hữu của", &e))?;
        let marker = match key.get_value::<String, _>(MARKER_VALUE) {
            Ok(m) => Some(m),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(ScmError::io("đọc được dấu sở hữu của", &e)),
        };
        Ok(Probe::Present { marker, image_path })
    }

    fn stop(&self, name: &str, timeout: Duration) -> Result<bool, ScmError> {
        let scm = connect()?;
        let h = match open_service(&scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS) {
            Ok(h) => h,
            Err(e) if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(true),
            Err(e) => return Err(ScmError::win("mở được", &e)),
        };
        let query = |status: &mut SERVICE_STATUS| {
            // SAFETY: live handle with SERVICE_QUERY_STATUS; `status` is a live out-pointer.
            unsafe { QueryServiceStatus(h.0, status) }
                .map_err(|e| ScmError::win("đọc được trạng thái của", &e))
        };
        let mut status = SERVICE_STATUS::default();
        query(&mut status)?;
        if status.dwCurrentState == SERVICE_STOPPED {
            return Ok(true);
        }
        // SAFETY: live handle with SERVICE_STOP; `status` is a local out-pointer.
        match unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut status) } {
            Ok(()) => {}
            Err(e) if is_err(&e, ERROR_SERVICE_NOT_ACTIVE) => return Ok(true),
            Err(e) if is_err(&e, ERROR_DEPENDENT_SERVICES_RUNNING) => return Ok(false),
            // Đang khởi động/đang dừng: chờ trạng thái thật.
            Err(e) if is_err(&e, ERROR_SERVICE_CANNOT_ACCEPT_CTRL) => {}
            Err(e) => return Err(ScmError::win("dừng được", &e)),
        }
        let deadline = Instant::now() + timeout;
        loop {
            query(&mut status)?;
            if status.dwCurrentState == SERVICE_STOPPED {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn delete(&self, name: &str) -> Result<(), ScmError> {
        let scm = connect()?;
        let h = match open_service(&scm, name, DELETE_ACCESS) {
            Ok(h) => h,
            Err(e)
                if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST)
                    || is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) =>
            {
                return Ok(());
            }
            Err(e) => return Err(ScmError::win("mở được", &e)),
        };
        // SAFETY: live handle opened with DELETE access.
        let r = unsafe { DeleteService(h.0) };
        // Đóng handle ngay: SCM chỉ gỡ service khi mọi handle đã đóng.
        drop(h);
        match r {
            Ok(()) => Ok(()),
            Err(e) if is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => Ok(()),
            Err(e) => Err(ScmError::win("xóa được", &e)),
        }
    }

    fn recheck(&self, name: &str) -> Result<Recheck, ScmError> {
        let scm = connect()?;
        let h = match open_service(&scm, name, SERVICE_QUERY_STATUS) {
            Ok(h) => h,
            Err(e) if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(Recheck::Absent),
            Err(e) => return Err(ScmError::win("kiểm tra lại được", &e)),
        };
        let mut status = SERVICE_STATUS::default();
        // SAFETY: live handle with SERVICE_QUERY_STATUS; `status` is a local out-pointer.
        unsafe { QueryServiceStatus(h.0, &mut status) }
            .map_err(|e| ScmError::win("kiểm tra lại được", &e))?;
        Ok(if status.dwCurrentState == SERVICE_STOPPED {
            Recheck::Stopped
        } else {
            Recheck::NotStopped
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Áp và hoàn tác
// ---------------------------------------------------------------------------------------------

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
    /// Thư mục cài đích của app (sẽ là `ApplyContext::install_dir`), tuyệt đối; so sau
    /// [`normalize_file_path`].
    pub install_dir: &'a str,
    /// Kết quả kiểm ACL cây chương trình và tổ tiên (ADR 0014 mục 2.2a), do hàm của W0 làm và lõi
    /// lưu cho cả app; `false` → `Manual`.
    pub program_tree_secure: bool,
}

/// Tên file (không phân biệt hoa thường, bỏ `.exe`) của trình thông dịch/host: danh sách chặn tối
/// thiểu của ADR 0014 mục 2.2a (thêm `python*`, `pythonw*` theo tiền tố).
const INTERPRETERS: &[&str] = &[
    "rundll32",
    "regsvr32",
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "msiexec",
    "conhost",
    "wsl",
    "bash",
    "node",
    "java",
    "javaw",
];

/// Exe là trình thông dịch/host (mã thật chạy là script/tham số, ADR 0014 mục 2.2a).
pub fn is_interpreter(exe: &Path) -> bool {
    let Some(file) = exe.file_name() else {
        return true;
    };
    let file = file.to_string_lossy().to_lowercase();
    let stem = file.strip_suffix(".exe").unwrap_or(&file);
    INTERPRETERS.contains(&stem) || stem.starts_with("python")
}

fn stat_in(ctx: &ApplyContext, lp: &LogicalPath) -> Result<Option<Stat>, ModelError> {
    let root = ctx
        .roots
        .get(&lp.root)
        .ok_or_else(|| ModelError::Unmapped(format!("chưa có thư mục đích cho {:?}", lp.root)))?;
    Ok(stat_beneath(Path::new(root), Path::new(&lp.rel))?)
}

/// Lỗi `Failed` của mục 2.2: `what` là câu nói nguyên nhân (đã có tên service).
fn not_created(what: String) -> ModelError {
    invalid(format!("{what}, nên Transfer OS không tạo dịch vụ này."))
}

fn manual(name: &str, why: &str) -> ServiceApplyOutcome {
    outcome(
        ItemStatus::Manual,
        format!(
            "Transfer OS không tự tạo dịch vụ {name} vì {why}. Hãy cài lại ứng dụng hoặc tạo dịch \
             vụ bằng tay."
        ),
    )
}

/// Bước 1 của ADR 0014 mục 3: giải `exe`, `args` theo mục 2.1, 2.2 (không đạt → `Err` = `Failed`)
/// và 2.2a (không đạt → `Ok(Err(Manual))`), dựng dòng lệnh.
fn prepare(
    p: &ServicePayload,
    ctx: &ApplyContext,
    env: &ServiceEnv<'_>,
    install_dir: &str,
) -> Result<Result<String, ServiceApplyOutcome>, ModelError> {
    let name = &p.name;
    let exe = ctx.resolve(&p.exe)?;
    let exe_norm = normalize_file_path(&exe);
    if !env.app_files.contains(&exe_norm) {
        return Err(not_created(format!(
            "Tệp chương trình của dịch vụ {name} chưa được chép sang máy mới"
        )));
    }
    if !is_under(&exe_norm, install_dir) {
        return Err(not_created(format!(
            "Tệp chương trình của dịch vụ {name} nằm ngoài thư mục cài của ứng dụng"
        )));
    }
    if !matches!(stat_in(ctx, &p.exe)?, Some(Stat::File(_))) {
        return Err(not_created(format!(
            "Không tìm thấy tệp chương trình của dịch vụ {name} trên máy mới (hoặc tệp là liên kết)"
        )));
    }
    let within_dir = |norm: &str| norm == install_dir || is_under(norm, install_dir);
    let mut tokens = Vec::with_capacity(p.args.len());
    let mut args_inside = true;
    for a in &p.args {
        match a {
            ArgToken::Text { value } => {
                args_inside &= !looks_like_path(value);
                tokens.push(value.clone());
            }
            ArgToken::Path { path } => {
                let real = ctx.resolve(path)?;
                if !matches!(stat_in(ctx, path)?, Some(Stat::File(_) | Stat::Dir(_))) {
                    return Err(not_created(format!(
                        "Dịch vụ {name} cần một tệp hoặc thư mục không có trên máy mới"
                    )));
                }
                args_inside &= within_dir(&normalize_file_path(&real));
                tokens.push(real.to_string_lossy().into_owned());
            }
        }
    }
    let in_program_files = [PathRoot::ProgramFiles, PathRoot::ProgramFilesX86]
        .iter()
        .filter_map(|r| ctx.roots.get(r))
        .any(|root| is_under(install_dir, &normalize_file_path(Path::new(root))));
    let why = if !in_program_files {
        Some("thư mục cài của ứng dụng không nằm trong Program Files".to_string())
    } else if is_interpreter(&exe) {
        let file = exe.file_name().unwrap_or_default().to_string_lossy();
        Some(format!("dịch vụ chạy qua chương trình trung gian {file}"))
    } else if !args_inside {
        Some("dòng lệnh của dịch vụ trỏ ra ngoài thư mục cài của ứng dụng".to_string())
    } else if !env.program_tree_secure {
        Some("quyền tệp chương trình cho phép người dùng thường sửa".to_string())
    } else {
        None
    };
    Ok(match why {
        Some(why) => Err(manual(name, &why)),
        None => Ok(build_command_line(&exe, &tokens)),
    })
}

/// Áp một service lên máy đích, pha `Create` (ADR 0014 mục 3), chạy với quyền admin.
///
/// Thứ tự: kiểm payload → giải và kiểm `exe`, `args` (mục 2.1, 2.2: exe thuộc `env.app_files`, dưới
/// `env.install_dir`, là file thật không qua liên kết; token `path` có thật — không đạt →
/// `Failed`; mục 2.2a: thư mục cài dưới `ProgramFiles`/`ProgramFilesX86`, exe không phải trình
/// thông dịch, đối số trong thư mục cài, cây chương trình an toàn — không đạt → `Manual`) →
/// tài khoản `user` → `Manual` → đã có service cùng tên → **xung đột** (`Manual`, ghi
/// [`ServiceGuard`]) → `record(ServiceUndo)` (journal **trước**) → `CreateServiceW` luôn
/// `SERVICE_DISABLED` (`ERROR_SERVICE_EXISTS`/`MARKED_FOR_DELETE` → xung đột, ghi
/// [`ServiceGuard`]) → `set_marker` → `configure` → `write_parameters`. Không khởi động service;
/// kiểu khởi động thật đặt ở [`activate_service`].
pub fn apply_service(
    scm: &dyn Scm,
    payload: &ServicePayload,
    ctx: &ApplyContext,
    env: &ServiceEnv<'_>,
    record: &mut dyn FnMut(ServiceRecord) -> Result<(), ModelError>,
) -> ServiceApplyOutcome {
    match apply_inner(scm, payload, ctx, env, record) {
        Ok(o) => o,
        Err(e) => outcome(ItemStatus::Failed, e.to_string()),
    }
}

fn conflict(
    name: &str,
    install_dir: &str,
    record: &mut dyn FnMut(ServiceRecord) -> Result<(), ModelError>,
) -> Result<ServiceApplyOutcome, ModelError> {
    record(ServiceRecord::Guard(ServiceGuard {
        guard: name.to_string(),
        install_dir: install_dir.to_string(),
    }))?;
    tracing::warn!(service = %name, "service with the same name already exists: conflict");
    Ok(outcome(
        ItemStatus::Manual,
        format!(
            "Máy mới đã có một dịch vụ cùng tên {name}, nên Transfer OS không tạo dịch vụ này và \
             giữ nguyên dịch vụ đang có. Hãy kiểm tra dịch vụ đó; nếu cần, tạo lại dịch vụ của ứng \
             dụng bằng tay."
        ),
    ))
}

fn apply_inner(
    scm: &dyn Scm,
    p: &ServicePayload,
    ctx: &ApplyContext,
    env: &ServiceEnv<'_>,
    record: &mut dyn FnMut(ServiceRecord) -> Result<(), ModelError>,
) -> Result<ServiceApplyOutcome, ModelError> {
    p.validate()?;
    let marker = marker_for(env.run_id)?;
    let name = &p.name;
    let install_dir = normalize_file_path(Path::new(env.install_dir));
    let install_dir = install_dir.trim_end_matches('\\');
    check_install_dir(name, install_dir)?;
    let command = match prepare(p, ctx, env, install_dir)? {
        Ok(c) => c,
        Err(o) => return Ok(o),
    };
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
    if scm.exists(name)? {
        return conflict(name, install_dir, record);
    }
    record(ServiceRecord::Owned(ServiceUndo {
        name: name.clone(),
        marker: marker.clone(),
        install_dir: install_dir.to_string(),
    }))?;
    if scm.create(p, &command)? == CreateOutcome::AlreadyExists {
        return conflict(name, install_dir, record);
    }
    scm.set_marker(name, &marker)?;
    scm.configure(p)?;
    scm.write_parameters(name, &p.parameters)?;
    tracing::info!(service = %name, "service created disabled (not started)");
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

/// Pha `Activate` (ADR 0014 mục 2.10, 3): service còn mang đúng `marker` → `ChangeServiceConfigW`
/// đặt kiểu khởi động của payload (bỏ qua khi `disabled`); dấu mất/khác, không còn service hay lỗi
/// khi kiểm → `Err` (lõi đổi mục thành `Failed` "đã tạo nhưng chưa bật được"). Không khởi động
/// service; không ghi journal.
pub fn activate_service(scm: &dyn Scm, p: &ServicePayload, marker: &str) -> Result<(), ModelError> {
    p.validate()?;
    let name = &p.name;
    match scm.probe(name) {
        Ok(Probe::Present {
            marker: Some(m), ..
        }) if m == marker => {}
        Ok(_) => {
            return Err(invalid(format!(
                "Dịch vụ {name} đã được tạo nhưng chưa bật được, vì có vẻ dịch vụ đã bị thay \
                 đổi sau khi tạo."
            )));
        }
        Err(e) => {
            return Err(invalid(format!(
                "Đã tạo dịch vụ {name} nhưng chưa bật được: không {} dịch vụ này (mã lỗi \
                 0x{:08X}).",
                e.action, e.code
            )));
        }
    }
    if start_flag(p.start).is_some() {
        scm.set_start(name, p.start)?;
    }
    tracing::info!(service = %name, "service activated (not started)");
    Ok(())
}

fn blocked(reason: String, install_dir: &str) -> ServiceUndoError {
    ServiceUndoError::Blocked {
        reason,
        keep: PathBuf::from(install_dir),
    }
}

/// Loại "còn chạy" (ADR 0014 mục 2.4).
fn still_running(name: &str, install_dir: &str) -> ServiceUndoError {
    blocked(
        format!(
            "Dịch vụ {name} vẫn đang chạy nên Transfer OS chưa gỡ được và giữ lại thư mục \
             {install_dir}. Hãy dừng dịch vụ này (và các dịch vụ phụ thuộc vào nó) rồi chạy lại \
             hoàn tác."
        ),
        install_dir,
    )
}

/// Loại "không chứng minh được sở hữu".
fn not_owned(name: &str, install_dir: &str) -> ServiceUndoError {
    blocked(
        format!(
            "Dịch vụ {name} đang dùng tệp trong thư mục {install_dir} nhưng không do Transfer \
             OS tạo, nên Transfer OS không xóa nó và giữ lại thư mục này. Nếu không cần dịch vụ \
             này, hãy tự xóa nó rồi chạy lại hoàn tác."
        ),
        install_dir,
    )
}

/// Loại "lỗi khi kiểm/gỡ", kèm mã lỗi.
fn check_failed(name: &str, e: ScmError, install_dir: &str) -> ServiceUndoError {
    blocked(
        format!(
            "Không {} dịch vụ {name} (mã lỗi 0x{:08X}), nên Transfer OS giữ lại thư mục \
             {install_dir}. Hãy kiểm tra dịch vụ này rồi chạy lại hoàn tác.",
            e.action, e.code
        ),
        install_dir,
    )
}

/// Hoàn tác một bản ghi service (lặp lại được; ADR 0014 mục 2.3, 2.4, 3). Mọi lỗi API →
/// [`ServiceUndoError::Blocked`] giữ thư mục cài, không bao giờ lỗi thường; bản ghi hỏng →
/// [`ServiceUndoError::Invalid`] (không gọi SCM).
///
/// [`ServiceUndo`]: không còn → `Ok`; dấu mất/khác mà ImagePath không trỏ vào thư mục cài → `Ok`,
/// `tracing::warn!`; dấu mất/khác mà trỏ vào (kể cả mất điện giữa `CreateServiceW` và ghi dấu) →
/// "không chứng minh được sở hữu"; dấu khớp → dừng (chờ tối đa [`STOP_TIMEOUT`]), còn chạy → "còn
/// chạy"; đã dừng → `DeleteService`, mở lại: không còn hoặc `STOPPED` → `Ok`, khác → "còn chạy".
///
/// [`ServiceGuard`]: không bao giờ xóa gì; không còn hoặc không trỏ vào thư mục cài → `Ok`; còn trỏ
/// vào → "không chứng minh được sở hữu".
pub fn undo_service(scm: &dyn Scm, record: &ServiceRecord) -> Result<(), ServiceUndoError> {
    match record {
        ServiceRecord::Owned(u) => undo_owned(scm, u),
        ServiceRecord::Guard(g) => undo_guard(scm, g),
    }
}

fn undo_guard(scm: &dyn Scm, g: &ServiceGuard) -> Result<(), ServiceUndoError> {
    g.validate()?;
    let (name, dir) = (&g.guard, &g.install_dir);
    match scm.probe(name) {
        Ok(Probe::Absent) => Ok(()),
        Ok(Probe::Present { image_path, .. }) if !points_into(&image_path, dir) => Ok(()),
        Ok(Probe::Present { .. }) => Err(not_owned(name, dir)),
        Err(e) => Err(check_failed(name, e, dir)),
    }
}

fn undo_owned(scm: &dyn Scm, u: &ServiceUndo) -> Result<(), ServiceUndoError> {
    u.validate()?;
    let (name, dir) = (&u.name, &u.install_dir);
    let fail = |e| check_failed(name, e, dir);
    match scm.probe(name).map_err(fail)? {
        Probe::Absent => return Ok(()),
        Probe::Present { marker, image_path } if marker.as_deref() != Some(u.marker.as_str()) => {
            if points_into(&image_path, dir) {
                return Err(not_owned(name, dir));
            }
            tracing::warn!(service = %name, "service not created by this transfer, left untouched");
            return Ok(());
        }
        Probe::Present { .. } => {}
    }
    if !scm.stop(name, STOP_TIMEOUT).map_err(fail)? {
        return Err(still_running(name, dir));
    }
    scm.delete(name).map_err(fail)?;
    match scm.recheck(name).map_err(fail)? {
        Recheck::Absent | Recheck::Stopped => {
            tracing::info!(service = %name, "service removed");
            Ok(())
        }
        Recheck::NotStopped => Err(still_running(name, dir)),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs;

    use windows::Win32::Storage::FileSystem::GetShortPathNameW;

    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::TestKey;

    fn sample_json() -> serde_json::Value {
        serde_json::json!({"name":"AcmeSync","display_name":"Acme Sync Service",
            "description":"Đồng bộ dữ liệu Acme",
            "service_type":"own_process","start":"auto_delayed","error_control":"normal",
            "exe":{"root":{"kind":"program_files"},"rel":"Acme\\AcmeSvc.exe"},
            "args":[{"type":"text","value":"-service"}],
            "load_order_group":null,"dependencies":["Tcpip"],
            "account":{"kind":"local_system"},"sid_type":"unrestricted","required_privileges":[],
            "parameters":[{"name":"Port","data":{"type":"dword","value":8080}}],
            "parameters_truncated":false})
    }

    fn sample() -> ServicePayload {
        serde_json::from_value(sample_json()).unwrap()
    }

    fn text(v: &str) -> ArgToken {
        ArgToken::Text { value: v.into() }
    }

    fn pf_path(rel: &str) -> ArgToken {
        ArgToken::Path {
            path: LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap(),
        }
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
        assert_eq!(p.args, [text("-service")]);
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
        // Token đường dẫn đúng dạng ADR mục 2.1.
        let tok: ArgToken = serde_json::from_value(serde_json::json!(
            {"type":"path","path":{"root":{"kind":"program_files"},"rel":"Acme\\acme.conf"}}))
        .unwrap();
        assert_eq!(tok, pf_path(r"Acme\acme.conf"));

        let mut secret = sample();
        secret.args = vec![
            text("--token=test-secret-123"),
            pf_path(r"test-secret-000\a.conf"),
        ];
        secret.description = Some("test-secret-789".into());
        secret.parameters.push(RegValue {
            name: "ApiKey".into(),
            data: RegData::Sz("test-secret-456".into()),
        });
        let dbg = format!("{secret:?} {:?}", secret.args);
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
        // `args` là danh sách token, không còn là chuỗi.
        for args in [
            serde_json::json!("-service"),
            serde_json::json!([{"type":"text","value":"x","extra":1}]),
            serde_json::json!([{"type":"other","value":"x"}]),
            serde_json::json!([{"value":"x"}]),
        ] {
            let mut j = sample_json();
            j["args"] = args.clone();
            assert!(
                serde_json::from_value::<ServicePayload>(j).is_err(),
                "{args}"
            );
        }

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
        assert!(check(&|p| p.args = vec![text("a\nb")]).is_err());
        assert!(check(&|p| p.args = vec![text("")]).is_ok());
        assert!(
            check(&|p| {
                p.args = vec![ArgToken::Path {
                    path: LogicalPath {
                        root: PathRoot::ProgramFiles,
                        rel: r"..\x".into(),
                    },
                }]
            })
            .is_err()
        );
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
    }

    /// Bảng "Parsing C command-line arguments" của Microsoft (phần đối số).
    #[test]
    fn splits_args_like_command_line_to_argv() {
        let cases: [(&str, &[&str]); 8] = [
            (r#""a b c" d e"#, &["a b c", "d", "e"]),
            (r#""ab\"c" "\\" d"#, &[r#"ab"c"#, r"\", "d"]),
            (r#"a\\\b d"e f"g h"#, &[r"a\\\b", "de fg", "h"]),
            (r#"a\\\"b c d"#, &[r#"a\"b"#, "c", "d"]),
            (r#"a\\\\"b c" d e"#, &[r"a\\b c", "d", "e"]),
            (r#"a"b"" c d"#, &[r#"ab""#, "c", "d"]),
            ("  \t a\t\"\" b  ", &["a", "", "b"]),
            ("", &[]),
        ];
        for (input, want) in cases {
            assert_eq!(split_args(input), want, "{input}");
        }
        assert_eq!(
            split_command_line(r#""C:\a b\x.exe" -s "x y""#).unwrap(),
            [r"C:\a b\x.exe", "-s", "x y"]
        );
        // Tên chương trình không xử lý `\`.
        assert_eq!(
            split_command_line(r#""C:\dir\\" a"#).unwrap(),
            [r"C:\dir\\", "a"]
        );
        assert_eq!(
            split_command_line(r"C:\Program Files\x.exe -k").unwrap(),
            [r"C:\Program", r"Files\x.exe", "-k"]
        );
        for bad in ["", "  ", r#""C:\open"#, r#""C:\a"b"#, "a\0b"] {
            assert_eq!(split_command_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn command_line_roundtrips_tokens() {
        let exe = Path::new(r"C:\Program Files\Acme\svc.exe");
        assert_eq!(
            build_command_line(exe, &[]),
            r#""C:\Program Files\Acme\svc.exe""#
        );
        assert_eq!(
            build_command_line(
                exe,
                &[
                    String::new(),
                    "-x".into(),
                    r"C:\Program Files\Acme\".into(),
                    r#"a\\"b"#.into(),
                    r"C:\Acme\data\".into(),
                ]
            ),
            concat!(
                r#""C:\Program Files\Acme\svc.exe" "" -x "C:\Program Files\Acme\\""#,
                r#" "a\\\\\"b" C:\Acme\data\"#
            )
        );
        let tokens: Vec<String> = [
            "",
            "-service",
            r"C:\Program Files\Acme\",
            r"C:\Program Files\Acme\\\",
            r#"a\\\"b"#,
            r#"say "hi""#,
            "tab\there",
            r"\\server\share\x",
            r"x\\",
            "\"",
            r"\",
            r#"\""#,
            r#"""""#,
            "a\\ b",
            "Xin chào",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let cmd = build_command_line(exe, &tokens);
        let back = split_command_line(&cmd).unwrap();
        assert_eq!(back[0], exe.to_string_lossy());
        assert_eq!(back[1..], tokens[..], "{cmd}");
        for t in &tokens {
            let one = build_command_line(exe, std::slice::from_ref(t));
            assert_eq!(
                split_command_line(&one).unwrap()[1..],
                *std::slice::from_ref(t),
                "{one}"
            );
        }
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

    fn no_long(_: &str) -> Option<String> {
        None
    }

    /// Tên ngắn giả: `C:\PROGRA~1` ↔ `C:\Program Files` (không phân biệt hoa thường).
    fn fake_long(p: &str) -> Option<String> {
        let lower = p.to_lowercase();
        lower
            .strip_prefix(r"c:\progra~1")
            .filter(|rest| rest.is_empty())
            .map(|_| r"C:\Program Files".to_string())
    }

    fn into(image: &str, dir: &str) -> bool {
        points_into_with(image, dir, &lookup, &fake_long)
    }

    /// Phép "trỏ vào thư mục cài" (ADR 0014 mục 2.4, bản 4e15f6f).
    #[test]
    fn points_into_install_dir_after_normalizing() {
        let app = r"C:\App";
        // Khác hoa/thường.
        assert!(into(r#""c:\APP\svc.exe" -x"#, app));
        assert!(into(r"C:\app\bin\svc.exe", r"c:\APP\"));
        // So theo thành phần: C:\App không chứa C:\App2.
        assert!(!into(r"C:\App2\svc.exe", app));
        assert!(!into(r#""C:\App2\svc.exe" C:\App2\x.dll"#, app));
        // `..` gộp trước khi so.
        assert!(into(r"C:\Other\..\App\svc.exe", app));
        assert!(!into(r"C:\App\..\Other\svc.exe", app));
        // `\\?\`, `\??\`, `/`.
        assert!(into(r"\\?\C:\App\svc.exe", app));
        assert!(into(r"\??\C:\App\svc.exe", app));
        assert!(into("C:/App/svc.exe", app));
        // `%ProgramFiles%`.
        let acme = r"C:\Program Files\Acme";
        assert!(into(r#""%ProgramFiles%\Acme\svc.exe" -service"#, acme));
        assert!(!into(r#""%ProgramFiles%\Other\svc.exe""#, acme));
        // Tên 8.3 ở ImagePath hoặc ở thư mục cài.
        assert!(into(r"C:\PROGRA~1\Acme\svc.exe", acme));
        assert!(into(r"C:\Program Files\Acme\svc.exe", r"C:\PROGRA~1\Acme"));
        assert!(!points_into_with(
            r"C:\PROGRA~1\Acme\svc.exe",
            acme,
            &lookup,
            &no_long
        ));
        // Không ngoặc, có dấu cách: mọi tiền tố CreateProcess sẽ thử.
        assert!(into(r"C:\Program Files\Acme\svc.exe -k", acme));
        // Đối số là đường dẫn trong thư mục cài.
        assert!(into(r#""C:\Other\host.exe" C:\App\plugin.dll"#, app));
        assert!(into(r#""C:\Other\host.exe" --dir=C:\App\data"#, app));
        assert!(into(r#""C:\Other\host.exe" "C:/App/x y""#, app));
        // Không tách/chuẩn hóa được → coi như có trỏ vào.
        for unknown in [
            "",
            r#""C:\App2\svc.exe"#,
            r#""C:\App2\svc.exe"x"#,
            "svc.exe -k",
            r"%NoSuchVar%\svc.exe",
            r"C:\..\..\svc.exe",
        ] {
            assert!(into(unknown, app), "{unknown:?}");
        }
        assert!(into(r"C:\Other\svc.exe", "khong-tuyet-doi"));
        // Service của Windows, thư mục khác: không trỏ vào.
        assert!(!into(r"%SystemRoot%\System32\svchost.exe -k netsvcs", acme));
        assert!(!into(r#""D:\Tools\x.exe" -p 50%"#, app));
    }

    /// Tên 8.3 thật của `%ProgramFiles%` (bỏ qua nếu ổ tắt tên 8.3).
    #[test]
    fn points_into_expands_real_short_names() {
        let long = std::env::var("ProgramFiles").unwrap();
        let w = HSTRING::from(long.as_str());
        let mut buf = vec![0u16; 1024];
        // SAFETY: `buf` is a live, writable slice; the path is a NUL-terminated HSTRING.
        let len = unsafe { GetShortPathNameW(&w, Some(&mut buf)) } as usize;
        assert!(len > 0 && len < buf.len());
        let short = String::from_utf16_lossy(&buf[..len]);
        let inside = format!(r"{long}\TransferOS-khong-co\svc.exe");
        let short_inside = format!(r"{short}\TransferOS-khong-co\svc.exe");
        assert!(points_into(&inside, &long));
        assert!(points_into(
            &short_inside,
            &format!(r"{long}\TransferOS-khong-co")
        ));
        assert!(points_into(
            &inside,
            &format!(r"{short}\TransferOS-khong-co")
        ));
        assert!(!points_into(&inside, &format!(r"{long}\TransferOS-khac")));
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
        assert_eq!(p.args, [text("-service")]);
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
        assert_eq!(shared.args, [text("-k"), text("z")]);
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

    /// Đối số tách theo `CommandLineToArgvW` thành token (ADR 0014 mục 2.1).
    #[test]
    fn collects_argument_tokens() {
        let dirs = [PathBuf::from(r"C:\Program Files\Acme")];
        let args = |image: &str| convert(&raw("A", 0x10, image), &dirs).map(|p| p.args);
        assert_eq!(
            args(r#""C:\Program Files\Acme\a.exe" --conf "C:\Program Files\Acme\a b.conf" -v"#),
            Some(vec![text("--conf"), pf_path(r"Acme\a b.conf"), text("-v")])
        );
        assert_eq!(
            args(r#""C:\Program Files\Acme\a.exe" "" "x \"y\"""#),
            Some(vec![text(""), text(r#"x "y""#)])
        );
        assert_eq!(
            args(r#""C:\Program Files\Acme\a.exe" "%ProgramFiles%\Acme\data""#),
            Some(vec![pf_path(r"Acme\data")])
        );
        // Biến môi trường giải trước khi tách (như SCM): không ngoặc thì dấu cách trong giá trị
        // tách đối số ra, `C:\Program` không đổi được → không thu.
        assert_eq!(
            args(r#""C:\Program Files\Acme\a.exe" %ProgramFiles%\Acme\data"#),
            None
        );
        // Trông như đường dẫn mà không đổi được: không thu cả service.
        for image in [
            r#""C:\Program Files\Acme\a.exe" -log D:\x.log"#,
            r#""C:\Program Files\Acme\a.exe" %SystemRoot%\x.dll"#,
            r#""C:\Program Files\Acme\a.exe" -p 50%"#,
            r#""C:\Program Files\Acme\a.exe" \\srv\share"#,
            r#""C:\Program Files\Acme\a.exe" --url=http://x"#,
            r#""C:\Program Files\Acme\a.exe" --conf=C:\Program Files\Acme\a.conf"#,
            r#""C:\Program Files\Acme\a.exe" //srv/x"#,
        ] {
            assert_eq!(args(image), None, "{image}");
        }
        assert!(looks_like_path("C:/x") && !looks_like_path("-service"));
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

    #[test]
    fn create_is_always_disabled_and_activation_maps_start() {
        for start in [
            StartType::Auto,
            StartType::AutoDelayed,
            StartType::Demand,
            StartType::Disabled,
        ] {
            let p = ServicePayload { start, ..sample() };
            let (t, s, e) = create_flags(&p);
            assert_eq!(s, SERVICE_DISABLED, "{start:?}");
            assert_eq!(t, SERVICE_WIN32_OWN_PROCESS);
            assert_eq!(e, SERVICE_ERROR(1));
        }
        assert_eq!(start_flag(StartType::Auto), Some(SERVICE_AUTO_START));
        assert_eq!(start_flag(StartType::AutoDelayed), Some(SERVICE_AUTO_START));
        assert_eq!(start_flag(StartType::Demand), Some(SERVICE_DEMAND_START));
        assert_eq!(start_flag(StartType::Disabled), None);
    }

    // ---- áp/hoàn tác với SCM giả ----

    #[derive(Clone, Debug)]
    struct FakeSvc {
        marker: Option<String>,
        image_path: String,
        start: StartType,
    }

    /// SCM giả: tên (chữ thường) → service; ghi lại thứ tự gọi.
    struct FakeScm {
        services: RefCell<BTreeMap<String, FakeSvc>>,
        commands: RefCell<Vec<String>>,
        log: RefCell<Vec<String>>,
        fail_create: bool,
        /// Mất điện giả sau `CreateServiceW`, trước khi ghi dấu.
        fail_marker: bool,
        /// Bên khác tạo service cùng tên (ImagePath này) giữa `exists` và `create`.
        race: Option<String>,
        stops: bool,
        /// Lỗi API giả ở bước (`probe`, `stop`, `delete`, `recheck`).
        fault: Option<&'static str>,
        /// Sau `delete`, `recheck` thấy service còn (ví dụ còn handle mở).
        linger: Option<Recheck>,
    }

    const ACCESS_DENIED: u32 = 0x8007_0005;

    impl FakeScm {
        fn new() -> Self {
            let f = Self {
                services: RefCell::default(),
                commands: RefCell::default(),
                log: RefCell::default(),
                fail_create: false,
                fail_marker: false,
                race: None,
                stops: true,
                fault: None,
                linger: None,
            };
            f.add(
                "Tcpip",
                None,
                r"%SystemRoot%\System32\svchost.exe -k netsvcs",
            );
            f
        }

        fn add(&self, name: &str, marker: Option<&str>, image_path: &str) {
            self.services.borrow_mut().insert(
                name.to_lowercase(),
                FakeSvc {
                    marker: marker.map(str::to_string),
                    image_path: image_path.into(),
                    start: StartType::Demand,
                },
            );
        }

        fn get(&self, name: &str) -> Option<FakeSvc> {
            self.services.borrow().get(&name.to_lowercase()).cloned()
        }

        fn push(&self, s: String) {
            self.log.borrow_mut().push(s);
        }

        fn calls(&self) -> Vec<String> {
            self.log.borrow().clone()
        }

        fn clear(&self) {
            self.log.borrow_mut().clear();
        }

        fn fault(&self, step: &'static str) -> Result<(), ScmError> {
            if self.fault == Some(step) {
                return Err(ScmError {
                    action: "mở được",
                    code: ACCESS_DENIED,
                });
            }
            Ok(())
        }
    }

    impl Scm for FakeScm {
        fn exists(&self, name: &str) -> Result<bool, ModelError> {
            Ok(self.get(name).is_some())
        }
        fn create(&self, p: &ServicePayload, command: &str) -> Result<CreateOutcome, ModelError> {
            self.push(format!("create {}", p.name));
            if self.fail_create {
                return Err(ModelError::Other("giả lỗi tạo".into()));
            }
            if let Some(other) = &self.race {
                self.add(&p.name, None, other);
                return Ok(CreateOutcome::AlreadyExists);
            }
            // Như `Win32Scm::create`: kiểu khởi động lấy từ `create_flags`.
            assert_eq!(create_flags(p).1, SERVICE_DISABLED);
            self.commands.borrow_mut().push(command.into());
            self.add(&p.name, None, command);
            self.services
                .borrow_mut()
                .get_mut(&p.name.to_lowercase())
                .unwrap()
                .start = StartType::Disabled;
            Ok(CreateOutcome::Created)
        }
        fn set_marker(&self, name: &str, marker: &str) -> Result<(), ModelError> {
            self.push(format!("marker {name}"));
            if self.fail_marker {
                return Err(ModelError::Other("giả mất điện".into()));
            }
            let mut s = self.services.borrow_mut();
            s.get_mut(&name.to_lowercase()).unwrap().marker = Some(marker.into());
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
        fn set_start(&self, name: &str, start: StartType) -> Result<(), ModelError> {
            self.push(format!("set_start {name} {start:?}"));
            let mut s = self.services.borrow_mut();
            s.get_mut(&name.to_lowercase()).unwrap().start = start;
            Ok(())
        }
        fn probe(&self, name: &str) -> Result<Probe, ScmError> {
            self.fault("probe")?;
            Ok(match self.get(name) {
                None => Probe::Absent,
                Some(s) => Probe::Present {
                    marker: s.marker,
                    image_path: s.image_path,
                },
            })
        }
        fn stop(&self, name: &str, _: Duration) -> Result<bool, ScmError> {
            self.push(format!("stop {name}"));
            self.fault("stop")?;
            Ok(self.stops)
        }
        fn delete(&self, name: &str) -> Result<(), ScmError> {
            self.push(format!("delete {name}"));
            self.fault("delete")?;
            if self.linger.is_none() {
                self.services.borrow_mut().remove(&name.to_lowercase());
            }
            Ok(())
        }
        fn recheck(&self, name: &str) -> Result<Recheck, ScmError> {
            self.push(format!("recheck {name}"));
            self.fault("recheck")?;
            Ok(match (self.linger, self.get(name)) {
                (Some(r), _) => r,
                (None, None) => Recheck::Absent,
                (None, Some(_)) => Recheck::NotStopped,
            })
        }
    }

    /// Máy đích giả: gốc ProgramFiles/ProgramData trong thư mục tạm, exe của app đã chép vào
    /// `PF\Acme` (thư mục cài) và `PD\Acme`.
    struct Target {
        _tmp: TempDir,
        ctx: ApplyContext,
        files: BTreeSet<String>,
        exe: PathBuf,
        install_dir: String,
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
            install_dir: normalize_file_path(&pf.join("Acme")),
            _tmp: tmp,
            ctx,
            files,
        }
    }

    impl Target {
        /// Thêm file của app (đã chép) dưới gốc ProgramFiles.
        fn add_file(&mut self, rel: &str) -> PathBuf {
            let path = Path::new(&self.ctx.roots[&PathRoot::ProgramFiles]).join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"MZ").unwrap();
            self.files.insert(normalize_file_path(&path));
            path
        }
    }

    const RUN: &str = "0123abcd";

    fn marker() -> String {
        format!("TransferOS:{RUN}")
    }

    /// Môi trường áp chuẩn: exe của app đã chép, cây chương trình an toàn.
    fn env(t: &Target) -> ServiceEnv<'_> {
        ServiceEnv {
            app_files: &t.files,
            run_id: RUN,
            install_dir: &t.install_dir,
            program_tree_secure: true,
        }
    }

    fn run_env(
        scm: &FakeScm,
        p: &ServicePayload,
        t: &Target,
        env: &ServiceEnv<'_>,
    ) -> (ServiceApplyOutcome, Vec<ServiceRecord>) {
        let mut records = Vec::new();
        let o = apply_service(scm, p, &t.ctx, env, &mut |r| {
            scm.push(format!("journal {}", r.name()));
            records.push(r);
            Ok(())
        });
        (o, records)
    }

    fn run(
        scm: &FakeScm,
        p: &ServicePayload,
        t: &Target,
    ) -> (ServiceApplyOutcome, Vec<ServiceRecord>) {
        run_env(scm, p, t, &env(t))
    }

    fn owned(t: &Target) -> ServiceRecord {
        ServiceRecord::Owned(ServiceUndo {
            name: "AcmeSync".into(),
            marker: marker(),
            install_dir: t.install_dir.clone(),
        })
    }

    fn guard(t: &Target) -> ServiceRecord {
        ServiceRecord::Guard(ServiceGuard {
            guard: "AcmeSync".into(),
            install_dir: t.install_dir.clone(),
        })
    }

    /// `Blocked` giữ đúng thư mục cài, lý do chứa `needle`.
    fn assert_blocked(r: Result<(), ServiceUndoError>, t: &Target, needle: &str) {
        match r {
            Err(ServiceUndoError::Blocked { reason, keep }) => {
                assert_eq!(keep, PathBuf::from(&t.install_dir));
                assert!(reason.contains(needle), "{reason}");
                assert!(reason.contains("AcmeSync"), "{reason}");
            }
            other => panic!("cần Blocked, có {other:?}"),
        }
    }

    #[test]
    fn apply_creates_disabled_after_journal() {
        let mut t = target();
        let scm = FakeScm::new();
        let (o, records) = run(&scm, &sample(), &t);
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
        assert_eq!(records, [owned(&t)]);
        assert_eq!(
            *scm.commands.borrow(),
            [format!("\"{}\" -service", t.exe.display())]
        );
        let svc = scm.get("acmesync").unwrap();
        assert_eq!(svc.marker, Some(marker()));
        assert_eq!(svc.start, StartType::Disabled, "pha Create luôn tắt");
        assert!(!o.message.contains("-service"), "{}", o.message);

        let mut p = sample();
        p.parameters_truncated = true;
        let (o, _) = run(&FakeScm::new(), &p, &t);
        assert!(o.message.contains("Parameters"), "{}", o.message);

        // Token đường dẫn: giải theo máy đích, bọc ngoặc khi có dấu cách.
        let conf = t.add_file(r"Acme\a b.conf");
        let mut p = sample();
        p.args = vec![text("--conf"), pf_path(r"Acme\a b.conf"), text("")];
        let scm = FakeScm::new();
        let (o, _) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        let cmd = scm.commands.borrow()[0].clone();
        assert_eq!(
            cmd,
            format!("\"{}\" --conf \"{}\" \"\"", t.exe.display(), conf.display())
        );
        assert_eq!(
            split_command_line(&cmd).unwrap(),
            [
                t.exe.to_string_lossy().into_owned(),
                "--conf".into(),
                conf.to_string_lossy().into_owned(),
                String::new()
            ]
        );
    }

    #[test]
    fn existing_service_is_a_conflict_with_guard_record() {
        let t = target();
        let scm = FakeScm::new();
        scm.add("AcmeSync", None, r"C:\Other\x.exe");
        let (o, records) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(o.message.contains("cùng tên"), "{}", o.message);
        assert_eq!(records, [guard(&t)]);
        assert_eq!(scm.calls(), ["journal AcmeSync"]);
        // Có dấu của chính lần chạy này cũng không coi là "đã giống".
        let scm = FakeScm::new();
        scm.add(
            "AcmeSync",
            Some(&marker()),
            &format!("\"{}\"", t.exe.display()),
        );
        assert_eq!(run(&scm, &sample(), &t).0.status, ItemStatus::Manual);

        // Lỗi exe kiểm trước "đã có": vẫn Failed, không ghi gì.
        let scm = FakeScm::new();
        scm.add("AcmeSync", None, r"C:\Other\x.exe");
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Acme\Gone.exe").unwrap();
        let (o, records) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(records.is_empty() && scm.calls().is_empty());

        // Tài khoản user: Manual, không gọi SCM.
        let mut p = sample();
        p.account = ServiceAccount {
            kind: AccountKind::User,
            account: Some(r"MAY\svc".into()),
        };
        let scm = FakeScm::new();
        let (o, records) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Manual);
        assert!(records.is_empty() && scm.calls().is_empty());

        // Ghi bản ghi bảo vệ lỗi: Failed.
        let scm = FakeScm::new();
        scm.add("AcmeSync", None, r"C:\Other\x.exe");
        let o = apply_service(&scm, &sample(), &t.ctx, &env(&t), &mut |_| {
            Err(ModelError::Other("journal hỏng".into()))
        });
        assert_eq!(o.status, ItemStatus::Failed);
    }

    #[test]
    fn apply_requires_copied_app_exe_in_install_dir() {
        let mut t = target();
        let scm = FakeScm::new();
        // Exe ngoài app_files (exe có sẵn của app khác / file hệ thống): Failed.
        let other = t.add_file(r"Other\Other.exe");
        t.files.remove(&normalize_file_path(&other));
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Other\Other.exe").unwrap();
        let (o, records) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("chưa được chép"), "{}", o.message);
        assert!(records.is_empty() && scm.calls().is_empty());

        // Trong app_files nhưng ngoài thư mục cài: Failed.
        t.files.insert(normalize_file_path(&other));
        let (o, records) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("ngoài thư mục cài"), "{}", o.message);
        assert!(records.is_empty() && scm.calls().is_empty());

        // Trong app_files nhưng file không còn trên đĩa: Failed.
        let mut missing = t.files.clone();
        missing.insert(normalize_file_path(&t.exe.with_file_name("Gone.exe")));
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Acme\Gone.exe").unwrap();
        let env_missing = ServiceEnv {
            app_files: &missing,
            ..env(&t)
        };
        let (o, records) = run_env(&scm, &p, &t, &env_missing);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(records.is_empty() && scm.calls().is_empty());

        // Token đường dẫn không có trên đĩa: Failed.
        let mut p = sample();
        p.args = vec![pf_path(r"Acme\khong-co.conf")];
        assert_eq!(run(&scm, &p, &t).0.status, ItemStatus::Failed);

        // Gốc chưa ánh xạ, run_id hỏng, thư mục cài hỏng: Failed.
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFilesX86, r"Acme\AcmeSvc.exe").unwrap();
        assert_eq!(run(&scm, &p, &t).0.status, ItemStatus::Failed);
        for bad in [
            ServiceEnv {
                run_id: "",
                ..env(&t)
            },
            ServiceEnv {
                install_dir: "Acme",
                ..env(&t)
            },
        ] {
            assert_eq!(
                run_env(&scm, &sample(), &t, &bad).0.status,
                ItemStatus::Failed
            );
        }
        assert!(scm.calls().is_empty());
    }

    /// Phần chạy quyền cao (ADR 0014 mục 2.2a): không đạt → Manual, không gọi SCM.
    #[test]
    fn elevated_checks_are_manual() {
        let mut t = target();
        let manual_case = |t: &Target, p: &ServicePayload, env: &ServiceEnv<'_>, needle: &str| {
            let scm = FakeScm::new();
            let (o, records) = run_env(&scm, p, t, env);
            assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
            assert!(o.message.contains(needle), "{}", o.message);
            assert!(records.is_empty() && scm.calls().is_empty());
        };
        // Cây chương trình không an toàn (câu bắt buộc của lead).
        let insecure = ServiceEnv {
            program_tree_secure: false,
            ..env(&t)
        };
        manual_case(
            &t,
            &sample(),
            &insecure,
            "quyền tệp chương trình cho phép người dùng thường sửa",
        );
        // Thư mục cài dưới ProgramData.
        let pd_dir =
            normalize_file_path(&Path::new(&t.ctx.roots[&PathRoot::ProgramData]).join("Acme"));
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramData, r"Acme\AcmeSvc.exe").unwrap();
        let pd_env = ServiceEnv {
            install_dir: &pd_dir,
            ..env(&t)
        };
        manual_case(&t, &p, &pd_env, "Program Files");
        // Trình thông dịch đi kèm trong thư mục cài.
        t.add_file(r"Acme\python3.exe");
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Acme\python3.exe").unwrap();
        manual_case(&t, &p, &env(&t), "python3.exe");
        // Token chữ trông như đường dẫn; token đường dẫn ngoài thư mục cài.
        let mut p = sample();
        p.args = vec![text(r"--log=C:\x.log")];
        manual_case(&t, &p, &env(&t), "ngoài thư mục cài");
        t.add_file(r"Other\x.conf");
        let mut p = sample();
        p.args = vec![pf_path(r"Other\x.conf")];
        manual_case(&t, &p, &env(&t), "ngoài thư mục cài");
        // Token đường dẫn là chính thư mục cài: được.
        let mut p = sample();
        p.args = vec![text("--home"), pf_path("Acme")];
        assert_eq!(run(&FakeScm::new(), &p, &t).0.status, ItemStatus::Done);

        for (exe, blocked) in [
            (r"C:\x\PowerShell.EXE", true),
            (r"C:\x\pythonw3.11.exe", true),
            (r"C:\x\cmd", true),
            (r"C:\x\javaw.exe", true),
            (r"C:\x\AcmeSvc.exe", false),
            (r"C:\x\nodejs-helper.exe", false),
        ] {
            assert_eq!(is_interpreter(Path::new(exe)), blocked, "{exe}");
        }
    }

    #[test]
    fn activation_sets_real_start_only_with_marker() {
        let t = target();
        let scm = FakeScm::new();
        let p = sample();
        assert_eq!(run(&scm, &p, &t).0.status, ItemStatus::Done);
        scm.clear();
        activate_service(&scm, &p, &marker()).unwrap();
        assert_eq!(scm.calls(), ["set_start AcmeSync AutoDelayed"]);
        assert_eq!(scm.get("AcmeSync").unwrap().start, StartType::AutoDelayed);

        // `disabled`: không đổi gì.
        let scm = FakeScm::new();
        let off = ServicePayload {
            start: StartType::Disabled,
            ..sample()
        };
        run(&scm, &off, &t);
        scm.clear();
        activate_service(&scm, &off, &marker()).unwrap();
        assert!(scm.calls().is_empty());

        // Dấu khác, mất dấu, không còn service, lỗi khi kiểm: lỗi, không bật.
        let scm = FakeScm::new();
        scm.add("AcmeSync", Some("TransferOS:ffff"), "x");
        assert!(activate_service(&scm, &p, &marker()).is_err());
        scm.add("AcmeSync", None, "x");
        assert!(activate_service(&scm, &p, &marker()).is_err());
        let scm = FakeScm::new();
        let e = activate_service(&scm, &p, &marker())
            .unwrap_err()
            .to_string();
        assert!(e.contains("chưa bật được"), "{e}");
        let scm = FakeScm {
            fault: Some("probe"),
            ..FakeScm::new()
        };
        let e = activate_service(&scm, &p, &marker())
            .unwrap_err()
            .to_string();
        assert!(e.contains("0x80070005"), "{e}");
        assert!(scm.calls().is_empty());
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
        let (o, records) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert_eq!(scm.calls(), ["journal AcmeSync", "create AcmeSync"]);
        undo_service(&scm, &records[0]).unwrap();
        assert_eq!(scm.calls().len(), 2);
    }

    /// Mất điện giữa `CreateServiceW` và ghi dấu: không suy sở hữu, chặn, giữ thư mục cài.
    #[test]
    fn power_loss_before_marker_blocks_undo() {
        let t = target();
        let scm = FakeScm {
            fail_marker: true,
            ..FakeScm::new()
        };
        let (o, records) = run(&scm, &sample(), &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(scm.exists("AcmeSync").unwrap());
        scm.clear();
        assert_blocked(
            undo_service(&scm, &records[0]),
            &t,
            "không do Transfer OS tạo",
        );
        assert!(scm.calls().is_empty(), "không dừng, không xóa");
        assert!(scm.exists("AcmeSync").unwrap());
        // Người dùng xóa bằng tay rồi chạy lại: Ok.
        scm.services.borrow_mut().remove("acmesync");
        undo_service(&scm, &records[0]).unwrap();
    }

    /// Bên khác tạo cùng tên giữa kiểm và tạo: xung đột, bản ghi bảo vệ, không bao giờ xóa.
    #[test]
    fn race_on_create_is_a_conflict_and_never_deleted() {
        let t = target();
        let foreign_into = format!("\"{}\" -x", t.exe.display());
        for (image, blocked) in [(r"C:\Other\x.exe".to_string(), false), (foreign_into, true)] {
            let scm = FakeScm {
                race: Some(image.clone()),
                ..FakeScm::new()
            };
            let (o, records) = run(&scm, &sample(), &t);
            assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
            assert_eq!(records, [owned(&t), guard(&t)]);
            scm.clear();
            for r in records.iter().rev() {
                let res = undo_service(&scm, r);
                if blocked {
                    assert_blocked(res, &t, "không do Transfer OS tạo");
                } else {
                    res.unwrap();
                }
            }
            assert!(scm.calls().is_empty(), "{image}");
            assert!(scm.exists("AcmeSync").unwrap());
        }
    }

    #[test]
    fn guard_undo_never_deletes() {
        let t = target();
        let g = guard(&t);
        let scm = FakeScm::new();
        undo_service(&scm, &g).unwrap();
        scm.add("AcmeSync", None, r"C:\Other\x.exe");
        undo_service(&scm, &g).unwrap();
        // Tên thư mục anh em cùng tiền tố: không trỏ vào.
        scm.add("AcmeSync", None, &format!(r"{}2\x.exe", t.install_dir));
        undo_service(&scm, &g).unwrap();
        // Trỏ vào thư mục cài (khác hoa/thường), kể cả có dấu của Transfer OS: chặn.
        let upper = format!("\"{}\"", t.exe.display()).to_uppercase();
        scm.add("AcmeSync", Some(&marker()), &upper);
        assert_blocked(undo_service(&scm, &g), &t, "không do Transfer OS tạo");
        assert!(scm.calls().is_empty());
        let scm = FakeScm {
            fault: Some("probe"),
            ..FakeScm::new()
        };
        assert_blocked(undo_service(&scm, &g), &t, "mã lỗi 0x80070005");
    }

    #[test]
    fn undo_is_repeatable_and_checks_marker() {
        let t = target();
        let scm = FakeScm::new();
        let (_, records) = run(&scm, &sample(), &t);
        let u = &records[0];
        scm.clear();
        undo_service(&scm, u).unwrap();
        assert_eq!(
            scm.calls(),
            ["stop AcmeSync", "delete AcmeSync", "recheck AcmeSync"]
        );
        assert!(scm.get("AcmeSync").is_none());
        // Lần hai: không còn → Ok, không gọi gì.
        scm.clear();
        undo_service(&scm, u).unwrap();
        assert!(scm.calls().is_empty());

        // Dấu khác/không dấu: trỏ ra chỗ khác → không đụng, Ok; trỏ vào thư mục cài → chặn.
        let into_dir = format!("\"{}\"", t.exe.display());
        for other in [Some("TransferOS:ffff"), None] {
            let scm = FakeScm::new();
            scm.add("AcmeSync", other, r"C:\Other\x.exe");
            undo_service(&scm, u).unwrap();
            scm.add("AcmeSync", other, &into_dir);
            assert_blocked(undo_service(&scm, u), &t, "không do Transfer OS tạo");
            assert!(scm.calls().is_empty());
            assert!(scm.exists("AcmeSync").unwrap());
        }

        // Không dừng kịp: "còn chạy", không xóa; chạy lại khi đã dừng thì xóa.
        let scm = FakeScm {
            stops: false,
            ..FakeScm::new()
        };
        scm.add("AcmeSync", Some(&marker()), &into_dir);
        assert_blocked(undo_service(&scm, u), &t, "vẫn đang chạy");
        assert_eq!(scm.calls(), ["stop AcmeSync"]);
        assert!(scm.exists("AcmeSync").unwrap());
        let scm = FakeScm { stops: true, ..scm };
        undo_service(&scm, u).unwrap();
        assert!(!scm.exists("AcmeSync").unwrap());

        // Mở lại sau DeleteService: STOPPED → Ok; khác → "còn chạy".
        for (linger, ok) in [(Recheck::Stopped, true), (Recheck::NotStopped, false)] {
            let scm = FakeScm {
                linger: Some(linger),
                ..FakeScm::new()
            };
            scm.add("AcmeSync", Some(&marker()), &into_dir);
            let r = undo_service(&scm, u);
            if ok {
                r.unwrap();
            } else {
                assert_blocked(r, &t, "vẫn đang chạy");
            }
        }

        // Mọi lỗi API (kể cả đánh dấu xóa khi mở lại) → "lỗi khi kiểm/gỡ", không bao giờ lỗi thường.
        for step in ["probe", "stop", "delete", "recheck"] {
            let scm = FakeScm {
                fault: Some(step),
                ..FakeScm::new()
            };
            scm.add("AcmeSync", Some(&marker()), &into_dir);
            assert_blocked(undo_service(&scm, u), &t, "mã lỗi 0x80070005");
        }

        // Bản ghi hỏng: Invalid, không gọi SCM.
        let scm = FakeScm::new();
        for bad in [
            ServiceRecord::Owned(ServiceUndo {
                name: r"a\b".into(),
                marker: marker(),
                install_dir: t.install_dir.clone(),
            }),
            ServiceRecord::Owned(ServiceUndo {
                name: "a".into(),
                marker: "khác".into(),
                install_dir: t.install_dir.clone(),
            }),
            ServiceRecord::Owned(ServiceUndo {
                name: "a".into(),
                marker: marker(),
                install_dir: "Acme".into(),
            }),
            ServiceRecord::Guard(ServiceGuard {
                guard: "a".into(),
                install_dir: String::new(),
            }),
        ] {
            assert!(matches!(
                undo_service(&scm, &bad),
                Err(ServiceUndoError::Invalid(_))
            ));
        }
        assert!(scm.calls().is_empty());
    }

    #[test]
    fn records_have_exact_json_forms() {
        let t = target();
        let o = serde_json::to_value(owned(&t)).unwrap();
        assert_eq!(
            o,
            serde_json::json!({"name":"AcmeSync","marker":marker(),"install_dir":t.install_dir})
        );
        let g = serde_json::to_value(guard(&t)).unwrap();
        assert_eq!(
            g,
            serde_json::json!({"guard":"AcmeSync","install_dir":t.install_dir})
        );
        assert_eq!(
            serde_json::from_value::<ServiceRecord>(o).unwrap(),
            owned(&t)
        );
        assert_eq!(
            serde_json::from_value::<ServiceRecord>(g).unwrap(),
            guard(&t)
        );
        for bad in [
            serde_json::json!({"name":"a","marker":"TransferOS:1"}),
            serde_json::json!({"name":"a","marker":"TransferOS:1","install_dir":"c:\\a","x":1}),
            serde_json::json!({"guard":"a","install_dir":"c:\\a","marker":"TransferOS:1"}),
            serde_json::json!({"name":"a","marker":"TransferOS:1","image_path":"c:\\a"}),
        ] {
            assert!(
                serde_json::from_value::<ServiceRecord>(bad.clone()).is_err(),
                "{bad}"
            );
        }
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
        // Kiểm (chỉ đọc) một service thật và một tên không có.
        assert!(matches!(Win32Scm.probe("Tcpip"), Ok(Probe::Present { .. })));
        assert_eq!(
            Win32Scm.probe("TransferOS-khong-co-service-nay"),
            Ok(Probe::Absent)
        );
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
            args: vec![text("-service"), text("")],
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
        let install_dir = normalize_file_path(&dir);
        // Kiểm ACL thật (W0) chưa có: thư mục thử dưới Program Files do admin tạo.
        let env = ServiceEnv {
            app_files: &files,
            run_id: RUN,
            install_dir: &install_dir,
            program_tree_secure: true,
        };
        let mut records = Vec::new();
        let o = apply_service(&Win32Scm, &p, &ctx, &env, &mut |r| {
            records.push(r);
            Ok(())
        });
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        let Ok(Probe::Present { marker: m, .. }) = Win32Scm.probe(&name) else {
            panic!("service vừa tạo phải có");
        };
        assert_eq!(m, Some(marker()));
        assert_eq!(read_parameters(&name).0, p.parameters);
        activate_service(&Win32Scm, &p, &marker()).unwrap();
        // Lần áp thứ hai: xung đột, bản ghi bảo vệ chặn (service còn trỏ vào thư mục cài).
        let mut again_records = Vec::new();
        let again = apply_service(&Win32Scm, &p, &ctx, &env, &mut |r| {
            again_records.push(r);
            Ok(())
        });
        assert_eq!(again.status, ItemStatus::Manual);
        assert!(matches!(
            undo_service(&Win32Scm, &again_records[0]),
            Err(ServiceUndoError::Blocked { .. })
        ));
        undo_service(&Win32Scm, &records[0]).unwrap();
        undo_service(&Win32Scm, &records[0]).unwrap();
        undo_service(&Win32Scm, &again_records[0]).unwrap();
        assert_eq!(Win32Scm.probe(&name), Ok(Probe::Absent));
        fs::remove_dir_all(&dir).unwrap();
    }
}
