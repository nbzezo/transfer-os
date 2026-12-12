//! Service Win32 của app tầng B (P5-2, ADR 0014 mục 2–3).
//!
//! [`ServiceApplier`] (`impl Applier`, `name() == "service"`) đọc `SettingItem.payload` bằng
//! `common::decode` (hỏng → `Failed`, không lộ nội dung), lấy `run_id`, `app_files`,
//! `install_dir`, `phase` từ `ApplyContext`, ghi mỗi [`ServiceRecord`] thành một
//! `JournalAction::Setting { kind: Service, name, undo }` **trước** bước tạo tương ứng, và đổi
//! [`ServiceUndoError::Blocked`] sang `ModelError::UndoBlocked { reason, keep: vec![keep] }`.
//! Lõi đăng ký qua [`ServiceApplier::with_tree_check`] (PR C, ADR 0014 "Chia việc cài đặt").
//! Collector chưa có (P5-1).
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
//! - SCM đi qua trait [`Scm`] (tiêm qua hàm dựng của [`ServiceApplier`]) để test logic bằng bản
//!   giả; bản thật là [`Win32Scm`]. Kiểm ACL cây chương trình (`guard::program_tree_secure`, W0)
//!   cũng tiêm qua hàm dựng; gọi lại cho mỗi mục (chưa cache: cache cho cả app là việc PR C).
//! - Log chỉ mã mục, loại và tên service (ADR 0008): không log đối số, giá trị `Parameters`.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tos_model::name::{eq_name, eq_name_loose};
use tos_model::{
    Applier, ApplyContext, ApplyPhase, Item, ItemData, ItemKind, ItemResult, ItemStatus, Journal,
    JournalAction, JournalEntry, LogicalPath, MAX_SETTING_PAYLOAD, ModelError, PathRoot, RegData,
    RegValue, SettingKind,
};
use windows::Win32::Foundation::{
    ERROR_DEPENDENT_SERVICES_RUNNING, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
    ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, WIN32_ERROR,
};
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

use super::common::{decode, encode, setting_of, to_result, undo_of};
use super::guard::{
    ResolvedArg, Role, RoleError, TreeCheck, build_command_line, check_role, elevated_args_ok,
    elevated_params_ok, is_interpreter, looks_like_path, points_into_command, program_tree_secure,
    split_args,
};
use crate::Ctx;

/// snake_case của `SettingKind::Service` (ADR 0014 mục 1) = `ServiceApplier::name()` = `JournalEntry::owner`.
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
// Payload và undo (ADR 0014 mục 3)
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
///   `guard::build_command_line`.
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
    /// Chữ giữ nguyên (không được trông như đường dẫn, xem `guard::looks_like_path`).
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
    /// cài). [`ServiceApplier::undo`] đổi sang `ModelError::UndoBlocked { reason, keep: vec![keep] }`.
    #[error("{reason}")]
    Blocked { reason: String, keep: PathBuf },
    /// Bản ghi hoàn tác hỏng (không gọi SCM).
    #[error(transparent)]
    Invalid(#[from] ModelError),
}

/// Kết quả áp một service ([`ServiceApplier`] đổi thành `ItemResult`).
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
        return Err(invalid("Tên dịch vụ trong gói không hợp lệ".into()));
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
        let bad = |what: &str| Err(invalid(format!("Dịch vụ {name}: {what} không hợp lệ")));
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
            "Dịch vụ {name}: thư mục cài của ứng dụng không hợp lệ"
        )))
    }
}

impl ServiceUndo {
    pub fn validate(&self) -> Result<(), ModelError> {
        check_service_name(&self.name)?;
        if !self.marker.starts_with("TransferOS:") || !no_control(&self.marker) {
            return Err(invalid(format!(
                "Bản ghi hoàn tác dịch vụ {}: dấu sở hữu không hợp lệ",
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

/// Phần tương đối của `path` bên trong `dir` (so từng thành phần, không phân biệt hoa thường theo
/// bậc **chặt** của `tos_model::name`); `None` nếu không nằm bên trong (kể cả `path == dir`).
pub(crate) fn rel_under(path: &str, dir: &str) -> Option<String> {
    let (p, d) = (components(path)?, components(dir)?);
    let inside = p.len() > d.len() && p.iter().zip(&d).all(|(a, b)| eq_name(a, b));
    inside.then(|| p[d.len()..].join("\\"))
}

/// `path` nằm **bên trong** `dir` (theo ranh giới thư mục, bậc chặt): chỗ "khớp = cấp lòng tin"
/// (thu service của app ở nguồn, thư mục cài nằm trong Program Files ở đích; P6-3).
pub fn is_under(path: &str, dir: &str) -> bool {
    rel_under(path, dir).is_some()
}

/// Như [`is_under`], bậc **lỏng** (`tos_model::name::eq_name_loose`): chỗ "khớp = chặn" (driver
/// trong thư mục cài → chặn chép nguyên khối), để không bỏ sót tên NTFS coi là một.
fn is_under_loose(path: &str, dir: &str) -> bool {
    let (Some(p), Some(d)) = (components(path), components(dir)) else {
        return false;
    };
    p.len() > d.len() && p.iter().zip(&d).all(|(a, b)| eq_name_loose(a, b))
}

fn under_any(path: &str, dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|d| is_under(path, &d.to_string_lossy()))
}

fn under_any_loose(path: &str, dirs: &[PathBuf]) -> bool {
    dirs.iter()
        .any(|d| is_under_loose(path, &d.to_string_lossy()))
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

/// Dạng chuẩn của đường dẫn file cho `app_files`/`install_dir` (ADR 0014 mục 2.2): bỏ `\\?\`,
/// `/` → `\`, **giữ nguyên chữ** (P6-3). Lõi dùng cùng hàm khi điền `app_files`. So bằng
/// `tos_model::name::eq_name`; chuỗi này mở được (đúng đối tượng), không bao giờ hạ chữ rồi mở.
pub fn normalize_file_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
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
/// `guard::split_args`.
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
// Dòng lệnh (ADR 0014 mục 2.1): tách/dựng theo `CommandLineToArgvW` ở `guard.rs` (W0)
// ---------------------------------------------------------------------------------------------

/// Đối số của máy nguồn → token (ADR 0014 mục 2.1): đường dẫn tuyệt đối đổi được sang
/// `LogicalPath` → `Path`; trông như đường dẫn mà không đổi được, hay không tách được (có NUL) →
/// `None` (không thu service); còn lại → `Text`.
pub(crate) fn arg_tokens(
    args: &str,
    source_roots: &[(PathRoot, PathBuf)],
) -> Option<Vec<ArgToken>> {
    split_args(args)?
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

// Phép "trỏ vào thư mục cài" (ADR 0014 mục 2.4): `guard::points_into_command` (W0).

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

/// `CreateServiceW` có tạo được không; `Created` mang handle của **chính** service vừa tạo (các
/// bước sau thao tác qua handle này, không mở lại theo tên).
#[derive(Debug, PartialEq, Eq)]
pub enum CreateOutcome<H> {
    Created(H),
    /// `ERROR_SERVICE_EXISTS` / `ERROR_SERVICE_MARKED_FOR_DELETE`: bên khác có trước.
    AlreadyExists,
}

/// Quyền mở một service theo việc cần làm ([`Scm::open`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvcAccess {
    /// Chỉ đọc ImagePath và dấu (`SERVICE_QUERY_CONFIG`): bản ghi bảo vệ, `Activate` với
    /// `disabled`.
    Read,
    /// Đọc và đổi kiểu khởi động (`SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG`): pha `Activate`.
    Activate,
    /// Đọc, dừng, xóa (`SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE`):
    /// hoàn tác.
    Remove,
}

/// Dấu sở hữu ([`MARKER_VALUE`], `None` = không có) và ImagePath thô của service sau một handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvcState {
    pub marker: Option<String>,
    pub image_path: String,
}

/// Service khi kiểm chỉ đọc ([`probe`]).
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

/// Trạng thái của service sau `DeleteService`, đọc qua chính handle đã xóa.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recheck {
    /// Đã gỡ hẳn (chỉ bản giả trả được: handle còn mở thì SCM chưa gỡ).
    Absent,
    /// `STOPPED`: SCM gỡ hẳn khi handle cuối đóng.
    Stopped,
    /// Trạng thái khác `STOPPED`.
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
///
/// Mọi thao tác ghi (ghi dấu, cấu hình, đổi kiểu khởi động, dừng, xóa) đi qua một handle
/// [`Scm::Svc`] tới **đúng một** service: handle lấy từ [`Scm::create`] (service vừa tạo) hoặc
/// [`Scm::open`] (mở **một lần** rồi đọc dấu bằng [`Scm::inspect`]), không bao giờ mở lại theo tên
/// giữa bước kiểm dấu và bước ghi. Khi còn giữ handle, SCM không gỡ service đó (kể cả khi đã đánh
/// dấu xóa) và `CreateServiceW` cùng tên trả `ERROR_SERVICE_MARKED_FOR_DELETE`, nên tên — và khóa
/// registry `Services\<tên>` chứa dấu, `Parameters` — vẫn thuộc service của handle.
pub trait Scm {
    /// Handle tới một service cụ thể; đóng khi drop.
    type Svc;
    /// `OpenServiceW(name)` thấy service (kể cả khi không đủ quyền đọc hay đã đánh dấu xóa).
    fn exists(&self, name: &str) -> Result<bool, ModelError>;
    /// `CreateServiceW` theo payload với dòng lệnh `command`, **luôn** `SERVICE_DISABLED` (ADR
    /// mục 2.10, xem [`create_flags`]); không khởi động. Trả handle của service vừa tạo.
    fn create(
        &self,
        p: &ServicePayload,
        command: &str,
    ) -> Result<CreateOutcome<Self::Svc>, ModelError>;
    /// Ghi dấu sở hữu [`MARKER_VALUE`] vào khóa của service `svc`.
    fn set_marker(&self, svc: &Self::Svc, marker: &str) -> Result<(), ModelError>;
    /// `ChangeServiceConfig2W` trên `svc`: mô tả, delayed auto-start, SID type, required
    /// privileges.
    fn configure(&self, svc: &Self::Svc, p: &ServicePayload) -> Result<(), ModelError>;
    /// Ghi `Services\<tên>\Parameters` của `svc` (rỗng → không làm gì).
    fn write_parameters(&self, svc: &Self::Svc, values: &[RegValue]) -> Result<(), ModelError>;
    /// Mở theo tên với quyền `access`; không có → `None`.
    fn open(&self, name: &str, access: SvcAccess) -> Result<Option<Self::Svc>, ScmError>;
    /// Đọc ImagePath và dấu sở hữu của `svc`.
    fn inspect(&self, svc: &Self::Svc) -> Result<SvcState, ScmError>;
    /// `ChangeServiceConfigW(dwStartType)` trên `svc` (pha `Activate`); không khởi động.
    fn set_start(&self, svc: &Self::Svc, start: StartType) -> Result<(), ModelError>;
    /// Đang chạy/đang dừng → STOP, chờ `STOPPED` tối đa `timeout`. `true` = đã dừng; `false` =
    /// còn chạy (kể cả khi service phụ thuộc đang chạy).
    fn stop(&self, svc: &Self::Svc, timeout: Duration) -> Result<bool, ScmError>;
    /// `DeleteService(svc)`; đã đánh dấu xóa → `Ok` (bước [`Scm::recheck`] quyết định).
    fn delete(&self, svc: &Self::Svc) -> Result<(), ScmError>;
    /// Trạng thái của `svc` sau `delete` (`QueryServiceStatus` trên chính handle).
    fn recheck(&self, svc: &Self::Svc) -> Result<Recheck, ScmError>;
}

/// Kiểm chỉ đọc theo tên: mở ([`SvcAccess::Read`]) rồi đọc dấu, ImagePath.
pub fn probe<S: Scm + ?Sized>(scm: &S, name: &str) -> Result<Probe, ScmError> {
    match scm.open(name, SvcAccess::Read)? {
        None => Ok(Probe::Absent),
        Some(h) => {
            let SvcState { marker, image_path } = scm.inspect(&h)?;
            Ok(Probe::Present { marker, image_path })
        }
    }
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

/// Handle của [`Win32Scm`]: service (đóng trước) và SCM đã mở nó, kèm tên đã dùng.
pub struct Win32Svc {
    h: ScHandle,
    _scm: ScHandle,
    name: String,
}

impl fmt::Debug for Win32Svc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Win32Svc")
            .field("name", &self.name)
            .finish()
    }
}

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
        if under_any_loose(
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
    type Svc = Win32Svc;

    fn exists(&self, name: &str) -> Result<bool, ModelError> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        match open_service(&scm, name, SERVICE_QUERY_STATUS) {
            Ok(_) => Ok(true),
            Err(e) if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(false),
            // Có service nhưng không mở được (quyền, đang đánh dấu xóa...): coi như đã có.
            Err(_) => Ok(true),
        }
    }

    fn create(
        &self,
        p: &ServicePayload,
        command: &str,
    ) -> Result<CreateOutcome<Win32Svc>, ModelError> {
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
                SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS,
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
            Ok(h) => Ok(CreateOutcome::Created(Win32Svc {
                h: ScHandle(h),
                _scm: scm,
                name: p.name.clone(),
            })),
            Err(e)
                if is_err(&e, ERROR_SERVICE_EXISTS)
                    || is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) =>
            {
                Ok(CreateOutcome::AlreadyExists)
            }
            Err(e) => Err(api_err(e, format!("tạo service {}", p.name))),
        }
    }

    fn set_marker(&self, svc: &Win32Svc, marker: &str) -> Result<(), ModelError> {
        // Khóa theo tên vẫn là của `svc`: còn giữ handle thì tên không đổi chủ (xem [`Scm`]).
        let name = &svc.name;
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(service_key(name), KEY_SET_VALUE)
            .ctx(format!("mở khóa registry của service {name}"))?;
        key.set_value(MARKER_VALUE, &marker)
            .ctx(format!("ghi dấu sở hữu của service {name}"))?;
        Ok(())
    }

    fn configure(&self, svc: &Win32Svc, p: &ServicePayload) -> Result<(), ModelError> {
        let h = &svc.h;
        if let Some(d) = &p.description {
            let mut w = wide_nul(d);
            let info = SERVICE_DESCRIPTIONW {
                lpDescription: PWSTR(w.as_mut_ptr()),
            };
            change_config2(h, SERVICE_CONFIG_DESCRIPTION, &info, &p.name)?;
        }
        if p.start == StartType::AutoDelayed {
            let info = SERVICE_DELAYED_AUTO_START_INFO {
                fDelayedAutostart: true.into(),
            };
            change_config2(h, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &info, &p.name)?;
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
            change_config2(h, SERVICE_CONFIG_SERVICE_SID_INFO, &info, &p.name)?;
        }
        if let Some(mut w) = multi_sz_buf(&p.required_privileges) {
            let info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
                pmszRequiredPrivileges: PWSTR(w.as_mut_ptr()),
            };
            change_config2(h, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &info, &p.name)?;
        }
        Ok(())
    }

    fn write_parameters(&self, svc: &Win32Svc, values: &[RegValue]) -> Result<(), ModelError> {
        let name = &svc.name;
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

    fn set_start(&self, svc: &Win32Svc, start: StartType) -> Result<(), ModelError> {
        let Some(start) = start_flag(start) else {
            return Ok(());
        };
        let (h, name) = (&svc.h, &svc.name);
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

    fn open(&self, name: &str, access: SvcAccess) -> Result<Option<Win32Svc>, ScmError> {
        let scm = connect()?;
        let mask = match access {
            SvcAccess::Read => SERVICE_QUERY_CONFIG,
            SvcAccess::Activate => SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG,
            SvcAccess::Remove => {
                SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE_ACCESS
            }
        };
        match open_service(&scm, name, mask) {
            Ok(h) => Ok(Some(Win32Svc {
                h,
                _scm: scm,
                name: name.to_string(),
            })),
            Err(e) if is_err(&e, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
            Err(e) => Err(ScmError::win("mở được", &e)),
        }
    }

    fn inspect(&self, svc: &Win32Svc) -> Result<SvcState, ScmError> {
        let image_path = query_config(&svc.h)
            .map_err(|e| ScmError::win("đọc được cấu hình của", &e))?
            .binary_path;
        // Khóa theo tên vẫn là của `svc` khi còn giữ handle (xem [`Scm`]).
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(service_key(&svc.name), KEY_READ)
            .map_err(|e| ScmError::io("đọc được dấu sở hữu của", &e))?;
        let marker = match key.get_value::<String, _>(MARKER_VALUE) {
            Ok(m) => Some(m),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(ScmError::io("đọc được dấu sở hữu của", &e)),
        };
        Ok(SvcState { marker, image_path })
    }

    fn stop(&self, svc: &Win32Svc, timeout: Duration) -> Result<bool, ScmError> {
        let h = &svc.h;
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

    fn delete(&self, svc: &Win32Svc) -> Result<(), ScmError> {
        // SAFETY: live handle opened with DELETE access. SCM gỡ hẳn khi handle cuối đóng (drop
        // `svc` sau `recheck`).
        match unsafe { DeleteService(svc.h.0) } {
            Ok(()) => Ok(()),
            Err(e) if is_err(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => Ok(()),
            Err(e) => Err(ScmError::win("xóa được", &e)),
        }
    }

    fn recheck(&self, svc: &Win32Svc) -> Result<Recheck, ScmError> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: live handle with SERVICE_QUERY_STATUS; `status` is a local out-pointer.
        unsafe { QueryServiceStatus(svc.h.0, &mut status) }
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

/// Đầu vào của lần áp ngoài payload; [`ServiceApplier`] dựng từ `ApplyContext` (`app_files`,
/// `run_id`, `install_dir`) và hàm kiểm ACL đã tiêm.
#[derive(Clone, Copy)]
pub struct ServiceEnv<'a> {
    /// Đường dẫn thật đã chuẩn hóa ([`normalize_file_path`]) của các file thuộc app đang áp mà lần
    /// chạy này đã ghi xong (`ApplyContext::app_files`, ADR 0014 mục 2.2).
    pub app_files: &'a BTreeSet<String>,
    /// `ApplyContext::run_id`; dấu sở hữu = `TransferOS:<run_id>`.
    pub run_id: &'a str,
    /// Thư mục cài đích của app (`ApplyContext::install_dir`), tuyệt đối; so sau
    /// [`normalize_file_path`].
    pub install_dir: &'a str,
    /// Kiểm ACL cây chương trình và tổ tiên (ADR 0014 mục 2.2a), gọi một lần cho mỗi mục, sau mọi
    /// kiểm khác. Không đạt hoặc lỗi khi kiểm → `Manual`.
    pub tree: &'a TreeCheck,
}

impl fmt::Debug for ServiceEnv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceEnv")
            .field("app_files", &self.app_files.len())
            .field("run_id", &self.run_id)
            .finish_non_exhaustive()
    }
}

/// Lỗi `Failed` của mục 2.2: `what` là câu nói nguyên nhân (đã có tên service).
fn not_created(what: String) -> ModelError {
    invalid(format!("{what}, nên Transfer OS không tạo dịch vụ này."))
}

/// Câu `Failed` cho lỗi kiểm vai trò của `guard::check_role` (mục 2.2), theo biến thể.
fn role_failed(name: &str, what: &str, e: RoleError) -> ModelError {
    let why = match e {
        RoleError::NotCopied => "chưa được chép sang máy mới (hoặc không có trên máy mới)",
        RoleError::OutsideInstall => "nằm ngoài thư mục cài của ứng dụng",
        RoleError::Reparse => "đi qua liên kết (junction/symlink)",
        RoleError::NotPe | RoleError::BadHeader => "không phải tệp chương trình Windows hợp lệ",
        RoleError::MultiLink => "có nhiều liên kết cứng (có thể bị thay qua tên khác)",
        RoleError::Io => "không đọc được",
    };
    not_created(format!("{what} của dịch vụ {name} {why}"))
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

/// Bước 1 của ADR 0014 mục 3: giải `exe`, `args` theo mục 2.1, 2.2 bằng `guard::check_role`
/// (exe: `Role::Code` — trong `app_files`, dưới thư mục cài, PE, một liên kết cứng; token `path`:
/// `Role::ArgPath`; không đạt → `Err` = `Failed`) rồi 2.2a cho mọi service (thư mục cài dưới
/// `ProgramFiles*`, không phải trình thông dịch, `guard::elevated_args_ok`,
/// `guard::elevated_params_ok`, sau cùng ACL cây chương trình; không đạt → `Ok(Err(Manual))`),
/// dựng dòng lệnh.
fn prepare(
    p: &ServicePayload,
    ctx: &ApplyContext,
    env: &ServiceEnv<'_>,
    install_dir: &str,
) -> Result<Result<String, ServiceApplyOutcome>, ModelError> {
    let name = &p.name;
    let exe = ctx.resolve(&p.exe)?;
    check_role(&exe, Role::Code, env.app_files, install_dir)
        .map_err(|e| role_failed(name, "Tệp chương trình", e))?;
    let mut reals = Vec::new();
    for a in &p.args {
        if let ArgToken::Path { path } = a {
            let real = ctx.resolve(path)?;
            check_role(&real, Role::ArgPath, env.app_files, install_dir)
                .map_err(|e| role_failed(name, "Một tệp hoặc thư mục trong dòng lệnh", e))?;
            reals.push(real);
        }
    }
    let mut real = reals.iter();
    let resolved: Vec<ResolvedArg<'_>> = p
        .args
        .iter()
        .filter_map(|a| match a {
            ArgToken::Text { value } => Some(ResolvedArg::Text(value)),
            ArgToken::Path { .. } => real.next().map(|r| ResolvedArg::Path(r)),
        })
        .collect();
    let tokens: Vec<String> = resolved
        .iter()
        .map(|a| match a {
            ResolvedArg::Text(t) => (*t).to_string(),
            ResolvedArg::Path(r) => r.to_string_lossy().into_owned(),
        })
        .collect();
    let args_inside = elevated_args_ok(&resolved, install_dir).is_ok();
    // Giá trị chuỗi của `Parameters` (ADR 0014 mục 2.2a gạch 5).
    let strings: Vec<&str> = p
        .parameters
        .iter()
        .flat_map(|v| match &v.data {
            RegData::Sz(s) | RegData::ExpandSz(s) => vec![s.as_str()],
            RegData::MultiSz(list) => list.iter().map(String::as_str).collect(),
            _ => Vec::new(),
        })
        .collect();
    let params_inside = elevated_params_ok(&strings, install_dir).is_ok();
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
    } else if !params_inside {
        Some(
            "cấu hình của dịch vụ (khóa Parameters) trỏ ra ngoài thư mục cài của ứng dụng"
                .to_string(),
        )
    } else if !(env.tree)(Path::new(install_dir)).is_ok_and(|v| v.secure) {
        // Lỗi khi kiểm cũng tính là không đạt (ADR 0014 mục 2.2a).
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
/// Thứ tự: kiểm payload → giải và kiểm `exe`, `args` (mục 2.1, 2.2 qua `guard::check_role`: exe
/// `Role::Code` — thuộc `env.app_files`, dưới `env.install_dir`, PE, một liên kết cứng, mở từng
/// cấp không qua liên kết; token `path` `Role::ArgPath` — không đạt → `Failed`; mục 2.2a: thư mục
/// cài dưới `ProgramFiles`/`ProgramFilesX86`, exe không phải trình thông dịch, đối số và giá trị
/// chuỗi trông như đường dẫn của `Parameters` trong thư mục cài, sau cùng `env.tree` (ACL cây
/// chương trình) — không đạt → `Manual`) →
/// tài khoản `user` → `Manual` → đã có service cùng tên → **xung đột** (`Manual`, ghi
/// [`ServiceGuard`]) → `record(ServiceUndo)` (journal **trước**) → `CreateServiceW` luôn
/// `SERVICE_DISABLED` (`ERROR_SERVICE_EXISTS`/`MARKED_FOR_DELETE` → xung đột, ghi
/// [`ServiceGuard`]) → `set_marker` → `configure` → `write_parameters`, cả ba trên handle mà
/// `CreateServiceW` trả về (không mở lại theo tên). Không khởi động service;
/// kiểu khởi động thật đặt ở [`activate_service`].
pub fn apply_service<S: Scm + ?Sized>(
    scm: &S,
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

fn apply_inner<S: Scm + ?Sized>(
    scm: &S,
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
    // Ghi dấu, cấu hình, `Parameters` qua handle của chính service vừa tạo (không mở lại theo
    // tên); handle đóng khi ra khỏi hàm.
    let svc = match scm.create(p, &command)? {
        CreateOutcome::Created(svc) => svc,
        CreateOutcome::AlreadyExists => return conflict(name, install_dir, record),
    };
    scm.set_marker(&svc, &marker)?;
    scm.configure(&svc, p)?;
    scm.write_parameters(&svc, &p.parameters)?;
    drop(svc);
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

/// Pha `Activate` (ADR 0014 mục 2.10, 3): mở service **một lần**, đọc dấu qua handle đó; còn mang
/// đúng `marker` → `ChangeServiceConfigW` trên **cùng handle** đặt kiểu khởi động của payload (bỏ
/// qua khi `disabled`); dấu mất/khác, không còn service hay lỗi khi kiểm → `Err` (lõi đổi mục
/// thành `Failed` "đã tạo nhưng chưa bật được"). Không khởi động service; không ghi journal.
pub fn activate_service<S: Scm + ?Sized>(
    scm: &S,
    p: &ServicePayload,
    marker: &str,
) -> Result<(), ModelError> {
    p.validate()?;
    let name = &p.name;
    let access = if start_flag(p.start).is_some() {
        SvcAccess::Activate
    } else {
        SvcAccess::Read
    };
    let check_err = |e: ScmError| {
        invalid(format!(
            "Đã tạo dịch vụ {name} nhưng chưa bật được: không {} dịch vụ này (mã lỗi 0x{:08X}).",
            e.action, e.code
        ))
    };
    let changed = || {
        invalid(format!(
            "Dịch vụ {name} đã được tạo nhưng chưa bật được, vì có vẻ dịch vụ đã bị thay đổi sau \
             khi tạo."
        ))
    };
    let svc = scm
        .open(name, access)
        .map_err(check_err)?
        .ok_or_else(changed)?;
    if scm.inspect(&svc).map_err(check_err)?.marker.as_deref() != Some(marker) {
        return Err(changed());
    }
    if start_flag(p.start).is_some() {
        scm.set_start(&svc, p.start).map_err(|e| {
            invalid(format!(
                "Đã tạo dịch vụ {name} nhưng chưa bật được: {e}. Hãy bật dịch vụ bằng tay."
            ))
        })?;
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
/// [`ServiceUndo`]: mở **một lần** ([`SvcAccess::Remove`]); không còn → `Ok`; dấu mất/khác mà
/// ImagePath không trỏ vào thư mục cài → `Ok`, `tracing::warn!`; dấu mất/khác mà trỏ vào (kể cả mất
/// điện giữa `CreateServiceW` và ghi dấu) → "không chứng minh được sở hữu"; dấu khớp → dừng (chờ tối
/// đa [`STOP_TIMEOUT`]), còn chạy → "còn chạy"; đã dừng → `DeleteService`, đọc trạng thái:
/// `STOPPED` → `Ok`, khác → "còn chạy". Đọc dấu, dừng, xóa, kiểm lại đều trên cùng handle, nên
/// service cùng tên do bên khác tạo sau đó không bị đụng (xem [`Scm`]). Không mở được với quyền
/// xóa → mở chỉ đọc để quyết định: dấu khớp → "lỗi khi kiểm/gỡ", khác → như trên.
///
/// [`ServiceGuard`]: không bao giờ xóa gì; không còn hoặc không trỏ vào thư mục cài → `Ok`; còn trỏ
/// vào → "không chứng minh được sở hữu".
pub fn undo_service<S: Scm + ?Sized>(
    scm: &S,
    record: &ServiceRecord,
) -> Result<(), ServiceUndoError> {
    match record {
        ServiceRecord::Owned(u) => undo_owned(scm, u),
        ServiceRecord::Guard(g) => undo_guard(scm, g),
    }
}

fn undo_guard<S: Scm + ?Sized>(scm: &S, g: &ServiceGuard) -> Result<(), ServiceUndoError> {
    g.validate()?;
    let (name, dir) = (&g.guard, &g.install_dir);
    match probe(scm, name) {
        Ok(Probe::Absent) => Ok(()),
        Ok(Probe::Present { image_path, .. }) if !points_into_command(&image_path, dir) => Ok(()),
        Ok(Probe::Present { .. }) => Err(not_owned(name, dir)),
        Err(e) => Err(check_failed(name, e, dir)),
    }
}

/// Dấu mất/khác: trỏ vào thư mục cài → "không chứng minh được sở hữu"; không → để yên, `Ok`.
fn foreign(state: &SvcState, name: &str, dir: &str) -> Result<(), ServiceUndoError> {
    if points_into_command(&state.image_path, dir) {
        return Err(not_owned(name, dir));
    }
    tracing::warn!(service = %name, "service not created by this transfer, left untouched");
    Ok(())
}

fn undo_owned<S: Scm + ?Sized>(scm: &S, u: &ServiceUndo) -> Result<(), ServiceUndoError> {
    u.validate()?;
    let (name, dir) = (&u.name, &u.install_dir);
    let fail = |e| check_failed(name, e, dir);
    // Mở một lần; đọc dấu, dừng, xóa, kiểm lại đều trên handle này (không mở lại theo tên).
    let svc = match scm.open(name, SvcAccess::Remove) {
        Ok(Some(svc)) => svc,
        Ok(None) => return Ok(()),
        // Không mở được để gỡ (ví dụ service của bên khác chặn quyền xóa): chỉ đọc để quyết định,
        // không bao giờ ghi qua handle này.
        Err(e) => {
            let Some(r) = scm.open(name, SvcAccess::Read).map_err(fail)? else {
                return Ok(());
            };
            let state = scm.inspect(&r).map_err(fail)?;
            if state.marker.as_deref() == Some(u.marker.as_str()) {
                return Err(fail(e));
            }
            return foreign(&state, name, dir);
        }
    };
    let state = scm.inspect(&svc).map_err(fail)?;
    if state.marker.as_deref() != Some(u.marker.as_str()) {
        return foreign(&state, name, dir);
    }
    if !scm.stop(&svc, STOP_TIMEOUT).map_err(fail)? {
        return Err(still_running(name, dir));
    }
    scm.delete(&svc).map_err(fail)?;
    let recheck = scm.recheck(&svc).map_err(fail)?;
    // Đóng handle: SCM gỡ hẳn service đã đánh dấu xóa khi handle cuối đóng.
    drop(svc);
    match recheck {
        Recheck::Absent | Recheck::Stopped => {
            tracing::info!(service = %name, "service removed");
            Ok(())
        }
        Recheck::NotStopped => Err(still_running(name, dir)),
    }
}

// ---------------------------------------------------------------------------------------------
// Applier
// ---------------------------------------------------------------------------------------------

/// `Applier` của `SettingKind::Service` (ADR 0014 mục 2.10, 3). Lõi đăng ký bằng
/// [`ServiceApplier::with_tree_check`] (PR C).
///
/// - Pha `Create`: [`apply_service`] với `run_id`, `app_files`, `install_dir` của `ApplyContext`;
///   mỗi [`ServiceRecord`] thành `JournalEntry { owner: "service", user: None, action:
///   JournalAction::Setting { kind: Service, name, undo } }` ghi **trước** bước tạo; `record` lỗi →
///   dừng, `Failed`.
/// - Pha `Activate`: [`activate_service`] (chỉ service còn mang dấu của lần chạy; không ghi
///   journal); lỗi → `Failed` "đã tạo nhưng chưa bật được".
/// - `undo`: [`undo_service`]; `Blocked` → `ModelError::UndoBlocked { reason, keep: vec![keep] }`,
///   bản ghi hỏng → `ModelError` thường (không gọi SCM).
pub struct ServiceApplier<S: Scm = Win32Scm> {
    scm: S,
    tree: Box<TreeCheck>,
}

impl ServiceApplier {
    /// SCM thật, kiểm ACL thật (`guard::program_tree_secure`).
    pub fn new() -> Self {
        Self::with_scm(Win32Scm)
    }

    /// SCM thật, kiểm ACL cây chương trình do lõi tiêm (bản cache theo app trong một lần áp, PR C).
    pub fn with_tree_check(tree: Box<TreeCheck>) -> Self {
        Self::with_parts(Win32Scm, tree)
    }
}

impl Default for ServiceApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Scm> ServiceApplier<S> {
    /// SCM tiêm vào (bản giả trong test), kiểm ACL thật.
    pub fn with_scm(scm: S) -> Self {
        Self::with_parts(scm, Box::new(program_tree_secure))
    }

    /// SCM và hàm kiểm ACL cây chương trình tiêm vào.
    pub fn with_parts(scm: S, tree: Box<TreeCheck>) -> Self {
        Self { scm, tree }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Service)?;
        let p: ServicePayload = decode(&s.payload, "dịch vụ của gói")?;
        if p.name != s.name {
            return Err(invalid(format!(
                "Dịch vụ {}: tên trong gói không khớp dữ liệu, nên Transfer OS không tạo dịch vụ này.",
                s.name
            )));
        }
        let o = match ctx.phase {
            ApplyPhase::Create => {
                let install_dir = ctx.install_dir.as_deref().ok_or_else(|| {
                    invalid(format!(
                        "Dịch vụ {}: chưa biết thư mục cài của ứng dụng trên máy mới, nên \
                         Transfer OS không tạo dịch vụ này.",
                        s.name
                    ))
                })?;
                let env = ServiceEnv {
                    app_files: &ctx.app_files,
                    run_id: &ctx.run_id,
                    install_dir,
                    tree: self.tree.as_ref(),
                };
                apply_service(&self.scm, &p, ctx, &env, &mut |r| {
                    journal.record(JournalEntry {
                        owner: NAME.into(),
                        user: None,
                        action: JournalAction::Setting {
                            kind: SettingKind::Service,
                            name: s.name.clone(),
                            undo: encode(&r)?,
                        },
                    })
                })
            }
            ApplyPhase::Activate => {
                activate_service(&self.scm, &p, &marker_for(&ctx.run_id)?)?;
                let message = match p.start {
                    StartType::Disabled => {
                        format!("Dịch vụ {} giữ trạng thái tắt như trên máy cũ.", s.name)
                    }
                    _ => format!(
                        "Đã bật dịch vụ {}; dịch vụ sẽ tự chạy khi bạn khởi động lại máy hoặc mở \
                         ứng dụng.",
                        s.name
                    ),
                };
                outcome(ItemStatus::Done, message)
            }
        };
        Ok((o.status, o.message))
    }
}

impl<S: Scm> Applier for ServiceApplier<S> {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Service)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let r = to_result(item, self.apply_inner(item, ctx, journal));
        let name = match &item.kind {
            ItemKind::Setting(s) => s.name.as_str(),
            _ => "",
        };
        tracing::info!(
            item = item.id.0,
            kind = NAME,
            name = %name,
            phase = ?ctx.phase,
            status = ?r.status,
            "service item applied"
        );
        r
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Service)?;
        let record: ServiceRecord = decode(undo, "hoàn tác dịch vụ")?;
        undo_service(&self.scm, &record).map_err(|e| match e {
            ServiceUndoError::Blocked { reason, keep } => ModelError::UndoBlocked {
                reason,
                keep: vec![keep],
            },
            ServiceUndoError::Invalid(e) => e,
        })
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
    use crate::settings::guard::{AclRule, AclVerdict, minimal_pe, split_command_line};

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

    // Tách/dựng dòng lệnh: test ở `guard.rs` (W0).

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
            r"C:\Program Files\Acme\A.EXE"
        );
        // Bậc chặt (cấp lòng tin) và bậc lỏng (chặn driver): Kelvin `\u{212A}` khác `K` theo NTFS.
        let kelvin = "C:\\\u{212A}app\\x.sys";
        assert!(!is_under(kelvin, r"C:\Kapp"));
        assert!(is_under_loose(kelvin, r"C:\Kapp"));
        assert!(under_any_loose(kelvin, &[PathBuf::from(r"C:\kapp")]));
        assert!(!under_any(kelvin, &[PathBuf::from(r"C:\kapp")]));
    }

    // "Trỏ vào thư mục cài": test ở `guard.rs` (W0).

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
        /// Định danh riêng của đối tượng: service khác cùng tên có id khác.
        id: u64,
        marker: Option<String>,
        image_path: String,
        start: StartType,
    }

    /// Handle giả: tên và id của đúng đối tượng đã mở/tạo.
    #[derive(Debug)]
    struct FakeHandle {
        name: String,
        id: u64,
    }

    /// SCM giả: tên (chữ thường) → service; ghi lại thứ tự gọi.
    struct FakeScm {
        services: RefCell<BTreeMap<String, FakeSvc>>,
        next_id: std::cell::Cell<u64>,
        commands: RefCell<Vec<String>>,
        log: RefCell<Vec<String>>,
        fail_create: bool,
        /// Mất điện giả sau `CreateServiceW`, trước khi ghi dấu.
        fail_marker: bool,
        /// Bên khác tạo service cùng tên (ImagePath này) giữa `exists` và `create`.
        race: Option<String>,
        stops: bool,
        /// Lỗi API giả ở bước (`probe` = mở/đọc dấu, `open_remove` = mở với quyền xóa, `stop`,
        /// `delete`, `recheck`).
        fault: Option<&'static str>,
        /// Sau `delete`, `recheck` thấy service còn (ví dụ còn handle mở).
        linger: Option<Recheck>,
        /// Ngay sau bước này (`create`, `inspect`, `stop`), đối tượng bị xóa và bên khác tạo
        /// service cùng tên với ImagePath này (id mới, không dấu). Trên SCM thật điều này không
        /// xảy ra khi còn giữ handle; bản giả mô phỏng để chứng minh không thao tác lại theo tên.
        swap_after: Option<(&'static str, String)>,
    }

    const ACCESS_DENIED: u32 = 0x8007_0005;
    /// HRESULT của `ERROR_SERVICE_MARKED_FOR_DELETE`: thao tác trên handle của đối tượng đã bị
    /// thay.
    const STALE: u32 = 0x8007_0430;

    impl FakeScm {
        fn new() -> Self {
            let f = Self {
                services: RefCell::default(),
                next_id: std::cell::Cell::new(1),
                commands: RefCell::default(),
                log: RefCell::default(),
                fail_create: false,
                fail_marker: false,
                race: None,
                stops: true,
                fault: None,
                linger: None,
                swap_after: None,
            };
            f.add(
                "Tcpip",
                None,
                r"%SystemRoot%\System32\svchost.exe -k netsvcs",
            );
            f
        }

        /// Tạo (hoặc thay) service `name` bằng đối tượng mới; trả id.
        fn add(&self, name: &str, marker: Option<&str>, image_path: &str) -> u64 {
            let id = self.next_id.get();
            self.next_id.set(id + 1);
            self.services.borrow_mut().insert(
                name.to_lowercase(),
                FakeSvc {
                    id,
                    marker: marker.map(str::to_string),
                    image_path: image_path.into(),
                    start: StartType::Demand,
                },
            );
            id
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

        /// `h` còn trỏ tới đúng đối tượng đang mang tên đó không.
        fn live(&self, h: &FakeHandle) -> Result<(), ScmError> {
            match self.get(&h.name) {
                Some(s) if s.id == h.id => Ok(()),
                _ => Err(ScmError {
                    action: "thao tác được trên",
                    code: STALE,
                }),
            }
        }

        fn live_model(&self, h: &FakeHandle) -> Result<(), ModelError> {
            self.live(h)
                .map_err(|_| ModelError::Other("handle của service đã bị thay".into()))
        }

        /// Đối tượng của `h` (đúng id) để sửa; không bao giờ đụng đối tượng khác cùng tên.
        fn with_obj(&self, h: &FakeHandle, f: impl FnOnce(&mut FakeSvc)) {
            let mut s = self.services.borrow_mut();
            let o = s.get_mut(&h.name.to_lowercase()).unwrap();
            assert_eq!(o.id, h.id, "bản giả: sửa nhầm đối tượng khác cùng tên");
            f(o);
        }

        fn swap_if(&self, step: &'static str, name: &str) {
            if let Some((s, image)) = &self.swap_after
                && *s == step
            {
                self.add(name, None, image);
            }
        }
    }

    impl Scm for FakeScm {
        type Svc = FakeHandle;

        fn exists(&self, name: &str) -> Result<bool, ModelError> {
            Ok(self.get(name).is_some())
        }
        fn create(
            &self,
            p: &ServicePayload,
            command: &str,
        ) -> Result<CreateOutcome<FakeHandle>, ModelError> {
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
            let id = self.add(&p.name, None, command);
            let h = FakeHandle {
                name: p.name.clone(),
                id,
            };
            self.with_obj(&h, |o| o.start = StartType::Disabled);
            self.swap_if("create", &p.name);
            Ok(CreateOutcome::Created(h))
        }
        fn set_marker(&self, h: &FakeHandle, marker: &str) -> Result<(), ModelError> {
            self.push(format!("marker {}", h.name));
            if self.fail_marker {
                return Err(ModelError::Other("giả mất điện".into()));
            }
            self.live_model(h)?;
            self.with_obj(h, |o| o.marker = Some(marker.into()));
            Ok(())
        }
        fn configure(&self, h: &FakeHandle, p: &ServicePayload) -> Result<(), ModelError> {
            self.push(format!("configure {}", p.name));
            self.live_model(h)
        }
        fn write_parameters(&self, h: &FakeHandle, values: &[RegValue]) -> Result<(), ModelError> {
            self.push(format!("parameters {} {}", h.name, values.len()));
            self.live_model(h)
        }
        fn open(&self, name: &str, access: SvcAccess) -> Result<Option<FakeHandle>, ScmError> {
            self.fault("probe")?;
            if access == SvcAccess::Remove {
                self.fault("open_remove")?;
            }
            Ok(self.get(name).map(|s| FakeHandle {
                name: name.to_string(),
                id: s.id,
            }))
        }
        fn inspect(&self, h: &FakeHandle) -> Result<SvcState, ScmError> {
            self.live(h)?;
            let s = self.get(&h.name).unwrap();
            self.swap_if("inspect", &h.name);
            Ok(SvcState {
                marker: s.marker,
                image_path: s.image_path,
            })
        }
        fn set_start(&self, h: &FakeHandle, start: StartType) -> Result<(), ModelError> {
            self.push(format!("set_start {} {start:?}", h.name));
            self.live_model(h)?;
            self.with_obj(h, |o| o.start = start);
            Ok(())
        }
        fn stop(&self, h: &FakeHandle, _: Duration) -> Result<bool, ScmError> {
            self.push(format!("stop {}", h.name));
            self.fault("stop")?;
            self.live(h)?;
            self.swap_if("stop", &h.name);
            Ok(self.stops)
        }
        fn delete(&self, h: &FakeHandle) -> Result<(), ScmError> {
            self.push(format!("delete {}", h.name));
            self.fault("delete")?;
            self.live(h)?;
            if self.linger.is_none() {
                self.services.borrow_mut().remove(&h.name.to_lowercase());
            }
            Ok(())
        }
        fn recheck(&self, h: &FakeHandle) -> Result<Recheck, ScmError> {
            self.push(format!("recheck {}", h.name));
            self.fault("recheck")?;
            Ok(match (self.linger, self.live(h)) {
                (Some(r), _) => r,
                (None, Err(_)) => Recheck::Absent,
                (None, Ok(())) => Recheck::NotStopped,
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
        let tmp = crate::settings::guard::normal_temp_dir("tos-service");
        let (pf, pd) = (tmp.0.join("PF"), tmp.0.join("PD"));
        let mut files = BTreeSet::new();
        for root in [&pf, &pd] {
            fs::create_dir_all(root.join("Acme")).unwrap();
            let exe = root.join(r"Acme\AcmeSvc.exe");
            fs::write(&exe, minimal_pe()).unwrap();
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
            fs::write(&path, minimal_pe()).unwrap();
            self.files.insert(normalize_file_path(&path));
            path
        }
    }

    const RUN: &str = "0123abcd";

    fn marker() -> String {
        format!("TransferOS:{RUN}")
    }

    fn secure_tree(_: &Path) -> crate::Result<AclVerdict> {
        Ok(AclVerdict {
            secure: true,
            rule: AclRule::Pass,
        })
    }

    fn insecure_tree(_: &Path) -> crate::Result<AclVerdict> {
        Ok(AclVerdict {
            secure: false,
            rule: AclRule::WriteAce,
        })
    }

    /// Môi trường áp chuẩn: exe của app đã chép, cây chương trình an toàn.
    fn env(t: &Target) -> ServiceEnv<'_> {
        ServiceEnv {
            app_files: &t.files,
            run_id: RUN,
            install_dir: &t.install_dir,
            tree: &secure_tree,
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

    /// Lỗi P6-3 (`apply_inner` từng `to_lowercase` thư mục cài rồi **mở** chuỗi đó): hàm kiểm ACL
    /// nhận đúng `…\Acme` như `ApplyContext::install_dir` (không phải `…\acme`, có thể là thư mục
    /// khác trên NTFS, như `\u{212A}app` và `kapp`), và bản ghi hoàn tác giữ nguyên chữ.
    #[test]
    fn install_dir_keeps_case_for_acl_check_and_journal() {
        let t = target();
        assert!(t.install_dir.ends_with(r"\Acme"));
        thread_local! {
            static SEEN: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        }
        fn tree(d: &Path) -> crate::Result<AclVerdict> {
            SEEN.with(|s| s.borrow_mut().push(d.to_path_buf()));
            secure_tree(d)
        }
        let env = ServiceEnv {
            tree: &tree,
            ..env(&t)
        };
        let scm = FakeScm::new();
        let (o, records) = run_env(&scm, &sample(), &t, &env);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        assert_eq!(
            SEEN.with(|s| s.borrow().clone()),
            [PathBuf::from(&t.install_dir)]
        );
        assert_eq!(records, [owned(&t)]);
        let ServiceRecord::Owned(u) = &records[0] else {
            unreachable!()
        };
        assert!(u.install_dir.ends_with(r"\Acme"), "{}", u.install_dir);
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
        // Exe ngoài app_files (exe có sẵn của app khác / file hệ thống): Failed. `check_role` (W0)
        // xét thư mục cài trước `app_files`, nên exe ngoài cả hai báo "ngoài thư mục cài".
        let other = t.add_file(r"Other\Other.exe");
        t.files.remove(&normalize_file_path(&other));
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Other\Other.exe").unwrap();
        let (o, records) = run(&scm, &p, &t);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("ngoài thư mục cài"), "{}", o.message);
        assert!(records.is_empty() && scm.calls().is_empty());
        // Exe trong thư mục cài, có trên đĩa, nhưng không thuộc app_files: "chưa được chép".
        let stray = t.add_file(r"Acme\Stray.exe");
        t.files.remove(&normalize_file_path(&stray));
        let mut stray_p = sample();
        stray_p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Acme\Stray.exe").unwrap();
        let (o, records) = run(&scm, &stray_p, &t);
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
            tree: &insecure_tree,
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

    // ---- `ServiceApplier` (W1): đường áp qua `Applier`, SCM giả ----

    /// Journal giả: lưu bản ghi; `fail_at = Some(k)` → lần `record` thứ k lỗi; `log` (nếu có) nhận
    /// dòng "journal <tên>" để thấy thứ tự với các lời gọi SCM.
    #[derive(Default)]
    struct StepJournal<'a> {
        entries: Vec<JournalEntry>,
        fail_at: Option<usize>,
        calls: usize,
        log: Option<&'a RefCell<Vec<String>>>,
    }

    impl Journal for StepJournal<'_> {
        fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
            self.calls += 1;
            if self.fail_at == Some(self.calls) {
                return Err(ModelError::Other("journal giả lỗi ghi".into()));
            }
            if let (Some(log), JournalAction::Setting { name, .. }) = (self.log, &entry.action) {
                log.borrow_mut().push(format!("journal {name}"));
            }
            self.entries.push(entry);
            Ok(())
        }

        fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
            Err(ModelError::Other("không dùng".into()))
        }
    }

    fn svc_item(p: &ServicePayload) -> Item {
        Item {
            id: tos_model::ItemId(7),
            group: "Acme".into(),
            context: tos_model::RunContext::Admin,
            owner: None,
            kind: ItemKind::Setting(tos_model::SettingItem {
                kind: SettingKind::Service,
                name: p.name.clone(),
                payload: serde_json::to_value(p).unwrap(),
                streams: vec![],
            }),
        }
    }

    /// `ApplyContext` của lần áp app: gốc của `t`, `app_files`, `run_id`, `install_dir`, pha.
    fn app_ctx(t: &Target, phase: ApplyPhase) -> ApplyContext {
        ApplyContext {
            app_files: t.files.clone(),
            run_id: RUN.into(),
            install_dir: Some(t.install_dir.clone()),
            phase,
            ..t.ctx.clone()
        }
    }

    fn applier(scm: FakeScm) -> ServiceApplier<FakeScm> {
        ServiceApplier::with_parts(scm, Box::new(secure_tree))
    }

    /// `ModelError::UndoBlocked` giữ đúng thư mục cài (khớp biến thể, không so chuỗi).
    fn assert_undo_blocked(r: Result<(), ModelError>, t: &Target) {
        match r {
            Err(ModelError::UndoBlocked { keep, .. }) => {
                assert_eq!(keep, vec![PathBuf::from(&t.install_dir)]);
            }
            other => panic!("cần UndoBlocked, có {other:?}"),
        }
    }

    #[test]
    fn applier_creates_disabled_then_activates_without_journal() {
        let t = target();
        let a = applier(FakeScm::new());
        assert_eq!(a.name(), "service");
        assert!(a.can_apply(&svc_item(&sample()).kind));
        let other = ItemKind::Setting(tos_model::SettingItem {
            kind: SettingKind::ScheduledTask,
            name: "x".into(),
            payload: serde_json::json!({}),
            streams: vec![],
        });
        assert!(!a.can_apply(&other));

        let it = svc_item(&sample());
        let mut j = StepJournal {
            log: Some(&a.scm.log),
            ..Default::default()
        };
        let r = a.apply(&it, None, &app_ctx(&t, ApplyPhase::Create), &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(r.id, it.id);
        // Journal ghi trước `CreateServiceW`, đúng owner/kind/name/undo.
        assert_eq!(a.scm.calls()[..2], ["journal AcmeSync", "create AcmeSync"]);
        assert_eq!(
            j.entries,
            [JournalEntry {
                owner: "service".into(),
                user: None,
                action: JournalAction::Setting {
                    kind: SettingKind::Service,
                    name: "AcmeSync".into(),
                    undo: serde_json::to_value(owned(&t)).unwrap(),
                },
            }]
        );
        assert_eq!(a.scm.get("AcmeSync").unwrap().start, StartType::Disabled);

        // Pha Activate: chỉ đổi kiểu khởi động, không ghi journal.
        a.scm.clear();
        let act = app_ctx(&t, ApplyPhase::Activate);
        let r = a.apply(&it, None, &act, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(a.scm.calls(), ["set_start AcmeSync AutoDelayed"]);
        assert_eq!(a.scm.get("AcmeSync").unwrap().start, StartType::AutoDelayed);
        assert_eq!(j.entries.len(), 1);

        // Dấu của lần chạy khác: Failed "chưa bật được", không bật.
        let other_run = ApplyContext {
            run_id: "ffff".into(),
            ..act.clone()
        };
        a.scm.clear();
        let r = a.apply(&it, None, &other_run, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(r.message.unwrap().contains("chưa bật được"));
        assert!(a.scm.calls().is_empty());
        assert_eq!(j.entries.len(), 1);

        // `start = disabled`: Activate không đổi gì.
        let off = ServicePayload {
            start: StartType::Disabled,
            ..sample()
        };
        let a = applier(FakeScm::new());
        let mut j = StepJournal::default();
        let it = svc_item(&off);
        a.apply(&it, None, &app_ctx(&t, ApplyPhase::Create), &mut j);
        a.scm.clear();
        assert_eq!(a.apply(&it, None, &act, &mut j).status, ItemStatus::Done);
        assert!(a.scm.calls().is_empty());
        assert_eq!(a.scm.get("AcmeSync").unwrap().start, StartType::Disabled);

        // Hoàn tác qua `Applier::undo`: xóa, lặp lại được.
        a.undo(&j.entries[0]).unwrap();
        assert!(a.scm.get("AcmeSync").is_none());
        a.undo(&j.entries[0]).unwrap();
    }

    /// Journal lỗi → không tạo gì; bản ghi bảo vệ lỗi → `Failed`.
    #[test]
    fn applier_journal_failure_creates_nothing() {
        let t = target();
        let ctx = app_ctx(&t, ApplyPhase::Create);
        let a = applier(FakeScm::new());
        let mut j = StepJournal {
            fail_at: Some(1),
            ..Default::default()
        };
        let r = a.apply(&svc_item(&sample()), None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(a.scm.calls().is_empty());
        assert!(a.scm.get("AcmeSync").is_none());
        assert!(j.entries.is_empty());

        let a = applier(FakeScm::new());
        a.scm.add("AcmeSync", None, r"C:\Other\x.exe");
        let mut j = StepJournal {
            fail_at: Some(1),
            ..Default::default()
        };
        let r = a.apply(&svc_item(&sample()), None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(a.scm.calls().is_empty());
    }

    /// Mất điện sau từng bước, bên khác tạo giữa kiểm và tạo, người dùng tạo lại sau: `undo` qua
    /// `Applier` cho `Ok` hoặc `UndoBlocked` (khớp biến thể).
    #[test]
    fn applier_undo_after_power_loss_race_and_recreation() {
        let t = target();
        let ctx = app_ctx(&t, ApplyPhase::Create);
        let it = svc_item(&sample());
        let into_dir = format!("\"{}\"", t.exe.display());

        // Journal có, `CreateServiceW` chưa xong: Ok, không gọi gì thêm.
        let a = applier(FakeScm {
            fail_create: true,
            ..FakeScm::new()
        });
        let mut j = StepJournal::default();
        assert_eq!(a.apply(&it, None, &ctx, &mut j).status, ItemStatus::Failed);
        a.scm.clear();
        a.undo(&j.entries[0]).unwrap();
        assert!(a.scm.calls().is_empty());

        // Service đã tạo, dấu chưa ghi: "không chứng minh được sở hữu"; người dùng xóa → Ok.
        let a = applier(FakeScm {
            fail_marker: true,
            ..FakeScm::new()
        });
        let mut j = StepJournal::default();
        assert_eq!(a.apply(&it, None, &ctx, &mut j).status, ItemStatus::Failed);
        assert!(a.scm.get("AcmeSync").is_some());
        a.scm.clear();
        assert_undo_blocked(a.undo(&j.entries[0]), &t);
        assert!(a.scm.calls().is_empty(), "không dừng, không xóa");
        a.scm.services.borrow_mut().remove("acmesync");
        a.undo(&j.entries[0]).unwrap();

        // Tạo xong, dấu khớp: hoàn tác gỡ.
        let a = applier(FakeScm::new());
        let mut j = StepJournal::default();
        a.apply(&it, None, &ctx, &mut j);
        a.undo(&j.entries[0]).unwrap();
        assert!(a.scm.get("AcmeSync").is_none());

        // Bên khác tạo cùng tên giữa kiểm và tạo: Manual + bản ghi bảo vệ.
        for (image, blocked) in [
            (r"C:\Other\x.exe".to_string(), false),
            (into_dir.clone(), true),
        ] {
            let a = applier(FakeScm {
                race: Some(image.clone()),
                ..FakeScm::new()
            });
            let mut j = StepJournal::default();
            let r = a.apply(&it, None, &ctx, &mut j);
            assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
            assert_eq!(j.entries.len(), 2);
            let JournalAction::Setting { undo, .. } = &j.entries[1].action else {
                panic!("cần Setting");
            };
            assert_eq!(*undo, serde_json::to_value(guard(&t)).unwrap());
            a.scm.clear();
            for e in j.entries.iter().rev() {
                let r = a.undo(e);
                if blocked {
                    assert_undo_blocked(r, &t);
                } else {
                    r.unwrap();
                }
            }
            assert!(
                a.scm.calls().is_empty(),
                "không bao giờ xóa service của bên khác"
            );
            assert!(a.scm.get("AcmeSync").is_some());
        }

        // Tạo, rồi người dùng xóa và tạo lại cùng tên (không dấu): không trỏ vào → Ok, không đụng;
        // trỏ vào thư mục cài → UndoBlocked.
        let a = applier(FakeScm::new());
        let mut j = StepJournal::default();
        a.apply(&it, None, &ctx, &mut j);
        a.scm.services.borrow_mut().remove("acmesync");
        a.scm.add("AcmeSync", None, r"C:\Users\an\tool.exe");
        a.scm.clear();
        a.undo(&j.entries[0]).unwrap();
        assert!(a.scm.calls().is_empty());
        assert!(a.scm.get("AcmeSync").is_some());
        a.scm.add("AcmeSync", None, &into_dir);
        assert_undo_blocked(a.undo(&j.entries[0]), &t);
    }

    /// Mọi lỗi API trong `undo` (mở, truy vấn, dừng, xóa, mở lại), service còn chạy, còn chạy sau
    /// `DeleteService` → `UndoBlocked`, không bao giờ `Err` thường. Bản ghi hỏng → lỗi thường, không
    /// gọi SCM.
    #[test]
    fn applier_undo_errors_are_undo_blocked() {
        let t = target();
        let ctx = app_ctx(&t, ApplyPhase::Create);
        let it = svc_item(&sample());
        let created = |scm: FakeScm| {
            let a = applier(scm);
            let mut j = StepJournal::default();
            assert_eq!(a.apply(&it, None, &ctx, &mut j).status, ItemStatus::Done);
            (a, j.entries.remove(0))
        };
        for step in ["probe", "stop", "delete", "recheck"] {
            let (a, e) = created(FakeScm {
                fault: Some(step),
                ..FakeScm::new()
            });
            assert_undo_blocked(a.undo(&e), &t);
            // "recheck": `DeleteService` đã chạy, lỗi ở lần kiểm lại sau xóa.
            assert_eq!(a.scm.get("AcmeSync").is_some(), step != "recheck", "{step}");
        }
        let (a, e) = created(FakeScm {
            stops: false,
            ..FakeScm::new()
        });
        assert_undo_blocked(a.undo(&e), &t);
        let (a, e) = created(FakeScm {
            linger: Some(Recheck::NotStopped),
            ..FakeScm::new()
        });
        assert_undo_blocked(a.undo(&e), &t);

        // Bản ghi hỏng / sai loại: lỗi thường, không gọi SCM.
        let a = applier(FakeScm::new());
        for undo in [
            serde_json::json!({"name":"AcmeSync"}),
            serde_json::json!({"name":"a\\b","marker":marker(),"install_dir":t.install_dir}),
            serde_json::json!("x"),
        ] {
            let e = JournalEntry {
                owner: "service".into(),
                user: None,
                action: JournalAction::Setting {
                    kind: SettingKind::Service,
                    name: "AcmeSync".into(),
                    undo,
                },
            };
            let r = a.undo(&e);
            assert!(
                matches!(r, Err(ModelError::Other(_))),
                "cần lỗi thường, có {r:?}"
            );
        }
        let wrong_kind = JournalEntry {
            owner: "service".into(),
            user: None,
            action: JournalAction::Setting {
                kind: SettingKind::ScheduledTask,
                name: "AcmeSync".into(),
                undo: serde_json::to_value(owned(&t)).unwrap(),
            },
        };
        assert!(matches!(a.undo(&wrong_kind), Err(ModelError::Other(_))));
        assert!(a.scm.calls().is_empty());
    }

    /// Payload hỏng, tên lệch, thiếu thư mục cài → `Failed`, không gọi SCM, không lộ dữ liệu
    /// payload; `Debug` của payload/undo/kết quả không có bí mật giả.
    #[test]
    fn applier_failures_and_debug_hide_secrets() {
        const SECRET: &str = "tos-fake-secret-7Qx";
        let t = target();
        let ctx = app_ctx(&t, ApplyPhase::Create);
        let a = applier(FakeScm::new());
        let mut j = StepJournal::default();

        let mut bad = svc_item(&sample());
        if let ItemKind::Setting(s) = &mut bad.kind {
            s.payload["args"] = serde_json::json!([{"type":"text","value":SECRET,"x":1}]);
        }
        let r = a.apply(&bad, None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!format!("{r:?}").contains(SECRET), "{r:?}");

        let mut renamed = svc_item(&sample());
        if let ItemKind::Setting(s) = &mut renamed.kind {
            s.name = "Other".into();
        }
        assert_eq!(
            a.apply(&renamed, None, &ctx, &mut j).status,
            ItemStatus::Failed
        );
        let no_dir = ApplyContext {
            install_dir: None,
            ..ctx.clone()
        };
        assert_eq!(
            a.apply(&svc_item(&sample()), None, &no_dir, &mut j).status,
            ItemStatus::Failed
        );
        assert!(a.scm.calls().is_empty() && j.entries.is_empty());

        // Bí mật giả trong đối số, mô tả, Parameters: áp được; không lọt vào Debug, kết quả, journal.
        let mut p = sample();
        p.args = vec![text(&format!("--token={SECRET}"))];
        p.description = Some(SECRET.into());
        p.parameters = vec![RegValue {
            name: "Key".into(),
            data: RegData::Sz(SECRET.into()),
        }];
        let r = a.apply(&svc_item(&p), None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        for s in [
            format!("{p:?}"),
            format!("{r:?}"),
            format!("{:?}", j.entries),
            serde_json::to_string(&j.entries).unwrap(),
            format!("{:?}", owned(&t)),
            format!("{:?}", guard(&t)),
        ] {
            assert!(!s.contains(SECRET), "{s}");
        }
    }

    /// Exe phải là file vừa chép của app, PE thật (không chỉ `MZ`), một liên kết cứng
    /// (`guard::check_role`, file thật trong thư mục tạm).
    #[test]
    fn applier_exe_must_be_copied_single_link_pe() {
        let mut t = target();
        let a = applier(FakeScm::new());
        let failed = |t: &Target, p: &ServicePayload, needle: &str| {
            let mut j = StepJournal::default();
            let r = a.apply(&svc_item(p), None, &app_ctx(t, ApplyPhase::Create), &mut j);
            assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
            assert!(
                r.message.as_ref().unwrap().contains(needle),
                "{:?}",
                r.message
            );
            assert!(j.entries.is_empty() && a.scm.calls().is_empty());
        };
        // Ngoài app_files.
        let stray = t.add_file(r"Acme\Stray.exe");
        t.files.remove(&normalize_file_path(&stray));
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Acme\Stray.exe").unwrap();
        failed(&t, &p, "chưa được chép");
        // Chỉ có `MZ`, hay script đổi đuôi: không phải PE.
        let fake_exe = t.add_file(r"Acme\Fake.exe");
        let mut p = sample();
        p.exe = LogicalPath::new(PathRoot::ProgramFiles, r"Acme\Fake.exe").unwrap();
        for content in [&b"MZ"[..], b"@echo off\r\nexit /b 0\r\n"] {
            fs::write(&fake_exe, content).unwrap();
            failed(&t, &p, "không phải tệp chương trình");
        }
        // Hard link: exe có thêm một tên khác.
        fs::hard_link(&t.exe, t.exe.with_file_name("alias.exe")).unwrap();
        failed(&t, &sample(), "nhiều liên kết cứng");
        fs::remove_file(t.exe.with_file_name("alias.exe")).unwrap();
        let mut j = StepJournal::default();
        let r = a.apply(
            &svc_item(&sample()),
            None,
            &app_ctx(&t, ApplyPhase::Create),
            &mut j,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    }

    /// Phần chạy quyền cao: ACL thật trên thư mục tạm dạng thường (gốc ProgramFiles giả, kiểm bằng
    /// `guard::tree_verdict`). Cây an toàn → tạo; `Users` sửa được một DLL → `Manual`; lỗi khi kiểm →
    /// `Manual`. Các ca ACL khác (DACL null, chủ sở hữu, `plugins\` `FILE_DELETE_CHILD`, tổ tiên
    /// `DELETE`, ACL mặc định): test W0 `guard::tests::program_tree_acl_on_real_files`,
    /// `default_program_files_acl_passes_read_only`.
    #[test]
    fn applier_insecure_program_tree_is_manual() {
        use crate::backup::set_sddl;
        use crate::settings::guard::{MAX_TREE_ITEMS, TRUSTED_SIDS, tree_verdict};
        let mut t = target();
        let dll = t.add_file(r"Acme\a.dll");
        let me = crate::profile::current_user_sid().unwrap();
        let sddl = |extra: &str| {
            format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me}){extra}")
        };
        let pf = PathBuf::from(&t.ctx.roots[&PathRoot::ProgramFiles]);
        for p in [pf.clone(), pf.join("Acme"), t.exe.clone(), dll.clone()] {
            set_sddl(&p, &sddl("")).unwrap();
        }
        let trusted = [
            TRUSTED_SIDS[0],
            TRUSTED_SIDS[1],
            TRUSTED_SIDS[2],
            me.as_str(),
        ]
        .map(String::from);
        let pf_root = pf.clone();
        let real_tree: Box<TreeCheck> = Box::new(move |d: &Path| -> crate::Result<AclVerdict> {
            let trusted: Vec<&str> = trusted.iter().map(String::as_str).collect();
            Ok(tree_verdict(
                d,
                std::slice::from_ref(&pf_root),
                &trusted,
                MAX_TREE_ITEMS,
            ))
        });
        let a = ServiceApplier::with_parts(FakeScm::new(), real_tree);
        let ctx = app_ctx(&t, ApplyPhase::Create);
        let mut j = StepJournal::default();
        let r = a.apply(&svc_item(&sample()), None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);

        set_sddl(&dll, &sddl("(A;;0x1301bf;;;BU)")).unwrap();
        let a = ServiceApplier::with_parts(FakeScm::new(), a.tree);
        let mut j = StepJournal::default();
        let r = a.apply(&svc_item(&sample()), None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(
            r.message
                .unwrap()
                .contains("quyền tệp chương trình cho phép người dùng thường sửa")
        );
        assert!(j.entries.is_empty() && a.scm.calls().is_empty());

        // Lỗi khi kiểm ACL cũng là không đạt.
        let a = ServiceApplier::with_parts(
            FakeScm::new(),
            Box::new(|_: &Path| -> crate::Result<AclVerdict> {
                Err(crate::WinError::Invalid("giả lỗi".into()))
            }),
        );
        let r = a.apply(&svc_item(&sample()), None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(a.scm.calls().is_empty());
    }

    /// TOCTOU (phản biện Codex): A bị xóa và B cùng tên được tạo ngay sau bước đọc dấu, sau bước
    /// dừng (hoàn tác, `Activate`) hay ngay sau `CreateServiceW` (tạo). Bước tiếp theo đi qua handle
    /// của A nên B không bao giờ bị dừng, xóa, bật hay đóng dấu; hoàn tác cho `UndoBlocked`, lần
    /// chạy lại sau đó theo quy tắc trỏ vào thư mục cài (ADR 0014 mục 2.4). Trên SCM thật điều này
    /// không xảy ra khi còn giữ handle (xem `Scm`); bản giả mô phỏng để chứng minh không mở lại
    /// theo tên.
    #[test]
    fn replaced_service_is_never_touched_through_old_handle() {
        let t = target();
        let ctx = app_ctx(&t, ApplyPhase::Create);
        let it = svc_item(&sample());
        let into_dir = format!("\"{}\"", t.exe.display());
        let elsewhere = r"C:\Other\x.exe".to_string();
        let untouched = |a: &ServiceApplier<FakeScm>, image: &str| {
            let b = a.scm.get("AcmeSync").expect("B còn");
            assert_eq!(b.image_path, image);
            assert_eq!(b.marker, None, "B không bị đóng dấu");
            assert_eq!(b.start, StartType::Demand, "B không bị đổi kiểu khởi động");
        };
        let with = |a: ServiceApplier<FakeScm>, swap: Option<(&'static str, String)>| {
            ServiceApplier::with_parts(
                FakeScm {
                    swap_after: swap,
                    ..a.scm
                },
                a.tree,
            )
        };
        for step in ["inspect", "stop"] {
            for image in [&into_dir, &elsewhere] {
                let a = applier(FakeScm::new());
                let mut j = StepJournal::default();
                assert_eq!(a.apply(&it, None, &ctx, &mut j).status, ItemStatus::Done);
                let a = with(a, Some((step, image.clone())));
                assert_undo_blocked(a.undo(&j.entries[0]), &t);
                untouched(&a, image);
                // Chạy lại hoàn tác: B không mang dấu → trỏ vào thư mục cài thì chặn, không thì để
                // yên.
                let a = with(a, None);
                let r = a.undo(&j.entries[0]);
                if image == &into_dir {
                    assert_undo_blocked(r, &t);
                } else {
                    r.unwrap();
                }
                untouched(&a, image);
            }
        }

        // `Activate`: B thay A sau bước đọc dấu → không bật B, `Failed`.
        let a = applier(FakeScm::new());
        let mut j = StepJournal::default();
        a.apply(&it, None, &ctx, &mut j);
        let a = with(a, Some(("inspect", into_dir.clone())));
        let r = a.apply(&it, None, &app_ctx(&t, ApplyPhase::Activate), &mut j);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert!(r.message.unwrap().contains("chưa bật được"));
        untouched(&a, &into_dir);

        // Tạo: B thay A ngay sau `CreateServiceW` → không đóng dấu, không cấu hình B; hoàn tác theo
        // quy tắc trỏ vào.
        for image in [&into_dir, &elsewhere] {
            let a = applier(FakeScm {
                swap_after: Some(("create", image.clone())),
                ..FakeScm::new()
            });
            let mut j = StepJournal::default();
            assert_eq!(a.apply(&it, None, &ctx, &mut j).status, ItemStatus::Failed);
            untouched(&a, image);
            let r = a.undo(&j.entries[0]);
            if image == &into_dir {
                assert_undo_blocked(r, &t);
            } else {
                r.unwrap();
            }
            untouched(&a, image);
        }
    }

    /// Không mở được với quyền xóa: chỉ đọc để quyết định; dấu khớp → chặn, không gọi dừng/xóa.
    #[test]
    fn undo_without_delete_access_only_reads() {
        let t = target();
        let it = svc_item(&sample());
        let a = applier(FakeScm::new());
        let mut j = StepJournal::default();
        a.apply(&it, None, &app_ctx(&t, ApplyPhase::Create), &mut j);
        let a = ServiceApplier::with_parts(
            FakeScm {
                fault: Some("open_remove"),
                ..a.scm
            },
            a.tree,
        );
        a.scm.clear();
        assert_undo_blocked(a.undo(&j.entries[0]), &t);
        assert!(a.scm.calls().is_empty());
        // Service của bên khác cùng tên, không trỏ vào: để yên, `Ok`.
        a.scm.add("AcmeSync", None, r"C:\Other\x.exe");
        a.undo(&j.entries[0]).unwrap();
        assert!(a.scm.calls().is_empty());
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
        assert!(matches!(
            probe(&Win32Scm, "Tcpip"),
            Ok(Probe::Present { .. })
        ));
        assert_eq!(
            probe(&Win32Scm, "TransferOS-khong-co-service-nay"),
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
        fs::write(&exe, minimal_pe()).unwrap();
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
        let files = BTreeSet::from([normalize_file_path(&exe)]);
        let install_dir = normalize_file_path(&dir);
        let ctx = ApplyContext {
            roots: BTreeMap::from([(PathRoot::ProgramFiles, pf.clone())]),
            app_files: files,
            run_id: RUN.into(),
            install_dir: Some(install_dir),
            ..Default::default()
        };
        // Qua `ServiceApplier` thật: SCM thật, kiểm ACL thật (thư mục thử dưới Program Files do admin
        // tạo).
        let a = ServiceApplier::new();
        let it = svc_item(&p);
        let mut j = StepJournal::default();
        let r = a.apply(&it, None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let Ok(Probe::Present { marker: m, .. }) = probe(&Win32Scm, &name) else {
            panic!("service vừa tạo phải có");
        };
        assert_eq!(m, Some(marker()));
        assert_eq!(read_parameters(&name).0, p.parameters);
        let act = ApplyContext {
            phase: ApplyPhase::Activate,
            ..ctx.clone()
        };
        assert_eq!(a.apply(&it, None, &act, &mut j).status, ItemStatus::Done);
        assert_eq!(j.entries.len(), 1, "pha Activate không ghi journal");
        // Lần áp thứ hai: xung đột, bản ghi bảo vệ chặn (service còn trỏ vào thư mục cài).
        let mut again = StepJournal::default();
        assert_eq!(
            a.apply(&it, None, &ctx, &mut again).status,
            ItemStatus::Manual
        );
        assert!(matches!(
            a.undo(&again.entries[0]),
            Err(ModelError::UndoBlocked { .. })
        ));
        a.undo(&j.entries[0]).unwrap();
        a.undo(&j.entries[0]).unwrap();
        a.undo(&again.entries[0]).unwrap();
        assert_eq!(probe(&Win32Scm, &name), Ok(Probe::Absent));
        fs::remove_dir_all(&dir).unwrap();
    }
}
