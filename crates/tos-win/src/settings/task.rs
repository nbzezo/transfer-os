//! Scheduled task của app chép nguyên khối (P5-3, ADR 0014 mục 2 và 4).
//!
//! [`TaskApplier`] (`impl Applier`, `name() == "scheduled_task"`) đọc payload bằng
//! `common::decode` (hỏng → `Failed`, không lộ nội dung), lấy `run_id`, `app_files`, `install_dir`,
//! `phase` từ `ApplyContext`, ghi mỗi [`TaskUndo`] thành một `JournalAction::Setting { kind:
//! ScheduledTask, name, undo }` **trước** bước tạo tương ứng, pha `Activate` bật task, và đổi
//! [`TaskError::Blocked`] sang `ModelError::UndoBlocked`. Cả ba đường (tạo, bật, hoàn tác) dùng
//! cùng một Task Scheduler tiêm qua hàm dựng; bản thật [`ComScheduler`] nối COM ở đúng một chỗ.
//! Lõi đăng ký qua [`TaskApplier::with_tree_check`] (PR C).
//!
//! - Thu (máy nguồn, chỉ đọc): COM `ITaskService` máy cục bộ, duyệt đệ quy từ `\` bỏ cây
//!   `\Microsoft\`, chỉ `GetFolder`/`GetFolders`/`GetTasks(TASK_ENUM_HIDDEN)`/`get_Xml`/`Definition`.
//!   Lấy task mà **mọi** hành động là `Exec`, mọi chương trình (đã giải biến môi trường) nằm trong
//!   thư mục cài của app và đổi được sang `LogicalPath` theo gốc máy nguồn; đối số tách theo
//!   `CommandLineToArgvW` thành token `text`/`path` (token trông như đường dẫn mà không đổi được →
//!   không thu). Người chạy là user hoặc một trong 3 tài khoản máy. Payload hoàn chỉnh quá
//!   `MAX_SETTING_PAYLOAD` → không thu, trả tên trong [`TaskCollection::skipped_too_large`].
//! - Áp (máy đích, admin, pha tạo): đã có task cùng đường dẫn → luôn xung đột (`Manual`, ghi bản
//!   ghi bảo vệ); `password` → `Manual`. Đường dẫn theo vai trò (mục 2.2, `guard::check_role`,
//!   kiểm **trước** mọi kiểm quyền cao): chương trình `Role::Code` (file vừa chép của app, dưới
//!   thư mục cài, PE, một liên kết cứng, mở không qua liên kết), thư mục làm việc `Role::Dir`, token
//!   `path` `Role::ArgPath`; không đạt → `Failed`. Phần chạy quyền cao (tài khoản máy, hoặc user
//!   với `run_level = highest`, mục 2.2a): thư mục cài dưới `ProgramFiles`/`ProgramFilesX86`,
//!   chương trình không phải trình thông dịch, token đối số trong thư mục cài
//!   (`guard::elevated_args_ok`), sau cùng ACL cây chương trình (`guard::program_tree_secure`, gọi
//!   mỗi mục, chưa cache); không đạt hoặc lỗi khi kiểm → `Manual`. `NewTask` + `put_XmlText` (không tự
//!   viết XML), đọc lại và đối chiếu với payload (lệch → `Failed`), rồi sửa qua COM: chương trình/
//!   đối số (tự dựng theo quy tắc `CommandLineToArgvW`)/thư mục làm việc, người chạy (SID nguồn →
//!   đích), user của trigger, dấu `RegistrationInfo.Source = "TransferOS:<run_id>"`,
//!   `Enabled = FALSE`. Mỗi thư mục task còn thiếu: ghi journal rồi `CreateFolder`; ghi journal
//!   task rồi `RegisterTaskDefinition(TASK_CREATE | TASK_IGNORE_REGISTRATION_TRIGGERS)`; "đã tồn
//!   tại" lúc đăng ký → xung đột, ghi bản ghi bảo vệ.
//! - Pha bật: task còn mang dấu → bật nếu máy nguồn bật (`enabled = true`), không thì giữ tắt;
//!   dấu khác hoặc không còn (kể cả khi đọc lại sau lệnh bật) → `Failed` "đã tạo nhưng chưa bật
//!   được".
//! - Hoàn tác (ADR 0014 mục 2.4): task còn và `Source` khớp dấu → tắt, dừng, chờ hết instance (tối
//!   đa 30 giây), xóa; sau mỗi lệnh ghi đọc lại dấu, bị thay → [`TaskError::Blocked`]. Mọi nhánh
//!   không chứng minh được task đã đi hoặc không còn trỏ vào thư mục cài (còn chạy, dấu khác mà
//!   trỏ vào, lỗi COM bất kỳ) → [`TaskError::Blocked`] giữ thư mục cài.
//!   Bản ghi bảo vệ không bao giờ xóa gì. Thư mục task do lần chạy tạo → xóa nếu rỗng. Lặp lại
//!   được.
//! - Không gọi `schtasks.exe`. Log chỉ mã mục, loại và đường dẫn task (ADR 0008): không log XML,
//!   đối số lệnh.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::fmt;
use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tos_model::name::eq_name;
use tos_model::{
    Applier, ApplyContext, ApplyPhase, Item, ItemData, ItemKind, ItemResult, ItemStatus, Journal,
    JournalAction, JournalEntry, LogicalPath, MAX_SETTING_PAYLOAD, ModelError, PathRoot,
    SettingKind, Sid,
};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, RPC_E_CHANGED_MODE,
    SCHED_S_BATCH_LOGON_PROBLEM, SCHED_S_SOME_TRIGGERS_FAILED, VARIANT_BOOL, VARIANT_FALSE,
    VARIANT_TRUE,
};
use windows::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ILogonTrigger, IRegisteredTask, ISessionStateChangeTrigger, ITaskDefinition,
    ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_CREATE, TASK_ENUM_HIDDEN,
    TASK_IGNORE_REGISTRATION_TRIGGERS, TASK_LOGON_INTERACTIVE_TOKEN,
    TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD, TASK_LOGON_PASSWORD, TASK_LOGON_S4U,
    TASK_LOGON_SERVICE_ACCOUNT, TASK_LOGON_TYPE, TASK_RUNLEVEL_HIGHEST, TASK_RUNLEVEL_LUA,
    TASK_RUNLEVEL_TYPE, TASK_TRIGGER_LOGON, TASK_TRIGGER_SESSION_STATE_CHANGE, TASK_TRIGGER_TYPE2,
    TaskScheduler,
};
use windows::Win32::System::Variant::{VARIANT, VT_BSTR, VT_I4};
use windows::core::{BSTR, HRESULT, HSTRING, Interface, PWSTR};

use super::common::{check_sid, decode, encode, setting_of, to_result, undo_of};
use super::guard::{
    ResolvedArg, Role, RoleError, RoleOk, TreeCheck, check_role, elevated_args_ok, is_interpreter,
    join_args, looks_like_path, normalize_path_with, points_into_args_with, points_into_path_with,
    program_tree_secure, split_args,
};
use crate::{Ctx, WinError};

/// snake_case của `SettingKind::ScheduledTask` (ADR 0014 mục 1) = `TaskApplier::name()` =
/// `JournalEntry::owner`.
pub const NAME: &str = "scheduled_task";

/// Số hành động tối đa của một task (giới hạn của Task Scheduler).
const MAX_ACTIONS: usize = 32;

/// Đường dẫn task tối đa (ký tự).
const MAX_TASK_PATH: usize = 1024;

/// Tiền tố dấu sở hữu (ADR 0014 mục 2.4).
const MARKER_PREFIX: &str = "TransferOS:";

/// Chờ task dừng khi hoàn tác (ADR 0014 mục 4).
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

// ---- payload / undo (một chỗ, theo ADR 0014 mục 4 bản nháp) ----

/// Payload của một scheduled task (ADR 0014 mục 4). `SettingItem.name` = `path`.
///
/// ```json
/// {"path":"\\Acme\\Acme Updater","xml":"<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task …>…</Task>",
///  "principal":{"kind":"user","sid":"S-1-5-21-1-2-3-1001"},"logon_type":"interactive_token","run_level":"limited",
///  "enabled":true,
///  "actions":[{"exe":{"root":{"kind":"program_files"},"rel":"Acme\\update.exe"},
///              "args":[{"type":"text","value":"/silent"}],"working_dir":null}]}
/// ```
///
/// `xml` (`IRegisteredTask::get_Xml`) là nguồn sự thật cho trigger và setting; các trường còn lại
/// collector rút từ chính XML đó, applier đối chiếu lại. `Debug` che `xml` và đối số (ADR 0008).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaskPayload {
    /// Đường dẫn task, ví dụ `\Acme\Acme Updater`.
    pub path: String,
    pub xml: String,
    pub principal: TaskPrincipal,
    pub logon_type: TaskLogonType,
    pub run_level: TaskRunLevel,
    /// Trạng thái ở máy nguồn; máy đích đăng ký ở trạng thái tắt, bật ở pha `Activate`
    /// ([`TaskApplier`], chỉ khi `enabled = true`).
    pub enabled: bool,
    /// Đúng thứ tự hành động trong XML; mọi hành động là `Exec`.
    pub actions: Vec<TaskAction>,
}

impl fmt::Debug for TaskPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskPayload")
            .field("path", &self.path)
            .field("xml", &format_args!("<ẩn, {} byte>", self.xml.len()))
            .field("principal", &self.principal)
            .field("logon_type", &self.logon_type)
            .field("run_level", &self.run_level)
            .field("enabled", &self.enabled)
            .field("actions", &self.actions)
            .finish()
    }
}

/// Một hành động `Exec` (ADR 0014 mục 2.1): chương trình và thư mục làm việc là đường dẫn logic,
/// đối số là danh sách token.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaskAction {
    pub exe: LogicalPath,
    pub args: Vec<ArgToken>,
    pub working_dir: Option<LogicalPath>,
}

impl fmt::Debug for TaskAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskAction")
            .field("exe", &self.exe)
            .field("args", &format_args!("<ẩn, {} token>", self.args.len()))
            .field("working_dir", &self.working_dir)
            .finish()
    }
}

/// Một token đối số (ADR 0014 mục 2.1). Đối số có thể chứa bí mật: `Debug` che giá trị chữ.
///
/// ```json
/// [{"type":"text","value":"-service"},
///  {"type":"path","path":{"root":{"kind":"program_files"},"rel":"Acme\\acme.conf"}}]
/// ```
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArgToken {
    Text { value: String },
    Path { path: LogicalPath },
}

impl fmt::Debug for ArgToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArgToken::Text { value } => write!(f, "Text(<ẩn, {} byte>)", value.len()),
            ArgToken::Path { path } => f.debug_tuple("Path").field(path).finish(),
        }
    }
}

/// Người chạy task. Task chạy theo nhóm không thu (ADR 0014 mục 4). JSON
/// `{"kind":"user","sid":"S-1-…"}`, `{"kind":"system"}`...; trường lạ (kể cả `sid` của tài khoản
/// máy) bị từ chối.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(try_from = "PrincipalRepr", into = "PrincipalRepr")]
pub enum TaskPrincipal {
    /// User (SID nguồn); máy đích đổi theo `ApplyContext::sid_map`.
    User { sid: Sid },
    /// `S-1-5-18`.
    System,
    /// `S-1-5-19`.
    LocalService,
    /// `S-1-5-20`.
    NetworkService,
}

/// Dạng JSON của [`TaskPrincipal`]: serde bỏ qua `deny_unknown_fields` ở biến thể không trường
/// của enum gắn thẻ trong, nên kiểm bằng struct phẳng.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalRepr {
    kind: PrincipalKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sid: Option<Sid>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PrincipalKind {
    User,
    System,
    LocalService,
    NetworkService,
}

impl TryFrom<PrincipalRepr> for TaskPrincipal {
    type Error = String;

    fn try_from(r: PrincipalRepr) -> Result<Self, String> {
        match (r.kind, r.sid) {
            (PrincipalKind::User, Some(sid)) => Ok(TaskPrincipal::User { sid }),
            (PrincipalKind::System, None) => Ok(TaskPrincipal::System),
            (PrincipalKind::LocalService, None) => Ok(TaskPrincipal::LocalService),
            (PrincipalKind::NetworkService, None) => Ok(TaskPrincipal::NetworkService),
            (PrincipalKind::User, None) => Err("principal user thiếu sid".into()),
            _ => Err("principal tài khoản máy không có sid".into()),
        }
    }
}

impl From<TaskPrincipal> for PrincipalRepr {
    fn from(p: TaskPrincipal) -> Self {
        let (kind, sid) = match p {
            TaskPrincipal::User { sid } => (PrincipalKind::User, Some(sid)),
            TaskPrincipal::System => (PrincipalKind::System, None),
            TaskPrincipal::LocalService => (PrincipalKind::LocalService, None),
            TaskPrincipal::NetworkService => (PrincipalKind::NetworkService, None),
        };
        Self { kind, sid }
    }
}

impl TaskPrincipal {
    fn is_machine(&self) -> bool {
        !matches!(self, TaskPrincipal::User { .. })
    }

    fn machine_sid(&self) -> Option<&'static str> {
        match self {
            TaskPrincipal::User { .. } => None,
            TaskPrincipal::System => Some("S-1-5-18"),
            TaskPrincipal::LocalService => Some("S-1-5-19"),
            TaskPrincipal::NetworkService => Some("S-1-5-20"),
        }
    }
}

/// Kiểu đăng nhập. User: `interactive_token`, `s4u`, `password` (applier trả `Manual`); tài khoản
/// máy: `service_account`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskLogonType {
    InteractiveToken,
    /// Chạy cả khi đăng xuất bằng mật khẩu đã lưu (không chuyển được).
    Password,
    S4u,
    ServiceAccount,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskRunLevel {
    Limited,
    Highest,
}

/// Một bản ghi hoàn tác (`JournalAction::Setting.undo`); mỗi bước tạo một bản ghi, ghi trước bước
/// đó (ADR 0014 mục 2.4).
///
/// ```json
/// {"folder":"\\Acme","marker":"TransferOS:0123456789abcdef0123456789abcdef"}
/// {"path":"\\Acme\\Acme Updater","marker":"TransferOS:0123456789abcdef0123456789abcdef","install_dir":"C:\\Program Files\\Acme"}
/// {"guard":"\\Acme\\Acme Updater","install_dir":"C:\\Program Files\\Acme"}
/// ```
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum TaskUndo {
    Task(TaskCreated),
    Folder(FolderCreated),
    Guard(TaskGuard),
}

/// Task đã đăng ký; hoàn tác xóa nếu `RegistrationInfo.Source` còn bằng `marker`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaskCreated {
    pub path: String,
    pub marker: String,
    /// Thư mục cài đích của app (đường dẫn thật): `keep` khi hoàn tác bị chặn.
    pub install_dir: String,
}

/// Bản ghi bảo vệ (ADR 0014 mục 2.3): xung đột phát hiện lúc áp, task cùng đường dẫn là của bên
/// khác. Không nhận sở hữu; hoàn tác không bao giờ xóa gì, chỉ chặn khi task đó còn trỏ vào thư
/// mục cài.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaskGuard {
    /// Đường dẫn task.
    pub guard: String,
    pub install_dir: String,
}

/// Thư mục task đã tạo; hoàn tác xóa nếu còn và rỗng.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FolderCreated {
    pub folder: String,
    pub marker: String,
}

/// Phần `ApplyContext` của ADR 0014 mục 2.2 (`install_dir`, `app_files`, `run_id`) cộng hàm kiểm
/// ACL đã tiêm; [`TaskApplier`] dựng từ `ApplyContext`.
#[derive(Clone, Copy)]
pub struct TaskTarget<'a> {
    /// Thư mục cài đích của app (đường dẫn thật).
    pub install_dir: &'a Path,
    /// Đường dẫn thật đã chuẩn hóa (tuyệt đối, chữ thường, `\`) của các file app vừa chép xong.
    pub app_files: &'a BTreeSet<String>,
    /// Kiểm ACL cả cây chương trình (ADR 0014 mục 2.2a, `guard::program_tree_secure`); chỉ gọi khi
    /// task chạy quyền cao, sau mọi kiểm khác. Không đạt hoặc lỗi → `Manual`.
    pub tree: &'a TreeCheck,
    /// Mã lần chạy; dấu sở hữu `TransferOS:<run_id>`.
    pub run_id: &'a str,
}

/// Kết quả áp một task; [`TaskApplier`] đổi thành `ItemResult`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskApplyOutcome {
    pub status: ItemStatus,
    /// Tiếng Việt, cho người dùng đọc; không chứa XML hay đối số lệnh.
    pub message: String,
    /// Máy đích đã có task cùng đường dẫn (ADR 0014 mục 2.3: task cùng tên luôn là xung đột,
    /// `status = Manual`, đã ghi bản ghi bảo vệ); wrapper chặn thứ phụ thuộc và pha bật.
    pub conflict: bool,
}

/// Lỗi hoàn tác một bản ghi task (ADR 0014 mục 2.4). [`TaskApplier::undo`] đổi `Blocked` thành
/// `ModelError::UndoBlocked { reason, keep: vec![keep] }`, `Failed` thành chính `ModelError` đó.
#[derive(Debug)]
pub enum TaskError {
    /// Hoàn tác bị chặn, giữ `keep` (thư mục cài): không chứng minh được task đã đi hay không còn
    /// trỏ vào thư mục cài. `reason` tiếng Việt nói nguyên nhân và cách gỡ kẹt, một trong ba
    /// loại: còn chạy; không chứng minh được sở hữu; lỗi khi kiểm/gỡ (thao tác + mã lỗi).
    Blocked { reason: String, keep: PathBuf },
    /// Bản ghi journal hỏng (đường dẫn, dấu, thư mục cài không hợp lệ), hoặc lỗi khi gỡ thư mục
    /// task (không trỏ vào thư mục cài, không phải giữ gì).
    Failed(ModelError),
}

impl fmt::Display for TaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TaskError::Blocked { reason, .. } => f.write_str(reason),
            TaskError::Failed(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for TaskError {}

impl From<ModelError> for TaskError {
    fn from(e: ModelError) -> Self {
        TaskError::Failed(e)
    }
}

/// Kết quả thu task trên máy nguồn.
#[derive(Debug, Default)]
pub struct TaskCollection {
    pub tasks: Vec<TaskPayload>,
    /// Đường dẫn task của app có payload quá `MAX_SETTING_PAYLOAD` (P5-1 ghi vào ghi chú app:
    /// tạo lại bằng tay).
    pub skipped_too_large: Vec<String>,
}

impl TaskPayload {
    /// Kiểm payload (dữ liệu không tin cậy): đường dẫn task, người chạy hợp kiểu đăng nhập, 1–32
    /// hành động với đường dẫn logic hợp lệ, payload hoàn chỉnh ≤ `MAX_SETTING_PAYLOAD`.
    pub fn validate(&self) -> Result<(), ModelError> {
        check_task_path(&self.path)?;
        let bad = |why: &str| {
            Err(ModelError::Other(format!(
                "dữ liệu tác vụ {} không hợp lệ: {why}",
                self.path
            )))
        };
        if self.xml.is_empty() {
            return bad("thiếu nội dung");
        }
        let logon_ok = match &self.principal {
            TaskPrincipal::User { sid } => {
                check_sid(sid)?;
                matches!(
                    self.logon_type,
                    TaskLogonType::InteractiveToken | TaskLogonType::Password | TaskLogonType::S4u
                )
            }
            _ => self.logon_type == TaskLogonType::ServiceAccount,
        };
        if !logon_ok {
            return bad("kiểu đăng nhập không hợp với người chạy");
        }
        if self.actions.is_empty() || self.actions.len() > MAX_ACTIONS {
            return bad("số hành động không hợp lệ");
        }
        for a in &self.actions {
            a.exe.validate()?;
            if a.exe.rel.is_empty() {
                return bad("thiếu chương trình");
            }
            if let Some(d) = &a.working_dir {
                d.validate()?;
            }
            for t in &a.args {
                match t {
                    ArgToken::Path { path } => path.validate()?,
                    ArgToken::Text { value } if value.contains('\0') => {
                        return bad("đối số có ký tự không cho phép");
                    }
                    ArgToken::Text { .. } => {}
                }
            }
        }
        if payload_size(self) > MAX_SETTING_PAYLOAD {
            return bad("quá lớn");
        }
        Ok(())
    }
}

fn payload_size(p: &TaskPayload) -> usize {
    serde_json::to_vec(p).map_or(usize::MAX, |v| v.len())
}

/// Đường dẫn task (hoặc thư mục task) hợp lệ: `\a\…\b`, không đoạn rỗng, không `..`, không ký tự
/// điều khiển, không thuộc cây `\Microsoft\` (không phân biệt hoa thường).
fn check_task_path(path: &str) -> Result<(), ModelError> {
    let bad = |why: &str| {
        Err(ModelError::Other(format!(
            "đường dẫn tác vụ không hợp lệ: {why}"
        )))
    };
    if !path.starts_with('\\') {
        return bad("phải bắt đầu bằng \\");
    }
    if path.chars().count() > MAX_TASK_PATH {
        return bad("quá dài");
    }
    if path.contains("..") {
        return bad("có \"..\"");
    }
    if path[1..].split('\\').any(|s| s.trim().is_empty()) {
        return bad("có đoạn rỗng");
    }
    if path.chars().any(|c| c.is_control() || c == '/') {
        return bad("có ký tự không cho phép");
    }
    if is_microsoft_tree(path) {
        return bad("thuộc thư mục \\Microsoft\\ của Windows");
    }
    Ok(())
}

fn is_microsoft_tree(path: &str) -> bool {
    path.get(..11)
        .is_some_and(|h| h.eq_ignore_ascii_case(r"\Microsoft\"))
        || path.eq_ignore_ascii_case(r"\Microsoft")
}

fn marker_of(run_id: &str) -> Result<String, ModelError> {
    let marker = format!("{MARKER_PREFIX}{run_id}");
    check_marker(&marker)?;
    Ok(marker)
}

fn check_marker(marker: &str) -> Result<(), ModelError> {
    let id = marker.strip_prefix(MARKER_PREFIX).unwrap_or_default();
    if (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(())
    } else {
        Err(ModelError::Other(
            "dấu sở hữu của tác vụ không hợp lệ".into(),
        ))
    }
}

/// `S-1-<số>-<số>…`.
fn is_sid_string(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    s.len() <= 184
        && parts.len() >= 3
        && parts[0].eq_ignore_ascii_case("S")
        && parts[1] == "1"
        && parts[2..]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Các thư mục cha của task (không gồm `\`), từ nông tới sâu: `\A\B\T` → `[\A, \A\B]`.
fn parent_folders(path: &str) -> Vec<String> {
    let parts: Vec<&str> = path[1..].split('\\').collect();
    (1..parts.len())
        .map(|n| format!(r"\{}", parts[..n].join(r"\")))
        .collect()
}

// Dòng lệnh (`split_args`, `join_args`, `looks_like_path`): `guard.rs` (W0).

// ---- quyết định thuần (dùng chung collector và applier) ----

/// `TASK_LOGON_TYPE` → loại trong payload. `INTERACTIVE_TOKEN_OR_PASSWORD` cần mật khẩu đã lưu
/// như `PASSWORD`. `NONE`, `GROUP` → `None` (không thu).
fn logon_of(raw: i32) -> Option<TaskLogonType> {
    Some(match TASK_LOGON_TYPE(raw) {
        TASK_LOGON_INTERACTIVE_TOKEN => TaskLogonType::InteractiveToken,
        TASK_LOGON_PASSWORD | TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD => TaskLogonType::Password,
        TASK_LOGON_S4U => TaskLogonType::S4u,
        TASK_LOGON_SERVICE_ACCOUNT => TaskLogonType::ServiceAccount,
        _ => return None,
    })
}

fn logon_raw(t: TaskLogonType) -> TASK_LOGON_TYPE {
    match t {
        TaskLogonType::InteractiveToken => TASK_LOGON_INTERACTIVE_TOKEN,
        TaskLogonType::Password => TASK_LOGON_PASSWORD,
        TaskLogonType::S4u => TASK_LOGON_S4U,
        TaskLogonType::ServiceAccount => TASK_LOGON_SERVICE_ACCOUNT,
    }
}

fn run_level_of(raw: i32) -> Option<TaskRunLevel> {
    match TASK_RUNLEVEL_TYPE(raw) {
        TASK_RUNLEVEL_LUA => Some(TaskRunLevel::Limited),
        TASK_RUNLEVEL_HIGHEST => Some(TaskRunLevel::Highest),
        _ => None,
    }
}

/// Tên tiếng Anh của 3 tài khoản máy (XML có thể ghi tên thay SID; tên bản địa giải bằng API).
fn well_known_sid(name: &str) -> Option<&'static str> {
    let n = name.trim().to_ascii_lowercase();
    let n = n.strip_prefix(r"nt authority\").unwrap_or(&n);
    match n {
        "system" | "localsystem" => Some("S-1-5-18"),
        "local service" | "localservice" => Some("S-1-5-19"),
        "network service" | "networkservice" => Some("S-1-5-20"),
        _ => None,
    }
}

/// SID của `UserId`/`GroupId` (SID hoặc tên tài khoản); `lookup` giải tên trên máy này.
fn sid_of(id: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let id = id.trim();
    if id.is_empty() {
        None
    } else if is_sid_string(id) {
        Some(id.to_ascii_uppercase())
    } else if let Some(s) = well_known_sid(id) {
        Some(s.to_string())
    } else {
        lookup(id)
    }
}

/// Lý do không thu một task.
#[derive(Debug, PartialEq, Eq)]
enum Skip {
    MicrosoftTree,
    /// Không có chương trình nào trong thư mục cài: không phải task của app (không cảnh báo).
    NotApp,
    /// Có hành động không phải `Exec`, hoặc có chương trình ngoài thư mục cài.
    NotAllExecInApp,
    /// Chương trình/thư mục làm việc/token đối số trông như đường dẫn mà không đổi được sang
    /// đường dẫn logic.
    Unmappable,
    GroupPrincipal,
    UnknownPrincipal,
    Invalid,
    TooLarge,
}

/// Người chạy từ SID (đã giải) của `UserId`/`GroupId`.
fn principal_of(user_sid: Option<&str>, group_sid: Option<&str>) -> Result<TaskPrincipal, Skip> {
    if group_sid.is_some_and(|g| !g.is_empty()) {
        return Err(Skip::GroupPrincipal);
    }
    let u = user_sid
        .filter(|u| !u.is_empty())
        .ok_or(Skip::UnknownPrincipal)?;
    Ok(match u {
        "S-1-5-18" => TaskPrincipal::System,
        "S-1-5-19" => TaskPrincipal::LocalService,
        "S-1-5-20" => TaskPrincipal::NetworkService,
        _ => {
            let sid = Sid(u.to_string());
            check_sid(&sid).map_err(|_| Skip::UnknownPrincipal)?;
            TaskPrincipal::User { sid }
        }
    })
}

/// Giải `%TÊN%` bằng `lookup`; biến không có giữ nguyên.
fn expand_env(s: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                if let Some(v) = lookup(&after[..end]) {
                    out.push_str(&v);
                    rest = &after[end + 1..];
                    continue;
                }
                out.push('%');
                rest = after;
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

fn system_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Đường dẫn: bỏ khoảng trắng và ngoặc kép bao ngoài, `/` → `\`.
fn clean_path(p: &str) -> String {
    let t = p.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t);
    t.replace('/', r"\")
}

fn has_dotdot(p: &str) -> bool {
    p.split('\\').any(|s| s == "..")
}

/// Phần còn lại của `s` sau tiền tố `dir` (không phân biệt hoa thường theo bậc **chặt** của
/// `tos_model::name`, khớp tới ranh giới thư mục), không có `\` đầu; `s == dir` → `""`. Mọi chỗ gọi
/// là "khớp = cấp lòng tin" (thu task của app ở nguồn, thư mục cài trong Program Files) hoặc ánh
/// xạ gốc; P6-3.
fn strip_dir<'a>(s: &'a str, dir: &str) -> Option<&'a str> {
    let dir = dir.strip_prefix(r"\\?\").unwrap_or(dir).replace('/', r"\");
    let dir = dir.trim_end_matches('\\');
    if dir.is_empty() {
        return None;
    }
    let n = dir.chars().count();
    let end = s.char_indices().nth(n).map_or(s.len(), |(i, _)| i);
    if s.chars().count() < n || !eq_name(&s[..end], dir) {
        return None;
    }
    let rest = &s[end..];
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('\\')
    }
}

/// `exe` (đã giải biến môi trường) nằm trong một thư mục của `dirs`.
fn path_in_dirs(exe: &str, dirs: &[PathBuf]) -> bool {
    let exe = clean_path(exe);
    !has_dotdot(&exe)
        && dirs
            .iter()
            .any(|d| strip_dir(&exe, &d.to_string_lossy()).is_some_and(|r| !r.is_empty()))
}

/// `path` nằm trong `dir`; `allow_self`: chính `dir` cũng tính.
fn under(path: &str, dir: &Path, allow_self: bool) -> bool {
    let p = norm_str(path);
    !has_dotdot(&p) && strip_dir(&p, &norm_file(dir)).is_some_and(|r| allow_self || !r.is_empty())
}

/// Đường dẫn thật (đã giải biến) → đường dẫn logic theo gốc dài nhất khớp; không khớp → `None`.
fn to_logical(real: &str, roots: &BTreeMap<PathRoot, String>) -> Option<LogicalPath> {
    let p = clean_path(real);
    if has_dotdot(&p) {
        return None;
    }
    let (root, rel) = roots
        .iter()
        .filter_map(|(root, dir)| strip_dir(&p, dir).map(|rel| (root, dir.len(), rel)))
        .max_by_key(|(_, len, _)| *len)
        .map(|(root, _, rel)| (root.clone(), rel))?;
    LogicalPath::new(root, rel).ok()
}

/// Đường dẫn thật chuẩn hóa như `ApplyContext::app_files`: tuyệt đối, `\`, giữ nguyên chữ (P6-3:
/// chuẩn hóa cú pháp tách khỏi gấp chữ; so bằng `tos_model::name`).
fn norm_file(p: &Path) -> String {
    norm_str(&p.to_string_lossy())
}

fn norm_str(s: &str) -> String {
    let s = clean_path(s);
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.trim_end_matches('\\').to_string()
}

/// Token đối số từ chuỗi đối số của máy nguồn; token trông như đường dẫn mà không đổi được → `None`.
fn tokens_of(
    args: &str,
    roots: &BTreeMap<PathRoot, String>,
    expand: &dyn Fn(&str) -> Option<String>,
) -> Option<Vec<ArgToken>> {
    split_args(args)?
        .into_iter()
        .map(|t| {
            let expanded = expand_env(&t, expand);
            let b = expanded.as_bytes();
            let absolute = b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/');
            let path = if absolute {
                to_logical(&expanded, roots)
            } else {
                None
            };
            match path {
                Some(path) => Some(ArgToken::Path { path }),
                None if looks_like_path(&t) || looks_like_path(&expanded) => None,
                None => Some(ArgToken::Text { value: t }),
            }
        })
        .collect()
}

/// Thông tin một task đọc từ Task Scheduler, trước khi quyết định (thuần, để test).
#[derive(Clone)]
struct RawTask {
    path: String,
    xml: String,
    /// SID của `Principal.UserId`/`GroupId` (đã giải tên), nếu có.
    user_sid: Option<String>,
    group_sid: Option<String>,
    logon: i32,
    run_level: i32,
    enabled: bool,
    /// Tổng số hành động (mọi loại).
    action_total: usize,
    /// Hành động `Exec`, `path`/`working_dir` đã giải biến môi trường; `arguments` nguyên văn.
    exec: Vec<ExecAction>,
}

fn pick_task(
    raw: RawTask,
    install_dirs: &[PathBuf],
    source_roots: &BTreeMap<PathRoot, String>,
    expand: &dyn Fn(&str) -> Option<String>,
) -> Result<TaskPayload, Skip> {
    if is_microsoft_tree(&raw.path) {
        return Err(Skip::MicrosoftTree);
    }
    if !raw.exec.iter().any(|a| path_in_dirs(&a.path, install_dirs)) {
        return Err(Skip::NotApp);
    }
    if raw.exec.len() != raw.action_total
        || !raw.exec.iter().all(|a| path_in_dirs(&a.path, install_dirs))
    {
        return Err(Skip::NotAllExecInApp);
    }
    let mut actions = Vec::with_capacity(raw.exec.len());
    for a in &raw.exec {
        let exe = to_logical(&a.path, source_roots).ok_or(Skip::Unmappable)?;
        let working_dir = match clean_path(&a.working_dir) {
            d if d.is_empty() => None,
            d => Some(to_logical(&d, source_roots).ok_or(Skip::Unmappable)?),
        };
        let args = tokens_of(&a.arguments, source_roots, expand).ok_or(Skip::Unmappable)?;
        actions.push(TaskAction {
            exe,
            args,
            working_dir,
        });
    }
    let principal = principal_of(raw.user_sid.as_deref(), raw.group_sid.as_deref())?;
    let logon_type = logon_of(raw.logon).ok_or(Skip::UnknownPrincipal)?;
    let run_level = run_level_of(raw.run_level).ok_or(Skip::UnknownPrincipal)?;
    let p = TaskPayload {
        path: raw.path,
        xml: raw.xml,
        principal,
        logon_type,
        run_level,
        enabled: raw.enabled,
        actions,
    };
    if payload_size(&p) > MAX_SETTING_PAYLOAD {
        return Err(Skip::TooLarge);
    }
    p.validate().map_err(|_| Skip::Invalid)?;
    Ok(p)
}

// ---- collector (máy nguồn, chỉ đọc) ----

/// Task của các app có thư mục cài `install_dirs` trên máy cục bộ (ADR 0014 mục 4, 8).
///
/// `source_roots`: thư mục thật của các gốc trên máy này (`ProgramFiles` → `C:\Program Files`,
/// `Profile(SID)` → `C:\Users\an`...), để đổi chương trình/thư mục làm việc/token đối số sang
/// `LogicalPath`. Chỉ đọc: `GetFolder`/`GetFolders`/`GetTasks(TASK_ENUM_HIDDEN)`/`get_Xml`/
/// `Definition`. Thư mục hoặc task không đọc được (thiếu quyền) → `tracing::warn!` theo đường
/// dẫn, bỏ qua. Biến môi trường trong đường dẫn giải theo tiến trình đang chạy.
pub fn collect_tasks(
    install_dirs: &[PathBuf],
    source_roots: &BTreeMap<PathRoot, String>,
) -> crate::Result<TaskCollection> {
    let mut out = TaskCollection::default();
    for raw in read_all_tasks()? {
        let path = raw.path.clone();
        match pick_task(raw, install_dirs, source_roots, &system_env) {
            Ok(p) => out.tasks.push(p),
            Err(Skip::MicrosoftTree | Skip::NotApp) => {}
            Err(Skip::TooLarge) => {
                tracing::warn!(task = %path, "scheduled task payload too large, skipped");
                out.skipped_too_large.push(path);
            }
            Err(why) => {
                tracing::warn!(task = %path, reason = ?why, "scheduled task not transferable, skipped");
            }
        }
    }
    Ok(out)
}

/// Mọi task ngoài cây `\Microsoft\`, trên một luồng COM MTA riêng.
fn read_all_tasks() -> crate::Result<Vec<RawTask>> {
    thread::scope(|s| {
        s.spawn(|| {
            let _com = ThreadCom::init()?;
            let service = connect_service()?;
            // SAFETY: COM initialized on this thread; BSTR lives across the call.
            let root = unsafe { service.GetFolder(&BSTR::from(r"\")) }
                .ctx("mở thư mục gốc Task Scheduler")?;
            let mut out = Vec::new();
            walk_folder(&root, r"\", &mut out, 0);
            Ok(out)
        })
        .join()
        .unwrap_or_else(|_| {
            Err(WinError::Invalid(
                "luồng đọc Task Scheduler dừng bất thường".into(),
            ))
        })
    })
}

fn walk_folder(folder: &ITaskFolder, path: &str, out: &mut Vec<RawTask>, depth: u32) {
    if depth > 32 {
        return;
    }
    match read_folder_tasks(folder) {
        Ok(tasks) => {
            for t in tasks {
                match read_task(&t) {
                    Ok(Some(raw)) => out.push(raw),
                    Ok(None) => {}
                    Err(e) => {
                        // SAFETY: COM call on the thread that owns `t`.
                        let p = unsafe { t.Path() }
                            .map(|b| b.to_string())
                            .unwrap_or_default();
                        tracing::warn!(task = %p, error = %e, "cannot read scheduled task, skipped");
                    }
                }
            }
        }
        Err(e) => tracing::warn!(folder = %path, error = %e, "cannot list scheduled tasks"),
    }
    let subs = match sub_folders(folder) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(folder = %path, error = %e, "cannot list task folders");
            return;
        }
    };
    for sub in subs {
        // SAFETY: COM call on the thread that owns `sub`.
        let Ok(sub_path) = (unsafe { sub.Path() }).map(|b| b.to_string()) else {
            continue;
        };
        if is_microsoft_tree(&sub_path) {
            continue;
        }
        walk_folder(&sub, &sub_path, out, depth + 1);
    }
}

fn read_folder_tasks(folder: &ITaskFolder) -> crate::Result<Vec<IRegisteredTask>> {
    // SAFETY: COM calls on the owning thread; the VARIANT index owns no resources.
    unsafe {
        let tasks = folder.GetTasks(TASK_ENUM_HIDDEN.0).ctx("GetTasks")?;
        let n = tasks.Count().ctx("đếm task")?;
        let mut out = Vec::with_capacity(n.max(0) as usize);
        for i in 1..=n {
            out.push(tasks.get_Item(&variant_index(i)).ctx("đọc task")?);
        }
        Ok(out)
    }
}

fn sub_folders(folder: &ITaskFolder) -> crate::Result<Vec<ITaskFolder>> {
    // SAFETY: COM calls on the owning thread; the VARIANT index owns no resources.
    unsafe {
        let subs = folder.GetFolders(0).ctx("GetFolders")?;
        let n = subs.Count().ctx("đếm thư mục task")?;
        let mut out = Vec::with_capacity(n.max(0) as usize);
        for i in 1..=n {
            out.push(subs.get_Item(&variant_index(i)).ctx("đọc thư mục task")?);
        }
        Ok(out)
    }
}

/// Đọc một task; không có hành động `Exec` nào → `None` (không cần đọc XML).
fn read_task(t: &IRegisteredTask) -> crate::Result<Option<RawTask>> {
    // SAFETY: COM calls on the owning thread.
    let (path, def) = unsafe {
        (
            t.Path().ctx("đọc đường dẫn task")?.to_string(),
            t.Definition().ctx("đọc định nghĩa task")?,
        )
    };
    let def = ComTaskDef { def };
    let (action_total, exec) = def.read_actions()?;
    if exec.is_empty() {
        return Ok(None);
    }
    let exec = exec
        .into_iter()
        .map(|a| ExecAction {
            path: clean_path(&expand_env(&a.path, &system_env)),
            working_dir: clean_path(&expand_env(&a.working_dir, &system_env)),
            ..a
        })
        .collect();
    let pr = def.read_principal()?;
    let enabled = def.read_enabled()?;
    // SAFETY: COM call on the owning thread.
    let xml = unsafe { t.Xml() }.ctx("đọc XML task")?.to_string();
    Ok(Some(RawTask {
        path,
        xml,
        user_sid: sid_of(&pr.user_id, &account_sid),
        group_sid: sid_of(&pr.group_id, &account_sid),
        logon: pr.logon,
        run_level: pr.run_level,
        enabled,
        action_total,
        exec,
    }))
}

/// Tên tài khoản → SID dạng chữ trên máy này. Không giải được → `None`.
fn account_sid(name: &str) -> Option<String> {
    let hname = HSTRING::from(name);
    let (mut sid_len, mut dom_len) = (0u32, 0u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: size query with null buffers and zero lengths, as documented; out-params are locals.
    let _ = unsafe {
        LookupAccountNameW(
            None,
            &hname,
            None,
            &mut sid_len,
            None,
            &mut dom_len,
            &mut kind,
        )
    };
    if sid_len == 0 {
        return None;
    }
    let mut sid = vec![0u32; (sid_len as usize).div_ceil(4)];
    let mut domain = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: buffers are at least the sizes passed (SID buffer 4-byte aligned).
    unsafe {
        LookupAccountNameW(
            None,
            &hname,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut dom_len,
            &mut kind,
        )
    }
    .ok()?;
    // SAFETY: the buffer now holds a valid SID written by the call above.
    unsafe { crate::profile::sid_string(PSID(sid.as_mut_ptr().cast())) }.ok()
}

// ---- applier ----

/// Người chạy đọc từ định nghĩa task.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RawPrincipal {
    user_id: String,
    group_id: String,
    logon: i32,
    run_level: i32,
}

/// Một `IExecAction`; `index` là vị trí 1-based trong `ITaskDefinition::Actions`. Không `Debug`:
/// đối số có thể chứa bí mật.
#[derive(Clone, Default, PartialEq, Eq)]
struct ExecAction {
    index: i32,
    path: String,
    arguments: String,
    working_dir: String,
}

/// Task đã đăng ký trên máy đích.
#[derive(Clone, Default)]
struct ExistingTask {
    /// `RegistrationInfo.Source`.
    source: String,
    enabled: bool,
    /// Tổng số hành động (mọi loại).
    total: usize,
    exec: Vec<ExecAction>,
}

/// Kết quả `RegisterTaskDefinition`.
#[derive(Debug, PartialEq, Eq)]
enum Registered {
    /// Thành công; `Some` = mã thành công kèm cảnh báo (`SCHED_S_…`).
    Created(Option<HRESULT>),
    /// Bên khác vừa tạo task cùng đường dẫn.
    AlreadyExists,
}

/// Truy cập Task Scheduler máy đích; bản thật gọi COM, test dùng bản giả trong bộ nhớ.
///
/// Bật/tắt và dừng đi qua đối tượng [`TaskStore::Task`] đã lấy để đọc dấu ([`TaskStore::open`]).
/// Đối tượng đó làm việc **theo đường dẫn**, không theo task đã đọc (đo V-A4.2): task bị xóa rồi
/// đăng ký lại cùng đường dẫn thì lệnh qua đối tượng cũ rơi vào task mới. Vì vậy sau mỗi lần ghi
/// phải đọc lại dấu theo đường dẫn; khác dấu → dừng, không ghi tiếp (xem `activate_with`,
/// `undo_with`). Xóa (`DeleteTask`) cũng chỉ theo tên.
trait TaskStore {
    type Def: TaskDef;
    /// Đối tượng task đã đăng ký (`IRegisteredTask`).
    type Task;
    /// Task đã đăng ký; không có → `None`.
    fn get(&self, path: &str) -> Result<Option<ExistingTask>, ModelError> {
        Ok(self.open(path)?.map(|(_, ex)| ex))
    }
    /// Lấy task (một lần) và đọc nó; không có → `None`.
    fn open(&self, path: &str) -> Result<Option<(Self::Task, ExistingTask)>, ModelError>;
    fn folder_exists(&self, folder: &str) -> Result<bool, ModelError>;
    /// Tạo một thư mục (cha đã có); đã có → `Ok`.
    fn create_folder(&self, folder: &str) -> Result<(), ModelError>;
    /// Xóa thư mục nếu còn và rỗng (không task, kể cả ẩn; không thư mục con).
    fn delete_folder_if_empty(&self, folder: &str) -> Result<(), ModelError>;
    /// `NewTask` + `put_XmlText`.
    fn load(&self, xml: &str) -> Result<Self::Def, ModelError>;
    /// `RegisterTaskDefinition(path, def, TASK_CREATE | TASK_IGNORE_REGISTRATION_TRIGGERS, user,
    /// null, logon)`.
    fn register(
        &self,
        path: &str,
        def: &Self::Def,
        user: &str,
        logon: TaskLogonType,
    ) -> Result<Registered, ModelError>;
    /// `IRegisteredTask::put_Enabled` qua `task` (tác động lên task đang ở đường dẫn của nó).
    fn set_enabled(&self, task: &Self::Task, enabled: bool) -> Result<(), ModelError>;
    /// `IRegisteredTask::Stop` qua `task` (như trên), chờ hết instance tối đa [`STOP_TIMEOUT`];
    /// `false` = còn chạy.
    fn stop_and_wait(&self, task: &Self::Task) -> Result<bool, ModelError>;
    /// Xóa task; không có → `Ok`.
    fn delete_task(&self, path: &str) -> Result<(), ModelError>;
    /// SID có tài khoản trên máy này.
    fn account_exists(&self, sid: &Sid) -> bool;
    /// Tên tài khoản → SID trên máy này.
    fn account_sid(&self, name: &str) -> Option<String>;
    /// Tên tài khoản máy (bản địa) của SID cố định, ví dụ `NT AUTHORITY\SYSTEM`.
    fn machine_account(&self, sid: &str) -> Result<String, ModelError>;
    /// Kiểm đường dẫn theo vai trò (ADR 0014 mục 2.2): bản thật là `guard::check_role` (mở từng
    /// cấp từ gốc ổ không qua liên kết; `Code`: PE, một liên kết cứng). Bản giả trong test dùng
    /// `guard::role_scope` cho phần thuần và chỉ giả phần đọc đĩa.
    fn check_role(
        &self,
        path: &Path,
        role: Role,
        app_files: &BTreeSet<String>,
        install_dir: &str,
    ) -> Result<RoleOk, RoleError>;
}

/// Định nghĩa task chưa đăng ký (`ITaskDefinition`).
trait TaskDef {
    fn principal(&self) -> Result<RawPrincipal, ModelError>;
    fn enabled(&self) -> Result<bool, ModelError>;
    /// (tổng số hành động, các hành động `Exec`).
    fn actions(&self) -> Result<(usize, Vec<ExecAction>), ModelError>;
    fn set_exec_action(&mut self, a: &ExecAction) -> Result<(), ModelError>;
    fn set_user_id(&mut self, sid: &str) -> Result<(), ModelError>;
    /// `UserId` khác rỗng của `LogonTrigger`/`SessionStateChangeTrigger`: (vị trí 1-based, UserId).
    fn trigger_users(&self) -> Result<Vec<(i32, String)>, ModelError>;
    fn set_trigger_user(&mut self, index: i32, sid: &str) -> Result<(), ModelError>;
    fn set_source(&mut self, source: &str) -> Result<(), ModelError>;
    fn set_enabled(&mut self, enabled: bool) -> Result<(), ModelError>;
}

/// `Applier` của `SettingKind::ScheduledTask` (ADR 0014 mục 2.10, 4), `RunContext::Admin`. Lõi
/// đăng ký bằng [`TaskApplier::with_tree_check`] (PR C). Ba đường dùng cùng `store` tiêm qua hàm dựng:
///
/// - Pha `Create` ([`apply_with`]): task luôn đăng ký ở trạng thái tắt. Mỗi [`TaskUndo`] thành
///   `JournalEntry { owner: "scheduled_task", user: None, action: JournalAction::Setting { kind:
///   ScheduledTask, name, undo } }`, ghi **trước** bước tạo tương ứng (mỗi thư mục task, task; bản
///   ghi bảo vệ: ngay khi phát hiện xung đột); `record` lỗi → `Failed`, bước đó chưa làm.
/// - Pha `Activate` ([`activate_with`]): task còn mang dấu `TransferOS:<run_id>` → bật nếu máy
///   nguồn bật (`enabled = true`), không thì giữ tắt; không ghi journal (hoàn tác pha tạo xóa cả
///   task). Lỗi → `Failed` "đã tạo nhưng chưa bật được".
/// - `undo` ([`undo_with`], lặp lại được): task không còn → `Ok`; `Source` khớp dấu → tắt, `Stop`,
///   chờ hết instance tối đa 30 giây (còn → "còn chạy"), xóa; dấu khác mà có hành động trỏ vào thư
///   mục cài → "không chứng minh được sở hữu", không trỏ vào → giữ, `Ok`. Bản ghi bảo vệ không bao
///   giờ xóa gì. Mọi lỗi COM ở hai loại trên → "lỗi khi kiểm/gỡ". Ba loại này thành
///   `ModelError::UndoBlocked { reason, keep: vec![install_dir] }`. Thư mục (`{folder, marker}`):
///   còn và rỗng → xóa. Bản ghi hỏng → `ModelError` thường, không gọi Task Scheduler.
pub struct TaskApplier<S = ComScheduler> {
    store: S,
    tree: Box<TreeCheck>,
}

impl TaskApplier {
    /// Task Scheduler thật ([`ComScheduler`]), kiểm ACL thật (`guard::program_tree_secure`).
    pub fn new() -> Self {
        Self::with_store(ComScheduler::default(), Box::new(program_tree_secure))
    }

    /// Task Scheduler thật, kiểm ACL cây chương trình do lõi tiêm (bản cache theo app trong một lần
    /// áp, PR C).
    pub fn with_tree_check(tree: Box<TreeCheck>) -> Self {
        Self::with_store(ComScheduler::default(), tree)
    }
}

impl Default for TaskApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> TaskApplier<S> {
    /// Task Scheduler và hàm kiểm ACL cây chương trình tiêm vào (test dùng bản giả trong bộ nhớ).
    pub(crate) fn with_store(store: S, tree: Box<TreeCheck>) -> Self {
        Self { store, tree }
    }
}

/// Thân của [`TaskApplier::apply`] (hàm tự do: `TaskStore` là trait nội bộ).
fn apply_item<S: TaskStore>(
    a: &TaskApplier<S>,
    item: &Item,
    ctx: &ApplyContext,
    journal: &mut dyn Journal,
) -> Result<(ItemStatus, String), ModelError> {
    let s = setting_of(item, SettingKind::ScheduledTask)?;
    let p: TaskPayload = decode(&s.payload, "tác vụ của gói")?;
    if p.path != s.name {
        return Err(failed(format!(
            "Tác vụ \"{}\": đường dẫn trong gói không khớp dữ liệu, nên không tạo tác vụ này.",
            s.name
        )));
    }
    match ctx.phase {
        ApplyPhase::Create => {
            let install = ctx.install_dir.as_deref().ok_or_else(|| {
                failed(format!(
                    "Tác vụ \"{}\": chưa biết thư mục cài của ứng dụng trên máy mới, nên không \
                         tạo tác vụ này.",
                    s.name
                ))
            })?;
            let target = TaskTarget {
                install_dir: Path::new(install),
                app_files: &ctx.app_files,
                tree: a.tree.as_ref(),
                run_id: &ctx.run_id,
            };
            let o = apply_with(&a.store, &p, ctx, &target, &mut |u| {
                journal.record(JournalEntry {
                    owner: NAME.into(),
                    user: None,
                    action: JournalAction::Setting {
                        kind: SettingKind::ScheduledTask,
                        name: s.name.clone(),
                        undo: encode(&u)?,
                    },
                })
            })?;
            Ok((o.status, o.message))
        }
        ApplyPhase::Activate => {
            activate_with(&a.store, &p, &ctx.run_id)?;
            let message = if p.enabled {
                format!("Đã bật tác vụ \"{}\".", p.path)
            } else {
                format!("Tác vụ \"{}\" giữ trạng thái tắt như trên máy cũ.", p.path)
            };
            Ok((ItemStatus::Done, message))
        }
    }
}

impl<S: TaskStore> Applier for TaskApplier<S> {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::ScheduledTask)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let r = to_result(item, apply_item(self, item, ctx, journal));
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
            "scheduled task item applied"
        );
        r
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::ScheduledTask)?;
        let u: TaskUndo = decode(undo, "hoàn tác tác vụ")?;
        undo_with(&self.store, &u).map_err(|e| match e {
            TaskError::Blocked { reason, keep } => ModelError::UndoBlocked {
                reason,
                keep: vec![keep],
            },
            TaskError::Failed(e) => e,
        })
    }
}

fn failed(msg: String) -> ModelError {
    ModelError::Other(msg)
}

/// Câu `Failed` cho lỗi kiểm vai trò (mục 2.2), theo vai trò và biến thể của `guard::RoleError`.
fn role_failed(path: &str, role: Role, e: RoleError) -> ModelError {
    let what = match role {
        Role::Code if e == RoleError::NotCopied => {
            return failed(format!(
                "Chưa chép được chương trình mà tác vụ \"{path}\" cần chạy, nên không tạo tác vụ \
                 này."
            ));
        }
        Role::Code => format!("Chương trình mà tác vụ \"{path}\" cần chạy"),
        Role::Dir => format!("Thư mục làm việc của tác vụ \"{path}\""),
        _ => format!("Một tệp hoặc thư mục trong lệnh của tác vụ \"{path}\""),
    };
    let why = match e {
        RoleError::NotCopied => "chưa có trên máy mới",
        RoleError::OutsideInstall => "nằm ngoài thư mục cài của ứng dụng",
        RoleError::Reparse => "đi qua liên kết (junction/symlink)",
        RoleError::NotPe | RoleError::BadHeader => "không phải tệp chương trình Windows hợp lệ",
        RoleError::MultiLink => "có nhiều liên kết cứng (có thể bị thay qua tên khác)",
        RoleError::Io => "không đọc được",
    };
    failed(format!("{what} {why}, nên không tạo tác vụ này."))
}

fn outcome(status: ItemStatus, message: String) -> TaskApplyOutcome {
    TaskApplyOutcome {
        status,
        message,
        conflict: false,
    }
}

/// SID đích của SID user nguồn: theo `sid_map`; không có ánh xạ nhưng tài khoản có trên máy đích
/// (user domain giữ SID) → giữ; không thì `None`.
fn target_sid<S: TaskStore>(store: &S, ctx: &ApplyContext, sid: &Sid) -> Option<Sid> {
    match ctx.sid_map.get(sid) {
        Some(t) => Some(t.clone()),
        None if store.account_exists(sid) => Some(sid.clone()),
        None => None,
    }
}

/// Người chạy trong XML vừa nạp khớp payload: không nhóm, kiểu đăng nhập, run level, và `UserId`
/// giải ra SID nguồn hoặc SID đích. Tên user không giải được trên máy đích (tên user của máy
/// nguồn, `MÁYCŨ\tên`) được chấp nhận với principal `user`.
fn principal_matches<S: TaskStore>(
    store: &S,
    ctx: &ApplyContext,
    p: &TaskPayload,
    raw: &RawPrincipal,
) -> bool {
    if !raw.group_id.trim().is_empty()
        || logon_of(raw.logon) != Some(p.logon_type)
        || run_level_of(raw.run_level) != Some(p.run_level)
        || raw.user_id.trim().is_empty()
    {
        return false;
    }
    let found = sid_of(&raw.user_id, &|n| store.account_sid(n));
    match (&p.principal, found) {
        (TaskPrincipal::User { sid }, Some(s)) => {
            s.eq_ignore_ascii_case(&sid.0)
                || target_sid(store, ctx, sid).is_some_and(|t| s.eq_ignore_ascii_case(&t.0))
        }
        (TaskPrincipal::User { .. }, None) => true,
        (machine, Some(s)) => machine.machine_sid() == Some(s.as_str()),
        (_, None) => false,
    }
}

/// Hành động đã giải trên máy đích.
struct Resolved {
    exe: PathBuf,
    /// Đối số đã giải (token `path` thành đường dẫn thật); không log.
    args: Vec<String>,
    dir: Option<PathBuf>,
}

fn resolve_actions(p: &TaskPayload, ctx: &ApplyContext) -> Result<Vec<Resolved>, ModelError> {
    p.actions
        .iter()
        .map(|a| {
            let args = a
                .args
                .iter()
                .map(|t| match t {
                    ArgToken::Text { value } => Ok(value.clone()),
                    ArgToken::Path { path } => {
                        Ok(ctx.resolve(path)?.to_string_lossy().into_owned())
                    }
                })
                .collect::<Result<Vec<_>, ModelError>>()?;
            Ok(Resolved {
                exe: ctx.resolve(&a.exe)?,
                args,
                dir: a.working_dir.as_ref().map(|d| ctx.resolve(d)).transpose()?,
            })
        })
        .collect()
}

/// Phần chạy quyền cao (ADR 0014 mục 2.2a): tài khoản máy, hoặc user với `run_level = highest`.
pub(crate) fn runs_elevated(p: &TaskPayload) -> bool {
    p.principal.is_machine() || p.run_level == TaskRunLevel::Highest
}

// ---- "trỏ vào thư mục cài" (ADR 0014 mục 2.4): hàm chung của `guard.rs` (W0) ----

/// Một hành động `Exec` trên máy đích có trỏ vào thư mục cài: chương trình, thư mục làm việc
/// ([`points_into_path_with`], không tách), hay một đối số trông như đường dẫn hoặc có `\`
/// ([`points_into_args_with`]). Đối số không trông như đường dẫn (`/q`, `-service`) không xét.
fn action_points_into(
    e: &ExecAction,
    install_dir: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> bool {
    let check = |s: &str| points_into_path_with(s, install_dir, env);
    (!e.path.trim().is_empty() && check(&e.path))
        || (!e.working_dir.trim().is_empty() && check(&e.working_dir))
        || points_into_args_with(&e.arguments, install_dir, env)
}

/// Phần chung của hoàn tác bản ghi task và bản ghi bảo vệ: mọi lỗi → `Blocked` giữ thư mục cài.
struct UndoCheck<'a> {
    path: &'a str,
    keep: PathBuf,
    install_dir: &'a str,
}

impl<'a> UndoCheck<'a> {
    fn new(path: &'a str, install_dir: &'a str) -> Result<Self, TaskError> {
        check_task_path(path)?;
        normalize_path_with(install_dir, &system_env)
            .filter(|c| c.len() >= 2)
            .ok_or_else(|| {
                failed(format!(
                    "Bản ghi hoàn tác của tác vụ \"{path}\" có thư mục cài không hợp lệ."
                ))
            })?;
        Ok(Self {
            path,
            keep: PathBuf::from(install_dir),
            install_dir,
        })
    }

    fn blocked(&self, reason: String) -> TaskError {
        TaskError::Blocked {
            reason,
            keep: self.keep.clone(),
        }
    }

    /// Lỗi khi kiểm/gỡ: thao tác `op` lỗi, chưa biết task còn chạy hay của ai.
    fn check<T>(&self, op: &str, r: Result<T, ModelError>) -> Result<T, TaskError> {
        r.map_err(|e| self.blocked(check_failed(op, self.path, &e.to_string())))
    }

    fn running(&self) -> TaskError {
        self.blocked(format!(
            "Tác vụ \"{}\" còn chạy: dừng nó rồi chạy lại hoàn tác.",
            self.path
        ))
    }

    /// Dấu đổi giữa chừng: lệnh tắt/dừng vừa gửi có thể đã rơi vào task thay vào (V-A4.2).
    fn replaced(&self) -> TaskError {
        self.blocked(format!(
            "Tác vụ \"{}\" bị thay bằng tác vụ khác trong lúc hoàn tác: tác vụ mới không mang dấu \
             của Transfer OS và có thể đã bị tắt hoặc dừng nhầm. Hãy kiểm tra tác vụ đó rồi chạy \
             lại hoàn tác.",
            self.path
        ))
    }

    fn not_owned(&self) -> TaskError {
        self.blocked(format!(
            "Tác vụ \"{}\" trỏ vào thư mục cài của ứng dụng nhưng không mang dấu của Transfer OS: tự \
             kiểm tra và xóa nó nếu không cần, rồi chạy lại hoàn tác.",
            self.path
        ))
    }

    /// Task có thể đang dùng thư mục cài: có hành động không phải `Exec` (không kiểm được), hoặc
    /// một hành động `Exec` trỏ vào.
    fn uses_install_dir(&self, ex: &ExistingTask) -> bool {
        ex.total != ex.exec.len()
            || ex
                .exec
                .iter()
                .any(|e| action_points_into(e, self.install_dir, &system_env))
    }

    /// Task không mang dấu của lần chạy: trỏ vào thư mục cài → "không chứng minh được sở hữu";
    /// không → giữ, `Ok`. Không bao giờ ghi gì.
    fn foreign(&self, ex: &ExistingTask) -> Result<(), TaskError> {
        if self.uses_install_dir(ex) {
            return Err(self.not_owned());
        }
        tracing::warn!(task = %self.path, "scheduled task not created by this run, kept");
        Ok(())
    }
}

/// Lý do loại "lỗi khi kiểm/gỡ"; `error` có mã HRESULT/Win32 (hiển thị của `WinError::Api`).
fn check_failed(op: &str, path: &str, error: &str) -> String {
    format!("Không {op} được tác vụ \"{path}\": {error}; kiểm tra rồi chạy lại hoàn tác.")
}

/// Pha tạo (ADR 0014 mục 4) với `store` đã tiêm. Thứ tự: kiểm payload → task cùng đường dẫn có →
/// xung đột (`Manual`, ghi [`TaskGuard`]) → `password` → `Manual` → mục 2.2 (`check_role`:
/// chương trình `Code`, thư mục làm việc `Dir`, token `path` `ArgPath`; không đạt → `Err` =
/// `Failed`) → mục 2.2a nếu chạy quyền cao (không đạt → `Manual`) → nạp XML, đối chiếu payload
/// (lệch → `Failed`) → sửa qua COM → mỗi thư mục thiếu: `record` rồi tạo → `record` task rồi đăng
/// ký ở trạng thái tắt ("đã có" → xung đột).
fn apply_with<S: TaskStore>(
    store: &S,
    p: &TaskPayload,
    ctx: &ApplyContext,
    target: &TaskTarget<'_>,
    record: &mut dyn FnMut(TaskUndo) -> Result<(), ModelError>,
) -> Result<TaskApplyOutcome, ModelError> {
    p.validate()?;
    let marker = marker_of(target.run_id)?;
    let install = target.install_dir;
    let install_str = install.to_string_lossy().into_owned();
    let manual = |why: &str| {
        Ok(outcome(
            ItemStatus::Manual,
            format!(
                "Không tự tạo tác vụ \"{}\": {why} Hãy tạo lại tác vụ này bằng tay nếu vẫn cần.",
                p.path
            ),
        ))
    };
    // Mục 2.3: task cùng tên luôn là xung đột.
    if store.get(&p.path)?.is_some() {
        return conflict(p, &install_str, record);
    }
    if p.logon_type == TaskLogonType::Password {
        return manual(
            "tác vụ chạy cả khi đã đăng xuất nhờ mật khẩu đã lưu, mà mật khẩu không chuyển \
             sang máy mới được.",
        );
    }
    let resolved = resolve_actions(p, ctx)?;

    // Mục 2.2 (trước mọi kiểm quyền cao): chỉ trỏ vào file của chính app, vừa chép xong.
    for (a, r) in p.actions.iter().zip(&resolved) {
        store
            .check_role(&r.exe, Role::Code, target.app_files, &install_str)
            .map_err(|e| role_failed(&p.path, Role::Code, e))?;
        if let Some(d) = &r.dir {
            store
                .check_role(d, Role::Dir, target.app_files, &install_str)
                .map_err(|e| role_failed(&p.path, Role::Dir, e))?;
        }
        for (t, s) in a.args.iter().zip(&r.args) {
            if let ArgToken::Path { .. } = t {
                store
                    .check_role(Path::new(s), Role::ArgPath, target.app_files, &install_str)
                    .map_err(|e| role_failed(&p.path, Role::ArgPath, e))?;
            }
        }
    }

    // Mục 2.2a: phần chạy quyền cao.
    if runs_elevated(p) {
        let in_program_files = [PathRoot::ProgramFiles, PathRoot::ProgramFilesX86]
            .iter()
            .filter_map(|r| ctx.roots.get(r))
            .any(|root| under(&install_str, Path::new(root), false));
        if !in_program_files {
            return manual(
                "tác vụ chạy với quyền cao nhưng ứng dụng không cài trong Program Files.",
            );
        }
        if resolved.iter().any(|r| is_interpreter(&r.exe)) {
            return manual(
                "tác vụ chạy với quyền cao qua trình thông dịch (như cmd, powershell), nên không \
                 kiểm được thứ sẽ chạy.",
            );
        }
        let outside = p.actions.iter().zip(&resolved).any(|(a, r)| {
            let args: Vec<ResolvedArg<'_>> = a
                .args
                .iter()
                .zip(&r.args)
                .map(|(t, s)| match t {
                    ArgToken::Path { .. } => ResolvedArg::Path(Path::new(s)),
                    ArgToken::Text { value } => ResolvedArg::Text(value),
                })
                .collect();
            elevated_args_ok(&args, &install_str).is_err()
        });
        if outside {
            return manual(
                "tác vụ chạy với quyền cao nhưng đối số trỏ ra ngoài thư mục cài của ứng dụng.",
            );
        }
        // Lỗi khi kiểm cũng tính là không đạt.
        if !(target.tree)(install).is_ok_and(|v| v.secure) {
            return manual(
                "tác vụ chạy với quyền cao nhưng quyền tệp chương trình cho phép người dùng thường \
                 sửa.",
            );
        }
    }

    // Nạp XML rồi đối chiếu với payload (không tin metadata riêng).
    let mut def = store.load(&p.xml)?;
    let mismatch = || {
        failed(format!(
            "Dữ liệu của tác vụ \"{}\" trong gói không nhất quán, nên không tạo tác vụ này.",
            p.path
        ))
    };
    let (total, exec) = def.actions()?;
    if total != exec.len() || exec.len() != p.actions.len() || def.enabled()? != p.enabled {
        return Err(mismatch());
    }
    if !principal_matches(store, ctx, p, &def.principal()?) {
        return Err(mismatch());
    }

    // Sửa qua COM. Chương trình luôn trong ngoặc kép (mục 2.1; đường dẫn Windows không có `"`).
    for (cur, r) in exec.iter().zip(&resolved) {
        def.set_exec_action(&ExecAction {
            index: cur.index,
            path: format!("\"{}\"", r.exe.to_string_lossy()),
            arguments: join_args(&r.args),
            working_dir: r
                .dir
                .as_ref()
                .map(|d| d.to_string_lossy().into_owned())
                .unwrap_or_default(),
        })?;
    }
    let no_account = || {
        failed(format!(
            "Máy mới chưa có tài khoản ứng với người dùng chạy tác vụ \"{}\", nên không tạo tác \
             vụ này.",
            p.path
        ))
    };
    let user = match &p.principal {
        TaskPrincipal::User { sid } => {
            let t = target_sid(store, ctx, sid).ok_or_else(no_account)?;
            check_sid(&t)?;
            def.set_user_id(&t.0)?;
            t.0
        }
        machine => store.machine_account(machine.machine_sid().unwrap_or_default())?,
    };
    for (i, id) in def.trigger_users()? {
        let sid = sid_of(&id, &|n| store.account_sid(n))
            .map(Sid)
            .and_then(|s| {
                ctx.sid_map
                    .get(&s)
                    .cloned()
                    .or_else(|| store.account_exists(&s).then_some(s))
            })
            .ok_or_else(no_account)?;
        def.set_trigger_user(i, &sid.0)?;
    }
    def.set_source(&marker)?;
    def.set_enabled(false)?;

    // Thư mục task còn thiếu: mỗi cấp một bản ghi, ghi trước khi tạo.
    let mut missing = false;
    for f in parent_folders(&p.path) {
        missing = missing || !store.folder_exists(&f)?;
        if missing {
            record(TaskUndo::Folder(FolderCreated {
                folder: f.clone(),
                marker: marker.clone(),
            }))?;
            store.create_folder(&f)?;
        }
    }
    record(TaskUndo::Task(TaskCreated {
        path: p.path.clone(),
        marker,
        install_dir: install_str.clone(),
    }))?;
    let warning = match store.register(&p.path, &def, &user, p.logon_type)? {
        Registered::Created(w) => w,
        Registered::AlreadyExists => return conflict(p, &install_str, record),
    };
    let mut msg = if p.enabled {
        format!(
            "Đã tạo tác vụ \"{}\" ở trạng thái tắt; tác vụ sẽ được bật sau khi chép xong ứng dụng.",
            p.path
        )
    } else {
        format!(
            "Đã tạo tác vụ \"{}\". Tác vụ đang tắt, giống trên máy cũ.",
            p.path
        )
    };
    match warning {
        None => {}
        Some(SCHED_S_BATCH_LOGON_PROBLEM) => msg.push_str(
            " Windows cảnh báo tài khoản chạy tác vụ có thể thiếu quyền đăng nhập dạng tác vụ \
             nền; tác vụ có thể không chạy được.",
        ),
        Some(SCHED_S_SOME_TRIGGERS_FAILED) => {
            msg.push_str(" Windows cảnh báo một số điều kiện kích hoạt của tác vụ không bật được.")
        }
        Some(hr) => msg.push_str(&format!(
            " Windows báo cảnh báo khi tạo tác vụ (mã 0x{:08X}).",
            hr.0
        )),
    }
    Ok(outcome(ItemStatus::Done, msg))
}

/// Xung đột (mục 2.3): ghi bản ghi bảo vệ (không nhận sở hữu), trả `Manual`.
fn conflict(
    p: &TaskPayload,
    install_dir: &str,
    record: &mut dyn FnMut(TaskUndo) -> Result<(), ModelError>,
) -> Result<TaskApplyOutcome, ModelError> {
    record(TaskUndo::Guard(TaskGuard {
        guard: p.path.clone(),
        install_dir: install_dir.to_string(),
    }))?;
    Ok(TaskApplyOutcome {
        status: ItemStatus::Manual,
        message: format!(
            "Máy mới đã có tác vụ \"{}\" cùng tên, nên không tạo đè. Hãy kiểm tra tác vụ đó bằng \
             tay.",
            p.path
        ),
        conflict: true,
    })
}

/// Pha bật (ADR 0014 mục 2.10, 4) với `store` đã tiêm: lấy task, dấu khớp → bật qua đối tượng đó,
/// rồi đọc lại dấu theo đường dẫn (đối tượng làm việc theo đường dẫn, xem [`TaskStore`]). Không ghi
/// journal.
fn activate_with<S: TaskStore>(store: &S, p: &TaskPayload, run_id: &str) -> Result<(), ModelError> {
    check_task_path(&p.path)?;
    let marker = marker_of(run_id)?;
    let not_enabled = |e: ModelError| {
        failed(format!(
            "Đã tạo tác vụ \"{}\" nhưng chưa bật được: {e}. Hãy bật tác vụ bằng tay.",
            p.path
        ))
    };
    let foreign = |extra: &str| {
        failed(format!(
            "Đã tạo tác vụ \"{}\" nhưng chưa bật được: tác vụ trên máy mới không còn là tác vụ do \
             lần chuyển này tạo.{extra}",
            p.path
        ))
    };
    let gone = || {
        failed(format!(
            "Đã tạo tác vụ \"{}\" nhưng chưa bật được: không còn tác vụ này trên máy mới.",
            p.path
        ))
    };
    match store.open(&p.path).map_err(not_enabled)? {
        Some((task, ex)) if ex.source == marker => {
            // Chạy lại pha bật: đã bật thì không ghi nữa.
            if p.enabled && !ex.enabled {
                store.set_enabled(&task, true).map_err(not_enabled)?;
                // shortcut: Task Scheduler không có thao tác nguyên tử theo đối tượng, nên task bị
                // thay ngay trước lệnh bật vẫn bị bật rồi mới bị phát hiện ở đây; chỉ đóng được
                // khi Windows có API ghi theo đối tượng.
                match store.get(&p.path).map_err(not_enabled)? {
                    Some(again) if again.source == marker => {}
                    Some(_) => {
                        return Err(foreign(
                            " Lệnh bật có thể đã rơi vào tác vụ mới cùng tên: hãy kiểm tra tác vụ \
                             đó.",
                        ));
                    }
                    None => return Err(gone()),
                }
            }
            Ok(())
        }
        Some(_) => Err(foreign("")),
        None => Err(gone()),
    }
}

fn undo_with<S: TaskStore>(store: &S, u: &TaskUndo) -> Result<(), TaskError> {
    match u {
        TaskUndo::Task(t) => {
            check_marker(&t.marker)?;
            let c = UndoCheck::new(&t.path, &t.install_dir)?;
            let Some((task, ex)) = c.check("mở", store.open(&t.path))? else {
                return Ok(());
            };
            if ex.source != t.marker {
                return c.foreign(&ex);
            }
            // `task` làm việc theo đường dẫn (V-A4.2): sau mỗi lệnh ghi đọc lại dấu; bị thay →
            // chặn, không ghi tiếp; không còn → xong.
            // shortcut: Task Scheduler không có thao tác nguyên tử theo đối tượng, nên task bị
            // thay ngay trước một lệnh ghi vẫn nhận đúng lệnh đó (tắt, dừng, hay xóa vì
            // `DeleteTask` chỉ nhận tên) rồi mới bị phát hiện; chỉ đóng được khi Windows có API
            // ghi theo đối tượng.
            let still_ours = || -> Result<bool, TaskError> {
                match c.check("mở lại", store.get(&t.path))? {
                    Some(again) if again.source == t.marker => Ok(true),
                    Some(_) => Err(c.replaced()),
                    None => Ok(false),
                }
            };
            c.check("tắt", store.set_enabled(&task, false))?;
            if !still_ours()? {
                return Ok(());
            }
            let stopped = c.check("dừng", store.stop_and_wait(&task))?;
            drop(task);
            if !still_ours()? {
                return Ok(());
            }
            if !stopped {
                return Err(c.running());
            }
            c.check("xóa", store.delete_task(&t.path))?;
        }
        TaskUndo::Guard(g) => {
            let c = UndoCheck::new(&g.guard, &g.install_dir)?;
            if let Some(ex) = c.check("mở", store.get(&g.guard))?
                && c.uses_install_dir(&ex)
            {
                return Err(c.not_owned());
            }
        }
        TaskUndo::Folder(f) => {
            check_task_path(&f.folder)?;
            check_marker(&f.marker)?;
            store.delete_folder_if_empty(&f.folder)?;
        }
    }
    Ok(())
}

// ---- COM ----

/// COM trên luồng hiện tại: MTA nếu luồng chưa khởi tạo; luồng đã là STA thì dùng luôn.
struct ThreadCom {
    uninit: bool,
}

impl ThreadCom {
    fn init() -> crate::Result<Self> {
        // SAFETY: no pointers passed; balanced by Drop only when it succeeded.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            return Ok(Self { uninit: false });
        }
        hr.ok().ctx("CoInitializeEx")?;
        Ok(Self { uninit: true })
    }
}

impl Drop for ThreadCom {
    fn drop(&mut self) {
        if self.uninit {
            // SAFETY: balances the successful CoInitializeEx on this same thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// `VARIANT` `VT_I4` (chỉ số 1-based của tập hợp COM).
fn variant_index(i: i32) -> VARIANT {
    let mut v = VARIANT::default();
    // SAFETY: writes plain-data fields of a zeroed VARIANT; VT_I4 owns no resources.
    unsafe {
        let inner = &mut *v.Anonymous.Anonymous;
        inner.vt = VT_I4;
        inner.Anonymous.lVal = i;
    }
    v
}

/// `VARIANT` `VT_BSTR` sở hữu chuỗi; drop = giải phóng BSTR.
struct BstrVariant(VARIANT);

impl BstrVariant {
    fn new(s: &str) -> Self {
        let mut v = VARIANT::default();
        // SAFETY: fills a zeroed VARIANT as VT_BSTR; the BSTR is owned here and freed in Drop.
        unsafe {
            let inner = &mut *v.Anonymous.Anonymous;
            inner.vt = VT_BSTR;
            inner.Anonymous.bstrVal = ManuallyDrop::new(BSTR::from(s));
        }
        Self(v)
    }
}

impl Drop for BstrVariant {
    fn drop(&mut self) {
        // SAFETY: built by `new` as VT_BSTR with an owned BSTR, dropped exactly once here.
        unsafe { ManuallyDrop::drop(&mut (*self.0.Anonymous.Anonymous).Anonymous.bstrVal) };
    }
}

fn connect_service() -> crate::Result<ITaskService> {
    // SAFETY: COM is initialized on the calling thread; empty VARIANTs = local machine, caller's
    // identity.
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
            .ctx("mở Task Scheduler")?;
        let empty = VARIANT::default();
        service
            .Connect(&empty, &empty, &empty, &empty)
            .ctx("kết nối Task Scheduler")?;
        Ok(service)
    }
}

fn is_not_found(e: &windows::core::Error) -> bool {
    let c: HRESULT = e.code();
    c == ERROR_FILE_NOT_FOUND.to_hresult() || c == ERROR_PATH_NOT_FOUND.to_hresult()
}

fn api(what: String, source: windows::core::Error) -> ModelError {
    WinError::Api { what, source }.into()
}

/// Task Scheduler máy cục bộ. Trường drop theo thứ tự khai báo: giao diện COM trước, `_com` sau.
struct ComTaskStore {
    service: ITaskService,
    root: ITaskFolder,
    _com: ThreadCom,
}

impl ComTaskStore {
    fn connect() -> crate::Result<Self> {
        let com = ThreadCom::init()?;
        let service = connect_service()?;
        // SAFETY: COM initialized on this thread; BSTR lives across the call.
        let root =
            unsafe { service.GetFolder(&BSTR::from(r"\")) }.ctx("mở thư mục gốc Task Scheduler")?;
        Ok(Self {
            service,
            root,
            _com: com,
        })
    }

    fn get_task(&self, path: &str) -> Result<Option<IRegisteredTask>, ModelError> {
        // SAFETY: COM call on the owning thread; BSTR lives across the call.
        match unsafe { self.root.GetTask(&BSTR::from(path)) } {
            Ok(t) => Ok(Some(t)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(api(format!("mở tác vụ {path}"), e)),
        }
    }

    fn get_folder(&self, folder: &str) -> Result<Option<ITaskFolder>, ModelError> {
        // SAFETY: COM call on the owning thread; BSTR lives across the call.
        match unsafe { self.service.GetFolder(&BSTR::from(folder)) } {
            Ok(f) => Ok(Some(f)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(api(format!("mở thư mục tác vụ {folder}"), e)),
        }
    }
}

/// Task đã đăng ký của Task Scheduler thật và đường dẫn đã dùng để lấy nó.
struct ComTask {
    t: IRegisteredTask,
    path: String,
}

impl TaskStore for ComTaskStore {
    type Def = ComTaskDef;
    type Task = ComTask;

    fn open(&self, path: &str) -> Result<Option<(ComTask, ExistingTask)>, ModelError> {
        let Some(t) = self.get_task(path)? else {
            return Ok(None);
        };
        let mut source = BSTR::new();
        // SAFETY: COM calls on the owning thread; `source` is an owned out-BSTR.
        let (def, enabled) = unsafe {
            let def = t.Definition().ctx(format!("đọc tác vụ {path}"))?;
            def.RegistrationInfo()
                .and_then(|r| r.Source(&mut source))
                .ctx(format!("đọc nguồn của tác vụ {path}"))?;
            let enabled = t.Enabled().ctx(format!("đọc trạng thái tác vụ {path}"))?;
            (ComTaskDef { def }, enabled != VARIANT_FALSE)
        };
        let (total, exec) = def.read_actions()?;
        let ex = ExistingTask {
            source: source.to_string(),
            enabled,
            total,
            exec,
        };
        Ok(Some((
            ComTask {
                t,
                path: path.to_string(),
            },
            ex,
        )))
    }

    fn folder_exists(&self, folder: &str) -> Result<bool, ModelError> {
        Ok(self.get_folder(folder)?.is_some())
    }

    fn create_folder(&self, folder: &str) -> Result<(), ModelError> {
        // SAFETY: COM call on the owning thread; BSTR and the empty VARIANT (default SDDL) live
        // across the call.
        match unsafe {
            self.root
                .CreateFolder(&BSTR::from(folder), &VARIANT::default())
        } {
            Ok(_) => Ok(()),
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(()),
            Err(e) => Err(api(format!("tạo thư mục tác vụ {folder}"), e)),
        }
    }

    fn delete_folder_if_empty(&self, folder: &str) -> Result<(), ModelError> {
        let Some(f) = self.get_folder(folder)? else {
            return Ok(());
        };
        // SAFETY: COM calls on the owning thread.
        let (tasks, subs) = unsafe {
            (
                f.GetTasks(TASK_ENUM_HIDDEN.0)
                    .and_then(|t| t.Count())
                    .ctx("đếm tác vụ")?,
                f.GetFolders(0)
                    .and_then(|s| s.Count())
                    .ctx("đếm thư mục tác vụ")?,
            )
        };
        if tasks != 0 || subs != 0 {
            return Ok(());
        }
        // SAFETY: COM call on the owning thread; BSTR lives across the call.
        match unsafe { self.root.DeleteFolder(&BSTR::from(folder), 0) } {
            Ok(()) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(api(format!("xóa thư mục tác vụ {folder}"), e)),
        }
    }

    fn load(&self, xml: &str) -> Result<ComTaskDef, ModelError> {
        // SAFETY: COM calls on the owning thread; BSTR lives across the call.
        let def = unsafe {
            let def = self.service.NewTask(0).ctx("tạo định nghĩa tác vụ")?;
            def.SetXmlText(&BSTR::from(xml))
                .ctx("nạp nội dung tác vụ")?;
            def
        };
        Ok(ComTaskDef { def })
    }

    fn register(
        &self,
        path: &str,
        def: &ComTaskDef,
        user: &str,
        logon: TaskLogonType,
    ) -> Result<Registered, ModelError> {
        let bpath = BSTR::from(path);
        let user = BstrVariant::new(user);
        let empty = VARIANT::default();
        let mut out: *mut c_void = std::ptr::null_mut();
        // Gọi thẳng vtable để thấy mã thành công kèm cảnh báo (`SCHED_S_…`), wrapper bỏ mất.
        // SAFETY: same ABI as the generated wrapper: BSTR and VARIANTs are passed by bitwise copy
        // and stay owned here (freed after the call); `out` receives an owned IRegisteredTask.
        let hr = unsafe {
            (Interface::vtable(&self.root).RegisterTaskDefinition)(
                Interface::as_raw(&self.root),
                std::mem::transmute_copy(&bpath),
                Interface::as_raw(&def.def),
                TASK_CREATE.0 | TASK_IGNORE_REGISTRATION_TRIGGERS.0,
                std::mem::transmute_copy(&user.0),
                std::mem::transmute_copy(&empty),
                logon_raw(logon),
                std::mem::transmute_copy(&empty),
                &mut out,
            )
        };
        if !out.is_null() {
            // SAFETY: `out` is an owned interface pointer from the call; released once by drop.
            drop(unsafe { IRegisteredTask::from_raw(out) });
        }
        if hr == ERROR_ALREADY_EXISTS.to_hresult() {
            return Ok(Registered::AlreadyExists);
        }
        hr.ok().ctx(format!("đăng ký tác vụ {path}"))?;
        Ok(Registered::Created((hr != HRESULT(0)).then_some(hr)))
    }

    fn set_enabled(&self, task: &ComTask, enabled: bool) -> Result<(), ModelError> {
        let (t, path) = (&task.t, &task.path);
        let v = if enabled { VARIANT_TRUE } else { VARIANT_FALSE };
        // SAFETY: COM call on the owning thread.
        unsafe { t.SetEnabled(v) }.ctx(format!("bật/tắt tác vụ {path}"))?;
        Ok(())
    }

    fn stop_and_wait(&self, task: &ComTask) -> Result<bool, ModelError> {
        let (t, path) = (&task.t, &task.path);
        // SAFETY: COM call on the owning thread.
        unsafe { t.Stop(0) }.ctx(format!("dừng tác vụ {path}"))?;
        let start = Instant::now();
        loop {
            // SAFETY: COM calls on the owning thread.
            let running = unsafe { t.GetInstances(0).and_then(|c| c.Count()) }
                .ctx(format!("đếm lần chạy của tác vụ {path}"))?;
            if running == 0 {
                return Ok(true);
            }
            if start.elapsed() >= STOP_TIMEOUT {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn delete_task(&self, path: &str) -> Result<(), ModelError> {
        // SAFETY: COM call on the owning thread; BSTR lives across the call.
        match unsafe { self.root.DeleteTask(&BSTR::from(path), 0) } {
            Ok(()) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(api(format!("xóa tác vụ {path}"), e)),
        }
    }

    fn account_exists(&self, sid: &Sid) -> bool {
        crate::profile::lookup_account(&sid.0).is_ok()
    }

    fn account_sid(&self, name: &str) -> Option<String> {
        account_sid(name)
    }

    fn machine_account(&self, sid: &str) -> Result<String, ModelError> {
        Ok(crate::profile::lookup_account(sid)?)
    }

    fn check_role(
        &self,
        path: &Path,
        role: Role,
        app_files: &BTreeSet<String>,
        install_dir: &str,
    ) -> Result<RoleOk, RoleError> {
        check_role(path, role, app_files, install_dir)
    }
}

/// Task `path` (đường dẫn đầy đủ, ví dụ `\Microsoft\Windows\Defrag\ScheduledDefrag`) đã đăng ký trên
/// máy này: planner dò "máy đích đã có task cùng tên" (ADR 0014 mục 2.3, 7; PR C2). Chỉ đọc (`Connect`
/// + `GetTask`). Không có (kể cả thư mục cha) → `Ok(false)`; lỗi khác → `Err`. Nối COM trên luồng gọi.
pub fn exists(path: &str) -> Result<bool, ModelError> {
    Ok(ComTaskStore::connect()?.get_task(path)?.is_some())
}

/// Task Scheduler thật của [`TaskApplier`]: nối COM (`ComTaskStore::connect`, chỗ duy nhất nối
/// COM của bộ áp) ở lần dùng đầu, giữ kết nối cho cả đời applier. Lỗi nối → thao tác đó lỗi (pha
/// tạo `Failed`; hoàn tác task/bảo vệ → `UndoBlocked` "lỗi khi kiểm/gỡ"), lần sau thử nối lại.
/// Không `Send`: COM đã khởi tạo trên luồng tạo kết nối nên applier phải ở lại luồng đó.
#[derive(Default)]
pub struct ComScheduler {
    conn: std::cell::OnceCell<ComTaskStore>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl ComScheduler {
    fn store(&self) -> Result<&ComTaskStore, ModelError> {
        if let Some(s) = self.conn.get() {
            return Ok(s);
        }
        let s = ComTaskStore::connect()?;
        Ok(self.conn.get_or_init(|| s))
    }
}

impl TaskStore for ComScheduler {
    type Def = ComTaskDef;
    type Task = ComTask;

    fn open(&self, path: &str) -> Result<Option<(ComTask, ExistingTask)>, ModelError> {
        self.store()?.open(path)
    }

    fn folder_exists(&self, folder: &str) -> Result<bool, ModelError> {
        self.store()?.folder_exists(folder)
    }

    fn create_folder(&self, folder: &str) -> Result<(), ModelError> {
        self.store()?.create_folder(folder)
    }

    fn delete_folder_if_empty(&self, folder: &str) -> Result<(), ModelError> {
        self.store()?.delete_folder_if_empty(folder)
    }

    fn load(&self, xml: &str) -> Result<ComTaskDef, ModelError> {
        self.store()?.load(xml)
    }

    fn register(
        &self,
        path: &str,
        def: &ComTaskDef,
        user: &str,
        logon: TaskLogonType,
    ) -> Result<Registered, ModelError> {
        self.store()?.register(path, def, user, logon)
    }

    fn set_enabled(&self, task: &ComTask, enabled: bool) -> Result<(), ModelError> {
        self.store()?.set_enabled(task, enabled)
    }

    fn stop_and_wait(&self, task: &ComTask) -> Result<bool, ModelError> {
        self.store()?.stop_and_wait(task)
    }

    fn delete_task(&self, path: &str) -> Result<(), ModelError> {
        self.store()?.delete_task(path)
    }

    fn account_exists(&self, sid: &Sid) -> bool {
        crate::profile::lookup_account(&sid.0).is_ok()
    }

    fn account_sid(&self, name: &str) -> Option<String> {
        account_sid(name)
    }

    fn machine_account(&self, sid: &str) -> Result<String, ModelError> {
        Ok(crate::profile::lookup_account(sid)?)
    }

    fn check_role(
        &self,
        path: &Path,
        role: Role,
        app_files: &BTreeSet<String>,
        install_dir: &str,
    ) -> Result<RoleOk, RoleError> {
        check_role(path, role, app_files, install_dir)
    }
}

struct ComTaskDef {
    def: ITaskDefinition,
}

impl ComTaskDef {
    fn read_principal(&self) -> crate::Result<RawPrincipal> {
        let (mut user, mut group) = (BSTR::new(), BSTR::new());
        let (mut logon, mut level) = (TASK_LOGON_TYPE(0), TASK_RUNLEVEL_TYPE(0));
        // SAFETY: COM calls on the owning thread; out-params are owned locals.
        unsafe {
            let p = self.def.Principal().ctx("đọc người chạy tác vụ")?;
            p.UserId(&mut user).ctx("đọc UserId")?;
            p.GroupId(&mut group).ctx("đọc GroupId")?;
            p.LogonType(&mut logon).ctx("đọc LogonType")?;
            p.RunLevel(&mut level).ctx("đọc RunLevel")?;
        }
        Ok(RawPrincipal {
            user_id: user.to_string(),
            group_id: group.to_string(),
            logon: logon.0,
            run_level: level.0,
        })
    }

    fn read_enabled(&self) -> crate::Result<bool> {
        let mut e = VARIANT_BOOL::default();
        // SAFETY: COM calls on the owning thread; `e` is an owned out-param.
        unsafe { self.def.Settings().and_then(|s| s.Enabled(&mut e)) }.ctx("đọc trạng thái bật")?;
        Ok(e != VARIANT_FALSE)
    }

    fn read_actions(&self) -> crate::Result<(usize, Vec<ExecAction>)> {
        let mut out = Vec::new();
        let mut n = 0i32;
        // SAFETY: COM calls on the owning thread; out-params are owned locals.
        unsafe {
            let actions = self.def.Actions().ctx("đọc hành động tác vụ")?;
            actions.Count(&mut n).ctx("đếm hành động tác vụ")?;
            for i in 1..=n {
                let a = actions.get_Item(i).ctx("đọc hành động tác vụ")?;
                let mut t = TASK_ACTION_TYPE(-1);
                a.Type(&mut t).ctx("đọc loại hành động")?;
                if t != TASK_ACTION_EXEC {
                    continue;
                }
                let e: IExecAction = a.cast().ctx("IExecAction")?;
                let (mut path, mut args, mut dir) = (BSTR::new(), BSTR::new(), BSTR::new());
                e.Path(&mut path).ctx("đọc chương trình")?;
                e.Arguments(&mut args).ctx("đọc đối số")?;
                e.WorkingDirectory(&mut dir).ctx("đọc thư mục làm việc")?;
                out.push(ExecAction {
                    index: i,
                    path: path.to_string(),
                    arguments: args.to_string(),
                    working_dir: dir.to_string(),
                });
            }
        }
        Ok((n.max(0) as usize, out))
    }
}

impl TaskDef for ComTaskDef {
    fn principal(&self) -> Result<RawPrincipal, ModelError> {
        Ok(self.read_principal()?)
    }

    fn enabled(&self) -> Result<bool, ModelError> {
        Ok(self.read_enabled()?)
    }

    fn actions(&self) -> Result<(usize, Vec<ExecAction>), ModelError> {
        Ok(self.read_actions()?)
    }

    fn set_exec_action(&mut self, a: &ExecAction) -> Result<(), ModelError> {
        // SAFETY: COM calls on the owning thread; BSTRs live across each call.
        unsafe {
            let e: IExecAction = self
                .def
                .Actions()
                .and_then(|c| c.get_Item(a.index))
                .and_then(|x| x.cast())
                .ctx("mở hành động tác vụ")?;
            e.SetPath(&BSTR::from(a.path.as_str()))
                .ctx("đặt chương trình")?;
            e.SetArguments(&BSTR::from(a.arguments.as_str()))
                .ctx("đặt đối số")?;
            e.SetWorkingDirectory(&BSTR::from(a.working_dir.as_str()))
                .ctx("đặt thư mục làm việc")?;
        }
        Ok(())
    }

    fn set_user_id(&mut self, sid: &str) -> Result<(), ModelError> {
        // SAFETY: COM calls on the owning thread; BSTR lives across the call.
        unsafe {
            self.def
                .Principal()
                .and_then(|p| p.SetUserId(&BSTR::from(sid)))
        }
        .ctx("đặt người chạy tác vụ")?;
        Ok(())
    }

    fn trigger_users(&self) -> Result<Vec<(i32, String)>, ModelError> {
        let mut out = Vec::new();
        // SAFETY: COM calls on the owning thread; out-params are owned locals.
        unsafe {
            let triggers = self.def.Triggers().ctx("đọc điều kiện kích hoạt")?;
            let mut n = 0i32;
            triggers.Count(&mut n).ctx("đếm điều kiện kích hoạt")?;
            for i in 1..=n {
                let t = triggers.get_Item(i).ctx("đọc điều kiện kích hoạt")?;
                let mut kind = TASK_TRIGGER_TYPE2(-1);
                t.Type(&mut kind).ctx("đọc loại điều kiện kích hoạt")?;
                let mut user = BSTR::new();
                if kind == TASK_TRIGGER_LOGON {
                    let l: ILogonTrigger = t.cast().ctx("ILogonTrigger")?;
                    l.UserId(&mut user).ctx("đọc user của điều kiện")?;
                } else if kind == TASK_TRIGGER_SESSION_STATE_CHANGE {
                    let s: ISessionStateChangeTrigger =
                        t.cast().ctx("ISessionStateChangeTrigger")?;
                    s.UserId(&mut user).ctx("đọc user của điều kiện")?;
                }
                let user = user.to_string();
                if !user.trim().is_empty() {
                    out.push((i, user));
                }
            }
        }
        Ok(out)
    }

    fn set_trigger_user(&mut self, index: i32, sid: &str) -> Result<(), ModelError> {
        let b = BSTR::from(sid);
        // SAFETY: COM calls on the owning thread; BSTR lives across the call.
        unsafe {
            let t = self
                .def
                .Triggers()
                .and_then(|c| c.get_Item(index))
                .ctx("mở điều kiện kích hoạt")?;
            if let Ok(l) = t.cast::<ILogonTrigger>() {
                l.SetUserId(&b).ctx("đặt user của điều kiện")?;
            } else {
                t.cast::<ISessionStateChangeTrigger>()
                    .and_then(|s| s.SetUserId(&b))
                    .ctx("đặt user của điều kiện")?;
            }
        }
        Ok(())
    }

    fn set_source(&mut self, source: &str) -> Result<(), ModelError> {
        // SAFETY: COM calls on the owning thread; BSTR lives across the call.
        unsafe {
            self.def
                .RegistrationInfo()
                .and_then(|r| r.SetSource(&BSTR::from(source)))
        }
        .ctx("đánh dấu tác vụ")?;
        Ok(())
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), ModelError> {
        let v = if enabled { VARIANT_TRUE } else { VARIANT_FALSE };
        // SAFETY: COM calls on the owning thread.
        unsafe { self.def.Settings().and_then(|s| s.SetEnabled(v)) }
            .ctx("đặt trạng thái bật của tác vụ")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::rc::Rc;

    use super::*;
    use crate::settings::guard::{
        AclRule, AclVerdict, PeInfo, minimal_pe, normal_temp_dir, role_scope,
    };

    const SRC: &str = "S-1-5-21-1-2-3-1001";
    const DST: &str = "S-1-5-21-7-8-9-1002";
    const RUN: &str = "0123456789abcdef0123456789abcdef";
    const MARK: &str = "TransferOS:0123456789abcdef0123456789abcdef";
    const TASK: &str = r"\Acme\Acme Updater";
    const INSTALL: &str = r"D:\Apps\Acme";

    fn pf(rel: &str) -> LogicalPath {
        LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
    }

    /// So thư mục theo bậc chặt NTFS (P6-3): hoa/thường thường khớp, Kelvin `\u{212A}` không khớp
    /// `K`; chuẩn hóa giữ nguyên chữ.
    #[test]
    fn dir_compare_is_strict_and_keeps_case() {
        assert_eq!(strip_dir(r"C:\ACME\x.exe", r"c:\acme\"), Some("x.exe"));
        assert_eq!(strip_dir(r"C:\Ứng\x.exe", r"c:\ứng"), Some("x.exe"));
        assert_eq!(strip_dir("C:\\\u{212A}app\\x.exe", r"C:\Kapp"), None);
        assert_eq!(strip_dir(r"C:\Kapp\x.exe", "C:\\\u{212A}app"), None);
        assert_eq!(strip_dir(r"C:\Acmex\x.exe", r"C:\Acme"), None);
        assert!(!path_in_dirs(
            "C:\\\u{212A}app\\x.exe",
            &[PathBuf::from(r"C:\kapp")]
        ));
        assert!(under(r"C:\PF\Acme", Path::new(r"c:\pf"), false));
        assert!(!under("C:\\PF\\\u{212A}", Path::new(r"C:\PF\k"), true));
        assert_eq!(
            norm_str(r"\\?\C:\Program Files/Acme\"),
            r"C:\Program Files\Acme"
        );
    }

    fn text(v: &str) -> ArgToken {
        ArgToken::Text { value: v.into() }
    }

    fn payload() -> TaskPayload {
        TaskPayload {
            path: TASK.into(),
            xml: "<Task/>".into(),
            principal: TaskPrincipal::User {
                sid: Sid(SRC.into()),
            },
            logon_type: TaskLogonType::InteractiveToken,
            run_level: TaskRunLevel::Limited,
            enabled: true,
            actions: vec![TaskAction {
                exe: pf(r"Acme\update.exe"),
                args: vec![text("/silent")],
                working_dir: Some(pf("Acme")),
            }],
        }
    }

    fn ctx() -> ApplyContext {
        ApplyContext {
            roots: BTreeMap::from([
                (PathRoot::ProgramFiles, r"D:\Apps".to_string()),
                (PathRoot::ProgramData, r"D:\Data".to_string()),
            ]),
            sid_map: BTreeMap::from([(Sid(SRC.into()), Sid(DST.into()))]),
            ..Default::default()
        }
    }

    // ---- payload ----

    #[test]
    fn sample_json_parses_and_rejects_unknown_fields() {
        let json = r#"{"path":"\\Acme\\Acme Updater","xml":"<Task/>",
            "principal":{"kind":"user","sid":"S-1-5-21-1-2-3-1001"},"logon_type":"interactive_token",
            "run_level":"limited","enabled":true,
            "actions":[{"exe":{"root":{"kind":"program_files"},"rel":"Acme\\update.exe"},
              "args":[{"type":"text","value":"/silent"},
                      {"type":"path","path":{"root":{"kind":"program_files"},"rel":"Acme\\a.conf"}}],
              "working_dir":null}]}"#;
        let p: TaskPayload = serde_json::from_str(json).unwrap();
        assert_eq!(p.actions[0].exe, pf(r"Acme\update.exe"));
        assert_eq!(
            p.actions[0].args,
            vec![
                text("/silent"),
                ArgToken::Path {
                    path: pf(r"Acme\a.conf")
                }
            ]
        );
        p.validate().unwrap();
        let back: TaskPayload = serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap();
        assert_eq!(back, p);
        let err = |s: String| assert!(serde_json::from_str::<TaskPayload>(&s).is_err(), "{s}");
        let user = r#"{"kind":"user","sid":"S-1-5-21-1-2-3-1001"}"#;
        err(json.replacen("\"enabled\"", "\"x\":1,\"enabled\"", 1));
        err(json.replace(user, r#"{"kind":"group","sid":"S-1-5-32-545"}"#));
        err(json.replace(user, r#"{"kind":"system","sid":"S-1-5-18"}"#));
        err(json.replace(r#""value":"/silent""#, r#""value":"/silent","x":1"#));
        err(json.replace(r#""type":"text""#, r#""type":"env""#));
        err(json.replace(r#"[{"type":"text","value":"/silent"},"#, r#"["/silent","#));
        let sys = json
            .replace(user, r#"{"kind":"system"}"#)
            .replace("interactive_token", "service_account");
        serde_json::from_str::<TaskPayload>(&sys)
            .unwrap()
            .validate()
            .unwrap();
    }

    #[test]
    fn validate_rejects_bad_payloads() {
        let bad = |f: &dyn Fn(&mut TaskPayload)| {
            let mut p = payload();
            f(&mut p);
            p.validate().is_err()
        };
        assert!(bad(&|p| p.path = r"Acme\x".into()));
        assert!(bad(&|p| p.path = r"\Acme\..\x".into()));
        assert!(bad(&|p| p.path = r"\Microsoft\Windows\x".into()));
        assert!(bad(&|p| p.path = r"\MICROSOFT\x".into()));
        assert!(bad(&|p| p.path = r"\Acme\".into()));
        assert!(bad(&|p| p.path = r"\Acme\\x".into()));
        assert!(bad(&|p| p.xml = String::new()));
        assert!(bad(&|p| p.xml = "x".repeat(MAX_SETTING_PAYLOAD)));
        assert!(bad(&|p| p.actions.clear()));
        assert!(bad(&|p| p.actions[0].exe = pf("")));
        assert!(bad(&|p| p.actions[0].args.push(text("a\0b"))));
        assert!(bad(&|p| p.principal = TaskPrincipal::User {
            sid: Sid("S-1-5-18".into())
        }));
        assert!(bad(&|p| p.logon_type = TaskLogonType::ServiceAccount));
        assert!(bad(&|p| p.principal = TaskPrincipal::System));
        assert!(!bad(&|p| p.path = r"\Microsoftish\x".into()));
        assert!(!bad(&|p| {
            p.principal = TaskPrincipal::LocalService;
            p.logon_type = TaskLogonType::ServiceAccount;
        }));
        assert!(!bad(&|p| p.logon_type = TaskLogonType::S4u));
        assert!(!bad(&|p| p.actions[0].args.clear()));
    }

    #[test]
    fn debug_hides_xml_and_args() {
        let mut p = payload();
        p.xml = "<Task><Arguments>--token SECRET-123</Arguments></Task>".into();
        p.actions[0].args = vec![text("--token"), text("SECRET-123")];
        let s = format!("{p:?} {:?}", p.actions[0].args);
        assert!(!s.contains("SECRET-123"), "{s}");
        assert!(s.contains("Acme Updater"));
    }

    #[test]
    fn undo_records_roundtrip_all_shapes() {
        let t: TaskUndo = serde_json::from_str(
            r#"{"path":"\\Acme\\T","marker":"TransferOS:ab","install_dir":"D:\\Apps\\Acme"}"#,
        )
        .unwrap();
        assert!(matches!(t, TaskUndo::Task(_)));
        let f: TaskUndo =
            serde_json::from_str(r#"{"folder":"\\Acme","marker":"TransferOS:ab"}"#).unwrap();
        assert!(matches!(f, TaskUndo::Folder(_)));
        let g: TaskUndo =
            serde_json::from_str(r#"{"guard":"\\Acme\\T","install_dir":"D:\\Apps\\Acme"}"#)
                .unwrap();
        assert!(matches!(g, TaskUndo::Guard(_)));
        let bad = |s: &str| assert!(serde_json::from_str::<TaskUndo>(s).is_err(), "{s}");
        bad(r#"{"path":"\\A","marker":"m","install_dir":"D:\\A","x":1}"#);
        bad(r#"{"path":"\\A","marker":"m"}"#);
        bad(r#"{"guard":"\\A"}"#);
        bad(r#"{"guard":"\\A","install_dir":"D:\\A","marker":"m"}"#);
        for u in [t, f, g] {
            let back: TaskUndo = serde_json::from_value(serde_json::to_value(&u).unwrap()).unwrap();
            assert_eq!(back, u);
        }
    }

    // Tách/dựng dòng lệnh: test ở `guard.rs` (W0).

    #[test]
    fn tokens_map_paths_and_reject_unmappable_path_like_text() {
        let env = |n: &str| (n == "ProgramFiles").then(|| r"C:\Program Files".to_string());
        let got = tokens_of(
            r#"--config "C:\Program Files\Acme\a b.conf" /q %ProgramFiles%\Acme\x.ini"#,
            &src_roots(),
            &env,
        )
        .unwrap();
        assert_eq!(
            got,
            vec![
                text("--config"),
                ArgToken::Path {
                    path: pf(r"Acme\a b.conf")
                },
                text("/q"),
                ArgToken::Path {
                    path: pf(r"Acme\x.ini")
                },
            ]
        );
        for bad in [
            r"--log=C:\x.log",
            r"E:\data\x",
            r"\\srv\share\x",
            "//srv/share",
            "%NOPE%",
            r"C:\Program Files\..\Windows\x",
        ] {
            assert_eq!(tokens_of(bad, &src_roots(), &env), None, "{bad}");
        }
    }

    // ---- collector (thuần) ----

    fn src_roots() -> BTreeMap<PathRoot, String> {
        BTreeMap::from([
            (PathRoot::ProgramFiles, r"C:\Program Files".to_string()),
            (
                PathRoot::ProgramFilesX86,
                r"C:\Program Files (x86)".to_string(),
            ),
            (
                PathRoot::Profile(Sid(SRC.into())),
                r"C:\Users\an".to_string(),
            ),
        ])
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn raw(exe: &str) -> RawTask {
        RawTask {
            path: TASK.into(),
            xml: "<Task/>".into(),
            user_sid: Some(SRC.into()),
            group_sid: None,
            logon: TASK_LOGON_INTERACTIVE_TOKEN.0,
            run_level: TASK_RUNLEVEL_LUA.0,
            enabled: false,
            action_total: 1,
            exec: vec![ExecAction {
                index: 1,
                path: exe.into(),
                arguments: "/silent".into(),
                working_dir: String::new(),
            }],
        }
    }

    fn dirs() -> Vec<PathBuf> {
        vec![PathBuf::from(r"C:\Program Files\Acme")]
    }

    fn pick(r: RawTask) -> Result<TaskPayload, Skip> {
        pick_task(r, &dirs(), &src_roots(), &no_env)
    }

    #[test]
    fn pick_takes_task_of_app_and_maps_paths() {
        let p = pick(raw(r#""c:\program files\ACME\update.exe""#)).unwrap();
        assert_eq!(p.actions[0].exe, pf(r"ACME\update.exe"));
        assert_eq!(p.actions[0].args, vec![text("/silent")]);
        assert_eq!(p.actions[0].working_dir, None);
        assert_eq!(
            p.principal,
            TaskPrincipal::User {
                sid: Sid(SRC.into())
            }
        );
        assert!(!p.enabled);
        let mut r = raw(r"C:\Program Files\Acme\a.exe");
        r.exec[0].working_dir = r"C:\Users\an\AppData".into();
        r.exec[0].arguments = r#"-c "C:\Users\an\AppData\Acme\c.ini""#.into();
        let p = pick(r).unwrap();
        let profile = |rel: &str| LogicalPath::new(PathRoot::Profile(Sid(SRC.into())), rel);
        assert_eq!(p.actions[0].working_dir, Some(profile("AppData").unwrap()));
        assert_eq!(
            p.actions[0].args,
            vec![
                text("-c"),
                ArgToken::Path {
                    path: profile(r"AppData\Acme\c.ini").unwrap()
                }
            ]
        );
        // Gốc dài hơn thắng: `Program Files (x86)` không bị `Program Files` khớp nhầm.
        let l = to_logical(r"C:\Program Files (x86)\Acme\a.exe", &src_roots()).unwrap();
        assert_eq!(l.root, PathRoot::ProgramFilesX86);
        assert_eq!(l.rel, r"Acme\a.exe");
    }

    #[test]
    fn pick_filters_by_install_dir_and_action_kind() {
        let skip = |r: RawTask| pick(r).unwrap_err();
        assert_eq!(skip(raw(r"C:\Program Files\Acme2\x.exe")), Skip::NotApp);
        assert_eq!(skip(raw(r"C:\Program Files\Acme")), Skip::NotApp);
        assert_eq!(
            skip(raw(r"C:\Program Files\Acme\..\Other\x.exe")),
            Skip::NotApp
        );
        assert_eq!(skip(raw("cmd.exe")), Skip::NotApp);
        // Có hành động không phải Exec (ComHandler...).
        let mut r = raw(r"C:\Program Files\Acme\a.exe");
        r.action_total = 2;
        assert_eq!(skip(r), Skip::NotAllExecInApp);
        let mut r = raw(r"C:\Program Files\Acme\a.exe");
        r.exec.push(ExecAction {
            index: 2,
            path: r"C:\Windows\System32\cmd.exe".into(),
            ..Default::default()
        });
        r.action_total = 2;
        assert_eq!(skip(r), Skip::NotAllExecInApp);
        let mut r = raw(r"C:\Program Files\Acme\a.exe");
        r.path = r"\Microsoft\Windows\Acme".into();
        assert_eq!(skip(r), Skip::MicrosoftTree);
        let mut r = raw(r"C:\Program Files\Acme\a.exe");
        r.exec[0].working_dir = r"E:\work".into();
        assert_eq!(skip(r), Skip::Unmappable);
        let mut r = raw(r"C:\Program Files\Acme\a.exe");
        r.exec[0].arguments = r"--log=E:\logs\a.log".into();
        assert_eq!(skip(r), Skip::Unmappable);
        let other_dirs = vec![PathBuf::from(r"E:\Tools")];
        assert_eq!(
            pick_task(raw(r"E:\Tools\a.exe"), &other_dirs, &src_roots(), &no_env).unwrap_err(),
            Skip::Unmappable
        );
        let mut r = raw(r"C:\Program Files\Acme\a.exe");
        r.xml = "x".repeat(MAX_SETTING_PAYLOAD);
        assert_eq!(skip(r), Skip::TooLarge);
    }

    #[test]
    fn pick_maps_principal_and_logon() {
        let with = |user: Option<&str>, group: Option<&str>, logon: TASK_LOGON_TYPE| {
            let mut r = raw(r"C:\Program Files\Acme\a.exe");
            r.user_sid = user.map(String::from);
            r.group_sid = group.map(String::from);
            r.logon = logon.0;
            pick(r)
        };
        let sys = with(Some("S-1-5-18"), None, TASK_LOGON_SERVICE_ACCOUNT).unwrap();
        assert_eq!(sys.principal, TaskPrincipal::System);
        assert_eq!(sys.logon_type, TaskLogonType::ServiceAccount);
        let ls = with(Some("S-1-5-19"), None, TASK_LOGON_SERVICE_ACCOUNT).unwrap();
        assert_eq!(ls.principal, TaskPrincipal::LocalService);
        let ns = with(Some("S-1-5-20"), None, TASK_LOGON_SERVICE_ACCOUNT).unwrap();
        assert_eq!(ns.principal, TaskPrincipal::NetworkService);
        let pw = with(Some(SRC), None, TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD).unwrap();
        assert_eq!(pw.logon_type, TaskLogonType::Password);
        let pw = with(Some(SRC), None, TASK_LOGON_PASSWORD).unwrap();
        assert_eq!(pw.logon_type, TaskLogonType::Password);
        assert_eq!(
            with(Some(SRC), None, TASK_LOGON_S4U).unwrap().logon_type,
            TaskLogonType::S4u
        );
        assert_eq!(
            with(None, Some("S-1-5-32-545"), TASK_LOGON_INTERACTIVE_TOKEN).unwrap_err(),
            Skip::GroupPrincipal
        );
        assert_eq!(
            with(Some("S-1-5-32-544"), None, TASK_LOGON_INTERACTIVE_TOKEN).unwrap_err(),
            Skip::UnknownPrincipal
        );
        assert_eq!(
            with(Some(SRC), None, TASK_LOGON_TYPE(0)).unwrap_err(),
            Skip::UnknownPrincipal
        );
        // Tài khoản máy với interactive token: không hợp hợp đồng.
        assert_eq!(
            with(Some("S-1-5-18"), None, TASK_LOGON_INTERACTIVE_TOKEN).unwrap_err(),
            Skip::Invalid
        );
        assert_eq!(
            sid_of(r"NT AUTHORITY\System", &|_| None).as_deref(),
            Some("S-1-5-18")
        );
        assert_eq!(
            sid_of("LOCAL SERVICE", &|_| None).as_deref(),
            Some("S-1-5-19")
        );
        assert_eq!(sid_of(r"MAY\an", &|_| None), None);
    }

    #[test]
    fn expand_env_replaces_known_vars_only() {
        let look = |n: &str| {
            n.eq_ignore_ascii_case("ProgramFiles")
                .then(|| r"C:\PF".to_string())
        };
        assert_eq!(expand_env(r"%ProgramFiles%\a.exe", &look), r"C:\PF\a.exe");
        assert_eq!(expand_env(r"%NOPE%\a%", &look), r"%NOPE%\a%");
        assert_eq!(expand_env("100%", &look), "100%");
    }

    // ---- applier (bản giả) ----

    #[derive(Clone, Default)]
    struct FakeDef {
        principal: RawPrincipal,
        total: usize,
        actions: Vec<ExecAction>,
        triggers: Vec<(i32, String)>,
        enabled: bool,
        source: String,
    }

    impl TaskDef for FakeDef {
        fn principal(&self) -> Result<RawPrincipal, ModelError> {
            Ok(self.principal.clone())
        }
        fn enabled(&self) -> Result<bool, ModelError> {
            Ok(self.enabled)
        }
        fn actions(&self) -> Result<(usize, Vec<ExecAction>), ModelError> {
            Ok((self.total, self.actions.clone()))
        }
        fn set_exec_action(&mut self, a: &ExecAction) -> Result<(), ModelError> {
            let slot = self.actions.iter_mut().find(|x| x.index == a.index);
            *slot.expect("action index") = a.clone();
            Ok(())
        }
        fn set_user_id(&mut self, sid: &str) -> Result<(), ModelError> {
            self.principal.user_id = sid.into();
            Ok(())
        }
        fn trigger_users(&self) -> Result<Vec<(i32, String)>, ModelError> {
            Ok(self.triggers.clone())
        }
        fn set_trigger_user(&mut self, index: i32, sid: &str) -> Result<(), ModelError> {
            let slot = self.triggers.iter_mut().find(|t| t.0 == index);
            slot.expect("trigger index").1 = sid.into();
            Ok(())
        }
        fn set_source(&mut self, source: &str) -> Result<(), ModelError> {
            self.source = source.into();
            Ok(())
        }
        fn set_enabled(&mut self, enabled: bool) -> Result<(), ModelError> {
            self.enabled = enabled;
            Ok(())
        }
    }

    struct Reg {
        path: String,
        def: FakeDef,
        user: String,
        logon: TaskLogonType,
    }

    /// Task Scheduler trong bộ nhớ; ghi thứ tự các lần sửa máy vào `log`.
    struct Fake {
        log: Rc<RefCell<Vec<String>>>,
        tasks: RefCell<BTreeMap<String, ExistingTask>>,
        folders: RefCell<BTreeSet<String>>,
        accounts: BTreeSet<String>,
        names: BTreeMap<String, String>,
        pe_file: bool,
        plain_dir: bool,
        /// Kiểm vai trò bằng `guard::check_role` thật (file trong thư mục tạm).
        real_roles: bool,
        /// Bên khác tạo task cùng đường dẫn ngay trước khi đăng ký.
        race: bool,
        /// Task còn instance chạy sau khi `Stop`.
        running: bool,
        /// Thao tác COM lỗi (`get`, `set_enabled`, `stop`, `delete`).
        fail: Option<&'static str>,
        /// Ngay sau bước này (`open1`..`open3` = sau lần đọc thứ mấy, `set_enabled`, `stop`), task
        /// bị xóa và bên khác tạo task cùng đường dẫn (dấu khác, đang tắt) với chương trình này;
        /// chương trình rỗng → chỉ xóa, không tạo gì.
        swap_after: Option<(&'static str, String)>,
        /// Số lần `open` đã gọi (để `swap_after` áp đúng lần đọc).
        opens: Cell<u32>,
        def: FakeDef,
        warning: Option<HRESULT>,
        registered: RefCell<Vec<Reg>>,
    }

    impl Fake {
        fn new(log: &Rc<RefCell<Vec<String>>>) -> Self {
            Self {
                log: log.clone(),
                tasks: RefCell::default(),
                folders: RefCell::default(),
                accounts: BTreeSet::from([DST.to_string()]),
                names: BTreeMap::new(),
                pe_file: true,
                plain_dir: true,
                real_roles: false,
                race: false,
                running: false,
                fail: None,
                swap_after: None,
                opens: Cell::new(0),
                def: FakeDef {
                    principal: RawPrincipal {
                        user_id: SRC.into(),
                        group_id: String::new(),
                        logon: TASK_LOGON_INTERACTIVE_TOKEN.0,
                        run_level: TASK_RUNLEVEL_LUA.0,
                    },
                    total: 1,
                    actions: vec![ExecAction {
                        index: 1,
                        path: r#""C:\Program Files\Acme\update.exe""#.into(),
                        arguments: "/silent".into(),
                        working_dir: r"C:\Program Files\Acme".into(),
                    }],
                    triggers: vec![],
                    enabled: true,
                    source: String::new(),
                },
                warning: None,
                registered: RefCell::default(),
            }
        }

        /// Bản giả có XML của task chạy bằng tài khoản máy `sid`.
        fn machine(log: &Rc<RefCell<Vec<String>>>, sid: &str) -> Self {
            let mut f = Self::new(log);
            f.def.principal.user_id = sid.into();
            f.def.principal.logon = TASK_LOGON_SERVICE_ACCOUNT.0;
            f
        }

        fn task(&self, path: &str) -> Option<ExistingTask> {
            self.tasks.borrow().get(path).cloned()
        }

        /// Như máy thật (V-A4.2): đối tượng `h` làm việc theo đường dẫn, nên tác động lên task
        /// đang ở đó, kể cả task đã thay task lúc lấy `h`; không còn task → lỗi "không có".
        fn live(&self, h: &FakeTask) -> Result<(), ModelError> {
            if self.task(&h.path).is_some() {
                return Ok(());
            }
            Err(failed(format!("không còn tác vụ {} (0x80070002)", h.path)))
        }

        fn swap_if(&self, step: &str, path: &str) {
            if let Some((s, exe)) = &self.swap_after
                && *s == step
            {
                assert_eq!(path, TASK);
                if exe.is_empty() {
                    self.tasks.borrow_mut().remove(TASK);
                    return;
                }
                self.foreign(exe, "", "");
                // Task mới đang tắt: thấy ngay nếu bị bật nhầm.
                self.tasks.borrow_mut().get_mut(TASK).unwrap().enabled = false;
            }
        }

        /// Đặt task của bên khác (dấu khác) với một hành động `Exec`.
        fn foreign(&self, exe: &str, args: &str, dir: &str) {
            self.tasks.borrow_mut().insert(
                TASK.into(),
                ExistingTask {
                    source: "Acme".into(),
                    enabled: true,
                    total: 1,
                    exec: vec![ExecAction {
                        index: 1,
                        path: exe.into(),
                        arguments: args.into(),
                        working_dir: dir.into(),
                    }],
                },
            );
        }

        fn op(&self, name: &str) -> Result<(), ModelError> {
            match self.fail {
                Some(f) if f == name => {
                    Err(failed(format!("{name}: Access is denied. (0x80070005)")))
                }
                _ => Ok(()),
            }
        }
    }

    /// Đối tượng task giả: chỉ nhớ đường dẫn, như `IRegisteredTask` thật.
    struct FakeTask {
        path: String,
    }

    impl TaskStore for Fake {
        type Def = FakeDef;
        type Task = FakeTask;
        fn open(&self, path: &str) -> Result<Option<(FakeTask, ExistingTask)>, ModelError> {
            self.op("get")?;
            let Some(ex) = self.task(path) else {
                return Ok(None);
            };
            let h = FakeTask { path: path.into() };
            self.opens.set(self.opens.get() + 1);
            self.swap_if(&format!("open{}", self.opens.get()), path);
            Ok(Some((h, ex)))
        }
        fn folder_exists(&self, folder: &str) -> Result<bool, ModelError> {
            Ok(self.folders.borrow().contains(folder))
        }
        fn create_folder(&self, folder: &str) -> Result<(), ModelError> {
            self.op("create_folder")?;
            self.log
                .borrow_mut()
                .push(format!("create_folder {folder}"));
            self.folders.borrow_mut().insert(folder.into());
            Ok(())
        }
        fn delete_folder_if_empty(&self, folder: &str) -> Result<(), ModelError> {
            let prefix = format!(r"{folder}\");
            let busy = self.tasks.borrow().keys().any(|t| t.starts_with(&prefix))
                || self.folders.borrow().iter().any(|f| f.starts_with(&prefix));
            if !busy && self.folders.borrow_mut().remove(folder) {
                self.log
                    .borrow_mut()
                    .push(format!("delete_folder {folder}"));
            }
            Ok(())
        }
        fn load(&self, _xml: &str) -> Result<FakeDef, ModelError> {
            Ok(self.def.clone())
        }
        fn register(
            &self,
            path: &str,
            def: &FakeDef,
            user: &str,
            logon: TaskLogonType,
        ) -> Result<Registered, ModelError> {
            self.op("register")?;
            if self.race {
                return Ok(Registered::AlreadyExists);
            }
            self.log.borrow_mut().push(format!("register {path}"));
            self.tasks.borrow_mut().insert(
                path.into(),
                ExistingTask {
                    source: def.source.clone(),
                    enabled: def.enabled,
                    total: def.total,
                    exec: def.actions.clone(),
                },
            );
            self.registered.borrow_mut().push(Reg {
                path: path.into(),
                def: def.clone(),
                user: user.into(),
                logon,
            });
            Ok(Registered::Created(self.warning))
        }
        fn set_enabled(&self, h: &FakeTask, enabled: bool) -> Result<(), ModelError> {
            self.op("set_enabled")?;
            let path = &h.path;
            self.live(h)?;
            self.log
                .borrow_mut()
                .push(format!("set_enabled {path} {enabled}"));
            self.tasks.borrow_mut().get_mut(path).expect("task").enabled = enabled;
            self.swap_if("set_enabled", path);
            Ok(())
        }
        fn stop_and_wait(&self, h: &FakeTask) -> Result<bool, ModelError> {
            self.op("stop")?;
            self.live(h)?;
            self.log.borrow_mut().push(format!("stop {}", h.path));
            self.swap_if("stop", &h.path);
            Ok(!self.running)
        }
        fn delete_task(&self, path: &str) -> Result<(), ModelError> {
            self.op("delete")?;
            self.log.borrow_mut().push(format!("delete_task {path}"));
            self.tasks.borrow_mut().remove(path);
            Ok(())
        }
        fn account_exists(&self, sid: &Sid) -> bool {
            self.accounts.contains(&sid.0)
        }
        fn account_sid(&self, name: &str) -> Option<String> {
            self.names.get(name).cloned()
        }
        fn machine_account(&self, sid: &str) -> Result<String, ModelError> {
            Ok(format!("machine:{sid}"))
        }
        /// Phần thuần dùng `guard::role_scope` thật; phần đọc đĩa giả theo `pe_file`/`plain_dir`,
        /// hoặc `guard::check_role` thật khi `real_roles`.
        fn check_role(
            &self,
            path: &Path,
            role: Role,
            app_files: &BTreeSet<String>,
            install_dir: &str,
        ) -> Result<RoleOk, RoleError> {
            if self.real_roles {
                return check_role(path, role, app_files, install_dir);
            }
            role_scope(path, role, app_files, install_dir)?;
            match role {
                Role::Code if !self.pe_file => Err(RoleError::NotPe),
                Role::Dir if !self.plain_dir => Err(RoleError::NotCopied),
                Role::Code => Ok(RoleOk {
                    pe: Some(PeInfo { machine: 0x8664 }),
                }),
                _ => Ok(RoleOk { pe: None }),
            }
        }
    }

    /// Áp `p` với bản giả, thư mục cài `install`, các file app `files`; trả kết quả và các bản ghi
    /// journal (cũng vào `log` theo thứ tự).
    fn run_with(
        fake: &Fake,
        p: &TaskPayload,
        ctx: &ApplyContext,
        install: &str,
        files: &[&str],
        secure: bool,
    ) -> (TaskApplyOutcome, Vec<TaskUndo>) {
        let mut undos = Vec::new();
        let log = fake.log.clone();
        let mut record = |u: TaskUndo| {
            log.borrow_mut().push(match &u {
                TaskUndo::Task(t) => format!("journal task {}", t.path),
                TaskUndo::Folder(f) => format!("journal folder {}", f.folder),
                TaskUndo::Guard(g) => format!("journal guard {}", g.guard),
            });
            undos.push(u);
            Ok(())
        };
        let files: BTreeSet<String> = files.iter().map(|f| f.to_string()).collect();
        let target = TaskTarget {
            install_dir: Path::new(install),
            app_files: &files,
            tree: if secure { &secure_tree } else { &insecure_tree },
            run_id: RUN,
        };
        let r = apply_with(fake, p, ctx, &target, &mut record);
        let out = r.unwrap_or_else(|e| outcome(ItemStatus::Failed, e.to_string()));
        if out.status != ItemStatus::Done && !out.conflict {
            // Không tạo gì thì không ghi journal, không đăng ký.
            assert!(undos.is_empty(), "{}", out.message);
            assert!(fake.registered.borrow().is_empty(), "{}", out.message);
        }
        (out, undos)
    }

    fn run(fake: &Fake, p: &TaskPayload, ctx: &ApplyContext) -> (TaskApplyOutcome, Vec<TaskUndo>) {
        run_with(fake, p, ctx, INSTALL, &[r"d:\apps\acme\update.exe"], true)
    }

    fn log() -> Rc<RefCell<Vec<String>>> {
        Rc::default()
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

    fn guard() -> TaskUndo {
        TaskUndo::Guard(TaskGuard {
            guard: TASK.into(),
            install_dir: INSTALL.into(),
        })
    }

    #[test]
    fn apply_journals_before_creating_and_registers_disabled() {
        let l = log();
        let fake = Fake::new(&l);
        fake.folders.borrow_mut().insert(r"\Acme".into());
        let mut p = payload();
        p.path = r"\Acme\Sub\Deep\Acme Updater".into();
        let (out, undos) = run(&fake, &p, &ctx());
        assert_eq!(out.status, ItemStatus::Done, "{}", out.message);
        assert!(!out.conflict);
        assert!(out.message.contains("trạng thái tắt"), "{}", out.message);
        assert_eq!(
            *l.borrow(),
            vec![
                r"journal folder \Acme\Sub",
                r"create_folder \Acme\Sub",
                r"journal folder \Acme\Sub\Deep",
                r"create_folder \Acme\Sub\Deep",
                r"journal task \Acme\Sub\Deep\Acme Updater",
                r"register \Acme\Sub\Deep\Acme Updater",
            ]
        );
        assert_eq!(
            undos[0],
            TaskUndo::Folder(FolderCreated {
                folder: r"\Acme\Sub".into(),
                marker: MARK.into()
            })
        );
        assert_eq!(
            undos[2],
            TaskUndo::Task(TaskCreated {
                path: p.path.clone(),
                marker: MARK.into(),
                install_dir: INSTALL.into(),
            })
        );
        let reg = fake.registered.borrow();
        let r = &reg[0];
        assert_eq!(r.path, p.path);
        assert_eq!(r.user, DST);
        assert_eq!(r.logon, TaskLogonType::InteractiveToken);
        assert_eq!(r.def.principal.user_id, DST);
        assert_eq!(r.def.source, MARK);
        // Nguồn bật nhưng đăng ký luôn tắt (hai pha).
        assert!(p.enabled && !r.def.enabled);
        let a = &r.def.actions[0];
        // Chương trình luôn trong ngoặc kép.
        assert_eq!(a.path, r#""D:\Apps\Acme\update.exe""#);
        assert_eq!(a.arguments, "/silent");
        assert_eq!(a.working_dir, r"D:\Apps\Acme");
    }

    #[test]
    fn apply_builds_arguments_from_tokens_and_quotes_program() {
        let l = log();
        let fake = Fake::new(&l);
        let c = ApplyContext {
            roots: BTreeMap::from([(PathRoot::ProgramFiles, r"C:\Program Files".to_string())]),
            ..ctx()
        };
        let mut p = payload();
        p.actions[0].args = vec![
            text("/silent"),
            ArgToken::Path {
                path: pf(r"Acme\conf dir\a.conf"),
            },
            text(r#"say "hi""#),
            text(""),
        ];
        let (out, _) = run_with(
            &fake,
            &p,
            &c,
            r"C:\Program Files\Acme",
            &[r"c:\program files\acme\update.exe"],
            true,
        );
        assert_eq!(out.status, ItemStatus::Done, "{}", out.message);
        let reg = fake.registered.borrow();
        let a = &reg[0].def.actions[0];
        assert_eq!(a.path, r#""C:\Program Files\Acme\update.exe""#);
        assert_eq!(
            split_args(&a.arguments).unwrap(),
            vec![
                "/silent",
                r"C:\Program Files\Acme\conf dir\a.conf",
                r#"say "hi""#,
                ""
            ]
        );
    }

    #[test]
    fn apply_existing_task_is_always_conflict_with_guard() {
        // Cùng tên, kể cả cùng cấu hình (lần áp trước còn sót): luôn xung đột.
        for p in [payload(), {
            let mut pw = payload();
            pw.logon_type = TaskLogonType::Password;
            pw
        }] {
            let l = log();
            let fake = Fake::new(&l);
            run(&fake, &payload(), &ctx());
            let n = fake.registered.borrow().len();
            l.borrow_mut().clear();
            let (out, undos) = run(&fake, &p, &ctx());
            assert_eq!(out.status, ItemStatus::Manual, "{}", out.message);
            assert!(out.conflict);
            assert!(out.message.contains("cùng tên"), "{}", out.message);
            // Chỉ ghi bản ghi bảo vệ, không tạo gì.
            assert_eq!(undos, vec![guard()]);
            assert_eq!(*l.borrow(), vec![format!("journal guard {TASK}")]);
            assert_eq!(fake.registered.borrow().len(), n);
        }
        // Ghi bản ghi bảo vệ lỗi → Failed.
        let l = log();
        let fake = Fake::new(&l);
        fake.foreign(r"C:\Tools\x.exe", "", "");
        let files = BTreeSet::from([r"d:\apps\acme\update.exe".to_string()]);
        let target = TaskTarget {
            install_dir: Path::new(INSTALL),
            app_files: &files,
            tree: &secure_tree,
            run_id: RUN,
        };
        let r = apply_with(&fake, &payload(), &ctx(), &target, &mut |_| {
            Err(failed("journal đầy".into()))
        });
        assert!(r.is_err());
    }

    #[test]
    fn apply_register_race_is_conflict_with_guard() {
        let l = log();
        let mut fake = Fake::new(&l);
        fake.race = true;
        let (out, undos) = run(&fake, &payload(), &ctx());
        assert_eq!(out.status, ItemStatus::Manual);
        assert!(out.conflict);
        // Thư mục, task (ghi trước khi đăng ký), rồi bản ghi bảo vệ.
        assert_eq!(undos.len(), 3);
        assert!(matches!(undos[1], TaskUndo::Task(_)));
        assert_eq!(undos[2], guard());
        // Task của bên khác trỏ vào thư mục cài: hoàn tác bị chặn ngay ở bản ghi bảo vệ.
        fake.foreign(r"D:\Apps\Acme\update.exe", "", "");
        assert_blocked(undo_with(&fake, &undos[2]), "không mang dấu");
        // Bên khác không trỏ vào thư mục cài: hoàn tác xong, không đụng task đó.
        fake.foreign(r"C:\Tools\x.exe", "/q", "");
        l.borrow_mut().clear();
        for u in undos.iter().rev() {
            undo_with(&fake, u).unwrap();
        }
        assert!(l.borrow().is_empty());
        assert!(fake.task(TASK).is_some());
    }

    #[test]
    fn apply_fails_without_sid_mapping_and_keeps_domain_sid() {
        let l = log();
        let fake = Fake::new(&l);
        let no_map = ApplyContext {
            sid_map: BTreeMap::new(),
            ..ctx()
        };
        let (out, _) = run(&fake, &payload(), &no_map);
        assert_eq!(out.status, ItemStatus::Failed);
        assert!(out.message.contains("chưa có tài khoản"), "{}", out.message);

        // User domain: cùng SID, có trên máy đích, không có trong sid_map.
        let mut fake = Fake::new(&l);
        fake.accounts.insert(SRC.into());
        let (out, _) = run(&fake, &payload(), &no_map);
        assert_eq!(out.status, ItemStatus::Done, "{}", out.message);
        assert_eq!(fake.registered.borrow()[0].user, SRC);
    }

    #[test]
    fn apply_password_task_is_manual() {
        let l = log();
        let mut fake = Fake::new(&l);
        fake.def.principal.logon = TASK_LOGON_PASSWORD.0;
        let mut p = payload();
        p.logon_type = TaskLogonType::Password;
        let (out, _) = run(&fake, &p, &ctx());
        assert_eq!(out.status, ItemStatus::Manual);
        assert!(!out.conflict);
        assert!(out.message.contains("mật khẩu"), "{}", out.message);
    }

    #[test]
    fn apply_requires_copied_pe_file_inside_install_dir() {
        let l = log();
        let status = |p: &TaskPayload, fake: &Fake, files: &[&str]| {
            let (out, _) = run_with(fake, p, &ctx(), INSTALL, files, true);
            (out.status, out.message)
        };
        let files = [r"d:\apps\acme\update.exe", r"d:\apps\other\update.exe"];
        // Chương trình chưa chép.
        let mut p = payload();
        p.actions[0].exe = pf(r"Acme\other.exe");
        let (s, m) = status(&p, &Fake::new(&l), &files);
        assert_eq!(s, ItemStatus::Failed);
        assert!(m.contains("Chưa chép được"), "{m}");
        // Không phải PE, hoặc không mở được không qua liên kết.
        let mut fake = Fake::new(&l);
        fake.pe_file = false;
        let (s, m) = status(&payload(), &fake, &files);
        assert_eq!(s, ItemStatus::Failed);
        assert!(m.contains("không phải tệp chương trình"), "{m}");
        // Chương trình của app khác (dù có trong app_files).
        let mut p = payload();
        p.actions[0].exe = pf(r"Other\update.exe");
        let (s, m) = status(&p, &Fake::new(&l), &files);
        assert_eq!(s, ItemStatus::Failed);
        assert!(m.contains("ngoài thư mục cài"), "{m}");
        // Thư mục làm việc ngoài thư mục cài; không phải thư mục thật.
        let mut p = payload();
        p.actions[0].working_dir = Some(pf("Other"));
        assert_eq!(status(&p, &Fake::new(&l), &files).0, ItemStatus::Failed);
        let mut fake = Fake::new(&l);
        fake.plain_dir = false;
        let (s, m) = status(&payload(), &fake, &files);
        assert_eq!(s, ItemStatus::Failed);
        assert!(m.contains("Thư mục làm việc"), "{m}");
        // Task quyền thường: token đối số trỏ ra ngoài vẫn được.
        let mut p = payload();
        p.actions[0].args = vec![ArgToken::Path {
            path: LogicalPath::new(PathRoot::ProgramData, r"Acme\a.conf").unwrap(),
        }];
        assert_eq!(status(&p, &Fake::new(&l), &files).0, ItemStatus::Done);
    }

    #[test]
    fn apply_elevated_task_rules() {
        let l = log();
        // `d:\data\acme\update.exe`: ca "ngoài Program Files" cần exe là file đã chép, vì mục 2.2
        // (Failed) giờ kiểm trước mục 2.2a (Manual).
        let files = [
            r"d:\apps\acme\update.exe",
            r"d:\apps\acme\python3.exe",
            r"d:\data\acme\update.exe",
        ];
        let apply = |p: &TaskPayload, fake: &Fake, install: &str, secure: bool| {
            let (out, _) = run_with(fake, p, &ctx(), install, &files, secure);
            (out.status, out.message)
        };
        let highest = |l: &Rc<RefCell<Vec<String>>>| {
            let mut f = Fake::new(l);
            f.def.principal.run_level = TASK_RUNLEVEL_HIGHEST.0;
            f
        };
        let mut hp = payload();
        hp.run_level = TaskRunLevel::Highest;

        // User highest: cần cây chương trình an toàn.
        let (s, m) = apply(&hp, &highest(&l), INSTALL, false);
        assert_eq!(s, ItemStatus::Manual);
        assert!(m.contains("người dùng thường"), "{m}");
        assert_eq!(apply(&hp, &highest(&l), INSTALL, true).0, ItemStatus::Done);
        // User quyền thường: không xét ACL.
        assert_eq!(
            apply(&payload(), &Fake::new(&l), INSTALL, false).0,
            ItemStatus::Done
        );

        // Thư mục cài ngoài Program Files.
        let mut p = hp.clone();
        p.actions[0].exe = LogicalPath::new(PathRoot::ProgramData, r"Acme\update.exe").unwrap();
        p.actions[0].working_dir = None;
        let (s, m) = apply(&p, &highest(&l), r"D:\Data\Acme", true);
        assert_eq!(s, ItemStatus::Manual);
        assert!(m.contains("Program Files"), "{m}");

        // Trình thông dịch.
        let mut p = hp.clone();
        p.actions[0].exe = pf(r"Acme\python3.exe");
        let (s, m) = apply(&p, &highest(&l), INSTALL, true);
        assert_eq!(s, ItemStatus::Manual);
        assert!(m.contains("trình thông dịch"), "{m}");
        assert!(is_interpreter(Path::new(r"C:\x\PowerShell.EXE")));
        assert!(is_interpreter(Path::new(r"C:\x\pythonw.exe")));
        assert!(!is_interpreter(Path::new(r"C:\x\update.exe")));

        // Token đối số trỏ ra ngoài thư mục cài, hoặc chữ trông như đường dẫn.
        let outside = [
            ArgToken::Path {
                path: LogicalPath::new(PathRoot::ProgramData, r"Acme\a.conf").unwrap(),
            },
            text(r"%TEMP%\x"),
        ];
        for t in outside {
            let mut p = hp.clone();
            p.actions[0].args = vec![t];
            let (s, m) = apply(&p, &highest(&l), INSTALL, true);
            assert_eq!(s, ItemStatus::Manual, "{m}");
            assert!(m.contains("ngoài thư mục"), "{m}");
        }
        let mut p = hp.clone();
        p.actions[0].args = vec![ArgToken::Path {
            path: pf(r"Acme\a.conf"),
        }];
        assert_eq!(apply(&p, &highest(&l), INSTALL, true).0, ItemStatus::Done);

        // Tài khoản máy.
        let mut p = payload();
        p.principal = TaskPrincipal::NetworkService;
        p.logon_type = TaskLogonType::ServiceAccount;
        let fake = Fake::machine(&l, "S-1-5-20");
        assert_eq!(apply(&p, &fake, INSTALL, false).0, ItemStatus::Manual);
        let fake = Fake::machine(&l, "S-1-5-20");
        assert_eq!(apply(&p, &fake, INSTALL, true).0, ItemStatus::Done);
    }

    #[test]
    fn apply_machine_account_registers_with_explicit_account() {
        let l = log();
        let fake = Fake::machine(&l, "SYSTEM");
        let mut p = payload();
        p.principal = TaskPrincipal::System;
        p.logon_type = TaskLogonType::ServiceAccount;
        let (out, _) = run(&fake, &p, &ctx());
        assert_eq!(out.status, ItemStatus::Done, "{}", out.message);
        let reg = fake.registered.borrow();
        assert_eq!(reg[0].user, "machine:S-1-5-18");
        assert_eq!(reg[0].logon, TaskLogonType::ServiceAccount);
    }

    #[test]
    fn apply_fails_when_xml_does_not_match_payload() {
        let status = |f: &dyn Fn(&mut Fake)| {
            let l = log();
            let mut fake = Fake::new(&l);
            f(&mut fake);
            run(&fake, &payload(), &ctx()).0.status
        };
        let failed = ItemStatus::Failed;
        assert_eq!(
            status(&|f| f.def.principal.logon = TASK_LOGON_S4U.0),
            failed
        );
        assert_eq!(
            status(&|f| f.def.principal.run_level = TASK_RUNLEVEL_HIGHEST.0),
            failed
        );
        assert_eq!(
            status(&|f| f.def.principal.user_id = "S-1-5-18".into()),
            failed
        );
        assert_eq!(
            status(&|f| f.def.principal.group_id = "S-1-5-32-545".into()),
            failed
        );
        assert_eq!(status(&|f| f.def.total = 2), failed);
        assert_eq!(status(&|f| f.def.enabled = false), failed);
        assert_eq!(
            status(&|f| {
                f.def.total = 2;
                f.def.actions.push(ExecAction {
                    index: 2,
                    ..Default::default()
                });
            }),
            failed
        );
        // Tên user máy cũ không giải được trên máy mới: chấp nhận; tên giải ra SID đích: chấp nhận;
        // giải ra user khác: lệch.
        assert_eq!(
            status(&|f| f.def.principal.user_id = r"MAYCU\an".into()),
            ItemStatus::Done
        );
        assert_eq!(
            status(&|f| {
                f.def.principal.user_id = "an".into();
                f.names.insert("an".into(), DST.into());
            }),
            ItemStatus::Done
        );
        assert_eq!(
            status(&|f| {
                f.def.principal.user_id = "khac".into();
                f.names.insert("khac".into(), "S-1-5-21-7-8-9-1003".into());
            }),
            failed
        );
    }

    #[test]
    fn apply_maps_trigger_users_or_fails() {
        let l = log();
        let mut fake = Fake::new(&l);
        fake.def.triggers = vec![(1, SRC.into()), (3, DST.into())];
        let (out, _) = run(&fake, &payload(), &ctx());
        assert_eq!(out.status, ItemStatus::Done, "{}", out.message);
        assert_eq!(
            fake.registered.borrow()[0].def.triggers,
            vec![(1, DST.to_string()), (3, DST.to_string())]
        );

        let mut fake = Fake::new(&l);
        fake.def.triggers = vec![(1, "S-1-5-21-5-5-5-1005".into())];
        assert_eq!(run(&fake, &payload(), &ctx()).0.status, ItemStatus::Failed);
    }

    #[test]
    fn apply_reports_success_with_warning() {
        let l = log();
        let mut fake = Fake::new(&l);
        fake.warning = Some(SCHED_S_BATCH_LOGON_PROBLEM);
        fake.def.principal.logon = TASK_LOGON_S4U.0;
        let mut p = payload();
        p.logon_type = TaskLogonType::S4u;
        let (out, _) = run(&fake, &p, &ctx());
        assert_eq!(out.status, ItemStatus::Done);
        assert!(out.message.contains("cảnh báo"), "{}", out.message);
    }

    #[test]
    fn activate_requires_marker_and_follows_source_state() {
        let l = log();
        let fake = Fake::new(&l);
        run(&fake, &payload(), &ctx());
        assert!(!fake.task(TASK).unwrap().enabled);
        l.borrow_mut().clear();
        // Máy nguồn tắt: giữ tắt.
        let mut off = payload();
        off.enabled = false;
        activate_with(&fake, &off, RUN).unwrap();
        assert!(l.borrow().is_empty());
        // Máy nguồn bật: bật.
        activate_with(&fake, &payload(), RUN).unwrap();
        assert!(fake.task(TASK).unwrap().enabled);
        // Chạy lại pha bật: không ghi lần hai.
        activate_with(&fake, &payload(), RUN).unwrap();
        assert_eq!(*l.borrow(), vec![format!("set_enabled {TASK} true")]);
        // Dấu của lần chạy khác, task bị thay, task không còn: lỗi, không đụng.
        l.borrow_mut().clear();
        assert!(activate_with(&fake, &payload(), "other-run").is_err());
        fake.tasks.borrow_mut().get_mut(TASK).unwrap().source = "Acme".into();
        assert!(activate_with(&fake, &payload(), RUN).is_err());
        fake.tasks.borrow_mut().clear();
        assert!(activate_with(&fake, &payload(), RUN).is_err());
        assert!(l.borrow().is_empty());
    }

    /// Hoàn tác bị chặn, giữ đúng thư mục cài, `reason` có đường dẫn task và `kind`.
    fn assert_blocked(r: Result<(), TaskError>, kind: &str) {
        match r {
            Err(TaskError::Blocked { reason, keep }) => {
                assert_eq!(keep, PathBuf::from(INSTALL));
                assert!(reason.contains(TASK), "{reason}");
                assert!(reason.contains(kind), "{reason}");
            }
            other => panic!("cần Blocked, có {other:?}"),
        }
    }

    #[test]
    fn undo_is_repeatable_and_deletes_own_task() {
        let l = log();
        let fake = Fake::new(&l);
        let (_, undos) = run(&fake, &payload(), &ctx());
        l.borrow_mut().clear();
        // Hoàn tác theo thứ tự ngược của journal, hai lần.
        for _ in 0..2 {
            for u in undos.iter().rev() {
                undo_with(&fake, u).unwrap();
            }
        }
        assert_eq!(
            *l.borrow(),
            vec![
                format!("set_enabled {TASK} false"),
                format!("stop {TASK}"),
                format!("delete_task {TASK}"),
                r"delete_folder \Acme".to_string(),
            ]
        );
    }

    #[test]
    fn undo_blocks_while_running_or_not_owned() {
        // Còn chạy sau 30 giây: chặn, giữ task.
        let l = log();
        let mut fake = Fake::new(&l);
        let (_, undos) = run(&fake, &payload(), &ctx());
        fake.running = true;
        let task_undo = undos.last().unwrap();
        assert_blocked(undo_with(&fake, task_undo), "còn chạy");
        assert!(fake.task(TASK).is_some());

        // Dấu khác (bên khác tạo lại cùng tên): chặn nếu trỏ vào thư mục cài, theo chương trình,
        // thư mục làm việc, đối số, hay có hành động không kiểm được.
        let l = log();
        let fake = Fake::new(&l);
        let (_, undos) = run(&fake, &payload(), &ctx());
        let task_undo = undos.last().unwrap();
        l.borrow_mut().clear();
        let not_owned = "không mang dấu";
        for (exe, args, dir) in [
            (r#""d:\APPS\acme\update.exe""#, "", ""),
            (r"C:\Tools\x.exe", "", r"D:\Apps\Acme\data"),
            (r"C:\Tools\x.exe", r#"--conf "D:\Apps\Acme\a.conf""#, ""),
            (r"C:\Tools\x.exe", r"--conf=D:\Apps\Acme\a.conf", ""),
            (r"C:\Tools\x.exe", r"%NOPE%\x", ""),
            ("update.exe", "", ""),
        ] {
            fake.foreign(exe, args, dir);
            assert_blocked(undo_with(&fake, task_undo), not_owned);
            assert_blocked(undo_with(&fake, &guard()), not_owned);
        }
        fake.foreign(r"C:\Tools\x.exe", "/q", "");
        fake.tasks.borrow_mut().get_mut(TASK).unwrap().total = 2;
        assert_blocked(undo_with(&fake, task_undo), not_owned);
        // Không trỏ vào thư mục cài (kể cả `D:\Apps\Acme2`): giữ, Ok.
        fake.foreign(
            r"D:\Apps\Acme2\x.exe",
            r"/q D:\Apps\Acme2\a.conf",
            r"C:\Tools",
        );
        for u in undos.iter().rev().chain([&guard()]) {
            undo_with(&fake, u).unwrap();
        }
        assert!(l.borrow().is_empty());
        assert!(fake.task(TASK).is_some());
        assert!(fake.folder_exists(r"\Acme").unwrap());
        // Bản ghi bảo vệ: task không còn → Ok.
        fake.tasks.borrow_mut().clear();
        undo_with(&fake, &guard()).unwrap();
    }

    #[test]
    fn undo_com_errors_are_blocked_never_failed() {
        for op in ["get", "set_enabled", "stop", "delete"] {
            let l = log();
            let mut fake = Fake::new(&l);
            let (_, undos) = run(&fake, &payload(), &ctx());
            fake.fail = Some(op);
            let r = undo_with(&fake, undos.last().unwrap());
            assert_blocked(r, "0x80070005");
            assert!(fake.task(TASK).is_some(), "{op}");
        }
        let l = log();
        let mut fake = Fake::new(&l);
        fake.foreign(r"C:\Tools\x.exe", "", "");
        fake.fail = Some("get");
        assert_blocked(undo_with(&fake, &guard()), "kiểm tra rồi chạy lại");

        // Bản ghi hỏng: lỗi thường.
        let fake = Fake::new(&l);
        let failed = |u: TaskUndo| matches!(undo_with(&fake, &u), Err(TaskError::Failed(_)));
        assert!(failed(TaskUndo::Task(TaskCreated {
            path: r"\Microsoft\Windows\X".into(),
            marker: MARK.into(),
            install_dir: INSTALL.into(),
        })));
        assert!(failed(TaskUndo::Task(TaskCreated {
            path: TASK.into(),
            marker: "khác".into(),
            install_dir: INSTALL.into(),
        })));
        assert!(failed(TaskUndo::Guard(TaskGuard {
            guard: TASK.into(),
            install_dir: "Acme".into(),
        })));
        assert!(failed(TaskUndo::Guard(TaskGuard {
            guard: TASK.into(),
            install_dir: r"D:\".into(),
        })));
        assert!(failed(TaskUndo::Folder(FolderCreated {
            folder: r"\Acme".into(),
            marker: "khác".into(),
        })));
    }

    // ---- `TaskApplier` (W1): đường áp qua `Applier`, Task Scheduler giả ----

    /// Journal giả: lưu bản ghi; `fail_at = Some(k)` → lần `record` thứ k lỗi; `log` (nếu có) nhận
    /// dòng "journal" để thấy thứ tự với các bước tạo.
    #[derive(Default)]
    struct TaskJournal {
        entries: Vec<JournalEntry>,
        fail_at: Option<usize>,
        calls: usize,
        log: Option<Rc<RefCell<Vec<String>>>>,
    }

    impl Journal for TaskJournal {
        fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
            self.calls += 1;
            if self.fail_at == Some(self.calls) {
                return Err(ModelError::Other("journal giả lỗi ghi".into()));
            }
            if let Some(log) = &self.log {
                log.borrow_mut().push("journal".into());
            }
            self.entries.push(entry);
            Ok(())
        }

        fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
            Err(ModelError::Other("không dùng".into()))
        }
    }

    fn task_item(p: &TaskPayload) -> Item {
        Item {
            id: tos_model::ItemId(9),
            group: "Acme".into(),
            context: tos_model::RunContext::Admin,
            owner: None,
            kind: ItemKind::Setting(tos_model::SettingItem {
                kind: SettingKind::ScheduledTask,
                name: p.path.clone(),
                payload: serde_json::to_value(p).unwrap(),
                streams: vec![],
            }),
        }
    }

    /// `ctx()` + phần ADR 0014 của lần áp app (`INSTALL`, `update.exe` đã chép).
    fn app_ctx(phase: ApplyPhase) -> ApplyContext {
        ApplyContext {
            app_files: BTreeSet::from([r"d:\apps\acme\update.exe".to_string()]),
            run_id: RUN.into(),
            install_dir: Some(INSTALL.into()),
            phase,
            ..ctx()
        }
    }

    fn task_applier(fake: Fake) -> TaskApplier<Fake> {
        TaskApplier::with_store(fake, Box::new(secure_tree))
    }

    fn undo_of_entry(e: &JournalEntry) -> TaskUndo {
        let JournalAction::Setting { undo, .. } = &e.action else {
            panic!("cần Setting");
        };
        serde_json::from_value(undo.clone()).unwrap()
    }

    /// `ModelError::UndoBlocked` giữ đúng `INSTALL` (khớp biến thể, không so chuỗi).
    fn assert_undo_blocked(r: Result<(), ModelError>) {
        match r {
            Err(ModelError::UndoBlocked { keep, .. }) => {
                assert_eq!(keep, vec![PathBuf::from(INSTALL)]);
            }
            other => panic!("cần UndoBlocked, có {other:?}"),
        }
    }

    #[test]
    fn applier_registers_disabled_then_activates_only_enabled_tasks() {
        let l = log();
        let a = task_applier(Fake::new(&l));
        assert_eq!(a.name(), "scheduled_task");
        assert!(a.can_apply(&task_item(&payload()).kind));
        let mut j = TaskJournal {
            log: Some(l.clone()),
            ..Default::default()
        };
        let it = task_item(&payload());
        let r = a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        // Mỗi bước tạo có bản ghi ngay trước nó.
        assert_eq!(
            *l.borrow(),
            vec![
                "journal".to_string(),
                r"create_folder \Acme".into(),
                "journal".into(),
                format!("register {TASK}"),
            ]
        );
        for e in &j.entries {
            assert_eq!(e.owner, "scheduled_task");
            assert_eq!(e.user, None);
            assert!(matches!(
                &e.action,
                JournalAction::Setting { kind: SettingKind::ScheduledTask, name, .. } if name == TASK
            ));
        }
        assert_eq!(
            undo_of_entry(&j.entries[1]),
            TaskUndo::Task(TaskCreated {
                path: TASK.into(),
                marker: MARK.into(),
                install_dir: INSTALL.into(),
            })
        );
        assert!(
            !a.store.task(TASK).unwrap().enabled,
            "đăng ký ở trạng thái tắt"
        );

        // Activate: bật, không ghi journal.
        let act = app_ctx(ApplyPhase::Activate);
        let r = a.apply(&it, None, &act, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(a.store.task(TASK).unwrap().enabled);
        assert_eq!(j.entries.len(), 2);

        // Máy nguồn tắt (`enabled = false`): sau Activate task vẫn tắt.
        let l = log();
        let mut fake = Fake::new(&l);
        fake.def.enabled = false;
        let a = task_applier(fake);
        let mut off = payload();
        off.enabled = false;
        let it_off = task_item(&off);
        let mut j = TaskJournal::default();
        assert_eq!(
            a.apply(&it_off, None, &app_ctx(ApplyPhase::Create), &mut j)
                .status,
            ItemStatus::Done
        );
        l.borrow_mut().clear();
        let r = a.apply(&it_off, None, &act, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(!a.store.task(TASK).unwrap().enabled);
        assert!(l.borrow().is_empty());

        // Không mang dấu của lần chạy: Failed "chưa bật được", không bật.
        a.store.tasks.borrow_mut().get_mut(TASK).unwrap().source = "Acme".into();
        let r = a.apply(&it, None, &act, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(r.message.unwrap().contains("chưa bật được"));
        assert!(l.borrow().is_empty());
        // Lỗi COM khi bật cũng là "chưa bật được".
        let l = log();
        let a = task_applier(Fake::new(&l));
        let mut j = TaskJournal::default();
        a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
        let a = TaskApplier::with_store(
            Fake {
                fail: Some("set_enabled"),
                ..a.store
            },
            a.tree,
        );
        let r = a.apply(&it, None, &act, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(r.message.unwrap().contains("chưa bật được"));
    }

    /// Journal theo từng bước: `record` của bước k lỗi → bước k không chạy; hoàn tác các bước < k
    /// đúng (ADR 0014 mục 2.4).
    #[test]
    fn applier_journal_failure_at_each_step() {
        let mut p = payload();
        p.path = r"\Acme\Sub\Deep\Acme Updater".into();
        let it = task_item(&p);
        for k in 1..=3 {
            let l = log();
            let fake = Fake::new(&l);
            fake.folders.borrow_mut().insert(r"\Acme".into());
            let a = task_applier(fake);
            let mut j = TaskJournal {
                fail_at: Some(k),
                ..Default::default()
            };
            let r = a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
            assert_eq!(r.status, ItemStatus::Failed, "bước {k}");
            assert_eq!(j.entries.len(), k - 1);
            let want: Vec<String> = [r"create_folder \Acme\Sub", r"create_folder \Acme\Sub\Deep"]
                [..k - 1]
                .iter()
                .map(|s| s.to_string())
                .collect();
            assert_eq!(*l.borrow(), want, "bước {k} không được chạy");
            assert!(a.store.registered.borrow().is_empty());
            for e in j.entries.iter().rev() {
                a.undo(e).unwrap();
            }
            assert_eq!(
                *a.store.folders.borrow(),
                BTreeSet::from([r"\Acme".to_string()]),
                "bước {k}"
            );
        }
        // Bản ghi bảo vệ (xung đột) lỗi → Failed.
        let l = log();
        let fake = Fake::new(&l);
        fake.foreign(r"C:\Tools\x.exe", "", "");
        let a = task_applier(fake);
        let mut j = TaskJournal {
            fail_at: Some(1),
            ..Default::default()
        };
        let r = a.apply(
            &task_item(&payload()),
            None,
            &app_ctx(ApplyPhase::Create),
            &mut j,
        );
        assert_eq!(r.status, ItemStatus::Failed);
    }

    /// Mất điện sau từng bước (journal có, đối tượng chưa có/đã có) → `undo` đúng.
    #[test]
    fn applier_undo_after_power_loss() {
        let it = task_item(&payload());
        for (fail, created) in [("create_folder", false), ("register", false)] {
            let l = log();
            let mut fake = Fake::new(&l);
            fake.fail = Some(fail);
            let a = task_applier(fake);
            let mut j = TaskJournal::default();
            let r = a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
            assert_eq!(r.status, ItemStatus::Failed, "{fail}");
            assert_eq!(a.store.task(TASK).is_some(), created);
            let a = TaskApplier::with_store(
                Fake {
                    fail: None,
                    ..a.store
                },
                a.tree,
            );
            for _ in 0..2 {
                for e in j.entries.iter().rev() {
                    a.undo(e).unwrap();
                }
            }
            assert!(a.store.folders.borrow().is_empty(), "{fail}");
        }
        // Đã đăng ký (dấu đã có trong định nghĩa): hoàn tác xóa task và thư mục.
        let l = log();
        let a = task_applier(Fake::new(&l));
        let mut j = TaskJournal::default();
        a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
        for e in j.entries.iter().rev() {
            a.undo(e).unwrap();
        }
        assert!(a.store.task(TASK).is_none());
        assert!(a.store.folders.borrow().is_empty());
    }

    /// Bên khác tạo cùng tên giữa kiểm và đăng ký; người dùng tạo lại sau; lỗi COM, còn chạy: `undo`
    /// qua `Applier` → `Ok` hoặc `UndoBlocked` (khớp biến thể). Bản ghi hỏng → lỗi thường.
    #[test]
    fn applier_undo_conflicts_recreation_and_errors() {
        let it = task_item(&payload());
        let ctx = app_ctx(ApplyPhase::Create);
        // Race: Manual + bản ghi bảo vệ (sau bản ghi thư mục, task).
        let l = log();
        let mut fake = Fake::new(&l);
        fake.race = true;
        let a = task_applier(fake);
        let mut j = TaskJournal::default();
        let r = a.apply(&it, None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert_eq!(undo_of_entry(j.entries.last().unwrap()), guard());
        a.store.foreign(r"D:\Apps\Acme\update.exe", "", "");
        assert_undo_blocked(a.undo(j.entries.last().unwrap()));
        a.store.foreign(r"C:\Tools\x.exe", "/q", "");
        l.borrow_mut().clear();
        for e in j.entries.iter().rev() {
            a.undo(e).unwrap();
        }
        assert!(l.borrow().is_empty(), "không đụng task của bên khác");
        assert!(a.store.task(TASK).is_some());

        // Người dùng xóa rồi tạo lại task cùng tên (không dấu): không trỏ vào → Ok, không đụng.
        let l = log();
        let a = task_applier(Fake::new(&l));
        let mut j = TaskJournal::default();
        a.apply(&it, None, &ctx, &mut j);
        a.store.foreign(r"C:\Users\an\tool.exe", "", "");
        l.borrow_mut().clear();
        a.undo(&j.entries[1]).unwrap();
        assert!(l.borrow().is_empty());
        assert!(a.store.task(TASK).is_some());
        a.store.foreign(r"D:\Apps\Acme\update.exe", "", "");
        assert_undo_blocked(a.undo(&j.entries[1]));

        // Mọi lỗi COM (mở, tắt, dừng, xóa) và còn instance → UndoBlocked.
        for op in ["get", "set_enabled", "stop", "delete", "running"] {
            let l = log();
            let a = task_applier(Fake::new(&l));
            let mut j = TaskJournal::default();
            a.apply(&it, None, &ctx, &mut j);
            let a = TaskApplier::with_store(
                Fake {
                    fail: (op != "running").then_some(op),
                    running: op == "running",
                    ..a.store
                },
                a.tree,
            );
            assert_undo_blocked(a.undo(&j.entries[1]));
            assert!(a.store.task(TASK).is_some(), "{op}");
        }

        // Bản ghi hỏng / sai loại: lỗi thường, không gọi Task Scheduler.
        let l = log();
        let a = task_applier(Fake {
            fail: Some("get"),
            ..Fake::new(&l)
        });
        for (kind, undo) in [
            (
                SettingKind::ScheduledTask,
                serde_json::json!({"path": TASK}),
            ),
            (
                SettingKind::ScheduledTask,
                serde_json::json!({"path": TASK, "marker": "khác", "install_dir": INSTALL}),
            ),
            (SettingKind::Service, serde_json::to_value(guard()).unwrap()),
        ] {
            let e = JournalEntry {
                owner: "scheduled_task".into(),
                user: None,
                action: JournalAction::Setting {
                    kind,
                    name: TASK.into(),
                    undo,
                },
            };
            let r = a.undo(&e);
            assert!(matches!(r, Err(ModelError::Other(_))), "{r:?}");
        }
        assert!(l.borrow().is_empty());
    }

    /// Mục 2.2 trước mục 2.2a: thư mục làm việc ngoài thư mục cài → `Failed` cả khi chạy quyền cao;
    /// task user `limited` không kiểm ACL, không cần Program Files.
    #[test]
    fn applier_role_checks_precede_elevated_checks() {
        let l = log();
        let mut fake = Fake::new(&l);
        fake.def.principal.run_level = TASK_RUNLEVEL_HIGHEST.0;
        let calls = Rc::new(Cell::new(0));
        let c = calls.clone();
        let a = TaskApplier::with_store(
            fake,
            Box::new(move |_: &Path| -> crate::Result<AclVerdict> {
                c.set(c.get() + 1);
                Ok(AclVerdict {
                    secure: false,
                    rule: AclRule::WriteAce,
                })
            }),
        );
        let mut hp = payload();
        hp.run_level = TaskRunLevel::Highest;
        hp.actions[0].working_dir = Some(pf("Other"));
        let mut j = TaskJournal::default();
        let r = a.apply(&task_item(&hp), None, &app_ctx(ApplyPhase::Create), &mut j);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert!(r.message.unwrap().contains("Thư mục làm việc"));
        assert_eq!(calls.get(), 0);
        // Trong thư mục cài: tới kiểm ACL, cây không an toàn → Manual.
        hp.actions[0].working_dir = Some(pf("Acme"));
        let r = a.apply(&task_item(&hp), None, &app_ctx(ApplyPhase::Create), &mut j);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(r.message.unwrap().contains("người dùng thường"));
        assert_eq!(calls.get(), 1);
        assert!(j.entries.is_empty());

        // User `limited`, thư mục cài ngoài Program Files, cây "không an toàn": vẫn tạo, không gọi
        // kiểm ACL.
        let l = log();
        let calls = Rc::new(Cell::new(0));
        let c = calls.clone();
        let a = TaskApplier::with_store(
            Fake::new(&l),
            Box::new(move |_: &Path| -> crate::Result<AclVerdict> {
                c.set(c.get() + 1);
                Err(crate::WinError::Invalid("giả lỗi".into()))
            }),
        );
        let mut p = payload();
        p.actions[0].exe = LogicalPath::new(PathRoot::ProgramData, r"Acme\update.exe").unwrap();
        p.actions[0].working_dir = None;
        let c = ApplyContext {
            app_files: BTreeSet::from([r"d:\data\acme\update.exe".to_string()]),
            install_dir: Some(r"D:\Data\Acme".into()),
            ..app_ctx(ApplyPhase::Create)
        };
        let r = a.apply(&task_item(&p), None, &c, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(calls.get(), 0);
    }

    /// Dựng rồi tách lại dòng lệnh (ADR 0014 mục 2.1): token rỗng, có dấu cách kết thúc bằng `\`,
    /// `"` sau nhiều `\` (task user `limited`: token chữ không bị luật quyền cao chặn).
    #[test]
    fn applier_command_line_roundtrips_tricky_tokens() {
        let l = log();
        let a = task_applier(Fake::new(&l));
        let tokens = [
            "",
            r"a b\",
            r#"x\\\"y"#,
            r"dir with space\\",
            r#"say "hi""#,
            "plain",
        ];
        let mut p = payload();
        p.actions[0].args = tokens.iter().map(|t| text(t)).collect();
        let mut j = TaskJournal::default();
        let r = a.apply(&task_item(&p), None, &app_ctx(ApplyPhase::Create), &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let reg = a.store.registered.borrow();
        let args = &reg[0].def.actions[0].arguments;
        assert_eq!(split_args(args).unwrap(), tokens);
    }

    /// XML lệch payload → `Failed`; payload hỏng → `Failed` không lộ dữ liệu; `Debug` của payload,
    /// undo, kết quả và journal không có bí mật giả.
    #[test]
    fn applier_mismatch_bad_payload_and_secrets() {
        const SECRET: &str = "tos-fake-secret-9Kp";
        let l = log();
        let mut fake = Fake::new(&l);
        fake.def.principal.run_level = TASK_RUNLEVEL_HIGHEST.0;
        let a = task_applier(fake);
        let mut j = TaskJournal::default();
        let r = a.apply(
            &task_item(&payload()),
            None,
            &app_ctx(ApplyPhase::Create),
            &mut j,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(j.entries.is_empty() && a.store.registered.borrow().is_empty());

        let a = task_applier(Fake::new(&l));
        let mut bad = task_item(&payload());
        if let ItemKind::Setting(s) = &mut bad.kind {
            s.payload["xml"] = serde_json::json!(5);
            s.payload["secret"] = serde_json::json!(SECRET);
        }
        let r = a.apply(&bad, None, &app_ctx(ApplyPhase::Create), &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!format!("{r:?}").contains(SECRET));
        let mut renamed = task_item(&payload());
        if let ItemKind::Setting(s) = &mut renamed.kind {
            s.name = r"\Acme\Other".into();
        }
        assert_eq!(
            a.apply(&renamed, None, &app_ctx(ApplyPhase::Create), &mut j)
                .status,
            ItemStatus::Failed
        );
        let no_dir = ApplyContext {
            install_dir: None,
            ..app_ctx(ApplyPhase::Create)
        };
        assert_eq!(
            a.apply(&task_item(&payload()), None, &no_dir, &mut j)
                .status,
            ItemStatus::Failed
        );
        assert!(j.entries.is_empty());

        let mut p = payload();
        p.xml = format!("<Task><!-- {SECRET} --></Task>");
        p.actions[0].args = vec![text(&format!("--token={SECRET}"))];
        let r = a.apply(&task_item(&p), None, &app_ctx(ApplyPhase::Create), &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        for s in [
            format!("{p:?}"),
            format!("{r:?}"),
            format!("{:?}", j.entries),
            serde_json::to_string(&j.entries).unwrap(),
        ] {
            assert!(!s.contains(SECRET), "{s}");
        }
    }

    /// Kiểm vai trò bằng `guard::check_role` thật (file thật trong thư mục tạm dạng thường): exe
    /// ngoài `app_files`, chỉ `MZ`, hard link, thư mục làm việc hay token `path` không có → `Failed`.
    #[test]
    fn applier_roles_on_real_files() {
        let tmp = normal_temp_dir("tos-task-roles");
        let pf_dir = tmp.0.join("PF");
        let app = pf_dir.join("Acme");
        fs::create_dir_all(app.join("data")).unwrap();
        let exe = app.join("update.exe");
        fs::write(&exe, minimal_pe()).unwrap();
        fs::write(app.join("a.conf"), b"x").unwrap();
        let install = app.to_string_lossy().into_owned();
        let base = ApplyContext {
            roots: BTreeMap::from([(
                PathRoot::ProgramFiles,
                pf_dir.to_string_lossy().into_owned(),
            )]),
            app_files: BTreeSet::from([norm_file(&exe)]),
            run_id: RUN.into(),
            install_dir: Some(install.clone()),
            ..ctx()
        };
        let l = log();
        let mut fake = Fake::new(&l);
        fake.real_roles = true;
        let a = task_applier(fake);
        let mut p = payload();
        p.actions[0].working_dir = Some(pf(r"Acme\data"));
        p.actions[0].args = vec![ArgToken::Path {
            path: pf(r"Acme\a.conf"),
        }];
        let apply = |p: &TaskPayload, c: &ApplyContext| {
            let mut j = TaskJournal::default();
            let r = a.apply(&task_item(p), None, c, &mut j);
            if r.status != ItemStatus::Done {
                assert!(j.entries.is_empty());
            }
            r
        };
        let failed = |p: &TaskPayload, c: &ApplyContext, needle: &str| {
            let r = apply(p, c);
            assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
            assert!(
                r.message.as_ref().unwrap().contains(needle),
                "{:?}",
                r.message
            );
        };
        // Exe chưa thuộc app_files.
        let none = ApplyContext {
            app_files: BTreeSet::new(),
            ..base.clone()
        };
        failed(&p, &none, "Chưa chép được");
        // Thư mục làm việc, token đường dẫn không có trên đĩa.
        let mut q = p.clone();
        q.actions[0].working_dir = Some(pf(r"Acme\khong-co"));
        failed(&q, &base, "Thư mục làm việc");
        let mut q = p.clone();
        q.actions[0].args = vec![ArgToken::Path {
            path: pf(r"Acme\khong-co.conf"),
        }];
        failed(&q, &base, "trong lệnh");
        // Chỉ có `MZ`: không phải PE.
        fs::write(&exe, b"MZ").unwrap();
        failed(&p, &base, "không phải tệp chương trình");
        fs::write(&exe, minimal_pe()).unwrap();
        // Hard link.
        fs::hard_link(&exe, app.join("alias.exe")).unwrap();
        failed(&p, &base, "nhiều liên kết cứng");
        fs::remove_file(app.join("alias.exe")).unwrap();
        let r = apply(&p, &base);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    }

    /// TOCTOU (phản biện Codex, V-A4.2): task A bị xóa và B cùng đường dẫn được tạo giữa các
    /// bước. Đối tượng đã lấy làm việc theo đường dẫn, nên lệnh ghi ngay sau lúc bị thay rơi vào B;
    /// lần đọc lại dấu ngay sau lệnh đó thấy B → chặn (`UndoBlocked`, kể cả khi B không trỏ vào thư
    /// mục cài) hay `Failed`, không ghi thêm lệnh nào lên B.
    #[test]
    fn replaced_task_is_detected_after_each_write() {
        let it = task_item(&payload());
        let into = r"D:\Apps\Acme\update.exe".to_string();
        let elsewhere = r"C:\Tools\x.exe".to_string();
        let with = |a: TaskApplier<Fake>, step: &'static str, exe: &str| {
            TaskApplier::with_store(
                Fake {
                    swap_after: Some((step, exe.to_string())),
                    opens: Cell::new(0),
                    ..a.store
                },
                a.tree,
            )
        };
        let created = |l: &Rc<RefCell<Vec<String>>>| {
            let a = task_applier(Fake::new(l));
            let mut j = TaskJournal::default();
            a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
            l.borrow_mut().clear();
            (a, j)
        };
        let b_of = |a: &TaskApplier<Fake>, exe: &str| {
            let b = a.store.task(TASK).expect("B còn");
            assert_eq!(b.source, "Acme");
            assert_eq!(b.exec[0].path, exe);
            b
        };
        let (off, stop) = (format!("set_enabled {TASK} false"), format!("stop {TASK}"));
        for exe in [&into, &elsewhere] {
            for (step, expected) in [
                // Thay sau lần đọc dấu: lệnh tắt rơi vào B (hành vi thật), rồi bị phát hiện.
                ("open1", vec![off.clone()]),
                // Thay sau lệnh tắt: phát hiện trước khi dừng, B không bị đụng.
                ("set_enabled", vec![off.clone()]),
                // Thay sau lần đọc lại thứ nhất: lệnh dừng rơi vào B, rồi bị phát hiện.
                ("open2", vec![off.clone(), stop.clone()]),
                ("stop", vec![off.clone(), stop.clone()]),
            ] {
                let l = log();
                let (a, j) = created(&l);
                let a = with(a, step, exe);
                match a.undo(&j.entries[1]) {
                    Err(ModelError::UndoBlocked { reason, keep }) => {
                        assert_eq!(keep, vec![PathBuf::from(INSTALL)]);
                        assert!(reason.contains("bị thay"), "{reason}");
                    }
                    other => panic!("{step}: cần UndoBlocked, có {other:?}"),
                }
                b_of(&a, exe);
                assert_eq!(*l.borrow(), expected, "{step} {exe}: không xóa B");
            }
        }

        // `Activate`, thay sau lần đọc dấu: B (đang tắt) bị bật nhầm như máy thật, nhưng phát hiện
        // ngay → `Failed`.
        let l = log();
        let (a, mut j) = created(&l);
        let a = with(a, "open1", &into);
        let r = a.apply(&it, None, &app_ctx(ApplyPhase::Activate), &mut j);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        let msg = r.message.unwrap();
        assert!(
            msg.contains("chưa bật được") && msg.contains("rơi vào"),
            "{msg}"
        );
        assert!(b_of(&a, &into).enabled, "giới hạn đã biết: B bị bật nhầm");
        assert_eq!(*l.borrow(), vec![format!("set_enabled {TASK} true")]);
        // Thay sau lệnh bật: phát hiện, B giữ nguyên trạng thái tắt.
        let l = log();
        let (a, mut j) = created(&l);
        let a = with(a, "set_enabled", &into);
        let r = a.apply(&it, None, &app_ctx(ApplyPhase::Activate), &mut j);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert!(!b_of(&a, &into).enabled, "B không bị bật");
    }

    /// Task biến mất ngay sau một lệnh ghi (bên khác xóa): lần đọc lại thấy không còn → pha bật
    /// `Failed`, hoàn tác `Ok` và không gửi lệnh ghi nào nữa.
    #[test]
    fn task_gone_after_write_stops_further_writes() {
        let it = task_item(&payload());
        let l = log();
        let a = task_applier(Fake::new(&l));
        let mut j = TaskJournal::default();
        a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
        let a = TaskApplier::with_store(
            Fake {
                swap_after: Some(("set_enabled", String::new())),
                opens: Cell::new(0),
                ..a.store
            },
            a.tree,
        );
        l.borrow_mut().clear();
        let r = a.apply(&it, None, &app_ctx(ApplyPhase::Activate), &mut j);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        let msg = r.message.unwrap();
        assert!(msg.contains("không còn tác vụ này"), "{msg}");
        assert_eq!(*l.borrow(), vec![format!("set_enabled {TASK} true")]);

        for (step, expected) in [
            ("set_enabled", vec![format!("set_enabled {TASK} false")]),
            (
                "stop",
                vec![format!("set_enabled {TASK} false"), format!("stop {TASK}")],
            ),
        ] {
            let l = log();
            let a = task_applier(Fake::new(&l));
            let mut j = TaskJournal::default();
            a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
            let a = TaskApplier::with_store(
                Fake {
                    swap_after: Some((step, String::new())),
                    opens: Cell::new(0),
                    ..a.store
                },
                a.tree,
            );
            l.borrow_mut().clear();
            a.undo(&j.entries[1]).unwrap();
            assert!(a.store.task(TASK).is_none());
            assert_eq!(*l.borrow(), expected, "{step}: không dừng/xóa thêm");
        }
    }

    /// Chạy lại hoàn tác sau `Blocked` "bị thay": lần mở đầu gặp B (dấu khác) → quy tắc lúc mở
    /// (ADR 0014 mục 4): B không trỏ vào thư mục cài → `Ok`; trỏ vào → vẫn `UndoBlocked`. Không
    /// lần nào ghi lên B.
    #[test]
    fn undo_rerun_after_replaced_follows_open_rule() {
        let it = task_item(&payload());
        for (exe, blocked) in [
            (r"C:\Tools\x.exe", false),
            (r"D:\Apps\Acme\update.exe", true),
        ] {
            let l = log();
            let a = task_applier(Fake::new(&l));
            let mut j = TaskJournal::default();
            a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
            let a = TaskApplier::with_store(
                Fake {
                    swap_after: Some(("stop", exe.to_string())),
                    opens: Cell::new(0),
                    ..a.store
                },
                a.tree,
            );
            assert_undo_blocked(a.undo(&j.entries[1]));
            let a = TaskApplier::with_store(
                Fake {
                    swap_after: None,
                    ..a.store
                },
                a.tree,
            );
            l.borrow_mut().clear();
            let r = a.undo(&j.entries[1]);
            if blocked {
                match r {
                    Err(ModelError::UndoBlocked { reason, .. }) => {
                        assert!(reason.contains("trỏ vào thư mục cài"), "{reason}");
                    }
                    other => panic!("{exe}: cần UndoBlocked, có {other:?}"),
                }
            } else {
                r.unwrap();
            }
            let b = a.store.task(TASK).expect("B còn");
            assert_eq!((b.source.as_str(), b.exec[0].path.as_str()), ("Acme", exe));
            assert!(!b.enabled, "B không bị bật");
            assert!(l.borrow().is_empty(), "{exe}: không ghi lên B");
        }
    }

    /// Giới hạn còn lại (`shortcut:` trong `undo_with`): `DeleteTask` chỉ nhận đường dẫn, nên nếu
    /// task bị thay đúng giữa lần đọc lại dấu cuối và `DeleteTask`, task mới bị xóa. Test giữ hành
    /// vi này hiển nhiên để không ai tưởng đã đóng hẳn khoảng hở.
    #[test]
    fn residual_gap_between_recheck_and_delete_task() {
        let it = task_item(&payload());
        let l = log();
        let a = task_applier(Fake::new(&l));
        let mut j = TaskJournal::default();
        a.apply(&it, None, &app_ctx(ApplyPhase::Create), &mut j);
        let a = TaskApplier::with_store(
            Fake {
                swap_after: Some(("open3", r"C:\Tools\x.exe".into())),
                opens: Cell::new(0),
                ..a.store
            },
            a.tree,
        );
        a.undo(&j.entries[1]).unwrap();
        assert!(
            a.store.task(TASK).is_none(),
            "giới hạn đã biết: task thay vào bị xóa"
        );
    }

    // "Trỏ vào thư mục cài": test ở `guard.rs` (W0).

    // ---- máy thật ----

    /// Chỉ đọc, không cần admin: duyệt Task Scheduler của máy đang chạy test.
    #[test]
    fn real_collect_is_read_only_and_skips_microsoft_tree() {
        let all = read_all_tasks().unwrap();
        assert!(all.iter().all(|t| !is_microsoft_tree(&t.path)));
        let windir = PathBuf::from(std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into()));
        let roots = BTreeMap::from([(PathRoot::Drive('C'), r"C:\".to_string())]);
        let got = collect_tasks(&[windir], &roots).unwrap();
        for p in &got.tasks {
            p.validate().unwrap();
        }
    }

    /// Dò task cho planner (PR C2), chỉ đọc: task có sẵn của Windows có; tên ngẫu nhiên (trong thư
    /// mục có thật và trong thư mục không có) không.
    #[test]
    fn real_exists_is_read_only_lookup() {
        assert!(exists(r"\Microsoft\Windows\Defrag\ScheduledDefrag").unwrap());
        assert!(!exists(r"\Microsoft\Windows\Defrag\tos-khong-co-7f3a9c2e").unwrap());
        assert!(!exists(r"\tos-khong-co-7f3a9c2e\x").unwrap());
    }

    /// Kiểm vai trò của Task Scheduler thật ([`ComScheduler`], không cần nối COM) đi qua
    /// `guard::check_role` trên file thật: PE tối thiểu đạt, chỉ `MZ` không đạt, hard link không đạt,
    /// thiếu file, thư mục làm việc. (Trước W1 là `is_pe_file` trên `cmd.exe`/`hosts` của System32;
    /// file System32 có thể nhiều liên kết cứng nên không dùng làm mẫu `Role::Code` được.)
    #[test]
    fn real_pe_file() {
        let tmp = normal_temp_dir("tos-task-role");
        let app = tmp.0.join("App");
        fs::create_dir_all(app.join("data")).unwrap();
        fs::write(app.join("a.exe"), minimal_pe()).unwrap();
        fs::write(app.join("b.exe"), b"MZ").unwrap();
        fs::write(app.join("c.exe"), minimal_pe()).unwrap();
        fs::hard_link(app.join("c.exe"), app.join("d.exe")).unwrap();
        let files: BTreeSet<String> = ["a.exe", "b.exe", "c.exe", "e.exe"]
            .iter()
            .map(|f| norm_file(&app.join(f)))
            .collect();
        let install = app.to_string_lossy().into_owned();
        let store = ComScheduler::default();
        let role = |f: &str, r: Role| store.check_role(&app.join(f), r, &files, &install);
        assert_eq!(
            role("a.exe", Role::Code),
            Ok(RoleOk {
                pe: Some(PeInfo { machine: 0x8664 })
            })
        );
        assert_eq!(role("b.exe", Role::Code), Err(RoleError::NotPe));
        assert_eq!(role("c.exe", Role::Code), Err(RoleError::MultiLink));
        assert_eq!(role("e.exe", Role::Code), Err(RoleError::NotCopied));
        assert_eq!(role("data", Role::Dir), Ok(RoleOk { pe: None }));
        assert_eq!(role("a.exe", Role::Dir), Err(RoleError::NotCopied));
        assert_eq!(role("khong-co", Role::ArgPath), Err(RoleError::NotCopied));
        assert!(store.conn.get().is_none(), "kiểm vai trò không nối COM");
    }

    /// Đăng ký, bật rồi hoàn tác một task thật trong `\TransferOS-test\` qua [`TaskApplier`] thật,
    /// chạy bằng user hiện tại; chương trình là bản chép của `cmd.exe` trong thư mục tạm (một liên
    /// kết cứng). Chạy: `cargo test -p tos-win -- --ignored real_task_register`
    #[test]
    #[ignore = "chỉ chạy trên VM: đăng ký task thật"]
    fn real_task_register_activate_and_undo() {
        let me = crate::profile::current_user_sid().unwrap();
        let sysroot = std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into());
        let tmp = normal_temp_dir("tos-task-vm");
        let install = tmp.0.join("App");
        fs::create_dir_all(&install).unwrap();
        let exe = install.join("cmd.exe");
        fs::copy(PathBuf::from(&sysroot).join(r"System32\cmd.exe"), &exe).unwrap();
        let drive = exe.to_string_lossy().chars().next().unwrap();
        let rel = exe.to_string_lossy()[3..].to_string();
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Author"><UserId>{me}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><Enabled>true</Enabled></Settings>
  <Triggers><LogonTrigger><UserId>{me}</UserId></LogonTrigger></Triggers>
  <Actions Context="Author"><Exec><Command>{}</Command><Arguments>/c exit 0</Arguments></Exec></Actions>
</Task>"#,
            exe.display()
        );
        let p = TaskPayload {
            path: r"\TransferOS-test\Sub\P5-3".into(),
            xml,
            principal: TaskPrincipal::User { sid: Sid(me) },
            logon_type: TaskLogonType::InteractiveToken,
            run_level: TaskRunLevel::Limited,
            enabled: true,
            actions: vec![TaskAction {
                exe: LogicalPath::new(PathRoot::Drive(drive), rel).unwrap(),
                args: vec![text("/c"), text("exit"), text("0")],
                working_dir: None,
            }],
        };
        let ctx = ApplyContext {
            roots: BTreeMap::from([(PathRoot::Drive(drive), format!(r"{drive}:\"))]),
            app_files: BTreeSet::from([norm_file(&exe)]),
            run_id: "test-run".into(),
            install_dir: Some(install.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let a = TaskApplier::new();
        let it = task_item(&p);
        let mut j = TaskJournal::default();
        let out = a.apply(&it, None, &ctx, &mut j);
        assert_eq!(out.status, ItemStatus::Done, "{:?}", out.message);
        let store = ComTaskStore::connect().unwrap();
        assert!(!store.get(&p.path).unwrap().unwrap().enabled);
        // Áp lại: task cùng tên → xung đột, chỉ ghi bản ghi bảo vệ.
        let mut guards = TaskJournal::default();
        let again = a.apply(&it, None, &ctx, &mut guards);
        assert_eq!(again.status, ItemStatus::Manual, "{:?}", again.message);
        assert_eq!(guards.entries.len(), 1);
        // Bản ghi bảo vệ: task (dấu của lần chạy) trỏ vào thư mục cài → chặn, không xóa.
        assert!(matches!(
            a.undo(&guards.entries[0]),
            Err(ModelError::UndoBlocked { .. })
        ));
        let act = ApplyContext {
            phase: ApplyPhase::Activate,
            ..ctx.clone()
        };
        assert_eq!(a.apply(&it, None, &act, &mut j).status, ItemStatus::Done);
        assert!(store.get(&p.path).unwrap().unwrap().enabled);
        let other = ApplyContext {
            run_id: "other-run".into(),
            ..act.clone()
        };
        assert_eq!(
            a.apply(&it, None, &other, &mut j).status,
            ItemStatus::Failed
        );
        for _ in 0..2 {
            for e in j.entries.iter().rev() {
                a.undo(e).unwrap();
            }
        }
        assert!(store.get(&p.path).unwrap().is_none());
        assert!(!store.folder_exists(r"\TransferOS-test").unwrap());
        a.undo(&guards.entries[0]).unwrap();
    }

    /// [`ComTaskStore`] thật; ngay sau bước `at` lần đầu (`open`, `set_enabled`) chạy `swap`.
    struct SwapStore<'a> {
        inner: &'a ComTaskStore,
        at: &'static str,
        swap: &'a dyn Fn(),
        done: Cell<bool>,
    }

    impl SwapStore<'_> {
        fn after(&self, step: &str) {
            if step == self.at && !self.done.replace(true) {
                (self.swap)();
            }
        }
    }

    impl TaskStore for SwapStore<'_> {
        type Def = ComTaskDef;
        type Task = ComTask;
        fn open(&self, path: &str) -> Result<Option<(ComTask, ExistingTask)>, ModelError> {
            let r = self.inner.open(path)?;
            self.after("open");
            Ok(r)
        }
        fn folder_exists(&self, folder: &str) -> Result<bool, ModelError> {
            self.inner.folder_exists(folder)
        }
        fn create_folder(&self, folder: &str) -> Result<(), ModelError> {
            self.inner.create_folder(folder)
        }
        fn delete_folder_if_empty(&self, folder: &str) -> Result<(), ModelError> {
            self.inner.delete_folder_if_empty(folder)
        }
        fn load(&self, xml: &str) -> Result<ComTaskDef, ModelError> {
            self.inner.load(xml)
        }
        fn register(
            &self,
            path: &str,
            def: &ComTaskDef,
            user: &str,
            logon: TaskLogonType,
        ) -> Result<Registered, ModelError> {
            self.inner.register(path, def, user, logon)
        }
        fn set_enabled(&self, task: &ComTask, enabled: bool) -> Result<(), ModelError> {
            self.inner.set_enabled(task, enabled)?;
            self.after("set_enabled");
            Ok(())
        }
        fn stop_and_wait(&self, task: &ComTask) -> Result<bool, ModelError> {
            self.inner.stop_and_wait(task)
        }
        fn delete_task(&self, path: &str) -> Result<(), ModelError> {
            self.inner.delete_task(path)
        }
        fn account_exists(&self, sid: &Sid) -> bool {
            self.inner.account_exists(sid)
        }
        fn account_sid(&self, name: &str) -> Option<String> {
            self.inner.account_sid(name)
        }
        fn machine_account(&self, sid: &str) -> Result<String, ModelError> {
            self.inner.machine_account(sid)
        }
        fn check_role(
            &self,
            path: &Path,
            role: Role,
            app_files: &BTreeSet<String>,
            install_dir: &str,
        ) -> Result<RoleOk, RoleError> {
            self.inner.check_role(path, role, app_files, install_dir)
        }
    }

    /// V-A4.2 / R-P5-19 trên Task Scheduler thật: task A (dấu của lần chạy) bị xóa và task B cùng
    /// đường dẫn được đăng ký, ngay sau lần đọc dấu hoặc ngay sau lệnh bật/tắt. `activate_with` và
    /// `undo_with` phải phát hiện (lỗi / chặn) và không xóa B. Thay sau lệnh ghi → B giữ nguyên
    /// trạng thái; thay trước lệnh ghi → lệnh qua đối tượng cũ rơi vào B (đối tượng làm việc theo
    /// đường dẫn). Task không có trigger nên không bao giờ tự chạy; dọn cả khi test hỏng.
    /// Chạy: `cargo test -p tos-win -- --ignored real_replaced_task`
    #[test]
    #[ignore = "chỉ chạy trên VM: đăng ký task thật"]
    fn real_replaced_task_is_detected_after_write() {
        const FOLDER: &str = r"\TransferOS-test";
        const PATH: &str = r"\TransferOS-test\R-P5-19";
        const OTHER: &str = "TransferOS-test-B";
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(s) = ComTaskStore::connect() {
                    let _ = s.delete_task(PATH);
                    let _ = s.delete_folder_if_empty(FOLDER);
                }
            }
        }
        let _clean = Cleanup;
        let me = crate::profile::current_user_sid().unwrap();
        let sysroot = std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into());
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Author"><UserId>{me}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>{sysroot}\System32\cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>
</Task>"#
        );
        let store = ComTaskStore::connect().unwrap();
        store.delete_task(PATH).unwrap();
        store.create_folder(FOLDER).unwrap();
        let register = |source: &str, enabled: bool| {
            let mut def = store.load(&xml).unwrap();
            def.set_source(source).unwrap();
            def.set_enabled(enabled).unwrap();
            let r = store
                .register(PATH, &def, &me, TaskLogonType::InteractiveToken)
                .unwrap();
            assert!(matches!(r, Registered::Created(_)), "{r:?}");
        };
        let marker = marker_of(RUN).unwrap();
        let p = TaskPayload {
            path: PATH.into(),
            xml: String::new(),
            principal: TaskPrincipal::User {
                sid: Sid(me.clone()),
            },
            logon_type: TaskLogonType::InteractiveToken,
            run_level: TaskRunLevel::Limited,
            enabled: true,
            actions: vec![],
        };
        let undo = TaskUndo::Task(TaskCreated {
            path: PATH.into(),
            marker: marker.clone(),
            install_dir: std::env::temp_dir().to_string_lossy().into_owned(),
        });
        // `is_undo`: pha bật gặp A đang tắt (sẽ bật), hoàn tác gặp A đang bật (sẽ tắt); B cùng
        // trạng thái với A nên lệnh rơi nhầm vào B thấy ngay.
        for (is_undo, at) in [
            (false, "set_enabled"),
            (false, "open"),
            (true, "set_enabled"),
            (true, "open"),
        ] {
            store.delete_task(PATH).unwrap();
            register(&marker, is_undo);
            let swap = || {
                store.delete_task(PATH).unwrap();
                register(OTHER, is_undo);
            };
            let s = SwapStore {
                inner: &store,
                at,
                swap: &swap,
                done: Cell::new(false),
            };
            if is_undo {
                match undo_with(&s, &undo) {
                    Err(TaskError::Blocked { reason, .. }) => {
                        assert!(reason.contains("bị thay"), "{at}: {reason}");
                    }
                    other => panic!("{at}: cần Blocked, có {other:?}"),
                }
            } else {
                let e = activate_with(&s, &p, RUN).unwrap_err().to_string();
                assert!(e.contains("không còn là tác vụ"), "{at}: {e}");
            }
            assert!(s.done.get(), "{at}: chưa thay");
            let b = store.get(PATH).unwrap().expect("B còn, không bị xóa");
            assert_eq!(b.source, OTHER, "{is_undo} {at}");
            let expected = if at == "open" { !is_undo } else { is_undo };
            assert_eq!(
                b.enabled, expected,
                "{is_undo} {at}: trạng thái bật/tắt của B"
            );
        }
    }
}
