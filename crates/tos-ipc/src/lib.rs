//! Giao thức giữa GUI/CLI (quyền user) và `tos-agent` (quyền admin) qua named pipe. Làn M.
//!
//! Mỗi dòng là một `Frame` JSON (newline-delimited). GUI gửi `Request`, agent trả `Response`
//! cùng `id`, và tự đẩy `Event` (tiến độ, mã ghép đôi...) bất cứ lúc nào.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use tos_model::{
    AppId, AppOutcome, Collected, Item, ItemResult, JournalEntry, LaunchOutcome, MachineInfo,
    Manifest, Plan, Preflight, Report, Sid, UninstallEntry,
};
use zeroize::Zeroizing;

/// Tăng khi đổi giao thức theo cách bản cũ không hiểu. Hai bên chào nhau bằng `Call::Hello`.
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum Frame {
    Request(Request),
    Response(Response),
    Event(Event),
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub call: Call,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Call {
    Hello {
        protocol: u32,
    },
    Ping,
    /// Máy nguồn: quét. `users = None` = mọi user. Kết quả: `Manifest`.
    Scan {
        users: Option<Vec<Sid>>,
    },
    /// Bắt đầu ghép đôi: máy nguồn tìm máy đích (`peer = None` = tự tìm), máy đích chờ.
    Pair {
        role: Role,
        peer: Option<String>,
    },
    /// Người dùng xác nhận mã 6 số hai màn hình có khớp không.
    ConfirmCode {
        matches: bool,
    },
    /// Dừng ghép đôi đang chờ/đang dò, hoặc bỏ cặp đã ghép khi chưa có việc nào được nhận.
    /// Chưa ghép đôi thì vẫn `Ok`; đã có việc được nhận thì `InvalidState` (ADR 0009 mục 2).
    CancelPair,
    /// Chốt lựa chọn, quy tắc theo vai (ADR 0011 mục 1). Máy nguồn, sau `scan`, trước
    /// `start`/`export_to`: `selected`, `apps` là nội dung gói gửi đi, `user_map` phải rỗng,
    /// `on_conflict` bỏ qua. Máy đích, sau `PackageReady`, trước `start`: ánh xạ user, xử lý trùng
    /// và chỉ bỏ bớt mục/ứng dụng của gói; gọi lại được nhiều lần.
    SetPlan {
        plan: Plan,
    },
    /// Máy đích, sau `set_plan`: kiểm tra trước, không sửa máy. Kết quả: `Reply::Preflight`.
    Preflight,
    /// Chỗ trống từng ổ và ổ của từng gốc logic của máy đích. Kết quả: `Reply::TargetInfo`.
    /// Trên máy đích: của chính nó. Trên máy nguồn đã ghép đôi: của máy đích, theo thông điệp `info`
    /// mới nhất (ADR 0011 mục 3); chưa ghép đôi → `InvalidState`.
    TargetInfo,
    /// Máy đích: manifest của gói đang mở, nếu đúng `package_id` (ADR 0011 mục 2). Không có gói hoặc
    /// khác mã → `InvalidState`. Kết quả: `Reply::Manifest`. Không sửa máy.
    GetManifest {
        package_id: String,
    },
    /// Máy nguồn: ghi gói ra thư mục (ổ rời) thay vì gửi qua mạng.
    ExportTo {
        dir: String,
        /// Thư mục gói nền (ADR 0016 mục 6): ghi gói tăng dần trên gói nền đó. `None` = gói đầy đủ. Tên thư mục phải
        /// là mã gói nền; thư mục cha tùy ý (khác `dir` thì máy mới cần `ImportFrom.base_dir`). Gói nền mở bằng chính
        /// `password` trước khi lấy bản quét: trộn mã hóa hay tên sai → `BadRequest`; gói nền mã hóa mà `None` →
        /// `PasswordRequired`; sai → `WrongPassword`, đếm theo mã gói nền chung với `Unlock`/`ImportFrom` (đủ số lần →
        /// `InvalidState`, chặn trước khi suy khóa); thiếu gói hay khối nền (chỉ kiểm có mặt, đúng cỡ) →
        /// `BaseMissing`; gói nền hỏng hay khác mã → `BaseMismatch`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_dir: Option<String>,
        /// Gửi trước (ADR 0016 mục 5): máy đích nhận và giữ, không đề xuất áp. Không cùng `base_dir`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        presync: bool,
        /// Mật khẩu mã hóa gói (ADR 0015 mục 7). `None` = gói **không** mã hóa: GUI chỉ gửi `None` khi người dùng đã
        /// chọn rõ "Không mã hóa gói". Ngắn hơn 8 ký tự → `BadRequest`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<Secret>,
    },
    /// Máy đích: đọc gói từ thư mục (ổ rời).
    ImportFrom {
        dir: String,
        /// Thư mục gói nền khi `dir` là gói tăng dần (ADR 0016 mục 7). `None` = agent tìm gói nền theo mã trong
        /// `manifest.base` cạnh `dir` (cùng thư mục cha). Tên thư mục phải là mã gói nền (không phân biệt hoa thường),
        /// khác → `BaseMismatch`; không có → `BaseMissing`. Mật khẩu đúng với gói tăng dần mà không mở được gói nền →
        /// `BaseMismatch`, đếm theo mã gói nền (chung với `Unlock`/`ExportTo`). Gói đầy đủ: bỏ qua.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_dir: Option<String>,
        /// Mật khẩu mở gói mã hóa (ADR 0015 mục 7). Gói mã hóa mà `None` → `PasswordRequired`; sai →
        /// `WrongPassword`. Gói không mã hóa thì bỏ qua (`PackageReady::encrypted = false`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<Secret>,
    },
    /// Máy đích: mở gói **đã nhận qua mạng** (sau `Event::PackageLocked`, hoặc mở lại một gói trong
    /// `Reply::Received`), ADR 0015 mục 7. Agent chỉ tra `package_id` trong `state.json` và `incoming\` của nó, không
    /// nhận đường dẫn. Kết quả như `ImportFrom`: `Reply::Ok` rồi `Event::PackageReady`. Gói mã hóa: `password` bắt
    /// buộc (`None` → `PasswordRequired`, không tính vào bộ đếm sai); sai → `WrongPassword`, dùng chung bộ đếm sai với
    /// `ImportFrom` theo mã gói (viết thường). `None` chỉ để mở lại gói rõ đã nhận; gói rõ mà có mật khẩu →
    /// `BadRequest` "Gói này không mã hóa." (không tính vào bộ đếm). Không có gói nhận qua mạng mã này →
    /// `InvalidState`.
    Unlock {
        package_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<Secret>,
    },
    /// Máy đích: các gói đã nhận qua mạng còn giữ trên máy (ADR 0016 mục 5), để GUI mở lại sau khi khởi động lại.
    /// Kết quả: `Reply::Received`. Chỉ qua pipe: không có trong `TargetInfo` (thông tin đó cũng gửi tới máy nguồn).
    ListReceived,
    /// Máy nguồn: gửi gói qua mạng; máy đích: bắt đầu áp. Trên dây `params` có thể thiếu hoặc `null` (= `None`,
    /// gói đầy đủ, như trước ADR 0016). Tùy chọn chỉ dành cho máy nguồn; máy đích nhận `Some` khác mặc định →
    /// `BadRequest`.
    Start(#[serde(default)] Option<StartOptions>),
    Pause,
    Resume,
    Cancel,
    Rollback {
        package_id: String,
    },
    GetReport {
        package_id: String,
    },
    /// GUI → agent, trước khi sửa máy trong một việc phiên user: ghi journal (agent flush xong mới trả Ok).
    JournalRecord {
        task_id: u64,
        entry: JournalEntry,
    },
    /// GUI → agent, trong một việc phiên user đang mở: giữ chỗ file sao lưu mà user đó ghi được.
    /// Kết quả: `Reply::BackupPath`. Chỉ dùng khi bản gốc không gói gọn trong `undo` JSON (ADR 0007).
    ReserveBackup {
        task_id: u64,
    },
    /// GUI → agent: kết quả của `Event::UserTask`.
    UserTaskDone {
        task_id: u64,
        outcome: UserTaskOutcome,
    },
}

/// Tùy chọn gửi qua mạng của máy nguồn (ADR 0016 mục 7). Đặt ở `Start`, không ở `SetPlan`: mã gói nền chỉ biết sau
/// khi ghép đôi (`TargetInfo::base_candidates` theo thông điệp `info` của máy đích), còn `Plan` là lựa chọn nội dung,
/// dùng cả ở máy đích.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, Default, PartialEq, Eq)]
pub struct StartOptions {
    /// Mã gói nền ở máy đích (một `BaseCandidate::package_id`): gửi gói tăng dần. `None` = gói đầy đủ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Gửi trước (ADR 0016 mục 5). Không cùng bật với `base` (agent trả `BadRequest`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub presync: bool,
    /// Mật khẩu mã hóa gói gửi qua mạng (ADR 0015 mục 1, 7): chỉ máy nguồn dùng để mã hóa, **không bao giờ đi qua dây**
    /// (giao thức `tos-transport` không mang `Secret`). Máy đích nhận `start` có `password` → `BadRequest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
}

/// Việc phải chạy trong phiên user (ổ mạng, máy in mạng, Credential Manager, chứng chỉ...).
#[derive(Serialize, Deserialize, JsonSchema, Clone, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UserOp {
    /// Máy nguồn: chạy collector có tên này.
    Collect {
        collector: String,
    },
    /// Máy đích: áp mục. `data_file`: agent giải nội dung ra file tạm chỉ user này đọc được.
    Apply {
        item: Box<Item>,
        data_file: Option<String>,
        /// Mỗi luồng tên có dữ liệu trong gói (`SettingItem::streams`): agent giải ra file tạm,
        /// user của task chỉ đọc được (ADR 0010 mục 6). Thiếu trong JSON = rỗng.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        stream_files: Vec<StreamFile>,
        /// Ngữ cảnh tầng B do agent dựng (ADR 0014 mục 2.2, 9); chỉ có với mục `shortcut`/`class_registration` của
        /// user. GUI đặt `ApplyContext.{package_id, run_id, app_files, install_dir}` đúng từ đây, không tự suy ra.
        /// Thiếu = rỗng (applier tầng B khi đó trả `Failed`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<AppApplyContext>,
    },
    Undo {
        entry: JournalEntry,
    },
    /// Máy đích: chạy winget trong phiên user này với `--scope user` (app `InstallScope::User`, ADR 0013 mục 4.7).
    /// GUI kiểm `winget_id`, SID phiên, dựng mảng đối số cố định theo `action`, không qua shell.
    Winget {
        app: AppId,
        winget_id: String,
        action: WingetAction,
    },
    /// Máy đích, sau khi áp xong app chép nguyên khối: chạy thử exe chính trong phiên user này (ADR 0014 mục 9).
    /// `exe`: đường dẫn tuyệt đối do agent đặt; GUI kiểm lại (tuyệt đối, cục bộ, `.exe`, không reparse point).
    /// Kết quả: `UserTaskOutcome::Launched`.
    LaunchCheck {
        app: AppId,
        exe: String,
        timeout_secs: u32,
    },
}

/// Ngữ cảnh áp mục tầng B trong phiên user (ADR 0014 mục 9); mục user luôn pha `Create`. Agent là bên tin cậy của pipe;
/// GUI kiểm `package_id` khớp gói đang áp và `run_id` 32 hex.
#[derive(Serialize, Deserialize, JsonSchema, Clone, PartialEq)]
pub struct AppApplyContext {
    pub package_id: String,
    pub run_id: String,
    /// Như `ApplyContext::app_files`: đường dẫn thật đã chuẩn hóa (giữ nguyên chữ, ADR 0014 mục 2.2b) của file của app
    /// đã chép xong. Bên nhận từ tiến trình khác bản không dùng để quyết định lòng tin.
    pub app_files: Vec<String>,
    /// Như `ApplyContext::install_dir`.
    pub install_dir: String,
}

/// `Debug` chỉ in số file: đường dẫn trong hồ sơ user lộ tên app và user (ADR 0008).
impl std::fmt::Debug for AppApplyContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppApplyContext")
            .field("package_id", &self.package_id)
            .field("app_files", &self.app_files.len())
            .finish_non_exhaustive()
    }
}

/// `Debug` che mã winget của `Winget` (ADR 0013 mục 9: log không lộ danh sách app).
impl std::fmt::Debug for UserOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UserOp::Collect { collector } => f
                .debug_struct("Collect")
                .field("collector", collector)
                .finish(),
            UserOp::Apply {
                item,
                data_file,
                stream_files,
                app,
            } => f
                .debug_struct("Apply")
                .field("item", item)
                .field("data_file", data_file)
                .field("stream_files", stream_files)
                .field("app", app)
                .finish(),
            UserOp::Undo { entry } => f.debug_struct("Undo").field("entry", entry).finish(),
            UserOp::Winget { app, action, .. } => f
                .debug_struct("Winget")
                .field("app", app)
                .field("action", action)
                .finish_non_exhaustive(),
            // Đường dẫn exe lộ tên app (ADR 0013 mục 9): chỉ in app và thời gian chờ.
            UserOp::LaunchCheck {
                app, timeout_secs, ..
            } => f
                .debug_struct("LaunchCheck")
                .field("app", app)
                .field("timeout_secs", timeout_secs)
                .finish_non_exhaustive(),
        }
    }
}

/// Dạng hợp lệ của tên khóa Uninstall dùng làm bộ chọn `uninstall --product-code` (ADR 0013 mục 4.5): không rỗng,
/// ≤ 255 ký tự, không bắt đầu bằng `-` (không thành cờ của winget), không có `\`, `/`, ký tự điều khiển.
pub fn is_product_code(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 255
        && !s.starts_with('-')
        && !s.chars().any(|c| c == '\\' || c == '/' || c.is_control())
}

/// Việc winget trong phiên user (ADR 0013 mục 4.7).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WingetAction {
    /// `list` có scope + ảnh chụp khóa Uninstall của HKCU user; cũng là hậu kiểm sau Install.
    Probe,
    Install,
    // Không có `Uninstall`: app user không tự hoàn tác (ADR 0013 mục 4.5).
}

/// File tạm chứa một luồng của mục cài đặt cho applier phiên user (ADR 0010 mục 6).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct StreamFile {
    /// Tên logic, trùng `SettingStream::name`. Không phải tên file.
    pub stream: String,
    /// Đường dẫn tuyệt đối do agent đặt; GUI dùng nguyên văn, chỉ đọc.
    pub path: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum UserTaskOutcome {
    Collected(Vec<Collected>),
    Applied(ItemResult),
    Undone,
    Failed {
        message: String,
    },
    /// `Install` đã chạy: mã thoát thô (`None` khi bị dừng vì quá hạn hay hủy).
    WingetRan {
        exit_code: Option<i32>,
        timed_out: bool,
    },
    /// Kết quả `Probe`: mã thoát của `list` (`None` = quá hạn) và ảnh chụp khóa Uninstall
    /// (`None` = đọc khóa lỗi, khác `Some(vec![])` = không có mục nào).
    WingetProbe {
        list_exit_code: Option<i32>,
        entries: Option<Vec<UninstallEntry>>,
    },
    /// Không khởi chạy được winget trong phiên user này: tiếng Việt.
    WingetUnavailable {
        message: String,
    },
    /// Kết quả `UserOp::LaunchCheck` (ADR 0014 mục 9).
    Launched(LaunchOutcome),
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Source,
    Target,
}

/// Trên dây: `{"id":1,"result":{...}}` hoặc `{"id":1,"error":{...}}`; có cả hai hoặc không có gì → lỗi.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
pub enum Response {
    Ok { id: u64, result: Reply },
    Err { id: u64, error: IpcError },
}

impl Response {
    pub fn id(&self) -> u64 {
        match self {
            Response::Ok { id, .. } | Response::Err { id, .. } => *id,
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Reply {
    Ok,
    Hello {
        protocol: u32,
        elevated: bool,
    },
    Pong,
    Manifest(Box<Manifest>),
    Report(Box<Report>),
    /// Đường dẫn tuyệt đối tới file sao lưu rỗng; GUI dùng nguyên văn.
    BackupPath {
        path: String,
    },
    Preflight(Box<Preflight>),
    TargetInfo(TargetInfo),
    /// Kết quả `ListReceived`: mới nhận trước, tối đa [`MAX_RECEIVED_LISTED`] gói.
    Received(Vec<ReceivedPackage>),
}

/// Số gói tối đa trong `Reply::Received`.
pub const MAX_RECEIVED_LISTED: usize = 64;

/// Một gói đã nhận qua mạng, theo `state.json` của agent (ADR 0016 mục 5).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct ReceivedPackage {
    pub package_id: String,
    /// Lúc nhận xong (giây Unix, giờ máy đích).
    pub received_unix: i64,
    /// Gói mã hóa: mở bằng `Unlock`. Gói rõ đã mở được ngay lúc nhận.
    pub encrypted: bool,
    /// Gói tăng dần (mượn khối của một gói nền).
    pub incremental: bool,
    pub apply: ApplyState,
    /// Thông tin đọc từ manifest đã xác thực: lúc nhận với gói rõ, lúc `Unlock` thành công với gói mã hóa. `None` =
    /// chưa đọc được manifest trên máy này. Không phải dấu hiệu "đang mở khóa": khóa chỉ sống trong agent đang chạy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened: Option<OpenedInfo>,
}

/// Phần manifest máy đích ghi lại khi đã đọc được gói (ADR 0016 mục 5).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct OpenedInfo {
    /// `Manifest::source.hostname`, chỉ để người dùng nhận ra; không dùng để phân quyền, không ghi log.
    pub source_hostname: String,
    /// `Manifest::created_unix`.
    pub created_unix: i64,
    /// `Manifest::presync`.
    pub presync: bool,
}

/// Trạng thái áp bền của một gói đã nhận (ADR 0016 mục 5). Làm gói nền được khi `None` hoặc `RolledBack`.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplyState {
    None,
    Applying,
    Applied,
    RolledBack,
}

/// Chỗ trống máy đích cho màn Chọn (ADR 0009 mục 3). Kết luận đủ/thiếu chỗ là `low_space` của
/// `Preflight`; đây chỉ để ước lượng khi người dùng tích chọn.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct TargetInfo {
    /// Ổ cố định cục bộ có chữ ổ (không gồm ổ mạng, ổ CD).
    pub drives: Vec<DriveSpace>,
    /// Ổ của từng gốc logic trên máy đích, cùng nguồn với planner.
    pub program_files_drive: char,
    pub program_files_x86_drive: char,
    pub program_data_drive: char,
    /// Ổ của `ProfilesDirectory`: mục gốc `profile` của tài khoản chưa có hồ sơ rơi vào đây.
    pub profiles_drive: char,
    /// Ổ journal: bản gốc của file bị ghi đè được sao lưu vào đây.
    pub journal_drive: char,
    /// Gói máy đích đang giữ có thể làm gói nền (ADR 0016 mục 6, phương án B): nhận qua mạng, **mã hóa**, không tăng
    /// dần, đủ, chưa áp hoặc đã hoàn tác; tối đa 64. Máy đích chưa mở khóa thì không biết gói có phải gửi trước không:
    /// máy nguồn tự giải mã manifest bằng mật khẩu của `Start` rồi mới dùng. Trên máy nguồn: chỉ khi kết nối đã ghép
    /// bằng mã 6 số. Thiếu trong JSON = rỗng.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub base_candidates: Vec<BaseCandidate>,
}

/// Một gói có thể làm gói nền (ADR 0016 mục 6).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct BaseCandidate {
    pub package_id: String,
    /// `Manifest::created_unix` khi máy đích đã mở gói (`state.json.opened`); chưa mở thì lúc máy đích nhận xong.
    pub created_unix: i64,
    /// Tên máy nguồn theo `state.json.opened`; **rỗng** khi máy đích chưa mở gói (GUI máy nguồn hiện tên từ manifest
    /// nó tự giải mã). Chỉ để người dùng nhận ra; không dùng để phân quyền, không ghi log.
    pub source_hostname: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct DriveSpace {
    /// Chữ hoa, ví dụ "C".
    pub letter: char,
    /// Số byte trống agent dùng được (đã trừ hạn mức).
    pub free_bytes: u64,
    pub total_bytes: u64,
    /// Ổ tháo rời hoặc bus USB.
    pub removable: bool,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct IpcError {
    pub code: ErrorCode,
    /// Tiếng Việt, hiển thị được cho người dùng.
    pub message: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    ProtocolMismatch,
    /// Lệnh không hợp với trạng thái hiện tại (ví dụ Start khi chưa có Plan).
    InvalidState,
    Cancelled,
    Failed,
    /// Gói tăng dần mà không có gói nền (thiếu thư mục, thiếu blob, khối nền mất). ADR 0016;
    /// `ModelError::BaseMissing`, `UnlockError::BaseMissing`.
    BaseMissing,
    /// Gói nền có mà không đúng gói tăng dần tham chiếu (băm khác, khối nền bị sửa). ADR 0016;
    /// `ModelError::BaseMismatch`, `UnlockError::BaseMismatch`.
    BaseMismatch,
    /// Gói nền đang áp hoặc đã áp trên máy đích: không làm gói nền được (ADR 0016 mục 5).
    BaseAlreadyApplied,
    /// Gói mã hóa mà chưa có mật khẩu: GUI hỏi mật khẩu rồi gọi lại (ADR 0015 mục 7).
    PasswordRequired,
    /// Mật khẩu sai **hoặc** thông tin khóa trong gói hỏng; không phân biệt được (ADR 0015 mục 2, 7).
    WrongPassword,
    /// Thư mục dữ liệu `%ProgramData%\TransferOS` (hay một mục con có sẵn) không đạt mẫu chỉ admin: agent không ghi gì
    /// (CP-7, ADR 0018 mục 9). `message` là câu cố định `tos_model::DATA_DIR_UNTRUSTED`; GUI hiện nguyên văn.
    DataDirUntrusted,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum Event {
    PeerFound {
        name: String,
        addr: String,
        link: LinkKind,
    },
    /// Hiện lên cả hai máy để người dùng đối chiếu.
    PairingCode {
        code: String,
    },
    /// Agent → GUI: chạy việc này trong phiên của `user` rồi trả `Call::UserTaskDone`.
    UserTask {
        task_id: u64,
        user: Sid,
        op: UserOp,
    },
    Paired {
        peer: String,
    },
    /// Ghép đôi kết thúc không do `cancel_pair` (hay `confirm_code` không khớp) của chính GUI này.
    /// Muốn ghép lại thì gọi `pair` lần nữa.
    Unpaired {
        reason: UnpairReason,
    },
    Progress(Progress),
    /// Cảnh báo không dừng việc, ví dụ file bị bỏ qua.
    Warning {
        message: String,
    },
    /// Máy đích: áp xong (kể cả dừng hay lỗi).
    Finished {
        package_id: String,
    },
    /// Máy đích: gói đã mở và qua kiểm (manifest/index hợp lệ, đủ khối đúng băm), sau khi nhận qua
    /// mạng hoặc `import_from`. Phát một lần cho mỗi gói được mở; manifest lấy bằng `get_manifest`
    /// (ADR 0011 mục 2).
    PackageReady {
        package_id: String,
        /// `Manifest::source` của gói.
        source: MachineInfo,
        total_items: u64,
        /// Tổng byte dữ liệu gốc (file + luồng ADS + luồng cài đặt) theo manifest: byte **sẽ áp**, gồm cả phần mượn
        /// gói nền (ADR 0016 mục 7).
        total_bytes: u64,
        /// Mã gói nền khi gói là gói tăng dần (`Manifest::base`). Thiếu = gói đầy đủ.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<String>,
        /// Gói gửi trước (`Manifest::presync`): GUI hiện màn chờ, không mở bước chọn/áp (ADR 0016 mục 5).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        presync: bool,
        /// Gói đã mở bằng mật khẩu (ADR 0015). Luôn ghi, kể cả `false`: màn nhập hiện rõ "Gói đã mã hóa" / "Gói KHÔNG
        /// mã hóa" (mã hóa không xác thực người tạo gói, ADR 0015 mục 1). Thiếu trong JSON (agent cũ) = `false`.
        #[serde(default)]
        encrypted: bool,
    },
    /// Máy đích: đã nhận đủ một gói **mã hóa** qua mạng; chưa đọc được manifest (chưa biết tên máy nguồn hay gói có
    /// phải gửi trước không). GUI hiện màn nhận gói mã hóa chung, không bắt hỏi mật khẩu ngay; khi người dùng chọn mở
    /// hoặc áp thì hỏi mật khẩu rồi gọi `Call::Unlock` (ADR 0015 mục 7, ADR 0016 mục 5). Gói rõ nhận qua mạng thì phát
    /// thẳng `PackageReady`.
    PackageLocked {
        package_id: String,
    },
    /// Máy nguồn: máy đích đã nhận và kiểm gói (trả `done`).
    PackageSent {
        package_id: String,
    },
    /// Máy đích: trạng thái một app trong lúc cài/chép (ADR 0013 mục 3). Tổng thể vẫn dùng
    /// `Progress { phase: Installing }` với số app đã xong/sẽ cài.
    App {
        app: AppId,
        state: AppState,
    },
}

/// Trạng thái một app trên máy đích (ADR 0013 mục 3).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AppState {
    Installing {
        attempt: u32,
    },
    /// Đang chép thành phần của app.
    Applying,
    /// Đang chạy thử exe chính của app chép nguyên khối (ADR 0014 mục 9).
    Checking,
    Done {
        outcome: AppOutcome,
    },
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnpairReason {
    /// Máy bên kia hủy hoặc báo mã không khớp, và đã gửi thông điệp hủy.
    PeerCancelled,
    /// Mất kết nối tới máy bên kia mà không nhận được thông điệp hủy.
    ConnectionLost,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Progress {
    pub phase: Phase,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub done_items: u64,
    pub total_items: u64,
    /// Mục đang xử lý, để hiển thị.
    pub current: Option<String>,
    pub bytes_per_sec: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Scanning,
    Snapshot,
    Transferring,
    Installing,
    Applying,
    Verifying,
    RollingBack,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Ethernet,
    Wifi,
    /// Cáp USB bridge / Thunderbolt / USB4 (Windows thấy như card mạng).
    Cable,
    Other,
}

/// Bí mật đi qua pipe: mật khẩu gói (ADR 0015 mục 7). Trên dây là chuỗi JSON thường; trong bộ nhớ nằm trong
/// `Zeroizing` (xóa khi drop). `Debug` in `<ẩn>` (kể cả trong `{:?}` của `Call`/`Frame` bao ngoài), không có
/// `Display`. Khung mang `Secret` không được ghi log (ADR 0008).
///
/// Giới hạn đã biết: bộ đệm đọc khung của pipe, chuỗi JS ở GUI và bộ đệm tạm của serde (chuỗi có ký tự thoát)
/// không được xóa.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Chuỗi bí mật, để chuyển ngay sang kiểu tự xóa của nơi dùng (ví dụ `tos_package::Password`). Không log,
    /// không ghép vào thông báo.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<ẩn>")
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

impl JsonSchema for Secret {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "Secret".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

/// Một dòng trên pipe → Frame. Dòng hỏng trả lỗi, không làm sập agent.
pub fn decode(line: &str) -> Result<Frame, DecodeError> {
    serde_json::from_str(line).map_err(|e| DecodeError {
        kind: match e.classify() {
            serde_json::error::Category::Io => DecodeErrorKind::Io,
            serde_json::error::Category::Syntax => DecodeErrorKind::Syntax,
            serde_json::error::Category::Data => DecodeErrorKind::Data,
            serde_json::error::Category::Eof => DecodeErrorKind::Eof,
        },
        line: e.line(),
        column: e.column(),
    })
}

/// Khung IPC hỏng. Chỉ giữ loại lỗi và vị trí: lỗi gốc của `serde_json` có thể trích dữ liệu
/// trong khung (payload, `undo` mang mật khẩu...), ADR 0008 mục 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError {
    pub kind: DecodeErrorKind,
    /// Đếm từ 1, như `serde_json::Error::line`; 0 = không rõ vị trí (lỗi trong phần serde phải
    /// đọc trước vào bộ đệm: enum có tag, `flatten`, `untagged`).
    pub line: usize,
    /// Đếm từ 1; 0 = không rõ vị trí.
    pub column: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeErrorKind {
    /// Lỗi đọc từ nguồn (không xảy ra với `decode` trên chuỗi, giữ cho đủ loại).
    Io,
    /// Không phải JSON hợp lệ.
    Syntax,
    /// JSON hợp lệ nhưng không đúng cấu trúc `Frame`.
    Data,
    /// Dòng cụt giữa chừng.
    Eof,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.kind {
            DecodeErrorKind::Io => "lỗi đọc",
            DecodeErrorKind::Syntax => "sai cú pháp JSON",
            DecodeErrorKind::Data => "sai cấu trúc khung",
            DecodeErrorKind::Eof => "dòng cụt giữa chừng",
        };
        write!(f, "khung IPC hỏng: {kind}")?;
        if self.line > 0 {
            write!(f, " ở dòng {}, cột {}", self.line, self.column)?;
        }
        Ok(())
    }
}

impl std::error::Error for DecodeError {}

/// Frame → một dòng (không có `\n` bên trong, vì serde_json không xuống dòng ở chế độ gọn).
pub fn encode(frame: &Frame) -> String {
    let mut s = serde_json::to_string(frame).expect("Frame luôn tuần tự hóa được");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        let f = Frame::Request(Request {
            id: 7,
            call: Call::Pair {
                role: Role::Source,
                peer: None,
            },
        });
        let line = encode(&f);
        assert_eq!(
            line,
            "{\"frame\":\"request\",\"id\":7,\"method\":\"pair\",\"params\":{\"role\":\"source\",\"peer\":null}}\n"
        );
        assert_eq!(decode(line.trim_end()).unwrap(), f);

        let reserve = decode(
            r#"{"frame":"request","id":2,"method":"reserve_backup","params":{"task_id":5}}"#,
        )
        .unwrap();
        assert_eq!(
            reserve,
            Frame::Request(Request {
                id: 2,
                call: Call::ReserveBackup { task_id: 5 }
            })
        );

        let ping = decode(r#"{"frame":"request","id":1,"method":"ping"}"#).unwrap();
        assert_eq!(
            ping,
            Frame::Request(Request {
                id: 1,
                call: Call::Ping
            })
        );
    }

    #[test]
    fn response_and_event_round_trip() {
        for f in [
            Frame::Response(Response::Ok {
                id: 1,
                result: Reply::Pong,
            }),
            Frame::Response(Response::Err {
                id: 2,
                error: IpcError {
                    code: ErrorCode::InvalidState,
                    message: "Chưa chọn mục nào".into(),
                },
            }),
            Frame::Event(Event::PairingCode {
                code: "482913".into(),
            }),
            Frame::Response(Response::Ok {
                id: 3,
                result: Reply::BackupPath {
                    path: r"C:\ProgramData	osackups 00007".into(),
                },
            }),
        ] {
            assert_eq!(decode(encode(&f).trim_end()).unwrap(), f);
        }
    }

    #[test]
    fn response_is_result_xor_error() {
        let ok = encode(&Frame::Response(Response::Ok {
            id: 1,
            result: Reply::Pong,
        }));
        assert_eq!(
            ok,
            "{\"frame\":\"response\",\"id\":1,\"result\":{\"type\":\"pong\"}}
"
        );
        let both = r#"{"frame":"response","id":1,"result":{"type":"pong"},"error":{"code":"failed","message":"x"}}"#;
        let neither = r#"{"frame":"response","id":1}"#;
        assert!(decode(both).is_err());
        assert!(decode(neither).is_err());
    }

    #[test]
    fn malformed_line_is_an_error() {
        assert!(decode("{not json").is_err());
        assert!(decode(r#"{"frame":"request","id":1,"method":"format_c"}"#).is_err());
    }

    /// ADR 0008: lỗi giải mã và `Debug` của khung không mang bí mật giả trong khung.
    #[test]
    fn secrets_stay_out_of_errors_and_debug() {
        use tos_model::{JournalAction, SettingItem, SettingKind};
        const SECRET: &str = "test-password";

        let bad = [
            // Biến thể lạ: serde_json trích nguyên tên biến thể.
            format!(
                r#"{{"frame":"request","id":1,"method":"journal_record","params":{{"task_id":1,"entry":{{"owner":"wifi","user":null,"action":{{"type":"setting","kind":"{SECRET}","name":"x","undo":null}}}}}}}}"#
            ),
            // Sai kiểu: serde_json trích nguyên chuỗi.
            format!(r#"{{"frame":"request","id":"{SECRET}","method":"ping"}}"#),
            format!(r#"{{"frame":"event","event":"warning","data":{{"message":"{SECRET}""#),
            format!(r#"{{"frame":{SECRET}}}"#),
        ];
        for line in &bad {
            let err = decode(line).unwrap_err();
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(!text.contains(SECRET), "lộ dữ liệu đầu vào: {text}");
            }
        }

        let entry = JournalEntry {
            owner: "wifi".into(),
            user: None,
            action: JournalAction::Setting {
                kind: SettingKind::WifiProfile,
                name: "NhaRieng".into(),
                undo: serde_json::json!({ "key": SECRET }),
            },
        };
        let item = Item {
            id: tos_model::ItemId(1),
            group: "Wi-Fi".into(),
            context: tos_model::RunContext::User,
            owner: Some(Sid("S-1-5-21-1".into())),
            kind: tos_model::ItemKind::Setting(SettingItem {
                kind: SettingKind::WifiProfile,
                name: "NhaRieng".into(),
                payload: serde_json::json!({ "key": SECRET }),
                streams: vec![],
            }),
        };
        let frames = [
            Frame::Request(Request {
                id: 1,
                call: Call::JournalRecord { task_id: 1, entry },
            }),
            Frame::Event(Event::UserTask {
                task_id: 2,
                user: Sid("S-1-5-21-1".into()),
                op: UserOp::Apply {
                    item: Box::new(item),
                    data_file: None,
                    stream_files: vec![],
                    app: None,
                },
            }),
        ];
        for f in &frames {
            let d = format!("{f:?}");
            assert!(!d.contains(SECRET) && d.contains("NhaRieng"), "{d}");
        }
    }
}
