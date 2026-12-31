use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{AppId, AppStrategy, ItemId, Sid};

/// Lựa chọn của người dùng. Máy nguồn: nội dung gói (`selected`, `apps`); máy đích: ánh xạ user,
/// xử lý trùng và phần giữ lại của gói (ADR 0011 mục 1).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Plan {
    pub package_id: String,
    pub selected: Vec<ItemId>,
    pub user_map: Vec<UserMapping>,
    pub apps: Vec<AppChoice>,
    pub on_conflict: ConflictPolicy,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct UserMapping {
    pub source: Sid,
    /// Tài khoản trên máy đích; tạo hồ sơ nếu chưa có.
    pub target_account: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct AppChoice {
    pub app: AppId,
    pub strategy: AppStrategy,
    /// Chạy thử exe chính sau khi chép nguyên khối (ADR 0014 mục 9). Thiếu trong JSON = bật.
    #[serde(default = "yes")]
    pub launch_check: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Mặc định: giữ cả hai, file chuyển sang đổi tên "a (máy cũ).txt".
    #[default]
    KeepBoth,
    /// Ghi đè (bản gốc vẫn lưu trong journal để hoàn tác).
    Overwrite,
    Skip,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Report {
    pub package_id: String,
    pub started_unix: i64,
    pub finished_unix: i64,
    pub results: Vec<ItemResult>,
    pub manual_tasks: Vec<ManualTask>,
    /// Kết quả từng app có trong Plan (ADR 0013 mục 2). Thiếu trong JSON = rỗng (báo cáo cũ).
    #[serde(default)]
    pub apps: Vec<AppResult>,
}

/// Kết quả một app trên máy đích (ADR 0013 mục 2).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct AppResult {
    pub app: AppId,
    pub name: String,
    pub outcome: AppOutcome,
    /// Tiếng Việt, dựng từ bảng mã; không chứa chữ in ra của winget.
    pub message: Option<String>,
    /// Mã thoát winget của lần chạy cuối (HRESULT); `None` nếu không chạy.
    pub exit_code: Option<i32>,
    /// Số lần chạy `winget install`.
    pub attempts: u32,
    /// Hoàn tác sẽ tự gỡ bản cài này (journal có `AppInstalled` với danh tính bản cài).
    #[serde(default)]
    pub reversible: bool,
    /// Kết quả chạy thử exe chính của app chép nguyên khối (ADR 0014 mục 9). `None` = không chạy thử.
    /// Không đổi `outcome`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<LaunchOutcome>,
}

/// Kết quả chạy thử exe chính trong phiên user đích (ADR 0014 mục 9). Đạt = `Running` hoặc `Exited { code: 0 }`.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LaunchOutcome {
    /// Còn chạy khi hết giờ: coi là mở được.
    Running,
    /// Tự thoát trước hạn. Mã 0 coi là đạt (app một bản chuyển cho bản đang chạy).
    Exited { code: u32 },
    /// Không tạo được tiến trình: mã lỗi Win32 (2 không thấy file, 193 sai định dạng, 740 cần nâng quyền...).
    StartFailed { win32: u32 },
}

/// Thời gian chờ mặc định của chạy thử, giây (trần 120, ADR 0014 mục 9).
pub const LAUNCH_TIMEOUT_SECS: u32 = 15;

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppOutcome {
    /// winget trả thành công và hậu kiểm thấy app (tự hoàn tác được hay không: `AppResult::reversible`).
    Installed,
    /// Như `Installed` nhưng cần khởi động lại; cài đặt của app vẫn được chép.
    InstalledRebootRequired,
    /// Máy đích đã có app (cùng scope) trước khi chuyển: không cài, hoàn tác không gỡ.
    AlreadyInstalled,
    /// Lỗi không thử lại được hoặc hết lượt thử; hậu kiểm thấy chưa cài.
    Failed,
    /// Không xác định được đã cài hay chưa (quá hạn, hủy, hậu kiểm lỗi): việc làm tay, không thử lại, không tự gỡ.
    Uncertain,
    /// `ManualOnly`, `Red`, scope không biết, hoặc không chạy được winget: việc làm tay.
    Manual,
    /// Người dùng đặt `Skip`.
    Skipped,
    /// Chép nguyên khối: mọi thành phần thực thi `Done` (service/task đã bật nếu nguồn bật) hoặc `Skipped` vì đã giống
    /// (ADR 0014 mục 8).
    Copied,
    /// Chép nguyên khối chưa trọn: cổng đủ tệp đóng, hoặc có thành phần thực thi `Failed`/`Manual` (ADR 0014 mục 8).
    CopiedPartly,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct ItemResult {
    pub id: ItemId,
    pub status: ItemStatus,
    /// Tiếng Việt, cho người dùng đọc.
    pub message: Option<String>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    Done,
    Skipped,
    Failed,
    /// Không tự làm được; đã thêm vào danh sách việc làm tay.
    Manual,
}

// Việc người dùng tự làm. `title`, `detail` có thể chứa email, tên máy chủ, đường dẫn (P4-9 Outlook),
// nên `Debug` viết tay chỉ in độ dài (ADR 0008 mục 1).
#[derive(Serialize, Deserialize, JsonSchema, Clone, PartialEq)]
pub struct ManualTask {
    pub title: String,
    pub detail: String,
    pub app: Option<AppId>,
}

impl fmt::Debug for ManualTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualTask")
            .field("title", &crate::redacted::Chars(&self.title))
            .field("detail", &crate::redacted::Chars(&self.detail))
            .field("app", &self.app)
            .finish()
    }
}

/// Kết quả kiểm tra trước trên máy đích cho `Plan` hiện tại (ADR 0009 mục 1).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Preflight {
    /// Sắp theo mức (error → warning → info → ok), rồi theo thứ tự khai báo của `CheckCode`.
    pub checks: Vec<Check>,
    /// Tổng byte file sẽ ghi.
    pub total_bytes: u64,
    /// Ước tính thời gian chép và ghi file, giây. Chưa tính cài app và áp cài đặt.
    pub estimate_secs: u64,
}

/// Một kiểm tra trước. Chuỗi do agent dựng, không chứa bí mật (ADR 0008 mục 4).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Check {
    pub code: CheckCode,
    pub severity: CheckSeverity,
    /// Tiếng Việt, một dòng, GUI hiện nguyên văn.
    pub title: String,
    /// Tiếng Việt, có thể nhiều câu; rỗng nếu không có gì thêm.
    pub detail: String,
}

/// Thứ tự khai báo là thứ tự sắp xếp: nặng trước.
#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum CheckSeverity {
    /// Không được bắt đầu: `start` trả `invalid_state`.
    Error,
    /// Báo người dùng, vẫn chạy được.
    Warning,
    Info,
    /// Đạt (GUI hiện dấu tích).
    Ok,
}

/// Mã kiểm tra (bảng ở ADR 0009 mục 1). Thêm mã là đổi hợp đồng.
#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum CheckCode {
    /// Plan không thuộc gói, mục không có trong gói, tổng dung lượng tràn số.
    PlanInvalid,
    /// Chưa chọn, không có, hoặc tên khớp nhiều tài khoản đích.
    TargetAccount,
    /// Ghi vào ổ được bảo vệ, thư mục đích không trên ổ cục bộ, ổ đích không có.
    TargetPath,
    LowSpace,
    Admin,
    WindowsVersion,
    Arch,
    License,
    /// App chép nguyên khối.
    Wholesale,
    /// App phải cài tay (antivirus, driver, bản quyền gắn máy).
    Antivirus,
    Onedrive,
    LockedFiles,
    /// SDDL mang bí danh tài khoản riêng của máy/miền cũ.
    MachineAcl,
    /// Sẽ tạo hồ sơ cho tài khoản đích chưa đăng nhập lần nào.
    ProfileCreate,
    /// Có app cài lại mà máy đích không chạy được winget trong ngữ cảnh cần (ADR 0013 mục 5).
    Winget,
    /// Có app chép nguyên khối bị chặn trên máy đích (không chạy được, đã có, runtime không cài được; ADR 0014 mục 7).
    CopyBlocked,
}
