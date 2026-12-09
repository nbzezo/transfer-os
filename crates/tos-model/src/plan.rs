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

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct ManualTask {
    pub title: String,
    pub detail: String,
    pub app: Option<AppId>,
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
}
