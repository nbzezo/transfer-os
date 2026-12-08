use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{AppId, AppStrategy, ItemId, Sid};

/// Lựa chọn của người dùng trên máy đích.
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
