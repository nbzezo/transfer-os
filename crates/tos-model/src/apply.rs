use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    ConflictPolicy, Item, ItemKind, ItemResult, LogicalPath, ModelError, PathRoot, RegHive,
    RegView, RunContext, SettingKind, Sid, UserProfile,
};

/// Một mục do collector tìm thấy; `tos-core` gán `ItemId`, nhóm và `context` của collector.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Collected {
    /// User nguồn sở hữu mục; `None` = mục của cả máy.
    pub owner: Option<Sid>,
    pub kind: ItemKind,
}

/// Một nguồn mục trên máy nguồn (thư mục hồ sơ, một loại cài đặt, một app...).
/// Chỉ đọc: máy nguồn không bao giờ bị sửa.
pub trait Collector {
    /// Tên ngắn cho log, ví dụ "wifi".
    fn name(&self) -> &'static str;
    fn context(&self) -> RunContext;
    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError>;
}

/// Dữ liệu một mục đọc từ gói: luồng chính và từng luồng ADS riêng biệt.
pub trait ItemData {
    /// `None` = nội dung chính; `Some("Zone.Identifier")` = luồng ADS có trong `FileItem::alt_streams`;
    /// với mục cài đặt, `Some(tên)` = luồng trong `SettingItem::streams` (không có luồng chính).
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError>;
}

/// Áp một loại mục lên máy đích. Trước khi thay đổi gì phải ghi journal để hoàn tác được.
pub trait Applier {
    fn name(&self) -> &'static str;
    fn can_apply(&self, kind: &ItemKind) -> bool;
    /// `data`: `None` với mục không có dữ liệu (thư mục, registry, phần lớn cài đặt).
    fn apply(
        &self,
        item: &Item,
        data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult;
    /// Hoàn tác một bước do chính applier này ghi (`JournalEntry::owner == name()`).
    /// Phải **lặp lại được**: mất điện giữa lúc hoàn tác thì chạy lại từ đầu vẫn đúng.
    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError>;
}

/// Nhật ký ghi trước (write-ahead). Thứ tự bắt buộc với mỗi thay đổi:
/// 1. chép bản sao lưu (nếu có) và flush xuống đĩa;
/// 2. `record()` — chỉ trả `Ok` khi bản ghi đã flush xuống đĩa;
/// 3. mới được sửa máy.
///
/// Khi khôi phục sau mất điện: dòng cuối bị cụt thì bỏ qua; các bước đã ghi được hoàn tác
/// theo thứ tự ngược, và bước chưa thực sự xảy ra phải hoàn tác vô hại.
pub trait Journal {
    fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError>;
    /// Giữ chỗ một file sao lưu mới (rỗng, tên chưa dùng) cạnh journal, còn nguyên qua các lần
    /// chạy sau và lúc hoàn tác. Applier chép bản gốc vào đó và flush, rồi mới `record`.
    fn reserve_backup(&mut self) -> Result<PathBuf, ModelError>;
}

/// Môi trường máy đích, do `tos-core` dựng từ Plan.
#[derive(Clone, Debug, Default)]
pub struct ApplyContext {
    /// Gốc logic → thư mục thật trên máy đích.
    pub roots: BTreeMap<PathRoot, String>,
    /// SID nguồn → SID đích (user cục bộ khác SID giữa 2 máy); dùng với `remap_sddl` và hive.
    pub sid_map: BTreeMap<Sid, Sid>,
    /// Đổi chuỗi đường dẫn trong file cấu hình/registry, ví dụ `C:\Users\olduser` → `C:\Users\newuser`.
    pub path_rewrites: Vec<(String, String)>,
    /// Trùng tên file trên máy đích; lấy từ `Plan::on_conflict`.
    pub on_conflict: ConflictPolicy,
    /// `Manifest::schema_version` của gói đang áp. Applier chỉ đọc nội dung base64 cũ trong
    /// payload khi bằng 1 (ADR 0010 mục 7). 0 = không rõ (mặc định).
    pub manifest_version: u32,
}

impl ApplyContext {
    pub fn resolve(&self, path: &LogicalPath) -> Result<PathBuf, ModelError> {
        let root = self.roots.get(&path.root).ok_or_else(|| {
            ModelError::Unmapped(format!("chưa có thư mục đích cho {:?}", path.root))
        })?;
        path.resolve(root)
    }
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct JournalEntry {
    /// `Applier::name()` của bên ghi; bên đó lo hoàn tác.
    pub owner: String,
    /// User đích bị ảnh hưởng (hoàn tác chạy trong phiên của họ nếu là việc phiên user).
    pub user: Option<Sid>,
    pub action: JournalAction,
}

// `Debug` viết tay: `Setting.undo` in thành `<ẩn>` (có thể là khóa cũ của máy đích), ADR 0008.
#[derive(Serialize, Deserialize, JsonSchema, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JournalAction {
    /// File mới tạo: hoàn tác = xóa.
    FileCreated {
        path: String,
    },
    /// File bị ghi đè: bản gốc (kể cả ADS, ACL) đã chép sang `backup`.
    FileReplaced {
        path: String,
        backup: String,
    },
    DirCreated {
        path: String,
    },
    /// Thư mục đã có sẵn bị đổi ACL/thuộc tính: lưu bản trước.
    DirMetadataChanged {
        path: String,
        sddl: Option<String>,
        attributes: u32,
    },
    /// Cây khóa trước khi sửa (gồm ACL), lưu bằng RegSaveKeyEx vào `backup`; `None` = khóa chưa tồn tại.
    RegistryKey {
        hive: RegHive,
        key: String,
        view: RegView,
        backup: Option<String>,
    },
    /// Cài đặt: `undo` là dữ liệu riêng của applier để khôi phục.
    Setting {
        kind: SettingKind,
        name: String,
        undo: serde_json::Value,
    },
    /// App đã cài bằng winget: hoàn tác = gỡ.
    AppInstalled {
        winget_id: String,
    },
    /// Hồ sơ do Transfer OS tạo (`CreateProfile`) cho tài khoản đích chưa đăng nhập lần nào:
    /// hoàn tác = `DeleteProfileW`, chỉ khi thư mục vẫn đúng là thư mục đã tạo (ADR 0009 mục 4).
    ProfileCreated {
        sid: Sid,
        /// Thư mục hồ sơ `CreateProfile` trả về.
        path: String,
        /// Số serial volume (16 chữ số hex) + "-" + file ID 128 bit (32 chữ số hex) của thư mục
        /// lúc tạo (`FileIdInfo`). Tạo lại thư mục cùng tên ra ID khác.
        dir_id: String,
    },
}

impl fmt::Debug for JournalAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalAction::FileCreated { path } => {
                f.debug_struct("FileCreated").field("path", path).finish()
            }
            JournalAction::FileReplaced { path, backup } => f
                .debug_struct("FileReplaced")
                .field("path", path)
                .field("backup", backup)
                .finish(),
            JournalAction::DirCreated { path } => {
                f.debug_struct("DirCreated").field("path", path).finish()
            }
            JournalAction::DirMetadataChanged {
                path,
                sddl,
                attributes,
            } => f
                .debug_struct("DirMetadataChanged")
                .field("path", path)
                .field("sddl", sddl)
                .field("attributes", attributes)
                .finish(),
            JournalAction::RegistryKey {
                hive,
                key,
                view,
                backup,
            } => f
                .debug_struct("RegistryKey")
                .field("hive", hive)
                .field("key", key)
                .field("view", view)
                .field("backup", backup)
                .finish(),
            JournalAction::Setting {
                kind,
                name,
                undo: _,
            } => f
                .debug_struct("Setting")
                .field("kind", kind)
                .field("name", name)
                .field("undo", &crate::redacted::Hidden)
                .finish(),
            JournalAction::AppInstalled { winget_id } => f
                .debug_struct("AppInstalled")
                .field("winget_id", winget_id)
                .finish(),
            JournalAction::ProfileCreated { sid, path, dir_id } => f
                .debug_struct("ProfileCreated")
                .field("sid", sid)
                .field("path", path)
                .field("dir_id", dir_id)
                .finish(),
        }
    }
}
