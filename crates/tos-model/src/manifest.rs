use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::LogicalPath;

/// Tăng khi đổi manifest theo cách bản cũ không đọc được. Writer luôn ghi bản này.
/// 2: mục cài đặt có luồng dữ liệu trong gói (`SettingItem::streams`, ADR 0010).
/// 3: trường mới của `AppRecord` (ADR 0013; ADR 0014 dùng chung số này). Bản cũ phải từ chối gói 3, không âm thầm
/// bỏ `blocks`/`sensitive` (`AppRecord` không `deny_unknown_fields`).
/// 4: `Manifest::base`, `Manifest::presync` và đoạn mượn khối của gói nền trong index (ADR 0016).
pub const SCHEMA_VERSION: u32 = 4;
/// Bản cũ nhất bên đọc còn nhận (1: nội dung file của cài đặt nằm trong payload dạng base64).
pub const MIN_SCHEMA_VERSION: u32 = 1;
/// Trần payload JSON (tuần tự hóa gọn) của một `SettingItem`, áp cho manifest bản ≥ 2.
pub const MAX_SETTING_PAYLOAD: usize = 64 * 1024;
/// Trần số luồng của một `SettingItem`.
pub const MAX_SETTING_STREAMS: usize = 16;

/// "Cái gì" được chuyển. "Nằm ở đâu trong gói" thuộc `tos-package` (index).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub schema_version: u32,
    /// Ngẫu nhiên, hex; dùng để nối lại khi đứt và để hoàn tác đúng lần chuyển.
    pub package_id: String,
    pub created_unix: i64,
    pub source: MachineInfo,
    pub users: Vec<UserProfile>,
    pub items: Vec<Item>,
    pub apps: Vec<AppRecord>,
    /// Gói này mượn khối của gói nền (ADR 0016). `None` = gói thường. Chỉ bản ≥ 4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<BaseRef>,
    /// Gửi trước ngày bàn giao: máy đích nhận và giữ, không đề xuất áp (ADR 0016 mục 5). Chỉ bản ≥ 4; không cùng
    /// bật với `base`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub presync: bool,
}

/// Gói nền mà gói tăng dần mượn khối (ADR 0016 mục 2). Cả hai băm là blake3 hex **chữ thường** trên byte blob đúng
/// như lưu; đổi gói nền (kể cả chỉ manifest) thì bên đọc báo không khớp.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct BaseRef {
    /// Mã gói nền (cùng dạng `package_id`), khác mã gói này kể cả khi so không phân biệt hoa thường.
    pub package_id: String,
    /// blake3 của `index.json` của gói nền (gói mã hóa: index vẫn rõ, ADR 0015 mục 5).
    pub index_blake3: String,
    /// blake3 của `manifest.json` của gói nền (gói mã hóa: bản mã).
    pub manifest_blake3: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct MachineInfo {
    pub hostname: String,
    /// Ví dụ "Windows 11 Pro".
    pub os_product: String,
    pub os_build: u32,
    /// Ví dụ "24H2".
    pub os_display_version: String,
    pub arch: Arch,
    /// Ví dụ "vi-VN".
    pub locale: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X64,
    Arm64,
    X86,
}

/// SID dạng chữ, ví dụ "S-1-5-21-…-1001".
#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
pub struct Sid(pub String);

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct UserProfile {
    pub sid: Sid,
    /// "MAY\\ten" hoặc "DOMAIN\\ten".
    pub account: String,
    /// Đường dẫn thật trên máy nguồn, ví dụ `C:\Users\olduser`; dùng để đổi đường dẫn trong cấu hình.
    pub profile_dir: String,
    /// User domain giữ nguyên SID khi sang máy mới; user cục bộ thì không.
    pub is_domain: bool,
}

#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
/// Số thứ tự trong manifest (luôn < 2^53, JavaScript đọc đúng).
pub struct ItemId(pub u64);

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Item {
    pub id: ItemId,
    /// Nhóm hiển thị cho người dùng, ví dụ "Tài liệu", "Wi-Fi", "Zalo".
    pub group: String,
    /// Phải chạy quyền admin (agent) hay trong phiên user (GUI).
    pub context: RunContext,
    /// User nguồn sở hữu mục (máy in, chứng chỉ, HKCU, file trong hồ sơ...); `None` = mục của cả máy.
    /// Mục `RunContext::User` luôn có owner: GUI chạy nó trong phiên của user đích tương ứng.
    pub owner: Option<Sid>,
    pub kind: ItemKind,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunContext {
    Admin,
    User,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemKind {
    File(FileItem),
    /// Thư mục (cần riêng để giữ thư mục rỗng và ACL của thư mục).
    Directory(DirItem),
    /// Một khóa registry và các giá trị trực tiếp của nó (không gồm khóa con).
    RegistryKey(RegistryItem),
    Setting(SettingItem),
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct FileItem {
    pub path: LogicalPath,
    pub size: u64,
    /// FILE_ATTRIBUTE_* gốc của Windows.
    pub attributes: u32,
    /// FILETIME (đơn vị 100 ns từ 1601), giữ nguyên dạng Windows.
    /// Ghi dạng chuỗi trong JSON: số này vượt 2^53 nên JavaScript (GUI) đọc số sẽ sai.
    #[serde(with = "crate::u64_str")]
    #[schemars(with = "String")]
    pub created_ft: u64,
    #[serde(with = "crate::u64_str")]
    #[schemars(with = "String")]
    pub modified_ft: u64,
    /// ACL dạng SDDL; máy đích thay SID cũ → mới trước khi áp.
    pub sddl: Option<String>,
    pub alt_streams: Vec<AltStream>,
    /// blake3 hex của nội dung chính; có sau khi đã đọc file.
    pub blake3: Option<String>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct AltStream {
    /// Tên luồng không kèm ":$DATA", ví dụ "Zone.Identifier".
    pub name: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct DirItem {
    pub path: LogicalPath,
    pub attributes: u32,
    pub sddl: Option<String>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct RegistryItem {
    pub hive: RegHive,
    /// Đường dẫn khóa dưới hive, ví dụ `Software\Zalo`.
    pub key: String,
    pub view: RegView,
    /// ACL của khóa dạng SDDL (app có thể đặt quyền riêng cho user); đổi SID như file.
    pub sddl: Option<String>,
    pub values: Vec<RegValue>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "sid", rename_all = "snake_case")]
pub enum RegHive {
    LocalMachine,
    /// HKCU của user này (nạp từ NTUSER.DAT nếu họ không đăng nhập).
    User(Sid),
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegView {
    /// Nhánh 64-bit (bình thường).
    Native,
    /// Nhánh WOW6432Node của app 32-bit.
    Wow64_32,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct RegValue {
    /// Rỗng = giá trị mặc định của khóa.
    pub name: String,
    pub data: RegData,
}

// `Debug` viết tay: chỉ in kiểu và độ dài của chuỗi/byte (có thể chứa token), ADR 0008.
#[derive(Serialize, Deserialize, JsonSchema, Clone, PartialEq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RegData {
    Sz(String),
    ExpandSz(String),
    MultiSz(Vec<String>),
    Dword(u32),
    /// Dạng chuỗi trong JSON (vượt 2^53).
    Qword(
        #[serde(with = "crate::u64_str")]
        #[schemars(with = "String")]
        u64,
    ),
    /// Hex chữ thường.
    Binary(String),
    None,
    /// Kiểu ít gặp: giữ nguyên số kiểu và byte (hex).
    Other {
        reg_type: u32,
        hex: String,
    },
}

// `Debug` viết tay: `payload` in thành `<ẩn>` (mật khẩu Wi-Fi, khóa...), ADR 0008.
#[derive(Serialize, Deserialize, JsonSchema, Clone, PartialEq)]
pub struct SettingItem {
    pub kind: SettingKind,
    /// Tên hiển thị, ví dụ tên mạng Wi-Fi.
    pub name: String,
    /// Dữ liệu riêng của từng loại; làn W định nghĩa khi làm Phase 2. Chỉ metadata
    /// (≤ `MAX_SETTING_PAYLOAD` byte khi manifest bản ≥ 2), không chứa nội dung file: nội dung
    /// đi bằng `streams`, payload nhắc tên luồng. Tên luồng không có trong `streams` = dữ liệu
    /// không đi kèm (applier trả `Manual`).
    pub payload: serde_json::Value,
    /// Luồng dữ liệu của mục trong gói (nội dung file đi kèm cài đặt). Thiếu trong JSON = rỗng.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<SettingStream>,
}

/// Một luồng dữ liệu của mục cài đặt (ADR 0010). Không chứa nội dung.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct SettingStream {
    /// Tên logic trong mục, ví dụ "file", "wallpaper": 1–32 ký tự `a-z`, `0-9`, `_`, `-`.
    /// Không bao giờ dùng làm tên file.
    pub name: String,
    /// Số byte.
    pub size: u64,
    /// File trên máy nguồn để đọc khi đóng gói (trong bản chụp, như `FileItem::path`).
    /// Máy đích không dùng trường này để ghi.
    pub source: LogicalPath,
}

impl SettingStream {
    /// Tên luồng hợp lệ: 1–32 ký tự `a-z`, `0-9`, `_`, `-`.
    pub fn valid_name(name: &str) -> bool {
        (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    }
}

impl fmt::Debug for RegData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegData::Sz(s) => f
                .debug_tuple("Sz")
                .field(&crate::redacted::Chars(s))
                .finish(),
            RegData::ExpandSz(s) => f
                .debug_tuple("ExpandSz")
                .field(&crate::redacted::Chars(s))
                .finish(),
            RegData::MultiSz(v) => f
                .debug_tuple("MultiSz")
                .field(&crate::redacted::Strings(v))
                .finish(),
            RegData::Dword(v) => f.debug_tuple("Dword").field(v).finish(),
            RegData::Qword(v) => f.debug_tuple("Qword").field(v).finish(),
            RegData::Binary(hex) => f
                .debug_tuple("Binary")
                .field(&crate::redacted::HexBytes(hex))
                .finish(),
            RegData::None => f.write_str("None"),
            RegData::Other { reg_type, hex } => f
                .debug_struct("Other")
                .field("reg_type", reg_type)
                .field("hex", &crate::redacted::HexBytes(hex))
                .finish(),
        }
    }
}

impl fmt::Debug for SettingItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingItem")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("payload", &crate::redacted::Hidden)
            .field("streams", &self.streams)
            .finish()
    }
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SettingKind {
    WifiProfile,
    Printer,
    MappedDrive,
    EnvVar,
    Personalization,
    Regional,
    PowerPlan,
    Font,
    Hosts,
    Proxy,
    Vpn,
    Certificate,
    Credential,
    /// Service Win32 của app tầng B (không bao giờ là driver). ADR 0014 mục 3.
    Service,
    /// Scheduled task (XML của Task Scheduler) của app tầng B. ADR 0014 mục 4.
    ScheduledTask,
    /// Shortcut `.lnk` trong Start Menu hoặc Desktop. ADR 0014 mục 5.
    Shortcut,
    /// Một gốc đăng ký trong `Software\Classes`: CLSID, ProgID, TypeLib hoặc đuôi file. ADR 0014 mục 6.
    ClassRegistration,
}

impl SettingKind {
    /// Bốn loại thành phần thực thi của app chép nguyên khối (ADR 0014 mục 1, 7).
    pub fn is_tier_b(self) -> bool {
        matches!(
            self,
            SettingKind::Service
                | SettingKind::ScheduledTask
                | SettingKind::Shortcut
                | SettingKind::ClassRegistration
        )
    }
}

#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
pub struct AppId(pub u64);

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct AppRecord {
    pub id: AppId,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub install_dir: Option<LogicalPath>,
    pub sources: Vec<AppSource>,
    pub winget_id: Option<String>,
    pub tier: Tier,
    /// Lý do xếp hạng, tiếng Việt, hiển thị cho người dùng.
    pub reasons: Vec<String>,
    /// Cách đề xuất; người dùng đổi được trong Plan.
    pub strategy: AppStrategy,
    /// Thư mục, khóa registry, cài đặt thuộc app này (người dùng tích từng mục).
    pub components: Vec<ItemId>,
    /// Cài cho cả máy hay cho một user (ADR 0013 mục 1). `None` = không biết (gói tạo trước ADR 0013):
    /// app `Reinstall` thành việc làm tay, không tự đoán scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<InstallScope>,
    /// Kiến trúc của bản cài trên máy nguồn (nhánh khóa Uninstall, tên gói Appx); tầng B tinh chỉnh theo PE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Cách tìm ra `winget_id`. `None` với `winget_id` có = không biết (gói cũ): coi như độ tin cậy thấp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget_match: Option<WingetMatch>,
    /// `AppRule::name` của quy tắc đã khớp. Máy đích tra quy tắc trong bộ quy tắc của chính nó theo tên này.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Tập con của `components` do heuristic đoán: máy nguồn mặc định không tích.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guessed: Vec<ItemId>,
    /// Tập con của `components` lấy từ quy tắc `sensitive` (khóa SSH, token): mặc định không tích.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive: Vec<ItemId>,
    /// Lý do không chuyển tự động được, dạng mã; `reasons` vẫn là câu cho người đọc.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<AppBlock>,
    /// Ghi chú của quy tắc cho người dùng (tiếng Việt); máy đích chép thành việc làm tay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Mã winget của runtime app tầng B cần (VC++ redist, .NET Desktop Runtime, Java, WebView2). Tối đa
    /// `MAX_APP_RUNTIMES`, không trùng, mỗi mã đúng dạng mã winget. Máy đích chỉ cài mã có trong bảng tin cậy của chính
    /// nó (ADR 0014 mục 9). Thiếu trong JSON = rỗng.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtimes: Vec<String>,
    /// Exe chính để chạy thử: `File` trong `components`, dưới `install_dir`. Thiếu = không chạy thử (ADR 0014 mục 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_exe: Option<LogicalPath>,
    /// Số mục dưới `install_dir` (tính cả chính nó) trên manifest đầy đủ của máy nguồn (cổng ADR 0014 mục 8).
    /// `files == 0` (kể cả gói cũ thiếu trường) = app không chép nguyên khối được.
    #[serde(default)]
    pub install_tree: InstallTree,
}

/// Số mục `File`/`Directory` dưới thư mục cài của app trên manifest đầy đủ của máy nguồn (ADR 0014 mục 9).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstallTree {
    pub files: u32,
    pub dirs: u32,
}

/// Planner chỉ đề xuất `Reinstall` khi `WingetMatch::confidence` ≥ mức này (ADR 0013 mục 1).
pub const WINGET_CONFIDENT: u8 = 80;
/// Trần số câu `AppRecord::notes`.
pub const MAX_APP_NOTES: usize = 8;
/// Trần ký tự một câu `AppRecord::notes`.
pub const MAX_APP_NOTE_CHARS: usize = 500;
/// Trần ký tự `AppRecord::rule`.
pub const MAX_APP_RULE_CHARS: usize = 128;
/// Trần số mã `AppRecord::runtimes` (ADR 0014 mục 9).
pub const MAX_APP_RUNTIMES: usize = 8;

/// App cài cho cả máy hay trong hồ sơ một user. Tag kề: `{"type":"machine"}`, `{"type":"user","user":"S-…"}`.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", content = "user", rename_all = "snake_case")]
pub enum InstallScope {
    Machine,
    /// Cài trong hồ sơ của user nguồn này.
    User(Sid),
}

impl fmt::Debug for UninstallEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UninstallEntry")
            .field("last_write", &self.last_write)
            .finish_non_exhaustive()
    }
}

impl InstallScope {
    /// Mặc định serde cho journal cũ (ADR 0013 mục 4.5).
    pub fn machine() -> Self {
        InstallScope::Machine
    }

    /// Bỏ trường khi ghi journal: `Machine` là mặc định lúc đọc, nên dòng journal cũ ghi lại ra đúng dạng cũ.
    pub fn is_machine(&self) -> bool {
        matches!(self, InstallScope::Machine)
    }

    /// Loại scope để log, không có SID (ADR 0013 mục 9).
    pub fn kind(&self) -> &'static str {
        match self {
            InstallScope::Machine => "machine",
            InstallScope::User(_) => "user",
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
pub struct WingetMatch {
    pub how: WingetHow,
    /// 0–100.
    pub confidence: u8,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WingetHow {
    /// `winget export` trên máy nguồn khớp app với catalog nguồn `winget` (không chứng minh cài bằng winget).
    Catalog,
    /// `winget_id` trong quy tắc `rules/apps`.
    Rule,
    /// Bảng `rules/winget-map.json`.
    Map,
    /// Tìm mờ theo tên/hãng; luôn < `WINGET_CONFIDENT`.
    Fuzzy,
}

/// Lý do chặn phía nguồn (ADR 0013 mục 1). Thêm biến thể là đổi hợp đồng.
#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum AppBlock {
    /// Có driver hoặc service kernel/file system.
    Driver,
    /// Antivirus/tường lửa của hãng thứ ba.
    Antivirus,
    /// Bản quyền gắn phần cứng/máy.
    MachineLicense,
    /// Thành phần hệ thống.
    System,
    /// Gói Store/MSIX: không chép nguyên khối được.
    Packaged,
    /// Thư mục cài không nằm dưới gốc `ProgramFiles`/`ProgramFilesX86`/`Profile(SID)`: không chép nguyên khối được,
    /// vẫn cài lại được (ADR 0014 mục 7).
    InstallDirUnmapped,
    /// Không đọc được dịch vụ/tác vụ/lối tắt/đăng ký lớp của app nên không biết đủ thành phần để chép nguyên khối:
    /// không chép nguyên khối được, vẫn cài lại được (ADR 0014 mục 7).
    ComponentsUnreadable,
}

/// Một khóa Uninstall, dùng làm danh tính bản cài (ADR 0013 mục 4.5). Không có bí mật, nhưng là dữ liệu riêng
/// (danh sách app): `Debug` chỉ in thời điểm ghi (mục 9).
#[derive(Serialize, Deserialize, JsonSchema, Clone, PartialEq, Eq)]
pub struct UninstallEntry {
    /// Đường dẫn khóa đầy đủ, ví dụ `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{GUID}`.
    pub key: String,
    pub display_name: String,
    pub display_version: Option<String>,
    pub install_location: Option<String>,
    /// Thời điểm ghi khóa cuối (FILETIME). Chuỗi số trong JSON (vượt 2^53).
    #[serde(with = "crate::u64_str")]
    #[schemars(with = "String")]
    pub last_write: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppSource {
    UninstallKey,
    Msi,
    Appx,
    Winget,
    ProgramFiles,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Có quy tắc sẵn hoặc có trên winget.
    Green,
    /// Chỉ chép nguyên khối được, hoặc khác kiến trúc/phiên bản Windows.
    Yellow,
    /// Driver, antivirus, bản quyền gắn máy: chỉ hướng dẫn.
    Red,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppStrategy {
    /// Tầng A: cài lại (winget) rồi chép cài đặt.
    Reinstall,
    /// Tầng B: chép nguyên khối.
    CopyWhole,
    /// Tầng C: chỉ đưa vào danh sách việc làm tay.
    ManualOnly,
    /// Không chuyển.
    Skip,
}
