//! Loại cài đặt `class_registration` (ADR 0014 mục 6, P5-1/W2c): đăng ký COM và liên kết đuôi
//! file của app chép nguyên khối, dưới `HKLM\SOFTWARE\Classes` (`scope = machine`) hoặc
//! `HKCU\Software\Classes` (`scope = user`). Không bao giờ đọc hay ghi `HKEY_CLASSES_ROOT`.
//!
//! - Payload [`ClassPayload`]: một gốc (`.acme`, `Acme.Document.1`, `CLSID\{…}`, `TypeLib\{…}`)
//!   kèm các khóa con và giá trị. Mọi khóa, tên và kiểu phải có trong **bảng cho phép** của loại
//!   gốc ([`CLSID_KEYS`], [`PROG_ID_KEYS`], [`TYPE_LIB_KEYS`], [`FILE_EXT_KEYS`]); applier kiểm theo
//!   bảng, không theo nhãn payload tự khai.
//! - Thu: [`collect_classes`] đọc `KEY_READ` từ gốc Classes do bên gọi mở ([`machine_class_sources`]
//!   cho máy đang chạy, [`user_class_sources`] cho `UsrClass.dat` của user), chỉ lấy gốc có giá trị
//!   `path` trỏ vào thư mục cài hoặc được một gốc như thế tham chiếu.
//! - Áp: [`ClassApplier`] (lõi đăng ký bằng [`ClassApplier::with_tree_check`], PR C). Gốc chưa có: bản ghi sở hữu → `RegCreateKeyExW` →
//!   giá trị `TransferOSMarker` đầu tiên → mỗi khóa một bản ghi rồi mới tạo. Gốc đã có (mở không
//!   theo liên kết): bản ghi bảo vệ quyết định **trước mọi kiểm khác** theo nội dung thật của gốc
//!   (còn trỏ vào thư mục cài) hoặc payload có `path`; rồi giống hai chiều → `Skipped`, khác hay có
//!   bản ghi bảo vệ → `Manual`; đuôi file đã có thì chỉ thêm tên vào `OpenWithProgids`.
//! - Hoàn tác: mọi thao tác trên handle đã mở (không theo liên kết registry) và đã kiểm dấu; gốc
//!   chỉ bị xóa khi chỉ còn dấu, bằng `NtDeleteKey` trên chính handle đó. Không bao giờ xóa cả cây.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::name::eq_name;
use tos_model::{
    Applier, ApplyContext, ApplyPhase, Item, ItemData, ItemKind, ItemResult, ItemStatus, Journal,
    JournalAction, JournalEntry, LogicalPath, MAX_SETTING_PAYLOAD, ModelError, PathRoot,
    SettingItem, SettingKind, Sid,
};
use windows::Wdk::System::Registry::NtDeleteKey;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::SystemInformation::IMAGE_FILE_MACHINE;
use windows::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};
use winreg::enums::{
    DELETE, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_OPEN_LINK, RegDisposition, RegType,
};
use winreg::{RegKey, RegValue};

use super::common::{
    RawValue, UserRegistry, decode, delete_value, encode, read_raw, setting_of, target_user,
    to_result, undo_of, write_raw,
};
use super::guard::{
    ResolvedArg, Role, RoleError, TreeCheck, build_command_line, check_role, elevated_args_ok,
    is_interpreter, looks_like_path, normalize_path, points_into_command, points_into_path,
    program_tree_secure, split_command_line,
};
use super::service::{
    ArgToken, MARKER_VALUE, arg_tokens, is_under, marker_for, normalize_file_path, to_logical,
};

/// snake_case của `SettingKind::ClassRegistration` = `ClassApplier::name()` = `JournalEntry::owner`.
pub const NAME: &str = "class_registration";
/// Gốc Classes của máy (dưới `HKEY_LOCAL_MACHINE`).
const MACHINE_CLASSES: &str = r"SOFTWARE\Classes";
/// Gốc Classes của user (dưới gốc hive user / HKCU).
const USER_CLASSES: &str = r"Software\Classes";

/// Trần dữ liệu một mục (ngoài trần JSON chung `MAX_SETTING_PAYLOAD`).
const MAX_KEYS: usize = 64;
const MAX_VALUES: usize = 64;
const MAX_TEXT_CHARS: usize = 1024;
const MAX_PROG_ID_CHARS: usize = 39;
const MAX_VERB_CHARS: usize = 32;
const MAX_EXT_CHARS: usize = 64;
/// Trần duyệt khi hoàn tác kiểm "còn trỏ vào thư mục cài": vượt → coi như còn trỏ vào.
const MAX_SCAN_KEYS: usize = 4096;
const MAX_SCAN_DEPTH: usize = 16;
/// Trần khi thu: số khóa con một gốc, độ sâu, tổng số gốc xét trong một nguồn.
const MAX_ROOT_KEYS: usize = 256;
const MAX_ROOT_DEPTH: usize = 6;
const MAX_CANDIDATES: usize = 200_000;

const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
const IMAGE_FILE_MACHINE_ARM64EC: u16 = 0xA641;

// ---------------------------------------------------------------------------------------------
// Payload
// ---------------------------------------------------------------------------------------------

/// `machine`: `HKLM\SOFTWARE\Classes` (`Admin`, `owner = None`); `user`: `HKCU\Software\Classes`
/// (`User`, `owner` = SID nguồn).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ClassScope {
    Machine,
    User,
}

/// Nhánh registry bị WOW64 chuyển hướng; chỉ có nghĩa với `clsid` (loại khác luôn `native`).
/// Ghi bằng cờ `KEY_WOW64_*`, không ghép `Wow6432Node` tay.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClassView {
    #[serde(rename = "native")]
    Native,
    #[serde(rename = "wow64_32")]
    Wow32,
}

impl ClassView {
    fn flag(self) -> u32 {
        match self {
            Self::Native => KEY_WOW64_64KEY,
            Self::Wow32 => KEY_WOW64_32KEY,
        }
    }
}

/// Loại gốc (ADR 0014 mục 6). Không có `AppID` (`RunAs`, quyền kích hoạt) và `Interface`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ClassKind {
    /// `.<đuôi>`.
    FileExt,
    ProgId,
    /// `CLSID\{GUID}`.
    Clsid,
    /// `TypeLib\{GUID}`.
    TypeLib,
}

/// Giá trị trong payload: `text` (REG_SZ), `dword` (REG_DWORD, hiện không dòng nào của bảng cho
/// phép), `path` (applier dựng chuỗi rồi ghi REG_SZ). `Debug` không in chữ, số hay đối số.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClassValue {
    Text {
        value: String,
    },
    Dword {
        value: u32,
    },
    Path {
        path: LogicalPath,
        /// Chỉ `LocalServer32`, `shell\…\command`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<ArgToken>,
        /// Chỉ `DefaultIcon`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index: Option<i32>,
    },
}

impl fmt::Debug for ClassValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { value } => write!(f, "Text(<ẩn, {} ký tự>)", value.chars().count()),
            Self::Dword { .. } => f.write_str("Dword(<ẩn>)"),
            Self::Path { path, args, index } => write!(
                f,
                "Path({:?}, {} đối số <ẩn>, index {index:?})",
                path.root,
                args.len()
            ),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassNamedValue {
    /// Rỗng = giá trị mặc định.
    pub name: String,
    pub value: ClassValue,
}

/// Một khóa: `path` tương đối gốc (rỗng = chính gốc). Cha đứng trước con.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassKey {
    pub path: String,
    #[serde(default)]
    pub values: Vec<ClassNamedValue>,
}

/// Payload `class_registration` (ADR 0014 mục 6). `SettingItem.name` = `root`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassPayload {
    pub scope: ClassScope,
    pub view: ClassView,
    pub class: ClassKind,
    pub root: String,
    pub keys: Vec<ClassKey>,
}

// ---------------------------------------------------------------------------------------------
// Bảng cho phép (hằng dữ liệu)
// ---------------------------------------------------------------------------------------------

/// Một thành phần của đường dẫn khóa trong bảng.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    /// Đúng tên này (không phân biệt hoa thường).
    Lit(&'static str),
    /// `{GUID}`.
    Guid,
    /// Động từ shell `[A-Za-z0-9_]`, 1–32 ký tự.
    Verb,
    /// Phiên bản TypeLib `hex.hex` (mỗi phần 1–4 chữ số hex).
    TlbVersion,
    /// LCID của TypeLib: 1–4 chữ số hex.
    Lcid,
}

/// Ràng buộc của giá trị `text`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextRule {
    /// Chữ thường: ≤ 1024 ký tự, không ký tự điều khiển, không trông như đường dẫn.
    Any,
    /// Dạng ProgID: `[A-Za-z0-9_.]`, 1–39 ký tự, không bắt đầu bằng số.
    ProgId,
    /// `{GUID}`.
    Guid,
    /// `số.số` (thập phân).
    Version,
    /// Số (thập phân hoặc hex, 1–8 chữ số).
    Number,
    /// Chuỗi rỗng.
    Empty,
    /// Một trong các giá trị (không phân biệt hoa thường).
    OneOf(&'static [&'static str]),
}

/// Ràng buộc kiến trúc PE của file thật trên máy đích (mục 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// Không kiểm.
    Any,
    /// `InprocServer32`: theo `view` của payload (`wow64_32` → x86).
    View,
    /// `TypeLib\…\win32`: x86 (nếu là PE).
    Bits32,
    /// `TypeLib\…\win64`: 64 bit của máy (nếu là PE).
    Bits64,
}

/// Cách dựng chuỗi của giá trị `path` (mục 2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// Đường dẫn file/thư mục đơn, không ngoặc, không đối số (`InprocServer32`, `win32`/`win64`,
    /// `HELPDIR`).
    Plain(Role, Arch),
    /// Dòng lệnh: exe trong ngoặc kép + đối số (`LocalServer32`, `shell\…\command`), `Role::Code`.
    Command,
    /// Biểu tượng `"đường dẫn",index` (`DefaultIcon`), `Role::Resource`.
    Icon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    Text(TextRule),
    Path(PathKind),
}

/// Tên giá trị trong bảng.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameRule {
    /// Giá trị mặc định (tên rỗng).
    Default,
    /// Đúng tên này (không phân biệt hoa thường).
    Is(&'static str),
    /// Tên dạng ProgID (`OpenWithProgids`).
    ProgIdName,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueRule {
    pub name: NameRule,
    pub ty: Ty,
}

/// Một dòng của bảng: khóa (tương đối gốc) và các giá trị được phép.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRule {
    pub path: &'static [Seg],
    pub values: &'static [ValueRule],
}

const fn v(name: NameRule, ty: Ty) -> ValueRule {
    ValueRule { name, ty }
}

const DEFAULT_TEXT: ValueRule = v(NameRule::Default, Ty::Text(TextRule::Any));
const THREADING: &[&str] = &["Apartment", "Free", "Both", "Neutral"];
const PERCEIVED: &[&str] = &[
    "text",
    "image",
    "audio",
    "video",
    "compressed",
    "document",
    "system",
    "application",
];

/// `clsid` (ADR 0014 mục 6). Không có: `AppID`, `TreatAs`, `AutoConvertTo`, `InprocHandler32`,
/// `Elevation`…
pub const CLSID_KEYS: &[KeyRule] = &[
    KeyRule {
        path: &[],
        values: &[DEFAULT_TEXT],
    },
    KeyRule {
        path: &[Seg::Lit("InprocServer32")],
        values: &[
            v(
                NameRule::Default,
                Ty::Path(PathKind::Plain(Role::Code, Arch::View)),
            ),
            v(
                NameRule::Is("ThreadingModel"),
                Ty::Text(TextRule::OneOf(THREADING)),
            ),
        ],
    },
    KeyRule {
        path: &[Seg::Lit("LocalServer32")],
        values: &[v(NameRule::Default, Ty::Path(PathKind::Command))],
    },
    KeyRule {
        path: &[Seg::Lit("DefaultIcon")],
        values: &[v(NameRule::Default, Ty::Path(PathKind::Icon))],
    },
    KeyRule {
        path: &[Seg::Lit("ProgID")],
        values: &[v(NameRule::Default, Ty::Text(TextRule::ProgId))],
    },
    KeyRule {
        path: &[Seg::Lit("VersionIndependentProgID")],
        values: &[v(NameRule::Default, Ty::Text(TextRule::ProgId))],
    },
    KeyRule {
        path: &[Seg::Lit("TypeLib")],
        values: &[v(NameRule::Default, Ty::Text(TextRule::Guid))],
    },
    KeyRule {
        path: &[Seg::Lit("Version")],
        values: &[v(NameRule::Default, Ty::Text(TextRule::Version))],
    },
    KeyRule {
        path: &[Seg::Lit("Programmable")],
        values: &[],
    },
    KeyRule {
        path: &[Seg::Lit("Implemented Categories")],
        values: &[],
    },
    KeyRule {
        path: &[Seg::Lit("Implemented Categories"), Seg::Guid],
        values: &[],
    },
];

/// `prog_id`. Không có: `ShellEx`, `DelegateExecute`, `DropTarget`, `ddeexec`, `EditFlags`…
pub const PROG_ID_KEYS: &[KeyRule] = &[
    KeyRule {
        path: &[],
        values: &[
            DEFAULT_TEXT,
            v(NameRule::Is("FriendlyTypeName"), Ty::Text(TextRule::Any)),
        ],
    },
    KeyRule {
        path: &[Seg::Lit("CLSID")],
        values: &[v(NameRule::Default, Ty::Text(TextRule::Guid))],
    },
    KeyRule {
        path: &[Seg::Lit("CurVer")],
        values: &[v(NameRule::Default, Ty::Text(TextRule::ProgId))],
    },
    KeyRule {
        path: &[Seg::Lit("DefaultIcon")],
        values: &[v(NameRule::Default, Ty::Path(PathKind::Icon))],
    },
    KeyRule {
        path: &[Seg::Lit("shell")],
        values: &[DEFAULT_TEXT],
    },
    KeyRule {
        path: &[Seg::Lit("shell"), Seg::Verb],
        values: &[DEFAULT_TEXT],
    },
    KeyRule {
        path: &[Seg::Lit("shell"), Seg::Verb, Seg::Lit("command")],
        values: &[v(NameRule::Default, Ty::Path(PathKind::Command))],
    },
];

/// `type_lib`. Khóa `<phiên bản>\<lcid>` (không giá trị) có trong bảng vì là cha của
/// `win32`/`win64`.
pub const TYPE_LIB_KEYS: &[KeyRule] = &[
    KeyRule {
        path: &[Seg::TlbVersion],
        values: &[DEFAULT_TEXT],
    },
    KeyRule {
        path: &[Seg::TlbVersion, Seg::Lcid],
        values: &[],
    },
    KeyRule {
        path: &[Seg::TlbVersion, Seg::Lcid, Seg::Lit("win32")],
        values: &[v(
            NameRule::Default,
            Ty::Path(PathKind::Plain(Role::TypeLib, Arch::Bits32)),
        )],
    },
    KeyRule {
        path: &[Seg::TlbVersion, Seg::Lcid, Seg::Lit("win64")],
        values: &[v(
            NameRule::Default,
            Ty::Path(PathKind::Plain(Role::TypeLib, Arch::Bits64)),
        )],
    },
    KeyRule {
        path: &[Seg::TlbVersion, Seg::Lit("FLAGS")],
        values: &[v(NameRule::Default, Ty::Text(TextRule::Number))],
    },
    KeyRule {
        path: &[Seg::TlbVersion, Seg::Lit("HELPDIR")],
        values: &[v(
            NameRule::Default,
            Ty::Path(PathKind::Plain(Role::Dir, Arch::Any)),
        )],
    },
];

/// `file_ext`. Không có `UserChoice`, `ShellEx`, `PersistentHandler`…
pub const FILE_EXT_KEYS: &[KeyRule] = &[
    KeyRule {
        path: &[],
        values: &[
            v(NameRule::Default, Ty::Text(TextRule::ProgId)),
            v(NameRule::Is("Content Type"), Ty::Text(TextRule::Any)),
            v(
                NameRule::Is("PerceivedType"),
                Ty::Text(TextRule::OneOf(PERCEIVED)),
            ),
        ],
    },
    KeyRule {
        path: &[Seg::Lit("OpenWithProgids")],
        values: &[v(NameRule::ProgIdName, Ty::Text(TextRule::Empty))],
    },
];

/// Bảng của loại gốc.
pub fn table(class: ClassKind) -> &'static [KeyRule] {
    match class {
        ClassKind::Clsid => CLSID_KEYS,
        ClassKind::ProgId => PROG_ID_KEYS,
        ClassKind::TypeLib => TYPE_LIB_KEYS,
        ClassKind::FileExt => FILE_EXT_KEYS,
    }
}

/// Tên gốc dạng ProgID mà Windows dùng cho việc khác (không bao giờ là ProgID của app).
const RESERVED_PROG_IDS: &[&str] = &[
    "clsid",
    "typelib",
    "interface",
    "appid",
    "mime",
    "applications",
    "systemfileassociations",
    "directory",
    "folder",
    "drive",
    "allfilesystemobjects",
    "unknown",
    "exefile",
    "batfile",
    "cmdfile",
    "comfile",
    "piffile",
    "scrfile",
    "lnkfile",
    "msi.package",
    "wow6432node",
];

// ---- định dạng ----

/// ProgID: `[A-Za-z0-9_.]`, 1–39 ký tự, không bắt đầu bằng số.
pub fn is_prog_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PROG_ID_CHARS
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` (hex, hoa hay thường).
pub fn is_guid(s: &str) -> bool {
    let Some(inner) = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_verb(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VERB_CHARS
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn hex_run(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_tlb_version(s: &str) -> bool {
    s.split_once('.')
        .is_some_and(|(a, b)| hex_run(a, 4) && hex_run(b, 4))
}

fn is_decimal_version(s: &str) -> bool {
    let num = |p: &str| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit());
    s.split_once('.').is_some_and(|(a, b)| num(a) && num(b))
}

/// `.<đuôi>`: `[A-Za-z0-9_+-]`, 1–63 ký tự sau dấu chấm.
fn is_file_ext(s: &str) -> bool {
    s.len() <= MAX_EXT_CHARS
        && s.strip_prefix('.').is_some_and(|e| {
            !e.is_empty()
                && e.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        })
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// Gốc đúng định dạng của loại.
pub fn root_ok(class: ClassKind, root: &str) -> bool {
    match class {
        ClassKind::FileExt => is_file_ext(root),
        ClassKind::ProgId => {
            is_prog_id(root)
                && !RESERVED_PROG_IDS
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(root))
        }
        ClassKind::Clsid => strip_prefix_ci(root, r"CLSID\").is_some_and(is_guid),
        ClassKind::TypeLib => strip_prefix_ci(root, r"TypeLib\").is_some_and(is_guid),
    }
}

/// Loại của một gốc theo định dạng (bản ghi hoàn tác không mang loại).
pub fn class_of_root(root: &str) -> Option<ClassKind> {
    [
        ClassKind::FileExt,
        ClassKind::Clsid,
        ClassKind::TypeLib,
        ClassKind::ProgId,
    ]
    .into_iter()
    .find(|c| root_ok(*c, root))
}

fn seg_matches(seg: Seg, s: &str) -> bool {
    match seg {
        Seg::Lit(l) => l.eq_ignore_ascii_case(s),
        Seg::Guid => is_guid(s),
        Seg::Verb => is_verb(s),
        Seg::TlbVersion => is_tlb_version(s),
        Seg::Lcid => hex_run(s, 4),
    }
}

/// Dòng của bảng khớp đường dẫn khóa (tương đối gốc; rỗng = gốc).
pub fn key_rule(class: ClassKind, path: &str) -> Option<&'static KeyRule> {
    let segs: Vec<&str> = if path.is_empty() {
        Vec::new()
    } else {
        path.split('\\').collect()
    };
    table(class).iter().find(|r| {
        r.path.len() == segs.len() && r.path.iter().zip(&segs).all(|(p, s)| seg_matches(*p, s))
    })
}

fn name_matches(rule: NameRule, name: &str) -> bool {
    match rule {
        NameRule::Default => name.is_empty(),
        NameRule::Is(n) => n.eq_ignore_ascii_case(name),
        NameRule::ProgIdName => is_prog_id(name),
    }
}

fn plain_text_ok(s: &str) -> bool {
    s.chars().count() <= MAX_TEXT_CHARS && !s.chars().any(char::is_control) && !looks_like_path(s)
}

/// Chữ đạt ràng buộc của bảng.
pub fn text_ok(rule: TextRule, s: &str) -> bool {
    match rule {
        TextRule::Any => plain_text_ok(s),
        TextRule::ProgId => is_prog_id(s),
        TextRule::Guid => is_guid(s),
        TextRule::Version => is_decimal_version(s),
        TextRule::Number => hex_run(s, 8),
        TextRule::Empty => s.is_empty(),
        TextRule::OneOf(list) => list.iter().any(|x| x.eq_ignore_ascii_case(s)),
    }
}

fn bad(root: &str, what: impl fmt::Display) -> ModelError {
    ModelError::Other(format!(
        "Đăng ký {root} trong gói nằm ngoài bảng cho phép ({what}), nên Transfer OS không tạo \
         đăng ký này."
    ))
}

impl ClassPayload {
    /// Kiểm toàn bộ theo bảng; trả kiểu (theo bảng) của từng giá trị, cùng thứ tự với `keys`.
    pub fn plan(&self) -> Result<Vec<Vec<Ty>>, ModelError> {
        let root = self.root.as_str();
        if !root_ok(self.class, root) {
            return Err(bad(root, "tên gốc không đúng dạng"));
        }
        if self.class != ClassKind::Clsid && self.view != ClassView::Native {
            return Err(bad(root, "chỉ CLSID có nhánh 32 bit"));
        }
        if self.keys.len() > MAX_KEYS {
            return Err(bad(root, "quá nhiều khóa"));
        }
        let mut seen: Vec<String> = Vec::new();
        let mut plan = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            let lower = key.path.to_lowercase();
            if seen.contains(&lower) {
                return Err(bad(root, format_args!("khóa {} lặp lại", key.path)));
            }
            if let Some((parent, _)) = lower.rsplit_once('\\')
                && !seen.iter().any(|s| s == parent)
            {
                return Err(bad(
                    root,
                    format_args!("khóa {} đứng trước khóa cha", key.path),
                ));
            }
            let rule = key_rule(self.class, &key.path)
                .ok_or_else(|| bad(root, format_args!("khóa {}", key.path)))?;
            if key.values.len() > MAX_VALUES {
                return Err(bad(
                    root,
                    format_args!("khóa {} quá nhiều giá trị", key.path),
                ));
            }
            let mut names: Vec<String> = Vec::new();
            let mut tys = Vec::with_capacity(key.values.len());
            for nv in &key.values {
                let label = if nv.name.is_empty() {
                    "mặc định"
                } else {
                    nv.name.as_str()
                };
                let lname = nv.name.to_lowercase();
                if names.contains(&lname) {
                    return Err(bad(root, format_args!("giá trị {label} lặp lại")));
                }
                names.push(lname);
                let vr = rule
                    .values
                    .iter()
                    .find(|r| name_matches(r.name, &nv.name))
                    .ok_or_else(|| {
                        bad(root, format_args!("giá trị {label} của khóa {}", key.path))
                    })?;
                let ok = match (vr.ty, &nv.value) {
                    (Ty::Text(t), ClassValue::Text { value }) => text_ok(t, value),
                    (Ty::Path(kind), ClassValue::Path { args, index, .. }) => match kind {
                        PathKind::Plain(..) => args.is_empty() && index.is_none(),
                        PathKind::Command => index.is_none(),
                        PathKind::Icon => args.is_empty(),
                    },
                    _ => false,
                };
                if !ok {
                    return Err(bad(
                        root,
                        format_args!("kiểu hoặc dữ liệu của giá trị {label}, khóa {}", key.path),
                    ));
                }
                tys.push(vr.ty);
            }
            seen.push(lower);
            plan.push(tys);
        }
        Ok(plan)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        self.plan().map(|_| ())
    }

    /// Có giá trị `path` (trỏ vào thư mục cài): gốc như thế đã có trên máy đích là xung đột.
    pub fn has_path(&self) -> bool {
        self.keys.iter().any(|k| {
            k.values
                .iter()
                .any(|v| matches!(v.value, ClassValue::Path { .. }))
        })
    }
}

/// Phần chạy quyền cao (ADR 0014 mục 2.2a, 2.9): `scope = machine`.
pub fn runs_elevated(p: &ClassPayload) -> bool {
    p.scope == ClassScope::Machine
}

// ---------------------------------------------------------------------------------------------
// Bản ghi hoàn tác
// ---------------------------------------------------------------------------------------------

/// Một giá trị đã ghi (REG_SZ): `Debug` không in dữ liệu (dòng lệnh có thể chứa token).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassUndoValue {
    pub name: String,
    pub data: String,
}

impl fmt::Debug for ClassUndoValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} = <ẩn>", self.name)
    }
}

/// Bản ghi **sở hữu gốc**, ghi trước `RegCreateKeyExW`:
/// `{"scope","view","owner_of": gốc,"marker":"TransferOS:<run_id>","install_dir"}`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassOwnerUndo {
    pub scope: ClassScope,
    pub view: ClassView,
    pub owner_of: String,
    pub marker: String,
    pub install_dir: String,
}

/// Bản ghi một khóa (gốc: `key` rỗng), ghi trước khi tạo khóa và ghi giá trị.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassKeyUndo {
    pub scope: ClassScope,
    pub view: ClassView,
    pub root: String,
    pub marker: String,
    pub key: String,
    pub values: Vec<ClassUndoValue>,
    /// Thư mục cài của app (như bản ghi sở hữu gốc): hoàn tác qua phiên user lỗi thì lõi giữ thư mục này
    /// (ADR 0014 mục 2.4; C3). Bản ghi cũ không có trường → rỗng.
    #[serde(default)]
    pub install_dir: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassGuardTarget {
    pub scope: ClassScope,
    pub view: ClassView,
    pub root: String,
}

/// Bản ghi **bảo vệ** (ADR 0014 mục 2.3): gốc có sẵn (của bên khác) mà payload trỏ vào thư mục
/// cài; hoàn tác không xóa gì, chỉ chặn gỡ thư mục cài khi gốc đó còn trỏ vào.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassGuard {
    pub guard: ClassGuardTarget,
    pub install_dir: String,
}

/// Bản ghi tên đã thêm vào `OpenWithProgids` của đuôi file có sẵn:
/// `{"added":[scope, view, gốc, tên, dữ liệu]}`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassAdded {
    pub added: (ClassScope, ClassView, String, String, String),
    /// Thư mục cài của app (như bản ghi sở hữu gốc): hoàn tác qua phiên user lỗi thì lõi giữ thư mục này
    /// (ADR 0014 mục 2.4; C3). Bản ghi cũ không có trường → rỗng.
    #[serde(default)]
    pub install_dir: String,
}

impl fmt::Debug for ClassAdded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scope, view, root, name, _) = &self.added;
        write!(
            f,
            "ClassAdded({scope:?}, {view:?}, {root:?}, {name:?}, <ẩn>)"
        )
    }
}

/// Bản ghi khóa `OpenWithProgids` Transfer OS tạo dưới đuôi file có sẵn (chưa có khóa đó):
/// `{"added_key":[scope, view, gốc]}`, ghi **trước** khi tạo. Hoàn tác xóa khóa khi rỗng.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClassAddedKey {
    pub added_key: (ClassScope, ClassView, String),
    /// Thư mục cài của app (như bản ghi sở hữu gốc): hoàn tác qua phiên user lỗi thì lõi giữ thư mục này
    /// (ADR 0014 mục 2.4; C3). Bản ghi cũ không có trường → rỗng.
    #[serde(default)]
    pub install_dir: String,
}

/// Một bản ghi journal của `class_registration`, phân biệt theo trường.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum ClassRecord {
    Owner(ClassOwnerUndo),
    Key(ClassKeyUndo),
    Guard(ClassGuard),
    Added(ClassAdded),
    AddedKey(ClassAddedKey),
}

fn check_key_path(path: &str) -> bool {
    path.is_empty()
        || path
            .split('\\')
            .all(|s| !s.is_empty() && s != "." && s != ".." && !s.chars().any(char::is_control))
}

impl ClassRecord {
    /// Kiểm bản ghi (journal không tin cậy hơn payload).
    pub fn validate(&self) -> Result<(), ModelError> {
        let root_view = |root: &str, view: ClassView| {
            class_of_root(root).is_some_and(|c| c == ClassKind::Clsid || view == ClassView::Native)
        };
        let marker_ok = |m: &str| {
            m.strip_prefix("TransferOS:")
                .is_some_and(|r| marker_for(r).is_ok())
        };
        let ok = match self {
            Self::Owner(o) => {
                root_view(&o.owner_of, o.view) && marker_ok(&o.marker) && !o.install_dir.is_empty()
            }
            Self::Key(k) => {
                root_view(&k.root, k.view) && marker_ok(&k.marker) && check_key_path(&k.key)
            }
            Self::Guard(g) => root_view(&g.guard.root, g.guard.view) && !g.install_dir.is_empty(),
            Self::Added(a) => {
                let (_, view, root, name, _) = &a.added;
                is_file_ext(root) && *view == ClassView::Native && is_prog_id(name)
            }
            Self::AddedKey(a) => {
                let (_, view, root) = &a.added_key;
                is_file_ext(root) && *view == ClassView::Native
            }
        };
        ok.then_some(())
            .ok_or_else(|| ModelError::Other("bản ghi hoàn tác đăng ký lớp không hợp lệ".into()))
    }
}

/// Lỗi hoàn tác.
#[derive(Debug, thiserror::Error)]
pub enum ClassUndoError {
    /// Không chứng minh được gốc không còn trỏ vào thư mục cài; [`ClassApplier::undo`] đổi sang
    /// `ModelError::UndoBlocked { reason, keep: vec![keep] }`.
    #[error("{reason}")]
    Blocked { reason: String, keep: PathBuf },
    #[error(transparent)]
    Invalid(#[from] ModelError),
}

// ---------------------------------------------------------------------------------------------
// Registry đích
// ---------------------------------------------------------------------------------------------

/// Gốc Classes của máy và của user. Thật: `HKLM\SOFTWARE\Classes`, `HKCU\Software\Classes` (hoặc
/// hive của SID đích). Test: khóa tạm dưới `HKCU\Software\TransferOS-test`.
pub(crate) struct ClassRegistry {
    pub machine: RegKey,
    pub machine_path: String,
    pub users: UserRegistry,
    pub user_path: String,
}

impl ClassRegistry {
    pub(crate) fn machine() -> Self {
        Self {
            machine: RegKey::predef(HKEY_LOCAL_MACHINE),
            machine_path: MACHINE_CLASSES.into(),
            users: UserRegistry::machine(),
            user_path: USER_CLASSES.into(),
        }
    }

    pub(crate) fn target_hives() -> Self {
        Self {
            users: UserRegistry::target_hives(),
            ..Self::machine()
        }
    }

    fn open_machine(&self, view: ClassView, access: u32) -> io::Result<RegKey> {
        self.machine
            .open_subkey_with_flags(&self.machine_path, access | view.flag())
    }

    /// Gốc Classes để áp ở phạm vi `scope`.
    fn open_apply(
        &self,
        scope: ClassScope,
        view: ClassView,
        user: Option<&Sid>,
        access: u32,
    ) -> Result<RegKey, ModelError> {
        let what = |e: io::Error| {
            ModelError::Other(format!("không mở được gốc đăng ký lớp: {}", os_code(&e)))
        };
        match scope {
            ClassScope::Machine => self.open_machine(view, access).map_err(what),
            ClassScope::User => {
                let root = self.users.for_apply(user)?;
                root.open_subkey_with_flags(&self.user_path, access | view.flag())
                    .map_err(what)
            }
        }
    }

    /// Gốc Classes để hoàn tác: `user` = `JournalEntry::user` (hive của SID đích).
    fn open_undo(
        &self,
        scope: ClassScope,
        view: ClassView,
        user: Option<&Sid>,
        access: u32,
    ) -> Result<RegKey, String> {
        match scope {
            ClassScope::Machine => self.open_machine(view, access).map_err(|e| os_code(&e)),
            ClassScope::User => {
                let sid = user.ok_or_else(|| "thiếu SID user đích".to_string())?;
                let hive = self.users.hives.open(sid).map_err(|e| e.to_string())?;
                hive.open_subkey_with_flags(&self.user_path, access | view.flag())
                    .map_err(|e| os_code(&e))
            }
        }
    }
}

fn os_code(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(c) => format!("mã lỗi {c}"),
        None => e.kind().to_string(),
    }
}

/// Mở `path` (tương đối `base`) từng cấp, **không đi theo liên kết registry** (mỗi cấp
/// `REG_OPTION_OPEN_LINK`): cấp là liên kết thì mở chính khóa liên kết, cấp sau không có →
/// `NotFound`. Cấp cuối mở với `access`, các cấp giữa `KEY_READ`.
fn open_nolink(base: &RegKey, path: &str, access: u32, view: ClassView) -> io::Result<RegKey> {
    let comps: Vec<&str> = path.split('\\').collect();
    let mut cur: Option<RegKey> = None;
    for (i, c) in comps.iter().enumerate() {
        let acc = if i + 1 == comps.len() {
            access
        } else {
            KEY_READ
        };
        let parent = cur.as_ref().unwrap_or(base);
        cur = Some(parent.open_subkey_with_options_flags(
            c,
            REG_OPTION_OPEN_LINK,
            acc | view.flag(),
        )?);
    }
    cur.ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))
}

/// Xóa chính khóa của handle (mở với `DELETE`; khóa liên kết thì xóa liên kết). Khóa còn khóa con
/// → lỗi.
fn delete_opened_key(key: &RegKey) -> io::Result<()> {
    // SAFETY: the handle is a live registry key opened with DELETE access and owned by `key` for
    // the whole call; NtDeleteKey only marks that key for deletion and does not take ownership.
    unsafe { NtDeleteKey(HANDLE(key.raw_handle())) }
        .ok()
        .map_err(io::Error::other)
}

fn sz_of(v: &RawValue) -> Option<String> {
    (v.vtype == 1).then(|| v.as_string()).flatten()
}

/// Chuỗi của REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ (từng chuỗi).
fn strings_of(v: &RegValue) -> Vec<String> {
    let units: Vec<u16> = v
        .bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let s = String::from_utf16_lossy(&units);
    match v.vtype {
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => vec![s.trim_end_matches('\0').to_string()],
        RegType::REG_MULTI_SZ => s
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(s)
}

/// `"…",<số>` / `…,<số>` (biểu tượng, chuỗi tài nguyên) → phần đường dẫn.
fn split_index(s: &str) -> Option<(&str, i32)> {
    let (head, tail) = s.rsplit_once(',')?;
    Some((head, tail.trim().parse().ok()?))
}

/// Một chuỗi registry trỏ vào `install_dir` (ADR 0014 mục 2.4, qua `guard::points_into_*`): chỉ
/// xét chuỗi trông như đường dẫn (bỏ `@` của chuỗi tài nguyên). Dạng `đường dẫn,số` (biểu tượng,
/// chuỗi tài nguyên) và chuỗi là một đường dẫn trọn vẹn (kể cả có dấu cách, có hay không ngoặc)
/// xét như một đường dẫn; còn lại như một dòng lệnh. Không tách/chuẩn hóa được → coi như trỏ vào.
pub(crate) fn string_points_into(s: &str, install_dir: &str) -> bool {
    let t = s.trim().trim_start_matches('@');
    if !looks_like_path(t) {
        return false;
    }
    let single = match split_index(t) {
        Some((head, _)) => unquote(head.trim()),
        None => unquote(t),
    };
    if split_index(t).is_some() || normalize_path(single).is_some() {
        points_into_path(single, install_dir)
    } else {
        points_into_command(t, install_dir)
    }
}

/// Cây dưới `key` (không theo liên kết) có chuỗi trỏ vào `install_dir`. Vượt trần hay gặp khóa
/// liên kết (giá trị `REG_LINK`: không biết đích trỏ đi đâu) → `true`.
fn tree_points_into(
    key: &RegKey,
    install_dir: &str,
    view: ClassView,
    depth: usize,
    seen: &mut usize,
) -> io::Result<bool> {
    *seen += 1;
    if *seen > MAX_SCAN_KEYS || depth > MAX_SCAN_DEPTH {
        return Ok(true);
    }
    for v in key.enum_values() {
        let (_, v) = v?;
        if v.vtype == RegType::REG_LINK
            || strings_of(&v)
                .iter()
                .any(|s| string_points_into(s, install_dir))
        {
            return Ok(true);
        }
    }
    let names: Vec<String> = key.enum_keys().collect::<io::Result<_>>()?;
    for name in names {
        match key.open_subkey_with_options_flags(
            &name,
            REG_OPTION_OPEN_LINK,
            KEY_READ | view.flag(),
        ) {
            Ok(child) => {
                if tree_points_into(&child, install_dir, view, depth + 1, seen)? {
                    return Ok(true);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

/// Gốc `root` dưới `base`, mở từng cấp **không theo liên kết** (chỉ đọc); không có → `None`.
fn exists(base: &RegKey, root: &str, view: ClassView) -> io::Result<Option<RegKey>> {
    match open_nolink(base, root, KEY_READ, view) {
        Ok(k) => Ok(Some(k)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Gốc `root` (ví dụ `.txt`, `CLSID\{…}`) đã có trong Classes của máy này: planner dò "máy đích đã
/// có gốc cùng tên" (ADR 0014 mục 2.3, 7; PR C2). **Chỉ đọc** (`KEY_READ`), dò chỗ
/// [`ClassApplier::target_hives`] sẽ ghi. Mọi cấp mở **không theo liên kết** (`REG_OPTION_OPEN_LINK`);
/// gặp khóa liên kết ở bất kỳ cấp nào → `Ok(true)` (không biết đích, lệch về phía chặn).
/// - `Machine`: `HKLM\SOFTWARE\Classes` (theo `view`).
/// - `User`, hive đang nạp (`HKEY_USERS\<SID>` có): `Software\Classes` của hive đó. Nếu nó là liên kết
///   hệ thống (đúng value `SymbolicLinkValue` = `\REGISTRY\USER\<SID>_Classes`) thì dò trên
///   `HKEY_USERS\<SID>_Classes` **mở thẳng** (chỗ applier thật sự ghi qua liên kết), không đi theo liên
///   kết; liên kết khác → `Ok(true)`.
/// - `User`, hive chưa nạp: ProfileList không có khóa của SID → `Ok(false)` (chưa có hồ sơ, tạo lúc
///   áp); có hồ sơ → dò trên **bản chép** `UsrClass.dat` của hồ sơ ([`user_class_sources_from_snapshot`]
///   không bản chụp; `native` ở gốc hive, `wow64_32` dưới `Wow6432Node`). Class của user nằm ở
///   `UsrClass.dat`, không ở `NTUSER.DAT\Software\Classes`. Không nạp được bản chép (thiếu tệp, lỗi
///   1009 của `RegLoadAppKeyW`, R-P5-17) → `Err` (planner chặn chép, fail-closed).
///
/// Không có → `Ok(false)`; lỗi khác (mở `HKEY_USERS`, đọc ProfileList, không có `ProfileImagePath`)
/// → `Err`.
pub fn root_exists(
    scope: ClassScope,
    view: ClassView,
    root: &str,
    user: Option<&Sid>,
) -> io::Result<bool> {
    let invalid = |why: &str| io::Error::new(ErrorKind::InvalidInput, why.to_string());
    if root.split('\\').any(str::is_empty) {
        return Err(invalid("gốc rỗng"));
    }
    let found = |w: Walk| -> io::Result<bool> {
        Ok(match w {
            Walk::Missing => false,
            Walk::Link | Walk::Found(_) => true,
        })
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let sid = match scope {
        ClassScope::Machine => {
            return found(walk_nolink(
                &hklm,
                &format!(r"{MACHINE_CLASSES}\{root}"),
                view,
            )?);
        }
        ClassScope::User => user.ok_or_else(|| invalid("thiếu SID user đích"))?,
    };
    if !crate::profile::is_user_sid(&sid.0) {
        return Err(invalid("SID không phải của user"));
    }
    if let Some(found) = loaded_user_root_exists(&RegKey::predef(HKEY_USERS), sid, root, view)? {
        return Ok(found);
    }
    match crate::profile::profile_state(sid).map_err(io::Error::other)? {
        None => Ok(false),
        Some(crate::profile::ProfileEntry { path: None }) => {
            Err(invalid("ProfileList không ghi thư mục hồ sơ"))
        }
        Some(crate::profile::ProfileEntry { path: Some(dir) }) => {
            let user = tos_model::UserProfile {
                sid: sid.clone(),
                account: String::new(),
                profile_dir: dir,
                is_domain: false,
            };
            let classes =
                user_class_sources_from_snapshot(&user, None).map_err(io::Error::other)?;
            root_in_sources(classes.sources(), root, view)
        }
    }
}

/// Gốc `root` có trong gốc Classes của một hive nạp riêng (`user_class_sources`): nhánh `view`; hive không có
/// `Wow6432Node` → không có gốc 32 bit. Hive nạp riêng không có chuyển hướng WOW64 nên đi khóa như nhánh gốc.
fn root_in_sources(sources: &[ClassSource], root: &str, view: ClassView) -> io::Result<bool> {
    let Some(src) = sources.iter().find(|s| s.view == view) else {
        return Ok(false);
    };
    Ok(match walk_nolink(&src.key, root, ClassView::Native)? {
        Walk::Missing => false,
        Walk::Link | Walk::Found(_) => true,
    })
}

/// Nhánh user **đang đăng nhập** của [`root_exists`] dưới `hku` (thật: `HKEY_USERS`; test: khóa tạm).
/// `HKU\<SID>` không có (hive chưa nạp) → `Ok(None)`.
fn loaded_user_root_exists(
    hku: &RegKey,
    sid: &Sid,
    root: &str,
    view: ClassView,
) -> io::Result<Option<bool>> {
    let found = |w: Walk| match w {
        Walk::Missing => false,
        Walk::Link | Walk::Found(_) => true,
    };
    let hive = match walk_nolink(hku, &sid.0, view)? {
        Walk::Missing => return Ok(None),
        Walk::Link => return Ok(Some(true)),
        Walk::Found(hive) => hive,
    };
    let classes = match walk_nolink(&hive, USER_CLASSES, view)? {
        Walk::Missing => return Ok(Some(false)),
        Walk::Link => {
            let system = format!(r"\REGISTRY\USER\{}_Classes", sid.0);
            let key = open_link_key(&hive, USER_CLASSES, view)?;
            if !is_link_to(&key, &system)? {
                return Ok(Some(true));
            }
            match walk_nolink(hku, &format!("{}_Classes", sid.0), view)? {
                Walk::Found(k) => k,
                Walk::Link => return Ok(Some(true)),
                Walk::Missing => {
                    return Err(io::Error::new(
                        ErrorKind::NotFound,
                        "hive Classes của user đang đăng nhập chưa nạp",
                    ));
                }
            }
        }
        Walk::Found(k) => k,
    };
    Ok(Some(found(walk_nolink(&classes, root, view)?)))
}

/// Kết quả đi `path` từng cấp không theo liên kết.
enum Walk {
    /// Một cấp không có.
    Missing,
    /// Một cấp là khóa liên kết (có giá trị `REG_LINK`).
    Link,
    /// Đủ mọi cấp, không liên kết: khóa cuối (chỉ đọc).
    Found(RegKey),
}

/// Mở `path` dưới `base` từng cấp bằng `REG_OPTION_OPEN_LINK`, `KEY_READ`; dừng ở cấp đầu tiên không
/// có hay là liên kết. Lỗi khác → `Err`.
fn walk_nolink(base: &RegKey, path: &str, view: ClassView) -> io::Result<Walk> {
    let mut cur: Option<RegKey> = None;
    for c in path.split('\\') {
        let parent = cur.as_ref().unwrap_or(base);
        let k = match parent.open_subkey_with_options_flags(
            c,
            REG_OPTION_OPEN_LINK,
            KEY_READ | view.flag(),
        ) {
            Ok(k) => k,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Walk::Missing),
            Err(e) => return Err(e),
        };
        if has_link_value(&k)? {
            return Ok(Walk::Link);
        }
        cur = Some(k);
    }
    cur.map(Walk::Found)
        .ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))
}

/// Mở chính khóa cuối của `path` (kể cả khi là liên kết), chỉ đọc, không theo liên kết ở mọi cấp.
fn open_link_key(base: &RegKey, path: &str, view: ClassView) -> io::Result<RegKey> {
    open_nolink(base, path, KEY_READ, view)
}

/// Khóa có giá trị kiểu `REG_LINK` (khóa liên kết).
fn has_link_value(key: &RegKey) -> io::Result<bool> {
    for v in key.enum_values() {
        if v?.1.vtype == RegType::REG_LINK {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Value `SymbolicLinkValue` của `key` có kiểu `REG_LINK` và đích đúng `target` ([`link_bytes_are`]).
/// Không có value đó → `false`.
fn is_link_to(key: &RegKey, target: &str) -> io::Result<bool> {
    let v = match key.get_raw_value("SymbolicLinkValue") {
        Ok(v) => v,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(v.vtype == RegType::REG_LINK && link_bytes_are(&v.bytes, target))
}

/// Dữ liệu `REG_LINK` đúng bằng `target`: số byte chẵn, UTF-16 hợp lệ, tối đa **một** NUL kết thúc,
/// rồi so cả chuỗi, ASCII không phân biệt hoa thường (Object Manager so tên như vậy). Sai bất kỳ điều
/// nào → `false` (bên gọi coi là liên kết lạ → chặn).
fn link_bytes_are(bytes: &[u8], target: &str) -> bool {
    let (units, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return false;
    }
    let mut units: Vec<u16> = units.iter().map(|&c| u16::from_le_bytes(c)).collect();
    if units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16(&units).is_ok_and(|t| !t.contains('\0') && t.eq_ignore_ascii_case(target))
}

// ---------------------------------------------------------------------------------------------
// Áp
// ---------------------------------------------------------------------------------------------

/// Kiến trúc máy thật (`IsWow64Process2`); lỗi → theo kiến trúc của bản build.
pub fn host_machine() -> u16 {
    let mut process = IMAGE_FILE_MACHINE::default();
    let mut native = IMAGE_FILE_MACHINE::default();
    // SAFETY: both out-pointers are valid locals for the duration of the call; the pseudo handle
    // from GetCurrentProcess needs no closing.
    let r = unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, Some(&mut native)) };
    match r {
        Ok(()) if native.0 != 0 => native.0,
        _ if cfg!(target_arch = "aarch64") => IMAGE_FILE_MACHINE_ARM64,
        _ => IMAGE_FILE_MACHINE_AMD64,
    }
}

/// Kiến trúc PE `machine` dùng được ở chỗ `arch` (ADR 0014 mục 6): 32 bit cần x86; 64 bit cần
/// x64 (máy x64) hoặc ARM64/ARM64EC/x64 (máy ARM64).
pub fn arch_ok(arch: Arch, view: ClassView, machine: u16, host: u16) -> bool {
    let need32 = match arch {
        Arch::Any => return true,
        Arch::View => view == ClassView::Wow32,
        Arch::Bits32 => true,
        Arch::Bits64 => false,
    };
    if need32 {
        machine == IMAGE_FILE_MACHINE_I386
    } else if host == IMAGE_FILE_MACHINE_ARM64 {
        matches!(
            machine,
            IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_ARM64EC | IMAGE_FILE_MACHINE_AMD64
        )
    } else {
        machine == IMAGE_FILE_MACHINE_AMD64
    }
}

/// Phần của `ApplyContext` mà áp cần, cùng kiểm ACL và kiến trúc máy (tiêm được trong test).
pub(crate) struct ClassEnv<'a> {
    pub app_files: &'a BTreeSet<String>,
    pub run_id: &'a str,
    pub install_dir: &'a str,
    pub tree: &'a TreeCheck,
    pub host: u16,
}

/// Kết quả áp ([`ClassApplier`] đổi thành `ItemResult`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassApplyOutcome {
    pub status: ItemStatus,
    /// Tiếng Việt; chỉ có tên gốc/khóa, không có dữ liệu giá trị hay đối số.
    pub message: String,
}

fn outcome(status: ItemStatus, message: String) -> ClassApplyOutcome {
    ClassApplyOutcome { status, message }
}

/// Một khóa đã dựng: giá trị REG_SZ (tên, dữ liệu).
#[derive(Clone, PartialEq, Eq)]
struct BuiltKey {
    path: String,
    values: Vec<(String, String)>,
}

impl fmt::Debug for BuiltKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.values.iter().map(|(n, _)| n.as_str()).collect();
        write!(f, "BuiltKey({:?}, {names:?}, <ẩn>)", self.path)
    }
}

/// Điểm trong quá trình áp (móc test: "mất điện" hay bên khác chen vào).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Bản ghi sở hữu gốc đã ghi, chưa tạo gốc.
    OwnerRecorded,
    /// Gốc vừa tạo, chưa ghi dấu.
    RootCreated,
    /// Dấu đã ghi.
    MarkerWritten,
    /// Bản ghi khóa thứ n (theo `keys`) đã ghi, chưa tạo/ghi.
    KeyRecorded(usize),
    /// Khóa thứ n đã tạo, chưa ghi giá trị.
    KeyCreated(usize),
    /// Bản ghi `added_key` đã ghi, chưa tạo khóa `OpenWithProgids`.
    AddedKeyRecorded,
    /// Bản ghi `added` thứ n đã ghi, chưa ghi giá trị.
    AddedRecorded(usize),
}

#[derive(Default)]
pub(crate) struct Hooks<'a> {
    /// Dừng ngay sau bước này (như mất điện: không dọn gì).
    pub crash: Option<Step>,
    /// Chạy hàm này ngay sau bước đó (bên khác chen vào).
    pub at: Option<(Step, &'a dyn Fn())>,
}

impl Hooks<'_> {
    fn hit(&self, step: Step) -> bool {
        if let Some((s, f)) = &self.at
            && *s == step
        {
            f();
        }
        self.crash == Some(step)
    }
}

fn crashed() -> ClassApplyOutcome {
    outcome(ItemStatus::Failed, "dừng giữa chừng (test)".into())
}

fn role_failed(root: &str, e: RoleError) -> ModelError {
    ModelError::Other(format!(
        "Đăng ký {root}: một tệp được tham chiếu không dùng được ({e}), nên Transfer OS không \
         tạo đăng ký này."
    ))
}

fn manual(root: &str, why: &str) -> ClassApplyOutcome {
    outcome(
        ItemStatus::Manual,
        format!("Không tự tạo đăng ký {root}: {why}. Hãy đăng ký lại bằng trình cài của ứng dụng."),
    )
}

fn conflict(root: &str) -> ClassApplyOutcome {
    outcome(
        ItemStatus::Manual,
        format!(
            "Máy mới đã có đăng ký {root} cùng tên nhưng khác nội dung; Transfer OS không sửa \
             nó. Hãy kiểm tra ứng dụng sau khi chuyển."
        ),
    )
}

/// Giải và kiểm mọi giá trị `path` (mục 2.1, 2.2; vai trò theo bảng), kiến trúc PE (mục 6), rồi
/// mục 2.2a khi `scope = machine`. `Err` = `Failed`; `Ok(Err(o))` = `Skipped` (kiến trúc) hoặc
/// `Manual` (2.2a); `Ok(Ok(keys))` = các khóa đã dựng chuỗi.
fn prepare(
    p: &ClassPayload,
    plan: &[Vec<Ty>],
    ctx: &ApplyContext,
    env: &ClassEnv<'_>,
) -> Result<Result<Vec<BuiltKey>, ClassApplyOutcome>, ModelError> {
    let root = p.root.as_str();
    let dir = env.install_dir;
    let mut built = Vec::with_capacity(p.keys.len());
    let mut wrong_arch = false;
    let mut code_files: Vec<PathBuf> = Vec::new();
    let mut args_outside = false;
    for (key, tys) in p.keys.iter().zip(plan) {
        let mut values = Vec::with_capacity(key.values.len());
        for (nv, ty) in key.values.iter().zip(tys) {
            let data = match (&nv.value, ty) {
                (ClassValue::Text { value }, _) => value.clone(),
                (ClassValue::Path { path, .. }, Ty::Path(PathKind::Plain(role, arch))) => {
                    let real = ctx.resolve(path)?;
                    let ok = check_role(&real, *role, env.app_files, dir)
                        .map_err(|e| role_failed(root, e))?;
                    if let Some(pe) = ok.pe
                        && !arch_ok(*arch, p.view, pe.machine, env.host)
                    {
                        wrong_arch = true;
                    }
                    if *role == Role::Code {
                        code_files.push(real.clone());
                    }
                    real.to_string_lossy().into_owned()
                }
                (ClassValue::Path { path, args, .. }, Ty::Path(PathKind::Command)) => {
                    let exe = ctx.resolve(path)?;
                    check_role(&exe, Role::Code, env.app_files, dir)
                        .map_err(|e| role_failed(root, e))?;
                    let mut reals = Vec::new();
                    for a in args {
                        if let ArgToken::Path { path } = a {
                            let real = ctx.resolve(path)?;
                            check_role(&real, Role::ArgPath, env.app_files, dir)
                                .map_err(|e| role_failed(root, e))?;
                            reals.push(real);
                        }
                    }
                    let mut real = reals.iter();
                    let resolved: Vec<ResolvedArg<'_>> = args
                        .iter()
                        .filter_map(|a| match a {
                            ArgToken::Text { value } => Some(ResolvedArg::Text(value)),
                            ArgToken::Path { .. } => real.next().map(|r| ResolvedArg::Path(r)),
                        })
                        .collect();
                    args_outside |= elevated_args_ok(&resolved, dir).is_err();
                    let tokens: Vec<String> = resolved
                        .iter()
                        .map(|a| match a {
                            ResolvedArg::Text(t) => (*t).to_string(),
                            ResolvedArg::Path(r) => r.to_string_lossy().into_owned(),
                        })
                        .collect();
                    code_files.push(exe.clone());
                    build_command_line(&exe, &tokens)
                }
                (ClassValue::Path { path, index, .. }, Ty::Path(PathKind::Icon)) => {
                    let real = ctx.resolve(path)?;
                    check_role(&real, Role::Resource, env.app_files, dir)
                        .map_err(|e| role_failed(root, e))?;
                    match index {
                        Some(i) => format!("\"{}\",{i}", real.display()),
                        None => format!("\"{}\"", real.display()),
                    }
                }
                // `plan` đã bảo đảm kiểu khớp bảng.
                _ => return Err(bad(root, "kiểu giá trị")),
            };
            values.push((nv.name.clone(), data));
        }
        built.push(BuiltKey {
            path: key.path.clone(),
            values,
        });
    }
    if wrong_arch {
        return Ok(Err(outcome(
            ItemStatus::Skipped,
            format!(
                "Bỏ qua đăng ký {root}: tệp thư viện không đúng kiến trúc (32/64 bit) của nhánh \
                 đăng ký."
            ),
        )));
    }
    if p.scope == ClassScope::Machine {
        let in_program_files = [PathRoot::ProgramFiles, PathRoot::ProgramFilesX86]
            .iter()
            .filter_map(|r| ctx.roots.get(r))
            .any(|r| is_under(dir, &normalize_file_path(Path::new(r))));
        let why = if !in_program_files {
            Some("thư mục cài của ứng dụng không nằm trong Program Files".to_string())
        } else if let Some(f) = code_files.iter().find(|f| is_interpreter(f)) {
            let file = f.file_name().unwrap_or_default().to_string_lossy();
            Some(format!("đăng ký chạy qua chương trình trung gian {file}"))
        } else if args_outside {
            Some("dòng lệnh của đăng ký trỏ ra ngoài thư mục cài của ứng dụng".to_string())
        } else if !(env.tree)(Path::new(dir)).is_ok_and(|v| v.secure) {
            // Lỗi khi kiểm cũng tính là không đạt (ADR 0014 mục 2.2a).
            Some("quyền tệp chương trình cho phép người dùng thường sửa".to_string())
        } else {
            None
        };
        if let Some(why) = why {
            return Ok(Err(manual(root, &why)));
        }
    }
    Ok(Ok(built))
}

/// Gốc đã có ở phạm vi đang ghi hoặc phạm vi có hiệu lực hơn (`machine`: HKLM; `user`: HKCU rồi
/// HKLM): trả phạm vi tìm thấy và khóa (chỉ đọc).
fn find_existing(
    reg: &ClassRegistry,
    p: &ClassPayload,
    user: Option<&Sid>,
) -> Result<Option<(ClassScope, RegKey)>, ModelError> {
    let err = |e: io::Error| {
        ModelError::Other(format!(
            "Không kiểm tra được đăng ký {} trên máy mới: {}.",
            p.root,
            os_code(&e)
        ))
    };
    if p.scope == ClassScope::User {
        let base = reg.open_apply(ClassScope::User, p.view, user, KEY_READ)?;
        if let Some(k) = exists(&base, &p.root, p.view).map_err(err)? {
            return Ok(Some((ClassScope::User, k)));
        }
    }
    let base = reg.open_machine(p.view, KEY_READ).map_err(err)?;
    Ok(exists(&base, &p.root, p.view)
        .map_err(err)?
        .map(|k| (ClassScope::Machine, k)))
}

/// ProgID có trên máy đích ở phạm vi có hiệu lực (`machine`: HKLM; `user`: HKCU hoặc HKLM). Lỗi
/// khi đọc → coi như chưa có.
fn prog_id_exists(reg: &ClassRegistry, scope: ClassScope, user: Option<&Sid>, name: &str) -> bool {
    let found = |base: Result<RegKey, ModelError>| {
        base.ok()
            .and_then(|b| exists(&b, name, ClassView::Native).ok().flatten())
            .is_some()
    };
    (scope == ClassScope::User && found(reg.open_apply(scope, ClassView::Native, user, KEY_READ)))
        || found(
            reg.open_machine(ClassView::Native, KEY_READ)
                .map_err(|e| ModelError::Other(os_code(&e))),
        )
}

/// Gốc có sẵn **giống** bản đã dựng, hai chiều: mọi khóa/giá trị đã dựng có mặt với dữ liệu trùng
/// (REG_SZ), và gốc không có khóa hay giá trị nào ngoài bản đã dựng ([`only_built`]). Mở không
/// theo liên kết.
fn same_as(existing: &RegKey, built: &[BuiltKey], view: ClassView) -> io::Result<bool> {
    for k in built {
        let key = if k.path.is_empty() {
            None
        } else {
            match open_nolink(existing, &k.path, KEY_READ, view) {
                Ok(c) => Some(c),
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(e),
            }
        };
        let key = key.as_ref().unwrap_or(existing);
        for (name, data) in &k.values {
            if read_raw(key, name)?.as_ref().and_then(sz_of).as_deref() != Some(data.as_str()) {
                return Ok(false);
            }
        }
    }
    only_built(existing, "", built, view, 0, &mut 0)
}

/// Khóa `key` (đường dẫn `path` tính từ gốc) và cây dưới nó chỉ có khóa và giá trị của bản đã
/// dựng. Khóa trung gian không có trong bản dựng (cha của một khóa đã dựng) phải không có giá trị.
/// Vượt trần → `false` (không giống).
fn only_built(
    key: &RegKey,
    path: &str,
    built: &[BuiltKey],
    view: ClassView,
    depth: usize,
    seen: &mut usize,
) -> io::Result<bool> {
    *seen += 1;
    if *seen > MAX_SCAN_KEYS || depth > MAX_SCAN_DEPTH {
        return Ok(false);
    }
    let own = built.iter().find(|k| k.path.eq_ignore_ascii_case(path));
    if own.is_none() {
        let prefix = format!("{path}\\");
        let ancestor = path.is_empty()
            || built.iter().any(|k| {
                k.path.len() > prefix.len()
                    && k.path
                        .get(..prefix.len())
                        .is_some_and(|h| h.eq_ignore_ascii_case(&prefix))
            });
        if !ancestor {
            return Ok(false);
        }
    }
    for v in key.enum_values() {
        let (name, _) = v?;
        let known =
            own.is_some_and(|k| k.values.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)));
        if !known {
            return Ok(false);
        }
    }
    let names: Vec<String> = key.enum_keys().collect::<io::Result<_>>()?;
    for name in names {
        let child_path = if path.is_empty() {
            name.clone()
        } else {
            format!("{path}\\{name}")
        };
        match key.open_subkey_with_options_flags(
            &name,
            REG_OPTION_OPEN_LINK,
            KEY_READ | view.flag(),
        ) {
            Ok(child) => {
                if !only_built(&child, &child_path, built, view, depth + 1, seen)? {
                    return Ok(false);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

type Sink<'a> = dyn FnMut(ClassRecord) -> Result<(), ModelError> + 'a;

fn write_failed(root: &str, e: &io::Error) -> ModelError {
    ModelError::Other(format!(
        "Không ghi được đăng ký {root} trên máy mới: {}.",
        os_code(e)
    ))
}

/// Đuôi file đã có ở phạm vi đang ghi: chỉ thêm tên còn thiếu vào `OpenWithProgids` (ProgID phải
/// có trên máy đích), mỗi tên một bản ghi `added` trước khi ghi. Chưa có khóa `OpenWithProgids` →
/// bản ghi `added_key` trước khi tạo. Ngay trước khi ghi một tên, kiểm lại **trên chính handle
/// ghi**: tên đã có (bên khác vừa thêm) → bỏ tên đó. Không đổi mặc định, không ghi dấu.
fn add_open_with(
    reg: &ClassRegistry,
    p: &ClassPayload,
    user: Option<&Sid>,
    install_dir: &str,
    sink: &mut Sink<'_>,
    hooks: &Hooks<'_>,
) -> Result<ClassApplyOutcome, ModelError> {
    let root = p.root.as_str();
    let wanted: Vec<&str> = p
        .keys
        .iter()
        .filter(|k| k.path.eq_ignore_ascii_case("OpenWithProgids"))
        .flat_map(|k| k.values.iter().map(|v| v.name.as_str()))
        .collect();
    let base = reg.open_apply(p.scope, p.view, user, KEY_READ | KEY_WRITE)?;
    let ext = open_nolink(&base, root, KEY_READ | KEY_WRITE, p.view)
        .map_err(|e| write_failed(root, &e))?;
    let current = match open_nolink(&ext, "OpenWithProgids", KEY_READ | KEY_SET_VALUE, p.view) {
        Ok(k) => Some(k),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(write_failed(root, &e)),
    };
    let mut todo = Vec::new();
    for name in wanted {
        let present = match &current {
            Some(k) => read_raw(k, name)
                .map_err(|e| write_failed(root, &e))?
                .is_some(),
            None => false,
        };
        if !present && prog_id_exists(reg, p.scope, user, name) {
            todo.push(name.to_string());
        }
    }
    if todo.is_empty() {
        return Ok(outcome(
            ItemStatus::Skipped,
            format!("Máy mới đã có đuôi {root}; không có gì để thêm."),
        ));
    }
    let owp = match current {
        Some(k) => k,
        None => {
            sink(ClassRecord::AddedKey(ClassAddedKey {
                added_key: (p.scope, p.view, root.to_string()),
                install_dir: install_dir.to_string(),
            }))?;
            if hooks.hit(Step::AddedKeyRecorded) {
                return Ok(crashed());
            }
            // Bên khác vừa tạo khóa (`REG_OPENED_EXISTING_KEY`): dùng chính khóa đó; hoàn tác chỉ
            // xóa nó khi rỗng.
            ext.create_subkey_with_flags("OpenWithProgids", KEY_READ | KEY_WRITE | p.view.flag())
                .map_err(|e| write_failed(root, &e))?
                .0
        }
    };
    let mut written = 0usize;
    for (i, name) in todo.iter().enumerate() {
        sink(ClassRecord::Added(ClassAdded {
            added: (
                p.scope,
                p.view,
                root.to_string(),
                name.clone(),
                String::new(),
            ),
            install_dir: install_dir.to_string(),
        }))?;
        if hooks.hit(Step::AddedRecorded(i)) {
            return Ok(crashed());
        }
        // Kiểm lại trên chính handle ghi: bên khác vừa thêm tên này → không ghi đè.
        if read_raw(&owp, name)
            .map_err(|e| write_failed(root, &e))?
            .is_some()
        {
            tracing::warn!(root = %root, "open-with name appeared before write; kept");
            continue;
        }
        write_raw(&owp, name, &RawValue::sz("")).map_err(|e| write_failed(root, &e))?;
        written += 1;
    }
    if written == 0 {
        return Ok(outcome(
            ItemStatus::Skipped,
            format!("Máy mới đã có đuôi {root}; không có gì để thêm."),
        ));
    }
    Ok(outcome(
        ItemStatus::Done,
        format!("Đã thêm ứng dụng vào danh sách \"Mở bằng\" của đuôi {root} ({written} mục)."),
    ))
}

/// Áp một gốc Classes (ADR 0014 mục 6). Thứ tự:
/// 1. kiểm payload theo bảng ([`ClassPayload::plan`]);
/// 2. tra gốc đích (phạm vi đang ghi, rồi HKLM với `user`; mở không theo liên kết). Có gốc mà
///    cây của nó trỏ vào thư mục cài (đọc thật, [`tree_points_into`]) hoặc payload có `path` →
///    bản ghi bảo vệ **trước mọi nhánh trả sớm** (kể cả `Failed`/`Skipped`/`Manual` của bước 3);
/// 3. giải và kiểm giá trị `path` theo vai trò (mục 2.2), kiến trúc PE, mục 2.2a khi
///    `scope = machine` ([`prepare`]);
/// 4. gốc đã có: `file_ext` → [`add_open_with`] (chỉ khi có ở đúng phạm vi đang ghi; chỉ có ở
///    HKLM với `user` → `Skipped`, để không che đăng ký máy); có bản ghi bảo vệ → `Manual`; giống
///    hai chiều ([`same_as`]) → `Skipped`; khác → `Manual`;
/// 5. `file_ext` mới: bỏ giá trị mặc định khi ProgID đó chưa có trên máy đích;
/// 6. bản ghi sở hữu → `RegCreateKeyExW` gốc (`REG_OPENED_EXISTING_KEY` → bản ghi bảo vệ +
///    `Manual`) → dấu `TransferOSMarker` (giá trị đầu tiên) → mỗi khóa (cha trước con) một bản
///    ghi rồi tạo (`REG_OPENED_EXISTING_KEY` → `Failed`) và ghi giá trị.
///
/// `sink` lỗi → dừng trước bước tương ứng, `Failed`.
pub(crate) fn apply_class(
    reg: &ClassRegistry,
    p: &ClassPayload,
    user: Option<&Sid>,
    ctx: &ApplyContext,
    env: &ClassEnv<'_>,
    sink: &mut Sink<'_>,
    hooks: &Hooks<'_>,
) -> ClassApplyOutcome {
    match apply_inner(reg, p, user, ctx, env, sink, hooks) {
        Ok(o) => o,
        Err(e) => outcome(ItemStatus::Failed, e.to_string()),
    }
}

fn apply_inner(
    reg: &ClassRegistry,
    p: &ClassPayload,
    user: Option<&Sid>,
    ctx: &ApplyContext,
    env: &ClassEnv<'_>,
    sink: &mut Sink<'_>,
    hooks: &Hooks<'_>,
) -> Result<ClassApplyOutcome, ModelError> {
    let root = p.root.as_str();
    let plan = p.plan()?;
    let marker = marker_for(env.run_id)?;
    let guard = |scope: ClassScope| {
        ClassRecord::Guard(ClassGuard {
            guard: ClassGuardTarget {
                scope,
                view: p.view,
                root: root.to_string(),
            },
            install_dir: env.install_dir.to_string(),
        })
    };
    // Bản ghi bảo vệ quyết định trước mọi nhánh trả sớm của `prepare` (ADR 0014 mục 2.3): gốc có
    // sẵn mà cây thật của nó trỏ vào thư mục cài (lỗi khi đọc cũng tính là trỏ vào) hoặc payload
    // có `path`.
    let existing = find_existing(reg, p, user)?;
    let guarded = match &existing {
        Some((found, key)) => {
            let points = tree_points_into(key, env.install_dir, p.view, 0, &mut 0).unwrap_or(true);
            if points || p.has_path() {
                sink(guard(*found))?;
            }
            points || p.has_path()
        }
        None => false,
    };
    let mut built = match prepare(p, &plan, ctx, env)? {
        Ok(b) => b,
        Err(o) => return Ok(o),
    };
    if let Some((found, key)) = existing {
        if p.class == ClassKind::FileExt {
            return if found == p.scope {
                add_open_with(reg, p, user, env.install_dir, sink, hooks)
            } else {
                Ok(outcome(
                    ItemStatus::Skipped,
                    format!(
                        "Máy mới đã đăng ký đuôi {root} cho mọi người dùng; Transfer OS không \
                         thêm bản riêng để không che đăng ký đó."
                    ),
                ))
            };
        }
        if guarded {
            return Ok(conflict(root));
        }
        let same = same_as(&key, &built, p.view).map_err(|e| {
            ModelError::Other(format!(
                "Không đọc được đăng ký {root} có sẵn trên máy mới: {}.",
                os_code(&e)
            ))
        })?;
        return Ok(if same {
            outcome(
                ItemStatus::Skipped,
                format!("Máy mới đã có đăng ký {root}, giống trên máy cũ."),
            )
        } else {
            conflict(root)
        });
    }
    if p.class == ClassKind::FileExt
        && let Some(k) = built.iter_mut().find(|k| k.path.is_empty())
    {
        k.values
            .retain(|(name, data)| !name.is_empty() || prog_id_exists(reg, p.scope, user, data));
    }
    let base = reg.open_apply(p.scope, p.view, user, KEY_READ | KEY_WRITE)?;
    sink(ClassRecord::Owner(ClassOwnerUndo {
        scope: p.scope,
        view: p.view,
        owner_of: root.to_string(),
        marker: marker.clone(),
        install_dir: env.install_dir.to_string(),
    }))?;
    if hooks.hit(Step::OwnerRecorded) {
        return Ok(crashed());
    }
    let (root_key, disp) = base
        .create_subkey_with_flags(root, KEY_READ | KEY_WRITE | p.view.flag())
        .map_err(|e| write_failed(root, &e))?;
    if matches!(disp, RegDisposition::REG_OPENED_EXISTING_KEY) {
        sink(guard(p.scope))?;
        return Ok(conflict(root));
    }
    if hooks.hit(Step::RootCreated) {
        return Ok(crashed());
    }
    write_raw(&root_key, MARKER_VALUE, &RawValue::sz(&marker))
        .map_err(|e| write_failed(root, &e))?;
    if hooks.hit(Step::MarkerWritten) {
        return Ok(crashed());
    }
    for (i, k) in built.iter().enumerate() {
        sink(ClassRecord::Key(ClassKeyUndo {
            scope: p.scope,
            view: p.view,
            root: root.to_string(),
            marker: marker.clone(),
            key: k.path.clone(),
            values: k
                .values
                .iter()
                .map(|(name, data)| ClassUndoValue {
                    name: name.clone(),
                    data: data.clone(),
                })
                .collect(),
            install_dir: env.install_dir.to_string(),
        }))?;
        if hooks.hit(Step::KeyRecorded(i)) {
            return Ok(crashed());
        }
        let child;
        let key = if k.path.is_empty() {
            &root_key
        } else {
            let (c, disp) = root_key
                .create_subkey_with_flags(&k.path, KEY_READ | KEY_WRITE | p.view.flag())
                .map_err(|e| write_failed(root, &e))?;
            if matches!(disp, RegDisposition::REG_OPENED_EXISTING_KEY) {
                return Err(ModelError::Other(format!(
                    "Đăng ký {root}: khóa {} đã có sẵn khi Transfer OS tạo, nên dừng lại.",
                    k.path
                )));
            }
            child = c;
            &child
        };
        if hooks.hit(Step::KeyCreated(i)) {
            return Ok(crashed());
        }
        for (name, data) in &k.values {
            write_raw(key, name, &RawValue::sz(data)).map_err(|e| write_failed(root, &e))?;
        }
    }
    Ok(outcome(
        ItemStatus::Done,
        format!("Đã tạo đăng ký {root} trên máy mới."),
    ))
}

// ---------------------------------------------------------------------------------------------
// Hoàn tác
// ---------------------------------------------------------------------------------------------

fn blocked_not_owned(root: &str, install_dir: &str) -> ClassUndoError {
    ClassUndoError::Blocked {
        reason: format!(
            "Đăng ký {root} trỏ vào thư mục {install_dir} nhưng không chứng minh được là của \
             Transfer OS, nên Transfer OS giữ lại thư mục này. Hãy tự kiểm tra và xóa đăng ký đó \
             nếu không cần, rồi chạy lại hoàn tác."
        ),
        keep: PathBuf::from(install_dir),
    }
}

fn blocked_error(root: &str, install_dir: &str, what: &str) -> ClassUndoError {
    ClassUndoError::Blocked {
        reason: format!(
            "Không kiểm tra hay gỡ được đăng ký {root}: {what}; Transfer OS giữ lại thư mục \
             {install_dir}. Hãy kiểm tra rồi chạy lại hoàn tác."
        ),
        keep: PathBuf::from(install_dir),
    }
}

fn undo_io(root: &str, e: &io::Error) -> ClassUndoError {
    ClassUndoError::Invalid(ModelError::Other(format!(
        "không hoàn tác được đăng ký {root}: {}",
        os_code(e)
    )))
}

fn has_marker(key: &RegKey, marker: &str) -> io::Result<bool> {
    Ok(read_raw(key, MARKER_VALUE)?
        .as_ref()
        .and_then(sz_of)
        .as_deref()
        == Some(marker))
}

/// Gốc (mở không theo liên kết, quyền `access`); không còn → `Ok(None)`.
fn open_root_undo(
    reg: &ClassRegistry,
    scope: ClassScope,
    view: ClassView,
    user: Option<&Sid>,
    root: &str,
    access: u32,
) -> Result<Option<RegKey>, String> {
    let base = reg.open_undo(scope, view, user, KEY_READ)?;
    match open_nolink(&base, root, access, view) {
        Ok(k) => Ok(Some(k)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(os_code(&e)),
    }
}

/// Gốc không thuộc Transfer OS (hoặc còn thứ khác): còn trỏ vào thư mục cài → `Blocked`.
fn check_not_pointing(
    key: &RegKey,
    root: &str,
    view: ClassView,
    install_dir: &str,
) -> Result<(), ClassUndoError> {
    match tree_points_into(key, install_dir, view, 0, &mut 0) {
        Ok(false) => Ok(()),
        Ok(true) => Err(blocked_not_owned(root, install_dir)),
        Err(e) => Err(blocked_error(root, install_dir, &os_code(&e))),
    }
}

/// Hoàn tác một bản ghi (thứ tự ngược journal, lặp lại được). `user` = `JournalEntry::user`.
pub(crate) fn undo_class(
    reg: &ClassRegistry,
    rec: &ClassRecord,
    user: Option<&Sid>,
) -> Result<(), ClassUndoError> {
    rec.validate()?;
    match rec {
        ClassRecord::Owner(o) => {
            let root = o.owner_of.as_str();
            let dir = o.install_dir.as_str();
            let access = KEY_READ | DELETE;
            let key = match open_root_undo(reg, o.scope, o.view, user, root, access) {
                Ok(Some(k)) => k,
                Ok(None) => return Ok(()),
                Err(e) => return Err(blocked_error(root, dir, &e)),
            };
            let mine =
                has_marker(&key, &o.marker).map_err(|e| blocked_error(root, dir, &os_code(&e)))?;
            if !mine {
                tracing::warn!(root = %root, "class root without our marker kept");
                return check_not_pointing(&key, root, o.view, dir);
            }
            let info = key
                .query_info()
                .map_err(|e| blocked_error(root, dir, &os_code(&e)))?;
            if info.sub_keys == 0 && info.values == 1 {
                return delete_opened_key(&key).map_err(|e| blocked_error(root, dir, &os_code(&e)));
            }
            tracing::warn!(root = %root, "class root still has other content; kept");
            check_not_pointing(&key, root, o.view, dir)
        }
        ClassRecord::Key(k) => {
            let root = k.root.as_str();
            let rkey =
                match open_root_undo(reg, k.scope, k.view, user, root, KEY_READ | KEY_SET_VALUE) {
                    Ok(Some(r)) => r,
                    Ok(None) => return Ok(()),
                    Err(e) => {
                        return Err(ClassUndoError::Invalid(ModelError::Other(format!(
                            "không hoàn tác được đăng ký {root}: {e}"
                        ))));
                    }
                };
            if !has_marker(&rkey, &k.marker).map_err(|e| undo_io(root, &e))? {
                tracing::warn!(root = %root, "class root without our marker; key kept");
                return Ok(());
            }
            let child;
            let target = if k.key.is_empty() {
                &rkey
            } else {
                match open_nolink(&rkey, &k.key, KEY_READ | KEY_SET_VALUE | DELETE, k.view) {
                    Ok(c) => {
                        child = c;
                        &child
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(undo_io(root, &e)),
                }
            };
            for v in &k.values {
                let cur = read_raw(target, &v.name).map_err(|e| undo_io(root, &e))?;
                if cur.as_ref().and_then(sz_of).as_deref() == Some(v.data.as_str()) {
                    delete_value(target, &v.name).map_err(|e| undo_io(root, &e))?;
                }
            }
            if !k.key.is_empty() {
                let info = target.query_info().map_err(|e| undo_io(root, &e))?;
                if info.sub_keys == 0 && info.values == 0 {
                    delete_opened_key(target).map_err(|e| undo_io(root, &e))?;
                }
            }
            Ok(())
        }
        ClassRecord::Guard(g) => {
            let t = &g.guard;
            let dir = g.install_dir.as_str();
            match open_root_undo(reg, t.scope, t.view, user, &t.root, KEY_READ) {
                Ok(Some(k)) => check_not_pointing(&k, &t.root, t.view, dir),
                Ok(None) => Ok(()),
                Err(e) => Err(blocked_error(&t.root, dir, &e)),
            }
        }
        ClassRecord::Added(a) => {
            let (scope, view, root, name, data) = &a.added;
            let ext = match open_root_undo(reg, *scope, *view, user, root, KEY_READ) {
                Ok(Some(k)) => k,
                Ok(None) => return Ok(()),
                Err(e) => {
                    return Err(ClassUndoError::Invalid(ModelError::Other(format!(
                        "không hoàn tác được đuôi {root}: {e}"
                    ))));
                }
            };
            let owp = match open_nolink(&ext, "OpenWithProgids", KEY_READ | KEY_SET_VALUE, *view) {
                Ok(k) => k,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(undo_io(root, &e)),
            };
            let cur = read_raw(&owp, name).map_err(|e| undo_io(root, &e))?;
            if cur.as_ref().and_then(sz_of).as_deref() == Some(data.as_str()) {
                delete_value(&owp, name).map_err(|e| undo_io(root, &e))?;
            }
            Ok(())
        }
        ClassRecord::AddedKey(a) => {
            let (scope, view, root) = &a.added_key;
            let ext = match open_root_undo(reg, *scope, *view, user, root, KEY_READ) {
                Ok(Some(k)) => k,
                Ok(None) => return Ok(()),
                Err(e) => {
                    return Err(ClassUndoError::Invalid(ModelError::Other(format!(
                        "không hoàn tác được đuôi {root}: {e}"
                    ))));
                }
            };
            let owp = match open_nolink(&ext, "OpenWithProgids", KEY_READ | DELETE, *view) {
                Ok(k) => k,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(undo_io(root, &e)),
            };
            let info = owp.query_info().map_err(|e| undo_io(root, &e))?;
            if info.sub_keys == 0 && info.values == 0 {
                delete_opened_key(&owp).map_err(|e| undo_io(root, &e))?;
            } else {
                tracing::warn!(root = %root, "open-with key still has content; kept");
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Applier
// ---------------------------------------------------------------------------------------------

/// Applier `class_registration` (lõi đăng ký bằng [`ClassApplier::with_tree_check`], PR C; lõi sắp
/// `type_lib → clsid → prog_id → file_ext`).
///
/// - `scope = machine`: `owner = None`, ghi `HKLM\SOFTWARE\Classes`; `user`: `owner` có SID, ghi
///   `HKCU\Software\Classes` của phiên (hoặc hive của SID đích với [`ClassApplier::target_hives`]),
///   `JournalEntry::user` = SID đích.
/// - Pha `Activate`: không có (`Skipped`).
/// - `undo`: [`undo_class`] trên hive của `JournalEntry::user`; `Blocked` →
///   `ModelError::UndoBlocked { reason, keep: vec![keep] }`.
pub struct ClassApplier {
    reg: ClassRegistry,
    tree: Box<TreeCheck>,
    host: u16,
}

impl ClassApplier {
    /// Registry thật, mục user ghi HKCU của phiên đang chạy; kiểm ACL thật.
    pub fn new() -> Self {
        Self::with_parts(
            ClassRegistry::machine(),
            Box::new(program_tree_secure),
            host_machine(),
        )
    }

    /// Như [`ClassApplier::new`] (mục user ghi HKCU của phiên), kiểm ACL cây chương trình do lõi tiêm
    /// (bản cache theo app trong một lần áp, PR C).
    pub fn with_tree_check(tree: Box<TreeCheck>) -> Self {
        Self::with_parts(ClassRegistry::machine(), tree, host_machine())
    }

    /// Như [`ClassApplier::new`] nhưng mục user ghi hive của SID đích (tiến trình admin).
    pub fn target_hives() -> Self {
        Self::with_parts(
            ClassRegistry::target_hives(),
            Box::new(program_tree_secure),
            host_machine(),
        )
    }

    pub(crate) fn with_parts(reg: ClassRegistry, tree: Box<TreeCheck>, host: u16) -> Self {
        Self { reg, tree, host }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::ClassRegistration)?;
        let p: ClassPayload = decode(&s.payload, "đăng ký lớp của gói")?;
        if p.root != s.name {
            return Err(ModelError::Other(format!(
                "Đăng ký {}: tên trong gói không khớp dữ liệu, nên Transfer OS không tạo đăng ký \
                 này.",
                s.name
            )));
        }
        if (p.scope == ClassScope::User) != item.owner.is_some() {
            return Err(ModelError::Other(format!(
                "Đăng ký {}: phạm vi máy/người dùng không khớp mục trong gói.",
                s.name
            )));
        }
        if ctx.phase == ApplyPhase::Activate {
            return Ok((
                ItemStatus::Skipped,
                format!("Đăng ký {} không có bước bật.", s.name),
            ));
        }
        let install_dir = ctx.install_dir.as_deref().ok_or_else(|| {
            ModelError::Other(format!(
                "Đăng ký {}: chưa biết thư mục cài của ứng dụng trên máy mới, nên Transfer OS \
                 không tạo đăng ký này.",
                s.name
            ))
        })?;
        let user = target_user(item, ctx);
        let env = ClassEnv {
            app_files: &ctx.app_files,
            run_id: &ctx.run_id,
            install_dir,
            tree: self.tree.as_ref(),
            host: self.host,
        };
        let o = apply_class(
            &self.reg,
            &p,
            user.as_ref(),
            ctx,
            &env,
            &mut |r| {
                journal.record(JournalEntry {
                    owner: NAME.into(),
                    user: user.clone(),
                    action: JournalAction::Setting {
                        kind: SettingKind::ClassRegistration,
                        name: s.name.clone(),
                        undo: encode(&r)?,
                    },
                })
            },
            &Hooks::default(),
        );
        Ok((o.status, o.message))
    }
}

impl Default for ClassApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl Applier for ClassApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::ClassRegistration)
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
            status = ?r.status,
            "class registration item applied"
        );
        r
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::ClassRegistration)?;
        let rec: ClassRecord = decode(undo, "hoàn tác đăng ký lớp")?;
        undo_class(&self.reg, &rec, entry.user.as_ref()).map_err(|e| match e {
            ClassUndoError::Blocked { reason, keep } => ModelError::UndoBlocked {
                reason,
                keep: vec![keep],
            },
            ClassUndoError::Invalid(e) => e,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Thu (P5-1)
// ---------------------------------------------------------------------------------------------

/// Một gốc Classes của máy nguồn, mở `KEY_READ` bởi bên gọi.
pub struct ClassSource {
    pub scope: ClassScope,
    /// `wow64_32`: chỉ thu `CLSID\…` (loại khác dùng chung giữa hai nhánh).
    pub view: ClassView,
    /// SID nguồn với `scope = user`.
    pub owner: Option<Sid>,
    pub key: RegKey,
}

/// `HKLM\SOFTWARE\Classes` của máy đang chạy (máy nguồn chỉ đọc), hai nhánh (`KEY_WOW64_64KEY`,
/// `KEY_WOW64_32KEY`). Mở từng cấp không theo liên kết; một cấp là liên kết → `Err`.
pub fn machine_class_sources() -> crate::Result<Vec<ClassSource>> {
    [ClassView::Native, ClassView::Wow32]
        .into_iter()
        .map(|view| {
            let key = open_source_nolink(
                &RegKey::predef(HKEY_LOCAL_MACHINE),
                MACHINE_CLASSES,
                view,
                "HKLM Classes",
            )?;
            Ok(ClassSource {
                scope: ClassScope::Machine,
                view,
                owner: None,
                key,
            })
        })
        .collect()
}

/// Mở nguồn `path` dưới `base` từng cấp không theo liên kết (`walk_nolink`): thiếu, là liên kết hay lỗi → `Err`
/// (câu cố định với `what`, không đường dẫn).
fn open_source_nolink(
    base: &RegKey,
    path: &str,
    view: ClassView,
    what: &str,
) -> crate::Result<RegKey> {
    match walk_nolink(base, path, view) {
        Ok(Walk::Found(k)) => Ok(k),
        Ok(Walk::Link) => Err(crate::WinError::Invalid(format!(
            "{what} là liên kết registry, không đọc"
        ))),
        Ok(Walk::Missing) => Err(crate::WinError::Invalid(format!("không có {what}"))),
        Err(source) => Err(crate::WinError::Io {
            what: format!("mở {what}"),
            source,
        }),
    }
}

/// Gốc Classes của user từ bản chụp: `classes_root` là gốc hive `UsrClass.dat` (nạp chỉ đọc bởi
/// bên gọi). Nhánh 32 bit của hive nạp riêng là khóa `Wow6432Node` (không có chuyển hướng WOW64),
/// mở không theo liên kết: không có → chỉ nhánh gốc; là liên kết hay mở lỗi → `Err` (bên gọi coi đăng ký lớp của
/// user là không đọc được: hạ app cài theo user, ghi chú "thiếu đăng ký lớp").
pub fn user_class_sources(owner: Sid, classes_root: RegKey) -> crate::Result<Vec<ClassSource>> {
    let wow = match walk_nolink(&classes_root, "Wow6432Node", ClassView::Native) {
        Ok(Walk::Found(k)) => Some(k),
        Ok(Walk::Missing) => None,
        Ok(Walk::Link) => {
            return Err(crate::WinError::Invalid(
                "nhánh Wow6432Node của lớp user là liên kết registry, không đọc".into(),
            ));
        }
        Err(source) => {
            return Err(crate::WinError::Io {
                what: "mở nhánh Wow6432Node của lớp user".into(),
                source,
            });
        }
    }
    .map(|key| ClassSource {
        scope: ClassScope::User,
        view: ClassView::Wow32,
        owner: Some(owner.clone()),
        key,
    });
    let native = ClassSource {
        scope: ClassScope::User,
        view: ClassView::Native,
        owner: Some(owner),
        key: classes_root,
    };
    Ok(std::iter::once(native).chain(wow).collect())
}

/// Vị trí hive lớp của user (`UsrClass.dat`), tính từ thư mục hồ sơ.
pub const USR_CLASS_DAT: &str = r"AppData\Local\Microsoft\Windows\UsrClass.dat";

/// Đăng ký lớp của một user nguồn (`UsrClass.dat`) mở **chỉ đọc** cho [`collect_classes`] (P5-1b), giữ hive nạp tới khi
/// drop. Drop: đóng mọi khóa (gỡ hive riêng của tiến trình) rồi xóa bản chép.
pub struct UserClasses {
    // Thứ tự trường = thứ tự drop: đóng khóa (gỡ hive) trước, rồi mới xóa thư mục tạm.
    sources: Vec<ClassSource>,
    _temp: Option<crate::hive_copy::HiveCopy>,
}

impl UserClasses {
    /// Gốc Classes của user (nhánh gốc và `Wow6432Node` nếu có), `scope = user`, chủ là SID của user.
    pub fn sources(&self) -> &[ClassSource] {
        &self.sources
    }
}

/// Mở đăng ký lớp của `user`, chỉ đọc:
/// - user đang đăng nhập (`HKEY_USERS\<SID>_Classes` đã nạp): đọc thẳng khóa đó, **kể cả khi có `snapshot`** (ngoại lệ
///   đọc sống, như danh sách `HKCU\Software`: hive đang nạp bị khóa, bản chép từ bản chụp thường bị `RegLoadAppKeyW`
///   từ chối, xem dưới);
/// - không thì, có `snapshot`: chép `UsrClass.dat` (kèm `.LOG1`/`.LOG2`) **từ bản chụp** ra thư mục tạm riêng
///   (`HiveCopy`, ADR 0018 mục 4, như `NTUSER.DAT` của `profile::UserHive`) rồi nạp bản chép bằng `RegLoadAppKeyW`;
///   thư mục cha hay tệp là liên kết → `Err` ([`check_snapshot_hive`]);
/// - không có bản chụp (test): bản chép của file thật.
///
/// User không đăng nhập: `RegLoadAppKeyW` có thể từ chối hive của tài khoản đã từng đăng nhập (lỗi 1009, hive có nhiều
/// security descriptor) → `Err`, bên gọi hạ app cài theo user đó (fail-closed); chờ việc sửa đường nạp hive chung (làn W).
///
/// Không ghi gì vào máy nguồn. Đọc file của user khác cần admin (`SeBackupPrivilege`). Lỗi không kèm đường dẫn bản chép.
pub fn user_class_sources_from_snapshot(
    user: &tos_model::UserProfile,
    snapshot: Option<&crate::vss::Snapshot>,
) -> crate::Result<UserClasses> {
    if !crate::profile::is_user_sid(&user.sid.0) {
        return Err(crate::WinError::Invalid("SID không phải của user".into()));
    }
    // Hive lớp đã nạp (user đang đăng nhập): mở không theo liên kết; là liên kết → `Err` (hạ app user).
    match walk_nolink(
        &RegKey::predef(winreg::enums::HKEY_USERS),
        &format!("{}_Classes", user.sid.0),
        ClassView::Native,
    ) {
        Ok(Walk::Found(root)) => {
            return Ok(UserClasses {
                sources: user_class_sources(user.sid.clone(), root)?,
                _temp: None,
            });
        }
        Ok(Walk::Link) => {
            return Err(crate::WinError::Invalid(
                "hive lớp của user là liên kết registry, không đọc".into(),
            ));
        }
        // Chưa nạp (hay không mở được): đọc bản chép như user không đăng nhập.
        Ok(Walk::Missing) | Err(_) => {}
    }
    let file = Path::new(&user.profile_dir).join(USR_CLASS_DAT);
    let at = match snapshot {
        Some(s) => {
            let at = s.map(&file)?;
            check_snapshot_hive(&at)?;
            at
        }
        None => file,
    };
    let temp = crate::hive_copy::HiveCopy::of(&at)?;
    let root =
        RegKey::load_app_key_with_flags(temp.hive_path(), KEY_READ, 0).map_err(|source| {
            crate::WinError::Io {
                what: "nạp hive lớp của user".into(),
                source,
            }
        })?;
    Ok(UserClasses {
        sources: user_class_sources(user.sid.clone(), root)?,
        _temp: Some(temp),
    })
}

/// `Snapshot::map` chỉ đổi tiền tố còn `HiveCopy::of` mở theo liên kết: thư mục cha (cả chuỗi cha, như gốc của `walk`)
/// hay tệp hive (`UsrClass.dat`, và `.LOG1`/`.LOG2` nếu có) là liên kết hay đám mây thì có thể đọc ra ổ sống → `Err`
/// trước khi chép. Thuộc tính đọc bằng `symlink_metadata` (không đi theo liên kết).
fn check_snapshot_hive(at: &Path) -> crate::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let parent = at
        .parent()
        .ok_or_else(|| crate::WinError::Invalid("hive lớp của user không có thư mục cha".into()))?;
    crate::walk::check_walk_root(parent)?;
    let log = |ext: &str| {
        let mut p = at.as_os_str().to_owned();
        p.push(ext);
        PathBuf::from(p)
    };
    for (p, required) in [
        (at.to_path_buf(), true),
        (log(".LOG1"), false),
        (log(".LOG2"), false),
    ] {
        match std::fs::symlink_metadata(&p) {
            Ok(m) if crate::walk::is_link_or_cloud(m.file_attributes()) => {
                return Err(crate::WinError::Invalid(
                    "hive lớp của user là liên kết hoặc tệp đám mây, không đọc".into(),
                ));
            }
            Ok(_) => {}
            Err(e) if !required && e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(crate::WinError::Invalid(format!(
                    "không mở được hive lớp của user ({:?})",
                    e.kind()
                )));
            }
        }
    }
    Ok(())
}

/// Lý do không thu một gốc (đếm, không kèm nội dung).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClassSkip {
    /// Lỗi khi đọc.
    Unreadable,
    /// Khóa, tên hay kiểu ngoài bảng cho phép.
    OutOfTable,
    /// Có `REG_EXPAND_SZ`.
    ExpandSz,
    /// Đường dẫn không đổi được sang `LogicalPath` (ổ khác, mạng, `%…%`).
    Unconvertible,
    /// Đường dẫn ngoài thư mục cài của app (hoặc ở hai thư mục cài khác nhau).
    OutsideInstall,
    /// Không thuộc app nào.
    NotApp,
    /// Quá trần duyệt.
    WalkLimit,
    /// Gốc hay khóa con là khóa liên kết registry: không đi theo (có thể trỏ sang hive của user khác).
    Link,
}

/// Một mục thu được.
#[derive(Clone, Debug)]
pub struct ClassFound {
    pub owner: Option<Sid>,
    pub item: SettingItem,
    pub install_dir: PathBuf,
}

#[derive(Clone, Debug, Default)]
pub struct ClassCollection {
    pub items: Vec<ClassFound>,
    /// Tên mục vượt `MAX_SETTING_PAYLOAD` (mục 2.6).
    pub too_large: Vec<String>,
    pub skipped: BTreeMap<ClassSkip, u32>,
}

impl ClassCollection {
    fn skip(&mut self, why: ClassSkip) {
        *self.skipped.entry(why).or_default() += 1;
    }
}

/// Một gốc đọc từ nguồn, đã đổi sang payload (chưa lọc).
#[derive(Clone, Debug)]
struct Converted {
    payload: ClassPayload,
    /// Thư mục cài chứa mọi giá trị `path` (nếu có).
    dir: Option<PathBuf>,
    /// Gốc khác được tham chiếu (`CLSID\{…}`, `TypeLib\{…}`, ProgID).
    refs: Vec<String>,
}

fn read_key_values(key: &RegKey) -> io::Result<Vec<(String, RegValue<'static>)>> {
    key.enum_values().collect()
}

/// Đọc cây dưới gốc (≤ [`MAX_ROOT_KEYS`] khóa, sâu ≤ [`MAX_ROOT_DEPTH`]); thứ tự cha trước con.
/// Khóa con mở không theo liên kết; có khóa con là liên kết → bỏ cả gốc (`Link`).
fn read_tree(
    key: &RegKey,
    view: ClassView,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, Vec<(String, RegValue<'static>)>)>,
) -> Result<(), ClassSkip> {
    if out.len() >= MAX_ROOT_KEYS || depth > MAX_ROOT_DEPTH {
        return Err(ClassSkip::WalkLimit);
    }
    out.push((
        prefix.to_string(),
        read_key_values(key).map_err(|_| ClassSkip::Unreadable)?,
    ));
    let names: Vec<String> = key
        .enum_keys()
        .collect::<io::Result<_>>()
        .map_err(|_| ClassSkip::Unreadable)?;
    for name in names {
        let child = match walk_nolink(key, &name, view) {
            Ok(Walk::Found(k)) => k,
            Ok(Walk::Link) => return Err(ClassSkip::Link),
            _ => return Err(ClassSkip::Unreadable),
        };
        let path = if prefix.is_empty() {
            name
        } else {
            format!(r"{prefix}\{name}")
        };
        read_tree(&child, view, &path, depth + 1, out)?;
    }
    Ok(())
}

fn owning_dir<'a>(path: &str, install_dirs: &'a [PathBuf]) -> Option<&'a PathBuf> {
    install_dirs
        .iter()
        .filter(|d| {
            let d = d.to_string_lossy();
            // Bậc chặt cho cả "dưới" lẫn "bằng" (trước đây "bằng" chỉ so ASCII; P6-3).
            is_under(path, &d) || eq_name(path.trim_end_matches('\\'), d.trim_end_matches('\\'))
        })
        .max_by_key(|d| d.components().count())
}

/// Đổi giá trị chuỗi nguồn ở chỗ `path` của bảng sang `ClassValue::Path`; trả kèm đường dẫn thật
/// (để xác định thư mục cài). Đường dẫn chính không nằm trong thư mục cài nào → `OutsideInstall`
/// (xét trước khi đổi: đường dẫn hệ thống không có gốc logic nhưng lý do đúng là "không phải của
/// app"); đổi không được → `Unconvertible`.
fn convert_path(
    raw: &str,
    kind: PathKind,
    install_dirs: &[PathBuf],
    source_roots: &[(PathRoot, PathBuf)],
) -> Result<(ClassValue, String), ClassSkip> {
    let conv = |p: &str| {
        owning_dir(p, install_dirs).ok_or(ClassSkip::OutsideInstall)?;
        to_logical(p, source_roots).ok_or(ClassSkip::Unconvertible)
    };
    match kind {
        PathKind::Plain(..) => {
            let p = unquote(raw.trim());
            Ok((
                ClassValue::Path {
                    path: conv(p)?,
                    args: vec![],
                    index: None,
                },
                p.to_string(),
            ))
        }
        PathKind::Command => {
            let parts = split_command_line(raw.trim()).ok_or(ClassSkip::Unconvertible)?;
            let (exe, rest) = parts.split_first().ok_or(ClassSkip::Unconvertible)?;
            let path = conv(exe)?;
            let args = arg_tokens(&super::guard::join_args(rest), source_roots)
                .ok_or(ClassSkip::Unconvertible)?;
            Ok((
                ClassValue::Path {
                    path,
                    args,
                    index: None,
                },
                exe.clone(),
            ))
        }
        PathKind::Icon => {
            let t = raw.trim();
            let (p, index) = match split_index(t) {
                Some((head, i)) => (unquote(head.trim()), Some(i)),
                None => (unquote(t), None),
            };
            Ok((
                ClassValue::Path {
                    path: conv(p)?,
                    args: vec![],
                    index,
                },
                p.to_string(),
            ))
        }
    }
}

/// Gốc đọc từ nguồn → payload theo bảng. Khóa/tên/kiểu ngoài bảng, REG_EXPAND_SZ, đường dẫn
/// không đổi được → không thu cả gốc.
fn convert_root(
    src: &ClassSource,
    class: ClassKind,
    root: &str,
    tree: Vec<(String, Vec<(String, RegValue<'static>)>)>,
    install_dirs: &[PathBuf],
    source_roots: &[(PathRoot, PathBuf)],
) -> Result<Converted, ClassSkip> {
    let mut keys = Vec::new();
    let mut dir: Option<PathBuf> = None;
    let mut refs = Vec::new();
    for (path, values) in tree {
        // Gốc không giá trị mà bảng không có dòng cho gốc (`type_lib`): applier tự tạo gốc.
        if path.is_empty() && values.is_empty() && key_rule(class, "").is_none() {
            continue;
        }
        let rule = key_rule(class, &path).ok_or(ClassSkip::OutOfTable)?;
        let mut out = Vec::new();
        for (name, val) in values {
            let vr = rule
                .values
                .iter()
                .find(|r| name_matches(r.name, &name))
                .ok_or(ClassSkip::OutOfTable)?;
            if val.vtype == RegType::REG_EXPAND_SZ {
                return Err(ClassSkip::ExpandSz);
            }
            // `OpenWithProgids`: REG_NONE rỗng hay REG_SZ rỗng đều là "text rỗng".
            let text = match val.vtype {
                RegType::REG_SZ => strings_of(&val).pop().unwrap_or_default(),
                RegType::REG_NONE if val.bytes.is_empty() && vr.ty == Ty::Text(TextRule::Empty) => {
                    String::new()
                }
                _ => return Err(ClassSkip::OutOfTable),
            };
            let value = match vr.ty {
                Ty::Text(t) => {
                    if !text_ok(t, &text) {
                        return Err(if looks_like_path(&text) {
                            ClassSkip::Unconvertible
                        } else {
                            ClassSkip::OutOfTable
                        });
                    }
                    match t {
                        TextRule::ProgId => refs.push(text.clone()),
                        TextRule::Guid if path.eq_ignore_ascii_case("TypeLib") => {
                            refs.push(format!(r"TypeLib\{text}"));
                        }
                        TextRule::Guid => refs.push(format!(r"CLSID\{text}")),
                        _ => {}
                    }
                    ClassValue::Text { value: text }
                }
                Ty::Path(kind) => {
                    let (v, real) = convert_path(&text, kind, install_dirs, source_roots)?;
                    let d = owning_dir(&real, install_dirs).ok_or(ClassSkip::OutsideInstall)?;
                    match &dir {
                        Some(prev) if prev != d => return Err(ClassSkip::OutsideInstall),
                        _ => dir = Some(d.clone()),
                    }
                    v
                }
            };
            if vr.name == NameRule::ProgIdName {
                refs.push(name.clone());
            }
            out.push(ClassNamedValue { name, value });
        }
        keys.push(ClassKey { path, values: out });
    }
    let payload = ClassPayload {
        scope: src.scope,
        view: src.view,
        class,
        root: root.to_string(),
        keys,
    };
    payload.validate().map_err(|_| ClassSkip::OutOfTable)?;
    Ok(Converted { payload, dir, refs })
}

/// Các gốc ứng viên của một nguồn: `(loại, tên gốc)`.
fn candidates(src: &ClassSource) -> Result<Vec<(ClassKind, String)>, ClassSkip> {
    let mut out = Vec::new();
    let sub = |parent: &str, class: ClassKind, out: &mut Vec<(ClassKind, String)>| match walk_nolink(
        &src.key, parent, src.view,
    ) {
        Ok(Walk::Found(k)) => {
            for name in k.enum_keys() {
                let name = name.map_err(|_| ClassSkip::Unreadable)?;
                if is_guid(&name) {
                    out.push((class, format!(r"{parent}\{name}")));
                }
            }
            Ok(())
        }
        Ok(Walk::Missing) => Ok(()),
        // Cả nhánh `CLSID`/`TypeLib` là liên kết: bỏ cả nguồn (không đi theo).
        Ok(Walk::Link) => Err(ClassSkip::Link),
        Err(_) => Err(ClassSkip::Unreadable),
    };
    sub("CLSID", ClassKind::Clsid, &mut out)?;
    if src.view == ClassView::Native {
        sub("TypeLib", ClassKind::TypeLib, &mut out)?;
        for name in src.key.enum_keys() {
            let name = name.map_err(|_| ClassSkip::Unreadable)?;
            if is_file_ext(&name) {
                out.push((ClassKind::FileExt, name));
            } else if root_ok(ClassKind::ProgId, &name) {
                out.push((ClassKind::ProgId, name));
            }
            if out.len() > MAX_CANDIDATES {
                return Err(ClassSkip::WalkLimit);
            }
        }
    }
    Ok(out)
}

/// `file_ext` thu được chỉ giữ phần của app: mặc định khi là ProgID của app, `OpenWithProgids`
/// chỉ tên là ProgID của app; `Content Type`, `PerceivedType` giữ. Không còn gì của app → `None`.
fn filter_ext(mut p: ClassPayload, ours: &BTreeSet<String>) -> Option<ClassPayload> {
    let mine = |n: &str| ours.contains(&n.to_lowercase());
    let mut any = false;
    for k in &mut p.keys {
        if k.path.is_empty() {
            k.values.retain(|v| match &v.value {
                ClassValue::Text { value } if v.name.is_empty() => {
                    let keep = mine(value);
                    any |= keep;
                    keep
                }
                _ => true,
            });
        } else {
            k.values.retain(|v| mine(&v.name));
            any |= !k.values.is_empty();
        }
    }
    p.keys.retain(|k| k.path.is_empty() || !k.values.is_empty());
    any.then_some(p)
}

/// Thu đăng ký lớp của các app (ADR 0014 mục 6, 8): gốc có giá trị `path` trỏ vào một
/// `install_dirs` (đường dẫn máy nguồn), hoặc được/tham chiếu tới một gốc như thế (CLSID ↔
/// ProgID ↔ TypeLib, đuôi file → ProgID), lan tới khi đứng yên. Đường dẫn đổi sang `LogicalPath`
/// theo `source_roots`. Chỉ đọc (`KEY_READ` do bên gọi mở). Không thu `UserChoice` (ngoài bảng).
pub fn collect_classes(
    sources: &[ClassSource],
    install_dirs: &[PathBuf],
    source_roots: &[(PathRoot, PathBuf)],
) -> crate::Result<ClassCollection> {
    let mut out = ClassCollection::default();
    if install_dirs.is_empty() {
        return Ok(out);
    }
    for src in sources {
        let cands = match candidates(src) {
            Ok(c) => c,
            Err(why) => {
                out.skip(why);
                continue;
            }
        };
        // (loại, tên gốc chữ thường) → đã đổi.
        let mut conv: BTreeMap<String, Converted> = BTreeMap::new();
        for (class, root) in cands {
            // Không theo liên kết registry (gốc của user có thể trỏ sang hive của user khác): bỏ gốc.
            let key = match walk_nolink(&src.key, &root, src.view) {
                Ok(Walk::Found(k)) => k,
                Ok(Walk::Link) => {
                    out.skip(ClassSkip::Link);
                    continue;
                }
                _ => {
                    out.skip(ClassSkip::Unreadable);
                    continue;
                }
            };
            let mut tree = Vec::new();
            let r = read_tree(&key, src.view, "", 0, &mut tree)
                .and_then(|()| convert_root(src, class, &root, tree, install_dirs, source_roots));
            match r {
                Ok(c) => {
                    conv.insert(root.to_lowercase(), c);
                }
                Err(why) => out.skip(why),
            }
        }
        // Lan: gốc có thư mục cài truyền cho gốc nó tham chiếu và gốc tham chiếu tới nó.
        let mut owned: BTreeMap<String, PathBuf> = conv
            .iter()
            .filter_map(|(k, c)| c.dir.clone().map(|d| (k.clone(), d)))
            .collect();
        loop {
            let mut added = false;
            for (k, c) in &conv {
                let refs: Vec<String> = c.refs.iter().map(|r| r.to_lowercase()).collect();
                if let Some(d) = owned.get(k).cloned() {
                    for r in &refs {
                        if conv.contains_key(r) && !owned.contains_key(r) {
                            owned.insert(r.clone(), d.clone());
                            added = true;
                        }
                    }
                } else if c.payload.class != ClassKind::FileExt
                    && let Some(d) = refs.iter().find_map(|r| owned.get(r)).cloned()
                {
                    owned.insert(k.clone(), d);
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        let ours: BTreeSet<String> = owned
            .keys()
            .filter(|k| {
                conv.get(*k)
                    .is_some_and(|c| c.payload.class == ClassKind::ProgId)
            })
            .cloned()
            .collect();
        for (k, c) in conv {
            let (payload, dir) = if c.payload.class == ClassKind::FileExt {
                let dir = c
                    .refs
                    .iter()
                    .find_map(|r| {
                        owned
                            .get(&r.to_lowercase())
                            .filter(|_| ours.contains(&r.to_lowercase()))
                    })
                    .cloned();
                match (filter_ext(c.payload, &ours), dir) {
                    (Some(p), Some(d)) => (p, d),
                    _ => {
                        out.skip(ClassSkip::NotApp);
                        continue;
                    }
                }
            } else {
                match owned.get(&k) {
                    Some(d) => (c.payload, d.clone()),
                    None => {
                        out.skip(ClassSkip::NotApp);
                        continue;
                    }
                }
            };
            let size = serde_json::to_vec(&payload)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if size > MAX_SETTING_PAYLOAD {
                out.too_large.push(payload.root.clone());
                continue;
            }
            let item = SettingItem {
                kind: SettingKind::ClassRegistration,
                name: payload.root.clone(),
                payload: encode(&payload).map_err(|e| crate::WinError::Invalid(e.to_string()))?,
                streams: vec![],
            };
            out.items.push(ClassFound {
                owner: src.owner.clone(),
                item,
                install_dir: dir,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;
    use tos_model::{ItemId, RunContext};
    use winreg::enums::HKEY_CURRENT_USER;

    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::{RecJournal, TestKey};
    use crate::settings::guard::{AclRule, AclVerdict, minimal_pe, normal_temp_dir};
    use crate::settings::hive::{FakeHive, UserHives};

    const RUN: &str = "0123abcd0123abcd0123abcd0123abcd";
    const SRC_SID: &str = "S-1-5-21-1-2-3-1001";
    const SID: &str = "S-1-5-21-9-9-9-1002";
    const GUID: &str = "{01234567-89AB-CDEF-0123-456789ABCDEF}";
    const TLB: &str = "{11111111-2222-3333-4444-555555555555}";
    const SECRET: &str = "--token=test-secret-123";
    const X64: u16 = IMAGE_FILE_MACHINE_AMD64;
    const X86: u16 = IMAGE_FILE_MACHINE_I386;

    fn clsid_root() -> String {
        format!(r"CLSID\{GUID}")
    }

    fn pf(rel: &str) -> LogicalPath {
        LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
    }

    fn pe(machine: u16) -> Vec<u8> {
        let mut v = minimal_pe();
        v[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
        v
    }

    fn secure(_: &Path) -> crate::Result<AclVerdict> {
        Ok(AclVerdict {
            secure: true,
            rule: AclRule::Pass,
        })
    }

    fn weak(_: &Path) -> crate::Result<AclVerdict> {
        Ok(AclVerdict {
            secure: false,
            rule: AclRule::WriteAce,
        })
    }

    /// Thư mục tạm `PF\Acme` (file của app), khóa tạm `M` (Classes máy) và `U\Classes` (Classes
    /// của user; hive giả của [`SID`] cũng là `U`).
    struct Fix {
        tmp: TempDir,
        tk: TestKey,
        reg: ClassRegistry,
        ctx: ApplyContext,
        files: BTreeSet<String>,
        install_dir: String,
    }

    fn fix() -> Fix {
        let tmp = normal_temp_dir("tos-classes");
        let acme = tmp.0.join(r"PF\Acme");
        fs::create_dir_all(acme.join("help")).unwrap();
        let mut files = BTreeSet::new();
        for (name, bytes) in [
            ("acme.dll", pe(X64)),
            ("acme32.dll", pe(X86)),
            ("acme.exe", pe(X64)),
            ("rundll32.exe", pe(X64)),
            ("acme.tlb", b"MSFT\0\0\0\0".to_vec()),
            ("acme64.tlb", pe(X64)),
            ("notpe.dll", b"MZ".to_vec()),
            ("acme.ico", b"ico".to_vec()),
            ("conf.cfg", b"x".to_vec()),
        ] {
            fs::write(acme.join(name), bytes).unwrap();
            files.insert(normalize_file_path(&acme.join(name)));
        }
        fs::write(acme.join("other.exe"), pe(X64)).unwrap();
        fs::create_dir_all(tmp.0.join(r"PF\Other")).unwrap();
        fs::write(tmp.0.join(r"PF\Other\conf.cfg"), b"x").unwrap();
        let tk = TestKey::new("classes");
        tk.key("M");
        tk.key(r"U\Classes");
        let reg = ClassRegistry {
            machine: RegKey::predef(HKEY_CURRENT_USER),
            machine_path: format!(r"{}\M", tk.0),
            users: UserRegistry {
                session: tk.key("U"),
                hives: UserHives::Fake(BTreeMap::from([(
                    Sid(SID.into()),
                    FakeHive::Loaded(format!(r"{}\U", tk.0)),
                )])),
                to_target_hive: false,
            },
            user_path: "Classes".into(),
        };
        let install_dir = normalize_file_path(&acme);
        let ctx = ApplyContext {
            roots: BTreeMap::from([(
                PathRoot::ProgramFiles,
                tmp.0.join("PF").to_string_lossy().into_owned(),
            )]),
            app_files: files.clone(),
            run_id: RUN.into(),
            install_dir: Some(install_dir.clone()),
            ..Default::default()
        };
        Fix {
            tmp,
            tk,
            reg,
            ctx,
            files,
            install_dir,
        }
    }

    fn dump(k: &RegKey, prefix: &str, out: &mut Vec<String>) {
        for v in k.enum_values() {
            let (n, v) = v.unwrap();
            out.push(format!("{prefix}|{n}={}", strings_of(&v).join(";")));
        }
        for n in k.enum_keys() {
            let n = n.unwrap();
            let c = k.open_subkey(&n).unwrap();
            let p = if prefix.is_empty() {
                n
            } else {
                format!(r"{prefix}\{n}")
            };
            out.push(p.clone());
            dump(&c, &p, out);
        }
    }

    impl Fix {
        /// Cây của `M` hoặc `U\Classes`, mỗi khóa/giá trị một dòng, đã sắp.
        fn tree(&self, which: &str) -> String {
            let k = self.tk.key(which);
            let mut out = Vec::new();
            dump(&k, "", &mut out);
            out.sort();
            out.join("\n")
        }

        fn machine(&self) -> String {
            self.tree("M")
        }

        fn user(&self) -> String {
            self.tree(r"U\Classes")
        }

        fn base(&self, which: &str) -> RegKey {
            self.tk.key(which)
        }

        fn real(&self, rel: &str) -> String {
            self.tmp
                .0
                .join("PF")
                .join(rel)
                .to_string_lossy()
                .into_owned()
        }

        fn run(&self, p: &ClassPayload, opts: Opts<'_>) -> (ClassApplyOutcome, Vec<Rec>) {
            let env = ClassEnv {
                app_files: &self.files,
                run_id: RUN,
                install_dir: &self.install_dir,
                tree: opts.tree,
                host: opts.host,
            };
            let user = (p.scope == ClassScope::User).then(|| Sid(SID.into()));
            let mut recs: Vec<Rec> = Vec::new();
            let o = apply_class(
                &self.reg,
                p,
                user.as_ref(),
                opts.ctx.unwrap_or(&self.ctx),
                &env,
                &mut |r| {
                    if opts.fail_at == Some(recs.len()) {
                        return Err(ModelError::Other("journal giả lỗi ghi".into()));
                    }
                    let snap = format!("{}\n--\n{}", self.machine(), self.user());
                    recs.push((r, snap));
                    Ok(())
                },
                opts.hooks.unwrap_or(&Hooks::default()),
            );
            (o, recs)
        }

        fn apply(&self, p: &ClassPayload) -> (ClassApplyOutcome, Vec<Rec>) {
            self.run(p, Opts::default())
        }

        fn undo_all(&self, recs: &[Rec]) {
            let user = Sid(SID.into());
            for (r, _) in recs.iter().rev() {
                undo_class(&self.reg, r, Some(&user)).unwrap();
            }
        }
    }

    type Rec = (ClassRecord, String);

    struct Opts<'a> {
        tree: &'a TreeCheck,
        host: u16,
        fail_at: Option<usize>,
        hooks: Option<&'a Hooks<'a>>,
        ctx: Option<&'a ApplyContext>,
    }

    impl Default for Opts<'_> {
        fn default() -> Self {
            Self {
                tree: &secure,
                host: X64,
                fail_at: None,
                hooks: None,
                ctx: None,
            }
        }
    }

    fn text(name: &str, value: &str) -> ClassNamedValue {
        ClassNamedValue {
            name: name.into(),
            value: ClassValue::Text {
                value: value.into(),
            },
        }
    }

    fn path(name: &str, rel: &str) -> ClassNamedValue {
        ClassNamedValue {
            name: name.into(),
            value: ClassValue::Path {
                path: pf(rel),
                args: vec![],
                index: None,
            },
        }
    }

    fn key(path: &str, values: Vec<ClassNamedValue>) -> ClassKey {
        ClassKey {
            path: path.into(),
            values,
        }
    }

    /// Mẫu ADR: CLSID với `InprocServer32` trỏ vào `acme.dll`.
    fn clsid(scope: ClassScope, view: ClassView, dll: &str) -> ClassPayload {
        ClassPayload {
            scope,
            view,
            class: ClassKind::Clsid,
            root: clsid_root(),
            keys: vec![
                key("", vec![text("", "Acme Viewer")]),
                key(
                    "InprocServer32",
                    vec![
                        path("", &format!(r"Acme\{dll}")),
                        text("ThreadingModel", "Apartment"),
                    ],
                ),
            ],
        }
    }

    /// ProgID không có giá trị `path`.
    fn prog_id(scope: ClassScope, name: &str) -> ClassPayload {
        ClassPayload {
            scope,
            view: ClassView::Native,
            class: ClassKind::ProgId,
            root: name.into(),
            keys: vec![
                key("", vec![text("", "Acme Document")]),
                key("CLSID", vec![text("", GUID)]),
            ],
        }
    }

    fn file_ext(scope: ClassScope, names: &[&str]) -> ClassPayload {
        ClassPayload {
            scope,
            view: ClassView::Native,
            class: ClassKind::FileExt,
            root: ".acme".into(),
            keys: vec![
                key(
                    "",
                    vec![text("", "Acme.Doc"), text("Content Type", "text/acme")],
                ),
                key(
                    "OpenWithProgids",
                    names.iter().map(|n| text(n, "")).collect(),
                ),
            ],
        }
    }

    fn adr_json() -> serde_json::Value {
        json!({"scope":"machine","view":"native","class":"clsid","root":"CLSID\\{01234567-89AB-CDEF-0123-456789ABCDEF}",
         "keys":[{"path":"","values":[{"name":"","value":{"type":"text","value":"Acme Viewer"}}]},
                 {"path":"InprocServer32","values":[
                    {"name":"","value":{"type":"path","path":{"root":{"kind":"program_files"},"rel":"Acme\\acmeview.dll"}}},
                    {"name":"ThreadingModel","value":{"type":"text","value":"Apartment"}}]}]})
    }

    fn is_blocked(r: Result<(), ClassUndoError>, needle: &str, f: &Fix) {
        match r {
            Err(ClassUndoError::Blocked { reason, keep }) => {
                assert!(reason.contains(needle), "{reason}");
                assert_eq!(keep, PathBuf::from(&f.install_dir));
            }
            other => panic!("cần Blocked ({needle}), có {other:?}"),
        }
    }

    // ---- payload và bảng ----

    #[test]
    fn adr_sample_parses_validates_and_hides_secrets() {
        let p: ClassPayload = serde_json::from_value(adr_json()).unwrap();
        p.validate().unwrap();
        assert!(p.has_path());
        assert_eq!(serde_json::to_value(&p).unwrap(), adr_json());
        assert!(runs_elevated(&p));
        let mut secret = p.clone();
        secret.keys[0].values[0] = text("", "test-secret-123 ở đây");
        secret.keys.push(key(
            "LocalServer32",
            vec![ClassNamedValue {
                name: String::new(),
                value: ClassValue::Path {
                    path: pf(r"Acme\acme.exe"),
                    args: vec![ArgToken::Text {
                        value: SECRET.into(),
                    }],
                    index: None,
                },
            }],
        ));
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("test-secret"), "{dbg}");
        let rec = ClassRecord::Key(ClassKeyUndo {
            scope: ClassScope::Machine,
            view: ClassView::Native,
            root: clsid_root(),
            marker: format!("TransferOS:{RUN}"),
            key: "LocalServer32".into(),
            values: vec![ClassUndoValue {
                name: String::new(),
                data: format!(r#""C:\x.exe" {SECRET}"#),
            }],
            install_dir: String::new(),
        });
        assert!(!format!("{rec:?}").contains("test-secret"));
        let added = ClassRecord::Added(ClassAdded {
            added: (
                ClassScope::User,
                ClassView::Native,
                ".acme".into(),
                "Acme.Doc".into(),
                "test-secret".into(),
            ),
            install_dir: String::new(),
        });
        assert!(!format!("{added:?}").contains("test-secret"));
        let built = BuiltKey {
            path: String::new(),
            values: vec![(String::new(), SECRET.into())],
        };
        assert!(!format!("{built:?}").contains("test-secret"));
        // `runs_elevated` của lõi: theo `scope`; payload hỏng → true.
        let item = |payload: serde_json::Value| SettingItem {
            kind: SettingKind::ClassRegistration,
            name: clsid_root(),
            payload,
            streams: vec![],
        };
        assert!(crate::settings::runs_elevated(&item(adr_json())));
        let mut user = adr_json();
        user["scope"] = json!("user");
        assert!(!crate::settings::runs_elevated(&item(user.clone())));
        user["keys"][1]["path"] = json!("TreatAs");
        assert!(crate::settings::runs_elevated(&item(user)));
        assert!(crate::settings::runs_elevated(&item(
            json!({"scope": "user"})
        )));
    }

    fn sample_seg(s: Seg) -> String {
        match s {
            Seg::Lit(l) => l.into(),
            Seg::Guid => GUID.into(),
            Seg::Verb => "open".into(),
            Seg::TlbVersion => "1.0".into(),
            Seg::Lcid => "409".into(),
        }
    }

    fn sample_value(r: &ValueRule) -> ClassNamedValue {
        let name = match r.name {
            NameRule::Default => String::new(),
            NameRule::Is(n) => n.into(),
            NameRule::ProgIdName => "Acme.Doc.1".into(),
        };
        let value = match r.ty {
            Ty::Text(t) => ClassValue::Text {
                value: match t {
                    TextRule::Any => "Acme".into(),
                    TextRule::ProgId => "Acme.Doc.1".into(),
                    TextRule::Guid => TLB.into(),
                    TextRule::Version => "1.0".into(),
                    TextRule::Number => "0".into(),
                    TextRule::Empty => String::new(),
                    TextRule::OneOf(list) => list[0].into(),
                },
            },
            Ty::Path(kind) => ClassValue::Path {
                path: pf(r"Acme\acme.exe"),
                args: if kind == PathKind::Command {
                    vec![ArgToken::Text { value: "-x".into() }]
                } else {
                    vec![]
                },
                index: (kind == PathKind::Icon).then_some(1),
            },
        };
        ClassNamedValue { name, value }
    }

    fn sample_root(class: ClassKind) -> String {
        match class {
            ClassKind::FileExt => ".acme".into(),
            ClassKind::ProgId => "Acme.Doc.1".into(),
            ClassKind::Clsid => clsid_root(),
            ClassKind::TypeLib => format!(r"TypeLib\{TLB}"),
        }
    }

    /// Mỗi dòng của mỗi bảng: payload có đúng dòng đó (kèm các khóa cha, không giá trị) và mọi giá
    /// trị của dòng → hợp lệ; thiếu khóa cha → không hợp lệ.
    #[test]
    fn every_table_row_is_accepted() {
        let mut rows = 0;
        for class in [
            ClassKind::Clsid,
            ClassKind::ProgId,
            ClassKind::TypeLib,
            ClassKind::FileExt,
        ] {
            for rule in table(class) {
                let segs: Vec<String> = rule.path.iter().map(|s| sample_seg(*s)).collect();
                let mut keys: Vec<ClassKey> = (1..segs.len())
                    .map(|n| key(&segs[..n].join("\\"), vec![]))
                    .collect();
                keys.push(key(
                    &segs.join("\\"),
                    rule.values.iter().map(sample_value).collect(),
                ));
                let p = ClassPayload {
                    scope: ClassScope::Machine,
                    view: ClassView::Native,
                    class,
                    root: sample_root(class),
                    keys: keys.clone(),
                };
                let plan = p
                    .plan()
                    .unwrap_or_else(|e| panic!("{class:?} {:?}: {e}", rule.path));
                assert_eq!(
                    plan.last().unwrap(),
                    &rule.values.iter().map(|r| r.ty).collect::<Vec<_>>()
                );
                assert_eq!(key_rule(class, &segs.join("\\")), Some(rule));
                if keys.len() > 1 {
                    let mut orphan = p.clone();
                    orphan.keys.remove(0);
                    assert!(orphan.validate().is_err(), "{class:?} {:?}", rule.path);
                }
                rows += 1;
            }
        }
        assert_eq!(rows, 11 + 7 + 6 + 2);
        // Nhánh 32 bit chỉ cho CLSID.
        let mut p = clsid(ClassScope::Machine, ClassView::Wow32, "acme32.dll");
        p.validate().unwrap();
        p.class = ClassKind::ProgId;
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_keys_values_and_formats_outside_the_table() {
        let base = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        let with_key = |path: &str, values: Vec<ClassNamedValue>| {
            let mut p = base.clone();
            p.keys.push(key(path, values));
            p
        };
        let mut cases: Vec<(&str, ClassPayload)> = vec![
            ("TreatAs", with_key("TreatAs", vec![text("", TLB)])),
            (
                "AutoConvertTo",
                with_key("AutoConvertTo", vec![text("", TLB)]),
            ),
            (
                "InprocHandler32",
                with_key("InprocHandler32", vec![path("", r"Acme\acme.dll")]),
            ),
            ("Elevation", with_key("Elevation", vec![])),
            ("AppID key", with_key("AppID", vec![])),
            ("Interface", with_key("Interface", vec![])),
            ("ShellEx", with_key("ShellEx", vec![])),
            (
                "dword",
                with_key(
                    "Version",
                    vec![ClassNamedValue {
                        name: String::new(),
                        value: ClassValue::Dword { value: 1 },
                    }],
                ),
            ),
            ("text at server", {
                let mut p = base.clone();
                p.keys[1].values[0] = text("", r"Acme\acme.dll");
                p
            }),
            (
                "path at ProgID",
                with_key("ProgID", vec![path("", r"Acme\acme.exe")]),
            ),
            ("ThreadingModel", {
                let mut p = base.clone();
                p.keys[1].values[1] = text("ThreadingModel", "Single");
                p
            }),
            ("AppID value", {
                let mut p = base.clone();
                p.keys[0].values.push(text("AppID", TLB));
                p
            }),
            ("args on dll", {
                let mut p = base.clone();
                p.keys[1].values[0].value = ClassValue::Path {
                    path: pf(r"Acme\acme.dll"),
                    args: vec![ArgToken::Text { value: "-x".into() }],
                    index: None,
                };
                p
            }),
            ("index on dll", {
                let mut p = base.clone();
                p.keys[1].values[0].value = ClassValue::Path {
                    path: pf(r"Acme\acme.dll"),
                    args: vec![],
                    index: Some(0),
                };
                p
            }),
            ("text like path", {
                let mut p = base.clone();
                p.keys[0].values[0] = text("", r"C:\Windows\x.dll");
                p
            }),
            ("bad ProgID", with_key("ProgID", vec![text("", "1Acme")])),
            (
                "ProgID dash",
                with_key("ProgID", vec![text("", "Acme-Doc")]),
            ),
            (
                "long ProgID",
                with_key("ProgID", vec![text("", &"A".repeat(40))]),
            ),
            ("bad GUID", with_key("TypeLib", vec![text("", "{1234}")])),
            ("bad version", with_key("Version", vec![text("", "1")])),
            ("dup key", with_key("inprocserver32", vec![])),
            (
                "orphan",
                with_key(
                    r"Implemented Categories\{01234567-89AB-CDEF-0123-456789ABCDEF}",
                    vec![],
                ),
            ),
            ("dup value", {
                let mut p = base.clone();
                p.keys[1].values.push(text("threadingmodel", "Both"));
                p
            }),
            ("root mismatch", {
                let mut p = base.clone();
                p.root = format!(r"Interface\{GUID}");
                p
            }),
        ];
        let pid = |keys: Vec<ClassKey>| ClassPayload {
            scope: ClassScope::User,
            view: ClassView::Native,
            class: ClassKind::ProgId,
            root: "Acme.Doc".into(),
            keys,
        };
        let cmd = ClassNamedValue {
            name: String::new(),
            value: ClassValue::Path {
                path: pf(r"Acme\acme.exe"),
                args: vec![],
                index: None,
            },
        };
        cases.extend([
            (
                "DelegateExecute",
                pid(vec![
                    key("shell", vec![]),
                    key(r"shell\open", vec![]),
                    key(
                        r"shell\open\command",
                        vec![cmd.clone(), text("DelegateExecute", GUID)],
                    ),
                ]),
            ),
            (
                "DropTarget",
                pid(vec![
                    key("shell", vec![]),
                    key(r"shell\open", vec![]),
                    key(r"shell\open\DropTarget", vec![text("CLSID", GUID)]),
                ]),
            ),
            (
                "ddeexec",
                pid(vec![
                    key("shell", vec![]),
                    key(r"shell\open", vec![]),
                    key(r"shell\open\ddeexec", vec![]),
                ]),
            ),
            ("shellex", pid(vec![key("ShellEx", vec![])])),
            (
                "EditFlags",
                pid(vec![key(
                    "",
                    vec![ClassNamedValue {
                        name: "EditFlags".into(),
                        value: ClassValue::Dword { value: 0 },
                    }],
                )]),
            ),
            (
                "bad verb",
                pid(vec![key("shell", vec![]), key(r"shell\op en", vec![])]),
            ),
            ("reserved root", {
                let mut p = pid(vec![]);
                p.root = "exefile".into();
                p
            }),
            ("wow64 prog_id", {
                let mut p = pid(vec![]);
                p.view = ClassView::Wow32;
                p
            }),
            ("UserChoice", {
                let mut p = file_ext(ClassScope::User, &["Acme.Doc"]);
                p.keys
                    .push(key("UserChoice", vec![text("ProgId", "Acme.Doc")]));
                p
            }),
            ("PerceivedType", {
                let mut p = file_ext(ClassScope::User, &["Acme.Doc"]);
                p.keys[0].values.push(text("PerceivedType", "weird"));
                p
            }),
            ("OpenWithProgids data", {
                let mut p = file_ext(ClassScope::User, &[]);
                p.keys[1].values.push(text("Acme.Doc", "x"));
                p
            }),
            (
                "tlb version",
                ClassPayload {
                    scope: ClassScope::Machine,
                    view: ClassView::Native,
                    class: ClassKind::TypeLib,
                    root: format!(r"TypeLib\{TLB}"),
                    keys: vec![key("x.0", vec![])],
                },
            ),
            (
                "FLAGS text",
                ClassPayload {
                    scope: ClassScope::Machine,
                    view: ClassView::Native,
                    class: ClassKind::TypeLib,
                    root: format!(r"TypeLib\{TLB}"),
                    keys: vec![
                        key("1.0", vec![]),
                        key(r"1.0\FLAGS", vec![text("", "abc!")]),
                    ],
                },
            ),
        ]);
        for (why, p) in cases {
            assert!(p.validate().is_err(), "{why}");
        }
        // Khóa lạ trong JSON hay kiểu lạ → không đọc được.
        let mut j = adr_json();
        j["extra"] = json!(1);
        assert!(serde_json::from_value::<ClassPayload>(j).is_err());
        let mut j = adr_json();
        j["keys"][0]["values"][0]["value"] = json!({"type": "expand_sz", "value": "x"});
        assert!(serde_json::from_value::<ClassPayload>(j).is_err());
        let mut j = adr_json();
        j["class"] = json!("app_id");
        assert!(serde_json::from_value::<ClassPayload>(j).is_err());
    }

    #[test]
    fn records_have_exact_json_forms_and_validate() {
        let marker = format!("TransferOS:{RUN}");
        let owner = ClassRecord::Owner(ClassOwnerUndo {
            scope: ClassScope::Machine,
            view: ClassView::Wow32,
            owner_of: clsid_root(),
            marker: marker.clone(),
            install_dir: r"c:\program files\acme".into(),
        });
        let k = ClassRecord::Key(ClassKeyUndo {
            scope: ClassScope::User,
            view: ClassView::Native,
            root: ".acme".into(),
            marker: marker.clone(),
            key: "OpenWithProgids".into(),
            values: vec![ClassUndoValue {
                name: "Acme.Doc".into(),
                data: String::new(),
            }],
            install_dir: r"c:\program files\acme".into(),
        });
        let guard = ClassRecord::Guard(ClassGuard {
            guard: ClassGuardTarget {
                scope: ClassScope::Machine,
                view: ClassView::Native,
                root: "Acme.Doc".into(),
            },
            install_dir: r"c:\program files\acme".into(),
        });
        let added = ClassRecord::Added(ClassAdded {
            added: (
                ClassScope::User,
                ClassView::Native,
                ".acme".into(),
                "Acme.Doc".into(),
                String::new(),
            ),
            install_dir: r"c:\program files\acme".into(),
        });
        let added_key = ClassRecord::AddedKey(ClassAddedKey {
            added_key: (ClassScope::Machine, ClassView::Native, ".acme".into()),
            install_dir: r"c:\program files\acme".into(),
        });
        let forms = [
            (
                &owner,
                json!({"scope":"machine","view":"wow64_32","owner_of":clsid_root(),"marker":marker,
                       "install_dir":"c:\\program files\\acme"}),
            ),
            (
                &k,
                json!({"scope":"user","view":"native","root":".acme","marker":marker,"key":"OpenWithProgids",
                       "values":[{"name":"Acme.Doc","data":""}],"install_dir":"c:\\program files\\acme"}),
            ),
            (
                &guard,
                json!({"guard":{"scope":"machine","view":"native","root":"Acme.Doc"},
                       "install_dir":"c:\\program files\\acme"}),
            ),
            (
                &added,
                json!({"added":["user","native",".acme","Acme.Doc",""],
                       "install_dir":"c:\\program files\\acme"}),
            ),
            (
                &added_key,
                json!({"added_key":["machine","native",".acme"],
                       "install_dir":"c:\\program files\\acme"}),
            ),
        ];
        for (r, j) in forms {
            assert_eq!(serde_json::to_value(r).unwrap(), j);
            assert_eq!(&serde_json::from_value::<ClassRecord>(j).unwrap(), r);
            r.validate().unwrap();
        }
        // Bản ghi trước C3 (không có `install_dir`) vẫn đọc được, trường rỗng; lõi coi bước phiên user thiếu thư mục
        // cài là journal hỏng (không hoàn tác gì).
        let old = [
            json!({"scope":"user","view":"native","root":".acme","marker":marker,"key":"OpenWithProgids",
                   "values":[]}),
            json!({"added":["user","native",".acme","Acme.Doc",""]}),
            json!({"added_key":["user","native",".acme"]}),
        ];
        for j in old {
            let r = serde_json::from_value::<ClassRecord>(j.clone()).unwrap();
            let dir = match &r {
                ClassRecord::Key(k) => &k.install_dir,
                ClassRecord::Added(a) => &a.install_dir,
                ClassRecord::AddedKey(a) => &a.install_dir,
                other => panic!("{other:?} từ {j}"),
            };
            assert!(dir.is_empty(), "{j}");
            r.validate().unwrap();
        }
        let ClassRecord::Owner(o) = &owner else {
            unreachable!()
        };
        let ClassRecord::Key(kk) = &k else {
            unreachable!()
        };
        let bad = [
            ClassRecord::Owner(ClassOwnerUndo {
                owner_of: r"Interface\x".into(),
                ..o.clone()
            }),
            ClassRecord::Owner(ClassOwnerUndo {
                marker: "khác".into(),
                ..o.clone()
            }),
            ClassRecord::Owner(ClassOwnerUndo {
                owner_of: "Acme.Doc".into(),
                ..o.clone()
            }),
            ClassRecord::Key(ClassKeyUndo {
                key: r"..\x".into(),
                ..kk.clone()
            }),
            ClassRecord::Added(ClassAdded {
                added: (
                    ClassScope::User,
                    ClassView::Native,
                    "Acme.Doc".into(),
                    "Acme.Doc".into(),
                    String::new(),
                ),
                install_dir: String::new(),
            }),
            ClassRecord::AddedKey(ClassAddedKey {
                added_key: (ClassScope::Machine, ClassView::Native, "Acme.Doc".into()),
                install_dir: String::new(),
            }),
            ClassRecord::AddedKey(ClassAddedKey {
                added_key: (ClassScope::Machine, ClassView::Wow32, ".acme".into()),
                install_dir: String::new(),
            }),
        ];
        let f = fix();
        for r in bad {
            assert!(r.validate().is_err(), "{r:?}");
            assert!(matches!(
                undo_class(&f.reg, &r, None),
                Err(ClassUndoError::Invalid(_))
            ));
        }
    }

    // ---- áp: gốc mới ----

    #[test]
    fn apply_new_clsid_writes_marker_first_then_keys_and_undoes() {
        let f = fix();
        let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        let root = clsid_root();
        let dll = f.real(r"Acme\acme.dll");
        let mut want = [
            "CLSID".to_string(),
            root.clone(),
            format!("{root}|=Acme Viewer"),
            format!("{root}|TransferOSMarker=TransferOS:{RUN}"),
            format!(r"{root}\InprocServer32"),
            format!(r"{root}\InprocServer32|={dll}"),
            format!(r"{root}\InprocServer32|ThreadingModel=Apartment"),
        ];
        want.sort();
        assert_eq!(f.machine(), want.join("\n"));
        assert_eq!(recs.len(), 3);
        let ClassRecord::Owner(owner) = &recs[0].0 else {
            panic!("bản ghi đầu phải là sở hữu gốc")
        };
        assert_eq!(owner.owner_of, root);
        assert_eq!(owner.marker, format!("TransferOS:{RUN}"));
        assert_eq!(owner.install_dir, f.install_dir);
        // Lúc ghi bản ghi sở hữu: gốc chưa có. Lúc ghi bản ghi khóa gốc: gốc chỉ có dấu.
        assert_eq!(recs[0].1, "\n--\n");
        assert!(recs[1].1.contains(&format!("{root}|TransferOSMarker=")));
        assert!(!recs[1].1.contains("Acme Viewer"));
        let ClassRecord::Key(k1) = &recs[2].0 else {
            panic!()
        };
        assert_eq!(k1.key, "InprocServer32");
        assert_eq!(k1.values[0].data, dll);
        assert!(!recs[2].1.contains(r"\InprocServer32"));
        f.undo_all(&recs);
        assert_eq!(f.machine(), "CLSID");
        f.undo_all(&recs);
        assert_eq!(f.machine(), "CLSID");
    }

    #[test]
    fn existing_root_without_path_same_is_skipped_different_is_manual() {
        let f = fix();
        let p = prog_id(ClassScope::Machine, "Acme.Doc");
        let m = f.base("M");
        let (k, _) = m.create_subkey(r"Acme.Doc\CLSID").unwrap();
        k.set_value("", &GUID).unwrap();
        m.open_subkey_with_flags("Acme.Doc", KEY_WRITE)
            .unwrap()
            .set_value("", &"Acme Document")
            .unwrap();
        let before = f.machine();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert!(recs.is_empty());
        k.set_value("", &TLB).unwrap();
        let before2 = f.machine();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(recs.is_empty());
        assert_eq!(f.machine(), before2);
        assert_ne!(before, before2);
    }

    #[test]
    fn existing_root_with_path_is_conflict_with_guard_and_three_undo_branches() {
        let f = fix();
        let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        let root = clsid_root();
        let m = f.base("M");
        let (srv, _) = m.create_subkey(format!(r"{root}\InprocServer32")).unwrap();
        srv.set_value("", &f.real(r"Acme\acme.dll")).unwrap();
        let before = f.machine();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert_eq!(f.machine(), before);
        assert_eq!(recs.len(), 1);
        let ClassRecord::Guard(g) = &recs[0].0 else {
            panic!("cần bản ghi bảo vệ")
        };
        assert_eq!(g.guard.root, root);
        assert_eq!(g.install_dir, f.install_dir);
        // Còn trỏ vào → không chứng minh được sở hữu.
        is_blocked(
            undo_class(&f.reg, &recs[0].0, None),
            "không chứng minh được",
            &f,
        );
        // Không còn trỏ vào → Ok, không xóa gì.
        srv.set_value("", &r"C:\Windows\System32\other.dll")
            .unwrap();
        undo_class(&f.reg, &recs[0].0, None).unwrap();
        assert!(f.machine().contains("other.dll"));
        // Không còn gốc → Ok.
        m.delete_subkey_all(&root).unwrap();
        undo_class(&f.reg, &recs[0].0, None).unwrap();
        // Lỗi khi mở (phạm vi user thiếu SID) → loại "lỗi khi kiểm/gỡ".
        let mut user_guard = g.clone();
        user_guard.guard.scope = ClassScope::User;
        is_blocked(
            undo_class(&f.reg, &ClassRecord::Guard(user_guard), None),
            "Không kiểm tra hay gỡ được",
            &f,
        );
    }

    #[test]
    fn root_created_by_another_party_midway_is_guarded() {
        for points in [false, true] {
            let f = fix();
            let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
            let root = clsid_root();
            let dll = f.real(r"Acme\acme.dll");
            let other = || {
                let (k, _) = f.base("M").create_subkey(&root).unwrap();
                let v = if points { dll.as_str() } else { "Khác" };
                k.set_value("Other", &v).unwrap();
            };
            let hooks = Hooks {
                at: Some((Step::OwnerRecorded, &other)),
                ..Default::default()
            };
            let (o, recs) = f.run(
                &p,
                Opts {
                    hooks: Some(&hooks),
                    ..Default::default()
                },
            );
            assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
            assert!(matches!(recs[0].0, ClassRecord::Owner(_)));
            assert!(matches!(recs[1].0, ClassRecord::Guard(_)));
            assert_eq!(recs.len(), 2);
            let tree = f.machine();
            assert!(!tree.contains("TransferOSMarker"), "{tree}");
            let user = Sid(SID.into());
            let r1 = undo_class(&f.reg, &recs[1].0, Some(&user));
            let r0 = undo_class(&f.reg, &recs[0].0, Some(&user));
            if points {
                is_blocked(r1, "không chứng minh được", &f);
                is_blocked(r0, "không chứng minh được", &f);
            } else {
                r1.unwrap();
                r0.unwrap();
            }
            assert_eq!(f.machine(), tree, "không được xóa gì của bên khác");
        }
    }

    #[test]
    fn subkey_appearing_midway_fails() {
        let f = fix();
        let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        let root = clsid_root();
        let other = || {
            f.base("M")
                .create_subkey(format!(r"{root}\InprocServer32"))
                .unwrap();
        };
        let hooks = Hooks {
            at: Some((Step::KeyRecorded(1), &other)),
            ..Default::default()
        };
        let (o, recs) = f.run(
            &p,
            Opts {
                hooks: Some(&hooks),
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Failed, "{}", o.message);
        assert!(o.message.contains("InprocServer32"), "{}", o.message);
        assert!(!f.machine().contains(&f.real(r"Acme\acme.dll")));
        f.undo_all(&recs);
        assert_eq!(f.machine(), "CLSID");
    }

    #[test]
    fn journal_failure_stops_before_each_step() {
        let root = clsid_root();
        let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        let expect = [
            // Bản ghi sở hữu lỗi: không tạo gì.
            "",       // Bản ghi khóa gốc lỗi: gốc chỉ có dấu.
            "marker", // Bản ghi InprocServer32 lỗi: chưa có khóa con.
            "values",
        ];
        for (n, want) in expect.iter().enumerate() {
            let f = fix();
            let (o, recs) = f.run(
                &p,
                Opts {
                    fail_at: Some(n),
                    ..Default::default()
                },
            );
            assert_eq!(o.status, ItemStatus::Failed, "{n}");
            assert_eq!(recs.len(), n);
            let tree = f.machine();
            match *want {
                "" => assert!(!tree.contains(&root), "{tree}"),
                "marker" => {
                    assert!(tree.contains("TransferOSMarker"));
                    assert!(!tree.contains("Acme Viewer"));
                }
                _ => {
                    assert!(tree.contains("Acme Viewer"));
                    assert!(!tree.contains("InprocServer32"));
                }
            }
            f.undo_all(&recs);
            assert!(!f.machine().contains(&root), "{n}: {}", f.machine());
        }
    }

    /// Mất điện sau từng bước: hoàn tác (ngược) dọn sạch; riêng "gốc vừa tạo, chưa có dấu" thì gốc
    /// rỗng ở lại vì không chứng minh được là của Transfer OS (ADR 0014 mục 2.4).
    #[test]
    fn power_loss_after_each_step_undoes_cleanly() {
        let mut p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        p.keys.push(key("Implemented Categories", vec![]));
        p.keys
            .push(key(&format!(r"Implemented Categories\{TLB}"), vec![]));
        let root = clsid_root();
        let steps = [
            Step::OwnerRecorded,
            Step::RootCreated,
            Step::MarkerWritten,
            Step::KeyRecorded(0),
            Step::KeyCreated(0),
            Step::KeyRecorded(1),
            Step::KeyCreated(1),
            Step::KeyRecorded(2),
            Step::KeyCreated(2),
            Step::KeyRecorded(3),
            Step::KeyCreated(3),
        ];
        for step in steps {
            let f = fix();
            let hooks = Hooks {
                crash: Some(step),
                ..Default::default()
            };
            let (o, recs) = f.run(
                &p,
                Opts {
                    hooks: Some(&hooks),
                    ..Default::default()
                },
            );
            assert_eq!(o.status, ItemStatus::Failed, "{step:?}");
            f.undo_all(&recs);
            f.undo_all(&recs);
            let tree = f.machine();
            let left: Vec<&str> = tree.lines().filter(|l| l.starts_with(&root)).collect();
            if step == Step::RootCreated {
                assert_eq!(left, vec![root.as_str()], "{step:?}");
            } else {
                assert!(left.is_empty(), "{step:?}: {tree}");
            }
        }
    }

    #[test]
    fn user_changes_and_recreated_roots_are_kept() {
        let root = clsid_root();
        // Người dùng sửa một giá trị: giá trị đó, khóa và gốc ở lại.
        let f = fix();
        let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Done);
        f.base("M")
            .open_subkey_with_flags(format!(r"{root}\InprocServer32"), KEY_WRITE)
            .unwrap()
            .set_value("ThreadingModel", &"Both")
            .unwrap();
        f.undo_all(&recs);
        let tree = f.machine();
        assert!(tree.contains("ThreadingModel=Both"), "{tree}");
        assert!(!tree.contains("Acme Viewer"));
        assert!(!tree.contains("acme.dll"));
        // Người dùng xóa rồi tạo lại gốc (không có dấu): giữ, Ok.
        let f = fix();
        let (_, recs) = f.apply(&p);
        let m = f.base("M");
        m.delete_subkey_all(&root).unwrap();
        m.create_subkey(&root)
            .unwrap()
            .0
            .set_value("", &"Của người dùng")
            .unwrap();
        f.undo_all(&recs);
        assert!(f.machine().contains("Của người dùng"));
        // Gốc tạo lại trỏ vào thư mục cài → chặn gỡ thư mục cài.
        let (srv, _) = m.create_subkey(format!(r"{root}\LocalServer32")).unwrap();
        srv.set_value("", &format!("\"{}\" -x", f.real(r"Acme\acme.exe")))
            .unwrap();
        for (r, _) in recs.iter().rev() {
            let res = undo_class(&f.reg, r, None);
            if matches!(r, ClassRecord::Owner(_)) {
                is_blocked(res, "không chứng minh được", &f);
            } else {
                res.unwrap();
            }
        }
    }

    // ---- đuôi file ----

    #[test]
    fn existing_file_ext_only_gets_open_with_names_and_undo_removes_them() {
        let f = fix();
        let m = f.base("M");
        m.create_subkey("Acme.Doc").unwrap();
        let (ext, _) = m.create_subkey(".acme").unwrap();
        ext.set_value("", &"Other.Doc").unwrap();
        let (owp, _) = ext.create_subkey("OpenWithProgids").unwrap();
        owp.set_value("Other.Doc", &"").unwrap();
        let p = file_ext(
            ClassScope::Machine,
            &["Acme.Doc", "Missing.Doc", "Other.Doc"],
        );
        let before = f.machine();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        assert_eq!(recs.len(), 1);
        let ClassRecord::Added(a) = &recs[0].0 else {
            panic!()
        };
        assert_eq!(a.added.3, "Acme.Doc");
        let tree = f.machine();
        assert!(tree.contains(r".acme\OpenWithProgids|Acme.Doc="), "{tree}");
        assert!(!tree.contains("Missing.Doc"));
        assert!(tree.contains(".acme|=Other.Doc"), "mặc định không đổi");
        assert!(!tree.contains("text/acme"));
        assert!(!tree.contains("TransferOSMarker"));
        // Đã có đủ → Skipped.
        let (o2, recs2) = f.apply(&p);
        assert_eq!(o2.status, ItemStatus::Skipped);
        assert!(recs2.is_empty());
        f.undo_all(&recs);
        assert_eq!(f.machine(), before);
        // Người dùng đổi dữ liệu của tên đã thêm → giữ.
        let (_, recs) = f.apply(&p);
        owp.set_value("Acme.Doc", &"x").unwrap();
        f.undo_all(&recs);
        assert!(f.machine().contains("OpenWithProgids|Acme.Doc=x"));
    }

    #[test]
    fn new_file_ext_sets_default_only_when_prog_id_exists() {
        let f = fix();
        let p = file_ext(ClassScope::User, &["Acme.Doc"]);
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        let tree = f.user();
        assert!(!tree.contains(".acme|=Acme.Doc"), "{tree}");
        assert!(tree.contains(".acme|Content Type=text/acme"));
        assert!(tree.contains(r".acme\OpenWithProgids|Acme.Doc="));
        f.undo_all(&recs);
        assert_eq!(f.user(), "");
        // ProgID có ở HKLM: đủ cho phạm vi user.
        f.base("M").create_subkey("Acme.Doc").unwrap();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Done);
        assert!(f.user().contains(".acme|=Acme.Doc"));
        f.undo_all(&recs);
        assert_eq!(f.user(), "");
    }

    #[test]
    fn user_registration_does_not_shadow_machine() {
        let f = fix();
        let m = f.base("M");
        let root = clsid_root();
        m.create_subkey(&root).unwrap();
        // Có `path`: xung đột, bản ghi bảo vệ trỏ phạm vi máy; HKCU không đổi.
        let (o, recs) = f.apply(&clsid(ClassScope::User, ClassView::Native, "acme.dll"));
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        let ClassRecord::Guard(g) = &recs[0].0 else {
            panic!()
        };
        assert_eq!(g.guard.scope, ClassScope::Machine);
        assert_eq!(f.user(), "");
        // Không `path`, giống ở HKLM → Skipped.
        let (k, _) = m.create_subkey(r"Acme.Doc\CLSID").unwrap();
        k.set_value("", &GUID).unwrap();
        m.open_subkey_with_flags("Acme.Doc", KEY_WRITE)
            .unwrap()
            .set_value("", &"Acme Document")
            .unwrap();
        let (o, recs) = f.apply(&prog_id(ClassScope::User, "Acme.Doc"));
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert!(recs.is_empty());
        // Đuôi chỉ có ở HKLM → không tạo bản user.
        m.create_subkey(".acme").unwrap();
        let (o, recs) = f.apply(&file_ext(ClassScope::User, &["Acme.Doc"]));
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert!(recs.is_empty());
        assert_eq!(f.user(), "");
    }

    #[test]
    fn existing_root_guard_comes_before_elevated_checks() {
        // Gốc có sẵn trỏ vào thư mục cài; payload bị chặn ở 2.2a hay vai trò → vẫn có bản ghi bảo
        // vệ (ghi trước mọi nhánh trả sớm), hoàn tác → Blocked (applier đổi sang UndoBlocked).
        let f = fix();
        let root = clsid_root();
        let m = f.base("M");
        let (srv, _) = m.create_subkey(format!(r"{root}\InprocServer32")).unwrap();
        srv.set_value("", &f.real(r"Acme\acme.dll")).unwrap();
        let before = f.machine();
        let guard_only = |recs: &[Rec]| {
            assert_eq!(recs.len(), 1, "{recs:?}");
            let ClassRecord::Guard(g) = &recs[0].0 else {
                panic!("cần bản ghi bảo vệ, có {:?}", recs[0].0)
            };
            assert_eq!(g.guard.root, root);
            assert_eq!(g.guard.scope, ClassScope::Machine);
            assert_eq!(g.install_dir, f.install_dir);
            is_blocked(
                undo_class(&f.reg, &recs[0].0, None),
                "không chứng minh được",
                &f,
            );
        };
        let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        // ACL yếu.
        let (o, recs) = f.run(
            &p,
            Opts {
                tree: &weak,
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(o.message.contains("người dùng thường sửa"), "{}", o.message);
        guard_only(&recs);
        // Thư mục cài ngoài Program Files.
        let mut ctx = f.ctx.clone();
        let pf_dir = ctx.roots.remove(&PathRoot::ProgramFiles).unwrap();
        ctx.roots.insert(PathRoot::ProgramData, pf_dir);
        let mut pd = p.clone();
        if let ClassValue::Path { path, .. } = &mut pd.keys[1].values[0].value {
            *path = LogicalPath::new(PathRoot::ProgramData, r"Acme\acme.dll").unwrap();
        }
        let (o, recs) = f.run(
            &pd,
            Opts {
                ctx: Some(&ctx),
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(o.message.contains("Program Files"), "{}", o.message);
        guard_only(&recs);
        // Vai trò sai (`Failed`) và sai kiến trúc (`Skipped`).
        let (o, recs) = f.apply(&clsid(ClassScope::Machine, ClassView::Native, "other.exe"));
        assert_eq!(o.status, ItemStatus::Failed, "{}", o.message);
        guard_only(&recs);
        let (o, recs) = f.apply(&clsid(ClassScope::Machine, ClassView::Native, "acme32.dll"));
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        guard_only(&recs);
        assert_eq!(f.machine(), before, "không ghi gì vào gốc có sẵn");
    }

    #[test]
    fn guard_follows_real_target_content() {
        let f = fix();
        let root = clsid_root();
        let m = f.base("M");
        let (r, _) = m.create_subkey(&root).unwrap();
        r.set_value("", &"Acme Viewer").unwrap();
        let (srv, _) = r.create_subkey("InprocServer32").unwrap();
        srv.set_value("", &f.real(r"Acme\acme.dll")).unwrap();
        // Payload chỉ có tên hiển thị; đích có InprocServer32 trỏ vào thư mục cài → bảo vệ, Manual.
        let p = ClassPayload {
            scope: ClassScope::Machine,
            view: ClassView::Native,
            class: ClassKind::Clsid,
            root: root.clone(),
            keys: vec![key("", vec![text("", "Acme Viewer")])],
        };
        assert!(!p.has_path());
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert_eq!(recs.len(), 1);
        assert!(matches!(recs[0].0, ClassRecord::Guard(_)));
        is_blocked(
            undo_class(&f.reg, &recs[0].0, None),
            "không chứng minh được",
            &f,
        );
        // Khóa thừa không trỏ vào → không bảo vệ, nhưng khác hai chiều → Manual.
        srv.set_value("", &r"C:\Windows\System32\other.dll")
            .unwrap();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(recs.is_empty());
        // Bỏ khóa thừa → giống hai chiều → Skipped.
        r.delete_subkey_all("InprocServer32").unwrap();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert!(recs.is_empty());
        // Giá trị thừa ở gốc → Manual.
        r.set_value("AppID", &GUID).unwrap();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(recs.is_empty());
        r.delete_value("AppID").unwrap();
        // Giá trị REG_LINK (không biết trỏ đi đâu) → coi như trỏ vào: bảo vệ.
        r.set_raw_value(
            "Link",
            &RegValue {
                bytes: b"\\\0R\0".to_vec().into(),
                vtype: RegType::REG_LINK,
            },
        )
        .unwrap();
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(matches!(&recs[..], [(ClassRecord::Guard(_), _)]));
    }

    /// Khóa liên kết registry thật tạo cho test. Drop: xóa **chính khóa liên kết** qua handle của nó
    /// (`delete_opened_key`, không đi theo liên kết), trước khi `TestKey` (khai báo trước nên drop sau)
    /// xóa đệ quy khóa cha; nhờ vậy test panic giữa chừng cũng không xóa đệ quy qua liên kết.
    struct LinkGuard(RegKey);

    impl Drop for LinkGuard {
        fn drop(&mut self) {
            if let Err(e) = delete_opened_key(&self.0) {
                eprintln!("không xóa được liên kết registry tạm: {e}");
            }
        }
    }

    /// Tạo khóa liên kết thật `<parent>\<name>` (`REG_OPTION_CREATE_LINK`, volatile) trỏ tới `dest`
    /// (đường dẫn NT đầy đủ). Chỉ bỏ qua (`None`, có `eprintln!`) khi môi trường cấm tạo liên kết
    /// (`ERROR_ACCESS_DENIED`); lỗi khác → panic, để test bảo mật không im lặng đạt.
    fn make_link(parent: &RegKey, name: &str, dest: &str) -> Option<LinkGuard> {
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{
            HKEY, KEY_ALL_ACCESS, KEY_CREATE_LINK, REG_LINK, REG_OPTION_CREATE_LINK,
            REG_OPTION_VOLATILE, RegCreateKeyExW, RegSetValueExW,
        };
        use windows::core::{HSTRING, PCWSTR, w};
        let mut h = HKEY::default();
        // SAFETY: parent handle is open for the call; name HSTRING outlives it; out-pointer is local.
        let e = unsafe {
            RegCreateKeyExW(
                HKEY(parent.raw_handle() as _),
                &HSTRING::from(name),
                None,
                PCWSTR::null(),
                REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                KEY_ALL_ACCESS | KEY_CREATE_LINK,
                None,
                &mut h,
                None,
            )
        };
        if e == ERROR_ACCESS_DENIED {
            eprintln!("BỎ QUA: môi trường không cho tạo liên kết registry (ERROR_ACCESS_DENIED)");
            return None;
        }
        assert_eq!(e, ERROR_SUCCESS, "tạo liên kết registry");
        // `h` là handle mới (không phải khóa định sẵn): `RegKey` đóng đúng một lần khi drop.
        let link = LinkGuard(RegKey::predef(h.0 as _));
        let bytes: Vec<u8> = dest.encode_utf16().flat_map(u16::to_le_bytes).collect();
        // SAFETY: link handle open with KEY_SET_VALUE; data slice alive for the call.
        let e = unsafe {
            RegSetValueExW(
                HKEY(link.0.raw_handle() as _),
                w!("SymbolicLinkValue"),
                None,
                REG_LINK,
                Some(&bytes),
            )
        };
        assert_eq!(e, ERROR_SUCCESS, "đặt đích liên kết registry");
        Some(link)
    }

    /// So đích liên kết hệ thống chặt: byte lẻ, NUL kép, NUL giữa, hậu tố thừa, SID khác, UTF-16 hỏng
    /// → không khớp; một NUL kết thúc và khác hoa thường ASCII → khớp.
    #[test]
    fn link_target_must_match_exactly() {
        const T: &str = r"\REGISTRY\USER\S-1-5-21-9-9-9-1002_Classes";
        let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        assert!(link_bytes_are(&utf16(T), T));
        assert!(link_bytes_are(&utf16(&format!("{T}\0")), T));
        assert!(link_bytes_are(&utf16(&T.to_lowercase()), T));
        let mut odd = utf16(T);
        odd.push(b'x');
        assert!(!link_bytes_are(&odd, T));
        assert!(!link_bytes_are(&utf16(&format!("{T}\0\0")), T));
        assert!(!link_bytes_are(&utf16(&T.replacen("USER", "US\0ER", 1)), T));
        assert!(!link_bytes_are(&utf16(&format!("{T}x")), T));
        assert!(!link_bytes_are(&utf16(&format!(r"{T}\x")), T));
        assert!(!link_bytes_are(&utf16(&T.replace("1002", "1003")), T));
        let mut bad = utf16(T);
        bad.extend_from_slice(&0xD800u16.to_le_bytes());
        assert!(!link_bytes_are(&bad, T));
        assert!(!link_bytes_are(&[], T));
    }

    /// Dò gốc cho planner (PR C2) trên liên kết registry thật dưới khóa tạm: liên kết ở cấp trước gốc,
    /// liên kết đứt, nhận đúng/sai đích liên kết hệ thống; nhánh user đang đăng nhập dưới một
    /// `HKEY_USERS` giả (liên kết `Software\Classes` đúng đích → `<SID>_Classes` mở thẳng; thiếu →
    /// `Err`; đích khác → có); `root` hỏng → lỗi.
    #[test]
    fn root_exists_walks_without_following_real_links() {
        let tk = TestKey::new("classes-probe");
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let me = crate::profile::current_user_sid().unwrap();
        let walk =
            |path: &str| match walk_nolink(&hkcu, &format!(r"{}\{path}", tk.0), ClassView::Native)
                .unwrap()
            {
                Walk::Missing => "không",
                Walk::Link => "liên kết",
                Walk::Found(_) => "có",
            };
        tk.key(r"Target\Classes\.acme");
        tk.key(r"M\CLSID\{A}");
        assert_eq!(walk(r"M\CLSID\{A}"), "có");
        assert_eq!(walk(r"M\CLSID\{B}"), "không");
        let target = format!(r"\REGISTRY\USER\{me}\{}\Target", tk.0);
        let base = tk.key("");
        // Guard khai báo sau `tk`: drop trước, xóa liên kết trước khi xóa đệ quy khóa tạm.
        let Some(_lnk) = make_link(&base, "Lnk", &target) else {
            return;
        };
        // Liên kết ở cấp trước gốc (đích có `.acme`): không đi theo.
        assert_eq!(walk(r"Lnk\Classes\.acme"), "liên kết");
        assert_eq!(walk(r"Lnk\Classes\.khac"), "liên kết");
        // Liên kết đứt.
        let _dut = make_link(&base, "Dut", &format!("{target}-khong-co")).unwrap();
        assert_eq!(walk(r"Dut\.acme"), "liên kết");
        // Nhận ra liên kết hệ thống: đúng value `SymbolicLinkValue`, đúng đích.
        let sys = r"\REGISTRY\USER\S-1-5-21-9-9-9-1002_Classes";
        let _sys = make_link(&base, "Sys", sys).unwrap();
        let k = open_link_key(&hkcu, &format!(r"{}\Sys", tk.0), ClassView::Native).unwrap();
        assert!(is_link_to(&k, sys).unwrap());
        assert!(!is_link_to(&k, r"\REGISTRY\USER\S-1-5-21-9-9-9-1003_Classes").unwrap());
        assert!(!is_link_to(&tk.key("Plain"), sys).unwrap());
        drop(k);

        // `HKEY_USERS` giả: `HKU\<SID>\Software\Classes` là liên kết thật tới
        // `\REGISTRY\USER\<SID>_Classes` (chỉ so chữ, không đi theo).
        let sid = Sid("S-1-5-21-9-9-9-1002".into());
        let hku = tk.key("HKU");
        let software = tk.key(r"HKU\S-1-5-21-9-9-9-1002\Software");
        let _classes = make_link(&software, "Classes", sys).unwrap();
        let probe = |root: &str| loaded_user_root_exists(&hku, &sid, root, ClassView::Native);
        // `<SID>_Classes` chưa có (liên kết đúng đích mà hive Classes chưa nạp) → lỗi, không "chưa có".
        assert!(probe(".acme").is_err());
        tk.key(r"HKU\S-1-5-21-9-9-9-1002_Classes\.acme");
        assert_eq!(probe(".acme").unwrap(), Some(true));
        assert_eq!(probe(".khac").unwrap(), Some(false));
        // Liên kết thật bên trong `<SID>_Classes`: không đi theo.
        let classes_hive = tk.key(r"HKU\S-1-5-21-9-9-9-1002_Classes");
        let _inner = make_link(&classes_hive, "Inner", &target).unwrap();
        assert_eq!(probe(r"Inner\Classes").unwrap(), Some(true));
        // SID khác: liên kết của nó trỏ sang `_Classes` của SID kia → coi như có (chặn).
        let other = Sid("S-1-5-21-9-9-9-1003".into());
        let other_sw = tk.key(r"HKU\S-1-5-21-9-9-9-1003\Software");
        let _other = make_link(&other_sw, "Classes", sys).unwrap();
        assert_eq!(
            loaded_user_root_exists(&hku, &other, ".khac", ClassView::Native).unwrap(),
            Some(true)
        );
        // Hive chưa nạp → để nhánh hồ sơ/bản chép xử lý.
        let none = Sid("S-1-5-21-9-9-9-1004".into());
        assert_eq!(
            loaded_user_root_exists(&hku, &none, ".acme", ClassView::Native).unwrap(),
            None
        );

        // Nhánh bản chép `UsrClass.dat` (gốc hive giả): nhánh gốc, `Wow6432Node`, liên kết → có.
        tk.key(r"Usr\.acme");
        let usr = tk.key("Usr");
        let one = user_class_sources(sid.clone(), usr.open_subkey("").unwrap()).unwrap();
        assert_eq!(one.len(), 1);
        assert!(root_in_sources(&one, ".acme", ClassView::Native).unwrap());
        assert!(!root_in_sources(&one, ".khac", ClassView::Native).unwrap());
        assert!(!root_in_sources(&one, r"CLSID\{A}", ClassView::Wow32).unwrap());
        tk.key(r"Usr\Wow6432Node\CLSID\{A}");
        let _ulnk = make_link(&usr, ".lnk", &target).unwrap();
        let two = user_class_sources(sid.clone(), usr.open_subkey("").unwrap()).unwrap();
        assert!(root_in_sources(&two, r"CLSID\{A}", ClassView::Wow32).unwrap());
        assert!(!root_in_sources(&two, r"CLSID\{A}", ClassView::Native).unwrap());
        assert!(!root_in_sources(&two, ".acme", ClassView::Wow32).unwrap());
        assert!(root_in_sources(&two, ".lnk", ClassView::Native).unwrap());

        for bad in ["", r"CLSID\", r"\x"] {
            assert!(root_exists(ClassScope::Machine, ClassView::Native, bad, None).is_err());
        }
        assert!(root_exists(ClassScope::User, ClassView::Native, ".acme", None).is_err());
        let not_user = Sid("S-1-5-18".into());
        assert!(root_exists(ClassScope::User, ClassView::Native, ".a", Some(&not_user)).is_err());
    }

    /// Máy thật (chỉ đọc): Classes máy có `.txt`, không có tên ngẫu nhiên; Classes của user hiện tại
    /// (hive đã nạp, `Software\Classes` là liên kết hệ thống → `<SID>_Classes` mở thẳng) không có tên
    /// ngẫu nhiên; SID không có khóa ProfileList → "chưa có".
    #[test]
    fn root_exists_on_real_machine() {
        const NONE: &str = ".tos-khong-co-7f3a9c2e";
        let m = |root: &str| root_exists(ClassScope::Machine, ClassView::Native, root, None);
        assert!(m(".txt").unwrap());
        assert!(!m(NONE).unwrap());
        let me = Sid(crate::profile::current_user_sid().unwrap());
        let u = |sid: &Sid| root_exists(ClassScope::User, ClassView::Native, NONE, Some(sid));
        if crate::profile::is_user_sid(&me.0) {
            assert!(!u(&me).unwrap());
        }
        assert!(!u(&Sid("S-1-5-21-1-2-3-987654".into())).unwrap());
        // User có hồ sơ mà hive chưa nạp → dò trên bản chép `UsrClass.dat`: tên ngẫu nhiên không có, hay `Err` khi
        // không nạp được bản chép (không quyền admin, lỗi 1009); không bao giờ "có". Máy chạy test có thể không có
        // user như vậy.
        let hku = RegKey::predef(HKEY_USERS);
        let offline = crate::profile::list_profiles()
            .unwrap()
            .into_iter()
            .map(|p| p.user.sid)
            .find(|s| crate::profile::is_user_sid(&s.0) && hku.open_subkey(&s.0).is_err());
        match offline {
            Some(sid) => assert!(!u(&sid).unwrap_or(false)),
            None => {
                eprintln!("BỎ QUA ca user chưa đăng nhập: máy này không có hồ sơ nào chưa nạp hive")
            }
        }
    }

    #[test]
    fn open_with_name_appearing_after_journal_is_not_overwritten() {
        let f = fix();
        let m = f.base("M");
        m.create_subkey("Acme.Doc").unwrap();
        m.create_subkey("Beta.Doc").unwrap();
        let (ext, _) = m.create_subkey(".acme").unwrap();
        let (owp, _) = ext.create_subkey("OpenWithProgids").unwrap();
        let other = || owp.set_value("Acme.Doc", &"bên khác").unwrap();
        let hooks = Hooks {
            at: Some((Step::AddedRecorded(0), &other)),
            ..Default::default()
        };
        // Hai tên: tên đầu bị bên khác thêm giữa bản ghi và lúc ghi → giữ của họ; tên sau ghi.
        let p = file_ext(ClassScope::Machine, &["Acme.Doc", "Beta.Doc"]);
        let (o, recs) = f.run(
            &p,
            Opts {
                hooks: Some(&hooks),
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        assert!(o.message.contains("(1 mục)"), "{}", o.message);
        assert_eq!(recs.len(), 2);
        let t = f.machine();
        assert!(
            t.contains(r".acme\OpenWithProgids|Acme.Doc=bên khác"),
            "{t}"
        );
        assert!(t.contains(r".acme\OpenWithProgids|Beta.Doc="), "{t}");
        f.undo_all(&recs);
        let t = f.machine();
        assert!(
            t.contains(r".acme\OpenWithProgids|Acme.Doc=bên khác"),
            "{t}"
        );
        assert!(!t.contains("OpenWithProgids|Beta.Doc"), "{t}");
        // Một tên, bị chen → Skipped, không ghi đè.
        owp.delete_value("Acme.Doc").unwrap();
        let p = file_ext(ClassScope::Machine, &["Acme.Doc"]);
        let (o, recs) = f.run(
            &p,
            Opts {
                hooks: Some(&hooks),
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert_eq!(recs.len(), 1);
        assert!(f.machine().contains("OpenWithProgids|Acme.Doc=bên khác"));
    }

    #[test]
    fn open_with_key_is_recorded_before_it_is_created() {
        let f = fix();
        let m = f.base("M");
        m.create_subkey("Acme.Doc").unwrap();
        let (ext, _) = m.create_subkey(".acme").unwrap();
        ext.set_value("", &"Other.Doc").unwrap();
        let before = f.machine();
        let p = file_ext(ClassScope::Machine, &["Acme.Doc"]);
        // Journal lỗi ở bản ghi khóa → không tạo khóa.
        let (o, recs) = f.run(
            &p,
            Opts {
                fail_at: Some(0),
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Failed, "{}", o.message);
        assert!(recs.is_empty());
        assert_eq!(f.machine(), before);
        // Mất điện sau bản ghi khóa → chưa có khóa; hoàn tác sạch.
        let hooks = Hooks {
            crash: Some(Step::AddedKeyRecorded),
            ..Default::default()
        };
        let (_, recs) = f.run(
            &p,
            Opts {
                hooks: Some(&hooks),
                ..Default::default()
            },
        );
        assert!(matches!(&recs[..], [(ClassRecord::AddedKey(_), _)]));
        assert_eq!(f.machine(), before);
        f.undo_all(&recs);
        assert_eq!(f.machine(), before);
        // Đủ: bản ghi khóa (trước khi có khóa) rồi bản ghi tên; hoàn tác xóa tên rồi khóa rỗng.
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        assert_eq!(recs.len(), 2);
        let ClassRecord::AddedKey(a) = &recs[0].0 else {
            panic!("cần bản ghi khóa, có {:?}", recs[0].0)
        };
        assert_eq!(
            a.added_key,
            (ClassScope::Machine, ClassView::Native, ".acme".to_string())
        );
        assert!(!recs[0].1.contains("OpenWithProgids"), "{}", recs[0].1);
        assert!(matches!(recs[1].0, ClassRecord::Added(_)));
        f.undo_all(&recs);
        assert_eq!(f.machine(), before);
        // Khóa còn tên của bên khác → giữ khóa.
        let (_, recs) = f.apply(&p);
        ext.open_subkey_with_flags("OpenWithProgids", KEY_WRITE)
            .unwrap()
            .set_value("Other.Doc", &"")
            .unwrap();
        f.undo_all(&recs);
        let t = f.machine();
        assert!(t.contains(r".acme\OpenWithProgids|Other.Doc="), "{t}");
        assert!(!t.contains("OpenWithProgids|Acme.Doc"), "{t}");
    }

    #[test]
    fn user_payload_guard_targets_machine_and_undo_checks_hklm() {
        // `scope = user`, gốc chỉ có ở HKLM và trỏ vào thư mục cài → bản ghi bảo vệ phạm vi máy;
        // hoàn tác kiểm đúng HKLM (không phải HKCU).
        let f = fix();
        let root = clsid_root();
        let (srv, _) = f
            .base("M")
            .create_subkey(format!(r"{root}\InprocServer32"))
            .unwrap();
        srv.set_value("", &f.real(r"Acme\acme.dll")).unwrap();
        let (o, recs) = f.apply(&clsid(ClassScope::User, ClassView::Native, "acme.dll"));
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert_eq!(recs.len(), 1);
        let ClassRecord::Guard(g) = &recs[0].0 else {
            panic!("cần bản ghi bảo vệ, có {:?}", recs[0].0)
        };
        assert_eq!(g.guard.scope, ClassScope::Machine);
        assert_eq!(f.user(), "");
        let user = Sid(SID.into());
        is_blocked(
            undo_class(&f.reg, &recs[0].0, Some(&user)),
            "không chứng minh được",
            &f,
        );
        // HKLM thôi trỏ vào, HKCU có bản trỏ vào → Ok: hoàn tác đọc HKLM.
        srv.set_value("", &r"C:\Windows\System32\other.dll")
            .unwrap();
        let (u, _) = f
            .base(r"U\Classes")
            .create_subkey(format!(r"{root}\InprocServer32"))
            .unwrap();
        u.set_value("", &f.real(r"Acme\acme.dll")).unwrap();
        undo_class(&f.reg, &recs[0].0, Some(&user)).unwrap();
    }

    #[test]
    fn open_with_key_with_any_value_or_subkey_is_kept() {
        // Hoàn tác `added_key` không xóa `OpenWithProgids` khi khóa còn bất kỳ giá trị nào (kể cả
        // giá trị mặc định rỗng, tên của bên khác) hay khóa con nào.
        let f = fix();
        let m = f.base("M");
        m.create_subkey("Acme.Doc").unwrap();
        let (ext, _) = m.create_subkey(".acme").unwrap();
        let p = file_ext(ClassScope::Machine, &["Acme.Doc"]);
        let hooks = Hooks {
            crash: Some(Step::AddedKeyRecorded),
            ..Default::default()
        };
        type Fill = fn(&RegKey);
        let cases: [(&str, Fill, &str); 3] = [
            (
                "giá trị mặc định rỗng",
                |k| k.set_value("", &"").unwrap(),
                r".acme\OpenWithProgids|=",
            ),
            (
                "tên của bên khác",
                |k| k.set_value("Other.Doc", &"").unwrap(),
                r".acme\OpenWithProgids|Other.Doc=",
            ),
            (
                "khóa con",
                |k| {
                    k.create_subkey("Sub").unwrap();
                },
                r".acme\OpenWithProgids\Sub",
            ),
        ];
        for (what, fill, line) in cases {
            let (_, recs) = f.run(
                &p,
                Opts {
                    hooks: Some(&hooks),
                    ..Default::default()
                },
            );
            assert!(
                matches!(&recs[..], [(ClassRecord::AddedKey(_), _)]),
                "{what}"
            );
            let (owp, _) = ext.create_subkey("OpenWithProgids").unwrap();
            fill(&owp);
            f.undo_all(&recs);
            let t = f.machine();
            assert!(t.contains(line), "{what}: {t}");
            ext.delete_subkey_all("OpenWithProgids").unwrap();
        }
    }

    /// Giới hạn đã biết (b), ADR 0014 mục 6: bản ghi `added` ghi trước lần kiểm lại; bên khác đã
    /// có đúng tên đó với dữ liệu rỗng → bước áp bỏ qua tên đó, nhưng hoàn tác vẫn xóa nó (dữ liệu
    /// rỗng trùng). Test giữ hành vi này hiển nhiên để không ai tưởng đã đóng hẳn khoảng hở.
    #[test]
    fn residual_empty_open_with_name_before_recheck_is_removed_by_undo() {
        let f = fix();
        let m = f.base("M");
        m.create_subkey("Acme.Doc").unwrap();
        let (ext, _) = m.create_subkey(".acme").unwrap();
        let (owp, _) = ext.create_subkey("OpenWithProgids").unwrap();
        let other = || owp.set_value("Acme.Doc", &"").unwrap();
        let hooks = Hooks {
            at: Some((Step::AddedRecorded(0), &other)),
            ..Default::default()
        };
        let (o, recs) = f.run(
            &file_ext(ClassScope::Machine, &["Acme.Doc"]),
            Opts {
                hooks: Some(&hooks),
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert!(f.machine().contains("OpenWithProgids|Acme.Doc="));
        f.undo_all(&recs);
        assert!(
            !f.machine().contains("OpenWithProgids|Acme.Doc"),
            "giới hạn đã biết: tên rỗng của bên khác bị xóa"
        );
    }

    /// Giới hạn đã biết (c), ADR 0014 mục 6: hoàn tác `added_key` xóa `OpenWithProgids` rỗng kể cả
    /// khi bên khác tạo nó (sau bản ghi, trước khi mình tạo; hay giữa hai lần chạy hoàn tác).
    #[test]
    fn residual_empty_open_with_key_of_other_party_is_removed_by_undo() {
        let f = fix();
        let m = f.base("M");
        m.create_subkey("Acme.Doc").unwrap();
        let (ext, _) = m.create_subkey(".acme").unwrap();
        let p = file_ext(ClassScope::Machine, &["Acme.Doc"]);
        let hooks = Hooks {
            crash: Some(Step::AddedKeyRecorded),
            ..Default::default()
        };
        let (_, recs) = f.run(
            &p,
            Opts {
                hooks: Some(&hooks),
                ..Default::default()
            },
        );
        ext.create_subkey("OpenWithProgids").unwrap();
        f.undo_all(&recs);
        assert!(
            !f.machine().contains("OpenWithProgids"),
            "giới hạn đã biết: khóa rỗng bên khác tạo sau bản ghi bị xóa"
        );
        let (_, recs) = f.apply(&p);
        f.undo_all(&recs);
        ext.create_subkey("OpenWithProgids").unwrap();
        f.undo_all(&recs);
        assert!(
            !f.machine().contains("OpenWithProgids"),
            "giới hạn đã biết: khóa rỗng bên khác tạo giữa hai lần hoàn tác bị xóa"
        );
    }

    // ---- vai trò, kiến trúc, quyền cao ----

    #[test]
    fn role_checks_fail_and_tlb_need_not_be_pe() {
        let f = fix();
        // exe ngoài app_files.
        let mut p = clsid(ClassScope::User, ClassView::Native, "acme.dll");
        p.keys[1] = key("LocalServer32", vec![path("", r"Acme\other.exe")]);
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("chưa được chép"), "{}", o.message);
        assert!(recs.is_empty());
        // DLL không phải PE ở vị trí mã chạy.
        let (o, _) = f.apply(&clsid(ClassScope::User, ClassView::Native, "notpe.dll"));
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(
            o.message.contains("không phải chương trình"),
            "{}",
            o.message
        );
        // Biểu tượng là thư mục; HELPDIR là file.
        let mut p = clsid(ClassScope::User, ClassView::Native, "acme.dll");
        p.keys
            .push(key("DefaultIcon", vec![path("", r"Acme\help")]));
        assert_eq!(f.apply(&p).0.status, ItemStatus::Failed);
        let tlb = |file: &str, slot: &str, help: &str| ClassPayload {
            scope: ClassScope::User,
            view: ClassView::Native,
            class: ClassKind::TypeLib,
            root: format!(r"TypeLib\{TLB}"),
            keys: vec![
                key("1.0", vec![text("", "Acme 1.0 Type Library")]),
                key(r"1.0\0", vec![]),
                key(
                    &format!(r"1.0\0\{slot}"),
                    vec![path("", &format!(r"Acme\{file}"))],
                ),
                key(r"1.0\HELPDIR", vec![path("", help)]),
            ],
        };
        assert_eq!(
            f.apply(&tlb("acme.tlb", "win64", r"Acme\acme.ico"))
                .0
                .status,
            ItemStatus::Failed
        );
        assert_eq!(f.user(), "");
        // `.tlb` không phải PE được nhận (cả win32 lẫn win64).
        for slot in ["win32", "win64"] {
            let (o, recs) = f.apply(&tlb("acme.tlb", slot, r"Acme\help"));
            assert_eq!(o.status, ItemStatus::Done, "{slot}: {}", o.message);
            assert!(
                f.user()
                    .contains(&format!(r"1.0\0\{slot}|={}", f.real(r"Acme\acme.tlb")))
            );
            f.undo_all(&recs);
            assert!(!f.user().contains(TLB), "{}", f.user());
        }
        // Biểu tượng và dòng lệnh dựng theo mục 2.1.
        let mut p = clsid(ClassScope::User, ClassView::Native, "acme.dll");
        p.keys.push(key(
            "DefaultIcon",
            vec![ClassNamedValue {
                name: String::new(),
                value: ClassValue::Path {
                    path: pf(r"Acme\acme.ico"),
                    args: vec![],
                    index: Some(-2),
                },
            }],
        ));
        p.keys.push(key(
            "LocalServer32",
            vec![ClassNamedValue {
                name: String::new(),
                value: ClassValue::Path {
                    path: pf(r"Acme\acme.exe"),
                    args: vec![
                        ArgToken::Text {
                            value: "-embedding".into(),
                        },
                        ArgToken::Path {
                            path: pf(r"Acme\conf.cfg"),
                        },
                    ],
                    index: None,
                },
            }],
        ));
        let (o, recs) = f.apply(&p);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        let tree = f.user();
        let icon = format!("\"{}\",-2", f.real(r"Acme\acme.ico"));
        assert!(tree.contains(&format!(r"\DefaultIcon|={icon}")), "{tree}");
        let cmd = build_command_line(
            Path::new(&f.real(r"Acme\acme.exe")),
            &["-embedding".into(), f.real(r"Acme\conf.cfg")],
        );
        assert!(tree.contains(&format!(r"\LocalServer32|={cmd}")), "{tree}");
        f.undo_all(&recs);
        assert!(!f.user().contains(GUID), "{}", f.user());
    }

    #[test]
    fn dll_architecture_must_match_the_view() {
        let f = fix();
        let cases = [
            (ClassView::Wow32, "acme32.dll", X64, ItemStatus::Done),
            (ClassView::Native, "acme32.dll", X64, ItemStatus::Skipped),
            (ClassView::Wow32, "acme.dll", X64, ItemStatus::Skipped),
            (ClassView::Native, "acme.dll", X64, ItemStatus::Done),
            (
                ClassView::Native,
                "acme.dll",
                IMAGE_FILE_MACHINE_ARM64,
                ItemStatus::Done,
            ),
            (
                ClassView::Native,
                "acme32.dll",
                IMAGE_FILE_MACHINE_ARM64,
                ItemStatus::Skipped,
            ),
        ];
        for (view, dll, host, want) in cases {
            let (o, recs) = f.run(
                &clsid(ClassScope::Machine, view, dll),
                Opts {
                    host,
                    ..Default::default()
                },
            );
            assert_eq!(o.status, want, "{view:?} {dll} {host:#x}: {}", o.message);
            if want == ItemStatus::Skipped {
                assert!(recs.is_empty());
                assert!(o.message.contains("kiến trúc"));
            }
            f.undo_all(&recs);
            assert!(!f.machine().contains(&clsid_root()), "{view:?} {dll}");
        }
        // TypeLib: win32 cần x86 khi là PE, win64 cần 64 bit.
        assert!(arch_ok(Arch::Bits32, ClassView::Native, X86, X64));
        assert!(!arch_ok(Arch::Bits32, ClassView::Native, X64, X64));
        assert!(arch_ok(Arch::Bits64, ClassView::Native, X64, X64));
        assert!(!arch_ok(
            Arch::Bits64,
            ClassView::Native,
            IMAGE_FILE_MACHINE_ARM64,
            X64
        ));
        assert!(arch_ok(
            Arch::Bits64,
            ClassView::Native,
            IMAGE_FILE_MACHINE_ARM64EC,
            IMAGE_FILE_MACHINE_ARM64
        ));
        assert!(arch_ok(Arch::Any, ClassView::Wow32, X64, X64));
        let tlb = ClassPayload {
            scope: ClassScope::Machine,
            view: ClassView::Native,
            class: ClassKind::TypeLib,
            root: format!(r"TypeLib\{TLB}"),
            keys: vec![
                key("1.0", vec![]),
                key(r"1.0\0", vec![]),
                key(r"1.0\0\win32", vec![path("", r"Acme\acme64.tlb")]),
            ],
        };
        assert_eq!(f.apply(&tlb).0.status, ItemStatus::Skipped);
    }

    #[test]
    fn machine_scope_elevated_checks_are_manual() {
        let f = fix();
        let p = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        // ACL yếu → Manual; cùng payload ở phạm vi user không cần kiểm này.
        let (o, recs) = f.run(
            &p,
            Opts {
                tree: &weak,
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(o.message.contains("người dùng thường sửa"));
        assert!(recs.is_empty());
        let (o, recs) = f.run(
            &clsid(ClassScope::User, ClassView::Native, "acme.dll"),
            Opts {
                tree: &weak,
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        f.undo_all(&recs);
        // Lỗi khi kiểm ACL → Manual.
        let fails = |_: &Path| -> crate::Result<AclVerdict> {
            Err(crate::WinError::Invalid("giả".into()))
        };
        assert_eq!(
            f.run(
                &p,
                Opts {
                    tree: &fails,
                    ..Default::default()
                }
            )
            .0
            .status,
            ItemStatus::Manual
        );
        // Trình thông dịch/host làm LocalServer32.
        let mut host = p.clone();
        host.keys[1] = key("LocalServer32", vec![path("", r"Acme\rundll32.exe")]);
        let (o, _) = f.apply(&host);
        assert_eq!(o.status, ItemStatus::Manual);
        assert!(o.message.contains("rundll32.exe"), "{}", o.message);
        // Token đường dẫn ngoài thư mục cài.
        let mut args = p.clone();
        args.keys[1] = key(
            "LocalServer32",
            vec![ClassNamedValue {
                name: String::new(),
                value: ClassValue::Path {
                    path: pf(r"Acme\acme.exe"),
                    args: vec![ArgToken::Path {
                        path: pf(r"Other\conf.cfg"),
                    }],
                    index: None,
                },
            }],
        );
        let (o, _) = f.apply(&args);
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(o.message.contains("ngoài thư mục cài"));
        // Token chữ trông như đường dẫn.
        if let ClassValue::Path { args: a, .. } = &mut args.keys[1].values[0].value {
            a[0] = ArgToken::Text {
                value: r"D:\data".into(),
            };
        }
        assert_eq!(f.apply(&args).0.status, ItemStatus::Manual);
        // Thư mục cài không nằm trong Program Files.
        let mut ctx = f.ctx.clone();
        let pf_dir = ctx.roots.remove(&PathRoot::ProgramFiles).unwrap();
        ctx.roots.insert(PathRoot::ProgramData, pf_dir);
        let mut pd = p.clone();
        if let ClassValue::Path { path, .. } = &mut pd.keys[1].values[0].value {
            *path = LogicalPath::new(PathRoot::ProgramData, r"Acme\acme.dll").unwrap();
        }
        let (o, _) = f.run(
            &pd,
            Opts {
                ctx: Some(&ctx),
                ..Default::default()
            },
        );
        assert_eq!(o.status, ItemStatus::Manual, "{}", o.message);
        assert!(o.message.contains("Program Files"));
        assert_eq!(f.machine(), "");
    }

    // ---- applier ----

    fn item(p: &ClassPayload, owner: Option<&str>) -> Item {
        Item {
            id: ItemId(7),
            group: "Acme".into(),
            context: if owner.is_some() {
                RunContext::User
            } else {
                RunContext::Admin
            },
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::ClassRegistration,
                name: p.root.clone(),
                payload: serde_json::to_value(p).unwrap(),
                streams: vec![],
            }),
        }
    }

    #[test]
    fn applier_records_target_user_and_undoes() {
        let f = fix();
        let reg = ClassRegistry {
            machine: RegKey::predef(HKEY_CURRENT_USER),
            machine_path: f.reg.machine_path.clone(),
            users: UserRegistry {
                session: f.tk.key("U"),
                hives: UserHives::Fake(BTreeMap::from([(
                    Sid(SID.into()),
                    FakeHive::Loaded(format!(r"{}\U", f.tk.0)),
                )])),
                to_target_hive: false,
            },
            user_path: "Classes".into(),
        };
        let a = ClassApplier::with_parts(reg, Box::new(secure), X64);
        assert_eq!(a.name(), NAME);
        let mut ctx = f.ctx.clone();
        ctx.sid_map.insert(Sid(SRC_SID.into()), Sid(SID.into()));
        let p = clsid(ClassScope::User, ClassView::Native, "acme.dll");
        let it = item(&p, Some(SRC_SID));
        assert!(a.can_apply(&it.kind));
        let mut j = RecJournal::new(String::new);
        let r = a.apply(&it, None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(j.entries.len(), 3);
        for (e, _) in &j.entries {
            assert_eq!(e.owner, NAME);
            assert_eq!(e.user, Some(Sid(SID.into())));
        }
        for (e, _) in j.entries.iter().rev() {
            a.undo(e).unwrap();
        }
        assert!(!f.user().contains(GUID), "{}", f.user());
        // Xung đột: `UndoBlocked` giữ đúng thư mục cài.
        f.base("M")
            .create_subkey(format!(r"{}\InprocServer32", clsid_root()))
            .unwrap()
            .0
            .set_value("", &f.real(r"Acme\acme.dll"))
            .unwrap();
        let mut j = RecJournal::new(String::new);
        let mp = clsid(ClassScope::Machine, ClassView::Native, "acme.dll");
        assert_eq!(
            a.apply(&item(&mp, None), None, &ctx, &mut j).status,
            ItemStatus::Manual
        );
        assert!(j.entries[0].0.user.is_none());
        match a.undo(&j.entries[0].0) {
            Err(ModelError::UndoBlocked { keep, .. }) => {
                assert_eq!(keep, vec![PathBuf::from(&f.install_dir)]);
            }
            other => panic!("cần UndoBlocked, có {other:?}"),
        }
        // Owner không khớp phạm vi, tên không khớp, thiếu thư mục cài, pha bật, payload hỏng.
        let mut j = RecJournal::new(String::new);
        for bad in [item(&p, None), item(&mp, Some(SRC_SID))] {
            assert_eq!(a.apply(&bad, None, &ctx, &mut j).status, ItemStatus::Failed);
        }
        let mut renamed = item(&p, Some(SRC_SID));
        if let ItemKind::Setting(s) = &mut renamed.kind {
            s.name = "Khác".into();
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
            a.apply(&it, None, &no_dir, &mut j).status,
            ItemStatus::Failed
        );
        let act = ApplyContext {
            phase: ApplyPhase::Activate,
            ..ctx.clone()
        };
        assert_eq!(a.apply(&it, None, &act, &mut j).status, ItemStatus::Skipped);
        let mut broken = item(&p, Some(SRC_SID));
        if let ItemKind::Setting(s) = &mut broken.kind {
            s.payload = json!({ "root": SECRET });
        }
        let r = a.apply(&broken, None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap_or_default().contains("test-secret"));
        assert!(j.entries.is_empty());
        assert!(!f.user().contains(GUID), "{}", f.user());
    }

    // ---- thu ----

    #[test]
    fn collect_takes_app_roots_and_their_references_only() {
        let f = fix();
        let src = f.base("SRC");
        let set = |path: &str, name: &str, value: &str| {
            src.create_subkey(path)
                .unwrap()
                .0
                .set_value(name, &value)
                .unwrap();
        };
        let acme = r"C:\Program Files\Acme";
        let root = clsid_root();
        set(&root, "", "Acme Viewer");
        set(
            &format!(r"{root}\InprocServer32"),
            "",
            &format!(r"{acme}\acme.dll"),
        );
        set(
            &format!(r"{root}\InprocServer32"),
            "ThreadingModel",
            "Apartment",
        );
        set(&format!(r"{root}\ProgID"), "", "Acme.Doc.1");
        set(&format!(r"{root}\TypeLib"), "", TLB);
        set("Acme.Doc.1", "", "Acme Document");
        set(r"Acme.Doc.1\CurVer", "", "Acme.Doc.2");
        set("Acme.Doc.2", "", "Acme Document 2");
        set(&format!(r"TypeLib\{TLB}\1.0"), "", "Acme Types");
        set(
            &format!(r"TypeLib\{TLB}\1.0\0\win64"),
            "",
            &format!(r"{acme}\acme.tlb"),
        );
        set(".acme", "", "Acme.Doc.1");
        set(".acme", "Content Type", "text/acme");
        set(r".acme\OpenWithProgids", "Other.Doc", "");
        src.open_subkey_with_flags(r".acme\OpenWithProgids", KEY_WRITE)
            .unwrap()
            .set_raw_value(
                "Acme.Doc.1",
                &RegValue {
                    bytes: Vec::new().into(),
                    vtype: RegType::REG_NONE,
                },
            )
            .unwrap();
        set(".txt", "", "txtfile");
        set(r".txt\OpenWithProgids", "Acme.Doc.1", "");
        set("Other.Doc", "", "Other");
        set(".none", "", "Other.Doc");
        // Ngoài thư mục cài; khóa ngoài bảng; REG_EXPAND_SZ; đối số ở ổ khác; trên 64 KB.
        let g = |n: u8| format!("{{0000000{n}-0000-0000-0000-000000000000}}");
        set(
            &format!(r"CLSID\{}\InprocServer32", g(1)),
            "",
            r"C:\Windows\System32\x.dll",
        );
        set(
            &format!(r"CLSID\{}\InprocServer32", g(2)),
            "",
            &format!(r"{acme}\acme.dll"),
        );
        set(&format!(r"CLSID\{}\TreatAs", g(2)), "", &g(1));
        src.create_subkey(format!(r"CLSID\{}\InprocServer32", g(3)))
            .unwrap()
            .0
            .set_raw_value(
                "",
                &RegValue {
                    bytes: format!("{acme}\\acme.dll\0")
                        .encode_utf16()
                        .flat_map(u16::to_le_bytes)
                        .collect::<Vec<u8>>()
                        .into(),
                    vtype: RegType::REG_EXPAND_SZ,
                },
            )
            .unwrap();
        set(
            &format!(r"CLSID\{}\LocalServer32", g(4)),
            "",
            &format!(r#""{acme}\acme.exe" -log D:\logs\a.log"#),
        );
        set(r"Acme.Big\DefaultIcon", "", &format!(r"{acme}\acme.ico,0"));
        set("Acme.Big", "", &"x".repeat(1024));
        set(r"Acme.Big\shell", "", &"x".repeat(1024));
        for i in 0..61 {
            set(&format!(r"Acme.Big\shell\v{i}"), "", &"x".repeat(1024));
        }
        let sources = [ClassSource {
            scope: ClassScope::User,
            view: ClassView::Native,
            owner: Some(Sid(SRC_SID.into())),
            key: src.open_subkey_with_flags("", KEY_READ).unwrap(),
        }];
        let got = collect_classes(
            &sources,
            &[PathBuf::from(acme)],
            &[(PathRoot::ProgramFiles, PathBuf::from(r"C:\Program Files"))],
        )
        .unwrap();
        let names: BTreeSet<&str> = got.items.iter().map(|i| i.item.name.as_str()).collect();
        let tlb_root = format!(r"TypeLib\{TLB}");
        assert_eq!(
            names,
            BTreeSet::from([
                root.as_str(),
                "Acme.Doc.1",
                "Acme.Doc.2",
                tlb_root.as_str(),
                ".acme",
                ".txt",
            ]),
            "{:?}",
            got.skipped
        );
        for found in &got.items {
            assert_eq!(found.owner, Some(Sid(SRC_SID.into())));
            assert_eq!(found.install_dir, PathBuf::from(acme));
            let p: ClassPayload = serde_json::from_value(found.item.payload.clone()).unwrap();
            p.validate().unwrap();
            assert_eq!(p.scope, ClassScope::User);
            assert_eq!(p.root, found.item.name);
        }
        let get = |n: &str| -> ClassPayload {
            let i = got.items.iter().find(|i| i.item.name == n).unwrap();
            serde_json::from_value(i.item.payload.clone()).unwrap()
        };
        let c = get(&root);
        assert_eq!(c.class, ClassKind::Clsid);
        let srv = c.keys.iter().find(|k| k.path == "InprocServer32").unwrap();
        assert_eq!(
            srv.values[0].value,
            ClassValue::Path {
                path: pf(r"Acme\acme.dll"),
                args: vec![],
                index: None,
            }
        );
        // `.acme`: OpenWithProgids chỉ còn ProgID của app (REG_NONE rỗng → text rỗng).
        let ext = get(".acme");
        let owp = ext
            .keys
            .iter()
            .find(|k| k.path == "OpenWithProgids")
            .unwrap();
        assert_eq!(owp.values, vec![text("Acme.Doc.1", "")]);
        assert!(ext.keys[0].values.contains(&text("", "Acme.Doc.1")));
        // `.txt`: không mang mặc định của app khác.
        let txt = get(".txt");
        assert!(!txt.keys[0].values.iter().any(|v| v.name.is_empty()));
        assert_eq!(got.too_large, vec!["Acme.Big".to_string()]);
        assert_eq!(got.skipped.get(&ClassSkip::OutsideInstall), Some(&1));
        assert_eq!(got.skipped.get(&ClassSkip::OutOfTable), Some(&1));
        assert_eq!(got.skipped.get(&ClassSkip::ExpandSz), Some(&1));
        assert_eq!(got.skipped.get(&ClassSkip::Unconvertible), Some(&1));
        // `Other.Doc`, `.none`.
        assert_eq!(got.skipped.get(&ClassSkip::NotApp), Some(&2));
        // Không có thư mục cài → không thu gì.
        let none = collect_classes(&sources, &[], &[]).unwrap();
        assert!(none.items.is_empty());
    }

    /// Soát #241 lần 5: thu đăng ký lớp không đi theo liên kết registry. Hive "user A" có gốc CLSID là liên kết, một
    /// khóa con là liên kết và `Wow6432Node` là liên kết, cả ba trỏ sang khóa của "user B": dữ liệu của B không được đọc,
    /// không gắn owner của A; gốc thật của A vẫn thu bình thường.
    #[test]
    fn collect_never_follows_registry_links() {
        let tk = TestKey::new("classes-nolink");
        let me = crate::profile::current_user_sid().unwrap();
        let acme = r"C:\Program Files\Acme";
        let g = |n: u8| format!("{{000000{n:02}-0000-0000-0000-000000000000}}");
        let set = |path: &str, value: &str| {
            tk.key(path).set_value("", &value).unwrap();
        };
        // Dữ liệu của "user B".
        set(
            &format!(r"B\CLSID\{}\InprocServer32", g(11)),
            &format!(r"{acme}\b.dll"),
        );
        set(
            &format!(r"B\CLSID\{}\InprocServer32", g(12)),
            &format!(r"{acme}\b.dll"),
        );
        set(
            &format!(r"B\Wow6432Node\CLSID\{}\InprocServer32", g(13)),
            &format!(r"{acme}\b.dll"),
        );
        // Gốc thật của "user A".
        let a1 = format!(r"CLSID\{}", g(1));
        set(
            &format!(r"A\{a1}\InprocServer32"),
            &format!(r"{acme}\a.dll"),
        );
        tk.key(&format!(r"A\CLSID\{}", g(2)));
        let b = |p: String| format!(r"\REGISTRY\USER\{me}\{}\B\{p}", tk.0);
        let a_clsid = tk.key(r"A\CLSID");
        let a2 = tk.key(&format!(r"A\CLSID\{}", g(2)));
        let a = tk.key("A");
        // Guard khai báo sau `tk`: drop trước, xóa liên kết trước khi xóa đệ quy khóa tạm.
        let Some(_root_link) = make_link(&a_clsid, &g(11), &b(format!(r"CLSID\{}", g(11)))) else {
            // CI phải tạo được liên kết: không để test bảo mật lặng lẽ xanh.
            assert!(
                std::env::var_os("CI").is_none(),
                "CI không tạo được liên kết registry"
            );
            return;
        };
        let _child_link = make_link(
            &a2,
            "InprocServer32",
            &b(format!(r"CLSID\{}\InprocServer32", g(12))),
        )
        .unwrap();
        let owner = Sid(SRC_SID.into());
        let sources = user_class_sources(owner.clone(), tk.key("A")).unwrap();
        assert_eq!(sources.len(), 1, "không có Wow6432Node: chỉ nhánh gốc");
        let got = collect_classes(
            &sources,
            &[PathBuf::from(acme)],
            &[(PathRoot::ProgramFiles, PathBuf::from(r"C:\Program Files"))],
        )
        .unwrap();
        let names: Vec<&str> = got.items.iter().map(|i| i.item.name.as_str()).collect();
        assert_eq!(names, [a1.as_str()], "{:?}", got.skipped);
        assert!(got.items.iter().all(|i| i.owner == Some(owner.clone())));
        assert!(
            !got.items
                .iter()
                .any(|i| i.item.payload.to_string().contains("b.dll")),
            "dữ liệu của B bị đọc"
        );
        assert_eq!(
            got.skipped.get(&ClassSkip::Link),
            Some(&2),
            "{:?}",
            got.skipped
        );
        // Soát lần 6: `Wow6432Node` là liên kết → cả nguồn của user lỗi (hạ app user), không lặng lẽ bỏ nhánh.
        let _wow_link = make_link(&a, "Wow6432Node", &b("Wow6432Node".into())).unwrap();
        assert!(user_class_sources(owner, tk.key("A")).is_err());
        // Chính gốc nguồn là liên kết → từ chối.
        let _src_link = make_link(&tk.key(""), "SrcLink", &b("CLSID".into())).unwrap();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let at = format!(r"{}\SrcLink", tk.0);
        assert!(open_source_nolink(&hkcu, &at, ClassView::Native, "nguồn thử").is_err());
        let real = format!(r"{}\A", tk.0);
        assert!(open_source_nolink(&hkcu, &real, ClassView::Native, "nguồn thử").is_ok());
    }

    /// `HKLM\SOFTWARE\Classes` mở được không theo liên kết ở cả hai nhánh (máy thật không có liên kết trên đường này).
    #[test]
    fn machine_class_sources_open_without_links() {
        let s = machine_class_sources().unwrap();
        assert_eq!(s.len(), 2);
        assert!(
            s.iter()
                .all(|c| c.scope == ClassScope::Machine && c.owner.is_none())
        );
    }

    #[test]
    fn string_points_into_handles_icons_resources_and_commands() {
        let dir = r"C:\Program Files\Acme";
        for (s, want) in [
            (r"C:\Program Files\Acme\a.dll", true),
            (r#""C:\Program Files\Acme\a.exe" -x"#, true),
            (r#""C:\Program Files\Acme\a.ico",-3"#, true),
            (r"@C:\Program Files\Acme\res.dll,-101", true),
            (r"@%SystemRoot%\system32\shell32.dll,-1", false),
            (r"C:\Program Files\Acme2\a.dll", false),
            (r"C:\Windows\System32\a.dll", false),
            ("Acme Viewer", false),
            ("Apartment", false),
        ] {
            assert_eq!(string_points_into(s, dir), want, "{s}");
        }
    }

    /// COM thật 32/64 bit dưới HKLM (cần admin, ghi registry máy): chờ thử máy thật.
    #[test]
    #[ignore = "chỉ chạy trên VM: ghi HKLM\\SOFTWARE\\Classes thật (CLSID 32 và 64 bit) rồi hoàn tác"]
    fn real_hklm_registration_32_and_64() {
        let f = fix();
        let reg = ClassRegistry::machine();
        for (view, dll) in [
            (ClassView::Native, "acme.dll"),
            (ClassView::Wow32, "acme32.dll"),
        ] {
            let mut p = clsid(ClassScope::Machine, view, dll);
            p.root = r"CLSID\{7E57C1A5-0000-4000-8000-000000000001}".into();
            let env = ClassEnv {
                app_files: &f.files,
                run_id: RUN,
                install_dir: &f.install_dir,
                tree: &secure,
                host: host_machine(),
            };
            let mut recs = Vec::new();
            let o = apply_class(
                &reg,
                &p,
                None,
                &f.ctx,
                &env,
                &mut |r| {
                    recs.push(r);
                    Ok(())
                },
                &Hooks::default(),
            );
            assert_eq!(o.status, ItemStatus::Done, "{view:?}: {}", o.message);
            for r in recs.iter().rev() {
                undo_class(&reg, r, None).unwrap();
            }
            let base = reg.open_machine(view, KEY_READ).unwrap();
            assert!(exists(&base, &p.root, view).unwrap().is_none());
        }
    }

    /// `UsrClass.dat` của user không đăng nhập (SID giả, không có `HKEY_USERS\<SID>_Classes`), không bản chụp: nạp bản
    /// chép chỉ đọc, gốc `scope = user` có chủ; drop xóa bản chép; file gốc không đổi một byte. Không có file → lỗi.
    #[test]
    fn user_classes_from_hive_copy_read_only() {
        let dir = TempDir::new("tos-test-usrclass").unwrap();
        let file = dir.0.join(USR_CLASS_DAT);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        {
            let hive = RegKey::load_app_key(&file, false).unwrap();
            hive.create_subkey(r".acme").unwrap();
            hive.create_subkey(r"Wow6432Node\CLSID").unwrap();
        }
        let before = fs::read(&file).unwrap();
        let user = tos_model::UserProfile {
            sid: Sid("S-1-5-21-1-2-3-1001".into()),
            account: r"MAY\an".into(),
            profile_dir: dir.0.to_string_lossy().into_owned(),
            is_domain: false,
        };
        let uc = user_class_sources_from_snapshot(&user, None).unwrap();
        let temp = uc._temp.as_ref().unwrap().dir_path().to_path_buf();
        let s = uc.sources();
        assert_eq!(s.len(), 2);
        assert!(
            s.iter()
                .all(|c| c.scope == ClassScope::User && c.owner == Some(user.sid.clone()))
        );
        assert_eq!(s[0].view, ClassView::Native);
        assert_eq!(s[1].view, ClassView::Wow32);
        assert!(s[0].key.open_subkey_with_flags(".acme", KEY_READ).is_ok());
        drop(uc);
        assert!(!temp.exists(), "chưa xóa bản chép");
        assert_eq!(fs::read(&file).unwrap(), before, "hive gốc bị ghi");
        let gone = tos_model::UserProfile {
            profile_dir: dir.0.join("khong-co").to_string_lossy().into_owned(),
            ..user.clone()
        };
        assert!(user_class_sources_from_snapshot(&gone, None).is_err());
        let bad = tos_model::UserProfile {
            sid: Sid("S-1-5-18".into()),
            ..user
        };
        assert!(user_class_sources_from_snapshot(&bad, None).is_err());
    }

    /// Hive lớp của user không nạp được (tệp hỏng; trên máy thật: `RegLoadAppKeyW` 1009 với hive của tài khoản đã từng
    /// đăng nhập): `Err` có lý do cố định, không panic, không để lại bản chép.
    #[test]
    fn corrupt_user_hive_is_err() {
        let dir = TempDir::new("tos-test-usrclass-bad").unwrap();
        let file = dir.0.join(USR_CLASS_DAT);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, vec![0u8; 8192]).unwrap();
        let user = tos_model::UserProfile {
            sid: Sid("S-1-5-21-1-2-3-1002".into()),
            account: r"MAY\binh".into(),
            profile_dir: dir.0.to_string_lossy().into_owned(),
            is_domain: false,
        };
        let Err(e) = user_class_sources_from_snapshot(&user, None) else {
            panic!("hive hỏng phải lỗi");
        };
        assert!(is_hive_load_err(&e), "{e}");
    }

    /// Soát #241 lần 4: cổng trước `HiveCopy::of` ở nhánh bản chụp. `AppData\Local` của hồ sơ là junction (về đường
    /// tuyệt đối khác) → `Err` (đi nhánh "không đọc được lớp của user", không chép gì); `.LOG1` là liên kết → `Err`;
    /// cây thật, không có `.LOG*` → `Ok`.
    #[test]
    fn snapshot_hive_behind_junction_refused() {
        let dir = TempDir::new("tos-test-usrclass-j").unwrap();
        let junction = |link: &Path, target: &Path| {
            let ok = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "mklink /J lỗi");
        };
        // Hồ sơ thật: hive dưới `AppData\Local\Microsoft\Windows`.
        let real = dir.0.join("real");
        let hive = real.join(USR_CLASS_DAT);
        fs::create_dir_all(hive.parent().unwrap()).unwrap();
        fs::write(&hive, b"x").unwrap();
        assert!(check_snapshot_hive(&hive).is_ok());
        // Hồ sơ có `AppData\Local` là junction trỏ sang `Local` của hồ sơ thật.
        let prof = dir.0.join("prof");
        fs::create_dir_all(prof.join("AppData")).unwrap();
        junction(&prof.join(r"AppData\Local"), &real.join(r"AppData\Local"));
        let via = prof.join(USR_CLASS_DAT);
        assert!(via.is_file(), "junction phải dẫn tới hive");
        assert!(check_snapshot_hive(&via).is_err());
        assert!(check_snapshot_hive(&real.join(r"AppData\khong-co.dat")).is_err());
        let elsewhere = dir.0.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let mut log1 = hive.as_os_str().to_owned();
        log1.push(".LOG1");
        junction(Path::new(&log1), &elsewhere);
        assert!(check_snapshot_hive(&hive).is_err());
    }

    /// Lỗi của bước nạp hive (`RegLoadAppKeyW`), nhận theo mã: `ERROR_BADDB` (1009) và nhóm lỗi hive hỏng. Lỗi ánh
    /// xạ bản chụp hay chép hive không có các mã này.
    fn is_hive_load_err(e: &crate::WinError) -> bool {
        use windows::Win32::Foundation::{
            ERROR_BADDB, ERROR_NOT_REGISTRY_FILE, ERROR_REGISTRY_CORRUPT, ERROR_REGISTRY_IO_FAILED,
        };
        let crate::WinError::Io { source, .. } = e else {
            return false;
        };
        [
            ERROR_BADDB,
            ERROR_REGISTRY_CORRUPT,
            ERROR_REGISTRY_IO_FAILED,
            ERROR_NOT_REGISTRY_FILE,
        ]
        .iter()
        .any(|c| source.raw_os_error() == Some(c.0 as i32))
    }

    /// Thư mục `HiveCopy` của tiến trình này còn trong `%TEMP%` (test VM chạy một luồng: không đua với test khác).
    fn hive_copies_left() -> Vec<std::ffi::OsString> {
        let head = format!("{}{}-", crate::hive_copy::PREFIX, std::process::id());
        fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .filter(|n| n.to_string_lossy().starts_with(&head))
            .collect()
    }

    /// Hồ sơ của tài khoản `account` (phần sau `\`, không phân biệt hoa thường).
    fn profile_of(account: &str) -> tos_model::UserProfile {
        crate::profile::list_profiles()
            .unwrap()
            .into_iter()
            .map(|p| p.user)
            .find(|u| {
                u.account
                    .rsplit('\\')
                    .next()
                    .is_some_and(|a| a.eq_ignore_ascii_case(account))
            })
            .unwrap_or_else(|| panic!("không có hồ sơ của {account}"))
    }

    /// (a) User **đang đăng nhập** (user chạy test), có bản chụp VSS: đọc thẳng `HKEY_USERS\<SID>_Classes` (không chép
    /// hive), có gốc Classes, liệt kê được; không để lại bản chép.
    #[test]
    #[ignore = "chỉ chạy trên VM/máy thật: cần admin (VSS) để chụp ổ hệ thống"]
    fn vm_user_classes_of_logged_in_user() {
        let me = crate::profile::current_user_sid().unwrap();
        let user = crate::profile::list_profiles()
            .unwrap()
            .into_iter()
            .map(|p| p.user)
            .find(|u| u.sid.0 == me)
            .unwrap();
        let snap = crate::vss::Snapshot::create_with(
            &[Path::new(&user.profile_dir)],
            &crate::vss::SnapshotOptions::default(),
            &mut |_| {},
        )
        .unwrap();
        let uc = user_class_sources_from_snapshot(&user, Some(&snap)).unwrap();
        assert!(
            uc._temp.is_none(),
            "user đang đăng nhập phải đọc HKEY_USERS\\<SID>_Classes (phiên chạy test chưa nạp hive lớp?)"
        );
        assert!(!uc.sources().is_empty());
        assert!(
            uc.sources()
                .iter()
                .all(|c| c.owner.as_ref() == Some(&user.sid))
        );
        // Đọc được: liệt kê gốc (đuôi tệp, CLSID...) không lỗi.
        collect_classes(uc.sources(), &[PathBuf::from(r"C:\khong-co-app")], &[]).unwrap();
        drop(uc);
        drop(snap);
        assert!(hive_copies_left().is_empty());
    }

    /// (b) User **đã từng đăng nhập rồi đăng xuất** (`TOS_VM_SIGNED_OUT_USER=<tên tài khoản>`; không phải tài khoản chỉ
    /// tạo bằng `CreateProfile`), có bản chụp VSS: chép `UsrClass.dat` từ bản chụp rồi nạp. Đọc được, hoặc `Err` sạch:
    /// không để lại bản chép, không nạp hive lớp vào `HKEY_USERS`.
    ///
    /// Kỳ vọng tạm do lỗi `RegLoadAppKeyW` 1009 với hive nhiều security descriptor. Khi việc sửa đường nạp hive chung
    /// (làn W) gộp, đổi thành: đọc được.
    #[test]
    #[ignore = "chỉ chạy trên máy thật: cần admin (VSS) và tài khoản đã đăng nhập rồi đăng xuất (TOS_VM_SIGNED_OUT_USER)"]
    fn vm_user_classes_of_signed_out_user() {
        let account = std::env::var("TOS_VM_SIGNED_OUT_USER")
            .expect("đặt TOS_VM_SIGNED_OUT_USER=<tên tài khoản đã đăng nhập rồi đăng xuất>");
        let user = profile_of(&account);
        let hku = RegKey::predef(winreg::enums::HKEY_USERS);
        let classes = format!("{}_Classes", user.sid.0);
        assert!(
            hku.open_subkey_with_flags(&classes, KEY_READ).is_err(),
            "tài khoản phải đăng xuất (hive lớp chưa nạp)"
        );
        assert!(
            Path::new(&user.profile_dir).join(USR_CLASS_DAT).is_file(),
            "tài khoản phải từng đăng nhập (có UsrClass.dat)"
        );
        let snap = crate::vss::Snapshot::create_with(
            &[Path::new(&user.profile_dir)],
            &crate::vss::SnapshotOptions::default(),
            &mut |_| {},
        )
        .unwrap();
        match user_class_sources_from_snapshot(&user, Some(&snap)) {
            Ok(uc) => {
                assert!(uc._temp.is_some(), "phải là bản chép từ bản chụp");
                assert!(!uc.sources().is_empty());
                collect_classes(uc.sources(), &[PathBuf::from(r"C:\khong-co-app")], &[]).unwrap();
            }
            // TODO(hive-1009): đổi kỳ vọng thành đọc được (kỳ vọng tạm, không phải hành vi mong muốn).
            Err(e) if is_hive_load_err(&e) => {
                eprintln!("không đọc được hive lớp (kỳ vọng tạm, hive-1009): {e}");
            }
            // Lỗi ánh xạ bản chụp, liên kết hay chép hive: trượt.
            Err(e) => panic!("lỗi ngoài nhóm lỗi nạp hive: {e}"),
        }
        drop(snap);
        assert!(hive_copies_left().is_empty(), "còn bản chép hive");
        assert!(
            hku.open_subkey_with_flags(&classes, KEY_READ).is_err(),
            "không được nạp hive lớp vào HKEY_USERS"
        );
    }
}
