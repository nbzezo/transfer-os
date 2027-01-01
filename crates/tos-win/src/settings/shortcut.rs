//! Shortcut `.lnk` của app tầng B trong Start Menu hoặc Desktop (P5-1; ADR 0014 mục 2, 5).
//!
//! [`ShortcutApplier`] (`impl Applier`, `name() == "shortcut"`) đọc `SettingItem.payload` bằng
//! `common::decode` (hỏng → `Failed`, không lộ nội dung), lấy `run_id`, `app_files`,
//! `install_dir` từ `ApplyContext`, ghi mỗi [`ShortcutRecord`] thành một
//! `JournalAction::Setting { kind: Shortcut, name, undo }` **trước** bước tạo tương ứng. Lõi
//! đăng ký vào `setting_appliers()` (PR C, ADR 0014 "Chia việc cài đặt").
//!
//! - Thu (máy nguồn, chỉ đọc): [`collect_shortcuts`] duyệt thư mục vị trí trên bản chụp (không đi
//!   vào junction/symlink), đọc mỗi `.lnk` bằng `IPersistFile::Load(STGM_READ)` và **không** gọi
//!   `IShellLink::Resolve`. Chỉ thu shortcut có đích là file nằm trong một thư mục cài; đích, thư
//!   mục làm việc, biểu tượng đổi sang `LogicalPath`, đối số tách thành token (ADR mục 2.1); không
//!   đổi được → không thu (đếm theo lý do). Không phải trait `Collector` (chốt sau phản biện).
//! - Áp (máy đích): `user_*` trong phiên user đích (vị trí giải bằng `SHGetKnownFolderPath` của
//!   phiên đang chạy, nên Desktop chuyển hướng OneDrive vẫn đúng), `common_*` bằng quyền admin.
//!   Kiểm vai trò bằng `guard::check_role`: đích `Code`, biểu tượng `Resource`, thư mục làm việc
//!   `Dir`, token `path` `ArgPath`. Shortcut không chạy quyền cao: không kiểm mục 2.2a.
//! - Mọi thao tác file đi qua **handle** (bài học TOCTOU của W1): thư mục vị trí (đường dẫn
//!   `SHGetKnownFolderPath` lúc áp, ghi vào bản ghi) mở **từ gốc ổ**, từng cấp không đi theo liên
//!   kết và giữ handle (không chia sẻ xóa); cấp nào là junction/symlink — kể cả chính thư mục vị
//!   trí — → `Failed` khi áp, lỗi khi hoàn tác ([`open_location`]). Từ đó mỗi cấp mở/tạo bằng
//!   `nofollow`, giữ handle; bản ghi file **trước**, rồi file tạm tạo tương đối handle thư mục cha
//!   (`FILE_CREATE`; tên đã có → `Failed`, không ghi gì vào đó); đổi tên tạm → đích không ghi đè
//!   **trên chính handle file tạm** (`FileRenameInformation`, `RootDirectory` = handle thư mục cha).
//! - Hoàn tác: mở đích bằng `nofollow`, băm **từ chính handle đó** (mở không chia sẻ ghi/xóa), khớp
//!   thì xóa đúng handle đó (`nofollow::delete_opened`); thư mục rỗng cũng xóa qua handle. File tạm
//!   chỉ xóa khi rỗng hay đúng băm `.lnk` đầy đủ (từ chính handle); khác (ghi dở, của bên khác) →
//!   giữ.
//! - Giới hạn đã biết (ADR mục 5): hồ sơ user hay Desktop đi qua junction thật → `Failed` ("thư mục
//!   vị trí là liên kết").
//! - Phần COM (`IShellLinkW`) và vị trí đi qua trait [`LinkShell`] để test logic bằng bản giả; bản
//!   thật là [`Win32Shell`].
//! - Log chỉ mã mục, loại và tên (ADR 0008): không log đối số, mô tả, đường dẫn.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::name::eq_name;
use tos_model::{
    Applier, ApplyContext, ApplyPhase, Item, ItemData, ItemKind, ItemResult, ItemStatus, Journal,
    JournalAction, JournalEntry, LogicalPath, MAX_SETTING_PAYLOAD, ModelError, PathRoot,
    SettingItem, SettingKind, Sid,
};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, NtCreateFile, NtSetInformationFile,
};
use windows::Win32::Foundation::{
    HANDLE, OBJ_CASE_INSENSITIVE, PROPERTYKEY, RPC_E_CHANGED_MODE, RtlNtStatusToDosError,
    UNICODE_STRING,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_MODE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_DATA, FileAttributeTagInfo,
    GetFileInformationByHandleEx, SYNCHRONIZE,
};
use windows::Win32::System::Com::StructuredStorage::{PROPVARIANT, PropVariantClear};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize, IPersistFile, STGM_READ,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::System::Variant::VT_LPWSTR;
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_Programs, FOLDERID_PublicDesktop,
    IShellLinkW, KF_FLAG_DEFAULT, SHGetKnownFolderPath, SHStrDupW, ShellLink,
};
use windows::Win32::UI::WindowsAndMessaging::SHOW_WINDOW_CMD;
use windows::core::{GUID, HSTRING, Interface};

use super::common::{decode, encode, setting_of, target_user, to_result, undo_of};
use super::guard::{Role, RoleError, check_role, join_args, normalize_path};
use super::service::{ArgToken, arg_tokens, expand_env, is_under, marker_for, to_logical};
use crate::nofollow::{Open, delete_opened, list_children, open_child, split_volume};
use crate::walk::SHARE_ALL;
use crate::{Ctx, WinError};

/// snake_case của `SettingKind::Shortcut` = `ShortcutApplier::name()` = `JournalEntry::owner`.
pub const NAME: &str = "shortcut";
/// Độ dài tối đa (ký tự) của `rel`.
const MAX_REL_CHARS: usize = 260;
/// `INFOTIPSIZE`: độ dài tối đa của mô tả shortcut.
const MAX_DESCRIPTION_CHARS: usize = 1024;
/// Độ dài tối đa của AppUserModelID.
const MAX_AUMID_CHARS: usize = 128;
/// Bộ đệm chuỗi đọc từ `IShellLinkW` (ký tự).
const LINK_BUF: usize = 32_768;
/// Trần duyệt mỗi vị trí khi thu: số mục và độ sâu thư mục.
const MAX_WALK_ENTRIES: usize = 20_000;
const MAX_WALK_DEPTH: usize = 16;
/// `PKEY_AppUserModel_ID` (`propkey.h`).
const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0x9f4c2855_9f79_4b39_a8d0_e1d42de1d5f3),
    pid: 5,
};
/// `show_cmd` hợp lệ: `SW_SHOWNORMAL`, `SW_SHOWMAXIMIZED`, `SW_SHOWMINNOACTIVE` (ba giá trị hộp
/// thoại thuộc tính shortcut cho chọn).
const SHOW_CMDS: [i32; 3] = [1, 3, 7];

// ---------------------------------------------------------------------------------------------
// Payload và undo (ADR 0014 mục 5)
// ---------------------------------------------------------------------------------------------

/// Vị trí của shortcut (ADR 0014 mục 5).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutLocation {
    /// `FOLDERID_Programs` của user.
    UserStartMenu,
    /// `FOLDERID_Desktop` của user (có thể chuyển hướng OneDrive).
    UserDesktop,
    /// `FOLDERID_CommonPrograms`.
    CommonStartMenu,
    /// `FOLDERID_PublicDesktop`.
    CommonDesktop,
}

impl ShortcutLocation {
    /// Vị trí của user (`owner` = SID nguồn, `context = User`); không thì của máy (`Admin`).
    pub fn is_user(self) -> bool {
        matches!(self, Self::UserStartMenu | Self::UserDesktop)
    }

    fn folder_id(self) -> GUID {
        match self {
            Self::UserStartMenu => FOLDERID_Programs,
            Self::UserDesktop => FOLDERID_Desktop,
            Self::CommonStartMenu => FOLDERID_CommonPrograms,
            Self::CommonDesktop => FOLDERID_PublicDesktop,
        }
    }

    fn shown(self) -> &'static str {
        match self {
            Self::UserStartMenu => "menu Start của bạn",
            Self::UserDesktop => "màn hình nền của bạn",
            Self::CommonStartMenu => "menu Start chung",
            Self::CommonDesktop => "màn hình nền chung",
        }
    }
}

/// Biểu tượng: file theo gốc máy nguồn và chỉ số tài nguyên.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ShortcutIcon {
    pub path: LogicalPath,
    pub index: i32,
}

/// Payload của một shortcut (ADR 0014 mục 5). JSON mẫu:
///
/// ```json
/// {"location":"user_start_menu","rel":"Acme\\Acme.lnk",
///  "target":{"root":{"kind":"program_files"},"rel":"Acme\\Acme.exe"},"arguments":[],
///  "working_dir":{"root":{"kind":"program_files"},"rel":"Acme"},
///  "icon":{"path":{"root":{"kind":"program_files"},"rel":"Acme\\Acme.exe"},"index":0},
///  "description":"Acme","show_cmd":1,"hotkey":0,"app_user_model_id":null}
/// ```
///
/// - `rel`: đường dẫn tương đối trong vị trí, kiểm như `LogicalPath::rel`, kết thúc `.lnk`; cũng
///   là `SettingItem.name`.
/// - `arguments`: token (ADR mục 2.1), applier dựng chuỗi bằng `guard::join_args`.
/// - `show_cmd` ∈ {1, 3, 7}; `hotkey` là giá trị `IShellLink::GetHotkey`.
///
/// `Debug` không in `arguments`, `description` (có thể chứa token; ADR 0014 mục 2.7).
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ShortcutPayload {
    pub location: ShortcutLocation,
    pub rel: String,
    pub target: LogicalPath,
    pub arguments: Vec<ArgToken>,
    pub working_dir: Option<LogicalPath>,
    pub icon: Option<ShortcutIcon>,
    pub description: String,
    pub show_cmd: i32,
    pub hotkey: u16,
    pub app_user_model_id: Option<String>,
}

impl fmt::Debug for ShortcutPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShortcutPayload")
            .field("location", &self.location)
            .field("rel", &self.rel)
            .field("target", &self.target)
            .field(
                "arguments",
                &format_args!("<ẩn {} token>", self.arguments.len()),
            )
            .field("working_dir", &self.working_dir)
            .field("icon", &self.icon)
            .field("description", &"<ẩn>")
            .field("show_cmd", &self.show_cmd)
            .field("hotkey", &self.hotkey)
            .field("app_user_model_id", &self.app_user_model_id)
            .finish()
    }
}

/// Bản ghi file `.lnk` do applier tạo: `{"root":"C:\\Users\\a\\…\\Programs","path":"Acme\\Acme.lnk",
/// "temp":"Acme\\~tos-<run_id>.lnk.tmp","blake3":"<64 hex>"}`. `root` là thư mục vị trí đã giải
/// lúc áp (hoàn tác có thể chạy ở phiên khác, không giải lại được), `path`/`temp` tương đối `root`.
/// Không có trường bí mật.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ShortcutUndo {
    pub root: String,
    pub path: String,
    pub temp: String,
    pub blake3: String,
    /// Thư mục cài của app (như bản ghi sở hữu gốc): hoàn tác qua phiên user lỗi thì lõi giữ thư mục này
    /// (ADR 0014 mục 2.4; C3). Bản ghi cũ không có trường → rỗng.
    #[serde(default)]
    pub install_dir: String,
}

/// Bản ghi một thư mục cha applier tạo (ghi trước khi tạo): `{"root":"…","dir":"Acme"}`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ShortcutDirUndo {
    pub root: String,
    pub dir: String,
    /// Thư mục cài của app (như bản ghi sở hữu gốc): hoàn tác qua phiên user lỗi thì lõi giữ thư mục này
    /// (ADR 0014 mục 2.4; C3). Bản ghi cũ không có trường → rỗng.
    #[serde(default)]
    pub install_dir: String,
}

/// Một bản ghi journal của shortcut, phân biệt theo trường (`path`/`dir`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum ShortcutRecord {
    File(ShortcutUndo),
    Dir(ShortcutDirUndo),
}

fn invalid(msg: impl Into<String>) -> ModelError {
    ModelError::Other(msg.into())
}

fn bad_payload() -> ModelError {
    invalid("Dữ liệu lối tắt trong gói không hợp lệ, nên Transfer OS không tạo lối tắt này.")
}

/// `rel` tương đối hợp lệ như `LogicalPath::rel` (không rỗng), trần độ dài.
fn check_rel(rel: &str) -> Result<(), ModelError> {
    if rel.is_empty() || rel.chars().count() > MAX_REL_CHARS || rel.chars().any(char::is_control) {
        return Err(bad_payload());
    }
    LogicalPath::new(PathRoot::ProgramData, rel).map_err(|_| bad_payload())?;
    Ok(())
}

fn is_lnk(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
}

fn check_aumid(id: &str) -> bool {
    let n = id.chars().count();
    (1..=MAX_AUMID_CHARS).contains(&n) && !id.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl ShortcutPayload {
    /// Kiểm payload (manifest không tin cậy). Lỗi không chứa dữ liệu của payload.
    pub fn validate(&self) -> Result<(), ModelError> {
        check_rel(&self.rel)?;
        if !is_lnk(&self.rel) {
            return Err(bad_payload());
        }
        let paths = std::iter::once(&self.target)
            .chain(self.working_dir.as_ref())
            .chain(self.icon.as_ref().map(|i| &i.path))
            .chain(self.arguments.iter().filter_map(|a| match a {
                ArgToken::Path { path } => Some(path),
                ArgToken::Text { .. } => None,
            }));
        for p in paths {
            p.validate().map_err(|_| bad_payload())?;
        }
        let text_ok = self.arguments.iter().all(|a| match a {
            ArgToken::Text { value } => !value.contains('\0'),
            ArgToken::Path { .. } => true,
        });
        let ok = text_ok
            && self.description.chars().count() <= MAX_DESCRIPTION_CHARS
            && !self.description.contains('\0')
            && SHOW_CMDS.contains(&self.show_cmd)
            && self.app_user_model_id.as_deref().is_none_or(check_aumid);
        ok.then_some(()).ok_or_else(bad_payload)
    }
}

/// Tên file tạm của lần chạy: `~tos-<run_id>.lnk.tmp`.
fn temp_name(run_id: &str) -> String {
    format!("~tos-{run_id}.lnk.tmp")
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `root` tuyệt đối ở dạng thường của guard W0.
fn check_root(root: &str) -> Result<(), ModelError> {
    normalize_path(root)
        .filter(|c| c.len() >= 2 && !root.contains(['%', '"']))
        .map(|_| ())
        .ok_or_else(|| invalid("bản ghi hoàn tác lối tắt bị hỏng"))
}

impl ShortcutRecord {
    /// Kiểm bản ghi trước khi đụng đĩa.
    pub fn validate(&self) -> Result<(), ModelError> {
        let broken = || invalid("bản ghi hoàn tác lối tắt bị hỏng");
        match self {
            Self::File(u) => {
                check_root(&u.root)?;
                check_rel(&u.path).map_err(|_| broken())?;
                check_rel(&u.temp).map_err(|_| broken())?;
                let parent = |s: &str| Path::new(s).parent().map(Path::to_path_buf);
                let temp_file = Path::new(&u.temp)
                    .file_name()
                    .and_then(OsStr::to_str)
                    .unwrap_or_default();
                let ok = is_lnk(&u.path)
                    && parent(&u.path) == parent(&u.temp)
                    && temp_file.starts_with("~tos-")
                    && temp_file.ends_with(".lnk.tmp")
                    && is_hex64(&u.blake3);
                ok.then_some(()).ok_or_else(broken)
            }
            Self::Dir(d) => {
                check_root(&d.root)?;
                check_rel(&d.dir).map_err(|_| broken())
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// COM: dựng và đọc `.lnk`
// ---------------------------------------------------------------------------------------------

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

/// Nội dung một `.lnk` đã giải trên máy đích, để dựng bằng `IShellLinkW`. `Debug` không in đối
/// số và mô tả.
#[derive(Clone, PartialEq)]
pub struct LinkSpec {
    pub target: PathBuf,
    /// Chuỗi đối số đã dựng (`guard::join_args`).
    pub arguments: String,
    pub working_dir: Option<PathBuf>,
    pub icon: Option<(PathBuf, i32)>,
    pub description: String,
    pub show_cmd: i32,
    pub hotkey: u16,
    pub app_user_model_id: Option<String>,
}

impl fmt::Debug for LinkSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkSpec")
            .field("show_cmd", &self.show_cmd)
            .field("hotkey", &self.hotkey)
            .finish_non_exhaustive()
    }
}

/// Phần phụ thuộc shell của applier: thư mục vị trí của phiên đang chạy và dựng `.lnk`.
pub trait LinkShell {
    /// Thư mục thật của vị trí trong phiên đang chạy (`SHGetKnownFolderPath`).
    fn location_dir(&self, location: ShortcutLocation) -> Result<PathBuf, ModelError>;
    /// Dựng `.lnk` vào `dest` (file có sẵn, ghi đè) bằng `IShellLinkW` + `IPersistFile::Save`.
    fn write_link(&self, dest: &Path, link: &LinkSpec) -> Result<(), ModelError>;
}

/// Shell thật.
#[derive(Clone, Copy, Debug, Default)]
pub struct Win32Shell;

fn known_folder(id: &GUID) -> crate::Result<PathBuf> {
    // SAFETY: `id` is a static GUID; a null token means the current process (session) token. On
    // success the shell returns a CoTaskMemAlloc'ed NUL-terminated string.
    let p =
        unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.ctx("SHGetKnownFolderPath")?;
    // SAFETY: `p` is a valid NUL-terminated wide string returned by the API above.
    let s = unsafe { p.to_string() };
    // SAFETY: `p` was allocated by the shell with CoTaskMemAlloc; freed once, not used afterwards.
    unsafe { CoTaskMemFree(Some(p.0 as *const _)) };
    s.map(PathBuf::from)
        .map_err(|_| WinError::Invalid("đường dẫn thư mục vị trí lối tắt không hợp lệ".into()))
}

fn new_link() -> crate::Result<IShellLinkW> {
    // SAFETY: standard in-process COM activation of the shell link class on an initialised thread.
    unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }.ctx("tạo ShellLink")
}

impl LinkShell for Win32Shell {
    fn location_dir(&self, location: ShortcutLocation) -> Result<PathBuf, ModelError> {
        Ok(known_folder(&location.folder_id())?)
    }

    fn write_link(&self, dest: &Path, link: &LinkSpec) -> Result<(), ModelError> {
        let _com = ThreadCom::init()?;
        let sl = new_link()?;
        // SAFETY: every argument is a live HSTRING or plain value for the duration of each call.
        unsafe {
            sl.SetPath(&HSTRING::from(link.target.as_os_str()))
                .ctx("đặt đích lối tắt")?;
            sl.SetArguments(&HSTRING::from(link.arguments.as_str()))
                .ctx("đặt đối số lối tắt")?;
            if let Some(dir) = &link.working_dir {
                sl.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))
                    .ctx("đặt thư mục làm việc")?;
            }
            if let Some((icon, index)) = &link.icon {
                sl.SetIconLocation(&HSTRING::from(icon.as_os_str()), *index)
                    .ctx("đặt biểu tượng")?;
            }
            sl.SetDescription(&HSTRING::from(link.description.as_str()))
                .ctx("đặt mô tả")?;
            sl.SetShowCmd(SHOW_WINDOW_CMD(link.show_cmd))
                .ctx("đặt cách mở cửa sổ")?;
            sl.SetHotkey(link.hotkey).ctx("đặt phím tắt")?;
        }
        if let Some(id) = &link.app_user_model_id {
            let store: IPropertyStore = sl.cast().ctx("IPropertyStore của lối tắt")?;
            // Như `InitPropVariantFromString`: chuỗi cấp bằng bộ nhớ COM (SHStrDupW), xóa bằng
            // PropVariantClear sau khi đặt.
            // SAFETY: the HSTRING is live for the call; SHStrDupW returns a CoTaskMem copy.
            let copy =
                unsafe { SHStrDupW(&HSTRING::from(id.as_str())) }.ctx("chép AppUserModelID")?;
            let mut pv = PROPVARIANT::default();
            // SAFETY: `pv` is zeroed; we tag it VT_LPWSTR and hand it the CoTaskMem string, which
            // PropVariantClear frees exactly once below (the store copies the value in SetValue).
            let r = unsafe {
                let inner = &mut *pv.Anonymous.Anonymous;
                inner.vt = VT_LPWSTR;
                inner.Anonymous.pwszVal = copy;
                let r = store
                    .SetValue(&PKEY_APP_USER_MODEL_ID, &pv)
                    .and_then(|()| store.Commit());
                let _ = PropVariantClear(&mut pv);
                r
            };
            r.ctx("đặt AppUserModelID")?;
        }
        let pf: IPersistFile = sl.cast().ctx("IPersistFile của lối tắt")?;
        // SAFETY: the HSTRING is live for the call; `dest` is an existing file we may overwrite.
        unsafe { pf.Save(&HSTRING::from(dest.as_os_str()), true) }.ctx("ghi tệp lối tắt")?;
        Ok(())
    }
}

/// Nội dung `.lnk` đọc từ bản chụp (máy nguồn), chưa kiểm.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct RawLink {
    /// Đường dẫn file đích (`GetPath`); rỗng = đích không phải file (URL, mục shell).
    pub target: String,
    pub arguments: String,
    pub working_dir: String,
    /// Chưa giải biến môi trường (`GetIconLocation` trả nguyên).
    pub icon_path: String,
    pub icon_index: i32,
    pub description: String,
    pub show_cmd: i32,
    pub hotkey: u16,
    pub app_user_model_id: Option<String>,
}

impl fmt::Debug for RawLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawLink").finish_non_exhaustive()
    }
}

fn wide_str(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// Đọc `.lnk` chỉ đọc: `IPersistFile::Load(STGM_READ)`, không `Resolve`.
pub(crate) fn read_link(path: &Path) -> crate::Result<RawLink> {
    let _com = ThreadCom::init()?;
    let sl = new_link()?;
    let pf: IPersistFile = sl.cast().ctx("IPersistFile của lối tắt")?;
    // SAFETY: the HSTRING is live for the call; STGM_READ opens the file read-only.
    unsafe { pf.Load(&HSTRING::from(path.as_os_str()), STGM_READ) }.ctx("đọc tệp lối tắt")?;
    let mut buf = vec![0u16; LINK_BUF];
    let mut raw = RawLink::default();
    // SAFETY: each call writes at most `buf.len()` units into the live buffer; a null find-data
    // pointer is allowed; `icon_index` is an out-param.
    unsafe {
        buf.fill(0);
        // S_FALSE (không có đường dẫn file) cũng là Ok: bộ đệm rỗng.
        sl.GetPath(&mut buf, std::ptr::null_mut(), 0)
            .ctx("đọc đích lối tắt")?;
        raw.target = wide_str(&buf);
        buf.fill(0);
        sl.GetArguments(&mut buf).ctx("đọc đối số lối tắt")?;
        raw.arguments = wide_str(&buf);
        buf.fill(0);
        sl.GetWorkingDirectory(&mut buf)
            .ctx("đọc thư mục làm việc")?;
        raw.working_dir = wide_str(&buf);
        buf.fill(0);
        sl.GetIconLocation(&mut buf, &mut raw.icon_index)
            .ctx("đọc biểu tượng")?;
        raw.icon_path = wide_str(&buf);
        buf.fill(0);
        sl.GetDescription(&mut buf).ctx("đọc mô tả")?;
        raw.description = wide_str(&buf);
        raw.show_cmd = sl.GetShowCmd().ctx("đọc cách mở cửa sổ")?.0;
        raw.hotkey = sl.GetHotkey().ctx("đọc phím tắt")?;
    }
    if let Ok(store) = sl.cast::<IPropertyStore>() {
        // SAFETY: the key is a static PROPERTYKEY; the returned PROPVARIANT is cleared once below.
        if let Ok(mut pv) = unsafe { store.GetValue(&PKEY_APP_USER_MODEL_ID) } {
            // SAFETY: reading the tag of an initialised PROPVARIANT; the string pointer is only
            // read when the tag says VT_LPWSTR.
            unsafe {
                let inner = &pv.Anonymous.Anonymous;
                if inner.vt == VT_LPWSTR && !inner.Anonymous.pwszVal.is_null() {
                    raw.app_user_model_id = inner.Anonymous.pwszVal.to_string().ok();
                }
                let _ = PropVariantClear(&mut pv);
            }
        }
    }
    Ok(raw)
}

// ---------------------------------------------------------------------------------------------
// Thu (máy nguồn, chỉ đọc)
// ---------------------------------------------------------------------------------------------

/// Lý do không thu một `.lnk` (đếm, không kèm nội dung).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShortcutSkip {
    /// Không đọc được (`IPersistFile::Load` lỗi, tên không phải Unicode).
    Unreadable,
    /// Đích không phải file (URL, mục shell, thư mục).
    NotFile,
    /// Đích không nằm trong thư mục cài nào được hỏi (không phải của app).
    NotApp,
    /// Đích, thư mục làm việc, biểu tượng hay token trông như đường dẫn không đổi được sang
    /// `LogicalPath`.
    Unconvertible,
    /// Thư mục làm việc hay biểu tượng nằm ngoài thư mục cài (applier sẽ từ chối).
    OutsideInstall,
    /// Giá trị không qua `ShortcutPayload::validate` (mô tả quá dài, AppUserModelID lạ...).
    Invalid,
    /// Vượt trần duyệt (số mục, độ sâu) của vị trí.
    WalkLimit,
}

/// Một shortcut đã thu: mục cài đặt, user sở hữu (`user_*`) và thư mục cài mà đích trỏ vào (để
/// P5-1b gắn vào app).
#[derive(Clone, Debug, PartialEq)]
pub struct ShortcutFound {
    pub owner: Option<Sid>,
    pub item: SettingItem,
    pub install_dir: PathBuf,
}

/// Kết quả thu shortcut của máy nguồn.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShortcutCollection {
    pub items: Vec<ShortcutFound>,
    /// Tên (`rel`) shortcut bị bỏ vì payload vượt `MAX_SETTING_PAYLOAD` (ADR 0014 mục 2.6).
    pub too_large: Vec<String>,
    /// Số shortcut không thu, theo lý do.
    pub skipped: BTreeMap<ShortcutSkip, u32>,
}

impl ShortcutCollection {
    fn skip(&mut self, why: ShortcutSkip) {
        *self.skipped.entry(why).or_default() += 1;
    }
}

fn env_lookup(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// `path` nằm trong hoặc bằng `dir` (theo thành phần, không phân biệt hoa thường theo bậc chặt
/// của `tos_model::name`; P6-3).
fn within_or_equal(path: &str, dir: &str) -> bool {
    let trim = |s: &str| s.trim_end_matches('\\').to_string();
    eq_name(&trim(path), &trim(dir)) || is_under(path, dir)
}

/// Thư mục cài sâu nhất chứa `path`.
fn owning_install_dir<'a>(path: &str, install_dirs: &'a [PathBuf]) -> Option<&'a PathBuf> {
    install_dirs
        .iter()
        .filter(|d| is_under(path, &d.to_string_lossy()))
        .max_by_key(|d| d.components().count())
}

/// `RawLink` → payload (hàm thuần). `Err` = lý do không thu.
pub(crate) fn to_payload(
    raw: &RawLink,
    location: ShortcutLocation,
    rel: &str,
    install_dirs: &[PathBuf],
    source_roots: &[(PathRoot, PathBuf)],
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<(ShortcutPayload, PathBuf), ShortcutSkip> {
    if raw.target.trim().is_empty() {
        return Err(ShortcutSkip::NotFile);
    }
    let dir = owning_install_dir(&raw.target, install_dirs).ok_or(ShortcutSkip::NotApp)?;
    let dir_s = dir.to_string_lossy();
    let target = to_logical(&raw.target, source_roots).ok_or(ShortcutSkip::Unconvertible)?;
    let arguments = arg_tokens(&raw.arguments, source_roots).ok_or(ShortcutSkip::Unconvertible)?;
    let working_dir = match raw.working_dir.trim() {
        "" => None,
        w => {
            let w = expand_env(w, lookup);
            let path = to_logical(&w, source_roots).ok_or(ShortcutSkip::Unconvertible)?;
            if !within_or_equal(&w, &dir_s) {
                return Err(ShortcutSkip::OutsideInstall);
            }
            Some(path)
        }
    };
    let icon = match raw.icon_path.trim() {
        "" => None,
        i => {
            let i = expand_env(i, lookup);
            let path = to_logical(&i, source_roots).ok_or(ShortcutSkip::Unconvertible)?;
            if !is_under(&i, &dir_s) {
                return Err(ShortcutSkip::OutsideInstall);
            }
            Some(ShortcutIcon {
                path,
                index: raw.icon_index,
            })
        }
    };
    let show_cmd = if SHOW_CMDS.contains(&raw.show_cmd) {
        raw.show_cmd
    } else {
        1
    };
    let p = ShortcutPayload {
        location,
        rel: rel.to_string(),
        target,
        arguments,
        working_dir,
        icon,
        description: raw.description.clone(),
        show_cmd,
        hotkey: raw.hotkey,
        app_user_model_id: raw.app_user_model_id.clone(),
    };
    p.validate().map_err(|_| ShortcutSkip::Invalid)?;
    Ok((p, dir.clone()))
}

/// Mọi `.lnk` dưới `root` (không đi vào junction/symlink), kèm `rel` dùng `\`.
fn walk_links(root: &Path, out: &mut ShortcutCollection) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, rel, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            seen += 1;
            if seen > MAX_WALK_ENTRIES {
                out.skip(ShortcutSkip::WalkLimit);
                return found;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let Some(name) = e.file_name().to_str().map(str::to_string) else {
                if is_lnk(&e.file_name().to_string_lossy()) {
                    out.skip(ShortcutSkip::Unreadable);
                }
                continue;
            };
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}\\{name}")
            };
            if ft.is_dir() {
                if depth + 1 >= MAX_WALK_DEPTH {
                    out.skip(ShortcutSkip::WalkLimit);
                } else {
                    stack.push((e.path(), child, depth + 1));
                }
            } else if ft.is_file() && is_lnk(&name) {
                found.push((e.path(), child));
            }
        }
    }
    found.sort_by(|a, b| a.1.cmp(&b.1));
    found
}

/// Thu shortcut của app trên máy nguồn (chỉ đọc; ADR 0014 mục 2.5, 5).
///
/// - `locations`: `(vị trí, SID nguồn với user_*/None với common_*, thư mục gốc của vị trí trên
///   bản chụp)`. Vị trí `user_*` thiếu SID (hay `common_*` có SID) → bỏ cả vị trí.
/// - `install_dirs`: thư mục cài của các app (đường dẫn máy nguồn); chỉ thu shortcut có đích nằm
///   trong một thư mục đó, gắn với thư mục **sâu nhất**.
/// - `source_roots`: bảng gốc của máy nguồn để đổi đường dẫn sang `LogicalPath` (gồm
///   `Profile(SID)` cho app cài theo user).
///
/// Đọc mỗi `.lnk` bằng `IPersistFile::Load(STGM_READ)`, không `Resolve`. Thư mục vị trí không có
/// hay không đọc được → bỏ qua (không lỗi). `Err` chỉ khi không khởi tạo được COM.
pub fn collect_shortcuts(
    locations: &[(ShortcutLocation, Option<Sid>, PathBuf)],
    install_dirs: &[PathBuf],
    source_roots: &[(PathRoot, PathBuf)],
) -> crate::Result<ShortcutCollection> {
    let mut out = ShortcutCollection::default();
    if install_dirs.is_empty() {
        return Ok(out);
    }
    let _com = ThreadCom::init()?;
    for (location, owner, root) in locations {
        if location.is_user() != owner.is_some() {
            tracing::warn!(location = ?location, "shortcut location owner mismatch, skipped");
            continue;
        }
        for (file, rel) in walk_links(root, &mut out) {
            let Ok(raw) = read_link(&file) else {
                out.skip(ShortcutSkip::Unreadable);
                continue;
            };
            let (payload, install_dir) = match to_payload(
                &raw,
                *location,
                &rel,
                install_dirs,
                source_roots,
                &env_lookup,
            ) {
                Ok(x) => x,
                Err(why) => {
                    out.skip(why);
                    continue;
                }
            };
            let size = serde_json::to_vec(&payload).map_or(usize::MAX, |v| v.len());
            if size > MAX_SETTING_PAYLOAD {
                out.too_large.push(rel);
                continue;
            }
            let Ok(payload) = encode(&payload) else {
                out.skip(ShortcutSkip::Invalid);
                continue;
            };
            out.items.push(ShortcutFound {
                owner: owner.clone(),
                item: SettingItem {
                    kind: SettingKind::Shortcut,
                    name: rel,
                    payload,
                    streams: vec![],
                },
                install_dir,
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Thao tác file theo handle
// ---------------------------------------------------------------------------------------------

/// Chia sẻ của handle thư mục đang giữ: không ai đổi tên/xóa được nó (không `FILE_SHARE_DELETE`).
const HOLD_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;

fn io_kind(e: &WinError) -> Option<ErrorKind> {
    match e {
        WinError::Io { source, .. } => Some(source.kind()),
        _ => None,
    }
}

fn is_not_found(e: &WinError) -> bool {
    io_kind(e) == Some(ErrorKind::NotFound)
}

/// Gặp liên kết (junction/symlink/reparse point) ở một cấp.
fn is_link(e: &WinError) -> bool {
    matches!(e, WinError::Invalid(_))
}

/// Tên các cấp của một `rel` đã kiểm.
fn names(rel: &str) -> Vec<&OsStr> {
    Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect()
}

/// Đổi tên file đang mở `file` (có quyền `DELETE`) thành `name` trong thư mục `dir`, **không ghi
/// đè** (đã có, kể cả liên kết cùng tên → `ErrorKind::AlreadyExists`). Theo handle: không mở lại
/// theo tên.
fn rename_opened_no_replace(file: &File, dir: &File, name: &OsStr) -> io::Result<()> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let head = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = head + (wide.len() + 1) * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `buf` is 8-byte aligned and holds the header plus `wide` and a NUL; the name is
    // written inside the buffer starting at FileName.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = false;
        (*info).RootDirectory = HANDLE(dir.as_raw_handle());
        (*info).FileNameLength = (wide.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            wide.len(),
        );
    }
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `file` is open with DELETE access, `dir` stays open for the call, and the info
    // buffer of `size` bytes is complete.
    let status = unsafe {
        NtSetInformationFile(
            HANDLE(file.as_raw_handle()),
            &mut iosb,
            buf.as_ptr().cast(),
            size as u32,
            FileRenameInformation,
        )
    };
    if status.is_ok() {
        return Ok(());
    }
    // SAFETY: pure conversion of a status code.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(code as i32))
}

fn hash_file(mut f: &File) -> io::Result<String> {
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().to_hex().to_string())
}

/// `IsReparseTagNameSurrogate` (`winnt.h`): reparse point "trỏ sang tên khác" (junction, symlink,
/// mount point...).
const NAME_SURROGATE_TAG: u32 = 0x2000_0000;

/// Mở thư mục vị trí `root` (đường dẫn `SHGetKnownFolderPath` lúc áp, ghi trong bản ghi) **từ gốc
/// ổ**, mỗi cấp mở **tương đối handle cấp trên** ([`open_dir_relative`], `FILE_OPEN_REPARSE_POINT`:
/// không đi theo liên kết) nên đổi tên hay thay một cấp sau khi mở không đổi được thư mục đã mở.
/// Chia sẻ đọc/ghi/xóa đầy đủ: không chặn và không bị chặn bởi tiến trình khác (Explorer, phần mềm
/// đồng bộ) đang mở một cấp cha. Cấp nào — **kể cả chính thư mục vị trí** — là liên kết tên
/// (junction, symlink, mount point: reparse tag có bit name surrogate) hay không phải thư mục →
/// `WinError::Invalid` (như `nofollow`). Reparse không chuyển hướng (thư mục OneDrive Files
/// On-Demand) được nhận: mở nó là mở chính thư mục đó.
fn open_location(root: &Path) -> crate::Result<(Vec<File>, File)> {
    let (vol, rel) = split_volume(root)?;
    let mut cur = std::fs::OpenOptions::new()
        .access_mode(FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&vol)
        .ctx("mở gốc ổ của thư mục vị trí lối tắt")?;
    let mut held = Vec::new();
    for c in rel.components() {
        let Component::Normal(name) = c else {
            return Err(WinError::Invalid("thư mục vị trí không hợp lệ".into()));
        };
        let next = open_dir_relative(&cur, name)?;
        check_location_dir(&next)?;
        held.push(std::mem::replace(&mut cur, next));
    }
    Ok((held, cur))
}

/// `NtCreateFile` thư mục `name` tương đối handle `parent` (`FILE_OPEN`, `FILE_DIRECTORY_FILE`,
/// `FILE_OPEN_REPARSE_POINT`), quyền duyệt và đọc thuộc tính, chia sẻ mọi thứ. Không tự kiểm liên
/// kết: bên gọi kiểm ([`check_location_dir`]).
fn open_dir_relative(parent: &File, name: &OsStr) -> crate::Result<File> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let bad = wide.is_empty()
        || wide.len() > 255
        || name == "."
        || name == ".."
        || wide.iter().any(|&c| {
            c == 0 || c == u16::from(b'\\') || c == u16::from(b'/') || c == u16::from(b':')
        });
    if bad {
        return Err(WinError::Invalid("thư mục vị trí không hợp lệ".into()));
    }
    let bytes = (wide.len() * 2) as u16;
    let uname = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: windows::core::PWSTR(wide.as_ptr().cast_mut()),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(parent.as_raw_handle()),
        ObjectName: &uname,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut handle = HANDLE::default();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `uname` points into `wide`, and both it and `attrs` outlive the call; the parent
    // handle is open; on success `handle` is a new handle owned by the File below.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_ACCESS_RIGHTS(FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0),
            &attrs,
            &mut iosb,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            FILE_SHARE_MODE(SHARE_ALL),
            FILE_OPEN,
            // Không có FILE_OPEN_FOR_BACKUP_INTENT: khi tiến trình admin đã bật SeBackup/SeRestore
            // (đường nạp hive) cờ đó bỏ qua kiểm DACL; thư mục mở được nhờ FILE_DIRECTORY_FILE.
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    if status.is_err() {
        // SAFETY: pure conversion of a status code.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code as i32)).ctx("mở thư mục vị trí lối tắt");
    }
    // SAFETY: NtCreateFile succeeded, so `handle` is an open handle we now own.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

/// Quyết định thuần cho một cấp của thư mục vị trí: thư mục, và không phải liên kết tên (reparse
/// tag có bit name surrogate). Reparse point khác (OneDrive Files On-Demand) được nhận.
fn location_dir_ok(attributes: u32, reparse_tag: u32, is_dir: bool) -> crate::Result<()> {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 && reparse_tag & NAME_SURROGATE_TAG != 0 {
        return Err(WinError::Invalid(
            "thư mục vị trí là liên kết (junction/symlink)".into(),
        ));
    }
    if !is_dir {
        return Err(WinError::Invalid(
            "thư mục vị trí không phải thư mục".into(),
        ));
    }
    Ok(())
}

/// Cấp của thư mục vị trí: phải là thư mục, không phải liên kết tên ([`location_dir_ok`]).
fn check_location_dir(f: &File) -> crate::Result<()> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: `info` is a writable FILE_ATTRIBUTE_TAG_INFO of the size passed; the handle is open
    // with FILE_READ_ATTRIBUTES.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(f.as_raw_handle()),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .map_err(|source| WinError::Api {
        what: "đọc thuộc tính thư mục vị trí".into(),
        source,
    })?;
    let is_dir = f.metadata().ctx("đọc thư mục vị trí")?.is_dir();
    location_dir_ok(info.FileAttributes, info.ReparseTag, is_dir)
}

/// Mở thư mục vị trí ([`open_location`]) rồi từng cấp `dirs` bằng `nofollow`, giữ handle. Một cấp
/// không có → `Ok(None)`; một cấp (kể cả thư mục vị trí) là liên kết → lỗi.
fn open_dirs(root: &Path, dirs: &[&OsStr]) -> crate::Result<Option<(Vec<File>, File)>> {
    let (mut held, mut cur) = match open_location(root) {
        Ok(h) => h,
        Err(e) if is_not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    for name in dirs {
        let next = match open_child(&cur, name, Open::Dir, FILE_TRAVERSE.0, HOLD_SHARE) {
            Ok(f) => f,
            Err(e) if is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        held.push(std::mem::replace(&mut cur, next));
    }
    Ok(Some((held, cur)))
}

// ---------------------------------------------------------------------------------------------
// Áp
// ---------------------------------------------------------------------------------------------

/// Đầu vào của lần áp ngoài payload; [`ShortcutApplier`] dựng từ `ApplyContext`.
#[derive(Clone, Copy)]
pub struct ShortcutEnv<'a> {
    /// `ApplyContext::app_files` (ADR 0014 mục 2.2).
    pub app_files: &'a BTreeSet<String>,
    /// `ApplyContext::run_id`: tên file tạm mang nó.
    pub run_id: &'a str,
    /// `ApplyContext::install_dir`.
    pub install_dir: &'a str,
}

impl fmt::Debug for ShortcutEnv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShortcutEnv")
            .field("app_files", &self.app_files.len())
            .field("run_id", &self.run_id)
            .finish_non_exhaustive()
    }
}

/// Nơi ghi của lần áp: bản ghi journal (trước mỗi bước tạo) và file dựng `.lnk`.
pub trait ShortcutSink {
    fn record(&mut self, r: ShortcutRecord) -> Result<(), ModelError>;
    /// `Journal::reserve_backup`: file rỗng, tên chưa dùng, còn nguyên qua các lần chạy.
    fn reserve(&mut self) -> Result<PathBuf, ModelError>;
}

/// Kết quả áp một shortcut ([`ShortcutApplier`] đổi thành `ItemResult`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutApplyOutcome {
    pub status: ItemStatus,
    /// Tiếng Việt; chỉ có tên shortcut, không có đối số hay mô tả.
    pub message: String,
}

fn outcome(status: ItemStatus, message: String) -> ShortcutApplyOutcome {
    ShortcutApplyOutcome { status, message }
}

/// Điểm dừng giả "mất điện" của test (sau bước tương ứng, hàm trả như bị cắt ngang).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Sau bản ghi thư mục thứ n (0-based), trước khi tạo nó.
    DirRecorded(usize),
    /// Sau khi tạo thư mục thứ n.
    DirCreated(usize),
    /// Sau bản ghi file, trước khi tạo file tạm.
    FileRecorded,
    /// Sau khi tạo file tạm rỗng, trước khi ghi nội dung.
    TempCreated,
    /// Sau khi ghi xong file tạm, trước khi đổi tên.
    TempWritten,
}

/// Móc test: dừng giả ở một bước, chạy việc của "bên khác" ngay trước khi đổi tên.
#[derive(Default)]
struct Hooks<'a> {
    crash: Option<Step>,
    before_rename: Option<&'a dyn Fn()>,
}

impl Hooks<'_> {
    fn hit(&self, s: Step) -> bool {
        self.crash == Some(s)
    }
}

fn role_failed(rel: &str, what: &str, e: RoleError) -> ModelError {
    let why = match e {
        RoleError::NotCopied => "chưa được chép sang máy mới (hoặc không có trên máy mới)",
        RoleError::OutsideInstall => "nằm ngoài thư mục cài của ứng dụng",
        RoleError::Reparse => "đi qua liên kết (junction/symlink)",
        RoleError::NotPe | RoleError::BadHeader => "không phải tệp chương trình Windows hợp lệ",
        RoleError::MultiLink => "có nhiều liên kết cứng (có thể bị thay qua tên khác)",
        RoleError::Io => "không đọc được",
    };
    invalid(format!(
        "{what} của lối tắt {rel} {why}, nên Transfer OS không tạo lối tắt này."
    ))
}

/// Bước 1: giải và kiểm vai trò mọi đường dẫn (mục 2.2), dựng [`LinkSpec`].
fn prepare(
    p: &ShortcutPayload,
    ctx: &ApplyContext,
    env: &ShortcutEnv<'_>,
) -> Result<LinkSpec, ModelError> {
    let rel = &p.rel;
    let dir = env.install_dir;
    let target = ctx.resolve(&p.target)?;
    check_role(&target, Role::Code, env.app_files, dir)
        .map_err(|e| role_failed(rel, "Tệp chương trình", e))?;
    let icon = match &p.icon {
        Some(i) => {
            let path = ctx.resolve(&i.path)?;
            check_role(&path, Role::Resource, env.app_files, dir)
                .map_err(|e| role_failed(rel, "Biểu tượng", e))?;
            Some((path, i.index))
        }
        None => None,
    };
    let working_dir = match &p.working_dir {
        Some(w) => {
            let path = ctx.resolve(w)?;
            check_role(&path, Role::Dir, env.app_files, dir)
                .map_err(|e| role_failed(rel, "Thư mục làm việc", e))?;
            Some(path)
        }
        None => None,
    };
    let mut tokens = Vec::with_capacity(p.arguments.len());
    for a in &p.arguments {
        match a {
            ArgToken::Text { value } => tokens.push(value.clone()),
            ArgToken::Path { path } => {
                let real = ctx.resolve(path)?;
                check_role(&real, Role::ArgPath, env.app_files, dir)
                    .map_err(|e| role_failed(rel, "Một tệp hoặc thư mục trong đối số", e))?;
                tokens.push(real.to_string_lossy().into_owned());
            }
        }
    }
    Ok(LinkSpec {
        target,
        arguments: join_args(&tokens),
        working_dir,
        icon,
        description: p.description.clone(),
        show_cmd: p.show_cmd,
        hotkey: p.hotkey,
        app_user_model_id: p.app_user_model_id.clone(),
    })
}

/// Áp một shortcut (ADR 0014 mục 5, chốt sau phản biện mục 2).
///
/// Thứ tự: kiểm payload → giải và kiểm vai trò (`Failed` nếu không đạt) → giải thư mục vị trí →
/// mở từng cấp cha bằng `nofollow` (cấp là liên kết → `Failed`) → **file đích đã có → `Skipped`**
/// (mục 2.3) → mỗi cấp cha thiếu: `record(Dir)` rồi tạo, giữ handle → dựng `.lnk` vào file của
/// `reserve()`, flush, băm blake3 → `record(File)` → tạo file tạm `~tos-<run_id>.lnk.tmp` tương đối
/// handle cha (`FILE_CREATE`; tên đã có → `Failed`, không ghi gì vào đó), ghi, flush → đổi tên trên
/// handle file tạm, không ghi đè; đích vừa xuất hiện → xóa file tạm qua handle, `Skipped`.
pub fn apply_shortcut<L: LinkShell + ?Sized>(
    shell: &L,
    payload: &ShortcutPayload,
    ctx: &ApplyContext,
    env: &ShortcutEnv<'_>,
    sink: &mut dyn ShortcutSink,
) -> ShortcutApplyOutcome {
    apply_with(shell, payload, ctx, env, sink, &Hooks::default())
}

fn apply_with<L: LinkShell + ?Sized>(
    shell: &L,
    p: &ShortcutPayload,
    ctx: &ApplyContext,
    env: &ShortcutEnv<'_>,
    sink: &mut dyn ShortcutSink,
    hooks: &Hooks<'_>,
) -> ShortcutApplyOutcome {
    match apply_inner(shell, p, ctx, env, sink, hooks) {
        Ok(o) => o,
        Err(e) => outcome(ItemStatus::Failed, e.to_string()),
    }
}

/// Thư mục vị trí (hay một cấp chứa nó) là liên kết: nói lý do, không lộ đường dẫn tuyệt đối.
fn location_link_failed(location: ShortcutLocation, rel: &str) -> ModelError {
    invalid(format!(
        "Thư mục vị trí {} là liên kết (junction/symlink), hoặc nằm dưới một liên kết, nên Transfer \
         OS không tạo lối tắt {rel}.",
        location.shown()
    ))
}

fn link_failed(rel: &str) -> ModelError {
    invalid(format!(
        "Đường dẫn tới lối tắt {rel} đi qua liên kết (junction/symlink), nên Transfer OS không \
         tạo lối tắt này."
    ))
}

fn apply_inner<L: LinkShell + ?Sized>(
    shell: &L,
    p: &ShortcutPayload,
    ctx: &ApplyContext,
    env: &ShortcutEnv<'_>,
    sink: &mut dyn ShortcutSink,
    hooks: &Hooks<'_>,
) -> Result<ShortcutApplyOutcome, ModelError> {
    p.validate()?;
    marker_for(env.run_id)?;
    let rel = &p.rel;
    let spec = prepare(p, ctx, env)?;
    let root = shell.location_dir(p.location)?;
    let root_s = root.to_string_lossy().into_owned();
    check_root(&root_s).map_err(|_| {
        invalid(format!(
            "Thư mục {} không hợp lệ, nên Transfer OS không tạo lối tắt {rel}.",
            p.location.shown()
        ))
    })?;
    let all = names(rel);
    let Some((last, dirs)) = all.split_last() else {
        return Err(bad_payload());
    };
    let (mut held, mut cur) = open_location(&root).map_err(|e| {
        if is_link(&e) {
            location_link_failed(p.location, rel)
        } else {
            invalid(format!(
                "Không mở được {}, nên Transfer OS không tạo lối tắt {rel}.",
                p.location.shown()
            ))
        }
    })?;
    // Mở các cấp cha có sẵn (giữ handle, không chia sẻ xóa).
    let mut existing = 0;
    for name in dirs {
        match open_child(&cur, name, Open::Dir, FILE_TRAVERSE.0, HOLD_SHARE) {
            Ok(next) => {
                held.push(std::mem::replace(&mut cur, next));
                existing += 1;
            }
            Err(e) if is_not_found(&e) => break,
            Err(e) if is_link(&e) => return Err(link_failed(rel)),
            Err(e) => return Err(e.into()),
        }
    }
    // Đích đã có (mọi cấp cha có sẵn và có gì đó ở tên cuối) → đã giống (mục 2.3).
    if existing == dirs.len() {
        match open_child(&cur, last, Open::File, 0, SHARE_ALL) {
            Err(e) if is_not_found(&e) => {}
            _ => {
                tracing::info!(shortcut = %rel, "shortcut already exists: skipped");
                return Ok(already_there(rel));
            }
        }
    }
    // Tạo các cấp cha còn thiếu: mỗi cấp một bản ghi trước khi tạo.
    for (i, name) in dirs.iter().enumerate().skip(existing) {
        let dir_rel = dirs[..=i]
            .iter()
            .map(|n| n.to_string_lossy())
            .collect::<Vec<_>>()
            .join("\\");
        sink.record(ShortcutRecord::Dir(ShortcutDirUndo {
            root: root_s.clone(),
            dir: dir_rel,
            install_dir: env.install_dir.to_string(),
        }))?;
        if hooks.hit(Step::DirRecorded(i)) {
            return Ok(outcome(ItemStatus::Failed, "dừng giả".into()));
        }
        let next = open_child(&cur, name, Open::DirOrCreate, FILE_TRAVERSE.0, HOLD_SHARE).map_err(
            |e| {
                if is_link(&e) {
                    link_failed(rel)
                } else {
                    ModelError::from(e)
                }
            },
        )?;
        held.push(std::mem::replace(&mut cur, next));
        if hooks.hit(Step::DirCreated(i)) {
            return Ok(outcome(ItemStatus::Failed, "dừng giả".into()));
        }
    }
    // Dựng `.lnk` vào file sao lưu, flush, băm.
    let backup = sink.reserve()?;
    shell.write_link(&backup, &spec)?;
    let bytes = {
        let f = File::options()
            .read(true)
            .write(true)
            .open(&backup)
            .ctx("mở tệp lối tắt vừa dựng")?;
        f.sync_all().ctx("ghi xuống đĩa tệp lối tắt")?;
        let mut v = Vec::new();
        (&f).read_to_end(&mut v).ctx("đọc tệp lối tắt vừa dựng")?;
        v
    };
    let blake3 = blake3::hash(&bytes).to_hex().to_string();
    let parent_rel = dirs.iter().map(|n| n.to_string_lossy()).collect::<Vec<_>>();
    let tmp = temp_name(env.run_id);
    let temp_rel = parent_rel
        .iter()
        .cloned()
        .chain(std::iter::once(tmp.as_str().into()))
        .collect::<Vec<_>>()
        .join("\\");
    // Bản ghi trước, rồi mới tạo file tạm (`FILE_CREATE`, ADR mục 5).
    sink.record(ShortcutRecord::File(ShortcutUndo {
        root: root_s,
        path: rel.clone(),
        temp: temp_rel,
        blake3,
        install_dir: env.install_dir.to_string(),
    }))?;
    if hooks.hit(Step::FileRecorded) {
        return Ok(outcome(ItemStatus::Failed, "dừng giả".into()));
    }
    // Tên đã có (của ai đó, hay lần chạy dở cùng `run_id`) → không ghi gì vào file đó, `Failed`;
    // hoàn tác xóa nó chỉ khi rỗng hay đúng băm (không mất dữ liệu).
    let mut temp = match open_child(
        &cur,
        OsStr::new(&tmp),
        Open::NewFile,
        FILE_WRITE_DATA.0 | DELETE.0,
        0,
    ) {
        Ok(f) => f,
        Err(e) if io_kind(&e) == Some(ErrorKind::AlreadyExists) => {
            tracing::warn!(shortcut = %rel, "temp file name already taken: not created");
            return Ok(outcome(
                ItemStatus::Failed,
                format!(
                    "Thư mục của lối tắt {rel} đã có tệp tạm cùng tên của Transfer OS; Transfer OS \
                     không ghi đè và không tạo lối tắt này."
                ),
            ));
        }
        Err(e) if is_link(&e) => return Err(link_failed(rel)),
        Err(e) => return Err(e.into()),
    };
    if hooks.hit(Step::TempCreated) {
        return Ok(outcome(ItemStatus::Failed, "dừng giả".into()));
    }
    let written = temp.write_all(&bytes).and_then(|()| temp.sync_all());
    if let Err(e) = written {
        let _ = delete_opened(&temp);
        return Err(ModelError::Io(e));
    }
    if hooks.hit(Step::TempWritten) {
        return Ok(outcome(ItemStatus::Failed, "dừng giả".into()));
    }
    if let Some(f) = hooks.before_rename {
        f();
    }
    match rename_opened_no_replace(&temp, &cur, last) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            delete_opened(&temp).ctx("xóa tệp tạm của lối tắt")?;
            tracing::info!(shortcut = %rel, "shortcut appeared meanwhile: skipped");
            return Ok(already_there(rel));
        }
        Err(e) => {
            let _ = delete_opened(&temp);
            return Err(ModelError::Io(e));
        }
    }
    drop(temp);
    drop(held);
    tracing::info!(shortcut = %rel, "shortcut created");
    Ok(outcome(
        ItemStatus::Done,
        format!("Đã tạo lối tắt {rel} ở {}.", p.location.shown()),
    ))
}

fn already_there(rel: &str) -> ShortcutApplyOutcome {
    outcome(
        ItemStatus::Skipped,
        format!("Máy mới đã có lối tắt {rel}; Transfer OS giữ nguyên lối tắt đang có."),
    )
}

// ---------------------------------------------------------------------------------------------
// Hoàn tác
// ---------------------------------------------------------------------------------------------

fn undo_link_error(rel: &str) -> ModelError {
    invalid(format!(
        "Đường dẫn tới lối tắt {rel} nay đi qua liên kết (junction/symlink), nên Transfer OS không \
         xóa gì qua đó. Hãy kiểm tra thư mục này rồi chạy lại hoàn tác."
    ))
}

/// Hoàn tác một bản ghi (lặp lại được; ADR 0014 mục 5, chốt mục 2). Bản ghi hỏng → lỗi (không
/// đụng đĩa).
///
/// - [`ShortcutUndo`]: mở thư mục vị trí theo đường dẫn, từng cấp cha bằng `nofollow` (một cấp
///   không còn → `Ok`; là liên kết → lỗi, không xóa gì qua đó); xóa file tạm nếu còn; mở đích
///   bằng `nofollow` với quyền đọc + xóa và **chỉ chia sẻ đọc** (không ai ghi/đổi tên/xóa được
///   giữa lúc băm và lúc xóa), băm từ chính handle, khớp → xóa đúng handle đó; khác, không còn
///   hay đích là liên kết → để yên, `Ok`.
/// - [`ShortcutDirUndo`]: thư mục còn, không phải liên kết và rỗng → xóa qua handle; còn mục con
///   → giữ, `Ok`.
pub fn undo_shortcut(record: &ShortcutRecord) -> Result<(), ModelError> {
    record.validate()?;
    match record {
        ShortcutRecord::File(u) => undo_file(u),
        ShortcutRecord::Dir(d) => undo_dir(d),
    }
}

#[cfg(test)]
thread_local! {
    /// Móc test: chạy giữa lúc băm và lúc xóa của [`undo_file`] (handle file và các cấp cha đang
    /// giữ), để thử thay file hay thư mục cha đúng lúc đó.
    static BEFORE_UNDO_DELETE: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

fn undo_file(u: &ShortcutUndo) -> Result<(), ModelError> {
    let all = names(&u.path);
    let Some((last, dirs)) = all.split_last() else {
        return Err(invalid("bản ghi hoàn tác lối tắt bị hỏng"));
    };
    let parent = match open_dirs(Path::new(&u.root), dirs) {
        Ok(Some((_held, parent))) => parent,
        Ok(None) => return Ok(()),
        Err(e) if is_link(&e) => return Err(undo_link_error(&u.path)),
        Err(e) => return Err(e.into()),
    };
    let temp = names(&u.temp);
    if let Some(t) = temp.last() {
        undo_temp(&parent, t, u)?;
    }
    let file = match open_child(
        &parent,
        last,
        Open::File,
        FILE_READ_DATA.0 | DELETE.0,
        FILE_SHARE_READ.0,
    ) {
        Ok(f) => f,
        Err(e) if is_not_found(&e) => return Ok(()),
        Err(e) if is_link(&e) => {
            tracing::warn!(shortcut = %u.path, "shortcut replaced by a link, left untouched");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let hash = hash_file(&file).ctx("đọc lối tắt để so")?;
    if hash != u.blake3.to_ascii_lowercase() {
        tracing::warn!(shortcut = %u.path, "shortcut changed since created, left untouched");
        return Ok(());
    }
    #[cfg(test)]
    BEFORE_UNDO_DELETE.with(|h| {
        if let Some(f) = h.borrow().as_ref() {
            f();
        }
    });
    delete_opened(&file).ctx("xóa lối tắt")?;
    tracing::info!(shortcut = %u.path, "shortcut removed");
    Ok(())
}

/// File tạm của bản ghi: chỉ xóa khi **rỗng hay đúng băm** `.lnk` đầy đủ, băm **từ chính handle**
/// mở bằng `nofollow` (không chia sẻ ghi/xóa) rồi xóa qua handle đó. Ghi dở hay nội dung khác →
/// giữ, `warn` (không đường dẫn). Ca dư chấp nhận (ADR mục 5): file rỗng hay giống hệt từng byte
/// mang tên có `run_id` do bên khác tạo cũng bị xóa — không mất dữ liệu.
fn undo_temp(parent: &File, name: &OsStr, u: &ShortcutUndo) -> Result<(), ModelError> {
    let f = match open_child(
        parent,
        name,
        Open::File,
        FILE_READ_DATA.0 | DELETE.0,
        FILE_SHARE_READ.0,
    ) {
        Ok(f) => f,
        Err(e) if is_not_found(&e) => return Ok(()),
        Err(e) if is_link(&e) => {
            tracing::warn!(shortcut = %u.path, "temp file replaced by a link, left untouched");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let empty = f.metadata().ctx("đọc tệp tạm của lối tắt")?.len() == 0;
    if !empty && hash_file(&f).ctx("đọc tệp tạm của lối tắt")? != u.blake3.to_ascii_lowercase()
    {
        tracing::warn!(shortcut = %u.path, "temp file not proven ours, left untouched");
        return Ok(());
    }
    delete_opened(&f).ctx("xóa tệp tạm của lối tắt")?;
    Ok(())
}

fn undo_dir(d: &ShortcutDirUndo) -> Result<(), ModelError> {
    let all = names(&d.dir);
    let Some((last, dirs)) = all.split_last() else {
        return Err(invalid("bản ghi hoàn tác lối tắt bị hỏng"));
    };
    let parent = match open_dirs(Path::new(&d.root), dirs) {
        Ok(Some((_held, parent))) => parent,
        Ok(None) => return Ok(()),
        Err(e) if is_link(&e) => return Err(undo_link_error(&d.dir)),
        Err(e) => return Err(e.into()),
    };
    let dir = match open_child(
        &parent,
        last,
        Open::Dir,
        FILE_LIST_DIRECTORY.0 | DELETE.0,
        HOLD_SHARE,
    ) {
        Ok(f) => f,
        Err(e) if is_not_found(&e) => return Ok(()),
        Err(e) if is_link(&e) => {
            tracing::warn!(dir = %d.dir, "shortcut folder replaced by a link, left untouched");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    if !list_children(&dir)?.is_empty() {
        tracing::info!(dir = %d.dir, "shortcut folder not empty, kept");
        return Ok(());
    }
    match delete_opened(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => Ok(()),
        Err(e) => Err(ModelError::Io(e)),
    }
}

// ---------------------------------------------------------------------------------------------
// Applier
// ---------------------------------------------------------------------------------------------

/// `Applier` của `SettingKind::Shortcut` (ADR 0014 mục 5). Lõi đăng ký bằng
/// [`ShortcutApplier::new`] (PR C).
///
/// - `apply`: [`apply_shortcut`] với `run_id`, `app_files`, `install_dir` của `ApplyContext`; mỗi
///   [`ShortcutRecord`] thành `JournalEntry { owner: "shortcut", user, action:
///   JournalAction::Setting { kind: Shortcut, name, undo } }` ghi **trước** bước tạo (`user` = SID
///   đích với `user_*`, `None` với `common_*`); `record` lỗi → dừng, `Failed`. `user_*` cần
///   `Item.owner`, `common_*` không được có. Không có pha bật: pha `Activate` → `Skipped`.
/// - `undo`: [`undo_shortcut`] (không cần phiên user: đường dẫn nằm sẵn trong bản ghi).
pub struct ShortcutApplier<L: LinkShell = Win32Shell> {
    shell: L,
}

impl ShortcutApplier {
    pub fn new() -> Self {
        Self::with_shell(Win32Shell)
    }
}

impl Default for ShortcutApplier {
    fn default() -> Self {
        Self::new()
    }
}

/// Bản ghi journal qua `Journal` của lõi.
struct JournalSink<'a> {
    journal: &'a mut dyn Journal,
    name: String,
    user: Option<Sid>,
}

impl ShortcutSink for JournalSink<'_> {
    fn record(&mut self, r: ShortcutRecord) -> Result<(), ModelError> {
        self.journal.record(JournalEntry {
            owner: NAME.into(),
            user: self.user.clone(),
            action: JournalAction::Setting {
                kind: SettingKind::Shortcut,
                name: self.name.clone(),
                undo: encode(&r)?,
            },
        })
    }

    fn reserve(&mut self) -> Result<PathBuf, ModelError> {
        self.journal.reserve_backup()
    }
}

impl<L: LinkShell> ShortcutApplier<L> {
    /// Shell tiêm vào (bản giả trong test).
    pub fn with_shell(shell: L) -> Self {
        Self { shell }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Shortcut)?;
        let p: ShortcutPayload = decode(&s.payload, "lối tắt của gói")?;
        if p.rel != s.name || p.location.is_user() != item.owner.is_some() {
            return Err(invalid(format!(
                "Lối tắt {}: dữ liệu trong gói không khớp, nên Transfer OS không tạo lối tắt này.",
                s.name
            )));
        }
        if ctx.phase == ApplyPhase::Activate {
            return Ok((
                ItemStatus::Skipped,
                format!("Lối tắt {} không có bước bật.", s.name),
            ));
        }
        let install_dir = ctx.install_dir.as_deref().ok_or_else(|| {
            invalid(format!(
                "Lối tắt {}: chưa biết thư mục cài của ứng dụng trên máy mới, nên Transfer OS \
                 không tạo lối tắt này.",
                s.name
            ))
        })?;
        let env = ShortcutEnv {
            app_files: &ctx.app_files,
            run_id: &ctx.run_id,
            install_dir,
        };
        let user = if p.location.is_user() {
            target_user(item, ctx)
        } else {
            None
        };
        let mut sink = JournalSink {
            journal,
            name: s.name.clone(),
            user,
        };
        let o = apply_shortcut(&self.shell, &p, ctx, &env, &mut sink);
        Ok((o.status, o.message))
    }
}

impl<L: LinkShell> Applier for ShortcutApplier<L> {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Shortcut)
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
            "shortcut item applied"
        );
        r
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Shortcut)?;
        let record: ShortcutRecord = decode(undo, "hoàn tác lối tắt")?;
        undo_shortcut(&record)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;

    use serde_json::json;

    use super::*;
    use crate::TempDir;
    use crate::settings::guard::{minimal_pe, normal_temp_dir};
    use crate::settings::service::normalize_file_path;

    const RUN: &str = "0123abcd0123abcd0123abcd0123abcd";
    const SECRET: &str = "--token=test-secret-123";

    fn pf(rel: &str) -> LogicalPath {
        LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
    }

    fn sample_json() -> serde_json::Value {
        json!({"location":"user_start_menu","rel":"Acme\\Acme.lnk",
         "target":{"root":{"kind":"program_files"},"rel":"Acme\\Acme.exe"},"arguments":[],
         "working_dir":{"root":{"kind":"program_files"},"rel":"Acme"},
         "icon":{"path":{"root":{"kind":"program_files"},"rel":"Acme\\Acme.exe"},"index":0},
         "description":"Acme","show_cmd":1,"hotkey":0,"app_user_model_id":null})
    }

    fn sample() -> ShortcutPayload {
        serde_json::from_value(sample_json()).unwrap()
    }

    /// Thư mục tạm: `PF\Acme` (thư mục cài, exe PE đã chép) và `LOC` (thư mục vị trí giả).
    struct Target {
        tmp: TempDir,
        ctx: ApplyContext,
        files: BTreeSet<String>,
        install_dir: String,
        loc: PathBuf,
    }

    fn target() -> Target {
        let tmp = normal_temp_dir("tos-shortcut");
        let pf = tmp.0.join("PF");
        let loc = tmp.0.join("LOC");
        fs::create_dir_all(pf.join(r"Acme\data")).unwrap();
        fs::create_dir_all(&loc).unwrap();
        let exe = pf.join(r"Acme\Acme.exe");
        fs::write(&exe, minimal_pe()).unwrap();
        let files = BTreeSet::from([normalize_file_path(&exe)]);
        let install_dir = normalize_file_path(&pf.join("Acme"));
        let ctx = ApplyContext {
            roots: BTreeMap::from([(PathRoot::ProgramFiles, pf.to_string_lossy().into_owned())]),
            app_files: files.clone(),
            run_id: RUN.into(),
            install_dir: Some(install_dir.clone()),
            ..Default::default()
        };
        Target {
            tmp,
            ctx,
            files,
            install_dir,
            loc,
        }
    }

    impl Target {
        fn env(&self) -> ShortcutEnv<'_> {
            ShortcutEnv {
                app_files: &self.files,
                run_id: RUN,
                install_dir: &self.install_dir,
            }
        }

        fn lnk(&self) -> PathBuf {
            self.loc.join(r"Acme\Acme.lnk")
        }

        /// Cây thư mục vị trí, mỗi mục một dòng (để chụp trạng thái lúc ghi journal).
        fn tree(&self) -> String {
            fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
                let Ok(rd) = fs::read_dir(dir) else { return };
                for e in rd.flatten() {
                    let p = e.path();
                    out.push(p.strip_prefix(base).unwrap().display().to_string());
                    if e.file_type().unwrap().is_dir() {
                        walk(&p, base, out);
                    }
                }
            }
            let mut v = Vec::new();
            walk(&self.loc, &self.loc, &mut v);
            v.sort();
            v.join("|")
        }
    }

    /// Shell giả: vị trí là `LOC`; `.lnk` là chuỗi dựng từ spec (đích + đối số).
    struct FakeShell {
        loc: PathBuf,
    }

    impl LinkShell for FakeShell {
        fn location_dir(&self, _: ShortcutLocation) -> Result<PathBuf, ModelError> {
            Ok(self.loc.clone())
        }

        fn write_link(&self, dest: &Path, link: &LinkSpec) -> Result<(), ModelError> {
            let body = format!("LNK|{}|{}", link.target.display(), link.arguments);
            fs::write(dest, body).map_err(ModelError::Io)
        }
    }

    /// Sink giả: lưu bản ghi kèm cây thư mục lúc ghi; `fail_at` = số thứ tự bản ghi bị lỗi.
    struct Sink<'a> {
        records: Vec<(ShortcutRecord, String)>,
        snapshot: Box<dyn Fn() -> String + 'a>,
        fail_at: Option<usize>,
        dir: TempDir,
        n: u32,
    }

    impl<'a> Sink<'a> {
        fn new(t: &'a Target) -> Self {
            Self {
                records: Vec::new(),
                snapshot: Box::new(|| t.tree()),
                fail_at: None,
                dir: TempDir::new("tos-shortcut-journal").unwrap(),
                n: 0,
            }
        }

        fn undo_all(&self) {
            for (r, _) in self.records.iter().rev() {
                undo_shortcut(r).unwrap();
            }
        }
    }

    impl ShortcutSink for Sink<'_> {
        fn record(&mut self, r: ShortcutRecord) -> Result<(), ModelError> {
            if self.fail_at == Some(self.records.len()) {
                return Err(ModelError::Other("journal giả lỗi ghi".into()));
            }
            let now = (self.snapshot)();
            self.records.push((r, now));
            Ok(())
        }

        fn reserve(&mut self) -> Result<PathBuf, ModelError> {
            self.n += 1;
            let p = self.dir.0.join(format!("{:08}", self.n));
            File::create_new(&p).unwrap();
            Ok(p)
        }
    }

    fn apply_t(t: &Target, p: &ShortcutPayload, sink: &mut Sink<'_>) -> ShortcutApplyOutcome {
        let shell = FakeShell { loc: t.loc.clone() };
        apply_shortcut(&shell, p, &t.ctx, &t.env(), sink)
    }

    fn apply_hooks(
        t: &Target,
        p: &ShortcutPayload,
        sink: &mut Sink<'_>,
        hooks: &Hooks<'_>,
    ) -> ShortcutApplyOutcome {
        let shell = FakeShell { loc: t.loc.clone() };
        apply_with(&shell, p, &t.ctx, &t.env(), sink, hooks)
    }

    // ---- payload ----

    #[test]
    fn adr_sample_parses_validates_and_hides_secrets() {
        let mut p = sample();
        p.validate().unwrap();
        assert_eq!(p.location, ShortcutLocation::UserStartMenu);
        assert_eq!(serde_json::to_value(&p).unwrap(), sample_json());
        p.arguments = vec![ArgToken::Text {
            value: SECRET.into(),
        }];
        p.description = "mô tả test-secret-123".into();
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("test-secret"), "{dbg}");
        let spec = LinkSpec {
            target: PathBuf::from(r"C:\x.exe"),
            arguments: SECRET.into(),
            working_dir: None,
            icon: None,
            description: SECRET.into(),
            show_cmd: 1,
            hotkey: 0,
            app_user_model_id: None,
        };
        assert!(!format!("{spec:?}").contains("test-secret"));
        let raw = RawLink {
            arguments: SECRET.into(),
            ..Default::default()
        };
        assert!(!format!("{raw:?}").contains("test-secret"));
        for loc in [
            "user_start_menu",
            "user_desktop",
            "common_start_menu",
            "common_desktop",
        ] {
            let mut j = sample_json();
            j["location"] = json!(loc);
            let p: ShortcutPayload = serde_json::from_value(j).unwrap();
            assert_eq!(p.location.is_user(), loc.starts_with("user"), "{loc}");
        }
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        let mut j = sample_json();
        j["extra"] = json!(1);
        assert!(serde_json::from_value::<ShortcutPayload>(j).is_err());
        let mut j = sample_json();
        j["location"] = json!("startup");
        assert!(serde_json::from_value::<ShortcutPayload>(j).is_err());
        for (field, value) in [
            ("rel", json!(r"..\Acme.lnk")),
            ("rel", json!(r"Acme\..\..\x.lnk")),
            ("rel", json!(r"Acme\Acme.exe")),
            ("rel", json!(r"Acme\Acme.lnk.txt")),
            ("rel", json!(r"C:\Acme.lnk")),
            ("rel", json!(r"\Acme.lnk")),
            ("rel", json!("")),
            ("rel", json!("Acme\\a\u{1}.lnk")),
            ("rel", json!(r"Acme\NUL.lnk")),
            ("show_cmd", json!(0)),
            ("show_cmd", json!(5)),
            ("description", json!("x".repeat(1025))),
            ("app_user_model_id", json!("có dấu cách")),
            ("app_user_model_id", json!("")),
            ("app_user_model_id", json!("a".repeat(129))),
        ] {
            let mut j = sample_json();
            j[field] = value.clone();
            let p: ShortcutPayload = serde_json::from_value(j).unwrap();
            assert!(p.validate().is_err(), "{field} = {value}");
        }
        let mut p = sample();
        p.rel = r"Acme\ACME.LNK".into();
        p.app_user_model_id = Some("Acme.App.1".into());
        p.validate().unwrap();
    }

    #[test]
    fn records_have_exact_json_forms_and_validate() {
        let root = r"C:\Users\a\Start Menu\Programs";
        let file = ShortcutRecord::File(ShortcutUndo {
            root: root.into(),
            path: r"Acme\Acme.lnk".into(),
            temp: format!(r"Acme\~tos-{RUN}.lnk.tmp"),
            blake3: "ab".repeat(32),
            install_dir: r"C:\Program Files\Acme".into(),
        });
        let dir = ShortcutRecord::Dir(ShortcutDirUndo {
            root: root.into(),
            dir: "Acme".into(),
            install_dir: r"C:\Program Files\Acme".into(),
        });
        let jf = serde_json::to_value(&file).unwrap();
        assert_eq!(
            jf,
            json!({"root": root, "path": r"Acme\Acme.lnk",
                   "temp": format!(r"Acme\~tos-{RUN}.lnk.tmp"), "blake3": "ab".repeat(32),
                   "install_dir": r"C:\Program Files\Acme"})
        );
        let jd = serde_json::to_value(&dir).unwrap();
        assert_eq!(
            jd,
            json!({"root": root, "dir": "Acme", "install_dir": r"C:\Program Files\Acme"})
        );
        // Bản ghi trước C3 (không có `install_dir`) vẫn đọc được, trường rỗng.
        let old_file = json!({"root": root, "path": r"Acme\Acme.lnk",
                              "temp": format!(r"Acme\~tos-{RUN}.lnk.tmp"), "blake3": "ab".repeat(32)});
        match serde_json::from_value::<ShortcutRecord>(old_file).unwrap() {
            ShortcutRecord::File(u) => assert!(u.install_dir.is_empty()),
            other => panic!("{other:?}"),
        }
        match serde_json::from_value::<ShortcutRecord>(json!({"root": root, "dir": "Acme"}))
            .unwrap()
        {
            ShortcutRecord::Dir(d) => assert!(d.install_dir.is_empty()),
            other => panic!("{other:?}"),
        }
        assert_eq!(serde_json::from_value::<ShortcutRecord>(jf).unwrap(), file);
        assert_eq!(serde_json::from_value::<ShortcutRecord>(jd).unwrap(), dir);
        file.validate().unwrap();
        dir.validate().unwrap();
        let ShortcutRecord::File(u) = &file else {
            unreachable!()
        };
        for bad in [
            ShortcutUndo {
                root: r"Start Menu\Programs".into(),
                ..u.clone()
            },
            ShortcutUndo {
                root: r"\\srv\share".into(),
                ..u.clone()
            },
            ShortcutUndo {
                path: r"..\x.lnk".into(),
                ..u.clone()
            },
            ShortcutUndo {
                temp: r"Other\~tos-1.lnk.tmp".into(),
                ..u.clone()
            },
            ShortcutUndo {
                temp: r"Acme\Acme2.lnk".into(),
                ..u.clone()
            },
            ShortcutUndo {
                blake3: "xyz".into(),
                ..u.clone()
            },
        ] {
            let r = ShortcutRecord::File(bad);
            assert!(r.validate().is_err(), "{r:?}");
            assert!(undo_shortcut(&r).is_err());
        }
        // `Debug` của undo không có đối số (bí mật giả không bao giờ vào bản ghi).
        assert!(!format!("{file:?}").contains("test-secret"));
    }

    // ---- thu (hàm thuần) ----

    fn roots() -> Vec<(PathRoot, PathBuf)> {
        vec![(PathRoot::ProgramFiles, PathBuf::from(r"C:\Program Files"))]
    }

    fn lookup(name: &str) -> Option<String> {
        (name == "ProgramFiles").then(|| r"C:\Program Files".to_string())
    }

    fn raw() -> RawLink {
        RawLink {
            target: r"C:\Program Files\Acme\bin\Acme.exe".into(),
            arguments: r#"-open "C:\Program Files\Acme\a b.cfg""#.into(),
            working_dir: r"C:\Program Files\Acme\bin".into(),
            icon_path: r"%ProgramFiles%\Acme\bin\Acme.exe".into(),
            icon_index: 2,
            description: "Acme".into(),
            show_cmd: 3,
            hotkey: 0x0641,
            app_user_model_id: Some("Acme.App".into()),
        }
    }

    #[test]
    fn converts_and_filters_links() {
        let dirs = [
            PathBuf::from(r"C:\Program Files\Acme"),
            PathBuf::from(r"C:\Program Files\Acme\bin"),
        ];
        let conv = |r: &RawLink| {
            to_payload(
                r,
                ShortcutLocation::CommonDesktop,
                "Acme.lnk",
                &dirs,
                &roots(),
                &lookup,
            )
        };
        let (p, dir) = conv(&raw()).unwrap();
        // Thư mục cài sâu nhất chứa đích.
        assert_eq!(dir, dirs[1]);
        assert_eq!(p.target, pf(r"Acme\bin\Acme.exe"));
        assert_eq!(
            p.arguments,
            vec![
                ArgToken::Text {
                    value: "-open".into()
                },
                ArgToken::Path {
                    path: pf(r"Acme\a b.cfg")
                }
            ]
        );
        assert_eq!(p.working_dir, Some(pf(r"Acme\bin")));
        assert_eq!(
            p.icon,
            Some(ShortcutIcon {
                path: pf(r"Acme\bin\Acme.exe"),
                index: 2
            })
        );
        assert_eq!((p.show_cmd, p.hotkey), (3, 0x0641));
        assert_eq!(p.app_user_model_id.as_deref(), Some("Acme.App"));
        // Cách mở cửa sổ lạ → bình thường.
        let mut r = raw();
        r.show_cmd = 2;
        assert_eq!(conv(&r).unwrap().0.show_cmd, 1);
        // Không có thư mục làm việc / biểu tượng → None.
        let mut r = raw();
        r.working_dir = String::new();
        r.icon_path = " ".into();
        let (p, _) = conv(&r).unwrap();
        assert_eq!((p.working_dir, p.icon), (None, None));
        let cases = [
            (
                RawLink {
                    target: String::new(),
                    ..raw()
                },
                ShortcutSkip::NotFile,
            ),
            (
                RawLink {
                    target: r"C:\Program Files\Other\o.exe".into(),
                    ..raw()
                },
                ShortcutSkip::NotApp,
            ),
            (
                RawLink {
                    target: r"C:\Program Files\Acme".into(),
                    ..raw()
                },
                ShortcutSkip::NotApp,
            ),
            (
                RawLink {
                    arguments: r"-log D:\logs\a.log".into(),
                    ..raw()
                },
                ShortcutSkip::Unconvertible,
            ),
            (
                RawLink {
                    arguments: r"-x %APPDATA%\a".into(),
                    ..raw()
                },
                ShortcutSkip::Unconvertible,
            ),
            (
                RawLink {
                    icon_path: r"%SystemRoot%\system32\shell32.dll".into(),
                    ..raw()
                },
                ShortcutSkip::Unconvertible,
            ),
            (
                RawLink {
                    icon_path: r"C:\Program Files\Other\o.ico".into(),
                    ..raw()
                },
                ShortcutSkip::OutsideInstall,
            ),
            (
                RawLink {
                    working_dir: r"C:\Program Files\Acme".into(),
                    ..raw()
                },
                ShortcutSkip::OutsideInstall,
            ),
            (
                RawLink {
                    description: "x".repeat(2000),
                    ..raw()
                },
                ShortcutSkip::Invalid,
            ),
        ];
        for (r, why) in cases {
            assert_eq!(conv(&r).unwrap_err(), why, "{why:?}");
        }
    }

    // ---- áp ----

    #[test]
    fn apply_creates_dir_then_file_after_journal() {
        let t = target();
        let mut sink = Sink::new(&t);
        let o = apply_t(&t, &sample(), &mut sink);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        let body = fs::read_to_string(t.lnk()).unwrap();
        assert!(
            body.starts_with("LNK|") && body.ends_with("Acme.exe|"),
            "{body}"
        );
        // Không còn file tạm.
        assert_eq!(t.tree(), r"Acme|Acme\Acme.lnk");
        // Bản ghi thư mục trước khi tạo thư mục; bản ghi file trước khi tạo file tạm và file.
        assert_eq!(sink.records.len(), 2);
        let (ShortcutRecord::Dir(d), before_dir) = &sink.records[0] else {
            panic!("cần bản ghi thư mục trước")
        };
        assert_eq!(d.dir, "Acme");
        assert_eq!(d.root, t.loc.to_string_lossy());
        assert_eq!(before_dir, "");
        let (ShortcutRecord::File(u), before_file) = &sink.records[1] else {
            panic!("cần bản ghi file")
        };
        assert_eq!(before_file, "Acme");
        assert_eq!(u.path, r"Acme\Acme.lnk");
        assert_eq!(u.temp, format!(r"Acme\~tos-{RUN}.lnk.tmp"));
        assert_eq!(u.blake3, blake3::hash(body.as_bytes()).to_hex().to_string());
        // Hoàn tác (ngược) xóa file rồi thư mục; chạy lại vẫn Ok.
        sink.undo_all();
        assert_eq!(t.tree(), "");
        sink.undo_all();
    }

    #[test]
    fn existing_target_is_skipped_without_records() {
        let t = target();
        fs::create_dir_all(t.loc.join("Acme")).unwrap();
        fs::write(t.lnk(), "của người dùng").unwrap();
        let mut sink = Sink::new(&t);
        let o = apply_t(&t, &sample(), &mut sink);
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert!(sink.records.is_empty());
        assert_eq!(fs::read_to_string(t.lnk()).unwrap(), "của người dùng");
        // Một thư mục cùng tên cũng tính là "đã có".
        fs::remove_file(t.lnk()).unwrap();
        fs::create_dir(t.lnk()).unwrap();
        assert_eq!(
            apply_t(&t, &sample(), &mut sink).status,
            ItemStatus::Skipped
        );
        assert!(sink.records.is_empty());
    }

    #[test]
    fn target_appearing_midway_is_skipped_and_temp_removed() {
        let t = target();
        let mut sink = Sink::new(&t);
        let lnk = t.lnk();
        let other = || fs::write(&lnk, "bên khác").unwrap();
        let hooks = Hooks {
            before_rename: Some(&other),
            ..Default::default()
        };
        let o = apply_hooks(&t, &sample(), &mut sink, &hooks);
        assert_eq!(o.status, ItemStatus::Skipped, "{}", o.message);
        assert_eq!(fs::read_to_string(t.lnk()).unwrap(), "bên khác");
        assert_eq!(t.tree(), r"Acme|Acme\Acme.lnk", "file tạm còn sót");
        // Hoàn tác không xóa file của bên khác (băm khác), giữ thư mục không rỗng.
        sink.undo_all();
        assert_eq!(t.tree(), r"Acme|Acme\Acme.lnk");
    }

    #[test]
    fn journal_failure_stops_before_each_step() {
        // Lỗi ở bản ghi thư mục: không tạo gì.
        let t = target();
        let mut sink = Sink::new(&t);
        sink.fail_at = Some(0);
        let o = apply_t(&t, &sample(), &mut sink);
        assert_eq!(o.status, ItemStatus::Failed);
        assert_eq!(t.tree(), "");
        // Lỗi ở bản ghi file: thư mục đã có bản ghi và đã tạo, không có file tạm hay đích.
        let mut sink = Sink::new(&t);
        sink.fail_at = Some(1);
        assert_eq!(apply_t(&t, &sample(), &mut sink).status, ItemStatus::Failed);
        assert_eq!(t.tree(), "Acme");
        sink.undo_all();
        assert_eq!(t.tree(), "");
    }

    #[test]
    fn power_loss_after_each_step_undoes_cleanly() {
        let mut p = sample();
        p.rel = r"Acme\Tools\Acme.lnk".into();
        for step in [
            Step::DirRecorded(0),
            Step::DirCreated(0),
            Step::DirRecorded(1),
            Step::DirCreated(1),
            Step::FileRecorded,
            Step::TempCreated,
            Step::TempWritten,
        ] {
            let t = target();
            let mut sink = Sink::new(&t);
            let hooks = Hooks {
                crash: Some(step),
                ..Default::default()
            };
            apply_hooks(&t, &p, &mut sink, &hooks);
            let temp = format!(r"Acme\Tools\{}", temp_name(RUN));
            // Sau bản ghi, trước `CREATE_NEW`: chưa có file tạm. Sau khi tạo: file tạm rỗng. Sau khi
            // ghi: file tạm đủ nội dung. Hoàn tác xóa file tạm (rỗng / đúng băm) và thư mục rỗng.
            match step {
                Step::FileRecorded => assert!(!t.tree().contains("~tos-"), "{}", t.tree()),
                Step::TempCreated => {
                    assert_eq!(fs::metadata(t.loc.join(&temp)).unwrap().len(), 0);
                }
                Step::TempWritten => assert!(t.tree().contains(&temp), "{}", t.tree()),
                _ => {}
            }
            sink.undo_all();
            assert_eq!(t.tree(), "", "{step:?}");
            // Lặp lại được.
            sink.undo_all();
        }
    }

    #[test]
    fn user_modified_shortcut_and_non_empty_folder_are_kept() {
        let t = target();
        let mut sink = Sink::new(&t);
        assert_eq!(apply_t(&t, &sample(), &mut sink).status, ItemStatus::Done);
        fs::write(t.lnk(), "người dùng sửa").unwrap();
        sink.undo_all();
        assert_eq!(fs::read_to_string(t.lnk()).unwrap(), "người dùng sửa");
        // Thư mục cha còn file khác → giữ, file của Transfer OS vẫn bị xóa.
        let t = target();
        let mut sink = Sink::new(&t);
        assert_eq!(apply_t(&t, &sample(), &mut sink).status, ItemStatus::Done);
        fs::write(t.loc.join(r"Acme\readme.txt"), "x").unwrap();
        sink.undo_all();
        assert_eq!(t.tree(), r"Acme|Acme\readme.txt");
    }

    #[test]
    fn role_checks_fail() {
        let t = target();
        // Đích ngoài app_files.
        let mut p = sample();
        p.target = pf(r"Acme\Other.exe");
        fs::write(t.tmp.0.join(r"PF\Acme\Other.exe"), minimal_pe()).unwrap();
        let o = apply_t(&t, &p, &mut Sink::new(&t));
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("chưa được chép"), "{}", o.message);
        // Đích chỉ là `MZ` (trong app_files).
        let mut t = target();
        let mz = t.tmp.0.join(r"PF\Acme\Mz.exe");
        fs::write(&mz, b"MZ").unwrap();
        t.files.insert(normalize_file_path(&mz));
        let mut p = sample();
        p.target = pf(r"Acme\Mz.exe");
        p.icon = None;
        let o = apply_t(&t, &p, &mut Sink::new(&t));
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(
            o.message.contains("không phải tệp chương trình"),
            "{}",
            o.message
        );
        // Thư mục làm việc ngoài thư mục cài; biểu tượng ngoài app_files.
        let t = target();
        let mut p = sample();
        p.working_dir = Some(LogicalPath::new(PathRoot::ProgramFiles, "").unwrap());
        assert_eq!(
            apply_t(&t, &p, &mut Sink::new(&t)).status,
            ItemStatus::Failed
        );
        let mut p = sample();
        p.icon = Some(ShortcutIcon {
            path: pf(r"Acme\data"),
            index: 0,
        });
        assert_eq!(
            apply_t(&t, &p, &mut Sink::new(&t)).status,
            ItemStatus::Failed
        );
        // Token đường dẫn không có.
        let mut p = sample();
        p.arguments = vec![ArgToken::Path {
            path: pf(r"Acme\none.cfg"),
        }];
        assert_eq!(
            apply_t(&t, &p, &mut Sink::new(&t)).status,
            ItemStatus::Failed
        );
        // `rel` có `..` hay không kết thúc `.lnk`.
        for rel in [r"..\Acme.lnk", r"Acme\Acme.url"] {
            let mut p = sample();
            p.rel = rel.into();
            let o = apply_t(&t, &p, &mut Sink::new(&t));
            assert_eq!(o.status, ItemStatus::Failed, "{rel}");
        }
        assert_eq!(t.tree(), "");
        // Token đường dẫn có thật trong thư mục cài → vào chuỗi đối số đã dựng; thông báo không
        // lộ đối số bí mật giả.
        let mut p = sample();
        p.arguments = vec![
            ArgToken::Text {
                value: SECRET.into(),
            },
            ArgToken::Path {
                path: pf(r"Acme\data"),
            },
        ];
        let o = apply_t(&t, &p, &mut Sink::new(&t));
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        assert!(!o.message.contains("test-secret"));
        let body = fs::read_to_string(t.lnk()).unwrap();
        let want = format!(r"|{SECRET} {}\Acme\data", t.tmp.0.join("PF").display());
        assert!(body.ends_with(&want), "{body}");
    }

    #[test]
    fn junction_parent_is_never_written_or_deleted_through() {
        let t = target();
        let elsewhere = t.tmp.0.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        crate::walk::tests::junction(&t.loc.join("Acme"), &elsewhere);
        let mut sink = Sink::new(&t);
        let o = apply_t(&t, &sample(), &mut sink);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(o.message.contains("liên kết"), "{}", o.message);
        assert!(sink.records.is_empty());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        fs::remove_dir(t.loc.join("Acme")).unwrap();
        // Áp xong rồi thư mục cha bị thay bằng junction trỏ tới bản giống hệt: hoàn tác không xóa
        // gì qua junction.
        let mut sink = Sink::new(&t);
        assert_eq!(apply_t(&t, &sample(), &mut sink).status, ItemStatus::Done);
        let bytes = fs::read(t.lnk()).unwrap();
        fs::write(elsewhere.join("Acme.lnk"), &bytes).unwrap();
        fs::remove_file(t.lnk()).unwrap();
        fs::remove_dir(t.loc.join("Acme")).unwrap();
        crate::walk::tests::junction(&t.loc.join("Acme"), &elsewhere);
        for (r, _) in sink.records.iter().rev() {
            match r {
                // File: không xóa qua junction, báo lỗi để người dùng kiểm tra.
                ShortcutRecord::File(_) => {
                    let e = undo_shortcut(r).unwrap_err().to_string();
                    assert!(e.contains("liên kết"), "{e}");
                }
                // Thư mục nay là junction: không phải của Transfer OS, để yên.
                ShortcutRecord::Dir(_) => undo_shortcut(r).unwrap(),
            }
        }
        assert_eq!(fs::read(elsewhere.join("Acme.lnk")).unwrap(), bytes);
        assert!(t.loc.join("Acme").exists(), "junction bị xóa");
        fs::remove_dir(t.loc.join("Acme")).unwrap();
    }

    /// Hoàn tác mở đích chỉ chia sẻ đọc: giữa lúc băm và lúc xóa (móc chạy **trong** `undo_file`
    /// thật) không ai thay, ghi hay đổi tên được file, thư mục cha hay thư mục vị trí, nên không
    /// bao giờ xóa nhầm file mới.
    #[test]
    fn undo_handle_blocks_replacement_between_hash_and_delete() {
        let t = target();
        let mut sink = Sink::new(&t);
        assert_eq!(apply_t(&t, &sample(), &mut sink).status, ItemStatus::Done);
        let tried = std::rc::Rc::new(std::cell::Cell::new(false));
        let (lnk, loc, flag) = (t.lnk(), t.loc.clone(), tried.clone());
        BEFORE_UNDO_DELETE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                assert!(fs::write(&lnk, "mới").is_err(), "ghi đè");
                assert!(
                    fs::rename(&lnk, loc.join(r"Acme\x.lnk")).is_err(),
                    "đổi tên"
                );
                assert!(fs::remove_file(&lnk).is_err(), "xóa");
                assert!(
                    fs::rename(loc.join("Acme"), loc.join("Moved")).is_err(),
                    "đổi tên cha"
                );
                let away = loc.with_file_name("LOC-moved");
                assert!(fs::rename(&loc, &away).is_err(), "đổi tên thư mục vị trí");
                flag.set(true);
            }));
        });
        sink.undo_all();
        BEFORE_UNDO_DELETE.with(|h| *h.borrow_mut() = None);
        assert!(tried.get(), "móc không chạy");
        assert_eq!(t.tree(), "");
    }

    /// File tạm có sẵn lúc `CREATE_NEW` → `Failed`, không ghi gì vào đó. Hoàn tác: rỗng → xóa (ca dư
    /// chấp nhận, không mất dữ liệu); có nội dung khác (của bên khác, hay ghi dở) → giữ nguyên.
    #[test]
    fn existing_or_partial_temp_is_deleted_only_when_empty_or_ours() {
        let tmp_rel = format!(r"Acme\{}", temp_name(RUN));
        for content in ["", "của người khác"] {
            let t = target();
            fs::create_dir(t.loc.join("Acme")).unwrap();
            fs::write(t.loc.join(&tmp_rel), content).unwrap();
            let mut sink = Sink::new(&t);
            let o = apply_t(&t, &sample(), &mut sink);
            assert_eq!(o.status, ItemStatus::Failed, "{content:?}");
            assert!(o.message.contains("tệp tạm"), "{}", o.message);
            assert_eq!(fs::read_to_string(t.loc.join(&tmp_rel)).unwrap(), content);
            assert!(!t.lnk().exists());
            sink.undo_all();
            if content.is_empty() {
                assert_eq!(t.tree(), "Acme", "file tạm rỗng phải bị xóa");
            } else {
                assert_eq!(fs::read_to_string(t.loc.join(&tmp_rel)).unwrap(), content);
            }
        }
        // Mất điện sau bản ghi (trước `CREATE_NEW`), rồi bên khác tạo file tạm có nội dung; hay
        // mất điện lúc ghi (nội dung không phải bản `.lnk` đầy đủ): hoàn tác giữ nguyên.
        for (step, foreign) in [
            (Step::FileRecorded, "của bên khác"),
            (Step::TempCreated, "\0\0\0\0"),
        ] {
            let t = target();
            let mut sink = Sink::new(&t);
            let hooks = Hooks {
                crash: Some(step),
                ..Default::default()
            };
            apply_hooks(&t, &sample(), &mut sink, &hooks);
            fs::write(t.loc.join(&tmp_rel), foreign).unwrap();
            sink.undo_all();
            assert_eq!(fs::read_to_string(t.loc.join(&tmp_rel)).unwrap(), foreign);
            assert_eq!(t.tree(), format!("Acme|{tmp_rel}"));
        }
    }

    /// Bên khác đang mở thư mục vị trí (và cấp cha của nó) với quyền DELETE, như Explorer hay phần
    /// mềm đồng bộ: áp và hoàn tác vẫn chạy (mở tương đối handle, chia sẻ đầy đủ).
    #[test]
    fn location_open_is_not_blocked_by_other_handles() {
        use std::os::windows::fs::OpenOptionsExt;
        let t = target();
        let hold = |p: &Path| {
            fs::OpenOptions::new()
                .access_mode(DELETE.0 | FILE_READ_ATTRIBUTES.0)
                .share_mode(SHARE_ALL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(p)
                .unwrap()
        };
        let held = (hold(&t.loc), hold(&t.tmp.0));
        let mut sink = Sink::new(&t);
        let o = apply_t(&t, &sample(), &mut sink);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        sink.undo_all();
        assert_eq!(t.tree(), "");
        drop(held);
    }

    /// Một cấp của thư mục vị trí: tag OneDrive (không có bit name surrogate) được nhận; junction,
    /// symlink hay tag bất kỳ có bit name surrogate bị từ chối; không phải thư mục bị từ chối.
    #[test]
    fn location_dir_tags() {
        let rp = FILE_ATTRIBUTE_REPARSE_POINT.0;
        const DIR: u32 = 0x10;
        assert!(location_dir_ok(DIR, 0, true).is_ok());
        assert!(
            location_dir_ok(DIR | rp, 0x9000_001A, true).is_ok(),
            "OneDrive cloud"
        );
        assert!(
            location_dir_ok(DIR | rp, 0x9000_601A, true).is_ok(),
            "cloud khác"
        );
        // Tag có bit surrogate nhưng thuộc tính không có reparse: không phải reparse point.
        assert!(location_dir_ok(DIR, 0xA000_0003, true).is_ok());
        for tag in [0xA000_0003u32, 0xA000_000C, 0x2000_0000, 0xB000_001A] {
            let e = location_dir_ok(DIR | rp, tag, true).unwrap_err();
            assert!(is_link(&e), "{tag:#x}");
        }
        assert!(location_dir_ok(0x20, 0, false).is_err());
    }

    /// Chính thư mục vị trí bị thay bằng junction (sau khi áp) trỏ tới thư mục có bản giống từng
    /// byte: hoàn tác không xóa gì bên đích junction; áp cũng không đi qua.
    #[test]
    fn location_root_replaced_by_junction_is_not_followed() {
        let t = target();
        let mut sink = Sink::new(&t);
        assert_eq!(apply_t(&t, &sample(), &mut sink).status, ItemStatus::Done);
        let bytes = fs::read(t.lnk()).unwrap();
        let elsewhere = t.tmp.0.join("elsewhere");
        fs::create_dir_all(elsewhere.join("Acme")).unwrap();
        fs::write(elsewhere.join(r"Acme\Acme.lnk"), &bytes).unwrap();
        fs::rename(&t.loc, t.tmp.0.join("LOC-old")).unwrap();
        crate::walk::tests::junction(&t.loc, &elsewhere);
        for (r, _) in sink.records.iter().rev() {
            let e = undo_shortcut(r).unwrap_err().to_string();
            assert!(e.contains("liên kết"), "{e}");
        }
        assert_eq!(fs::read(elsewhere.join(r"Acme\Acme.lnk")).unwrap(), bytes);
        assert!(t.loc.join("Acme").exists());
        // Áp vào vị trí là junction: `Failed`, không ghi gì bên đích.
        fs::remove_file(elsewhere.join(r"Acme\Acme.lnk")).unwrap();
        fs::remove_dir(elsewhere.join("Acme")).unwrap();
        let mut sink = Sink::new(&t);
        let o = apply_t(&t, &sample(), &mut sink);
        assert_eq!(o.status, ItemStatus::Failed);
        assert!(
            o.message.contains("Thư mục vị trí") && o.message.contains("là liên kết"),
            "{}",
            o.message
        );
        // Không lộ đường dẫn tuyệt đối.
        assert!(!o.message.contains(":\\"), "{}", o.message);
        assert!(
            !o.message.contains(&*t.tmp.0.to_string_lossy()),
            "{}",
            o.message
        );
        assert!(sink.records.is_empty());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        fs::remove_dir(&t.loc).unwrap();
    }

    // ---- applier ----

    fn item(p: &ShortcutPayload, owner: Option<&str>) -> Item {
        Item {
            id: tos_model::ItemId(9),
            group: "Acme".into(),
            context: if owner.is_some() {
                tos_model::RunContext::User
            } else {
                tos_model::RunContext::Admin
            },
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Shortcut,
                name: p.rel.clone(),
                payload: serde_json::to_value(p).unwrap(),
                streams: vec![],
            }),
        }
    }

    struct VecJournal {
        entries: RefCell<Vec<JournalEntry>>,
        dir: TempDir,
        n: u32,
    }

    impl Journal for VecJournal {
        fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
            self.entries.borrow_mut().push(entry);
            Ok(())
        }

        fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
            self.n += 1;
            let p = self.dir.0.join(format!("{:08}", self.n));
            File::create_new(&p).unwrap();
            Ok(p)
        }
    }

    #[test]
    fn applier_records_user_and_undoes() {
        let t = target();
        let a = ShortcutApplier::with_shell(FakeShell { loc: t.loc.clone() });
        assert_eq!(a.name(), "shortcut");
        let src = "S-1-5-21-1-2-3-1001";
        let dst = "S-1-5-21-9-9-9-1002";
        let mut ctx = t.ctx.clone();
        ctx.sid_map.insert(Sid(src.into()), Sid(dst.into()));
        let it = item(&sample(), Some(src));
        assert!(a.can_apply(&it.kind));
        let mut j = VecJournal {
            entries: RefCell::new(Vec::new()),
            dir: TempDir::new("tos-shortcut-vj").unwrap(),
            n: 0,
        };
        let r = a.apply(&it, None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let entries = j.entries.borrow().clone();
        assert_eq!(entries.len(), 2);
        for e in &entries {
            assert_eq!(e.owner, "shortcut");
            assert_eq!(e.user, Some(Sid(dst.into())));
        }
        for e in entries.iter().rev() {
            a.undo(e).unwrap();
        }
        assert_eq!(t.tree(), "");
        // Vị trí chung không có owner, user = None.
        let mut p = sample();
        p.location = ShortcutLocation::CommonDesktop;
        let r = a.apply(&item(&p, None), None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Done);
        assert!(j.entries.borrow()[2..].iter().all(|e| e.user.is_none()));
        // Owner không khớp vị trí, thiếu thư mục cài, pha bật.
        let fails = [item(&p, Some(src)), item(&sample(), None)];
        for it in &fails {
            assert_eq!(a.apply(it, None, &ctx, &mut j).status, ItemStatus::Failed);
        }
        let no_dir = ApplyContext {
            install_dir: None,
            ..ctx.clone()
        };
        assert_eq!(
            a.apply(&item(&p, None), None, &no_dir, &mut j).status,
            ItemStatus::Failed
        );
        let act = ApplyContext {
            phase: ApplyPhase::Activate,
            ..ctx.clone()
        };
        assert_eq!(
            a.apply(&item(&p, None), None, &act, &mut j).status,
            ItemStatus::Skipped
        );
        // Payload hỏng → Failed, không lộ dữ liệu.
        let mut bad = item(&p, None);
        if let ItemKind::Setting(s) = &mut bad.kind {
            s.payload = json!({ "rel": SECRET });
        }
        let r = a.apply(&bad, None, &ctx, &mut j);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap_or_default().contains("test-secret"));
    }

    // ---- COM thật (trong thư mục tạm) ----

    /// Shell có `.lnk` thật nhưng vị trí là thư mục tạm.
    struct TempShell(PathBuf);

    impl LinkShell for TempShell {
        fn location_dir(&self, _: ShortcutLocation) -> Result<PathBuf, ModelError> {
            Ok(self.0.clone())
        }

        fn write_link(&self, dest: &Path, link: &LinkSpec) -> Result<(), ModelError> {
            Win32Shell.write_link(dest, link)
        }
    }

    #[test]
    fn real_link_roundtrip_collect_and_apply() {
        let t = target();
        let exe = t.tmp.0.join(r"PF\Acme\Acme.exe");
        let dest = t.tmp.0.join("built.lnk");
        File::create_new(&dest).unwrap();
        let spec = LinkSpec {
            target: exe.clone(),
            arguments: r#"-open "a b""#.into(),
            working_dir: Some(t.tmp.0.join(r"PF\Acme")),
            icon: Some((exe.clone(), 1)),
            description: "Acme test".into(),
            show_cmd: 3,
            hotkey: 0x0641,
            app_user_model_id: Some("TransferOS.Test.Acme".into()),
        };
        Win32Shell.write_link(&dest, &spec).unwrap();
        let raw = read_link(&dest).unwrap();
        assert_eq!(Path::new(&raw.target), exe);
        assert_eq!(raw.arguments, spec.arguments);
        assert_eq!(Path::new(&raw.working_dir), t.tmp.0.join(r"PF\Acme"));
        assert_eq!(Path::new(&raw.icon_path), exe.as_path());
        assert_eq!(raw.icon_index, 1);
        assert_eq!(raw.description, "Acme test");
        assert_eq!((raw.show_cmd, raw.hotkey), (3, 0x0641));
        assert_eq!(
            raw.app_user_model_id.as_deref(),
            Some("TransferOS.Test.Acme")
        );
        // Thu: vị trí giả chứa shortcut của app, shortcut ngoài app, và junction (không đi vào).
        let loc = t.tmp.0.join("SRC");
        fs::create_dir_all(loc.join(r"Acme\Sub")).unwrap();
        fs::copy(&dest, loc.join(r"Acme\Sub\Acme.lnk")).unwrap();
        let other = t.tmp.0.join("other.lnk");
        File::create_new(&other).unwrap();
        let outside = LinkSpec {
            target: t.tmp.0.join("elsewhere.exe"),
            ..spec.clone()
        };
        fs::write(&outside.target, minimal_pe()).unwrap();
        Win32Shell.write_link(&other, &outside).unwrap();
        fs::copy(&other, loc.join("Other.lnk")).unwrap();
        fs::write(loc.join("notes.txt"), "x").unwrap();
        crate::walk::tests::junction(&loc.join("Loop"), &loc.join("Acme"));
        let sid = Sid("S-1-5-21-1-2-3-1001".into());
        let pf_root = t.tmp.0.join("PF");
        let got = collect_shortcuts(
            &[
                (
                    ShortcutLocation::UserDesktop,
                    Some(sid.clone()),
                    loc.clone(),
                ),
                // Vị trí user thiếu SID: bỏ cả vị trí.
                (ShortcutLocation::UserStartMenu, None, loc.clone()),
            ],
            &[pf_root.join("Acme")],
            &[(PathRoot::ProgramFiles, pf_root.clone())],
        )
        .unwrap();
        assert_eq!(got.items.len(), 1, "{got:?}");
        let found = &got.items[0];
        assert_eq!(found.owner, Some(sid));
        assert_eq!(found.install_dir, pf_root.join("Acme"));
        assert_eq!(found.item.kind, SettingKind::Shortcut);
        assert_eq!(found.item.name, r"Acme\Sub\Acme.lnk");
        let p: ShortcutPayload = serde_json::from_value(found.item.payload.clone()).unwrap();
        assert_eq!(p.location, ShortcutLocation::UserDesktop);
        assert_eq!(p.target, pf(r"Acme\Acme.exe"));
        assert_eq!(p.working_dir, Some(pf("Acme")));
        assert_eq!(p.app_user_model_id.as_deref(), Some("TransferOS.Test.Acme"));
        assert_eq!(got.skipped.get(&ShortcutSkip::NotApp), Some(&1));
        assert!(got.too_large.is_empty());
        fs::remove_dir(loc.join("Loop")).unwrap();
        // Áp bằng COM thật vào vị trí giả, rồi hoàn tác.
        let mut sink = Sink::new(&t);
        let shell = TempShell(t.loc.clone());
        let o = apply_shortcut(&shell, &sample(), &t.ctx, &t.env(), &mut sink);
        assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
        let made = read_link(&t.lnk()).unwrap();
        assert_eq!(Path::new(&made.target), exe);
        sink.undo_all();
        assert_eq!(t.tree(), "");
    }

    /// Vị trí thật của phiên (kể cả Desktop chuyển hướng OneDrive): chờ thử máy thật.
    #[test]
    #[ignore = "chỉ chạy trên VM: ghi lối tắt vào menu Start/Desktop thật của user (kể cả Desktop OneDrive)"]
    fn real_known_folders_apply_and_undo() {
        let t = target();
        for loc in [
            ShortcutLocation::UserStartMenu,
            ShortcutLocation::UserDesktop,
        ] {
            let dir = Win32Shell.location_dir(loc).unwrap();
            assert!(
                normalize_path(&dir.to_string_lossy()).is_some(),
                "{}",
                dir.display()
            );
            let mut p = sample();
            p.location = loc;
            p.rel = r"TransferOS-VM-Test\Acme.lnk".into();
            let mut sink = Sink::new(&t);
            let o = apply_shortcut(&Win32Shell, &p, &t.ctx, &t.env(), &mut sink);
            assert_eq!(o.status, ItemStatus::Done, "{}", o.message);
            sink.undo_all();
            assert!(!dir.join("TransferOS-VM-Test").exists());
        }
    }
}
