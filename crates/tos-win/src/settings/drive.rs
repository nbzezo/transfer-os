//! Ổ mạng đã map (P2-3, R-P2-6): ánh xạ chữ ổ → thư mục chia sẻ `\\server\share` của từng user.
//!
//! - Thu: mỗi ánh xạ được nhớ (persistent, `WNetOpenEnumW(RESOURCE_REMEMBERED)`) của **phiên đang
//!   chạy** một mục (`owner = SID nguồn`, `RunContext::User`), tên mục `"Z:"`. Không thu tên đăng
//!   nhập/mật khẩu (P2-13). Chỉ dùng API WNet và mã lỗi, không đọc chữ in ra của `net use`.
//! - Áp (trong phiên user đích, `common::require_session_user`): chữ ổ đã map đúng thư mục đó (nối
//!   hay chỉ nhớ) → `Skipped`; chữ ổ là ổ cục bộ hoặc map tới thư mục khác → `Manual`. Còn lại ghi
//!   journal rồi `WNetAddConnection2W(CONNECT_UPDATE_PROFILE)`, không hỏi mật khẩu
//!   (không `CONNECT_INTERACTIVE`), không lưu credential. Cần mật khẩu/máy chủ không tới được →
//!   `Manual`.
//! - Hoàn tác (cũng trong phiên user đó): chữ ổ còn map đúng thư mục đã thêm → gỡ
//!   (`WNetCancelConnection2W(CONNECT_UPDATE_PROFILE)`, không ép); map khác hoặc không có → thôi.
//!   Gỡ lỗi (file đang mở...) → `Err`.
//!
//! Rủi ro đã biết: nối tới `\\server` trong gói làm Windows tự xác thực bằng tài khoản user tới
//! máy chủ đó (như khi user tự map). Gói chỉ đến từ máy nguồn đã ghép đôi.

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ACCOUNT_DISABLED, ERROR_ACCOUNT_LOCKED_OUT,
    ERROR_ACCOUNT_RESTRICTION, ERROR_ALREADY_ASSIGNED, ERROR_BAD_NET_NAME, ERROR_BAD_NETPATH,
    ERROR_CONNECTION_UNAVAIL, ERROR_DEVICE_ALREADY_REMEMBERED, ERROR_DEVICE_IN_USE,
    ERROR_EXTENDED_ERROR, ERROR_HOST_UNREACHABLE, ERROR_INVALID_PASSWORD, ERROR_LOGON_FAILURE,
    ERROR_MORE_DATA, ERROR_NETNAME_DELETED, ERROR_NETWORK_ACCESS_DENIED, ERROR_NETWORK_BUSY,
    ERROR_NETWORK_UNREACHABLE, ERROR_NO_LOGON_SERVERS, ERROR_NO_MORE_ITEMS,
    ERROR_NO_NET_OR_BAD_PATH, ERROR_NO_NETWORK, ERROR_NOT_CONNECTED, ERROR_OPEN_FILES,
    ERROR_PASSWORD_EXPIRED, ERROR_PASSWORD_MUST_CHANGE, ERROR_REM_NOT_LIST, ERROR_SEM_TIMEOUT,
    ERROR_SESSION_CREDENTIAL_CONFLICT, ERROR_SUCCESS, ERROR_TRUSTED_RELATIONSHIP_FAILURE,
    ERROR_UNEXP_NET_ERR, HANDLE, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::WNet::{
    CONNECT_UPDATE_PROFILE, NETRESOURCEW, RESOURCE_REMEMBERED, RESOURCETYPE_DISK,
    WNET_OPEN_ENUM_USAGE, WNetAddConnection2W, WNetCancelConnection2W, WNetCloseEnum,
    WNetEnumResourceW, WNetGetConnectionW, WNetOpenEnumW,
};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use super::common::{
    collected, decode, encode, require_session_user, setting_of, target_user, to_result, undo_of,
};
use crate::{Ctx, WinError};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::MappedDrive`.
pub const NAME: &str = "mapped_drive";

/// Độ dài tối đa (đơn vị UTF-16) của đường dẫn mạng nhận từ gói (`MAX_PATH`).
const MAX_REMOTE: usize = 260;
/// `GetDriveTypeW`: ổ mạng (`DRIVE_REMOTE`, feature `Win32_System_WindowsProgramming` không bật).
const DRIVE_REMOTE: u32 = 4;
/// Bộ đệm `WNetEnumResourceW` lớn nhất chấp nhận (byte).
const MAX_ENUM_BUFFER: usize = 1024 * 1024;

/// Một ánh xạ ổ mạng. Đây cũng là payload của mục và `undo` trong
/// `JournalAction::Setting { kind: MappedDrive, .. }`:
///
/// ```json
/// { "letter": "Z", "remote": "\\\\srv\\share" }
/// ```
/// `letter` là chữ ổ D–Z (viết hoa); `remote` là `\\server\share[\path]`, ≤ 260 ký tự. Undo:
/// ánh xạ đã thêm, hoàn tác chỉ gỡ khi chữ ổ còn map đúng `remote` đó.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub letter: char,
    pub remote: String,
}

impl Mapping {
    /// Kiểm dữ liệu không tin cậy (gói, bản ghi hoàn tác) và chuẩn hóa chữ ổ thành chữ hoa;
    /// `what` là cụm danh từ cho thông báo, lỗi không trích dữ liệu.
    fn validated(self, what: &str) -> Result<Self, ModelError> {
        let letter = self.letter.to_ascii_uppercase();
        if !('D'..='Z').contains(&letter) {
            return Err(ModelError::Other(format!(
                "chữ ổ trong {what} không hợp lệ (chỉ nhận D–Z)"
            )));
        }
        if !valid_unc(&self.remote) {
            return Err(ModelError::Other(format!(
                "đường dẫn mạng trong {what} không hợp lệ (cần dạng \\\\máy-chủ\\thư-mục)"
            )));
        }
        Ok(Self {
            letter,
            remote: self.remote,
        })
    }
}

/// `\\server\share[\path]`: ít nhất 2 thành phần không rỗng, không `.`/`..`, không ký tự điều
/// khiển, không `/ : * ? " < > |` (loại cả đường dẫn thiết bị `\\?\`, `\\.\`), ≤ `MAX_REMOTE`.
fn valid_unc(s: &str) -> bool {
    if s.encode_utf16().count() > MAX_REMOTE
        || s.starts_with(r"\\?\")
        || s.starts_with(r"\\.\")
        || s.chars()
            .any(|c| c.is_control() || matches!(c, '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return false;
    }
    let Some(rest) = s.strip_prefix(r"\\") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('\\').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && *p != "." && *p != "..")
}

/// So đường dẫn mạng không phân biệt hoa thường.
fn same_remote(a: &str, b: &str) -> bool {
    a.to_uppercase() == b.to_uppercase()
}

/// Một mục của `WNetEnumResourceW` → ánh xạ nếu là ổ đĩa (`RESOURCETYPE_DISK`), tên cục bộ dạng
/// `X:` với X trong D–Z, tên mạng là UNC hợp lệ. Mục khác bị bỏ.
fn to_mapping(dw_type: u32, local: Option<&str>, remote: Option<&str>) -> Option<Mapping> {
    if dw_type != RESOURCETYPE_DISK.0 {
        return None;
    }
    let mut chars = local?.chars();
    let (Some(letter), Some(':'), None) = (chars.next(), chars.next(), chars.next()) else {
        return None;
    };
    Mapping {
        letter,
        remote: remote?.to_string(),
    }
    .validated("ánh xạ")
    .ok()
}

/// Trạng thái hiện tại của một chữ ổ mạng: `connected = false` là chỉ nhớ, chưa nối.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Conn {
    pub remote: String,
    pub connected: bool,
}

/// API ổ mạng của phiên đang chạy; test thay bằng bản giả (không đụng máy thật).
pub(crate) trait DriveApi {
    /// Các ánh xạ được nhớ (đã lọc bằng `to_mapping`).
    fn remembered(&self) -> crate::Result<Vec<Mapping>>;
    /// `WNetGetConnectionW`: `None` = chữ ổ không phải ổ mạng của phiên.
    fn connection(&self, letter: char) -> crate::Result<Option<Conn>>;
    /// Chữ ổ đang được một ổ không phải ổ mạng dùng.
    fn local_drive(&self, letter: char) -> crate::Result<bool>;
    /// Map và nhớ ánh xạ; lỗi = mã Win32.
    fn add(&self, letter: char, remote: &str) -> Result<(), u32>;
    /// Gỡ ánh xạ và bỏ nhớ; chưa nối thì `Ok`. Lỗi = mã Win32.
    fn cancel(&self, letter: char) -> Result<(), u32>;
}

/// Ánh xạ hiện tại của chữ ổ (nối hay chỉ nhớ): `connection` kết hợp với `remembered`.
fn current(api: &dyn DriveApi, letter: char) -> crate::Result<Option<Conn>> {
    if let Some(c) = api.connection(letter)? {
        return Ok(Some(c));
    }
    Ok(api
        .remembered()?
        .into_iter()
        .find(|m| m.letter == letter)
        .map(|m| Conn {
            remote: m.remote,
            connected: false,
        }))
}

// ---- bản thật ----

/// Gọi API WNet (`mpr.dll`) trong phiên đang chạy.
pub(crate) struct RealDrive;

/// Handle của `WNetOpenEnumW`, đóng bằng `WNetCloseEnum` khi drop (mọi đường thoát).
struct EnumHandle(HANDLE);

impl Drop for EnumHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful WNetOpenEnumW and is closed exactly once.
        let _ = unsafe { WNetCloseEnum(self.0) };
    }
}

/// Chép chuỗi do WNet trả (có thể null).
fn wide(p: PWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: non-null NUL-terminated UTF-16 string inside the enumeration buffer, still alive.
    unsafe { p.to_string() }.ok()
}

/// Chuỗi trong bộ đệm UTF-16 tới NUL đầu tiên.
fn until_nul(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn win_err(r: WIN32_ERROR, what: &str) -> WinError {
    match r.ok().ctx(what) {
        Err(e) => e,
        Ok(()) => WinError::Invalid(format!("{what}: kết quả không mong đợi")),
    }
}

impl DriveApi for RealDrive {
    fn remembered(&self) -> crate::Result<Vec<Mapping>> {
        let mut h = HANDLE::default();
        // SAFETY: `h` is a valid out-pointer; no container resource (None) as RESOURCE_REMEMBERED
        // requires; usage is ignored for this scope.
        let r = unsafe {
            WNetOpenEnumW(
                RESOURCE_REMEMBERED,
                RESOURCETYPE_DISK,
                WNET_OPEN_ENUM_USAGE(0),
                None,
                &mut h,
            )
        };
        if r != ERROR_SUCCESS {
            return Err(win_err(r, "WNetOpenEnumW"));
        }
        let h = EnumHandle(h);
        // u64 để bộ đệm căn 8 byte như NETRESOURCEW (có con trỏ).
        let mut buf: Vec<u64> = vec![0; 16 * 1024 / 8];
        let mut out = Vec::new();
        for _ in 0..1024 {
            let mut count = u32::MAX;
            let mut size = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
            // SAFETY: `buf` is writable for `size` bytes and 8-byte aligned; `count`/`size` are
            // valid in/out pointers; the handle is open.
            let r =
                unsafe { WNetEnumResourceW(h.0, &mut count, buf.as_mut_ptr().cast(), &mut size) };
            match r {
                ERROR_SUCCESS => {
                    let room = buf.len() * 8 / size_of::<NETRESOURCEW>();
                    let n = (count as usize).min(room);
                    // SAFETY: on success the buffer starts with `count` NETRESOURCEW structs (bounded
                    // by the buffer size above) whose string pointers point into `buf` or are null;
                    // the slice is dropped before `buf` is reused.
                    let entries = unsafe {
                        std::slice::from_raw_parts(buf.as_ptr().cast::<NETRESOURCEW>(), n)
                    };
                    out.extend(entries.iter().filter_map(|e| {
                        to_mapping(
                            e.dwType.0,
                            wide(e.lpLocalName).as_deref(),
                            wide(e.lpRemoteName).as_deref(),
                        )
                    }));
                }
                ERROR_NO_MORE_ITEMS => {
                    out.sort_by_key(|m| m.letter);
                    out.dedup_by_key(|m| m.letter);
                    return Ok(out);
                }
                ERROR_MORE_DATA => {
                    let want = (size as usize).max(buf.len() * 16);
                    if want > MAX_ENUM_BUFFER {
                        return Err(WinError::Invalid(
                            "WNetEnumResourceW: bộ đệm cần quá lớn".into(),
                        ));
                    }
                    buf = vec![0; want.div_ceil(8)];
                }
                e => return Err(win_err(e, "WNetEnumResourceW")),
            }
        }
        Err(WinError::Invalid(
            "WNetEnumResourceW: quá nhiều lần đọc".into(),
        ))
    }

    fn connection(&self, letter: char) -> crate::Result<Option<Conn>> {
        let local = HSTRING::from(format!("{letter}:"));
        let mut buf = vec![0u16; MAX_REMOTE + 40];
        for _ in 0..3 {
            let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `local` is NUL-terminated and alive; `buf` is writable for `len` UTF-16 units.
            let r = unsafe { WNetGetConnectionW(&local, Some(PWSTR(buf.as_mut_ptr())), &mut len) };
            match r {
                ERROR_SUCCESS => {
                    return Ok(Some(Conn {
                        remote: until_nul(&buf),
                        connected: true,
                    }));
                }
                ERROR_CONNECTION_UNAVAIL => {
                    let remote = until_nul(&buf);
                    if !remote.is_empty() {
                        return Ok(Some(Conn {
                            remote,
                            connected: false,
                        }));
                    }
                    // Nhớ nhưng không trả tên: lấy từ danh sách nhớ.
                    return Ok(self
                        .remembered()?
                        .into_iter()
                        .find(|m| m.letter == letter)
                        .map(|m| Conn {
                            remote: m.remote,
                            connected: false,
                        }));
                }
                ERROR_NOT_CONNECTED => return Ok(None),
                ERROR_MORE_DATA => {
                    let want = (len as usize).max(buf.len() * 2);
                    if want > MAX_ENUM_BUFFER {
                        break;
                    }
                    buf.resize(want, 0);
                }
                e => return Err(win_err(e, "WNetGetConnectionW")),
            }
        }
        Err(WinError::Invalid(
            "WNetGetConnectionW: bộ đệm đổi cỡ liên tục".into(),
        ))
    }

    fn local_drive(&self, letter: char) -> crate::Result<bool> {
        let bit = u32::from(letter.to_ascii_uppercase()).wrapping_sub(u32::from('A'));
        if bit >= 26 {
            return Ok(false);
        }
        // SAFETY: no arguments; returns a bitmask, 0 on failure.
        let mask = unsafe { GetLogicalDrives() };
        if mask == 0 {
            return Err(windows::core::Error::from_thread()).ctx("GetLogicalDrives");
        }
        if mask & (1 << bit) == 0 {
            return Ok(false);
        }
        let root = HSTRING::from(format!("{letter}:\\"));
        // SAFETY: `root` is a NUL-terminated root path alive for the call.
        let kind = unsafe { GetDriveTypeW(&root) };
        Ok(kind != DRIVE_REMOTE)
    }

    fn add(&self, letter: char, remote: &str) -> Result<(), u32> {
        let mut local = wide_nul(&format!("{letter}:"));
        let mut remote = wide_nul(remote);
        let nr = NETRESOURCEW {
            dwType: RESOURCETYPE_DISK,
            lpLocalName: PWSTR(local.as_mut_ptr()),
            lpRemoteName: PWSTR(remote.as_mut_ptr()),
            ..Default::default()
        };
        // SAFETY: `nr` points to NUL-terminated buffers owned by `local`/`remote`, alive for the
        // call; null password/user = current credentials; no CONNECT_INTERACTIVE (never prompts).
        let r = unsafe {
            WNetAddConnection2W(&nr, PCWSTR::null(), PCWSTR::null(), CONNECT_UPDATE_PROFILE)
        };
        if r == ERROR_SUCCESS { Ok(()) } else { Err(r.0) }
    }

    fn cancel(&self, letter: char) -> Result<(), u32> {
        let local = HSTRING::from(format!("{letter}:"));
        // SAFETY: `local` is NUL-terminated and alive; fForce = false (never closes open files).
        let r = unsafe { WNetCancelConnection2W(&local, CONNECT_UPDATE_PROFILE, false) };
        match r {
            ERROR_SUCCESS | ERROR_NOT_CONNECTED => Ok(()),
            e => Err(e.0),
        }
    }
}

// ---- collector ----

/// Thu ánh xạ ổ mạng được nhớ của phiên đang chạy (chỉ đọc). Chỉ thu khi user của phiên nằm
/// trong `users` (ổ mạng là của phiên, không đọc được cho user khác).
pub struct DriveCollector {
    api: Box<dyn DriveApi>,
    session_sid: fn() -> crate::Result<String>,
}

impl DriveCollector {
    pub fn new() -> Self {
        Self {
            api: Box::new(RealDrive),
            session_sid: crate::profile::current_user_sid,
        }
    }
}

impl Default for DriveCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for DriveCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::User
    }

    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        let me = (self.session_sid)()?;
        let Some(user) = users.iter().find(|u| u.sid.0.eq_ignore_ascii_case(&me)) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for m in self.api.remembered()? {
            // Bản thật đã lọc; kiểm lại để bản giả/thay đổi sau không lọt mục hỏng vào gói.
            let Ok(m) = m.validated("ánh xạ") else {
                continue;
            };
            out.push(collected(
                Some(user.sid.clone()),
                SettingKind::MappedDrive,
                format!("{}:", m.letter),
                &m,
            )?);
        }
        Ok(out)
    }
}

// ---- applier ----

/// Lỗi xác thực/mạng khi map: người dùng map lại bằng tay.
fn needs_user(code: u32) -> bool {
    [
        ERROR_LOGON_FAILURE,
        ERROR_ACCESS_DENIED,
        ERROR_BAD_NETPATH,
        ERROR_BAD_NET_NAME,
        ERROR_NO_NET_OR_BAD_PATH,
        ERROR_SESSION_CREDENTIAL_CONFLICT,
        ERROR_EXTENDED_ERROR,
        ERROR_NO_NETWORK,
        ERROR_NETWORK_ACCESS_DENIED,
        ERROR_NETWORK_UNREACHABLE,
        ERROR_HOST_UNREACHABLE,
        ERROR_INVALID_PASSWORD,
        ERROR_ACCOUNT_RESTRICTION,
        ERROR_ACCOUNT_DISABLED,
        ERROR_ACCOUNT_LOCKED_OUT,
        ERROR_PASSWORD_EXPIRED,
        ERROR_PASSWORD_MUST_CHANGE,
        ERROR_NO_LOGON_SERVERS,
        ERROR_TRUSTED_RELATIONSHIP_FAILURE,
        ERROR_UNEXP_NET_ERR,
        ERROR_REM_NOT_LIST,
        ERROR_NETNAME_DELETED,
        ERROR_NETWORK_BUSY,
        ERROR_SEM_TIMEOUT,
    ]
    .iter()
    .any(|e| e.0 == code)
}

/// Áp ánh xạ ổ mạng trong phiên user đích; hoàn tác cũng trong phiên đó.
pub struct DriveApplier {
    api: Box<dyn DriveApi>,
    session_sid: fn() -> crate::Result<String>,
}

impl DriveApplier {
    pub fn new() -> Self {
        Self {
            api: Box::new(RealDrive),
            session_sid: crate::profile::current_user_sid,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::MappedDrive)?;
        if item.context != RunContext::User || item.owner.is_none() {
            return Err(ModelError::Other(
                "mục ổ mạng phải là mục của user (chạy trong phiên user)".into(),
            ));
        }
        let user = target_user(item, ctx);
        require_session_user(user.as_ref(), self.session_sid)?;
        let m = decode::<Mapping>(&s.payload, "ổ mạng của gói")?.validated("gói")?;
        let (letter, remote) = (m.letter, m.remote.as_str());

        match current(self.api.as_ref(), letter)? {
            Some(c) if same_remote(&c.remote, remote) => {
                return Ok((
                    ItemStatus::Skipped,
                    format!("ổ {letter}: đã được map tới {remote}"),
                ));
            }
            Some(_) => return Ok(taken(letter, remote)),
            None if self.api.local_drive(letter)? => return Ok(taken(letter, remote)),
            None => {}
        }

        journal.record(JournalEntry {
            owner: NAME.into(),
            user,
            action: JournalAction::Setting {
                kind: SettingKind::MappedDrive,
                name: s.name.clone(),
                undo: encode(&m)?,
            },
        })?;
        match self.api.add(letter, remote) {
            Ok(()) => Ok((
                ItemStatus::Done,
                format!("đã map ổ {letter}: tới {remote}; hoàn tác sẽ gỡ ánh xạ này"),
            )),
            Err(code) if needs_user(code) => Ok((
                ItemStatus::Manual,
                format!(
                    "map lại ổ {letter}: tới {remote} bằng tay (cần mật khẩu hoặc máy chủ không tới được; mã lỗi {code})"
                ),
            )),
            Err(code)
                if code == ERROR_ALREADY_ASSIGNED.0
                    || code == ERROR_DEVICE_ALREADY_REMEMBERED.0 =>
            {
                Ok((
                    ItemStatus::Manual,
                    format!(
                        "chữ ổ {letter} vừa bị dùng, hãy map {remote} sang chữ khác (mã lỗi {code})"
                    ),
                ))
            }
            Err(code) => Err(ModelError::Other(format!(
                "không map được ổ {letter}: (mã lỗi Win32 {code})"
            ))),
        }
    }
}

fn taken(letter: char, remote: &str) -> (ItemStatus, String) {
    (
        ItemStatus::Manual,
        format!("chữ ổ {letter} đã dùng, hãy map {remote} sang chữ khác"),
    )
}

impl Default for DriveApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl Applier for DriveApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::MappedDrive)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        to_result(item, self.apply_inner(item, ctx, journal))
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::MappedDrive)?;
        require_session_user(entry.user.as_ref(), self.session_sid)?;
        let m = decode::<Mapping>(undo, "hoàn tác ổ mạng")?.validated("bản ghi hoàn tác")?;
        let letter = m.letter;
        // Chỉ gỡ khi chữ ổ còn map đúng thư mục mình thêm (người dùng có thể đã map lại).
        let mine = |c: &Option<Conn>| {
            c.as_ref()
                .is_some_and(|c| same_remote(&c.remote, &m.remote))
        };
        if !mine(&current(self.api.as_ref(), letter)?) {
            return Ok(());
        }
        if let Err(code) = self.api.cancel(letter) {
            let hint = if code == ERROR_OPEN_FILES.0 || code == ERROR_DEVICE_IN_USE.0 {
                "; hãy đóng file đang mở trên ổ rồi hoàn tác lại"
            } else {
                ""
            };
            return Err(ModelError::Other(format!(
                "chưa gỡ được ổ mạng {letter}: (mã lỗi Win32 {code}){hint}"
            )));
        }
        // Gỡ báo thành công nhưng ánh xạ vẫn được nhớ: không báo xong giả.
        if mine(&current(self.api.as_ref(), letter)?) {
            return Err(ModelError::Other(format!(
                "ổ mạng {letter}: vẫn còn sau khi gỡ; hãy gỡ bằng tay trong File Explorer"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::super::common::testing::RecJournal;
    use super::*;
    use tos_model::{ItemId, SettingItem, Sid};

    const SOURCE: &str = "S-1-5-21-1-1001";
    const TARGET: &str = "S-1-5-21-2-1002";
    const OTHER: &str = "S-1-5-21-3-1003";
    const SHARE: &str = r"\\srv.test.invalid\share";

    /// Trạng thái một chữ ổ trên máy giả.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum State {
        /// Nối và nhớ.
        Connected(String),
        /// `WNetGetConnectionW` trả ERROR_CONNECTION_UNAVAIL kèm tên.
        Unavailable(String),
        /// `WNetGetConnectionW` trả ERROR_NOT_CONNECTED nhưng còn trong danh sách nhớ.
        RememberedOnly(String),
        /// Ổ cục bộ.
        Local,
    }

    #[derive(Default)]
    struct FakeDrive {
        drives: RefCell<BTreeMap<char, State>>,
        calls: RefCell<Vec<String>>,
        read_fails: Cell<bool>,
        add_err: Cell<Option<u32>>,
        cancel_err: Cell<Option<u32>>,
        /// `cancel` báo Ok mà không gỡ.
        cancel_noop: Cell<bool>,
    }

    impl FakeDrive {
        fn with(drives: &[(char, State)]) -> Rc<Self> {
            let f = Rc::new(Self::default());
            f.drives.borrow_mut().extend(drives.iter().cloned());
            f
        }

        fn read(&self, what: &str) -> crate::Result<()> {
            self.calls.borrow_mut().push(what.into());
            if self.read_fails.get() {
                Err(WinError::Invalid("đọc giả lỗi".into()))
            } else {
                Ok(())
            }
        }

        fn state(&self) -> String {
            format!("{:?}", self.drives.borrow())
        }
    }

    impl DriveApi for Rc<FakeDrive> {
        fn remembered(&self) -> crate::Result<Vec<Mapping>> {
            self.read("remembered")?;
            Ok(self
                .drives
                .borrow()
                .iter()
                .filter_map(|(l, s)| match s {
                    State::Connected(r) | State::Unavailable(r) | State::RememberedOnly(r) => {
                        Some(Mapping {
                            letter: *l,
                            remote: r.clone(),
                        })
                    }
                    State::Local => None,
                })
                .collect())
        }

        fn connection(&self, letter: char) -> crate::Result<Option<Conn>> {
            self.read("connection")?;
            Ok(match self.drives.borrow().get(&letter) {
                Some(State::Connected(r)) => Some(Conn {
                    remote: r.clone(),
                    connected: true,
                }),
                Some(State::Unavailable(r)) => Some(Conn {
                    remote: r.clone(),
                    connected: false,
                }),
                _ => None,
            })
        }

        fn local_drive(&self, letter: char) -> crate::Result<bool> {
            self.read("local")?;
            Ok(self.drives.borrow().get(&letter) == Some(&State::Local))
        }

        fn add(&self, letter: char, remote: &str) -> Result<(), u32> {
            self.calls.borrow_mut().push(format!("add {letter}"));
            if let Some(code) = self.add_err.get() {
                return Err(code);
            }
            self.drives
                .borrow_mut()
                .insert(letter, State::Connected(remote.into()));
            Ok(())
        }

        fn cancel(&self, letter: char) -> Result<(), u32> {
            self.calls.borrow_mut().push(format!("cancel {letter}"));
            if let Some(code) = self.cancel_err.get() {
                return Err(code);
            }
            if !self.cancel_noop.get() {
                let mut d = self.drives.borrow_mut();
                if d.get(&letter).is_some_and(|s| *s != State::Local) {
                    d.remove(&letter);
                }
            }
            Ok(())
        }
    }

    fn target_sid() -> crate::Result<String> {
        Ok(TARGET.into())
    }

    fn other_sid() -> crate::Result<String> {
        Ok(OTHER.into())
    }

    fn source_sid() -> crate::Result<String> {
        Ok(SOURCE.into())
    }

    fn applier(fake: &Rc<FakeDrive>) -> DriveApplier {
        DriveApplier {
            api: Box::new(fake.clone()),
            session_sid: target_sid,
        }
    }

    fn item_with(payload: serde_json::Value, context: RunContext, owner: Option<&str>) -> Item {
        Item {
            id: ItemId(3),
            group: "Ổ mạng".into(),
            context,
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::MappedDrive,
                name: "Z:".into(),
                payload,
                streams: vec![],
            }),
        }
    }

    fn item(payload: serde_json::Value) -> Item {
        item_with(payload, RunContext::User, Some(SOURCE))
    }

    fn z(remote: &str) -> serde_json::Value {
        serde_json::json!({ "letter": "Z", "remote": remote })
    }

    fn ctx() -> ApplyContext {
        ApplyContext {
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
            ..Default::default()
        }
    }

    fn profile(sid: &str) -> UserProfile {
        UserProfile {
            sid: Sid(sid.into()),
            account: r"MAY\test".into(),
            profile_dir: r"C:\Users\test".into(),
            is_domain: false,
        }
    }

    fn mutations(fake: &FakeDrive) -> Vec<String> {
        fake.calls
            .borrow()
            .iter()
            .filter(|c| c.starts_with("add") || c.starts_with("cancel"))
            .cloned()
            .collect()
    }

    #[test]
    fn collects_remembered_mappings_of_session_user() {
        let fake = FakeDrive::with(&[
            ('Z', State::Connected(SHARE.into())),
            (
                'Y',
                State::RememberedOnly(r"\\nas.test.invalid\data\sub".into()),
            ),
            // Bị lọc: chữ ổ C, đường dẫn không phải UNC, đường dẫn thiết bị.
            ('C', State::Connected(SHARE.into())),
            ('X', State::Connected(r"C:\local".into())),
            ('W', State::Connected(r"\\?\UNC\srv\share".into())),
            ('E', State::Local),
        ]);
        let c = DriveCollector {
            api: Box::new(fake.clone()),
            session_sid: source_sid,
        };
        assert_eq!(c.name(), NAME);
        assert_eq!(c.context(), RunContext::User);
        let out = c.collect(&[profile(OTHER), profile(SOURCE)]).unwrap();
        let got: Vec<(String, serde_json::Value)> = out
            .iter()
            .map(|c| {
                assert_eq!(c.owner, Some(Sid(SOURCE.into())));
                match &c.kind {
                    ItemKind::Setting(s) => {
                        assert_eq!(s.kind, SettingKind::MappedDrive);
                        assert!(s.streams.is_empty());
                        (s.name.clone(), s.payload.clone())
                    }
                    _ => panic!("không phải mục cài đặt"),
                }
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "Y:".to_string(),
                    serde_json::json!({ "letter": "Y", "remote": r"\\nas.test.invalid\data\sub" })
                ),
                ("Z:".to_string(), z(SHARE)),
            ]
        );
        assert_eq!(
            serde_json::to_value(SettingKind::MappedDrive).unwrap(),
            serde_json::json!(NAME)
        );

        // User của phiên không được chọn → không thu, không gọi API.
        fake.calls.borrow_mut().clear();
        assert!(c.collect(&[profile(OTHER)]).unwrap().is_empty());
        assert!(fake.calls.borrow().is_empty());

        fake.read_fails.set(true);
        assert!(c.collect(&[profile(SOURCE)]).is_err());
    }

    #[test]
    fn enumeration_filter_keeps_only_disk_letters_with_unc() {
        let disk = RESOURCETYPE_DISK.0;
        assert_eq!(
            to_mapping(disk, Some("z:"), Some(SHARE)),
            Some(Mapping {
                letter: 'Z',
                remote: SHARE.into()
            })
        );
        // Không phải ổ đĩa (máy in = 2).
        assert_eq!(to_mapping(2, Some("Z:"), Some(SHARE)), None);
        for local in [
            None,
            Some("Z"),
            Some("ZZ:"),
            Some("Z:\\"),
            Some("C:"),
            Some("1:"),
        ] {
            assert_eq!(to_mapping(disk, local, Some(SHARE)), None, "{local:?}");
        }
        for remote in [None, Some(r"C:\x"), Some(r"\\srv"), Some(r"\\.\pipe\x")] {
            assert_eq!(to_mapping(disk, Some("Z:"), remote), None, "{remote:?}");
        }
    }

    #[test]
    fn apply_then_undo_restores_and_repeats_harmlessly() {
        let fake = FakeDrive::with(&[('E', State::Local)]);
        let a = applier(&fake);
        let before = fake.state();
        let mut journal = RecJournal::new(|| fake.state());
        let r = a.apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(
            fake.drives.borrow().get(&'Z'),
            Some(&State::Connected(SHARE.into()))
        );
        assert_eq!(journal.entries.len(), 1);
        let (entry, at_record) = journal.entries[0].clone();
        assert_eq!(at_record, before, "journal phải ghi trước khi map");
        assert_eq!(entry.owner, NAME);
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        let (name, undo) = undo_of(&entry, SettingKind::MappedDrive).unwrap();
        assert_eq!(name, "Z:");
        assert_eq!(*undo, z(SHARE));

        // Áp lại: đã giống → Skipped, không journal.
        let r = a.apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Skipped);
        assert_eq!(journal.entries.len(), 1);

        a.undo(&entry).unwrap();
        assert_eq!(fake.state(), before);
        a.undo(&entry).unwrap();
        assert_eq!(fake.state(), before);
        assert_eq!(mutations(&fake), ["add Z", "cancel Z"]);
    }

    #[test]
    fn same_mapping_is_skipped_in_any_state() {
        for state in [
            State::Connected(SHARE.to_uppercase()),
            State::Unavailable(SHARE.into()),
            State::RememberedOnly(SHARE.to_lowercase()),
        ] {
            let fake = FakeDrive::with(&[('Z', state.clone())]);
            let mut journal = RecJournal::new(String::new);
            let r = applier(&fake).apply(&item(z(SHARE)), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Skipped, "{state:?}");
            assert!(journal.entries.is_empty());
            assert!(mutations(&fake).is_empty());
        }
    }

    #[test]
    fn read_error_fails_without_journal() {
        let fake = FakeDrive::with(&[]);
        fake.read_fails.set(true);
        let mut journal = RecJournal::new(String::new);
        let r = applier(&fake).apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(journal.entries.is_empty());
        assert!(mutations(&fake).is_empty());
    }

    #[test]
    fn letter_in_use_is_manual() {
        for state in [
            State::Local,
            State::Connected(r"\\other.test.invalid\x".into()),
            State::RememberedOnly(r"\\other.test.invalid\x".into()),
        ] {
            let fake = FakeDrive::with(&[('Z', state.clone())]);
            let mut journal = RecJournal::new(String::new);
            let r = applier(&fake).apply(&item(z(SHARE)), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Manual, "{state:?}");
            let msg = r.message.unwrap();
            assert!(
                msg.contains("chữ ổ Z đã dùng") && msg.contains(SHARE),
                "{msg}"
            );
            assert!(journal.entries.is_empty());
            assert!(mutations(&fake).is_empty());
            assert_eq!(fake.drives.borrow().get(&'Z'), Some(&state));
        }
    }

    #[test]
    fn journal_failure_changes_nothing() {
        let fake = FakeDrive::with(&[]);
        let mut journal = RecJournal::new(String::new);
        journal.fail = true;
        let r = applier(&fake).apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(mutations(&fake).is_empty());
        assert!(fake.drives.borrow().is_empty());
    }

    #[test]
    fn add_errors_map_to_manual_or_failed() {
        let manual_net = [
            ERROR_LOGON_FAILURE,
            ERROR_ACCESS_DENIED,
            ERROR_BAD_NETPATH,
            ERROR_BAD_NET_NAME,
            ERROR_NO_NET_OR_BAD_PATH,
            ERROR_SESSION_CREDENTIAL_CONFLICT,
            ERROR_EXTENDED_ERROR,
            ERROR_NO_NETWORK,
        ];
        for code in manual_net {
            let fake = FakeDrive::with(&[]);
            fake.add_err.set(Some(code.0));
            let mut journal = RecJournal::new(String::new);
            let r = applier(&fake).apply(&item(z(SHARE)), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Manual, "{code:?}");
            assert!(r.message.unwrap().contains("bằng tay"));
            assert_eq!(journal.entries.len(), 1, "journal ghi trước khi map");
        }
        for code in [ERROR_ALREADY_ASSIGNED, ERROR_DEVICE_ALREADY_REMEMBERED] {
            let fake = FakeDrive::with(&[]);
            fake.add_err.set(Some(code.0));
            let mut journal = RecJournal::new(String::new);
            let r = applier(&fake).apply(&item(z(SHARE)), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Manual, "{code:?}");
            assert!(r.message.unwrap().contains("vừa bị dùng"));
        }
        let fake = FakeDrive::with(&[]);
        fake.add_err.set(Some(87));
        let mut journal = RecJournal::new(String::new);
        let r = applier(&fake).apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        // Undo sau lần map hỏng: không có gì để gỡ.
        applier(&fake).undo(&journal.entries[0].0).unwrap();
        assert_eq!(mutations(&fake), ["add Z"]);
    }

    #[test]
    fn other_session_user_is_refused_without_calling_api() {
        let fake = FakeDrive::with(&[]);
        let a = applier(&fake);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done);
        let entry = journal.entries[0].0.clone();
        fake.calls.borrow_mut().clear();

        let wrong = DriveApplier {
            api: Box::new(fake.clone()),
            session_sid: other_sid,
        };
        let mut journal = RecJournal::new(String::new);
        let r = wrong.apply(&item(z(r"\\x.test.invalid\y")), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(wrong.undo(&entry).is_err());
        let mut orphan = entry.clone();
        orphan.user = None;
        assert!(a.undo(&orphan).is_err(), "thiếu SID: không đoán");
        assert!(journal.entries.is_empty());
        assert!(fake.calls.borrow().is_empty(), "{:?}", fake.calls.borrow());
        assert_eq!(
            fake.drives.borrow().get(&'Z'),
            Some(&State::Connected(SHARE.into()))
        );
    }

    #[test]
    fn malformed_or_hostile_payload_and_undo_fail() {
        let fake = FakeDrive::with(&[]);
        let a = applier(&fake);
        let mut journal = RecJournal::new(String::new);
        let long = format!(r"\\srv\{}", "a".repeat(MAX_REMOTE));
        let bad_payloads = [
            serde_json::json!({ "letter": "C", "remote": SHARE }),
            serde_json::json!({ "letter": "A", "remote": SHARE }),
            serde_json::json!({ "letter": "1", "remote": SHARE }),
            serde_json::json!({ "letter": "ZZ", "remote": SHARE }),
            serde_json::json!({ "letter": "Z" }),
            serde_json::json!({ "letter": "Z", "remote": 5 }),
            z(r"\\srv"),
            z(r"\\srv\"),
            z(r"\\srv\share\"),
            z(r"\\srv\..\x"),
            z(r"\\srv\share\..\other"),
            z(r"\\?\UNC\srv\share"),
            z(r"\\.\pipe\x"),
            z(r"C:\Windows"),
            z(r"\\srv\share\a/b"),
            z("\\\\srv\\sh\u{7}are"),
            z(&long),
        ];
        for p in bad_payloads {
            let r = a.apply(&item(p.clone()), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed, "{p}");
        }
        // Lệch context/owner.
        for it in [
            item_with(z(SHARE), RunContext::Admin, Some(SOURCE)),
            item_with(z(SHARE), RunContext::User, None),
        ] {
            assert_eq!(
                a.apply(&it, None, &ctx(), &mut journal).status,
                ItemStatus::Failed
            );
        }
        // Lỗi giải mã không trích dữ liệu.
        let r = a.apply(
            &item(serde_json::json!({ "letter": "test-secret" })),
            None,
            &ctx(),
            &mut journal,
        );
        assert!(!r.message.unwrap().contains("test-secret"));
        assert!(journal.entries.is_empty());
        assert!(fake.calls.borrow().is_empty());

        // Undo độc: không gỡ gì.
        fake.drives
            .borrow_mut()
            .insert('C', State::Connected(SHARE.into()));
        for undo in [
            serde_json::json!({ "letter": "C", "remote": SHARE }),
            z(r"\\?\UNC\srv\share"),
            serde_json::json!({ "remote": SHARE }),
        ] {
            let entry = JournalEntry {
                owner: NAME.into(),
                user: Some(Sid(TARGET.into())),
                action: JournalAction::Setting {
                    kind: SettingKind::MappedDrive,
                    name: "Z:".into(),
                    undo,
                },
            };
            assert!(a.undo(&entry).is_err());
        }
        assert!(mutations(&fake).is_empty());
    }

    #[test]
    fn undo_leaves_mapping_changed_by_someone_else() {
        let fake = FakeDrive::with(&[]);
        let a = applier(&fake);
        let mut journal = RecJournal::new(String::new);
        a.apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        let entry = journal.entries[0].0.clone();
        let other = State::Connected(r"\\other.test.invalid\x".into());
        fake.drives.borrow_mut().insert('Z', other.clone());
        a.undo(&entry).unwrap();
        assert_eq!(fake.drives.borrow().get(&'Z'), Some(&other));
        assert_eq!(mutations(&fake), ["add Z"]);

        // Chỉ nhớ (chưa nối) đúng thư mục mình thêm → vẫn gỡ.
        fake.drives
            .borrow_mut()
            .insert('Z', State::RememberedOnly(SHARE.into()));
        a.undo(&entry).unwrap();
        assert!(fake.drives.borrow().is_empty());
    }

    #[test]
    fn undo_reports_cancel_failure() {
        for code in [ERROR_OPEN_FILES, ERROR_DEVICE_IN_USE, ERROR_ACCESS_DENIED] {
            let fake = FakeDrive::with(&[]);
            let a = applier(&fake);
            let mut journal = RecJournal::new(String::new);
            a.apply(&item(z(SHARE)), None, &ctx(), &mut journal);
            let entry = journal.entries[0].0.clone();
            fake.cancel_err.set(Some(code.0));
            assert!(a.undo(&entry).is_err(), "{code:?}");
            assert_eq!(
                fake.drives.borrow().get(&'Z'),
                Some(&State::Connected(SHARE.into()))
            );
            fake.cancel_err.set(None);
            a.undo(&entry).unwrap();
            assert!(fake.drives.borrow().is_empty());
        }
        // Gỡ "thành công" mà ánh xạ còn: không báo xong.
        let fake = FakeDrive::with(&[]);
        let a = applier(&fake);
        let mut journal = RecJournal::new(String::new);
        a.apply(&item(z(SHARE)), None, &ctx(), &mut journal);
        fake.cancel_noop.set(true);
        assert!(a.undo(&journal.entries[0].0).is_err());
    }

    /// Chỉ đọc trên máy chạy test: danh sách nhớ, ổ hệ thống, ổ hệ thống không phải ổ mạng.
    #[test]
    fn real_api_reads_only() {
        let mappings = RealDrive.remembered().unwrap();
        assert!(mappings.iter().all(|m| ('D'..='Z').contains(&m.letter)));
        let system = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.chars().next())
            .unwrap_or('C');
        assert!(RealDrive.local_drive(system).unwrap());
        assert_eq!(RealDrive.connection(system).unwrap(), None);
    }

    /// Map/gỡ thật tới thư mục chia sẻ `TOS_VM_SHARE` (mặc định `\\localhost\C$`) bằng chữ ổ trống
    /// cao nhất, qua applier với SID phiên thật.
    #[test]
    #[ignore = "gom vào lượt VM"]
    fn real_map_and_undo() {
        let share = std::env::var("TOS_VM_SHARE").unwrap_or_else(|_| r"\\localhost\C$".into());
        let letter = ('D'..='Z')
            .rev()
            .find(|&l| {
                !RealDrive.local_drive(l).unwrap() && current(&RealDrive, l).unwrap().is_none()
            })
            .unwrap();
        let me = crate::profile::current_user_sid().unwrap();
        let a = DriveApplier::new();
        let it = Item {
            id: ItemId(1),
            group: "Ổ mạng".into(),
            context: RunContext::User,
            owner: Some(Sid(me)),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::MappedDrive,
                name: format!("{letter}:"),
                payload: serde_json::json!({ "letter": letter, "remote": share }),
                streams: vec![],
            }),
        };
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(&it, None, &ApplyContext::default(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(
            RealDrive
                .remembered()
                .unwrap()
                .iter()
                .any(|m| m.letter == letter)
        );
        let entry = journal.entries[0].0.clone();
        a.undo(&entry).unwrap();
        a.undo(&entry).unwrap();
        assert!(current(&RealDrive, letter).unwrap().is_none());
    }
}
