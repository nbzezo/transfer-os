//! Máy in (P2-2, `SettingKind::Printer`), chỉ qua API winspool (không dùng `printui`, `rundll32`).
//!
//! Hai collector, một applier:
//! - `PrinterCollector::connections()` (`RunContext::User`): mỗi kết nối máy in mạng
//!   `\\server\printer` của **phiên đang chạy** một mục (tên mục = đường dẫn, `owner` = SID của
//!   phiên), kèm cờ máy in mặc định. Chỉ thu khi user của phiên nằm trong `users` được chọn.
//! - `PrinterCollector::local()` (`RunContext::Admin`, `owner = None`): máy in cài trên máy, bỏ máy
//!   in ảo (driver PDF/XPS/Fax/OneNote có sẵn, tên OneNote, cổng `PORTPROMPT:`/`nul:`/`SHRFAX:`). Không chép driver:
//!   máy đích chưa có máy in cùng tên → `Manual` (cài driver bằng tay), không journal, không sửa máy.
//! - Áp kết nối (phiên user đích, ADR 0007, `common::require_session_user`): đọc kết nối và máy in
//!   mặc định → journal → `AddPrinterConnectionW` nếu chưa có → `SetDefaultPrinterW` nếu máy nguồn
//!   đặt nó làm mặc định. Lỗi mạng/quyền/driver khi nối → `Manual`; không tự nâng quyền.
//! - Hoàn tác: (1) mặc định hiện tại vẫn là máy in này và có mặc định cũ → đặt lại mặc định cũ
//!   **trước**; (2) kết nối do mình thêm và còn đó → gỡ. Lặp lại được; lỗi gỡ → `Err`.
//!
//! Rủi ro và giới hạn đã biết:
//! - Nối tới `\\server` trong gói làm Windows tự xác thực bằng tài khoản của user tới server đó
//!   (như user tự nối). Gói đến từ máy nguồn đã ghép đôi. Không hỏi mật khẩu, không lưu credential.
//! - Kết nối cùng tên do tiến trình khác tạo giữa lúc kiểm và lúc nối sẽ bị gỡ khi hoàn tác.
//! - Máy đích chưa có máy in mặc định (`previous_default = null`): hoàn tác không đụng máy in mặc
//!   định (Windows tự chọn khi gỡ kết nối), không giả lập "không có" bằng NULL.

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, Sid, UserProfile,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_NET_NAME, ERROR_BAD_NETPATH, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PRINTER_NAME, ERROR_LOGON_FAILURE,
    ERROR_NETNAME_DELETED, ERROR_NETWORK_UNREACHABLE, ERROR_NO_NETWORK,
    ERROR_PRINTER_DRIVER_ALREADY_INSTALLED, ERROR_PRINTER_DRIVER_BLOCKED,
    ERROR_PRINTER_DRIVER_DOWNLOAD_NEEDED, ERROR_PRINTER_DRIVER_IN_USE,
    ERROR_PRINTER_DRIVER_PACKAGE_IN_USE, ERROR_PRINTER_DRIVER_WARNED, ERROR_PRINTER_NOT_FOUND,
    ERROR_UNKNOWN_PRINTER_DRIVER, GetLastError, WIN32_ERROR,
};
use windows::Win32::Graphics::Printing::{
    AddPrinterConnectionW, DeletePrinterConnectionW, EnumPrintersW, GetDefaultPrinterW,
    PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL, PRINTER_INFO_2W, PRINTER_INFO_4W,
    SetDefaultPrinterW,
};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR};

use super::common::{
    collected, decode, encode, require_session_user, setting_of, target_user, to_result, undo_of,
};
use crate::{Result, WinError};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::Printer`.
pub const NAME: &str = "printer";

/// Độ dài tối đa (đơn vị UTF-16) của tên máy in, driver, cổng, đường dẫn trong gói.
const MAX_LEN: usize = 260;

/// `RPC_S_SERVER_UNAVAILABLE`: spooler của máy chủ in không trả lời.
const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;

/// Mã lỗi `AddPrinterConnectionW` do mạng, quyền hoặc driver: người dùng nối lại bằng tay được.
const MANUAL_CODES: [WIN32_ERROR; 17] = [
    ERROR_ACCESS_DENIED,
    ERROR_BAD_NET_NAME,
    ERROR_BAD_NETPATH,
    ERROR_INVALID_PRINTER_NAME,
    ERROR_LOGON_FAILURE,
    ERROR_NO_NETWORK,
    ERROR_NETWORK_UNREACHABLE,
    ERROR_PRINTER_NOT_FOUND,
    ERROR_UNKNOWN_PRINTER_DRIVER,
    ERROR_PRINTER_DRIVER_ALREADY_INSTALLED,
    ERROR_PRINTER_DRIVER_BLOCKED,
    ERROR_PRINTER_DRIVER_DOWNLOAD_NEEDED,
    ERROR_PRINTER_DRIVER_IN_USE,
    ERROR_PRINTER_DRIVER_PACKAGE_IN_USE,
    ERROR_PRINTER_DRIVER_WARNED,
    WIN32_ERROR(RPC_S_SERVER_UNAVAILABLE),
    // Máy chủ ngắt giữa chừng.
    ERROR_NETNAME_DELETED,
];

/// Payload của `SettingItem` loại `Printer`.
///
/// Kết nối máy in mạng (mục của user, `SettingItem::name` = `path`):
/// ```json
/// { "type": "connection", "path": "\\\\srv\\HP-2F", "default": true }
/// ```
/// Máy in cục bộ (mục của máy, `SettingItem::name` = `name`):
/// ```json
/// { "type": "local", "name": "Canon", "driver": "Canon Generic Plus UFR II", "port": "IP_10.0.0.5" }
/// ```
/// - `default`: máy in mặc định của user trên máy nguồn.
/// - Mục `local` chỉ để báo việc làm tay (cài driver), không tự cài.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PrinterPayload {
    Connection {
        path: String,
        default: bool,
    },
    Local {
        name: String,
        driver: String,
        port: String,
    },
}

/// `undo` trong `JournalAction::Setting { kind: Printer, .. }` (chỉ mục `connection`):
///
/// ```json
/// { "path": "\\\\srv\\HP-2F", "added": true, "previous_default": "Canon", "set_default": true }
/// ```
/// - `added`: kết nối do lần áp này thêm (hoàn tác = gỡ nếu còn).
/// - `set_default`: lần áp này đặt máy in làm mặc định; `previous_default` là mặc định trước đó
///   (`null` = chưa có hoặc không đổi).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrinterUndo {
    pub path: String,
    pub added: bool,
    pub previous_default: Option<String>,
    pub set_default: bool,
}

/// Máy in cài trên máy (`PRINTER_INFO_2W`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalPrinter {
    pub name: String,
    pub driver: String,
    pub port: String,
}

/// Tên máy in so không phân biệt hoa thường (như spooler).
fn same(a: &str, b: &str) -> bool {
    a.to_uppercase() == b.to_uppercase()
}

fn check_text(s: &str, what: &str) -> std::result::Result<(), ModelError> {
    if s.trim().is_empty() || s.encode_utf16().count() > MAX_LEN || s.chars().any(char::is_control)
    {
        return Err(ModelError::Other(format!(
            "{what} của máy in trong gói không hợp lệ"
        )));
    }
    Ok(())
}

/// Đường dẫn `\\server\printer`: đúng 2 thành phần không rỗng, không `.`/`..`, không đường dẫn
/// thiết bị (`\\?\`, `\\.\`), không ký tự điều khiển, ≤ `MAX_LEN`.
fn check_path(p: &str) -> std::result::Result<(), ModelError> {
    check_text(p, "đường dẫn")?;
    let ok = p.strip_prefix(r"\\").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('\\').collect();
        match parts.as_slice() {
            [server, printer] => {
                !server.trim().is_empty()
                    && !printer.trim().is_empty()
                    && [server, printer]
                        .iter()
                        .all(|c| !matches!(c.trim(), "." | ".."))
                    && !server.contains(['?', '*', '/', ':', '"', '<', '>', '|'])
                    && !printer.contains('/')
            }
            _ => false,
        }
    });
    if ok {
        Ok(())
    } else {
        Err(ModelError::Other(
            r"đường dẫn máy in mạng trong gói không hợp lệ (cần dạng \\máy-chủ\máy-in)".into(),
        ))
    }
}

/// Tên máy in bất kỳ (máy in mặc định cũ trong undo): kết nối thì phải là đường dẫn hợp lệ.
fn check_name(name: &str) -> std::result::Result<(), ModelError> {
    check_text(name, "tên")?;
    if name.starts_with(r"\\") {
        check_path(name)?;
    }
    Ok(())
}

/// Máy in ảo hoặc không phải máy in cục bộ: không thu, không áp.
/// Driver của máy in ảo có sẵn trong Windows (tiền tố, không phân biệt hoa thường). Không bỏ mọi
/// driver `Microsoft …`: máy in IPP/WSD thật dùng "Microsoft IPP Class Driver" và cần được báo.
const VIRTUAL_DRIVERS: [&str; 4] = [
    "Microsoft Print To PDF",
    "Microsoft XPS Document Writer",
    "Microsoft Shared Fax Driver",
    "Microsoft Software Printer Driver",
];

fn is_virtual(p: &LocalPrinter) -> bool {
    VIRTUAL_DRIVERS.iter().any(|v| {
        p.driver
            .get(..v.len())
            .is_some_and(|d| d.eq_ignore_ascii_case(v))
    }) || p.name.to_uppercase().contains("ONENOTE")
        || ["PORTPROMPT:", "NUL:", "SHRFAX:"]
            .iter()
            .any(|x| p.port.eq_ignore_ascii_case(x))
        || p.name.starts_with(r"\\")
}

fn check_local(p: &LocalPrinter) -> std::result::Result<(), ModelError> {
    check_text(&p.name, "tên")?;
    check_text(&p.driver, "driver")?;
    check_text(&p.port, "cổng")?;
    if is_virtual(p) {
        return Err(ModelError::Other(format!(
            "máy in \"{}\" trong gói là máy in ảo, không chép",
            p.name
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Lớp API (thật: winspool; test: giả trong bộ nhớ)
// ---------------------------------------------------------------------------------------------

/// Thao tác máy in của phiên hiện tại; tách ra để test không đụng máy in thật.
pub(crate) trait PrinterApi {
    /// Kết nối máy in mạng của user (`\\server\printer`).
    fn connections(&self) -> Result<Vec<String>>;
    /// Máy in cài trên máy.
    fn locals(&self) -> Result<Vec<LocalPrinter>>;
    /// Máy in mặc định; `None` = chưa có.
    fn default(&self) -> Result<Option<String>>;
    /// `Err` = mã lỗi Win32.
    fn add_connection(&self, path: &str) -> std::result::Result<(), u32>;
    /// Kết nối không có thì thôi. `Err` = mã lỗi Win32.
    fn delete_connection(&self, path: &str) -> std::result::Result<(), u32>;
    /// `Err` = mã lỗi Win32.
    fn set_default(&self, name: &str) -> std::result::Result<(), u32>;
}

/// winspool.drv thật.
pub(crate) struct RealPrinter;

/// Chuỗi UTF-16 kết thúc NUL; `None` = con trỏ NULL hoặc UTF-16 hỏng.
///
/// # Safety
/// `p` là NULL hoặc trỏ tới chuỗi kết thúc NUL còn sống trong lúc gọi.
unsafe fn wide(p: PWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: non-null, NUL-terminated and alive per the caller's contract.
    String::from_utf16(unsafe { p.as_wide() }).ok()
}

/// `EnumPrintersW(flags, NULL, level)`: hỏi cỡ, cấp bộ đệm, gọi lại (cỡ đổi giữa hai lần gọi thì
/// cấp lại, tối đa 3 lần). `read` chép dữ liệu của từng phần tử khi bộ đệm còn sống.
fn enum_printers<T, R>(flags: u32, level: u32, read: impl Fn(&T) -> Option<R>) -> Result<Vec<R>> {
    // u64: các struct PRINTER_INFO_* chứa con trỏ, cần thẳng hàng 8 byte.
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        let (mut needed, mut count) = (0u32, 0u32);
        // SAFETY: a u64 allocation is valid as plain bytes; the byte length matches it.
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len() * 8) };
        let out = (!bytes.is_empty()).then_some(bytes);
        // SAFETY: the buffer (or none) and both out-parameters are valid for the call; Name is
        // NULL as documented for PRINTER_ENUM_LOCAL / PRINTER_ENUM_CONNECTIONS.
        let r =
            unsafe { EnumPrintersW(flags, PCWSTR::null(), level, out, &mut needed, &mut count) };
        match r {
            Ok(()) => {
                if count as usize > buf.len() * 8 / size_of::<T>() {
                    return Err(WinError::Invalid(
                        "EnumPrintersW trả số máy in vượt bộ đệm".into(),
                    ));
                }
                // SAFETY: on success the 8-byte aligned buffer starts with `count` structures of
                // the requested level (checked to fit above); their string pointers point into
                // `buf`, which stays alive and unmodified while `read` copies them out.
                let items =
                    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<T>(), count as usize) };
                return Ok(items.iter().filter_map(read).collect());
            }
            Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                buf = vec![0u64; (needed as usize).div_ceil(8)];
            }
            Err(source) => {
                return Err(WinError::Api {
                    what: "EnumPrintersW".into(),
                    source,
                });
            }
        }
    }
    Err(WinError::Invalid(
        "danh sách máy in đổi liên tục, không đọc được".into(),
    ))
}

/// `BOOL` của winspool → `Err(mã lỗi Win32)`.
fn win32(ok: BOOL) -> std::result::Result<(), u32> {
    if ok.as_bool() {
        return Ok(());
    }
    // SAFETY: reads the thread's last-error value set by the failed call just before.
    Err(unsafe { GetLastError() }.0)
}

impl PrinterApi for RealPrinter {
    fn connections(&self) -> Result<Vec<String>> {
        enum_printers(PRINTER_ENUM_CONNECTIONS, 4, |p: &PRINTER_INFO_4W| {
            // SAFETY: entry from EnumPrintersW; its strings live in the enumeration buffer.
            unsafe { wide(p.pPrinterName) }
        })
    }

    fn locals(&self) -> Result<Vec<LocalPrinter>> {
        enum_printers(PRINTER_ENUM_LOCAL, 2, |p: &PRINTER_INFO_2W| {
            // SAFETY: entry from EnumPrintersW; its strings live in the enumeration buffer.
            unsafe {
                Some(LocalPrinter {
                    name: wide(p.pPrinterName)?,
                    driver: wide(p.pDriverName).unwrap_or_default(),
                    port: wide(p.pPortName).unwrap_or_default(),
                })
            }
        })
    }

    fn default(&self) -> Result<Option<String>> {
        let mut buf: Vec<u16> = Vec::new();
        for _ in 0..4 {
            let mut len = buf.len() as u32;
            let out = (!buf.is_empty()).then_some(PWSTR(buf.as_mut_ptr()));
            // SAFETY: `out` (or none) points to `len` writable UTF-16 units; `len` is a local.
            match win32(unsafe { GetDefaultPrinterW(out, &mut len) }) {
                Ok(()) => {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    return String::from_utf16(&buf[..end])
                        .map(Some)
                        .map_err(|_| WinError::Invalid("tên máy in mặc định hỏng".into()));
                }
                Err(c) if c == ERROR_FILE_NOT_FOUND.0 => return Ok(None),
                Err(c) if c == ERROR_INSUFFICIENT_BUFFER.0 => buf = vec![0u16; len as usize],
                Err(c) => {
                    return Err(WinError::Api {
                        what: "GetDefaultPrinterW".into(),
                        source: WIN32_ERROR(c).to_hresult().into(),
                    });
                }
            }
        }
        Err(WinError::Invalid(
            "máy in mặc định đổi liên tục, không đọc được".into(),
        ))
    }

    fn add_connection(&self, path: &str) -> std::result::Result<(), u32> {
        let p = HSTRING::from(path);
        // SAFETY: NUL-terminated HSTRING alive for the call.
        win32(unsafe { AddPrinterConnectionW(&p) })
    }

    fn delete_connection(&self, path: &str) -> std::result::Result<(), u32> {
        let p = HSTRING::from(path);
        // SAFETY: NUL-terminated HSTRING alive for the call.
        match win32(unsafe { DeletePrinterConnectionW(&p) }) {
            Err(c) if c == ERROR_INVALID_PRINTER_NAME.0 => Ok(()),
            r => r,
        }
    }

    fn set_default(&self, name: &str) -> std::result::Result<(), u32> {
        let p = HSTRING::from(name);
        // SAFETY: NUL-terminated HSTRING alive for the call.
        win32(unsafe { SetDefaultPrinterW(&p) })
    }
}

// ---------------------------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------------------------

/// Thu máy in trên máy nguồn (chỉ đọc). Hai bản: kết nối của user, máy in cục bộ của máy.
pub struct PrinterCollector {
    local: bool,
}

impl PrinterCollector {
    /// Kết nối máy in mạng của phiên user đang chạy (`RunContext::User`).
    pub fn connections() -> Self {
        Self { local: false }
    }

    /// Máy in cục bộ của máy (`RunContext::Admin`).
    pub fn local() -> Self {
        Self { local: true }
    }
}

impl Collector for PrinterCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        if self.local {
            RunContext::Admin
        } else {
            RunContext::User
        }
    }

    fn collect(&self, users: &[UserProfile]) -> std::result::Result<Vec<Collected>, ModelError> {
        if self.local {
            collect_local(&RealPrinter)
        } else {
            collect_connections(&RealPrinter, users, crate::profile::current_user_sid)
        }
    }
}

/// API máy in chỉ thấy kết nối của phiên đang chạy: `owner` = SID của phiên, và chỉ thu khi user
/// đó có trong `users`.
fn collect_connections(
    api: &dyn PrinterApi,
    users: &[UserProfile],
    session_sid: fn() -> Result<String>,
) -> std::result::Result<Vec<Collected>, ModelError> {
    let me = session_sid()?;
    let Some(user) = users.iter().find(|u| u.sid.0.eq_ignore_ascii_case(&me)) else {
        return Ok(Vec::new());
    };
    let default = api.default()?;
    let mut out = Vec::new();
    for path in api.connections()? {
        if check_path(&path).is_err() {
            continue;
        }
        let payload = PrinterPayload::Connection {
            default: default.as_deref().is_some_and(|d| same(d, &path)),
            path: path.clone(),
        };
        out.push(collected(
            Some(user.sid.clone()),
            SettingKind::Printer,
            path,
            &payload,
        )?);
    }
    Ok(out)
}

fn collect_local(api: &dyn PrinterApi) -> std::result::Result<Vec<Collected>, ModelError> {
    let mut out = Vec::new();
    for p in api.locals()? {
        if check_local(&p).is_err() {
            continue;
        }
        let payload = PrinterPayload::Local {
            name: p.name.clone(),
            driver: p.driver,
            port: p.port,
        };
        out.push(collected(None, SettingKind::Printer, p.name, &payload)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Applier
// ---------------------------------------------------------------------------------------------

/// Áp máy in. Mục `connection` chạy trong phiên của user đích (GUI); mục `local` (agent) chỉ báo
/// việc làm tay. Xem doc của module.
pub struct PrinterApplier {
    api: Box<dyn PrinterApi>,
    /// SID của tiến trình (phiên) đang chạy; test đặt hàm giả.
    session_sid: fn() -> Result<String>,
}

impl Default for PrinterApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl PrinterApplier {
    pub fn new() -> Self {
        Self {
            api: Box::new(RealPrinter),
            session_sid: crate::profile::current_user_sid,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> std::result::Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Printer)?;
        match decode::<PrinterPayload>(&s.payload, "máy in trong gói")? {
            PrinterPayload::Local { name, driver, port } => {
                if item.context != RunContext::Admin || item.owner.is_some() {
                    return Err(ModelError::Other(
                        "máy in cục bộ trong gói phải là mục của máy".into(),
                    ));
                }
                let p = LocalPrinter { name, driver, port };
                check_local(&p)?;
                self.local(&p)
            }
            PrinterPayload::Connection { path, default } => {
                if item.context != RunContext::User || item.owner.is_none() {
                    return Err(ModelError::Other(
                        "kết nối máy in trong gói phải là mục của user".into(),
                    ));
                }
                check_path(&path)?;
                let user = target_user(item, ctx);
                require_session_user(user.as_ref(), self.session_sid)?;
                self.connect(&s.name, &path, default, user, journal)
            }
        }
    }

    fn local(&self, p: &LocalPrinter) -> std::result::Result<(ItemStatus, String), ModelError> {
        if self.api.locals()?.iter().any(|x| same(&x.name, &p.name)) {
            return Ok((
                ItemStatus::Skipped,
                format!("máy mới đã có máy in \"{}\"", p.name),
            ));
        }
        Ok((
            ItemStatus::Manual,
            format!(
                "Cài driver \"{}\" cho máy in \"{}\" (cổng {}) bằng tay",
                p.driver, p.name, p.port
            ),
        ))
    }

    fn connect(
        &self,
        name: &str,
        path: &str,
        want_default: bool,
        user: Option<Sid>,
        journal: &mut dyn Journal,
    ) -> std::result::Result<(ItemStatus, String), ModelError> {
        let exists = self.api.connections()?.iter().any(|c| same(c, path));
        let current = self.api.default()?;
        let set_default = want_default && !current.as_deref().is_some_and(|d| same(d, path));
        if exists && !set_default {
            return Ok((ItemStatus::Skipped, format!("máy mới đã nối máy in {path}")));
        }

        let undo = PrinterUndo {
            path: path.into(),
            added: !exists,
            previous_default: if set_default { current } else { None },
            set_default,
        };
        journal.record(JournalEntry {
            owner: NAME.into(),
            user,
            action: JournalAction::Setting {
                kind: SettingKind::Printer,
                name: name.into(),
                undo: encode(&undo)?,
            },
        })?;

        if !exists && let Err(code) = self.api.add_connection(path) {
            if MANUAL_CODES.iter().any(|e| e.0 == code) {
                return Ok((
                    ItemStatus::Manual,
                    format!(
                        "nối lại máy in {path} bằng tay (máy chủ in không tới được, thiếu quyền \
                         hoặc thiếu driver; mã lỗi {code})"
                    ),
                ));
            }
            return Err(ModelError::Other(format!(
                "không nối được máy in {path} (mã lỗi {code})"
            )));
        }
        if set_default && let Err(code) = self.api.set_default(path) {
            return Ok((
                ItemStatus::Manual,
                format!(
                    "đã nối máy in {path}, chưa đặt làm mặc định (mã lỗi {code}); hãy đặt bằng tay"
                ),
            ));
        }
        let message = match (exists, set_default) {
            (false, true) => format!("đã nối máy in {path} và đặt làm máy in mặc định"),
            (false, false) => format!("đã nối máy in {path}"),
            _ => format!("đã đặt máy in {path} làm máy in mặc định"),
        };
        Ok((ItemStatus::Done, message))
    }

    fn undo_inner(&self, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Printer)?;
        let u: PrinterUndo = decode(undo, "hoàn tác máy in")?;
        check_path(&u.path)?;
        if let Some(prev) = &u.previous_default {
            check_name(prev)?;
        }
        require_session_user(entry.user.as_ref(), self.session_sid)?;
        let path = &u.path;

        // (1) Mặc định trước: còn là máy in này (user chưa đổi tiếp) thì trả mặc định cũ.
        if u.set_default
            && let Some(prev) = &u.previous_default
            && self.api.default()?.is_some_and(|d| same(&d, path))
        {
            self.api.set_default(prev).map_err(|code| {
                ModelError::Other(format!(
                    "hoàn tác máy in {path} chưa xong: không đặt lại được máy in mặc định cũ \
                     (mã lỗi {code})"
                ))
            })?;
        }
        // (2) Rồi mới gỡ kết nối do mình thêm, nếu còn.
        if u.added && self.api.connections()?.iter().any(|c| same(c, path)) {
            self.api.delete_connection(path).map_err(|code| {
                ModelError::Other(format!(
                    "hoàn tác máy in {path} chưa xong: không gỡ được kết nối (mã lỗi {code})"
                ))
            })?;
        }
        Ok(())
    }
}

impl Applier for PrinterApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Printer)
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

    fn undo(&self, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
        self.undo_inner(entry)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use serde_json::json;
    use tos_model::{ItemId, SettingItem};

    use super::super::common::testing::RecJournal;
    use super::*;

    const SOURCE: &str = "S-1-5-21-1-2-3-1001";
    const TARGET: &str = "S-1-5-21-4-5-6-1002";
    const HP: &str = r"\\srv\HP-2F";

    fn sid_source() -> Result<String> {
        Ok(SOURCE.into())
    }

    fn sid_target() -> Result<String> {
        Ok(TARGET.into())
    }

    fn sid_other() -> Result<String> {
        Ok("S-1-5-21-9-9-9-1003".into())
    }

    /// Máy giả: kết nối, máy in mặc định, máy in cục bộ; ghi lại mọi lần gọi API.
    #[derive(Default)]
    struct FakePrinter {
        conns: RefCell<Vec<String>>,
        default: RefCell<Option<String>>,
        locals: Vec<LocalPrinter>,
        calls: RefCell<Vec<String>>,
        fail_read: Cell<bool>,
        add_err: Cell<Option<u32>>,
        set_err: Cell<Option<u32>>,
        del_err: Cell<Option<u32>>,
    }

    impl FakePrinter {
        fn new(conns: &[&str], default: Option<&str>) -> Rc<Self> {
            Rc::new(Self {
                conns: RefCell::new(conns.iter().map(|s| s.to_string()).collect()),
                default: RefCell::new(default.map(Into::into)),
                ..Default::default()
            })
        }

        fn state(&self) -> String {
            format!(
                "{:?} default={:?}",
                self.conns.borrow(),
                self.default.borrow()
            )
        }

        fn log(&self, call: String) {
            self.calls.borrow_mut().push(call);
        }

        fn read(&self) -> Result<()> {
            if self.fail_read.get() {
                return Err(WinError::Invalid("spooler giả lỗi".into()));
            }
            Ok(())
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl PrinterApi for Rc<FakePrinter> {
        fn connections(&self) -> Result<Vec<String>> {
            self.log("connections".into());
            self.read()?;
            Ok(self.conns.borrow().clone())
        }
        fn locals(&self) -> Result<Vec<LocalPrinter>> {
            self.log("locals".into());
            self.read()?;
            Ok(self.locals.clone())
        }
        fn default(&self) -> Result<Option<String>> {
            self.log("default".into());
            self.read()?;
            Ok(self.default.borrow().clone())
        }
        fn add_connection(&self, path: &str) -> std::result::Result<(), u32> {
            self.log(format!("add {path}"));
            if let Some(c) = self.add_err.get() {
                return Err(c);
            }
            assert!(!self.conns.borrow().iter().any(|c| same(c, path)));
            self.conns.borrow_mut().push(path.into());
            Ok(())
        }
        fn delete_connection(&self, path: &str) -> std::result::Result<(), u32> {
            self.log(format!("delete {path}"));
            if let Some(c) = self.del_err.get() {
                return Err(c);
            }
            self.conns.borrow_mut().retain(|c| !same(c, path));
            Ok(())
        }
        fn set_default(&self, name: &str) -> std::result::Result<(), u32> {
            self.log(format!("set_default {name}"));
            if let Some(c) = self.set_err.get() {
                return Err(c);
            }
            *self.default.borrow_mut() = Some(name.into());
            Ok(())
        }
    }

    fn applier(fake: &Rc<FakePrinter>, sid: fn() -> Result<String>) -> PrinterApplier {
        PrinterApplier {
            api: Box::new(fake.clone()),
            session_sid: sid,
        }
    }

    fn item(payload: serde_json::Value, context: RunContext, owner: Option<&str>) -> Item {
        let name = payload
            .get("path")
            .or(payload.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("x")
            .to_string();
        Item {
            id: ItemId(5),
            group: "Máy in".into(),
            context,
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Printer,
                name,
                payload,
                streams: vec![],
            }),
        }
    }

    fn conn(path: &str, default: bool) -> Item {
        item(
            json!({ "type": "connection", "path": path, "default": default }),
            RunContext::User,
            Some(SOURCE),
        )
    }

    fn ctx() -> ApplyContext {
        ApplyContext {
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
            ..Default::default()
        }
    }

    fn apply(
        fake: &Rc<FakePrinter>,
        it: &Item,
    ) -> (ItemStatus, String, Vec<(JournalEntry, String)>) {
        let mut journal = RecJournal::new(|| fake.state());
        let r = applier(fake, sid_target).apply(it, None, &ctx(), &mut journal);
        (r.status, r.message.unwrap(), journal.entries)
    }

    fn undo_of_entry(e: &JournalEntry) -> PrinterUndo {
        let JournalAction::Setting { undo, .. } = &e.action else {
            unreachable!()
        };
        serde_json::from_value(undo.clone()).unwrap()
    }

    fn user(sid: &str) -> UserProfile {
        UserProfile {
            sid: Sid(sid.into()),
            account: r"MAY\user".into(),
            profile_dir: r"C:\Users\user".into(),
            is_domain: false,
        }
    }

    fn local(name: &str, driver: &str, port: &str) -> LocalPrinter {
        LocalPrinter {
            name: name.into(),
            driver: driver.into(),
            port: port.into(),
        }
    }

    #[test]
    fn collects_connections_of_session_user_with_default_flag() {
        let fake = FakePrinter::new(&[HP, r"\\srv\Canon", "Không-phải-UNC"], Some(HP));
        let got = collect_connections(&fake, &[user(SOURCE)], sid_source).unwrap();
        assert_eq!(got.len(), 2);
        for c in &got {
            assert_eq!(c.owner, Some(Sid(SOURCE.into())));
        }
        let ItemKind::Setting(s) = &got[0].kind else {
            unreachable!()
        };
        assert_eq!((s.kind, s.name.as_str()), (SettingKind::Printer, HP));
        assert_eq!(
            s.payload,
            json!({ "type": "connection", "path": "\\\\srv\\HP-2F", "default": true })
        );
        let ItemKind::Setting(s) = &got[1].kind else {
            unreachable!()
        };
        assert_eq!(s.payload["default"], false);

        // User của phiên không được chọn: không thu, không gọi API.
        let fake = FakePrinter::new(&[HP], Some(HP));
        let got = collect_connections(&fake, &[user(TARGET)], sid_source).unwrap();
        assert!(got.is_empty());
        assert!(fake.calls().is_empty());

        let c = PrinterCollector::connections();
        assert_eq!((c.name(), c.context()), (NAME, RunContext::User));
    }

    #[test]
    fn collects_local_printers_without_virtual_ones() {
        let fake = Rc::new(FakePrinter {
            locals: vec![
                local("Canon", "Canon Generic Plus UFR II", "IP_10.0.0.5"),
                local(
                    "Microsoft Print to PDF",
                    "Microsoft Print To PDF",
                    "PORTPROMPT:",
                ),
                local("XPS", "Microsoft XPS Document Writer v4", "PORTPROMPT:"),
                local(
                    "OneNote (Desktop)",
                    "Send to Microsoft OneNote 16 Driver",
                    "nul:",
                ),
                local("Fax", "Microsoft Shared Fax Driver", "SHRFAX:"),
                local("Ảo", "Generic", "NUL:"),
                local("Không driver", "", "LPT1:"),
                local("IPP", "Microsoft IPP Class Driver", "WSD-1234"),
            ],
            ..Default::default()
        });
        let got = collect_local(&fake).unwrap();
        assert_eq!(got.len(), 2, "Canon và máy in IPP thật");
        assert_eq!(got[0].owner, None);
        let ItemKind::Setting(s) = &got[0].kind else {
            unreachable!()
        };
        assert_eq!(s.name, "Canon");
        assert_eq!(
            s.payload,
            json!({ "type": "local", "name": "Canon", "driver": "Canon Generic Plus UFR II",
                    "port": "IP_10.0.0.5" })
        );
        let c = PrinterCollector::local();
        assert_eq!((c.name(), c.context()), (NAME, RunContext::Admin));
    }

    #[test]
    fn connects_sets_default_and_undo_restores_default_before_deleting() {
        let fake = FakePrinter::new(&[r"\\srv\Khác"], Some("Canon"));
        let before = fake.state();
        let (status, msg, entries) = apply(&fake, &conn(HP, true));
        assert_eq!(status, ItemStatus::Done, "{msg}");
        assert!(msg.contains("mặc định"), "{msg}");
        assert_eq!(fake.conns.borrow().last().unwrap(), HP);
        assert_eq!(fake.default.borrow().as_deref(), Some(HP));

        // Journal ghi trước khi sửa máy, cho user đích.
        assert_eq!(entries.len(), 1);
        let (entry, snapshot) = &entries[0];
        assert_eq!(*snapshot, before);
        assert_eq!(entry.owner, NAME);
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        let JournalAction::Setting { undo, name, .. } = &entry.action else {
            unreachable!()
        };
        assert_eq!(name, HP);
        assert_eq!(
            *undo,
            json!({ "path": "\\\\srv\\HP-2F", "added": true, "previous_default": "Canon",
                    "set_default": true })
        );

        fake.calls.borrow_mut().clear();
        applier(&fake, sid_target).undo(entry).unwrap();
        assert_eq!(
            fake.calls(),
            [
                "default".to_string(),
                "set_default Canon".into(),
                "connections".into(),
                format!("delete {HP}"),
            ]
        );
        assert_eq!(fake.state(), before);

        // Lần 2: vô hại, không sửa gì.
        fake.calls.borrow_mut().clear();
        applier(&fake, sid_target).undo(entry).unwrap();
        assert_eq!(fake.state(), before);
        assert!(
            fake.calls()
                .iter()
                .all(|c| !c.starts_with("set_default") && !c.starts_with("delete"))
        );
    }

    #[test]
    fn connects_without_default_and_no_previous_default_is_left_alone() {
        let fake = FakePrinter::new(&[], None);
        let (status, _, entries) = apply(&fake, &conn(HP, false));
        assert_eq!(status, ItemStatus::Done);
        let u = undo_of_entry(&entries[0].0);
        assert_eq!(
            u,
            PrinterUndo {
                path: HP.into(),
                added: true,
                previous_default: None,
                set_default: false,
            }
        );
        // Máy đích chưa có mặc định, nguồn đặt mặc định: hoàn tác không đặt mặc định NULL.
        let fake = FakePrinter::new(&[], None);
        let (_, _, entries) = apply(&fake, &conn(HP, true));
        let u = undo_of_entry(&entries[0].0);
        assert!(u.set_default && u.previous_default.is_none());
        fake.calls.borrow_mut().clear();
        applier(&fake, sid_target).undo(&entries[0].0).unwrap();
        assert!(fake.conns.borrow().is_empty());
        assert!(!fake.calls().iter().any(|c| c.starts_with("set_default")));
    }

    #[test]
    fn existing_connection_is_skipped_without_journal() {
        // Khác hoa thường vẫn là cùng máy in.
        let fake = FakePrinter::new(&[r"\\SRV\hp-2f"], Some(r"\\SRV\hp-2f"));
        let (status, _, entries) = apply(&fake, &conn(HP, true));
        assert_eq!(status, ItemStatus::Skipped);
        assert!(entries.is_empty());
        let fake = FakePrinter::new(&[HP], Some("Canon"));
        let (status, _, entries) = apply(&fake, &conn(HP, false));
        assert_eq!(status, ItemStatus::Skipped);
        assert!(entries.is_empty());
        assert!(
            !fake
                .calls()
                .iter()
                .any(|c| c.starts_with("add") || c.starts_with("set_default"))
        );
    }

    #[test]
    fn existing_connection_only_becomes_default_and_undo_keeps_connection() {
        let fake = FakePrinter::new(&[HP], Some("Canon"));
        let before = fake.state();
        let (status, msg, entries) = apply(&fake, &conn(HP, true));
        assert_eq!(status, ItemStatus::Done, "{msg}");
        let u = undo_of_entry(&entries[0].0);
        assert!(!u.added && u.set_default);
        assert!(!fake.calls().iter().any(|c| c.starts_with("add")));
        for _ in 0..2 {
            applier(&fake, sid_target).undo(&entries[0].0).unwrap();
            assert_eq!(fake.state(), before);
        }
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete")));
    }

    #[test]
    fn read_failure_fails_without_journal() {
        let fake = FakePrinter::new(&[], None);
        fake.fail_read.set(true);
        let (status, _, entries) = apply(&fake, &conn(HP, true));
        assert_eq!(status, ItemStatus::Failed);
        assert!(entries.is_empty());
        let it = item(
            json!({ "type": "local", "name": "Canon", "driver": "D", "port": "IP_1" }),
            RunContext::Admin,
            None,
        );
        let (status, _, entries) = apply(&fake, &it);
        assert_eq!(status, ItemStatus::Failed);
        assert!(entries.is_empty());
    }

    #[test]
    fn journal_failure_changes_nothing() {
        let fake = FakePrinter::new(&[], Some("Canon"));
        let before = fake.state();
        let mut journal = RecJournal::new(|| fake.state());
        journal.fail = true;
        let r = applier(&fake, sid_target).apply(&conn(HP, true), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(fake.state(), before);
        assert!(
            !fake
                .calls()
                .iter()
                .any(|c| c.starts_with("add") || c.starts_with("set_default"))
        );
    }

    #[test]
    fn add_errors_map_to_manual_or_failed() {
        for code in [5, 53, 67, 1801, 1797, 1722, 3019, 3014] {
            let fake = FakePrinter::new(&[], Some("Canon"));
            let before = fake.state();
            fake.add_err.set(Some(code));
            let (status, msg, entries) = apply(&fake, &conn(HP, true));
            assert_eq!(status, ItemStatus::Manual, "{code}: {msg}");
            assert!(msg.contains("bằng tay"), "{msg}");
            assert_eq!(entries.len(), 1);
            // Nối không được thì không đặt mặc định.
            assert_eq!(fake.state(), before);
            assert!(!fake.calls().iter().any(|c| c.starts_with("set_default")));
            // Hoàn tác bản ghi này vô hại.
            applier(&fake, sid_target).undo(&entries[0].0).unwrap();
            assert_eq!(fake.state(), before);
        }
        for code in [87, 1450] {
            let fake = FakePrinter::new(&[], None);
            fake.add_err.set(Some(code));
            let (status, msg, _) = apply(&fake, &conn(HP, false));
            assert_eq!(status, ItemStatus::Failed, "{code}: {msg}");
            assert!(msg.contains(&code.to_string()), "{msg}");
        }
    }

    #[test]
    fn set_default_error_is_manual_after_connecting() {
        let fake = FakePrinter::new(&[], Some("Canon"));
        fake.set_err.set(Some(5));
        let (status, msg, entries) = apply(&fake, &conn(HP, true));
        assert_eq!(status, ItemStatus::Manual, "{msg}");
        assert!(msg.contains("chưa đặt làm mặc định"), "{msg}");
        assert!(fake.conns.borrow().iter().any(|c| c == HP));
        assert_eq!(fake.default.borrow().as_deref(), Some("Canon"));
        // Hoàn tác: mặc định không phải máy in này → không đặt lại; gỡ kết nối.
        fake.set_err.set(None);
        applier(&fake, sid_target).undo(&entries[0].0).unwrap();
        assert!(fake.conns.borrow().is_empty());
        assert_eq!(fake.default.borrow().as_deref(), Some("Canon"));
    }

    #[test]
    fn other_session_user_fails_apply_and_undo_without_api_calls() {
        let fake = FakePrinter::new(&[], Some("Canon"));
        let mut journal = RecJournal::new(|| fake.state());
        let r = applier(&fake, sid_other).apply(&conn(HP, true), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(journal.entries.is_empty());
        assert!(fake.calls().is_empty());

        let (_, _, entries) = apply(&fake, &conn(HP, true));
        let after = fake.state();
        fake.calls.borrow_mut().clear();
        assert!(applier(&fake, sid_other).undo(&entries[0].0).is_err());
        let mut no_user = entries[0].0.clone();
        no_user.user = None;
        assert!(applier(&fake, sid_target).undo(&no_user).is_err());
        assert!(fake.calls().is_empty());
        assert_eq!(fake.state(), after);
    }

    #[test]
    fn bad_or_malicious_payloads_fail_without_touching_api() {
        let long = format!(r"\\srv\{}", "a".repeat(300));
        let mut bad: Vec<Item> = [
            r"\\srv",
            r"\\srv\",
            r"\\srv\a\b",
            r"srv\a",
            r"\\?\C:\x",
            r"\\?\UNC",
            r"\\.\pipe",
            r"\\srv\..",
            r"\\..\x",
            r"\\srv/x\y",
            "\\\\srv\\a\u{7}",
            long.as_str(),
        ]
        .iter()
        .map(|p| conn(p, true))
        .collect();
        // `type` lệch context/owner.
        bad.push(item(
            json!({ "type": "connection", "path": HP, "default": false }),
            RunContext::Admin,
            None,
        ));
        bad.push(item(
            json!({ "type": "connection", "path": HP, "default": false }),
            RunContext::Admin,
            Some(SOURCE),
        ));
        bad.push(item(
            json!({ "type": "local", "name": "Canon", "driver": "D", "port": "IP_1" }),
            RunContext::User,
            Some(SOURCE),
        ));
        bad.push(item(
            json!({ "type": "local", "name": "PDF", "driver": "Microsoft Print To PDF",
                    "port": "PORTPROMPT:" }),
            RunContext::Admin,
            None,
        ));
        bad.push(item(
            json!({ "type": "local", "name": "Canon", "driver": "", "port": "IP_1" }),
            RunContext::Admin,
            None,
        ));
        bad.push(item(
            json!({ "type": "driver", "path": "test-secret" }),
            RunContext::User,
            Some(SOURCE),
        ));
        bad.push(item(
            json!({ "type": "connection", "path": 1, "default": "test-secret" }),
            RunContext::User,
            Some(SOURCE),
        ));
        // SID owner không phải SID user.
        bad.push(item(
            json!({ "type": "connection", "path": HP, "default": false }),
            RunContext::User,
            Some(r"S-1-5-21-1\..\x"),
        ));
        for it in &bad {
            let fake = FakePrinter::new(&[], Some("Canon"));
            let (status, msg, entries) = apply(&fake, it);
            assert_eq!(status, ItemStatus::Failed, "{:?}", it.kind);
            assert!(!msg.contains("test-secret"), "{msg}");
            assert!(entries.is_empty());
            assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        }
    }

    #[test]
    fn bad_undo_fails_without_touching_api() {
        let fake = FakePrinter::new(&[HP], Some(HP));
        let entry = |undo: serde_json::Value| JournalEntry {
            owner: NAME.into(),
            user: Some(Sid(TARGET.into())),
            action: JournalAction::Setting {
                kind: SettingKind::Printer,
                name: HP.into(),
                undo,
            },
        };
        for undo in [
            json!({ "path": r"\\?\C:\x", "added": true, "previous_default": null,
                    "set_default": false }),
            json!({ "path": r"\\srv\..", "added": true, "previous_default": null,
                    "set_default": false }),
            json!({ "path": HP, "added": true, "previous_default": "Canon\u{1}",
                    "set_default": true }),
            json!({ "path": HP, "added": true, "previous_default": r"\\.\pipe",
                    "set_default": true }),
            json!({ "path": HP, "added": "test-secret" }),
        ] {
            let err = applier(&fake, sid_target)
                .undo(&entry(undo))
                .unwrap_err()
                .to_string();
            assert!(!err.contains("test-secret"), "{err}");
        }
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn undo_leaves_changes_made_by_others() {
        // User đổi máy in mặc định sau khi áp: hoàn tác không đặt lại mặc định cũ.
        let fake = FakePrinter::new(&[], Some("Canon"));
        let (_, _, entries) = apply(&fake, &conn(HP, true));
        *fake.default.borrow_mut() = Some("Brother".into());
        applier(&fake, sid_target).undo(&entries[0].0).unwrap();
        assert_eq!(fake.default.borrow().as_deref(), Some("Brother"));
        assert!(fake.conns.borrow().is_empty());

        // Kết nối đã có sẵn trước khi áp: hoàn tác không gỡ.
        let fake = FakePrinter::new(&[HP], Some("Canon"));
        let (_, _, entries) = apply(&fake, &conn(HP, true));
        applier(&fake, sid_target).undo(&entries[0].0).unwrap();
        assert_eq!(*fake.conns.borrow(), [HP.to_string()]);

        // User đã tự gỡ kết nối: không gọi gỡ.
        let fake = FakePrinter::new(&[], None);
        let (_, _, entries) = apply(&fake, &conn(HP, false));
        fake.conns.borrow_mut().clear();
        fake.calls.borrow_mut().clear();
        applier(&fake, sid_target).undo(&entries[0].0).unwrap();
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete")));
    }

    #[test]
    fn undo_errors_are_reported() {
        let fake = FakePrinter::new(&[], Some("Canon"));
        let (_, _, entries) = apply(&fake, &conn(HP, true));
        fake.set_err.set(Some(1801));
        let err = applier(&fake, sid_target).undo(&entries[0].0).unwrap_err();
        assert!(err.to_string().contains("chưa xong"), "{err}");
        // Đặt lại mặc định lỗi thì chưa gỡ kết nối.
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete")));
        fake.set_err.set(None);
        fake.del_err.set(Some(2402));
        let err = applier(&fake, sid_target).undo(&entries[0].0).unwrap_err();
        assert!(err.to_string().contains("chưa xong"), "{err}");
        assert_eq!(fake.default.borrow().as_deref(), Some("Canon"));
        fake.del_err.set(None);
        applier(&fake, sid_target).undo(&entries[0].0).unwrap();
        assert!(fake.conns.borrow().is_empty());
    }

    #[test]
    fn local_printer_is_skipped_or_manual_without_journal() {
        let fake = Rc::new(FakePrinter {
            locals: vec![local("CANON", "Canon Generic Plus UFR II", "IP_10.0.0.9")],
            ..Default::default()
        });
        let it = |name: &str| {
            item(
                json!({ "type": "local", "name": name, "driver": "Canon Generic Plus UFR II",
                        "port": "IP_10.0.0.5" }),
                RunContext::Admin,
                None,
            )
        };
        let (status, _, entries) = apply(&fake, &it("Canon"));
        assert_eq!(status, ItemStatus::Skipped);
        assert!(entries.is_empty());
        let (status, msg, entries) = apply(&fake, &it("Brother"));
        assert_eq!(status, ItemStatus::Manual);
        assert!(
            msg.contains("Canon Generic Plus UFR II")
                && msg.contains("Brother")
                && msg.contains("IP_10.0.0.5")
                && msg.contains("bằng tay"),
            "{msg}"
        );
        assert!(entries.is_empty());
        assert_eq!(fake.calls(), ["locals", "locals"]);
    }

    /// Máy thật, chỉ đọc (không cần mạng): spooler liệt kê được, kết quả qua bộ lọc.
    #[test]
    fn reads_real_printers_read_only() {
        let api = RealPrinter;
        let conns = api.connections().unwrap();
        let locals = api.locals().unwrap();
        let default = api.default().unwrap();
        if let Some(d) = &default {
            assert!(!d.is_empty());
        }
        for c in &conns {
            assert!(c.starts_with(r"\\"), "{c}");
        }
        assert!(collect_local(&api).unwrap().len() <= locals.len());
        assert_eq!(
            serde_json::to_value(SettingKind::Printer).unwrap(),
            json!(NAME)
        );
    }

    /// Nối/gỡ thật tới máy in mạng trong biến môi trường `TOS_VM_PRINTER` (`\\server\printer`),
    /// trong phiên của user đang chạy test.
    #[test]
    #[ignore = "gom vào lượt VM"]
    fn connects_and_undoes_real_printer() {
        let path = std::env::var("TOS_VM_PRINTER").expect("đặt TOS_VM_PRINTER=\\\\server\\printer");
        let me = crate::profile::current_user_sid().unwrap();
        let api = RealPrinter;
        let before = (api.connections().unwrap(), api.default().unwrap());
        assert!(
            !before.0.iter().any(|c| same(c, &path)),
            "gỡ {path} trước khi chạy test"
        );
        let it = item(
            json!({ "type": "connection", "path": path, "default": true }),
            RunContext::User,
            Some(me.as_str()),
        );
        let mut journal = RecJournal::new(String::new);
        let a = PrinterApplier::new();
        let r = a.apply(&it, None, &ApplyContext::default(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(api.connections().unwrap().iter().any(|c| same(c, &path)));
        for _ in 0..2 {
            a.undo(&journal.entries[0].0).unwrap();
            assert_eq!((api.connections().unwrap(), api.default().unwrap()), before);
        }
    }
}
