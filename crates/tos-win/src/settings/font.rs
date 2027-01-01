//! Font cài thêm (P2-8): của cả máy (`%WINDIR%\Fonts` + `HKLM\…\Fonts`, admin) và của từng user
//! (`%LOCALAPPDATA%\Microsoft\Windows\Fonts` + `HKCU\…\Fonts`, kiểu "Install" mặc định từ
//! Windows 10 1809).
//!
//! - Thu: mỗi value đăng ký font một mục; font của máy chỉ lấy file **không** do TrustedInstaller
//!   sở hữu (font đi kèm Windows có sẵn trên máy mới). Nội dung file đi bằng luồng `"file"` trong
//!   gói (ADR 0010, `SettingItem.streams`), payload chỉ có tên file; quá `MAX_FONT_BYTES` hoặc
//!   không có đường dẫn logic → không khai luồng, máy mới cài tay.
//! - Áp (ADR 0010 mục 5): đã có value cùng tên → bỏ qua, **không bao giờ ghi đè font có sẵn**.
//!   Đưa luồng ra file tạm của journal (agent) hoặc băm một lượt (phiên user), đếm byte thực theo
//!   trần; chọn tên đích không đọc cả file ứng viên (trùng tên khác nội dung → `<tên>_2.<đuôi>`;
//!   trùng nội dung → dùng lại); ghi journal; chép; đăng ký value, nạp font cho phiên
//!   (`AddFontResourceW` + `WM_FONTCHANGE`). Gói bản 1: đọc base64 cũ trong payload (`data`).
//! - Hoàn tác: gỡ nạp, xóa value nếu vẫn trỏ tới file đã đăng ký, xóa file nếu do mình tạo. Chỉ
//!   xóa đúng cái đã thêm. Font của user: value trong hive của SID đích (`JournalEntry::user`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, LogicalPath, ModelError, PathRoot, RunContext,
    SettingKind, SettingStream, Sid, UserProfile,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, LPARAM, WPARAM,
};
use windows::Win32::Graphics::Gdi::{AddFontResourceW, RemoveFontResourceW};
use windows::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_FONTCHANGE,
};
use windows::core::{HSTRING, PCWSTR};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::{RegKey, RegValue};

use super::common::{
    Blob, RawValue, UserRegistry, collected, decode, delete_value, encode, read_raw, refuse_link,
    setting_of, target_user, to_result, undo_of, write_raw,
};
use super::space::{drive_of, user_folder_drive, windows_drive};
use super::stream::{self, DataSource, Digest, StageOutcome, data_source, reborrow, stage};
use crate::Ctx;
use crate::profile::{UserHive, known_folders, to_logical};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::Font`.
pub const NAME: &str = "font";

/// Đăng ký font của máy (dưới HKLM): data = tên file trong `%WINDIR%\Fonts` hoặc đường dẫn đầy đủ.
const MACHINE_FONTS_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts";
/// Đăng ký font của user (dưới HKCU): data = đường dẫn đầy đủ.
const USER_FONTS_KEY: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Fonts";
/// Chủ sở hữu file font đi kèm Windows.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Trần kích thước một file font (kiểm lúc thu theo metadata, lúc áp theo byte thực đọc).
pub const MAX_FONT_BYTES: u64 = 64 << 20;
/// Tên luồng chứa nội dung file font trong `SettingItem.streams`.
pub const STREAM: &str = "file";
const EXTENSIONS: &[&str] = &["ttf", "otf", "ttc", "otc", "fon", "fnt"];

/// Payload của `SettingItem` loại `Font`; `SettingItem::name` = tên value đăng ký
/// (ví dụ `"Roboto Bold (TrueType)"`). Font của máy: `owner = None`; của user: `owner = SID nguồn`.
///
/// Manifest bản 2 (ADR 0010):
///
/// ```json
/// { "file_name": "Roboto-Bold.ttf", "stream": "file" }
/// ```
/// kèm `SettingItem.streams = [{ "name": "file", "size": 167404, "source": <LogicalPath của file
/// trên máy nguồn> }]`.
/// - `stream`: tên luồng chứa nội dung. Luồng không có trong `streams` (quá `MAX_FONT_BYTES` lúc
///   thu, không có đường dẫn logic, lõi bỏ luồng) → applier trả `Manual`.
/// - `data`: chỉ có trong gói bản 1 (base64 nội dung file); applier chỉ đọc khi
///   `ctx.manifest_version == 1`, bản khác có trường này → `Failed`. Collector không ghi.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FontPayload {
    pub file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Blob>,
}

/// `undo` trong `JournalAction::Setting { kind: Font, name: <tên value>, .. }`:
///
/// ```json
/// { "machine": true, "registry_name": "Roboto Bold (TrueType)",
///   "created_file": { "path": "C:\\Windows\\Fonts\\Roboto-Bold.ttf", "size": 167000,
///                     "blake3": "<64 ký tự hex>" },
///   "registered_path": "C:\\Windows\\Fonts\\Roboto-Bold.ttf" }
/// ```
/// - `machine`: `true` = HKLM, `false` = hive của `JournalEntry::user`.
/// - `created_file`: file do lần áp này tạo, kèm độ dài và băm BLAKE3 của nội dung đã ghi
///   (`null` = dùng lại file có sẵn cùng nội dung, không xóa). Hoàn tác chỉ xóa khi file trên đĩa
///   khớp cả hai: file người khác tạo đúng tên đó giữa lúc chọn tên và lúc ghi không bị xóa.
/// - `registered_path`: file đã đăng ký và nạp (để gỡ nạp, và chỉ xóa value còn trỏ vào nó).
///
/// Value cùng tên luôn chưa có trước khi áp (có thì đã bỏ qua), nên hoàn tác = xóa value.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FontUndo {
    pub machine: bool,
    pub registry_name: String,
    pub created_file: Option<CreatedFile>,
    pub registered_path: String,
}

/// File font do lần áp tạo ra.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CreatedFile {
    pub path: String,
    pub size: u64,
    /// BLAKE3 của nội dung, hex chữ thường.
    pub blake3: String,
}

fn allowed_extension(file_name: &str) -> bool {
    Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| EXTENSIONS.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

/// Tên file đơn giản (không thư mục, không `..`, không tên thiết bị), đuôi font hợp lệ.
fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 255
        && !name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(char::is_control)
        && name.trim_end_matches(['.', ' ']) == name
        && !name.starts_with('.')
        && !is_device_name(name)
        && allowed_extension(name)
}

/// Tên thiết bị DOS (`CON`, `NUL`, `COM1`, `LPT9`...): Windows hiểu `NUL.ttf` là thiết bị, không
/// phải file. So phần trước dấu chấm đầu tiên (bỏ khoảng trắng cuối), không phân biệt hoa thường.
fn is_device_name(name: &str) -> bool {
    let base = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end()
        .to_ascii_uppercase();
    matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"].iter().any(|p| {
            base.strip_prefix(p)
                .is_some_and(|n| n.len() == 1 && (b'1'..=b'9').contains(&n.as_bytes()[0]))
        })
}

fn valid_registry_name(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 255 && !name.chars().any(char::is_control)
}

/// `%WINDIR%` thật (kể cả trên Terminal Server).
fn windows_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    // SAFETY: the wrapper passes the slice length; at most that many units are written.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() {
        return PathBuf::from(r"C:\Windows");
    }
    PathBuf::from(String::from_utf16_lossy(&buf[..n]))
}

// ---- collector ----

/// Thu font cài thêm. Hai bản để mỗi mục mang đúng `RunContext`.
pub struct FontCollector {
    system: bool,
}

impl FontCollector {
    /// Font của máy (HKLM), bỏ font đi kèm Windows; `owner = None`.
    pub fn system() -> Self {
        Self { system: true }
    }

    /// Font cài riêng cho từng user (HKCU của user); `owner = SID`.
    pub fn users() -> Self {
        Self { system: false }
    }
}

impl Collector for FontCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        if self.system {
            RunContext::Admin
        } else {
            RunContext::User
        }
    }

    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        let mut out = Vec::new();
        if self.system {
            let key = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(MACHINE_FONTS_KEY, KEY_READ)
                .ctx("mở danh sách font của máy")?;
            let values = key
                .enum_values()
                .collect::<io::Result<Vec<_>>>()
                .ctx("đọc danh sách font của máy")?;
            let fonts_dir = windows_dir().join("Fonts");
            for font in fonts_from(
                values,
                &fonts_dir,
                &is_system_font,
                &drive_logical,
                MAX_FONT_BYTES,
            ) {
                out.push(font.into_collected(None)?);
            }
        } else {
            for user in users {
                for font in user_fonts(user)? {
                    out.push(font.into_collected(Some(user.sid.clone()))?);
                }
            }
        }
        Ok(out)
    }
}

/// Một font tìm thấy trên máy nguồn: tên value, payload, luồng (nếu khai được).
#[derive(Debug, PartialEq)]
struct Found {
    name: String,
    payload: FontPayload,
    stream: Option<SettingStream>,
}

impl Found {
    fn into_collected(self, owner: Option<Sid>) -> Result<Collected, ModelError> {
        let mut c = collected(owner, SettingKind::Font, self.name, &self.payload)?;
        if let ItemKind::Setting(s) = &mut c.kind {
            s.streams.extend(self.stream);
        }
        Ok(c)
    }
}

/// `X:\a\b` → `Drive('X')` + `a\b`; không phải đường dẫn ổ có chữ → `None`.
fn drive_logical(path: &Path) -> Option<LogicalPath> {
    let letter = drive_of(path)?;
    let s = path.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let rel = s.get(2..)?.trim_start_matches('\\');
    LogicalPath::new(PathRoot::Drive(letter), rel).ok()
}

fn user_fonts(user: &UserProfile) -> crate::Result<Vec<Found>> {
    let hive = UserHive::open(user)?;
    let values = hive
        .values(USER_FONTS_KEY)
        .ctx(format!("đọc danh sách font của {}", user.account))?;
    let local = known_folders(Some(&hive), user)
        .into_iter()
        .find(|f| f.name == "LocalAppData")
        .map(|f| f.path)
        .unwrap_or_else(|| format!(r"{}\AppData\Local", user.profile_dir));
    let dir = Path::new(&local).join(r"Microsoft\Windows\Fonts");
    Ok(fonts_from(
        values,
        &dir,
        &|_| false,
        &|p| to_logical(&p.display().to_string(), user),
        MAX_FONT_BYTES,
    ))
}

/// File font do TrustedInstaller sở hữu (đi kèm Windows). Không đọc được chủ → coi là font hệ
/// thống (an toàn: không chép).
fn is_system_font(path: &Path) -> bool {
    crate::walk::read_sddl(path).map_or(true, |sddl| {
        sddl.starts_with(&format!("O:{TRUSTED_INSTALLER}"))
    })
}

/// Từ các value đăng ký `(tên, dữ liệu)` ra mục font: data chuỗi là tên file trong `base_dir` hoặc
/// đường dẫn đầy đủ; bỏ value không phải chuỗi, đuôi lạ, file không còn, `is_system(path)`.
/// Không đọc nội dung file: khai luồng `STREAM` (kích thước theo metadata, nguồn = `source(path)`);
/// quá `max_bytes`, không đọc được metadata hoặc không có đường dẫn logic → không khai luồng
/// (payload vẫn nhắc `STREAM` → máy đích `Manual`).
fn fonts_from(
    values: Vec<(String, RegValue<'_>)>,
    base_dir: &Path,
    is_system: &dyn Fn(&Path) -> bool,
    source: &dyn Fn(&Path) -> Option<LogicalPath>,
    max_bytes: u64,
) -> Vec<Found> {
    let mut out = Vec::new();
    for (name, raw) in values {
        let Some(data) = (RawValue {
            vtype: raw.vtype as u32,
            data: Blob(raw.bytes.into_owned()),
        })
        .as_string() else {
            continue;
        };
        let data = data.trim();
        let path = if data.contains(['\\', '/', ':']) {
            PathBuf::from(data)
        } else {
            base_dir.join(data)
        };
        let Some(file_name) = path
            .file_name()
            .and_then(|f| f.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if !valid_registry_name(&name) || !valid_file_name(&file_name) || !path.is_file() {
            continue;
        }
        if is_system(&path) {
            continue;
        }
        let stream = fs::metadata(&path)
            .ok()
            .map(|m| m.len())
            .filter(|&size| size <= max_bytes)
            .and_then(|size| {
                Some(SettingStream {
                    name: STREAM.into(),
                    size,
                    source: source(&path)?,
                })
            });
        out.push(Found {
            name,
            payload: FontPayload {
                file_name,
                stream: Some(STREAM.into()),
                data: None,
            },
            stream,
        });
    }
    out
}

// ---- applier ----

/// Nơi đăng ký font: khóa gốc + đường dẫn khóa con, và thư mục chứa file.
struct MachineFonts {
    root: RegKey,
    key: String,
    dir: PathBuf,
}

/// Áp font. Font của máy ghi `%WINDIR%\Fonts` + HKLM (agent, admin); font của user ghi
/// `%LOCALAPPDATA%\Microsoft\Windows\Fonts` + HKCU của phiên đang chạy (phiên user đích).
pub struct FontApplier {
    machine: MachineFonts,
    user: UserRegistry,
    user_key: String,
    /// `None` = phiên không có `LOCALAPPDATA` (font user báo lỗi).
    user_dir: Option<PathBuf>,
    /// Nạp/gỡ nạp font cho phiên (`AddFontResourceW`/`RemoveFontResourceW` + `WM_FONTCHANGE`).
    /// Test thay bằng bản không gọi API font thật.
    load: fn(&Path),
    unload: fn(&Path),
    /// Trần dữ liệu font nhận từ gói (`MAX_FONT_BYTES`; test hạ xuống).
    max_bytes: u64,
    /// Hẹn xóa file khi khởi động lại (file đang được dùng). Test thay bằng bản ghi lại.
    delete_later: fn(&Path) -> io::Result<()>,
}

impl Default for FontApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl FontApplier {
    pub fn new() -> Self {
        Self {
            machine: MachineFonts {
                root: RegKey::predef(HKEY_LOCAL_MACHINE),
                key: MACHINE_FONTS_KEY.into(),
                dir: windows_dir().join("Fonts"),
            },
            user: UserRegistry::machine(),
            user_key: USER_FONTS_KEY.into(),
            user_dir: std::env::var_os("LOCALAPPDATA")
                .map(|d| PathBuf::from(d).join(r"Microsoft\Windows\Fonts")),
            load: load_font,
            unload: unload_font,
            max_bytes: MAX_FONT_BYTES,
            delete_later: delete_on_reboot,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        mut data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Font)?;
        let name = &s.name;
        if !valid_registry_name(name) {
            return Err(ModelError::Other("tên font trong gói không hợp lệ".into()));
        }
        let p: FontPayload = decode(&s.payload, &format!("font \"{name}\" trong gói"))?;
        if !valid_file_name(&p.file_name) {
            return Err(ModelError::Other(format!(
                "tên file của font \"{name}\" không hợp lệ"
            )));
        }
        let inline = p.data.as_ref().map(|b| b.0.as_slice());
        // Bản ≠ 1 có base64 cũ → lỗi định dạng (ADR 0010 mục 7), trước mọi kiểm khác.
        let src = data_source(s, p.stream.as_deref(), inline, ctx)?;
        if matches!(src, DataSource::Inline(b) if b.is_empty()) {
            return Err(ModelError::Other(format!(
                "dữ liệu font \"{name}\" trong gói rỗng"
            )));
        }
        let machine = item.owner.is_none();
        let (root, key_path, dir) = if machine {
            (
                &self.machine.root,
                &self.machine.key,
                self.machine.dir.clone(),
            )
        } else {
            let dir = self.user_dir.clone().ok_or_else(|| {
                ModelError::Other("không xác định được thư mục LocalAppData của phiên".into())
            })?;
            (&self.user.session, &self.user_key, dir)
        };
        // Chỉ đọc trước khi ghi journal: chưa tạo khóa nào.
        let existing = match root.open_subkey_with_flags(key_path, KEY_READ) {
            Ok(k) => read_raw(&k, name).ctx("đọc danh sách font")?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                let r: io::Result<()> = Err(e);
                r.ctx("mở danh sách font")?;
                None
            }
        };
        if existing.is_some() {
            return Ok((
                ItemStatus::Skipped,
                format!("máy mới đã có font \"{name}\", giữ nguyên"),
            ));
        }
        // Bước 1 (ADR 0010 mục 5): đưa dữ liệu ra chỗ an toàn, đếm byte thực theo trần. Chưa ghi
        // journal, chưa sửa máy: file tạm (nếu có) nằm trong thư mục journal.
        let in_agent = item.context == RunContext::Admin;
        let staged = match stage(src, reborrow(&mut data), journal, in_agent, self.max_bytes)? {
            StageOutcome::Ready(staged) => staged,
            StageOutcome::TooLarge | StageOutcome::Missing => {
                return Ok((
                    ItemStatus::Manual,
                    format!(
                        "Font \"{name}\" quá lớn hoặc không đọc được trên máy cũ: hãy chép file {} \
                         sang máy mới rồi bấm chuột phải, chọn Install.",
                        p.file_name
                    ),
                ));
            }
        };
        let digest = staged.digest();
        // Bước 2: chọn đích, không đọc cả file ứng viên.
        let (dest, create) = choose_dest(&dir, &p.file_name, digest)?;
        // Font máy trong thư mục Fonts đăng ký bằng tên file, như Windows tự làm.
        let registered = if machine && dest.parent() == Some(dir.as_path()) {
            dest.file_name()
                .and_then(|f| f.to_str())
                .unwrap_or(&p.file_name)
                .to_string()
        } else {
            dest.display().to_string()
        };
        let undo = FontUndo {
            machine,
            registry_name: name.clone(),
            created_file: create.then(|| CreatedFile {
                path: dest.display().to_string(),
                size: digest.len,
                blake3: digest.blake3.clone(),
            }),
            registered_path: dest.display().to_string(),
        };
        // Bước 3.
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: target_user(item, ctx),
            action: JournalAction::Setting {
                kind: SettingKind::Font,
                name: name.clone(),
                undo: encode(&undo)?,
            },
        })?;
        // Bước 4.
        if create {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).ctx(format!("tạo thư mục {}", parent.display()))?;
            }
            // `create_new`: tên vừa bị người khác chiếm thì lỗi, không ghi đè (undo không xóa file
            // đó vì nội dung không khớp băm).
            let mut file =
                fs::File::create_new(&dest).ctx(format!("chép font {}", dest.display()))?;
            let written = staged
                .write_to(reborrow(&mut data), &mut file)
                .and_then(|()| file.sync_all().map_err(ModelError::Io));
            if let Err(e) = written {
                drop(file);
                // File vừa tạo, chưa đăng ký: xóa (undo cũng không xóa vì băm không khớp).
                let _ = fs::remove_file(&dest);
                return Err(e);
            }
        }
        let key = root
            .create_subkey_with_flags(key_path, KEY_READ | KEY_WRITE)
            .map(|(k, _)| k)
            .ctx("mở danh sách font")?;
        write_raw(&key, name, &RawValue::sz(&registered)).ctx("đăng ký font")?;
        (self.load)(&dest);
        Ok((ItemStatus::Done, format!("đã cài font \"{name}\"")))
    }
}

/// File đích trong `dir`: `(đường dẫn, cần tạo)`. Tên trống → tạo; trùng nội dung → dùng lại;
/// trùng tên khác nội dung → thử `<tên>_2.<đuôi>`, `_3`… So bằng `stream::file_matches`: khác độ
/// dài thì không đọc, cùng độ dài thì băm bằng bộ đệm cố định.
fn choose_dest(dir: &Path, file_name: &str, want: &Digest) -> Result<(PathBuf, bool), ModelError> {
    let p = Path::new(file_name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(file_name);
    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
    for n in 1..=100 {
        let name = if n == 1 {
            file_name.to_string()
        } else {
            format!("{stem}_{n}.{ext}")
        };
        let path = dir.join(name);
        match stream::file_matches(&path, want) {
            Ok(None) => return Ok((path, true)),
            Ok(Some(true)) => return Ok((path, false)),
            // Khác nội dung, hoặc đang bị khóa/không đọc được: coi như khác, thử tên khác.
            Ok(Some(false)) | Err(_) => continue,
        }
    }
    Err(ModelError::Other(format!(
        "không tìm được tên file trống cho font {file_name}"
    )))
}

/// Nạp font cho phiên hiện tại và báo các cửa sổ; lỗi bỏ qua (font vẫn có hiệu lực sau đăng nhập lại).
fn load_font(path: &Path) {
    // SAFETY: HSTRING is NUL-terminated and alive for the call.
    unsafe { AddFontResourceW(&HSTRING::from(path.as_os_str())) };
    broadcast_font_change();
}

fn unload_font(path: &Path) {
    // SAFETY: HSTRING is NUL-terminated and alive for the call; failure is ignored.
    let _ = unsafe { RemoveFontResourceW(&HSTRING::from(path.as_os_str())) };
    broadcast_font_change();
}

fn broadcast_font_change() {
    // SAFETY: no pointers passed; SMTO_ABORTIFHUNG + 500 ms per window bound the wait.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_FONTCHANGE,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG,
            500,
            None,
        )
    };
}

/// Value còn trỏ tới đúng file đã đăng ký (tên file hoặc đường dẫn đầy đủ, không phân biệt hoa thường).
fn points_to(current: &RawValue, registered: &Path) -> bool {
    let Some(cur) = current.as_string() else {
        return false;
    };
    let cur = cur.trim();
    let full = registered.display().to_string();
    let file = registered
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or_default();
    cur.eq_ignore_ascii_case(&full) || (!file.is_empty() && cur.eq_ignore_ascii_case(file))
}

impl Applier for FontApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Font)
    }

    fn apply(
        &self,
        item: &Item,
        data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        to_result(item, self.apply_inner(item, data, ctx, journal))
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        self.user.hives.finish(self.undo_inner(entry))
    }
}

impl FontApplier {
    fn undo_inner(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (name, undo) = undo_of(entry, SettingKind::Font)?;
        let undo: FontUndo = decode(undo, &format!("hoàn tác font \"{name}\""))?;
        let registered = PathBuf::from(&undo.registered_path);
        let hive;
        let (root, key_path) = if undo.machine {
            (&self.machine.root, &self.machine.key)
        } else {
            hive = self.user.for_undo(entry)?;
            refuse_link(&hive, &self.user_key).ctx("mở danh sách font")?;
            (&hive, &self.user_key)
        };
        match root.open_subkey_with_flags(key_path, KEY_READ | KEY_WRITE) {
            Ok(key) => {
                let current = read_raw(&key, &undo.registry_name).ctx("đọc danh sách font")?;
                // Chỉ đụng value còn trỏ tới file mình đăng ký (không gỡ font người khác cài sau).
                if current.is_some_and(|c| points_to(&c, &registered)) {
                    // Gỡ nạp chỉ khi file do mình tạo (file dùng lại có thể đang được nạp từ trước).
                    if undo.created_file.is_some() {
                        (self.unload)(&registered);
                    }
                    delete_value(&key, &undo.registry_name).ctx("gỡ đăng ký font")?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                let r: io::Result<()> = Err(e);
                r.ctx("mở danh sách font")?;
            }
        }
        if let Some(created) = &undo.created_file {
            remove_created(created, self.delete_later)?;
        }
        Ok(())
    }
}

/// Xóa file font do mình tạo nếu nội dung còn khớp (độ dài + BLAKE3); không còn thì thôi, khác
/// thì để nguyên (file của người khác). Đang được dùng (hoàn tác chạy ở agent/phiên khác nên
/// không gỡ nạp được khỏi phiên user): hẹn xóa khi khởi động lại rồi coi như xong. Lặp lại được.
fn remove_created(
    created: &CreatedFile,
    delete_later: fn(&Path) -> io::Result<()>,
) -> Result<(), ModelError> {
    let path = Path::new(&created.path);
    let what = || format!("xóa font {}", created.path);
    let want = Digest {
        len: created.size,
        blake3: created.blake3.to_ascii_lowercase(),
    };
    // Khác độ dài → không đọc; cùng độ dài → băm bằng bộ đệm cố định.
    match stream::file_matches(path, &want) {
        Ok(Some(true)) => {}
        Ok(Some(false) | None) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            let r: io::Result<()> = Err(e);
            r.ctx(what())?;
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) if in_use(&e) => delete_later(path).ctx(what()).map_err(Into::into),
        Err(e) => {
            let r: io::Result<()> = Err(e);
            Ok(r.ctx(what())?)
        }
    }
}

/// Lỗi xóa vì file đang mở/đang nạp (font trong phiên user khác).
fn in_use(e: &io::Error) -> bool {
    e.raw_os_error().is_some_and(|c| {
        [
            ERROR_SHARING_VIOLATION,
            ERROR_LOCK_VIOLATION,
            ERROR_ACCESS_DENIED,
        ]
        .iter()
        .any(|x| x.0 as i32 == c)
    })
}

/// `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`: xóa khi khởi động lại (cần admin).
fn delete_on_reboot(path: &Path) -> io::Result<()> {
    // SAFETY: HSTRING is NUL-terminated and alive for the call; NULL destination means delete.
    unsafe {
        MoveFileExW(
            &HSTRING::from(path.as_os_str()),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    }
    .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

/// Chỗ trên máy đích cho mục có luồng (ADR 0010 mục 5), gọi từ `space::setting_space`: font máy
/// → ổ `%WINDIR%`; font user → ổ `%LOCALAPPDATA%` của user đích (`target_user`, thiếu → lỗi).
/// Số byte = tổng `streams[].size`.
pub(crate) fn space(
    item: &Item,
    target_user: Option<&Sid>,
) -> Result<Vec<(char, u64)>, ModelError> {
    let s = setting_of(item, SettingKind::Font)?;
    let size = s
        .streams
        .iter()
        .fold(0u64, |acc, st| acc.saturating_add(st.size));
    let drive = if item.owner.is_none() {
        windows_drive()?
    } else {
        let sid = target_user.ok_or_else(|| {
            ModelError::Other(format!("font \"{}\": chưa biết user đích", s.name))
        })?;
        user_folder_drive(sid, "LocalAppData")?
    };
    Ok(vec![(drive, size)])
}

#[cfg(test)]
mod tests {
    use super::super::common::testing::{RecJournal, TestKey};
    use super::super::hive::{FakeHive, UserHives};
    use super::*;
    use crate::TempDir;
    use tos_model::{ItemId, Sid};

    const SOURCE: &str = "S-1-5-21-1-1001";
    const TARGET: &str = "S-1-5-21-2-1002";

    fn sz(s: &str) -> RegValue<'static> {
        let v = RawValue::sz(s);
        RegValue {
            bytes: v.data.0.into(),
            vtype: winreg::enums::RegType::REG_SZ,
        }
    }

    #[test]
    fn collects_extra_fonts_only() {
        let tmp = TempDir::new("tos-test-fontcol").unwrap();
        let fonts = tmp.0.join("Fonts");
        let other = tmp.0.join("Other");
        fs::create_dir_all(&fonts).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(fonts.join("arial.ttf"), b"system").unwrap();
        fs::write(fonts.join("Roboto-Bold.ttf"), b"roboto").unwrap();
        fs::write(fonts.join("huge.otf"), vec![7u8; 32]).unwrap();
        fs::write(other.join("Inter.ttc"), b"inter").unwrap();
        fs::write(fonts.join("evil.exe"), b"x").unwrap();
        let full = other.join("Inter.ttc").display().to_string();
        let values = vec![
            ("Arial (TrueType)".to_string(), sz("arial.ttf")),
            ("Roboto Bold (TrueType)".to_string(), sz("Roboto-Bold.ttf")),
            ("Huge (OpenType)".to_string(), sz("huge.otf")),
            ("Inter (TrueType)".to_string(), sz(&full)),
            ("Evil".to_string(), sz("evil.exe")),
            ("Gone (TrueType)".to_string(), sz("gone.ttf")),
            (
                "Not string".to_string(),
                RegValue {
                    bytes: vec![1, 0, 0, 0].into(),
                    vtype: winreg::enums::RegType::REG_DWORD,
                },
            ),
        ];
        let is_system = |p: &Path| p.file_name().is_some_and(|f| f == "arial.ttf");
        // Nguồn logic giả: Inter không có đường dẫn logic (như font user ngoài hồ sơ).
        let source = |p: &Path| {
            (!p.ends_with("Inter.ttc")).then(|| {
                LogicalPath::new(
                    PathRoot::Drive('C'),
                    format!(r"Fonts\{}", p.file_name().unwrap().to_str().unwrap()),
                )
                .unwrap()
            })
        };
        let got = fonts_from(values, &fonts, &is_system, &source, 16);
        let found = |name: &str, file: &str, stream: Option<u64>| Found {
            name: name.into(),
            payload: FontPayload {
                file_name: file.into(),
                stream: Some(STREAM.into()),
                data: None,
            },
            stream: stream.map(|size| SettingStream {
                name: STREAM.into(),
                size,
                source: LogicalPath::new(PathRoot::Drive('C'), format!(r"Fonts\{file}")).unwrap(),
            }),
        };
        assert_eq!(
            got,
            vec![
                found("Roboto Bold (TrueType)", "Roboto-Bold.ttf", Some(6)),
                // Quá trần lúc thu: không khai luồng, payload vẫn nhắc luồng → máy đích Manual.
                found("Huge (OpenType)", "huge.otf", None),
                // Không có đường dẫn logic: như trên.
                found("Inter (TrueType)", "Inter.ttc", None),
            ]
        );
    }

    /// Collector v2: payload chỉ có `file_name` + `stream`, không có `data`; `streams` đúng
    /// kích thước/nguồn; payload nhỏ hơn trần 64 KiB.
    #[test]
    fn collected_v2_has_streams_not_data() {
        let tmp = TempDir::new("tos-test-fontcol2").unwrap();
        fs::write(tmp.0.join("Roboto-Bold.ttf"), vec![9u8; 1000]).unwrap();
        let path = tmp.0.join("Roboto-Bold.ttf");
        let values = vec![("Roboto Bold (TrueType)".to_string(), sz("Roboto-Bold.ttf"))];
        let mut got = fonts_from(values, &tmp.0, &|_| false, &drive_logical, MAX_FONT_BYTES);
        let c = got
            .remove(0)
            .into_collected(Some(Sid(SOURCE.into())))
            .unwrap();
        assert_eq!(c.owner, Some(Sid(SOURCE.into())));
        let ItemKind::Setting(s) = &c.kind else {
            unreachable!()
        };
        assert_eq!(
            s.payload,
            serde_json::json!({ "file_name": "Roboto-Bold.ttf", "stream": "file" })
        );
        assert_eq!(s.streams.len(), 1);
        assert_eq!(s.streams[0].name, "file");
        assert_eq!(s.streams[0].size, 1000);
        assert_eq!(Some(s.streams[0].source.clone()), drive_logical(&path));
        assert!(serde_json::to_vec(&s.payload).unwrap().len() < tos_model::MAX_SETTING_PAYLOAD);

        let l = drive_logical(Path::new(r"C:\Windows\Fonts\x.ttf")).unwrap();
        assert_eq!(
            (l.root, l.rel.as_str()),
            (PathRoot::Drive('C'), r"Windows\Fonts\x.ttf")
        );
        let l = drive_logical(Path::new(r"\\?\d:\Fonts\y.otf")).unwrap();
        assert_eq!(
            (l.root, l.rel.as_str()),
            (PathRoot::Drive('D'), r"Fonts\y.otf")
        );
        assert!(drive_logical(Path::new(r"\\server\share\z.ttf")).is_none());
    }

    /// Máy thật, chỉ đọc: font đi kèm Windows (TrustedInstaller) không bị thu.
    #[test]
    fn real_system_fonts_are_not_collected() {
        let arial = windows_dir().join(r"Fonts\arial.ttf");
        if arial.is_file() {
            assert!(is_system_font(&arial));
        }
        let got = FontCollector::system().collect(&[]).unwrap();
        for c in &got {
            let ItemKind::Setting(s) = &c.kind else {
                unreachable!()
            };
            assert_ne!(s.payload["file_name"], "arial.ttf");
            assert_eq!(c.owner, None);
        }
        assert_eq!(FontCollector::system().context(), RunContext::Admin);
        assert_eq!(FontCollector::users().context(), RunContext::User);
        assert_eq!(
            serde_json::to_value(SettingKind::Font).unwrap(),
            serde_json::json!(NAME)
        );
    }

    struct Env {
        tk: TestKey,
        machine_dir: TempDir,
        user_dir: TempDir,
    }

    impl Env {
        fn new(tag: &str) -> Self {
            Self {
                tk: TestKey::new(tag),
                machine_dir: TempDir::new("tos-test-fonts-m").unwrap(),
                user_dir: TempDir::new("tos-test-fonts-u").unwrap(),
            }
        }

        /// HKLM giả = `<tạm>\machine`, HKCU phiên = `<tạm>\session` (= hive "đã nạp" của TARGET).
        fn applier(&self) -> FontApplier {
            FontApplier {
                machine: MachineFonts {
                    root: self.tk.key("machine"),
                    key: "Fonts".into(),
                    dir: self.machine_dir.0.clone(),
                },
                user: UserRegistry {
                    to_target_hive: false,
                    session: self.tk.key("session"),
                    hives: UserHives::fake(
                        [(
                            Sid(TARGET.into()),
                            FakeHive::Loaded(format!(r"{}\session", self.tk.0)),
                        )]
                        .into(),
                    ),
                },
                user_key: "Fonts".into(),
                user_dir: Some(self.user_dir.0.clone()),
                load: |_| {},
                unload: record_unload,
                max_bytes: MAX_FONT_BYTES,
                delete_later: record_delete_later,
            }
        }

        /// Khóa Fonts giả có tồn tại không (không tạo như `value`/`state`).
        fn fonts_key_exists(&self, machine: bool) -> bool {
            let sub = if machine { "machine" } else { "session" };
            winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
                .open_subkey(format!(r"{}\{sub}\Fonts", self.tk.0))
                .is_ok()
        }

        fn value(&self, machine: bool, name: &str) -> Option<String> {
            let root = self.tk.key(if machine { "machine" } else { "session" });
            read_raw(&root.create_subkey("Fonts").unwrap().0, name)
                .unwrap()
                .and_then(|v| v.as_string())
        }

        fn files(&self, machine: bool) -> Vec<(String, Vec<u8>)> {
            let dir = if machine {
                &self.machine_dir.0
            } else {
                &self.user_dir.0
            };
            let mut out: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .map(|e| {
                    let e = e.unwrap();
                    (
                        e.file_name().into_string().unwrap(),
                        fs::read(e.path()).unwrap(),
                    )
                })
                .collect();
            out.sort();
            out
        }

        fn state(&self) -> String {
            format!(
                "{:?} {:?} {:?} {:?}",
                self.files(true),
                self.files(false),
                snapshot_values(&self.tk.key("machine")),
                snapshot_values(&self.tk.key("session")),
            )
        }
    }

    fn snapshot_values(root: &RegKey) -> Vec<(String, Option<String>)> {
        let k = root.create_subkey("Fonts").unwrap().0;
        let mut v: Vec<_> = k
            .enum_values()
            .map(|r| {
                let (n, _) = r.unwrap();
                let s = read_raw(&k, &n).unwrap().and_then(|v| v.as_string());
                (n, s)
            })
            .collect();
        v.sort();
        v
    }

    fn item(name: &str, file_name: &str, data: Option<&[u8]>, owner: Option<&str>) -> Item {
        Item {
            id: ItemId(5),
            group: "Font".into(),
            context: if owner.is_some() {
                RunContext::User
            } else {
                RunContext::Admin
            },
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(tos_model::SettingItem {
                kind: SettingKind::Font,
                name: name.into(),
                payload: serde_json::to_value(FontPayload {
                    file_name: file_name.into(),
                    stream: None,
                    data: data.map(|d| Blob(d.to_vec())),
                })
                .unwrap(),
                streams: vec![],
            }),
        }
    }

    /// Mục bản 2: payload nhắc luồng `stream`, `streams` khai `declared` (tên, size).
    fn item_v2(
        name: &str,
        file_name: &str,
        stream: &str,
        declared: Option<(&str, u64)>,
        owner: Option<&str>,
    ) -> Item {
        let mut it = item(name, file_name, None, owner);
        let ItemKind::Setting(s) = &mut it.kind else {
            unreachable!()
        };
        s.payload = serde_json::json!({ "file_name": file_name, "stream": stream });
        s.streams = declared
            .into_iter()
            .map(|(n, size)| SettingStream {
                name: n.into(),
                size,
                source: LogicalPath::new(PathRoot::Drive('C'), format!(r"Fonts\{file_name}"))
                    .unwrap(),
            })
            .collect();
        it
    }

    /// Gói bản 1 (base64 trong payload): các test cũ.
    fn ctx() -> ApplyContext {
        ctx_v(1)
    }

    fn ctx_v(manifest_version: u32) -> ApplyContext {
        ApplyContext {
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
            manifest_version,
            ..Default::default()
        }
    }

    #[test]
    fn installs_machine_fonts_without_overwriting_and_undoes_exactly() {
        let env = Env::new("font-machine");
        let a = env.applier();
        // Có sẵn trên máy đích: một font đã đăng ký, một file trùng tên khác nội dung, một file
        // trùng tên trùng nội dung nhưng chưa đăng ký.
        fs::write(env.machine_dir.0.join("Taken.ttf"), b"other font").unwrap();
        fs::write(env.machine_dir.0.join("Same.otf"), b"same").unwrap();
        write_raw(
            &env.tk.key("machine").create_subkey("Fonts").unwrap().0,
            "Existing (TrueType)",
            &RawValue::sz("existing.ttf"),
        )
        .unwrap();
        let before = env.state();

        let mut journal = RecJournal::new(|| env.state());
        let mut run = |it: &Item| {
            let r = a.apply(it, None, &ctx(), &mut journal);
            (r.status, r.message.unwrap())
        };
        assert_eq!(
            run(&item("New (TrueType)", "New.ttf", Some(b"new"), None)).0,
            ItemStatus::Done
        );
        assert_eq!(
            run(&item("Taken (TrueType)", "Taken.ttf", Some(b"mine"), None)).0,
            ItemStatus::Done
        );
        assert_eq!(
            run(&item("Same (OpenType)", "Same.otf", Some(b"same"), None)).0,
            ItemStatus::Done
        );
        let (status, msg) = run(&item(
            "Existing (TrueType)",
            "existing.ttf",
            Some(b"x"),
            None,
        ));
        assert_eq!(status, ItemStatus::Skipped, "{msg}");
        let (status, msg) = run(&item("Big (TrueType)", "Big.ttf", None, None));
        assert_eq!(status, ItemStatus::Manual);
        assert!(msg.contains("Big.ttf"), "{msg}");

        assert_eq!(
            env.value(true, "New (TrueType)").as_deref(),
            Some("New.ttf")
        );
        assert_eq!(
            env.value(true, "Taken (TrueType)").as_deref(),
            Some("Taken_2.ttf")
        );
        assert_eq!(
            env.value(true, "Same (OpenType)").as_deref(),
            Some("Same.otf")
        );
        assert_eq!(
            fs::read(env.machine_dir.0.join("Taken.ttf")).unwrap(),
            b"other font",
            "ghi đè file có sẵn"
        );
        assert_eq!(
            fs::read(env.machine_dir.0.join("Taken_2.ttf")).unwrap(),
            b"mine"
        );

        // Journal ghi trước khi sửa: lúc record, chưa có file/value mới.
        assert_eq!(journal.entries.len(), 3);
        assert_eq!(journal.entries[0].1, before);
        let undo: FontUndo = match &journal.entries[2].0.action {
            JournalAction::Setting { undo, .. } => serde_json::from_value(undo.clone()).unwrap(),
            _ => unreachable!(),
        };
        assert!(undo.machine && undo.created_file.is_none(), "{undo:?}");
        assert!(journal.entries.iter().all(|(e, _)| e.user.is_none()));

        for _ in 0..2 {
            for (e, _) in journal.entries.iter().rev() {
                a.undo(e).unwrap();
            }
            // Trả đúng trạng thái: file có sẵn (kể cả Same.otf dùng lại) còn nguyên.
            assert_eq!(env.state(), before);
        }
    }

    #[test]
    fn installs_user_fonts_and_undoes_into_target_hive() {
        let env = Env::new("font-user");
        let a = env.applier();
        let before = env.state();
        let mut journal = RecJournal::new(|| env.state());
        let r = a.apply(
            &item(
                "Inter (TrueType)",
                "Inter.ttc",
                Some(b"inter"),
                Some(SOURCE),
            ),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let path = env.user_dir.0.join("Inter.ttc");
        assert_eq!(
            env.value(false, "Inter (TrueType)"),
            Some(path.display().to_string()),
            "font user đăng ký bằng đường dẫn đầy đủ"
        );
        assert_eq!(env.value(true, "Inter (TrueType)"), None);
        let (entry, at_record) = &journal.entries[0];
        assert_eq!(at_record, &before);
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        for _ in 0..2 {
            a.undo(entry).unwrap();
            assert_eq!(env.state(), before);
        }
        // Thiếu SID đích: từ chối, không đoán HKCU.
        let mut orphan = entry.clone();
        orphan.user = None;
        assert!(a.undo(&orphan).is_err());
    }

    #[test]
    fn undo_keeps_value_reregistered_by_someone_else() {
        let env = Env::new("font-rereg");
        let a = env.applier();
        let mut journal = RecJournal::new(String::new);
        a.apply(
            &item("New (TrueType)", "New.ttf", Some(b"new"), None),
            None,
            &ctx(),
            &mut journal,
        );
        let k = env.tk.key("machine").create_subkey("Fonts").unwrap().0;
        write_raw(&k, "New (TrueType)", &RawValue::sz("other.ttf")).unwrap();
        a.undo(&journal.entries[0].0).unwrap();
        assert_eq!(
            env.value(true, "New (TrueType)").as_deref(),
            Some("other.ttf")
        );
        assert!(!env.machine_dir.0.join("New.ttf").exists());
    }

    #[test]
    fn rejects_bad_payload_without_journal() {
        let env = Env::new("font-bad");
        let a = env.applier();
        let before = env.state();
        let mut journal = RecJournal::new(|| env.state());
        for it in [
            item("X (TrueType)", r"..\..\evil.ttf", Some(b"x"), None),
            item("X (TrueType)", "evil.exe", Some(b"x"), None),
            item("X (TrueType)", "C:evil.ttf", Some(b"x"), None),
            item("bad\nname", "ok.ttf", Some(b"x"), None),
        ] {
            let r = a.apply(&it, None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        }
        let mut it = item("X (TrueType)", "ok.ttf", None, None);
        let ItemKind::Setting(s) = &mut it.kind else {
            unreachable!()
        };
        s.payload = serde_json::json!({ "file_name": "test-secret", "data": "test-secret!!" });
        let r = a.apply(&it, None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap().contains("test-secret"));
        assert!(journal.entries.is_empty());
        assert_eq!(env.state(), before);
        let p = FontPayload {
            file_name: "a.ttf".into(),
            stream: None,
            data: Some(Blob(b"test-secret".to_vec())),
        };
        assert!(!format!("{p:?}").contains("test-secret"));
    }

    #[test]
    fn journal_failure_changes_nothing() {
        let env = Env::new("font-jfail");
        let before = env.state();
        let mut journal = RecJournal::new(String::new);
        journal.fail = true;
        let r = env.applier().apply(
            &item("New (TrueType)", "New.ttf", Some(b"new"), None),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(env.state(), before);
    }

    #[test]
    fn validates_file_names() {
        for ok in ["a.ttf", "Roboto-Bold.OTF", "x y.ttc", "old.fon"] {
            assert!(valid_file_name(ok), "{ok}");
        }
        for bad in [
            "", "a.exe", r"a\b.ttf", "a/b.ttf", "..ttf", "a.ttf.", "c:a.ttf", "noext",
        ] {
            assert!(!valid_file_name(bad), "{bad}");
        }
    }

    thread_local! {
        static DELETE_LATER: std::cell::RefCell<Vec<PathBuf>> = const {
            std::cell::RefCell::new(Vec::new())
        };
    }

    /// Thay `MoveFileExW(DELAY_UNTIL_REBOOT)` trong test: chỉ ghi lại (không đụng HKLM thật).
    fn record_delete_later(path: &Path) -> io::Result<()> {
        DELETE_LATER.with(|d| d.borrow_mut().push(path.to_path_buf()));
        Ok(())
    }

    fn undo_of_entry(e: &JournalEntry) -> FontUndo {
        match &e.action {
            JournalAction::Setting { undo, .. } => serde_json::from_value(undo.clone()).unwrap(),
            _ => unreachable!(),
        }
    }

    /// Điểm 6: tên thiết bị DOS và dữ liệu rỗng → Failed, không ghi journal.
    #[test]
    fn rejects_device_names_and_empty_data() {
        for dev in [
            "CON.ttf", "nul.otf", "Aux.ttc", "PRN.fon", "com1.ttf", "LPT9.otf", "con .ttf",
        ] {
            assert!(!valid_file_name(dev), "{dev}");
        }
        for ok in [
            "COM10.ttf",
            "com.ttf",
            "CONSOLAS.ttf",
            "lpt0.ttf",
            "nullable.otf",
        ] {
            assert!(valid_file_name(ok), "{ok}");
        }
        let env = Env::new("font-dev");
        let a = env.applier();
        let mut journal = RecJournal::new(String::new);
        for it in [
            item("X (TrueType)", "NUL.ttf", Some(b"x"), None),
            item("X (TrueType)", "ok.ttf", Some(b""), None),
        ] {
            let r = a.apply(&it, None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        }
        assert!(journal.entries.is_empty());
        assert!(!env.fonts_key_exists(true));
    }

    /// Điểm 3 + 5: bỏ qua/làm tay/quá trần không tạo khóa Fonts, không ghi journal, không ghi file.
    #[test]
    fn manual_and_oversized_create_nothing() {
        let env = Env::new("font-manual");
        let mut a = env.applier();
        a.max_bytes = 4;
        let mut journal = RecJournal::new(String::new);
        for it in [
            item("Big (TrueType)", "Big.ttf", None, None),
            item("Big2 (TrueType)", "Big2.ttf", Some(b"12345"), None),
            item("Big3 (TrueType)", "Big3.ttf", Some(b"12345"), Some(SOURCE)),
        ] {
            let r = a.apply(&it, None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        }
        assert!(journal.entries.is_empty());
        assert!(!env.fonts_key_exists(true) && !env.fonts_key_exists(false));
        assert!(env.files(true).is_empty() && env.files(false).is_empty());
        // Vừa trần thì cài.
        let r = a.apply(
            &item("Ok (TrueType)", "Ok.ttf", Some(b"1234"), None),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    }

    /// Điểm 2: undo lưu độ dài + BLAKE3; file trên đĩa khác nội dung (người khác tạo trùng tên
    /// giữa lúc chọn tên và lúc ghi, hoặc ghi đè sau) thì không xóa.
    #[test]
    fn undo_deletes_only_file_with_matching_hash() {
        let env = Env::new("font-hash");
        let a = env.applier();
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(
            &item("New (TrueType)", "New.ttf", Some(b"new font"), None),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let entry = journal.entries[0].0.clone();
        let created = undo_of_entry(&entry).created_file.unwrap();
        assert_eq!(created.size, 8);
        assert_eq!(
            created.blake3,
            blake3::hash(b"new font").to_hex().to_string()
        );

        // Cùng độ dài, khác nội dung: giữ.
        let path = env.machine_dir.0.join("New.ttf");
        fs::write(&path, b"NEW FONT").unwrap();
        a.undo(&entry).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"NEW FONT");
        assert_eq!(env.value(true, "New (TrueType)"), None, "value vẫn gỡ");

        // Tên bị chiếm giữa choose_dest và create_new: apply lỗi sau khi đã ghi journal; undo
        // không xóa file của người khác.
        let mut undo = undo_of_entry(&entry);
        undo.registered_path = env.machine_dir.0.join("Other.ttf").display().to_string();
        let other = env.machine_dir.0.join("Other.ttf");
        fs::write(&other, b"someone else").unwrap();
        undo.created_file = Some(CreatedFile {
            path: other.display().to_string(),
            size: 8,
            blake3: blake3::hash(b"new font").to_hex().to_string(),
        });
        let mut e2 = entry.clone();
        e2.action = JournalAction::Setting {
            kind: SettingKind::Font,
            name: "Other (TrueType)".into(),
            undo: serde_json::to_value(&undo).unwrap(),
        };
        a.undo(&e2).unwrap();
        assert_eq!(fs::read(&other).unwrap(), b"someone else");
    }

    /// Điểm 1: file đang được dùng (khóa không chia sẻ) → hẹn xóa khi khởi động lại, undo thành
    /// công và lặp lại được.
    #[test]
    fn undo_schedules_delete_of_file_in_use() {
        use std::os::windows::fs::OpenOptionsExt;
        let env = Env::new("font-inuse");
        let a = env.applier();
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(
            &item("Busy (TrueType)", "Busy.ttf", Some(b"busy"), Some(SOURCE)),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let path = env.user_dir.0.join("Busy.ttf");
        // Mở không chia sẻ xóa (như font đang nạp trong phiên user khác).
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(1) // FILE_SHARE_READ
            .open(&path)
            .unwrap();
        DELETE_LATER.with(|d| d.borrow_mut().clear());
        for _ in 0..2 {
            a.undo(&journal.entries[0].0).unwrap();
        }
        assert_eq!(env.value(false, "Busy (TrueType)"), None);
        assert!(path.exists(), "đang mở thì chưa xóa được");
        assert_eq!(
            DELETE_LATER.with(|d| d.borrow().clone()),
            [path.clone(), path.clone()]
        );
        drop(lock);
        a.undo(&journal.entries[0].0).unwrap();
        assert!(!path.exists());
    }

    thread_local! {
        static UNLOADED: std::cell::RefCell<Vec<PathBuf>> = const {
            std::cell::RefCell::new(Vec::new())
        };
    }

    fn record_unload(path: &Path) {
        UNLOADED.with(|d| d.borrow_mut().push(path.to_path_buf()));
    }

    /// Điểm 4: chỉ gỡ nạp khi value còn trỏ vào file và file do mình tạo; không gỡ file dùng lại
    /// hay file mà value đã trỏ đi chỗ khác.
    #[test]
    fn unloads_only_own_registered_file() {
        let env = Env::new("font-unload");
        let a = env.applier();
        fs::write(env.machine_dir.0.join("Reuse.ttf"), b"reuse").unwrap();
        let mut journal = RecJournal::new(String::new);
        for it in [
            item("Mine (TrueType)", "Mine.ttf", Some(b"mine"), None),
            item("Reuse (TrueType)", "Reuse.ttf", Some(b"reuse"), None),
            item("Moved (TrueType)", "Moved.ttf", Some(b"moved"), None),
        ] {
            let r = a.apply(&it, None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        }
        let k = env.tk.key("machine").create_subkey("Fonts").unwrap().0;
        write_raw(&k, "Moved (TrueType)", &RawValue::sz("elsewhere.ttf")).unwrap();
        UNLOADED.with(|d| d.borrow_mut().clear());
        for _ in 0..2 {
            for (e, _) in journal.entries.iter().rev() {
                a.undo(e).unwrap();
            }
        }
        assert_eq!(
            UNLOADED.with(|d| d.borrow().clone()),
            [env.machine_dir.0.join("Mine.ttf")],
            "chỉ gỡ nạp một lần, đúng file mình tạo"
        );

        let reg = Path::new(r"C:\F\New.ttf");
        assert!(points_to(&RawValue::sz("new.TTF"), reg));
        assert!(points_to(&RawValue::sz(r"c:\f\new.ttf"), reg));
        assert!(!points_to(&RawValue::sz("other.ttf"), reg));
        assert!(!points_to(&RawValue::dword(1), reg));
    }

    // ---- ADR 0010: luồng dữ liệu ----

    use super::super::stream::BUF;
    use super::super::stream::testing::MemData;

    /// Áp từ luồng: trong agent (font máy, qua file tạm của journal, đọc luồng một lần) và trong
    /// phiên user (font user, băm một lượt rồi đọc lại khi chép). Journal ghi trước khi sửa máy;
    /// undo trả đúng trạng thái.
    #[test]
    fn applies_from_stream_in_agent_and_user_session() {
        let env = Env::new("font-stream");
        let a = env.applier();
        let before = env.state();
        let mut journal = RecJournal::new(|| env.state());
        for (owner, file, bytes) in [
            (None, "Agent.ttf", &b"agent font"[..]),
            (Some(SOURCE), "User.otf", &b"user font!!"[..]),
        ] {
            let it = item_v2("F (TrueType)", file, "file", Some(("file", 1)), owner);
            let mut data = MemData::with("file", bytes);
            let r = a.apply(&it, Some(&mut data), &ctx_v(2), &mut journal);
            assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
            let machine = owner.is_none();
            let dir = if machine {
                &env.machine_dir.0
            } else {
                &env.user_dir.0
            };
            assert_eq!(fs::read(dir.join(file)).unwrap(), bytes);
            assert_eq!(data.opened["file"], if machine { 1 } else { 2 });
            let created = undo_of_entry(&journal.entries.last().unwrap().0)
                .created_file
                .unwrap();
            assert_eq!(
                created.size,
                bytes.len() as u64,
                "đếm byte thực, không tin size"
            );
            assert_eq!(created.blake3, blake3::hash(bytes).to_hex().to_string());
        }
        assert_eq!(
            env.value(true, "F (TrueType)").as_deref(),
            Some("Agent.ttf")
        );
        assert_eq!(
            env.value(false, "F (TrueType)"),
            Some(env.user_dir.0.join("User.otf").display().to_string())
        );
        assert_eq!(journal.entries.len(), 2);
        assert_eq!(journal.entries[0].1, before, "journal ghi trước khi chép");
        assert_eq!(journal.entries[1].0.user, Some(Sid(TARGET.into())));
        for _ in 0..2 {
            for (e, _) in journal.entries.iter().rev() {
                a.undo(e).unwrap();
            }
            assert_eq!(env.state(), before);
        }
    }

    /// Base64 cũ chỉ đọc khi manifest bản 1; bản 2 và 0 (không rõ) → Failed, không journal.
    #[test]
    fn inline_base64_only_for_manifest_v1() {
        let env = Env::new("font-v1");
        let a = env.applier();
        let before = env.state();
        let mut journal = RecJournal::new(String::new);
        for v in [0, 2] {
            let r = a.apply(
                &item("Old (TrueType)", "Old.ttf", Some(b"old"), None),
                None,
                &ctx_v(v),
                &mut journal,
            );
            assert_eq!(r.status, ItemStatus::Failed, "bản {v}: {:?}", r.message);
            assert!(r.message.unwrap().contains("không đúng định dạng"));
        }
        assert!(journal.entries.is_empty());
        assert_eq!(env.state(), before);
        let r = a.apply(
            &item("Old (TrueType)", "Old.ttf", Some(b"old"), None),
            None,
            &ctx_v(1),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(fs::read(env.machine_dir.0.join("Old.ttf")).unwrap(), b"old");
    }

    /// Payload nhắc luồng không có trong `streams` → Manual; luồng vượt trần (đếm byte thực,
    /// `size` khai nhỏ hơn thật) → Manual. Không journal, không file, không khóa.
    #[test]
    fn missing_or_oversized_stream_is_manual() {
        let env = Env::new("font-stream-manual");
        let mut a = env.applier();
        a.max_bytes = 8;
        let mut journal = RecJournal::new(String::new);
        let cases = [
            // Luồng không khai (quá trần lúc thu / lõi bỏ luồng).
            item_v2("A (TrueType)", "A.ttf", "file", None, None),
            item_v2(
                "B (TrueType)",
                "B.ttf",
                "file",
                Some(("other", 3)),
                Some(SOURCE),
            ),
            // Khai 1 byte, thật 9 byte > trần 8.
            item_v2("C (TrueType)", "C.ttf", "file", Some(("file", 1)), None),
            item_v2(
                "D (TrueType)",
                "D.ttf",
                "file",
                Some(("file", 1)),
                Some(SOURCE),
            ),
        ];
        for it in &cases {
            let mut data = MemData::with("file", b"123456789");
            let r = a.apply(it, Some(&mut data), &ctx_v(2), &mut journal);
            assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        }
        assert!(journal.entries.is_empty());
        assert!(!env.fonts_key_exists(true) && !env.fonts_key_exists(false));
        assert!(env.files(true).is_empty() && env.files(false).is_empty());
        // Luồng khai báo mà gói không có dữ liệu: Failed, không âm thầm Manual.
        let r = a.apply(&cases[2], None, &ctx_v(2), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert!(journal.entries.is_empty());
    }

    /// File ứng viên cùng tên lớn hơn nhiều: so độ dài từ metadata, không đọc nội dung. Chứng
    /// minh bằng khóa độc quyền (không chia sẻ đọc): đọc sẽ lỗi, `file_matches` vẫn trả "khác".
    #[test]
    fn larger_candidate_is_not_read() {
        use std::os::windows::fs::OpenOptionsExt;
        let env = Env::new("font-bigcand");
        let a = env.applier();
        let big = env.machine_dir.0.join("Big.ttf");
        fs::write(&big, vec![1u8; 64 * BUF]).unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&big)
            .unwrap();
        assert!(fs::read(&big).is_err(), "khóa độc quyền phải chặn đọc");
        let want = Digest {
            len: 3,
            blake3: blake3::hash(b"big").to_hex().to_string(),
        };
        assert_eq!(stream::file_matches(&big, &want).unwrap(), Some(false));
        assert_eq!(
            choose_dest(&env.machine_dir.0, "Big.ttf", &want).unwrap(),
            (env.machine_dir.0.join("Big_2.ttf"), true)
        );
        let mut journal = RecJournal::new(String::new);
        let mut data = MemData::with("file", b"big");
        let r = a.apply(
            &item_v2("Big (TrueType)", "Big.ttf", "file", Some(("file", 3)), None),
            Some(&mut data),
            &ctx_v(2),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(
            env.value(true, "Big (TrueType)").as_deref(),
            Some("Big_2.ttf")
        );
        drop(lock);
        assert_eq!(fs::metadata(&big).unwrap().len(), 64 * BUF as u64);
    }

    /// Mất điện giữa bước 1 (stage) và 3 (record): journal lỗi sau khi đã đưa luồng ra file tạm →
    /// máy không đổi (file tạm nằm trong thư mục journal).
    #[test]
    fn failure_between_stage_and_record_changes_nothing() {
        let env = Env::new("font-stage-fail");
        let a = env.applier();
        let before = env.state();
        for owner in [None, Some(SOURCE)] {
            let mut journal = RecJournal::new(String::new);
            journal.fail = true;
            let mut data = MemData::with("file", b"font");
            let r = a.apply(
                &item_v2("F (TrueType)", "F.ttf", "file", Some(("file", 4)), owner),
                Some(&mut data),
                &ctx_v(2),
                &mut journal,
            );
            assert_eq!(r.status, ItemStatus::Failed);
            assert_eq!(data.opened["file"], 1, "đã stage trước record");
            assert_eq!(env.state(), before);
        }
    }

    /// Luồng đọc lần đầu ra `first`, các lần sau ra `then` (đổi giữa lúc băm và lúc chép).
    struct ChangingData {
        first: &'static [u8],
        then: &'static [u8],
        opened: u32,
    }

    impl ItemData for ChangingData {
        fn stream(&mut self, _: Option<&str>) -> Result<Box<dyn io::Read + '_>, ModelError> {
            self.opened += 1;
            Ok(Box::new(if self.opened == 1 {
                self.first
            } else {
                self.then
            }))
        }
    }

    /// Mất điện/lỗi giữa bước 3 (record) và 4 (chép): `write_to` lỗi → xóa file vừa tạo, Failed;
    /// undo thấy đích không có hoặc khác băm → không xóa gì của người khác.
    #[test]
    fn failure_between_record_and_copy_undoes_safely() {
        let env = Env::new("font-copy-fail");
        let a = env.applier();
        let before = env.state();
        let mut journal = RecJournal::new(String::new);
        let mut data = ChangingData {
            first: b"original",
            then: b"changed!",
            opened: 0,
        };
        let r = a.apply(
            &item_v2(
                "F (TrueType)",
                "F.ttf",
                "file",
                Some(("file", 8)),
                Some(SOURCE),
            ),
            Some(&mut data),
            &ctx_v(2),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert_eq!(journal.entries.len(), 1, "journal đã ghi trước khi chép");
        assert_eq!(env.state(), before, "file dở đã xóa, chưa đăng ký");
        let entry = &journal.entries[0].0;
        a.undo(entry).unwrap();
        assert_eq!(env.state(), before);
        // Người khác tạo file trùng tên sau đó: undo không xóa.
        let dest = env.user_dir.0.join("F.ttf");
        fs::write(&dest, b"changed!").unwrap();
        a.undo(entry).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"changed!");
    }

    /// `space`: font máy → ổ Windows, font user cần user đích; số byte = tổng `streams[].size`.
    #[test]
    fn space_estimates_drive_and_size() {
        let mut it = item_v2("F (TrueType)", "F.ttf", "file", Some(("file", 100)), None);
        let ItemKind::Setting(s) = &mut it.kind else {
            unreachable!()
        };
        let mut extra = s.streams[0].clone();
        extra.name = "extra".into();
        extra.size = 23;
        s.streams.push(extra);
        assert_eq!(
            space(&it, None).unwrap(),
            vec![(windows_drive().unwrap(), 123)]
        );
        let user = item_v2(
            "F (TrueType)",
            "F.ttf",
            "file",
            Some(("file", 5)),
            Some(SOURCE),
        );
        assert!(space(&user, None).is_err(), "thiếu user đích");
        // User đích chưa có hồ sơ → ổ chứa hồ sơ mới (chỉ đọc máy thật).
        let (drive, size) = space(&user, Some(&Sid(TARGET.into()))).unwrap()[0];
        assert!(drive.is_ascii_uppercase());
        assert_eq!(size, 5);
    }
}
