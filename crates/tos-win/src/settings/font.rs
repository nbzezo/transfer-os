//! Font cài thêm (P2-8): của cả máy (`%WINDIR%\Fonts` + `HKLM\…\Fonts`, admin) và của từng user
//! (`%LOCALAPPDATA%\Microsoft\Windows\Fonts` + `HKCU\…\Fonts`, kiểu "Install" mặc định từ
//! Windows 10 1809).
//!
//! - Thu: mỗi value đăng ký font một mục; font của máy chỉ lấy file **không** do TrustedInstaller
//!   sở hữu (font đi kèm Windows có sẵn trên máy mới). Nội dung file đi trong payload (base64,
//!   tối đa `MAX_FONT_BYTES`); quá lớn hoặc không đọc được → `data: null`, máy mới cài tay.
//! - Áp: đã có value cùng tên → bỏ qua, **không bao giờ ghi đè font có sẵn**. Chép file (trùng tên
//!   khác nội dung → tên mới `<tên>_2.<đuôi>`; trùng nội dung → dùng lại), đăng ký value, nạp font
//!   cho phiên (`AddFontResourceW` + `WM_FONTCHANGE`).
//! - Hoàn tác: gỡ nạp, xóa value nếu vẫn trỏ tới file đã đăng ký, xóa file nếu do mình tạo. Chỉ
//!   xóa đúng cái đã thêm. Font của user: value trong hive của SID đích (`JournalEntry::user`).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::Graphics::Gdi::{AddFontResourceW, RemoveFontResourceW};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_FONTCHANGE,
};
use windows::core::HSTRING;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::{RegKey, RegValue};

use super::common::{
    Blob, RawValue, UserRegistry, collected, decode, delete_value, encode, read_raw, setting_of,
    target_user, to_result, undo_of, write_raw,
};
use crate::Ctx;
use crate::profile::{UserHive, known_folders};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::Font`.
pub const NAME: &str = "font";

/// Đăng ký font của máy (dưới HKLM): data = tên file trong `%WINDIR%\Fonts` hoặc đường dẫn đầy đủ.
const MACHINE_FONTS_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts";
/// Đăng ký font của user (dưới HKCU): data = đường dẫn đầy đủ.
const USER_FONTS_KEY: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Fonts";
/// Chủ sở hữu file font đi kèm Windows.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Trần kích thước một file font trong payload.
pub const MAX_FONT_BYTES: u64 = 64 << 20;
const EXTENSIONS: &[&str] = &["ttf", "otf", "ttc", "otc", "fon", "fnt"];

/// Payload của `SettingItem` loại `Font`; `SettingItem::name` = tên value đăng ký
/// (ví dụ `"Roboto Bold (TrueType)"`). Font của máy: `owner = None`; của user: `owner = SID nguồn`.
///
/// ```json
/// { "file_name": "Roboto-Bold.ttf", "data": "<base64 nội dung file>" }
/// ```
/// - `data`: `null` = file quá `MAX_FONT_BYTES` hoặc không đọc được → applier trả `Manual`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FontPayload {
    pub file_name: String,
    pub data: Option<Blob>,
}

/// `undo` trong `JournalAction::Setting { kind: Font, name: <tên value>, .. }`:
///
/// ```json
/// { "machine": true, "registry_name": "Roboto Bold (TrueType)",
///   "created_file": "C:\\Windows\\Fonts\\Roboto-Bold.ttf",
///   "registered_path": "C:\\Windows\\Fonts\\Roboto-Bold.ttf" }
/// ```
/// - `machine`: `true` = HKLM, `false` = hive của `JournalEntry::user`.
/// - `created_file`: file do lần áp này tạo (`null` = dùng lại file có sẵn cùng nội dung, không xóa).
/// - `registered_path`: file đã đăng ký và nạp (để gỡ nạp, và chỉ xóa value còn trỏ vào nó).
///
/// Value cùng tên luôn chưa có trước khi áp (có thì đã bỏ qua), nên hoàn tác = xóa value.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FontUndo {
    pub machine: bool,
    pub registry_name: String,
    pub created_file: Option<String>,
    pub registered_path: String,
}

fn allowed_extension(file_name: &str) -> bool {
    Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| EXTENSIONS.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

/// Tên file đơn giản (không thư mục, không `..`), đuôi font hợp lệ.
fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 255
        && !name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(char::is_control)
        && name.trim_end_matches(['.', ' ']) == name
        && !name.starts_with('.')
        && allowed_extension(name)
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
            for (name, payload) in fonts_from(values, &fonts_dir, &is_system_font, MAX_FONT_BYTES) {
                out.push(collected(None, SettingKind::Font, name, &payload)?);
            }
        } else {
            for user in users {
                for (name, payload) in user_fonts(user)? {
                    out.push(collected(
                        Some(user.sid.clone()),
                        SettingKind::Font,
                        name,
                        &payload,
                    )?);
                }
            }
        }
        Ok(out)
    }
}

fn user_fonts(user: &UserProfile) -> crate::Result<Vec<(String, FontPayload)>> {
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
    Ok(fonts_from(values, &dir, &|_| false, MAX_FONT_BYTES))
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
fn fonts_from(
    values: Vec<(String, RegValue<'_>)>,
    base_dir: &Path,
    is_system: &dyn Fn(&Path) -> bool,
    max_bytes: u64,
) -> Vec<(String, FontPayload)> {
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
        let data = fs::metadata(&path)
            .ok()
            .filter(|m| m.len() <= max_bytes)
            .and_then(|_| fs::read(&path).ok())
            .map(Blob);
        out.push((name, FontPayload { file_name, data }));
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
    notify: bool,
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
            notify: true,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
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
        let key = root
            .create_subkey_with_flags(key_path, KEY_READ | KEY_WRITE)
            .map(|(k, _)| k)
            .ctx("mở danh sách font")?;
        if read_raw(&key, name).ctx("đọc danh sách font")?.is_some() {
            return Ok((
                ItemStatus::Skipped,
                format!("máy mới đã có font \"{name}\", giữ nguyên"),
            ));
        }
        let Some(data) = &p.data else {
            return Ok((
                ItemStatus::Manual,
                format!(
                    "Font \"{name}\" quá lớn hoặc không đọc được trên máy cũ: hãy chép file {} \
                     sang máy mới rồi bấm chuột phải, chọn Install.",
                    p.file_name
                ),
            ));
        };
        let (dest, create) = choose_dest(&dir, &p.file_name, &data.0)?;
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
            created_file: create.then(|| dest.display().to_string()),
            registered_path: dest.display().to_string(),
        };
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: target_user(item, ctx),
            action: JournalAction::Setting {
                kind: SettingKind::Font,
                name: name.clone(),
                undo: encode(&undo)?,
            },
        })?;
        if create {
            write_new(&dest, &data.0).ctx(format!("chép font {}", dest.display()))?;
        }
        write_raw(&key, name, &RawValue::sz(&registered)).ctx("đăng ký font")?;
        if self.notify {
            load_font(&dest);
        }
        Ok((ItemStatus::Done, format!("đã cài font \"{name}\"")))
    }
}

/// File đích trong `dir`: `(đường dẫn, cần tạo)`. Tên trống → tạo; trùng nội dung → dùng lại;
/// trùng tên khác nội dung → thử `<tên>_2.<đuôi>`, `_3`…
fn choose_dest(dir: &Path, file_name: &str, data: &[u8]) -> Result<(PathBuf, bool), ModelError> {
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
        match fs::read(&path) {
            Ok(existing) if existing == data => return Ok((path, false)),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((path, true)),
            // Đang bị khóa/không đọc được: coi như khác, thử tên khác.
            Err(_) => continue,
        }
    }
    Err(ModelError::Other(format!(
        "không tìm được tên file trống cho font {file_name}"
    )))
}

/// Tạo file mới (không ghi đè), ghi xong flush xuống đĩa.
fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut f = fs::File::create_new(path)?;
    f.write_all(data)?;
    f.sync_all()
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
        _data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        to_result(item, self.apply_inner(item, ctx, journal))
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (name, undo) = undo_of(entry, SettingKind::Font)?;
        let undo: FontUndo = decode(undo, &format!("hoàn tác font \"{name}\""))?;
        let registered = PathBuf::from(&undo.registered_path);
        if self.notify {
            unload_font(&registered);
        }
        let hive;
        let (root, key_path) = if undo.machine {
            (&self.machine.root, &self.machine.key)
        } else {
            hive = self.user.for_undo(entry)?;
            (&hive, &self.user_key)
        };
        match root.open_subkey_with_flags(key_path, KEY_READ | KEY_WRITE) {
            Ok(key) => {
                let current = read_raw(&key, &undo.registry_name).ctx("đọc danh sách font")?;
                // Chỉ xóa value còn trỏ tới file mình đăng ký (không xóa font người khác cài sau).
                if current.is_some_and(|c| points_to(&c, &registered)) {
                    delete_value(&key, &undo.registry_name).ctx("gỡ đăng ký font")?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                let r: io::Result<()> = Err(e);
                r.ctx("mở danh sách font")?;
            }
        }
        if let Some(file) = &undo.created_file {
            match fs::remove_file(file) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                r => r.ctx(format!("xóa font {file}"))?,
            }
        }
        Ok(())
    }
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
        let got = fonts_from(values, &fonts, &is_system, 16);
        assert_eq!(
            got,
            vec![
                (
                    "Roboto Bold (TrueType)".to_string(),
                    FontPayload {
                        file_name: "Roboto-Bold.ttf".into(),
                        data: Some(Blob(b"roboto".to_vec())),
                    }
                ),
                (
                    "Huge (OpenType)".to_string(),
                    FontPayload {
                        file_name: "huge.otf".into(),
                        data: None,
                    }
                ),
                (
                    "Inter (TrueType)".to_string(),
                    FontPayload {
                        file_name: "Inter.ttc".into(),
                        data: Some(Blob(b"inter".to_vec())),
                    }
                ),
            ]
        );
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
                    session: self.tk.key("session"),
                    hives: UserHives::Fake(
                        [(
                            Sid(TARGET.into()),
                            FakeHive::Loaded(format!(r"{}\session", self.tk.0)),
                        )]
                        .into(),
                    ),
                },
                user_key: "Fonts".into(),
                user_dir: Some(self.user_dir.0.clone()),
                notify: false,
            }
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
                    data: data.map(|d| Blob(d.to_vec())),
                })
                .unwrap(),
            }),
        }
    }

    fn ctx() -> ApplyContext {
        ApplyContext {
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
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
}
