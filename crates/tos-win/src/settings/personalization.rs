//! Hình nền, màu nhấn, chế độ tối/sáng, trong suốt (P2-5). Mục của user.
//!
//! - Thu: mỗi user một `SettingItem { kind: Personalization, name: "Hình nền, màu và chế độ tối" }`
//!   (`owner = SID nguồn`, `RunContext::User`), đọc hive của user (chỉ đọc) theo danh sách value
//!   cho phép [`ALLOWED`]; file hình nền đi kèm payload (base64, tối đa [`MAX_WALLPAPER`]).
//! - Không chuyển: value `WallPaper` (đường dẫn máy cũ, applier tự đặt lại theo file đã chép) và
//!   `Themes\CurrentTheme` (đường dẫn file `.theme` của máy cũ; các value cấu thành theme đã đi riêng).
//! - Áp: trong phiên user đích, ghi HKCU + chép file hình nền vào
//!   `%APPDATA%\Microsoft\Windows\Themes\TransferOS`, rồi báo Explorer đọc lại.
//! - Hoàn tác: ghi lại value cũ vào hive của SID đích (`JournalEntry::user`, nạp nếu user chưa
//!   đăng nhập) và xóa file hình nền đã tạo. Không gọi `SystemParametersInfo` khi hoàn tác (có thể
//!   đang chạy ở phiên khác): hình nền cũ hiện lại sau khi user đăng nhập lại.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};
use windows::Win32::UI::WindowsAndMessaging::{
    SPI_SETDESKWALLPAPER, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SystemParametersInfoW,
};
use winreg::RegValue;

use super::common::{
    Blob, RawValue, RegEntry, UserRegistry, broadcast_setting_change, changed, collected, decode,
    encode, setting_of, snapshot, target_user, to_result, undo_of, write_entries,
};
use crate::profile::{UserHive, known_folders};
use crate::{Ctx, WinError};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::Personalization`.
pub const NAME: &str = "personalization";

/// `SettingItem::name` của mục (một mục mỗi user).
pub const ITEM_NAME: &str = "Hình nền, màu và chế độ tối";

/// Trần kích thước file hình nền đi kèm gói; lớn hơn thì `data = null`, applier báo làm tay.
pub const MAX_WALLPAPER: u64 = 32 * 1024 * 1024;

const PERSONALIZE: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
const DWM: &str = r"Software\Microsoft\Windows\DWM";
const ACCENT: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent";
const DESKTOP: &str = r"Control Panel\Desktop";
const COLORS: &str = r"Control Panel\Colors";
const WALLPAPER_VALUE: &str = "WallPaper";

const REG_SZ: u32 = 1;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

/// (khóa con dưới HKCU, tên value, kiểu `REG_*`) được chuyển. Applier bỏ mọi value ngoài danh sách.
pub const ALLOWED: &[(&str, &str, u32)] = &[
    (PERSONALIZE, "AppsUseLightTheme", REG_DWORD),
    (PERSONALIZE, "SystemUsesLightTheme", REG_DWORD),
    (PERSONALIZE, "EnableTransparency", REG_DWORD),
    (PERSONALIZE, "ColorPrevalence", REG_DWORD),
    (DWM, "AccentColor", REG_DWORD),
    (DWM, "ColorizationColor", REG_DWORD),
    (DWM, "ColorizationAfterglow", REG_DWORD),
    (DWM, "ColorPrevalence", REG_DWORD),
    (DWM, "EnableWindowColorization", REG_DWORD),
    (ACCENT, "AccentColorMenu", REG_DWORD),
    (ACCENT, "StartColorMenu", REG_DWORD),
    (ACCENT, "AccentPalette", REG_BINARY),
    (DESKTOP, "WallpaperStyle", REG_SZ),
    (DESKTOP, "TileWallpaper", REG_SZ),
    (COLORS, "Background", REG_SZ),
];

fn is_allowed(key: &str, name: &str, vtype: u32) -> bool {
    ALLOWED
        .iter()
        .any(|&(k, n, t)| k.eq_ignore_ascii_case(key) && n.eq_ignore_ascii_case(name) && t == vtype)
}

/// `SettingItem.payload` của `SettingKind::Personalization`:
///
/// ```json
/// {
///   "values": [
///     { "key": "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
///       "name": "AppsUseLightTheme", "value": { "type": 4, "data": "AAAAAA==" } }
///   ],
///   "wallpaper": { "file_name": "beach.jpg", "data": "<base64>" }
/// }
/// ```
/// - `values`: value trong [`ALLOWED`], dữ liệu thô (`value` luôn có).
/// - `wallpaper`: `null` = không có hình nền (nền màu trơn). `data = null` = file lớn hơn
///   [`MAX_WALLPAPER`], không đi kèm gói (applier báo làm tay).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PersonalizationPayload {
    pub values: Vec<RegEntry>,
    pub wallpaper: Option<WallpaperFile>,
}

/// File hình nền; `Debug` của `Blob` chỉ in độ dài.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WallpaperFile {
    /// Tên file không kèm thư mục (`beach.jpg`).
    pub file_name: String,
    pub data: Option<Blob>,
}

/// `JournalAction::Setting.undo`:
///
/// ```json
/// { "values": [{ "key": "Control Panel\\Desktop", "name": "WallPaper", "value": null }],
///   "created_file": "C:\\Users\\an\\AppData\\Roaming\\Microsoft\\Windows\\Themes\\TransferOS\\beach.jpg" }
/// ```
/// - `values`: giá trị trước khi ghi của mọi value bị ghi (kể cả `WallPaper`); `value = null` =
///   chưa có, hoàn tác = xóa.
/// - `created_file`: file hình nền do applier tạo (hoàn tác = xóa); `null` = không tạo file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PersonalizationUndo {
    pub values: Vec<RegEntry>,
    pub created_file: Option<String>,
}

/// Tên file đơn giản: không rỗng, không thư mục, không `..`, không ký tự cấm của Windows.
pub(crate) fn is_simple_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name != "."
        && name != ".."
        && !name.ends_with(['.', ' '])
        && !name
            .chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
}

// ---- collector ----

/// `values_of(khóa con)`: value (tên, dữ liệu thô) của khóa; khóa không có → rỗng.
type ValuesOf<'a> = dyn Fn(&str) -> io::Result<Vec<(String, RawValue)>> + 'a;

fn to_raw(v: &RegValue) -> RawValue {
    RawValue {
        vtype: v.vtype.clone() as u32,
        data: Blob(v.bytes.to_vec()),
    }
}

/// Value cho phép dưới các khóa trong [`ALLOWED`], theo thứ tự danh sách.
fn gather(values_of: &ValuesOf) -> io::Result<Vec<RegEntry>> {
    let mut keys: Vec<&str> = Vec::new();
    for &(k, _, _) in ALLOWED {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let mut out = Vec::new();
    for key in keys {
        let values = values_of(key)?;
        for &(k, name, vtype) in ALLOWED.iter().filter(|(k, _, _)| *k == key) {
            if let Some((_, v)) = values
                .iter()
                .find(|(n, v)| n.eq_ignore_ascii_case(name) && v.vtype == vtype)
            {
                out.push(RegEntry {
                    key: k.into(),
                    name: name.into(),
                    value: Some(v.clone()),
                });
            }
        }
    }
    Ok(out)
}

/// Thay `%USERPROFILE%`, `%SystemRoot%`, `%windir%`, `%SystemDrive%` (không phân biệt hoa thường).
fn expand_vars(s: &str, profile_dir: &str) -> String {
    let var = |n: &str, d: &str| std::env::var(n).unwrap_or_else(|_| d.to_string());
    let vars = [
        ("%userprofile%", profile_dir.to_string()),
        ("%systemroot%", var("SystemRoot", r"C:\Windows")),
        ("%windir%", var("SystemRoot", r"C:\Windows")),
        ("%systemdrive%", var("SystemDrive", "C:")),
    ];
    let mut out = s.to_string();
    for (pat, value) in vars {
        while let Some(i) = out.to_ascii_lowercase().find(pat) {
            out.replace_range(i..i + pat.len(), &value);
        }
    }
    out
}

/// File hình nền của user: `WallPaper` nếu đọc được, không thì bản Windows lưu sẵn
/// (`<AppData>\Microsoft\Windows\Themes\TranscodedWallpaper`). `WallPaper` rỗng = nền màu trơn.
fn wallpaper_of(
    wallpaper_value: Option<&str>,
    profile_dir: &str,
    appdata: &Path,
) -> Option<WallpaperFile> {
    let raw = wallpaper_value?.trim();
    if raw.is_empty() {
        return None;
    }
    let original = PathBuf::from(expand_vars(raw, profile_dir));
    let transcoded = appdata.join(r"Microsoft\Windows\Themes\TranscodedWallpaper");
    let (path, file_name) = match original.file_name().and_then(|n| n.to_str()) {
        Some(name) if original.is_file() && is_simple_file_name(name) => {
            (original.clone(), name.to_string())
        }
        _ if transcoded.is_file() => (transcoded, "TranscodedWallpaper.jpg".to_string()),
        _ => return None,
    };
    let size = fs::metadata(&path).ok()?.len();
    let data = if size > MAX_WALLPAPER {
        None
    } else {
        Some(Blob(fs::read(&path).ok()?))
    };
    Some(WallpaperFile { file_name, data })
}

/// Payload của một user; `None` = không có gì để chuyển.
fn collect_user(
    hive: &UserHive,
    user: &UserProfile,
) -> crate::Result<Option<PersonalizationPayload>> {
    let values = gather(&|key| {
        Ok(hive
            .values(key)?
            .iter()
            .map(|(n, v)| (n.clone(), to_raw(v)))
            .collect())
    })
    .ctx(format!("đọc cài đặt cá nhân hóa của {}", user.account))?;
    let appdata = known_folders(Some(hive), user)
        .into_iter()
        .find(|f| f.name == "AppData")
        .map(|f| PathBuf::from(f.path))
        .unwrap_or_else(|| Path::new(&user.profile_dir).join(r"AppData\Roaming"));
    let wallpaper = wallpaper_of(
        hive.get_string(DESKTOP, WALLPAPER_VALUE).as_deref(),
        &user.profile_dir,
        &appdata,
    );
    if values.is_empty() && wallpaper.is_none() {
        return Ok(None);
    }
    Ok(Some(PersonalizationPayload { values, wallpaper }))
}

/// Thu cài đặt cá nhân hóa của từng user (chỉ đọc). Đọc hive user khác cần admin.
pub struct PersonalizationCollector;

impl Collector for PersonalizationCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::User
    }

    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        let mut out = Vec::new();
        for user in users {
            let hive = UserHive::open(user)?;
            if let Some(payload) = collect_user(&hive, user)? {
                out.push(collected(
                    Some(user.sid.clone()),
                    SettingKind::Personalization,
                    ITEM_NAME,
                    &payload,
                )?);
            }
        }
        Ok(out)
    }
}

// ---- applier ----

/// Chỗ đặt file hình nền: tên gốc, trùng tên khác nội dung → `tên (2).đuôi`...; trùng nội dung →
/// dùng lại. Trả `(đường dẫn, cần tạo)`.
fn wallpaper_target(dir: &Path, file_name: &str, data: &[u8]) -> io::Result<(PathBuf, bool)> {
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (file_name, String::new()),
    };
    for n in 1..=100 {
        let name = if n == 1 {
            file_name.to_string()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let path = dir.join(name);
        match fs::read(&path) {
            Ok(existing) if existing == data => return Ok((path, false)),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((path, true)),
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "quá nhiều file hình nền trùng tên",
    ))
}

fn create_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut f = fs::File::create_new(path)?;
    f.write_all(data)?;
    f.sync_all()
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Đặt hình nền cho phiên đang chạy (Explorer vẽ lại ngay). Lỗi bỏ qua: registry đã ghi.
fn set_desktop_wallpaper(path: &Path) {
    let wide = windows::core::HSTRING::from(path.as_os_str());
    // SAFETY: HSTRING is NUL-terminated and alive for the call; SPI_SETDESKWALLPAPER only reads
    // the string.
    let _ = unsafe {
        SystemParametersInfoW(
            SPI_SETDESKWALLPAPER,
            0,
            Some(wide.as_ptr() as *mut _),
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        )
    };
}

/// Áp hình nền, màu, chế độ tối. Chạy trong phiên user đích.
pub struct PersonalizationApplier {
    reg: UserRegistry,
    /// Thư mục chứa file hình nền chép sang; `None` = phiên không có `%APPDATA%`.
    wallpaper_dir: Option<PathBuf>,
    notify: bool,
}

impl Default for PersonalizationApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl PersonalizationApplier {
    pub fn new() -> Self {
        Self {
            reg: UserRegistry::machine(),
            wallpaper_dir: std::env::var_os("APPDATA")
                .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Themes\TransferOS")),
            notify: true,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Personalization)?;
        if item.owner.is_none() {
            return Err(ModelError::Other(
                "cài đặt cá nhân hóa phải thuộc một user".into(),
            ));
        }
        let payload: PersonalizationPayload = decode(&s.payload, "hình nền và màu trong gói")?;
        let wanted: Vec<RegEntry> = payload
            .values
            .into_iter()
            .filter(|e| {
                e.value
                    .as_ref()
                    .is_some_and(|v| is_allowed(&e.key, &e.name, v.vtype))
            })
            .collect();
        let root = &self.reg.session;
        let current = snapshot(root, &wanted).ctx("đọc cài đặt cá nhân hóa hiện tại")?;
        let mut writes = changed(&wanted, &current);

        // Hình nền: (đường dẫn, cần tạo, dữ liệu) nếu phải đổi.
        let mut manual = None;
        let mut new_wallpaper: Option<(PathBuf, bool, &[u8])> = None;
        if let Some(w) = &payload.wallpaper {
            if !is_simple_file_name(&w.file_name) {
                return Err(ModelError::Other(
                    "tên file hình nền trong gói không hợp lệ".into(),
                ));
            }
            match &w.data {
                None => {
                    manual = Some(format!(
                        "Hình nền trên máy cũ ({}) lớn hơn {} MiB nên không đi kèm gói: hãy chép \
                         file đó sang và đặt làm hình nền bằng tay.",
                        w.file_name,
                        MAX_WALLPAPER / (1024 * 1024)
                    ));
                }
                Some(data) => {
                    let current_path = snapshot(
                        root,
                        &[RegEntry {
                            key: DESKTOP.into(),
                            name: WALLPAPER_VALUE.into(),
                            value: None,
                        }],
                    )
                    .ctx("đọc hình nền hiện tại")?
                    .remove(0)
                    .value
                    .and_then(|v| v.as_string());
                    let same = current_path
                        .filter(|p| !p.is_empty())
                        .and_then(|p| fs::read(p).ok())
                        .is_some_and(|b| b == data.0);
                    if !same {
                        let dir = self.wallpaper_dir.as_deref().ok_or_else(|| {
                            WinError::Invalid("phiên này không có thư mục APPDATA".into())
                        })?;
                        let (path, create) = wallpaper_target(dir, &w.file_name, &data.0)
                            .ctx("chọn chỗ lưu hình nền")?;
                        writes.push(RegEntry {
                            key: DESKTOP.into(),
                            name: WALLPAPER_VALUE.into(),
                            value: Some(RawValue::sz(&path.to_string_lossy())),
                        });
                        new_wallpaper = Some((path, create, &data.0));
                    }
                }
            }
        }

        if writes.is_empty() {
            return Ok(match manual {
                Some(m) => (ItemStatus::Manual, m),
                None => (
                    ItemStatus::Skipped,
                    "máy mới đã có cùng hình nền, màu và chế độ tối".into(),
                ),
            });
        }
        let previous = snapshot(root, &writes).ctx("đọc cài đặt cá nhân hóa hiện tại")?;
        let undo = PersonalizationUndo {
            values: previous,
            created_file: new_wallpaper
                .as_ref()
                .filter(|(_, create, _)| *create)
                .map(|(p, _, _)| p.to_string_lossy().into_owned()),
        };
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: target_user(item, ctx),
            action: JournalAction::Setting {
                kind: SettingKind::Personalization,
                name: s.name.clone(),
                undo: encode(&undo)?,
            },
        })?;
        if let Some((path, true, data)) = &new_wallpaper {
            create_file(path, data).ctx("chép file hình nền")?;
        }
        write_entries(root, &writes).ctx("ghi cài đặt cá nhân hóa")?;
        if self.notify {
            if let Some((path, _, _)) = &new_wallpaper {
                set_desktop_wallpaper(path);
            }
            broadcast_setting_change("ImmersiveColorSet");
        }
        Ok(match manual {
            Some(m) => (
                ItemStatus::Manual,
                format!("Đã áp màu và chế độ tối từ máy cũ. {m}"),
            ),
            None => (
                ItemStatus::Done,
                "đã áp hình nền, màu và chế độ tối từ máy cũ".into(),
            ),
        })
    }
}

impl Applier for PersonalizationApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Personalization)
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
        let (_, undo) = undo_of(entry, SettingKind::Personalization)?;
        let undo: PersonalizationUndo = decode(undo, "hoàn tác hình nền và màu")?;
        if undo.values.iter().any(|e| {
            !(e.key.eq_ignore_ascii_case(DESKTOP) && e.name.eq_ignore_ascii_case(WALLPAPER_VALUE))
                && !ALLOWED.iter().any(|&(k, n, _)| {
                    k.eq_ignore_ascii_case(&e.key) && n.eq_ignore_ascii_case(&e.name)
                })
        }) {
            return Err(ModelError::Other(
                "bản ghi hoàn tác hình nền chứa value không thuộc cài đặt cá nhân hóa".into(),
            ));
        }
        {
            let root = self.reg.for_undo(entry)?;
            write_entries(&root, &undo.values).ctx("hoàn tác cài đặt cá nhân hóa")?;
        }
        if let Some(path) = &undo.created_file {
            remove_file_if_exists(Path::new(path)).ctx("xóa file hình nền đã chép")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::{RecJournal, TestKey};
    use crate::settings::common::{read_raw, write_raw};
    use crate::settings::hive::{FakeHive, UserHives};
    use tos_model::{ItemId, SettingItem, Sid};
    use winreg::RegKey;

    const SOURCE: &str = "S-1-5-21-1-1001";
    const TARGET: &str = "S-1-5-21-2-1002";

    fn user(dir: &Path) -> UserProfile {
        UserProfile {
            sid: Sid(SOURCE.into()),
            account: r"PC\an".into(),
            profile_dir: dir.display().to_string(),
            is_domain: false,
        }
    }

    fn entry(key: &str, name: &str, value: RawValue) -> RegEntry {
        RegEntry {
            key: key.into(),
            name: name.into(),
            value: Some(value),
        }
    }

    /// Hive giả có value cho phép, value lạ và WallPaper trỏ vào file trong hồ sơ.
    #[test]
    fn collects_allowed_values_and_wallpaper_from_hive_copy() {
        let dir = TempDir::new("tos-test-pers").unwrap();
        let pics = dir.0.join("Pictures");
        fs::create_dir_all(&pics).unwrap();
        fs::write(pics.join("beach.jpg"), b"fake-jpeg").unwrap();
        let hive_path = dir.0.join("NTUSER.DAT");
        {
            let hive = RegKey::load_app_key(&hive_path, false).unwrap();
            let (p, _) = hive.create_subkey(PERSONALIZE).unwrap();
            write_raw(&p, "AppsUseLightTheme", &RawValue::dword(0)).unwrap();
            write_raw(&p, "SomethingElse", &RawValue::dword(5)).unwrap();
            // Sai kiểu: bỏ.
            write_raw(&p, "EnableTransparency", &RawValue::sz("1")).unwrap();
            let (a, _) = hive.create_subkey(ACCENT).unwrap();
            let palette = RawValue {
                vtype: REG_BINARY,
                data: Blob(vec![1, 2, 3, 4]),
            };
            write_raw(&a, "AccentPalette", &palette).unwrap();
            let (d, _) = hive.create_subkey(DESKTOP).unwrap();
            write_raw(&d, "WallpaperStyle", &RawValue::sz("10")).unwrap();
            write_raw(
                &d,
                WALLPAPER_VALUE,
                &RawValue::sz(r"%USERPROFILE%\Pictures\beach.jpg"),
            )
            .unwrap();
        }
        let hive = UserHive::load_copy(&hive_path).unwrap();
        let payload = collect_user(&hive, &user(&dir.0)).unwrap().unwrap();
        assert_eq!(
            payload,
            PersonalizationPayload {
                values: vec![
                    entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0)),
                    entry(
                        ACCENT,
                        "AccentPalette",
                        RawValue {
                            vtype: REG_BINARY,
                            data: Blob(vec![1, 2, 3, 4])
                        }
                    ),
                    entry(DESKTOP, "WallpaperStyle", RawValue::sz("10")),
                ],
                wallpaper: Some(WallpaperFile {
                    file_name: "beach.jpg".into(),
                    data: Some(Blob(b"fake-jpeg".to_vec())),
                }),
            }
        );
        let json = encode(&payload).unwrap();
        assert_eq!(json["wallpaper"]["data"], "ZmFrZS1qcGVn");
        assert_eq!(json["values"][0]["value"]["type"], 4);
    }

    #[test]
    fn wallpaper_falls_back_to_transcoded_copy() {
        let dir = TempDir::new("tos-test-pers-tw").unwrap();
        let appdata = dir.0.join(r"AppData\Roaming");
        let themes = appdata.join(r"Microsoft\Windows\Themes");
        fs::create_dir_all(&themes).unwrap();
        fs::write(themes.join("TranscodedWallpaper"), b"cached").unwrap();
        let profile = dir.0.display().to_string();
        let w = wallpaper_of(Some(r"\\srv\gone\x.jpg"), &profile, &appdata).unwrap();
        assert_eq!(w.file_name, "TranscodedWallpaper.jpg");
        assert_eq!(w.data, Some(Blob(b"cached".to_vec())));
        // Nền màu trơn: không có file.
        assert_eq!(wallpaper_of(Some(""), &profile, &appdata), None);
        assert_eq!(wallpaper_of(None, &profile, &appdata), None);
        assert!(is_simple_file_name("a b.jpg"));
        for bad in ["", "..", r"a\b.jpg", "a/b", "c:x", "x.", "a\u{1}"] {
            assert!(!is_simple_file_name(bad), "{bad:?}");
        }
    }

    struct Fixture {
        tk: TestKey,
        dir: TempDir,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            Self {
                tk: TestKey::new(tag),
                dir: TempDir::new("tos-test-pers-dir").unwrap(),
            }
        }

        /// "HKCU phiên" = `<tạm>\session`; hive đã nạp của TARGET cũng ở đó.
        fn applier(&self) -> PersonalizationApplier {
            PersonalizationApplier {
                reg: UserRegistry {
                    session: self.tk.key("session"),
                    hives: UserHives::Fake(
                        [(
                            Sid(TARGET.into()),
                            FakeHive::Loaded(format!(r"{}\session", self.tk.0)),
                        )]
                        .into(),
                    ),
                },
                wallpaper_dir: Some(self.dir.0.join("wall")),
                notify: false,
            }
        }

        fn session(&self) -> RegKey {
            self.tk.key("session")
        }
    }

    fn item(payload: serde_json::Value) -> Item {
        Item {
            id: ItemId(3),
            group: "Cài đặt".into(),
            context: RunContext::User,
            owner: Some(Sid(SOURCE.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Personalization,
                name: ITEM_NAME.into(),
                payload,
            }),
        }
    }

    fn ctx() -> ApplyContext {
        ApplyContext {
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
            ..Default::default()
        }
    }

    /// Trạng thái dễ so (chuỗi/DWORD) của các value test.
    fn dump(root: &RegKey) -> String {
        let keys = [
            (PERSONALIZE, "AppsUseLightTheme"),
            (DWM, "AccentColor"),
            (DESKTOP, "WallpaperStyle"),
            (DESKTOP, WALLPAPER_VALUE),
        ];
        keys.iter()
            .map(|(k, n)| {
                let v = root
                    .open_subkey(k)
                    .ok()
                    .and_then(|key| read_raw(&key, n).unwrap());
                let s = v.map(|v| {
                    v.as_string()
                        .or_else(|| v.as_dword().map(|d| d.to_string()))
                        .unwrap()
                });
                format!("{n}={s:?}")
            })
            .collect::<Vec<_>>()
            .join(";")
    }

    #[test]
    fn apply_then_undo_restores_values_and_removes_wallpaper() {
        let fx = Fixture::new("pers-apply");
        let applier = fx.applier();
        let root = fx.session();
        // Trước: chế độ sáng, có hình nền cũ; AccentColor chưa có.
        let (p, _) = root.create_subkey(PERSONALIZE).unwrap();
        write_raw(&p, "AppsUseLightTheme", &RawValue::dword(1)).unwrap();
        let (d, _) = root.create_subkey(DESKTOP).unwrap();
        write_raw(&d, WALLPAPER_VALUE, &RawValue::sz(r"C:\old.jpg")).unwrap();
        write_raw(&d, "WallpaperStyle", &RawValue::sz("10")).unwrap();
        // File khác nội dung đã có cùng tên: phải đặt tên mới.
        fs::create_dir_all(fx.dir.0.join("wall")).unwrap();
        fs::write(fx.dir.0.join(r"wall\beach.jpg"), b"other").unwrap();
        let before = dump(&root);

        let payload = encode(&PersonalizationPayload {
            values: vec![
                entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0)),
                entry(DWM, "AccentColor", RawValue::dword(0xff00_7acc)),
                entry(DESKTOP, "WallpaperStyle", RawValue::sz("10")),
                // Không thuộc danh sách cho phép: bỏ.
                entry(DESKTOP, "ScreenSaveActive", RawValue::sz("1")),
                entry(DESKTOP, WALLPAPER_VALUE, RawValue::sz(r"C:\evil.jpg")),
            ],
            wallpaper: Some(WallpaperFile {
                file_name: "beach.jpg".into(),
                data: Some(Blob(b"fake-jpeg".to_vec())),
            }),
        })
        .unwrap();
        let snap_root = fx.session();
        let mut journal = RecJournal::new(|| dump(&snap_root));
        let r = applier.apply(&item(payload.clone()), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let new_file = fx.dir.0.join(r"wall\beach (2).jpg");
        assert_eq!(fs::read(&new_file).unwrap(), b"fake-jpeg");
        assert_eq!(
            dump(&root),
            format!(
                "AppsUseLightTheme=Some(\"0\");AccentColor=Some(\"{}\");WallpaperStyle=Some(\"10\");\
                 WallPaper=Some({:?})",
                0xff00_7accu32,
                new_file.to_string_lossy()
            )
        );
        assert!(
            root.open_subkey(DESKTOP)
                .unwrap()
                .get_raw_value("ScreenSaveActive")
                .is_err()
        );
        // Journal ghi trước khi sửa, đúng owner/user đích.
        assert_eq!(journal.entries.len(), 1);
        let (e, at_record) = &journal.entries[0];
        assert_eq!(at_record, &before);
        assert_eq!(e.owner, NAME);
        assert_eq!(e.user, Some(Sid(TARGET.into())));
        assert!(!format!("{e:?}").contains("fake-jpeg"));

        // Áp lần nữa: đã giống → Skipped, không ghi journal.
        let mut j2 = RecJournal::new(String::new);
        let r = applier.apply(&item(payload), None, &ctx(), &mut j2);
        assert_eq!(r.status, ItemStatus::Skipped, "{:?}", r.message);
        assert!(j2.entries.is_empty());

        for _ in 0..2 {
            applier.undo(e).unwrap();
            assert_eq!(dump(&root), before);
            assert!(!new_file.exists());
            assert_eq!(
                fs::read(fx.dir.0.join(r"wall\beach.jpg")).unwrap(),
                b"other"
            );
        }
    }

    #[test]
    fn oversized_wallpaper_is_manual_but_values_apply() {
        let fx = Fixture::new("pers-big");
        let payload = encode(&PersonalizationPayload {
            values: vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            wallpaper: Some(WallpaperFile {
                file_name: "huge.png".into(),
                data: None,
            }),
        })
        .unwrap();
        let mut journal = RecJournal::new(String::new);
        let r = fx
            .applier()
            .apply(&item(payload.clone()), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual);
        assert!(r.message.unwrap().contains("huge.png"));
        assert_eq!(journal.entries.len(), 1);
        // Lần hai: value đã giống, vẫn còn việc làm tay.
        let mut j2 = RecJournal::new(String::new);
        let r = fx.applier().apply(&item(payload), None, &ctx(), &mut j2);
        assert_eq!(r.status, ItemStatus::Manual);
        assert!(j2.entries.is_empty());
    }

    #[test]
    fn corrupt_payload_and_bad_file_name_fail_without_journal() {
        let fx = Fixture::new("pers-bad");
        let mut journal = RecJournal::new(String::new);
        let bad = serde_json::json!({ "values": "test-secret", "wallpaper": null });
        let r = fx.applier().apply(&item(bad), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap().contains("test-secret"));

        let evil = encode(&PersonalizationPayload {
            values: vec![],
            wallpaper: Some(WallpaperFile {
                file_name: r"..\..\x.jpg".into(),
                data: Some(Blob(b"x".to_vec())),
            }),
        })
        .unwrap();
        let r = fx.applier().apply(&item(evil), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(journal.entries.is_empty());

        // Journal lỗi → không sửa gì.
        let ok = encode(&PersonalizationPayload {
            values: vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            wallpaper: None,
        })
        .unwrap();
        let mut failing = RecJournal::new(String::new);
        failing.fail = true;
        let r = fx.applier().apply(&item(ok), None, &ctx(), &mut failing);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(fx.session().open_subkey(PERSONALIZE).is_err());
    }

    #[test]
    fn debug_hides_wallpaper_and_values() {
        let p = PersonalizationPayload {
            values: vec![entry(COLORS, "Background", RawValue::sz("test-secret"))],
            wallpaper: Some(WallpaperFile {
                file_name: "a.jpg".into(),
                data: Some(Blob(b"test-secret".to_vec())),
            }),
        };
        assert!(!format!("{p:?}").contains("test-secret"));
    }

    #[test]
    fn undo_rejects_foreign_values_and_missing_user() {
        let fx = Fixture::new("pers-undo");
        let mk = |user: Option<Sid>, key: &str, name: &str| JournalEntry {
            owner: NAME.into(),
            user,
            action: JournalAction::Setting {
                kind: SettingKind::Personalization,
                name: ITEM_NAME.into(),
                undo: encode(&PersonalizationUndo {
                    values: vec![RegEntry {
                        key: key.into(),
                        name: name.into(),
                        value: None,
                    }],
                    created_file: None,
                })
                .unwrap(),
            },
        };
        let applier = fx.applier();
        assert!(
            applier
                .undo(&mk(Some(Sid(TARGET.into())), r"Software\Evil", "Run"))
                .is_err()
        );
        assert!(applier.undo(&mk(None, DESKTOP, WALLPAPER_VALUE)).is_err());
        applier
            .undo(&mk(Some(Sid(TARGET.into())), DESKTOP, WALLPAPER_VALUE))
            .unwrap();
    }

    #[test]
    fn names_follow_setting_kind() {
        assert_eq!(
            serde_json::to_value(SettingKind::Personalization).unwrap(),
            serde_json::json!(NAME)
        );
        assert_eq!(PersonalizationCollector.context(), RunContext::User);
    }
}
