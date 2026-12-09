//! Hình nền, màu nhấn, chế độ tối/sáng, trong suốt (P2-5). Mục của user.
//!
//! - Thu: mỗi user một `SettingItem { kind: Personalization, name: "Hình nền, màu và chế độ tối" }`
//!   (`owner = SID nguồn`, `RunContext::User`), đọc hive của user (chỉ đọc) theo danh sách value
//!   cho phép [`ALLOWED`]; file hình nền đi bằng luồng [`WALLPAPER_STREAM`] trong gói (ADR 0010,
//!   tối đa [`MAX_WALLPAPER`]), payload chỉ giữ tên file và tên luồng.
//! - Không chuyển: value `WallPaper` (đường dẫn máy cũ, applier tự đặt lại theo file đã chép) và
//!   `Themes\CurrentTheme` (đường dẫn file `.theme` của máy cũ; các value cấu thành theme đã đi riêng).
//! - Áp: trong phiên user đích, ghi HKCU + chép file hình nền vào
//!   `%APPDATA%\Microsoft\Windows\Themes\TransferOS` (ADR 0010 mục 5: đọc luồng một lượt để
//!   băm trước khi ghi journal, chép sau, kiểm lại băm), rồi báo Explorer đọc lại. Gói bản 1 còn
//!   nội dung base64 trong payload: chỉ đọc khi `manifest_version == 1`.
//! - Hoàn tác: ghi lại value cũ vào hive của SID đích (`JournalEntry::user`, nạp nếu user chưa
//!   đăng nhập) và xóa file hình nền đã tạo. Không gọi `SystemParametersInfo` khi hoàn tác (có thể
//!   đang chạy ở phiên khác): hình nền cũ hiện lại sau khi user đăng nhập lại.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, SettingStream, Sid,
    UserProfile,
};
use windows::Win32::UI::WindowsAndMessaging::{
    SPI_SETDESKWALLPAPER, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SystemParametersInfoW,
};
use winreg::RegValue;

use super::common::{
    Blob, RawValue, RegEntry, UserRegistry, broadcast_setting_change, changed, collected, decode,
    encode, setting_of, snapshot, target_user, to_result, undo_of, write_entries,
};
use super::space::{merge, user_folder, user_folder_drive};
use super::stream::{self, Digest, StageOutcome, Staged};
use crate::profile::{UserHive, known_folders, to_logical};
use crate::{Ctx, WinError};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::Personalization`.
pub const NAME: &str = "personalization";

/// `SettingItem::name` của mục (một mục mỗi user).
pub const ITEM_NAME: &str = "Hình nền, màu và chế độ tối";

/// Trần kích thước file hình nền đi kèm gói; lớn hơn thì không khai luồng (lúc thu) hoặc dừng
/// đọc (lúc áp, đếm byte thực), applier báo làm tay.
pub const MAX_WALLPAPER: u64 = 32 * 1024 * 1024;

/// Tên luồng chứa file hình nền (`SettingStream::name`, `WallpaperFile::stream`).
pub const WALLPAPER_STREAM: &str = "wallpaper";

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
///   "wallpaper": { "file_name": "beach.jpg", "stream": "wallpaper" }
/// }
/// ```
/// - `values`: value trong [`ALLOWED`], dữ liệu thô (`value` luôn có).
/// - `wallpaper`: `null` = không có hình nền (nền màu trơn). Nội dung file đi bằng luồng `stream`
///   khai trong `SettingItem::streams`; luồng không có trong `streams` = dữ liệu không đi kèm (lớn
///   hơn [`MAX_WALLPAPER`], đường dẫn không ánh xạ được, không đọc được): applier báo làm tay.
/// - Gói bản 1 (#38): `{ "file_name": "beach.jpg", "data": "<base64>" }`, `data = null` = quá trần.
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
    /// Tên luồng chứa nội dung (manifest ≥ 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    /// Nội dung base64 của gói bản 1; collector không bao giờ ghi trường này.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
/// - `created_file`: file hình nền do applier tạo; hoàn tác chỉ xóa khi độ dài và băm còn khớp
///   (file đổi hoặc của người khác thì giữ). `null` = không tạo file.
/// - `transcoded`: bản sao `TranscodedWallpaper` (ảnh Windows dùng để vẽ nền, bị
///   `SystemParametersInfo` ghi đè) trước khi áp; hoàn tác chép đè lại. `null` = lúc áp chưa có.
///   Value `TranscodedImageCache*` cũ nằm trong `values`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PersonalizationUndo {
    pub values: Vec<RegEntry>,
    pub created_file: Option<CreatedFile>,
    pub transcoded: Option<TranscodedBackup>,
}

/// File do applier tạo: `{ "path": "...", "len": 9, "blake3": "<64 hex>" }`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CreatedFile {
    pub path: String,
    pub len: u64,
    pub blake3: String,
}

/// `{ "path": "...\\Themes\\TranscodedWallpaper", "backup": "<file sao lưu cạnh journal>" }`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TranscodedBackup {
    pub path: String,
    pub backup: String,
}

const TRANSCODED: &str = "TranscodedWallpaper";
/// Thư mục chứa `TranscodedWallpaper`, dưới `%APPDATA%`.
const THEMES: &str = r"Microsoft\Windows\Themes";
const TRANSCODED_CACHE: &str = "TranscodedImageCache";
/// Trần độ dài dữ liệu một value trong payload; `AccentPalette` (8 màu × 4 byte) riêng.
const MAX_VALUE: usize = 4 * 1024;
const MAX_ACCENT_PALETTE: usize = 64;

fn max_len(name: &str) -> usize {
    if name.eq_ignore_ascii_case("AccentPalette") {
        MAX_ACCENT_PALETTE
    } else {
        MAX_VALUE
    }
}

fn is_transcoded_cache(key: &str, name: &str) -> bool {
    key.eq_ignore_ascii_case(DESKTOP)
        && name
            .get(..TRANSCODED_CACHE.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(TRANSCODED_CACHE))
}

/// Tên thiết bị DOS (`CON`, `NUL`, `COM1`...): phần trước dấu chấm đầu tiên, bỏ khoảng trắng
/// cuối, không phân biệt hoa thường. Mở `NUL.jpg` là mở thiết bị, không phải file.
fn is_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'))
}

/// Tên file đơn giản: không rỗng, không thư mục, không `..`, không ký tự cấm, không tên thiết bị.
pub(crate) fn is_simple_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name != "."
        && name != ".."
        && !name.ends_with(['.', ' '])
        && !name
            .chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
        && !is_device_name(name)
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

/// File hình nền của user: `WallPaper` nếu có, không thì bản Windows lưu sẵn
/// (`<AppData>\Microsoft\Windows\Themes\TranscodedWallpaper`). `WallPaper` rỗng = nền màu trơn.
/// Không đọc nội dung: trả file trong payload và luồng khai báo; luồng `None` (lớn hơn
/// [`MAX_WALLPAPER`], đường dẫn không ánh xạ được về `LogicalPath`) → đích báo làm tay.
fn wallpaper_of(
    wallpaper_value: Option<&str>,
    user: &UserProfile,
    appdata: &Path,
) -> Option<(WallpaperFile, Option<SettingStream>)> {
    let raw = wallpaper_value?.trim();
    if raw.is_empty() {
        return None;
    }
    let original = PathBuf::from(expand_vars(raw, &user.profile_dir));
    let transcoded = appdata.join(THEMES).join(TRANSCODED);
    let (path, file_name) = match original.file_name().and_then(|n| n.to_str()) {
        Some(name) if original.is_file() && is_simple_file_name(name) => {
            (original.clone(), name.to_string())
        }
        _ if transcoded.is_file() => (transcoded, "TranscodedWallpaper.jpg".to_string()),
        _ => return None,
    };
    let size = fs::metadata(&path).ok()?.len();
    let stream = (size <= MAX_WALLPAPER)
        .then(|| path.to_str().and_then(|p| to_logical(p, user)))
        .flatten()
        .map(|source| SettingStream {
            name: WALLPAPER_STREAM.into(),
            size,
            source,
        });
    let file = WallpaperFile {
        file_name,
        stream: Some(WALLPAPER_STREAM.into()),
        data: None,
    };
    Some((file, stream))
}

/// Payload và luồng của một user; `None` = không có gì để chuyển.
fn collect_user(
    hive: &UserHive,
    user: &UserProfile,
) -> crate::Result<Option<(PersonalizationPayload, Vec<SettingStream>)>> {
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
    let (wallpaper, stream) = match wallpaper_of(
        hive.get_string(DESKTOP, WALLPAPER_VALUE).as_deref(),
        user,
        &appdata,
    ) {
        Some((file, stream)) => (Some(file), stream),
        None => (None, None),
    };
    if values.is_empty() && wallpaper.is_none() {
        return Ok(None);
    }
    let payload = PersonalizationPayload { values, wallpaper };
    Ok(Some((payload, stream.into_iter().collect())))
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
            if let Some((payload, streams)) = collect_user(&hive, user)? {
                let mut c = collected(
                    Some(user.sid.clone()),
                    SettingKind::Personalization,
                    ITEM_NAME,
                    &payload,
                )?;
                if let ItemKind::Setting(s) = &mut c.kind {
                    s.streams = streams;
                }
                out.push(c);
            }
        }
        Ok(out)
    }
}

// ---- applier ----

/// Chỗ đặt file hình nền: tên gốc, trùng tên khác nội dung → `tên (2).đuôi`...; trùng nội dung →
/// dùng lại. Trả `(đường dẫn, cần tạo)`. So bằng [`stream::file_matches`]: file ứng viên khác độ
/// dài không bị đọc, cùng độ dài thì băm bằng bộ đệm cố định.
fn wallpaper_target(dir: &Path, file_name: &str, want: &Digest) -> io::Result<(PathBuf, bool)> {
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
        match stream::file_matches(&path, want)? {
            Some(true) => return Ok((path, false)),
            Some(false) => continue,
            None => return Ok((path, true)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "quá nhiều file hình nền trùng tên",
    ))
}

/// Bước 4 của ADR 0010 mục 5: tạo mới `path` (không ghi đè), chép dữ liệu đã stage vào, kiểm lại
/// băm, flush. Lỗi sau khi đã tạo → xóa file vừa tạo (file có sẵn cùng tên thì `create_new` lỗi,
/// không đụng tới).
fn write_new_file(
    path: &Path,
    staged: &Staged<'_>,
    data: Option<&mut dyn ItemData>,
) -> Result<(), ModelError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).ctx("tạo thư mục hình nền")?;
    }
    let mut file = fs::File::create_new(path).ctx("tạo file hình nền")?;
    let written = staged.write_to(data, &mut file).and_then(|()| {
        file.sync_all()
            .ctx("ghi file hình nền")
            .map_err(ModelError::from)
    });
    if written.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    written
}

/// Mượn lại `data` cho một lần gọi (rút ngắn cả thời gian sống của trait object, việc mà
/// `Option::as_deref_mut` không làm được).
fn reborrow<'a>(data: &'a mut Option<&mut dyn ItemData>) -> Option<&'a mut dyn ItemData> {
    match data {
        Some(d) => Some(&mut **d),
        None => None,
    }
}

/// Xóa file applier đã tạo, chỉ khi nội dung còn đúng như lúc tạo (độ dài + băm, không đọc cả
/// file vào RAM). Không còn → thôi; khác → giữ (có thể là file người khác tạo cùng tên giữa lúc
/// chọn tên và lúc ghi).
fn remove_created(f: &CreatedFile) -> io::Result<()> {
    let path = Path::new(&f.path);
    let want = Digest {
        len: f.len,
        blake3: f.blake3.to_ascii_lowercase(),
    };
    if stream::file_matches(path, &want)? != Some(true) {
        return Ok(());
    }
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Chép `from` đè `to` rồi flush xuống đĩa.
fn copy_synced(from: &Path, to: &Path) -> io::Result<()> {
    fs::copy(from, to)?;
    fs::OpenOptions::new().write(true).open(to)?.sync_all()
}

/// Giá trị hiện tại của `TranscodedImageCache*` dưới `Control Panel\Desktop` (luôn gồm
/// `TranscodedImageCache`, `null` nếu chưa có: Windows sẽ tạo khi đổi hình nền).
fn transcoded_cache_values(root: &winreg::RegKey) -> io::Result<Vec<RegEntry>> {
    let mut names = vec![TRANSCODED_CACHE.to_string()];
    match root.open_subkey_with_flags(DESKTOP, winreg::enums::KEY_READ) {
        Ok(k) => {
            for r in k.enum_values() {
                let (n, _) = r?;
                if is_transcoded_cache(DESKTOP, &n)
                    && !names.iter().any(|m| m.eq_ignore_ascii_case(&n))
                {
                    names.push(n);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let probe: Vec<RegEntry> = names
        .into_iter()
        .map(|name| RegEntry {
            key: DESKTOP.into(),
            name,
            value: None,
        })
        .collect();
    snapshot(root, &probe)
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
    /// `%APPDATA%\Microsoft\Windows\Themes` của phiên: chứa `TranscodedWallpaper`; file hình nền
    /// chép sang nằm trong `TransferOS\`. `None` = phiên không có `%APPDATA%`.
    themes_dir: Option<PathBuf>,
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
            themes_dir: std::env::var_os("APPDATA")
                .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Themes")),
            notify: true,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        mut data: Option<&mut dyn ItemData>,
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
                e.value.as_ref().is_some_and(|v| {
                    is_allowed(&e.key, &e.name, v.vtype) && v.is_well_formed(max_len(&e.name))
                })
            })
            .collect();
        let root = &self.reg.session;
        let current = snapshot(root, &wanted).ctx("đọc cài đặt cá nhân hóa hiện tại")?;
        let mut writes = changed(&wanted, &current);

        // Hình nền: (đường dẫn, cần tạo, dữ liệu đã stage) nếu phải đổi.
        let mut manual = None;
        let mut new_wallpaper: Option<(PathBuf, bool, Staged<'_>)> = None;
        if let Some(w) = &payload.wallpaper {
            if !is_simple_file_name(&w.file_name) {
                return Err(ModelError::Other(
                    "tên file hình nền trong gói không hợp lệ".into(),
                ));
            }
            let src = stream::data_source(
                s,
                w.stream.as_deref(),
                w.data.as_ref().map(|b| b.0.as_slice()),
                ctx,
            )?;
            // Bước 1 (ADR 0010 mục 5): đưa dữ liệu ra chỗ an toàn và băm, trước journal.
            let in_agent = item.context == RunContext::Admin;
            let outcome =
                stream::stage(src, reborrow(&mut data), journal, in_agent, MAX_WALLPAPER)?;
            match outcome {
                StageOutcome::Missing => {
                    manual = Some(format!(
                        "Hình nền trên máy cũ ({}) không đi kèm gói (lớn hơn {} MiB hoặc không \
                         đọc được): hãy chép file đó sang và đặt làm hình nền bằng tay.",
                        w.file_name,
                        MAX_WALLPAPER / (1024 * 1024)
                    ));
                }
                StageOutcome::TooLarge => {
                    manual = Some(format!(
                        "Hình nền trên máy cũ ({}) lớn hơn {} MiB nên không đi kèm gói: hãy chép \
                         file đó sang và đặt làm hình nền bằng tay.",
                        w.file_name,
                        MAX_WALLPAPER / (1024 * 1024)
                    ));
                }
                StageOutcome::Ready(staged) => {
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
                        .and_then(|p| stream::file_matches(Path::new(&p), staged.digest()).ok())
                        .flatten()
                        .unwrap_or(false);
                    if !same {
                        let themes = self.themes_dir.as_deref().ok_or_else(|| {
                            WinError::Invalid("phiên này không có thư mục APPDATA".into())
                        })?;
                        let dir = themes.join("TransferOS");
                        let (path, create) = wallpaper_target(&dir, &w.file_name, staged.digest())
                            .ctx("chọn chỗ lưu hình nền")?;
                        writes.push(RegEntry {
                            key: DESKTOP.into(),
                            name: WALLPAPER_VALUE.into(),
                            value: Some(RawValue::sz(&path.to_string_lossy())),
                        });
                        new_wallpaper = Some((path, create, staged));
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
        let mut previous = snapshot(root, &writes).ctx("đọc cài đặt cá nhân hóa hiện tại")?;
        // Đổi hình nền thì Windows ghi đè ảnh đã chuyển mã và value TranscodedImageCache*: giữ bản
        // cũ (sao lưu cạnh journal + flush) trước khi ghi journal để hoàn tác trả lại được.
        let mut transcoded = None;
        if new_wallpaper.is_some() {
            previous.extend(transcoded_cache_values(root).ctx("đọc TranscodedImageCache")?);
            if let Some(themes) = &self.themes_dir {
                let path = themes.join(TRANSCODED);
                if path.is_file() {
                    let backup = journal.reserve_backup()?;
                    copy_synced(&path, &backup).ctx("sao lưu TranscodedWallpaper")?;
                    transcoded = Some(TranscodedBackup {
                        path: path.to_string_lossy().into_owned(),
                        backup: backup.to_string_lossy().into_owned(),
                    });
                }
            }
        }
        let undo = PersonalizationUndo {
            values: previous,
            created_file: new_wallpaper.as_ref().filter(|(_, create, _)| *create).map(
                |(p, _, staged)| CreatedFile {
                    path: p.to_string_lossy().into_owned(),
                    len: staged.digest().len,
                    blake3: staged.digest().blake3.clone(),
                },
            ),
            transcoded,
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
        if let Some((path, true, staged)) = &new_wallpaper {
            write_new_file(path, staged, reborrow(&mut data))?;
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
        data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        to_result(item, self.apply_inner(item, data, ctx, journal))
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Personalization)?;
        let undo: PersonalizationUndo = decode(undo, "hoàn tác hình nền và màu")?;
        let bad_transcoded = undo.transcoded.as_ref().is_some_and(|t| {
            Path::new(&t.path).file_name().and_then(|n| n.to_str()) != Some(TRANSCODED)
        });
        if bad_transcoded
            || undo.values.iter().any(|e| {
                !(e.key.eq_ignore_ascii_case(DESKTOP)
                    && e.name.eq_ignore_ascii_case(WALLPAPER_VALUE))
                    && !is_transcoded_cache(&e.key, &e.name)
                    && !ALLOWED.iter().any(|&(k, n, _)| {
                        k.eq_ignore_ascii_case(&e.key) && n.eq_ignore_ascii_case(&e.name)
                    })
            })
        {
            return Err(ModelError::Other(
                "bản ghi hoàn tác hình nền chứa value không thuộc cài đặt cá nhân hóa".into(),
            ));
        }
        {
            let root = self.reg.for_undo(entry)?;
            write_entries(&root, &undo.values).ctx("hoàn tác cài đặt cá nhân hóa")?;
        }
        if let Some(t) = &undo.transcoded {
            copy_synced(Path::new(&t.backup), Path::new(&t.path))
                .ctx("trả lại TranscodedWallpaper")?;
        }
        if let Some(f) = &undo.created_file {
            remove_created(f).ctx("xóa file hình nền đã chép")?;
        }
        Ok(())
    }
}

/// Chỗ trên máy đích cho mục có luồng (ADR 0010 mục 5), gọi từ `space::setting_space`: trên ổ
/// của thư mục `Themes` (trong `%APPDATA%` của user đích) cần: `size` luồng (file chép sang),
/// cộng kích thước thật của `TranscodedWallpaper` hiện có (bản sao lưu; chưa có → 0), cộng `size`
/// (dự phòng cho ảnh Windows chuyển mã lại). User đích chưa có hồ sơ → ổ chứa hồ sơ mới.
pub(crate) fn space(
    item: &Item,
    target_user: Option<&Sid>,
) -> Result<Vec<(char, u64)>, ModelError> {
    let s = setting_of(item, SettingKind::Personalization)?;
    let sid = target_user
        .ok_or_else(|| ModelError::Other("cài đặt cá nhân hóa phải thuộc một user".into()))?;
    let size = s
        .streams
        .iter()
        .fold(0u64, |n, st| n.saturating_add(st.size));
    let drive = user_folder_drive(sid, "AppData")?;
    let transcoded = match user_folder(sid, "AppData")? {
        Some(appdata) => {
            let path = Path::new(&appdata).join(THEMES).join(TRANSCODED);
            match fs::metadata(&path) {
                Ok(md) if md.is_file() => md.len(),
                Ok(_) => 0,
                Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
                Err(e) => return Err(e).ctx("đo TranscodedWallpaper của user đích")?,
            }
        }
        None => 0,
    };
    Ok(merge([(drive, size), (drive, transcoded), (drive, size)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::{RecJournal, TestKey};
    use crate::settings::common::{read_raw, write_raw};
    use crate::settings::hive::{FakeHive, UserHives};
    use crate::settings::stream::testing::MemData;
    use std::io::Read;
    use tos_model::{ItemId, LogicalPath, MAX_SETTING_PAYLOAD, PathRoot, SettingItem};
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
        let (payload, streams) = collect_user(&hive, &user(&dir.0)).unwrap().unwrap();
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
                    stream: Some(WALLPAPER_STREAM.into()),
                    data: None,
                }),
            }
        );
        // Nội dung đi bằng luồng, đọc từ bản chụp lúc đóng gói; payload không có `data`.
        assert_eq!(
            streams,
            vec![SettingStream {
                name: WALLPAPER_STREAM.into(),
                size: 9,
                source: LogicalPath::new(
                    PathRoot::Profile(Sid(SOURCE.into())),
                    r"Pictures\beach.jpg"
                )
                .unwrap(),
            }]
        );
        let json = encode(&payload).unwrap();
        assert_eq!(
            json["wallpaper"],
            serde_json::json!({ "file_name": "beach.jpg", "stream": "wallpaper" })
        );
        assert_eq!(json["values"][0]["value"]["type"], 4);
        assert!(serde_json::to_vec(&json).unwrap().len() < MAX_SETTING_PAYLOAD);
    }

    /// Lớn hơn trần hoặc đường dẫn không ánh xạ được về `LogicalPath`: không khai luồng, payload
    /// vẫn nhắc tên luồng (đích báo làm tay); không bao giờ có `data`.
    #[test]
    fn wallpaper_without_stream_when_too_large_or_unmappable() {
        let dir = TempDir::new("tos-test-pers-nostream").unwrap();
        let appdata = dir.0.join(r"AppData\Roaming");
        let u = user(&dir.0);
        let big = dir.0.join("big.png");
        fs::File::create(&big)
            .unwrap()
            .set_len(MAX_WALLPAPER + 1)
            .unwrap();
        let (w, stream) = wallpaper_of(big.to_str(), &u, &appdata).unwrap();
        assert_eq!(stream, None);
        assert_eq!(w.stream.as_deref(), Some(WALLPAPER_STREAM));
        assert_eq!(w.data, None);
        // `\\?\` không ánh xạ được (không phải ổ có chữ, không nằm trong hồ sơ theo chuỗi).
        fs::write(dir.0.join("a.jpg"), b"x").unwrap();
        let verbatim = format!(r"\\?\{}\a.jpg", dir.0.display());
        let (w, stream) = wallpaper_of(Some(&verbatim), &u, &appdata).unwrap();
        assert_eq!(stream, None);
        assert_eq!(w.file_name, "a.jpg");
        assert_eq!(w.stream.as_deref(), Some(WALLPAPER_STREAM));
        assert!(encode(&w).unwrap().get("data").is_none());
    }

    #[test]
    fn wallpaper_falls_back_to_transcoded_copy() {
        let dir = TempDir::new("tos-test-pers-tw").unwrap();
        let appdata = dir.0.join(r"AppData\Roaming");
        let themes = appdata.join(r"Microsoft\Windows\Themes");
        fs::create_dir_all(&themes).unwrap();
        fs::write(themes.join("TranscodedWallpaper"), b"cached").unwrap();
        let u = user(&dir.0);
        let (w, stream) = wallpaper_of(Some(r"\\srv\gone\x.jpg"), &u, &appdata).unwrap();
        assert_eq!(w.file_name, "TranscodedWallpaper.jpg");
        assert_eq!(w.data, None);
        let stream = stream.unwrap();
        assert_eq!((stream.name.as_str(), stream.size), (WALLPAPER_STREAM, 6));
        assert_eq!(
            stream.source,
            LogicalPath::new(
                PathRoot::Profile(Sid(SOURCE.into())),
                r"AppData\Roaming\Microsoft\Windows\Themes\TranscodedWallpaper"
            )
            .unwrap()
        );
        // Nền màu trơn: không có file.
        assert_eq!(wallpaper_of(Some(""), &u, &appdata), None);
        assert_eq!(wallpaper_of(None, &u, &appdata), None);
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
                themes_dir: Some(self.dir.0.clone()),
                notify: false,
            }
        }

        fn session(&self) -> RegKey {
            self.tk.key("session")
        }
    }

    fn item(payload: serde_json::Value) -> Item {
        item_with(payload, vec![])
    }

    fn item_with(payload: serde_json::Value, streams: Vec<SettingStream>) -> Item {
        Item {
            id: ItemId(3),
            group: "Cài đặt".into(),
            context: RunContext::User,
            owner: Some(Sid(SOURCE.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Personalization,
                name: ITEM_NAME.into(),
                payload,
                streams,
            }),
        }
    }

    /// Gói bản 1 (payload base64 #38): các test cũ.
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
        fs::create_dir_all(fx.dir.0.join("TransferOS")).unwrap();
        fs::write(fx.dir.0.join(r"TransferOS\beach.jpg"), b"other").unwrap();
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
                stream: None,
                data: Some(Blob(b"fake-jpeg".to_vec())),
            }),
        })
        .unwrap();
        let snap_root = fx.session();
        let mut journal = RecJournal::new(|| dump(&snap_root));
        let r = applier.apply(&item(payload.clone()), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let new_file = fx.dir.0.join(r"TransferOS\beach (2).jpg");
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
                fs::read(fx.dir.0.join(r"TransferOS\beach.jpg")).unwrap(),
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
                stream: None,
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
                stream: None,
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
                stream: None,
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
                    transcoded: None,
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

    fn wallpaper_payload(values: Vec<RegEntry>, data: &[u8]) -> serde_json::Value {
        encode(&PersonalizationPayload {
            values,
            wallpaper: Some(WallpaperFile {
                file_name: "beach.jpg".into(),
                stream: None,
                data: Some(Blob(data.to_vec())),
            }),
        })
        .unwrap()
    }

    /// Đổi hình nền thì Windows ghi đè `TranscodedWallpaper` và `TranscodedImageCache`: hoàn tác
    /// trả lại bản cũ từ file sao lưu cạnh journal.
    #[test]
    fn undo_restores_transcoded_wallpaper_and_cache_value() {
        let fx = Fixture::new("pers-transcoded");
        let applier = fx.applier();
        let root = fx.session();
        let transcoded = fx.dir.0.join(TRANSCODED);
        fs::write(&transcoded, b"old-transcoded").unwrap();
        let (d, _) = root.create_subkey(DESKTOP).unwrap();
        let cache = RawValue {
            vtype: REG_BINARY,
            data: Blob(vec![9; 16]),
        };
        write_raw(&d, TRANSCODED_CACHE, &cache).unwrap();
        write_raw(&d, "TranscodedImageCache_001", &cache).unwrap();

        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &item(wallpaper_payload(vec![], b"new-jpeg")),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let (e, _) = journal.entries[0].clone();
        let undo: PersonalizationUndo = decode(e.action_undo(), "x").unwrap();
        let t = undo.transcoded.as_ref().unwrap();
        assert_eq!(fs::read(&t.backup).unwrap(), b"old-transcoded");

        // Giả lập SystemParametersInfo: ghi đè ảnh chuyển mã và value cache.
        fs::write(&transcoded, b"new-transcoded").unwrap();
        write_raw(&d, TRANSCODED_CACHE, &RawValue::dword(1)).unwrap();
        write_raw(&d, "TranscodedImageCache_001", &RawValue::dword(2)).unwrap();

        for _ in 0..2 {
            applier.undo(&e).unwrap();
            assert_eq!(fs::read(&transcoded).unwrap(), b"old-transcoded");
            assert_eq!(read_raw(&d, TRANSCODED_CACHE).unwrap(), Some(cache.clone()));
            assert_eq!(
                read_raw(&d, "TranscodedImageCache_001").unwrap(),
                Some(cache.clone())
            );
        }
    }

    /// File hình nền bị thay giữa lúc áp và lúc hoàn tác (hoặc là file người khác tạo cùng tên):
    /// hoàn tác không xóa.
    #[test]
    fn undo_keeps_created_file_whose_content_changed() {
        let fx = Fixture::new("pers-toctou");
        let applier = fx.applier();
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &item(wallpaper_payload(vec![], b"new-jpeg")),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let (e, _) = journal.entries[0].clone();
        let file = fx.dir.0.join(r"TransferOS\beach.jpg");
        let undo: PersonalizationUndo = decode(e.action_undo(), "x").unwrap();
        let created = undo.created_file.unwrap();
        assert_eq!(created.len, 8);
        assert_eq!(
            created.blake3,
            blake3::hash(b"new-jpeg").to_hex().to_string()
        );
        fs::write(&file, b"someone-else").unwrap();
        applier.undo(&e).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"someone-else");
        // Cùng độ dài, khác nội dung: vẫn giữ.
        fs::write(&file, b"NEW-JPEG").unwrap();
        applier.undo(&e).unwrap();
        assert!(file.exists());
    }

    #[test]
    fn oversized_wallpaper_data_in_payload_is_manual() {
        let fx = Fixture::new("pers-bigdata");
        let big = vec![0u8; MAX_WALLPAPER as usize + 1];
        let payload = wallpaper_payload(
            vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            &big,
        );
        let mut journal = RecJournal::new(String::new);
        let r = fx
            .applier()
            .apply(&item(payload), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(
            !fx.dir.0.join("TransferOS").exists(),
            "không được chép file quá trần"
        );
        assert_eq!(journal.entries.len(), 1, "value vẫn được áp");
    }

    #[test]
    fn rejects_device_file_names() {
        for bad in [
            "CON",
            "nul.jpg",
            "Aux.tar.gz",
            "com1.png",
            "LPT9",
            "prn .jpg",
            "CoM3.x",
        ] {
            assert!(!is_simple_file_name(bad), "{bad:?}");
        }
        for ok in [
            "console.jpg",
            "com0.png",
            "COM10.png",
            "lpt.jpg",
            "nul_x.jpg",
            "a.con",
        ] {
            assert!(is_simple_file_name(ok), "{ok:?}");
        }
    }

    /// Value sai dạng (DWORD thiếu byte, chuỗi không kết thúc NUL, AccentPalette quá 64 byte)
    /// bị bỏ như value ngoài danh sách; value đúng vẫn ghi.
    #[test]
    fn drops_malformed_values() {
        let fx = Fixture::new("pers-malformed");
        let raw = |vtype, data: &[u8]| RawValue {
            vtype,
            data: Blob(data.to_vec()),
        };
        let payload = encode(&PersonalizationPayload {
            values: vec![
                entry(PERSONALIZE, "AppsUseLightTheme", raw(REG_DWORD, &[0, 0, 0])),
                entry(DESKTOP, "WallpaperStyle", raw(REG_SZ, b"1\0")),
                entry(ACCENT, "AccentPalette", raw(REG_BINARY, &[1; 65])),
                entry(COLORS, "Background", RawValue::sz(&"9".repeat(3000))),
                entry(DWM, "AccentColor", RawValue::dword(7)),
            ],
            wallpaper: None,
        })
        .unwrap();
        let mut journal = RecJournal::new(String::new);
        let r = fx
            .applier()
            .apply(&item(payload), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let root = fx.session();
        assert_eq!(
            read_raw(&root.open_subkey(DWM).unwrap(), "AccentColor").unwrap(),
            Some(RawValue::dword(7))
        );
        for (k, n) in [
            (PERSONALIZE, "AppsUseLightTheme"),
            (DESKTOP, "WallpaperStyle"),
            (ACCENT, "AccentPalette"),
            (COLORS, "Background"),
        ] {
            let v = root
                .open_subkey(k)
                .ok()
                .and_then(|k| read_raw(&k, n).unwrap());
            assert_eq!(v, None, "{k}\\{n}");
        }
    }

    // ---- luồng (ADR 0010) ----

    /// Payload bản 2: `{ file_name, stream }`, kèm `streams` khai `size` (có thể sai so với thật).
    fn stream_item(values: Vec<RegEntry>, declared: u64) -> Item {
        let payload = encode(&PersonalizationPayload {
            values,
            wallpaper: Some(WallpaperFile {
                file_name: "beach.jpg".into(),
                stream: Some(WALLPAPER_STREAM.into()),
                data: None,
            }),
        })
        .unwrap();
        item_with(
            payload,
            vec![SettingStream {
                name: WALLPAPER_STREAM.into(),
                size: declared,
                source: LogicalPath::new(PathRoot::Drive('D'), r"Pictures\beach.jpg").unwrap(),
            }],
        )
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .map(|r| {
                r.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    #[test]
    fn applies_wallpaper_from_stream_then_undo_removes_it() {
        let fx = Fixture::new("pers-stream");
        let applier = fx.applier();
        let root = fx.session();
        let before = dump(&root);
        let mut data = MemData::with(WALLPAPER_STREAM, b"stream-jpeg");
        let it = stream_item(
            vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            11,
        );
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(&it, Some(&mut data), &ctx_v(2), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let file = fx.dir.0.join(r"TransferOS\beach.jpg");
        assert_eq!(fs::read(&file).unwrap(), b"stream-jpeg");
        // Phiên user: đọc một lượt để băm, một lượt để chép.
        assert_eq!(data.opened[WALLPAPER_STREAM], 2);
        let (e, _) = journal.entries[0].clone();
        let undo: PersonalizationUndo = decode(e.action_undo(), "x").unwrap();
        let created = undo.created_file.unwrap();
        assert_eq!(created.path, file.to_string_lossy());
        assert_eq!(created.len, 11);
        assert_eq!(
            created.blake3,
            blake3::hash(b"stream-jpeg").to_hex().to_string()
        );
        assert!(!format!("{e:?}").contains("stream-jpeg"));

        // Áp lần nữa: hình nền hiện tại đã cùng nội dung → Skipped.
        let mut j2 = RecJournal::new(String::new);
        let r = applier.apply(&it, Some(&mut data), &ctx_v(2), &mut j2);
        assert_eq!(r.status, ItemStatus::Skipped, "{:?}", r.message);
        assert!(j2.entries.is_empty());

        applier.undo(&e).unwrap();
        assert!(!file.exists());
        assert_eq!(dump(&root), before);
    }

    /// Base64 cũ chỉ đọc khi gói bản 1; bản 2 hoặc không rõ (0) → `Failed`, không ghi gì.
    #[test]
    fn inline_base64_only_for_manifest_v1() {
        let fx = Fixture::new("pers-inline-v");
        let payload = wallpaper_payload(
            vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            b"old-jpeg",
        );
        for v in [0, 2] {
            let mut journal = RecJournal::new(String::new);
            let r = fx
                .applier()
                .apply(&item(payload.clone()), None, &ctx_v(v), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed, "{v}");
            assert!(r.message.unwrap().contains("không đúng định dạng"));
            assert!(journal.entries.is_empty());
            assert!(fx.session().open_subkey(PERSONALIZE).is_err());
            assert!(!fx.dir.0.join("TransferOS").exists());
        }
        let mut journal = RecJournal::new(String::new);
        let r = fx
            .applier()
            .apply(&item(payload), None, &ctx_v(1), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(
            fs::read(fx.dir.0.join(r"TransferOS\beach.jpg")).unwrap(),
            b"old-jpeg"
        );
    }

    /// Payload nhắc luồng không có trong `streams` (lõi bỏ luồng): phần hình nền làm tay, value
    /// vẫn áp; không đọc dữ liệu gói.
    #[test]
    fn missing_stream_is_manual_but_values_apply() {
        let fx = Fixture::new("pers-nostream");
        let mut it = stream_item(
            vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            3,
        );
        if let ItemKind::Setting(s) = &mut it.kind {
            s.streams.clear();
        }
        let mut data = MemData::default();
        let mut journal = RecJournal::new(String::new);
        let r = fx
            .applier()
            .apply(&it, Some(&mut data), &ctx_v(2), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(r.message.unwrap().contains("beach.jpg"));
        assert_eq!(journal.entries.len(), 1, "value vẫn được áp");
        assert!(data.opened.is_empty());
        assert!(!fx.dir.0.join("TransferOS").exists());
        assert_eq!(
            read_raw(
                &fx.session().open_subkey(PERSONALIZE).unwrap(),
                "AppsUseLightTheme"
            )
            .unwrap(),
            Some(RawValue::dword(0))
        );
    }

    /// Luồng vượt trần, `size` khai nhỏ hơn thật: đếm byte thực → làm tay, không tạo file đích.
    #[test]
    fn oversized_stream_counts_real_bytes() {
        let fx = Fixture::new("pers-bigstream");
        let mut data = MemData::with(WALLPAPER_STREAM, &vec![0u8; MAX_WALLPAPER as usize + 1]);
        let it = stream_item(
            vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            10,
        );
        let mut journal = RecJournal::new(String::new);
        let r = fx
            .applier()
            .apply(&it, Some(&mut data), &ctx_v(2), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(!fx.dir.0.join("TransferOS").exists());
        assert_eq!(journal.entries.len(), 1, "value vẫn được áp");
        assert_eq!(data.opened[WALLPAPER_STREAM], 1);
    }

    /// File ứng viên khác độ dài không bị đọc: giữ nó mở độc quyền (đọc là lỗi chia sẻ), applier
    /// vẫn chọn được tên mới.
    #[test]
    fn candidate_with_other_length_is_not_read() {
        use std::os::windows::fs::OpenOptionsExt;
        let fx = Fixture::new("pers-noread");
        let dir = fx.dir.0.join("TransferOS");
        fs::create_dir_all(&dir).unwrap();
        let candidate = dir.join("beach.jpg");
        fs::write(&candidate, vec![7u8; 1024 * 1024]).unwrap();
        let _lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&candidate)
            .unwrap();
        assert!(
            fs::read(&candidate).is_err(),
            "khóa độc quyền phải chặn đọc"
        );
        // Hình nền hiện tại cũng trỏ vào file đó.
        let (d, _) = fx.session().create_subkey(DESKTOP).unwrap();
        write_raw(
            &d,
            WALLPAPER_VALUE,
            &RawValue::sz(&candidate.to_string_lossy()),
        )
        .unwrap();
        let mut data = MemData::with(WALLPAPER_STREAM, b"small");
        let mut journal = RecJournal::new(String::new);
        let r = fx.applier().apply(
            &stream_item(vec![], 5),
            Some(&mut data),
            &ctx_v(2),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(fs::read(dir.join("beach (2).jpg")).unwrap(), b"small");
    }

    /// Journal lỗi sau khi đã stage: máy không đổi (không file, không value).
    #[test]
    fn journal_failure_after_stage_changes_nothing() {
        let fx = Fixture::new("pers-stream-jfail");
        let before = dump(&fx.session());
        let mut data = MemData::with(WALLPAPER_STREAM, b"stream-jpeg");
        let mut journal = RecJournal::new(String::new);
        journal.fail = true;
        let it = stream_item(
            vec![entry(PERSONALIZE, "AppsUseLightTheme", RawValue::dword(0))],
            11,
        );
        let r = fx
            .applier()
            .apply(&it, Some(&mut data), &ctx_v(2), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(data.opened[WALLPAPER_STREAM], 1, "đã stage trước journal");
        assert!(!fx.dir.0.join("TransferOS").exists());
        assert!(fx.session().open_subkey(PERSONALIZE).is_err());
        assert_eq!(dump(&fx.session()), before);
    }

    /// Luồng trả nội dung khác ở lượt đọc thứ hai (cùng độ dài).
    struct Changing {
        inner: MemData,
        second: Vec<u8>,
    }

    impl ItemData for Changing {
        fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
            if self.inner.opened.values().sum::<u32>() == 1 {
                let second = std::mem::take(&mut self.second);
                self.inner.streams.insert(WALLPAPER_STREAM.into(), second);
            }
            self.inner.stream(name)
        }
    }

    /// Dữ liệu đổi giữa lúc băm và lúc chép: `Failed`, file đích vừa tạo bị xóa, file có sẵn
    /// cùng tên còn nguyên; hoàn tác không xóa gì sai.
    #[test]
    fn write_failure_removes_new_file_and_undo_is_safe() {
        let fx = Fixture::new("pers-stream-wfail");
        let applier = fx.applier();
        let dir = fx.dir.0.join("TransferOS");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("beach.jpg"), b"other").unwrap();
        let before = dump(&fx.session());
        let mut data = Changing {
            inner: MemData::with(WALLPAPER_STREAM, b"first-jpeg"),
            second: b"other-jpeg".to_vec(),
        };
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &stream_item(vec![], 10),
            Some(&mut data),
            &ctx_v(2),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert!(!r.message.unwrap().contains("jpeg"));
        assert_eq!(files_in(&dir), ["beach.jpg"]);
        assert_eq!(fs::read(dir.join("beach.jpg")).unwrap(), b"other");
        assert_eq!(dump(&fx.session()), before, "registry chưa ghi");
        // Journal đã ghi (trước khi chép); hoàn tác không thấy file → không xóa gì.
        let (e, _) = journal.entries[0].clone();
        let undo: PersonalizationUndo = decode(e.action_undo(), "x").unwrap();
        assert!(undo.created_file.unwrap().path.ends_with("beach (2).jpg"));
        // Người khác tạo `beach (2).jpg` sau đó: hoàn tác giữ nguyên.
        fs::write(dir.join("beach (2).jpg"), b"someone-x").unwrap();
        applier.undo(&e).unwrap();
        assert_eq!(files_in(&dir), ["beach (2).jpg", "beach.jpg"]);
        assert_eq!(dump(&fx.session()), before);
    }

    #[test]
    fn space_counts_stream_transcoded_backup_and_reserve() {
        let it = stream_item(vec![], 1000);
        assert!(space(&it, None).is_err());
        // SID không có hồ sơ: ổ chứa hồ sơ mới, chưa có TranscodedWallpaper.
        let none = Sid("S-1-5-21-1-2-3-999999".into());
        let new_drive = super::super::space::new_profile_drive().unwrap();
        assert_eq!(space(&it, Some(&none)).unwrap(), [(new_drive, 2000)]);
        // Chỉ đọc: user chạy test.
        let me = Sid(crate::profile::current_user_sid().unwrap());
        let appdata = std::env::var("APPDATA").unwrap();
        let drive = super::super::space::drive_of(Path::new(&appdata)).unwrap();
        let transcoded = fs::metadata(Path::new(&appdata).join(THEMES).join(TRANSCODED))
            .map(|m| m.len())
            .unwrap_or(0);
        assert_eq!(space(&it, Some(&me)).unwrap(), [(drive, 2000 + transcoded)]);
    }

    trait UndoOf {
        fn action_undo(&self) -> &serde_json::Value;
    }

    impl UndoOf for JournalEntry {
        fn action_undo(&self) -> &serde_json::Value {
            undo_of(self, SettingKind::Personalization).unwrap().1
        }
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
