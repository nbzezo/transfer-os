//! Biến môi trường (P2-4): biến của máy (`HKLM\…\Session Manager\Environment`) và của từng user
//! (khóa `Environment` trong hive). Giữ dạng thô REG_SZ/REG_EXPAND_SZ, không mở rộng `%BIẾN%`.
//! `PATH` được gộp (thêm mục còn thiếu vào cuối), không bao giờ xóa mục của máy đích.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::io;

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingItem, SettingKind,
    UserProfile,
};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_SZ,
};
use winreg::{RegKey, RegValue};

use super::common::{refuse_link, target_user};
use super::hive::UserHives;
use crate::Ctx;
use crate::profile::UserHive;

/// `Collector::name()`, `Applier::name()` và `JournalEntry::owner` (snake_case của `SettingKind::EnvVar`).
pub const NAME: &str = "env_var";

const SYSTEM_ENV: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const USER_ENV: &str = "Environment";

/// Payload của `SettingItem` loại `EnvVar`; `SettingItem::name` = tên biến (giữ hoa thường gốc).
///
/// ```json
/// { "value": "%USERPROFILE%\\bin;C:\\Tools", "expand": true }
/// ```
/// - `value`: dữ liệu thô trong registry, **chưa** mở rộng `%BIẾN%`.
/// - `expand`: `true` = REG_EXPAND_SZ, `false` = REG_SZ.
///
/// Biến của máy: `owner = None` (áp vào HKLM, cần admin). Biến của user: `owner = SID nguồn`
/// (áp vào HKCU của phiên user đích).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EnvValue {
    pub value: String,
    pub expand: bool,
}

/// Giá trị biến có thể là token (`GITHUB_TOKEN`...): `Debug` chỉ in độ dài (ADR 0008).
impl std::fmt::Debug for EnvValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvValue")
            .field(
                "value",
                &format_args!("<ẩn, {} ký tự>", self.value.chars().count()),
            )
            .field("expand", &self.expand)
            .finish()
    }
}

/// Lỗi serde có thể trích nguyên văn giá trị (ADR 0008): chỉ giữ vị trí và loại lỗi.
fn serde_brief(e: &serde_json::Error) -> String {
    format!("{:?} ở dòng {}, cột {}", e.classify(), e.line(), e.column())
}

/// `undo` trong `JournalAction::Setting { kind: EnvVar, name, undo }`:
///
/// ```json
/// { "system": false, "previous": { "value": "C:\\old", "expand": false } }
/// ```
/// - `system`: `true` = biến của máy (HKLM), `false` = biến user (hive của `JournalEntry::user`,
///   không phải HKCU của tiến trình hoàn tác).
/// - `previous`: giá trị và kiểu trước khi ghi; `null` = biến chưa có (hoàn tác = xóa).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnvUndo {
    pub system: bool,
    pub previous: Option<EnvValue>,
}

/// Biến gắn với máy/phiên cũ: không chuyển, và applier từ chối nếu manifest vẫn có.
const MACHINE_BOUND: &[&str] = &[
    "NUMBER_OF_PROCESSORS",
    "OS",
    "windir",
    "ComSpec",
    "PATHEXT",
    "DriverData",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERPROFILE",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "COMPUTERNAME",
    "LOGONSERVER",
    "SESSIONNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "HOMESHARE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "SystemDrive",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ALLUSERSPROFILE",
    "PUBLIC",
];

/// `system`: biến của máy (PSModulePath của máy do Windows quản lý; của user thì chuyển).
pub fn is_machine_bound(name: &str, system: bool) -> bool {
    name.to_ascii_uppercase().starts_with("PROCESSOR_")
        || (system && name.eq_ignore_ascii_case("PSModulePath"))
        || MACHINE_BOUND.iter().any(|m| m.eq_ignore_ascii_case(name))
}

fn is_path(name: &str) -> bool {
    name.eq_ignore_ascii_case("Path")
}

/// Gộp PATH: giữ nguyên chuỗi và thứ tự của máy đích, thêm các mục nguồn còn thiếu vào cuối.
/// So sánh không phân biệt hoa thường, bỏ `\` cuối. `None` = không thiếu mục nào.
pub fn merge_path(target: &str, source: &str) -> Option<String> {
    fn norm(e: &str) -> String {
        e.trim().trim_end_matches('\\').to_lowercase()
    }
    let mut seen: HashSet<String> = target.split(';').map(norm).collect();
    let missing: Vec<&str> = source
        .split(';')
        .map(str::trim)
        .filter(|e| {
            let n = norm(e);
            !n.is_empty() && seen.insert(n)
        })
        .collect();
    if missing.is_empty() {
        return None;
    }
    let base = target.trim_end_matches(';');
    let sep = if base.is_empty() { "" } else { ";" };
    Some(format!("{base}{sep}{}", missing.join(";")))
}

/// Giá trị cần ghi lên máy đích; `None` = giữ nguyên (đã giống hoặc PATH không thiếu gì).
pub fn decide(name: &str, source: &EnvValue, current: Option<&EnvValue>) -> Option<EnvValue> {
    match current {
        None => Some(source.clone()),
        Some(cur) if is_path(name) => {
            merge_path(&cur.value, &source.value).map(|value| EnvValue {
                value,
                // Mục thêm vào có thể chứa %BIẾN%; REG_EXPAND_SZ không hại chuỗi không có %.
                expand: cur.expand || source.expand,
            })
        }
        Some(cur) if cur == source => None,
        Some(_) => Some(source.clone()),
    }
}

/// Đổi đường dẫn hồ sơ cũ → mới (không phân biệt hoa thường ASCII), chỉ khớp tới ranh giới tên:
/// `C:\Users\an` không khớp vào `C:\Users\anh`. Bản tối thiểu của `tos_core::rewrite::rewrite_paths`
/// (tos-win không phụ thuộc tos-core).
pub fn rewrite_paths(text: &str, rewrites: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> =
        rewrites.iter().filter(|(f, _)| !f.is_empty()).collect();
    sorted.sort_by_key(|(f, _)| Reverse(f.len()));
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    'outer: while let Some(ch) = text[i..].chars().next() {
        for (from, to) in &sorted {
            let end = i + from.len();
            if text
                .get(i..end)
                .is_some_and(|s| s.eq_ignore_ascii_case(from))
                && text[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
            {
                out.push_str(to);
                i = end;
                continue 'outer;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

// ---- registry ----

fn to_env(v: &RegValue) -> Option<EnvValue> {
    let expand = match v.vtype {
        REG_SZ => false,
        REG_EXPAND_SZ => true,
        _ => return None,
    };
    let units: Vec<u16> = v
        .bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let mut value = String::from_utf16_lossy(&units);
    while value.ends_with('\0') {
        value.pop();
    }
    Some(EnvValue { value, expand })
}

/// Biến chuỗi trong khóa, đã bỏ biến gắn máy và giá trị không phải chuỗi.
fn read_all(key: &RegKey, system: bool) -> io::Result<Vec<(String, EnvValue)>> {
    Ok(filter_env(
        key.enum_values().collect::<io::Result<_>>()?,
        system,
    ))
}

fn filter_env(raw: Vec<(String, RegValue<'_>)>, system: bool) -> Vec<(String, EnvValue)> {
    raw.into_iter()
        .filter(|(name, _)| !is_machine_bound(name, system))
        .filter_map(|(name, raw)| to_env(&raw).map(|v| (name, v)))
        .collect()
}

/// `None` = chưa có. Giá trị có sẵn nhưng không phải chuỗi → lỗi (ghi đè sẽ mất kiểu cũ).
fn read_var(key: &RegKey, name: &str) -> io::Result<Option<EnvValue>> {
    match key.get_raw_value(name) {
        Ok(raw) => to_env(&raw).map(Some).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("biến {name} trên máy mới không phải kiểu chuỗi"),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_var(key: &RegKey, name: &str, v: &EnvValue) -> io::Result<()> {
    let bytes: Vec<u8> = v
        .value
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let vtype = if v.expand { REG_EXPAND_SZ } else { REG_SZ };
    key.set_raw_value(
        name,
        &RegValue {
            bytes: bytes.into(),
            vtype,
        },
    )
}

fn delete_var(key: &RegKey, name: &str) -> io::Result<()> {
    match key.delete_value(name) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Báo các cửa sổ (Explorer...) đọc lại môi trường; lỗi/timeout bỏ qua (chỉ ảnh hưởng app đang chạy).
fn broadcast_environment_change() {
    let param = windows::core::w!("Environment");
    // SAFETY: static NUL-terminated string outlives the call; SMTO_ABORTIFHUNG + 500 ms per
    // window bound the wait; no result pointer is requested.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(param.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            500,
            None,
        )
    };
}

// ---- collector ----

/// Thu biến môi trường trên máy nguồn (chỉ đọc). Hai bản riêng để mỗi mục mang đúng
/// `RunContext`: biến máy áp bằng agent (admin), biến user áp trong phiên user đích.
pub struct EnvCollector {
    system: bool,
}

impl EnvCollector {
    /// Biến của máy từ HKLM; `owner = None`.
    pub fn system() -> Self {
        Self { system: true }
    }

    /// Biến của từng user trong `users`; `owner = SID`. Đọc hive user khác cần admin.
    pub fn users() -> Self {
        Self { system: false }
    }
}

impl Collector for EnvCollector {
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
        let item = |owner, (name, v): (String, EnvValue)| -> Result<Collected, ModelError> {
            Ok(Collected {
                owner,
                kind: ItemKind::Setting(SettingItem {
                    kind: SettingKind::EnvVar,
                    name,
                    payload: serde_json::to_value(v)
                        .map_err(|e| ModelError::Other(e.to_string()))?,
                    streams: vec![],
                }),
            })
        };
        let mut out = Vec::new();
        if self.system {
            let key = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(SYSTEM_ENV, KEY_READ)
                .ctx("mở biến môi trường của máy")?;
            for var in read_all(&key, true).ctx("đọc biến môi trường của máy")? {
                out.push(item(None, var)?);
            }
        } else {
            for user in users {
                for var in read_user_env(user)? {
                    out.push(item(Some(user.sid.clone()), var)?);
                }
            }
        }
        Ok(out)
    }
}

fn read_user_env(user: &UserProfile) -> crate::Result<Vec<(String, EnvValue)>> {
    let what = format!("đọc biến môi trường của {}", user.account);
    let raw = UserHive::open(user)?.values(USER_ENV).ctx(what)?;
    Ok(filter_env(raw, false))
}

// ---- applier ----

/// Khóa `Environment` cần ghi: gốc + đường dẫn (test trỏ vào khóa tạm).
struct Location {
    root: RegKey,
    path: String,
}

impl Location {
    fn open(&self) -> io::Result<RegKey> {
        self.root
            .create_subkey_with_flags(&self.path, KEY_READ | KEY_WRITE)
            .map(|(k, _)| k)
    }
}

/// Áp biến môi trường: chưa có → tạo; giống → bỏ qua; khác → ghi đè; PATH → gộp.
/// Biến máy ghi HKLM (agent, admin); biến user ghi HKCU của phiên đang chạy (phiên user đích).
/// Hoàn tác biến user ghi vào hive của SID đích (`JournalEntry::user`) dù chạy ở đâu.
pub struct EnvApplier {
    system: Location,
    user: Location,
    hives: UserHives,
    /// `true`: biến của user ghi vào hive của SID đích (`hives`), không vào HKCU của tiến trình
    /// (áp từ tiến trình admin: agent, `tos-cli`; R-P2-2).
    to_target_hive: bool,
    notify: bool,
}

impl Default for EnvApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvApplier {
    pub fn new() -> Self {
        Self {
            system: Location {
                root: RegKey::predef(HKEY_LOCAL_MACHINE),
                path: SYSTEM_ENV.into(),
            },
            user: Location {
                root: RegKey::predef(HKEY_CURRENT_USER),
                path: USER_ENV.into(),
            },
            hives: UserHives::machine(),
            to_target_hive: false,
            notify: true,
        }
    }

    /// Như `new()` nhưng biến của user ghi vào hive của SID đích (tiến trình admin). User đang
    /// đăng nhập thấy biến mới sau khi đăng nhập lại.
    pub fn for_target_hives() -> Self {
        Self {
            to_target_hive: true,
            ..Self::new()
        }
    }

    /// Khóa `Environment` trong hive của `sid`; khóa là liên kết registry → lỗi.
    fn hive_location(&self, sid: &tos_model::Sid) -> Result<Location, ModelError> {
        let root = self.hives.open(sid)?;
        refuse_link(&root, USER_ENV).ctx("mở biến môi trường của user đích")?;
        Ok(Location {
            root,
            path: USER_ENV.into(),
        })
    }

    fn location(&self, system: bool) -> &Location {
        if system { &self.system } else { &self.user }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let ItemKind::Setting(s) = &item.kind else {
            return Err(ModelError::Other("mục không phải biến môi trường".into()));
        };
        let name = &s.name;
        if s.kind != SettingKind::EnvVar || name.is_empty() || name.contains(['=', '\0']) {
            return Err(ModelError::Other(format!(
                "tên biến môi trường không hợp lệ: {name:?}"
            )));
        }
        let system = item.owner.is_none();
        if is_machine_bound(name, system) {
            return Ok((
                ItemStatus::Skipped,
                format!("biến {name} gắn với máy cũ, không chuyển"),
            ));
        }
        let mut source: EnvValue = serde_json::from_value(s.payload.clone()).map_err(|e| {
            ModelError::Other(format!(
                "dữ liệu biến {name} trong gói bị hỏng: {}",
                serde_brief(&e)
            ))
        })?;
        if source.value.contains('\0') {
            return Err(ModelError::Other(format!(
                "giá trị biến {name} chứa ký tự NUL"
            )));
        }
        source.value = rewrite_paths(&source.value, &ctx.path_rewrites);

        let target_loc;
        let loc = if !system && self.to_target_hive {
            let sid = target_user(item, ctx).ok_or_else(|| {
                ModelError::Other(format!("biến {name} của user thiếu SID user đích"))
            })?;
            target_loc = self.hive_location(&sid)?;
            &target_loc
        } else {
            self.location(system)
        };
        let key = loc.open().ctx(format!("mở khóa biến {name}"))?;
        let current = read_var(&key, name).ctx(format!("đọc biến {name}"))?;
        let Some(new) = decide(name, &source, current.as_ref()) else {
            return Ok((
                ItemStatus::Skipped,
                format!("máy mới đã có biến {name} với giá trị này"),
            ));
        };
        let message = match &current {
            None => format!("đã tạo biến {name}"),
            Some(_) if is_path(name) => {
                format!("đã thêm vào {name} các thư mục còn thiếu từ máy cũ")
            }
            Some(_) => format!("đã ghi đè biến {name}; giá trị cũ được lưu để hoàn tác"),
        };
        let undo = EnvUndo {
            system,
            previous: current,
        };
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: target_user(item, ctx),
            action: JournalAction::Setting {
                kind: SettingKind::EnvVar,
                name: name.clone(),
                undo: serde_json::to_value(undo).map_err(|e| ModelError::Other(e.to_string()))?,
            },
        })?;
        write_var(&key, name, &new).ctx(format!("ghi biến {name}"))?;
        if self.notify && !(self.to_target_hive && !system) {
            broadcast_environment_change();
        }
        Ok((ItemStatus::Done, message))
    }
}

impl Applier for EnvApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::EnvVar)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let r = self.apply_inner(item, ctx, journal);
        let (status, message) = self
            .hives
            .finish(r)
            .unwrap_or_else(|e| (ItemStatus::Failed, e.to_string()));
        ItemResult {
            id: item.id,
            status,
            message: Some(message),
        }
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        self.hives.finish(self.undo_inner(entry))
    }
}

impl EnvApplier {
    fn undo_inner(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let JournalAction::Setting {
            kind: SettingKind::EnvVar,
            name,
            undo,
        } = &entry.action
        else {
            return Err(ModelError::Other(
                "bản ghi hoàn tác không phải biến môi trường".into(),
            ));
        };
        let undo: EnvUndo = serde_json::from_value(undo.clone()).map_err(|e| {
            ModelError::Other(format!(
                "bản ghi hoàn tác biến {name} hỏng: {}",
                serde_brief(&e)
            ))
        })?;
        // Biến user: hive của SID đích (nạp nếu user chưa đăng nhập), không phải HKCU của tiến trình đang hoàn tác (R-P2-2).
        let user_loc;
        let loc = if undo.system {
            &self.system
        } else {
            let sid = entry.user.as_ref().ok_or_else(|| {
                ModelError::Other(format!(
                    "bản ghi hoàn tác biến {name} của user thiếu SID user đích"
                ))
            })?;
            user_loc = self.hive_location(sid)?;
            &user_loc
        };
        let key = loc.open().ctx(format!("mở khóa biến {name}"))?;
        match &undo.previous {
            Some(v) => write_var(&key, name, v),
            None => delete_var(&key, name),
        }
        .ctx(format!("hoàn tác biến {name}"))?;
        if self.notify {
            broadcast_environment_change();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::settings::hive::FakeHive;
    use std::path::PathBuf;
    use tos_model::{ItemId, Sid};

    const SOURCE: &str = "S-1-5-21-1-1001";
    const TARGET: &str = "S-1-5-21-2-1002";
    /// HKCU của "phiên user đích" trong test = `<khóa tạm>\user`, khóa biến ở `…\user\Environment`.
    const USER_SUB: &str = r"user\Environment";

    fn v(value: &str, expand: bool) -> EnvValue {
        EnvValue {
            value: value.into(),
            expand,
        }
    }

    #[test]
    fn merges_path_without_removing_target_entries() {
        let target = r"C:\Windows;C:\Tools\;D:\Only-Target";
        assert_eq!(
            merge_path(target, r"c:\tools;C:\WINDOWS\;;E:\New\;C:\Other;e:\new"),
            Some(format!(r"{target};E:\New\;C:\Other"))
        );
        // Không thiếu gì → giữ nguyên; nguồn thiếu mục của đích không làm mất mục đó.
        assert_eq!(merge_path(target, r"C:\Windows"), None);
        assert_eq!(merge_path(r"C:\a;", r"C:\b"), Some(r"C:\a;C:\b".into()));
        assert_eq!(merge_path("", r"C:\b"), Some(r"C:\b".into()));
    }

    #[test]
    fn decides_create_skip_overwrite_and_merge() {
        let src = v(r"C:\x", false);
        assert_eq!(decide("JAVA_HOME", &src, None), Some(src.clone()));
        assert_eq!(decide("JAVA_HOME", &src, Some(&src)), None);
        assert_eq!(
            decide("JAVA_HOME", &src, Some(&v(r"C:\old", true))),
            Some(src.clone())
        );
        assert_eq!(
            decide("Path", &v(r"%X%\bin", true), Some(&v(r"C:\a", false))),
            Some(v(r"C:\a;%X%\bin", true))
        );
        assert_eq!(
            decide("PATH", &v(r"c:\A\", false), Some(&v(r"C:\a", false))),
            None
        );
    }

    #[test]
    fn filters_machine_bound_vars() {
        for name in [
            "PROCESSOR_ARCHITECTURE",
            "processor_level",
            "windir",
            "TEMP",
            "tmp",
        ] {
            assert!(is_machine_bound(name, true), "{name}");
            assert!(is_machine_bound(name, false), "{name}");
        }
        assert!(is_machine_bound("PSModulePath", true));
        assert!(!is_machine_bound("PSModulePath", false));
        assert!(!is_machine_bound("JAVA_HOME", true));
        assert!(!is_machine_bound("Path", true));
    }

    #[test]
    fn rewrites_profile_paths_on_name_boundary() {
        let rw = [(r"C:\Users\an".to_string(), r"C:\Users\binh".to_string())];
        assert_eq!(
            rewrite_paths(r"c:\users\AN\bin;C:\Users\anh\bin;C:\Users\an", &rw),
            r"C:\Users\binh\bin;C:\Users\anh\bin;C:\Users\binh"
        );
    }

    /// Khóa tạm `HKCU\Software\TransferOS-test\<tên duy nhất>`, xóa khi drop.
    struct TestKey(String);

    impl TestKey {
        fn new(tag: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Self(format!(
                r"Software\TransferOS-test\env-{tag}-{}-{n}",
                std::process::id()
            ))
        }

        fn at(&self, sub: &str) -> Location {
            Location {
                root: RegKey::predef(HKEY_CURRENT_USER),
                path: format!(r"{}\{sub}", self.0),
            }
        }

        /// Hive "đã nạp" của SID đích `TARGET` = `<khóa tạm>\user`, cùng chỗ với HKCU của phiên
        /// (như `HKEY_USERS\<SID>` là HKCU của user đang đăng nhập).
        fn applier(&self) -> EnvApplier {
            EnvApplier {
                system: self.at("system"),
                user: self.at(USER_SUB),
                hives: UserHives::fake(
                    [(
                        Sid(TARGET.into()),
                        FakeHive::Loaded(format!(r"{}\user", self.0)),
                    )]
                    .into(),
                ),
                to_target_hive: false,
                notify: false,
            }
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(&self.0);
        }
    }

    /// Journal giả: ghi lại giá trị đang có trong registry lúc `record` để chứng minh
    /// journal được ghi **trước** khi sửa.
    struct FakeJournal {
        loc: Location,
        entries: Vec<(JournalEntry, Option<EnvValue>)>,
    }

    impl Journal for FakeJournal {
        fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
            let JournalAction::Setting { name, .. } = &entry.action else {
                panic!("{entry:?}")
            };
            let now = read_var(&self.loc.open().unwrap(), name).unwrap();
            self.entries.push((entry, now));
            Ok(())
        }

        fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
            unreachable!("biến môi trường không cần file sao lưu")
        }
    }

    fn item(name: &str, value: &EnvValue, owner: Option<&str>) -> Item {
        Item {
            id: ItemId(7),
            group: "Biến môi trường".into(),
            context: if owner.is_some() {
                RunContext::User
            } else {
                RunContext::Admin
            },
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::EnvVar,
                name: name.into(),
                payload: serde_json::to_value(value).unwrap(),
                streams: vec![],
            }),
        }
    }

    /// Áp rồi hoàn tác (2 lần) trả lại đúng trạng thái, kể cả ca "chưa có".
    fn roundtrip(owner: Option<&str>, sub: &str) {
        let tk = TestKey::new(if owner.is_some() { "user" } else { "system" });
        let applier = tk.applier();
        let loc = tk.at(sub);
        let key = loc.open().unwrap();
        write_var(&key, "OLDVAR", &v("old", true)).unwrap();
        write_var(&key, "Path", &v(r"C:\Keep;D:\Mine\", false)).unwrap();
        write_var(&key, "SAME", &v("same", false)).unwrap();

        let ctx = ApplyContext {
            path_rewrites: vec![(r"C:\Users\old".into(), r"C:\Users\new".into())],
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
            ..Default::default()
        };
        let mut journal = FakeJournal {
            loc: tk.at(sub),
            entries: Vec::new(),
        };
        let mut apply = |name: &str, val: EnvValue| {
            let r = applier.apply(&item(name, &val, owner), None, &ctx, &mut journal);
            (r.status, r.message.unwrap())
        };
        assert_eq!(
            apply("NEWVAR", v(r"C:\Users\old\bin", false)).0,
            ItemStatus::Done
        );
        assert_eq!(apply("OLDVAR", v("new", false)).0, ItemStatus::Done);
        assert_eq!(apply("SAME", v("same", false)).0, ItemStatus::Skipped);
        assert_eq!(
            apply("PATH", v(r"d:\mine;E:\Add", true)).0,
            ItemStatus::Done
        );
        assert_eq!(apply("windir", v(r"C:\X", false)).0, ItemStatus::Skipped);
        assert_eq!(apply("bad=name", v("x", false)).0, ItemStatus::Failed);

        assert_eq!(
            read_var(&key, "NEWVAR").unwrap(),
            Some(v(r"C:\Users\new\bin", false))
        );
        assert_eq!(read_var(&key, "OLDVAR").unwrap(), Some(v("new", false)));
        assert_eq!(
            read_var(&key, "Path").unwrap(),
            Some(v(r"C:\Keep;D:\Mine\;E:\Add", true))
        );
        assert_eq!(read_var(&key, "windir").unwrap(), None);

        // Journal ghi trước khi sửa: lúc record, registry còn giá trị cũ.
        assert_eq!(journal.entries.len(), 3);
        for (entry, at_record) in &journal.entries {
            let JournalAction::Setting { undo, .. } = &entry.action else {
                unreachable!()
            };
            let undo: EnvUndo = serde_json::from_value(undo.clone()).unwrap();
            assert_eq!(undo.previous, *at_record);
            assert_eq!(undo.system, owner.is_none());
            assert_eq!(entry.owner, NAME);
            assert_eq!(
                entry.user,
                owner.map(|_| Sid(TARGET.into())),
                "user đích phải là SID sau sid_map"
            );
        }

        for _ in 0..2 {
            for (entry, _) in journal.entries.iter().rev() {
                applier.undo(entry).unwrap();
            }
            assert_eq!(read_var(&key, "NEWVAR").unwrap(), None);
            assert_eq!(read_var(&key, "OLDVAR").unwrap(), Some(v("old", true)));
            assert_eq!(
                read_var(&key, "Path").unwrap(),
                Some(v(r"C:\Keep;D:\Mine\", false))
            );
            assert_eq!(read_var(&key, "SAME").unwrap(), Some(v("same", false)));
        }
    }

    #[test]
    fn apply_then_undo_user_vars() {
        roundtrip(Some(SOURCE), USER_SUB);
    }

    /// R-P2-2: hoàn tác biến user chạy ngoài phiên user đích (agent) khi user chưa đăng nhập:
    /// ghi vào file hive của SID đích (nạp rồi gỡ), không đụng HKCU của tiến trình đang chạy.
    /// Tiến trình admin áp biến user vào NTUSER.DAT của user đích chưa đăng nhập
    /// (`for_target_hives`), không vào HKCU của tiến trình; hoàn tác trả lại.
    #[test]
    fn for_target_hives_applies_into_target_hive_file() {
        let dir = TempDir::new("tos-test-envapply").unwrap();
        let path = dir.0.join("NTUSER.DAT");
        drop(RegKey::load_app_key(&path, false).unwrap());
        let var = format!("TOS_TEST_APPLY_{}", std::process::id());
        let sid = Sid(TARGET.into());
        let tk = TestKey::new("apply-file");
        let applier = EnvApplier {
            hives: UserHives::fake([(sid.clone(), FakeHive::File(path.clone()))].into()),
            to_target_hive: true,
            ..tk.applier()
        };
        let ctx = ApplyContext {
            sid_map: [(Sid(SOURCE.into()), sid.clone())].into(),
            ..Default::default()
        };
        let mut journal = FakeJournal {
            loc: tk.at(USER_SUB),
            entries: vec![],
        };
        let r = applier.apply(
            &item(&var, &v("from-old", false), Some(SOURCE)),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(journal.entries[0].0.user, Some(sid.clone()));
        let read_hive = || {
            let hive = RegKey::load_app_key(&path, false).unwrap();
            let env = hive.open_subkey(USER_ENV).unwrap();
            read_var(&env, &var).unwrap()
        };
        assert_eq!(read_hive(), Some(v("from-old", false)));
        let session = tk.at(USER_SUB).open().unwrap();
        assert_eq!(
            read_var(&session, &var).unwrap(),
            None,
            "ghi nhầm HKCU phiên"
        );
        let hkcu = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(USER_ENV)
            .unwrap();
        assert_eq!(
            read_var(&hkcu, &var).unwrap(),
            None,
            "ghi nhầm HKCU tiến trình"
        );
        applier.undo(&journal.entries[0].0).unwrap();
        assert_eq!(read_hive(), None);
    }

    /// User đích thay khóa `Environment` bằng liên kết: áp và hoàn tác đều lỗi, không ghi theo liên kết.
    #[test]
    fn environment_link_in_target_hive_is_refused() {
        let tk = TestKey::new("env-link");
        let keys = crate::settings::common::testing::TestKey::new("env-link-hive");
        keys.key("Target");
        let target = format!(r"{}\Target", keys.0);
        if crate::regkey::tests::make_link(&keys, USER_ENV, &target).is_none() {
            return;
        }
        let sid = Sid(TARGET.into());
        let applier = EnvApplier {
            hives: UserHives::fake([(sid.clone(), FakeHive::Loaded(keys.0.clone()))].into()),
            to_target_hive: true,
            ..tk.applier()
        };
        let ctx = ApplyContext {
            sid_map: [(Sid(SOURCE.into()), sid.clone())].into(),
            ..Default::default()
        };
        let mut journal = FakeJournal {
            loc: tk.at(USER_SUB),
            entries: vec![],
        };
        let it = item("TOS_TEST_LINK", &v("x", false), Some(SOURCE));
        let r = applier.apply(&it, None, &ctx, &mut journal);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert!(journal.entries.is_empty());
        keys.key("Target").set_value("TOS_TEST_LINK", &"y").unwrap();
        let undo = EnvUndo {
            system: false,
            previous: None,
        };
        let entry = JournalEntry {
            owner: NAME.into(),
            user: Some(sid),
            action: JournalAction::Setting {
                kind: SettingKind::EnvVar,
                name: "TOS_TEST_LINK".into(),
                undo: serde_json::to_value(undo).unwrap(),
            },
        };
        assert!(applier.undo(&entry).is_err());
        let kept: String = keys.key("Target").get_value("TOS_TEST_LINK").unwrap();
        assert_eq!(kept, "y");
    }

    /// R-P5-17: user đích đã từng đăng nhập rồi đăng xuất (`RegLoadAppKeyW` từ chối hive): áp và hoàn tác vào `NTUSER.DAT`
    /// qua `RegLoadKeyW`, xong là gỡ (đổi tên được file).
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege, SeRestorePrivilege)"]
    fn hive_admin_env_applies_and_undoes_in_signed_in_hive() {
        let dir = TempDir::new("tos-test-env-sd").unwrap();
        let path = dir.0.join("NTUSER.DAT");
        crate::regkey::tests::save_signed_in_hive(&path, TARGET, &[USER_ENV]);
        let var = format!("TOS_TEST_SD_{}", std::process::id());
        let sid = Sid(TARGET.into());
        let tk = TestKey::new("apply-sd");
        let hives = || UserHives::fake([(sid.clone(), FakeHive::Ntuser(path.clone()))].into());
        let applier = EnvApplier {
            hives: hives(),
            to_target_hive: true,
            ..tk.applier()
        };
        let ctx = ApplyContext {
            sid_map: [(Sid(SOURCE.into()), sid.clone())].into(),
            ..Default::default()
        };
        let mut journal = FakeJournal {
            loc: tk.at(USER_SUB),
            entries: vec![],
        };
        let read_hive = || {
            let moved = dir.0.join("moved.DAT");
            std::fs::rename(&path, &moved).expect("hive chưa gỡ");
            std::fs::rename(&moved, &path).unwrap();
            let h = hives();
            let env = h.open(&sid).unwrap().open_subkey(USER_ENV).unwrap();
            let v = read_var(&env, &var).unwrap();
            drop(env);
            h.finish(Ok(v)).unwrap()
        };
        let r = applier.apply(
            &item(&var, &v("from-old", false), Some(SOURCE)),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(read_hive(), Some(v("from-old", false)));
        applier.undo(&journal.entries[0].0).unwrap();
        assert_eq!(read_hive(), None);
    }

    /// R-P5-17 trên máy thật: áp rồi hoàn tác một biến vào hồ sơ thật của user **đã đăng nhập rồi đăng xuất**
    /// (`TOS_VM_SIGNED_OUT_USER=<tên tài khoản>`); đọc lại qua bản chép; xong không còn hive nạp dưới `HKEY_USERS`.
    #[test]
    #[ignore = "chỉ chạy trên máy thật: cần admin và tài khoản đã đăng nhập rồi đăng xuất (TOS_VM_SIGNED_OUT_USER)"]
    fn vm_env_applies_and_undoes_for_signed_out_user() {
        let account = std::env::var("TOS_VM_SIGNED_OUT_USER")
            .expect("đặt TOS_VM_SIGNED_OUT_USER=<tên tài khoản đã đăng nhập rồi đăng xuất>");
        crate::privilege::enable_backup_restore().unwrap();
        let (sid, _) = crate::profile::lookup_account_name(&account).unwrap();
        assert!(!crate::settings::hive::user_signed_in(&sid).unwrap());
        let ntuser =
            std::path::Path::new(&crate::profile::profile_dir(&sid).unwrap()).join("NTUSER.DAT");
        let (copy, key) = crate::hive_copy::HiveCopy::of(&ntuser)
            .unwrap()
            .load()
            .unwrap();
        assert!(
            copy.mount_name().is_some(),
            "hive phải là loại RegLoadAppKeyW từ chối (tài khoản đăng nhập tương tác), không thì test không chứng minh gì"
        );
        drop(key);
        drop(copy);
        let var = format!("TOS_TEST_VM_{}", std::process::id());
        let saved = || {
            let hive = UserHive::load_copy(&ntuser).unwrap();
            hive.get_string(USER_ENV, &var)
        };
        let tk = TestKey::new("vm-signed-out");
        let applier = EnvApplier::for_target_hives();
        let ctx = ApplyContext {
            sid_map: [(Sid(SOURCE.into()), sid.clone())].into(),
            ..Default::default()
        };
        let mut journal = FakeJournal {
            loc: tk.at(USER_SUB),
            entries: vec![],
        };
        let it = item(&var, &v("from-old", false), Some(SOURCE));
        let r = applier.apply(&it, None, &ctx, &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(saved().as_deref(), Some("from-old"));
        applier.undo(&journal.entries[0].0).unwrap();
        assert_eq!(saved(), None);
        let left: Vec<String> = RegKey::predef(winreg::enums::HKEY_USERS)
            .enum_keys()
            .filter_map(|k| k.ok())
            .filter(|n| n.starts_with("TransferOS-"))
            .collect();
        assert!(left.is_empty(), "còn hive nạp: {left:?}");
    }

    #[test]
    fn undo_user_vars_into_target_hive_not_current_hkcu() {
        let dir = TempDir::new("tos-test-envundo").unwrap();
        let path = dir.0.join("NTUSER.DAT");
        let pid = std::process::id();
        let (new_var, old_var) = (format!("TOS_TEST_NEW_{pid}"), format!("TOS_TEST_OLD_{pid}"));
        // Trạng thái sau khi áp: biến mới đã tạo, biến cũ đã bị ghi đè.
        {
            let hive = RegKey::load_app_key(&path, false).unwrap();
            let (env, _) = hive.create_subkey(USER_ENV).unwrap();
            write_var(&env, &new_var, &v("new", false)).unwrap();
            write_var(&env, &old_var, &v("new", false)).unwrap();
        }
        let sid = Sid(TARGET.into());
        let tk = TestKey::new("undo-file");
        let applier = EnvApplier {
            hives: UserHives::fake([(sid.clone(), FakeHive::File(path.clone()))].into()),
            ..tk.applier()
        };
        let entry = |name: &str, previous| JournalEntry {
            owner: NAME.into(),
            user: Some(sid.clone()),
            action: JournalAction::Setting {
                kind: SettingKind::EnvVar,
                name: name.into(),
                undo: serde_json::to_value(EnvUndo {
                    system: false,
                    previous,
                })
                .unwrap(),
            },
        };
        let entries = [entry(&new_var, None), entry(&old_var, Some(v("old", true)))];
        for _ in 0..2 {
            for e in entries.iter().rev() {
                applier.undo(e).unwrap();
            }
        }
        // Hive đã gỡ (đổi tên được), nội dung đã trả lại.
        let moved = dir.0.join("moved.DAT");
        std::fs::rename(&path, &moved).unwrap();
        {
            let hive = RegKey::load_app_key(&moved, false).unwrap();
            let env = hive.open_subkey(USER_ENV).unwrap();
            assert_eq!(read_var(&env, &new_var).unwrap(), None);
            assert_eq!(read_var(&env, &old_var).unwrap(), Some(v("old", true)));
        }
        // Không ghi vào HKCU của tiến trình, cũng không vào "HKCU phiên" của applier.
        let hkcu = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(USER_ENV)
            .unwrap();
        let session = tk.at(USER_SUB).open().unwrap();
        for name in [&new_var, &old_var] {
            assert_eq!(
                read_var(&hkcu, name).unwrap(),
                None,
                "ghi nhầm HKCU: {name}"
            );
            assert_eq!(
                read_var(&session, name).unwrap(),
                None,
                "ghi nhầm phiên: {name}"
            );
        }

        // Bản ghi biến user thiếu SID đích: từ chối, không đoán là HKCU.
        let mut orphan = entries[0].clone();
        orphan.user = None;
        assert!(applier.undo(&orphan).is_err());
    }

    #[test]
    fn apply_then_undo_system_vars_on_temp_key() {
        roundtrip(None, "system");
    }

    #[test]
    fn rejects_corrupt_payload() {
        let tk = TestKey::new("corrupt");
        let mut it = item("X", &v("x", false), Some("S-1-5-21-1"));
        let ItemKind::Setting(s) = &mut it.kind else {
            unreachable!()
        };
        // `expand` sai kiểu, `value` là bí mật giả: serde sẽ trích nó nếu nối `{e}`.
        s.payload = serde_json::json!({ "value": "test-secret", "expand": "test-secret" });
        let mut journal = FakeJournal {
            loc: tk.at(USER_SUB),
            entries: Vec::new(),
        };
        let r = tk
            .applier()
            .apply(&it, None, &ApplyContext::default(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap().contains("test-secret"));
        assert!(journal.entries.is_empty());
        assert!(!format!("{:?}", v("test-secret", false)).contains("test-secret"));
    }

    #[test]
    fn reads_vars_keeping_type_and_skipping_machine_bound() {
        let tk = TestKey::new("read");
        let key = tk.at("system").open().unwrap();
        write_var(&key, "JAVA_HOME", &v(r"C:\jdk", false)).unwrap();
        write_var(&key, "Path", &v(r"%SystemRoot%\system32", true)).unwrap();
        write_var(&key, "NUMBER_OF_PROCESSORS", &v("8", false)).unwrap();
        write_var(&key, "PSModulePath", &v(r"C:\m", true)).unwrap();
        key.set_value("NotString", &1u32).unwrap();
        let mut vars = read_all(&key, true).unwrap();
        vars.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            vars,
            vec![
                ("JAVA_HOME".into(), v(r"C:\jdk", false)),
                ("Path".into(), v(r"%SystemRoot%\system32", true)),
            ]
        );
        assert_eq!(
            read_all(&key, false).unwrap().len(),
            3,
            "PSModulePath user được giữ"
        );
    }

    /// User không đăng nhập: đọc `Environment` từ bản chép của NTUSER.DAT giả.
    #[test]
    fn reads_user_env_from_hive_copy() {
        let dir = TempDir::new("tos-test-envhive").unwrap();
        let hive_path = dir.0.join("NTUSER.DAT");
        {
            let hive = RegKey::load_app_key(&hive_path, false).unwrap();
            let (env, _) = hive.create_subkey(USER_ENV).unwrap();
            write_var(&env, "GOPATH", &v(r"%USERPROFILE%\go", true)).unwrap();
            write_var(&env, "TEMP", &v(r"%USERPROFILE%\AppData\Local\Temp", true)).unwrap();
        }
        let before = std::fs::read(&hive_path).unwrap();
        let raw = UserHive::load_copy(&hive_path)
            .unwrap()
            .values(USER_ENV)
            .unwrap();
        assert_eq!(
            filter_env(raw, false),
            vec![("GOPATH".into(), v(r"%USERPROFILE%\go", true))]
        );
        assert_eq!(
            std::fs::read(&hive_path).unwrap(),
            before,
            "hive gốc bị ghi"
        );
    }

    #[test]
    fn names_follow_setting_kind() {
        assert_eq!(
            serde_json::to_value(SettingKind::EnvVar).unwrap(),
            serde_json::json!(NAME)
        );
        assert_eq!(EnvCollector::system().context(), RunContext::Admin);
        assert_eq!(EnvCollector::users().context(), RunContext::User);
    }
}
