//! Phần dùng chung của các loại cài đặt (P2-5..P2-9): đọc payload/undo không lộ dữ liệu,
//! kết quả, dữ liệu nhị phân base64, giá trị registry thô và bộ ghi/hoàn tác nhiều value.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tos_model::{
    ApplyContext, Collected, Item, ItemKind, ItemResult, ItemStatus, JournalAction, JournalEntry,
    ModelError, SettingItem, SettingKind, Sid,
};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::Storage::FileSystem::{REPLACE_FILE_FLAGS, ReplaceFileW};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows::core::{HSTRING, PCWSTR};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::{RegKey, RegValue};

use super::hive::UserHives;
use crate::{Ctx, verbatim};

/// Lỗi serde có thể trích nguyên văn dữ liệu (ADR 0008): chỉ giữ loại lỗi và vị trí.
pub(crate) fn serde_brief(e: &serde_json::Error) -> String {
    format!("{:?} ở dòng {}, cột {}", e.classify(), e.line(), e.column())
}

/// Đọc payload/undo (dữ liệu không tin cậy). `what` là cụm danh từ tiếng Việt cho thông báo,
/// ví dụ `"hình nền của gói"`; lỗi không chứa dữ liệu.
pub(crate) fn decode<T: DeserializeOwned>(
    value: &serde_json::Value,
    what: &str,
) -> Result<T, ModelError> {
    T::deserialize(value)
        .map_err(|e| ModelError::Other(format!("dữ liệu {what} bị hỏng: {}", serde_brief(&e))))
}

pub(crate) fn encode<T: Serialize>(v: &T) -> Result<serde_json::Value, ModelError> {
    serde_json::to_value(v).map_err(|e| ModelError::Other(serde_brief(&e)))
}

/// Mục cài đặt đúng loại `kind`, không thì lỗi. Kiểm luôn `owner` có dạng SID user
/// (`S-1-…` chỉ gồm số và `-`): chuỗi này đi vào `HKEY_USERS\<SID>` khi hoàn tác.
pub(crate) fn setting_of(item: &Item, kind: SettingKind) -> Result<&SettingItem, ModelError> {
    if let Some(owner) = &item.owner {
        check_sid(owner)?;
    }
    match &item.kind {
        ItemKind::Setting(s) if s.kind == kind => Ok(s),
        _ => Err(ModelError::Other(format!(
            "bộ áp dụng {kind:?} không xử lý loại mục này"
        ))),
    }
}

/// SID dạng chuỗi `S-1-<số>-…`; từ chối `.DEFAULT`, `<SID>_Classes`, chuỗi có `\`...
/// SID hệ thống (`S-1-5-18`...) không phải user: từ chối luôn.
pub(crate) fn check_sid(sid: &Sid) -> Result<(), ModelError> {
    let s = &sid.0;
    let parts: Vec<&str> = s.split('-').collect();
    let ok = s.len() <= 184
        && parts.len() >= 4
        && parts[0] == "S"
        && parts[1] == "1"
        && parts[2..]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"));
    if ok {
        Ok(())
    } else {
        Err(ModelError::Other("SID user trong gói không hợp lệ".into()))
    }
}

/// `JournalEntry::user` của mục: SID đích (`sid_map[owner]`, không có thì chính owner).
pub(crate) fn target_user(item: &Item, ctx: &ApplyContext) -> Option<Sid> {
    item.owner
        .as_ref()
        .map(|o| ctx.sid_map.get(o).unwrap_or(o).clone())
}

/// `(tên, undo)` của bản ghi `Setting` loại `kind`, không thì lỗi.
pub(crate) fn undo_of(
    entry: &JournalEntry,
    kind: SettingKind,
) -> Result<(&str, &serde_json::Value), ModelError> {
    match &entry.action {
        JournalAction::Setting {
            kind: k,
            name,
            undo,
        } if *k == kind => Ok((name, undo)),
        _ => Err(ModelError::Other(format!(
            "bản ghi hoàn tác không phải {kind:?}"
        ))),
    }
}

pub(crate) fn collected(
    owner: Option<Sid>,
    kind: SettingKind,
    name: impl Into<String>,
    payload: &impl Serialize,
) -> Result<Collected, ModelError> {
    Ok(Collected {
        owner,
        kind: ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload: encode(payload)?,
            streams: vec![],
        }),
    })
}

/// `ItemResult` từ kết quả của `apply_inner`: lỗi → `Failed` kèm thông báo lỗi.
pub(crate) fn to_result(item: &Item, r: Result<(ItemStatus, String), ModelError>) -> ItemResult {
    let (status, message) = r.unwrap_or_else(|e| (ItemStatus::Failed, e.to_string()));
    ItemResult {
        id: item.id,
        status,
        message: Some(message),
    }
}

/// Byte tùy ý trong JSON dạng chuỗi base64 chuẩn. `Debug` chỉ in độ dài (có thể là dữ liệu riêng).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Blob(pub Vec<u8>);

impl fmt::Debug for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<ẩn, {} byte>", self.0.len())
    }
}

impl Serialize for Blob {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Blob {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD
            .decode(s.as_bytes())
            // Không trích chuỗi đầu vào vào lỗi.
            .map_err(|_| serde::de::Error::custom("base64 không hợp lệ"))
            .map(Blob)
    }
}

/// Giá trị registry thô: `{ "type": 4, "data": "<base64 byte thô>" }`; `type` là `REG_*`
/// (1 = SZ, 2 = EXPAND_SZ, 3 = BINARY, 4 = DWORD, 7 = MULTI_SZ, 11 = QWORD).
/// `Debug` in kiểu và độ dài, không in dữ liệu.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct RawValue {
    #[serde(rename = "type")]
    pub vtype: u32,
    pub data: Blob,
}

impl fmt::Debug for RawValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawValue(type {}, {:?})", self.vtype, self.data)
    }
}

impl RawValue {
    pub fn sz(s: &str) -> Self {
        Self {
            vtype: 1,
            data: Blob(
                s.encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect(),
            ),
        }
    }

    pub fn dword(v: u32) -> Self {
        Self {
            vtype: 4,
            data: Blob(v.to_le_bytes().to_vec()),
        }
    }

    /// Chuỗi của REG_SZ/REG_EXPAND_SZ (bỏ NUL cuối); kiểu khác → `None`.
    pub fn as_string(&self) -> Option<String> {
        if !matches!(self.vtype, 1 | 2) {
            return None;
        }
        let units: Vec<u16> = self
            .data
            .0
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let mut s = String::from_utf16_lossy(&units);
        while s.ends_with('\0') {
            s.pop();
        }
        Some(s)
    }

    /// Dữ liệu khớp kiểu (manifest không tin cậy): DWORD 4 byte, QWORD 8 byte, SZ/EXPAND_SZ số
    /// byte chẵn và kết thúc bằng NUL, MULTI_SZ kết thúc bằng hai NUL (hoặc rỗng), mọi kiểu
    /// ≤ `max_len` byte; kiểu khác (NONE, BIG_ENDIAN...) bị từ chối.
    pub fn is_well_formed(&self, max_len: usize) -> bool {
        let d = &self.data.0;
        let units = || {
            d.as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect::<Vec<u16>>()
        };
        d.len() <= max_len
            && match self.vtype {
                4 => d.len() == 4,
                11 => d.len() == 8,
                3 => true,
                1 | 2 => d.len().is_multiple_of(2) && units().last() == Some(&0),
                7 => d.is_empty() || (d.len().is_multiple_of(2) && units().ends_with(&[0, 0])),
                _ => false,
            }
    }

    pub fn as_dword(&self) -> Option<u32> {
        match (self.vtype, self.data.0.as_slice()) {
            (4, [a, b, c, d]) => Some(u32::from_le_bytes([*a, *b, *c, *d])),
            _ => None,
        }
    }
}

/// `None` = value chưa có.
pub(crate) fn read_raw(key: &RegKey, name: &str) -> io::Result<Option<RawValue>> {
    match key.get_raw_value(name) {
        Ok(v) => Ok(Some(RawValue {
            vtype: v.vtype as u32,
            data: Blob(v.bytes.into_owned()),
        })),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn write_raw(key: &RegKey, name: &str, v: &RawValue) -> io::Result<()> {
    let vtype = reg_type(v.vtype)?;
    key.set_raw_value(
        name,
        &RegValue {
            bytes: v.data.0.clone().into(),
            vtype,
        },
    )
}

fn reg_type(t: u32) -> io::Result<winreg::enums::RegType> {
    use winreg::enums::RegType::*;
    Ok(match t {
        0 => REG_NONE,
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        5 => REG_DWORD_BIG_ENDIAN,
        7 => REG_MULTI_SZ,
        11 => REG_QWORD,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("kiểu registry {t} không được hỗ trợ"),
            ));
        }
    })
}

/// Xóa value; chưa có thì thôi (lặp lại được).
pub(crate) fn delete_value(key: &RegKey, name: &str) -> io::Result<()> {
    match key.delete_value(name) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Một value registry dưới gốc (HKCU, hive, HKLM...): `key` là đường dẫn khóa con tương đối với
/// gốc. Trong payload `value` là giá trị cần ghi; trong undo là giá trị trước khi ghi
/// (`None` = chưa có, hoàn tác = xóa value).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RegEntry {
    pub key: String,
    pub name: String,
    pub value: Option<RawValue>,
}

/// Giá trị hiện tại của từng `(key, name)` trong `entries` (khóa chưa có = mọi value `None`).
pub(crate) fn snapshot(root: &RegKey, entries: &[RegEntry]) -> io::Result<Vec<RegEntry>> {
    entries
        .iter()
        .map(|e| {
            let value = match root.open_subkey_with_flags(&e.key, KEY_READ) {
                Ok(k) => read_raw(&k, &e.name)?,
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => return Err(err),
            };
            Ok(RegEntry {
                key: e.key.clone(),
                name: e.name.clone(),
                value,
            })
        })
        .collect()
}

/// Khóa `path` dưới `root`, hay một cấp cha, là liên kết registry → lỗi. User thường đặt được liên kết trong hive của
/// mình; tiến trình admin ghi theo nó là ghi ra ngoài hive (kể cả `HKLM`).
/// shortcut: kiểm rồi mới ghi, user đang đăng nhập còn đổi được ở giữa; cần chặn cả ca đó thì mở từng cấp như `regkey`.
pub(crate) fn refuse_link(root: &RegKey, path: &str) -> io::Result<()> {
    use super::classes::{ClassView, Walk, walk_nolink};
    match walk_nolink(root, path, ClassView::Native)? {
        Walk::Link => Err(io::Error::other(
            "khóa là liên kết registry, không ghi theo liên kết",
        )),
        Walk::Missing | Walk::Found(_) => Ok(()),
    }
}

/// Ghi từng mục: `Some` → đặt value (tạo khóa nếu thiếu), `None` → xóa value. Lặp lại được. Khóa là liên kết → lỗi.
pub(crate) fn write_entries(root: &RegKey, entries: &[RegEntry]) -> io::Result<()> {
    for e in entries {
        refuse_link(root, &e.key)?;
        match &e.value {
            Some(v) => {
                let (k, _) = root.create_subkey_with_flags(&e.key, KEY_READ | KEY_WRITE)?;
                write_raw(&k, &e.name, v)?;
            }
            None => match root.open_subkey_with_flags(&e.key, KEY_READ | KEY_WRITE) {
                Ok(k) => delete_value(&k, &e.name)?,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            },
        }
    }
    Ok(())
}

/// Mục trong `wanted` khác với máy đích (`current` cùng thứ tự với `wanted`).
pub(crate) fn changed(wanted: &[RegEntry], current: &[RegEntry]) -> Vec<RegEntry> {
    wanted
        .iter()
        .zip(current)
        .filter(|(w, c)| w.value != c.value)
        .map(|(w, _)| w.clone())
        .collect()
}

/// Registry của user đích: áp ghi HKCU của phiên đang chạy (phiên user đích); hoàn tác ghi hive
/// của SID trong `JournalEntry::user` dù chạy ở đâu (agent, phiên khác), như R-P2-2.
pub(crate) struct UserRegistry {
    /// Gốc "HKCU" khi áp. Test: khóa tạm dưới `HKCU\Software\TransferOS-test`.
    pub session: RegKey,
    pub hives: UserHives,
    /// `true`: áp vào hive của SID đích (`target_user`) như hoàn tác, không vào HKCU của tiến
    /// trình. Dùng khi áp mục user từ tiến trình admin (agent, `tos-cli`; R-P2-2 làn C).
    pub to_target_hive: bool,
}

/// Gốc registry để áp: HKCU của phiên (mượn) hoặc hive của user đích (mở riêng).
pub(crate) enum Root<'a> {
    Session(&'a RegKey),
    Hive(RegKey),
}

impl std::ops::Deref for Root<'_> {
    type Target = RegKey;
    fn deref(&self) -> &RegKey {
        match self {
            Self::Session(k) => k,
            Self::Hive(k) => k,
        }
    }
}

impl UserRegistry {
    pub(crate) fn machine() -> Self {
        Self {
            session: RegKey::predef(HKEY_CURRENT_USER),
            hives: UserHives::machine(),
            to_target_hive: false,
        }
    }

    /// Như `machine()` nhưng áp vào hive của SID đích (`to_target_hive`).
    pub(crate) fn target_hives() -> Self {
        Self {
            to_target_hive: true,
            ..Self::machine()
        }
    }

    /// Gốc để áp mục user có SID đích `user` (`target_user(item, ctx)`). Chế độ hive mà thiếu SID
    /// → lỗi (không đoán là HKCU).
    pub(crate) fn for_apply(&self, user: Option<&Sid>) -> Result<Root<'_>, ModelError> {
        if !self.to_target_hive {
            return Ok(Root::Session(&self.session));
        }
        let sid = user
            .ok_or_else(|| ModelError::Other("mục cài đặt của user thiếu SID user đích".into()))?;
        Ok(Root::Hive(self.hives.open(sid)?))
    }

    /// Gốc hive của user trong bản ghi hoàn tác; thiếu SID → lỗi (không đoán là HKCU).
    pub(crate) fn for_undo(&self, entry: &JournalEntry) -> Result<RegKey, ModelError> {
        let sid = entry.user.as_ref().ok_or_else(|| {
            ModelError::Other("bản ghi hoàn tác cài đặt của user thiếu SID user đích".into())
        })?;
        Ok(self.hives.open(sid)?)
    }
}

/// `WM_SETTINGCHANGE` tới mọi cửa sổ cấp cao (Explorer đọc lại); `area` ví dụ `"ImmersiveColorSet"`,
/// `"intl"`, `"Environment"`. Lỗi/timeout bỏ qua: chỉ ảnh hưởng app đang chạy.
pub(crate) fn broadcast_setting_change(area: &str) {
    let param = windows::core::HSTRING::from(area);
    // SAFETY: HSTRING is NUL-terminated and outlives the call; SMTO_ABORTIFHUNG + 500 ms per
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

/// Applier/undo của mục phiên user (máy in, ổ mạng, VPN: ADR 0007) gọi API của **phiên hiện tại**:
/// chỉ chạy khi SID của tiến trình bằng `user` (`JournalEntry::user` hoặc `target_user`). Thiếu
/// SID hoặc khác → lỗi, không làm gì; không bao giờ chạy thay cho user khác bằng quyền admin.
pub(crate) fn require_session_user(
    user: Option<&Sid>,
    session_sid: fn() -> crate::Result<String>,
) -> Result<(), ModelError> {
    let user = user.ok_or_else(|| ModelError::Other("mục của user nhưng thiếu SID".into()))?;
    let me = session_sid().map_err(ModelError::from)?;
    if !me.eq_ignore_ascii_case(&user.0) {
        return Err(ModelError::Other(format!(
            "cần chạy trong phiên của user {}",
            user.0
        )));
    }
    Ok(())
}

/// Thay nội dung `path` một cách nguyên tử: ghi file tạm cùng thư mục + flush, rồi
/// `ReplaceFileW` (giữ ACL, thuộc tính, luồng của file cũ) hoặc, khi `path` chưa có, đổi tên
/// ghi xuyên (`MOVEFILE_WRITE_THROUGH`). Lỗi thì xóa file tạm, `path` giữ nguyên.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> crate::Result<()> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map_or("file".into(), |n| n.to_string_lossy());
    let tmp = dir.join(format!(
        "{name}.tos-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .ctx(format!("tạo {}", tmp.display()))?;
            f.write_all(bytes)
                .and_then(|_| f.sync_all())
                .ctx(format!("ghi {}", tmp.display()))?;
        }
        if path.exists() {
            let (target, source) = (verbatim(path)?, verbatim(&tmp)?);
            // SAFETY: both HSTRINGs are NUL-terminated and alive for the call; no backup name,
            // exclude/reserved pointers are null as documented.
            unsafe {
                ReplaceFileW(
                    &HSTRING::from(target.as_os_str()),
                    &HSTRING::from(source.as_os_str()),
                    PCWSTR::null(),
                    REPLACE_FILE_FLAGS(0),
                    None,
                    None,
                )
            }
            .ctx(format!("thay {}", path.display()))?;
        } else {
            crate::backup::rename_no_replace(&tmp, path)?;
        }
        crate::backup::sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
pub(crate) mod testing {
    //! Khóa tạm và journal giả cho test của các loại cài đặt.

    use std::path::PathBuf;

    use tos_model::{Journal, JournalEntry, ModelError};
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

    use crate::TempDir;

    /// Khóa tạm `HKCU\Software\TransferOS-test\<tag>-<pid>-<n>`, xóa khi drop.
    pub(crate) struct TestKey(pub String);

    impl TestKey {
        pub(crate) fn new(tag: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Self(format!(
                r"Software\TransferOS-test\{tag}-{}-{n}",
                std::process::id()
            ))
        }

        /// Khóa `<tạm>\<sub>` (tạo nếu thiếu), quyền đọc + ghi. `sub` rỗng = chính khóa tạm.
        pub(crate) fn key(&self, sub: &str) -> RegKey {
            let path = if sub.is_empty() {
                self.0.clone()
            } else {
                format!(r"{}\{sub}", self.0)
            };
            RegKey::predef(HKEY_CURRENT_USER)
                .create_subkey_with_flags(path, KEY_READ | KEY_WRITE)
                .unwrap()
                .0
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(&self.0);
        }
    }

    /// Journal giả: lưu mỗi bản ghi kèm `snapshot()` chụp lúc `record` (để chứng minh journal
    /// được ghi **trước** khi sửa máy); `reserve_backup` cấp file trong thư mục tạm.
    pub(crate) struct RecJournal<'a> {
        pub entries: Vec<(JournalEntry, String)>,
        snapshot: Box<dyn FnMut() -> String + 'a>,
        dir: TempDir,
        n: u32,
        pub fail: bool,
    }

    impl<'a> RecJournal<'a> {
        pub(crate) fn new(snapshot: impl FnMut() -> String + 'a) -> Self {
            Self {
                entries: Vec::new(),
                snapshot: Box::new(snapshot),
                dir: TempDir::new("tos-test-journal").unwrap(),
                n: 0,
                fail: false,
            }
        }
    }

    impl Journal for RecJournal<'_> {
        fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
            if self.fail {
                return Err(ModelError::Other("journal giả lỗi ghi".into()));
            }
            let now = (self.snapshot)();
            self.entries.push((entry, now));
            Ok(())
        }

        fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
            self.n += 1;
            let p = self.dir.0.join(format!("{:08}", self.n));
            std::fs::File::create_new(&p).unwrap();
            Ok(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TestKey;
    use super::*;

    /// User đích cài liên kết trong hive của mình: không ghi, không xóa theo liên kết.
    #[test]
    fn write_entries_refuses_registry_links() {
        let tk = TestKey::new("common-link");
        write_raw(&tk.key(r"Target\Sub"), "V", &RawValue::dword(1)).unwrap();
        let target = format!(r"{}\Target", tk.0);
        if crate::regkey::tests::make_link(&tk, "Link", &target).is_none() {
            return;
        }
        for value in [Some(RawValue::dword(2)), None] {
            let e = RegEntry {
                key: r"Link\Sub".into(),
                name: "V".into(),
                value,
            };
            assert!(write_entries(&tk.key(""), &[e]).is_err());
        }
        assert_eq!(
            read_raw(&tk.key(r"Target\Sub"), "V").unwrap(),
            Some(RawValue::dword(1))
        );
    }

    #[test]
    fn raw_values_roundtrip_and_hide_data() {
        let tk = TestKey::new("common-raw");
        let k = tk.key("");
        let v = RawValue::sz("test-secret");
        write_raw(&k, "S", &v).unwrap();
        write_raw(&k, "D", &RawValue::dword(7)).unwrap();
        assert_eq!(read_raw(&k, "S").unwrap(), Some(v.clone()));
        assert_eq!(
            read_raw(&k, "S").unwrap().unwrap().as_string().unwrap(),
            "test-secret"
        );
        assert_eq!(read_raw(&k, "D").unwrap().unwrap().as_dword(), Some(7));
        assert_eq!(read_raw(&k, "none").unwrap(), None);
        let json = encode(&v).unwrap();
        assert_eq!(decode::<RawValue>(&json, "x").unwrap(), v);
        assert!(!format!("{v:?}").contains("test-secret"));
        let bad = serde_json::json!({ "type": 1, "data": "test-secret!!" });
        let err = decode::<RawValue>(&bad, "giá trị").unwrap_err().to_string();
        assert!(!err.contains("test-secret"), "{err}");
        assert!(
            write_raw(
                &k,
                "X",
                &RawValue {
                    vtype: 99,
                    data: Blob(vec![])
                }
            )
            .is_err()
        );

        let raw = |vtype, data: &[u8]| RawValue {
            vtype,
            data: Blob(data.to_vec()),
        };
        assert!(RawValue::dword(1).is_well_formed(16));
        assert!(RawValue::sz("x").is_well_formed(16));
        assert!(!RawValue::sz("0123456789").is_well_formed(16), "quá trần");
        assert!(!raw(4, &[1, 2, 3]).is_well_formed(16));
        assert!(!raw(11, &[0; 4]).is_well_formed(16));
        assert!(!raw(1, b"ab").is_well_formed(16), "thiếu NUL");
        assert!(!raw(1, &[b'a', 0, 0]).is_well_formed(16), "lẻ byte");
        assert!(raw(7, &[b'a', 0, 0, 0, 0, 0]).is_well_formed(16));
        assert!(raw(7, &[]).is_well_formed(16));
        assert!(!raw(7, &[b'a', 0]).is_well_formed(16));
        assert!(raw(3, &[1, 2, 3]).is_well_formed(16));
        assert!(!raw(5, &[0; 4]).is_well_formed(16));
    }

    #[test]
    fn checks_user_sid_format() {
        for ok in ["S-1-5-21-1-2-3-1001", "S-1-12-1-1-2-3-4", "S-1-5-21-9"] {
            assert!(check_sid(&Sid(ok.into())).is_ok(), "{ok}");
        }
        for bad in [
            ".DEFAULT",
            "S-1-5-18",
            "S-1-5-21-1-2-3-1001_Classes",
            r"S-1-5-21-1\..\x",
            "S-1-5-21--1",
            "",
        ] {
            assert!(check_sid(&Sid(bad.into())).is_err(), "{bad}");
        }
    }

    #[test]
    fn snapshot_write_and_restore_entries() {
        let tk = TestKey::new("common-entries");
        let root = tk.key("");
        write_raw(&tk.key("A"), "keep", &RawValue::dword(1)).unwrap();
        let wanted = vec![
            RegEntry {
                key: "A".into(),
                name: "keep".into(),
                value: Some(RawValue::dword(1)),
            },
            RegEntry {
                key: r"B\C".into(),
                name: "new".into(),
                value: Some(RawValue::sz("x")),
            },
        ];
        let before = snapshot(&root, &wanted).unwrap();
        assert_eq!(before[0].value, Some(RawValue::dword(1)));
        assert_eq!(before[1].value, None);
        let diff = changed(&wanted, &before);
        assert_eq!(diff.len(), 1);
        write_entries(&root, &diff).unwrap();
        assert_eq!(snapshot(&root, &wanted).unwrap(), wanted);
        for _ in 0..2 {
            write_entries(&root, &before).unwrap();
            assert_eq!(snapshot(&root, &wanted).unwrap(), before);
        }
    }
}
