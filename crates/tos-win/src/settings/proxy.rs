//! Proxy (P2-9): proxy WinHTTP của máy và proxy WinINET ("Cài đặt Internet") của từng user.
//!
//! - WinHTTP (dịch vụ, Windows Update...): mục của máy (`owner = None`, `RunContext::Admin`), đọc/ghi
//!   bằng `WinHttpGetDefaultProxyConfiguration`/`WinHttpSetDefaultProxyConfiguration` (cần admin).
//!   Chỉ thu khi máy nguồn có proxy đặt tên.
//! - WinINET (trình duyệt, Office...): mục của user (`owner = SID nguồn`, `RunContext::User`),
//!   các value trong `Internet Settings` của HKCU; áp trong phiên user đích, hoàn tác ghi vào hive
//!   của `JournalEntry::user`. Chỉ thu khi user bật proxy hoặc có file PAC (`AutoConfigURL`).
//!
//! `AutoConfigURL` có thể chứa token: `Debug` của value đã che (`RawValue`), thông báo không nêu
//! giá trị nào.

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};
use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_ACCESS_TYPE_NAMED_PROXY,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_PROXY_INFO, WinHttpGetDefaultProxyConfiguration,
    WinHttpSetDefaultProxyConfiguration,
};
use windows::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use windows::core::PWSTR;

use super::common::{
    RawValue, RegEntry, UserRegistry, changed, collected, decode, encode, setting_of, snapshot,
    target_user, to_result, undo_of, write_entries,
};
use crate::profile::UserHive;
use crate::{Ctx, WinError};

/// `Collector::name()`, `Applier::name()` và `JournalEntry::owner` (snake_case của `SettingKind::Proxy`).
pub const NAME: &str = "proxy";

/// `SettingItem::name` của mục WinHTTP (máy).
pub const SYSTEM_ITEM: &str = "Proxy WinHTTP";
/// `SettingItem::name` của mục WinINET (user).
pub const USER_ITEM: &str = "Proxy của user";

const INET: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const CONNECTIONS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

const REG_SZ: u32 = 1;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

/// Value WinINET được chuyển: (khóa con của HKCU, tên value, kiểu `REG_*`).
const USER_VALUES: &[(&str, &str, u32)] = &[
    (INET, "ProxyEnable", REG_DWORD),
    (INET, "ProxyServer", REG_SZ),
    (INET, "ProxyOverride", REG_SZ),
    (INET, "AutoConfigURL", REG_SZ),
    (CONNECTIONS, "DefaultConnectionSettings", REG_BINARY),
];

/// Chuỗi proxy dài nhất chấp nhận từ gói (ký tự).
const MAX_PROXY_TEXT: usize = 4096;
/// Trần byte của một value WinINET từ gói (≈ 8 KiB: chuỗi dài nhất kèm NUL, UTF-16);
/// `DefaultConnectionSettings` thật chỉ vài trăm byte.
const MAX_VALUE_BYTES: usize = 2 * (MAX_PROXY_TEXT + 1);
const MAX_CONNECTION_SETTINGS_BYTES: usize = 4 * 1024;

/// Value WinINET từ gói (đã qua danh sách cho phép) có dữ liệu đúng kiểu, trong trần; chuỗi
/// (`ProxyServer`, `ProxyOverride`, `AutoConfigURL`) ≤ `MAX_PROXY_TEXT` ký tự, không có ký tự
/// điều khiển (kể cả NUL ở giữa).
fn well_formed(name: &str, v: &RawValue) -> bool {
    let limit = if name == "DefaultConnectionSettings" {
        MAX_CONNECTION_SETTINGS_BYTES
    } else {
        MAX_VALUE_BYTES
    };
    v.is_well_formed(limit)
        && v.as_string()
            .is_none_or(|s| s.chars().count() <= MAX_PROXY_TEXT && !s.chars().any(char::is_control))
}

// ---- WinHTTP (máy) ----

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessType {
    /// Kết nối thẳng (gồm cả "mặc định" của WinHTTP).
    NoProxy,
    NamedProxy,
}

/// Payload của mục WinHTTP và `previous` trong undo:
///
/// ```json
/// { "access_type": "named_proxy", "proxy": "proxy.cty.local:8080", "bypass": "<local>;*.cty.local" }
/// ```
/// `access_type = "no_proxy"` thì `proxy`, `bypass` là `null`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WinHttpConfig {
    pub access_type: AccessType,
    pub proxy: Option<String>,
    pub bypass: Option<String>,
}

impl WinHttpConfig {
    pub fn direct() -> Self {
        Self {
            access_type: AccessType::NoProxy,
            proxy: None,
            bypass: None,
        }
    }

    /// Kiểm dữ liệu từ gói (không tin cậy) và chuẩn hóa: chuỗi rỗng = không có.
    fn validated(mut self) -> Result<Self, ModelError> {
        let ok = |s: &str| s.len() <= MAX_PROXY_TEXT && !s.chars().any(char::is_control);
        for s in [&mut self.proxy, &mut self.bypass] {
            if s.as_deref().is_some_and(|v| v.trim().is_empty()) {
                *s = None;
            }
        }
        match self.access_type {
            AccessType::NoProxy => Ok(Self::direct()),
            AccessType::NamedProxy
                if self.proxy.as_deref().is_some_and(ok)
                    && self.bypass.as_deref().is_none_or(ok) =>
            {
                Ok(self)
            }
            AccessType::NamedProxy => Err(ModelError::Other(
                "cấu hình proxy WinHTTP trong gói không hợp lệ".into(),
            )),
        }
    }
}

/// Đọc/ghi proxy WinHTTP của máy; test thay bằng bản giả (không đổi máy thật).
pub(crate) trait WinHttpProxy {
    fn get(&self) -> crate::Result<WinHttpConfig>;
    fn set(&self, config: &WinHttpConfig) -> crate::Result<()>;
}

/// Bọc `WinHttpGetDefaultProxyConfiguration`/`WinHttpSetDefaultProxyConfiguration`.
pub(crate) struct SystemWinHttp;

/// Chuỗi do WinHTTP cấp bằng `GlobalAlloc`: chép ra rồi `GlobalFree`.
fn take_global(p: PWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: non-null NUL-terminated UTF-16 string allocated by WinHTTP for the caller.
    let s = unsafe { p.to_string() }.ok();
    // SAFETY: the API documents GlobalFree for these strings; freed exactly once, after the read.
    let _ = unsafe { GlobalFree(Some(HGLOBAL(p.0.cast()))) };
    s.filter(|s| !s.is_empty())
}

impl WinHttpProxy for SystemWinHttp {
    fn get(&self) -> crate::Result<WinHttpConfig> {
        let mut info = WINHTTP_PROXY_INFO::default();
        // SAFETY: `info` is a valid out-struct; strings it receives are freed by `take_global`.
        unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) }
            .ctx("WinHttpGetDefaultProxyConfiguration")?;
        let proxy = take_global(info.lpszProxy);
        let bypass = take_global(info.lpszProxyBypass);
        match info.dwAccessType {
            WINHTTP_ACCESS_TYPE_NAMED_PROXY if proxy.is_some() => Ok(WinHttpConfig {
                access_type: AccessType::NamedProxy,
                proxy,
                bypass,
            }),
            WINHTTP_ACCESS_TYPE_NAMED_PROXY
            | WINHTTP_ACCESS_TYPE_NO_PROXY
            | WINHTTP_ACCESS_TYPE_DEFAULT_PROXY => Ok(WinHttpConfig::direct()),
            WINHTTP_ACCESS_TYPE(other) => Err(WinError::Invalid(format!(
                "kiểu proxy WinHTTP {other} chưa được hỗ trợ"
            ))),
        }
    }

    fn set(&self, config: &WinHttpConfig) -> crate::Result<()> {
        let wide = |s: &Option<String>| {
            s.as_ref()
                .map(|s| s.encode_utf16().chain([0]).collect::<Vec<u16>>())
        };
        let (mut proxy, mut bypass) = (wide(&config.proxy), wide(&config.bypass));
        let ptr =
            |v: &mut Option<Vec<u16>>| v.as_mut().map_or(PWSTR::null(), |v| PWSTR(v.as_mut_ptr()));
        let mut info = WINHTTP_PROXY_INFO {
            dwAccessType: match config.access_type {
                AccessType::NoProxy => WINHTTP_ACCESS_TYPE_NO_PROXY,
                AccessType::NamedProxy => WINHTTP_ACCESS_TYPE_NAMED_PROXY,
            },
            lpszProxy: ptr(&mut proxy),
            lpszProxyBypass: ptr(&mut bypass),
        };
        // SAFETY: strings are NUL-terminated buffers owned by `proxy`/`bypass`, alive for the call.
        unsafe { WinHttpSetDefaultProxyConfiguration(&mut info) }
            .ctx("WinHttpSetDefaultProxyConfiguration")
    }
}

// ---- WinINET (user) ----

/// Payload của mục WinINET:
///
/// ```json
/// { "values": [
///   { "key": "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "name": "ProxyEnable",
///     "value": { "type": 4, "data": "AQAAAA==" } },
///   { "key": "…\\Internet Settings", "name": "ProxyServer", "value": { "type": 1, "data": "<base64 UTF-16>" } } ] }
/// ```
/// Chỉ các value trong danh sách cho phép (`ProxyEnable`, `ProxyServer`, `ProxyOverride`,
/// `AutoConfigURL`, `Connections\DefaultConnectionSettings`); `value` luôn khác `null`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UserProxyPayload {
    pub values: Vec<RegEntry>,
}

/// `undo` trong `JournalAction::Setting { kind: Proxy, .. }`:
///
/// ```json
/// { "scope": "win_http", "previous": { "access_type": "no_proxy", "proxy": null, "bypass": null } }
/// { "scope": "user", "values": [{ "key": "…", "name": "ProxyServer", "value": null }] }
/// ```
/// `user`: giá trị trước khi ghi của từng value đã đổi (`null` = chưa có, hoàn tác = xóa), ghi
/// vào hive của `JournalEntry::user`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum ProxyUndo {
    WinHttp { previous: WinHttpConfig },
    User { values: Vec<RegEntry> },
}

/// Khóa và tên chuẩn của value nếu nằm trong danh sách cho phép với đúng kiểu.
fn allowed(key: &str, name: &str, vtype: u32) -> Option<(&'static str, &'static str)> {
    USER_VALUES
        .iter()
        .find(|(k, n, t)| {
            k.eq_ignore_ascii_case(key) && n.eq_ignore_ascii_case(name) && *t == vtype
        })
        .map(|(k, n, _)| (*k, *n))
}

/// Các value (tên, giá trị thô) của một khóa.
type Values = Vec<(String, RawValue)>;

/// Payload WinINET từ registry của một user; `values_of(khóa con)` trả mọi value của khóa đó.
/// `None` khi user không dùng proxy (không bật `ProxyEnable` và không có `AutoConfigURL`).
fn user_payload(
    values_of: &dyn Fn(&str) -> std::io::Result<Values>,
) -> std::io::Result<Option<UserProxyPayload>> {
    let mut values = Vec::new();
    for key in [INET, CONNECTIONS] {
        for (name, v) in values_of(key)? {
            if let Some((k, n)) = allowed(key, &name, v.vtype) {
                values.push(RegEntry {
                    key: k.into(),
                    name: n.into(),
                    value: Some(v),
                });
            }
        }
    }
    let get = |n: &str| {
        values
            .iter()
            .find(|e| e.name == n)
            .and_then(|e| e.value.as_ref())
    };
    let enabled = get("ProxyEnable").and_then(RawValue::as_dword) == Some(1);
    let pac = get("AutoConfigURL")
        .and_then(RawValue::as_string)
        .is_some_and(|s| !s.trim().is_empty());
    Ok((enabled || pac).then_some(UserProxyPayload { values }))
}

fn hive_values(hive: &UserHive, key: &str) -> std::io::Result<Values> {
    Ok(hive
        .values(key)?
        .into_iter()
        .map(|(n, v)| {
            (
                n,
                RawValue {
                    vtype: v.vtype as u32,
                    data: super::common::Blob(v.bytes.into_owned()),
                },
            )
        })
        .collect())
}

/// Báo WinINET của các tiến trình đọc lại cài đặt; lỗi bỏ qua (chỉ ảnh hưởng app đang chạy).
fn notify_wininet() {
    for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
        // SAFETY: these options take no buffer (null pointer, length 0) and a null handle.
        let _ = unsafe { InternetSetOptionW(None, option, None, 0) };
    }
}

// ---- collector ----

/// Thu proxy trên máy nguồn (chỉ đọc). Hai bản như `EnvCollector`: WinHTTP của máy (admin) và
/// WinINET của từng user.
pub struct ProxyCollector {
    system: bool,
}

impl ProxyCollector {
    pub fn system() -> Self {
        Self { system: true }
    }

    pub fn users() -> Self {
        Self { system: false }
    }
}

impl Collector for ProxyCollector {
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
        if self.system {
            let config = SystemWinHttp.get()?;
            if config.access_type == AccessType::NoProxy {
                return Ok(Vec::new());
            }
            return Ok(vec![collected(
                None,
                SettingKind::Proxy,
                SYSTEM_ITEM,
                &config,
            )?]);
        }
        let mut out = Vec::new();
        for user in users {
            let hive = UserHive::open(user)?;
            let payload = user_payload(&|k| hive_values(&hive, k))
                .ctx(format!("đọc cài đặt proxy của {}", user.account))?;
            if let Some(p) = payload {
                out.push(collected(
                    Some(user.sid.clone()),
                    SettingKind::Proxy,
                    USER_ITEM,
                    &p,
                )?);
            }
        }
        Ok(out)
    }
}

// ---- applier ----

/// Áp proxy: mục của máy → WinHTTP (agent, admin); mục của user → value WinINET trong HKCU của
/// phiên user đích. Máy đích đã giống → `Skipped`.
pub struct ProxyApplier {
    winhttp: Box<dyn WinHttpProxy>,
    reg: UserRegistry,
    notify: bool,
}

impl ProxyApplier {
    pub fn new() -> Self {
        Self {
            winhttp: Box::new(SystemWinHttp),
            reg: UserRegistry::machine(),
            notify: true,
        }
    }

    /// Áp mục của user vào hive của SID đích thay cho HKCU của tiến trình (tiến trình admin).
    pub fn for_target_hives() -> Self {
        Self {
            reg: UserRegistry::target_hives(),
            ..Self::new()
        }
    }

    fn record(
        journal: &mut dyn Journal,
        item: &Item,
        ctx: &ApplyContext,
        name: &str,
        undo: &ProxyUndo,
    ) -> Result<(), ModelError> {
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: target_user(item, ctx),
            action: JournalAction::Setting {
                kind: SettingKind::Proxy,
                name: name.into(),
                undo: encode(undo)?,
            },
        })
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Proxy)?;
        if item.owner.is_none() {
            let wanted =
                decode::<WinHttpConfig>(&s.payload, "proxy WinHTTP trong gói")?.validated()?;
            let current = self.winhttp.get()?;
            if current == wanted {
                return Ok((
                    ItemStatus::Skipped,
                    "máy mới đã có cấu hình proxy WinHTTP này".into(),
                ));
            }
            Self::record(
                journal,
                item,
                ctx,
                &s.name,
                &ProxyUndo::WinHttp { previous: current },
            )?;
            self.winhttp.set(&wanted)?;
            return Ok((
                ItemStatus::Done,
                "đã đặt proxy WinHTTP của máy theo máy cũ; cấu hình cũ được lưu để hoàn tác".into(),
            ));
        }

        let payload: UserProxyPayload = decode(&s.payload, "proxy của user trong gói")?;
        let mut wanted = Vec::with_capacity(payload.values.len());
        for e in payload.values {
            let canon = e
                .value
                .as_ref()
                .and_then(|v| allowed(&e.key, &e.name, v.vtype));
            let Some((key, name)) = canon else {
                return Err(ModelError::Other(
                    "dữ liệu proxy của user trong gói có mục không được phép".into(),
                ));
            };
            // Cả mục hỏng thì từ chối cả mục (không áp một nửa cấu hình proxy).
            if !e.value.as_ref().is_some_and(|v| well_formed(name, v)) {
                return Err(ModelError::Other(format!(
                    "giá trị {name} của proxy trong gói không hợp lệ"
                )));
            }
            wanted.push(RegEntry {
                key: key.into(),
                name: name.into(),
                value: e.value,
            });
        }
        let root = self.reg.for_apply(target_user(item, ctx).as_ref())?;
        let current = snapshot(&root, &wanted).ctx("đọc cài đặt proxy hiện tại")?;
        let diff = changed(&wanted, &current);
        if diff.is_empty() {
            return Ok((
                ItemStatus::Skipped,
                "máy mới đã có cài đặt proxy này".into(),
            ));
        }
        let previous: Vec<RegEntry> = current
            .into_iter()
            .zip(&wanted)
            .filter(|(c, w)| c.value != w.value)
            .map(|(c, _)| c)
            .collect();
        Self::record(
            journal,
            item,
            ctx,
            &s.name,
            &ProxyUndo::User { values: previous },
        )?;
        write_entries(&root, &diff).ctx("ghi cài đặt proxy")?;
        if self.notify && !self.reg.to_target_hive {
            notify_wininet();
        }
        Ok((
            ItemStatus::Done,
            "đã chép cài đặt proxy của user từ máy cũ; giá trị cũ được lưu để hoàn tác".into(),
        ))
    }
}

impl Default for ProxyApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl Applier for ProxyApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Proxy)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let r = self.apply_inner(item, ctx, journal);
        to_result(item, self.reg.hives.finish(r))
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        self.reg.hives.finish(self.undo_inner(entry))
    }
}

impl ProxyApplier {
    fn undo_inner(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Proxy)?;
        match decode::<ProxyUndo>(undo, "hoàn tác proxy")? {
            ProxyUndo::WinHttp { previous } => {
                if self.winhttp.get()? != previous {
                    self.winhttp.set(&previous)?;
                }
            }
            ProxyUndo::User { values } => {
                // Giá trị cũ của máy đích có thể khác kiểu, nhưng khóa/tên phải trong danh sách.
                let listed = |e: &RegEntry| {
                    USER_VALUES
                        .iter()
                        .any(|(k, n, _)| *k == e.key && *n == e.name)
                };
                if !values.iter().all(listed) {
                    return Err(ModelError::Other(
                        "bản ghi hoàn tác proxy có mục không được phép".into(),
                    ));
                }
                // Hive của SID đích (nạp nếu chưa đăng nhập, gỡ khi `root` drop), không phải HKCU
                // của tiến trình. Không báo WinINET: có thể đang ở phiên khác.
                let root = self.reg.for_undo(entry)?;
                write_entries(&root, &values).ctx("hoàn tác cài đặt proxy")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::super::common::testing::{RecJournal, TestKey};
    use super::super::hive::{FakeHive, UserHives};
    use super::*;
    use crate::TempDir;
    use tos_model::{ItemId, SettingItem, Sid};
    use winreg::RegKey;

    const SOURCE: &str = "S-1-5-21-1-1001";
    const TARGET: &str = "S-1-5-21-2-1002";

    #[derive(Default)]
    struct FakeWinHttp {
        config: RefCell<Option<WinHttpConfig>>,
        sets: RefCell<u32>,
    }

    impl WinHttpProxy for Rc<FakeWinHttp> {
        fn get(&self) -> crate::Result<WinHttpConfig> {
            Ok(self
                .config
                .borrow()
                .clone()
                .unwrap_or_else(WinHttpConfig::direct))
        }

        fn set(&self, config: &WinHttpConfig) -> crate::Result<()> {
            *self.sets.borrow_mut() += 1;
            *self.config.borrow_mut() = Some(config.clone());
            Ok(())
        }
    }

    fn item(payload: serde_json::Value, owner: Option<&str>) -> Item {
        Item {
            id: ItemId(9),
            group: "Mạng".into(),
            context: if owner.is_some() {
                RunContext::User
            } else {
                RunContext::Admin
            },
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Proxy,
                name: if owner.is_some() {
                    USER_ITEM
                } else {
                    SYSTEM_ITEM
                }
                .into(),
                payload,
                streams: vec![],
            }),
        }
    }

    fn ctx() -> ApplyContext {
        ApplyContext {
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
            ..Default::default()
        }
    }

    fn named(proxy: &str) -> WinHttpConfig {
        WinHttpConfig {
            access_type: AccessType::NamedProxy,
            proxy: Some(proxy.into()),
            bypass: Some("<local>".into()),
        }
    }

    /// HKCU của phiên user đích = `<tạm>\hkcu`; hive "đã nạp" của SID đích ở cùng chỗ.
    fn applier(tk: &TestKey, fake: &Rc<FakeWinHttp>) -> ProxyApplier {
        ProxyApplier {
            winhttp: Box::new(fake.clone()),
            reg: UserRegistry {
                to_target_hive: false,
                session: tk.key("hkcu"),
                hives: UserHives::fake(
                    [(
                        Sid(TARGET.into()),
                        FakeHive::Loaded(format!(r"{}\hkcu", tk.0)),
                    )]
                    .into(),
                ),
            },
            notify: false,
        }
    }

    #[test]
    fn winhttp_apply_skip_and_undo_twice() {
        let tk = TestKey::new("proxy-winhttp");
        let fake = Rc::new(FakeWinHttp::default());
        let a = applier(&tk, &fake);
        let mut journal = RecJournal::new(|| format!("{:?}", fake.config.borrow()));
        let want = named("proxy.test.invalid:8080");
        let r = a.apply(
            &item(encode(&want).unwrap(), None),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(fake.get().unwrap(), want);
        assert_eq!(journal.entries.len(), 1);
        let (entry, at_record) = &journal.entries[0].clone();
        assert_eq!(at_record, "None", "journal phải ghi trước khi sửa");
        assert_eq!((entry.owner.as_str(), entry.user.as_ref()), (NAME, None));

        let r = a.apply(
            &item(encode(&want).unwrap(), None),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Skipped);
        assert_eq!(journal.entries.len(), 1);

        for _ in 0..2 {
            a.undo(entry).unwrap();
            assert_eq!(fake.get().unwrap(), WinHttpConfig::direct());
        }
        assert_eq!(*fake.sets.borrow(), 2, "lần hoàn tác thứ hai không cần ghi");
    }

    #[test]
    fn winhttp_rejects_bad_payload_without_touching() {
        let tk = TestKey::new("proxy-winhttp-bad");
        let fake = Rc::new(FakeWinHttp::default());
        let a = applier(&tk, &fake);
        let mut journal = RecJournal::new(String::new);
        for bad in [
            serde_json::json!({ "access_type": "test-secret", "proxy": "test-secret" }),
            serde_json::json!({ "access_type": "named_proxy", "proxy": null, "bypass": null }),
            serde_json::json!({ "access_type": "named_proxy", "proxy": "a\r\nb", "bypass": null }),
        ] {
            let r = a.apply(&item(bad, None), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed);
            assert!(!r.message.unwrap().contains("test-secret"));
        }
        assert!(journal.entries.is_empty());
        assert_eq!(*fake.sets.borrow(), 0);
    }

    fn sz_entry(key: &str, name: &str, v: &str) -> RegEntry {
        RegEntry {
            key: key.into(),
            name: name.into(),
            value: Some(RawValue::sz(v)),
        }
    }

    fn read_all(root: &RegKey) -> Vec<RegEntry> {
        let probe: Vec<RegEntry> = USER_VALUES
            .iter()
            .map(|(k, n, _)| RegEntry {
                key: (*k).into(),
                name: (*n).into(),
                value: None,
            })
            .collect();
        snapshot(root, &probe).unwrap()
    }

    #[test]
    fn user_proxy_apply_then_undo_into_target_hive() {
        let tk = TestKey::new("proxy-user");
        let fake = Rc::new(FakeWinHttp::default());
        let a = applier(&tk, &fake);
        let session = tk.key("hkcu");
        // Máy đích: có ProxyServer khác, có value lạ không được đụng.
        let (inet, _) = session.create_subkey(INET).unwrap();
        super::super::common::write_raw(&inet, "ProxyServer", &RawValue::sz("old:1")).unwrap();
        super::super::common::write_raw(&inet, "Other", &RawValue::dword(5)).unwrap();
        let before = read_all(&session);

        let payload = UserProxyPayload {
            values: vec![
                RegEntry {
                    key: INET.into(),
                    name: "ProxyEnable".into(),
                    value: Some(RawValue::dword(1)),
                },
                sz_entry(INET, "ProxyServer", "proxy.test.invalid:3128"),
                sz_entry(&INET.to_lowercase(), "proxyoverride", "<local>"),
                sz_entry(
                    INET,
                    "AutoConfigURL",
                    "http://pac.test.invalid/?token=test-secret",
                ),
            ],
        };
        let mut journal = RecJournal::new(|| format!("{:?}", read_all(&tk.key("hkcu"))));
        let it = item(encode(&payload).unwrap(), Some(SOURCE));
        let r = a.apply(&it, None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(!r.message.unwrap().contains("test-secret"));
        let after = read_all(&session);
        assert_eq!(after[0].value, Some(RawValue::dword(1)));
        assert_eq!(
            after[1].value.as_ref().unwrap().as_string().unwrap(),
            "proxy.test.invalid:3128"
        );
        assert_eq!(after[2].value, Some(RawValue::sz("<local>")));
        assert_eq!(after[4].value, None, "không có trong gói thì không đụng");

        let (entry, at_record) = &journal.entries[0].clone();
        assert_eq!(
            *at_record,
            format!("{before:?}"),
            "journal phải ghi trước khi sửa"
        );
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        assert!(!format!("{entry:?}").contains("test-secret"));

        let r = a.apply(&it, None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Skipped);
        assert_eq!(journal.entries.len(), 1);

        for _ in 0..2 {
            a.undo(entry).unwrap();
            assert_eq!(read_all(&session), before);
        }
        let other: u32 = inet.get_value("Other").unwrap();
        assert_eq!(other, 5);

        let mut orphan = entry.clone();
        orphan.user = None;
        assert!(a.undo(&orphan).is_err(), "thiếu SID đích: không đoán HKCU");
    }

    #[test]
    fn for_target_hives_writes_target_hive_not_process_hkcu() {
        let tk = TestKey::new("proxy-target-hive");
        let fake = Rc::new(FakeWinHttp::default());
        let mut a = applier(&tk, &fake);
        // Tiến trình admin: HKCU của nó là `<tạm>\hkcu`; hive của SID đích ở `<tạm>\target`.
        a.reg.to_target_hive = true;
        a.reg.hives = UserHives::fake(
            [(
                Sid(TARGET.into()),
                FakeHive::Loaded(format!(r"{}\target", tk.0)),
            )]
            .into(),
        );
        let payload = UserProxyPayload {
            values: vec![sz_entry(INET, "ProxyServer", "proxy.test.invalid:3128")],
        };
        let mut journal = RecJournal::new(String::new);
        let it = item(encode(&payload).unwrap(), Some(SOURCE));
        let r = a.apply(&it, None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let target = tk.key("target");
        let inet = target.open_subkey(INET).unwrap();
        let v: String = inet.get_value("ProxyServer").unwrap();
        assert_eq!(v, "proxy.test.invalid:3128");
        assert!(
            tk.key("hkcu").open_subkey(INET).is_err(),
            "không ghi vào HKCU của tiến trình admin"
        );
        let entry = journal.entries[0].0.clone();
        a.undo(&entry).unwrap();
        let after: std::io::Result<String> =
            target.open_subkey(INET).unwrap().get_value("ProxyServer");
        assert!(after.is_err(), "hoàn tác xóa value đã tạo trong hive đích");
    }

    #[test]
    fn user_proxy_rejects_values_outside_allowlist() {
        let tk = TestKey::new("proxy-user-bad");
        let fake = Rc::new(FakeWinHttp::default());
        let a = applier(&tk, &fake);
        let mut journal = RecJournal::new(String::new);
        for payload in [
            UserProxyPayload {
                values: vec![sz_entry(r"Software\Evil", "ProxyServer", "x")],
            },
            UserProxyPayload {
                // Đúng tên, sai kiểu.
                values: vec![sz_entry(INET, "ProxyEnable", "1")],
            },
            UserProxyPayload {
                values: vec![RegEntry {
                    key: INET.into(),
                    name: "ProxyServer".into(),
                    value: None,
                }],
            },
        ] {
            let r = a.apply(
                &item(encode(&payload).unwrap(), Some(SOURCE)),
                None,
                &ctx(),
                &mut journal,
            );
            assert_eq!(r.status, ItemStatus::Failed);
        }
        let corrupt = serde_json::json!({ "values": [{ "key": "test-secret", "name": 1 }] });
        let r = a.apply(&item(corrupt, Some(SOURCE)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap().contains("test-secret"));
        assert!(journal.entries.is_empty());
        assert!(
            tk.key("hkcu").open_subkey(INET).is_err(),
            "không được ghi gì"
        );
    }

    /// Value đúng tên/kiểu nhưng dữ liệu hỏng hoặc quá trần: Failed cả mục, không journal, không ghi.
    #[test]
    fn user_proxy_rejects_malformed_or_oversized_values() {
        let tk = TestKey::new("proxy-user-size");
        let fake = Rc::new(FakeWinHttp::default());
        let a = applier(&tk, &fake);
        let mut journal = RecJournal::new(String::new);
        let raw = |vtype, data: Vec<u8>| RawValue {
            vtype,
            data: super::super::common::Blob(data),
        };
        let enable = RegEntry {
            key: INET.into(),
            name: "ProxyEnable".into(),
            value: Some(RawValue::dword(1)),
        };
        let bad_values = [
            // SZ không kết thúc NUL / số byte lẻ.
            RegEntry {
                key: INET.into(),
                name: "ProxyServer".into(),
                value: Some(raw(REG_SZ, b"ab".to_vec())),
            },
            RegEntry {
                key: INET.into(),
                name: "ProxyServer".into(),
                value: Some(raw(REG_SZ, vec![0x61, 0, 0])),
            },
            // DWORD sai độ dài.
            RegEntry {
                key: INET.into(),
                name: "ProxyEnable".into(),
                value: Some(raw(REG_DWORD, vec![1, 0])),
            },
            // Chuỗi quá MAX_PROXY_TEXT ký tự (vẫn dưới trần byte).
            sz_entry(INET, "AutoConfigURL", &"a".repeat(MAX_PROXY_TEXT + 1)),
            // Ký tự điều khiển / NUL ở giữa.
            sz_entry(INET, "ProxyOverride", "<local>\r\nx"),
            sz_entry(INET, "ProxyServer", "a\0b"),
            // Quá trần byte.
            RegEntry {
                key: CONNECTIONS.into(),
                name: "DefaultConnectionSettings".into(),
                value: Some(raw(REG_BINARY, vec![0; MAX_CONNECTION_SETTINGS_BYTES + 1])),
            },
        ];
        for bad in bad_values {
            let payload = UserProxyPayload {
                values: vec![enable.clone(), bad],
            };
            let r = a.apply(
                &item(encode(&payload).unwrap(), Some(SOURCE)),
                None,
                &ctx(),
                &mut journal,
            );
            assert_eq!(r.status, ItemStatus::Failed);
        }
        assert!(journal.entries.is_empty());
        assert!(
            tk.key("hkcu").open_subkey(INET).is_err(),
            "không được ghi gì"
        );
        // Đúng trần thì nhận.
        let ok = UserProxyPayload {
            values: vec![
                enable,
                sz_entry(INET, "AutoConfigURL", &"a".repeat(MAX_PROXY_TEXT)),
                RegEntry {
                    key: CONNECTIONS.into(),
                    name: "DefaultConnectionSettings".into(),
                    value: Some(raw(REG_BINARY, vec![0; MAX_CONNECTION_SETTINGS_BYTES])),
                },
            ],
        };
        let r = a.apply(
            &item(encode(&ok).unwrap(), Some(SOURCE)),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    }

    /// Thu WinINET từ bản chép NTUSER.DAT giả; user không dùng proxy → không mục.
    #[test]
    fn collects_user_proxy_from_hive_copy() {
        let dir = TempDir::new("tos-test-proxyhive").unwrap();
        let path = dir.0.join("NTUSER.DAT");
        {
            let hive = RegKey::load_app_key(&path, false).unwrap();
            let (inet, _) = hive.create_subkey(INET).unwrap();
            inet.set_value("ProxyEnable", &1u32).unwrap();
            inet.set_value("ProxyServer", &"proxy.test.invalid:8080")
                .unwrap();
            inet.set_value("UserAgent", &"x").unwrap();
            // Sai kiểu: không thu.
            inet.set_value("ProxyOverride", &7u32).unwrap();
            let (conn, _) = hive.create_subkey(CONNECTIONS).unwrap();
            super::super::common::write_raw(
                &conn,
                "DefaultConnectionSettings",
                &RawValue {
                    vtype: REG_BINARY,
                    data: super::super::common::Blob(vec![0x46, 0, 0, 0]),
                },
            )
            .unwrap();
        }
        let hive = UserHive::load_copy(&path).unwrap();
        let p = user_payload(&|k| hive_values(&hive, k)).unwrap().unwrap();
        let names: Vec<_> = p.values.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            ["ProxyEnable", "ProxyServer", "DefaultConnectionSettings"]
        );
        assert_eq!(p.values[0].value, Some(RawValue::dword(1)));
        assert_eq!(p.values[2].key, CONNECTIONS);
        drop(hive);

        let off = user_payload(&|k| {
            Ok(if k == INET {
                vec![
                    ("ProxyEnable".into(), RawValue::dword(0)),
                    ("ProxyServer".into(), RawValue::sz("stale:1")),
                ]
            } else {
                vec![]
            })
        })
        .unwrap();
        assert_eq!(off, None);
        let pac = user_payload(&|k| {
            Ok(if k == INET {
                vec![(
                    "AutoConfigURL".into(),
                    RawValue::sz("http://pac.test.invalid"),
                )]
            } else {
                vec![]
            })
        })
        .unwrap();
        assert!(pac.is_some());
    }

    /// Chỉ đọc cấu hình WinHTTP thật của máy chạy test, không ghi.
    #[test]
    fn reads_system_winhttp_config() {
        let c = SystemWinHttp.get().unwrap();
        assert_eq!(c.access_type == AccessType::NamedProxy, c.proxy.is_some());
        assert_eq!(ProxyCollector::system().context(), RunContext::Admin);
        assert_eq!(ProxyCollector::users().context(), RunContext::User);
        assert_eq!(
            serde_json::to_value(SettingKind::Proxy).unwrap(),
            serde_json::json!(NAME)
        );
        assert!(!format!("{:?}", RawValue::sz("test-secret")).contains("test-secret"));
    }
}
