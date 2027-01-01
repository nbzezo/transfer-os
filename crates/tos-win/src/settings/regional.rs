//! Vùng, định dạng, ngôn ngữ, bộ gõ (của user) và múi giờ (của máy), P2-6.
//!
//! - Mục user (`owner = SID nguồn`, `RunContext::User`), một mục mỗi user, tên
//!   [`USER_ITEM_NAME`]: value trong hive theo danh sách cho phép ([`is_allowed`]): định dạng
//!   `Control Panel\International`, vị trí `Geo`, danh sách ngôn ngữ và bộ gõ `User Profile`,
//!   bàn phím `Keyboard Layout\Preload`/`Substitutes`, ngôn ngữ hiển thị `PreferredUILanguages`.
//!   Áp vào HKCU của phiên user đích; hoàn tác vào hive của SID đích. Nhiều thay đổi (ngôn ngữ, bộ
//!   gõ) chỉ có hiệu lực đầy đủ sau khi đăng nhập lại.
//! - Ngôn ngữ hiển thị cần gói ngôn ngữ đã cài trên máy đích (`MUI\UILanguages`); chưa có thì
//!   không ghi value đó và báo việc làm tay.
//! - Mục máy (`owner = None`, `RunContext::Admin`), tên [`TIME_ZONE_ITEM_NAME`]: múi giờ, đọc/ghi
//!   bằng `GetDynamicTimeZoneInformation`/`SetDynamicTimeZoneInformation` (cần
//!   `SeTimeZonePrivilege`), dữ liệu múi giờ lấy từ registry `Time Zones` của **máy đích**.
//! - Không chuyển: locale hệ thống (chương trình không Unicode, cần khởi động lại), tự đặt múi giờ.

use std::io;

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};
use windows::Win32::Foundation::{GetLastError, SYSTEMTIME};
use windows::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation, SetDynamicTimeZoneInformation,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::{RegKey, RegValue};

use super::common::{
    Blob, RawValue, RegEntry, UserRegistry, broadcast_setting_change, changed, collected, decode,
    encode, read_raw, setting_of, snapshot, target_user, to_result, undo_of, write_entries,
};
use crate::profile::UserHive;
use crate::{Ctx, Result, WinError};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::Regional`.
pub const NAME: &str = "regional";

pub const USER_ITEM_NAME: &str = "Vùng, định dạng, ngôn ngữ và bộ gõ";
pub const TIME_ZONE_ITEM_NAME: &str = "Múi giờ";

const INTL: &str = r"Control Panel\International";
const GEO: &str = r"Control Panel\International\Geo";
const USER_PROFILE: &str = r"Control Panel\International\User Profile";
const PRELOAD: &str = r"Keyboard Layout\Preload";
const SUBSTITUTES: &str = r"Keyboard Layout\Substitutes";
const DESKTOP: &str = r"Control Panel\Desktop";
const UI_LANGUAGES_VALUE: &str = "PreferredUILanguages";

const MUI_LANGUAGES: &str = r"SYSTEM\CurrentControlSet\Control\MUI\UILanguages";
const TIME_ZONES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones";

const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;
/// Trần độ dài dữ liệu một value trong payload.
const MAX_VALUE: usize = 4 * 1024;

/// Value REG_SZ chuyển được dưới `Control Panel\International`.
const INTL_VALUES: &[&str] = &[
    "Locale",
    "LocaleName",
    "s1159",
    "s2359",
    "sCountry",
    "sCurrency",
    "sDate",
    "sDecimal",
    "sGrouping",
    "sLanguage",
    "sList",
    "sLongDate",
    "sMonDecimalSep",
    "sMonGrouping",
    "sMonThousandSep",
    "sNativeDigits",
    "sNegativeSign",
    "sPositiveSign",
    "sShortDate",
    "sThousand",
    "sTime",
    "sTimeFormat",
    "sShortTime",
    "sYearMonth",
    "iCalendarType",
    "iCountry",
    "iCurrDigits",
    "iCurrency",
    "iDate",
    "iDigits",
    "iFirstDayOfWeek",
    "iFirstWeekOfYear",
    "iLZero",
    "iMeasure",
    "iNegCurr",
    "iNegNumber",
    "iPaperSize",
    "iTime",
    "iTimePrefix",
    "iTLZero",
    "NumShape",
];

/// DWORD chuyển được dưới `User Profile`.
const USER_PROFILE_DWORDS: &[&str] = &[
    "ShowAutoCorrection",
    "ShowTextPrediction",
    "ShowCasing",
    "ShowShiftLock",
];

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Thẻ ngôn ngữ BCP 47 (`vi`, `en-US`, `zh-Hans-CN`): chữ/số/`-`, ≤ 40 ký tự.
pub(crate) fn is_lang_tag(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_guid_braced(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && s[1..37].split('-').map(str::len).eq([8, 4, 4, 4, 12])
        && s[1..37].bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
}

/// Tên value bộ gõ dưới `User Profile\<thẻ>`: `042A:0000042A` (bàn phím) hoặc
/// `0411:{GUID}{GUID}` (IME/TSF).
fn is_input_method(name: &str) -> bool {
    let Some((lang, rest)) = name.split_once(':') else {
        return false;
    };
    is_hex(lang, 4)
        && (is_hex(rest, 8)
            || (rest.len() == 76 && is_guid_braced(&rest[..38]) && is_guid_braced(&rest[38..])))
}

/// Chuỗi REG_SZ đúng 8 chữ số hex (KLID).
fn is_klid_value(v: &RawValue) -> bool {
    v.vtype == REG_SZ && v.as_string().is_some_and(|s| is_hex(&s, 8))
}

/// Value user được chuyển: so tên khóa không phân biệt hoa thường, kiểm cả kiểu và (với bàn
/// phím) dữ liệu. Manifest là dữ liệu không tin cậy nên applier kiểm lại bằng hàm này.
pub fn is_allowed(key: &str, name: &str, v: &RawValue) -> bool {
    let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    if eq(key, INTL) {
        v.vtype == REG_SZ && INTL_VALUES.iter().any(|n| eq(n, name))
    } else if eq(key, GEO) {
        v.vtype == REG_SZ && (eq(name, "Nation") || eq(name, "Name"))
    } else if eq(key, USER_PROFILE) {
        (eq(name, "Languages") && v.vtype == REG_MULTI_SZ)
            || (v.vtype == REG_DWORD && USER_PROFILE_DWORDS.iter().any(|n| eq(n, name)))
    } else if let Some(tag) = key
        .get(..USER_PROFILE.len() + 1)
        .filter(|head| eq(head, &format!(r"{USER_PROFILE}\")))
        .map(|_| &key[USER_PROFILE.len() + 1..])
    {
        is_lang_tag(tag)
            && ((v.vtype == REG_DWORD && is_input_method(name))
                || (v.vtype == REG_SZ && eq(name, "CachedLanguageName")))
    } else if eq(key, PRELOAD) {
        let n = name.parse::<u32>();
        n.is_ok_and(|n| (1..=99).contains(&n) && n.to_string() == name) && is_klid_value(v)
    } else if eq(key, SUBSTITUTES) {
        is_hex(name, 8) && is_klid_value(v)
    } else if eq(key, DESKTOP) {
        eq(name, UI_LANGUAGES_VALUE) && v.vtype == REG_MULTI_SZ
    } else {
        false
    }
}

/// Các chuỗi của REG_MULTI_SZ (bỏ chuỗi rỗng); kiểu khác → rỗng.
fn multi_sz(v: &RawValue) -> Vec<String> {
    if v.vtype != REG_MULTI_SZ {
        return Vec::new();
    }
    let units: Vec<u16> = v
        .data
        .0
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    String::from_utf16_lossy(&units)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Payload mục user:
///
/// ```json
/// { "values": [
///   { "key": "Control Panel\\International", "name": "sShortDate",
///     "value": { "type": 1, "data": "<base64 UTF-16LE>" } },
///   { "key": "Keyboard Layout\\Preload", "name": "1", "value": { "type": 1, "data": "..." } }
/// ] }
/// ```
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RegionalPayload {
    pub values: Vec<RegEntry>,
}

/// Payload mục máy và trạng thái múi giờ:
///
/// ```json
/// { "time_zone": "SE Asia Standard Time", "dynamic_dst_disabled": false }
/// ```
/// - `time_zone`: tên khóa dưới `HKLM\…\Time Zones` (không dịch theo ngôn ngữ máy).
/// - `dynamic_dst_disabled`: tắt "tự chỉnh giờ mùa hè".
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TimeZoneState {
    pub time_zone: String,
    pub dynamic_dst_disabled: bool,
}

impl TimeZoneState {
    fn same_as(&self, other: &Self) -> bool {
        self.time_zone.eq_ignore_ascii_case(&other.time_zone)
            && self.dynamic_dst_disabled == other.dynamic_dst_disabled
    }
}

/// Tên khóa múi giờ hợp lệ: chữ/số/khoảng trắng/`.-()+`, 1..=127 ký tự (giới hạn của API).
pub(crate) fn is_time_zone_key(s: &str) -> bool {
    (1..=127).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " .-()+".contains(c))
        && !s.trim().is_empty()
}

/// `JournalAction::Setting.undo`:
///
/// ```json
/// { "type": "user", "values": [{ "key": "Keyboard Layout\\Preload", "name": "3", "value": null }] }
/// { "type": "time_zone", "previous": { "time_zone": "UTC", "dynamic_dst_disabled": false } }
/// ```
/// `values`: giá trị trước khi ghi của mọi value bị ghi hoặc xóa (`null` = chưa có).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RegionalUndo {
    User { values: Vec<RegEntry> },
    TimeZone { previous: TimeZoneState },
}

// ---- múi giờ ----

/// Đọc/đặt múi giờ của máy. Bản thật [`SystemTimeZone`]; test dùng bản giả (không đổi máy thật).
pub(crate) trait TimeZoneApi {
    fn current(&self) -> Result<TimeZoneState>;
    /// Máy này có múi giờ `key` trong registry `Time Zones`.
    fn exists(&self, key: &str) -> bool;
    fn set(&self, state: &TimeZoneState) -> Result<()>;
}

/// Múi giờ thật của máy.
pub(crate) struct SystemTimeZone;

fn wide_to_string(w: &[u16]) -> String {
    let len = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..len])
}

/// Chép `s` vào mảng UTF-16 cố định, cắt bớt để còn NUL cuối.
fn fill_wide<const N: usize>(dst: &mut [u16; N], s: &str) {
    for (d, c) in dst.iter_mut().zip(s.encode_utf16().take(N - 1)) {
        *d = c;
    }
}

/// `REG_TZI_FORMAT` (44 byte): Bias, StandardBias, DaylightBias (i32) + StandardDate,
/// DaylightDate (SYSTEMTIME, 8 × u16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tzi {
    bias: i32,
    standard_bias: i32,
    daylight_bias: i32,
    standard_date: [u16; 8],
    daylight_date: [u16; 8],
}

pub(crate) fn parse_tzi(b: &[u8]) -> Option<Tzi> {
    if b.len() != 44 {
        return None;
    }
    let i = |o: usize| i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let st =
        |o: usize| std::array::from_fn(|k| u16::from_le_bytes([b[o + 2 * k], b[o + 2 * k + 1]]));
    Some(Tzi {
        bias: i(0),
        standard_bias: i(4),
        daylight_bias: i(8),
        standard_date: st(12),
        daylight_date: st(28),
    })
}

fn systemtime(f: [u16; 8]) -> SYSTEMTIME {
    SYSTEMTIME {
        wYear: f[0],
        wMonth: f[1],
        wDayOfWeek: f[2],
        wDay: f[3],
        wHour: f[4],
        wMinute: f[5],
        wSecond: f[6],
        wMilliseconds: f[7],
    }
}

/// Dựng `DYNAMIC_TIME_ZONE_INFORMATION` cho `state` từ registry `Time Zones` của máy này
/// (chỉ đọc). `root`: gốc HKLM (test có thể trỏ chỗ khác).
fn dynamic_info(root: &RegKey, state: &TimeZoneState) -> Result<DYNAMIC_TIME_ZONE_INFORMATION> {
    let what = format!("đọc múi giờ {}", state.time_zone);
    let key = root
        .open_subkey_with_flags(format!(r"{TIME_ZONES}\{}", state.time_zone), KEY_READ)
        .ctx(what.clone())?;
    let tzi = read_raw(&key, "TZI")
        .ctx(what.clone())?
        .and_then(|v| parse_tzi(&v.data.0))
        .ok_or_else(|| WinError::Invalid(format!("{what}: thiếu hoặc hỏng TZI")))?;
    let text = |n: &str| key.get_value::<String, _>(n).unwrap_or_default();
    let mut d = DYNAMIC_TIME_ZONE_INFORMATION {
        Bias: tzi.bias,
        StandardDate: systemtime(tzi.standard_date),
        StandardBias: tzi.standard_bias,
        DaylightDate: systemtime(tzi.daylight_date),
        DaylightBias: tzi.daylight_bias,
        DynamicDaylightTimeDisabled: state.dynamic_dst_disabled,
        ..Default::default()
    };
    fill_wide(&mut d.StandardName, &text("Std"));
    fill_wide(&mut d.DaylightName, &text("Dlt"));
    fill_wide(&mut d.TimeZoneKeyName, &state.time_zone);
    Ok(d)
}

impl TimeZoneApi for SystemTimeZone {
    fn current(&self) -> Result<TimeZoneState> {
        let mut d = DYNAMIC_TIME_ZONE_INFORMATION::default();
        // SAFETY: `d` is a valid, writable DYNAMIC_TIME_ZONE_INFORMATION.
        let id = unsafe { GetDynamicTimeZoneInformation(&mut d) };
        if id == u32::MAX {
            // SAFETY: reads this thread's last-error value, set by the call just above.
            let err = unsafe { GetLastError() };
            return Err(WinError::Api {
                what: "GetDynamicTimeZoneInformation".into(),
                source: err.into(),
            });
        }
        Ok(TimeZoneState {
            time_zone: wide_to_string(&d.TimeZoneKeyName),
            dynamic_dst_disabled: d.DynamicDaylightTimeDisabled,
        })
    }

    fn exists(&self, key: &str) -> bool {
        is_time_zone_key(key)
            && RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(format!(r"{TIME_ZONES}\{key}"), KEY_READ)
                .is_ok()
    }

    fn set(&self, state: &TimeZoneState) -> Result<()> {
        let d = dynamic_info(&RegKey::predef(HKEY_LOCAL_MACHINE), state)?;
        crate::privilege::enable_privileges(&["SeTimeZonePrivilege"])?;
        // SAFETY: `d` is a fully initialised DYNAMIC_TIME_ZONE_INFORMATION alive for the call.
        unsafe { SetDynamicTimeZoneInformation(&d) }.ctx(format!("đặt múi giờ {}", state.time_zone))
    }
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

/// Value cho phép của một user. `values_of(khóa)`: value của khóa (thiếu → rỗng);
/// `subkeys_of(khóa)`: tên khóa con.
fn gather_user(
    values_of: &ValuesOf,
    subkeys_of: &dyn Fn(&str) -> Vec<String>,
) -> io::Result<Vec<RegEntry>> {
    let mut keys: Vec<String> = [INTL, GEO, USER_PROFILE]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut tags: Vec<String> = subkeys_of(USER_PROFILE)
        .into_iter()
        .filter(|t| is_lang_tag(t))
        .collect();
    tags.sort();
    keys.extend(tags.iter().map(|t| format!(r"{USER_PROFILE}\{t}")));
    keys.extend(
        [PRELOAD, SUBSTITUTES, DESKTOP]
            .iter()
            .map(|s| s.to_string()),
    );
    let mut out = Vec::new();
    for key in keys {
        let mut values = values_of(&key)?;
        values.sort_by(|a, b| a.0.cmp(&b.0));
        out.extend(
            values
                .into_iter()
                .filter(|(name, v)| is_allowed(&key, name, v))
                .map(|(name, v)| RegEntry {
                    key: key.clone(),
                    name,
                    value: Some(v),
                }),
        );
    }
    Ok(out)
}

fn collect_user(hive: &UserHive, user: &UserProfile) -> Result<Vec<RegEntry>> {
    gather_user(
        &|key| {
            Ok(hive
                .values(key)?
                .iter()
                .map(|(n, v)| (n.clone(), to_raw(v)))
                .collect())
        },
        &|key| hive.subkeys(key),
    )
    .ctx(format!("đọc vùng và ngôn ngữ của {}", user.account))
}

/// Thu vùng/ngôn ngữ/bộ gõ của user (`users()`) hoặc múi giờ của máy (`system()`). Chỉ đọc.
pub struct RegionalCollector {
    system: bool,
}

impl RegionalCollector {
    /// Múi giờ của máy; `owner = None`.
    pub fn system() -> Self {
        Self { system: true }
    }

    /// Vùng, định dạng, ngôn ngữ, bộ gõ của từng user; `owner = SID`. Đọc hive user khác cần admin.
    pub fn users() -> Self {
        Self { system: false }
    }
}

impl Collector for RegionalCollector {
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

    fn collect(&self, users: &[UserProfile]) -> std::result::Result<Vec<Collected>, ModelError> {
        if self.system {
            let tz = SystemTimeZone.current()?;
            if !is_time_zone_key(&tz.time_zone) {
                return Ok(Vec::new());
            }
            return Ok(vec![collected(
                None,
                SettingKind::Regional,
                TIME_ZONE_ITEM_NAME,
                &tz,
            )?]);
        }
        let mut out = Vec::new();
        for user in users {
            let hive = UserHive::open(user)?;
            let values = collect_user(&hive, user)?;
            if !values.is_empty() {
                out.push(collected(
                    Some(user.sid.clone()),
                    SettingKind::Regional,
                    USER_ITEM_NAME,
                    &RegionalPayload { values },
                )?);
            }
        }
        Ok(out)
    }
}

// ---- applier ----

/// Áp vùng/ngôn ngữ (mục user, trong phiên user đích) và múi giờ (mục máy, agent admin).
pub struct RegionalApplier {
    reg: UserRegistry,
    /// Gốc + đường dẫn khóa `MUI\UILanguages` của máy đích (gói ngôn ngữ đã cài).
    mui: (RegKey, String),
    tz: Box<dyn TimeZoneApi>,
    notify: bool,
}

impl Default for RegionalApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl RegionalApplier {
    pub fn new() -> Self {
        Self {
            reg: UserRegistry::machine(),
            mui: (RegKey::predef(HKEY_LOCAL_MACHINE), MUI_LANGUAGES.into()),
            tz: Box::new(SystemTimeZone),
            notify: true,
        }
    }

    /// Áp phần của user vào hive của SID đích thay cho HKCU của tiến trình (dùng trong tiến trình
    /// admin: agent, `tos-cli`). User đang đăng nhập thấy thay đổi sau khi đăng nhập lại.
    pub fn for_target_hives() -> Self {
        Self {
            reg: UserRegistry::target_hives(),
            ..Self::new()
        }
    }

    fn ui_language_installed(&self, tag: &str) -> bool {
        is_lang_tag(tag)
            && self
                .mui
                .0
                .open_subkey_with_flags(format!(r"{}\{tag}", self.mui.1), KEY_READ)
                .is_ok()
    }

    fn apply_user(
        &self,
        item: &Item,
        name: &str,
        payload: &serde_json::Value,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> std::result::Result<(ItemStatus, String), ModelError> {
        let payload: RegionalPayload = decode(payload, "vùng và ngôn ngữ trong gói")?;
        let mut wanted: Vec<RegEntry> = payload
            .values
            .into_iter()
            .filter(|e| {
                e.value
                    .as_ref()
                    .is_some_and(|v| is_allowed(&e.key, &e.name, v) && v.is_well_formed(MAX_VALUE))
            })
            .collect();

        // Ngôn ngữ hiển thị chưa có gói trên máy đích: không ghi, báo làm tay.
        let mut manual = None;
        if let Some(i) = wanted.iter().position(|e| {
            e.key.eq_ignore_ascii_case(DESKTOP) && e.name.eq_ignore_ascii_case(UI_LANGUAGES_VALUE)
        }) {
            let tags = wanted[i].value.as_ref().map(multi_sz).unwrap_or_default();
            let missing: Vec<&String> = tags
                .iter()
                .filter(|t| !self.ui_language_installed(t))
                .collect();
            if !missing.is_empty() || tags.is_empty() {
                wanted.remove(i);
                if !missing.is_empty() {
                    let list: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                    manual = Some(format!(
                        "Ngôn ngữ hiển thị {} chưa cài trên máy mới: vào Cài đặt > Thời gian và \
                         ngôn ngữ > Ngôn ngữ và vùng để thêm gói ngôn ngữ rồi chọn làm ngôn ngữ \
                         hiển thị.",
                        list.join(", ")
                    ));
                }
            }
        }

        let root = self.reg.for_apply(target_user(item, ctx).as_ref())?;
        let root = &*root;
        // Danh sách bàn phím phải khớp nguồn: value Preload thừa trên máy đích bị xóa.
        if wanted.iter().any(|e| e.key.eq_ignore_ascii_case(PRELOAD)) {
            let existing: Vec<String> = match root.open_subkey_with_flags(PRELOAD, KEY_READ) {
                Ok(k) => k
                    .enum_values()
                    .map(|r| r.map(|(n, _)| n))
                    .collect::<io::Result<_>>()
                    .ctx("đọc danh sách bàn phím hiện tại")?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(e) => {
                    return Err(WinError::Io {
                        what: "mở danh sách bàn phím".into(),
                        source: e,
                    }
                    .into());
                }
            };
            for n in existing {
                let keep = wanted.iter().any(|e| {
                    e.key.eq_ignore_ascii_case(PRELOAD) && e.name.eq_ignore_ascii_case(&n)
                });
                if !keep {
                    wanted.push(RegEntry {
                        key: PRELOAD.into(),
                        name: n,
                        value: None,
                    });
                }
            }
        }

        let current = snapshot(root, &wanted).ctx("đọc vùng và ngôn ngữ hiện tại")?;
        let writes = changed(&wanted, &current);
        if writes.is_empty() {
            return Ok(match manual {
                Some(m) => (ItemStatus::Manual, m),
                None => (
                    ItemStatus::Skipped,
                    "máy mới đã có cùng vùng, định dạng, ngôn ngữ và bộ gõ".into(),
                ),
            });
        }
        let previous = snapshot(root, &writes).ctx("đọc vùng và ngôn ngữ hiện tại")?;
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: target_user(item, ctx),
            action: JournalAction::Setting {
                kind: SettingKind::Regional,
                name: name.into(),
                undo: encode(&RegionalUndo::User { values: previous })?,
            },
        })?;
        write_entries(root, &writes).ctx("ghi vùng và ngôn ngữ")?;
        if self.notify && !self.reg.to_target_hive {
            broadcast_setting_change("intl");
        }
        let done = "Đã áp vùng, định dạng, ngôn ngữ và bộ gõ từ máy cũ; một số thay đổi (ngôn ngữ, \
                    bộ gõ) có hiệu lực sau khi đăng nhập lại.";
        Ok(match manual {
            Some(m) => (ItemStatus::Manual, format!("{done} {m}")),
            None => (ItemStatus::Done, done.into()),
        })
    }

    fn apply_time_zone(
        &self,
        name: &str,
        payload: &serde_json::Value,
        journal: &mut dyn Journal,
    ) -> std::result::Result<(ItemStatus, String), ModelError> {
        let wanted: TimeZoneState = decode(payload, "múi giờ trong gói")?;
        if !is_time_zone_key(&wanted.time_zone) {
            return Err(ModelError::Other(
                "tên múi giờ trong gói không hợp lệ".into(),
            ));
        }
        let tz = &wanted.time_zone;
        if !self.tz.exists(tz) {
            return Ok((
                ItemStatus::Manual,
                format!(
                    "Máy mới không có múi giờ \"{tz}\": hãy chọn múi giờ trong Cài đặt > Thời gian và ngôn ngữ."
                ),
            ));
        }
        let current = self.tz.current()?;
        // Không ghi được múi giờ cũ hợp lệ vào journal thì hoàn tác sẽ không trả lại được: không đổi.
        if !is_time_zone_key(&current.time_zone) {
            return Ok((
                ItemStatus::Manual,
                format!(
                    "Không đọc được múi giờ hiện tại của máy mới nên chưa đổi sang \"{tz}\": hãy \
                     chọn múi giờ trong Cài đặt > Thời gian và ngôn ngữ."
                ),
            ));
        }
        if current.same_as(&wanted) {
            return Ok((
                ItemStatus::Skipped,
                format!("máy mới đã dùng múi giờ \"{tz}\""),
            ));
        }
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: None,
            action: JournalAction::Setting {
                kind: SettingKind::Regional,
                name: name.into(),
                undo: encode(&RegionalUndo::TimeZone { previous: current })?,
            },
        })?;
        self.tz.set(&wanted)?;
        Ok((ItemStatus::Done, format!("đã đặt múi giờ \"{tz}\"")))
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> std::result::Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Regional)?;
        match item.owner {
            Some(_) => self.apply_user(item, &s.name, &s.payload, ctx, journal),
            None => self.apply_time_zone(&s.name, &s.payload, journal),
        }
    }
}

impl Applier for RegionalApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Regional)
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

    fn undo(&self, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
        self.reg.hives.finish(self.undo_inner(entry))
    }
}

impl RegionalApplier {
    fn undo_inner(&self, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Regional)?;
        match decode::<RegionalUndo>(undo, "hoàn tác vùng và ngôn ngữ")? {
            RegionalUndo::User { values } => {
                // Chỉ kiểm khóa + tên: giá trị cũ là của chính máy đích, có thể khác kiểu hoặc
                // (bàn phím) tên lạ; từ chối nó thì mất cả bản ghi hoàn tác.
                let ok = values.iter().all(|e| is_known_name(&e.key, &e.name));
                if !ok {
                    return Err(ModelError::Other(
                        "bản ghi hoàn tác vùng chứa value không thuộc cài đặt vùng và ngôn ngữ"
                            .into(),
                    ));
                }
                let root = self.reg.for_undo(entry)?;
                write_entries(&root, &values).ctx("hoàn tác vùng và ngôn ngữ")?;
                Ok(())
            }
            RegionalUndo::TimeZone { previous } => {
                if !is_time_zone_key(&previous.time_zone) {
                    return Err(ModelError::Other("bản ghi hoàn tác múi giờ hỏng".into()));
                }
                Ok(self.tz.set(&previous)?)
            }
        }
    }
}

/// `(khóa, tên value)` thuộc loại này, không xét kiểu/dữ liệu (dùng khi hoàn tác).
/// `Keyboard Layout\Preload`/`Substitutes`: chỉ cần đúng khóa.
fn is_known_name(key: &str, name: &str) -> bool {
    let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    if eq(key, INTL) {
        INTL_VALUES.iter().any(|n| eq(n, name))
    } else if eq(key, GEO) {
        eq(name, "Nation") || eq(name, "Name")
    } else if eq(key, USER_PROFILE) {
        eq(name, "Languages") || USER_PROFILE_DWORDS.iter().any(|n| eq(n, name))
    } else if let Some(tag) = key
        .get(..USER_PROFILE.len() + 1)
        .filter(|head| eq(head, &format!(r"{USER_PROFILE}\")))
        .map(|_| &key[USER_PROFILE.len() + 1..])
    {
        is_lang_tag(tag) && (is_input_method(name) || eq(name, "CachedLanguageName"))
    } else if eq(key, PRELOAD) || eq(key, SUBSTITUTES) {
        true
    } else {
        eq(key, DESKTOP) && eq(name, UI_LANGUAGES_VALUE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::{RecJournal, TestKey};
    use crate::settings::common::write_raw;
    use crate::settings::hive::{FakeHive, UserHives};
    use std::cell::RefCell;
    use std::rc::Rc;
    use tos_model::{ItemId, SettingItem, Sid};

    const SOURCE: &str = "S-1-5-21-1-1001";
    const TARGET: &str = "S-1-5-21-2-1002";

    fn multi(list: &[&str]) -> RawValue {
        let mut units: Vec<u16> = Vec::new();
        for s in list {
            units.extend(s.encode_utf16());
            units.push(0);
        }
        units.push(0);
        RawValue {
            vtype: REG_MULTI_SZ,
            data: Blob(units.iter().flat_map(|u| u.to_le_bytes()).collect()),
        }
    }

    fn entry(key: &str, name: &str, value: RawValue) -> RegEntry {
        RegEntry {
            key: key.into(),
            name: name.into(),
            value: Some(value),
        }
    }

    #[test]
    fn allowlist_checks_names_types_and_keyboard_data() {
        let sz = RawValue::sz;
        assert!(is_allowed(INTL, "sShortDate", &sz("dd/MM/yyyy")));
        assert!(is_allowed(&INTL.to_lowercase(), "sshortdate", &sz("x")));
        assert!(!is_allowed(INTL, "sShortDate", &RawValue::dword(1)));
        assert!(!is_allowed(INTL, "Unknown", &sz("x")));
        assert!(is_allowed(GEO, "Nation", &sz("251")));
        assert!(is_allowed(
            USER_PROFILE,
            "Languages",
            &multi(&["vi", "en-US"])
        ));
        let vi = format!(r"{USER_PROFILE}\vi");
        assert!(is_allowed(&vi, "042A:0000042A", &RawValue::dword(1)));
        let ime = format!(
            "0411:{}{}",
            "{03B5835F-F03C-411B-9CE2-AA23E1171E36}", "{A76C93D9-5523-4E90-AAFA-4DB112F9AC76}"
        );
        assert!(is_allowed(
            &format!(r"{USER_PROFILE}\ja"),
            &ime,
            &RawValue::dword(1)
        ));
        assert!(!is_allowed(
            &format!(r"{USER_PROFILE}\vi\x"),
            "042A:0000042A",
            &RawValue::dword(1)
        ));
        assert!(!is_allowed(&vi, "042A:000004", &RawValue::dword(1)));
        assert!(is_allowed(PRELOAD, "1", &sz("0000042a")));
        assert!(!is_allowed(PRELOAD, "01", &sz("0000042a")));
        assert!(!is_allowed(PRELOAD, "100", &sz("0000042a")));
        assert!(!is_allowed(PRELOAD, "1", &sz(r"C:\evil.dll")));
        assert!(is_allowed(SUBSTITUTES, "00000409", &sz("00010409")));
        assert!(is_allowed(DESKTOP, UI_LANGUAGES_VALUE, &multi(&["vi-VN"])));
        assert!(!is_allowed(DESKTOP, "WallPaper", &sz("x")));
        assert!(!is_allowed(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "x",
            &sz("x")
        ));
        assert!(is_lang_tag("zh-Hans-CN") && !is_lang_tag("-x") && !is_lang_tag("a b"));
        assert!(is_time_zone_key("SE Asia Standard Time") && is_time_zone_key("UTC+12"));
        assert!(!is_time_zone_key(r"..\Evil") && !is_time_zone_key(" "));
    }

    #[test]
    fn collects_allowed_user_values_from_hive_copy() {
        let dir = TempDir::new("tos-test-regional").unwrap();
        let path = dir.0.join("NTUSER.DAT");
        {
            let hive = RegKey::load_app_key(&path, false).unwrap();
            let (intl, _) = hive.create_subkey(INTL).unwrap();
            write_raw(&intl, "sShortDate", &RawValue::sz("dd/MM/yyyy")).unwrap();
            write_raw(&intl, "LocaleName", &RawValue::sz("vi-VN")).unwrap();
            write_raw(&intl, "sFoo", &RawValue::sz("x")).unwrap();
            let (up, _) = hive.create_subkey(USER_PROFILE).unwrap();
            write_raw(&up, "Languages", &multi(&["vi", "en-US"])).unwrap();
            let (vi, _) = up.create_subkey("vi").unwrap();
            write_raw(&vi, "042A:0000042A", &RawValue::dword(1)).unwrap();
            write_raw(&vi, "CachedLanguageName", &RawValue::sz("@x")).unwrap();
            let (bad, _) = up.create_subkey("bad tag").unwrap();
            write_raw(&bad, "042A:0000042A", &RawValue::dword(1)).unwrap();
            let (pre, _) = hive.create_subkey(PRELOAD).unwrap();
            write_raw(&pre, "1", &RawValue::sz("0000042a")).unwrap();
            write_raw(&pre, "2", &RawValue::sz("00000409")).unwrap();
            let (sub, _) = hive.create_subkey(SUBSTITUTES).unwrap();
            write_raw(&sub, "00000409", &RawValue::sz("00010409")).unwrap();
        }
        let hive = UserHive::load_copy(&path).unwrap();
        let user = UserProfile {
            sid: Sid(SOURCE.into()),
            account: r"PC\an".into(),
            profile_dir: dir.0.display().to_string(),
            is_domain: false,
        };
        let got = collect_user(&hive, &user).unwrap();
        let vi = format!(r"{USER_PROFILE}\vi");
        assert_eq!(
            got,
            vec![
                entry(INTL, "LocaleName", RawValue::sz("vi-VN")),
                entry(INTL, "sShortDate", RawValue::sz("dd/MM/yyyy")),
                entry(USER_PROFILE, "Languages", multi(&["vi", "en-US"])),
                entry(&vi, "042A:0000042A", RawValue::dword(1)),
                entry(&vi, "CachedLanguageName", RawValue::sz("@x")),
                entry(PRELOAD, "1", RawValue::sz("0000042a")),
                entry(PRELOAD, "2", RawValue::sz("00000409")),
                entry(SUBSTITUTES, "00000409", RawValue::sz("00010409")),
            ]
        );
    }

    /// Múi giờ giả trong bộ nhớ: không đổi múi giờ thật của máy.
    struct FakeTz {
        state: Rc<RefCell<TimeZoneState>>,
        zones: Vec<&'static str>,
    }

    impl TimeZoneApi for FakeTz {
        fn current(&self) -> Result<TimeZoneState> {
            Ok(self.state.borrow().clone())
        }
        fn exists(&self, key: &str) -> bool {
            self.zones.iter().any(|z| z.eq_ignore_ascii_case(key))
        }
        fn set(&self, s: &TimeZoneState) -> Result<()> {
            *self.state.borrow_mut() = s.clone();
            Ok(())
        }
    }

    fn tz(name: &str, dst_off: bool) -> TimeZoneState {
        TimeZoneState {
            time_zone: name.into(),
            dynamic_dst_disabled: dst_off,
        }
    }

    struct Fixture {
        tk: TestKey,
        tz: Rc<RefCell<TimeZoneState>>,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let tk = TestKey::new(tag);
            // Máy đích có gói ngôn ngữ en-US.
            tk.key(r"mui\en-US");
            Self {
                tk,
                tz: Rc::new(RefCell::new(tz("UTC", false))),
            }
        }

        fn applier(&self) -> RegionalApplier {
            RegionalApplier {
                reg: UserRegistry {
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
                mui: (
                    RegKey::predef(winreg::enums::HKEY_CURRENT_USER),
                    format!(r"{}\mui", self.tk.0),
                ),
                tz: Box::new(FakeTz {
                    state: self.tz.clone(),
                    zones: vec!["UTC", "SE Asia Standard Time"],
                }),
                notify: false,
            }
        }
    }

    fn item(owner: Option<&str>, payload: serde_json::Value) -> Item {
        Item {
            id: ItemId(4),
            group: "Cài đặt".into(),
            context: if owner.is_some() {
                RunContext::User
            } else {
                RunContext::Admin
            },
            owner: owner.map(|s| Sid(s.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Regional,
                name: if owner.is_some() {
                    USER_ITEM_NAME
                } else {
                    TIME_ZONE_ITEM_NAME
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

    /// Mọi value dưới các khóa test, dạng chữ dễ so.
    fn dump(root: &RegKey) -> String {
        let mut out = Vec::new();
        for key in [INTL, PRELOAD, DESKTOP, USER_PROFILE] {
            let Ok(k) = root.open_subkey(key) else {
                continue;
            };
            let mut vals: Vec<(String, RegValue)> = k.enum_values().map(|r| r.unwrap()).collect();
            vals.sort_by(|a, b| a.0.cmp(&b.0));
            for (n, v) in vals {
                let raw = to_raw(&v);
                let s = raw
                    .as_string()
                    .unwrap_or_else(|| format!("{:?}", multi_sz(&raw)));
                out.push(format!(r"{key}\{n}={s}"));
            }
        }
        out.join(";")
    }

    #[test]
    fn apply_then_undo_user_values_and_preload_list() {
        let fx = Fixture::new("regional-user");
        let applier = fx.applier();
        let root = fx.tk.key("session");
        let (intl, _) = root.create_subkey(INTL).unwrap();
        write_raw(&intl, "sShortDate", &RawValue::sz("M/d/yyyy")).unwrap();
        let (pre, _) = root.create_subkey(PRELOAD).unwrap();
        write_raw(&pre, "1", &RawValue::sz("00000409")).unwrap();
        write_raw(&pre, "2", &RawValue::sz("0000042a")).unwrap();
        write_raw(&pre, "3", &RawValue::sz("00000411")).unwrap();
        let before = dump(&root);

        let payload = encode(&RegionalPayload {
            values: vec![
                entry(INTL, "sShortDate", RawValue::sz("dd/MM/yyyy")),
                entry(PRELOAD, "1", RawValue::sz("0000042a")),
                entry(PRELOAD, "2", RawValue::sz("00000409")),
                entry(USER_PROFILE, "Languages", multi(&["vi", "en-US"])),
                // Gói ngôn ngữ vi-VN chưa cài trên máy đích → làm tay.
                entry(DESKTOP, UI_LANGUAGES_VALUE, multi(&["vi-VN"])),
                // Ngoài danh sách: bỏ.
                entry(PRELOAD, "4", RawValue::sz(r"C:\evil.dll")),
                entry(r"Software\Evil", "Run", RawValue::sz("x")),
            ],
        })
        .unwrap();
        let snap_root = fx.tk.key("session");
        let mut journal = RecJournal::new(|| dump(&snap_root));
        let r = applier.apply(
            &item(Some(SOURCE), payload.clone()),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        let msg = r.message.unwrap();
        assert!(
            msg.contains("vi-VN") && msg.contains("đăng nhập lại"),
            "{msg}"
        );
        assert_eq!(
            dump(&root),
            format!(
                r#"{INTL}\sShortDate=dd/MM/yyyy;{PRELOAD}\1=0000042a;{PRELOAD}\2=00000409;{USER_PROFILE}\Languages=["vi", "en-US"]"#
            )
        );
        assert!(fx.tk.key("session").open_subkey(r"Software\Evil").is_err());
        assert_eq!(journal.entries.len(), 1);
        let (e, at_record) = &journal.entries[0];
        assert_eq!(at_record, &before);
        assert_eq!(
            (e.owner.as_str(), e.user.clone()),
            (NAME, Some(Sid(TARGET.into())))
        );

        // Lần hai: chỉ còn việc làm tay, không ghi journal.
        let mut j2 = RecJournal::new(String::new);
        let r = applier.apply(&item(Some(SOURCE), payload), None, &ctx(), &mut j2);
        assert_eq!(r.status, ItemStatus::Manual);
        assert!(j2.entries.is_empty());

        for _ in 0..2 {
            applier.undo(e).unwrap();
            assert_eq!(dump(&root), before);
        }
    }

    #[test]
    fn installed_ui_language_is_written_and_same_values_skip() {
        let fx = Fixture::new("regional-ui");
        let applier = fx.applier();
        let payload = encode(&RegionalPayload {
            values: vec![entry(DESKTOP, UI_LANGUAGES_VALUE, multi(&["en-US"]))],
        })
        .unwrap();
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &item(Some(SOURCE), payload.clone()),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let r = applier.apply(&item(Some(SOURCE), payload), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Skipped);
        assert_eq!(journal.entries.len(), 1);
    }

    #[test]
    fn time_zone_apply_skip_manual_and_undo() {
        let fx = Fixture::new("regional-tz");
        let applier = fx.applier();
        let pay = |s: &TimeZoneState| encode(s).unwrap();
        let wanted = tz("SE Asia Standard Time", false);
        let state = fx.tz.clone();
        let mut journal = RecJournal::new(|| state.borrow().time_zone.clone());
        let r = applier.apply(&item(None, pay(&wanted)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert_eq!(*fx.tz.borrow(), wanted);
        let (e, at_record) = journal.entries[0].clone();
        assert_eq!(at_record, "UTC");
        assert_eq!(e.user, None);

        let r = applier.apply(
            &item(None, pay(&tz("se asia standard time", false))),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Skipped);
        let r = applier.apply(
            &item(None, pay(&tz("Mars Standard Time", false))),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Manual);
        let r = applier.apply(
            &item(None, pay(&tz(r"..\HARDWARE", false))),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        let r = applier.apply(
            &item(None, serde_json::json!({ "time_zone": "test-secret", "dynamic_dst_disabled": "test-secret" })),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap().contains("test-secret"));
        assert_eq!(journal.entries.len(), 1);

        for _ in 0..2 {
            applier.undo(&e).unwrap();
            assert_eq!(*fx.tz.borrow(), tz("UTC", false));
        }
    }

    #[test]
    fn undo_rejects_foreign_values_and_missing_user() {
        let fx = Fixture::new("regional-undo");
        let applier = fx.applier();
        let mk = |user: Option<Sid>, key: &str, name: &str| JournalEntry {
            owner: NAME.into(),
            user,
            action: JournalAction::Setting {
                kind: SettingKind::Regional,
                name: USER_ITEM_NAME.into(),
                undo: encode(&RegionalUndo::User {
                    values: vec![RegEntry {
                        key: key.into(),
                        name: name.into(),
                        value: None,
                    }],
                })
                .unwrap(),
            },
        };
        let target = Some(Sid(TARGET.into()));
        assert!(
            applier
                .undo(&mk(target.clone(), r"Software\Evil", "Run"))
                .is_err()
        );
        assert!(applier.undo(&mk(None, PRELOAD, "3")).is_err());
        applier.undo(&mk(target.clone(), PRELOAD, "3")).unwrap();
        applier
            .undo(&mk(target, &format!(r"{USER_PROFILE}\vi"), "042A:0000042A"))
            .unwrap();
    }

    #[test]
    fn parses_tzi_layout() {
        let mut b = Vec::new();
        for v in [-420i32, 0, -60] {
            b.extend(v.to_le_bytes());
        }
        for v in [0u16, 10, 0, 5, 3, 0, 0, 0, 0, 3, 0, 5, 2, 0, 0, 0] {
            b.extend(v.to_le_bytes());
        }
        let t = parse_tzi(&b).unwrap();
        assert_eq!((t.bias, t.standard_bias, t.daylight_bias), (-420, 0, -60));
        assert_eq!(t.standard_date[1], 10);
        assert_eq!(t.daylight_date[4], 2);
        assert!(parse_tzi(&b[..40]).is_none());
    }

    /// Chỉ đọc: múi giờ hiện tại của máy chạy test có trong registry và dựng được thông tin
    /// đầy đủ với cùng Bias (không gọi Set).
    #[test]
    fn reads_current_time_zone_without_changing_it() {
        let cur = SystemTimeZone.current().unwrap();
        assert!(is_time_zone_key(&cur.time_zone), "{}", cur.time_zone);
        assert!(SystemTimeZone.exists(&cur.time_zone));
        let built = dynamic_info(&RegKey::predef(HKEY_LOCAL_MACHINE), &cur).unwrap();
        let mut real = DYNAMIC_TIME_ZONE_INFORMATION::default();
        // SAFETY: `real` is a valid, writable struct.
        unsafe { GetDynamicTimeZoneInformation(&mut real) };
        assert_eq!(built.Bias, real.Bias);
        assert_eq!(wide_to_string(&built.TimeZoneKeyName), cur.time_zone);
        assert!(!SystemTimeZone.exists("Khong Co Mui Gio"));
    }

    /// Máy đích có múi giờ hiện tại rỗng/lạ: không đổi (hoàn tác sẽ không trả lại được).
    #[test]
    fn invalid_current_time_zone_is_manual_and_unchanged() {
        let fx = Fixture::new("regional-tz-bad");
        *fx.tz.borrow_mut() = tz("", false);
        let applier = fx.applier();
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &item(None, encode(&tz("UTC", false)).unwrap()),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(journal.entries.is_empty());
        assert_eq!(*fx.tz.borrow(), tz("", false));
    }

    /// Value sai dạng (chuỗi không NUL, DWORD thiếu byte, quá 4 KiB) bị bỏ; value đúng vẫn ghi.
    #[test]
    fn drops_malformed_values() {
        let fx = Fixture::new("regional-malformed");
        let raw = |vtype, data: &[u8]| RawValue {
            vtype,
            data: Blob(data.to_vec()),
        };
        let payload = encode(&RegionalPayload {
            values: vec![
                entry(INTL, "sShortDate", raw(REG_SZ, b"d\0")),
                entry(INTL, "sLongDate", RawValue::sz(&"d".repeat(3000))),
                entry(USER_PROFILE, "ShowCasing", raw(REG_DWORD, &[1, 0])),
                entry(GEO, "Nation", RawValue::sz("251")),
            ],
        })
        .unwrap();
        let mut journal = RecJournal::new(String::new);
        let r = fx
            .applier()
            .apply(&item(Some(SOURCE), payload), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let root = fx.tk.key("session");
        assert_eq!(
            read_raw(&root.open_subkey(GEO).unwrap(), "Nation").unwrap(),
            Some(RawValue::sz("251"))
        );
        // `Geo` là khóa con của `International`: khóa có, nhưng không có value nào.
        assert_eq!(root.open_subkey(INTL).unwrap().enum_values().count(), 0);
        assert!(root.open_subkey(USER_PROFILE).is_err());
    }

    /// Giá trị cũ trên máy đích khác kiểu hoặc Preload tên lạ ("01"): hoàn tác vẫn trả lại.
    #[test]
    fn undo_accepts_odd_previous_values() {
        let fx = Fixture::new("regional-undo-odd");
        let applier = fx.applier();
        let e = JournalEntry {
            owner: NAME.into(),
            user: Some(Sid(TARGET.into())),
            action: JournalAction::Setting {
                kind: SettingKind::Regional,
                name: USER_ITEM_NAME.into(),
                undo: encode(&RegionalUndo::User {
                    values: vec![
                        entry(INTL, "iMeasure", RawValue::dword(1)),
                        entry(PRELOAD, "01", RawValue::sz("weird")),
                        entry(SUBSTITUTES, "x", RawValue::dword(3)),
                    ],
                })
                .unwrap(),
            },
        };
        for _ in 0..2 {
            applier.undo(&e).unwrap();
        }
        let root = fx.tk.key("session");
        assert_eq!(
            read_raw(&root.open_subkey(INTL).unwrap(), "iMeasure").unwrap(),
            Some(RawValue::dword(1))
        );
        assert_eq!(
            read_raw(&root.open_subkey(PRELOAD).unwrap(), "01").unwrap(),
            Some(RawValue::sz("weird"))
        );
        assert!(is_known_name(PRELOAD, "anything") && !is_known_name(INTL, "sFoo"));
    }

    #[test]
    fn names_follow_setting_kind() {
        assert_eq!(
            serde_json::to_value(SettingKind::Regional).unwrap(),
            serde_json::json!(NAME)
        );
        assert_eq!(RegionalCollector::system().context(), RunContext::Admin);
        assert_eq!(RegionalCollector::users().context(), RunContext::User);
        let p = RegionalPayload {
            values: vec![entry(INTL, "sCurrency", RawValue::sz("test-secret"))],
        };
        assert!(!format!("{p:?}").contains("test-secret"));
    }
}
