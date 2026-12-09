//! Gói điện năng (P2-7), qua API Power* của `powrprof.dll` (không dùng `powercfg`).
//!
//! - Thu: mỗi gói (scheme) một mục của cả máy (`owner = None`, `RunContext::Admin`), gồm giá trị
//!   AC/DC của mọi thiết lập không ẩn (`POWER_ATTRIBUTE_HIDE`) và cờ gói đang dùng.
//! - Áp: gói đã có cùng GUID → chỉ ghi thiết lập khác; chưa có → nhân bản gói Balanced với
//!   **chính GUID nguồn** (`PowerDuplicateScheme` nhận GUID đích), đặt tên, ghi thiết lập. Biết GUID
//!   trước khi tạo nên journal ghi được trước khi sửa máy. Thiết lập không có (hoặc bị ẩn) trên
//!   máy đích thì bỏ qua và báo số lượng. `active` → đặt làm gói đang dùng.
//! - Hoàn tác: đặt lại gói đang dùng cũ, trả giá trị cũ, xóa gói nếu do mình tạo.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, WIN32_ERROR};
use windows::Win32::System::Power::{
    ACCESS_INDIVIDUAL_SETTING, ACCESS_SCHEME, ACCESS_SUBGROUP, POWER_ATTRIBUTE_HIDE,
    POWER_DATA_ACCESSOR, PowerDeleteScheme, PowerDuplicateScheme, PowerEnumerate,
    PowerGetActiveScheme, PowerReadACValueIndex, PowerReadDCValueIndex, PowerReadFriendlyName,
    PowerReadSettingAttributes, PowerSetActiveScheme, PowerWriteACValueIndex,
    PowerWriteDCValueIndex, PowerWriteFriendlyName,
};
use windows::core::GUID;

use super::common::{collected, decode, encode, setting_of, to_result, undo_of};
use crate::{Ctx, LocalMem, Result, WinError};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::PowerPlan`.
pub const NAME: &str = "power_plan";

/// Gói "Balanced" có trên mọi máy Windows: khuôn để tạo gói mới.
const BALANCED: GUID = GUID::from_u128(0x381b4222_f694_41f0_9685_ff5bb260df2e);

/// Payload của `SettingItem` loại `PowerPlan`; `SettingItem::name` = tên gói trên máy nguồn.
///
/// ```json
/// { "guid": "381b4222-f694-41f0-9685-ff5bb260df2e", "name": "Balanced", "active": true,
///   "settings": [{ "subgroup": "238c9fa8-0aad-41ed-83f4-97be242c8f20",
///                  "setting": "29f6c1db-86da-48c5-9fdb-f2b67b1f44da", "ac": 1800, "dc": 900 }] }
/// ```
/// - `guid`: GUID gói (chữ thường); gói tạo mới trên máy đích giữ GUID này.
/// - `active`: gói đang dùng trên máy nguồn.
/// - `settings`: giá trị chỉ số AC (cắm điện) và DC (pin) của từng thiết lập không ẩn.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PowerPayload {
    pub guid: String,
    pub name: String,
    pub active: bool,
    pub settings: Vec<PowerValue>,
}

/// Giá trị một thiết lập trong một gói.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PowerValue {
    pub subgroup: String,
    pub setting: String,
    pub ac: u32,
    pub dc: u32,
}

/// `undo` trong `JournalAction::Setting { kind: PowerPlan, .. }`:
///
/// ```json
/// { "scheme": "381b4222-…", "created": false,
///   "settings": [{ "subgroup": "…", "setting": "…", "ac": 600, "dc": 300 }],
///   "previous_active": "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" }
/// ```
/// - `created`: gói do lần áp này tạo (hoàn tác = xóa gói; `settings` rỗng).
/// - `settings`: giá trị trước khi ghi của các thiết lập đã đổi (gói có sẵn).
/// - `previous_active`: gói đang dùng trước khi đổi; `null` = không đổi gói đang dùng.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PowerUndo {
    pub scheme: String,
    pub created: bool,
    pub settings: Vec<PowerValue>,
    pub previous_active: Option<String>,
}

fn guid_str(g: &GUID) -> String {
    format!("{g:?}").to_ascii_lowercase()
}

fn parse_guid(s: &str) -> std::result::Result<GUID, ModelError> {
    GUID::try_from(s)
        .map_err(|_| ModelError::Other(format!("GUID gói điện năng không hợp lệ: {s:?}")))
}

// ---------------------------------------------------------------------------------------------
// Lớp API (thật: powrprof; test: giả trong bộ nhớ)
// ---------------------------------------------------------------------------------------------

/// Thao tác gói điện năng cần cho collector/applier; tách ra để test không đổi máy thật.
pub(crate) trait PowerApi {
    fn schemes(&self) -> Result<Vec<GUID>>;
    fn active(&self) -> Result<GUID>;
    fn name(&self, scheme: &GUID) -> Result<String>;
    /// Mọi `(subgroup, setting)` của gói, kể cả thiết lập ẩn.
    fn settings(&self, scheme: &GUID) -> Result<Vec<(GUID, GUID)>>;
    fn hidden(&self, subgroup: &GUID, setting: &GUID) -> bool;
    /// `(ac, dc)`; `None` = thiết lập không có trên máy này.
    fn read(&self, scheme: &GUID, subgroup: &GUID, setting: &GUID) -> Result<Option<(u32, u32)>>;
    /// `false` = thiết lập không có trên máy này (không ghi gì).
    fn write(
        &self,
        scheme: &GUID,
        subgroup: &GUID,
        setting: &GUID,
        ac: u32,
        dc: u32,
    ) -> Result<bool>;
    /// Tạo gói `dest` (GUID cho trước) bằng cách nhân bản `source`.
    fn duplicate(&self, source: &GUID, dest: &GUID) -> Result<()>;
    fn set_name(&self, scheme: &GUID, name: &str) -> Result<()>;
    fn set_active(&self, scheme: &GUID) -> Result<()>;
    /// Gói không có thì thôi.
    fn delete(&self, scheme: &GUID) -> Result<()>;
}

/// powrprof.dll thật.
pub(crate) struct RealPower;

fn enumerate(
    scheme: Option<&GUID>,
    subgroup: Option<&GUID>,
    flags: POWER_DATA_ACCESSOR,
) -> Result<Vec<GUID>> {
    let mut out = Vec::new();
    for index in 0.. {
        let mut g = GUID::zeroed();
        let mut size = size_of::<GUID>() as u32;
        // SAFETY: the buffer is a local GUID of exactly `size` bytes; GUID pointers are borrowed
        // for the duration of the call.
        let r = unsafe {
            PowerEnumerate(
                None,
                scheme.map(|g| g as *const GUID),
                subgroup.map(|g| g as *const GUID),
                flags,
                index,
                Some((&mut g as *mut GUID).cast()),
                &mut size,
            )
        };
        if r == ERROR_NO_MORE_ITEMS {
            break;
        }
        r.ok().ctx("PowerEnumerate")?;
        out.push(g);
    }
    Ok(out)
}

impl PowerApi for RealPower {
    fn schemes(&self) -> Result<Vec<GUID>> {
        enumerate(None, None, ACCESS_SCHEME)
    }

    fn active(&self) -> Result<GUID> {
        let mut p: *mut GUID = std::ptr::null_mut();
        // SAFETY: `p` receives a LocalAlloc'd GUID freed by `_free` below.
        unsafe { PowerGetActiveScheme(None, &mut p) }
            .ok()
            .ctx("PowerGetActiveScheme")?;
        let _free = LocalMem(p.cast());
        if p.is_null() {
            return Err(WinError::Invalid(
                "không đọc được gói điện năng đang dùng".into(),
            ));
        }
        // SAFETY: non-null GUID returned by the call above, read before it is freed.
        Ok(unsafe { *p })
    }

    fn name(&self, scheme: &GUID) -> Result<String> {
        let mut size = 0u32;
        // SAFETY: size query with no buffer; `scheme` is borrowed for the call.
        let r = unsafe { PowerReadFriendlyName(None, Some(scheme), None, None, None, &mut size) };
        if r != WIN32_ERROR(0) && r != windows::Win32::Foundation::ERROR_MORE_DATA {
            r.ok().ctx("PowerReadFriendlyName")?;
        }
        let mut buf = vec![0u8; size as usize];
        // SAFETY: `buf` has exactly `size` bytes as passed.
        unsafe {
            PowerReadFriendlyName(
                None,
                Some(scheme),
                None,
                None,
                Some(buf.as_mut_ptr()),
                &mut size,
            )
        }
        .ok()
        .ctx("PowerReadFriendlyName")?;
        let units: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }

    fn settings(&self, scheme: &GUID) -> Result<Vec<(GUID, GUID)>> {
        let mut out = Vec::new();
        for sub in enumerate(Some(scheme), None, ACCESS_SUBGROUP)? {
            for setting in enumerate(Some(scheme), Some(&sub), ACCESS_INDIVIDUAL_SETTING)? {
                out.push((sub, setting));
            }
        }
        Ok(out)
    }

    fn hidden(&self, subgroup: &GUID, setting: &GUID) -> bool {
        // SAFETY: both GUIDs are borrowed for the call.
        let attrs = unsafe { PowerReadSettingAttributes(Some(subgroup), Some(setting)) };
        attrs & POWER_ATTRIBUTE_HIDE != 0
    }

    fn read(&self, scheme: &GUID, subgroup: &GUID, setting: &GUID) -> Result<Option<(u32, u32)>> {
        let (mut ac, mut dc) = (0u32, 0u32);
        // SAFETY: GUIDs borrowed for the call; `ac` is a local out-parameter.
        let r = unsafe {
            PowerReadACValueIndex(None, Some(scheme), Some(subgroup), Some(setting), &mut ac)
        };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        r.ok().ctx("PowerReadACValueIndex")?;
        // SAFETY: as above.
        let r = WIN32_ERROR(unsafe {
            PowerReadDCValueIndex(None, Some(scheme), Some(subgroup), Some(setting), &mut dc)
        });
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        r.ok().ctx("PowerReadDCValueIndex")?;
        Ok(Some((ac, dc)))
    }

    fn write(
        &self,
        scheme: &GUID,
        subgroup: &GUID,
        setting: &GUID,
        ac: u32,
        dc: u32,
    ) -> Result<bool> {
        // SAFETY: GUIDs borrowed for the call.
        let r = unsafe { PowerWriteACValueIndex(None, scheme, Some(subgroup), Some(setting), ac) };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        r.ok().ctx("PowerWriteACValueIndex")?;
        // SAFETY: as above.
        let r = WIN32_ERROR(unsafe {
            PowerWriteDCValueIndex(None, scheme, Some(subgroup), Some(setting), dc)
        });
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        r.ok().ctx("PowerWriteDCValueIndex")?;
        Ok(true)
    }

    fn duplicate(&self, source: &GUID, dest: &GUID) -> Result<()> {
        let mut copy = *dest;
        let mut p: *mut GUID = &mut copy;
        // SAFETY: a non-null `*p` tells the API to use that GUID for the new scheme instead of
        // allocating one; `copy` outlives the call.
        unsafe { PowerDuplicateScheme(None, source, &mut p) }
            .ok()
            .ctx("PowerDuplicateScheme")
    }

    fn set_name(&self, scheme: &GUID, name: &str) -> Result<()> {
        let bytes: Vec<u8> = name
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        // SAFETY: buffer slice and GUID are borrowed for the call.
        unsafe { PowerWriteFriendlyName(None, scheme, None, None, &bytes) }
            .ok()
            .ctx("PowerWriteFriendlyName")
    }

    fn set_active(&self, scheme: &GUID) -> Result<()> {
        // SAFETY: GUID borrowed for the call.
        unsafe { PowerSetActiveScheme(None, Some(scheme)) }
            .ok()
            .ctx("PowerSetActiveScheme")
    }

    fn delete(&self, scheme: &GUID) -> Result<()> {
        if !self.schemes()?.contains(scheme) {
            return Ok(());
        }
        // SAFETY: GUID borrowed for the call.
        unsafe { PowerDeleteScheme(None, scheme) }
            .ok()
            .ctx("PowerDeleteScheme")
    }
}

// ---------------------------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------------------------

/// Thu mọi gói điện năng của máy nguồn (chỉ đọc).
pub struct PowerCollector;

impl Collector for PowerCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::Admin
    }

    fn collect(&self, _users: &[UserProfile]) -> std::result::Result<Vec<Collected>, ModelError> {
        collect_with(&RealPower)
    }
}

fn collect_with(api: &dyn PowerApi) -> std::result::Result<Vec<Collected>, ModelError> {
    let active = api.active()?;
    let mut out = Vec::new();
    for scheme in api.schemes()? {
        let mut settings = Vec::new();
        for (sub, setting) in api.settings(&scheme)? {
            if api.hidden(&sub, &setting) {
                continue;
            }
            if let Some((ac, dc)) = api.read(&scheme, &sub, &setting)? {
                settings.push(PowerValue {
                    subgroup: guid_str(&sub),
                    setting: guid_str(&setting),
                    ac,
                    dc,
                });
            }
        }
        let name = api.name(&scheme)?;
        let payload = PowerPayload {
            guid: guid_str(&scheme),
            name: name.clone(),
            active: scheme == active,
            settings,
        };
        out.push(collected(None, SettingKind::PowerPlan, name, &payload)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Applier
// ---------------------------------------------------------------------------------------------

/// Áp gói điện năng (agent, admin). Xem doc của module.
pub struct PowerApplier {
    api: Box<dyn PowerApi>,
}

impl Default for PowerApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl PowerApplier {
    pub fn new() -> Self {
        Self {
            api: Box::new(RealPower),
        }
    }
}

/// Thiết lập trong payload, đã kiểm GUID.
struct Wanted {
    subgroup: GUID,
    setting: GUID,
    ac: u32,
    dc: u32,
}

fn validate(p: &PowerPayload) -> std::result::Result<(GUID, Vec<Wanted>), ModelError> {
    let scheme = parse_guid(&p.guid)?;
    if p.name.trim().is_empty()
        || p.name.chars().count() > 256
        || p.name.chars().any(char::is_control)
    {
        return Err(ModelError::Other("tên gói điện năng không hợp lệ".into()));
    }
    let mut seen = BTreeSet::new();
    let mut wanted = Vec::new();
    for v in &p.settings {
        let (subgroup, setting) = (parse_guid(&v.subgroup)?, parse_guid(&v.setting)?);
        if !seen.insert((subgroup.to_u128(), setting.to_u128())) {
            return Err(ModelError::Other(format!(
                "gói điện năng \"{}\" có thiết lập trùng",
                p.name
            )));
        }
        wanted.push(Wanted {
            subgroup,
            setting,
            ac: v.ac,
            dc: v.dc,
        });
    }
    Ok((scheme, wanted))
}

fn apply_with(
    api: &dyn PowerApi,
    item: &Item,
    journal: &mut dyn Journal,
) -> std::result::Result<(ItemStatus, String), ModelError> {
    let s = setting_of(item, SettingKind::PowerPlan)?;
    let p: PowerPayload = decode(&s.payload, "gói điện năng trong gói")?;
    let (scheme, wanted) = validate(&p)?;
    let name = &p.name;
    let exists = api.schemes()?.contains(&scheme);
    let active = api.active()?;
    let activate = p.active && active != scheme;

    // Thiết lập ghi được (có và không ẩn trên máy đích), kèm giá trị hiện tại nếu gói đã có.
    let mut missing = 0usize;
    let mut to_write = Vec::new();
    let mut previous = Vec::new();
    for w in &wanted {
        if api.hidden(&w.subgroup, &w.setting) {
            missing += 1;
            continue;
        }
        // Gói chưa có: đọc từ Balanced chỉ để biết thiết lập có trên máy đích không.
        let from = if exists { &scheme } else { &BALANCED };
        match api.read(from, &w.subgroup, &w.setting)? {
            None => missing += 1,
            Some(cur) if exists && cur == (w.ac, w.dc) => {}
            Some((ac, dc)) => {
                to_write.push(w);
                if exists {
                    previous.push(PowerValue {
                        subgroup: guid_str(&w.subgroup),
                        setting: guid_str(&w.setting),
                        ac,
                        dc,
                    });
                }
            }
        }
    }
    if exists && to_write.is_empty() && !activate {
        return Ok((
            ItemStatus::Skipped,
            format!("máy mới đã có gói điện năng \"{name}\" với các thiết lập này"),
        ));
    }

    let undo = PowerUndo {
        scheme: guid_str(&scheme),
        created: !exists,
        settings: previous,
        previous_active: activate.then(|| guid_str(&active)),
    };
    journal.record(JournalEntry {
        owner: NAME.into(),
        user: None,
        action: JournalAction::Setting {
            kind: SettingKind::PowerPlan,
            name: s.name.clone(),
            undo: encode(&undo)?,
        },
    })?;

    if !exists {
        api.duplicate(&BALANCED, &scheme)?;
        api.set_name(&scheme, name)?;
    }
    for w in to_write {
        if !api.write(&scheme, &w.subgroup, &w.setting, w.ac, w.dc)? {
            missing += 1;
        }
    }
    if activate || active == scheme {
        // Gói đang dùng: đặt lại để thay đổi có hiệu lực ngay.
        api.set_active(&scheme)?;
    }

    let mut message = if exists {
        format!("đã cập nhật gói điện năng \"{name}\"")
    } else {
        format!("đã tạo gói điện năng \"{name}\"")
    };
    if activate {
        message.push_str(" và đặt làm gói đang dùng");
    }
    if missing > 0 {
        message.push_str(&format!(
            "; {missing} thiết lập không có trên máy mới nên bỏ qua"
        ));
    }
    Ok((ItemStatus::Done, message))
}

fn undo_with(api: &dyn PowerApi, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
    let (name, undo) = undo_of(entry, SettingKind::PowerPlan)?;
    let undo: PowerUndo = decode(undo, &format!("hoàn tác gói điện năng \"{name}\""))?;
    let scheme = parse_guid(&undo.scheme)?;
    let schemes = api.schemes()?;
    if let Some(prev) = &undo.previous_active {
        let prev = parse_guid(prev)?;
        if schemes.contains(&prev) {
            api.set_active(&prev)?;
        }
    }
    if undo.created {
        if api.active()? == scheme {
            // Không xóa được gói đang dùng.
            api.set_active(&BALANCED)?;
        }
        api.delete(&scheme)?;
        return Ok(());
    }
    if !schemes.contains(&scheme) {
        return Ok(());
    }
    for v in &undo.settings {
        api.write(
            &scheme,
            &parse_guid(&v.subgroup)?,
            &parse_guid(&v.setting)?,
            v.ac,
            v.dc,
        )?;
    }
    if !undo.settings.is_empty() && api.active()? == scheme {
        api.set_active(&scheme)?;
    }
    Ok(())
}

impl Applier for PowerApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::PowerPlan)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        _ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        to_result(item, apply_with(self.api.as_ref(), item, journal))
    }

    fn undo(&self, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
        undo_with(self.api.as_ref(), entry)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::super::common::testing::RecJournal;
    use super::*;
    use tos_model::{ItemId, SettingItem};

    const HIGH: GUID = GUID::from_u128(0x8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c);
    const CUSTOM: GUID = GUID::from_u128(0x11111111_2222_3333_4444_555555555555);
    const SUB: GUID = GUID::from_u128(0x238c9fa8_0aad_41ed_83f4_97be242c8f20);
    const SLEEP: GUID = GUID::from_u128(0x29f6c1db_86da_48c5_9fdb_f2b67b1f44da);
    const HIBERNATE: GUID = GUID::from_u128(0x9d7815a6_7ee4_497e_8888_515a05f02364);
    const SECRET: GUID = GUID::from_u128(0xaaaaaaaa_0000_0000_0000_000000000001);
    const ONLY_SOURCE: GUID = GUID::from_u128(0xbbbbbbbb_0000_0000_0000_000000000002);

    #[derive(Clone, Debug, PartialEq)]
    struct FakeScheme {
        name: String,
        values: BTreeMap<(u128, u128), (u32, u32)>,
    }

    /// Máy giả: các gói, gói đang dùng, thiết lập ẩn.
    #[derive(Debug)]
    struct FakePower {
        schemes: RefCell<BTreeMap<u128, FakeScheme>>,
        active: RefCell<u128>,
        hidden: BTreeSet<(u128, u128)>,
    }

    fn values(v: &[(GUID, (u32, u32))]) -> BTreeMap<(u128, u128), (u32, u32)> {
        v.iter()
            .map(|(s, x)| ((SUB.to_u128(), s.to_u128()), *x))
            .collect()
    }

    impl FakePower {
        fn new() -> Self {
            let base = values(&[
                (SLEEP, (1800, 900)),
                (HIBERNATE, (0, 3600)),
                (SECRET, (1, 1)),
            ]);
            let schemes = [
                (
                    BALANCED.to_u128(),
                    FakeScheme {
                        name: "Balanced".into(),
                        values: base.clone(),
                    },
                ),
                (
                    HIGH.to_u128(),
                    FakeScheme {
                        name: "High performance".into(),
                        values: base,
                    },
                ),
            ];
            Self {
                schemes: RefCell::new(schemes.into()),
                active: RefCell::new(BALANCED.to_u128()),
                hidden: [(SUB.to_u128(), SECRET.to_u128())].into(),
            }
        }

        fn state(&self) -> String {
            format!(
                "{:?} active={:x}",
                self.schemes.borrow(),
                *self.active.borrow()
            )
        }
    }

    impl PowerApi for Rc<FakePower> {
        fn schemes(&self) -> Result<Vec<GUID>> {
            Ok(self
                .schemes
                .borrow()
                .keys()
                .map(|&k| GUID::from_u128(k))
                .collect())
        }
        fn active(&self) -> Result<GUID> {
            Ok(GUID::from_u128(*self.active.borrow()))
        }
        fn name(&self, scheme: &GUID) -> Result<String> {
            Ok(self.schemes.borrow()[&scheme.to_u128()].name.clone())
        }
        fn settings(&self, scheme: &GUID) -> Result<Vec<(GUID, GUID)>> {
            Ok(self.schemes.borrow()[&scheme.to_u128()]
                .values
                .keys()
                .map(|&(a, b)| (GUID::from_u128(a), GUID::from_u128(b)))
                .collect())
        }
        fn hidden(&self, subgroup: &GUID, setting: &GUID) -> bool {
            self.hidden
                .contains(&(subgroup.to_u128(), setting.to_u128()))
        }
        fn read(&self, scheme: &GUID, sub: &GUID, setting: &GUID) -> Result<Option<(u32, u32)>> {
            Ok(self
                .schemes
                .borrow()
                .get(&scheme.to_u128())
                .and_then(|s| s.values.get(&(sub.to_u128(), setting.to_u128())).copied()))
        }
        fn write(
            &self,
            scheme: &GUID,
            sub: &GUID,
            setting: &GUID,
            ac: u32,
            dc: u32,
        ) -> Result<bool> {
            let mut schemes = self.schemes.borrow_mut();
            let s = schemes.get_mut(&scheme.to_u128()).expect("scheme exists");
            match s.values.get_mut(&(sub.to_u128(), setting.to_u128())) {
                Some(v) => {
                    *v = (ac, dc);
                    Ok(true)
                }
                None => Ok(false),
            }
        }
        fn duplicate(&self, source: &GUID, dest: &GUID) -> Result<()> {
            let mut schemes = self.schemes.borrow_mut();
            let copy = schemes[&source.to_u128()].clone();
            assert!(
                schemes.insert(dest.to_u128(), copy).is_none(),
                "dest exists"
            );
            Ok(())
        }
        fn set_name(&self, scheme: &GUID, name: &str) -> Result<()> {
            self.schemes
                .borrow_mut()
                .get_mut(&scheme.to_u128())
                .unwrap()
                .name = name.into();
            Ok(())
        }
        fn set_active(&self, scheme: &GUID) -> Result<()> {
            assert!(self.schemes.borrow().contains_key(&scheme.to_u128()));
            *self.active.borrow_mut() = scheme.to_u128();
            Ok(())
        }
        fn delete(&self, scheme: &GUID) -> Result<()> {
            assert_ne!(*self.active.borrow(), scheme.to_u128(), "xóa gói đang dùng");
            self.schemes.borrow_mut().remove(&scheme.to_u128());
            Ok(())
        }
    }

    fn item(p: &PowerPayload) -> Item {
        Item {
            id: ItemId(3),
            group: "Gói điện năng".into(),
            context: RunContext::Admin,
            owner: None,
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::PowerPlan,
                name: p.name.clone(),
                payload: serde_json::to_value(p).unwrap(),
                streams: vec![],
            }),
        }
    }

    fn pv(setting: GUID, ac: u32, dc: u32) -> PowerValue {
        PowerValue {
            subgroup: guid_str(&SUB),
            setting: guid_str(&setting),
            ac,
            dc,
        }
    }

    fn applier(fake: &Rc<FakePower>) -> PowerApplier {
        PowerApplier {
            api: Box::new(fake.clone()),
        }
    }

    fn apply(
        fake: &Rc<FakePower>,
        p: &PowerPayload,
    ) -> (ItemStatus, String, Vec<(JournalEntry, String)>) {
        let mut journal = RecJournal::new(|| fake.state());
        let r = applier(fake).apply(&item(p), None, &ApplyContext::default(), &mut journal);
        (r.status, r.message.unwrap(), journal.entries)
    }

    #[test]
    fn collects_visible_settings_and_active_flag() {
        let fake = Rc::new(FakePower::new());
        let got = collect_with(&fake).unwrap();
        assert_eq!(got.len(), 2);
        let ItemKind::Setting(s) = &got[0].kind else {
            unreachable!()
        };
        assert_eq!(got[0].owner, None);
        assert_eq!(
            (s.kind, s.name.as_str()),
            (SettingKind::PowerPlan, "Balanced")
        );
        let p: PowerPayload = serde_json::from_value(s.payload.clone()).unwrap();
        assert_eq!(
            p,
            PowerPayload {
                guid: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
                name: "Balanced".into(),
                active: true,
                // Thiết lập ẩn (SECRET) không thu.
                settings: vec![pv(SLEEP, 1800, 900), pv(HIBERNATE, 0, 3600)],
            }
        );
        let ItemKind::Setting(s) = &got[1].kind else {
            unreachable!()
        };
        assert_eq!(s.payload["active"], false);
    }

    #[test]
    fn updates_existing_scheme_activates_and_undoes() {
        let fake = Rc::new(FakePower::new());
        let before = fake.state();
        let p = PowerPayload {
            guid: guid_str(&HIGH),
            name: "Hiệu năng cao".into(),
            active: true,
            settings: vec![
                pv(SLEEP, 0, 600),      // khác → ghi
                pv(HIBERNATE, 0, 3600), // giống → giữ
                pv(ONLY_SOURCE, 5, 5),  // không có trên máy đích → bỏ qua
                pv(SECRET, 9, 9),       // ẩn trên máy đích → bỏ qua
            ],
        };
        let (status, msg, entries) = apply(&fake, &p);
        assert_eq!(status, ItemStatus::Done, "{msg}");
        assert!(
            msg.contains("đặt làm gói đang dùng") && msg.contains("2 thiết lập"),
            "{msg}"
        );
        assert_eq!(*fake.active.borrow(), HIGH.to_u128());
        let high = fake.schemes.borrow()[&HIGH.to_u128()].clone();
        assert_eq!(high.values[&(SUB.to_u128(), SLEEP.to_u128())], (0, 600));
        assert_eq!(high.values[&(SUB.to_u128(), SECRET.to_u128())], (1, 1));
        // Tên gói có sẵn không đổi (tên dựng sẵn được dịch theo ngôn ngữ máy).
        assert_eq!(high.name, "High performance");

        // Journal ghi trước khi sửa máy.
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1, before);
        let (entry, _) = &entries[0];
        assert_eq!((entry.owner.as_str(), entry.user.as_ref()), (NAME, None));
        let JournalAction::Setting { undo, .. } = &entry.action else {
            unreachable!()
        };
        let undo: PowerUndo = serde_json::from_value(undo.clone()).unwrap();
        assert_eq!(
            undo,
            PowerUndo {
                scheme: guid_str(&HIGH),
                created: false,
                settings: vec![pv(SLEEP, 1800, 900)],
                previous_active: Some(guid_str(&BALANCED)),
            }
        );

        for _ in 0..2 {
            applier(&fake).undo(entry).unwrap();
            assert_eq!(fake.state(), before);
        }
    }

    #[test]
    fn identical_scheme_is_skipped_without_journal() {
        let fake = Rc::new(FakePower::new());
        let p = PowerPayload {
            guid: guid_str(&BALANCED),
            name: "Balanced".into(),
            active: true,
            settings: vec![pv(SLEEP, 1800, 900), pv(ONLY_SOURCE, 1, 1)],
        };
        let (status, _, entries) = apply(&fake, &p);
        assert_eq!(status, ItemStatus::Skipped);
        assert!(entries.is_empty());
    }

    #[test]
    fn creates_missing_scheme_with_source_guid_and_deletes_on_undo() {
        let fake = Rc::new(FakePower::new());
        let before = fake.state();
        let p = PowerPayload {
            guid: guid_str(&CUSTOM),
            name: "Làm việc ban đêm".into(),
            active: true,
            settings: vec![pv(SLEEP, 0, 0), pv(ONLY_SOURCE, 1, 1)],
        };
        let (status, msg, entries) = apply(&fake, &p);
        assert_eq!(status, ItemStatus::Done, "{msg}");
        assert!(msg.contains("đã tạo"), "{msg}");
        {
            let schemes = fake.schemes.borrow();
            let created = &schemes[&CUSTOM.to_u128()];
            assert_eq!(created.name, "Làm việc ban đêm");
            assert_eq!(created.values[&(SUB.to_u128(), SLEEP.to_u128())], (0, 0));
            // Thiết lập còn lại lấy từ khuôn Balanced.
            assert_eq!(
                created.values[&(SUB.to_u128(), HIBERNATE.to_u128())],
                (0, 3600)
            );
        }
        assert_eq!(*fake.active.borrow(), CUSTOM.to_u128());
        assert_eq!(entries[0].1, before);
        let undo: PowerUndo = match &entries[0].0.action {
            JournalAction::Setting { undo, .. } => serde_json::from_value(undo.clone()).unwrap(),
            _ => unreachable!(),
        };
        assert!(undo.created && undo.settings.is_empty());
        for _ in 0..2 {
            applier(&fake).undo(&entries[0].0).unwrap();
            assert_eq!(fake.state(), before);
        }
    }

    #[test]
    fn undo_of_created_active_scheme_switches_away_first() {
        let fake = Rc::new(FakePower::new());
        let p = PowerPayload {
            guid: guid_str(&CUSTOM),
            name: "X".into(),
            active: false,
            settings: vec![],
        };
        let (_, _, entries) = apply(&fake, &p);
        // Người dùng tự chọn gói mới làm gói đang dùng sau khi áp.
        *fake.active.borrow_mut() = CUSTOM.to_u128();
        applier(&fake).undo(&entries[0].0).unwrap();
        assert!(!fake.schemes.borrow().contains_key(&CUSTOM.to_u128()));
        assert_eq!(*fake.active.borrow(), BALANCED.to_u128());
    }

    #[test]
    fn bad_payload_fails_without_journal_or_change() {
        let fake = Rc::new(FakePower::new());
        let before = fake.state();
        let mut journal = RecJournal::new(|| fake.state());
        let mut it = item(&PowerPayload {
            guid: "not-a-guid".into(),
            name: "x".into(),
            active: false,
            settings: vec![],
        });
        let a = applier(&fake);
        let r = a.apply(&it, None, &ApplyContext::default(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        let ItemKind::Setting(s) = &mut it.kind else {
            unreachable!()
        };
        s.payload =
            serde_json::json!({ "guid": 1, "name": "test-secret", "active": "test-secret" });
        let r = a.apply(&it, None, &ApplyContext::default(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap().contains("test-secret"));
        assert!(journal.entries.is_empty());
        assert_eq!(fake.state(), before);
    }

    #[test]
    fn journal_failure_changes_nothing() {
        let fake = Rc::new(FakePower::new());
        let before = fake.state();
        let mut journal = RecJournal::new(|| fake.state());
        journal.fail = true;
        let p = PowerPayload {
            guid: guid_str(&CUSTOM),
            name: "X".into(),
            active: true,
            settings: vec![pv(SLEEP, 0, 0)],
        };
        let r = applier(&fake).apply(&item(&p), None, &ApplyContext::default(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(fake.state(), before);
    }

    /// Máy thật, chỉ đọc: liệt kê gói, gói đang dùng nằm trong danh sách, đọc được thiết lập.
    #[test]
    fn reads_real_schemes_read_only() {
        let api = RealPower;
        let schemes = api.schemes().unwrap();
        assert!(!schemes.is_empty());
        let active = api.active().unwrap();
        assert!(
            schemes.contains(&active),
            "{active:?} không có trong {schemes:?}"
        );
        assert!(!api.name(&active).unwrap().is_empty());
        let settings = api.settings(&active).unwrap();
        let (sub, setting) = settings
            .iter()
            .find(|(s, x)| !api.hidden(s, x))
            .expect("có thiết lập không ẩn");
        assert!(api.read(&active, sub, setting).unwrap().is_some());
        let got = collect_with(&api).unwrap();
        assert_eq!(got.len(), schemes.len());
        assert_eq!(PowerCollector.name(), NAME);
        assert_eq!(
            serde_json::to_value(SettingKind::PowerPlan).unwrap(),
            serde_json::json!(NAME)
        );
    }
}
