//! Hồ sơ Wi-Fi kèm mật khẩu (P2-1), qua Native Wifi API (`wlanapi.dll`).
//!
//! - Thu: mỗi hồ sơ (gộp trùng tên giữa các card mạng, card gặp trước thắng) thành một
//!   `SettingItem { kind: WifiProfile, name: <tên hồ sơ>, payload: WifiPayload }`, mục của cả máy
//!   (`owner = None`, `RunContext::Admin`). Hồ sơ do Group Policy đẩy xuống bị bỏ qua: domain tự
//!   đẩy lại trên máy mới. Hồ sơ chỉ dành cho một user (`WLAN_PROFILE_USER`) được ghi như hồ sơ
//!   chung và áp lên máy đích dạng all-user.
//! - Áp: `WlanSetProfile` (all-user, ghi đè) lên **mọi** card Wi-Fi của máy đích, sau khi đã ghi
//!   journal kèm XML cũ của từng card để hoàn tác.
//!
//! Bảo mật: XML có khóa dạng rõ. Khóa không được vào log, `Debug`, thông báo lỗi hay
//! `ItemResult.message`; mọi thông báo chỉ nhắc tên hồ sơ.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingItem, SettingKind,
    UserProfile,
};
use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_SERVICE_NOT_ACTIVE, HANDLE, WIN32_ERROR};
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_API_VERSION_2_0, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST,
    WLAN_PROFILE_GET_PLAINTEXT_KEY, WLAN_PROFILE_GROUP_POLICY, WLAN_PROFILE_INFO,
    WLAN_PROFILE_INFO_LIST,
};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::wlan::{
    WlanCloseHandle, WlanDeleteProfile, WlanEnumInterfaces, WlanFreeMemory, WlanGetProfile,
    WlanGetProfileList, WlanOpenHandle, WlanSetProfile,
};
use crate::{Ctx, Result, WinError};

/// `Collector::name()`/`Applier::name()`: snake_case của `SettingKind::WifiProfile`.
pub const NAME: &str = "wifi_profile";

/// `SettingItem.payload` của `SettingKind::WifiProfile`.
///
/// ```json
/// { "xml": "<?xml ...?><WLANProfile ...>...</WLANProfile>", "has_key": true, "enterprise": false }
/// ```
/// - `xml`: XML hồ sơ đúng như `WlanGetProfile(WLAN_PROFILE_GET_PLAINTEXT_KEY)` trả về; với mạng
///   có mật khẩu, `<keyMaterial>` là **mật khẩu dạng rõ** (`<protected>false</protected>`).
/// - `has_key`: có mật khẩu dạng rõ trong `xml`.
/// - `enterprise`: dùng 802.1X (`<useOneX>true</useOneX>`), tài khoản không chuyển được.
///
/// Hai cờ chỉ để hiển thị; applier tự phân tích lại `xml` (manifest là dữ liệu không tin cậy).
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct WifiPayload {
    pub xml: String,
    pub has_key: bool,
    pub enterprise: bool,
}

impl WifiPayload {
    pub fn from_xml(xml: String) -> Self {
        let info = ProfileInfo::parse(&xml);
        Self {
            has_key: info.as_ref().is_some_and(ProfileInfo::has_plain_key),
            enterprise: info.as_ref().is_some_and(|i| i.one_x),
            xml,
        }
    }
}

impl std::fmt::Debug for WifiPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WifiPayload")
            .field("xml", &format_args!("<{} bytes, redacted>", self.xml.len()))
            .field("has_key", &self.has_key)
            .field("enterprise", &self.enterprise)
            .finish()
    }
}

/// `JournalAction::Setting.undo`: XML cũ (kèm khóa) của hồ sơ trên từng card trước khi ghi;
/// `previous_xml = null` = card đó chưa có hồ sơ, hoàn tác = xóa.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
struct WifiUndo {
    interfaces: Vec<UndoInterface>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
struct UndoInterface {
    /// GUID card dạng `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
    guid: String,
    previous_xml: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Logic thuần (test được, không gọi API)
// ---------------------------------------------------------------------------------------------

/// Các trường của hồ sơ dùng để quyết định và so sánh. Hai hồ sơ "tương đương" khi mọi trường
/// bằng nhau; khoảng trắng, thứ tự thuộc tính và phần tử khác (autoSwitch, MacRandomization...)
/// được bỏ qua.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProfileInfo {
    name: String,
    ssid: Option<String>,
    connection_type: Option<String>,
    connection_mode: Option<String>,
    authentication: String,
    encryption: Option<String>,
    one_x: bool,
    /// Có `<sharedKey>` (WPA/WPA2/WPA3-Personal, WEP).
    key_type: Option<String>,
    key_protected: bool,
    key_material: Option<String>,
}

impl std::fmt::Debug for ProfileInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileInfo")
            .field("name", &self.name)
            .field("ssid", &self.ssid)
            .field("authentication", &self.authentication)
            .field("encryption", &self.encryption)
            .field("one_x", &self.one_x)
            .field("key_type", &self.key_type)
            .field("key_protected", &self.key_protected)
            .field(
                "key_material",
                &self.key_material.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl ProfileInfo {
    pub(crate) fn parse(xml: &str) -> Option<Self> {
        let text = |scope: &str, tag| tag_text(scope, tag).map(unescape);
        let ssid_cfg = tag_text(xml, "SSIDConfig").unwrap_or("");
        let shared = tag_text(xml, "sharedKey");
        Some(Self {
            // `<name>` là phần tử đầu tiên của WLANProfile (xs:sequence), trước SSIDConfig.
            name: text(xml, "name")?,
            ssid: text(ssid_cfg, "hex")
                .map(|h| h.to_ascii_uppercase())
                .or_else(|| text(ssid_cfg, "name")),
            connection_type: text(xml, "connectionType"),
            connection_mode: text(xml, "connectionMode"),
            authentication: text(xml, "authentication")?,
            encryption: text(xml, "encryption"),
            one_x: tag_text(xml, "useOneX").is_some_and(|v| v.eq_ignore_ascii_case("true")),
            key_type: shared.and_then(|s| text(s, "keyType")),
            key_protected: shared
                .and_then(|s| tag_text(s, "protected"))
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            key_material: shared.and_then(|s| text(s, "keyMaterial")),
        })
    }

    fn needs_key(&self) -> bool {
        self.key_type.is_some()
    }

    fn has_plain_key(&self) -> bool {
        !self.key_protected && self.key_material.as_ref().is_some_and(|k| !k.is_empty())
    }
}

/// Nội dung (đã trim) của phần tử `<tag>…</tag>` đầu tiên trong `xml`.
// shortcut: không phải parser XML (không hiểu CDATA, comment, tiền tố namespace, thẻ có thuộc
// tính); đủ cho XML do wlanapi sinh ra. Đổi sang crate XML khi workspace đã có sẵn một crate.
fn tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim())
}

/// Giải 5 thực thể XML có sẵn và tham chiếu số `&#N;`/`&#xN;`; thực thể lạ giữ nguyên.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let decoded = rest.find(';').and_then(|end| {
            let c = match &rest[1..end] {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                e => {
                    let n = match e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => e.strip_prefix('#')?.parse().ok()?,
                    };
                    char::from_u32(n)?
                }
            };
            Some((c, end + 1))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Giữ mục đầu tiên của mỗi tên hồ sơ (gộp trùng tên giữa các card), giữ thứ tự.
fn first_by_name<T>(items: impl IntoIterator<Item = (T, String)>) -> Vec<(T, String)> {
    let mut seen = BTreeSet::new();
    items
        .into_iter()
        .filter(|(_, name)| seen.insert(name.clone()))
        .collect()
}

#[derive(Debug, PartialEq)]
enum Decision {
    Manual(String),
    Skip,
    Write,
}

/// `existing`: hồ sơ cùng tên trên từng card Wi-Fi của máy đích (`None` = chưa có hoặc XML
/// không đọc được); rỗng = máy đích không có card Wi-Fi.
fn decide(new: &ProfileInfo, existing: &[Option<ProfileInfo>]) -> Decision {
    let name = &new.name;
    if new.one_x {
        return Decision::Manual(format!(
            "Mạng Wi-Fi \"{name}\" dùng xác thực doanh nghiệp (802.1X): tài khoản không chuyển \
             được. Hãy kết nối lại trên máy mới và đăng nhập bằng tài khoản được cấp."
        ));
    }
    if new.needs_key() && !new.has_plain_key() {
        return Decision::Manual(format!(
            "Không đọc được mật khẩu mạng Wi-Fi \"{name}\" trên máy cũ: hãy kết nối lại và nhập \
             mật khẩu trên máy mới."
        ));
    }
    if existing.is_empty() {
        return Decision::Manual(format!(
            "Máy mới chưa có card Wi-Fi (hoặc dịch vụ WLAN AutoConfig đang tắt) nên chưa thêm \
             được mạng \"{name}\". Bật Wi-Fi rồi kết nối lại mạng này."
        ));
    }
    if existing.iter().all(|e| e.as_ref() == Some(new)) {
        return Decision::Skip;
    }
    Decision::Write
}

fn build_undo(previous: &[(GUID, Option<String>)]) -> serde_json::Value {
    let undo = WifiUndo {
        interfaces: previous
            .iter()
            .map(|(guid, xml)| UndoInterface {
                guid: format!("{guid:?}"),
                previous_xml: xml.clone(),
            })
            .collect(),
    };
    serde_json::to_value(undo).expect("WifiUndo serializes")
}

/// Từng bước hoàn tác: `(card, Some(xml))` = đặt lại XML cũ, `(card, None)` = xóa hồ sơ.
fn plan_undo(
    undo: &serde_json::Value,
) -> std::result::Result<Vec<(GUID, Option<String>)>, ModelError> {
    // Lỗi serde có thể trích nội dung chuỗi (XML có khóa) nên không đưa vào thông báo.
    let bad = || ModelError::Other("dữ liệu hoàn tác hồ sơ Wi-Fi bị hỏng".into());
    let undo = WifiUndo::deserialize(undo).map_err(|_| bad())?;
    undo.interfaces
        .into_iter()
        .map(|i| {
            Ok((
                GUID::try_from(i.guid.as_str()).map_err(|_| bad())?,
                i.previous_xml,
            ))
        })
        .collect()
}

fn to_collected(xml: String) -> Option<Collected> {
    let name = unescape(tag_text(&xml, "name")?);
    let payload = serde_json::to_value(WifiPayload::from_xml(xml)).ok()?;
    Some(Collected {
        owner: None,
        kind: ItemKind::Setting(SettingItem {
            kind: SettingKind::WifiProfile,
            name,
            payload,
        }),
    })
}

// ---------------------------------------------------------------------------------------------
// Lớp bọc Native Wifi API
// ---------------------------------------------------------------------------------------------

struct WlanHandle(HANDLE);

impl Drop for WlanHandle {
    fn drop(&mut self) {
        // SAFETY: handle came from a successful WlanOpenHandle and is closed exactly once.
        unsafe { WlanCloseHandle(self.0, None) };
    }
}

/// Bộ nhớ do wlanapi cấp: `WlanFreeMemory` khi drop.
struct WlanMem(*const std::ffi::c_void);

impl Drop for WlanMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was returned by a wlanapi call that documents WlanFreeMemory; freed once.
            unsafe { WlanFreeMemory(self.0) };
        }
    }
}

impl WlanHandle {
    /// `None` khi dịch vụ WLAN AutoConfig không chạy (máy không có Wi-Fi).
    fn open() -> Result<Option<Self>> {
        let mut version = 0u32;
        let mut handle = HANDLE::default();
        // SAFETY: both out-pointers are valid locals; the handle is owned by Self and closed on drop.
        let code = WIN32_ERROR(unsafe {
            WlanOpenHandle(WLAN_API_VERSION_2_0, None, &mut version, &mut handle)
        });
        if code == ERROR_SERVICE_NOT_ACTIVE {
            return Ok(None);
        }
        code.ok().ctx("WlanOpenHandle")?;
        Ok(Some(Self(handle)))
    }

    fn interfaces(&self) -> Result<Vec<GUID>> {
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        // SAFETY: valid client handle and out-pointer; the list is freed by WlanMem below.
        WIN32_ERROR(unsafe { WlanEnumInterfaces(self.0, None, &mut list) })
            .ok()
            .ctx("WlanEnumInterfaces")?;
        let _mem = WlanMem(list.cast());
        // SAFETY: on success `list` is a header followed by dwNumberOfItems contiguous entries,
        // alive until `_mem` drops; `&raw const` avoids referencing past the declared [T; 1].
        let items = unsafe {
            std::slice::from_raw_parts(
                (&raw const (*list).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>(),
                (*list).dwNumberOfItems as usize,
            )
        };
        Ok(items.iter().map(|i| i.InterfaceGuid).collect())
    }

    /// Tên hồ sơ trên một card, bỏ hồ sơ Group Policy.
    fn profile_names(&self, guid: &GUID) -> Result<Vec<String>> {
        let mut list: *mut WLAN_PROFILE_INFO_LIST = std::ptr::null_mut();
        // SAFETY: valid handle, GUID pointer and out-pointer; the list is freed by WlanMem below.
        WIN32_ERROR(unsafe { WlanGetProfileList(self.0, guid, None, &mut list) })
            .ok()
            .ctx("WlanGetProfileList")?;
        let _mem = WlanMem(list.cast());
        // SAFETY: same layout contract as WlanEnumInterfaces (header + dwNumberOfItems entries).
        let items = unsafe {
            std::slice::from_raw_parts(
                (&raw const (*list).ProfileInfo).cast::<WLAN_PROFILE_INFO>(),
                (*list).dwNumberOfItems as usize,
            )
        };
        Ok(items
            .iter()
            .filter(|p| p.dwFlags & WLAN_PROFILE_GROUP_POLICY == 0)
            .map(|p| {
                let len = p.strProfileName.iter().position(|&c| c == 0).unwrap_or(256);
                String::from_utf16_lossy(&p.strProfileName[..len])
            })
            .collect())
    }

    /// XML hồ sơ kèm khóa dạng rõ (cần admin; không admin thì khóa ở dạng `protected`).
    /// `None` = card không có hồ sơ tên này.
    fn get_profile(&self, guid: &GUID, name: &str) -> Result<Option<String>> {
        let mut xml = PWSTR::null();
        let mut flags = WLAN_PROFILE_GET_PLAINTEXT_KEY;
        // SAFETY: valid handle/GUID, NUL-terminated name alive for the call, valid out-pointers;
        // the returned string is freed by WlanMem below.
        let code = WIN32_ERROR(unsafe {
            WlanGetProfile(
                self.0,
                guid,
                &HSTRING::from(name),
                None,
                &mut xml,
                Some(&mut flags),
                None,
            )
        });
        if code == ERROR_NOT_FOUND {
            return Ok(None);
        }
        code.ok().ctx(format!("WlanGetProfile({name})"))?;
        let _mem = WlanMem(xml.0.cast());
        // SAFETY: on success `xml` is a NUL-terminated wide string alive until `_mem` drops.
        Ok(Some(String::from_utf16_lossy(unsafe { xml.as_wide() })))
    }

    /// Ghi hồ sơ all-user, ghi đè hồ sơ cùng tên. `name` chỉ dùng cho thông báo lỗi.
    fn set_profile(&self, guid: &GUID, name: &str, xml: &str) -> Result<()> {
        let mut reason = 0u32;
        // SAFETY: valid handle/GUID, NUL-terminated XML alive for the call, null security
        // descriptor (= default), valid out-pointer.
        let code = WIN32_ERROR(unsafe {
            WlanSetProfile(
                self.0,
                guid,
                0,
                &HSTRING::from(xml),
                PCWSTR::null(),
                true,
                None,
                &mut reason,
            )
        });
        code.ok()
            .ctx(format!("WlanSetProfile({name}), mã lý do {reason}"))
    }

    /// Xóa hồ sơ; không còn thì coi là xong.
    fn delete_profile(&self, guid: &GUID, name: &str) -> Result<()> {
        // SAFETY: valid handle/GUID, NUL-terminated name alive for the call.
        let code =
            WIN32_ERROR(unsafe { WlanDeleteProfile(self.0, guid, &HSTRING::from(name), None) });
        if code == ERROR_NOT_FOUND {
            return Ok(());
        }
        code.ok().ctx(format!("WlanDeleteProfile({name})"))
    }
}

// ---------------------------------------------------------------------------------------------
// Collector / Applier
// ---------------------------------------------------------------------------------------------

pub struct WifiCollector;

impl Collector for WifiCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::Admin
    }

    fn collect(&self, _users: &[UserProfile]) -> std::result::Result<Vec<Collected>, ModelError> {
        let Some(wlan) = WlanHandle::open()? else {
            return Ok(Vec::new());
        };
        let mut all = Vec::new();
        for guid in wlan.interfaces()? {
            for name in wlan.profile_names(&guid)? {
                all.push((guid, name));
            }
        }
        let mut out = Vec::new();
        for (guid, name) in first_by_name(all) {
            // Hồ sơ vừa bị xóa giữa hai lời gọi: bỏ qua.
            if let Some(xml) = wlan.get_profile(&guid, &name)? {
                out.extend(to_collected(xml));
            }
        }
        Ok(out)
    }
}

pub struct WifiApplier;

impl WifiApplier {
    fn apply_inner(
        &self,
        setting: &SettingItem,
        journal: &mut dyn Journal,
    ) -> std::result::Result<(ItemStatus, Option<String>), ModelError> {
        // Lỗi serde có thể trích nội dung chuỗi (XML có khóa) nên không đưa vào thông báo.
        let payload = WifiPayload::deserialize(&setting.payload)
            .map_err(|_| ModelError::Other("dữ liệu hồ sơ Wi-Fi trong gói bị hỏng".into()))?;
        let new = ProfileInfo::parse(&payload.xml).ok_or_else(|| {
            ModelError::Other(format!(
                "không đọc được XML hồ sơ Wi-Fi \"{}\" trong gói",
                setting.name
            ))
        })?;
        let wlan = WlanHandle::open()?;
        let mut previous = Vec::new();
        if let Some(wlan) = &wlan {
            for guid in wlan.interfaces()? {
                previous.push((guid, wlan.get_profile(&guid, &new.name)?));
            }
        }
        let parsed: Vec<_> = previous
            .iter()
            .map(|(_, xml)| xml.as_deref().and_then(ProfileInfo::parse))
            .collect();
        match decide(&new, &parsed) {
            Decision::Manual(msg) => return Ok((ItemStatus::Manual, Some(msg))),
            Decision::Skip => {
                return Ok((
                    ItemStatus::Skipped,
                    Some("Máy mới đã có mạng Wi-Fi này.".into()),
                ));
            }
            Decision::Write => {}
        }
        let wlan = wlan.ok_or_else(|| WinError::Invalid("mất kết nối dịch vụ Wi-Fi".into()))?;
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: None,
            action: JournalAction::Setting {
                kind: SettingKind::WifiProfile,
                name: new.name.clone(),
                undo: build_undo(&previous),
            },
        })?;
        for (guid, _) in &previous {
            wlan.set_profile(guid, &new.name, &payload.xml)?;
        }
        Ok((ItemStatus::Done, None))
    }
}

impl Applier for WifiApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::WifiProfile)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        _ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let result = match &item.kind {
            ItemKind::Setting(s) if s.kind == SettingKind::WifiProfile => {
                self.apply_inner(s, journal)
            }
            _ => Err(ModelError::Other(
                "bộ áp dụng Wi-Fi không xử lý loại mục này".into(),
            )),
        };
        let (status, message) =
            result.unwrap_or_else(|e| (ItemStatus::Failed, Some(e.to_string())));
        ItemResult {
            id: item.id,
            status,
            message,
        }
    }

    fn undo(&self, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
        let JournalAction::Setting {
            kind: SettingKind::WifiProfile,
            name,
            undo,
        } = &entry.action
        else {
            return Err(ModelError::Other(
                "bước này không do bộ áp dụng Wi-Fi ghi".into(),
            ));
        };
        let steps = plan_undo(undo)?;
        let wlan = WlanHandle::open()?.ok_or_else(|| {
            WinError::Invalid(format!(
                "dịch vụ WLAN AutoConfig đang tắt, chưa hoàn tác được mạng Wi-Fi \"{name}\""
            ))
        })?;
        for (guid, previous) in steps {
            match previous {
                Some(xml) => wlan.set_profile(&guid, name, &xml)?,
                None => wlan.delete_profile(&guid, name)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "test-password";

    fn psk_xml(key: &str) -> String {
        format!(
            r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Home &amp; Co</name>
	<SSIDConfig>
		<SSID>
			<hex>486f6d652026204361</hex>
			<name>Home &amp; Co</name>
		</SSID>
	</SSIDConfig>
	<connectionType>ESS</connectionType>
	<connectionMode>auto</connectionMode>
	<MSM>
		<security>
			<authEncryption>
				<authentication>WPA2PSK</authentication>
				<encryption>AES</encryption>
				<useOneX>false</useOneX>
			</authEncryption>
			<sharedKey>
				<keyType>passPhrase</keyType>
				<protected>false</protected>
				<keyMaterial>{key}</keyMaterial>
			</sharedKey>
		</security>
	</MSM>
</WLANProfile>"#
        )
    }

    const OPEN_XML: &str = r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Cafe</name>
	<SSIDConfig><SSID><name>Cafe</name></SSID></SSIDConfig>
	<connectionType>ESS</connectionType>
	<connectionMode>manual</connectionMode>
	<MSM><security><authEncryption>
		<authentication>open</authentication>
		<encryption>none</encryption>
		<useOneX>false</useOneX>
	</authEncryption></security></MSM>
</WLANProfile>"#;

    const ENTERPRISE_XML: &str = r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Corp</name>
	<SSIDConfig><SSID><name>Corp</name></SSID></SSIDConfig>
	<connectionType>ESS</connectionType>
	<MSM><security>
		<authEncryption>
			<authentication>WPA2</authentication>
			<encryption>AES</encryption>
			<useOneX>true</useOneX>
		</authEncryption>
		<OneX xmlns="http://www.microsoft.com/networking/OneX/v1"><EAPConfig/></OneX>
	</security></MSM>
</WLANProfile>"#;

    fn parse(xml: &str) -> ProfileInfo {
        ProfileInfo::parse(xml).expect("sample parses")
    }

    #[test]
    fn wpa2_psk_writes_with_plain_key() {
        let xml = psk_xml(KEY);
        let info = parse(&xml);
        assert_eq!(info.name, "Home & Co");
        assert_eq!(info.ssid.as_deref(), Some("486F6D652026204361"));
        assert_eq!(info.authentication, "WPA2PSK");
        assert!(info.has_plain_key() && !info.one_x);
        assert_eq!(info.key_material.as_deref(), Some(KEY));

        let payload = WifiPayload::from_xml(xml);
        assert!(payload.has_key && !payload.enterprise);

        assert_eq!(decide(&info, &[None]), Decision::Write);
        let item = to_collected(payload.xml).unwrap();
        assert_eq!(item.owner, None);
        let ItemKind::Setting(s) = item.kind else {
            panic!("not a setting")
        };
        assert_eq!(
            (s.kind, s.name.as_str()),
            (SettingKind::WifiProfile, "Home & Co")
        );
        assert_eq!(s.payload["has_key"], true);
    }

    #[test]
    fn open_network_needs_no_key() {
        let info = parse(OPEN_XML);
        assert!(!info.needs_key());
        assert!(!WifiPayload::from_xml(OPEN_XML.into()).has_key);
        assert_eq!(decide(&info, &[None, None]), Decision::Write);
    }

    #[test]
    fn enterprise_is_manual() {
        let info = parse(ENTERPRISE_XML);
        assert!(WifiPayload::from_xml(ENTERPRISE_XML.into()).enterprise);
        let Decision::Manual(msg) = decide(&info, &[None]) else {
            panic!("expected manual")
        };
        assert!(msg.contains("802.1X") && msg.contains("Corp"));
    }

    #[test]
    fn protected_key_is_manual() {
        let xml = psk_xml("01000000D08C9DDF").replace(
            "<protected>false</protected>",
            "<protected>true</protected>",
        );
        let info = parse(&xml);
        assert!(!WifiPayload::from_xml(xml).has_key);
        assert!(matches!(decide(&info, &[None]), Decision::Manual(_)));
    }

    #[test]
    fn no_wifi_adapter_is_manual() {
        let Decision::Manual(msg) = decide(&parse(OPEN_XML), &[]) else {
            panic!("expected manual")
        };
        assert!(msg.contains("card Wi-Fi"));
    }

    #[test]
    fn equivalent_profile_is_skipped() {
        let new = parse(&psk_xml(KEY));
        // Khác khoảng trắng, có thêm phần tử không đáng kể, hex chữ hoa: vẫn tương đương.
        let same = psk_xml(KEY)
            .replace("\n\t", "")
            .replace("486f6d652026204361", "486F6D652026204361")
            .replace(
                "</connectionMode>",
                "</connectionMode><autoSwitch>false</autoSwitch>",
            );
        assert_eq!(decide(&new, &[Some(parse(&same))]), Decision::Skip);
        // Một card chưa có, hoặc khác mật khẩu → ghi.
        assert_eq!(decide(&new, &[Some(parse(&same)), None]), Decision::Write);
        let other = parse(&psk_xml("other-test-password"));
        assert_eq!(decide(&new, &[Some(other)]), Decision::Write);
    }

    #[test]
    fn duplicate_names_merged_across_adapters() {
        let merged = first_by_name([
            (1, "Home".to_string()),
            (1, "Cafe".to_string()),
            (2, "Home".to_string()),
            (2, "Office".to_string()),
        ]);
        assert_eq!(
            merged,
            [
                (1, "Home".to_string()),
                (1, "Cafe".to_string()),
                (2, "Office".to_string())
            ]
        );
    }

    #[test]
    fn debug_never_shows_key() {
        let xml = psk_xml(KEY);
        let payload = format!("{:?}", WifiPayload::from_xml(xml.clone()));
        let info = format!("{:?}", parse(&xml));
        for s in [&payload, &info] {
            assert!(!s.contains(KEY), "key leaked: {s}");
        }
        assert!(info.contains("Home & Co"));
    }

    #[test]
    fn corrupt_payload_error_hides_key() {
        let mut journal = NoJournal;
        let setting = SettingItem {
            kind: SettingKind::WifiProfile,
            name: "x".into(),
            payload: serde_json::json!({ "xml": 1, "has_key": KEY, "enterprise": false }),
        };
        let err = WifiApplier.apply_inner(&setting, &mut journal).unwrap_err();
        assert!(!err.to_string().contains(KEY));
    }

    struct NoJournal;

    impl Journal for NoJournal {
        fn record(&mut self, _: JournalEntry) -> std::result::Result<(), ModelError> {
            panic!("must not record")
        }
        fn reserve_backup(&mut self) -> std::result::Result<std::path::PathBuf, ModelError> {
            panic!("must not reserve")
        }
    }

    #[test]
    fn undo_without_previous_profile_deletes() {
        let guid = GUID::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let undo = build_undo(&[(guid, None)]);
        assert_eq!(plan_undo(&undo).unwrap(), [(guid, None)]);

        let old = psk_xml(KEY);
        let undo = build_undo(&[(guid, Some(old.clone()))]);
        assert_eq!(plan_undo(&undo).unwrap(), [(guid, Some(old))]);

        assert!(plan_undo(&serde_json::json!({ "interfaces": [{ "guid": "bad" }] })).is_err());
    }

    #[test]
    fn unescape_entities() {
        assert_eq!(unescape("a&amp;b&lt;&#39;&#x41;&bogus;"), "a&b<'A&bogus;");
    }
}
