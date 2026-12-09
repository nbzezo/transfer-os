//! P2-13: Credential Manager, chỉ mục Generic (`CRED_TYPE_GENERIC`) của user.
//!
//! - Thu (`RunContext::User`, trong phiên của chính user nguồn): `CredEnumerateW`; Windows giải mã
//!   bí mật cho chính user đó. Bỏ mục chỉ sống trong phiên (`CRED_PERSIST_SESSION`) và mục gắn với
//!   máy/thiết bị (tài khoản Microsoft, Xbox, OneDrive, token thiết bị của Office...). Mỗi mục một
//!   `SettingItem`, tên = `TargetName`.
//! - Bí mật (`CredentialBlob`, giá trị thuộc tính) nằm trong payload như khóa Wi-Fi (ADR 0008):
//!   `Debug` viết tay che, không bao giờ vào log/thông báo; gói chưa mã hóa đã có cảnh báo lúc lưu.
//!   Không có file nên không dùng luồng (ADR 0010 chỉ cho nội dung file).
//! - Áp (`RunContext::User`, trong phiên của user đích: `common::require_session_user`): đọc mục
//!   hiện có (`CredReadW`) → giống hệt thì `Skipped` → ghi journal (bản cũ nếu có, kèm băm của bản
//!   sẽ ghi) → `CredWriteW`. Mục đã có trên máy đích bị ghi đè; bản cũ (có bí mật cũ) nằm trong
//!   `undo`, journal có DACL chỉ admin (ADR 0008 mục 6).
//! - Hoàn tác (chỉ trong phiên của `entry.user`, ADR 0007): mục hiện tại còn đúng bản đã ghi → trả
//!   bản cũ (`CredWriteW`) hoặc xóa (`CredDeleteW`); user đã sửa sau đó → giữ nguyên. Lặp lại được.

use std::fmt;

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};

use super::common::{
    Blob, collected, decode, encode, require_session_user, setting_of, target_user, to_result,
    undo_of,
};

const NAME: &str = "credential";

/// `CRED_MAX_CREDENTIAL_BLOB_SIZE` (5 × 512 byte).
pub const MAX_BLOB: usize = 5 * 512;
/// `CRED_MAX_GENERIC_TARGET_NAME_LENGTH`.
const MAX_TARGET: usize = 32767;
/// `CRED_MAX_USERNAME_LENGTH`.
const MAX_USER: usize = 513;
/// `CRED_MAX_STRING_LENGTH` (Comment).
const MAX_COMMENT: usize = 256;
/// `CRED_MAX_ATTRIBUTES`, `CRED_MAX_VALUE_SIZE`, độ dài keyword.
const MAX_ATTRS: usize = 64;
const MAX_ATTR_VALUE: usize = 256;
const MAX_KEYWORD: usize = 256;

/// `CRED_PERSIST_SESSION`, `CRED_PERSIST_LOCAL_MACHINE`, `CRED_PERSIST_ENTERPRISE`.
const PERSIST_SESSION: u32 = 1;
const PERSIST_LOCAL_MACHINE: u32 = 2;
const PERSIST_ENTERPRISE: u32 = 3;

/// Tiền tố `TargetName` gắn với máy, thiết bị hay tài khoản đăng nhập Windows: không chuyển (máy mới
/// tự tạo lại khi đăng nhập). So không phân biệt hoa thường.
const MACHINE_BOUND: [&str; 10] = [
    "virtualapp/didlogical",
    "windowslive:",
    "microsoftaccount:",
    "xblgrts",
    "xbl|",
    "onedrive cached credential",
    "sso_pop_device",
    "sso_pop_user",
    "microsoftoffice",
    "msteams",
];

// ---------------------------------------------------------------------------------------------
// Dữ liệu
// ---------------------------------------------------------------------------------------------

/// Thuộc tính của mục: giá trị có thể là bí mật nên `Debug` (qua `Blob`) chỉ in độ dài.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CredAttr {
    pub keyword: String,
    #[serde(default)]
    pub flags: u32,
    pub value: Blob,
}

/// Một mục Generic. Payload:
///
/// ```json
/// {"target_name":"git:https://github.com","user_name":"octo","comment":null,"target_alias":null,
///  "persist":2,"blob":"<base64>","attributes":[]}
/// ```
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Cred {
    pub target_name: String,
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub target_alias: Option<String>,
    pub persist: u32,
    pub blob: Blob,
    #[serde(default)]
    pub attributes: Vec<CredAttr>,
}

/// Không in bí mật; tên đích và tên đăng nhập không phải bí mật nhưng cũng không cần trong log.
impl fmt::Debug for Cred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cred")
            .field("target_name", &self.target_name)
            .field("persist", &self.persist)
            .field("blob", &self.blob)
            .field("attributes", &self.attributes.len())
            .finish_non_exhaustive()
    }
}

impl Cred {
    /// Kiểm dữ liệu từ máy khác theo giới hạn của Credential Manager. Mục chỉ sống trong phiên
    /// không được chuyển.
    fn validate(&self) -> Result<(), ModelError> {
        self.check(false)
    }

    /// `allow_session`: bản cũ của máy đích trong `undo` có thể là mục chỉ sống trong phiên.
    fn check(&self, allow_session: bool) -> Result<(), ModelError> {
        let bad = |what: &str| {
            ModelError::Other(format!("mục Credential trong gói có {what} không hợp lệ"))
        };
        let text_ok =
            |s: &str, max: usize| s.encode_utf16().count() <= max && !s.chars().any(|c| c == '\0');
        if self.target_name.is_empty() || !text_ok(&self.target_name, MAX_TARGET) {
            return Err(bad("tên đích"));
        }
        if self
            .user_name
            .as_deref()
            .is_some_and(|u| !text_ok(u, MAX_USER))
        {
            return Err(bad("tên đăng nhập"));
        }
        if self
            .comment
            .as_deref()
            .is_some_and(|c| !text_ok(c, MAX_COMMENT))
        {
            return Err(bad("ghi chú"));
        }
        if self
            .target_alias
            .as_deref()
            .is_some_and(|a| !text_ok(a, MAX_TARGET))
        {
            return Err(bad("tên phụ"));
        }
        let persist_ok = matches!(self.persist, PERSIST_LOCAL_MACHINE | PERSIST_ENTERPRISE)
            || (allow_session && self.persist == PERSIST_SESSION);
        if !persist_ok {
            return Err(bad("kiểu lưu"));
        }
        if self.blob.0.len() > MAX_BLOB {
            return Err(bad("độ dài bí mật"));
        }
        if self.attributes.len() > MAX_ATTRS
            || self.attributes.iter().any(|a| {
                a.keyword.is_empty()
                    || !text_ok(&a.keyword, MAX_KEYWORD)
                    || a.value.0.len() > MAX_ATTR_VALUE
            })
        {
            return Err(bad("thuộc tính"));
        }
        Ok(())
    }

    /// Cùng nội dung (bỏ qua `persist`: Windows có thể hạ kiểu lưu theo chính sách).
    fn same_content(&self, other: &Cred) -> bool {
        self.user_name == other.user_name
            && self.blob == other.blob
            && self.comment == other.comment
            && self.target_alias == other.target_alias
            && self.attributes == other.attributes
    }

    /// Băm nội dung (để hoàn tác nhận ra bản mình đã ghi) — BLAKE3 của dạng JSON gọn, không lưu
    /// bí mật dạng rõ của bản mới vào journal.
    fn digest(&self) -> Result<String, ModelError> {
        let content = (
            &self.user_name,
            &self.blob,
            &self.comment,
            &self.target_alias,
            &self.attributes,
        );
        let bytes = serde_json::to_vec(&content)
            .map_err(|_| ModelError::Other("không tuần tự hóa được mục Credential".into()))?;
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }
}

fn machine_bound(target: &str) -> bool {
    let t = target.to_lowercase();
    MACHINE_BOUND.iter().any(|p| t.starts_with(p))
}

/// Bản ghi hoàn tác: `previous` có bí mật cũ của máy đích (journal chỉ admin đọc; ADR 0008).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct CredUndo {
    target_name: String,
    /// Mục trên máy đích trước khi ghi; `None` = chưa có (hoàn tác xóa).
    previous: Option<Cred>,
    /// `Cred::digest` của bản đã ghi.
    written: String,
}

impl fmt::Debug for CredUndo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredUndo")
            .field("target_name", &self.target_name)
            .field("previous", &self.previous)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Lớp API (thật: advapi32; test: giả trong bộ nhớ)
// ---------------------------------------------------------------------------------------------

pub(crate) trait CredApi {
    /// Mọi mục Generic của user đang chạy.
    fn enumerate(&self) -> crate::Result<Vec<Cred>>;
    /// Mục Generic `target`; không có → `None`.
    fn read(&self, target: &str) -> crate::Result<Option<Cred>>;
    fn write(&self, cred: &Cred) -> crate::Result<()>;
    /// Không có → `Ok`.
    fn delete(&self, target: &str) -> crate::Result<()>;
}

pub(crate) struct RealCred;

mod real {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{ERROR_NOT_FOUND, FILETIME};
    use windows::Win32::Security::Credentials::{
        CRED_ENUMERATE_FLAGS, CRED_FLAGS, CRED_PERSIST, CRED_TYPE_GENERIC, CREDENTIAL_ATTRIBUTEW,
        CREDENTIALW, CredDeleteW, CredEnumerateW, CredFree, CredReadW, CredWriteW,
    };
    use windows::core::{HSTRING, PCWSTR, PWSTR};

    use super::{Cred, CredApi, CredAttr, RealCred};
    use crate::settings::common::Blob;
    use crate::{Ctx, WinError};

    fn not_found(e: &windows::core::Error) -> bool {
        e.code() == ERROR_NOT_FOUND.to_hresult()
    }

    /// Chuỗi rộng kết thúc NUL do API cấp; null → `None`.
    ///
    /// SAFETY (cho bên gọi): `p` null hoặc trỏ tới chuỗi kết thúc NUL còn sống.
    unsafe fn opt_str(p: PWSTR) -> crate::Result<Option<String>> {
        if p.is_null() {
            return Ok(None);
        }
        // SAFETY: caller guarantees a live NUL-terminated wide string.
        let s = unsafe { p.to_string() }.map_err(|_| {
            WinError::Invalid("chuỗi trong Credential không phải UTF-16 hợp lệ".into())
        })?;
        Ok(Some(s))
    }

    /// Chép một `CREDENTIALW` do API cấp ra dữ liệu của mình (trước `CredFree`).
    ///
    /// SAFETY (cho bên gọi): `c` là bản ghi hợp lệ do `CredReadW`/`CredEnumerateW` trả, còn sống.
    unsafe fn copy_out(c: &CREDENTIALW) -> crate::Result<Cred> {
        // SAFETY: fields of a live CREDENTIALW from the API: strings are NUL-terminated or null,
        // `CredentialBlob` has `CredentialBlobSize` bytes, `Attributes` has `AttributeCount` entries.
        unsafe {
            let blob = if c.CredentialBlob.is_null() || c.CredentialBlobSize == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec()
            };
            let mut attributes = Vec::new();
            if !c.Attributes.is_null() {
                for a in std::slice::from_raw_parts(c.Attributes, c.AttributeCount as usize) {
                    let value = if a.Value.is_null() || a.ValueSize == 0 {
                        Vec::new()
                    } else {
                        std::slice::from_raw_parts(a.Value, a.ValueSize as usize).to_vec()
                    };
                    attributes.push(CredAttr {
                        keyword: opt_str(a.Keyword)?.unwrap_or_default(),
                        flags: a.Flags,
                        value: Blob(value),
                    });
                }
            }
            Ok(Cred {
                target_name: opt_str(c.TargetName)?.unwrap_or_default(),
                user_name: opt_str(c.UserName)?,
                comment: opt_str(c.Comment)?,
                target_alias: opt_str(c.TargetAlias)?,
                persist: c.Persist.0,
                blob: Blob(blob),
                attributes,
            })
        }
    }

    /// Chuỗi rộng kết thúc NUL, sống cùng bộ đệm.
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    impl CredApi for RealCred {
        fn enumerate(&self) -> crate::Result<Vec<Cred>> {
            let mut count = 0u32;
            let mut list: *mut *mut CREDENTIALW = std::ptr::null_mut();
            // SAFETY: null filter = every credential of the caller; out-pointers are locals.
            let r = unsafe {
                CredEnumerateW(
                    PCWSTR::null(),
                    Some(CRED_ENUMERATE_FLAGS(0)),
                    &mut count,
                    &mut list,
                )
            };
            if let Err(e) = r {
                if not_found(&e) {
                    return Ok(Vec::new());
                }
                return Err(e).ctx("CredEnumerateW");
            }
            let mut out = Vec::new();
            // SAFETY: on success `list` holds `count` pointers to live CREDENTIALW records until
            // `CredFree(list)`; everything is copied out before the free.
            unsafe {
                for &p in std::slice::from_raw_parts(list, count as usize) {
                    let c = &*p;
                    // Mục không đọc được (chuỗi hỏng) bị bỏ, không chặn cả danh sách.
                    if c.Type == CRED_TYPE_GENERIC
                        && let Ok(cred) = copy_out(c)
                    {
                        out.push(cred);
                    }
                }
                CredFree(list as *const c_void);
            }
            Ok(out)
        }

        fn read(&self, target: &str) -> crate::Result<Option<Cred>> {
            let mut p: *mut CREDENTIALW = std::ptr::null_mut();
            // SAFETY: HSTRING is NUL-terminated and outlives the call; `p` is a local out-pointer.
            let r = unsafe { CredReadW(&HSTRING::from(target), CRED_TYPE_GENERIC, None, &mut p) };
            match r {
                Ok(()) => {
                    // SAFETY: success → `p` is a live CREDENTIALW until CredFree; copied first.
                    let cred = unsafe { copy_out(&*p) };
                    // SAFETY: `p` was allocated by CredReadW.
                    unsafe { CredFree(p as *const c_void) };
                    cred.map(Some)
                }
                Err(e) if not_found(&e) => Ok(None),
                Err(e) => Err(e).ctx("CredReadW"),
            }
        }

        fn write(&self, cred: &Cred) -> crate::Result<()> {
            let mut target = wide(&cred.target_name);
            let mut user = cred.user_name.as_deref().map(wide);
            let mut comment = cred.comment.as_deref().map(wide);
            let mut alias = cred.target_alias.as_deref().map(wide);
            let mut blob = cred.blob.0.clone();
            let mut keywords: Vec<Vec<u16>> =
                cred.attributes.iter().map(|a| wide(&a.keyword)).collect();
            let mut values: Vec<Vec<u8>> =
                cred.attributes.iter().map(|a| a.value.0.clone()).collect();
            let mut attrs: Vec<CREDENTIAL_ATTRIBUTEW> = cred
                .attributes
                .iter()
                .zip(keywords.iter_mut().zip(values.iter_mut()))
                .map(|(a, (k, v))| CREDENTIAL_ATTRIBUTEW {
                    Keyword: PWSTR(k.as_mut_ptr()),
                    Flags: a.flags,
                    ValueSize: v.len() as u32,
                    Value: if v.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        v.as_mut_ptr()
                    },
                })
                .collect();
            let opt = |v: &mut Option<Vec<u16>>| {
                v.as_mut().map_or(PWSTR::null(), |w| PWSTR(w.as_mut_ptr()))
            };
            let c = CREDENTIALW {
                Flags: CRED_FLAGS(0),
                Type: CRED_TYPE_GENERIC,
                TargetName: PWSTR(target.as_mut_ptr()),
                Comment: opt(&mut comment),
                LastWritten: FILETIME::default(),
                CredentialBlobSize: blob.len() as u32,
                CredentialBlob: if blob.is_empty() {
                    std::ptr::null_mut()
                } else {
                    blob.as_mut_ptr()
                },
                Persist: CRED_PERSIST(cred.persist),
                AttributeCount: attrs.len() as u32,
                Attributes: if attrs.is_empty() {
                    std::ptr::null_mut()
                } else {
                    attrs.as_mut_ptr()
                },
                TargetAlias: opt(&mut alias),
                UserName: opt(&mut user),
            };
            // SAFETY: every pointer in `c` points into a local buffer (`target`, `user`, `comment`,
            // `alias`, `blob`, `keywords`, `values`, `attrs`) that outlives the call; sizes match.
            let r = unsafe { CredWriteW(&c, 0) };
            // Xóa bản sao bí mật trong bộ đệm của mình.
            blob.fill(0);
            values.iter_mut().for_each(|v| v.fill(0));
            r.ctx("CredWriteW")
        }

        fn delete(&self, target: &str) -> crate::Result<()> {
            // SAFETY: HSTRING is NUL-terminated and outlives the call.
            match unsafe { CredDeleteW(&HSTRING::from(target), CRED_TYPE_GENERIC, None) } {
                Ok(()) => Ok(()),
                Err(e) if not_found(&e) => Ok(()),
                Err(e) => Err(e).ctx("CredDeleteW"),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------------------------

/// Thu mục Generic của phiên user đang chạy (`RunContext::User`).
pub struct CredentialCollector;

impl Collector for CredentialCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::User
    }

    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        collect_with(&RealCred, users, crate::profile::current_user_sid)
    }
}

/// API chỉ thấy mục của phiên đang chạy: `owner` = SID của phiên, và chỉ thu khi user đó có trong
/// `users`.
fn collect_with(
    api: &dyn CredApi,
    users: &[UserProfile],
    session_sid: fn() -> crate::Result<String>,
) -> Result<Vec<Collected>, ModelError> {
    let me = session_sid()?;
    let Some(user) = users.iter().find(|u| u.sid.0.eq_ignore_ascii_case(&me)) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for c in api.enumerate()? {
        if c.persist == PERSIST_SESSION || machine_bound(&c.target_name) || c.validate().is_err() {
            continue;
        }
        let name = c.target_name.clone();
        out.push(collected(
            Some(user.sid.clone()),
            SettingKind::Credential,
            name,
            &c,
        )?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Applier
// ---------------------------------------------------------------------------------------------

/// Áp mục Generic trong phiên user đích.
pub struct CredentialApplier {
    api: Box<dyn CredApi>,
    session_sid: fn() -> crate::Result<String>,
}

impl Default for CredentialApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialApplier {
    pub fn new() -> Self {
        Self {
            api: Box::new(RealCred),
            session_sid: crate::profile::current_user_sid,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Credential)?;
        if item.context != RunContext::User || item.owner.is_none() {
            return Err(ModelError::Other(
                "mục Credential trong gói phải là mục của user".into(),
            ));
        }
        let cred: Cred = decode(&s.payload, "Credential trong gói")?;
        cred.validate()?;
        if cred.target_name != s.name || machine_bound(&cred.target_name) {
            return Err(ModelError::Other(
                "mục Credential trong gói không hợp lệ".into(),
            ));
        }
        let user = target_user(item, ctx);
        require_session_user(user.as_ref(), self.session_sid)?;
        let current = self.api.read(&cred.target_name)?;
        if current.as_ref().is_some_and(|c| c.same_content(&cred)) {
            return Ok((
                ItemStatus::Skipped,
                format!("máy mới đã có thông tin đăng nhập \"{}\"", cred.target_name),
            ));
        }
        let message = if current.is_some() {
            format!(
                "đã ghi đè thông tin đăng nhập \"{}\"; bản cũ được lưu để hoàn tác",
                cred.target_name
            )
        } else {
            format!("đã thêm thông tin đăng nhập \"{}\"", cred.target_name)
        };
        let undo = CredUndo {
            target_name: cred.target_name.clone(),
            previous: current,
            written: cred.digest()?,
        };
        journal.record(JournalEntry {
            owner: NAME.into(),
            user,
            action: JournalAction::Setting {
                kind: SettingKind::Credential,
                name: s.name.clone(),
                undo: encode(&undo)?,
            },
        })?;
        self.api.write(&cred)?;
        Ok((ItemStatus::Done, message))
    }
}

impl Applier for CredentialApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Credential)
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
        let (name, raw) = undo_of(entry, SettingKind::Credential)?;
        let undo: CredUndo = decode(raw, "bản ghi hoàn tác Credential")?;
        if undo.target_name != name
            || undo.target_name.is_empty()
            || undo.target_name.contains('\0')
            || undo.target_name.encode_utf16().count() > MAX_TARGET
        {
            return Err(ModelError::Other(
                "bản ghi hoàn tác Credential không hợp lệ".into(),
            ));
        }
        if let Some(p) = &undo.previous {
            p.check(true)?;
            if p.target_name != undo.target_name {
                return Err(ModelError::Other(
                    "bản ghi hoàn tác Credential không hợp lệ".into(),
                ));
            }
        }
        require_session_user(entry.user.as_ref(), self.session_sid)?;
        let Some(current) = self.api.read(&undo.target_name)? else {
            // Đã gỡ (hoặc chưa kịp ghi): không có gì để làm.
            return Ok(());
        };
        if current.digest()? != undo.written {
            // Không còn là bản mình ghi (user đã sửa, hoặc đã trả bản cũ): giữ nguyên.
            return Ok(());
        }
        match &undo.previous {
            Some(p) => self.api.write(p)?,
            None => self.api.delete(&undo.target_name)?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::super::common::testing::RecJournal;
    use super::*;
    use tos_model::{ItemId, SettingItem, Sid};

    const SOURCE: &str = "S-1-5-21-1-2-3-1001";
    const TARGET: &str = "S-1-5-21-4-5-6-1002";
    const SECRET: &str = "test-password-credential";

    #[derive(Default)]
    struct FakeCred {
        store: RefCell<BTreeMap<String, Cred>>,
        calls: RefCell<Vec<String>>,
    }

    impl CredApi for Rc<FakeCred> {
        fn enumerate(&self) -> crate::Result<Vec<Cred>> {
            self.calls.borrow_mut().push("enumerate".into());
            Ok(self.store.borrow().values().cloned().collect())
        }
        fn read(&self, target: &str) -> crate::Result<Option<Cred>> {
            self.calls.borrow_mut().push(format!("read {target}"));
            Ok(self.store.borrow().get(&target.to_lowercase()).cloned())
        }
        fn write(&self, cred: &Cred) -> crate::Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("write {}", cred.target_name));
            self.store
                .borrow_mut()
                .insert(cred.target_name.to_lowercase(), cred.clone());
            Ok(())
        }
        fn delete(&self, target: &str) -> crate::Result<()> {
            self.calls.borrow_mut().push(format!("delete {target}"));
            self.store.borrow_mut().remove(&target.to_lowercase());
            Ok(())
        }
    }

    impl FakeCred {
        fn with(creds: &[Cred]) -> Rc<Self> {
            let f = Rc::new(Self::default());
            for c in creds {
                f.store
                    .borrow_mut()
                    .insert(c.target_name.to_lowercase(), c.clone());
            }
            f
        }
        fn snapshot(&self) -> Vec<Cred> {
            self.store.borrow().values().cloned().collect()
        }
    }

    fn cred(target: &str, user: &str, secret: &str) -> Cred {
        Cred {
            target_name: target.into(),
            user_name: Some(user.into()),
            comment: None,
            target_alias: None,
            persist: PERSIST_LOCAL_MACHINE,
            blob: Blob(secret.as_bytes().to_vec()),
            attributes: vec![CredAttr {
                keyword: "kind".into(),
                flags: 0,
                value: Blob(format!("{secret}-attr").into_bytes()),
            }],
        }
    }

    fn sid_target() -> crate::Result<String> {
        Ok(TARGET.into())
    }
    fn sid_other() -> crate::Result<String> {
        Ok("S-1-5-21-9-9-9-1003".into())
    }
    fn sid_source() -> crate::Result<String> {
        Ok(SOURCE.into())
    }

    fn applier(
        fake: &Rc<FakeCred>,
        session_sid: fn() -> crate::Result<String>,
    ) -> CredentialApplier {
        CredentialApplier {
            api: Box::new(fake.clone()),
            session_sid,
        }
    }

    fn item(c: &Cred) -> Item {
        Item {
            id: ItemId(9),
            group: "Thông tin đăng nhập".into(),
            context: RunContext::User,
            owner: Some(Sid(SOURCE.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Credential,
                name: c.target_name.clone(),
                payload: encode(c).unwrap(),
                streams: vec![],
            }),
        }
    }

    fn ctx() -> ApplyContext {
        ApplyContext {
            sid_map: [(Sid(SOURCE.into()), Sid(TARGET.into()))].into(),
            manifest_version: 2,
            ..Default::default()
        }
    }

    fn profile(sid: &str) -> UserProfile {
        UserProfile {
            sid: Sid(sid.into()),
            account: "u".into(),
            profile_dir: r"C:\Users\u".into(),
            is_domain: false,
        }
    }

    #[test]
    fn collects_generic_items_of_session_user_only() {
        let mut session_only = cred("app:session", "a", SECRET);
        session_only.persist = PERSIST_SESSION;
        let fake = FakeCred::with(&[
            cred("git:https://example.test", "octo", SECRET),
            session_only,
            cred("MicrosoftAccount:user=x@example.test", "x", SECRET),
            cred("virtualapp/didlogical", "x", SECRET),
            cred("MicrosoftOffice16_Data:SSPI:x", "x", SECRET),
        ]);
        let got = collect_with(&fake, &[profile(SOURCE)], sid_source).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].owner, Some(Sid(SOURCE.into())));
        let ItemKind::Setting(s) = &got[0].kind else {
            unreachable!()
        };
        assert_eq!(s.name, "git:https://example.test");
        assert!(s.streams.is_empty());
        let back: Cred = serde_json::from_value(s.payload.clone()).unwrap();
        assert_eq!(back, cred("git:https://example.test", "octo", SECRET));
        assert!(
            !format!("{:?}", got[0]).contains(SECRET),
            "Debug của mục thu không lộ bí mật"
        );

        // Phiên không phải user nào trong danh sách: không gọi API.
        let fake = FakeCred::with(&[cred("x", "y", SECRET)]);
        assert!(
            collect_with(&fake, &[profile(TARGET)], sid_source)
                .unwrap()
                .is_empty()
        );
        assert!(fake.calls.borrow().is_empty());
        assert_eq!(
            (CredentialCollector.name(), CredentialCollector.context()),
            (NAME, RunContext::User)
        );
    }

    #[test]
    fn apply_new_then_undo_deletes_twice() {
        let fake = FakeCred::with(&[cred("other", "o", "keep")]);
        let before = fake.snapshot();
        let a = applier(&fake, sid_target);
        let snap = fake.clone();
        let mut journal = RecJournal::new(move || format!("{}", snap.store.borrow().len()));
        let c = cred("git:https://example.test", "octo", SECRET);
        let r = a.apply(&item(&c), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(!r.message.unwrap_or_default().contains(SECRET));
        let (entry, at_record) = journal.entries[0].clone();
        assert_eq!(at_record, "1", "journal ghi trước khi CredWrite");
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        assert!(
            !format!("{entry:?}").contains(SECRET),
            "Debug journal không lộ bí mật"
        );
        assert_eq!(fake.snapshot().len(), 2);

        // Áp lại: giống hệt → Skipped, không journal.
        let r = a.apply(&item(&c), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Skipped);
        assert_eq!(journal.entries.len(), 1);

        for _ in 0..2 {
            a.undo(&entry).unwrap();
            assert_eq!(fake.snapshot(), before);
        }
    }

    #[test]
    fn apply_overwrite_then_undo_restores_old_secret() {
        let old = cred("svc", "me", "test-old-secret");
        let fake = FakeCred::with(std::slice::from_ref(&old));
        let a = applier(&fake, sid_target);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(
            &item(&cred("svc", "me", SECRET)),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let entry = journal.entries[0].0.clone();
        assert!(!format!("{entry:?}").contains("test-old-secret"));
        assert_eq!(fake.snapshot()[0].blob.0, SECRET.as_bytes());
        for _ in 0..2 {
            a.undo(&entry).unwrap();
            assert_eq!(fake.snapshot(), vec![old.clone()]);
        }
    }

    #[test]
    fn overwrite_of_session_only_item_undoes() {
        let mut old = cred("svc", "me", "test-old-secret");
        old.persist = PERSIST_SESSION;
        let fake = FakeCred::with(std::slice::from_ref(&old));
        let a = applier(&fake, sid_target);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(
            &item(&cred("svc", "me", SECRET)),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        a.undo(&journal.entries[0].0).unwrap();
        assert_eq!(fake.snapshot(), vec![old]);
    }

    #[test]
    fn undo_keeps_item_changed_after_apply() {
        let fake = FakeCred::with(&[]);
        let a = applier(&fake, sid_target);
        let mut journal = RecJournal::new(String::new);
        a.apply(
            &item(&cred("svc", "me", SECRET)),
            None,
            &ctx(),
            &mut journal,
        );
        let entry = journal.entries[0].0.clone();
        // User đổi mật khẩu sau khi chuyển: hoàn tác không xóa bản mới của user.
        let changed = cred("svc", "me", "test-user-new");
        fake.write(&changed).unwrap();
        a.undo(&entry).unwrap();
        assert_eq!(fake.snapshot(), vec![changed]);
    }

    #[test]
    fn journal_failure_changes_nothing() {
        struct FailJournal;
        impl Journal for FailJournal {
            fn record(&mut self, _: JournalEntry) -> Result<(), ModelError> {
                Err(ModelError::Other("journal hỏng".into()))
            }
            fn reserve_backup(&mut self) -> Result<std::path::PathBuf, ModelError> {
                unreachable!()
            }
        }
        let fake = FakeCred::with(&[]);
        let a = applier(&fake, sid_target);
        let r = a.apply(
            &item(&cred("svc", "me", SECRET)),
            None,
            &ctx(),
            &mut FailJournal,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(fake.snapshot().is_empty());
    }

    #[test]
    fn other_session_user_is_refused_without_api_calls() {
        let fake = FakeCred::with(&[]);
        let a = applier(&fake, sid_other);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(
            &item(&cred("svc", "me", SECRET)),
            None,
            &ctx(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(fake.calls.borrow().is_empty());
        assert!(journal.entries.is_empty());

        // Hoàn tác ở phiên khác: lỗi, không đụng gì.
        let ok = applier(&fake, sid_target);
        ok.apply(
            &item(&cred("svc", "me", SECRET)),
            None,
            &ctx(),
            &mut journal,
        );
        let entry = journal.entries[0].0.clone();
        fake.calls.borrow_mut().clear();
        assert!(a.undo(&entry).is_err());
        assert!(fake.calls.borrow().is_empty());
        let mut orphan = entry.clone();
        orphan.user = None;
        assert!(ok.undo(&orphan).is_err(), "thiếu SID: không đoán");
    }

    #[test]
    fn rejects_bad_payloads() {
        let fake = FakeCred::with(&[]);
        let a = applier(&fake, sid_target);
        let mut journal = RecJournal::new(String::new);
        let mut big = cred("svc", "me", SECRET);
        big.blob = Blob(vec![1; MAX_BLOB + 1]);
        let mut session = cred("svc", "me", SECRET);
        session.persist = PERSIST_SESSION;
        let mut nul = cred("svc", "me", SECRET);
        nul.user_name = Some("a\0b".into());
        let mut many = cred("svc", "me", SECRET);
        many.attributes = vec![many.attributes[0].clone(); MAX_ATTRS + 1];
        for c in [
            big,
            session,
            nul,
            many,
            cred("MicrosoftAccount:x", "x", SECRET),
        ] {
            let r = a.apply(&item(&c), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed, "{:?}", c);
            assert!(!r.message.unwrap_or_default().contains(SECRET));
        }
        // Tên mục khác tên đích trong payload, payload hỏng, mục của máy.
        let mut it = item(&cred("svc", "me", SECRET));
        if let ItemKind::Setting(s) = &mut it.kind {
            s.name = "khac".into();
        }
        assert_eq!(
            a.apply(&it, None, &ctx(), &mut journal).status,
            ItemStatus::Failed
        );
        let mut it = item(&cred("svc", "me", SECRET));
        if let ItemKind::Setting(s) = &mut it.kind {
            s.payload = serde_json::json!({"target_name": "svc", "blob": "không-phải-base64!"});
        }
        let r = a.apply(&it, None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        let mut it = item(&cred("svc", "me", SECRET));
        it.owner = None;
        it.context = RunContext::Admin;
        assert_eq!(
            a.apply(&it, None, &ctx(), &mut journal).status,
            ItemStatus::Failed
        );
        assert!(journal.entries.is_empty());
        assert!(fake.snapshot().is_empty());
    }

    #[test]
    fn debug_hides_secrets() {
        let c = cred("svc", "me", SECRET);
        let undo = CredUndo {
            target_name: "svc".into(),
            previous: Some(c.clone()),
            written: c.digest().unwrap(),
        };
        for s in [format!("{c:?}"), format!("{undo:?}")] {
            assert!(!s.contains(SECRET), "{s}");
        }
    }

    /// Ghi/xóa mục thật trong Credential Manager của user đang chạy: chỉ chạy trên VM.
    #[test]
    #[ignore = "gom vào lượt VM"]
    fn real_apply_and_undo_in_session() {
        let me = crate::profile::current_user_sid().unwrap();
        let target = format!("TransferOS-test:{}", std::process::id());
        let api = RealCred;
        assert!(api.read(&target).unwrap().is_none());
        let a = CredentialApplier::new();
        let c = cred(&target, "tos-test-user", SECRET);
        let mut it = item(&c);
        it.owner = Some(Sid(me.clone()));
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(&it, None, &ApplyContext::default(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(api.read(&target).unwrap().unwrap().same_content(&c));
        assert!(
            api.enumerate()
                .unwrap()
                .iter()
                .any(|x| x.target_name == target)
        );
        let entry = journal.entries[0].0.clone();
        for _ in 0..2 {
            a.undo(&entry).unwrap();
            assert!(api.read(&target).unwrap().is_none());
        }
    }
}
