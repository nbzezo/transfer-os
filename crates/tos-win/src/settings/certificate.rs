//! P2-11: chứng chỉ cá nhân có khóa riêng xuất được (kho `CurrentUser\My`), theo ADR 0012
//! (phương án A).
//!
//! - Thu (`RunContext::User`, trong phiên của chính user nguồn): mỗi chứng chỉ có khóa riêng một
//!   mục. Xuất PFX chỉ gồm **chứng chỉ lá + khóa riêng** (kho bộ nhớ, không kèm chuỗi) bằng
//!   `PFXExportCertStoreEx`, im lặng (`PKCS12_EXPORT_SILENT`), mật khẩu tạm 32 byte ngẫu nhiên
//!   (`BCryptGenRandom`), sinh mới cho mỗi chứng chỉ. PFX và mật khẩu nằm trong payload (base64):
//!   gói chưa mã hóa tới P6-2 nên mật khẩu đi cùng gói không bảo vệ thêm; nó chỉ để
//!   `PFXImportCertStore` chạy được. Chuỗi mật khẩu đưa cho API là 64 ký tự hex của 32 byte đó.
//!   `Debug` viết tay che cả hai (ADR 0008); bộ đệm PFX và mật khẩu ghi đè bằng 0 sau khi dùng.
//!   Không có file nên không dùng luồng (ngoại lệ hẹp ADR 0012 mục 5).
//! - Khóa không xuất được (hoặc cần hỏi người dùng), PFX lớn hơn `MAX_PFX`, hay xuất lỗi → mục vẫn
//!   thu, không có PFX, kèm lý do; máy đích trả `Manual`.
//! - Áp (`RunContext::User`, trong phiên user đích: `common::require_session_user`): đã có chứng chỉ
//!   cùng thumbprint kèm khóa → `Skipped`; có mà thiếu khóa → `Manual`; chưa có → ghi journal
//!   (thumbprint) → `PFXImportCertStore` (khóa vào kho khóa của user, giữ "xuất được" như máy cũ)
//!   → thêm đúng chứng chỉ có thumbprint đó vào `My` (`CERT_STORE_ADD_NEW`). Khóa của chứng chỉ khác
//!   lỡ có trong PFX bị xóa ngay.
//! - Hoàn tác (chỉ trong phiên của `entry.user`, ADR 0007): xóa khóa riêng và chứng chỉ có thumbprint
//!   đó khỏi `My`; không có → xong. Lặp lại được.
//! - Giới hạn đã biết: mất điện giữa `PFXImportCertStore` và thêm vào `My` để lại một khóa riêng mồ
//!   côi trong kho khóa của user (không chứng chỉ nào trỏ tới).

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

const NAME: &str = "certificate";

/// Trần PFX (byte, trước base64): base64 ≈ 43,7 KiB, dưới trần payload 64 KiB (ADR 0010).
pub const MAX_PFX: usize = 32 * 1024;
/// Mật khẩu tạm: 32 byte ngẫu nhiên.
const PASSWORD_BYTES: usize = 32;
/// Độ dài tối đa của chuỗi hiển thị (subject, issuer).
const MAX_TEXT: usize = 1024;

// ---------------------------------------------------------------------------------------------
// Dữ liệu
// ---------------------------------------------------------------------------------------------

/// Vì sao mục không mang PFX.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Missing {
    /// Khóa riêng đánh dấu không xuất được, hoặc cần người dùng xác nhận (bảo vệ mạnh).
    NotExportable,
    /// PFX lớn hơn `MAX_PFX`.
    TooLarge,
    /// Xuất lỗi vì lý do khác.
    ExportFailed,
}

/// Payload:
///
/// ```json
/// {"thumbprint":"0123…(40 hex)","subject":"Nguyễn Văn A","issuer":"Contoso CA",
///  "not_after":"2027-05-01","pfx":"<base64>","password":"<base64 của 32 byte>"}
/// ```
///
/// Không mang PFX: `"missing":"not_exportable" | "too_large" | "export_failed"`, không có `pfx`
/// và `password`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CertPayload {
    /// SHA-1 của chứng chỉ, 40 ký tự hex hoa.
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    /// Ngày hết hạn `YYYY-MM-DD` (UTC), chỉ để hiển thị.
    pub not_after: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pfx: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Missing>,
}

/// Không in PFX và mật khẩu (`Blob` chỉ in độ dài).
impl fmt::Debug for CertPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertPayload")
            .field("thumbprint", &self.thumbprint)
            .field("pfx", &self.pfx)
            .field("password", &self.password)
            .field("missing", &self.missing)
            .finish_non_exhaustive()
    }
}

/// Chuỗi mật khẩu đưa cho API: hex thường của 32 byte. Bên gọi xóa sau khi dùng
/// ([`wipe_string`]).
fn api_password(pw: &Blob) -> String {
    pw.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn wipe_string(s: String) {
    s.into_bytes().fill(0);
}

/// Ghi đè PFX và mật khẩu bằng 0 (ADR 0012 mục 4).
fn wipe(p: &mut CertPayload) {
    for b in [&mut p.pfx, &mut p.password].into_iter().flatten() {
        b.0.fill(0);
    }
}

fn valid_thumbprint(t: &str) -> bool {
    t.len() == 40
        && t.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn valid_text(s: &str) -> bool {
    s.chars().count() <= MAX_TEXT && !s.chars().any(char::is_control)
}

impl CertPayload {
    fn validate(&self) -> Result<(), ModelError> {
        let bad =
            |what: &str| ModelError::Other(format!("chứng chỉ trong gói có {what} không hợp lệ"));
        if !valid_thumbprint(&self.thumbprint) {
            return Err(bad("thumbprint"));
        }
        if !valid_text(&self.subject) || !valid_text(&self.issuer) || !valid_text(&self.not_after) {
            return Err(bad("tên"));
        }
        match (&self.pfx, &self.password, self.missing) {
            (Some(pfx), Some(pw), None) => {
                if pfx.0.is_empty() || pfx.0.len() > MAX_PFX {
                    return Err(bad("độ dài PFX"));
                }
                if pw.0.len() != PASSWORD_BYTES {
                    return Err(bad("mật khẩu tạm"));
                }
            }
            (None, None, Some(_)) => {}
            _ => return Err(bad("dữ liệu PFX")),
        }
        Ok(())
    }

    /// Tên hiển thị của mục: subject kèm 8 ký tự đầu thumbprint (subject có thể trùng).
    fn item_name(&self) -> String {
        format!("{} ({})", self.subject, &self.thumbprint[..8])
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct CertUndo {
    thumbprint: String,
}

// ---------------------------------------------------------------------------------------------
// Lớp API (thật: crypt32/ncrypt; test: giả trong bộ nhớ)
// ---------------------------------------------------------------------------------------------

/// Chứng chỉ có khóa riêng trong `CurrentUser\My`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertInfo {
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
}

pub(crate) enum Export {
    Pfx(Vec<u8>),
    NotExportable,
    /// PFX lớn hơn `MAX_PFX` (không lấy nội dung).
    TooLarge,
}

pub(crate) trait CertApi {
    /// Chứng chỉ **có khóa riêng** trong `CurrentUser\My`.
    fn list(&self) -> crate::Result<Vec<CertInfo>>;
    /// PFX chỉ gồm chứng chỉ lá + khóa riêng, mật khẩu `password`, không hiện hộp thoại.
    fn export(&self, thumbprint: &str, password: &str) -> crate::Result<Export>;
    /// `None` = không có; `Some(có khóa riêng)`.
    fn find(&self, thumbprint: &str) -> crate::Result<Option<bool>>;
    /// Nhập PFX, thêm đúng chứng chỉ `thumbprint` vào `My` (lỗi nếu đã có hoặc PFX không chứa nó).
    fn import(&self, pfx: &[u8], password: &str, thumbprint: &str) -> crate::Result<()>;
    /// Xóa khóa riêng và chứng chỉ `thumbprint` khỏi `My`; không có → `Ok`.
    fn remove(&self, thumbprint: &str) -> crate::Result<()>;
}

pub(crate) struct RealCert;

mod real {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_FIND_SHA1_HASH, CERT_KEY_PROV_INFO_PROP_ID, CERT_KEY_SPEC,
        CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS,
        CERT_QUERY_ENCODING_TYPE, CERT_SHA1_HASH_PROP_ID, CERT_STORE_ADD_ALWAYS,
        CERT_STORE_ADD_NEW, CERT_STORE_PROV_MEMORY, CERT_STORE_PROV_SYSTEM_W,
        CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER, CRYPT_DELETEKEYSET,
        CRYPT_EXPORTABLE, CRYPT_INTEGER_BLOB, CRYPT_KEY_PROV_INFO, CRYPT_MACHINE_KEYSET,
        CRYPT_SILENT, CRYPT_USER_KEYSET, CertAddCertificateContextToStore, CertCloseStore,
        CertDeleteCertificateFromStore, CertEnumCertificatesInStore, CertFindCertificateInStore,
        CertFreeCertificateContext, CertGetCertificateContextProperty, CertGetNameStringW,
        CertOpenStore, CryptAcquireContextW, EXPORT_PRIVATE_KEYS, HCERTSTORE, NCRYPT_HANDLE,
        NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG, NCryptDeleteKey,
        NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, PFXExportCertStoreEx,
        PFXImportCertStore, PKCS_7_ASN_ENCODING, PKCS12_EXPORT_SILENT, REPORT_NO_PRIVATE_KEY,
        REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY, X509_ASN_ENCODING,
    };
    use windows::Win32::System::Time::FileTimeToSystemTime;
    use windows::core::{HRESULT, PCWSTR, w};

    use super::{CertApi, CertInfo, Export, RealCert};
    use crate::{Ctx, WinError};

    const ENCODING: CERT_QUERY_ENCODING_TYPE =
        CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);
    /// NTE_BAD_KEY_STATE, NTE_PERM, NTE_NOT_SUPPORTED, NTE_SILENT_CONTEXT: khóa không xuất được
    /// hoặc cần hộp thoại (bảo vệ mạnh).
    const NOT_EXPORTABLE: [u32; 4] = [0x8009_000B, 0x8009_0010, 0x8009_0029, 0x8009_0022];

    /// Chuỗi rộng kết thúc NUL cho mật khẩu, ghi đè bằng 0 khi drop.
    struct Wide(Vec<u16>);

    impl Wide {
        fn new(s: &str) -> Self {
            Self(s.encode_utf16().chain(std::iter::once(0)).collect())
        }
        fn pcwstr(&self) -> PCWSTR {
            PCWSTR(self.0.as_ptr())
        }
    }

    impl Drop for Wide {
        fn drop(&mut self) {
            self.0.fill(0);
        }
    }

    /// Đếm chứng chỉ trong PFX, không lưu khóa (`PKCS12_NO_PERSIST_KEY`): kiểm "PFX chỉ có chứng
    /// chỉ lá" trên VM.
    #[cfg(test)]
    pub(super) fn pfx_cert_count(pfx: &[u8], password: &str) -> crate::Result<usize> {
        use windows::Win32::Security::Cryptography::PKCS12_NO_PERSIST_KEY;
        let blob = CRYPT_INTEGER_BLOB {
            cbData: pfx.len() as u32,
            pbData: pfx.as_ptr() as *mut u8,
        };
        let pw = Wide::new(password);
        // SAFETY: `blob` points at `pfx`; keys are kept in memory only.
        let store = Store(
            unsafe { PFXImportCertStore(&blob, pw.pcwstr(), PKCS12_NO_PERSIST_KEY) }
                .ctx("đọc PFX")?,
        );
        let mut n = 0;
        let mut prev: *mut CERT_CONTEXT = std::ptr::null_mut();
        loop {
            // SAFETY: enumeration over a live store; frees `prev`.
            let ctx = unsafe {
                CertEnumCertificatesInStore(store.0, (!prev.is_null()).then_some(prev as *const _))
            };
            if ctx.is_null() {
                break;
            }
            prev = ctx;
            n += 1;
        }
        Ok(n)
    }

    /// Kho chứng chỉ, đóng khi drop.
    struct Store(HCERTSTORE);

    impl Drop for Store {
        fn drop(&mut self) {
            // SAFETY: the handle came from CertOpenStore/PFXImportCertStore and is closed once.
            let _ = unsafe { CertCloseStore(Some(self.0), 0) };
        }
    }

    /// Ngữ cảnh chứng chỉ do `CertFind…` trả, giải phóng khi drop.
    struct Cert(*mut CERT_CONTEXT);

    impl Drop for Cert {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a context returned by CertFindCertificateInStore, freed once.
                let _ = unsafe { CertFreeCertificateContext(Some(self.0)) };
            }
        }
    }

    fn open_my(read_only: bool) -> crate::Result<Store> {
        let mut flags = CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER);
        if read_only {
            flags |= CERT_STORE_READONLY_FLAG;
        }
        // SAFETY: system-store provider with a static NUL-terminated wide store name.
        let h = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                flags,
                Some(w!("MY").as_ptr() as *const c_void),
            )
        }
        .ctx("mở kho chứng chỉ cá nhân")?;
        Ok(Store(h))
    }

    fn hash_bytes(thumbprint: &str) -> crate::Result<[u8; 20]> {
        let mut out = [0u8; 20];
        if thumbprint.len() != 40 {
            return Err(WinError::Invalid("thumbprint không hợp lệ".into()));
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&thumbprint[2 * i..2 * i + 2], 16)
                .map_err(|_| WinError::Invalid("thumbprint không hợp lệ".into()))?;
        }
        Ok(out)
    }

    /// Tìm chứng chỉ theo SHA-1 trong `store`; không có → `None`.
    fn find_in(store: &Store, hash: &[u8; 20]) -> Option<Cert> {
        let blob = CRYPT_INTEGER_BLOB {
            cbData: 20,
            pbData: hash.as_ptr() as *mut u8,
        };
        // SAFETY: `blob` points at 20 live bytes for the call; the store handle is open.
        let p = unsafe {
            CertFindCertificateInStore(
                store.0,
                ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                Some(&blob as *const _ as *const c_void),
                None,
            )
        };
        (!p.is_null()).then_some(Cert(p))
    }

    /// Thuộc tính của chứng chỉ vào bộ đệm thẳng hàng 8 byte; không có → `None`.
    ///
    /// SAFETY (cho bên gọi): `ctx` là ngữ cảnh chứng chỉ còn sống.
    unsafe fn property(ctx: *const CERT_CONTEXT, id: u32) -> Option<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: size query with a null buffer.
        unsafe { CertGetCertificateContextProperty(ctx, id, None, &mut len) }.ok()?;
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` bytes.
        unsafe {
            CertGetCertificateContextProperty(
                ctx,
                id,
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut len,
            )
        }
        .ok()?;
        Some(buf)
    }

    /// SAFETY (cho bên gọi): `ctx` còn sống.
    unsafe fn thumbprint(ctx: *const CERT_CONTEXT) -> Option<String> {
        // SAFETY: forwarded.
        let buf = unsafe { property(ctx, CERT_SHA1_HASH_PROP_ID) }?;
        // SAFETY: the SHA-1 property is 20 bytes; `buf` has at least that many.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, 20) };
        Some(bytes.iter().map(|b| format!("{b:02X}")).collect())
    }

    /// SAFETY (cho bên gọi): `ctx` còn sống.
    unsafe fn name(ctx: *const CERT_CONTEXT, flags: u32) -> String {
        // SAFETY: size query (returns length incl. NUL), then fill a buffer of that length.
        unsafe {
            let n = CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, None, None);
            if n <= 1 {
                return String::new();
            }
            let mut buf = vec![0u16; n as usize];
            let n = CertGetNameStringW(
                ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                None,
                Some(&mut buf),
            );
            String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
        }
    }

    fn date(ft: &FILETIME) -> String {
        let mut st = SYSTEMTIME::default();
        // SAFETY: both pointers are to locals.
        match unsafe { FileTimeToSystemTime(ft, &mut st) } {
            Ok(()) => format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay),
            Err(_) => String::new(),
        }
    }

    /// Xóa khóa riêng mà chứng chỉ trỏ tới (CNG hoặc CAPI); không có khóa → `Ok`.
    ///
    /// SAFETY (cho bên gọi): `ctx` còn sống.
    unsafe fn delete_key(ctx: *const CERT_CONTEXT) -> crate::Result<()> {
        // SAFETY: forwarded.
        let Some(buf) = (unsafe { property(ctx, CERT_KEY_PROV_INFO_PROP_ID) }) else {
            return Ok(());
        };
        // SAFETY: the property is a CRYPT_KEY_PROV_INFO followed by its strings, all inside `buf`
        // (8-byte aligned), alive for this function.
        let info = unsafe { &*(buf.as_ptr() as *const CRYPT_KEY_PROV_INFO) };
        let container = PCWSTR(info.pwszContainerName.0);
        let provider = PCWSTR(info.pwszProvName.0);
        if info.dwProvType == 0 {
            // CNG.
            let mut prov = NCRYPT_PROV_HANDLE::default();
            // SAFETY: provider name points into `buf`; out-pointer is a local.
            unsafe { NCryptOpenStorageProvider(&mut prov, provider, 0) }.ctx("mở kho khóa")?;
            let mut key = NCRYPT_KEY_HANDLE::default();
            let silent = NCRYPT_SILENT_FLAG
                | windows::Win32::Security::Cryptography::NCRYPT_FLAGS(
                    info.dwFlags.0 & CRYPT_MACHINE_KEYSET.0,
                );
            // SAFETY: provider handle is open; container name points into `buf`.
            let r = unsafe {
                NCryptOpenKey(
                    prov,
                    &mut key,
                    container,
                    CERT_KEY_SPEC(info.dwKeySpec),
                    silent,
                )
            };
            let r = r.and_then(|()| {
                // SAFETY: the key handle is open; NCryptDeleteKey frees it on success.
                let d = unsafe { NCryptDeleteKey(key, 0) };
                if d.is_err() {
                    // SAFETY: on failure the key handle is still open and must be freed once.
                    let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(key.0)) };
                }
                d
            });
            // SAFETY: the provider handle is open and freed once.
            let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(prov.0)) };
            match r {
                Ok(()) => Ok(()),
                // NTE_BAD_KEYSET: khóa đã không còn.
                Err(e) if e.code() == HRESULT(0x8009_0016_u32 as i32) => Ok(()),
                Err(e) => Err(e).ctx("xóa khóa riêng"),
            }
        } else {
            let mut h = 0usize;
            let flags =
                CRYPT_DELETEKEYSET | CRYPT_SILENT | (info.dwFlags.0 & CRYPT_MACHINE_KEYSET.0);
            // SAFETY: names point into `buf`; with CRYPT_DELETEKEYSET no handle is returned.
            match unsafe {
                CryptAcquireContextW(&mut h, container, provider, info.dwProvType, flags)
            } {
                Ok(()) => Ok(()),
                Err(e) if e.code() == HRESULT(0x8009_0016_u32 as i32) => Ok(()),
                Err(e) => Err(e).ctx("xóa khóa riêng"),
            }
        }
    }

    impl CertApi for RealCert {
        fn list(&self) -> crate::Result<Vec<CertInfo>> {
            let store = open_my(true)?;
            let mut out = Vec::new();
            let mut prev: *mut CERT_CONTEXT = std::ptr::null_mut();
            loop {
                // SAFETY: enumeration frees `prev` and returns the next context (or null at the end).
                let ctx = unsafe {
                    CertEnumCertificatesInStore(
                        store.0,
                        (!prev.is_null()).then_some(prev as *const _),
                    )
                };
                if ctx.is_null() {
                    break;
                }
                prev = ctx;
                // SAFETY: `ctx` is live until the next enumeration call.
                unsafe {
                    if property(ctx, CERT_KEY_PROV_INFO_PROP_ID).is_none() {
                        continue;
                    }
                    let Some(thumbprint) = thumbprint(ctx) else {
                        continue;
                    };
                    let not_after = date(&(*(*ctx).pCertInfo).NotAfter);
                    out.push(CertInfo {
                        thumbprint,
                        subject: name(ctx, 0),
                        issuer: name(ctx, CERT_NAME_ISSUER_FLAG),
                        not_after,
                    });
                }
            }
            Ok(out)
        }

        fn export(&self, thumbprint: &str, password: &str) -> crate::Result<Export> {
            let my = open_my(true)?;
            let cert = find_in(&my, &hash_bytes(thumbprint)?)
                .ok_or_else(|| WinError::Invalid("không thấy chứng chỉ cần xuất".into()))?;
            // SAFETY: memory-store provider needs no parameter.
            let mem = Store(
                unsafe {
                    CertOpenStore(
                        CERT_STORE_PROV_MEMORY,
                        CERT_QUERY_ENCODING_TYPE(0),
                        None,
                        CERT_OPEN_STORE_FLAGS(0),
                        None,
                    )
                }
                .ctx("tạo kho tạm")?,
            );
            // SAFETY: both handles are live; a copy (with its key link) goes into `mem`.
            unsafe {
                CertAddCertificateContextToStore(Some(mem.0), cert.0, CERT_STORE_ADD_ALWAYS, None)
            }
            .ctx("chép chứng chỉ vào kho tạm")?;
            let pw = Wide::new(password);
            let flags = EXPORT_PRIVATE_KEYS
                | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY
                | REPORT_NO_PRIVATE_KEY
                | PKCS12_EXPORT_SILENT;
            let classify = |e: windows::core::Error| {
                if NOT_EXPORTABLE.contains(&(e.code().0 as u32)) {
                    Ok(Export::NotExportable)
                } else {
                    Err(e).ctx("xuất PFX")
                }
            };
            // Lượt 1: hỏi kích thước (bộ đệm null).
            let mut blob = CRYPT_INTEGER_BLOB::default();
            // SAFETY: `mem` is open, `pw` is a live NUL-terminated wide string, null buffer.
            if let Err(e) = unsafe {
                PFXExportCertStoreEx(mem.0, &mut blob, pw.pcwstr(), std::ptr::null(), flags)
            } {
                return classify(e);
            }
            if blob.cbData as usize > super::MAX_PFX {
                return Ok(Export::TooLarge);
            }
            // Lượt 2: ghi vào `buf`.
            let mut buf = vec![0u8; blob.cbData as usize];
            blob.pbData = buf.as_mut_ptr();
            // SAFETY: `blob` points at `buf` with its length for the call; `pw` as above.
            if let Err(e) = unsafe {
                PFXExportCertStoreEx(mem.0, &mut blob, pw.pcwstr(), std::ptr::null(), flags)
            } {
                buf.fill(0);
                return classify(e);
            }
            buf.truncate(blob.cbData as usize);
            Ok(Export::Pfx(buf))
        }

        fn find(&self, thumbprint: &str) -> crate::Result<Option<bool>> {
            let my = open_my(true)?;
            Ok(find_in(&my, &hash_bytes(thumbprint)?).map(|c| {
                // SAFETY: `c` is a live context.
                unsafe { property(c.0, CERT_KEY_PROV_INFO_PROP_ID) }.is_some()
            }))
        }

        fn import(&self, pfx: &[u8], password: &str, thumbprint: &str) -> crate::Result<()> {
            let hash = hash_bytes(thumbprint)?;
            let blob = CRYPT_INTEGER_BLOB {
                cbData: pfx.len() as u32,
                pbData: pfx.as_ptr() as *mut u8,
            };
            let pw = Wide::new(password);
            // SAFETY: `blob` points at `pfx` for the call; keys go to the user's key store.
            let tmp = Store(
                unsafe {
                    PFXImportCertStore(&blob, pw.pcwstr(), CRYPT_USER_KEYSET | CRYPT_EXPORTABLE)
                }
                .ctx("nhập PFX")?,
            );
            drop(pw);
            // Xóa khóa của mọi chứng chỉ trong PFX trừ `keep` (dọn khi lỗi, hoặc chứng chỉ thừa).
            let cleanup = |keep: Option<*const CERT_CONTEXT>| {
                let mut prev: *mut CERT_CONTEXT = std::ptr::null_mut();
                loop {
                    // SAFETY: enumeration over the temporary store; frees `prev`.
                    let ctx = unsafe {
                        CertEnumCertificatesInStore(
                            tmp.0,
                            (!prev.is_null()).then_some(prev as *const _),
                        )
                    };
                    if ctx.is_null() {
                        break;
                    }
                    prev = ctx;
                    // SAFETY: `ctx` is live until the next enumeration call.
                    let same = keep.is_some_and(|k| unsafe { thumbprint_eq(k, ctx) });
                    if !same {
                        // SAFETY: as above.
                        let _ = unsafe { delete_key(ctx) };
                    }
                }
            };
            let Some(found) = find_in(&tmp, &hash) else {
                cleanup(None);
                return Err(WinError::Invalid(
                    "PFX trong gói không chứa chứng chỉ cần nhập".into(),
                ));
            };
            let my = open_my(false)?;
            // SAFETY: both handles are live; ADD_NEW fails if the certificate is already there.
            let added = unsafe {
                CertAddCertificateContextToStore(Some(my.0), found.0, CERT_STORE_ADD_NEW, None)
            };
            if let Err(e) = added {
                cleanup(None);
                return Err(e).ctx("thêm chứng chỉ vào kho cá nhân");
            }
            cleanup(Some(found.0));
            Ok(())
        }

        fn remove(&self, thumbprint: &str) -> crate::Result<()> {
            let my = open_my(false)?;
            let Some(cert) = find_in(&my, &hash_bytes(thumbprint)?) else {
                return Ok(());
            };
            // SAFETY: `cert` is a live context.
            unsafe { delete_key(cert.0) }?;
            // CertDeleteCertificateFromStore luôn giải phóng ngữ cảnh: không để `Cert` giải phóng lại.
            let p = cert.0;
            std::mem::forget(cert);
            // SAFETY: `p` came from CertFindCertificateInStore on the writable store.
            unsafe { CertDeleteCertificateFromStore(p) }.ctx("xóa chứng chỉ")
        }
    }

    /// SAFETY (cho bên gọi): cả hai ngữ cảnh còn sống.
    unsafe fn thumbprint_eq(a: *const CERT_CONTEXT, b: *const CERT_CONTEXT) -> bool {
        // SAFETY: forwarded.
        unsafe { thumbprint(a).is_some() && thumbprint(a) == thumbprint(b) }
    }
}

// ---------------------------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------------------------

/// Thu chứng chỉ có khóa riêng của phiên user đang chạy (`RunContext::User`).
pub struct CertificateCollector;

impl Collector for CertificateCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::User
    }

    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        collect_with(
            &RealCert,
            users,
            crate::profile::current_user_sid,
            new_password,
        )
    }
}

/// 32 byte từ `BCryptGenRandom` (qua `pipe::random_hex`).
fn new_password() -> crate::Result<Blob> {
    let hex = crate::pipe::random_hex(PASSWORD_BYTES)?;
    let bytes = (0..PASSWORD_BYTES)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| crate::WinError::Invalid("sinh mật khẩu tạm lỗi".into()));
    wipe_string(hex);
    Ok(Blob(bytes?))
}

/// API chỉ thấy kho của phiên đang chạy: `owner` = SID của phiên, chỉ thu khi user đó có trong
/// `users`. Mỗi chứng chỉ một mật khẩu tạm mới. Xuất lỗi một chứng chỉ không chặn các chứng chỉ
/// khác: mục đó mang `Missing::ExportFailed`.
fn collect_with(
    api: &dyn CertApi,
    users: &[UserProfile],
    session_sid: fn() -> crate::Result<String>,
    password: fn() -> crate::Result<Blob>,
) -> Result<Vec<Collected>, ModelError> {
    let me = session_sid()?;
    let Some(user) = users.iter().find(|u| u.sid.0.eq_ignore_ascii_case(&me)) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for info in api.list()? {
        if !valid_thumbprint(&info.thumbprint)
            || !valid_text(&info.subject)
            || !valid_text(&info.issuer)
        {
            continue;
        }
        let mut pw = password()?;
        let api_pw = api_password(&pw);
        let exported = api.export(&info.thumbprint, &api_pw);
        wipe_string(api_pw);
        let (pfx, password, missing) = match exported {
            Ok(Export::Pfx(bytes)) if !bytes.is_empty() && bytes.len() <= MAX_PFX => {
                (Some(Blob(bytes)), Some(pw), None)
            }
            other => {
                pw.0.fill(0);
                let why = match other {
                    Ok(Export::Pfx(mut bytes)) => {
                        bytes.fill(0);
                        if bytes.is_empty() {
                            Missing::ExportFailed
                        } else {
                            Missing::TooLarge
                        }
                    }
                    Ok(Export::TooLarge) => Missing::TooLarge,
                    Ok(Export::NotExportable) => Missing::NotExportable,
                    Err(_) => Missing::ExportFailed,
                };
                (None, None, Some(why))
            }
        };
        let mut payload = CertPayload {
            thumbprint: info.thumbprint,
            subject: info.subject,
            issuer: info.issuer,
            not_after: info.not_after,
            pfx,
            password,
            missing,
        };
        let item = collected(
            Some(user.sid.clone()),
            SettingKind::Certificate,
            payload.item_name(),
            &payload,
        );
        wipe(&mut payload);
        out.push(item?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Applier
// ---------------------------------------------------------------------------------------------

/// Nhập chứng chỉ vào `CurrentUser\My` trong phiên user đích.
pub struct CertificateApplier {
    api: Box<dyn CertApi>,
    session_sid: fn() -> crate::Result<String>,
}

impl Default for CertificateApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl CertificateApplier {
    pub fn new() -> Self {
        Self {
            api: Box::new(RealCert),
            session_sid: crate::profile::current_user_sid,
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Certificate)?;
        if item.context != RunContext::User || item.owner.is_none() {
            return Err(ModelError::Other(
                "chứng chỉ trong gói phải là mục của user".into(),
            ));
        }
        let mut p: CertPayload = decode(&s.payload, "chứng chỉ trong gói")?;
        let r = self.apply_payload(item, &s.name, &p, ctx, journal);
        wipe(&mut p);
        r
    }

    fn apply_payload(
        &self,
        item: &Item,
        name: &str,
        p: &CertPayload,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        p.validate()?;
        if name != p.item_name() {
            return Err(ModelError::Other("chứng chỉ trong gói không hợp lệ".into()));
        }
        let user = target_user(item, ctx);
        require_session_user(user.as_ref(), self.session_sid)?;
        let (Some(pfx), Some(password)) = (&p.pfx, &p.password) else {
            let why = match p.missing {
                Some(Missing::TooLarge) => format!("lớn hơn {} KiB", MAX_PFX / 1024),
                Some(Missing::ExportFailed) => "không xuất được trên máy cũ".into(),
                _ => "có khóa riêng không xuất được trên máy cũ".into(),
            };
            return Ok((
                ItemStatus::Manual,
                format!(
                    "Chứng chỉ \"{}\" (thumbprint {}) {why}: hãy nhập lại chứng chỉ từ nguồn gốc \
                     (xin cấp lại, hoặc xuất PFX bằng tay trên máy cũ rồi nhập vào máy mới).",
                    p.subject, p.thumbprint
                ),
            ));
        };
        match self.api.find(&p.thumbprint)? {
            Some(true) => {
                return Ok((
                    ItemStatus::Skipped,
                    format!("máy mới đã có chứng chỉ \"{}\"", p.subject),
                ));
            }
            Some(false) => {
                return Ok((
                    ItemStatus::Manual,
                    format!(
                        "Máy mới đã có chứng chỉ \"{}\" nhưng thiếu khóa riêng: hãy xóa chứng chỉ đó \
                         rồi nhập PFX bằng tay.",
                        p.subject
                    ),
                ));
            }
            None => {}
        }
        journal.record(JournalEntry {
            owner: NAME.into(),
            user,
            action: JournalAction::Setting {
                kind: SettingKind::Certificate,
                name: name.into(),
                undo: encode(&CertUndo {
                    thumbprint: p.thumbprint.clone(),
                })?,
            },
        })?;
        let api_pw = api_password(password);
        let r = self.api.import(&pfx.0, &api_pw, &p.thumbprint);
        wipe_string(api_pw);
        r?;
        Ok((
            ItemStatus::Done,
            format!("đã nhập chứng chỉ \"{}\" kèm khóa riêng", p.subject),
        ))
    }
}

impl Applier for CertificateApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Certificate)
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
        let (_, raw) = undo_of(entry, SettingKind::Certificate)?;
        let undo: CertUndo = decode(raw, "bản ghi hoàn tác chứng chỉ")?;
        if !valid_thumbprint(&undo.thumbprint) {
            return Err(ModelError::Other(
                "bản ghi hoàn tác chứng chỉ không hợp lệ".into(),
            ));
        }
        require_session_user(entry.user.as_ref(), self.session_sid)?;
        self.api.remove(&undo.thumbprint)?;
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
    /// Mật khẩu giả (32 byte) và chuỗi hex đưa cho API.
    const PW_BYTE: u8 = 0x5a;
    const PW: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    /// base64 của 32 byte 0x5a, để kiểm không lộ ở dạng JSON.
    const PW_B64: &str = "WlpaWlpa";

    fn pw_blob() -> Blob {
        Blob(vec![PW_BYTE; PASSWORD_BYTES])
    }
    const T1: &str = "1111111111111111111111111111111111111111";
    const T2: &str = "2222222222222222222222222222222222222222";
    const T3: &str = "3333333333333333333333333333333333333333";
    const T4: &str = "4444444444444444444444444444444444444444";

    /// Kho giả: thumbprint → có khóa; PFX giả = "pfx:" + thumbprint, mật khẩu phải khớp.
    #[derive(Default)]
    struct FakeCert {
        listed: Vec<(CertInfo, Option<usize>)>,
        store: RefCell<BTreeMap<String, bool>>,
        calls: RefCell<Vec<String>>,
        fail_import: bool,
    }

    impl CertApi for Rc<FakeCert> {
        fn list(&self) -> crate::Result<Vec<CertInfo>> {
            self.calls.borrow_mut().push("list".into());
            Ok(self.listed.iter().map(|(c, _)| c.clone()).collect())
        }
        fn export(&self, t: &str, _pw: &str) -> crate::Result<Export> {
            self.calls.borrow_mut().push(format!("export {t}"));
            let size = self
                .listed
                .iter()
                .find(|(c, _)| c.thumbprint == t)
                .unwrap()
                .1;
            Ok(match size {
                Some(0) => return Err(crate::WinError::Invalid("xuất lỗi".into())),
                Some(n) if n > MAX_PFX => Export::TooLarge,
                Some(n) => Export::Pfx(vec![7; n]),
                None => Export::NotExportable,
            })
        }
        fn find(&self, t: &str) -> crate::Result<Option<bool>> {
            self.calls.borrow_mut().push(format!("find {t}"));
            Ok(self.store.borrow().get(t).copied())
        }
        fn import(&self, pfx: &[u8], pw: &str, t: &str) -> crate::Result<()> {
            self.calls.borrow_mut().push(format!("import {t}"));
            if self.fail_import || pw != PW || pfx.is_empty() {
                return Err(crate::WinError::Invalid("nhập PFX lỗi".into()));
            }
            self.store.borrow_mut().insert(t.into(), true);
            Ok(())
        }
        fn remove(&self, t: &str) -> crate::Result<()> {
            self.calls.borrow_mut().push(format!("remove {t}"));
            self.store.borrow_mut().remove(t);
            Ok(())
        }
    }

    fn info(t: &str, subject: &str) -> CertInfo {
        CertInfo {
            thumbprint: t.into(),
            subject: subject.into(),
            issuer: "Test CA".into(),
            not_after: "2030-01-01".into(),
        }
    }

    fn payload(t: &str) -> CertPayload {
        CertPayload {
            thumbprint: t.into(),
            subject: "Người dùng thử".into(),
            issuer: "Test CA".into(),
            not_after: "2030-01-01".into(),
            pfx: Some(Blob(b"test-pfx-bytes".to_vec())),
            password: Some(pw_blob()),
            missing: None,
        }
    }

    fn item(p: &CertPayload) -> Item {
        Item {
            id: ItemId(11),
            group: "Chứng chỉ".into(),
            context: RunContext::User,
            owner: Some(Sid(SOURCE.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Certificate,
                name: p.item_name(),
                payload: encode(p).unwrap(),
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

    fn sid_target() -> crate::Result<String> {
        Ok(TARGET.into())
    }
    fn sid_source() -> crate::Result<String> {
        Ok(SOURCE.into())
    }
    fn sid_other() -> crate::Result<String> {
        Ok("S-1-5-21-9-9-9-1003".into())
    }
    fn fixed_pw() -> crate::Result<Blob> {
        Ok(pw_blob())
    }

    fn applier(fake: &Rc<FakeCert>, sid: fn() -> crate::Result<String>) -> CertificateApplier {
        CertificateApplier {
            api: Box::new(fake.clone()),
            session_sid: sid,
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
    fn collects_exportable_and_marks_the_rest() {
        let fake = Rc::new(FakeCert {
            listed: vec![
                (info(T1, "Ký số"), Some(3000)),
                (info(T2, "Thẻ thông minh"), None),
                (info(T3, "Quá lớn"), Some(MAX_PFX + 1)),
                (info(T4, "Xuất lỗi"), Some(0)),
            ],
            ..Default::default()
        });
        let got = collect_with(&fake, &[profile(SOURCE)], sid_source, fixed_pw).unwrap();
        assert_eq!(got.len(), 4);
        let p = |i: usize| -> CertPayload {
            let ItemKind::Setting(s) = &got[i].kind else {
                unreachable!()
            };
            assert_eq!(s.kind, SettingKind::Certificate);
            assert!(s.streams.is_empty());
            assert!(serde_json::to_vec(&s.payload).unwrap().len() < tos_model::MAX_SETTING_PAYLOAD);
            serde_json::from_value(s.payload.clone()).unwrap()
        };
        let (a, b, c, d) = (p(0), p(1), p(2), p(3));
        assert_eq!(a.pfx.as_ref().unwrap().0.len(), 3000);
        assert_eq!(a.password, Some(pw_blob()));
        assert_eq!(d.missing, Some(Missing::ExportFailed));
        assert!(d.pfx.is_none() && d.password.is_none());
        assert_eq!((b.pfx.is_none(), b.password.is_none()), (true, true));
        assert_eq!(b.missing, Some(Missing::NotExportable));
        assert_eq!(c.missing, Some(Missing::TooLarge));
        for x in [&a, &b, &c, &d] {
            assert!(x.validate().is_ok(), "{x:?}");
        }
        assert_eq!(got[0].owner, Some(Sid(SOURCE.into())));
        for text in [format!("{:?}", got[0]), format!("{a:?}")] {
            assert!(!text.contains(PW) && !text.contains(PW_B64), "{text}");
            assert!(
                !text.contains("BwcH"),
                "Debug không in PFX (base64 của byte 7)"
            );
        }

        // Payload ở trần (PFX đúng MAX_PFX) vẫn dưới trần payload 64 KiB.
        let mut max = payload(T1);
        max.pfx = Some(Blob(vec![0xff; MAX_PFX]));
        assert!(
            serde_json::to_vec(&encode(&max).unwrap()).unwrap().len()
                < tos_model::MAX_SETTING_PAYLOAD
        );

        // Phiên không phải user trong danh sách: không gọi API.
        let fake = Rc::new(FakeCert::default());
        assert!(
            collect_with(&fake, &[profile(TARGET)], sid_source, fixed_pw)
                .unwrap()
                .is_empty()
        );
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn each_collect_gets_a_fresh_random_password() {
        let (a, b) = (new_password().unwrap(), new_password().unwrap());
        assert_eq!((a.0.len(), b.0.len()), (PASSWORD_BYTES, PASSWORD_BYTES));
        assert_ne!(a, b);
        assert_eq!(api_password(&a).len(), 2 * PASSWORD_BYTES);

        // Hai lần thu cùng chứng chỉ (BCryptGenRandom thật): hai mật khẩu khác nhau.
        let fake = Rc::new(FakeCert {
            listed: vec![(info(T1, "Ký số"), Some(100))],
            ..Default::default()
        });
        let pw_of = |c: &Collected| -> Option<Blob> {
            let ItemKind::Setting(s) = &c.kind else {
                unreachable!()
            };
            serde_json::from_value::<CertPayload>(s.payload.clone())
                .unwrap()
                .password
        };
        let one = collect_with(&fake, &[profile(SOURCE)], sid_source, new_password).unwrap();
        let two = collect_with(&fake, &[profile(SOURCE)], sid_source, new_password).unwrap();
        assert_ne!(pw_of(&one[0]).unwrap(), pw_of(&two[0]).unwrap());
    }

    #[test]
    fn wipe_zeroes_secrets() {
        let mut p = payload(T1);
        wipe(&mut p);
        assert!(p.pfx.unwrap().0.iter().all(|&b| b == 0));
        assert!(p.password.unwrap().0.iter().all(|&b| b == 0));
    }

    #[test]
    fn apply_imports_after_journal_and_undo_removes_twice() {
        let fake = Rc::new(FakeCert::default());
        let a = applier(&fake, sid_target);
        let snap = fake.clone();
        let mut journal = RecJournal::new(move || format!("{:?}", snap.store.borrow()));
        let p = payload(T1);
        let r = a.apply(&item(&p), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(!r.message.unwrap_or_default().contains(PW));
        let (entry, at_record) = journal.entries[0].clone();
        assert_eq!(at_record, "{}", "journal ghi trước khi nhập");
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        assert!(!format!("{entry:?}").contains(PW));
        assert_eq!(fake.store.borrow().get(T1), Some(&true));

        let r = a.apply(&item(&p), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Skipped);
        assert_eq!(journal.entries.len(), 1);

        for _ in 0..2 {
            a.undo(&entry).unwrap();
            assert!(fake.store.borrow().is_empty());
        }
    }

    #[test]
    fn missing_pfx_or_keyless_existing_is_manual_without_journal() {
        let fake = Rc::new(FakeCert::default());
        fake.store.borrow_mut().insert(T2.into(), false);
        let a = applier(&fake, sid_target);
        let mut journal = RecJournal::new(String::new);
        let mut p = payload(T1);
        p.pfx = None;
        p.password = None;
        p.missing = Some(Missing::NotExportable);
        let r = a.apply(&item(&p), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual);
        assert!(r.message.unwrap().contains("không xuất được"));
        p.missing = Some(Missing::TooLarge);
        assert_eq!(
            a.apply(&item(&p), None, &ctx(), &mut journal).status,
            ItemStatus::Manual
        );
        let r = a.apply(&item(&payload(T2)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual, "có chứng chỉ mà thiếu khóa");
        assert!(journal.entries.is_empty());
        assert!(!fake.calls.borrow().iter().any(|c| c.starts_with("import")));
    }

    #[test]
    fn import_failure_is_failed_and_undo_harmless() {
        let fake = Rc::new(FakeCert {
            fail_import: true,
            ..Default::default()
        });
        let a = applier(&fake, sid_target);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(&item(&payload(T1)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap_or_default().contains(PW));
        a.undo(&journal.entries[0].0).unwrap();
        assert!(fake.store.borrow().is_empty());
    }

    #[test]
    fn other_session_is_refused_without_api_calls() {
        let fake = Rc::new(FakeCert::default());
        let a = applier(&fake, sid_other);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(&item(&payload(T1)), None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(fake.calls.borrow().is_empty());
        let entry = JournalEntry {
            owner: NAME.into(),
            user: Some(Sid(TARGET.into())),
            action: JournalAction::Setting {
                kind: SettingKind::Certificate,
                name: "x".into(),
                undo: encode(&CertUndo {
                    thumbprint: T1.into(),
                })
                .unwrap(),
            },
        };
        assert!(a.undo(&entry).is_err());
        let mut orphan = entry.clone();
        orphan.user = None;
        assert!(applier(&fake, sid_target).undo(&orphan).is_err());
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn rejects_bad_payloads() {
        let fake = Rc::new(FakeCert::default());
        let a = applier(&fake, sid_target);
        let mut journal = RecJournal::new(String::new);
        let mut bad_t = payload(T1);
        bad_t.thumbprint = "zz".repeat(20);
        let mut big = payload(T1);
        big.pfx = Some(Blob(vec![1; MAX_PFX + 1]));
        let mut no_pw = payload(T1);
        no_pw.password = None;
        let mut short_pw = payload(T1);
        short_pw.password = Some(Blob(vec![1; 8]));
        let mut both = payload(T1);
        both.missing = Some(Missing::TooLarge);
        let mut ctrl = payload(T1);
        ctrl.subject = "a\nb".into();
        for p in [big, no_pw, short_pw, both, ctrl] {
            let r = a.apply(&item(&p), None, &ctx(), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed, "{p:?}");
            assert!(!r.message.unwrap_or_default().contains(PW));
        }
        // Thumbprint hỏng: tên mục cũng hỏng (lấy 8 ký tự đầu) nên dựng tay.
        let mut it = item(&payload(T1));
        if let ItemKind::Setting(s) = &mut it.kind {
            s.payload = encode(&bad_t).unwrap();
        }
        assert_eq!(
            a.apply(&it, None, &ctx(), &mut journal).status,
            ItemStatus::Failed
        );
        let mut it = item(&payload(T1));
        if let ItemKind::Setting(s) = &mut it.kind {
            s.name = "khác".into();
        }
        assert_eq!(
            a.apply(&it, None, &ctx(), &mut journal).status,
            ItemStatus::Failed
        );
        let mut it = item(&payload(T1));
        it.owner = None;
        it.context = RunContext::Admin;
        assert_eq!(
            a.apply(&it, None, &ctx(), &mut journal).status,
            ItemStatus::Failed
        );
        assert!(journal.entries.is_empty());
        assert!(fake.calls.borrow().is_empty());
    }

    /// Chỉ đọc kho thật của user đang chạy (không xuất, không ghi).
    #[test]
    fn real_list_reads_only() {
        for c in RealCert.list().unwrap() {
            assert!(valid_thumbprint(&c.thumbprint), "{c:?}");
        }
    }

    /// Xuất rồi nhập lại/hoàn tác trên kho thật: cần một chứng chỉ thử có khóa xuất được, chỉ chạy
    /// trên VM (`TOS_VM_CERT_THUMBPRINT`; chứng chỉ được xóa rồi nhập lại).
    #[test]
    #[ignore = "gom vào lượt VM"]
    fn real_export_import_undo() {
        let t = std::env::var("TOS_VM_CERT_THUMBPRINT")
            .unwrap()
            .to_uppercase();
        let pw = api_password(&new_password().unwrap());
        let Export::Pfx(pfx) = RealCert.export(&t, &pw).unwrap() else {
            panic!("chứng chỉ thử phải xuất được và ≤ 32 KiB");
        };
        assert_eq!(
            real::pfx_cert_count(&pfx, &pw).unwrap(),
            1,
            "PFX chỉ có chứng chỉ lá"
        );
        RealCert.remove(&t).unwrap();
        assert_eq!(RealCert.find(&t).unwrap(), None);
        RealCert.import(&pfx, &pw, &t).unwrap();
        assert_eq!(RealCert.find(&t).unwrap(), Some(true));
        assert!(
            RealCert.import(&pfx, &pw, &t).is_err(),
            "ADD_NEW: đã có thì lỗi"
        );
        RealCert.remove(&t).unwrap();
        RealCert.remove(&t).unwrap();
        RealCert.import(&pfx, &pw, &t).unwrap();
    }
}
