//! Liệt kê user và hồ sơ (P1-1): `ProfileList` (SID → thư mục), tên tài khoản,
//! Known Folders kể cả khi bị chuyển hướng sang OneDrive/ổ khác (Phụ lục A.4, A.5).

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HANDLE,
};
use windows::Win32::Security::Authentication::Identity::{
    LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LsaClose, LsaFreeMemory, LsaOpenPolicy,
    LsaQueryInformationPolicy, POLICY_ACCOUNT_DOMAIN_INFO, POLICY_INFORMATION_CLASS,
    POLICY_PRIMARY_DOMAIN_INFO, POLICY_VIEW_LOCAL_INFORMATION, PolicyAccountDomainInformation,
    PolicyPrimaryDomainInformation,
};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows::Win32::Security::{
    LookupAccountNameW, LookupAccountSidW, PSID, SID_NAME_USE, SidTypeUser,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ID_INFO, FILE_READ_ATTRIBUTES, FileIdInfo, GetFileInformationByHandleEx,
};
use windows::core::{HSTRING, PWSTR};
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ};
use winreg::{RegKey, RegValue};

use crate::hive_copy::{HiveCopy, LoadedCopy};
use crate::settings::classes::{ClassView, Walk, walk_nolink};
use crate::vss::Snapshot;
use crate::walk::{OPEN_FLAGS, REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, Result, WinError};

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const SHELL_FOLDERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// (tên trong mã, tên value trong `User Shell Folders`, thư mục mặc định trong hồ sơ).
const KNOWN: &[(&str, &str, &str)] = &[
    ("Desktop", "Desktop", "Desktop"),
    ("Documents", "Personal", "Documents"),
    (
        "Downloads",
        "{374DE290-123F-4565-9164-39C4925E467B}",
        "Downloads",
    ),
    ("Pictures", "My Pictures", "Pictures"),
    ("Music", "My Music", "Music"),
    ("Videos", "My Video", "Videos"),
    ("Favorites", "Favorites", "Favorites"),
    ("AppData", "AppData", r"AppData\Roaming"),
    ("LocalAppData", "Local AppData", r"AppData\Local"),
];

#[derive(Clone, Debug, PartialEq)]
pub struct ProfileInfo {
    pub user: UserProfile,
    pub folders: Vec<KnownFolder>,
    /// Cảnh báo cho người dùng (tiếng Việt), ví dụ không đọc được registry của user.
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KnownFolder {
    /// "Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "Favorites",
    /// "AppData", "LocalAppData".
    pub name: &'static str,
    /// Đường dẫn thật trên máy nguồn, đã thay `%USERPROFILE%`.
    pub path: String,
    /// Thư mục nằm ngoài hồ sơ (ổ D, OneDrive ở chỗ khác) thì gốc là `Drive`, phải duyệt riêng.
    /// `None`: ổ mạng hoặc còn biến môi trường chưa thay được — không duyệt, chỉ báo.
    pub logical: Option<LogicalPath>,
}

/// Mọi hồ sơ user thật trên máy (SID `S-1-5-21-…` cục bộ/domain, `S-1-12-1-…` Entra ID)
/// có thư mục hồ sơ tồn tại. Đọc hive của user khác cần quyền admin; thiếu quyền thì
/// dùng thư mục mặc định và ghi cảnh báo, không lỗi cả danh sách.
pub fn list_profiles() -> Result<Vec<ProfileInfo>> {
    let list = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(PROFILE_LIST, KEY_READ)
        .ctx("mở ProfileList")?;
    let machine_sid = &machine_sids()?.account;
    let mut out = Vec::new();
    for sid in list.enum_keys() {
        let sid = sid.ctx("đọc ProfileList")?;
        if !is_user_sid(&sid) {
            continue;
        }
        let Ok(raw_dir) = list
            .open_subkey(&sid)
            .and_then(|k| k.get_value::<String, _>("ProfileImagePath"))
        else {
            continue;
        };
        let profile_dir = expand(&raw_dir, &system_vars());
        if !Path::new(&profile_dir).is_dir() {
            continue;
        }
        let mut warnings = Vec::new();
        let account = lookup_account(&sid).unwrap_or_else(|e| {
            warnings.push(format!("Không tra được tên tài khoản của {sid}: {e}"));
            profile_dir.rsplit('\\').next().unwrap_or(&sid).to_string()
        });
        let user = UserProfile {
            is_domain: !sid.starts_with(&format!("{machine_sid}-")),
            sid: Sid(sid),
            account,
            profile_dir,
        };
        let folders = match UserHive::open(&user) {
            Ok(hive) => known_folders(Some(&hive), &user),
            Err(e) => {
                warnings.push(format!(
                    "Không đọc được registry của {} ({e}); dùng vị trí thư mục mặc định.",
                    user.account
                ));
                known_folders(None, &user)
            }
        };
        out.push(ProfileInfo {
            user,
            folders,
            warnings,
        });
    }
    Ok(out)
}

/// Bỏ SID hệ thống (`S-1-5-18`...) và khóa hồng `S-…-1001.bak`.
pub(crate) fn is_user_sid(sid: &str) -> bool {
    (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"))
        && sid.bytes().skip(2).all(|b| b.is_ascii_digit() || b == b'-')
}

/// Known Folders đọc từ `User Shell Folders` của hive (`None` hoặc thiếu value = vị trí mặc định).
pub fn known_folders(hive: Option<&UserHive>, user: &UserProfile) -> Vec<KnownFolder> {
    let mut vars = system_vars();
    vars.push(("USERPROFILE", user.profile_dir.clone()));
    KNOWN
        .iter()
        .map(|&(name, value, default)| {
            let path = hive
                .and_then(|h| h.get_string(SHELL_FOLDERS, value))
                .map(|raw| expand(&raw, &vars))
                .unwrap_or_else(|| format!(r"{}\{default}", user.profile_dir));
            KnownFolder {
                name,
                logical: to_logical(&path, user),
                path,
            }
        })
        .collect()
}

/// Đường dẫn thật → đường dẫn logic: trong hồ sơ → `Profile(sid)`, ổ khác → `Drive`;
/// UNC hoặc còn `%BIẾN%` → `None`.
pub fn to_logical(path: &str, user: &UserProfile) -> Option<LogicalPath> {
    let path = path.trim_end_matches('\\');
    let dir = user.profile_dir.trim_end_matches('\\');
    let in_profile = path
        .get(..dir.len())
        .filter(|head| head.to_lowercase() == dir.to_lowercase())
        .map(|_| &path[dir.len()..])
        .and_then(|rest| {
            if rest.is_empty() {
                Some("")
            } else {
                rest.strip_prefix('\\')
            }
        });
    let (root, rel) = match in_profile {
        Some(rel) => (PathRoot::Profile(user.sid.clone()), rel),
        None => {
            let b = path.as_bytes();
            let is_drive = b.len() >= 2
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b.len() == 2 || b[2] == b'\\');
            if !is_drive {
                return None;
            }
            let letter = char::from(b[0].to_ascii_uppercase());
            (PathRoot::Drive(letter), path.get(3..).unwrap_or(""))
        }
    };
    LogicalPath::new(root, rel).ok()
}

fn system_vars() -> Vec<(&'static str, String)> {
    let var = |name, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_string());
    vec![
        ("SystemDrive", var("SystemDrive", "C:")),
        ("SystemRoot", var("SystemRoot", r"C:\Windows")),
    ]
}

/// Thay `%TÊN%` (không phân biệt hoa thường) bằng giá trị cho trước. Không dùng
/// `ExpandEnvironmentStrings` vì môi trường của agent không phải của user kia.
fn expand(s: &str, vars: &[(&str, String)]) -> String {
    let mut out = s.to_string();
    for (name, value) in vars {
        let pat = format!("%{}%", name.to_ascii_lowercase());
        let mut start = 0;
        while let Some(i) = out[start..].to_ascii_lowercase().find(&pat) {
            let i = start + i;
            out.replace_range(i..i + pat.len(), value);
            start = i + value.len();
        }
    }
    out
}

/// "MÁY\tên" hoặc "DOMAIN\tên".
pub(crate) fn lookup_account(sid: &str) -> Result<String> {
    let mut psid = PSID::default();
    // SAFETY: HSTRING is NUL-terminated and alive for the call; `psid` is an out-pointer.
    unsafe { ConvertStringSidToSidW(&HSTRING::from(sid), &mut psid) }
        .ctx(format!("ConvertStringSidToSidW({sid})"))?;
    let _free = LocalMem(psid.0);
    let mut name = [0u16; 512];
    let mut domain = [0u16; 512];
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: buffers and their lengths match; `psid` is a valid SID until `_free` drops.
    unsafe {
        LookupAccountSidW(
            None,
            psid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
    }
    .ctx("LookupAccountSidW")?;
    Ok(format!(
        r"{}\{}",
        String::from_utf16_lossy(&domain[..domain_len as usize]),
        String::from_utf16_lossy(&name[..name_len as usize])
    ))
}

/// SID của máy (miền tài khoản cục bộ: user cục bộ = SID máy + `-RID`) và của domain máy
/// tham gia (`None` khi máy ở workgroup). Không đổi trong lúc chạy nên chỉ đọc một lần.
#[derive(Debug)]
pub(crate) struct MachineSids {
    pub account: String,
    pub domain: Option<String>,
}

pub(crate) fn machine_sids() -> Result<&'static MachineSids> {
    static CELL: OnceLock<MachineSids> = OnceLock::new();
    if let Some(sids) = CELL.get() {
        return Ok(sids);
    }
    let sids = query_machine_sids()?;
    Ok(CELL.get_or_init(|| sids))
}

fn query_machine_sids() -> Result<MachineSids> {
    let attrs = LSA_OBJECT_ATTRIBUTES::default();
    let mut policy = LSA_HANDLE::default();
    // SAFETY: `attrs` is a zeroed LSA_OBJECT_ATTRIBUTES as documented; `policy` is an out-pointer.
    unsafe {
        LsaOpenPolicy(
            None,
            &attrs,
            POLICY_VIEW_LOCAL_INFORMATION as u32,
            &mut policy,
        )
    }
    .ok()
    .ctx("LsaOpenPolicy")?;
    let account = query_policy_sid(policy, PolicyAccountDomainInformation);
    let domain = query_policy_sid(policy, PolicyPrimaryDomainInformation);
    // SAFETY: closes the handle opened above, exactly once.
    let _ = unsafe { LsaClose(policy) };
    Ok(MachineSids {
        account: account?
            .ok_or_else(|| WinError::Invalid("máy không có SID miền tài khoản".into()))?,
        domain: domain?,
    })
}

/// `None`: thông tin không có SID (máy workgroup không có domain).
fn query_policy_sid(policy: LSA_HANDLE, class: POLICY_INFORMATION_CLASS) -> Result<Option<String>> {
    let mut buf: *mut c_void = std::ptr::null_mut();
    // SAFETY: `policy` is open; `buf` receives LSA-allocated memory freed below.
    unsafe { LsaQueryInformationPolicy(policy, class, &mut buf) }
        .ok()
        .ctx("LsaQueryInformationPolicy")?;
    // SAFETY: on success `buf` points to the struct documented for `class`, owned by LSA.
    let sid = unsafe {
        if class == PolicyAccountDomainInformation {
            (*(buf as *const POLICY_ACCOUNT_DOMAIN_INFO)).DomainSid
        } else {
            (*(buf as *const POLICY_PRIMARY_DOMAIN_INFO)).Sid
        }
    };
    let out = if sid.is_invalid() {
        Ok(None)
    } else {
        // SAFETY: non-null SID inside the LSA buffer, read before it is freed.
        unsafe { sid_string(sid) }.map(Some)
    };
    // SAFETY: frees the LSA buffer exactly once, after the last read.
    let _ = unsafe { LsaFreeMemory(Some(buf)) };
    out
}

/// # Safety
/// `sid` phải trỏ tới một SID hợp lệ.
pub(crate) unsafe fn sid_string(sid: PSID) -> Result<String> {
    let mut s = PWSTR::null();
    // SAFETY: caller guarantees `sid`; `s` receives a LocalAlloc'd string freed by LocalMem.
    unsafe { ConvertSidToStringSidW(sid, &mut s) }.ctx("ConvertSidToStringSidW")?;
    let _free = LocalMem(s.0.cast());
    // SAFETY: `s` is a NUL-terminated UTF-16 string from the call above.
    unsafe { s.to_string() }.map_err(|e| WinError::Invalid(e.to_string()))
}

/// HKCU của một user, chỉ đọc.
pub struct UserHive {
    // Thứ tự trường = thứ tự drop: đóng khóa (gỡ hive) trước, rồi mới xóa thư mục tạm.
    key: RegKey,
    _temp: Option<LoadedCopy>,
    source: HiveSource,
}

/// Dữ liệu một value đọc bằng [`UserHive::value`]. Chuỗi không mở rộng biến môi trường.
#[derive(Clone, PartialEq, Eq)]
pub enum HiveValue {
    /// `REG_SZ`, `REG_EXPAND_SZ`.
    Str(String),
    /// `REG_BINARY` (Outlook lưu chuỗi UTF-16LE dạng nhị phân).
    Binary(Vec<u8>),
    /// Kiểu khác.
    Other,
}

/// Không in nội dung: value có thể là địa chỉ email, tên máy chủ hay đường dẫn của user.
impl std::fmt::Debug for HiveValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Str(_) => "Str(..)",
            Self::Binary(_) => "Binary(..)",
            Self::Other => "Other",
        })
    }
}

/// Hive đã mở từ đâu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HiveSource {
    /// Hive đang nạp (`HKEY_USERS\<SID>`, user đang đăng nhập).
    Loaded,
    /// Bản chép của file `NTUSER.DAT` thật.
    Copy,
    /// Bản chép từ bản chụp VSS (file thật còn bị giữ, thường ngay sau đăng xuất).
    Snapshot,
}

impl UserHive {
    /// User đang đăng nhập (hive đã nạp): `HKEY_USERS\<SID>`. Không thì nạp bản chép của `NTUSER.DAT`.
    pub fn open(user: &UserProfile) -> Result<Self> {
        Self::open_with(user, None)
    }

    /// Như [`UserHive::open`]; nếu `NTUSER.DAT` còn bị giữ (lỗi chia sẻ, thường ngay sau đăng
    /// xuất) và `snapshot` chứa ổ đó thì chép từ đường dẫn trong bản chụp.
    pub fn open_with(user: &UserProfile, snapshot: Option<&Snapshot>) -> Result<Self> {
        if let Ok(key) = RegKey::predef(HKEY_USERS).open_subkey_with_flags(&user.sid.0, KEY_READ) {
            return Ok(Self {
                key,
                _temp: None,
                source: HiveSource::Loaded,
            });
        }
        Self::load_copy_from(&Path::new(&user.profile_dir).join("NTUSER.DAT"), snapshot)
    }

    /// Như [`UserHive::open`] nhưng **nghiêm** (planner máy đích, PR C2): chỉ chuyển sang bản chép
    /// khi `HKEY_USERS\<SID>` **không có** (hive chưa nạp); lỗi mở khác (ví dụ từ chối truy cập) →
    /// `Err`, không đoán là chưa nạp.
    pub fn open_strict(user: &UserProfile) -> Result<Self> {
        Self::loaded_or_copy(
            &user.sid.0,
            RegKey::predef(HKEY_USERS).open_subkey_with_flags(&user.sid.0, KEY_READ),
            || Self::load_copy(&Path::new(&user.profile_dir).join("NTUSER.DAT")),
        )
    }

    fn loaded_or_copy(
        sid: &str,
        loaded: io::Result<RegKey>,
        copy: impl FnOnce() -> Result<Self>,
    ) -> Result<Self> {
        match loaded {
            Ok(key) => Ok(Self {
                key,
                _temp: None,
                source: HiveSource::Loaded,
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => copy(),
            Err(e) => Err(e).ctx(format!(r"mở HKEY_USERS\{sid}")),
        }
    }

    /// [`UserHive::load_copy`] từ file thật; file bị giữ (lỗi chia sẻ/khóa) và có `snapshot`
    /// chứa ổ đó thì chép từ bản chụp. Cùng bảo đảm như `load_copy`.
    pub fn load_copy_from(ntuser: &Path, snapshot: Option<&Snapshot>) -> Result<Self> {
        let map = snapshot.map(|s| move |p: &Path| s.map(p));
        let (mut hive, source) = copy_or_snapshot(ntuser, map, Self::load_copy)?;
        hive.source = source;
        Ok(hive)
    }

    /// Gốc hive (chỉ đọc). Handle mở từ đây phải đóng trước khi `UserHive` drop (giữ hive/thư mục tạm).
    pub(crate) fn root(&self) -> &RegKey {
        &self.key
    }

    /// Hive đã mở từ đâu.
    pub fn source(&self) -> HiveSource {
        self.source
    }

    /// Chép hive (kèm `.LOG1`/`.LOG2`) ra thư mục tạm (`hive_copy`: tên ngẫu nhiên, chỉ
    /// Administrators + SYSTEM, ADR 0018 mục 4) rồi nạp bản chép ([`HiveCopy::load`]):
    /// - không ghi gì vào hive thật của máy nguồn (nạp hive có ghi header/log vào file);
    /// - drop: đóng khóa, gỡ hive rồi xóa thư mục tạm.
    ///
    /// Đọc `NTUSER.DAT` của user khác cần quyền admin (bật `SeBackupPrivilege` để qua ACL).
    pub fn load_copy(ntuser: &Path) -> Result<Self> {
        let (temp, key) = HiveCopy::of(ntuser)?
            .load()
            .ctx(format!("nạp hive {}", ntuser.display()))?;
        Ok(Self {
            key,
            _temp: Some(temp),
            source: HiveSource::Copy,
        })
    }

    /// Khóa con `subkey`, chỉ đọc, từng cấp **không theo liên kết registry**: dưới `HKEY_USERS`, liên kết trong hồ sơ của
    /// user này trỏ được sang hive của user khác. Không có → `NotFound`; gặp liên kết → lỗi khác.
    fn open_sub(&self, subkey: &str) -> io::Result<RegKey> {
        match walk_nolink(&self.key, subkey, ClassView::Native)? {
            Walk::Found(k) => Ok(k),
            Walk::Missing => Err(io::ErrorKind::NotFound.into()),
            Walk::Link => Err(io::Error::other("khóa là liên kết registry, không đọc")),
        }
    }

    /// Giá trị chuỗi (`REG_SZ`/`REG_EXPAND_SZ`, không mở rộng biến) dưới khóa con `subkey`.
    /// Chỉ trả dữ liệu, không trả handle: handle khóa con sống lâu hơn `UserHive` sẽ giữ hive
    /// đang nạp, thư mục tạm không xóa được.
    pub fn get_string(&self, subkey: &str, value: &str) -> Option<String> {
        self.open_sub(subkey).and_then(|k| k.get_value(value)).ok()
    }

    /// Mọi value (tên, dữ liệu thô) dưới khóa con `subkey`; khóa không có → rỗng.
    pub fn values(&self, subkey: &str) -> io::Result<Vec<(String, RegValue<'static>)>> {
        match self.open_sub(subkey) {
            Ok(k) => k
                .enum_values()
                .map(|r| {
                    r.map(|(name, v)| {
                        let bytes = v.bytes.into_owned().into();
                        (
                            name,
                            RegValue {
                                bytes,
                                vtype: v.vtype,
                            },
                        )
                    })
                })
                .collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// Đúng một value `name` dưới khóa con `subkey`, không liệt kê value nào khác của khóa (P4-9: đọc hồ sơ Outlook
    /// mà không chạm value mật khẩu). Khóa hoặc value không có → `None`.
    pub fn value(&self, subkey: &str, name: &str) -> io::Result<Option<HiveValue>> {
        let key = match self.open_sub(subkey) {
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        match key.get_raw_value(name) {
            Ok(v) => Ok(Some(match v.vtype {
                winreg::enums::REG_SZ | winreg::enums::REG_EXPAND_SZ => {
                    use winreg::types::FromRegValue;
                    String::from_reg_value(&v).map_or(HiveValue::Other, HiveValue::Str)
                }
                winreg::enums::REG_BINARY => HiveValue::Binary(v.bytes.into_owned()),
                _ => HiveValue::Other,
            })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Như [`UserHive::subkeys`] nhưng báo lỗi: khóa không có → rỗng; không mở được hay lỗi khi liệt kê → `Err`.
    pub fn try_subkeys(&self, subkey: &str) -> io::Result<Vec<String>> {
        match self.open_sub(subkey) {
            Ok(k) => k.enum_keys().collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// Tên các khóa con trực tiếp của `subkey`; khóa không có hoặc lỗi đọc → rỗng.
    pub fn subkeys(&self, subkey: &str) -> Vec<String> {
        self.open_sub(subkey)
            .map(|k| k.enum_keys().filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }
}

/// `load(ntuser)`; lỗi chia sẻ/khóa (file còn bị giữ) mà có `map` (ánh xạ vào bản chụp) thì
/// `load(map(ntuser))`. Lỗi khác, hoặc không ánh xạ được, thì trả lỗi gốc.
fn copy_or_snapshot<T>(
    ntuser: &Path,
    map: Option<impl Fn(&Path) -> Result<PathBuf>>,
    load: impl Fn(&Path) -> Result<T>,
) -> Result<(T, HiveSource)> {
    let err = match load(ntuser) {
        Ok(t) => return Ok((t, HiveSource::Copy)),
        Err(e) => e,
    };
    let held = matches!(&err, WinError::Io { source, .. }
        if matches!(source.raw_os_error(), Some(c) if c == ERROR_SHARING_VIOLATION.0 as i32
            || c == ERROR_LOCK_VIOLATION.0 as i32));
    let Some(map) = map.filter(|_| held) else {
        return Err(err);
    };
    let Ok(shadow) = map(ntuser) else {
        return Err(err);
    };
    load(&shadow).map(|t| (t, HiveSource::Snapshot))
}

/// SID của user chạy tiến trình này.
pub fn current_user_sid() -> Result<String> {
    use windows::Win32::Security::TOKEN_QUERY;
    token_user_sid(&crate::privilege::process_token(TOKEN_QUERY)?)
}

/// SID user của một token mở với `TOKEN_QUERY`.
pub(crate) fn token_user_sid(token: &std::os::windows::io::OwnedHandle) -> Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};

    let mut buf = vec![0u64; 64];
    let mut len = 0;
    // SAFETY: 8-byte aligned buffer of the size passed; handle is open.
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut len,
        )
    }
    .ctx("GetTokenInformation(TokenUser)")?;
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points inside it.
    unsafe { sid_string((*(buf.as_ptr() as *const TOKEN_USER)).User.Sid) }
}

/// Tài khoản user theo tên ("tên", "MÁY\tên", "DOMAIN\tên") → (SID, "MÁY\tên" chuẩn).
/// Tên không phải tài khoản user (nhóm, máy...) thì lỗi.
pub fn lookup_account_name(name: &str) -> Result<(Sid, String)> {
    let hname = HSTRING::from(name);
    let (mut sid_len, mut dom_len) = (0u32, 0u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: size query; null buffers with zero lengths as documented, out-pointers are locals.
    let _ = unsafe {
        LookupAccountNameW(
            None,
            &hname,
            None,
            &mut sid_len,
            None,
            &mut dom_len,
            &mut kind,
        )
    };
    if sid_len == 0 {
        return Err(WinError::Invalid(format!(
            "không có tài khoản \"{name}\" trên máy này"
        )));
    }
    let mut sid = vec![0u32; (sid_len as usize).div_ceil(4)];
    let mut domain = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: buffers are at least the sizes passed (SID buffer 4-byte aligned).
    unsafe {
        LookupAccountNameW(
            None,
            &hname,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut dom_len,
            &mut kind,
        )
    }
    .ctx(format!("LookupAccountNameW({name})"))?;
    if kind != SidTypeUser {
        return Err(WinError::Invalid(format!(
            "\"{name}\" không phải tài khoản người dùng"
        )));
    }
    // SAFETY: the buffer now holds a valid SID written by the call above.
    let sid = unsafe { sid_string(PSID(sid.as_mut_ptr().cast())) }?;
    let account = lookup_account(&sid)?;
    Ok((Sid(sid), account))
}

/// Thư mục hồ sơ của `sid` theo `ProfileList`, nếu có và thư mục còn tồn tại.
pub fn profile_dir(sid: &Sid) -> Option<String> {
    let raw: String = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{PROFILE_LIST}\{}", sid.0), KEY_READ)
        .and_then(|k| k.get_value("ProfileImagePath"))
        .ok()?;
    let dir = expand(&raw, &system_vars());
    Path::new(&dir).is_dir().then_some(dir)
}

// ---------------------------------------------------------------------------------------------
// ADR 0009 mục 4: tạo, đọc, xóa hồ sơ (R-P1-15)
// ---------------------------------------------------------------------------------------------

/// Kết quả `create_profile_ex`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileCreate {
    /// Vừa tạo thật: chỉ trường hợp này mới ghi `JournalAction::ProfileCreated`.
    Created { path: String, dir_id: String },
    /// Đã có từ trước, hoặc ai đó vừa đăng nhập (`ERROR_ALREADY_EXISTS`): không ghi journal.
    Existed { path: String },
}

/// Khóa ProfileList của một SID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileEntry {
    /// `ProfileImagePath` đã thay biến môi trường; `None` khi khóa không có giá trị này.
    pub path: Option<String>,
}

/// Khóa ProfileList của `sid`: `Ok(None)` = không có khóa; lỗi đọc khác → `Err` (không coi là
/// "không có").
pub fn profile_state(sid: &Sid) -> Result<Option<ProfileEntry>> {
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{PROFILE_LIST}\{}", sid.0), KEY_READ)
    {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).ctx(format!("đọc ProfileList của {}", sid.0)),
    };
    let path = match key.get_value::<String, _>("ProfileImagePath") {
        Ok(raw) => Some(expand(&raw, &system_vars())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).ctx(format!("đọc ProfileImagePath của {}", sid.0)),
    };
    Ok(Some(ProfileEntry { path }))
}

/// Tạo hồ sơ cho tài khoản chưa đăng nhập lần nào (`CreateProfile`, cần admin).
/// `user_name`: tên không kèm máy/domain, Windows dùng làm tên thư mục (trùng thì thêm hậu tố).
pub fn create_profile_ex(sid: &Sid, user_name: &str) -> Result<ProfileCreate> {
    let existed = |sid: &Sid| -> Result<ProfileCreate> {
        match profile_state(sid)? {
            Some(ProfileEntry { path: Some(path) }) => Ok(ProfileCreate::Existed { path }),
            _ => Err(WinError::Invalid(format!(
                "Windows báo đã có hồ sơ của {user_name} nhưng ProfileList không ghi thư mục"
            ))),
        }
    };
    if profile_state(sid)?.is_some() {
        return existed(sid);
    }
    let mut path = [0u16; 260];
    // SAFETY: both HSTRINGs are NUL-terminated and alive; the wrapper passes the buffer length.
    let made = unsafe {
        windows::Win32::UI::Shell::CreateProfile(
            &HSTRING::from(sid.0.as_str()),
            &HSTRING::from(user_name),
            &mut path,
        )
    };
    match made {
        Ok(()) => {
            let len = path.iter().position(|&c| c == 0).unwrap_or(path.len());
            let path = String::from_utf16_lossy(&path[..len]);
            let dir_id = dir_id_of(Path::new(&path))?;
            Ok(ProfileCreate::Created { path, dir_id })
        }
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => existed(sid),
        Err(source) => Err(WinError::Api {
            what: format!("tạo hồ sơ cho {user_name} (CreateProfile)"),
            source,
        }),
    }
}

/// Bản cũ: trả thư mục cho cả hai trường hợp. `tos-core` (C-2) chuyển sang
/// `create_profile_ex` để chỉ ghi journal khi `Created`. Không gắn `#[deprecated]` vì
/// `clippy -D warnings` sẽ làm đỏ `tos-core` trước khi C-2 kịp đổi.
pub fn create_profile(sid: &Sid, user_name: &str) -> Result<String> {
    Ok(match create_profile_ex(sid, user_name)? {
        ProfileCreate::Created { path, .. } | ProfileCreate::Existed { path } => path,
    })
}

/// Định danh thư mục trên volume: serial volume (16 hex) + "-" + file ID 128 bit (32 hex),
/// từ `GetFileInformationByHandleEx(FileIdInfo)`. Mở không theo liên kết; thư mục là reparse
/// point → lỗi. Tạo lại thư mục cùng tên ra ID khác.
pub fn dir_id_of(path: &Path) -> Result<String> {
    let dir = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(OPEN_FLAGS)
        .open(crate::verbatim(path)?)
        .ctx(format!("mở {}", path.display()))?;
    let md = dir
        .metadata()
        .ctx(format!("đọc thuộc tính {}", path.display()))?;
    if md.file_attributes() & REPARSE != 0 {
        return Err(WinError::Invalid(format!(
            "{} là liên kết (junction/symlink), không phải thư mục hồ sơ thật",
            path.display()
        )));
    }
    if !md.is_dir() {
        return Err(WinError::Invalid(format!(
            "{} không phải thư mục",
            path.display()
        )));
    }
    let mut info = FILE_ID_INFO::default();
    // SAFETY: open handle; the buffer is a FILE_ID_INFO of exactly the size passed.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(dir.as_raw_handle()),
            FileIdInfo,
            &mut info as *mut FILE_ID_INFO as *mut c_void,
            size_of::<FILE_ID_INFO>() as u32,
        )
    }
    .ctx(format!("đọc định danh {}", path.display()))?;
    Ok(format_dir_id(
        info.VolumeSerialNumber,
        info.FileId.Identifier,
    ))
}

/// File ID 128 bit lưu little-endian; in như một số 128 bit.
fn format_dir_id(volume_serial: u64, file_id: [u8; 16]) -> String {
    format!("{volume_serial:016x}-{:032x}", u128::from_le_bytes(file_id))
}

/// Các phép đọc/ghi hệ thống mà việc xóa hồ sơ cần; tách ra để test 6 bước không cần admin.
trait ProfileOps {
    /// Hive `HKEY_USERS\<sid>` đang nạp.
    fn logged_on(&self, sid: &Sid) -> Result<bool>;
    fn key_exists(&self, sid: &Sid) -> Result<bool>;
    /// `None` = thư mục không có.
    fn dir_id(&self, path: &str) -> Result<Option<String>>;
    fn delete(&self, sid: &Sid, path: &str) -> Result<()>;
}

struct SystemProfiles;

impl ProfileOps for SystemProfiles {
    fn logged_on(&self, sid: &Sid) -> Result<bool> {
        match RegKey::predef(HKEY_USERS).open_subkey_with_flags(&sid.0, KEY_READ) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).ctx(format!(r"đọc HKEY_USERS\{}", sid.0)),
        }
    }

    fn key_exists(&self, sid: &Sid) -> Result<bool> {
        Ok(profile_state(sid)?.is_some())
    }

    fn dir_id(&self, path: &str) -> Result<Option<String>> {
        match dir_id_of(Path::new(path)) {
            Ok(id) => Ok(Some(id)),
            Err(WinError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn delete(&self, sid: &Sid, path: &str) -> Result<()> {
        // SAFETY: NUL-terminated strings alive for the call; null computer name = this machine.
        unsafe {
            windows::Win32::UI::Shell::DeleteProfileW(
                &HSTRING::from(sid.0.as_str()),
                &HSTRING::from(path),
                windows::core::PCWSTR::null(),
            )
        }
        .ctx(format!("DeleteProfileW({path})"))
    }
}

/// Hoàn tác `JournalAction::ProfileCreated` (ADR 0009 mục 4), lặp lại được:
/// 1. User đang đăng nhập → lỗi.
/// 2. Đọc khóa ProfileList và thư mục `path` (reparse point → lỗi, không xóa).
/// 3. Thư mục có mà `dir_id` khác → không phải hồ sơ đã tạo: không xóa, `Ok`, cảnh báo log (chỉ SID).
/// 4. Kiểm lại bước 1 và `dir_id` ngay trước `DeleteProfileW`.
/// 5. Hậu kiểm: `Ok` chỉ khi cả khóa lẫn thư mục đều không còn. Khóa mất mà thư mục (đúng
///    `dir_id`) còn → lỗi cần xử lý tay, không tự xóa thư mục.
/// 6. Cả hai không có ngay từ đầu → `Ok`.
///
/// Mọi lỗi đọc trả lỗi, không xóa. `DeleteProfileW` xóa cả thư mục hồ sơ.
pub fn delete_profile(sid: &Sid, path: &str, dir_id: &str) -> Result<()> {
    let who = lookup_account(&sid.0).unwrap_or_else(|_| sid.0.clone());
    delete_with(&SystemProfiles, sid, path, dir_id, &who)
}

fn delete_with(ops: &dyn ProfileOps, sid: &Sid, path: &str, dir_id: &str, who: &str) -> Result<()> {
    let logged_on = || {
        WinError::Invalid(format!(
            "Tài khoản {who} đang đăng nhập; đăng xuất rồi hoàn tác lại"
        ))
    };
    let not_done = |why: String| {
        WinError::Invalid(format!(
            "Xóa hồ sơ của {who} chưa xong; {why}. Journal được giữ để chạy lại hoàn tác."
        ))
    };
    let keep_other = || {
        tracing::warn!(sid = %sid.0, "profile directory is not the one Transfer OS created; kept");
        Ok(())
    };
    // 1
    if ops.logged_on(sid)? {
        return Err(logged_on());
    }
    // 2
    let key = ops.key_exists(sid)?;
    let dir = ops.dir_id(path)?;
    match (key, dir.as_deref()) {
        (false, None) => return Ok(()),                     // 6
        (_, Some(d)) if d != dir_id => return keep_other(), // 3
        (false, Some(_)) => {
            return Err(not_done(format!(
                "khóa ProfileList đã mất nhưng thư mục {path} vẫn còn, cần xóa tay"
            )));
        }
        (true, _) => {}
    }
    // 4
    if ops.logged_on(sid)? {
        return Err(logged_on());
    }
    if ops.dir_id(path)?.is_some_and(|d| d != dir_id) {
        return keep_other();
    }
    let deleted = ops.delete(sid, path);
    // 5
    let key = ops.key_exists(sid)?;
    let dir = ops.dir_id(path)?;
    if !key && dir.is_none() {
        return Ok(());
    }
    let mut left = Vec::new();
    if key {
        left.push("khóa ProfileList vẫn còn".to_string());
    }
    if dir.is_some() {
        left.push(format!("thư mục {path} vẫn còn"));
    }
    if let Err(e) = deleted {
        left.push(e.to_string());
    }
    Err(not_done(left.join("; ")))
}

/// Thư mục chứa hồ sơ mới (`GetProfilesDirectoryW`, thường `C:\Users`). Lỗi thì trả lỗi,
/// không đoán.
pub fn profiles_directory() -> Result<PathBuf> {
    let mut len = 0u32;
    // SAFETY: size query with a null buffer; only `len` is written.
    let _ = unsafe { windows::Win32::UI::Shell::GetProfilesDirectoryW(None, &mut len) };
    if len == 0 {
        return Err(WinError::Invalid(
            "GetProfilesDirectoryW không trả độ dài thư mục hồ sơ".into(),
        ));
    }
    let mut buf = vec![0u16; len as usize];
    // SAFETY: buffer of `len` UTF-16 units, as the call above asked for.
    unsafe {
        windows::Win32::UI::Shell::GetProfilesDirectoryW(Some(PWSTR(buf.as_mut_ptr())), &mut len)
    }
    .ctx("GetProfilesDirectoryW")?;
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..end])))
}

/// Desktop, Documents hoặc Pictures của `sid` đã chuyển hướng vào thư mục OneDrive (ADR 0009
/// mục 1, cảnh báo `onedrive`). Chỉ đọc registry (hive bản chép nếu user không đăng nhập),
/// không ghi. Chưa có hồ sơ → `false`.
pub fn known_folders_in_onedrive(sid: &Sid) -> Result<bool> {
    let Some(ProfileEntry { path: Some(dir) }) = profile_state(sid)? else {
        return Ok(false);
    };
    let user = UserProfile {
        sid: sid.clone(),
        account: lookup_account(&sid.0).unwrap_or_default(),
        profile_dir: dir,
        is_domain: false,
    };
    let hive = UserHive::open(&user)?;
    let folders = known_folders(Some(&hive), &user);
    let clouds = crate::settings::cloud::detect_cloud_folders(&user, Some(&hive));
    Ok(redirected_into_onedrive(&folders, &clouds))
}

fn redirected_into_onedrive(
    folders: &[KnownFolder],
    clouds: &[crate::settings::cloud::CloudFolder],
) -> bool {
    use crate::settings::cloud::CloudProvider::{OneDrive, OneDriveBusiness};
    folders
        .iter()
        .filter(|f| matches!(f.name, "Desktop" | "Documents" | "Pictures"))
        .filter_map(|f| f.logical.as_ref())
        .any(|lp| {
            clouds
                .iter()
                .any(|c| matches!(c.provider, OneDrive | OneDriveBusiness) && c.covers(lp))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use std::fs;

    fn user() -> UserProfile {
        UserProfile {
            sid: Sid("S-1-5-21-1-2-3-1001".into()),
            account: r"MAY\olduser".into(),
            profile_dir: r"C:\Users\olduser".into(),
            is_domain: false,
        }
    }

    #[test]
    fn maps_paths_to_logical_roots() {
        let u = user();
        let profile =
            |rel: &str| Some(LogicalPath::new(PathRoot::Profile(u.sid.clone()), rel).unwrap());
        assert_eq!(to_logical(r"C:\Users\olduser", &u), profile(""));
        assert_eq!(
            to_logical(r"c:\users\OLDUSER\OneDrive\Tài liệu\", &u),
            profile(r"OneDrive\Tài liệu")
        );
        assert_eq!(
            to_logical(r"C:\Users\olduser2\Documents", &u),
            Some(LogicalPath::new(PathRoot::Drive('C'), r"Users\olduser2\Documents").unwrap())
        );
        assert_eq!(
            to_logical(r"d:\Docs", &u),
            Some(LogicalPath::new(PathRoot::Drive('D'), "Docs").unwrap())
        );
        assert_eq!(to_logical(r"\\srv\share\Music", &u), None);
        assert_eq!(to_logical(r"%OneDrive%\Documents", &u), None);
    }

    #[test]
    fn expands_case_insensitively_without_looping() {
        let vars = [("USERPROFILE", "%userprofile%x".to_string())];
        assert_eq!(
            expand(r"%UserProfile%\a\%USERPROFILE%", &vars),
            r"%userprofile%x\a\%userprofile%x"
        );
        assert!(is_user_sid("S-1-5-21-1-2-3-1001"));
        assert!(is_user_sid("S-1-12-1-1-2-3-4"));
        assert!(!is_user_sid("S-1-5-18"));
        assert!(!is_user_sid("S-1-5-21-1-2-3-1001.bak"));
    }

    /// Hive giả tạo bằng `RegLoadAppKeyW` (không cần admin): đọc Known Folders qua bản chép
    /// và chứng minh file hive gốc không bị đổi một byte, thư mục tạm được xóa.
    #[test]
    fn reads_redirected_folders_from_hive_copy_without_touching_source() {
        let dir = TempDir::new("tos-test-hive").unwrap();
        let hive_path = dir.0.join("NTUSER.DAT");
        {
            let hive = RegKey::load_app_key(&hive_path, false).unwrap();
            let (shell, _) = hive.create_subkey(SHELL_FOLDERS).unwrap();
            shell
                .set_value("Personal", &r"%USERPROFILE%\OneDrive\Tài liệu")
                .unwrap();
            shell.set_value("Desktop", &r"D:\Desk").unwrap();
            shell.set_value("My Music", &r"\\srv\share\Music").unwrap();
        }
        let before = fs::read(&hive_path).unwrap();

        let u = user();
        let hive = UserHive::load_copy(&hive_path).unwrap();
        let temp = hive._temp.as_ref().unwrap().dir_path().to_path_buf();
        let folders = known_folders(Some(&hive), &u);
        drop(hive);
        assert!(!temp.exists(), "chưa xóa thư mục tạm {}", temp.display());
        assert_eq!(fs::read(&hive_path).unwrap(), before, "hive gốc bị ghi");

        let get = |name| folders.iter().find(|f| f.name == name).unwrap();
        let docs = get("Documents");
        assert_eq!(docs.path, r"C:\Users\olduser\OneDrive\Tài liệu");
        assert_eq!(docs.logical, to_logical(&docs.path, &u));
        assert_eq!(
            get("Desktop").logical.as_ref().unwrap().root,
            PathRoot::Drive('D')
        );
        assert_eq!(get("Music").logical, None);
        assert_eq!(get("Pictures").path, r"C:\Users\olduser\Pictures");
        assert_eq!(get("LocalAppData").path, r"C:\Users\olduser\AppData\Local");
    }

    /// `open_strict`: hive đã nạp → dùng luôn; chưa nạp (`NotFound`) → bản chép; lỗi mở khác → `Err`,
    /// không thử bản chép.
    #[test]
    fn open_strict_copies_only_when_hive_is_not_loaded() {
        let hkcu = || {
            RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey_with_flags("", KEY_READ)
        };
        let h = UserHive::loaded_or_copy("S-1-5-21-1", hkcu(), || panic!("không chép")).unwrap();
        assert_eq!(h.source(), HiveSource::Loaded);
        let copied =
            UserHive::loaded_or_copy("S-1-5-21-1", Err(io::ErrorKind::NotFound.into()), || {
                Err(WinError::Invalid("đã thử chép".into()))
            });
        assert!(matches!(copied, Err(WinError::Invalid(m)) if m == "đã thử chép"));
        let denied = UserHive::loaded_or_copy(
            "S-1-5-21-1",
            Err(io::ErrorKind::PermissionDenied.into()),
            || panic!("không chép"),
        );
        assert!(denied.is_err());
    }

    #[test]
    fn missing_hive_is_an_error() {
        assert!(UserHive::load_copy(Path::new(r"C:\khong-co\NTUSER.DAT")).is_err());
    }

    /// Giả lập: file thật bị giữ (lỗi 32/33) thì chép từ đường dẫn trong bản chụp; lỗi khác
    /// (5 = bị từ chối), không có bản chụp, hoặc ổ không có trong bản chụp thì trả lỗi gốc.
    #[test]
    fn held_hive_falls_back_to_snapshot_copy() {
        let real = Path::new(r"C:\Users\b\NTUSER.DAT");
        let shadow =
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy9\Users\b\NTUSER.DAT");
        // `load` giả: file thật lỗi `code`, đường dẫn khác thì "nạp" được (trả lại chính nó).
        let load = |code: i32| {
            move |p: &Path| -> Result<PathBuf> {
                if p == real {
                    Err(io::Error::from_raw_os_error(code)).ctx("mở")
                } else {
                    Ok(p.to_path_buf())
                }
            }
        };
        let map = |p: &Path| -> Result<PathBuf> {
            assert_eq!(p, real);
            Ok(shadow.clone())
        };
        for code in [32, 33] {
            let got = copy_or_snapshot(real, Some(map), load(code)).unwrap();
            assert_eq!(got, (shadow.clone(), HiveSource::Snapshot));
        }
        assert!(copy_or_snapshot(real, Some(map), load(5)).is_err());
        let no_snapshot: Option<fn(&Path) -> Result<PathBuf>> = None;
        assert!(copy_or_snapshot(real, no_snapshot, load(32)).is_err());
        let unmapped = |_: &Path| -> Result<PathBuf> { Err(WinError::Invalid("x".into())) };
        let err = copy_or_snapshot(real, Some(unmapped), load(32)).unwrap_err();
        assert!(
            matches!(err, WinError::Io { .. }),
            "phải trả lỗi gốc: {err}"
        );
        let ok = |p: &Path| -> Result<PathBuf> { Ok(p.to_path_buf()) };
        let got = copy_or_snapshot(real, Some(map), ok).unwrap();
        assert_eq!(got, (real.to_path_buf(), HiveSource::Copy));
    }

    /// Cần admin: `NTUSER.DAT` đang bị registry giữ (hive nạp trong nhân, như của user đang hoặc
    /// vừa đăng xuất) không chép được dù có `SeBackupPrivilege`, đọc được qua bản chụp VSS; file
    /// thật không bị đổi.
    ///
    /// Giữ file bằng handle `share_mode(0)` của tiến trình thường là sai mô hình: CI (run
    /// 48417037159) cho thấy khi đã bật `SeBackupPrivilege`, mở với `FILE_FLAG_BACKUP_SEMANTICS`
    /// vẫn đọc được file đó, nên không có lỗi chia sẻ để kiểm.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-win -- --ignored snapshot_reads_held_hive`
    #[test]
    #[ignore = "cần quyền Administrator (VSS)"]
    fn snapshot_reads_held_hive() {
        // Như agent thật: bật đặc quyền sao lưu trước khi đọc hive của user khác.
        crate::privilege::enable_backup().unwrap();
        let dir = TempDir::new("tos-test-held-hive").unwrap();
        let hive_path = dir.0.join("NTUSER.DAT");
        {
            let hive = RegKey::load_app_key(&hive_path, false).unwrap();
            let (shell, _) = hive.create_subkey(SHELL_FOLDERS).unwrap();
            shell.set_value("Personal", &r"D:\Docs").unwrap();
        }
        let before = fs::read(&hive_path).unwrap();
        // Registry nạp hive đọc-ghi: nhân giữ file như hive của user đang đăng nhập.
        let holder = RegKey::load_app_key_with_flags(&hive_path, KEY_READ, 0).unwrap();
        let err = UserHive::load_copy(&hive_path).err().unwrap();
        assert!(
            matches!(&err, WinError::Io { source, .. } if source.raw_os_error() == Some(32)),
            "{err}"
        );
        let snap = Snapshot::create(&[&hive_path]).unwrap();
        let hive = UserHive::load_copy_from(&hive_path, Some(&snap)).unwrap();
        assert_eq!(hive.source(), HiveSource::Snapshot);
        assert_eq!(
            hive.get_string(SHELL_FOLDERS, "Personal").as_deref(),
            Some(r"D:\Docs")
        );
        drop(hive);
        snap.finish().unwrap();
        drop(holder);
        assert_eq!(fs::read(&hive_path).unwrap(), before, "hive gốc bị ghi");
    }

    /// Không cần admin: hồ sơ của chính mình có mặt, hive đang nạp đọc được.
    #[test]
    fn lists_current_user() {
        let me = current_user_sid().unwrap();
        let profiles = list_profiles().unwrap();
        let mine = profiles
            .iter()
            .find(|p| p.user.sid.0 == me)
            .unwrap_or_else(|| panic!("không thấy {me} trong {profiles:#?}"));
        let home = std::env::var("USERPROFILE").unwrap();
        assert!(mine.user.profile_dir.eq_ignore_ascii_case(&home));
        assert!(mine.warnings.is_empty(), "{:?}", mine.warnings);
        assert!(mine.user.account.contains('\\'));
        let docs = mine.folders.iter().find(|f| f.name == "Documents").unwrap();
        assert!(Path::new(&docs.path).is_dir(), "{}", docs.path);
    }

    /// Cần admin: đọc hive của user khác không đăng nhập (chép NTUSER.DAT nhờ SeBackupPrivilege).
    /// Máy test phải có ít nhất một user khác chưa đăng nhập (testlab có sẵn).
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-win -- --ignored other_users`
    #[test]
    #[ignore = "cần quyền Administrator và một user khác chưa đăng nhập"]
    fn reads_other_users_hive_as_admin() {
        crate::privilege::enable_backup().unwrap();
        let me = current_user_sid().unwrap();
        let others: Vec<_> = list_profiles()
            .unwrap()
            .into_iter()
            .filter(|p| p.user.sid.0 != me)
            .collect();
        assert!(!others.is_empty(), "máy không có user nào khác");
        for p in others {
            assert!(
                p.warnings.is_empty(),
                "{}: {:?}",
                p.user.account,
                p.warnings
            );
        }
    }

    #[test]
    fn looks_up_accounts_by_name() {
        let me = Sid(current_user_sid().unwrap());
        let account = lookup_account(&me.0).unwrap();
        let short = account.rsplit('\\').next().unwrap();
        for name in [account.as_str(), short] {
            let (sid, canon) = lookup_account_name(name).unwrap();
            assert_eq!(sid, me, "{name}");
            assert_eq!(canon, account);
        }
        assert!(lookup_account_name("Administrators").is_err(), "nhóm");
        assert!(lookup_account_name("khong-co-tai-khoan-nay-123").is_err());
        // Đã có hồ sơ: trả thư mục cũ, không gọi CreateProfile (nên không cần admin).
        let dir = profile_dir(&me).unwrap();
        assert_eq!(create_profile(&me, short).unwrap(), dir);
    }

    #[test]
    fn dir_id_format_matches_adr_sample() {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&0x0005_0000_0000_a3f1u64.to_le_bytes());
        assert_eq!(
            format_dir_id(0xa1b2_c3d4, id),
            "00000000a1b2c3d4-0000000000000000000500000000a3f1"
        );
    }

    #[test]
    fn dir_id_of_real_dir_and_link() {
        let tmp = TempDir::new("tos-test-dirid").unwrap();
        let a = tmp.0.join("a");
        fs::create_dir(&a).unwrap();
        let id = dir_id_of(&a).unwrap();
        assert_eq!(id.len(), 16 + 1 + 32, "{id}");
        assert_eq!(dir_id_of(&a).unwrap(), id);
        // Tạo lại cùng tên → ID khác.
        fs::remove_dir(&a).unwrap();
        fs::create_dir(&a).unwrap();
        assert_ne!(dir_id_of(&a).unwrap(), id);
        crate::walk::tests::junction(&tmp.0.join("j"), &a);
        assert!(
            dir_id_of(&tmp.0.join("j"))
                .unwrap_err()
                .to_string()
                .contains("liên kết")
        );
        let missing = SystemProfiles
            .dir_id(tmp.0.join("x").to_str().unwrap())
            .unwrap();
        assert_eq!(missing, None);
    }

    #[test]
    fn profiles_directory_exists() {
        let dir = profiles_directory().unwrap();
        assert!(dir.is_absolute() && dir.is_dir(), "{}", dir.display());
    }

    #[test]
    fn current_user_profile_state() {
        let me = Sid(current_user_sid().unwrap());
        let entry = profile_state(&me).unwrap().unwrap();
        assert!(Path::new(entry.path.as_deref().unwrap()).is_dir());
        assert_eq!(
            profile_state(&Sid("S-1-5-21-1-2-3-999999".into())).unwrap(),
            None
        );
        // Đang chạy test nên user này đang đăng nhập: xóa phải bị chặn ở bước 1.
        assert!(SystemProfiles.logged_on(&me).unwrap());
    }

    #[test]
    fn onedrive_redirect_detection() {
        use crate::settings::cloud::{CloudFolder, CloudProvider};
        let u = user();
        let lp = |rel: &str| Some(LogicalPath::new(PathRoot::Profile(u.sid.clone()), rel).unwrap());
        let folder = |name, rel: &str| KnownFolder {
            name,
            path: format!(r"C:\Users\olduser\{rel}"),
            logical: lp(rel),
        };
        let cloud = |provider| CloudFolder {
            provider,
            path: Some(r"C:\Users\olduser\OneDrive".into()),
            logical: lp("OneDrive"),
            account: None,
        };
        let plain = [
            folder("Documents", "Documents"),
            folder("Music", r"OneDrive\Music"),
        ];
        let moved = [
            folder("Desktop", "Desktop"),
            folder("Pictures", r"OneDrive\Pictures"),
        ];
        let od = [cloud(CloudProvider::OneDrive)];
        assert!(!redirected_into_onedrive(&plain, &od), "Music không tính");
        assert!(redirected_into_onedrive(&moved, &od));
        assert!(redirected_into_onedrive(
            &moved,
            &[cloud(CloudProvider::OneDriveBusiness)]
        ));
        assert!(!redirected_into_onedrive(
            &moved,
            &[cloud(CloudProvider::Dropbox)]
        ));
        assert!(!redirected_into_onedrive(&moved, &[]));
    }

    /// Hệ thống giả cho 6 bước xóa hồ sơ.
    #[derive(Default)]
    struct Fake {
        /// Trả lời lần lượt cho mỗi lần hỏi đăng nhập; hết thì `false`.
        logged_on: std::cell::RefCell<std::collections::VecDeque<bool>>,
        key: std::cell::Cell<bool>,
        dir: std::cell::RefCell<Option<String>>,
        dir_read_fails: bool,
        /// `DeleteProfileW` xóa được gì: (khóa, thư mục), và có trả lỗi không.
        deletes: (bool, bool),
        delete_fails: bool,
        delete_calls: std::cell::Cell<u32>,
    }

    impl ProfileOps for Fake {
        fn logged_on(&self, _: &Sid) -> Result<bool> {
            Ok(self.logged_on.borrow_mut().pop_front().unwrap_or(false))
        }
        fn key_exists(&self, _: &Sid) -> Result<bool> {
            Ok(self.key.get())
        }
        fn dir_id(&self, _: &str) -> Result<Option<String>> {
            if self.dir_read_fails {
                return Err(WinError::Invalid("đọc thư mục lỗi".into()));
            }
            Ok(self.dir.borrow().clone())
        }
        fn delete(&self, _: &Sid, _: &str) -> Result<()> {
            self.delete_calls.set(self.delete_calls.get() + 1);
            if self.deletes.0 {
                self.key.set(false);
            }
            if self.deletes.1 {
                *self.dir.borrow_mut() = None;
            }
            if self.delete_fails {
                return Err(WinError::Invalid(
                    "DeleteProfileW: truy cập bị từ chối".into(),
                ));
            }
            Ok(())
        }
    }

    const ID: &str = "00000000a1b2c3d4-0000000000000000000500000000a3f1";

    fn fake(key: bool, dir: Option<&str>) -> Fake {
        let f = Fake {
            deletes: (true, true),
            ..Fake::default()
        };
        f.key.set(key);
        *f.dir.borrow_mut() = dir.map(String::from);
        f
    }

    fn run(f: &Fake) -> std::result::Result<(), String> {
        let sid = Sid("S-1-5-21-1-2-3-1002".into());
        delete_with(f, &sid, r"C:\Users\lan", ID, "MAY\\lan").map_err(|e| e.to_string())
    }

    #[test]
    fn delete_profile_six_steps() {
        // 5 thành công: khóa + thư mục đúng ID, xóa sạch cả hai.
        let f = fake(true, Some(ID));
        assert_eq!(run(&f), Ok(()));
        assert_eq!(f.delete_calls.get(), 1);
        // Khóa còn, thư mục đã mất: vẫn xóa khóa.
        let f = fake(true, None);
        assert_eq!(run(&f), Ok(()));
        assert_eq!(f.delete_calls.get(), 1);
        // 6: cả hai không có từ đầu → Ok, không gọi xóa. Chạy lại sau khi xóa xong cũng vậy.
        let f = fake(false, None);
        assert_eq!(run(&f), Ok(()));
        assert_eq!(f.delete_calls.get(), 0);
        // 3: thư mục đã bị tạo lại (ID khác) → giữ nguyên, Ok.
        let f = fake(
            true,
            Some("00000000a1b2c3d4-00000000000000000000000000000001"),
        );
        assert_eq!(run(&f), Ok(()));
        assert_eq!(f.delete_calls.get(), 0);
    }

    #[test]
    fn delete_profile_refuses_or_reports_unfinished() {
        // 1: đang đăng nhập.
        let f = fake(true, Some(ID));
        f.logged_on.borrow_mut().push_back(true);
        let e = run(&f).unwrap_err();
        assert!(e.contains("MAY\\lan đang đăng nhập"), "{e}");
        assert_eq!(f.delete_calls.get(), 0);
        // 4: đăng nhập giữa lúc đọc và lúc xóa.
        let f = fake(true, Some(ID));
        f.logged_on.borrow_mut().extend([false, true]);
        assert!(run(&f).unwrap_err().contains("đang đăng nhập"));
        assert_eq!(f.delete_calls.get(), 0);
        // 2: lỗi đọc thư mục → lỗi, không xóa.
        let f = Fake {
            dir_read_fails: true,
            ..fake(true, Some(ID))
        };
        assert!(run(&f).is_err());
        assert_eq!(f.delete_calls.get(), 0);
        // Khóa đã mất mà thư mục đúng ID còn → làm tay, không xóa.
        let f = fake(false, Some(ID));
        let e = run(&f).unwrap_err();
        assert!(e.contains("chưa xong") && e.contains("xóa tay"), "{e}");
        assert_eq!(f.delete_calls.get(), 0);
        // 5: xóa khóa được nhưng thư mục còn.
        let f = Fake {
            deletes: (true, false),
            ..fake(true, Some(ID))
        };
        let e = run(&f).unwrap_err();
        assert!(
            e.contains("chưa xong") && e.contains(r"thư mục C:\Users\lan vẫn còn"),
            "{e}"
        );
        // 5: DeleteProfileW lỗi, không xóa được gì → kể cả lỗi API.
        let f = Fake {
            deletes: (false, false),
            delete_fails: true,
            ..fake(true, Some(ID))
        };
        let e = run(&f).unwrap_err();
        assert!(
            e.contains("khóa ProfileList vẫn còn") && e.contains("truy cập bị từ chối"),
            "{e}"
        );
        // DeleteProfileW báo lỗi nhưng hậu kiểm thấy sạch → Ok.
        let f = Fake {
            delete_fails: true,
            ..fake(true, Some(ID))
        };
        assert_eq!(run(&f), Ok(()));
    }

    #[test]
    #[ignore = "cần admin và một tài khoản cục bộ thật chưa có hồ sơ (gom vào lượt VM): \
                đặt TOS_TEST_PROFILE_USER=<tên> rồi chạy \
                cargo test -p tos-win -- --ignored --exact profile::tests::create_and_delete_profile_as_admin"]
    fn create_and_delete_profile_as_admin() {
        let name = std::env::var("TOS_TEST_PROFILE_USER").expect("TOS_TEST_PROFILE_USER");
        let (sid, _) = lookup_account_name(&name).unwrap();
        let ProfileCreate::Created { path, dir_id } = create_profile_ex(&sid, &name).unwrap()
        else {
            panic!("tài khoản thử đã có hồ sơ");
        };
        assert!(matches!(
            create_profile_ex(&sid, &name).unwrap(),
            ProfileCreate::Existed { .. }
        ));
        // ID khác (hồ sơ bị tạo lại) → giữ nguyên.
        delete_profile(
            &sid,
            &path,
            "0000000000000000-00000000000000000000000000000000",
        )
        .unwrap();
        assert!(Path::new(&path).is_dir());
        delete_profile(&sid, &path, &dir_id).unwrap();
        assert_eq!(profile_state(&sid).unwrap(), None);
        assert!(!Path::new(&path).exists());
        // Chạy lại sau khi đã xóa: Ok.
        delete_profile(&sid, &path, &dir_id).unwrap();
    }
    /// Khóa là liên kết registry (trỏ được sang hive của user khác) không được đọc qua, kể cả ở cấp giữa.
    #[test]
    fn registry_links_in_the_hive_are_not_followed() {
        let tk = crate::settings::common::testing::TestKey::new("profile-link");
        tk.key(r"Target\Sub").set_value("Secret", &"x").unwrap();
        let target = format!(r"{}\Target", tk.0);
        if crate::regkey::tests::make_link(&tk, "Link", &target).is_none() {
            return;
        }
        let hive = UserHive {
            key: tk.key(""),
            _temp: None,
            source: HiveSource::Loaded,
        };
        assert_eq!(
            hive.get_string(r"Target\Sub", "Secret").as_deref(),
            Some("x")
        );
        assert_eq!(hive.get_string(r"Link\Sub", "Secret"), None);
        assert!(hive.values(r"Link\Sub").is_err());
        assert!(hive.value(r"Link\Sub", "Secret").is_err());
        assert!(hive.try_subkeys("Link").is_err());
        assert!(hive.subkeys("Link").is_empty());
        assert!(hive.values("khong-co").unwrap().is_empty());
    }
}
