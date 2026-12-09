//! Liệt kê user và hồ sơ (P1-1): `ProfileList` (SID → thư mục), tên tài khoản,
//! Known Folders kể cả khi bị chuyển hướng sang OneDrive/ổ khác (Phụ lục A.4, A.5).

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Once, OnceLock};

use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INVALID_PARAMETER};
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
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::core::{HSTRING, PWSTR};
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ};
use winreg::{RegKey, RegValue};

use crate::{Ctx, LocalMem, Result, TempDir, WinError};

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
fn lookup_account(sid: &str) -> Result<String> {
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
    _temp: Option<TempDir>,
}

impl UserHive {
    /// User đang đăng nhập (hive đã nạp): `HKEY_USERS\<SID>`. Không thì nạp bản chép của `NTUSER.DAT`.
    pub fn open(user: &UserProfile) -> Result<Self> {
        if let Ok(key) = RegKey::predef(HKEY_USERS).open_subkey_with_flags(&user.sid.0, KEY_READ) {
            return Ok(Self { key, _temp: None });
        }
        Self::load_copy(&Path::new(&user.profile_dir).join("NTUSER.DAT"))
    }

    /// Chép hive (kèm `.LOG1`/`.LOG2`) ra thư mục tạm rồi nạp bản chép bằng `RegLoadAppKeyW`:
    /// - không ghi gì vào hive thật của máy nguồn (nạp hive có ghi header/log vào file);
    /// - không cần tên khóa tạm trong `HKEY_USERS`: hive riêng của tiến trình, nhân tự gỡ khi
    ///   khóa đóng, kể cả khi tiến trình chết giữa chừng;
    /// - drop: đóng khóa rồi xóa thư mục tạm.
    ///
    /// Đọc `NTUSER.DAT` của user khác cần quyền admin (bật `SeBackupPrivilege` để qua ACL).
    pub fn load_copy(ntuser: &Path) -> Result<Self> {
        static CLEANUP: Once = Once::new();
        CLEANUP.call_once(remove_stale_copies);
        let temp = TempDir::new("tos-hive")?;
        let copy = temp.0.join("NTUSER.DAT");
        copy_raw(ntuser, &copy)?;
        for ext in [".LOG1", ".LOG2"] {
            let mut log = ntuser.as_os_str().to_owned();
            log.push(ext);
            let mut dest = copy.as_os_str().to_owned();
            dest.push(ext);
            match copy_raw(Path::new(&log), Path::new(&dest)) {
                Err(WinError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
                other => other?,
            }
        }
        let key = RegKey::load_app_key_with_flags(&copy, KEY_READ, 0)
            .ctx(format!("nạp hive {}", ntuser.display()))?;
        Ok(Self {
            key,
            _temp: Some(temp),
        })
    }

    /// Giá trị chuỗi (`REG_SZ`/`REG_EXPAND_SZ`, không mở rộng biến) dưới khóa con `subkey`.
    /// Chỉ trả dữ liệu, không trả handle: handle khóa con sống lâu hơn `UserHive` sẽ giữ hive
    /// đang nạp, thư mục tạm không xóa được.
    pub fn get_string(&self, subkey: &str, value: &str) -> Option<String> {
        self.key
            .open_subkey_with_flags(subkey, KEY_READ)
            .and_then(|k| k.get_value(value))
            .ok()
    }

    /// Mọi value (tên, dữ liệu thô) dưới khóa con `subkey`; khóa không có → rỗng.
    pub fn values(&self, subkey: &str) -> io::Result<Vec<(String, RegValue<'static>)>> {
        match self.key.open_subkey_with_flags(subkey, KEY_READ) {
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

    /// Tên các khóa con trực tiếp của `subkey`; khóa không có hoặc lỗi đọc → rỗng.
    pub fn subkeys(&self, subkey: &str) -> Vec<String> {
        self.key
            .open_subkey_with_flags(subkey, KEY_READ)
            .map(|k| k.enum_keys().filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }
}

/// Xóa thư mục `tos-hive-<pid>-*` của tiến trình đã chết (bị kill giữa lúc đọc hive). Hive
/// trong đó đã được nhân gỡ khi tiến trình chết nên xóa được.
fn remove_stale_copies() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let pid = name
            .to_str()
            .and_then(|n| n.strip_prefix("tos-hive-"))
            .and_then(|n| n.split('-').next())
            .and_then(|pid| pid.parse::<u32>().ok());
        if let Some(pid) = pid
            && pid != std::process::id()
            && !process_alive(pid)
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn process_alive(pid: u32) -> bool {
    // SAFETY: only queries a process handle, closed right away.
    match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => {
            // SAFETY: handle was just opened by us.
            let _ = unsafe { CloseHandle(handle) };
            true
        }
        // Còn sống nhưng không có quyền mở cũng là sống; chỉ "không tồn tại" mới là chết.
        Err(e) => e.code() != ERROR_INVALID_PARAMETER.to_hresult(),
    }
}

fn copy_raw(src: &Path, dest: &Path) -> Result<()> {
    let mut from = OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(src)
        .ctx(format!("mở {}", src.display()))?;
    let mut to = File::create_new(dest).ctx(format!("tạo {}", dest.display()))?;
    io::copy(&mut from, &mut to).ctx(format!("chép {}", src.display()))?;
    Ok(())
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

/// Tạo hồ sơ cho tài khoản chưa đăng nhập lần nào (`CreateProfile`, userenv.dll; cần admin),
/// trả thư mục hồ sơ. Đã có hồ sơ thì trả thư mục đó. `user_name`: tên không kèm máy/domain,
/// Windows dùng làm tên thư mục (`C:\Users\<tên>`, trùng thì thêm hậu tố).
pub fn create_profile(sid: &Sid, user_name: &str) -> Result<String> {
    if let Some(dir) = profile_dir(sid) {
        return Ok(dir);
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
            Ok(String::from_utf16_lossy(&path[..len]))
        }
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {
            profile_dir(sid).ok_or_else(|| {
                WinError::Invalid(format!(
                    "Windows báo đã có hồ sơ của {user_name} nhưng không tìm thấy thư mục"
                ))
            })
        }
        Err(source) => Err(WinError::Api {
            what: format!("tạo hồ sơ cho {user_name} (CreateProfile)"),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let temp = hive._temp.as_ref().unwrap().0.clone();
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

    #[test]
    fn removes_hive_copies_of_dead_processes_only() {
        // PID của tiến trình con vừa thoát có thể bị cấp lại ngay (test chập chờn trên CI);
        // dùng PID rất lớn chắc chắn không tồn tại.
        let dead = (1..)
            .map(|i| u32::MAX - 3 - 4 * i)
            .find(|&p| !process_alive(p))
            .unwrap();
        let stale = std::env::temp_dir().join(format!("tos-hive-{dead}-0"));
        let mine = std::env::temp_dir().join(format!("tos-hive-{}-999", std::process::id()));
        for d in [&stale, &mine] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("NTUSER.DAT"), "x").unwrap();
        }
        remove_stale_copies();
        assert!(!stale.exists(), "chưa dọn {}", stale.display());
        assert!(mine.exists(), "xóa nhầm thư mục của tiến trình đang chạy");
        fs::remove_dir_all(&mine).unwrap();
    }

    #[test]
    fn missing_hive_is_an_error() {
        assert!(UserHive::load_copy(Path::new(r"C:\khong-co\NTUSER.DAT")).is_err());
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
}
