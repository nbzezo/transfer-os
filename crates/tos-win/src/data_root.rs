//! Gốc dữ liệu `%ProgramData%\TransferOS` chỉ admin **từ lần tạo đầu** (CP-7, ADR 0018 mục 9).
//!
//! Mọi điểm ghi đầu tiên vào thư mục dữ liệu (journal, `packages`, `incoming`, `staging`, `logs`, `reports`; của agent
//! và tos-cli) gọi [`open_data_root`] trước. Hàm:
//!
//! 1. lấy `ProgramData` từ known folder ([`program_data_dir`]), không bao giờ từ biến môi trường;
//! 2. mở cha của `data_dir` từng cấp từ gốc ổ theo handle, không đi qua liên kết, **không tạo** cấp nào; so định danh
//!    (serial volume + file ID 128 bit) với `ProgramData`: khác → lỗi, không tạo gì;
//! 3. gốc và [`DATA_CHILDREN`] mở tương đối theo handle cha: chưa có → tạo với security descriptor gắn **ngay lúc
//!    tạo** ([`ADMIN_ONLY_DIR_SDDL`], không lúc nào mang ACE kế thừa); có sẵn → phải là thư mục thật (không
//!    junction/symlink, kể cả khi SD khớp) và SD khớp đúng mẫu ([`sd_matches`]). Không khớp → [`WinError::DataDirUntrusted`],
//!    **không sửa, không xóa**.
//!
//! Vì sao từ chối thay vì đặt lại DACL: thư mục từng mang ACL kế thừa (cho `Users` quyền tạo mục con) có thể đang bị
//! một user giữ handle mở với quyền đó; đặt lại DACL không thu hồi quyền của handle đã mở, và cây cũ có thể đã có mục
//! cháu là junction/hardlink do user tạo. Mẫu khớp nghĩa là SD đúng chính sách, với giả định admin không từng mở quyền
//! hay đưa cây không tin cậy vào. User thường chỉ gây được từ chối dịch vụ (tạo sẵn thư mục), không leo quyền.
//!
//! Sau khi hàm trả `Ok`, thao tác theo đường dẫn bên dưới gốc là an toàn: gốc và mục con chỉ admin ghi được, user
//! không đổi tên hay thay được `ProgramData` lẫn gốc. Không giữ handle.
//!
//! Bản debug (`cfg(debug_assertions)`, không phân phối): `data_dir` có cha khác `ProgramData` (agent `--data-dir`,
//! test) thì cha đó được coi là tin cậy. Ngoài mô hình đe dọa; agent in cảnh báo ra stderr.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ADD_SUBDIRECTORY, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_TRAVERSE, FileIdInfo,
    GetFileInformationByHandleEx, READ_CONTROL,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{HSTRING, PWSTR};

use crate::backup::ADMIN_ONLY_DIR_SDDL;
use crate::nofollow::{New, Open, create_child_secure, open_beneath, open_child, split_volume};
use crate::walk::SHARE_ALL;
use crate::{Ctx, LocalMem, Result, WinError};

/// Tên thư mục dữ liệu dưới `ProgramData`.
pub const DATA_DIR_NAME: &str = "TransferOS";

/// Mục con ngay dưới gốc, tạo hoặc kiểm ở **mỗi** lần gọi [`open_data_root`]. Đủ cả sáu ngay từ đầu: không tên nào
/// trên đường dữ liệu bị bỏ trống cho người khác tạo trước.
pub const DATA_CHILDREN: [&str; 6] = [
    "incoming", "packages", "journal", "logs", "staging", "reports",
];

/// Chủ sở hữu được nhận của gốc/mục con có sẵn (bản thật): Administrators, SYSTEM.
const TRUSTED_OWNERS: [&str; 2] = ["BA", "SY"];

/// Quyền trên handle gốc: kiểm SD, tạo/mở mục con.
const ROOT_ACCESS: u32 =
    READ_CONTROL.0 | FILE_TRAVERSE.0 | FILE_LIST_DIRECTORY.0 | FILE_ADD_SUBDIRECTORY.0;
/// Quyền trên handle mục con: chỉ kiểm SD.
const CHILD_ACCESS: u32 = READ_CONTROL.0 | FILE_TRAVERSE.0;

/// Đường dẫn `ProgramData` từ known folder (`SHGetKnownFolderPath(FOLDERID_ProgramData)`, cờ mặc định). Mọi chỗ cần
/// `ProgramData` (gốc dữ liệu, `PathRoot::ProgramData`, thông tin máy đích) gọi hàm này; không đọc biến môi trường
/// `ProgramData`/`ALLUSERSPROFILE` (user đặt được biến đè biến hệ thống).
pub fn program_data_dir() -> Result<PathBuf> {
    // SAFETY: `FOLDERID_ProgramData` is a static GUID; a null token means the current process token. On success the
    // shell returns a CoTaskMemAlloc'ed NUL-terminated string.
    let p = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
        .ctx("SHGetKnownFolderPath(ProgramData)")?;
    // SAFETY: `p` is a valid NUL-terminated wide string returned by the API above.
    let s = unsafe { p.to_string() };
    // SAFETY: `p` was allocated by the shell with CoTaskMemAlloc; freed once, not used afterwards.
    unsafe { CoTaskMemFree(Some(p.0 as *const c_void)) };
    s.map(PathBuf::from)
        .map_err(|_| WinError::Invalid("đường dẫn ProgramData không hợp lệ".into()))
}

/// Thư mục dữ liệu của agent và tos-cli: `<ProgramData>\TransferOS`.
pub fn default_data_dir() -> Result<PathBuf> {
    Ok(program_data_dir()?.join(DATA_DIR_NAME))
}

/// Mở/tạo gốc dữ liệu `data_dir` và [`DATA_CHILDREN`] theo luật ở đầu module. Gọi lại nhiều lần không sao (mỗi lần
/// khoảng 9 lời mở). Cần quyền admin khi tạo (chủ sở hữu `BA`); không admin (chỉ gặp trong test) thì mẫu là
/// chủ sở hữu và một ACE thêm cho chính user, như `protect_dir` không admin của tos-core.
pub fn open_data_root(data_dir: &Path) -> Result<()> {
    let program_data = program_data_dir()?;
    let parent = parent_of(data_dir)?;
    let trusted = trusted_parent(parent, &program_data);
    open_with(data_dir, &trusted, &Policy::current()?)
}

/// Cha tin cậy: luôn là `ProgramData`; bản debug nhận cha khác (xem đầu module).
fn trusted_parent(parent: &Path, program_data: &Path) -> PathBuf {
    if cfg!(debug_assertions) && !same_text(parent, program_data) {
        return parent.to_path_buf();
    }
    program_data.to_path_buf()
}

fn same_text(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

fn parent_of(data_dir: &Path) -> Result<&Path> {
    match (data_dir.parent(), data_dir.file_name()) {
        (Some(p), Some(_)) if data_dir.is_absolute() => Ok(p),
        _ => Err(WinError::Invalid(format!(
            "thư mục dữ liệu phải là đường dẫn tuyệt đối: {}",
            data_dir.display()
        ))),
    }
}

/// Mẫu security descriptor của gốc và mục con: SDDL để tạo, chủ sở hữu được nhận khi có sẵn. Cả hai ở **dạng chuẩn
/// của Windows** ([`canonical_sddl`]), cùng dạng với SD đọc từ thư mục ([`sddl_of`]), vì [`sd_matches`] so chuỗi.
#[derive(Clone, Debug)]
pub(crate) struct Policy {
    sddl: String,
    owners: Vec<String>,
}

impl Policy {
    /// Mẫu từ SDDL và chủ sở hữu viết tay (bí danh hay chuỗi SID đầy đủ): chuẩn hóa trước khi dùng.
    fn new(sddl: &str, owners: &[&str]) -> Result<Self> {
        Ok(Self {
            sddl: canonical_sddl(sddl)?,
            owners: owners
                .iter()
                .map(|o| canonical_owner(o))
                .collect::<Result<_>>()?,
        })
    }

    /// Bản thật: [`ADMIN_ONLY_DIR_SDDL`], chủ sở hữu BA hoặc SY.
    fn admin() -> Result<Self> {
        Self::new(ADMIN_ONLY_DIR_SDDL, &TRUSTED_OWNERS)
    }

    /// Không admin, **chỉ test và bản debug**: chủ sở hữu là user, thêm ACE cho user (đặt `O:BA` sẽ bị Windows từ
    /// chối). Khớp SDDL `protect_dir` không admin của tos-core. Bản phát hành không có mẫu này.
    #[cfg(any(test, debug_assertions))]
    pub(crate) fn user() -> Result<Self> {
        let me = crate::profile::current_user_sid()?;
        Self::new(
            &format!("O:{me}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})"),
            &[me.as_str()],
        )
    }

    /// Theo token: admin → [`Policy::admin`]; không admin → [`WinError::NotElevated`] ở bản phát hành (không bao giờ
    /// tạo gốc do user sở hữu, kể cả khi sau này có lệnh không admin gọi tới), [`Policy::user`] ở test và bản debug.
    fn current() -> Result<Self> {
        Self::select(
            crate::privilege::is_elevated()?,
            cfg!(any(test, debug_assertions)),
        )
    }

    /// Lõi thuần của [`Policy::current`] (có test cho cấu hình phát hành: `allow_user_policy = false`).
    pub(crate) fn select(elevated: bool, allow_user_policy: bool) -> Result<Self> {
        match (elevated, allow_user_policy) {
            (true, _) => Self::admin(),
            #[cfg(any(test, debug_assertions))]
            (false, true) => Self::user(),
            _ => Err(WinError::NotElevated),
        }
    }

    #[cfg(test)]
    pub(crate) fn custom(sddl: &str, owners: &[&str]) -> Self {
        Self::new(sddl, owners).unwrap()
    }
}

/// Lõi của [`open_data_root`] với cha tin cậy và mẫu cho trước (test không cần admin).
pub(crate) fn open_with(data_dir: &Path, trusted_parent: &Path, policy: &Policy) -> Result<()> {
    let name = data_dir.file_name().ok_or_else(|| {
        WinError::Invalid(format!(
            "thư mục dữ liệu không có tên: {}",
            data_dir.display()
        ))
    })?;
    let parent = parent_of(data_dir)?;
    // Cha: mở từng cấp không theo liên kết, không tạo; phải đúng thư mục tin cậy.
    let (volume, rel) = split_volume(parent)?;
    let parent_dir = open_beneath(
        &volume,
        &rel,
        Open::Dir,
        FILE_TRAVERSE.0 | FILE_ADD_SUBDIRECTORY.0,
        SHARE_ALL,
    )?;
    let trusted = open_followed(trusted_parent)?;
    if file_id(&parent_dir)? != file_id(&trusted)? {
        return Err(WinError::Invalid(format!(
            "thư mục cha của thư mục dữ liệu không phải ProgramData: {}",
            parent.display()
        )));
    }
    let root = ensure_dir(&parent_dir, name, ROOT_ACCESS, policy)?;
    for child in DATA_CHILDREN {
        ensure_dir(&root, OsStr::new(child), CHILD_ACCESS, policy)?;
    }
    Ok(())
}

/// Mở thư mục tin cậy theo đường dẫn thường (known folder có thể là junction do IT đặt: khi đó cha của `data_dir`
/// mở không theo liên kết sẽ có định danh khác và bị từ chối).
fn open_followed(path: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES};
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(crate::verbatim(path)?)
        .ctx(format!("mở {}", path.display()))
}

/// Tạo `name` dưới `parent` với SD của mẫu; có sẵn thì mở không theo liên kết và kiểm SD. Liên kết, file, SD lệch →
/// [`WinError::DataDirUntrusted`]. Không sửa, không xóa gì có sẵn.
fn ensure_dir(parent: &File, name: &OsStr, access: u32, policy: &Policy) -> Result<File> {
    match create_child_secure(parent, name, New::Dir, access, SHARE_ALL, &policy.sddl) {
        Ok(f) => return Ok(f),
        Err(WinError::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let f = match open_child(parent, name, Open::Dir, access, SHARE_ALL) {
        Ok(f) => f,
        // Liên kết (nofollow trả `Invalid`), file cùng tên, không mở được: không phải thư mục ta tạo.
        Err(WinError::Invalid(_)) => return Err(WinError::DataDirUntrusted),
        Err(WinError::Io { source, .. })
            if matches!(
                source.kind(),
                std::io::ErrorKind::NotADirectory | std::io::ErrorKind::PermissionDenied
            ) || source.raw_os_error() == Some(ERROR_DIRECTORY) =>
        {
            return Err(WinError::DataDirUntrusted);
        }
        Err(e) => return Err(e),
    };
    if sd_matches(&sddl_of(&f)?, policy) {
        Ok(f)
    } else {
        Err(WinError::DataDirUntrusted)
    }
}

/// `ERROR_DIRECTORY` (267): mở thư mục mà tên là file.
const ERROR_DIRECTORY: i32 = 267;

/// SDDL (chủ sở hữu + DACL) đọc theo handle.
fn sddl_of(f: &File) -> Result<String> {
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: handle is open with READ_CONTROL; `sd` receives a LocalAlloc'd descriptor.
    unsafe {
        GetSecurityInfo(
            HANDLE(f.as_raw_handle()),
            SE_FILE_OBJECT,
            info,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .ctx("đọc security descriptor thư mục dữ liệu")?;
    let _sd = LocalMem(sd.0);
    sd_string(sd, info)
}

/// SDDL của `sd` (phần `info`), dạng Windows in: SID có bí danh in bằng bí danh.
fn sd_string(sd: PSECURITY_DESCRIPTOR, info: OBJECT_SECURITY_INFORMATION) -> Result<String> {
    let mut s = PWSTR::null();
    // SAFETY: caller keeps `sd` valid for the call; `s` receives a LocalAlloc'd string.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut s,
            None,
        )
    }
    .ctx("đổi security descriptor sang SDDL")?;
    let _s = LocalMem(s.0.cast());
    // SAFETY: `s` is a NUL-terminated UTF-16 string from the call above.
    unsafe { s.to_string() }.map_err(|e| WinError::Invalid(e.to_string()))
}

/// `sddl` qua một vòng Windows (chuỗi → SD → chuỗi, phần `info`). Windows in SID có bí danh bằng bí danh
/// (`S-1-5-32-544` → `BA`, tài khoản Administrator dựng sẵn RID 500 → `LA`, ...), nên mẫu viết bằng chuỗi SID đầy đủ
/// chỉ so được với SD đọc từ thư mục sau khi qua đây.
fn canonical(sddl: &str, info: OBJECT_SECURITY_INFORMATION) -> Result<String> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: HSTRING is NUL-terminated and alive for the call; `sd` receives a LocalAlloc'd descriptor.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .ctx("SDDL mẫu của thư mục dữ liệu không hợp lệ")?;
    let _sd = LocalMem(sd.0);
    sd_string(sd, info)
}

/// Chủ sở hữu và DACL của `sddl` ở dạng chuẩn của Windows (xem [`canonical`]).
pub(crate) fn canonical_sddl(sddl: &str) -> Result<String> {
    canonical(sddl, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
}

/// Chủ sở hữu `owner` (bí danh hay chuỗi SID) ở dạng chuẩn của Windows, không có `O:`.
pub(crate) fn canonical_owner(owner: &str) -> Result<String> {
    let s = canonical(&format!("O:{owner}"), OWNER_SECURITY_INFORMATION)?;
    s.strip_prefix("O:")
        .map(str::to_owned)
        .ok_or_else(|| WinError::Invalid(format!("chủ sở hữu không hợp lệ: {owner}")))
}

/// SD có sẵn khớp mẫu: chủ sở hữu thuộc `policy.owners`; DACL có mặt (không `NO_ACCESS_CONTROL`), có cờ bảo vệ `P`
/// (cờ khác chỉ được `AI`/`AR`); tập ACE **đúng bằng** tập ACE của `policy.sddl` (không thừa, không thiếu, không deny,
/// không `ID` kế thừa, không `IO`/`NP`, không `CO`/`OW`). Không xét SACL, nhãn toàn vẹn.
pub(crate) fn sd_matches(sddl: &str, policy: &Policy) -> bool {
    let Some((owner, dacl)) = split_owner_dacl(sddl) else {
        return false;
    };
    if !policy.owners.iter().any(|o| o.eq_ignore_ascii_case(owner)) {
        return false;
    }
    let Some((flags, aces)) = split_dacl(dacl) else {
        return false;
    };
    if !flags_ok(flags) {
        return false;
    }
    let Some((_, want_dacl)) = split_owner_dacl(&policy.sddl) else {
        return false;
    };
    let Some((_, want)) = split_dacl(want_dacl) else {
        return false;
    };
    let mut got: Vec<String> = aces.iter().map(|a| a.to_ascii_uppercase()).collect();
    let mut want: Vec<String> = want.iter().map(|a| a.to_ascii_uppercase()).collect();
    got.sort();
    want.sort();
    !got.is_empty() && got == want
}

/// `O:<owner>D:<dacl>` (có thể có `G:` giữa, bỏ qua) → (owner, phần sau `D:`).
fn split_owner_dacl(sddl: &str) -> Option<(&str, &str)> {
    let rest = sddl.strip_prefix("O:")?;
    let d = rest.find("D:")?;
    let owner = &rest[..d];
    let owner = owner.split("G:").next()?;
    Some((owner, &rest[d + 2..]))
}

/// Phần DACL → (cờ trước ACE đầu, danh sách ACE không ngoặc). SDDL chỉ đọc chủ sở hữu + DACL nên không có `S:`.
fn split_dacl(dacl: &str) -> Option<(&str, Vec<&str>)> {
    let start = dacl.find('(').unwrap_or(dacl.len());
    let (flags, mut rest) = dacl.split_at(start);
    let mut aces = Vec::new();
    while let Some(r) = rest.strip_prefix('(') {
        let end = r.find(')')?;
        aces.push(&r[..end]);
        rest = &r[end + 1..];
    }
    rest.is_empty().then_some((flags, aces))
}

/// Cờ DACL: phải có `P`; ngoài ra chỉ `AI`, `AR`. `NO_ACCESS_CONTROL` (DACL NULL) → sai.
fn flags_ok(flags: &str) -> bool {
    let mut rest = flags;
    let mut protected = false;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix("AI").or_else(|| rest.strip_prefix("AR")) {
            rest = r;
        } else if let Some(r) = rest.strip_prefix('P') {
            protected = true;
            rest = r;
        } else {
            return false;
        }
    }
    protected
}

/// Serial volume + file ID 128 bit.
fn file_id(f: &File) -> Result<(u64, [u8; 16])> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: open handle; the buffer is a FILE_ID_INFO of exactly the size passed.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(f.as_raw_handle()),
            FileIdInfo,
            &mut info as *mut FILE_ID_INFO as *mut c_void,
            size_of::<FILE_ID_INFO>() as u32,
        )
    }
    .ctx("đọc định danh thư mục")?;
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

#[cfg(test)]
#[path = "data_root_tests.rs"]
mod tests;
