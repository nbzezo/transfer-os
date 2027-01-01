//! Bản chép hive của user không đăng nhập (ADR 0018 mục 4: ngoại lệ tạm trên máy nguồn).
//!
//! `NTUSER.DAT` (hay `UsrClass.dat`) của user không đăng nhập được chép (kèm `.LOG1`/`.LOG2`) vào `%TEMP%` rồi nạp
//! bằng [`HiveCopy::load`] (`profile::UserHive::load_copy`, `regkey::SourceHive::user`,
//! `settings::classes::user_class_sources_from_snapshot`):
//!
//! - `RegLoadAppKeyW` trước: hive riêng của tiến trình, nhân tự gỡ. Hàm này từ chối (1009) hive có khóa không cấp quyền cho
//!   người gọi; `NTUSER.DAT` của tài khoản đã đăng nhập tương tác có một khóa như vậy
//!   (`…\SystemCertificates\Root\ProtectedRoots`, quản trị viên không có quyền; đo trên T14s, R-P5-17);
//! - bị từ chối vậy thì `RegLoadKeyW` bản chép vào `HKEY_USERS\TransferOS-copy-…` (cần admin). SeRestore chỉ bật trên
//!   token của luồng trong lúc nạp và gỡ. Gỡ khi drop; tiến trình chết giữa chừng thì lần chạy sau gỡ
//!   (`unload_stale_copies`), khởi động lại máy cũng hết.
//!
//! File chứa bí mật của user khác, nên:
//!
//! - **Tên** `tos-hive-<pid>-<32 hex ngẫu nhiên>`: giữ PID để phần dọn nhận ra bản chép của tiến
//!   trình đã chết; phần ngẫu nhiên làm tên không đoán trước được.
//! - **Tạo mới** theo handle thư mục `%TEMP%` (`FILE_CREATE`: tên đã có, kể cả liên kết, → lỗi;
//!   không mở cái có sẵn, không đi theo reparse point), với **DACL gắn ngay lúc tạo**:
//!   Administrators + SYSTEM toàn quyền, được bảo vệ (không kế thừa từ `%TEMP%`), ACE kế thừa
//!   xuống con (OI|CI). File chép vào cũng được tạo theo handle với DACL riêng như vậy; file nào bộ
//!   nạp hive tự tạo thêm trong thư mục nhận DACL kế thừa đó, không nhận DACL mặc định của token.
//! - **Giữ handle mọi cấp** từ gốc ổ tới thư mục chép (đường dẫn thật của `%TEMP%`, mở từng cấp
//!   theo handle cấp cha, từ chối liên kết) suốt đời bản chép, không chia sẻ xóa: không ai đổi tên
//!   hay thay một cấp nào bằng liên kết được trong lúc dùng, nên đường dẫn đưa cho `RegLoadAppKeyW`
//!   chỉ tới đúng thư mục đã tạo (Codex vòng 1). Một cấp đang bị tiến trình khác mở với quyền xóa
//!   thì không giữ được → lỗi, không chép. Drop: xóa từng file rồi thư mục theo handle.
//! - **Dọn bản sót** (một lần mỗi tiến trình, trước lần chép đầu): thư mục `tos-hive-<pid>-*` mà
//!   tiến trình `pid` không còn chạy, **hoặc** tiến trình mang PID đó khởi động sau lúc tạo thư mục
//!   (PID bị dùng lại, kể cả PID của chính tiến trình này); chủ sở hữu phải là Administrators hoặc tài khoản đang chạy; mở và xóa theo
//!   handle, bỏ qua liên kết. Không xác định được (không mở được tiến trình, không đọc được chủ sở
//!   hữu) → giữ nguyên.
//! - **Không log** đường dẫn bản chép hay nội dung hive; thông báo lỗi không mang tên thư mục tạm.
//!
//! "Administrators" là `BA` khi tiến trình đã nâng quyền (agent, CLI vai nguồn). Chưa nâng quyền
//! (test, chạy tay) thì không đọc được hive của user khác; khi đó vai đó là SID của chính tài khoản
//! đang chạy, nếu không tiến trình không ghi được vào chính thư mục nó tạo.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::sync::Once;

use windows::Win32::Foundation::{
    ERROR_BADDB, ERROR_INVALID_PARAMETER, HANDLE, STILL_ACTIVE, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DIRECTORY,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, READ_CONTROL, SYNCHRONIZE,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use winreg::RegKey;
use winreg::enums::{HKEY_USERS, KEY_READ};

use crate::nofollow::{
    New, Open, Remove, create_child_secure, delete_opened, list_children, open_child, remove_child,
};
use crate::settings::hive::{load_key, unload};
use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, Result, WinError};

/// Tiền tố tên thư mục chép hive.
pub(crate) const PREFIX: &str = "tos-hive-";
/// Số byte ngẫu nhiên trong tên (32 chữ hex).
const RANDOM_BYTES: usize = 16;
/// Tên file hive trong thư mục chép.
const HIVE_FILE: &str = "NTUSER.DAT";
/// Tiền tố tên bản chép nạp dưới `HKEY_USERS`. Không phải SID nên `settings::hive::stale_sid` không nhận.
const MOUNT_PREFIX: &str = "TransferOS-copy-";
/// SID nhóm Administrators.
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// Chia sẻ của handle thư mục chép: không chia sẻ xóa, để không ai đổi tên hay xóa thư mục.
const KEEP_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;
/// Quyền trên handle thư mục: liệt kê, đi qua, tạo file, xóa (Drop), đọc chủ sở hữu.
const DIR_ACCESS: u32 =
    FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_ADD_FILE.0 | DELETE.0 | READ_CONTROL.0;

/// Một bản chép hive trong thư mục tạm riêng. Drop: xóa file và thư mục theo handle. Phải drop
/// **sau** khi đóng khóa registry đã nạp từ nó (hive còn nạp thì file không xóa được; lần chạy sau
/// dọn).
#[derive(Debug)]
pub(crate) struct HiveCopy {
    // Thứ tự trường = thứ tự drop (sau `Drop::drop`): đóng thư mục chép (hoàn tất xóa) rồi mới
    // thả các cấp cha.
    dir: File,
    path: PathBuf,
    /// Handle gốc ổ → `%TEMP%`, không chia sẻ xóa (trừ gốc ổ).
    _ancestors: Vec<File>,
}

impl HiveCopy {
    /// Chép `ntuser` (và `.LOG1`/`.LOG2` nếu có) vào thư mục mới trong `%TEMP%`. Đọc nguồn bằng
    /// `FILE_FLAG_BACKUP_SEMANTICS` (qua ACL khi có `SeBackupPrivilege`), chia sẻ đọc + ghi (log có
    /// thể đang mở). Lỗi → không để lại gì.
    pub(crate) fn of(ntuser: &Path) -> Result<Self> {
        static CLEANUP: Once = Once::new();
        // Gỡ hive sót trước: còn nạp thì file trong thư mục sót không xóa được.
        CLEANUP.call_once(|| {
            unload_stale_copies();
            remove_stale_copies();
        });
        Self::of_in(ntuser, &std::env::temp_dir(), &admin_sid()?)
    }

    /// Như [`HiveCopy::of`] trong thư mục `parent`, với `admin` (SDDL: `BA` hay một SID) đóng vai
    /// Administrators.
    fn of_in(ntuser: &Path, parent: &Path, admin: &str) -> Result<Self> {
        let copy = Self::create_in(parent, std::process::id(), admin)?;
        copy.copy_file(ntuser, HIVE_FILE, admin)?;
        for ext in [".LOG1", ".LOG2"] {
            let mut log = ntuser.as_os_str().to_owned();
            log.push(ext);
            match copy.copy_file(Path::new(&log), &format!("{HIVE_FILE}{ext}"), admin) {
                Err(WinError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
                other => other?,
            }
        }
        Ok(copy)
    }

    /// Đường dẫn file hive đã chép. Không log.
    fn hive_path(&self) -> PathBuf {
        self.path.join(HIVE_FILE)
    }

    /// Nạp bản chép, trả khóa gốc chỉ đọc và phần giữ bản chép. Mọi handle khóa phải đóng **trước** khi [`LoadedCopy`]
    /// drop (xem đầu module).
    pub(crate) fn load(self) -> io::Result<(LoadedCopy, RegKey)> {
        match RegKey::load_app_key_with_flags(self.hive_path(), KEY_READ, 0) {
            Ok(key) => Ok((
                LoadedCopy {
                    mount: None,
                    _copy: self,
                },
                key,
            )),
            Err(e) if e.raw_os_error() == Some(ERROR_BADDB.0 as i32) => self.mount(e),
            Err(e) => Err(e),
        }
    }

    /// Nạp bản chép vào `HKEY_USERS` bằng `RegLoadKeyW`. Không bật được quyền (không phải admin) → lỗi `refused` của
    /// `RegLoadAppKeyW`.
    fn mount(self, refused: io::Error) -> io::Result<(LoadedCopy, RegKey)> {
        let name = mount_name().map_err(io::Error::other)?;
        match with_hive_privileges(|| Ok(load_key(&name, &self.hive_path()))) {
            Ok(loaded) => loaded?,
            Err(e) => {
                tracing::warn!(error = %e, "hive copy needs admin to load");
                return Err(refused);
            }
        }
        // Từ đây lỗi nào cũng gỡ (drop).
        let loaded = LoadedCopy {
            mount: Some(name.clone()),
            _copy: self,
        };
        let key = RegKey::predef(HKEY_USERS).open_subkey_with_flags(&name, KEY_READ)?;
        Ok((loaded, key))
    }

    fn create_in(parent: &Path, pid: u32, admin: &str) -> Result<Self> {
        let (ancestors, parent) = hold_path(parent)?;
        let parent_dir = ancestors
            .last()
            .ok_or_else(|| WinError::Invalid("thư mục tạm".into()))?;
        let name = format!("{PREFIX}{pid}-{}", crate::pipe::random_hex(RANDOM_BYTES)?);
        let dir = create_child_secure(
            parent_dir,
            OsStr::new(&name),
            New::Dir,
            DIR_ACCESS,
            KEEP_SHARE,
            &dir_sddl(admin),
        )
        .map_err(|e| hide(e, "tạo thư mục chép hive"))?;
        Ok(Self {
            dir,
            path: parent.join(name),
            _ancestors: ancestors,
        })
    }

    /// Chép `src` thành file mới `name` trong thư mục, tạo theo handle với DACL riêng.
    fn copy_file(&self, src: &Path, name: &str, admin: &str) -> Result<()> {
        let mut from = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(src)
            .ctx(format!("mở {}", src.display()))?;
        let mut to = create_child_secure(
            &self.dir,
            OsStr::new(name),
            New::File,
            FILE_GENERIC_WRITE.0,
            0,
            &file_sddl(admin),
        )
        .map_err(|e| hide(e, "tạo file chép hive"))?;
        io::copy(&mut from, &mut to).ctx(format!("chép {}", src.display()))?;
        Ok(())
    }
}

impl Drop for HiveCopy {
    fn drop(&mut self) {
        remove_dir_by_handle(&self.dir);
    }
}

/// Bản chép đang nạp ([`HiveCopy::load`]). Drop: gỡ khỏi `HKEY_USERS` (nếu đã nạp ở đó) rồi xóa bản chép.
#[derive(Debug)]
pub(crate) struct LoadedCopy {
    /// Tên dưới `HKEY_USERS`; `None` khi là hive riêng của tiến trình.
    mount: Option<String>,
    _copy: HiveCopy,
}

impl LoadedCopy {
    /// Thư mục chép (test kiểm đã xóa sau Drop).
    #[cfg(test)]
    pub(crate) fn dir_path(&self) -> &Path {
        &self._copy.path
    }

    /// Tên dưới `HKEY_USERS` (test kiểm đã gỡ sau Drop).
    #[cfg(test)]
    pub(crate) fn mount_name(&self) -> Option<&str> {
        self.mount.as_deref()
    }
}

impl Drop for LoadedCopy {
    fn drop(&mut self) {
        if let Some(name) = self.mount.take()
            && let Err(e) = with_hive_privileges(|| unload(&name))
        {
            // Bản chép trong `%TEMP%` cũng chưa xóa được; lần chạy sau gỡ và xóa.
            tracing::warn!(error = %e, "unload hive copy failed");
        }
    }
}

/// Quyền cho `RegLoadKeyW`/`RegUnLoadKeyW` chỉ trong `f`: máy nguồn không bật SeRestore trên token tiến trình.
fn with_hive_privileges<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    crate::privilege::with_thread_privileges(
        &[crate::privilege::BACKUP, crate::privilege::RESTORE],
        f,
    )
}

/// `TransferOS-copy-<pid>-<lúc tiến trình khởi động, 16 hex>-<32 hex ngẫu nhiên>`.
fn mount_name() -> Result<String> {
    // SAFETY: returns a pseudo-handle that needs no closing.
    let started = crate::pipe::creation_time(unsafe { GetCurrentProcess() })?;
    Ok(format!(
        "{MOUNT_PREFIX}{}-{started:016x}-{}",
        std::process::id(),
        crate::pipe::random_hex(RANDOM_BYTES)?
    ))
}

/// Ngược của [`mount_name`]: PID và lúc khởi động của tiến trình đã nạp; tên khác mẫu → `None`, không bao giờ gỡ.
fn mount_owner(name: &str) -> Option<(u32, u64)> {
    let hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    let (pid, rest) = name.strip_prefix(MOUNT_PREFIX)?.split_once('-')?;
    let (started, random) = rest.split_once('-')?;
    if !pid.bytes().all(|b| b.is_ascii_digit())
        || !hex(started, 16)
        || !hex(random, RANDOM_BYTES * 2)
    {
        return None;
    }
    Some((pid.parse().ok()?, u64::from_str_radix(started, 16).ok()?))
}

/// Gỡ bản chép còn nạp dưới `HKEY_USERS` của tiến trình đã chết: PID không còn, hoặc nay là tiến trình khác (lúc khởi
/// động không khớp tên). Không xác định được → giữ nguyên. Lỗi bỏ qua (ghi warn).
fn unload_stale_copies() {
    // Lấy hết tên trước: gỡ trong lúc liệt kê làm lệch chỉ số, bỏ sót tên sau.
    let names: Vec<String> = RegKey::predef(HKEY_USERS)
        .enum_keys()
        .filter_map(|k| k.ok())
        .collect();
    for name in names {
        let stale = mount_owner(&name).is_some_and(|(pid, at)| match process(pid) {
            Process::Gone => true,
            Process::Running { started } => started != at,
            Process::Unknown => false,
        });
        if stale && let Err(e) = with_hive_privileges(|| unload(&name)) {
            tracing::warn!(error = %e, "unload stale hive copy failed");
        }
    }
}

/// `BA` khi đã nâng quyền; không thì SID tài khoản đang chạy (xem đầu module).
fn admin_sid() -> Result<String> {
    if crate::privilege::is_elevated()? {
        Ok("BA".into())
    } else {
        crate::profile::current_user_sid()
    }
}

/// DACL thư mục chép: bảo vệ, Administrators + SYSTEM, kế thừa xuống file và thư mục con.
fn dir_sddl(admin: &str) -> String {
    format!("D:P(A;OICI;FA;;;{admin})(A;OICI;FA;;;SY)")
}

/// DACL file chép: bảo vệ, Administrators + SYSTEM.
fn file_sddl(admin: &str) -> String {
    format!("D:P(A;;FA;;;{admin})(A;;FA;;;SY)")
}

/// Lỗi không mang tên thư mục tạm (tên có phần ngẫu nhiên, không đưa ra thông báo hay log).
fn hide(e: WinError, what: &str) -> WinError {
    match e {
        WinError::Io { source, .. } => WinError::Io {
            what: what.into(),
            source,
        },
        WinError::Invalid(_) => WinError::Invalid(format!("{what}: không hợp lệ")),
        e => e,
    }
}

/// Mở từng cấp từ gốc ổ tới đường dẫn thật của thư mục `dir` theo handle cấp cha, từ chối liên
/// kết, không chia sẻ xóa (trừ gốc ổ); cấp cuối thêm quyền tạo thư mục con. Trả các handle (gốc ổ
/// trước) và đường dẫn đã kiểm (`\\?\` + đường dẫn thật).
fn hold_path(dir: &Path) -> Result<(Vec<File>, PathBuf)> {
    let real = std::fs::canonicalize(dir).ctx("mở thư mục tạm")?;
    let (volume, rel) = crate::nofollow::split_volume(&real)?;
    let names: Vec<&OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(WinError::Invalid(
                "thư mục tạm: đường dẫn không hợp lệ".into(),
            )),
        })
        .collect::<Result<_>>()?;
    let last_access = |last: bool| {
        if last {
            FILE_TRAVERSE.0 | FILE_ADD_SUBDIRECTORY.0
        } else {
            FILE_TRAVERSE.0
        }
    };
    let mut held = vec![open_dir(&volume, last_access(names.is_empty()))?];
    for (i, name) in names.iter().enumerate() {
        let parent = held
            .last()
            .ok_or_else(|| WinError::Invalid("thư mục tạm".into()))?;
        let f = open_child(
            parent,
            name,
            Open::Dir,
            last_access(i + 1 == names.len()),
            KEEP_SHARE,
        )
        .map_err(|e| hide(e, "giữ thư mục tạm"))?;
        held.push(f);
    }
    Ok((held, volume.join(rel)))
}

/// Mở thư mục tin cậy (`%TEMP%`, gốc ổ) theo đường dẫn, để tạo/liệt kê theo handle.
fn open_dir(path: &Path, access: u32) -> Result<File> {
    OpenOptions::new()
        .access_mode(access | SYNCHRONIZE.0 | FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(crate::verbatim(path)?)
        .ctx("mở thư mục tạm")
}

/// Xóa mọi file (liên kết: xóa chính liên kết) trong thư mục `dir` rồi chính nó, theo handle.
/// Thư mục con thật (không phải do bản chép tạo) thì để nguyên, thư mục không xóa được. Lỗi bỏ qua.
fn remove_dir_by_handle(dir: &File) {
    if let Ok(children) = list_children(dir) {
        for c in children {
            let real_dir =
                c.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 && c.attributes & REPARSE == 0;
            if !real_dir {
                let _ = remove_child(dir, &c.name, Remove::File);
            }
        }
    }
    let _ = delete_opened(dir);
}

/// Dọn bản chép sót trong `%TEMP%` (xem đầu module).
pub(crate) fn remove_stale_copies() {
    remove_stale_in(&std::env::temp_dir());
}

fn remove_stale_in(parent: &Path) {
    let Ok(parent_dir) = open_dir(parent, FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0) else {
        return;
    };
    let Ok(children) = list_children(&parent_dir) else {
        return;
    };
    let owners: Vec<String> = [
        Some(ADMINISTRATORS.to_string()),
        crate::profile::current_user_sid().ok(),
    ]
    .into_iter()
    .flatten()
    .collect();
    for c in children {
        let Some(pid) = c.name.to_str().and_then(pid_of) else {
            continue;
        };
        // PID của chính tiến trình này cũng xét: bản sót của lần chạy cũ mang cùng PID có thời điểm
        // tạo trước lúc tiến trình này khởi động; bản chép đang dùng thì tạo sau.
        if c.attributes & REPARSE != 0 {
            continue;
        }
        // `open_child` từ chối liên kết, kể cả khi mục vừa bị thay sau lúc liệt kê. Không chia sẻ
        // xóa: thư mục không bị đổi tên hay dời đi giữa lúc kiểm và lúc xóa; đang bị giữ thì bỏ qua.
        let Ok(dir) = open_child(&parent_dir, &c.name, Open::Dir, DIR_ACCESS, KEEP_SHARE) else {
            continue;
        };
        let Ok(created) = dir.metadata().map(|m| m.creation_time()) else {
            continue;
        };
        if owner_of(&dir).is_some_and(|o| owners.contains(&o)) && is_stale(pid, created) {
            remove_dir_by_handle(&dir);
        }
    }
}

/// PID trong tên `tos-hive-<pid>-<phần còn lại không rỗng>`.
fn pid_of(name: &str) -> Option<u32> {
    let (pid, rest) = name.strip_prefix(PREFIX)?.split_once('-')?;
    if rest.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

/// SID chủ sở hữu (dạng chuỗi) của mục mở với `READ_CONTROL`.
pub(crate) fn owner_of(f: &File) -> Option<String> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: handle is open with READ_CONTROL; `owner` points into `sd`, a LocalAlloc'd
    // descriptor freed by `_sd` after the SID is converted.
    let status = unsafe {
        GetSecurityInfo(
            HANDLE(f.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    let _sd = LocalMem(sd.0);
    status.ok().ok()?;
    // SAFETY: `owner` is a valid SID inside `sd`, alive until `_sd` drops.
    unsafe { crate::profile::sid_string(owner) }.ok()
}

/// Trạng thái tiến trình mang một PID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Process {
    /// Không còn tiến trình nào mang PID này (hoặc đã thoát).
    Gone,
    /// Đang chạy, khởi động lúc `started` (FILETIME).
    Running { started: u64 },
    /// Có tiến trình nhưng không đọc được (thiếu quyền): coi như đang dùng.
    Unknown,
}

fn process(pid: u32) -> Process {
    let open = |access| {
        // SAFETY: only opens a query handle; on success it is owned and closed below.
        unsafe { OpenProcess(access, false, pid) }
            // SAFETY: OpenProcess succeeded, so the handle is open and now owned here.
            .map(|h| unsafe { OwnedHandle::from_raw_handle(h.0) })
    };
    let gone = |e: &windows::core::Error| e.code() == ERROR_INVALID_PARAMETER.to_hresult();
    // Có `SYNCHRONIZE` thì biết chắc đã thoát qua trạng thái signal (mã thoát 259 = STILL_ACTIVE
    // không làm nhầm); không mở được với quyền đó thì dùng mã thoát.
    let (owned, can_wait) = match open(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE) {
        Ok(h) => (h, true),
        Err(e) if gone(&e) => return Process::Gone,
        Err(_) => match open(PROCESS_QUERY_LIMITED_INFORMATION) {
            Ok(h) => (h, false),
            Err(e) if gone(&e) => return Process::Gone,
            Err(_) => return Process::Unknown,
        },
    };
    let raw = HANDLE(owned.as_raw_handle());
    let exited = if can_wait {
        // SAFETY: `raw` is open with SYNCHRONIZE; a zero timeout only polls.
        unsafe { WaitForSingleObject(raw, 0) == WAIT_OBJECT_0 }
    } else {
        let mut code = 0u32;
        // SAFETY: `raw` is open with QUERY_LIMITED_INFORMATION; `code` is a valid out-pointer.
        unsafe { GetExitCodeProcess(raw, &mut code) }.is_ok() && code != STILL_ACTIVE.0 as u32
    };
    if exited {
        return Process::Gone;
    }
    match crate::pipe::creation_time(raw) {
        Ok(started) => Process::Running { started },
        Err(_) => Process::Unknown,
    }
}

/// Thư mục tạo lúc `dir_created` (FILETIME) mang PID `pid` là bản sót?
fn is_stale(pid: u32, dir_created: u64) -> bool {
    match process(pid) {
        Process::Gone => true,
        // PID bị dùng lại: tiến trình hiện tại khởi động sau khi thư mục đã có.
        Process::Running { started } => started > dir_created,
        Process::Unknown => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::walk::tests::junction;
    use std::fs;
    use std::process::{Child, Command, Stdio};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::DACL_SECURITY_INFORMATION;
    use windows::core::PWSTR;

    /// SDDL chỉ phần DACL của `path` (bí danh như `BA`, `SY` giữ nguyên).
    fn dacl(path: &Path) -> String {
        let f = OpenOptions::new()
            .access_mode(READ_CONTROL.0)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
            .unwrap();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: handle open with READ_CONTROL; `sd` receives a LocalAlloc'd descriptor.
        unsafe {
            GetSecurityInfo(
                HANDLE(f.as_raw_handle()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut sd),
            )
        }
        .ok()
        .unwrap();
        let _sd = LocalMem(sd.0);
        let mut s = PWSTR::null();
        // SAFETY: `sd` valid until `_sd` drops; `s` receives a LocalAlloc'd string.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut s,
                None,
            )
        }
        .unwrap();
        let _s = LocalMem(s.0.cast());
        // SAFETY: NUL-terminated string from the call above.
        unsafe { s.to_string() }.unwrap()
    }

    /// (cờ DACL, danh sách ACE) của SDDL `D:<cờ>(ace)(ace)...`.
    fn split(sddl: &str) -> (String, Vec<String>) {
        let body = sddl.strip_prefix("D:").unwrap();
        let open = body.find('(').unwrap_or(body.len());
        let aces = body[open..]
            .split(')')
            .filter(|a| !a.is_empty())
            .map(|a| format!("{a})"))
            .collect();
        (body[..open].to_string(), aces)
    }

    /// Vai "Administrators" mà `HiveCopy::of` dùng, dạng SDDL đọc lại được.
    fn admin() -> String {
        admin_sid().unwrap()
    }

    fn source(files: &[&str]) -> TempDir {
        let d = TempDir::new("tos-test-hive-src").unwrap();
        for f in files {
            fs::write(d.0.join(f), format!("du lieu {f}")).unwrap();
        }
        d
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn copy_has_random_name_protected_dacls_and_is_removed_on_drop() {
        let src = source(&["NTUSER.DAT", "NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2"]);
        let parent = TempDir::new("tos-test-hive-parent").unwrap();
        let admin = admin();
        // CI (GitHub Actions Windows) chạy quyền admin: nhánh thật `BA` được kiểm ở đây.
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            assert_eq!(admin, "BA", "CI phải chạy elevated để kiểm DACL thật");
        }
        let a = HiveCopy::of_in(&src.0.join("NTUSER.DAT"), &parent.0, &admin).unwrap();
        let b = HiveCopy::of_in(&src.0.join("NTUSER.DAT"), &parent.0, &admin).unwrap();

        // Tên: tos-hive-<pid>-<32 hex>, hai lần khác nhau.
        let name = a.path.file_name().unwrap().to_str().unwrap().to_string();
        let rest = name
            .strip_prefix(&format!("{PREFIX}{}-", std::process::id()))
            .unwrap();
        assert_eq!(rest.len(), 32, "{name}");
        assert!(
            rest.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(a.path, b.path);
        assert_eq!(pid_of(&name), Some(std::process::id()));

        // Thư mục: bảo vệ, đúng hai ACE kế thừa xuống con.
        let (flags, aces) = split(&dacl(&a.path));
        assert!(flags.contains('P'), "{flags}");
        assert_eq!(
            aces,
            [
                format!("(A;OICI;FA;;;{admin})"),
                "(A;OICI;FA;;;SY)".to_string()
            ]
        );
        // Ba file chép: bảo vệ, đúng Administrators + SYSTEM; nội dung đúng.
        assert_eq!(
            entries(&a.path),
            ["NTUSER.DAT", "NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2"]
        );
        for f in ["NTUSER.DAT", "NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2"] {
            let p = a.path.join(f);
            let (flags, aces) = split(&dacl(&p));
            assert!(flags.contains('P'), "{f}: {flags}");
            assert_eq!(
                aces,
                [format!("(A;;FA;;;{admin})"), "(A;;FA;;;SY)".to_string()],
                "{f}"
            );
            assert_eq!(fs::read_to_string(&p).unwrap(), format!("du lieu {f}"));
        }
        assert_eq!(a.hive_path(), a.path.join("NTUSER.DAT"));
        // File bộ nạp hive tự tạo thêm (tạo thường, không gắn DACL) nhận DACL kế thừa của thư mục,
        // không nhận gì từ %TEMP% hay DACL mặc định của token.
        let extra = a.path.join("NTUSER.DAT.blf");
        File::create_new(&extra).unwrap();
        let (_, aces) = split(&dacl(&extra));
        assert_eq!(
            aces,
            [format!("(A;ID;FA;;;{admin})"), "(A;ID;FA;;;SY)".to_string()]
        );

        let (pa, pb) = (a.path.clone(), b.path.clone());
        drop(a);
        assert!(!pa.exists(), "Drop chưa xóa bản chép");
        assert!(pb.exists());
        drop(b);
        assert!(!pb.exists());
        assert!(entries(&parent.0).is_empty());
    }

    #[test]
    fn missing_logs_are_skipped_missing_hive_leaves_nothing() {
        let parent = TempDir::new("tos-test-hive-parent").unwrap();
        let admin = admin();
        let src = source(&["NTUSER.DAT"]);
        let c = HiveCopy::of_in(&src.0.join("NTUSER.DAT"), &parent.0, &admin).unwrap();
        assert_eq!(entries(&c.path), ["NTUSER.DAT"]);
        drop(c);

        let err = HiveCopy::of_in(&parent.0.join("khong-co.DAT"), &parent.0, &admin).unwrap_err();
        assert!(
            matches!(&err, WinError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
        );
        assert!(entries(&parent.0).is_empty(), "lỗi vẫn để lại thư mục");
    }

    #[test]
    fn errors_do_not_name_the_temp_dir() {
        let parent = TempDir::new("tos-test-hive-parent").unwrap();
        let admin = admin();
        let c = HiveCopy::create_in(&parent.0, std::process::id(), &admin).unwrap();
        let src = source(&["NTUSER.DAT"]);
        c.copy_file(&src.0.join("NTUSER.DAT"), HIVE_FILE, &admin)
            .unwrap();
        let err = c
            .copy_file(&src.0.join("NTUSER.DAT"), HIVE_FILE, &admin)
            .unwrap_err()
            .to_string();
        assert!(!err.contains(PREFIX), "{err}");
        assert!(err.contains("tạo file chép hive"), "{err}");
    }

    #[test]
    fn pid_is_read_from_old_and_new_names() {
        assert_eq!(pid_of("tos-hive-1234-0"), Some(1234));
        assert_eq!(
            pid_of("tos-hive-1234-0123456789abcdef0123456789abcdef"),
            Some(1234)
        );
        for bad in [
            "tos-hive-1234",
            "tos-hive-1234-",
            "tos-hive-abc-1",
            "tos-hive--1",
            "tos-hive-+12-1",
            "tos-hivex-1-a",
            "tos-wv-1-a",
        ] {
            assert_eq!(pid_of(bad), None, "{bad}");
        }
    }

    /// PID chắc chắn không có tiến trình (PID rất lớn; PID vừa thoát có thể bị cấp lại ngay).
    fn dead_pid() -> u32 {
        (1..)
            .map(|i| u32::MAX - 3 - 4 * i)
            .find(|&p| process(p) == Process::Gone)
            .unwrap()
    }

    fn sleeper() -> Child {
        Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn stale_dir(parent: &Path, name: &str) -> PathBuf {
        let d = parent.join(name);
        fs::create_dir(&d).unwrap();
        fs::write(d.join("NTUSER.DAT"), "x").unwrap();
        d
    }

    #[test]
    fn stale_copies_of_dead_or_reused_pids_are_removed_live_ones_kept() {
        let parent = TempDir::new("tos-test-hive-stale").unwrap();
        let dead = dead_pid();
        let gone = stale_dir(&parent.0, &format!("tos-hive-{dead}-0"));
        let gone_new = stale_dir(
            &parent.0,
            &format!("tos-hive-{dead}-0123456789abcdef0123456789abcdef"),
        );
        let mine = stale_dir(&parent.0, &format!("tos-hive-{}-1", std::process::id()));
        // Bản sót của lần chạy cũ mang đúng PID của tiến trình này (tạo trước lúc nó khởi động).
        let mine_old = stale_dir(&parent.0, &format!("tos-hive-{}-0", std::process::id()));
        set_created(&mine_old, 116_444_736_000_000_000 + 86_400 * 10_000_000);

        // PID dùng lại: thư mục có trước khi tiến trình mang PID đó khởi động.
        let early = stale_dir(&parent.0, "tos-hive-chua-co-pid");
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut reused = sleeper();
        let reused_dir = parent.0.join(format!("tos-hive-{}-2", reused.id()));
        fs::rename(&early, &reused_dir).unwrap();

        // Tiến trình đang sống, tạo thư mục sau khi nó khởi động: giữ.
        let mut live = sleeper();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let live_dir = stale_dir(&parent.0, &format!("tos-hive-{}-3", live.id()));

        // Junction mang tên bản chép của PID đã chết: không đi theo, không xóa gì bên trong đích.
        let target = TempDir::new("tos-test-hive-target").unwrap();
        fs::write(target.0.join("giu.txt"), "x").unwrap();
        junction(&parent.0.join(format!("tos-hive-{dead}-9")), &target.0);

        // Tên không đúng dạng: giữ.
        let other = stale_dir(&parent.0, "tos-hivex-1-a");

        remove_stale_in(&parent.0);
        let _ = reused.kill();
        let _ = live.kill();
        let _ = reused.wait();
        let _ = live.wait();

        assert!(!gone.exists(), "chưa dọn bản sót tên cũ");
        assert!(!gone_new.exists(), "chưa dọn bản sót tên mới");
        assert!(!reused_dir.exists(), "chưa dọn bản sót của PID bị dùng lại");
        assert!(mine.exists(), "xóa nhầm thư mục của chính tiến trình");
        assert!(
            !mine_old.exists(),
            "chưa dọn bản sót mang PID của tiến trình này"
        );
        assert!(
            live_dir.exists(),
            "xóa nhầm thư mục của tiến trình đang sống"
        );
        assert!(other.exists());
        assert!(target.0.join("giu.txt").exists(), "đi theo junction");
    }

    /// Đặt thời điểm tạo (FILETIME) của thư mục.
    fn set_created(dir: &Path, filetime: u64) {
        use std::os::windows::fs::FileTimesExt;
        let f = OpenOptions::new()
            .access_mode(windows::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(dir)
            .unwrap();
        let unix = std::time::UNIX_EPOCH
            + std::time::Duration::from_nanos((filetime - 116_444_736_000_000_000) * 100);
        f.set_times(fs::FileTimes::new().set_created(unix)).unwrap();
        drop(f);
        assert_eq!(fs::metadata(dir).unwrap().creation_time(), filetime);
    }

    /// Mọi cấp tới thư mục chép bị giữ: không đổi tên được thư mục cha trong lúc dùng.
    #[test]
    fn ancestors_cannot_be_renamed_while_the_copy_lives() {
        let outer = TempDir::new("tos-test-hive-hold").unwrap();
        let parent = outer.0.join("tam");
        fs::create_dir(&parent).unwrap();
        let src = source(&["NTUSER.DAT"]);
        let c = HiveCopy::of_in(&src.0.join("NTUSER.DAT"), &parent, &admin()).unwrap();
        assert!(c.path.starts_with(fs::canonicalize(&parent).unwrap()));
        let moved = outer.0.join("tam2");
        assert!(fs::rename(&parent, &moved).is_err(), "đổi tên được cấp cha");
        assert!(fs::rename(&outer.0, outer.0.with_extension("x")).is_err());
        drop(c);
        fs::rename(&parent, &moved).unwrap();
    }

    /// Thư mục cha là junction: đường dẫn thật được dùng, không đi qua junction.
    #[test]
    fn junction_parent_is_resolved_once_then_held() {
        let real = TempDir::new("tos-test-hive-real").unwrap();
        let outer = TempDir::new("tos-test-hive-link").unwrap();
        let link = outer.0.join("lien-ket");
        junction(&link, &real.0);
        let src = source(&["NTUSER.DAT"]);
        let c = HiveCopy::of_in(&src.0.join("NTUSER.DAT"), &link, &admin()).unwrap();
        assert!(c.path.starts_with(fs::canonicalize(&real.0).unwrap()));
        assert_eq!(entries(&real.0).len(), 1);
        drop(c);
        assert!(entries(&real.0).is_empty());
    }

    /// Thoát với mã 259 (= STILL_ACTIVE) vẫn là đã thoát.
    #[test]
    fn exit_code_259_is_still_gone() {
        let mut c = Command::new("cmd")
            .args(["/c", "exit 259"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = c.id();
        // Đợi thoát qua handle riêng nhưng chưa đóng `Child` (PID chưa thể bị cấp lại).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while c.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "cmd không thoát");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(process(pid), Process::Gone);
        drop(c);
    }

    #[test]
    fn process_state_of_self_dead_and_child() {
        assert!(matches!(
            process(std::process::id()),
            Process::Running { .. }
        ));
        assert_eq!(process(dead_pid()), Process::Gone);
        let mut c = sleeper();
        let pid = c.id();
        assert!(matches!(process(pid), Process::Running { .. }));
        c.kill().unwrap();
        c.wait().unwrap();
        // Đã thoát: Gone (handle cũ đã đóng; PID có thể bị cấp lại cho tiến trình khác, khi đó
        // tiến trình mới khởi động sau và bản chép cũ vẫn bị coi là bản sót).
        assert_ne!(process(pid), Process::Unknown);
    }

    /// Cần admin (`SeRestorePrivilege` để đặt chủ sở hữu khác): chủ sở hữu không phải
    /// Administrators hay tài khoản đang chạy → không dọn. CI chạy ở bước "tos-win admin tests"
    /// (tiền tố `hive_admin_`); chạy tay: PowerShell "Run as administrator" →
    /// `cargo test -p tos-win -- --ignored hive_admin_`
    #[test]
    #[ignore]
    fn hive_admin_foreign_owner_is_not_removed() {
        crate::privilege::enable_backup_restore().unwrap();
        let parent = TempDir::new("tos-test-hive-owner").unwrap();
        let d = stale_dir(&parent.0, &format!("tos-hive-{}-0", dead_pid()));
        let f = OpenOptions::new()
            .access_mode(
                windows::Win32::Storage::FileSystem::WRITE_OWNER.0
                    | windows::Win32::Storage::FileSystem::WRITE_DAC.0
                    | READ_CONTROL.0,
            )
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&d)
            .unwrap();
        // Chủ sở hữu: Network Service, không phải Administrators hay tài khoản đang chạy.
        crate::staging::set_protected(&f, "O:NSD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)").unwrap();
        remove_stale_in(&parent.0);
        assert!(d.exists(), "dọn thư mục của chủ sở hữu khác");
        // Đối chứng: chủ sở hữu Administrators thì cùng thư mục đó được dọn.
        crate::staging::set_protected(&f, "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)").unwrap();
        drop(f);
        remove_stale_in(&parent.0);
        assert!(
            !d.exists(),
            "đối chứng: chủ sở hữu Administrators phải được dọn"
        );
    }
    /// Tên bản chép nạp dưới `HKEY_USERS`: đọc ngược được PID và lúc khởi động; tên khác mẫu (SID user thật, hive đích
    /// `TransferOS-<SID>`, tên lệch) không bao giờ bị coi là của mình.
    #[test]
    fn mount_names_round_trip_and_reject_others() {
        let name = mount_name().unwrap();
        let (pid, at) = mount_owner(&name).unwrap();
        assert_eq!(pid, std::process::id());
        assert_eq!(process(pid), Process::Running { started: at });
        let rnd = "0123456789abcdef0123456789abcdef";
        assert!(mount_owner(&format!("TransferOS-copy-7-01dbffffffffffff-{rnd}")).is_some());
        for bad in [
            "S-1-5-21-1-2-3-1001".to_string(),
            "S-1-5-21-1-2-3-1001_Classes".into(),
            ".DEFAULT".into(),
            "TransferOS-S-1-5-21-1-2-3-1001".into(),
            "TransferOS-copy-".into(),
            format!("TransferOS-copy-7-{rnd}"),
            format!("TransferOS-copy--01dbffffffffffff-{rnd}"),
            format!("TransferOS-copy-+7-01dbffffffffffff-{rnd}"),
            format!("TransferOS-copy-7-1dbffffffffffff-{rnd}"),
            format!("TransferOS-copy-7-01dbffffffffffff-{rnd}0"),
            format!("TransferOS-copy-4294967296-01dbffffffffffff-{rnd}"),
            format!("transferos-copy-7-01dbffffffffffff-{rnd}"),
        ] {
            assert_eq!(mount_owner(&bad), None, "{bad}");
        }
    }

    fn mounted(name: &str) -> bool {
        RegKey::predef(HKEY_USERS).open_subkey(name).is_ok()
    }

    /// R-P5-17: hive như của tài khoản đã đăng nhập (`RegLoadAppKeyW` từ chối, 1009) đọc được; file gốc không đổi; drop
    /// thì hết dưới `HKEY_USERS` và hết bản chép, kể cả khi khóa con vừa đóng.
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege, SeRestorePrivilege)"]
    fn hive_admin_signed_in_hive_is_read_and_unloaded() {
        let dir = TempDir::new("tos-test-hive-sd").unwrap();
        let file = dir.0.join("NTUSER.DAT");
        crate::regkey::tests::save_signed_in_hive(&file, "S-1-5-21-7-7-7-1002", &[r"Software\App"]);
        let before = fs::read(&file).unwrap();
        // Như máy nguồn: token tiến trình không bật hai quyền này lúc nạp và gỡ.
        crate::privilege::tests::disable_on_process(&[
            crate::privilege::BACKUP,
            crate::privilege::RESTORE,
        ]);
        let (loaded, key) = HiveCopy::of(&file).unwrap().load().unwrap();
        let name = loaded
            .mount_name()
            .expect("nạp dưới HKEY_USERS")
            .to_string();
        let temp = loaded.dir_path().to_path_buf();
        assert!(mounted(&name));
        assert!(
            key.open_subkey_with_flags(r"Software\App", KEY_READ)
                .is_ok()
        );
        drop(key);
        drop(loaded);
        assert!(!mounted(&name), "hive còn nạp");
        assert!(!temp.exists(), "bản chép còn");
        assert_eq!(fs::read(&file).unwrap(), before, "hive gốc bị ghi");
    }

    /// Dọn bản chép còn nạp: tiến trình đã chết, hoặc PID nay là tiến trình khác → gỡ; của tiến trình đang chạy → giữ.
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege, SeRestorePrivilege)"]
    fn hive_admin_stale_mounts_are_unloaded_live_ones_kept() {
        let dir = TempDir::new("tos-test-hive-stale").unwrap();
        let live = mount_name().unwrap();
        let (me, at) = mount_owner(&live).unwrap();
        let rnd = crate::pipe::random_hex(RANDOM_BYTES).unwrap();
        let dead = format!("{MOUNT_PREFIX}{}-{at:016x}-{rnd}", dead_pid());
        let reused = format!("{MOUNT_PREFIX}{me}-{:016x}-{rnd}", at - 1);
        for (i, name) in [&live, &dead, &reused].into_iter().enumerate() {
            let file = dir.0.join(format!("{i}.DAT"));
            crate::regkey::tests::save_signed_in_hive(&file, "S-1-5-21-7-7-7-1002", &["Software"]);
            load_key(name, &file).unwrap();
        }
        unload_stale_copies();
        let left = [&live, &dead, &reused].map(|n| mounted(n));
        for name in [&live, &dead, &reused] {
            let _ = unload(name);
        }
        assert_eq!(left, [true, false, false]);
    }
}
