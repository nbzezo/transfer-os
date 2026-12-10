//! Bản chép hive của user không đăng nhập (ADR 0018 mục 4: ngoại lệ tạm trên máy nguồn).
//!
//! `NTUSER.DAT` của user không đăng nhập được chép (kèm `.LOG1`/`.LOG2`) vào `%TEMP%` rồi nạp bằng
//! `RegLoadAppKeyW` (`profile::UserHive::load_copy`, `regkey::SourceHive::user`). File chứa bí mật
//! của user khác, nên:
//!
//! - **Tên** `tos-hive-<pid>-<32 hex ngẫu nhiên>`: giữ PID để phần dọn nhận ra bản chép của tiến
//!   trình đã chết; phần ngẫu nhiên làm tên không đoán trước được.
//! - **Tạo mới** theo handle thư mục `%TEMP%` (`FILE_CREATE`: tên đã có, kể cả liên kết, → lỗi;
//!   không mở cái có sẵn, không đi theo reparse point), với **DACL gắn ngay lúc tạo**:
//!   Administrators + SYSTEM toàn quyền, được bảo vệ (không kế thừa từ `%TEMP%`), ACE kế thừa
//!   xuống con (OI|CI). File chép vào cũng được tạo theo handle với DACL riêng như vậy; file nào bộ
//!   nạp hive tự tạo thêm trong thư mục nhận DACL kế thừa đó, không nhận DACL mặc định của token.
//! - **Giữ handle thư mục** suốt đời bản chép, không chia sẻ xóa: không ai đổi tên hay thay thư mục
//!   bằng liên kết được trong lúc dùng. Drop: xóa từng file rồi thư mục theo handle.
//! - **Dọn bản sót** (một lần mỗi tiến trình, trước lần chép đầu): thư mục `tos-hive-<pid>-*` mà
//!   tiến trình `pid` không còn chạy, **hoặc** tiến trình mang PID đó khởi động sau lúc tạo thư mục
//!   (PID bị dùng lại); chủ sở hữu phải là Administrators hoặc tài khoản đang chạy; mở và xóa theo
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
use std::path::{Path, PathBuf};
use std::sync::Once;

use windows::Win32::Foundation::{ERROR_INVALID_PARAMETER, HANDLE, STILL_ACTIVE};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DIRECTORY,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, READ_CONTROL, SYNCHRONIZE,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::nofollow::{
    New, Open, Remove, create_child_secure, delete_opened, list_children, open_child, remove_child,
};
use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, Result, WinError};

/// Tiền tố tên thư mục chép hive.
pub(crate) const PREFIX: &str = "tos-hive-";
/// Số byte ngẫu nhiên trong tên (32 chữ hex).
const RANDOM_BYTES: usize = 16;
/// Tên file hive trong thư mục chép.
const HIVE_FILE: &str = "NTUSER.DAT";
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
    dir: File,
    path: PathBuf,
}

impl HiveCopy {
    /// Chép `ntuser` (và `.LOG1`/`.LOG2` nếu có) vào thư mục mới trong `%TEMP%`. Đọc nguồn bằng
    /// `FILE_FLAG_BACKUP_SEMANTICS` (qua ACL khi có `SeBackupPrivilege`), chia sẻ đọc + ghi (log có
    /// thể đang mở). Lỗi → không để lại gì.
    pub(crate) fn of(ntuser: &Path) -> Result<Self> {
        static CLEANUP: Once = Once::new();
        CLEANUP.call_once(remove_stale_copies);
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

    /// Thư mục chép (test kiểm đã xóa sau Drop).
    #[cfg(test)]
    pub(crate) fn dir_path(&self) -> &Path {
        &self.path
    }

    /// Đường dẫn file hive đã chép, để nạp bằng `RegLoadAppKeyW`. Không log.
    pub(crate) fn hive_path(&self) -> PathBuf {
        self.path.join(HIVE_FILE)
    }

    fn create_in(parent: &Path, pid: u32, admin: &str) -> Result<Self> {
        let parent_dir = open_dir(parent, FILE_ADD_SUBDIRECTORY.0 | FILE_TRAVERSE.0)?;
        let name = format!("{PREFIX}{pid}-{}", crate::pipe::random_hex(RANDOM_BYTES)?);
        let dir = create_child_secure(
            &parent_dir,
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

/// Mở thư mục tin cậy (`%TEMP%`) theo đường dẫn, để tạo/liệt kê theo handle.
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
    let me = std::process::id();
    for c in children {
        let Some(pid) = c.name.to_str().and_then(pid_of) else {
            continue;
        };
        if pid == me || c.attributes & REPARSE != 0 {
            continue;
        }
        // `open_child` từ chối liên kết, kể cả khi mục vừa bị thay sau lúc liệt kê.
        let Ok(dir) = open_child(&parent_dir, &c.name, Open::Dir, DIR_ACCESS, SHARE_ALL) else {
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
fn owner_of(f: &File) -> Option<String> {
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
    // SAFETY: only opens a query handle, owned and closed below.
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => h,
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Process::Gone,
        Err(_) => return Process::Unknown,
    };
    // SAFETY: OpenProcess succeeded, so `handle` is an open handle we now own.
    let owned = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    let raw = HANDLE(owned.as_raw_handle());
    let mut code = 0u32;
    // SAFETY: `raw` is open with QUERY_LIMITED_INFORMATION; `code` is a valid out-pointer.
    if unsafe { GetExitCodeProcess(raw, &mut code) }.is_ok() && code != STILL_ACTIVE.0 as u32 {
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
            live_dir.exists(),
            "xóa nhầm thư mục của tiến trình đang sống"
        );
        assert!(other.exists());
        assert!(target.0.join("giu.txt").exists(), "đi theo junction");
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

    /// Cần admin: chủ sở hữu không phải Administrators hay tài khoản đang chạy → không dọn.
    /// Chạy: PowerShell "Run as administrator" →
    /// `cargo test -p tos-win -- --ignored hive_copy::tests::foreign_owner_is_not_removed`
    #[test]
    #[ignore]
    fn foreign_owner_is_not_removed() {
        crate::privilege::enable_backup_restore().unwrap();
        let parent = TempDir::new("tos-test-hive-owner").unwrap();
        let d = stale_dir(&parent.0, &format!("tos-hive-{}-0", dead_pid()));
        let f = OpenOptions::new()
            .access_mode(windows::Win32::Storage::FileSystem::WRITE_OWNER.0 | READ_CONTROL.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&d)
            .unwrap();
        // Chủ sở hữu: Network Service, không phải Administrators hay tài khoản đang chạy.
        crate::staging::set_protected(&f, "O:NSD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)").unwrap();
        drop(f);
        remove_stale_in(&parent.0);
        assert!(d.exists(), "dọn thư mục của chủ sở hữu khác");
    }
}
