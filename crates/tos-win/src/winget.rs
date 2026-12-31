//! Chạy winget thật cho pha `Installing` (P6-3 I-2, ADR 0013 mục 4.3, 4.6, 6). Agent (app `Machine`) và GUI (app `User`)
//! dùng chung; logic quyết định (đối số, bảng mã, bảng sau cài) ở `tos_apps::install`, lớp nối sang
//! `WingetRunner`/`ManifestFetch` ở `tos_apps::install_win` (`tos-win` không phụ thuộc `tos-apps`).
//!
//! - **Phân giải** ([`Winget::resolve`]): `GetPackagesByPackageFamily("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe")`
//!   cho user của token hiện tại → gói phiên bản cao nhất ≥ mức tối thiểu ([`pick_package`]) →
//!   `GetPackagePathByFullName` → `<thư mục gói>\winget.exe`. Không `PATH`, không thư mục hiện tại, không alias. User
//!   thường không mở được chính `C:\Program Files\WindowsApps` (ACL chỉ cho đi qua), nên không mở từng cấp từ gốc ổ như
//!   `launch.rs`: mở thẳng **thư mục gói** không theo reparse point (là liên kết ⇒ từ chối), so đường dẫn cuối của handle
//!   (`GetFinalPathNameByHandleW`) với đường dẫn đã phân giải theo từng tên (khác ⇒ có liên kết ở cấp trên ⇒ từ chối), rồi
//!   mở exe ngay dưới handle đó không theo liên kết. **Giữ** handle thư mục gói (không chia sẻ xóa) và exe (chỉ chia sẻ
//!   đọc) suốt đời [`Winget`]. Trong `WindowsApps`, user thường chỉ được mở thư mục gói và exe để đọc thuộc tính (xin
//!   quyền đi qua hay đọc/chạy ⇒ `ERROR_ACCESS_DENIED`, đã thử trên Win11 26300): bị từ chối quyền thì mở lại chỉ đọc
//!   thuộc tính. Handle như vậy **không** tham gia kiểm chia sẻ, nên không chặn ai đổi tên/ghi; chỗ dựa khi đó là ACL
//!   (thư mục gói và mọi cấp trên chỉ TrustedInstaller/SYSTEM sửa được) và bước so định danh file ảnh của tiến trình với
//!   FileId của exe đã phân giải (vẫn đọc được qua handle thuộc tính).
//! - **Chạy** ([`Winget::run`]): kiểm nguồn ngay trước **mỗi** lệnh (`source export -n winget`, stdout vào file mới trong
//!   [`ExportDir`], giải mã chặt [`source_export_ok`]); lỗi ⇒ [`Ran::NotStarted`], lệnh không chạy. Rồi `CreateProcessW`
//!   với đường dẫn exe đã giữ, `CREATE_SUSPENDED | CREATE_NO_WINDOW`, khối môi trường không có biến mật khẩu gói, chỉ
//!   kế thừa đúng ba handle std (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`: stdin/stderr = `NUL`, stdout = `NUL` hay file của
//!   `source export`). Còn treo: so định danh file ảnh với handle exe đang giữ, rồi gán Job Object `KILL_ON_JOB_CLOSE`;
//!   lệch hay gán lỗi ⇒ giết, chờ chết, [`Ran::Lost`] (đã tạo tiến trình). Rồi `ResumeThread`.
//!   Quá hạn hay hủy ⇒ giết cả Job, **chờ Job rỗng**, rồi chờ Windows Installer rảnh ≤ [`MSI_IDLE_MAX`] ⇒
//!   [`Ran::TimedOut`]. Thoát ⇒ giết phần sót trong Job, chờ chết hẳn ⇒ [`Ran::Exited`]; không xác nhận được ⇒
//!   [`Ran::Lost`].
//! - **Ảnh chụp Uninstall** ([`uninstall_entries`]): `Machine` = HKLM nhánh 64-bit + WOW6432Node; `User` = HKCU của token.
//!   Mọi khóa con, kể cả không có `DisplayName`; `last_write` từ `RegQueryInfoKey`. Lỗi đọc ⇒ `None`.
//! - **Thư mục tải** ([`DownloadDir`], chỉ agent): `<temp>\TransferOS-download`, DACL gắn lúc tạo, thư mục con 128 bit
//!   ngẫu nhiên mỗi lần, mở theo handle không qua liên kết, đúng một `.yaml` ≤ 1 MiB, xóa ngay khi xong; [`DownloadDir::sweep`]
//!   chỉ xóa thư mục con không có tiến trình nào đang giữ.
//!
//! Không đọc chữ in ra của winget (stdout/stderr vào `NUL`, trừ JSON của `source export` vào file). Log chỉ có mã thoát và
//! loại lỗi: không tên app, mã winget, đường dẫn (ADR 0013 mục 9, ADR 0008).

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tos_model::UninstallEntry;
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS,
    SetHandleInformation, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_EXECUTE, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    GetFinalPathNameByHandleW, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::Storage::Packaging::Appx::{
    GetPackagePathByFullName, GetPackagesByPackageFamily,
};
use windows::Win32::System::JobObjects::AssignProcessToJobObject;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenMutexW,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ReleaseMutex, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, SYNCHRONIZATION_SYNCHRONIZE,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

use crate::apps::{ExportDir, UNINSTALL, UNINSTALL_WOW};
use crate::launch::{
    FileIdentity, check_shape, end_job, identity, image_identity, new_job, wait_until, wide_z,
};
use crate::nofollow::{
    Child, New, Open, Remove, create_child_secure, delete_opened, list_children, open_beneath,
    open_child, remove_child,
};
use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, Result, WinError};

/// Họ gói App Installer (chứa `winget.exe`).
pub const APP_INSTALLER_FAMILY: &str = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe";
/// Tên gói và mã nhà phát hành trong `PackageFullName` của App Installer.
const APP_INSTALLER_NAME: &str = "Microsoft.DesktopAppInstaller";
const APP_INSTALLER_PUBLISHER: &str = "8wekyb3d8bbwe";

/// Nguồn `winget` chính thức, như `winget source export -n winget` in ra (ADR 0013 mục 4.3). Cùng giá trị với
/// `tos_apps::scan::{WINGET_SOURCE_NAME, WINGET_SOURCE_ARGUMENT}`.
pub const SOURCE_NAME: &str = "winget";
pub const SOURCE_ARG: &str = "https://cdn.winget.microsoft.com/cache";
pub const SOURCE_IDENTIFIER: &str = "Microsoft.Winget.Source_8wekyb3d8bbwe";
pub const SOURCE_TYPE: &str = "Microsoft.PreIndexed.Package";

/// Thời gian chờ `source export`.
const SOURCE_CHECK_TIMEOUT: Duration = Duration::from_secs(120);
/// Trần chờ Windows Installer rảnh sau khi dừng winget quá hạn (ADR 0013 mục 4.6).
pub const MSI_IDLE_MAX: Duration = Duration::from_secs(10 * 60);
/// Kích thước tối đa file JSON của `source export`.
const SOURCE_EXPORT_MAX: u64 = 64 * 1024;
/// Kích thước tối đa manifest YAML đọc từ thư mục tải (khớp `tos_apps::install::MAX_MANIFEST_BYTES`).
pub const MANIFEST_MAX: u64 = 1 << 20;
/// Thư mục tải dưới `%TEMP%`.
const DOWNLOAD_DIR: &str = "TransferOS-download";
/// Độ sâu tối đa khi xóa cây thư mục tải.
const REMOVE_DEPTH: usize = 8;
/// Mã thoát đặt cho tiến trình bị giết.
const KILLED_EXIT_CODE: u32 = 1;
/// Bước kiểm cờ hủy khi chờ.
const POLL: Duration = Duration::from_millis(200);

/// Khóa Uninstall dạng đầy đủ (cùng dạng `tos_apps::scan`).
const KEY_MACHINE_64: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const KEY_MACHINE_32: &str =
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
const KEY_USER: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall";

/// Phiên bản gói: bốn số `Major.Minor.Build.Revision`.
pub type PackageVersion = [u16; 4];

/// Kết thúc một lệnh winget (cùng nghĩa `tos_apps::install::RunEnd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ran {
    /// winget thoát bình thường (HRESULT của winget là số âm).
    Exited(i32),
    /// Quá hạn hay hủy: đã giết cả cây, chờ Job rỗng và chờ Windows Installer rảnh.
    TimedOut,
    /// **Chắc chắn** chưa tạo tiến trình cho lệnh này (kiểm nguồn lỗi, đối số hay môi trường lỗi, `CreateProcessW` lỗi).
    NotStarted,
    /// Đã tạo tiến trình mà không chứng minh được kết quả (file ảnh lệch, `ResumeThread` lỗi, không xác nhận được cây
    /// tiến trình đã chết, chờ lỗi).
    Lost,
}

// ---------------------------------------------------------------------------------------------
// Phân giải

/// Phiên bản trong `PackageFullName` (`Name_Version_Arch_ResourceId_PublisherId`) của App Installer; tên gói hay nhà
/// phát hành khác ⇒ `None`.
pub fn app_installer_version(full_name: &str) -> Option<PackageVersion> {
    let parts: Vec<&str> = full_name.split('_').collect();
    let [name, version, _arch, _resource, publisher] = parts.as_slice() else {
        return None;
    };
    if *name != APP_INSTALLER_NAME || *publisher != APP_INSTALLER_PUBLISHER {
        return None;
    }
    let nums: Vec<u16> = version
        .split('.')
        .map(|n| {
            (!n.is_empty() && n.len() <= 5 && n.bytes().all(|b| b.is_ascii_digit()))
                .then(|| n.parse().ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    nums.try_into().ok()
}

/// Gói có phiên bản cao nhất và ≥ `min` trong danh sách `PackageFullName`; tên không phải App Installer bị bỏ.
pub fn pick_package(full_names: &[String], min: PackageVersion) -> Option<&str> {
    full_names
        .iter()
        .filter_map(|n| app_installer_version(n).map(|v| (v, n.as_str())))
        .filter(|(v, _)| *v >= min)
        .max_by_key(|(v, _)| *v)
        .map(|(_, n)| n)
}

/// Mọi `PackageFullName` của họ App Installer đăng ký cho user của token hiện tại.
fn family_packages() -> Option<Vec<String>> {
    let family = HSTRING::from(APP_INSTALLER_FAMILY);
    for _ in 0..4 {
        let (mut count, mut len) = (0u32, 0u32);
        // SAFETY: size query: null arrays, out-params are valid.
        let first =
            unsafe { GetPackagesByPackageFamily(&family, &mut count, None, &mut len, None) };
        if first == ERROR_SUCCESS && count == 0 {
            return Some(Vec::new());
        }
        if first != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        let mut ptrs = vec![PWSTR::null(); count as usize];
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `ptrs` holds `count` slots and `buf` holds `len` UTF-16 units, as the size query reported.
        let second = unsafe {
            GetPackagesByPackageFamily(
                &family,
                &mut count,
                Some(ptrs.as_mut_ptr()),
                &mut len,
                Some(PWSTR(buf.as_mut_ptr())),
            )
        };
        if second == ERROR_INSUFFICIENT_BUFFER {
            continue; // đổi giữa hai lần gọi: thử lại.
        }
        if second != ERROR_SUCCESS {
            return None;
        }
        let base = buf.as_ptr() as usize;
        let end = base + buf.len() * 2;
        let mut out = Vec::with_capacity(count as usize);
        for p in ptrs.iter().take(count as usize) {
            let at = p.0 as usize;
            if at < base || at >= end {
                return None;
            }
            let start = (at - base) / 2;
            let tail = &buf[start..];
            let n = tail.iter().position(|&c| c == 0)?;
            out.push(String::from_utf16(&tail[..n]).ok()?);
        }
        return Some(out);
    }
    None
}

/// Thư mục cài của gói `full_name`.
fn package_path(full_name: &str) -> Option<PathBuf> {
    let name = HSTRING::from(full_name);
    let mut len = 0u32;
    // SAFETY: size query: null buffer, valid out-param.
    let first = unsafe { GetPackagePathByFullName(&name, &mut len, None) };
    if first != ERROR_INSUFFICIENT_BUFFER || len == 0 || len > 32_768 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` holds `len` UTF-16 units, as the size query reported.
    let second =
        unsafe { GetPackagePathByFullName(&name, &mut len, Some(PWSTR(buf.as_mut_ptr()))) };
    if second != ERROR_SUCCESS {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..n]).ok().map(PathBuf::from)
}

/// Mở thư mục gói `dir` (dạng thường `X:\…`) để giữ: không theo reparse point, không chia sẻ xóa; là liên kết hay đường
/// dẫn cuối của handle khác `dir` (liên kết ở cấp trên) ⇒ `None`.
fn open_package_dir(dir: &Path) -> Option<File> {
    use std::os::windows::fs::MetadataExt;
    let open = |access: u32| {
        OpenOptions::new()
            .access_mode(access | FILE_READ_ATTRIBUTES.0)
            .share_mode(KEEP_SHARE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(dir)
    };
    let f = match open(FILE_TRAVERSE.0) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => open(0),
        other => other,
    }
    .ok()?;
    let md = f.metadata().ok()?;
    if !md.is_dir() || md.file_attributes() & REPARSE != 0 {
        return None;
    }
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `buf` is a live, writable slice; the handle is open.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            HANDLE(f.as_raw_handle()),
            &mut buf,
            FILE_NAME_NORMALIZED, // VOLUME_NAME_DOS = 0
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let fin = String::from_utf16(&buf[..n]).ok()?;
    same_dos_path(&fin, dir.to_str()?).then_some(f)
}

/// `fin` (`\\?\X:\…` của `GetFinalPathNameByHandleW`) và `want` (`X:\…`) cùng một đường dẫn: cùng số tên, từng tên
/// bằng nhau theo NTFS (`tos_model::name::eq_name`). UNC hay thiết bị khác ⇒ không.
pub fn same_dos_path(fin: &str, want: &str) -> bool {
    let Some(fin) = fin.strip_prefix(r"\\?\") else {
        return false;
    };
    if fin.starts_with(r"UNC\") {
        return false;
    }
    let a: Vec<&str> = fin.trim_end_matches('\\').split('\\').collect();
    let b: Vec<&str> = want.trim_end_matches('\\').split('\\').collect();
    a.len() == b.len()
        && a.iter()
            .zip(&b)
            .all(|(x, y)| tos_model::name::eq_name(x, y))
}

/// `winget.exe` đã phân giải theo danh tính gói, handle đã giữ. Đóng handle khi bỏ.
pub struct Winget {
    /// Đường dẫn exe (đã kiểm hình dạng), cho `CreateProcessW`.
    exe: String,
    /// Thư mục gói: thư mục làm việc.
    dir: String,
    version: PackageVersion,
    _dir: File,
    _exe: File,
    expected: FileIdentity,
    export: ExportDir,
    /// Trần chờ Windows Installer rảnh sau quá hạn ([`MSI_IDLE_MAX`]; test đặt ngắn).
    msi_idle_max: Duration,
    /// Chỉ test: giả lỗi gán Job.
    #[cfg(test)]
    fail_assign: bool,
    /// Chỉ test: coi kiểm nguồn là đạt (exe giả không in JSON nguồn).
    #[cfg(test)]
    skip_source: bool,
}

impl std::fmt::Debug for Winget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Winget")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl Winget {
    /// Phân giải `winget.exe` của App Installer phiên bản ≥ `min` cho user của token hiện tại. `None`: không có gói,
    /// phiên bản thấp, đường dẫn không đạt (ổ mạng, liên kết...), hay không tạo được thư mục file tạm của `source export`.
    pub fn resolve(min: PackageVersion) -> Option<Self> {
        let names = family_packages()?;
        let full = pick_package(&names, min)?;
        let version = app_installer_version(full)?;
        let dir = package_path(full)?;
        Self::at(&dir.join("winget.exe"), version)
    }

    /// `exe` đã biết: kiểm hình dạng, mở và giữ handle thư mục gói và exe, ghi định danh file.
    fn at(exe: &Path, version: PackageVersion) -> Option<Self> {
        let exe = exe.to_str()?.to_string();
        check_shape(Path::new(&exe)).ok()?;
        let (dir, name) = (Path::new(&exe).parent()?, Path::new(&exe).file_name()?);
        let dir_file = open_package_dir(dir)?;
        let open = |access: u32| open_child(&dir_file, name, Open::File, access, FILE_SHARE_READ.0);
        let exe_file = match open(FILE_READ_DATA.0 | FILE_EXECUTE.0) {
            Err(WinError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                open(0) // chỉ đọc thuộc tính (WindowsApps), xem tài liệu module.
            }
            other => other,
        }
        .ok()?;
        let expected = identity(&exe_file).ok()?;
        let export = ExportDir::open(&std::env::temp_dir()).ok()?;
        Some(Self {
            dir: dir.to_str()?.to_string(),
            exe,
            version,
            _dir: dir_file,
            _exe: exe_file,
            expected,
            export,
            msi_idle_max: MSI_IDLE_MAX,
            #[cfg(test)]
            fail_assign: false,
            #[cfg(test)]
            skip_source: false,
        })
    }

    /// Phiên bản gói App Installer đã phân giải.
    pub fn version(&self) -> PackageVersion {
        self.version
    }

    /// Kiểm nguồn rồi chạy `winget <args>`, chờ tối đa `timeout`; `cancel` bật ⇒ dừng như quá hạn. Kiểm nguồn lỗi ⇒
    /// [`Ran::NotStarted`], lệnh không chạy.
    pub fn run(&self, args: &[OsString], timeout: Duration, cancel: &AtomicBool) -> Ran {
        if !self.source_ok(cancel) {
            tracing::warn!("winget: source check failed, command not started");
            return Ran::NotStarted;
        }
        let ran = self.spawn(args, timeout, cancel, None);
        match ran {
            Ran::Exited(code) => tracing::info!(code, "winget: exited"),
            other => tracing::warn!(?other, "winget: not exited"),
        }
        ran
    }

    /// `source export -n winget` vào file mới trong `ExportDir`, đọc sau khi thoát mã 0.
    fn source_ok(&self, cancel: &AtomicBool) -> bool {
        #[cfg(test)]
        if self.skip_source {
            return true;
        }
        let Ok(name) = self.export.new_name() else {
            return false;
        };
        let Ok(out) = self.export.create(&name) else {
            return false;
        };
        let args: Vec<OsString> = ["source", "export", "-n", SOURCE_NAME]
            .iter()
            .map(OsString::from)
            .collect();
        let ran = self.spawn(&args, SOURCE_CHECK_TIMEOUT, cancel, Some(&out));
        drop(out);
        let bytes = match ran {
            Ran::Exited(0) => self.export.read(&name).ok().flatten(),
            _ => None,
        };
        let _ = self.export.remove(&name);
        bytes.is_some_and(|b| b.len() as u64 <= SOURCE_EXPORT_MAX && source_export_ok(&b))
    }

    fn spawn(
        &self,
        args: &[OsString],
        timeout: Duration,
        cancel: &AtomicBool,
        stdout: Option<&File>,
    ) -> Ran {
        let Some(cmdline) = command_line(&self.exe, args) else {
            return Ran::NotStarted;
        };
        let Ok(job) = new_job() else {
            return Ran::NotStarted;
        };
        let Ok(nul_in) = open_nul(false) else {
            return Ran::NotStarted;
        };
        let Ok(nul_out) = open_nul(true) else {
            return Ran::NotStarted;
        };
        let out = stdout.unwrap_or(&nul_out);
        let std_handles = [
            HANDLE(nul_in.as_raw_handle()),
            HANDLE(out.as_raw_handle()),
            HANDLE(nul_out.as_raw_handle()),
        ];
        // Danh sách kế thừa không được trùng handle.
        let mut inherit: Vec<HANDLE> = Vec::with_capacity(3);
        for h in std_handles {
            if !inherit.contains(&h) {
                inherit.push(h);
            }
        }
        let job_handle = HANDLE(job.as_raw_handle());
        let Some(mut attrs) = AttrList::new(&inherit) else {
            return Ran::NotStarted;
        };
        let app = wide_z(&self.exe);
        let mut cmd = wide_z(&cmdline);
        let workdir = wide_z(&self.dir);
        let env = crate::secret_env::child_environment_block();
        let info = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as u32,
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: std_handles[0],
                hStdOutput: std_handles[1],
                hStdError: std_handles[2],
                ..Default::default()
            },
            lpAttributeList: attrs.list(),
        };
        let mut pi = PROCESS_INFORMATION::default();
        // Cờ kế thừa chỉ bật quanh `CreateProcessW` (HANDLE_LIST đòi handle kế thừa được); tiến trình khác tạo cùng lúc
        // bằng `Command` (kế thừa mọi handle kế thừa được) chỉ có thể lấy chúng trong khoảng này.
        let Some(flag) = Inheritable::set(&inherit) else {
            return Ran::NotStarted;
        };
        // SAFETY: `app`, `cmd` (writable) and `workdir` are NUL-terminated buffers alive for the call; `env` is a
        // UTF-16 block ending in two NULs (CREATE_UNICODE_ENVIRONMENT); `info` is a STARTUPINFOEXW whose attribute list
        // (inherited handles) stays alive in `attrs`; only the listed handles are inherited.
        // Chỗ gọi được phép (clippy.toml `disallowed-methods`): môi trường là khối tường minh không có biến bí mật.
        #[allow(clippy::disallowed_methods)]
        let created = unsafe {
            CreateProcessW(
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                true,
                CREATE_SUSPENDED
                    | CREATE_NO_WINDOW
                    | CREATE_UNICODE_ENVIRONMENT
                    | EXTENDED_STARTUPINFO_PRESENT,
                Some(env.as_ptr().cast::<c_void>()),
                PCWSTR(workdir.as_ptr()),
                &info.StartupInfo,
                &mut pi,
            )
        };
        drop(flag);
        drop(attrs);
        if created.is_err() {
            return Ran::NotStarted;
        }
        // SAFETY: CreateProcessW succeeded, so both handles are open and owned by us from here on.
        let (process, thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(pi.hProcess.0),
                OwnedHandle::from_raw_handle(pi.hThread.0),
            )
        };
        let ph = HANDLE(process.as_raw_handle());
        let identical = matches!(image_identity(ph), Ok(id) if id == self.expected);
        if !identical || !self.assign(job_handle, ph) {
            // Còn treo từ lúc tạo, chưa ở trong Job, chưa sinh con: giết, chờ chết.
            // SAFETY: open process handle we created; failure (already dead) is ignored.
            let _ = unsafe { TerminateProcess(ph, KILLED_EXIT_CODE) };
            wait_until(ph, Instant::now() + crate::launch::KILL_WAIT);
            return Ran::Lost;
        }
        // SAFETY: the primary-thread handle is open and the thread is suspended once.
        let resumed = unsafe { ResumeThread(HANDLE(thread.as_raw_handle())) } != u32::MAX;
        drop(thread);
        if !resumed {
            end_job(job_handle, ph);
            return Ran::Lost;
        }
        let waited = wait_exit(ph, timeout, cancel);
        let cleaned = end_job(job_handle, ph);
        drop(job);
        match waited {
            Waited::Exited(code) if cleaned => Ran::Exited(code),
            Waited::Stopped => {
                // Hủy không cắt bước chờ này (ADR 4.6): Installer chạy qua dịch vụ, Job rỗng chưa có nghĩa là xong.
                wait_msi_idle(self.msi_idle_max, &AtomicBool::new(false));
                if cleaned { Ran::TimedOut } else { Ran::Lost }
            }
            _ => Ran::Lost,
        }
    }
}

impl Winget {
    /// Gán tiến trình còn treo vào Job.
    fn assign(&self, job: HANDLE, process: HANDLE) -> bool {
        #[cfg(test)]
        if self.fail_assign {
            return false;
        }
        // SAFETY: both handles are open; the process is still suspended.
        unsafe { AssignProcessToJobObject(job, process) }.is_ok()
    }
}

/// Kết quả chờ tiến trình chính.
enum Waited {
    Exited(i32),
    /// Quá hạn hay hủy.
    Stopped,
    /// Chờ hay đọc mã thoát lỗi.
    Failed,
}

/// Chờ tiến trình thoát trong `timeout`, kiểm cờ hủy mỗi [`POLL`].
fn wait_exit(ph: HANDLE, timeout: Duration, cancel: &AtomicBool) -> Waited {
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Waited::Stopped;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Waited::Stopped;
        }
        let ms = left.min(POLL).as_millis() as u32;
        // SAFETY: the process handle is open and has SYNCHRONIZE.
        let w = unsafe { WaitForSingleObject(ph, ms) };
        if w == WAIT_OBJECT_0 {
            let mut code = 0u32;
            // SAFETY: the process handle is open; `code` is an out-param.
            return match unsafe { GetExitCodeProcess(ph, &mut code) } {
                Ok(()) => Waited::Exited(code as i32),
                Err(_) => Waited::Failed,
            };
        }
        if w != WAIT_TIMEOUT {
            return Waited::Failed;
        }
    }
}

/// Bật cờ kế thừa cho các handle; bỏ ⇒ tắt lại.
struct Inheritable<'a>(&'a [HANDLE]);

impl<'a> Inheritable<'a> {
    fn set(handles: &'a [HANDLE]) -> Option<Self> {
        let guard = Self(handles);
        for &h in handles {
            // SAFETY: open handles owned by the caller for the guard's lifetime.
            unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }.ok()?;
        }
        Some(guard)
    }
}

impl Drop for Inheritable<'_> {
    fn drop(&mut self) {
        for &h in self.0 {
            // SAFETY: as in `set`; clearing the flag on an open handle.
            let _ = unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) };
        }
    }
}

/// Danh sách thuộc tính tạo tiến trình: các handle được kế thừa. Xóa khi bỏ.
struct AttrList {
    buf: Vec<u64>,
    /// Mảng được trỏ tới phải sống tới khi xóa danh sách.
    handles: Vec<HANDLE>,
}

impl AttrList {
    fn new(handles: &[HANDLE]) -> Option<Self> {
        let mut size = 0usize;
        // SAFETY: size query with a null list (expected to fail with ERROR_INSUFFICIENT_BUFFER).
        let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
        if size == 0 {
            return None;
        }
        let mut s = Self {
            buf: vec![0u64; size.div_ceil(8)],
            handles: handles.to_vec(),
        };
        let list = s.list();
        // SAFETY: `buf` is 8-byte aligned and at least `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size) }.is_err() {
            s.buf.clear(); // chưa khởi tạo: `Drop` không xóa.
            return None;
        }
        // SAFETY: the list is initialized; the handle array lives in `s` until the list is deleted.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(s.handles.as_ptr().cast()),
                size_of_val(s.handles.as_slice()),
                None,
                None,
            )
        };
        if ok.is_err() {
            // SAFETY: the list was initialized above.
            unsafe { DeleteProcThreadAttributeList(list) };
            s.buf.clear();
            return None;
        }
        Some(s)
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.buf.as_mut_ptr().cast())
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            let list = self.list();
            // SAFETY: the list was initialized in `new` and is deleted once.
            unsafe { DeleteProcThreadAttributeList(list) };
        }
    }
}

/// Mở thiết bị `NUL` (đọc, hay ghi).
fn open_nul(write: bool) -> std::io::Result<File> {
    OpenOptions::new()
        .read(!write)
        .write(write)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .open("NUL")
}

/// Dòng lệnh: exe trong ngoặc kép rồi từng đối số theo quy tắc trích dẫn của `CommandLineToArgvW` (dấu `\` trước `"` và
/// ở cuối được nhân đôi). `None`: exe hay đối số không phải Unicode, có NUL, hay exe có `"`.
pub fn command_line(exe: &str, args: &[OsString]) -> Option<String> {
    if exe.contains(['"', '\0']) {
        return None;
    }
    let mut out = format!("\"{exe}\"");
    for a in args {
        let a = a.to_str()?;
        if a.contains('\0') {
            return None;
        }
        out.push(' ');
        if !a.is_empty() && !a.contains([' ', '\t', '\n', '\u{b}', '"']) {
            out.push_str(a);
            continue;
        }
        out.push('"');
        let mut slashes = 0usize;
        for c in a.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                    out.push('"');
                    slashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', slashes));
                    out.push(c);
                    slashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', slashes * 2));
        out.push('"');
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Kiểm nguồn

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SourceExport {
    name: String,
    arg: String,
    identifier: String,
    #[serde(rename = "Type")]
    kind: String,
    #[serde(default)]
    data: Option<String>,
}

/// JSON của `winget source export -n winget`: đúng **một** đối tượng (không mảng, không gì theo sau), đủ bốn trường
/// `Name`, `Arg`, `Identifier`, `Type` đúng giá trị nguồn chính thức; `Data` nếu có phải bằng `Identifier`. Trường khác
/// (`Explicit`, `Priority`, `TrustLevel`…) bỏ qua; khai trùng trường hay sai kiểu ⇒ không đạt.
pub fn source_export_ok(bytes: &[u8]) -> bool {
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let Ok(s) = serde_json::from_slice::<SourceExport>(text) else {
        return false;
    };
    s.name == SOURCE_NAME
        && s.arg == SOURCE_ARG
        && s.identifier == SOURCE_IDENTIFIER
        && s.kind == SOURCE_TYPE
        && s.data.as_deref().is_none_or(|d| d == SOURCE_IDENTIFIER)
}

// ---------------------------------------------------------------------------------------------
// Windows Installer rảnh

/// Chờ mutex `Global\_MSIExecute` rảnh tối đa `max` (chỉ để tránh chạy chồng, không phải bằng chứng). Không có mutex ⇒
/// rảnh. Trả `true` khi xác nhận rảnh; quá hạn, hủy hay không mở được ⇒ `false`.
pub fn wait_msi_idle(max: Duration, cancel: &AtomicBool) -> bool {
    let deadline = Instant::now() + max;
    loop {
        // SAFETY: plain open by name; on success the handle is owned below.
        let opened = unsafe {
            OpenMutexW(
                SYNCHRONIZATION_SYNCHRONIZE, // đủ để chờ và nhả; user thường có thể không được quyền khác.
                false,
                &HSTRING::from(r"Global\_MSIExecute"),
            )
        };
        let h = match opened {
            Ok(h) => h,
            Err(e) if e.code() == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.to_hresult() => {
                return true;
            }
            Err(_) => return false,
        };
        // SAFETY: OpenMutexW succeeded, so `h` is an open handle we now own.
        let owned = unsafe { OwnedHandle::from_raw_handle(h.0) };
        let mh = HANDLE(owned.as_raw_handle());
        // SAFETY: the mutex handle is open with SYNCHRONIZE.
        let w = unsafe { WaitForSingleObject(mh, 0) };
        if w == WAIT_OBJECT_0 || w == WAIT_ABANDONED {
            // SAFETY: we own the mutex after a successful wait; release it at once.
            let _ = unsafe { ReleaseMutex(mh) };
            return true;
        }
        drop(owned);
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1).min(deadline - Instant::now()));
    }
}

// ---------------------------------------------------------------------------------------------
// Ảnh chụp khóa Uninstall

/// Ảnh chụp khóa Uninstall của cả scope, mọi view: `machine` = HKLM nhánh 64-bit + WOW6432Node; không = HKCU của token.
/// Mỗi khóa con một mục (kể cả không có `DisplayName`: tên rỗng). Lỗi mở/liệt kê/đọc thời điểm ghi ⇒ `None`.
pub fn uninstall_entries(machine: bool) -> Option<Vec<UninstallEntry>> {
    let mut out = Vec::new();
    if machine {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        read_uninstall(&hklm, UNINSTALL, KEY_MACHINE_64, &mut out)?;
        read_uninstall(&hklm, UNINSTALL_WOW, KEY_MACHINE_32, &mut out)?;
    } else {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        read_uninstall(&hkcu, UNINSTALL, KEY_USER, &mut out)?;
    }
    Some(out)
}

fn read_uninstall(
    root: &RegKey,
    path: &str,
    shown: &str,
    out: &mut Vec<UninstallEntry>,
) -> Option<()> {
    let key = match root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
        Ok(k) => k,
        // Không có khóa (HKCU của user chưa cài gì): không mục nào.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
        Err(_) => return None,
    };
    for name in key.enum_keys() {
        let name = name.ok()?;
        let sub = key.open_subkey_with_flags(&name, KEY_READ).ok()?;
        let info = sub.query_info().ok()?;
        let ft = &*info.last_write_time;
        let text = |v: &str| sub.get_value::<String, _>(v).ok();
        out.push(UninstallEntry {
            key: format!(r"{shown}\{name}"),
            display_name: text("DisplayName").unwrap_or_default(),
            display_version: text("DisplayVersion"),
            install_location: text("InstallLocation"),
            last_write: (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime),
        });
    }
    Some(())
}

// ---------------------------------------------------------------------------------------------
// Thư mục tải manifest (`winget download`, chỉ agent)

/// Quyền giữ trên thư mục con của một lần tải: liệt kê, tạo, xóa chính nó; không chia sẻ xóa (lần dọn khác không xóa
/// được khi đang dùng).
const RUN_ACCESS: u32 = FILE_LIST_DIRECTORY.0
    | FILE_TRAVERSE.0
    | FILE_ADD_FILE.0
    | FILE_ADD_SUBDIRECTORY.0
    | DELETE.0
    | READ_CONTROL.0;
const KEEP_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;

/// `<temp>\TransferOS-download` đã mở theo handle, DACL bảo vệ: tài khoản đang chạy, SYSTEM, Administrators, kế thừa
/// xuống mục con.
pub struct DownloadDir {
    dir: File,
    path: PathBuf,
    sddl: String,
    /// Handle mọi cấp từ gốc ổ tới `temp` (không chia sẻ xóa): đường dẫn đưa cho winget không đổi ánh xạ được.
    _ancestors: Vec<File>,
}

impl DownloadDir {
    /// Mở (chưa có thì tạo) `temp\TransferOS-download`. Mọi cấp từ gốc ổ tới `temp` mở không theo liên kết (một cấp là
    /// liên kết ⇒ lỗi) và giữ handle không chia sẻ xóa suốt đời `DownloadDir`, vì winget nhận **đường dẫn**, không nhận
    /// handle. Thư mục tải đã có mà là liên kết ⇒ lỗi; có sẵn ⇒ đặt lại chủ và DACL.
    pub fn open(temp: &Path) -> Result<Self> {
        let me = crate::profile::current_user_sid()?;
        let sddl = format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let temp = std::path::absolute(temp).ctx(format!("đường dẫn {}", temp.display()))?;
        let path = temp.join(DOWNLOAD_DIR);
        let (root, rel) = crate::nofollow::split_volume(&temp)?;
        let mut ancestors = vec![open_beneath(
            &root,
            Path::new(""),
            Open::Dir,
            FILE_TRAVERSE.0,
            SHARE_ALL,
        )?];
        let names: Vec<&OsStr> = rel.iter().collect();
        for (i, name) in names.iter().enumerate() {
            // Cấp cha chỉ cần đi qua; riêng `temp` cần tạo thư mục con.
            let access = if i + 1 == names.len() {
                FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_ADD_SUBDIRECTORY.0
            } else {
                FILE_TRAVERSE.0
            };
            let last = ancestors.last().expect("có gốc ổ");
            let next = open_child(last, name, Open::Dir, access, KEEP_SHARE)?;
            ancestors.push(next);
        }
        let parent = ancestors.last().expect("có gốc ổ");
        let access = FILE_LIST_DIRECTORY.0
            | FILE_TRAVERSE.0
            | FILE_ADD_SUBDIRECTORY.0
            | READ_CONTROL.0
            | WRITE_DAC.0
            | WRITE_OWNER.0;
        let name = OsStr::new(DOWNLOAD_DIR);
        let dir = match create_child_secure(parent, name, New::Dir, access, KEEP_SHARE, &sddl) {
            Ok(d) => d,
            Err(WinError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                let d = open_child(parent, name, Open::Dir, access, KEEP_SHARE)?;
                crate::apps::set_protected(&d, &sddl)?;
                d
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            dir,
            path,
            sddl,
            _ancestors: ancestors,
        })
    }

    /// Thư mục con mới cho một lần `download`: tên 128 bit ngẫu nhiên, DACL gắn lúc tạo, handle giữ không chia sẻ xóa.
    pub fn new_run(&self) -> Result<DownloadRun> {
        let name = crate::pipe::random_hex(16)?;
        let dir = create_child_secure(
            &self.dir,
            OsStr::new(&name),
            New::Dir,
            RUN_ACCESS,
            KEEP_SHARE,
            &self.sddl,
        )?;
        Ok(DownloadRun {
            path: self.path.join(&name),
            dir,
        })
    }

    /// Xóa thư mục con sót của lần chạy trước. Thư mục con đang được tiến trình khác giữ (mở không chia sẻ xóa) bị bỏ
    /// qua. Trả (số đã xóa, số bỏ qua).
    pub fn sweep(&self) -> (usize, usize) {
        let Ok(children) = list_children(&self.dir) else {
            return (0, 1);
        };
        let mut done = (0, 0);
        for c in children {
            let ok = if c.attributes & REPARSE != 0 {
                remove_child(&self.dir, &c.name, Remove::File).is_ok()
            } else {
                match open_child(&self.dir, &c.name, Open::Dir, RUN_ACCESS, KEEP_SHARE) {
                    Ok(d) => remove_tree(&d, REMOVE_DEPTH) && delete_opened(&d).is_ok(),
                    Err(_) => false,
                }
            };
            if ok {
                done.0 += 1;
            } else {
                done.1 += 1;
            }
        }
        done
    }
}

/// Thư mục con của một lần `download`. Bỏ ⇒ xóa cả cây theo handle.
pub struct DownloadRun {
    dir: File,
    path: PathBuf,
}

impl DownloadRun {
    /// Đường dẫn tuyệt đối, cho `--download-directory`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Nội dung manifest: `Some` **chỉ khi** thư mục có đúng một tệp `.yaml` (không phải liên kết) ≤ [`MANIFEST_MAX`];
    /// đọc theo handle không qua liên kết.
    pub fn single_yaml(&self) -> Option<Vec<u8>> {
        let children = list_children(&self.dir).ok()?;
        let yaml: Vec<&Child> = children
            .iter()
            .filter(|c| {
                Path::new(&c.name)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("yaml"))
            })
            .collect();
        let [one] = yaml.as_slice() else {
            return None;
        };
        if one.attributes & REPARSE != 0 {
            return None;
        }
        let f = open_child(
            &self.dir,
            &one.name,
            Open::File,
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ.0,
        )
        .ok()?;
        let mut bytes = Vec::new();
        f.take(MANIFEST_MAX + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= MANIFEST_MAX).then_some(bytes)
    }
}

impl Drop for DownloadRun {
    fn drop(&mut self) {
        if !(remove_tree(&self.dir, REMOVE_DEPTH) && delete_opened(&self.dir).is_ok()) {
            tracing::warn!("winget download: temporary folder not fully removed");
        }
    }
}

/// Xóa mọi mục con của `dir` theo handle (liên kết: xóa chính liên kết; thư mục: đệ quy tới `depth`). `false` khi còn
/// sót.
fn remove_tree(dir: &File, depth: usize) -> bool {
    let Ok(children) = list_children(dir) else {
        return false;
    };
    let mut ok = true;
    for c in children {
        let is_dir =
            c.attributes & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY.0 != 0;
        if c.attributes & REPARSE != 0 || !is_dir {
            ok &= remove_child(dir, &c.name, Remove::File).is_ok();
            continue;
        }
        if depth == 0 {
            ok = false;
            continue;
        }
        ok &= match open_child(dir, &c.name, Open::Dir, RUN_ACCESS, KEEP_SHARE) {
            Ok(sub) => remove_tree(&sub, depth - 1) && delete_opened(&sub).is_ok(),
            Err(_) => false,
        };
    }
    ok
}

#[cfg(test)]
#[path = "winget_tests.rs"]
mod tests;
