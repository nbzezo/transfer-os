//! Chạy thử exe chính của app chép nguyên khối (P5-6; ADR 0014 mục 9 "Chạy thử").
//!
//! [`launch_check`] là **hàm thư viện**: chạy trong tiến trình của bên gọi (GUI, phiên user đích),
//! không tự nâng quyền và từ chối khi token của bên gọi đang elevated. Chọn phiên user theo SID,
//! kiểm `main_exe ∈ app_files`, cổng mục 8 và công tắc `launch_check` là việc của PR C/U.
//!
//! Trình tự:
//! 1. Token của tiến trình gọi elevated (`TokenElevation`, lỗi đọc token cũng tính) → từ chối,
//!    `StartFailed { win32: ERROR_ACCESS_DENIED }`.
//! 2. Kiểm đường dẫn: chuỗi Unicode, không `%`/`"`, ở dạng thường của guard W0 (`X:\…`, không
//!    UNC, không tiền tố thiết bị, không `~`), ổ cục bộ (`GetDriveTypeW` không phải ổ mạng), đuôi
//!    `.exe`.
//! 3. Mở từng cấp từ gốc ổ bằng `nofollow` (không đi qua liên kết) và **giữ** handle mọi thư mục
//!    cha (không chia sẻ xóa: không ai đổi tên/xóa được một cấp) và handle exe (chỉ chia sẻ đọc:
//!    không ai ghi, đổi tên hay xóa được) suốt lúc tạo tiến trình.
//! 4. Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; `CreateProcessW` (`lpApplicationName` =
//!    exe, dòng lệnh chỉ có exe trong ngoặc kép, không kế thừa handle, `CREATE_SUSPENDED`, thư mục
//!    làm việc = thư mục của exe, môi trường kế thừa).
//! 5. Còn treo: so định danh file ảnh của tiến trình (`QueryFullProcessImageNameW` → mở → volume
//!    serial + FileId) với handle exe đang giữ; lệch → `TerminateProcess`, `StartFailed`.
//! 6. `AssignProcessToJobObject` thành công mới `ResumeThread`; gán lỗi → `TerminateProcess`,
//!    `StartFailed`.
//! 7. Chờ: thoát trước hạn → `Exited { code }`; hết giờ → `Running`, gửi `WM_CLOSE` tới cửa sổ cấp
//!    cao của các tiến trình trong Job, chờ tối đa 5 giây, rồi `TerminateJobObject`.
//!
//! Mọi handle đóng bằng RAII (`OwnedHandle`, `File`); Job đóng thì tiến trình còn sót bị giết. Không
//! `Command::new`, không shell, không `ShellExecute`. Log không có đường dẫn (ADR 0008).
//!
//! **Bảng mã `StartFailed`** (trước khi tạo tiến trình mã do hàm này chọn; sau đó là mã Win32 của
//! API lỗi):
//!
//! | Trường hợp | `win32` |
//! |---|---|
//! | token bên gọi elevated, hoặc không đọc được token | 5 `ERROR_ACCESS_DENIED` |
//! | không phải Unicode, có `%`/`"`, không ở dạng thường (tương đối, UNC, `\\?\`, `~`...), không đuôi `.exe`, ổ mạng | 87 `ERROR_INVALID_PARAMETER` |
//! | gốc ổ không có | 3 `ERROR_PATH_NOT_FOUND` |
//! | một cấp (thư mục cha hay exe) là liên kết/reparse point | 4395 `ERROR_REPARSE_POINT_ENCOUNTERED` |
//! | mở một cấp lỗi (exe hay một thư mục cha không có → 2; là thư mục, vi phạm chia sẻ...) | mã Win32 của lỗi mở (2, 5, 32...) |
//! | `CreateProcessW` lỗi | mã Win32 của nó (193 sai định dạng, 740 cần nâng quyền...) |
//! | file ảnh của tiến trình không phải file đã kiểm | 1006 `ERROR_FILE_INVALID` |
//! | lỗi Job Object, gán Job, `ResumeThread`, chờ | mã Win32 của API lỗi |
//!
//! Thời gian chờ: `0 → LAUNCH_TIMEOUT_SECS (15)`, `1..=120` giữ nguyên, `> 120 → 120`; không bao
//! giờ vì vậy mà trả `StartFailed`.

use std::collections::BTreeSet;
use std::ffi::{OsStr, c_void};
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path};
use std::time::{Duration, Instant};

use tos_model::{LAUNCH_TIMEOUT_SECS, LaunchOutcome};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_INVALID, ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND,
    ERROR_REPARSE_POINT_ENCOUNTERED, HANDLE, HWND, LPARAM, WAIT_OBJECT_0, WAIT_TIMEOUT, WPARAM,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::Storage::FileSystem::{
    FILE_EXECUTE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, PROCESS_NAME_WIN32, QueryFullProcessImageNameW,
    ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
};
use windows::core::{BOOL, HSTRING, PWSTR};

use crate::WinError;
use crate::nofollow::{Open, open_beneath, open_child, split_volume};
use crate::settings::guard::normalize_path;
use crate::walk::SHARE_ALL;

/// Trần thời gian chờ chạy thử, giây (ADR 0014 mục 9).
pub const LAUNCH_TIMEOUT_MAX_SECS: u32 = 120;
/// Thời gian chờ các tiến trình tự đóng sau `WM_CLOSE`.
const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// Kết quả `GetDriveTypeW` (`winbase.h`; hằng của crate nằm ở feature `WindowsProgramming`).
const DRIVE_UNKNOWN: u32 = 0;
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOTE: u32 = 4;
/// Mã thoát đặt cho tiến trình bị giết (hết giờ, sai file ảnh, gán Job lỗi).
const KILLED_EXIT_CODE: u32 = 1;

/// Thời gian chờ thật: `0 → 15`, `1..=120` giữ nguyên, `> 120 → 120`.
pub fn effective_timeout(timeout_secs: u32) -> u32 {
    match timeout_secs {
        0 => LAUNCH_TIMEOUT_SECS,
        t => t.min(LAUNCH_TIMEOUT_MAX_SECS),
    }
}

/// Chạy thử `exe` trong phiên của bên gọi rồi tắt nó (ADR 0014 mục 9). Xem tài liệu module cho
/// trình tự và bảng mã `StartFailed`.
pub fn launch_check(exe: &Path, timeout_secs: u32) -> LaunchOutcome {
    let outcome = launch(exe, timeout_secs, &process_elevated, Extra::default()).outcome;
    match outcome {
        LaunchOutcome::Running => tracing::info!("launch check: still running at timeout"),
        LaunchOutcome::Exited { code } => tracing::info!(code, "launch check: exited"),
        LaunchOutcome::StartFailed { win32 } => tracing::warn!(win32, "launch check: not started"),
    }
    outcome
}

/// Token của tiến trình hiện tại đang elevated. Lỗi → `Err` (bên gọi coi như elevated).
pub fn process_elevated() -> crate::Result<bool> {
    let mut raw = HANDLE::default();
    // SAFETY: the pseudo-handle of the current process is always valid; `raw` is an out-param.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) }
        .map_err(|source| api("OpenProcessToken", source))?;
    // SAFETY: OpenProcessToken succeeded, so `raw` is an open handle we now own.
    let token = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    // SAFETY: `elevation` is a writable TOKEN_ELEVATION of the size passed; the token is open.
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    }
    .map_err(|source| api("GetTokenInformation", source))?;
    Ok(elevation.TokenIsElevated != 0)
}

fn api(what: &str, source: windows::core::Error) -> WinError {
    WinError::Api {
        what: what.into(),
        source,
    }
}

/// Tùy chọn chỉ test dùng: cờ tạo tiến trình thêm (`CREATE_NO_WINDOW` cho exe console chạy lâu
/// không đụng cửa sổ lệnh của test), và giả "file ảnh bị thay" để thử nhánh so định danh.
#[derive(Clone, Copy, Default)]
struct Extra {
    flags: PROCESS_CREATION_FLAGS,
    #[cfg(test)]
    swap_identity: Option<FileIdentity>,
}

/// Kết quả nội bộ: test cần handle tiến trình để kiểm nó đã chết sau khi hàm trả.
struct Launched {
    outcome: LaunchOutcome,
    #[cfg_attr(not(test), allow(dead_code))] // chỉ test đọc: kiểm tiến trình đã chết.
    process: Option<OwnedHandle>,
}

impl Launched {
    fn failed(win32: u32) -> Self {
        Self {
            outcome: LaunchOutcome::StartFailed { win32 },
            process: None,
        }
    }
}

/// Mã Win32 của một lỗi `windows`: HRESULT `0x8007xxxx` → `xxxx`, khác → nguyên HRESULT.
fn win32_of(e: &windows::core::Error) -> u32 {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        hr & 0xFFFF
    } else {
        hr
    }
}

/// Mã Win32 của một lỗi mở `nofollow`: liên kết → `ERROR_REPARSE_POINT_ENCOUNTERED`; lỗi I/O →
/// mã OS; khác → `ERROR_INVALID_PARAMETER`.
fn open_error_code(e: &WinError) -> u32 {
    match e {
        WinError::Invalid(_) => ERROR_REPARSE_POINT_ENCOUNTERED.0,
        WinError::Io { source, .. } => source
            .raw_os_error()
            .map_or(ERROR_INVALID_PARAMETER.0, |c| c as u32),
        WinError::Api { source, .. } => win32_of(source),
        _ => ERROR_INVALID_PARAMETER.0,
    }
}

/// Đường dẫn đã kiểm hình dạng: chuỗi gốc (dùng cho `CreateProcessW`) và các tên dưới gốc ổ.
struct Checked<'a> {
    text: &'a str,
    root: std::path::PathBuf,
    names: Vec<&'a OsStr>,
}

/// Bước 2 (không đụng đĩa trừ `GetDriveTypeW`).
fn check_shape(exe: &Path) -> Result<Checked<'_>, u32> {
    let invalid = ERROR_INVALID_PARAMETER.0;
    let text = exe.to_str().ok_or(invalid)?;
    if text.contains(['%', '"']) || text.ends_with('\\') {
        return Err(invalid);
    }
    let comps = normalize_path(text).ok_or(invalid)?;
    if comps.len() < 2 {
        return Err(invalid);
    }
    let is_exe = Path::new(text)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return Err(invalid);
    }
    let (root, _) = split_volume(exe).map_err(|_| invalid)?;
    // SAFETY: HSTRING is NUL-terminated and alive for the call.
    let drive = unsafe { GetDriveTypeW(&HSTRING::from(root.as_os_str())) };
    match drive {
        DRIVE_REMOTE | DRIVE_UNKNOWN => return Err(invalid),
        DRIVE_NO_ROOT_DIR => return Err(ERROR_PATH_NOT_FOUND.0),
        _ => {}
    }
    let names = Path::new(text)
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect();
    Ok(Checked { text, root, names })
}

/// Handle giữ suốt lúc tạo tiến trình: các thư mục từ gốc ổ (không chia sẻ xóa) và exe (chỉ chia
/// sẻ đọc).
struct Held {
    _dirs: Vec<File>,
    exe: File,
}

/// Bước 3: mở từng cấp không qua liên kết, giữ handle.
fn open_held(c: &Checked<'_>) -> Result<Held, u32> {
    let Some((last, middle)) = c.names.split_last() else {
        return Err(ERROR_INVALID_PARAMETER.0);
    };
    let mut dir = open_beneath(
        &c.root,
        Path::new(""),
        Open::Dir,
        FILE_TRAVERSE.0,
        SHARE_ALL,
    )
    .map_err(|e| open_error_code(&e))?;
    let mut dirs = Vec::with_capacity(middle.len() + 1);
    let no_delete = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;
    for name in middle {
        let next = open_child(&dir, name, Open::Dir, FILE_TRAVERSE.0, no_delete)
            .map_err(|e| open_error_code(&e))?;
        dirs.push(std::mem::replace(&mut dir, next));
    }
    let exe = open_child(
        &dir,
        last,
        Open::File,
        FILE_READ_DATA.0 | FILE_EXECUTE.0,
        FILE_SHARE_READ.0,
    )
    .map_err(|e| open_error_code(&e))?;
    dirs.push(dir);
    Ok(Held { _dirs: dirs, exe })
}

/// Định danh một file: volume serial + FileId 128 bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    volume: u64,
    id: [u8; 16],
}

fn identity(f: &File) -> windows::core::Result<FileIdentity> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `info` is a writable FILE_ID_INFO of the size passed; the handle is open.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(f.as_raw_handle()),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    }?;
    Ok(FileIdentity {
        volume: info.VolumeSerialNumber,
        id: info.FileId.Identifier,
    })
}

/// Định danh file ảnh của tiến trình: đường dẫn từ `QueryFullProcessImageNameW`, mở không theo
/// liên kết ở cấp cuối, chỉ đọc thuộc tính.
fn image_identity(process: HANDLE) -> Result<FileIdentity, u32> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is a live, writable buffer of `len` UTF-16 units; the process handle is open.
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(|e| win32_of(&e))?;
    let path = String::from_utf16(&buf[..len as usize]).map_err(|_| ERROR_FILE_INVALID.0)?;
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&path)
        .map_err(|e| e.raw_os_error().map_or(ERROR_FILE_INVALID.0, |c| c as u32))?;
    identity(&file).map_err(|e| win32_of(&e))
}

/// Job Object có `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
fn new_job() -> windows::core::Result<OwnedHandle> {
    // SAFETY: no attributes, no name; on success the handle is owned below.
    let raw = unsafe { CreateJobObjectW(None, None) }?;
    // SAFETY: CreateJobObjectW succeeded, so `raw` is an open handle we now own.
    let job = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `limits` is a complete structure of the size passed; the job handle is open.
    unsafe {
        SetInformationJobObject(
            HANDLE(job.as_raw_handle()),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }?;
    Ok(job)
}

fn wide_z(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Giết tiến trình còn treo rồi trả `StartFailed { win32 }`.
fn kill(process: &OwnedHandle, win32: u32) -> Launched {
    // SAFETY: the process handle is open and has PROCESS_TERMINATE (we created the process).
    let _ = unsafe { TerminateProcess(HANDLE(process.as_raw_handle()), KILLED_EXIT_CODE) };
    Launched::failed(win32)
}

fn launch(
    exe: &Path,
    timeout_secs: u32,
    elevated: &dyn Fn() -> crate::Result<bool>,
    extra: Extra,
) -> Launched {
    if !matches!(elevated(), Ok(false)) {
        return Launched::failed(ERROR_ACCESS_DENIED.0);
    }
    let timeout = effective_timeout(timeout_secs);
    let checked = match check_shape(exe) {
        Ok(c) => c,
        Err(code) => return Launched::failed(code),
    };
    let held = match open_held(&checked) {
        Ok(h) => h,
        Err(code) => return Launched::failed(code),
    };
    let expected = match identity(&held.exe) {
        Ok(id) => id,
        Err(e) => return Launched::failed(win32_of(&e)),
    };
    #[cfg(test)]
    let expected = extra.swap_identity.unwrap_or(expected);
    let job = match new_job() {
        Ok(j) => j,
        Err(e) => return Launched::failed(win32_of(&e)),
    };
    let app = wide_z(checked.text);
    let mut cmdline = wide_z(&format!("\"{}\"", checked.text));
    let workdir = Path::new(checked.text)
        .parent()
        .map(|p| wide_z(&p.to_string_lossy()))
        .unwrap_or_else(|| wide_z(&checked.root.to_string_lossy()));
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: `app`, `cmdline` (writable, as CreateProcessW requires) and `workdir` are
    // NUL-terminated buffers alive for the call; `startup` and `pi` are valid structures. No
    // handles are inherited and the environment block is the caller's.
    let created = unsafe {
        CreateProcessW(
            windows::core::PCWSTR(app.as_ptr()),
            Some(PWSTR(cmdline.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED | extra.flags,
            None,
            windows::core::PCWSTR(workdir.as_ptr()),
            &startup,
            &mut pi,
        )
    };
    if let Err(e) = created {
        return Launched::failed(win32_of(&e));
    }
    // SAFETY: CreateProcessW succeeded, so both handles are open and owned by us from here on.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess.0),
            OwnedHandle::from_raw_handle(pi.hThread.0),
        )
    };
    let ph = HANDLE(process.as_raw_handle());
    match image_identity(ph) {
        Ok(id) if id == expected => {}
        Ok(_) => return kill(&process, ERROR_FILE_INVALID.0),
        Err(code) => return kill(&process, code),
    }
    // SAFETY: both handles are open; the process is still suspended.
    if let Err(e) = unsafe { AssignProcessToJobObject(HANDLE(job.as_raw_handle()), ph) } {
        return kill(&process, win32_of(&e));
    }
    // SAFETY: the primary-thread handle is open and the thread is suspended once.
    if unsafe { ResumeThread(HANDLE(thread.as_raw_handle())) } == u32::MAX {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .map_or(ERROR_INVALID_PARAMETER.0, |c| c as u32);
        return kill(&process, code);
    }
    drop(thread);
    drop(held);
    let outcome = wait(&process, &job, timeout);
    drop(job);
    Launched {
        outcome,
        process: Some(process),
    }
}

/// Bước 7: chờ tiến trình chính; hết giờ thì đóng nhẹ rồi giết cả Job.
fn wait(process: &OwnedHandle, job: &OwnedHandle, timeout_secs: u32) -> LaunchOutcome {
    let ph = HANDLE(process.as_raw_handle());
    let jh = HANDLE(job.as_raw_handle());
    // SAFETY: the process handle is open and has SYNCHRONIZE.
    let waited = unsafe { WaitForSingleObject(ph, timeout_secs.saturating_mul(1000)) };
    if waited == WAIT_OBJECT_0 {
        let mut code = 0u32;
        // SAFETY: the process handle is open; `code` is an out-param.
        return match unsafe { GetExitCodeProcess(ph, &mut code) } {
            Ok(()) => LaunchOutcome::Exited { code },
            Err(e) => LaunchOutcome::StartFailed {
                win32: win32_of(&e),
            },
        };
    }
    if waited != WAIT_TIMEOUT {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .map_or(ERROR_INVALID_PARAMETER.0, |c| c as u32);
        // SAFETY: the job handle is open.
        let _ = unsafe { TerminateJobObject(jh, KILLED_EXIT_CODE) };
        return LaunchOutcome::StartFailed { win32: code };
    }
    if close_windows(jh) > 0 {
        let until = Instant::now() + CLOSE_GRACE;
        while active_processes(jh) > 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    // SAFETY: the job handle is open.
    let _ = unsafe { TerminateJobObject(jh, KILLED_EXIT_CODE) };
    LaunchOutcome::Running
}

/// PID các tiến trình đang trong Job (trần 1024; vượt thì lấy phần đầu).
fn job_pids(job: HANDLE) -> BTreeSet<u32> {
    const CAP: usize = 1024;
    let head = std::mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
    let size = head + CAP * size_of::<usize>();
    let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
    let list = buf.as_mut_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
    // SAFETY: `buf` is pointer-aligned and `size` bytes long; the job handle is open.
    let ok = unsafe {
        QueryInformationJobObject(
            Some(job),
            JobObjectBasicProcessIdList,
            list.cast::<c_void>(),
            size as u32,
            None,
        )
    };
    let mut out = BTreeSet::new();
    if ok.is_err() {
        return out;
    }
    // SAFETY: the call filled the header; at most `CAP` ids follow inside `buf`.
    let n = unsafe { (*list).NumberOfProcessIdsInList } as usize;
    // SAFETY: the ids start at `ProcessIdList` inside `buf`, `n.min(CAP)` of them were written.
    let ids = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*list).ProcessIdList).cast::<usize>(),
            n.min(CAP),
        )
    };
    out.extend(ids.iter().map(|&p| p as u32));
    out
}

fn active_processes(job: HANDLE) -> u32 {
    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    // SAFETY: `info` is a writable structure of the size passed; the job handle is open.
    let ok = unsafe {
        QueryInformationJobObject(
            Some(job),
            JobObjectBasicAccountingInformation,
            (&raw mut info).cast(),
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            None,
        )
    };
    if ok.is_err() { 0 } else { info.ActiveProcesses }
}

/// Gửi `WM_CLOSE` tới mọi cửa sổ cấp cao (trên desktop của bên gọi) thuộc tiến trình trong Job.
/// Trả số cửa sổ đã gửi.
fn close_windows(job: HANDLE) -> usize {
    struct Ctx {
        pids: BTreeSet<u32>,
        sent: usize,
    }
    unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` is the `&mut Ctx` passed to EnumWindows below, alive for the call.
        let ctx = unsafe { &mut *(lparam.0 as *mut Ctx) };
        let mut pid = 0u32;
        // SAFETY: `hwnd` comes from EnumWindows; `pid` is an out-param.
        unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        // SAFETY: posting a message to a window handle has no memory-safety requirement.
        if ctx.pids.contains(&pid)
            && unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok()
        {
            ctx.sent += 1;
        }
        BOOL(1)
    }
    let mut ctx = Ctx {
        pids: job_pids(job),
        sent: 0,
    };
    if ctx.pids.is_empty() {
        return 0;
    }
    // SAFETY: the callback only uses `ctx` through `lparam` during this synchronous call.
    let _ = unsafe { EnumWindows(Some(each), LPARAM((&raw mut ctx) as isize)) };
    ctx.sent
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::CREATE_NO_WINDOW;

    use super::*;
    use crate::settings::guard::normal_temp_dir;

    fn not_elevated() -> crate::Result<bool> {
        Ok(false)
    }

    /// Không elevated; exe console có console riêng ẩn (không in vào đầu ra của test).
    fn run(exe: &Path, timeout: u32) -> Launched {
        let extra = Extra {
            flags: CREATE_NO_WINDOW,
            ..Default::default()
        };
        launch(exe, timeout, &not_elevated, extra)
    }

    fn system32(name: &str) -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Path::new(&root).join("System32").join(name)
    }

    /// Bản chép một exe hệ thống vào thư mục tạm dạng thường.
    fn copy_exe(dir: &Path, from: &str, to: &str) -> PathBuf {
        let dst = dir.join(to);
        fs::copy(system32(from), &dst).unwrap();
        dst
    }

    /// Tiến trình đã chết (chờ tối đa 10 giây: Job giết bất đồng bộ).
    fn assert_dead(process: &OwnedHandle) {
        // SAFETY: the handle is open with SYNCHRONIZE.
        let w = unsafe { WaitForSingleObject(HANDLE(process.as_raw_handle()), 10_000) };
        assert_eq!(w, WAIT_OBJECT_0, "tiến trình còn sống sau khi hàm trả");
    }

    #[test]
    fn timeout_table() {
        assert_eq!(effective_timeout(0), LAUNCH_TIMEOUT_SECS);
        assert_eq!(effective_timeout(0), 15);
        assert_eq!(effective_timeout(1), 1);
        assert_eq!(effective_timeout(15), 15);
        assert_eq!(effective_timeout(120), 120);
        assert_eq!(effective_timeout(121), 120);
        assert_eq!(effective_timeout(500), 120);
        assert_eq!(effective_timeout(u32::MAX), 120);
    }

    #[test]
    fn win32_code_from_hresult() {
        let e = windows::core::Error::from(ERROR_FILE_NOT_FOUND.to_hresult());
        assert_eq!(win32_of(&e), 2);
    }

    /// Token elevated, hoặc không đọc được token → từ chối trước mọi việc khác (kể cả đường dẫn
    /// hợp lệ).
    #[test]
    fn elevated_caller_is_refused() {
        let tmp = normal_temp_dir("tos-launch-elev");
        let exe = copy_exe(&tmp.0, "whoami.exe", "app.exe");
        let denied = LaunchOutcome::StartFailed { win32: 5 };
        let yes = || Ok(true);
        assert_eq!(launch(&exe, 1, &yes, Extra::default()).outcome, denied);
        let broken = || Err(WinError::Invalid("token".into()));
        assert_eq!(launch(&exe, 1, &broken, Extra::default()).outcome, denied);
        // Hàm công khai dùng token thật của tiến trình test.
        if process_elevated().unwrap() {
            assert_eq!(launch_check(&exe, 1), denied);
        }
    }

    /// Exe thoát ngay → `Exited`; thời gian chờ 0 và 500 không làm hỏng lần chạy.
    #[test]
    fn exits_immediately() {
        let tmp = normal_temp_dir("tos-launch-exit");
        let exe = copy_exe(&tmp.0, "whoami.exe", "WhoAmI Copy.exe");
        for timeout in [0, 30, 500] {
            let r = run(&exe, timeout);
            assert!(
                matches!(r.outcome, LaunchOutcome::Exited { .. }),
                "{timeout}: {:?}",
                r.outcome
            );
        }
    }

    /// Exe console chạy lâu (bản chép `cmd.exe` không đối số, có console riêng ẩn nên chờ nhập
    /// mãi) → `Running`, và tiến trình đã chết khi hàm trả.
    #[test]
    fn long_running_is_running_then_killed() {
        let tmp = normal_temp_dir("tos-launch-run");
        let exe = copy_exe(&tmp.0, "cmd.exe", "longrun.exe");
        let start = Instant::now();
        let r = run(&exe, 1);
        assert_eq!(r.outcome, LaunchOutcome::Running);
        // Không có cửa sổ nào để `WM_CLOSE` → không chờ 5 giây.
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert_dead(r.process.as_ref().unwrap());
        // Không còn ai giữ exe: xóa được ngay.
        fs::remove_file(&exe).unwrap();
    }

    /// Exe GUI thật còn chạy khi hết giờ: nhận `WM_CLOSE` rồi bị giết; mở cửa sổ thật nên chỉ
    /// chạy trên VM (chờ thử máy thật).
    #[test]
    #[ignore = "chỉ chạy trên VM: mở cửa sổ winver thật trong phiên user"]
    fn gui_app_gets_wm_close() {
        let r = run(&system32("winver.exe"), 2);
        assert_eq!(r.outcome, LaunchOutcome::Running);
        assert_dead(r.process.as_ref().unwrap());
    }

    /// Hàm công khai trong phiên user thật (không elevated): chờ thử máy thật.
    #[test]
    #[ignore = "chỉ chạy trên VM: chạy exe trong phiên user không elevated"]
    fn public_launch_in_user_session() {
        let tmp = normal_temp_dir("tos-launch-user");
        let exe = copy_exe(&tmp.0, "whoami.exe", "app.exe");
        assert!(!process_elevated().unwrap(), "phải chạy không elevated");
        assert!(matches!(
            launch_check(&exe, 5),
            LaunchOutcome::Exited { .. }
        ));
    }

    #[test]
    fn rejects_bad_shapes() {
        let tmp = normal_temp_dir("tos-launch-shape");
        let exe = copy_exe(&tmp.0, "whoami.exe", "app.exe");
        fs::copy(&exe, tmp.0.join("app.bat")).unwrap();
        fs::copy(&exe, tmp.0.join("app.com")).unwrap();
        let invalid = LaunchOutcome::StartFailed { win32: 87 };
        let s = exe.to_str().unwrap();
        let short = s.replace(r"\Users\", r"\USERS~1\");
        for bad in [
            "app.exe".to_string(),
            r".\app.exe".to_string(),
            r"\app.exe".to_string(),
            r"C:app.exe".to_string(),
            r"\\server\share\app.exe".to_string(),
            format!(r"\\?\{s}"),
            format!(r"\\.\{s}"),
            format!("\"{s}\""),
            r"%SystemRoot%\System32\whoami.exe".to_string(),
            s.replace('\\', "/"),
            format!(r"{}\..\x\app.exe", tmp.0.display()),
            format!("{s}\\"),
            short,
            tmp.0.join("app.bat").to_string_lossy().into_owned(),
            tmp.0.join("app.com").to_string_lossy().into_owned(),
            tmp.0.to_string_lossy().into_owned(),
            String::new(),
        ] {
            assert_eq!(run(Path::new(&bad), 1).outcome, invalid, "{bad:?}");
        }
    }

    #[test]
    fn missing_file_and_directory() {
        let tmp = normal_temp_dir("tos-launch-missing");
        assert_eq!(
            run(&tmp.0.join("none.exe"), 1).outcome,
            LaunchOutcome::StartFailed { win32: 2 }
        );
        // Mở từng cấp theo handle: thư mục cha không có cũng là "không thấy tên" (2).
        let r = run(&tmp.0.join(r"no-dir\none.exe"), 1).outcome;
        assert_eq!(r, LaunchOutcome::StartFailed { win32: 2 }, "{r:?}");
        fs::create_dir(tmp.0.join("folder.exe")).unwrap();
        let r = run(&tmp.0.join("folder.exe"), 1).outcome;
        assert!(
            matches!(r, LaunchOutcome::StartFailed { win32 } if win32 != 0),
            "{r:?}"
        );
    }

    /// Junction ở một thư mục cha → không đi qua, không chạy.
    #[test]
    fn junction_on_the_path_is_refused() {
        let tmp = normal_temp_dir("tos-launch-junction");
        let real = tmp.0.join("real");
        fs::create_dir(&real).unwrap();
        copy_exe(&real, "whoami.exe", "app.exe");
        crate::walk::tests::junction(&tmp.0.join("link"), &real);
        assert!(matches!(
            run(&real.join("app.exe"), 1).outcome,
            LaunchOutcome::Exited { .. }
        ));
        assert_eq!(
            run(&tmp.0.join(r"link\app.exe"), 1).outcome,
            LaunchOutcome::StartFailed { win32: 4395 }
        );
    }

    /// Trong lúc tạo tiến trình, thư mục cha và exe bị giữ: không đổi tên, xóa hay ghi đè được.
    #[test]
    fn held_handles_block_swaps() {
        let tmp = normal_temp_dir("tos-launch-held");
        let dir = tmp.0.join("app");
        fs::create_dir(&dir).unwrap();
        let exe = copy_exe(&dir, "whoami.exe", "app.exe");
        let s = exe.to_str().unwrap().to_string();
        let checked = check_shape(Path::new(&s)).unwrap();
        let held = open_held(&checked).unwrap();
        assert!(
            fs::rename(&dir, tmp.0.join("moved")).is_err(),
            "đổi tên cha"
        );
        assert!(
            fs::rename(&exe, dir.join("other.exe")).is_err(),
            "đổi tên exe"
        );
        assert!(fs::remove_file(&exe).is_err(), "xóa exe");
        assert!(
            fs::OpenOptions::new().write(true).open(&exe).is_err(),
            "ghi exe"
        );
        drop(held);
        fs::rename(&exe, dir.join("other.exe")).unwrap();
    }

    /// File ảnh của tiến trình không phải file đã kiểm (giả bằng định danh khác) → giết tiến
    /// trình, `StartFailed { ERROR_FILE_INVALID }`.
    #[test]
    fn swapped_image_is_killed() {
        let tmp = normal_temp_dir("tos-launch-swap");
        let exe = copy_exe(&tmp.0, "cmd.exe", "app.exe");
        let other = copy_exe(&tmp.0, "whoami.exe", "other.exe");
        let other_id = identity(&File::open(&other).unwrap()).unwrap();
        assert_ne!(other_id, identity(&File::open(&exe).unwrap()).unwrap());
        let extra = Extra {
            flags: CREATE_NO_WINDOW,
            swap_identity: Some(other_id),
        };
        let r = launch(&exe, 5, &not_elevated, extra);
        assert_eq!(r.outcome, LaunchOutcome::StartFailed { win32: 1006 });
        assert!(r.process.is_none());
        // Đã giết: exe không còn bị giữ.
        let until = Instant::now() + Duration::from_secs(10);
        while fs::remove_file(&exe).is_err() {
            assert!(
                Instant::now() < until,
                "tiến trình sai file ảnh chưa bị giết"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn same_file_same_identity() {
        let tmp = normal_temp_dir("tos-launch-id");
        let exe = copy_exe(&tmp.0, "whoami.exe", "app.exe");
        let a = identity(&File::open(&exe).unwrap()).unwrap();
        let b = identity(&File::open(&exe).unwrap()).unwrap();
        assert_eq!(a, b);
    }
}
