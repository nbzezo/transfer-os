//! Named pipe nối GUI/`tos-cli` (quyền user) với `tos-agent` (admin) theo ADR 0003 (R-P3-3).
//!
//! Mô-đun chỉ chuyển byte. Mỗi khung tin là một dòng (kết thúc bằng `\n`), đúng hợp đồng của
//! `tos-ipc`; giải mã JSON là việc của lớp trên.
//!
//! Phía agent:
//! 1. `Peer::open(--client-pid)` lúc khởi động, rồi `check_launcher`.
//! 2. `PipeServer::create(tên, &peer)`.
//! 3. `accept(&peer)` → `Pipe`.
//!
//! Phía front: `launch_agent` → `connect(tên, &agent)` → `Pipe`.
//!
//! Hai đầu dùng I/O overlapped, nên một luồng có thể đọc (chờ sự kiện) trong khi luồng khác ghi
//! trên cùng `Pipe`. Handle đồng bộ thì làm vậy sẽ treo: Windows xếp hàng mọi I/O trên một handle
//! đồng bộ.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
    FILE_SHARE_NONE, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetExitCodeProcess, GetProcessId, GetProcessTimes, INFINITE,
    OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::{Ctx, LocalMem, Result, WinError};

/// Khung dài nhất mặc định (ADR 0003: 64 KiB). Lớp trên chọn giới hạn khác nếu cần.
pub const DEFAULT_MAX_FRAME: usize = 64 * 1024;

/// Khung agent → GUI (ADR 0011 mục 4): 256 MiB, như `BIG` của giao thức mạng, đủ cho manifest
/// và plan lớn. Agent là bên tin cậy; cầu Tauri đọc tới giới hạn này.
pub const AGENT_TO_GUI_MAX_FRAME: usize = 256 * 1024 * 1024;

/// Khung GUI → agent (ADR 0011 mục 4): 16 MiB, đủ `set_plan` với khoảng 2 triệu id. Mỗi kết nối
/// giữ tối đa một khung đang đọc, nên bộ nhớ agent cho một kết nối bị chặn ở mức này.
pub const GUI_TO_AGENT_MAX_FRAME: usize = 16 * 1024 * 1024;

/// Quyền của user trên pipe: đọc và ghi dữ liệu, cố ý bỏ `FILE_APPEND_DATA`. Với pipe, quyền
/// đó là `FILE_CREATE_PIPE_INSTANCE`: tạo thêm instance cùng tên để giả làm server.
const USER_PIPE_RIGHTS: u32 = FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0;

/// Front chờ agent mở pipe tối đa bấy lâu (ADR 0003).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------------------------
// Tên pipe, SDDL
// ---------------------------------------------------------------------------------------------

/// `tos-` + 128 bit ngẫu nhiên: không đoán trước được để chiếm tên trước.
pub fn random_pipe_name() -> Result<String> {
    let mut buf = [0u8; 16];
    // SAFETY: buf is a valid writable slice; a null algorithm with SYSTEM_PREFERRED_RNG is the
    // documented way to use the system RNG.
    unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .ctx("BCryptGenRandom")?;
    Ok(format!(
        "tos-{}",
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

/// `bytes` byte ngẫu nhiên từ cùng nguồn với [`random_pipe_name`], dạng hex thường. Dùng cho tên
/// thư mục không đoán trước được (`staging\<run_id>`, ADR 0010 mục 6).
pub(crate) fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    // SAFETY: buf is a valid writable slice; a null algorithm with SYSTEM_PREFERRED_RNG is the
    // documented way to use the system RNG.
    unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .ctx("BCryptGenRandom")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Tên pipe đến từ dòng lệnh: chỉ nhận đúng dạng `tos-<hex>`.
pub fn is_valid_pipe_name(name: &str) -> bool {
    name.strip_prefix("tos-")
        .is_some_and(|h| !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn check_name(name: &str) -> Result<HSTRING> {
    if !is_valid_pipe_name(name) {
        return Err(WinError::Invalid(format!(
            "tên pipe không hợp lệ: {name:?}"
        )));
    }
    Ok(HSTRING::from(format!(r"\\.\pipe\{name}")))
}

/// DACL được bảo vệ (không kế thừa): chỉ user đã khởi động agent và SYSTEM.
/// Nhãn Medium, cấm ghi và đọc lên (`NWNR`), để front mức Medium mở được pipe do agent mức High
/// tạo, còn tiến trình mức Low thì không (review PR #3).
fn pipe_sddl(user_sid: &str) -> String {
    format!("D:P(A;;0x{USER_PIPE_RIGHTS:x};;;{user_sid})(A;;GA;;;SY)S:(ML;;NWNR;;;ME)")
}

// ---------------------------------------------------------------------------------------------
// Tiến trình ở đầu kia
// ---------------------------------------------------------------------------------------------

/// Handle tới tiến trình ở đầu kia pipe: front (phía agent) hoặc agent (phía front).
/// Còn giữ handle thì Windows không cấp lại PID đó cho tiến trình khác, nên so PID là chắc chắn.
#[derive(Debug)]
pub struct Peer {
    process: OwnedHandle,
    pid: u32,
}

impl Peer {
    /// Mở tiến trình theo PID (agent mở front theo `--client-pid`).
    pub fn open(pid: u32) -> Result<Self> {
        // SAFETY: plain OpenProcess; the handle is owned by Self right away.
        let h = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            )
        }
        .ctx(format!("mở tiến trình {pid}"))?;
        // SAFETY: OpenProcess succeeded, so `h` is an open handle we now own.
        let process = unsafe { OwnedHandle::from_raw_handle(h.0) };
        Ok(Self { process, pid })
    }

    /// Tiến trình con vừa tạo bằng `std::process::Command`.
    pub fn from_child(child: std::process::Child) -> Self {
        Self::from_handle(OwnedHandle::from(child))
    }

    fn from_handle(process: OwnedHandle) -> Self {
        // SAFETY: `process` is an open process handle.
        let pid = unsafe { GetProcessId(HANDLE(process.as_raw_handle())) };
        Self { process, pid }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.process.as_raw_handle())
    }

    /// Mã thoát nếu tiến trình đã kết thúc, `None` nếu còn chạy.
    pub fn exit_code(&self) -> Option<u32> {
        self.wait(Duration::ZERO)
    }

    /// Chờ tiến trình thoát tối đa `timeout`; trả mã thoát, hoặc `None` nếu còn chạy.
    pub fn wait(&self, timeout: Duration) -> Option<u32> {
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(INFINITE - 1);
        let mut code = 0;
        // SAFETY: the handle has SYNCHRONIZE and QUERY_LIMITED_INFORMATION access.
        unsafe {
            (WaitForSingleObject(self.raw(), ms) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.raw(), &mut code).is_ok())
            .then_some(code)
        }
    }

    /// SID của user sở hữu tiến trình.
    pub fn user_sid(&self) -> Result<String> {
        let mut token = HANDLE::default();
        // SAFETY: open process handle with QUERY_LIMITED_INFORMATION; `token` is an out-pointer.
        unsafe { OpenProcessToken(self.raw(), TOKEN_QUERY, &mut token) }
            .ctx(format!("OpenProcessToken({})", self.pid))?;
        // SAFETY: OpenProcessToken succeeded, so `token` is an open handle we now own.
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        crate::profile::token_user_sid(&token)
    }

    /// Đường dẫn file exe của tiến trình.
    pub fn image(&self) -> Result<PathBuf> {
        let mut buf = vec![0u16; 32 * 1024];
        let mut len = buf.len() as u32;
        // SAFETY: buffer of `len` UTF-16 units; `len` is updated to the written length.
        unsafe {
            QueryFullProcessImageNameW(
                self.raw(),
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .ctx(format!("QueryFullProcessImageNameW({})", self.pid))?;
        buf.truncate(len as usize);
        Ok(PathBuf::from(String::from_utf16_lossy(&buf)))
    }

    fn created(&self) -> Result<u64> {
        creation_time(self.raw())
    }

    /// Phía agent: kiểm tiến trình theo `--client-pid` đúng là chương trình đã khởi động agent.
    /// - Tạo trước agent: front chết và PID bị cấp lại trước khi agent kịp mở handle thì
    ///   tiến trình mới mang PID đó luôn trẻ hơn agent.
    /// - Còn chạy, thuộc một user thật (`S-1-5-21-…`/`S-1-12-1-…`), không phải SYSTEM hay nhóm.
    /// - File exe nằm trong `trusted_dir`, thường là thư mục chứa chính agent (Program Files,
    ///   user thường không ghi được).
    pub fn check_launcher(&self, trusted_dir: &Path) -> Result<()> {
        let reject = |why: String| {
            WinError::Invalid(format!(
                "tiến trình {} không phải chương trình đã khởi động agent: {why}",
                self.pid
            ))
        };
        // SAFETY: pseudo-handle of the current process, valid for the whole call.
        let me = creation_time(unsafe { GetCurrentProcess() })?;
        if self.created()? >= me {
            return Err(reject("tạo sau agent (PID đã bị dùng lại)".into()));
        }
        if let Some(code) = self.exit_code() {
            return Err(reject(format!("đã thoát, mã {code}")));
        }
        let sid = self.user_sid()?;
        if !crate::profile::is_user_sid(&sid) {
            return Err(reject(format!(
                "chạy dưới {sid}, không phải tài khoản user"
            )));
        }
        let image = self.image()?;
        if !same_dir(image.parent(), trusted_dir) {
            return Err(reject(format!(
                "{} không nằm trong {}",
                image.display(),
                trusted_dir.display()
            )));
        }
        Ok(())
    }
}

/// So thư mục theo đường dẫn thật trên đĩa (đúng hoa/thường, đã giải liên kết).
fn same_dir(dir: Option<&Path>, trusted: &Path) -> bool {
    match (dir.map(fs::canonicalize), fs::canonicalize(trusted)) {
        (Some(Ok(a)), Ok(b)) => a == b,
        _ => false,
    }
}

pub(crate) fn creation_time(process: HANDLE) -> Result<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: process handle with QUERY_LIMITED_INFORMATION; four valid out-pointers.
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }
        .ctx("GetProcessTimes")?;
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Gọi sớm nhất trong `main` của agent: chỉ nạp DLL từ System32, không từ thư mục exe hay
/// thư mục hiện tại (chống DLL hijack, review PR #3).
pub fn harden_dll_search() -> Result<()> {
    // SAFETY: plain flag argument; affects only later LoadLibrary calls of this process.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .ctx("SetDefaultDllDirectories")
}

// ---------------------------------------------------------------------------------------------
// Khởi động agent
// ---------------------------------------------------------------------------------------------

/// Khởi động agent.
/// - `elevate = true`: qua UAC (`ShellExecuteExW` verb `runas`). Người dùng bấm "Không" →
///   `WinError::UacCancelled`.
///   Tiến trình qua `ShellExecuteExW` kế thừa môi trường của tiến trình này, không bỏ biến riêng
///   được: bên gọi đọc mật khẩu bằng [`crate::take_env_var_at_startup`] đã xóa nó từ đầu `main`.
/// - `elevate = false`: chế độ test `--no-elevate`. `CreateProcess` với
///   `__COMPAT_LAYER=RunAsInvoker`, Windows bỏ qua `requireAdministrator` của manifest. Agent
///   chạy như vậy chỉ có quyền của user, không mở thêm quyền gì.
pub fn launch_agent(exe: &Path, args: &[&str], elevate: bool) -> Result<Peer> {
    if !elevate {
        let child = crate::child_command(exe)
            .args(args)
            .env("__COMPAT_LAYER", "RunAsInvoker")
            .spawn()
            .ctx(format!("chạy {}", exe.display()))?;
        return Ok(Peer::from_child(child));
    }
    let params = command_line(args)?;
    let (verb, file, params) = (
        HSTRING::from("runas"),
        HSTRING::from(exe.as_os_str()),
        HSTRING::from(params),
    );
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: every string in `info` outlives the call; hProcess is taken over right after.
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
            WinError::UacCancelled
        } else {
            WinError::Api {
                what: format!("khởi động {} qua UAC", exe.display()),
                source: e,
            }
        });
    }
    if info.hProcess.is_invalid() {
        return Err(WinError::Invalid(
            "ShellExecuteExW không trả handle tiến trình agent".into(),
        ));
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS hands us ownership of hProcess.
    Ok(Peer::from_handle(unsafe {
        OwnedHandle::from_raw_handle(info.hProcess.0)
    }))
}

/// Ghép tham số thành một dòng lệnh theo luật tách của `CommandLineToArgvW`.
fn command_line(args: &[&str]) -> Result<String> {
    let mut out = Vec::new();
    for a in args {
        if a.contains('"') {
            return Err(WinError::Invalid(format!(
                "tham số agent có dấu nháy kép: {a:?}"
            )));
        }
        if a.is_empty() || a.contains([' ', '\t']) {
            // Dấu `\` ngay trước dấu nháy đóng phải nhân đôi.
            let tail = a.len() - a.trim_end_matches('\\').len();
            out.push(format!("\"{a}{}\"", "\\".repeat(tail)));
        } else {
            out.push((*a).to_string());
        }
    }
    Ok(out.join(" "))
}

// ---------------------------------------------------------------------------------------------
// Server (agent) và client (front)
// ---------------------------------------------------------------------------------------------

/// Đầu server của pipe (phía agent): một instance, không nhận client qua mạng.
#[derive(Debug)]
pub struct PipeServer {
    pipe: Pipe,
}

impl PipeServer {
    /// Tạo pipe mà chỉ user sở hữu `client` (front) và SYSTEM mở được. SID lấy từ token của
    /// tiến trình front, không tin `--user-sid` trên dòng lệnh (review PR #3). Tên đã có người
    /// tạo (kể cả tiến trình khác chiếm trước) → lỗi, không dùng chung.
    pub fn create(name: &str, client: &Peer) -> Result<Self> {
        let sid = client.user_sid()?;
        if !crate::profile::is_user_sid(&sid) {
            return Err(WinError::Invalid(format!(
                "tiến trình {} chạy dưới {sid}, không phải tài khoản user",
                client.pid
            )));
        }
        Self::create_for(name, &sid)
    }

    fn create_for(name: &str, user_sid: &str) -> Result<Self> {
        let path = check_name(name)?;
        let sddl = HSTRING::from(pipe_sddl(user_sid));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: NUL-terminated SDDL; `sd` receives a LocalAlloc'd descriptor freed by LocalMem.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl,
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .ctx("ConvertStringSecurityDescriptorToSecurityDescriptorW")?;
        let _sd = LocalMem(sd.0);
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        // SAFETY: NUL-terminated name; `sa` and the descriptor outlive the call.
        let h = unsafe {
            CreateNamedPipeW(
                &path,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                Some(&sa),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // SAFETY: reads this thread's last-error value, set by CreateNamedPipeW just above.
            let err = unsafe { GetLastError() };
            return Err(WinError::Api {
                what: format!("tạo pipe {name} (tên đã có người dùng?)"),
                source: err.into(),
            });
        }
        // SAFETY: CreateNamedPipeW succeeded, so `h` is an open handle we now own.
        let pipe = Pipe(unsafe { OwnedHandle::from_raw_handle(h.0) });
        Ok(Self { pipe })
    }

    /// Chờ đúng `client` nối vào. Tiến trình khác (cùng user, khác PID) bị ngắt ngay, không
    /// nhận được byte nào, và vòng chờ tiếp. `client` thoát trước khi nối → lỗi, agent không
    /// chờ mãi.
    pub fn accept(self, client: &Peer) -> Result<Pipe> {
        loop {
            if !self.connect_once(client)? {
                continue;
            }
            let mut pid = 0;
            // SAFETY: open pipe handle; `pid` is a valid out-pointer.
            let got = unsafe { GetNamedPipeClientProcessId(self.pipe.raw(), &mut pid) };
            if got.is_ok() && pid == client.pid && client.exit_code().is_none() {
                return Ok(self.pipe);
            }
            // SAFETY: open pipe handle; drops the wrong client so the instance can accept again.
            let _ = unsafe { DisconnectNamedPipe(self.pipe.raw()) };
        }
    }

    /// Một lần `ConnectNamedPipe`. `false` = client đã đóng trước khi kịp nhận, chờ lại.
    fn connect_once(&self, client: &Peer) -> Result<bool> {
        let event = Event::new()?;
        let mut ov = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        // SAFETY: open overlapped pipe handle; `ov` stays alive and in place until the
        // operation completes or is cancelled and reaped below.
        let started = unsafe { ConnectNamedPipe(self.pipe.raw(), Some(&mut ov)) };
        match started {
            Ok(()) => return Ok(true),
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => return Ok(true),
            Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => {
                // SAFETY: open pipe handle.
                let _ = unsafe { DisconnectNamedPipe(self.pipe.raw()) };
                return Ok(false);
            }
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {}
            Err(e) => return Err(e).ctx("ConnectNamedPipe"),
        }
        // SAFETY: both handles are open for the duration of the wait.
        let woke = unsafe { WaitForMultipleObjects(&[event.raw(), client.raw()], false, INFINITE) };
        if woke != WAIT_OBJECT_0 {
            // SAFETY: cancels only our own pending connect; GetOverlappedResult then waits for
            // the cancellation so `ov` is no longer in use when it goes out of scope.
            unsafe {
                let _ = CancelIoEx(self.pipe.raw(), Some(&ov));
                let _ = GetOverlappedResult(self.pipe.raw(), &ov, &mut 0, true);
            }
            return Err(WinError::Invalid(format!(
                "chương trình gọi agent (tiến trình {}) đã thoát trước khi kết nối",
                client.pid
            )));
        }
        let mut n = 0;
        // SAFETY: the operation has completed (event signalled); `ov` is still in place.
        match unsafe { GetOverlappedResult(self.pipe.raw(), &ov, &mut n, true) } {
            Ok(()) => Ok(true),
            Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => Ok(false),
            Err(e) => Err(e).ctx("ConnectNamedPipe"),
        }
    }
}

/// Phía front: mở pipe của agent, kiểm tiến trình server đúng là `agent` mình vừa khởi động
/// (chống pipe giả cùng tên). Agent thoát trước khi mở pipe → báo lỗi ngay, không chờ hết
/// `timeout`.
pub fn connect(name: &str, agent: &Peer, timeout: Duration) -> Result<Pipe> {
    let path = check_name(name)?;
    let start = Instant::now();
    loop {
        // SAFETY: NUL-terminated name; the handle is owned by Pipe right away.
        // SECURITY_IDENTIFICATION: the server cannot impersonate us at execution level.
        let opened = unsafe {
            CreateFileW(
                &path,
                USER_PIPE_RIGHTS,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
                None,
            )
        };
        match opened {
            Ok(h) => {
                // SAFETY: CreateFileW succeeded, so `h` is an open handle we now own.
                let pipe = Pipe(unsafe { OwnedHandle::from_raw_handle(h.0) });
                let mut pid = 0;
                // SAFETY: open pipe handle; `pid` is a valid out-pointer.
                unsafe { GetNamedPipeServerProcessId(pipe.raw(), &mut pid) }
                    .ctx("GetNamedPipeServerProcessId")?;
                if pid != agent.pid {
                    return Err(WinError::Invalid(format!(
                        "pipe {name} do tiến trình {pid} tạo, không phải agent đã khởi động \
                         ({}): có thể là agent giả",
                        agent.pid
                    )));
                }
                return Ok(pipe);
            }
            Err(e)
                if e.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                    || e.code() == ERROR_PIPE_BUSY.to_hresult() =>
            {
                if let Some(code) = agent.exit_code() {
                    return Err(WinError::Invalid(format!(
                        "agent đã thoát (mã {code}) trước khi mở pipe"
                    )));
                }
                if start.elapsed() > timeout {
                    return Err(WinError::Api {
                        what: format!("chờ agent mở pipe {name} quá {}s", timeout.as_secs()),
                        source: e,
                    });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e).ctx(format!("mở pipe {name}")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Pipe đã nối: byte và khung tin
// ---------------------------------------------------------------------------------------------

/// Pipe đã nối và đã kiểm đầu kia. `&Pipe` cài `Read` và `Write`, nên có thể dùng chung qua
/// `Arc<Pipe>`: một luồng đọc, một luồng ghi cùng lúc. Nhiều luồng cùng ghi thì phải tự khóa
/// để các khung không xen nhau.
#[derive(Debug)]
pub struct Pipe(OwnedHandle);

impl Pipe {
    fn raw(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }

    /// Handle của pipe cho hàm khác trong crate (`access::pipe_client_token`). Handle vẫn do
    /// `Pipe` sở hữu: chỉ dùng trong lúc `&self` còn sống.
    pub(crate) fn raw_handle(&self) -> HANDLE {
        self.raw()
    }

    /// Một lần ReadFile/WriteFile overlapped, chờ xong. Đầu kia đóng → đọc được 0 byte.
    fn io(&self, read: Option<&mut [u8]>, write: Option<&[u8]>) -> io::Result<usize> {
        let event = Event::new().map_err(io::Error::other)?;
        let mut ov = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        // SAFETY: open overlapped handle; the buffer and `ov` outlive the operation because
        // GetOverlappedResult below waits for it to finish.
        let started = unsafe {
            match (read, write) {
                (Some(buf), _) => ReadFile(self.raw(), Some(buf), None, Some(&mut ov)),
                (None, buf) => WriteFile(self.raw(), buf, None, Some(&mut ov)),
            }
        };
        let mut n = 0;
        let done = match started {
            Err(e) if e.code() != ERROR_IO_PENDING.to_hresult() => Err(e),
            // SAFETY: as above; bWait = true blocks until the operation is complete.
            _ => unsafe { GetOverlappedResult(self.raw(), &ov, &mut n, true) },
        };
        match done {
            Ok(()) => Ok(n as usize),
            Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => Ok(0),
            Err(e) => Err(e.into()),
        }
    }
}

impl Read for &Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.io(Some(buf), None)
    }
}

impl Write for &Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.io(None, Some(buf))? {
            0 => Err(io::ErrorKind::BrokenPipe.into()),
            n => Ok(n),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Event tự hủy, dùng cho một thao tác overlapped.
struct Event(OwnedHandle);

impl Event {
    fn new() -> Result<Self> {
        // SAFETY: anonymous manual-reset event; the handle is owned right away.
        let h = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.ctx("CreateEventW")?;
        // SAFETY: CreateEventW succeeded, so `h` is an open handle we now own.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(h.0) }))
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
}

/// Đọc từng khung tin (một dòng, không gồm `\n`) với giới hạn độ dài.
///
/// Khung không khai báo độ dài trước: bộ đệm lớn dần theo dữ liệu thật đã tới, và độ dài được
/// kiểm **trước** khi nới bộ đệm, nên dung lượng bộ đệm không bao giờ vượt `max` (kể cả khi đầu
/// kia gửi một dòng dài vô hạn). Sau một lỗi, reader khóa lại: mọi lần đọc sau đều lỗi, bên gọi
/// phải đóng pipe (ADR 0011 mục 4).
pub struct FrameReader<R> {
    inner: BufReader<R>,
    max: usize,
    broken: bool,
}

impl<R: Read> FrameReader<R> {
    pub fn new(inner: R, max: usize) -> Self {
        Self {
            inner: BufReader::new(inner),
            max,
            broken: false,
        }
    }

    /// Khung tiếp theo; `None` khi đầu kia đóng đúng ranh giới khung. Khung dài quá `max`
    /// hoặc đứt giữa chừng → lỗi; sau lỗi, luồng byte không còn tin được, phải đóng pipe.
    pub fn read_frame(&mut self) -> Result<Option<Vec<u8>>> {
        if self.broken {
            return Err(WinError::Invalid(
                "kết nối pipe đã hỏng ở khung trước, phải đóng".into(),
            ));
        }
        let r = self.next_frame();
        self.broken = r.is_err();
        r
    }

    fn next_frame(&mut self) -> Result<Option<Vec<u8>>> {
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let avail = self.inner.fill_buf().ctx("đọc pipe")?;
            if avail.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(WinError::Invalid(
                    "đầu kia đóng pipe giữa một khung tin".into(),
                ));
            }
            let (chunk, done) = match avail.iter().position(|&b| b == b'\n') {
                Some(i) => (i, true),
                None => (avail.len(), false),
            };
            if buf.len() + chunk > self.max {
                return Err(WinError::Invalid(format!(
                    "khung tin dài quá {} byte",
                    self.max
                )));
            }
            grow_within(&mut buf, chunk, self.max);
            buf.extend_from_slice(&avail[..chunk]);
            self.inner.consume(chunk + usize::from(done));
            if done {
                return Ok(Some(buf));
            }
        }
    }
}

/// Nới `buf` để thêm `extra` byte: gấp đôi như `Vec` nhưng không vượt `max` (bên gọi đã chắc
/// `buf.len() + extra <= max`).
fn grow_within(buf: &mut Vec<u8>, extra: usize, max: usize) {
    let need = buf.len() + extra;
    if need > buf.capacity() {
        let target = need.max(buf.capacity().saturating_mul(2)).min(max);
        buf.reserve_exact(target - buf.len());
    }
}

/// Ghi một khung tin (thêm `\n`) bằng một lần `write_all`.
pub fn write_frame(mut w: impl Write, frame: &[u8], max: usize) -> Result<()> {
    if frame.len() > max {
        return Err(WinError::Invalid(format!("khung tin dài quá {max} byte")));
    }
    if frame.contains(&b'\n') {
        return Err(WinError::Invalid("khung tin chứa ký tự xuống dòng".into()));
    }
    let mut line = Vec::with_capacity(frame.len() + 1);
    line.extend_from_slice(frame);
    line.push(b'\n');
    w.write_all(&line).ctx("ghi pipe")?;
    w.flush().ctx("ghi pipe")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::Arc;
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION};

    const MAX: usize = DEFAULT_MAX_FRAME;

    /// Tham số `key=value` truyền cho tiến trình con. Với `--exact` libtest coi chúng là bộ
    /// lọc không khớp test nào, nên vô hại.
    fn child_arg(key: &str) -> Option<String> {
        std::env::args().find_map(|a| a.strip_prefix(key).map(String::from))
    }

    fn exe_dir() -> PathBuf {
        std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    /// Chạy chính exe test làm agent, chờ tiến trình test này làm client.
    fn start_agent(name: &str, elevate: bool) -> Peer {
        let exe = std::env::current_exe().unwrap();
        let (pipe, client) = (
            format!("pipe={name}"),
            format!("client={}", std::process::id()),
        );
        let args = [
            "--exact",
            "pipe::tests::agent_child",
            "--ignored",
            "--nocapture",
        ];
        let args: Vec<&str> = args
            .into_iter()
            .chain([pipe.as_str(), client.as_str()])
            .collect();
        launch_agent(&exe, &args, elevate).unwrap()
    }

    /// Agent: kiểm front, tạo pipe, nhận đúng front, trả lại nguyên từng khung tới khi EOF.
    #[test]
    #[ignore = "tiến trình con của các test pipe, không chạy riêng"]
    fn agent_child() {
        let Some(name) = child_arg("pipe=") else {
            return;
        };
        let client = Peer::open(child_arg("client=").unwrap().parse().unwrap()).unwrap();
        client.check_launcher(&exe_dir()).unwrap();
        let pipe = PipeServer::create(&name, &client)
            .unwrap()
            .accept(&client)
            .unwrap();
        let mut frames = FrameReader::new(&pipe, MAX);
        while let Some(f) = frames.read_frame().unwrap() {
            write_frame(&pipe, &f, MAX).unwrap();
        }
    }

    /// Tiến trình lạ cùng user: mở pipe của agent và thử nói chuyện.
    #[test]
    #[ignore = "tiến trình con của other_process_is_rejected, không chạy riêng"]
    fn intruder_child() {
        let Some(name) = child_arg("pipe=") else {
            return;
        };
        let agent = Peer::open(child_arg("server=").unwrap().parse().unwrap()).unwrap();
        let got = connect(&name, &agent, Duration::from_secs(2)).and_then(|pipe| {
            write_frame(&pipe, b"intruder", MAX)?;
            FrameReader::new(&pipe, MAX).read_frame()
        });
        match got {
            Ok(Some(f)) => println!("INTRUDER GOT {}", String::from_utf8_lossy(&f)),
            other => println!("intruder bị từ chối: {other:?}"),
        }
    }

    fn intruder(name: &str, agent: &Peer) -> String {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "pipe::tests::intruder_child",
                "--ignored",
                "--nocapture",
            ])
            .arg(format!("pipe={name}"))
            .arg(format!("server={}", agent.pid()))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn exchange(pipe: Arc<Pipe>) {
        // Luồng đọc chờ sẵn trong lúc luồng chính ghi: handle đồng bộ sẽ treo ở đây.
        let reader = {
            let pipe = Arc::clone(&pipe);
            std::thread::spawn(move || {
                let mut frames = FrameReader::new(&*pipe, MAX);
                (0..3)
                    .map(|_| frames.read_frame().unwrap().unwrap())
                    .collect::<Vec<_>>()
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        let big = vec![b'x'; MAX];
        for f in [&b"ping"[..], &big, b"{\"id\":2}"] {
            write_frame(&*pipe, f, MAX).unwrap();
        }
        assert_eq!(
            reader.join().unwrap(),
            [b"ping".to_vec(), big, b"{\"id\":2}".to_vec()]
        );
    }

    #[test]
    fn launches_agent_and_exchanges_frames() {
        let name = random_pipe_name().unwrap();
        let agent = start_agent(&name, false);
        let pipe = connect(&name, &agent, Duration::from_secs(20)).unwrap();
        exchange(Arc::new(pipe));
        assert_eq!(
            agent.wait(Duration::from_secs(10)),
            Some(0),
            "agent phải tự thoát sạch khi client ngắt"
        );
    }

    #[test]
    #[ignore = "cần người bấm \"Có\" ở UAC (runner CI tắt UAC thì tự qua); chạy: \
                cargo test -p tos-win -- --ignored --exact pipe::tests::launches_agent_through_uac"]
    fn launches_agent_through_uac() {
        let name = random_pipe_name().unwrap();
        let agent = start_agent(&name, true);
        exchange(Arc::new(connect(&name, &agent, CONNECT_TIMEOUT).unwrap()));
        assert_eq!(agent.wait(Duration::from_secs(10)), Some(0));
    }

    #[test]
    fn other_process_is_rejected() {
        let name = random_pipe_name().unwrap();
        let agent = start_agent(&name, false);

        // Cùng user nhưng không phải front đã khởi động agent → bị ngắt, không nhận gì.
        let out = intruder(&name, &agent);
        assert!(out.contains("intruder bị từ chối"), "{out}");

        let pipe = connect(&name, &agent, Duration::from_secs(20)).unwrap();
        let mut frames = FrameReader::new(&pipe, MAX);
        write_frame(&pipe, b"a", MAX).unwrap();
        assert_eq!(frames.read_frame().unwrap().unwrap(), b"a");

        // Front đang nối thì tiến trình khác không mở được pipe (chỉ một instance).
        let out = intruder(&name, &agent);
        assert!(out.contains("intruder bị từ chối"), "{out}");
        write_frame(&pipe, b"b", MAX).unwrap();
        assert_eq!(frames.read_frame().unwrap().unwrap(), b"b");

        drop(frames);
        drop(pipe);
        assert_eq!(agent.wait(Duration::from_secs(10)), Some(0));
    }

    fn handle_sddl(pipe: &Pipe) -> String {
        let info = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: open pipe handle with READ_CONTROL; `sd` receives a LocalAlloc'd descriptor.
        unsafe {
            GetSecurityInfo(
                pipe.raw(),
                SE_KERNEL_OBJECT,
                info,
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
        // SAFETY: `sd` is valid until `_sd` drops; `s` receives a LocalAlloc'd string.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                info,
                &mut s,
                None,
            )
        }
        .unwrap();
        let _s = LocalMem(s.0.cast());
        // SAFETY: NUL-terminated string from the call above.
        let sddl = unsafe { s.to_string() }.unwrap();
        let sids = crate::profile::machine_sids().unwrap();
        crate::walk::expand_sid_aliases(&sddl, &sids.account, sids.domain.as_deref())
    }

    #[test]
    fn pipe_acl_allows_only_user_and_system() {
        let me = crate::profile::current_user_sid().unwrap();
        let server = PipeServer::create_for(&random_pipe_name().unwrap(), &me).unwrap();
        // Đọc lại, Windows đổi GA thành FA (toàn quyền file) và gắn AI cho SACL.
        let expected = pipe_sddl(&me)
            .replace("(A;;GA;;;SY)", "(A;;FA;;;SY)")
            .replace("S:(", "S:AI(");
        assert_eq!(handle_sddl(&server.pipe), expected);
    }

    #[test]
    fn squatted_name_and_fake_agent_are_refused() {
        let me = crate::profile::current_user_sid().unwrap();
        let name = random_pipe_name().unwrap();
        let _first = PipeServer::create_for(&name, &me).unwrap();
        // Agent không dùng chung tên đã có người tạo.
        assert!(PipeServer::create_for(&name, &me).is_err());

        // Front khởi động agent X nhưng pipe do tiến trình khác tạo → từ chối.
        let mut child = Command::new("cmd")
            .args(["/c", "exit", "0"])
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let other = Peer::from_child(child);
        let err = connect(&name, &other, Duration::from_secs(5)).unwrap_err();
        assert!(err.to_string().contains("agent giả"), "{err}");

        // Agent đã thoát mà pipe chưa có → báo ngay, không chờ hết hạn.
        let start = Instant::now();
        let err = connect(&random_pipe_name().unwrap(), &other, CONNECT_TIMEOUT).unwrap_err();
        assert!(err.to_string().contains("đã thoát"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn launcher_checks() {
        // Chính mình không "tạo trước" mình: PID bị dùng lại sẽ rơi vào nhánh này.
        let me = Peer::open(std::process::id()).unwrap();
        let err = me.check_launcher(&exe_dir()).unwrap_err();
        assert!(err.to_string().contains("tạo sau agent"), "{err}");
        assert!(crate::profile::is_user_sid(&me.user_sid().unwrap()));
        assert_eq!(me.image().unwrap(), std::env::current_exe().unwrap());

        let dir = exe_dir();
        assert!(same_dir(Some(&dir), &dir));
        assert!(!same_dir(Some(Path::new(r"C:\Windows\System32")), &dir));
        assert!(!same_dir(None, &dir));
    }

    #[test]
    fn frames_are_lines_with_a_cap() {
        let read_all = |data: &[u8], max| {
            let mut r = FrameReader::new(data, max);
            let mut out = Vec::new();
            loop {
                match r.read_frame() {
                    Ok(Some(f)) => out.push(f),
                    Ok(None) => return Ok(out),
                    Err(e) => return Err(e.to_string()),
                }
            }
        };
        assert_eq!(
            read_all(b"a\n\nbb\n", 3).unwrap(),
            [b"a".to_vec(), vec![], b"bb".to_vec()]
        );
        assert_eq!(read_all(b"abc\n", 3).unwrap(), [b"abc".to_vec()]);
        assert!(read_all(b"abcd\n", 3).unwrap_err().contains("dài quá"));
        assert!(
            read_all(b"ok\nab", 3)
                .unwrap_err()
                .contains("giữa một khung")
        );

        let mut out = Vec::new();
        write_frame(&mut out, b"abc", 3).unwrap();
        assert_eq!(out, b"abc\n");
        assert!(write_frame(&mut out, b"a\nb", 3).is_err());
        assert!(write_frame(&mut out, b"abcd", 3).is_err());
    }

    /// Nguồn byte sinh dần (không giữ cả khung trong bộ nhớ): `len` byte 0, rồi `\n` nếu
    /// `newline`, rồi `tail`. `len = usize::MAX` = dòng dài vô hạn.
    struct Gen {
        len: usize,
        newline: bool,
        tail: &'static [u8],
        sent: usize,
    }

    impl Gen {
        fn new(len: usize, newline: bool, tail: &'static [u8]) -> Self {
            Self {
                len,
                newline,
                tail,
                sent: 0,
            }
        }
    }

    impl Read for Gen {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.sent < self.len {
                let n = out.len().min(self.len - self.sent);
                out[..n].fill(0);
                self.sent += n;
                return Ok(n);
            }
            let rest: Vec<u8> = self
                .newline
                .then_some(b'\n')
                .into_iter()
                .chain(self.tail.iter().copied())
                .collect();
            let off = self.sent - self.len;
            let n = out.len().min(rest.len().saturating_sub(off));
            out[..n].copy_from_slice(&rest[off..off + n]);
            self.sent += n;
            Ok(n)
        }
    }

    /// `Write` chỉ đếm byte, không giữ.
    #[derive(Default)]
    struct Count(usize);

    impl Write for Count {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// ADR 0011 mục 4: khung đúng giới hạn qua, vượt 1 byte bị từ chối, cho cả hai chiều; reader
    /// không cấp phát quá giới hạn, không chờ hết dòng mới từ chối, và khóa lại sau lỗi.
    #[test]
    fn frame_limits_for_both_directions() {
        assert_eq!(AGENT_TO_GUI_MAX_FRAME, 256 * 1024 * 1024);
        assert_eq!(GUI_TO_AGENT_MAX_FRAME, 16 * 1024 * 1024);
        for max in [GUI_TO_AGENT_MAX_FRAME, AGENT_TO_GUI_MAX_FRAME] {
            // Đúng giới hạn: qua, bộ đệm không vượt giới hạn; khung sau vẫn đọc được.
            let mut r = FrameReader::new(Gen::new(max, true, b"ok\n"), max);
            let f = r.read_frame().unwrap().unwrap();
            assert_eq!(f.len(), max);
            assert!(f.capacity() <= max, "cấp phát {} > {max}", f.capacity());
            drop(f);
            assert_eq!(r.read_frame().unwrap().unwrap(), b"ok");
            assert!(r.read_frame().unwrap().is_none());

            // Vượt 1 byte: lỗi; sau lỗi reader khóa, không đọc tiếp khung hợp lệ phía sau.
            let mut r = FrameReader::new(Gen::new(max + 1, true, b"ok\n"), max);
            let e = r.read_frame().unwrap_err().to_string();
            assert!(e.contains("dài quá"), "{e}");
            assert!(r.read_frame().is_err(), "phải đóng kết nối, không đọc tiếp");

            // Dòng dài vô hạn: từ chối ngay khi vượt, không đọc thêm quá một bộ đệm.
            let mut r = FrameReader::new(Gen::new(usize::MAX, false, b""), max);
            assert!(r.read_frame().is_err());
            let sent = r.inner.get_ref().sent;
            assert!(sent <= max + 64 * 1024, "đọc {sent} byte trước khi từ chối");

            // Ghi: đúng giới hạn qua, vượt 1 byte bị từ chối trước khi ghi gì.
            let mut out = Count::default();
            write_frame(&mut out, &vec![0u8; max], max).unwrap();
            assert_eq!(out.0, max + 1);
            let mut out = Count::default();
            assert!(write_frame(&mut out, &vec![0u8; max + 1], max).is_err());
            assert_eq!(out.0, 0);
        }
    }

    /// Agent con đọc với giới hạn GUI → agent: trả `len=<n>` cho mỗi khung, gặp lỗi khung thì
    /// đóng pipe và thoát.
    #[test]
    #[ignore = "tiến trình con của gui_to_agent_oversized_frame_closes_pipe, không chạy riêng"]
    fn limit_agent_child() {
        let Some(name) = child_arg("pipe=") else {
            return;
        };
        let client = Peer::open(child_arg("client=").unwrap().parse().unwrap()).unwrap();
        client.check_launcher(&exe_dir()).unwrap();
        let pipe = PipeServer::create(&name, &client)
            .unwrap()
            .accept(&client)
            .unwrap();
        let mut frames = FrameReader::new(&pipe, GUI_TO_AGENT_MAX_FRAME);
        while let Ok(Some(f)) = frames.read_frame() {
            write_frame(&pipe, format!("len={}", f.len()).as_bytes(), MAX).unwrap();
        }
        // Lỗi khung hoặc EOF: drop `pipe` = đóng kết nối.
    }

    #[test]
    fn gui_to_agent_oversized_frame_closes_pipe() {
        let name = random_pipe_name().unwrap();
        let exe = std::env::current_exe().unwrap();
        let (p, c) = (
            format!("pipe={name}"),
            format!("client={}", std::process::id()),
        );
        let args = [
            "--exact",
            "pipe::tests::limit_agent_child",
            "--ignored",
            "--nocapture",
            p.as_str(),
            c.as_str(),
        ];
        let agent = launch_agent(&exe, &args, false).unwrap();
        let pipe = Arc::new(connect(&name, &agent, Duration::from_secs(20)).unwrap());
        let reader = {
            let pipe = Arc::clone(&pipe);
            std::thread::spawn(move || {
                let mut frames = FrameReader::new(&*pipe, MAX);
                let mut got = Vec::new();
                // Đọc tới khi agent đóng pipe (EOF hoặc lỗi pipe đã đóng).
                while let Ok(Some(f)) = frames.read_frame() {
                    got.push(String::from_utf8(f).unwrap());
                }
                got
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        let exact = vec![b'x'; GUI_TO_AGENT_MAX_FRAME];
        write_frame(&*pipe, &exact, GUI_TO_AGENT_MAX_FRAME).unwrap();
        drop(exact);
        // Vượt 1 byte: ghi thô (write_frame của bên gửi đã chặn), agent phải ngắt.
        let mut over = vec![b'x'; GUI_TO_AGENT_MAX_FRAME + 1];
        over.push(b'\n');
        let _ = (&*pipe).write_all(&over);
        let got = reader.join().unwrap();
        assert_eq!(got, [format!("len={GUI_TO_AGENT_MAX_FRAME}")]);
        assert_eq!(
            agent.wait(Duration::from_secs(10)),
            Some(0),
            "agent đóng kết nối và thoát sạch"
        );
        assert!(
            write_frame(&*pipe, b"sau khi ngat", MAX).is_err(),
            "pipe đã đóng phía agent"
        );
    }

    #[test]
    fn names_and_command_line() {
        let n = random_pipe_name().unwrap();
        assert!(is_valid_pipe_name(&n) && n.len() == 36, "{n}");
        assert_ne!(n, random_pipe_name().unwrap());
        let long = format!("tos-{}", "a".repeat(65));
        for bad in ["tos-", r"tos-..\x", "tos-zz", "x-00", long.as_str()] {
            assert!(!is_valid_pipe_name(bad), "{bad}");
        }
        assert_eq!(
            command_line(&["--pipe", "tos-ab", r"C:\a b\", ""]).unwrap(),
            r#"--pipe tos-ab "C:\a b\\" """#
        );
        assert!(command_line(&["a\"b"]).is_err());
    }
}
