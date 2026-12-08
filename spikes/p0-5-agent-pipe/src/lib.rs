//! Spike P0-5: front (quyền user) khởi động agent (admin), hai bên nói JSON theo dòng
//! qua named pipe mà chỉ user đã khởi động và SYSTEM mở được. Thiết kế: docs/adr/0003-agent-pipe.md.
//!
//! shortcut: `unsafe` nằm ngoài tos-win vì đây là spike độc lập; khi làm thật chuyển phần
//! Win32 vào `tos-win` và giao thức vào `tos-ipc`.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, LABEL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_WRITE_DATA, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};
use windows_sys::core::{BOOL, PWSTR};

/// Quyền của user trên pipe: đọc + ghi dữ liệu, KHÔNG có FILE_APPEND_DATA
/// (với pipe nghĩa là FILE_CREATE_PIPE_INSTANCE: tạo thêm instance để giả làm server).
pub const USER_PIPE_RIGHTS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

/// Dòng JSON dài nhất agent chấp nhận.
pub const MAX_LINE: u64 = 64 * 1024;

/// Chuỗi UTF-16 kết thúc bằng 0 cho API Windows.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn check(ok: BOOL) -> io::Result<()> {
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Đọc chuỗi UTF-16 do Windows cấp phát bằng LocalAlloc rồi giải phóng nó.
fn take_local_wstr(p: PWSTR) -> String {
    // SAFETY: p là chuỗi kết thúc bằng 0 do Windows vừa trả về; đọc tới số 0 rồi LocalFree đúng một lần.
    unsafe {
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        LocalFree(p.cast());
        s
    }
}

pub fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

/// `tos-` + 128 bit ngẫu nhiên: không đoán trước được để chiếm chỗ trước.
pub fn random_pipe_name() -> io::Result<String> {
    let mut buf = [0u8; 16];
    // SAFETY: buf hợp lệ, độ dài đúng; thuật toán null + cờ SYSTEM_PREFERRED_RNG là cách gọi được tài liệu hóa.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!("BCryptGenRandom 0x{status:08x}")));
    }
    Ok(format!(
        "tos-{}",
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

/// Tên pipe do front truyền qua dòng lệnh: chỉ chấp nhận đúng dạng `tos-<hex>`.
pub fn is_valid_pipe_name(name: &str) -> bool {
    name.strip_prefix("tos-")
        .is_some_and(|h| !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// SID dạng chuỗi được chèn vào SDDL nên phải kiểm chặt, tránh chèn thêm ACE như `)(A;;GA;;;WD`.
pub fn is_valid_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-")
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
}

/// DACL được bảo vệ (P = không kế thừa): user khởi động + SYSTEM; nhãn toàn vẹn Medium để
/// front quyền thường (Medium) mở được pipe do tiến trình admin (High) tạo.
pub fn pipe_sddl(user_sid: &str) -> String {
    format!("D:P(A;;0x{USER_PIPE_RIGHTS:x};;;{user_sid})(A;;GA;;;SY)S:(ML;;NW;;;ME)")
}

fn token_info<T>(token: HANDLE, class: i32) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: gọi lần đầu với bộ đệm rỗng chỉ để lấy kích thước cần.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
    let mut len = len.max(size_of::<T>() as u32);
    let mut buf = vec![0u64; (len as usize).div_ceil(8)]; // u64 để căn lề cho struct
    // SAFETY: buf có ít nhất len byte.
    check(unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len) })?;
    Ok(buf)
}

fn process_token(pid: Option<u32>) -> io::Result<OwnedHandle> {
    // SAFETY: các handle trả về được bọc vào OwnedHandle ngay để tự đóng; GetCurrentProcess là pseudo-handle không cần đóng.
    unsafe {
        let process = match pid {
            None => None,
            Some(pid) => {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if h.is_null() {
                    return Err(io::Error::last_os_error());
                }
                Some(OwnedHandle::from_raw_handle(h))
            }
        };
        let ph = process
            .as_ref()
            .map_or(GetCurrentProcess(), |p| p.as_raw_handle());
        let mut token = null_mut();
        check(OpenProcessToken(ph, TOKEN_QUERY, &mut token))?;
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// SID của user sở hữu tiến trình (`None` = tiến trình hiện tại).
pub fn process_user_sid(pid: Option<u32>) -> io::Result<String> {
    let token = process_token(pid)?;
    let buf = token_info::<TOKEN_USER>(token.as_raw_handle(), TokenUser)?;
    // SAFETY: buf chứa TOKEN_USER hợp lệ (căn lề u64); Sid trỏ vào trong buf, còn sống tới hết hàm.
    unsafe {
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut s = null_mut();
        check(ConvertSidToStringSidW(user.User.Sid, &mut s))?;
        Ok(take_local_wstr(s))
    }
}

pub fn is_elevated() -> io::Result<bool> {
    let token = process_token(None)?;
    let buf = token_info::<TOKEN_ELEVATION>(token.as_raw_handle(), TokenElevation)?;
    // SAFETY: buf chứa TOKEN_ELEVATION hợp lệ.
    Ok(unsafe { (*buf.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated } != 0)
}

/// Đầu server của pipe (phía agent). Chỉ một instance, từ chối client qua mạng.
pub struct PipeServer {
    pub file: File,
}

impl PipeServer {
    pub fn create(name: &str, user_sid: &str) -> io::Result<Self> {
        if !is_valid_pipe_name(name) || !is_valid_sid(user_sid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid pipe name or SID",
            ));
        }
        let sddl = wide(pipe_sddl(user_sid));
        let path = wide(pipe_path(name));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: sddl kết thúc bằng 0; sd do Windows cấp phát, LocalFree sau khi tạo pipe.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ))?;
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            // FIRST_PIPE_INSTANCE: nếu ai đó đã tạo sẵn tên này thì thất bại thay vì dùng chung.
            let h = CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                &sa,
            );
            let err = GetLastError();
            LocalFree(sd);
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(Self {
                file: File::from_raw_handle(h),
            })
        }
    }

    /// Chờ một client mở pipe.
    pub fn accept(&self) -> io::Result<()> {
        // SAFETY: handle pipe hợp lệ, gọi đồng bộ (không overlapped).
        if unsafe { ConnectNamedPipe(self.raw(), null_mut()) } != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        // Client mở pipe trước khi ta kịp gọi ConnectNamedPipe: vẫn là đã kết nối.
        match err.raw_os_error() {
            Some(e) if e == ERROR_PIPE_CONNECTED as i32 => Ok(()),
            _ => Err(err),
        }
    }

    pub fn client_pid(&self) -> io::Result<u32> {
        let mut pid = 0;
        // SAFETY: handle pipe hợp lệ, pid là con trỏ hợp lệ.
        check(unsafe { GetNamedPipeClientProcessId(self.raw(), &mut pid) })?;
        Ok(pid)
    }

    pub fn disconnect(&self) {
        // SAFETY: handle pipe hợp lệ.
        unsafe { DisconnectNamedPipe(self.raw()) };
    }

    fn raw(&self) -> HANDLE {
        self.file.as_raw_handle()
    }
}

/// Mở pipe phía client và kiểm tra tiến trình server đúng là agent mình đã khởi động
/// (chống tiến trình khác tạo pipe trùng tên để giả làm agent).
/// `agent` là handle tiến trình agent: nếu nó thoát trước khi mở pipe thì báo lỗi ngay.
pub fn connect(
    name: &str,
    expected_server_pid: u32,
    agent: Option<BorrowedHandle>,
    timeout: Duration,
) -> io::Result<File> {
    let path = wide(pipe_path(name));
    let start = Instant::now();
    loop {
        // SAFETY: path kết thúc bằng 0; handle trả về được bọc vào File ngay.
        // SECURITY_IDENTIFICATION: server không được mạo danh client ở mức thực thi.
        let h = unsafe {
            CreateFileW(
                path.as_ptr(),
                USER_PIPE_RIGHTS,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            // SAFETY: h là handle hợp lệ vừa mở, File sở hữu nó.
            let file = unsafe { File::from_raw_handle(h) };
            let mut pid = 0;
            // SAFETY: handle pipe hợp lệ.
            check(unsafe { GetNamedPipeServerProcessId(h, &mut pid) })?;
            if pid != expected_server_pid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("pipe server is pid {pid}, expected agent pid {expected_server_pid}"),
                ));
            }
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        let retry = matches!(err.raw_os_error(), Some(e) if e == ERROR_FILE_NOT_FOUND as i32 || e == ERROR_PIPE_BUSY as i32);
        if !retry {
            return Err(err);
        }
        if let Some(code) = agent.and_then(exit_code) {
            return Err(io::Error::other(format!(
                "agent exited with code {code} before opening the pipe"
            )));
        }
        if start.elapsed() > timeout {
            return Err(io::Error::new(io::ErrorKind::TimedOut, err));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Mã thoát nếu tiến trình đã kết thúc, `None` nếu còn chạy.
pub fn exit_code(process: BorrowedHandle) -> Option<u32> {
    let mut code = 0;
    // SAFETY: process là handle tiến trình hợp lệ có quyền SYNCHRONIZE/QUERY.
    unsafe {
        (WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_OBJECT_0
            && GetExitCodeProcess(process.as_raw_handle(), &mut code) != 0)
            .then_some(code)
    }
}

/// SDDL (DACL + nhãn toàn vẹn) thực tế của một handle kernel, để test kiểm tra ACL.
pub fn handle_sddl(handle: BorrowedHandle) -> io::Result<String> {
    let info = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: handle hợp lệ có READ_CONTROL; sd và chuỗi do Windows cấp phát, giải phóng bằng LocalFree.
    unsafe {
        let err = GetSecurityInfo(
            handle.as_raw_handle(),
            SE_KERNEL_OBJECT,
            info,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let mut s = null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut s,
            null_mut(),
        );
        let err = io::Error::last_os_error();
        LocalFree(sd);
        if ok == 0 {
            return Err(err);
        }
        Ok(take_local_wstr(s))
    }
}

fn error(id: Value, code: i32, message: String) -> Value {
    json!({"id": id, "error": {"code": code, "message": message}})
}

/// Xử lý một dòng yêu cầu. Không bao giờ panic: JSON hỏng → trả lỗi.
pub fn handle_line(line: &[u8], elevated: bool) -> Value {
    let req: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(e) => return error(Value::Null, -32700, format!("parse error: {e}")),
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    match req.get("method").and_then(Value::as_str) {
        Some("ping") => json!({"id": id, "result": {"pong": true, "elevated": elevated}}),
        Some(m) => error(id, -32601, format!("unknown method: {m}")),
        None => error(id, -32600, "missing method".into()),
    }
}

/// Vòng phục vụ: mỗi dòng một yêu cầu, mỗi dòng một trả lời. Trả về khi client ngắt kết nối.
pub fn serve(reader: impl Read, mut writer: impl Write, elevated: bool) -> io::Result<()> {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut reader).take(MAX_LINE).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if line.last() != Some(&b'\n') && n as u64 == MAX_LINE {
            writeln!(
                writer,
                "{}",
                error(Value::Null, -32600, "line too long".into())
            )?;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        writeln!(writer, "{}", handle_line(line.trim_ascii_end(), elevated))?;
        writer.flush()?;
    }
}

/// Phía client: gửi một dòng, đọc một dòng trả lời.
pub struct Client {
    reader: BufReader<File>,
    writer: File,
}

impl Client {
    pub fn new(file: File) -> io::Result<Self> {
        Ok(Self {
            writer: file.try_clone()?,
            reader: BufReader::new(file),
        })
    }

    pub fn call(&mut self, line: &[u8]) -> io::Result<Value> {
        self.writer.write_all(line)?;
        self.writer.write_all(b"\n")?;
        let mut resp = Vec::new();
        if self.reader.read_until(b'\n', &mut resp)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "agent closed the connection",
            ));
        }
        serde_json::from_slice(&resp).map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_and_errors() {
        assert_eq!(
            handle_line(br#"{"id":1,"method":"ping"}"#, true),
            json!({"id":1,"result":{"pong":true,"elevated":true}})
        );
        assert_eq!(handle_line(b"{oops", false)["error"]["code"], -32700);
        assert_eq!(handle_line(b"\xff\xfe", false)["error"]["code"], -32700);
        assert_eq!(handle_line(br#"{"id":7}"#, false)["error"]["code"], -32600);
        let r = handle_line(br#"{"id":"x","method":"rm"}"#, false);
        assert_eq!(
            (r["id"].as_str(), r["error"]["code"].as_i64()),
            (Some("x"), Some(-32601))
        );
    }

    #[test]
    fn serve_keeps_going_after_bad_line_and_caps_length() {
        let mut out = Vec::new();
        serve(
            &b"garbage\n{\"id\":2,\"method\":\"ping\"}\n"[..],
            &mut out,
            false,
        )
        .unwrap();
        let lines: Vec<Value> = out
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["error"]["code"], -32700);
        assert_eq!(lines[1]["result"]["pong"], true);

        let long = vec![b'a'; MAX_LINE as usize + 10];
        assert!(serve(&long[..], &mut Vec::new(), false).is_err());
    }

    #[test]
    fn validates_untrusted_args() {
        assert!(is_valid_sid("S-1-5-21-1-2-3-1001"));
        assert!(!is_valid_sid("S-1-5-21)(A;;GA;;;WD"));
        assert!(!is_valid_sid("S-1-"));
        assert!(is_valid_pipe_name(&random_pipe_name().unwrap()));
        assert!(!is_valid_pipe_name(r"tos-..\x"));
        assert!(!is_valid_pipe_name("tos-"));
    }
}
