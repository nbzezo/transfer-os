//! Agent admin (manifest requireAdministrator).
//! `agent --pipe tos-<hex> --user-sid <SID> --client-pid <PID> [--no-elevate]`

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::ExitCode;

use p0_5_agent_pipe::{PipeServer, is_elevated, process_user_sid, serve};
use windows_sys::Win32::System::Threading::{
    INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn arg<'a>(args: &'a [String], key: &str) -> io::Result<&'a str> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("missing {key}")))
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pipe = arg(&args, "--pipe")?;
    let user_sid = arg(&args, "--user-sid")?;
    let client_pid: u32 = arg(&args, "--client-pid")?
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad --client-pid"))?;
    let elevated = is_elevated()?;
    if !elevated && !args.iter().any(|a| a == "--no-elevate") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "agent must run elevated",
        ));
    }

    // Giữ handle tới front: PID không bị tái sử dụng khi ta còn giữ handle, nên so PID client
    // về sau là chắc chắn; và agent tự thoát nếu front chết (không để sót tiến trình admin).
    // SAFETY: handle được bọc vào OwnedHandle ngay.
    let front = unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, client_pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(h)
    };
    let server = PipeServer::create(pipe, user_sid)?;
    std::thread::spawn(move || {
        // SAFETY: front là handle tiến trình hợp lệ có quyền SYNCHRONIZE, sống cùng closure.
        unsafe { WaitForSingleObject(front.as_raw_handle(), INFINITE) };
        eprintln!("agent: front exited, shutting down");
        std::process::exit(0);
    });

    loop {
        server.accept()?;
        match verify_client(&server, client_pid, user_sid) {
            Ok(()) => break,
            Err(e) => {
                eprintln!("agent: rejected client: {e}");
                server.disconnect();
            }
        }
    }
    serve(&server.file, &server.file, elevated)
}

/// Client phải đúng là tiến trình front đã khởi động agent, và thuộc đúng user đó.
fn verify_client(server: &PipeServer, client_pid: u32, user_sid: &str) -> io::Result<()> {
    let pid = server.client_pid()?;
    if pid != client_pid {
        return Err(io::Error::other(format!(
            "pid {pid} is not the launching front ({client_pid})"
        )));
    }
    let sid = process_user_sid(Some(pid))?;
    if sid != user_sid {
        return Err(io::Error::other(format!(
            "pid {pid} runs as {sid}, expected {user_sid}"
        )));
    }
    Ok(())
}
