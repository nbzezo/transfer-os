//! Front quyền user (manifest asInvoker), đóng vai GUI.
//! - `front`               khởi động agent qua UAC (ShellExecuteExW "runas"), gửi ping.
//! - `front --no-elevate`  khởi động agent không qua UAC (để test tự động).
//! - `front --connect <pipe> --server-pid <pid>`  chỉ mở pipe và ping (test client lạ).

use std::io;
use std::os::windows::io::{AsHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use p0_5_agent_pipe::{Client, connect, exit_code, process_user_sid, random_pipe_name, wide};
use windows_sys::Win32::Foundation::ERROR_CANCELLED;
use windows_sys::Win32::System::Threading::GetProcessId;
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

const PING: &[u8] = br#"{"id":1,"method":"ping"}"#;

enum Failure {
    UacCancelled,
    Io(io::Error),
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Io(e)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::UacCancelled) => {
            eprintln!(
                "Bạn đã chọn \"Không\" ở hộp thoại UAC. Transfer OS cần quyền quản trị để chạy \
                 phần xử lý nền; hãy chạy lại và chọn \"Có\"."
            );
            ExitCode::from(2)
        }
        Err(Failure::Io(e)) => {
            eprintln!("Lỗi: không nói chuyện được với agent ({e}).");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "--connect") {
        let pipe = args.get(i + 1).ok_or_else(|| bad("missing pipe name"))?;
        let server_pid = args
            .iter()
            .position(|a| a == "--server-pid")
            .and_then(|j| args.get(j + 1))
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| bad("missing --server-pid"))?;
        let file = connect(pipe, server_pid, None, Duration::from_secs(2))?;
        println!("{}", Client::new(file)?.call(PING)?);
        return Ok(());
    }

    let name = random_pipe_name()?;
    let sid = process_user_sid(None)?;
    let params = format!(
        "--pipe {name} --user-sid {sid} --client-pid {}",
        std::process::id()
    );
    let agent_exe = std::env::current_exe()?.with_file_name("agent.exe");
    let (agent, pid) = if args.iter().any(|a| a == "--no-elevate") {
        let child = Command::new(&agent_exe)
            .args(params.split(' '))
            .arg("--no-elevate")
            // Bỏ qua requireAdministrator của manifest cho riêng tiến trình con này (chế độ test).
            .env("__COMPAT_LAYER", "RunAsInvoker")
            .spawn()?;
        let pid = child.id();
        (OwnedHandle::from(child), pid)
    } else {
        launch_elevated(&agent_exe, &params)?
    };

    let file = connect(&name, pid, Some(agent.as_handle()), Duration::from_secs(30))?;
    let mut client = Client::new(file)?;
    println!("{}", client.call(PING)?);
    drop(client);

    // Agent phải tự thoát khi client ngắt kết nối.
    let start = Instant::now();
    loop {
        match exit_code(agent.as_handle()) {
            Some(0) => return Ok(()),
            Some(code) => return Err(bad(&format!("agent exited with code {code}"))),
            None if start.elapsed() > Duration::from_secs(5) => {
                return Err(bad("agent did not exit after disconnect"));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn bad(msg: &str) -> Failure {
    Failure::Io(io::Error::other(msg.to_owned()))
}

/// Khởi động agent qua UAC. Trả về handle + PID của tiến trình agent.
fn launch_elevated(exe: &Path, params: &str) -> Result<(OwnedHandle, u32), Failure> {
    let (verb, file, params) = (wide("runas"), wide(exe), wide(params));
    // SAFETY: SHELLEXECUTEINFOW là struct C thuần, toàn số 0 là giá trị khởi tạo hợp lệ.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    // SAFETY: các chuỗi trong info sống tới hết hàm; hProcess (nếu có) được bọc vào OwnedHandle ngay.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(e) if e == ERROR_CANCELLED as i32 => Failure::UacCancelled,
                _ => Failure::Io(err),
            });
        }
        if info.hProcess.is_null() {
            return Err(bad("ShellExecuteExW returned no process handle"));
        }
        let pid = GetProcessId(info.hProcess);
        Ok((OwnedHandle::from_raw_handle(info.hProcess), pid))
    }
}
