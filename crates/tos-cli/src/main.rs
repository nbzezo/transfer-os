//! `tos-cli` chỉ chạy trên Windows: lệnh và mã thoát ở [`cli`] (Windows). Ngoài Windows, tos-cli và tos-win là crate
//! rỗng (để workspace kiểm được trên Linux); tệp chạy chỉ báo lỗi.

#[cfg(windows)]
mod cli;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    cli::main()
}

/// Mã 1 = `EXIT_ERROR` (ADR 0017); hằng nằm trong thư viện, ngoài Windows không có.
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("tos-cli chỉ chạy trên Windows.");
    std::process::ExitCode::from(1)
}
