//! Công cụ dòng lệnh: scan, export, import, send, receive, rollback, accept, report. Làn C.
//!
//! Chạy trực tiếp bằng quyền admin (Phase 1, chưa qua agent). Mã thoát (ADR 0017): 0 xong, 1 lỗi,
//! 2 sai tham số hoặc file cấu hình, 3 thiếu quyền admin, 4 kiểm tra trước không đạt / còn lần
//! chuyển dở, 5 người dùng từ chối, 6 chép xong nhưng có mục lỗi (máy cũ: có file đọc lỗi bị bỏ
//! qua), 7 mật khẩu gói, 8 hết thời gian chờ, 9 gói hỏng, 10 cần người trả lời khi chạy không
//! người, 130 bấm Ctrl+C.
//!
//! Nhật ký: máy mới ghi `%ProgramData%\TransferOS\logs\tos.log`; máy cũ chỉ được đọc nên `scan`,
//! `send` chỉ in ra màn hình, `export` ghi `tos-export.log` trong thư mục gói trên ổ rời.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use tos_cli::config::Role;
use tos_cli::run::RunArgs;
use tos_cli::target::ApplyOpts;
use tos_cli::{
    EXIT_CANCELLED, EXIT_NOT_ADMIN, Env, ask_stdin, cancel_cleanup, exit_code, fail, source, target,
};
use tos_model::ConflictPolicy;
use tos_transport::net::DEFAULT_PORT;

/// Chuyển dữ liệu hồ sơ người dùng (Desktop, Tài liệu, Ảnh...) và cài đặt (Wi-Fi, biến môi
/// trường, cấu hình lập trình như .ssh, .gitconfig) từ máy Windows cũ sang máy mới.
///
/// Cài đặt của từng user (ví dụ biến môi trường của user) KHÔNG được áp bằng tos-cli: tos-cli chỉ
/// chạy một tiến trình quản trị, không có phiên của user trên máy mới. Các mục đó thành "Việc cần
/// làm tay" (in cuối lệnh và trong báo cáo) để bạn tự đặt lại sau khi đăng nhập tài khoản đó.
/// File cấu hình trong hồ sơ (.ssh, .gitconfig...) vẫn được chép thẳng vào hồ sơ của user mới.
#[derive(Parser)]
#[command(name = "tos-cli", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Máy cũ: liệt kê user, thư mục và dung lượng sẽ chuyển (không ghi gì).
    Scan {
        /// Chỉ user này (lặp lại được); bỏ trống = mọi user.
        #[arg(long = "user")]
        users: Vec<String>,
    },
    /// Máy cũ: đóng gói vào thư mục trên ổ rời, ví dụ `--to E:\`.
    Export {
        #[arg(long)]
        to: PathBuf,
        #[arg(long = "user")]
        users: Vec<String>,
    },
    /// Máy mới: chép gói từ ổ rời vào máy này, ví dụ `--from E:\`.
    Import {
        #[arg(long)]
        from: PathBuf,
        /// Mã gói, khi thư mục có nhiều gói.
        #[arg(long)]
        package: Option<String>,
        #[command(flatten)]
        apply: ApplyArgs,
    },
    /// Máy cũ: gửi qua mạng LAN/cáp tới máy mới đang chạy `receive`, ví dụ `--to 192.168.1.20:47820`.
    Send {
        #[arg(long)]
        to: String,
        #[arg(long = "user")]
        users: Vec<String>,
        /// Mất kết nối thì thử nối lại trong chừng này phút.
        #[arg(long, default_value_t = 10)]
        retry_minutes: u64,
        /// Gửi tiếp gói của lần trước (mã gói in ra khi bắt đầu gửi).
        #[arg(long)]
        resume: Option<String>,
        /// Chưa hỗ trợ (P6-2c): có cờ là báo lỗi, không bỏ qua. Giá trị (nếu ai lỡ gõ) không bao giờ được in.
        #[arg(long, num_args = 0..=1, hide = true)]
        password: Option<Option<String>>,
        /// Chưa hỗ trợ (P6-2c).
        #[arg(long, hide = true)]
        base: Option<String>,
        /// Chưa hỗ trợ (P6-2c).
        #[arg(long, hide = true)]
        presync: bool,
    },
    /// Máy mới: chờ máy cũ gửi qua mạng rồi chép vào máy này.
    Receive {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[command(flatten)]
        apply: ApplyArgs,
    },
    /// Máy mới: hoàn tác lần chuyển gần nhất chưa được giữ.
    Rollback {
        /// Không hỏi lại.
        #[arg(long)]
        yes: bool,
    },
    /// Máy mới: giữ kết quả lần chuyển gần nhất (không hoàn tác được nữa).
    Accept,
    /// Máy mới: xem báo cáo lần chuyển (mặc định: gần nhất).
    Report {
        #[arg(long)]
        package: Option<String>,
    },
    /// Cho IT: chạy export/send/import/receive theo file cấu hình TOML (mẫu trong `templates\`).
    Run {
        /// File cấu hình, ví dụ `--config templates\ke-toan.toml`.
        #[arg(long)]
        config: PathBuf,
        /// Máy này là máy cũ (source) hay máy mới (target); ghi đè `role` trong file.
        #[arg(long, value_enum)]
        role: Option<Role>,
        /// Không hỏi, không chờ bàn phím: câu cần người trả lời thành mã thoát 10.
        #[arg(long)]
        non_interactive: bool,
        /// Kiểm file cấu hình và quét máy cũ, không ghi gì.
        #[arg(long)]
        dry_run: bool,
        /// Ghi tóm tắt kết quả dạng JSON (máy cũ: chỉ tên file, ghi trong thư mục gói).
        #[arg(long)]
        summary_json: Option<PathBuf>,
    },
}

#[derive(Args)]
struct ApplyArgs {
    /// Ánh xạ user cũ sang user mới, ví dụ `--map olduser=newuser` (lặp lại được).
    /// User không ghi thì sang tài khoản cùng tên trên máy mới.
    #[arg(long = "map", value_parser = parse_map)]
    maps: Vec<(String, String)>,
    /// Máy mới đã có file cùng tên: giữ cả hai, ghi đè (bản cũ lưu để hoàn tác) hoặc bỏ qua.
    #[arg(long, value_enum, default_value = "keep-both")]
    on_conflict: Conflict,
    /// Không hỏi lại trước khi chép (mã ghép đôi vẫn phải xác nhận).
    #[arg(long)]
    yes: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Conflict {
    KeepBoth,
    Overwrite,
    Skip,
}

impl ApplyArgs {
    fn opts(self) -> ApplyOpts {
        ApplyOpts {
            maps: self.maps,
            on_conflict: match self.on_conflict {
                Conflict::KeepBoth => ConflictPolicy::KeepBoth,
                Conflict::Overwrite => ConflictPolicy::Overwrite,
                Conflict::Skip => ConflictPolicy::Skip,
            },
            yes: self.yes,
            dry_run: false,
        }
    }
}

fn parse_map(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((a, b)) if !a.trim().is_empty() && !b.trim().is_empty() => {
            Ok((a.trim().to_string(), b.trim().to_string()))
        }
        _ => Err("dạng đúng: usercu=usermoi".into()),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Lỗi: {e:#}");
            tracing::error!(error = %format!("{e:#}"), "command failed");
            ExitCode::from(exit_code(&e) as u8)
        }
    }
}

/// `send` với tùy chọn chưa làm (P6-2c): lỗi `EXIT_USAGE` câu cố định, trước khi đụng gì.
fn refuse_unsupported(cmd: &Cmd) -> anyhow::Result<()> {
    if let Cmd::Send {
        password,
        base,
        presync,
        ..
    } = cmd
    {
        source::refuse_send_options(password.is_some(), base.is_some(), *presync)?;
    }
    Ok(())
}

fn run(cli: Cli) -> anyhow::Result<()> {
    refuse_unsupported(&cli.cmd)?;
    if !matches!(cli.cmd, Cmd::Report { .. }) && !tos_win::privilege::is_elevated()? {
        return Err(fail(
            EXIT_NOT_ADMIN,
            "cần chạy bằng quyền quản trị: mở PowerShell bằng \"Run as administrator\" rồi chạy lại lệnh",
        ));
    }
    // Ctrl+C kết thúc tiến trình mà không chạy Drop: gỡ luật tường lửa tạm trước khi thoát.
    // Journal và gói dở chịu được dừng đột ngột (chạy lại lệnh để làm tiếp).
    if let Err(e) = ctrlc::set_handler(|| {
        cancel_cleanup();
        eprintln!("\nĐã dừng (Ctrl+C). Chạy lại lệnh để làm tiếp.");
        std::process::exit(EXIT_CANCELLED);
    }) {
        eprintln!("Cảnh báo: không bắt được Ctrl+C ({e})");
    }
    let mut env = Env::real(Box::new(ask_stdin));
    match cli.cmd {
        Cmd::Scan { users } => source::scan(&mut env, &users),
        Cmd::Export { to, users } => source::export(&mut env, &to, &users),
        Cmd::Send {
            to,
            users,
            retry_minutes,
            resume,
            ..
        } => source::send(
            &mut env,
            &to,
            &users,
            Duration::from_secs(retry_minutes * 60),
            resume.as_deref(),
        ),
        Cmd::Import {
            from,
            package,
            apply,
        } => target::import(&mut env, &from, package.as_deref(), &apply.opts()),
        Cmd::Receive { port, apply } => target::receive(
            &mut env,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
            &apply.opts(),
            &mut print_addresses,
        ),
        Cmd::Rollback { yes } => target::rollback(&mut env, yes),
        Cmd::Accept => target::accept(&mut env),
        Cmd::Report { package } => target::report(&mut env, package.as_deref()),
        Cmd::Run {
            config,
            role,
            non_interactive,
            dry_run,
            summary_json,
        } => tos_cli::run::run(
            &mut env,
            &RunArgs {
                config,
                role,
                non_interactive,
                dry_run,
                summary_json,
            },
            &mut print_addresses,
        ),
    }
}

/// In lệnh cho máy cũ với từng địa chỉ IPv4 đang dùng; cáp nối thẳng (USB/Thunderbolt) trước.
fn print_addresses(addr: SocketAddr) {
    println!(
        "Đang chờ máy cũ ở cổng {}. Trên máy cũ chạy một trong các lệnh:",
        addr.port()
    );
    let mut list = tos_win::net::adapters().unwrap_or_default();
    list.retain(|a| a.up);
    list.sort_by_key(|a| !a.is_direct_cable());
    for a in &list {
        for (ip, _) in a.addrs.iter().filter(|(ip, _)| ip.is_ipv4()) {
            println!(
                "  tos-cli send --to {ip}:{}    ({}{})",
                addr.port(),
                a.name,
                if a.is_direct_cable() {
                    ", cáp nối thẳng"
                } else {
                    ""
                }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P6-2c chưa làm: `send --password/--base/--presync` báo lỗi rõ (mã 2, câu cố định), không bỏ qua; giá trị lỡ gõ
    /// sau `--password` không lọt vào lời báo.
    #[test]
    fn send_refuses_unsupported_options() {
        let typed = "khong-bao-gio-in-ra";
        for (args, flag) in [
            (vec!["--password"], "--password"),
            (vec!["--password", typed], "--password"),
            (vec!["--base", "goi-nen-1"], "--base"),
            (vec!["--presync"], "--presync"),
        ] {
            let mut argv = vec!["tos-cli", "send", "--to", "may-moi"];
            argv.extend(&args);
            let cli = Cli::try_parse_from(&argv).expect("cú pháp hợp lệ");
            let e = refuse_unsupported(&cli.cmd).unwrap_err();
            assert_eq!(exit_code(&e), tos_cli::EXIT_USAGE, "{args:?}");
            let text = format!("{e:#}");
            assert!(text.contains(flag), "{text}");
            assert!(!text.contains(typed), "{text}");
        }
        let cli = Cli::try_parse_from(["tos-cli", "send", "--to", "may-moi"]).unwrap();
        refuse_unsupported(&cli.cmd).unwrap();
    }
}
