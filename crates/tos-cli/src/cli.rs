//! Công cụ dòng lệnh: scan, export, import, send, receive, rollback, accept, report. Làn C.
//!
//! Chạy trực tiếp bằng quyền admin (Phase 1, chưa qua agent). Mã thoát (ADR 0017): 0 xong, 1 lỗi,
//! 2 sai tham số hoặc file cấu hình, 3 thiếu quyền admin, 4 kiểm tra trước không đạt / còn lần
//! chuyển dở, 5 người dùng từ chối, 6 chép xong nhưng có mục lỗi (máy cũ: có file đọc lỗi bị bỏ
//! qua), 7 mật khẩu gói, 8 hết thời gian chờ, 9 gói hỏng, 10 cần người trả lời khi chạy không
//! người, 130 bấm Ctrl+C.
//!
//! Mật khẩu gói (P6-2c, ADR 0015 mục 7): `export`/`send` mã hóa mặc định (`--no-encrypt` để tắt); mật khẩu lấy từ
//! `--password-file`, biến `TOS_PACKAGE_PASSWORD` (lấy rồi xóa ngay đầu `main`, trước mọi luồng) hoặc hỏi bàn phím;
//! không bao giờ từ đối số (`--password <x>` → mã 2).
//!
//! Nhật ký: máy mới ghi `%ProgramData%\TransferOS\logs\tos.log`; máy cũ chỉ được đọc nên `scan`,
//! `send` chỉ in ra màn hình, `export` ghi `tos-export.log` trong thư mục gói trên ổ rời.

// Test được gọi `Command::new` (clippy.toml `disallowed-methods`); bản lib không cfg(test) vẫn bị `clippy --all-targets` kiểm.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use zeroize::Zeroizing;

use clap::{Args, Parser, Subcommand, ValueEnum};
use tos_cli::config::Role;
use tos_cli::run::RunArgs;
use tos_cli::secret::PASSWORD_ARG_REFUSED;
use tos_cli::target::ApplyOpts;
use tos_cli::{
    EXIT_CANCELLED, EXIT_NOT_ADMIN, EXIT_USAGE, Env, ask_stdin, cancel_cleanup, exit_code, fail,
    source, target,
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
    /// Nhật ký chi tiết (mức debug) cho phần của Transfer OS, để chẩn đoán; thư viện ngoài vẫn chỉ ghi cảnh báo. Mức
    /// nhật ký không đọc từ biến `RUST_LOG`.
    #[arg(long, global = true)]
    log_debug: bool,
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
    /// Máy cũ: đóng gói vào thư mục trên ổ rời, ví dụ `--to E:\`. Gói được mã hóa bằng mật khẩu (hỏi hai lần).
    Export {
        #[arg(long)]
        to: PathBuf,
        #[arg(long = "user")]
        users: Vec<String>,
        #[command(flatten)]
        secret: WriteSecret,
        /// Xuất tăng dần: chỉ ghi phần thay đổi so với gói đã xuất trước, là thư mục gói nằm ngay trong --to (cùng
        /// mật khẩu, cùng có hay cùng không mã hóa).
        #[arg(long, value_name = "THƯ_MỤC_GÓI")]
        base: Option<PathBuf>,
        /// Gửi trước: máy mới giữ gói, chưa chép khi nhập bằng giao diện; ngày bàn giao xuất lại kèm --base.
        #[arg(long, conflicts_with = "base")]
        presync: bool,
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
        #[command(flatten)]
        secret: ReadSecret,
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
        #[command(flatten)]
        secret: WriteSecret,
        /// Gửi tăng dần: chỉ gửi phần thay đổi so với bản gửi trước có mã này trên máy mới (gói mã hóa, cùng mật khẩu).
        #[arg(long, value_name = "MÃ_GÓI")]
        base: Option<String>,
        /// Gửi trước: máy mới giữ gói, chưa chép; ngày bàn giao gửi lại kèm --base (gói mã hóa).
        #[arg(long, conflicts_with = "base")]
        presync: bool,
    },
    /// Máy mới: chờ máy cũ gửi qua mạng rồi chép vào máy này.
    Receive {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[command(flatten)]
        apply: ApplyArgs,
        #[command(flatten)]
        secret: ReadSecret,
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
        /// Máy cũ `mode = "send"`: gửi tăng dần trên bản gửi trước có mã này; ghi đè bảng `[transfer]` của file.
        #[arg(long, value_name = "MÃ_GÓI")]
        base: Option<String>,
        /// Máy cũ `mode = "send"` hoặc `"export"`: gửi trước (máy mới giữ, chưa chép); ghi đè cả bảng `[transfer]` của
        /// file (kể cả `base_dir`).
        #[arg(long, conflicts_with = "base")]
        presync: bool,
        #[command(flatten)]
        refused: PasswordArg,
    },
}

/// Cờ `--password` bị từ chối (mã 2): mật khẩu trên dòng lệnh lộ trong danh sách tiến trình và lịch sử lệnh. Giá
/// trị lỡ gõ bị bỏ ngay khi đọc tham số, không giữ, không in.
#[derive(Args)]
struct PasswordArg {
    #[arg(long, num_args = 0..=1, hide = true, value_parser = discard)]
    password: Option<Option<()>>,
}

fn discard(_: &str) -> Result<(), String> {
    Ok(())
}

/// Nguồn mật khẩu khi ghi gói (`export`, `send`).
#[derive(Args)]
struct WriteSecret {
    /// File chứa mật khẩu gói (bỏ đúng một xuống dòng cuối). Không có thì đọc biến TOS_PACKAGE_PASSWORD, rồi hỏi.
    #[arg(long)]
    password_file: Option<PathBuf>,
    /// Không mã hóa gói (gói có thể chứa mật khẩu Wi-Fi, token đăng nhập).
    #[arg(long)]
    no_encrypt: bool,
    #[command(flatten)]
    refused: PasswordArg,
}

/// Nguồn mật khẩu khi mở gói mã hóa (`import`, `receive`).
#[derive(Args)]
struct ReadSecret {
    /// File chứa mật khẩu gói (bỏ đúng một xuống dòng cuối). Không có thì đọc biến TOS_PACKAGE_PASSWORD, rồi hỏi.
    #[arg(long)]
    password_file: Option<PathBuf>,
    #[command(flatten)]
    refused: PasswordArg,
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

impl WriteSecret {
    fn apply(self, env: &mut Env) {
        env.secrets.file = self.password_file;
        env.secrets.no_encrypt = self.no_encrypt;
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

pub(crate) fn main() -> ExitCode {
    // Trước mọi thứ khác: chưa có luồng, runtime hay log nào.
    let from_env = startup_password();
    // Trước clap: lỗi cú pháp của clap có thể in nguyên văn đối số (vd. mật khẩu bắt đầu bằng `--`).
    if password_on_command_line(std::env::args_os().skip(1)) {
        eprintln!("Lỗi: {PASSWORD_ARG_REFUSED}");
        return ExitCode::from(EXIT_USAGE as u8);
    }
    let cli = Cli::parse();
    match from_env.and_then(|p| run(cli, p)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Lỗi: {e:#}");
            tracing::error!(error = %tos_cli::Fail::log_line(&e), "command failed");
            ExitCode::from(exit_code(&e) as u8)
        }
    }
}

/// ADR 0015 mục 7: lấy rồi xóa `TOS_PACKAGE_PASSWORD` khỏi môi trường của tiến trình, để tiến trình con (kể cả
/// sinh bằng `Command` thường) không thừa hưởng nó. Chỉ gọi ở đầu `main`, trước khi sinh luồng nào.
fn startup_password() -> anyhow::Result<Option<Zeroizing<String>>> {
    tos_win::take_env_var_at_startup(tos_win::PACKAGE_PASSWORD_ENV).map_err(|_| {
        fail(
            EXIT_USAGE,
            "biến môi trường TOS_PACKAGE_PASSWORD không đọc được (không phải chuỗi Unicode hợp lệ)",
        )
    })
}

/// Có `--password` (đứng riêng hoặc `--password=...`) trong đối số không. Không nhầm với `--password-file`.
fn password_on_command_line(args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.into_iter().any(|a| {
        let a = a.to_string_lossy();
        a == "--password" || a.starts_with("--password=")
    })
}

/// `--password` ở bất kỳ lệnh nào, và tùy chọn `send` chưa làm: lỗi `EXIT_USAGE` câu cố định, trước khi đụng gì.
fn refuse_unsupported(cmd: &Cmd) -> anyhow::Result<()> {
    let password = match cmd {
        Cmd::Export { secret, .. } | Cmd::Send { secret, .. } => secret.refused.password.is_some(),
        Cmd::Import { secret, .. } | Cmd::Receive { secret, .. } => {
            secret.refused.password.is_some()
        }
        Cmd::Run { refused, .. } => refused.password.is_some(),
        _ => false,
    };
    if password {
        return Err(fail(EXIT_USAGE, PASSWORD_ARG_REFUSED));
    }
    Ok(())
}

fn run(cli: Cli, from_env: Option<Zeroizing<String>>) -> anyhow::Result<()> {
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
    let mut env = Env::real(Box::new(ask_stdin), cli.log_debug)?;
    env.secrets.from_env = from_env;
    match cli.cmd {
        Cmd::Scan { users } => source::scan(&mut env, &users),
        Cmd::Export {
            to,
            users,
            secret,
            base,
            presync,
        } => {
            secret.apply(&mut env);
            source::export_with(
                &mut env,
                &to,
                &users,
                &source::ExportMode {
                    base_dir: base,
                    presync,
                },
            )
        }
        Cmd::Send {
            to,
            users,
            retry_minutes,
            resume,
            secret,
            base,
            presync,
        } => {
            secret.apply(&mut env);
            source::send_with(
                &mut env,
                &to,
                &users,
                Duration::from_secs(retry_minutes * 60),
                resume.as_deref(),
                &source::SendMode { base, presync },
            )
        }
        Cmd::Import {
            from,
            package,
            apply,
            secret,
        } => {
            env.secrets.file = secret.password_file;
            target::import(&mut env, &from, package.as_deref(), &apply.opts())
        }
        Cmd::Receive {
            port,
            apply,
            secret,
        } => {
            env.secrets.file = secret.password_file;
            target::receive(
                &mut env,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
                &apply.opts(),
                &mut print_addresses,
            )
        }
        Cmd::Rollback { yes } => target::rollback(&mut env, yes),
        Cmd::Accept => target::accept(&mut env),
        Cmd::Report { package } => target::report(&mut env, package.as_deref()),
        Cmd::Run {
            config,
            role,
            non_interactive,
            dry_run,
            summary_json,
            base,
            presync,
            ..
        } => tos_cli::run::run(
            &mut env,
            &RunArgs {
                config,
                role,
                non_interactive,
                dry_run,
                summary_json,
                send: source::SendMode { base, presync },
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
    use std::process::{Command, Output};

    /// Mật khẩu thử ngẫu nhiên, sinh lúc chạy (không có mật khẩu cố định trong mã).
    fn random_password() -> String {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).unwrap();
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Tiến trình con chỉ làm việc khi có cờ này (chạy `--ignored` cả bộ thì các test con trả về ngay).
    const CHILD: &str = "TOS_CLI_STARTUP_CHILD";

    fn run_self(test: &str, password: Option<&str>) -> Output {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            &format!("cli::tests::{test}"),
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1");
        match password {
            Some(p) => cmd.env(tos_win::PACKAGE_PASSWORD_ENV, p),
            None => cmd.env_remove(tos_win::PACKAGE_PASSWORD_ENV),
        };
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "tiến trình con {test} lỗi: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn said(out: &Output, marker: &str) -> bool {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.ends_with(marker))
    }

    /// ADR 0015 tiêu chí P6-2c: tiến trình con sinh ra sau khi `tos-cli` đọc `TOS_PACKAGE_PASSWORD` (bằng đúng hàm
    /// `main` gọi đầu tiên) không thấy biến đó, kể cả khi sinh bằng `Command` thường (không qua `child_command`).
    #[test]
    fn child_spawned_after_startup_does_not_see_password() {
        let pw = random_password();
        let out = run_self("startup_child", Some(&pw));
        assert!(said(&out, "STARTUP-GOT-PASSWORD"), "đọc được mật khẩu");
        assert!(said(&out, "GRANDCHILD-CLEAN"), "tiến trình cháu thấy biến");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&pw));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(&pw));
    }

    #[test]
    #[ignore = "tiến trình con của child_spawned_after_startup_does_not_see_password"]
    fn startup_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let got = startup_password().unwrap().expect("có biến");
        assert!(!got.is_empty());
        println!("STARTUP-GOT-PASSWORD");
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "cli::tests::startup_grandchild",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        if text.lines().any(|l| l.ends_with("GRANDCHILD-CLEAN")) {
            println!("GRANDCHILD-CLEAN");
        }
    }

    #[test]
    #[ignore = "tiến trình cháu của child_spawned_after_startup_does_not_see_password"]
    fn startup_grandchild() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        if std::env::var_os(tos_win::PACKAGE_PASSWORD_ENV).is_none() {
            println!("GRANDCHILD-CLEAN");
        }
    }

    /// Không có biến → `None`; biến rỗng vẫn được trả (lệnh dùng nó báo mã 2).
    #[test]
    fn startup_without_password_is_none() {
        let out = run_self("startup_none_child", None);
        assert!(said(&out, "STARTUP-NONE"));
    }

    #[test]
    #[ignore = "tiến trình con của startup_without_password_is_none"]
    fn startup_none_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        if startup_password().unwrap().is_none() {
            println!("STARTUP-NONE");
        }
    }

    /// `--password` ở mọi lệnh có mật khẩu → mã 2, câu cố định, giá trị lỡ gõ không lọt vào lời báo.
    #[test]
    fn password_argument_is_refused_everywhere() {
        let typed = random_password();
        let cmds: [&[&str]; 5] = [
            &["export", "--to", "E:\\"],
            &["send", "--to", "may-moi"],
            &["import", "--from", "E:\\"],
            &["receive"],
            &["run", "--config", "a.toml"],
        ];
        for cmd in cmds {
            for tail in [
                vec!["--password".to_string()],
                vec!["--password".into(), typed.clone()],
                vec![format!("--password={typed}")],
            ] {
                let mut argv = vec!["tos-cli".to_string()];
                argv.extend(cmd.iter().map(|s| s.to_string()));
                argv.extend(tail.clone());
                let cli = Cli::try_parse_from(&argv).expect("cú pháp hợp lệ");
                let e = refuse_unsupported(&cli.cmd).unwrap_err();
                assert_eq!(exit_code(&e), EXIT_USAGE, "{argv:?}");
                let text = format!("{e:#}");
                assert!(text.contains("--password-file"), "{text}");
                assert!(!text.contains(&typed), "{text}");
            }
        }
    }

    /// Codex review: `--password --bi-mat` làm clap báo "đối số lạ" kèm nguyên văn; dò trước clap.
    #[test]
    fn password_is_found_before_clap() {
        let found = |v: &[&str]| password_on_command_line(v.iter().map(std::ffi::OsString::from));
        assert!(found(&["export", "--to", "E:\\", "--password"]));
        assert!(found(&["export", "--password", "--bi-mat"]));
        assert!(found(&["import", "--password=x"]));
        assert!(!found(&["import", "--password-file", "C:\\mk.txt"]));
        assert!(!found(&["scan"]));
    }

    /// `send --base/--presync` được nhận; dùng cùng nhau là lỗi cú pháp (clap, mã 2).
    #[test]
    fn send_accepts_base_or_presync_not_both() {
        for args in [vec!["--base", "goi-nen-1"], vec!["--presync"]] {
            let mut argv = vec!["tos-cli", "send", "--to", "may-moi"];
            argv.extend(&args);
            let cli = Cli::try_parse_from(&argv).expect("cú pháp hợp lệ");
            refuse_unsupported(&cli.cmd).unwrap();
        }
        let both = [
            "tos-cli",
            "send",
            "--to",
            "may-moi",
            "--presync",
            "--base",
            "x",
        ];
        assert!(Cli::try_parse_from(both).is_err());
    }
}
