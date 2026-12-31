//! `tos-cli run --config <file.toml>`: chạy một lệnh theo file cấu hình, cho IT (P6-5, ADR 0017).
//!
//! Gọi đúng các hàm của lệnh con ([`source::export`], [`target::import`]...), không có đường chạy
//! thứ hai. Chạy không người: không đọc bàn phím; câu hỏi nào cũng thành mã 10.

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use anyhow::Result;
use tos_model::{ItemStatus, Report};

use crate::config::{self, Job, Role, RunConfig};
use crate::{
    EXIT_DECLINED, EXIT_ERROR, EXIT_NEEDS_HUMAN, EXIT_USAGE, Env, exit_code, fail, source, target,
};

/// Tham số của `tos-cli run`.
#[derive(Clone, Debug, Default)]
pub struct RunArgs {
    pub config: PathBuf,
    /// Ghi đè `role` trong file (một mẫu phòng ban cho cả hai máy).
    pub role: Option<Role>,
    /// Bật chạy không người (chỉ bật, không tắt được `unattended = true` của file).
    pub non_interactive: bool,
    /// Kiểm cấu hình và quét, không ghi gì.
    pub dry_run: bool,
    /// File JSON tóm tắt kết quả (ADR 0017).
    pub summary_json: Option<PathBuf>,
    /// `--presync`/`--base`: ghi đè cả bảng `[transfer]` của file (ADR 0017 mục 5).
    pub send: source::SendMode,
}

/// Tên file của gói (máy cũ không được ghi đè chúng bằng file tóm tắt).
const PACKAGE_NAMES: [&str; 4] = [
    tos_package::MANIFEST,
    tos_package::INDEX,
    tos_transport::file::RECEIVED_LOG,
    "tos-export.log",
];

/// Nơi ghi file tóm tắt.
enum SummaryOut {
    /// Máy mới: đường dẫn bất kỳ.
    Path(PathBuf),
    /// Máy cũ: tên file trong thư mục gói vừa xuất (`to`).
    InPackage { to: PathBuf, name: String },
}

/// Kết quả rút ra sau khi chạy, cho file tóm tắt.
#[derive(Default)]
struct Outcome {
    package_id: Option<String>,
    report: Option<Report>,
    report_path: Option<PathBuf>,
}

/// `ready(địa chỉ đang nghe)`: như [`target::receive`].
pub fn run(env: &mut Env, args: &RunArgs, ready: &mut dyn FnMut(SocketAddr)) -> Result<()> {
    let cfg = config::load_with(&args.config, args.role, args.non_interactive, &args.send)
        .map_err(|e| fail(EXIT_USAGE, e.to_string()))?;
    let summary = summary_out(&cfg, args)?;
    // CP-7: không ghi tóm tắt hay chép báo cáo vào cây dữ liệu (`%ProgramData%\TransferOS`): cây đó chỉ do
    // `open_data_root` tạo; nếu nó sai quyền hay là liên kết thì tos-cli dừng mã 11 nhưng vẫn ghi tóm tắt.
    let in_data = |p: &Path| inside_data_dir(&env.data_dir, p);
    if matches!(&summary, Some(SummaryOut::Path(p)) if in_data(p))
        || cfg.report_dir.as_deref().is_some_and(in_data)
    {
        return Err(fail(
            EXIT_USAGE,
            "--summary-json và [report] dir không được nằm trong thư mục dữ liệu %ProgramData%\\TransferOS; \
             chọn thư mục khác",
        ));
    }
    if args.dry_run && matches!(cfg.job, Job::Receive { .. }) {
        return Err(fail(
            EXIT_USAGE,
            "chạy thử (--dry-run) trên máy mới chỉ dùng với `mode = \"import\"`: nhận gói qua mạng là \
             ghi lên máy này",
        ));
    }
    // `[package]` (P6-2c): file mật khẩu, mã hóa, đòi gói mã hóa. Chạy không người: không hỏi mật khẩu bàn phím.
    env.secrets.file = cfg.package.password_file.clone();
    env.secrets.no_encrypt = !cfg.package.encrypt;
    env.secrets.require_encrypted = cfg.package.require_encrypted;
    env.secrets.unattended = cfg.unattended;
    if cfg.unattended {
        env.secrets.prompt = None;
    }
    let asked = Arc::new(AtomicBool::new(false));
    if cfg.unattended {
        let flag = asked.clone();
        env.ask = Box::new(move |q| {
            flag.store(true, Ordering::SeqCst);
            eprintln!(
                "Đang chạy tự động nên không ai trả lời câu hỏi \"{q}\"; tos-cli coi như trả lời \"không\"."
            );
            false
        });
        if matches!(cfg.job, Job::Import { .. }) {
            println!("Chạy tự động: chép luôn, không hỏi lại (file cấu hình đã đồng ý).");
        }
    }
    let started = SystemTime::now();
    let before = match &cfg.job {
        Job::Export { to, .. } => finished_packages(to),
        _ => BTreeSet::new(),
    };
    let result = dispatch(env, &cfg, args.dry_run, ready)
        .map_err(|e| needs_human(e, asked.load(Ordering::SeqCst)));
    if args.dry_run {
        return result;
    }
    let outcome = match &cfg.job {
        Job::Export { to, .. } => Outcome {
            package_id: new_package(&before, to),
            ..Outcome::default()
        },
        Job::Send { .. } => Outcome::default(),
        Job::Import { from, package, .. } => target_outcome(
            env,
            started,
            Some(import_package_id(from, package.as_deref())),
        ),
        Job::Receive { .. } => target_outcome(env, started, None),
    };
    if let (Some(dir), Some(id)) = (&cfg.report_dir, &outcome.package_id)
        && let Err(e) = copy_report(env, id, dir)
    {
        eprintln!(
            "Cảnh báo: không chép được báo cáo vào {}: {e:#}",
            dir.display()
        );
    }
    let Some(out) = summary else {
        return result;
    };
    let code = result.as_ref().map_or_else(exit_code, |()| 0);
    match write_summary(env, &out, &cfg, code, &outcome) {
        Ok(()) => result,
        Err(e) if result.is_ok() => Err(e),
        Err(e) => {
            eprintln!("Cảnh báo: {e:#}");
            result
        }
    }
}

/// Đang chạy không người mà lệnh dừng vì câu hỏi bị trả lời "không" → mã 10 thay cho mã 5. Lời
/// khuyên tách khỏi lý do gốc: lý do gốc nằm riêng một dòng "Lý do: …".
fn needs_human(e: anyhow::Error, asked: bool) -> anyhow::Error {
    if asked && exit_code(&e) == EXIT_DECLINED {
        fail(
            EXIT_NEEDS_HUMAN,
            format!(
                "tos-cli cần hỏi người dùng nhưng đang chạy tự động nên đã dừng; chưa thay đổi gì \
                 trên máy này. Muốn trả lời câu hỏi thì chạy lại bằng tay (bỏ --non-interactive và \
                 unattended = true).\nLý do: {e:#}"
            ),
        )
    } else {
        e
    }
}

fn dispatch(
    env: &mut Env,
    cfg: &RunConfig,
    dry_run: bool,
    ready: &mut dyn FnMut(SocketAddr),
) -> Result<()> {
    match &cfg.job {
        Job::Export { to, users, mode } if dry_run => source::export_check(env, to, users, mode),
        Job::Send { users, .. } if dry_run => source::scan(env, users),
        Job::Export { to, users, mode } => source::export_with(env, to, users, mode),
        Job::Send {
            to,
            users,
            retry,
            resume,
            mode,
        } => source::send_with(env, to, users, *retry, resume.as_deref(), mode),
        Job::Import {
            from,
            package,
            opts,
        } => {
            let opts = target::ApplyOpts {
                dry_run,
                ..opts.clone()
            };
            target::import(env, from, package.as_deref(), &opts)
        }
        Job::Receive { port, opts } => target::receive(
            env,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, *port)),
            opts,
            ready,
        ),
    }
}

/// Kiểm `--summary-json` trước khi chạy (ADR 0017).
fn summary_out(cfg: &RunConfig, args: &RunArgs) -> Result<Option<SummaryOut>> {
    let Some(p) = &args.summary_json else {
        return Ok(None);
    };
    if args.dry_run {
        return Err(fail(EXIT_USAGE, "--summary-json không dùng cùng --dry-run"));
    }
    match &cfg.job {
        Job::Send { .. } => Err(fail(
            EXIT_USAGE,
            "--summary-json không dùng với send: máy cũ chỉ được đọc và gửi qua mạng không có thư mục gói",
        )),
        Job::Export { to, .. } => {
            let mut parts = p.components();
            let name = match (parts.next(), parts.next()) {
                (Some(Component::Normal(n)), None) => n.to_str().map(str::to_owned),
                _ => None,
            };
            // Chỉ chữ, số, `.`, `_`, `-`: không thư mục, không `:` (luồng phụ NTFS của file khác).
            let ok = name.as_deref().is_some_and(|n| {
                n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    && n.to_ascii_lowercase().ends_with(".json")
                    && !PACKAGE_NAMES.iter().any(|b| b.eq_ignore_ascii_case(n))
            });
            match name {
                Some(name) if ok => Ok(Some(SummaryOut::InPackage {
                    to: to.clone(),
                    name,
                })),
                _ => Err(fail(
                    EXIT_USAGE,
                    "trên máy cũ, --summary-json chỉ nhận tên file, không nhận đường dẫn (ví dụ \
                     tom-tat.json; chỉ dùng chữ, số, dấu chấm, gạch nối; không trùng manifest.json, \
                     index.json). File được ghi vào thư mục gói trên ổ rời.",
                )),
            }
        }
        Job::Import { .. } | Job::Receive { .. } => Ok(Some(SummaryOut::Path(p.clone()))),
    }
}

/// `p` nằm trong `data_dir` (hay là chính nó), so theo chữ sau khi thành đường tuyệt đối, không phân biệt hoa
/// thường. Không giải được thì coi như nằm trong (từ chối).
fn inside_data_dir(data_dir: &Path, p: &Path) -> bool {
    let parts = |p: &Path| {
        std::path::absolute(p).ok().map(|a| {
            a.components()
                .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
                .collect::<Vec<_>>()
        })
    };
    match (parts(p), parts(data_dir)) {
        (Some(p), Some(d)) => p.starts_with(&d),
        _ => true,
    }
}

/// Thư mục gói đã đóng xong (có `manifest.json`) trong `to`.
fn finished_packages(to: &Path) -> BTreeSet<String> {
    fs::read_dir(to)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join(tos_package::MANIFEST).is_file())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| tos_transport::file::check_package_id(n).is_ok())
        .collect()
}

/// Gói vừa đóng xong trong lần chạy này: đúng một gói mới có `manifest.json`.
fn new_package(before: &BTreeSet<String>, to: &Path) -> Option<String> {
    let mut new: Vec<String> = finished_packages(to)
        .into_iter()
        .filter(|n| !before.contains(n))
        .collect();
    (new.len() == 1).then(|| new.remove(0))
}

/// Mã gói `import` sẽ mở, theo cùng quy tắc với `import --from`: `package` nếu có; `from` là thư
/// mục gói; hoặc đúng một thư mục gói trong `from`. `None` = không xác định được.
fn import_package_id(from: &Path, package: Option<&str>) -> Option<String> {
    if let Some(id) = package {
        return Some(id.to_ascii_lowercase());
    }
    let is_pkg = |d: &Path| d.join(tos_package::MANIFEST).is_file();
    if is_pkg(from) {
        return from.file_name()?.to_str().map(str::to_ascii_lowercase);
    }
    let mut found: Vec<String> = fs::read_dir(from)
        .ok()?
        .flatten()
        .filter(|e| is_pkg(&e.path()))
        .filter_map(|e| e.file_name().to_str().map(str::to_ascii_lowercase))
        .collect();
    (found.len() == 1).then(|| found.remove(0))
}

/// Máy mới: báo cáo do lần chạy này ghi (`started_unix` không sớm hơn lúc bắt đầu); `import` còn
/// phải đúng mã gói đã mở. Không có thì để trống, không lấy báo cáo của lần khác.
fn target_outcome(env: &Env, started: SystemTime, import: Option<Option<String>>) -> Outcome {
    let since = started
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let reports = fs::read_dir(env.reports_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let dir = e.path();
            let report: Report =
                serde_json::from_slice(&fs::read(dir.join("report.json")).ok()?).ok()?;
            (report.started_unix >= since).then_some((dir, report))
        })
        .filter(|(_, r)| match &import {
            Some(Some(id)) => r.package_id.eq_ignore_ascii_case(id),
            Some(None) => false,
            None => true,
        });
    let Some((dir, report)) = reports.max_by_key(|(_, r)| r.started_unix) else {
        return Outcome::default();
    };
    Outcome {
        package_id: Some(report.package_id.clone()),
        report_path: Some(dir.join("report.html")),
        report: Some(report),
    }
}

/// Chép `report.json`, `report.html` của gói vào `<dir>\<mã gói>\`.
fn copy_report(env: &Env, id: &str, dir: &Path) -> Result<()> {
    tos_transport::file::check_package_id(id)?;
    let from = env.reports_dir().join(id);
    let to = dir.join(id);
    fs::create_dir_all(&to)?;
    for f in ["report.json", "report.html"] {
        fs::copy(from.join(f), to.join(f))?;
    }
    println!("Đã chép báo cáo vào {}", to.display());
    Ok(())
}

fn write_summary(
    env: &Env,
    out: &SummaryOut,
    cfg: &RunConfig,
    code: i32,
    o: &Outcome,
) -> Result<()> {
    let (path, new_file) = match out {
        SummaryOut::Path(p) => (p.clone(), false),
        // Máy cũ: chỉ ghi vào gói vừa đóng xong trong lần chạy này.
        SummaryOut::InPackage { to, name } => match &o.package_id {
            Some(id) => (
                package_dir_on_removable(env, &to.join(id))?.join(name),
                true,
            ),
            None => {
                return Err(fail(
                    EXIT_ERROR,
                    "không ghi file tóm tắt: chưa có gói nào đóng xong trên ổ rời (máy cũ chỉ được đọc)",
                ));
            }
        },
    };
    let count = |s| {
        o.report
            .as_ref()
            .map(|r| r.results.iter().filter(|x| x.status == s).count())
    };
    let json = serde_json::json!({
        "version": 1,
        "exit_code": code,
        "role": cfg.role.as_str(),
        "mode": cfg.job.mode(),
        "package_id": o.package_id,
        "items_ok": count(ItemStatus::Done),
        "items_failed": count(ItemStatus::Failed),
        "items_skipped": count(ItemStatus::Skipped),
        "manual_tasks": o.report.as_ref().map(|r| r.manual_tasks.len()),
        "report_path": o.report_path.as_ref().map(|p| p.display().to_string()),
    });
    let body = serde_json::to_vec_pretty(&json)?;
    let write = || -> std::io::Result<()> {
        if new_file {
            // Máy cũ: tạo mới, không đi theo file/liên kết có sẵn cùng tên.
            use std::io::Write;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?
                .write_all(&body)
        } else {
            fs::write(&path, &body)
        }
    };
    write().map_err(|e| {
        fail(
            EXIT_ERROR,
            format!("không ghi được file tóm tắt {}: {e}", path.display()),
        )
    })
}

/// Máy cũ chỉ được đọc: thư mục gói phải là thư mục thật (không phải junction/symlink) và, trên
/// máy thật, không nằm trên ổ hệ thống sau khi giải mọi liên kết trên đường dẫn.
fn package_dir_on_removable(env: &Env, dir: &Path) -> Result<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let refuse = || {
        fail(
            EXIT_ERROR,
            "không ghi file tóm tắt: thư mục gói là đường tắt (junction/symlink) hoặc nằm trên ổ hệ \
             thống của máy cũ. Chọn thư mục trên ổ rời thật",
        )
    };
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refuse());
    }
    if env.test.is_none() {
        let real = fs::canonicalize(dir)?;
        let letter = |p: &Path| {
            p.to_str()?
                .trim_start_matches(r"\\?\")
                .chars()
                .next()
                .map(|c| c.to_ascii_uppercase())
        };
        let system = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| letter(Path::new(&s)));
        if letter(&real).is_none() || letter(&real) == system {
            return Err(refuse());
        }
    }
    Ok(dir.to_path_buf())
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod tests;
