//! Test `tos-cli run` (P6-5, ADR 0017) không cần admin: máy cũ/máy mới là thư mục tạm.

#![cfg(windows)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use tos_cli::config::Role;
use tos_cli::run::{RunArgs, run};
use tos_cli::secret::Secrets;
use tos_cli::target::test_target;
use tos_cli::{EXIT_ERROR, EXIT_USAGE, Env, TestMachine, exit_code};
use tos_core::TargetUser;
use tos_model::{Sid, UserProfile};
use zeroize::Zeroizing;

/// Mật khẩu thử ngẫu nhiên, sinh lúc chạy (không có mật khẩu cố định trong mã).
fn random_password() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    /// Thư mục gói (ổ rời).
    usb: PathBuf,
    machine: TestMachine,
    /// Mật khẩu gói thử, sinh lúc chạy; `env` đưa vào như biến `TOS_PACKAGE_PASSWORD` đã lấy ở đầu `main`.
    password: String,
}

fn lab() -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let (src, dst, usb) = (
        root.join("src").join("olduser"),
        root.join("dst").join("newuser"),
        root.join("usb"),
    );
    for (rel, data) in [
        (r"Documents\a.txt", "tài liệu"),
        (r"Desktop\b.txt", "desktop"),
    ] {
        let p = src.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    fs::create_dir_all(dst.join("Documents")).unwrap();
    fs::create_dir_all(&usb).unwrap();
    let (sid, _) = tos_core::win::current_user().unwrap();
    let drive = root.to_str().unwrap().chars().next().unwrap();
    let machine = TestMachine {
        source_users: vec![UserProfile {
            sid: sid.clone(),
            account: r"MAY-CU\olduser".into(),
            profile_dir: src.to_string_lossy().into_owned(),
            is_domain: false,
        }],
        target: test_target(
            vec![TargetUser {
                account: r"MAY-MOI\newuser".into(),
                sid: Sid(sid.0),
                profile_dir: Some(dst.to_string_lossy().into_owned()),
            }],
            drive.to_ascii_uppercase(),
        ),
        vss: false,
        stop_after: None,
        collectors: vec![],
        appliers: vec![],
        cloud: vec![],
        signed_in: vec![],
        real_data_root: false,
    };
    Lab {
        _tmp: tmp,
        root,
        usb,
        machine,
        password: random_password(),
    }
}

/// `Env` thử mà mọi câu hỏi bàn phím đều làm test hỏng: chạy không người không được hỏi.
fn env(lab: &Lab, data: &str) -> Env {
    Env {
        data_dir: lab.root.join(data),
        test: Some(lab.machine.clone()),
        ask: Box::new(|q| panic!("không được hỏi bàn phím: {q}")),
        warn: Box::new(|_| {}),
        log: Box::new(|_| {}),
        secrets: Secrets {
            from_env: Some(Zeroizing::new(lab.password.clone())),
            prompt: Some(Box::new(|q| panic!("không được hỏi mật khẩu: {q}"))),
            ..Secrets::default()
        },
    }
}

/// Như [`env`] nhưng không có biến mật khẩu (dùng `password_file` hoặc gói không mã hóa).
fn env_without_password(lab: &Lab, data: &str) -> Env {
    let mut e = env(lab, data);
    e.secrets.from_env = None;
    e
}

/// File cấu hình cho cả hai máy, `extra` nối vào cuối.
fn config(lab: &Lab, extra: &str) -> PathBuf {
    let p = lab.root.join("ke-toan.toml");
    let body = format!(
        "version = 1\nunattended = true\n[source]\nmode = \"export\"\nto = '{usb}'\n\
         [target]\nmode = \"import\"\nfrom = '{usb}'\n[target.user_map]\nolduser = \"newuser\"\n\
         [report]\ndir = '{rep}'\n{extra}",
        usb = lab.usb.display(),
        rep = lab.root.join("it-bao-cao").display(),
    );
    fs::write(&p, body).unwrap();
    p
}

fn args(cfg: &Path, role: Role) -> RunArgs {
    RunArgs {
        config: cfg.to_path_buf(),
        role: Some(role),
        ..RunArgs::default()
    }
}

fn no_ready() -> impl FnMut(std::net::SocketAddr) {
    |_| panic!("không nghe mạng")
}

fn all_paths(dir: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p.clone());
            }
            out.insert(p);
        }
    }
    out
}

const SUMMARY_KEYS: [&str; 10] = [
    "exit_code",
    "items_failed",
    "items_ok",
    "items_skipped",
    "manual_tasks",
    "mode",
    "package_id",
    "report_path",
    "role",
    "version",
];

fn read_summary(p: &Path) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys, SUMMARY_KEYS,
        "chỉ các trường tóm tắt, không manifest/payload"
    );
    v
}

/// Máy cũ xuất theo file cấu hình, máy mới nhập không người: không hỏi, tóm tắt và báo cáo đúng chỗ.
#[test]
fn unattended_export_then_import_with_summary_and_report_copy() {
    let lab = lab();
    let cfg = config(&lab, "");
    let mut a = args(&cfg, Role::Source);
    a.summary_json = Some("tom-tat.json".into());
    run(&mut env(&lab, "src-data"), &a, &mut no_ready()).unwrap();

    let pkgs: Vec<PathBuf> = fs::read_dir(&lab.usb)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(pkgs.len(), 1, "chỉ thư mục gói trong ổ rời: {pkgs:?}");
    let id = pkgs[0].file_name().unwrap().to_str().unwrap().to_string();
    let s = read_summary(&pkgs[0].join("tom-tat.json"));
    assert_eq!(s["exit_code"], 0);
    assert_eq!(s["role"], "source");
    assert_eq!(s["mode"], "export");
    assert_eq!(s["package_id"], id.as_str());
    assert!(s["items_ok"].is_null(), "máy cũ không có báo cáo áp");
    assert!(
        !lab.root.join("src-data").exists(),
        "máy cũ không ghi dữ liệu"
    );

    let summary = lab.root.join("ket-qua.json");
    let mut a = args(&cfg, Role::Target);
    a.summary_json = Some(summary.clone());
    run(&mut env(&lab, "dst-data"), &a, &mut no_ready()).unwrap();
    assert_eq!(
        fs::read_to_string(lab.root.join(r"dst\newuser\Documents\a.txt")).unwrap(),
        "tài liệu"
    );
    let s = read_summary(&summary);
    assert_eq!(s["exit_code"], 0);
    assert_eq!(s["role"], "target");
    assert_eq!(s["mode"], "import");
    assert_eq!(s["package_id"], id.as_str());
    assert!(s["items_ok"].as_u64().unwrap() > 0);
    assert_eq!(s["items_failed"], 0);
    assert!(s["report_path"].as_str().unwrap().ends_with("report.html"));
    for f in ["report.json", "report.html"] {
        assert!(
            lab.root.join("it-bao-cao").join(&id).join(f).is_file(),
            "{f}"
        );
    }
}

/// Lệnh lỗi vẫn ghi tóm tắt ở máy mới, kèm mã thoát.
#[test]
fn failed_import_still_writes_summary() {
    let lab = lab();
    let cfg = config(&lab, "");
    let summary = lab.root.join("ket-qua.json");
    let mut a = args(&cfg, Role::Target);
    a.summary_json = Some(summary.clone());
    let e = run(&mut env(&lab, "dst-data"), &a, &mut no_ready()).unwrap_err();
    assert_eq!(exit_code(&e), EXIT_ERROR, "ổ rời chưa có gói: {e:#}");
    let s = read_summary(&summary);
    assert_eq!(s["exit_code"], EXIT_ERROR);
    assert!(s["package_id"].is_null());
}

/// `--dry-run` ở máy cũ chỉ quét: không tạo gì trong ổ rời, không ghi dữ liệu.
#[test]
fn dry_run_source_writes_nothing() {
    let lab = lab();
    let cfg = config(&lab, "");
    let before = all_paths(&lab.root);
    let mut a = args(&cfg, Role::Source);
    a.dry_run = true;
    run(&mut env(&lab, "src-data"), &a, &mut no_ready()).unwrap();
    assert_eq!(all_paths(&lab.root), before);
}

/// Đóng gói thật vào ổ rời; trả mã gói.
fn export_package(lab: &Lab, cfg: &Path) -> String {
    let before: BTreeSet<PathBuf> = fs::read_dir(&lab.usb)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    run(
        &mut env(lab, "src-data"),
        &args(cfg, Role::Source),
        &mut no_ready(),
    )
    .unwrap();
    let mut new: Vec<PathBuf> = fs::read_dir(&lab.usb)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| !before.contains(p))
        .collect();
    assert_eq!(new.len(), 1);
    new.remove(0)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

/// `--dry-run` ở máy mới: đọc gói và kiểm tra trước, không tạo journal, không ghi file nào trên
/// máy đích (kể cả nhật ký), không hỏi.
#[test]
fn dry_run_import_writes_nothing_on_target() {
    let lab = lab();
    let cfg = config(&lab, "");
    export_package(&lab, &cfg);
    let before = all_paths(&lab.root);
    let logs = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let mut e = env(&lab, "dst-data");
    let l = logs.clone();
    e.log = Box::new(move |f| l.lock().unwrap().push(f.map(Path::to_path_buf)));
    let mut a = args(&cfg, Role::Target);
    a.dry_run = true;
    run(&mut e, &a, &mut no_ready()).unwrap();
    assert_eq!(all_paths(&lab.root), before, "không ghi gì");
    assert!(
        !lab.root.join("dst-data").exists(),
        "không tạo journal, báo cáo"
    );
    assert_eq!(*logs.lock().unwrap(), [None], "nhật ký chỉ ra màn hình");
}

/// Chạy thử báo trước lần chuyển dở của gói khác (mã 4), vẫn không ghi gì.
#[test]
fn dry_run_import_reports_pending_transfer() {
    let lab = lab();
    let cfg = config(&lab, "");
    export_package(&lab, &cfg);
    run(
        &mut env(&lab, "dst-data"),
        &args(&cfg, Role::Target),
        &mut no_ready(),
    )
    .unwrap();
    let second = export_package(&lab, &cfg);
    let cfg2 = lab.root.join("goi-hai.toml");
    fs::write(
        &cfg2,
        format!("version = 1\nbase = \"ke-toan.toml\"\n[target]\npackage = \"{second}\"\n"),
    )
    .unwrap();
    let before = all_paths(&lab.root);
    let mut a = args(&cfg2, Role::Target);
    a.dry_run = true;
    let err = run(&mut env(&lab, "dst-data"), &a, &mut no_ready()).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_BLOCKED, "{err:#}");
    assert!(format!("{err:#}").contains("chưa xong"), "{err:#}");
    assert_eq!(all_paths(&lab.root), before);
}

/// `--dry-run` với `receive` bị từ chối trước khi nghe mạng (mã 2).
#[test]
fn dry_run_receive_is_refused() {
    let lab = lab();
    let p = lab.root.join("nhan.toml");
    fs::write(
        &p,
        "version = 1\nrole = \"target\"\n[target]\nmode = \"receive\"\n",
    )
    .unwrap();
    let before = all_paths(&lab.root);
    let mut a = args(&p, Role::Target);
    a.dry_run = true;
    let e = run(&mut env(&lab, "dst-data"), &a, &mut no_ready()).unwrap_err();
    assert_eq!(exit_code(&e), EXIT_USAGE);
    assert_eq!(all_paths(&lab.root), before);
}

/// Tổ hợp `--summary-json` sai bị từ chối trước khi làm gì (mã 2).
#[test]
fn bad_summary_json_combinations_are_usage_errors() {
    let lab = lab();
    let cfg = config(&lab, "");
    let before = all_paths(&lab.root);
    let cases: Vec<(Role, PathBuf, bool)> = vec![
        // Máy cũ: không nhận đường dẫn (có thể nằm trên ổ của máy cũ).
        (Role::Source, lab.root.join("x.json"), false),
        (Role::Source, PathBuf::from(r"..\x.json"), false),
        (Role::Source, PathBuf::from("manifest.json"), false),
        (Role::Source, PathBuf::from("INDEX.JSON"), false),
        (Role::Source, PathBuf::from("tom-tat.txt"), false),
        // Luồng phụ NTFS của manifest.json.
        (Role::Source, PathBuf::from("manifest.json:x.json"), false),
        // Không đi cùng --dry-run.
        (Role::Target, lab.root.join("x.json"), true),
    ];
    for (role, p, dry) in cases {
        let mut a = args(&cfg, role);
        a.summary_json = Some(p.clone());
        a.dry_run = dry;
        let e = run(&mut env(&lab, "data"), &a, &mut no_ready()).unwrap_err();
        assert_eq!(exit_code(&e), EXIT_USAGE, "{p:?}: {e:#}");
    }
    // Không đi cùng send.
    let send = lab.root.join("send.toml");
    fs::write(
        &send,
        "version = 1\nrole = \"source\"\n[source]\nmode = \"send\"\nto = \"127.0.0.1:1\"\n",
    )
    .unwrap();
    let mut a = args(&send, Role::Source);
    a.summary_json = Some("x.json".into());
    let e = run(&mut env(&lab, "data"), &a, &mut no_ready()).unwrap_err();
    assert_eq!(exit_code(&e), EXIT_USAGE, "{e:#}");
    let mut after = all_paths(&lab.root);
    after.remove(&send);
    assert_eq!(after, before, "không ghi gì");
}

/// CP-7: tóm tắt và báo cáo không được ghi vào thư mục dữ liệu (kể cả khác hoa thường): mã 2, không ghi gì.
#[test]
fn summary_and_report_inside_data_dir_are_usage_errors() {
    let lab = lab();
    let before = all_paths(&lab.root);
    let cfg = config(&lab, "");
    let mut a = args(&cfg, Role::Target);
    a.summary_json = Some(lab.root.join("DATA").join("logs").join("x.json"));
    let e = run(&mut env(&lab, "data"), &a, &mut no_ready()).unwrap_err();
    assert_eq!(exit_code(&e), EXIT_USAGE, "{e:#}");
    let inside = lab.root.join("bao-cao.toml");
    let rep = lab.root.join("data").join("reports");
    fs::write(
        &inside,
        format!(
            "version = 1\nunattended = true\n[target]\nmode = \"import\"\nfrom = '{}'\n[report]\ndir = '{}'\n",
            lab.usb.display(),
            rep.display()
        ),
    )
    .unwrap();
    let e = run(
        &mut env(&lab, "data"),
        &args(&inside, Role::Target),
        &mut no_ready(),
    )
    .unwrap_err();
    assert_eq!(exit_code(&e), EXIT_USAGE, "{e:#}");
    let mut after = all_paths(&lab.root);
    after.remove(&cfg);
    after.remove(&inside);
    assert_eq!(after, before, "không ghi gì");
}

/// Lỗi cấu hình: mã 2, thông báo tiếng Việt có tên file và dòng; không làm gì.
#[test]
fn config_errors_exit_2() {
    let lab = lab();
    let cfg = config(&lab, "[apps]\ndefault = \"suggested\"\n");
    let e = run(
        &mut env(&lab, "data"),
        &args(&cfg, Role::Source),
        &mut no_ready(),
    )
    .unwrap_err();
    assert_eq!(exit_code(&e), EXIT_USAGE);
    let msg = format!("{e:#}");
    assert!(msg.contains("ke-toan.toml, dòng 13"), "{msg}");
    assert!(msg.contains("chưa hỗ trợ bảng `[apps]`"), "{msg}");
    assert_eq!(fs::read_dir(&lab.usb).unwrap().count(), 0);
}

/// Chạy không người thay câu hỏi bàn phím bằng "không" (không đọc stdin, không treo).
#[test]
fn unattended_never_reads_keyboard() {
    let lab = lab();
    let cfg = config(&lab, "");
    // `env` gốc làm hỏng test nếu bị hỏi. Lệnh lỗi (chưa có gói) nhưng `ask` đã được thay.
    let mut e = env(&lab, "data");
    let _ = run(&mut e, &args(&cfg, Role::Target), &mut no_ready());
    assert!(
        !(e.ask)("Bắt đầu chép vào máy này?"),
        "câu hỏi khi không người = không"
    );
}

/// Mọi file dưới `dir` (trừ `skip`) không chứa `secret` (UTF-8 hay UTF-16LE).
fn assert_nowhere(dir: &Path, secret: &str, skip: &Path) {
    let utf16: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p != skip {
                let data = fs::read(&p).unwrap();
                for needle in [secret.as_bytes(), &utf16[..]] {
                    assert!(
                        !data.windows(needle.len()).any(|w| w == needle),
                        "lộ mật khẩu trong {}",
                        p.display()
                    );
                }
                seen += 1;
            }
        }
    }
    assert!(seen > 5, "phải đã quét gói, báo cáo, nhật ký, tóm tắt");
}

/// ADR 0015 tiêu chí P6-2c: chạy không người với `password_file` (bỏ đúng một xuống dòng); gói mã hóa; tóm tắt,
/// nhật ký, báo cáo, gói không chứa mật khẩu.
#[test]
fn summary_and_logs_never_contain_password() {
    let lab = lab();
    let pw_file = lab.root.join("mk.txt");
    fs::write(&pw_file, format!("{}\r\n", lab.password)).unwrap();
    let cfg = config(&lab, "[package]\npassword_file = 'mk.txt'\n");
    // Nhật ký thật (`tracing` ra file); chỉ test này của file mở log toàn cục.
    let real_log = || -> tos_cli::OpenLog {
        Box::new(|f| {
            if let Some(f) = f {
                let _ = tos_core::init_file_log(f, false);
            }
            tracing::info!("tos-cli start");
        })
    };
    let mut src = env_without_password(&lab, "src-data");
    src.log = real_log();
    let mut a = args(&cfg, Role::Source);
    a.summary_json = Some("tom-tat.json".into());
    run(&mut src, &a, &mut no_ready()).unwrap();
    let pkg = fs::read_dir(&lab.usb)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let manifest = fs::read(pkg.join("manifest.json")).unwrap();
    assert!(tos_package::is_encrypted_blob(&manifest), "gói phải mã hóa");

    let mut dst = env_without_password(&lab, "dst-data");
    dst.log = real_log();
    let mut a = args(&cfg, Role::Target);
    a.summary_json = Some(lab.root.join("ket-qua.json"));
    run(&mut dst, &a, &mut no_ready()).unwrap();
    assert_eq!(read_summary(&lab.root.join("ket-qua.json"))["exit_code"], 0);
    assert_eq!(
        fs::read_to_string(lab.root.join(r"dst\newuser\Documents\a.txt")).unwrap(),
        "tài liệu"
    );
    assert_nowhere(&lab.root, &lab.password, &pw_file);
}

/// ADR 0015 tiêu chí P6-2c: `require_encrypted` + gói rõ → mã 9, không hỏi (`env` hỏng nếu bị hỏi); chạy không
/// người không có `require_encrypted` cũng vậy. Không chép gì.
#[test]
fn plain_package_is_refused_unattended_with_exit_9() {
    let lab = lab();
    let plain = config(&lab, "[package]\nencrypt = false\n");
    run(
        &mut env_without_password(&lab, "src-data"),
        &args(&plain, Role::Source),
        &mut no_ready(),
    )
    .unwrap();
    let pkg = fs::read_dir(&lab.usb)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(!tos_package::is_encrypted_blob(
        &fs::read(pkg.join("manifest.json")).unwrap()
    ));
    for extra in ["[package]\nrequire_encrypted = true\n", ""] {
        let cfg = config(&lab, extra);
        let e = run(
            &mut env(&lab, "dst-data"),
            &args(&cfg, Role::Target),
            &mut no_ready(),
        )
        .unwrap_err();
        assert_eq!(exit_code(&e), tos_cli::EXIT_BAD_PACKAGE, "{extra}: {e:#}");
        assert!(format!("{e:#}").contains("KHÔNG mã hóa"), "{e:#}");
        assert!(!lab.root.join(r"dst\newuser\Documents\a.txt").exists());
    }
}

/// Chạy không người: sai mật khẩu dừng ở lần đầu, mã 7 (không phải 9), không chép gì.
#[test]
fn unattended_wrong_password_is_exit_7() {
    let lab = lab();
    let cfg = config(&lab, "");
    export_package(&lab, &cfg);
    let mut e = env(&lab, "dst-data");
    e.secrets.from_env = Some(Zeroizing::new(random_password()));
    let err = run(&mut e, &args(&cfg, Role::Target), &mut no_ready()).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_PASSWORD, "{err:#}");
    assert!(!lab.root.join(r"dst\newuser\Documents\a.txt").exists());
    // Gốc dữ liệu (CP-7) tạo `journal` rỗng; journal chưa mở.
    assert!(empty_dir(&lab.root.join(r"dst-data\journal")));
}

/// File mật khẩu và biến môi trường cùng lúc → mã 2 trước khi ghi gì; `encrypt = false` + biến → mã 2.
#[test]
fn password_file_and_env_together_is_exit_2() {
    let lab = lab();
    fs::write(lab.root.join("mk.txt"), &lab.password).unwrap();
    for extra in [
        "[package]\npassword_file = 'mk.txt'\n",
        "[package]\nencrypt = false\n",
    ] {
        let cfg = config(&lab, extra);
        let e = run(
            &mut env(&lab, "src-data"),
            &args(&cfg, Role::Source),
            &mut no_ready(),
        )
        .unwrap_err();
        assert_eq!(exit_code(&e), EXIT_USAGE, "{extra}: {e:#}");
        assert!(!format!("{e:#}").contains(&lab.password));
        assert_eq!(fs::read_dir(&lab.usb).unwrap().count(), 0, "không ghi gì");
    }
}

/// Chạy thử có người với gói rõ: không hỏi câu "KHÔNG mã hóa" (`env` hỏng nếu bị hỏi), không ghi gì.
#[test]
fn dry_run_plain_package_does_not_ask() {
    let lab = lab();
    let plain = config(&lab, "[package]\nencrypt = false\n");
    run(
        &mut env_without_password(&lab, "src-data"),
        &args(&plain, Role::Source),
        &mut no_ready(),
    )
    .unwrap();
    let cfg = lab.root.join("co-nguoi.toml");
    fs::write(
        &cfg,
        "version = 1\nbase = \"ke-toan.toml\"\nunattended = false\n",
    )
    .unwrap();
    let before = all_paths(&lab.root);
    let mut a = args(&cfg, Role::Target);
    a.dry_run = true;
    run(
        &mut env_without_password(&lab, "dst-data"),
        &a,
        &mut no_ready(),
    )
    .unwrap();
    assert_eq!(all_paths(&lab.root), before, "không ghi gì");
}

/// Thư mục chưa có, hoặc có mà rỗng.
fn empty_dir(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |mut d| d.next().is_none())
}
