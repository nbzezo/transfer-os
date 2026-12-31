//! Gói mã hóa qua `tos-cli` (P6-2c; ADR 0015 mục 7 và "Tiêu chí của P6-2c"), không cần admin: hồ sơ nguồn/đích là
//! thư mục tạm (`TestMachine`). Mật khẩu thử sinh lúc chạy, không có mật khẩu cố định trong mã.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use tos_cli::secret::{NO_RECOVERY, Prompt, Secrets};
use tos_cli::target::{ASK_PLAIN_PACKAGE, ApplyOpts, test_target};
use tos_cli::{
    EXIT_BAD_PACKAGE, EXIT_DECLINED, EXIT_PARTIAL, EXIT_PASSWORD, Env, PACKAGE_UNENCRYPTED_WARNING,
    TestMachine, exit_code, source, target,
};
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
    src: PathBuf,
    dst: PathBuf,
    usb: PathBuf,
    machine: TestMachine,
    password: String,
}

/// Máy cũ `olduser` → máy mới `olduser` (cùng SID: user chạy test). `big`: thêm một file cỡ một khối
/// (`CHUNK_SIZE`) đứng giữa (theo tên), để `a.txt` nằm trọn khối đầu còn `z-cuoi.txt` nằm ở khối sau.
fn lab(big: bool) -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let (src, dst, usb) = (
        root.join("src").join("olduser"),
        root.join("dst").join("olduser"),
        root.join("usb"),
    );
    let w = |rel: &str, data: &[u8]| {
        let p = src.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    };
    w(r"Documents\a.txt", "tài liệu".as_bytes());
    w(r"Documents\sub\b.bin", &[7u8; 100_000]);
    fs::create_dir_all(src.join(r"Documents\rỗng")).unwrap();
    if big {
        w(
            r"Documents\m-lon.bin",
            &vec![0u8; tos_package::CHUNK_SIZE as usize],
        );
    }
    w(r"Documents\z-cuoi.txt", b"file cuoi");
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
                account: r"MAY-MOI\olduser".into(),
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
        src,
        dst,
        usb,
        machine,
        password: random_password(),
    }
}

/// Câu hỏi có/không và cảnh báo đã gặp.
#[derive(Clone, Default)]
struct Seen {
    asked: Arc<Mutex<Vec<String>>>,
    warned: Arc<Mutex<Vec<String>>>,
}

impl Seen {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
    fn warned(&self) -> Vec<String> {
        self.warned.lock().unwrap().clone()
    }
}

/// `Env` thử: câu hỏi có/không trả `yes`, không có mật khẩu, không có bàn phím (gắn sau).
fn env(lab: &Lab, data: &str, seen: &Seen, yes: bool) -> Env {
    let (asked, warned) = (seen.asked.clone(), seen.warned.clone());
    Env {
        data_dir: lab.root.join(data),
        test: Some(lab.machine.clone()),
        ask: Box::new(move |q| {
            asked.lock().unwrap().push(q.to_string());
            yes
        }),
        warn: Box::new(move |m| warned.lock().unwrap().push(m.to_string())),
        log: Box::new(|_| {}),
        secrets: Secrets::default(),
    }
}

/// Như [`env`], có mật khẩu như biến `TOS_PACKAGE_PASSWORD` đã lấy ở đầu `main`.
fn env_pw(lab: &Lab, data: &str, seen: &Seen) -> Env {
    let mut e = env(lab, data, seen, true);
    e.secrets.from_env = Some(Zeroizing::new(lab.password.clone()));
    e
}

/// Bàn phím trả lần lượt `answers` (rồi hết dữ liệu vào); đếm số lần hỏi.
fn keyboard(answers: Vec<String>, count: Arc<Mutex<usize>>) -> Prompt {
    let mut it = answers.into_iter();
    Box::new(move |_| {
        *count.lock().unwrap() += 1;
        it.next().map(Zeroizing::new)
    })
}

/// Mọi file/thư mục dưới `dir` kèm nội dung.
fn tree(dir: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
            if p.is_dir() {
                stack.push(p);
                out.insert(rel, None);
            } else {
                out.insert(rel, Some(fs::read(&p).unwrap()));
            }
        }
    }
    out
}

fn the_package(lab: &Lab) -> PathBuf {
    let mut v: Vec<PathBuf> = fs::read_dir(&lab.usb)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(v.len(), 1, "{v:?}");
    v.remove(0)
}

fn is_encrypted(pkg: &Path) -> bool {
    tos_package::is_encrypted_blob(&fs::read(pkg.join("manifest.json")).unwrap())
}

fn check_transferred(lab: &Lab) {
    for f in [
        r"Documents\a.txt",
        r"Documents\sub\b.bin",
        r"Documents\z-cuoi.txt",
    ] {
        assert_eq!(
            fs::read(lab.dst.join(f)).unwrap(),
            fs::read(lab.src.join(f)).unwrap(),
            "{f}"
        );
    }
    assert!(lab.dst.join(r"Documents\rỗng").is_dir());
}

/// Xuất mặc định là gói mã hóa (không cảnh báo "chưa mã hóa", có lời dặn mất mật khẩu); nhập bằng file mật khẩu
/// (bỏ đúng một xuống dòng), không hỏi "KHÔNG mã hóa"; hoàn tác về như cũ.
#[test]
fn encrypted_export_import_rollback() {
    let lab = lab(false);
    let before = tree(&lab.dst);
    let seen = Seen::default();
    source::export(&mut env_pw(&lab, "src-data", &seen), &lab.usb, &[]).unwrap();
    assert_eq!(seen.warned(), [NO_RECOVERY]);
    let pkg = the_package(&lab);
    assert!(is_encrypted(&pkg));
    let chunks: Vec<_> = fs::read_dir(pkg.join("chunks"))
        .unwrap()
        .flatten()
        .collect();
    assert!(!chunks.is_empty());
    for c in chunks {
        assert!(tos_package::is_encrypted_blob(&fs::read(c.path()).unwrap()));
    }

    let pw_file = lab.root.join("mk.txt");
    fs::write(&pw_file, format!("{}\n", lab.password)).unwrap();
    let seen = Seen::default();
    let mut e = env(&lab, "data", &seen, true);
    e.secrets.file = Some(pw_file);
    target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    assert!(
        !seen.asked().iter().any(|q| q == ASK_PLAIN_PACKAGE),
        "gói mã hóa không hỏi câu gói rõ"
    );
    assert!(
        !seen
            .warned()
            .contains(&PACKAGE_UNENCRYPTED_WARNING.to_string())
    );
    target::rollback(&mut e, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
}

/// Sai mật khẩu → mã 7 (không phải 9), không đổi gì: biến môi trường dừng ở lần đầu; bàn phím cho 3 lần.
/// Không có mật khẩu, không có bàn phím → mã 7.
#[test]
fn wrong_password_is_exit_7_and_changes_nothing() {
    let lab = lab(false);
    let before = tree(&lab.dst);
    let seen = Seen::default();
    source::export(&mut env_pw(&lab, "src-data", &seen), &lab.usb, &[]).unwrap();
    let wrong = || random_password();

    let mut e = env(&lab, "data", &seen, true);
    e.secrets.from_env = Some(Zeroizing::new(wrong()));
    let err = target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PASSWORD, "{err:#}");

    let asked = Arc::new(Mutex::new(0));
    let mut e = env(&lab, "data", &seen, true);
    e.secrets.prompt = Some(keyboard((0..5).map(|_| wrong()).collect(), asked.clone()));
    let err = target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PASSWORD, "{err:#}");
    assert_eq!(*asked.lock().unwrap(), 3, "tối đa 3 lần sai");

    let mut e = env(&lab, "data", &seen, true);
    let err = target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PASSWORD, "{err:#}");

    assert_eq!(tree(&lab.dst), before);
    // Gốc dữ liệu (CP-7) tạo `journal` rỗng; journal chưa mở.
    assert!(
        empty_dir(&lab.root.join(r"data\journal")),
        "chưa mở journal"
    );

    // Lần thứ hai trên bàn phím đúng → nhập được.
    let mut e = env(&lab, "data", &seen, true);
    e.secrets.prompt = Some(keyboard(
        vec![wrong(), lab.password.clone()],
        Arc::new(Mutex::new(0)),
    ));
    target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
}

/// Gói rõ (`--no-encrypt`, có cảnh báo cũ): có người thì hỏi "KHÔNG mã hóa"; trả lời không → mã 5; `require_encrypted`
/// → mã 9 không hỏi. `--no-encrypt` đi cùng mật khẩu → mã 2.
#[test]
fn plain_package_asks_or_is_refused() {
    let lab = lab(false);
    let before = tree(&lab.dst);
    let seen = Seen::default();
    let mut e = env_pw(&lab, "src-data", &seen);
    e.secrets.no_encrypt = true;
    let err = source::export(&mut e, &lab.usb, &[]).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_USAGE, "{err:#}");
    assert_eq!(fs::read_dir(&lab.usb).unwrap().count(), 0);
    e.secrets.from_env = None;
    source::export(&mut e, &lab.usb, &[]).unwrap();
    assert_eq!(seen.warned(), [PACKAGE_UNENCRYPTED_WARNING]);
    assert!(!is_encrypted(&the_package(&lab)));

    let seen = Seen::default();
    // Gói rõ không cần mật khẩu, nhưng nguồn mật khẩu sai (file + biến) vẫn là mã 2, không lặng lẽ bỏ qua.
    let pw_file = lab.root.join("mk.txt");
    fs::write(&pw_file, &lab.password).unwrap();
    let mut e = env_pw(&lab, "data", &seen);
    e.secrets.file = Some(pw_file);
    let err = target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_USAGE, "{err:#}");
    assert!(seen.asked().is_empty(), "không hỏi");

    let mut e = env(&lab, "data", &seen, true);
    e.secrets.require_encrypted = true;
    let err = target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BAD_PACKAGE, "{err:#}");
    assert!(seen.asked().is_empty(), "không hỏi");

    let mut e = env(&lab, "data", &seen, false);
    let err = target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_DECLINED, "{err:#}");
    assert_eq!(seen.asked(), [ASK_PLAIN_PACKAGE]);
    assert_eq!(tree(&lab.dst), before);

    let mut e = env(&lab, "data", &seen, true);
    target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
}

/// ADR 0015 tiêu chí P6-2c: khối cuối sai thẻ sau khi các mục trước đã áp → lỗi rõ (mục lỗi, mã 6), journal đủ để
/// hoàn tác; hoàn tác chỉ dựa vào journal + bản sao trên máy đích: chạy được sau khi xóa gói.
#[test]
fn bad_tag_in_last_chunk_then_rollback_without_package() {
    let lab = lab(true);
    let before = tree(&lab.dst);
    let seen = Seen::default();
    source::export(&mut env_pw(&lab, "src-data", &seen), &lab.usb, &[]).unwrap();
    let pkg = the_package(&lab);
    let mut chunks: Vec<PathBuf> = fs::read_dir(pkg.join("chunks"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    chunks.sort();
    assert!(chunks.len() >= 2, "cần ít nhất hai khối: {chunks:?}");
    let last = chunks.last().unwrap();
    let mut blob = fs::read(last).unwrap();
    let n = blob.len();
    blob[n - 1] ^= 0x55; // thẻ xác thực nằm cuối blob
    fs::write(last, blob).unwrap();

    let mut e = env_pw(&lab, "data", &seen);
    let err = target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PARTIAL, "{err:#}");
    assert_eq!(
        fs::read(lab.dst.join(r"Documents\a.txt")).unwrap(),
        "tài liệu".as_bytes(),
        "mục ở khối trước đã áp"
    );
    assert!(!lab.dst.join(r"Documents\z-cuoi.txt").exists());
    let report = fs::read_to_string(
        lab.root
            .join(r"data\reports")
            .join(pkg.file_name().unwrap())
            .join("report.json"),
    )
    .unwrap();
    assert!(
        report.contains("Failed") || report.contains("failed"),
        "{report}"
    );

    fs::remove_dir_all(&pkg).unwrap();
    target::rollback(&mut e, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
}

/// ADR 0015 tiêu chí P6-2c: ngắt giữa lúc áp gói mã hóa rồi chạy lại → tiếp được; `rollback` → máy về như cũ.
#[test]
fn interrupted_encrypted_apply_resumes_then_rollback() {
    let mut lab = lab(false);
    let before = tree(&lab.dst);
    let seen = Seen::default();
    source::export(&mut env_pw(&lab, "src-data", &seen), &lab.usb, &[]).unwrap();
    lab.machine.stop_after = Some(3);
    let err = target::import(
        &mut env_pw(&lab, "data", &seen),
        &lab.usb,
        None,
        &ApplyOpts::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("dừng giữa lúc áp"), "{err:#}");
    assert_ne!(tree(&lab.dst), before, "phải đã áp một phần");
    lab.machine.stop_after = None;
    let mut e = env_pw(&lab, "data", &seen);
    target::import(&mut e, &lab.usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    target::rollback(&mut e, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
}

/// Gói dở khác chế độ (rõ ↔ mã hóa) không được dùng lại: lần này tạo gói mới, gói dở cũ giữ nguyên.
#[test]
fn unfinished_package_of_other_mode_is_not_resumed() {
    let lab = lab(false);
    let seen = Seen::default();
    let mut e = env(&lab, "src-data", &seen, true);
    e.secrets.no_encrypt = true;
    source::export(&mut e, &lab.usb, &[]).unwrap();
    let old = the_package(&lab);
    fs::remove_file(old.join("manifest.json")).unwrap();
    source::export(&mut env_pw(&lab, "src-data", &seen), &lab.usb, &[]).unwrap();
    let all: Vec<PathBuf> = fs::read_dir(&lab.usb)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(all.len(), 2, "{all:?}");
    let new = all.iter().find(|p| **p != old).unwrap();
    assert!(is_encrypted(new));
    assert!(!old.join("manifest.json").exists(), "gói dở cũ giữ nguyên");
}

/// Gửi mã hóa qua mạng: máy nhận không có mật khẩu → mã 7, gói giữ trong `incoming\` (`state.json` ghi mã hóa);
/// `import` từ đó với mật khẩu → áp được. Máy nhận không in cảnh báo gói chưa mã hóa; máy gửi không in gì.
#[test]
fn encrypted_send_needs_password_on_receiver() {
    let lab = lab(false);
    let (src_seen, dst_seen) = (Seen::default(), Seen::default());
    let mut dst_env = env(&lab, "dst-data", &dst_seen, true);
    let (tx, rx) = mpsc::channel();
    let receiver = std::thread::spawn(move || {
        target::receive(
            &mut dst_env,
            "127.0.0.1:0".parse().unwrap(),
            &ApplyOpts::default(),
            &mut |addr| tx.send(addr).unwrap(),
        )
    });
    let addr = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    source::send(
        &mut env_pw(&lab, "src-data", &src_seen),
        &addr.to_string(),
        &[],
        Duration::from_secs(30),
        None,
    )
    .unwrap();
    let err = receiver.join().unwrap().unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PASSWORD, "{err:#}");
    assert!(
        !dst_seen
            .warned()
            .contains(&PACKAGE_UNENCRYPTED_WARNING.to_string())
    );
    assert_eq!(src_seen.warned(), [NO_RECOVERY]);
    assert!(!lab.dst.join(r"Documents\a.txt").exists());

    let incoming = lab.root.join(r"dst-data\incoming");
    let pkg: Vec<PathBuf> = fs::read_dir(&incoming)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("manifest.json").is_file())
        .collect();
    assert_eq!(pkg.len(), 1, "gói giữ lại: {pkg:?}");
    assert!(is_encrypted(&pkg[0]));
    let id = pkg[0].file_name().unwrap().to_str().unwrap();
    let state = tos_core::received::ReceivedStore::new(&lab.root.join("dst-data"));
    match state.read(id) {
        tos_core::received::Load::Found(s) => assert!(s.encrypted),
        _ => panic!("thiếu state.json"),
    }

    let mut e = env_pw(&lab, "dst-data", &dst_seen);
    target::import(&mut e, &pkg[0], None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
}

/// ADR 0016 mục 5–6: máy mới báo gói `id` trong danh sách gói nền → `send --resume id` dừng hẳn với câu cố định, mã
/// 4, trước khi mở gói (máy nhận không nhận byte nào), không thử nối lại tới hết `--retry-minutes`.
#[test]
fn send_never_overwrites_a_base_candidate() {
    use tos_transport::NetReceiver;
    use tos_transport::net::{BaseCandidate, TargetReply};
    let lab = lab(false);
    let id = random_password(); // 32 ký tự hex: mã gói hợp lệ
    let mut receiver = NetReceiver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listed = id.to_ascii_uppercase();
    receiver.set_target_info(move |_| TargetReply {
        target: b"{}".to_vec(),
        bases: vec![BaseCandidate {
            package_id: listed.clone(),
            created_unix: 0,
            source_hostname: "MAY-CU".into(),
        }],
    });
    let addr = receiver.local_addr().unwrap();
    let incoming = lab.root.join("incoming");
    fs::create_dir_all(&incoming).unwrap();
    let dir = incoming.clone();
    // Máy nhận vẫn chờ kết nối khác sau khi máy gửi bỏ đi: không join.
    std::thread::spawn(move || {
        let _ = receiver.serve(&dir, &mut |_| true);
    });
    let seen = Seen::default();
    let mut e = env_pw(&lab, "src-data", &seen);
    let started = std::time::Instant::now();
    let err = source::send(
        &mut e,
        &addr.to_string(),
        &[],
        Duration::from_secs(600),
        Some(&id),
    )
    .unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_BLOCKED, "{err:#}");
    assert_eq!(format!("{err:#}"), source::base_in_use_line(&id));
    assert!(
        started.elapsed() < Duration::from_secs(120),
        "không thử lại"
    );
    assert!(
        !incoming.join(&id).exists(),
        "máy nhận không nhận byte nào của gói"
    );
}

/// Thư mục chưa có, hoặc có mà rỗng.
fn empty_dir(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |mut d| d.next().is_none())
}
