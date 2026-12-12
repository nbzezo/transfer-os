//! Test tích hợp không cần admin: hồ sơ nguồn/đích là thư mục tạm (`TestMachine`), cùng SID của
//! user chạy test. Kiểm export → import, send → receive qua loopback, rồi rollback về như cũ.

#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use tos_cli::secret::Secrets;
use tos_cli::target::{ApplyOpts, test_target};
use tos_cli::{
    EXIT_BLOCKED, EXIT_DATA_DIR, EXIT_DECLINED, EXIT_ERROR, EXIT_PARTIAL, Env,
    PACKAGE_UNENCRYPTED_WARNING, TestMachine, exit_code, source, target,
};
use tos_core::TargetUser;
use tos_model::{Sid, UserProfile};

const READONLY: u32 = 0x1;

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    src: PathBuf,
    dst: PathBuf,
    machine: TestMachine,
    /// Nhật ký mỗi lệnh đã mở: `Some(file)` hoặc `None` = chỉ màn hình.
    logs: Arc<Mutex<Vec<Option<PathBuf>>>>,
}

/// Máy cũ `olduser`, máy mới `dst_name`; cùng SID (user chạy test) để không cần SeRestore.
fn lab(dst_name: &str) -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let (src, dst) = (
        root.join("src").join("olduser"),
        root.join("dst").join(dst_name),
    );
    let w = |rel: &str, data: &[u8]| {
        let p = src.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    };
    w(r"Documents\a.txt", "bản máy cũ".as_bytes());
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    w(r"Documents\sub\b.bin", &big);
    fs::create_dir_all(src.join(r"Documents\sub\rỗng")).unwrap();
    w(r"Documents\ro.txt", b"chi doc");
    let ro = src.join(r"Documents\ro.txt");
    let mut perm = fs::metadata(&ro).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&ro, perm).unwrap();
    let docs = src.join("Documents");
    w(
        r"Documents\app.ini",
        format!("[x]\r\npath={}\\sub\r\n", docs.display()).as_bytes(),
    );
    w(r"Desktop\x.txt", b"desktop");
    fs::write(
        format!("{}:Zone.Identifier", src.join(r"Desktop\x.txt").display()),
        "[ZoneTransfer]\r\nZoneId=3",
    )
    .unwrap();
    w(r"Pictures\Ảnh Tết\ảnh 1.jpg", b"jpeg");
    w(r"Downloads\Thumbs.db", b"cache"); // bị loại trừ

    // Máy mới: hồ sơ có sẵn, đã có Documents\a.txt khác nội dung.
    fs::create_dir_all(dst.join("Desktop")).unwrap();
    fs::create_dir_all(dst.join("Documents")).unwrap();
    fs::write(dst.join(r"Documents\a.txt"), "bản máy mới").unwrap();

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
                account: format!(r"MAY-MOI\{dst_name}"),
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
        machine,
        logs: Arc::new(Mutex::new(vec![])),
    }
}

/// Câu hỏi đã hỏi (để lấy mã ghép đôi); luôn trả lời có.
fn env(lab: &Lab, data: &str, asked: Arc<Mutex<Vec<String>>>) -> Env {
    env_warned(lab, data, asked, Arc::new(Mutex::new(vec![])))
}

/// Như [`env`], thu thêm các cảnh báo cố định đã in (`warned`).
fn env_warned(
    lab: &Lab,
    data: &str,
    asked: Arc<Mutex<Vec<String>>>,
    warned: Arc<Mutex<Vec<String>>>,
) -> Env {
    let logs = lab.logs.clone();
    Env {
        data_dir: lab.root.join(data),
        test: Some(lab.machine.clone()),
        ask: Box::new(move |q| {
            asked.lock().unwrap().push(q.to_string());
            true
        }),
        warn: Box::new(move |m| warned.lock().unwrap().push(m.to_string())),
        // Như máy thật: nhật ký file được tạo ngay khi mở.
        log: Box::new(move |file| {
            if let Some(f) = file {
                fs::create_dir_all(f.parent().unwrap()).unwrap();
                fs::write(f, "log").unwrap();
            }
            logs.lock().unwrap().push(file.map(Path::to_path_buf));
        }),
        // Các test ở đây dùng gói không mã hóa (gói mã hóa: `tests/encrypted.rs`); nhập gói rõ được hỏi, `ask` trả lời có.
        secrets: Secrets {
            no_encrypt: true,
            ..Secrets::default()
        },
    }
}

/// Như [`env`] nhưng trả lời "không" khi được hỏi mã ghép đôi.
fn env_declining_code(lab: &Lab, data: &str, asked: Arc<Mutex<Vec<String>>>) -> Env {
    let mut e = env(lab, data, Arc::new(Mutex::new(vec![])));
    e.ask = Box::new(move |q| {
        asked.lock().unwrap().push(q.to_string());
        !q.starts_with("Mã ghép đôi")
    });
    e
}

/// Mọi đường dẫn (file và thư mục) dưới `dir`.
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

/// Chạy `receive` ở luồng riêng; trả địa chỉ đang nghe và luồng (trả lại `Env` khi xong).
fn spawn_receiver(
    mut dst_env: Env,
) -> (
    std::net::SocketAddr,
    std::thread::JoinHandle<anyhow::Result<Env>>,
) {
    let (tx, rx) = mpsc::channel();
    let h = std::thread::spawn(move || {
        target::receive(
            &mut dst_env,
            "127.0.0.1:0".parse().unwrap(),
            &ApplyOpts::default(),
            &mut |addr| tx.send(addr).unwrap(),
        )
        .map(|()| dst_env)
    });
    (rx.recv_timeout(Duration::from_secs(30)).unwrap(), h)
}

fn warnings(v: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    v.lock().unwrap().clone()
}

/// Mọi file/thư mục dưới `dir`: nội dung (cả ADS Zone.Identifier) và cờ chỉ đọc.
fn tree(dir: &Path) -> BTreeMap<String, (Option<Vec<u8>>, bool)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
            let md = fs::symlink_metadata(&p).unwrap();
            let ro = md.file_attributes() & READONLY != 0;
            if md.is_dir() {
                stack.push(p);
                out.insert(rel, (None, ro));
            } else {
                out.insert(rel, (Some(with_ads(&p)), ro));
            }
        }
    }
    out
}

/// Nội dung file kèm luồng ADS Zone.Identifier (nếu có).
fn with_ads(p: &Path) -> Vec<u8> {
    let mut data = fs::read(p).unwrap();
    if let Ok(z) = fs::read(format!("{}:Zone.Identifier", p.display())) {
        data.extend_from_slice(b"|ADS|");
        data.extend(z);
    }
    data
}

fn check_transferred(lab: &Lab) {
    let (s, d) = (&lab.src, &lab.dst);
    let read = |p: PathBuf| fs::read(p).unwrap();
    assert_eq!(read(d.join(r"Documents\a.txt")), "bản máy mới".as_bytes());
    assert_eq!(
        read(d.join(r"Documents\a (máy cũ).txt")),
        "bản máy cũ".as_bytes()
    );
    assert_eq!(
        read(d.join(r"Documents\sub\b.bin")),
        read(s.join(r"Documents\sub\b.bin"))
    );
    assert!(d.join(r"Documents\sub\rỗng").is_dir());
    let ro = fs::metadata(d.join(r"Documents\ro.txt")).unwrap();
    assert!(ro.permissions().readonly());
    let ini = String::from_utf8(read(d.join(r"Documents\app.ini"))).unwrap();
    assert!(
        ini.contains(&format!("path={}\\sub", d.join("Documents").display())),
        "{ini}"
    );
    let t = tree(d);
    assert_eq!(
        t["Desktop\\x.txt"].0.as_deref(),
        Some(&with_ads(&s.join(r"Desktop\x.txt"))[..]),
        "ADS"
    );
    assert_eq!(
        read(d.join(r"Pictures\Ảnh Tết\ảnh 1.jpg")),
        b"jpeg".to_vec()
    );
    assert!(!d.join(r"Downloads\Thumbs.db").exists());
    assert!(
        !t.keys().any(|k| k.contains("tos-part")),
        "còn file tạm: {t:?}"
    );
}

#[test]
fn export_import_rollback_with_user_rename() {
    let lab = lab("newuser");
    let before = tree(&lab.dst);
    let asked = Arc::new(Mutex::new(vec![]));
    let mut e = env(&lab, "data", asked.clone());
    let usb = lab.root.join("usb");

    source::export(&mut e, &usb, &[]).unwrap();
    let opts = ApplyOpts {
        maps: vec![("olduser".into(), "newuser".into())],
        ..Default::default()
    };
    target::import(&mut e, &usb, None, &opts).unwrap();
    check_transferred(&lab);

    // Chạy lại cùng gói: lần dở được tiếp tục, không tạo bản trùng.
    let after = tree(&lab.dst);
    target::import(&mut e, &usb, None, &opts).unwrap();
    assert_eq!(tree(&lab.dst), after);
    target::report(&mut e, None).unwrap();

    // Gói khác khi lần trước chưa xong: từ chối, không đụng máy.
    let usb2 = lab.root.join("usb2");
    source::export(&mut e, &usb2, &[]).unwrap();
    let err = target::import(&mut e, &usb2, None, &opts).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BLOCKED, "{err:#}");

    target::rollback(&mut e, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
    target::rollback(&mut e, true).unwrap(); // không còn gì: vô hại

    // Ánh xạ sai user → lỗi trước khi đụng máy.
    let bad = ApplyOpts {
        maps: vec![("khongco".into(), "newuser".into())],
        ..Default::default()
    };
    assert!(target::import(&mut e, &usb, None, &bad).is_err());
    assert_eq!(tree(&lab.dst), before);
    assert!(
        asked
            .lock()
            .unwrap()
            .iter()
            .all(|q| !q.contains("Mã ghép đôi"))
    );
}

/// CP-7 qua `tos_win::data_root` thật: gốc mới thì tạo đủ sáu mục con và nhập được; gốc có sẵn mang ACL kế thừa
/// (bản thử trước CP-7) thì `import`, `rollback`, `accept` dừng mã 11 với câu cố định, không ghi gì, kể cả nhật ký.
#[test]
fn data_dir_is_checked_by_real_data_root() {
    let mut lab = lab("newuser");
    lab.machine.real_data_root = true;
    let usb = lab.root.join("usb");
    let opts = ApplyOpts {
        maps: vec![("olduser".into(), "newuser".into())],
        ..Default::default()
    };
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    source::export(&mut e, &usb, &[]).unwrap();
    target::import(&mut e, &usb, None, &opts).unwrap();
    for c in tos_core::DATA_CHILDREN {
        assert!(lab.root.join("data").join(c).is_dir(), "{c}");
    }

    let old = lab.root.join("data-cu");
    fs::create_dir(&old).unwrap();
    let mut e = env(&lab, "data-cu", Arc::new(Mutex::new(vec![])));
    let errs = [
        target::import(&mut e, &usb, None, &opts).unwrap_err(),
        target::rollback(&mut e, true).unwrap_err(),
        target::accept(&mut e).unwrap_err(),
    ];
    for err in errs {
        assert_eq!(exit_code(&err), EXIT_DATA_DIR, "{err:#}");
        assert_eq!(err.to_string(), tos_cli::DATA_DIR_UNTRUSTED_MSG);
    }
    assert!(fs::read_dir(&old).unwrap().next().is_none(), "không ghi gì");
}

/// ADR 0008 mục 5: `export` luôn in cảnh báo gói chưa mã hóa trước khi ghi; không chặn chuyển,
/// không đổi mã thoát. `import` chỉ đọc gói nên không in.
#[test]
fn export_warns_unencrypted_package() {
    let lab = lab("olduser");
    let warned = Arc::new(Mutex::new(vec![]));
    let mut e = env_warned(&lab, "data", Arc::new(Mutex::new(vec![])), warned.clone());
    let usb = lab.root.join("usb");

    source::export(&mut e, &usb, &[]).unwrap(); // thành công = mã thoát 0
    assert_eq!(warnings(&warned), [PACKAGE_UNENCRYPTED_WARNING]);
    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    assert_eq!(warnings(&warned).len(), 1, "import không in cảnh báo gói");

    // Lỗi sau khi đã cảnh báo vẫn giữ mã thoát riêng của lỗi.
    let err = source::export(&mut e, &lab.root.join("usb2"), &["khongco".into()]).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_ERROR, "{err:#}");
    assert_eq!(warnings(&warned).len(), 2);
}

#[test]
fn interrupted_export_resumes_same_package() {
    let lab = lab("olduser");
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    // Giả lập rút ổ trước khi ghi manifest: lần sau dùng lại gói, không tạo gói thứ hai.
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();
    fs::remove_file(pkg.join("manifest.json")).unwrap();
    assert!(target::import(&mut e, &usb, None, &ApplyOpts::default()).is_err());
    source::export(&mut e, &usb, &[]).unwrap();
    assert_eq!(fs::read_dir(&usb).unwrap().count(), 1);
    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    target::accept(&mut e).unwrap();
    target::rollback(&mut e, true).unwrap(); // đã giữ: không hoàn tác nữa
    check_transferred(&lab);
}

#[test]
fn send_receive_loopback_then_rollback() {
    let lab = lab("olduser"); // cùng tên user, không cần --map
    let before = tree(&lab.dst);
    let (src_asked, dst_asked) = (Arc::new(Mutex::new(vec![])), Arc::new(Mutex::new(vec![])));
    let (src_warned, dst_warned) = (Arc::new(Mutex::new(vec![])), Arc::new(Mutex::new(vec![])));
    let mut src_env = env_warned(&lab, "src-data", src_asked.clone(), src_warned.clone());
    let mut dst_env = env_warned(&lab, "dst-data", dst_asked.clone(), dst_warned.clone());
    let (tx, rx) = mpsc::channel();
    let receiver = std::thread::spawn(move || {
        target::receive(
            &mut dst_env,
            "127.0.0.1:0".parse().unwrap(),
            &ApplyOpts::default(),
            &mut |addr| tx.send(addr).unwrap(),
        )
        .map(|()| dst_env)
    });
    let addr = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    source::send(
        &mut src_env,
        &addr.to_string(),
        &[],
        Duration::from_secs(30),
        None,
    )
    .unwrap();
    let mut dst_env = receiver.join().unwrap().unwrap();
    check_transferred(&lab);
    // Áp xong không lỗi: gói đã nhận bị xóa (hoàn tác không cần gói).
    let incoming = lab.root.join(r"dst-data\incoming");
    assert_eq!(
        fs::read_dir(&incoming).unwrap().count(),
        0,
        "còn gói trong incoming"
    );

    let code = |v: &Arc<Mutex<Vec<String>>>| {
        v.lock()
            .unwrap()
            .iter()
            .find(|q| q.starts_with("Mã ghép đôi"))
            .map(|q| q.chars().filter(char::is_ascii_digit).collect::<String>())
            .unwrap()
    };
    let (a, b) = (code(&src_asked), code(&dst_asked));
    assert_eq!(a.len(), 6);
    assert_eq!(a, b, "hai máy phải hiện cùng mã");

    // ADR 0008 mục 5: gửi `--no-encrypt` → cả máy gửi (người chọn tắt mã hóa) và máy nhận (gói nằm trên đĩa) cảnh báo.
    assert_eq!(warnings(&dst_warned), [PACKAGE_UNENCRYPTED_WARNING]);
    assert_eq!(warnings(&src_warned), [PACKAGE_UNENCRYPTED_WARNING]);

    // Bị chặn trước khi ghi gói (lần chuyển trước chưa xong): không cảnh báo, giữ mã thoát.
    let err = target::receive(
        &mut dst_env,
        "127.0.0.1:0".parse().unwrap(),
        &ApplyOpts::default(),
        &mut |_| panic!("không được mở cổng khi bị chặn"),
    )
    .unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BLOCKED, "{err:#}");
    assert_eq!(warnings(&dst_warned).len(), 1);

    target::rollback(&mut dst_env, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
}

/// Cần admin: đọc từ bản chụp VSS thật (thư mục tạm trên ổ hệ thống).
/// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-cli -- --ignored vss_`
#[test]
#[ignore = "cần quyền Administrator (VSS)"]
fn vss_export_then_import() {
    let mut lab = lab("olduser");
    lab.machine.vss = true;
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    let usb = lab.root.join("usb");
    // File bị giữ độc quyền (không chia sẻ đọc) vẫn đọc được nhờ bản chụp.
    use std::os::windows::fs::OpenOptionsExt;
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(lab.src.join(r"Desktop\x.txt"))
        .unwrap();
    source::export(&mut e, &usb, &[]).unwrap();
    drop(held);
    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
}

/// Manifest không tin cậy: mã gói lạ (đường dẫn tuyệt đối) hoặc khác tên thư mục gói → từ chối,
/// không ghi báo cáo ra ngoài, không đụng máy.
#[test]
fn tampered_package_id_is_refused() {
    let lab = lab("olduser");
    let before = tree(&lab.dst);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();
    let id = pkg.file_name().unwrap().to_str().unwrap().to_string();
    let evil = lab.root.join("EVIL");
    // Trong JSON, `\` được viết thành `\\`.
    let evil_json = evil.to_str().unwrap().replace('\\', r"\\");
    for bad in [evil_json, "goi-khac".to_string()] {
        for f in ["manifest.json", "index.json"] {
            let p = pkg.join(f);
            let s = fs::read_to_string(&p).unwrap();
            fs::write(&p, s.replace(&format!("\"{id}\""), &format!("\"{bad}\""))).unwrap();
        }
        assert!(target::import(&mut e, &usb, None, &ApplyOpts::default()).is_err());
        assert!(!evil.exists());
        assert_eq!(tree(&lab.dst), before);
        let restored = |s: String| s.replace(&format!("\"{bad}\""), &format!("\"{id}\""));
        for f in ["manifest.json", "index.json"] {
            let p = pkg.join(f);
            fs::write(&p, restored(fs::read_to_string(&p).unwrap())).unwrap();
        }
    }
}

/// Hai user cũ cùng tên ngắn (khác máy/domain) không được dồn vào một hồ sơ.
#[test]
fn two_source_users_into_one_account_is_blocked() {
    let mut lab = lab("olduser");
    let src2 = lab.root.join("src2").join("olduser");
    fs::create_dir_all(src2.join("Documents")).unwrap();
    fs::write(src2.join(r"Documents\a.txt"), "user thứ hai").unwrap();
    lab.machine.source_users.push(UserProfile {
        sid: Sid("S-1-5-21-1-2-3-1001".into()),
        account: r"CORP\olduser".into(),
        profile_dir: src2.to_string_lossy().into_owned(),
        is_domain: true,
    });
    let before = tree(&lab.dst);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    let err = target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BLOCKED, "{err:#}");
    assert!(format!("{err:#}").contains("cùng vào tài khoản"), "{err:#}");
    assert_eq!(tree(&lab.dst), before);
}

/// R-P1-6: máy cũ chỉ được đọc. `export` chỉ ghi vào thư mục gói (kể cả nhật ký), `send` và `scan`
/// không ghi gì (nhật ký chỉ ra màn hình); máy mới vẫn ghi nhật ký vào thư mục dữ liệu.
#[test]
fn source_side_writes_only_into_package() {
    let lab = lab("olduser");
    let usb = lab.root.join("usb");
    let before = all_paths(&lab.root);
    let mut e = env(&lab, "src-data", Arc::new(Mutex::new(vec![])));
    source::scan(&mut e, &[]).unwrap();
    source::export(&mut e, &usb, &[]).unwrap();
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();
    let new: Vec<_> = all_paths(&lab.root).difference(&before).cloned().collect();
    assert!(
        new.iter().all(|p| p.starts_with(&pkg) || p == &usb),
        "export ghi ngoài thư mục gói: {new:?}"
    );
    assert_eq!(
        *lab.logs.lock().unwrap(),
        [None, Some(pkg.join("tos-export.log"))]
    );
    assert!(pkg.join("tos-export.log").is_file());

    // send: máy gửi (src-data) không có file nào; chỉ máy nhận ghi.
    lab.logs.lock().unwrap().clear();
    let before = all_paths(&lab.root);
    let dst_env = env(&lab, "dst-data", Arc::new(Mutex::new(vec![])));
    let (addr, receiver) = spawn_receiver(dst_env);
    let mut src_env = env(&lab, "src-data", Arc::new(Mutex::new(vec![])));
    source::send(
        &mut src_env,
        &addr.to_string(),
        &[],
        Duration::from_secs(30),
        None,
    )
    .unwrap();
    let mut dst_env = receiver.join().unwrap().unwrap();
    let (dst_data, dst) = (lab.root.join("dst-data"), lab.dst.clone());
    let new: Vec<_> = all_paths(&lab.root).difference(&before).cloned().collect();
    assert!(
        new.iter()
            .all(|p| p.starts_with(&dst_data) || p.starts_with(&dst)),
        "send ghi lên máy cũ: {new:?}"
    );
    assert!(!lab.root.join("src-data").exists());
    let logs = lab.logs.lock().unwrap().clone();
    assert!(logs.contains(&None), "send: chỉ màn hình");
    assert!(
        logs.contains(&Some(dst_data.join(r"logs\tos.log"))),
        "{logs:?}"
    );
    target::rollback(&mut dst_env, true).unwrap();
}

/// R-P1-10: file không đọc được trên máy cũ (bị giữ độc quyền, không VSS) không phải mất kết nối:
/// bỏ file đó, cảnh báo, gửi tiếp ngay (không vào vòng thử lại), thoát mã 6.
#[test]
fn unreadable_source_file_is_skipped_not_retried() {
    let lab = lab("olduser");
    let locked = lab.src.join(r"Pictures\dang-mo.txt");
    fs::write(&locked, "bị khóa").unwrap();
    let _held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();
    let before = tree(&lab.dst);

    // export
    let warned = Arc::new(Mutex::new(vec![]));
    let mut e = env_warned(&lab, "data", Arc::new(Mutex::new(vec![])), warned.clone());
    let usb = lab.root.join("usb");
    let err = source::export(&mut e, &usb, &[]).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PARTIAL, "{err:#}");
    assert!(format!("{err:#}").contains("dang-mo.txt"), "{err:#}");
    let w = warnings(&warned);
    assert!(
        w.iter()
            .any(|m| m.contains("dang-mo.txt") && m.contains("bỏ qua")),
        "{w:?}"
    );
    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    assert!(!lab.dst.join(r"Pictures\dang-mo.txt").exists());
    target::rollback(&mut e, true).unwrap();
    assert_eq!(tree(&lab.dst), before);

    // send: thời gian thử lại 0 → nếu bị coi là mất kết nối thì đã thoát mã 1 ngay.
    let src_asked = Arc::new(Mutex::new(vec![]));
    let (addr, receiver) = spawn_receiver(env(&lab, "dst-data", Arc::new(Mutex::new(vec![]))));
    let mut src_env = env(&lab, "src-data", src_asked.clone());
    let err = source::send(&mut src_env, &addr.to_string(), &[], Duration::ZERO, None).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PARTIAL, "{err:#}");
    let codes = src_asked
        .lock()
        .unwrap()
        .iter()
        .filter(|q| q.starts_with("Mã ghép đôi"))
        .count();
    // File lỗi nằm trước khối đầu tiên. ADR 0011 (ghim danh tính tách khỏi gói): hai máy ghim nhau
    // ở bước `info`, trước mọi khối; máy đã ghim nối lại bằng `hello { commit: None }`, không hỏi
    // mã. Giao thức 2 so mã 2 lần (ghim khi có khối đầu), giao thức 3 so mã 1 lần. Lần nối lại
    // vẫn được xác thực bằng vân tay TLS đã ghim: xem `pinned_peers_reject_other_certificates` và
    // `lost_info_repairs_only_from_pinned_fingerprint` trong tos-transport/src/net/tests.rs.
    assert_eq!(codes, 1, "chỉ so mã một lần, nối lại dùng vân tay đã ghim");
    let mut dst_env = receiver.join().unwrap().unwrap();
    check_transferred(&lab);
    assert!(!lab.dst.join(r"Pictures\dang-mo.txt").exists());
    target::rollback(&mut dst_env, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
}

/// R-P1-11: `report --package` chỉ nhận mã gói hợp lệ (không đi ra ngoài thư mục báo cáo).
#[test]
fn report_rejects_bad_package_id() {
    let lab = lab("olduser");
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    let outside = lab.root.join("ngoai");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("report.json"), "{}").unwrap();
    for bad in [
        r"..\..\ngoai",
        "../ngoai",
        outside.to_str().unwrap(),
        "a.b",
        "",
    ] {
        let err = target::report(&mut e, Some(bad)).unwrap_err();
        assert_eq!(exit_code(&err), EXIT_ERROR, "{bad}: {err:#}");
        assert!(
            format!("{err:#}").contains("mã gói không hợp lệ"),
            "{bad}: {err:#}"
        );
    }
    // Mã hợp lệ nhưng chưa có báo cáo: lỗi đọc, không phải lỗi mã.
    let err = target::report(&mut e, Some("abc123")).unwrap_err();
    assert!(!format!("{err:#}").contains("không hợp lệ"), "{err:#}");
}

/// R-P1-13a: mất điện giữa lúc áp rồi chạy lại cùng gói: làm tiếp, không tạo bản trùng, hoàn tác
/// về như cũ.
#[test]
fn interrupted_apply_resumes_same_package() {
    let mut lab = lab("olduser");
    let before = tree(&lab.dst);
    let usb = lab.root.join("usb");
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    source::export(&mut e, &usb, &[]).unwrap();
    for stop in [4, 7] {
        lab.machine.stop_after = Some(stop);
        let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
        assert!(target::import(&mut e, &usb, None, &ApplyOpts::default()).is_err());
        assert_ne!(tree(&lab.dst), before, "phải đã áp một phần");
    }
    lab.machine.stop_after = None;
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    let t = tree(&lab.dst);
    assert!(
        !t.keys()
            .any(|k| k.contains("(máy cũ) (") || k.contains("(máy cũ)(")),
        "bản trùng: {t:?}"
    );
    assert_eq!(
        t.keys().filter(|k| k.contains("(máy cũ)")).count(),
        1,
        "{t:?}"
    );
    target::rollback(&mut e, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
}

/// ADR 0016 mục 5, CLI: gói có `state.json` (nhận qua mạng) chỉ thành `applying` sau khi người dùng đồng ý, ngay trước
/// khi đụng máy; từ chối thì vẫn `none`. Áp dở → `applying`; áp tiếp bằng `import` → `applied`; hoàn tác →
/// `rolled_back`. P6-3 (a1): chỉ gói nằm trong `incoming` (như agent); áp xong thì dọn gói qua `remove_received`. Gói ở
/// ổ rời không bao giờ bị dọn; trùng mã với một gói đã nhận qua mạng thì bị từ chối (mã 2, P6-3 (a2) phương án A),
/// không đụng `state.json`.
#[test]
fn received_state_follows_cli_apply() {
    use tos_core::received::{Apply, PackageState, ReceivedStore, Via};
    let mut lab = lab("olduser");
    let usb = lab.root.join("usb");
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    source::export(&mut e, &usb, &[]).unwrap();
    let id = fs::read_dir(&usb)
        .unwrap()
        .flatten()
        .find(|d| d.path().is_dir())
        .unwrap()
        .file_name()
        .into_string()
        .unwrap();
    let store = ReceivedStore::new(&e.data_dir);
    let apply_of = || store.read(&id).found().expect("state.json").apply;
    // Bản giống hệt trên ổ rời, cùng mã.
    let copy = lab.root.join("usb-copy");
    copy_dir(&usb.join(&id), &copy.join(&id));
    let incoming = e.incoming_dir();
    fs::create_dir_all(&incoming).unwrap();
    fs::rename(usb.join(&id), incoming.join(&id)).unwrap();
    let from = incoming.join(&id);
    store
        .write(
            &id,
            &PackageState {
                via: Via::Network,
                received_unix: 1,
                encrypted: false,
                base: None,
                apply: Apply::None,
                opened: None,
                removed_unix: None,
            },
            &tos_core::win::WinFs,
        )
        .unwrap();

    e.ask = Box::new(|_| false);
    let err = target::import(&mut e, &from, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_DECLINED, "{err:#}");
    assert_eq!(apply_of(), Apply::None, "từ chối: chưa áp gì");

    // Ổ rời trùng mã: từ chối trước khi hỏi (mã 2), `state.json` vẫn `none`, gói trên ổ rời còn nguyên, chưa áp gì.
    let before = tree(&lab.dst);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    e.ask = Box::new(|q| {
        assert_eq!(
            q,
            target::ASK_PLAIN_PACKAGE,
            "không hỏi chép khi đã biết sẽ từ chối"
        );
        true
    });
    let err = target::import(&mut e, &copy, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_USAGE, "{err:#}");
    assert!(format!("{err:#}").contains("đã nhận qua mạng"), "{err:#}");
    assert_eq!(
        apply_of(),
        Apply::None,
        "gói ở ổ rời không đụng state.json mạng"
    );
    assert_eq!(store.read(&id).found().unwrap().via, Via::Network);
    assert!(
        copy.join(&id).join("manifest.json").is_file(),
        "giữ gói trên ổ rời"
    );
    assert_eq!(tree(&lab.dst), before);

    lab.machine.stop_after = Some(4);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    assert!(target::import(&mut e, &from, None, &ApplyOpts::default()).is_err());
    assert_eq!(apply_of(), Apply::Applying);
    lab.machine.stop_after = None;
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    target::import(&mut e, &from, None, &ApplyOpts::default()).unwrap();
    assert_eq!(apply_of(), Apply::Applied);
    assert!(!from.exists(), "áp xong không lỗi: dọn gói đã nhận");
    assert!(store.read(&id).found().unwrap().removed_unix.is_some());
    target::rollback(&mut e, true).unwrap();
    assert_eq!(apply_of(), Apply::RolledBack);
}

/// ACE `(…;;;sid)` trong DACL của SDDL.
fn aces_of(sddl: &str, sid: &str) -> Vec<String> {
    let dacl = sddl.split("D:").nth(1).unwrap_or_default();
    let dacl = dacl.split("S:").next().unwrap_or_default();
    dacl.split('(')
        .filter_map(|a| a.strip_suffix(')').or(a.split(')').next()))
        .filter(|a| a.ends_with(&format!(";;;{sid}")))
        .map(|a| a.trim_end_matches(&format!(";;;{sid}")).to_string())
        .collect()
}

/// R-P1-13b: user cũ và user mới khác SID: quyền cấp cho user cũ trong ACL được đổi sang user mới.
#[test]
fn different_sid_acl_is_remapped() {
    const OLD_SID: &str = "S-1-5-21-111-222-333-1001";
    let mut lab = lab("newuser");
    lab.machine.source_users[0].sid = Sid(OLD_SID.into());
    let (me, _) = tos_core::win::current_user().unwrap();
    let file = lab.src.join(r"Documents\sub\b.bin");
    // Thêm ACE tường minh (đứng trước ACE kế thừa) cấp quyền đọc cho SID cũ.
    let sddl = tos_win::walk::read_sddl(&file).unwrap();
    let at = sddl.find("D:").unwrap() + sddl[sddl.find("D:").unwrap()..].find('(').unwrap();
    let sddl = format!("{}(A;;FR;;;{OLD_SID}){}", &sddl[..at], &sddl[at..]);
    tos_win::backup::set_sddl(&file, &sddl).unwrap();
    let src_sddl = tos_win::walk::read_sddl(&file).unwrap();
    let granted = aces_of(&src_sddl, OLD_SID);
    assert_eq!(granted.len(), 1, "{src_sddl}");

    let before = tree(&lab.dst);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    let opts = ApplyOpts {
        maps: vec![("olduser".into(), "newuser".into())],
        ..Default::default()
    };
    target::import(&mut e, &usb, None, &opts).unwrap();
    check_transferred(&lab);
    let dst_sddl = tos_win::walk::read_sddl(&lab.dst.join(r"Documents\sub\b.bin")).unwrap();
    assert!(!dst_sddl.contains(OLD_SID), "còn SID cũ: {dst_sddl}");
    let mine_after = aces_of(&dst_sddl, &me.0);
    assert!(
        mine_after.contains(&granted[0]),
        "quyền {} phải chuyển sang SID mới: {dst_sddl}",
        granted[0]
    );
    target::rollback(&mut e, true).unwrap();
    assert_eq!(tree(&lab.dst), before);
}

/// R-P1-13c: từ chối mã ghép đôi. Máy cũ gõ "n": thoát mã 5, máy mới không nhận khối nào, không
/// chép gì. Máy mới gõ "n": máy cũ không ghép được (không phải mã 5), máy mới tiếp tục chờ.
#[test]
fn declined_pairing_code_changes_nothing() {
    let lab = lab("olduser");
    let before = tree(&lab.dst);

    // Máy cũ từ chối.
    let (addr, _receiver) = spawn_receiver(env(&lab, "dst-data", Arc::new(Mutex::new(vec![]))));
    let asked = Arc::new(Mutex::new(vec![]));
    let mut src_env = env_declining_code(&lab, "src-data", asked.clone());
    let err = source::send(
        &mut src_env,
        &addr.to_string(),
        &[],
        Duration::from_secs(30),
        None,
    )
    .unwrap_err();
    assert_eq!(exit_code(&err), EXIT_DECLINED, "{err:#}");
    assert_eq!(asked.lock().unwrap().len(), 1);

    // Máy mới từ chối.
    let dst_asked = Arc::new(Mutex::new(vec![]));
    let mut dst_env = env_declining_code(&lab, "dst2-data", dst_asked.clone());
    let (tx, rx) = mpsc::channel();
    let _receiver2 = std::thread::spawn(move || {
        target::receive(
            &mut dst_env,
            "127.0.0.1:0".parse().unwrap(),
            &ApplyOpts::default(),
            &mut |a| tx.send(a).unwrap(),
        )
    });
    let addr2 = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    let mut src_env = env(&lab, "src-data", Arc::new(Mutex::new(vec![])));
    let err = source::send(
        &mut src_env,
        &addr2.to_string(),
        &[],
        Duration::from_secs(30),
        None,
    )
    .unwrap_err();
    assert_ne!(exit_code(&err), EXIT_DECLINED, "{err:#}");
    assert!(
        dst_asked
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.starts_with("Mã ghép đôi")),
        "máy mới phải được hỏi mã"
    );

    // Không bên nào ghi gói hay chép gì.
    for data in ["dst-data", "dst2-data"] {
        let inc = lab.root.join(data).join("incoming");
        assert_eq!(
            fs::read_dir(&inc).unwrap().count(),
            0,
            "{data}: đã nhận khối"
        );
    }
    // Gốc dữ liệu (CP-7) tạo `journal` rỗng; journal chưa mở.
    assert!(empty_dir(&lab.root.join(r"dst-data\journal")));
    assert_eq!(tree(&lab.dst), before);
}

/// R-P1-8, cần admin: Ctrl+C (handler gọi `cancel_cleanup`) gỡ luật tường lửa tạm của `receive`.
/// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-cli -- --ignored firewall_`
#[test]
#[ignore = "cần quyền Administrator (tường lửa)"]
fn firewall_rule_removed_on_cancel() {
    let rule = tos_win::firewall::InboundRule::allow_tcp(47_999).unwrap();
    let name = rule.name().to_string();
    assert!(tos_win::firewall::rule_enabled(&name).unwrap());
    let _guard = tos_cli::drop_on_cancel(rule);
    tos_cli::cancel_cleanup(); // như khi bấm Ctrl+C
    assert!(!tos_win::firewall::rule_enabled(&name).unwrap());
}

/// Collector giả: mỗi tên một mục cài đặt, payload chứa chuỗi bí mật giả.
struct FakeCollector {
    context: tos_model::RunContext,
    kind: tos_model::SettingKind,
    owner: Option<Sid>,
    names: Vec<&'static str>,
}

impl tos_model::Collector for FakeCollector {
    fn name(&self) -> &'static str {
        "env_var"
    }

    fn context(&self) -> tos_model::RunContext {
        self.context
    }

    fn collect(
        &self,
        _users: &[UserProfile],
    ) -> Result<Vec<tos_model::Collected>, tos_model::ModelError> {
        Ok(self
            .names
            .iter()
            .map(|n| tos_model::Collected {
                owner: self.owner.clone(),
                kind: tos_model::ItemKind::Setting(tos_model::SettingItem {
                    kind: self.kind,
                    name: n.to_string(),
                    payload: serde_json::json!({ "value": format!("FAKE-SECRET-{n}") }),
                    streams: vec![],
                }),
            })
            .collect())
    }
}

/// Applier giả: đếm lần áp/hoàn tác theo tên mục; ghi journal trước khi "sửa máy".
#[derive(Default)]
struct FakeApplier {
    applied: Mutex<Vec<String>>,
    undone: Mutex<Vec<String>>,
}

impl tos_model::Applier for FakeApplier {
    fn name(&self) -> &'static str {
        "env_var"
    }

    fn can_apply(&self, kind: &tos_model::ItemKind) -> bool {
        matches!(kind, tos_model::ItemKind::Setting(_))
    }

    fn apply(
        &self,
        item: &tos_model::Item,
        _data: Option<&mut dyn tos_model::ItemData>,
        _ctx: &tos_model::ApplyContext,
        journal: &mut dyn tos_model::Journal,
    ) -> tos_model::ItemResult {
        let tos_model::ItemKind::Setting(st) = &item.kind else {
            unreachable!()
        };
        journal
            .record(tos_model::JournalEntry {
                owner: "env_var".into(),
                user: None,
                action: tos_model::JournalAction::Setting {
                    kind: st.kind,
                    name: st.name.clone(),
                    undo: serde_json::json!({}),
                },
            })
            .unwrap();
        self.applied.lock().unwrap().push(st.name.clone());
        tos_model::ItemResult {
            id: item.id,
            status: tos_model::ItemStatus::Done,
            message: None,
        }
    }

    fn undo(&self, entry: &tos_model::JournalEntry) -> Result<(), tos_model::ModelError> {
        if let tos_model::JournalAction::Setting { name, .. } = &entry.action {
            self.undone.lock().unwrap().push(name.clone());
        }
        Ok(())
    }
}

/// R-P2-8 + R-P2-11 (cách a): mục cài đặt `Admin` đi qua applier và journal; mục `User` không gọi
/// applier, thành việc làm tay trong báo cáo (không lộ payload); file cấu hình lập trình trong hồ
/// sơ (danh sách cho phép) vẫn được chép; rollback hoàn tác mục đã áp, bỏ qua mục làm tay.
#[test]
fn user_settings_become_manual_tasks() {
    use tos_model::{ItemStatus, Report, RunContext, SettingKind};
    let mut lab = lab("olduser");
    let sid = lab.machine.source_users[0].sid.clone();
    fs::create_dir_all(lab.src.join(".ssh")).unwrap();
    fs::write(
        lab.src.join(r".ssh\id_test"),
        "FAKE TEST KEY - not a real key",
    )
    .unwrap();
    fs::write(lab.src.join(".gitconfig"), "[user]\n\tname = Test\n").unwrap();
    let fake = Arc::new(FakeApplier::default());
    lab.machine.collectors = vec![
        Arc::new(FakeCollector {
            context: RunContext::Admin,
            kind: SettingKind::EnvVar,
            owner: None,
            names: vec!["MAY_VAR"],
        }),
        Arc::new(FakeCollector {
            context: RunContext::User,
            kind: SettingKind::EnvVar,
            owner: Some(sid.clone()),
            names: vec!["GOPATH", "JAVA_HOME"],
        }),
        Arc::new(tos_win::settings::devconfig::DevConfigCollector),
    ];
    lab.machine.appliers = vec![fake.clone()];
    let before = tree(&lab.dst);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    source::scan(&mut e, &[]).unwrap();
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();
    let manifest = fs::read_to_string(pkg.join("manifest.json")).unwrap();
    assert!(
        manifest.contains("JAVA_HOME"),
        "máy cũ vẫn thu mục của user"
    );
    let m: tos_model::Manifest = serde_json::from_str(&manifest).unwrap();
    assert!(m.apps.is_empty(), "CLI không quét app (chưa có bước chọn)");

    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    assert_eq!(
        *fake.applied.lock().unwrap(),
        ["MAY_VAR"],
        "chỉ mục Admin được áp"
    );
    assert_eq!(
        fs::read_to_string(lab.dst.join(r".ssh\id_test")).unwrap(),
        "FAKE TEST KEY - not a real key"
    );
    assert!(lab.dst.join(".gitconfig").is_file());

    let id = pkg.file_name().unwrap().to_str().unwrap();
    let dir = lab.root.join("data").join("reports").join(id);
    let json = fs::read_to_string(dir.join("report.json")).unwrap();
    let report: Report = serde_json::from_str(&json).unwrap();
    let manual = report
        .results
        .iter()
        .filter(|r| r.status == ItemStatus::Manual)
        .count();
    assert_eq!(manual, 2, "{json}");
    assert_eq!(report.manual_tasks.len(), 1, "{json}");
    let t = &report.manual_tasks[0];
    assert_eq!(t.title, "Đặt lại biến môi trường của user");
    assert!(t.detail.contains("GOPATH, JAVA_HOME"), "{}", t.detail);
    assert!(t.detail.contains("olduser"), "{}", t.detail);
    let html = fs::read_to_string(dir.join("report.html")).unwrap();
    for text in [&json, &html, &t.detail] {
        assert!(!text.contains("FAKE-SECRET"), "lộ payload: {text}");
    }
    target::report(&mut e, None).unwrap();

    target::rollback(&mut e, true).unwrap();
    assert_eq!(*fake.undone.lock().unwrap(), ["MAY_VAR"]);
    assert_eq!(tree(&lab.dst), before);
}

/// Collector khóa registry giả (thay `tos_win::regkey::collect_key_tree`): `owner = None` thu
/// khóa HKLM (khóa cha trước khóa con), có `owner` thì thu khóa HKCU của user đó.
struct FakeRegCollector {
    owner: Option<Sid>,
}

impl tos_model::Collector for FakeRegCollector {
    fn name(&self) -> &'static str {
        "registry"
    }

    fn context(&self) -> tos_model::RunContext {
        match self.owner {
            Some(_) => tos_model::RunContext::User,
            None => tos_model::RunContext::Admin,
        }
    }

    fn collect(
        &self,
        _users: &[UserProfile],
    ) -> Result<Vec<tos_model::Collected>, tos_model::ModelError> {
        use tos_model::{RegHive, RegView, RegistryItem};
        let key = |hive: RegHive, key: &str| tos_model::Collected {
            owner: match &hive {
                RegHive::User(sid) => Some(sid.clone()),
                RegHive::LocalMachine => None,
            },
            kind: tos_model::ItemKind::RegistryKey(RegistryItem {
                hive,
                key: key.into(),
                view: RegView::Native,
                sddl: None,
                values: vec![],
            }),
        };
        Ok(match &self.owner {
            Some(sid) => vec![key(RegHive::User(sid.clone()), r"Software\Acme")],
            None => vec![
                key(RegHive::LocalMachine, r"Software\Acme"),
                key(RegHive::LocalMachine, r"Software\Acme\Sub"),
            ],
        })
    }
}

/// Applier khóa registry giả, giữ trạng thái như applier thật: SID đích = `ctx.sid_map[nguồn]` (không có thì chính SID
/// nguồn, như tài khoản domain); khóa đã có thì journal mang bản cũ, chưa có thì `backup: None`; hoàn tác trả bản cũ
/// hoặc xóa. Khóa `blocked` bị từ chối như khóa trong danh sách chặn: `Failed`, không journal.
#[derive(Default)]
struct FakeRegApplier {
    blocked: Option<&'static str>,
    applied: Mutex<Vec<String>>,
    undone: Mutex<Vec<String>>,
    /// (SID user đích hoặc `None` = HKLM, khóa) → số lần đã ghi (giá trị "V").
    tree: Mutex<std::collections::BTreeMap<(Option<Sid>, String), u32>>,
}

impl tos_model::Applier for FakeRegApplier {
    fn name(&self) -> &'static str {
        "registry"
    }

    fn can_apply(&self, kind: &tos_model::ItemKind) -> bool {
        matches!(kind, tos_model::ItemKind::RegistryKey(_))
    }

    fn apply(
        &self,
        item: &tos_model::Item,
        _data: Option<&mut dyn tos_model::ItemData>,
        ctx: &tos_model::ApplyContext,
        journal: &mut dyn tos_model::Journal,
    ) -> tos_model::ItemResult {
        use tos_model::RegHive;
        let tos_model::ItemKind::RegistryKey(r) = &item.kind else {
            unreachable!()
        };
        if self.blocked == Some(r.key.as_str()) {
            return tos_model::ItemResult {
                id: item.id,
                status: tos_model::ItemStatus::Failed,
                message: Some("khóa nằm trong danh sách chặn".into()),
            };
        }
        let user = match &r.hive {
            RegHive::User(src) => Some(ctx.sid_map.get(src).unwrap_or(src).clone()),
            RegHive::LocalMachine => None,
        };
        let slot = (user.clone(), r.key.clone());
        let old = self.tree.lock().unwrap().get(&slot).copied();
        journal
            .record(tos_model::JournalEntry {
                owner: "registry".into(),
                user: user.clone(),
                action: tos_model::JournalAction::RegistryKey {
                    hive: match &user {
                        Some(sid) => RegHive::User(sid.clone()),
                        None => RegHive::LocalMachine,
                    },
                    key: r.key.clone(),
                    view: r.view,
                    backup: old.map(|v| v.to_string()),
                },
            })
            .unwrap();
        self.tree
            .lock()
            .unwrap()
            .insert(slot, old.map_or(1, |v| v + 1));
        self.applied.lock().unwrap().push(r.key.clone());
        tos_model::ItemResult {
            id: item.id,
            status: tos_model::ItemStatus::Done,
            message: None,
        }
    }

    fn undo(&self, entry: &tos_model::JournalEntry) -> Result<(), tos_model::ModelError> {
        let tos_model::JournalAction::RegistryKey { key, backup, .. } = &entry.action else {
            unreachable!()
        };
        let slot = (entry.user.clone(), key.clone());
        let mut tree = self.tree.lock().unwrap();
        match backup {
            Some(v) => tree.insert(slot, v.parse().unwrap()),
            None => tree.remove(&slot),
        };
        self.undone.lock().unwrap().push(key.clone());
        Ok(())
    }
}

/// P4-3: mục `RegistryKey` đi qua applier khóa registry (không qua `FileApplier`), theo thứ tự manifest, ghi
/// journal; hoàn tác ngược. Khóa của user (P4-3b) cũng áp bằng quyền admin, vào hive của user đích (ở đây cùng SID).
#[test]
fn registry_keys_apply_and_roll_back() {
    use tos_model::{ItemStatus, Report};
    let mut lab = lab("olduser");
    let sid = lab.machine.source_users[0].sid.clone();
    let fake = Arc::new(FakeRegApplier::default());
    lab.machine.collectors = vec![
        Arc::new(FakeRegCollector { owner: None }),
        Arc::new(FakeRegCollector { owner: Some(sid) }),
    ];
    lab.machine.appliers = vec![fake.clone()];
    let before = tree(&lab.dst);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    source::scan(&mut e, &[]).unwrap();
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();

    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    check_transferred(&lab);
    assert_eq!(
        *fake.applied.lock().unwrap(),
        [r"Software\Acme", r"Software\Acme\Sub", r"Software\Acme"],
        "khóa của máy cha trước con, rồi khóa của user"
    );
    let id = pkg.file_name().unwrap().to_str().unwrap();
    let json = fs::read_to_string(
        lab.root
            .join("data")
            .join("reports")
            .join(id)
            .join("report.json"),
    )
    .unwrap();
    let report: Report = serde_json::from_str(&json).unwrap();
    assert!(
        report
            .results
            .iter()
            .all(|r| r.status != ItemStatus::Failed),
        "{json}"
    );
    assert!(report.manual_tasks.is_empty(), "{json}");

    target::rollback(&mut e, true).unwrap();
    assert_eq!(
        *fake.undone.lock().unwrap(),
        [r"Software\Acme", r"Software\Acme\Sub", r"Software\Acme"]
    );
    assert!(fake.tree.lock().unwrap().is_empty());
    assert_eq!(tree(&lab.dst), before);
}

/// P4-3b (điều kiện 4, 5 của lead chính): khóa registry của user áp bằng quyền admin vào **SID đích theo ánh xạ** (SID
/// nguồn khác SID đích), cây đã có của user đích được giữ bản cũ; user đích đang đăng nhập → cảnh báo trước câu hỏi,
/// vẫn áp; hoàn tác trả đúng cây trước khi áp; khóa của user khác (SID nguồn, admin) không bị đụng.
#[test]
fn user_registry_key_applies_to_mapped_sid_and_rolls_back() {
    use tos_model::{ItemStatus, Report};
    let mut lab = lab("olduser");
    let target_sid = lab.machine.target.users[0].sid.clone();
    let source_sid = Sid("S-1-5-21-111-222-333-1001".into());
    assert_ne!(source_sid, target_sid);
    lab.machine.source_users[0].sid = source_sid.clone();
    lab.machine.collectors = vec![Arc::new(FakeRegCollector {
        owner: Some(source_sid.clone()),
    })];
    let fake = Arc::new(FakeRegApplier::default());
    // Máy mới: user đích đã có `Software\Acme` (bản cũ = 7); SID nguồn và HKLM có khóa cùng tên.
    let before = std::collections::BTreeMap::from([
        ((Some(target_sid.clone()), r"Software\Acme".to_string()), 7),
        ((Some(source_sid.clone()), r"Software\Acme".to_string()), 3),
        ((None, r"Software\Acme".to_string()), 5),
    ]);
    *fake.tree.lock().unwrap() = before.clone();
    lab.machine.appliers = vec![fake.clone()];
    lab.machine.signed_in = vec![target_sid.clone()];
    let warned = Arc::new(Mutex::new(vec![]));
    let mut e = env_warned(&lab, "data", Arc::new(Mutex::new(vec![])), warned.clone());
    source::scan(&mut e, &[]).unwrap();
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();

    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    let mut after = before.clone();
    after.insert((Some(target_sid.clone()), r"Software\Acme".into()), 8);
    assert_eq!(
        *fake.tree.lock().unwrap(),
        after,
        "chỉ hive của SID đích đổi"
    );
    let warned = warned.lock().unwrap().clone();
    // Tài khoản đích theo ánh xạ của kế hoạch (`--map`/mặc định tên user máy cũ).
    let expected = format!("Cảnh báo: {}", tos_core::signed_in_warning("olduser"));
    assert_eq!(
        warned.iter().filter(|w| **w == expected).count(),
        1,
        "{warned:?}"
    );
    let id = pkg.file_name().unwrap().to_str().unwrap();
    let json = fs::read_to_string(
        lab.root
            .join("data")
            .join("reports")
            .join(id)
            .join("report.json"),
    )
    .unwrap();
    let report: Report = serde_json::from_str(&json).unwrap();
    assert!(
        report
            .results
            .iter()
            .all(|r| r.status == ItemStatus::Done || r.status == ItemStatus::Skipped),
        "{json}"
    );
    assert!(report.manual_tasks.is_empty(), "{json}");

    target::rollback(&mut e, true).unwrap();
    assert_eq!(
        *fake.tree.lock().unwrap(),
        before,
        "hoàn tác về đúng cây trước khi áp"
    );
}

/// Một khóa bị applier từ chối (`Failed`) không dừng lượt áp: khóa sau vẫn áp, báo cáo ghi
/// đúng mục lỗi, lệnh trả `EXIT_PARTIAL`; hoàn tác chỉ chạy các bước đã ghi.
#[test]
fn blocked_registry_key_fails_but_run_continues() {
    use tos_model::{ItemStatus, Report};
    let mut lab = lab("olduser");
    let fake = Arc::new(FakeRegApplier {
        blocked: Some(r"Software\Acme"),
        ..Default::default()
    });
    lab.machine.collectors = vec![Arc::new(FakeRegCollector { owner: None })];
    lab.machine.appliers = vec![fake.clone()];
    let before = tree(&lab.dst);
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    source::scan(&mut e, &[]).unwrap();
    let usb = lab.root.join("usb");
    source::export(&mut e, &usb, &[]).unwrap();
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();

    let err = target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PARTIAL, "{err:#}");
    check_transferred(&lab);
    assert_eq!(*fake.applied.lock().unwrap(), [r"Software\Acme\Sub"]);
    let id = pkg.file_name().unwrap().to_str().unwrap();
    let json = fs::read_to_string(
        lab.root
            .join("data")
            .join("reports")
            .join(id)
            .join("report.json"),
    )
    .unwrap();
    let report: Report = serde_json::from_str(&json).unwrap();
    let failed: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.status == ItemStatus::Failed)
        .map(|r| r.message.as_deref().unwrap_or_default())
        .collect();
    assert_eq!(failed, ["khóa nằm trong danh sách chặn"], "{json}");

    target::rollback(&mut e, true).unwrap();
    assert_eq!(*fake.undone.lock().unwrap(), [r"Software\Acme\Sub"]);
    assert_eq!(tree(&lab.dst), before);
}

/// ADR 0009 mục 4: bước `ProfileCreated` trong journal (do bản agent ghi) không làm `rollback` của
/// tos-cli kẹt: hồ sơ được giữ nguyên, báo việc làm tay, journal đóng lại. Xóa thật thuộc C-2.
#[test]
fn rollback_leaves_created_profile_in_place() {
    let lab = lab("olduser");
    let mut e = env(&lab, "data", Arc::new(Mutex::new(vec![])));
    let profile = lab.root.join("Users").join("moi");
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join("NTUSER.DAT"), "hive").unwrap();
    let dir = e.data_dir.join("journal");
    fs::create_dir_all(&dir).unwrap();
    let mut j = tos_core::FileJournal::resume(&dir).unwrap();
    tos_model::Journal::record(
        &mut j,
        tos_model::JournalEntry {
            owner: "profile".into(),
            user: Some(Sid("S-1-5-21-1-2-3-1002".into())),
            action: tos_model::JournalAction::ProfileCreated {
                sid: Sid("S-1-5-21-1-2-3-1002".into()),
                path: profile.to_string_lossy().into_owned(),
                dir_id: format!("{:016x}-{:032x}", 1, 2),
            },
        },
    )
    .unwrap();
    drop(j);
    target::rollback(&mut e, true).unwrap();
    assert!(profile.join("NTUSER.DAT").is_file(), "không được xóa hồ sơ");
    assert!(
        tos_core::FileJournal::resume(&dir)
            .unwrap()
            .entries()
            .is_empty(),
        "journal phải đóng sau khi hoàn tác"
    );
}

/// P2-14, R-P2-3: thư mục đồng bộ đám mây không vào gói. Gốc nằm trong thư mục đồng bộ (Ảnh đã
/// chuyển vào OneDrive) bị bỏ cả gốc; thư mục đồng bộ nằm trong một gốc (Dropbox trong Tài liệu)
/// bị bỏ cùng mọi thứ bên trong, các file khác của gốc vẫn được chép.
#[test]
fn cloud_synced_folders_are_not_packed() {
    use tos_model::{ItemKind, LogicalPath, PathRoot};
    use tos_win::settings::cloud::{CloudFolder, CloudProvider};

    let mut lab = lab("newuser");
    fs::create_dir_all(lab.src.join(r"Documents\Dropbox\sâu")).unwrap();
    fs::write(lab.src.join(r"Documents\Dropbox\sâu\x.txt"), "đồng bộ").unwrap();
    fs::create_dir_all(lab.src.join("Pictures")).unwrap();
    fs::write(lab.src.join(r"Pictures\p.jpg"), "ảnh").unwrap();
    let all = {
        let env = env(&lab, "data", Arc::default());
        let src = source::find_sources(&env, &[]).unwrap();
        source::prepare(&env, src, false, "a".repeat(32))
            .unwrap()
            .total_bytes
    };
    let sid = lab.machine.source_users[0].sid.clone();
    let at = |rel: &str| Some(LogicalPath::new(PathRoot::Profile(sid.clone()), rel).unwrap());
    lab.machine.cloud = vec![
        CloudFolder {
            provider: CloudProvider::Dropbox,
            path: None,
            logical: at(r"Documents\dropbox"),
            account: None,
        },
        CloudFolder {
            provider: CloudProvider::OneDrive,
            path: None,
            logical: at("Pictures"),
            account: None,
        },
    ];
    let env = env(&lab, "data", Arc::default());
    let src = source::find_sources(&env, &[]).unwrap();
    let p = source::prepare(&env, src, false, "a".repeat(32)).unwrap();
    let rels: Vec<String> = p
        .manifest
        .items
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::File(f) => Some(f.path.rel.clone()),
            ItemKind::Directory(d) => Some(d.path.rel.clone()),
            _ => None,
        })
        .collect();
    assert!(rels.contains(&r"Documents\a.txt".to_string()), "{rels:?}");
    assert!(rels.contains(&r"Desktop\x.txt".to_string()), "{rels:?}");
    assert!(
        !rels
            .iter()
            .any(|r| r.to_lowercase().contains("dropbox") || r.starts_with("Pictures")),
        "{rels:?}"
    );
    // Dropbox\sâu\x.txt, Pictures\p.jpg và Pictures\Ảnh Tết\ảnh 1.jpg của `lab`.
    let synced = ("đồng bộ".len() + "ảnh".len() + "jpeg".len()) as u64;
    assert_eq!(
        p.total_bytes,
        all - synced,
        "dung lượng không tính file đồng bộ"
    );
}

/// Collector giả kiểu font: mỗi tên một mục có luồng `file` khai từ file trong hồ sơ nguồn.
struct StreamCollector {
    sid: Sid,
    context: tos_model::RunContext,
    files: Vec<(&'static str, &'static str, u64)>,
}

impl tos_model::Collector for StreamCollector {
    fn name(&self) -> &'static str {
        "font"
    }

    fn context(&self) -> tos_model::RunContext {
        self.context
    }

    fn collect(
        &self,
        _users: &[UserProfile],
    ) -> Result<Vec<tos_model::Collected>, tos_model::ModelError> {
        use tos_model::{LogicalPath, PathRoot, SettingStream};
        Ok(self
            .files
            .iter()
            .map(|(name, rel, size)| tos_model::Collected {
                owner: (self.context == tos_model::RunContext::User).then(|| self.sid.clone()),
                kind: tos_model::ItemKind::Setting(tos_model::SettingItem {
                    kind: tos_model::SettingKind::Font,
                    name: name.to_string(),
                    payload: serde_json::json!({ "stream": "file" }),
                    streams: vec![SettingStream {
                        name: "file".into(),
                        size: *size,
                        source: LogicalPath::new(PathRoot::Profile(self.sid.clone()), *rel)
                            .unwrap(),
                    }],
                }),
            })
            .collect())
    }
}

/// Một lần áp: tên mục, `manifest_version`, byte luồng `file` (nếu applier nhận dữ liệu).
type Applied = (String, u32, Option<Vec<u8>>);

/// Applier giả kiểu font: đọc hết luồng `file` (nếu có) rồi ghi journal.
#[derive(Default)]
struct StreamApplier {
    got: Mutex<Vec<Applied>>,
}

impl tos_model::Applier for StreamApplier {
    fn name(&self) -> &'static str {
        "font"
    }

    fn can_apply(&self, kind: &tos_model::ItemKind) -> bool {
        matches!(kind, tos_model::ItemKind::Setting(s) if s.kind == tos_model::SettingKind::Font)
    }

    fn apply(
        &self,
        item: &tos_model::Item,
        data: Option<&mut dyn tos_model::ItemData>,
        ctx: &tos_model::ApplyContext,
        journal: &mut dyn tos_model::Journal,
    ) -> tos_model::ItemResult {
        let tos_model::ItemKind::Setting(st) = &item.kind else {
            unreachable!()
        };
        let bytes = data.map(|d| {
            let mut v = Vec::new();
            std::io::Read::read_to_end(&mut d.stream(Some("file")).unwrap(), &mut v).unwrap();
            v
        });
        journal
            .record(tos_model::JournalEntry {
                owner: "font".into(),
                user: None,
                action: tos_model::JournalAction::Setting {
                    kind: st.kind,
                    name: st.name.clone(),
                    undo: serde_json::json!({}),
                },
            })
            .unwrap();
        self.got
            .lock()
            .unwrap()
            .push((st.name.clone(), ctx.manifest_version, bytes));
        tos_model::ItemResult {
            id: item.id,
            status: tos_model::ItemStatus::Done,
            message: None,
        }
    }

    fn undo(&self, _: &tos_model::JournalEntry) -> Result<(), tos_model::ModelError> {
        Ok(())
    }
}

/// ADR 0010 mục 3–5: luồng của mục cài đặt được đọc từ máy cũ, nén vào gói cùng dòng khối, và
/// applier máy mới đọc lại đúng byte (kèm `manifest_version`). Luồng đọc lỗi khi đóng gói → bỏ
/// luồng, giữ mục (applier không nhận dữ liệu → làm tay), lệnh báo thiếu một phần. Mục 4: luồng
/// của mục user (nguồn do user khai được, tos-cli không có token để kiểm) không vào gói.
#[test]
fn setting_streams_are_packed_and_read_back() {
    let mut lab = lab("olduser");
    let font: Vec<u8> = (0..300_000u32).map(|i| (i * 31 + i / 7) as u8).collect();
    fs::create_dir_all(lab.src.join("Fonts")).unwrap();
    fs::write(lab.src.join(r"Fonts\a.ttf"), &font).unwrap();
    let sid = lab.machine.source_users[0].sid.clone();
    lab.machine.collectors = vec![
        Arc::new(StreamCollector {
            sid: sid.clone(),
            context: tos_model::RunContext::Admin,
            files: vec![
                ("co-du-lieu", r"Fonts\a.ttf", font.len() as u64),
                ("mat-file", r"Fonts\khong-co.ttf", 5),
            ],
        }),
        Arc::new(StreamCollector {
            sid,
            context: tos_model::RunContext::User,
            files: vec![("cua-user", r"Fonts\a.ttf", font.len() as u64)],
        }),
    ];
    let fake = Arc::new(StreamApplier::default());
    lab.machine.appliers = vec![fake.clone()];
    let warned = Arc::new(Mutex::new(vec![]));
    let mut e = env_warned(&lab, "data", Arc::default(), warned.clone());
    let usb = lab.root.join("usb");
    let err = source::export(&mut e, &usb, &[]).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_PARTIAL, "{err:#}");
    assert!(
        warnings(&warned)
            .iter()
            .any(|w| w.contains("mat-file") && w.contains("làm tay")),
        "{:?}",
        warnings(&warned)
    );
    let pkg = fs::read_dir(&usb).unwrap().next().unwrap().unwrap().path();
    let manifest = fs::read_to_string(pkg.join("manifest.json")).unwrap();
    assert!(manifest.contains("mat-file"), "mục vẫn trong gói");
    let m: tos_model::Manifest = serde_json::from_str(&manifest).unwrap();
    let streams_of = |name: &str| {
        m.items
            .iter()
            .find_map(|i| match &i.kind {
                tos_model::ItemKind::Setting(s) if s.name == name => Some(s.streams.len()),
                _ => None,
            })
            .unwrap()
    };
    assert_eq!(streams_of("co-du-lieu"), 1);
    assert_eq!(streams_of("mat-file"), 0, "luồng đọc lỗi bị bỏ");
    assert_eq!(streams_of("cua-user"), 0, "luồng mục user không vào gói");

    target::import(&mut e, &usb, None, &ApplyOpts::default()).unwrap();
    // Mục user thành việc làm tay, applier chỉ thấy hai mục Admin.
    let got = fake.got.lock().unwrap();
    assert_eq!(got.len(), 2, "{got:?}");
    let v = tos_model::SCHEMA_VERSION;
    assert_eq!(got[0], ("co-du-lieu".to_string(), v, Some(font.clone())));
    assert_eq!(got[1], ("mat-file".to_string(), v, None));
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

/// Thư mục chưa có, hoặc có mà rỗng.
fn empty_dir(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |mut d| d.next().is_none())
}
