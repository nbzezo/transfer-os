//! Test tích hợp không cần admin: hồ sơ nguồn/đích là thư mục tạm (`TestMachine`), cùng SID của
//! user chạy test. Kiểm export → import, send → receive qua loopback, rồi rollback về như cũ.

use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use tos_cli::target::{ApplyOpts, test_target};
use tos_cli::{
    EXIT_BLOCKED, EXIT_ERROR, Env, PACKAGE_UNENCRYPTED_WARNING, TestMachine, exit_code, source,
    target,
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
    };
    Lab {
        _tmp: tmp,
        root,
        src,
        dst,
        machine,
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
    Env {
        data_dir: lab.root.join(data),
        test: Some(lab.machine.clone()),
        ask: Box::new(move |q| {
            asked.lock().unwrap().push(q.to_string());
            true
        }),
        warn: Box::new(move |m| warned.lock().unwrap().push(m.to_string())),
    }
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
                let mut data = fs::read(&p).unwrap();
                if let Ok(z) = fs::read(format!("{}:Zone.Identifier", p.display())) {
                    data.extend_from_slice(b"|ADS|");
                    data.extend(z);
                }
                out.insert(rel, (Some(data), ro));
            }
        }
    }
    out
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
        tree(s)["Desktop\\x.txt"].0.as_deref(),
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
    target::report(&e, None).unwrap();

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

    // ADR 0008 mục 5: máy nhận ghi gói xuống đĩa nên cảnh báo; máy gửi không ghi gói nên không.
    assert_eq!(warnings(&dst_warned), [PACKAGE_UNENCRYPTED_WARNING]);
    assert!(warnings(&src_warned).is_empty());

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
