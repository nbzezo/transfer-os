//! `tos-cli export --presync` / `--base <thư mục>` (P6-3 (a2) mục 2, ADR 0016 mục 4, 6, ADR 0017 mục 5): gói tăng dần
//! trên ổ rời, mượn khối của gói nền nằm cạnh nó. Không cần admin: hồ sơ nguồn là thư mục tạm (`TestMachine`). Mật
//! khẩu thử sinh lúc chạy.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use tos_cli::secret::Secrets;
use tos_cli::source::{self, ExportMode};
use tos_cli::target::test_target;
use tos_cli::{EXIT_BAD_PACKAGE, EXIT_PASSWORD, EXIT_USAGE, Env, TestMachine, exit_code};
use tos_core::TargetUser;
use tos_model::{Sid, UserProfile};
use tos_package::{Completeness, PackageIndex, PackageReader, Password, UnlockError, Unlocked};
use tos_transport::FileSource;
use zeroize::Zeroizing;

fn random_password() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    src: PathBuf,
    usb: PathBuf,
    machine: TestMachine,
    password: String,
}

fn lab() -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let (src, usb) = (root.join("src").join("olduser"), root.join("usb"));
    let w = |rel: &str, data: &[u8]| {
        let p = src.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    };
    w(r"Documents\a.txt", "tài liệu".as_bytes());
    // Ngẫu nhiên: không nén được, để cỡ khối của gói tăng dần so được với gói nền.
    let mut big = vec![0u8; 300_000];
    getrandom::fill(&mut big).unwrap();
    w(r"Documents\sub\b.bin", &big);
    w(r"Documents\z-cuoi.txt", b"file cuoi");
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
                profile_dir: None,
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
        usb,
        machine,
        password: random_password(),
    }
}

/// `Env` máy cũ; `password` như biến `TOS_PACKAGE_PASSWORD`, `None` = `--no-encrypt`.
fn env(lab: &Lab, password: Option<&str>) -> Env {
    let mut secrets = Secrets::default();
    match password {
        Some(p) => secrets.from_env = Some(Zeroizing::new(p.to_owned())),
        None => secrets.no_encrypt = true,
    }
    Env {
        data_dir: lab.root.join("src-data"),
        test: Some(lab.machine.clone()),
        ask: Box::new(|_| true),
        warn: Box::new(|_| {}),
        log: Box::new(|_| {}),
        secrets,
    }
}

fn packages(usb: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(usb)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .collect();
    v.sort();
    v
}

/// Mọi file dưới `dir` kèm nội dung.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    out
}

fn index_of(pkg: &Path) -> PackageIndex {
    serde_json::from_slice(&fs::read(pkg.join(tos_package::INDEX)).unwrap()).unwrap()
}

fn stored(ix: &PackageIndex) -> u64 {
    ix.chunks.iter().map(|c| c.stored_size).sum()
}

/// Xuất bản gửi trước P, đổi một file, xuất `--base <P>`: gói mới T mượn khối của P cho file không đổi, chỉ ghi phần
/// đổi (byte khối riêng ít hơn hẳn P), không đụng thư mục P. T mở được bằng cùng mật khẩu khi tìm P cạnh nó
/// (`unlock_find_base`), kiểm đủ (băm lại khối mượn) và đọc ra đúng nội dung mới.
#[test]
fn incremental_export_borrows_base_chunks_and_leaves_base_alone() {
    let lab = lab();
    let presync = ExportMode {
        base_dir: None,
        presync: true,
    };
    source::export_with(&mut env(&lab, Some(&lab.password)), &lab.usb, &[], &presync).unwrap();
    let [p] = &packages(&lab.usb)[..] else {
        panic!("một gói")
    };
    let p = p.clone();
    let base_dir = lab.usb.join(&p);
    let before = tree(&base_dir);

    fs::write(
        lab.src.join(r"Documents\z-cuoi.txt"),
        b"file cuoi, ban moi hon",
    )
    .unwrap();
    let inc = ExportMode {
        base_dir: Some(base_dir.clone()),
        presync: false,
    };
    source::export_with(&mut env(&lab, Some(&lab.password)), &lab.usb, &[], &inc).unwrap();
    assert_eq!(
        tree(&base_dir),
        before,
        "không ghi, không dọn thư mục gói nền"
    );
    let t = packages(&lab.usb)
        .into_iter()
        .find(|n| *n != p)
        .expect("gói tăng dần");
    let (ix_p, ix_t) = (index_of(&base_dir), index_of(&lab.usb.join(&t)));
    assert!(ix_t.segments.iter().any(|s| s.base), "có đoạn mượn");
    assert!(
        stored(&ix_t) * 4 < stored(&ix_p),
        "chỉ ghi phần đổi: {} so với {}",
        stored(&ix_t),
        stored(&ix_p)
    );

    let pw = Password::for_unlock(lab.password.clone());
    let usb = lab.usb.clone();
    let got = tos_package::unlock_find_base(&mut FileSource::open(&usb, &t).unwrap(), &pw, |r| {
        FileSource::open(&usb, &r.package_id).map_err(UnlockError::Io)
    })
    .unwrap();
    let Unlocked::Incremental { keys, base_source } = got else {
        panic!("phải là gói tăng dần")
    };
    assert!(
        keys.pin
            .base
            .as_ref()
            .is_some_and(|b| b.package_id.eq_ignore_ascii_case(&p))
    );
    assert_eq!(
        tos_package::check_complete_with_base_pinned(
            &mut FileSource::open(&usb, &t).unwrap(),
            &mut FileSource::open(&usb, &p).unwrap(),
            &t,
            &keys.pin,
        )
        .unwrap(),
        Completeness::ReceivedUnverified
    );
    let (m, _) = PackageReader::open_encrypted_with_base_pinned(
        FileSource::open(&usb, &t).unwrap(),
        &keys.key,
        base_source,
        &keys.base_key,
        &keys.pin,
    )
    .unwrap();
    assert!(!m.presync && m.base.is_some());

    // Gói tăng dần không làm gói nền được (ADR 0016 mục 1: một tầng): mã 9, không ghi gì.
    fs::write(
        lab.src.join(r"Documents\a.txt"),
        "tài liệu, lần ba".as_bytes(),
    )
    .unwrap();
    let before = packages(&lab.usb);
    let on_t = ExportMode {
        base_dir: Some(lab.usb.join(&t)),
        presync: false,
    };
    let err =
        source::export_with(&mut env(&lab, Some(&lab.password)), &lab.usb, &[], &on_t).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BAD_PACKAGE, "{err:#}");
    assert_eq!(packages(&lab.usb), before);
}

/// Gói rõ trên gói nền rõ cũng được (ổ rời không đòi mã hóa); trộn mã hóa thì mã 2 trước khi ghi gì.
#[test]
fn plain_incremental_and_mixing() {
    let lab = lab();
    source::export_with(&mut env(&lab, None), &lab.usb, &[], &ExportMode::default()).unwrap();
    let [p] = &packages(&lab.usb)[..] else {
        panic!("một gói")
    };
    let base_dir = lab.usb.join(p);
    let inc = ExportMode {
        base_dir: Some(base_dir.clone()),
        presync: false,
    };
    // Gói nền rõ có index bị sửa (đoạn trỏ tới luồng lạ): `validate` của tos-package báo kèm tên luồng; câu lỗi ra
    // ngoài là câu cố định, mã 9, không chép giá trị trong file (Lead-P6, #180).
    let index_path = base_dir.join(tos_package::INDEX);
    let saved = fs::read(&index_path).unwrap();
    let mut ix: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    let mut seg = ix["segments"][0].clone();
    seg["stream"] = "BI-MAT-luong".into();
    ix["segments"].as_array_mut().unwrap().push(seg);
    fs::write(&index_path, serde_json::to_vec(&ix).unwrap()).unwrap();
    let err = source::export_with(&mut env(&lab, None), &lab.usb, &[], &inc).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BAD_PACKAGE, "{err:#}");
    assert!(!format!("{err:#}").contains("BI-MAT"), "{err:#}");
    assert_eq!(packages(&lab.usb).len(), 1, "chưa ghi gì");
    fs::write(&index_path, saved).unwrap();

    // Gói nền rõ, lần này mã hóa: trộn.
    let err =
        source::export_with(&mut env(&lab, Some(&lab.password)), &lab.usb, &[], &inc).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert!(
        format!("{err:#}").contains("cùng có hay cùng không mã hóa"),
        "{err:#}"
    );
    assert_eq!(packages(&lab.usb).len(), 1, "chưa ghi gì");
    source::export_with(&mut env(&lab, None), &lab.usb, &[], &inc).unwrap();
    let t = packages(&lab.usb)
        .into_iter()
        .find(|n| n != p)
        .expect("gói tăng dần");
    assert!(index_of(&lab.usb.join(&t)).segments.iter().any(|s| s.base));
    let pin = tos_package::plain_pin(&mut FileSource::open(&lab.usb, &t).unwrap()).unwrap();
    assert!(
        pin.base
            .as_ref()
            .is_some_and(|b| b.package_id.eq_ignore_ascii_case(p))
    );
}

/// Lỗi kiểm trước khi quét hay ghi: mỗi ca không tạo thư mục gói mới.
#[test]
fn base_dir_errors_write_nothing() {
    let lab = lab();
    source::export_with(
        &mut env(&lab, Some(&lab.password)),
        &lab.usb,
        &[],
        &ExportMode {
            base_dir: None,
            presync: true,
        },
    )
    .unwrap();
    let [p] = &packages(&lab.usb)[..] else {
        panic!("một gói")
    };
    let p = p.clone();
    let base_dir = lab.usb.join(&p);
    let run = |password: Option<&str>, mode: ExportMode| {
        let before = packages(&lab.usb);
        let err = source::export_with(&mut env(&lab, password), &lab.usb, &[], &mode)
            .expect_err("phải lỗi");
        assert_eq!(packages(&lab.usb), before, "không tạo gói mới: {err:#}");
        // Nhật ký chỉ mã gói nền và loại lỗi, không đường dẫn (Lead-P6, #180).
        let log = tos_cli::Fail::log_line(&err);
        assert!(
            !log.contains(&*lab.root.to_string_lossy()) && !log.contains('\\'),
            "nhật ký có đường dẫn: {log}"
        );
        (exit_code(&err), format!("{err:#}"))
    };
    let with = |d: PathBuf| ExportMode {
        base_dir: Some(d),
        presync: false,
    };
    let pw = Some(lab.password.as_str());

    let (code, _) = run(
        pw,
        ExportMode {
            base_dir: Some(base_dir.clone()),
            presync: true,
        },
    );
    assert_eq!(code, EXIT_USAGE);

    // Gói nền ngoài `--to`: câu lỗi nói cách sửa.
    let other = lab.root.join("cho-khac");
    fs::create_dir_all(&other).unwrap();
    let (code, msg) = run(pw, with(other.join(&p)));
    assert_eq!(code, EXIT_USAGE);
    assert!(msg.contains("chép gói nền vào cùng thư mục đích"), "{msg}");

    // Tên thư mục không phải mã gói.
    let renamed = lab.usb.join("goi nen cu");
    fs::create_dir_all(&renamed).unwrap();
    let (code, _) = run(pw, with(renamed.clone()));
    assert_eq!(code, EXIT_USAGE);
    fs::remove_dir_all(&renamed).unwrap();

    // Sai mật khẩu: mã 7.
    let wrong = format!("{}-khac", lab.password);
    let (code, msg) = run(Some(&wrong), with(base_dir.clone()));
    assert_eq!(code, EXIT_PASSWORD, "{msg}");
    assert!(!msg.contains(&wrong));

    // Thư mục gói nền là junction (tên vẫn là một mã gói): mã 2, không đi theo liên kết.
    let link = lab.usb.join("lien-ket-01");
    let made = tos_win::child_command("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&base_dir)
        .output()
        .unwrap()
        .status
        .success();
    assert!(made, "mklink /J");
    let (code, msg) = run(pw, with(link.clone()));
    assert_eq!(code, EXIT_USAGE, "{msg}");
    assert!(msg.contains("liên kết"), "{msg}");
    fs::remove_dir(&link).unwrap();

    // Gói nền mã hóa, lần xuất `--no-encrypt`: thiếu mật khẩu, mã 7 (hợp đồng mục 2).
    let (code, msg) = run(None, with(base_dir.clone()));
    assert_eq!(code, EXIT_PASSWORD, "{msg}");

    // Chép gói nền sang tên mã khác: mã trong index khác tên thư mục → mã 9.
    let copy = lab.usb.join("ma-khac-01");
    copy_dir(&base_dir, &copy);
    let (code, msg) = run(pw, with(copy.clone()));
    assert_eq!(code, EXIT_BAD_PACKAGE, "{msg}");
    fs::remove_dir_all(&copy).unwrap();

    // `index.json` sai kiểu: mã 9, câu lỗi không chép giá trị trong file (lỗi serde chỉ loại và vị trí).
    let junk = lab.usb.join("ma-hong-01");
    fs::create_dir_all(&junk).unwrap();
    fs::write(junk.join(tos_package::MANIFEST), b"{}").unwrap();
    fs::write(
        junk.join(tos_package::INDEX),
        br#"{"package_id":"ma-hong-01","chunks":"BI-MAT-trong-goi","segments":[]}"#,
    )
    .unwrap();
    let (code, msg) = run(pw, with(junk.clone()));
    assert_eq!(code, EXIT_BAD_PACKAGE, "{msg}");
    assert!(!msg.contains("BI-MAT"), "{msg}");
    fs::remove_dir_all(&junk).unwrap();

    // `package_id` trong index không phải mã gói (khoảng trắng, gạch chéo): câu cố định, không in lại (Lead-P6, #180).
    let odd = lab.usb.join("ma-la-01");
    fs::create_dir_all(&odd).unwrap();
    fs::write(odd.join(tos_package::MANIFEST), b"{}").unwrap();
    fs::write(
        odd.join(tos_package::INDEX),
        br#"{"package_id":"BI MAT/trong goi","chunks":[],"segments":[]}"#,
    )
    .unwrap();
    let (code, msg) = run(pw, with(odd.clone()));
    assert_eq!(code, EXIT_BAD_PACKAGE, "{msg}");
    assert!(!msg.contains("BI MAT"), "{msg}");
    assert!(msg.contains("gói khác"), "{msg}");
    fs::remove_dir_all(&odd).unwrap();

    // Thiếu một khối nền: mã 9.
    let n = index_of(&base_dir).chunks[0].n;
    let chunk = base_dir.join(tos_package::chunk_name(n));
    let saved = fs::read(&chunk).unwrap();
    fs::remove_file(&chunk).unwrap();
    let (code, msg) = run(pw, with(base_dir.clone()));
    assert_eq!(code, EXIT_BAD_PACKAGE, "{msg}");
    assert!(msg.contains(&format!("khối {n}")), "{msg}");
    fs::write(&chunk, saved).unwrap();

    // Thư mục chưa có `manifest.json` (gói dở): mã 9.
    let manifest = base_dir.join(tos_package::MANIFEST);
    let saved = fs::read(&manifest).unwrap();
    fs::remove_file(&manifest).unwrap();
    let (code, _) = run(pw, with(base_dir.clone()));
    assert_eq!(code, EXIT_BAD_PACKAGE);
    fs::write(&manifest, saved).unwrap();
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
