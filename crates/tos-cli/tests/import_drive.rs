//! `tos-cli import --from` gói tăng dần trên ổ rời (P6-3 (a2) mục 3, PR 3b): gói nền tìm cạnh gói, băm lại khối mượn
//! trước khi áp, `state.json` mục `via = drive` (phương án A), kiểm đối xứng, trùng mã giữa hai đường. Không cần admin:
//! hồ sơ là thư mục tạm (`TestMachine`). Mật khẩu thử sinh lúc chạy.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use tos_cli::secret::Secrets;
use tos_cli::source::{self, ExportMode};
use tos_cli::target::{self, ApplyOpts, test_target};
use tos_cli::{EXIT_BAD_PACKAGE, EXIT_USAGE, Env, TestMachine, exit_code};
use tos_core::TargetUser;
use tos_core::received::{Apply, Load, PackageState, ReceivedStore, Via};
use tos_model::{Sid, UserProfile};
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
    dst: PathBuf,
    usb: PathBuf,
    machine: TestMachine,
    password: String,
}

fn lab() -> Lab {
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
    // Ngẫu nhiên: không nén được; gói tăng dần mượn khối của file này từ gói nền.
    let mut big = vec![0u8; 300_000];
    getrandom::fill(&mut big).unwrap();
    w(r"Documents\sub\b.bin", &big);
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

/// `Env` máy cũ (`src-data`) hay máy mới (`dst-data`); `password` như biến `TOS_PACKAGE_PASSWORD`, `None` = gói rõ.
fn env(lab: &Lab, data: &str, password: Option<&str>) -> Env {
    let mut secrets = Secrets::default();
    match password {
        Some(p) => secrets.from_env = Some(Zeroizing::new(p.to_owned())),
        None => secrets.no_encrypt = true,
    }
    Env {
        data_dir: lab.root.join(data),
        test: Some(lab.machine.clone()),
        ask: Box::new(|_| true),
        warn: Box::new(|_| {}),
        log: Box::new(|_| {}),
        secrets,
    }
}

fn dst_env(lab: &Lab, password: Option<&str>) -> Env {
    env(lab, "dst-data", password)
}

/// Kho `state.json` của máy mới. Gốc dữ liệu dựng trước (như sau một lần chạy, CP-7): kho gói không tạo gốc.
fn store(lab: &Lab) -> ReceivedStore {
    let data = lab.root.join("dst-data");
    tos_core::plain_data_root(&data).unwrap();
    ReceivedStore::new(&data)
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
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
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

/// Xuất gói nền P (`presync`) rồi đổi một file và xuất gói tăng dần T `--base P`, cùng mật khẩu (hay cùng rõ). Trả
/// `(P, T)`.
fn export_pair(lab: &Lab, password: Option<&str>) -> (String, String) {
    let presync = ExportMode {
        base_dir: None,
        presync: true,
    };
    source::export_with(&mut env(lab, "src-data", password), &lab.usb, &[], &presync).unwrap();
    let [p] = &packages(&lab.usb)[..] else {
        panic!("một gói")
    };
    let p = p.clone();
    fs::write(
        lab.src.join(r"Documents\z-cuoi.txt"),
        b"file cuoi, ban moi hon",
    )
    .unwrap();
    let inc = ExportMode {
        base_dir: Some(lab.usb.join(&p)),
        presync: false,
    };
    source::export_with(&mut env(lab, "src-data", password), &lab.usb, &[], &inc).unwrap();
    let t = packages(&lab.usb)
        .into_iter()
        .find(|n| *n != p)
        .expect("gói tăng dần");
    (p, t)
}

fn import(lab: &Lab, id: &str, password: Option<&str>) -> anyhow::Result<()> {
    target::import(
        &mut dst_env(lab, password),
        &lab.usb.join(id),
        None,
        &ApplyOpts::default(),
    )
}

/// Gói tăng dần mã hóa trên ổ rời: một mật khẩu mở cả gói nền nằm cạnh; áp ra nội dung mới cùng file lớn lấy từ gói
/// nền; `state.json` mục `via = drive` (`applied`, `base` = P); không đụng gì trên ổ rời. Hoàn tác → `rolled_back`;
/// rồi áp gói đầy đủ P (ổ rời) bị chặn: P đã làm nền cho T (áp chồng sẽ trộn lẫn), kể cả từ một `Env` khác (tiến trình
/// khác) cùng thư mục dữ liệu.
#[test]
fn encrypted_incremental_from_drive_applies_and_records_drive_state() {
    let lab = lab();
    let pw = lab.password.clone();
    let (p, t) = export_pair(&lab, Some(&pw));
    let on_usb = tree(&lab.usb);

    import(&lab, &t, Some(&pw)).unwrap();
    assert_eq!(
        fs::read(lab.dst.join(r"Documents\z-cuoi.txt")).unwrap(),
        b"file cuoi, ban moi hon"
    );
    assert_eq!(
        fs::read(lab.dst.join(r"Documents\sub\b.bin")).unwrap(),
        fs::read(lab.src.join(r"Documents\sub\b.bin")).unwrap(),
        "file lớn lấy từ gói nền"
    );
    assert_eq!(tree(&lab.usb), on_usb, "không ghi, không dọn gì trên ổ rời");
    let s = store(&lab).read(&t).found().expect("state.json mục ổ rời");
    assert_eq!(
        (
            s.via,
            s.apply,
            s.base.as_deref(),
            s.encrypted,
            s.removed_unix
        ),
        (Via::Drive, Apply::Applied, Some(p.as_str()), true, None)
    );
    assert_eq!(store(&lab).read(&p), Load::Missing, "gói nền không có mục");

    target::rollback(&mut dst_env(&lab, None), true).unwrap();
    assert_eq!(
        store(&lab).read(&t).found().unwrap().apply,
        Apply::RolledBack
    );

    // Áp P đầy đủ sau khi T đã dùng P làm nền (kể cả đã hoàn tác): mã 2, không đụng máy, không tạo mục cho P.
    let before = tree(&lab.dst);
    let err = import(&lab, &p, Some(&pw)).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert!(
        format!("{err:#}").contains("áp chồng sẽ trộn lẫn"),
        "{err:#}"
    );
    assert_eq!(tree(&lab.dst), before);
    assert_eq!(store(&lab).read(&p), Load::Missing);

    // Áp lại chính T thì được (mục có sẵn: giữ trường, chỉ đổi `apply`).
    import(&lab, &t, Some(&pw)).unwrap();
    let again = store(&lab).read(&t).found().unwrap();
    assert_eq!(
        (again.apply, again.received_unix),
        (Apply::Applied, s.received_unix)
    );
}

/// Gói nền không nằm cạnh gói tăng dần: mã 9 với câu cố định chỉ kèm mã gói nền, không ghi `state.json`, không đụng
/// máy. Gói nền rõ bị sửa khối: kiểm đủ (băm lại khối mượn) chặn trước khi áp, mã 9.
#[test]
fn missing_or_damaged_base_is_refused_before_touching_the_machine() {
    let lab = lab();
    let pw = lab.password.clone();
    let (p, t) = export_pair(&lab, Some(&pw));
    let moved = lab.root.join("cho-khac");
    fs::rename(lab.usb.join(&p), &moved).unwrap();
    let before = tree(&lab.dst);
    let err = import(&lab, &t, Some(&pw)).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BAD_PACKAGE, "{err:#}");
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("không thấy gói nền {p} cùng thư mục")),
        "{msg}"
    );
    assert!(!msg.contains("cho-khac"), "{msg}");
    assert_eq!(tree(&lab.dst), before);
    assert_eq!(store(&lab).read(&t), Load::Missing);
    fs::rename(&moved, lab.usb.join(&p)).unwrap();

    // Gói rõ: gói nền cạnh gói, khối nền bị sửa.
    let lab = self::lab();
    let (p, t) = export_pair(&lab, None);
    for c in fs::read_dir(lab.usb.join(&p).join("chunks"))
        .unwrap()
        .flatten()
    {
        let mut b = fs::read(c.path()).unwrap();
        let last = b.len() - 1;
        b[last] ^= 0x5a;
        fs::write(c.path(), b).unwrap();
    }
    let before = tree(&lab.dst);
    let err = import(&lab, &t, None).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BAD_PACKAGE, "{err:#}");
    assert!(format!("{err:#}").contains("khối nền"), "{err:#}");
    assert_eq!(tree(&lab.dst), before);
    assert_eq!(store(&lab).read(&t), Load::Missing);
}

/// Gói rõ trên ổ rời áp được như gói mã hóa (ổ rời không đòi mã hóa), mục `drive` ghi `encrypted = false`.
#[test]
fn plain_incremental_from_drive_applies() {
    let lab = lab();
    let (p, t) = export_pair(&lab, None);
    import(&lab, &t, None).unwrap();
    assert_eq!(
        fs::read(lab.dst.join(r"Documents\sub\b.bin")).unwrap(),
        fs::read(lab.src.join(r"Documents\sub\b.bin")).unwrap()
    );
    let s = store(&lab).read(&t).found().unwrap();
    assert_eq!(
        (s.via, s.encrypted, s.base.as_deref()),
        (Via::Drive, false, Some(p.as_str()))
    );
}

/// Kiểm đối xứng chiều gói tăng dần: gói nền P đã áp từ ổ rời (mục `drive`, `applied`) → áp T bị chặn trước khi hỏi
/// (mã 2), mục của T không được tạo. P áp trước (a2) (không có `state.json`) mà marker journal còn chỉ P → cũng chặn.
/// Không hồi tố: sau `accept` (marker mất), máy này không còn biết P đã áp.
#[test]
fn incremental_on_an_applied_base_is_refused() {
    let lab = lab();
    let pw = lab.password.clone();
    let (p, t) = export_pair(&lab, Some(&pw));
    import(&lab, &p, Some(&pw)).unwrap();
    assert_eq!(store(&lab).read(&p).found().unwrap().via, Via::Drive);

    let mut e = dst_env(&lab, Some(&pw));
    e.ask = Box::new(|q| panic!("không hỏi chép khi đã biết sẽ từ chối: {q}"));
    let before = tree(&lab.dst);
    let err = target::import(&mut e, &lab.usb.join(&t), None, &ApplyOpts::default()).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert!(
        format!("{err:#}").contains(&format!("gói nền {p} đã được áp")),
        "{err:#}"
    );
    assert_eq!(tree(&lab.dst), before);
    assert_eq!(store(&lab).read(&t), Load::Missing);

    // Gói ổ rời áp trước (a2): không có `state.json`, marker journal còn chỉ P (chưa accept/rollback).
    fs::remove_dir_all(lab.root.join(r"dst-data\packages").join(&p)).unwrap();
    let err = import(&lab, &t, Some(&pw)).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert_eq!(store(&lab).read(&t), Load::Missing);

    // Không hồi tố: giữ kết quả (journal lưu trữ, marker mất) thì máy này không còn biết P đã áp. Marker còn chỉ P mà
    // journal trống (lần `import` bị từ chối sau khi mở journal) không tính là đã áp (Codex, PR 3b).
    target::accept(&mut dst_env(&lab, None)).unwrap();
    let journal = dst_env(&lab, None).journal_dir();
    fs::write(journal.join("package.txt"), &p).unwrap();
    assert!(!tos_core::FileJournal::has_steps_on_disk(&journal));
    import(&lab, &t, Some(&pw)).unwrap();
    let s = store(&lab).read(&t).found().unwrap();
    assert_eq!((s.via, s.apply), (Via::Drive, Apply::Applied));
}

/// Trùng mã giữa hai đường, chiều ổ rời: gói đã có `state.json` nhận qua mạng → mã 2, không đụng `state.json`;
/// `state.json` hỏng → mã 2 (coi như có thể đã áp).
#[test]
fn drive_copy_of_a_received_or_unknown_package_is_refused() {
    let lab = lab();
    let pw = lab.password.clone();
    let (_, t) = export_pair(&lab, Some(&pw));
    let net = PackageState {
        via: Via::Network,
        received_unix: 1,
        encrypted: true,
        base: None,
        apply: Apply::None,
        opened: None,
        removed_unix: None,
    };
    store(&lab).write(&t, &net, &tos_core::win::WinFs).unwrap();
    let err = import(&lab, &t, Some(&pw)).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert!(format!("{err:#}").contains("đã nhận qua mạng"), "{err:#}");
    assert_eq!(store(&lab).read(&t).found().unwrap(), net);

    fs::write(
        lab.root
            .join(r"dst-data\packages")
            .join(&t)
            .join("state.json"),
        b"{",
    )
    .unwrap();
    let err = import(&lab, &t, Some(&pw)).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert_eq!(store(&lab).read(&t), Load::Corrupt);
}
