//! `tos-cli send --presync` / `--base <mã>` (P6-2c mục 6; ADR 0016 mục 5–7): gửi trước, rồi gửi tăng dần trên bản gửi
//! trước nằm ở máy mới. Máy mới là `NetReceiver` giả đóng vai agent đích (danh sách gói nền, `fetch` từ `incoming\`)
//! hoặc `tos-cli receive` thật (cho gói nền và áp gói tăng dần, P6-3 (a1)). Mật khẩu thử sinh lúc chạy.

#![cfg(windows)]

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use tos_cli::secret::{NO_RECOVERY, Secrets};
use tos_cli::source::{self, SendMode};
use tos_cli::target::test_target;
use tos_cli::{EXIT_BAD_PACKAGE, EXIT_USAGE, Env, TestMachine, exit_code};
use tos_core::TargetUser;
use tos_model::{Sid, UserProfile};
use tos_package::{BaseInput, Password};
use tos_transport::net::{BaseCandidate, FetchRefusal, TargetReply};
use tos_transport::{FileSource, NetReceiver};
use zeroize::Zeroizing;

fn random_hex() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    src: PathBuf,
    incoming: PathBuf,
    machine: TestMachine,
}

/// Máy cũ `olduser` có một file lớn không nén được (để thấy rõ phần mượn của gói nền) và một file nhỏ.
fn lab() -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let src = root.join("src").join("olduser");
    let mut big = vec![0u8; 512 * 1024];
    getrandom::fill(&mut big).unwrap();
    fs::create_dir_all(src.join("Documents")).unwrap();
    fs::write(src.join(r"Documents\lon.bin"), &big).unwrap();
    fs::write(src.join(r"Documents\a.txt"), "bản đầu".as_bytes()).unwrap();
    let incoming = root.join("incoming");
    fs::create_dir_all(&incoming).unwrap();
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
                profile_dir: Some(root.join("dst").to_string_lossy().into_owned()),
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
        incoming,
        machine,
    }
}

/// Máy cũ chạy với mật khẩu `password` (như biến `TOS_PACKAGE_PASSWORD`); cảnh báo gom vào `warned`.
fn env(lab: &Lab, password: &str, warned: &Arc<Mutex<Vec<String>>>) -> Env {
    let w = warned.clone();
    Env {
        data_dir: lab.root.join("src-data"),
        test: Some(lab.machine.clone()),
        ask: Box::new(|_| true),
        warn: Box::new(move |m| w.lock().unwrap().push(m.to_string())),
        log: Box::new(|_| {}),
        secrets: Secrets {
            from_env: Some(Zeroizing::new(password.to_string())),
            prompt: Some(Box::new(|q| panic!("không được hỏi mật khẩu: {q}"))),
            ..Secrets::default()
        },
    }
}

/// Máy mới giả (vai agent đích): cho dùng `bases` làm gói nền, trả hai blob của chúng từ `incoming\` đúng byte như
/// lưu, nhận gói vào `incoming\`.
#[derive(Clone, Default)]
struct Fake {
    bases: Vec<String>,
    /// Chỉ cho gói nền ở kết nối ghép bằng mã; nối lại máy đã ghim thì danh sách rỗng (máy mới đổi ý giữa chừng).
    only_by_code: bool,
    /// Từ chối `fetch` (kết nối vẫn dùng được).
    fetch_refusal: Option<FetchRefusal>,
    /// Từ chối `open` gói tăng dần (`set_base_check`).
    base_refusal: Option<FetchRefusal>,
}

/// `(total_bytes, apply_bytes)` của lần `open` cuối máy mới nhận (theo `on_progress` và `set_space_check`).
type Opened = Arc<Mutex<(u64, u64)>>;

fn target(incoming: &Path, bases: Vec<String>) -> (SocketAddr, JoinHandle<io::Result<PathBuf>>) {
    let (addr, rx, _) = target_with(
        incoming,
        Fake {
            bases,
            ..Fake::default()
        },
    );
    (addr, rx)
}

/// Luồng trả thư mục gói khi nhận xong.
fn target_with(
    incoming: &Path,
    fake: Fake,
) -> (SocketAddr, JoinHandle<io::Result<PathBuf>>, Opened) {
    let mut r = NetReceiver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let list: Vec<BaseCandidate> = fake
        .bases
        .iter()
        .map(|id| BaseCandidate {
            package_id: id.clone(),
            created_unix: 0,
            source_hostname: String::new(),
        })
        .collect();
    let only_by_code = fake.only_by_code;
    r.set_target_info(move |ctx| TargetReply {
        target: b"{}".to_vec(),
        bases: if ctx.paired_by_code || !only_by_code {
            list.clone()
        } else {
            vec![]
        },
    });
    let dir = incoming.to_path_buf();
    let fetch_refusal = fake.fetch_refusal;
    r.set_fetch(move |req| {
        if !req.listed {
            return Err(FetchRefusal::NotListed);
        }
        if let Some(why) = fetch_refusal {
            return Err(why);
        }
        fs::read(dir.join(req.package_id).join(req.name)).map_err(|_| FetchRefusal::Unreadable)
    });
    let base_refusal = fake.base_refusal;
    r.set_base_check(move |_| base_refusal.map_or(Ok(()), Err));
    r.set_prune_check(|_| Ok(()));
    let opened: Opened = Arc::default();
    let o = opened.clone();
    r.set_space_check(move |apply| {
        o.lock().unwrap().1 = apply;
        Ok(())
    });
    let o = opened.clone();
    r.on_progress(move |_, total| o.lock().unwrap().0 = total);
    let addr = r.local_addr().unwrap();
    let dir = incoming.to_path_buf();
    (
        addr,
        std::thread::spawn(move || r.serve(&dir, &mut |_| true)),
        opened,
    )
}

/// Bản gửi trước mã hóa bằng `password` nằm sẵn trong `incoming\` của máy mới giả.
fn presync(lab: &Lab, password: &str) -> PathBuf {
    let (addr, rx) = target(&lab.incoming, vec![]);
    let warned = Arc::new(Mutex::new(Vec::new()));
    send(
        &mut env(lab, password, &warned),
        addr,
        SendMode {
            presync: true,
            ..SendMode::default()
        },
    )
    .unwrap();
    rx.join().unwrap().unwrap()
}

/// Gói `dir` là bản đầy đủ mã hóa bằng `password`: không tăng dần, không phải bản gửi trước.
fn assert_full(lab: &Lab, dir: &Path, password: &str) {
    let m = BaseInput::open_encrypted(
        &mut FileSource::open(&lab.incoming, &id_of(dir)).unwrap(),
        &pw(password),
    )
    .expect("bản đầy đủ, không tăng dần");
    assert!(!m.manifest().presync);
}

fn send(e: &mut Env, addr: SocketAddr, mode: SendMode) -> anyhow::Result<()> {
    source::send_with(
        e,
        &addr.to_string(),
        &[],
        Duration::from_secs(30),
        None,
        &mode,
    )
}

/// Byte các khối của gói `dir` (đo phần đã truyền).
fn chunk_bytes(dir: &Path) -> u64 {
    fs::read_dir(dir.join("chunks"))
        .map(|it| it.flatten().map(|e| e.metadata().unwrap().len()).sum())
        .unwrap_or(0)
}

fn pw(s: &str) -> Password {
    Password::new(s.to_string()).unwrap()
}

fn id_of(dir: &Path) -> String {
    dir.file_name().unwrap().to_str().unwrap().to_string()
}

/// `--presync`: gói mã hóa có `presync = true`, không có gói nền. Rồi `--base <mã đó>` sau khi một file nhỏ đổi: gói
/// tăng dần trỏ đúng gói nền, mở được cùng gói nền bằng cùng mật khẩu (`unlock_with_base` kiểm mọi đoạn mượn), và
/// truyền ít hơn hẳn (file lớn không đổi được mượn). Không có cảnh báo gói nền.
#[test]
fn presync_then_base_sends_only_changes() {
    let lab = lab();
    let password = random_hex();
    let warned = Arc::new(Mutex::new(Vec::new()));

    let (addr, rx) = target(&lab.incoming, vec![]);
    send(
        &mut env(&lab, &password, &warned),
        addr,
        SendMode {
            presync: true,
            ..SendMode::default()
        },
    )
    .unwrap();
    let first = rx.join().unwrap().unwrap();
    let base = BaseInput::open_encrypted(
        &mut FileSource::open(&lab.incoming, &id_of(&first)).unwrap(),
        &pw(&password),
    )
    .expect("bản gửi trước mở được bằng mật khẩu của lần gửi");
    assert!(base.manifest().presync);
    assert!(base.manifest().base.is_none());

    fs::write(lab.src.join(r"Documents\a.txt"), "bản đã sửa".as_bytes()).unwrap();
    let (addr, rx, opened) = target_with(
        &lab.incoming,
        Fake {
            bases: vec![id_of(&first)],
            ..Fake::default()
        },
    );
    send(
        &mut env(&lab, &password, &warned),
        addr,
        SendMode {
            base: Some(id_of(&first)),
            ..SendMode::default()
        },
    )
    .unwrap();
    let second = rx.join().unwrap().unwrap();
    // `open` gói tăng dần: byte phải truyền chỉ gồm phần đổi; byte sẽ áp vẫn là cả gói (ADR 0016 mục 7).
    let (total, apply) = *opened.lock().unwrap();
    assert!(apply >= 512 * 1024, "apply_bytes = {apply}");
    assert!(total < 64 * 1024, "total_bytes = {total}");
    assert_ne!(first, second, "gói mới, mã mới");
    tos_package::unlock_with_base(
        &mut FileSource::open(&lab.incoming, &id_of(&second)).unwrap(),
        &mut FileSource::open(&lab.incoming, &id_of(&first)).unwrap(),
        &pw(&password),
    )
    .expect("gói tăng dần mở được cùng gói nền");
    assert!(
        chunk_bytes(&second) * 4 < chunk_bytes(&first),
        "chỉ gửi phần đổi: {} so với {}",
        chunk_bytes(&second),
        chunk_bytes(&first)
    );
    assert_eq!(*warned.lock().unwrap(), [NO_RECOVERY, NO_RECOVERY]);
}

/// Gói nền có trên máy mới nhưng không dùng được (khác mật khẩu; hoặc gói đầy đủ, không phải bản gửi trước) → một
/// câu cảnh báo cố định, gửi bản đầy đủ, mã 0 (như agent nguồn, ADR 0016 mục 6).
#[test]
fn unusable_base_warns_once_and_sends_full() {
    let lab = lab();
    let warned = Arc::new(Mutex::new(Vec::new()));
    let other = random_hex();
    let (addr, rx) = target(&lab.incoming, vec![]);
    send(
        &mut env(&lab, &other, &warned),
        addr,
        SendMode {
            presync: true,
            ..SendMode::default()
        },
    )
    .unwrap();
    let other_password = rx.join().unwrap().unwrap();
    let password = random_hex();
    let (addr, rx) = target(&lab.incoming, vec![]);
    send(
        &mut env(&lab, &password, &warned),
        addr,
        SendMode::default(),
    )
    .unwrap();
    let not_presync = rx.join().unwrap().unwrap();

    for base in [other_password, not_presync] {
        let warned = Arc::new(Mutex::new(Vec::new()));
        let (addr, rx) = target(&lab.incoming, vec![id_of(&base)]);
        send(
            &mut env(&lab, &password, &warned),
            addr,
            SendMode {
                base: Some(id_of(&base)),
                ..SendMode::default()
            },
        )
        .unwrap();
        let got = rx.join().unwrap().unwrap();
        let full = BaseInput::open_encrypted(
            &mut FileSource::open(&lab.incoming, &id_of(&got)).unwrap(),
            &pw(&password),
        )
        .expect("bản đầy đủ, không tăng dần");
        assert!(!full.manifest().presync);
        assert_eq!(
            *warned.lock().unwrap(),
            [
                NO_RECOVERY.to_string(),
                format!("Cảnh báo: {}", source::BASE_UNUSABLE)
            ]
        );
    }
}

/// `--base` không có trong danh sách máy mới cho dùng (lần ghép bằng mã) → mã 9 câu cố định, dừng trước khi gửi.
#[test]
fn base_not_listed_is_exit_9_before_sending() {
    let lab = lab();
    let warned = Arc::new(Mutex::new(Vec::new()));
    let (addr, _rx) = target(&lab.incoming, vec![]); // máy mới vẫn chờ: không join
    let missing = random_hex();
    let err = send(
        &mut env(&lab, &random_hex(), &warned),
        addr,
        SendMode {
            base: Some(missing.clone()),
            ..SendMode::default()
        },
    )
    .unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BAD_PACKAGE, "{err:#}");
    assert_eq!(format!("{err:#}"), source::base_not_listed_line(&missing));
    assert_eq!(
        fs::read_dir(&lab.incoming).unwrap().count(),
        0,
        "máy mới không nhận gì"
    );
}

/// Lỗi cách dùng dừng trước khi nối mạng (mã 2): `--presync` cùng `--base`; `--presync`/`--base` khi tắt mã hóa;
/// `--base` không phải mã gói; `--base` trùng `--resume`.
#[test]
fn presync_and_base_usage_errors_are_exit_2() {
    let lab = lab();
    let warned = Arc::new(Mutex::new(Vec::new()));
    // Cổng không ai nghe: lỗi cách dùng phải đến trước mọi kết nối.
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let id = random_hex();
    let cases: Vec<(SendMode, bool, Option<&str>, String)> = vec![
        (
            SendMode {
                base: Some(random_hex()),
                presync: true,
            },
            false,
            None,
            source::PRESYNC_WITH_BASE.into(),
        ),
        (
            SendMode {
                presync: true,
                ..SendMode::default()
            },
            true,
            None,
            source::INCREMENTAL_NEEDS_ENCRYPTION.into(),
        ),
        (
            SendMode {
                base: Some(random_hex()),
                ..SendMode::default()
            },
            true,
            None,
            source::INCREMENTAL_NEEDS_ENCRYPTION.into(),
        ),
        (
            SendMode {
                base: Some(id.clone()),
                ..SendMode::default()
            },
            false,
            Some(&id),
            source::BASE_IS_SELF.into(),
        ),
    ];
    for (mode, no_encrypt, resume, why) in cases {
        let mut e = env(&lab, &random_hex(), &warned);
        if no_encrypt {
            e.secrets.from_env = None;
            e.secrets.no_encrypt = true;
        }
        let err = source::send_with(
            &mut e,
            &nowhere.to_string(),
            &[],
            Duration::ZERO,
            resume,
            &mode,
        )
        .unwrap_err();
        assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
        assert_eq!(format!("{err:#}"), why);
    }
    let mut e = env(&lab, &random_hex(), &warned);
    let bad = SendMode {
        base: Some(r"..\x".into()),
        ..SendMode::default()
    };
    let err = source::send_with(
        &mut e,
        &nowhere.to_string(),
        &[],
        Duration::ZERO,
        None,
        &bad,
    )
    .unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert!(format!("{err:#}").starts_with("--base: "), "{err:#}");
}

/// Máy mới đổi ý sau khi đã cho dùng gói nền (ADR 0016 mục 6): từ chối `fetch`, không còn trong danh sách khi nối lại,
/// hoặc từ chối `open` gói tăng dần → một câu cảnh báo (lý do cố định của làn T), gửi bản đầy đủ đúng một lần, hai
/// tổng byte bằng nhau, kết thúc hữu hạn. Gói nền **đã áp** → dừng mã 2 (ADR 0016 mục 7), không gửi bản đầy đủ thay.
#[test]
fn base_refused_later_falls_back_or_stops() {
    let lab = lab();
    let password = random_hex();
    let base = id_of(&presync(&lab, &password));
    let listed = || Fake {
        bases: vec![base.clone()],
        ..Fake::default()
    };
    let fallbacks = [
        (
            Fake {
                fetch_refusal: Some(FetchRefusal::Unreadable),
                ..listed()
            },
            FetchRefusal::Unreadable,
        ),
        (
            Fake {
                only_by_code: true,
                ..listed()
            },
            FetchRefusal::NotListed,
        ),
        (
            Fake {
                base_refusal: Some(FetchRefusal::Unreadable),
                ..listed()
            },
            FetchRefusal::Unreadable,
        ),
    ];
    for (fake, why) in fallbacks {
        let warned = Arc::new(Mutex::new(Vec::new()));
        let (addr, rx, opened) = target_with(&lab.incoming, fake);
        send(
            &mut env(&lab, &password, &warned),
            addr,
            SendMode {
                base: Some(base.clone()),
                ..SendMode::default()
            },
        )
        .unwrap();
        let got = rx.join().unwrap().unwrap();
        assert_full(&lab, &got, &password);
        let (total, apply) = *opened.lock().unwrap();
        assert_eq!(total, apply, "{why:?}");
        assert!(apply >= 512 * 1024);
        assert_eq!(
            *warned.lock().unwrap(),
            [NO_RECOVERY.to_string(), format!("Cảnh báo: {why}")],
            "{why:?}"
        );
    }

    for fake in [
        Fake {
            fetch_refusal: Some(FetchRefusal::Applied),
            ..listed()
        },
        Fake {
            base_refusal: Some(FetchRefusal::Applied),
            ..listed()
        },
    ] {
        let before = fs::read_dir(&lab.incoming).unwrap().count();
        let warned = Arc::new(Mutex::new(Vec::new()));
        let (addr, _rx, _) = target_with(&lab.incoming, fake); // máy mới vẫn chờ: không join
        let err = send(
            &mut env(&lab, &password, &warned),
            addr,
            SendMode {
                base: Some(base.clone()),
                ..SendMode::default()
            },
        )
        .unwrap_err();
        assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
        assert_eq!(format!("{err:#}"), FetchRefusal::Applied.to_string());
        assert_eq!(
            fs::read_dir(&lab.incoming).unwrap().count(),
            before,
            "không nhận gói mới"
        );
    }
}

/// `tos-cli receive` nhận bản gửi trước (ADR 0016 mục 5): giữ gói trong `incoming\`, không áp, không xóa, mã 0.
#[test]
fn cli_receive_holds_presync_package() {
    let lab = lab();
    let password = random_hex();
    let warned = Arc::new(Mutex::new(Vec::new()));
    let mut dst = env(&lab, &password, &warned);
    dst.data_dir = lab.root.join("dst-data");
    let (tx, rx) = std::sync::mpsc::channel();
    let receiver = std::thread::spawn(move || {
        tos_cli::target::receive(
            &mut dst,
            "127.0.0.1:0".parse().unwrap(),
            &tos_cli::target::ApplyOpts::default(),
            &mut |addr| tx.send(addr).unwrap(),
        )
    });
    let addr = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    send(
        &mut env(&lab, &password, &warned),
        addr,
        SendMode {
            presync: true,
            ..SendMode::default()
        },
    )
    .unwrap();
    receiver.join().unwrap().unwrap();
    let incoming = lab.root.join(r"dst-data\incoming");
    let kept: Vec<PathBuf> = fs::read_dir(&incoming)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("manifest.json").is_file())
        .collect();
    assert_eq!(kept.len(), 1, "gói được giữ: {kept:?}");
    assert!(
        !lab.root.join(r"dst\Documents\a.txt").exists(),
        "chưa chép gì"
    );
    let state = tos_core::received::ReceivedStore::new(&lab.root.join("dst-data"));
    match state.read(&id_of(&kept[0])) {
        tos_core::received::Load::Found(s) => assert!(s.apply.not_applied()),
        _ => panic!("thiếu state.json"),
    }
}

// ---- P6-3 (a1): `tos-cli receive`/`import` máy mới cho gói nền và áp gói tăng dần ----

/// Máy mới `tos-cli` (dữ liệu ở `dst-data`): mật khẩu `password` như biến môi trường; `None` = không có mật khẩu và
/// không hỏi được (mã 7).
fn dst_env(lab: &Lab, password: Option<&str>) -> Env {
    // Hồ sơ đích của `olduser` trên máy mới đã có.
    fs::create_dir_all(lab.root.join("dst")).unwrap();
    let mut e = env(lab, "", &Arc::new(Mutex::new(Vec::new())));
    e.data_dir = lab.root.join("dst-data");
    e.secrets = Secrets {
        from_env: password.map(|p| Zeroizing::new(p.to_string())),
        prompt: None,
        ..Secrets::default()
    };
    e
}

fn dst_incoming(lab: &Lab) -> PathBuf {
    lab.root.join(r"dst-data\incoming")
}

fn dst_store(lab: &Lab) -> tos_core::received::ReceivedStore {
    tos_core::received::ReceivedStore::new(&lab.root.join("dst-data"))
}

fn dst_state(lab: &Lab, id: &str) -> tos_core::received::PackageState {
    dst_store(lab).read(id).found().expect("state.json")
}

/// Máy cũ gửi (`mode`) tới một `tos-cli receive` thật; trả kết quả của `receive` và mã gói vừa nhận.
fn cli_receive(
    lab: &Lab,
    password: &str,
    dst: Option<&str>,
    mode: SendMode,
) -> (anyhow::Result<()>, String) {
    cli_receive_from(lab, dst, |addr| {
        send(
            &mut env(lab, password, &Arc::new(Mutex::new(Vec::new()))),
            addr,
            mode,
        )
        .unwrap()
    })
}

/// Như [`cli_receive`], máy cũ là `sender(địa chỉ máy mới)`.
fn cli_receive_from(
    lab: &Lab,
    dst: Option<&str>,
    sender: impl FnOnce(SocketAddr),
) -> (anyhow::Result<()>, String) {
    let mut e = dst_env(lab, dst);
    let ids = || -> Vec<String> {
        dst_store(lab)
            .list()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    };
    let before = ids();
    let (tx, rx) = std::sync::mpsc::channel();
    let receiver = std::thread::spawn(move || {
        tos_cli::target::receive(
            &mut e,
            "127.0.0.1:0".parse().unwrap(),
            &tos_cli::target::ApplyOpts::default(),
            &mut |addr| tx.send(addr).unwrap(),
        )
    });
    let addr = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    sender(addr);
    let r = receiver.join().unwrap();
    // Gói mới có `state.json` (thư mục có thể đã bị dọn).
    let mut new: Vec<String> = ids()
        .into_iter()
        .filter(|id| !before.contains(id))
        .collect();
    assert_eq!(new.len(), 1, "{new:?}");
    (r, new.remove(0))
}

fn presync_mode() -> SendMode {
    SendMode {
        presync: true,
        ..SendMode::default()
    }
}

fn base_mode(base: &str) -> SendMode {
    SendMode {
        base: Some(base.to_string()),
        ..SendMode::default()
    }
}

fn import_received(lab: &Lab, id: &str, password: &str) -> anyhow::Result<()> {
    tos_cli::target::import(
        &mut dst_env(lab, Some(password)),
        &dst_incoming(lab).join(id),
        None,
        &tos_cli::target::ApplyOpts::default(),
    )
}

/// `tos-cli receive` giữ bản gửi trước P, cho P làm gói nền, nhận gói tăng dần T (chỉ truyền phần đổi), áp T cùng P,
/// rồi dọn cả hai qua `remove_received` (dấu `removed_unix`, thư mục đã xóa, `state.json` còn).
#[test]
fn cli_receive_applies_incremental_and_cleans_both() {
    let lab = lab();
    let password = random_hex();
    let (r, p) = cli_receive(&lab, &password, Some(&password), presync_mode());
    r.unwrap();
    assert!(dst_incoming(&lab).join(&p).join("manifest.json").is_file());

    fs::write(lab.src.join(r"Documents\a.txt"), "bản đã sửa".as_bytes()).unwrap();
    let (r, t) = cli_receive(&lab, &password, Some(&password), base_mode(&p));
    r.unwrap();
    assert_eq!(dst_state(&lab, &t).base.as_deref(), Some(p.as_str()));
    assert_eq!(
        fs::read_to_string(lab.root.join(r"dst\Documents\a.txt")).unwrap(),
        "bản đã sửa"
    );
    assert_eq!(
        fs::read(lab.root.join(r"dst\Documents\lon.bin")).unwrap(),
        fs::read(lab.src.join(r"Documents\lon.bin")).unwrap(),
        "file lớn lấy từ gói nền"
    );
    for id in [&p, &t] {
        assert!(!dst_incoming(&lab).join(id).exists(), "đã dọn {id}");
        assert!(
            dst_state(&lab, id).removed_unix.is_some(),
            "dấu đã dọn {id}"
        );
    }
    assert_eq!(
        dst_state(&lab, &t).apply,
        tos_core::received::Apply::Applied
    );
    assert!(
        dst_state(&lab, &p).apply.not_applied(),
        "gói nền không tự thành đã áp"
    );
}

/// `receive` gói tăng dần mà máy mới không có mật khẩu: mã 7, gói và gói nền còn nguyên, `state.json` chưa áp. Sai mật
/// khẩu lúc `import` → 7, không đổi gì. Gói nền bị xóa → 9; gói nền đã áp → 2; đúng mật khẩu → áp và dọn cả hai.
#[test]
fn cli_import_received_incremental_checks_base_first() {
    let lab = lab();
    let password = random_hex();
    let (r, p) = cli_receive(&lab, &password, Some(&password), presync_mode());
    r.unwrap();
    fs::write(lab.src.join(r"Documents\a.txt"), "bản đã sửa".as_bytes()).unwrap();
    let (r, t) = cli_receive(&lab, &password, None, base_mode(&p));
    assert_eq!(exit_code(&r.unwrap_err()), tos_cli::EXIT_PASSWORD);
    let (inc, store) = (dst_incoming(&lab), dst_store(&lab));
    let untouched = || {
        assert!(inc.join(&t).join("manifest.json").is_file());
        assert!(inc.join(&p).join("manifest.json").is_file());
        assert_eq!(dst_state(&lab, &t).apply, tos_core::received::Apply::None);
        assert!(!lab.root.join(r"dst\Documents\a.txt").exists());
    };
    untouched();

    let err = import_received(&lab, &t, &random_hex()).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_PASSWORD, "{err:#}");
    untouched();

    // Gói nền đã áp (máy này đã chép bản gửi trước) → 2.
    let mut ps = dst_state(&lab, &p);
    let saved = ps.clone();
    ps.apply = tos_core::received::Apply::Applied;
    store.write(&p, &ps, &tos_core::win::WinFs).unwrap();
    let err = import_received(&lab, &t, &password).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    store.write(&p, &saved, &tos_core::win::WinFs).unwrap();
    untouched();

    // Thiếu thư mục gói nền → 9.
    let moved = lab.root.join("p-moved");
    fs::rename(inc.join(&p), &moved).unwrap();
    let err = import_received(&lab, &t, &password).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_BAD_PACKAGE, "{err:#}");
    fs::rename(&moved, inc.join(&p)).unwrap();
    untouched();

    import_received(&lab, &t, &password).unwrap();
    assert_eq!(
        fs::read_to_string(lab.root.join(r"dst\Documents\a.txt")).unwrap(),
        "bản đã sửa"
    );
    assert!(
        !inc.join(&t).exists() && !inc.join(&p).exists(),
        "dọn cả hai"
    );
}

/// Hai gói tăng dần T, U cùng nền P (ADR 0016 mục 5, sửa 2026-12-12): chỉ một gói áp được, vì U chỉ mang phần khác so
/// với P, không so với P + T. Bên dọn khác đang cầm khóa của P → áp T bị từ chối mã 4, `apply` trở về cũ; bên dùng khác
/// đang cầm khóa → áp T được, P được giữ. Rồi U bị từ chối mã 2 (kể cả sau khi hoàn tác T), chưa chép gì.
#[test]
fn cli_two_incrementals_apply_only_one_and_respect_locks() {
    use tos_core::received::{Apply, LockMode};
    let lab = lab();
    let password = random_hex();
    let (r, p) = cli_receive(&lab, &password, Some(&password), presync_mode());
    r.unwrap();
    fs::write(lab.src.join(r"Documents\a.txt"), "T".as_bytes()).unwrap();
    let (r, t) = cli_receive(&lab, &password, None, base_mode(&p));
    assert_eq!(exit_code(&r.unwrap_err()), tos_cli::EXIT_PASSWORD);
    fs::write(lab.src.join(r"Documents\a.txt"), "U".as_bytes()).unwrap();
    let (r, u) = cli_receive(&lab, &password, None, base_mode(&p));
    assert_eq!(exit_code(&r.unwrap_err()), tos_cli::EXIT_PASSWORD);
    let (inc, store) = (dst_incoming(&lab), dst_store(&lab));

    // Chương trình khác đang dọn P.
    let cleaner = store.lock(&p, LockMode::Clean).unwrap().expect("khóa dọn");
    let err = import_received(&lab, &t, &password).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_BLOCKED, "{err:#}");
    assert_eq!(dst_state(&lab, &t).apply, Apply::None, "trở về cũ");
    assert!(!lab.root.join(r"dst\Documents\a.txt").exists());
    drop(cleaner);

    // Chương trình khác đang dùng P (ví dụ đang nhận gói khác trên P): áp T được, P được giữ.
    let user = store.lock(&p, LockMode::Use).unwrap().expect("khóa dùng");
    import_received(&lab, &t, &password).unwrap();
    assert_eq!(
        fs::read_to_string(lab.root.join(r"dst\Documents\a.txt")).unwrap(),
        "T"
    );
    assert!(!inc.join(&t).exists(), "dọn T");
    assert!(
        inc.join(&p).join("manifest.json").is_file(),
        "P đang được dùng"
    );
    drop(user);

    // U không áp chồng được lên P đã làm nền cho T: mã 2, trước khi hỏi mật khẩu, kể cả sau khi hoàn tác T.
    let err = import_received(&lab, &u, &password).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert!(
        format!("{err:#}").contains("làm nền cho một gói tăng dần khác"),
        "{err:#}"
    );
    tos_cli::target::rollback(&mut dst_env(&lab, None), true).unwrap();
    let err = import_received(&lab, &u, &password).unwrap_err();
    assert_eq!(exit_code(&err), EXIT_USAGE, "{err:#}");
    assert_eq!(dst_state(&lab, &u).apply, Apply::None);
    assert!(
        !lab.root.join(r"dst\Documents\a.txt").exists(),
        "chưa chép gì của U"
    );
}

/// Gói đầy đủ P (bản gửi trước giữ trong `incoming`) đang được chương trình khác giữ làm gói nền cho một lần nhận (khóa
/// dùng): `import` P ghi `applying` rồi thử khóa dọn, không được → mã 4, `apply` trở về cũ, chưa chép gì. Nhả thì áp
/// được và dọn P.
#[test]
fn cli_apply_refused_while_package_is_held_as_base_elsewhere() {
    use tos_core::received::{Apply, LockMode};
    let lab = lab();
    let password = random_hex();
    let (r, p) = cli_receive(&lab, &password, Some(&password), presync_mode());
    r.unwrap();
    let other = dst_store(&lab)
        .lock(&p, LockMode::Use)
        .unwrap()
        .expect("khóa dùng");
    let err = import_received(&lab, &p, &password).unwrap_err();
    assert_eq!(exit_code(&err), tos_cli::EXIT_BLOCKED, "{err:#}");
    assert!(format!("{err:#}").contains("đang bận"), "{err:#}");
    assert_eq!(dst_state(&lab, &p).apply, Apply::None, "trở về cũ");
    assert!(
        !lab.root.join(r"dst\Documents\a.txt").exists(),
        "chưa chép gì"
    );
    drop(other);
    import_received(&lab, &p, &password).unwrap();
    assert_eq!(dst_state(&lab, &p).apply, Apply::Applied);
    assert!(!dst_incoming(&lab).join(&p).exists(), "dọn P");
}

// ---- P6-3 (b): `tos-cli run` máy cũ đọc `[transfer]` (ADR 0017 mục 5) ----

/// File cấu hình máy cũ `mode = "send"` tới `to`, `extra` nối vào cuối.
fn send_config(lab: &Lab, name: &str, to: &str, extra: &str) -> PathBuf {
    let p = lab.root.join(name);
    fs::write(
        &p,
        format!(
            "version = 1\nrole = \"source\"\n[source]\nmode = \"send\"\nto = \"{to}\"\n{extra}"
        ),
    )
    .unwrap();
    p
}

fn run_args(cfg: &Path, send: SendMode) -> tos_cli::run::RunArgs {
    tos_cli::run::RunArgs {
        config: cfg.to_path_buf(),
        send,
        ..tos_cli::run::RunArgs::default()
    }
}

fn run_send(lab: &Lab, password: &str, args: &tos_cli::run::RunArgs) -> anyhow::Result<()> {
    tos_cli::run::run(
        &mut env(lab, password, &Arc::new(Mutex::new(Vec::new()))),
        args,
        &mut |_| panic!("máy cũ không nghe mạng"),
    )
}

/// `run` nối `[transfer]` và cờ tới `send_with` (Codex): `[transfer] presync = true` → máy mới giữ bản gửi trước, chưa
/// áp; rồi cờ `--base <P>` thắng bảng `[transfer] presync = true` → gói tăng dần trên P, áp và dọn cả hai.
#[test]
fn run_sends_presync_and_incremental_from_transfer_table_and_flags() {
    let lab = lab();
    let password = random_hex();
    let (r, p) = cli_receive_from(&lab, Some(&password), |addr| {
        let cfg = send_config(
            &lab,
            "gui-truoc.toml",
            &addr.to_string(),
            "[transfer]\npresync = true\n",
        );
        run_send(&lab, &password, &run_args(&cfg, SendMode::default())).unwrap();
    });
    r.unwrap();
    let ps = dst_state(&lab, &p);
    assert!(ps.apply.not_applied() && ps.base.is_none(), "{ps:?}");
    assert!(
        dst_incoming(&lab).join(&p).join("manifest.json").is_file(),
        "giữ bản gửi trước"
    );
    assert!(!lab.root.join(r"dst\Documents\a.txt").exists(), "chưa áp");

    fs::write(lab.src.join(r"Documents\a.txt"), "bản đã sửa".as_bytes()).unwrap();
    let (r, t) = cli_receive_from(&lab, Some(&password), |addr| {
        let cfg = send_config(
            &lab,
            "tang-dan.toml",
            &addr.to_string(),
            "[transfer]\npresync = true\n",
        );
        run_send(&lab, &password, &run_args(&cfg, base_mode(&p))).unwrap();
    });
    r.unwrap();
    assert_eq!(
        dst_state(&lab, &t).base.as_deref(),
        Some(p.as_str()),
        "cờ --base thắng bảng"
    );
    assert_eq!(
        fs::read_to_string(lab.root.join(r"dst\Documents\a.txt")).unwrap(),
        "bản đã sửa"
    );
    assert!(!dst_incoming(&lab).join(&p).exists(), "đã dọn gói nền");
}

/// Cấu hình `[transfer]` sai → mã 2 trước khi kết nối (cổng không ai nghe), cả `--dry-run`; chạy không người với
/// `mode = "send"` vẫn bị từ chối mã 2 như trước.
#[test]
fn run_transfer_config_errors_are_exit_2_before_network() {
    let lab = lab();
    let password = random_hex();
    for (extra, send) in [
        ("[transfer]\nbase = \"\"\n", SendMode::default()),
        (
            "[transfer]\npresync = true\nbase = \"abc\"\n",
            SendMode::default(),
        ),
        (
            "[transfer]\npresync = true\n[package]\nencrypt = false\n",
            SendMode::default(),
        ),
        ("", base_mode("Bi mat/..")),
        (
            "unattended = true\n[transfer]\npresync = true\n",
            SendMode::default(),
        ),
    ] {
        let cfg = send_config(&lab, "sai.toml", "127.0.0.1:9", extra);
        for dry_run in [false, true] {
            let args = tos_cli::run::RunArgs {
                dry_run,
                ..run_args(&cfg, send.clone())
            };
            let err = run_send(&lab, &password, &args).unwrap_err();
            assert_eq!(exit_code(&err), EXIT_USAGE, "{extra} {dry_run}: {err:#}");
            assert!(!format!("{err:#}").contains("Bi mat"), "{err:#}");
        }
    }
}
