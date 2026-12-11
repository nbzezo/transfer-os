//! `tos-cli send --presync` / `--base <mã>` (P6-2c mục 6; ADR 0016 mục 5–7): gửi trước, rồi gửi tăng dần trên bản gửi
//! trước nằm ở máy mới. Máy mới ở đây là `NetReceiver` giả đóng vai agent đích (danh sách gói nền, `fetch` từ
//! `incoming\`), vì `tos-cli receive` không cho gói nền. Mật khẩu thử sinh lúc chạy.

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
