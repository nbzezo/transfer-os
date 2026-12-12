//! P6-3 (a2) PR 3b, máy mới: `ImportFrom { dir, base_dir }` gói tăng dần trên ổ rời (gói nền cạnh gói hay `base_dir`),
//! bộ đếm sai theo mã gói nền, `Pin` đọc lại trước khi mở journal, `state.json` mục `via = drive` (phương án A), kiểm
//! đối xứng (kể cả hai agent dùng chung thư mục dữ liệu), trùng mã giữa hai đường. Gói thật trên đĩa; mật khẩu sinh lúc
//! chạy.

use tos_core::received::{Apply, Load, PackageState, ReceivedStore, Via};
use tos_package::BaseInput;

use super::*;

const BASE: &str = "goi-nen-o";
const FAKE: &str = "goi-gia-o";

fn usb(l: &Lab) -> PathBuf {
    l.root.join("usb")
}

fn store(l: &Lab) -> ReceivedStore {
    ReceivedStore::new(&l.root.join("data"))
}

/// Gói gửi trước P (`BASE`) mã hóa trên ổ rời và gói tăng dần T (`PKG`) mượn khối của P, cùng mật khẩu `pw`.
fn drive_pair(l: &Lab, pw: &str) -> BaseInput {
    let base_m = Manifest {
        presync: true,
        ..test_manifest(BASE, vec![])
    };
    write_manifest(&usb(l), &base_m, Some(&key_for(pw, BASE)), None);
    let base = BaseInput::open_encrypted(
        &mut FileSource::open(&usb(l), BASE).unwrap(),
        &Password::new(pw.to_owned()).unwrap(),
    )
    .unwrap();
    let m = Manifest {
        base: Some(base.base_ref()),
        ..test_manifest(PKG, vec![])
    };
    write_manifest(&usb(l), &m, Some(&key_for(pw, PKG)), Some(&base));
    base
}

fn import(l: &mut Lab, id: &str, base_dir: Option<&Path>, pw: Option<&str>) -> Response {
    let dir = usb(l).join(id).to_string_lossy().into_owned();
    send(
        &mut l.agent,
        Call::ImportFrom {
            dir,
            base_dir: base_dir.map(|d| d.to_string_lossy().into_owned()),
            password: pw.map(|p| Secret::new(p.to_owned())),
        },
    )
}

fn plan_for(l: &mut Lab, id: &str) {
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: id.into(),
                ..test_plan("an")
            },
        },
    );
}

/// Mọi file dưới `dir` kèm nội dung.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let rel = p.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// Mọi thư mục dưới `dir`.
fn dirs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                out.push(e.path());
                todo.push(e.path());
            }
        }
    }
    out.sort();
    out
}

/// Đặt/bỏ cờ chỉ đọc cho mọi file dưới `dir` (giả ổ chống ghi: mở ghi file có sẵn bị từ chối).
fn set_readonly(dir: &Path, on: bool) {
    for f in files(dir).keys() {
        let p = dir.join(f);
        let mut perm = fs::metadata(&p).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(on);
        fs::set_permissions(&p, perm).unwrap();
    }
}

/// Agent thứ hai (tiến trình khác) cùng thư mục dữ liệu và máy với `l`.
fn second_agent(l: &Lab) -> (Agent, mpsc::Receiver<Event>) {
    let (tx, events) = mpsc::channel();
    let tx = Mutex::new(tx);
    let emit: Emit = Arc::new(move |e| {
        let _ = tx.lock().unwrap().send(e);
    });
    let mut agent = Agent::new(
        Config {
            data_dir: l.root.join("data"),
            elevated: true,
        },
        l.machine.clone(),
        Box::new(FakePairing::default()),
        emit,
    );
    ok(
        &mut agent,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    (agent, events)
}

/// Gói tăng dần mã hóa trên ổ rời, gói nền cạnh gói: `PackageReady { base, presync: false }`; áp ra đúng nội dung;
/// `state.json` mục `via = drive` (`applied`, `base` = P), P không có mục; ổ rời không đổi byte nào. Hoàn tác →
/// `rolled_back`. Rồi một agent khác (cùng thư mục dữ liệu) áp gói đầy đủ P → `BaseAlreadyApplied` (P đã làm nền cho T),
/// không đụng máy, không tạo mục cho P.
#[test]
fn drive_incremental_applies_and_full_base_is_refused_afterwards() {
    let pw = test_password();
    let mut l = lab();
    drive_pair(&l, &pw);
    // Ổ rời chỉ đọc, không có nhật ký nhận (`received.jsonl`): nhập chỉ đọc, không tạo gì trên ổ (Codex, PR 3b).
    for id in [BASE, PKG] {
        fs::remove_file(usb(&l).join(id).join(tos_transport::file::RECEIVED_LOG)).unwrap();
    }
    set_readonly(&usb(&l), true);
    let on_usb = files(&usb(&l));
    let dirs_before = dirs(&usb(&l));
    let r = import(&mut l, PKG, None, Some(&pw));
    assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    match l.events.try_recv().unwrap() {
        Event::PackageReady {
            package_id,
            base,
            presync,
            encrypted,
            ..
        } => {
            assert_eq!(package_id, PKG);
            assert_eq!(base.as_deref(), Some(BASE));
            assert!(!presync && encrypted);
        }
        e => panic!("{e:?}"),
    }
    plan_for(&mut l, PKG);
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert_eq!(
        fs::read(l.profile.join(r"Documents\a.txt")).unwrap(),
        CONTENT
    );
    let s = store(&l).read(PKG).found().expect("mục ổ rời");
    assert_eq!(
        (s.via, s.apply, s.base.as_deref(), s.encrypted),
        (Via::Drive, Apply::Applied, Some(BASE), true)
    );
    assert_eq!(store(&l).read(BASE), Load::Missing);
    assert_eq!(
        files(&usb(&l)),
        on_usb,
        "không ghi, không dọn gì trên ổ rời"
    );
    assert_eq!(dirs(&usb(&l)), dirs_before, "không tạo thư mục trên ổ rời");
    set_readonly(&usb(&l), false);

    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    until_finished(&mut l);
    assert_eq!(
        store(&l).read(PKG).found().unwrap().apply,
        Apply::RolledBack
    );

    let (mut other, other_events) = second_agent(&l);
    let r = send(
        &mut other,
        Call::ImportFrom {
            dir: usb(&l).join(BASE).to_string_lossy().into_owned(),
            base_dir: None,
            password: Some(Secret::new(pw.clone())),
        },
    );
    assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    ok(
        &mut other,
        Call::SetPlan {
            plan: Plan {
                package_id: BASE.into(),
                ..test_plan("an")
            },
        },
    );
    let e = fails(&mut other, Call::Start(None));
    assert_eq!(e.code, ErrorCode::BaseAlreadyApplied, "{e:?}");
    assert!(e.message.contains("áp chồng sẽ trộn lẫn"), "{e:?}");
    assert_eq!(store(&l).read(BASE), Load::Missing, "trả về như cũ");
    assert!(!l.profile.join(r"Documents\a.txt").exists());
    drop(other_events);
}

/// Gói nền đã áp từ ổ rời (mục `drive`, `applied`): `Start` gói tăng dần trên nó → `BaseAlreadyApplied`, mục của T
/// (vừa tạo) bị xóa như chưa từng áp, không đụng máy. Gói ổ rời trùng mã một gói nhận qua mạng → `BadRequest`, không
/// đụng `state.json`.
#[test]
fn drive_incremental_on_applied_base_and_same_id_as_received_are_refused() {
    let pw = test_password();
    let mut l = lab();
    drive_pair(&l, &pw);
    // Ghi `state.json` trực tiếp (như một lần áp trước): gốc dữ liệu phải có sẵn (CP-7: kho gói không tạo gốc).
    tos_core::plain_data_root(&l.root.join("data")).unwrap();
    let applied = PackageState {
        via: Via::Drive,
        received_unix: 1,
        encrypted: true,
        base: None,
        apply: Apply::Applied,
        opened: None,
        removed_unix: None,
    };
    store(&l)
        .write(BASE, &applied, &tos_core::win::WinFs)
        .unwrap();
    assert!(matches!(
        import(&mut l, PKG, None, Some(&pw)),
        Response::Ok { .. }
    ));
    plan_for(&mut l, PKG);
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::BaseAlreadyApplied, "{e:?}");
    assert!(
        e.message.contains(&format!("gói nền {BASE} đã được áp")),
        "{e:?}"
    );
    assert_eq!(store(&l).read(PKG), Load::Missing, "mục vừa tạo bị xóa");
    assert!(!l.profile.join("Documents").join("a.txt").exists());

    // Trùng mã: P đã nhận qua mạng trên máy này.
    let net = PackageState {
        via: Via::Network,
        apply: Apply::None,
        ..applied
    };
    store(&l).write(BASE, &net, &tos_core::win::WinFs).unwrap();
    assert!(matches!(
        import(&mut l, BASE, None, Some(&pw)),
        Response::Ok { .. }
    ));
    plan_for(&mut l, BASE);
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::BadRequest, "{e:?}");
    assert!(e.message.contains("đã nhận qua mạng"), "{e:?}");
    assert_eq!(store(&l).read(BASE).found().unwrap(), net);

    // Lần `Start` vừa bị từ chối đã mở journal trống (marker = P) rồi cất lại. Gói khác áp sau đó trong cùng agent:
    // marker phải thành gói đó, hoàn tác đúng gói (Codex, PR 3b).
    assert!(matches!(
        import(&mut l, PKG, None, Some(&pw)),
        Response::Ok { .. }
    ));
    plan_for(&mut l, PKG);
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert_eq!(
        fs::read_to_string(l.root.join(r"data\journal\package.txt")).unwrap(),
        PKG
    );
    let e = fails(
        &mut l.agent,
        Call::Rollback {
            package_id: BASE.into(),
        },
    );
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    until_finished(&mut l);
    assert_eq!(
        store(&l).read(PKG).found().unwrap().apply,
        Apply::RolledBack
    );
    assert_eq!(
        store(&l).read(BASE).found().unwrap(),
        net,
        "P không bị đụng"
    );
    assert!(!l.profile.join(r"Documents\a.txt").exists());
}

/// `base_dir`: tên thư mục phải là mã gói nền (khác → `BaseMismatch`, câu không có đường dẫn); gói nền không cạnh gói
/// → `BaseMissing`; chỉ rõ thư mục đúng ở chỗ khác thì mở được. Không lỗi nào tính vào bộ đếm sai. Log không đường dẫn.
#[test]
fn base_dir_must_name_the_base() {
    let pw = test_password();
    let mut l = lab();
    drive_pair(&l, &pw);
    let other = l.root.join("o-khac");
    fs::create_dir_all(other.join("ten-la")).unwrap();
    let (r, logs) = capture_logs(|| import(&mut l, PKG, Some(&other.join("ten-la")), Some(&pw)));
    let e = error_of(r);
    assert_eq!(e.code, ErrorCode::BaseMismatch, "{e:?}");
    assert!(
        !e.message.contains("o-khac") && !e.message.contains("ten-la"),
        "{e:?}"
    );
    assert!(
        !logs.contains("o-khac") && !logs.contains(r"\usb"),
        "{logs}"
    );

    fs::rename(usb(&l).join(BASE), other.join(BASE)).unwrap();
    let e = error_of(import(&mut l, PKG, None, Some(&pw)));
    assert_eq!(e.code, ErrorCode::BaseMissing, "{e:?}");
    assert!(e.message.contains(BASE), "{e:?}");
    let (r, logs) = capture_logs(|| import(&mut l, PKG, Some(&other.join(BASE)), Some(&pw)));
    assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    assert!(
        !logs.contains("o-khac") && !logs.contains(r"\usb"),
        "{logs}"
    );
    assert!(l.agent.unlock_failures.is_empty());
    assert!(matches!(
        l.events.try_recv().unwrap(),
        Event::PackageReady { base: Some(_), .. }
    ));
    // Áp được từ chỗ đã chỉ rõ.
    plan_for(&mut l, PKG);
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert_eq!(
        fs::read(l.profile.join(r"Documents\a.txt")).unwrap(),
        CONTENT
    );
}

/// Gói tăng dần giả (mật khẩu khác) trỏ vào gói nền thật trên ổ rời: `BaseMismatch` ("mật khẩu khác hoặc gói nền
/// hỏng"), đếm theo **mã gói nền**. Gói tăng dần thật mở được → đặt lại bộ đếm của gói nền; đủ 3 lần thì mọi gói tăng
/// dần trên gói nền đó bị từ chối trước Argon2, kể cả mật khẩu đúng.
#[test]
fn drive_base_wrong_password_counts_against_the_base() {
    let pw = test_password();
    let wrong = test_password() + "-khac";
    let mut l = lab();
    let base = drive_pair(&l, &pw);
    let m = Manifest {
        base: Some(base.base_ref()),
        ..test_manifest(FAKE, vec![])
    };
    write_manifest(&usb(&l), &m, Some(&key_for(&wrong, FAKE)), Some(&base));
    let fake = |l: &mut Lab| error_of(import(l, FAKE, None, Some(&wrong)));
    for _ in 0..2 {
        let e = fake(&mut l);
        assert_eq!(e.code, ErrorCode::BaseMismatch, "{e:?}");
        assert!(
            e.message.contains("mật khẩu khác hoặc gói nền hỏng"),
            "{e:?}"
        );
        assert!(!e.message.contains(&wrong) && !e.message.contains(&pw));
    }
    assert!(matches!(
        import(&mut l, PKG, None, Some(&pw)),
        Response::Ok { .. }
    ));
    for _ in 0..3 {
        assert_eq!(fake(&mut l).code, ErrorCode::BaseMismatch);
    }
    assert_eq!(fake(&mut l).code, ErrorCode::InvalidState);
    let e = error_of(import(&mut l, PKG, None, Some(&pw)));
    assert_eq!(e.code, ErrorCode::InvalidState, "gói nền bị khóa: {e:?}");
}

/// Gói tăng dần trên ổ rời bị tráo sau `ImportFrom` (gói nền bị thay bằng bản khác cùng mã): `Start` đọc lại theo dấu
/// và từ chối trước khi mở journal hay ghi `state.json`.
#[test]
fn swapped_drive_base_after_import_is_refused_before_journal() {
    let pw = test_password();
    let mut l = lab();
    drive_pair(&l, &pw);
    assert!(matches!(
        import(&mut l, PKG, None, Some(&pw)),
        Response::Ok { .. }
    ));
    plan_for(&mut l, PKG);
    fs::remove_dir_all(usb(&l).join(BASE)).unwrap();
    let other = Manifest {
        presync: true,
        created_unix: 99,
        ..test_manifest(BASE, vec![])
    };
    write_manifest(&usb(&l), &other, Some(&key_for(&pw, BASE)), None);
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::BaseMismatch, "{e:?}");
    assert_eq!(store(&l).read(PKG), Load::Missing);
    assert!(!l.root.join(r"data\journal\package.txt").exists());
    assert!(!l.profile.join("Documents").join("a.txt").exists());
}
