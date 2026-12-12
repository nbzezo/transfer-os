//! P6-1b máy đích: `state.json`, `PackageLocked`, `Unlock`, `ListReceived`, điều kiện gói nền và `prune` (ADR 0015
//! mục 7, ADR 0016 mục 5–6). Gói thật trên đĩa trong `<data>\incoming`, ghép đôi giả; mật khẩu sinh lúc chạy.

use tos_core::received::{
    Apply, Load, LockMode, NotBase, PackageState, ReceivedStore, Via, already_applied,
    opened_on_disk,
};
use tos_ipc::{ApplyState, ReceivedPackage};
use tos_package::BaseInput;
use tos_transport::net::{FetchRefusal, OpenRefusal, PruneRefusal};

use super::*;
use crate::received::{
    NOT_ENCRYPTED, base_candidate, base_candidates, fetch, hold_base, open_verdict, prune_verdict,
};

const BASE: &str = "goi-nen-1";

fn incoming(l: &Lab) -> PathBuf {
    l.root.join("data").join("incoming")
}

fn store(l: &Lab) -> ReceivedStore {
    ReceivedStore::new(&l.root.join("data"))
}

fn state_of(l: &Lab, id: &str) -> PackageState {
    store(l).read(id).found().expect("có state.json")
}

/// Manifest gói gửi trước (`presync`) mang mã `id`.
fn presync_manifest(id: &str) -> Manifest {
    Manifest {
        presync: true,
        created_unix: 11,
        ..test_manifest(id, vec![])
    }
}

/// Ghi `m` vào `incoming` như transport rồi báo `Received` như luồng mạng; trả sự kiện agent phát.
fn receive(l: &mut Lab, m: &Manifest, key: Option<&PackageKey>, base: Option<&BaseInput>) -> Event {
    receive_holding(l, m, key, base, HeldLock::default())
}

/// Như [`receive`], `Received` mang khóa dùng gói nền `hold` của lần nhận.
fn receive_holding(
    l: &mut Lab,
    m: &Manifest,
    key: Option<&PackageKey>,
    base: Option<&BaseInput>,
    hold: HeldLock,
) -> Event {
    let dir = write_manifest(&incoming(l), m, key, base);
    if l.agent.pair == PairState::Idle {
        ok(
            &mut l.agent,
            Call::Pair {
                role: Role::Target,
                peer: None,
            },
        );
    }
    let g = l.agent.generation;
    let base = base.map(|b| b.package_id().to_string());
    assert!(
        l.agent
            .pairing_event(g, PairingEvent::Received { dir, base, hold })
    );
    l.events.try_recv().expect("một sự kiện")
}

/// Gói gửi trước mã hóa đã nhận (chưa mở khóa) và gói tăng dần mã hóa trên nó, cùng mật khẩu `pw`.
pub(super) fn presync_then_incremental(l: &mut Lab, pw: &str) -> BaseInput {
    let base_m = presync_manifest(BASE);
    let ev = receive(l, &base_m, Some(&key_for(pw, BASE)), None);
    assert_eq!(
        ev,
        Event::PackageLocked {
            package_id: BASE.into()
        }
    );
    let base = BaseInput::open_encrypted(
        &mut FileSource::open(&incoming(l), BASE).unwrap(),
        &Password::new(pw.to_owned()).unwrap(),
    )
    .unwrap();
    let m = Manifest {
        base: Some(base.base_ref()),
        ..test_manifest(PKG, vec![])
    };
    let ev = receive(l, &m, Some(&key_for(pw, PKG)), Some(&base));
    assert_eq!(
        ev,
        Event::PackageLocked {
            package_id: PKG.into()
        }
    );
    base
}

pub(super) fn unlock(l: &mut Lab, id: &str, pw: Option<&str>) -> Response {
    send(
        &mut l.agent,
        Call::Unlock {
            package_id: id.into(),
            password: pw.map(|p| Secret::new(p.to_owned())),
        },
    )
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Không file nào dưới `<data>\packages` chứa `pw` (UTF-8 hay UTF-16).
fn assert_no_password_in_states(l: &Lab, pw: &str) {
    let mut todo = vec![l.root.join("data").join("packages")];
    let mut seen = 0;
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
                continue;
            }
            let bytes = fs::read(&p).unwrap();
            for needle in [pw.as_bytes().to_vec(), utf16(pw)] {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle),
                    "{} chứa mật khẩu",
                    p.display()
                );
            }
            seen += 1;
        }
    }
    assert!(seen > 0);
}

/// Gói mã hóa nhận qua mạng: `state.json` bền rồi `PackageLocked` (không hỏi mật khẩu, không mở gói); gói rõ mở
/// ngay (`PackageReady`) và có `opened`.
#[test]
fn received_packages_write_state_then_lock_or_open() {
    let pw = test_password();
    let mut l = lab();
    let ev = receive(
        &mut l,
        &test_manifest(PKG, vec![]),
        Some(&key_for(&pw, PKG)),
        None,
    );
    assert_eq!(
        ev,
        Event::PackageLocked {
            package_id: PKG.into()
        }
    );
    let s = state_of(&l, PKG);
    assert_eq!(
        (s.via, s.encrypted, s.base, s.apply, s.opened),
        (Via::Network, true, None, Apply::None, None)
    );
    assert!(l.events.try_recv().is_err());
    assert!(manifest_of(&mut l, PKG).is_err());

    let ev = receive(&mut l, &presync_manifest("goi-ro-1"), None, None);
    assert!(
        matches!(&ev, Event::PackageReady { package_id, encrypted: false, presync: true, .. }
            if package_id == "goi-ro-1"),
        "{ev:?}"
    );
    let s = state_of(&l, "goi-ro-1");
    assert!(!s.encrypted);
    let o = s.opened.expect("gói rõ: opened lúc nhận");
    assert_eq!(
        (o.source_hostname.as_str(), o.created_unix, o.presync),
        ("MAY", 11, true)
    );
}

/// Nhận lại cùng mã không đặt lại `apply`; `state.json` hỏng thì không mở bản vừa nhận và không đoán lại.
#[test]
fn receiving_again_keeps_apply_state() {
    let pw = test_password();
    let mut l = lab();
    let m = test_manifest(PKG, vec![]);
    let key = key_for(&pw, PKG);
    receive(&mut l, &m, Some(&key), None);
    store(&l).set_apply(PKG, Apply::RolledBack, &WinFs).unwrap();
    receive(&mut l, &m, Some(&key), None);
    assert_eq!(state_of(&l, PKG).apply, Apply::RolledBack);
    let path = l.root.join(r"data\packages").join(PKG).join("state.json");
    fs::write(&path, b"{").unwrap();
    match receive(&mut l, &m, Some(&key), None) {
        Event::Warning { message } => assert!(message.contains("trạng thái"), "{message}"),
        e => panic!("{e:?}"),
    }
    assert_eq!(
        fs::read(&path).unwrap(),
        b"{",
        "file hỏng không bị đoán lại"
    );
}

/// ADR 0016 mục 5: nhận lại (đè byte) gói đang áp / đã áp → không mở, không áp, `state.json` giữ nguyên từng byte
/// (`apply`, `opened` cũ), Warning câu cố định chỉ kèm mã gói, không xóa gì (gói khác còn nguyên). Byte gói đã đổi nên
/// băm trong `opened` không còn khớp: lần đọc sau coi như chưa mở.
///
/// Ca `applying` qua mạng ngoài đời chỉ xảy ra khi `state.json` còn `applying` (áp dở rồi agent khởi động lại): đang áp
/// thì agent bận, không ghép đôi được. Test đặt thẳng `applying` vào `state.json` để kiểm nhánh đó.
#[test]
fn receiving_over_applying_or_applied_keeps_state() {
    let pw = test_password();
    for apply in [Apply::Applying, Apply::Applied] {
        let mut l = lab();
        let key = key_for(&pw, PKG);
        receive(&mut l, &test_manifest(PKG, vec![]), Some(&key), None);
        assert!(matches!(
            unlock(&mut l, PKG, Some(&pw)),
            Response::Ok {
                result: Reply::Ok,
                ..
            }
        ));
        while l.events.try_recv().is_ok() {}
        receive(&mut l, &presync_manifest("goi-khac"), None, None);
        store(&l).set_apply(PKG, apply, &WinFs).unwrap();
        let path = l.root.join(r"data\packages").join(PKG).join("state.json");
        let before = fs::read(&path).unwrap();
        let old = state_of(&l, PKG);
        assert!(
            opened_on_disk(&old, &incoming(&l).join(PKG)).is_some(),
            "trước khi nhận lại: đã mở"
        );

        let newer = Manifest {
            created_unix: 99,
            ..test_manifest(PKG, vec![])
        };
        let ev = receive(&mut l, &newer, Some(&key), None);
        assert_eq!(
            ev,
            Event::Warning {
                message: already_applied(PKG)
            },
            "{apply:?}"
        );
        assert!(
            l.events.try_recv().is_err(),
            "không PackageLocked/PackageReady"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "{apply:?}: state.json giữ nguyên"
        );
        let s = state_of(&l, PKG);
        assert_eq!((s.apply, &s.opened), (apply, &old.opened));
        assert!(
            opened_on_disk(&s, &incoming(&l).join(PKG)).is_none(),
            "{apply:?}: byte đã đổi → coi như chưa mở"
        );
        assert!(incoming(&l).join(PKG).is_dir());
        assert!(incoming(&l).join("goi-khac").is_dir());
        assert!(store(&l).read("goi-khac").found().is_some());
    }
}

/// ADR 0016 Kiểm tra: gói gửi trước mã hóa **chưa từng mở** → gói tăng dần → `Unlock` **một lần** → áp được; xong thì
/// `applied`, dọn cả hai thư mục gói. `state.json` không chứa mật khẩu (UTF-8, UTF-16).
/// Log thời gian Argon2 cho lượt VM (Lead-P6): `Unlock` máy đích và mở gói nền máy nguồn (`source::open_base`), mật
/// khẩu UTF-8. Dòng log có mã gói, mã gói nền, số ms; không có mật khẩu.
#[test]
fn argon2_timing_logs_ids_and_ms_only() {
    let pw = format!("mật-khẩu-thử-{}", test_password());
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    // Sai mật khẩu: vẫn log thời gian (chỉ mã gói, ms), không lộ mật khẩu đã gõ.
    let wrong = format!("sai-mật-khẩu-{}", test_password());
    let (r, logs) = capture_logs(|| unlock(&mut l, PKG, Some(&wrong)));
    assert!(
        matches!(&r, Response::Err { error, .. } if error.code == ErrorCode::WrongPassword),
        "{r:?}"
    );
    assert_argon2_line(&logs, "package unlocked", PKG, Some(BASE), &wrong);
    assert!(!logs.contains(&pw));
    let (r, logs) = capture_logs(|| unlock(&mut l, PKG, Some(&pw)));
    assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    assert_argon2_line(&logs, "package unlocked", PKG, Some(BASE), &pw);

    let blob = |f: &str| fs::read(incoming(&l).join(BASE).join(f)).unwrap();
    let (base, logs) = capture_logs(|| {
        crate::source::open_base(
            "goi-gui-moi",
            BASE,
            blob("index.json"),
            blob("manifest.json"),
            BaseUnlock(Password::for_unlock(pw.clone())),
        )
    });
    assert!(base.is_some(), "gói nền dùng được");
    assert_argon2_line(&logs, "base opened", "goi-gui-moi", Some(BASE), &pw);
}

#[test]
fn unopened_presync_then_incremental_unlock_once_and_apply() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let s = state_of(&l, PKG);
    assert_eq!(s.base.as_deref(), Some(BASE));
    assert!(state_of(&l, BASE).opened.is_none(), "gói nền chưa mở khóa");

    match unlock(&mut l, PKG, Some(&pw)) {
        Response::Ok {
            result: Reply::Ok, ..
        } => {}
        r => panic!("{r:?}"),
    }
    match l.events.try_recv().unwrap() {
        Event::PackageReady {
            package_id,
            base,
            encrypted: true,
            presync: false,
            ..
        } => {
            assert_eq!(package_id, PKG);
            assert_eq!(base.as_deref(), Some(BASE));
        }
        e => panic!("{e:?}"),
    }
    let o = state_of(&l, PKG).opened.expect("opened sau Unlock");
    assert_eq!(o.source_hostname, "MAY");
    assert_no_password_in_states(&l, &pw);

    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: test_plan("an"),
        },
    );
    // Chạy đua `held` ↔ `applying` ("ghi trước, đọc sau" ở cả hai bên), gọi thẳng hàm kiểm của máy nhận trên cùng
    // ô `held` mà `start` đọc. Lần nhận giữ gói nền trước → `start` thấy và không áp (áp xong sẽ dọn gói nền).
    hold_base(
        &l.pairing.2,
        &store(&l),
        &incoming(&l),
        &BASE.to_ascii_uppercase(),
    )
    .unwrap();
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("gói nền"), "{e:?}");
    assert_eq!(
        state_of(&l, PKG).apply,
        Apply::None,
        "không để lại applying"
    );
    *l.pairing.2.lock().unwrap() = None;
    ok(&mut l.agent, Call::Start(None));
    assert_eq!(state_of(&l, PKG).apply, Apply::Applying);
    // `start` ghi `applying` trước → lần nhận sau bị từ chối và không để lại `held`.
    assert_eq!(
        hold_base(&l.pairing.2, &store(&l), &incoming(&l), BASE).err(),
        Some(NotBase::Applied)
    );
    assert_eq!(
        *l.pairing.2.lock().unwrap(),
        None,
        "bị từ chối thì trả held về"
    );
    let evs = until_finished(&mut l);
    assert!(
        !evs.iter().any(|e| matches!(e, Event::Warning { .. })),
        "{evs:?}"
    );
    assert_eq!(
        fs::read(l.profile.join(r"Documents\a.txt")).unwrap(),
        CONTENT
    );
    assert_eq!(state_of(&l, PKG).apply, Apply::Applied);
    assert!(!incoming(&l).join(PKG).exists());
    assert!(!incoming(&l).join(BASE).exists());
    assert_no_password_in_states(&l, &pw);

    // Hoàn tác xong → `rolled_back`.
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    until_finished(&mut l);
    assert_eq!(state_of(&l, PKG).apply, Apply::RolledBack);
}

/// Hai trường hợp mật khẩu của `Unlock` (không tính vào bộ đếm sai): gói mã hóa không mật khẩu →
/// `PasswordRequired`; gói rõ có mật khẩu → `BadRequest` câu cố định, gói đang mở giữ nguyên.
#[test]
fn unlock_password_cases_are_not_counted() {
    let pw = test_password();
    let mut l = lab();
    receive(
        &mut l,
        &test_manifest(PKG, vec![]),
        Some(&key_for(&pw, PKG)),
        None,
    );
    receive(&mut l, &presync_manifest("goi-ro-1"), None, None);
    let _ = l.events.try_recv();
    assert!(l.agent.manifest.is_some());
    for _ in 0..4 {
        let e = error_of(unlock(&mut l, PKG, None));
        assert_eq!(e.code, ErrorCode::PasswordRequired, "{e:?}");
        let e = error_of(unlock(&mut l, "goi-ro-1", Some(&pw)));
        assert_eq!(
            (e.code, e.message.as_str()),
            (ErrorCode::BadRequest, NOT_ENCRYPTED)
        );
        assert!(!e.message.contains(&pw));
    }
    assert_eq!(
        l.agent.manifest.as_ref().map(|m| m.package_id.as_str()),
        Some("goi-ro-1")
    );
    assert!(l.agent.unlock_failures.is_empty());
    // Vẫn mở được bằng đúng mật khẩu (chưa bị khóa bởi các lần trên).
    assert!(matches!(
        unlock(&mut l, PKG, Some(&pw)),
        Response::Ok { .. }
    ));
}

/// Sai 3 lần (chung bộ đếm với `import_from`, theo mã gói viết thường) → từ chối trước khi đọc gói, kể cả mật khẩu
/// đúng. Lời báo không lộ mật khẩu thử.
#[test]
fn unlock_wrong_password_three_times_shares_counter() {
    let pw = test_password();
    let wrong = test_password() + "-sai";
    let mut l = lab();
    let key = key_for(&pw, PKG);
    receive(&mut l, &test_manifest(PKG, vec![]), Some(&key), None);
    // Cùng gói trên ổ rời: hai lần sai qua `import_from`.
    let usb = write_package_keyed(&l.root, PKG, vec![], Some(&key));
    for _ in 0..2 {
        let e = error_of(import_with(&mut l, &usb, Some(&wrong)));
        assert_eq!(e.code, ErrorCode::WrongPassword);
    }
    let e = error_of(unlock(&mut l, &PKG.to_ascii_uppercase(), Some(&wrong)));
    assert_eq!(e.code, ErrorCode::WrongPassword);
    assert!(!e.message.contains(&wrong));
    let e = error_of(unlock(&mut l, PKG, Some(&pw)));
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    assert!(state_of(&l, PKG).opened.is_none());
    assert_no_password_in_states(&l, &pw);
    assert_no_password_in_states(&l, &wrong);
}

/// Gói tăng dần do người khác tạo bằng mật khẩu khác, trỏ vào gói nền thật (hợp đồng P6-3 (a2)): mở khóa được gói
/// tăng dần nhưng không mở được gói nền → `BaseMismatch` ("mật khẩu khác hoặc gói nền hỏng"), đếm theo **mã gói
/// nền**, không theo gói tăng dần. Mở đúng gói tăng dần thật thì đặt lại bộ đếm của gói nền; đủ 3 lần sai thì mọi
/// gói tăng dần trên gói nền đó bị từ chối trước Argon2, kể cả mật khẩu đúng (chỉ chặn dùng làm nền, không mất gì).
#[test]
fn base_wrong_password_counts_against_the_base() {
    let pw = test_password();
    let other = test_password() + "-khac";
    let mut l = lab();
    let base = presync_then_incremental(&mut l, &pw);
    incremental_on(&mut l, &other, &base, TANG_2);
    let fake = |l: &mut Lab| error_of(unlock(l, TANG_2, Some(&other)));
    for _ in 0..2 {
        let e = fake(&mut l);
        assert_eq!(e.code, ErrorCode::BaseMismatch, "{e:?}");
        assert!(
            e.message.contains("mật khẩu khác hoặc gói nền hỏng"),
            "{e:?}"
        );
        assert!(!e.message.contains(&other) && !e.message.contains(&pw));
    }
    // Gói tăng dần thật mở được: đặt lại bộ đếm của gói nền.
    assert!(matches!(
        unlock(&mut l, PKG, Some(&pw)),
        Response::Ok { .. }
    ));
    for _ in 0..3 {
        assert_eq!(fake(&mut l).code, ErrorCode::BaseMismatch);
    }
    let e = fake(&mut l);
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    let e = error_of(unlock(&mut l, PKG, Some(&pw)));
    assert_eq!(e.code, ErrorCode::InvalidState, "gói nền bị khóa: {e:?}");
    assert_no_password_in_states(&l, &other);
}

/// Gói nền cùng mã nhưng index khác (gói nền bị thay) → `BaseMismatch`; gói nền đang áp / đã áp →
/// `BaseAlreadyApplied`; mất `state.json` hay thư mục gói nền → `BaseMissing`. Không lần nào tính vào bộ đếm.
#[test]
fn unlock_checks_base_package() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let ops = WinFs;
    for apply in [Apply::Applying, Apply::Applied] {
        store(&l).set_apply(BASE, apply, &ops).unwrap();
        let e = error_of(unlock(&mut l, PKG, Some(&pw)));
        assert_eq!(e.code, ErrorCode::BaseAlreadyApplied, "{e:?}");
    }
    store(&l).set_apply(BASE, Apply::None, &ops).unwrap();
    // Gói nền bị thay bằng gói gửi trước khác cùng mã (nội dung khác → index khác).
    fs::remove_dir_all(incoming(&l).join(BASE)).unwrap();
    write_manifest(
        &incoming(&l),
        &Manifest {
            created_unix: 99,
            ..presync_manifest(BASE)
        },
        Some(&key_for(&pw, BASE)),
        None,
    );
    let e = error_of(unlock(&mut l, PKG, Some(&pw)));
    assert_eq!(e.code, ErrorCode::BaseMismatch, "{e:?}");
    fs::remove_dir_all(incoming(&l).join(BASE)).unwrap();
    let e = error_of(unlock(&mut l, PKG, Some(&pw)));
    assert_eq!(e.code, ErrorCode::BaseMissing, "{e:?}");
    assert!(l.agent.unlock_failures.is_empty());
    assert!(l.agent.manifest.is_none());
}

/// `Unlock` chỉ theo `state.json` (nhận qua mạng) và `incoming\<mã>`: gói chỉ có trên ổ rời, mã xấu, `state.json`
/// hỏng → từ chối; không bao giờ là đường dẫn.
#[test]
fn unlock_looks_up_only_received_packages() {
    let pw = test_password();
    let mut l = lab();
    write_package_keyed(&l.root, PKG, vec![], Some(&key_for(&pw, PKG)));
    let e = error_of(unlock(&mut l, PKG, Some(&pw)));
    assert_eq!(e.code, ErrorCode::InvalidState);
    let bad = l.root.join("usb").join(PKG).to_string_lossy().into_owned();
    let e = error_of(unlock(&mut l, &bad, Some(&pw)));
    assert_eq!(e.code, ErrorCode::BadRequest);
    receive(
        &mut l,
        &test_manifest(PKG, vec![]),
        Some(&key_for(&pw, PKG)),
        None,
    );
    fs::write(
        l.root.join(r"data\packages").join(PKG).join("state.json"),
        b"{",
    )
    .unwrap();
    let e = error_of(unlock(&mut l, PKG, Some(&pw)));
    assert_eq!(e.code, ErrorCode::InvalidState);
}

/// Gói trên ổ bị thay sau khi nhận (state mã hóa mà ổ là gói rõ) → từ chối, không mở.
#[test]
fn unlock_refuses_package_swapped_to_plain() {
    let pw = test_password();
    let mut l = lab();
    receive(
        &mut l,
        &test_manifest(PKG, vec![]),
        Some(&key_for(&pw, PKG)),
        None,
    );
    fs::remove_dir_all(incoming(&l).join(PKG)).unwrap();
    write_manifest(&incoming(&l), &test_manifest(PKG, vec![]), None, None);
    let e = error_of(unlock(&mut l, PKG, Some(&pw)));
    assert_eq!(e.code, ErrorCode::Failed);
    assert!(e.message.contains("bị thay"), "{e:?}");
    assert!(l.agent.manifest.is_none());
}

/// `Unlock` không có trong danh sách lệnh nhận khi bận (đang áp).
#[test]
fn unlock_is_refused_while_busy() {
    assert!(!allowed_while_busy(&Call::Unlock {
        package_id: PKG.into(),
        password: None,
    }));
}

/// Gói đang là nền của lần nhận dở thì không áp được.
#[test]
fn held_base_is_not_applied() {
    let mut l = lab();
    load(&mut l, "an");
    *l.pairing.2.lock().unwrap() = Some(PKG.to_ascii_uppercase());
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("gói nền"), "{e:?}");
    *l.pairing.2.lock().unwrap() = None;
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
}

/// `ListReceived`: chỉ gói nhận qua mạng, mới nhận trước, tên máy chỉ khi `opened` còn khớp băm trên ổ.
#[test]
fn list_received_from_state_files() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let ops = WinFs;
    // Thời điểm nhận cố định để thứ tự không phụ thuộc đồng hồ.
    for (id, t) in [(BASE, 10), (PKG, 20)] {
        let mut s = state_of(&l, id);
        s.received_unix = t;
        store(&l).write(id, &s, &ops).unwrap();
    }
    store(&l)
        .write(
            "o-ro-dia",
            &PackageState {
                via: Via::Drive,
                received_unix: 30,
                encrypted: false,
                base: None,
                apply: Apply::None,
                opened: None,
                removed_unix: None,
            },
            &ops,
        )
        .unwrap();
    let Reply::Received(list) = ok(&mut l.agent, Call::ListReceived) else {
        panic!()
    };
    assert_eq!(
        list,
        vec![
            ReceivedPackage {
                package_id: PKG.into(),
                received_unix: 20,
                encrypted: true,
                incremental: true,
                apply: ApplyState::None,
                opened: None,
            },
            ReceivedPackage {
                package_id: BASE.into(),
                received_unix: 10,
                encrypted: true,
                incremental: false,
                apply: ApplyState::None,
                opened: None,
            },
        ]
    );
    assert!(matches!(
        unlock(&mut l, PKG, Some(&pw)),
        Response::Ok { .. }
    ));
    let Reply::Received(list) = ok(&mut l.agent, Call::ListReceived) else {
        panic!()
    };
    let o = list[0].opened.as_ref().expect("opened");
    assert_eq!((o.source_hostname.as_str(), o.presync), ("MAY", false));
    // index trên ổ đổi → không còn coi là đã mở.
    let index = incoming(&l).join(PKG).join(tos_package::INDEX);
    let mut bytes = fs::read(&index).unwrap();
    bytes.push(b'\n');
    fs::write(&index, bytes).unwrap();
    let Reply::Received(list) = ok(&mut l.agent, Call::ListReceived) else {
        panic!()
    };
    assert!(list[0].opened.is_none());
    let text = serde_json::to_string(&list).unwrap();
    assert!(!text.contains("incoming") && !text.contains('\\'), "{text}");
}

/// Một hàm điều kiện cho danh sách `Info`, `Fetch`, `Open { base }`: chỉ gói nhận qua mạng, mã hóa, không tăng dần,
/// chưa áp, còn thư mục gói; tối đa `MAX_BASE_CANDIDATES`, mới nhận trước. Gói chưa mở: tên máy rỗng, `created_unix`
/// = lúc nhận.
#[test]
fn base_candidates_follow_one_condition() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    receive(&mut l, &presync_manifest("goi-ro-1"), None, None);
    let (st, inc) = (store(&l), incoming(&l));
    let received = state_of(&l, BASE).received_unix;
    let ids = |v: Vec<tos_transport::net::BaseCandidate>| -> Vec<String> {
        v.into_iter().map(|c| c.package_id).collect()
    };
    let c = base_candidate(&st, &inc, BASE).unwrap();
    assert_eq!((c.created_unix, c.source_hostname.as_str()), (received, ""));
    assert_eq!(ids(base_candidates(&st, &inc)), vec![BASE.to_string()]);
    assert_eq!(
        base_candidate(&st, &inc, PKG).unwrap_err(),
        tos_core::received::NotBase::NotListed
    );
    assert_eq!(
        fetch(&st, &inc, "goi-ro-1", tos_package::INDEX),
        Err(FetchRefusal::NotEncrypted)
    );
    assert_eq!(
        fetch(&st, &inc, "khong-co", tos_package::INDEX),
        Err(FetchRefusal::NotListed)
    );
    assert_eq!(
        fetch(&st, &inc, BASE, tos_package::INDEX).unwrap(),
        fs::read(inc.join(BASE).join(tos_package::INDEX)).unwrap()
    );
    let ops = WinFs;
    for apply in [Apply::Applying, Apply::Applied] {
        st.set_apply(BASE, apply, &ops).unwrap();
        assert!(base_candidates(&st, &inc).is_empty());
        assert_eq!(
            fetch(&st, &inc, BASE, tos_package::MANIFEST),
            Err(FetchRefusal::Applied)
        );
    }
    st.set_apply(BASE, Apply::RolledBack, &ops).unwrap();
    assert_eq!(base_candidates(&st, &inc).len(), 1);
    // Thư mục gói mất → không làm nền.
    fs::rename(inc.join(BASE), inc.join("x")).unwrap();
    assert_eq!(
        fetch(&st, &inc, BASE, tos_package::INDEX),
        Err(FetchRefusal::Unreadable)
    );
    fs::rename(inc.join("x"), inc.join(BASE)).unwrap();
    // `state.json` hỏng → coi như có thể đã áp.
    let path = l.root.join(r"data\packages").join(BASE).join("state.json");
    let good = fs::read(&path).unwrap();
    fs::write(&path, b"{").unwrap();
    assert_eq!(
        fetch(&st, &inc, BASE, tos_package::INDEX),
        Err(FetchRefusal::Applied)
    );
    fs::write(&path, good).unwrap();

    // Trần của làn T: 16, mới nhận trước.
    // Thư mục gói chỉ cần hai blob (hàm điều kiện không giải mã); tránh 20 lần Argon2.
    for n in 0..20i64 {
        let id = format!("nen-{n:02}");
        fs::create_dir_all(inc.join(&id)).unwrap();
        for name in [tos_package::MANIFEST, tos_package::INDEX] {
            fs::write(inc.join(&id).join(name), b"{}").unwrap();
        }
        st.write(
            &id,
            &PackageState {
                via: Via::Network,
                received_unix: received + 1 + n,
                encrypted: true,
                base: None,
                apply: Apply::None,
                opened: None,
                removed_unix: None,
            },
            &ops,
        )
        .unwrap();
    }
    let got = ids(base_candidates(&st, &inc));
    assert_eq!(got.len(), tos_transport::net::MAX_BASE_CANDIDATES);
    assert_eq!(got[0], "nen-19");
    assert!(!got.contains(&BASE.to_string()), "cũ nhất bị cắt");
}

/// `prune` thật: gói đang/đã áp (hay `state.json` hỏng) → `Applied`; gói là nền của gói tăng dần chưa áp →
/// `InUseAsBase`; gói mới (chưa có `state.json`) → cho dọn. `open` (P6-1b c) cùng các trường hợp, nhưng tách
/// `Applying` khỏi `Applied`.
#[test]
fn prune_and_open_verdicts_follow_state() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let st = store(&l);
    let ops = WinFs;
    assert_eq!(prune_verdict(&st, "goi-moi"), Ok(()));
    assert_eq!(prune_verdict(&st, PKG), Ok(()));
    assert_eq!(prune_verdict(&st, BASE), Err(PruneRefusal::InUseAsBase));
    assert_eq!(open_verdict(&st, "goi-moi"), Ok(()));
    assert_eq!(open_verdict(&st, PKG), Ok(()));
    assert_eq!(open_verdict(&st, BASE), Err(OpenRefusal::InUseAsBase));
    st.set_apply(PKG, Apply::Applying, &ops).unwrap();
    assert_eq!(open_verdict(&st, PKG), Err(OpenRefusal::Applying));
    assert_eq!(open_verdict(&st, BASE), Err(OpenRefusal::InUseAsBase));
    st.set_apply(PKG, Apply::Applied, &ops).unwrap();
    assert_eq!(open_verdict(&st, PKG), Err(OpenRefusal::Applied));
    assert_eq!(prune_verdict(&st, BASE), Ok(()));
    assert_eq!(open_verdict(&st, BASE), Ok(()));
    for (apply, open) in [
        (Apply::Applying, OpenRefusal::Applying),
        (Apply::Applied, OpenRefusal::Applied),
    ] {
        st.set_apply(BASE, apply, &ops).unwrap();
        assert_eq!(prune_verdict(&st, BASE), Err(PruneRefusal::Applied));
        assert_eq!(open_verdict(&st, BASE), Err(open));
    }
    fs::write(
        l.root.join(r"data\packages").join(PKG).join("state.json"),
        b"{",
    )
    .unwrap();
    assert_eq!(prune_verdict(&st, PKG), Err(PruneRefusal::Applied));
    assert_eq!(open_verdict(&st, PKG), Err(OpenRefusal::Applied));
    assert!(matches!(st.read(PKG), Load::Corrupt));
}

/// Gói tăng dần thứ hai `TANG_2` trên cùng gói nền, cùng mật khẩu.
const TANG_2: &str = "goi-tang-2";

fn incremental_on(l: &mut Lab, pw: &str, base: &BaseInput, id: &str) {
    let m = Manifest {
        base: Some(base.base_ref()),
        ..test_manifest(id, vec![])
    };
    let ev = receive(l, &m, Some(&key_for(pw, id)), Some(base));
    assert_eq!(
        ev,
        Event::PackageLocked {
            package_id: id.into()
        }
    );
}

/// Mở khóa gói `id` và đặt lựa chọn, sẵn sàng `Start`.
fn open_for_start(l: &mut Lab, id: &str, pw: &str) {
    assert!(matches!(unlock(l, id, Some(pw)), Response::Ok { .. }));
    assert!(matches!(
        l.events.try_recv().unwrap(),
        Event::PackageReady { .. }
    ));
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

fn removed(l: &Lab, id: &str) -> bool {
    state_of(l, id).removed_unix.is_some()
}

/// Hai gói tăng dần cùng gói nền (ADR 0016 mục 5, sửa 2026-12-12): chỉ một gói áp được (gói thứ hai chỉ mang phần
/// khác so với gói nền, không so với gói nền + gói thứ nhất). Áp gói thứ nhất xong thì gói thứ hai không bao giờ áp được
/// nữa, nên gói nền được dọn ngay; gói thứ hai bị từ chối `BaseAlreadyApplied` (kể cả sau khi hoàn tác), gói nền không
/// làm nền được nữa, không còn trong `ListReceived`.
#[test]
fn two_incrementals_on_one_base_apply_only_one() {
    let pw = test_password();
    let mut l = lab();
    let base = presync_then_incremental(&mut l, &pw);
    incremental_on(&mut l, &pw, &base, TANG_2);

    open_for_start(&mut l, PKG, &pw);
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert!(!incoming(&l).join(PKG).exists());
    assert!(removed(&l, PKG));
    assert!(
        !incoming(&l).join(BASE).exists(),
        "gói thứ hai không áp được nữa: dọn gói nền"
    );
    assert!(removed(&l, BASE));

    let refused = |l: &mut Lab| match unlock(l, TANG_2, Some(&pw)) {
        Response::Err { error, .. } => error,
        r => panic!("{r:?}"),
    };
    let e = refused(&mut l);
    assert_eq!(e.code, ErrorCode::BaseAlreadyApplied);
    assert!(
        e.message.contains("làm nền cho một gói tăng dần khác"),
        "{e:?}"
    );
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    until_finished(&mut l);
    assert_eq!(
        refused(&mut l).code,
        ErrorCode::BaseAlreadyApplied,
        "hoàn tác cũng chặn"
    );
    assert_eq!(state_of(&l, TANG_2).apply, Apply::None);
    // Gói nền đã dọn (`Unreadable`); ca còn nguyên mà đã làm nền: `base_used_by_rolled_back_incremental_is_not_offered`.
    assert_eq!(
        hold_base(&l.pairing.2, &store(&l), &incoming(&l), BASE).err(),
        Some(NotBase::Unreadable)
    );
    let Reply::Received(list) = ok(&mut l.agent, Call::ListReceived) else {
        panic!()
    };
    assert!(list.iter().all(|p| p.package_id != BASE), "{list:?}");
    // Gói nền đã dọn: `Unlock` báo rõ, không "không tìm thấy".
    let e = match unlock(&mut l, BASE, Some(&pw)) {
        Response::Err { error, .. } => error,
        r => panic!("{r:?}"),
    };
    assert_eq!(e.message, crate::received::removed_line(BASE));
}

/// Gói nền đã làm nền cho một gói tăng dần đã hoàn tác (`rolled_back`): `base_candidate`/`hold_base` cùng điều kiện với
/// bên áp, nên lần nhận mới không nhận trên gói nền đó (máy nguồn gửi bản đầy đủ ngay), không để bị từ chối lúc áp.
#[test]
fn base_used_by_rolled_back_incremental_is_not_offered() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let (st, inc) = (store(&l), incoming(&l));
    assert!(base_candidate(&st, &inc, BASE).is_ok());
    st.set_apply(PKG, Apply::RolledBack, &WinFs).unwrap();
    assert_eq!(
        base_candidate(&st, &inc, BASE).err(),
        Some(NotBase::Applied)
    );
    assert!(base_candidates(&st, &inc).is_empty());
    assert_eq!(
        hold_base(&l.pairing.2, &st, &inc, BASE).err(),
        Some(NotBase::Applied)
    );
    // Chính gói đó áp lại được (không tự chặn mình).
    assert!(tos_core::received::net::use_base(&st, &inc, PKG, BASE).is_ok());
}

/// Hai gói tăng dần cùng nền đua nhau (hai luồng, rào chắn, nhiều lượt): mỗi bên ghi `applying` của mình rồi mới
/// `use_base` (kiểm gói nền đã bị gói khác dùng chưa). Không lượt nào cả hai cùng đi tiếp.
#[test]
fn two_incrementals_never_both_use_the_base() {
    use std::sync::Barrier;
    let pw = test_password();
    let mut l = lab();
    let base = presync_then_incremental(&mut l, &pw);
    incremental_on(&mut l, &pw, &base, TANG_2);
    let (st, inc) = (store(&l), incoming(&l));
    let (q0, r0) = (state_of(&l, PKG), state_of(&l, TANG_2));
    let mut seen = [0usize; 4];
    for _ in 0..40 {
        st.write(PKG, &q0, &WinFs).unwrap();
        st.write(TANG_2, &r0, &WinFs).unwrap();
        let gate = Arc::new(Barrier::new(2));
        let side = |me: &'static str| {
            let (g, s, i) = (gate.clone(), st.clone(), inc.clone());
            std::thread::spawn(move || {
                g.wait();
                s.set_apply(me, Apply::Applying, &WinFs).unwrap();
                tos_core::received::net::use_base(&s, &i, me, BASE).is_ok()
            })
        };
        let (q, r) = (side(PKG), side(TANG_2));
        let (q, r) = (q.join().unwrap(), r.join().unwrap());
        assert!(!(q && r), "cả hai cùng áp trên một gói nền");
        seen[usize::from(q) * 2 + usize::from(r)] += 1;
    }
    assert_eq!(seen[3], 0, "{seen:?}");
}

/// Chương trình khác đang dùng gói nền (giữ khóa dùng, như một lần nhận khác): áp vẫn chạy (khóa dùng chung được),
/// nhưng bước dọn không xóa gói nền.
#[test]
fn base_in_use_elsewhere_is_not_removed() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let other = store(&l)
        .lock(BASE, LockMode::Use)
        .unwrap()
        .expect("khóa dùng");
    open_for_start(&mut l, PKG, &pw);
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert_eq!(state_of(&l, PKG).apply, Apply::Applied);
    assert!(!incoming(&l).join(PKG).exists());
    assert!(
        incoming(&l)
            .join(BASE)
            .join(tos_package::MANIFEST)
            .is_file()
    );
    assert!(!removed(&l, BASE));
    drop(other);
}

/// Bên dọn của chương trình khác đang giữ khóa gói nền: `Start` từ chối câu rõ ràng, trả `apply` về cũ, không đụng
/// máy; lần nhận khác không giữ được gói nền đó (máy nguồn gửi bản đầy đủ). Nhả khóa thì áp được.
#[test]
fn cleaner_blocks_start_and_hold() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    open_for_start(&mut l, PKG, &pw);
    let cleaner = store(&l)
        .lock(BASE, LockMode::Clean)
        .unwrap()
        .expect("khóa dọn");
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::Failed);
    assert!(e.message.contains("đang được dọn"), "{e:?}");
    assert_eq!(state_of(&l, PKG).apply, Apply::None);
    assert!(!l.profile.join(r"Documents\a.txt").exists());
    assert_eq!(
        hold_base(&l.pairing.2, &store(&l), &incoming(&l), BASE).err(),
        Some(NotBase::Unreadable)
    );
    assert_eq!(*l.pairing.2.lock().unwrap(), None);
    drop(cleaner);
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert!(!incoming(&l).join(BASE).exists());
}

/// Gói nền đã dọn (thiếu `manifest.json`, hay dấu trong `state.json`): không làm nền khi nhận, `Start` gói tăng dần
/// từ chối và không áp nửa chừng (thiếu `manifest.json`: đọc lại gói theo dấu báo `BaseMissing` trước khi mở journal);
/// `Unlock` báo `BaseMissing`.
#[test]
fn removed_base_is_refused() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    open_for_start(&mut l, PKG, &pw);
    fs::remove_file(incoming(&l).join(BASE).join(tos_package::MANIFEST)).unwrap();
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::BaseMissing, "{e:?}");
    assert_eq!(state_of(&l, PKG).apply, Apply::None);
    assert!(!l.profile.join(r"Documents\a.txt").exists());
    assert_eq!(
        hold_base(&l.pairing.2, &store(&l), &incoming(&l), BASE).err(),
        Some(NotBase::Unreadable)
    );

    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let mut s = state_of(&l, BASE);
    s.removed_unix = Some(1);
    store(&l).write(BASE, &s, &WinFs).unwrap();
    assert_eq!(
        hold_base(&l.pairing.2, &store(&l), &incoming(&l), BASE).err(),
        Some(NotBase::Unreadable)
    );
    let e = match unlock(&mut l, PKG, Some(&pw)) {
        Response::Err { error, .. } => error,
        r => panic!("{r:?}"),
    };
    assert_eq!(e.code, ErrorCode::BaseMissing);
    assert!(e.message.contains("đã được dọn"), "{e:?}");
}

/// Chương trình khác (agent khác, `tos-cli receive`) đang giữ gói đầy đủ P làm nền cho một lần nhận (khóa dùng
/// `held.lock`): `Start` P ghi `applying` rồi thử khóa dọn, không được → từ chối như `held` trong agent, `apply` trở về
/// cũ. Bên kia nhả thì áp được.
#[test]
fn package_held_as_base_elsewhere_is_not_applied() {
    let pw = test_password();
    let mut l = lab();
    let ev = receive(
        &mut l,
        &test_manifest(PKG, vec![]),
        Some(&key_for(&pw, PKG)),
        None,
    );
    assert_eq!(
        ev,
        Event::PackageLocked {
            package_id: PKG.into()
        }
    );
    open_for_start(&mut l, PKG, &pw);
    let other = store(&l)
        .lock(PKG, LockMode::Use)
        .unwrap()
        .expect("khóa dùng");
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("gói nền"), "{e:?}");
    assert_eq!(state_of(&l, PKG).apply, Apply::None, "trở về cũ");
    drop(other);
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert_eq!(state_of(&l, PKG).apply, Apply::Applied);
}

/// Bên áp ghi `applying` trước: lần nhận sau đó lấy được khóa dùng nhưng đọc thấy `applying` → `hold_base` từ chối
/// (`base_refusal` coi `applying` như đã áp), trả `held` về cũ và nhả khóa (bên dọn lấy được ngay).
#[test]
fn applying_package_is_not_held_as_base() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    assert!(hold_base(&l.pairing.2, &store(&l), &incoming(&l), BASE).is_ok());
    *l.pairing.2.lock().unwrap() = None;
    store(&l).set_apply(BASE, Apply::Applying, &WinFs).unwrap();
    assert_eq!(
        hold_base(&l.pairing.2, &store(&l), &incoming(&l), BASE).err(),
        Some(NotBase::Applied)
    );
    assert_eq!(*l.pairing.2.lock().unwrap(), None);
    assert!(
        store(&l).lock(BASE, LockMode::Clean).unwrap().is_some(),
        "đã nhả khóa dùng"
    );
}

/// Hai tiến trình đua thật (hai luồng, rào chắn, nhiều lượt): bên áp ghi `applying` rồi thử khóa dọn
/// (`not_held_elsewhere`), bên nhận `hold_base` (khóa dùng rồi đọc `state.json`). Không lượt nào cả hai cùng được.
#[test]
fn apply_and_hold_never_both_succeed() {
    use std::sync::Barrier;
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let (st, inc, held) = (store(&l), incoming(&l), l.pairing.2.clone());
    let before = state_of(&l, BASE);
    let mut seen = [0usize; 4];
    for _ in 0..40 {
        st.write(BASE, &before, &WinFs).unwrap();
        *held.lock().unwrap() = None;
        let gate = Arc::new(Barrier::new(2));
        let (g, s2) = (gate.clone(), st.clone());
        let applier = std::thread::spawn(move || {
            g.wait();
            s2.set_apply(BASE, Apply::Applying, &WinFs).unwrap();
            tos_core::received::net::not_held_elsewhere(&s2, BASE).is_ok()
        });
        gate.wait();
        let hold = hold_base(&held, &st, &inc, BASE);
        let applied = applier.join().unwrap();
        assert!(!(applied && hold.is_ok()), "cả hai cùng được");
        seen[usize::from(applied) * 2 + usize::from(hold.is_ok())] += 1;
        drop(hold);
    }
    assert_eq!(seen[3], 0, "{seen:?}");
}

/// Gói nền bị áp xen vào sau khi `Unlock` đã kiểm (P6-3 (a1), Codex): `Start` kiểm lại sau khi ghi `applying` (kiểm đối
/// xứng P6-3 (a2), rồi `use_base` khi đã cầm khóa dùng), từ chối `BaseAlreadyApplied`, `apply` của gói tăng dần trở về
/// cũ, không đụng máy.
#[test]
fn base_applied_after_unlock_is_refused_at_start() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    open_for_start(&mut l, PKG, &pw);
    let mut s = state_of(&l, BASE);
    s.apply = Apply::Applied;
    store(&l).write(BASE, &s, &WinFs).unwrap();
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::BaseAlreadyApplied);
    assert!(e.message.contains("đã được áp"), "{e:?}");
    assert_eq!(state_of(&l, PKG).apply, Apply::None);
    assert!(!l.profile.join(r"Documents\a.txt").exists());
}

/// Khóa dùng gói nền của lần nhận đi theo `Received` và chỉ nhả khi `state.json` của gói vừa nhận (có `base`) đã ghi.
#[test]
fn receive_hold_is_released_after_state_is_written() {
    let pw = test_password();
    let mut l = lab();
    let base = presync_then_incremental(&mut l, &pw);
    let hold = store(&l).lock(BASE, LockMode::Use).unwrap();
    assert!(hold.is_some());
    assert!(store(&l).lock(BASE, LockMode::Clean).unwrap().is_none());
    let m = Manifest {
        base: Some(base.base_ref()),
        ..test_manifest(TANG_2, vec![])
    };
    receive_holding(
        &mut l,
        &m,
        Some(&key_for(&pw, TANG_2)),
        Some(&base),
        HeldLock::new(hold),
    );
    assert_eq!(state_of(&l, TANG_2).base.as_deref(), Some(BASE));
    assert!(
        store(&l).lock(BASE, LockMode::Clean).unwrap().is_some(),
        "đã nhả sau khi ghi"
    );
}

/// `FsOps` của `ReceivedStore::write`: trong lúc ghi (`protect_dir`), thử lấy khóa dọn gói nền để thấy khóa của lần
/// nhận còn giữ; `fail` → ghi lỗi.
struct ProbeOps {
    store: ReceivedStore,
    cleaner_got_lock: std::sync::Mutex<Vec<bool>>,
    fail: bool,
}

impl tos_core::FsOps for ProbeOps {
    fn copy_full(&self, _: &Path, _: &Path) -> Result<(), ModelError> {
        unreachable!()
    }
    fn read_meta(&self, _: &Path) -> Result<tos_core::Meta, ModelError> {
        unreachable!()
    }
    fn write_meta(&self, _: &Path, _: Option<&str>, _: u32) -> Result<(), ModelError> {
        unreachable!()
    }
    fn rename_no_replace(&self, _: &Path, _: &Path) -> Result<(), ModelError> {
        unreachable!()
    }
    fn protect_dir(&self, _: &Path) -> Result<(), ModelError> {
        let got = self.store.lock(BASE, LockMode::Clean).unwrap().is_some();
        self.cleaner_got_lock.lock().unwrap().push(got);
        if self.fail {
            return Err(ModelError::Other("ghi lỗi (test)".into()));
        }
        Ok(())
    }
    fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError> {
        tos_core::plain_data_root(data_dir)
    }
}

/// Khóa của lần nhận nhả **sau** khi `state.json` (có `base`) đã ghi: trong lúc ghi, bên dọn không lấy được khóa.
/// Lỗi trước khi kiểm được trạng thái dưới `state.lock` (ở đây: khóa thư mục `packages` lỗi): giữ thư mục gói (chưa
/// biết bên áp có đang dùng không). Lỗi ghi **sau** khi đã kiểm (file tạm bị chặn): xóa gói tăng dần vừa nhận trước
/// khi nhả khóa.
#[test]
fn receive_hold_outlives_the_state_write() {
    let pw = test_password();
    let mut l = lab();
    presync_then_incremental(&mut l, &pw);
    let state = PackageState {
        via: Via::Network,
        received_unix: 1,
        encrypted: true,
        base: Some(BASE.into()),
        apply: Apply::None,
        opened: None,
        removed_unix: None,
    };
    let tmp_blocker = l
        .root
        .join("data")
        .join("packages")
        .join(TANG_2)
        .join("state.json.tmp");
    for (fail, write_fails, deleted) in [
        (false, false, false),
        (true, false, false),
        (false, true, true),
    ] {
        let dir = incoming(&l).join(TANG_2);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(tos_package::MANIFEST), b"x").unwrap();
        if write_fails {
            // Thư mục không rỗng đúng tên file tạm: `write_state` không xóa được nó, ghi lỗi sau khi đã kiểm.
            fs::create_dir_all(tmp_blocker.join("x")).unwrap();
        }
        let ops = ProbeOps {
            store: store(&l),
            cleaner_got_lock: Default::default(),
            fail,
        };
        let hold = HeldLock::new(store(&l).lock(BASE, LockMode::Use).unwrap());
        let r = store(&l).record_received(TANG_2, &state, &dir, &ops, hold);
        assert_eq!(r.is_err(), fail || write_fails);
        let seen = ops.cleaner_got_lock.into_inner().unwrap();
        assert!(!seen.is_empty() && seen.iter().all(|got| !got), "{seen:?}");
        assert!(
            store(&l).lock(BASE, LockMode::Clean).unwrap().is_some(),
            "đã nhả"
        );
        assert_eq!(
            dir.exists(),
            !deleted,
            "fail={fail} write_fails={write_fails}"
        );
        if write_fails {
            fs::remove_dir_all(&tmp_blocker).unwrap();
        }
    }
}

/// Kiểm đối xứng cho gói đầy đủ **nhận qua mạng** (P6-3 (a2), mới cho đường mạng): gói tăng dần T trên ổ rời đã dùng
/// P (cùng mã, cùng byte với gói P đã nhận) làm nền, áp rồi hoàn tác; sau đó `Unlock` P (mạng) rồi `Start` →
/// `BaseAlreadyApplied` ("áp chồng sẽ trộn lẫn"), `apply` của P trở về cũ, không đụng máy.
#[test]
fn received_full_base_is_refused_after_a_drive_incremental_used_it() {
    let pw = test_password();
    let mut l = lab();
    let ev = receive(
        &mut l,
        &presync_manifest(BASE),
        Some(&key_for(&pw, BASE)),
        None,
    );
    assert_eq!(
        ev,
        Event::PackageLocked {
            package_id: BASE.into()
        }
    );
    // Cùng gói P chép ra ổ rời, T tạo trên bản đó.
    let usb = l.root.join("usb");
    fs::create_dir_all(usb.join(BASE)).unwrap();
    for e in fs::read_dir(incoming(&l).join(BASE)).unwrap().flatten() {
        if e.path().is_file() {
            fs::copy(e.path(), usb.join(BASE).join(e.file_name())).unwrap();
        } else {
            fs::create_dir_all(usb.join(BASE).join(e.file_name())).unwrap();
            for c in fs::read_dir(e.path()).unwrap().flatten() {
                fs::copy(
                    c.path(),
                    usb.join(BASE).join(e.file_name()).join(c.file_name()),
                )
                .unwrap();
            }
        }
    }
    let base = BaseInput::open_encrypted(
        &mut FileSource::open(&usb, BASE).unwrap(),
        &Password::new(pw.clone()).unwrap(),
    )
    .unwrap();
    let m = Manifest {
        base: Some(base.base_ref()),
        ..test_manifest(PKG, vec![])
    };
    write_manifest(&usb, &m, Some(&key_for(&pw, PKG)), Some(&base));
    assert!(matches!(
        import_with(&mut l, &usb.join(PKG), Some(&pw)),
        Response::Ok { .. }
    ));
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: test_plan("an"),
        },
    );
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    let t = state_of(&l, PKG);
    assert_eq!((t.via, t.apply), (Via::Drive, Apply::Applied));
    assert_eq!(
        state_of(&l, BASE).apply,
        Apply::None,
        "mục mạng của P không đổi"
    );
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    until_finished(&mut l);

    open_for_start(&mut l, BASE, &pw);
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::BaseAlreadyApplied, "{e:?}");
    assert!(e.message.contains("áp chồng sẽ trộn lẫn"), "{e:?}");
    assert_eq!(state_of(&l, BASE).apply, Apply::None);
    assert!(!l.profile.join(r"Documents\a.txt").exists());
}
