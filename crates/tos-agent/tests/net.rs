//! Ghép đôi thật qua loopback (ADR 0009 mục 2, R-P1-9, R-P1-17): `NetPairing` của agent nhận,
//! `NetSender` của làn T gửi. Không mở tường lửa, không quảng bá mDNS: không cần admin.
#![cfg(windows)]

use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tos_agent::real::{NetPairing, WinMachine};
use tos_agent::{Agent, Config, deliver_to, pairing_channel};
use tos_core::received::{Apply, PackageState, ReceivedStore, Via};
use tos_ipc::{
    Call, ErrorCode, Event, PROTOCOL_VERSION, Phase, Request, Response, Role, UnpairReason,
};
use tos_model::{
    Arch, DirItem, Item, ItemData, ItemId, ItemKind, LogicalPath, MachineInfo, Manifest,
    ModelError, PathRoot, RunContext, SCHEMA_VERSION, Sid, UserProfile,
};
use tos_transport::NetSender;
use tos_transport::net::{EventKind, OpenRefusal};

const PKG: &str = "goi-mang-1";
const OLD: &str = "S-1-5-21-1-2-3-1001";

struct Lab {
    _tmp: tempfile::TempDir,
    agent: Arc<Mutex<Agent>>,
    events: mpsc::Receiver<Event>,
    listening: Arc<Mutex<Option<SocketAddr>>>,
}

fn lab() -> Lab {
    lab_in(tempfile::tempdir().unwrap(), None)
}

/// Agent trên thư mục dữ liệu `tmp` (dùng lại được: như agent khởi động lại); `timeouts`: thời hạn máy nhận.
fn lab_in(tmp: tempfile::TempDir, timeouts: Option<tos_transport::net::Timeouts>) -> Lab {
    let cfg = Config {
        data_dir: tmp.path().join("data"),
        elevated: false,
    };
    let (deliver, inbox) = pairing_channel();
    let mut pairing = NetPairing::new(deliver, cfg.incoming_dir());
    pairing.set_store(tos_core::received::ReceivedStore::new(&cfg.data_dir));
    pairing.addr = "127.0.0.1:0".parse().unwrap();
    pairing.expose = false;
    pairing.receiver_timeouts = timeouts;
    // Như `main.rs`: `info` = chỗ trống máy này (ADR 0011 mục 3).
    let machine = Arc::new(WinMachine::new());
    let (m, journal) = (machine.clone(), cfg.journal_dir());
    pairing.set_info(move || {
        serde_json::to_vec(&tos_agent::target_info(m.as_ref(), &journal).unwrap()).unwrap()
    });
    let listening = pairing.listening();
    let (tx, events) = mpsc::channel();
    let tx = Mutex::new(tx);
    let agent = Agent::new(
        cfg,
        machine,
        Box::new(pairing),
        Arc::new(move |e| {
            let _ = tx.lock().unwrap().send(e);
        }),
    );
    let agent = Arc::new(Mutex::new(agent));
    deliver_to(agent.clone(), inbox);
    let l = Lab {
        _tmp: tmp,
        agent,
        events,
        listening,
    };
    call(
        &l,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    l
}

fn call(l: &Lab, call: Call) -> Result<(), tos_ipc::IpcError> {
    reply(l, call).map(|_| ())
}

/// Như vòng lặp pipe: trả lời rồi phát sự kiện hoãn.
fn reply(l: &Lab, call: Call) -> Result<tos_ipc::Reply, tos_ipc::IpcError> {
    let mut agent = l.agent.lock().unwrap();
    let r = agent
        .handle(Request { id: 1, call })
        .expect("lệnh trả lời ngay");
    agent.after_reply();
    match r {
        Response::Ok { result, .. } => Ok(result),
        Response::Err { error, .. } => Err(error),
    }
}

fn pair(l: &Lab) -> SocketAddr {
    call(
        l,
        Call::Pair {
            role: Role::Target,
            peer: None,
        },
    )
    .unwrap();
    l.listening.lock().unwrap().expect("đang nghe")
}

fn next(l: &Lab) -> Event {
    l.events
        .recv_timeout(Duration::from_secs(30))
        .expect("chờ sự kiện quá lâu")
}

fn manifest() -> Manifest {
    Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: PKG.into(),
        created_unix: 0,
        source: MachineInfo {
            hostname: "MAY-CU".into(),
            os_product: "Windows 11 Pro".into(),
            os_build: 26100,
            os_display_version: "24H2".into(),
            arch: Arch::X64,
            locale: "vi-VN".into(),
        },
        users: vec![UserProfile {
            sid: Sid(OLD.into()),
            account: r"MAYCU\an".into(),
            profile_dir: r"C:\Users\an".into(),
            is_domain: false,
        }],
        items: vec![Item {
            id: ItemId(1),
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: Some(Sid(OLD.into())),
            kind: ItemKind::Directory(DirItem {
                path: LogicalPath::new(PathRoot::Profile(Sid(OLD.into())), "Documents").unwrap(),
                attributes: 0x10,
                sddl: None,
            }),
        }],
        apps: vec![],
    }
}

struct NoData;

impl ItemData for NoData {
    fn stream(&mut self, _: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        Ok(Box::new(io::empty()))
    }
}

/// Máy cũ ở luồng riêng: ghép đôi (so mã bằng `agree`), mở gói, gửi gói nếu ghép được. Trả
/// `info` máy nhận gửi khi ghép đôi.
fn send(
    addr: SocketAddr,
    total: u64,
    agree: bool,
) -> std::thread::JoinHandle<Result<Vec<u8>, io::Error>> {
    send_with(addr, total, move |_| agree)
}

/// Như [`send`] nhưng câu trả lời của máy cũ khi so mã do `decide` quyết định (test chọn được lúc
/// máy cũ trả lời so với `ConfirmCode` của máy này).
fn send_with(
    addr: SocketAddr,
    total: u64,
    mut decide: impl FnMut(&str) -> bool + Send + 'static,
) -> std::thread::JoinHandle<Result<Vec<u8>, io::Error>> {
    std::thread::spawn(move || {
        let mut s = NetSender::new()?;
        let link = s.pair(addr, &mut decide)?;
        let info = link.target_info().to_vec();
        let mut sink = link.open(PKG, total)?;
        // Như agent/CLI nguồn từ P6-1b: máy này (agent) kiểm `state.json` rồi cho dọn khối thừa.
        sink.enable_prune();
        tos_package::write_package(&manifest(), |_| Ok(NoData), &mut sink)
            .map_err(io::Error::other)?;
        Ok(info)
    })
}

/// Mật khẩu thử sinh lúc chạy (không cố định trong mã).
fn test_password() -> String {
    use std::hash::{BuildHasher, RandomState};
    let a = RandomState::new().hash_one(std::time::SystemTime::now());
    format!("thu-{a:016x}")
}

/// `prune` thật qua agent với gói **mã hóa** (P6-1b b1): máy gửi bật `enable_prune`, agent đích trả lời bằng
/// `set_prune_check` theo `state.json` (gói mới → cho dọn) nên gửi xong không lỗi; agent ghi `state.json` rồi phát
/// `PackageLocked`; `Unlock` thật bằng IPC mở được gói (`PackageReady`), sai mật khẩu thì không. `state.json` không
/// chứa mật khẩu.
#[test]
fn encrypted_send_with_prune_then_unlock() {
    let pw = test_password();
    let l = lab();
    let addr = pair(&l);
    let key_pw = pw.clone();
    let sender = std::thread::spawn(move || -> io::Result<()> {
        let key = tos_package::PackageKey::derive(
            &tos_package::Password::new(key_pw).map_err(io::Error::other)?,
            PKG,
        )
        .map_err(io::Error::other)?;
        let mut s = NetSender::new()?;
        let link = s.pair(addr, &mut |_| true)?;
        let mut sink = link.open(PKG, 1)?;
        sink.enable_prune();
        tos_package::write_package_encrypted(&manifest(), |_| Ok(NoData), &mut sink, &key)
            .map(|_| ())
            .map_err(io::Error::other)
    });
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    call(&l, Call::ConfirmCode { matches: true }).unwrap();
    assert!(matches!(next(&l), Event::Paired { .. }));
    sender
        .join()
        .unwrap()
        .expect("gửi xong, prune được máy đích cho phép");
    let locked = until(&l, |e| matches!(e, Event::PackageLocked { .. }));
    assert!(
        !locked
            .iter()
            .any(|e| matches!(e, Event::PackageReady { .. })),
        "{locked:?}"
    );
    assert!(
        matches!(locked.last(), Some(Event::PackageLocked { package_id }) if package_id == PKG)
    );
    let st = ReceivedStore::new(&data_dir(&l))
        .read(PKG)
        .found()
        .expect("state.json");
    assert_eq!(
        (st.via, st.encrypted, st.apply),
        (Via::Network, true, Apply::None)
    );

    let unlock = |p: &str| {
        reply(
            &l,
            Call::Unlock {
                package_id: PKG.into(),
                password: Some(tos_ipc::Secret::new(p.to_owned())),
            },
        )
    };
    let e = unlock(&format!("{pw}-sai")).unwrap_err();
    assert_eq!(e.code, ErrorCode::WrongPassword, "{e:?}");
    unlock(&pw).expect("Unlock đúng mật khẩu");
    match next(&l) {
        Event::PackageReady {
            package_id,
            encrypted,
            ..
        } => assert_eq!((package_id.as_str(), encrypted), (PKG, true)),
        ev => panic!("{ev:?}"),
    }
    let st = ReceivedStore::new(&data_dir(&l)).read(PKG).found().unwrap();
    assert!(st.opened.is_some(), "Unlock ghi opened");
    let raw = std::fs::read(data_dir(&l).join("packages").join(PKG).join("state.json")).unwrap();
    let utf16: Vec<u8> = pw.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for needle in [pw.as_bytes(), utf16.as_slice()] {
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle),
            "state.json chứa mật khẩu"
        );
    }
}

fn data_dir(l: &Lab) -> std::path::PathBuf {
    l._tmp.path().join("data")
}

/// Thư mục dữ liệu như sau lần chạy trước của agent: gốc và mục con tạo bằng `open_data_root` thật (CP-7), để test
/// ghi sẵn `state.json`, gói trong `incoming`.
fn seeded_data_dir(l: &Lab) -> std::path::PathBuf {
    let d = data_dir(l);
    tos_win::data_root::open_data_root(&d).unwrap();
    d
}

fn state(apply: Apply, base: Option<&str>) -> PackageState {
    PackageState {
        via: Via::Network,
        received_unix: 1,
        encrypted: true,
        base: base.map(str::to_owned),
        apply,
        opened: None,
        removed_unix: None,
    }
}

/// Mọi file dưới `dir` cùng nội dung (thư mục gói trên ổ).
fn snapshot(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// Nhận đè bị chặn ngay ở `open` qua agent thật (ADR 0016 mục 5, P6-1b c): gói đang áp → `Applying`; đã áp hay
/// `state.json` hỏng → `Applied`; gói là nền của gói tăng dần chưa áp → `InUseAsBase`. Máy gửi nhận lý do cố định,
/// thư mục gói trên ổ không đổi một byte, `state.json` giữ nguyên, không `PackageReady`/`PackageLocked`.
/// (`prune` theo `state.json` vẫn là lớp sau `open`; test hàm kiểm ở `received_tests`.)
#[test]
fn agent_refuses_open_by_package_state() {
    for (states, corrupt, want) in [
        (
            vec![(PKG, state(Apply::Applying, None))],
            false,
            OpenRefusal::Applying,
        ),
        (
            vec![(PKG, state(Apply::Applied, None))],
            false,
            OpenRefusal::Applied,
        ),
        (
            vec![(PKG, state(Apply::None, None))],
            true,
            OpenRefusal::Applied,
        ),
        (
            vec![
                (PKG, state(Apply::None, None)),
                ("goi-tang-1", state(Apply::None, Some(PKG))),
            ],
            false,
            OpenRefusal::InUseAsBase,
        ),
    ] {
        let l = lab();
        let store = ReceivedStore::new(&seeded_data_dir(&l));
        for (id, s) in &states {
            store.write(id, s, &tos_core::win::WinFs).unwrap();
        }
        let state_file = data_dir(&l).join("packages").join(PKG).join("state.json");
        if corrupt {
            std::fs::write(&state_file, b"{").unwrap();
        }
        let state_bytes = std::fs::read(&state_file).unwrap();
        // Bản nhận dở trước đó trên ổ (chưa có `index.json`). Gói đủ, mã hóa, chưa áp thì agent liệt kê làm gói nền,
        // và transport chặn `open` gói đã liệt kê sớm hơn nữa (lỗi giao thức "trùng một gói gửi trước"), không tới
        // `open_check`; ca `InUseAsBase` ở đây là gói không trong danh sách.
        let pkg_dir = data_dir(&l).join("incoming").join(PKG);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("manifest.json"), b"ban-cu-manifest").unwrap();
        std::fs::write(pkg_dir.join("0001.blk"), b"ban-cu-khoi").unwrap();
        let before = snapshot(&pkg_dir);

        let sender = send(pair(&l), 1, true);
        assert!(matches!(next(&l), Event::PairingCode { .. }));
        call(&l, Call::ConfirmCode { matches: true }).unwrap();
        assert!(matches!(next(&l), Event::Paired { .. }));
        let e = sender.join().unwrap().unwrap_err();
        assert_eq!(EventKind::of(&e), EventKind::OpenRefused(want), "{e}");
        assert!(
            !until_quiet(&l)
                .iter()
                .any(|e| matches!(e, Event::PackageReady { .. } | Event::PackageLocked { .. })),
            "{want:?}"
        );
        assert_eq!(
            snapshot(&pkg_dir),
            before,
            "{want:?}: thư mục gói không đổi"
        );
        assert_eq!(std::fs::read(&state_file).unwrap(), state_bytes, "{want:?}");
        for (id, s) in states.iter().skip(usize::from(corrupt)) {
            assert_eq!(store.read(id).found().as_ref(), Some(s));
        }
    }
}

/// Sự kiện tới khi im 500 ms.
fn until_quiet(l: &Lab) -> Vec<Event> {
    let mut got = Vec::new();
    while let Ok(e) = l.events.recv_timeout(Duration::from_millis(500)) {
        got.push(e);
    }
    got
}

/// Máy nguồn ghép bằng mã nhận danh sách gói nền theo `state.json` của agent đích (ADR 0016 mục 6): chỉ gói nhận
/// qua mạng, mã hóa, không tăng dần, chưa áp, còn thư mục; gói chưa mở có tên máy rỗng.
#[test]
fn agent_lists_base_candidates_to_paired_source() {
    let l = lab();
    let store = ReceivedStore::new(&seeded_data_dir(&l));
    let incoming = data_dir(&l).join("incoming");
    let ops = tos_core::win::WinFs;
    for (id, s) in [
        ("nen-1", state(Apply::None, None)),
        ("nen-2", state(Apply::RolledBack, None)),
        ("da-ap", state(Apply::Applied, None)),
        ("tang", state(Apply::None, Some("nen-1"))),
        (
            "ro",
            PackageState {
                encrypted: false,
                ..state(Apply::None, None)
            },
        ),
    ] {
        std::fs::create_dir_all(incoming.join(id)).unwrap();
        for name in [tos_package::MANIFEST, tos_package::INDEX] {
            std::fs::write(incoming.join(id).join(name), b"{}").unwrap();
        }
        store.write(id, &s, &ops).unwrap();
    }
    let addr = pair(&l);
    let h = std::thread::spawn(move || {
        let mut s = NetSender::new()?;
        let link = s.pair(addr, &mut |_| true)?;
        let mut ids: Vec<(String, String, i64)> = link
            .base_candidates()
            .iter()
            .map(|b| {
                (
                    b.package_id.clone(),
                    b.source_hostname.clone(),
                    b.created_unix,
                )
            })
            .collect();
        ids.sort();
        link.cancel()?;
        Ok::<_, io::Error>(ids)
    });
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    call(&l, Call::ConfirmCode { matches: true }).unwrap();
    let ids = h.join().unwrap().unwrap();
    assert_eq!(
        ids,
        vec![
            ("nen-1".to_string(), String::new(), 1),
            ("nen-2".to_string(), String::new(), 1)
        ]
    );
}

/// ADR 0011 mục 2–3: máy nguồn nhận `info` (chỗ trống máy này) khi ghép đôi; máy này phát tiến độ
/// nhận theo byte gốc rồi đúng một `PackageReady`; `get_manifest` trả manifest gói; việc đã được
/// nhận nên `cancel_pair` bị từ chối.
#[test]
fn pairs_receives_package_then_locks_cancel_pair() {
    let l = lab();
    let sender = send(pair(&l), 1, true);
    assert!(matches!(next(&l), Event::PairingCode { code } if code.len() == 6));
    call(&l, Call::ConfirmCode { matches: true }).unwrap();
    assert!(matches!(next(&l), Event::Paired { .. }));
    let info = sender.join().unwrap().unwrap();
    let info: tos_ipc::TargetInfo = serde_json::from_slice(&info).unwrap();
    assert!(!info.drives.is_empty(), "{info:?}");

    let mut progress = Vec::new();
    let ready = loop {
        match next(&l) {
            Event::Progress(p) => {
                assert_eq!(p.phase, Phase::Transferring);
                assert!(p.done_bytes <= p.total_bytes, "{p:?}");
                progress.push(p);
            }
            Event::PackageReady {
                package_id,
                source,
                total_items,
                total_bytes,
                ..
            } => break (package_id, source.hostname, total_items, total_bytes),
            ev => panic!("{ev:?}"),
        }
    };
    assert_eq!(ready, (PKG.to_string(), "MAY-CU".to_string(), 1, 0));
    assert!(progress.iter().all(|p| p.total_bytes == 1), "{progress:?}");
    assert!(
        l.events.recv_timeout(Duration::from_millis(300)).is_err(),
        "chỉ một PackageReady"
    );
    match reply(
        &l,
        Call::GetManifest {
            package_id: PKG.into(),
        },
    )
    .unwrap()
    {
        tos_ipc::Reply::Manifest(m) => assert_eq!(*m, manifest()),
        r => panic!("{r:?}"),
    }
    // Gói đã mở như `import_from`: việc đã được nhận.
    let e = call(&l, Call::CancelPair).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("Dừng chuyển"), "{e:?}");
}

/// `confirm_code { matches: false }`: máy cũ nhận thông điệp hủy, GUI này không nhận `Unpaired`.
#[test]
fn code_mismatch_sends_cancel_without_unpaired() {
    let l = lab();
    let sender = send(pair(&l), 1, true);
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    call(&l, Call::ConfirmCode { matches: false }).unwrap();
    let e = sender.join().unwrap().unwrap_err();
    assert!(
        matches!(EventKind::of(&e), EventKind::PeerCancelled(_)),
        "{e:?}"
    );
    assert!(l.events.recv_timeout(Duration::from_millis(500)).is_err());
    call(&l, Call::CancelPair).unwrap();
}

/// Máy cũ không đồng ý mã **sau khi** máy này đã xác nhận → máy này nhận `Unpaired { peer_cancelled }`.
///
/// Câu trả lời của máy cũ chờ tới khi `ConfirmCode` đã trả lời: nếu máy cũ từ chối trước thì agent đã
/// về `Idle` và `ConfirmCode` đúng là `InvalidState` (ca đó ở
/// [`peer_declining_before_confirm_ends_pairing`]). Trước đây test để hai bên chạy đua nên chập chờn
/// khi máy bận.
#[test]
fn peer_declining_is_peer_cancelled() {
    let l = lab();
    let (go, wait) = mpsc::channel::<()>();
    let sender = send_with(pair(&l), 1, move |_| {
        let _ = wait.recv();
        false
    });
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    call(&l, Call::ConfirmCode { matches: true }).unwrap();
    go.send(()).unwrap();
    let mut got = vec![next(&l)];
    while !matches!(got.last(), Some(Event::Unpaired { .. })) {
        got.push(next(&l));
    }
    assert_eq!(
        got.last(),
        Some(&Event::Unpaired {
            reason: UnpairReason::PeerCancelled
        }),
        "{got:?}"
    );
    assert!(sender.join().unwrap().is_err());
}

/// Máy cũ từ chối mã ngay, trước khi người dùng máy này xác nhận → `Unpaired { peer_cancelled }` mà
/// không cần `ConfirmCode`; xác nhận muộn sau đó → `InvalidState` (không còn mã nào chờ), không ghép.
#[test]
fn peer_declining_before_confirm_ends_pairing() {
    let l = lab();
    let sender = send(pair(&l), 1, false);
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    let mut got = vec![next(&l)];
    while !matches!(got.last(), Some(Event::Unpaired { .. })) {
        got.push(next(&l));
    }
    assert_eq!(
        got.last(),
        Some(&Event::Unpaired {
            reason: UnpairReason::PeerCancelled
        }),
        "{got:?}"
    );
    let e = call(&l, Call::ConfirmCode { matches: true }).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    assert!(
        !got.iter().any(|e| matches!(e, Event::Paired { .. })),
        "{got:?}"
    );
    assert!(sender.join().unwrap().is_err());
}

/// R-P1-9: máy cũ báo gói lớn hơn nửa chỗ trống → từ chối trước khi nhận, báo lý do.
#[test]
fn too_little_space_is_refused() {
    let l = lab();
    let sender = send(pair(&l), u64::MAX / 4, true);
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    call(&l, Call::ConfirmCode { matches: true }).unwrap();
    let mut got = vec![next(&l)];
    while !matches!(got.last(), Some(Event::Unpaired { .. })) {
        got.push(next(&l));
    }
    assert!(
        got.iter()
            .any(|e| matches!(e, Event::Warning { message } if message.contains("không đủ chỗ"))),
        "{got:?}"
    );
    assert_eq!(
        got.last(),
        Some(&Event::Unpaired {
            reason: UnpairReason::ConnectionLost
        })
    );
    assert!(sender.join().unwrap().is_err());
    assert!(
        std::fs::read_dir(l._tmp.path().join(r"data\incoming"))
            .unwrap()
            .next()
            .is_none(),
        "không nhận khối nào"
    );
}

/// `cancel_pair` khi đang nghe: trả về sau khi đã đóng cổng; ghép lại được ngay.
#[test]
fn cancel_pair_closes_port_and_pairs_again() {
    let l = lab();
    let addr = pair(&l);
    call(&l, Call::CancelPair).unwrap();
    assert!(std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_err());
    let sender = send(pair(&l), 1, true);
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    call(&l, Call::CancelPair).unwrap();
    assert!(sender.join().unwrap().is_err());
    assert!(l.events.recv_timeout(Duration::from_millis(500)).is_err());
}

// ---- Hai agent: máy nguồn gửi, máy đích nhận (ADR 0011 phần C) --------------------------------

/// Máy nguồn giả: một user có hồ sơ là thư mục tạm, không collector, không VSS.
struct FakeSource {
    user: UserProfile,
}

impl tos_agent::source::SourceEnv for FakeSource {
    fn profiles(
        &self,
        _: &mut dyn tos_core::source::Notes,
    ) -> Result<Vec<(UserProfile, Vec<tos_win::profile::KnownFolder>)>, ModelError> {
        let folders = tos_win::profile::known_folders(None, &self.user);
        Ok(vec![(self.user.clone(), folders)])
    }
    fn cloud(&self, _: &[UserProfile]) -> Vec<tos_win::settings::cloud::CloudFolder> {
        vec![]
    }
    fn collectors(&self) -> Vec<Box<dyn tos_model::Collector>> {
        vec![]
    }
    fn vss(&self) -> bool {
        false
    }
    fn user_token(&self, _: &Sid) -> Option<tos_win::access::UserToken> {
        None
    }
    fn system_drive(&self) -> Option<char> {
        None
    }
}

/// Đợi tới sự kiện thỏa `stop`; trả mọi sự kiện đã thấy.
fn until(l: &Lab, stop: impl Fn(&Event) -> bool) -> Vec<Event> {
    let mut seen = Vec::new();
    loop {
        let e = next(l);
        let end = stop(&e);
        seen.push(e);
        if end {
            return seen;
        }
    }
}

/// ADR 0011 (danh sách test làn C): ghép đôi → quét → `target_info` ở máy nguồn là chỗ trống máy
/// đích → `set_plan` → `start` → máy đích nhận tiến độ rồi đúng một `PackageReady` → `get_manifest`
/// bằng manifest thu hẹp → máy nguồn nhận `PackageSent`. `set_plan` nguồn có `user_map` →
/// `BadRequest`; sau `start` → `InvalidState`.
#[test]
fn source_agent_sends_narrowed_package_to_target_agent() {
    let t = lab();
    let s = lab();
    let home = s._tmp.path().join("nguon");
    std::fs::create_dir_all(home.join("Documents")).unwrap();
    std::fs::write(home.join("Documents").join("a.txt"), b"du lieu a").unwrap();
    std::fs::write(
        home.join("Documents").join("b.txt"),
        b"du lieu b khong chon",
    )
    .unwrap();
    let (tx, replies) = mpsc::channel();
    {
        let mut a = s.agent.lock().unwrap();
        a.set_responder(Arc::new(move |r| {
            let _ = tx.send(r);
        }));
        a.set_source(Arc::new(FakeSource {
            user: UserProfile {
                sid: Sid(OLD.into()),
                account: r"MAY-CU\an".into(),
                profile_dir: home.to_string_lossy().into_owned(),
                is_domain: false,
            },
        }));
    }

    // Ghép đôi: máy đích nghe, máy nguồn nối tới; hai bên đồng ý mã.
    let addr = pair(&t);
    call(
        &s,
        Call::Pair {
            role: Role::Source,
            peer: Some(addr.to_string()),
        },
    )
    .unwrap();
    let code = |l: &Lab| match until(l, |e| matches!(e, Event::PairingCode { .. })).pop() {
        Some(Event::PairingCode { code }) => code,
        e => panic!("{e:?}"),
    };
    assert_eq!(code(&t), code(&s), "hai máy hiện cùng mã");
    call(&t, Call::ConfirmCode { matches: true }).unwrap();
    call(&s, Call::ConfirmCode { matches: true }).unwrap();
    until(&t, |e| matches!(e, Event::Paired { .. }));
    until(&s, |e| matches!(e, Event::Paired { .. }));

    // Quét (trả lời trễ) rồi chọn.
    let r = s.agent.lock().unwrap().handle(Request {
        id: 5,
        call: Call::Scan { users: None },
    });
    assert!(r.is_none());
    let m = match replies.recv_timeout(Duration::from_secs(30)).unwrap() {
        Response::Ok {
            id: 5,
            result: tos_ipc::Reply::Manifest(m),
        } => *m,
        r => panic!("{r:?}"),
    };
    // `info` tới cùng `Paired`; thử lại ít lần nếu luồng giao sự kiện chưa kịp.
    let info = (0..50)
        .find_map(|_| match reply(&s, Call::TargetInfo) {
            Ok(tos_ipc::Reply::TargetInfo(i)) => Some(i),
            _ => {
                std::thread::sleep(Duration::from_millis(100));
                None
            }
        })
        .expect("máy nguồn có chỗ trống của máy đích");
    assert!(!info.drives.is_empty(), "{info:?}");
    let a = m
        .items
        .iter()
        .find(|i| matches!(&i.kind, ItemKind::File(f) if f.path.rel.ends_with("a.txt")))
        .unwrap()
        .id;
    let plan = tos_model::Plan {
        package_id: m.package_id.clone(),
        selected: vec![a],
        user_map: vec![],
        apps: vec![],
        on_conflict: tos_model::ConflictPolicy::default(),
    };
    let mut mapped = plan.clone();
    mapped.user_map.push(tos_model::UserMapping {
        source: Sid(OLD.into()),
        target_account: "an".into(),
    });
    assert_eq!(
        call(&s, Call::SetPlan { plan: mapped }).unwrap_err().code,
        ErrorCode::BadRequest
    );
    call(&s, Call::SetPlan { plan: plan.clone() }).unwrap();
    call(&s, Call::Start(None)).unwrap();
    assert_eq!(
        call(&s, Call::SetPlan { plan: plan.clone() })
            .unwrap_err()
            .code,
        ErrorCode::InvalidState
    );

    // Máy đích: tiến độ rồi đúng một `PackageReady`.
    let seen = until(&t, |e| matches!(e, Event::PackageReady { .. }));
    let Some(Event::PackageReady {
        package_id,
        total_items,
        total_bytes,
        ..
    }) = seen.last()
    else {
        unreachable!()
    };
    assert_eq!(package_id, &m.package_id);
    assert_eq!((*total_items, *total_bytes), (1, 9));
    assert!(
        seen.iter()
            .all(|e| !matches!(e, Event::Progress(p) if p.done_bytes > p.total_bytes)),
        "{seen:?}"
    );
    match reply(
        &t,
        Call::GetManifest {
            package_id: m.package_id.clone(),
        },
    )
    .unwrap()
    {
        tos_ipc::Reply::Manifest(got) => assert_eq!(*got, m.narrowed(&plan).unwrap()),
        r => panic!("{r:?}"),
    }
    // Máy nguồn: `PackageSent` sau khi máy đích đã kiểm (`done`).
    let sent = until(&s, |e| matches!(e, Event::PackageSent { .. }));
    assert!(
        matches!(sent.last(), Some(Event::PackageSent { package_id }) if package_id == &m.package_id)
    );
    assert!(
        t.events.recv_timeout(Duration::from_millis(300)).is_err(),
        "chỉ một PackageReady"
    );
}

// ---- P6-1b b2: agent nguồn gửi trước, bàn giao tăng dần qua mạng (ADR 0016 mục 6) -------------

/// Chờ lâu hơn `next`: Argon2 (bản debug) chạy giữa hai sự kiện.
fn until_slow(l: &Lab, stop: impl Fn(&Event) -> bool) -> Vec<Event> {
    let mut seen = Vec::new();
    loop {
        let e = l
            .events
            .recv_timeout(Duration::from_secs(300))
            .unwrap_or_else(|_| panic!("chờ sự kiện quá lâu; đã thấy {seen:?}"));
        let end = stop(&e);
        seen.push(e);
        if end {
            return seen;
        }
    }
}

/// Máy nguồn: agent có `FakeSource` trên thư mục hồ sơ tạm; trả thư mục `Documents` và kênh trả lời trễ (`scan`).
fn source_lab() -> (Lab, std::path::PathBuf, mpsc::Receiver<Response>) {
    let s = lab();
    let home = s._tmp.path().join("nguon");
    let docs = home.join("Documents");
    std::fs::create_dir_all(&docs).unwrap();
    let (tx, replies) = mpsc::channel();
    {
        let mut a = s.agent.lock().unwrap();
        a.set_responder(Arc::new(move |r| {
            let _ = tx.send(r);
        }));
        a.set_source(Arc::new(FakeSource {
            user: UserProfile {
                sid: Sid(OLD.into()),
                account: r"MAY-CU\an".into(),
                profile_dir: home.to_string_lossy().into_owned(),
                is_domain: false,
            },
        }));
    }
    (s, docs, replies)
}

/// Quét và chọn mọi mục, **trước** khi ghép đôi (máy đích không phải chờ lúc quét).
fn scan_all(s: &Lab, replies: &mpsc::Receiver<Response>) -> Manifest {
    let r = s.agent.lock().unwrap().handle(Request {
        id: 5,
        call: Call::Scan { users: None },
    });
    assert!(r.is_none());
    let m = match replies.recv_timeout(Duration::from_secs(30)).unwrap() {
        Response::Ok {
            result: tos_ipc::Reply::Manifest(m),
            ..
        } => *m,
        r => panic!("{r:?}"),
    };
    let plan = tos_model::Plan {
        package_id: m.package_id.clone(),
        selected: m.items.iter().map(|i| i.id).collect(),
        user_map: vec![],
        apps: vec![],
        on_conflict: tos_model::ConflictPolicy::default(),
    };
    call(s, Call::SetPlan { plan }).unwrap();
    m
}

/// Ghép đôi bằng mã 6 số; trả danh sách gói nền máy nguồn thấy (`target_info`). Trả cả sự kiện máy đích đã thấy.
fn pair_agents(t: &Lab, s: &Lab) -> (Vec<tos_ipc::BaseCandidate>, Vec<Event>) {
    let addr = pair(t);
    call(
        s,
        Call::Pair {
            role: Role::Source,
            peer: Some(addr.to_string()),
        },
    )
    .unwrap();
    let code = |l: &Lab| match until(l, |e| matches!(e, Event::PairingCode { .. })).pop() {
        Some(Event::PairingCode { code }) => code,
        e => panic!("{e:?}"),
    };
    assert_eq!(code(t), code(s), "hai máy hiện cùng mã");
    call(t, Call::ConfirmCode { matches: true }).unwrap();
    call(s, Call::ConfirmCode { matches: true }).unwrap();
    let seen = until(t, |e| matches!(e, Event::Paired { .. }));
    until(s, |e| matches!(e, Event::Paired { .. }));
    let info = (0..50)
        .find_map(|_| match reply(s, Call::TargetInfo) {
            Ok(tos_ipc::Reply::TargetInfo(i)) => Some(i),
            _ => {
                std::thread::sleep(Duration::from_millis(100));
                None
            }
        })
        .expect("máy nguồn có info của máy đích");
    (info.base_candidates, seen)
}

fn start(s: &Lab, base: Option<&str>, presync: bool, pw: &str) {
    call(
        s,
        Call::Start(Some(tos_ipc::StartOptions {
            base: base.map(Into::into),
            presync,
            password: Some(tos_ipc::Secret::new(pw.to_owned())),
        })),
    )
    .unwrap();
}

/// Máy nguồn gửi xong gói `id` (dừng ở `PackageSent` hoặc `Unpaired`); trả mọi sự kiện máy nguồn.
fn sent(s: &Lab, id: &str) -> Vec<Event> {
    let seen = until_slow(s, |e| {
        matches!(e, Event::PackageSent { .. } | Event::Unpaired { .. })
    });
    assert!(
        matches!(seen.last(), Some(Event::PackageSent { package_id }) if package_id == id),
        "{seen:?}"
    );
    seen
}

/// Máy đích nhận đủ gói mã hóa `id` (`PackageLocked`); trả mọi sự kiện máy đích.
fn locked(t: &Lab, id: &str) -> Vec<Event> {
    let seen = until_slow(t, |e| matches!(e, Event::PackageLocked { .. }));
    assert!(
        matches!(seen.last(), Some(Event::PackageLocked { package_id }) if package_id == id),
        "{seen:?}"
    );
    seen
}

/// Agent máy đích khởi động lại trên cùng thư mục dữ liệu (danh tính mạng mới, danh sách gói nền theo `state.json`).
fn restart(t: Lab, timeouts: Option<tos_transport::net::Timeouts>) -> Lab {
    let Lab { _tmp: tmp, .. } = t;
    lab_in(tmp, timeouts)
}

fn received(t: &Lab, id: &str) -> PackageState {
    ReceivedStore::new(&data_dir(t))
        .read(id)
        .found()
        .expect("state.json")
}

fn unlock_ok(t: &Lab, id: &str, pw: &str) {
    reply(
        t,
        Call::Unlock {
            package_id: id.into(),
            password: Some(tos_ipc::Secret::new(pw.to_owned())),
        },
    )
    .expect("Unlock đúng mật khẩu");
    match until_slow(t, |e| matches!(e, Event::PackageReady { .. })).pop() {
        Some(Event::PackageReady {
            package_id,
            encrypted,
            ..
        }) => assert_eq!((package_id.as_str(), encrypted), (id, true)),
        ev => panic!("{ev:?}"),
    }
}

fn no_password_in_states(t: &Lab, pw: &str) {
    let utf16: Vec<u8> = pw.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for e in std::fs::read_dir(data_dir(t).join("packages")).unwrap() {
        let raw = std::fs::read(e.unwrap().path().join("state.json")).unwrap();
        for needle in [pw.as_bytes(), utf16.as_slice()] {
            assert!(
                !raw.windows(needle.len()).any(|w| w == needle),
                "state.json chứa mật khẩu"
            );
        }
    }
}

/// Không sự kiện nào của máy đích cho thấy nó đã chờ quá `idle` (máy nguồn chạy Argon2 khi đang giữ kết nối).
fn no_idle_timeout(events: &[Event]) {
    for e in events {
        if let Event::Warning { message } = e {
            assert!(!message.contains("hết thời gian chờ"), "{message}");
        }
    }
}

/// ADR 0016, Kiểm tra (P6-1b, phương án B và "không Argon2 khi giữ kết nối"), qua hai agent thật: gửi trước mã hóa,
/// máy đích **không mở**, khởi động lại; ngày bàn giao ghép đôi bằng mã → máy nguồn thấy gói gửi trước trong danh sách
/// (`source_hostname` rỗng), `Fetch`, giải mã bằng mật khẩu của `start`, gửi tăng dần (chỉ byte đổi: tiến độ tính
/// theo byte phải truyền) → máy đích `Unlock` một lần mở được gói tăng dần. Máy nhận chờ `idle` 2 giây, ngắn hơn
/// Argon2 bản debug: không lần nào quá `idle`. `state.json` không chứa mật khẩu.
#[test]
fn presync_then_handover_sends_incremental_without_argon2_while_connected() {
    let pw = test_password();
    let short = Some(tos_transport::net::Timeouts {
        idle: Duration::from_secs(2),
        ..Default::default()
    });
    let (s, docs, replies) = source_lab();
    let same = vec![7u8; 200_000];
    std::fs::write(docs.join("a.bin"), &same).unwrap();
    std::fs::write(docs.join("b.txt"), b"ban dau").unwrap();
    let m1 = scan_all(&s, &replies);
    let t = lab_in(tempfile::tempdir().unwrap(), short);
    let (bases, mut t_seen) = pair_agents(&t, &s);
    assert!(bases.is_empty(), "máy mới chưa có gói nào: {bases:?}");
    start(&s, None, true, &pw);
    sent(&s, &m1.package_id);
    t_seen.extend(locked(&t, &m1.package_id));
    assert_eq!(received(&t, &m1.package_id).base, None);

    // Ngày bàn giao: máy mới đã khởi động lại, gói gửi trước chưa mở.
    let t = restart(t, short);
    std::fs::write(docs.join("b.txt"), b"da sua sau ban gui truoc").unwrap();
    std::fs::write(docs.join("c.txt"), b"file moi").unwrap();
    let m2 = scan_all(&s, &replies);
    let (bases, seen) = pair_agents(&t, &s);
    t_seen.extend(seen);
    assert_eq!(bases.len(), 1, "{bases:?}");
    assert_eq!(bases[0].package_id, m1.package_id);
    assert_eq!(bases[0].source_hostname, "", "máy đích chưa mở gói");
    start(&s, Some(&m1.package_id), false, &pw);
    let s_seen = sent(&s, &m2.package_id);
    assert!(
        !s_seen
            .iter()
            .any(|e| matches!(e, Event::Warning { message } if message.contains("gửi bản đầy đủ"))),
        "{s_seen:?}"
    );
    // a.bin không đổi: mượn của gói nền, không tính vào byte phải truyền.
    let changed = (b"da sua sau ban gui truoc".len() + b"file moi".len()) as u64;
    let last = s_seen.iter().rev().find_map(|e| match e {
        Event::Progress(p) if p.phase == Phase::Transferring && p.total_bytes > 0 => {
            Some(p.total_bytes)
        }
        _ => None,
    });
    assert_eq!(last, Some(changed), "{s_seen:?}");
    t_seen.extend(locked(&t, &m2.package_id));
    assert_eq!(
        received(&t, &m2.package_id).base.as_deref(),
        Some(m1.package_id.as_str())
    );
    unlock_ok(&t, &m2.package_id, &pw);
    match reply(
        &t,
        Call::GetManifest {
            package_id: m2.package_id.clone(),
        },
    )
    .unwrap()
    {
        tos_ipc::Reply::Manifest(got) => {
            let b = got.base.as_ref().expect("gói tăng dần");
            assert_eq!(b.package_id, m1.package_id);
            assert!(!got.presync);
            assert_eq!(got.items.len(), m2.items.len());
        }
        r => panic!("{r:?}"),
    }
    no_idle_timeout(&t_seen);
    no_password_in_states(&t, &pw);
}

/// ADR 0016 mục 6: gói nền không dùng được ở máy nguồn (khác mật khẩu; gói mã hóa nhưng không phải bản gửi trước) →
/// `Warning` đúng câu cố định rồi gửi bản đầy đủ (`state.json.base` rỗng), mở được bằng mật khẩu của lần gửi này.
/// Máy đích không biết lần thử: không sự kiện nào ngoài nhận gói.
#[test]
fn unusable_base_sends_full_package() {
    for presync_first in [true, false] {
        let pw = test_password();
        let other = format!("{}-khac", test_password());
        let (s, docs, replies) = source_lab();
        std::fs::write(docs.join("a.txt"), b"du lieu a").unwrap();
        let m1 = scan_all(&s, &replies);
        let t = lab();
        pair_agents(&t, &s);
        start(&s, None, presync_first, &pw);
        sent(&s, &m1.package_id);
        locked(&t, &m1.package_id);

        let t = restart(t, None);
        let m2 = scan_all(&s, &replies);
        let (bases, _) = pair_agents(&t, &s);
        assert_eq!(
            bases.len(),
            1,
            "gói mã hóa đầy đủ cũng được liệt kê: {bases:?}"
        );
        // Gửi trước: sai mật khẩu. Không phải gửi trước: đúng mật khẩu, vẫn không dùng được.
        let pw2 = if presync_first { &other } else { &pw };
        start(&s, Some(&m1.package_id), false, pw2);
        let s_seen = sent(&s, &m2.package_id);
        let warnings: Vec<&str> = s_seen
            .iter()
            .filter_map(|e| match e {
                Event::Warning { message } => Some(message.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            warnings,
            [tos_agent::source::BASE_UNUSABLE],
            "presync_first={presync_first}"
        );
        // Chỉ có lời "gián đoạn" khi máy nguồn bỏ kết nối để chạy Argon2; không lời nào về gói nền hay mật khẩu.
        let t_seen = locked(&t, &m2.package_id);
        assert!(
            t_seen.iter().all(|e| match e {
                Event::Warning { message } =>
                    message.starts_with("Kết nối với máy cũ bị gián đoạn"),
                _ => true,
            }),
            "{t_seen:?}"
        );
        assert_eq!(received(&t, &m2.package_id).base, None);
        unlock_ok(&t, &m2.package_id, pw2);
        no_password_in_states(&t, &pw);
        no_password_in_states(&t, &other);
    }
}

/// Gói mã hóa `id` qua `link` đã mở: ghi đủ blob, bật `prune` như agent nguồn.
fn write_encrypted(
    mut sink: tos_transport::net::NetSink,
    id: &str,
    presync: bool,
    key: &tos_package::PackageKey,
) -> io::Result<()> {
    let mut m = manifest();
    m.package_id = id.into();
    m.presync = presync;
    sink.enable_prune();
    tos_package::write_package_encrypted(&m, |_| Ok(NoData), &mut sink, key)
        .map(|_| ())
        .map_err(io::Error::other)
}

/// ADR 0016 mục 6, bước (f) của b2: máy nguồn đã `open { base }` rồi rơi về gửi **bản đầy đủ cùng mã** (gói nền vắng
/// khỏi danh sách khi nối lại, hoặc bị từ chối) → máy đích ghi `state.json.base = None` theo lần `open` đã nhận xong,
/// và `Unlock` mở gói mà không đòi gói nền cũ.
#[test]
fn full_resend_after_incremental_open_records_no_base() {
    const BASE: &str = "goi-nen-b2";
    const NEW: &str = "goi-moi-b2";
    let pw = test_password();
    let key = |id: &str| {
        tos_package::PackageKey::derive(&tos_package::Password::new(pw.clone()).unwrap(), id)
            .unwrap()
    };
    let (base_key, new_key) = (key(BASE), key(NEW));

    // Gói gửi trước mã hóa, máy đích không mở.
    let t = lab();
    let addr = pair(&t);
    let sender = std::thread::spawn(move || -> io::Result<()> {
        let mut s = NetSender::new()?;
        let link = s.pair(addr, &mut |_| true)?;
        write_encrypted(link.open(BASE, 1)?, BASE, true, &base_key)
    });
    assert!(matches!(next(&t), Event::PairingCode { .. }));
    call(&t, Call::ConfirmCode { matches: true }).unwrap();
    sender.join().unwrap().expect("gửi trước xong");
    locked(&t, BASE);

    // Ngày bàn giao: `open { base }` được nhận, kết nối đứt; nối lại (máy đã ghim) và gửi bản đầy đủ cùng mã.
    let t = restart(t, None);
    let addr = pair(&t);
    let sender = std::thread::spawn(move || -> io::Result<()> {
        let mut s = NetSender::new()?;
        let link = s.pair(addr, &mut |_| true)?;
        assert_eq!(link.base_candidates().len(), 1);
        drop(link.open_incremental(NEW, BASE, 1, 1)?);
        let link = s.pair(addr, &mut |_| false)?;
        write_encrypted(link.open(NEW, 1)?, NEW, false, &new_key)
    });
    assert!(matches!(next(&t), Event::PairingCode { .. }));
    call(&t, Call::ConfirmCode { matches: true }).unwrap();
    sender.join().unwrap().expect("gửi bản đầy đủ xong");
    locked(&t, NEW);
    assert_eq!(received(&t, NEW).base, None);
    assert_eq!(received(&t, BASE).apply, Apply::None);
    unlock_ok(&t, NEW, &pw);
    no_password_in_states(&t, &pw);
}
