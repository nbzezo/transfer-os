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
use tos_ipc::{
    Call, ErrorCode, Event, PROTOCOL_VERSION, Phase, Request, Response, Role, UnpairReason,
};
use tos_model::{
    Arch, DirItem, Item, ItemData, ItemId, ItemKind, LogicalPath, MachineInfo, Manifest,
    ModelError, PathRoot, RunContext, SCHEMA_VERSION, Sid, UserProfile,
};
use tos_transport::NetSender;
use tos_transport::net::EventKind;

const PKG: &str = "goi-mang-1";
const OLD: &str = "S-1-5-21-1-2-3-1001";

struct Lab {
    _tmp: tempfile::TempDir,
    agent: Arc<Mutex<Agent>>,
    events: mpsc::Receiver<Event>,
    listening: Arc<Mutex<Option<SocketAddr>>>,
}

fn lab() -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config {
        data_dir: tmp.path().join("data"),
        elevated: false,
    };
    let (deliver, inbox) = pairing_channel();
    let mut pairing = NetPairing::new(deliver, cfg.incoming_dir());
    pairing.addr = "127.0.0.1:0".parse().unwrap();
    pairing.expose = false;
    let listening = pairing.listening();
    let (tx, events) = mpsc::channel();
    let tx = Mutex::new(tx);
    let agent = Agent::new(
        cfg,
        Arc::new(WinMachine::new()),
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
    match l.agent.lock().unwrap().handle(Request { id: 1, call }) {
        Response::Ok { .. } => Ok(()),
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

/// Máy cũ ở luồng riêng: kết nối, so mã bằng `agree`, gửi gói nếu ghép được.
fn send(
    addr: SocketAddr,
    total: u64,
    agree: bool,
) -> std::thread::JoinHandle<Result<(), io::Error>> {
    std::thread::spawn(move || {
        let mut s = NetSender::new()?;
        s.total_bytes = Some(total);
        let mut sink = s.connect(addr, PKG, &mut |_| agree)?;
        tos_package::write_package(&manifest(), |_| Ok(NoData), &mut sink)
            .map_err(io::Error::other)?;
        Ok(())
    })
}

#[test]
fn pairs_receives_package_then_locks_cancel_pair() {
    let l = lab();
    let sender = send(pair(&l), 1, true);
    assert!(matches!(next(&l), Event::PairingCode { code } if code.len() == 6));
    call(&l, Call::ConfirmCode { matches: true }).unwrap();
    assert!(matches!(next(&l), Event::Paired { .. }));
    sender.join().unwrap().unwrap();
    let ev = next(&l);
    assert!(
        matches!(&ev, Event::Progress(p) if p.phase == Phase::Transferring && p.done_items == 1),
        "{ev:?}"
    );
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

/// Máy cũ không đồng ý mã → máy này nhận `Unpaired { peer_cancelled }`.
#[test]
fn peer_declining_is_peer_cancelled() {
    let l = lab();
    let sender = send(pair(&l), 1, false);
    assert!(matches!(next(&l), Event::PairingCode { .. }));
    call(&l, Call::ConfirmCode { matches: true }).unwrap();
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
