//! `tos-agent.exe` thật qua named pipe (ADR 0003), chế độ test `--no-elevate`: chạy được cả khi có
//! hay không có quyền admin.
#![cfg(windows)]

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use tos_ipc::{Call, ErrorCode, Frame, PROTOCOL_VERSION, Reply, Request, Response};
use tos_win::pipe::{
    AGENT_TO_GUI_MAX_FRAME, CONNECT_TIMEOUT, DEFAULT_MAX_FRAME, FrameReader,
    GUI_TO_AGENT_MAX_FRAME, connect, launch_agent, random_pipe_name, write_frame,
};

fn request(id: u64, call: Call) -> Vec<u8> {
    serde_json::to_vec(&Frame::Request(Request { id, call })).unwrap()
}

#[test]
fn hello_ping_bad_frame_then_clean_exit() {
    let data = tempfile::tempdir().unwrap();
    let name = random_pipe_name().unwrap();
    let pid = std::process::id().to_string();
    let data_dir = data.path().to_string_lossy().into_owned();
    let agent = launch_agent(
        Path::new(env!("CARGO_BIN_EXE_tos-agent")),
        &[
            "--pipe",
            &name,
            "--client-pid",
            &pid,
            "--no-elevate",
            "--data-dir",
            &data_dir,
        ],
        false,
    )
    .unwrap();
    let pipe = connect(&name, &agent, CONNECT_TIMEOUT).unwrap();
    let mut reader = FrameReader::new(&pipe, DEFAULT_MAX_FRAME);
    let mut roundtrip = |line: &[u8]| -> Response {
        write_frame(&pipe, line, DEFAULT_MAX_FRAME).unwrap();
        let bytes = reader.read_frame().unwrap().expect("agent đóng pipe");
        match tos_ipc::decode(std::str::from_utf8(&bytes).unwrap()).unwrap() {
            Frame::Response(r) => r,
            f => panic!("không phải response: {f:?}"),
        }
    };

    let hello = roundtrip(&request(
        1,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    ));
    assert_eq!(
        hello,
        Response::Ok {
            id: 1,
            result: Reply::Hello {
                protocol: PROTOCOL_VERSION,
                // `--no-elevate`: agent mang token của tiến trình test (CI chạy admin).
                elevated: tos_win::privilege::is_elevated().unwrap()
            }
        }
    );
    let Response::Err { id: 0, error } = roundtrip(b"{khong phai json") else {
        panic!("khung hỏng phải trả lỗi id 0");
    };
    assert_eq!(error.code, ErrorCode::BadRequest);
    assert_eq!(
        roundtrip(&request(2, Call::Ping)),
        Response::Ok {
            id: 2,
            result: Reply::Pong
        },
        "khung hỏng không làm sập agent"
    );

    // Client đóng pipe: agent tự thoát mã 0.
    (&pipe).flush().unwrap();
    drop(reader);
    drop(pipe);
    assert_eq!(agent.wait(Duration::from_secs(10)), Some(0));
}

/// ADR 0011 mục 4: manifest (agent → GUI) và plan (GUI → agent) lớn hơn 64 KiB đi qua pipe thật;
/// `import_from` trả lời trước rồi mới `PackageReady`.
#[test]
fn large_manifest_and_plan_cross_the_pipe() {
    use tos_ipc::Event;
    use tos_model::{
        Arch, ConflictPolicy, DirItem, Item, ItemData, ItemId, ItemKind, LogicalPath, MachineInfo,
        Manifest, ModelError, PathRoot, Plan, RunContext, SCHEMA_VERSION, Sid, UserMapping,
        UserProfile,
    };
    const ID: &str = "goi-lon";
    const OLD: &str = "S-1-5-21-1-2-3-1001";
    const N: u64 = 20_000;

    struct NoData;
    impl ItemData for NoData {
        fn stream(&mut self, _: Option<&str>) -> Result<Box<dyn std::io::Read + '_>, ModelError> {
            Ok(Box::new(std::io::empty()))
        }
    }

    let data = tempfile::tempdir().unwrap();
    let sid = || Sid(OLD.into());
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: ID.into(),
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
            sid: sid(),
            account: r"MAYCU\an".into(),
            profile_dir: r"C:\Users\an".into(),
            is_domain: false,
        }],
        items: (0..N)
            .map(|n| Item {
                id: ItemId(n),
                group: "Tài liệu".into(),
                context: RunContext::Admin,
                owner: Some(sid()),
                kind: ItemKind::Directory(DirItem {
                    path: LogicalPath::new(
                        PathRoot::Profile(sid()),
                        format!("Documents\\thu muc {n}"),
                    )
                    .unwrap(),
                    attributes: 0x10,
                    sddl: None,
                }),
            })
            .collect(),
        apps: vec![],
    };
    let usb = data.path().join("usb");
    let mut sink = tos_transport::FileSink::create(&usb, ID).unwrap();
    tos_package::write_package(&manifest, |_| Ok(NoData), &mut sink).unwrap();

    let name = random_pipe_name().unwrap();
    let pid = std::process::id().to_string();
    let data_dir = data.path().join("data").to_string_lossy().into_owned();
    let agent = launch_agent(
        Path::new(env!("CARGO_BIN_EXE_tos-agent")),
        &[
            "--pipe",
            &name,
            "--client-pid",
            &pid,
            "--no-elevate",
            "--data-dir",
            &data_dir,
        ],
        false,
    )
    .unwrap();
    let pipe = connect(&name, &agent, CONNECT_TIMEOUT).unwrap();
    let mut reader = FrameReader::new(&pipe, AGENT_TO_GUI_MAX_FRAME);
    // Mọi khung tới trước lời trả lời của `id`.
    let mut call = |id: u64, c: Call| -> (Vec<Frame>, Response, usize) {
        let line = request(id, c);
        write_frame(&pipe, &line, GUI_TO_AGENT_MAX_FRAME).unwrap();
        let mut before = Vec::new();
        loop {
            let bytes = reader.read_frame().unwrap().expect("agent đóng pipe");
            match tos_ipc::decode(std::str::from_utf8(&bytes).unwrap()).unwrap() {
                Frame::Response(r) => return (before, r, bytes.len()),
                f => before.push(f),
            }
        }
    };
    let ok = |r: &Response| assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    let (_, r, _) = call(
        1,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    ok(&r);
    let (before, r, _) = call(
        2,
        Call::ImportFrom {
            dir: usb.join(ID).to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    ok(&r);
    assert!(
        before.is_empty(),
        "PackageReady tới sau lời trả lời: {before:?}"
    );
    let (before, r, len) = call(
        3,
        Call::GetManifest {
            package_id: ID.into(),
        },
    );
    assert!(
        matches!(&before[..], [Frame::Event(Event::PackageReady { package_id, total_items, .. })]
            if package_id == ID && *total_items == N),
        "{before:?}"
    );
    assert!(len > DEFAULT_MAX_FRAME, "manifest {len} byte");
    match r {
        Response::Ok {
            result: Reply::Manifest(m),
            ..
        } => assert_eq!(*m, manifest),
        r => panic!("{r:?}"),
    }
    let plan = Plan {
        package_id: ID.into(),
        selected: (0..N).map(ItemId).collect(),
        user_map: vec![UserMapping {
            source: sid(),
            target_account: r"MAYMOI\an".into(),
        }],
        apps: vec![],
        on_conflict: ConflictPolicy::KeepBoth,
    };
    let line = request(4, Call::SetPlan { plan: plan.clone() });
    assert!(line.len() > DEFAULT_MAX_FRAME, "plan {} byte", line.len());
    let (_, r, _) = call(4, Call::SetPlan { plan });
    ok(&r);

    drop(reader);
    drop(pipe);
    assert_eq!(agent.wait(Duration::from_secs(10)), Some(0));
}
