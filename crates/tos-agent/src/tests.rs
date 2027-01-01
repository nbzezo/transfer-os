//! Bộ xử lý lệnh trên máy giả: thư mục tạm, `WinFs` thật (không cần admin), hồ sơ và ghép đôi giả.

use std::io::Read;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;

use tos_core::TargetUser;
use tos_core::win::WinFs;
use tos_ipc::StreamFile;
use tos_model::{
    Arch, CheckCode, CheckSeverity, ConflictPolicy, DirItem, FileItem, ItemData, ItemId,
    LogicalPath, MachineInfo, PathRoot, SCHEMA_VERSION, SettingItem, SettingKind, UserMapping,
    UserProfile,
};
use tos_package::{is_encrypted_blob, write_package, write_package_encrypted};
use tos_transport::FileSink;

use super::*;

const OLD: &str = "S-1-5-21-1-2-3-1001";
const NEW: &str = "S-1-5-21-9-8-7-1002";
const PKG: &str = "goi-thu-1";

/// Hồ sơ giả: tạo thư mục thật trong thư mục tạm.
#[derive(Default)]
struct FakeProfiles {
    root: PathBuf,
    existing: Mutex<BTreeMap<String, String>>,
    deleted: Mutex<Vec<String>>,
    fail_read: bool,
}

impl ProfileOps for FakeProfiles {
    fn find(&self, sid: &Sid) -> Result<Option<String>, ModelError> {
        if self.fail_read {
            return Err(ModelError::Other("đọc ProfileList lỗi (giả lập)".into()));
        }
        Ok(self.existing.lock().unwrap().get(&sid.0).cloned())
    }
    fn create(&self, sid: &Sid, name: &str) -> Result<tos_core::ProfileCreated, ModelError> {
        let path = self.root.join(name);
        fs::create_dir_all(&path).unwrap();
        let path = path.to_string_lossy().into_owned();
        self.existing
            .lock()
            .unwrap()
            .insert(sid.0.clone(), path.clone());
        Ok(tos_core::ProfileCreated::Created {
            path,
            dir_id: format!("{:016x}-{:032x}", 1, 2),
        })
    }
    fn delete(&self, sid: &Sid, path: &str, _: &str) -> Result<(), ModelError> {
        fs::remove_dir_all(path).map_err(|e| ModelError::Other(e.to_string()))?;
        self.deleted.lock().unwrap().push(sid.0.clone());
        Ok(())
    }
}

struct FakeMachine {
    target: Mutex<TargetMachine>,
    profiles: FakeProfiles,
    /// Các lần gọi applier cài đặt giả: "apply <tên>", "undo <tên>"; applier registry giả: "apply registry <SID>".
    settings: Arc<Mutex<Vec<String>>>,
    /// User đích đang đăng nhập (`Machine::user_signed_in`).
    signed_in: Mutex<Vec<Sid>>,
    /// `FsOps` thật, trừ gốc dữ liệu (xem [`TestFs`]).
    fs: TestFs,
}

/// `WinFs`, nhưng `open_data_root` là bản giả (`plain_data_root`): test dựng sẵn từng phần thư mục dữ liệu bằng std fs
/// (ACL kế thừa), bản thật sẽ từ chối. `real_root` bật bản thật (`WinFs`) cho test của CP-7.
#[derive(Default)]
struct TestFs {
    real_root: std::sync::atomic::AtomicBool,
}

impl FsOps for TestFs {
    fn copy_full(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
        WinFs.copy_full(from, to)
    }
    fn read_meta(&self, path: &Path) -> Result<tos_core::Meta, ModelError> {
        WinFs.read_meta(path)
    }
    fn write_meta(
        &self,
        path: &Path,
        owner: Option<&str>,
        attributes: u32,
    ) -> Result<(), ModelError> {
        WinFs.write_meta(path, owner, attributes)
    }
    fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
        WinFs.rename_no_replace(from, to)
    }
    fn protect_dir(&self, dir: &Path) -> Result<(), ModelError> {
        WinFs.protect_dir(dir)
    }
    fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError> {
        if self.real_root.load(std::sync::atomic::Ordering::SeqCst) {
            WinFs.open_data_root(data_dir)
        } else {
            tos_core::plain_data_root(data_dir)
        }
    }
}

/// Applier khóa registry giả (thay `tos_win::regkey::RegistryApplier`): SID đích theo ánh xạ, ghi journal trước.
struct FakeReg(Arc<Mutex<Vec<String>>>);

impl Applier for FakeReg {
    fn name(&self) -> &'static str {
        "registry"
    }
    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::RegistryKey(_))
    }
    fn apply(
        &self,
        item: &Item,
        _: Option<&mut dyn ItemData>,
        ctx: &tos_model::ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let ItemKind::RegistryKey(r) = &item.kind else {
            unreachable!()
        };
        let user = match &r.hive {
            tos_model::RegHive::User(src) => Some(ctx.sid_map.get(src).unwrap_or(src).clone()),
            tos_model::RegHive::LocalMachine => None,
        };
        journal
            .record(JournalEntry {
                owner: "registry".into(),
                user: user.clone(),
                action: JournalAction::RegistryKey {
                    hive: user
                        .clone()
                        .map_or(tos_model::RegHive::LocalMachine, tos_model::RegHive::User),
                    key: r.key.clone(),
                    view: r.view,
                    backup: None,
                },
            })
            .unwrap();
        let who = user.map_or("HKLM".to_string(), |u| u.0);
        self.0.lock().unwrap().push(format!("apply registry {who}"));
        ItemResult {
            id: item.id,
            status: ItemStatus::Done,
            message: None,
        }
    }
    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let who = entry.user.as_ref().map_or("HKLM", |u| u.0.as_str());
        self.0.lock().unwrap().push(format!("undo registry {who}"));
        Ok(())
    }
}

/// Applier cài đặt giả cho file hosts: ghi journal trước như applier thật, không sửa máy.
struct FakeHosts(Arc<Mutex<Vec<String>>>);

impl Applier for FakeHosts {
    fn name(&self) -> &'static str {
        "hosts"
    }
    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Hosts)
    }
    fn apply(
        &self,
        item: &Item,
        data: Option<&mut dyn ItemData>,
        _: &tos_model::ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let ItemKind::Setting(s) = &item.kind else {
            unreachable!()
        };
        // Mục có luồng: đọc hết luồng `file` từ gói (ADR 0010 mục 5).
        let read = data.map(|d| {
            let mut v = Vec::new();
            d.stream(Some("file")).unwrap().read_to_end(&mut v).unwrap();
            v.len()
        });
        journal
            .record(JournalEntry {
                owner: "hosts".into(),
                user: None,
                action: JournalAction::Setting {
                    kind: SettingKind::Hosts,
                    name: s.name.clone(),
                    undo: serde_json::json!({}),
                },
            })
            .unwrap();
        let note = read.map_or(String::new(), |n| format!(" ({n} byte)"));
        self.0
            .lock()
            .unwrap()
            .push(format!("apply {}{note}", s.name));
        ItemResult {
            id: item.id,
            status: ItemStatus::Done,
            message: None,
        }
    }
    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        if let JournalAction::Setting { name, .. } = &entry.action {
            self.0.lock().unwrap().push(format!("undo {name}"));
        }
        Ok(())
    }
}

impl Machine for FakeMachine {
    fn target(&self, accounts: &[&str], _: &Path) -> Result<TargetMachine, ModelError> {
        let mut t = self.target.lock().unwrap().clone();
        // Như `detect_target`: hồ sơ đã tạo thì có `profile_dir`.
        for u in &mut t.users {
            if u.profile_dir.is_none() {
                u.profile_dir = self.profiles.find(&u.sid)?;
            }
        }
        let _ = accounts;
        Ok(t)
    }
    fn drives(&self) -> Result<Vec<DriveSpace>, ModelError> {
        Ok(vec![
            DriveSpace {
                letter: 'C',
                free_bytes: 86_436_216_832,
                total_bytes: 511_101_108_224,
                removable: false,
            },
            DriveSpace {
                letter: 'E',
                free_bytes: 1,
                total_bytes: 2,
                removable: true,
            },
        ])
    }
    fn profiles(&self) -> &dyn ProfileOps {
        &self.profiles
    }
    fn fs(&self) -> &dyn FsOps {
        &self.fs
    }
    fn probe(&self) -> &dyn DestProbe {
        &tos_core::win::WinProbe
    }
    fn settings(&self) -> Vec<Box<dyn Applier>> {
        vec![Box::new(FakeHosts(self.settings.clone()))]
    }
    fn apps(&self) -> Vec<Box<dyn Applier>> {
        vec![Box::new(FakeReg(self.settings.clone()))]
    }
    fn user_signed_in(&self, sid: &Sid) -> bool {
        self.signed_in.lock().unwrap().contains(sid)
    }
}

/// Ghi lại các lần gọi ghép đôi; giữ việc gửi của máy nguồn như luồng mạng (hủy thì bỏ).
#[derive(Clone, Default)]
struct FakePairing(
    Arc<Mutex<Vec<String>>>,
    Arc<Mutex<Option<SendOrder>>>,
    /// Gói nền đang giữ (`Pairing::held_base`).
    Arc<Mutex<Option<String>>>,
);

impl Pairing for FakePairing {
    fn held_base(&self) -> Option<String> {
        self.2.lock().unwrap().clone()
    }
    fn send(&mut self, g: u64, order: SendOrder) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("send {g}"));
        *self.1.lock().unwrap() = Some(order);
        Ok(())
    }
    fn start(&mut self, g: u64, role: Role, _: Option<&str>) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("start {g} {role:?}"));
        Ok(())
    }
    fn confirm(&mut self, g: u64) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("confirm {g}"));
        Ok(())
    }
    fn cancel(&mut self, g: u64) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("cancel {g}"));
        self.1.lock().unwrap().take();
        Ok(())
    }
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    agent: Agent,
    machine: Arc<FakeMachine>,
    pairing: FakePairing,
    events: mpsc::Receiver<Event>,
    /// Thư mục hồ sơ đích của user `an`.
    profile: PathBuf,
}

fn machine_info(build: u32) -> MachineInfo {
    MachineInfo {
        hostname: "MAY".into(),
        os_product: "Windows 11 Pro".into(),
        os_build: build,
        os_display_version: "24H2".into(),
        arch: Arch::X64,
        locale: "vi-VN".into(),
    }
}

fn lab_with(profile_exists: bool) -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let drive = drive_of(&root.to_string_lossy()).unwrap();
    let users = root.join("Users");
    let profile = users.join("an");
    let profiles = FakeProfiles {
        root: users.clone(),
        ..Default::default()
    };
    if profile_exists {
        fs::create_dir_all(&profile).unwrap();
        profiles
            .existing
            .lock()
            .unwrap()
            .insert(NEW.into(), profile.to_string_lossy().into_owned());
    }
    let target = TargetMachine {
        info: machine_info(26100),
        is_admin: true,
        users: vec![TargetUser {
            account: r"MAYMOI\an".into(),
            sid: Sid(NEW.into()),
            profile_dir: profile_exists.then(|| profile.to_string_lossy().into_owned()),
        }],
        free_bytes: BTreeMap::from([(drive, u64::MAX / 4)]),
        program_files: r"C:\Program Files".into(),
        program_files_x86: r"C:\Program Files (x86)".into(),
        program_data: r"D:\ProgramData".into(),
        protected_drives: Default::default(),
        journal_drive: drive,
        profiles_dir: users.to_string_lossy().into_owned(),
        onedrive_folders: BTreeMap::new(),
        setting_space: BTreeMap::new(),
    };
    let machine = Arc::new(FakeMachine {
        target: Mutex::new(target),
        profiles,
        settings: Arc::default(),
        signed_in: Mutex::default(),
        fs: TestFs::default(),
    });
    let pairing = FakePairing::default();
    let (tx, events) = mpsc::channel();
    let tx = Mutex::new(tx);
    let emit: Emit = Arc::new(move |e| {
        let _ = tx.lock().unwrap().send(e);
    });
    let mut agent = Agent::new(
        Config {
            data_dir: root.join("data"),
            elevated: true,
        },
        machine.clone(),
        Box::new(pairing.clone()),
        emit,
    );
    ok(
        &mut agent,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    Lab {
        _tmp: tmp,
        root,
        agent,
        machine,
        pairing,
        events,
        profile,
    }
}

fn lab() -> Lab {
    lab_with(true)
}

/// Như vòng lặp pipe: trả lời rồi mới phát sự kiện hoãn (`after_reply`).
fn send(agent: &mut Agent, call: Call) -> Response {
    let r = agent
        .handle(Request { id: 1, call })
        .expect("lệnh trả lời ngay");
    agent.after_reply();
    r
}

fn ok(agent: &mut Agent, call: Call) -> Reply {
    match send(agent, call) {
        Response::Ok { result, .. } => result,
        Response::Err { error, .. } => panic!("lỗi: {error:?}"),
    }
}

fn fails(agent: &mut Agent, call: Call) -> IpcError {
    match send(agent, call) {
        Response::Err { error, .. } => error,
        Response::Ok { result, .. } => panic!("không lỗi: {result:?}"),
    }
}

struct Mem(Vec<u8>);

impl ItemData for Mem {
    fn stream(&mut self, _: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        Ok(Box::new(&self.0[..]))
    }
}

const CONTENT: &[u8] = "xin chào máy mới".as_bytes();

/// Gói thật trên đĩa: thư mục `Documents` và file `Documents\a.txt` của user cũ.
fn write_test_package(root: &Path) -> PathBuf {
    write_test_package_with(root, vec![])
}

/// Như [`write_test_package`], thêm `extra` (id từ 3).
fn write_test_package_with(root: &Path, extra: Vec<Item>) -> PathBuf {
    write_package_as(root, PKG, extra)
}

/// Gói thử mang mã `id`, trong `<root>\usb\<id>`.
fn write_package_as(root: &Path, id: &str, extra: Vec<Item>) -> PathBuf {
    write_package_keyed(root, id, extra, None)
}

/// Như [`write_package_as`]; `key` có → gói mã hóa (ADR 0015).
fn write_package_keyed(
    root: &Path,
    id: &str,
    extra: Vec<Item>,
    key: Option<&PackageKey>,
) -> PathBuf {
    write_manifest(&root.join("usb"), &test_manifest(id, extra), key, None)
}

/// Manifest gói thử mang mã `id`: thư mục `Documents`, file `Documents\a.txt` (nội dung `CONTENT`), thêm `extra`.
fn test_manifest(id: &str, extra: Vec<Item>) -> Manifest {
    let p = || PathRoot::Profile(Sid(OLD.into()));
    let item = |id, kind| Item {
        id: ItemId(id),
        group: "Tài liệu".into(),
        context: RunContext::Admin,
        owner: Some(Sid(OLD.into())),
        kind,
    };
    Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: id.into(),
        created_unix: 0,
        source: machine_info(19045),
        users: vec![UserProfile {
            sid: Sid(OLD.into()),
            account: r"MAYCU\an".into(),
            profile_dir: r"C:\Users\an".into(),
            is_domain: false,
        }],
        items: vec![
            item(
                1,
                ItemKind::Directory(DirItem {
                    path: LogicalPath::new(p(), "Documents").unwrap(),
                    attributes: 0x10,
                    sddl: None,
                }),
            ),
            item(
                2,
                ItemKind::File(FileItem {
                    path: LogicalPath::new(p(), r"Documents\a.txt").unwrap(),
                    size: CONTENT.len() as u64,
                    attributes: 0x20,
                    created_ft: 0,
                    modified_ft: 0,
                    sddl: None,
                    alt_streams: vec![],
                    blake3: None,
                }),
            ),
        ]
        .into_iter()
        .chain(extra)
        .collect(),
        apps: vec![],
    }
}

/// Ghi gói của `manifest` vào `<parent>\<mã>`: mọi file mang `CONTENT`; `key` → mã hóa; `base` → gói tăng dần
/// (`manifest.base` bên gọi đặt).
fn write_manifest(
    parent: &Path,
    manifest: &Manifest,
    key: Option<&PackageKey>,
    base: Option<&tos_package::BaseInput>,
) -> PathBuf {
    let id = &manifest.package_id;
    let mut sink = FileSink::create(parent, id).unwrap();
    let data = |_: &Item| Ok(Mem(CONTENT.to_vec()));
    match (key, base) {
        (Some(key), Some(b)) => {
            tos_package::write_package_incremental_encrypted(manifest, data, &mut sink, b, key)
        }
        (None, Some(b)) => tos_package::write_package_incremental(manifest, data, &mut sink, b),
        (Some(key), None) => write_package_encrypted(manifest, data, &mut sink, key),
        (None, None) => write_package(manifest, data, &mut sink),
    }
    .unwrap();
    parent.join(id)
}

fn test_plan(account: &str) -> Plan {
    Plan {
        package_id: PKG.into(),
        selected: vec![ItemId(1), ItemId(2)],
        user_map: vec![UserMapping {
            source: Sid(OLD.into()),
            target_account: account.into(),
        }],
        apps: vec![],
        on_conflict: ConflictPolicy::KeepBoth,
    }
}

/// `import_from` + `set_plan`.
fn load(l: &mut Lab, account: &str) {
    let dir = write_test_package(&l.root);
    ok(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: test_plan(account),
        },
    );
}

/// Đợi `Finished`, trả mọi sự kiện đã nhận.
fn until_finished(l: &mut Lab) -> Vec<Event> {
    let mut got = Vec::new();
    loop {
        let e = l
            .events
            .recv_timeout(Duration::from_secs(30))
            .expect("chờ Finished quá lâu");
        let done = matches!(e, Event::Finished { .. });
        got.push(e);
        if done {
            break;
        }
    }
    while l.agent.is_busy() {
        std::thread::sleep(Duration::from_millis(10));
    }
    got
}

// ---- Khung, chào hỏi -------------------------------------------------------------------------

#[test]
fn hello_checks_protocol_and_gates_other_calls() {
    let mut l = lab();
    let mut fresh = Agent::new(
        Config {
            data_dir: l.root.join("x"),
            elevated: false,
        },
        l.machine.clone(),
        Box::new(NoPairing),
        Arc::new(|_| {}),
    );
    assert_eq!(ok(&mut fresh, Call::Ping), Reply::Pong);
    assert_eq!(
        fails(&mut fresh, Call::TargetInfo).code,
        ErrorCode::InvalidState
    );
    assert_eq!(
        fails(&mut fresh, Call::Hello { protocol: 99 }).code,
        ErrorCode::ProtocolMismatch
    );
    assert_eq!(
        ok(
            &mut fresh,
            Call::Hello {
                protocol: PROTOCOL_VERSION
            }
        ),
        Reply::Hello {
            protocol: PROTOCOL_VERSION,
            elevated: false
        }
    );
    assert_eq!(ok(&mut l.agent, Call::Ping), Reply::Pong);
}

#[test]
fn bad_frames_are_bad_request_not_crash() {
    let mut l = lab();
    for (line, id) in [
        (&b"khong phai json"[..], 0),
        (b"\xff\xfe", 0),
        (br#"{"frame":"request","id":7,"method":"lenh_la"}"#, 7),
        (br#"{"frame":"request","id":8,"method":"pair","params":{"role":"x"}}"#, 8),
        (br#"{"frame":"event","event":"finished","data":{"package_id":"a"}}"#, 0),
        // ADR 0009 mục 4: bước lạ trong journal_record cũng không giải mã được.
        (
            br#"{"frame":"request","id":9,"method":"journal_record","params":{"task_id":1,"entry":{"owner":"x","user":null,"action":{"type":"tuong_lai"}}}}"#,
            9,
        ),
    ] {
        let Some(Frame::Response(Response::Err { id: got, error })) = l.agent.handle_frame(line)
        else {
            panic!("phải là lỗi: {line:?}");
        };
        assert_eq!((got, error.code), (id, ErrorCode::BadRequest), "{line:?}");
    }
    let Some(Frame::Response(r)) = l
        .agent
        .handle_frame(br#"{"frame":"request","id":3,"method":"ping"}"#)
    else {
        unreachable!()
    };
    assert_eq!(
        r,
        Response::Ok {
            id: 3,
            result: Reply::Pong
        }
    );
}

// ---- Kiểm tra trước, chỗ trống ----------------------------------------------------------------

#[test]
fn preflight_needs_manifest_and_plan() {
    let mut l = lab();
    assert_eq!(
        fails(&mut l.agent, Call::Preflight).code,
        ErrorCode::InvalidState
    );
    assert_eq!(
        fails(
            &mut l.agent,
            Call::SetPlan {
                plan: test_plan("an")
            }
        )
        .code,
        ErrorCode::InvalidState
    );
    load(&mut l, "an");
    let Reply::Preflight(p) = ok(&mut l.agent, Call::Preflight) else {
        unreachable!()
    };
    assert!(
        p.checks.iter().all(|c| c.severity == CheckSeverity::Ok),
        "{:?}",
        p.checks
    );
    assert_eq!(p.total_bytes, CONTENT.len() as u64);
    assert!(
        !l.profile.join("Documents").exists(),
        "preflight không sửa máy"
    );

    // Trạng thái máy lúc nhận lệnh: tài khoản biến mất thì lần sau báo lỗi.
    l.machine.target.lock().unwrap().users.clear();
    let Reply::Preflight(p) = ok(&mut l.agent, Call::Preflight) else {
        unreachable!()
    };
    assert_eq!(p.checks[0].code, CheckCode::TargetAccount);
    assert_eq!(p.checks[0].severity, CheckSeverity::Error);
}

#[test]
fn target_info_from_machine_sources() {
    let mut l = lab();
    let Reply::TargetInfo(t) = ok(&mut l.agent, Call::TargetInfo) else {
        unreachable!()
    };
    let drive = drive_of(&l.root.to_string_lossy()).unwrap();
    assert_eq!(t.drives.len(), 2);
    assert!(t.drives[1].removable);
    assert_eq!(
        (
            t.program_files_drive,
            t.program_files_x86_drive,
            t.program_data_drive,
            t.profiles_drive,
            t.journal_drive
        ),
        ('C', 'C', 'D', drive, drive)
    );
    // Có việc đang chạy vẫn trả lời.
    let (_tx, rx) = mpsc::channel::<()>();
    l.agent.spawn(move |_| {
        let _ = rx.recv();
    });
    assert!(matches!(
        ok(&mut l.agent, Call::TargetInfo),
        Reply::TargetInfo(_)
    ));
}

// ---- Bảng lệnh khi có việc (ADR 0009 cuối mục 1) ----------------------------------------------

fn every_call() -> Vec<Call> {
    let entry = JournalEntry {
        owner: "x".into(),
        user: None,
        action: JournalAction::FileCreated { path: "x".into() },
    };
    vec![
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
        Call::Ping,
        Call::Scan { users: None },
        Call::Pair {
            role: Role::Target,
            peer: None,
        },
        Call::ConfirmCode { matches: true },
        Call::CancelPair,
        Call::SetPlan {
            plan: test_plan("an"),
        },
        Call::Preflight,
        Call::TargetInfo,
        Call::ExportTo {
            dir: "x".into(),
            base_dir: None,
            presync: false,
            password: None,
        },
        Call::ImportFrom {
            dir: "x".into(),
            base_dir: None,
            password: None,
        },
        Call::Start(None),
        Call::Pause,
        Call::Resume,
        Call::Cancel,
        Call::Rollback {
            package_id: PKG.into(),
        },
        Call::GetReport {
            package_id: PKG.into(),
        },
        Call::JournalRecord { task_id: 1, entry },
        Call::ReserveBackup { task_id: 1 },
        Call::UserTaskDone {
            task_id: 1,
            outcome: UserTaskOutcome::Undone,
        },
    ]
}

#[test]
fn busy_agent_accepts_only_listed_calls() {
    let mut l = lab();
    let (tx, rx) = mpsc::channel::<()>();
    l.agent.spawn(move |_| {
        let _ = rx.recv();
    });
    let busy = "Đang có việc chạy";
    let allowed = [
        "hello",
        "ping",
        "pause",
        "resume",
        "cancel",
        "journal_record",
        "reserve_backup",
        "user_task_done",
        "target_info",
        "get_report",
    ];
    let calls = every_call();
    assert_eq!(calls.len(), 20, "thêm lệnh mới thì thêm vào bảng");
    for call in calls {
        let name = serde_json::to_value(&call).unwrap()["method"]
            .as_str()
            .unwrap()
            .to_string();
        let blocked = match send(&mut l.agent, call) {
            Response::Err { error, .. } => {
                error.code == ErrorCode::InvalidState && error.message.starts_with(busy)
            }
            Response::Ok { .. } => false,
        };
        assert_eq!(blocked, !allowed.contains(&name.as_str()), "{name}");
    }
    tx.send(()).unwrap();
    while l.agent.is_busy() {
        std::thread::sleep(Duration::from_millis(10));
    }
    // Hết việc: pause/resume/cancel không còn gì để làm.
    for c in [Call::Pause, Call::Resume, Call::Cancel] {
        assert_eq!(fails(&mut l.agent, c).code, ErrorCode::InvalidState);
    }
}

// ---- Ghép đôi (ADR 0009 mục 2) ----------------------------------------------------------------

#[test]
fn cancel_pair_generations_and_lock() {
    let mut l = lab();
    let log = l.pairing.0.clone();
    // Chưa ghép: Ok, lặp lại được, không gọi gì.
    ok(&mut l.agent, Call::CancelPair);
    ok(&mut l.agent, Call::CancelPair);
    assert!(log.lock().unwrap().is_empty());

    let pair = Call::Pair {
        role: Role::Target,
        peer: None,
    };
    ok(&mut l.agent, pair.clone());
    ok(&mut l.agent, Call::CancelPair);
    assert_eq!(*log.lock().unwrap(), ["start 1 Target", "cancel 1"]);
    // Kết quả muộn của lần đã hủy: bỏ, không phát gì.
    assert!(
        !l.agent
            .pairing_event(1, PairingEvent::Code("123456".into()))
    );

    ok(&mut l.agent, pair.clone());
    assert!(
        !l.agent
            .pairing_event(1, PairingEvent::Code("111111".into()))
    );
    assert!(
        l.agent
            .pairing_event(2, PairingEvent::Code("222222".into()))
    );
    assert_eq!(
        l.events.try_recv().unwrap(),
        Event::PairingCode {
            code: "222222".into()
        }
    );
    // Mã không khớp: dọn như cancel_pair, không phát Unpaired cho chính GUI này.
    ok(&mut l.agent, Call::ConfirmCode { matches: false });
    assert_eq!(log.lock().unwrap().last().unwrap(), "cancel 2");
    assert!(l.events.try_recv().is_err());
    assert_eq!(
        fails(&mut l.agent, Call::ConfirmCode { matches: true }).code,
        ErrorCode::InvalidState
    );

    // Máy kia hủy: dọn và phát Unpaired.
    ok(&mut l.agent, pair.clone());
    ok(&mut l.agent, Call::ConfirmCode { matches: true });
    assert!(l.agent.pairing_event(
        3,
        PairingEvent::Paired {
            peer: "MAY-CU".into()
        }
    ));
    assert!(
        l.agent
            .pairing_event(3, PairingEvent::Lost(UnpairReason::PeerCancelled))
    );
    let evs: Vec<Event> = l.events.try_iter().collect();
    assert_eq!(
        evs,
        [
            Event::Paired {
                peer: "MAY-CU".into()
            },
            Event::Unpaired {
                reason: UnpairReason::PeerCancelled
            }
        ]
    );

    // `start` bị từ chối không khóa cancel_pair.
    ok(&mut l.agent, pair);
    assert_eq!(
        fails(&mut l.agent, Call::Start(None)).code,
        ErrorCode::InvalidState
    );
    ok(&mut l.agent, Call::CancelPair);
    // Đã nhận việc (import_from trả Ok): cancel_pair bị từ chối, chỉ còn Dừng chuyển.
    load(&mut l, "an");
    let e = fails(&mut l.agent, Call::CancelPair);
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("Dừng chuyển"), "{e:?}");
}

#[test]
fn no_network_pairing_fails_clearly() {
    let l = lab();
    let mut a = Agent::new(
        Config {
            data_dir: l.root.join("x"),
            elevated: true,
        },
        l.machine.clone(),
        Box::new(NoPairing),
        Arc::new(|_| {}),
    );
    ok(
        &mut a,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    let e = fails(
        &mut a,
        Call::Pair {
            role: Role::Source,
            peer: None,
        },
    );
    assert_eq!(e.code, ErrorCode::Failed);
    ok(&mut a, Call::CancelPair);
}

// ---- start, hoàn tác, báo cáo -----------------------------------------------------------------

#[test]
fn start_applies_in_background_then_rollback() {
    let mut l = lab();
    load(&mut l, "an");
    ok(&mut l.agent, Call::Start(None));
    let evs = until_finished(&mut l);
    assert!(
        evs.iter().any(|e| matches!(e, Event::Progress(p)
            if p.phase == Phase::Applying && p.done_items == 2 && p.total_items == 2)),
        "{evs:?}"
    );
    assert_eq!(
        fs::read(l.profile.join(r"Documents\a.txt")).unwrap(),
        CONTENT
    );
    let Reply::Report(r) = ok(
        &mut l.agent,
        Call::GetReport {
            package_id: PKG.into(),
        },
    ) else {
        unreachable!()
    };
    assert!(
        r.results.iter().all(|r| r.status == ItemStatus::Done),
        "{r:?}"
    );
    assert_eq!(
        fails(
            &mut l.agent,
            Call::GetReport {
                package_id: "khac".into()
            }
        )
        .code,
        ErrorCode::Failed
    );

    assert_eq!(
        fails(
            &mut l.agent,
            Call::Rollback {
                package_id: "khac".into()
            }
        )
        .code,
        ErrorCode::InvalidState
    );
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    let evs = until_finished(&mut l);
    assert!(
        !evs.iter().any(|e| matches!(e, Event::Warning { .. })),
        "{evs:?}"
    );
    assert!(!l.profile.join("Documents").exists());
}

/// ADR 0009 mục 1 bước 2 + mục 4: tạo hồ sơ trước, ghi `ProfileCreated` sau; hoàn tác xóa hồ sơ
/// sau cùng.
#[test]
fn start_creates_missing_profile_and_journals_it() {
    let mut l = lab_with(false);
    load(&mut l, "an");
    let Reply::Preflight(p) = ok(&mut l.agent, Call::Preflight) else {
        unreachable!()
    };
    assert!(
        p.checks
            .iter()
            .any(|c| c.code == CheckCode::ProfileCreate && c.severity == CheckSeverity::Info)
    );
    assert!(!l.profile.exists(), "preflight không tạo hồ sơ");
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    assert_eq!(
        fs::read(l.profile.join(r"Documents\a.txt")).unwrap(),
        CONTENT
    );
    // Agent còn giữ journal (quyền áp độc quyền, ADR 0018): đọc qua chính nó.
    let j = l.agent.journal.lock().unwrap();
    assert_eq!(
        j.as_ref().unwrap().entries()[0],
        JournalEntry {
            owner: "profile".into(),
            user: Some(Sid(NEW.into())),
            action: JournalAction::ProfileCreated {
                sid: Sid(NEW.into()),
                path: l.profile.to_string_lossy().into_owned(),
                dir_id: format!("{:016x}-{:032x}", 1, 2),
            },
        }
    );
    drop(j);
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    until_finished(&mut l);
    assert!(!l.profile.exists());
    assert_eq!(*l.machine.profiles.deleted.lock().unwrap(), [NEW]);
}

#[test]
fn start_refused_by_errors_changes_nothing() {
    let mut l = lab();
    load(&mut l, "khach");
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert_eq!(e.message, "Máy mới chưa có tài khoản khach");
    // Gốc dữ liệu (cả `journal` rỗng) đã tạo ở lần đầu agent làm việc của máy đích (CP-7); journal chưa mở.
    let journal = l.root.join(r"data\journal");
    assert!(
        fs::read_dir(&journal).is_ok_and(|mut d| d.next().is_none()),
        "chưa mở journal"
    );
    assert!(!l.agent.is_busy());
}

#[test]
fn start_stops_on_profile_read_error() {
    let l = lab_with(false);
    // Máy giả riêng có ProfileList đọc lỗi.
    let tmp = tempfile::tempdir().unwrap();
    let m = Arc::new(FakeMachine {
        target: Mutex::new(l.machine.target.lock().unwrap().clone()),
        profiles: FakeProfiles {
            root: tmp.path().into(),
            fail_read: true,
            ..Default::default()
        },
        settings: Arc::default(),
        signed_in: Mutex::default(),
        fs: TestFs::default(),
    });
    let mut a = Agent::new(
        Config {
            data_dir: l.root.join("data2"),
            elevated: true,
        },
        m,
        Box::new(NoPairing),
        Arc::new(|_| {}),
    );
    ok(
        &mut a,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    let dir = write_test_package(&l.root);
    ok(
        &mut a,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    ok(
        &mut a,
        Call::SetPlan {
            plan: test_plan("an"),
        },
    );
    let e = fails(&mut a, Call::Start(None));
    assert_eq!(e.code, ErrorCode::Failed, "{e:?}");
    assert!(
        FileJournal::resume(&l.root.join(r"data2\journal"))
            .unwrap()
            .entries()
            .is_empty()
    );
    assert!(!a.is_busy());
}

#[test]
fn pause_resume_cancel_control_running_job() {
    let mut l = lab();
    let (tx, rx) = mpsc::channel::<()>();
    let (seen_tx, seen) = mpsc::channel::<(bool, bool)>();
    l.agent.spawn(move |ctrl| {
        let _ = rx.recv();
        let _ = seen_tx.send((
            ctrl.paused.load(Ordering::Acquire),
            ctrl.cancel.load(Ordering::Acquire),
        ));
    });
    ok(&mut l.agent, Call::Pause);
    tx.send(()).unwrap();
    assert_eq!(seen.recv().unwrap(), (true, false));
    while l.agent.is_busy() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let (tx, rx) = mpsc::channel::<()>();
    let (seen_tx, seen) = mpsc::channel::<(bool, bool)>();
    l.agent.spawn(move |ctrl| {
        let _ = rx.recv();
        let _ = seen_tx.send((
            ctrl.paused.load(Ordering::Acquire),
            ctrl.cancel.load(Ordering::Acquire),
        ));
    });
    ok(&mut l.agent, Call::Pause);
    ok(&mut l.agent, Call::Resume);
    ok(&mut l.agent, Call::Cancel);
    tx.send(()).unwrap();
    assert_eq!(seen.recv().unwrap(), (false, true));
}

/// ADR 0016: gửi trước / tăng dần là tùy chọn `Start` của máy nguồn; máy đích nhận chúng thì từ chối rõ, không lặng lẽ
/// bỏ qua. Máy đích nhập gói tăng dần ổ rời bằng `ImportFrom { base_dir }` (P6-3 (a2) PR 3b): xem
/// `drive_tests`.
#[test]
fn target_start_options_are_refused() {
    let mut l = lab();
    for call in [
        Call::Start(Some(tos_ipc::StartOptions {
            base: Some("goi-nen".into()),
            presync: false,
            password: None,
        })),
        Call::Start(Some(tos_ipc::StartOptions {
            base: None,
            presync: true,
            password: None,
        })),
    ] {
        let e = fails(&mut l.agent, call);
        assert_eq!(e.code, ErrorCode::BadRequest, "{e:?}");
        assert!(e.message.contains("chưa hỗ trợ"), "{e:?}");
    }
}

#[test]
fn source_side_calls_fail_clearly() {
    let mut l = lab();
    assert_eq!(
        fails(&mut l.agent, Call::Scan { users: None }).code,
        ErrorCode::Failed
    );
    assert_eq!(
        fails(
            &mut l.agent,
            Call::ExportTo {
                dir: "x".into(),
                base_dir: None,
                presync: false,
                password: None,
            }
        )
        .code,
        ErrorCode::Failed
    );
    assert_eq!(
        fails(
            &mut l.agent,
            Call::ImportFrom {
                dir: r"C:\khong\CON".into(),
                base_dir: None,
                password: None,
            }
        )
        .code,
        ErrorCode::BadRequest
    );
}

// ---- Việc phiên user (ADR 0007 mục 4, ADR 0009 mục 4) -----------------------------------------

fn env_item() -> Item {
    Item {
        id: ItemId(50),
        group: "Biến môi trường (user)".into(),
        context: RunContext::User,
        owner: Some(Sid(NEW.into())),
        kind: ItemKind::Setting(SettingItem {
            kind: SettingKind::EnvVar,
            name: "GOPATH".into(),
            payload: serde_json::json!({}),
            streams: vec![],
        }),
    }
}

fn setting_entry(user: &str, kind: SettingKind) -> JournalEntry {
    JournalEntry {
        owner: "env_var".into(),
        user: Some(Sid(user.into())),
        action: JournalAction::Setting {
            kind,
            name: "GOPATH".into(),
            undo: serde_json::json!({}),
        },
    }
}

#[test]
fn journal_record_rules() {
    let mut l = lab();
    let record = |task_id, entry| Call::JournalRecord { task_id, entry };
    // ProfileCreated từ GUI: BadRequest, kể cả khi không có task.
    let profile = JournalEntry {
        owner: "profile".into(),
        user: Some(Sid(NEW.into())),
        action: JournalAction::ProfileCreated {
            sid: Sid(NEW.into()),
            path: r"C:\Users\x".into(),
            dir_id: "0-0".into(),
        },
    };
    assert_eq!(
        fails(&mut l.agent, record(1, profile.clone())).code,
        ErrorCode::BadRequest
    );
    // Không có task: InvalidState.
    let good = setting_entry(NEW, SettingKind::EnvVar);
    assert_eq!(
        fails(&mut l.agent, record(1, good.clone())).code,
        ErrorCode::InvalidState
    );
    // Task Collect (không phải Apply): InvalidState.
    let collect = l.agent.open_user_task(
        Sid(NEW.into()),
        UserOp::Collect {
            collector: "env_var".into(),
        },
    );
    assert!(
        matches!(l.events.try_recv().unwrap(), Event::UserTask { task_id, .. } if task_id == collect)
    );
    assert_eq!(
        fails(&mut l.agent, record(collect, good.clone())).code,
        ErrorCode::InvalidState
    );
    let apply = l.agent.open_user_task(
        Sid(NEW.into()),
        UserOp::Apply {
            item: Box::new(env_item()),
            data_file: None,
            stream_files: vec![],
            app: None,
        },
    );
    assert_ne!(apply, collect, "task_id không dùng lại");
    assert_eq!(
        fails(&mut l.agent, record(apply, profile)).code,
        ErrorCode::BadRequest
    );
    assert_eq!(
        fails(
            &mut l.agent,
            record(apply, setting_entry(OLD, SettingKind::EnvVar))
        )
        .code,
        ErrorCode::BadRequest,
        "sai user"
    );
    assert_eq!(
        fails(
            &mut l.agent,
            record(apply, setting_entry(NEW, SettingKind::Printer))
        )
        .code,
        ErrorCode::BadRequest,
        "sai loại"
    );
    // Chưa mở journal: InvalidState; mở rồi thì ghi được.
    assert_eq!(
        fails(&mut l.agent, record(apply, good.clone())).code,
        ErrorCode::InvalidState
    );
    let dir = l.root.join("j");
    *l.agent.journal.lock().unwrap() = Some(FileJournal::resume(&dir).unwrap());
    // Applier không có trong bảng phiên user: BadRequest, không ghi.
    let mut unknown = good.clone();
    unknown.owner = "la".into();
    assert_eq!(
        fails(&mut l.agent, record(apply, unknown)).code,
        ErrorCode::BadRequest
    );
    ok(&mut l.agent, record(apply, good.clone()));
    *l.agent.journal.lock().unwrap() = None;
    // ADR 0007 mục 3, 7: bước GUI ghi lưu với owner `session:<applier>`.
    let stored = JournalEntry {
        owner: "session:env_var".into(),
        ..good
    };
    assert_eq!(FileJournal::resume(&dir).unwrap().entries(), [stored]);
}

#[test]
fn reserve_backup_and_user_task_done_rules() {
    let mut l = lab();
    assert_eq!(
        fails(&mut l.agent, Call::ReserveBackup { task_id: 1 }).code,
        ErrorCode::InvalidState
    );
    let undo = l.agent.open_user_task(
        Sid(NEW.into()),
        UserOp::Undo {
            entry: setting_entry(NEW, SettingKind::EnvVar),
        },
    );
    assert_eq!(
        fails(&mut l.agent, Call::ReserveBackup { task_id: undo }).code,
        ErrorCode::InvalidState,
        "chỉ trong task Apply"
    );
    let apply = l.agent.open_user_task(
        Sid(NEW.into()),
        UserOp::Apply {
            item: Box::new(env_item()),
            data_file: None,
            stream_files: vec![],
            app: None,
        },
    );
    // Chưa có hàm DACL theo SID (W2-2): báo lỗi, không tạo file.
    assert_eq!(
        fails(&mut l.agent, Call::ReserveBackup { task_id: apply }).code,
        ErrorCode::Failed
    );
    l.agent
        .tasks
        .lock()
        .unwrap()
        .open
        .get_mut(&apply)
        .unwrap()
        .backups = MAX_BACKUPS_PER_TASK;
    assert_eq!(
        fails(&mut l.agent, Call::ReserveBackup { task_id: apply }).code,
        ErrorCode::InvalidState
    );

    let done = |task_id| Call::UserTaskDone {
        task_id,
        outcome: UserTaskOutcome::Undone,
    };
    assert_eq!(fails(&mut l.agent, done(999)).code, ErrorCode::InvalidState);
    ok(&mut l.agent, done(undo));
    assert_eq!(l.agent.task_results[&undo], UserTaskOutcome::Undone);
    assert_eq!(
        fails(&mut l.agent, done(undo)).code,
        ErrorCode::InvalidState,
        "task đã đóng"
    );
    assert_eq!(
        fails(&mut l.agent, Call::ReserveBackup { task_id: undo }).code,
        ErrorCode::InvalidState
    );
}

// ---- Cài đặt (R-P2-9, R-P2-11) ------------------------------------------------------------------

fn setting(id: u64, context: RunContext, kind: SettingKind, name: &str) -> Item {
    Item {
        id: ItemId(id),
        group: "Cài đặt".into(),
        context,
        owner: (context == RunContext::User).then(|| Sid(OLD.into())),
        kind: ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload: serde_json::json!({}),
            streams: vec![],
        }),
    }
}

/// Mục máy (`RunContext::Admin`) đi qua applier cài đặt theo `can_apply`, ghi journal; mục user
/// thành việc làm tay, không gọi applier; loại không có applier thì `Failed`, không sửa máy.
/// Hoàn tác dùng cùng bảng applier.
#[test]
fn settings_go_through_applier_table_and_roll_back() {
    let mut l = lab();
    let dir = write_test_package_with(
        &l.root,
        vec![
            {
                let mut s = setting(3, RunContext::Admin, SettingKind::Hosts, "hosts");
                if let ItemKind::Setting(st) = &mut s.kind {
                    st.streams.push(tos_model::SettingStream {
                        name: "file".into(),
                        size: CONTENT.len() as u64,
                        source: LogicalPath::new(PathRoot::Drive('C'), "hosts").unwrap(),
                    });
                }
                s
            },
            setting(4, RunContext::User, SettingKind::Hosts, "proxy-user"),
            setting(5, RunContext::Admin, SettingKind::PowerPlan, "Balanced"),
        ],
    );
    ok(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    let mut plan = test_plan("an");
    plan.selected.extend([ItemId(3), ItemId(4), ItemId(5)]);
    ok(&mut l.agent, Call::SetPlan { plan });
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    let Reply::Report(r) = ok(
        &mut l.agent,
        Call::GetReport {
            package_id: PKG.into(),
        },
    ) else {
        unreachable!()
    };
    let status = |id| {
        r.results
            .iter()
            .find(|x| x.id == ItemId(id))
            .unwrap()
            .status
    };
    assert_eq!(status(3), ItemStatus::Done, "{r:?}");
    assert_eq!(status(4), ItemStatus::Manual, "{r:?}");
    assert_eq!(status(5), ItemStatus::Failed, "{r:?}");
    let applied = format!("apply hosts ({} byte)", CONTENT.len());
    assert_eq!(
        *l.machine.settings.lock().unwrap(),
        std::slice::from_ref(&applied)
    );

    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    let evs = until_finished(&mut l);
    assert!(
        !evs.iter().any(|e| matches!(e, Event::Warning { .. })),
        "{evs:?}"
    );
    assert_eq!(
        *l.machine.settings.lock().unwrap(),
        [applied, "undo hosts".to_string()]
    );
}

/// Khóa registry của user (P4-3b): agent (admin) áp qua applier registry vào hive của SID đích theo ánh xạ, không qua
/// phiên GUI; mục lệch chủ thành việc làm tay; user đích đang đăng nhập → đúng một cảnh báo, vẫn áp; hoàn tác gọi applier
/// registry với SID đích.
#[test]
fn user_registry_keys_apply_as_admin_into_mapped_sid() {
    let mut l = lab();
    // Mục 4 lệch chủ: chủ là user đã ánh xạ nhưng khóa nằm trong hive của SID khác (gói tự dựng).
    let key = |id, hive: &str| Item {
        id: ItemId(id),
        group: "Ứng dụng".into(),
        context: RunContext::User,
        owner: Some(Sid(OLD.into())),
        kind: ItemKind::RegistryKey(tos_model::RegistryItem {
            hive: tos_model::RegHive::User(Sid(hive.into())),
            key: r"Software\Acme".into(),
            view: tos_model::RegView::Native,
            sddl: None,
            values: vec![],
        }),
    };
    let dir = write_test_package_with(&l.root, vec![key(3, OLD), key(4, NEW)]);
    ok(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    let mut plan = test_plan("an");
    plan.selected.extend([ItemId(3), ItemId(4)]);
    ok(&mut l.agent, Call::SetPlan { plan });
    l.machine.signed_in.lock().unwrap().push(Sid(NEW.into()));
    ok(&mut l.agent, Call::Start(None));
    let evs = until_finished(&mut l);
    let warnings: Vec<_> = evs
        .iter()
        .filter_map(|e| match e {
            Event::Warning { message } => Some(message.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(warnings, [tos_core::signed_in_warning("an")], "{evs:?}");
    assert!(
        !evs.iter().any(|e| matches!(e, Event::UserTask { .. })),
        "không qua phiên GUI: {evs:?}"
    );
    let Reply::Report(r) = ok(
        &mut l.agent,
        Call::GetReport {
            package_id: PKG.into(),
        },
    ) else {
        unreachable!()
    };
    let status = |id| r.results.iter().find(|x| x.id == ItemId(id)).unwrap();
    assert_eq!(status(3).status, ItemStatus::Done, "{r:?}");
    assert_eq!(status(4).status, ItemStatus::Manual, "{r:?}");
    assert_eq!(status(4).message.as_deref(), Some(MANUAL_REGISTRY_KEY));
    let applied = format!("apply registry {NEW}");
    assert_eq!(
        *l.machine.settings.lock().unwrap(),
        std::slice::from_ref(&applied)
    );

    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    let evs = until_finished(&mut l);
    assert!(
        !evs.iter().any(|e| matches!(e, Event::Warning { .. })),
        "{evs:?}"
    );
    assert_eq!(
        *l.machine.settings.lock().unwrap(),
        [applied, format!("undo registry {NEW}")]
    );
}

/// Applier thành phần app (registry) chạy bằng quyền admin: không có trong bảng phiên user, không trùng tên applier
/// cài đặt (hoàn tác tra theo tên).
#[test]
fn app_appliers_stay_out_of_session_table() {
    let settings: Vec<_> = tos_core::win::setting_appliers()
        .iter()
        .map(|a| a.name())
        .collect();
    for a in tos_core::win::app_appliers() {
        assert!(
            !SESSION_OWNERS.iter().any(|&(o, _)| o == a.name()),
            "{}",
            a.name()
        );
        assert!(!settings.contains(&a.name()), "{}", a.name());
    }
}

// ---- Máy đích theo vai (ADR 0011 mục 1–2) ----------------------------------------------------

fn import(l: &mut Lab, dir: &Path) -> Response {
    send(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    )
}

fn manifest_of(l: &mut Lab, id: &str) -> Result<Manifest, IpcError> {
    match send(
        &mut l.agent,
        Call::GetManifest {
            package_id: id.into(),
        },
    ) {
        Response::Ok {
            result: Reply::Manifest(m),
            ..
        } => Ok(*m),
        Response::Ok { result, .. } => panic!("{result:?}"),
        Response::Err { error, .. } => Err(error),
    }
}

/// `import_from` trả `Ok` rồi mới `PackageReady` (sự kiện hoãn tới sau lời trả lời), một lần mỗi gói;
/// `get_manifest` theo đúng mã; `import_from` lần hai thay gói; gói hỏng giữ gói cũ.
#[test]
fn import_from_emits_package_ready_and_replaces_package() {
    let mut l = lab();
    assert_eq!(
        manifest_of(&mut l, PKG).unwrap_err().code,
        ErrorCode::InvalidState
    );
    let a = write_test_package(&l.root);
    let r = l
        .agent
        .handle(Request {
            id: 7,
            call: Call::ImportFrom {
                dir: a.to_string_lossy().into_owned(),
                base_dir: None,
                password: None,
            },
        })
        .unwrap();
    assert!(matches!(r, Response::Ok { id: 7, .. }), "{r:?}");
    assert!(l.events.try_recv().is_err(), "chưa phát trước lời trả lời");
    l.agent.after_reply();
    match l.events.try_recv().unwrap() {
        Event::PackageReady {
            package_id,
            source,
            total_items,
            total_bytes,
            base,
            presync,
            encrypted,
        } => {
            assert_eq!((base, presync, encrypted), (None, false, false));
            assert_eq!(package_id, PKG);
            assert_eq!(source, machine_info(19045));
            assert_eq!(total_items, 2);
            assert_eq!(total_bytes, CONTENT.len() as u64);
        }
        e => panic!("{e:?}"),
    }
    assert!(l.events.try_recv().is_err(), "đúng một PackageReady");
    assert_eq!(manifest_of(&mut l, PKG).unwrap().package_id, PKG);
    let e = manifest_of(&mut l, "goi-khac").unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");

    // Gói thứ hai thay gói đang mở (chưa `start`).
    let b = write_package_as(&l.root, "goi-hai", vec![]);
    import(&mut l, &b);
    assert!(
        matches!(l.events.try_recv().unwrap(), Event::PackageReady { package_id, .. } if package_id == "goi-hai")
    );
    assert_eq!(
        manifest_of(&mut l, PKG).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(
        manifest_of(&mut l, "goi-hai").unwrap().package_id,
        "goi-hai"
    );

    // Gói thiếu khối: lỗi, không phát gì, gói đang mở giữ nguyên.
    let c = write_package_as(&l.root, "goi-hong", vec![]);
    for e in fs::read_dir(c.join("chunks")).unwrap() {
        fs::remove_file(e.unwrap().path()).unwrap();
    }
    let r = import(&mut l, &c);
    assert!(
        matches!(&r, Response::Err { error, .. } if error.message.contains("chưa đủ hoặc hỏng")),
        "{r:?}"
    );
    assert!(l.events.try_recv().is_err());
    assert_eq!(
        manifest_of(&mut l, "goi-hai").unwrap().package_id,
        "goi-hai"
    );
}

/// `set_plan` của máy đích: cần gói đã mở, gọi lại được nhiều lần trước `start`; sau `start` (đang
/// hoặc đã áp) → `InvalidState`, `start` lần hai cũng vậy; `import_from` gói mới mở lại được.
#[test]
fn target_set_plan_follows_package_stage() {
    let mut l = lab();
    let e = fails(
        &mut l.agent,
        Call::SetPlan {
            plan: test_plan(r"MAYMOI\an"),
        },
    );
    assert_eq!(e.code, ErrorCode::InvalidState);
    load(&mut l, r"MAYMOI\an");
    for account in [r"MAYMOI\khac", r"MAYMOI\an"] {
        ok(
            &mut l.agent,
            Call::SetPlan {
                plan: test_plan(account),
            },
        );
    }
    ok(&mut l.agent, Call::Start(None));
    until_finished(&mut l);
    let e = fails(
        &mut l.agent,
        Call::SetPlan {
            plan: test_plan(r"MAYMOI\an"),
        },
    );
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    assert_eq!(
        fails(&mut l.agent, Call::Start(None)).code,
        ErrorCode::InvalidState
    );
    // Gói mới (sau khi áp xong) mở lại được và nhận lựa chọn mới.
    let b = write_package_as(&l.root, "goi-hai", vec![]);
    assert!(matches!(import(&mut l, &b), Response::Ok { .. }));
    let mut plan = test_plan(r"MAYMOI\an");
    plan.package_id = "goi-hai".into();
    ok(&mut l.agent, Call::SetPlan { plan });
}

// ---- Mục user qua việc phiên user (ADR 0007 mục 4, ADR 0010 mục 6) ---------------------------

/// Staging giả: chép luồng ra `<dir>\<task>\<i>` (đúng cỡ), ghi nhật ký giải/dọn; bỏ là dọn.
#[derive(Clone, Default)]
struct FakeStage {
    dir: PathBuf,
    log: Arc<Mutex<Vec<String>>>,
    fail: bool,
    /// Số lần [`LazyStaging`] mở staging này.
    opens: Arc<AtomicUsize>,
}

impl FakeStage {
    /// Staging mở lười trả chính staging này, đếm số lần mở. `clean`: như máy thật, mở là dọn mọi
    /// run cũ trong thư mục `staging\` đó (`cleanup_stale`).
    fn lazy(&self, clean: Option<&Path>) -> Option<Arc<LazyStaging>> {
        let (me, clean) = (self.clone(), clean.map(Path::to_path_buf));
        Some(Arc::new(LazyStaging::new(move |_journal| {
            me.opens.fetch_add(1, Ordering::SeqCst);
            if let Some(root) = &clean {
                for e in fs::read_dir(root)? {
                    fs::remove_dir_all(e?.path())?;
                }
            }
            Ok(Arc::new(me.clone()) as Arc<dyn StageArea>)
        })))
    }

    fn opened(&self) -> usize {
        self.opens.load(Ordering::SeqCst)
    }
}

impl StageArea for FakeStage {
    fn stage(
        &self,
        task_id: u64,
        user: &Sid,
        item: &Item,
        data: &mut dyn ItemData,
    ) -> Result<Box<dyn StagedFiles>, ModelError> {
        if self.fail {
            return Err(ModelError::Other("đĩa đầy".into()));
        }
        let ItemKind::Setting(s) = &item.kind else {
            unreachable!()
        };
        let dir = self.dir.join(task_id.to_string());
        fs::create_dir_all(&dir)?;
        let mut files = Vec::new();
        for (i, st) in s.streams.iter().enumerate() {
            let path = dir.join(i.to_string());
            let mut f = fs::File::create(&path)?;
            tos_core::copy_exact(&mut *data.stream(Some(&st.name))?, &mut f, st.size)?;
            files.push(StreamFile {
                stream: st.name.clone(),
                path: path.to_string_lossy().into_owned(),
            });
        }
        self.log
            .lock()
            .unwrap()
            .push(format!("giải {task_id} {}", user.0));
        Ok(Box::new(FakeStaged {
            dir,
            files,
            log: self.log.clone(),
        }))
    }
}

struct FakeStaged {
    dir: PathBuf,
    files: Vec<StreamFile>,
    log: Arc<Mutex<Vec<String>>>,
}

impl StagedFiles for FakeStaged {
    fn files(&self) -> Vec<StreamFile> {
        self.files.clone()
    }
}

impl Drop for FakeStaged {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        self.log.lock().unwrap().push("dọn".into());
    }
}

/// Mục cài đặt của user có một luồng `wallpaper` (dữ liệu trong gói = `CONTENT`).
fn wallpaper(id: u64) -> Item {
    let mut s = setting(
        id,
        RunContext::User,
        SettingKind::Personalization,
        "Hình nền",
    );
    if let ItemKind::Setting(st) = &mut s.kind {
        st.streams.push(tos_model::SettingStream {
            name: "wallpaper".into(),
            size: CONTENT.len() as u64,
            source: LogicalPath::new(PathRoot::Drive('D'), r"Pictures\a.jpg").unwrap(),
        });
    }
    s
}

/// Mở gói có mục user 3 (có luồng) và 4 (không luồng), chọn cả hai, `start`.
fn start_with_user_items(l: &mut Lab) {
    let dir = write_test_package_with(
        &l.root,
        vec![
            wallpaper(3),
            setting(4, RunContext::User, SettingKind::Personalization, "Màu"),
        ],
    );
    ok(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    let mut plan = test_plan("an");
    plan.selected.extend([ItemId(3), ItemId(4)]);
    ok(&mut l.agent, Call::SetPlan { plan });
    ok(&mut l.agent, Call::Start(None));
}

/// Đợi `Event::UserTask` kế tiếp.
fn next_user_task(l: &mut Lab) -> (u64, Sid, UserOp) {
    loop {
        match l.events.recv_timeout(Duration::from_secs(30)).unwrap() {
            Event::UserTask { task_id, user, op } => return (task_id, user, op),
            Event::Finished { .. } => panic!("xong mà chưa có việc phiên user"),
            _ => {}
        }
    }
}

fn report_status(l: &mut Lab, id: u64) -> (ItemStatus, Option<String>) {
    let Reply::Report(r) = ok(
        &mut l.agent,
        Call::GetReport {
            package_id: PKG.into(),
        },
    ) else {
        unreachable!()
    };
    let x = r.results.iter().find(|x| x.id == ItemId(id)).unwrap();
    (x.status, x.message.clone())
}

/// Mục user của tài khoản đích = user GUI: luồng giải ra staging, `UserTask { Apply }` mang
/// `stream_files`; GUI ghi journal trong lúc job chờ (không khóa chết), trả kết quả; staging dọn
/// khi task xong; task đã đóng không nhận kết quả lần hai.
#[test]
fn user_items_go_through_user_tasks_with_staging() {
    let mut l = lab();
    let stage = FakeStage {
        dir: l.root.join("staging"),
        ..Default::default()
    };
    l.agent.set_session(Some(Sid(NEW.into())), stage.lazy(None));
    start_with_user_items(&mut l);

    let (task, user, op) = next_user_task(&mut l);
    assert_eq!(user, Sid(NEW.into()));
    let UserOp::Apply {
        item,
        data_file,
        stream_files,
        ..
    } = op
    else {
        panic!("{op:?}")
    };
    assert_eq!((item.id, data_file), (ItemId(3), None));
    assert_eq!(stream_files.len(), 1);
    assert_eq!(stream_files[0].stream, "wallpaper");
    assert_eq!(fs::read(&stream_files[0].path).unwrap(), CONTENT);
    ok(
        &mut l.agent,
        Call::JournalRecord {
            task_id: task,
            entry: setting_entry(NEW, SettingKind::Personalization),
        },
    );
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Applied(ItemResult {
                id: ItemId(3),
                status: ItemStatus::Done,
                message: None,
            }),
        },
    );
    let (task2, _, op) = next_user_task(&mut l);
    assert!(
        matches!(&op, UserOp::Apply { item, stream_files, .. } if item.id == ItemId(4) && stream_files.is_empty()),
        "{op:?}"
    );
    assert!(
        !Path::new(&stream_files[0].path).exists(),
        "staging của task trước đã dọn"
    );
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task2,
            outcome: UserTaskOutcome::Failed {
                message: "không đặt được màu".into(),
            },
        },
    );
    until_finished(&mut l);
    assert_eq!(report_status(&mut l, 3).0, ItemStatus::Done);
    assert_eq!(
        report_status(&mut l, 4),
        (ItemStatus::Failed, Some("không đặt được màu".into()))
    );
    assert_eq!(
        *stage.log.lock().unwrap(),
        [format!("giải {task} {NEW}"), "dọn".to_string()]
    );
    assert_eq!(stage.opened(), 1, "mở ở mục có luồng đầu tiên");
    let e = fails(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Undone,
        },
    );
    assert_eq!(e.code, ErrorCode::InvalidState);
    // Journal có bước GUI ghi (hoàn tác được sau này).
    let entries = l
        .agent
        .journal
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .entries()
        .len();
    assert!(entries >= 1, "{entries}");
}

/// Dừng việc khi GUI chưa trả kết quả: task đóng, staging dọn, mục `Failed`; kết quả muộn bị từ
/// chối. User đích khác user GUI → việc làm tay, không giải luồng. Giải luồng lỗi → `Failed`,
/// không gửi task.
#[test]
fn user_items_cancel_other_user_and_staging_errors() {
    let mut l = lab();
    let stage = FakeStage {
        dir: l.root.join("staging"),
        ..Default::default()
    };
    l.agent.set_session(Some(Sid(NEW.into())), stage.lazy(None));
    start_with_user_items(&mut l);
    let (task, _, op) = next_user_task(&mut l);
    let UserOp::Apply { stream_files, .. } = op else {
        unreachable!()
    };
    ok(&mut l.agent, Call::Cancel);
    until_finished(&mut l);
    assert!(!Path::new(&stream_files[0].path).exists(), "dọn khi dừng");
    assert_eq!(stage.log.lock().unwrap().last().unwrap(), "dọn");
    let (status, msg) = report_status(&mut l, 3);
    assert_eq!(status, ItemStatus::Failed);
    assert!(msg.unwrap().contains("đã dừng"));
    let e = fails(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Undone,
        },
    );
    assert_eq!(e.code, ErrorCode::InvalidState);

    for (gui, fail, want) in [
        ("S-1-5-21-9-8-7-1500", false, ItemStatus::Manual),
        (NEW, true, ItemStatus::Failed),
    ] {
        let mut l = lab();
        let stage = FakeStage {
            dir: l.root.join("staging"),
            fail,
            ..Default::default()
        };
        l.agent.set_session(Some(Sid(gui.into())), stage.lazy(None));
        let dir = write_test_package_with(&l.root, vec![wallpaper(3)]);
        ok(
            &mut l.agent,
            Call::ImportFrom {
                dir: dir.to_string_lossy().into_owned(),
                base_dir: None,
                password: None,
            },
        );
        let mut plan = test_plan("an");
        plan.selected.push(ItemId(3));
        ok(&mut l.agent, Call::SetPlan { plan });
        ok(&mut l.agent, Call::Start(None));
        let evs = until_finished(&mut l);
        assert!(
            !evs.iter().any(|e| matches!(e, Event::UserTask { .. })),
            "{evs:?}"
        );
        assert_eq!(report_status(&mut l, 3).0, want, "gui {gui}");
        assert!(stage.log.lock().unwrap().is_empty());
        // Mục của user khác thành việc làm tay trước khi cần staging: không mở.
        assert_eq!(stage.opened(), usize::from(fail), "gui {gui}");
    }
}

// ---- Máy nguồn (ADR 0011 phần C) -------------------------------------------------------------

/// Collector giả: trả sẵn mục.
struct FakeCollector {
    name: &'static str,
    context: RunContext,
    items: Vec<tos_model::Collected>,
}

impl tos_model::Collector for FakeCollector {
    fn name(&self) -> &'static str {
        self.name
    }
    fn context(&self) -> RunContext {
        self.context
    }
    fn collect(&self, _: &[UserProfile]) -> Result<Vec<tos_model::Collected>, ModelError> {
        Ok(self.items.clone())
    }
}

/// Máy nguồn giả: một user (`OLD`) có hồ sơ là thư mục tạm, không VSS, không kiểm ổ ghi gói.
/// `live`: số bản quét còn giữ (thay cho bản chụp VSS).
struct FakeSource {
    user: UserProfile,
    live: Arc<AtomicUsize>,
}

/// Một bản quét còn sống.
struct Held(Arc<AtomicUsize>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl source::SourceEnv for FakeSource {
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
        let setting = |name: &str, owner: Option<&str>| tos_model::Collected {
            owner: owner.map(|o| Sid(o.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::EnvVar,
                name: name.into(),
                payload: serde_json::json!({}),
                streams: vec![],
            }),
        };
        vec![
            Box::new(FakeCollector {
                name: "env_var",
                context: RunContext::Admin,
                items: vec![setting("PATH", None)],
            }),
            // Loại theo phiên: agent không tự chạy (nhờ GUI).
            Box::new(FakeCollector {
                name: "credential",
                context: RunContext::User,
                items: vec![setting("không được chạy trong agent", Some(OLD))],
            }),
        ]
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
    fn guard_export(&self) -> bool {
        false
    }
    fn hold(&self) -> Option<Box<dyn Send + Sync>> {
        self.live.fetch_add(1, Ordering::SeqCst);
        Some(Box::new(Held(self.live.clone())))
    }
    /// Một thư mục OneDrive còn 2 file chưa tải lên, một thư mục không kiểm được.
    fn pending_uploads(
        &self,
        _: &UserProfile,
    ) -> Vec<Result<tos_win::onedrive::PendingUploads, String>> {
        vec![
            Ok(tos_win::onedrive::PendingUploads {
                files: 2,
                bytes: 2048,
                ..Default::default()
            }),
            Err("lỗi giả".into()),
        ]
    }
}

/// Agent nguồn: hồ sơ `OLD` có `Documents\a.txt`, `Documents\b.txt`; user GUI = `OLD`; lời trả
/// lời trễ vào kênh.
fn source_lab(l: &mut Lab) -> mpsc::Receiver<Response> {
    source_lab_counted(l, Arc::default())
}

fn source_lab_counted(l: &mut Lab, live: Arc<AtomicUsize>) -> mpsc::Receiver<Response> {
    let home = l.root.join("nguon");
    fs::create_dir_all(home.join("Documents")).unwrap();
    fs::write(home.join("Documents").join("a.txt"), CONTENT).unwrap();
    fs::write(home.join("Documents").join("b.txt"), b"khac").unwrap();
    let user = UserProfile {
        sid: Sid(OLD.into()),
        account: r"MAY-CU\an".into(),
        profile_dir: home.to_string_lossy().into_owned(),
        is_domain: false,
    };
    let (tx, rx) = mpsc::channel();
    l.agent.set_responder(Arc::new(move |r| {
        let _ = tx.send(r);
    }));
    l.agent.set_session(Some(Sid(OLD.into())), None);
    l.agent.set_source(Arc::new(FakeSource { user, live }));
    rx
}

fn scan_request(l: &mut Lab) {
    let r = l.agent.handle(Request {
        id: 41,
        call: Call::Scan { users: None },
    });
    assert!(r.is_none(), "scan trả lời trễ: {r:?}");
}

/// Quét trả lời trễ (manifest) sau khi GUI trả kết quả thu trong phiên; chỉ nhận cài đặt của chính
/// user GUI. `set_plan` máy nguồn: `user_map` → `BadRequest`, mục lạ → `BadRequest`, gọi lại được.
/// `start` chưa ghép đôi → `InvalidState`. `export_to` ghi gói thu hẹp, kiểm được, rồi
/// `PackageSent`; sau đó `set_plan`/`export_to` → `InvalidState` tới khi quét lại (mã gói mới).
#[test]
fn source_scan_choose_and_export() {
    let mut l = lab();
    let replies = source_lab(&mut l);
    scan_request(&mut l);
    // Việc thu trong phiên user GUI.
    let (task, user, op) = next_user_task(&mut l);
    assert_eq!(user, Sid(OLD.into()));
    assert_eq!(
        op,
        UserOp::Collect {
            collector: "credential".into()
        }
    );
    // Đang quét: chỉ lệnh được phép khi bận.
    assert_eq!(
        fails(
            &mut l.agent,
            Call::ExportTo {
                dir: "x".into(),
                base_dir: None,
                presync: false,
                password: None,
            }
        )
        .code,
        ErrorCode::InvalidState
    );
    let mine = tos_model::Collected {
        owner: Some(Sid(OLD.into())),
        kind: ItemKind::Setting(SettingItem {
            kind: SettingKind::Credential,
            name: "mang-noi-bo".into(),
            payload: serde_json::json!({}),
            streams: vec![],
        }),
    };
    let theirs = tos_model::Collected {
        owner: Some(Sid(NEW.into())),
        ..mine.clone()
    };
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Collected(vec![mine, theirs]),
        },
    );
    let Response::Ok {
        id: 41,
        result: Reply::Manifest(m),
    } = replies.recv_timeout(Duration::from_secs(30)).unwrap()
    else {
        panic!("phải là manifest")
    };
    let names: Vec<String> = m
        .items
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::Setting(s) => Some(s.name.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        names,
        ["PATH", "mang-noi-bo"],
        "chỉ cài đặt của chính user GUI"
    );
    let file = |name: &str| {
        m.items
            .iter()
            .find(|i| matches!(&i.kind, ItemKind::File(f) if f.path.rel.ends_with(name)))
            .unwrap()
            .id
    };
    let a = file("a.txt");

    let plan = |selected: Vec<ItemId>| Plan {
        package_id: m.package_id.clone(),
        selected,
        user_map: vec![],
        apps: vec![],
        on_conflict: ConflictPolicy::default(),
    };
    let mut mapped = plan(vec![a]);
    mapped.user_map.push(UserMapping {
        source: Sid(OLD.into()),
        target_account: "an".into(),
    });
    assert_eq!(
        fails(&mut l.agent, Call::SetPlan { plan: mapped }).code,
        ErrorCode::BadRequest
    );
    assert_eq!(
        fails(
            &mut l.agent,
            Call::SetPlan {
                plan: plan(vec![ItemId(9999)])
            }
        )
        .code,
        ErrorCode::BadRequest
    );
    ok(&mut l.agent, Call::SetPlan { plan: plan(vec![]) });
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: plan(vec![a]),
        },
    );
    assert_eq!(
        fails(&mut l.agent, Call::Start(None)).code,
        ErrorCode::InvalidState,
        "chưa ghép đôi"
    );

    let out = l.root.join("usb-nguon");
    ok(
        &mut l.agent,
        Call::ExportTo {
            dir: out.to_string_lossy().into_owned(),
            base_dir: None,
            presync: false,
            password: None,
        },
    );
    let evs = until(&mut l, |e| matches!(e, Event::PackageSent { .. }));
    assert!(
        evs.iter()
            .any(|e| matches!(e, Event::PackageSent { package_id } if package_id == &m.package_id)),
        "{evs:?}"
    );
    FileSink::create(&out, &m.package_id)
        .unwrap()
        .verify()
        .unwrap();
    let (got, _) = PackageReader::open(FileSource::open(&out, &m.package_id).unwrap()).unwrap();
    let ids: Vec<ItemId> = got.items.iter().map(|i| i.id).collect();
    assert_eq!(ids, [a], "gói chỉ có mục đã chọn");
    assert_eq!(
        fails(
            &mut l.agent,
            Call::SetPlan {
                plan: plan(vec![a])
            }
        )
        .code,
        ErrorCode::InvalidState,
        "đã xuất: quét lại để chọn lại"
    );

    // Quét lại: mã gói mới; không có việc thu trong phiên nào được trả → dừng quét.
    scan_request(&mut l);
    let _ = next_user_task(&mut l);
    ok(&mut l.agent, Call::Cancel);
    let Response::Err { id: 41, error } = replies.recv_timeout(Duration::from_secs(30)).unwrap()
    else {
        panic!("phải là lỗi")
    };
    assert_eq!(error.code, ErrorCode::Cancelled);
}

/// Đợi tới sự kiện thỏa `stop`; trả mọi sự kiện đã thấy.
fn until(l: &mut Lab, stop: impl Fn(&Event) -> bool) -> Vec<Event> {
    until_within(l, Duration::from_secs(30), stop)
}

/// Như [`until`], chờ mỗi sự kiện tối đa `wait` (Argon2 64 MiB ở bản dev chạy trước sự kiện đầu tiên).
fn until_within(l: &mut Lab, wait: Duration, stop: impl Fn(&Event) -> bool) -> Vec<Event> {
    let mut seen = Vec::new();
    loop {
        let e = l.events.recv_timeout(wait).unwrap();
        let end = stop(&e);
        seen.push(e);
        if end {
            return seen;
        }
    }
}

/// Quét xong (GUI báo không thu được loại theo phiên): manifest.
fn scan_done(l: &mut Lab, replies: &mpsc::Receiver<Response>) -> Manifest {
    scan_request(l);
    let (task, _, _) = next_user_task(l);
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Failed {
                message: "chưa hỗ trợ".into(),
            },
        },
    );
    match replies.recv_timeout(Duration::from_secs(30)).unwrap() {
        Response::Ok {
            result: Reply::Manifest(m),
            ..
        } => *m,
        r => panic!("{r:?}"),
    }
}

/// Đợi việc chạy nền (quét, xuất) xong.
fn idle(l: &mut Lab) {
    for _ in 0..600 {
        if !l.agent.is_busy() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("việc chạy quá lâu");
}

/// Ghép đôi vai nguồn (giả), chọn hết, `start`: việc gửi nằm ở phía mạng.
fn start_send(l: &mut Lab, m: &Manifest) {
    ok(
        &mut l.agent,
        Call::Pair {
            role: Role::Source,
            peer: Some("may-moi".into()),
        },
    );
    let g = l.agent.generation;
    assert!(l.agent.pairing_event(
        g,
        PairingEvent::Paired {
            peer: "may-moi".into()
        }
    ));
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: m.package_id.clone(),
                selected: m.items.iter().map(|i| i.id).collect(),
                user_map: vec![],
                apps: vec![],
                on_conflict: ConflictPolicy::default(),
            },
        },
    );
    ok(&mut l.agent, Call::Start(None));
    assert!(l.agent.source_sending());
}

/// ADR 0011, lệch đã chấp nhận: bản chụp (đi cùng bản quét) giữ từ `scan` tới khi gửi/xuất xong
/// và được bỏ trên mọi đường: quét lại, quét lỗi, dừng quét, máy đích hủy, gửi lỗi, dừng gửi,
/// xuất xong, GUI đóng (`shutdown`).
#[test]
fn source_scan_released_on_every_path() {
    let mut l = lab();
    let live = Arc::new(AtomicUsize::new(0));
    let replies = source_lab_counted(&mut l, live.clone());
    let held = || live.load(Ordering::SeqCst);

    // Quét lại: bản cũ bỏ, chỉ còn bản mới.
    let first = scan_done(&mut l, &replies);
    assert_eq!(held(), 1);
    let m = scan_done(&mut l, &replies);
    assert_ne!(m.package_id, first.package_id, "mỗi lần quét một mã gói");
    idle(&mut l);
    assert_eq!(held(), 1);

    // Quét lỗi (user lạ): không giữ gì, bản trước cũng đã bỏ.
    let r = l.agent.handle(Request {
        id: 42,
        call: Call::Scan {
            users: Some(vec![Sid(NEW.into())]),
        },
    });
    assert!(r.is_none());
    assert!(matches!(
        replies.recv_timeout(Duration::from_secs(30)).unwrap(),
        Response::Err { error, .. } if error.code == ErrorCode::BadRequest
    ));
    idle(&mut l);
    assert_eq!(held(), 0);

    // Dừng giữa lúc quét (chờ GUI thu trong phiên): không giữ gì.
    scan_request(&mut l);
    let _ = next_user_task(&mut l);
    ok(&mut l.agent, Call::Cancel);
    assert!(matches!(
        replies.recv_timeout(Duration::from_secs(30)).unwrap(),
        Response::Err { error, .. } if error.code == ErrorCode::Cancelled
    ));
    idle(&mut l);
    assert_eq!(held(), 0);

    // GUI đóng khi đã quét, chưa gửi.
    scan_done(&mut l, &replies);
    idle(&mut l);
    assert_eq!(held(), 1);
    l.agent.shutdown();
    assert_eq!(held(), 0);

    // Máy đích hủy giữa lúc gửi: bỏ việc gửi; không còn kẹt "đang gửi".
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    start_send(&mut l, &m);
    assert_eq!(held(), 1, "bản quét đi theo việc gửi");
    let g = l.agent.generation;
    assert!(
        l.agent
            .pairing_event(g, PairingEvent::Lost(UnpairReason::PeerCancelled))
    );
    assert_eq!(held(), 0);
    assert!(!l.agent.source_sending());

    // Gửi lỗi hẳn.
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    start_send(&mut l, &m);
    let g = l.agent.generation;
    assert!(
        l.agent
            .pairing_event(g, PairingEvent::SendFailed("mất kết nối quá lâu".into()))
    );
    assert_eq!(held(), 0);

    // Người dùng dừng gửi.
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    start_send(&mut l, &m);
    ok(&mut l.agent, Call::Cancel);
    assert_eq!(held(), 0);
    assert!(!l.agent.source_sending());

    // GUI đóng giữa lúc gửi.
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    start_send(&mut l, &m);
    l.agent.shutdown();
    assert_eq!(held(), 0);

    // Xuất ra ổ rời xong.
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: m.package_id.clone(),
                selected: vec![],
                user_map: vec![],
                apps: vec![],
                on_conflict: ConflictPolicy::default(),
            },
        },
    );
    ok(
        &mut l.agent,
        Call::ExportTo {
            dir: l.root.join("usb-xuat").to_string_lossy().into_owned(),
            base_dir: None,
            presync: false,
            password: None,
        },
    );
    until(&mut l, |e| matches!(e, Event::PackageSent { .. }));
    idle(&mut l);
    assert_eq!(held(), 0);
}

/// Nơi ghi giả của phía mạng: đếm khối đã ghi.
struct CountSink(Arc<AtomicUsize>);

impl tos_package::PackageSink for CountSink {
    fn put(&mut self, _: &str, _: &[u8]) -> std::io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn has(&mut self, _: &str, _: &str) -> std::io::Result<bool> {
        Ok(false)
    }
    fn finish(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Chạy việc gửi đã giao cho phía mạng (giả) trên luồng riêng, như luồng mạng thật.
fn run_send(l: &Lab, puts: Arc<AtomicUsize>) -> mpsc::Receiver<Result<(), SendError>> {
    let mut order = l
        .pairing
        .1
        .lock()
        .unwrap()
        .take()
        .expect("đã giao việc gửi");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let r = order
            .job
            .prepare(order.password.take())
            .and_then(|_| order.job.pack(&mut CountSink(puts)));
        drop(order);
        let _ = tx.send(r);
    });
    rx
}

/// C-5: gửi qua mạng tạm dừng giữa hai khối, tiếp tục được; dừng hoặc GUI đóng khi đang tạm dừng
/// thì luồng gửi thoát ngay (không treo `Pairing::cancel`) và bản quét được bỏ.
#[test]
fn source_network_send_pauses_resumes_and_cancels() {
    let mut l = lab();
    let live = Arc::new(AtomicUsize::new(0));
    let replies = source_lab_counted(&mut l, live.clone());
    assert_eq!(
        fails(&mut l.agent, Call::Pause).code,
        ErrorCode::InvalidState,
        "không có gì đang chạy"
    );

    // Tạm dừng trước khi luồng gửi ghi khối nào; tiếp tục thì gửi hết.
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    start_send(&mut l, &m);
    ok(&mut l.agent, Call::Pause);
    let puts = Arc::new(AtomicUsize::new(0));
    let done = run_send(&l, puts.clone());
    assert!(
        done.recv_timeout(Duration::from_millis(500)).is_err(),
        "đang tạm dừng"
    );
    assert_eq!(puts.load(Ordering::SeqCst), 0);
    ok(&mut l.agent, Call::Resume);
    assert!(done.recv_timeout(Duration::from_secs(30)).unwrap().is_ok());
    assert!(puts.load(Ordering::SeqCst) > 0);
    let g = l.agent.generation;
    assert!(l.agent.pairing_event(
        g,
        PairingEvent::Sent {
            package_id: m.package_id.clone()
        }
    ));
    assert_eq!(live.load(Ordering::SeqCst), 0);

    // Dừng khi đang tạm dừng.
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    start_send(&mut l, &m);
    ok(&mut l.agent, Call::Pause);
    let done = run_send(&l, Arc::default());
    ok(&mut l.agent, Call::Cancel);
    assert!(matches!(
        done.recv_timeout(Duration::from_secs(5)).unwrap(),
        Err(SendError::Sink(_))
    ));
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert!(!l.agent.source_sending());

    // GUI đóng khi đang tạm dừng.
    let m = scan_done(&mut l, &replies);
    idle(&mut l);
    start_send(&mut l, &m);
    ok(&mut l.agent, Call::Pause);
    let done = run_send(&l, Arc::default());
    l.agent.shutdown();
    assert!(done.recv_timeout(Duration::from_secs(5)).unwrap().is_err());
    assert_eq!(live.load(Ordering::SeqCst), 0);
}

/// P4-12: quét cảnh báo file OneDrive chưa tải lên (số file, dung lượng; không tên file), và
/// cảnh báo chung khi không kiểm được.
#[test]
fn source_scan_warns_onedrive_pending_uploads() {
    let mut l = lab();
    let replies = source_lab(&mut l);
    scan_request(&mut l);
    let mut warnings = Vec::new();
    let task = loop {
        match l.events.recv_timeout(Duration::from_secs(30)).unwrap() {
            Event::Warning { message } => warnings.push(message),
            Event::UserTask { task_id, .. } => break task_id,
            _ => {}
        }
    };
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Failed {
                message: "chưa hỗ trợ".into(),
            },
        },
    );
    assert!(matches!(
        replies.recv_timeout(Duration::from_secs(30)).unwrap(),
        Response::Ok { .. }
    ));
    assert!(
        warnings
            .iter()
            .any(|w| w.contains(r"OneDrive của MAY-CU\an còn 2 file (2")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.starts_with(r"Không kiểm được file OneDrive chưa tải lên của MAY-CU\an")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().all(|w| !w.contains("lỗi giả")),
        "không trích lỗi"
    );
}

/// Áp xong một lần có một bước phiên user do GUI (user `NEW`) ghi.
fn applied_user_step(l: &mut Lab) {
    l.agent.set_session(Some(Sid(NEW.into())), None);
    start_with_user_items(l);
    let (task, _, _) = next_user_task(l);
    ok(
        &mut l.agent,
        Call::JournalRecord {
            task_id: task,
            entry: setting_entry(NEW, SettingKind::Personalization),
        },
    );
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Applied(ItemResult {
                id: ItemId(3),
                status: ItemStatus::Done,
                message: None,
            }),
        },
    );
    let (task2, _, _) = next_user_task(l);
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task2,
            outcome: UserTaskOutcome::Failed {
                message: "bỏ".into(),
            },
        },
    );
    until_finished(l);
}

fn rollback(l: &mut Lab) {
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
}

/// Đợi `Event::UserTask { Undo }` kế tiếp; trả số task và bước.
fn next_undo(l: &mut Lab) -> (u64, JournalEntry) {
    match next_user_task(l) {
        (task, user, UserOp::Undo { entry }) => {
            assert_eq!(user, Sid(NEW.into()));
            (task, entry)
        }
        (_, _, op) => panic!("{op:?}"),
    }
}

/// ADR 0007 mục 7: bước phiên user hoàn tác qua `UserTask { Undo }` trong phiên của đúng user,
/// với owner gốc; GUI xong → hoàn tác xong, journal lưu trữ.
#[test]
fn rollback_sends_user_steps_to_gui() {
    let mut l = lab();
    applied_user_step(&mut l);
    rollback(&mut l);
    let (task, entry) = next_undo(&mut l);
    assert_eq!(entry, setting_entry(NEW, SettingKind::Personalization));
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Undone,
        },
    );
    let evs = until_finished(&mut l);
    assert!(
        !evs.iter().any(|e| matches!(e, Event::Warning { .. })),
        "{evs:?}"
    );
    assert_eq!(
        fails(
            &mut l.agent,
            Call::Rollback {
                package_id: PKG.into()
            }
        )
        .code,
        ErrorCode::InvalidState,
        "đã hoàn tác xong"
    );
}

/// GUI của tài khoản khác (hoặc không có GUI): không gửi việc, không chạy bằng quyền admin, báo
/// cần đăng nhập, giữ journal. GUI báo lỗi hoặc người dùng dừng: giữ journal. Lần sau xong.
#[test]
fn rollback_user_steps_need_that_user_and_keep_journal() {
    let mut l = lab();
    applied_user_step(&mut l);
    let warnings = |evs: &[Event]| -> Vec<String> {
        evs.iter()
            .filter_map(|e| match e {
                Event::Warning { message } => Some(message.clone()),
                Event::UserTask { .. } => panic!("không gửi việc cho GUI của user khác"),
                _ => None,
            })
            .collect()
    };

    l.agent.set_session(Some(Sid(OLD.into())), None);
    rollback(&mut l);
    let w = warnings(&until_finished(&mut l));
    assert!(
        w.iter()
            .any(|m| m.contains(&format!("cần đăng nhập tài khoản {NEW}"))),
        "{w:?}"
    );
    // ADR 0007 mục 7 ý 4: dòng tổng cuối cùng, đếm đủ các bước lỗi báo trước nó.
    assert_eq!(
        w.last().unwrap(),
        &format!(
            "Hoàn tác chưa xong: còn {} bước lỗi (lý do từng bước ở trên). Lần chuyển này vẫn \
             hoàn tác lại được: xử lý các lỗi đó rồi bấm hoàn tác lần nữa.",
            w.len() - 1
        ),
        "{w:?}"
    );
    assert_eq!(
        w.iter()
            .filter(|m| m.starts_with("Hoàn tác chưa xong"))
            .count(),
        1
    );
    assert!(
        !l.machine
            .settings
            .lock()
            .unwrap()
            .iter()
            .any(|x| x == "undo GOPATH"),
        "applier quyền admin không hoàn tác bước của user"
    );

    l.agent.set_session(Some(Sid(NEW.into())), None);
    rollback(&mut l);
    let (task, _) = next_undo(&mut l);
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Failed {
                message: "không gỡ được hình nền".into(),
            },
        },
    );
    let w = warnings(&until_finished(&mut l));
    assert!(
        w.iter().any(|m| m.contains("không gỡ được hình nền")),
        "{w:?}"
    );

    rollback(&mut l);
    let (task, _) = next_undo(&mut l);
    ok(&mut l.agent, Call::Cancel);
    let w = warnings(&until_finished(&mut l));
    assert!(w.iter().any(|m| m.contains("đã dừng hoàn tác")), "{w:?}");
    assert_eq!(
        fails(
            &mut l.agent,
            Call::UserTaskDone {
                task_id: task,
                outcome: UserTaskOutcome::Undone,
            }
        )
        .code,
        ErrorCode::InvalidState,
        "task đã đóng khi dừng"
    );

    rollback(&mut l);
    let (task, _) = next_undo(&mut l);
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Undone,
        },
    );
    let w = warnings(&until_finished(&mut l));
    assert!(w.is_empty(), "{w:?}");
}

/// Mỗi applier cài đặt thật nằm ở **đúng một** trong hai bảng: [`SESSION_OWNERS`] (có mục áp trong phiên user, owner
/// `session:<tên>`) hoặc [`ADMIN_ONLY_SETTINGS`] (service, scheduled task: luôn `context = Admin`, ADR 0014 mục 3, 4).
/// Applier mới phải vào một trong hai. Trước PR C (ADR 0014) bảng phiên phủ mọi applier; service và task là applier đầu
/// tiên không có mục user nên kỳ vọng đổi.
#[test]
fn session_owners_cover_setting_appliers() {
    use tos_win::settings::{service, task};
    assert_eq!(ADMIN_ONLY_SETTINGS, [service::NAME, task::NAME]);
    let names: Vec<_> = tos_core::win::setting_appliers()
        .iter()
        .map(|a| a.name())
        .collect();
    for name in &names {
        let session = SESSION_OWNERS.iter().filter(|&&(o, _)| o == *name).count();
        let admin = ADMIN_ONLY_SETTINGS.iter().filter(|&&o| o == *name).count();
        assert_eq!(session + admin, 1, "{name}");
    }
    for &(o, n) in SESSION_OWNERS {
        assert_eq!(n, format!("session:{o}"));
        assert!(names.contains(&o), "{o}");
    }
    for o in ADMIN_ONLY_SETTINGS {
        assert!(names.contains(o), "{o}");
    }
}

/// Mục tầng B trong `apply_job` (ADR 0014; PR C3a; định tuyến đầy đủ ở `tos_core::app_apply`): lối tắt và đăng ký lớp
/// của user đi phiên user (bảng phiên có dòng), của máy thì agent áp; service và task mang `context = User` (gói lạ) bị
/// chặn `Failed`, không đi phiên; mang `context = Admin` thì agent áp.
#[test]
fn tier_b_items_route_by_context() {
    use tos_core::tier_b::{ADMIN_ONLY_IN_USER, wrong_context};
    for (kind, name) in [
        (SettingKind::Shortcut, "shortcut"),
        (SettingKind::ClassRegistration, "class_registration"),
    ] {
        let user = setting(1, RunContext::User, kind, "x");
        assert!(wrong_context(&user).is_none(), "{kind:?}");
        assert!(is_user_setting(&user), "{kind:?}");
        assert!(SESSION_OWNERS.iter().any(|&(o, _)| o == name), "{name}");
        assert!(TIER_B_SESSION.contains(&format!("session:{name}").as_str()));
        let machine = setting(2, RunContext::Admin, kind, "x");
        assert!(!is_user_setting(&machine), "{kind:?}");
    }
    for kind in [SettingKind::Service, SettingKind::ScheduledTask] {
        let user = setting(3, RunContext::User, kind, "x");
        let r = wrong_context(&user).expect("chặn trước khi đi phiên");
        assert_eq!(
            (r.id, r.status, r.message.as_deref()),
            (ItemId(3), ItemStatus::Failed, Some(ADMIN_ONLY_IN_USER))
        );
        let admin = setting(4, RunContext::Admin, kind, "x");
        assert!(wrong_context(&admin).is_none(), "{kind:?}");
        assert!(!is_user_setting(&admin), "{kind:?}");
    }
}

/// Mục tầng B qua vòng áp thật (`apply_job`, ADR 0014; PR C3a): app không chép nguyên khối (hay lõi chưa có mã lần
/// chạy), mọi mục 4 loại thành `Manual`, service mang `context = User` (gói tự dựng) thành `Failed`; không mục nào tới applier (mục không có applier
/// sẽ ra `Failed` "chưa áp được"), không phát `UserTask` dù GUI của đúng user đang nối, không ghi bước journal cài đặt.
/// Bỏ `app_apply::route` hay đặt nó sau `is_user_setting` thì test đỏ.
#[test]
fn tier_b_items_are_blocked_in_apply_job() {
    use tos_core::tier_b::{ADMIN_ONLY_IN_USER, NOT_SUPPORTED};
    let mut l = lab();
    let stage = FakeStage {
        dir: l.root.join("staging"),
        ..Default::default()
    };
    l.agent.set_session(Some(Sid(NEW.into())), stage.lazy(None));
    let tier_b = [
        (3, RunContext::Admin, SettingKind::Service),
        (4, RunContext::Admin, SettingKind::ScheduledTask),
        (5, RunContext::User, SettingKind::Shortcut),
        (6, RunContext::User, SettingKind::ClassRegistration),
        (7, RunContext::User, SettingKind::Service),
        (8, RunContext::Admin, SettingKind::Shortcut),
        (9, RunContext::Admin, SettingKind::ClassRegistration),
    ];
    let mut m = test_manifest(
        PKG,
        tier_b
            .iter()
            .map(|&(id, ctx, kind)| setting(id, ctx, kind, "Acme"))
            .collect(),
    );
    // Kiểm gói: mục tầng B phải thuộc đúng một ứng dụng (ADR 0014 mục 10).
    m.apps.push(tos_model::AppRecord {
        runtimes: Default::default(),
        main_exe: Default::default(),
        install_tree: Default::default(),
        id: tos_model::AppId(1),
        name: "Acme".into(),
        version: None,
        publisher: None,
        install_dir: None,
        sources: vec![],
        winget_id: None,
        tier: tos_model::Tier::Yellow,
        reasons: vec![],
        strategy: tos_model::AppStrategy::Reinstall,
        components: tier_b.iter().map(|&(id, ..)| ItemId(id)).collect(),
        scope: None,
        arch: None,
        winget_match: None,
        rule: None,
        guessed: vec![],
        sensitive: vec![],
        blocks: vec![],
        notes: vec![],
    });
    let dir = write_manifest(&l.root.join("usb"), &m, None, None);
    ok(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    let mut plan = test_plan("an");
    plan.selected
        .extend(tier_b.iter().map(|&(id, ..)| ItemId(id)));
    ok(&mut l.agent, Call::SetPlan { plan });
    ok(&mut l.agent, Call::Start(None));
    let evs = until_finished(&mut l);
    assert!(
        !evs.iter().any(|e| matches!(e, Event::UserTask { .. })),
        "{evs:?}"
    );
    for &(id, ..) in &tier_b {
        let expected = if id == 7 {
            (ItemStatus::Failed, Some(ADMIN_ONLY_IN_USER.to_string()))
        } else {
            (ItemStatus::Manual, Some(NOT_SUPPORTED.to_string()))
        };
        assert_eq!(report_status(&mut l, id), expected, "mục {id}");
    }
    assert!(l.machine.settings.lock().unwrap().is_empty());
    assert_eq!(stage.opened(), 0);
    let journal = l.agent.journal.lock().unwrap();
    let entries = journal.as_ref().unwrap().entries();
    assert!(
        !entries
            .iter()
            .any(|e| matches!(e.action, JournalAction::Setting { .. })),
        "{entries:?}"
    );
}

/// Nơi giữ chỗ sao lưu giả (thay `tos_win::user_backup::UserBackups`): ghi lại các lần gọi.
#[derive(Clone, Default)]
struct FakeBackups {
    dir: PathBuf,
    log: Arc<Mutex<Vec<String>>>,
    in_use: Arc<AtomicBool>,
}

impl UserBackupArea for FakeBackups {
    fn reserve(&self, task_id: u64, user: &Sid) -> Result<PathBuf, BackupError> {
        let mut log = self.log.lock().unwrap();
        let path = self.dir.join(format!("u-{task_id}-{}", log.len()));
        fs::create_dir_all(&self.dir).unwrap();
        fs::write(&path, b"").unwrap();
        log.push(format!("reserve {task_id} {}", user.0));
        Ok(path)
    }
    fn seal(&self, path: &Path, user: &Sid) -> Result<(), BackupError> {
        if self.in_use.load(Ordering::SeqCst) {
            return Err(BackupError::InUse);
        }
        let name = path.file_name().unwrap().to_string_lossy();
        self.log
            .lock()
            .unwrap()
            .push(format!("seal {name} {}", user.0));
        Ok(())
    }
    fn remove(&self, path: &Path) -> Result<(), String> {
        let _ = fs::remove_file(path);
        let name = path.file_name().unwrap().to_string_lossy();
        self.log.lock().unwrap().push(format!("remove {name}"));
        Ok(())
    }
}

/// ADR 0007 mục 5, 6, 8: giữ chỗ khi journal đã mở; `JournalRecord` niêm phong mọi file đã giữ
/// chỗ trước khi ghi (GUI còn mở file → `InvalidState`, không ghi); `UserTaskDone` xóa file chưa
/// niêm phong, giữ file đã niêm phong.
#[test]
fn reserve_backup_seals_before_journal_and_removes_unsealed() {
    let mut l = lab();
    let area = FakeBackups {
        dir: l.root.join("j").join("backup"),
        ..Default::default()
    };
    l.agent.set_user_backups(Arc::new(area.clone()));
    let apply = l.agent.open_user_task(
        Sid(NEW.into()),
        UserOp::Apply {
            item: Box::new(env_item()),
            data_file: None,
            stream_files: vec![],
            app: None,
        },
    );
    let reserve = |l: &mut Lab| match ok(&mut l.agent, Call::ReserveBackup { task_id: apply }) {
        Reply::BackupPath { path } => PathBuf::from(path),
        r => panic!("{r:?}"),
    };
    assert_eq!(
        fails(&mut l.agent, Call::ReserveBackup { task_id: apply }).code,
        ErrorCode::InvalidState,
        "chưa mở journal"
    );
    let dir = l.root.join("j");
    *l.agent.journal.lock().unwrap() = Some(FileJournal::resume(&dir).unwrap());
    let a = reserve(&mut l);
    let b = reserve(&mut l);
    assert!(a.exists() && b.exists() && a != b);

    let record = Call::JournalRecord {
        task_id: apply,
        entry: setting_entry(NEW, SettingKind::EnvVar),
    };
    area.in_use.store(true, Ordering::SeqCst);
    assert_eq!(
        fails(&mut l.agent, record.clone()).code,
        ErrorCode::InvalidState,
        "GUI còn mở file sao lưu"
    );
    assert!(
        l.agent
            .journal
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .entries()
            .is_empty(),
        "chưa niêm phong thì không ghi journal"
    );
    area.in_use.store(false, Ordering::SeqCst);
    ok(&mut l.agent, record.clone());
    assert_eq!(
        l.agent
            .journal
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .entries()
            .len(),
        1
    );
    // Đã niêm phong hết: ghi bước nữa không niêm phong lại.
    ok(&mut l.agent, record);

    let c = reserve(&mut l);
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: apply,
            outcome: UserTaskOutcome::Undone,
        },
    );
    let name = |p: &Path| p.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(
        *area.log.lock().unwrap(),
        [
            format!("reserve {apply} {NEW}"),
            format!("reserve {apply} {NEW}"),
            format!("seal {} {NEW}", name(&a)),
            format!("seal {} {NEW}", name(&b)),
            format!("reserve {apply} {NEW}"),
            format!("remove {}", name(&c)),
        ]
    );
    assert!(a.exists() && b.exists() && !c.exists());
}

// ---- Staging mở lười, quyền áp độc quyền (ADR 0018) ------------------------------------------

/// Cây dưới `dir`: (đường dẫn tương đối, nội dung, thời điểm sửa), để kiểm "không tạo, sửa, xóa".
fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let path = e.unwrap().path();
            let meta = fs::metadata(&path).unwrap();
            let bytes = if meta.is_dir() {
                todo.push(path.clone());
                Vec::new()
            } else {
                fs::read(&path).unwrap()
            };
            let rel = path.strip_prefix(dir).unwrap().to_path_buf();
            out.push((rel, bytes, meta.modified().unwrap()));
        }
    }
    out.sort();
    out
}

/// Thư mục `staging\` trong thư mục dữ liệu của agent, có sẵn một run cũ (`cu\1\0`).
fn old_staging(l: &Lab) -> PathBuf {
    let root = l.root.join("data").join("staging");
    fs::create_dir_all(root.join("cu").join("1")).unwrap();
    fs::write(root.join("cu").join("1").join("0"), b"run cu").unwrap();
    root
}

/// GUI trả `Applied Done` cho mọi việc phiên user tới khi lần áp xong; trả số việc.
fn answer_user_tasks(l: &mut Lab) -> usize {
    answer_tasks(&mut l.agent, &l.events)
}

/// Như [`answer_user_tasks`], cho agent bất kỳ (cả việc hoàn tác: trả `Undone`).
fn answer_tasks(agent: &mut Agent, events: &mpsc::Receiver<Event>) -> usize {
    let mut n = 0;
    loop {
        match events.recv_timeout(Duration::from_secs(30)).unwrap() {
            Event::UserTask {
                task_id,
                op: UserOp::Apply { item, .. },
                ..
            } => {
                n += 1;
                ok(
                    agent,
                    Call::UserTaskDone {
                        task_id,
                        outcome: UserTaskOutcome::Applied(ItemResult {
                            id: item.id,
                            status: ItemStatus::Done,
                            message: None,
                        }),
                    },
                );
            }
            Event::UserTask {
                task_id,
                op: UserOp::Undo { .. },
                ..
            } => {
                ok(
                    agent,
                    Call::UserTaskDone {
                        task_id,
                        outcome: UserTaskOutcome::Undone,
                    },
                );
            }
            Event::Finished { .. } => break,
            _ => {}
        }
    }
    while agent.is_busy() {
        std::thread::sleep(Duration::from_millis(10));
    }
    n
}

/// ADR 0018, máy đích: `Hello`, `Pair`, `TargetInfo`, `ImportFrom`, `SetPlan`, `Preflight` trên
/// thư mục dữ liệu có sẵn `staging\` (run cũ) không tạo, sửa, xóa gì trong đó và không mở staging.
/// Lần áp có hai mục user có luồng mở staging đúng một lần (lúc đó mới dọn run cũ).
#[test]
fn staging_opens_once_and_only_for_apply_with_streams() {
    let mut l = lab();
    let root = old_staging(&l);
    let stage = FakeStage {
        dir: root.join("moi"),
        ..Default::default()
    };
    l.agent
        .set_session(Some(Sid(NEW.into())), stage.lazy(Some(&root)));
    let before = tree(&root);

    let _ = send(
        &mut l.agent,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    ok(
        &mut l.agent,
        Call::Pair {
            role: Role::Target,
            peer: None,
        },
    );
    ok(&mut l.agent, Call::CancelPair);
    ok(&mut l.agent, Call::TargetInfo);
    let dir = write_test_package_with(
        &l.root,
        vec![
            wallpaper(3),
            setting(4, RunContext::User, SettingKind::Personalization, "Màu"),
            wallpaper(5),
        ],
    );
    ok(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    let mut plan = test_plan("an");
    plan.selected.extend([ItemId(3), ItemId(4), ItemId(5)]);
    ok(&mut l.agent, Call::SetPlan { plan });
    ok(&mut l.agent, Call::Preflight);
    assert_eq!(tree(&root), before, "lệnh không áp không chạm staging");
    assert_eq!(stage.opened(), 0);

    ok(&mut l.agent, Call::Start(None));
    assert_eq!(answer_user_tasks(&mut l), 3);
    assert_eq!(stage.opened(), 1, "hai mục có luồng, mở một lần");
    assert!(!root.join("cu").exists(), "mở lúc áp mới dọn run cũ");
    assert_eq!(report_status(&mut l, 5).0, ItemStatus::Done);
}

/// ADR 0018: lần áp không có mục user có luồng không mở staging; `Rollback` không cần staging.
#[test]
fn apply_without_streams_and_rollback_leave_staging_alone() {
    let mut l = lab();
    let root = old_staging(&l);
    let stage = FakeStage {
        dir: root.join("moi"),
        ..Default::default()
    };
    l.agent
        .set_session(Some(Sid(NEW.into())), stage.lazy(Some(&root)));
    let before = tree(&root);
    let dir = write_test_package_with(
        &l.root,
        vec![setting(
            4,
            RunContext::User,
            SettingKind::Personalization,
            "Màu",
        )],
    );
    ok(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    let mut plan = test_plan("an");
    plan.selected.push(ItemId(4));
    ok(&mut l.agent, Call::SetPlan { plan });
    ok(&mut l.agent, Call::Start(None));
    assert_eq!(answer_user_tasks(&mut l), 1);
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    until_finished(&mut l);
    assert_eq!(stage.opened(), 0);
    assert_eq!(tree(&root), before);
}

/// ADR 0018, máy nguồn: `Scan`, `SetPlan`, `ExportTo` không chạm `staging\` và không mở staging.
#[test]
fn source_calls_leave_staging_alone() {
    let mut l = lab();
    let root = old_staging(&l);
    let replies = source_lab(&mut l);
    let stage = FakeStage {
        dir: root.join("moi"),
        ..Default::default()
    };
    l.agent
        .set_session(Some(Sid(OLD.into())), stage.lazy(Some(&root)));
    let before = tree(&root);
    let m = scan_done(&mut l, &replies);
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: m.package_id.clone(),
                selected: m.items.iter().map(|i| i.id).collect(),
                user_map: vec![],
                apps: vec![],
                on_conflict: ConflictPolicy::default(),
            },
        },
    );
    let out = l.root.join("usb-nguon");
    ok(
        &mut l.agent,
        Call::ExportTo {
            dir: out.to_string_lossy().into_owned(),
            base_dir: None,
            presync: false,
            password: None,
        },
    );
    until(&mut l, |e| matches!(e, Event::PackageSent { .. }));
    idle(&mut l);
    assert_eq!(stage.opened(), 0);
    assert_eq!(tree(&root), before);
}

/// Agent thứ hai: cùng thư mục dữ liệu và máy, GUI của `NEW`, staging `stage` (mở là dọn `root`);
/// đã nhập gói `PKG` có mục user 3 (có luồng), 4 và chọn chúng.
fn second_agent(l: &Lab, stage: &FakeStage, root: &Path) -> (Agent, mpsc::Receiver<Event>) {
    let (tx, events) = mpsc::channel();
    let tx = Mutex::new(tx);
    let mut second = Agent::new(
        Config {
            data_dir: l.root.join("data"),
            elevated: true,
        },
        l.machine.clone(),
        Box::new(FakePairing::default()),
        Arc::new(move |e| {
            let _ = tx.lock().unwrap().send(e);
        }),
    );
    ok(
        &mut second,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    second.set_session(Some(Sid(NEW.into())), stage.lazy(Some(root)));
    let dir = write_test_package_with(
        &l.root,
        vec![
            wallpaper(3),
            setting(4, RunContext::User, SettingKind::Personalization, "Màu"),
        ],
    );
    ok(
        &mut second,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: None,
        },
    );
    let mut plan = test_plan("an");
    plan.selected.extend([ItemId(3), ItemId(4)]);
    ok(&mut second, Call::SetPlan { plan });
    (second, events)
}

/// ADR 0018 (lead chính): agent thứ hai (GUI đích thứ hai) không giữ được quyền áp trong lúc agent
/// thứ nhất đang áp: `Start` và `Rollback` của nó bị từ chối, nó không mở staging nên không dọn
/// run của agent đang áp.
#[test]
fn second_agent_does_not_clean_staging_of_applying_agent() {
    let mut l = lab();
    let root = l.root.join("data").join("staging");
    fs::create_dir_all(&root).unwrap();
    let first = FakeStage {
        dir: root.join("mot"),
        ..Default::default()
    };
    l.agent
        .set_session(Some(Sid(NEW.into())), first.lazy(Some(&root)));
    start_with_user_items(&mut l);
    let (task, _, op) = next_user_task(&mut l);
    let UserOp::Apply { stream_files, .. } = op else {
        panic!("{op:?}")
    };
    let staged = PathBuf::from(&stream_files[0].path);
    assert!(staged.starts_with(root.join("mot")) && staged.is_file());

    let other = FakeStage {
        dir: root.join("hai"),
        ..Default::default()
    };
    let (mut second, _events) = second_agent(&l, &other, &root);
    let e = fails(&mut second, Call::Start(None));
    assert!(e.message.contains("đang có một lần chuyển"), "{e:?}");
    let e = fails(
        &mut second,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    assert!(e.message.contains("đang có một lần chuyển"), "{e:?}");
    assert_eq!(other.opened(), 0);
    assert!(staged.is_file(), "run của agent đang áp còn nguyên");

    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Applied(ItemResult {
                id: ItemId(3),
                status: ItemStatus::Done,
                message: None,
            }),
        },
    );
    answer_user_tasks(&mut l);
    assert_eq!(first.opened(), 1);
}

/// ADR 0018 mục 2: staging theo lần áp, không theo tiến trình. A áp có mục luồng rồi nhả journal
/// (hoàn tác) → agent thứ hai áp có mục luồng (mở staging là dọn run của A) → A áp lần nữa trong
/// cùng tiến trình: mở lại staging (lần thứ hai), mục có luồng `Done`.
#[test]
fn staging_reopens_for_each_apply() {
    let mut l = lab();
    let root = l.root.join("data").join("staging");
    fs::create_dir_all(&root).unwrap();
    let first = FakeStage {
        dir: root.join("mot"),
        ..Default::default()
    };
    l.agent
        .set_session(Some(Sid(NEW.into())), first.lazy(Some(&root)));
    start_with_user_items(&mut l);
    assert_eq!(answer_user_tasks(&mut l), 2);
    assert_eq!(first.opened(), 1);
    assert!(root.join("mot").is_dir(), "run của A");
    ok(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    answer_user_tasks(&mut l);

    let other = FakeStage {
        dir: root.join("hai"),
        ..Default::default()
    };
    let (mut second, events) = second_agent(&l, &other, &root);
    ok(&mut second, Call::Start(None));
    assert_eq!(answer_tasks(&mut second, &events), 2);
    assert_eq!(other.opened(), 1);
    assert!(!root.join("mot").exists(), "B mở staging là dọn run của A");
    ok(
        &mut second,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    answer_tasks(&mut second, &events);
    drop(second);

    // A áp lần nữa trong cùng tiến trình (gói mới).
    let dir = write_package_as(&l.root, "goi-hai", vec![wallpaper(3)]);
    assert!(matches!(import(&mut l, &dir), Response::Ok { .. }));
    let mut plan = test_plan("an");
    plan.package_id = "goi-hai".into();
    plan.selected.push(ItemId(3));
    ok(&mut l.agent, Call::SetPlan { plan });
    ok(&mut l.agent, Call::Start(None));
    let (task, _, op) = next_user_task(&mut l);
    let UserOp::Apply { stream_files, .. } = op else {
        panic!("{op:?}")
    };
    assert_eq!(stream_files.len(), 1, "giải được luồng vào run mới");
    assert_eq!(fs::read(&stream_files[0].path).unwrap(), CONTENT);
    ok(
        &mut l.agent,
        Call::UserTaskDone {
            task_id: task,
            outcome: UserTaskOutcome::Applied(ItemResult {
                id: ItemId(3),
                status: ItemStatus::Done,
                message: None,
            }),
        },
    );
    answer_user_tasks(&mut l);
    assert_eq!(first.opened(), 2, "lần áp thứ hai của A mở lại staging");
    let Reply::Report(r) = ok(
        &mut l.agent,
        Call::GetReport {
            package_id: "goi-hai".into(),
        },
    ) else {
        unreachable!()
    };
    let x = r.results.iter().find(|x| x.id == ItemId(3)).unwrap();
    assert_eq!(x.status, ItemStatus::Done, "{:?}", x.message);
}

// ---- Mật khẩu gói qua IPC (ADR 0015 mục 7, P6-2b) --------------------------------------------

thread_local! {
    static BUF: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// Nhật ký agent (CP-6) của test đang chạy trong `log_tests`: mọi sự kiện, từ mọi luồng, cũng ghi vào đó.
static ROUTE: Mutex<Option<tos_core::agent_log::AgentLog>> = Mutex::new(None);

/// Subscriber toàn cục duy nhất của tệp test: ghi vào bộ đệm theo luồng (`capture_logs`) và vào `ROUTE`.
fn global_log() {
    struct ThreadBuf;
    impl std::io::Write for ThreadBuf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            BUF.with(|buf| {
                if let Some(v) = buf.borrow_mut().as_mut() {
                    v.extend_from_slice(b);
                }
            });
            if let Some(log) = ROUTE.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
                use tracing_subscriber::fmt::MakeWriter;
                let _ = log.make_writer().write_all(b);
            }
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let sub = tracing_subscriber::fmt()
            .with_writer(|| ThreadBuf)
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::set_global_default(sub).expect("chưa có subscriber toàn cục");
    });
}

/// Mật khẩu thử sinh lúc chạy: không có mật khẩu hằng số trong mã (ADR 0015).
/// Chạy `f` và trả kết quả cùng chữ `tracing` đã log trên luồng hiện tại trong lúc chạy. Subscriber toàn cục, đặt một
/// lần cho cả tệp test, ghi vào bộ đệm theo luồng: `with_default` theo luồng đua với bộ nhớ đệm interest của callsite
/// khi test chạy song song (callsite gặp lần đầu ở luồng không có subscriber bị nhớ là tắt).
fn capture_logs<R>(f: impl FnOnce() -> R) -> (R, String) {
    global_log();
    BUF.with(|b| *b.borrow_mut() = Some(Vec::new()));
    let r = f();
    let bytes = BUF.with(|b| b.borrow_mut().take()).unwrap_or_default();
    (r, String::from_utf8(bytes).unwrap())
}

/// Dòng log thời gian Argon2 (`source::argon2_timed`) của `package`: có mã gói, mã gói nền (nếu có), số ms; không
/// chứa mật khẩu.
fn assert_argon2_line(logs: &str, what: &str, package: &str, base: Option<&str>, pw: &str) {
    let line = logs
        .lines()
        .find(|l| l.contains(&format!("argon2: {what}")))
        .unwrap_or_else(|| panic!("thiếu dòng argon2 {what}: {logs}"));
    assert!(line.contains(&format!("package={package}")), "{line}");
    if let Some(b) = base {
        assert!(line.contains(&format!("base={b}")), "{line}");
    }
    let ms = line
        .split("ms=")
        .nth(1)
        .expect("có ms")
        .split_whitespace()
        .next()
        .unwrap();
    ms.parse::<u64>()
        .unwrap_or_else(|_| panic!("ms không phải số: {line}"));
    assert!(!logs.contains(pw), "lộ mật khẩu: {logs}");
}

fn test_password() -> String {
    use std::hash::{BuildHasher, RandomState};
    let a = RandomState::new().hash_one(std::time::SystemTime::now());
    format!("thu-{a:016x}")
}

fn key_for(password: &str, id: &str) -> PackageKey {
    PackageKey::derive(&Password::new(password.to_owned()).unwrap(), id).unwrap()
}

fn import_with(l: &mut Lab, dir: &Path, password: Option<&str>) -> Response {
    send(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: password.map(|p| Secret::new(p.to_owned())),
        },
    )
}

fn error_of(r: Response) -> IpcError {
    match r {
        Response::Err { error, .. } => error,
        Response::Ok { result, .. } => panic!("không lỗi: {result:?}"),
    }
}

/// `{:?}` của mọi lời trả lời và sự kiện không chứa mật khẩu nào (ADR 0008, ADR 0015 mục 2).
fn assert_hidden(texts: &[String], secrets: &[&str]) {
    for t in texts {
        for s in secrets {
            assert!(!t.contains(s), "lộ mật khẩu: {t}");
        }
    }
}

/// Gói mã hóa: không mật khẩu → `PasswordRequired` (không `PackageReady`); sai → `WrongPassword` đúng câu của
/// ADR; sai 3 lần → `InvalidState` trước khi đọc gói (kể cả mật khẩu đúng, kể cả đổi hoa/thường mã gói).
#[test]
fn encrypted_import_needs_password_and_stops_after_three_wrong() {
    let mut l = lab();
    let pw = test_password();
    let wrong = format!("{pw}-sai");
    let dir = write_package_keyed(&l.root, PKG, vec![], Some(&key_for(&pw, PKG)));
    let mut seen = Vec::new();

    let r = import_with(&mut l, &dir, None);
    seen.push(format!("{r:?}"));
    let e = error_of(r);
    assert_eq!(e.code, ErrorCode::PasswordRequired, "{e:?}");
    l.agent.after_reply();
    assert!(l.events.try_recv().is_err(), "chưa có PackageReady");

    for _ in 0..3 {
        let r = import_with(&mut l, &dir, Some(&wrong));
        seen.push(format!("{r:?}"));
        let e = error_of(r);
        assert_eq!(e.code, ErrorCode::WrongPassword);
        assert_eq!(
            e.message,
            "Mật khẩu không đúng, hoặc thông tin khóa trong gói bị hỏng."
        );
    }
    l.agent.after_reply();
    assert!(l.events.try_recv().is_err());

    // Lần thứ tư: từ chối trước khi đọc gói (thư mục đã dời đi, vẫn `InvalidState`), kể cả mật khẩu đúng.
    let moved = l.root.join("usb-doi");
    fs::rename(dir.parent().unwrap(), &moved).unwrap();
    for d in [dir.clone(), dir.with_file_name(PKG.to_ascii_uppercase())] {
        let r = import_with(&mut l, &d, Some(&pw));
        seen.push(format!("{r:?}"));
        let e = error_of(r);
        assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
        assert!(e.message.contains("sai mật khẩu 3 lần"), "{e:?}");
    }
    // Không mật khẩu vẫn chỉ hỏi mật khẩu (không phải lần thử).
    fs::rename(&moved, dir.parent().unwrap()).unwrap();
    assert_eq!(
        error_of(import_with(&mut l, &dir, None)).code,
        ErrorCode::PasswordRequired
    );
    assert!(manifest_of(&mut l, PKG).is_err(), "chưa mở gói nào");
    assert_hidden(&seen, &[&pw, &wrong]);
}

/// Nhập gói mã hóa đúng mật khẩu: lỗi trước đó giữ gói đang mở; thành công → `PackageReady { encrypted }`,
/// thay gói và khóa cùng lúc; áp đọc gói bằng khóa đó tới `Done`.
#[test]
fn encrypted_import_replaces_package_and_applies() {
    let mut l = lab();
    load(&mut l, "an");
    l.agent.after_reply();
    let _ = until(&mut l, |e| matches!(e, Event::PackageReady { .. }));
    let pw = test_password();
    let id = "goi-ma-hoa";
    let dir = write_package_keyed(&l.root, id, vec![], Some(&key_for(&pw, id)));

    let e = error_of(import_with(&mut l, &dir, Some(&format!("{pw}-sai"))));
    assert_eq!(e.code, ErrorCode::WrongPassword);
    assert!(manifest_of(&mut l, PKG).is_ok(), "lỗi giữ gói đang mở");

    let r = import_with(&mut l, &dir, Some(&pw));
    assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    l.agent.after_reply();
    let mut seen = vec![format!("{r:?}")];
    match l.events.try_recv().unwrap() {
        Event::PackageReady {
            package_id,
            encrypted,
            ..
        } => assert_eq!((package_id.as_str(), encrypted), (id, true)),
        e => panic!("{e:?}"),
    }
    assert!(manifest_of(&mut l, PKG).is_err(), "đã thay gói");
    assert_eq!(manifest_of(&mut l, id).unwrap().items.len(), 2);

    let mut plan = test_plan("an");
    plan.package_id = id.into();
    ok(&mut l.agent, Call::SetPlan { plan });
    ok(&mut l.agent, Call::Start(None));
    let evs = until_finished(&mut l);
    seen.extend(evs.iter().map(|e| format!("{e:?}")));
    assert!(
        !evs.iter().any(|e| matches!(e, Event::Warning { .. })),
        "{evs:?}"
    );
    assert_eq!(
        fs::read(l.profile.join(r"Documents\a.txt")).unwrap(),
        CONTENT
    );
    assert_hidden(&seen, &[&pw]);
}

/// Gói rõ mà GUI gửi mật khẩu: vẫn mở, `encrypted = false` để GUI hiện "Gói KHÔNG mã hóa".
#[test]
fn plain_import_with_password_reports_not_encrypted() {
    let mut l = lab();
    let dir = write_test_package(&l.root);
    let r = import_with(&mut l, &dir, Some(&test_password()));
    assert!(matches!(r, Response::Ok { .. }), "{r:?}");
    l.agent.after_reply();
    assert!(matches!(
        l.events.try_recv().unwrap(),
        Event::PackageReady {
            encrypted: false,
            ..
        }
    ));
}

/// Gói bị tráo sau `import_from` (thành gói rõ cùng mã, hoặc bản mã hóa khác cùng khóa): `start` đọc lại gói theo
/// dấu của bản đã mở (`Pin`, P6-3 (a2)) và từ chối trước khi mở journal hay tạo hồ sơ, báo nhập lại.
#[test]
fn swapped_package_after_import_is_not_applied() {
    let pw = test_password();
    let key = key_for(&pw, PKG);
    for swap in ["rõ", "bản khác"] {
        let mut l = lab();
        let dir = write_package_keyed(&l.root, PKG, vec![], Some(&key));
        assert!(matches!(
            import_with(&mut l, &dir, Some(&pw)),
            Response::Ok { .. }
        ));
        ok(
            &mut l.agent,
            Call::SetPlan {
                plan: test_plan("an"),
            },
        );
        fs::remove_dir_all(&dir).unwrap();
        match swap {
            "rõ" => write_package_as(&l.root, PKG, vec![]),
            _ => write_package_keyed(&l.root, PKG, vec![wallpaper(3)], Some(&key)),
        };
        let e = fails(&mut l.agent, Call::Start(None));
        assert!(
            matches!(e.code, ErrorCode::Failed | ErrorCode::BaseMismatch),
            "{swap}: {e:?}"
        );
        assert!(
            e.message.contains("nhập lại gói") || e.message.contains("đã đổi"),
            "{swap}: {e:?}"
        );
        assert!(!l.profile.join("Documents").exists(), "{swap}: đã áp");
        assert!(
            !l.root.join(r"data\journal").join("package.txt").exists(),
            "{swap}: chưa mở journal"
        );
    }
}

/// Máy nguồn: mã gói 32 hex ngẫu nhiên; `export_to` mật khẩu ngắn → `BadRequest`, lần quét còn nguyên; có mật
/// khẩu → gói trên ổ mã hóa (manifest là bản mã, chỉ mở được bằng mật khẩu đó).
#[test]
fn source_export_with_password_writes_encrypted_package() {
    let mut l = lab();
    let replies = source_lab(&mut l);
    let m = scan_done(&mut l, &replies);
    assert!(
        m.package_id.len() == 32
            && m.package_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{}",
        m.package_id
    );
    let a = m
        .items
        .iter()
        .find(|i| matches!(&i.kind, ItemKind::File(f) if f.path.rel.ends_with("a.txt")))
        .unwrap()
        .id;
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: m.package_id.clone(),
                selected: vec![a],
                user_map: vec![],
                apps: vec![],
                on_conflict: ConflictPolicy::default(),
            },
        },
    );
    let pw = test_password();
    let out = l.root.join("usb-nguon");
    let export = |password: &str| Call::ExportTo {
        dir: out.to_string_lossy().into_owned(),
        base_dir: None,
        presync: false,
        password: Some(Secret::new(password.to_owned())),
    };
    let short: String = pw.chars().take(7).collect();
    let e = fails(&mut l.agent, export(&short));
    assert_eq!(e.code, ErrorCode::BadRequest, "{e:?}");
    assert!(!e.message.contains(&short));

    // Bỏ sự kiện của bước quét (cảnh báo thu trong phiên).
    while l.events.try_recv().is_ok() {}
    ok(&mut l.agent, export(&pw));
    let evs = until_within(&mut l, Duration::from_secs(300), |e| {
        matches!(e, Event::PackageSent { .. } | Event::Warning { .. })
    });
    assert!(
        matches!(evs.last(), Some(Event::PackageSent { package_id }) if package_id == &m.package_id),
        "{evs:?}"
    );
    assert_hidden(
        &evs.iter().map(|e| format!("{e:?}")).collect::<Vec<_>>(),
        &[&pw],
    );
    let manifest = fs::read(out.join(&m.package_id).join("manifest.json")).unwrap();
    assert!(is_encrypted_blob(&manifest));
    assert_eq!(
        FileSink::create(&out, &m.package_id)
            .unwrap()
            .verify()
            .unwrap(),
        Completeness::ReceivedUnverified
    );
    let mut src = FileSource::open(&out, &m.package_id).unwrap();
    assert!(PackageReader::open(FileSource::open(&out, &m.package_id).unwrap()).is_err());
    let key = tos_package::unlock(&mut src, &Password::for_unlock(pw.clone())).unwrap();
    let (got, _) = PackageReader::open_encrypted(src, &key).unwrap();
    let ids: Vec<ItemId> = got.items.iter().map(|i| i.id).collect();
    assert_eq!(ids, [a]);
}

/// Chọn mọi file của bản quét `m`.
fn plan_all_files(l: &mut Lab, m: &Manifest) {
    let selected = m
        .items
        .iter()
        .filter(|i| matches!(i.kind, ItemKind::File(_)))
        .map(|i| i.id)
        .collect();
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: m.package_id.clone(),
                selected,
                user_map: vec![],
                apps: vec![],
                on_conflict: ConflictPolicy::default(),
            },
        },
    );
}

/// Xuất xong (`PackageSent`); trả tổng byte của sự kiện tiến độ cuối.
fn export_done(l: &mut Lab, id: &str) -> u64 {
    let evs = until_within(l, Duration::from_secs(300), |e| {
        matches!(e, Event::PackageSent { .. } | Event::Warning { .. })
    });
    assert!(
        matches!(evs.last(), Some(Event::PackageSent { package_id }) if package_id == id),
        "{evs:?}"
    );
    idle(l);
    evs.iter()
        .rev()
        .find_map(|e| match e {
            Event::Progress(p) => Some(p.total_bytes),
            _ => None,
        })
        .unwrap()
}

/// Hợp đồng P6-3 (a2) mục 2, ADR 0016 mục 4–7: `ExportTo { presync }` ghi bản gửi trước (manifest `presync`); sau đó
/// quét lại, đổi một file, `ExportTo { base_dir }` ghi gói tăng dần mượn khối của gói nền: tiến độ chỉ tính byte phải
/// ghi, thư mục gói nền không đổi. Lỗi gói nền (cả hai tùy chọn, thiếu/sai mật khẩu, tên thư mục không phải mã gói,
/// thiếu khối) trả mã riêng **trước** khi tiêu lần quét, không chứa mật khẩu.
#[test]
fn source_export_presync_then_incremental() {
    let mut l = lab();
    let replies = source_lab(&mut l);
    let pw = test_password();
    let out = l.root.join("usb-nguon");
    let export = |base: Option<&Path>, presync: bool, password: Option<&str>| Call::ExportTo {
        dir: out.to_string_lossy().into_owned(),
        base_dir: base.map(|b| b.to_string_lossy().into_owned()),
        presync,
        password: password.map(|p| Secret::new(p.to_owned())),
    };

    let m1 = scan_done(&mut l, &replies);
    plan_all_files(&mut l, &m1);
    while l.events.try_recv().is_ok() {}
    ok(&mut l.agent, export(None, true, Some(&pw)));
    let full = export_done(&mut l, &m1.package_id);
    let base_dir = out.join(&m1.package_id);
    let unlock = |id: &str| {
        let mut src = FileSource::open(&out, id).unwrap();
        tos_package::unlock(&mut src, &Password::for_unlock(pw.clone())).unwrap()
    };
    let (got, _) = PackageReader::open_encrypted(
        FileSource::open(&out, &m1.package_id).unwrap(),
        &unlock(&m1.package_id),
    )
    .unwrap();
    assert!(got.presync && got.base.is_none());
    let base_manifest = fs::read(base_dir.join(tos_package::MANIFEST)).unwrap();

    let home = l.root.join("nguon").join("Documents");
    fs::write(home.join("b.txt"), b"khac, ban moi hon").unwrap();
    let m2 = scan_done(&mut l, &replies);
    plan_all_files(&mut l, &m2);

    // Lỗi trước khi lấy bản quét: lần gọi đúng sau đó vẫn chạy.
    let wrong = format!("{pw}-khac");
    let renamed = out.join("goi nen cu");
    fs::create_dir_all(&renamed).unwrap();
    for (call, code) in [
        (
            export(Some(&base_dir), true, Some(&pw)),
            ErrorCode::BadRequest,
        ),
        (
            export(Some(&base_dir), false, Some(&wrong)),
            ErrorCode::WrongPassword,
        ),
        (
            export(Some(&base_dir), false, None),
            ErrorCode::PasswordRequired,
        ),
        (
            export(Some(&renamed), false, Some(&pw)),
            ErrorCode::BadRequest,
        ),
        (
            export(
                Some(&out.join("0123456789abcdef0123456789abcdef")),
                false,
                Some(&pw),
            ),
            ErrorCode::BaseMissing,
        ),
    ] {
        let e = fails(&mut l.agent, call);
        assert_eq!(e.code, code, "{e:?}");
        assert_hidden(&[format!("{e:?}")], &[&pw, &wrong]);
    }
    let first = tos_package::chunk_name(0);
    let saved = fs::read(base_dir.join(&first)).unwrap();
    fs::write(base_dir.join(&first), b"ngan").unwrap();
    let e = fails(&mut l.agent, export(Some(&base_dir), false, Some(&pw)));
    assert_eq!(e.code, ErrorCode::BaseMissing, "{e:?}");
    fs::write(base_dir.join(&first), saved).unwrap();

    while l.events.try_recv().is_ok() {}
    ok(&mut l.agent, export(Some(&base_dir), false, Some(&pw)));
    let inc = export_done(&mut l, &m2.package_id);
    assert_eq!(inc, b"khac, ban moi hon".len() as u64, "chỉ byte phải ghi");
    assert!(inc < full, "{inc} so với {full}");
    assert_eq!(
        fs::read(base_dir.join(tos_package::MANIFEST)).unwrap(),
        base_manifest
    );
    let ix: tos_package::PackageIndex = serde_json::from_slice(
        &fs::read(out.join(&m2.package_id).join(tos_package::INDEX)).unwrap(),
    )
    .unwrap();
    assert!(ix.segments.iter().any(|s| s.base), "có đoạn mượn");
    let found = tos_package::unlock_find_base(
        &mut FileSource::open(&out, &m2.package_id).unwrap(),
        &Password::for_unlock(pw.clone()),
        |r| FileSource::open(&out, &r.package_id).map_err(UnlockError::Io),
    )
    .unwrap();
    assert!(matches!(found, tos_package::Unlocked::Incremental { .. }));
}

/// Lead chính chốt ở #180: `ExportTo { base_dir }` đếm lần sai mật khẩu gói nền theo mã P, chung `unlock_failures`
/// với `Unlock`/`ImportFrom`. Thiếu mật khẩu không tính; mở được thì xóa bộ đếm; sai đủ `MAX_UNLOCK_FAILURES` →
/// `TOO_MANY_WRONG` trước Argon2, kể cả với mật khẩu đúng; lần quét còn nguyên. Nhật ký chỉ mã P và loại lỗi, không
/// đường dẫn (Lead-P6).
#[test]
fn source_export_base_counts_wrong_passwords() {
    let mut l = lab();
    let replies = source_lab(&mut l);
    let pw = test_password();
    let wrong = format!("{pw}-khac");
    let out = l.root.join("usb-nguon");
    let export = |base: Option<&Path>, password: Option<&str>| Call::ExportTo {
        dir: out.to_string_lossy().into_owned(),
        base_dir: base.map(|b| b.to_string_lossy().into_owned()),
        presync: base.is_none(),
        password: password.map(|p| Secret::new(p.to_owned())),
    };
    let m1 = scan_done(&mut l, &replies);
    plan_all_files(&mut l, &m1);
    while l.events.try_recv().is_ok() {}
    ok(&mut l.agent, export(None, Some(&pw)));
    export_done(&mut l, &m1.package_id);
    let base_dir = out.join(&m1.package_id);
    let code = |l: &mut Lab, password: Option<&str>| {
        fails(&mut l.agent, export(Some(&base_dir), password))
    };

    // Hai lần sai rồi mở đúng: xóa bộ đếm.
    let m2 = scan_done(&mut l, &replies);
    plan_all_files(&mut l, &m2);
    for _ in 0..2 {
        assert_eq!(code(&mut l, Some(&wrong)).code, ErrorCode::WrongPassword);
    }
    while l.events.try_recv().is_ok() {}
    ok(&mut l.agent, export(Some(&base_dir), Some(&pw)));
    export_done(&mut l, &m2.package_id);

    let m3 = scan_done(&mut l, &replies);
    plan_all_files(&mut l, &m3);
    let (blocked, logs) = capture_logs(|| {
        assert_eq!(
            code(&mut l, None).code,
            ErrorCode::PasswordRequired,
            "không tính"
        );
        for i in 0..MAX_UNLOCK_FAILURES {
            assert_eq!(
                code(&mut l, Some(&wrong)).code,
                ErrorCode::WrongPassword,
                "lần {i}"
            );
        }
        code(&mut l, Some(&pw))
    });
    assert_eq!(blocked.code, ErrorCode::InvalidState, "{blocked:?}");
    assert_eq!(blocked.message, TOO_MANY_WRONG);
    assert!(
        logs.contains(&m1.package_id) && logs.contains("wrong_password"),
        "{logs}"
    );
    let root = l.root.to_string_lossy().into_owned();
    assert!(
        !logs.contains(&root) && !logs.contains("usb-nguon"),
        "lộ đường dẫn: {logs}"
    );
    assert_hidden(&[logs, format!("{blocked:?}")], &[&pw, &wrong]);

    // Lần quét chưa bị tiêu: xuất đầy đủ vẫn được.
    while l.events.try_recv().is_ok() {}
    ok(&mut l.agent, export(None, Some(&pw)));
    export_done(&mut l, &m3.package_id);
}

/// ADR 0015 mục 7: máy đích nhận `start` có mật khẩu → `BadRequest` (mở khóa ở `import_from`), lời báo không chứa
/// mật khẩu, không áp gì.
#[test]
fn target_start_with_password_is_refused() {
    let pw = test_password();
    let mut l = lab();
    load(&mut l, "an");
    let e = fails(
        &mut l.agent,
        Call::Start(Some(StartOptions {
            password: Some(Secret::new(pw.clone())),
            ..StartOptions::default()
        })),
    );
    assert_eq!(e.code, ErrorCode::BadRequest);
    assert!(
        e.message.contains("lúc mở gói") && !e.message.contains(&pw),
        "{e:?}"
    );
    assert!(!l.profile.join("Documents").exists());
}

/// ADR 0015 mục 1, 7: máy nguồn gửi qua mạng có mật khẩu → chỉ khối mã hóa vào nơi ghi mạng. Nơi ghi không có `prune`
/// (`NetSink` chưa bật `enable_prune`) → dừng hẳn với lời báo rõ, không thử lại; lần nối lại dùng lại khóa (mật khẩu đã xóa)
/// và ghi được gói chỉ mở bằng mật khẩu đó. Mật khẩu ngắn → `BadRequest`, lần quét còn nguyên.
#[test]
fn source_network_send_with_password_encrypts() {
    let pw = test_password();
    let mut l = lab();
    let replies = source_lab(&mut l);
    let m = scan_done(&mut l, &replies);
    ok(
        &mut l.agent,
        Call::Pair {
            role: Role::Source,
            peer: Some("may-moi".into()),
        },
    );
    let g = l.agent.generation;
    assert!(l.agent.pairing_event(
        g,
        PairingEvent::Paired {
            peer: "may-moi".into()
        }
    ));
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: m.package_id.clone(),
                selected: m.items.iter().map(|i| i.id).collect(),
                user_map: vec![],
                apps: vec![],
                on_conflict: ConflictPolicy::default(),
            },
        },
    );
    let start = |password: &str| {
        Call::Start(Some(StartOptions {
            password: Some(Secret::new(password.to_owned())),
            ..StartOptions::default()
        }))
    };
    let short: String = pw.chars().take(7).collect();
    let e = fails(&mut l.agent, start(&short));
    assert_eq!(e.code, ErrorCode::BadRequest);
    assert!(!e.message.contains(&short));
    ok(&mut l.agent, start(&pw));
    assert!(l.agent.source_sending());

    let mut order = l
        .pairing
        .1
        .lock()
        .unwrap()
        .take()
        .expect("đã giao việc gửi");
    let puts = Arc::new(AtomicUsize::new(0));
    // Gói mã hóa chưa `prepare` (chưa có khóa): không bao giờ lặng lẽ gửi gói rõ.
    match order.job.pack(&mut CountSink(puts.clone())) {
        Err(SendError::Fatal(m)) => assert!(m.contains("Chưa có khóa"), "{m}"),
        r => panic!("{:?}", r.is_ok()),
    }
    assert_eq!(puts.load(Ordering::SeqCst), 0);
    // Không có gói nền: mật khẩu bị drop trong `prepare`, không trả lại. Thời gian suy khóa được log, chỉ kèm mã gói.
    let (unlock, logs) = capture_logs(|| order.job.prepare(order.password.take()).unwrap());
    assert!(unlock.is_none());
    assert_argon2_line(&logs, "package key derived", &m.package_id, None, &pw);
    match order.job.pack(&mut CountSink(puts.clone())) {
        Err(SendError::Fatal(m)) => {
            assert!(m.contains("mã hóa qua mạng") && !m.contains(&pw), "{m}")
        }
        Err(SendError::Sink(e)) => panic!("thử lại mãi: {e}"),
        r => panic!("{:?}", r.is_ok()),
    }
    assert!(puts.load(Ordering::SeqCst) > 0, "đã ghi khối mã hóa");

    let out = l.root.join("nhan");
    let mut sink = FileSink::create(&out, &m.package_id).unwrap();
    assert!(order.job.pack(&mut sink).is_ok());
    let blob = fs::read(out.join(&m.package_id).join("manifest.json")).unwrap();
    assert!(is_encrypted_blob(&blob));
    let mut src = FileSource::open(&out, &m.package_id).unwrap();
    let key = tos_package::unlock(&mut src, &Password::for_unlock(pw.clone())).unwrap();
    let (got, _) = PackageReader::open_encrypted(src, &key).unwrap();
    assert_eq!(got.items.len(), m.items.len());
}

/// ADR 0016 mục 6 (P6-1b): `start` máy nguồn kiểm gửi trước/bàn giao trước khi lấy bản quét. Danh sách gói nền lấy từ
/// transport (`PairingEvent::TargetInfo::bases`), không từ JSON `info` của máy kia. Sai → `BadRequest`, bản quét còn
/// nguyên; đúng → giao việc gửi với gói nền chờ `fetch`.
#[test]
fn source_start_checks_presync_and_base() {
    let pw = test_password();
    let mut l = lab();
    let replies = source_lab(&mut l);
    let m = scan_done(&mut l, &replies);
    ok(
        &mut l.agent,
        Call::Pair {
            role: Role::Source,
            peer: Some("may-moi".into()),
        },
    );
    let g = l.agent.generation;
    assert!(l.agent.pairing_event(
        g,
        PairingEvent::Paired {
            peer: "may-moi".into()
        }
    ));
    let candidate = |id: &str| tos_ipc::BaseCandidate {
        package_id: id.into(),
        created_unix: 1_700_000_000,
        source_hostname: String::new(),
    };
    // JSON của máy kia tự khai một gói nền: không tính.
    let info = TargetInfo {
        drives: vec![],
        program_files_drive: 'C',
        program_files_x86_drive: 'C',
        program_data_drive: 'C',
        profiles_drive: 'C',
        journal_drive: 'C',
        base_candidates: vec![candidate("goi-gia")],
    };
    l.agent.pairing_event(
        g,
        PairingEvent::TargetInfo {
            info: serde_json::to_vec(&info).unwrap(),
            bases: vec![candidate("goi-truoc")],
        },
    );
    match ok(&mut l.agent, Call::TargetInfo) {
        Reply::TargetInfo(t) => assert_eq!(t.base_candidates, [candidate("goi-truoc")]),
        r => panic!("{r:?}"),
    }
    ok(
        &mut l.agent,
        Call::SetPlan {
            plan: Plan {
                package_id: m.package_id.clone(),
                selected: m.items.iter().map(|i| i.id).collect(),
                user_map: vec![],
                apps: vec![],
                on_conflict: ConflictPolicy::default(),
            },
        },
    );
    let start = |base: Option<&str>, presync: bool, password: Option<&str>| {
        Call::Start(Some(StartOptions {
            base: base.map(Into::into),
            presync,
            password: password.map(|p| Secret::new(p.to_owned())),
        }))
    };
    for (call, want) in [
        (
            start(Some("goi-truoc"), true, Some(&pw)),
            "Không gửi trước và bàn giao",
        ),
        (start(None, true, None), "phải mã hóa"),
        (start(Some("goi-truoc"), false, None), "cần đúng mật khẩu"),
        (start(Some("goi-gia"), false, Some(&pw)), "không cho dùng"),
        (start(Some("goi-khac"), false, Some(&pw)), "không cho dùng"),
    ] {
        let e = fails(&mut l.agent, call);
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(e.message.contains(want), "{want}: {}", e.message);
        assert!(!e.message.contains(&pw));
        assert!(!l.agent.source_sending(), "bản quét còn nguyên");
    }
    // Không phân biệt hoa thường; mật khẩu chưa dùng tới lúc này (Argon2 chạy ở phía mạng).
    ok(&mut l.agent, start(Some("GOI-TRUOC"), false, Some(&pw)));
    assert!(l.agent.source_sending());
    let order = l
        .pairing
        .1
        .lock()
        .unwrap()
        .take()
        .expect("đã giao việc gửi");
    assert_eq!(order.package_id, m.package_id);
    assert_eq!(order.job.pending_base(), Some("GOI-TRUOC"));
    assert_eq!(order.job.incremental(), None);
    let mut order = order;
    while l.events.try_recv().is_ok() {}
    // Còn gói nền chờ mở: mật khẩu trả lại dưới dạng `BaseUnlock` (dùng một lần).
    let unlock = order.job.prepare(order.password.take()).unwrap();
    assert!(unlock.is_some());
    // Blob vượt trần `MAX_METADATA_BLOB`: không dùng được, không giải mã (không chạy Argon2), một câu cố định.
    let big = vec![b' '; tos_package::MAX_METADATA_BLOB + 1];
    assert!(!order.job.take_base(big, b"{}".to_vec(), unlock));
    assert_eq!(order.job.pending_base(), None);
    assert_eq!(order.job.incremental(), None);
    let warnings: Vec<_> = l.events.try_iter().collect();
    assert_eq!(
        warnings,
        [Event::Warning {
            message: source::BASE_UNUSABLE.into()
        }]
    );
    let (send, apply) = order.job.bytes();
    assert_eq!(send, apply, "gói đầy đủ: byte truyền = byte áp");
}

/// Điều kiện bảo mật P6-1b (lead chính): việc gửi không có trường mật khẩu. Liệt kê đủ trường theo kiểu: thêm một
/// trường (ví dụ `Password`, `String` chứa mật khẩu) là lỗi biên dịch ở đây.
#[test]
fn outgoing_holds_no_password() {
    fn fields(o: source::Outgoing) {
        let source::Outgoing {
            prep: _,
            emit: _,
            ctrl: _,
            encrypted: _,
            key,
            chosen,
            base,
        } = o;
        let _: Option<tos_package::PackageKey> = key;
        let _: Option<String> = chosen; // mã gói nền người dùng chọn, không phải mật khẩu
        let _: Option<(String, tos_package::BaseInput)> = base;
    }
    let _ = fields;
}

mod drive_tests;
mod log_tests;
mod received_tests;

/// CP-7 (ADR 0018 mục 9): gốc dữ liệu có sẵn với ACL kế thừa (bản thử trước CP-7, hay user tạo sẵn) → lệnh máy đích
/// đầu tiên trả `DataDirUntrusted` với đúng câu cố định, không đường dẫn; không tạo mục con, không mở nhật ký.
#[test]
fn untrusted_data_dir_is_refused_with_its_own_code() {
    let mut l = lab();
    l.machine
        .fs
        .real_root
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let data = l.root.join("data");
    fs::create_dir(&data).unwrap();
    let e = fails(
        &mut l.agent,
        Call::Pair {
            role: Role::Target,
            peer: None,
        },
    );
    assert_eq!(e.code, ErrorCode::DataDirUntrusted, "{e:?}");
    assert_eq!(e.message, tos_model::DATA_DIR_UNTRUSTED);
    assert!(
        fs::read_dir(&data).unwrap().next().is_none(),
        "không tạo gì"
    );
}

/// Gốc mới qua `WinFs` thật: tạo đủ sáu mục con, lệnh máy đích chạy tiếp.
#[test]
fn new_data_dir_is_created_by_real_fs() {
    let mut l = lab();
    l.machine
        .fs
        .real_root
        .store(true, std::sync::atomic::Ordering::SeqCst);
    ok(
        &mut l.agent,
        Call::Pair {
            role: Role::Target,
            peer: None,
        },
    );
    for c in tos_core::DATA_CHILDREN {
        assert!(l.root.join("data").join(c).is_dir(), "{c}");
    }
}

/// Chốt C3: bước tầng B của user hoàn tác qua phiên mà lỗi (không có GUI của đúng user, GUI trả lỗi, phiên đóng giữa
/// chừng, lệnh dừng) → `UndoBlocked` giữ đúng `install_dir` của bản ghi, lý do không kèm SID; bước phiên loại khác giữ
/// lỗi cũ.
#[test]
fn tier_b_session_undo_errors_keep_install_dir() {
    let tasks = Mutex::new(Tasks {
        open: BTreeMap::new(),
        next: 0,
        backups: None,
    });
    let emit: Emit = Arc::new(|_| {});
    let ctrl = Control::default();
    let user = Sid(NEW.into());
    let dir = r"C:\Program Files\Acme";
    let step = |owner: &str| JournalEntry {
        owner: owner.into(),
        user: Some(user.clone()),
        action: JournalAction::Setting {
            kind: SettingKind::Shortcut,
            name: "x".into(),
            undo: serde_json::json!({ "root": "start_menu", "install_dir": dir }),
        },
    };
    let su = |gui: Option<&'static Sid>, name: &'static str| SessionUndo {
        name,
        owner: "shortcut",
        tasks: &tasks,
        emit: &emit,
        gui_user: gui,
        ctrl: &ctrl,
    };
    let blocked = |r: Result<(), ModelError>| match r {
        Err(ModelError::UndoBlocked { reason, keep }) => {
            assert!(!reason.contains(NEW), "{reason}");
            assert_eq!(keep, vec![PathBuf::from(dir)]);
        }
        other => panic!("cần UndoBlocked, có {other:?}"),
    };
    // Không có GUI của user đó.
    blocked(su(None, "session:shortcut").undo(&step("session:shortcut")));
    blocked(su(None, "session:class_registration").undo(&step("session:class_registration")));
    // Loại khác: lỗi cũ (kèm tài khoản), không giữ gì.
    assert!(matches!(
        su(None, "session:certificate").undo(&step("session:certificate")),
        Err(ModelError::Other(_))
    ));
    static GUI: std::sync::LazyLock<Sid> = std::sync::LazyLock::new(|| Sid(NEW.into()));
    // GUI trả lỗi; phiên đóng giữa chừng (task đóng, không kết quả).
    for answer in [Some("lỗi applier giả"), None] {
        std::thread::scope(|sc| {
            sc.spawn(|| {
                loop {
                    let mut t = lock(&tasks);
                    if let Some(id) = t.open.keys().next().copied() {
                        let task = t.close(id).unwrap();
                        if let Some(m) = answer {
                            task.reply
                                .unwrap()
                                .send(UserTaskOutcome::Failed { message: m.into() })
                                .unwrap();
                        }
                        break;
                    }
                    drop(t);
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            blocked(su(Some(&GUI), "session:shortcut").undo(&step("session:shortcut")));
        });
    }
    // Lệnh dừng.
    ctrl.cancel.store(true, Ordering::Release);
    blocked(su(Some(&GUI), "session:class_registration").undo(&step("session:class_registration")));
    assert!(lock(&tasks).open.is_empty());
}

/// Chốt C3: bước tầng B của user thiếu `install_dir` (hay rỗng) → journal hỏng, không hoàn tác gì; loại khác không xét.
#[test]
fn tier_b_session_step_without_install_dir_is_broken() {
    let step = |owner: &str, undo: serde_json::Value| JournalEntry {
        owner: owner.into(),
        user: None,
        action: JournalAction::Setting {
            kind: SettingKind::Shortcut,
            name: "x".into(),
            undo,
        },
    };
    let ok = step(
        "session:shortcut",
        serde_json::json!({ "install_dir": r"C:\A" }),
    );
    assert!(!broken_session_step(std::slice::from_ref(&ok)));
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "install_dir": "" }),
    ] {
        for owner in TIER_B_SESSION {
            assert!(broken_session_step(&[ok.clone(), step(owner, bad.clone())]));
        }
        assert!(!broken_session_step(&[step(
            "session:certificate",
            bad.clone()
        )]));
        assert!(!broken_session_step(&[step("shortcut", bad)]));
    }
}
