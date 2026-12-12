//! Test kế hoạch theo app trên máy đích (PR C2; ADR 0014 mục 7, 2.2a, 2.9): `plan_with` với
//! `DestProbe` giả. Thuần, chạy mọi nền.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use tos_model::{
    AppChoice, AppId, AppRecord, AppStrategy, Arch, CheckCode, CheckSeverity, ConflictPolicy,
    DirItem, FileItem, InstallTree, Item, ItemId, ItemKind, LogicalPath, MachineInfo, Manifest,
    PathRoot, Plan, RunContext, SCHEMA_VERSION, SettingItem, SettingKind, Sid, Tier, UserMapping,
    UserProfile,
};

use tos_model::name::strict_key;

use super::{
    AppPlan, BLOCK_COMPONENT, BLOCK_DIR_EXISTS, BLOCK_INSTALLED, BLOCK_NO_TREE, BLOCK_PROBE,
    ELEVATED_ACL, PackageOrigin, arch_runs_on,
};
use crate::planner::{
    DestProbe, Job, TargetMachine, TargetUser, UninstallName, plan as plan_no_probe, plan_with,
};

const OLD: &str = "S-1-5-21-1-2-3-1001";
const NEW: &str = "S-1-5-21-9-8-7-1001";
const PF: &str = r"C:\Program Files";

/// Bản dò giả: mặc định máy đích trống, dò được mọi thứ.
#[derive(Default)]
struct Probe {
    uninstall: Option<Result<Vec<UninstallName>, String>>,
    uninstall_calls: Cell<usize>,
    /// Đường dẫn đã có (khóa `strict_key`).
    existing: BTreeSet<String>,
    exists_err: bool,
    /// Tên thành phần (service/task/gốc Classes) đã có.
    components: BTreeSet<String>,
    component_err: bool,
    /// SID truyền vào `component_exists` cho từng tên.
    component_users: RefCell<Vec<(String, Option<Sid>)>>,
    /// SDDL không đạt khi chứa chuỗi này (mặc định: mọi SDDL đạt).
    weak_marker: Option<String>,
    sddl_seen: RefCell<Vec<String>>,
}

impl DestProbe for Probe {
    fn size(&self, _: &Path) -> Result<Option<u64>, String> {
        Ok(None)
    }
    fn locked_by(&self, _: &[PathBuf]) -> Result<Vec<String>, String> {
        Ok(vec![])
    }
    fn uninstall_names(&self, _: &[TargetUser]) -> Result<Vec<UninstallName>, String> {
        self.uninstall_calls.set(self.uninstall_calls.get() + 1);
        self.uninstall.clone().unwrap_or(Ok(vec![]))
    }
    fn exists(&self, path: &Path) -> Result<bool, String> {
        if self.exists_err {
            return Err("giả".into());
        }
        // `LogicalPath::resolve` nối bằng dấu của nền (`/` trên Linux).
        let p = strict_key(&path.to_string_lossy().replace('/', "\\"));
        Ok(self.existing.contains(&p))
    }
    fn component_exists(&self, item: &SettingItem, user: Option<&Sid>) -> Result<bool, String> {
        self.component_users
            .borrow_mut()
            .push((item.name.clone(), user.cloned()));
        if self.component_err {
            return Err("giả".into());
        }
        Ok(self.components.contains(&item.name))
    }
    fn runs_elevated(&self, item: &SettingItem) -> bool {
        item.kind != SettingKind::Shortcut
    }
    fn sddl_secure(&self, sddl: &str) -> bool {
        self.sddl_seen.borrow_mut().push(sddl.to_string());
        !self.weak_marker.as_ref().is_some_and(|m| sddl.contains(m))
    }
}

/// Bản dò chỉ có hai phương thức bắt buộc: mọi phương thức dò app dùng mặc định (từ chối).
struct BareProbe;

impl DestProbe for BareProbe {
    fn size(&self, _: &Path) -> Result<Option<u64>, String> {
        Ok(None)
    }
    fn locked_by(&self, _: &[PathBuf]) -> Result<Vec<String>, String> {
        Ok(vec![])
    }
}

fn lp(rel: &str) -> LogicalPath {
    LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
}

fn item(id: u64, kind: ItemKind) -> Item {
    Item {
        id: ItemId(id),
        group: "Acme".into(),
        context: RunContext::Admin,
        owner: None,
        kind,
    }
}

fn dir(id: u64, rel: &str, sddl: Option<&str>) -> Item {
    item(
        id,
        ItemKind::Directory(DirItem {
            path: lp(rel),
            attributes: 0x10,
            sddl: sddl.map(Into::into),
        }),
    )
}

fn file(id: u64, rel: &str, sddl: Option<&str>) -> Item {
    item(
        id,
        ItemKind::File(FileItem {
            path: lp(rel),
            size: 10,
            attributes: 0x20,
            created_ft: 0,
            modified_ft: 0,
            sddl: sddl.map(Into::into),
            alt_streams: vec![],
            blake3: None,
        }),
    )
}

fn setting(id: u64, kind: SettingKind, name: &str) -> Item {
    item(
        id,
        ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload: serde_json::json!({}),
            streams: vec![],
        }),
    )
}

/// Mục dữ liệu của user `OLD` (để `sid_map` có `OLD → NEW`).
fn user_data(id: u64) -> Item {
    Item {
        id: ItemId(id),
        group: "Tài liệu".into(),
        context: RunContext::Admin,
        owner: Some(Sid(OLD.into())),
        kind: ItemKind::Directory(DirItem {
            path: LogicalPath::new(PathRoot::Profile(Sid(OLD.into())), "Documents").unwrap(),
            attributes: 0x10,
            sddl: None,
        }),
    }
}

fn record(id: u64, name: &str, dir_rel: &str, components: &[u64]) -> AppRecord {
    AppRecord {
        id: AppId(id),
        name: name.into(),
        version: None,
        publisher: Some("Acme Corp".into()),
        install_dir: Some(lp(dir_rel)),
        sources: vec![],
        winget_id: None,
        tier: Tier::Yellow,
        reasons: vec![],
        strategy: AppStrategy::CopyWhole,
        components: components.iter().copied().map(ItemId).collect(),
        scope: None,
        arch: Some(Arch::X64),
        winget_match: None,
        rule: None,
        guessed: vec![],
        sensitive: vec![],
        blocks: vec![],
        notes: vec![],
        runtimes: vec![],
        main_exe: Some(lp(&format!(r"{dir_rel}\app.exe"))),
        install_tree: InstallTree { files: 1, dirs: 1 },
    }
}

fn machine(arch: Arch) -> MachineInfo {
    MachineInfo {
        hostname: "MAY".into(),
        os_product: "Windows 11 Pro".into(),
        os_build: 26100,
        os_display_version: "24H2".into(),
        arch,
        locale: "vi-VN".into(),
    }
}

/// App 1 "Acme" (`Program Files\Acme`): thư mục 1, exe 2, service 3, lối tắt 4, dữ liệu 5 (dùng chung
/// với app 2 "Beta" ở `Program Files\Beta`: thư mục 6, exe 7). Mục 8 là dữ liệu của user `OLD`.
fn fixture() -> (Manifest, Plan, TargetMachine) {
    let items = vec![
        user_data(8),
        setting(4, SettingKind::Shortcut, r"Acme\Acme.lnk"),
        setting(3, SettingKind::Service, "AcmeSvc"),
        file(2, r"Acme\app.exe", None),
        dir(1, "Acme", None),
        file(5, r"Common\shared.dat", None),
        dir(6, "Beta", None),
        file(7, r"Beta\app.exe", None),
    ];
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: "goi".into(),
        created_unix: 0,
        source: machine(Arch::X64),
        users: vec![UserProfile {
            sid: Sid(OLD.into()),
            account: r"MAYCU\an".into(),
            profile_dir: r"C:\Users\an".into(),
            is_domain: false,
        }],
        items,
        apps: vec![
            record(1, "Acme", "Acme", &[1, 2, 3, 4, 5]),
            record(2, "Beta", "Beta", &[5, 6, 7]),
        ],
    };
    let plan = Plan {
        package_id: "goi".into(),
        selected: (1..=8).map(ItemId).collect(),
        user_map: vec![UserMapping {
            source: Sid(OLD.into()),
            target_account: r"MAYMOI\an".into(),
        }],
        apps: vec![
            choice(1, AppStrategy::CopyWhole),
            choice(2, AppStrategy::CopyWhole),
        ],
        on_conflict: ConflictPolicy::KeepBoth,
    };
    let target = TargetMachine {
        info: machine(Arch::X64),
        is_admin: true,
        users: vec![TargetUser {
            account: r"MAYMOI\an".into(),
            sid: Sid(NEW.into()),
            profile_dir: Some(r"C:\Users\an".into()),
        }],
        free_bytes: BTreeMap::from([('C', 100 << 30)]),
        program_files: PF.into(),
        program_files_x86: r"C:\Program Files (x86)".into(),
        program_data: r"C:\ProgramData".into(),
        protected_drives: BTreeSet::from(['C']),
        journal_drive: 'C',
        profiles_dir: r"C:\Users".into(),
        onedrive_folders: BTreeMap::new(),
        setting_space: BTreeMap::new(),
    };
    (manifest, plan, target)
}

fn choice(id: u64, strategy: AppStrategy) -> AppChoice {
    AppChoice {
        app: AppId(id),
        strategy,
        launch_check: true,
    }
}

fn run(m: &Manifest, p: &Plan, t: &TargetMachine, probe: &dyn DestProbe) -> Job {
    plan_with(m, p, t, 1 << 20, Some(probe))
}

fn app(job: &Job, id: u64) -> &AppPlan {
    job.apps.iter().find(|a| a.app == AppId(id)).unwrap()
}

/// (tiêu đề, nội dung) các kiểm `CopyBlocked`; luôn mức `Warning`.
fn copy_blocked(job: &Job) -> Vec<(String, String)> {
    job.checks
        .iter()
        .filter(|c| c.code == CheckCode::CopyBlocked)
        .map(|c| {
            assert_eq!(c.severity, CheckSeverity::Warning, "{c:?}");
            (c.title.clone(), c.detail.clone())
        })
        .collect()
}

/// Máy đích trống, dò được: không chặn; `AppPlan` chép đúng trường và thành phần theo thứ tự
/// `Job.items`; mục dữ liệu dùng chung của hai app chỉ có một lần trong `Job.items`.
#[test]
fn clean_target_plans_apps_in_job_order() {
    let (m, p, t) = fixture();
    let job = run(&m, &p, &t, &Probe::default());
    assert!(copy_blocked(&job).is_empty(), "{:?}", job.checks);
    let order: Vec<ItemId> = job.items.iter().map(|i| i.id).collect();
    let acme = app(&job, 1);
    assert_eq!(acme.blocked, None);
    assert_eq!(acme.elevated_blocked, None);
    assert_eq!(acme.strategy, AppStrategy::CopyWhole);
    assert_eq!(acme.install_dir, Some(lp("Acme")));
    assert_eq!(acme.main_exe, Some(lp(r"Acme\app.exe")));
    assert_eq!(acme.install_tree, InstallTree { files: 1, dirs: 1 });
    assert!(acme.launch_check);
    let expected: Vec<ItemId> = order
        .iter()
        .copied()
        .filter(|id| [1, 2, 3, 4, 5].contains(&id.0))
        .collect();
    assert_eq!(acme.items, expected);
    // Thư mục trước, rồi file, rồi cài đặt (thứ tự của `Job.items`, không theo manifest).
    assert_eq!(
        acme.items,
        [ItemId(1), ItemId(2), ItemId(5), ItemId(3), ItemId(4)]
    );
    assert_eq!(app(&job, 2).items, [ItemId(6), ItemId(5), ItemId(7)]);
    assert_eq!(order.iter().filter(|id| **id == ItemId(5)).count(), 1);
    assert!(matches!(job.origin, PackageOrigin::PlainFile));
}

/// Mục bỏ chọn không có trong `AppPlan.items`; app không có trong gói thì không có `AppPlan`.
#[test]
fn app_items_follow_selection() {
    let (m, mut p, t) = fixture();
    p.selected.retain(|id| *id != ItemId(4));
    p.apps.push(choice(99, AppStrategy::CopyWhole));
    let job = run(&m, &p, &t, &Probe::default());
    assert!(!app(&job, 1).items.contains(&ItemId(4)));
    assert_eq!(job.apps.len(), 2);
}

/// `PackageOrigin` mặc định `PlainFile`; planner luôn đặt `PlainFile` (bên mở gói đặt lại, C3).
#[test]
fn package_origin_defaults_to_plain_file() {
    assert!(matches!(PackageOrigin::default(), PackageOrigin::PlainFile));
    let (m, p, t) = fixture();
    assert!(matches!(
        plan_no_probe(&m, &p, &t, 1).origin,
        PackageOrigin::PlainFile
    ));
}

/// Sửa manifest/bản dò cho một ca chặn.
type Setup = Box<dyn Fn(&mut Manifest, &mut Probe)>;

/// Mỗi lý do chặn của máy đích (mục 7) ra đúng `blocked` và kiểm `CopyBlocked`; app còn lại không bị
/// chặn; dữ liệu vẫn trong `Job.items`.
#[test]
fn each_block_reason_sets_blocked_and_check() {
    let cases: Vec<(&str, Setup, &str)> = vec![
        (
            "kiến trúc",
            Box::new(|m, _| m.apps[0].arch = Some(Arch::Arm64)),
            "ứng dụng ARM64 không chạy được trên máy mới x64",
        ),
        (
            "đã cài (khóa Uninstall, không phân biệt hoa thường, bỏ khoảng trắng)",
            Box::new(|_, p| {
                p.uninstall = Some(Ok(vec![UninstallName {
                    name: "  ACME ".into(),
                    publisher: Some("acme corp".into()),
                }]))
            }),
            BLOCK_INSTALLED,
        ),
        (
            "thư mục cài đã có",
            Box::new(|_, p| {
                p.existing.insert(strict_key(&format!(r"{PF}\Acme")));
            }),
            BLOCK_DIR_EXISTS,
        ),
        (
            "service cùng tên",
            Box::new(|_, p| {
                p.components.insert("AcmeSvc".into());
            }),
            BLOCK_COMPONENT,
        ),
        (
            "gói cũ thiếu install_tree",
            Box::new(|m, _| m.apps[0].install_tree = InstallTree::default()),
            BLOCK_NO_TREE,
        ),
        (
            "thiếu install_dir",
            Box::new(|m, _| m.apps[0].install_dir = None),
            BLOCK_NO_TREE,
        ),
    ];
    for (what, set, reason) in cases {
        let (mut m, p, t) = fixture();
        let mut probe = Probe::default();
        set(&mut m, &mut probe);
        let job = run(&m, &p, &t, &probe);
        assert_eq!(app(&job, 1).blocked.as_deref(), Some(reason), "{what}");
        assert_eq!(app(&job, 2).blocked, None, "{what}");
        assert_eq!(
            copy_blocked(&job),
            [(
                "1 ứng dụng không chép nguyên khối được".to_string(),
                format!(
                    "Acme: {reason}. Chọn cài lại hoặc cài tay các ứng dụng này; dữ liệu đã chọn \
                     vẫn được chép."
                )
            )],
            "{what}"
        );
        assert!(job.can_start(), "{what}: chặn chép chỉ là cảnh báo");
        assert!(job.items.iter().any(|i| i.id == ItemId(5)), "{what}");
    }
}

/// Khóa Uninstall khác nhà phát hành không chặn; thiếu nhà phát hành ở cả hai phía là giống.
#[test]
fn uninstall_match_needs_name_and_publisher() {
    let (mut m, p, t) = fixture();
    let probe = Probe {
        uninstall: Some(Ok(vec![
            UninstallName {
                name: "Acme".into(),
                publisher: Some("Khác".into()),
            },
            UninstallName {
                name: "Beta".into(),
                publisher: None,
            },
        ])),
        ..Default::default()
    };
    m.apps[1].publisher = Some("  ".into());
    let job = run(&m, &p, &t, &probe);
    assert_eq!(app(&job, 1).blocked, None);
    assert_eq!(app(&job, 2).blocked.as_deref(), Some(BLOCK_INSTALLED));
    assert_eq!(probe.uninstall_calls.get(), 1, "đọc khóa Uninstall một lần");
}

/// Lỗi dò (hay không có bản dò, hay bản dò chỉ có phương thức mặc định) → chặn "không kiểm tra được
/// máy mới", không coi là "chưa có".
#[test]
fn probe_errors_block() {
    let errs: Vec<(&str, Probe)> = vec![
        (
            "Uninstall",
            Probe {
                uninstall: Some(Err("giả".into())),
                ..Default::default()
            },
        ),
        (
            "thư mục",
            Probe {
                exists_err: true,
                ..Default::default()
            },
        ),
        (
            "thành phần",
            Probe {
                component_err: true,
                ..Default::default()
            },
        ),
    ];
    let (m, p, t) = fixture();
    for (what, probe) in errs {
        let job = run(&m, &p, &t, &probe);
        assert_eq!(app(&job, 1).blocked.as_deref(), Some(BLOCK_PROBE), "{what}");
    }
    let job = run(&m, &p, &t, &BareProbe);
    assert_eq!(app(&job, 1).blocked.as_deref(), Some(BLOCK_PROBE));
    assert_eq!(app(&job, 2).blocked.as_deref(), Some(BLOCK_PROBE));
    let job = plan_no_probe(&m, &p, &t, 1);
    assert_eq!(app(&job, 1).blocked.as_deref(), Some(BLOCK_PROBE));
    assert_eq!(
        copy_blocked(&job)[0].0,
        "2 ứng dụng không chép nguyên khối được"
    );
}

/// Nhiều lý do: nối bằng "; ", không trùng.
#[test]
fn several_reasons_are_joined_once() {
    let (mut m, p, t) = fixture();
    m.apps[0].arch = Some(Arch::Arm64);
    let probe = Probe {
        exists_err: true,
        component_err: true,
        ..Default::default()
    };
    let job = run(&m, &p, &t, &probe);
    assert_eq!(
        app(&job, 1).blocked.as_deref(),
        Some(format!("ứng dụng ARM64 không chạy được trên máy mới x64; {BLOCK_PROBE}").as_str())
    );
}

/// Ma trận kiến trúc (mục 7): x86/x64 → ARM64 chạy được; ARM64 → x64 không; máy x86 chỉ x86.
#[test]
fn arch_matrix() {
    use Arch::*;
    for (app, target, ok) in [
        (X64, X64, true),
        (X86, X64, true),
        (Arm64, X64, false),
        (X64, Arm64, true),
        (X86, Arm64, true),
        (Arm64, Arm64, true),
        (X86, X86, true),
        (X64, X86, false),
        (Arm64, X86, false),
    ] {
        assert_eq!(arch_runs_on(app, target), ok, "{app:?} → {target:?}");
    }
    // Không biết kiến trúc (không có exe chính) → không chặn theo kiến trúc.
    let (mut m, p, mut t) = fixture();
    m.apps[0].arch = None;
    t.info.arch = Arch::X86;
    assert_eq!(app(&run(&m, &p, &t, &Probe::default()), 1).blocked, None);
}

/// Mục user dò trong hive của user đích đã ánh xạ; mục máy không kèm SID.
#[test]
fn user_components_probe_mapped_sid() {
    let (mut m, p, t) = fixture();
    let i = m.items.iter_mut().find(|i| i.id == ItemId(3)).unwrap();
    i.kind = setting(3, SettingKind::ClassRegistration, "AcmeClass").kind;
    i.context = RunContext::User;
    i.owner = Some(Sid(OLD.into()));
    m.items
        .push(setting(9, SettingKind::ScheduledTask, r"\Acme\Update"));
    m.apps[0].components.push(ItemId(9));
    let mut p = p;
    p.selected.push(ItemId(9));
    let probe = Probe::default();
    let job = run(&m, &p, &t, &probe);
    assert_eq!(app(&job, 1).blocked, None);
    let mut seen = probe.component_users.borrow().clone();
    seen.sort();
    assert_eq!(
        seen,
        [
            ("AcmeClass".to_string(), Some(Sid(NEW.into()))),
            (r"\Acme\Update".to_string(), None),
        ],
        "lối tắt không dò"
    );
}

/// ACL từ máy nguồn (mục 2.2a): app có phần chạy quyền cao mà SDDL (đã đổi SID theo `sid_map`) của
/// một mục dưới thư mục cài không đạt → `elevated_blocked`, không `blocked`, kiểm `CopyBlocked` riêng.
#[test]
fn weak_source_acl_blocks_only_elevated_parts() {
    let (mut m, p, t) = fixture();
    let weak = format!("O:BAG:SYD:(A;;FA;;;{OLD})");
    for i in &mut m.items {
        if let ItemKind::File(f) = &mut i.kind
            && f.path == lp(r"Acme\app.exe")
        {
            f.sddl = Some(weak.clone());
        }
    }
    let probe = Probe {
        weak_marker: Some(NEW.into()),
        ..Default::default()
    };
    let job = run(&m, &p, &t, &probe);
    let acme = app(&job, 1);
    assert_eq!(acme.blocked, None);
    assert_eq!(acme.elevated_blocked.as_deref(), Some(ELEVATED_ACL));
    assert_eq!(app(&job, 2).elevated_blocked, None);
    assert!(
        probe
            .sddl_seen
            .borrow()
            .iter()
            .any(|s| s.contains(NEW) && !s.contains(OLD)),
        "SDDL đổi SID trước khi kiểm: {:?}",
        probe.sddl_seen.borrow()
    );
    assert_eq!(
        copy_blocked(&job),
        [(
            "1 ứng dụng chép được nhưng dịch vụ, tác vụ chạy quyền cao phải làm tay".to_string(),
            format!(
                "Acme: {ELEVATED_ACL}. Tệp chương trình vẫn được chép; dịch vụ, tác vụ, đăng ký lớp \
                 chạy quyền cao thành việc làm tay trong báo cáo."
            )
        )]
    );
}

/// Mục dưới thư mục cài so **lỏng** theo NTFS: thư mục cài `ΑΣ`, tệp ACL yếu ghi `ασ\x.dll` (sigma giữa
/// từ, `to_lowercase` tách khỏi `ας`) vẫn thuộc cây → `elevated_blocked`.
#[test]
fn weak_acl_under_install_dir_matches_ntfs_case() {
    let (mut m, p, t) = fixture();
    m.apps[0].install_dir = Some(lp("ΑΣ"));
    m.items
        .push(file(20, r"ασ\x.dll", Some("O:BAG:SYD:(A;;FA;;;BU)")));
    let probe = Probe {
        weak_marker: Some(";BU)".into()),
        ..Default::default()
    };
    let job = run(&m, &p, &t, &probe);
    assert_eq!(app(&job, 1).blocked, None);
    assert_eq!(app(&job, 1).elevated_blocked.as_deref(), Some(ELEVATED_ACL));
}

/// Không có phần chạy quyền cao (chỉ lối tắt) thì ACL yếu không chặn; mục không mang SDDL không xét;
/// app đã bị chặn hẳn thì không tính `elevated_blocked`.
#[test]
fn weak_acl_without_elevated_parts_or_when_blocked() {
    let (mut m, mut p, t) = fixture();
    for i in &mut m.items {
        if let ItemKind::File(f) = &mut i.kind {
            f.sddl = Some("O:BAG:SYD:(A;;FA;;;BU)".into());
        }
    }
    let probe = Probe {
        weak_marker: Some(";BU)".into()),
        ..Default::default()
    };
    // App 2 không có cài đặt nào.
    let job = run(&m, &p, &t, &probe);
    assert_eq!(app(&job, 2).elevated_blocked, None);
    // App 1 bỏ service, chỉ còn lối tắt.
    p.selected.retain(|id| *id != ItemId(3));
    assert_eq!(app(&run(&m, &p, &t, &probe), 1).elevated_blocked, None);
    // App bị chặn hẳn.
    p.selected.push(ItemId(3));
    let mut probe = probe;
    probe.components.insert("AcmeSvc".into());
    let acme = run(&m, &p, &t, &probe).apps[0].clone();
    assert_eq!(acme.blocked.as_deref(), Some(BLOCK_COMPONENT));
    assert_eq!(acme.elevated_blocked, None);
}

/// App không chép nguyên khối: không dò, không chặn, không chạy thử. Công tắc chạy thử tắt, hay không
/// có exe chính → không chạy thử.
#[test]
fn only_copy_whole_apps_are_checked() {
    let (m, mut p, t) = fixture();
    p.apps = vec![
        choice(1, AppStrategy::Reinstall),
        choice(2, AppStrategy::Skip),
    ];
    let job = run(&m, &p, &t, &BareProbe);
    assert!(copy_blocked(&job).is_empty());
    for a in &job.apps {
        assert_eq!((a.blocked.as_ref(), a.launch_check), (None, false), "{a:?}");
    }
    let (mut m, mut p, t) = fixture();
    p.apps[0].launch_check = false;
    m.apps[1].main_exe = None;
    let job = run(&m, &p, &t, &Probe::default());
    assert!(!app(&job, 1).launch_check);
    assert!(!app(&job, 2).launch_check);
}
