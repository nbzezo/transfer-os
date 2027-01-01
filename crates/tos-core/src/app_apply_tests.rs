//! Test vòng áp theo app (PR C3a; ADR 0014 mục 2.10, 6, 8, 9): `route`, `run_apps`, `app_result` với `DestProbe` và
//! `AppHooks` giả. Thuần, chạy mọi nền.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use tos_model::{
    AppChoice, AppId, AppOutcome, AppRecord, AppStrategy, ApplyContext, ApplyPhase, Arch,
    ConflictPolicy, DirItem, FileItem, InstallTree, Item, ItemId, ItemKind, ItemResult, ItemStatus,
    LaunchOutcome, LogicalPath, MachineInfo, Manifest, ManualTask, PathRoot, Plan, RunContext,
    SCHEMA_VERSION, SettingItem, SettingKind, Tier,
};

use crate::app_apply::*;
use crate::planner::{DestProbe, Job, TargetMachine, TargetUser, UninstallName, plan_with};
use crate::tier_b::{
    ACTIVATE_FAILED, ADMIN_ONLY_IN_USER, AppPlan, NOT_ACTIVATED, NOT_SUPPORTED, PackageOrigin,
};

const PF: &str = r"C:\Program Files";
const RUN: &str = "0123456789abcdef0123456789abcdef";

/// Máy đích trống, dò được mọi thứ; class/service/task chạy quyền cao, lối tắt không.
#[derive(Default)]
struct Probe {
    /// Tên service → phụ thuộc (thiếu → `[]`).
    deps: BTreeMap<String, Vec<String>>,
    /// Service đã có trên máy đích (chữ thường).
    present: BTreeSet<String>,
    /// Service mà `service_exists` lỗi.
    exists_err: BTreeSet<String>,
}

impl DestProbe for Probe {
    fn size(&self, _: &Path) -> Result<Option<u64>, String> {
        Ok(None)
    }
    fn locked_by(&self, _: &[PathBuf]) -> Result<Vec<String>, String> {
        Ok(vec![])
    }
    fn uninstall_names(&self, _: &[TargetUser]) -> Result<Vec<UninstallName>, String> {
        Ok(vec![])
    }
    fn exists(&self, _: &Path) -> Result<bool, String> {
        Ok(false)
    }
    fn component_exists(
        &self,
        _: &SettingItem,
        _: Option<&tos_model::Sid>,
    ) -> Result<bool, String> {
        Ok(false)
    }
    fn runs_elevated(&self, item: &SettingItem) -> bool {
        item.kind != SettingKind::Shortcut
    }
    fn sddl_secure(&self, _: &str) -> bool {
        true
    }
    fn service_dependencies(&self, item: &SettingItem) -> Result<Vec<String>, String> {
        Ok(self.deps.get(&item.name).cloned().unwrap_or_default())
    }
    fn service_exists(&self, name: &str) -> Result<bool, String> {
        if self.exists_err.contains(name) {
            return Err("giả".into());
        }
        Ok(self.present.contains(name))
    }
    fn class_rank(&self, item: &SettingItem) -> Option<u8> {
        if item.name.starts_with('.') {
            Some(3)
        } else if item.name.starts_with("TypeLib") {
            Some(0)
        } else {
            Some(1)
        }
    }
}

fn lp(rel: &str) -> LogicalPath {
    LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
}

fn item(id: u64, kind: ItemKind) -> Item {
    Item {
        id: ItemId(id),
        group: "Ứng dụng".into(),
        context: RunContext::Admin,
        owner: None,
        kind,
    }
}

fn dir(id: u64, rel: &str) -> Item {
    item(
        id,
        ItemKind::Directory(DirItem {
            path: lp(rel),
            attributes: 0x10,
            sddl: None,
        }),
    )
}

fn file(id: u64, rel: &str) -> Item {
    item(
        id,
        ItemKind::File(FileItem {
            path: lp(rel),
            size: 10,
            attributes: 0x20,
            created_ft: 0,
            modified_ft: 0,
            sddl: None,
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

fn record(id: u64, name: &str, components: &[u64], tree: InstallTree) -> AppRecord {
    AppRecord {
        id: AppId(id),
        name: name.into(),
        version: None,
        publisher: None,
        install_dir: Some(lp(name)),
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
        main_exe: Some(lp(&format!(r"{name}\app.exe"))),
        install_tree: tree,
    }
}

fn machine() -> MachineInfo {
    MachineInfo {
        hostname: "MAY".into(),
        os_product: "Windows 11 Pro".into(),
        os_build: 26100,
        os_display_version: "24H2".into(),
        arch: Arch::X64,
        locale: "vi-VN".into(),
    }
}

const ONE: InstallTree = InstallTree { files: 1, dirs: 1 };

/// App 1 "Acme": thư mục 1, exe 2, service 3 "AcmeSvc" (phụ thuộc "BetaSvc"), lối tắt 4, class 10 ".acme",
/// class 11 "CLSID\{A}", task 12. App 2 "Beta": thư mục 6, exe 7, service 13 "BetaSvc".
fn fixture() -> (Manifest, Plan, TargetMachine, Probe) {
    let items = vec![
        dir(1, "Acme"),
        file(2, r"Acme\app.exe"),
        setting(3, SettingKind::Service, "AcmeSvc"),
        setting(4, SettingKind::Shortcut, r"Acme\Acme.lnk"),
        dir(6, "Beta"),
        file(7, r"Beta\app.exe"),
        setting(10, SettingKind::ClassRegistration, ".acme"),
        setting(11, SettingKind::ClassRegistration, r"CLSID\{A}"),
        setting(12, SettingKind::ScheduledTask, r"\Acme\Update"),
        setting(13, SettingKind::Service, "BetaSvc"),
    ];
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: "goi".into(),
        created_unix: 0,
        source: machine(),
        users: vec![],
        items,
        apps: vec![
            record(1, "Acme", &[1, 2, 3, 4, 10, 11, 12], ONE),
            record(2, "Beta", &[6, 7, 13], ONE),
        ],
    };
    let plan = Plan {
        package_id: "goi".into(),
        selected: [1, 2, 3, 4, 6, 7, 10, 11, 12, 13]
            .into_iter()
            .map(ItemId)
            .collect(),
        user_map: vec![],
        apps: vec![choice(1), choice(2)],
        on_conflict: ConflictPolicy::KeepBoth,
    };
    let target = TargetMachine {
        info: machine(),
        is_admin: true,
        users: vec![],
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
    let probe = Probe {
        deps: BTreeMap::from([("AcmeSvc".into(), vec!["BetaSvc".into()])]),
        ..Probe::default()
    };
    (manifest, plan, target, probe)
}

fn choice(id: u64) -> AppChoice {
    AppChoice {
        app: AppId(id),
        strategy: AppStrategy::CopyWhole,
        launch_check: true,
    }
}

/// Kế hoạch như bên áp đặt: `run_id`, gói có mật khẩu (trừ khi test đổi).
fn planned(m: &Manifest, p: &Plan, t: &TargetMachine, probe: &Probe) -> Job {
    let mut job = plan_with(m, p, t, 1 << 20, Some(probe));
    assert!(job.can_start(), "{:?}", job.checks);
    job.ctx.run_id = RUN.into();
    job.origin = PackageOrigin::EncryptedFile;
    job
}

/// `AppHooks` giả: ghi nhật ký, kết quả theo bảng (mặc định `Done`).
struct Hooks {
    log: Vec<String>,
    create: BTreeMap<ItemId, ItemStatus>,
    activate: BTreeMap<ItemId, ItemStatus>,
    ctxs: BTreeMap<ItemId, ApplyContext>,
    secure: bool,
    acl: Vec<String>,
    launch: LaunchRun,
    launched: Vec<(AppId, String)>,
    /// Dừng khi nhật ký đủ chừng này dòng.
    cancel_at: Option<usize>,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            log: vec![],
            create: BTreeMap::new(),
            activate: BTreeMap::new(),
            ctxs: BTreeMap::new(),
            secure: true,
            acl: vec![],
            launch: LaunchRun::Ran(LaunchOutcome::Running),
            launched: vec![],
            cancel_at: None,
        }
    }
}

fn status_result(item: &Item, status: ItemStatus) -> ItemResult {
    ItemResult {
        id: item.id,
        status,
        message: Some(format!("giả {}", item.id.0)),
    }
}

impl AppHooks for Hooks {
    fn cancelled(&self) -> bool {
        self.cancel_at.is_some_and(|n| self.log.len() >= n)
    }
    fn create(&mut self, item: &Item, ctx: &ApplyContext) -> ItemResult {
        assert_eq!(ctx.phase, ApplyPhase::Create);
        self.log.push(format!("tạo {}", item.id.0));
        self.ctxs.insert(item.id, ctx.clone());
        status_result(
            item,
            *self.create.get(&item.id).unwrap_or(&ItemStatus::Done),
        )
    }
    fn activate(&mut self, item: &Item, ctx: &ApplyContext) -> ItemResult {
        assert_eq!(ctx.phase, ApplyPhase::Activate);
        self.log.push(format!("bật {}", item.id.0));
        status_result(
            item,
            *self.activate.get(&item.id).unwrap_or(&ItemStatus::Done),
        )
    }
    fn tree_secure(&mut self, install_dir: &Path) -> bool {
        self.acl.push(install_dir.to_string_lossy().into_owned());
        self.secure
    }
    fn launch(&mut self, app: &AppPlan, exe: &Path) -> LaunchRun {
        self.launched
            .push((app.app, exe.to_string_lossy().replace('/', "\\")));
        self.launch.clone()
    }
}

/// Như nơi gọi: định tuyến, vòng chính (mục không tầng B → `main` hoặc `Done`), rồi `run_apps`.
fn apply(
    job: &Job,
    m: &Manifest,
    main: &BTreeMap<ItemId, ItemStatus>,
    h: &mut Hooks,
) -> (BTreeMap<ItemId, ItemResult>, AppsDone) {
    let mut results = BTreeMap::new();
    for item in &job.items {
        match route(job, item) {
            Route::Apply => {
                let s = *main.get(&item.id).unwrap_or(&ItemStatus::Done);
                results.insert(item.id, status_result(item, s));
            }
            Route::Done(r) => {
                results.insert(item.id, r);
            }
            Route::Defer => {}
        }
    }
    let done = run_apps(job, m, &mut results, h);
    (results, done)
}

fn st(results: &BTreeMap<ItemId, ItemResult>, id: u64) -> (ItemStatus, String) {
    let r = &results[&ItemId(id)];
    (r.status, r.message.clone().unwrap_or_default())
}

fn outcome(done: &AppsDone, id: u64) -> AppOutcome {
    done.apps
        .iter()
        .find(|a| a.app == AppId(id))
        .unwrap()
        .outcome
}

fn titles(done: &AppsDone) -> Vec<&str> {
    done.manual_tasks.iter().map(|t| t.title.as_str()).collect()
}

#[test]
fn full_run_creates_globally_then_activates_then_launches() {
    let (m, p, t, probe) = fixture();
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    let (results, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    // Class của Acme (clsid trước file_ext) → service theo topo chung (BetaSvc của app sau trước AcmeSvc) → task → lối
    // tắt; rồi bật service theo topo, task.
    assert_eq!(
        h.log,
        [
            "tạo 11", "tạo 10", "tạo 13", "tạo 3", "tạo 12", "tạo 4", "bật 13", "bật 3", "bật 12"
        ]
    );
    // ACL kiểm mới một lần mỗi app có phần chạy quyền cao, trước lần bật đầu tiên.
    assert_eq!(h.acl.len(), 2, "{:?}", h.acl);
    for id in [3, 4, 10, 11, 12, 13] {
        assert_eq!(st(&results, id).0, ItemStatus::Done, "{id}");
    }
    // Ngữ cảnh theo app: thư mục cài và file đã chép của đúng app đó.
    let acme = &h.ctxs[&ItemId(3)];
    assert_eq!(acme.install_dir.as_deref(), Some(r"C:\Program Files\Acme"));
    assert_eq!(
        acme.app_files.iter().collect::<Vec<_>>(),
        [r"C:\Program Files\Acme\app.exe"]
    );
    assert_eq!(acme.run_id, RUN);
    assert_eq!(acme.package_id, "goi");
    let beta = &h.ctxs[&ItemId(13)];
    assert_eq!(beta.install_dir.as_deref(), Some(r"C:\Program Files\Beta"));
    assert_eq!(
        beta.app_files.iter().collect::<Vec<_>>(),
        [r"C:\Program Files\Beta\app.exe"]
    );
    assert_eq!(
        h.launched,
        [
            (AppId(1), r"C:\Program Files\Acme\app.exe".to_string()),
            (AppId(2), r"C:\Program Files\Beta\app.exe".to_string())
        ]
    );
    assert_eq!(outcome(&done, 1), AppOutcome::Copied);
    assert_eq!(outcome(&done, 2), AppOutcome::Copied);
    assert!(
        done.apps
            .iter()
            .all(|a| a.launch == Some(LaunchOutcome::Running))
    );
    // `.acme` đã đăng ký → chọn ứng dụng mặc định; chạy thử đạt → không có việc "Kiểm tra".
    assert_eq!(titles(&done), ["Chọn ứng dụng mặc định"]);
}

#[test]
fn reversed_app_order_keeps_service_topo() {
    let (m, mut p, t, probe) = fixture();
    p.apps.reverse();
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    apply(&job, &m, &BTreeMap::new(), &mut h);
    let pos = |s: &str| h.log.iter().position(|l| l == s).unwrap();
    assert!(pos("tạo 13") < pos("tạo 3"), "{:?}", h.log);
    assert!(pos("bật 13") < pos("bật 3"), "{:?}", h.log);
    assert!(
        pos("tạo 3") < pos("bật 13"),
        "pha tạo xong mới bật: {:?}",
        h.log
    );
}

#[test]
fn gate_closed_skips_tier_b_and_marks_copied_partly() {
    let (m, p, t, probe) = fixture();
    let job = planned(&m, &p, &t, &probe);
    // Exe của Acme chép lỗi → cổng đóng.
    let main = BTreeMap::from([(ItemId(2), ItemStatus::Failed)]);
    let mut h = Hooks::default();
    let (results, done) = apply(&job, &m, &main, &mut h);
    for id in [3, 4, 10, 11, 12] {
        assert_eq!(
            st(&results, id),
            (ItemStatus::Skipped, GATE_CLOSED.into()),
            "{id}"
        );
    }
    assert!(h.log.iter().all(|l| l.ends_with(" 13")), "{:?}", h.log);
    assert_eq!(outcome(&done, 1), AppOutcome::CopiedPartly);
    assert_eq!(outcome(&done, 2), AppOutcome::Copied);
    let acme = done.apps.iter().find(|a| a.app == AppId(1)).unwrap();
    assert_eq!(acme.message.as_deref(), Some(GATE_CLOSED));
    assert_eq!(acme.launch, None);
}

#[test]
fn gate_needs_exact_install_tree_count() {
    let (mut m, p, t, probe) = fixture();
    // Máy nguồn có 2 file trong cây, gói này chỉ có 1 (gói thu hẹp hay gói tăng dần).
    m.apps[0].install_tree = InstallTree { files: 2, dirs: 1 };
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(st(&results, 3).0, ItemStatus::Skipped);
    // Bỏ chọn một mục trong cây cũng đóng cổng (không có kết quả).
    let (m, mut p, t, probe) = fixture();
    p.selected.retain(|i| *i != ItemId(2));
    let mut j = plan_with(&m, &p, &t, 1 << 20, Some(&probe));
    j.ctx.run_id = RUN.into();
    j.origin = PackageOrigin::EncryptedFile;
    let (results, _) = apply(&j, &m, &BTreeMap::new(), &mut Hooks::default());
    assert_eq!(st(&results, 3).0, ItemStatus::Skipped);
}

#[test]
fn plain_file_makes_elevated_parts_manual_but_shortcut_applies() {
    let (m, p, t, probe) = fixture();
    let mut job = planned(&m, &p, &t, &probe);
    job.origin = PackageOrigin::PlainFile;
    let mut h = Hooks::default();
    let (results, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    for id in [3, 10, 11, 12, 13] {
        assert_eq!(
            st(&results, id),
            (ItemStatus::Manual, PLAIN_ELEVATED.into()),
            "{id}"
        );
    }
    assert_eq!(h.log, ["tạo 4"]);
    assert_eq!(st(&results, 4).0, ItemStatus::Done);
    assert!(h.acl.is_empty());
    assert_eq!(outcome(&done, 1), AppOutcome::CopiedPartly);
}

#[test]
fn weak_source_acl_makes_elevated_parts_manual() {
    let (m, p, t, probe) = fixture();
    let mut job = planned(&m, &p, &t, &probe);
    job.apps[0].elevated_blocked = Some("x".into());
    let mut h = Hooks::default();
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut h);
    for id in [3, 10, 11, 12] {
        assert_eq!(
            st(&results, id),
            (ItemStatus::Manual, ELEVATED_MANUAL.into()),
            "{id}"
        );
    }
    assert_eq!(st(&results, 4).0, ItemStatus::Done);
    assert_eq!(st(&results, 13).0, ItemStatus::Done);
}

#[test]
fn blocked_app_skips_components_and_asks_reinstall() {
    let (m, p, t, probe) = fixture();
    let mut job = planned(&m, &p, &t, &probe);
    job.apps[0].blocked = Some("máy mới đã cài ứng dụng này".into());
    let mut h = Hooks::default();
    let (results, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    let (s, msg) = st(&results, 3);
    assert_eq!(s, ItemStatus::Skipped);
    assert!(msg.starts_with(BLOCKED), "{msg}");
    assert!(h.log.iter().all(|l| l.ends_with(" 13")), "{:?}", h.log);
    assert_eq!(outcome(&done, 1), AppOutcome::Manual);
    assert!(
        titles(&done).contains(&"Cài lại Acme"),
        "{:?}",
        titles(&done)
    );
}

#[test]
fn failed_fresh_acl_leaves_services_and_tasks_off() {
    let (m, p, t, probe) = fixture();
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks {
        secure: false,
        ..Hooks::default()
    };
    let (results, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert!(h.log.iter().all(|l| l.starts_with("tạo")), "{:?}", h.log);
    for id in [3, 12, 13] {
        let (s, msg) = st(&results, id);
        assert_eq!(s, ItemStatus::Manual, "{id}");
        assert!(msg.contains(NOT_ACTIVATED), "{msg}");
    }
    assert_eq!(st(&results, 10).0, ItemStatus::Done);
    assert_eq!(outcome(&done, 1), AppOutcome::CopiedPartly);
}

#[test]
fn activate_failure_is_failed_and_dependents_stay_off() {
    let (m, p, t, probe) = fixture();
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks {
        activate: BTreeMap::from([(ItemId(13), ItemStatus::Failed)]),
        ..Hooks::default()
    };
    let (results, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    let (s, msg) = st(&results, 13);
    assert_eq!(s, ItemStatus::Failed);
    assert!(msg.contains(ACTIVATE_FAILED), "{msg}");
    // AcmeSvc phụ thuộc BetaSvc chưa bật → không bật (không gọi applier); task của Acme vẫn bật.
    assert!(!h.log.contains(&"bật 3".to_string()), "{:?}", h.log);
    assert!(h.log.contains(&"bật 12".to_string()), "{:?}", h.log);
    assert!(st(&results, 3).1.contains(NOT_ACTIVATED));
    assert_eq!(outcome(&done, 2), AppOutcome::CopiedPartly);
    assert_eq!(outcome(&done, 1), AppOutcome::CopiedPartly);
}

#[test]
fn service_dependency_rules() {
    // Phụ thuộc ngoài gói, không có trên máy (hay dò lỗi) → không tạo, Manual.
    let (m, p, t, mut probe) = fixture();
    probe
        .deps
        .insert("BetaSvc".into(), vec!["Ngoai".into(), "+Nhom".into()]);
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut h);
    let (s, msg) = st(&results, 13);
    assert_eq!(s, ItemStatus::Manual);
    assert!(msg.contains("Ngoai"), "{msg}");
    // AcmeSvc phụ thuộc BetaSvc không tạo được → cũng không tạo.
    assert_eq!(st(&results, 3).0, ItemStatus::Manual);
    assert!(
        !h.log.iter().any(|l| l == "tạo 3" || l == "tạo 13"),
        "{:?}",
        h.log
    );

    // Phụ thuộc đã có trên máy đích → tạo và bật (ngoại lệ chốt C3). Nhóm `+…` luôn coi như thiếu.
    let (m, p, t, mut probe) = fixture();
    probe.deps.insert("BetaSvc".into(), vec!["Ngoai".into()]);
    probe.present.insert("ngoai".into());
    let job = planned(&m, &p, &t, &probe);
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut Hooks::default());
    assert_eq!(st(&results, 13).0, ItemStatus::Done);
    assert_eq!(st(&results, 3).0, ItemStatus::Done);

    // Dò lỗi → coi như thiếu.
    let (m, p, t, mut probe) = fixture();
    probe.deps.insert("BetaSvc".into(), vec!["Ngoai".into()]);
    probe.exists_err.insert("ngoai".into());
    let job = planned(&m, &p, &t, &probe);
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut Hooks::default());
    assert_eq!(st(&results, 13).0, ItemStatus::Manual);

    // Phụ thuộc trong gói bị bỏ chọn: có trên máy → tạo; không có → không tạo.
    for (present, want) in [(true, ItemStatus::Done), (false, ItemStatus::Manual)] {
        let (m, mut p, t, mut probe) = fixture();
        p.selected.retain(|i| *i != ItemId(13));
        if present {
            probe.present.insert("betasvc".into());
        }
        let job = planned(&m, &p, &t, &probe);
        let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut Hooks::default());
        assert_eq!(st(&results, 3).0, want, "có trên máy: {present}");
    }
}

#[test]
fn service_cycle_fails_members_and_dependents_are_not_created() {
    let (mut m, mut p, t, mut probe) = fixture();
    // AcmeSvc ↔ BetaSvc, CSvc (Beta) phụ thuộc AcmeSvc.
    m.items.push(setting(14, SettingKind::Service, "CSvc"));
    m.apps[1].components.push(ItemId(14));
    p.selected.push(ItemId(14));
    probe.deps.insert("BetaSvc".into(), vec!["acmesvc".into()]);
    probe.deps.insert("CSvc".into(), vec!["AcmeSvc".into()]);
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(st(&results, 3), (ItemStatus::Failed, CYCLE.into()));
    assert_eq!(st(&results, 13), (ItemStatus::Failed, CYCLE.into()));
    assert_eq!(st(&results, 14).0, ItemStatus::Manual);
    for id in ["tạo 3", "tạo 13", "tạo 14"] {
        assert!(!h.log.iter().any(|l| l == id), "{:?}", h.log);
    }
    // Mục trên chu trình và mục phụ thuộc vào chu trình xếp cuối, theo thứ tự `Job.items`.
    let (order, cycle) = service_order(&job.components.services);
    assert_eq!(cycle, BTreeSet::from([ItemId(3), ItemId(13)]));
    assert_eq!(order.len(), 3);
}

#[test]
fn shared_component_is_applied_once_with_first_app_context() {
    let (mut m, p, t, probe) = fixture();
    // Task 12 cũng thuộc Beta (sau Acme trong `Job.apps`).
    m.apps[1].components.push(ItemId(12));
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(h.log.iter().filter(|l| *l == "tạo 12").count(), 1);
    assert_eq!(h.log.iter().filter(|l| *l == "bật 12").count(), 1);
    assert_eq!(
        h.ctxs[&ItemId(12)].install_dir.as_deref(),
        Some(r"C:\Program Files\Acme")
    );
}

#[test]
fn launch_only_when_switch_on_and_exe_was_copied() {
    // Tắt công tắc.
    let (m, mut p, t, probe) = fixture();
    p.apps[0].launch_check = false;
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    let (_, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(
        h.launched.iter().map(|l| l.0).collect::<Vec<_>>(),
        [AppId(2)]
    );
    assert_eq!(done.apps[0].launch, None);
    // `main_exe` không thuộc file đã chép của app.
    let (mut m, p, t, probe) = fixture();
    m.apps[0].main_exe = Some(lp(r"Acme\khac.exe"));
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks::default();
    apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(
        h.launched.iter().map(|l| l.0).collect::<Vec<_>>(),
        [AppId(2)]
    );
    // Không chạy (không có phiên) → `launch = None`, không có việc làm tay.
    let (m, p, t, probe) = fixture();
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks {
        launch: LaunchRun::NotRun,
        ..Hooks::default()
    };
    let (_, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert!(done.apps.iter().all(|a| a.launch.is_none()));
    assert_eq!(titles(&done), ["Chọn ứng dụng mặc định"]);
    // Không đạt → "Kiểm tra <tên>", `outcome` không đổi.
    let mut h = Hooks {
        launch: LaunchRun::Ran(LaunchOutcome::Exited { code: 0xC000_0135 }),
        ..Hooks::default()
    };
    let (_, done) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(outcome(&done, 1), AppOutcome::Copied);
    assert!(
        titles(&done).contains(&"Kiểm tra Acme"),
        "{:?}",
        titles(&done)
    );
}

#[test]
fn cancel_after_create_runs_no_activation_or_launch() {
    let (m, p, t, probe) = fixture();
    let job = planned(&m, &p, &t, &probe);
    let mut h = Hooks {
        cancel_at: Some(6),
        ..Hooks::default()
    };
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(h.log.len(), 6, "{:?}", h.log);
    assert!(h.log.iter().all(|l| l.starts_with("tạo")));
    assert!(h.acl.is_empty() && h.launched.is_empty());
    for id in [3, 12, 13] {
        assert!(st(&results, id).1.contains(NOT_ACTIVATED), "{id}");
    }
    // Dừng giữa pha tạo: mục chưa chạy không có kết quả.
    let mut h = Hooks {
        cancel_at: Some(2),
        ..Hooks::default()
    };
    let (results, _) = apply(&job, &m, &BTreeMap::new(), &mut h);
    assert_eq!(h.log, ["tạo 11", "tạo 10"]);
    assert!(!results.contains_key(&ItemId(13)));
    assert!(!results.contains_key(&ItemId(4)));
}

#[test]
fn route_rules() {
    let (m, mut p, t, probe) = fixture();
    let mut job = planned(&m, &p, &t, &probe);
    let find = |job: &Job, id: u64| {
        job.items
            .iter()
            .find(|i| i.id == ItemId(id))
            .unwrap()
            .clone()
    };
    assert_eq!(route(&job, &find(&job, 1)), Route::Apply);
    assert_eq!(route(&job, &find(&job, 3)), Route::Defer);
    // Service mang `context = User`: Failed.
    let mut user_svc = find(&job, 3);
    user_svc.context = RunContext::User;
    match route(&job, &user_svc) {
        Route::Done(r) => assert_eq!(r.message.as_deref(), Some(ADMIN_ONLY_IN_USER)),
        other => panic!("{other:?}"),
    }
    // Chưa có `run_id` → không áp.
    job.ctx.run_id.clear();
    match route(&job, &find(&job, 3)) {
        Route::Done(r) => assert_eq!(r.message.as_deref(), Some(NOT_SUPPORTED)),
        other => panic!("{other:?}"),
    }
    // App không chép nguyên khối → không áp.
    p.apps[0].strategy = AppStrategy::Reinstall;
    let job = job_of(&m, &p, &t, &probe);
    match route(&job, &find(&job, 3)) {
        Route::Done(r) => assert_eq!(r.status, ItemStatus::Manual),
        other => panic!("{other:?}"),
    }
}

fn job_of(m: &Manifest, p: &Plan, t: &TargetMachine, probe: &Probe) -> Job {
    let mut j = plan_with(m, p, t, 1 << 20, Some(probe));
    j.ctx.run_id = RUN.into();
    j.origin = PackageOrigin::EncryptedFile;
    j
}

#[test]
fn without_probe_everything_tier_b_is_elevated_and_services_are_not_created() {
    let (m, p, t, _) = fixture();
    let c = components(&plan_with(&m, &p, &t, 1 << 20, None).items, None);
    assert_eq!(
        c.elevated,
        [3, 4, 10, 11, 12, 13].into_iter().map(ItemId).collect()
    );
    assert!(c.services.is_empty());
    assert_eq!(c.broken.len(), 2);
}

#[test]
fn launch_hints_follow_table() {
    use LaunchOutcome::*;
    assert_eq!(launch_hint(Running), None);
    assert_eq!(launch_hint(Exited { code: 0 }), None);
    let h = |o| launch_hint(o).unwrap();
    assert!(h(Exited { code: 0xC000_0135 }).starts_with("Máy mới thiếu thư viện"));
    assert!(h(Exited { code: 0xC000_007B }).contains("32/64-bit"));
    assert!(h(Exited { code: 0xC000_0005 }).contains("mã 0xC0000005"));
    assert!(h(Exited { code: 1006 }).contains("mã 1006."));
    // 740 chỉ đọc ở StartFailed; ở Exited là mã khác.
    assert!(h(StartFailed { win32: 740 }).contains("quyền quản trị"));
    assert!(h(Exited { code: 740 }).contains("tự đóng với mã 740"));
    // NTSTATUS ở StartFailed là mã khác.
    assert!(h(StartFailed { win32: 0xC000_0135 }).contains("mã lỗi 0xC0000135"));
    assert!(h(StartFailed { win32: 2 }).starts_with("Không tìm thấy tệp"));
    assert_eq!(h(StartFailed { win32: 3 }), h(StartFailed { win32: 2 }));
    assert!(h(StartFailed { win32: 5 }).contains("không được phép"));
    assert!(h(StartFailed { win32: 87 }).contains("không hợp lệ"));
    assert!(h(StartFailed { win32: 193 }).contains("không chạy được"));
    assert!(h(StartFailed { win32: 1460 }).contains("đóng hẳn"));
    assert!(h(StartFailed { win32: 1006 }).contains("mã lỗi 1006"));
}

#[test]
fn app_result_from_phases() {
    let (m, ..) = fixture();
    let mut rec = m.apps[0].clone();
    // Chỉ pha Installing (PR Installing gọi cùng hàm).
    let (r, tasks) = app_result(
        &rec,
        AppPhases {
            installing: Some(InstallPhase {
                outcome: AppOutcome::Installed,
                message: Some("đã cài".into()),
                exit_code: Some(0),
                attempts: 1,
                reversible: true,
            }),
            copy: None,
        },
    );
    assert_eq!(r.outcome, AppOutcome::Installed);
    assert_eq!((r.exit_code, r.attempts, r.reversible), (Some(0), 1, true));
    assert_eq!(r.message.as_deref(), Some("đã cài"));
    assert!(tasks.is_empty());
    // Runtime: câu "chưa cài runtime" + mỗi mã một việc; không chặn kết quả chép.
    rec.runtimes = vec![
        "Microsoft.VCRedist.2015+.x64".into(),
        "Microsoft.DotNet.DesktopRuntime.8".into(),
    ];
    let (r, tasks) = app_result(
        &rec,
        AppPhases {
            installing: None,
            copy: Some(CopyPhase {
                blocked: None,
                gate_open: true,
                components: vec![],
                launch: LaunchRun::Manual(launch_manual(rec.id, &rec.name)),
            }),
        },
    );
    assert_eq!(r.outcome, AppOutcome::Copied);
    assert_eq!(r.message.as_deref(), Some(RUNTIME_MISSING));
    let t: Vec<&str> = tasks.iter().map(|t| t.title.as_str()).collect();
    assert_eq!(
        t,
        [
            "Cài Microsoft.VCRedist.2015+.x64",
            "Cài Microsoft.DotNet.DesktopRuntime.8",
            "Mở thử Acme"
        ]
    );
    assert!(tasks.iter().all(|t: &ManualTask| t.app == Some(rec.id)));
    // Người dùng bỏ qua, không pha nào chạy.
    rec.strategy = AppStrategy::Skip;
    let (r, _) = app_result(
        &rec,
        AppPhases {
            installing: None,
            copy: None,
        },
    );
    assert_eq!(r.outcome, AppOutcome::Skipped);
}
