//! Vòng áp app chép nguyên khối trên máy đích (ADR 0014 mục 2.10, 6, 8, 9; PR C3a). Thuần: mọi việc chạm máy đi qua
//! [`AppHooks`] (agent, `tos-cli` cài), mọi thông tin dò máy đích có sẵn trong `Job` (planner dò qua `DestProbe`).
//!
//! 1. [`route`]: trước vòng chính, mỗi mục tầng B (service, task, shortcut, class) ra kết quả ngay (sai ngữ cảnh, app
//!    không chép nguyên khối, app bị chặn, phần chạy quyền cao bị chặn theo ACL hay nguồn gốc gói) hoặc **hoãn**.
//! 2. Vòng chính của nơi gọi áp mục khác (thư mục, file, dữ liệu, registry) theo `Job.items`; kết quả lưu theo `ItemId`.
//! 3. [`run_apps`]: cổng `install_tree` của từng app, ngữ cảnh app; pha `Create` theo lịch **toàn cục** (class theo app
//!    và thứ tự mục 6 → mọi service theo một topo chung xuyên app → task → shortcut); pha `Activate` (service theo topo →
//!    task) cho app đã chốt được bật; chạy thử; rồi `AppResult` qua [`app_result`] (hàm dùng chung với pha Installing).
//!
//! Mỗi mục tầng B thuộc app `CopyWhole` **đầu tiên** trong `Job.apps` liệt kê nó và áp một lần với ngữ cảnh của app đó
//! (mục 8 "mỗi mục áp một lần dù thuộc nhiều app").

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use tos_model::{
    AppId, AppOutcome, AppRecord, AppResult, AppStrategy, ApplyContext, ApplyPhase, Item, ItemId,
    ItemKind, ItemResult, ItemStatus, LaunchOutcome, Manifest, ManualTask, ModelError, SettingKind,
    name,
};

use crate::planner::{DestProbe, Job};
use crate::tier_b::{
    AppPlan, ComponentState, NOT_SUPPORTED, PackageOrigin, is_tier_b, may_activate_app,
    merge_activate, wrong_context,
};

/// Mục tầng B của app bị chặn chép trên máy đích (mục 7): `Skipped "{BLOCKED}: <lý do>"`.
pub const BLOCKED: &str = "không chép nguyên khối được";
/// Phần chạy quyền cao của app có ACL từ máy cũ không đạt (mục 2.2a).
pub const ELEVATED_MANUAL: &str = "làm tay: quyền tệp từ máy cũ cho người dùng thường sửa, nên Transfer OS \
     không tự tạo phần chạy quyền cao của ứng dụng; cài lại ứng dụng trên máy mới";
/// Phần chạy quyền cao trong gói không mã hóa (mục 2.9, `PackageOrigin::PlainFile`).
pub const PLAIN_ELEVATED: &str = "làm tay: gói không mã hóa nên Transfer OS không tự tạo dịch vụ, tác vụ, \
     đăng ký lớp chạy quyền cao; chuyển lại bằng gói có mật khẩu hoặc cài lại ứng dụng";
/// Cổng `install_tree` đóng (mục 8 bước 3).
pub const GATE_CLOSED: &str = "chưa chép đủ tệp chương trình";
/// Không dựng được ngữ cảnh app (thư mục cài, file không giải được).
pub const NO_CONTEXT: &str = "không giải được thư mục cài của ứng dụng";
/// Service nằm trong chu trình phụ thuộc (mục 2.10).
pub const CYCLE: &str = "phụ thuộc vòng giữa các dịch vụ; không tạo";
/// `AppResult.message` khi app cần runtime (máy đích không tự cài; mục 9).
pub const RUNTIME_MISSING: &str = "chưa cài runtime";

// ---------------------------------------------------------------------------------------------
// Thông tin thành phần (planner dò một lần)
// ---------------------------------------------------------------------------------------------

/// Service đã chọn trong `Job.items` (mục 2.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceNode {
    pub item: ItemId,
    /// Tên service (`SettingItem.name`).
    pub name: String,
    /// `dependencies` của payload (tên service, hay `+Nhóm`).
    pub deps: Vec<String>,
}

/// Thông tin mục tầng B của `Job.items`, planner dò qua `DestProbe` ([`components`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Components {
    /// Mục chạy quyền cao (`DestProbe::runs_elevated`; không có bản dò → mọi mục tầng B).
    pub elevated: BTreeSet<ItemId>,
    /// Thứ tự tạo class (mục 6: type_lib, clsid, prog_id, file_ext); thiếu → xếp sau.
    pub class_rank: BTreeMap<ItemId, u8>,
    /// Service đã chọn, theo thứ tự `Job.items`.
    pub services: Vec<ServiceNode>,
    /// Service không đọc được phụ thuộc (payload hỏng, không dò được): không tạo, `Failed`.
    pub broken: BTreeMap<ItemId, String>,
    /// Tên phụ thuộc (chữ thường ASCII) **đã có** trên máy đích. Dò lỗi hay nhóm `+…` → không có (coi như thiếu).
    pub present: BTreeSet<String>,
}

/// Dò thông tin mục tầng B của `items` (đã xếp). Không có bản dò → mọi mục tầng B chạy quyền cao, service không đọc
/// được phụ thuộc (fail-closed).
pub fn components(items: &[Item], probe: Option<&dyn DestProbe>) -> Components {
    let mut c = Components::default();
    for item in items {
        let ItemKind::Setting(s) = &item.kind else {
            continue;
        };
        if !s.kind.is_tier_b() {
            continue;
        }
        if probe.is_none_or(|p| p.runs_elevated(s)) {
            c.elevated.insert(item.id);
        }
        match s.kind {
            SettingKind::ClassRegistration => {
                if let Some(r) = probe.and_then(|p| p.class_rank(s)) {
                    c.class_rank.insert(item.id, r);
                }
            }
            SettingKind::Service => match probe.map(|p| p.service_dependencies(s)) {
                Some(Ok(deps)) => c.services.push(ServiceNode {
                    item: item.id,
                    name: s.name.clone(),
                    deps,
                }),
                Some(Err(e)) => {
                    c.broken.insert(item.id, e);
                }
                None => {
                    c.broken.insert(item.id, crate::planner::NOT_PROBED.into());
                }
            },
            _ => {}
        }
    }
    if let Some(p) = probe {
        let names: BTreeSet<String> = c
            .services
            .iter()
            .flat_map(|n| n.deps.iter().map(|d| d.to_ascii_lowercase()))
            .collect();
        for d in names {
            if !d.starts_with('+') && p.service_exists(&d) == Ok(true) {
                c.present.insert(d);
            }
        }
    }
    c
}

// ---------------------------------------------------------------------------------------------
// Định tuyến trước vòng chính
// ---------------------------------------------------------------------------------------------

/// Cách xử lý một mục của `Job.items` ([`route`]).
#[derive(Debug, PartialEq)]
pub enum Route {
    /// Không phải mục tầng B: vòng chính áp như cũ.
    Apply,
    /// Mục tầng B áp ở [`run_apps`]; vòng chính bỏ qua, chưa có kết quả.
    Defer,
    /// Kết quả cuối, không gọi applier, không ghi journal, không gửi phiên user.
    Done(ItemResult),
}

/// App `CopyWhole` đầu tiên trong `Job.apps` có mục `id`.
pub fn owner(job: &Job, id: ItemId) -> Option<&AppPlan> {
    job.apps
        .iter()
        .find(|a| a.strategy == AppStrategy::CopyWhole && a.items.contains(&id))
}

fn result(item: &Item, status: ItemStatus, message: String) -> ItemResult {
    ItemResult {
        id: item.id,
        status,
        message: Some(message),
    }
}

/// Mục tầng B theo thứ tự kiểm: sai ngữ cảnh → `Failed`; không thuộc app `CopyWhole` nào (hay lõi chưa có `run_id`) →
/// `Manual` [`NOT_SUPPORTED`]; app bị chặn → `Skipped` [`BLOCKED`]; phần chạy quyền cao mà app bị chặn theo ACL →
/// `Manual` [`ELEVATED_MANUAL`], mà gói `PlainFile` → `Manual` [`PLAIN_ELEVATED`]; còn lại hoãn.
pub fn route(job: &Job, item: &Item) -> Route {
    if !is_tier_b(&item.kind) {
        return Route::Apply;
    }
    if let Some(r) = wrong_context(item) {
        return Route::Done(r);
    }
    let Some(app) = owner(job, item.id).filter(|_| !job.ctx.run_id.is_empty()) else {
        return Route::Done(result(item, ItemStatus::Manual, NOT_SUPPORTED.into()));
    };
    if let Some(why) = &app.blocked {
        return Route::Done(result(
            item,
            ItemStatus::Skipped,
            format!("{BLOCKED}: {why}"),
        ));
    }
    if job.components.elevated.contains(&item.id) {
        if app.elevated_blocked.is_some() {
            return Route::Done(result(item, ItemStatus::Manual, ELEVATED_MANUAL.into()));
        }
        if matches!(job.origin, PackageOrigin::PlainFile) {
            return Route::Done(result(item, ItemStatus::Manual, PLAIN_ELEVATED.into()));
        }
    }
    Route::Defer
}

// ---------------------------------------------------------------------------------------------
// Sau vòng chính
// ---------------------------------------------------------------------------------------------

/// Kết quả chạy thử một app ([`AppHooks::launch`]).
#[derive(Clone, Debug, PartialEq)]
pub enum LaunchRun {
    Ran(LaunchOutcome),
    /// Không chạy (không có phiên user phù hợp...): `AppResult.launch = None`, không có việc làm tay.
    NotRun,
    /// Không chạy được ở nơi gọi này (`tos-cli` chạy quyền admin): việc làm tay thay cho chạy thử.
    Manual(ManualTask),
}

/// Việc chạm máy của [`run_apps`].
pub trait AppHooks {
    /// Lệnh dừng: không chạy thêm bước nào (Create, Activate, chạy thử).
    fn cancelled(&self) -> bool;
    /// Pha `Create` của một mục tầng B với ngữ cảnh app (`phase = Create`); mục `context = User` → phiên user.
    fn create(&mut self, item: &Item, ctx: &ApplyContext) -> ItemResult;
    /// Pha `Activate` (`phase = Activate`; journal từ chối mọi lần ghi, `tier_b::activate_one`).
    fn activate(&mut self, item: &Item, ctx: &ApplyContext) -> ItemResult;
    /// ACL cây chương trình kiểm **mới** (không cache), ngay trước pha bật của app (mục 2.10). Lỗi → `false`.
    fn tree_secure(&mut self, install_dir: &Path) -> bool;
    /// Chạy thử `exe` (đã giải, thuộc `app_files`) của app.
    fn launch(&mut self, app: &AppPlan, exe: &Path) -> LaunchRun;
}

/// Kết quả theo app của [`run_apps`].
#[derive(Debug, Default, PartialEq)]
pub struct AppsDone {
    /// App `CopyWhole` của `Job.apps` (kể cả bị chặn), theo thứ tự `Job.apps`.
    pub apps: Vec<AppResult>,
    pub manual_tasks: Vec<ManualTask>,
}

/// Đường dẫn thật dạng chuỗi (`\`, giữ nguyên chữ) như `ApplyContext::app_files`/`install_dir`.
fn path_string(p: PathBuf) -> String {
    p.to_string_lossy().replace('/', "\\")
}

/// Cổng mục 8 bước 3: mọi `File`/`Directory` của manifest đang áp nằm dưới `install_dir` (so lỏng, tính cả chính nó)
/// có kết quả `Done`, và số mỗi loại **bằng** `install_tree` (đếm như `tos_apps::build`). "Đã giống" không tính cho file.
pub fn gate_open(
    manifest: &Manifest,
    app: &AppPlan,
    results: &BTreeMap<ItemId, ItemResult>,
) -> bool {
    let Some(dir) = &app.install_dir else {
        return false;
    };
    let (mut files, mut dirs) = (0u32, 0u32);
    for i in &manifest.items {
        let (path, is_dir) = match &i.kind {
            ItemKind::File(f) => (&f.path, false),
            ItemKind::Directory(d) => (&d.path, true),
            _ => continue,
        };
        if !name::path_under_loose(path, dir) {
            continue;
        }
        if results.get(&i.id).map(|r| r.status) != Some(ItemStatus::Done) {
            return false;
        }
        if is_dir {
            dirs += 1;
        } else {
            files += 1;
        }
    }
    files == app.install_tree.files && dirs == app.install_tree.dirs
}

/// Ngữ cảnh app (mục 2.2): `job.ctx` với `install_dir` đã giải, `app_files` = file trong thành phần **của app này** đã
/// `Done`, `phase = Create`.
pub fn app_ctx(
    job: &Job,
    app: &AppPlan,
    results: &BTreeMap<ItemId, ItemResult>,
) -> Result<ApplyContext, ModelError> {
    let dir = app
        .install_dir
        .as_ref()
        .ok_or_else(|| ModelError::Other(NO_CONTEXT.into()))?;
    let mut ctx = job.ctx.clone();
    ctx.install_dir = Some(path_string(job.ctx.resolve(dir)?));
    ctx.app_files = BTreeSet::new();
    for item in job.items.iter().filter(|i| app.items.contains(&i.id)) {
        if let ItemKind::File(f) = &item.kind
            && results
                .get(&item.id)
                .is_some_and(|r| r.status == ItemStatus::Done)
        {
            ctx.app_files.insert(path_string(job.ctx.resolve(&f.path)?));
        }
    }
    ctx.phase = ApplyPhase::Create;
    Ok(ctx)
}

/// Thứ tự service (mục 2.10): topo trên phụ thuộc giữa các service trong gói (so tên không phân biệt hoa thường ASCII),
/// ngang hàng giữ thứ tự `Job.items`. Trả (thứ tự, mục nằm trên chu trình); mục phụ thuộc vào chu trình xếp cuối.
pub fn service_order(nodes: &[ServiceNode]) -> (Vec<ItemId>, BTreeSet<ItemId>) {
    let n = nodes.len();
    let by_name = |d: &str| -> Vec<usize> {
        (0..n)
            .filter(|&j| nodes[j].name.eq_ignore_ascii_case(d))
            .collect()
    };
    // next[j]: service phụ thuộc vào j.
    let mut next: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indeg = vec![0usize; n];
    for (i, node) in nodes.iter().enumerate() {
        let deps: BTreeSet<usize> = node.deps.iter().flat_map(|d| by_name(d)).collect();
        for j in deps {
            next[j].push(i);
            indeg[i] += 1;
        }
    }
    let mut ready: BTreeSet<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    let mut out = Vec::with_capacity(n);
    let mut done = vec![false; n];
    while let Some(i) = ready.pop_first() {
        done[i] = true;
        out.push(i);
        for &k in &next[i] {
            indeg[k] -= 1;
            if indeg[k] == 0 {
                ready.insert(k);
            }
        }
    }
    let rest: Vec<usize> = (0..n).filter(|&i| !done[i]).collect();
    // Trên chu trình: tự đi về được chính nó trong phần còn lại.
    let on_cycle = |s: usize| {
        let mut seen = BTreeSet::new();
        let mut stack: Vec<usize> = next[s].clone();
        while let Some(k) = stack.pop() {
            if k == s {
                return true;
            }
            if !done[k] && seen.insert(k) {
                stack.extend(next[k].iter().copied());
            }
        }
        false
    };
    let cycle: BTreeSet<ItemId> = rest
        .iter()
        .filter(|&&i| on_cycle(i))
        .map(|&i| nodes[i].item)
        .collect();
    out.extend(rest);
    (out.into_iter().map(|i| nodes[i].item).collect(), cycle)
}

/// Một app `CopyWhole` không bị chặn trong lần chạy.
struct Run<'a> {
    app: &'a AppPlan,
    gate: bool,
    /// `Some` khi cổng mở và dựng được ngữ cảnh.
    ctx: Option<ApplyContext>,
}

fn setting_kind(item: &Item) -> Option<SettingKind> {
    match &item.kind {
        ItemKind::Setting(s) => Some(s.kind),
        _ => None,
    }
}

/// Sau vòng chính (mục 8 bước 3–6, mục 9): `results` có kết quả các mục đã áp (theo `ItemId`); thêm kết quả các mục
/// hoãn ([`route`]), sửa kết quả service/task theo pha bật, rồi dựng `AppResult` và việc làm tay của mọi app `CopyWhole`.
/// Dừng giữa chừng ([`AppHooks::cancelled`]): không chạy thêm bước nào; mục hoãn chưa chạy không có kết quả; service/task
/// đã tạo mà chưa bật → `Manual` "đã tạo ở trạng thái tắt".
pub fn run_apps(
    job: &Job,
    manifest: &Manifest,
    results: &mut BTreeMap<ItemId, ItemResult>,
    hooks: &mut dyn AppHooks,
) -> AppsDone {
    let by_id: BTreeMap<ItemId, &Item> = job.items.iter().map(|i| (i.id, i)).collect();
    let deferred: Vec<&Item> = job
        .items
        .iter()
        .filter(|i| !results.contains_key(&i.id) && route(job, i) == Route::Defer)
        .collect();
    let mut runs: Vec<Run> = Vec::new();
    for app in job
        .apps
        .iter()
        .filter(|a| a.strategy == AppStrategy::CopyWhole && a.blocked.is_none())
    {
        let gate = gate_open(manifest, app, results);
        let ctx = if gate {
            app_ctx(job, app, results).ok()
        } else {
            None
        };
        runs.push(Run { app, gate, ctx });
    }
    let run_of = |id: ItemId| -> Option<usize> {
        let app = owner(job, id)?.app;
        runs.iter().position(|r| r.app.app == app)
    };
    // Mục hoãn của app không có ngữ cảnh: kết quả ngay.
    let mut todo: Vec<(&Item, usize)> = Vec::new();
    for item in deferred {
        let Some(r) = run_of(item.id) else { continue };
        if runs[r].ctx.is_some() {
            todo.push((item, r));
        } else if runs[r].gate {
            results.insert(item.id, result(item, ItemStatus::Failed, NO_CONTEXT.into()));
        } else {
            results.insert(
                item.id,
                result(item, ItemStatus::Skipped, GATE_CLOSED.into()),
            );
        }
    }
    let (svc_order, cycle) = service_order(&job.components.services);
    let svc_pos: BTreeMap<ItemId, usize> = svc_order
        .iter()
        .enumerate()
        .map(|(n, id)| (*id, n))
        .collect();
    let of_kind = |k: SettingKind| -> Vec<(&Item, usize)> {
        todo.iter()
            .filter(|(i, _)| setting_kind(i) == Some(k))
            .copied()
            .collect()
    };
    // Lịch pha tạo: class theo app (thứ tự `Job.apps`, rồi mục 6) → service theo topo chung → task → shortcut.
    let mut classes = of_kind(SettingKind::ClassRegistration);
    classes.sort_by_key(|(i, r)| {
        (
            *r,
            job.components
                .class_rank
                .get(&i.id)
                .copied()
                .unwrap_or(u8::MAX),
        )
    });
    let mut services = of_kind(SettingKind::Service);
    services.sort_by_key(|(i, _)| svc_pos.get(&i.id).copied().unwrap_or(usize::MAX));
    let schedule: Vec<(&Item, usize)> = classes
        .into_iter()
        .chain(services)
        .chain(of_kind(SettingKind::ScheduledTask))
        .chain(of_kind(SettingKind::Shortcut))
        .collect();
    let mut stopped = false;
    for (item, r) in schedule {
        if hooks.cancelled() {
            stopped = true;
            break;
        }
        let refused = (setting_kind(item) == Some(SettingKind::Service))
            .then(|| service_refusal(job, item, &cycle, results))
            .flatten();
        let out = match refused {
            Some(out) => out,
            None => {
                let ctx = runs[r].ctx.as_ref().expect("lịch chỉ có app có ngữ cảnh");
                hooks.create(item, ctx)
            }
        };
        results.insert(item.id, out);
    }
    let mut activated: BTreeSet<ItemId> = BTreeSet::new();
    if !stopped {
        stopped = activate(job, &runs, &svc_pos, results, &mut activated, hooks);
    }
    if stopped {
        // Service/task đã tạo mà chưa qua pha bật: ở trạng thái tắt.
        for item in &job.items {
            if matches!(
                setting_kind(item),
                Some(SettingKind::Service | SettingKind::ScheduledTask)
            ) && run_of(item.id).is_some()
                && !activated.contains(&item.id)
                && let Some(r) = results.get(&item.id)
                && r.status == ItemStatus::Done
            {
                let merged = merge_activate(item, r, None);
                results.insert(item.id, merged);
            }
        }
    }
    let mut launches: BTreeMap<AppId, LaunchRun> = BTreeMap::new();
    for run in &runs {
        if stopped || hooks.cancelled() {
            break;
        }
        let Some(ctx) = &run.ctx else { continue };
        if !run.app.launch_check {
            continue;
        }
        let Some(exe) = run
            .app
            .main_exe
            .as_ref()
            .and_then(|m| job.ctx.resolve(m).ok())
        else {
            continue;
        };
        let exe_s = path_string(exe.clone());
        if !ctx.app_files.iter().any(|f| name::eq_name(f, &exe_s)) {
            continue;
        }
        launches.insert(run.app.app, hooks.launch(run.app, &exe));
    }
    let mut done = AppsDone::default();
    for app in job
        .apps
        .iter()
        .filter(|a| a.strategy == AppStrategy::CopyWhole)
    {
        let Some(rec) = manifest.apps.iter().find(|r| r.id == app.app) else {
            continue;
        };
        let components: Vec<(&Item, Option<&ItemResult>)> = app
            .items
            .iter()
            .filter_map(|id| by_id.get(id).copied())
            .filter(|i| is_tier_b(&i.kind))
            .map(|i| (i, results.get(&i.id)))
            .collect();
        let gate = runs
            .iter()
            .find(|r| r.app.app == app.app)
            .is_some_and(|r| r.gate);
        let (r, tasks) = app_result(
            rec,
            AppPhases {
                installing: None,
                copy: Some(CopyPhase {
                    blocked: app.blocked.as_deref(),
                    gate_open: gate,
                    components,
                    launch: launches.remove(&app.app).unwrap_or(LaunchRun::NotRun),
                }),
            },
        );
        done.apps.push(r);
        done.manual_tasks.extend(tasks);
    }
    done
}

/// Lý do không tạo service `item` (mục 2.10): payload không đọc được → `Failed`; trên chu trình → `Failed` [`CYCLE`];
/// một phụ thuộc không phải service vừa tạo `Done` trong gói mà cũng không có sẵn trên máy đích → `Manual`, không tạo.
fn service_refusal(
    job: &Job,
    item: &Item,
    cycle: &BTreeSet<ItemId>,
    results: &BTreeMap<ItemId, ItemResult>,
) -> Option<ItemResult> {
    let c = &job.components;
    if let Some(e) = c.broken.get(&item.id) {
        return Some(result(
            item,
            ItemStatus::Failed,
            format!("không đọc được phụ thuộc của dịch vụ: {e}"),
        ));
    }
    if cycle.contains(&item.id) {
        return Some(result(item, ItemStatus::Failed, CYCLE.into()));
    }
    let node = c.services.iter().find(|n| n.item == item.id)?;
    for d in &node.deps {
        let created = c.services.iter().any(|n| {
            n.name.eq_ignore_ascii_case(d)
                && results
                    .get(&n.item)
                    .is_some_and(|r| r.status == ItemStatus::Done)
        });
        if !created && !c.present.contains(&d.to_ascii_lowercase()) {
            return Some(result(
                item,
                ItemStatus::Manual,
                format!(
                    "{}: dịch vụ phụ thuộc {d} chưa có trên máy mới; không tạo",
                    node.name
                ),
            ));
        }
    }
    None
}

/// Pha bật (mục 2.10, 8 bước 5). Quyết định bật chốt **một lần mỗi app** trước lần bật đầu tiên ([`may_activate_app`],
/// ACL gọi mới khi app có phần chạy quyền cao). Thứ tự: service theo topo chung, rồi task theo `Job.items`. Service có
/// phụ thuộc là service trong gói mà không bật được → không bật. Mục đã qua pha bật vào `handled`. Trả `true` nếu dừng
/// giữa chừng.
fn activate(
    job: &Job,
    runs: &[Run<'_>],
    svc_pos: &BTreeMap<ItemId, usize>,
    results: &mut BTreeMap<ItemId, ItemResult>,
    handled: &mut BTreeSet<ItemId>,
    hooks: &mut dyn AppHooks,
) -> bool {
    let by_id: BTreeMap<ItemId, &Item> = job.items.iter().map(|i| (i.id, i)).collect();
    let created = |results: &BTreeMap<ItemId, ItemResult>, id: &ItemId| {
        results
            .get(id)
            .is_some_and(|r| r.status == ItemStatus::Done)
    };
    // Mục cần bật của từng app: service/task thuộc app (chủ là app này) đã tạo `Done`.
    let mut order: Vec<(&Item, usize)> = Vec::new();
    for (r, run) in runs.iter().enumerate() {
        if run.ctx.is_none() {
            continue;
        }
        for id in &run.app.items {
            let Some(item) = by_id.get(id).copied() else {
                continue;
            };
            if matches!(
                setting_kind(item),
                Some(SettingKind::Service | SettingKind::ScheduledTask)
            ) && owner(job, item.id).is_some_and(|o| o.app == run.app.app)
                && created(results, id)
            {
                order.push((item, r));
            }
        }
    }
    order.sort_by_key(|(i, _)| match setting_kind(i) {
        Some(SettingKind::Service) => (0, svc_pos.get(&i.id).copied().unwrap_or(usize::MAX)),
        _ => (
            1,
            job.items
                .iter()
                .position(|x| x.id == i.id)
                .unwrap_or(usize::MAX),
        ),
    });
    // Quyết định từng app.
    let mut ready: BTreeSet<usize> = BTreeSet::new();
    for r in order.iter().map(|(_, r)| *r).collect::<BTreeSet<_>>() {
        if hooks.cancelled() {
            return true;
        }
        let run = &runs[r];
        let states: Vec<ComponentState> = run
            .app
            .items
            .iter()
            .filter(|id| by_id.get(id).is_some_and(|i| is_tier_b(&i.kind)))
            .map(|id| {
                if created(results, id) {
                    ComponentState::Done
                } else {
                    ComponentState::NotDone
                }
            })
            .collect();
        let needs_acl = run
            .app
            .items
            .iter()
            .any(|id| job.components.elevated.contains(id));
        let dir = run
            .ctx
            .as_ref()
            .and_then(|c| c.install_dir.clone())
            .unwrap_or_default();
        if may_activate_app(&states, run.gate, needs_acl, || {
            hooks.tree_secure(Path::new(&dir))
        }) {
            ready.insert(r);
        }
    }
    let mut on: BTreeSet<String> = BTreeSet::new();
    for (item, r) in order {
        if hooks.cancelled() {
            return true;
        }
        let create = results.get(&item.id).cloned().expect("đã tạo");
        let deps_on = match setting_kind(item) {
            Some(SettingKind::Service) => job
                .components
                .services
                .iter()
                .find(|n| n.item == item.id)
                .is_some_and(|node| {
                    node.deps.iter().all(|d| {
                        let in_package = job
                            .components
                            .services
                            .iter()
                            .any(|n| n.name.eq_ignore_ascii_case(d));
                        !in_package || on.contains(&d.to_ascii_lowercase())
                    })
                }),
            _ => true,
        };
        let outcome = (ready.contains(&r) && deps_on).then(|| {
            let mut ctx = runs[r].ctx.clone().expect("app có ngữ cảnh");
            ctx.phase = ApplyPhase::Activate;
            hooks.activate(item, &ctx)
        });
        let merged = merge_activate(item, &create, outcome.as_ref());
        if setting_kind(item) == Some(SettingKind::Service)
            && merged.status == ItemStatus::Done
            && let ItemKind::Setting(s) = &item.kind
        {
            on.insert(s.name.to_ascii_lowercase());
        }
        results.insert(item.id, merged);
        handled.insert(item.id);
    }
    false
}

// ---------------------------------------------------------------------------------------------
// `AppResult` dùng chung (C3 và pha Installing)
// ---------------------------------------------------------------------------------------------

/// Kết quả pha Installing (ADR 0013) của một app; PR nối pha Installing điền.
#[derive(Clone, Debug, PartialEq)]
pub struct InstallPhase {
    pub outcome: AppOutcome,
    pub message: Option<String>,
    pub exit_code: Option<i32>,
    pub attempts: u32,
    pub reversible: bool,
}

/// Kết quả pha chép nguyên khối (mục 8) của một app.
#[derive(Clone, Debug)]
pub struct CopyPhase<'a> {
    /// Lý do chặn chép trên máy đích (mục 7).
    pub blocked: Option<&'a str>,
    /// Cổng `install_tree` (mục 8 bước 3).
    pub gate_open: bool,
    /// Thành phần thực thi (service, task, shortcut, class) của app và kết quả cuối (`None` = chưa chạy).
    pub components: Vec<(&'a Item, Option<&'a ItemResult>)>,
    pub launch: LaunchRun,
}

/// Kết quả từng pha của một app; pha không chạy → `None`.
#[derive(Clone, Debug)]
pub struct AppPhases<'a> {
    pub installing: Option<InstallPhase>,
    pub copy: Option<CopyPhase<'a>>,
}

fn task(rec: &AppRecord, title: String, detail: String) -> ManualTask {
    ManualTask {
        title,
        detail,
        app: Some(rec.id),
    }
}

/// Mã chạy thử để in: > 0xFFFF in hex 8 chữ số hoa, còn lại thập phân.
fn code_text(c: u32) -> String {
    if c > 0xFFFF {
        format!("0x{c:08X}")
    } else {
        c.to_string()
    }
}

/// Câu gợi ý khi chạy thử không đạt (bảng P5-6, `apps/gui` `launchHint`); đạt (`Running`, `Exited { 0 }`) → `None`.
/// Mã NTSTATUS chỉ đọc ở `Exited.code`, 740 chỉ đọc ở `StartFailed.win32`.
pub fn launch_hint(o: LaunchOutcome) -> Option<String> {
    Some(match o {
        LaunchOutcome::Running | LaunchOutcome::Exited { code: 0 } => return None,
        LaunchOutcome::Exited { code: 0xC000_0135 } => "Máy mới thiếu thư viện (DLL) hoặc bộ chạy (runtime) mà \
             ứng dụng cần. Cài bộ chạy theo hướng dẫn của hãng rồi mở lại ứng dụng."
            .into(),
        LaunchOutcome::Exited { code: 0xC000_007B } => "Một thư viện (DLL) hoặc bộ chạy (runtime) không đúng \
             loại 32/64-bit hoặc bị hỏng. Cài lại bộ chạy theo hướng dẫn của hãng rồi mở lại ứng dụng."
            .into(),
        LaunchOutcome::Exited { code } => format!(
            "Ứng dụng tự đóng với mã {}. Hãy mở ứng dụng để kiểm tra.",
            code_text(code)
        ),
        LaunchOutcome::StartFailed { win32: 740 } => "Ứng dụng đòi quyền quản trị khi mở, nên Transfer OS \
             không chạy thử. Đây không phải lỗi chép: nếu tin ứng dụng này, hãy tự mở để kiểm tra."
            .into(),
        LaunchOutcome::StartFailed { win32: 2 | 3 } => {
            "Không tìm thấy tệp chương trình của ứng dụng trên máy này.".into()
        }
        LaunchOutcome::StartFailed { win32: 5 } => {
            "Transfer OS không được phép chạy thử ứng dụng này. Hãy tự mở để kiểm tra.".into()
        }
        LaunchOutcome::StartFailed { win32: 87 } => "Đường dẫn tệp chương trình không hợp lệ nên Transfer OS \
             không chạy thử. Hãy tự mở để kiểm tra."
            .into(),
        LaunchOutcome::StartFailed { win32: 193 } => {
            "Tệp chương trình không chạy được trên máy này.".into()
        }
        LaunchOutcome::StartFailed { win32: 1460 } => "Chưa xác nhận được lần chạy thử đã đóng hẳn. Kiểm tra \
             ứng dụng trước khi mở lại hay hoàn tác."
            .into(),
        LaunchOutcome::StartFailed { win32 } => format!(
            "Không mở được ứng dụng (mã lỗi {}). Hãy mở ứng dụng để kiểm tra.",
            code_text(win32)
        ),
    })
}

/// Việc làm tay thay cho chạy thử khi nơi gọi không chạy thử được (`tos-cli` chạy quyền admin, agent không có phiên
/// GUI của user phù hợp; chốt C3).
pub fn launch_manual(app: AppId, name: &str) -> ManualTask {
    ManualTask {
        title: format!("Mở thử {name}"),
        detail: "Mở ứng dụng bằng tài khoản thường để kiểm tra.".into(),
        app: Some(app),
    }
}

/// `AppResult` và việc làm tay của một app từ kết quả từng pha (hàm dùng chung của C3 và pha Installing; không giả
/// định chỉ có `CopyWhole`).
///
/// - Chỉ có `installing`: `outcome`, câu, mã thoát, số lần chạy, `reversible` của pha đó.
/// - Có `copy` (mục 8): bị chặn → `Manual` [`BLOCKED`] + "Cài lại <tên>"; cổng đóng → `CopiedPartly` [`GATE_CLOSED`];
///   mọi thành phần thực thi `Done` → `Copied`, còn lại `CopiedPartly`. Không bị chặn: runtime → câu
///   [`RUNTIME_MISSING`] + mỗi mã "Cài <mã>"; class `file_ext` `Done` → "Chọn ứng dụng mặc định"; chạy thử không đạt →
///   "Kiểm tra <tên>" ([`launch_hint`]). `outcome` không đổi vì chạy thử. Mã thoát winget lấy từ `installing` nếu có.
/// - Không pha nào: `Skipped` khi người dùng bỏ qua, không thì `Manual`.
pub fn app_result(rec: &AppRecord, phases: AppPhases<'_>) -> (AppResult, Vec<ManualTask>) {
    let mut tasks = Vec::new();
    let mut msgs: Vec<String> = Vec::new();
    let mut r = AppResult {
        app: rec.id,
        name: rec.name.clone(),
        outcome: if rec.strategy == AppStrategy::Skip {
            AppOutcome::Skipped
        } else {
            AppOutcome::Manual
        },
        message: None,
        exit_code: None,
        attempts: 0,
        reversible: false,
        launch: None,
    };
    if let Some(i) = &phases.installing {
        r.outcome = i.outcome;
        msgs.extend(i.message.clone());
        r.exit_code = i.exit_code;
        r.attempts = i.attempts;
        r.reversible = i.reversible;
    }
    if let Some(c) = phases.copy {
        if let Some(why) = c.blocked {
            r.outcome = AppOutcome::Manual;
            msgs.push(format!("{BLOCKED}: {why}"));
            tasks.push(task(
                rec,
                format!("Cài lại {}", rec.name),
                format!("Không chép nguyên khối được ({why}). Cài lại ứng dụng trên máy mới."),
            ));
        } else {
            r.outcome = if !c.gate_open {
                msgs.push(GATE_CLOSED.into());
                AppOutcome::CopiedPartly
            } else if c
                .components
                .iter()
                .all(|(_, res)| res.is_some_and(|x| x.status == ItemStatus::Done))
            {
                AppOutcome::Copied
            } else {
                AppOutcome::CopiedPartly
            };
            if !rec.runtimes.is_empty() {
                msgs.push(RUNTIME_MISSING.into());
                for code in &rec.runtimes {
                    tasks.push(task(
                        rec,
                        format!("Cài {code}"),
                        format!(
                            "{} cần bộ chạy {code}. Cài bộ chạy này (winget install --id {code}) rồi mở lại \
                             ứng dụng.",
                            rec.name
                        ),
                    ));
                }
            }
            let file_ext = c.components.iter().any(|(item, res)| {
                matches!(&item.kind, ItemKind::Setting(s) if s.kind == SettingKind::ClassRegistration
                    && s.name.starts_with('.'))
                    && res.is_some_and(|x| x.status == ItemStatus::Done)
            });
            if file_ext {
                tasks.push(task(
                    rec,
                    "Chọn ứng dụng mặc định".into(),
                    format!(
                        "Mở Cài đặt > Ứng dụng > Ứng dụng mặc định và chọn {} cho các loại tệp của ứng dụng.",
                        rec.name
                    ),
                ));
            }
            match c.launch {
                LaunchRun::Ran(o) => {
                    r.launch = Some(o);
                    if let Some(h) = launch_hint(o) {
                        tasks.push(task(rec, format!("Kiểm tra {}", rec.name), h));
                    }
                }
                LaunchRun::Manual(t) => tasks.push(t),
                LaunchRun::NotRun => {}
            }
        }
    }
    r.message = (!msgs.is_empty()).then(|| msgs.join("; "));
    (r, tasks)
}
