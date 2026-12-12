//! Mục tầng B của app chép nguyên khối (ADR 0014): `service`, `scheduled_task`, `shortcut`,
//! `class_registration`, **phía lõi trên máy đích** (áp, pha bật). Khác `tos_apps::tier_b` (phía máy
//! nguồn: gắn thành phần vào app, P5-1). Khung của PR C, thuần (không chạm máy, mọi nền):
//!
//! - [`precheck`]: chặn trước khi tra applier, gồm [`wrong_context`] (service/task mang
//!   `context = User`: gói không hợp lệ, `Failed`, không gửi phiên user) rồi [`not_ready`].
//! - [`not_ready`]: mặc định từ chối. Khi lõi chưa dựng được ngữ cảnh app của mục (thư mục cài,
//!   mã lần chạy), mục tầng B thành `Manual`, không gọi applier, không ghi journal, không gửi sang
//!   GUI (ADR 0014 "Chia việc cài đặt": "từ PR M tới PR C lõi coi mọi mục của 4 loại mới là
//!   `Manual`"). Đây chỉ là chặn khi thiếu ngữ cảnh; nguồn gốc gói (mục 2.9), cổng `install_tree`
//!   (mục 8 bước 3) và chặn chép (mục 7) là các cổng riêng, làm sau.
//! - Pha bật (mục 2.10): [`activation_order`], [`may_activate_app`], [`run_activate`],
//!   [`merge_activate`]. Pha bật chỉ **sửa** `ItemResult` của pha tạo (không thêm dòng), không ghi
//!   journal. Quyết định bật được chốt **một lần cho cả app** trước lần bật đầu tiên
//!   ([`may_activate_app`], kiểm ACL cây chương trình mới đúng một lần); [`run_activate`] chỉ nhận
//!   quyết định đã chốt. Chưa nối vào vòng áp: cần gom mục theo app (phần sau của PR C).
//! - Kế hoạch theo app trên máy đích (PR C2): [`PackageOrigin`], [`AppPlan`], [`plan_apps`] (chặn
//!   chép mục 7, chặn phần chạy quyền cao theo ACL từ máy nguồn mục 2.2a). Vòng áp dùng chúng ở C3.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use tos_model::{
    AppId, AppRecord, AppStrategy, Applier, ApplyContext, ApplyPhase, Arch, InstallScope,
    InstallTree, Item, ItemId, ItemKind, ItemResult, ItemStatus, Journal, JournalEntry,
    LogicalPath, Manifest, ModelError, Plan, RunContext, SettingKind, remap_sddl,
};

use crate::planner::{
    DestProbe, TargetMachine, TargetUser, UninstallName, arch_name, target_sid_of,
};

/// Câu của mục tầng B khi lõi chưa dựng được ngữ cảnh app ([`not_ready`]).
pub const NOT_SUPPORTED: &str = "làm tay: bản Transfer OS này chưa tạo lại được thành phần này của \
     ứng dụng (dịch vụ, tác vụ, lối tắt, đăng ký lớp); cài lại ứng dụng trên máy mới";

/// Câu khi mục service/task mang `context = User` ([`wrong_context`]).
pub const ADMIN_ONLY_IN_USER: &str = "gói không hợp lệ: dịch vụ và tác vụ theo lịch chỉ tạo bằng \
     quyền quản trị, không áp trong phiên người dùng";

/// Đuôi câu khi service/task đã tạo ở trạng thái tắt mà không được bật (ADR 0014 mục 2.10).
pub const NOT_ACTIVATED: &str = "đã tạo ở trạng thái tắt, bật sau khi kiểm tra";

/// Đuôi câu khi pha bật lỗi (ADR 0014 mục 2.10).
pub const ACTIVATE_FAILED: &str = "đã tạo nhưng chưa bật được";

/// Mục `Setting` thuộc 4 loại tầng B.
pub fn is_tier_b(kind: &ItemKind) -> bool {
    matches!(kind, ItemKind::Setting(s) if s.kind.is_tier_b())
}

/// Service và scheduled task luôn `context = Admin` (ADR 0014 mục 3, 4): mục mang `context = User`
/// (gói tự dựng) → `Failed` [`ADMIN_ONLY_IN_USER`]; nơi gọi không gửi nó sang phiên user, không
/// gọi applier. Mục khác → `None`.
pub fn wrong_context(item: &Item) -> Option<ItemResult> {
    let admin_only = matches!(
        &item.kind,
        ItemKind::Setting(s) if matches!(s.kind, SettingKind::Service | SettingKind::ScheduledTask)
    );
    (admin_only && item.context == RunContext::User).then(|| ItemResult {
        id: item.id,
        status: ItemStatus::Failed,
        message: Some(ADMIN_ONLY_IN_USER.into()),
    })
}

/// Chặn mục tầng B trước khi tra applier hay gửi phiên user: [`wrong_context`] rồi [`not_ready`].
/// `Some` → kết quả cuối của mục; nơi gọi không gọi applier, không ghi journal, không mở việc phiên
/// user.
pub fn precheck(item: &Item, ctx: &ApplyContext) -> Option<ItemResult> {
    wrong_context(item).or_else(|| not_ready(item, ctx))
}

/// Mục tầng B mà `ctx` chưa có ngữ cảnh app (`install_dir` hoặc `run_id`) → `Manual`
/// [`NOT_SUPPORTED`]; nơi gọi không gọi applier, không ghi journal, không mở việc phiên user.
/// Mục khác → `None`.
pub fn not_ready(item: &Item, ctx: &ApplyContext) -> Option<ItemResult> {
    if !is_tier_b(&item.kind) || (ctx.install_dir.is_some() && !ctx.run_id.is_empty()) {
        return None;
    }
    Some(ItemResult {
        id: item.id,
        status: ItemStatus::Manual,
        message: Some(NOT_SUPPORTED.into()),
    })
}

/// Thứ tự bật: 0 = service, 1 = task; loại khác không có pha bật.
fn activation_rank(kind: &ItemKind) -> Option<u8> {
    match kind {
        ItemKind::Setting(s) if s.kind == SettingKind::Service => Some(0),
        ItemKind::Setting(s) if s.kind == SettingKind::ScheduledTask => Some(1),
        _ => None,
    }
}

/// Chỉ số (trong `items`) các mục cần qua pha bật: service và task có kết quả pha tạo `Done`
/// (đúng mã mục ở cùng vị trí trong `results`; `results` ngắn hơn do dừng giữa chừng thì mục sau
/// không có kết quả, bỏ qua). Service trước, task sau (ADR 0014 mục 8 bước 5); trong mỗi loại
/// giữ thứ tự `items`, nên service phải **đã được sắp topo** từ pha tạo.
pub fn activation_order(items: &[Item], results: &[ItemResult]) -> Vec<usize> {
    let mut order: Vec<(u8, usize)> = items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| {
            let rank = activation_rank(&item.kind)?;
            let r = results.get(i)?;
            (r.id == item.id && r.status == ItemStatus::Done).then_some((rank, i))
        })
        .collect();
    order.sort();
    order.into_iter().map(|(_, i)| i).collect()
}

/// Trạng thái một thành phần thực thi của app sau pha tạo (đầu vào của [`may_activate_app`]).
/// "Đã giống" phải do nơi gọi phân loại tường minh (ADR 0014 mục 2.3): `Skipped` khác (kiến trúc
/// DLL không khớp, ứng dụng không chép nguyên khối...) là [`ComponentState::NotDone`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentState {
    Done,
    /// `Skipped` vì máy mới đã có thứ giống hệt (mục 2.3), tính như đạt.
    Equivalent,
    NotDone,
}

/// Quyết định bật service/task của **một app**, chốt một lần trước lần bật đầu tiên (ADR 0014 mục
/// 2.10): mọi thành phần thực thi `Done` hoặc đã giống, cổng mục 8 mở, và nếu app có phần chạy
/// quyền cao thì kiểm ACL cây chương trình **mới** (không dùng cache của pha tạo) đạt.
/// `fresh_acl` chỉ được gọi khi các điều kiện trước đều thỏa và `needs_acl`, đúng một lần; lỗi
/// khi kiểm do nơi gọi đổi thành `false`.
pub fn may_activate_app(
    components: &[ComponentState],
    gate_open: bool,
    needs_acl: bool,
    fresh_acl: impl FnOnce() -> bool,
) -> bool {
    components.iter().all(|c| *c != ComponentState::NotDone)
        && gate_open
        && (!needs_acl || fresh_acl())
}

/// Tên cài đặt của mục (cho câu kết quả); mục không phải `Setting` → chuỗi rỗng.
fn setting_name(item: &Item) -> &str {
    match &item.kind {
        ItemKind::Setting(s) => &s.name,
        _ => "",
    }
}

/// Kết quả cuối của một mục service/task sau pha bật (ADR 0014 mục 2.10; bảng Lead-P5 cho PR C):
///
/// | pha bật | kết quả |
/// |---|---|
/// | `Done` / `Skipped` (vd. task tắt ở máy cũ) | giữ nguyên kết quả pha tạo |
/// | lỗi khác | `Failed` "<tên>: đã tạo nhưng chưa bật được[: lý do]" |
/// | không chạy (`None`: điều kiện bật không thỏa) | `Manual` "<tên>: đã tạo ở trạng thái tắt, bật sau khi kiểm tra." |
pub fn merge_activate(
    item: &Item,
    create: &ItemResult,
    activate: Option<&ItemResult>,
) -> ItemResult {
    let name = setting_name(item);
    match activate {
        Some(a) if matches!(a.status, ItemStatus::Done | ItemStatus::Skipped) => create.clone(),
        Some(a) => ItemResult {
            id: create.id,
            status: ItemStatus::Failed,
            message: Some(match a.message.as_deref() {
                Some(m) if !m.is_empty() => format!("{name}: {ACTIVATE_FAILED}: {m}"),
                _ => format!("{name}: {ACTIVATE_FAILED}."),
            }),
        },
        None => ItemResult {
            id: create.id,
            status: ItemStatus::Manual,
            message: Some(format!("{name}: {NOT_ACTIVATED}.")),
        },
    }
}

/// Journal của pha bật: pha bật không ghi journal (hoàn tác pha tạo gỡ cả thứ đã bật), nên mọi lần
/// ghi hay giữ chỗ sao lưu đều bị từ chối và được nhớ lại để [`run_activate`] trả `Failed` kể cả
/// khi applier bỏ qua lỗi.
#[derive(Default)]
struct NoJournal {
    tried: bool,
}

impl NoJournal {
    fn refuse(&mut self) -> ModelError {
        self.tried = true;
        ModelError::Other("pha bật không ghi journal".into())
    }
}

impl Journal for NoJournal {
    fn record(&mut self, _: JournalEntry) -> Result<(), ModelError> {
        Err(self.refuse())
    }

    fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
        Err(self.refuse())
    }
}

/// Pha bật (ADR 0014 mục 2.10) trên kết quả pha tạo. `ready`: chỉ số mục (trong `items`) → ngữ
/// cảnh app của mục, chỉ có khi app của mục **đã được chốt cho bật** ([`may_activate_app`]); mục
/// trong [`activation_order`] mà không có trong `ready` → `Manual` [`NOT_ACTIVATED`], không gọi
/// applier. Mục có trong `ready`: gọi applier nhận mục với `phase = Activate`, journal từ chối
/// mọi lần ghi, rồi [`merge_activate`]. Không có applier hoặc applier đã thử ghi journal →
/// `Failed` [`ACTIVATE_FAILED`]. Thứ tự lấy từ `results` **trước** khi sửa: một mục bật lỗi không
/// làm đổi quyết định của mục sau.
pub fn run_activate(
    items: &[Item],
    results: &mut [ItemResult],
    appliers: &[&dyn Applier],
    ready: &BTreeMap<usize, ApplyContext>,
) {
    for i in activation_order(items, results) {
        let item = &items[i];
        let outcome = ready.get(&i).map(|ctx| {
            let mut ctx = ctx.clone();
            ctx.phase = ApplyPhase::Activate;
            let failed = |m: &str| ItemResult {
                id: item.id,
                status: ItemStatus::Failed,
                message: Some(m.into()),
            };
            match appliers.iter().find(|a| a.can_apply(&item.kind)) {
                None => failed("không có bộ áp dụng cho pha bật"),
                Some(a) => {
                    let mut journal = NoJournal::default();
                    let r = a.apply(item, None, &ctx, &mut journal);
                    if journal.tried {
                        failed("bộ áp dụng ghi journal ở pha bật")
                    } else {
                        r
                    }
                }
            }
        });
        results[i] = merge_activate(item, &results[i], outcome.as_ref());
    }
}

// ---------------------------------------------------------------------------------------------
// Kế hoạch theo app trên máy đích (PR C2): chặn chép (mục 7), chặn phần chạy quyền cao theo ACL từ
// máy nguồn (mục 2.2a), nguồn gốc gói (mục 2.9). Thuần: mọi thông tin máy đích qua `DestProbe`.
// ---------------------------------------------------------------------------------------------

/// Nguồn gốc gói đang áp (ADR 0014 mục 2.9). **Bên mở gói đặt**, không suy từ gói hay thư mục; chưa
/// biết thì `PlainFile` (fail-closed). `Paired`: chính tiến trình này vừa nhận gói qua kết nối đã ghép
/// đôi, bằng chứng trong bộ nhớ đi cùng reader của lần nhận đó; `EncryptedFile`: reader mở gói mã hóa.
///
/// Không `Clone`/`Copy`: `Paired` mang [`PairedEvidence`] (không dựng được ngoài module nhận), một gói,
/// một lần áp.
#[derive(Debug, Default)]
pub enum PackageOrigin {
    Paired(PairedEvidence),
    EncryptedFile,
    #[default]
    PlainFile,
}

/// Bằng chứng "chính tiến trình này vừa nhận gói qua kết nối đã ghép đôi" (ADR 0014 mục 2.9). Trường
/// riêng tư, không hàm dựng công khai, không `Default`/`Clone`/`Deserialize`: chưa ai tạo được; module
/// nhận gói thêm hàm dựng (PR C3).
#[derive(Debug)]
pub struct PairedEvidence {
    _private: (),
}

/// Kế hoạch một app của `Plan.apps` có trong gói (ADR 0014 mục 7, 8). Mọi trường chép từ
/// `AppRecord`/`AppChoice`; `blocked`, `elevated_blocked` chỉ tính cho `strategy = CopyWhole`.
#[derive(Clone, Debug, PartialEq)]
pub struct AppPlan {
    pub app: AppId,
    pub name: String,
    /// Cách chuyển người dùng chọn (`AppChoice.strategy`).
    pub strategy: AppStrategy,
    pub install_dir: Option<LogicalPath>,
    /// Thành phần của app có trong `Job.items`, theo thứ tự `Job.items`. Mục dữ liệu có thể thuộc
    /// nhiều app nhưng chỉ có một lần trong `Job.items` (áp một lần).
    pub items: Vec<ItemId>,
    /// App `CopyWhole` bị chặn trên máy đích (mục 7): mọi thành phần thực thi `Skipped`, dữ liệu vẫn
    /// áp theo `selected`. Nhiều lý do nối bằng "; ".
    pub blocked: Option<String>,
    /// App `CopyWhole` không bị chặn nhưng ACL từ máy nguồn của một mục dưới `install_dir` không đạt
    /// (mục 2.2a): mọi phần chạy quyền cao `Manual` ngay từ đầu; file và phần còn lại vẫn áp.
    pub elevated_blocked: Option<String>,
    /// Chạy thử (mục 9): `AppChoice.launch_check`, app `CopyWhole` và có `main_exe`.
    pub launch_check: bool,
    pub main_exe: Option<LogicalPath>,
    pub install_tree: InstallTree,
    pub runtimes: Vec<String>,
    pub scope: Option<InstallScope>,
}

/// Dò máy đích không được (lỗi, hay bản dò không hỗ trợ): chặn, không coi là "chưa có".
pub const BLOCK_PROBE: &str = "không kiểm tra được máy mới";
/// Máy đích có khóa Uninstall cùng tên và nhà phát hành.
pub const BLOCK_INSTALLED: &str = "máy mới đã cài ứng dụng này; muốn thì chọn cài lại";
/// Thư mục cài đích đã tồn tại.
pub const BLOCK_DIR_EXISTS: &str = "thư mục cài đã có trên máy mới";
/// Service, task, gốc Classes có `path` cùng tên đã có trên máy đích (mục 2.3).
pub const BLOCK_COMPONENT: &str = "máy mới đã có dịch vụ, tác vụ hoặc đăng ký lớp cùng tên";
/// `install_dir` thiếu hoặc `install_tree.files == 0` (gói cũ, mục 9): không chép nguyên khối được.
pub const BLOCK_NO_TREE: &str = "gói không ghi đủ thư mục cài của ứng dụng";
/// Lý do của `elevated_blocked` (mục 2.2a).
pub const ELEVATED_ACL: &str = "quyền tệp từ máy cũ cho người dùng thường sửa";

/// Đầu vào của [`plan_apps`], do planner dựng.
pub struct AppInputs<'a> {
    pub manifest: &'a Manifest,
    pub plan: &'a Plan,
    /// `Job.items` đã xếp.
    pub items: &'a [Item],
    pub ctx: &'a ApplyContext,
    pub target: &'a TargetMachine,
    /// User đích đã ánh xạ và có hồ sơ (HKCU dò Uninstall).
    pub homes: &'a [TargetUser],
    pub probe: Option<&'a dyn DestProbe>,
}

/// Kế hoạch theo app (ADR 0014 mục 7, 8). App trong `Plan.apps` mà không có trong gói thì bỏ (planner
/// đã báo). Lý do chặn của máy nguồn (`AppRecord.blocks`) không xét ở đây: kiểm gói từ chối `CopyWhole`
/// có `blocks`, và máy đích chỉ đổi được cách chuyển theo bảng ADR 0011.
pub fn plan_apps(input: &AppInputs<'_>) -> Vec<AppPlan> {
    let records: BTreeMap<AppId, &AppRecord> =
        input.manifest.apps.iter().map(|a| (a.id, a)).collect();
    let mut uninstall: Option<Result<Vec<UninstallName>, String>> = None;
    input
        .plan
        .apps
        .iter()
        .filter_map(|choice| {
            let rec = records.get(&choice.app)?;
            let comps: BTreeSet<ItemId> = rec.components.iter().copied().collect();
            let items: Vec<ItemId> = input
                .items
                .iter()
                .map(|i| i.id)
                .filter(|id| comps.contains(id))
                .collect();
            let whole = choice.strategy == AppStrategy::CopyWhole;
            let mut plan = AppPlan {
                app: rec.id,
                name: rec.name.clone(),
                strategy: choice.strategy,
                install_dir: rec.install_dir.clone(),
                items,
                blocked: None,
                elevated_blocked: None,
                launch_check: whole && choice.launch_check && rec.main_exe.is_some(),
                main_exe: rec.main_exe.clone(),
                install_tree: rec.install_tree,
                runtimes: rec.runtimes.clone(),
                scope: rec.scope.clone(),
            };
            if whole {
                let why = block_reasons(input, rec, &plan.items, &mut uninstall);
                if why.is_empty() {
                    plan.elevated_blocked = elevated_block(input, rec, &plan.items);
                } else {
                    plan.blocked = Some(why.join("; "));
                }
            }
            Some(plan)
        })
        .collect()
}

/// Lý do chặn chép của máy đích (mục 7), không trùng, theo thứ tự kiểm.
fn block_reasons(
    input: &AppInputs<'_>,
    rec: &AppRecord,
    items: &[ItemId],
    uninstall: &mut Option<Result<Vec<UninstallName>, String>>,
) -> Vec<String> {
    let mut why: Vec<String> = Vec::new();
    let mut add = |s: String| {
        if !why.contains(&s) {
            why.push(s);
        }
    };
    let Some(probe) = input.probe else {
        add(BLOCK_PROBE.into());
        return why;
    };
    let Some(dir) = rec
        .install_dir
        .as_ref()
        .filter(|_| rec.install_tree.files > 0)
    else {
        add(BLOCK_NO_TREE.into());
        return why;
    };
    let target = input.target.info.arch;
    if let Some(arch) = rec.arch
        && !arch_runs_on(arch, target)
    {
        add(format!(
            "ứng dụng {} không chạy được trên máy mới {}",
            arch_name(arch),
            arch_name(target)
        ));
    }
    let names = uninstall.get_or_insert_with(|| probe.uninstall_names(input.homes));
    match names {
        Ok(list) if list.iter().any(|u| same_app(u, rec)) => add(BLOCK_INSTALLED.into()),
        Ok(_) => {}
        Err(_) => add(BLOCK_PROBE.into()),
    }
    match input.ctx.resolve(dir).map(|p| probe.exists(&p)) {
        Ok(Ok(true)) => add(BLOCK_DIR_EXISTS.into()),
        Ok(Ok(false)) => {}
        Ok(Err(_)) | Err(_) => add(BLOCK_PROBE.into()),
    }
    let by_id: BTreeMap<ItemId, &Item> = input.items.iter().map(|i| (i.id, i)).collect();
    for id in items {
        let Some(item) = by_id.get(id) else { continue };
        let ItemKind::Setting(s) = &item.kind else {
            continue;
        };
        if !matches!(
            s.kind,
            SettingKind::Service | SettingKind::ScheduledTask | SettingKind::ClassRegistration
        ) {
            continue;
        }
        // Mục user dò trong hive của user đích đã ánh xạ; chưa ánh xạ được → không dò được.
        let user = match target_sid_of(item, input.plan, input.target) {
            Some(sid) => sid,
            None => {
                add(BLOCK_PROBE.into());
                continue;
            }
        };
        match probe.component_exists(s, user.as_ref()) {
            Ok(true) => add(BLOCK_COMPONENT.into()),
            Ok(false) => {}
            Err(_) => add(BLOCK_PROBE.into()),
        }
    }
    why
}

/// ACL từ máy nguồn (mục 2.2a, "kiểm trước khi ghi"): app có phần chạy quyền cao mà SDDL (đã đổi SID
/// theo `sid_map`) của một `File`/`Directory` dưới `install_dir` **trong manifest** không đạt luật cây
/// chương trình → [`ELEVATED_ACL`]. Mục không mang SDDL kế thừa ACL của máy đích: kiểm sau khi ghi.
fn elevated_block(input: &AppInputs<'_>, rec: &AppRecord, items: &[ItemId]) -> Option<String> {
    let probe = input.probe?;
    let dir = rec.install_dir.as_ref()?;
    let ids: BTreeSet<ItemId> = items.iter().copied().collect();
    let elevated = input.items.iter().any(|i| {
        ids.contains(&i.id) && matches!(&i.kind, ItemKind::Setting(s) if probe.runs_elevated(s))
    });
    if !elevated {
        return None;
    }
    let weak = input.manifest.items.iter().any(|i| {
        let (path, sddl) = match &i.kind {
            ItemKind::File(f) => (&f.path, f.sddl.as_deref()),
            ItemKind::Directory(d) => (&d.path, d.sddl.as_deref()),
            _ => return false,
        };
        is_under(path, dir)
            && sddl.is_some_and(|s| !probe.sddl_secure(&remap_sddl(s, &input.ctx.sid_map)))
    });
    weak.then(|| ELEVATED_ACL.to_string())
}

/// Kiến trúc của exe chính chạy được trên máy đích: x86/x64 chạy trên ARM64 qua giả lập; ARM64 chỉ
/// chạy trên ARM64; máy x86 chỉ chạy x86.
pub fn arch_runs_on(app: Arch, target: Arch) -> bool {
    match target {
        Arch::Arm64 => true,
        Arch::X64 => matches!(app, Arch::X64 | Arch::X86),
        Arch::X86 => app == Arch::X86,
    }
}

/// Khóa Uninstall khớp app: `DisplayName` và nhà phát hành giống nhau, không phân biệt hoa thường, bỏ
/// khoảng trắng hai đầu; thiếu nhà phát hành ở cả hai phía cũng là giống (ADR 0014 mục 7).
fn same_app(u: &UninstallName, rec: &AppRecord) -> bool {
    let norm = |s: Option<&str>| s.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    norm(Some(&u.name)) == norm(Some(&rec.name))
        && norm(u.publisher.as_deref()) == norm(rec.publisher.as_deref())
}

/// `p` nằm dưới hoặc bằng `dir` (cùng gốc, so theo thành phần, không phân biệt hoa thường), như
/// `tos_model::apps` (hàm đó không công khai).
// TODO(P6-3): đổi sang `tos_model::name::path_under_loose` cùng lúc với `Manifest::narrowed` (sigma,
// bảng upcase NTFS; test `greek_medial_sigma_still_counts_as_inside_tree`).
fn is_under(p: &LogicalPath, dir: &LogicalPath) -> bool {
    if p.root != dir.root {
        return false;
    }
    if dir.rel.is_empty() {
        return true;
    }
    let (prefix, rel) = (dir.rel.to_lowercase(), p.rel.to_lowercase());
    rel == prefix
        || rel
            .strip_prefix(&prefix)
            .is_some_and(|r| r.starts_with('\\'))
}

#[cfg(test)]
#[path = "app_plan_tests.rs"]
mod app_plan_tests;
