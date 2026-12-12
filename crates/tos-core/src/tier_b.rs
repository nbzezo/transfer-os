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

use std::collections::BTreeMap;
use std::path::PathBuf;

use tos_model::{
    Applier, ApplyContext, ApplyPhase, Item, ItemKind, ItemResult, ItemStatus, Journal,
    JournalEntry, ModelError, RunContext, SettingKind,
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
