//! Cài đặt Phase 2 trong `tos-cli` (R-P2-8, R-P2-11).
//!
//! - Máy cũ thu mọi loại đã có (Wi-Fi, biến môi trường, cấu hình lập trình, vùng/múi giờ, gói
//!   điện năng, hosts, proxy, font, cá nhân hóa, máy in, ổ mạng, VPN, Credential, chứng chỉ) vào
//!   manifest, kể cả mục của user: GUI (P3-6) sẽ áp chúng trong phiên user. Loại chỉ đọc được
//!   trong phiên (máy in mạng, ổ mạng, Credential, chứng chỉ) chỉ thu của user đang chạy tos-cli.
//!   Nội dung file (font, hình nền, VPN) đi bằng luồng trong gói, đọc từ bản chụp (ADR 0010).
//! - Máy mới: `tos-cli` chỉ là **một tiến trình admin**, không có phiên của user đích. Mục
//!   `RunContext::Admin` đi qua applier theo `Applier::name()`, ghi journal trước khi sửa máy. Mục
//!   `RunContext::User` không gọi applier, không ghi journal: thành `ItemStatus::Manual` và một
//!   [`ManualTask`], trừ các loại `tos_core::admin_applies_user_item` cho tiến trình admin áp (file trong hồ sơ, khóa
//!   registry của app ghi vào hive của SID đích).
//! - Không bao giờ đưa payload/undo vào thông báo, nhật ký hay việc làm tay (ADR 0008): chỉ tên mục.

use std::collections::BTreeMap;
use std::sync::Arc;

use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalEntry, ManualTask, ModelError, PathRoot, RunContext, SettingKind, Sid,
};

use crate::Env;

pub type SharedCollector = Arc<dyn Collector + Send + Sync>;
pub type SharedApplier = Arc<dyn Applier + Send + Sync>;

/// Collector chạy trên máy cũ (máy thật) hoặc của test (`TestMachine::collectors`).
pub(crate) fn collectors(env: &Env) -> Vec<Box<dyn Collector>> {
    match &env.test {
        Some(t) => t
            .collectors
            .iter()
            .map(|c| Box::new(SharedC(c.clone())) as Box<dyn Collector>)
            .collect(),
        // Mục của user vẫn thu vào gói (GUI áp sau); tos-cli biến chúng thành việc làm tay.
        None => tos_core::source::setting_collectors(),
    }
}

/// Bộ áp dụng cài đặt và khóa registry của app (ngoài `FileApplier`); tra theo
/// `Applier::can_apply`, hoàn tác theo `name()`.
pub(crate) fn appliers(env: &Env) -> Vec<Box<dyn Applier>> {
    match &env.test {
        Some(t) => t
            .appliers
            .iter()
            .map(|a| Box::new(Shared(a.clone())) as Box<dyn Applier>)
            .collect(),
        None => real_appliers(),
    }
}

/// Bảng applier của máy thật: cài đặt (chung với agent) và thành phần app tầng A (P4-3).
fn real_appliers() -> Vec<Box<dyn Applier>> {
    let mut all = tos_core::win::setting_appliers();
    all.extend(tos_core::win::app_appliers());
    all
}

/// Mục sẽ thành việc làm tay khi áp bằng `tos-cli` (R-P2-11): mục của user mà hàm quyết định chung
/// [`tos_core::admin_applies_user_item`] không cho tiến trình admin áp (cài đặt ghi HKCU của phiên đang chạy, khóa
/// registry của user chưa qua kiểm ánh xạ...). Dùng `job.ctx` của kế hoạch máy đích.
pub(crate) fn is_manual(item: &Item, ctx: &ApplyContext) -> bool {
    item.context == RunContext::User && !tos_core::admin_applies_user_item(item, ctx)
}

/// Như [`is_manual`] lúc quét ở máy cũ, khi chưa có ánh xạ: giả sử ánh xạ của chủ mục sẽ qua kiểm ở máy mới (không
/// qua thì kế hoạch bị chặn, không áp mục nào). Chỉ để báo trước.
pub(crate) fn is_manual_at_source(item: &Item) -> bool {
    let mut ctx = ApplyContext::default();
    if let Some(owner) = &item.owner {
        ctx.roots
            .insert(PathRoot::Profile(owner.clone()), String::new());
    }
    is_manual(item, &ctx)
}

/// User đích đang đăng nhập (test: `TestMachine::signed_in`).
pub(crate) fn signed_in(env: &Env, sid: &Sid) -> bool {
    match &env.test {
        Some(t) => t.signed_in.contains(sid),
        None => tos_core::win::user_signed_in(sid),
    }
}

/// Kết quả của một mục làm tay: không gọi applier, không ghi journal.
pub(crate) fn manual_result(item: &Item) -> ItemResult {
    ItemResult {
        id: item.id,
        status: ItemStatus::Manual,
        message: Some(format!(
            "làm tay: {} (tos-cli không áp được vào phiên của user)",
            what(item).0
        )),
    }
}

/// (tiêu đề, việc người dùng tự làm) theo loại mục. Không dùng payload.
fn what(item: &Item) -> (&'static str, &'static str) {
    match &item.kind {
        ItemKind::Setting(s) => match s.kind {
            SettingKind::EnvVar => (
                "Đặt lại biến môi trường của user",
                "mở Start, gõ \"environment variables\", chọn \"Edit environment variables for your account\" và thêm lại các biến dưới đây (xem giá trị trên máy cũ)",
            ),
            SettingKind::WifiProfile => (
                "Kết nối lại Wi-Fi",
                "kết nối lại các mạng dưới đây và nhập mật khẩu",
            ),
            SettingKind::Printer => (
                "Thêm lại máy in",
                "mở Settings → Bluetooth & devices → Printers & scanners → Add device và thêm các máy in dưới đây",
            ),
            SettingKind::MappedDrive => (
                "Kết nối lại ổ mạng",
                "mở File Explorer → This PC → Map network drive, dùng đúng chữ ổ và đường dẫn dưới đây",
            ),
            SettingKind::Vpn => (
                "Thiết lập lại VPN",
                "mở Settings → Network & internet → VPN → Add VPN cho các kết nối dưới đây",
            ),
            SettingKind::Credential => (
                "Đăng nhập lại các tài khoản đã lưu",
                "đăng nhập lại khi ứng dụng hoặc trang web hỏi (mật khẩu đã lưu không được chuyển)",
            ),
            SettingKind::Certificate => (
                "Cài lại chứng chỉ",
                "nhập lại các chứng chỉ dưới đây từ nguồn gốc (tệp .pfx hoặc quản trị viên)",
            ),
            SettingKind::Personalization => (
                "Đặt lại giao diện",
                "mở Settings → Personalization và chỉnh lại",
            ),
            SettingKind::Regional => (
                "Đặt lại ngôn ngữ và vùng",
                "mở Settings → Time & language và chỉnh lại",
            ),
            SettingKind::PowerPlan => (
                "Đặt lại chế độ nguồn",
                "mở Settings → System → Power & battery và chỉnh lại",
            ),
            SettingKind::Font => (
                "Cài lại phông chữ",
                "cài lại các phông chữ dưới đây cho tài khoản này",
            ),
            SettingKind::Hosts | SettingKind::Proxy => (
                "Đặt lại cấu hình mạng",
                "chỉnh lại các mục dưới đây trong Settings → Network & internet",
            ),
            // ADR 0014: tos-cli không áp thành phần của ứng dụng chép nguyên khối.
            SettingKind::Service
            | SettingKind::ScheduledTask
            | SettingKind::Shortcut
            | SettingKind::ClassRegistration => (
                "Cài lại ứng dụng",
                "cài lại các ứng dụng có thành phần dưới đây (dịch vụ, tác vụ theo lịch, lối tắt, đăng ký COM và liên kết tệp)",
            ),
        },
        ItemKind::RegistryKey(_) => (
            "Đặt lại cài đặt ứng dụng",
            "mở từng ứng dụng dưới đây và chỉnh lại cài đặt",
        ),
        ItemKind::File(_) | ItemKind::Directory(_) => {
            ("Chép tay file của user", "chép các file dưới đây từ máy cũ")
        }
    }
}

/// Tên hiển thị của mục (không phải payload).
fn label(item: &Item) -> String {
    match &item.kind {
        ItemKind::Setting(s) => s.name.clone(),
        ItemKind::RegistryKey(r) => r.key.clone(),
        ItemKind::File(f) => f.path.rel.clone(),
        ItemKind::Directory(d) => d.path.rel.clone(),
    }
}

/// Gom các mục làm tay theo (loại việc, tài khoản đích) thành danh sách việc, giữ thứ tự gặp.
/// `account(owner)`: tài khoản đích của user nguồn.
pub(crate) fn manual_tasks(
    items: &[&Item],
    account: impl Fn(Option<&Sid>) -> String,
) -> Vec<ManualTask> {
    let mut order: Vec<(&'static str, String)> = Vec::new();
    let mut groups: BTreeMap<(&'static str, String), (&'static str, Vec<String>)> = BTreeMap::new();
    for item in items {
        let (title, how) = what(item);
        let key = (title, account(item.owner.as_ref()));
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups
            .entry(key)
            .or_insert((how, vec![]))
            .1
            .push(label(item));
    }
    order
        .into_iter()
        .map(|key| {
            let (how, names) = &groups[&key];
            ManualTask {
                title: key.0.to_string(),
                detail: format!(
                    "Đăng nhập tài khoản {} trên máy mới, rồi {how}: {}.",
                    key.1,
                    names.join(", ")
                ),
                app: None,
            }
        })
        .collect()
}

/// `Arc<dyn Applier>` của test dùng như `Box<dyn Applier>`.
struct Shared(SharedApplier);

/// Collector của test dùng chung giữa các lệnh.
struct SharedC(SharedCollector);

impl Collector for SharedC {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn context(&self) -> RunContext {
        self.0.context()
    }

    fn collect(&self, users: &[tos_model::UserProfile]) -> Result<Vec<Collected>, ModelError> {
        self.0.collect(users)
    }
}

impl Applier for Shared {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        self.0.can_apply(kind)
    }

    fn apply(
        &self,
        item: &Item,
        data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        self.0.apply(item, data, ctx, journal)
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        self.0.undo(entry)
    }
}

#[cfg(test)]
mod tests {
    /// R-P2-9: mỗi loại cài đặt máy cũ thu đều có applier cùng tên trên máy mới (hoàn tác tra
    /// theo tên); cấu hình lập trình là file, đi qua `FileApplier`.
    #[test]
    fn real_appliers_cover_every_collected_setting() {
        let env = crate::Env::real(Box::new(|_| false), false).unwrap();
        let collected: Vec<_> = super::collectors(&env).iter().map(|c| c.name()).collect();
        let appliers: Vec<_> = super::real_appliers().iter().map(|a| a.name()).collect();
        let mut unique = appliers.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), appliers.len(), "{appliers:?}");
        for name in &collected {
            assert!(
                *name == "dev_config" || appliers.contains(name),
                "thiếu applier cho {name}"
            );
        }
        for kind in [
            "regional",
            "power_plan",
            "hosts",
            "proxy",
            "font",
            "personalization",
            "printer",
            "mapped_drive",
            "vpn",
            "credential",
            "certificate",
        ] {
            assert!(collected.contains(&kind), "chưa thu {kind}");
        }
    }

    use super::*;
    use tos_core::source::group_of;
    use tos_model::{ItemId, LogicalPath, SettingItem};

    fn item(id: u64, context: RunContext, owner: Option<&str>, kind: ItemKind) -> Item {
        Item {
            id: ItemId(id),
            group: String::new(),
            context,
            owner: owner.map(|s| Sid(s.into())),
            kind,
        }
    }

    fn setting(kind: SettingKind, name: &str) -> ItemKind {
        ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload: serde_json::json!({ "value": "FAKE-SECRET-VALUE" }),
            streams: vec![],
        })
    }

    #[test]
    fn user_items_are_manual_except_profile_files() {
        let sid = "S-1-5-21-1-2-3-1001";
        let env = item(
            0,
            RunContext::User,
            Some(sid),
            setting(SettingKind::EnvVar, "A"),
        );
        let ctx = {
            let mut c = ApplyContext::default();
            c.roots
                .insert(PathRoot::Profile(Sid(sid.into())), r"C:\Users\an".into());
            c
        };
        assert!(is_manual(&env, &ctx));
        let sys = item(
            1,
            RunContext::Admin,
            None,
            setting(SettingKind::EnvVar, "B"),
        );
        assert!(!is_manual(&sys, &ctx));
        let dir = ItemKind::Directory(tos_model::DirItem {
            path: LogicalPath::new(PathRoot::Profile(Sid(sid.into())), ".ssh").unwrap(),
            sddl: None,
            attributes: 0x10,
        });
        assert!(!is_manual(&item(2, RunContext::User, Some(sid), dir), &ctx));
        let outside = ItemKind::Directory(tos_model::DirItem {
            path: LogicalPath::new(PathRoot::ProgramData, "x").unwrap(),
            sddl: None,
            attributes: 0x10,
        });
        assert!(is_manual(
            &item(3, RunContext::User, Some(sid), outside),
            &ctx
        ));
        // Khóa registry của user (P4-3b): tự áp khi ánh xạ đã qua kiểm; chưa thì việc làm tay.
        let key = ItemKind::RegistryKey(tos_model::RegistryItem {
            hive: tos_model::RegHive::User(Sid(sid.into())),
            key: r"Software\Acme".into(),
            view: tos_model::RegView::Native,
            sddl: None,
            values: vec![],
        });
        let key = item(4, RunContext::User, Some(sid), key);
        assert!(!is_manual(&key, &ctx));
        assert!(is_manual(&key, &ApplyContext::default()));
        assert!(!is_manual_at_source(&key));
        assert!(is_manual_at_source(&env));
    }

    #[test]
    fn manual_tasks_group_names_without_payload() {
        let (a, b) = ("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002");
        let items = [
            item(
                0,
                RunContext::User,
                Some(a),
                setting(SettingKind::EnvVar, "GOPATH"),
            ),
            item(
                1,
                RunContext::User,
                Some(a),
                setting(SettingKind::EnvVar, "JAVA_HOME"),
            ),
            item(
                2,
                RunContext::User,
                Some(b),
                setting(SettingKind::EnvVar, "GOPATH"),
            ),
            item(
                3,
                RunContext::User,
                Some(a),
                setting(SettingKind::Credential, "git:https://x"),
            ),
        ];
        let refs: Vec<&Item> = items.iter().collect();
        let tasks = manual_tasks(&refs, |o| match o.map(|s| s.0.as_str()) {
            Some(x) if x == a => "an".into(),
            _ => "binh".into(),
        });
        assert_eq!(tasks.len(), 3, "{tasks:?}");
        assert_eq!(tasks[0].title, "Đặt lại biến môi trường của user");
        assert!(tasks[0].detail.contains("an") && tasks[0].detail.contains("GOPATH, JAVA_HOME"));
        assert!(tasks[1].detail.contains("binh"));
        assert_eq!(tasks[2].title, "Đăng nhập lại các tài khoản đã lưu");
        for t in &tasks {
            assert!(!t.detail.contains("FAKE-SECRET") && !t.title.contains("FAKE-SECRET"));
        }
    }

    #[test]
    fn groups() {
        assert_eq!(
            group_of("env_var", RunContext::User),
            "Biến môi trường (user)"
        );
        assert_eq!(group_of("wifi_profile", RunContext::Admin), "Wi-Fi");
    }
}
