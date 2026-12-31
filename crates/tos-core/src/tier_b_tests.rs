//! Test của khung tầng B (`tier_b.rs`, ADR 0014 mục 2.10; PR C).

use std::cell::RefCell;
use std::collections::BTreeMap;

use tos_model::{
    Applier, ApplyContext, ApplyPhase, Item, ItemData, ItemId, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingItem, SettingKind,
};

use crate::tier_b::*;

fn setting(id: u64, kind: SettingKind, name: &str) -> Item {
    Item {
        id: ItemId(id),
        group: "Ứng dụng".into(),
        context: RunContext::Admin,
        owner: None,
        kind: ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload: serde_json::Value::Null,
            streams: vec![],
        }),
    }
}

fn res(item: &Item, status: ItemStatus, message: &str) -> ItemResult {
    ItemResult {
        id: item.id,
        status,
        message: Some(message.into()),
    }
}

fn app_ctx() -> ApplyContext {
    ApplyContext {
        run_id: "0123456789abcdef0123456789abcdef".into(),
        install_dir: Some(r"c:\program files\acme".into()),
        ..ApplyContext::default()
    }
}

#[test]
fn not_ready_makes_all_four_kinds_manual_without_app_context() {
    let kinds = [
        SettingKind::Service,
        SettingKind::ScheduledTask,
        SettingKind::Shortcut,
        SettingKind::ClassRegistration,
    ];
    for (n, kind) in kinds.into_iter().enumerate() {
        let item = setting(n as u64, kind, "x");
        for ctx in [
            ApplyContext::default(),
            ApplyContext {
                run_id: String::new(),
                ..app_ctx()
            },
            ApplyContext {
                install_dir: None,
                ..app_ctx()
            },
        ] {
            let r = not_ready(&item, &ctx).expect("tầng B thiếu ngữ cảnh");
            assert_eq!(r.id, item.id);
            assert_eq!(r.status, ItemStatus::Manual);
            assert_eq!(r.message.as_deref(), Some(NOT_SUPPORTED));
        }
        assert!(not_ready(&item, &app_ctx()).is_none(), "{kind:?}");
    }
}

/// Service, task mang `context = User` (gói tự dựng): `Failed`, kể cả khi đủ ngữ cảnh app, trước
/// `not_ready`; lối tắt, đăng ký lớp của user và mọi mục `Admin` không bị chặn ở bước này.
#[test]
fn precheck_fails_user_context_services_and_tasks() {
    for kind in [SettingKind::Service, SettingKind::ScheduledTask] {
        let mut item = setting(9, kind, "x");
        item.context = RunContext::User;
        for ctx in [app_ctx(), ApplyContext::default()] {
            let r = precheck(&item, &ctx).unwrap();
            assert_eq!(r.status, ItemStatus::Failed);
            assert_eq!(r.message.as_deref(), Some(ADMIN_ONLY_IN_USER));
        }
        item.context = RunContext::Admin;
        assert!(wrong_context(&item).is_none());
        assert!(precheck(&item, &app_ctx()).is_none());
    }
    for kind in [SettingKind::Shortcut, SettingKind::ClassRegistration] {
        let mut item = setting(9, kind, "x");
        item.context = RunContext::User;
        assert!(wrong_context(&item).is_none());
        assert!(precheck(&item, &app_ctx()).is_none());
        assert_eq!(
            precheck(&item, &ApplyContext::default()).unwrap().status,
            ItemStatus::Manual
        );
    }
}

#[test]
fn not_ready_ignores_other_items() {
    let wifi = setting(1, SettingKind::WifiProfile, "Nhà");
    assert!(not_ready(&wifi, &ApplyContext::default()).is_none());
    let dir = Item {
        kind: ItemKind::Directory(tos_model::DirItem {
            path: tos_model::LogicalPath {
                root: tos_model::PathRoot::ProgramFiles,
                rel: "Acme".into(),
            },
            attributes: 0,
            sddl: None,
        }),
        ..wifi
    };
    assert!(not_ready(&dir, &ApplyContext::default()).is_none());
}

#[test]
fn activation_order_takes_done_services_then_tasks() {
    let items = [
        setting(1, SettingKind::ScheduledTask, "\\Acme\\T1"),
        setting(2, SettingKind::Service, "S1"),
        setting(3, SettingKind::Shortcut, "Acme.lnk"),
        setting(4, SettingKind::Service, "S2"),
        setting(5, SettingKind::Service, "S3"),
        setting(6, SettingKind::ScheduledTask, "\\Acme\\T2"),
        setting(7, SettingKind::ClassRegistration, ".acme"),
    ];
    let results: Vec<_> = items
        .iter()
        .map(|i| {
            let status = if i.id == ItemId(5) {
                ItemStatus::Manual
            } else {
                ItemStatus::Done
            };
            res(i, status, "")
        })
        .collect();
    // S3 Manual (xung đột) không bật; shortcut, classes không có pha bật.
    assert_eq!(activation_order(&items, &results), [1, 3, 0, 5]);
}

#[test]
fn activation_order_tolerates_short_or_mismatched_results() {
    let items = [
        setting(1, SettingKind::Service, "S1"),
        setting(2, SettingKind::Service, "S2"),
        setting(3, SettingKind::ScheduledTask, "\\T"),
    ];
    // Dừng giữa chừng: chỉ có kết quả mục đầu.
    let short = [res(&items[0], ItemStatus::Done, "")];
    assert_eq!(activation_order(&items, &short), [0]);
    // Mã mục lệch vị trí → bỏ qua, không bật nhầm.
    let shifted = [
        res(&items[1], ItemStatus::Done, ""),
        res(&items[0], ItemStatus::Done, ""),
    ];
    assert!(activation_order(&items, &shifted).is_empty());
}

#[test]
fn merge_activate_follows_table() {
    let item = setting(1, SettingKind::Service, "AcmeSync");
    let create = res(&item, ItemStatus::Done, "Đã tạo dịch vụ AcmeSync.");
    // Bật được hoặc giữ tắt như máy cũ → giữ kết quả pha tạo.
    for s in [ItemStatus::Done, ItemStatus::Skipped] {
        let a = res(&item, s, "Đã bật dịch vụ AcmeSync.");
        assert_eq!(merge_activate(&item, &create, Some(&a)), create);
    }
    // Lỗi → Failed kèm lý do.
    for s in [ItemStatus::Failed, ItemStatus::Manual] {
        let a = res(&item, s, "dấu sở hữu không khớp");
        let r = merge_activate(&item, &create, Some(&a));
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(
            r.message.as_deref(),
            Some("AcmeSync: đã tạo nhưng chưa bật được: dấu sở hữu không khớp")
        );
    }
    let bare = ItemResult {
        message: None,
        ..res(&item, ItemStatus::Failed, "")
    };
    assert_eq!(
        merge_activate(&item, &create, Some(&bare))
            .message
            .as_deref(),
        Some("AcmeSync: đã tạo nhưng chưa bật được.")
    );
    // Không chạy vì điều kiện → Manual.
    let r = merge_activate(&item, &create, None);
    assert_eq!(r.status, ItemStatus::Manual);
    assert_eq!(
        r.message.as_deref(),
        Some("AcmeSync: đã tạo ở trạng thái tắt, bật sau khi kiểm tra.")
    );
}

#[test]
fn may_activate_app_checks_acl_once_and_only_when_needed() {
    use ComponentState::*;
    let calls = RefCell::new(0);
    let acl = |ok: bool| {
        let calls = &calls;
        move || {
            *calls.borrow_mut() += 1;
            ok
        }
    };
    assert!(may_activate_app(&[Done, Equivalent], true, true, acl(true)));
    assert_eq!(*calls.borrow(), 1);
    // ACL gọi lại không đạt (hoặc lỗi, nơi gọi đổi thành false) → không bật.
    assert!(!may_activate_app(&[Done], true, true, acl(false)));
    assert_eq!(*calls.borrow(), 2);
    // Không có phần chạy quyền cao: không kiểm ACL.
    assert!(may_activate_app(&[Done], true, false, acl(false)));
    // Thành phần chưa đạt (gồm `Skipped` vì kiến trúc DLL không khớp) hoặc cổng đóng: không bật,
    // không kiểm ACL.
    assert!(!may_activate_app(&[Done, NotDone], true, true, acl(true)));
    assert!(!may_activate_app(&[Done], false, true, acl(true)));
    assert_eq!(*calls.borrow(), 2);
}

/// Applier giả của pha bật: ghi lại `phase` đã nhận, trả `status`; `write` → thử ghi journal
/// (và bỏ qua lỗi), `reserve` → thử giữ chỗ sao lưu.
struct FakeActivate {
    status: ItemStatus,
    write: bool,
    reserve: bool,
    seen: RefCell<Vec<(ItemId, ApplyPhase)>>,
}

impl FakeActivate {
    fn new(status: ItemStatus) -> Self {
        Self {
            status,
            write: false,
            reserve: false,
            seen: RefCell::new(vec![]),
        }
    }
}

impl Applier for FakeActivate {
    fn name(&self) -> &'static str {
        "fake_activate"
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if matches!(s.kind, SettingKind::Service | SettingKind::ScheduledTask))
    }

    fn apply(
        &self,
        item: &Item,
        _: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        self.seen.borrow_mut().push((item.id, ctx.phase));
        if self.write {
            let _ = journal.record(JournalEntry {
                owner: self.name().into(),
                user: None,
                action: JournalAction::Setting {
                    kind: SettingKind::Service,
                    name: "x".into(),
                    undo: serde_json::Value::Null,
                },
            });
        }
        if self.reserve {
            let _ = journal.reserve_backup();
        }
        res(item, self.status, "lý do của applier")
    }

    fn undo(&self, _: &JournalEntry) -> Result<(), ModelError> {
        Ok(())
    }
}

fn two_apps() -> (Vec<Item>, Vec<ItemResult>) {
    let items = vec![
        setting(1, SettingKind::Service, "A-Svc"),
        setting(2, SettingKind::ScheduledTask, "\\A\\Task"),
        setting(3, SettingKind::Service, "B-Svc"),
    ];
    let results = items
        .iter()
        .map(|i| res(i, ItemStatus::Done, "đã tạo"))
        .collect();
    (items, results)
}

#[test]
fn run_activate_calls_applier_only_for_ready_items_in_activate_phase() {
    let (items, mut results) = two_apps();
    let fake = FakeActivate::new(ItemStatus::Done);
    // App A được chốt bật (mục 0, 1), app B không (mục 2).
    let ready: BTreeMap<_, _> = [(0, app_ctx()), (1, app_ctx())].into();
    run_activate(&items, &mut results, &[&fake], &ready);
    assert_eq!(
        *fake.seen.borrow(),
        [
            (ItemId(1), ApplyPhase::Activate),
            (ItemId(2), ApplyPhase::Activate)
        ]
    );
    assert_eq!(results[0], res(&items[0], ItemStatus::Done, "đã tạo"));
    assert_eq!(results[1], res(&items[1], ItemStatus::Done, "đã tạo"));
    assert_eq!(results[2].status, ItemStatus::Manual);
    assert_eq!(
        results[2].message.as_deref(),
        Some("B-Svc: đã tạo ở trạng thái tắt, bật sau khi kiểm tra.")
    );
}

#[test]
fn run_activate_failure_of_one_item_does_not_change_later_decisions() {
    let (items, mut results) = two_apps();
    let fake = FakeActivate::new(ItemStatus::Failed);
    let ready: BTreeMap<_, _> = [(0, app_ctx()), (1, app_ctx())].into();
    run_activate(&items, &mut results, &[&fake], &ready);
    // Service A lỗi bật vẫn để task A được thử bật (quyết định đã chốt trước).
    assert_eq!(fake.seen.borrow().len(), 2);
    assert_eq!(results[0].status, ItemStatus::Failed);
    assert_eq!(results[1].status, ItemStatus::Failed);
    assert_eq!(
        results[0].message.as_deref(),
        Some("A-Svc: đã tạo nhưng chưa bật được: lý do của applier")
    );
}

#[test]
fn run_activate_refuses_any_journal_write() {
    for (write, reserve) in [(true, false), (false, true)] {
        let (items, mut results) = two_apps();
        let fake = FakeActivate {
            write,
            reserve,
            ..FakeActivate::new(ItemStatus::Done)
        };
        let ready: BTreeMap<_, _> = [(0, app_ctx())].into();
        run_activate(&items, &mut results, &[&fake], &ready);
        // Applier bỏ qua lỗi journal và trả Done: vẫn Failed.
        assert_eq!(results[0].status, ItemStatus::Failed);
        assert_eq!(
            results[0].message.as_deref(),
            Some("A-Svc: đã tạo nhưng chưa bật được: bộ áp dụng ghi journal ở pha bật")
        );
    }
}

#[test]
fn run_activate_without_applier_fails_and_leaves_non_done_items() {
    let (items, mut results) = two_apps();
    results[2] = res(&items[2], ItemStatus::Manual, "xung đột");
    let ready: BTreeMap<_, _> = [(0, app_ctx()), (2, app_ctx())].into();
    run_activate(&items, &mut results, &[], &ready);
    assert_eq!(results[0].status, ItemStatus::Failed);
    // Mục không `Done` ở pha tạo không qua pha bật.
    assert_eq!(results[2], res(&items[2], ItemStatus::Manual, "xung đột"));
}
