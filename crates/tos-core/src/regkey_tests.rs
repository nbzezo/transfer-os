//! Luồng lõi của `ItemKind::RegistryKey` (P4-3, ADR 0013, ADR 0007 mục 7) với applier khóa giả:
//! planner chọn và xếp mục, nơi gọi áp theo `can_apply` và thứ tự `Job::items`, journal ghi
//! `JournalAction::RegistryKey`, `FileJournal::rollback` hoàn tác ngược và không dừng ở bước lỗi.
//! Applier thật (`tos_win::regkey::RegistryApplier`) có test riêng ở `tos-win`.

use std::cell::RefCell;
use std::io::Write;

use tos_model::{
    Applier, ApplyContext, Item, ItemData, ItemId, ItemKind, ItemResult, ItemStatus, Journal,
    JournalAction, JournalEntry, ModelError, RegData, RegHive, RegValue, RegView, RegistryItem,
    RunContext, Sid,
};

use crate::FileJournal;
use crate::planner::plan;
use crate::planner::tests::{NEW, OLD, fixture};

/// Tên applier khóa registry thật: bước journal mang owner này.
const REG: &str = "registry";

/// Applier khóa giả, theo hợp đồng của applier thật: khóa đã có → giữ chỗ sao lưu, ghi, rồi
/// `record` với `backup`; khóa chưa có → `record` với `backup: None`. Khóa của user ghi vào hive
/// của SID đích (`sid_map`), `JournalEntry::user` là SID đó.
struct FakeRegistry {
    /// Khóa (hive, đường dẫn) đã có trên máy đích.
    existing: Vec<(RegHive, String)>,
    applied: RefCell<Vec<ItemId>>,
    undone: RefCell<Vec<String>>,
    /// Hoàn tác khóa này lỗi.
    fail: RefCell<Option<&'static str>>,
}

impl FakeRegistry {
    fn new(existing: &[(RegHive, &str)]) -> Self {
        Self {
            existing: existing
                .iter()
                .map(|(h, k)| (h.clone(), k.to_string()))
                .collect(),
            applied: RefCell::new(vec![]),
            undone: RefCell::new(vec![]),
            fail: RefCell::new(None),
        }
    }
}

impl Applier for FakeRegistry {
    fn name(&self) -> &'static str {
        REG
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::RegistryKey(_))
    }

    fn apply(
        &self,
        item: &Item,
        _: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let ItemKind::RegistryKey(r) = &item.kind else {
            unreachable!("nơi gọi chỉ đưa mục can_apply");
        };
        let user = match &r.hive {
            RegHive::LocalMachine => None,
            RegHive::User(src) => Some(ctx.sid_map.get(src).unwrap_or(src).clone()),
        };
        let hive = user.clone().map_or(RegHive::LocalMachine, RegHive::User);
        let backup = if self.existing.contains(&(hive.clone(), r.key.clone())) {
            let path = journal.reserve_backup().unwrap();
            let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.write_all(b"regf").unwrap();
            Some(path.to_string_lossy().into_owned())
        } else {
            None
        };
        journal
            .record(JournalEntry {
                owner: REG.into(),
                user,
                action: JournalAction::RegistryKey {
                    hive,
                    key: r.key.clone(),
                    view: r.view,
                    backup,
                },
            })
            .unwrap();
        self.applied.borrow_mut().push(item.id);
        ItemResult {
            id: item.id,
            status: ItemStatus::Done,
            message: None,
        }
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let JournalAction::RegistryKey { key, .. } = &entry.action else {
            return Err(ModelError::Other("không phải bước registry".into()));
        };
        self.undone.borrow_mut().push(key.clone());
        if *self.fail.borrow() == Some(key.as_str()) {
            return Err(ModelError::Other("giả lập: khóa đang bị khóa".into()));
        }
        Ok(())
    }
}

fn reg_item(id: u64, hive: RegHive, key: &str) -> Item {
    let user = match &hive {
        RegHive::User(sid) => Some(sid.clone()),
        RegHive::LocalMachine => None,
    };
    Item {
        id: ItemId(id),
        group: "Ứng dụng".into(),
        context: if user.is_some() {
            RunContext::User
        } else {
            RunContext::Admin
        },
        owner: user,
        kind: ItemKind::RegistryKey(RegistryItem {
            hive,
            key: key.into(),
            view: RegView::Native,
            sddl: None,
            values: vec![RegValue {
                name: "Ver".into(),
                data: RegData::Dword(1),
            }],
        }),
    }
}

fn old() -> RegHive {
    RegHive::User(Sid(OLD.into()))
}

/// Áp như nơi gọi (`tos-cli`, agent): từng mục của `Job::items` theo thứ tự, mục nào có applier
/// `can_apply` thì áp; mục file không thuộc phần này nên bỏ qua.
fn apply_all(job: &crate::Job, appliers: &[&dyn Applier], journal: &mut FileJournal) {
    for item in &job.items {
        if let Some(a) = appliers.iter().find(|a| a.can_apply(&item.kind)) {
            let r = a.apply(item, None, &job.ctx, journal);
            assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        }
    }
}

fn keys(j: &FileJournal) -> Vec<(String, Option<Sid>, bool)> {
    j.entries()
        .iter()
        .map(|e| {
            assert_eq!(e.owner, REG);
            let JournalAction::RegistryKey { key, backup, .. } = &e.action else {
                panic!("bước không phải registry");
            };
            (key.clone(), e.user.clone(), backup.is_some())
        })
        .collect()
}

/// Mục bỏ chọn không vào `Job::items` nên không bao giờ được áp; mục được chọn áp theo thứ tự
/// manifest (khóa cha trước khóa con), sau thư mục và file; mỗi mục một bước journal đúng hợp
/// đồng (owner, user đích, sao lưu khi khóa đã có).
#[test]
fn registry_keys_selected_ordered_and_journaled() {
    let (mut m, mut p, t) = fixture();
    m.items.extend([
        reg_item(6, RegHive::LocalMachine, r"Software\Acme"),
        reg_item(7, RegHive::LocalMachine, r"Software\Acme\Sub"),
        reg_item(8, old(), r"Software\Acme"),
        reg_item(9, old(), r"Software\Acme\BoChon"),
        reg_item(10, RegHive::LocalMachine, r"Software\Acme\Sub\Sau"),
    ]);
    p.selected
        .extend([ItemId(6), ItemId(7), ItemId(8), ItemId(10)]);
    let job = plan(&m, &p, &t, 1_000_000);
    assert!(job.can_start(), "{:?}", job.checks);
    let ids: Vec<u64> = job.items.iter().map(|i| i.id.0).collect();
    assert_eq!(ids, [3, 2, 1, 4, 6, 7, 8, 10]);
    assert_eq!(job.ctx.sid_map[&Sid(OLD.into())], Sid(NEW.into()));

    let d = tempfile::tempdir().unwrap();
    let mut j = FileJournal::resume(d.path()).unwrap();
    let reg = FakeRegistry::new(&[(RegHive::LocalMachine, r"Software\Acme")]);
    apply_all(&job, &[&reg], &mut j);
    assert_eq!(
        *reg.applied.borrow(),
        [ItemId(6), ItemId(7), ItemId(8), ItemId(10)],
        "mục 9 bỏ chọn không được áp"
    );
    drop(j);

    // Journal bền qua lần mở lại: đúng thứ tự, user đích của khóa HKCU, sao lưu khóa đã có.
    let j = FileJournal::resume(d.path()).unwrap();
    let new = Some(Sid(NEW.into()));
    assert_eq!(
        keys(&j),
        [
            (r"Software\Acme".into(), None, true),
            (r"Software\Acme\Sub".into(), None, false),
            (r"Software\Acme".into(), new, false),
            (r"Software\Acme\Sub\Sau".into(), None, false),
        ]
    );
    let JournalAction::RegistryKey {
        hive,
        backup: Some(b),
        ..
    } = &j.entries()[0].action
    else {
        panic!("thiếu sao lưu");
    };
    assert_eq!(*hive, RegHive::LocalMachine);
    assert!(
        std::path::Path::new(b).is_file(),
        "bản sao lưu nằm cạnh journal"
    );
}

/// ADR 0007 mục 7: hoàn tác ngược thứ tự áp (khóa con trước khóa cha), một bước lỗi không dừng
/// các bước còn lại, journal giữ nguyên để chạy lại; hết lỗi thì chạy lại xong và journal được
/// lưu trữ (không hoàn tác lần nữa).
#[test]
fn registry_rollback_reverse_continues_and_repeats() {
    let (mut m, mut p, t) = fixture();
    m.items.extend([
        reg_item(6, RegHive::LocalMachine, r"Software\Acme"),
        reg_item(7, RegHive::LocalMachine, r"Software\Acme\Sub"),
        reg_item(8, old(), r"Software\Zeta"),
    ]);
    p.selected = vec![ItemId(6), ItemId(7), ItemId(8)];
    let job = plan(&m, &p, &t, 1_000_000);
    assert!(job.can_start(), "{:?}", job.checks);

    let d = tempfile::tempdir().unwrap();
    let mut j = FileJournal::resume(d.path()).unwrap();
    let reg = FakeRegistry::new(&[]);
    apply_all(&job, &[&reg], &mut j);
    drop(j);

    *reg.fail.borrow_mut() = Some(r"Software\Acme\Sub");
    let failures = FileJournal::resume(d.path())
        .unwrap()
        .rollback(&[&reg])
        .unwrap();
    assert_eq!(
        *reg.undone.borrow(),
        [r"Software\Zeta", r"Software\Acme\Sub", r"Software\Acme"],
        "bước lỗi không dừng: khóa cha vẫn được hoàn tác"
    );
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].starts_with("bước 1: "), "{failures:?}");

    // Journal giữ cả ba bước (kể cả bước lỗi); chạy lại làm lại toàn bộ, cùng thứ tự.
    let j = FileJournal::resume(d.path()).unwrap();
    assert_eq!(j.entries().len(), 3);
    reg.undone.borrow_mut().clear();
    *reg.fail.borrow_mut() = None;
    assert!(j.rollback(&[&reg]).unwrap().is_empty());
    assert_eq!(
        *reg.undone.borrow(),
        [r"Software\Zeta", r"Software\Acme\Sub", r"Software\Acme"]
    );
    assert!(
        FileJournal::resume(d.path()).unwrap().entries().is_empty(),
        "xong thì journal đã lưu trữ"
    );
}

/// Không có applier tên `registry` lúc hoàn tác (nơi gọi quên `app_appliers()`): bước registry
/// báo lỗi, journal giữ, không bước nào bị bỏ âm thầm.
#[test]
fn registry_rollback_without_applier_keeps_journal() {
    let d = tempfile::tempdir().unwrap();
    let mut j = FileJournal::resume(d.path()).unwrap();
    j.record(JournalEntry {
        owner: REG.into(),
        user: None,
        action: JournalAction::RegistryKey {
            hive: RegHive::LocalMachine,
            key: r"Software\Acme".into(),
            view: RegView::Wow64_32,
            backup: None,
        },
    })
    .unwrap();
    let failures = j.rollback(&[]).unwrap();
    assert_eq!(
        failures,
        ["bước 0: không có bộ áp dụng \"registry\" để hoàn tác"]
    );
    assert_eq!(FileJournal::resume(d.path()).unwrap().entries().len(), 1);
}

/// Tên applier giả khớp applier thật.
#[cfg(windows)]
#[test]
fn fake_name_matches_real_applier() {
    assert_eq!(REG, tos_win::regkey::NAME);
}
