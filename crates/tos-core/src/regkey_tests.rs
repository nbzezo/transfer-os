//! Luồng lõi của `ItemKind::RegistryKey` (P4-3, ADR 0013, ADR 0007 mục 7) với applier khóa giả:
//! planner chọn và xếp mục, nơi gọi áp theo `can_apply` và thứ tự `Job::items`, journal ghi
//! `JournalAction::RegistryKey`, `FileJournal::rollback` hoàn tác ngược và không dừng ở bước lỗi.
//! Applier thật (`tos_win::regkey::RegistryApplier`) có test riêng ở `tos-win`.

use std::cell::RefCell;
use std::path::PathBuf;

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

/// Cây khóa của máy đích: (hive, đường dẫn khóa), mỗi khóa một dòng.
type Tree = Vec<(RegHive, String)>;

fn within(key: &str, root: &str) -> bool {
    key == root
        || key
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Applier khóa giả có trạng thái, theo hợp đồng của applier thật (`regkey.rs`):
/// - khóa đã có → sao lưu cả cây con vào `Journal::reserve_backup()`, rồi `record` với `backup`;
/// - khóa chưa có → `record` với `backup: None` cho **cấp đầu tiên chưa có**, rồi tạo các cấp;
/// - hoàn tác: `backup: None` → xóa cả cây; có `backup` → thay cả cây bằng bản sao lưu;
/// - khóa của user ghi vào hive của SID đích (`sid_map`), `JournalEntry::user` là SID đó.
struct FakeRegistry {
    tree: RefCell<Tree>,
    applied: RefCell<Vec<ItemId>>,
    undone: RefCell<Vec<String>>,
    /// Hoàn tác khóa này lỗi (không đổi gì).
    fail: RefCell<Option<(RegHive, &'static str)>>,
}

impl FakeRegistry {
    fn new(tree: &[(RegHive, &str)]) -> Self {
        Self {
            tree: RefCell::new(
                tree.iter()
                    .map(|(h, k)| (h.clone(), k.to_string()))
                    .collect(),
            ),
            applied: RefCell::new(vec![]),
            undone: RefCell::new(vec![]),
            fail: RefCell::new(None),
        }
    }

    fn has(&self, hive: &RegHive, key: &str) -> bool {
        self.tree
            .borrow()
            .iter()
            .any(|(h, k)| h == hive && k == key)
    }

    /// Cây hiện tại, sắp để so sánh.
    fn snapshot(&self) -> Vec<(String, String)> {
        let mut v: Vec<_> = self
            .tree
            .borrow()
            .iter()
            .map(|(h, k)| (format!("{h:?}"), k.clone()))
            .collect();
        v.sort();
        v
    }

    fn remove_tree(&self, hive: &RegHive, root: &str) {
        self.tree
            .borrow_mut()
            .retain(|(h, k)| !(h == hive && within(k, root)));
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
        let comps: Vec<&str> = r.key.split('\\').collect();
        let levels: Vec<String> = (1..=comps.len()).map(|n| comps[..n].join("\\")).collect();
        let (key, backup) = if self.has(&hive, &r.key) {
            let path = journal.reserve_backup().unwrap();
            let saved: Vec<String> = self
                .tree
                .borrow()
                .iter()
                .filter(|(h, k)| *h == hive && within(k, &r.key))
                .map(|(_, k)| k.clone())
                .collect();
            std::fs::write(&path, saved.join("\n")).unwrap();
            (r.key.clone(), Some(path.to_string_lossy().into_owned()))
        } else {
            let first = levels.iter().find(|l| !self.has(&hive, l)).unwrap();
            (first.clone(), None)
        };
        journal
            .record(JournalEntry {
                owner: REG.into(),
                user,
                action: JournalAction::RegistryKey {
                    hive: hive.clone(),
                    key,
                    view: r.view,
                    backup,
                },
            })
            .unwrap();
        for l in levels {
            if !self.has(&hive, &l) {
                self.tree.borrow_mut().push((hive.clone(), l));
            }
        }
        self.applied.borrow_mut().push(item.id);
        ItemResult {
            id: item.id,
            status: ItemStatus::Done,
            message: None,
        }
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let JournalAction::RegistryKey {
            hive, key, backup, ..
        } = &entry.action
        else {
            return Err(ModelError::Other("không phải bước registry".into()));
        };
        self.undone.borrow_mut().push(key.clone());
        if self
            .fail
            .borrow()
            .as_ref()
            .is_some_and(|(h, k)| h == hive && k == key)
        {
            return Err(ModelError::Other("giả lập: khóa đang bị khóa".into()));
        }
        self.remove_tree(hive, key);
        if let Some(b) = backup {
            let saved = std::fs::read_to_string(b).map_err(|e| ModelError::Other(e.to_string()))?;
            let mut tree = self.tree.borrow_mut();
            tree.extend(saved.lines().map(|k| (hive.clone(), k.to_string())));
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

fn hklm() -> RegHive {
    RegHive::LocalMachine
}

fn new_hive() -> RegHive {
    RegHive::User(Sid(NEW.into()))
}

/// Máy đích: HKLM có sẵn `Software\Acme` (và khóa con `Old`); hive user đích chỉ có `Software`.
fn target_tree() -> FakeRegistry {
    FakeRegistry::new(&[
        (hklm(), "Software"),
        (hklm(), r"Software\Acme"),
        (hklm(), r"Software\Acme\Old"),
        (new_hive(), "Software"),
    ])
}

/// Mục 6..10 thêm vào manifest mẫu; mục 9 không được chọn.
fn job_with_keys() -> crate::Job {
    let (mut m, mut p, t) = fixture();
    let old = RegHive::User(Sid(OLD.into()));
    m.items.extend([
        reg_item(6, hklm(), r"Software\Acme"),
        reg_item(7, hklm(), r"Software\Acme\Sub"),
        reg_item(8, old.clone(), r"Software\Acme\Deep"),
        reg_item(9, old, r"Software\Acme\BoChon"),
        reg_item(10, hklm(), r"Software\Acme\Sub\Sau"),
    ]);
    p.selected
        .extend([ItemId(6), ItemId(7), ItemId(8), ItemId(10)]);
    let job = plan(&m, &p, &t, 1_000_000);
    assert!(job.can_start(), "{:?}", job.checks);
    job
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

fn steps(j: &FileJournal) -> Vec<(RegHive, String, Option<Sid>, bool)> {
    j.entries()
        .iter()
        .map(|e| {
            assert_eq!(e.owner, REG);
            let JournalAction::RegistryKey {
                hive, key, backup, ..
            } = &e.action
            else {
                panic!("bước không phải registry");
            };
            (hive.clone(), key.clone(), e.user.clone(), backup.is_some())
        })
        .collect()
}

/// Mục bỏ chọn không vào `Job::items` nên không bao giờ được áp; mục được chọn áp theo thứ tự
/// manifest (sau thư mục và file); mỗi mục một bước journal đúng hợp đồng: owner, hive và user
/// đích, sao lưu khi khóa đã có, cấp đầu tiên chưa có khi khóa chưa có.
#[test]
fn registry_keys_selected_ordered_and_journaled() {
    let job = job_with_keys();
    let ids: Vec<u64> = job.items.iter().map(|i| i.id.0).collect();
    assert_eq!(ids, [3, 2, 1, 4, 6, 7, 8, 10]);
    assert_eq!(job.ctx.sid_map[&Sid(OLD.into())], Sid(NEW.into()));

    let d = tempfile::tempdir().unwrap();
    let mut j = FileJournal::resume(d.path()).unwrap();
    let reg = target_tree();
    apply_all(&job, &[&reg], &mut j);
    assert_eq!(
        *reg.applied.borrow(),
        [ItemId(6), ItemId(7), ItemId(8), ItemId(10)],
        "mục 9 bỏ chọn không được áp"
    );
    assert!(!reg.has(&new_hive(), r"Software\Acme\BoChon"));
    drop(j);

    // Journal bền qua lần mở lại.
    let j = FileJournal::resume(d.path()).unwrap();
    let new = Some(Sid(NEW.into()));
    assert_eq!(
        steps(&j),
        [
            (hklm(), r"Software\Acme".into(), None, true),
            (hklm(), r"Software\Acme\Sub".into(), None, false),
            // Hive user đích chưa có `Acme`: bước là cấp đầu tiên chưa có, xóa được cả hai cấp.
            (new_hive(), r"Software\Acme".into(), new, false),
            // `Sub` do mục 7 vừa tạo: chỉ `Sau` là mới.
            (hklm(), r"Software\Acme\Sub\Sau".into(), None, false),
        ]
    );
    let JournalAction::RegistryKey {
        backup: Some(b), ..
    } = &j.entries()[0].action
    else {
        panic!("thiếu sao lưu");
    };
    assert!(
        std::path::Path::new(b).is_file(),
        "bản sao lưu nằm cạnh journal"
    );
}

/// Planner xếp các mục `RegistryKey` theo thứ tự manifest, không theo thứ tự chọn trong `Plan`
/// (giao diện có thể gửi lựa chọn theo thứ tự bất kỳ) và không tự xếp lại theo đường dẫn: thứ
/// tự cha trước con là của collector (`tos_win::regkey::collect_key_tree`).
#[test]
fn planner_keeps_manifest_order_of_registry_keys() {
    let (mut m, mut p, t) = fixture();
    m.items.extend([
        reg_item(6, hklm(), r"Software\Acme\Sub"),
        reg_item(7, hklm(), r"Software\Acme"),
        reg_item(8, hklm(), r"Software\Zeta"),
    ]);
    p.selected = vec![ItemId(8), ItemId(7), ItemId(6)];
    let ids: Vec<u64> = plan(&m, &p, &t, 1).items.iter().map(|i| i.id.0).collect();
    assert_eq!(ids, [6, 7, 8]);
    // Cha trước con trong manifest: giữ nguyên dù chọn ngược.
    m.items.swap(5, 6);
    let ids: Vec<u64> = plan(&m, &p, &t, 1).items.iter().map(|i| i.id.0).collect();
    assert_eq!(ids, [7, 6, 8]);
}

/// ADR 0007 mục 7: hoàn tác ngược thứ tự áp (khóa con trước khóa cha), một bước lỗi không dừng
/// các bước còn lại, journal giữ nguyên để chạy lại; chạy lại (mọi bước lặp lại được) xong thì
/// máy đích về đúng cây ban đầu và journal được lưu trữ (không hoàn tác lần nữa).
#[test]
fn registry_rollback_reverse_continues_and_repeats() {
    let job = job_with_keys();
    let d = tempfile::tempdir().unwrap();
    let mut j = FileJournal::resume(d.path()).unwrap();
    let reg = target_tree();
    let before = reg.snapshot();
    apply_all(&job, &[&reg], &mut j);
    drop(j);
    assert_ne!(reg.snapshot(), before);

    // Lần 1: bước của `Software\Acme` (sao lưu, bước 0) lỗi; các bước khác vẫn chạy.
    *reg.fail.borrow_mut() = Some((hklm(), r"Software\Acme"));
    let failures = FileJournal::resume(d.path())
        .unwrap()
        .rollback(&[&reg])
        .unwrap();
    let order = [
        r"Software\Acme\Sub\Sau",
        r"Software\Acme", // hive user đích
        r"Software\Acme\Sub",
        r"Software\Acme", // HKLM
    ];
    assert_eq!(*reg.undone.borrow(), order);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].starts_with("bước 0: "), "{failures:?}");
    assert!(
        !reg.has(&hklm(), r"Software\Acme\Sub"),
        "khóa con đã hoàn tác dù bước khóa cha lỗi"
    );
    assert!(!reg.has(&new_hive(), r"Software\Acme"));

    // Journal giữ cả bốn bước (kể cả bước lỗi); chạy lại làm lại toàn bộ, cùng thứ tự.
    let j = FileJournal::resume(d.path()).unwrap();
    assert_eq!(j.entries().len(), 4);
    reg.undone.borrow_mut().clear();
    *reg.fail.borrow_mut() = None;
    assert!(j.rollback(&[&reg]).unwrap().is_empty());
    assert_eq!(*reg.undone.borrow(), order);
    assert_eq!(
        reg.snapshot(),
        before,
        "về đúng cây ban đầu, giữ `Old` có sẵn"
    );
    assert!(
        FileJournal::resume(d.path()).unwrap().entries().is_empty(),
        "xong thì journal đã lưu trữ"
    );
}

/// Applier khác giả (`rec` cho file, `svc` cho cài đặt): `svc` hoàn tác trả `UndoBlocked`.
struct Other {
    name: &'static str,
    keep: Option<&'static str>,
    undone: RefCell<Vec<String>>,
}

impl Applier for Other {
    fn name(&self) -> &'static str {
        self.name
    }
    fn can_apply(&self, _: &ItemKind) -> bool {
        false
    }
    fn apply(
        &self,
        _: &Item,
        _: Option<&mut dyn ItemData>,
        _: &ApplyContext,
        _: &mut dyn Journal,
    ) -> ItemResult {
        unreachable!()
    }
    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        self.undone.borrow_mut().push(format!("{:?}", entry.action));
        match self.keep {
            Some(keep) => Err(ModelError::UndoBlocked {
                reason: "dịch vụ còn chạy".into(),
                keep: vec![PathBuf::from(keep)],
            }),
            None => Ok(()),
        }
    }
}

/// Journal lẫn file, khóa registry và một bước cài đặt bị chặn (ADR 0014 mục 2.4): bản ghi file
/// cũ hơn dưới `keep` bị giữ, nhưng bước registry vẫn hoàn tác (không phải bản ghi file).
#[test]
fn registry_steps_undo_beside_blocked_files() {
    let job = job_with_keys();
    let d = tempfile::tempdir().unwrap();
    let mut j = FileJournal::resume(d.path()).unwrap();
    let reg = target_tree();
    let before = reg.snapshot();
    j.record(JournalEntry {
        owner: "rec".into(),
        user: None,
        action: JournalAction::FileCreated {
            path: r"C:\App\a.exe".into(),
        },
    })
    .unwrap();
    apply_all(&job, &[&reg], &mut j);
    j.record(JournalEntry {
        owner: "svc".into(),
        user: None,
        action: JournalAction::Setting {
            kind: tos_model::SettingKind::Service,
            name: "AcmeSvc".into(),
            undo: serde_json::json!({}),
        },
    })
    .unwrap();
    let rec = Other {
        name: "rec",
        keep: None,
        undone: RefCell::new(vec![]),
    };
    let svc = Other {
        name: "svc",
        keep: Some(r"C:\App"),
        undone: RefCell::new(vec![]),
    };
    let failures = j.rollback(&[&rec, &reg, &svc]).unwrap();
    assert!(rec.undone.borrow().is_empty(), "file dưới keep bị giữ");
    assert_eq!(svc.undone.borrow().len(), 1);
    assert_eq!(reg.undone.borrow().len(), 4, "mọi bước registry vẫn chạy");
    assert_eq!(reg.snapshot(), before);
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(failures[1].starts_with("giữ 1 mục"), "{failures:?}");
    assert_eq!(FileJournal::resume(d.path()).unwrap().entries().len(), 6);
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
