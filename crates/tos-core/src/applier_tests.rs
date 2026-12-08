//! Test applier + journal trên thư mục tạm thật.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use tos_model::{
    AltStream, Applier, ApplyContext, ConflictPolicy, DirItem, FileItem, Item, ItemData, ItemId,
    ItemKind, ItemStatus, Journal, JournalAction, JournalEntry, LogicalPath, ModelError, PathRoot,
    RunContext, Sid, remap_sddl,
};

use crate::FileJournal;
use crate::applier::fake::FakeOps;
use crate::applier::{FileApplier, Meta};

const SRC: &str = "S-1-5-21-1-2-3-1001";
const DST: &str = "S-1-5-21-9-8-7-1002";
/// 2024-01-02 03:04:05 UTC dạng FILETIME.
const MTIME: u64 = 133_486_634_450_000_000;

struct MemData {
    main: Vec<u8>,
    ads: BTreeMap<String, Vec<u8>>,
}

impl ItemData for MemData {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        let bytes = match name {
            None => &self.main,
            Some(n) => self
                .ads
                .get(n)
                .ok_or_else(|| ModelError::Other(format!("không có luồng {n}")))?,
        };
        Ok(Box::new(&bytes[..]))
    }
}

fn data(main: &str) -> MemData {
    MemData {
        main: main.as_bytes().to_vec(),
        ads: BTreeMap::new(),
    }
}

fn lp(rel: &str) -> LogicalPath {
    LogicalPath::new(PathRoot::Profile(Sid(SRC.into())), rel).unwrap()
}

fn file_item(id: u64, rel: &str, content: &str) -> Item {
    Item {
        id: ItemId(id),
        group: "Tài liệu".into(),
        context: RunContext::Admin,
        owner: Some(Sid(SRC.into())),
        kind: ItemKind::File(FileItem {
            path: lp(rel),
            size: content.len() as u64,
            attributes: 0x20,
            created_ft: MTIME,
            modified_ft: MTIME,
            sddl: Some(format!("O:{SRC}D:(A;;FA;;;{SRC})")),
            alt_streams: vec![],
            blake3: None,
        }),
    }
}

fn dir_item(id: u64, rel: &str, sddl: &str) -> Item {
    Item {
        id: ItemId(id),
        group: "Tài liệu".into(),
        context: RunContext::Admin,
        owner: Some(Sid(SRC.into())),
        kind: ItemKind::Directory(DirItem {
            path: lp(rel),
            attributes: 0x10,
            sddl: Some(sddl.into()),
        }),
    }
}

fn ctx(root: &Path) -> ApplyContext {
    ApplyContext {
        roots: BTreeMap::from([(
            PathRoot::Profile(Sid(SRC.into())),
            root.to_string_lossy().into_owned(),
        )]),
        sid_map: BTreeMap::from([(Sid(SRC.into()), Sid(DST.into()))]),
        path_rewrites: vec![(r"C:\Users\cu".into(), r"C:\Users\moi".into())],
    }
}

struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    jdir: PathBuf,
    ops: FakeOps,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("moi");
    let jdir = tmp.path().join("journal");
    fs::create_dir(&root).unwrap();
    Env {
        root,
        jdir,
        _tmp: tmp,
        ops: FakeOps::default(),
    }
}

fn apply(
    e: &Env,
    policy: ConflictPolicy,
    item: &Item,
    d: Option<&mut MemData>,
) -> (tos_model::ItemResult, FileJournal) {
    let mut j = FileJournal::open(&e.jdir).unwrap();
    let a = FileApplier::new(&e.ops, j.backup_dir(), policy);
    let r = a.apply(
        item,
        d.map(|d| d as &mut dyn ItemData),
        &ctx(&e.root),
        &mut j,
    );
    (r, j)
}

fn rollback(e: &Env) -> Vec<String> {
    let j = FileJournal::open(&e.jdir).unwrap();
    let a = FileApplier::new(&e.ops, j.backup_dir(), ConflictPolicy::KeepBoth);
    j.rollback(&[&a])
}

/// Cây thư mục (không đi theo liên kết) + ACL/thuộc tính giả, để so trước/sau.
fn snapshot(e: &Env) -> BTreeMap<String, String> {
    fn walk(e: &Env, dir: &Path, out: &mut BTreeMap<String, String>) {
        for ent in fs::read_dir(dir).unwrap() {
            let p = ent.unwrap().path();
            let rel = p
                .strip_prefix(&e.root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let meta = e.ops.meta.borrow().get(&p).cloned().unwrap_or_default();
            let m = fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                out.insert(rel, format!("dir {meta:?}"));
                walk(e, &p, out);
            } else {
                let content = String::from_utf8_lossy(&fs::read(&p).unwrap()).into_owned();
                out.insert(rel, format!("{content} {meta:?}"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(e, &e.root, &mut out);
    out
}

#[test]
fn new_file_with_parents_ads_times_and_acl() {
    let e = env();
    let mut item = file_item(1, r"Tài liệu\Báo cáo\a.docx", "noi dung");
    let ItemKind::File(f) = &mut item.kind else {
        unreachable!()
    };
    f.alt_streams = vec![AltStream {
        name: "Zone.Identifier".into(),
        size: 3,
    }];
    let mut d = data("noi dung");
    d.ads.insert("Zone.Identifier".into(), b"z=3".to_vec());

    let (r, j) = apply(&e, ConflictPolicy::KeepBoth, &item, Some(&mut d));
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    let path = e.root.join("Tài liệu").join("Báo cáo").join("a.docx");
    assert_eq!(fs::read(&path).unwrap(), b"noi dung");
    let ads = PathBuf::from(format!("{}:Zone.Identifier", path.display()));
    assert_eq!(fs::read(ads).unwrap(), b"z=3");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let m = fs::metadata(&path).unwrap();
        assert_eq!(m.last_write_time(), MTIME);
        assert_eq!(m.creation_time(), MTIME);
    }
    assert_eq!(
        e.ops.meta.borrow()[&path],
        Meta {
            sddl: Some(format!("O:{DST}D:(A;;FA;;;{DST})")),
            attributes: 0x20
        }
    );
    let kinds: Vec<_> = j
        .entries()
        .iter()
        .map(|en| match &en.action {
            JournalAction::DirCreated { .. } => "dir",
            JournalAction::FileCreated { .. } => "file",
            _ => "?",
        })
        .collect();
    assert_eq!(kinds, ["dir", "dir", "file"]);
    assert!(
        j.entries()
            .iter()
            .all(|en| en.user == Some(Sid(DST.into())))
    );

    assert!(rollback(&e).is_empty());
    assert!(snapshot(&e).is_empty());
}

#[test]
fn keep_both_names_and_skip_and_identical() {
    let e = env();
    fs::write(e.root.join("a.txt"), "cua may moi").unwrap();
    fs::write(e.root.join("README"), "x").unwrap();
    for (rel, expect) in [
        ("a.txt", "a (máy cũ).txt"),
        ("a.txt", "a (máy cũ 2).txt"),
        ("README", "README (máy cũ)"),
    ] {
        let (r, _) = apply(
            &e,
            ConflictPolicy::KeepBoth,
            &file_item(1, rel, "tu may cu"),
            Some(&mut data("tu may cu")),
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(r.message.unwrap().contains(expect));
        assert_eq!(fs::read(e.root.join(expect)).unwrap(), b"tu may cu");
    }
    assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"cua may moi");

    let (r, _) = apply(
        &e,
        ConflictPolicy::Skip,
        &file_item(1, "a.txt", "tu may cu"),
        Some(&mut data("tu may cu")),
    );
    assert_eq!(r.status, ItemStatus::Skipped);
    assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"cua may moi");

    // Chạy lại sau khi đã chép xong (cùng kích thước và ngày sửa): bỏ qua, không đẻ thêm bản.
    let (r, _) = apply(
        &e,
        ConflictPolicy::KeepBoth,
        &file_item(2, "b.txt", "bbb"),
        Some(&mut data("bbb")),
    );
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    let (r, _) = apply(
        &e,
        ConflictPolicy::KeepBoth,
        &file_item(2, "b.txt", "bbb"),
        Some(&mut data("bbb")),
    );
    assert_eq!(r.status, ItemStatus::Skipped);
    assert!(!e.root.join("b (máy cũ).txt").exists());

    assert!(rollback(&e).is_empty());
    assert_eq!(snapshot(&e).keys().collect::<Vec<_>>(), ["README", "a.txt"]);
}

#[test]
fn overwrite_keeps_backup_and_undo_restores() {
    let e = env();
    fs::write(e.root.join("a.txt"), "ban goc").unwrap();
    e.ops.meta.borrow_mut().insert(
        e.root.join("a.txt"),
        Meta {
            sddl: Some("O:BA".into()),
            attributes: 0x1,
        },
    );
    let before = snapshot(&e);
    let (r, j) = apply(
        &e,
        ConflictPolicy::Overwrite,
        &file_item(1, "a.txt", "moi"),
        Some(&mut data("moi")),
    );
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"moi");
    assert!(matches!(
        j.entries()[..],
        [JournalEntry {
            action: JournalAction::FileReplaced { .. },
            ..
        }]
    ));
    drop(j);
    assert!(rollback(&e).is_empty());
    assert_eq!(snapshot(&e), before);
    assert!(rollback(&e).is_empty(), "chạy lại hoàn tác");
    assert_eq!(snapshot(&e), before);
}

#[test]
fn rewrites_paths_only_in_config_files() {
    let e = env();
    let text = "{\"dir\":\"C:\\\\Users\\\\cu\\\\Documents\"}\nC:\\Users\\cu\\x C:\\Users\\cuong";
    for rel in ["settings.json", "ghi chu.txt"] {
        let (r, _) = apply(
            &e,
            ConflictPolicy::KeepBoth,
            &file_item(1, rel, text),
            Some(&mut data(text)),
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    }
    // Biến thể `\\` do planner sinh; ở đây chỉ có dạng `\` nên chỉ dòng 2 đổi.
    assert_eq!(
        fs::read_to_string(e.root.join("settings.json")).unwrap(),
        "{\"dir\":\"C:\\\\Users\\\\cu\\\\Documents\"}\nC:\\Users\\moi\\x C:\\Users\\cuong"
    );
    assert_eq!(
        fs::read_to_string(e.root.join("ghi chu.txt")).unwrap(),
        text
    );
}

#[test]
fn existing_dir_metadata_change_is_undone() {
    let e = env();
    fs::create_dir(e.root.join("Docs")).unwrap();
    let old = Meta {
        sddl: Some("O:BAD:(A;;FA;;;BA)".into()),
        attributes: 0x10,
    };
    e.ops
        .meta
        .borrow_mut()
        .insert(e.root.join("Docs"), old.clone());
    let (r, j) = apply(
        &e,
        ConflictPolicy::KeepBoth,
        &dir_item(1, "Docs", &format!("O:{SRC}D:(A;;FA;;;{SRC})")),
        None,
    );
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    assert_eq!(
        e.ops.meta.borrow()[&e.root.join("Docs")].sddl.as_deref(),
        Some(format!("O:{DST}D:(A;;FA;;;{DST})").as_str())
    );
    drop(j);
    assert!(rollback(&e).is_empty());
    assert_eq!(e.ops.meta.borrow()[&e.root.join("Docs")], old);
}

/// Dữ liệu đứt giữa chừng (mất kết nối, gói hỏng).
struct Broken;

impl ItemData for Broken {
    fn stream(&mut self, _: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        struct Half(bool);
        impl Read for Half {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::Error::other("đứt"));
                }
                buf[..3].copy_from_slice(b"dod");
                Ok(3)
            }
        }
        Ok(Box::new(Half(false)))
    }
}

/// Ghi dở không để lại file mang tên thật; chạy lại ghi đúng tên, không đẻ bản "(máy cũ)".
#[test]
fn partial_write_never_takes_final_name() {
    let e = env();
    let item = file_item(1, "a.txt", "day du");
    let mut j = FileJournal::open(&e.jdir).unwrap();
    let a = FileApplier::new(&e.ops, j.backup_dir(), ConflictPolicy::KeepBoth);
    let r = a.apply(&item, Some(&mut Broken), &ctx(&e.root), &mut j);
    assert_eq!(r.status, ItemStatus::Failed);
    assert!(!e.root.join("a.txt").exists());
    assert!(e.root.join("a.txt.tos-part").exists());

    let r = a.apply(&item, Some(&mut data("day du")), &ctx(&e.root), &mut j);
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    assert_eq!(
        snapshot(&e).keys().collect::<Vec<_>>(),
        ["a.txt"],
        "không còn file tạm hay bản trùng"
    );
    let r = a.apply(&item, Some(&mut data("day du")), &ctx(&e.root), &mut j);
    assert_eq!(r.status, ItemStatus::Skipped);

    a.apply(
        &file_item(2, "b.txt", "x"),
        Some(&mut Broken),
        &ctx(&e.root),
        &mut j,
    );
    drop(j);
    assert!(rollback(&e).is_empty());
    assert!(snapshot(&e).is_empty(), "{:?}", snapshot(&e));
}

/// Junction có sẵn trên máy đích không được đi theo: không ghi gì ra ngoài gốc.
#[cfg(windows)]
#[test]
fn does_not_follow_junctions() {
    let e = env();
    let outside = e.root.parent().unwrap().join("ngoai");
    fs::create_dir(&outside).unwrap();
    let link = e.root.join("lienket");
    let ok = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "mklink /J");

    for item in [
        file_item(1, r"lienket\x.txt", "x"),
        file_item(2, r"lienket\sub\y.txt", "y"),
        dir_item(3, r"lienket\sub", "O:BA"),
        dir_item(4, "lienket", "O:BA"),
        file_item(5, "lienket", "x"),
    ] {
        let (r, _) = apply(&e, ConflictPolicy::Overwrite, &item, Some(&mut data("x")));
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", item.kind);
        assert!(r.message.unwrap().contains("liên kết"));
    }
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    assert!(!e.ops.meta.borrow().contains_key(&link));
}

/// Journal bọc, giả lập mất điện: tại lần ghi thứ `at`, chết trước khi ghi (`after = false`)
/// hoặc ngay sau khi ghi xong, trước khi kịp sửa máy (`after = true`).
struct Crashing {
    inner: FileJournal,
    at: usize,
    after: bool,
    count: usize,
    crashed: bool,
}

impl Journal for Crashing {
    fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
        if self.crashed {
            return Err(ModelError::Other("đã chết".into()));
        }
        if self.count == self.at {
            self.crashed = true;
            if self.after {
                self.inner.record(entry)?;
            }
            return Err(ModelError::Other("giả lập mất điện".into()));
        }
        self.count += 1;
        self.inner.record(entry)
    }
}

fn crash_items() -> Vec<(Item, &'static str)> {
    vec![
        (
            dir_item(1, "Docs", &format!("O:{SRC}D:(A;;FA;;;{SRC})")),
            "",
        ),
        (dir_item(2, r"Docs\Sub", "O:BA"), ""),
        (file_item(3, r"Docs\a.txt", "a moi"), "a moi"),
        (
            file_item(4, r"Docs\Sub\b.json", r#"{"p":"C:\Users\cu\b"}"#),
            r#"{"p":"C:\Users\cu\b"}"#,
        ),
        (file_item(5, r"Moi\Sau\c.txt", "c"), "c"),
        (file_item(6, r"Docs\a.txt", "a moi 2"), "a moi 2"),
    ]
}

/// Chết sau mỗi bước (trước và sau khi ghi journal), rồi hoàn tác → về đúng trạng thái đầu;
/// hoàn tác lần hai không đổi gì.
#[test]
fn crash_at_every_step_then_rollback_restores_initial_state() {
    for policy in [ConflictPolicy::KeepBoth, ConflictPolicy::Overwrite] {
        let mut total = None;
        let mut at = 0;
        while total.is_none_or(|t| at <= t) {
            for after in [false, true] {
                let e = env();
                fs::create_dir(e.root.join("Docs")).unwrap();
                fs::write(e.root.join("Docs").join("a.txt"), "a cu").unwrap();
                e.ops.meta.borrow_mut().insert(
                    e.root.join("Docs"),
                    Meta {
                        sddl: Some("O:BA".into()),
                        attributes: 0x10,
                    },
                );
                let before = snapshot(&e);

                let mut j = Crashing {
                    inner: FileJournal::open(&e.jdir).unwrap(),
                    at,
                    after,
                    count: 0,
                    crashed: false,
                };
                let a = FileApplier::new(&e.ops, j.inner.backup_dir(), policy);
                for (item, content) in crash_items() {
                    let mut d = data(content);
                    let d = matches!(item.kind, ItemKind::File(_)).then_some(&mut d);
                    let r = a.apply(
                        &item,
                        d.map(|d| d as &mut dyn ItemData),
                        &ctx(&e.root),
                        &mut j,
                    );
                    if j.crashed {
                        break;
                    }
                    assert_ne!(r.status, ItemStatus::Failed, "{:?}", r.message);
                }
                if !j.crashed {
                    total = Some(j.count);
                }
                drop(j);

                let fails = rollback(&e);
                assert!(
                    fails.is_empty(),
                    "{policy:?} at={at} after={after}: {fails:?}"
                );
                assert_eq!(snapshot(&e), before, "{policy:?} at={at} after={after}");
                assert!(rollback(&e).is_empty());
                assert_eq!(snapshot(&e), before, "lần 2: {policy:?} at={at}");
            }
            at += 1;
        }
        assert!(total.unwrap() >= 6, "{policy:?}: {total:?}");
    }
}

/// Mất điện giữa lúc hoàn tác (mới hoàn tác được `k` bước cuối), chạy lại hoàn tác → trạng thái đầu.
#[test]
fn interrupted_rollback_then_rerun() {
    for k in 0..8 {
        let e = env();
        fs::create_dir(e.root.join("Docs")).unwrap();
        fs::write(e.root.join("Docs").join("a.txt"), "a cu").unwrap();
        e.ops.meta.borrow_mut().insert(
            e.root.join("Docs"),
            Meta {
                sddl: Some("O:BA".into()),
                attributes: 0x10,
            },
        );
        let before = snapshot(&e);
        let mut j = FileJournal::open(&e.jdir).unwrap();
        let a = FileApplier::new(&e.ops, j.backup_dir(), ConflictPolicy::Overwrite);
        for (item, content) in crash_items() {
            let mut d = data(content);
            let d = matches!(item.kind, ItemKind::File(_)).then_some(&mut d);
            a.apply(
                &item,
                d.map(|d| d as &mut dyn ItemData),
                &ctx(&e.root),
                &mut j,
            );
        }
        for entry in j.entries().iter().rev().take(k) {
            a.undo(entry).unwrap();
        }
        drop(j);
        assert!(rollback(&e).is_empty());
        assert_eq!(snapshot(&e), before, "k={k}");
    }
}

/// SID ngẫu nhiên dạng `S-1-5-21-a-b-c-rid`.
fn sid() -> impl Strategy<Value = String> {
    (1u32..5, 1u32..5, 1000u32..1010).prop_map(|(a, b, rid)| format!("S-1-5-21-{a}-{b}-{rid}"))
}

proptest! {
    /// Mỗi SID trong SDDL đổi đúng theo bảng; SID không có trong bảng (kể cả SID dài hơn
    /// có cùng phần đầu, như `-1001` với `-10010`) giữ nguyên.
    #[test]
    fn remap_sddl_maps_whole_sids(
        owner in sid(),
        aces in prop::collection::vec((sid(), any::<bool>()), 0..6),
        map in prop::collection::btree_map(sid(), sid(), 0..6),
    ) {
        let map: BTreeMap<Sid, Sid> = map.into_iter().map(|(a, b)| (Sid(a), Sid(b))).collect();
        let m = |s: &str| map.get(&Sid(s.into())).map_or(s.to_string(), |t| t.0.clone());
        let ace = |s: &str, longer: bool| if longer { format!("(A;;FA;;;{s}0)") } else { format!("(A;OICI;FA;;;{s})") };
        let sddl = format!("O:{owner}G:SYD:P{}", aces.iter().map(|(s, l)| ace(s, *l)).collect::<String>());
        let expected = format!(
            "O:{}G:SYD:P{}",
            m(&owner),
            aces.iter().map(|(s, l)| if *l { ace(s, true) } else { ace(&m(s), false) }).collect::<String>()
        );
        prop_assert_eq!(remap_sddl(&sddl, &map), expected);
    }

    /// Bảng hai chiều không trùng: đổi đi rồi đổi về ra chuỗi ban đầu.
    #[test]
    fn remap_sddl_round_trip(owner in sid(), others in prop::collection::vec(sid(), 0..5)) {
        let fwd = BTreeMap::from([(Sid(owner.clone()), Sid("S-1-5-21-9-9-9-500".into()))]);
        let back = BTreeMap::from([(Sid("S-1-5-21-9-9-9-500".into()), Sid(owner.clone()))]);
        let sddl = format!("O:{owner}D:{}", others.iter().map(|s| format!("(A;;FA;;;{s})")).collect::<String>());
        prop_assert_eq!(remap_sddl(&remap_sddl(&sddl, &fwd), &back), sddl);
    }
}
