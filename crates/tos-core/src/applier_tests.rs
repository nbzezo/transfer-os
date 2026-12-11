//! Test applier + journal trên thư mục tạm thật.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use tos_model::{
    Applier, ApplyContext, ConflictPolicy, DirItem, FileItem, Item, ItemData, ItemId, ItemKind,
    ItemStatus, Journal, JournalAction, JournalEntry, LogicalPath, ModelError, PathRoot,
    RunContext, Sid, remap_sddl,
};

#[cfg(windows)] // chỉ test chỉ-Windows dùng
use tos_model::AltStream;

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

#[cfg(windows)] // chỉ test chỉ-Windows dùng
fn ctx(root: &Path) -> ApplyContext {
    ctx_p(root, ConflictPolicy::KeepBoth)
}

fn ctx_p(root: &Path, on_conflict: ConflictPolicy) -> ApplyContext {
    ApplyContext {
        on_conflict,
        roots: BTreeMap::from([(
            PathRoot::Profile(Sid(SRC.into())),
            root.to_string_lossy().into_owned(),
        )]),
        sid_map: BTreeMap::from([(Sid(SRC.into()), Sid(DST.into()))]),
        path_rewrites: vec![(r"C:\Users\cu".into(), r"C:\Users\moi".into())],
        ..Default::default()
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
    let mut j = FileJournal::resume(&e.jdir).unwrap();
    let a = FileApplier::new(&e.ops);
    let r = a.apply(
        item,
        d.map(|d| d as &mut dyn ItemData),
        &ctx_p(&e.root, policy),
        &mut j,
    );
    (r, j)
}

fn rollback(e: &Env) -> Vec<String> {
    let j = FileJournal::resume(&e.jdir).unwrap();
    j.rollback(&[&FileApplier::new(&e.ops)]).unwrap()
}

/// Áp lần lượt `crash_items()`; dừng khi journal báo chết.
fn run_items(
    e: &Env,
    policy: ConflictPolicy,
    j: &mut dyn Journal,
    crashed: &dyn Fn(&dyn Journal) -> bool,
) {
    let a = FileApplier::new(&e.ops);
    for (item, content) in crash_items() {
        let mut d = data(content);
        let d = matches!(item.kind, ItemKind::File(_)).then_some(&mut d);
        let r = a.apply(
            &item,
            d.map(|d| d as &mut dyn ItemData),
            &ctx_p(&e.root, policy),
            j,
        );
        if crashed(j) {
            break;
        }
        assert_ne!(r.status, ItemStatus::Failed, "{:?}", r.message);
    }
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

/// Chỉ Windows: luồng ADS đi theo file khi đổi tên từ file tạm; nơi khác `a:b` là file riêng.
#[cfg(windows)]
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
    // 2 thư mục cha, file tạm, tên thật.
    assert_eq!(kinds, ["dir", "dir", "file", "file"]);
    assert!(
        j.entries()
            .iter()
            .all(|en| en.user == Some(Sid(DST.into())))
    );

    // Journal đang mở giữ quyền áp độc quyền (ADR 0018): đóng rồi mới hoàn tác.
    drop(j);
    assert!(rollback(&e).is_empty());
    assert!(snapshot(&e).is_empty());
}

/// Có băm trong manifest: cùng ngày sửa và kích thước mà khác băm thì không phải cùng file.
/// Chỉ Windows: nhận file giống hệt cần `file_time` (FILETIME), nơi khác luôn `None`.
#[cfg(windows)]
#[test]
fn identical_checks_hash_when_known() {
    let e = env();
    let item = file_item(1, "a.txt", "abc");
    let (r, _) = apply(&e, ConflictPolicy::KeepBoth, &item, Some(&mut data("abc")));
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    let with_hash = |h: String| {
        let mut it = item.clone();
        let ItemKind::File(f) = &mut it.kind else {
            unreachable!()
        };
        f.blake3 = Some(h);
        it
    };
    let same = with_hash(blake3::hash(b"abc").to_hex().to_uppercase());
    let (r, _) = apply(&e, ConflictPolicy::KeepBoth, &same, Some(&mut data("abc")));
    assert_eq!(r.status, ItemStatus::Skipped, "{:?}", r.message);
    let other = with_hash(blake3::hash(b"xyz").to_hex().to_string());
    let (r, _) = apply(&e, ConflictPolicy::KeepBoth, &other, Some(&mut data("abc")));
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    assert!(e.root.join("a (máy cũ).txt").exists());
}

/// Chỉ Windows: nhận file giống hệt cần `file_time` (FILETIME), nơi khác luôn `None`.
#[cfg(windows)]
#[test]
fn keep_both_names_and_skip_and_identical() {
    let e = env();
    fs::write(e.root.join("a.txt"), "cua may moi").unwrap();
    fs::write(e.root.join("README"), "x").unwrap();
    for (rel, content, expect) in [
        ("a.txt", "tu may cu", "a (máy cũ).txt"),
        ("a.txt", "tu may cu 2", "a (máy cũ 2).txt"),
        ("README", "tu may cu", "README (máy cũ)"),
    ] {
        let (r, _) = apply(
            &e,
            ConflictPolicy::KeepBoth,
            &file_item(1, rel, content),
            Some(&mut data(content)),
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        assert!(r.message.unwrap().contains(expect));
        assert_eq!(fs::read(e.root.join(expect)).unwrap(), content.as_bytes());
    }
    assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"cua may moi");

    // Chạy lại: đã có bản "(máy cũ)" giống hệt → bỏ qua, không đẻ "(máy cũ 3)".
    let (r, _) = apply(
        &e,
        ConflictPolicy::KeepBoth,
        &file_item(1, "a.txt", "tu may cu"),
        Some(&mut data("tu may cu")),
    );
    assert_eq!(r.status, ItemStatus::Skipped, "{:?}", r.message);
    assert!(r.message.unwrap().contains("a (máy cũ).txt"));
    assert!(!e.root.join("a (máy cũ 3).txt").exists());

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
        [
            JournalEntry {
                action: JournalAction::FileReplaced { .. },
                ..
            },
            JournalEntry {
                action: JournalAction::FileCreated { .. },
                ..
            }
        ]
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
#[cfg(windows)] // chỉ test chỉ-Windows dùng
struct Broken;

#[cfg(windows)] // chỉ test chỉ-Windows dùng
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
/// Chỉ Windows: lần chạy lại `Skipped` cần `file_time` (FILETIME), nơi khác luôn `None`.
#[cfg(windows)]
#[test]
fn partial_write_never_takes_final_name() {
    let e = env();
    let item = file_item(1, "a.txt", "day du");
    // File lạ trùng kiểu tên file tạm: không được đụng tới.
    fs::write(e.root.join("a.txt.0.tos-part"), "cua nguoi dung").unwrap();
    let mut j = FileJournal::start(&e.jdir).unwrap();
    let a = FileApplier::new(&e.ops);
    let r = a.apply(&item, Some(&mut Broken), &ctx(&e.root), &mut j);
    assert_eq!(r.status, ItemStatus::Failed);
    assert!(!e.root.join("a.txt").exists());
    assert!(e.root.join("a.txt.1.tos-part").exists());

    let r = a.apply(&item, Some(&mut data("day du")), &ctx(&e.root), &mut j);
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    assert_eq!(
        snapshot(&e).keys().collect::<Vec<_>>(),
        ["a.txt", "a.txt.0.tos-part", "a.txt.1.tos-part"],
        "không bản trùng; file tạm dở còn lại tới lúc hoàn tác"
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
    assert_eq!(
        snapshot(&e).keys().collect::<Vec<_>>(),
        ["a.txt.0.tos-part"],
        "chỉ còn file lạ của người dùng"
    );
    assert_eq!(
        fs::read(e.root.join("a.txt.0.tos-part")).unwrap(),
        b"cua nguoi dung"
    );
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

    fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
        if self.crashed {
            return Err(ModelError::Other("đã chết".into()));
        }
        self.inner.reserve_backup()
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
            for (after, resume) in [(false, false), (true, false), (false, true), (true, true)] {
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
                    inner: FileJournal::start(&e.jdir).unwrap(),
                    at,
                    after,
                    count: 0,
                    crashed: false,
                };
                let a = FileApplier::new(&e.ops);
                for (item, content) in crash_items() {
                    let mut d = data(content);
                    let d = matches!(item.kind, ItemKind::File(_)).then_some(&mut d);
                    let r = a.apply(
                        &item,
                        d.map(|d| d as &mut dyn ItemData),
                        &ctx_p(&e.root, policy),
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
                if resume {
                    // Khởi động lại máy: làm tiếp cả lần chuyển rồi mới hoàn tác.
                    let mut j = FileJournal::resume(&e.jdir).unwrap();
                    run_items(&e, policy, &mut j, &|_| false);
                }

                let fails = rollback(&e);
                assert!(
                    fails.is_empty(),
                    "{policy:?} at={at} after={after} resume={resume}: {fails:?}"
                );
                assert_eq!(
                    snapshot(&e),
                    before,
                    "{policy:?} at={at} after={after} resume={resume}"
                );
                assert!(rollback(&e).is_empty());
                assert_eq!(snapshot(&e), before, "lần 2: {policy:?} at={at}");
            }
            at += 1;
        }
        assert!(total.unwrap() >= 10, "{policy:?}: {total:?}");
    }
}

/// Mất điện giữa lúc hoàn tác (mới hoàn tác được `k` bước cuối), chạy lại hoàn tác → trạng thái đầu.
#[test]
fn interrupted_rollback_then_rerun() {
    for k in 0..14 {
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
        let mut j = FileJournal::start(&e.jdir).unwrap();
        run_items(&e, ConflictPolicy::Overwrite, &mut j, &|_| false);
        let a = FileApplier::new(&e.ops);
        for entry in j.entries().iter().rev().take(k) {
            a.undo(entry).unwrap();
        }
        drop(j);
        assert!(rollback(&e).is_empty());
        assert_eq!(snapshot(&e), before, "k={k}");
    }
}

/// Chết sau khi đã gỡ bản gốc, file mới ghi xong nhưng chưa đổi tên (ghi đè): tên thật trống;
/// hoàn tác trả lại bản gốc, chạy tiếp thì ra file mới.
#[test]
fn crash_after_removing_original_before_rename() {
    for resume in [false, true] {
        let e = env();
        fs::write(e.root.join("a.txt"), "ban goc").unwrap();
        let before = snapshot(&e);
        e.ops.fail_rename.set(true);
        let (r, j) = apply(
            &e,
            ConflictPolicy::Overwrite,
            &file_item(1, "a.txt", "moi"),
            Some(&mut data("moi")),
        );
        drop(j);
        e.ops.fail_rename.set(false);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!e.root.join("a.txt").exists(), "bản gốc đã gỡ");
        assert_eq!(fs::read(e.root.join("a.txt.0.tos-part")).unwrap(), b"moi");
        if resume {
            let (r, _) = apply(
                &e,
                ConflictPolicy::Overwrite,
                &file_item(1, "a.txt", "moi"),
                Some(&mut data("moi")),
            );
            assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
            assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"moi");
        }
        assert!(rollback(&e).is_empty());
        assert_eq!(snapshot(&e), before, "resume={resume}");
    }
}

/// Thư mục có sẵn: ACL hiện tại không đọc được → không đổi (không có gì để hoàn tác);
/// gốc hồ sơ chỉ đổi thuộc tính, không thay DACL.
#[test]
fn dir_metadata_rules() {
    let e = env();
    fs::create_dir(e.root.join("Docs")).unwrap();
    let (r, j) = apply(
        &e,
        ConflictPolicy::KeepBoth,
        &dir_item(1, "Docs", "O:BA"),
        None,
    );
    assert_eq!(r.status, ItemStatus::Failed);
    assert!(r.message.unwrap().contains("không đọc được ACL"));
    assert!(j.entries().is_empty());
    drop(j);

    let root_meta = Meta {
        sddl: Some("O:SYD:(A;;FA;;;SY)".into()),
        attributes: 0x10,
    };
    e.ops
        .meta
        .borrow_mut()
        .insert(e.root.clone(), root_meta.clone());
    let mut root = dir_item(2, "", &format!("O:{SRC}D:(A;;FA;;;{SRC})"));
    let ItemKind::Directory(d) = &mut root.kind else {
        unreachable!()
    };
    d.attributes = 0x10 | 0x2;
    let (r, j) = apply(&e, ConflictPolicy::KeepBoth, &root, None);
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    assert_eq!(
        e.ops.meta.borrow()[&e.root],
        Meta {
            sddl: root_meta.sddl.clone(),
            attributes: 0x12
        }
    );
    drop(j);
    assert!(rollback(&e).is_empty());
    assert_eq!(e.ops.meta.borrow()[&e.root], root_meta);
}

/// Sau khi chép, ai đó thay thư mục cha bằng junction trỏ ra ngoài: hoàn tác không được xóa
/// file bên ngoài.
#[cfg(windows)]
#[test]
fn undo_refuses_junction_planted_in_parent() {
    let e = env();
    let (r, j) = apply(
        &e,
        ConflictPolicy::KeepBoth,
        &file_item(1, r"Docs\x.txt", "x"),
        Some(&mut data("x")),
    );
    assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
    drop(j);
    let outside = e.root.parent().unwrap().join("ngoai");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("x.txt"), "quan trong").unwrap();
    fs::rename(e.root.join("Docs"), e.root.join("Docs-that")).unwrap();
    let ok = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(e.root.join("Docs"))
        .arg(&outside)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "mklink /J");

    let fails = rollback(&e);
    assert!(!fails.is_empty());
    assert!(fails.iter().any(|f| f.contains("liên kết")), "{fails:?}");
    assert_eq!(fs::read(outside.join("x.txt")).unwrap(), b"quan trong");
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

/// R-P1-14: gốc đích (thư mục hồ sơ) nằm dưới một junction: mọi cấp từ gốc ổ được mở theo
/// handle, nên cả việc ghi lẫn việc đọc/kiểm đều bị từ chối, không có gì ra ngoài.
#[cfg(windows)]
#[test]
fn refuses_root_below_junction() {
    let e = env();
    let outside = e.root.parent().unwrap().join("ngoai");
    fs::create_dir_all(outside.join("moi")).unwrap();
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
    let mut j = FileJournal::resume(&e.jdir).unwrap();
    let a = FileApplier::new(&e.ops);
    for item in [
        file_item(1, r"Docs\x.txt", "x"),
        dir_item(2, "Docs", "O:BA"),
    ] {
        let r = a.apply(
            &item,
            Some(&mut data("x") as &mut dyn ItemData),
            &ctx(&link.join("moi")),
            &mut j,
        );
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", item.kind);
        assert!(r.message.unwrap().contains("liên kết"));
    }
    assert_eq!(fs::read_dir(outside.join("moi")).unwrap().count(), 0);
    assert!(j.entries().is_empty(), "không ghi bước nào");
}
