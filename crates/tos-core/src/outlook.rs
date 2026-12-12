//! P4-9 (phần nối): dữ liệu Outlook cổ điển của user vào gói như file độc lập (lead chính duyệt thiết kế bản 2,
//! 2026-12-11; ghi chú chung `p4-9-noi-outlook-thiet-ke.md`).
//!
//! - [`add_items`] chạy trong `source::prepare` **sau khi chụp**: `tos_apps::outlook::scan_user` quét trên đường đọc được
//!   (trong bản chụp nếu có), nên kiểm junction/thư mục cấm và lúc đọc dữ liệu cùng nhìn một cây bất biến. Không có bản
//!   chụp (`vss = false`) thì quét đường thật như thư mục dữ liệu (giữ hành vi hiện có, lead chính câu 2).
//! - Mỗi `.pst`, mẫu thư `.oft`, file tự điền thành một `FileItem` nhóm [`GROUP`], `context = Admin`, chủ là user.
//!   `.pst` đã có trong gói từ thư mục Tài liệu (`Documents\Outlook Files`) thì **đổi nhóm** mục đó, không thêm mục thứ
//!   hai. P5-1b gắn `AppId` sau theo nhóm [`GROUP`] (ổn định, không đổi manifest).
//! - Không đổi `apps` của manifest (P5-1b). Không mang email/máy chủ sang máy đích (ADR riêng nếu cần): máy đích dựng
//!   việc làm tay chung bằng [`manual_tasks`] từ mục nhóm [`GROUP`] đã chép.
//! - Không log email, máy chủ, đường dẫn; cảnh báo không kèm đường dẫn hay tên tài khoản (lead chính).
//!
//! Phần quét ([`add_items`]) dùng `tos_win` và `crate::source`, chỉ có trên Windows; [`pst_name`], [`manual_tasks`] và
//! các câu cảnh báo có trên mọi nền (tos-agent dùng ngoài cfg). Import và hàm phụ chỉ phần quét dùng cũng chỉ có trên
//! Windows.

use std::collections::BTreeSet;
#[cfg(windows)]
use std::collections::{BTreeMap, HashMap};
#[cfg(windows)]
use std::path::{Path, PathBuf};

use tos_apps::outlook::{Found, Pst};
#[cfg(windows)]
use tos_apps::outlook::{ProfileReader, ProfileValue, RegData, scan_user};
use tos_apps::rules::FileTarget;
use tos_model::{Item, ItemId, ItemKind, ItemResult, ItemStatus, ManualTask};
#[cfg(windows)]
use tos_model::{LogicalPath, PathRoot, RunContext, UserProfile};
#[cfg(windows)]
use tos_win::walk::{DEFAULT_EXCLUDES, Exclusions, walk};

#[cfg(windows)]
use crate::source::{Notes, Scanned, item_bytes};

/// Nhóm hiển thị (và nhận diện cho P5-1b) của mục Outlook trong manifest. Không đổi.
pub const GROUP: &str = "Outlook";

/// Cảnh báo khi một tệp `.pst` đang bị tiến trình giữ lúc quét (thường là Outlook đang mở). Chỉ cảnh báo: không tự
/// dừng tiến trình của người dùng, không hỏi chặn (lead chính, 2026-12-11).
pub const RUNNING: &str = "Outlook (hoặc chương trình khác) đang mở tệp dữ liệu Outlook (.pst): bản chép có thể \
                           thiếu thư vừa nhận; nên đóng Outlook trước khi chuyển để thư mới nhất được chép.";

/// Cảnh báo khi không có bản chụp ổ đĩa mà gói có tệp `.pst`.
pub const NO_SNAPSHOT: &str = "Không chụp ổ đĩa (VSS): tệp dữ liệu Outlook (.pst) được đọc trực tiếp; nếu Outlook \
                               đang mở, tệp sẽ không đọc được. Hãy đóng Outlook rồi chạy lại.";

/// Câu cố định khi không đọc được một tệp `.pst` lúc đóng gói (thường do Outlook giữ file khi không có bản chụp).
pub const LOCKED: &str = "Hãy đóng Outlook rồi chạy lại";

/// Câu cố định khi không đọc được một phần dữ liệu Outlook (không kèm đường dẫn, tên tài khoản hay lỗi gốc).
#[cfg(windows)]
const PART_UNREADABLE: &str = "Outlook: không đọc được một phần dữ liệu Outlook trên máy cũ; kiểm tra lại tài khoản và \
                               tệp dữ liệu Outlook trên máy mới.";

/// Nơi đọc của [`add_items`] (tiêm được trong test).
#[cfg(windows)]
pub(crate) struct Env<'a> {
    /// Đường thật trên máy nguồn → đường đọc được (trong bản chụp, hoặc chính nó khi không chụp); `None` = không ánh xạ
    /// được.
    pub read_path: &'a dyn Fn(&Path) -> Option<PathBuf>,
    /// HKCU của user (`HKEY_USERS\<SID>` hoặc bản chép `NTUSER.DAT`); `None` = không mở được (không bao giờ dùng HKCU của
    /// tiến trình này thay).
    pub reader: &'a dyn Fn(&UserProfile) -> Option<Box<dyn ProfileReader>>,
    /// Tên tiến trình đang giữ một trong các file (Restart Manager); lỗi → `None`.
    pub holders: &'a dyn Fn(&[PathBuf]) -> Option<Vec<String>>,
    /// Đường đọc là bản chụp ổ đĩa.
    pub snapshot: bool,
}

/// HKCU không mở được: không hồ sơ Outlook nào (chỉ quét thư mục mặc định).
#[cfg(windows)]
pub(crate) struct NoProfiles;

#[cfg(windows)]
impl ProfileReader for NoProfiles {
    fn subkeys(&self, _: &str) -> std::io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn value(&self, _: &str, _: ProfileValue) -> std::io::Result<Option<RegData>> {
        Ok(None)
    }
}

/// Thêm dữ liệu Outlook của `profiles` vào `scan` (xem tài liệu module). Lỗi từng phần chỉ thành cảnh báo cố định.
///
/// Trả mã các mục Outlook (sắp xếp, không trùng): mục vừa thêm và mục có sẵn (thư mục dữ liệu) vừa đổi nhóm. P5-1b đưa
/// danh sách này vào `AppRecord::components` của app Outlook (Lead-P5), không dò theo chuỗi nhóm. Không có bản chụp
/// vẫn trả đủ: `.pst` vẫn được chép (lead chính, 2026-12-11).
#[cfg(windows)]
pub(crate) fn add_items(
    profiles: &[UserProfile],
    env: &Env,
    scan: &mut Scanned,
    notes: &mut dyn Notes,
) -> Vec<ItemId> {
    let mut warned = BTreeSet::new();
    let mut warn = |notes: &mut dyn Notes, msg: String| {
        if warned.insert(msg.clone()) {
            notes.warn(&msg);
        }
    };
    let mut pst_real = Vec::new();
    let mut ids = BTreeSet::new();
    for user in profiles {
        let real_root = Path::new(&user.profile_dir);
        let Some(root) = (env.read_path)(real_root) else {
            tracing::warn!(sid = %user.sid.0, "outlook: profile not readable");
            warn(notes, PART_UNREADABLE.to_string());
            continue;
        };
        let reader = (env.reader)(user).unwrap_or_else(|| {
            tracing::warn!(sid = %user.sid.0, "outlook: user hive not readable");
            warn(notes, PART_UNREADABLE.to_string());
            Box::new(NoProfiles)
        });
        let found = scan_user(user, &root, &*reader);
        // Cảnh báo của module chỉ có tên file (không đường dẫn), không email: dùng chữ việc làm tay của module, bỏ tài
        // khoản và `.pst` (chỉ giữ cảnh báo).
        let only_warnings = Found {
            warnings: found.warnings.clone(),
            ..Found::default()
        };
        for t in tos_apps::outlook::manual_tasks(&only_warnings) {
            warn(notes, format!("Outlook: {}. {}", t.title, t.detail));
        }
        let targets: Vec<&FileTarget> = found
            .psts
            .iter()
            .map(|p: &Pst| &p.target)
            .chain(found.files.iter())
            .collect();
        for (id, rel, is_pst) in add_files(user, &root, &targets, &found, scan) {
            ids.insert(id);
            if is_pst {
                pst_real.push(real_root.join(&rel));
            }
        }
        if !targets.is_empty() && scan_lost(&targets, user, scan) {
            warn(notes, PART_UNREADABLE.to_string());
        }
    }
    if !pst_real.is_empty() {
        if !env.snapshot {
            warn(notes, NO_SNAPSHOT.to_string());
        }
        if (env.holders)(&pst_real).is_some_and(|h| !h.is_empty()) {
            warn(notes, RUNNING.to_string());
        }
    }
    ids.into_iter().collect()
}

/// Mục File của `targets` (đường dẫn tương đối với hồ sơ của `user`): duyệt thư mục cha **trên đường đọc** (`root`),
/// bỏ mọi anh em, chỉ giữ `ItemKind::File` khớp đúng tên (file bị thay bằng thư mục thì bỏ). Mục đã có trong `scan`
/// (thư mục dữ liệu) → đổi nhóm, không thêm. Trả (mã mục, đường dẫn tương đối, là `.pst`) của từng file đã có trong gói.
#[cfg(windows)]
fn add_files(
    user: &UserProfile,
    root: &Path,
    targets: &[&FileTarget],
    found: &Found,
    scan: &mut Scanned,
) -> Vec<(ItemId, String, bool)> {
    let psts: BTreeSet<String> = found
        .psts
        .iter()
        .map(|p| p.target.path.rel.to_lowercase())
        .collect();
    // Thư mục cha (giữ hoa thường gốc) → tên file cần lấy.
    let mut by_dir: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for t in targets {
        if t.is_dir || t.path.root != PathRoot::Profile(user.sid.clone()) {
            continue;
        }
        let (dir, name) = t.path.rel.rsplit_once('\\').unwrap_or(("", &t.path.rel));
        by_dir
            .entry(dir.to_lowercase())
            .or_insert_with(|| (dir.to_string(), Vec::new()))
            .1
            .push(name.to_string());
    }
    let existing: HashMap<String, usize> = scan
        .items
        .iter()
        .enumerate()
        .filter_map(|(i, it)| match &it.kind {
            ItemKind::File(f) if f.path.root == PathRoot::Profile(user.sid.clone()) => {
                Some((f.path.rel.to_lowercase(), i))
            }
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    for (dir, names) in by_dir.into_values() {
        let wanted: BTreeSet<String> = names.iter().map(|n| join(&dir, n).to_lowercase()).collect();
        // Đã có trong gói (thư mục dữ liệu): một file một mục, chỉ đổi nhóm.
        let mut missing = Vec::new();
        for w in &wanted {
            match existing.get(w) {
                Some(&i) => {
                    scan.items[i].group = GROUP.to_string();
                    out.push((scan.items[i].id, rel_of(&scan.items[i]), psts.contains(w)));
                }
                None => missing.push(w.clone()),
            }
        }
        if missing.is_empty() {
            continue;
        }
        let real_dir = if dir.is_empty() {
            root.to_path_buf()
        } else {
            root.join(&dir)
        };
        let Ok(entries) = std::fs::read_dir(&real_dir) else {
            continue;
        };
        let siblings: Vec<String> = entries
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .map(|n| join(&dir, &n))
            .filter(|r| !missing.contains(&r.to_lowercase()))
            .collect();
        let excludes = Exclusions::new(
            DEFAULT_EXCLUDES
                .iter()
                .map(|s| s.to_string())
                .chain(siblings),
        );
        let Ok(logical) = LogicalPath::new(PathRoot::Profile(user.sid.clone()), dir.as_str())
        else {
            continue;
        };
        let Ok(w) = walk(&real_dir, &logical, &excludes) else {
            continue;
        };
        for kind in w.items {
            let ItemKind::File(f) = &kind else {
                continue;
            };
            let key = f.path.rel.to_lowercase();
            if !missing.contains(&key) {
                continue;
            }
            let name = f.path.rel.rsplit('\\').next().unwrap_or(&f.path.rel);
            let id = ItemId(scan.items.len() as u64);
            scan.paths.insert(id, real_dir.join(name));
            let item = Item {
                id,
                group: GROUP.to_string(),
                context: RunContext::Admin,
                owner: Some(user.sid.clone()),
                kind,
            };
            scan.total_bytes = scan.total_bytes.saturating_add(item_bytes(&item));
            out.push((id, rel_of(&item), psts.contains(&key)));
            scan.items.push(item);
        }
    }
    out
}

/// Một file của `targets` không thành mục (bị thay bằng thư mục, không đọc được giữa lúc liệt kê và lúc duyệt...).
#[cfg(windows)]
fn scan_lost(targets: &[&FileTarget], user: &UserProfile, scan: &Scanned) -> bool {
    let have: BTreeSet<String> = scan
        .items
        .iter()
        .filter(|i| i.group == GROUP && i.owner.as_ref() == Some(&user.sid))
        .map(|i| rel_of(i).to_lowercase())
        .collect();
    targets
        .iter()
        .any(|t| !t.is_dir && !have.contains(&t.path.rel.to_lowercase()))
}

#[cfg(windows)]
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!(r"{dir}\{name}")
    }
}

#[cfg(windows)]
fn rel_of(item: &Item) -> String {
    match &item.kind {
        ItemKind::File(f) => f.path.rel.clone(),
        _ => String::new(),
    }
}

/// Tên file (không đường dẫn) của mục `.pst` nhóm [`GROUP`]; `None` với mục khác.
pub fn pst_name(item: &Item) -> Option<&str> {
    let ItemKind::File(f) = &item.kind else {
        return None;
    };
    let name = f.path.rel.rsplit('\\').next().unwrap_or(&f.path.rel);
    (item.group == GROUP && name.to_lowercase().ends_with(".pst")).then_some(name)
}

/// Việc làm tay trên máy đích từ mục nhóm [`GROUP`] đã chép (`Done`), không cần hợp đồng mới: mở lại từng `.pst` (tên
/// file), khôi phục tự điền, thêm lại tài khoản email. Không email, không máy chủ (không có trong gói), không đường dẫn
/// đầy đủ. Không có mục Outlook nào được chép → rỗng.
pub fn manual_tasks(items: &[Item], results: &[ItemResult]) -> Vec<ManualTask> {
    let done: BTreeSet<ItemId> = results
        .iter()
        .filter(|r| r.status == ItemStatus::Done)
        .map(|r| r.id)
        .collect();
    let mut found = Found::default();
    let mut any = false;
    for item in items
        .iter()
        .filter(|i| i.group == GROUP && done.contains(&i.id))
    {
        let ItemKind::File(f) = &item.kind else {
            continue;
        };
        any = true;
        let target = FileTarget {
            path: f.path.clone(),
            is_dir: false,
            owner: item.owner.clone(),
        };
        match pst_name(item) {
            Some(name) => found.psts.push(Pst {
                target,
                file_name: name.to_string(),
                bytes: f.size,
            }),
            None => found.files.push(target),
        }
    }
    if !any {
        return Vec::new();
    }
    let mut tasks = vec![ManualTask {
        title: "Thêm lại tài khoản email trong Outlook".into(),
        detail: "Mở Outlook trên máy mới, chọn Tệp → Thêm tài khoản và nhập lại từng tài khoản email đã dùng trên máy \
                 cũ. Mật khẩu không được chép: nhập lại khi Outlook hỏi."
            .into(),
        app: None,
    }];
    tasks.extend(tos_apps::outlook::manual_tasks(&found));
    tasks
}

#[cfg(all(test, windows))]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use tos_model::Sid;

    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1001";
    const ACCOUNT: &str = r"MAY\an";
    const LOCAL: &str = r"AppData\Local\Microsoft\Outlook";

    #[derive(Default)]
    struct Collect(Vec<String>);

    impl Notes for Collect {
        fn say(&mut self, msg: &str) {
            self.0.push(msg.into());
        }
        fn warn(&mut self, msg: &str) {
            self.0.push(msg.into());
        }
    }

    /// Hồ sơ "thật" (đường dẫn trên máy nguồn, rỗng) và "bản chụp" (thư mục khác, chứa dữ liệu).
    struct Fixture {
        _tmp: tempfile::TempDir,
        real: PathBuf,
        snap: PathBuf,
        user: UserProfile,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let real = tmp.path().join("real");
            let snap = tmp.path().join("snap");
            fs::create_dir_all(&real).unwrap();
            fs::create_dir_all(&snap).unwrap();
            let user = UserProfile {
                sid: Sid(SID.into()),
                account: ACCOUNT.into(),
                profile_dir: real.to_string_lossy().into_owned(),
                is_domain: false,
            };
            Self {
                _tmp: tmp,
                real,
                snap,
                user,
            }
        }

        fn write(&self, rel: &str, data: &[u8]) {
            let p = self.snap.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, data).unwrap();
        }

        /// Chạy [`add_items`] với bản chụp giả; `holders`: tiến trình giữ `.pst`.
        fn run(&self, scan: &mut Scanned, holders: &[&str], snapshot: bool) -> Vec<String> {
            self.run_ids(scan, holders, snapshot).0
        }

        /// Như [`Fixture::run`], kèm danh sách mã mục [`add_items`] trả về.
        fn run_ids(
            &self,
            scan: &mut Scanned,
            holders: &[&str],
            snapshot: bool,
        ) -> (Vec<String>, Vec<ItemId>) {
            let (real, snap) = (self.real.clone(), self.snap.clone());
            let read_path = move |p: &Path| p.strip_prefix(&real).ok().map(|r| snap.join(r));
            let reader =
                |_: &UserProfile| -> Option<Box<dyn ProfileReader>> { Some(Box::new(NoProfiles)) };
            let held: Vec<String> = holders.iter().map(|s| s.to_string()).collect();
            let holders = move |_: &[PathBuf]| Some(held.clone());
            let env = Env {
                read_path: &read_path,
                reader: &reader,
                holders: &holders,
                snapshot,
            };
            let mut notes = Collect::default();
            let ids = add_items(std::slice::from_ref(&self.user), &env, scan, &mut notes);
            (notes.0, ids)
        }
    }

    fn rels(scan: &Scanned) -> Vec<(String, String)> {
        let mut v: Vec<_> = scan
            .items
            .iter()
            .map(|i| (rel_of(i), i.group.clone()))
            .collect();
        v.sort();
        v
    }

    /// Không câu nào lộ đường dẫn hồ sơ hay tên tài khoản.
    fn assert_private(f: &Fixture, notes: &[String]) {
        for n in notes {
            assert!(!n.contains(&*f.real.to_string_lossy()), "{n}");
            assert!(!n.contains(&*f.snap.to_string_lossy()), "{n}");
            assert!(!n.contains(ACCOUNT), "{n}");
            assert!(!n.contains(SID), "{n}");
        }
    }

    /// `.pst` LocalAppData, tự điền RoamCache (ngoại lệ hẹp của thư mục cấm), mẫu `.oft`: mỗi file một mục nhóm
    /// Outlook, đọc từ bản chụp, metadata của bản chụp, cộng `total_bytes`. Bộ đệm `.ost`, file khác: không chép.
    #[test]
    fn files_come_from_the_snapshot() {
        let f = Fixture::new();
        f.write(&format!(r"{LOCAL}\a.pst"), b"pst-data");
        f.write(&format!(r"{LOCAL}\a.ost"), b"cache");
        f.write(&format!(r"{LOCAL}\khac.txt"), b"x");
        f.write(
            &format!(r"{LOCAL}\RoamCache\Stream_Autocomplete_1.dat"),
            b"ac",
        );
        f.write(&format!(r"{LOCAL}\RoamCache\Stream_Calendar_1.dat"), b"no");
        f.write(r"AppData\Roaming\Microsoft\Templates\mau.oft", b"oft");
        let mut scan = Scanned::default();
        scan.items.push(Item {
            id: ItemId(0),
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: None,
            kind: ItemKind::Directory(tos_model::DirItem {
                path: LogicalPath::new(PathRoot::Profile(Sid(SID.into())), "Documents").unwrap(),
                attributes: 0,
                sddl: None,
            }),
        });
        let (notes, ids) = f.run_ids(&mut scan, &[], true);
        assert!(notes.is_empty(), "{notes:?}");
        scan.items.remove(0);
        let mut added: Vec<ItemId> = scan.items.iter().map(|i| i.id).collect();
        added.sort();
        assert_eq!(ids, added, "trả đúng các mục vừa thêm, không gồm mục khác");
        assert_eq!(
            rels(&scan),
            [
                (
                    format!(r"{LOCAL}\RoamCache\Stream_Autocomplete_1.dat"),
                    GROUP.into()
                ),
                (format!(r"{LOCAL}\a.pst"), GROUP.into()),
                (
                    r"AppData\Roaming\Microsoft\Templates\mau.oft".into(),
                    GROUP.into()
                ),
            ]
        );
        assert_eq!(scan.total_bytes, 8 + 2 + 3);
        for item in &scan.items {
            assert_eq!(item.context, RunContext::Admin);
            assert_eq!(item.owner, Some(Sid(SID.into())));
            let ItemKind::File(file) = &item.kind else {
                panic!("phải là file")
            };
            let path = &scan.paths[&item.id];
            assert!(path.starts_with(&f.snap), "đọc từ bản chụp");
            assert_eq!(fs::metadata(path).unwrap().len(), file.size);
            assert!(matches!(file.path.root, PathRoot::Profile(_)));
        }
        let ids: BTreeSet<_> = scan.items.iter().map(|i| i.id).collect();
        assert_eq!(ids.len(), scan.items.len());
    }

    /// `.pst` đã có trong gói từ thư mục Tài liệu: một file một mục, chỉ đổi nhóm sang Outlook.
    #[test]
    fn documents_pst_is_regrouped_not_duplicated() {
        let f = Fixture::new();
        f.write(r"Documents\Outlook Files\thu.pst", b"12345");
        f.write(r"Documents\Outlook Files\ghichu.txt", b"x");
        let mut scan = Scanned::default();
        let logical = LogicalPath::new(PathRoot::Profile(Sid(SID.into())), "Documents").unwrap();
        let w = walk(
            &f.snap.join("Documents"),
            &logical,
            &Exclusions::new(DEFAULT_EXCLUDES),
        )
        .unwrap();
        for kind in w.items {
            let id = ItemId(scan.items.len() as u64);
            scan.items.push(Item {
                id,
                group: "Tài liệu".into(),
                context: RunContext::Admin,
                owner: Some(Sid(SID.into())),
                kind,
            });
        }
        let before = scan.items.len();
        scan.total_bytes = 6;
        let (notes, ids) = f.run_ids(&mut scan, &["Microsoft Outlook"], true);
        assert_eq!(scan.items.len(), before, "không thêm mục thứ hai");
        assert_eq!(scan.total_bytes, 6, "không cộng hai lần");
        let pst: Vec<_> = scan
            .items
            .iter()
            .filter(|i| rel_of(i).to_lowercase().ends_with("thu.pst"))
            .collect();
        assert_eq!(pst.len(), 1);
        assert_eq!(pst[0].group, GROUP);
        assert_eq!(pst_name(pst[0]), Some("thu.pst"));
        assert_eq!(ids, [pst[0].id], "mục đổi nhóm có trong danh sách trả về");
        let other = scan
            .items
            .iter()
            .find(|i| rel_of(i).ends_with("ghichu.txt"))
            .unwrap();
        assert_eq!(other.group, "Tài liệu", "file khác giữ nhóm cũ");
        assert_eq!(notes, [RUNNING], "Outlook giữ .pst → đúng một cảnh báo");
        assert_private(&f, &notes);
    }

    /// Có tiến trình giữ `.pst` → một cảnh báo; không có → không; không bản chụp → thêm cảnh báo không chụp; không
    /// có `.pst` → không cảnh báo tiến trình.
    #[test]
    fn running_and_no_snapshot_warnings() {
        let f = Fixture::new();
        f.write(&format!(r"{LOCAL}\a.pst"), b"p");
        f.write(&format!(r"{LOCAL}\b.pst"), b"q");
        assert_eq!(
            f.run(&mut Scanned::default(), &["OUTLOOK.EXE"], true),
            [RUNNING]
        );
        assert!(f.run(&mut Scanned::default(), &[], true).is_empty());
        let mut scan = Scanned::default();
        let (notes, ids) = f.run_ids(&mut scan, &["OUTLOOK.EXE"], false);
        assert_eq!(notes, [NO_SNAPSHOT, RUNNING]);
        assert_eq!(
            ids,
            [ItemId(0), ItemId(1)],
            "không bản chụp vẫn chép và trả đủ mục"
        );
        let g = Fixture::new();
        g.write(r"AppData\Roaming\Microsoft\Templates\mau.oft", b"oft");
        assert!(
            g.run(&mut Scanned::default(), &["OUTLOOK.EXE"], false)
                .is_empty()
        );
    }

    /// File trong danh sách bị thay bằng thư mục: không thành mục, không kéo cây con; cảnh báo cố định.
    #[test]
    fn exact_files_only() {
        let f = Fixture::new();
        f.write(&format!(r"{LOCAL}\that.pst\ben-trong.txt"), b"x");
        f.write(&format!(r"{LOCAL}\that2.pst"), b"y");
        let target = |name: &str| FileTarget {
            path: LogicalPath::new(
                PathRoot::Profile(Sid(SID.into())),
                format!(r"{LOCAL}\{name}"),
            )
            .unwrap(),
            is_dir: false,
            owner: Some(Sid(SID.into())),
        };
        let (a, b) = (target("that.pst"), target("that2.pst"));
        let mut scan = Scanned::default();
        let got = add_files(&f.user, &f.snap, &[&a, &b], &Found::default(), &mut scan);
        assert_eq!(got, [(ItemId(0), format!(r"{LOCAL}\that2.pst"), false)]);
        assert_eq!(rels(&scan), [(format!(r"{LOCAL}\that2.pst"), GROUP.into())]);
        assert!(scan_lost(&[&a, &b], &f.user, &scan));
    }

    /// Thư mục Outlook trong bản chụp là junction: không chép gì qua nó; cảnh báo không có đường dẫn.
    #[test]
    fn junction_in_snapshot_is_not_followed() {
        let f = Fixture::new();
        let outside = f.snap.parent().unwrap().join("ngoai");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("x.pst"), b"bi mat").unwrap();
        let link = f.snap.join(LOCAL);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J");
        let mut scan = Scanned::default();
        let (notes, ids) = f.run_ids(&mut scan, &["OUTLOOK.EXE"], true);
        assert!(scan.items.is_empty() && ids.is_empty(), "{:?}", rels(&scan));
        assert!(
            !notes.is_empty() && !notes.contains(&RUNNING.to_string()),
            "{notes:?}"
        );
        assert_private(&f, &notes);
    }

    /// Không đọc được HKCU của user: vẫn quét thư mục mặc định, một cảnh báo cố định.
    #[test]
    fn unreadable_hive_still_scans_folders() {
        let f = Fixture::new();
        f.write(&format!(r"{LOCAL}\a.pst"), b"p");
        let (real, snap) = (f.real.clone(), f.snap.clone());
        let read_path = move |p: &Path| p.strip_prefix(&real).ok().map(|r| snap.join(r));
        let reader = |_: &UserProfile| -> Option<Box<dyn ProfileReader>> { None };
        let holders = |_: &[PathBuf]| None;
        let env = Env {
            read_path: &read_path,
            reader: &reader,
            holders: &holders,
            snapshot: true,
        };
        let (mut scan, mut notes) = (Scanned::default(), Collect::default());
        add_items(std::slice::from_ref(&f.user), &env, &mut scan, &mut notes);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(notes.0, [PART_UNREADABLE]);
        let none = |_: &Path| None;
        let env = Env {
            read_path: &none,
            ..env
        };
        let (mut scan, mut notes) = (Scanned::default(), Collect::default());
        add_items(std::slice::from_ref(&f.user), &env, &mut scan, &mut notes);
        assert!(scan.items.is_empty());
        assert_eq!(notes.0, [PART_UNREADABLE]);
    }

    /// Việc làm tay ở đích: chỉ từ mục Outlook đã chép; tên `.pst`, không email, không đường dẫn đầy đủ.
    #[test]
    fn manual_tasks_from_copied_items() {
        let f = Fixture::new();
        f.write(&format!(r"{LOCAL}\thu-cu.pst"), b"p");
        f.write(
            &format!(r"{LOCAL}\RoamCache\Stream_Autocomplete_1.dat"),
            b"a",
        );
        let mut scan = Scanned::default();
        f.run(&mut scan, &[], true);
        let done: Vec<ItemResult> = scan
            .items
            .iter()
            .map(|i| ItemResult {
                id: i.id,
                status: ItemStatus::Done,
                message: None,
            })
            .collect();
        let tasks = manual_tasks(&scan.items, &done);
        let titles: Vec<_> = tasks.iter().map(|t| t.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "Thêm lại tài khoản email trong Outlook",
                "Mở lại tệp dữ liệu Outlook (.pst)",
                "Khôi phục danh sách tự điền của Outlook",
            ]
        );
        assert!(tasks[1].detail.contains("thu-cu.pst"));
        for t in &tasks {
            assert!(
                !t.detail.contains(LOCAL) && !t.detail.contains('@'),
                "{}",
                t.detail
            );
        }
        let failed: Vec<ItemResult> = done
            .iter()
            .map(|r| ItemResult {
                status: ItemStatus::Failed,
                ..r.clone()
            })
            .collect();
        assert!(manual_tasks(&scan.items, &failed).is_empty());
        let other = Item {
            group: "Tài liệu".into(),
            ..scan.items[0].clone()
        };
        assert!(manual_tasks(&[other], &done[..1]).is_empty());
    }
}
