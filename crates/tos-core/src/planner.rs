//! Planner (P1-7): từ `Manifest` + `Plan` + thông tin máy đích ra danh sách việc theo thứ tự,
//! `ApplyContext`, các kiểm tra trước và ước tính thời gian.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use tos_model::{
    ApplyContext, Arch, ConflictPolicy, Item, ItemKind, MachineInfo, Manifest, PathRoot, Plan, Sid,
    UserProfile,
};

/// Bản dựng thấp nhất được hỗ trợ: Windows 10 22H2.
pub const MIN_BUILD: u32 = 19045;
/// Chi phí cố định cho mỗi file (mở, tạo, đặt ACL), dùng để ước tính.
const PER_FILE_MS: u64 = 5;

/// Máy đích; làn W thu thập (ProfileList, GetDiskFreeSpaceExW, RtlGetVersion, token admin).
#[derive(Clone, Debug)]
pub struct TargetMachine {
    pub info: MachineInfo,
    pub is_admin: bool,
    pub users: Vec<TargetUser>,
    /// Chữ ổ (hoa) → số byte trống.
    pub free_bytes: BTreeMap<char, u64>,
    pub program_files: String,
    pub program_files_x86: String,
    pub program_data: String,
    /// Ổ hệ thống và ổ có `Windows`, `Users` hoặc `Program Files` (xem `protected_drives`):
    /// mục `PathRoot::Drive` của manifest (không tin cậy) không được ghi vào các ổ này, vì với
    /// quyền admin nó ghi được vào `Windows\System32`, hồ sơ user khác, thư mục Startup.
    pub protected_drives: BTreeSet<char>,
    /// Ổ chứa journal: bản sao lưu file bị ghi đè nằm ở đây.
    pub journal_drive: char,
}

/// Dò ổ cần bảo vệ trong `letters`: ổ `%SystemDrive%` và ổ có `Windows`, `Users`,
/// `Program Files` ở gốc.
pub fn protected_drives(letters: impl IntoIterator<Item = char>) -> BTreeSet<char> {
    let system = std::env::var("SystemDrive")
        .ok()
        .and_then(|d| drive_letter(&d))
        .unwrap_or('C');
    let mut out = BTreeSet::from([system]);
    for c in letters {
        let c = c.to_ascii_uppercase();
        if ["Windows", "Users", "Program Files"]
            .iter()
            .any(|d| Path::new(&format!("{c}:\\{d}")).exists())
        {
            out.insert(c);
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct TargetUser {
    /// "MAY\\ten" hoặc "DOMAIN\\ten".
    pub account: String,
    pub sid: Sid,
    /// `None`: có tài khoản nhưng chưa đăng nhập lần nào nên chưa có hồ sơ.
    pub profile_dir: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Không được bắt đầu.
    Blocker,
    /// Báo người dùng, vẫn chạy được.
    Warning,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Check {
    pub severity: Severity,
    /// Tiếng Việt, cho người dùng đọc.
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct Job {
    /// Thư mục trước (nông → sâu), rồi file, registry, cài đặt.
    pub items: Vec<Item>,
    pub ctx: ApplyContext,
    pub checks: Vec<Check>,
    pub total_bytes: u64,
    pub estimate_secs: u64,
}

impl Job {
    pub fn can_start(&self) -> bool {
        self.checks.iter().all(|c| c.severity != Severity::Blocker)
    }
}

/// `bytes_per_sec`: tốc độ đường truyền ước lượng (ổ rời hoặc LAN).
pub fn plan(manifest: &Manifest, plan: &Plan, target: &TargetMachine, bytes_per_sec: u64) -> Job {
    let mut checks = Vec::new();
    let mut block = |m: String| {
        checks.push(Check {
            severity: Severity::Blocker,
            message: m,
        })
    };

    if plan.package_id != manifest.package_id {
        block("lựa chọn không thuộc gói dữ liệu này".into());
    }

    let by_id: BTreeMap<_, _> = manifest.items.iter().map(|i| (i.id, i)).collect();
    let mut items = Vec::new();
    for id in &plan.selected {
        match by_id.get(id) {
            Some(item) => items.push((*item).clone()),
            None => block(format!("mục số {} không có trong gói", id.0)),
        }
    }

    let mut ctx = ApplyContext {
        roots: BTreeMap::from([
            (PathRoot::ProgramFiles, target.program_files.clone()),
            (PathRoot::ProgramFilesX86, target.program_files_x86.clone()),
            (PathRoot::ProgramData, target.program_data.clone()),
        ]),
        on_conflict: plan.on_conflict,
        ..Default::default()
    };

    // User nguồn liên quan tới các mục đã chọn: chủ sở hữu hoặc gốc hồ sơ.
    let mut sources: Vec<&Sid> = items
        .iter()
        .flat_map(|i| [i.owner.as_ref(), profile_root(&i.kind)])
        .flatten()
        .collect();
    sources.sort();
    sources.dedup();
    for sid in sources {
        let src = manifest.users.iter().find(|u| &u.sid == sid);
        let name = src.map_or(sid.0.as_str(), |u| u.account.as_str());
        let Some(mapping) = plan.user_map.iter().find(|m| &m.source == sid) else {
            block(format!("chưa chọn tài khoản trên máy mới cho {name}"));
            continue;
        };
        let found: Vec<&TargetUser> = target
            .users
            .iter()
            .filter(|u| same_account(&u.account, &mapping.target_account))
            .collect();
        let dst = match found[..] {
            [dst] => dst,
            [] => {
                block(format!(
                    "máy mới chưa có tài khoản {}; hãy tạo tài khoản trước",
                    mapping.target_account
                ));
                continue;
            }
            _ => {
                block(format!(
                    "tên tài khoản {} khớp nhiều tài khoản trên máy mới ({}); hãy ghi rõ dạng MÁY\\tên",
                    mapping.target_account,
                    found
                        .iter()
                        .map(|u| u.account.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                continue;
            }
        };
        let Some(dst_dir) = &dst.profile_dir else {
            // Bên gọi tạo hồ sơ (`win::create_profile`) sau khi kiểm tra trước đạt rồi lập kế
            // hoạch lại; tới đây vẫn chưa có thì tạo hồ sơ đã lỗi.
            block(format!(
                "tài khoản {} chưa có hồ sơ trên máy mới; hãy đăng nhập tài khoản này một lần rồi chạy lại",
                dst.account
            ));
            continue;
        };
        ctx.roots
            .insert(PathRoot::Profile(sid.clone()), dst_dir.clone());
        if dst.sid != *sid {
            ctx.sid_map.insert(sid.clone(), dst.sid.clone());
        }
        if let Some(UserProfile { profile_dir, .. }) = src {
            ctx.path_rewrites
                .extend(path_variants(profile_dir, dst_dir));
        }
    }

    // Chỗ trống theo ổ của thư mục đích (và ổ journal cho bản sao lưu khi ghi đè).
    let mut need: BTreeMap<char, u64> = BTreeMap::new();
    let mut total_bytes = Some(0u64);
    let mut overflow = false;
    let mut files = 0u64;
    for item in &items {
        let (path, size) = match &item.kind {
            ItemKind::File(f) => (&f.path, f.size),
            ItemKind::Directory(d) => (&d.path, 0),
            _ => continue,
        };
        files += u64::from(matches!(item.kind, ItemKind::File(_)));
        let root_dir = match &path.root {
            PathRoot::Drive(c) if target.protected_drives.contains(&c.to_ascii_uppercase()) => {
                // Không thêm gốc: `ApplyContext::resolve` sẽ từ chối mục này.
                block(format!(
                    "gói muốn ghi thẳng vào ổ {}: (ổ có Windows/hồ sơ người dùng); không cho phép",
                    c.to_ascii_uppercase()
                ));
                continue;
            }
            PathRoot::Drive(c) => {
                let dir = format!("{}:\\", c.to_ascii_uppercase());
                ctx.roots.insert(path.root.clone(), dir.clone());
                dir
            }
            r => match ctx.roots.get(r) {
                Some(d) => d.clone(),
                None => continue, // đã báo thiếu ánh xạ user ở trên
            },
        };
        let mut add = |drive: char| {
            let slot = need.entry(drive).or_default();
            match slot.checked_add(size) {
                Some(v) => *slot = v,
                None => overflow = true,
            }
        };
        match drive_letter(&root_dir) {
            Some(d) => add(d),
            None => block(format!(
                "thư mục đích {root_dir} không nằm trên ổ đĩa cục bộ"
            )),
        }
        if plan.on_conflict == ConflictPolicy::Overwrite {
            // Cận trên: file bị ghi đè cỡ bằng file mới.
            add(target.journal_drive.to_ascii_uppercase());
        }
        total_bytes = total_bytes.and_then(|t| t.checked_add(size));
    }
    let total_bytes = total_bytes.unwrap_or_else(|| {
        overflow = true;
        u64::MAX
    });
    if overflow {
        block("dung lượng ghi trong gói không hợp lệ (tràn số)".into());
    }
    for (drive, bytes) in &need {
        match target.free_bytes.get(drive) {
            None => block(format!("máy mới không có ổ {drive}:")),
            Some(&free) if free < *bytes => block(format!(
                "ổ {drive}: trên máy mới thiếu chỗ: cần {}, còn trống {}",
                fmt_bytes(*bytes),
                fmt_bytes(free)
            )),
            _ => {}
        }
    }

    if !target.is_admin
        && items
            .iter()
            .any(|i| i.context == tos_model::RunContext::Admin)
    {
        block("cần chạy với quyền quản trị (admin) trên máy mới".into());
    }

    let mut warn = |m: String| {
        checks.push(Check {
            severity: Severity::Warning,
            message: m,
        })
    };
    if target.info.os_build < MIN_BUILD {
        warn(format!(
            "máy mới chạy {} (bản dựng {}), cũ hơn Windows 10 22H2: chưa được hỗ trợ đầy đủ",
            target.info.os_product, target.info.os_build
        ));
    }
    if target.info.os_build < manifest.source.os_build {
        warn("máy mới chạy Windows cũ hơn máy cũ; một số cài đặt có thể không áp được".into());
    }
    if target.info.arch != manifest.source.arch {
        warn(format!(
            "khác kiến trúc ({} → {}): ứng dụng chép nguyên khối có thể không chạy",
            arch_name(manifest.source.arch),
            arch_name(target.info.arch)
        ));
    }

    let machine_bound = items
        .iter()
        .filter(|i| {
            let sddl = match &i.kind {
                ItemKind::File(f) => f.sddl.as_deref(),
                ItemKind::Directory(d) => d.sddl.as_deref(),
                ItemKind::RegistryKey(r) => r.sddl.as_deref(),
                ItemKind::Setting(_) => None,
            };
            sddl.is_some_and(has_machine_alias)
        })
        .count();
    if machine_bound > 0 {
        warn(format!(
            "{machine_bound} mục có quyền (ACL) ghi theo tài khoản riêng của máy/miền cũ \
             (LA, LG, DA, DU...); quyền đó có thể không đúng trên máy mới"
        ));
    }

    items.sort_by_key(|i| match &i.kind {
        ItemKind::Directory(d) => (0, d.path.rel.split('\\').count()),
        ItemKind::File(_) => (1, 0),
        ItemKind::RegistryKey(_) => (2, 0),
        ItemKind::Setting(_) => (3, 0),
    });

    let estimate_ms = (total_bytes as u128 * 1000 / bytes_per_sec.max(1) as u128
        + files as u128 * PER_FILE_MS as u128)
        .min(u64::MAX as u128) as u64;
    Job {
        items,
        ctx,
        checks,
        total_bytes,
        estimate_secs: estimate_ms.div_ceil(1000),
    }
}

/// Bí danh SID trong SDDL chỉ có nghĩa với máy hoặc miền đã sinh ra nó (Administrator/Guest
/// cục bộ, các nhóm của domain). Làn W mở rộng thành SID đầy đủ lúc thu thập; còn sót thì cảnh báo.
const MACHINE_ALIASES: &[&str] = &[
    "LA", "LG", "DA", "DU", "DG", "DC", "DD", "CA", "EA", "SA", "PA", "RS", "RO", "CN",
];

/// Chỉ xét chỗ đứng của người được cấp quyền: sau `O:`/`G:` và trường cuối của mỗi ACE
/// (các trường khác có chữ trùng, ví dụ quyền `DC`).
fn has_machine_alias(sddl: &str) -> bool {
    let is_alias = |t: &str| MACHINE_ALIASES.contains(&t);
    let owner_group = ["O:", "G:"].iter().any(|p| {
        sddl.find(p)
            .and_then(|i| sddl.get(i + 2..i + 4))
            .is_some_and(is_alias)
    });
    owner_group
        || sddl
            .split('(')
            .skip(1)
            .filter_map(|ace| ace.split(')').next())
            .any(|ace| ace.rsplit(';').next().is_some_and(is_alias))
}

fn profile_root(kind: &ItemKind) -> Option<&Sid> {
    let path = match kind {
        ItemKind::File(f) => &f.path,
        ItemKind::Directory(d) => &d.path,
        _ => return None,
    };
    match &path.root {
        PathRoot::Profile(sid) => Some(sid),
        _ => None,
    }
}

/// "MAY\\an" khớp "an" và "may\\AN" (tên tài khoản Windows không phân biệt hoa thường).
pub(crate) fn same_account(a: &str, b: &str) -> bool {
    let name = |s: &str| s.rsplit('\\').next().unwrap_or(s).to_lowercase();
    if a.contains('\\') && b.contains('\\') {
        a.to_lowercase() == b.to_lowercase()
    } else {
        name(a) == name(b)
    }
}

/// Đường dẫn hồ sơ cũ → mới ở 3 dạng hay gặp trong file cấu hình: `\`, `\\` (JSON) và `/`.
fn path_variants(old: &str, new: &str) -> Vec<(String, String)> {
    if old.eq_ignore_ascii_case(new) {
        return vec![];
    }
    vec![
        (old.to_string(), new.to_string()),
        (old.replace('\\', r"\\"), new.replace('\\', r"\\")),
        (old.replace('\\', "/"), new.replace('\\', "/")),
    ]
}

fn drive_letter(dir: &str) -> Option<char> {
    let mut c = dir.chars();
    match (c.next(), c.next()) {
        (Some(d), Some(':')) if d.is_ascii_alphabetic() => Some(d.to_ascii_uppercase()),
        _ => None,
    }
}

fn arch_name(a: Arch) -> &'static str {
    match a {
        Arch::X64 => "x64",
        Arch::Arm64 => "ARM64",
        Arch::X86 => "x86",
    }
}

/// "1,5 GB" (dấu phẩy thập phân kiểu Việt).
pub fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u]).replace('.', ",")
    }
}

#[cfg(test)]
mod tests {
    use tos_model::{
        ConflictPolicy, DirItem, FileItem, ItemId, LogicalPath, RunContext, SCHEMA_VERSION,
        UserMapping,
    };

    use super::*;

    const OLD: &str = "S-1-5-21-1-2-3-1001";
    const NEW: &str = "S-1-5-21-9-8-7-1002";

    fn machine(build: u32, arch: Arch) -> MachineInfo {
        MachineInfo {
            hostname: "MAY".into(),
            os_product: "Windows 11 Pro".into(),
            os_build: build,
            os_display_version: "24H2".into(),
            arch,
            locale: "vi-VN".into(),
        }
    }

    fn item(id: u64, kind: ItemKind) -> Item {
        Item {
            id: ItemId(id),
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: Some(Sid(OLD.into())),
            kind,
        }
    }

    fn file(rel: &str, size: u64, root: PathRoot) -> ItemKind {
        ItemKind::File(FileItem {
            path: LogicalPath::new(root, rel).unwrap(),
            size,
            attributes: 0x20,
            created_ft: 0,
            modified_ft: 0,
            sddl: None,
            alt_streams: vec![],
            blake3: None,
        })
    }

    fn dir(rel: &str) -> ItemKind {
        ItemKind::Directory(DirItem {
            path: LogicalPath::new(PathRoot::Profile(Sid(OLD.into())), rel).unwrap(),
            attributes: 0x10,
            sddl: None,
        })
    }

    fn fixture() -> (Manifest, Plan, TargetMachine) {
        let p = || PathRoot::Profile(Sid(OLD.into()));
        let manifest = Manifest {
            schema_version: SCHEMA_VERSION,
            package_id: "abc".into(),
            created_unix: 0,
            source: machine(19045, Arch::X64),
            users: vec![UserProfile {
                sid: Sid(OLD.into()),
                account: r"MAYCU\an".into(),
                profile_dir: r"C:\Users\an".into(),
                is_domain: false,
            }],
            items: vec![
                item(1, file(r"Documents\a\b.txt", 3_000_000, p())),
                item(2, dir(r"Documents\a")),
                item(3, dir("Documents")),
                item(4, file("x.bin", 1_000_000, PathRoot::Drive('d'))),
                item(5, file("khong-chon.txt", 1, p())),
            ],
            apps: vec![],
        };
        let plan = Plan {
            package_id: "abc".into(),
            selected: vec![ItemId(1), ItemId(2), ItemId(3), ItemId(4)],
            user_map: vec![UserMapping {
                source: Sid(OLD.into()),
                target_account: "AN.TUAN".into(),
            }],
            apps: vec![],
            on_conflict: ConflictPolicy::KeepBoth,
        };
        let target = TargetMachine {
            info: machine(26100, Arch::X64),
            is_admin: true,
            users: vec![TargetUser {
                account: r"MAYMOI\an.tuan".into(),
                sid: Sid(NEW.into()),
                profile_dir: Some(r"C:\Users\an.tuan".into()),
            }],
            free_bytes: BTreeMap::from([('C', 10_000_000), ('D', 10_000_000)]),
            program_files: r"C:\Program Files".into(),
            program_files_x86: r"C:\Program Files (x86)".into(),
            program_data: r"C:\ProgramData".into(),
            protected_drives: BTreeSet::from(['C']),
            journal_drive: 'C',
        };
        (manifest, plan, target)
    }

    #[test]
    fn builds_context_order_and_estimate() {
        let (m, p, t) = fixture();
        let job = plan(&m, &p, &t, 1_000_000);
        assert!(job.can_start(), "{:?}", job.checks);
        assert!(job.checks.is_empty(), "{:?}", job.checks);
        let ids: Vec<u64> = job.items.iter().map(|i| i.id.0).collect();
        assert_eq!(ids, [3, 2, 1, 4]);
        assert_eq!(
            job.ctx.roots[&PathRoot::Profile(Sid(OLD.into()))],
            r"C:\Users\an.tuan"
        );
        assert_eq!(job.ctx.roots[&PathRoot::Drive('d')], r"D:\");
        assert_eq!(job.ctx.sid_map[&Sid(OLD.into())], Sid(NEW.into()));
        assert_eq!(
            job.ctx.path_rewrites,
            [
                (r"C:\Users\an".into(), r"C:\Users\an.tuan".into()),
                (r"C:\\Users\\an".into(), r"C:\\Users\\an.tuan".into()),
                ("C:/Users/an".into(), "C:/Users/an.tuan".into()),
            ]
        );
        assert_eq!(job.total_bytes, 4_000_000);
        // 4 s dữ liệu + 2 file × 5 ms.
        assert_eq!(job.estimate_secs, 5);
    }

    fn blockers(job: &Job) -> Vec<&str> {
        job.checks
            .iter()
            .filter(|c| c.severity == Severity::Blocker)
            .map(|c| c.message.as_str())
            .collect()
    }

    #[test]
    fn blockers_for_space_admin_users_and_ids() {
        let (m, mut p, mut t) = fixture();
        t.free_bytes.insert('C', 1000);
        t.free_bytes.remove(&'D');
        t.is_admin = false;
        p.selected.push(ItemId(99));
        let job = plan(&m, &p, &t, 1);
        let b = blockers(&job);
        assert!(!job.can_start());
        assert!(
            b.iter()
                .any(|m| m.contains("ổ C:") && m.contains("thiếu chỗ")),
            "{b:?}"
        );
        assert!(b.iter().any(|m| m.contains("không có ổ D:")), "{b:?}");
        assert!(b.iter().any(|m| m.contains("quản trị")), "{b:?}");
        assert!(b.iter().any(|m| m.contains("99")), "{b:?}");

        let (m, mut p, mut t) = fixture();
        p.user_map[0].target_account = "khach".into();
        assert!(blockers(&plan(&m, &p, &t, 1))[0].contains("chưa có tài khoản khach"));
        p.user_map.clear();
        assert!(blockers(&plan(&m, &p, &t, 1))[0].contains(r"MAYCU\an"));
        let (_, p, _) = fixture();
        t.users[0].profile_dir = None;
        assert!(blockers(&plan(&m, &p, &t, 1))[0].contains("chưa có hồ sơ"));
    }

    #[test]
    fn drive_items_never_target_system_drives() {
        let (mut m, mut p, t) = fixture();
        m.items.push(item(
            6,
            file(r"Windows\System32\evil.dll", 1, PathRoot::Drive('c')),
        ));
        p.selected.push(ItemId(6));
        let job = plan(&m, &p, &t, 1);
        let b = blockers(&job);
        assert!(
            b.iter()
                .any(|m| m.contains("ổ C:") && m.contains("không cho phép")),
            "{b:?}"
        );
        assert!(!job.ctx.roots.contains_key(&PathRoot::Drive('c')));
        assert!(job.ctx.roots.contains_key(&PathRoot::Drive('d')));
        let evil = job.items.iter().find(|i| i.id == ItemId(6)).unwrap();
        let ItemKind::File(f) = &evil.kind else {
            unreachable!()
        };
        assert!(job.ctx.resolve(&f.path).is_err(), "resolve phải từ chối");
    }

    #[test]
    fn protected_drives_includes_this_system_drive() {
        let sys = std::env::var("SystemDrive").unwrap_or("C:".into());
        let c = sys.chars().next().unwrap().to_ascii_uppercase();
        assert!(protected_drives([c]).contains(&c));
    }

    #[test]
    fn ambiguous_account_overflow_and_backup_space() {
        let (m, p, mut t) = fixture();
        t.users.push(TargetUser {
            account: r"CONGTY\an.tuan".into(),
            sid: Sid("S-1-5-21-5-5-5-1100".into()),
            profile_dir: Some(r"C:\Users\an.tuan.CONGTY".into()),
        });
        let b = plan(&m, &p, &t, 1);
        assert!(
            blockers(&b)[0].contains("khớp nhiều tài khoản"),
            "{:?}",
            b.checks
        );
        let mut p2 = p.clone();
        p2.user_map[0].target_account = r"MAYMOI\an.tuan".into();
        assert!(plan(&m, &p2, &t, 1).can_start());

        let (mut m, p, t) = fixture();
        for (i, it) in m.items.iter_mut().enumerate() {
            if let ItemKind::File(f) = &mut it.kind {
                f.size = u64::MAX - i as u64;
            }
        }
        let job = plan(&m, &p, &t, 1);
        assert!(
            blockers(&job).iter().any(|m| m.contains("tràn số")),
            "{:?}",
            job.checks
        );

        // Ghi đè: ổ journal (C) phải đủ chỗ cho cả bản sao lưu.
        let (m, mut p, mut t) = fixture();
        t.free_bytes.insert('C', 5_000_000);
        assert!(plan(&m, &p, &t, 1).can_start());
        p.on_conflict = ConflictPolicy::Overwrite;
        let job = plan(&m, &p, &t, 1);
        assert!(
            blockers(&job).iter().any(|m| m.contains("ổ C:")),
            "{:?}",
            job.checks
        );
        assert_eq!(job.ctx.on_conflict, ConflictPolicy::Overwrite);
    }

    #[test]
    fn machine_bound_sid_aliases() {
        assert!(has_machine_alias("O:LAG:SYD:(A;;FA;;;SY)"));
        assert!(has_machine_alias("O:BAD:(A;OICI;FA;;;DU)"));
        assert!(!has_machine_alias(
            "O:BAG:SYD:(A;;DC;;;BA)(A;;FA;;;S-1-5-21-1-2-3-1001)"
        ));

        let (mut m, p, t) = fixture();
        let ItemKind::File(f) = &mut m.items[0].kind else {
            unreachable!()
        };
        f.sddl = Some("O:LAD:(A;;FA;;;LA)".into());
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start());
        assert!(
            job.checks.iter().any(|c| c.message.contains("LA, LG")),
            "{:?}",
            job.checks
        );
    }

    #[test]
    fn warnings_for_version_and_arch() {
        let (m, p, mut t) = fixture();
        t.info = machine(19044, Arch::Arm64);
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start());
        let w: Vec<_> = job.checks.iter().map(|c| c.message.as_str()).collect();
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w[2].contains("x64 → ARM64"));
    }

    #[test]
    fn same_sid_no_rewrite_for_same_profile_dir() {
        let (m, p, mut t) = fixture();
        t.users[0].sid = Sid(OLD.into());
        t.users[0].profile_dir = Some(r"c:\users\AN".into());
        let job = plan(&m, &p, &t, 1);
        assert!(job.ctx.sid_map.is_empty());
        assert!(job.ctx.path_rewrites.is_empty());
    }

    #[test]
    fn bytes_format() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1,5 KB");
        assert_eq!(fmt_bytes(3 * 1024 * 1024 * 1024), "3,0 GB");
    }
}
