//! Máy cũ: quét hồ sơ user, đóng gói (đọc từ bản chụp VSS), ghi ra ổ rời hoặc gửi qua mạng.
//! Máy cũ chỉ được đọc: mọi file đọc từ bản chụp; chỉ ghi vào thư mục gói người dùng chọn.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tos_core::win::WinSleep;
use tos_core::{AwakeGuard, fmt_bytes};
use tos_model::{
    Collected, Item, ItemData, ItemId, ItemKind, LogicalPath, Manifest, ModelError, PathRoot,
    RunContext, SCHEMA_VERSION, UserProfile,
};
use tos_transport::net::DEFAULT_PORT;
use tos_transport::{FileSink, NetSender};
use tos_win::backup::FileSource;
use tos_win::profile::{self, KnownFolder};
use tos_win::settings::cloud::{self, CloudFolder};
use tos_win::vss::Snapshot;
use tos_win::walk::{Exclusions, walk};

use crate::{
    EXIT_DECLINED, EXIT_ERROR, EXIT_PARTIAL, Env, Warn, fail, new_package_id, same_name, unix_now,
};

/// Thư mục dữ liệu chuyển ở Phase 1: (tên Known Folder, nhóm hiển thị). Thư mục đích luôn là
/// vị trí mặc định trong hồ sơ (`<hồ sơ>\<tên>`), kể cả khi máy cũ đã chuyển nó sang ổ khác.
/// AppData (cài đặt ứng dụng) thuộc Phase 2/4.
pub const DATA_FOLDERS: &[(&str, &str)] = &[
    ("Desktop", "Màn hình nền"),
    ("Documents", "Tài liệu"),
    ("Downloads", "Tải về"),
    ("Pictures", "Ảnh"),
    ("Music", "Nhạc"),
    ("Videos", "Video"),
    ("Favorites", "Mục yêu thích"),
];

/// Manifest đã quét và nơi đọc dữ liệu từng file (trong bản chụp, nếu có).
pub struct Prepared {
    pub manifest: Manifest,
    paths: HashMap<ItemId, PathBuf>,
    /// Luồng của mục cài đặt (ADR 0010): mục → (tên luồng, file trong bản chụp).
    streams: HashMap<ItemId, Vec<(String, PathBuf)>>,
    snapshot: Option<Snapshot>,
    pub total_bytes: u64,
    pub skipped: usize,
    /// File đọc lỗi khi đóng gói (đã bỏ khỏi manifest): đường dẫn trong hồ sơ.
    pub unreadable: Vec<String>,
}

impl Prepared {
    /// Bỏ mục đọc lỗi khỏi gói và cảnh báo; lần đóng gói sau gửi tiếp các file khác.
    fn drop_unreadable(&mut self, id: ItemId, e: &anyhow::Error, warn: &mut Warn) {
        let Some(pos) = self.manifest.items.iter().position(|i| i.id == id) else {
            return;
        };
        if let ItemKind::Setting(s) = &mut self.manifest.items[pos].kind {
            // ADR 0010 mục 1: bỏ luồng, giữ mục; payload còn tên luồng → máy mới làm tay.
            s.streams.clear();
            self.streams.remove(&id);
            let what = format!("dữ liệu đi kèm của \"{}\"", s.name);
            tracing::warn!(item = id.0, error = %format!("{e:#}"), "setting stream unreadable");
            warn(&format!(
                "Cảnh báo: không đọc được {what} ({e:#}); máy mới sẽ làm tay mục này."
            ));
            self.unreadable.push(what);
            return;
        }
        let item = self.manifest.items.remove(pos);
        self.paths.remove(&id);
        let rel = match &item.kind {
            ItemKind::File(f) => f.path.rel.clone(),
            _ => format!("mục {}", id.0),
        };
        tracing::warn!(path = %rel, error = %format!("{e:#}"), "unreadable, skipped");
        warn(&format!(
            "Cảnh báo: không đọc được {rel} ({e:#}); bỏ qua file này, tiếp tục các file khác."
        ));
        self.unreadable.push(rel);
    }

    /// Lỗi mã 6 nếu có file bị bỏ qua (gói vẫn đầy đủ phần còn lại).
    fn unreadable_result(&self) -> Result<()> {
        if self.unreadable.is_empty() {
            return Ok(());
        }
        Err(fail(
            EXIT_PARTIAL,
            format!(
                "{} file không đọc được nên không chuyển: {}",
                self.unreadable.len(),
                self.unreadable.join(", ")
            ),
        ))
    }

    /// Báo VSS xong và xóa bản chụp; in cảnh báo writer (app không ổn định lúc chụp).
    fn finish(self) {
        if let Some(s) = self.snapshot {
            match s.finish() {
                Ok(w) => w.iter().for_each(|w| eprintln!("Cảnh báo: {w}")),
                Err(e) => eprintln!("Cảnh báo: đóng bản chụp ổ đĩa lỗi: {e}"),
            }
        }
    }
}

/// User và thư mục sẽ quét, chưa đọc file nào.
pub struct Sources {
    profiles: Vec<UserProfile>,
    /// (vị trí user trong `profiles`, tên thư mục, nhóm, đường dẫn thật, đường dẫn logic của
    /// chỗ thật)
    roots: Vec<(usize, &'static str, &'static str, PathBuf, LogicalPath)>,
    /// Thư mục đồng bộ đám mây của các user đã chọn (P2-14): không chép, chỉ nhắc đăng nhập lại.
    cloud: Vec<CloudFolder>,
}

impl Sources {
    /// Chữ ổ chứa dữ liệu được chuyển (thư mục dữ liệu và hồ sơ, nơi có cấu hình lập trình):
    /// cũng là các ổ được chụp VSS.
    pub fn drives(&self) -> BTreeSet<char> {
        self.snapshot_paths()
            .iter()
            .filter_map(|p| drive_letter(p))
            .collect()
    }

    fn snapshot_paths(&self) -> Vec<&Path> {
        self.roots
            .iter()
            .map(|r| r.3.as_path())
            .chain(self.profiles.iter().map(|u| Path::new(&u.profile_dir)))
            .collect()
    }
}

/// `rel` nằm trong (hoặc chính là) một thư mục khớp `synced`: thử từng thư mục cha, vì mẫu chỉ
/// khớp đúng số phần của đường dẫn.
fn under(synced: &Exclusions, rel: &str) -> bool {
    let mut end = 0;
    rel.split('\\').any(|part| {
        end += part.len();
        let hit = synced.matches(&rel[..end]);
        end += 1;
        hit
    })
}

fn join_rel(base: &str, rest: &str) -> String {
    if base.is_empty() {
        rest.to_string()
    } else {
        format!(r"{base}\{rest}")
    }
}

/// Chữ ổ (hoa) của đường dẫn tuyệt đối `X:\...` hoặc `\\?\X:\...`.
fn drive_letter(p: &Path) -> Option<char> {
    let s = p.to_str()?;
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let mut c = s.chars();
    match (c.next(), c.next()) {
        (Some(l), Some(':')) if l.is_ascii_alphabetic() => Some(l.to_ascii_uppercase()),
        _ => None,
    }
}

/// Các user (`users` rỗng = mọi user có hồ sơ) và thư mục dữ liệu của họ.
pub fn find_sources(env: &Env, users: &[String]) -> Result<Sources> {
    let mut profiles: Vec<(UserProfile, Vec<KnownFolder>)> = match &env.test {
        Some(t) => t
            .source_users
            .iter()
            .map(|u| (u.clone(), profile::known_folders(None, u)))
            .collect(),
        None => profile::list_profiles()
            .context("liệt kê hồ sơ user")?
            .into_iter()
            .map(|p| {
                p.warnings.iter().for_each(|w| eprintln!("Cảnh báo: {w}"));
                (p.user, p.folders)
            })
            .collect(),
    };
    for name in users {
        if !profiles.iter().any(|(u, _)| same_name(name, &u.account)) {
            let have: Vec<_> = profiles.iter().map(|(u, _)| u.account.as_str()).collect();
            return Err(fail(
                EXIT_ERROR,
                format!("máy này không có user \"{name}\" (có: {})", have.join(", ")),
            ));
        }
    }
    if !users.is_empty() {
        profiles.retain(|(u, _)| users.iter().any(|n| same_name(n, &u.account)));
    }
    if profiles.is_empty() {
        return Err(fail(
            EXIT_ERROR,
            "máy này không có hồ sơ user nào để chuyển",
        ));
    }

    let cloud: Vec<CloudFolder> = match &env.test {
        Some(t) => t.cloud.clone(),
        // Không đọc được registry của user thì chỉ dò theo file cấu hình (như `list_profiles`).
        None => profiles
            .iter()
            .flat_map(|(u, _)| {
                let hive = profile::UserHive::open(u).ok();
                cloud::detect_cloud_folders(u, hive.as_ref())
            })
            .collect(),
    };
    let mut roots: Vec<(usize, &'static str, &'static str, PathBuf, LogicalPath)> = Vec::new();
    for (ui, (user, folders)) in profiles.iter().enumerate() {
        for &(name, group) in DATA_FOLDERS {
            let Some(kf) = folders.iter().find(|f| f.name == name) else {
                continue;
            };
            let Some(at) = kf.logical.clone() else {
                eprintln!(
                    "Cảnh báo: {}: {name} nằm ở ổ mạng ({}), không chuyển",
                    user.account, kf.path
                );
                continue;
            };
            // Documents đã chuyển vào OneDrive...: dữ liệu tự đồng bộ lại khi đăng nhập trên máy mới.
            if let Some(c) = cloud.iter().find(|c| c.covers(&at)) {
                eprintln!(
                    "Cảnh báo: {}: {name} nằm trong thư mục {}, không chép (tự đồng bộ khi đăng nhập trên máy mới)",
                    user.account,
                    c.provider.display_name()
                );
                continue;
            }
            let path = PathBuf::from(&kf.path);
            if !path.is_dir() {
                continue;
            }
            // Hai thư mục chuẩn trỏ cùng chỗ (hoặc lồng nhau) thì chỉ lấy lần đầu.
            let low = kf.path.trim_end_matches('\\').to_lowercase();
            let overlap = roots.iter().any(|(_, _, _, p, _)| {
                let other = p.to_string_lossy().trim_end_matches('\\').to_lowercase();
                low == other
                    || low.starts_with(&format!("{other}\\"))
                    || other.starts_with(&format!("{low}\\"))
            });
            if overlap {
                eprintln!(
                    "Cảnh báo: {}: {name} ({}) trùng thư mục khác, bỏ qua",
                    user.account, kf.path
                );
                continue;
            }
            roots.push((ui, name, group, path, at));
        }
    }
    Ok(Sources {
        profiles: profiles.into_iter().map(|(u, _)| u).collect(),
        roots,
        cloud,
    })
}

/// Quét `src` thành manifest. `use_vss`: đọc từ bản chụp (cần admin; file đang mở như PST vẫn
/// đọc được).
pub fn prepare(env: &Env, src: Sources, use_vss: bool, package_id: String) -> Result<Prepared> {
    let vss = use_vss && env.test.as_ref().is_none_or(|t| t.vss);
    // Thu cài đặt trước khi chụp: file của luồng (font, hình nền ở ổ khác) phải nằm trong bản chụp.
    let gathered = collect_settings(env, &src.profiles);
    let extra: Vec<PathBuf> = stream_sources(&gathered, &src.profiles).collect();
    let snapshot = if vss && !src.profiles.is_empty() {
        println!("Đang chụp ổ đĩa (VSS) để đọc cả file đang mở...");
        let mut at = src.snapshot_paths();
        at.extend(extra.iter().map(PathBuf::as_path));
        let s = Snapshot::create(&at).context("chụp ổ đĩa (VSS)")?;
        s.warnings().iter().for_each(|w| eprintln!("Cảnh báo: {w}"));
        Some(s)
    } else {
        None
    };
    let Sources {
        profiles,
        roots,
        cloud: clouds,
    } = src;
    for t in cloud::manual_tasks(&clouds) {
        println!("Việc làm tay trên máy mới: {}. {}", t.title, t.detail);
    }
    // R-P2-3: mẫu theo gốc của chỗ thật (hồ sơ hoặc ổ), so với đường dẫn thật của từng mục.
    let in_cloud = cloud::exclusion_patterns(&clouds);

    let excludes = Exclusions::default();
    let mut scan = Scanned::default();
    let mut skipped = 0;
    for (ui, name, group, real, at) in &roots {
        let synced = Exclusions::new(in_cloud.patterns_for(&at.root));
        let user = &profiles[*ui];
        let dir = match &snapshot {
            Some(s) => s.map(real)?,
            None => real.clone(),
        };
        let logical = LogicalPath::new(PathRoot::Profile(user.sid.clone()), *name)?;
        let w = match walk(&dir, &logical, &excludes) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("Cảnh báo: {}: không duyệt được {name}: {e}", user.account);
                continue;
            }
        };
        scan.total_bytes += w.total_bytes;
        skipped += w.skipped.len();
        for s in &w.skipped {
            tracing::info!(path = %s.path.display(), reason = %s.reason, "skipped");
        }
        for kind in w.items {
            let rel = match &kind {
                ItemKind::File(f) => f.path.rel.as_str(),
                ItemKind::Directory(d) => d.path.rel.as_str(),
                _ => "",
            };
            let rest = rel[name.len().min(rel.len())..].trim_start_matches('\\');
            if !rest.is_empty() && under(&synced, &join_rel(&at.rel, rest)) {
                if let ItemKind::File(f) = &kind {
                    scan.total_bytes -= f.size.min(scan.total_bytes);
                }
                skipped += 1;
                continue;
            }
            let id = ItemId(scan.items.len() as u64);
            if let ItemKind::File(f) = &kind {
                let rest = f.path.rel[name.len()..].trim_start_matches('\\');
                scan.paths.insert(id, dir.join(rest));
            }
            scan.items.push(Item {
                id,
                group: (*group).to_string(),
                context: RunContext::Admin,
                owner: Some(user.sid.clone()),
                kind,
            });
        }
    }
    add_settings(gathered, &profiles, snapshot.as_ref(), &mut scan)?;
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        package_id,
        created_unix: unix_now(),
        source: tos_win::system::machine_info()?,
        users: profiles,
        items: scan.items,
        apps: vec![],
    };
    Ok(Prepared {
        manifest,
        paths: scan.paths,
        streams: scan.streams,
        snapshot,
        total_bytes: scan.total_bytes,
        skipped,
        unreadable: vec![],
    })
}

/// Mục và nơi đọc dữ liệu của chúng, dựng dần khi quét.
#[derive(Default)]
struct Scanned {
    items: Vec<Item>,
    paths: HashMap<ItemId, PathBuf>,
    streams: HashMap<ItemId, Vec<(String, PathBuf)>>,
    total_bytes: u64,
}

/// Mục cài đặt đã thu: (nhóm hiển thị, ngữ cảnh, mục).
type Gathered = Vec<(String, RunContext, Collected)>;

/// Chạy các collector cài đặt cho các user đã chọn. Máy cũ thu đủ mục của user (GUI áp sau); khi
/// áp bằng tos-cli chúng thành việc làm tay. Một collector lỗi (dịch vụ tắt...) thì cảnh báo và
/// bỏ loại đó, không dừng cả lần chuyển.
///
/// Chặn đọc hộ quá quyền (ADR 0010 mục 4): `source` của luồng mục `RunContext::User` lấy từ dữ
/// liệu user sửa được (đường hình nền, font trong hive của user), còn tos-cli đọc bằng quyền admin
/// và không có token của user để `AccessCheck`. Nên tos-cli **bỏ luồng của mục user** (payload còn
/// tên luồng → máy mới làm tay, như mọi mục user khi áp bằng tos-cli); agent kiểm bằng token GUI
/// (C-4). Luồng của mục `Admin` do chính mã collector khai từ vị trí của hệ thống: giữ.
fn collect_settings(env: &Env, profiles: &[UserProfile]) -> Gathered {
    let mut out: Gathered = Vec::new();
    for c in crate::settings::collectors(env) {
        let group = crate::settings::group_of(c.name(), c.context());
        let got = match c.collect(profiles) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(collector = c.name(), error = %e, "collector failed");
                eprintln!("Cảnh báo: không đọc được {group}: {e}");
                continue;
            }
        };
        tracing::info!(collector = c.name(), count = got.len(), "collected");
        out.extend(got.into_iter().map(|col| (group.clone(), c.context(), col)));
    }
    let mut dropped = 0;
    for (_, context, col) in &mut out {
        if let (RunContext::User, ItemKind::Setting(s)) = (*context, &mut col.kind) {
            dropped += s.streams.len();
            s.streams.clear();
        }
    }
    if dropped > 0 {
        tracing::info!(
            streams = dropped,
            "user setting streams not packed by tos-cli"
        );
    }
    out
}

/// File thật trên máy này của luồng cài đặt (trước khi ánh xạ vào bản chụp).
fn stream_sources<'a>(
    gathered: &'a Gathered,
    profiles: &'a [UserProfile],
) -> impl Iterator<Item = PathBuf> + 'a {
    gathered
        .iter()
        .filter_map(|(_, _, c)| match &c.kind {
            ItemKind::Setting(s) => Some(&s.streams),
            _ => None,
        })
        .flatten()
        .filter_map(|st| source_path(profiles, &st.source))
}

/// Đường dẫn thật trên máy cũ của `p`; gốc không biết → `None`.
fn source_path(profiles: &[UserProfile], p: &LogicalPath) -> Option<PathBuf> {
    let base = match &p.root {
        PathRoot::Profile(sid) => profiles.iter().find(|u| &u.sid == sid)?.profile_dir.clone(),
        PathRoot::Drive(c) => format!("{}:\\", c.to_ascii_uppercase()),
        PathRoot::ProgramFiles => std::env::var("ProgramFiles").ok()?,
        PathRoot::ProgramFilesX86 => std::env::var("ProgramFiles(x86)").ok()?,
        PathRoot::ProgramData => std::env::var("ProgramData").ok()?,
    };
    p.resolve(&base).ok()
}

/// Đưa mục cài đặt vào manifest: file (cấu hình lập trình) và luồng (font, hình nền, VPN) đọc từ
/// bản chụp. Luồng không tìm được chỗ đọc thì bỏ khỏi `streams` (payload còn tên luồng → máy mới
/// làm tay, ADR 0010 mục 1).
fn add_settings(
    gathered: Gathered,
    profiles: &[UserProfile],
    snapshot: Option<&Snapshot>,
    out: &mut Scanned,
) -> Result<()> {
    let in_snapshot = |real: PathBuf| match snapshot {
        Some(s) => s.map(&real).ok(),
        None => Some(real),
    };
    for (group, context, col) in gathered {
        let id = ItemId(out.items.len() as u64);
        let mut kind = col.kind;
        match &mut kind {
            ItemKind::File(f) => {
                // File trong hồ sơ (cấu hình lập trình): đọc từ bản chụp như thư mục dữ liệu.
                let PathRoot::Profile(sid) = &f.path.root else {
                    continue;
                };
                let Some(user) = profiles.iter().find(|u| &u.sid == sid) else {
                    continue;
                };
                let real = f.path.resolve(&user.profile_dir)?;
                let real = match snapshot {
                    Some(s) => s.map(&real)?,
                    None => real,
                };
                out.paths.insert(id, real);
            }
            ItemKind::Setting(s) if !s.streams.is_empty() => {
                let before = s.streams.len();
                let mut files = Vec::new();
                s.streams.retain(|st| {
                    match source_path(profiles, &st.source).and_then(in_snapshot) {
                        Some(real) => {
                            files.push((st.name.clone(), real));
                            true
                        }
                        None => false,
                    }
                });
                if s.streams.len() < before {
                    eprintln!(
                        "Cảnh báo: {group}: không đọc được dữ liệu đi kèm của \"{}\"; máy mới sẽ làm tay.",
                        s.name
                    );
                }
                let bytes = s.streams.iter().map(|st| st.size).sum::<u64>();
                out.total_bytes = out.total_bytes.saturating_add(bytes);
                if !files.is_empty() {
                    out.streams.insert(id, files);
                }
            }
            _ => {}
        }
        out.items.push(Item {
            id,
            group,
            context,
            owner: col.owner,
            kind,
        });
    }
    Ok(())
}

/// `scan`: in user, thư mục, số file và dung lượng sẽ chuyển. Không chụp, không ghi gì.
pub fn scan(env: &mut Env, users: &[String]) -> Result<()> {
    (env.log)(None);
    let p = prepare(env, find_sources(env, users)?, false, new_package_id())?;
    println!(
        "Máy: {} ({} {})",
        p.manifest.source.hostname,
        p.manifest.source.os_product,
        p.manifest.source.os_display_version
    );
    for u in &p.manifest.users {
        println!("\nUser {} ({})", u.account, u.profile_dir);
        for &(_, group) in DATA_FOLDERS {
            let (mut n, mut bytes) = (0u64, 0u64);
            for i in &p.manifest.items {
                if i.owner.as_ref() == Some(&u.sid)
                    && i.group == group
                    && let ItemKind::File(f) = &i.kind
                {
                    n += 1;
                    bytes += f.size + f.alt_streams.iter().map(|s| s.size).sum::<u64>();
                }
            }
            if n > 0 {
                println!("  {group:<14} {n:>8} file  {:>10}", fmt_bytes(bytes));
            }
        }
    }
    print_settings_summary(&p.manifest);
    println!(
        "\nTổng: {} mục, {}. Bỏ qua {} mục (cache, file tạm, liên kết, file OneDrive chưa tải; đặt RUST_LOG=info để xem từng mục).",
        p.manifest.items.len(),
        fmt_bytes(p.total_bytes),
        p.skipped
    );
    p.finish();
    Ok(())
}

/// In số mục cài đặt theo nhóm; mục sẽ thành việc làm tay khi áp bằng tos-cli thì nói trước.
fn print_settings_summary(m: &Manifest) {
    let mut groups: Vec<(&str, usize, usize)> = Vec::new();
    for i in &m.items {
        let data = DATA_FOLDERS.iter().any(|&(_, g)| g == i.group);
        if data {
            continue;
        }
        let manual = usize::from(crate::settings::is_manual(i));
        match groups.iter_mut().find(|g| g.0 == i.group) {
            Some(g) => {
                g.1 += 1;
                g.2 += manual;
            }
            None => groups.push((&i.group, 1, manual)),
        }
    }
    if groups.is_empty() {
        return;
    }
    println!("\nCài đặt:");
    for (g, n, manual) in &groups {
        if *manual > 0 {
            println!("  {g:<26} {n:>6} mục ({manual} thành việc làm tay khi chép bằng tos-cli)");
        } else {
            println!("  {g:<26} {n:>6} mục");
        }
    }
}

/// Gói dở trong `to` (đã ghi khối, chưa có `manifest.json`): dùng lại mã gói để chỉ ghi phần thiếu.
fn unfinished_package(to: &Path) -> Option<String> {
    let found: Vec<String> = fs::read_dir(to)
        .ok()?
        .flatten()
        .filter(|e| {
            let d = e.path();
            d.join(tos_transport::file::RECEIVED_LOG).is_file()
                && !d.join(tos_package::MANIFEST).exists()
        })
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| tos_transport::file::check_package_id(n).is_ok())
        .collect();
    match &found[..] {
        [one] => Some(one.clone()),
        _ => None,
    }
}

/// `export --to`: đóng gói vào thư mục trên ổ rời. Chạy lại sau khi đứt (rút ổ, tắt máy) thì
/// tiếp tục gói dở: khối đã ghi đúng băm không ghi lại. Nhật ký nằm trong thư mục gói
/// (`tos-export.log`): không ghi gì lên ổ của máy cũ.
pub fn export(env: &mut Env, to: &Path, users: &[String]) -> Result<()> {
    env.warn_unencrypted_package();
    let src = find_sources(env, users)?;
    // Kiểm tra trước khi tạo thư mục: không được ghi gì lên ổ của máy cũ.
    if env.test.is_none() {
        check_export_target(to, &src.drives())?;
    }
    let id = match unfinished_package(to) {
        Some(id) => {
            println!("Tiếp tục gói dở {id} trong {}.", to.display());
            id
        }
        None => new_package_id(),
    };
    let dir = tos_transport::file::package_dir(to, &id)?;
    fs::create_dir_all(&dir).with_context(|| format!("tạo {}", dir.display()))?;
    (env.log)(Some(&dir.join("tos-export.log")));
    let mut prep = prepare(env, src, true, id.clone())?;
    let _awake = AwakeGuard::new(&WinSleep)?;
    println!(
        "Đóng gói {} mục ({}) vào {}...",
        prep.manifest.items.len(),
        fmt_bytes(prep.total_bytes),
        dir.display()
    );
    let index = loop {
        let mut sink = FileSink::create(to, &id).context("mở thư mục gói")?;
        match pack(&prep, &mut sink) {
            Ok(i) => break i,
            Err(PackError::Unreadable(item, e)) => prep.drop_unreadable(item, &e, &mut env.warn),
            Err(PackError::Other(e)) => return Err(e),
        }
    };
    let partial = prep.unreadable_result();
    prep.finish();
    println!(
        "Xong: gói {id} ({} khối) ở {}.\nTrên máy mới chạy: tos-cli import --from \"{}\"",
        index.chunks.len(),
        dir.display(),
        to.display()
    );
    partial
}

/// Không ghi gói lên ổ hệ thống hay ổ chứa dữ liệu được chuyển (máy cũ chỉ được đọc; ổ đang chụp
/// VSS còn làm phình vùng shadow); ổ trong khác thì cảnh báo.
fn check_export_target(to: &Path, sources: &BTreeSet<char>) -> Result<()> {
    let abs = std::path::absolute(to)?;
    let letter = drive_letter(&abs);
    let vol = tos_win::disk::volumes()?
        .into_iter()
        .find(|v| Some(v.letter) == letter);
    let Some(v) = vol else {
        return Err(fail(
            EXIT_ERROR,
            format!("{} không nằm trên ổ cục bộ có chữ ổ", to.display()),
        ));
    };
    let system = std::env::var("SystemDrive")
        .ok()
        .and_then(|s| drive_letter(Path::new(&s)));
    if let Some(w) = judge_export_drive(v.letter, v.is_external(), system, sources)? {
        eprintln!("{w}");
    }
    Ok(())
}

/// Quyết định ổ ghi gói: `Err` = chặn, `Ok(Some(cảnh báo))` = được nhưng nên đổi.
fn judge_export_drive(
    letter: char,
    external: bool,
    system: Option<char>,
    sources: &BTreeSet<char>,
) -> Result<Option<String>> {
    let pick = "Hãy cắm ổ cứng rời và chọn thư mục trên ổ đó.";
    if Some(letter) == system {
        return Err(fail(
            EXIT_ERROR,
            format!("không ghi gói lên ổ {letter}: của chính máy cũ (máy cũ chỉ được đọc). {pick}"),
        ));
    }
    if sources.contains(&letter) {
        return Err(fail(
            EXIT_ERROR,
            format!(
                "không ghi gói lên ổ {letter}: ổ này chứa dữ liệu đang chuyển và sẽ được chụp (VSS). {pick}"
            ),
        ));
    }
    Ok((!external).then(|| {
        format!("Cảnh báo: ổ {letter}: không phải ổ rời (USB); gói sẽ nằm trên ổ trong của máy cũ.")
    }))
}

/// `send --to host:cổng`: ghép đôi (so mã 6 số ở hai máy) rồi gửi. Mất kết nối thì tự nối lại
/// tới khi hết `retry` (không hỏi mã lại); khối máy nhận đã có không gửi lại. File đọc lỗi trên
/// máy này không phải mất kết nối: bỏ file đó, cảnh báo, gửi tiếp ngay.
/// `resume`: mã gói của lần gửi trước bị dừng hẳn; máy nhận chỉ nhận phần còn thiếu.
/// Không ghi gì lên máy này: nhật ký chỉ ra màn hình.
pub fn send(
    env: &mut Env,
    to: &str,
    users: &[String],
    retry: Duration,
    resume: Option<&str>,
) -> Result<()> {
    (env.log)(None);
    let addr = resolve(to)?;
    let id = match resume {
        Some(id) => {
            tos_transport::file::check_package_id(id)?;
            id.to_ascii_lowercase()
        }
        None => new_package_id(),
    };
    println!("Mã gói: {id} (bị dừng hẳn thì chạy lại lệnh này kèm --resume {id}).");
    let mut prep = prepare(env, find_sources(env, users)?, true, id.clone())?;
    let _awake = AwakeGuard::new(&WinSleep)?;
    let mut sender = NetSender::new()?;
    // Máy nhận kiểm chỗ trống theo cỡ gói trước khi đồng ý (R-P1-9).
    sender.total_bytes = Some(prep.total_bytes);
    // R-P1-17: máy nhận hủy trong lúc người dùng còn đang so mã.
    sender.on_event(|ev| eprintln!("Máy mới: {ev}."));
    let mut declined = false;
    let mut deadline: Option<Instant> = None;
    println!(
        "Gửi {} mục ({}) tới {addr}...",
        prep.manifest.items.len(),
        fmt_bytes(prep.total_bytes)
    );
    loop {
        let ask = &mut env.ask;
        let mut confirm = |code: &str| {
            let ok = ask(&format!(
                "Mã ghép đôi: {code}. Máy mới có hiện đúng mã này không?"
            ));
            declined |= !ok;
            ok
        };
        let attempt = match sender.connect(addr, &id, &mut confirm) {
            Ok(mut sink) => pack(&prep, &mut sink),
            Err(e) => Err(PackError::Other(e.into())),
        };
        let e = match attempt {
            Ok(_) => break,
            Err(PackError::Unreadable(item, e)) if sender.is_paired() => {
                prep.drop_unreadable(item, &e, &mut env.warn);
                continue;
            }
            Err(PackError::Unreadable(_, e) | PackError::Other(e)) => e,
        };
        if declined {
            return Err(fail(EXIT_DECLINED, "bạn chưa đồng ý mã ghép đôi; đã dừng"));
        }
        if !sender.is_paired() {
            return Err(e.context(format!("không ghép đôi được với {addr}")));
        }
        let end = *deadline.get_or_insert_with(|| Instant::now() + retry);
        if Instant::now() >= end {
            return Err(e.context("mất kết nối quá lâu; chạy lại lệnh để gửi tiếp phần còn thiếu"));
        }
        eprintln!("Mất kết nối ({e:#}); thử lại sau 5 giây...");
        std::thread::sleep(Duration::from_secs(5));
    }
    let partial = prep.unreadable_result();
    prep.finish();
    println!("Đã gửi xong gói {id}. Máy mới sẽ tự kiểm tra và chép.");
    partial
}

/// `máy`, `máy:cổng`, IPv4/IPv6 trần (`fe80::1`, cổng mặc định) hoặc `[IPv6]:cổng`.
fn resolve(to: &str) -> Result<SocketAddr> {
    let to = to.trim();
    if let Ok(a) = to.parse::<SocketAddr>() {
        return Ok(a);
    }
    let bare = to
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(to);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok((ip, DEFAULT_PORT).into());
    }
    // IPv6 kèm vùng (`fe80::1%12`): chỉ dạng có ngoặc mới phân tích được.
    if bare.contains(':')
        && let Ok(a) = format!("[{bare}]:{DEFAULT_PORT}").parse::<SocketAddr>()
    {
        return Ok(a);
    }
    let found = match to.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => {
            to.to_socket_addrs()
        }
        _ => (to, DEFAULT_PORT).to_socket_addrs(),
    };
    found
        .ok()
        .and_then(|mut a| a.next())
        .ok_or_else(|| fail(EXIT_ERROR, format!("không tìm thấy máy \"{to}\"")))
}

/// Đóng gói thất bại: do một file đọc lỗi (bỏ file đó rồi làm lại được) hay do nơi ghi/mạng.
enum PackError {
    Unreadable(ItemId, anyhow::Error),
    Other(anyhow::Error),
}

/// Đóng gói; in tiến độ đọc mỗi ~2 giây.
fn pack(
    prep: &Prepared,
    sink: &mut (impl tos_package::PackageSink + Send),
) -> std::result::Result<tos_package::PackageIndex, PackError> {
    let total = prep.paths.len() + prep.streams.len();
    let (mut n, mut last) = (0usize, Instant::now());
    let bad = Cell::new(None);
    let open = |item: &Item| -> std::result::Result<Watched<'_>, ModelError> {
        n += 1;
        if last.elapsed() >= Duration::from_secs(2) {
            last = Instant::now();
            println!("  đã đọc {n}/{total} file");
        }
        let (src, sizes) = match (&item.kind, prep.paths.get(&item.id)) {
            (ItemKind::File(f), Some(path)) => (
                Src::File(FileSource::new(path)),
                std::iter::once((None, f.size))
                    .chain(f.alt_streams.iter().map(|s| (Some(s.name.clone()), s.size)))
                    .collect(),
            ),
            (ItemKind::Setting(s), _) if prep.streams.contains_key(&item.id) => (
                Src::Streams(
                    prep.streams[&item.id]
                        .iter()
                        .map(|(n, p)| (n.clone(), FileSource::new(p)))
                        .collect(),
                ),
                s.streams
                    .iter()
                    .map(|st| (Some(st.name.clone()), st.size))
                    .collect(),
            ),
            _ => {
                bad.set(Some(item.id));
                return Err(ModelError::Other(format!(
                    "mục {} không có dữ liệu",
                    item.id.0
                )));
            }
        };
        Ok(Watched {
            src,
            item: item.id,
            sizes,
            bad: &bad,
        })
    };
    tos_package::write_package(&prep.manifest, open, sink).map_err(|e| match bad.get() {
        Some(id) => PackError::Unreadable(id, e.into()),
        None => PackError::Other(e.into()),
    })
}

/// Nơi đọc dữ liệu của một mục: file (luồng chính + ADS) hoặc các file luồng của mục cài đặt.
enum Src {
    File(FileSource),
    Streams(Vec<(String, FileSource)>),
}

impl ItemData for Src {
    fn stream(
        &mut self,
        name: Option<&str>,
    ) -> std::result::Result<Box<dyn Read + '_>, ModelError> {
        match (self, name) {
            (Src::File(f), _) => f.stream(name),
            (Src::Streams(list), Some(n)) => match list.iter_mut().find(|(s, _)| s == n) {
                Some((_, f)) => f.stream(None),
                None => Err(ModelError::Other(format!("không có luồng {n}"))),
            },
            (Src::Streams(_), None) => {
                Err(ModelError::Other("mục cài đặt không có luồng chính".into()))
            }
        }
    }
}

/// Dữ liệu một mục, ghi lại vào `bad` nếu chính mục này lỗi: mở/đọc lỗi hoặc dài khác lúc quét.
struct Watched<'a> {
    src: Src,
    item: ItemId,
    sizes: Vec<(Option<String>, u64)>,
    bad: &'a Cell<Option<ItemId>>,
}

impl ItemData for Watched<'_> {
    fn stream(
        &mut self,
        name: Option<&str>,
    ) -> std::result::Result<Box<dyn Read + '_>, ModelError> {
        let left = self
            .sizes
            .iter()
            .find(|(n, _)| n.as_deref() == name)
            .map_or(0, |s| s.1);
        let (item, bad) = (self.item, self.bad);
        match self.src.stream(name) {
            Ok(r) => Ok(Box::new(WatchedRead { r, left, item, bad })),
            Err(e) => {
                bad.set(Some(item));
                Err(e)
            }
        }
    }
}

struct WatchedRead<'a> {
    r: Box<dyn Read + 'a>,
    left: u64,
    item: ItemId,
    bad: &'a Cell<Option<ItemId>>,
}

impl Read for WatchedRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let r = self.r.read(buf);
        match &r {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => self.bad.set(Some(self.item)),
            Ok(0) if self.left > 0 && !buf.is_empty() => self.bad.set(Some(self.item)),
            Ok(n) if *n as u64 > self.left => self.bad.set(Some(self.item)),
            Ok(n) => self.left -= *n as u64,
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_accepts_ipv6() {
        let p = DEFAULT_PORT;
        for (input, want) in [
            ("fe80::1", format!("[fe80::1]:{p}")),
            ("[fe80::1]:47821", "[fe80::1]:47821".to_string()),
            ("[fe80::1]", format!("[fe80::1]:{p}")),
            ("::1", format!("[::1]:{p}")),
            ("192.168.1.20", format!("192.168.1.20:{p}")),
            ("192.168.1.20:5000", "192.168.1.20:5000".to_string()),
            ("localhost:5000", "127.0.0.1:5000".to_string()),
        ] {
            let got = resolve(input).unwrap();
            if input.starts_with("localhost") {
                assert_eq!(got.port(), 5000, "{input}");
                assert!(got.ip().is_loopback(), "{input}");
            } else {
                assert_eq!(got, want.parse::<SocketAddr>().unwrap(), "{input}");
            }
        }
        let scoped = resolve("fe80::1%12").unwrap();
        assert_eq!(scoped.port(), p);
        assert!(matches!(scoped, SocketAddr::V6(a) if a.scope_id() == 12));
        assert!(resolve("khong-co-may-nay.invalid").is_err());
    }

    #[test]
    fn export_drive_rules() {
        let src: BTreeSet<char> = ['C', 'D'].into();
        let sys = Some('C');
        assert!(
            judge_export_drive('C', true, sys, &src).is_err(),
            "ổ hệ thống"
        );
        let e = judge_export_drive('D', true, sys, &src).unwrap_err();
        assert!(
            format!("{e}").contains("VSS"),
            "ổ chứa Documents đã chuyển: {e}"
        );
        assert_eq!(judge_export_drive('E', true, sys, &src).unwrap(), None);
        assert!(
            judge_export_drive('F', false, sys, &src)
                .unwrap()
                .unwrap()
                .contains("không phải ổ rời")
        );
        assert_eq!(drive_letter(Path::new(r"\\?\d:\x")), Some('D'));
        assert_eq!(drive_letter(Path::new(r"\\srv\share")), None);
    }
}
