//! Máy cũ: quét hồ sơ user, đóng gói (đọc từ bản chụp VSS), ghi ra ổ rời hoặc gửi qua mạng.
//! Máy cũ chỉ được đọc: mọi file đọc từ bản chụp; chỉ ghi vào thư mục gói người dùng chọn.

use std::collections::HashMap;
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tos_core::win::WinSleep;
use tos_core::{AwakeGuard, fmt_bytes};
use tos_model::{
    Item, ItemId, ItemKind, LogicalPath, Manifest, ModelError, PathRoot, RunContext,
    SCHEMA_VERSION, UserProfile,
};
use tos_transport::net::DEFAULT_PORT;
use tos_transport::{FileSink, NetSender};
use tos_win::backup::FileSource;
use tos_win::profile::{self, KnownFolder};
use tos_win::vss::Snapshot;
use tos_win::walk::{Exclusions, walk};

use crate::{EXIT_DECLINED, EXIT_ERROR, Env, fail, new_package_id, same_name, unix_now};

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
    snapshot: Option<Snapshot>,
    pub total_bytes: u64,
    pub skipped: usize,
}

impl Prepared {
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

/// Quét các user (`users` rỗng = mọi user có hồ sơ) thành manifest. `use_vss`: đọc từ bản chụp
/// (cần admin; file đang mở như PST vẫn đọc được).
pub fn prepare(env: &Env, users: &[String], use_vss: bool, package_id: String) -> Result<Prepared> {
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

    // (user, tên thư mục, nhóm, đường dẫn thật)
    let mut roots: Vec<(&UserProfile, &str, &str, PathBuf)> = Vec::new();
    for (user, folders) in &profiles {
        for &(name, group) in DATA_FOLDERS {
            let Some(kf) = folders.iter().find(|f| f.name == name) else {
                continue;
            };
            if kf.logical.is_none() {
                eprintln!(
                    "Cảnh báo: {}: {name} nằm ở ổ mạng ({}), không chuyển",
                    user.account, kf.path
                );
                continue;
            }
            let path = PathBuf::from(&kf.path);
            if !path.is_dir() {
                continue;
            }
            // Hai thư mục chuẩn trỏ cùng chỗ (hoặc lồng nhau) thì chỉ lấy lần đầu.
            let low = kf.path.trim_end_matches('\\').to_lowercase();
            let overlap = roots.iter().any(|(_, _, _, p)| {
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
            roots.push((user, name, group, path));
        }
    }

    let vss = use_vss && env.test.as_ref().is_none_or(|t| t.vss);
    let snapshot = if vss && !roots.is_empty() {
        println!("Đang chụp ổ đĩa (VSS) để đọc cả file đang mở...");
        let paths: Vec<&Path> = roots.iter().map(|r| r.3.as_path()).collect();
        let s = Snapshot::create(&paths).context("chụp ổ đĩa (VSS)")?;
        s.warnings().iter().for_each(|w| eprintln!("Cảnh báo: {w}"));
        Some(s)
    } else {
        None
    };

    let excludes = Exclusions::default();
    let mut items = Vec::new();
    let mut paths = HashMap::new();
    let (mut total_bytes, mut skipped) = (0, 0);
    for (user, name, group, real) in &roots {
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
        total_bytes += w.total_bytes;
        skipped += w.skipped.len();
        for s in &w.skipped {
            tracing::info!(path = %s.path.display(), reason = %s.reason, "skipped");
        }
        for kind in w.items {
            let id = ItemId(items.len() as u64);
            if let ItemKind::File(f) = &kind {
                let rest = f.path.rel[name.len()..].trim_start_matches('\\');
                paths.insert(id, dir.join(rest));
            }
            items.push(Item {
                id,
                group: (*group).to_string(),
                context: RunContext::Admin,
                owner: Some(user.sid.clone()),
                kind,
            });
        }
    }
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        package_id,
        created_unix: unix_now(),
        source: tos_win::system::machine_info()?,
        users: profiles.into_iter().map(|(u, _)| u).collect(),
        items,
        apps: vec![],
    };
    Ok(Prepared {
        manifest,
        paths,
        snapshot,
        total_bytes,
        skipped,
    })
}

/// `scan`: in user, thư mục, số file và dung lượng sẽ chuyển. Không chụp, không ghi gì.
pub fn scan(env: &Env, users: &[String]) -> Result<()> {
    let p = prepare(env, users, false, new_package_id())?;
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
    println!(
        "\nTổng: {} mục, {}. Bỏ qua {} mục (cache, file tạm, liên kết, file OneDrive chưa tải; chi tiết trong nhật ký).",
        p.manifest.items.len(),
        fmt_bytes(p.total_bytes),
        p.skipped
    );
    p.finish();
    Ok(())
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
/// tiếp tục gói dở: khối đã ghi đúng băm không ghi lại.
pub fn export(env: &mut Env, to: &Path, users: &[String]) -> Result<()> {
    // Kiểm tra trước khi tạo thư mục: không được ghi gì lên ổ của máy cũ.
    if env.test.is_none() {
        check_export_target(to)?;
    }
    env.warn_unencrypted_package();
    fs::create_dir_all(to).with_context(|| format!("tạo {}", to.display()))?;
    let id = match unfinished_package(to) {
        Some(id) => {
            println!("Tiếp tục gói dở {id} trong {}.", to.display());
            id
        }
        None => new_package_id(),
    };
    let prep = prepare(env, users, true, id.clone())?;
    let mut sink = FileSink::create(to, &id).context("mở thư mục gói")?;
    let _awake = AwakeGuard::new(&WinSleep)?;
    println!(
        "Đóng gói {} mục ({}) vào {}...",
        prep.manifest.items.len(),
        fmt_bytes(prep.total_bytes),
        sink.dir().display()
    );
    let index = pack(&prep, &mut sink)?;
    let dir = sink.dir().to_path_buf();
    prep.finish();
    println!(
        "Xong: gói {id} ({} khối) ở {}.\nTrên máy mới chạy: tos-cli import --from \"{}\"",
        index.chunks.len(),
        dir.display(),
        to.display()
    );
    Ok(())
}

/// Không ghi gói lên ổ đang chứa hồ sơ được chuyển (máy cũ chỉ được đọc); ổ trong khác thì cảnh báo.
fn check_export_target(to: &Path) -> Result<()> {
    let abs = std::path::absolute(to)?;
    let letter = abs
        .to_str()
        .and_then(|s| s.chars().next())
        .map(|c| c.to_ascii_uppercase());
    let vol = tos_win::disk::volumes()?
        .into_iter()
        .find(|v| Some(v.letter) == letter);
    let system = std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .map(|c| c.to_ascii_uppercase());
    match vol {
        None => Err(fail(
            EXIT_ERROR,
            format!("{} không nằm trên ổ cục bộ có chữ ổ", to.display()),
        )),
        Some(v) if Some(v.letter) == system => Err(fail(
            EXIT_ERROR,
            format!(
                "không ghi gói lên ổ {}: của chính máy cũ (máy cũ chỉ được đọc). Hãy cắm ổ cứng rời và chọn thư mục trên ổ đó.",
                v.letter
            ),
        )),
        Some(v) if !v.is_external() => {
            eprintln!(
                "Cảnh báo: ổ {}: không phải ổ rời (USB); gói sẽ nằm trên ổ trong của máy cũ.",
                v.letter
            );
            Ok(())
        }
        Some(_) => Ok(()),
    }
}

/// `send --to host:cổng`: ghép đôi (so mã 6 số ở hai máy) rồi gửi. Mất kết nối thì tự nối lại
/// tới khi hết `retry` (không hỏi mã lại); khối máy nhận đã có không gửi lại.
/// `resume`: mã gói của lần gửi trước bị dừng hẳn; máy nhận chỉ nhận phần còn thiếu.
pub fn send(
    env: &mut Env,
    to: &str,
    users: &[String],
    retry: Duration,
    resume: Option<&str>,
) -> Result<()> {
    let addr = resolve(to)?;
    let id = match resume {
        Some(id) => {
            tos_transport::file::check_package_id(id)?;
            id.to_ascii_lowercase()
        }
        None => new_package_id(),
    };
    println!("Mã gói: {id} (bị dừng hẳn thì chạy lại lệnh này kèm --resume {id}).");
    let prep = prepare(env, users, true, id.clone())?;
    let _awake = AwakeGuard::new(&WinSleep)?;
    let mut sender = NetSender::new()?;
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
        let attempt = sender
            .connect(addr, &id, &mut confirm)
            .map_err(anyhow::Error::from)
            .and_then(|mut sink| pack(&prep, &mut sink));
        let e = match attempt {
            Ok(_) => break,
            Err(e) => e,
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
    prep.finish();
    println!("Đã gửi xong gói {id}. Máy mới sẽ tự kiểm tra và chép.");
    Ok(())
}

fn resolve(to: &str) -> Result<SocketAddr> {
    let with_port = if to
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        to.to_string()
    } else {
        format!("{to}:{DEFAULT_PORT}")
    };
    with_port
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .ok_or_else(|| fail(EXIT_ERROR, format!("không tìm thấy máy \"{to}\"")))
}

/// Đóng gói; in tiến độ đọc mỗi ~2 giây.
fn pack(
    prep: &Prepared,
    sink: &mut (impl tos_package::PackageSink + Send),
) -> Result<tos_package::PackageIndex> {
    let total = prep.paths.len();
    let (mut n, mut last) = (0usize, Instant::now());
    let open = |item: &Item| -> std::result::Result<FileSource, ModelError> {
        n += 1;
        if last.elapsed() >= Duration::from_secs(2) {
            last = Instant::now();
            println!("  đã đọc {n}/{total} file");
        }
        prep.paths
            .get(&item.id)
            .map(FileSource::new)
            .ok_or_else(|| ModelError::Other(format!("mục {} không có dữ liệu", item.id.0)))
    };
    Ok(tos_package::write_package(&prep.manifest, open, sink)?)
}
