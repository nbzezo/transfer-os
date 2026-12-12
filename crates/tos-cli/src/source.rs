//! Máy cũ: quét hồ sơ user, đóng gói (đọc từ bản chụp VSS), ghi ra ổ rời hoặc gửi qua mạng.
//! Máy cũ chỉ được đọc: mọi file đọc từ bản chụp; chỉ ghi vào thư mục gói người dùng chọn.
//! Phần quét/đóng gói dùng chung với agent nằm ở [`tos_core::source`]; ở đây là lệnh, lời nhắn ra
//! màn hình, mã thoát và máy thử của test.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tos_core::export_base::{ExportBaseError, export_base_id, open_export_base};
use tos_core::source::{self, Gathered, Notes, PackError, drive_letter};
pub use tos_core::source::{DATA_FOLDERS, Prepared, Sources};
use tos_core::win::WinSleep;
use tos_core::{AwakeGuard, fmt_bytes};
use tos_model::{ItemId, ItemKind, Manifest, RunContext, UserProfile};
use tos_package::{
    BaseInput, INDEX, MANIFEST, MAX_METADATA_BLOB, PackageIndex, PackageKey, PackageSink,
    PackageSource, Password,
};
use tos_transport::net::DEFAULT_PORT;
use tos_transport::{FileSink, NetSender};
use tos_win::profile;

use crate::{
    EXIT_BAD_PACKAGE, EXIT_DECLINED, EXIT_ERROR, EXIT_PARTIAL, EXIT_PASSWORD, EXIT_USAGE, Env,
    Warn, fail, fail_logged, new_package_id, same_name,
};

/// Lời nhắn của phần quét/đóng gói: thông tin ra stdout, cảnh báo ra stderr.
struct Screen;

impl Notes for Screen {
    fn say(&mut self, msg: &str) {
        println!("{msg}");
    }

    fn warn(&mut self, msg: &str) {
        eprintln!("Cảnh báo: {msg}");
    }
}

/// Bỏ mục đọc lỗi khỏi gói và cảnh báo; lần đóng gói sau gửi tiếp các file khác.
fn drop_unreadable(prep: &mut Prepared, id: ItemId, e: &anyhow::Error, warn: &mut Warn) {
    if let Some(msg) = prep.drop_unreadable(id, &format!("{e:#}")) {
        warn(&format!("Cảnh báo: {msg}"));
    }
}

/// Lỗi mã 6 nếu có file bị bỏ qua (gói vẫn đầy đủ phần còn lại).
fn unreadable_result(prep: &Prepared) -> Result<()> {
    if prep.unreadable.is_empty() {
        return Ok(());
    }
    Err(fail(
        EXIT_PARTIAL,
        format!(
            "{} file không đọc được nên không chuyển: {}",
            prep.unreadable.len(),
            prep.unreadable.join(", ")
        ),
    ))
}

/// Các user (`users` rỗng = mọi user có hồ sơ) và thư mục dữ liệu của họ.
pub fn find_sources(env: &Env, users: &[String]) -> Result<Sources> {
    let mut profiles: Vec<(UserProfile, Vec<profile::KnownFolder>)> = match &env.test {
        Some(t) => t
            .source_users
            .iter()
            .map(|u| (u.clone(), profile::known_folders(None, u)))
            .collect(),
        None => source::real_profiles(&mut Screen)?,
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
    let cloud = match &env.test {
        Some(t) => t.cloud.clone(),
        None => source::real_cloud(profiles.iter().map(|(u, _)| u)),
    };
    Ok(source::find_roots(profiles, cloud, &mut Screen))
}

/// Quét `src` thành manifest. `use_vss`: đọc từ bản chụp (cần admin; file đang mở như PST vẫn
/// đọc được).
pub fn prepare(env: &Env, src: Sources, use_vss: bool, package_id: String) -> Result<Prepared> {
    let vss = use_vss && env.test.as_ref().is_none_or(|t| t.vss);
    // Thu cài đặt trước khi chụp: file của luồng (font, hình nền ở ổ khác) phải nằm trong bản chụp.
    let gathered = collect_settings(env, src.profiles());
    Ok(source::prepare(
        src.with_apps(cli_app_scan()),
        gathered,
        vss,
        package_id,
        &mut Screen,
    )?)
}

/// Quét app khi đóng gói bằng tos-cli: **luôn tắt**. CLI chưa có bước chọn mục app; bật lại khi CLI có cấu hình chọn
/// (làn C). Quét app dựng mục `sensitive` (mật khẩu đã lưu…) và `guessed`; CLI đóng gói không qua bước chọn nên sẽ mang
/// theo hết, trái ADR 0013 mục 1 (không tích hộ). Đường GUI (tos-agent) có màn Chọn và `Prepared::narrow`.
fn cli_app_scan() -> Option<source::AppScanConfig> {
    None
}

/// Chạy các collector cài đặt cho các user đã chọn. Máy cũ thu đủ mục của user (GUI áp sau); khi
/// áp bằng tos-cli chúng thành việc làm tay.
///
/// Chặn đọc hộ quá quyền (ADR 0010 mục 4): `source` của luồng mục `RunContext::User` lấy từ dữ
/// liệu user sửa được (đường hình nền, font trong hive của user), còn tos-cli đọc bằng quyền admin
/// và không có token của user để `AccessCheck`. Nên tos-cli **bỏ luồng của mục user** (payload còn
/// tên luồng → máy mới làm tay, như mọi mục user khi áp bằng tos-cli); agent kiểm bằng token GUI
/// (C-4). Luồng của mục `Admin` do chính mã collector khai từ vị trí của hệ thống: giữ.
fn collect_settings(env: &Env, profiles: &[UserProfile]) -> Gathered {
    let collectors = crate::settings::collectors(env);
    let mut out = source::collect_settings(&collectors, profiles, &mut Screen);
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

/// Đóng gói (`key` có → gói mã hóa); in tiến độ đọc mỗi ~2 giây.
fn pack(
    prep: &Prepared,
    sink: &mut (impl PackageSink + Send),
    key: Option<&PackageKey>,
    base: Option<&BaseInput>,
) -> std::result::Result<PackageIndex, PackError> {
    let mut last = Instant::now();
    // Tiến độ theo byte **phải ghi** (ADR 0016 mục 7): file mượn gói nền không được mở nên không cộng vào. Tính lại
    // mỗi lần gọi vì mục đọc lỗi bị bỏ khỏi `prep` giữa hai lần.
    let total = source::data_bytes(&prep.manifest)
        .saturating_sub(base.map_or(0, |b| tos_package::reused_bytes(&prep.manifest, b)));
    let mut done = 0u64;
    source::pack(prep, sink, key, base, &mut |item, n, all| {
        if last.elapsed() >= Duration::from_secs(2) {
            last = Instant::now();
            println!(
                "  đã đọc {} / {} ({}/{all} mục)",
                fmt_bytes(done.min(total)),
                fmt_bytes(total),
                n.saturating_sub(1)
            );
        }
        done = done.saturating_add(source::item_bytes(item));
    })
}

/// `scan`: in user, thư mục, số file và dung lượng sẽ chuyển. Không chụp, không ghi gì.
pub fn scan(env: &mut Env, users: &[String]) -> Result<()> {
    (env.log)(None);
    let p = prepare(env, find_sources(env, users)?, false, new_package_id()?)?;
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
        "\nTổng: {} mục, {}. Bỏ qua {} mục (cache, file tạm, liên kết, file OneDrive chưa tải; chạy lại với --log-debug để xem từng mục).",
        p.manifest.items.len(),
        fmt_bytes(p.total_bytes),
        p.skipped
    );
    p.finish(&mut Screen);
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
        let manual = usize::from(crate::settings::is_manual_at_source(i));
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

/// Mật khẩu để ghi gói (`--no-encrypt` → `None`, kèm cảnh báo gói chưa mã hóa). Gọi trước khi quét hay ghi gì.
fn write_password(env: &mut Env) -> Result<Option<Password>> {
    let password = env.secrets.for_writing(&mut env.warn)?;
    if password.is_none() {
        env.warn_unencrypted_package();
    }
    Ok(password)
}

/// Khóa của gói `id` (Argon2 một lần; mật khẩu bị xóa khi `password` drop).
fn package_key(password: Option<Password>, id: &str) -> Result<Option<PackageKey>> {
    password
        .map(|p| PackageKey::derive(&p, id))
        .transpose()
        .context("tạo khóa mã hóa gói")
}

/// Gói dở `id` trong `to` có cùng chế độ (mã hóa hay không) với lần này không (ADR 0015 mục 7): xem khối đầu tiên đã
/// ghi. Chưa có khối nào thì coi như cùng.
fn same_mode(to: &Path, id: &str, encrypted: bool) -> bool {
    use std::io::Read;
    let chunks = to.join(id).join("chunks");
    let first = fs::read_dir(&chunks).ok().and_then(|it| {
        it.flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "zst"))
    });
    let Some(first) = first else {
        return true;
    };
    let mut head = [0u8; 16];
    let n = fs::File::open(&first)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);
    tos_package::is_encrypted_blob(&head[..n]) == encrypted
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

/// Cách xuất ra ổ rời (ADR 0016 mục 6, ADR 0017 mục 5): bản đầy đủ (mặc định), bản gửi trước (`presync`: máy mới
/// giữ, chưa áp khi nhập bằng giao diện), hoặc gói tăng dần trên một gói đã xuất trước nằm cùng thư mục `--to`
/// (`base_dir`). Khác gửi qua mạng: gói rõ cũng được (ổ rời không cần mã hóa để làm nền).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportMode {
    pub base_dir: Option<PathBuf>,
    pub presync: bool,
}

/// `export --presync` cùng `--base`.
pub const EXPORT_PRESYNC_WITH_BASE: &str = "--presync và --base không dùng cùng nhau: bản gửi trước luôn là bản đầy \
     đủ. Bỏ một trong hai rồi chạy lại";

/// Kiểm đường dẫn gói nền của `export --base` **trước** khi hỏi mật khẩu hay quét, không mở gói (hợp đồng P6-3 (a2)
/// mục 2): tên là một mã gói, và nằm ngay trong `to`, vì `import --from` tìm gói nền cạnh gói tăng dần theo mã, không
/// có `--base`. Trả mã gói nền viết thường.
pub fn check_export_base(to: &Path, base_dir: &Path) -> Result<String> {
    let (id, parent) = export_base_id(base_dir).map_err(|e| base_error(e, None))?;
    let abs_to = std::path::absolute(to).with_context(|| format!("đường dẫn {}", to.display()))?;
    let key = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    };
    if key(&parent) != key(&abs_to) {
        return Err(fail_logged(
            EXIT_USAGE,
            format!(
                "gói nền {} phải nằm ngay trong thư mục --to {} (máy mới tìm gói nền cạnh gói tăng dần): chép gói nền \
                 vào cùng thư mục đích rồi chạy lại",
                base_dir.display(),
                to.display()
            ),
            format!("gói nền {id}: không nằm ngay trong --to"),
        ));
    }
    Ok(id)
}

/// Mã thoát của lỗi gói nền (hợp đồng P6-3 (a2) mục 2). Câu lỗi (có đường dẫn) ra màn hình; nhật ký chỉ mã gói nền
/// `p` và loại lỗi (Lead-P6, #180).
fn base_error(e: ExportBaseError, p: Option<&str>) -> anyhow::Error {
    let code = match &e {
        ExportBaseError::BadDir(_) | ExportBaseError::Mixed(_) => EXIT_USAGE,
        ExportBaseError::PasswordRequired(_) | ExportBaseError::WrongPassword(_) => EXIT_PASSWORD,
        ExportBaseError::Missing(_) | ExportBaseError::Bad(_) => EXIT_BAD_PACKAGE,
    };
    let hint = match &e {
        ExportBaseError::PasswordRequired(_) => {
            " (bỏ --no-encrypt / `encrypt = false`, dùng mật khẩu của gói nền)"
        }
        ExportBaseError::WrongPassword(_) => "; chưa ghi gì",
        _ => "",
    };
    fail_logged(
        code,
        format!("{e}{hint}"),
        format!("gói nền {}: {}", p.unwrap_or("-"), e.kind()),
    )
}

/// `export --to`: đóng gói vào thư mục trên ổ rời (bản đầy đủ, xem [`export_with`]).
pub fn export(env: &mut Env, to: &Path, users: &[String]) -> Result<()> {
    export_with(env, to, users, &ExportMode::default())
}

/// `export --to`: đóng gói vào thư mục trên ổ rời. Chạy lại sau khi đứt (rút ổ, tắt máy) thì
/// tiếp tục gói dở: khối đã ghi đúng băm không ghi lại. Nhật ký nằm trong thư mục gói
/// (`tos-export.log`): không ghi gì lên ổ của máy cũ.
///
/// `mode.base_dir`: gói tăng dần (ADR 0016 mục 4): file không đổi (cùng cỡ, cùng ngày sửa) mượn khối của gói nền,
/// chỉ ghi phần đổi. Gói nền kiểm trước khi quét ([`check_export_base`], [`open_export_base`]); thư mục gói nền
/// không bao giờ bị ghi hay dọn.
pub fn export_with(env: &mut Env, to: &Path, users: &[String], mode: &ExportMode) -> Result<()> {
    if mode.presync && mode.base_dir.is_some() {
        return Err(fail(EXIT_USAGE, EXPORT_PRESYNC_WITH_BASE));
    }
    let base_id = mode
        .base_dir
        .as_deref()
        .map(|d| check_export_base(to, d))
        .transpose()?;
    let password = write_password(env)?;
    let encrypted = password.is_some();
    let base = match &mode.base_dir {
        Some(d) => Some(
            open_export_base(d, password.as_ref())
                .map_err(|e| base_error(e, base_id.as_deref()))?
                .1,
        ),
        None => None,
    };
    let src = find_sources(env, users)?;
    // Kiểm tra trước khi tạo thư mục: không được ghi gì lên ổ của máy cũ.
    if env.test.is_none() {
        check_export_target(to, &src.drives())?;
    }
    let id = match unfinished_package(to) {
        Some(id) if same_mode(to, &id, encrypted) => {
            println!("Tiếp tục gói dở {id} trong {}.", to.display());
            id
        }
        Some(old) => {
            // Không trộn khối rõ với khối mã hóa trong một gói (ADR 0015 mục 7).
            let (was, now) = if encrypted {
                ("không mã hóa", "có mã hóa")
            } else {
                ("đã mã hóa", "không mã hóa")
            };
            eprintln!(
                "Gói dở {old} trong {} là gói {was}, không dùng tiếp được cho lần xuất {now}; tos-cli tạo gói mới. \
                 Có thể xóa thư mục {old}.",
                to.display()
            );
            new_package_id()?
        }
        None => new_package_id()?,
    };
    // Không bao giờ ghi vào thư mục gói nền (mã gói mới ngẫu nhiên; gói dở không có manifest nên không là gói nền).
    if base_id
        .as_deref()
        .is_some_and(|b| b.eq_ignore_ascii_case(&id))
    {
        return Err(fail(EXIT_USAGE, "mã gói mới trùng mã gói nền; chạy lại"));
    }
    let key = package_key(password, &id)?;
    let dir = tos_transport::file::package_dir(to, &id)?;
    fs::create_dir_all(&dir).with_context(|| format!("tạo {}", dir.display()))?;
    (env.log)(Some(&dir.join("tos-export.log")));
    let mut prep = prepare(env, src, true, id.clone())?;
    prep.manifest.presync = mode.presync;
    if let Some(b) = &base {
        prep.manifest.base = Some(b.base_ref());
    }
    let _awake = AwakeGuard::new(&WinSleep)?;
    // Hai tổng byte (ADR 0016 mục 7): tiến độ theo byte **phải ghi**; phần mượn gói nền không ghi lại.
    let reused = base
        .as_ref()
        .map_or(0, |b| tos_package::reused_bytes(&prep.manifest, b));
    match &base_id {
        Some(b) => println!(
            "Đóng gói tăng dần {} mục trên gói nền {b}: ghi {} (mượn {} của gói nền) vào {}...",
            prep.manifest.items.len(),
            fmt_bytes(prep.total_bytes.saturating_sub(reused)),
            fmt_bytes(reused),
            dir.display()
        ),
        None => println!(
            "Đóng gói {} mục ({}) vào {}...",
            prep.manifest.items.len(),
            fmt_bytes(prep.total_bytes),
            dir.display()
        ),
    }
    let index = loop {
        let mut sink = FileSink::create(to, &id).context("mở thư mục gói")?;
        match pack(&prep, &mut sink, key.as_ref(), base.as_ref()) {
            Ok(i) => break i,
            Err(PackError::Unreadable(item, e)) => {
                drop_unreadable(&mut prep, item, &e.into(), &mut env.warn)
            }
            Err(PackError::Other(e)) => return Err(e.into()),
        }
    };
    let partial = unreadable_result(&prep);
    prep.finish(&mut Screen);
    let own = index.chunks.len();
    println!(
        "Xong: gói {id} ({own} khối{}) ở {}.",
        if encrypted { ", đã mã hóa" } else { "" },
        dir.display(),
    );
    if mode.presync {
        println!(
            "Đây là bản gửi trước: máy mới giữ gói, chưa chép khi nhập bằng giao diện. Ngày bàn giao chạy: tos-cli \
             export --to \"{}\" --base \"{}\" để chỉ ghi phần đã thay đổi.",
            to.display(),
            dir.display()
        );
    } else {
        if let Some(b) = &base_id {
            println!(
                "Gói tăng dần trên gói nền {b}: mang cả hai thư mục ({b} và {id}) trong cùng một thư mục sang máy mới."
            );
        }
        match &base_id {
            Some(_) => println!(
                "Trên máy mới chạy: tos-cli import --from \"{}\" --package {id}",
                to.display()
            ),
            None => println!(
                "Trên máy mới chạy: tos-cli import --from \"{}\"",
                to.display()
            ),
        }
    }
    partial
}

/// Chạy thử `export` (`run --dry-run`): kiểm ổ ghi gói như [`export`] rồi quét như [`scan`].
/// Không tạo thư mục, không ghi gì.
pub fn export_check(env: &mut Env, to: &Path, users: &[String], mode: &ExportMode) -> Result<()> {
    if mode.presync && mode.base_dir.is_some() {
        return Err(fail(EXIT_USAGE, EXPORT_PRESYNC_WITH_BASE));
    }
    // Đường dẫn gói nền kiểm được không cần mật khẩu; mở gói nền (mật khẩu, khối) để lần chạy thật.
    if let Some(d) = &mode.base_dir {
        let b = check_export_base(to, d)?;
        println!(
            "Gói nền {b}: đúng chỗ; lần chạy thật mở bằng mật khẩu và kiểm khối trước khi quét."
        );
    }
    if env.test.is_none() {
        let src = find_sources(env, users)?;
        check_export_target(to, &src.drives())?;
    }
    scan(env, users)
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
/// Cách gửi qua mạng (ADR 0016 mục 5–6, ADR 0017): bản đầy đủ (mặc định), bản gửi trước (`presync`: máy mới giữ, chưa
/// áp), hoặc gói tăng dần trên một bản gửi trước đang nằm trên máy mới (`base`). Cả hai đều phải mã hóa.
#[derive(Clone, Debug, Default)]
pub struct SendMode {
    pub base: Option<String>,
    pub presync: bool,
}

/// `--presync` cùng `--base`.
pub const PRESYNC_WITH_BASE: &str = "--presync và --base không dùng cùng nhau: bản gửi trước luôn là bản đầy đủ. Bỏ một \
     trong hai rồi chạy lại";
/// `--presync`/`--base` khi tắt mã hóa (ADR 0016 mục 6: chỉ bản gửi trước đã mã hóa làm nền qua mạng được).
pub const INCREMENTAL_NEEDS_ENCRYPTION: &str = "--presync và --base chỉ dùng được với gói mã hóa; bỏ --no-encrypt (hoặc \
     `encrypt = false`) rồi chạy lại";
/// `--base` trùng mã gói của chính lần gửi này (`--resume`).
pub const BASE_IS_SELF: &str =
    "--base phải là mã của bản gửi trước, không được trùng mã gói đang gửi (--resume)";
/// Bản gửi trước có trên máy mới nhưng không mở được bằng mật khẩu lần này, hoặc không phải bản gửi trước. Một câu
/// cho mọi lý do, như agent (ADR 0016 mục 6): không cho biết sai mật khẩu hay sai loại gói.
pub const BASE_UNUSABLE: &str = "không dùng được bản gửi trước trên máy mới (mật khẩu khác, hoặc gói đó không phải \
     bản gửi trước); sẽ gửi bản đầy đủ";

/// `--base <mã>` không có trong danh sách gói nền máy mới cho dùng ở lần ghép bằng mã (mã 9, ADR 0016 mục 7).
pub fn base_not_listed_line(base: &str) -> String {
    format!(
        "máy mới không có bản gửi trước {base} để làm nền (có thể chưa nhận đủ, đã được áp, hoặc không mã hóa). Bỏ \
         --base để gửi bản đầy đủ"
    )
}

/// Gửi bản đầy đủ (xem [`send_with`]).
pub fn send(
    env: &mut Env,
    to: &str,
    users: &[String],
    retry: Duration,
    resume: Option<&str>,
) -> Result<()> {
    send_with(env, to, users, retry, resume, &SendMode::default())
}

/// Gửi qua mạng tới `to`. Mật khẩu: Argon2 cho gói mới chạy **trước** khi nối (ADR 0016 mục 6). Gửi tăng dần
/// (`mode.base`): ghép bằng mã, `fetch` `index.json`/`manifest.json` của gói nền, **bỏ kết nối**, mở gói nền bằng
/// chính mật khẩu này (Argon2 theo mã gói nền, không giữ kết nối), rồi nối lại máy đã ghim và `open` gói tăng dần.
/// Gói nền không dùng được → cảnh báo một câu cố định và gửi bản đầy đủ.
pub fn send_with(
    env: &mut Env,
    to: &str,
    users: &[String],
    retry: Duration,
    resume: Option<&str>,
    mode: &SendMode,
) -> Result<()> {
    (env.log)(None);
    let addr = resolve(to)?;
    if mode.presync && mode.base.is_some() {
        return Err(fail(crate::EXIT_USAGE, PRESYNC_WITH_BASE));
    }
    let incremental = mode.presync || mode.base.is_some();
    if incremental && env.secrets.no_encrypt {
        return Err(fail(crate::EXIT_USAGE, INCREMENTAL_NEEDS_ENCRYPTION));
    }
    let chosen = match &mode.base {
        Some(b) => {
            tos_transport::file::check_package_id(b)
                .map_err(|e| fail(crate::EXIT_USAGE, format!("--base: {e:#}")))?;
            Some(b.to_ascii_lowercase())
        }
        None => None,
    };
    // `--no-encrypt`: cảnh báo ADR 0008 ở cả máy gửi (người chọn tắt mã hóa) và máy nhận (nơi gói nằm trên đĩa).
    let password = write_password(env)?;
    let encrypted = password.is_some();
    let id = match resume {
        Some(id) => {
            tos_transport::file::check_package_id(id)?;
            id.to_ascii_lowercase()
        }
        None => new_package_id()?,
    };
    if chosen.as_deref() == Some(id.as_str()) {
        return Err(fail(crate::EXIT_USAGE, BASE_IS_SELF));
    }
    println!("Mã gói: {id} (bị dừng hẳn thì chạy lại lệnh này kèm --resume {id}).");
    // Argon2 một lần, khi chưa nối; khóa giữ qua các lần nối lại. Mật khẩu chỉ còn giữ khi phải mở gói nền (sau
    // `fetch`), rồi xóa ngay (như `SendJob::prepare` của agent).
    let key = password
        .as_ref()
        .map(|p| PackageKey::derive(p, &id))
        .transpose()
        .context("tạo khóa mã hóa gói")?;
    // Không gửi tăng dần: mật khẩu bị xóa ngay ở đây, không sống qua lúc quét và truyền.
    let mut inc = Incremental {
        unlock: password.filter(|_| chosen.is_some()),
        chosen,
        base: None,
    };
    let mut prep = prepare(env, find_sources(env, users)?, true, id.clone())?;
    prep.manifest.presync = mode.presync;
    let _awake = AwakeGuard::new(&WinSleep)?;
    let mut sender = NetSender::new()?;
    // Máy nhận kiểm chỗ trống theo cỡ gói trước khi đồng ý (R-P1-9).
    sender.total_bytes = Some(prep.total_bytes);
    // R-P1-17: máy nhận hủy trong lúc người dùng còn đang so mã.
    sender.on_event(|ev| eprintln!("Máy mới: {ev}."));
    let mut declined = false;
    let mut deadline: Option<Instant> = None;
    println!(
        "Gửi {} mục ({}{}{}) tới {addr}...",
        prep.manifest.items.len(),
        fmt_bytes(prep.total_bytes),
        if encrypted { ", mã hóa" } else { "" },
        if mode.presync {
            ", bản gửi trước"
        } else {
            ""
        }
    );
    // Kết nối đầu tiên là kết nối ghép bằng mã: chỉ ở đó danh sách gói nền là danh sách người dùng vừa xác nhận.
    let mut by_code = true;
    loop {
        let ask = &mut env.ask;
        let mut confirm = |code: &str| {
            let ok = ask(&format!(
                "Mã ghép đôi: {code}. Máy mới có hiện đúng mã này không?"
            ));
            declined |= !ok;
            ok
        };
        let opened = match sender.pair(addr, &mut confirm) {
            Ok(link) => use_link(link, &id, &mut prep, &mut inc, by_code, &mut env.warn),
            Err(e) => Err(Step::Io(e)),
        };
        by_code &= !sender.is_paired();
        // (mục đọc lỗi, lỗi): mục `None` = lỗi nơi ghi/mạng.
        let attempt: std::result::Result<(), (Option<ItemId>, anyhow::Error)> = match opened {
            Ok(Opened::Again) => continue,
            Ok(Opened::Sink(mut sink)) => {
                // P6-1b: máy nhận (agent, CLI) kiểm `state.json` trước khi dọn khối thừa (ADR 0015 mục 7).
                sink.enable_prune();
                let base = inc.base.as_ref().map(|(_, b)| b);
                pack(&prep, &mut *sink, key.as_ref(), base)
                    .map(|_| ())
                    .map_err(|e| match e {
                        PackError::Unreadable(item, e) => (Some(item), e.into()),
                        PackError::Other(e) => (None, e.into()),
                    })
            }
            Err(Step::Stop(e)) => return Err(e),
            Err(Step::Io(e)) => Err((None, e.into())),
        };
        let e = match attempt {
            Ok(()) => break,
            Err((Some(item), e)) if sender.is_paired() => {
                drop_unreadable(&mut prep, item, &e, &mut env.warn);
                continue;
            }
            Err((_, e)) => e,
        };
        if declined {
            return Err(fail(EXIT_DECLINED, "bạn chưa đồng ý mã ghép đôi; đã dừng"));
        }
        if let Some(why) = refused_by_target(&e) {
            return Err(fail(crate::EXIT_BLOCKED, why));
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
    let partial = unreadable_result(&prep);
    prep.finish(&mut Screen);
    if mode.presync {
        println!(
            "Đã gửi xong bản gửi trước {id}. Máy mới giữ gói này và chưa chép gì. Đến ngày bàn giao, chạy \
             `tos-cli send --to {to} --base {id}` để chỉ gửi phần đã thay đổi."
        );
    } else if let Some((base, _)) = &inc.base {
        println!(
            "Đã gửi xong gói {id}, chỉ gồm phần thay đổi so với bản gửi trước {base}. Máy mới sẽ tự kiểm tra rồi chép."
        );
    } else {
        println!("Đã gửi xong gói {id}. Máy mới sẽ tự kiểm tra và chép.");
    }
    partial
}

/// Gói nền của một lần gửi tăng dần. Không có mật khẩu nào ngoài `unlock` (chỉ còn tới khi gói nền được mở hoặc bỏ).
struct Incremental {
    /// Gói nền người dùng chọn, chưa `fetch`/kiểm.
    chosen: Option<String>,
    /// Mật khẩu chỉ để mở gói nền đã chọn; drop ngay khi mở xong hoặc bỏ gói nền.
    unlock: Option<Password>,
    /// Gói nền đã mở và kiểm: gửi tăng dần trên gói này.
    base: Option<(String, BaseInput)>,
}

impl Incremental {
    /// Bỏ gói nền, gửi bản đầy đủ từ đây (cùng mã gói, cùng khóa; khối thừa máy mới dọn bằng `prune`).
    fn drop_base(&mut self, prep: &mut Prepared, why: &str, warn: &mut Warn) {
        self.chosen = None;
        self.unlock = None;
        self.base = None;
        prep.manifest.base = None;
        warn(&format!("Cảnh báo: {why}"));
    }

    /// Hai blob của gói nền vừa `fetch` (đã bỏ kết nối): mở bằng mật khẩu lần này, kiểm là bản gửi trước đúng mã.
    fn take_base(
        &mut self,
        prep: &mut Prepared,
        index: Vec<u8>,
        manifest: Vec<u8>,
        warn: &mut Warn,
    ) {
        let (Some(chosen), Some(pw)) = (self.chosen.take(), self.unlock.take()) else {
            return self.drop_base(prep, BASE_UNUSABLE, warn);
        };
        match open_base(&chosen, index, manifest, &pw) {
            Some(base) => {
                drop(pw);
                let reused = tos_package::reused_bytes(&prep.manifest, &base);
                println!(
                    "Dùng bản gửi trước {chosen} làm nền: chỉ cần gửi {} trong tổng số {}.",
                    fmt_bytes(prep.total_bytes.saturating_sub(reused)),
                    fmt_bytes(prep.total_bytes)
                );
                prep.manifest.base = Some(base.base_ref());
                self.base = Some((chosen, base));
            }
            None => self.drop_base(prep, BASE_UNUSABLE, warn),
        }
    }
}

/// Gói nền dùng được (như `open_base` của agent, ADR 0016 mục 6): hai blob trong trần `MAX_METADATA_BLOB`, manifest
/// giải mã và xác thực bằng `pw`, là bản gửi trước (`presync`, không tăng dần), đúng mã đã chọn.
fn open_base(chosen: &str, index: Vec<u8>, manifest: Vec<u8>, pw: &Password) -> Option<BaseInput> {
    if index.len() > MAX_METADATA_BLOB || manifest.len() > MAX_METADATA_BLOB {
        return None;
    }
    let base = BaseInput::open_encrypted(&mut MemBase { index, manifest }, pw).ok()?;
    let m = base.manifest();
    (m.presync && m.base.is_none() && base.package_id().eq_ignore_ascii_case(chosen))
        .then_some(base)
}

/// `index.json`, `manifest.json` của gói nền lấy bằng `fetch`, đúng byte như máy mới lưu.
struct MemBase {
    index: Vec<u8>,
    manifest: Vec<u8>,
}

impl PackageSource for MemBase {
    fn list(&mut self) -> std::io::Result<Vec<String>> {
        Ok(vec![INDEX.into(), MANIFEST.into()])
    }
    fn get(&mut self, name: &str) -> std::io::Result<Vec<u8>> {
        match name {
            INDEX => Ok(self.index.clone()),
            MANIFEST => Ok(self.manifest.clone()),
            _ => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        }
    }
}

/// Kết quả một lần dùng kết nối đã ghép.
enum Opened {
    Sink(Box<tos_transport::net::NetSink>),
    /// Đã lấy hai blob gói nền và bỏ kết nối (hoặc máy mới từ chối gói nền và cắt kết nối): nối lại ngay.
    Again,
}

enum Step {
    /// Dừng hẳn với mã thoát riêng, không thử nối lại.
    Stop(anyhow::Error),
    /// Lỗi mạng hoặc máy mới từ chối: vòng gửi xử lý như cũ (nối lại tới hết hạn, hoặc dừng theo lý do).
    Io(std::io::Error),
}

/// Gói nền đã được áp trên máy mới (ADR 0016 mục 7: mã 2): dừng hẳn, không gửi bản đầy đủ thay, vì người dùng đã
/// chọn gửi tăng dần trên một gói không còn làm nền được. Agent thì gửi bản đầy đủ (GUI có người xem cảnh báo).
fn base_applied(r: tos_transport::net::FetchRefusal) -> Step {
    Step::Stop(fail(crate::EXIT_USAGE, r.to_string()))
}

/// Một lần dùng kết nối `l`, theo đúng trình tự `use_link` của agent nguồn (ADR 0016 mục 6).
fn use_link(
    mut l: tos_transport::net::PairedLink,
    id: &str,
    prep: &mut Prepared,
    inc: &mut Incremental,
    by_code: bool,
    warn: &mut Warn,
) -> std::result::Result<Opened, Step> {
    use tos_transport::net::{EventKind, FetchRefusal};
    // Máy mới đang giữ gói cùng mã làm gói nền (ADR 0016 mục 5–6): không gửi đè, dừng hẳn.
    if is_base_candidate(l.base_candidates(), id) {
        return Err(Step::Stop(fail(crate::EXIT_BLOCKED, base_in_use_line(id))));
    }
    if let Some(chosen) = inc.chosen.clone() {
        if !is_base_candidate(l.base_candidates(), &chosen) {
            if by_code {
                // Như `start` của agent (`BASE_NOT_LISTED`): người dùng chọn gói nền máy mới không cho dùng.
                let _ = l.cancel();
                return Err(Step::Stop(fail(
                    crate::EXIT_BAD_PACKAGE,
                    base_not_listed_line(&chosen),
                )));
            }
            inc.drop_base(prep, &FetchRefusal::NotListed.to_string(), warn);
        } else {
            match l
                .fetch(&chosen, INDEX)
                .and_then(|index| Ok((index, l.fetch(&chosen, MANIFEST)?)))
            {
                Ok((index, manifest)) => {
                    drop(l); // không giữ kết nối trong lúc chạy Argon2 của gói nền
                    inc.take_base(prep, index, manifest, warn);
                    return Ok(Opened::Again);
                }
                Err(e) => match EventKind::of(&e) {
                    EventKind::BaseRefused(r) if r == FetchRefusal::Applied => {
                        return Err(base_applied(r));
                    }
                    // Máy mới từ chối (kết nối vẫn dùng được): gửi bản đầy đủ trên chính kết nối này.
                    EventKind::BaseRefused(r) => inc.drop_base(prep, &r.to_string(), warn),
                    _ => return Err(Step::Io(e)),
                },
            }
        }
    }
    let total = prep.total_bytes;
    let opened = match inc.base.as_ref().map(|(b, _)| b.clone()) {
        Some(b) if !is_base_candidate(l.base_candidates(), &b) => {
            inc.drop_base(prep, &FetchRefusal::NotListed.to_string(), warn);
            l.open(id, total)
        }
        Some(b) => {
            let reused = inc.base.as_ref().map_or(0, |(_, base)| {
                tos_package::reused_bytes(&prep.manifest, base)
            });
            match l.open_incremental(id, &b, total.saturating_sub(reused), total) {
                Err(e) => match EventKind::of(&e) {
                    EventKind::BaseRefused(r) if r == FetchRefusal::Applied => {
                        return Err(base_applied(r));
                    }
                    EventKind::BaseRefused(r) => {
                        inc.drop_base(prep, &r.to_string(), warn);
                        return Ok(Opened::Again);
                    }
                    _ => Err(e),
                },
                ok => ok,
            }
        }
        None => l.open(id, total),
    };
    opened.map(|s| Opened::Sink(Box::new(s))).map_err(Step::Io)
}

/// Mã gói `id` có trong danh sách gói nền máy mới gửi (`PairedLink::base_candidates`, không phân biệt hoa thường).
pub fn is_base_candidate(bases: &[tos_transport::net::BaseCandidate], id: &str) -> bool {
    bases.iter().any(|b| b.package_id.eq_ignore_ascii_case(id))
}

/// Câu cố định khi máy mới đang giữ gói cùng mã làm gói nền: gửi đè sẽ hỏng lần chuyển tăng dần dựa trên nó.
pub fn base_in_use_line(id: &str) -> String {
    format!(
        "máy mới đang giữ gói {id} (gói gửi trước) để làm nền cho lần chuyển tăng dần; tos-cli không gửi đè gói này. \
         Muốn gửi một gói mới thì chạy lại lệnh không kèm --resume"
    )
}

/// Máy mới từ chối theo trạng thái gói trên máy đó (`open`: đang áp, đã áp, đang làm nền; `prune`, ADR 0015 mục 7,
/// ADR 0016 mục 5): lần sau vẫn vậy nên dừng hẳn, không thử nối lại tới hết hạn. Lý do cố định của làn T.
pub fn refused_by_target(e: &anyhow::Error) -> Option<String> {
    use tos_transport::net::EventKind;
    let io = e.chain().find_map(|c| c.downcast_ref::<std::io::Error>())?;
    match EventKind::of(io) {
        EventKind::OpenRefused(r) => Some(r.to_string()),
        EventKind::PruneRefused(r) => Some(format!("máy mới từ chối dọn khối cũ của gói này: {r}")),
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Từ chối `open`/`prune` theo trạng thái gói ở máy mới → dừng hẳn (kể cả khi bọc qua `ModelError`, như đường
    /// `pack`); mất kết nối → thử lại.
    /// Soát #241 lần 2: CLI không quét app (không có bước chọn mục `sensitive`/`guessed`), ở mọi đường của CLI.
    #[test]
    fn cli_never_scans_apps() {
        assert_eq!(cli_app_scan(), None);
    }

    #[test]
    fn target_refusals_stop_sending() {
        use tos_transport::net::{OpenRefusal, PruneRefusal};
        let open: anyhow::Error =
            std::io::Error::from(tos_transport::Error::OpenRefused(OpenRefusal::Applied)).into();
        assert_eq!(
            refused_by_target(&open),
            Some(OpenRefusal::Applied.to_string())
        );
        let prune = tos_model::ModelError::Io(
            tos_transport::Error::PruneRefused(PruneRefusal::InUseAsBase).into(),
        );
        let prune = anyhow::Error::from(prune).context("gửi gói");
        assert!(refused_by_target(&prune).is_some_and(|m| m.contains("gói nền")));
        let lost: anyhow::Error = std::io::Error::from(std::io::ErrorKind::ConnectionReset).into();
        assert_eq!(refused_by_target(&lost), None);
    }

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
