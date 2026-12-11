//! File cấu hình của `tos-cli run` cho IT (P6-5, ADR 0017): TOML `version = 1`, một cấp `base`
//! để dùng chung giữa các mẫu phòng ban.
//!
//! Lỗi cấu hình báo tên file, dòng, cột và tên khóa bằng tiếng Việt, **không trích giá trị** người
//! dùng ghi và không nối nguyên văn lỗi của thư viện TOML (ADR 0017 mục 3).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde::de::IgnoredAny;
use toml::Spanned;
use tos_model::ConflictPolicy;
use tos_transport::net::DEFAULT_PORT;

use crate::source::{ExportMode, SendMode};
use crate::target::ApplyOpts;

/// Phiên bản định dạng file cấu hình duy nhất hiện đọc được.
pub const CONFIG_VERSION: i64 = 1;
/// File cấu hình lớn hơn chừng này thì chắc chắn chọn nhầm file.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
/// Thử nối lại khi gửi qua mạng tối đa một ngày.
const MAX_RETRY_MINUTES: u64 = 24 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Máy cũ (chỉ đọc).
    Source,
    /// Máy mới.
    Target,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Source => "source",
            Role::Target => "target",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SourceMode {
    Export,
    Send,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum TargetMode {
    Import,
    Receive,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Conflict {
    KeepBoth,
    Overwrite,
    Skip,
}

/// Một file đúng như đã ghi. `password*`, `apps`, `cloud` được đọc chỉ để từ chối có vị trí.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    version: Option<Spanned<i64>>,
    base: Option<Spanned<String>>,
    role: Option<Role>,
    unattended: Option<bool>,
    password: Option<Spanned<IgnoredAny>>,
    source: Option<RawSource>,
    target: Option<RawTarget>,
    package: Option<RawPackage>,
    transfer: Option<RawTransfer>,
    cloud: Option<Spanned<RawCloud>>,
    report: Option<RawReport>,
    apps: Option<Spanned<IgnoredAny>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    mode: Option<SourceMode>,
    to: Option<String>,
    users: Option<Vec<String>>,
    retry_minutes: Option<u64>,
    resume: Option<String>,
    password: Option<Spanned<IgnoredAny>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    mode: Option<TargetMode>,
    from: Option<String>,
    package: Option<String>,
    port: Option<u16>,
    on_conflict: Option<Conflict>,
    user_map: Option<BTreeMap<String, String>>,
    password: Option<Spanned<IgnoredAny>>,
}

/// Dùng chung cho cả hai vai: `encrypt` cho máy cũ, `require_encrypted` cho máy mới, `password_file` cho cả hai.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackage {
    encrypt: Option<bool>,
    password_file: Option<Spanned<String>>,
    require_encrypted: Option<bool>,
    password: Option<Spanned<IgnoredAny>>,
}

/// Gửi trước / tăng dần (ADR 0016 mục 5, ADR 0017 mục 5), máy cũ. `presync` cho cả `send` và `export`; `base` (mã
/// gói nền trên máy mới) chỉ `send`; `base_dir` (thư mục gói nền nằm ngay trong `source.to`) chỉ `export`. Bảng dùng
/// chung như `[package]`: máy mới bỏ qua.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTransfer {
    presync: Option<bool>,
    base: Option<String>,
    base_dir: Option<String>,
    password: Option<Spanned<IgnoredAny>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReport {
    dir: Option<String>,
    password: Option<Spanned<IgnoredAny>>,
}

/// P6-3: chưa dùng; đọc để bắt gõ sai và khóa mật khẩu.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCloud {
    #[serde(rename = "wait_minutes")]
    _wait_minutes: Option<u64>,
    password: Option<Spanned<IgnoredAny>>,
}

/// Việc `run` sẽ làm, đã kiểm hợp lệ.
#[derive(Clone, Debug)]
pub enum Job {
    Export {
        to: PathBuf,
        users: Vec<String>,
        /// `[transfer] presync`/`base_dir` hoặc cờ `run --presync` (cờ thắng).
        mode: ExportMode,
    },
    Send {
        to: String,
        users: Vec<String>,
        retry: Duration,
        resume: Option<String>,
        /// `[transfer]` hoặc cờ `run --presync`/`--base` (cờ thắng).
        mode: SendMode,
    },
    Import {
        from: PathBuf,
        package: Option<String>,
        opts: ApplyOpts,
    },
    Receive {
        port: u16,
        opts: ApplyOpts,
    },
}

impl Job {
    pub fn mode(&self) -> &'static str {
        match self {
            Job::Export { .. } => "export",
            Job::Send { .. } => "send",
            Job::Import { .. } => "import",
            Job::Receive { .. } => "receive",
        }
    }
}

/// Bảng `[package]` (P6-2c, ADR 0017 mục 5). Không có mật khẩu: chỉ đường dẫn tới file mật khẩu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageOpts {
    /// Máy cũ: mã hóa gói (mặc định có).
    pub encrypt: bool,
    /// File mật khẩu; đường dẫn tương đối tính từ thư mục của file cấu hình ghi khóa này.
    pub password_file: Option<PathBuf>,
    /// Máy mới: gói không mã hóa → mã 9, không hỏi.
    pub require_encrypted: bool,
}

/// Cấu hình cuối cùng (file nền + file chính + cờ dòng lệnh).
#[derive(Clone, Debug)]
pub struct RunConfig {
    pub role: Role,
    /// Không hỏi, không chờ bàn phím (ADR 0017 mục 4).
    pub unattended: bool,
    pub job: Job,
    /// Máy mới: chép báo cáo vào `<dir>\<mã gói>\`.
    pub report_dir: Option<PathBuf>,
    pub package: PackageOpts,
}

/// Lỗi cấu hình: thông báo tiếng Việt không chứa giá trị người dùng ghi.
#[derive(Debug)]
pub struct ConfigError {
    pub file: PathBuf,
    /// (dòng, cột), đếm từ 1.
    pub pos: Option<(usize, usize)>,
    pub msg: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file cấu hình {}", self.file.display())?;
        if let Some((line, col)) = self.pos {
            write!(f, ", dòng {line}, cột {col}")?;
        }
        write!(f, ": {}", self.msg)
    }
}

impl std::error::Error for ConfigError {}

/// Đọc `path` (và file nền nếu có), áp cờ dòng lệnh `--role`, `--non-interactive`.
pub fn load(
    path: &Path,
    cli_role: Option<Role>,
    cli_unattended: bool,
) -> Result<RunConfig, ConfigError> {
    load_with(path, cli_role, cli_unattended, &SendMode::default())
}

/// Như [`load`], thêm cờ `run --presync`/`--base` (`cli_send`): có một trong hai thì thay cả bảng `[transfer]` (cờ dòng
/// lệnh thắng, cặp `presync`/`base` là một lựa chọn).
pub fn load_with(
    path: &Path,
    cli_role: Option<Role>,
    cli_unattended: bool,
    cli_send: &SendMode,
) -> Result<RunConfig, ConfigError> {
    let top_src = read(path)?;
    let top = parse(path, &top_src)?;
    check_version(path, &top_src, &top)?;
    let base = match &top.base {
        None => None,
        Some(b) => {
            let name = b.get_ref().trim();
            if name.is_empty() {
                return Err(at(path, &top_src, b.span().start, "khóa `base` để trống"));
            }
            let base_path = path.parent().unwrap_or(Path::new("")).join(name);
            let src = read(&base_path)?;
            let raw = parse(&base_path, &src)?;
            if let Some(bb) = &raw.base {
                return Err(at(
                    &base_path,
                    &src,
                    bb.span().start,
                    "file nền không được có khóa `base` (chỉ một cấp)",
                ));
            }
            check_version(&base_path, &src, &raw)?;
            Some((base_path, src, raw))
        }
    };
    let role = cli_role
        .or(top.role)
        .or(base.as_ref().and_then(|(_, _, b)| b.role))
        .ok_or_else(|| {
            plain(
                path,
                "thiếu `role = \"source\"` (máy cũ) hoặc `role = \"target\"` (máy mới); hoặc dùng cờ --role",
            )
        })?;
    if let Some((p, src, raw)) = &base {
        check_unsupported(p, src, raw, role)?;
    }
    check_unsupported(path, &top_src, &top, role)?;
    let package = package_opts(
        (path, &top_src, &top),
        base.as_ref()
            .map(|(p, src, raw)| (p.as_path(), src.as_str(), raw)),
    )?;
    let merged = match base {
        Some((_, _, b)) => merge(b, top),
        None => top,
    };
    resolve(path, merged, role, cli_unattended, package, cli_send)
}

/// `[package]` theo giá trị cuối từng khóa (file chính thắng file nền); `password_file` tương đối tính từ thư mục
/// của file ghi nó.
fn package_opts(
    top: (&Path, &str, &RawFile),
    base: Option<(&Path, &str, &RawFile)>,
) -> Result<PackageOpts, ConfigError> {
    let layers: Vec<(&Path, &str, &RawPackage)> = std::iter::once(top)
        .chain(base)
        .filter_map(|(p, src, raw)| raw.package.as_ref().map(|k| (p, src, k)))
        .collect();
    let encrypt = layers
        .iter()
        .find_map(|(_, _, k)| k.encrypt)
        .unwrap_or(true);
    let require_encrypted = layers
        .iter()
        .find_map(|(_, _, k)| k.require_encrypted)
        .unwrap_or(false);
    let file = layers
        .iter()
        .find_map(|(p, src, k)| k.password_file.as_ref().map(|f| (*p, *src, f)));
    let password_file = match file {
        None => None,
        Some((p, src, f)) => {
            let name = f.get_ref().trim();
            if name.is_empty() {
                return Err(at(
                    p,
                    src,
                    f.span().start,
                    "`package.password_file` để trống",
                ));
            }
            if !encrypt {
                return Err(at(
                    p,
                    src,
                    f.span().start,
                    "`encrypt = false` không đi cùng `password_file`: bỏ một bên",
                ));
            }
            Some(p.parent().unwrap_or(Path::new("")).join(name))
        }
    };
    Ok(PackageOpts {
        encrypt,
        password_file,
        require_encrypted,
    })
}

fn read(path: &Path) -> Result<String, ConfigError> {
    let too_big = std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_CONFIG_BYTES);
    if too_big {
        return Err(plain(path, "file quá lớn, không phải file cấu hình"));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        plain(
            path,
            if e.kind() == std::io::ErrorKind::NotFound {
                "không tìm thấy file"
            } else {
                "không đọc được file"
            },
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        plain(
            path,
            "file phải lưu dạng UTF-8 (Notepad: Save as → Encoding UTF-8)",
        )
    })?;
    // Notepad có thể thêm BOM ở đầu file.
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}

fn parse(path: &Path, src: &str) -> Result<RawFile, ConfigError> {
    toml::from_str::<RawFile>(src).map_err(|e| {
        let start = e.span().map(|s| s.start);
        let key = start.and_then(|s| key_path(src, s, unknown_field(e.message())));
        ConfigError {
            file: path.to_path_buf(),
            pos: start.map(|s| line_col(src, s)),
            msg: describe(e.message(), key.as_deref()),
        }
    })
}

fn check_version(path: &Path, src: &str, raw: &RawFile) -> Result<(), ConfigError> {
    match &raw.version {
        None => Err(plain(path, "thiếu dòng `version = 1` ở đầu file")),
        Some(v) if *v.get_ref() != CONFIG_VERSION => Err(at(
            path,
            src,
            v.span().start,
            "`version` không đọc được: bản tos-cli này chỉ đọc `version = 1`",
        )),
        Some(_) => Ok(()),
    }
}

/// Khóa bí mật và lựa chọn chưa hỗ trợ: từ chối kèm vị trí (ADR 0017 mục 5).
fn check_unsupported(path: &Path, src: &str, raw: &RawFile, role: Role) -> Result<(), ConfigError> {
    let passwords = [
        raw.password.as_ref(),
        raw.source.as_ref().and_then(|s| s.password.as_ref()),
        raw.target.as_ref().and_then(|t| t.password.as_ref()),
        raw.package.as_ref().and_then(|p| p.password.as_ref()),
        raw.report.as_ref().and_then(|r| r.password.as_ref()),
        raw.transfer.as_ref().and_then(|t| t.password.as_ref()),
        raw.cloud
            .as_ref()
            .and_then(|c| c.get_ref().password.as_ref()),
    ];
    if let Some(p) = passwords.into_iter().flatten().next() {
        return Err(at(
            path,
            src,
            p.span().start,
            "không ghi mật khẩu trong file cấu hình; xóa khóa `password`",
        ));
    }
    let map_password = raw
        .target
        .as_ref()
        .and_then(|t| t.user_map.as_ref())
        .is_some_and(|m| m.keys().any(|k| k.eq_ignore_ascii_case("password")));
    if map_password {
        return Err(plain(
            path,
            "không ghi mật khẩu trong file cấu hình; xóa khóa `password` trong `[target.user_map]`",
        ));
    }
    if let Some(a) = &raw.apps {
        return Err(at(
            path,
            src,
            a.span().start,
            "chưa hỗ trợ bảng `[apps]`; bỏ bảng này",
        ));
    }
    if role == Role::Target
        && let Some(c) = &raw.cloud
    {
        return Err(at(
            path,
            src,
            c.span().start,
            "chưa hỗ trợ bảng `[cloud]` ở máy mới; bỏ bảng này",
        ));
    }
    Ok(())
}

/// Trộn file chính lên file nền: giá trị của file chính thắng, bảng trộn từng khóa. Riêng `[transfer]` là **một lựa
/// chọn** (như cờ `--presync`/`--base`): file chính có bất kỳ khóa nào của bảng thì thay cả bảng của file nền.
/// Trộn từng khóa sẽ cho `presync = true` (nền) + `base = "X"` (chính) thành cả hai cùng bật (ADR 0017 mục 5).
fn merge(base: RawFile, top: RawFile) -> RawFile {
    RawFile {
        version: top.version.or(base.version),
        base: None,
        role: top.role.or(base.role),
        unattended: top.unattended.or(base.unattended),
        password: None,
        source: match (base.source, top.source) {
            (Some(b), Some(t)) => Some(RawSource {
                mode: t.mode.or(b.mode),
                to: t.to.or(b.to),
                users: t.users.or(b.users),
                retry_minutes: t.retry_minutes.or(b.retry_minutes),
                resume: t.resume.or(b.resume),
                password: None,
            }),
            (b, t) => t.or(b),
        },
        target: match (base.target, top.target) {
            (Some(b), Some(t)) => Some(RawTarget {
                mode: t.mode.or(b.mode),
                from: t.from.or(b.from),
                package: t.package.or(b.package),
                port: t.port.or(b.port),
                on_conflict: t.on_conflict.or(b.on_conflict),
                user_map: match (b.user_map, t.user_map) {
                    (Some(mut bm), Some(tm)) => {
                        bm.extend(tm);
                        Some(bm)
                    }
                    (bm, tm) => tm.or(bm),
                },
                password: None,
            }),
            (b, t) => t.or(b),
        },
        package: None,
        transfer: match (base.transfer, top.transfer) {
            (Some(b), Some(t))
                if t.presync.is_none() && t.base.is_none() && t.base_dir.is_none() =>
            {
                Some(RawTransfer {
                    password: None,
                    ..b
                })
            }
            (b, t) => t.or(b).map(|t| RawTransfer {
                password: None,
                ..t
            }),
        },
        cloud: top.cloud.or(base.cloud),
        report: match (base.report, top.report) {
            (Some(b), Some(t)) => Some(RawReport {
                dir: t.dir.or(b.dir),
                password: None,
            }),
            (b, t) => t.or(b),
        },
        apps: None,
    }
}

fn resolve(
    path: &Path,
    m: RawFile,
    role: Role,
    cli_unattended: bool,
    package: PackageOpts,
    cli_send: &SendMode,
) -> Result<RunConfig, ConfigError> {
    let unattended = cli_unattended || m.unattended.unwrap_or(false);
    let from_cli = cli_send.presync || cli_send.base.is_some();
    // `(presync, base, base_dir, tên hiển thị của hai khóa)`: cờ dòng lệnh thắng cả bảng `[transfer]`.
    let (presync, base, base_dir, keys) = if from_cli {
        (
            cli_send.presync,
            cli_send.base.clone(),
            None,
            ["--presync", "--base"],
        )
    } else {
        let t = m.transfer.unwrap_or_default();
        (
            t.presync.unwrap_or(false),
            t.base,
            t.base_dir.filter(|d| !d.trim().is_empty()),
            ["transfer.presync", "transfer.base"],
        )
    };
    let network = |what: &str, instead: &str| {
        plain(
            path,
            format!(
                "không chạy tự động được `mode = \"{what}\"`: chuyển qua mạng cần người so mã ghép đôi ở \
                 hai máy. Dùng `mode = \"{instead}\"` (ổ rời) hoặc bỏ `unattended = true`"
            ),
        )
    };
    // Khóa không thuộc chế độ đã chọn: báo thay vì lặng lẽ bỏ qua.
    let unused = |key: &str, mode: &str| {
        plain(
            path,
            format!("`{key}` chỉ dùng với `mode = \"{mode}\"`; bỏ khóa này hoặc đổi mode"),
        )
    };
    let job = match role {
        Role::Source => {
            let s = m
                .source
                .ok_or_else(|| plain(path, "thiếu bảng `[source]` cho máy cũ"))?;
            let mode = s
                .mode
                .ok_or_else(|| plain(path, "thiếu `source.mode` (\"export\" hoặc \"send\")"))?;
            let users = users(path, s.users)?;
            let to = required(path, s.to, "source.to")?;
            match mode {
                SourceMode::Export => {
                    if base.is_some() {
                        return Err(unused(keys[1], "send"));
                    }
                    if presync && base_dir.is_some() {
                        return Err(plain(
                            path,
                            format!(
                                "`{}` và `transfer.base_dir` không dùng cùng nhau: bản gửi trước luôn là bản đầy \
                                 đủ. Bỏ một trong hai",
                                keys[0]
                            ),
                        ));
                    }
                    if s.retry_minutes.is_some() {
                        return Err(unused("source.retry_minutes", "send"));
                    }
                    if s.resume.as_deref().is_some_and(|r| !r.trim().is_empty()) {
                        return Err(unused("source.resume", "send"));
                    }
                    Job::Export {
                        to: PathBuf::from(to),
                        users,
                        mode: ExportMode {
                            base_dir: base_dir.map(|d| PathBuf::from(d.trim())),
                            presync,
                        },
                    }
                }
                SourceMode::Send => {
                    if base_dir.is_some() {
                        return Err(unused("transfer.base_dir", "export"));
                    }
                    if unattended {
                        return Err(network("send", "export"));
                    }
                    let minutes = s.retry_minutes.unwrap_or(10);
                    if minutes > MAX_RETRY_MINUTES {
                        return Err(plain(
                            path,
                            format!("`source.retry_minutes` tối đa {MAX_RETRY_MINUTES}"),
                        ));
                    }
                    let resume = package_id(path, s.resume, "source.resume")?;
                    let mode = send_mode(path, presync, base, keys, &package, resume.as_deref())?;
                    Job::Send {
                        to,
                        users,
                        retry: Duration::from_secs(minutes * 60),
                        resume,
                        mode,
                    }
                }
            }
        }
        Role::Target => {
            // `[transfer]` dùng chung như `[package]`: máy mới bỏ qua. Cờ dòng lệnh thì không: người gõ nhầm máy.
            if from_cli {
                return Err(plain(
                    path,
                    "--presync và --base chỉ dùng ở máy cũ (`role = \"source\"`)",
                ));
            }
            let t = m
                .target
                .ok_or_else(|| plain(path, "thiếu bảng `[target]` cho máy mới"))?;
            let mode = t
                .mode
                .ok_or_else(|| plain(path, "thiếu `target.mode` (\"import\" hoặc \"receive\")"))?;
            let mut maps = Vec::new();
            for (old, new) in t.user_map.unwrap_or_default() {
                if old.trim().is_empty() || new.trim().is_empty() {
                    return Err(plain(
                        path,
                        "`target.user_map` có tên user để trống; dạng đúng: usercu = \"usermoi\"",
                    ));
                }
                maps.push((old.trim().to_string(), new.trim().to_string()));
            }
            let opts = ApplyOpts {
                maps,
                on_conflict: match t.on_conflict.unwrap_or(Conflict::KeepBoth) {
                    Conflict::KeepBoth => ConflictPolicy::KeepBoth,
                    Conflict::Overwrite => ConflictPolicy::Overwrite,
                    Conflict::Skip => ConflictPolicy::Skip,
                },
                // Chạy không người: file cấu hình là sự đồng ý chép (ADR 0017 mục 4).
                yes: unattended,
                // `run --dry-run` đặt sau khi đọc cấu hình.
                dry_run: false,
            };
            match mode {
                TargetMode::Import => {
                    if t.port.is_some() {
                        return Err(unused("target.port", "receive"));
                    }
                    Job::Import {
                        from: PathBuf::from(required(path, t.from, "target.from")?),
                        package: package_id(path, t.package, "target.package")?,
                        opts,
                    }
                }
                TargetMode::Receive => {
                    if unattended {
                        return Err(network("receive", "import"));
                    }
                    if t.from.is_some() {
                        return Err(unused("target.from", "import"));
                    }
                    if t.package.as_deref().is_some_and(|p| !p.trim().is_empty()) {
                        return Err(unused("target.package", "import"));
                    }
                    let port = t.port.unwrap_or(DEFAULT_PORT);
                    if port == 0 {
                        return Err(plain(path, "`target.port` phải từ 1 tới 65535"));
                    }
                    Job::Receive { port, opts }
                }
            }
        }
    };
    let report_dir = match role {
        // Máy cũ chỉ đọc: báo cáo nằm trong thư mục gói (Lead-P6, quyết định 5).
        Role::Source => None,
        Role::Target => m
            .report
            .and_then(|r| r.dir)
            .filter(|d| !d.trim().is_empty())
            .map(PathBuf::from),
    };
    Ok(RunConfig {
        role,
        unattended,
        job,
        report_dir,
        package,
    })
}

/// Gửi trước / gửi tăng dần của `send` (ADR 0017 mục 5): kiểm như cờ `send --presync`/`--base`, khi đọc cấu hình,
/// trước khi nối mạng. Mọi lỗi mã 2, không trích giá trị.
fn send_mode(
    path: &Path,
    presync: bool,
    base: Option<String>,
    keys: [&str; 2],
    package: &PackageOpts,
    resume: Option<&str>,
) -> Result<SendMode, ConfigError> {
    let [p, b] = keys;
    if presync && base.is_some() {
        return Err(plain(
            path,
            format!(
                "`{p}` và `{b}` không dùng cùng nhau: bản gửi trước luôn là bản đầy đủ. Bỏ một trong hai"
            ),
        ));
    }
    if (presync || base.is_some()) && !package.encrypt {
        return Err(plain(
            path,
            format!("`{p}` và `{b}` chỉ dùng được với gói mã hóa; bỏ `package.encrypt = false`"),
        ));
    }
    let base = match base {
        None => None,
        Some(id) => {
            let id = id.trim().to_string();
            tos_transport::file::check_package_id(&id)
                .map_err(|_| plain(path, format!("`{b}` không phải mã gói hợp lệ")))?;
            if resume.is_some_and(|r| r.eq_ignore_ascii_case(&id)) {
                return Err(plain(
                    path,
                    format!("`{b}` phải là mã của bản gửi trước, không được trùng `source.resume`"),
                ));
            }
            Some(id)
        }
    };
    Ok(SendMode { base, presync })
}

fn required(path: &Path, v: Option<String>, key: &str) -> Result<String, ConfigError> {
    v.filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .ok_or_else(|| plain(path, format!("thiếu `{key}` hoặc để trống")))
}

/// Mã gói tùy chọn: chuỗi rỗng = không ghi.
fn package_id(path: &Path, v: Option<String>, key: &str) -> Result<Option<String>, ConfigError> {
    let Some(id) = v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    tos_transport::file::check_package_id(&id)
        .map_err(|_| plain(path, format!("`{key}` không phải mã gói hợp lệ")))?;
    Ok(Some(id))
}

fn users(path: &Path, v: Option<Vec<String>>) -> Result<Vec<String>, ConfigError> {
    let v = v.unwrap_or_default();
    if v.iter().any(|u| u.trim().is_empty()) {
        return Err(plain(path, "`source.users` có tên user để trống"));
    }
    Ok(v.into_iter().map(|u| u.trim().to_string()).collect())
}

fn plain(path: &Path, msg: impl Into<String>) -> ConfigError {
    ConfigError {
        file: path.to_path_buf(),
        pos: None,
        msg: msg.into(),
    }
}

fn at(path: &Path, src: &str, offset: usize, msg: impl Into<String>) -> ConfigError {
    ConfigError {
        file: path.to_path_buf(),
        pos: Some(line_col(src, offset)),
        msg: msg.into(),
    }
}

/// (dòng, cột) của vị trí byte `offset`, đếm từ 1; cột đếm theo ký tự.
fn line_col(src: &str, offset: usize) -> (usize, usize) {
    let mut off = offset.min(src.len());
    while !src.is_char_boundary(off) {
        off -= 1;
    }
    let before = &src[..off];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    (line, src[line_start..off].chars().count() + 1)
}

/// Tên khóa chỉ gồm chữ ASCII, số, `_`, `-`, `.`: tên khóa của định dạng, không phải dữ liệu.
fn is_key_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Tên trong "unknown field `x`" của serde.
fn unknown_field(msg: &str) -> Option<&str> {
    let rest = msg.strip_prefix("unknown field `")?;
    rest.split('`').next().filter(|k| is_key_name(k))
}

/// Đường dẫn khóa đầy đủ (`target.on_conflict`) ở vị trí lỗi, chỉ khi đọc ra được tên khóa thuần.
fn key_path(src: &str, offset: usize, field: Option<&str>) -> Option<String> {
    let (line_no, _) = line_col(src, offset);
    let lines: Vec<&str> = src.lines().collect();
    let line = lines.get(line_no - 1)?.trim();
    if let Some(h) = header(line) {
        return is_key_name(&h).then_some(h);
    }
    let key = match field {
        Some(f) => f.to_string(),
        None => {
            let (k, _) = line.split_once('=')?;
            k.trim().to_string()
        }
    };
    if !is_key_name(&key) {
        return None;
    }
    let section = lines[..line_no - 1]
        .iter()
        .rev()
        .find_map(|l| header(l.trim()));
    // Khóa trong `user_map` là tên user (dữ liệu), không in ra.
    if section.as_deref() == Some("target.user_map") {
        return Some("target.user_map".into());
    }
    if key.starts_with("user_map") || key.starts_with("target.user_map") {
        return None;
    }
    Some(match section {
        Some(s) if is_key_name(&s) => format!("{s}.{key}"),
        Some(_) => return None,
        None => key,
    })
}

/// `[a.b]` hoặc `[[a.b]]` → `a.b`.
fn header(line: &str) -> Option<String> {
    let line = line.split('#').next()?.trim();
    let inner = line.strip_prefix('[')?.strip_suffix(']')?;
    let inner = inner
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(inner);
    Some(
        inner
            .split('.')
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Thông báo tiếng Việt theo loại lỗi của serde/TOML; không chép giá trị từ `msg`.
fn describe(msg: &str, key: Option<&str>) -> String {
    let k = key.map_or_else(|| "ở đây".to_string(), |k| format!("`{k}`"));
    if msg.starts_with("unknown field") {
        format!("khóa lạ {k}: kiểm lại chính tả, so với mẫu trong thư mục templates")
    } else if msg.starts_with("unknown variant") {
        // Danh sách cố định theo khóa: không đọc từ `msg` (có chứa giá trị người dùng ghi).
        let allowed = match key {
            Some("role") => "source, target",
            Some("source.mode") => "export, send",
            Some("target.mode") => "import, receive",
            Some("target.on_conflict") => "keep-both, overwrite, skip",
            _ => return format!("giá trị của khóa {k} không hợp lệ"),
        };
        format!("giá trị của khóa {k} không hợp lệ; dùng một trong: {allowed}")
    } else if msg.starts_with("invalid type") {
        // Phần "expected ..." của serde nằm cuối; chỉ dùng để chọn câu cố định.
        let expected = msg.rsplit_once("expected").map_or("", |(_, e)| e);
        let need = if expected.contains("bool") {
            "true hoặc false"
        } else if expected.contains("string") {
            "chuỗi trong dấu nháy, ví dụ 'E:\\'"
        } else if ["integer", "u16", "u64", "i64"]
            .iter()
            .any(|t| expected.contains(t))
        {
            "số nguyên"
        } else if expected.contains("sequence") {
            "danh sách, ví dụ [\"an\", \"binh\"]"
        } else if expected.contains("map") || expected.contains("struct") {
            "bảng"
        } else {
            "kiểu khác"
        };
        format!("giá trị của khóa {k} sai kiểu; cần {need}")
    } else if msg.starts_with("invalid value") {
        format!("giá trị của khóa {k} nằm ngoài phạm vi cho phép")
    } else if msg.contains("duplicate") {
        format!("khóa {k} được ghi hai lần")
    } else {
        "sai cú pháp TOML ở dòng này: kiểm lại dấu nháy quanh giá trị, dấu = giữa khóa và giá trị, \
         và dấu ngoặc của tên bảng như [target]"
            .to_string()
    }
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
