//! Máy mới: đọc gói → kiểm tra trước (ánh xạ user, chỗ trống, quyền) → áp có journal → báo cáo.
//! Hoàn tác (`rollback`) hoặc giữ kết quả (`accept`).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tos_core::received::net::{NotUsable, not_held_elsewhere, package_dir, use_base};
use tos_core::received::{
    Apply, BaseLock, DriveError, Kept, Load, NoApply, NoDrive, NoOpen, PackageState, ReceivedStore,
    Removal, Via, already_applied,
};
use tos_core::win::{WinFs, WinProbe, WinProfiles, WinSleep, detect_target};
use tos_core::{
    AwakeGuard, FileApplier, FileJournal, Job, ProfileApplier, TargetMachine, fmt_bytes,
};
use tos_model::{
    Applier, ConflictPolicy, Item, ItemKind, ItemResult, ItemStatus, JournalAction, JournalEntry,
    ManualTask, Plan, Report, UserMapping,
};
use tos_package::{Completeness, Encryption, PackageReader, Pin, UnlockError, Unlocked};
use tos_transport::{FileSource, NetReceiver};

use crate::{
    EXIT_BAD_PACKAGE, EXIT_BLOCKED, EXIT_DECLINED, EXIT_ERROR, EXIT_PARTIAL, Env, fail, same_name,
    settings, short_name, unix_now,
};

/// Tốc độ ghi đĩa ước lượng khi áp (gói đã nằm trên máy mới hoặc ổ rời).
const APPLY_BYTES_PER_SEC: u64 = 100 * 1024 * 1024;
/// Mã gói của lần chuyển đang mở trong thư mục journal.
const PACKAGE_MARKER: &str = "package.txt";

#[derive(Clone, Debug, Default)]
pub struct ApplyOpts {
    /// `(user cũ, user mới)`; user không ghi thì sang tài khoản cùng tên.
    pub maps: Vec<(String, String)>,
    pub on_conflict: ConflictPolicy,
    /// Không hỏi lại trước khi chép.
    pub yes: bool,
    /// Chạy thử (`run --dry-run`, ADR 0017): đọc gói và kiểm tra trước rồi dừng; không tạo
    /// journal, không ghi gì lên máy này (nhật ký chỉ ra màn hình). Chỉ dùng với `import`.
    pub dry_run: bool,
}

/// `import --from <thư mục>`: thư mục gói, hoặc thư mục chứa đúng một gói (`--package` để chọn).
pub fn import(env: &mut Env, from: &Path, package: Option<&str>, opts: &ApplyOpts) -> Result<()> {
    if opts.dry_run {
        (env.log)(None);
    } else {
        env.enter_data_dir()?;
    }
    let (root, id) = find_package(from, package)?;
    let source = FileSource::open(&root, &id).with_context(|| format!("mở gói {id}"))?;
    // Gói đã nhận qua mạng (`import --from "<incoming>\<mã>"` sau khi `receive` dừng): đường gói đã nhận, kể cả gói
    // tăng dần. Gói ở chỗ khác (ổ rời, P6-3 (a2)): gói nền (nếu có) nằm cạnh gói; `state.json` mục `via = drive` ghi
    // lúc áp; không bao giờ bị dọn.
    let state = match received_here(env, &root, &id) {
        Here::Drive => {
            return apply(
                env,
                &id,
                source,
                Base::Beside(root),
                Track::Drive,
                opts,
                Origin::Import,
            )
            .map(drop);
        }
        Here::Unknown => {
            return Err(fail(
                EXIT_BAD_PACKAGE,
                format!(
                    "gói {id} trong thư mục nhận qua mạng của máy này không có trạng thái nhận đọc được; nhận lại gói. Chưa thay đổi gì"
                ),
            ));
        }
        Here::Received(s) => s,
    };
    if state.removed_unix.is_some() {
        return Err(fail(EXIT_BAD_PACKAGE, removed_line(&id)));
    }
    let base = incremental_base(env, &id, &state)?;
    apply(
        env,
        &id,
        source,
        Base::received(base),
        Track::Received,
        opts,
        Origin::Import,
    )
    .map(drop)
}

/// Gói `root\<id>` của `import` nằm đâu.
enum Here {
    /// Không phải `incoming` của máy này: ổ rời, thư mục chép tay.
    Drive,
    /// `incoming\<id>` của máy này, có `state.json` nhận qua mạng.
    Received(PackageState),
    /// `incoming\<id>` mà `state.json` không có, hỏng hay không phải nhận qua mạng (lần nhận ghi trạng thái lỗi): gói
    /// không mở được, như agent `Unlock`; không coi là gói ổ rời (không ghi mục `drive` cho gói trong `incoming`).
    Unknown,
}

/// Thư mục gói `root\<id>` có thật sự là `incoming\<id>` của máy này không (so đường dẫn đã chuẩn hóa), và
/// `state.json` của nó.
fn received_here(env: &Env, root: &Path, id: &str) -> Here {
    let incoming = env.incoming_dir();
    let same = matches!(
        (fs::canonicalize(root), fs::canonicalize(&incoming)),
        (Ok(a), Ok(b)) if a == b
    );
    if !same {
        return Here::Drive;
    }
    if package_dir(&incoming, id).is_none() {
        return Here::Unknown;
    }
    match ReceivedStore::new(&env.data_dir).read(id) {
        Load::Found(s) if s.via == Via::Network => Here::Received(s),
        _ => Here::Unknown,
    }
}

/// Gói nền của gói đang áp.
pub enum Base {
    /// Gói nhận qua mạng không có `state.base`: gói đầy đủ (manifest có `base` thì mở báo thiếu gói nền).
    None,
    /// Gói tăng dần nhận qua mạng: mã và nguồn gói nền trong `incoming`, đã kiểm ([`incremental_base`]).
    Received(String, FileSource),
    /// Gói ổ rời trong thư mục này: gói nền (nếu manifest đã xác thực có `base`) là thư mục cạnh gói
    /// ([`tos_core::import_base::find_base`]).
    Beside(PathBuf),
}

impl Base {
    fn received(base: Option<(String, FileSource)>) -> Self {
        base.map_or(Self::None, |(b, s)| Self::Received(b, s))
    }
}

/// `state.json` của lần áp (ADR 0016 mục 5, P6-3 (a2) phương án A).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Track {
    /// Gói trong `incoming` có `state.json` nhận qua mạng: `applying`/`applied`, áp xong không lỗi thì dọn.
    Received,
    /// Gói ổ rời: mục `via = drive` ([`ReceivedStore::begin_drive_apply`]); không bao giờ dọn.
    Drive,
}

/// Gói `id` đã được dọn sau khi áp.
fn removed_line(id: &str) -> String {
    format!("gói {id} đã được dọn khỏi máy này sau khi áp; không mở lại được")
}

/// Gói nền của gói tăng dần đã nhận qua mạng (`state.base`), kiểm như agent `Unlock` trước khi hỏi mật khẩu
/// (ADR 0016 mục 4–5): `state.json` gói nền đọc được (không → 9), chưa áp (không → 2), chưa dọn, nhận qua mạng, không
/// tăng dần, còn thư mục (không → 9); rồi băm lại mọi khối của gói và mọi khối nền được mượn (`check_complete_with_base`,
/// lỗi → 9); chế độ mã hóa trên ổ khác lúc nhận → 9. Gói không tăng dần → `None`.
fn incremental_base(
    env: &Env,
    id: &str,
    state: &PackageState,
) -> Result<Option<(String, FileSource)>> {
    let Some(base) = state.base.clone() else {
        return Ok(None);
    };
    let incoming = env.incoming_dir();
    let store = ReceivedStore::new(&env.data_dir);
    let missing = || {
        fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id}: máy này không còn gói nền {base} nhận qua mạng"),
        )
    };
    let bs = store.read(&base).found().ok_or_else(missing)?;
    // Gói nền đã bị gói tăng dần khác dùng làm nền (áp chồng sẽ trộn lẫn, ADR 0016 mục 5): hoàn tác không giúp gì.
    if store.consumed_as_base_by_other(&base, Some(id)) {
        return Err(fail(
            crate::EXIT_USAGE,
            format!(
                "gói {id}: gói nền {base} đã làm nền cho một gói tăng dần khác đã áp trên máy này; áp chồng sẽ trộn lẫn. Gửi lại bản đầy đủ từ máy cũ"
            ),
        ));
    }
    if !bs.apply.not_applied() {
        return Err(fail(
            crate::EXIT_USAGE,
            format!(
                "gói {id}: gói nền {base} đã được áp trên máy này; hoàn tác lần áp đó (tos-cli rollback) rồi nhận lại"
            ),
        ));
    }
    if bs.removed_unix.is_some() {
        return Err(fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id}: gói nền {base} đã được dọn khỏi máy này"),
        ));
    }
    if bs.via != Via::Network || bs.base.is_some() || package_dir(&incoming, &base).is_none() {
        return Err(missing());
    }
    let open = |p: &str| FileSource::open(&incoming, p).map_err(|_| missing());
    let complete = tos_package::check_complete_with_base(&mut open(id)?, &mut open(&base)?, id)
        .map_err(|e| fail(EXIT_BAD_PACKAGE, format!("gói {id} chưa đủ hoặc hỏng: {e}")))?;
    if (complete == Completeness::ReceivedUnverified) != state.encrypted {
        return Err(fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id}: gói trên ổ đã bị thay sau khi nhận; nhận lại gói"),
        ));
    }
    let src = open(&base)?;
    Ok(Some((base, src)))
}

/// Gói đến từ đâu: `import` hỏi rõ trước khi nhập gói không mã hóa (ADR 0015 mục 7); `receive` đã cảnh báo gói rõ
/// sau khi nhận.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Import,
    Receive,
}

/// Câu hỏi trước khi nhập gói không mã hóa (ADR 0015 mục 7).
pub const ASK_PLAIN_PACKAGE: &str = "Gói này KHÔNG mã hóa, vẫn nhập?";

/// Mở gói: gói mã hóa → hỏi/đọc mật khẩu ([`crate::secret::Secrets::unlock`]); gói rõ → `require_encrypted` hoặc
/// chạy không người thì từ chối (mã 9, không hỏi), `import` có người thì hỏi. `encryption` chỉ để biết có phải hỏi
/// mật khẩu: gói bị tráo sau lần đọc này thì mở khóa/đọc từ chối. Mọi đường đọc lại gói bằng hàm `*_pinned` theo dấu
/// (`Pin`) của đúng bản đã mở khóa (hợp đồng P6-3 (a2)): gói bị tráo giữa mở khóa và đọc → mã 9.
///
/// Gói ổ rời ([`Base::Beside`]): gói tăng dần → gói nền tìm cạnh gói theo mã trong manifest đã xác thực, rồi băm lại mọi
/// khối của gói và mọi khối nền được mượn (`check_complete_with_base_pinned`) trước khi đọc. Trả kèm mã gói nền theo
/// manifest đã xác thực (hay theo `state.base` với gói nhận qua mạng; bên gọi đối chiếu hai chiều).
fn open_package(
    env: &mut Env,
    id: &str,
    mut source: FileSource,
    base: Base,
    origin: Origin,
    dry_run: bool,
) -> Result<(
    tos_model::Manifest,
    PackageReader<FileSource>,
    Option<String>,
)> {
    match tos_package::encryption(&mut source).context("đọc gói")? {
        Encryption::Encrypted { .. } => {
            let (opened, base_id) = match base {
                Base::None => {
                    let (key, pin) = env.secrets.unlock(&mut env.warn, id, |p| {
                        tos_package::unlock_pinned(&mut source, p)
                    })?;
                    println!("Gói {id} đã mã hóa; mật khẩu đúng.");
                    (
                        PackageReader::open_encrypted_pinned(source, &key, &pin),
                        None,
                    )
                }
                // Gói tăng dần: một mật khẩu mở cả gói nền (ADR 0016 mục 4, Argon2 hai lần).
                Base::Received(b, mut bs) => {
                    let keys = env.secrets.unlock(&mut env.warn, id, |p| {
                        tos_package::unlock_with_base(&mut source, &mut bs, p)
                    })?;
                    println!("Gói {id} (gói tăng dần) đã mã hóa; mật khẩu đúng.");
                    let r = PackageReader::open_encrypted_with_base_pinned(
                        source,
                        &keys.key,
                        bs,
                        &keys.base_key,
                        &keys.pin,
                    );
                    (r, Some(b))
                }
                // Ổ rời: chưa biết gói đầy đủ hay tăng dần trước khi giải mã manifest (Argon2 lần một).
                Base::Beside(root) => {
                    let got = env.secrets.unlock(&mut env.warn, id, |p| {
                        tos_package::unlock_find_base(&mut source, p, |r| {
                            tos_core::import_base::find_base(&root, None, &r.package_id)
                        })
                    })?;
                    match got {
                        Unlocked::Full { key, pin } => {
                            println!("Gói {id} đã mã hóa; mật khẩu đúng.");
                            (
                                PackageReader::open_encrypted_pinned(source, &key, &pin),
                                None,
                            )
                        }
                        Unlocked::Incremental { keys, base_source } => {
                            let b = pinned_base(&keys.pin);
                            println!(
                                "Gói {id} (gói tăng dần trên gói nền {b}) đã mã hóa; mật khẩu đúng."
                            );
                            check_beside(&root, id, &b, &keys.pin)?;
                            let r = PackageReader::open_encrypted_with_base_pinned(
                                source,
                                &keys.key,
                                base_source,
                                &keys.base_key,
                                &keys.pin,
                            );
                            (r, Some(b))
                        }
                    }
                }
            };
            let (m, r) = opened.map_err(|e| read_error(id, e))?;
            Ok((m, r, base_id))
        }
        Encryption::Plain => {
            env.secrets.check_sources()?;
            if env.secrets.require_encrypted {
                return Err(fail(
                    EXIT_BAD_PACKAGE,
                    format!(
                        "gói {id} KHÔNG mã hóa nhưng cấu hình đòi gói mã hóa (`require_encrypted = true`); không nhập"
                    ),
                ));
            }
            if env.secrets.unattended {
                return Err(fail(
                    EXIT_BAD_PACKAGE,
                    format!(
                        "gói {id} KHÔNG mã hóa. Khi chạy tự động, tos-cli chỉ nhập gói đã mã hóa; muốn nhập gói \
                         này, hãy chạy lại bằng tay (bỏ --non-interactive và `unattended = true`)"
                    ),
                ));
            }
            // Chạy thử không ghi gì: không hỏi (ADR 0017 mục 1), chỉ in để người dùng biết lần chạy thật sẽ hỏi.
            if dry_run {
                println!("Gói {id} KHÔNG mã hóa; lần chạy thật sẽ hỏi trước khi nhập.");
            } else if origin == Origin::Import && !env.ask(ASK_PLAIN_PACKAGE) {
                return Err(fail(
                    EXIT_DECLINED,
                    "không nhập gói không mã hóa; chưa thay đổi gì trên máy này",
                ));
            }
            let pin = tos_package::plain_pin(&mut source).map_err(|e| read_error(id, e))?;
            let (opened, base_id) = match (base, pin.base.is_some()) {
                (Base::Received(b, bs), _) => (
                    PackageReader::open_with_base_pinned(source, bs, &pin),
                    Some(b),
                ),
                (Base::Beside(root), true) => {
                    let b = pinned_base(&pin);
                    let bs = tos_core::import_base::find_base(&root, None, &b)
                        .map_err(|e| unlock_base_error(id, e))?;
                    check_beside(&root, id, &b, &pin)?;
                    (
                        PackageReader::open_with_base_pinned(source, bs, &pin),
                        Some(b),
                    )
                }
                (Base::None | Base::Beside(_), _) => {
                    (PackageReader::open_pinned(source, &pin), None)
                }
            };
            let (m, r) = opened.map_err(|e| read_error(id, e))?;
            Ok((m, r, base_id))
        }
    }
}

/// Mã gói nền theo dấu của gói tăng dần đã mở (`pin.base`, đã kiểm hợp lệ ở `find_base`).
fn pinned_base(pin: &Pin) -> String {
    pin.base
        .as_ref()
        .map(|r| r.package_id.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Gói tăng dần ổ rời `root\<id>`, gói nền `root\<base>`: băm lại mọi khối của gói và mọi khối nền được mượn, đối chiếu
/// dấu của bản đã mở, **trước** khi đọc hay áp (ADR 0016 mục 4). Lỗi → mã 9, câu cố định.
fn check_beside(root: &Path, id: &str, base: &str, pin: &Pin) -> Result<()> {
    let mut src = FileSource::open(root, id).with_context(|| format!("mở gói {id}"))?;
    let mut bs =
        tos_core::import_base::find_base(root, None, base).map_err(|e| unlock_base_error(id, e))?;
    tos_package::check_complete_with_base_pinned(&mut src, &mut bs, id, pin).map_err(|e| {
        fail(
            EXIT_BAD_PACKAGE,
            tos_core::import_base::read_error_line(id, &e),
        )
    })?;
    Ok(())
}

/// Lỗi tìm gói nền cạnh gói (gói rõ): như lỗi mở khóa, mã 9.
fn unlock_base_error(id: &str, e: UnlockError) -> anyhow::Error {
    match e {
        UnlockError::BaseMissing(why) | UnlockError::BaseMismatch(why) => {
            fail(EXIT_BAD_PACKAGE, format!("gói {id}: {why}"))
        }
        _ => fail(EXIT_BAD_PACKAGE, format!("gói {id}: không mở được gói nền")),
    }
}

/// Lỗi đọc gói: thiếu hay sai gói nền (ADR 0016) → 9 kèm hướng dẫn; lỗi nhập/xuất → 1, chỉ loại lỗi; còn lại (gói
/// hỏng, gói đổi sau khi mở khóa) → 9, câu cố định. Không chuyển tiếp câu của `ModelError`: lỗi kiểm manifest/index
/// có thể chép tên luồng hay đường dẫn mục đọc từ file gói (Codex, PR 3b; như #180).
fn read_error(id: &str, e: tos_model::ModelError) -> anyhow::Error {
    match e {
        tos_model::ModelError::BaseMissing(why) | tos_model::ModelError::BaseMismatch(why) => fail(
            EXIT_BAD_PACKAGE,
            format!(
                "gói {id}: {why}. Gói tăng dần cần gói nền của nó: nhận qua mạng (`tos-cli receive`), hoặc chép gói nền \
                 vào cùng thư mục với gói tăng dần trên ổ rời"
            ),
        ),
        e @ tos_model::ModelError::Io(_) => {
            fail(EXIT_ERROR, tos_core::import_base::read_error_line(id, &e))
        }
        e => fail(
            EXIT_BAD_PACKAGE,
            tos_core::import_base::read_error_line(id, &e),
        ),
    }
}

fn find_package(from: &Path, package: Option<&str>) -> Result<(PathBuf, String)> {
    if let Some(id) = package {
        return Ok((from.to_path_buf(), id.to_string()));
    }
    let is_pkg = |d: &Path| d.join(tos_package::MANIFEST).is_file();
    if is_pkg(from)
        && let (Some(parent), Some(name)) =
            (from.parent(), from.file_name().and_then(|n| n.to_str()))
    {
        return Ok((parent.to_path_buf(), name.to_string()));
    }
    let mut found = Vec::new();
    let mut partial = false;
    for e in fs::read_dir(from)
        .with_context(|| format!("đọc {}", from.display()))?
        .flatten()
    {
        let d = e.path();
        let Some(name) = e.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_pkg(&d) {
            found.push(name);
        } else if d.join(tos_transport::file::RECEIVED_LOG).is_file() {
            partial = true;
        }
    }
    match &found[..] {
        [one] => Ok((from.to_path_buf(), one.clone())),
        [] if partial => Err(fail(
            EXIT_ERROR,
            format!(
                "gói trong {} chưa đóng xong; chạy lại `tos-cli export` trên máy cũ",
                from.display()
            ),
        )),
        [] => Err(fail(
            EXIT_ERROR,
            format!("không thấy gói nào trong {}", from.display()),
        )),
        many => Err(fail(
            EXIT_ERROR,
            format!(
                "{} có nhiều gói ({}); chọn một bằng --package <mã>",
                from.display(),
                many.join(", ")
            ),
        )),
    }
}

/// `receive`: nghe `addr`, ghép đôi (so mã 6 số), nhận gói vào `incoming\` rồi áp như `import`.
/// `ready(địa chỉ đang nghe)` được gọi trước khi chờ máy gửi (in địa chỉ cho người dùng).
/// Áp xong không lỗi thì xóa gói trong `incoming\` (hoàn tác dùng bản sao lưu của journal, không
/// cần gói); có lỗi thì giữ để chạy lại bằng `import`.
pub fn receive(
    env: &mut Env,
    addr: SocketAddr,
    opts: &ApplyOpts,
    ready: &mut dyn FnMut(SocketAddr),
) -> Result<()> {
    if opts.dry_run {
        // Nhận gói qua mạng là ghi lên máy này.
        return Err(fail(
            crate::EXIT_USAGE,
            "chạy thử (--dry-run) trên máy mới chỉ dùng với import từ ổ rời",
        ));
    }
    env.enter_data_dir()?;
    let incoming = env.incoming_dir();
    // Báo sớm, trước khi nhận cả gói qua mạng.
    if let Some((_, open)) = open_pending(env)? {
        return Err(fail(
            EXIT_BLOCKED,
            format!(
                "máy này còn một lần chuyển chưa xong (gói {open}). Chạy `tos-cli import --from \"{}\"` để làm tiếp, `tos-cli rollback` để hoàn tác hoặc `tos-cli accept` để giữ kết quả, rồi chạy lại",
                incoming.display()
            ),
        ));
    }
    // `incoming` có sẵn nhờ `enter_data_dir` (CP-7): không `create_dir_all` trên đường dữ liệu.
    let mut receiver = NetReceiver::bind(addr).with_context(|| format!("mở cổng {addr}"))?;
    // R-P1-9: thiếu chỗ (dưới 2 × cỡ gói máy cũ báo) thì từ chối trước khi nhận khối nào.
    let space_dir = incoming.clone();
    receiver.set_space_check(move |total| {
        let free = tos_win::disk::free_bytes_of(&space_dir).map_err(|e| e.to_string())?;
        tos_transport::net::space_check(total, free)
    });
    // Cùng hàm với agent (ADR 0015 mục 7, ADR 0016 mục 5–6): danh sách gói nền và `Fetch`/`Open { base }` (gói nền giữ
    // bằng khóa dùng `held.lock` tới khi ghi xong `state.json`), `open` (nhận đè gói đang áp/đã áp/đang làm nền bị chặn
    // trước khi ghi byte nào; chặn sau khi nhận xong, dưới, giữ làm lớp dự phòng), `prune`.
    let store = ReceivedStore::new(&env.data_dir);
    let held = Arc::new(Mutex::new(None));
    let held_lock: Arc<Mutex<Option<BaseLock>>> = Arc::new(Mutex::new(None));
    tos_core::received::net::wire(
        &mut receiver,
        store.clone(),
        &incoming,
        None,
        &held,
        &held_lock,
        |id, why| eprintln!("{}", open_refused_line(id, why)),
    );
    // R-P1-17: một phiên đứt mà máy này vẫn chờ kết nối khác.
    receiver.on_event(|ev| {
        if ev.peer {
            eprintln!("Kết nối với máy cũ kết thúc: {ev}. Đang chờ máy cũ kết nối lại...");
        }
    });
    let local = receiver.local_addr()?;
    // Gỡ luật khi rời hàm, kể cả khi lỗi hoặc Ctrl+C (`drop_on_cancel`).
    let _rule = if env.test.is_none() {
        match tos_win::firewall::InboundRule::allow_tcp(local.port()) {
            Ok(r) => Some(crate::drop_on_cancel(r)),
            Err(e) => {
                eprintln!(
                    "Cảnh báo: không mở được tường lửa cho cổng {} ({e}).\n\
                     Nếu máy cũ không kết nối được: mở Windows Security → Firewall & network protection → \
                     Allow an app through firewall, cho phép tos-cli.exe trên mạng Private, rồi chạy lại.",
                    local.port()
                );
                None
            }
        }
    } else {
        None
    };
    ready(local);
    let ask = &mut env.ask;
    let mut declined = false;
    let mut confirm = |code: &str| {
        let ok = ask(&format!(
            "Mã ghép đôi: {code}. Máy cũ có hiện đúng mã này không?"
        ));
        declined = !ok; // theo lần hỏi cuối: lỗi sau khi đã đồng ý lại không bị báo là "từ chối"
        ok
    };
    let served = receiver.serve(&incoming, &mut confirm);
    // Khóa dùng gói nền của lần nhận: giữ tới khi `state.json` của gói vừa nhận bền (`record_received`); lỗi thì nhả.
    let hold = held_lock.lock().unwrap_or_else(|p| p.into_inner()).take();
    let dir = match served {
        Ok(d) => d,
        Err(_) if declined => {
            return Err(fail(EXIT_DECLINED, "bạn chưa đồng ý mã ghép đôi; đã dừng"));
        }
        Err(e) => return Err(anyhow::Error::from(e).context("nhận dữ liệu")),
    };
    drop(_rule);
    let id = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("thư mục gói không hợp lệ")?
        .to_string();
    println!("Đã nhận đủ gói {id}.");
    // ADR 0016 mục 5: `state.json` bền trước khi áp; nhận lại cùng mã không đặt lại `apply`, gói đã/đang áp thì
    // không áp lại bản vừa nhận.
    let apply_state = match store.read(&id) {
        Load::Found(s) if !s.apply.not_applied() => {
            return Err(fail(EXIT_BLOCKED, already_applied(&id)));
        }
        Load::Corrupt => {
            return Err(fail(
                EXIT_BLOCKED,
                format!("không đọc được trạng thái gói {id} trên máy này; không áp bản vừa nhận"),
            ));
        }
        Load::Found(s) => s.apply,
        Load::Missing => Apply::None,
    };
    let encrypted = matches!(
        tos_package::encryption(&mut FileSource::open(&incoming, &id)?),
        Ok(Encryption::Encrypted { .. })
    );
    if !encrypted {
        // ADR 0015 mục 7 (b): gói rõ nhận qua mạng vẫn cảnh báo như cũ; gói mã hóa thì không.
        env.warn_unencrypted_package();
    }
    let state = PackageState {
        via: Via::Network,
        received_unix: unix_now(),
        encrypted,
        base: receiver.received_base().map(str::to_owned),
        apply: apply_state,
        opened: None,
        removed_unix: None,
    };
    store
        .record_received(&id, &state, &dir, &WinFs, hold)
        .with_context(|| format!("ghi trạng thái gói {id}"))?;
    // `apply` đổi `applying`/`applied` (chỉ khi đã có `state.json`), cả khi áp tiếp bằng `import`.
    let base = incremental_base(env, &id, &state)?;
    let outcome = apply(
        env,
        &id,
        FileSource::open(&incoming, &id)?,
        Base::received(base),
        Track::Received,
        opts,
        Origin::Receive,
    )
    .inspect_err(|e| {
        if crate::exit_code(e) == crate::EXIT_PASSWORD {
            eprintln!(
                "Gói vẫn nằm ở {}; có mật khẩu thì chạy `tos-cli import --from \"{}\"`.",
                dir.display(),
                dir.display()
            );
        }
    })?;
    if outcome == Outcome::Held {
        println!(
            "Máy này giữ bản gửi trước {id} ở {}, chưa chép gì. Đến ngày bàn giao, máy cũ gửi lại kèm --base {id}. Nếu \
             máy cũ hỏng, chạy `tos-cli import --from \"{}\"` để áp bản này.",
            dir.display(),
            dir.display()
        );
        return Ok(());
    }
    Ok(())
}

/// Câu cố định khi máy cũ gửi lại một gói bị chặn ở `open` (ADR 0016 mục 5), chỉ kèm mã gói.
pub fn open_refused_line(id: &str, why: NoOpen) -> String {
    match why {
        NoOpen::Applying => {
            format!("Máy cũ gửi lại gói {id} nhưng máy này đang áp gói đó; không nhận lại.")
        }
        NoOpen::Applied => format!(
            "Máy cũ gửi lại gói {id} nhưng máy này đã áp gói đó (hoặc không chắc là chưa áp); không nhận lại. \
             Muốn nhận lại thì hoàn tác lần áp đó (tos-cli rollback) rồi gửi lại."
        ),
        NoOpen::InUseAsBase => format!(
            "Máy cũ gửi lại gói {id} nhưng gói đó đang là gói nền của một gói tăng dần chưa áp trên máy này; \
             không nhận lại."
        ),
    }
}

/// Kết cục của [`apply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Đã chạy bước áp (hoặc chạy thử).
    Applied,
    /// `receive` nhận bản gửi trước (`presync`, ADR 0016 mục 5): giữ gói, không áp, không xóa.
    Held,
}

/// Áp một gói lên máy này. `id`: mã gói theo tên thư mục (đã kiểm), manifest phải khớp.
/// `base`: gói nền ([`Base`]). `track`: `state.json` của lần áp ([`Track`]): gói nhận qua mạng áp xong không mục nào lỗi
/// thì dọn gói và gói nền ([`ReceivedStore::remove_received`]); gói ổ rời ghi mục `via = drive`, không dọn gì.
pub fn apply(
    env: &mut Env,
    id: &str,
    source: FileSource,
    base: Base,
    track: Track,
    opts: &ApplyOpts,
    origin: Origin,
) -> Result<Outcome> {
    let received = track == Track::Received;
    let (manifest, mut reader, base_id) =
        open_package(env, id, source, base, origin, opts.dry_run)?;
    // Gói tăng dần: mã gói nền trong manifest đã xác thực phải khớp `state.base` (hai chiều, không phân biệt hoa
    // thường); gói không có `state.base` mà manifest có nền thì `open_package` đã từ chối (thiếu gói nền). Gói ổ rời:
    // mã gói nền lấy từ chính manifest đó.
    if !same_base(
        manifest.base.as_ref().map(|b| b.package_id.as_str()),
        base_id.as_deref(),
    ) {
        return Err(fail(
            EXIT_BAD_PACKAGE,
            format!(
                "gói {id}: gói nền trong gói khác gói nền đã nhận qua mạng; gói hỏng hoặc bị sửa"
            ),
        ));
    }
    // Manifest không tin cậy: mã gói được nối vào đường dẫn báo cáo và journal.
    tos_transport::file::check_package_id(&manifest.package_id)?;
    if manifest.package_id != id {
        return Err(fail(
            crate::EXIT_BAD_PACKAGE,
            format!(
                "gói {id} mang mã khác trong manifest ({}); gói hỏng hoặc bị sửa",
                manifest.package_id
            ),
        ));
    }
    // ADR 0016 mục 5: bản gửi trước nhận qua mạng chỉ được giữ, chờ ngày bàn giao (`presync` đọc từ manifest đã xác
    // thực). `import` (người dùng chủ động, ví dụ máy cũ hỏng) vẫn áp như gói thường.
    if origin == Origin::Receive && manifest.presync {
        println!(
            "Đã nhận bản gửi trước {id} từ máy {}; chưa chép gì.",
            manifest.source.hostname
        );
        return Ok(Outcome::Held);
    }
    println!(
        "Gói {} từ máy {} ({}), {} mục.",
        manifest.package_id,
        manifest.source.hostname,
        manifest.source.os_product,
        manifest.items.len()
    );
    for (old, _) in &opts.maps {
        if !manifest.users.iter().any(|u| same_name(old, &u.account)) {
            let have: Vec<_> = manifest.users.iter().map(|u| u.account.as_str()).collect();
            return Err(fail(
                EXIT_ERROR,
                format!("gói không có user \"{old}\" (có: {})", have.join(", ")),
            ));
        }
    }
    let user_map: Vec<UserMapping> = manifest
        .users
        .iter()
        .map(|u| UserMapping {
            source: u.sid.clone(),
            target_account: opts
                .maps
                .iter()
                .find(|(old, _)| same_name(old, &u.account))
                .map_or_else(
                    || short_name(&u.account).to_string(),
                    |(_, new)| new.clone(),
                ),
        })
        .collect();
    // Hai user cũ (vd. "PC\an" và "CORP\an") vào cùng một hồ sơ mới sẽ trộn file của nhau.
    for (i, a) in user_map.iter().enumerate() {
        if let Some(b) = user_map[i + 1..]
            .iter()
            .find(|b| same_name(&a.target_account, &b.target_account))
        {
            let name = |sid: &tos_model::Sid| {
                manifest
                    .users
                    .iter()
                    .find(|u| &u.sid == sid)
                    .map_or(sid.0.clone(), |u| u.account.clone())
            };
            return Err(fail(
                EXIT_BLOCKED,
                format!(
                    "{} và {} cùng vào tài khoản {} trên máy mới; chọn tài khoản riêng bằng --map <user cũ>=<user mới>",
                    name(&a.source),
                    name(&b.source),
                    a.target_account
                ),
            ));
        }
    }
    for m in &user_map {
        let src = manifest.users.iter().find(|u| u.sid == m.source);
        println!(
            "  {} → {}",
            src.map_or(m.source.0.as_str(), |u| u.account.as_str()),
            m.target_account
        );
    }

    // Chưa tạo thư mục journal: `detect_target` chỉ cần chữ ổ của nó; chạy thử không ghi gì.
    let journal_dir = env.journal_dir();
    let mut target = match &env.test {
        Some(t) => t.target.clone(),
        None => {
            let accounts: Vec<&str> = user_map.iter().map(|m| m.target_account.as_str()).collect();
            detect_target(&accounts, &journal_dir)?
        }
    };
    // Tài khoản đích chưa có hồ sơ: planner tính chỗ theo thư mục hồ sơ dự kiến (`profile_create`);
    // chỉ tạo hồ sơ thật sau khi kiểm tra trước đạt và người dùng đồng ý.
    let plan = Plan {
        package_id: manifest.package_id.clone(),
        selected: manifest.items.iter().map(|i| i.id).collect(),
        user_map,
        apps: vec![],
        on_conflict: opts.on_conflict,
    };
    if env.test.is_none() {
        // ADR 0010 mục 5: chỗ của font, hình nền, VPN theo thư mục thật của loại.
        tos_core::win::fill_setting_space(&mut target, &manifest, &plan);
    }
    let mut job = tos_core::plan_with(
        &manifest,
        &plan,
        &target,
        APPLY_BYTES_PER_SEC,
        Some(&WinProbe),
    );
    print_checks(&job);
    if !job.can_start() {
        return Err(fail(
            EXIT_BLOCKED,
            "kiểm tra trước không đạt; chưa thay đổi gì trên máy này",
        ));
    }
    // Marker journal đọc **trước khi** mở journal cho lần áp này: journal trống thì `open_journal` ghi mã gói này vào
    // marker, kiểm sau đó không còn thấy gói ổ rời áp trước (a2) (hợp đồng P6-3 (a2)). Chỉ tin marker khi journal có
    // bước: journal trống thì marker có thể của một lần áp bị từ chối trước khi đụng máy.
    let marker = FileJournal::has_steps_on_disk(&journal_dir)
        .then(|| fs::read_to_string(journal_dir.join(PACKAGE_MARKER)).ok())
        .flatten();
    let store = ReceivedStore::new(&env.data_dir);
    // Kiểm trước khi hỏi (chỉ đọc), kiểm lại sau khi ghi `applying`: trùng mã giữa hai đường, áp chồng.
    refuse_early(
        &store,
        id,
        base_id.as_deref(),
        track,
        marker.as_deref(),
        env,
    )?;
    if opts.dry_run {
        // Chỉ đọc: còn lần chuyển dở của gói khác thì lần chạy thật sẽ bị chặn (như `open_journal`).
        if let Some((_, open)) = open_pending(env)?
            && open != manifest.package_id
        {
            return Err(fail(
                EXIT_BLOCKED,
                format!(
                    "máy này còn một lần chuyển chưa xong (gói {open}). Chạy `tos-cli rollback` để hoàn tác hoặc `tos-cli accept` để giữ kết quả, rồi chạy lại"
                ),
            ));
        }
        println!(
            "Chạy thử xong: kiểm tra trước đạt, sẽ chép {} mục ({}), ước tính {} phút. Chưa ghi gì lên máy này.",
            job.items.len(),
            fmt_bytes(job.total_bytes),
            job.estimate_secs.div_ceil(60)
        );
        return Ok(Outcome::Applied);
    }
    // Trước khi hỏi và tạo hồ sơ: còn lần chuyển dở của gói khác thì dừng khi chưa đổi gì.
    let mut journal = open_journal(&journal_dir, &manifest.package_id)?;
    println!(
        "Sẽ chép {} mục ({}), ước tính {} phút.",
        job.items.len(),
        fmt_bytes(job.total_bytes),
        job.estimate_secs.div_ceil(60)
    );
    let manual = job
        .items
        .iter()
        .filter(|i| settings::is_manual(i, &job.ctx))
        .count();
    if manual > 0 {
        println!(
            "{manual} mục cài đặt của user sẽ thành việc làm tay: tos-cli chạy bằng admin, không áp \
             được vào phiên của user (danh sách in ở cuối và trong báo cáo)."
        );
    }
    // P4-3b: user đích đang đăng nhập → vẫn áp khóa registry của user, nhắc trước khi hỏi; không dừng tiến trình nào.
    let signed_in = tos_core::signed_in_warnings(&job.items, &job.ctx, &plan.user_map, |sid| {
        settings::signed_in(env, sid)
    });
    for w in signed_in {
        (env.warn)(&format!("Cảnh báo: {w}"));
    }
    if !job.create_profiles.is_empty() {
        println!("Hoàn tác sẽ xóa các hồ sơ tos-cli tạo cùng mọi thứ trong đó.");
    }
    if !opts.yes && !env.ask("Bắt đầu chép vào máy này?") {
        return Err(fail(EXIT_DECLINED, "đã hủy; chưa thay đổi gì trên máy này"));
    }
    // ADR 0016 mục 5: `state.json` của gói thành `applying` ngay trước khi đụng máy: sau khi đọc gói, kiểm tra, mở
    // journal (giữ khóa áp độc quyền, ADR 0018) và người dùng đồng ý. Gói nhận qua mạng: đổi `apply` của mục có sẵn.
    // Gói ổ rời (P6-3 (a2), phương án A): mục `via = drive`, tạo khi chưa có.
    let before = match track {
        Track::Received => {
            let before = store.read(id).found().map(|s| s.apply);
            store
                .set_apply(id, Apply::Applying, &WinFs)
                .with_context(|| format!("ghi trạng thái gói {id}"))?;
            before
        }
        Track::Drive => {
            match store.begin_drive_apply(id, base_id.as_deref(), reader.encrypted(), &WinFs) {
                Ok(b) => b,
                Err(DriveError::Refused(why)) => return Err(drive_refused(env, id, why)),
                Err(DriveError::Store(e)) => {
                    return Err(anyhow::Error::from(e).context(format!("ghi trạng thái gói {id}")));
                }
            }
        }
    };
    // `applying` đã bền, giờ mới ("ghi trước, đọc sau", ADR 0016 mục 5):
    // - gói đã nhận: thử khóa dọn của chính gói, nhả ngay; chương trình khác (agent, tos-cli khác) đang giữ nó làm gói
    //   nền cho một lần nhận → dừng (lần nhận đó lấy khóa sau thì đọc thấy `applying` và từ chối);
    // - kiểm đối xứng (P6-3 (a2)): gói tăng dần trên gói nền đã áp, gói đầy đủ đã làm nền → dừng; hai lần áp đua nhau
    //   (hai tiến trình) thì mỗi bên ghi `applying` của mình trước rồi mới đọc bên kia;
    // - gói tăng dần nhận qua mạng: lấy khóa dùng gói nền, giữ tới hết lần áp: bên dọn không xóa được gói nền đang áp
    //   dở. Gói ổ rời đọc gói nền trên ổ rời, không có gì để giữ.
    let restore = |err: anyhow::Error| -> anyhow::Error {
        let undone = match track {
            Track::Received => before.map_or(Ok(()), |a| store.set_apply(id, a, &WinFs).map(drop)),
            Track::Drive => store.undo_drive_apply(id, before, &WinFs),
        };
        match undone {
            Err(e) => err.context(format!(
                "không trả được trạng thái gói {id} về như cũ ({e}); gói có thể bị coi là đang áp"
            )),
            Ok(()) => err,
        }
    };
    if received && let Err(why) = not_held_elsewhere(&store, id) {
        return Err(restore(held_elsewhere(id, why)));
    }
    if let Some(why) = store.apply_refusal(id, base_id.as_deref(), marker.as_deref()) {
        return Err(restore(apply_refused(id, base_id.as_deref(), why)));
    }
    let _base_lock = match (&base_id, track) {
        (Some(b), Track::Received) => match use_base(&store, &env.incoming_dir(), id, b) {
            Ok(l) => Some(l),
            Err(why) => return Err(restore(base_unusable(id, b, why))),
        },
        _ => None,
    };
    if env.test.is_none() {
        tos_win::privilege::enable_backup_restore()?;
        // ADR 0013: hive user còn nạp từ lần trước bị chết giữa chừng.
        tos_core::win::unload_stale_hives();
        if !job.create_profiles.is_empty() {
            // Tạo trước, ghi `ProfileCreated` sau và chỉ khi vừa tạo thật (ADR 0009 mục 4).
            for user in &job.create_profiles {
                let dir = tos_core::create_profile_journaled(
                    &WinProfiles,
                    &mut journal,
                    &user.sid,
                    &user.account,
                )?;
                println!("Đã tạo hồ sơ {dir}.");
                if let Some(u) = target.users.iter_mut().find(|u| u.sid == user.sid) {
                    u.profile_dir = Some(dir);
                }
            }
            job = tos_core::plan_with(
                &manifest,
                &plan,
                &target,
                APPLY_BYTES_PER_SEC,
                Some(&WinProbe),
            );
        }
    }
    if !job.ready_to_apply() {
        print_checks(&job);
        return Err(fail(
            EXIT_BLOCKED,
            "kiểm tra lại sau khi tạo hồ sơ không đạt",
        ));
    }

    let fs_ops = WinFs;
    let applier = FileApplier::new(&fs_ops);
    let setting_appliers = settings::appliers(env);
    let _awake = AwakeGuard::new(&WinSleep)?;
    let started = unix_now();
    let mut results = Vec::with_capacity(job.items.len());
    let mut last = Instant::now();
    let stop_at = env.test.as_ref().and_then(|t| t.stop_after);
    let mut manual_items: Vec<&Item> = Vec::new();
    for (n, item) in job.items.iter().enumerate() {
        if stop_at == Some(n) {
            return Err(anyhow::anyhow!("test: dừng giữa lúc áp (mục {n})"));
        }
        let routed = match tos_core::app_apply::route(&job, item) {
            tos_core::app_apply::Route::Apply => None,
            tos_core::app_apply::Route::Done(r) => Some(r),
            // shortcut: tos-cli giữ `Plan.apps` rỗng và không đặt `run_id` (chốt C3), nên `route` không bao giờ hoãn; khi
            // CLI chọn được app thì nối `app_apply::run_apps` như agent.
            tos_core::app_apply::Route::Defer => Some(ItemResult {
                id: item.id,
                status: ItemStatus::Manual,
                message: Some(tos_core::tier_b::NOT_SUPPORTED.into()),
            }),
        };
        let r = if let Some(r) = routed {
            // Mục tầng B (ADR 0014; PR C3a): không gọi applier, không ghi journal. Không vào `manual_items` (việc làm tay
            // "đăng nhập tài khoản" của R-P2-11 không đúng với nó).
            r
        } else if settings::is_manual(item, &job.ctx) {
            // R-P2-11: không gọi applier, không ghi journal.
            manual_items.push(item);
            settings::manual_result(item)
        } else if matches!(item.kind, ItemKind::Setting(_) | ItemKind::RegistryKey(_)) {
            // Khóa registry của app (P4-3): `tos_win::regkey::RegistryApplier` trong cùng bảng.
            match setting_appliers.iter().find(|a| a.can_apply(&item.kind)) {
                // Mục có luồng (font, hình nền, VPN): dữ liệu đọc từ gói (ADR 0010 mục 5).
                Some(a) => match reader.item_data(item.id) {
                    Some(mut data) => a.apply(item, Some(&mut data), &job.ctx, &mut journal),
                    None => a.apply(item, None, &job.ctx, &mut journal),
                },
                None => ItemResult {
                    id: item.id,
                    status: ItemStatus::Failed,
                    message: Some("bản tos-cli này chưa áp được loại cài đặt này".into()),
                },
            }
        } else {
            match reader.item_data(item.id) {
                Some(mut data) => applier.apply(item, Some(&mut data), &job.ctx, &mut journal),
                None => applier.apply(item, None, &job.ctx, &mut journal),
            }
        };
        if r.status == ItemStatus::Failed {
            eprintln!(
                "Lỗi: mục {}: {}",
                item.id.0,
                r.message.as_deref().unwrap_or_default()
            );
        }
        results.push(r);
        if last.elapsed() >= Duration::from_secs(2) {
            last = Instant::now();
            println!("  {}/{} mục", n + 1, job.items.len());
        }
    }
    let mut manual_tasks = settings::manual_tasks(&manual_items, |owner| {
        owner
            .and_then(|o| plan.user_map.iter().find(|m| &m.source == o))
            .map_or_else(|| "của bạn".to_string(), |m| m.target_account.clone())
    });
    // P4-9: mục Outlook đã chép → mở lại .pst, tự điền, thêm lại tài khoản (không email/máy chủ).
    manual_tasks.extend(tos_core::outlook::manual_tasks(&job.items, &results));
    let report = Report {
        package_id: manifest.package_id.clone(),
        started_unix: started,
        finished_unix: unix_now(),
        results,
        manual_tasks,
        apps: vec![],
    };
    // Đã chạy hết các mục (kể cả lỗi từng mục): như agent, `applied` (hoàn tác thì `rolled_back`); cả mục ổ rời.
    if let Err(e) = store.set_apply(id, Apply::Applied, &fs_ops) {
        eprintln!("Cảnh báo: không ghi được trạng thái gói {id} ({e}).");
    }
    let report_dir = env.reports_dir().join(&manifest.package_id);
    tos_core::write_report(&report_dir, &report, &manifest)?;
    let failed = print_summary(&report);
    print_manual_tasks(&report.manual_tasks);
    drop(_base_lock);
    if received && failed == 0 {
        // Hoàn tác dùng bản sao lưu của journal, không cần gói.
        clean_received(&store, &env.incoming_dir(), id, base_id.as_deref());
    }
    println!(
        "Báo cáo: {}\nKiểm tra máy mới rồi chạy `tos-cli accept` để giữ kết quả, hoặc `tos-cli rollback` để hoàn tác.",
        report_dir.join("report.html").display()
    );
    if failed > 0 {
        return Err(fail(
            EXIT_PARTIAL,
            format!("{failed} mục không chép được (xem báo cáo)"),
        ));
    }
    Ok(Outcome::Applied)
}

/// Mã gói nền trong manifest và trong `state.json` cùng có hoặc cùng không, và trùng nhau (không phân biệt hoa thường).
fn same_base(in_manifest: Option<&str>, received: Option<&str>) -> bool {
    match (in_manifest, received) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// Kiểm chỉ đọc trước khi hỏi người dùng (và trước chạy thử): cùng điều kiện với lần kiểm sau khi ghi `applying`, để
/// người dùng không đồng ý rồi mới bị từ chối. Không thay cho lần kiểm sau (lần áp khác có thể xen vào giữa).
fn refuse_early(
    store: &ReceivedStore,
    id: &str,
    base: Option<&str>,
    track: Track,
    marker: Option<&str>,
    env: &Env,
) -> Result<()> {
    if track == Track::Drive {
        match store.read(id) {
            Load::Found(s) if s.via == Via::Network => {
                return Err(drive_refused(env, id, NoDrive::Network));
            }
            Load::Corrupt => return Err(drive_refused(env, id, NoDrive::Corrupt)),
            _ => {}
        }
    }
    match store.apply_refusal(id, base, marker) {
        Some(why) => Err(apply_refused(id, base, why)),
        None => Ok(()),
    }
}

/// Gói ổ rời trùng mã một gói nhận qua mạng, hay `state.json` của nó hỏng (P6-3 (a2)): mã 2, chưa thay đổi gì.
fn drive_refused(env: &Env, id: &str, why: NoDrive) -> anyhow::Error {
    match why {
        NoDrive::Network => fail(
            crate::EXIT_USAGE,
            format!(
                "gói {id} đã nhận qua mạng trên máy này; nhập từ thư mục nhận: tos-cli import --from \"{}\". Chưa thay đổi gì",
                env.incoming_dir().join(id.to_ascii_lowercase()).display()
            ),
        ),
        NoDrive::Corrupt => fail(
            crate::EXIT_USAGE,
            format!(
                "không đọc được trạng thái gói {id} trên máy này (coi như có thể đã áp); không áp lại. Chưa thay đổi gì"
            ),
        ),
    }
}

/// Kiểm đối xứng không qua ([`ReceivedStore::apply_refusal`]): mã 2, chưa thay đổi gì.
fn apply_refused(id: &str, base: Option<&str>, why: NoApply) -> anyhow::Error {
    let line = match (why, base) {
        (NoApply::BaseApplied, Some(b)) => format!(
            "gói {id}: gói nền {b} đã được áp, hoặc đã làm nền cho một gói tăng dần khác, trên máy này; áp chồng sẽ \
             trộn lẫn. Hoàn tác lần áp đó (tos-cli rollback), hoặc áp bản đầy đủ từ máy cũ. Chưa thay đổi gì"
        ),
        _ => format!(
            "gói {id} đã làm nền cho gói tăng dần đã áp trên máy này; áp chồng sẽ trộn lẫn. Chưa thay đổi gì"
        ),
    };
    fail(crate::EXIT_USAGE, line)
}

/// Gói đang áp bị chương trình khác giữ làm gói nền ([`not_held_elsewhere`]); chưa thay đổi gì trên máy.
fn held_elsewhere(id: &str, why: NotUsable) -> anyhow::Error {
    match why {
        NotUsable::Lock(e) => fail(EXIT_ERROR, format!("gói {id}: {e}; chưa thay đổi gì")),
        _ => fail(
            EXIT_BLOCKED,
            format!(
                "gói {id} đang bận: là gói nền của một lần nhận qua mạng ở chương trình khác trên máy này; chờ nhận xong rồi chạy lại. Chưa thay đổi gì"
            ),
        ),
    }
}

/// Lỗi khi lấy khóa dùng gói nền ([`use_base`]); chưa thay đổi gì trên máy.
fn base_unusable(id: &str, base: &str, why: NotUsable) -> anyhow::Error {
    match why {
        NotUsable::Busy => fail(
            EXIT_BLOCKED,
            format!(
                "gói nền {base} đang được dọn hoặc đang bận ở chương trình khác trên máy này; thử lại sau ít phút. Chưa thay đổi gì"
            ),
        ),
        NotUsable::Lock(e) => fail(EXIT_ERROR, format!("gói {id}: {e}; chưa thay đổi gì")),
        NotUsable::Applied => fail(
            crate::EXIT_USAGE,
            format!(
                "gói {id}: gói nền {base} đã được áp, hoặc đã làm nền cho một gói tăng dần khác, trên máy này; không áp được. Chưa thay đổi gì"
            ),
        ),
        NotUsable::Removed => fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id}: gói nền {base} đã được dọn khỏi máy này; chưa thay đổi gì"),
        ),
    }
}

/// Dọn gói vừa áp và gói nền của nó trong `incoming` qua [`ReceivedStore::remove_received`] (khóa dọn, dấu
/// `removed_unix`, xóa `manifest.json` trước), rồi dọn nốt gói đã có dấu mà thư mục còn (lần dọn trước dở).
fn clean_received(store: &ReceivedStore, incoming: &Path, id: &str, base: Option<&str>) {
    for p in std::iter::once(id).chain(base) {
        report_removal(p, remove_received(store, incoming, p));
    }
    for (p, s) in store.list() {
        if s.found().is_some_and(|s| s.removed_unix.is_some())
            && package_dir(incoming, &p).is_some()
        {
            report_removal(&p, remove_received(store, incoming, &p));
        }
    }
}

fn remove_received(store: &ReceivedStore, incoming: &Path, id: &str) -> Removal {
    match tos_transport::file::package_dir(incoming, id) {
        Ok(dir) => store.remove_received(id, &dir, &WinFs),
        Err(_) => Removal::Kept(Kept::NoState),
    }
}

fn report_removal(id: &str, r: Removal) {
    match r {
        Removal::Removed => println!("Đã xóa gói đã nhận {id}."),
        Removal::Partial(e) => eprintln!("Cảnh báo: xóa dở gói {id} ({e}); lần áp sau xóa tiếp."),
        Removal::Kept(Kept::InUse) => {
            println!("Giữ gói {id}: chương trình khác trên máy này đang dùng; lần áp sau dọn.")
        }
        Removal::Kept(Kept::BaseOfUnapplied) => {
            println!("Giữ gói nền {id}: còn gói tăng dần chưa áp dùng gói này.")
        }
        Removal::Kept(Kept::NoState) => {}
        Removal::Kept(Kept::Error(e)) => {
            eprintln!("Cảnh báo: không xóa được gói {id} ({e}); xóa tay khi không cần nữa.")
        }
    }
}

/// In kiểm tra trước theo mức (đã sắp sẵn: lỗi → cảnh báo → lưu ý → đạt).
fn print_checks(job: &Job) {
    use tos_model::CheckSeverity as S;
    for c in &job.checks {
        let line = if c.detail.is_empty() {
            c.title.clone()
        } else {
            format!("{}. {}", c.title, c.detail)
        };
        match c.severity {
            S::Error => eprintln!("Không thể bắt đầu: {line}"),
            S::Warning => eprintln!("Cảnh báo: {line}"),
            S::Info => println!("Lưu ý: {line}"),
            S::Ok => println!("Đạt: {line}"),
        }
    }
}

/// In số mục theo kết quả; trả số mục lỗi.
fn print_summary(report: &Report) -> usize {
    let count = |s| report.results.iter().filter(|r| r.status == s).count();
    let failed = count(ItemStatus::Failed);
    println!(
        "Xong: {} · Bỏ qua: {} · Làm tay: {} · Lỗi: {failed}",
        count(ItemStatus::Done),
        count(ItemStatus::Skipped),
        count(ItemStatus::Manual)
    );
    failed
}

/// Khối "Việc cần làm tay", đánh số (chỉ tên mục, không có dữ liệu bí mật).
fn print_manual_tasks(tasks: &[ManualTask]) {
    if tasks.is_empty() {
        return;
    }
    println!("\nViệc cần làm tay:");
    for (i, t) in tasks.iter().enumerate() {
        println!("  {}. {}\n     {}", i + 1, t.title, t.detail);
    }
}

/// Journal của lần chuyển này. Còn lần dở của **cùng gói** thì làm tiếp (mục đã chép bị bỏ qua vì
/// giống hệt); của gói khác thì từ chối.
fn open_journal(dir: &Path, package_id: &str) -> Result<FileJournal> {
    let marker = dir.join(PACKAGE_MARKER);
    let j = FileJournal::resume(dir)?;
    if j.entries().is_empty() {
        fs::write(&marker, package_id).with_context(|| format!("ghi {}", marker.display()))?;
        return Ok(j);
    }
    let open = fs::read_to_string(&marker).unwrap_or_default();
    if open.trim() == package_id {
        println!(
            "Tiếp tục lần chép dở của gói này ({} bước đã ghi).",
            j.entries().len()
        );
        return Ok(j);
    }
    Err(fail(
        EXIT_BLOCKED,
        format!(
            "máy này còn một lần chuyển chưa xong (gói {}). Chạy `tos-cli rollback` để hoàn tác hoặc `tos-cli accept` để giữ kết quả, rồi chạy lại",
            open.trim()
        ),
    ))
}

/// Journal đang mở (có bước chưa hoàn tác/chưa chấp nhận), không tạo gì nếu chưa có.
fn open_pending(env: &Env) -> Result<Option<(FileJournal, String)>> {
    let dir = env.journal_dir();
    if !dir.join("journal.jsonl").is_file() {
        return Ok(None);
    }
    let j = FileJournal::resume(&dir)?;
    if j.entries().is_empty() {
        return Ok(None);
    }
    let id = fs::read_to_string(dir.join(PACKAGE_MARKER)).unwrap_or_default();
    Ok(Some((j, id.trim().to_string())))
}

/// `rollback`: hoàn tác lần chuyển đang mở theo thứ tự ngược (xóa file/thư mục đã chép, trả lại
/// file bị ghi đè). Lỗi giữa chừng thì chạy lại được.
pub fn rollback(env: &mut Env, yes: bool) -> Result<()> {
    env.enter_data_dir()?;
    let Some((journal, id)) = open_pending(env)? else {
        println!("Không có lần chuyển nào để hoàn tác.");
        return Ok(());
    };
    println!(
        "Sẽ hoàn tác {} bước của gói {id}: xóa file và thư mục đã chép, trả lại file bị ghi đè.",
        journal.entries().len()
    );
    for line in profile_rollback_notice(journal.entries()) {
        println!("{line}");
    }
    if !yes && !env.ask("Hoàn tác?") {
        return Err(fail(EXIT_DECLINED, "đã hủy; chưa hoàn tác gì"));
    }
    if env.test.is_none() {
        tos_win::privilege::enable_backup_restore()?;
        // ADR 0013: hive user còn nạp từ lần trước bị chết giữa chừng.
        tos_core::win::unload_stale_hives();
    }
    let fs_ops = WinFs;
    let applier = FileApplier::new(&fs_ops);
    let profiles = ProfileApplier::new(&WinProfiles);
    let setting_appliers = settings::appliers(env);
    // Mục làm tay không có bước nào trong journal nên không có gì để hoàn tác.
    let all: Vec<&dyn Applier> = [&applier as &dyn Applier, &profiles]
        .into_iter()
        .chain(setting_appliers.iter().map(|a| a.as_ref()))
        .collect();
    let failures = journal.rollback(&all)?;
    if failures.is_empty() {
        let _ = fs::remove_file(env.journal_dir().join(PACKAGE_MARKER));
        // ADR 0016 mục 5: gói làm gói nền được lại. Chỉ khi `state.json` đang `applying`/`applied` (nhận qua mạng hay mục
        // ổ rời, P6-3 (a2)); gói ổ rời áp trước (a2) không có `state.json`, không ghi gì.
        let store = ReceivedStore::new(&env.data_dir);
        if store
            .read(&id)
            .found()
            .is_some_and(|s| !s.apply.not_applied())
            && let Err(e) = store.set_apply(&id, Apply::RolledBack, &fs_ops)
        {
            eprintln!("Cảnh báo: không ghi được trạng thái gói {id} ({e}).");
        }
        println!("Đã hoàn tác xong.");
        return Ok(());
    }
    for f in &failures {
        eprintln!("Lỗi: {f}");
    }
    Err(fail(
        EXIT_ERROR,
        format!(
            "còn {} bước chưa hoàn tác được; sửa lỗi rồi chạy lại `tos-cli rollback`",
            failures.len()
        ),
    ))
}

/// Câu báo trước khi hỏi xác nhận hoàn tác, mỗi hồ sơ do Transfer OS tạo một câu (ADR 0009 mục 4).
/// Tên tài khoản lấy theo tên thư mục hồ sơ (Windows đặt theo tên tài khoản lúc tạo).
fn profile_rollback_notice(entries: &[JournalEntry]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|e| match &e.action {
            JournalAction::ProfileCreated { path, .. } => Some(path),
            _ => None,
        })
        .map(|path| {
            let name = path.rsplit('\\').next().unwrap_or(path);
            format!(
                "Hồ sơ của tài khoản {name} do Transfer OS tạo sẽ bị xóa cùng mọi thứ trong đó."
            )
        })
        .collect()
}

/// `accept`: giữ kết quả; lần chuyển này không hoàn tác được nữa.
pub fn accept(env: &mut Env) -> Result<()> {
    env.enter_data_dir()?;
    let Some((journal, id)) = open_pending(env)? else {
        println!("Không có lần chuyển nào đang chờ.");
        return Ok(());
    };
    journal.finish()?;
    let _ = fs::remove_file(env.journal_dir().join(PACKAGE_MARKER));
    println!(
        "Đã giữ kết quả gói {id}; không hoàn tác được nữa. Bản sao lưu file bị ghi đè vẫn ở {} (xóa tay nếu không cần).",
        env.journal_dir().join("backup").display()
    );
    Ok(())
}

/// `report`: tóm tắt báo cáo của gói (mặc định: lần gần nhất) và đường dẫn bản HTML.
/// Chỉ đọc (không cần admin, không ghi nhật ký ra file).
pub fn report(env: &mut Env, package: Option<&str>) -> Result<()> {
    (env.log)(None);
    let root = env.reports_dir();
    let dir = match package {
        Some(id) => {
            // Mã gói người dùng gõ được nối vào đường dẫn: chặn `..`, đường dẫn tuyệt đối.
            tos_transport::file::check_package_id(id)
                .map_err(|e| fail(EXIT_ERROR, format!("mã gói không hợp lệ: {e}")))?;
            root.join(id.to_ascii_lowercase())
        }
        None => fs::read_dir(&root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("report.json").is_file())
            .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
            .map(|e| e.path())
            .ok_or_else(|| fail(EXIT_ERROR, "chưa có báo cáo nào trên máy này"))?,
    };
    let json = dir.join("report.json");
    let report: Report = serde_json::from_slice(
        &fs::read(&json).with_context(|| format!("đọc {}", json.display()))?,
    )
    .with_context(|| format!("{} hỏng", json.display()))?;
    println!(
        "Gói {}: {} giây.",
        report.package_id,
        (report.finished_unix - report.started_unix).max(0)
    );
    print_summary(&report);
    for r in report
        .results
        .iter()
        .filter(|r| r.status == ItemStatus::Failed)
    {
        println!(
            "  Lỗi mục {}: {}",
            r.id.0,
            r.message.as_deref().unwrap_or_default()
        );
    }
    print_manual_tasks(&report.manual_tasks);
    println!("Chi tiết: {}", dir.join("report.html").display());
    Ok(())
}

/// Máy đích dùng trong test (không thăm dò máy thật): lấy làm mẫu cho `TestMachine::target`.
pub fn test_target(users: Vec<tos_core::TargetUser>, drive: char) -> TargetMachine {
    TargetMachine {
        info: tos_model::MachineInfo {
            hostname: "MAY-MOI".into(),
            os_product: "Windows 11 Pro".into(),
            os_build: 26100,
            os_display_version: "24H2".into(),
            arch: tos_model::Arch::X64,
            locale: "vi-VN".into(),
        },
        is_admin: true,
        users,
        free_bytes: [(drive, u64::MAX / 4)].into(),
        program_files: r"C:\Program Files".into(),
        program_files_x86: r"C:\Program Files (x86)".into(),
        program_data: r"C:\ProgramData".into(),
        protected_drives: Default::default(),
        journal_drive: drive,
        profiles_dir: format!(r"{drive}:\Users"),
        onedrive_folders: Default::default(),
        setting_space: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tos_transport::net::OpenRefusal;

    fn check(store: &ReceivedStore, id: &str, lines: &mut Vec<String>) -> Result<(), OpenRefusal> {
        let seen = std::cell::RefCell::new(Vec::new());
        let r = tos_core::received::net::open_check(store, id, |id, why| {
            seen.borrow_mut().push(open_refused_line(id, why))
        });
        lines.extend(seen.into_inner());
        r
    }

    /// ADR 0016 mục 5, CLI `receive`: `open` bị từ chối theo `state.json` (cùng `open_refusal` với agent) và người chạy
    /// CLI thấy một dòng câu cố định chỉ kèm mã gói; gói mới hay đã hoàn tác thì nhận, không in gì.
    #[test]
    fn open_check_refuses_and_tells_why() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let state = |apply, base: Option<&str>| PackageState {
            via: Via::Network,
            received_unix: 1,
            encrypted: true,
            base: base.map(str::to_owned),
            apply,
            opened: None,
            removed_unix: None,
        };
        let mut lines = Vec::new();
        assert_eq!(check(&store, "goi-1", &mut lines), Ok(()));
        for (apply, want, why) in [
            (Apply::Applying, OpenRefusal::Applying, NoOpen::Applying),
            (Apply::Applied, OpenRefusal::Applied, NoOpen::Applied),
        ] {
            store.write("goi-1", &state(apply, None), &WinFs).unwrap();
            lines.clear();
            assert_eq!(check(&store, "goi-1", &mut lines), Err(want));
            assert_eq!(lines, vec![open_refused_line("goi-1", why)]);
            assert!(lines[0].contains("goi-1"));
        }
        store
            .write("goi-1", &state(Apply::RolledBack, None), &WinFs)
            .unwrap();
        store
            .write("tang-1", &state(Apply::None, Some("goi-1")), &WinFs)
            .unwrap();
        lines.clear();
        assert_eq!(
            check(&store, "goi-1", &mut lines),
            Err(OpenRefusal::InUseAsBase)
        );
        assert_eq!(lines, vec![open_refused_line("goi-1", NoOpen::InUseAsBase)]);
        store
            .write("tang-1", &state(Apply::Applied, Some("goi-1")), &WinFs)
            .unwrap();
        lines.clear();
        assert_eq!(check(&store, "goi-1", &mut lines), Ok(()));
        assert!(lines.is_empty());
    }

    #[test]
    fn rollback_notice_names_created_profiles() {
        let sid = tos_model::Sid("S-1-5-21-1-2-3-1002".into());
        let entries = [
            JournalEntry {
                owner: "file".into(),
                user: None,
                action: JournalAction::FileCreated { path: "x".into() },
            },
            JournalEntry {
                owner: "profile".into(),
                user: Some(sid.clone()),
                action: JournalAction::ProfileCreated {
                    sid,
                    path: r"C:\Users\lan".into(),
                    dir_id: "0-0".into(),
                },
            },
        ];
        assert_eq!(
            profile_rollback_notice(&entries),
            ["Hồ sơ của tài khoản lan do Transfer OS tạo sẽ bị xóa cùng mọi thứ trong đó."]
        );
        assert!(profile_rollback_notice(&entries[..1]).is_empty());
    }

    /// Lỗi đọc gói không chép câu của `ModelError` (có thể chứa tên luồng, đường dẫn mục đọc từ file gói): gói hỏng →
    /// mã 9, lỗi nhập/xuất → mã 1 chỉ loại lỗi; gói nền thiếu/sai giữ lý do cố định của tos-package (Codex, PR 3b).
    #[test]
    fn read_error_does_not_echo_package_values() {
        use tos_model::ModelError;
        const MARK: &str = "gia-tri-trong-goi-7f3a";
        let msg = |e: &anyhow::Error| format!("{e:#}");
        for e in [
            ModelError::InvalidPackage(format!("luồng {MARK} không hợp lệ")),
            ModelError::InvalidPath(MARK.into()),
            ModelError::Other(MARK.into()),
        ] {
            let e = read_error("goi-1", e);
            assert_eq!(crate::exit_code(&e), EXIT_BAD_PACKAGE, "{e:#}");
            assert!(
                !msg(&e).contains(MARK) && msg(&e).contains("goi-1"),
                "{e:#}"
            );
        }
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!(r"C:\{MARK}"));
        let e = read_error("goi-1", ModelError::Io(io));
        assert_eq!(crate::exit_code(&e), EXIT_ERROR, "{e:#}");
        assert!(!msg(&e).contains(MARK), "{e:#}");
        let e = read_error(
            "goi-1",
            ModelError::BaseMissing("không thấy gói nền".into()),
        );
        assert_eq!(crate::exit_code(&e), EXIT_BAD_PACKAGE);
        assert!(msg(&e).contains("không thấy gói nền"), "{e:#}");
    }
}
