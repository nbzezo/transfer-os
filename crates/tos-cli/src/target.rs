//! Máy mới: đọc gói → kiểm tra trước (ánh xạ user, chỗ trống, quyền) → áp có journal → báo cáo.
//! Hoàn tác (`rollback`) hoặc giữ kết quả (`accept`).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tos_core::received::{
    Apply, Load, NoOpen, NoPrune, PackageState, ReceivedStore, Via, already_applied,
};
use tos_core::win::{WinFs, WinProbe, WinProfiles, WinSleep, detect_target};
use tos_core::{
    AwakeGuard, FileApplier, FileJournal, Job, ProfileApplier, TargetMachine, fmt_bytes,
};
use tos_model::{
    Applier, ConflictPolicy, Item, ItemKind, ItemResult, ItemStatus, JournalAction, JournalEntry,
    ManualTask, Plan, Report, UserMapping,
};
use tos_package::{Encryption, PackageReader, PackageSource};
use tos_transport::net::{OpenRefusal, PruneRefusal};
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
        env.log_to_data_dir();
    }
    let (root, id) = find_package(from, package)?;
    let source = FileSource::open(&root, &id).with_context(|| format!("mở gói {id}"))?;
    apply(env, &id, source, opts, Origin::Import).map(drop)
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
/// mật khẩu: gói bị tráo sau lần đọc này thì `open`/`open_encrypted` từ chối.
fn open_package<S: PackageSource>(
    env: &mut Env,
    id: &str,
    mut source: S,
    origin: Origin,
    dry_run: bool,
) -> Result<(tos_model::Manifest, PackageReader<S>)> {
    match tos_package::encryption(&mut source).context("đọc gói")? {
        Encryption::Encrypted { .. } => {
            let key = env
                .secrets
                .unlock(&mut env.warn, id, |p| tos_package::unlock(&mut source, p))?;
            println!("Gói {id} đã mã hóa; mật khẩu đúng.");
            Ok(PackageReader::open_encrypted(source, &key).context("đọc gói")?)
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
            Ok(PackageReader::open(source).context("đọc gói")?)
        }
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
    env.log_to_data_dir();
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
    fs::create_dir_all(&incoming).with_context(|| format!("tạo {}", incoming.display()))?;
    let mut receiver = NetReceiver::bind(addr).with_context(|| format!("mở cổng {addr}"))?;
    // R-P1-9: thiếu chỗ (dưới 2 × cỡ gói máy cũ báo) thì từ chối trước khi nhận khối nào.
    let space_dir = incoming.clone();
    receiver.set_space_check(move |total| {
        let free = tos_win::disk::free_bytes_of(&space_dir).map_err(|e| e.to_string())?;
        tos_transport::net::space_check(total, free)
    });
    // ADR 0015 mục 7: dọn khối thừa chỉ khi gói chưa áp và không là nền của gói tăng dần chưa áp (`state.json`).
    // CLI không cho gói nền (`info` không có danh sách), nên `Fetch`/`Open { base }` luôn bị từ chối.
    let store = ReceivedStore::new(&env.data_dir);
    let prune_store = store.clone();
    receiver.set_prune_check(move |id| match prune_store.prune_refusal(id) {
        None => Ok(()),
        Some(NoPrune::Applied) => Err(PruneRefusal::Applied),
        Some(NoPrune::InUseAsBase) => Err(PruneRefusal::InUseAsBase),
    });
    // ADR 0016 mục 5: nhận đè gói đang áp/đã áp/đang làm nền bị chặn ngay ở `open`, trước khi ghi byte nào (cùng hàm
    // `open_refusal` với agent). Chặn sau khi nhận xong (dưới) giữ làm lớp dự phòng.
    let open_store = store.clone();
    receiver.set_open_check(move |id| open_check(&open_store, id, &mut |m| eprintln!("{m}")));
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
    let dir = match receiver.serve(&incoming, &mut confirm) {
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
        .write(&id, &state, &WinFs)
        .with_context(|| format!("ghi trạng thái gói {id}"))?;
    // `apply` đổi `applying`/`applied` (chỉ khi đã có `state.json`), cả khi áp tiếp bằng `import`.
    let outcome = apply(
        env,
        &id,
        FileSource::open(&incoming, &id)?,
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
    match fs::remove_dir_all(&dir) {
        Ok(()) => println!("Đã xóa gói đã nhận ({}).", dir.display()),
        Err(e) => eprintln!(
            "Cảnh báo: không xóa được {} ({e}); xóa tay khi không cần nữa.",
            dir.display()
        ),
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

/// `open` của máy cũ: cùng điều kiện với agent (`ReceivedStore::open_refusal`), đổi sang `OpenRefusal` của làn T;
/// bị từ chối thì báo người chạy CLI một dòng (`note`), vì máy này vẫn chờ kết nối khác.
pub fn open_check(
    store: &ReceivedStore,
    id: &str,
    note: &mut dyn FnMut(String),
) -> Result<(), OpenRefusal> {
    let Some(why) = store.open_refusal(id) else {
        return Ok(());
    };
    note(open_refused_line(id, why));
    Err(match why {
        NoOpen::Applying => OpenRefusal::Applying,
        NoOpen::Applied => OpenRefusal::Applied,
        NoOpen::InUseAsBase => OpenRefusal::InUseAsBase,
    })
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
pub fn apply(
    env: &mut Env,
    id: &str,
    source: impl PackageSource,
    opts: &ApplyOpts,
    origin: Origin,
) -> Result<Outcome> {
    let (manifest, mut reader) = open_package(env, id, source, origin, opts.dry_run)?;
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
    fs::create_dir_all(&journal_dir).with_context(|| format!("tạo {}", journal_dir.display()))?;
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
    // ADR 0016 mục 5: gói nhận qua mạng (có `state.json`) thành `applying` ngay trước khi đụng máy: sau khi đọc gói,
    // kiểm tra, mở journal và người dùng đồng ý. Gói từ ổ rời không có `state.json`: không ghi gì.
    let received = ReceivedStore::new(&env.data_dir);
    received
        .set_apply(id, Apply::Applying, &WinFs)
        .with_context(|| format!("ghi trạng thái gói {id}"))?;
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
        let r = if settings::is_manual(item, &job.ctx) {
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
    // Đã chạy hết các mục (kể cả lỗi từng mục): như agent, `applied` (hoàn tác thì `rolled_back`).
    if let Err(e) = received.set_apply(id, Apply::Applied, &fs_ops) {
        eprintln!("Cảnh báo: không ghi được trạng thái gói {id} ({e}).");
    }
    let report_dir = env.reports_dir().join(&manifest.package_id);
    tos_core::write_report(&report_dir, &report, &manifest)?;
    let failed = print_summary(&report);
    print_manual_tasks(&report.manual_tasks);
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
    env.log_to_data_dir();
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
        // ADR 0016 mục 5: gói nhận qua mạng làm gói nền được lại (gói từ ổ rời không có `state.json`).
        if let Err(e) = ReceivedStore::new(&env.data_dir).set_apply(&id, Apply::RolledBack, &fs_ops)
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
    env.log_to_data_dir();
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
        assert_eq!(open_check(&store, "goi-1", &mut |m| lines.push(m)), Ok(()));
        for (apply, want, why) in [
            (Apply::Applying, OpenRefusal::Applying, NoOpen::Applying),
            (Apply::Applied, OpenRefusal::Applied, NoOpen::Applied),
        ] {
            store.write("goi-1", &state(apply, None), &WinFs).unwrap();
            lines.clear();
            assert_eq!(
                open_check(&store, "goi-1", &mut |m| lines.push(m)),
                Err(want)
            );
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
            open_check(&store, "goi-1", &mut |m| lines.push(m)),
            Err(OpenRefusal::InUseAsBase)
        );
        assert_eq!(lines, vec![open_refused_line("goi-1", NoOpen::InUseAsBase)]);
        store
            .write("tang-1", &state(Apply::Applied, Some("goi-1")), &WinFs)
            .unwrap();
        lines.clear();
        assert_eq!(open_check(&store, "goi-1", &mut |m| lines.push(m)), Ok(()));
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
}
