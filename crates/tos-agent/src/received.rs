//! Gói nhận qua mạng ở máy đích (P6-1b): `state.json`, `PackageLocked`, `Unlock`, `ListReceived`, và một hàm điều
//! kiện gói nền cho danh sách `Info`, `Fetch`, `Open { base }` và `prune` (ADR 0015 mục 7, ADR 0016 mục 5–6). Làn C.
//!
//! Log chỉ ghi mã gói (ADR 0008): không mật khẩu, khóa, manifest hay tên máy.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tos_core::received::{
    Apply, BaseLock, Load, LockMode, NoOpen, NoPrune, NotBase, Opened, PackageState, ReceivedStore,
    Via, file_blake3, is_link, opened_on_disk,
};
use tos_ipc::{
    ApplyState, ErrorCode, Event, IpcError, MAX_RECEIVED_LISTED, OpenedInfo, ReceivedPackage,
    Reply, Secret,
};
use tos_model::{Manifest, ModelError};
use tos_package::{
    Completeness, Encryption, INDEX, MANIFEST, PackageReader, PackageSource, Password, UnlockError,
};
use tos_transport::FileSink;
use tos_transport::file::{FileSource, check_package_id};
use tos_transport::net::{
    BaseCandidate, FetchRefusal, MAX_BASE_CANDIDATES, OpenRefusal, PruneRefusal,
};

use crate::{
    Agent, BaseOpen, HeldLock, MAX_UNLOCK_FAILURES, PASSWORD_REQUIRED, Stage, TOO_MANY_WRONG, err,
    failed, invalid, package_ready, unix_now,
};

/// Câu cố định khi `Unlock` có mật khẩu cho gói rõ (ADR 0015 mục 7; không tính vào bộ đếm sai).
pub const NOT_ENCRYPTED: &str = "Gói này không mã hóa.";

/// Thư mục gói `id` trong `incoming` nếu có, là thư mục và không phải liên kết. Không bao giờ nhận đường dẫn từ GUI.
pub fn package_dir(incoming: &Path, id: &str) -> Option<PathBuf> {
    let dir = tos_transport::file::package_dir(incoming, id).ok()?;
    let ok = !is_link(&dir).unwrap_or(true) && dir.is_dir();
    ok.then_some(dir)
}

/// Gói `id` làm gói nền qua mạng được không, kèm mục cho danh sách `Info` (ADR 0016 mục 6, phương án B). Một hàm
/// cho danh sách, `Fetch` và `Open { base }`, kiểm lại ở từng lần: `state.json` đọc được, nhận qua mạng, mã hóa,
/// không tăng dần, chưa áp (hoặc đã hoàn tác), thư mục gói còn `manifest.json` + `index.json`. "Đủ" theo
/// `state.json`: file chỉ được ghi sau khi transport đã kiểm gói đủ; `Unlock` ngày bàn giao kiểm lại cả gói nền.
pub fn base_candidate(
    store: &ReceivedStore,
    incoming: &Path,
    id: &str,
) -> Result<BaseCandidate, NotBase> {
    let state = match store.read(id) {
        Load::Found(s) => s,
        Load::Missing => return Err(NotBase::NotListed),
        // Hỏng: coi như có thể đã áp (ADR 0016 mục 5).
        Load::Corrupt => return Err(NotBase::Applied),
    };
    if let Some(why) = state.base_refusal() {
        return Err(why);
    }
    // Gói tăng dần dùng gói này đang/đã áp: áp xong sẽ dọn gói nền này.
    if store.consumed_as_base(id) {
        return Err(NotBase::Applied);
    }
    let dir = package_dir(incoming, id).ok_or(NotBase::Unreadable)?;
    if !dir.join(MANIFEST).is_file() || !dir.join(INDEX).is_file() {
        return Err(NotBase::Unreadable);
    }
    let (created_unix, source_hostname) = match opened_on_disk(&state, &dir) {
        Some(o) => (o.created_unix, o.source_hostname.clone()),
        // Chưa mở khóa trên máy này: máy nguồn tự giải mã manifest để biết tên máy, `presync`.
        None => (state.received_unix, String::new()),
    };
    Ok(BaseCandidate {
        package_id: id.to_ascii_lowercase(),
        created_unix,
        source_hostname,
    })
}

/// `Open { base }` của lần nhận qua mạng: giữ gói nền `base` tới khi lần nhận kết thúc, bằng `held` (trong tiến trình)
/// và khóa dùng `held.lock` (giữa các tiến trình, trả về cho bên gọi giữ).
///
/// Thứ tự "ghi trước, đọc sau": lấy khóa dùng, đặt `held`, **rồi** mới kiểm `state.json` và thư mục gói; bị từ chối
/// thì trả `held` về như cũ và nhả khóa. Đối xứng với `Agent::start` (ghi `applying` rồi mới đọc `held` và lấy khóa):
/// mọi thứ tự xen kẽ đều có ít nhất một bên thấy bên kia. Đối xứng với bên dọn (khóa độc quyền, ghi dấu đã dọn rồi xóa
/// `manifest.json`): bên dọn đang giữ thì không lấy được khóa; dọn xong thì kiểm thấy dấu hoặc thiếu manifest.
/// Không lấy được khóa → [`NotBase::Unreadable`] (máy nguồn gửi bản đầy đủ, câu cố định, không lộ lý do bên trong).
pub fn hold_base(
    held: &Mutex<Option<String>>,
    store: &ReceivedStore,
    incoming: &Path,
    base: &str,
) -> Result<BaseLock, NotBase> {
    let lock = match store.lock(base, LockMode::Use) {
        Ok(Some(l)) => l,
        // Bên dọn đang giữ, hay không khóa được (thư mục trạng thái chưa có...): lý do theo `state.json` nếu có.
        _ => {
            return Err(base_candidate(store, incoming, base)
                .err()
                .unwrap_or(NotBase::Unreadable));
        }
    };
    let prev = held
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .replace(base.to_string());
    match base_candidate(store, incoming, base) {
        Ok(_) => Ok(lock),
        Err(why) => {
            *held.lock().unwrap_or_else(|p| p.into_inner()) = prev;
            Err(why)
        }
    }
}

/// Ghi `state.json` của gói vừa nhận, **rồi** mới nhả khóa dùng gói nền của lần nhận (`hold`): khi khóa nhả,
/// `state.base` đã bền, nên bên dọn (tính lại "còn gói chưa áp dùng gói nền này" khi cầm khóa độc quyền) thấy gói vừa
/// nhận. Ghi lỗi mà gói là gói tăng dần: xóa thư mục gói vừa nhận trước khi nhả (không có `state.json` thì gói không
/// mở được nữa, phải nhận lại), để không còn gói tăng dần nào trên ổ mà gói nền của nó có thể bị dọn.
pub fn record_received(
    store: &ReceivedStore,
    id: &str,
    state: &PackageState,
    dir: &Path,
    ops: &dyn tos_core::FsOps,
    hold: HeldLock,
) -> Result<(), ModelError> {
    let written = store.write(id, state, ops);
    if written.is_err()
        && state.base.is_some()
        && let Err(e) = std::fs::remove_dir_all(dir)
    {
        tracing::warn!(package = %id, error = %e, "không xóa được gói tăng dần vừa nhận");
    }
    drop(hold);
    written
}

/// `start` gói tăng dần `id` nhận qua mạng, gói nền `base`: lấy khóa dùng gói nền (giữ suốt lần áp), **rồi** kiểm gói
/// nền còn nguyên (chưa có dấu đã dọn, còn `manifest.json` + `index.json`). Bên gọi đã ghi `applying` cho `id` trước.
pub fn use_base(
    store: &ReceivedStore,
    incoming: &Path,
    id: &str,
    base: &str,
) -> Result<BaseLock, IpcError> {
    let lock = match store.lock(base, LockMode::Use) {
        Ok(Some(l)) => l,
        Ok(None) => {
            return Err(failed(format!(
                "Gói nền {base} đang được dọn hoặc đang bận ở chương trình khác trên máy này; thử lại sau ít phút."
            )));
        }
        Err(e) => {
            tracing::warn!(package = %id, base = %base, error = %e, "không khóa được gói nền");
            return Err(failed(format!(
                "Gói {id}: không khóa được gói nền {base} trên máy này; chưa thay đổi gì."
            )));
        }
    };
    let removed = store
        .read(base)
        .found()
        .is_none_or(|s| s.removed_unix.is_some());
    let intact = package_dir(incoming, base)
        .is_some_and(|d| d.join(MANIFEST).is_file() && d.join(INDEX).is_file());
    if removed || !intact {
        return Err(failed(format!(
            "Gói {id}: gói nền {base} đã được dọn khỏi máy này; không áp được, chưa thay đổi gì."
        )));
    }
    Ok(lock)
}

/// Danh sách gói nền gửi máy nguồn khi ghép bằng mã: mới nhận trước, tối đa 16 (`MAX_BASE_CANDIDATES`, ADR 0016
/// mục 6; transport từ chối danh sách dài hơn).
pub fn base_candidates(store: &ReceivedStore, incoming: &Path) -> Vec<BaseCandidate> {
    store
        .list()
        .into_iter()
        .filter_map(|(id, _)| base_candidate(store, incoming, &id).ok())
        .take(MAX_BASE_CANDIDATES)
        .collect()
}

pub fn fetch_refusal(why: NotBase) -> FetchRefusal {
    match why {
        NotBase::NotListed => FetchRefusal::NotListed,
        NotBase::NotEncrypted => FetchRefusal::NotEncrypted,
        NotBase::Applied => FetchRefusal::Applied,
        NotBase::Unreadable => FetchRefusal::Unreadable,
    }
}

/// `Fetch` của máy nguồn: kiểm lại điều kiện rồi đọc blob bằng `FileSource` (chặn cỡ trước khi cấp phát).
pub fn fetch(
    store: &ReceivedStore,
    incoming: &Path,
    package_id: &str,
    name: &str,
) -> Result<Vec<u8>, FetchRefusal> {
    base_candidate(store, incoming, package_id).map_err(fetch_refusal)?;
    let mut src = FileSource::open(incoming, package_id).map_err(|_| FetchRefusal::Unreadable)?;
    src.get(name).map_err(|_| FetchRefusal::Unreadable)
}

/// `prune` của máy gửi cho gói `id` đang nhận (ADR 0015 mục 7), theo [`ReceivedStore::prune_refusal`].
pub fn prune_verdict(store: &ReceivedStore, id: &str) -> Result<(), PruneRefusal> {
    match store.prune_refusal(id) {
        None => Ok(()),
        Some(NoPrune::Applied) => Err(PruneRefusal::Applied),
        Some(NoPrune::InUseAsBase) => Err(PruneRefusal::InUseAsBase),
    }
}

/// `open` của máy gửi (ADR 0016 mục 5): nhận (đè) gói `id` được không, theo `state.json`, trước khi transport ghi
/// byte nào. Bị từ chối → máy gửi nhận `reject_open` với lý do cố định; chặn sau khi nhận xong (`on_received`) vẫn giữ
/// làm lớp dự phòng.
pub fn open_verdict(store: &ReceivedStore, id: &str) -> Result<(), OpenRefusal> {
    match store.open_refusal(id) {
        None => Ok(()),
        Some(NoOpen::Applying) => Err(OpenRefusal::Applying),
        Some(NoOpen::Applied) => Err(OpenRefusal::Applied),
        Some(NoOpen::InUseAsBase) => Err(OpenRefusal::InUseAsBase),
    }
}

fn apply_state(a: Apply) -> ApplyState {
    match a {
        Apply::None => ApplyState::None,
        Apply::Applying => ApplyState::Applying,
        Apply::Applied => ApplyState::Applied,
        Apply::RolledBack => ApplyState::RolledBack,
    }
}

/// `opened` của gói vừa đọc được manifest đã xác thực: băm byte `manifest.json`/`index.json` đang trên ổ.
fn opened_of(dir: &Path, m: &Manifest) -> Option<Opened> {
    Some(Opened {
        manifest_blake3: file_blake3(&dir.join(MANIFEST)).ok()?,
        index_blake3: file_blake3(&dir.join(INDEX)).ok()?,
        source_hostname: m.source.hostname.clone(),
        created_unix: m.created_unix,
        presync: m.presync,
    })
}

/// `Unlock` gói đã được dọn sau khi áp (thư mục gói không còn).
pub fn removed_line(id: &str) -> String {
    format!("Gói {id} đã được dọn khỏi máy này sau khi áp; không mở lại được.")
}

/// Gói mã hóa giải mã được nhưng manifest/index không qua kiểm (ADR 0015 mục 7): câu cố định, chỉ kèm mã gói. Lỗi
/// kiểm có thể chứa nội dung lấy từ manifest đã giải mã (tên luồng ADS...), nên không đưa ra IPC hay log.
pub fn corrupt_after_unlock(id: &str) -> String {
    format!("Gói {id} hỏng hoặc bị sửa; nhận lại gói.")
}

/// Lỗi sau khi đã có khóa: gói nền theo mã của ADR 0016, còn lại câu cố định (không kèm nội dung manifest).
fn unlocked_error(id: &str, e: ModelError) -> IpcError {
    match e {
        e @ (ModelError::BaseMissing(_) | ModelError::BaseMismatch(_)) => base_error(id, e),
        _ => {
            tracing::warn!(package = %id, "gói mã hóa không qua kiểm sau khi mở khóa");
            failed(corrupt_after_unlock(id))
        }
    }
}

/// Lỗi mở gói tăng dần theo mã của ADR 0016 (không kèm nội dung manifest).
fn base_error(id: &str, e: ModelError) -> IpcError {
    match e {
        ModelError::BaseMissing(why) => err(ErrorCode::BaseMissing, format!("Gói {id}: {why}")),
        ModelError::BaseMismatch(why) => err(ErrorCode::BaseMismatch, format!("Gói {id}: {why}")),
        e => failed(format!("Gói {id} chưa đủ hoặc hỏng: {e}")),
    }
}

impl Agent {
    pub(crate) fn store(&self) -> ReceivedStore {
        ReceivedStore::new(&self.cfg.data_dir)
    }

    /// Đã nhận đủ gói qua mạng vào `dir` (`<incoming>\<mã>`), gói nền theo `open.base`: ghi `state.json` bền, rồi
    /// gói mã hóa → `PackageLocked` (GUI mở bằng `Unlock` khi muốn), gói rõ → mở như `import_from`. Nhận lại cùng mã
    /// không đặt lại `apply`; gói đang áp/đã áp (hay `state.json` hỏng) thì không mở bản vừa nhận.
    pub(crate) fn on_received(
        &mut self,
        dir: &Path,
        base: Option<String>,
        hold: HeldLock,
    ) -> Event {
        let warn = |message: String| Event::Warning { message };
        let Some(id) = dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|id| check_package_id(id).is_ok())
            .map(str::to_owned)
        else {
            return warn("Đã nhận gói nhưng thư mục gói không hợp lệ.".into());
        };
        let store = self.store();
        let apply = match store.read(&id) {
            Load::Found(s) if !s.apply.not_applied() => {
                tracing::warn!(package = %id, "nhận lại gói đang/đã áp; không mở");
                return warn(tos_core::received::already_applied(&id));
            }
            Load::Found(s) => s.apply,
            Load::Missing => Apply::None,
            Load::Corrupt => {
                return warn(format!(
                    "Không đọc được trạng thái gói {id} trên máy này; không mở bản vừa nhận."
                ));
            }
        };
        let Some(root) = dir.parent() else {
            return warn("Đã nhận gói nhưng thư mục gói không hợp lệ.".into());
        };
        let encrypted = match FileSource::open(root, &id)
            .map_err(ModelError::Io)
            .and_then(|mut s| tos_package::encryption(&mut s))
        {
            Ok(Encryption::Encrypted { .. }) => true,
            Ok(_) => false,
            Err(e) => return warn(format!("Đã nhận gói nhưng không mở được: {e}")),
        };
        let mut state = PackageState {
            via: Via::Network,
            received_unix: unix_now(),
            encrypted,
            base,
            apply,
            opened: None,
            removed_unix: None,
        };
        if let Err(e) = record_received(&store, &id, &state, dir, self.machine.fs(), hold) {
            tracing::warn!(package = %id, error = %e, "ghi state.json lỗi");
            return warn(format!("Không ghi được trạng thái gói {id}: {e}"));
        }
        if encrypted {
            tracing::info!(package = %id, incremental = state.base.is_some(), "package locked");
            return Event::PackageLocked { package_id: id };
        }
        match self.import_from(dir, None) {
            Ok(ready) => {
                if let Some(m) = &self.manifest {
                    state.opened = opened_of(dir, m);
                    if let Err(e) = store.write(&id, &state, self.machine.fs()) {
                        tracing::warn!(package = %id, error = %e, "ghi state.json lỗi");
                    }
                }
                ready
            }
            Err(e) => warn(format!("Đã nhận gói nhưng không mở được: {}", e.message)),
        }
    }

    /// `Unlock` (ADR 0015 mục 7): mở gói đã nhận qua mạng theo mã. Thứ tự kiểm theo ADR; lỗi chỉ kèm câu cố định và
    /// mã gói. Thành công → thay gói đang mở, `Reply::Ok`, rồi `PackageReady` (hoãn).
    pub(crate) fn unlock(
        &mut self,
        id: &str,
        password: Option<&Secret>,
    ) -> Result<Reply, IpcError> {
        // 1. Vai (bận đã chặn ở `gate`).
        if self.source_active() {
            return Err(invalid(
                "Máy này đang gửi gói (máy cũ); không mở gói đã nhận được.",
            ));
        }
        // 2. Mã gói, bộ đếm sai (chung với `import_from`).
        check_package_id(id).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        let tries = id.to_ascii_lowercase();
        if self
            .unlock_failures
            .get(&tries)
            .is_some_and(|n| *n >= MAX_UNLOCK_FAILURES)
        {
            return Err(invalid(TOO_MANY_WRONG));
        }
        // 3. `state.json` (nhận qua mạng) và `incoming\<mã>`; không bao giờ nhận đường dẫn.
        let store = self.store();
        let not_here = || invalid(format!("Không có gói {id} nhận qua mạng trên máy này."));
        let mut state = match store.read(id) {
            Load::Found(s) if s.via == Via::Network => s,
            _ => return Err(not_here()),
        };
        if state.removed_unix.is_some() {
            return Err(invalid(removed_line(id)));
        }
        let incoming = self.cfg.incoming_dir();
        let dir = package_dir(&incoming, id).ok_or_else(not_here)?;
        if !state.encrypted && password.is_some() {
            return Err(err(ErrorCode::BadRequest, NOT_ENCRYPTED));
        }
        // 4. Gói nền theo `state.base`.
        let base = match state.base.clone() {
            None => None,
            Some(b) => {
                let missing = || {
                    err(
                        ErrorCode::BaseMissing,
                        format!("Gói {id}: máy này không còn gói nền {b} nhận qua mạng."),
                    )
                };
                let bs = store.read(&b).found().ok_or_else(missing)?;
                if !bs.apply.not_applied() {
                    return Err(err(
                        ErrorCode::BaseAlreadyApplied,
                        format!(
                            "Gói {id}: gói nền {b} đã được áp trên máy này; hoàn tác lần áp đó rồi mở lại."
                        ),
                    ));
                }
                if bs.removed_unix.is_some() {
                    return Err(err(
                        ErrorCode::BaseMissing,
                        format!("Gói {id}: gói nền {b} đã được dọn khỏi máy này."),
                    ));
                }
                if bs.via != Via::Network || bs.base.is_some() {
                    return Err(missing());
                }
                package_dir(&incoming, &b).ok_or_else(missing)?;
                Some(b)
            }
        };
        // 5. Gói đủ (băm lại mọi khối, cả khối mượn gói nền); khác chế độ lúc nhận → gói đã bị thay.
        let mut sink =
            FileSink::create(&incoming, id).map_err(|e| failed(format!("Mở gói: {e}")))?;
        let complete = match &base {
            None => sink
                .verify()
                .map_err(|e| failed(format!("Gói {id} chưa đủ hoặc hỏng: {e}")))?,
            Some(b) => sink
                .verify_with_base(&package_dir(&incoming, b).unwrap_or_default())
                .map_err(|e| base_error(id, e))?,
        };
        let on_disk_encrypted = complete == Completeness::ReceivedUnverified;
        if on_disk_encrypted != state.encrypted {
            return Err(failed(format!(
                "Gói {id}: gói trên ổ đã bị thay sau khi nhận; nhận lại gói."
            )));
        }
        if !state.encrypted {
            // Gói rõ đã mở được lúc nhận; mở lại như `import_from`. Gói nền qua mạng luôn mã hóa, nên gói rõ có
            // `base` là gói hỏng (`verify_with_base` đã từ chối trộn).
            let ready = self.import_from(&dir, None)?;
            if let Some(m) = &self.manifest {
                // `opened` chỉ để hiển thị (ADR 0016 mục 5): ghi lỗi thì gói vẫn mở, lần sau hiện như chưa mở.
                state.opened = opened_of(&dir, m);
                if let Err(e) = store.write(id, &state, self.machine.fs()) {
                    tracing::warn!(package = %id, error = %e, "ghi state.json lỗi");
                }
            }
            self.deferred.push(ready);
            return Ok(Reply::Ok);
        }
        let Some(secret) = password else {
            return Err(err(ErrorCode::PasswordRequired, PASSWORD_REQUIRED));
        };
        // 6. Mở khóa (một mật khẩu cho cả gói tăng dần và gói nền).
        let password = Password::for_unlock(secret.expose().to_owned());
        let open =
            |id: &str| FileSource::open(&incoming, id).map_err(|e| failed(format!("Mở gói: {e}")));
        let mut src = open(id)?;
        let mut base_src = base.as_deref().map(open).transpose()?;
        // Chỉ đo phép mở khóa (Argon2 + giải mã blob nhỏ), không gồm mở file gói; log cả khi sai mật khẩu.
        let started = std::time::Instant::now();
        let keys = match &mut base_src {
            None => tos_package::unlock(&mut src, &password).map(|k| (k, None)),
            Some(bs) => tos_package::unlock_with_base(&mut src, bs, &password)
                .map(|u| (u.key, Some(u.base_key))),
        };
        crate::source::argon2_timed(id, base.as_deref(), started, "package unlocked");
        let (key, base_key) = match keys {
            Ok(k) => k,
            Err(UnlockError::WrongPassword) => {
                let n = self.unlock_failures.entry(tries).or_default();
                *n = (*n + 1).min(MAX_UNLOCK_FAILURES);
                return Err(err(
                    ErrorCode::WrongPassword,
                    UnlockError::WrongPassword.to_string(),
                ));
            }
            Err(UnlockError::BaseMissing(why)) => {
                return Err(err(ErrorCode::BaseMissing, format!("Gói {id}: {why}")));
            }
            Err(UnlockError::BaseMismatch(why)) => {
                return Err(err(ErrorCode::BaseMismatch, format!("Gói {id}: {why}")));
            }
            Err(UnlockError::Io(e)) => return Err(failed(format!("Mở gói {id}: {e}"))),
            // `Corrupt`: có thể từ kiểm manifest đã giải mã.
            Err(_) => {
                tracing::warn!(package = %id, "gói mã hóa hỏng khi mở khóa");
                return Err(failed(corrupt_after_unlock(id)));
            }
        };
        // 7. Manifest đã xác thực; `manifest.base` khớp `state.base` hai chiều.
        let read = match (&base, &base_key) {
            (Some(b), Some(bk)) => {
                PackageReader::open_encrypted_with_base(open(id)?, &key, open(b)?, bk)
            }
            _ => PackageReader::open_encrypted(open(id)?, &key),
        };
        let (manifest, _) = read.map_err(|e| unlocked_error(id, e))?;
        let same_base = match (&manifest.base, &base) {
            (None, None) => true,
            (Some(r), Some(b)) => r.package_id.eq_ignore_ascii_case(b),
            _ => false,
        };
        if !same_base {
            return Err(err(
                ErrorCode::BaseMismatch,
                format!("Gói {id}: gói nền ghi trong gói khác gói nền lúc nhận."),
            ));
        }
        if !manifest.package_id.eq_ignore_ascii_case(id) {
            return Err(failed(format!(
                "Gói {id} mang mã khác trong manifest; gói hỏng hoặc bị sửa."
            )));
        }
        self.unlock_failures.remove(&tries);
        // 8. `opened` bền trước khi đổi gói đang mở.
        state.opened = opened_of(&dir, &manifest);
        store
            .write(id, &state, self.machine.fs())
            .map_err(|e| failed(format!("Không ghi được trạng thái gói {id}: {e}")))?;
        // 9. Thay gói, manifest và hai khóa cùng lúc.
        let ready = package_ready(&manifest, true);
        tracing::info!(
            package = %id,
            items = manifest.items.len(),
            incremental = base.is_some(),
            "package unlocked"
        );
        self.package = Some((incoming.clone(), id.to_string()));
        self.manifest = Some(manifest);
        self.package_key = Some(Arc::new(key));
        self.package_base = base.map(|b| BaseOpen {
            root: incoming,
            id: b,
            key: base_key.map(Arc::new),
        });
        self.plan = None;
        self.accepted = true;
        self.stage = Stage::Opened;
        self.deferred.push(ready);
        Ok(Reply::Ok)
    }

    /// `ListReceived`: gói nhận qua mạng theo `state.json`, mới nhận trước, tối đa `MAX_RECEIVED_LISTED`, không đường
    /// dẫn. Tên máy chỉ có khi `opened` còn khớp băm trên ổ.
    pub(crate) fn list_received(&self) -> Reply {
        let store = self.store();
        let incoming = self.cfg.incoming_dir();
        let list = store
            .list()
            .into_iter()
            .filter_map(|(id, load)| {
                // Gói nền đã dọn (chưa áp, thư mục đã xóa): không còn gì để mở hay áp.
                let s = load.found().filter(|s| {
                    s.via == Via::Network && (s.removed_unix.is_none() || !s.apply.not_applied())
                })?;
                let opened = package_dir(&incoming, &id)
                    .and_then(|dir| opened_on_disk(&s, &dir).cloned())
                    .map(|o| OpenedInfo {
                        source_hostname: o.source_hostname,
                        created_unix: o.created_unix,
                        presync: o.presync,
                    });
                Some(ReceivedPackage {
                    package_id: id,
                    received_unix: s.received_unix,
                    encrypted: s.encrypted,
                    incremental: s.base.is_some(),
                    apply: apply_state(s.apply),
                    opened,
                })
            })
            .take(MAX_RECEIVED_LISTED)
            .collect();
        Reply::Received(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR 0015 mục 7: lỗi kiểm sau khi giải mã (có thể mang tên luồng ADS từ manifest) → câu cố định chỉ kèm mã gói;
    /// lỗi gói nền giữ mã riêng của ADR 0016.
    #[test]
    fn errors_after_unlock_do_not_carry_manifest_text() {
        let secret = "luong-ads-bi-mat";
        for e in [
            ModelError::InvalidPackage(format!("tên luồng {secret} không hợp lệ")),
            ModelError::Other(secret.into()),
        ] {
            let got = unlocked_error("goi-1", e);
            assert_eq!(got.code, ErrorCode::Failed);
            assert_eq!(got.message, corrupt_after_unlock("goi-1"));
            assert!(!got.message.contains(secret));
        }
        let got = unlocked_error("goi-1", ModelError::BaseMissing("thiếu".into()));
        assert_eq!(got.code, ErrorCode::BaseMissing);
    }
}
