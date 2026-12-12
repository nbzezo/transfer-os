//! Gói nhận qua mạng ở máy đích (P6-1b): `state.json`, `PackageLocked`, `Unlock`, `ListReceived`, và một hàm điều
//! kiện gói nền cho danh sách `Info`, `Fetch`, `Open { base }` và `prune` (ADR 0015 mục 7, ADR 0016 mục 5–6). Làn C.
//!
//! Log chỉ ghi mã gói (ADR 0008): không mật khẩu, khóa, manifest hay tên máy.

use std::path::Path;
use std::sync::Arc;

use tos_core::received::net::NotUsable;
pub use tos_core::received::net::{
    base_candidate, base_candidates, fetch, fetch_refusal, hold_base, open_verdict, package_dir,
    prune_verdict,
};
use tos_core::received::{
    Apply, BaseLock, Load, Opened, PackageState, ReceivedStore, Via, file_blake3, opened_on_disk,
};
use tos_ipc::{
    ApplyState, ErrorCode, Event, IpcError, MAX_RECEIVED_LISTED, OpenedInfo, ReceivedPackage,
    Reply, Secret,
};
use tos_model::{Manifest, ModelError};
use tos_package::{
    Completeness, Encryption, INDEX, MANIFEST, PackageReader, Password, UnlockError,
};
use tos_transport::FileSink;
use tos_transport::file::{FileSource, check_package_id};

use crate::{
    Agent, BaseOpen, HeldLock, MAX_UNLOCK_FAILURES, PASSWORD_REQUIRED, Stage, TOO_MANY_WRONG, err,
    failed, invalid, package_ready, unix_now,
};

/// Câu cố định khi `Unlock` có mật khẩu cho gói rõ (ADR 0015 mục 7; không tính vào bộ đếm sai).
pub const NOT_ENCRYPTED: &str = "Gói này không mã hóa.";

/// `start` gói tăng dần `id` nhận qua mạng, gói nền `base`: lấy khóa dùng gói nền (giữ suốt lần áp), **rồi** kiểm gói
/// nền còn nguyên (chưa có dấu đã dọn, còn `manifest.json` + `index.json`). Bên gọi đã ghi `applying` cho `id` trước.
/// [`tos_core::received::net::not_held_elsewhere`] cho `Start`: gói `id` đang là gói nền của một lần nhận ở chương
/// trình khác → [`crate::HELD_AS_BASE`] như khi bị giữ trong agent; lỗi khóa → `Failed`.
pub fn not_held_elsewhere(store: &ReceivedStore, id: &str) -> Result<(), IpcError> {
    tos_core::received::net::not_held_elsewhere(store, id).map_err(|why| match why {
        NotUsable::Busy => invalid(crate::HELD_AS_BASE),
        NotUsable::Lock(e) => {
            tracing::warn!(package = %id, os_code = ?e.os_code, "không khóa được gói để áp");
            failed(format!("Gói {id}: {e}; chưa thay đổi gì."))
        }
        NotUsable::Applied | NotUsable::Removed => {
            failed(format!("Gói {id}: không áp được; chưa thay đổi gì."))
        }
    })
}

pub fn use_base(
    store: &ReceivedStore,
    incoming: &Path,
    id: &str,
    base: &str,
) -> Result<BaseLock, IpcError> {
    tos_core::received::net::use_base(store, incoming, id, base).map_err(|why| match why {
        NotUsable::Busy => failed(format!(
            "Gói nền {base} đang được dọn hoặc đang bận ở chương trình khác trên máy này; thử lại sau ít phút."
        )),
        NotUsable::Lock(e) => {
            tracing::warn!(package = %id, base = %base, os_code = ?e.os_code, "không khóa được gói nền");
            failed(format!("Gói {id}: {e}; chưa thay đổi gì."))
        }
        NotUsable::Applied => failed(format!(
            "Gói {id}: gói nền {base} đã được áp, hoặc đã làm nền cho một gói tăng dần khác, trên máy này; không áp được, chưa thay đổi gì."
        )),
        NotUsable::Removed => failed(format!(
            "Gói {id}: gói nền {base} đã được dọn khỏi máy này; không áp được, chưa thay đổi gì."
        )),
    })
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
pub(crate) fn unlocked_error(id: &str, e: ModelError) -> IpcError {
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
        let state = PackageState {
            via: Via::Network,
            received_unix: unix_now(),
            encrypted,
            base,
            apply,
            opened: None,
            removed_unix: None,
        };
        if let Err(e) = store.record_received(&id, &state, dir, self.machine.fs(), hold) {
            tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
            return warn(format!("Không ghi được trạng thái gói {id}: {e}"));
        }
        if encrypted {
            tracing::info!(package = %id, incremental = state.base.is_some(), "package locked");
            return Event::PackageLocked { package_id: id };
        }
        match self.import_from(dir, None, None) {
            Ok(ready) => {
                if let Some(m) = &self.manifest
                    && let Err(e) = store.set_opened(&id, opened_of(dir, m), self.machine.fs())
                {
                    tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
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
        let state = match store.read(id) {
            Load::Found(s) if s.via == Via::Network => s,
            _ => return Err(not_here()),
        };
        if state.removed_unix.is_some() {
            return Err(invalid(removed_line(id)));
        }
        self.enter_target()?;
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
                // Gói nền đã bị gói tăng dần khác dùng làm nền (áp chồng sẽ trộn lẫn, ADR 0016 mục 5): hoàn tác không
                // giúp gì.
                if store.consumed_as_base_by_other(&b, Some(id)) {
                    return Err(err(
                        ErrorCode::BaseAlreadyApplied,
                        format!(
                            "Gói {id}: gói nền {b} đã làm nền cho một gói tăng dần khác đã áp trên máy này; áp chồng sẽ trộn lẫn. Gửi lại bản đầy đủ từ máy cũ."
                        ),
                    ));
                }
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
                // Bộ đếm sai theo mã gói nền (`BaseWrongPassword`, hợp đồng P6-3 (a2)): kiểm trước Argon2.
                if self
                    .unlock_failures
                    .get(&b.to_ascii_lowercase())
                    .is_some_and(|n| *n >= MAX_UNLOCK_FAILURES)
                {
                    return Err(invalid(TOO_MANY_WRONG));
                }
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
            let ready = self.import_from(&dir, None, None)?;
            if let Some(m) = &self.manifest {
                // `opened` chỉ để hiển thị (ADR 0016 mục 5): ghi lỗi thì gói vẫn mở, lần sau hiện như chưa mở.
                if let Err(e) = store.set_opened(id, opened_of(&dir, m), self.machine.fs()) {
                    tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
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
            None => tos_package::unlock_pinned(&mut src, &password).map(|(k, pin)| (k, None, pin)),
            Some(bs) => tos_package::unlock_with_base(&mut src, bs, &password)
                .map(|u| (u.key, Some(u.base_key), u.pin)),
        };
        crate::source::argon2_timed(id, base.as_deref(), started, "package unlocked");
        let (key, base_key, pin) = match keys {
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
            // Gói tăng dần mở được, gói nền (đúng byte) thì không: đếm theo mã gói nền, báo như gói nền không khớp
            // (hợp đồng P6-3 (a2); ADR 0016 mục 7).
            Err(UnlockError::BaseWrongPassword(b)) => {
                let n = self
                    .unlock_failures
                    .entry(b.to_ascii_lowercase())
                    .or_default();
                *n = (*n + 1).min(MAX_UNLOCK_FAILURES);
                return Err(err(
                    ErrorCode::BaseMismatch,
                    format!(
                        "Gói {id}: {}; chưa thay đổi gì.",
                        UnlockError::BaseWrongPassword(b)
                    ),
                ));
            }
            Err(UnlockError::Io(e)) => return Err(failed(format!("Mở gói {id}: {e}"))),
            // `Corrupt`: có thể từ kiểm manifest đã giải mã.
            Err(_) => {
                tracing::warn!(package = %id, "gói mã hóa hỏng khi mở khóa");
                return Err(failed(corrupt_after_unlock(id)));
            }
        };
        // 7. Manifest đã xác thực, đọc theo dấu của đúng bản vừa mở khóa (`Pin`, hợp đồng P6-3 (a2)); `manifest.base`
        // khớp `state.base` hai chiều.
        let read = match (&base, &base_key) {
            (Some(b), Some(bk)) => {
                PackageReader::open_encrypted_with_base_pinned(open(id)?, &key, open(b)?, bk, &pin)
            }
            _ => PackageReader::open_encrypted_pinned(open(id)?, &key, &pin),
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
        if let Some(b) = &base {
            self.unlock_failures.remove(&b.to_ascii_lowercase());
        }
        // 8. `opened` bền trước khi đổi gói đang mở.
        let written = store
            .set_opened(id, opened_of(&dir, &manifest), self.machine.fs())
            .map_err(|e| failed(format!("Không ghi được trạng thái gói {id}: {e}")))?;
        if !written {
            return Err(not_here());
        }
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
        self.package_pin = Some(pin);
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
