//! Phần nối mạng của gói đã nhận (ADR 0016 mục 5–6), dùng chung cho agent và `tos-cli` đích: một hàm điều kiện gói
//! nền cho danh sách `Info`, `Fetch`, `Open { base }`; giữ gói nền khi nhận (`held` + khóa dùng `held.lock`); `prune`,
//! `open` theo `state.json`; và [`wire`] nối tất cả vào `NetReceiver`. Chỉ có khi bật feature `net` (GUI không kéo
//! theo tokio/rustls). Làn C.
//!
//! Log chỉ ghi mã gói (ADR 0008).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tos_package::{INDEX, MANIFEST, PackageSource};
use tos_transport::NetReceiver;
use tos_transport::file::FileSource;
use tos_transport::net::{
    BaseCandidate, FetchRefusal, MAX_BASE_CANDIDATES, OpenRefusal, PruneRefusal, TargetReply,
};

use super::{
    BaseLock, Load, LockError, LockMode, NoOpen, NoPrune, NotBase, ReceivedStore, Via, is_link,
    opened_on_disk,
};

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
    store
        .open_refusal(id)
        .map_or(Ok(()), |why| Err(open_refusal(why)))
}

/// [`open_verdict`], và bị từ chối thì báo `note(id, lý do)` (CLI in một dòng vì máy này vẫn chờ kết nối khác).
pub fn open_check(
    store: &ReceivedStore,
    id: &str,
    note: impl Fn(&str, NoOpen),
) -> Result<(), OpenRefusal> {
    let Some(why) = store.open_refusal(id) else {
        return Ok(());
    };
    note(id, why);
    Err(open_refusal(why))
}

fn open_refusal(why: NoOpen) -> OpenRefusal {
    match why {
        NoOpen::Applying => OpenRefusal::Applying,
        NoOpen::Applied => OpenRefusal::Applied,
        NoOpen::InUseAsBase => OpenRefusal::InUseAsBase,
    }
}

/// Gói nền `base` không dùng được cho lần áp gói tăng dần ([`use_base`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotUsable {
    /// Bên dọn (chương trình khác) đang giữ khóa.
    Busy,
    /// Không khóa được (thư mục là liên kết, reparse point, lỗi đĩa).
    Lock(LockError),
    /// Đã dọn (dấu `removed_unix`), thiếu `manifest.json`/`index.json`, hay không còn `state.json`.
    Removed,
    /// Gói nền đã/đang áp (hay `state.json` hỏng) — có thể do một lần áp khác trong lúc chờ người dùng đồng ý.
    Applied,
}

/// Bên áp gói tăng dần `applying` nền `base` (bên gọi **đã ghi `applying`** cho `applying`): lấy khóa dùng gói nền,
/// giữ suốt lần áp, **rồi** kiểm gói nền còn nguyên (chưa có dấu đã dọn, còn `manifest.json` + `index.json`), chưa áp,
/// và chưa bị gói tăng dần **khác** dùng làm nền (đang áp, đã áp, đã hoàn tác: áp chồng sẽ trộn lẫn, ADR 0016 mục 5).
/// Kiểm lại vì bên gọi đã kiểm trước khi hỏi người dùng, lần áp khác có thể đã xen vào. Hai gói tăng dần cùng nền đua
/// nhau: mỗi bên ghi `applying` của mình trước rồi mới kiểm bên kia, nên nhiều nhất một bên đi tiếp.
pub fn use_base(
    store: &ReceivedStore,
    incoming: &Path,
    applying: &str,
    base: &str,
) -> Result<BaseLock, NotUsable> {
    let lock = match store.lock(base, LockMode::Use) {
        Ok(Some(l)) => l,
        Ok(None) => return Err(NotUsable::Busy),
        Err(e) => return Err(NotUsable::Lock(e)),
    };
    let state = match store.read(base) {
        Load::Found(s) => s,
        Load::Missing => return Err(NotUsable::Removed),
        Load::Corrupt => return Err(NotUsable::Applied),
    };
    let removed = state.removed_unix.is_some();
    if !removed
        && (!state.apply.not_applied() || store.consumed_as_base_by_other(base, Some(applying)))
    {
        return Err(NotUsable::Applied);
    }
    let intact = package_dir(incoming, base)
        .is_some_and(|d| d.join(MANIFEST).is_file() && d.join(INDEX).is_file());
    if removed || !intact {
        return Err(NotUsable::Removed);
    }
    Ok(lock)
}

/// Bên áp gói `id` (agent `Start`, CLI `apply`; bên gọi **đã ghi `applying`**): có chương trình khác trên máy đang giữ
/// gói này làm gói nền cho một lần nhận qua mạng không (khóa dùng `held.lock`, [`hold_base`]). Thử khóa dọn rồi nhả
/// ngay. Thứ tự "ghi trước, đọc sau", đối xứng với `hold_base` (lấy khóa dùng rồi mới đọc `state.json`): bên nhận đã
/// cầm khóa → ở đây không lấy được khóa dọn (`Busy`); bên nhận lấy khóa sau → đọc thấy `applying` → từ chối làm nền.
/// Lỗi khóa khác (`Lock`) cũng phải từ chối. Bỏ qua chỉ khi không có `state.json` hay gói không nhận qua mạng (không
/// gì có thể giữ nó làm nền); `state.json` đọc lỗi thì vẫn thử khóa. Trong cùng tiến trình agent còn kiểm `held`.
pub fn not_held_elsewhere(store: &ReceivedStore, id: &str) -> Result<(), NotUsable> {
    match store.read(id) {
        Load::Missing => return Ok(()),
        Load::Found(s) if s.via != Via::Network => return Ok(()),
        Load::Found(_) | Load::Corrupt => {}
    }
    match store.lock(id, LockMode::Clean) {
        Ok(Some(_probe)) => Ok(()),
        Ok(None) => Err(NotUsable::Busy),
        Err(e) => Err(NotUsable::Lock(e)),
    }
}

/// `info` gửi máy nguồn mỗi lần ghép đôi/nối lại (JSON `TargetInfo`); không có thì gửi `{}`.
pub type TargetInfo = Arc<dyn Fn() -> Vec<u8> + Send + Sync>;

/// Nối điều kiện gói nền, `Fetch`, `Open { base }`, `open`, `prune` vào `rx` (agent và `tos-cli receive` dùng chung).
/// `held`/`held_lock`: gói nền của lần nhận và khóa dùng của nó; bên gọi lấy khóa ra khi `serve` trả về và chỉ nhả
/// sau khi ghi `state.json` ([`ReceivedStore::record_received`]). `on_open_refused`: báo người dùng khi máy nguồn gửi
/// lại một gói bị chặn ở `open` (CLI in một dòng; agent bỏ qua).
pub fn wire(
    rx: &mut NetReceiver,
    store: ReceivedStore,
    incoming: &Path,
    info: Option<TargetInfo>,
    held: &Arc<Mutex<Option<String>>>,
    held_lock: &Arc<Mutex<Option<BaseLock>>>,
    on_open_refused: impl Fn(&str, NoOpen) + Send + 'static,
) {
    let (st, inc) = (store.clone(), incoming.to_path_buf());
    rx.set_target_info(move |_ctx| TargetReply {
        target: info.as_ref().map_or_else(|| b"{}".to_vec(), |f| f()),
        // Kết nối nối lại: transport chỉ giữ gói đã cho ở lần ghép bằng mã gần nhất.
        bases: base_candidates(&st, &inc),
    });
    let (st, inc) = (store.clone(), incoming.to_path_buf());
    rx.set_fetch(move |req| {
        if !req.listed {
            // Chỉ để có lý do; không đọc byte nào.
            base_candidate(&st, &inc, req.package_id).map_err(fetch_refusal)?;
            return Err(FetchRefusal::NotListed);
        }
        fetch(&st, &inc, req.package_id, req.name)
    });
    let (st, inc, hold, slot) = (
        store.clone(),
        incoming.to_path_buf(),
        held.clone(),
        held_lock.clone(),
    );
    rx.set_base_check(move |base| {
        let lock = hold_base(&hold, &st, &inc, base).map_err(fetch_refusal)?;
        // Khóa mới lấy xong mới thả khóa cũ (cùng gói: hai khóa dùng chung được).
        *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(lock);
        Ok(())
    });
    let st = store.clone();
    rx.set_open_check(move |id| open_check(&st, id, &on_open_refused));
    rx.set_prune_check(move |id| prune_verdict(&store, id));
}
