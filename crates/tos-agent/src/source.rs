//! Vai máy nguồn của agent (ADR 0011 phần C): quét, chọn, gửi qua mạng hoặc xuất ra ổ rời.
//!
//! Máy nguồn chỉ được đọc: dữ liệu đọc từ bản chụp VSS (nếu có quyền); chỉ ghi gói vào thư mục
//! người dùng chọn trên ổ không chứa dữ liệu đang chuyển, hoặc gửi qua mạng. Một lần `scan` = một
//! mã gói và một bản chụp, giữ tới khi gửi/xuất xong, lỗi hẳn, dừng hoặc quét lại.

use std::collections::BTreeSet;
use std::io;
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;

use tos_core::source::{self as core_src, Gathered, Notes, PackError, Prepared};
use tos_ipc::{ErrorCode, Event, IpcError, Phase, Progress, Reply, UserOp, UserTaskOutcome};
use tos_model::{
    Collected, Collector, ItemKind, Manifest, ModelError, Plan, RunContext, Sid, UserProfile,
};
use tos_package::{
    BaseInput, INDEX, MANIFEST, MAX_METADATA_BLOB, PackageIndex, PackageKey, PackageSink,
    PackageSource, Password, reused_bytes,
};
use tos_transport::FileSink;
use tos_win::access::UserToken;
use tos_win::onedrive::PendingUploads;
use tos_win::profile::KnownFolder;
use tos_win::settings::cloud::CloudFolder;
use tos_win::vss::VssProgress;

use crate::{
    BaseUnlock, Control, Emit, SendError, SendJob, SendOrder, SendSink, TASK_POLL, Tasks, err,
    failed, invalid, lock, open_task,
};

/// Collector chỉ đọc được dữ liệu của **phiên đang chạy** (API theo phiên): agent (dịch vụ) không
/// chạy chúng mà nhờ GUI chạy trong phiên user (`UserOp::Collect`, ADR 0007 mục 4).
pub const SESSION_COLLECTORS: &[&str] = &["printer", "mapped_drive", "credential", "certificate"];

/// Khoảng giữa hai lần phát tiến độ (ADR 0011 mục 2: tối đa 4 lần/giây).
const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

/// Phần chạm máy nguồn; test dùng thư mục tạm và collector giả.
pub trait SourceEnv: Send + Sync {
    /// Hồ sơ user trên máy và Known Folder của họ.
    fn profiles(
        &self,
        notes: &mut dyn Notes,
    ) -> Result<Vec<(UserProfile, Vec<KnownFolder>)>, ModelError>;
    /// Thư mục đồng bộ đám mây của `profiles`.
    fn cloud(&self, profiles: &[UserProfile]) -> Vec<CloudFolder>;
    /// Collector cài đặt (máy thật: `tos_core::source::setting_collectors`).
    fn collectors(&self) -> Vec<Box<dyn Collector>>;
    /// Đọc từ bản chụp VSS (cần admin).
    fn vss(&self) -> bool;
    /// Token của tiến trình GUI nếu GUI chạy bằng `user` (ADR 0010 mục 4 bước 1); `None` → bỏ
    /// mọi luồng của mục phiên user đó.
    fn user_token(&self, user: &Sid) -> Option<UserToken>;
    /// Chữ ổ hệ thống của máy này: không ghi gói lên đó.
    fn system_drive(&self) -> Option<char>;
    /// Ổ `letter` là ổ cắm ngoài (bus USB/SD hay tháo rời; máy thật dò như `tos-cli`:
    /// `tos_win::disk::volumes` + `is_external`). `None`: không biết, không cảnh báo.
    fn drive_external(&self, _letter: char) -> Option<bool> {
        None
    }
    /// Kiểm ổ ghi gói của `export_to` (máy cũ chỉ được đọc). Chỉ test tắt (thư mục tạm nằm trên ổ
    /// hệ thống).
    fn guard_export(&self) -> bool {
        true
    }
    /// Vật đi kèm mỗi bản quét, drop cùng lúc với bản quét (và bản chụp VSS của nó). Máy thật:
    /// không có. Test: đếm bản quét còn giữ, để kiểm bản chụp được bỏ trên mọi đường.
    fn hold(&self) -> Option<Box<dyn Send + Sync>> {
        None
    }
    /// File OneDrive chưa tải lên của `user`, mỗi thư mục OneDrive một kết quả (P4-12).
    fn pending_uploads(&self, _user: &UserProfile) -> Vec<Result<PendingUploads, String>> {
        Vec::new()
    }
    /// Quét app đã cài khi quét máy (P5-1b). Mặc định không quét (test không cần winget hay app thật); máy thật:
    /// quy tắc trong `rules\` cạnh chương trình.
    fn apps(&self) -> Option<core_src::AppScanConfig> {
        None
    }
}

/// Một bản quét: dữ liệu đã chuẩn bị (kèm bản chụp) và vật giữ của [`SourceEnv::hold`].
pub(crate) struct Scan {
    prep: Prepared,
    _hold: Option<Box<dyn Send + Sync>>,
}

impl Scan {
    /// Báo VSS xong rồi bỏ bản chụp (cảnh báo writer qua `notes`).
    fn finish(self, notes: &mut dyn Notes) {
        let Scan { prep, _hold } = self;
        prep.finish(notes);
    }
}

impl Deref for Scan {
    type Target = Prepared;
    fn deref(&self) -> &Prepared {
        &self.prep
    }
}

impl DerefMut for Scan {
    fn deref_mut(&mut self) -> &mut Prepared {
        &mut self.prep
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Chưa quét lần nào.
    Idle,
    Scanning,
    /// Đã quét: `set_plan` gọi lại được; `start`/`export_to` nhận việc.
    Scanned,
    /// Đang gửi qua mạng hoặc đang xuất.
    Sending,
    /// Gửi xong, lỗi hoặc dừng: quét lại để chọn lại.
    Done,
}

pub(crate) struct State {
    pub stage: Stage,
    /// Bản quét chờ chọn; lấy ra khi gửi/xuất. Bỏ (drop) = bỏ bản chụp.
    pub prep: Option<Scan>,
    pub plan: Option<Plan>,
}

/// Vai máy nguồn của một agent.
pub(crate) struct Source {
    pub env: Arc<dyn SourceEnv>,
    pub state: Arc<Mutex<State>>,
}

impl Source {
    pub fn new(env: Arc<dyn SourceEnv>) -> Self {
        Self {
            env,
            state: Arc::new(Mutex::new(State {
                stage: Stage::Idle,
                prep: None,
                plan: None,
            })),
        }
    }

    pub fn stage(&self) -> Stage {
        lock(&self.state).stage
    }

    /// `set_plan` của máy nguồn (bảng ADR 0011 mục 1).
    pub fn set_plan(&self, plan: Plan) -> Result<Reply, IpcError> {
        let mut st = lock(&self.state);
        match st.stage {
            Stage::Scanned => {}
            Stage::Idle => return Err(invalid("Chưa quét máy này; quét trước khi chọn.")),
            Stage::Scanning => return Err(invalid("Đang quét; đợi quét xong rồi chọn.")),
            Stage::Sending => {
                return Err(invalid("Đang gửi gói; không đổi lựa chọn được nữa."));
            }
            Stage::Done => {
                return Err(invalid(
                    "Gói của lần quét này đã gửi hoặc đã dừng; quét lại để chọn lại.",
                ));
            }
        }
        if !plan.user_map.is_empty() {
            return Err(err(
                ErrorCode::BadRequest,
                "Máy cũ không ánh xạ tài khoản; việc đó làm trên máy mới.",
            ));
        }
        let prep = st
            .prep
            .as_ref()
            .ok_or_else(|| invalid("Chưa quét máy này; quét trước khi chọn."))?;
        prep.manifest
            .narrowed(&plan)
            .map_err(|e| err(ErrorCode::BadRequest, format!("Lựa chọn không hợp lệ: {e}")))?;
        st.plan = Some(plan);
        Ok(Reply::Ok)
    }

    /// Lấy bản quét đã thu về lựa chọn để gửi/xuất; trạng thái sang `Sending`.
    pub fn take_for_send(&self) -> Result<Scan, IpcError> {
        let mut st = lock(&self.state);
        if st.stage != Stage::Scanned {
            return Err(invalid(match st.stage {
                Stage::Sending => "Đang gửi gói.",
                Stage::Done => "Gói của lần quét này đã gửi hoặc đã dừng; quét lại để gửi lại.",
                _ => "Chưa quét máy này.",
            }));
        }
        let plan = st
            .plan
            .clone()
            .ok_or_else(|| invalid("Chưa chọn nội dung chuyển (set_plan)."))?;
        let mut prep = st
            .prep
            .take()
            .ok_or_else(|| invalid("Chưa quét máy này."))?;
        if let Err(e) = prep.narrow(&plan) {
            st.prep = Some(prep);
            return Err(err(
                ErrorCode::BadRequest,
                format!("Lựa chọn không hợp lệ: {e}"),
            ));
        }
        st.stage = Stage::Sending;
        Ok(prep)
    }

    /// Kiểm ổ ghi gói (máy cũ chỉ được đọc) theo bản quét hiện có. `Ok(Some(..))`: được ghi
    /// nhưng nên đổi ổ (lời cảnh báo).
    pub fn check_export_dir(&self, dir: &Path) -> Result<Option<String>, IpcError> {
        if !self.env.guard_export() {
            return Ok(None);
        }
        let st = lock(&self.state);
        let drives = st
            .prep
            .as_ref()
            .map(|p| p.drives().clone())
            .unwrap_or_default();
        let abs =
            std::path::absolute(dir).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        let letter = core_src::drive_letter(&abs);
        let external = letter.and_then(|l| self.env.drive_external(l));
        export_drive_ok(letter, self.env.system_drive(), &drives, external)
    }
}

/// Ổ ghi gói: phải có chữ ổ, không phải ổ hệ thống, không chứa dữ liệu đang chuyển (ổ đang chụp
/// VSS còn làm phình vùng shadow). Ổ cố định khác (`external = Some(false)`) thì được nhưng cảnh
/// báo (ADR 0018): không chặn vì ổ cứng rời USB cũng hay báo `DRIVE_FIXED`.
pub(crate) fn export_drive_ok(
    letter: Option<char>,
    system: Option<char>,
    sources: &BTreeSet<char>,
    external: Option<bool>,
) -> Result<Option<String>, IpcError> {
    let pick = "Hãy cắm ổ cứng rời và chọn thư mục trên ổ đó.";
    let bad = |m: String| Err(err(ErrorCode::BadRequest, m));
    let Some(letter) = letter else {
        return bad(format!("Thư mục gói phải nằm trên một ổ có chữ ổ. {pick}"));
    };
    if Some(letter) == system {
        return bad(format!(
            "Không ghi gói lên ổ {letter}: của chính máy cũ (máy cũ chỉ được đọc). {pick}"
        ));
    }
    if sources.contains(&letter) {
        return bad(format!(
            "Không ghi gói lên ổ {letter}: ổ này chứa dữ liệu đang chuyển. {pick}"
        ));
    }
    Ok((external == Some(false)).then(|| {
        format!(
            "Ổ {letter}: là ổ trong của máy cũ; gói sẽ nằm lại trên máy này. Nên dùng ổ cứng rời."
        )
    }))
}

/// Lời nhắn của quét/đóng gói: cảnh báo → `Event::Warning`, thông tin → nhật ký.
struct AgentNotes(Emit);

impl Notes for AgentNotes {
    fn say(&mut self, msg: &str) {
        tracing::info!(message = %msg, "source");
    }

    fn warn(&mut self, msg: &str) {
        (self.0)(Event::Warning {
            message: msg.to_string(),
        });
    }

    fn vss(&mut self, step: VssProgress) {
        (self.0)(Event::Progress(snapshot_progress(step)));
    }
}

/// Bước VSS → `Progress { phase: Snapshot }` (P4-12): bước thứ `index` trên `total` của cùng
/// giai đoạn (tạo hoặc giải phóng), nhãn tiếng Việt không chứa đường dẫn.
pub(crate) fn snapshot_progress(p: VssProgress) -> Progress {
    Progress {
        phase: Phase::Snapshot,
        done_bytes: 0,
        total_bytes: 0,
        done_items: u64::from(p.index.saturating_sub(1)),
        total_items: u64::from(p.total),
        current: Some(p.step.label().to_string()),
        bytes_per_sec: 0,
    }
}

/// Cảnh báo file OneDrive chưa tải lên của các user được quét (P4-12).
fn warn_pending_uploads(env: &dyn SourceEnv, users: &[UserProfile], notes: &mut dyn Notes) {
    for u in users {
        for r in env.pending_uploads(u) {
            match r {
                Ok(p) => {
                    if let Some(m) = core_src::onedrive_warning(&u.account, &p) {
                        notes.warn(&m);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "onedrive pending uploads");
                    notes.warn(&format!(
                        "Không kiểm được file OneDrive chưa tải lên của {}; hãy mở OneDrive trên \
                         máy cũ và đợi đồng bộ xong trước khi chuyển.",
                        u.account
                    ));
                }
            }
        }
    }
}

/// Phần chung của các việc máy nguồn chạy trên luồng riêng.
pub(crate) struct Ctx {
    pub env: Arc<dyn SourceEnv>,
    pub state: Arc<Mutex<State>>,
    pub tasks: Arc<Mutex<Tasks>>,
    pub emit: Emit,
    pub gui_user: Option<Sid>,
    pub ctrl: Arc<Control>,
}

fn cancelled() -> IpcError {
    err(ErrorCode::Cancelled, "Đã dừng quét.")
}

/// Quét (luồng riêng): hồ sơ, thư mục dữ liệu, cài đặt (loại theo phiên nhờ GUI thu), bản chụp,
/// kiểm luồng của mục user bằng token GUI. Thành công → lưu bản quét, trạng thái `Scanned`.
pub(crate) fn scan(cx: &Ctx, users: Option<Vec<Sid>>) -> Result<Manifest, IpcError> {
    let r = new_package_id().and_then(|id| scan_inner(cx, users, id));
    let mut st = lock(&cx.state);
    match r {
        Ok(prep) => {
            let m = prep.manifest.clone();
            // ADR 0008: chỉ log mã gói, số mục, số byte.
            tracing::info!(package = %m.package_id, items = m.items.len(), bytes = prep.total_bytes, "scanned");
            st.prep = Some(prep);
            st.plan = None;
            st.stage = Stage::Scanned;
            Ok(m)
        }
        Err(e) => {
            st.prep = None;
            st.plan = None;
            st.stage = Stage::Idle;
            Err(e)
        }
    }
}

fn scan_inner(cx: &Ctx, users: Option<Vec<Sid>>, package_id: String) -> Result<Scan, IpcError> {
    let mut notes = AgentNotes(cx.emit.clone());
    (cx.emit)(Event::Progress(Progress {
        phase: Phase::Scanning,
        done_bytes: 0,
        total_bytes: 0,
        done_items: 0,
        total_items: 0,
        current: None,
        bytes_per_sec: 0,
    }));
    let mut profiles = cx.env.profiles(&mut notes).map_err(failed)?;
    if let Some(want) = &users {
        for sid in want {
            if !profiles.iter().any(|(u, _)| &u.sid == sid) {
                return Err(err(
                    ErrorCode::BadRequest,
                    format!("Máy này không có hồ sơ của user {}.", sid.0),
                ));
            }
        }
        profiles.retain(|(u, _)| want.contains(&u.sid));
    }
    if profiles.is_empty() {
        return Err(failed("Máy này không có hồ sơ user nào để chuyển."));
    }
    let list: Vec<UserProfile> = profiles.iter().map(|(u, _)| u.clone()).collect();
    warn_pending_uploads(cx.env.as_ref(), &list, &mut notes);
    let cloud = cx.env.cloud(&list);
    let src = core_src::find_roots(profiles, cloud, &mut notes).with_apps(cx.env.apps());

    let (session, local): (Vec<_>, Vec<_>) =
        cx.env.collectors().into_iter().partition(|c| {
            c.context() == RunContext::User && SESSION_COLLECTORS.contains(&c.name())
        });
    let mut gathered: Gathered = core_src::collect_settings(&local, &list, &mut notes);
    if cx.ctrl.cancel.load(Ordering::Acquire) {
        return Err(cancelled());
    }
    // Loại theo phiên: chỉ thu được của user đang chạy GUI, nếu user đó được chọn.
    if let Some(gui) = cx
        .gui_user
        .as_ref()
        .filter(|g| list.iter().any(|u| &u.sid == *g))
    {
        for c in &session {
            let group = core_src::group_of(c.name(), RunContext::User);
            match collect_in_session(cx, c.name(), gui)? {
                Ok(got) => gathered.extend(
                    accept_session_items(got, gui)
                        .into_iter()
                        .map(|col| (group.clone(), RunContext::User, col)),
                ),
                Err(why) => notes.warn(&format!("không thu được {group}: {why}")),
            }
        }
    }
    let mut prep = Scan {
        prep: core_src::prepare(src, gathered, cx.env.vss(), package_id, &mut notes)
            .map_err(|e| failed(format!("Quét máy: {e}")))?,
        _hold: cx.env.hold(),
    };
    // ADR 0010 mục 4: luồng của mục phiên user chỉ giữ khi chính user đó đọc được nguồn.
    for u in list {
        let token = match &cx.gui_user {
            Some(g) if g == &u.sid => cx.env.user_token(&u.sid),
            _ => None,
        };
        prep.normalize_user(&u.sid, token.as_ref());
    }
    Ok(prep)
}

/// Nhờ GUI chạy collector `name` trong phiên của `user`; chờ kết quả hoặc lệnh dừng.
/// `Ok(Err(lý do))`: GUI báo không thu được (cảnh báo, bỏ loại đó).
fn collect_in_session(
    cx: &Ctx,
    name: &str,
    user: &Sid,
) -> Result<Result<Vec<Collected>, String>, IpcError> {
    let (tx, rx) = mpsc::channel();
    let task_id = open_task(
        &cx.tasks,
        &cx.emit,
        user.clone(),
        UserOp::Collect {
            collector: name.to_string(),
        },
        Some(tx),
    );
    let outcome = loop {
        match rx.recv_timeout(TASK_POLL) {
            Ok(o) => break o,
            Err(mpsc::RecvTimeoutError::Timeout) if !cx.ctrl.cancel.load(Ordering::Acquire) => {}
            Err(_) => {
                lock(&cx.tasks).open.remove(&task_id);
                return Err(cancelled());
            }
        }
    };
    Ok(match outcome {
        UserTaskOutcome::Collected(v) => Ok(v),
        UserTaskOutcome::Failed { message } => Err(message),
        _ => Err("giao diện trả kết quả không khớp việc thu".into()),
    })
}

/// Mục GUI thu trong phiên chỉ được là **cài đặt của chính user đó**: không nhận file (agent đọc
/// bằng quyền admin) hay mục của user khác/của máy. Luồng của chúng còn qua kiểm token sau đó.
fn accept_session_items(got: Vec<Collected>, user: &Sid) -> Vec<Collected> {
    let total = got.len();
    let kept: Vec<Collected> = got
        .into_iter()
        .filter(|c| c.owner.as_ref() == Some(user) && matches!(c.kind, ItemKind::Setting(_)))
        .collect();
    if kept.len() < total {
        tracing::warn!(dropped = total - kept.len(), "session items not accepted");
    }
    kept
}

/// Nơi ghi gói đổi kiểu cho `tos_core::source::pack` (cần kiểu có cỡ).
struct DynSink<'a>(&'a mut dyn SendSink);

impl PackageSink for DynSink<'_> {
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        self.0.put(name, data)
    }
    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        self.0.has(name, blake3)
    }
    fn finish(&mut self) -> io::Result<()> {
        self.0.finish()
    }
    // Phải chuyển tiếp: mặc định `Unsupported` làm mọi gói mã hóa lỗi ghi (ADR 0015 mục 7).
    fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> {
        self.0.prune(keep)
    }
}

/// Đóng gói một lần vào `sink`: mục đọc lỗi → bỏ mục, cảnh báo, `Retry` (mở lại nơi ghi).
fn pack_once(
    prep: &mut Prepared,
    sink: &mut dyn SendSink,
    key: Option<&PackageKey>,
    base: Option<&BaseInput>,
    emit: &Emit,
    on_open: &mut dyn FnMut(&tos_model::Item, usize, usize),
) -> Result<(), SendError> {
    match core_src::pack(prep, &mut DynSink(sink), key, base, on_open) {
        Ok(_) => Ok(()),
        Err(PackError::Unreadable(id, e)) => {
            if let Some(message) = prep.drop_unreadable(id, &e.to_string()) {
                emit(Event::Warning { message });
            }
            Err(SendError::Retry)
        }
        Err(PackError::Other(ModelError::Io(e))) => Err(SendError::Sink(e)),
        Err(PackError::Other(e)) => Err(SendError::Sink(io::Error::other(e.to_string()))),
    }
}

/// ADR 0016 mục 6: gói nền giải mã không được bằng mật khẩu của `start`, hoặc không phải bản gửi trước đúng mã đã
/// chọn. Một câu cho mọi lý do: không cho biết sai mật khẩu hay sai loại gói.
pub const BASE_UNUSABLE: &str = "Không dùng được bản gửi trước trên máy mới làm nền (khác mật khẩu, hoặc không phải bản gửi trước); gửi bản đầy đủ.";

/// Việc gửi qua mạng giao cho phía mạng (`Pairing::send`). Tiến độ do nơi ghi mạng báo (byte gốc).
/// `ctrl`: tạm dừng/dừng của người dùng, kiểm trước mỗi khối.
///
/// `password` có → gói mã hóa (ADR 0015 mục 1, 7). Mật khẩu đi riêng trong `SendOrder::password`, **không** là trường
/// của việc gửi ([`Outgoing`]): phía mạng chuyển (move) nó vào [`SendJob::prepare`] khi không giữ kết nối nào (ADR 0016
/// mục 6); `prepare` suy khóa gói mới rồi drop mật khẩu, trừ khi còn gói nền chờ mở thì trả lại dưới dạng
/// [`BaseUnlock`] để [`SendJob::take_base`] dùng một lần rồi drop. Chỉ khối đã mã hóa đi qua dây, không bao giờ mật
/// khẩu hay khóa. Nơi ghi không dọn được khối cũ (`prune` → `Unsupported`) → dừng hẳn với lời báo rõ, không thử lại.
/// Máy mới từ chối `prune` → `real::send_stopped`.
pub(crate) fn send_order(
    prep: Scan,
    emit: Emit,
    ctrl: Arc<Control>,
    password: Option<Password>,
    base: Option<String>,
) -> SendOrder {
    SendOrder {
        package_id: prep.manifest.package_id.clone(),
        job: Box::new(Outgoing {
            prep,
            emit,
            ctrl,
            encrypted: password.is_some(),
            key: None,
            chosen: base,
            base: None,
        }),
        password,
    }
}

/// Phần máy nguồn của một lần gửi qua mạng (xem [`send_order`]). **Không có trường mật khẩu** (test
/// `outgoing_holds_no_password` liệt kê đủ trường theo kiểu); khóa gói mới và khóa gói nền (trong `BaseInput`) là
/// `PackageKey`, khóa con bọc `Zeroizing`, xóa khi việc gửi bị drop (xong, lỗi hay hủy).
pub(crate) struct Outgoing {
    pub(crate) prep: Scan,
    pub(crate) emit: Emit,
    pub(crate) ctrl: Arc<Control>,
    /// Gói mã hóa: `pack` từ chối chạy khi chưa có khóa (không bao giờ lặng lẽ gửi gói rõ).
    pub(crate) encrypted: bool,
    pub(crate) key: Option<PackageKey>,
    /// Gói nền người dùng chọn, chưa quyết dùng hay không (`take_base`/`drop_base` xóa).
    pub(crate) chosen: Option<String>,
    /// Gói nền đã mở và kiểm.
    pub(crate) base: Option<(String, BaseInput)>,
}

impl Outgoing {
    fn warn(&self, message: String) {
        (self.emit)(Event::Warning { message });
    }

    /// Gửi bản đầy đủ từ đây (mã gói, khóa gói mới giữ nguyên; khối thừa máy mới dọn bằng `prune`).
    fn full(&mut self) {
        self.chosen = None;
        self.base = None;
        self.prep.manifest.base = None;
    }
}

/// Ghi thời gian một phép Argon2 (suy khóa gói hoặc mở khóa) để đo hạn chờ của GUI trên máy thật (Lead-P6, lượt VM):
/// chỉ mã gói, mã gói nền (nếu có) và số ms. Không bao giờ ghi mật khẩu, độ dài hay tham số Argon2.
pub(crate) fn argon2_timed(package: &str, base: Option<&str>, started: Instant, what: &str) {
    let ms = started.elapsed().as_millis() as u64;
    match base {
        Some(base) => tracing::info!(package = %package, base = %base, ms, "argon2: {what}"),
        None => tracing::info!(package = %package, ms, "argon2: {what}"),
    }
}

/// Gói nền dùng được: hai blob trong trần `MAX_METADATA_BLOB` (transport đã chặn trước khi đọc; kiểm lại ở đây),
/// manifest giải mã và xác thực (AEAD, gắn băm `index.json`) bằng mật khẩu của `start` (Argon2 theo mã gói nền), là
/// bản gửi trước (`presync`, không tăng dần) và đúng mã đã chọn. Không phân biệt lý do khi không dùng được. Từ gói nền
/// chỉ lấy băm hai blob (`BaseRef`) và đoạn khối của file không đổi (`Segment`: tên khối, vị trí, độ dài); đường dẫn,
/// cỡ, ngày sửa trong manifest gói nền chỉ dùng để so với lần quét mới, không chép sang gói mới.
pub(crate) fn open_base(
    package: &str,
    chosen: &str,
    index: Vec<u8>,
    manifest: Vec<u8>,
    unlock: BaseUnlock,
) -> Option<BaseInput> {
    let BaseUnlock(pw) = unlock;
    if index.len() > MAX_METADATA_BLOB || manifest.len() > MAX_METADATA_BLOB {
        return None;
    }
    let mut src = MemBase { index, manifest };
    let t = Instant::now();
    let base = BaseInput::open_encrypted(&mut src, &pw);
    drop(pw);
    argon2_timed(package, Some(chosen), t, "base opened");
    let base = base.ok()?;
    let m = base.manifest();
    // `BaseInput` đã kiểm `base == None` và mã trong manifest trùng index.
    (m.presync && m.base.is_none() && base.package_id().eq_ignore_ascii_case(chosen))
        .then_some(base)
}

impl SendJob for Outgoing {
    fn prepare(&mut self, password: Option<Password>) -> Result<Option<BaseUnlock>, SendError> {
        let Some(pw) = password else {
            return Ok(None);
        };
        if self.key.is_none() {
            let id = &self.prep.manifest.package_id;
            let t = Instant::now();
            let key = PackageKey::derive(&pw, id);
            argon2_timed(id, None, t, "package key derived");
            self.key =
                Some(key.map_err(|e| {
                    SendError::Fatal(format!("Không tạo được khóa mã hóa gói: {e}"))
                })?);
        }
        // Không còn gói nền chờ mở: mật khẩu bị drop ở đây.
        Ok(self.chosen.is_some().then_some(BaseUnlock(pw)))
    }

    fn pending_base(&self) -> Option<&str> {
        self.chosen.as_deref()
    }

    fn take_base(&mut self, index: Vec<u8>, manifest: Vec<u8>, unlock: Option<BaseUnlock>) -> bool {
        let chosen = self.chosen.take();
        let opened = match (&chosen, unlock) {
            (Some(c), Some(u)) => open_base(&self.prep.manifest.package_id, c, index, manifest, u),
            _ => None,
        };
        match (chosen, opened) {
            (Some(chosen), Some(base)) => {
                tracing::info!(package = %self.prep.manifest.package_id, base = %chosen, "base usable");
                self.prep.manifest.base = Some(base.base_ref());
                self.base = Some((chosen, base));
                true
            }
            (chosen, _) => {
                // Chỉ mã gói; không lý do, không nội dung (ADR 0016 mục 6).
                let base = chosen.unwrap_or_default();
                tracing::info!(package = %self.prep.manifest.package_id, base = %base, "base unusable");
                self.full();
                self.warn(BASE_UNUSABLE.into());
                false
            }
        }
    }

    fn drop_base(&mut self, why: String) {
        tracing::info!(package = %self.prep.manifest.package_id, "base dropped, sending full package");
        self.full();
        self.warn(why);
    }

    fn incremental(&self) -> Option<&str> {
        self.base.as_ref().map(|(id, _)| id.as_str())
    }

    fn bytes(&self) -> (u64, u64) {
        let apply = core_src::data_bytes(&self.prep.manifest);
        let reused = self
            .base
            .as_ref()
            .map_or(0, |(_, b)| reused_bytes(&self.prep.manifest, b));
        (apply.saturating_sub(reused), apply)
    }

    fn pack(&mut self, sink: &mut dyn SendSink) -> Result<(), SendError> {
        if self.encrypted && self.key.is_none() {
            return Err(SendError::Fatal(
                "Chưa có khóa mã hóa gói; quét lại rồi gửi lại.".into(),
            ));
        }
        let Self {
            prep,
            emit,
            ctrl,
            key,
            base,
            ..
        } = self;
        let mut sink = Controlled {
            inner: DynSink(sink),
            ctrl: ctrl.as_ref(),
        };
        let base = base.as_ref().map(|(_, b)| b);
        match pack_once(prep, &mut sink, key.as_ref(), base, emit, &mut |_, _, _| {}) {
            Err(SendError::Sink(e)) if key.is_some() && e.kind() == io::ErrorKind::Unsupported => {
                Err(SendError::Fatal(
                    "Bản này chưa gửi được gói mã hóa qua mạng (máy mới chưa dọn được khối cũ); \
                     xuất gói ra ổ rời, hoặc gửi không mã hóa."
                        .into(),
                ))
            }
            r => r,
        }
    }
}

/// `index.json`, `manifest.json` của gói nền lấy bằng `fetch`, đúng byte như máy mới lưu.
struct MemBase {
    index: Vec<u8>,
    manifest: Vec<u8>,
}

impl PackageSource for MemBase {
    fn list(&mut self) -> io::Result<Vec<String>> {
        Ok(vec![INDEX.into(), MANIFEST.into()])
    }
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        match name {
            INDEX => Ok(self.index.clone()),
            MANIFEST => Ok(self.manifest.clone()),
            _ => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }
}

/// Nơi ghi tôn trọng lệnh tạm dừng/dừng của việc.
struct Controlled<'a, S> {
    inner: S,
    ctrl: &'a Control,
}

impl<S: PackageSink> PackageSink for Controlled<'_, S> {
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        while self.ctrl.paused.load(Ordering::Acquire) && !self.ctrl.cancel.load(Ordering::Acquire)
        {
            std::thread::sleep(TASK_POLL);
        }
        if self.ctrl.cancel.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "đã dừng"));
        }
        self.inner.put(name, data)
    }
    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        self.inner.has(name, blake3)
    }
    fn finish(&mut self) -> io::Result<()> {
        self.inner.finish()
    }
    fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> {
        self.inner.prune(keep)
    }
}

/// `export_to` (luồng riêng): ghi gói vào `root\<mã gói>`; mục đọc lỗi thì bỏ và ghi lại (khối đã
/// ghi đúng băm không ghi lại). `password` có → gói mã hóa (ADR 0015; khóa suy trên luồng này, Argon2
/// ~64 MiB). Xong → `PackageSent`. Mọi đường kết thúc (kể cả lỗi suy khóa): trạng thái `Done`, bỏ bản chụp.
///
/// `base` có → gói tăng dần trên gói nền đó (bên gọi đã đặt `manifest.base`): tiến độ tính theo byte **phải ghi**
/// (bỏ phần mượn gói nền, ADR 0016 mục 7), file mượn không được mở nên không cộng vào phần đã ghi.
pub(crate) fn export(
    cx: &Ctx,
    mut prep: Scan,
    root: &Path,
    password: Option<Password>,
    base: Option<BaseInput>,
) {
    let id = prep.manifest.package_id.clone();
    let (presync, incremental) = (prep.manifest.presync, base.is_some());
    let emit = cx.emit.clone();
    let mut last: Option<Instant> = None;
    let key = password.map(|p| PackageKey::derive(&p, &id)).transpose();
    let encrypted = matches!(key, Ok(Some(_)));
    // Không bao giờ mở nơi ghi trên thư mục gói nền (mã bản quét ngẫu nhiên, trùng chỉ khi va chạm 128 bit).
    let same = base
        .as_ref()
        .is_some_and(|b| b.package_id().eq_ignore_ascii_case(&id));
    let r = match key {
        _ if same => Err("Mã gói mới trùng mã gói nền; quét lại rồi xuất lại.".into()),
        Err(e) => Err(format!("Không tạo được khóa mã hóa gói: {e}")),
        Ok(key) => export_loop(cx, &mut prep, root, key.as_ref(), base.as_ref(), &mut last),
    };
    prep.finish(&mut AgentNotes(emit.clone()));
    lock(&cx.state).stage = Stage::Done;
    match r {
        Ok(total) => {
            tracing::info!(package = %id, encrypted, presync, incremental, "package exported");
            emit(Event::Progress(Progress {
                phase: Phase::Transferring,
                done_bytes: total,
                total_bytes: total,
                done_items: 0,
                total_items: 0,
                current: None,
                bytes_per_sec: 0,
            }));
            emit(Event::PackageSent { package_id: id });
        }
        Err(message) => emit(Event::Warning { message }),
    }
}

/// Ghi gói cho tới khi xong hoặc lỗi; mục đọc lỗi → mở lại nơi ghi và ghi lại. Trả tổng byte phải ghi của lần
/// cuối (tính lại mỗi lần: mục đọc lỗi bị bỏ khỏi `prep`).
fn export_loop(
    cx: &Ctx,
    prep: &mut Scan,
    root: &Path,
    key: Option<&PackageKey>,
    base: Option<&BaseInput>,
    last: &mut Option<Instant>,
) -> Result<u64, String> {
    let id = prep.manifest.package_id.clone();
    let emit = cx.emit.clone();
    loop {
        let total = prep
            .total_bytes
            .saturating_sub(base.map_or(0, |b| reused_bytes(&prep.manifest, b)));
        let sink = match FileSink::create(root, &id) {
            Ok(s) => s,
            Err(e) => return Err(format!("Mở thư mục gói: {e}")),
        };
        let mut sink = Controlled {
            inner: sink,
            ctrl: &cx.ctrl,
        };
        let mut done = 0u64;
        let mut on_open = |item: &tos_model::Item, n: usize, all: usize| {
            let now = Instant::now();
            if last.is_none_or(|t| now - t >= PROGRESS_EVERY) {
                *last = Some(now);
                emit(Event::Progress(Progress {
                    phase: Phase::Transferring,
                    done_bytes: done.min(total),
                    total_bytes: total,
                    done_items: n.saturating_sub(1) as u64,
                    total_items: all as u64,
                    current: None,
                    bytes_per_sec: 0,
                }));
            }
            done = done.saturating_add(core_src::item_bytes(item));
        };
        match pack_once(prep, &mut sink, key, base, &emit, &mut on_open) {
            Ok(()) => return Ok(total),
            Err(SendError::Retry) => continue,
            Err(_) if cx.ctrl.cancel.load(Ordering::Acquire) => {
                return Err("Đã dừng xuất gói.".into());
            }
            Err(SendError::Sink(e)) => return Err(format!("Ghi gói lỗi: {e}")),
            Err(SendError::Fatal(m)) => return Err(m),
        }
    }
}

/// Mã gói: 16 byte ngẫu nhiên của hệ điều hành, 32 ký tự hex. Không bí mật, nhưng salt của gói mã hóa suy từ nó
/// nên phải là nguồn ngẫu nhiên mật mã (ADR 0015 mục 2, như `tos-cli`); không lùi về nguồn yếu hơn.
pub(crate) fn new_package_id() -> Result<String, IpcError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|_| failed("Không lấy được số ngẫu nhiên của hệ điều hành để tạo mã gói."))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Lấy token GUI theo user (máy thật: `tos_win::access::pipe_client_token`).
pub type TokenFn = Box<dyn Fn(&Sid) -> Option<UserToken> + Send + Sync>;

/// Máy thật: hồ sơ, đám mây, collector của máy này; token GUI qua `token`.
pub struct RealSource {
    pub vss: bool,
    pub token: TokenFn,
}

impl SourceEnv for RealSource {
    fn profiles(
        &self,
        notes: &mut dyn Notes,
    ) -> Result<Vec<(UserProfile, Vec<KnownFolder>)>, ModelError> {
        core_src::real_profiles(notes)
    }
    fn cloud(&self, profiles: &[UserProfile]) -> Vec<CloudFolder> {
        core_src::real_cloud(profiles)
    }
    fn collectors(&self) -> Vec<Box<dyn Collector>> {
        core_src::setting_collectors()
    }
    fn vss(&self) -> bool {
        self.vss
    }
    fn user_token(&self, user: &Sid) -> Option<UserToken> {
        (self.token)(user)
    }
    fn pending_uploads(&self, user: &UserProfile) -> Vec<Result<PendingUploads, String>> {
        core_src::real_pending_uploads(user)
    }
    fn apps(&self) -> Option<core_src::AppScanConfig> {
        core_src::AppScanConfig::beside_exe()
    }
    fn system_drive(&self) -> Option<char> {
        std::env::var("SystemDrive")
            .ok()
            .and_then(|d| core_src::drive_letter(Path::new(&d)))
    }
    fn drive_external(&self, letter: char) -> Option<bool> {
        let vols = tos_win::disk::volumes()
            .inspect_err(|e| tracing::warn!(error = %e, "không dò được loại ổ"))
            .ok()?;
        vols.into_iter()
            .find(|v| v.letter == letter)
            .map(|v| v.is_external())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vss_steps_become_snapshot_progress() {
        use tos_win::vss::{SnapshotMethod, VssStep};
        let p = snapshot_progress(VssProgress {
            method: SnapshotMethod::Com,
            step: VssStep::GatherWriters,
            index: 2,
            total: 5,
        });
        assert_eq!(p.phase, Phase::Snapshot);
        assert_eq!((p.done_items, p.total_items), (1, 5));
        assert_eq!(p.current.as_deref(), Some(VssStep::GatherWriters.label()));
    }

    #[test]
    fn export_drive_rules() {
        let src: BTreeSet<char> = ['C', 'D'].into();
        let code = |r: Result<Option<String>, IpcError>| r.unwrap_err().code;
        let usb = Some(true);
        assert_eq!(
            code(export_drive_ok(Some('C'), Some('C'), &src, usb)),
            ErrorCode::BadRequest
        );
        let e = export_drive_ok(Some('D'), Some('C'), &src, usb).unwrap_err();
        assert!(e.message.contains("dữ liệu đang chuyển"), "{e:?}");
        assert_eq!(
            code(export_drive_ok(None, Some('C'), &src, usb)),
            ErrorCode::BadRequest
        );
        assert_eq!(
            export_drive_ok(Some('E'), Some('C'), &src, usb).unwrap(),
            None
        );
        // ADR 0018: ổ cố định khác ổ hệ thống và ổ đang chụp → được, kèm cảnh báo.
        assert_eq!(
            export_drive_ok(Some('E'), Some('C'), &src, Some(false))
                .unwrap()
                .as_deref(),
            Some("Ổ E: là ổ trong của máy cũ; gói sẽ nằm lại trên máy này. Nên dùng ổ cứng rời.")
        );
        assert_eq!(
            export_drive_ok(Some('E'), Some('C'), &src, None).unwrap(),
            None
        );
    }

    #[test]
    fn session_items_only_own_settings() {
        let me = Sid("S-1-5-21-1-2-3-1001".into());
        let other = Sid("S-1-5-21-1-2-3-1002".into());
        let setting = |owner: Option<&Sid>| Collected {
            owner: owner.cloned(),
            kind: ItemKind::Setting(tos_model::SettingItem {
                kind: tos_model::SettingKind::Credential,
                name: "x".into(),
                payload: serde_json::json!({}),
                streams: vec![],
            }),
        };
        let file = Collected {
            owner: Some(me.clone()),
            kind: ItemKind::Directory(tos_model::DirItem {
                path: tos_model::LogicalPath::new(tos_model::PathRoot::Drive('C'), "Windows")
                    .unwrap(),
                attributes: 0,
                sddl: None,
            }),
        };
        let kept = accept_session_items(
            vec![
                setting(Some(&me)),
                setting(Some(&other)),
                setting(None),
                file,
            ],
            &me,
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].owner.as_ref(), Some(&me));
    }
}
