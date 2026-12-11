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
use tos_package::{PackageIndex, PackageKey, PackageSink, Password};
use tos_transport::FileSink;
use tos_win::access::UserToken;
use tos_win::onedrive::PendingUploads;
use tos_win::profile::KnownFolder;
use tos_win::settings::cloud::CloudFolder;
use tos_win::vss::VssProgress;

use crate::{
    Control, Emit, SendError, SendOrder, SendSink, TASK_POLL, Tasks, err, failed, invalid, lock,
    open_task,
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
    let src = core_src::find_roots(profiles, cloud, &mut notes);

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
    emit: &Emit,
    on_open: &mut dyn FnMut(&tos_model::Item, usize, usize),
) -> Result<(), SendError> {
    match core_src::pack(prep, &mut DynSink(sink), key, on_open) {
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

/// Việc gửi qua mạng giao cho phía mạng (`Pairing::send`). Tiến độ do nơi ghi mạng báo (byte gốc).
/// `ctrl`: tạm dừng/dừng của người dùng, kiểm trước mỗi khối.
///
/// `password` có → gói mã hóa (ADR 0015 mục 1, 7): khóa suy một lần trên luồng mạng ở lần đóng gói đầu, giữ cho các
/// lần nối lại; mật khẩu bị xóa ngay sau đó. Chỉ khối đã mã hóa đi qua dây, không bao giờ mật khẩu hay khóa. Nơi ghi
/// không dọn được khối cũ (`prune` → `Unsupported`: nơi ghi chưa bật `enable_prune`) → dừng hẳn với lời báo rõ, không
/// thử lại. Nơi ghi mạng của agent bật `enable_prune` (P6-1b); máy mới từ chối `prune` → `real::send_stopped`.
pub(crate) fn send_order(
    mut prep: Scan,
    emit: Emit,
    ctrl: Arc<Control>,
    password: Option<Password>,
) -> SendOrder {
    let id = prep.manifest.package_id.clone();
    let mut password = password;
    let mut key: Option<PackageKey> = None;
    SendOrder {
        package_id: id.clone(),
        total_bytes: prep.total_bytes,
        pack: Box::new(move |sink| {
            if let Some(p) = password.take() {
                key = Some(PackageKey::derive(&p, &id).map_err(|e| {
                    SendError::Fatal(format!("Không tạo được khóa mã hóa gói: {e}"))
                })?);
            }
            let mut sink = Controlled {
                inner: DynSink(sink),
                ctrl: &ctrl,
            };
            match pack_once(&mut prep, &mut sink, key.as_ref(), &emit, &mut |_, _, _| {}) {
                Err(SendError::Sink(e))
                    if key.is_some() && e.kind() == io::ErrorKind::Unsupported =>
                {
                    Err(SendError::Fatal(
                        "Bản này chưa gửi được gói mã hóa qua mạng (máy mới chưa dọn được khối cũ); \
                         xuất gói ra ổ rời, hoặc gửi không mã hóa."
                            .into(),
                    ))
                }
                r => r,
            }
        }),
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
pub(crate) fn export(cx: &Ctx, mut prep: Scan, root: &Path, password: Option<Password>) {
    let id = prep.manifest.package_id.clone();
    let total = prep.total_bytes;
    let emit = cx.emit.clone();
    let mut last: Option<Instant> = None;
    let key = password.map(|p| PackageKey::derive(&p, &id)).transpose();
    let encrypted = matches!(key, Ok(Some(_)));
    let r = match key {
        Err(e) => Err(format!("Không tạo được khóa mã hóa gói: {e}")),
        Ok(key) => export_loop(cx, &mut prep, root, key.as_ref(), &mut last),
    };
    prep.finish(&mut AgentNotes(emit.clone()));
    lock(&cx.state).stage = Stage::Done;
    match r {
        Ok(()) => {
            tracing::info!(package = %id, encrypted, "package exported");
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

/// Ghi gói cho tới khi xong hoặc lỗi; mục đọc lỗi → mở lại nơi ghi và ghi lại.
fn export_loop(
    cx: &Ctx,
    prep: &mut Scan,
    root: &Path,
    key: Option<&PackageKey>,
    last: &mut Option<Instant>,
) -> Result<(), String> {
    let id = prep.manifest.package_id.clone();
    let total = prep.total_bytes;
    let emit = cx.emit.clone();
    loop {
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
        match pack_once(prep, &mut sink, key, &emit, &mut on_open) {
            Ok(()) => return Ok(()),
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
