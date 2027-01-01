//! Bộ xử lý lệnh của `tos-agent` (R-P3-4): nhận `Request` của `tos-ipc`, gọi `tos-core`, trả
//! `Response` và phát `Event`. Làn C.
//!
//! Thuần: phần chạm máy (đĩa, ProfileList, hồ sơ) đi qua [`Machine`], ghép đôi qua mạng đi qua
//! [`Pairing`]; test dùng bản giả. `main.rs` chỉ nối pipe thật (ADR 0003) vào [`Agent`].
//!
//! Request xử lý tuần tự; việc dài (áp gói, hoàn tác) chạy trên luồng riêng và báo bằng
//! `Event::Progress`/`Event::Finished`. Khi có việc, chỉ các lệnh trong [`allowed_while_busy`]
//! được nhận, còn lại trả `InvalidState` (ADR 0009 cuối mục 1).

// Chỉ có trên Windows: tos-agent là dịch vụ admin của Windows (pipe, tos-win). Ngoài Windows crate rỗng, để workspace
// kiểm được trên Linux.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tos_core::app_apply::{self, AppHooks, LaunchRun, Route};
use tos_core::received::{Apply, BaseLock, DriveError, NoApply, NoDrive, ReceivedStore, Removal};
use tos_core::tier_b::{AppPlan, PackageOrigin};
use tos_core::{
    DestProbe, FileApplier, FileJournal, FsOps, Job, ProfileApplier, ProfileOps, TargetMachine,
};
use tos_ipc::{
    AppApplyContext, Call, DriveSpace, ErrorCode, Event, Frame, IpcError, LinkKind,
    PROTOCOL_VERSION, Phase, Progress, Reply, Request, Response, Role, Secret, StartOptions,
    StreamFile, TargetInfo, UnpairReason, UserOp, UserTaskOutcome,
};
use tos_model::{
    Applier, ApplyContext, InstallScope, Item, ItemData, ItemId, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, LAUNCH_TIMEOUT_SECS, Manifest, ModelError, Plan, Report,
    RunContext, Sid,
};
use tos_package::{
    Completeness, Encryption, PackageKey, PackageReader, Password, Pin, UnlockError, Unlocked,
};
use tos_transport::file::{FileSource, check_package_id};

/// Tốc độ ghi ước lượng khi áp từ ổ rời (như `tos-cli`).
pub const APPLY_BYTES_PER_SEC: u64 = 100 * 1024 * 1024;
/// ADR 0007 mục 1: tối đa bấy nhiêu lần giữ chỗ sao lưu mỗi task.
pub const MAX_BACKUPS_PER_TASK: u32 = 16;
/// Tên file trong thư mục journal ghi mã gói của lần chuyển đang mở (chung với `tos-cli`).
const PACKAGE_MARKER: &str = "package.txt";

/// Phần chạm máy đích.
pub trait Machine: Send + Sync + 'static {
    /// Như `tos_core::win::detect_target`: user có hồ sơ + `accounts` chưa đăng nhập lần nào.
    fn target(&self, accounts: &[&str], journal_dir: &Path) -> Result<TargetMachine, ModelError>;
    /// Ổ cố định cục bộ có chữ ổ (`tos_win::disk::volumes`).
    fn drives(&self) -> Result<Vec<DriveSpace>, ModelError>;
    fn profiles(&self) -> &dyn ProfileOps;
    fn fs(&self) -> &dyn FsOps;
    /// Đọc file đích cho planner: kích thước (bản sao lưu khi ghi đè), tiến trình giữ file.
    fn probe(&self) -> &dyn DestProbe;
    /// Applier cài đặt (R-P2-9; máy thật: `tos_core::win::setting_appliers`). Áp mục
    /// `RunContext::Admin` theo `can_apply`; hoàn tác tra theo `name()`. Tạo trên luồng của việc.
    fn settings(&self) -> Vec<Box<dyn Applier>>;
    /// Applier thành phần ứng dụng (P4-3; máy thật: `tos_core::win::app_appliers`, khóa registry). Tách khỏi
    /// [`Machine::settings`]: chạy bằng quyền admin cả với mục của user (ghi vào hive của SID đích), không qua phiên GUI.
    /// Áp và hoàn tác cùng bảng với `settings`.
    fn apps(&self) -> Vec<Box<dyn Applier>> {
        Vec::new()
    }
    /// User đích đang đăng nhập (máy thật: `tos_core::win::user_signed_in`, lỗi đọc coi như đang đăng nhập).
    fn user_signed_in(&self, _sid: &Sid) -> bool {
        false
    }
    /// ACL cây chương trình của app đạt, kiểm **mới** ngay trước pha bật (ADR 0014 mục 2.10; máy thật:
    /// `tos_core::win::tree_secure_now`). Mặc định không đạt: service/task của app không được bật.
    fn tree_secure(&self, _install_dir: &Path) -> bool {
        false
    }
    /// Mã lần chạy (32 hex chữ thường, ADR 0014 mục 2.2) cho một lần áp. Mặc định `None`: lõi không dựng ngữ cảnh app,
    /// mọi mục tầng B thành việc làm tay.
    fn new_run_id(&self) -> Option<String> {
        None
    }
    /// Gỡ hive `NTUSER.DAT` còn nạp ở `HKEY_USERS\TransferOS-<SID>` từ lần chạy trước bị chết giữa chừng (máy thật:
    /// `tos_core::win::unload_stale_hives`). Gọi một lần trong [`Agent::new`].
    fn unload_stale_hives(&self) {}
    /// Điền `target.setting_space` cho mục cài đặt có luồng đã chọn (ADR 0010 mục 5; máy thật:
    /// `tos_core::win::fill_setting_space`). Mặc định không điền: planner cảnh báo và ước lượng.
    fn fill_setting_space(&self, _target: &mut TargetMachine, _manifest: &Manifest, _plan: &Plan) {}
}

/// Nơi agent giải luồng của mục cài đặt ra file cho applier phiên user (ADR 0010 mục 6; máy thật:
/// `tos_core::win::Staging`, mở lười qua [`LazyStaging`]).
pub trait StageArea: Send + Sync {
    /// Giải các luồng của `item` cho task `task_id` của `user`. Lỗi → đã dọn, không gửi task.
    fn stage(
        &self,
        task_id: u64,
        user: &Sid,
        item: &Item,
        data: &mut dyn ItemData,
    ) -> Result<Box<dyn StagedFiles>, ModelError>;
}

/// Hàm mở staging của [`LazyStaging`]: nhận journal đang mở của lần áp (= quyền áp độc quyền của
/// máy, ADR 0018), máy thật gọi `tos_core::win::Staging::open` (dọn run cũ, tạo run mới).
pub type OpenStaging =
    Box<dyn Fn(&FileJournal) -> Result<Arc<dyn StageArea>, ModelError> + Send + Sync>;

/// Staging mở lười (ADR 0018): không mở lúc agent khởi động mà ở lần giải luồng đầu tiên của một
/// lần áp, khi journal đã mở. Mỗi lần áp mở nhiều nhất một lần; `Start` mới (kể cả tiếp lần dở)
/// bỏ staging của lần trước ([`Self::reset`]) nên lần sau mở lại, dọn run cũ (của agent khác đã
/// áp xen giữa, hay của chính lần trước) và tạo run mới. Mở lỗi thì nhớ lỗi tới hết lần áp, các mục
/// có dữ liệu đi kèm sau đó đi như khi không có staging. Lệnh không áp (`Hello`, `Scan`,
/// `ExportTo`, `Pair`, `TargetInfo`, `Preflight`, `ImportFrom`, `SetPlan`, `Rollback`) không chạm
/// `staging\`.
pub struct LazyStaging {
    open: OpenStaging,
    /// `None`: chưa mở; `Some(None)`: đã thử và lỗi.
    opened: Mutex<Option<Option<Arc<dyn StageArea>>>>,
}

impl LazyStaging {
    pub fn new(
        open: impl Fn(&FileJournal) -> Result<Arc<dyn StageArea>, ModelError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            open: Box::new(open),
            opened: Mutex::new(None),
        }
    }

    /// Lần áp mới: bỏ staging (và lỗi đã nhớ) của lần trước. Run cũ không còn task nào (lần trước
    /// đã xong); lần mở sau dọn nó.
    fn reset(&self) {
        let old = lock(&self.opened).take();
        drop(old); // ngoài khóa: `Drop` của staging thật còn thử dọn lần cuối
    }

    /// Staging của lần áp này, mở ở lần gọi đầu khi `journal` đang mở. Journal chưa mở (không đang áp)
    /// thì không mở, không nhớ gì: `None`.
    fn get(&self, journal: &Mutex<Option<FileJournal>>) -> Option<Arc<dyn StageArea>> {
        let mut opened = lock(&self.opened);
        if let Some(area) = &*opened {
            return area.clone();
        }
        let j = lock(journal);
        let j = j.as_ref()?;
        let area = match (self.open)(j) {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::warn!(os_code = ?tos_core::received::os_code(&e), "không mở được staging");
                None
            }
        };
        *opened = Some(area.clone());
        area
    }
}

/// File staging của một task. **Bỏ giá trị là dọn** (mọi đường kết thúc task).
pub trait StagedFiles: Send {
    fn files(&self) -> Vec<StreamFile>;
}

/// Kết quả ghép đôi đến từ phía mạng, mang thế hệ của lần `pair` đã sinh ra nó.
#[derive(Clone, Debug, PartialEq)]
pub enum PairingEvent {
    PeerFound {
        name: String,
        addr: String,
        link: LinkKind,
    },
    Code(String),
    Paired {
        peer: String,
    },
    /// Máy kia hủy hoặc mất kết nối (làn T phân biệt hai trường hợp).
    Lost(UnpairReason),
    /// Đã ghép đôi, một phiên đứt mà máy này vẫn chờ máy kia nối lại (R-P1-17): chỉ báo.
    Interrupted(String),
    /// Ghép đôi dừng hẳn vì lỗi không phải hủy (thiếu chỗ, quá số lần ghép hỏng...): báo lời rồi
    /// phát `Unpaired { connection_lost }`.
    Failed(String),
    /// Đã nhận đủ gói vào `dir` (`<incoming>\<mã gói>`), gói nền theo `open.base` (`NetReceiver::received_base`):
    /// agent ghi `state.json` rồi mở gói rõ như `import_from` (gói mã hóa: `PackageLocked`).
    Received {
        dir: PathBuf,
        base: Option<String>,
        /// Khóa dùng gói nền của lần nhận này: agent nhả sau khi đã ghi `state.json` (`state.base` bền trên ổ), để bên
        /// dọn của lần áp khác không xóa gói nền giữa lúc nhận xong và lúc ghi.
        hold: HeldLock,
    },
    /// Tiến độ nhận (máy đích) hoặc gửi (máy nguồn) theo byte dữ liệu gốc (ADR 0011 mục 2); phía
    /// mạng đã giãn nhịp (≤ 4 lần/giây).
    Progress {
        done_bytes: u64,
        total_bytes: u64,
    },
    /// Máy nguồn: `info` của máy đích (JSON `TargetInfo`, chưa kiểm) khi ghép đôi/nối lại, kèm danh sách gói nền
    /// transport cho dùng trên kết nối đó (`PairedLink::base_candidates`, đã lọc theo lần ghép bằng mã). Danh sách
    /// này thay trường cùng tên trong JSON (không tin JSON của máy kia).
    TargetInfo {
        info: Vec<u8>,
        bases: Vec<tos_ipc::BaseCandidate>,
    },
    /// Máy nguồn: máy đích đã nhận và kiểm xong gói (`done`).
    Sent {
        package_id: String,
    },
    /// Máy nguồn: gửi dừng hẳn (máy đích từ chối hoặc hủy, mất kết nối quá lâu...).
    SendFailed(String),
}

/// Đưa kết quả ghép đôi từ luồng mạng về [`Agent::pairing_event`] (qua [`pairing_channel`]),
/// không chờ khóa của agent.
pub type Deliver = Arc<dyn Fn(u64, PairingEvent) + Send + Sync>;

/// Kênh kết quả ghép đôi: đầu gửi cho [`Pairing`], đầu nhận cho [`deliver_to`]. Luồng mạng chỉ
/// gửi vào kênh nên `Pairing::cancel` (gọi khi đang giữ khóa agent) chờ được luồng đó kết thúc.
pub fn pairing_channel() -> (Deliver, mpsc::Receiver<(u64, PairingEvent)>) {
    let (tx, rx) = mpsc::channel();
    let deliver: Deliver = Arc::new(move |g, ev| {
        let _ = tx.send((g, ev));
    });
    (deliver, rx)
}

/// Chuyển từng kết quả vào agent trên một luồng riêng; dừng khi mọi đầu gửi đã đóng.
pub fn deliver_to(
    agent: Arc<Mutex<Agent>>,
    rx: mpsc::Receiver<(u64, PairingEvent)>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        for (g, ev) in rx {
            agent
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .pairing_event(g, ev);
        }
    })
}

/// Ghép đôi qua mạng (làn T). Mỗi lệnh `pair` có một thế hệ mới; kết quả gửi về
/// [`Agent::pairing_event`] kèm thế hệ đó.
pub trait Pairing: Send {
    fn start(&mut self, generation: u64, role: Role, peer: Option<&str>) -> Result<(), String>;
    fn confirm(&mut self, generation: u64) -> Result<(), String>;
    /// Gửi thông điệp hủy nếu đã có kết nối, dừng dò mDNS, đóng cổng nghe, gỡ luật tường lửa, bỏ
    /// mã ghép đôi. Lặp lại được.
    fn cancel(&mut self, generation: u64) -> Result<(), String>;
    /// Máy nguồn đã ghép đôi: gửi gói theo `order` trên kết nối đã ghép; đứt thì nối lại máy đã ghim
    /// (không hỏi mã) và gửi tiếp. Kết cục báo bằng `PairingEvent::{Sent, SendFailed}`.
    fn send(&mut self, _generation: u64, _order: SendOrder) -> Result<(), String> {
        Err("Bản agent này chưa gửi gói qua mạng được; xuất gói ra ổ rời.".into())
    }
    /// Máy đích: gói nền của gói tăng dần đang nhận (đã qua kiểm `Open { base }`), giữ tới khi lần nhận kết thúc.
    /// Gói đó không được áp trong lúc này (áp xong là dọn, gói tăng dần mất nền).
    fn held_base(&self) -> Option<String> {
        None
    }
}

/// Khóa dùng gói nền ([`BaseLock`]) đi theo [`PairingEvent::Received`]. Bản sao dùng chung một khóa (nhả khi bản
/// cuối bị bỏ). So sánh chỉ xét có khóa hay không.
#[derive(Clone, Debug, Default)]
pub struct HeldLock(Option<Arc<BaseLock>>);

impl HeldLock {
    pub fn new(lock: Option<BaseLock>) -> Self {
        Self(lock.map(Arc::new))
    }
}

impl PartialEq for HeldLock {
    fn eq(&self, other: &Self) -> bool {
        self.0.is_some() == other.0.is_some()
    }
}

/// Nơi ghi gói của máy nguồn (mạng hoặc thư mục).
pub trait SendSink: tos_package::PackageSink + Send {}
impl<T: tos_package::PackageSink + Send> SendSink for T {}

/// Đóng gói một lần thất bại.
#[derive(Debug)]
pub enum SendError {
    /// Một mục đọc lỗi đã bị bỏ khỏi gói (có cảnh báo): mở lại nơi ghi rồi đóng gói lại.
    Retry,
    /// Nơi ghi hoặc mạng lỗi (phân loại bằng `tos_transport::net::EventKind::of`).
    Sink(std::io::Error),
    /// Dừng hẳn.
    Fatal(String),
}

/// Việc gửi gói của máy nguồn giao cho phía mạng (ADR 0011 mục 1: bản chụp, manifest đã thu hẹp
/// và thứ tự đóng gói giữ nguyên qua các lần nối lại).
pub struct SendOrder {
    pub package_id: String,
    pub job: Box<dyn SendJob>,
    /// Mật khẩu của `start` (gói mã hóa). Phía mạng tách ra ngay khi nhận việc và chuyển (move) vào
    /// [`SendJob::prepare`]; việc gửi không giữ mật khẩu.
    pub password: Option<tos_package::Password>,
}

/// Mật khẩu chỉ còn để mở gói nền đã chọn (ADR 0016 mục 6): [`SendJob::prepare`] trả ra khi có gói nền chờ mở, phía
/// mạng giữ trong biến cục bộ qua lúc `fetch` rồi chuyển vào [`SendJob::take_base`], nơi nó bị drop. Không `Clone`,
/// không `Debug`; `Password` tự xóa khi drop.
pub struct BaseUnlock(pub(crate) tos_package::Password);

/// Phần máy nguồn của một lần gửi qua mạng (bản thật: `source::send_order`). Phía mạng gọi theo trình tự của ADR 0016
/// mục 6: [`Self::prepare`] khi **không giữ kết nối nào**; gói tăng dần thì nối, `fetch` hai blob của gói nền, **bỏ kết
/// nối**, rồi [`Self::take_base`]; sau đó nối lại, `open` theo [`Self::incremental`]/[`Self::bytes`] và [`Self::pack`].
/// Mật khẩu, khóa không bao giờ ra khỏi việc này (phía mạng chỉ thấy byte đã mã hóa).
pub trait SendJob: Send {
    /// Dẫn xuất khóa gói mới từ `password` (Argon2); gọi một lần, khi không giữ kết nối. Mật khẩu bị drop trong hàm
    /// này, trừ khi còn gói nền chờ mở: khi đó trả lại dưới dạng [`BaseUnlock`].
    fn prepare(
        &mut self,
        password: Option<tos_package::Password>,
    ) -> Result<Option<BaseUnlock>, SendError>;
    /// Gói nền người dùng chọn mà chưa `fetch`/kiểm: phía mạng phải `fetch` `index.json`, `manifest.json` của nó.
    fn pending_base(&self) -> Option<&str>;
    /// Byte `index.json`, `manifest.json` của gói nền vừa `fetch` (đã bỏ kết nối): giải mã bằng mật khẩu của
    /// `start`, kiểm. `true`: gửi tăng dần trên gói nền này. `false`: đã cảnh báo một câu cố định, gửi bản đầy đủ.
    /// `unlock` bị drop trong hàm này dù kết quả thế nào.
    fn take_base(&mut self, index: Vec<u8>, manifest: Vec<u8>, unlock: Option<BaseUnlock>) -> bool;
    /// Máy mới không cho dùng gói nền (không còn trong danh sách, từ chối): cảnh báo `why`, gửi bản đầy đủ.
    fn drop_base(&mut self, why: String);
    /// Gói nền đang dùng (đã qua [`Self::take_base`]).
    fn incremental(&self) -> Option<&str>;
    /// (byte gốc phải truyền, byte gốc sẽ áp) cho `open`: bằng nhau với gói đầy đủ (ADR 0016 mục 7).
    fn bytes(&self) -> (u64, u64);
    /// Đóng gói một lần vào nơi ghi (mạng); phía mạng gọi lại sau mỗi lần nối lại. Gói mã hóa mà chưa `prepare`
    /// → `Fatal` (không bao giờ gửi gói rõ thay).
    fn pack(&mut self, sink: &mut dyn SendSink) -> Result<(), SendError>;
}

/// Không có mạng (test, hoặc khi không mở được mạng): `pair` báo lỗi rõ. Bản thật: `real::NetPairing`.
pub struct NoPairing;

impl Pairing for NoPairing {
    fn start(&mut self, _: u64, _: Role, _: Option<&str>) -> Result<(), String> {
        Err("Bản agent này chưa ghép đôi qua mạng được; dùng ổ rời (xuất/nhập gói).".into())
    }
    fn confirm(&mut self, _: u64) -> Result<(), String> {
        Err("Chưa ghép đôi.".into())
    }
    fn cancel(&mut self, _: u64) -> Result<(), String> {
        Ok(())
    }
}

pub type Emit = Arc<dyn Fn(Event) + Send + Sync>;

/// Gửi lời trả lời **sau** khi request đã rời vòng lặp pipe (`scan` chờ việc phiên user, ADR 0011).
pub type Respond = Arc<dyn Fn(Response) + Send + Sync>;

pub struct Config {
    /// `%ProgramData%\TransferOS`: `journal\`, `reports\<gói>\` (chung với `tos-cli`).
    pub data_dir: PathBuf,
    /// Agent chạy với quyền admin (trả trong `hello`).
    pub elevated: bool,
}

impl Config {
    pub fn journal_dir(&self) -> PathBuf {
        self.data_dir.join("journal")
    }
    /// Gói nhận qua mạng: `<data>\incoming\<mã gói>` (chung với `tos-cli receive`).
    pub fn incoming_dir(&self) -> PathBuf {
        self.data_dir.join("incoming")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }
}

/// Trạng thái gói của máy đích (ADR 0011 mục 1). Khóa `set_plan`/`start`; `accepted` chỉ khóa
/// `cancel_pair`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Chưa có gói mở.
    Empty,
    /// Gói đã mở (`PackageReady`), chưa `start`: `set_plan` gọi lại được nhiều lần.
    Opened,
    /// `start` đã trả `Ok` (đang áp hoặc đã áp): `set_plan`, `start` → `InvalidState`.
    Applying,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PairState {
    Idle,
    /// Đã nhận `pair`: đang dò/nghe/hiện mã, chờ `confirm_code`.
    Pairing,
    Paired,
}

/// Việc phiên user đang mở (ADR 0007 mục 4).
struct UserTask {
    user: Sid,
    op: UserOp,
    backups: u32,
    /// File sao lưu đã giữ chỗ mà chưa niêm phong (đường dẫn nguyên văn như lúc giữ chỗ).
    reserved: Vec<PathBuf>,
    /// Luồng áp đang chờ kết quả task này; `None` = lưu vào `Agent::task_results`.
    reply: Option<mpsc::Sender<UserTaskOutcome>>,
}

/// Các việc phiên user đang mở, dùng chung giữa luồng pipe (`journal_record`, `user_task_done`) và
/// luồng áp (mở task, chờ kết quả). Không giữ khóa này khi chờ GUI.
struct Tasks {
    open: BTreeMap<u64, UserTask>,
    next: u64,
    /// Nơi giữ chỗ file sao lưu cho việc phiên user; `None` = bản agent này chưa có.
    backups: Option<Arc<dyn UserBackupArea>>,
}

impl Tasks {
    /// Đóng task: xóa file sao lưu đã giữ chỗ mà chưa niêm phong (ADR 0007 mục 8).
    fn close(&mut self, task_id: u64) -> Option<UserTask> {
        let mut task = self.open.remove(&task_id)?;
        if let Some(area) = &self.backups {
            for path in task.reserved.drain(..) {
                if area.remove(&path).is_err() {
                    // Còn sót: chỉ admin đọc được, dọn cùng thư mục journal (ADR 0007 mục 8). Nhật ký không ghi câu lỗi
                    // (có đường dẫn).
                    tracing::warn!(task = task_id, "xóa file sao lưu chưa niêm phong lỗi");
                }
            }
        }
        Some(task)
    }
}

/// Lỗi của nơi giữ chỗ file sao lưu phiên user.
#[derive(Debug)]
pub enum BackupError {
    /// File còn handle đang mở (GUI chưa đóng): `InvalidState`, GUI đóng rồi gửi lại.
    InUse,
    Other(String),
}

/// File sao lưu cho việc phiên user (ADR 0007 mục 5, 6, 8). Bản thật: `tos_win::user_backup::
/// UserBackups` của làn W trên `<journal>/backup`.
pub trait UserBackupArea: Send + Sync {
    /// File mới, DACL gắn lúc tạo: Administrators + SYSTEM toàn quyền, `user` đọc + ghi. Trả
    /// đường dẫn tuyệt đối.
    fn reserve(&self, task_id: u64, user: &Sid) -> Result<PathBuf, BackupError>;
    /// Niêm phong: mở không chia sẻ, kiểm file thường và một tên, `user` chỉ đọc, flush. Lặp lại
    /// được.
    fn seal(&self, path: &Path, user: &Sid) -> Result<(), BackupError>;
    /// Xóa file đã giữ chỗ chưa niêm phong; không có → `Ok`.
    fn remove(&self, path: &Path) -> Result<(), String>;
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Mở task, rồi (đã nhả khóa) phát `Event::UserTask`.
/// Bước do GUI ghi (việc phiên user, ADR 0007 mục 3 và 7) lưu trong journal với owner
/// `session:<applier>`: applier quyền admin của agent không bao giờ khớp tên này, nên không bao giờ
/// hoàn tác (đọc nội dung do user ghi) bằng quyền admin; `rollback` gửi bước đó cho GUI qua
/// `UserOp::Undo` với owner gốc. Mỗi applier cài đặt (`tos_core::win::setting_appliers`) có mục áp trong phiên user
/// một dòng: (tên applier, owner trong journal). Applier không có trong bảng → GUI không ghi được bước. Service và
/// scheduled task (ADR 0014 mục 3, 4) chỉ chạy quyền admin, không ghi journal của user, nên không có dòng
/// ([`ADMIN_ONLY_SETTINGS`]).
pub const SESSION_OWNERS: &[(&str, &str)] = &[
    ("wifi_profile", "session:wifi_profile"),
    ("env_var", "session:env_var"),
    ("regional", "session:regional"),
    ("power_plan", "session:power_plan"),
    ("hosts", "session:hosts"),
    ("proxy", "session:proxy"),
    ("font", "session:font"),
    ("personalization", "session:personalization"),
    ("printer", "session:printer"),
    ("mapped_drive", "session:mapped_drive"),
    ("vpn", "session:vpn"),
    ("credential", "session:credential"),
    ("certificate", "session:certificate"),
    ("shortcut", "session:shortcut"),
    ("class_registration", "session:class_registration"),
];

/// Applier cài đặt chỉ chạy quyền admin (không có mục `RunContext::User`): không có trong [`SESSION_OWNERS`], nên GUI
/// không bao giờ ghi được bước journal của chúng.
pub const ADMIN_ONLY_SETTINGS: &[&str] = &["service", "scheduled_task"];

/// Hoàn tác một bước phiên user trong phiên của chính user đó (ADR 0007 mục 7): gửi
/// `UserTask { Undo }` cho GUI, chờ `UserTaskDone` hoặc lệnh dừng. GUI không phải của user đó
/// (hoặc không có GUI) → lỗi "cần đăng nhập", không bao giờ chạy thay bằng quyền admin; journal
/// giữ nguyên để hoàn tác lại sau.
struct SessionUndo<'a> {
    /// Owner trong journal (`session:<applier>`).
    name: &'static str,
    /// Owner gốc gửi cho GUI.
    owner: &'static str,
    tasks: &'a Mutex<Tasks>,
    emit: &'a Emit,
    gui_user: Option<&'a Sid>,
    ctrl: &'a Control,
}

impl Applier for SessionUndo<'_> {
    fn name(&self) -> &'static str {
        self.name
    }

    fn can_apply(&self, _: &ItemKind) -> bool {
        false
    }

    fn apply(
        &self,
        item: &Item,
        _: Option<&mut dyn ItemData>,
        _: &tos_model::ApplyContext,
        _: &mut dyn Journal,
    ) -> ItemResult {
        ItemResult {
            id: item.id,
            status: ItemStatus::Failed,
            message: Some("bộ hoàn tác phiên user không áp mục".into()),
        }
    }

    /// Bước tầng B của user (lối tắt, đăng ký lớp; chốt C3): **mọi** lỗi thành `UndoBlocked` giữ thư mục cài của bản
    /// ghi, để lõi không xóa tệp chương trình mà lối tắt hay đăng ký lớp còn trỏ vào; journal chưa xong, hoàn tác lại
    /// được. Lý do không kèm SID.
    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let result = self.undo_in_session(entry);
        let Some(dir) = TIER_B_SESSION
            .contains(&self.name)
            .then(|| session_install_dir(entry))
            .flatten()
        else {
            return result;
        };
        result.map_err(|e| ModelError::UndoBlocked {
            reason: match e {
                ModelError::Other(m) if m.starts_with(NEED_LOGIN) => {
                    "cần đăng nhập tài khoản của người dùng đó rồi mở Transfer OS và hoàn tác lại"
                        .into()
                }
                ModelError::Other(m) => m,
                e => e.to_string(),
            },
            keep: vec![PathBuf::from(dir)],
        })
    }
}

/// Owner journal của bước tầng B ghi trong phiên user (chốt C3): bản ghi mang `install_dir`.
const TIER_B_SESSION: &[&str] = &["session:shortcut", "session:class_registration"];

const NEED_LOGIN: &str = "cần đăng nhập tài khoản ";

/// `install_dir` (khác rỗng) của bản ghi tầng B do GUI ghi.
fn session_install_dir(entry: &JournalEntry) -> Option<&str> {
    match &entry.action {
        JournalAction::Setting { undo, .. } => undo
            .get("install_dir")
            .and_then(|v| v.as_str())
            .filter(|d| !d.is_empty()),
        _ => None,
    }
}

/// Bước tầng B của phiên user thiếu `install_dir` (chốt C3): không hoàn tác gì cả, vì không biết thư mục nào phải giữ.
fn broken_session_step(entries: &[JournalEntry]) -> bool {
    entries
        .iter()
        .any(|e| TIER_B_SESSION.contains(&e.owner.as_str()) && session_install_dir(e).is_none())
}

/// Dòng báo khi journal có bước tầng B hỏng; không hoàn tác bước nào.
const BROKEN_JOURNAL: &str = "Journal hỏng: một bước lối tắt hay đăng ký lớp của người dùng không ghi thư mục cài của \
     ứng dụng, nên Transfer OS không hoàn tác gì để khỏi xóa nhầm tệp chương trình. Lần chuyển này vẫn giữ nguyên.";

impl SessionUndo<'_> {
    fn undo_in_session(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let Some(user) = entry.user.as_ref() else {
            return Err(ModelError::Other(
                "bước phiên user không ghi tài khoản; không hoàn tác được".into(),
            ));
        };
        if self.gui_user != Some(user) {
            return Err(ModelError::Other(format!(
                "{NEED_LOGIN}{} rồi mở Transfer OS và hoàn tác lại để hoàn tác cài \
                 đặt của tài khoản này",
                user.0
            )));
        }
        let mut step = entry.clone();
        step.owner = self.owner.to_string();
        let (tx, rx) = mpsc::channel();
        let task_id = open_task(
            self.tasks,
            self.emit,
            user.clone(),
            UserOp::Undo { entry: step },
            Some(tx),
        );
        let outcome = loop {
            match rx.recv_timeout(TASK_POLL) {
                Ok(o) => break o,
                Err(mpsc::RecvTimeoutError::Timeout)
                    if !self.ctrl.cancel.load(Ordering::Acquire) => {}
                Err(_) => {
                    lock(self.tasks).close(task_id);
                    return Err(ModelError::Other("đã dừng hoàn tác".into()));
                }
            }
        };
        match outcome {
            UserTaskOutcome::Undone => Ok(()),
            UserTaskOutcome::Failed { message } => Err(ModelError::Other(message)),
            _ => Err(ModelError::Other(
                "giao diện trả kết quả không khớp việc hoàn tác".into(),
            )),
        }
    }
}

/// Dòng tổng khi hoàn tác còn bước lỗi (ADR 0007 mục 7 ý 4): journal giữ nguyên để chạy lại.
fn unfinished_rollback(failed: usize) -> String {
    format!(
        "Hoàn tác chưa xong: còn {failed} bước lỗi (lý do từng bước ở trên). Lần chuyển này vẫn \
         hoàn tác lại được: xử lý các lỗi đó rồi bấm hoàn tác lần nữa."
    )
}

fn open_task(
    tasks: &Mutex<Tasks>,
    emit: &Emit,
    user: Sid,
    op: UserOp,
    reply: Option<mpsc::Sender<UserTaskOutcome>>,
) -> u64 {
    let task_id = {
        let mut t = lock(tasks);
        let id = t.next;
        t.next += 1;
        t.open.insert(
            id,
            UserTask {
                user: user.clone(),
                op: op.clone(),
                backups: 0,
                reserved: Vec::new(),
                reply,
            },
        );
        id
    };
    emit(Event::UserTask { task_id, user, op });
    task_id
}

#[derive(Default)]
struct Control {
    paused: AtomicBool,
    cancel: AtomicBool,
}

struct Running {
    ctrl: Arc<Control>,
    done: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

pub struct Agent {
    cfg: Config,
    machine: Arc<dyn Machine>,
    pairing: Box<dyn Pairing>,
    emit: Emit,
    greeted: bool,
    /// Gói đã đọc bằng `import_from`: thư mục chứa và mã gói.
    package: Option<(PathBuf, String)>,
    manifest: Option<Manifest>,
    /// Khóa của gói đang mở khi gói mã hóa (ADR 0015); `None` = gói rõ. Thay cùng lúc với `package`/`manifest`.
    package_key: Option<Arc<PackageKey>>,
    /// Gói nền của gói đang mở khi gói là gói tăng dần (ADR 0016 mục 4), cùng khóa của nó. Thay cùng lúc với
    /// `package`.
    package_base: Option<BaseOpen>,
    /// Dấu của đúng bản gói đang mở (hợp đồng P6-3 (a2)): `start` đọc lại gói bằng hàm `*_pinned` theo dấu này, trước
    /// khi mở journal hay tạo hồ sơ. Thay cùng lúc với `package`.
    package_pin: Option<Pin>,
    /// Số lần `import_from` sai mật khẩu theo mã gói (viết thường) trong tiến trình agent này (mỗi kết nối pipe
    /// một tiến trình). Đủ `MAX_UNLOCK_FAILURES` → từ chối trước khi đọc gói.
    unlock_failures: BTreeMap<String, u32>,
    plan: Option<Plan>,
    pair: PairState,
    generation: u64,
    /// Đã trả `Ok` cho `start`/`export_to`/`import_from`: không còn `cancel_pair` được.
    accepted: bool,
    stage: Stage,
    /// Sự kiện phát sau khi lời trả lời đã ghi ra pipe ([`Agent::after_reply`]).
    deferred: Vec<Event>,
    job: Option<Running>,
    journal: Arc<Mutex<Option<FileJournal>>>,
    tasks: Arc<Mutex<Tasks>>,
    /// User của tiến trình GUI (SID từ token của client pipe, ADR 0003): mục user của tài khoản
    /// đích này được áp trong phiên GUI; của tài khoản khác thành việc làm tay.
    gui_user: Option<Sid>,
    staging: Option<Arc<LazyStaging>>,
    /// Vai của lần `pair` gần nhất.
    role: Option<Role>,
    /// Máy nguồn đã ghép đôi: `TargetInfo` máy đích gửi (ADR 0011 mục 3).
    peer_info: Option<TargetInfo>,
    respond: Option<Respond>,
    /// Máy nguồn đang gửi qua mạng: tạm dừng/dừng của việc gửi (luồng mạng kiểm giữa hai khối).
    send_ctrl: Option<Arc<Control>>,
    #[cfg(windows)]
    source: Option<source::Source>,
    /// Nhật ký mở trễ theo vai (CP-6, ADR 0018 mục 8). Không đặt (test) thì không ghi file.
    log: Option<tos_core::agent_log::AgentLog>,
    /// Kết quả `user_task_done` cho phần định tuyến việc phiên user (C-2b).
    pub task_results: BTreeMap<u64, UserTaskOutcome>,
}

/// Lệnh vẫn nhận khi có việc đang chạy (ADR 0009 cuối mục 1).
pub fn allowed_while_busy(call: &Call) -> bool {
    matches!(
        call,
        Call::Hello { .. }
            | Call::Ping
            | Call::Pause
            | Call::Resume
            | Call::Cancel
            | Call::JournalRecord { .. }
            | Call::ReserveBackup { .. }
            | Call::UserTaskDone { .. }
            | Call::TargetInfo
            | Call::GetReport { .. }
            | Call::GetManifest { .. }
    )
}

/// Tùy chọn `Start` của máy đích (ADR 0016) mà agent không có: gửi trước / tăng dần là việc của máy nguồn.
const INCREMENTAL_NOT_YET: &str = "Bản này chưa hỗ trợ gửi trước hay chuyển tăng dần.";
/// `start` máy nguồn (ADR 0016 mục 6): câu cố định, không kèm gì khác.
const PRESYNC_WITH_BASE: &str =
    "Không gửi trước và bàn giao trên bản gửi trước trong cùng một lần gửi.";
/// `ExportTo` có cả `presync` lẫn `base_dir`.
const EXPORT_PRESYNC_WITH_BASE: &str =
    "Bản gửi trước luôn là bản đầy đủ: không xuất gửi trước trên một gói nền.";
const PRESYNC_NEEDS_PASSWORD: &str = "Bản gửi trước qua mạng phải mã hóa: đặt mật khẩu. Bản gửi trước chưa mã hóa không dùng làm nền qua mạng được.";
const BASE_NEEDS_PASSWORD: &str =
    "Bàn giao trên bản gửi trước cần đúng mật khẩu đã đặt cho bản gửi trước.";
const BASE_NOT_LISTED: &str = "Máy mới không cho dùng bản gửi trước này làm nền qua kết nối này; chọn lại, hoặc gửi bản đầy đủ.";

/// Lỗi gói nền của `ExportTo` → mã lỗi IPC (hợp đồng P6-3 (a2) mục 2).
#[cfg(windows)]
fn export_base_error(e: tos_core::export_base::ExportBaseError) -> IpcError {
    use tos_core::export_base::ExportBaseError as E;
    let code = match &e {
        E::BadDir(_) | E::Mixed(_) => ErrorCode::BadRequest,
        E::PasswordRequired(_) => ErrorCode::PasswordRequired,
        E::WrongPassword(_) => ErrorCode::WrongPassword,
        E::Missing(_) => ErrorCode::BaseMissing,
        E::Bad(_) => ErrorCode::BaseMismatch,
    };
    err(code, e.to_string())
}

/// Số lần sai mật khẩu cho một gói trước khi agent thôi thử (như `tos-cli`, ADR 0015 mục 7). Chỉ chặn đoán qua
/// pipe trong một phiên; kẻ có ổ vẫn thử offline được (Argon2 làm chậm).
const MAX_UNLOCK_FAILURES: u32 = 3;
const PASSWORD_REQUIRED: &str = "Gói này đã mã hóa; nhập mật khẩu để mở.";
const TOO_MANY_WRONG: &str =
    "Đã nhập sai mật khẩu 3 lần cho gói này; đóng rồi mở lại Transfer OS để thử tiếp.";

fn err(code: ErrorCode, message: impl Into<String>) -> IpcError {
    IpcError {
        code,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> IpcError {
    err(ErrorCode::InvalidState, message)
}

/// Lỗi chung → `Failed`. Riêng gốc dữ liệu lệch mẫu chỉ admin (câu cố định [`tos_model::DATA_DIR_UNTRUSTED`], có thể
/// đã bị bọc thêm ngữ cảnh) → `DataDirUntrusted` với đúng câu cố định để GUI hiện nguyên văn (CP-7).
fn failed(e: impl std::fmt::Display) -> IpcError {
    let message = e.to_string();
    if message.contains(tos_model::DATA_DIR_UNTRUSTED) {
        return err(ErrorCode::DataDirUntrusted, tos_model::DATA_DIR_UNTRUSTED);
    }
    err(ErrorCode::Failed, message)
}

/// Chữ ổ (hoa) của một đường dẫn `X:\...` (bỏ tiền tố `\\?\`).
fn drive_of(path: &str) -> Option<char> {
    let p = path.strip_prefix(r"\\?\").unwrap_or(path);
    let mut c = p.chars();
    match (c.next(), c.next()) {
        (Some(d), Some(':')) if d.is_ascii_alphabetic() => Some(d.to_ascii_uppercase()),
        _ => None,
    }
}

fn short_name(account: &str) -> &str {
    account.rsplit('\\').next().unwrap_or(account)
}

impl Agent {
    pub fn new(
        cfg: Config,
        machine: Arc<dyn Machine>,
        pairing: Box<dyn Pairing>,
        emit: Emit,
    ) -> Self {
        // ADR 0013: hive user còn nạp từ lần áp/hoàn tác trước bị chết giữa chừng → gỡ trước mọi việc.
        machine.unload_stale_hives();
        Self {
            cfg,
            machine,
            pairing,
            emit,
            greeted: false,
            package: None,
            manifest: None,
            package_key: None,
            package_base: None,
            package_pin: None,
            unlock_failures: BTreeMap::new(),
            plan: None,
            pair: PairState::Idle,
            generation: 0,
            accepted: false,
            stage: Stage::Empty,
            deferred: Vec::new(),
            job: None,
            journal: Arc::new(Mutex::new(None)),
            tasks: Arc::new(Mutex::new(Tasks {
                open: BTreeMap::new(),
                next: 1,
                backups: None,
            })),
            gui_user: None,
            staging: None,
            role: None,
            peer_info: None,
            respond: None,
            send_ctrl: None,
            #[cfg(windows)]
            source: None,
            log: None,
            task_results: BTreeMap::new(),
        }
    }

    /// Một khung từ pipe → khung trả lời. Khung hỏng → `BadRequest`, không sập (ADR 0001 mục 8).
    /// Lỗi giải mã không trích nội dung khung (ADR 0008 mục 2). `id` lấy được thì giữ, không thì 0.
    /// `None`: lời trả lời gửi sau qua [`Respond`] (`scan`).
    pub fn handle_frame(&mut self, bytes: &[u8]) -> Option<Frame> {
        let line = match std::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return Some(Frame::Response(bad_frame(0, "khung không phải UTF-8"))),
        };
        match tos_ipc::decode(line) {
            Ok(Frame::Request(req)) => self.handle(req).map(Frame::Response),
            Ok(_) => Some(Frame::Response(bad_frame(
                peek_id(line),
                "agent chỉ nhận khung request",
            ))),
            Err(e) => Some(Frame::Response(bad_frame(peek_id(line), &e.to_string()))),
        }
    }

    /// Nhật ký của agent (CP-6): mở file ở lần đầu làm việc của máy đích, khóa về RAM khi làm việc máy nguồn.
    pub fn set_log(&mut self, log: tos_core::agent_log::AgentLog) {
        self.log = Some(log);
    }

    /// Bắt đầu việc của máy đích (lần ghi đĩa đầu của vai này): mở/tạo gốc dữ liệu chỉ admin (CP-7, ADR 0018 mục 9)
    /// rồi mở nhật ký ra file. Gốc lệch mẫu → `ErrorCode::DataDirUntrusted`, không ghi gì.
    fn enter_target(&self) -> Result<(), IpcError> {
        self.machine
            .fs()
            .open_data_root(&self.cfg.data_dir)
            .map_err(failed)?;
        if let Some(l) = &self.log {
            l.activate();
        }
        Ok(())
    }

    /// Bắt đầu việc của máy nguồn: nhật ký chỉ trong RAM tới hết tiến trình (ADR 0018).
    fn log_source(&self) {
        if let Some(l) = &self.log {
            l.to_source();
        }
    }

    /// Nơi gửi lời trả lời trễ (`scan`). Không đặt thì `scan` báo lỗi.
    pub fn set_responder(&mut self, respond: Respond) {
        self.respond = Some(respond);
    }

    /// Vai máy nguồn (ADR 0011 phần C): quét, chọn, gửi/xuất.
    #[cfg(windows)]
    pub fn set_source(&mut self, env: Arc<dyn source::SourceEnv>) {
        self.source = Some(source::Source::new(env));
    }

    /// Đang gửi/xuất gói của máy nguồn.
    fn source_sending(&self) -> bool {
        #[cfg(windows)]
        if let Some(src) = &self.source {
            return src.stage() == source::Stage::Sending;
        }
        false
    }

    /// Máy này đang ở vai nguồn: đã quét (`set_plan`/`start` theo quy tắc máy nguồn).
    fn source_active(&self) -> bool {
        #[cfg(windows)]
        if let Some(src) = &self.source {
            return src.stage() != source::Stage::Idle;
        }
        false
    }

    /// Phiên GUI: user của client pipe và nơi giải luồng cho applier phiên user (ADR 0010 mục 6).
    /// Không đặt thì mục user thành việc làm tay.
    pub fn set_session(&mut self, gui_user: Option<Sid>, staging: Option<Arc<LazyStaging>>) {
        self.gui_user = gui_user;
        self.staging = staging;
    }

    /// Nơi giữ chỗ file sao lưu cho việc phiên user (ADR 0007 mục 5). Chưa đặt thì
    /// `reserve_backup` báo bản agent này chưa hỗ trợ.
    pub fn set_user_backups(&mut self, area: Arc<dyn UserBackupArea>) {
        lock(&self.tasks).backups = Some(area);
    }

    /// Phát các sự kiện phải tới GUI **sau** lời trả lời của request vừa xử lý (ADR 0011 mục 2:
    /// `import_from` trả `Ok` rồi mới `PackageReady`). Vòng lặp pipe gọi sau khi ghi lời trả lời.
    pub fn after_reply(&mut self) {
        for ev in std::mem::take(&mut self.deferred) {
            (self.emit)(ev);
        }
    }

    pub fn handle(&mut self, req: Request) -> Option<Response> {
        let id = req.id;
        if let Call::Scan { users } = req.call {
            return match self
                .gate(&Call::Scan { users: None })
                .and_then(|()| self.scan(id, users))
            {
                Ok(()) => None,
                Err(error) => Some(Response::Err { id, error }),
            };
        }
        Some(match self.call(req.call) {
            Ok(result) => Response::Ok { id, result },
            Err(error) => Response::Err { id, error },
        })
    }

    /// Đã chào hỏi; có việc đang chạy thì chỉ nhận lệnh trong [`allowed_while_busy`].
    fn gate(&mut self, call: &Call) -> Result<(), IpcError> {
        if !self.greeted && !matches!(call, Call::Hello { .. } | Call::Ping) {
            return Err(invalid("Chưa chào hỏi agent (hello)."));
        }
        if self.busy() && !allowed_while_busy(call) {
            return Err(invalid(
                "Đang có việc chạy; đợi xong hoặc dừng việc đó trước.",
            ));
        }
        Ok(())
    }

    /// `scan` (máy nguồn): quét trên luồng riêng; lời trả lời (`Manifest`) gửi sau qua [`Respond`],
    /// vì trong lúc quét GUI còn phải trả `user_task_done` cho việc thu trong phiên user.
    #[cfg(windows)]
    fn scan(&mut self, id: u64, users: Option<Vec<Sid>>) -> Result<(), IpcError> {
        let (Some(src), Some(respond)) = (&self.source, self.respond.clone()) else {
            return Err(failed("Bản agent này chưa quét được máy nguồn."));
        };
        if self.stage != Stage::Empty {
            return Err(invalid(
                "Máy này đã mở gói của máy cũ (máy mới); không quét để gửi được.",
            ));
        }
        if src.stage() == source::Stage::Sending {
            return Err(invalid("Đang gửi gói; dừng gửi trước khi quét lại."));
        }
        self.log_source();
        {
            // Quét lại: bỏ bản quét cũ (và bản chụp của nó), mã gói mới.
            let mut st = lock(&src.state);
            st.stage = source::Stage::Scanning;
            st.prep = None;
            st.plan = None;
        }
        let ctrl = Arc::new(Control::default());
        let cx = self.source_ctx(src, ctrl.clone());
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        let handle = std::thread::spawn(move || {
            let reply = match source::scan(&cx, users) {
                Ok(m) => Response::Ok {
                    id,
                    result: Reply::Manifest(Box::new(m)),
                },
                Err(error) => Response::Err { id, error },
            };
            finished.store(true, Ordering::Release);
            respond(reply);
        });
        self.job = Some(Running { ctrl, done, handle });
        Ok(())
    }

    #[cfg(not(windows))]
    fn scan(&mut self, _id: u64, _users: Option<Vec<Sid>>) -> Result<(), IpcError> {
        Err(failed("Bản agent này chưa quét được máy nguồn."))
    }

    #[cfg(windows)]
    fn source_ctx(&self, src: &source::Source, ctrl: Arc<Control>) -> source::Ctx {
        source::Ctx {
            env: src.env.clone(),
            state: src.state.clone(),
            tasks: self.tasks.clone(),
            emit: self.emit.clone(),
            gui_user: self.gui_user.clone(),
            ctrl,
        }
    }

    /// `export_to` (máy nguồn): kiểm mật khẩu và ổ, thu gói về lựa chọn, ghi trên luồng riêng. `password` có → gói
    /// mã hóa (ADR 0015 mục 7); mật khẩu ngắn → `BadRequest` trước khi tiêu lần quét.
    #[cfg(windows)]
    fn export_to(
        &mut self,
        dir: &str,
        base_dir: Option<&str>,
        presync: bool,
        password: Option<Secret>,
    ) -> Result<Reply, IpcError> {
        if self.source.is_none() {
            return Err(failed("Bản agent này chưa xuất gói được."));
        }
        if presync && base_dir.is_some() {
            return Err(err(ErrorCode::BadRequest, EXPORT_PRESYNC_WITH_BASE));
        }
        // `Password::new` xóa bản sao vừa tạo; `Secret` tự xóa khi drop.
        let password = password
            .map(|s| Password::new(s.expose().to_owned()))
            .transpose()
            .map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        // Sau các kiểm rẻ, trước gói nền (Argon2 và dòng nhật ký của máy nguồn) và trước mọi lần ghi (ADR 0018 mục 8).
        self.log_source();
        let root = PathBuf::from(dir);
        // Gói nền (hợp đồng P6-3 (a2) mục 2): mở và kiểm **trước** khi lấy bản quét, nên lỗi (sai mật khẩu, trộn mã
        // hóa, thiếu khối) không tiêu lần quét. Argon2 của gói nền chạy ở đây như `ImportFrom` (lead chính đồng ý).
        let base = match base_dir {
            Some(d) => Some(self.export_base(Path::new(d), password.as_ref())?),
            None => None,
        };
        let Some(src) = &self.source else {
            return Err(failed("Bản agent này chưa xuất gói được."));
        };
        let warning = src.check_export_dir(&root)?;
        let mut prep = src.take_for_send()?;
        prep.manifest.presync = presync;
        if let Some(b) = &base {
            prep.manifest.base = Some(b.base_ref());
        }
        if let Some(message) = warning {
            (self.emit)(Event::Warning { message });
        }
        let ctrl = Arc::new(Control::default());
        let cx = self.source_ctx(src, ctrl.clone());
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        let handle = std::thread::spawn(move || {
            source::export(&cx, prep, &root, password, base);
            finished.store(true, Ordering::Release);
        });
        self.job = Some(Running { ctrl, done, handle });
        Ok(Reply::Ok)
    }

    /// Gói nền của `ExportTo`, có bộ đếm sai mật khẩu (lead chính chốt ở #180): agent chạy quyền admin và `base_dir` do
    /// bên gọi IPC đưa, nên không để agent thành chỗ thử mật khẩu của gói nằm ở nơi bên gọi không đọc được. Dùng lại
    /// đúng `unlock_failures` theo mã gói nền P (viết thường, như `Unlock`/`ImportFrom`): đủ `MAX_UNLOCK_FAILURES` →
    /// `TOO_MANY_WRONG` trước Argon2; sai → tăng; mở được → xóa bộ đếm của P. Thiếu mật khẩu không tính. Nhật ký chỉ mã
    /// P và loại lỗi, không đường dẫn.
    #[cfg(windows)]
    fn export_base(
        &mut self,
        dir: &Path,
        password: Option<&Password>,
    ) -> Result<tos_package::BaseInput, IpcError> {
        use tos_core::export_base::{ExportBaseError, export_base_id, open_export_base};
        let logged = |p: Option<&str>, e: &ExportBaseError| {
            tracing::warn!(
                base = p.unwrap_or("-"),
                kind = e.kind(),
                "ExportTo: gói nền không dùng được"
            );
        };
        let (p, _) = export_base_id(dir)
            .inspect_err(|e| logged(None, e))
            .map_err(export_base_error)?;
        if self
            .unlock_failures
            .get(&p)
            .is_some_and(|n| *n >= MAX_UNLOCK_FAILURES)
        {
            tracing::warn!(base = %p, "ExportTo: gói nền bị chặn vì sai mật khẩu quá số lần");
            return Err(invalid(TOO_MANY_WRONG));
        }
        match open_export_base(dir, password) {
            Ok((_, b)) => {
                self.unlock_failures.remove(&p);
                Ok(b)
            }
            Err(e) => {
                if matches!(e, ExportBaseError::WrongPassword(_)) {
                    let n = self.unlock_failures.entry(p.clone()).or_default();
                    *n = (*n + 1).min(MAX_UNLOCK_FAILURES);
                }
                logged(Some(&p), &e);
                Err(export_base_error(e))
            }
        }
    }

    #[cfg(not(windows))]
    fn export_to(
        &mut self,
        _dir: &str,
        _base_dir: Option<&str>,
        _presync: bool,
        _password: Option<Secret>,
    ) -> Result<Reply, IpcError> {
        Err(failed("Bản agent này chưa xuất gói được."))
    }

    /// `start` của máy nguồn: thu gói về lựa chọn rồi giao cho kết nối đã ghép (ADR 0011 mục 1). `presync`: gói gửi
    /// trước (phải mã hóa); `base`: gói tăng dần trên một gói nền trong danh sách máy mới cho dùng (ADR 0016 mục 6).
    /// Mọi kiểm chạy trước khi lấy bản quét: sai thì `BadRequest`, bản quét còn nguyên.
    #[cfg(windows)]
    fn source_start(&mut self, o: StartOptions) -> Result<Reply, IpcError> {
        if self.role != Some(Role::Source) || self.pair != PairState::Paired {
            return Err(invalid(
                "Chưa ghép đôi với máy mới; ghép đôi trước, hoặc xuất gói ra ổ rời.",
            ));
        }
        let Some(src) = &self.source else {
            return Err(failed("Bản agent này chưa gửi gói được."));
        };
        let StartOptions {
            base,
            presync,
            password,
        } = o;
        let bad = |m: &str| Err(err(ErrorCode::BadRequest, m));
        if presync && base.is_some() {
            return bad(PRESYNC_WITH_BASE);
        }
        if presync && password.is_none() {
            return bad(PRESYNC_NEEDS_PASSWORD);
        }
        if let Some(b) = &base {
            if password.is_none() {
                return bad(BASE_NEEDS_PASSWORD);
            }
            let listed = self.peer_info.as_ref().is_some_and(|t| {
                t.base_candidates
                    .iter()
                    .any(|c| c.package_id.eq_ignore_ascii_case(b))
            });
            if !listed {
                return bad(BASE_NOT_LISTED);
            }
        }
        // Như `export_to`: mật khẩu ngắn → `BadRequest` trước khi tiêu lần quét.
        let password = password
            .map(|s| Password::new(s.expose().to_owned()))
            .transpose()
            .map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        let encrypted = password.is_some();
        let mut prep = src.take_for_send()?;
        prep.manifest.presync = presync;
        let id = prep.manifest.package_id.clone();
        let ctrl = Arc::new(Control::default());
        let incremental = base.is_some();
        let order = source::send_order(prep, self.emit.clone(), ctrl.clone(), password, base);
        if let Err(e) = self.pairing.send(self.generation, order) {
            lock(&src.state).stage = source::Stage::Done;
            return Err(failed(e));
        }
        self.send_ctrl = Some(ctrl);
        tracing::info!(package = %id, encrypted, presync, incremental, "sending package");
        Ok(Reply::Ok)
    }

    #[cfg(not(windows))]
    fn source_start(&mut self, _o: StartOptions) -> Result<Reply, IpcError> {
        Err(failed("Bản agent này chưa gửi gói được."))
    }

    #[cfg(windows)]
    fn source_set_plan(&mut self, plan: Plan) -> Result<Reply, IpcError> {
        match &self.source {
            Some(src) => src.set_plan(plan),
            None => Err(invalid("Chưa quét máy này.")),
        }
    }

    #[cfg(not(windows))]
    fn source_set_plan(&mut self, _plan: Plan) -> Result<Reply, IpcError> {
        Err(invalid("Chưa quét máy này."))
    }

    /// Hủy ghép đôi/kết nối. Máy nguồn đang gửi: gỡ tạm dừng và báo dừng trước, để luồng mạng
    /// đang chờ giữa hai khối thoát ra được (`Pairing::cancel` chờ luồng đó kết thúc).
    fn cancel_pairing(&mut self, generation: u64) -> Result<(), String> {
        self.stop_send();
        self.pairing.cancel(generation)
    }

    fn stop_send(&mut self) {
        if let Some(c) = self.send_ctrl.take() {
            c.cancel.store(true, Ordering::Release);
            c.paused.store(false, Ordering::Release);
        }
    }

    /// Kết cục gửi của máy nguồn: lần quét này xong (quét lại để gửi lại).
    fn source_done(&mut self) {
        self.stop_send();
        #[cfg(windows)]
        if let Some(src) = &self.source {
            lock(&src.state).stage = source::Stage::Done;
        }
    }

    fn busy(&mut self) -> bool {
        if self
            .job
            .as_ref()
            .is_some_and(|j| j.done.load(Ordering::Acquire))
            && let Some(j) = self.job.take()
        {
            let _ = j.handle.join();
        }
        self.job.is_some()
    }

    fn call(&mut self, call: Call) -> Result<Reply, IpcError> {
        self.gate(&call)?;
        match call {
            Call::Hello { protocol } => {
                if protocol != PROTOCOL_VERSION {
                    return Err(err(
                        ErrorCode::ProtocolMismatch,
                        format!(
                            "Giao diện và agent khác phiên bản giao thức ({protocol} ≠ {PROTOCOL_VERSION}); \
                             cài lại Transfer OS."
                        ),
                    ));
                }
                self.greeted = true;
                Ok(Reply::Hello {
                    protocol: PROTOCOL_VERSION,
                    elevated: self.cfg.elevated,
                })
            }
            Call::Ping => Ok(Reply::Pong),
            Call::Pair { role, peer } => self.pair(role, peer.as_deref()),
            Call::ConfirmCode { matches } => self.confirm_code(matches),
            Call::CancelPair => self.cancel_pair(),
            Call::SetPlan { plan } if self.source_active() => self.source_set_plan(plan),
            Call::SetPlan { plan } => match self.stage {
                // Máy đích: chỉ ánh xạ và bỏ bớt; mục/ứng dụng lạ, cách chuyển ngoài bảng là
                // `PlanInvalid` của planner ở `preflight`/`start` (ADR 0011 mục 1).
                Stage::Opened => {
                    self.plan = Some(plan);
                    Ok(Reply::Ok)
                }
                Stage::Applying => Err(invalid(
                    "Đã bắt đầu áp gói này; không đổi lựa chọn được nữa.",
                )),
                Stage::Empty => Err(invalid("Chưa có gói dữ liệu; nhận hoặc nhập gói trước.")),
            },
            Call::Preflight => {
                let job = self.plan_now()?;
                Ok(Reply::Preflight(Box::new(job.preflight())))
            }
            // Máy nguồn: chỗ trống của máy đích đã ghép (ADR 0011 mục 3).
            Call::TargetInfo if self.role == Some(Role::Source) => match &self.peer_info {
                Some(t) => Ok(Reply::TargetInfo(t.clone())),
                None => Err(invalid("Chưa ghép đôi với máy mới.")),
            },
            Call::TargetInfo => self.target_info(),
            // Gói ổ rời, kể cả gói tăng dần (gói nền cạnh gói, hay `base_dir`; P6-3 (a2) mục 3).
            Call::ImportFrom {
                dir,
                base_dir,
                password,
            } => {
                let ready = self.import_from(
                    Path::new(&dir),
                    base_dir.as_deref().map(Path::new),
                    password.as_ref(),
                )?;
                self.deferred.push(ready);
                Ok(Reply::Ok)
            }
            // ADR 0015 mục 7, ADR 0016 mục 5: gói nhận qua mạng, theo mã (`state.json`).
            Call::Unlock {
                package_id,
                password,
            } => self.unlock(&package_id, password.as_ref()),
            Call::ListReceived => Ok(self.list_received()),
            // ADR 0015 mục 7: máy đích không dùng mật khẩu ở `start` (mở khóa ở `import_from`).
            Call::Start(Some(StartOptions {
                password: Some(_), ..
            })) if !self.source_active() => Err(err(
                ErrorCode::BadRequest,
                "Máy mới không nhận mật khẩu khi bắt đầu áp; mật khẩu nhập lúc mở gói.",
            )),
            // Máy nguồn: mật khẩu (nếu có) chỉ dùng ở máy này, để mã hóa và mở gói nền (ADR 0015 mục 1, 7; 0016 mục 6).
            Call::Start(Some(o)) if self.source_active() => self.source_start(o),
            Call::Start(Some(o)) if o != StartOptions::default() => {
                Err(err(ErrorCode::BadRequest, INCREMENTAL_NOT_YET))
            }
            Call::Start(_) if self.source_active() => self.source_start(StartOptions::default()),
            Call::Start(_) => self.start(),
            // Gửi qua mạng chạy ở phía mạng (không phải việc của agent): dừng = hủy kết nối.
            Call::Cancel if self.job.is_none() && self.source_sending() => {
                let _ = self.cancel_pairing(self.generation);
                self.pair = PairState::Idle;
                self.source_done();
                (self.emit)(Event::Warning {
                    message: "Đã dừng gửi gói; quét lại để gửi lại.".into(),
                });
                Ok(Reply::Ok)
            }
            // Gửi qua mạng: tạm dừng giữa hai khối; máy nhận chờ khối kế tiếp tới `idle` (30 phút),
            // quá thì đứt và nối lại khi tiếp tục.
            Call::Pause | Call::Resume if self.job.is_none() && self.source_sending() => {
                if let Some(c) = &self.send_ctrl {
                    c.paused
                        .store(matches!(call, Call::Pause), Ordering::Release);
                }
                Ok(Reply::Ok)
            }
            Call::Pause | Call::Resume | Call::Cancel => {
                let Some(job) = &self.job else {
                    return Err(invalid("Không có việc nào đang chạy."));
                };
                match call {
                    Call::Pause => job.ctrl.paused.store(true, Ordering::Release),
                    Call::Resume => job.ctrl.paused.store(false, Ordering::Release),
                    _ => job.ctrl.cancel.store(true, Ordering::Release),
                }
                Ok(Reply::Ok)
            }
            Call::Rollback { package_id } => self.rollback(&package_id),
            Call::GetReport { package_id } => self.get_report(&package_id),
            Call::JournalRecord { task_id, entry } => self.journal_record(task_id, entry),
            Call::ReserveBackup { task_id } => self.reserve_backup(task_id),
            Call::UserTaskDone { task_id, outcome } => {
                let Some(task) = lock(&self.tasks).close(task_id) else {
                    return Err(invalid(format!(
                        "Không có việc phiên user số {task_id} đang mở."
                    )));
                };
                match task.reply {
                    // Luồng áp đã thôi chờ (dừng việc) thì bỏ kết quả.
                    Some(tx) => {
                        let _ = tx.send(outcome);
                    }
                    None => {
                        self.task_results.insert(task_id, outcome);
                    }
                }
                Ok(Reply::Ok)
            }
            // `scan` trả lời trễ, xử lý ở `handle`.
            Call::Scan { .. } => Err(failed("Lệnh quét đi đường khác.")),
            Call::ExportTo {
                dir,
                base_dir,
                presync,
                password,
            } => self.export_to(&dir, base_dir.as_deref(), presync, password),
            Call::GetManifest { package_id } => self.get_manifest(&package_id),
        }
    }

    // ---- Ghép đôi (ADR 0009 mục 2) -----------------------------------------------------------

    fn pair(&mut self, role: Role, peer: Option<&str>) -> Result<Reply, IpcError> {
        if self.accepted || self.source_sending() {
            return Err(invalid("Đang chuyển dữ liệu; không ghép đôi lại được."));
        }
        if self.pair != PairState::Idle {
            self.cancel_pairing(self.generation).map_err(failed)?;
            self.pair = PairState::Idle;
        }
        // Máy đích: `start` tạo `incoming` (lần ghi đĩa đầu của vai này).
        match role {
            Role::Target => self.enter_target()?,
            Role::Source => self.log_source(),
        }
        self.generation += 1;
        self.pairing
            .start(self.generation, role, peer)
            .map_err(failed)?;
        self.pair = PairState::Pairing;
        self.role = Some(role);
        self.peer_info = None;
        Ok(Reply::Ok)
    }

    fn confirm_code(&mut self, matches: bool) -> Result<Reply, IpcError> {
        if self.pair != PairState::Pairing {
            return Err(invalid("Không có mã ghép đôi nào đang chờ xác nhận."));
        }
        if !matches {
            // Dọn như `cancel_pair`; không phát `Unpaired` cho chính GUI đã bấm.
            self.unpair()?;
            return Ok(Reply::Ok);
        }
        self.pairing.confirm(self.generation).map_err(failed)?;
        Ok(Reply::Ok)
    }

    fn cancel_pair(&mut self) -> Result<Reply, IpcError> {
        if self.accepted || self.source_sending() {
            return Err(invalid("Đang chuyển dữ liệu; dùng Dừng chuyển."));
        }
        if self.pair != PairState::Idle {
            self.unpair()?;
        }
        Ok(Reply::Ok)
    }

    fn unpair(&mut self) -> Result<(), IpcError> {
        self.cancel_pairing(self.generation).map_err(failed)?;
        self.pair = PairState::Idle;
        Ok(())
    }

    /// Kết quả ghép đôi từ phía mạng. Thế hệ cũ hoặc đã hủy → bỏ, không phát gì (trả `false`).
    pub fn pairing_event(&mut self, generation: u64, ev: PairingEvent) -> bool {
        if generation != self.generation || self.pair == PairState::Idle {
            return false;
        }
        let event = match ev {
            PairingEvent::PeerFound { name, addr, link } => Event::PeerFound { name, addr, link },
            PairingEvent::Code(code) => Event::PairingCode { code },
            PairingEvent::Paired { peer } => {
                self.pair = PairState::Paired;
                Event::Paired { peer }
            }
            PairingEvent::Lost(reason) => {
                if self.accepted {
                    // Gói đã nhận xong (việc đã được nhận): kết nối cũ không còn liên quan.
                    return false;
                }
                let _ = self.cancel_pairing(generation);
                self.pair = PairState::Idle;
                if self.source_sending() {
                    // Máy đích hủy giữa lúc gửi: lần quét này xong, quét lại để gửi lại.
                    self.source_done();
                }
                Event::Unpaired { reason }
            }
            PairingEvent::Interrupted(why) => Event::Warning {
                message: if self.role == Some(Role::Source) {
                    format!("Kết nối với máy mới bị gián đoạn ({why}); đang nối lại.")
                } else {
                    format!("Kết nối với máy cũ bị gián đoạn ({why}); đang chờ nối lại.")
                },
            },
            PairingEvent::TargetInfo { info, bases } => {
                match serde_json::from_slice::<TargetInfo>(&info) {
                    Ok(mut t) => {
                        t.base_candidates = bases;
                        self.peer_info = Some(t);
                        return true;
                    }
                    // ADR 0008 mục 2: không trích nội dung `info`.
                    Err(_) => Event::Warning {
                        message:
                            "Không đọc được chỗ trống của máy mới; vẫn chuyển được nhưng không \
                              kiểm trước chỗ trống."
                                .into(),
                    },
                }
            }
            PairingEvent::Sent { package_id } => {
                self.source_done();
                tracing::info!(package = %package_id, "package sent");
                Event::PackageSent { package_id }
            }
            PairingEvent::SendFailed(why) => {
                self.source_done();
                (self.emit)(Event::Warning { message: why });
                let _ = self.cancel_pairing(generation);
                self.pair = PairState::Idle;
                Event::Unpaired {
                    reason: UnpairReason::ConnectionLost,
                }
            }
            PairingEvent::Failed(why) => {
                (self.emit)(Event::Warning { message: why });
                let _ = self.cancel_pairing(generation);
                self.pair = PairState::Idle;
                Event::Unpaired {
                    reason: UnpairReason::ConnectionLost,
                }
            }
            // Gói đã nằm trên máy này (phía mạng đã kiểm trước khi trả `done`); GUI đi tiếp bằng
            // `get_manifest`/`set_plan`/`preflight`/`start`.
            // `state.json` trước; gói mã hóa → `PackageLocked` (mở bằng `Unlock`), gói rõ → `PackageReady`.
            PairingEvent::Received { dir, base, hold } => self.on_received(&dir, base, hold),
            PairingEvent::Progress {
                done_bytes,
                total_bytes,
            } => Event::Progress(Progress {
                phase: Phase::Transferring,
                done_bytes: done_bytes.min(total_bytes),
                total_bytes,
                done_items: 0,
                total_items: 0,
                current: None,
                bytes_per_sec: 0,
            }),
        };
        (self.emit)(event);
        true
    }

    // ---- Máy đích: gói, kiểm tra trước, bắt đầu ------------------------------------------------

    /// Mở gói ở `dir` (ổ rời hoặc `incoming`): kiểm như khi nhận qua mạng (ADR 0011 mục 2: manifest
    /// và index hợp lệ, đúng mã, đủ khối đúng băm), **lưu** gói đang mở rồi trả `PackageReady` để
    /// phát. Đang có gói mở mà chưa `start` → thay gói. Lỗi → giữ nguyên gói đang mở (cả khóa).
    ///
    /// Gói mã hóa (ADR 0015 mục 7): không có `password` → `PasswordRequired`; sai → `WrongPassword` (câu chung
    /// của ADR, không nói phần nào sai); sai đủ `MAX_UNLOCK_FAILURES` lần cho cùng mã gói → `InvalidState` ngay,
    /// không đọc gói, không chạy Argon2. Gói rõ thì bỏ qua `password` (`encrypted = false` để GUI hiện rõ).
    ///
    /// Gói tăng dần trên ổ rời (P6-3 (a2) mục 3): gói nền là thư mục cạnh gói theo mã trong manifest đã xác thực, hay
    /// `base_dir` (tên phải là mã đó). Gói mã hóa: một mật khẩu mở cả hai (`unlock_find_base`); bộ đếm sai của gói nền
    /// P kiểm **trước** Argon2 lần hai, `BaseWrongPassword` → +1 cho P, báo `BaseMismatch`. Rồi băm lại mọi khối của gói
    /// và mọi khối nền được mượn (`check_complete_with_base_pinned`) trước `PackageReady`. Gói trong `incoming` (nhận
    /// qua mạng) không tìm gói nền cạnh gói: mở bằng `Unlock`.
    fn import_from(
        &mut self,
        dir: &Path,
        base_dir: Option<&Path>,
        password: Option<&Secret>,
    ) -> Result<Event, IpcError> {
        let id = dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| err(ErrorCode::BadRequest, "Thư mục gói không hợp lệ."))?
            .to_string();
        check_package_id(&id).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        let root = dir
            .parent()
            .ok_or_else(|| err(ErrorCode::BadRequest, "Thư mục gói không hợp lệ."))?
            .to_path_buf();
        let tries = id.to_ascii_lowercase();
        if password.is_some() && self.too_many_wrong(&tries) {
            return Err(invalid(TOO_MANY_WRONG));
        }
        let mut source =
            FileSource::open(&root, &id).map_err(|e| failed(format!("Mở gói: {e}")))?;
        if !self.source_active() {
            self.enter_target()?;
        }
        // Chỉ để hỏi mật khẩu sớm, trước khi băm lại cả gói; không phải căn cứ an ninh (gói có thể bị tráo sau
        // lần đọc này). Lỗi ở đây để bước kiểm đủ bên dưới báo.
        let encrypted = matches!(
            tos_package::encryption(&mut source),
            Ok(Encryption::Encrypted { .. })
        );
        if password.is_none() && encrypted {
            return Err(err(ErrorCode::PasswordRequired, PASSWORD_REQUIRED));
        }
        let beside = root != self.cfg.incoming_dir();
        let base_root = base_dir
            .and_then(Path::parent)
            .unwrap_or(&root)
            .to_path_buf();
        let find = |p: &str| -> Result<FileSource, UnlockError> {
            if !beside {
                return Err(UnlockError::BaseMissing(
                    "gói nhận qua mạng mở từ danh sách gói đã nhận".into(),
                ));
            }
            tos_core::import_base::find_base(&root, base_dir, p)
        };
        let opened = if encrypted {
            let Some(secret) = password else {
                return Err(err(ErrorCode::PasswordRequired, PASSWORD_REQUIRED));
            };
            // Gói đủ khối của chính nó (băm lại), trước Argon2 như trước (P6-3 (a2)); khối mượn kiểm sau khi có dấu.
            verify_own(&root, &id)?;
            let password = Password::for_unlock(secret.expose().to_owned());
            let mut too_many = false;
            // Đo như `Unlock` (gồm cả tìm và mở gói nền cạnh gói); ghi cả khi sai mật khẩu.
            let started = Instant::now();
            let got = tos_package::unlock_find_base(&mut source, &password, |r| {
                // Bộ đếm sai của gói nền (`BaseWrongPassword`): kiểm trước Argon2 lần hai, như `Unlock`.
                if self.too_many_wrong(&r.package_id.to_ascii_lowercase()) {
                    too_many = true;
                    return Err(UnlockError::BaseMismatch(String::new()));
                }
                find(&r.package_id)
            });
            #[cfg(windows)]
            source::argon2_timed(&id, None, started, "drive package unlocked");
            if too_many {
                return Err(invalid(TOO_MANY_WRONG));
            }
            let got = got.map_err(|e| self.unlock_failed(&id, e))?;
            self.open_unlocked(&root, &id, got, &base_root, find)?
        } else {
            let pin = tos_package::plain_pin(&mut source)
                .map_err(|e| failed(tos_core::import_base::read_error_line(&id, &e)))?;
            match pin.base.clone() {
                None => {
                    let complete = verify_own(&root, &id)?;
                    if complete != Completeness::Verified {
                        return Err(failed(format!(
                            "Gói {id}: gói trên ổ đã bị thay; nhập lại gói."
                        )));
                    }
                    let src =
                        FileSource::open(&root, &id).map_err(|e| failed(format!("Mở gói: {e}")))?;
                    let (m, _) = PackageReader::open_pinned(src, &pin)
                        .map_err(|e| received::unlocked_error(&id, e))?;
                    (m, None, None, pin)
                }
                Some(r) => {
                    let p = r.package_id.to_ascii_lowercase();
                    let open_base = || find(&p).map_err(|e| base_find_error(&id, e));
                    let mut src =
                        FileSource::open(&root, &id).map_err(|e| failed(format!("Mở gói: {e}")))?;
                    tos_package::check_complete_with_base_pinned(
                        &mut src,
                        &mut open_base()?,
                        &id,
                        &pin,
                    )
                    .map_err(|e| received::unlocked_error(&id, e))?;
                    let (m, _) = PackageReader::open_with_base_pinned(src, open_base()?, &pin)
                        .map_err(|e| received::unlocked_error(&id, e))?;
                    let base = BaseOpen {
                        root: base_root.clone(),
                        id: p,
                        key: None,
                    };
                    (m, None, Some(base), pin)
                }
            }
        };
        let (manifest, key, base, pin) = opened;
        if !manifest.package_id.eq_ignore_ascii_case(&id) {
            return Err(failed(format!(
                "Gói {id} mang mã khác trong manifest; gói hỏng hoặc bị sửa."
            )));
        }
        self.unlock_failures.remove(&tries);
        if let Some(b) = &base {
            self.unlock_failures.remove(&b.id);
        }
        let encrypted = key.is_some();
        let ready = package_ready(&manifest, encrypted);
        // ADR 0008: chỉ log mã gói (gói nền), số mục, có mã hóa không; không đường dẫn.
        tracing::info!(
            package = %id,
            base = ?base.as_ref().map(|b| b.id.as_str()),
            items = manifest.items.len(),
            encrypted,
            "package opened"
        );
        self.package = Some((root, id));
        self.manifest = Some(manifest);
        self.package_key = key;
        self.package_base = base;
        self.package_pin = Some(pin);
        self.plan = None;
        self.accepted = true;
        self.stage = Stage::Opened;
        Ok(ready)
    }

    /// Đã đủ `MAX_UNLOCK_FAILURES` lần sai cho mã gói `tries` (viết thường).
    fn too_many_wrong(&self, tries: &str) -> bool {
        self.unlock_failures
            .get(tries)
            .is_some_and(|n| *n >= MAX_UNLOCK_FAILURES)
    }

    /// Lỗi mở khóa gói ổ rời `id`: sai mật khẩu → +1 cho `id`; gói nền không mở được bằng mật khẩu này → +1 cho gói
    /// nền, báo `BaseMismatch` (hợp đồng P6-3 (a2)); lỗi gói nền theo mã của ADR 0016; còn lại câu cố định (lỗi kiểm
    /// manifest đã giải mã có thể mang tên luồng, không chép).
    fn unlock_failed(&mut self, id: &str, e: UnlockError) -> IpcError {
        let mut count = |k: String| {
            let n = self.unlock_failures.entry(k).or_default();
            *n = (*n + 1).min(MAX_UNLOCK_FAILURES);
        };
        match e {
            UnlockError::WrongPassword => {
                count(id.to_ascii_lowercase());
                err(
                    ErrorCode::WrongPassword,
                    UnlockError::WrongPassword.to_string(),
                )
            }
            UnlockError::BaseWrongPassword(b) => {
                count(b.to_ascii_lowercase());
                tracing::warn!(package = %id, base = %b, "mật khẩu không mở được gói nền");
                err(
                    ErrorCode::BaseMismatch,
                    format!(
                        "Gói {id}: {}; chưa thay đổi gì.",
                        UnlockError::BaseWrongPassword(b)
                    ),
                )
            }
            e @ (UnlockError::BaseMissing(_) | UnlockError::BaseMismatch(_)) => {
                base_find_error(id, e)
            }
            UnlockError::Io(e) => failed(format!("Mở gói {id}: lỗi đọc ({:?}).", e.kind())),
            _ => {
                tracing::warn!(package = %id, "gói mã hóa hỏng khi mở khóa");
                failed(received::corrupt_after_unlock(id))
            }
        }
    }

    /// Gói mã hóa đã mở khóa (`unlock_find_base`): gói đầy đủ → đọc theo dấu; gói tăng dần → băm lại mọi khối, kể cả
    /// khối nền được mượn, theo dấu, rồi đọc. Trả manifest, khóa, gói nền đang mở, dấu.
    #[allow(clippy::type_complexity)]
    fn open_unlocked(
        &self,
        root: &Path,
        id: &str,
        got: Unlocked<FileSource>,
        base_root: &Path,
        find: impl Fn(&str) -> Result<FileSource, UnlockError>,
    ) -> Result<(Manifest, Option<Arc<PackageKey>>, Option<BaseOpen>, Pin), IpcError> {
        let open = || FileSource::open(root, id).map_err(|e| failed(format!("Mở gói: {e}")));
        match got {
            Unlocked::Full { key, pin } => {
                let (m, _) = PackageReader::open_encrypted_pinned(open()?, &key, &pin)
                    .map_err(|e| received::unlocked_error(id, e))?;
                Ok((m, Some(Arc::new(key)), None, pin))
            }
            Unlocked::Incremental { keys, base_source } => {
                let p = keys
                    .pin
                    .base
                    .as_ref()
                    .map(|r| r.package_id.to_ascii_lowercase())
                    .unwrap_or_default();
                let mut again = find(&p).map_err(|e| base_find_error(id, e))?;
                tos_package::check_complete_with_base_pinned(
                    &mut open()?,
                    &mut again,
                    id,
                    &keys.pin,
                )
                .map_err(|e| received::unlocked_error(id, e))?;
                let (m, _) = PackageReader::open_encrypted_with_base_pinned(
                    open()?,
                    &keys.key,
                    base_source,
                    &keys.base_key,
                    &keys.pin,
                )
                .map_err(|e| received::unlocked_error(id, e))?;
                let base = BaseOpen {
                    root: base_root.to_path_buf(),
                    id: p,
                    key: Some(Arc::new(keys.base_key)),
                };
                Ok((m, Some(Arc::new(keys.key)), Some(base), keys.pin))
            }
        }
    }

    /// Manifest gói đang mở nếu đúng mã (ADR 0011 mục 2). Không sửa máy.
    fn get_manifest(&self, package_id: &str) -> Result<Reply, IpcError> {
        match (&self.package, &self.manifest) {
            (Some((_, id)), Some(m)) if id == package_id => {
                Ok(Reply::Manifest(Box::new(m.clone())))
            }
            (Some(_), _) => Err(invalid(format!(
                "Gói {package_id} không phải gói đang mở trên máy này."
            ))),
            _ => Err(invalid("Chưa có gói nào được mở trên máy này.")),
        }
    }

    fn target(&self, plan: &Plan) -> Result<TargetMachine, IpcError> {
        let accounts: Vec<&str> = plan
            .user_map
            .iter()
            .map(|m| m.target_account.as_str())
            .collect();
        let mut target = self
            .machine
            .target(&accounts, &self.cfg.journal_dir())
            .map_err(failed)?;
        if let Some(manifest) = &self.manifest {
            self.machine.fill_setting_space(&mut target, manifest, plan);
        }
        Ok(target)
    }

    fn replan(&self, target: &TargetMachine) -> Result<Job, IpcError> {
        let (Some(manifest), Some(plan)) = (&self.manifest, &self.plan) else {
            return Err(invalid("Chưa có gói và lựa chọn (set_plan)."));
        };
        Ok(tos_core::plan_with(
            manifest,
            plan,
            target,
            APPLY_BYTES_PER_SEC,
            Some(self.machine.probe()),
        ))
    }

    /// Kiểm tra trên trạng thái máy lúc nhận lệnh; không sửa máy.
    fn plan_now(&self) -> Result<Job, IpcError> {
        let plan = self
            .plan
            .as_ref()
            .ok_or_else(|| invalid("Chưa có gói và lựa chọn (set_plan)."))?;
        if self.manifest.is_none() {
            return Err(invalid("Chưa có gói và lựa chọn (set_plan)."));
        }
        let target = self.target(plan)?;
        self.replan(&target)
    }

    fn target_info(&self) -> Result<Reply, IpcError> {
        target_info(self.machine.as_ref(), &self.cfg.journal_dir()).map(Reply::TargetInfo)
    }

    /// `start` (ADR 0009 mục 1): kiểm tra lại, tạo hồ sơ, lập kế hoạch lại, rồi nhận việc.
    fn start(&mut self) -> Result<Reply, IpcError> {
        if self.stage == Stage::Applying {
            return Err(invalid("Gói này đã được áp; nhập gói mới để chuyển tiếp."));
        }
        let Some((root, id)) = self.package.clone() else {
            return Err(invalid("Chưa có gói (nhập gói trước)."));
        };
        self.enter_target()?;
        // Gói này, hay gói nền của nó (áp xong sẽ bị dọn), đang là gói nền của lần nhận qua mạng đang chạy.
        let base_id = self.package_base.as_ref().map(|b| b.id.clone());
        let held = |pairing: &dyn Pairing| {
            pairing.held_base().is_some_and(|h| {
                h.eq_ignore_ascii_case(&id)
                    || base_id
                        .as_deref()
                        .is_some_and(|b| h.eq_ignore_ascii_case(b))
            })
        };
        if held(self.pairing.as_ref()) {
            return Err(invalid(HELD_AS_BASE));
        }
        let plan = self
            .plan
            .clone()
            .ok_or_else(|| invalid("Chưa có lựa chọn (set_plan)."))?;
        // 1. Kiểm tra như `preflight`.
        let mut target = self.target(&plan)?;
        let job = self.replan(&target)?;
        if !job.can_start() {
            return Err(invalid(job.error_titles()));
        }
        // Đọc lại gói theo dấu của đúng bản đã mở (`Pin`, hợp đồng P6-3 (a2)), **trước** khi mở journal hay tạo hồ sơ:
        // gói bị tráo trên ổ sau khi mở (cùng mã, cùng mật khẩu) → từ chối, chưa đụng máy. Luồng áp dùng đúng bộ đọc
        // này; từng khối vẫn kiểm băm (và thẻ GCM) khi đọc.
        let reader = self.open_reader(&root, &id)?;
        // Marker journal đọc **trước khi** mở journal cho lần áp này (journal trống thì `open_journal` ghi mã gói này
        // vào marker): gói ổ rời áp trước (a2), chưa hoàn tác hay giữ kết quả (P6-3 (a2)). Chỉ tin marker khi journal có
        // bước: journal trống thì marker có thể của một lần `Start` bị từ chối trước khi đụng máy.
        let dir = self.cfg.journal_dir();
        let marker = FileJournal::has_steps_on_disk(&dir)
            .then(|| fs::read_to_string(dir.join(PACKAGE_MARKER)).ok())
            .flatten();
        let mut journal = self.open_journal(&id)?;
        // ADR 0016 mục 5: `state.json` của gói thành `applying` trước khi đụng máy. Gói nhận qua mạng: mục có sẵn (không
        // làm gói nền được nữa). Gói ổ rời (P6-3 (a2), phương án A): mục `via = drive`, tạo khi chưa có; trùng mã một gói
        // nhận qua mạng hay `state.json` hỏng → từ chối, không ghi gì. Ghi khi đã giữ journal (ADR 0018).
        let store = self.store();
        let received = root == self.cfg.incoming_dir();
        let fs_ops = self.machine.fs();
        let put_back = |journal: FileJournal| {
            *self.journal.lock().unwrap_or_else(|p| p.into_inner()) = Some(journal);
        };
        let before = if received {
            let before = store.read(&id).found().map(|s| s.apply);
            if let Err(e) = store.set_apply(&id, Apply::Applying, fs_ops) {
                put_back(journal);
                tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
                return Err(failed(format!("Không ghi được trạng thái gói {id}: {e}")));
            }
            before
        } else {
            let encrypted = self.package_key.is_some();
            match store.begin_drive_apply(&id, base_id.as_deref(), encrypted, fs_ops) {
                Ok(b) => b,
                Err(DriveError::Refused(why)) => {
                    put_back(journal);
                    return Err(drive_refused(&id, why));
                }
                Err(DriveError::Store(e)) => {
                    put_back(journal);
                    tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
                    return Err(failed(format!("Không ghi được trạng thái gói {id}: {e}")));
                }
            }
        };
        let restore = |store: &ReceivedStore| {
            let undone = if received {
                before.map_or(Ok(()), |prev| store.set_apply(&id, prev, fs_ops).map(drop))
            } else {
                store.undo_drive_apply(&id, before, fs_ops)
            };
            if let Err(e) = undone {
                tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
            }
        };
        // "Ghi trước, đọc sau", đối xứng với `received::hold_base` (đặt `held`, lấy khóa dùng rồi mới kiểm `state.json`):
        // đã ghi `applying` rồi mới đọc `held` (trong agent), thử khóa dọn của gói (chương trình khác), và kiểm đối xứng
        // (gói tăng dần trên gói nền đã áp, gói đầy đủ đã làm nền; P6-3 (a2)), nên mọi thứ tự xen kẽ đều có ít nhất một
        // bên thấy bên kia.
        let refused = if !received {
            None
        } else if held(self.pairing.as_ref()) {
            Some(invalid(HELD_AS_BASE))
        } else {
            received::not_held_elsewhere(&store, &id).err()
        };
        let refused = refused.or_else(|| {
            store
                .apply_refusal(&id, base_id.as_deref(), marker.as_deref())
                .map(|why| apply_refused(&id, base_id.as_deref(), why))
        });
        if let Some(e) = refused {
            restore(&store);
            put_back(journal);
            return Err(e);
        }
        // Gói nền nhận qua mạng: khóa dùng (`held.lock`, chia sẻ đọc) giữ suốt lần áp, rồi mới kiểm còn nguyên (chưa bị
        // dọn). Bên dọn của chương trình khác đang giữ, hay gói nền đã dọn → trả `apply` về cũ, không đụng máy. Gói ổ rời
        // đọc gói nền trên ổ rời, không có gì để giữ.
        let mut base_lock = None;
        if received && let Some(b) = &base_id {
            match received::use_base(&store, &root, &id, b) {
                Ok(l) => base_lock = Some(l),
                Err(e) => {
                    restore(&store);
                    put_back(journal);
                    return Err(e);
                }
            }
        }
        // 2. Tạo hồ sơ, đồng bộ; tạo trước, ghi journal sau (trong `create_profile_journaled`).
        for user in &job.create_profiles {
            let dir = tos_core::create_profile_journaled(
                self.machine.profiles(),
                &mut journal,
                &user.sid,
                short_name(&user.account),
            )
            .map_err(failed)?;
            if let Some(u) = target.users.iter_mut().find(|u| u.sid == user.sid) {
                u.profile_dir = Some(dir);
            }
        }
        // 3. Lập kế hoạch lại với thư mục hồ sơ thật; hồ sơ đã tạo vẫn nằm trong journal.
        let job = self.replan(&target)?;
        if !job.can_start() {
            *self.journal.lock().unwrap_or_else(|p| p.into_inner()) = Some(journal);
            return Err(invalid(job.error_titles()));
        }
        if !job.ready_to_apply() {
            *self.journal.lock().unwrap_or_else(|p| p.into_inner()) = Some(journal);
            return Err(failed("Hồ sơ của tài khoản đích vẫn chưa có sau khi tạo."));
        }
        *self.journal.lock().unwrap_or_else(|p| p.into_inner()) = Some(journal);
        // 4. Nhận việc, chạy trên luồng riêng. User đích đang đăng nhập: khóa registry của user vẫn áp, nhắc một câu
        // mỗi user (P4-3b); không dừng tiến trình nào.
        if let Some(plan) = &self.plan {
            let machine = self.machine.clone();
            for message in tos_core::signed_in_warnings(&job.items, &job.ctx, &plan.user_map, |s| {
                machine.user_signed_in(s)
            }) {
                (self.emit)(Event::Warning { message });
            }
        }
        let manifest = self.manifest.clone().expect("đã kiểm ở replan");
        let base = self.package_base.clone();
        let ctx = Ctx {
            store,
            received,
            machine: self.machine.clone(),
            emit: self.emit.clone(),
            journal: self.journal.clone(),
            reports: self.cfg.reports_dir(),
            tasks: self.tasks.clone(),
            gui_user: self.gui_user.clone(),
            staging: self.staging.clone(),
        };
        // Staging theo lần áp (ADR 0018 mục 2): lần áp này mở lại khi cần.
        if let Some(s) = &self.staging {
            s.reset();
        }
        self.accepted = true;
        self.stage = Stage::Applying;
        self.spawn(move |ctrl| {
            apply_job(
                ctx,
                &root,
                &id,
                (reader, base, base_lock),
                manifest,
                job,
                ctrl,
            )
        });
        Ok(Reply::Ok)
    }

    /// Bộ đọc gói đang mở, theo dấu của đúng bản đã mở (`Pin`) và đúng chế độ lúc mở (`key` có → chỉ gói mã hóa bằng
    /// khóa đó; không → chỉ gói rõ; gói tăng dần → cùng gói nền đã kiểm). Manifest đọc lại phải trùng manifest đang mở.
    fn open_reader(&self, root: &Path, id: &str) -> Result<PackageReader<FileSource>, IpcError> {
        let (Some(manifest), Some(pin)) = (&self.manifest, &self.package_pin) else {
            return Err(invalid("Chưa có gói (nhập gói trước)."));
        };
        let changed = || {
            failed(format!(
                "Gói {id} trên ổ đã đổi sau khi nhập; nhập lại gói rồi chọn lại."
            ))
        };
        let src = FileSource::open(root, id).map_err(|_| changed())?;
        let base = self.package_base.as_ref();
        let base_src = base
            .map(|b| FileSource::open(&b.root, &b.id))
            .transpose()
            .map_err(|_| changed())?;
        let opened = match (&self.package_key, base_src, base.map(|b| &b.key)) {
            (Some(key), Some(bs), Some(Some(bk))) => {
                PackageReader::open_encrypted_with_base_pinned(src, key, bs, bk, pin)
            }
            (None, Some(bs), Some(None)) => PackageReader::open_with_base_pinned(src, bs, pin),
            (Some(key), None, _) => PackageReader::open_encrypted_pinned(src, key, pin),
            (None, None, _) => PackageReader::open_pinned(src, pin),
            _ => Err(ModelError::InvalidPackage(
                "gói tăng dần và gói nền khác chế độ mã hóa".into(),
            )),
        };
        let (m, reader) = opened.map_err(|e| {
            tracing::warn!(package = %id, "đọc lại gói theo dấu không được");
            match e {
                ModelError::BaseMissing(_) | ModelError::BaseMismatch(_) => {
                    received::unlocked_error(id, e)
                }
                _ => changed(),
            }
        })?;
        if &m != manifest {
            return Err(changed());
        }
        Ok(reader)
    }

    /// Journal của lần chuyển này (như `tos-cli`): còn lần dở của gói khác thì từ chối.
    /// Journal đã cất (lần `Start` trước bị từ chối hay lần áp xong còn giữ khóa) cũng qua đúng kiểm marker như journal
    /// mới mở (Codex, PR 3b): journal trống thì marker thành gói này; có bước mà marker chỉ gói khác thì cất lại, từ
    /// chối. Không thì lần áp sau mang marker của gói trước, `Rollback` nhầm gói.
    fn open_journal(&self, package_id: &str) -> Result<FileJournal, IpcError> {
        let stashed = self
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        let dir = self.cfg.journal_dir();
        let j = match stashed {
            Some(j) => j,
            None => FileJournal::resume_with(&dir, self.machine.fs()).map_err(failed)?,
        };
        let marker = dir.join(PACKAGE_MARKER);
        if j.entries().is_empty() {
            fs::write(&marker, package_id)
                .map_err(|e| failed(format!("Ghi {}: {e}", marker.display())))?;
            return Ok(j);
        }
        let open = fs::read_to_string(&marker).unwrap_or_default();
        if open.trim() == package_id {
            return Ok(j);
        }
        *self.journal.lock().unwrap_or_else(|p| p.into_inner()) = Some(j);
        Err(invalid(format!(
            "Máy này còn một lần chuyển chưa xong (gói {}); hoàn tác hoặc giữ kết quả lần đó trước.",
            open.trim()
        )))
    }

    fn spawn(&mut self, run: impl FnOnce(&Control) + Send + 'static) {
        let ctrl = Arc::new(Control::default());
        let done = Arc::new(AtomicBool::new(false));
        let (c, d) = (ctrl.clone(), done.clone());
        let handle = std::thread::spawn(move || {
            run(&c);
            d.store(true, Ordering::Release);
        });
        self.job = Some(Running { ctrl, done, handle });
    }

    // ---- Hoàn tác, báo cáo -------------------------------------------------------------------

    fn rollback(&mut self, package_id: &str) -> Result<Reply, IpcError> {
        check_package_id(package_id).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        let dir = self.cfg.journal_dir();
        let open = fs::read_to_string(dir.join(PACKAGE_MARKER)).unwrap_or_default();
        if open.trim() != package_id {
            return Err(invalid(format!(
                "Không có lần chuyển nào của gói {package_id} để hoàn tác."
            )));
        }
        self.enter_target()?;
        let journal = match self
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            Some(j) => j,
            None => FileJournal::resume_with(&dir, self.machine.fs()).map_err(failed)?,
        };
        let (machine, emit, id) = (
            self.machine.clone(),
            self.emit.clone(),
            package_id.to_string(),
        );
        let (tasks, gui_user) = (self.tasks.clone(), self.gui_user.clone());
        let journal_slot = self.journal.clone();
        let store = self.store();
        self.accepted = false;
        self.spawn(move |ctrl| {
            let files = FileApplier::new(machine.fs());
            let profiles = ProfileApplier::new(machine.profiles());
            let mut settings = machine.settings();
            settings.extend(machine.apps());
            // Bước GUI ghi (owner `session:…`) đi qua GUI của đúng user (ADR 0007 mục 7).
            let session: Vec<SessionUndo> = SESSION_OWNERS
                .iter()
                .map(|&(owner, name)| SessionUndo {
                    name,
                    owner,
                    tasks: &tasks,
                    emit: &emit,
                    gui_user: gui_user.as_ref(),
                    ctrl,
                })
                .collect();
            let mut appliers: Vec<&dyn Applier> = vec![&files, &profiles];
            appliers.extend(session.iter().map(|a| a as &dyn Applier));
            appliers.extend(settings.iter().map(|a| a.as_ref()));
            // Chốt C3: kiểm cả journal trước bước đầu tiên; hỏng thì không hoàn tác gì, journal mở nguyên để xem lại.
            if broken_session_step(journal.entries()) {
                *journal_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(journal);
                emit(Event::Warning {
                    message: BROKEN_JOURNAL.into(),
                });
                emit(Event::Finished { package_id: id });
                return;
            }
            let failures = journal
                .rollback(&appliers)
                .unwrap_or_else(|e| vec![e.to_string()]);
            if failures.is_empty() {
                let _ = fs::remove_file(dir.join(PACKAGE_MARKER));
                // ADR 0016 mục 5: gói nhận qua mạng làm gói nền được lại (không có `state.json` thì bỏ qua).
                if let Err(e) = store.set_apply(&id, Apply::RolledBack, machine.fs()) {
                    tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
                }
            }
            // ADR 0007 mục 7 ý 4: từng bước lỗi kèm lý do, rồi một dòng tổng cuối cùng.
            let summary = (!failures.is_empty()).then(|| unfinished_rollback(failures.len()));
            for message in failures.into_iter().chain(summary) {
                emit(Event::Warning { message });
            }
            emit(Event::Finished { package_id: id });
        });
        Ok(Reply::Ok)
    }

    fn get_report(&self, package_id: &str) -> Result<Reply, IpcError> {
        check_package_id(package_id).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        let path = self.cfg.reports_dir().join(package_id).join("report.json");
        let text = fs::read_to_string(&path)
            .map_err(|_| failed(format!("Chưa có báo cáo của gói {package_id}.")))?;
        let report: Report = serde_json::from_str(&text)
            .map_err(|_| failed(format!("Báo cáo của gói {package_id} hỏng.")))?;
        Ok(Reply::Report(Box::new(report)))
    }

    // ---- Việc phiên user (ADR 0007 mục 4) ----------------------------------------------------

    /// Mở một việc phiên user và phát `Event::UserTask`; kết quả vào `task_results`.
    pub fn open_user_task(&mut self, user: Sid, op: UserOp) -> u64 {
        open_task(&self.tasks, &self.emit, user, op, None)
    }

    /// Task `UserOp::Apply` đang mở.
    fn apply_task(tasks: &mut Tasks, task_id: u64) -> Result<&mut UserTask, IpcError> {
        match tasks.open.get_mut(&task_id) {
            Some(t) if matches!(t.op, UserOp::Apply { .. }) => Ok(t),
            _ => Err(invalid(format!(
                "Không có việc áp mục phiên user số {task_id} đang mở."
            ))),
        }
    }

    fn journal_record(&mut self, task_id: u64, mut entry: JournalEntry) -> Result<Reply, IpcError> {
        // ADR 0007 mục 4, ADR 0009 mục 4: GUI chỉ được ghi bước `Setting` (không `ProfileCreated`).
        let JournalAction::Setting { kind, .. } = &entry.action else {
            return Err(err(
                ErrorCode::BadRequest,
                "Giao diện chỉ được ghi bước cài đặt vào journal.",
            ));
        };
        let kind = *kind;
        let mut tasks = lock(&self.tasks);
        let task = Self::apply_task(&mut tasks, task_id)?;
        let UserOp::Apply { item, .. } = &task.op else {
            unreachable!("apply_task chỉ trả task Apply")
        };
        let same_kind = matches!(&item.kind, ItemKind::Setting(s) if s.kind == kind);
        if entry.user.as_ref() != Some(&task.user) || !same_kind {
            return Err(err(
                ErrorCode::BadRequest,
                "Bước journal không khớp user hoặc loại cài đặt của việc đang áp.",
            ));
        }
        // Bước do tiến trình quyền user ghi: chỉ hoàn tác trong phiên của user đó (ADR 0007 mục 3).
        let Some(&(_, owner)) = SESSION_OWNERS.iter().find(|(o, _)| *o == entry.owner) else {
            return Err(err(
                ErrorCode::BadRequest,
                "Bộ áp dụng này chưa ghi journal từ phiên người dùng được.",
            ));
        };
        entry.owner = owner.to_string();
        // ADR 0007 mục 6: niêm phong mọi file đã giữ chỗ của task trước khi ghi dòng journal.
        if !task.reserved.is_empty() {
            let area = tasks.backups.clone();
            let task = Self::apply_task(&mut tasks, task_id)?;
            let Some(area) = area else {
                return Err(failed("Không niêm phong được file sao lưu."));
            };
            while let Some(path) = task.reserved.first() {
                match area.seal(path, &task.user) {
                    Ok(()) => {
                        task.reserved.remove(0);
                    }
                    Err(BackupError::InUse) => {
                        return Err(invalid(
                            "Giao diện còn mở file sao lưu; đóng file rồi ghi journal lại.",
                        ));
                    }
                    Err(BackupError::Other(_)) => {
                        tracing::warn!(task = task_id, "niêm phong file sao lưu lỗi");
                        return Err(failed("Không niêm phong được file sao lưu."));
                    }
                }
            }
        }
        drop(tasks);
        let mut guard = self.journal.lock().unwrap_or_else(|p| p.into_inner());
        let journal = guard
            .as_mut()
            .ok_or_else(|| invalid("Chưa mở journal của lần chuyển nào."))?;
        journal.record(entry).map_err(failed)?;
        Ok(Reply::Ok)
    }

    fn reserve_backup(&mut self, task_id: u64) -> Result<Reply, IpcError> {
        // Thư mục `backup/` chỉ có khi journal đã mở.
        let journal_open = self
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some();
        let mut tasks = lock(&self.tasks);
        let area = tasks.backups.clone();
        let task = Self::apply_task(&mut tasks, task_id)?;
        if task.backups >= MAX_BACKUPS_PER_TASK {
            return Err(invalid(format!(
                "Việc này đã giữ chỗ đủ {MAX_BACKUPS_PER_TASK} file sao lưu."
            )));
        }
        // Bản thật: `real::JournalBackups` (`tos_win::user_backup`, ADR 0007 mục 5, 6). Không đặt
        // (agent không chạy trên Windows) thì không tạo file nào.
        let Some(area) = area else {
            return Err(failed(
                "Bản agent này chưa giữ chỗ sao lưu cho việc phiên user được.",
            ));
        };
        if !journal_open {
            return Err(invalid("Chưa mở journal của lần chuyển nào."));
        }
        let path = area.reserve(task_id, &task.user).map_err(|_| {
            tracing::warn!(task = task_id, "giữ chỗ file sao lưu lỗi");
            failed("Không giữ chỗ được file sao lưu.")
        })?;
        task.backups += 1;
        task.reserved.push(path.clone());
        Ok(Reply::BackupPath {
            path: path.to_string_lossy().into_owned(),
        })
    }

    /// Đóng có trật tự khi GUI ngắt: dừng việc đang chạy, chờ luồng xong (journal đã flush từng
    /// bước), dọn ghép đôi.
    pub fn shutdown(&mut self) {
        if let Some(job) = self.job.take() {
            job.ctrl.cancel.store(true, Ordering::Release);
            job.ctrl.paused.store(false, Ordering::Release);
            let _ = job.handle.join();
        }
        if self.pair != PairState::Idle {
            // Máy nguồn đang gửi: dừng luồng mạng, bỏ việc gửi (và bản chụp đi kèm).
            let _ = self.unpair();
        }
        // Bản quét chờ chọn giữ bản chụp VSS: GUI đóng thì bỏ (ADR 0011, lệch đã chấp nhận).
        #[cfg(windows)]
        if let Some(src) = &self.source {
            let mut st = lock(&src.state);
            st.prep = None;
            st.plan = None;
            st.stage = source::Stage::Idle;
        }
    }

    /// Test và vòng lặp chính: còn việc chạy không.
    pub fn is_busy(&mut self) -> bool {
        self.busy()
    }
}

/// Chỗ trống và ổ của từng gốc logic của máy này (ADR 0009 mục 3). Cũng là `info` máy đích gửi
/// cho máy nguồn khi ghép đôi (ADR 0011 mục 3).
pub fn target_info(machine: &dyn Machine, journal_dir: &Path) -> Result<TargetInfo, IpcError> {
    let drives = machine.drives().map_err(failed)?;
    let t = machine.target(&[], journal_dir).map_err(failed)?;
    let letter = |what: &str, path: &str| {
        drive_of(path).ok_or_else(|| failed(format!("Không xác định được ổ của {what} ({path}).")))
    };
    Ok(TargetInfo {
        drives,
        program_files_drive: letter("Program Files", &t.program_files)?,
        program_files_x86_drive: letter("Program Files (x86)", &t.program_files_x86)?,
        program_data_drive: letter("ProgramData", &t.program_data)?,
        profiles_drive: letter("thư mục hồ sơ", &t.profiles_dir)?,
        journal_drive: t.journal_drive.to_ascii_uppercase(),
        // Danh sách gói gửi trước dùng làm nền được: P6-1b (`state.json`, ADR 0016 mục 5–6).
        base_candidates: vec![],
    })
}

/// `PackageReady` của gói vừa mở (manifest đã xác thực).
fn package_ready(m: &Manifest, encrypted: bool) -> Event {
    Event::PackageReady {
        package_id: m.package_id.clone(),
        source: m.source.clone(),
        total_items: m.items.len() as u64,
        total_bytes: package_bytes(m),
        base: m.base.as_ref().map(|b| b.package_id.clone()),
        presync: m.presync,
        encrypted,
    }
}

/// Không tìm/mở được gói nền của gói tăng dần ổ rời `id` (`find_base`, `unlock_find_base`): mã của ADR 0016, câu cố
/// định của tos-package / `find_base` (chỉ kèm mã gói nền đã kiểm). Không đường dẫn.
/// Gói `root\<id>` đủ khối của chính nó (băm lại, `tos_package::check_complete`), **chỉ đọc**: không dựng `FileSink`
/// (tạo `chunks`, mở ghi `received.jsonl`, cắt dòng cụt), vì gói trên ổ rời không bao giờ bị ghi (Codex, PR 3b) và ổ
/// chống ghi vẫn nhập được.
fn verify_own(root: &Path, id: &str) -> Result<Completeness, IpcError> {
    let mut src = FileSource::open(root, id).map_err(|e| failed(format!("Mở gói: {e}")))?;
    tos_package::check_complete(&mut src, id)
        .map_err(|e| failed(format!("Gói {id} chưa đủ hoặc hỏng: {e}")))
}

fn base_find_error(id: &str, e: UnlockError) -> IpcError {
    match e {
        UnlockError::BaseMissing(why) => err(ErrorCode::BaseMissing, format!("Gói {id}: {why}.")),
        UnlockError::BaseMismatch(why) => err(ErrorCode::BaseMismatch, format!("Gói {id}: {why}.")),
        _ => failed(format!("Gói {id}: không mở được gói nền.")),
    }
}

/// `start` gói ổ rời trùng mã một gói nhận qua mạng, hay `state.json` của nó hỏng (P6-3 (a2)): chưa ghi gì.
fn drive_refused(id: &str, why: NoDrive) -> IpcError {
    match why {
        NoDrive::Network => err(
            ErrorCode::BadRequest,
            format!(
                "Gói {id} đã nhận qua mạng trên máy này; mở gói từ danh sách gói đã nhận. Chưa thay đổi gì."
            ),
        ),
        NoDrive::Corrupt => err(
            ErrorCode::BadRequest,
            format!(
                "Không đọc được trạng thái gói {id} trên máy này (coi như có thể đã áp); không áp lại. Chưa thay đổi gì."
            ),
        ),
    }
}

/// Kiểm đối xứng không qua ([`ReceivedStore::apply_refusal`]): `BaseAlreadyApplied`, chưa thay đổi gì.
fn apply_refused(id: &str, base: Option<&str>, why: NoApply) -> IpcError {
    let line = match (why, base) {
        (NoApply::BaseApplied, Some(b)) => format!(
            "Gói {id}: gói nền {b} đã được áp, hoặc đã làm nền cho một gói tăng dần khác, trên máy này; áp chồng sẽ \
             trộn lẫn. Hoàn tác lần áp đó, hoặc dùng bản đầy đủ từ máy cũ. Chưa thay đổi gì."
        ),
        _ => format!(
            "Gói {id} đã làm nền cho gói tăng dần đã áp trên máy này; áp chồng sẽ trộn lẫn. Chưa thay đổi gì."
        ),
    };
    err(ErrorCode::BaseAlreadyApplied, line)
}

/// `start` khi gói đang mở (hay gói nền của nó) là gói nền của lần nhận qua mạng đang chạy.
const HELD_AS_BASE: &str = "Gói này (hoặc gói nền của nó) đang là gói nền của gói đang nhận qua mạng; chờ nhận xong rồi áp.";

/// Gói nền của gói tăng dần đang mở: `root\<id>`, khóa khi gói mã hóa.
#[derive(Clone)]
struct BaseOpen {
    root: PathBuf,
    id: String,
    key: Option<Arc<PackageKey>>,
}

/// Tổng byte dữ liệu gốc theo manifest: file + luồng ADS + luồng cài đặt (ADR 0011 mục 2).
pub fn package_bytes(m: &Manifest) -> u64 {
    m.items
        .iter()
        .map(|i| match &i.kind {
            ItemKind::File(f) => f
                .alt_streams
                .iter()
                .fold(f.size, |n, s| n.saturating_add(s.size)),
            ItemKind::Setting(s) => s
                .streams
                .iter()
                .fold(0u64, |n, st| n.saturating_add(st.size)),
            _ => 0,
        })
        .fold(0u64, u64::saturating_add)
}

/// `id` của khung hỏng nếu đọc được (để GUI khớp lỗi với request), không thì 0.
fn peek_id(line: &str) -> u64 {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|v| v.get("id").and_then(|i| i.as_u64()))
        .unwrap_or(0)
}

fn bad_frame(id: u64, why: &str) -> Response {
    Response::Err {
        id,
        error: err(
            ErrorCode::BadRequest,
            format!("Khung tin không hợp lệ: {why}."),
        ),
    }
}

struct Ctx {
    /// `state.json` của gói (nhận qua mạng hay mục ổ rời): đổi `applied` khi áp xong.
    store: ReceivedStore,
    /// Gói nhận qua mạng (`incoming`): dọn gói và gói nền sau khi áp xong không lỗi. Gói ổ rời không bao giờ bị dọn.
    received: bool,
    machine: Arc<dyn Machine>,
    emit: Emit,
    journal: Arc<Mutex<Option<FileJournal>>>,
    reports: PathBuf,
    tasks: Arc<Mutex<Tasks>>,
    gui_user: Option<Sid>,
    staging: Option<Arc<LazyStaging>>,
}

/// Áp gói trên luồng riêng. Kết thúc (kể cả khi dừng hay lỗi) bằng `Event::Finished`.
///
/// Mở lại gói đúng chế độ lúc nhập (`key` có → chỉ gói mã hóa bằng khóa đó; không → chỉ gói rõ; gói tăng dần → cùng
/// gói nền đã mở, ADR 0016 mục 4) và đòi manifest trùng manifest đã lập kế hoạch: gói bị tráo hay sửa sau
/// `import_from`/`Unlock` → không áp mục nào. Manifest mã hóa gắn băm index (ADR 0015 mục 3) nên cùng manifest cũng là
/// cùng index.
///
/// Gói nhận qua mạng: áp hết (không dừng giữa chừng) → `state.json` thành `applied`; thêm không mục nào lỗi → dọn thư
/// mục gói và gói nền trong `incoming` (hoàn tác dùng bản sao lưu của journal, không cần gói), mỗi gói qua
/// [`ReceivedStore::remove_received`]: chỉ khi không bên nào đang dùng (`held.lock`) và không gói tăng dần chưa áp nào
/// khác còn dùng nó làm nền. Khóa dùng gói nền (`base_lock`) giữ tới ngay trước bước dọn.
fn apply_job(
    ctx: Ctx,
    root: &Path,
    id: &str,
    (mut reader, base, base_lock): (
        PackageReader<FileSource>,
        Option<BaseOpen>,
        Option<BaseLock>,
    ),
    manifest: Manifest,
    mut job: Job,
    ctrl: &Control,
) {
    // ADR 0014 mục 2.2, 2.9 (PR C3a): mã lần chạy mới mỗi lần áp; nguồn gốc theo cách gói vừa được mở lại (gói có mật
    // khẩu hay gói rõ), không suy từ gói hay thư mục. Chưa có bằng chứng ghép đôi (C3b) nên không bao giờ `Paired`.
    job.ctx.run_id = ctx.machine.new_run_id().unwrap_or_default();
    job.origin = if reader.encrypted() {
        PackageOrigin::EncryptedFile
    } else {
        PackageOrigin::PlainFile
    };
    let finish = |emit: &Emit| {
        emit(Event::Finished {
            package_id: id.to_string(),
        })
    };
    let files = FileApplier::new(ctx.machine.fs());
    let mut settings = ctx.machine.settings();
    settings.extend(ctx.machine.apps());
    let started = unix_now();
    let t0 = Instant::now();
    let total_items = job.items.len() as u64;
    let mut done_bytes = 0u64;
    let mut results: BTreeMap<ItemId, ItemResult> = BTreeMap::new();
    let mut last = Instant::now();
    for (n, item) in job.items.iter().enumerate() {
        while ctrl.paused.load(Ordering::Acquire) && !ctrl.cancel.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
        if ctrl.cancel.load(Ordering::Acquire) {
            (ctx.emit)(Event::Warning {
                message: format!(
                    "Đã dừng sau {n}/{total_items} mục; hoàn tác hoặc chạy lại để chép tiếp."
                ),
            });
            break;
        }
        let r = match app_apply::route(&job, item) {
            // Mục tầng B (ADR 0014; PR C3a): áp theo app sau vòng này (`run_apps`).
            Route::Defer => None,
            // Sai ngữ cảnh, app bị chặn, phần chạy quyền cao không được tạo: không applier, không journal, không gửi GUI.
            Route::Done(r) => Some(r),
            // Không giữ khóa journal: GUI ghi journal qua `journal_record` trong lúc áp.
            Route::Apply if is_user_setting(item) => {
                Some(user_item(&ctx, &mut reader, item, &job, ctrl, None))
            }
            Route::Apply if manual_registry_key(item, &job) => Some(ItemResult {
                id: item.id,
                status: ItemStatus::Manual,
                message: Some(MANUAL_REGISTRY_KEY.into()),
            }),
            Route::Apply => {
                let mut guard = ctx.journal.lock().unwrap_or_else(|p| p.into_inner());
                Some(match guard.as_mut() {
                    Some(journal) => {
                        apply_item(&files, &settings, &mut reader, item, &job.ctx, journal)
                    }
                    None => ItemResult {
                        id: item.id,
                        status: ItemStatus::Failed,
                        message: Some("journal không còn mở".into()),
                    },
                })
            }
        };
        if let ItemKind::File(f) = &item.kind {
            done_bytes = done_bytes.saturating_add(f.size);
        }
        if let Some(r) = r {
            results.insert(item.id, r);
        }
        if last.elapsed() >= Duration::from_millis(500) || n + 1 == job.items.len() {
            last = Instant::now();
            let secs = t0.elapsed().as_secs().max(1);
            (ctx.emit)(Event::Progress(Progress {
                phase: Phase::Applying,
                done_bytes,
                total_bytes: job.total_bytes,
                done_items: n as u64 + 1,
                total_items,
                current: None,
                bytes_per_sec: done_bytes / secs,
            }));
        }
    }
    // ADR 0014 mục 8 bước 3–6: mục tầng B theo app (cổng cây cài, tạo, bật, chạy thử); dừng thì không chạy bước nào.
    let apps = {
        let mut hooks = AgentApps {
            ctx: &ctx,
            reader: &mut reader,
            settings: &settings,
            job: &job,
            ctrl,
        };
        app_apply::run_apps(&job, &manifest, &mut results, &mut hooks)
    };
    // Kết quả theo thứ tự `Job.items`; mục chưa chạy (dừng giữa chừng) không có dòng.
    let results: Vec<ItemResult> = job
        .items
        .iter()
        .filter_map(|i| results.remove(&i.id))
        .collect();
    let cancelled = ctrl.cancel.load(Ordering::Acquire);
    let all_ok = !cancelled && results.iter().all(|r| r.status != ItemStatus::Failed);
    // P4-9: mục Outlook đã chép → việc làm tay chung (không email/máy chủ).
    let mut manual_tasks = tos_core::outlook::manual_tasks(&job.items, &results);
    manual_tasks.extend(apps.manual_tasks);
    let report = Report {
        package_id: id.to_string(),
        started_unix: started,
        finished_unix: unix_now(),
        results,
        manual_tasks,
        apps: apps.apps,
    };
    if let Err(e) = tos_core::write_report(&ctx.reports.join(id), &report, &manifest) {
        (ctx.emit)(Event::Warning {
            message: format!("Không ghi được báo cáo: {e}"),
        });
    }
    // Gói nhận qua mạng và mục ổ rời (P6-3 (a2)): `applied`; chỉ gói nhận qua mạng được dọn.
    if !cancelled {
        let store = &ctx.store;
        if let Err(e) = store.set_apply(id, Apply::Applied, ctx.machine.fs()) {
            tracing::warn!(package = %id, os_code = ?tos_core::received::os_code(&e), "ghi state.json lỗi");
        }
        if ctx.received && all_ok {
            drop(base_lock);
            let ids = std::iter::once(id).chain(base.as_ref().map(|b| b.id.as_str()));
            for i in ids {
                remove_received(store, root, i, ctx.machine.fs());
            }
            // Lần dọn trước xóa dở (đã có dấu, thư mục còn): xóa tiếp.
            for (other, load) in store.list() {
                if load.found().is_some_and(|s| s.removed_unix.is_some()) {
                    remove_received(store, root, &other, ctx.machine.fs());
                }
            }
        }
    }
    finish(&ctx.emit);
}

/// Dọn `root\<id>` nếu còn; giữ lại thì chỉ log mã gói và lý do (không phải lỗi của lần áp).
fn remove_received(store: &ReceivedStore, root: &Path, id: &str, fs_ops: &dyn tos_core::FsOps) {
    let Some(dir) = received::package_dir(root, id) else {
        return;
    };
    match store.remove_received(id, &dir, fs_ops) {
        Removal::Removed => tracing::info!(package = %id, "đã dọn gói đã nhận"),
        Removal::Partial(e) => {
            tracing::warn!(package = %id, error = %e, "dọn gói dở dang; lần dọn sau xóa tiếp")
        }
        Removal::Kept(why) => tracing::info!(package = %id, kept = ?why, "giữ lại gói đã nhận"),
    }
}

fn apply_item<S: tos_package::PackageSource>(
    files: &FileApplier,
    settings: &[Box<dyn Applier>],
    reader: &mut PackageReader<S>,
    item: &Item,
    ctx: &ApplyContext,
    journal: &mut FileJournal,
) -> ItemResult {
    match &item.kind {
        ItemKind::File(_) | ItemKind::Directory(_) => match reader.item_data(item.id) {
            Some(mut data) => files.apply(item, Some(&mut data), ctx, journal),
            None => files.apply(item, None, ctx, journal),
        },
        // Mục có luồng (font, VPN): dữ liệu đọc từ gói (ADR 0010 mục 5).
        _ => match settings.iter().find(|a| a.can_apply(&item.kind)) {
            Some(a) => match reader.item_data(item.id) {
                Some(mut data) => a.apply(item, Some(&mut data), ctx, journal),
                None => a.apply(item, None, ctx, journal),
            },
            None => ItemResult {
                id: item.id,
                status: ItemStatus::Failed,
                message: Some("bản agent này chưa áp được loại mục này".into()),
            },
        },
    }
}

/// Mục cài đặt của user: áp trong phiên GUI (ADR 0007 mục 4), không phải trong dịch vụ.
fn is_user_setting(item: &Item) -> bool {
    item.context == RunContext::User && matches!(item.kind, ItemKind::Setting(_))
}

/// Khóa registry của user mà hàm quyết định chung `tos_core::admin_applies_user_item` không cho agent (admin) áp:
/// ánh xạ chưa qua kiểm, chủ mục lệch hive. Thành việc làm tay, không journal. Đã qua kiểm thì `apply_item` gọi applier
/// registry, ghi vào hive của SID đích (P4-3b).
fn manual_registry_key(item: &Item, job: &Job) -> bool {
    item.context == RunContext::User
        && matches!(item.kind, ItemKind::RegistryKey(_))
        && !tos_core::admin_applies_user_item(item, &job.ctx)
}

const MANUAL_REGISTRY_KEY: &str = "làm tay: chưa chép được khóa registry này vào tài khoản đích; đăng nhập tài khoản đó rồi đặt lại cài đặt của ứng dụng";

/// Nhịp kiểm lệnh dừng khi chờ GUI áp một mục.
const TASK_POLL: Duration = Duration::from_millis(50);

/// Mục cài đặt của user (ADR 0007 mục 4, ADR 0010 mục 6): user đích phải là user của GUI; giải
/// luồng ra staging, mở `UserTask { Apply }`, chờ `UserTaskDone` (hoặc lệnh dừng). File staging
/// được dọn khi hàm trả về, trên mọi đường. `app`: ngữ cảnh app của mục tầng B (ADR 0014 mục 9), đặt giống nhau ở
/// task lưu và sự kiện phát đi.
fn user_item<S: tos_package::PackageSource>(
    ctx: &Ctx,
    reader: &mut PackageReader<S>,
    item: &Item,
    job: &Job,
    ctrl: &Control,
    app: Option<AppApplyContext>,
) -> ItemResult {
    let result = |status, message: &str| ItemResult {
        id: item.id,
        status,
        message: Some(message.into()),
    };
    let Some(user) = item.owner.as_ref().and_then(|o| job.ctx.sid_map.get(o)) else {
        return result(
            ItemStatus::Manual,
            "làm tay: user của mục này chưa được ánh xạ",
        );
    };
    if ctx.gui_user.as_ref() != Some(user) {
        return result(
            ItemStatus::Manual,
            "làm tay: đăng nhập tài khoản đích rồi mở Transfer OS để áp cài đặt của user này",
        );
    }
    // Số task trước khi giải luồng: thư mục staging mang số này.
    let task_id = {
        let mut t = lock(&ctx.tasks);
        t.next += 1;
        t.next - 1
    };
    let has_streams = matches!(&item.kind, ItemKind::Setting(s) if !s.streams.is_empty());
    // Staging mở lười ở mục có luồng đầu tiên của lần áp (ADR 0018).
    let area = has_streams
        .then(|| ctx.staging.as_ref()?.get(&ctx.journal))
        .flatten();
    let staged = match area {
        Some(area) => match reader.item_data(item.id) {
            Some(mut data) => match area.stage(task_id, user, item, &mut data) {
                Ok(s) => Some(s),
                Err(e) => {
                    tracing::warn!(item = item.id.0, os_code = ?tos_core::received::os_code(&e), "staging failed");
                    return result(ItemStatus::Failed, "không giải được dữ liệu đi kèm của mục");
                }
            },
            // Gói không có dữ liệu luồng: applier không thấy dữ liệu → làm tay (ADR 0010 mục 1).
            None => None,
        },
        None => None,
    };
    let stream_files = staged.as_ref().map(|s| s.files()).unwrap_or_default();
    let (tx, rx) = mpsc::channel();
    {
        let mut t = lock(&ctx.tasks);
        t.open.insert(
            task_id,
            UserTask {
                user: user.clone(),
                op: UserOp::Apply {
                    item: Box::new(item.clone()),
                    data_file: None,
                    stream_files: stream_files.clone(),
                    app: app.clone(),
                },
                backups: 0,
                reserved: Vec::new(),
                reply: Some(tx),
            },
        );
    }
    (ctx.emit)(Event::UserTask {
        task_id,
        user: user.clone(),
        op: UserOp::Apply {
            item: Box::new(item.clone()),
            data_file: None,
            stream_files,
            app,
        },
    });
    let outcome = loop {
        match rx.recv_timeout(TASK_POLL) {
            Ok(o) => break Some(o),
            Err(mpsc::RecvTimeoutError::Timeout) if !ctrl.cancel.load(Ordering::Acquire) => {}
            Err(_) => break None,
        }
    };
    if outcome.is_none() {
        // Dừng việc (hoặc GUI ngắt): đóng task; `user_task_done` muộn → `InvalidState`.
        lock(&ctx.tasks).close(task_id);
    }
    drop(staged); // dọn staging trên mọi đường
    match outcome {
        Some(UserTaskOutcome::Applied(r)) if r.id == item.id => r,
        Some(UserTaskOutcome::Failed { message }) => ItemResult {
            id: item.id,
            status: ItemStatus::Failed,
            message: Some(message),
        },
        Some(_) => result(ItemStatus::Failed, "giao diện trả kết quả không khớp mục"),
        None => result(ItemStatus::Failed, "đã dừng trước khi áp xong mục này"),
    }
}

/// Việc chạm máy của vòng áp theo app (`tos_core::app_apply::run_apps`, ADR 0014 mục 8, 9).
struct AgentApps<'a, S: tos_package::PackageSource> {
    ctx: &'a Ctx,
    reader: &'a mut PackageReader<S>,
    settings: &'a [Box<dyn Applier>],
    job: &'a Job,
    ctrl: &'a Control,
}

impl<S: tos_package::PackageSource> AppHooks for AgentApps<'_, S> {
    fn cancelled(&self) -> bool {
        self.ctrl.cancel.load(Ordering::Acquire)
    }

    /// Mục của user (lối tắt, đăng ký lớp theo user) chỉ áp trong phiên của chính user đó, kèm ngữ cảnh app; không bao
    /// giờ áp bằng quyền admin vào hive của user (`target_hives`). Mục admin: applier của máy, ghi journal.
    fn create(&mut self, item: &Item, app: &ApplyContext) -> ItemResult {
        if is_user_setting(item) {
            let app = AppApplyContext {
                package_id: app.package_id.clone(),
                run_id: app.run_id.clone(),
                app_files: app.app_files.iter().cloned().collect(),
                install_dir: app.install_dir.clone().unwrap_or_default(),
            };
            return user_item(self.ctx, self.reader, item, self.job, self.ctrl, Some(app));
        }
        let mut guard = self.ctx.journal.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_mut() {
            Some(journal) => {
                let files = FileApplier::new(self.ctx.machine.fs());
                apply_item(&files, self.settings, self.reader, item, app, journal)
            }
            None => ItemResult {
                id: item.id,
                status: ItemStatus::Failed,
                message: Some("journal không còn mở".into()),
            },
        }
    }

    fn activate(&mut self, item: &Item, app: &ApplyContext) -> ItemResult {
        let appliers: Vec<&dyn Applier> = self.settings.iter().map(|a| a.as_ref()).collect();
        tos_core::tier_b::activate_one(&appliers, item, app)
    }

    fn tree_secure(&mut self, install_dir: &Path) -> bool {
        self.ctx.machine.tree_secure(install_dir)
    }

    /// Chạy thử trong phiên GUI (ADR 0014 mục 9): app cài theo user → user đích (đã ánh xạ) phải là user của GUI; app
    /// cài cho máy → user của GUI. Không có phiên phù hợp hay GUI không trả kết quả chạy thử → việc làm tay "Mở thử".
    fn launch(&mut self, app: &AppPlan, exe: &Path) -> LaunchRun {
        let manual = || LaunchRun::Manual(app_apply::launch_manual(app.app, &app.name));
        let Some(user) = self.ctx.gui_user.clone() else {
            return manual();
        };
        if let Some(InstallScope::User(src)) = &app.scope
            && self.job.ctx.sid_map.get(src) != Some(&user)
        {
            return manual();
        }
        let (tx, rx) = mpsc::channel();
        let task_id = open_task(
            &self.ctx.tasks,
            &self.ctx.emit,
            user,
            UserOp::LaunchCheck {
                app: app.app,
                exe: exe.to_string_lossy().into_owned(),
                timeout_secs: LAUNCH_TIMEOUT_SECS,
            },
            Some(tx),
        );
        let outcome = loop {
            match rx.recv_timeout(TASK_POLL) {
                Ok(o) => break Some(o),
                Err(mpsc::RecvTimeoutError::Timeout) if !self.cancelled() => {}
                Err(_) => break None,
            }
        };
        match outcome {
            Some(UserTaskOutcome::Launched(o)) => LaunchRun::Ran(o),
            Some(_) => manual(),
            None => {
                lock(&self.ctx.tasks).close(task_id);
                LaunchRun::NotRun
            }
        }
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(windows)]
pub mod real;
pub mod received;
#[cfg(windows)]
pub mod source;

#[cfg(test)]
mod tests;
