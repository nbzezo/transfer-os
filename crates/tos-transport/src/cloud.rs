//! P6-3: gói qua thư mục đồng bộ đám mây (OneDrive, Google Drive for desktop).
//!
//! Là FileTransport với đường dẫn khác: máy cũ ghi gói bằng [`FileSink`](crate::FileSink) vào
//! `<thư mục trong OneDrive>/<package_id>/`, máy mới đọc bằng [`FileSource`](crate::FileSource) từ
//! thư mục đồng bộ tương ứng. Phía ghi không đổi. Phía đọc phải **chờ gói sẵn sàng**
//! ([`wait_for_package`]) trước khi mở, vì dịch vụ đồng bộ không giữ thứ tự:
//!
//! - `manifest.json` (dấu "gói đủ" của ổ rời) có thể tới trước các khối; sau ADR 0015 manifest có thể
//!   bị mã hóa nên **không** parse nó: chỉ kiểm có mặt, khác rỗng, cỡ và giờ sửa không đổi qua hai
//!   lượt kiểm liên tiếp, và đọc hết được (kích tải nếu là placeholder).
//! - `index.json` có thể đang ghi dở: JSON hỏng = chưa sẵn sàng (chờ tiếp), không phải gói hỏng.
//!   Index hợp lệ mà `package_id` khác tên thư mục (không phân biệt hoa thường) = gói hỏng.
//! - Khối có thể chưa có, đang cụt (cỡ khác `stored_size`), hoặc là placeholder "chỉ trên mạng"
//!   (Files On-Demand, [`is_placeholder`]). Placeholder báo đủ cỡ nhưng dữ liệu chưa tải: băm khối
//!   (đọc theo từng mẩu 1 MiB, không đọc cả khối vào RAM) chính là kích tải về. Khối đã kiểm đúng
//!   không băm lại khi cỡ và giờ sửa không đổi, trừ khi nó lại thành placeholder (dịch vụ giải
//!   phóng chỗ): khi đó đọc lại để tải về.
//!
//! ## Khi nào "chưa đồng bộ xong", khi nào "hỏng thật"
//!
//! Mọi lỗi đọc (file đang bị dịch vụ đồng bộ khóa, mất mạng, dịch vụ không chạy — mã lỗi Windows
//! `ERROR_CLOUD_FILE_*`, [`is_cloud_file_error`]) đều là **chưa xong**: thử lại tới hạn giờ, lỗi hết
//! giờ ghi lý do của lượt kiểm cuối. Một khối chỉ bị coi là **hỏng** khi cùng lúc:
//!
//! 1. đủ cỡ (`stored_size`) và **không** phải placeholder lúc kiểm;
//! 2. đọc hết được mà sai băm;
//! 3. cùng một trạng thái (cỡ, giờ sửa, băm mong đợi) sai băm qua ít nhất
//!    [`WaitOptions::corrupt_checks`] lượt kiểm liên tiếp, và đã ít nhất
//!    [`WaitOptions::corrupt_after`] kể từ lượt đầu thấy sai.
//!
//! File đổi (cỡ/giờ sửa khác, vd. dịch vụ đồng bộ thay bản cũ của khối bằng bản mới khi máy cũ
//! tiếp tục gói dở), hoặc có lượt khối mất/cụt/đọc lỗi/là placeholder, thì đếm lại từ đầu. Khối sai
//! mà file không đổi chỉ được băm lại mỗi `corrupt_after / corrupt_checks` (không đọc lại gói lớn ở
//! mọi lượt). Mặc định `corrupt_after` dài (10 phút) vì bản cũ của một
//! khối có thể nằm đó tới khi máy cũ tải xong bản mới lên; trước đó lỗi hết giờ báo "sai băm, có thể
//! chưa đồng bộ bản mới".
//!
//! Hàm chờ **không ghi gì** vào thư mục gói (mọi thứ ghi vào đó sẽ bị đồng bộ ngược về máy cũ) và
//! không dùng `received.jsonl` (của máy gửi, có thể tới trước hoặc sau khối). Chỉ tra đúng tên blob
//! của gói, nên file tạm và bản xung đột của dịch vụ đồng bộ (`.tmp.drivedownload` của Google Drive,
//! `index-TENMAY.json` của OneDrive...) không làm sai kết quả. Thư mục gói, `chunks` hay blob là
//! liên kết (junction/symlink) thì gói hỏng ([`Corrupt::Link`]): không đọc theo liên kết ra ngoài.
//! Placeholder của OneDrive cũng là reparse point nhưng không phải liên kết, vẫn được đọc.
//! `index.json`, `manifest.json` lớn hơn [`MAX_METADATA`] là hỏng (ADR 0015 mục 2).
//!
//! Nhận biết đường dẫn nằm trong thư mục đồng bộ: [`sync_root_of`] (so chuỗi) và
//! [`sync_root_of_resolved`] (giải junction/symlink/`subst` trước) nhận danh sách gốc đồng bộ do bên
//! gọi đưa vào (làn C lấy từ `tos_win::settings::cloud::detect_cloud_folders`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use tos_package::{
    INDEX, MANIFEST, MAX_CHUNK, MAX_METADATA_BLOB, MAX_SEGMENTS, PackageIndex, chunk_name,
};

use crate::MAX_BLOB;
use crate::file::package_dir;

#[cfg(test)]
mod tests;

/// Dữ liệu không có sẵn ngay.
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
/// Mở file là kích tải về (Cloud Files API).
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x4_0000;
/// Đọc dữ liệu là kích tải về (OneDrive Files On-Demand "chỉ trên mạng").
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;

/// Thuộc tính Windows `attributes` cho biết file là placeholder chưa tải về máy.
pub fn is_placeholder(attributes: u32) -> bool {
    attributes
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0
}

/// Lỗi đọc đến từ Cloud Files (`ERROR_CLOUD_FILE_*` trong `winerror.h`: dịch vụ đồng bộ không chạy,
/// mất mạng, hết giờ tải, chưa tải về được...). Liệt kê đúng từng mã theo `winerror.h` (SDK
/// 10.0.26100): dải 358–523 có lẫn mã không thuộc Cloud Files.
pub fn is_cloud_file_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(358 | 362..=366 | 374 | 375 | 377..=383 | 386..=398 | 404 | 426 | 434 | 475 | 523)
    )
}

/// Trần cỡ `index.json`/`manifest.json` trước khi đọc (ADR 0015 mục 2, áp cả gói rõ):
/// `tos_package::MAX_METADATA_BLOB` dạng `u64`.
pub const MAX_METADATA: u64 = MAX_METADATA_BLOB as u64;

/// Dò thuộc tính Windows của một file trong thư mục gói. Tiêm vào [`wait_for_package`] để test giả
/// lập placeholder mà không cần đặt thuộc tính thật.
pub trait AttributeProbe {
    /// `meta`: lấy từ mục thư mục (trên Windows không mở file, nên không kích tải placeholder).
    fn attributes(&self, path: &Path, meta: &fs::Metadata) -> u32;
}

/// Thuộc tính thật từ hệ thống tệp.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeAttributes;

impl AttributeProbe for NativeAttributes {
    fn attributes(&self, _path: &Path, meta: &fs::Metadata) -> u32 {
        #[cfg(windows)]
        {
            std::os::windows::fs::MetadataExt::file_attributes(meta)
        }
        #[cfg(not(windows))]
        {
            let _ = meta;
            0
        }
    }
}

impl<F: Fn(&Path, &fs::Metadata) -> u32> AttributeProbe for F {
    fn attributes(&self, path: &Path, meta: &fs::Metadata) -> u32 {
        self(path, meta)
    }
}

/// Tham số chờ. Tạo bằng [`WaitOptions::new`] rồi sửa trường cần.
#[derive(Clone, Debug)]
pub struct WaitOptions {
    /// Hạn chờ tổng.
    pub timeout: Duration,
    /// Dừng sớm khi chừng này thời gian không có tiến triển (khối mới sẵn sàng, index/manifest
    /// mới đọc được). `None` = chỉ dùng `timeout`.
    pub stall_timeout: Option<Duration>,
    /// Chờ giữa hai lượt kiểm: bắt đầu từ `first_retry`, gấp đôi tới `max_retry`; về lại
    /// `first_retry` khi có tiến triển.
    pub first_retry: Duration,
    pub max_retry: Duration,
    /// Số lượt kiểm liên tiếp thấy cùng một khối sai băm trước khi coi là hỏng (doc module).
    pub corrupt_checks: u32,
    /// Thời gian tối thiểu từ lượt đầu thấy sai băm tới khi coi là hỏng.
    pub corrupt_after: Duration,
    /// Đặt `true` để hủy; được kiểm giữa các lượt, giữa các khối và giữa các mẩu khi băm.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl WaitOptions {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            stall_timeout: None,
            first_retry: Duration::from_millis(500),
            max_retry: Duration::from_secs(10),
            corrupt_checks: 3,
            corrupt_after: Duration::from_secs(600),
            cancel: None,
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }
}

/// Vì sao gói chưa sẵn sàng (lý do đầu tiên gặp trong lượt kiểm: index, manifest, rồi khối).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pending {
    /// Chưa thấy thư mục gói.
    NoPackageDir,
    IndexMissing,
    /// `index.json` chưa đọc được thành JSON (đang ghi/đồng bộ dở).
    IndexIncomplete,
    ManifestMissing,
    /// `manifest.json` rỗng, vừa thấy lần đầu, hoặc cỡ/giờ sửa còn đổi.
    ManifestUnsettled,
    ChunkMissing(u32),
    /// Cỡ khác `stored_size` (đang chép dở, hoặc bản cũ).
    ChunkIncomplete(u32),
    /// Placeholder đọc ra sai băm: dữ liệu chưa tải xong.
    ChunkDownloading(u32),
    /// Đủ cỡ mà sai băm, chưa đủ lâu để coi là hỏng (có thể là bản cũ chưa được thay).
    ChunkHashMismatch(u32),
    /// Không đọc được `name` (blob, hoặc `.`/`chunks` = thư mục); `cloud` = lỗi Cloud Files.
    Unreadable {
        name: String,
        kind: io::ErrorKind,
        cloud: bool,
    },
    /// Tiến độ giữa lượt: đang băm các khối.
    Verifying,
}

impl std::fmt::Display for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let c = |n: &u32| chunk_name(*n);
        match self {
            Self::NoPackageDir => write!(f, "chưa thấy thư mục gói"),
            Self::IndexMissing => write!(f, "chưa có {INDEX}"),
            Self::IndexIncomplete => write!(f, "{INDEX} chưa đồng bộ xong"),
            Self::ManifestMissing => write!(f, "chưa có {MANIFEST}"),
            Self::ManifestUnsettled => write!(f, "{MANIFEST} chưa đồng bộ xong"),
            Self::ChunkMissing(n) => write!(f, "chưa có khối {}", c(n)),
            Self::ChunkIncomplete(n) => write!(f, "khối {} chưa đủ cỡ", c(n)),
            Self::ChunkDownloading(n) => write!(f, "khối {} đang tải từ đám mây", c(n)),
            Self::ChunkHashMismatch(n) => {
                write!(f, "khối {} sai băm, có thể chưa đồng bộ bản mới", c(n))
            }
            Self::Unreadable { name, cloud, .. } if *cloud => write!(
                f,
                "không tải được {} từ đám mây (dịch vụ đồng bộ không chạy hoặc mất mạng)",
                display_name(name)
            ),
            Self::Unreadable { name, kind, .. } => {
                write!(f, "chưa đọc được {} ({kind})", display_name(name))
            }
            Self::Verifying => write!(f, "đang kiểm các khối"),
        }
    }
}

/// Gói hỏng thật: chờ thêm không giúp gì.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Corrupt {
    #[error("{INDEX} thuộc gói khác")]
    WrongPackage,
    /// Thư mục gói (`.`), thư mục `chunks` hay một blob của gói là liên kết (symlink, junction):
    /// dịch vụ đồng bộ không tạo liên kết, và đi theo nó là đọc ra ngoài thư mục gói.
    #[error("{} là liên kết (junction/symlink); không đọc theo liên kết", display_name(.0))]
    Link(String),
    #[error("{INDEX} không hợp lệ: {0}")]
    IndexInvalid(&'static str),
    #[error("{MANIFEST} quá lớn")]
    ManifestTooLarge,
    #[error("khối {} sai băm", chunk_name(*.0))]
    ChunkHash(u32),
}

fn display_name(name: &str) -> String {
    match name {
        "." => "thư mục gói".into(),
        "chunks" => "thư mục chunks".into(),
        n => n.into(),
    }
}

/// Tiến độ chờ, gửi cho bên gọi sau mỗi lượt kiểm và trong lúc băm (giữa lượt: tối đa 4 lần/giây).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncProgress {
    /// Byte (`stored_size`) của các khối đã có đủ và đúng băm.
    pub ready_bytes: u64,
    /// Tổng `stored_size` theo index; 0 khi chưa đọc được index.
    pub total_bytes: u64,
    pub ready_chunks: u64,
    pub total_chunks: u64,
    /// Số khối là placeholder lúc kiểm (đang hoặc sẽ phải tải về).
    pub placeholders: u64,
    /// `None` = gói sẵn sàng.
    pub waiting: Option<Pending>,
    /// Lượt kiểm, từ 1.
    pub round: u32,
}

/// Gói đã đồng bộ đủ: mở bằng `FileSource::open(root, package_id)` như ổ rời.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudPackage {
    pub dir: PathBuf,
    pub chunks: u64,
    /// Tổng `stored_size` của các khối.
    pub bytes: u64,
}

/// Lỗi chờ gói; `io::Error` qua `From` có `kind`: `InvalidInput`, `TimedOut`, `InvalidData`
/// (hỏng), `Interrupted` (hủy). Lấy lại bằng `e.get_ref().and_then(|e| e.downcast_ref())`.
#[derive(Debug, thiserror::Error)]
pub enum WaitError {
    #[error("tên gói không hợp lệ: {0:?}")]
    BadPackageId(String),
    #[error("{}", timeout_msg(*.stalled, .waited, .reason, *.ready_bytes, *.total_bytes))]
    TimedOut {
        waited: Duration,
        /// Dừng vì `stall_timeout` (không tiến triển), không phải vì `timeout`.
        stalled: bool,
        /// Lý do còn chờ ở lượt kiểm cuối.
        reason: Pending,
        ready_bytes: u64,
        total_bytes: u64,
    },
    #[error("gói hỏng: {0}")]
    Corrupt(Corrupt),
    #[error("đã hủy chờ đồng bộ gói")]
    Cancelled,
}

fn timeout_msg(
    stalled: bool,
    waited: &Duration,
    reason: &Pending,
    ready: u64,
    total: u64,
) -> String {
    let head = if stalled {
        "Gói ngừng tải về từ thư mục đồng bộ"
    } else {
        "Gói chưa tải về đủ từ thư mục đồng bộ"
    };
    let mb = |b: u64| b.div_ceil(1 << 20);
    format!(
        "{head} sau {} giây (đã có {} / {} MB); hãy chờ thêm hoặc kiểm tra mạng và OneDrive/Google \
         Drive trên cả hai máy. Chi tiết: {reason}",
        waited.as_secs(),
        mb(ready),
        mb(total)
    )
}

impl From<WaitError> for io::Error {
    fn from(e: WaitError) -> Self {
        use io::ErrorKind as K;
        let kind = match e {
            WaitError::BadPackageId(_) => K::InvalidInput,
            WaitError::TimedOut { .. } => K::TimedOut,
            WaitError::Corrupt(_) => K::InvalidData,
            WaitError::Cancelled => K::Interrupted,
        };
        io::Error::new(kind, e)
    }
}

/// Chờ gói `package_id` dưới `root` (thư mục trong thư mục đồng bộ) có đủ để mở. Xem doc module.
/// `on_progress` được gọi sau mỗi lượt kiểm (lượt cuối có `waiting == None`) và trong lúc băm.
/// Thật: `probe = &NativeAttributes`.
///
/// Hạn giờ và hủy được kiểm giữa các lượt, giữa các khối và giữa các mẩu 1 MiB khi đọc; một lần
/// `read` đang chặn (placeholder chờ tải khi mạng chậm) thì không ngắt được từ đây.
pub fn wait_for_package(
    root: &Path,
    package_id: &str,
    opts: &WaitOptions,
    probe: &dyn AttributeProbe,
    on_progress: &mut dyn FnMut(&SyncProgress),
) -> Result<CloudPackage, WaitError> {
    wait_with_clock(root, package_id, opts, probe, &RealClock, on_progress)
}

/// Đồng hồ của vòng chờ. Test dùng đồng hồ giả (giờ chỉ trôi khi ngủ) để kết quả không phụ thuộc
/// máy nhanh hay chậm.
trait Clock {
    fn now(&self) -> Instant;
    fn sleep(&self, d: Duration);
}

struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

fn wait_with_clock(
    root: &Path,
    package_id: &str,
    opts: &WaitOptions,
    probe: &dyn AttributeProbe,
    clock: &dyn Clock,
    on_progress: &mut dyn FnMut(&SyncProgress),
) -> Result<CloudPackage, WaitError> {
    let dir =
        package_dir(root, package_id).map_err(|_| WaitError::BadPackageId(package_id.into()))?;
    let start = clock.now();
    let mut w = Waiter {
        dir: &dir,
        package_id,
        opts,
        probe,
        clock,
        on_progress,
        deadline: start.checked_add(opts.timeout),
        index: None,
        manifest_seen: None,
        manifest_read: None,
        verified: HashMap::new(),
        mismatch: HashMap::new(),
        buf: vec![0; 1 << 20],
        last_emit: None,
    };
    let mut best = (false, false, 0u64, 0u64);
    let mut last_advance = start;
    let mut delay = opts.first_retry;
    let mut round = 0u32;
    loop {
        round = round.saturating_add(1);
        let p = w.check(round)?;
        (w.on_progress)(&p);
        let Some(reason) = p.waiting else {
            return Ok(CloudPackage {
                dir,
                chunks: p.total_chunks,
                bytes: p.total_bytes,
            });
        };
        tracing::debug!(
            round,
            p.ready_chunks,
            p.total_chunks,
            %reason,
            "cloud package not ready"
        );
        let now = clock.now();
        let score = (
            w.index.is_some(),
            w.manifest_read.is_some(),
            p.ready_chunks,
            p.ready_bytes,
        );
        if score > best {
            best = score;
            last_advance = now;
            delay = opts.first_retry;
        } else {
            delay = delay.saturating_mul(2).min(opts.max_retry);
        }
        let waited = now.duration_since(start);
        let since_advance = now.duration_since(last_advance);
        let stalled = opts.stall_timeout.is_some_and(|s| since_advance >= s);
        if waited >= opts.timeout || stalled {
            return Err(WaitError::TimedOut {
                waited,
                stalled: waited < opts.timeout,
                reason,
                ready_bytes: p.ready_bytes,
                total_bytes: p.total_bytes,
            });
        }
        let mut nap = delay.min(opts.timeout - waited);
        if let Some(s) = opts.stall_timeout {
            nap = nap.min(s - since_advance);
        }
        sleep(nap, opts, clock)?;
    }
}

/// Ngủ từng mẩu ngắn để hủy có hiệu lực nhanh.
fn sleep(d: Duration, opts: &WaitOptions, clock: &dyn Clock) -> Result<(), WaitError> {
    let end = clock.now() + d;
    loop {
        if opts.cancelled() {
            return Err(WaitError::Cancelled);
        }
        let now = clock.now();
        if now >= end {
            return Ok(());
        }
        clock.sleep((end - now).min(Duration::from_millis(50)));
    }
}

/// Trạng thái một file theo mục thư mục: (cỡ, giờ sửa).
type Stamp = (u64, Option<SystemTime>);

fn stamp(m: &fs::Metadata) -> Stamp {
    (m.len(), m.modified().ok())
}

struct Mismatch {
    /// (trạng thái file, băm mong đợi) lúc thấy sai.
    key: (Stamp, String),
    first: Instant,
    /// Lần băm gần nhất (giãn nhịp băm lại, xem `recheck_every`).
    last: Instant,
    count: u32,
}

enum ReadFail {
    Cancelled,
    /// Hết hạn giờ giữa lúc đọc.
    Deadline,
    /// Dài hơn giới hạn.
    TooLarge,
    Io(io::Error),
}

struct Waiter<'a> {
    dir: &'a Path,
    package_id: &'a str,
    opts: &'a WaitOptions,
    probe: &'a dyn AttributeProbe,
    clock: &'a dyn Clock,
    on_progress: &'a mut dyn FnMut(&SyncProgress),
    /// `None`: hạn giờ quá lớn, coi như không có.
    deadline: Option<Instant>,
    /// Index đã đọc được và trạng thái file lúc đọc.
    index: Option<(Stamp, PackageIndex)>,
    /// Trạng thái manifest ở lượt trước (để biết đã ổn định chưa).
    manifest_seen: Option<Stamp>,
    /// Trạng thái manifest đã đọc hết được.
    manifest_read: Option<Stamp>,
    /// số khối → (trạng thái file, băm) đã kiểm đúng: không băm lại khi file không đổi (trừ khi
    /// file lại thành placeholder).
    verified: HashMap<u32, (Stamp, String)>,
    /// Khối đủ cỡ, không phải placeholder, sai băm ở các lượt liên tiếp gần nhất.
    mismatch: HashMap<u32, Mismatch>,
    buf: Vec<u8>,
    last_emit: Option<Instant>,
}

impl Waiter<'_> {
    fn past_deadline(&self) -> bool {
        self.deadline.is_some_and(|d| self.clock.now() >= d)
    }

    /// Giữa hai lần băm lại cùng một khối sai (cùng trạng thái file): đủ `corrupt_checks` lần
    /// cách đều trong `corrupt_after`, không băm lại gói lớn ở mọi lượt.
    fn recheck_every(&self) -> Duration {
        self.opts.corrupt_after / self.opts.corrupt_checks.max(1)
    }

    /// Một lượt kiểm. `Err` chỉ khi hỏng thật hoặc bị hủy; hết hạn giờ giữa lượt thì trả tiến độ
    /// tới đó (còn chờ), vòng ngoài báo hết giờ.
    fn check(&mut self, round: u32) -> Result<SyncProgress, WaitError> {
        let mut p = SyncProgress {
            round,
            ..Default::default()
        };
        let mut waiting: Option<Pending> = None;
        let mut wait = |r: Pending| {
            waiting.get_or_insert(r);
        };

        // Gốc (`root`) do người dùng chọn có thể là liên kết; thư mục gói thì không (dịch vụ đồng
        // bộ không tạo liên kết), và đi theo nó là đọc ra ngoài thư mục đồng bộ.
        match fs::symlink_metadata(self.dir) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(WaitError::Corrupt(Corrupt::Link(".".into())));
            }
            Ok(_) => {}
            Err(e) => {
                wait(if e.kind() == io::ErrorKind::NotFound {
                    Pending::NoPackageDir
                } else {
                    unreadable(".", &e)
                });
                p.waiting = waiting;
                return Ok(p);
            }
        }
        let top = match list(self.dir) {
            Ok(m) => m,
            Err(e) => {
                wait(if e.kind() == io::ErrorKind::NotFound {
                    Pending::NoPackageDir
                } else {
                    unreadable(".", &e)
                });
                p.waiting = waiting;
                return Ok(p);
            }
        };
        for name in [INDEX, MANIFEST, "chunks"] {
            if top.get(name).is_some_and(|m| m.file_type().is_symlink()) {
                return Err(WaitError::Corrupt(Corrupt::Link(name.into())));
            }
        }

        match top.get(INDEX).filter(|m| m.is_file()) {
            None => {
                self.index = None;
                wait(Pending::IndexMissing);
            }
            Some(m) => {
                if let Some(r) = self.load_index(m)? {
                    wait(r);
                }
            }
        }
        // Manifest: không parse (có thể bị mã hóa), chỉ cần ổn định và đọc hết được.
        match top.get(MANIFEST).filter(|m| m.is_file()) {
            None => {
                self.manifest_seen = None;
                wait(Pending::ManifestMissing);
            }
            Some(m) => {
                let s = stamp(m);
                if s.0 > MAX_METADATA {
                    return Err(WaitError::Corrupt(Corrupt::ManifestTooLarge));
                }
                let path = self.dir.join(MANIFEST);
                let settled = s.0 > 0 && self.manifest_seen == Some(s);
                self.manifest_seen = Some(s);
                // Đã đọc mà lại thành placeholder (dịch vụ giải phóng chỗ): đọc lại để tải về.
                if self.manifest_read == Some(s) && is_placeholder(self.probe.attributes(&path, m))
                {
                    self.manifest_read = None;
                }
                if !settled {
                    wait(Pending::ManifestUnsettled);
                } else if self.manifest_read != Some(s) {
                    let mut got = 0u64;
                    match self.read(&path, MAX_METADATA, false, &mut |b| got += b.len() as u64) {
                        // Mục thư mục NTFS có thể báo cỡ cũ khi file đang được ghi: đọc ra cỡ
                        // khác cỡ đã liệt kê thì chưa xong.
                        Ok(()) if got != s.0 => wait(Pending::ManifestUnsettled),
                        Ok(()) => self.manifest_read = Some(s),
                        Err(ReadFail::Cancelled) => return Err(WaitError::Cancelled),
                        Err(ReadFail::TooLarge) => {
                            return Err(WaitError::Corrupt(Corrupt::ManifestTooLarge));
                        }
                        Err(ReadFail::Deadline) => wait(Pending::ManifestUnsettled),
                        Err(ReadFail::Io(e)) => wait(unreadable(MANIFEST, &e)),
                    }
                }
            }
        }

        let Some((_, index)) = &self.index else {
            p.waiting = waiting;
            return Ok(p);
        };
        let chunks = index.chunks.clone();
        p.total_chunks = chunks.len() as u64;
        p.total_bytes = chunks
            .iter()
            .fold(0u64, |a, c| a.saturating_add(c.stored_size));
        let files = match list(&self.dir.join("chunks")) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => {
                wait(unreadable("chunks", &e));
                p.waiting = waiting;
                return Ok(p);
            }
        };
        for c in &chunks {
            if self.opts.cancelled() {
                return Err(WaitError::Cancelled);
            }
            // Hết hạn giờ chỉ cắt phần đọc (trong `read`); các kiểm rẻ dưới đây vẫn chạy để lý do
            // trong lỗi hết giờ là lý do thật.
            let name = chunk_name(c.n);
            let m = files.get(&name["chunks/".len()..]);
            if m.is_some_and(|m| m.file_type().is_symlink()) {
                return Err(WaitError::Corrupt(Corrupt::Link(name)));
            }
            let Some(m) = m.filter(|m| m.is_file()) else {
                self.forget(c.n);
                wait(Pending::ChunkMissing(c.n));
                continue;
            };
            if m.len() != c.stored_size {
                self.forget(c.n);
                wait(Pending::ChunkIncomplete(c.n));
                continue;
            }
            let s = stamp(m);
            let want = c.blake3.to_ascii_lowercase();
            let key = (s, want);
            let path = self.dir.join(&name);
            let placeholder = is_placeholder(self.probe.attributes(&path, m));
            if placeholder {
                p.placeholders += 1;
            } else if self.verified.get(&c.n) == Some(&key) {
                p.ready_chunks += 1;
                p.ready_bytes = p.ready_bytes.saturating_add(c.stored_size);
                continue;
            } else if let Some(e) = self.mismatch.get(&c.n)
                && e.key == key
                && self.clock.now().duration_since(e.last) < self.recheck_every()
            {
                wait(Pending::ChunkHashMismatch(c.n));
                continue;
            }
            let mut h = blake3::Hasher::new();
            let read = self.read(&path, c.stored_size, true, &mut |b| {
                h.update(b);
            });
            match read {
                Ok(()) => {}
                Err(ReadFail::Cancelled) => return Err(WaitError::Cancelled),
                Err(ReadFail::Deadline) => {
                    wait(if placeholder {
                        Pending::ChunkDownloading(c.n)
                    } else if self.mismatch.contains_key(&c.n) {
                        Pending::ChunkHashMismatch(c.n)
                    } else {
                        Pending::Verifying
                    });
                    continue;
                }
                Err(ReadFail::TooLarge) => {
                    // Đang được ghi thêm sau lúc liệt kê thư mục.
                    self.forget(c.n);
                    wait(Pending::ChunkIncomplete(c.n));
                    continue;
                }
                Err(ReadFail::Io(e)) => {
                    self.forget(c.n);
                    wait(unreadable(&name, &e));
                    continue;
                }
            }
            if h.finalize().to_hex().as_str() == key.1 {
                self.mismatch.remove(&c.n);
                self.verified.insert(c.n, key);
                p.ready_chunks += 1;
                p.ready_bytes = p.ready_bytes.saturating_add(c.stored_size);
                self.emit(&p, &files);
                continue;
            }
            if placeholder {
                // Dữ liệu chưa tải xong: không bao giờ tính là hỏng.
                self.forget(c.n);
                wait(Pending::ChunkDownloading(c.n));
                continue;
            }
            self.verified.remove(&c.n);
            let now = self.clock.now();
            let e = self.mismatch.entry(c.n).or_insert_with(|| Mismatch {
                key: key.clone(),
                first: now,
                last: now,
                count: 0,
            });
            if e.key != key {
                *e = Mismatch {
                    key,
                    first: now,
                    last: now,
                    count: 0,
                };
            }
            e.count += 1;
            e.last = now;
            if e.count >= self.opts.corrupt_checks.max(1)
                && now.duration_since(e.first) >= self.opts.corrupt_after
            {
                return Err(WaitError::Corrupt(Corrupt::ChunkHash(c.n)));
            }
            wait(Pending::ChunkHashMismatch(c.n));
        }
        p.waiting = waiting;
        Ok(p)
    }

    /// Khối không ở trạng thái "đủ cỡ, sai băm" lượt này: bỏ kết quả kiểm cũ, đếm sai lại từ đầu.
    fn forget(&mut self, n: u32) {
        self.verified.remove(&n);
        self.mismatch.remove(&n);
    }

    /// Đọc lại index nếu file đổi. `Ok(Some(lý do))` = chưa sẵn sàng.
    fn load_index(&mut self, m: &fs::Metadata) -> Result<Option<Pending>, WaitError> {
        let s = stamp(m);
        if self.index.as_ref().is_some_and(|(old, _)| *old == s) {
            return Ok(None);
        }
        self.index = None;
        let too_large = || WaitError::Corrupt(Corrupt::IndexInvalid("quá lớn"));
        if s.0 > MAX_METADATA {
            return Err(too_large());
        }
        let mut bytes = Vec::new();
        let path = self.dir.join(INDEX);
        match self.read(&path, MAX_METADATA, false, &mut |b| {
            bytes.extend_from_slice(b)
        }) {
            Ok(()) => {}
            Err(ReadFail::Cancelled) => return Err(WaitError::Cancelled),
            Err(ReadFail::TooLarge) => return Err(too_large()),
            Err(ReadFail::Deadline) => return Ok(Some(Pending::IndexIncomplete)),
            Err(ReadFail::Io(e)) => return Ok(Some(unreadable(INDEX, &e))),
        }
        // Không nối lỗi serde vào thông báo (ADR 0008); JSON hỏng = đang ghi dở.
        let Ok(index) = serde_json::from_slice::<PackageIndex>(&bytes) else {
            return Ok(Some(Pending::IndexIncomplete));
        };
        if !index.package_id.eq_ignore_ascii_case(self.package_id) {
            return Err(WaitError::Corrupt(Corrupt::WrongPackage));
        }
        check_index(&index).map_err(|why| WaitError::Corrupt(Corrupt::IndexInvalid(why)))?;
        self.index = Some((s, index));
        Ok(None)
    }

    /// Đọc hết file theo từng mẩu 1 MiB (kích tải placeholder), đưa từng mẩu cho `sink`. Dài hơn
    /// `limit` là `TooLarge`; kiểm hủy giữa các mẩu, và hạn giờ nếu `deadline` (chỉ khi băm khối:
    /// index và manifest đọc trọn để lý do hết giờ không thành "đọc dở").
    fn read(
        &mut self,
        path: &Path,
        limit: u64,
        deadline: bool,
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<(), ReadFail> {
        let past = |w: &Self| deadline && w.past_deadline();
        if past(self) {
            return Err(ReadFail::Deadline);
        }
        let mut f = File::open(path)
            .map_err(ReadFail::Io)?
            .take(limit.saturating_add(1));
        let mut total = 0u64;
        loop {
            if self.opts.cancelled() {
                return Err(ReadFail::Cancelled);
            }
            if past(self) {
                return Err(ReadFail::Deadline);
            }
            match f.read(&mut self.buf) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    total += n as u64;
                    if total > limit {
                        return Err(ReadFail::TooLarge);
                    }
                    sink(&self.buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(ReadFail::Io(e)),
            }
        }
    }

    /// Tiến độ giữa lượt, tối đa 4 lần/giây. Đếm mọi khối đã kiểm đúng mà file vẫn như lúc kiểm
    /// (cả khối phía sau, kiểm ở lượt trước) để tiến độ không lùi so với cuối lượt trước.
    fn emit(&mut self, p: &SyncProgress, files: &HashMap<String, fs::Metadata>) {
        let now = self.clock.now();
        if self
            .last_emit
            .is_some_and(|t| now.duration_since(t) < Duration::from_millis(250))
        {
            return;
        }
        self.last_emit = Some(now);
        let mut p = p.clone();
        if let Some((_, index)) = &self.index {
            let ok = index.chunks.iter().filter(|c| {
                let name = chunk_name(c.n);
                let now = files.get(&name["chunks/".len()..]).map(stamp);
                self.verified
                    .get(&c.n)
                    .is_some_and(|(s, h)| Some(*s) == now && h.eq_ignore_ascii_case(&c.blake3))
            });
            (p.ready_chunks, p.ready_bytes) = ok.fold((0, 0u64), |(n, b), c| {
                (n + 1, b.saturating_add(c.stored_size))
            });
        }
        p.waiting = Some(Pending::Verifying);
        (self.on_progress)(&p);
    }
}

fn unreadable(name: &str, e: &io::Error) -> Pending {
    Pending::Unreadable {
        name: name.into(),
        kind: e.kind(),
        cloud: is_cloud_file_error(e),
    }
}

/// Mục trong `dir`: tên viết thường → metadata của chính mục đó, không đi theo liên kết (trên
/// Windows lấy từ dữ liệu liệt kê thư mục, không mở file nên không kích tải placeholder). Bên gọi
/// chỉ tra tên blob của gói, nên file tạm của dịch vụ đồng bộ (`.tmp.drivedownload`, `~$…`,
/// bản xung đột `index-TENMAY.json`...) bị bỏ qua.
fn list(dir: &Path) -> io::Result<HashMap<String, fs::Metadata>> {
    let mut out = HashMap::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let Some(name) = e.file_name().to_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        if let Ok(m) = e.metadata() {
            out.insert(name, m);
        }
    }
    Ok(out)
}

/// Kiểm rẻ để không băm theo một index vô lý; `validate` đầy đủ (cần manifest) chạy khi mở gói.
fn check_index(index: &PackageIndex) -> Result<(), &'static str> {
    if index.segments.len() > MAX_SEGMENTS {
        return Err("quá nhiều đoạn");
    }
    let mut seen = HashSet::new();
    for c in &index.chunks {
        if c.n > MAX_CHUNK {
            return Err("số khối quá lớn");
        }
        if !seen.insert(c.n) {
            return Err("trùng khối");
        }
        if c.stored_size > MAX_BLOB {
            return Err("khối quá lớn");
        }
        if c.blake3.len() != 64 || !c.blake3.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("băm khối không hợp lệ");
        }
    }
    Ok(())
}

/// Gốc đồng bộ chứa `path` (hoặc chính là `path`): chỉ số trong `roots`; gốc lồng nhau thì lấy gốc
/// sâu nhất.
///
/// So không phân biệt hoa thường, coi `/` như `\`, bỏ `\` cuối, `.` và tiền tố `\\?\` (`\\?\UNC\`);
/// so theo từng thành phần nên `C:\OneDriveX` không nằm trong `C:\OneDrive`. Đường dẫn tương đối
/// (kể cả `C:x`), có `..`, hoặc không phải Unicode thì không thuộc gốc nào (gốc như vậy cũng bị bỏ
/// qua): bên gọi nên đưa `std::path::absolute(..)`. Chỉ so chuỗi: junction, symlink, ổ `subst`
/// hay ổ mạng ánh xạ trỏ vào thư mục đồng bộ không được nhận ra.
pub fn sync_root_of<P: AsRef<Path>>(path: &Path, roots: &[P]) -> Option<usize> {
    let p = normalize(path)?;
    roots
        .iter()
        .enumerate()
        .filter_map(|(i, r)| normalize(r.as_ref()).map(|r| (i, r)))
        .filter(|(_, r)| p.starts_with(r))
        .max_by_key(|(_, r)| r.len())
        .map(|(i, _)| i)
}

/// Như [`sync_root_of`] nhưng giải liên kết trước: `path` và từng gốc qua `fs::canonicalize` (đi
/// theo junction, symlink, ổ `subst`, ổ mạng ánh xạ; trên Windows ra dạng `\\?\`). Phần cuối chưa
/// tồn tại (thư mục gói sắp tạo) được nối lại sau thư mục cha gần nhất giải được; không giải được
/// gì thì so theo chuỗi. Chỉ đọc: hỏi đường dẫn thật của thư mục, không đọc nội dung file.
pub fn sync_root_of_resolved<P: AsRef<Path>>(path: &Path, roots: &[P]) -> Option<usize> {
    let roots: Vec<PathBuf> = roots.iter().map(|r| resolve(r.as_ref())).collect();
    sync_root_of(&resolve(path), &roots)
}

fn resolve(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(real) = fs::canonicalize(cur) {
            return tail.iter().rev().fold(real, |acc, name| acc.join(name));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
                tail.push(name.to_os_string());
                cur = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Thành phần viết thường; phần tử đầu là ổ (`c:`) hoặc `\\server\share`.
fn normalize(path: &Path) -> Option<Vec<String>> {
    let s = path.to_str()?.replace('/', "\\");
    let s = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s
    };
    let (head, rest) = if let Some(unc) = s.strip_prefix(r"\\") {
        let mut parts = unc.splitn(3, '\\');
        let (server, share) = (parts.next()?, parts.next()?);
        if server.is_empty() || share.is_empty() || matches!(server, "." | "?") || share == ".." {
            return None;
        }
        (format!(r"\\{server}\{share}"), parts.next().unwrap_or(""))
    } else {
        let b = s.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
            return None;
        }
        (s[..2].to_string(), &s[3..])
    };
    let mut out = vec![head.to_lowercase()];
    for c in rest.split('\\') {
        match c {
            "" | "." => {}
            ".." => return None,
            c => out.push(c.to_lowercase()),
        }
    }
    Some(out)
}
