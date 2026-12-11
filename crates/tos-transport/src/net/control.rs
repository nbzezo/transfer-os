//! Điều khiển phiên từ ngoài: hủy ghép đôi (ADR 0009 mục 2), sự kiện lỗi phiên (R-P1-17),
//! quy tắc chỗ trống trước khi nhận (R-P1-9).

use std::fmt;
use std::io;
use std::sync::Arc;

use tokio::sync::watch;

use crate::Error;

/// Hủy ghép đôi từ luồng khác. Clone thoải mái; gọi `cancel` nhiều lần, hay khi chưa kết nối, đều được.
///
/// Đã hủy thì `serve`/`connect`/`put` đang chờ trả ngay `Error::Cancelled` (máy kia nhận thông điệp hủy
/// nếu đang kết nối), `serve` đóng cổng nghe; các lần gọi sau cũng trả `Cancelled`. Muốn ghép lại thì tạo
/// `NetReceiver`/`NetSender` mới. Để dừng chuyển mà vẫn nối lại được về sau thì không hủy, chỉ drop sink.
#[derive(Clone, Debug)]
pub struct CancelHandle(Arc<watch::Sender<bool>>);

impl Default for CancelHandle {
    fn default() -> Self {
        Self(Arc::new(watch::channel(false).0))
    }
}

impl CancelHandle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Chạy `f`, trả `Error::Cancelled` ngay khi bị hủy (kể cả khi đã hủy từ trước).
    pub(crate) async fn guard<T>(&self, f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        until(&self.0, f).await
    }
}

/// Như [`CancelHandle::guard`] với một cờ dừng riêng.
pub(crate) async fn until<T>(
    stop: &watch::Sender<bool>,
    f: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let mut rx = stop.subscribe();
    tokio::select! {
        biased;
        _ = rx.wait_for(|c| *c) => Err(Error::Cancelled.into()),
        r = f => r,
    }
}

pub(crate) fn is_cancelled(e: &io::Error) -> bool {
    matches!(transport_error(e), Some(Error::Cancelled))
}

pub(crate) fn is_peer_cancel(e: &io::Error) -> bool {
    matches!(transport_error(e), Some(Error::PeerCancelled(_)))
}

fn transport_error(e: &io::Error) -> Option<&Error> {
    e.get_ref().and_then(|x| x.downcast_ref::<Error>())
}

/// Loại lỗi phiên. `Display` tiếng Việt, không chứa mã ghép, khóa hay vân tay (ADR 0008); chuỗi đến
/// từ máy khác đã được cắt ngắn, bỏ ký tự điều khiển.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EventKind {
    #[error("bắt tay TLS không thành công (máy lạ hoặc không phải Transfer OS)")]
    TlsFailed,
    #[error("hết thời gian chờ: {0}")]
    TimedOut(&'static str),
    /// Kết nối đứt mà không có thông điệp hủy.
    #[error("mất kết nối với máy bên kia")]
    ConnectionLost,
    /// Máy bên kia gửi thông điệp hủy (người dùng hủy hoặc báo mã không khớp).
    #[error("máy bên kia đã hủy ghép đôi ({0})")]
    PeerCancelled(String),
    /// Mã ghép đôi không được đồng ý, hoặc bên kia từ chối.
    #[error("ghép đôi bị từ chối: {0}")]
    Declined(String),
    /// Máy này từ chối kết nối (máy gửi khác máy đã ghép).
    #[error("đã từ chối kết nối: {0}")]
    Refused(&'static str),
    #[error("bên kia gửi sai giao thức: {0}")]
    Protocol(String),
    /// Máy này không cho dùng gói nền máy gửi chọn (`open.base`, ADR 0016 mục 6).
    #[error("{0}")]
    BaseRefused(super::FetchRefusal),
    /// Máy này không dọn khối thừa cho máy gửi (`prune`, ADR 0015 mục 7); kết nối đã cắt.
    #[error("không dọn khối cũ: {0}")]
    PruneRefused(super::PruneRefusal),
    /// Máy này không nhận gói mã máy gửi mở (`open`, ADR 0016 mục 5); kết nối đã cắt.
    #[error("không nhận gói: {0}")]
    OpenRefused(super::OpenRefusal),
    #[error("lỗi kết nối: {0}")]
    Other(String),
}

impl EventKind {
    /// Phân loại lỗi trả từ `connect`/`put`/`serve` (vd. để GUI phân biệt máy kia hủy với mất kết nối).
    pub fn of(e: &io::Error) -> Self {
        if let Some(t) = transport_error(e) {
            return match t {
                Error::Timeout(w) => Self::TimedOut(w),
                Error::Protocol(m) => Self::Protocol(m.clone()),
                Error::Rejected(m) => Self::Declined(m.clone()),
                Error::PeerCancelled(r) => Self::PeerCancelled(r.clone()),
                Error::BaseRefused(r) => Self::BaseRefused(*r),
                Error::PruneRefused(r) => Self::PruneRefused(*r),
                Error::OpenRefused(r) => Self::OpenRefused(*r),
                other => Self::Other(other.to_string()),
            };
        }
        use io::ErrorKind as K;
        match e.kind() {
            K::UnexpectedEof
            | K::ConnectionReset
            | K::ConnectionAborted
            | K::BrokenPipe
            | K::NotConnected => Self::ConnectionLost,
            _ => Self::Other(e.to_string()),
        }
    }
}

/// Một phiên kết thúc mà máy nhận vẫn chờ kết nối khác (lỗi dừng hẳn thì trả qua `Result` của `serve`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEvent {
    pub kind: EventKind,
    /// `true`: máy kia đã vào ghép đôi (đã trao nonce) hoặc là máy đã ghim; `false`: kết nối chưa tới
    /// bước đó (quét cổng, máy lạ), không liên quan tới cặp đang ghép.
    pub peer: bool,
}

impl fmt::Display for SessionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

pub(crate) type Events = Option<Box<dyn FnMut(SessionEvent) + Send>>;

/// Không có ai nhận sự kiện thì ghi log, không bỏ im.
pub(crate) fn report(events: &mut Events, ev: SessionEvent) {
    match events {
        Some(f) => f(ev),
        None => tracing::warn!(peer = ev.peer, "phiên mạng kết thúc: {ev}"),
    }
}

/// Quy tắc chỗ trống trước khi nhận (R-P1-9): cần khoảng 2 × cỡ gói (gói nằm trong thư mục nhận và
/// bản chép ra). Dùng làm hàm kiểm của [`super::NetReceiver::set_space_check`].
pub fn space_check(total_bytes: u64, free_bytes: u64) -> Result<(), String> {
    // Số do máy gửi khai: tràn khi nhân đôi thì không thể đủ chỗ.
    let Some(need) = total_bytes.checked_mul(2) else {
        return Err(format!(
            "Máy mới không đủ chỗ trống: gói khai cỡ không hợp lệ, còn {}",
            size(free_bytes)
        ));
    };
    if free_bytes >= need {
        return Ok(());
    }
    Err(format!(
        "Máy mới không đủ chỗ trống: cần khoảng {}, còn {}",
        size(need),
        size(free_bytes)
    ))
}

fn size(b: u64) -> String {
    const GB: u64 = 1 << 30;
    if b >= GB {
        format!("{:.1} GB", b as f64 / GB as f64).replace('.', ",")
    } else {
        format!("{} MB", b.div_ceil(1 << 20))
    }
}
