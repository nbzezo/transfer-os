//! NetTransport (P1-6): TCP + TLS 1.3 tự ký, ghép đôi mã 6 số, ghim chứng chỉ, tiếp tục theo blob.
//!
//! R = máy nhận (máy chủ TLS), S = máy gửi. Sau bắt tay TLS hai chiều:
//! - **Lần đầu**: R `hello{commit}` → S `nonce` → R `reveal` → hai máy hiện mã (gắn hai chứng chỉ,
//!   khóa phiên TLS, hai nonce) → S đồng ý thì gửi `open{package_id}` → R đồng ý thì `accept{have}`.
//!   Máy gửi **ghim** vân tay máy nhận khi có `accept`; máy nhận ghim máy gửi khi blob đầu tiên
//!   (hoặc `finish`) xong. Đứt trước đó thì lần sau ghép lại (so mã lần nữa), không kẹt.
//! - **Tiếp tục** (sau khi đứt): chứng chỉ bên kia phải đúng vân tay đã ghim, không hỏi mã lại:
//!   R `hello{commit: None}` → S `open` → R `accept{have}`.
//! - **Blob**: S `put{name, len}` + `len` byte + `seal{blake3}` → R kiểm tên, vừa nhận vừa băm vào
//!   file tạm, so băm, fsync, đổi tên, ghi `received.jsonl` (qua [`FileSink`]) rồi mới `ack`.
//!   Hết: `finish` → `done`.
//! - **Hủy** (ADR 0009 mục 2): `cancel{reason}` gửi được ở mọi bước chờ, cả hai chiều (người dùng hủy
//!   qua [`CancelHandle`], hoặc không đồng ý mã); bên nhận dừng với `PeerCancelled`. Đứt mà không có
//!   `cancel` là mất kết nối. Máy gửi báo cỡ gói trong `open` để máy nhận kiểm chỗ trống (R-P1-9).
//!
//! Tường lửa (việc của agent): mở TCP vào cổng [`NetReceiver::local_addr`] và UDP 5353 (mDNS)
//! cho `tos-agent.exe` khi bắt đầu nhận, gỡ khi xong.

mod control;
mod proto;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

use crate::file::{FileSink, check_package_id};
use crate::{Error, MAX_BLOB, PackageSink, check_blob_name, raw_len_of};
pub use control::{CancelHandle, EventKind, SessionEvent, space_check};
use control::{Events, is_cancelled, is_peer_cancel, report, until};
use proto::{
    BIG, Fingerprint, Have, Identity, Msg, PIECE, SMALL, cancel_msg, last_word, recv, send, timed,
    unexpected,
};

/// Sau chừng này lần ghép đôi hỏng (kể cả bên kia ngắt sau khi nhận nonce), dừng hẳn.
/// Kẻ giả máy nhận có thể ngắt mọi lần mã không trùng ý nó (ADR 0004 §2): không tự thử lại ngầm.
pub const MAX_PAIR_FAILURES: u32 = 3;
pub const DEFAULT_PORT: u16 = 47820;
pub const MDNS_SERVICE: &str = "_transfer-os._tcp.local.";

/// Lý do trong thông điệp hủy (máy kia hiện lại cho người dùng).
const USER_CANCELLED: &str = "người dùng đã hủy";
const CODE_MISMATCH: &str = "mã ghép đôi không khớp";

#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// Mở kết nối TCP.
    pub connect: Duration,
    /// TLS và từng bước bắt tay máy-máy trước khi ghép đôi (không gồm lúc người dùng so mã).
    pub handshake: Duration,
    /// Chờ người dùng máy bên kia so mã.
    pub confirm: Duration,
    /// Mỗi mẩu dữ liệu, mỗi lần chờ ack: không tiến triển chừng này = treo.
    pub io: Duration,
    /// Máy nhận chờ blob kế tiếp (máy gửi đang đọc/nén). Máy chết thì TCP keepalive phát hiện sớm hơn.
    pub idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            // Ngắn: máy chưa ghép đôi kết nối liên tục không chiếm được máy nhận lâu.
            handshake: Duration::from_secs(5),
            confirm: Duration::from_secs(300),
            io: Duration::from_secs(60),
            idle: Duration::from_secs(1800),
        }
    }
}

fn runtime() -> io::Result<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn tune(tcp: &TcpStream) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    socket2::SockRef::from(tcp).set_tcp_keepalive(&ka)
}

/// `block_on` dừng được bằng `cancel`.
fn block<T>(
    rt: &Runtime,
    cancel: &CancelHandle,
    f: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    rt.block_on(cancel.guard(f))
}

/// Hỏi `confirm(code)` trong lúc một luồng khác chờ thông điệp kế tiếp của máy kia: thông điệp hủy của
/// máy kia tới ngay cả khi người dùng còn đang so mã (báo qua `events` để GUI đóng hộp so mã).
/// `keep`: người dùng đồng ý thì vẫn chờ tiếp thông điệp đó (máy nhận chờ `open`); không thì thôi đọc
/// (khi đó `Err(Cancelled)` nghĩa là chưa có gì tới).
#[allow(clippy::too_many_arguments)]
fn confirm_reading<S: AsyncRead + Unpin + Send>(
    rt: &Runtime,
    cancel: &CancelHandle,
    events: &mut Events,
    s: &mut S,
    wait: Duration,
    code: &str,
    confirm: &mut dyn FnMut(&str) -> bool,
    keep: bool,
) -> (bool, io::Result<Msg>) {
    let (stop, _) = watch::channel(false);
    std::thread::scope(|sc| {
        let stop_ref = &stop;
        let reader = sc.spawn(move || {
            let r = rt
                .block_on(cancel.guard(until(stop_ref, recv(s, SMALL, wait, "máy bên kia so mã"))));
            if let Err(e) = &r
                && is_peer_cancel(e)
            {
                let kind = EventKind::of(e);
                report(events, SessionEvent { kind, peer: true });
            }
            r
        });
        let ok = confirm(code);
        if !(ok && keep) || cancel.is_cancelled() {
            stop.send_replace(true);
        }
        let next = reader
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("luồng đọc bị lỗi")));
        (ok, next)
    })
}

/// Phía gửi: giữ chứng chỉ, vân tay máy nhận đã ghim và số lần ghép hỏng qua các lần kết nối lại.
pub struct NetSender {
    id: Identity,
    pin: Option<Fingerprint>,
    failures: u32,
    cancel: CancelHandle,
    events: Events,
    pub timeouts: Timeouts,
    /// Tổng byte dữ liệu gốc của gói, cho [`Self::connect`] gửi trong `open` (tiến độ, kiểm chỗ trống).
    pub total_bytes: Option<u64>,
}

impl NetSender {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            id: Identity::new()?,
            pin: None,
            failures: 0,
            cancel: CancelHandle::new(),
            events: None,
            timeouts: Timeouts::default(),
            total_bytes: None,
        })
    }

    /// Đã ghép đôi (đã nhận `info`): các lần sau chỉ nhận đúng máy nhận này, không hỏi mã.
    pub fn is_paired(&self) -> bool {
        self.pin.is_some()
    }

    /// Hủy `pair`/`connect` (và link, sink tạo từ đó) từ luồng khác; xem [`CancelHandle`].
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }

    /// Nhận sự kiện trong lúc `pair` đang chặn: hiện chỉ có máy nhận hủy khi người dùng máy này
    /// còn đang so mã (để đóng hộp so mã). Kết cục vẫn trả qua `Result`.
    pub fn on_event(&mut self, f: impl FnMut(SessionEvent) + Send + 'static) {
        self.events = Some(Box::new(f));
    }

    /// Ghép đôi (lần đầu: `confirm(mã)` = người dùng máy này thấy đúng mã trên máy kia) hoặc nối lại
    /// máy đã ghim (không hỏi mã), và giữ kết nối. Trả link mang `info` của máy nhận; gói mở sau bằng
    /// [`PairedLink::open`]. Đứt sau đó: gọi lại `pair` rồi `open` lại, bỏ qua blob `has` báo đã có.
    /// Lỗi phân loại được bằng [`EventKind::of`].
    pub fn pair(
        &mut self,
        addr: SocketAddr,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<PairedLink> {
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }
        if self.pin.is_none() && self.failures >= MAX_PAIR_FAILURES {
            return Err(Error::PairingLimit(self.failures).into());
        }
        let t = self.timeouts;
        let rt = runtime()?;
        let tls = TlsConnector::from(self.id.client_config()?);
        let mut s = block(&rt, &self.cancel, async {
            let tcp = timed(t.connect, "kết nối", TcpStream::connect(addr)).await?;
            tune(&tcp)?;
            timed(
                t.handshake,
                "bắt tay TLS",
                tls.connect(proto::server_name(), tcp),
            )
            .await
        })?;
        match self.handshake(&rt, &mut s, confirm) {
            Ok(info) => Ok(PairedLink {
                rt,
                s,
                info,
                t,
                cancel: self.cancel.clone(),
            }),
            Err(e) => {
                if is_cancelled(&e) {
                    let bye = cancel_msg(USER_CANCELLED);
                    let _ = rt.block_on(last_word(&mut s, &bye, t.handshake));
                }
                Err(e)
            }
        }
    }

    /// `pair` rồi `open` ngay gói `package_id` với cỡ [`Self::total_bytes`] (thứ tự cũ của `tos-cli`).
    pub fn connect(
        &mut self,
        addr: SocketAddr,
        package_id: &str,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<NetSink> {
        check_package_id(package_id)?;
        let total = self.total_bytes.unwrap_or(0);
        self.pair(addr, confirm)?.open(package_id, total)
    }

    /// Từ lời chào tới `info`. Thứ tự (ADR 0011 mục 3): `hello` → `nonce` → `reveal` → so mã →
    /// `agreed` → `info`; nối lại: `hello{None}` → `agreed` → `info`.
    fn handshake(
        &mut self,
        rt: &Runtime,
        s: &mut client::TlsStream<TcpStream>,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<Vec<u8>> {
        let t = self.timeouts;
        let cancel = self.cancel.clone();
        let conn = s.get_ref().1;
        let peer = proto::peer_fp(conn.peer_certificates())?;
        if self.pin.is_some_and(|p| p != peer) {
            return Err(Error::PeerChanged.into());
        }
        let ekm = proto::exporter(conn)?;
        let mut commit = hello(rt, &cancel, s, t)?;
        if commit.is_none() {
            if self.pin.is_some() {
                rt.block_on(send(s, &Msg::Agreed, t.handshake))?;
                return recv_info(rt, &cancel, s, t.handshake);
            }
            // Máy nhận đã ghim máy này mà máy này chưa (mất `info`): xin ghép lại, so mã lần nữa.
            rt.block_on(send(s, &Msg::Repair, t.handshake))?;
            commit = hello(rt, &cancel, s, t)?;
        }
        let Some(commit) = commit else {
            return Err(Error::Protocol("máy nhận không chịu ghép lại".into()).into());
        };
        if self.failures >= MAX_PAIR_FAILURES {
            return Err(Error::PairingLimit(self.failures).into());
        }
        // Từ khi gửi nonce, mọi kết cục không phải ghép xong = một lần thất bại.
        self.failures += 1;
        let ns = proto::random32()?;
        rt.block_on(send(s, &Msg::Nonce { nonce: ns }, t.handshake))?;
        let nr = match block(rt, &cancel, recv(s, SMALL, t.handshake, "mở cam kết"))? {
            Msg::Reveal { nonce } => nonce,
            m => return Err(unexpected(&m)),
        };
        if blake3::hash(&nr).as_bytes() != &commit {
            return Err(Error::Protocol("máy nhận không giữ đúng cam kết".into()).into());
        }
        let code = proto::pair_code(&self.id.fp, &peer, &ekm, &ns, &nr);
        // Trong lúc người dùng máy này so mã, máy nhận chỉ có thể gửi `cancel` (nó chỉ gửi `info`
        // sau khi nhận `agreed`).
        let (ok, next) = confirm_reading(
            rt,
            &cancel,
            &mut self.events,
            s,
            t.confirm,
            &code,
            confirm,
            false,
        );
        if cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }
        if !ok {
            let bye = cancel_msg(CODE_MISMATCH);
            let _ = rt.block_on(last_word(s, &bye, t.handshake));
            return Err(Error::Rejected("bạn chưa đồng ý mã".into()).into());
        }
        match next {
            // Chưa có gì tới trong lúc so mã (luồng đọc đã được dừng).
            Err(e) if is_cancelled(&e) => {}
            Err(e) => return Err(e),
            Ok(m) => return Err(unexpected(&m)),
        }
        rt.block_on(send(s, &Msg::Agreed, t.handshake))?;
        // Người dùng máy nhận có thể còn đang so mã.
        let info = recv_info(rt, &cancel, s, t.confirm)?;
        self.failures = 0; // giới hạn là số lần hỏng liên tiếp
        self.pin = Some(peer);
        Ok(info)
    }
}

/// Đọc `hello`; khác phiên bản giao thức thì dừng ở đây với lỗi rõ.
fn hello(
    rt: &Runtime,
    cancel: &CancelHandle,
    s: &mut client::TlsStream<TcpStream>,
    t: Timeouts,
) -> io::Result<Option<[u8; 32]>> {
    match block(rt, cancel, recv(s, SMALL, t.handshake, "lời chào"))? {
        Msg::Hello { version, commit } if version == proto::VERSION => Ok(commit),
        Msg::Hello { version, .. } => Err(Error::Protocol(format!(
            "máy kia dùng giao thức mạng phiên bản {version}, máy này {}; \
             hãy dùng cùng một bản Transfer OS ở cả hai máy",
            proto::VERSION
        ))
        .into()),
        Msg::Reject { msg } => Err(proto::remote_reject(&msg)),
        m => Err(unexpected(&m)),
    }
}

fn recv_info(
    rt: &Runtime,
    cancel: &CancelHandle,
    s: &mut client::TlsStream<TcpStream>,
    wait: Duration,
) -> io::Result<Vec<u8>> {
    match block(rt, cancel, recv(s, SMALL, wait, "thông tin máy nhận"))? {
        Msg::Info { target } => Ok(target.0.into_bytes()),
        Msg::Reject { msg } => Err(proto::remote_reject(&msg)),
        m => Err(unexpected(&m)),
    }
}

/// Kết nối đã ghép đôi, chưa mở gói. Máy nhận chờ `open` tới `Timeouts::idle` (người dùng máy này
/// đang quét, chọn).
pub struct PairedLink {
    rt: Runtime,
    s: client::TlsStream<TcpStream>,
    info: Vec<u8>,
    t: Timeouts,
    cancel: CancelHandle,
}

impl PairedLink {
    /// `info` máy nhận gửi (JSON do agent máy đích dựng), chuyển nguyên, chưa kiểm.
    pub fn target_info(&self) -> &[u8] {
        &self.info
    }

    /// Gửi `open`; sink dùng cho `write_package`. `total_bytes`: tổng byte dữ liệu gốc (tiến độ).
    /// Máy nhận từ chối (vd. không đủ chỗ) → `Error::Rejected` với lời của máy nhận.
    pub fn open(mut self, package_id: &str, total_bytes: u64) -> io::Result<NetSink> {
        check_package_id(package_id)?;
        let t = self.t;
        let r = if self.cancel.is_cancelled() {
            Err(Error::Cancelled.into())
        } else {
            let open = Msg::Open {
                package_id: package_id.into(),
                total_bytes,
            };
            self.rt
                .block_on(send(&mut self.s, &open, t.handshake))
                .and_then(|()| {
                    let wait = recv(&mut self.s, BIG, t.io, "máy nhận nhận gói");
                    block(&self.rt, &self.cancel, wait)
                })
        };
        let have = match r {
            Ok(Msg::Accept { have }) => have,
            Ok(Msg::Reject { msg }) => return Err(proto::remote_reject(&msg)),
            Ok(m) => return Err(unexpected(&m)),
            Err(e) => {
                if is_cancelled(&e) {
                    let bye = cancel_msg(USER_CANCELLED);
                    let _ = self.rt.block_on(last_word(&mut self.s, &bye, t.handshake));
                }
                return Err(e);
            }
        };
        Ok(NetSink {
            rt: self.rt,
            s: self.s,
            have: have
                .into_iter()
                .map(|h| (h.name, (h.blake3, h.raw_len)))
                .collect(),
            t,
            cancel: self.cancel,
            total: total_bytes,
            done: 0,
            counted: HashSet::new(),
            progress: None,
        })
    }

    /// Hủy ghép đôi khi chưa mở gói: gửi thông điệp hủy rồi đóng. Máy nhận dừng với `PeerCancelled`.
    pub fn cancel(mut self) -> io::Result<()> {
        let bye = cancel_msg(USER_CANCELLED);
        self.rt
            .block_on(last_word(&mut self.s, &bye, self.t.handshake))
    }
}

type Progress = Box<dyn FnMut(u64, u64) + Send>;

/// Một kết nối đã ghép tới máy nhận, gắn với một `package_id`.
pub struct NetSink {
    rt: Runtime,
    s: client::TlsStream<TcpStream>,
    /// Blob máy nhận đã có (tên → băm, byte gốc), từ `accept` và các `put` thành công.
    have: HashMap<String, (String, u64)>,
    t: Timeouts,
    cancel: CancelHandle,
    total: u64,
    done: u64,
    /// Blob đã cộng vào `done` (gửi lại không cộng hai lần).
    counted: HashSet<String>,
    progress: Option<Progress>,
}

impl NetSink {
    /// Tiến độ `(done_bytes, total_bytes)` theo byte gốc: blob máy nhận đã có (khi `has` báo có) và
    /// blob vừa gửi xong. Gọi sau mỗi lần thay đổi; người gọi tự giãn nhịp phát.
    pub fn on_progress(&mut self, f: impl FnMut(u64, u64) + Send + 'static) {
        self.progress = Some(Box::new(f));
    }

    fn count(&mut self, name: &str, raw: u64) {
        if self.counted.insert(name.into()) {
            self.done = self.done.saturating_add(raw);
        }
        if let Some(f) = &mut self.progress {
            f(self.done.min(self.total), self.total);
        }
    }

    /// Hủy ghép đôi khi đã ghép mà chưa có việc nào được nhận: gửi thông điệp hủy rồi đóng.
    /// Máy nhận dừng `serve` với `PeerCancelled`.
    pub fn cancel(mut self) -> io::Result<()> {
        let bye = cancel_msg(USER_CANCELLED);
        self.rt
            .block_on(last_word(&mut self.s, &bye, self.t.handshake))
    }

    /// Chờ trả lời của máy nhận; bị hủy thì báo máy nhận rồi trả `Cancelled`.
    fn reply(&mut self, what: &'static str) -> io::Result<Msg> {
        let (t, s) = (self.t, &mut self.s);
        let r = block(&self.rt, &self.cancel, recv(s, SMALL, t.io, what));
        if let Err(e) = &r
            && is_cancelled(e)
        {
            let bye = cancel_msg(USER_CANCELLED);
            let _ = self.rt.block_on(last_word(s, &bye, t.handshake));
        }
        r
    }
}

impl PackageSink for NetSink {
    /// Chặn tới khi máy nhận đã kiểm băm và fsync. Lõi nên nén khối sau ở luồng khác trong lúc chờ.
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        check_blob_name(name)?;
        if data.len() as u64 > MAX_BLOB {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("blob {name} quá lớn"),
            ));
        }
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }
        let (t, s) = (self.t, &mut self.s);
        let raw = raw_len_of(name, data);
        let put = Msg::Put {
            name: name.into(),
            len: data.len() as u64,
            raw_len: raw,
        };
        // Gửi trọn blob (không cắt giữa chừng), chỉ chỗ chờ `ack` mới hủy được.
        let hash = self.rt.block_on(async {
            send(s, &put, t.io).await?;
            let blake3 = proto::write_data(s, data, t.io).await?;
            send(
                s,
                &Msg::Seal {
                    blake3: blake3.clone(),
                },
                t.io,
            )
            .await?;
            Ok::<_, io::Error>(blake3)
        })?;
        match self.reply("máy nhận xác nhận blob")? {
            Msg::Ack { name: n } if n == name => {}
            Msg::Nack { msg, .. } => return Err(Error::Remote(proto::clip(&msg)).into()),
            m => return Err(unexpected(&m)),
        }
        self.have.insert(name.into(), (hash, raw));
        self.count(name, raw);
        Ok(())
    }

    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        check_blob_name(name)?;
        let Some(raw) = self
            .have
            .get(name)
            .filter(|(h, _)| h.eq_ignore_ascii_case(blake3))
            .map(|(_, raw)| *raw)
        else {
            return Ok(false);
        };
        self.count(name, raw);
        Ok(true)
    }

    /// Chờ máy nhận kiểm đủ gói: `done` = gói đủ và hợp lệ; gói hỏng → `Error::Remote`.
    fn finish(&mut self) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }
        self.rt
            .block_on(send(&mut self.s, &Msg::Finish, self.t.io))?;
        match self.reply("máy nhận kiểm gói")? {
            Msg::Done => Ok(()),
            Msg::Reject { msg } => Err(Error::Remote(proto::clip(&msg)).into()),
            m => Err(unexpected(&m)),
        }
    }
}

type SpaceCheck = Box<dyn FnMut(u64) -> Result<(), String> + Send>;
type InfoFn = Box<dyn FnMut() -> Vec<u8> + Send>;

/// Gói máy nhận đang nhận (hoặc vừa nhận xong).
struct Current {
    id: String,
    done: bool,
}

/// Phía nhận: nghe một cổng, phục vụ lần lượt từng kết nối tới khi máy gửi `finish`.
pub struct NetReceiver {
    id: Identity,
    rt: Runtime,
    /// `None` sau khi hủy: cổng đã đóng.
    listener: Option<tokio::net::TcpListener>,
    /// Vân tay máy gửi đã ghép (ghim khi gửi `info`), không gắn với gói nào.
    pin: Option<Fingerprint>,
    current: Option<Current>,
    failures: u32,
    cancel: CancelHandle,
    events: Events,
    space: Option<SpaceCheck>,
    info: Option<InfoFn>,
    progress: Option<Progress>,
    /// Phiên hiện tại đã tới bước ghép đôi (nonce) hoặc là máy đã ghim: xem [`SessionEvent::peer`].
    engaged: bool,
    pub timeouts: Timeouts,
    /// Chỉ cho test: thời hạn của từng phiên, theo thứ tự kết nối. Phiên cố ý treo dùng thời hạn
    /// ngắn mà các phiên thật sau nó không phải đua với thời hạn đó.
    #[cfg(test)]
    pub(crate) session_timeouts: Option<Box<dyn FnMut() -> Timeouts + Send>>,
    /// Chỉ cho test: thời hạn chờ `agreed` khi ghép đôi, thay `timeouts.confirm`. Test kiểm một bước
    /// khác với `confirm` ngắn mà không bắt máy gửi đua trả `agreed` trong thời hạn ngắn đó.
    #[cfg(test)]
    pub(crate) pair_confirm: Option<Duration>,
}

/// Kết cục một phiên: lỗi mạng/ghép đôi thì chờ kết nối khác; lỗi đĩa, dữ liệu xấu, hủy thì dừng hẳn.
enum Stop {
    Retry(EventKind),
    Fatal(io::Error),
}

/// Hủy (ở máy này hay máy kia) thì dừng hẳn; lỗi khác của phiên thì chờ kết nối khác.
fn stop(e: io::Error) -> Stop {
    if is_cancelled(&e) || is_peer_cancel(&e) {
        Stop::Fatal(e)
    } else {
        Stop::Retry(EventKind::of(&e))
    }
}

impl NetReceiver {
    /// `0.0.0.0:DEFAULT_PORT` cho LAN; cổng 0 = để hệ điều hành chọn (test).
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let rt = runtime()?;
        let listener = rt.block_on(tokio::net::TcpListener::bind(addr))?;
        Ok(Self {
            id: Identity::new()?,
            rt,
            listener: Some(listener),
            pin: None,
            current: None,
            failures: 0,
            cancel: CancelHandle::new(),
            events: None,
            space: None,
            info: None,
            progress: None,
            engaged: false,
            timeouts: Timeouts::default(),
            #[cfg(test)]
            session_timeouts: None,
            #[cfg(test)]
            pair_confirm: None,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.listener {
            Some(l) => l.local_addr(),
            None => Err(Error::Cancelled.into()),
        }
    }

    /// Hủy `serve` từ luồng khác; xem [`CancelHandle`].
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }

    /// Nhận sự kiện khi một phiên kết thúc mà `serve` vẫn chờ kết nối khác (R-P1-17), và khi máy
    /// gửi hủy trong lúc người dùng máy này còn đang so mã. Không đặt thì ghi `tracing::warn!`.
    pub fn on_event(&mut self, f: impl FnMut(SessionEvent) + Send + 'static) {
        self.events = Some(Box::new(f));
    }

    /// Kiểm chỗ trống khi máy gửi mở một gói mới (`open.total_bytes`): `Err(lời)` thì từ chối gói
    /// đó bằng `lời` và `serve` dừng với `StorageFull`. Gói đang nhận dở thì không kiểm lại. Quy tắc gợi ý: [`space_check`].
    pub fn set_space_check(&mut self, f: impl FnMut(u64) -> Result<(), String> + Send + 'static) {
        self.space = Some(Box::new(f));
    }

    /// `info` gửi cho máy gửi mỗi lần ghép đôi hoặc nối lại (JSON, ví dụ chỗ trống máy đích; ADR 0011
    /// mục 3), tối đa một khung nhỏ (64 KB). Không đặt thì gửi `{}`.
    pub fn set_info(&mut self, f: impl FnMut() -> Vec<u8> + Send + 'static) {
        self.info = Some(Box::new(f));
    }

    /// Tiến độ nhận `(done_bytes, total_bytes)` theo byte gốc (`open.total_bytes`): blob đã có lúc
    /// `accept`, rồi sau mỗi blob nhận xong. Người gọi tự giãn nhịp phát.
    pub fn on_progress(&mut self, f: impl FnMut(u64, u64) + Send + 'static) {
        self.progress = Some(Box::new(f));
    }

    fn wait<T>(&self, f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        block(&self.rt, &self.cancel, f)
    }

    /// Nhận vào `<root>/<package_id>/` (qua [`FileSink`]); trả thư mục gói khi máy gửi `finish` và
    /// gói qua kiểm ([`FileSink::verify`]). `confirm(mã)` chỉ được gọi khi ghép đôi; nối lại máy đã
    /// ghim thì không. Phiên lỗi mà vẫn chờ kết nối khác: báo qua [`Self::on_event`]. Hủy:
    /// `Error::Cancelled` (cổng đã đóng); máy gửi hủy: `Error::PeerCancelled`.
    pub fn serve(
        &mut self,
        root: &Path,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<PathBuf> {
        let r = self.serve_loop(root, confirm);
        if self.cancel.is_cancelled() {
            self.listener = None; // đóng cổng
        }
        r
    }

    fn serve_loop(
        &mut self,
        root: &Path,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<PathBuf> {
        let acceptor = TlsAcceptor::from(self.id.server_config()?);
        loop {
            if self.pin.is_none() && self.failures >= MAX_PAIR_FAILURES {
                return Err(Error::PairingLimit(self.failures).into());
            }
            let Some(listener) = &self.listener else {
                return Err(Error::Cancelled.into());
            };
            let tcp = self.wait(async { Ok(listener.accept().await?.0) })?;
            self.engaged = false;
            #[cfg(test)]
            if let Some(next) = &mut self.session_timeouts {
                self.timeouts = next();
            }
            match self.session(&acceptor, tcp, root, confirm) {
                Ok(dir) => return Ok(dir),
                Err(Stop::Fatal(e)) => return Err(e),
                Err(Stop::Retry(kind)) => {
                    let ev = SessionEvent {
                        kind,
                        peer: self.engaged,
                    };
                    report(&mut self.events, ev);
                }
            }
        }
    }

    fn session(
        &mut self,
        acceptor: &TlsAcceptor,
        tcp: TcpStream,
        root: &Path,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> Result<PathBuf, Stop> {
        let t = self.timeouts;
        let mut s = self
            .wait(async {
                tune(&tcp)?;
                timed(t.handshake, "bắt tay TLS", acceptor.accept(tcp)).await
            })
            .map_err(|e| match stop(e) {
                Stop::Retry(EventKind::TimedOut(w)) => Stop::Retry(EventKind::TimedOut(w)),
                Stop::Retry(_) => Stop::Retry(EventKind::TlsFailed),
                fatal => fatal,
            })?;
        let r = self.talk(&mut s, root, confirm);
        if let Err(Stop::Fatal(e)) = &r
            && is_cancelled(e)
        {
            let bye = cancel_msg(USER_CANCELLED);
            let _ = self.rt.block_on(last_word(&mut s, &bye, t.handshake));
        }
        r
    }

    fn talk(
        &mut self,
        s: &mut server::TlsStream<TcpStream>,
        root: &Path,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> Result<PathBuf, Stop> {
        let t = self.timeouts;
        let conn = s.get_ref().1;
        let peer = proto::peer_fp(conn.peer_certificates()).map_err(stop)?;
        let ekm = proto::exporter(conn).map_err(stop)?;

        match self.pin {
            Some(pin) if pin != peer => {
                let msg = "máy nhận đang chờ một máy gửi khác";
                let reject = Msg::Reject { msg: msg.into() };
                let _ = self.rt.block_on(send(s, &reject, t.handshake));
                return Err(Stop::Retry(EventKind::Refused(msg)));
            }
            Some(_) => {
                self.engaged = true;
                let hello = Msg::Hello {
                    version: proto::VERSION,
                    commit: None,
                };
                self.rt
                    .block_on(send(s, &hello, t.handshake))
                    .map_err(stop)?;
                match self
                    .wait(recv(s, SMALL, t.handshake, "máy gửi nối lại"))
                    .map_err(stop)?
                {
                    Msg::Agreed => {}
                    // Máy gửi mất `info` lần trước nên chưa ghim máy này: ghép lại (hỏi mã lại),
                    // chỉ với đúng vân tay đã ghim.
                    Msg::Repair => self.pair(s, &peer, &ekm, confirm)?,
                    m => return Err(stop(unexpected(&m))),
                }
            }
            None => self.pair(s, &peer, &ekm, confirm)?,
        }

        // Hai bên đã đồng ý (hoặc là máy đã ghim): gửi `info`, ghim máy gửi.
        let target = match &mut self.info {
            Some(f) => f(),
            None => b"{}".to_vec(),
        };
        let info = String::from_utf8(target)
            .map(|t| Msg::Info {
                target: proto::Opaque(t),
            })
            .map_err(|_| bad_info("không phải UTF-8".into()))?;
        let len = serde_json::to_vec(&info).map_or(usize::MAX, |b| b.len());
        if len > SMALL {
            return Err(bad_info(format!("quá lớn ({len} byte, tối đa {SMALL})")));
        }
        self.rt
            .block_on(send(s, &info, t.handshake))
            .map_err(stop)?;
        self.pin = Some(peer);
        self.failures = 0; // giới hạn là số lần hỏng liên tiếp

        // Đã xác thực: chờ lâu (người dùng máy gửi đang quét, chọn).
        let (id, total) = match self
            .wait(recv(s, SMALL, t.idle, "máy gửi mở gói"))
            .map_err(stop)?
        {
            Msg::Open {
                package_id,
                total_bytes,
            } => (package_id, total_bytes),
            m => return Err(stop(unexpected(&m))),
        };
        check_package_id(&id).map_err(stop)?;
        self.receive(s, root, &id, total)
    }

    /// Nhận gói `id` sau `open`.
    fn receive(
        &mut self,
        s: &mut server::TlsStream<TcpStream>,
        root: &Path,
        id: &str,
        total: u64,
    ) -> Result<PathBuf, Stop> {
        let t = self.timeouts;
        let same = self
            .current
            .as_ref()
            .is_some_and(|c| c.id.eq_ignore_ascii_case(id));
        if !same {
            // Gói mới: kiểm chỗ trống; gói đang nhận dở bị thay thì xóa.
            if let Some(check) = self.space.as_mut()
                && let Err(msg) = check(total)
            {
                // Như bản 2: dừng hẳn (agent, CLI hiện coi đây là kết cục). Chờ tiếp để máy gửi
                // chọn bớt là việc của làn C khi nối `PairedLink`.
                let msg = proto::clip(&msg);
                let reject = Msg::Reject { msg: msg.clone() };
                let _ = self.rt.block_on(last_word(s, &reject, t.handshake));
                return Err(Stop::Fatal(io::Error::new(io::ErrorKind::StorageFull, msg)));
            }
            if let Some(old) = self.current.take()
                && !old.done
                && let Ok(dir) = crate::file::package_dir(root, &old.id)
            {
                let _ = fs::remove_dir_all(dir);
            }
        }

        let mut sink = FileSink::create(root, id).map_err(Stop::Fatal)?;
        self.current = Some(Current {
            id: id.into(),
            done: false,
        });
        // Blob đã có (đếm theo tên: gửi lại không cộng hai lần).
        let mut counted: HashMap<String, u64> = HashMap::new();
        let have = sink
            .have()
            .map(|(n, h, raw)| {
                counted.insert(n.into(), raw);
                Have {
                    name: n.into(),
                    blake3: h.into(),
                    raw_len: raw,
                }
            })
            .collect();
        self.rt
            .block_on(send(s, &Msg::Accept { have }, t.io))
            .map_err(stop)?;
        let mut done = counted.values().fold(0u64, |a, b| a.saturating_add(*b));
        self.tell_progress(done, total);

        let mut buf = vec![0; PIECE];
        loop {
            match self
                .wait(recv(s, SMALL, t.idle, "chờ máy gửi"))
                .map_err(stop)?
            {
                Msg::Put { name, len, raw_len } => {
                    // Tên xấu, quá lớn, ổ đầy: máy đã ghép mà gửi vậy thì dừng hẳn.
                    let mut w = match sink.begin(&name, len) {
                        Ok(w) => w,
                        Err(e) => {
                            let nack = Msg::Nack {
                                name,
                                msg: e.to_string(),
                            };
                            let _ = self.rt.block_on(send(s, &nack, t.io));
                            return Err(Stop::Fatal(e));
                        }
                    };
                    // Lỗi mạng → chờ nối lại (`w` drop thì xóa file tạm). Lỗi ghi đĩa → đọc nốt
                    // phần còn lại (để máy gửi kịp đọc `nack`, không bị RST), `nack`, dừng hẳn.
                    let (disk_err, blake3) = self
                        .wait(async {
                            let mut disk_err = None;
                            let mut left = len;
                            while left > 0 {
                                let n = left.min(PIECE as u64) as usize;
                                timed(t.io, "nhận dữ liệu", s.read_exact(&mut buf[..n])).await?;
                                if disk_err.is_none() {
                                    disk_err = w.write(&buf[..n]).err();
                                }
                                left -= n as u64;
                            }
                            match recv(s, SMALL, t.io, "băm blob").await? {
                                Msg::Seal { blake3 } => Ok((disk_err, blake3)),
                                m => Err(unexpected(&m)),
                            }
                        })
                        .map_err(stop)?;
                    if let Some(e) = disk_err {
                        drop(w);
                        let nack = Msg::Nack {
                            name,
                            msg: e.to_string(),
                        };
                        let _ = self.rt.block_on(send(s, &nack, t.io));
                        return Err(Stop::Fatal(e));
                    }
                    // Số của máy gửi, chỉ dùng cho tiến độ: chặn trên ở cỡ khối.
                    let raw = if name.starts_with("chunks/") {
                        raw_len.min(tos_package::CHUNK_SIZE)
                    } else {
                        0
                    };
                    let reply = match sink.commit(w, &blake3, raw) {
                        Ok(()) => {
                            if counted.insert(name.clone(), raw).is_none() {
                                done = done.saturating_add(raw);
                                self.tell_progress(done, total);
                            }
                            Msg::Ack { name }
                        }
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => Msg::Nack {
                            name,
                            msg: e.to_string(),
                        },
                        Err(e) => {
                            let nack = Msg::Nack {
                                name,
                                msg: e.to_string(),
                            };
                            let _ = self.rt.block_on(send(s, &nack, t.io));
                            return Err(Stop::Fatal(e));
                        }
                    };
                    self.rt.block_on(send(s, &reply, t.io)).map_err(stop)?;
                }
                Msg::Finish => {
                    sink.finish().map_err(Stop::Fatal)?;
                    // `done` nghĩa là gói đủ và hợp lệ (ADR 0011 mục 2).
                    if let Err(msg) = sink.verify() {
                        let msg = proto::clip(&msg);
                        let reject = Msg::Reject { msg: msg.clone() };
                        let _ = self.rt.block_on(last_word(s, &reject, t.handshake));
                        return Err(Stop::Fatal(io::Error::new(io::ErrorKind::InvalidData, msg)));
                    }
                    if let Some(c) = &mut self.current {
                        c.done = true;
                    }
                    let _ = self.rt.block_on(send(s, &Msg::Done, t.io)); // bên kia có thể đã đóng
                    return Ok(sink.dir().to_path_buf());
                }
                m => return Err(stop(unexpected(&m))),
            }
        }
    }

    fn tell_progress(&mut self, done: u64, total: u64) {
        if let Some(f) = &mut self.progress {
            f(done.min(total), total);
        }
    }

    fn pair_timeouts(&self) -> Timeouts {
        #[cfg(test)]
        if let Some(confirm) = self.pair_confirm {
            return Timeouts {
                confirm,
                ..self.timeouts
            };
        }
        self.timeouts
    }

    /// Ghép đôi tới khi người dùng hai máy cùng đồng ý (đã nhận `agreed`).
    fn pair(
        &mut self,
        s: &mut server::TlsStream<TcpStream>,
        peer: &Fingerprint,
        ekm: &[u8; 32],
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), Stop> {
        let t = self.pair_timeouts();
        let nr = proto::random32().map_err(Stop::Fatal)?;
        let hello = Msg::Hello {
            version: proto::VERSION,
            commit: Some(*blake3::hash(&nr).as_bytes()),
        };
        self.rt
            .block_on(send(s, &hello, t.handshake))
            .map_err(stop)?;
        let ns = match self
            .wait(recv(s, SMALL, t.handshake, "nonce máy gửi"))
            .map_err(stop)?
        {
            Msg::Nonce { nonce } => nonce,
            m => return Err(stop(unexpected(&m))),
        };
        // Kết nối treo hoặc quét cổng chưa tới đây thì không tính; từ đây mọi lần hỏng đều tính.
        self.engaged = true;
        self.failures += 1;
        self.rt
            .block_on(send(s, &Msg::Reveal { nonce: nr }, t.handshake))
            .map_err(stop)?;
        let code = proto::pair_code(&self.id.fp, peer, ekm, &ns, &nr);
        // Luồng đọc chờ `agreed` trong lúc người dùng so mã: thấy ngay nếu máy gửi hủy, và không
        // đóng khi còn dữ liệu chưa đọc (Windows gửi RST, máy gửi mất thông điệp cuối).
        let (ok, next) = confirm_reading(
            &self.rt,
            &self.cancel,
            &mut self.events,
            s,
            t.confirm,
            &code,
            confirm,
            true,
        );
        if self.cancel.is_cancelled() {
            return Err(Stop::Fatal(Error::Cancelled.into()));
        }
        if !ok {
            // Như trước: tính một lần hỏng, chờ kết nối khác. Máy gửi nhận `PeerCancelled` ngay.
            let bye = cancel_msg(CODE_MISMATCH);
            let _ = self.rt.block_on(last_word(s, &bye, t.handshake));
            let e = Error::Rejected("người dùng máy nhận không đồng ý mã".into());
            return Err(stop(e.into()));
        }
        match next.map_err(stop)? {
            Msg::Agreed => Ok(()),
            m => Err(stop(unexpected(&m))),
        }
    }
}

/// `info` do chính máy này dựng không gửi được: lỗi của người gọi, dừng hẳn.
fn bad_info(why: String) -> Stop {
    Stop::Fatal(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("thông tin máy đích {why}"),
    ))
}

/// Quảng bá máy nhận qua mDNS tới khi drop.
pub struct Advert(mdns_sd::ServiceDaemon);

impl Drop for Advert {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}

/// `instance`: tên máy hiện cho người dùng (vd. tên máy tính); được làm sạch trước khi dùng.
pub fn advertise(instance: &str, port: u16) -> io::Result<Advert> {
    let (instance, host) = mdns_names(instance);
    let d = mdns_sd::ServiceDaemon::new().map_err(io::Error::other)?;
    let info = mdns_sd::ServiceInfo::new(
        MDNS_SERVICE,
        &instance,
        &format!("{host}.local."),
        "",
        port,
        None::<HashMap<String, String>>,
    )
    .map_err(io::Error::other)?
    .enable_addr_auto();
    d.register(info).map_err(io::Error::other)?;
    Ok(Advert(d))
}

/// (tên dịch vụ, tên host) mDNS từ tên hiển thị. Tên dịch vụ: bỏ ký tự điều khiển và `.`,
/// tối đa 63 byte (nhãn DNS). Tên host: chỉ chữ/số ASCII và `-` (chữ khác thành `-`), ≤ 63 byte.
fn mdns_names(display: &str) -> (String, String) {
    let mut instance = String::new();
    for c in display.chars().filter(|c| !c.is_control() && *c != '.') {
        if instance.len() + c.len_utf8() > 63 {
            break;
        }
        instance.push(c);
    }
    let host: String = instance
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    let host = host.trim_matches('-');
    let instance = instance.trim();
    if host.is_empty() || instance.is_empty() {
        return ("transfer-os".into(), "transfer-os".into());
    }
    (instance.into(), host.into())
}

#[derive(Debug, Clone)]
pub struct Peer {
    /// Tên đầy đủ mDNS (`<máy>._transfer-os._tcp.local.`).
    pub name: String,
    /// Địa chỉ nên thử trước đứng đầu (xem [`addr_rank`]).
    pub addrs: Vec<SocketAddr>,
}

/// Dò máy nhận trong `wait`. Nhập tay `host:cổng` luôn dùng được nếu mDNS bị chặn.
pub fn discover(wait: Duration) -> io::Result<Vec<Peer>> {
    discover_with(wait, &CancelHandle::new())
}

/// Như [`discover`], dừng sớm (trả `Error::Cancelled`) khi `cancel` bị hủy từ luồng khác.
pub fn discover_with(wait: Duration, cancel: &CancelHandle) -> io::Result<Vec<Peer>> {
    let d = mdns_sd::ServiceDaemon::new().map_err(io::Error::other)?;
    let rx = d.browse(MDNS_SERVICE).map_err(io::Error::other)?;
    let end = Instant::now() + wait;
    let mut found: Vec<Peer> = Vec::new();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || cancel.is_cancelled() {
            break;
        }
        let ev = match rx.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(ev) => ev,
            Err(_) if rx.is_disconnected() => break,
            Err(_) => continue,
        };
        if let mdns_sd::ServiceEvent::ServiceResolved(s) = ev {
            let mut addrs: Vec<SocketAddr> = s
                .addresses
                .iter()
                .map(|a| SocketAddr::new(a.to_ip_addr(), s.port))
                .filter(|a| addr_rank(a.ip()) < u8::MAX)
                .collect();
            addrs.sort_by_key(|a| addr_rank(a.ip()));
            found.retain(|p| p.name != s.fullname);
            found.push(Peer {
                name: s.fullname.clone(),
                addrs,
            });
        }
    }
    let _ = d.shutdown();
    if cancel.is_cancelled() {
        return Err(Error::Cancelled.into());
    }
    Ok(found)
}

/// Thứ tự thử địa chỉ: cáp USB/Thunderbolt nối thẳng thường không có DHCP nên tự lấy 169.254.x.x
/// → thử trước (người gọi dùng `Timeouts::connect` ngắn rồi thử địa chỉ sau). Nhận diện đúng loại
/// card cần `GetAdaptersAddresses` ở làn W. `u8::MAX` = bỏ (IPv6 link-local thiếu scope).
pub fn addr_rank(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(a) if a.is_loopback() || a.is_unspecified() => u8::MAX,
        IpAddr::V4(a) if a.is_link_local() => 0,
        IpAddr::V4(_) => 1,
        IpAddr::V6(a) if a.is_loopback() || a.is_unicast_link_local() => u8::MAX,
        IpAddr::V6(_) => 2,
    }
}
