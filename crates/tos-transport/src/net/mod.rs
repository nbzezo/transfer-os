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
//! - **Gói nền** (giao thức 4, ADR 0016 mục 6, 7): `info` mang danh sách gói gửi trước dùng làm nền được trên
//!   kết nối đó (chỉ khi máy gửi đã được ghép bằng mã 6 số). Sau `info`, máy gửi `fetch{package_id, name}`
//!   (sau `agreed`: kết nối vừa so mã, hoặc nối lại máy đã ghim trong lần chạy này) lấy `manifest.json`/
//!   `index.json` của gói nền: `put` + dữ liệu + `seal`, hoặc `fetch_nack{reason}` (lý do cố định). Rồi
//!   `open{.., base}`; máy nhận không cho gói nền đó thì `reject_base{reason}`.
//! - **Từ chối `open` theo mã gói** (giao thức 4, ADR 0016 mục 5): gói cùng mã trên máy nhận đang áp, đã áp
//!   hoặc đang làm nền của một lần nhận dở ([`NetReceiver::set_open_check`]) → `reject_open{reason}` (lý do
//!   cố định) rồi cắt kết nối, trước khi ghi byte nào vào thư mục gói.
//! - **Dọn khối thừa** (giao thức 4, ADR 0015 mục 7): khi bên gọi đã bật ([`NetSink::enable_prune`]; máy nhận
//!   chưa đặt [`NetReceiver::set_prune_check`] thì từ chối), `NetSink::prune` gửi `prune` (không mang dữ liệu) sau
//!   `put(index.json)`, trước `put(manifest.json)`; máy nhận dọn theo `index.json` đã kiểm băm trong kết nối
//!   này, chỉ trong thư mục của gói đó, trả `pruned`, hoặc `prune_nack{reason}` rồi cắt kết nối. Không thông
//!   điệp nào mang mật khẩu hay khóa.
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

use tos_package::{INDEX, MANIFEST, MAX_METADATA_BLOB, PackageIndex};

use crate::file::{FileSink, check_package_id};
use crate::{Error, MAX_BLOB, PackageSink, check_blob_name, raw_len_of};
pub use control::{CancelHandle, EventKind, SessionEvent, space_check};
use control::{Events, is_cancelled, is_peer_cancel, report, until};
use proto::{
    BIG, Fingerprint, Have, Identity, Msg, PIECE, SMALL, cancel_msg, last_word, recv, send, timed,
    unexpected,
};
pub use proto::{BaseCandidate, FetchRefusal, OpenRefusal, PruneRefusal};

/// Sau chừng này lần ghép đôi hỏng (kể cả bên kia ngắt sau khi nhận nonce), dừng hẳn.
/// Kẻ giả máy nhận có thể ngắt mọi lần mã không trùng ý nó (ADR 0004 §2): không tự thử lại ngầm.
pub const MAX_PAIR_FAILURES: u32 = 3;
pub const DEFAULT_PORT: u16 = 47820;
pub const MDNS_SERVICE: &str = "_transfer-os._tcp.local.";
/// Số gói nền tối đa trong một `info` (ADR 0016 mục 6).
pub const MAX_BASE_CANDIDATES: usize = 16;
/// Số `fetch` tối đa trên một kết nối; quá thì máy nhận cắt kết nối.
pub const MAX_FETCHES: u32 = 32;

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
            Ok((info, bases, by_code)) => {
                if !bases.is_empty() {
                    let ids: Vec<&str> = bases.iter().map(|b| b.package_id.as_str()).collect();
                    tracing::info!(packages = ?ids, "base candidates");
                }
                Ok(PairedLink {
                    rt,
                    s,
                    info,
                    bases,
                    t,
                    cancel: self.cancel.clone(),
                    broken: false,
                    by_code,
                })
            }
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
    ) -> io::Result<(Vec<u8>, Vec<BaseCandidate>, bool)> {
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
                let (info, bases) = recv_info(rt, &cancel, s, t.handshake)?;
                return Ok((info, bases, false));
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
        let (info, bases) = recv_info(rt, &cancel, s, t.confirm)?;
        self.failures = 0; // giới hạn là số lần hỏng liên tiếp
        self.pin = Some(peer);
        Ok((info, bases, true))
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
) -> io::Result<(Vec<u8>, Vec<BaseCandidate>)> {
    match block(rt, cancel, recv(s, SMALL, wait, "thông tin máy nhận"))? {
        Msg::Info { target, bases } => {
            let bases = check_bases(bases).map_err(|why| Error::Protocol(why.into()))?;
            Ok((target.0.into_bytes(), bases))
        }
        Msg::Reject { msg } => Err(proto::remote_reject(&msg)),
        m => Err(unexpected(&m)),
    }
}

/// Danh sách gói nền của `info` (hai phía cùng luật): tối đa [`MAX_BASE_CANDIDATES`], mã gói hợp lệ, không
/// trùng (không phân biệt hoa thường). Tên máy nguồn được làm sạch để hiện.
fn check_bases(bases: Vec<BaseCandidate>) -> Result<Vec<BaseCandidate>, &'static str> {
    if bases.len() > MAX_BASE_CANDIDATES {
        return Err("quá nhiều gói nền");
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(bases.len());
    for b in bases {
        if check_package_id(&b.package_id).is_err() {
            return Err("mã gói nền không hợp lệ");
        }
        if !seen.insert(b.package_id.to_ascii_lowercase()) {
            return Err("trùng gói nền");
        }
        out.push(BaseCandidate {
            source_hostname: proto::clip(&b.source_hostname),
            ..b
        });
    }
    Ok(out)
}

/// `name` là blob `fetch` lấy được: chỉ `manifest.json`, `index.json` (không lấy khối, ADR 0016 mục 6).
fn fetchable(name: &str) -> bool {
    name == MANIFEST || name == INDEX
}

fn listed(bases: &[BaseCandidate], package_id: &str) -> bool {
    bases
        .iter()
        .any(|b| b.package_id.eq_ignore_ascii_case(package_id))
}

/// Kết nối đã ghép đôi, chưa mở gói. Máy nhận chờ `open` tới `Timeouts::idle` (người dùng máy này
/// đang quét, chọn).
pub struct PairedLink {
    rt: Runtime,
    s: client::TlsStream<TcpStream>,
    info: Vec<u8>,
    bases: Vec<BaseCandidate>,
    t: Timeouts,
    cancel: CancelHandle,
    /// Một `fetch` dừng giữa chừng (lỗi mạng, hủy, sai giao thức): không biết đã đọc tới đâu trong luồng,
    /// kết nối không dùng tiếp được (gọi lại `pair`).
    broken: bool,
    by_code: bool,
}

impl PairedLink {
    /// `info` máy nhận gửi (JSON do agent máy đích dựng), chuyển nguyên, chưa kiểm.
    pub fn target_info(&self) -> &[u8] {
        &self.info
    }

    /// Gói gửi trước máy nhận cho dùng làm nền trên kết nối này (ADR 0016 mục 6). Rỗng khi máy nhận không
    /// có gói nào, hoặc máy gửi chưa được ghép bằng mã 6 số với máy nhận này.
    pub fn base_candidates(&self) -> &[BaseCandidate] {
        &self.bases
    }

    /// Kết nối này vừa so mã 6 số (`false`: nối lại máy đã ghim trong lần chạy này, tức đã so mã ở một kết
    /// nối trước). Cả hai đều `fetch`, `open`, `prune` được (ADR 0016 mục 6).
    pub fn paired_by_code(&self) -> bool {
        self.by_code
    }

    /// Lấy `manifest.json` hoặc `index.json` của gói nền `package_id` (byte đúng như máy nhận lưu: gói mã
    /// hóa vẫn là bản mã), gọi được nhiều lần trước `open`; đứt giữa chừng thì `pair` lại (nối lại máy đã ghim)
    /// rồi `fetch` lại. Máy nhận từ chối → `Error::BaseRefused(lý do)` (gói
    /// không có trong [`Self::base_candidates`], gói gửi trước chưa mã hóa, đã áp...), kết nối vẫn dùng
    /// tiếp được. Lỗi khác (mạng, hủy, máy nhận gửi sai): kết nối hỏng, gọi lại `pair`.
    pub fn fetch(&mut self, package_id: &str, name: &str) -> io::Result<Vec<u8>> {
        if !fetchable(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("chỉ lấy được {MANIFEST} hoặc {INDEX} của gói nền"),
            ));
        }
        check_package_id(package_id)?;
        self.usable()?;
        self.broken = true; // tới khi có một trả lời trọn vẹn
        let t = self.t;
        let req = Msg::Fetch {
            package_id: package_id.into(),
            name: name.into(),
        };
        let (rt, s, cancel) = (&self.rt, &mut self.s, &self.cancel);
        let r = rt.block_on(send(s, &req, t.io)).and_then(|()| {
            block(rt, cancel, async {
                match recv(s, SMALL, t.io, "máy nhận trả gói nền").await? {
                    Msg::Put {
                        name: n,
                        len,
                        raw_len,
                    } => {
                        if n != name || raw_len != 0 {
                            return Err(Error::Protocol("trả sai blob của gói nền".into()).into());
                        }
                        if len > MAX_METADATA_BLOB as u64 {
                            let why = format!("blob {name} của gói nền quá lớn: {len} byte");
                            return Err(Error::Protocol(why).into());
                        }
                        // Cỡ do máy kia khai: lớn dần theo dữ liệu thật tới, không cấp phát trước.
                        let mut data = Vec::new();
                        let mut buf = vec![0; PIECE.min(len as usize)];
                        let mut h = blake3::Hasher::new();
                        let mut left = len;
                        while left > 0 {
                            let n = left.min(PIECE as u64) as usize;
                            timed(t.io, "nhận dữ liệu", s.read_exact(&mut buf[..n])).await?;
                            h.update(&buf[..n]);
                            data.extend_from_slice(&buf[..n]);
                            left -= n as u64;
                        }
                        match recv(s, SMALL, t.io, "băm blob").await? {
                            Msg::Seal { blake3 }
                                if blake3.eq_ignore_ascii_case(h.finalize().to_hex().as_str()) =>
                            {
                                Ok(Ok(data))
                            }
                            Msg::Seal { .. } => Err(Error::HashMismatch(name.into()).into()),
                            m => Err(unexpected(&m)),
                        }
                    }
                    Msg::FetchNack { name: n, reason } if n == name => Ok(Err(reason)),
                    m => Err(unexpected(&m)),
                }
            })
        });
        match r {
            Ok(Ok(data)) => {
                self.broken = false;
                tracing::info!(package = %package_id, bytes = data.len(), "base blob fetched");
                Ok(data)
            }
            Ok(Err(reason)) => {
                self.broken = false;
                tracing::info!(package = %package_id, ?reason, "base blob refused");
                Err(Error::BaseRefused(reason).into())
            }
            Err(e) => {
                if is_cancelled(&e) {
                    let bye = cancel_msg(USER_CANCELLED);
                    let _ = self.rt.block_on(last_word(&mut self.s, &bye, t.handshake));
                }
                Err(e)
            }
        }
    }

    fn usable(&self) -> io::Result<()> {
        if self.broken {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kết nối đã dừng giữa chừng khi lấy gói nền; hãy kết nối lại",
            ));
        }
        Ok(())
    }

    /// Gửi `open`; sink dùng cho `write_package`. `total_bytes`: tổng byte dữ liệu gốc (tiến độ và kiểm
    /// chỗ trống). Máy nhận từ chối (vd. không đủ chỗ) → `Error::Rejected` với lời của máy nhận; gói cùng mã
    /// trên máy nhận đang áp, đã áp hay đang làm nền → `Error::OpenRefused(lý do)` (ADR 0016 mục 5).
    pub fn open(self, package_id: &str, total_bytes: u64) -> io::Result<NetSink> {
        self.open_core(package_id, total_bytes, total_bytes, None)
    }

    /// `open` cho gói tăng dần trên gói nền `base` (ADR 0016 mục 7): `total_bytes` = byte gốc phải truyền
    /// (tiến độ; đoạn mượn không tính), `apply_bytes` = byte gốc sẽ ghi khi áp (kiểm chỗ trống),
    /// `total_bytes ≤ apply_bytes`. `base` phải có trong [`Self::base_candidates`] (không thì
    /// `Error::BaseRefused(NotListed)` mà không gửi gì); máy nhận từ chối gói nền → `Error::BaseRefused`.
    pub fn open_incremental(
        self,
        package_id: &str,
        base: &str,
        total_bytes: u64,
        apply_bytes: u64,
    ) -> io::Result<NetSink> {
        check_package_id(package_id)?;
        if !listed(&self.bases, base) {
            return Err(Error::BaseRefused(FetchRefusal::NotListed).into());
        }
        if base.eq_ignore_ascii_case(package_id) || total_bytes > apply_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gói tăng dần không hợp lệ (trùng mã gói nền, hoặc byte phải truyền lớn hơn byte sẽ áp)",
            ));
        }
        self.open_core(package_id, total_bytes, apply_bytes, Some(base))
    }

    fn open_core(
        mut self,
        package_id: &str,
        total_bytes: u64,
        apply_bytes: u64,
        base: Option<&str>,
    ) -> io::Result<NetSink> {
        check_package_id(package_id)?;
        self.usable()?;
        let t = self.t;
        let r = if self.cancel.is_cancelled() {
            Err(Error::Cancelled.into())
        } else {
            let open = Msg::Open {
                package_id: package_id.into(),
                total_bytes,
                apply_bytes,
                base: base.map(Into::into),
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
            Ok(Msg::RejectBase { reason }) if base.is_some() => {
                return Err(Error::BaseRefused(reason).into());
            }
            Ok(Msg::RejectOpen { reason }) => return Err(Error::OpenRefused(reason).into()),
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
            prune: false,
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
    /// [`NetSink::enable_prune`]: gửi `prune` lên dây; chưa bật thì `prune` trả `Unsupported` tại máy.
    prune: bool,
}

impl NetSink {
    /// Tiến độ `(done_bytes, total_bytes)` theo byte gốc: blob máy nhận đã có (khi `has` báo có) và
    /// blob vừa gửi xong. Gọi sau mỗi lần thay đổi; người gọi tự giãn nhịp phát.
    pub fn on_progress(&mut self, f: impl FnMut(u64, u64) + Send + 'static) {
        self.progress = Some(Box::new(f));
    }

    /// Cho `prune` đi qua mạng (ADR 0015 mục 7). Chưa bật: `prune` trả `Unsupported` ngay tại máy, không gửi gì
    /// lên dây, như trước giao thức 4 (writer bỏ qua với gói rõ, báo lỗi với gói mã hóa). Chỉ bật khi máy nhận
    /// chắc chắn đã đặt [`NetReceiver::set_prune_check`] (cùng bản phát hành): máy nhận chưa đặt thì từ chối
    /// `prune` và cắt kết nối. P6-1b bật cùng lúc với đặt `prune_check` thật ở agent và CLI.
    pub fn enable_prune(&mut self) {
        self.prune = true;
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

    /// Nhờ máy nhận dọn khối thừa của lần ghi trước (ADR 0015 mục 7): gửi `prune` (không mang dữ liệu; máy nhận
    /// dọn theo `index.json` nó đã nhận và kiểm băm trong kết nối này) rồi chờ trả lời. Máy nhận từ chối →
    /// `Error::PruneRefused`, kết nối đã đóng.
    fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> {
        if !self.prune {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kết nối mạng này chưa dọn được khối cũ còn sót từ lần ghi trước",
            ));
        }
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }
        self.rt
            .block_on(send(&mut self.s, &Msg::Prune, self.t.io))?;
        match self.reply("máy nhận dọn khối cũ")? {
            Msg::Pruned => {}
            Msg::PruneNack { reason } => return Err(Error::PruneRefused(reason).into()),
            Msg::Reject { msg } => return Err(Error::Remote(proto::clip(&msg)).into()),
            m => return Err(unexpected(&m)),
        }
        let kept: HashSet<String> = keep
            .chunks
            .iter()
            .map(|c| tos_package::chunk_name(c.n))
            .collect();
        self.have
            .retain(|n, _| !n.starts_with("chunks/") || kept.contains(n));
        Ok(())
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
type InfoFn = Box<dyn FnMut(&InfoContext) -> TargetReply + Send>;
type FetchFn = Box<dyn FnMut(&FetchRequest<'_>) -> Result<Vec<u8>, FetchRefusal> + Send>;
type BaseCheck = Box<dyn FnMut(&str) -> Result<(), FetchRefusal> + Send>;
type PruneCheck = Box<dyn FnMut(&str) -> Result<(), PruneRefusal> + Send>;
type OpenCheck = Box<dyn FnMut(&str) -> Result<(), OpenRefusal> + Send>;

/// Ngữ cảnh của kết nối khi máy nhận dựng `info` (ADR 0016 mục 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InfoContext {
    /// Kết nối này vừa ghép bằng mã 6 số (người dùng hai máy vừa so mã). `false`: máy gửi đã ghim nối lại.
    pub paired_by_code: bool,
}

/// `info` gửi cho máy gửi: JSON do agent dựng (chuyển nguyên) và danh sách gói có thể làm nền.
#[derive(Clone, Debug, Default)]
pub struct TargetReply {
    pub target: Vec<u8>,
    /// Chỉ gói nhận qua mạng, mã hóa, không tăng dần, đủ, chưa áp (agent lọc; ADR 0016 mục 6, phương án B). Máy
    /// nhận chưa mở khóa thì không biết gói có `presync` không: máy gửi kiểm sau khi tự giải mã manifest. Kết nối nối
    /// lại chỉ nhận phần đã cho ở lần ghép bằng mã gần nhất (transport tự lọc).
    pub bases: Vec<BaseCandidate>,
}

/// Một `fetch` của máy gửi (sau khi kết nối đã ghép bằng mã).
#[derive(Clone, Copy, Debug)]
pub struct FetchRequest<'a> {
    pub package_id: &'a str,
    /// `manifest.json` hoặc `index.json`.
    pub name: &'a str,
    /// Gói có trong danh sách `info` vừa gửi. `false`: transport không bao giờ gửi byte; hàm chỉ cho lý do
    /// (ví dụ gói rõ → `NotEncrypted`), trả `Ok` thì thành `NotListed`.
    pub listed: bool,
}

/// Gói máy nhận đang nhận (hoặc vừa nhận xong).
struct Current {
    id: String,
    done: bool,
    base: Option<String>,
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
    fetch: Option<FetchFn>,
    base_check: Option<BaseCheck>,
    prune_check: Option<PruneCheck>,
    open_check: Option<OpenCheck>,
    /// Gói nền đã cho ở lần ghép bằng mã gần nhất (với máy đã ghim): kết nối nối lại chỉ được dùng các gói
    /// này (ADR 0016 mục 6: nối lại máy đã ghim vẫn dùng được cho kết nối đã ghép bằng mã).
    grants: Vec<String>,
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

/// `index.json` của gói `id` trên đĩa, đúng bản đã kiểm băm `hash` trong kết nối này và thuộc gói này.
fn read_checked_index(root: &Path, id: &str, hash: &str) -> Result<PackageIndex, PruneRefusal> {
    let bytes = crate::FileSource::open(root, id)
        .and_then(|mut src| crate::PackageSource::get(&mut src, INDEX))
        .map_err(|_| PruneRefusal::BadIndex)?;
    if !blake3::hash(&bytes).to_hex().eq_ignore_ascii_case(hash) {
        return Err(PruneRefusal::BadIndex);
    }
    match serde_json::from_slice::<PackageIndex>(&bytes) {
        Ok(index) if index.package_id.eq_ignore_ascii_case(id) => Ok(index),
        _ => Err(PruneRefusal::BadIndex),
    }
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
            fetch: None,
            base_check: None,
            prune_check: None,
            open_check: None,
            grants: Vec::new(),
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

    /// Kiểm chỗ trống khi máy gửi mở một gói mới (`open.apply_bytes`, byte sẽ ghi khi áp): `Err(lời)` thì
    /// từ chối gói đó bằng `lời` và `serve` dừng với `StorageFull`. Gói đang nhận dở thì không kiểm lại.
    /// Quy tắc gợi ý: [`space_check`].
    pub fn set_space_check(&mut self, f: impl FnMut(u64) -> Result<(), String> + Send + 'static) {
        self.space = Some(Box::new(f));
    }

    /// `info` gửi cho máy gửi mỗi lần ghép đôi hoặc nối lại (JSON, ví dụ chỗ trống máy đích; ADR 0011
    /// mục 3), tối đa một khung nhỏ (64 KB). Không đặt thì gửi `{}`. Không có gói nền; cần gói nền thì dùng
    /// [`Self::set_target_info`].
    pub fn set_info(&mut self, mut f: impl FnMut() -> Vec<u8> + Send + 'static) {
        self.set_target_info(move |_| TargetReply {
            target: f(),
            bases: Vec::new(),
        });
    }

    /// Như [`Self::set_info`], hàm nhận ngữ cảnh kết nối và trả cả danh sách gói nền (ADR 0016 mục 6).
    /// Transport tự ép: kết nối nối lại (`paired_by_code == false`) chỉ nhận các gói đã cho ở lần ghép bằng
    /// mã gần nhất. Danh sách sai (quá [`MAX_BASE_CANDIDATES`], mã gói xấu, trùng) là lỗi của bên gọi:
    /// `serve` dừng với `InvalidInput`.
    pub fn set_target_info(&mut self, f: impl FnMut(&InfoContext) -> TargetReply + Send + 'static) {
        self.info = Some(Box::new(f));
    }

    /// Đọc `manifest.json`/`index.json` của gói nền cho `fetch` (ADR 0016 mục 6). Chỉ được gọi trên kết nối
    /// vừa ghép bằng mã. Hàm chạy trên luồng của `serve` (hủy không ngắt được một lần đọc đang chạy): nên
    /// đọc bằng [`crate::FileSource`] (chặn ở `MAX_METADATA_BLOB` theo cỡ file trước khi cấp phát).
    /// Không đặt: mọi `fetch` bị từ chối. Log của máy nhận chỉ ghi mã gói và số byte.
    pub fn set_fetch(
        &mut self,
        f: impl FnMut(&FetchRequest<'_>) -> Result<Vec<u8>, FetchRefusal> + Send + 'static,
    ) {
        self.fetch = Some(Box::new(f));
    }

    /// Kiểm lại gói nền lúc máy gửi `open` gói tăng dần (sau khi đã có trong danh sách của kết nối): ví dụ
    /// gói nền vừa chuyển sang đang áp. `Err(lý do)` → `reject_base`.
    pub fn set_base_check(
        &mut self,
        f: impl FnMut(&str) -> Result<(), FetchRefusal> + Send + 'static,
    ) {
        self.base_check = Some(Box::new(f));
    }

    /// Kiểm gói đang nhận trước khi dọn khối thừa theo `prune` của máy gửi (ADR 0015 mục 7): `Err(Applied)` khi
    /// gói đang hoặc đã áp, `Err(InUseAsBase)` khi gói đang là gói nền của một lần nhận khác (theo `state.json`
    /// của agent). Từ chối → `prune_nack`, cắt kết nối. Không đặt: mọi `prune` bị từ chối (`NotReady`).
    pub fn set_prune_check(
        &mut self,
        f: impl FnMut(&str) -> Result<(), PruneRefusal> + Send + 'static,
    ) {
        self.prune_check = Some(Box::new(f));
    }

    /// Kiểm mã gói máy gửi `open`, trước khi đụng thư mục gói hay nhận khối (ADR 0016 mục 5): `Err(Applying)`
    /// khi gói cùng mã đang áp, `Err(Applied)` khi đã áp (hoặc không chắc là chưa áp), `Err(InUseAsBase)` khi
    /// gói đang là gói nền của một lần nhận dở (theo `state.json` của agent). Từ chối → `reject_open` (lý do
    /// cố định), cắt kết nối; thư mục gói không đổi. Không đặt: nhận mọi `open` qua các kiểm khác (như trước).
    pub fn set_open_check(
        &mut self,
        f: impl FnMut(&str) -> Result<(), OpenRefusal> + Send + 'static,
    ) {
        self.open_check = Some(Box::new(f));
    }

    /// Gói nền của gói `serve` vừa trả (`open.base`), `None` nếu gói thường. Gói mã hóa: `done` mới chỉ là
    /// "đủ blob" (`ReceivedUnverified`); bên gọi mở khóa với gói nền này và kiểm `manifest.base` khớp trước
    /// khi áp.
    pub fn received_base(&self) -> Option<&str> {
        self.current
            .as_ref()
            .filter(|c| c.done)
            .and_then(|c| c.base.as_deref())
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

        // Kết nối này đi qua so mã 6 số (ghép mới, hoặc máy đã ghim xin ghép lại).
        let mut paired_by_code = true;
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
                    Msg::Agreed => paired_by_code = false,
                    // Máy gửi mất `info` lần trước nên chưa ghim máy này: ghép lại (hỏi mã lại),
                    // chỉ với đúng vân tay đã ghim.
                    Msg::Repair => self.pair(s, &peer, &ekm, confirm)?,
                    m => return Err(stop(unexpected(&m))),
                }
            }
            None => self.pair(s, &peer, &ekm, confirm)?,
        }

        // Hai bên đã đồng ý (hoặc là máy đã ghim): gửi `info`, ghim máy gửi.
        let ctx = InfoContext { paired_by_code };
        let reply = match &mut self.info {
            Some(f) => f(&ctx),
            None => TargetReply {
                target: b"{}".to_vec(),
                bases: Vec::new(),
            },
        };
        let mut bases = check_bases(reply.bases).map_err(|why| bad_info(format!("có {why}")))?;
        if paired_by_code {
            self.grants = bases.iter().map(|b| b.package_id.clone()).collect();
        } else {
            bases.retain(|b| {
                self.grants
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(&b.package_id))
            });
        }
        let info = String::from_utf8(reply.target)
            .map(|t| Msg::Info {
                target: proto::Opaque(t),
                bases: bases.clone(),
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
        if !bases.is_empty() {
            let ids: Vec<&str> = bases.iter().map(|b| b.package_id.as_str()).collect();
            tracing::info!(packages = ?ids, "base candidates sent");
        }

        // Đã xác thực: chờ lâu (người dùng máy gửi đang quét, chọn, lấy gói nền).
        let mut fetches = 0u32;
        let open = loop {
            match self
                .wait(recv(s, SMALL, t.idle, "máy gửi mở gói"))
                .map_err(stop)?
            {
                Msg::Fetch { package_id, name } => {
                    // Đã qua `agreed` (vừa so mã, hoặc nối lại máy đã ghim trong lần chạy này: ghim chỉ ở RAM nên
                    // đã so mã; ADR 0016 mục 6). `fetch` trước `agreed` bị cắt ở bước bắt tay. Trần số lần, tên
                    // blob: sai là máy gửi sai giao thức → cắt kết nối. Gói không cho → `fetch_nack` lý do cố định.
                    fetches += 1;
                    if fetches > MAX_FETCHES {
                        return Err(stop(
                            Error::Protocol(format!("quá {MAX_FETCHES} lần lấy gói nền")).into(),
                        ));
                    }
                    if !fetchable(&name) {
                        return Err(stop(
                            Error::Protocol(
                                "lấy blob không phải manifest/index của gói nền".into(),
                            )
                            .into(),
                        ));
                    }
                    self.serve_fetch(s, &bases, &package_id, &name)?;
                }
                Msg::Open {
                    package_id,
                    total_bytes,
                    apply_bytes,
                    base,
                } => break (package_id, total_bytes, apply_bytes, base),
                m => return Err(stop(unexpected(&m))),
            }
        };
        let (id, total, apply, base) = open;
        // Mọi kiểm của `open` chạy trước khi đụng gói dở hay đĩa.
        check_package_id(&id).map_err(stop)?;
        let numbers_ok = total <= apply && (base.is_some() || total == apply);
        if !numbers_ok {
            return Err(stop(
                Error::Protocol("số byte trong open không hợp lệ".into()).into(),
            ));
        }
        if listed(&bases, &id) {
            // Ghi vào thư mục của một gói gửi trước: không bao giờ.
            return Err(stop(
                Error::Protocol("mã gói trùng một gói gửi trước".into()).into(),
            ));
        }
        if let Some(b) = &base
            && (check_package_id(b).is_err() || b.eq_ignore_ascii_case(&id))
        {
            return Err(stop(Error::Protocol("gói nền không hợp lệ".into()).into()));
        }
        // Gói cùng mã trên máy này không được ghi đè (đang áp, đã áp, đang làm nền): từ chối trước mọi ghi.
        if let Some(Err(reason)) = self.open_check.as_mut().map(|f| f(&id)) {
            tracing::info!(package = %id, ?reason, "package open refused");
            let _ = self
                .rt
                .block_on(last_word(s, &Msg::RejectOpen { reason }, t.handshake));
            return Err(Stop::Retry(EventKind::OpenRefused(reason)));
        }
        if let Some(b) = &base {
            let verdict = if listed(&bases, b) {
                match &mut self.base_check {
                    Some(f) => f(b),
                    None => Ok(()),
                }
            } else {
                Err(FetchRefusal::NotListed)
            };
            if let Err(reason) = verdict {
                tracing::info!(package = %id, base = %b, ?reason, "incremental package refused");
                let _ = self
                    .rt
                    .block_on(last_word(s, &Msg::RejectBase { reason }, t.handshake));
                return Err(Stop::Retry(EventKind::BaseRefused(reason)));
            }
        }
        self.receive(s, root, &id, total, apply, base)
    }

    /// Trả một `fetch` đã qua kiểm kết nối, trần và tên blob.
    fn serve_fetch(
        &mut self,
        s: &mut server::TlsStream<TcpStream>,
        bases: &[BaseCandidate],
        package_id: &str,
        name: &str,
    ) -> Result<(), Stop> {
        let t = self.timeouts;
        let on_list = listed(bases, package_id);
        let req = FetchRequest {
            package_id,
            name,
            listed: on_list,
        };
        let got = match &mut self.fetch {
            Some(f) => f(&req),
            None if on_list => Err(FetchRefusal::Unreadable),
            None => Err(FetchRefusal::NotListed),
        };
        let got = match got {
            Ok(_) if !on_list => Err(FetchRefusal::NotListed),
            Ok(b) if b.len() > MAX_METADATA_BLOB => Err(FetchRefusal::Unreadable),
            r => r,
        };
        match got {
            Ok(data) => {
                let put = Msg::Put {
                    name: name.into(),
                    len: data.len() as u64,
                    raw_len: 0,
                };
                self.rt
                    .block_on(async {
                        send(s, &put, t.io).await?;
                        let blake3 = proto::write_data(s, &data, t.io).await?;
                        send(s, &Msg::Seal { blake3 }, t.io).await
                    })
                    .map_err(stop)?;
                tracing::info!(package = %package_id, bytes = data.len(), "base blob served");
            }
            Err(reason) => {
                let nack = Msg::FetchNack {
                    name: name.into(),
                    reason,
                };
                self.rt.block_on(send(s, &nack, t.io)).map_err(stop)?;
                // Mã gói từ máy kia chỉ ghi log khi có trong danh sách (đã kiểm dạng).
                if on_list {
                    tracing::info!(package = %package_id, ?reason, "base blob refused");
                } else {
                    tracing::info!(?reason, "base blob refused");
                }
            }
        }
        Ok(())
    }

    /// Nhận gói `id` sau `open` (đã kiểm). `total`: byte phải truyền (tiến độ); `apply`: byte sẽ áp
    /// (kiểm chỗ trống); `base`: gói nền đã được cho trên kết nối này.
    fn receive(
        &mut self,
        s: &mut server::TlsStream<TcpStream>,
        root: &Path,
        id: &str,
        total: u64,
        apply: u64,
        base: Option<String>,
    ) -> Result<PathBuf, Stop> {
        let t = self.timeouts;
        let same = self.current.as_ref().is_some_and(|c| {
            c.id.eq_ignore_ascii_case(id)
                && match (&c.base, &base) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    _ => false,
                }
        });
        if !same {
            // Gói mới: kiểm chỗ trống; gói đang nhận dở bị thay thì xóa.
            if let Some(check) = self.space.as_mut()
                && let Err(msg) = check(apply)
            {
                // Như bản 2: dừng hẳn (agent, CLI hiện coi đây là kết cục). Chờ tiếp để máy gửi
                // chọn bớt là việc của làn C khi nối `PairedLink`.
                let msg = proto::clip(&msg);
                let reject = Msg::Reject { msg: msg.clone() };
                let _ = self.rt.block_on(last_word(s, &reject, t.handshake));
                return Err(Stop::Fatal(io::Error::new(io::ErrorKind::StorageFull, msg)));
            }
            // Gói dở bị thay (kể cả cùng mã mà khác gói nền: blob dở không dùng lại được) thì xóa; không bao
            // giờ xóa gói nền của gói đang nhận.
            let is_base = |old: &str| base.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(old));
            if let Some(old) = self.current.take()
                && !old.done
                && !is_base(&old.id)
                && let Ok(dir) = crate::file::package_dir(root, &old.id)
            {
                let _ = fs::remove_dir_all(dir);
            }
        }

        let mut sink = FileSink::create(root, id).map_err(Stop::Fatal)?;
        self.current = Some(Current {
            id: id.into(),
            done: false,
            base: base.clone(),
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

        // `prune` (ADR 0015 mục 7): theo `index.json` đã kiểm băm trong kết nối này, trước `manifest.json`, một
        // lần cho mỗi index.
        let mut index_hash: Option<String> = None;
        let mut pruned: Option<String> = None;
        let mut manifest_seen = false;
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
                            if name.eq_ignore_ascii_case(INDEX) {
                                index_hash = Some(blake3);
                            } else if name.eq_ignore_ascii_case(MANIFEST) {
                                manifest_seen = true;
                            }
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
                Msg::Prune => {
                    let verdict = match (&index_hash, &pruned) {
                        (None, _) => Err(PruneRefusal::NoIndex),
                        (Some(h), Some(p)) if h == p => Err(PruneRefusal::Repeated),
                        _ if manifest_seen => Err(PruneRefusal::ManifestFirst),
                        (Some(_), _) => match &mut self.prune_check {
                            Some(f) => f(id),
                            None => Err(PruneRefusal::NotReady),
                        },
                    };
                    let index = verdict.and_then(|()| {
                        read_checked_index(root, id, index_hash.as_deref().unwrap_or_default())
                    });
                    let index = match index {
                        Ok(index) => index,
                        Err(reason) => {
                            tracing::info!(package = %id, ?reason, "prune refused");
                            let nack = Msg::PruneNack { reason };
                            let _ = self.rt.block_on(last_word(s, &nack, t.handshake));
                            return Err(Stop::Retry(EventKind::PruneRefused(reason)));
                        }
                    };
                    // Chỉ trong thư mục của gói này (`sink`); khối mượn nằm ở gói nền, không bao giờ bị đụng.
                    let (files, bytes) = match sink.prune_counted(&index) {
                        Ok(n) => n,
                        Err(e) => {
                            let reject = Msg::Reject {
                                msg: proto::clip(&e.to_string()),
                            };
                            let _ = self.rt.block_on(last_word(s, &reject, t.handshake));
                            return Err(Stop::Fatal(e));
                        }
                    };
                    tracing::info!(package = %id, files, bytes, "stale blobs pruned");
                    pruned = index_hash.clone();
                    self.rt
                        .block_on(send(s, &Msg::Pruned, t.io))
                        .map_err(stop)?;
                }
                Msg::Finish => {
                    sink.finish().map_err(Stop::Fatal)?;
                    // `done` nghĩa là gói đủ và hợp lệ (ADR 0011 mục 2); gói tăng dần kiểm cả khối mượn.
                    let checked = match &base {
                        None => sink.verify(),
                        Some(b) => crate::file::package_dir(root, b)
                            .map_err(|e| e.to_string())
                            .and_then(|dir| sink.verify_with_base(&dir).map_err(|e| e.to_string())),
                    };
                    if let Err(msg) = checked {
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
