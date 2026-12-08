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
//!
//! Tường lửa (việc của agent): mở TCP vào cổng [`NetReceiver::local_addr`] và UDP 5353 (mDNS)
//! cho `tos-agent.exe` khi bắt đầu nhận, gỡ khi xong.

mod proto;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

use crate::file::{FileSink, check_package_id};
use crate::{Error, MAX_BLOB, PackageSink, check_blob_name};
use proto::{BIG, Fingerprint, Have, Identity, Msg, PIECE, SMALL, recv, send, timed, unexpected};

/// Sau chừng này lần ghép đôi hỏng (kể cả bên kia ngắt sau khi nhận nonce), dừng hẳn.
/// Kẻ giả máy nhận có thể ngắt mọi lần mã không trùng ý nó (ADR 0004 §2): không tự thử lại ngầm.
pub const MAX_PAIR_FAILURES: u32 = 3;
pub const DEFAULT_PORT: u16 = 47820;
pub const MDNS_SERVICE: &str = "_transfer-os._tcp.local.";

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

/// Phía gửi: giữ chứng chỉ, vân tay máy nhận đã ghim và số lần ghép hỏng qua các lần kết nối lại.
pub struct NetSender {
    id: Identity,
    pin: Option<Fingerprint>,
    failures: u32,
    pub timeouts: Timeouts,
}

impl NetSender {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            id: Identity::new()?,
            pin: None,
            failures: 0,
            timeouts: Timeouts::default(),
        })
    }

    /// Đã ghép đôi: các lần `connect` sau chỉ nhận đúng máy nhận này, không hỏi mã.
    pub fn is_paired(&self) -> bool {
        self.pin.is_some()
    }

    /// Kết nối (lần đầu: ghép đôi, `confirm(mã)` = người dùng máy này thấy đúng mã trên máy kia).
    /// Mất kết nối giữa chừng: gọi lại `connect` rồi bỏ qua blob mà `has` báo đã có.
    pub fn connect(
        &mut self,
        addr: SocketAddr,
        package_id: &str,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<NetSink> {
        check_package_id(package_id)?;
        if self.pin.is_none() && self.failures >= MAX_PAIR_FAILURES {
            return Err(Error::PairingLimit(self.failures).into());
        }
        let t = self.timeouts;
        let rt = runtime()?;
        let tls = TlsConnector::from(self.id.client_config()?);
        let mut s = rt.block_on(async {
            let tcp = timed(t.connect, "kết nối", TcpStream::connect(addr)).await?;
            tune(&tcp)?;
            timed(
                t.handshake,
                "bắt tay TLS",
                tls.connect(proto::server_name(), tcp),
            )
            .await
        })?;
        let conn = s.get_ref().1;
        let peer = proto::peer_fp(conn.peer_certificates())?;
        if self.pin.is_some_and(|p| p != peer) {
            return Err(Error::PeerChanged.into());
        }
        let ekm = proto::exporter(conn)?;
        let commit = match rt.block_on(recv(&mut s, SMALL, t.handshake, "lời chào"))? {
            Msg::Hello { version, commit } if version == proto::VERSION => commit,
            Msg::Hello { version, .. } => {
                return Err(
                    Error::Protocol(format!("khác phiên bản giao thức ({version})")).into(),
                );
            }
            Msg::Reject { msg } => return Err(proto::remote_reject(&msg)),
            m => return Err(unexpected(&m)),
        };
        match (self.pin, commit) {
            (Some(_), None) => {}
            // Máy nhận chưa ghim (vd. đứt trước blob đầu tiên): ghép lại, người dùng so mã lần nữa.
            // Chứng chỉ máy nhận đã được kiểm khớp vân tay ghim ở trên.
            (_, Some(commit)) => {
                if self.failures >= MAX_PAIR_FAILURES {
                    return Err(Error::PairingLimit(self.failures).into());
                }
                // Từ khi gửi nonce, mọi kết cục không phải ghép xong = một lần thất bại.
                self.failures += 1;
                let ns = proto::random32()?;
                let nr = rt.block_on(async {
                    send(&mut s, &Msg::Nonce { nonce: ns }, t.handshake).await?;
                    match recv(&mut s, SMALL, t.handshake, "mở cam kết").await? {
                        Msg::Reveal { nonce } => Ok(nonce),
                        m => Err(unexpected(&m)),
                    }
                })?;
                if blake3::hash(&nr).as_bytes() != &commit {
                    return Err(Error::Protocol("máy nhận không giữ đúng cam kết".into()).into());
                }
                let code = proto::pair_code(&self.id.fp, &peer, &ekm, &ns, &nr);
                if !confirm(&code) {
                    return Err(Error::Rejected("bạn chưa đồng ý mã".into()).into());
                }
            }
            (None, None) => {
                return Err(Error::Rejected(
                    "máy nhận coi máy này đã ghép đôi nhưng máy này thì chưa;                      hãy bắt đầu lại ở cả hai máy để ghép đôi lại"
                        .into(),
                )
                .into());
            }
        }
        let wait = if commit.is_none() { t.io } else { t.confirm };
        let have = rt.block_on(async {
            let open = Msg::Open {
                package_id: package_id.into(),
            };
            send(&mut s, &open, t.handshake).await?;
            match recv(&mut s, BIG, wait, "máy nhận đồng ý").await? {
                Msg::Accept { have } => Ok(have),
                Msg::Reject { msg } => Err(proto::remote_reject(&msg)),
                m => Err(unexpected(&m)),
            }
        })?;
        if commit.is_some() {
            self.failures = 0; // giới hạn là số lần hỏng liên tiếp
        }
        self.pin = Some(peer);
        Ok(NetSink {
            rt,
            s,
            have: have.into_iter().map(|h| (h.name, h.blake3)).collect(),
            t,
        })
    }
}

/// Một kết nối đã ghép tới máy nhận, gắn với một `package_id`.
pub struct NetSink {
    rt: Runtime,
    s: client::TlsStream<TcpStream>,
    /// Blob máy nhận đã có (tên → băm), từ `accept` và các `put` thành công.
    have: HashMap<String, String>,
    t: Timeouts,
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
        let (t, s) = (self.t, &mut self.s);
        let put = Msg::Put {
            name: name.into(),
            len: data.len() as u64,
        };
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
            match recv(s, SMALL, t.io, "máy nhận xác nhận blob").await? {
                Msg::Ack { name: n } if n == name => Ok(blake3),
                Msg::Nack { msg, .. } => Err(Error::Remote(proto::clip(&msg)).into()),
                m => Err(unexpected(&m)),
            }
        })?;
        self.have.insert(name.into(), hash);
        Ok(())
    }

    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        check_blob_name(name)?;
        Ok(self
            .have
            .get(name)
            .is_some_and(|h| h.eq_ignore_ascii_case(blake3)))
    }

    fn finish(&mut self) -> io::Result<()> {
        let (t, s) = (self.t, &mut self.s);
        self.rt.block_on(async {
            send(s, &Msg::Finish, t.io).await?;
            match recv(s, SMALL, t.io, "máy nhận kết thúc").await? {
                Msg::Done => Ok(()),
                m => Err(unexpected(&m)),
            }
        })
    }
}

/// Phía nhận: nghe một cổng, phục vụ lần lượt từng kết nối tới khi máy gửi `finish`.
pub struct NetReceiver {
    id: Identity,
    rt: Runtime,
    listener: tokio::net::TcpListener,
    pin: Option<Fingerprint>,
    package_id: Option<String>,
    failures: u32,
    pub timeouts: Timeouts,
}

/// Kết cục một phiên: lỗi mạng/ghép đôi thì chờ kết nối khác; lỗi đĩa, dữ liệu xấu thì dừng hẳn.
enum Stop {
    Retry,
    Fatal(io::Error),
}

impl NetReceiver {
    /// `0.0.0.0:DEFAULT_PORT` cho LAN; cổng 0 = để hệ điều hành chọn (test).
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let rt = runtime()?;
        let listener = rt.block_on(tokio::net::TcpListener::bind(addr))?;
        Ok(Self {
            id: Identity::new()?,
            rt,
            listener,
            pin: None,
            package_id: None,
            failures: 0,
            timeouts: Timeouts::default(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Nhận vào `<root>/<package_id>/` (qua [`FileSink`]); trả thư mục gói khi máy gửi `finish`.
    /// `confirm(mã)` chỉ được gọi ở lần ghép đôi; các lần nối lại sau khi đứt thì không.
    pub fn serve(
        &mut self,
        root: &Path,
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<PathBuf> {
        let acceptor = TlsAcceptor::from(self.id.server_config()?);
        loop {
            if self.pin.is_none() && self.failures >= MAX_PAIR_FAILURES {
                return Err(Error::PairingLimit(self.failures).into());
            }
            let (tcp, _) = self.rt.block_on(self.listener.accept())?;
            match self.session(&acceptor, tcp, root, confirm) {
                Ok(dir) => return Ok(dir),
                Err(Stop::Fatal(e)) => return Err(e),
                // shortcut: lỗi phiên bị bỏ qua im lặng, nên báo cho GUI khi lõi có kênh sự kiện.
                Err(Stop::Retry) => {}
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
        let retry = |_| Stop::Retry;
        let mut s = self
            .rt
            .block_on(async {
                tune(&tcp)?;
                timed(t.handshake, "bắt tay TLS", acceptor.accept(tcp)).await
            })
            .map_err(retry)?;
        let conn = s.get_ref().1;
        let peer = proto::peer_fp(conn.peer_certificates()).map_err(retry)?;
        let ekm = proto::exporter(conn).map_err(retry)?;

        let package_id = match self.pin {
            Some(pin) if pin != peer => {
                let msg = "máy nhận đang chờ một máy gửi khác".into();
                let _ = self
                    .rt
                    .block_on(send(&mut s, &Msg::Reject { msg }, t.handshake));
                return Err(Stop::Retry);
            }
            Some(_) => {
                let id = self
                    .rt
                    .block_on(async {
                        let hello = Msg::Hello {
                            version: proto::VERSION,
                            commit: None,
                        };
                        send(&mut s, &hello, t.handshake).await?;
                        match recv(&mut s, SMALL, t.handshake, "mở gói").await? {
                            Msg::Open { package_id } => Ok(package_id),
                            m => Err(unexpected(&m)),
                        }
                    })
                    .map_err(retry)?;
                if !self
                    .package_id
                    .as_ref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(&id))
                {
                    let msg = "máy nhận đang nhận một gói khác".into();
                    let _ = self
                        .rt
                        .block_on(send(&mut s, &Msg::Reject { msg }, t.handshake));
                    return Err(Stop::Retry);
                }
                id
            }
            None => self.pair(&mut s, &peer, &ekm, confirm).map_err(retry)?,
        };
        // Ghim máy gửi khi blob đầu tiên (hoặc `finish`) xong, không phải ngay sau khi ghép: nếu
        // `accept` thất lạc, máy gửi chưa ghim sẽ đòi ghép lại và máy nhận phải chịu ghép lại.
        let mut pin_now = self.pin.is_none().then(|| (peer, package_id.clone()));

        // Chỉ sau khi hai bên đồng ý mới tạo thư mục, ghi gì đó.
        let mut sink = FileSink::create(root, &package_id).map_err(Stop::Fatal)?;
        let have = sink
            .have()
            .map(|(n, h)| Have {
                name: n.into(),
                blake3: h.into(),
            })
            .collect();
        self.rt
            .block_on(send(&mut s, &Msg::Accept { have }, t.io))
            .map_err(retry)?;

        let mut buf = vec![0; PIECE];
        loop {
            match self
                .rt
                .block_on(recv(&mut s, SMALL, t.idle, "chờ máy gửi"))
                .map_err(retry)?
            {
                Msg::Put { name, len } => {
                    // Tên xấu, quá lớn, ổ đầy: máy đã ghép mà gửi vậy thì dừng hẳn.
                    let mut w = match sink.begin(&name, len) {
                        Ok(w) => w,
                        Err(e) => {
                            let nack = Msg::Nack {
                                name,
                                msg: e.to_string(),
                            };
                            let _ = self.rt.block_on(send(&mut s, &nack, t.io));
                            return Err(Stop::Fatal(e));
                        }
                    };
                    // Lỗi mạng → chờ nối lại (`w` drop thì xóa file tạm). Lỗi ghi đĩa → đọc nốt
                    // phần còn lại (để máy gửi kịp đọc `nack`, không bị RST), `nack`, dừng hẳn.
                    let (disk_err, blake3) = self
                        .rt
                        .block_on(async {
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
                            match recv(&mut s, SMALL, t.io, "băm blob").await? {
                                Msg::Seal { blake3 } => Ok((disk_err, blake3)),
                                m => Err(unexpected(&m)),
                            }
                        })
                        .map_err(retry)?;
                    if let Some(e) = disk_err {
                        drop(w);
                        let nack = Msg::Nack {
                            name,
                            msg: e.to_string(),
                        };
                        let _ = self.rt.block_on(send(&mut s, &nack, t.io));
                        return Err(Stop::Fatal(e));
                    }
                    let reply = match sink.commit(w, &blake3) {
                        Ok(()) => {
                            if let Some((p, id)) = pin_now.take() {
                                self.pin_sender(p, id);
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
                            let _ = self.rt.block_on(send(&mut s, &nack, t.io));
                            return Err(Stop::Fatal(e));
                        }
                    };
                    self.rt
                        .block_on(send(&mut s, &reply, t.io))
                        .map_err(retry)?;
                }
                Msg::Finish => {
                    sink.finish().map_err(Stop::Fatal)?;
                    if let Some((p, id)) = pin_now.take() {
                        self.pin_sender(p, id);
                    }
                    let _ = self.rt.block_on(send(&mut s, &Msg::Done, t.io)); // bên kia có thể đã đóng
                    return Ok(sink.dir().to_path_buf());
                }
                _ => return Err(Stop::Retry),
            }
        }
    }

    fn pin_sender(&mut self, peer: Fingerprint, package_id: String) {
        self.pin = Some(peer);
        self.package_id = Some(package_id);
        self.failures = 0; // giới hạn là số lần hỏng liên tiếp
    }

    /// Ghép đôi, trả `package_id` máy gửi mở. Phiên gọi ghim máy gửi sau blob đầu tiên.
    fn pair(
        &mut self,
        s: &mut server::TlsStream<TcpStream>,
        peer: &Fingerprint,
        ekm: &[u8; 32],
        confirm: &mut dyn FnMut(&str) -> bool,
    ) -> io::Result<String> {
        let t = self.timeouts;
        let nr = proto::random32()?;
        let ns = self.rt.block_on(async {
            let hello = Msg::Hello {
                version: proto::VERSION,
                commit: Some(*blake3::hash(&nr).as_bytes()),
            };
            send(s, &hello, t.handshake).await?;
            match recv(s, SMALL, t.handshake, "nonce máy gửi").await? {
                Msg::Nonce { nonce } => Ok(nonce),
                m => Err(unexpected(&m)),
            }
        })?;
        // Kết nối treo hoặc quét cổng chưa tới đây thì không tính; từ đây mọi lần hỏng đều tính.
        self.failures += 1;
        self.rt
            .block_on(send(s, &Msg::Reveal { nonce: nr }, t.handshake))?;
        let code = proto::pair_code(&self.id.fp, peer, ekm, &ns, &nr);
        let ok = confirm(&code);
        // Đọc câu trả lời của máy gửi trước khi đáp: đóng khi còn dữ liệu chưa đọc thì Windows gửi
        // RST và máy gửi không kịp đọc `reject`. Máy gửi từ chối thì nó đóng → lỗi ở đây.
        let id = match self
            .rt
            .block_on(recv(s, SMALL, t.confirm, "máy gửi đồng ý"))?
        {
            Msg::Open { package_id } => package_id,
            m => return Err(unexpected(&m)),
        };
        if !ok {
            let msg = "người dùng máy nhận không đồng ý mã".to_string();
            let _ = self
                .rt
                .block_on(send(s, &Msg::Reject { msg: msg.clone() }, t.handshake));
            return Err(Error::Rejected(msg).into());
        }
        check_package_id(&id)?;
        Ok(id)
    }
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
    let d = mdns_sd::ServiceDaemon::new().map_err(io::Error::other)?;
    let rx = d.browse(MDNS_SERVICE).map_err(io::Error::other)?;
    let end = Instant::now() + wait;
    let mut found: Vec<Peer> = Vec::new();
    while let Ok(ev) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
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
