use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use crate::pack::{self, CHUNK, ChunkRec, Index};
use crate::proto::{self, BIG, Msg, PairOpts};

pub const MDNS_SERVICE: &str = "_xfer._tcp.local.";

enum Outcome {
    Done,
    Rejected,
}

pub async fn run(out: PathBuf, bind: IpAddr, port: u16, mdns: bool, pair: PairOpts) -> Result<()> {
    let (cert, key) = proto::new_identity()?;
    let acceptor = TlsAcceptor::from(proto::server_config(cert.clone(), key)?);
    let listener = TcpListener::bind((bind, port)).await?;
    let addr = listener.local_addr()?;
    println!("@listen {addr}");
    eprintln!("Đang chờ máy gửi kết nối tới cổng {} ...", addr.port());
    let _mdns = mdns
        .then(|| advertise(addr.port()))
        .transpose()
        .unwrap_or_else(|e| {
            eprintln!("Không quảng bá mDNS được ({e:#}); vẫn nhập tay host:cổng được.");
            None
        });
    loop {
        let (tcp, peer) = listener.accept().await?;
        match session(tcp, &acceptor, &cert, &out, &pair).await {
            Ok(Outcome::Done) => return Ok(()),
            Ok(Outcome::Rejected) => bail!("Đã từ chối ghép đôi với {peer}, không nhận dữ liệu."),
            Err(e) => {
                eprintln!("Phiên với {peer} dừng: {e:#}. Chờ máy gửi kết nối lại để tiếp tục...")
            }
        }
    }
}

fn advertise(port: u16) -> Result<mdns_sd::ServiceDaemon> {
    let d = mdns_sd::ServiceDaemon::new()?;
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "xfer".into());
    let info = mdns_sd::ServiceInfo::new(
        MDNS_SERVICE,
        &host,
        &format!("{host}.local."),
        "",
        port,
        None::<std::collections::HashMap<String, String>>,
    )?
    .enable_addr_auto();
    d.register(info)?;
    Ok(d)
}

async fn session(
    tcp: TcpStream,
    acceptor: &TlsAcceptor,
    cert: &[u8],
    out: &Path,
    pair: &PairOpts,
) -> Result<Outcome> {
    tcp.set_nodelay(true)?;
    let mut s = acceptor.accept(tcp).await?;
    let peer = proto::peer_cert(s.get_ref().1.peer_certificates())?;
    let code = proto::pair_as_receiver(&mut s, cert, &peer).await?;
    if !proto::confirm(&code, pair).await? {
        proto::send(&mut s, &Msg::Reject).await?;
        return Ok(Outcome::Rejected);
    }
    // Chỉ sau khi đồng ý mới tạo thư mục / ghi gì đó.
    std::fs::create_dir_all(out.join("chunks"))?;
    let have = pack::load_received(out)?.into_values().collect();
    proto::send(&mut s, &Msg::Accept { have }).await?;

    let (tx, rx) = mpsc::channel(2);
    let o = out.to_path_buf();
    let writer = tokio::task::spawn_blocking(move || write_chunks(&o, rx));
    let got = recv_chunks(&mut s, tx).await;
    let written = writer.await?; // lỗi bộ ghi (vd. sai băm) quan trọng hơn lỗi mạng nó gây ra
    let result = match (written, got) {
        (Err(e), _) | (Ok(_), Err(e)) => Err(e),
        (Ok(n), Ok(idx)) => {
            eprintln!("Phiên này nhận {n} khối. Đang giải gói và kiểm băm...");
            let o = out.to_path_buf();
            tokio::task::spawn_blocking(move || pack::finish(&o, &idx)).await?
        }
    };
    let msg = result
        .as_ref()
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_default();
    let _ = proto::send(
        &mut s,
        &Msg::Done {
            ok: result.is_ok(),
            msg,
        },
    )
    .await; // bên kia có thể đã đóng
    result?;
    eprintln!(
        "Xong: mọi file đã nhận và khớp băm, nằm trong {}",
        out.join("files").display()
    );
    Ok(Outcome::Done)
}

async fn recv_chunks<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    tx: mpsc::Sender<(ChunkRec, Vec<u8>)>,
) -> Result<Index> {
    let max = zstd::zstd_safe::compress_bound(CHUNK);
    loop {
        match proto::recv(s, BIG).await? {
            Msg::Chunk(c) => {
                let data = proto::read_frame(s, max).await?;
                tx.send((c, data))
                    .await
                    .map_err(|_| anyhow!("bộ ghi khối đã dừng"))?;
            }
            Msg::Index(idx) => return Ok(idx),
            m => bail!("thông điệp không mong đợi: {m:?}"),
        }
    }
}

/// Kiểm băm rồi mới ghi; chạy trên luồng riêng để song song với nhận mạng.
fn write_chunks(out: &Path, mut rx: mpsc::Receiver<(ChunkRec, Vec<u8>)>) -> Result<u32> {
    let mut log = pack::open_log(out)?;
    let mut n = 0;
    while let Some((c, zst)) = rx.blocking_recv() {
        pack::store_chunk(out, &mut log, &c, &zst)?;
        n += 1;
    }
    Ok(n)
}
