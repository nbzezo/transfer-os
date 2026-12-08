use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Result, anyhow, bail};
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::pack::{self, CHUNK, ChunkRec, FileStream, Index, ZSTD_LEVEL};
use crate::proto::{self, BIG, Msg, PairOpts, SMALL};

enum Item {
    Chunk(ChunkRec, Vec<u8>),
    Skip(u64),
    Done(Index),
}

pub async fn run(dir: PathBuf, to: String, pair: PairOpts, corrupt: Option<u32>) -> Result<()> {
    let d = dir.clone();
    let files = tokio::task::spawn_blocking(move || pack::walk(&d)).await??;
    let total: u64 = files.iter().map(|f| f.size).sum();
    eprintln!("Có {} file, {:.1} MB cần gửi.", files.len(), mb(total));

    let (cert, key) = proto::new_identity()?;
    let tls = TlsConnector::from(proto::client_config(cert.clone(), key)?);
    let tcp = TcpStream::connect(&to).await?;
    tcp.set_nodelay(true)?;
    let mut s = tls.connect(ServerName::try_from("xfer")?, tcp).await?;
    let peer = proto::peer_cert(s.get_ref().1.peer_certificates())?;
    let code = proto::pair_as_sender(&mut s, &cert, &peer).await?;
    // Máy gửi cũng phải xác nhận: dữ liệu rời máy này, sai máy nhận là lộ dữ liệu.
    if !proto::confirm(&code, &pair).await? {
        bail!("Bạn chưa đồng ý ghép đôi, không gửi gì.");
    }
    eprintln!("Đang chờ máy nhận đồng ý...");
    let have: BTreeMap<u32, ChunkRec> = match proto::recv(&mut s, BIG).await? {
        Msg::Accept { have } => have.into_iter().map(|c| (c.id, c)).collect(),
        Msg::Reject => bail!("Máy nhận đã từ chối ghép đôi."),
        m => bail!("thông điệp không mong đợi: {m:?}"),
    };

    let (tx, mut rx) = mpsc::channel(2);
    let producer = tokio::task::spawn_blocking(move || produce(dir, files, have, corrupt, tx));

    let t0 = Instant::now();
    let mut last = t0;
    let (mut sent, mut skipped, mut sent_bytes, mut done_bytes, mut wire) = (0u32, 0u32, 0, 0, 0);
    let mut send_secs = 0.0;
    while let Some(item) = rx.recv().await {
        match item {
            Item::Chunk(c, z) => {
                proto::write_frame(&mut s, &serde_json::to_vec(&Msg::Chunk(c.clone()))?).await?;
                proto::write_frame(&mut s, &z).await?;
                s.flush().await?;
                sent += 1;
                sent_bytes += c.raw_len;
                done_bytes += c.raw_len;
                wire += z.len() as u64;
            }
            Item::Skip(n) => {
                skipped += 1;
                done_bytes += n;
            }
            Item::Done(idx) => {
                proto::send(&mut s, &Msg::Index(idx)).await?;
                send_secs = t0.elapsed().as_secs_f64();
            }
        }
        if last.elapsed().as_secs() >= 1 {
            last = Instant::now();
            let rate = mb(sent_bytes) / t0.elapsed().as_secs_f64();
            let eta = mb(total - done_bytes) / rate.max(0.1);
            eprintln!(
                "Đã xong {:.0}/{:.0} MB ({:.0}%), {rate:.1} MB/s, còn khoảng {eta:.0} giây",
                mb(done_bytes),
                mb(total),
                100.0 * done_bytes as f64 / total.max(1) as f64
            );
        }
    }
    producer.await??;
    match proto::recv(&mut s, SMALL).await? {
        Msg::Done { ok: true, .. } => {}
        Msg::Done { ok: false, msg } => bail!("Máy nhận báo lỗi: {msg}"),
        m => bail!("thông điệp không mong đợi: {m:?}"),
    }
    let all = t0.elapsed().as_secs_f64();
    let rate = mb(sent_bytes) / send_secs.max(1e-9);
    println!(
        "@stats sent={sent} skipped={skipped} sent_mb={:.1} wire_mb={:.1} send_secs={send_secs:.2} total_secs={all:.2} mbps={rate:.1}",
        mb(sent_bytes),
        mb(wire)
    );
    eprintln!(
        "Xong: gửi {sent} khối, bỏ qua {skipped} khối đã có; {:.1} MB trong {send_secs:.1} giây = {rate:.1} MB/s (sau nén {:.1} MB). Máy nhận đã kiểm băm mọi file.",
        mb(sent_bytes),
        mb(wire)
    );
    Ok(())
}

fn mb(b: u64) -> f64 {
    b as f64 / 1_048_576.0
}

/// Luồng đọc+băm+nén chạy riêng để song song với mã hóa TLS và gửi mạng.
fn produce(
    root: PathBuf,
    files: Vec<pack::FileRec>,
    have: BTreeMap<u32, ChunkRec>,
    corrupt: Option<u32>,
    tx: mpsc::Sender<Item>,
) -> Result<()> {
    let mut stream = FileStream::new(root, files);
    let mut buf = Vec::with_capacity(CHUNK);
    let mut zstd = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
    // Nén đa luồng: một lõi không đủ nhanh cho dữ liệu khó nén; chừa lõi cho TLS và đọc đĩa.
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get() / 2)
        .max(1);
    zstd.set_parameter(zstd::zstd_safe::CParameter::NbWorkers(workers as u32))?;
    let mut chunks = Vec::new();
    for id in 0u32.. {
        stream.fill(&mut buf, CHUNK)?;
        if buf.is_empty() {
            break;
        }
        let c = ChunkRec {
            id,
            hash: blake3::hash(&buf).to_hex().to_string(),
            raw_len: buf.len() as u64,
        };
        // Khối máy nhận đã kiểm băm (cùng id, cùng băm) thì không gửi lại.
        let item = if have.get(&id) == Some(&c) {
            Item::Skip(c.raw_len)
        } else {
            if corrupt == Some(id) {
                buf[0] ^= 1; // chỉ để test: làm hỏng dữ liệu sau khi đã băm
            }
            Item::Chunk(c.clone(), zstd.compress(&buf)?)
        };
        chunks.push(c);
        if tx.blocking_send(item).is_err() {
            return Ok(()); // phía gửi mạng đã dừng; lỗi được báo ở đó
        }
    }
    let idx = Index {
        chunk_size: CHUNK as u64,
        chunks,
        files: stream.into_files(),
    };
    tx.blocking_send(Item::Done(idx))
        .map_err(|_| anyhow!("phía gửi mạng đã dừng"))
}
