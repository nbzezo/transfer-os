//! Đo NetTransport giữa 2 máy thật (tồn đọng T0-1). Dựng: `cargo build --release --example netbench`.
//!
//! Máy nhận: `netbench recv D:\tos-bench [cổng]`   (quảng bá mDNS)
//! Máy gửi:  `netbench list` rồi `netbench send <ip:cổng> [MB, mặc định 10240]`

use std::io::{self, BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use tos_transport::net::{self, DEFAULT_PORT};
use tos_transport::{NetReceiver, NetSender, PackageSink};

fn ask(code: &str) -> bool {
    eprint!(
        "Mã ghép đôi: {} {}. Máy bên kia hiện đúng mã này? Gõ y để đồng ý: ",
        &code[..3],
        &code[3..]
    );
    let _ = io::stderr().flush();
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s).is_ok() && s.trim().eq_ignore_ascii_case("y")
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["recv", dir, ref rest @ ..] => {
            let port = rest
                .first()
                .map_or(Ok(DEFAULT_PORT), |p| p.parse())
                .map_err(io::Error::other)?;
            let mut r = NetReceiver::bind((Ipv4Addr::UNSPECIFIED, port).into())?;
            let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "tos".into());
            let _ad = net::advertise(&host, port)
                .inspect_err(|e| eprintln!("Không quảng bá mDNS được ({e}); nhập tay ip:cổng."));
            eprintln!("Đang chờ máy gửi ở cổng {port} ...");
            let out = r.serve(Path::new(dir), &mut ask)?;
            eprintln!("Xong, đã nhận vào {}", out.display());
        }
        ["send", to, ref rest @ ..] => {
            let to: SocketAddr = to.parse().map_err(io::Error::other)?;
            let mb: u64 = rest
                .first()
                .map_or(Ok(10240), |m| m.parse())
                .map_err(io::Error::other)?;
            let chunk = tos_package::CHUNK_SIZE as usize;
            // Không nén được (đo tốc độ dây); 4 byte đầu = số khối để mỗi khối một băm.
            let mut data = vec![0; chunk];
            blake3::Hasher::new()
                .update(b"netbench")
                .finalize_xof()
                .fill(&mut data);
            let n = mb.div_ceil(64) as u32;
            let mut snd = NetSender::new()?;
            let mut sink = snd.connect(to, "netbench", &mut ask)?;
            // Chỉ tính thời gian put/finish (gồm chờ máy nhận fsync), không tính chuẩn bị dữ liệu.
            let mut secs = 0.0;
            let mut sent = 0;
            for i in 0..n {
                let name = tos_package::chunk_name(i);
                data[..4].copy_from_slice(&i.to_le_bytes());
                if sink.has(&name, blake3::hash(&data).to_hex().as_str())? {
                    continue;
                }
                let t0 = Instant::now();
                sink.put(&name, &data)?;
                secs += t0.elapsed().as_secs_f64();
                sent += 1;
                eprint!("\r{}/{n} khối", i + 1);
            }
            let t0 = Instant::now();
            sink.finish()?;
            secs += t0.elapsed().as_secs_f64();
            let mb = f64::from(sent) * chunk as f64 / 1_048_576.0;
            println!(
                "\n@stats sent={sent} skipped={} mb={mb:.0} secs={secs:.2} mbps={:.1}",
                n - sent,
                mb / secs
            );
        }
        ["list"] => {
            for p in net::discover(Duration::from_secs(3))? {
                println!("{}  {:?}", p.name, p.addrs);
            }
        }
        _ => eprintln!("dùng: netbench recv <thư mục> [cổng] | send <ip:cổng> [MB] | list"),
    }
    Ok(())
}
