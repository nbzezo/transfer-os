//! Spike P0-6: truyền thư mục giữa hai máy qua TLS tự ký, ghép đôi bằng mã 6 số, tiếp tục khi đứt.

mod pack;
mod proto;
mod recv;
mod send;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "xfer",
    about = "Spike P0-6: gửi/nhận thư mục qua mạng, có mã ghép đôi và tiếp tục khi đứt"
)]
enum Cmd {
    /// Gửi một thư mục tới máy nhận
    Send {
        dir: PathBuf,
        /// Địa chỉ máy nhận, dạng host:cổng
        #[arg(long)]
        to: String,
        #[command(flatten)]
        pair: proto::PairOpts,
        /// Chỉ để test: làm hỏng khối này sau khi băm
        #[arg(long, hide = true)]
        test_corrupt_chunk: Option<u32>,
    },
    /// Nhận vào thư mục; chờ tới khi nhận đủ (kể cả qua nhiều lần kết nối)
    Recv {
        outdir: PathBuf,
        #[arg(long, default_value_t = 7878)]
        port: u16,
        #[arg(long, default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        bind: IpAddr,
        /// Không quảng bá mDNS
        #[arg(long)]
        no_mdns: bool,
        #[command(flatten)]
        pair: proto::PairOpts,
    },
    /// Tìm máy nhận trong mạng LAN qua mDNS
    List {
        #[arg(long, default_value_t = 3)]
        secs: u64,
    },
}

fn list(secs: u64) -> anyhow::Result<()> {
    let d = mdns_sd::ServiceDaemon::new()?;
    let rx = d.browse(recv::MDNS_SERVICE)?;
    let end = Instant::now() + Duration::from_secs(secs);
    let mut found = 0;
    while let Ok(ev) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
        if let mdns_sd::ServiceEvent::ServiceResolved(s) = ev {
            for a in &s.addresses {
                println!(
                    "{}  {}",
                    SocketAddr::new(a.to_ip_addr(), s.port),
                    s.fullname
                );
                found += 1;
            }
        }
    }
    if found == 0 {
        eprintln!("Không thấy máy nhận nào. Nhập tay host:cổng vẫn được.");
    }
    let _ = d.shutdown();
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let r = match Cmd::parse() {
        Cmd::Send {
            dir,
            to,
            pair,
            test_corrupt_chunk,
        } => send::run(dir, to, pair, test_corrupt_chunk).await,
        Cmd::Recv {
            outdir,
            port,
            bind,
            no_mdns,
            pair,
        } => recv::run(outdir, bind, port, !no_mdns, pair).await,
        Cmd::List { secs } => list(secs),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Lỗi: {e:#}");
            ExitCode::FAILURE
        }
    }
}
