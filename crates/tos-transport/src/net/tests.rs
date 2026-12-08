use std::fs;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use tokio::io::AsyncWriteExt;

use super::*;
use crate::{FileSource, PackageSource};

fn quick() -> Timeouts {
    Timeouts {
        connect: Duration::from_secs(2),
        handshake: Duration::from_secs(5),
        confirm: Duration::from_secs(10),
        io: Duration::from_secs(10),
        idle: Duration::from_secs(30),
    }
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tos-transport-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn hash(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}

type Codes = Arc<Mutex<Vec<String>>>;

/// Máy nhận chạy ở luồng riêng; ghi lại mọi mã nó được hỏi.
fn receiver(
    root: &Path,
    accept: bool,
    t: Timeouts,
) -> (SocketAddr, Codes, JoinHandle<io::Result<PathBuf>>) {
    let mut r = NetReceiver::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    r.timeouts = t;
    let addr = r.local_addr().unwrap();
    let codes = Codes::default();
    let (c, root) = (codes.clone(), root.to_path_buf());
    let h = std::thread::spawn(move || {
        r.serve(&root, &mut |code| {
            c.lock().unwrap().push(code.into());
            accept
        })
    });
    (addr, codes, h)
}

fn sender() -> NetSender {
    let mut s = NetSender::new().unwrap();
    s.timeouts = quick();
    s
}

fn no_prompt(_: &str) -> bool {
    panic!("đã ghim chứng chỉ thì không được hỏi mã lại")
}

fn kind(r: io::Result<impl Sized>) -> io::ErrorKind {
    r.err().expect("phải lỗi").kind()
}

/// Gửi `put` với tên/băm tùy ý, bỏ qua kiểm tra phía gửi (giả máy gửi xấu hoặc đứt giữa blob).
/// Gửi đủ dữ liệu thì gửi kèm `seal`.
fn raw_put(sink: &mut NetSink, name: &str, blake3: &str, data: &[u8], send_bytes: usize) {
    let (t, s) = (sink.t, &mut sink.s);
    let put = Msg::Put {
        name: name.into(),
        len: data.len() as u64,
    };
    sink.rt.block_on(async {
        send(s, &put, t.io).await.unwrap();
        s.write_all(&data[..send_bytes]).await.unwrap();
        s.flush().await.unwrap();
        if send_bytes == data.len() {
            let seal = Msg::Seal {
                blake3: blake3.into(),
            };
            send(s, &seal, t.io).await.unwrap();
        }
    });
}

#[test]
fn roundtrip_and_resume_without_resending() {
    let root = tmpdir("net-rt");
    let (addr, rcodes, h) = receiver(&root, true, quick());
    let mut snd = sender();
    let mut scodes = vec![];
    let blobs: Vec<(String, Vec<u8>)> = (0..4u8)
        .map(|i| (tos_package::chunk_name(i.into()), vec![i; 3 << 20]))
        .chain([("manifest.json".into(), b"{}".to_vec())])
        .collect();

    let mut sink = snd
        .connect(addr, "goi-net", &mut |c| {
            scodes.push(c.to_string());
            true
        })
        .unwrap();
    assert_eq!(scodes, *rcodes.lock().unwrap(), "hai máy phải hiện cùng mã");
    for (n, d) in &blobs[..2] {
        assert!(!sink.has(n, &hash(d)).unwrap());
        sink.put(n, d).unwrap();
        assert!(sink.has(n, &hash(d)).unwrap());
    }
    drop(sink); // đứt giữa hai blob

    // Nối lại: không hỏi mã, biết 2 blob đã có. Lần này đứt giữa blob thứ 3.
    let mut sink = snd.connect(addr, "goi-net", &mut no_prompt).unwrap();
    assert!(
        blobs[..2]
            .iter()
            .all(|(n, d)| sink.has(n, &hash(d)).unwrap())
    );
    let (n, d) = &blobs[2];
    raw_put(&mut sink, n, &hash(d), d, d.len() / 2);
    drop(sink);

    let mut sink = snd.connect(addr, "goi-net", &mut no_prompt).unwrap();
    for (n, d) in &blobs {
        if !sink.has(n, &hash(d)).unwrap() {
            sink.put(n, d).unwrap();
        }
    }
    sink.finish().unwrap();
    let dir = h.join().unwrap().unwrap();
    assert_eq!(dir, root.join("goi-net"));
    assert_eq!(rcodes.lock().unwrap().len(), 1);

    // Mỗi blob được ghi nhận đúng một lần: không blob đã kiểm nào bị gửi lại.
    let log = fs::read_to_string(dir.join(crate::file::RECEIVED_LOG)).unwrap();
    let mut names: Vec<&str> = log.lines().map(|l| l.split('"').nth(3).unwrap()).collect();
    names.sort();
    let mut want: Vec<&str> = blobs.iter().map(|(n, _)| n.as_str()).collect();
    want.sort();
    assert_eq!(names, want);

    let mut src = FileSource::open(&root, "goi-net").unwrap();
    for (n, d) in &blobs {
        assert_eq!(&src.get(n).unwrap(), d);
    }
}

#[test]
fn rejected_code_writes_nothing_and_attempts_are_limited() {
    let root = tmpdir("net-reject");
    // Người dùng máy nhận thấy mã sai → từ chối.
    let (addr, codes, h) = receiver(&root, false, quick());
    let mut snd = sender();
    for _ in 0..MAX_PAIR_FAILURES {
        let e = snd.connect(addr, "p", &mut |_| true).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    }
    assert_eq!(codes.lock().unwrap().len(), MAX_PAIR_FAILURES as usize);
    let e = h.join().unwrap().unwrap_err();
    assert!(e.to_string().contains("thất bại 3 lần"), "{e}");
    // Máy gửi cũng dừng hẳn, không thử ngầm thêm.
    let e = snd.connect(addr, "p", &mut |_| true).err().unwrap();
    assert!(e.to_string().contains("thất bại 3 lần"), "{e}");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0, "không được ghi gì");

    // Người dùng máy gửi từ chối → máy nhận không nhận gì, cũng tính một lần hỏng.
    let root = tmpdir("net-reject-s");
    let (addr, _, _h) = receiver(&root, true, quick());
    let mut snd = sender();
    assert_eq!(
        kind(snd.connect(addr, "p", &mut |_| false)),
        io::ErrorKind::PermissionDenied
    );
    assert!(!snd.is_paired());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn pinned_peers_reject_other_certificates() {
    let root = tmpdir("net-pin");
    let (addr1, codes, _h1) = receiver(&root, true, quick());
    let mut snd = sender();
    let mut sink = snd.connect(addr1, "p", &mut |_| true).unwrap();
    sink.put("manifest.json", b"{}").unwrap();
    drop(sink);

    // Máy nhận khác (chứng chỉ khác) ở địa chỉ khác: máy gửi đã ghim → từ chối, không hỏi mã.
    let (addr2, codes2, _h2) = receiver(&tmpdir("net-pin-2"), true, quick());
    let e = snd.connect(addr2, "p", &mut no_prompt).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert!(e.to_string().contains("chứng chỉ khác"), "{e}");
    assert!(codes2.lock().unwrap().is_empty());

    // Máy gửi khác tới máy nhận đã ghim → bị từ chối, máy nhận không hỏi mã lại.
    let e = sender().connect(addr1, "p", &mut no_prompt).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    assert_eq!(codes.lock().unwrap().len(), 1);
    // Máy gửi đúng vẫn tiếp tục được.
    let mut sink = snd.connect(addr1, "p", &mut no_prompt).unwrap();
    assert!(sink.has("manifest.json", &hash(b"{}")).unwrap());
}

#[test]
fn bad_blob_name_and_bad_hash_are_refused() {
    let root = tmpdir("net-bad");
    let (addr, _, h) = receiver(&root, true, quick());
    let mut snd = sender();
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    assert_eq!(
        kind(sink.put("../x.zst", b"x")),
        io::ErrorKind::InvalidInput
    );

    // Băm sai: máy nhận nack, không ghi, phiên vẫn tiếp tục.
    raw_put(&mut sink, "index.json", &hash(b"khac"), b"abc", 3);
    let e = sink
        .rt
        .block_on(recv(&mut sink.s, SMALL, sink.t.io, "test"))
        .unwrap();
    assert!(matches!(e, Msg::Nack { .. }), "{e:?}");
    assert!(!root.join("p/index.json").exists());
    sink.put("index.json", b"abc").unwrap();

    // Tên xấu tới được máy nhận (máy gửi bỏ kiểm tra): dừng hẳn, không ghi ra ngoài.
    raw_put(&mut sink, "../../evil.zst", &hash(b"x"), b"x", 1);
    let e = h.join().unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    assert!(!root.join("evil.zst").exists() && !root.parent().unwrap().join("evil.zst").exists());
}

#[test]
fn hung_peers_time_out() {
    let t = Timeouts {
        handshake: Duration::from_millis(300),
        ..quick()
    };
    // Kết nối TCP rồi im lặng không được chặn máy nhận mãi.
    let root = tmpdir("net-hung");
    let (addr, _, h) = receiver(&root, true, t);
    let _hung = std::net::TcpStream::connect(addr).unwrap();
    let mut snd = sender();
    let started = Instant::now();
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    sink.finish().unwrap();
    h.join().unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));

    // Máy nhận treo (nhận TCP, không bắt tay TLS) → máy gửi báo hết giờ.
    let silent = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut snd = sender();
    snd.timeouts = t;
    let e = snd
        .connect(silent.local_addr().unwrap(), "p", &mut |_| true)
        .err()
        .unwrap();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
}

#[test]
fn link_local_addresses_are_tried_first() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let mut v = ["192.168.1.5", "fd00::1", "169.254.10.2"].map(ip).to_vec();
    v.sort_by_key(|a| addr_rank(*a));
    assert_eq!(v, ["169.254.10.2", "192.168.1.5", "fd00::1"].map(ip));
    assert_eq!(addr_rank(ip("fe80::1")), u8::MAX);
    assert_eq!(addr_rank(ip("127.0.0.1")), u8::MAX);
}

/// Đo tốc độ loopback: `cargo test --release -p tos-transport -- --ignored --nocapture loopback_throughput`
#[test]
#[ignore]
fn loopback_throughput() {
    const N: u32 = 32; // 32 × 64 MB = 2 GB
    let root = tmpdir("net-bench");
    let (addr, _, h) = receiver(&root, true, quick());
    let mut snd = sender();
    let mut sink = snd.connect(addr, "bench", &mut |_| true).unwrap();
    // Dữ liệu không nén được, cỡ một khối.
    let mut data = vec![0; tos_package::CHUNK_SIZE as usize];
    blake3::Hasher::new()
        .update(b"bench")
        .finalize_xof()
        .fill(&mut data);
    let t0 = Instant::now();
    for i in 0..N {
        sink.put(&tos_package::chunk_name(i), &data).unwrap();
    }
    sink.finish().unwrap();
    let secs = t0.elapsed().as_secs_f64();
    h.join().unwrap().unwrap();
    let mb = f64::from(N) * data.len() as f64 / 1_048_576.0;
    println!("@stats mb={mb:.0} secs={secs:.2} mbps={:.1}", mb / secs);
    let _ = fs::remove_dir_all(&root);
}
