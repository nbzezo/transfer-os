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

/// Máy lạ (chưa ghép đôi) nối tới máy nhận bằng TLS thật, gửi gì tùy ý.
fn raw_client(addr: SocketAddr) -> (Runtime, client::TlsStream<TcpStream>) {
    let rt = runtime().unwrap();
    let tls = TlsConnector::from(Identity::new().unwrap().client_config().unwrap());
    let s = rt
        .block_on(async {
            let tcp = TcpStream::connect(addr).await?;
            tls.connect(proto::server_name(), tcp).await
        })
        .unwrap();
    (rt, s)
}

/// Đọc tới khi bên kia đóng (để bước sau của test chạy sau khi bên kia xử lý xong).
async fn drain<S: tokio::io::AsyncRead + Unpin>(s: &mut S) {
    let mut b = [0u8; 4096];
    while s.read(&mut b).await.is_ok_and(|n| n > 0) {}
}

/// Máy nhận giả: nhận một kết nối TLS rồi chạy `script`.
fn fake_receiver(
    script: impl FnOnce(&Runtime, &mut server::TlsStream<TcpStream>) + Send + 'static,
) -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = runtime().unwrap();
        let l = rt
            .block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        tx.send(l.local_addr().unwrap()).unwrap();
        let acc = TlsAcceptor::from(Identity::new().unwrap().server_config().unwrap());
        let (tcp, _) = rt.block_on(l.accept()).unwrap();
        let mut s = rt.block_on(acc.accept(tcp)).unwrap();
        script(&rt, &mut s);
        rt.block_on(drain(&mut s));
    });
    rx.recv().unwrap()
}

fn long_vietnamese() -> String {
    "é".repeat(300) // 600 byte: byte thứ 200 rơi giữa một ký tự
}

#[test]
fn junk_before_pairing_does_not_crash_receiver() {
    let root = tmpdir("net-junk");
    let (addr, codes, h) = receiver(&root, true, quick());
    let d = quick().io;

    // Khung khai báo quá lớn.
    let (rt, mut s) = raw_client(addr);
    rt.block_on(async {
        recv(&mut s, SMALL, d, "test").await.unwrap(); // hello
        s.write_all(&(1u32 << 20).to_le_bytes()).await.unwrap();
        s.flush().await.unwrap();
        drain(&mut s).await;
    });
    // Rác không phải JSON.
    let (rt, mut s) = raw_client(addr);
    rt.block_on(async {
        recv(&mut s, SMALL, d, "test").await.unwrap();
        s.write_all(&5u32.to_le_bytes()).await.unwrap();
        s.write_all(b"\xff{x}!").await.unwrap();
        s.flush().await.unwrap();
        drain(&mut s).await;
    });
    // Sai loại thông điệp, chuỗi tiếng Việt dài (từng làm panic khi cắt theo byte).
    let (rt, mut s) = raw_client(addr);
    rt.block_on(async {
        recv(&mut s, SMALL, d, "test").await.unwrap();
        let m = Msg::Reject {
            msg: long_vietnamese(),
        };
        send(&mut s, &m, d).await.unwrap();
        drain(&mut s).await;
    });

    // Máy nhận vẫn sống, chưa hỏi mã lần nào, ghép đôi thật vẫn được.
    assert!(codes.lock().unwrap().is_empty());
    let mut sink = sender().connect(addr, "p", &mut |_| true).unwrap();
    sink.finish().unwrap();
    h.join().unwrap().unwrap();
}

#[test]
fn junk_from_fake_receiver_is_reported_not_panicked() {
    let addr = fake_receiver(|rt, s| {
        let m = Msg::Reject {
            msg: long_vietnamese(),
        };
        rt.block_on(send(s, &m, quick().io)).unwrap();
    });
    let e = sender().connect(addr, "p", &mut no_prompt).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    let text = e.to_string();
    assert!(text.contains("máy bên kia báo"), "{text}");
    assert!(text.chars().count() < 300, "phải cắt bớt: {}", text.len());

    let addr = fake_receiver(|rt, s| {
        let m = Msg::Ack {
            name: long_vietnamese(),
        };
        rt.block_on(send(s, &m, quick().io)).unwrap();
    });
    let e = sender().connect(addr, "p", &mut no_prompt).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
}

#[test]
fn broken_commitment_is_refused_before_showing_code() {
    let addr = fake_receiver(|rt, s| {
        let d = quick().io;
        rt.block_on(async {
            let hello = Msg::Hello {
                version: proto::VERSION,
                commit: Some([1; 32]),
            };
            send(s, &hello, d).await.unwrap();
            recv(s, SMALL, d, "test").await.unwrap(); // nonce
            // Mở ra nonce khác với cam kết.
            send(s, &Msg::Reveal { nonce: [2; 32] }, d).await.unwrap();
        });
    });
    let mut snd = sender();
    let e = snd.connect(addr, "p", &mut no_prompt).err().unwrap();
    assert!(e.to_string().contains("cam kết"), "{e}");
    assert!(!snd.is_paired());
}

#[test]
fn resume_resends_blobs_missing_or_truncated_on_receiver() {
    let root = tmpdir("net-lost");
    let (addr, _, h) = receiver(&root, true, quick());
    let mut snd = sender();
    let blobs: Vec<(String, Vec<u8>)> = (0..3u32)
        .map(|i| (tos_package::chunk_name(i), vec![i as u8 + 1; 1000]))
        .collect();
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    for (n, d) in &blobs {
        sink.put(n, d).unwrap();
    }
    drop(sink);
    // Máy nhận mất điện: khối 0 mất, khối 1 cụt, log vẫn ghi đủ.
    fs::remove_file(root.join("p").join(&blobs[0].0)).unwrap();
    fs::write(root.join("p").join(&blobs[1].0), b"x").unwrap();

    let mut sink = snd.connect(addr, "p", &mut no_prompt).unwrap();
    let missing: Vec<bool> = blobs
        .iter()
        .map(|(n, d)| !sink.has(n, &hash(d)).unwrap())
        .collect();
    assert_eq!(missing, [true, true, false]);
    for (n, d) in &blobs[..2] {
        sink.put(n, d).unwrap();
    }
    sink.finish().unwrap();
    h.join().unwrap().unwrap();
    let mut src = FileSource::open(&root, "p").unwrap();
    for (n, d) in &blobs {
        assert_eq!(&src.get(n).unwrap(), d);
    }
}

#[test]
fn disk_full_mid_blob_is_nacked_and_cleaned_up() {
    let root = tmpdir("net-full");
    let (addr, _, h) = receiver(&root, true, quick());
    let mut snd = sender();
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    let e = sink
        .put(crate::file::FAIL_WRITE_NAME, &vec![7; 3 << 20])
        .unwrap_err();
    assert!(e.to_string().contains("giả lập ổ đầy"), "{e}");
    let e = h.join().unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::StorageFull);
    assert_eq!(fs::read_dir(root.join("p/chunks")).unwrap().count(), 0);
}

#[test]
fn lost_accept_does_not_leave_pairing_stuck() {
    let root = tmpdir("net-repair");
    let (addr, codes, h) = receiver(&root, true, quick());
    let mut snd = sender();
    // Ghép xong rồi đứt trước blob đầu tiên: máy nhận chưa ghim → lần sau ghép lại (hỏi mã lại).
    drop(snd.connect(addr, "p", &mut |_| true).unwrap());
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    assert_eq!(codes.lock().unwrap().len(), 2);
    sink.put("manifest.json", b"{}").unwrap();
    drop(sink);
    // Sau blob đầu tiên cả hai đã ghim: không hỏi lại; id khác hoa thường vẫn là gói đó.
    let mut sink = snd.connect(addr, "P", &mut no_prompt).unwrap();
    assert!(sink.has("manifest.json", &hash(b"{}")).unwrap());
    sink.finish().unwrap();
    h.join().unwrap().unwrap();
}

#[test]
fn mdns_names_are_sanitized() {
    assert_eq!(
        mdns_names("Máy của Tuấn.local"),
        ("Máy của Tuấnlocal".into(), "M-y-c-a-Tu-nlocal".into())
    );
    let (i, h) = mdns_names(&"Đ".repeat(100));
    assert!(i.len() <= 63 && h.len() <= 63, "{i} {h}");
    assert_eq!(
        mdns_names("\n..\t"),
        ("transfer-os".into(), "transfer-os".into())
    );
}
