use std::fs;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use tokio::io::AsyncWriteExt;

use super::proto::cancel_msg;
use super::*;
use crate::{FileSource, PackageSource};

#[path = "base_tests.rs"]
mod base_tests;

fn quick() -> Timeouts {
    Timeouts {
        connect: Duration::from_secs(2),
        handshake: Duration::from_secs(5),
        confirm: Duration::from_secs(10),
        io: Duration::from_secs(10),
        idle: Duration::from_secs(30),
    }
}

/// Thời hạn cho các bước không phải điều test đang kiểm: rộng để không đua với tốc độ máy khi máy
/// nghẽn nặng (bắt tay TLS bản debug có lúc vượt 5 s), nhưng hữu hạn để test không treo.
fn patient() -> Timeouts {
    let d = Duration::from_secs(60);
    Timeouts {
        connect: d,
        handshake: d,
        confirm: d,
        io: d,
        idle: d,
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
type Blobs = Vec<(String, Vec<u8>)>;

/// `manifest.json` + `index.json` của một gói hợp lệ không có mục nào, liệt kê các khối
/// `(số, băm, cỡ)`: máy nhận kiểm được gói trước `done`.
fn meta_of(
    id: &str,
    chunks: impl IntoIterator<Item = (u32, String, u64)>,
) -> Vec<(String, Vec<u8>)> {
    let manifest = tos_model::Manifest {
        schema_version: tos_model::SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: id.into(),
        created_unix: 0,
        source: tos_model::MachineInfo {
            hostname: "may-cu".into(),
            os_product: "Windows 11 Pro".into(),
            os_build: 26100,
            os_display_version: "24H2".into(),
            arch: tos_model::Arch::X64,
            locale: "vi-VN".into(),
        },
        users: vec![],
        items: vec![],
        apps: vec![],
    };
    let index = tos_package::PackageIndex {
        package_id: id.into(),
        chunks: chunks
            .into_iter()
            .map(|(n, blake3, len)| tos_package::ChunkInfo {
                n,
                blake3,
                raw_size: len,
                stored_size: len,
            })
            .collect(),
        segments: vec![],
    };
    vec![
        (
            tos_package::MANIFEST.into(),
            serde_json::to_vec(&manifest).unwrap(),
        ),
        (
            tos_package::INDEX.into(),
            serde_json::to_vec(&index).unwrap(),
        ),
    ]
}

fn meta(id: &str, chunks: &[(String, Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
    let n = |name: &str| name["chunks/".len()..][..6].parse().unwrap();
    meta_of(
        id,
        chunks
            .iter()
            .map(|(name, d)| (n(name), hash(d), d.len() as u64)),
    )
}

/// Gửi manifest + index của gói `id` (liệt kê `chunks` đã gửi) rồi `finish`.
fn seal(sink: &mut NetSink, id: &str, chunks: &[(String, Vec<u8>)]) {
    for (n, d) in meta(id, chunks) {
        sink.put(&n, &d).unwrap();
    }
    sink.finish().unwrap();
}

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
        raw_len: 0,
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
    let mut blobs: Vec<(String, Vec<u8>)> = (0..4u8)
        .map(|i| (tos_package::chunk_name(i.into()), vec![i; 3 << 20]))
        .collect();
    blobs.extend(meta("goi-net", &blobs));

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

/// Thời hạn theo phiên: phiên đầu dùng `first`, các phiên sau dùng `rest`. Thời hạn ngắn chỉ đặt
/// cho đúng phiên đang kiểm nó; nếu mọi phiên cùng dùng thì phiên thật (bắt tay TLS, nonce) đua với
/// nó và trượt trên máy chậm hoặc tải nặng (máy nhận cắt kết nối, máy gửi nhận 10053/10054).
fn first_session(first: Timeouts, rest: Timeouts) -> Box<dyn FnMut() -> Timeouts + Send> {
    let mut n = 0u32;
    Box::new(move || {
        n += 1;
        if n == 1 { first } else { rest }
    })
}

#[test]
fn hung_peers_time_out() {
    let t = Timeouts {
        handshake: Duration::from_millis(300),
        ..quick()
    };
    // Kết nối TCP rồi im lặng không được chặn máy nhận mãi: bị cắt sau `handshake`, báo sự kiện.
    let root = tmpdir("net-hung");
    let (addr, _, seen, h) = watched_receiver(
        &root,
        quick(),
        |r| r.session_timeouts = Some(first_session(t, quick())),
        answers([true]),
    );
    let started = Instant::now();
    let _hung = std::net::TcpStream::connect(addr).unwrap();
    let ev = wait_events(&seen, 1);
    // Bị cắt bởi chính thời hạn `handshake` (không sớm hơn), và không bị giữ lâu. Giới hạn đặt trên
    // bước cắt, không trên cả luồng: ghép đôi phía sau chạy theo tốc độ máy, không thuộc điều đang kiểm.
    let cut = started.elapsed();
    assert!(
        cut >= t.handshake && cut < Duration::from_secs(5),
        "{cut:?}"
    );
    let kinds: Vec<(EventKind, bool)> = ev.iter().map(|e| (e.kind.clone(), e.peer)).collect();
    assert_eq!(kinds, [(EventKind::TimedOut("bắt tay TLS"), false)]);
    // Máy nhận vẫn chờ: ghép đôi thật vẫn được.
    let mut snd = sender();
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    seal(&mut sink, "p", &[]);
    h.join().unwrap().unwrap();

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
#[ignore = "đo tốc độ, không phải test đúng/sai: đẩy 2 GB qua loopback, chạy tay bằng --release"]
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
    let h0 = hash(&data);
    let chunks = (0..N).map(|i| (i, h0.clone(), data.len() as u64));
    for (n, d) in meta_of("bench", chunks) {
        sink.put(&n, &d).unwrap();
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
    raw_client_as(addr, &Identity::new().unwrap())
}

fn raw_client_as(addr: SocketAddr, id: &Identity) -> (Runtime, client::TlsStream<TcpStream>) {
    let rt = runtime().unwrap();
    let tls = TlsConnector::from(id.client_config().unwrap());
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
    seal(&mut sink, "p", &[]);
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
    seal(&mut sink, "p", &blobs);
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
fn drop_before_first_blob_resumes_without_code() {
    let root = tmpdir("net-repair");
    let (addr, codes, h) = receiver(&root, true, quick());
    let mut snd = sender();
    // Ghép xong (đã có `info`: hai bên đã ghim) rồi đứt trước blob đầu tiên: nối lại không hỏi mã.
    drop(snd.connect(addr, "p", &mut |_| true).unwrap());
    let mut sink = snd.connect(addr, "p", &mut no_prompt).unwrap();
    assert_eq!(codes.lock().unwrap().len(), 1);
    let m = meta("p", &[]);
    sink.put(&m[0].0, &m[0].1).unwrap();
    drop(sink);
    // Id khác hoa thường vẫn là gói đó.
    let mut sink = snd.connect(addr, "P", &mut no_prompt).unwrap();
    assert!(sink.has(&m[0].0, &hash(&m[0].1)).unwrap());
    sink.put(&m[1].0, &m[1].1).unwrap();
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

// ---- R-P1-17: lỗi phiên; ADR 0009: hủy ghép đôi; R-P1-9: chỗ trống ----

type Seen = Arc<Mutex<Vec<SessionEvent>>>;

/// Máy nhận có hàm nhận sự kiện; `answers`: lần lượt câu trả lời khi được hỏi mã.
fn watched_receiver(
    root: &Path,
    t: Timeouts,
    setup: impl FnOnce(&mut NetReceiver),
    mut confirm: impl FnMut(&str) -> bool + Send + 'static,
) -> (
    SocketAddr,
    CancelHandle,
    Seen,
    JoinHandle<io::Result<PathBuf>>,
) {
    let mut r = NetReceiver::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    r.timeouts = t;
    let seen = Seen::default();
    let s = seen.clone();
    r.on_event(move |e| s.lock().unwrap().push(e));
    setup(&mut r);
    let addr = r.local_addr().unwrap();
    let cancel = r.cancel_handle();
    let root = root.to_path_buf();
    let h = std::thread::spawn(move || r.serve(&root, &mut confirm));
    (addr, cancel, seen, h)
}

fn answers<const N: usize>(a: [bool; N]) -> impl FnMut(&str) -> bool + Send + 'static {
    let mut a = a.into_iter();
    move |_| a.next().expect("hỏi mã quá số lần dự kiến")
}

/// Chờ tới khi có ít nhất `n` sự kiện. Giới hạn chỉ để test không treo, không phải tiêu chí: bằng
/// thời hạn dài nhất của `quick()`, vì máy nhận phải báo trong thời hạn đó dù máy chậm tới đâu
/// (giới hạn 10 s trước đây trượt khi máy nghẽn nặng làm bộ hẹn giờ 3 s báo trễ).
fn wait_events(seen: &Seen, n: usize) -> Vec<SessionEvent> {
    let end = Instant::now() + quick().idle;
    while seen.lock().unwrap().len() < n && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    seen.lock().unwrap().clone()
}

fn event_kind<T>(r: io::Result<T>) -> EventKind {
    EventKind::of(&r.err().expect("phải lỗi"))
}

fn is_cancelled_err<T>(r: &io::Result<T>) -> bool {
    r.as_ref().err().is_some_and(control::is_cancelled)
}

/// Chạy `f` ở luồng khác, đợi tối đa `limit`.
fn finishes_within<T: Send + 'static>(
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()).unwrap());
    rx.recv_timeout(limit).expect("không thoát kịp")
}

#[test]
fn session_errors_are_reported_not_swallowed() {
    // Chỉ phiên đầu (kết nối treo) dùng `handshake` ngắn; xem `first_session`. Các phiên sau và
    // máy gửi dùng `patient()`: điều đang kiểm là sự kiện được báo, không phải tốc độ bắt tay.
    let t = Timeouts {
        handshake: Duration::from_secs(1),
        ..patient()
    };
    let root = tmpdir("net-events");
    let codes = Codes::default();
    let c = codes.clone();
    let mut ans = answers([true, false, true]);
    // Lúc người dùng máy nhận trả lời "không đồng ý".
    let declined = Arc::new(Mutex::new(None::<Instant>));
    let dc = declined.clone();
    let (addr, _, seen, h) = watched_receiver(
        &root,
        patient(),
        |r| r.session_timeouts = Some(first_session(t, patient())),
        move |code| {
            c.lock().unwrap().push(code.into());
            let ok = ans(code);
            if !ok {
                *dc.lock().unwrap() = Some(Instant::now());
            }
            ok
        },
    );
    let d = patient().io;

    // Kết nối TCP rồi im lặng: hết giờ bắt tay.
    let hung = std::net::TcpStream::connect(addr).unwrap();
    wait_events(&seen, 1);
    drop(hung);
    // Không phải TLS.
    {
        use std::io::Write;
        let mut junk = std::net::TcpStream::connect(addr).unwrap();
        junk.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        let mut b = Vec::new();
        let _ = std::io::Read::read_to_end(&mut junk, &mut b);
    }
    wait_events(&seen, 2);
    // Vào ghép đôi (đã trao nonce) rồi đứt, không gửi hủy.
    let (rt, mut s) = raw_client(addr);
    rt.block_on(async {
        recv(&mut s, SMALL, d, "test").await.unwrap(); // hello
        send(&mut s, &Msg::Nonce { nonce: [3; 32] }, d)
            .await
            .unwrap();
        recv(&mut s, SMALL, d, "test").await.unwrap(); // reveal
    });
    drop((s, rt));
    wait_events(&seen, 3);
    // Người dùng máy nhận không đồng ý mã: máy gửi nhận thông điệp hủy ngay. Giới hạn 5 s tính từ
    // lúc máy nhận trả lời, không tính bắt tay phía trước (chạy theo tốc độ máy).
    let mut snd = sender();
    snd.timeouts = patient();
    let e = snd.connect(addr, "p", &mut |_| true).err().unwrap();
    let after_decline = declined
        .lock()
        .unwrap()
        .expect("máy nhận đã trả lời")
        .elapsed();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    assert!(
        matches!(EventKind::of(&e), EventKind::PeerCancelled(_)),
        "{e}"
    );
    assert!(e.to_string().contains("mã ghép đôi không khớp"), "{e}");
    assert!(after_decline < Duration::from_secs(5), "{after_decline:?}");
    let got = wait_events(&seen, 4);

    let kinds: Vec<(EventKind, bool)> = got.iter().map(|e| (e.kind.clone(), e.peer)).collect();
    assert_eq!(kinds[0], (EventKind::TimedOut("bắt tay TLS"), false));
    assert_eq!(kinds[1], (EventKind::TlsFailed, false));
    assert_eq!(kinds[2], (EventKind::ConnectionLost, true));
    assert!(
        matches!(kinds[3], (EventKind::Declined(_), true)),
        "{kinds:?}"
    );
    assert_eq!(got.len(), 4, "{kinds:?}");
    // Thông báo tiếng Việt, không lộ mã ghép đôi.
    for e in &got {
        let text = e.to_string();
        assert!(!text.is_empty());
        for code in codes.lock().unwrap().iter() {
            assert!(!text.contains(code.as_str()), "{text}");
        }
    }

    // Máy nhận vẫn chờ: ghép đôi thật vẫn được.
    let mut snd = sender();
    snd.timeouts = patient();
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    seal(&mut sink, "p", &[]);
    h.join().unwrap().unwrap();
}

#[test]
fn cancel_stops_waiting_quickly_and_frees_port() {
    // Máy nhận đang chờ kết nối.
    let root = tmpdir("net-cancel-idle");
    let mut rcv = NetReceiver::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let addr = rcv.local_addr().unwrap();
    let cancel = rcv.cancel_handle();
    let h = std::thread::spawn(move || {
        let r = rcv.serve(&root, &mut no_prompt);
        (rcv, r)
    });
    std::thread::sleep(Duration::from_millis(200));
    let started = Instant::now();
    cancel.cancel();
    cancel.cancel(); // lặp lại được
    let (mut rcv, r) = h.join().unwrap();
    assert!(is_cancelled_err(&r), "{r:?}");
    assert_eq!(r.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert!(started.elapsed() < Duration::from_secs(2));
    // Cổng đã đóng dù máy nhận chưa bị drop: mở lại được đúng cổng đó.
    let again = NetReceiver::bind(addr).unwrap();
    assert!(rcv.local_addr().is_err());
    assert!(is_cancelled_err(
        &rcv.serve(&tmpdir("net-cancel-idle2"), &mut no_prompt)
    ));
    drop(again);

    // Máy gửi hủy trước khi kết nối.
    let mut snd = sender();
    snd.cancel_handle().cancel();
    assert!(is_cancelled_err(&snd.connect(addr, "p", &mut no_prompt)));

    // Máy gửi đang chờ lời chào của máy nhận (máy nhận im lặng): hủy từ luồng khác.
    let addr = fake_receiver(|_, _| {});
    let mut snd = sender();
    let cancel = snd.cancel_handle();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        cancel.cancel();
    });
    let started = Instant::now();
    assert!(is_cancelled_err(&snd.connect(addr, "p", &mut no_prompt)));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn sender_cancel_at_each_step_stops_receiver() {
    let d = quick().io;
    for step in 0..2 {
        let root = tmpdir(&format!("net-cancel-step{step}"));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let mut asked = false;
        let (addr, _, seen, h) = watched_receiver(
            &root,
            quick(),
            |r| {
                r.on_event(move |e| {
                    if matches!(e.kind, EventKind::PeerCancelled(_)) {
                        let _ = tx.send(());
                    }
                })
            },
            move |_| {
                // Máy gửi hủy trong lúc người dùng máy này còn đang so mã: sự kiện tới ngay.
                assert!(!asked);
                asked = true;
                rx.recv_timeout(Duration::from_secs(5)).is_ok()
            },
        );
        let (rt, mut s) = raw_client(addr);
        rt.block_on(async {
            recv(&mut s, SMALL, d, "test").await.unwrap(); // hello
            if step >= 1 {
                send(&mut s, &Msg::Nonce { nonce: [4; 32] }, d)
                    .await
                    .unwrap();
                recv(&mut s, SMALL, d, "test").await.unwrap(); // reveal
            }
        });
        // Bước 0: máy nhận chờ nonce. Bước 1: người dùng máy nhận đang so mã.
        rt.block_on(async {
            send(&mut s, &cancel_msg("người dùng đã hủy"), d)
                .await
                .unwrap();
            drain(&mut s).await;
        });
        let r = finishes_within(Duration::from_secs(5), move || h.join().unwrap());
        let e = r.unwrap_err();
        assert!(
            matches!(EventKind::of(&e), EventKind::PeerCancelled(_)),
            "bước {step}: {e}"
        );
        assert!(seen.lock().unwrap().is_empty(), "bước {step}");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0, "bước {step}");
    }

    // Đã ghép xong (`accept`), chưa gửi blob nào: máy gửi hủy.
    let root = tmpdir("net-cancel-accepted");
    let (addr, _, _, h) = watched_receiver(&root, quick(), |_| {}, answers([true]));
    let sink = sender().connect(addr, "p", &mut |_| true).unwrap();
    sink.cancel().unwrap();
    let e = finishes_within(Duration::from_secs(5), move || h.join().unwrap()).unwrap_err();
    assert!(
        matches!(EventKind::of(&e), EventKind::PeerCancelled(_)),
        "{e}"
    );
}

#[test]
fn receiver_cancel_reaches_sender() {
    // Máy nhận hủy trong lúc so mã (hộp so mã đóng lại, trả false).
    let root = tmpdir("net-rcancel-code");
    let (tx, rx) = std::sync::mpsc::channel::<CancelHandle>();
    let (addr, cancel, _, h) = watched_receiver(
        &root,
        quick(),
        |_| {},
        move |_| {
            rx.recv().unwrap().cancel();
            false
        },
    );
    tx.send(cancel).unwrap();
    let mut snd = sender();
    let e = snd.connect(addr, "p", &mut |_| true).err().unwrap();
    assert_eq!(
        EventKind::of(&e),
        EventKind::PeerCancelled("người dùng đã hủy".into())
    );
    assert!(!snd.is_paired());
    assert!(is_cancelled_err(&h.join().unwrap()));

    // Máy nhận hủy khi đã `accept`, đang chờ blob.
    let root = tmpdir("net-rcancel-accepted");
    let (addr, cancel, _, h) = watched_receiver(&root, quick(), |_| {}, answers([true]));
    let mut sink = sender().connect(addr, "p", &mut |_| true).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    cancel.cancel();
    assert!(is_cancelled_err(&h.join().unwrap()));
    assert!(started.elapsed() < Duration::from_secs(3));
    let r = sink
        .rt
        .block_on(recv(&mut sink.s, SMALL, sink.t.io, "test"));
    assert!(
        matches!(event_kind(r), EventKind::PeerCancelled(_)),
        "máy gửi phải nhận thông điệp hủy"
    );
}

#[test]
fn declines_send_cancel_and_pairing_again_works() {
    // Người dùng máy gửi từ chối trong lúc máy nhận còn đang so mã: máy nhận thấy ngay.
    // Các bước không phải điều đang kiểm (bắt tay, ghép lại) dùng `patient()`; cận 5 s chỉ đặt cho
    // việc máy nhận thấy lệnh hủy.
    let root = tmpdir("net-sdecline");
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (addr, _, _, h) = watched_receiver(
        &root,
        patient(),
        |r| {
            r.on_event(move |e| {
                if matches!(e.kind, EventKind::PeerCancelled(_)) {
                    let _ = tx.send(());
                }
            })
        },
        move |_| {
            rx.recv_timeout(Duration::from_secs(5))
                .expect("phải báo ngay khi máy gửi hủy");
            true
        },
    );
    let mut snd = sender();
    snd.timeouts = patient();
    let e = snd.connect(addr, "p", &mut |_| false).err().unwrap();
    assert!(matches!(EventKind::of(&e), EventKind::Declined(_)), "{e}");
    let e = finishes_within(Duration::from_secs(5), move || h.join().unwrap()).unwrap_err();
    assert_eq!(
        EventKind::of(&e),
        EventKind::PeerCancelled("mã ghép đôi không khớp".into())
    );
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);

    // Sau khi hủy: máy nhận mới, máy gửi mới ghép lại bình thường.
    let (addr, _, h) = receiver(&root, true, patient());
    let mut snd = sender();
    snd.timeouts = patient();
    let mut sink = snd.connect(addr, "p", &mut |_| true).unwrap();
    seal(&mut sink, "p", &[]);
    h.join().unwrap().unwrap();
}

const MB: u64 = 1 << 20;

#[test]
fn space_is_checked_before_receiving() {
    // Thiếu chỗ: sau `info`, từ chối gói ở `open`, không ghi gì, dừng hẳn.
    for (total, ok) in [(800 * MB, false), (10 * MB, true), (0, true)] {
        let root = tmpdir("net-space");
        let asked = Arc::new(Mutex::new(vec![]));
        let a = asked.clone();
        let (addr, _, seen, h) = watched_receiver(
            &root,
            quick(),
            move |r| {
                r.set_space_check(move |total| {
                    a.lock().unwrap().push(total);
                    space_check(total, 1000 * MB)
                })
            },
            answers([true]),
        );
        let mut snd = sender();
        let link = snd.pair(addr, &mut |_| true).unwrap();
        if ok {
            let mut sink = link.open("p", total).unwrap();
            seal(&mut sink, "p", &[]);
            h.join().unwrap().unwrap();
        } else {
            let e = link.open("p", total).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
            let want = "Máy mới không đủ chỗ trống: cần khoảng 1,6 GB, còn 1000 MB";
            assert!(e.to_string().contains(want), "{e}");
            let e = h.join().unwrap().unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{e}");
            assert!(seen.lock().unwrap().is_empty());
            assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        }
        assert_eq!(*asked.lock().unwrap(), [total]);
    }
}

#[test]
fn space_rule_is_twice_the_package() {
    assert!(space_check(3 << 30, 6 << 30).is_ok());
    assert_eq!(
        space_check(3 << 30, 5 << 30).unwrap_err(),
        "Máy mới không đủ chỗ trống: cần khoảng 6,0 GB, còn 5,0 GB"
    );
    // Cỡ khai mà nhân đôi bị tràn: không bao giờ đủ chỗ (ADR 0016 mục 7, kiểm số trong `open`).
    assert!(space_check(u64::MAX, u64::MAX).is_err());
    assert!(space_check(u64::MAX / 2, u64::MAX).is_ok());
}

// ---- ADR 0011: giao thức 3 ----

#[test]
fn info_comes_only_after_both_users_agree() {
    let d = quick().io;
    // Người dùng máy nhận bấm Khớp chậm: `info` chỉ tới sau khi người đó trả lời.
    let answered = Arc::new(AtomicBool::new(false));
    let a = answered.clone();
    let (addr, _, _, _h) = watched_receiver(
        &tmpdir("net-order-r"),
        quick(),
        |_| {},
        move |_| {
            std::thread::sleep(Duration::from_millis(300));
            a.store(true, Ordering::SeqCst);
            true
        },
    );
    let (rt, mut s) = raw_client(addr);
    let m = rt.block_on(async {
        recv(&mut s, SMALL, d, "test").await.unwrap(); // hello
        send(&mut s, &Msg::Nonce { nonce: [5; 32] }, d)
            .await
            .unwrap();
        recv(&mut s, SMALL, d, "test").await.unwrap(); // reveal
        send(&mut s, &Msg::Agreed, d).await.unwrap();
        recv(&mut s, SMALL, d, "test").await.unwrap()
    });
    assert!(matches!(m, Msg::Info { .. }), "{m:?}");
    assert!(
        answered.load(Ordering::SeqCst),
        "info tới trước khi máy nhận đồng ý"
    );

    // Người dùng máy nhận đồng ý ngay, máy gửi chậm: không có `info` trước `agreed`.
    let (addr, _, _, _h) =
        watched_receiver(&tmpdir("net-order-s"), quick(), |_| {}, answers([true]));
    let (rt, mut s) = raw_client(addr);
    let (early, m) = rt.block_on(async {
        recv(&mut s, SMALL, d, "test").await.unwrap(); // hello
        send(&mut s, &Msg::Nonce { nonce: [5; 32] }, d)
            .await
            .unwrap();
        recv(&mut s, SMALL, d, "test").await.unwrap(); // reveal
        let early = recv(&mut s, SMALL, Duration::from_millis(500), "test").await;
        send(&mut s, &Msg::Agreed, d).await.unwrap();
        (early, recv(&mut s, SMALL, d, "test").await.unwrap())
    });
    assert_eq!(early.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(matches!(m, Msg::Info { .. }), "{m:?}");

    // Máy nhận giả gửi `info` khi người dùng máy gửi chưa đồng ý: máy gửi không nhận.
    let (sent, info_sent) = std::sync::mpsc::channel();
    let addr = fake_receiver(move |rt, s| {
        let d = quick().io;
        let nr = [6u8; 32];
        rt.block_on(async {
            let hello = Msg::Hello {
                version: proto::VERSION,
                commit: Some(*blake3::hash(&nr).as_bytes()),
            };
            send(s, &hello, d).await.unwrap();
            recv(s, SMALL, d, "test").await.unwrap(); // nonce
            send(s, &Msg::Reveal { nonce: nr }, d).await.unwrap();
            let info = Msg::Info {
                target: proto::Opaque(r#"{"wifi":"MAT-KHAU-BI-MAT"}"#.into()),
                bases: vec![],
            };
            send(s, &info, d).await.unwrap();
            sent.send(()).unwrap();
            // Giữ kết nối tới khi máy gửi đóng.
            let _ = recv(s, SMALL, d, "test").await;
        });
    });
    let mut snd = sender();
    let e = snd
        .pair(addr, &mut |_| {
            // Người dùng máy gửi còn đang so mã khi `info` tới.
            info_sent.recv_timeout(d).unwrap();
            std::thread::sleep(Duration::from_secs(1));
            true
        })
        .err()
        .unwrap();
    let text = e.to_string();
    assert!(text.contains("không mong đợi: info"), "{text}");
    assert!(!text.contains("MAT-KHAU"), "{text}");
    assert!(!snd.is_paired());
}

/// Máy gửi giả: nonce → reveal → `agreed` → thông điệp kế tiếp.
async fn agree(s: &mut client::TlsStream<TcpStream>, d: Duration) -> Msg {
    send(s, &Msg::Nonce { nonce: [7; 32] }, d).await.unwrap();
    recv(s, SMALL, d, "test").await.unwrap(); // reveal
    send(s, &Msg::Agreed, d).await.unwrap();
    recv(s, SMALL, d, "test").await.unwrap()
}

#[test]
fn lost_info_repairs_only_from_pinned_fingerprint() {
    let root = tmpdir("net-lostinfo");
    let (addr, codes, _h) = receiver(&root, true, quick());
    let d = quick().io;
    let me = Identity::new().unwrap();
    // Ghép xong (máy nhận đã gửi `info`, đã ghim), nhưng máy gửi coi như mất `info`.
    let (rt, mut s) = raw_client_as(addr, &me);
    let m = rt.block_on(async {
        let hello = recv(&mut s, SMALL, d, "test").await.unwrap();
        assert!(matches!(
            hello,
            Msg::Hello {
                commit: Some(_),
                ..
            }
        ));
        agree(&mut s, d).await
    });
    assert!(matches!(m, Msg::Info { .. }), "{m:?}");
    drop((s, rt));

    // Vân tay khác: bị từ chối, không hỏi mã.
    let (rt, mut s) = raw_client(addr);
    let m = rt.block_on(recv(&mut s, SMALL, d, "test")).unwrap();
    assert!(matches!(m, Msg::Reject { .. }), "{m:?}");
    drop((s, rt));

    // Đúng vân tay: `hello{None}` → `repair` → ghép lại (hỏi mã lần nữa) → `info`.
    let (rt, mut s) = raw_client_as(addr, &me);
    let m = rt.block_on(async {
        let hello = recv(&mut s, SMALL, d, "test").await.unwrap();
        assert!(
            matches!(hello, Msg::Hello { commit: None, .. }),
            "{hello:?}"
        );
        send(&mut s, &Msg::Repair, d).await.unwrap();
        let hello = recv(&mut s, SMALL, d, "test").await.unwrap();
        assert!(
            matches!(
                hello,
                Msg::Hello {
                    commit: Some(_),
                    ..
                }
            ),
            "{hello:?}"
        );
        agree(&mut s, d).await
    });
    assert!(matches!(m, Msg::Info { .. }), "{m:?}");
    assert_eq!(codes.lock().unwrap().len(), 2);
}

#[test]
fn open_may_come_late_but_not_after_idle() {
    let t = Timeouts {
        confirm: Duration::from_millis(300),
        idle: Duration::from_secs(3),
        ..quick()
    };
    let root = tmpdir("net-idle");
    let (addr, _, seen, h) = watched_receiver(
        &root,
        t,
        |r| {
            // Đang kiểm bước chờ `open`, không phải bước chờ `agreed`: nếu `agreed` cũng chỉ có
            // 300 ms thì máy gửi đua với nó và trượt khi máy bận (máy nhận cắt, ConnectionAborted).
            r.pair_confirm = Some(quick().confirm);
            // Phiên đầu kiểm `confirm`, không kiểm `idle`: chờ `open` theo `idle` thường để khoảng
            // ngủ dưới đây không phải đua với `idle` ngắn.
            let first = Timeouts {
                idle: quick().idle,
                ..t
            };
            r.session_timeouts = Some(first_session(first, t));
        },
        answers([true]),
    );
    let mut snd = sender();
    // Người dùng máy gửi quét, chọn lâu hơn 2 × `confirm`: vẫn được.
    let link = snd.pair(addr, &mut |_| true).unwrap();
    std::thread::sleep(2 * t.confirm + Duration::from_millis(400));
    let mut sink = link.open("p", 0).unwrap();
    sink.put(&meta("p", &[])[0].0, &meta("p", &[])[0].1)
        .unwrap();
    drop(sink);

    // Quá `idle` mà không `open`: máy nhận đóng kết nối, báo sự kiện, vẫn giữ ghim. Chờ sự kiện
    // (không ngủ đoán giờ) rồi mới `open`: lúc đó kết nối chắc chắn đã đóng.
    let started = Instant::now();
    let link = snd.pair(addr, &mut no_prompt).unwrap();
    let ev = wait_events(&seen, 2);
    // Bị cắt bởi chính thời hạn `idle`, không sớm hơn.
    assert!(started.elapsed() >= t.idle);
    assert!(
        ev.iter()
            .any(|e| e.peer && e.kind == EventKind::TimedOut("máy gửi mở gói")),
        "{ev:?}"
    );
    assert!(link.open("p", 0).is_err());
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open("p", 0)
        .unwrap();
    seal(&mut sink, "p", &[]);
    h.join().unwrap().unwrap();
}

#[test]
fn silent_stranger_is_cut_at_handshake() {
    let t = Timeouts {
        handshake: Duration::from_secs(3),
        idle: Duration::from_secs(60),
        ..quick()
    };
    let root = tmpdir("net-stranger");
    let (addr, _, h) = receiver(&root, true, t);
    // Máy lạ bắt tay TLS, nhận lời chào rồi im lặng: bị cắt sau `handshake`, không phải `idle`.
    let (rt, mut s) = raw_client(addr);
    let hello = rt.block_on(recv(&mut s, SMALL, quick().io, "test"));
    assert!(matches!(hello, Ok(Msg::Hello { .. })), "{hello:?}");
    let started = Instant::now();
    let mut sink = sender().connect(addr, "p", &mut |_| true).unwrap();
    seal(&mut sink, "p", &[]);
    h.join().unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_secs(20));
    drop((s, rt));
}

#[test]
fn info_is_sent_on_pairing_and_again_on_resume() {
    let n = Arc::new(AtomicU32::new(0));
    let root = tmpdir("net-info");
    let (addr, _, _, h) = watched_receiver(
        &root,
        quick(),
        move |r| {
            r.set_info(move || {
                format!(r#"{{"lan":{}}}"#, n.fetch_add(1, Ordering::SeqCst) + 1).into_bytes()
            })
        },
        answers([true]),
    );
    let mut snd = sender();
    let link = snd.pair(addr, &mut |_| true).unwrap();
    assert_eq!(link.target_info(), br#"{"lan":1}"#);
    drop(link);
    let link = snd.pair(addr, &mut no_prompt).unwrap();
    assert_eq!(link.target_info(), br#"{"lan":2}"#);
    let mut sink = link.open("p", 0).unwrap();
    seal(&mut sink, "p", &[]);
    h.join().unwrap().unwrap();
}

#[test]
fn new_package_replaces_unfinished_one() {
    let root = tmpdir("net-replace");
    let (addr, _, h) = receiver(&root, true, quick());
    let mut snd = sender();
    let chunk = (tos_package::chunk_name(0), vec![1; 1000]);
    let mut sink = snd
        .pair(addr, &mut |_| true)
        .unwrap()
        .open("cu", 0)
        .unwrap();
    sink.put(&chunk.0, &chunk.1).unwrap();
    drop(sink);
    assert!(root.join("cu").is_dir());
    // Người dùng quét, chọn lại: gói mới thay gói cũ chưa xong.
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open("moi", 0)
        .unwrap();
    assert!(!root.join("cu").exists(), "gói cũ chưa xong phải bị xóa");
    seal(&mut sink, "moi", &[]);
    assert_eq!(h.join().unwrap().unwrap(), root.join("moi"));
}

#[test]
fn oversized_info_is_refused() {
    // Agent máy đích dựng `info` vượt khung nhỏ: không gửi, dừng hẳn.
    let (addr, _, _, h) = watched_receiver(
        &tmpdir("net-bigi"),
        quick(),
        |r| r.set_info(|| vec![b'x'; 70 * 1024]),
        answers([true]),
    );
    assert!(sender().pair(addr, &mut |_| true).is_err());
    let e = h.join().unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    assert!(e.to_string().contains("quá lớn"), "{e}");

    // Máy nhận giả gửi `info` > 64 KB: máy gửi từ chối, không trích nội dung.
    let addr = fake_receiver(|rt, s| {
        let d = quick().io;
        let nr = [8u8; 32];
        rt.block_on(async {
            let hello = Msg::Hello {
                version: proto::VERSION,
                commit: Some(*blake3::hash(&nr).as_bytes()),
            };
            send(s, &hello, d).await.unwrap();
            recv(s, SMALL, d, "test").await.unwrap(); // nonce
            send(s, &Msg::Reveal { nonce: nr }, d).await.unwrap();
            recv(s, SMALL, d, "test").await.unwrap(); // agreed
            let info = Msg::Info {
                target: proto::Opaque("MAT-KHAU-".repeat(8000)),
                bases: vec![],
            };
            send(s, &info, d).await.unwrap();
        });
    });
    let mut snd = sender();
    let e = snd.pair(addr, &mut |_| true).err().unwrap();
    let text = e.to_string();
    assert!(text.contains("khung quá lớn"), "{text}");
    assert!(!text.contains("MAT-KHAU"), "{text}");
    assert!(!snd.is_paired());
}

#[test]
fn other_protocol_version_stops_at_hello() {
    let got_more = Arc::new(AtomicBool::new(false));
    let g = got_more.clone();
    let addr = fake_receiver(move |rt, s| {
        let d = quick().io;
        rt.block_on(async {
            let hello = Msg::Hello {
                version: 2,
                commit: Some([1; 32]),
            };
            send(s, &hello, d).await.unwrap();
            // Máy gửi không được gửi tiếp (nonce) sau lời chào khác phiên bản.
            g.store(recv(s, SMALL, d, "test").await.is_ok(), Ordering::SeqCst);
        });
    });
    let e = sender().pair(addr, &mut no_prompt).err().unwrap();
    assert!(e.to_string().contains("phiên bản 2, máy này 4"), "{e}");
    assert!(matches!(EventKind::of(&e), EventKind::Protocol(_)), "{e}");
    std::thread::sleep(Duration::from_millis(200));
    assert!(!got_more.load(Ordering::SeqCst));
}

#[test]
fn broken_package_is_rejected_instead_of_done() {
    let chunk = (tos_package::chunk_name(0), vec![9; 1000]);
    let cases: [(&str, Blobs, &str); 3] = [
        // index nhắc tới khối chưa gửi
        (
            "p",
            meta("p", std::slice::from_ref(&chunk)),
            "thiếu khối chunks/000000.zst",
        ),
        // manifest hỏng
        (
            "p",
            vec![
                ("manifest.json".into(), b"{}".to_vec()),
                meta("p", &[]).remove(1),
            ],
            "gói không hợp lệ",
        ),
        // manifest của gói khác
        ("p", meta("khac", &[]), "manifest thuộc gói khác"),
    ];
    for (id, blobs, want) in cases {
        let root = tmpdir("net-verify");
        let (addr, _, h) = receiver(&root, true, quick());
        let mut sink = sender().connect(addr, id, &mut |_| true).unwrap();
        for (n, d) in &blobs {
            sink.put(n, d).unwrap();
        }
        let e = sink.finish().unwrap_err();
        assert!(e.to_string().contains(want), "{e}");
        let e = h.join().unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }
}

type Ticks = Arc<Mutex<Vec<(u64, u64)>>>;

#[test]
fn progress_counts_raw_bytes_once() {
    let raw = 4u64 << 20;
    let chunks: Vec<(String, Vec<u8>)> = (0..2u32)
        .map(|i| {
            let data = vec![i as u8; raw as usize];
            (
                tos_package::chunk_name(i),
                zstd::bulk::compress(&data, 3).unwrap(),
            )
        })
        .collect();
    assert!(chunks[0].1.len() < 1 << 16, "dữ liệu nén mạnh");
    let total = 2 * raw;
    let rticks = Ticks::default();
    let r = rticks.clone();
    let root = tmpdir("net-progress");
    let (addr, _, _, h) = watched_receiver(
        &root,
        quick(),
        move |rx| rx.on_progress(move |d, t| r.lock().unwrap().push((d, t))),
        answers([true]),
    );
    let mut snd = sender();
    let mut sink = snd
        .pair(addr, &mut |_| true)
        .unwrap()
        .open("p", total)
        .unwrap();
    sink.put(&chunks[0].0, &chunks[0].1).unwrap();
    drop(sink);

    let sticks = Ticks::default();
    let st = sticks.clone();
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open("p", total)
        .unwrap();
    sink.on_progress(move |d, t| st.lock().unwrap().push((d, t)));
    // Khối đã có khi tiếp tục: cộng ngay.
    assert!(sink.has(&chunks[0].0, &hash(&chunks[0].1)).unwrap());
    sink.put(&chunks[1].0, &chunks[1].1).unwrap();
    // Gửi lại: không cộng hai lần.
    sink.put(&chunks[1].0, &chunks[1].1).unwrap();
    seal(&mut sink, "p", &chunks);
    h.join().unwrap().unwrap();

    let s = sticks.lock().unwrap().clone();
    assert_eq!(s[0], (raw, total), "{s:?}");
    assert_eq!(s[1], (total, total), "{s:?}");
    assert_eq!(*s.last().unwrap(), (total, total));
    let r = rticks.lock().unwrap().clone();
    assert_eq!(r[0], (0, total), "{r:?}");
    assert!(r.contains(&(raw, total)), "{r:?}");
    assert_eq!(*r.last().unwrap(), (total, total), "{r:?}");
    assert!(r.iter().all(|(d, t)| d <= t));
    assert!(r.windows(2).all(|w| w[0].0 <= w[1].0), "{r:?}");
    let log = fs::read_to_string(root.join("p").join(crate::file::RECEIVED_LOG)).unwrap();
    assert!(log.contains(&format!(r#""raw_len":{raw}"#)), "{log}");

    // Gói rỗng.
    let rticks = Ticks::default();
    let r = rticks.clone();
    let (addr, _, _, h) = watched_receiver(
        &tmpdir("net-progress-0"),
        quick(),
        move |rx| rx.on_progress(move |d, t| r.lock().unwrap().push((d, t))),
        answers([true]),
    );
    let mut sink = sender()
        .pair(addr, &mut |_| true)
        .unwrap()
        .open("e", 0)
        .unwrap();
    seal(&mut sink, "e", &[]);
    h.join().unwrap().unwrap();
    assert!(rticks.lock().unwrap().iter().all(|x| *x == (0, 0)));
}

#[test]
fn decode_errors_do_not_quote_content() {
    let addr = fake_receiver(|rt, s| {
        rt.block_on(async {
            let b = br#"{"t":"MAT-KHAU-BI-MAT"}"#;
            s.write_all(&(b.len() as u32).to_le_bytes()).await.unwrap();
            s.write_all(b).await.unwrap();
            s.flush().await.unwrap();
        });
    });
    let e = sender().pair(addr, &mut no_prompt).err().unwrap();
    let text = e.to_string();
    assert!(text.contains("không giải được thông điệp"), "{text}");
    assert!(!text.contains("MAT-KHAU"), "{text}");
    // `info` không lộ qua `Debug`.
    let m = Msg::Info {
        target: proto::Opaque("MAT-KHAU".into()),
        bases: vec![],
    };
    assert!(!format!("{m:?}").contains("MAT-KHAU"));
}
