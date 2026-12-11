//! Giao thức 4 (ADR 0016 mục 6, 7): danh sách gói nền trong `info`, `fetch`, `open.base`, `open.apply_bytes`.
//! Tất định như #91: chờ sự kiện trên kênh, không ngủ đoán giờ; máy nhận/gửi giả cho phía sai giao thức.

use std::collections::HashMap;
use std::io::Read;

use tos_model::{
    Arch, FileItem, Item, ItemData, ItemId, ItemKind, LogicalPath, MachineInfo, Manifest,
    ModelError, PathRoot, RunContext, SCHEMA_VERSION,
};
use tos_package::{BaseInput, Completeness, PackageKey, PackageReader, Password};

use super::*;

const BASE: &str = "goi-nen";
const INC: &str = "goi-tang";
const HOST: &str = "MAY-CU-CUA-AN";

type Files = HashMap<u64, Vec<u8>>;

/// Dữ liệu mục: nội dung chính theo `ItemId`.
struct Data<'a>(&'a Files, u64);

impl ItemData for Data<'_> {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        assert!(name.is_none());
        Ok(Box::new(&self.0[&self.1][..]))
    }
}

fn file(id: u64, rel: &str, size: usize, mtime: u64) -> Item {
    Item {
        id: ItemId(id),
        group: "Tài liệu".into(),
        context: RunContext::Admin,
        owner: None,
        kind: ItemKind::File(FileItem {
            path: LogicalPath::new(PathRoot::ProgramData, rel).unwrap(),
            size: size as u64,
            attributes: 0,
            created_ft: 0,
            modified_ft: mtime,
            sddl: None,
            alt_streams: vec![],
            blake3: None,
        }),
    }
}

fn manifest(id: &str, items: Vec<Item>) -> Manifest {
    Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: id.into(),
        created_unix: 0,
        source: MachineInfo {
            hostname: HOST.into(),
            os_product: "Windows 11 Pro".into(),
            os_build: 26100,
            os_display_version: "24H2".into(),
            arch: Arch::X64,
            locale: "vi-VN".into(),
        },
        users: vec![],
        items,
        apps: vec![],
    }
}

/// Gói nền ở `root/<id>`: file 1 (sẽ không đổi), file 2 (sẽ đổi). `key` = mã hóa.
fn write_base(root: &Path, id: &str, key: Option<&PackageKey>) {
    let m = manifest(
        id,
        vec![
            file(1, r"a\giu.bin", 70_000, 10),
            file(2, r"a\doi.bin", 5_000, 10),
        ],
    );
    let data = Files::from([(1, vec![1; 70_000]), (2, vec![2; 5_000])]);
    let mut sink = FileSink::create(root, id).unwrap();
    let open = |it: &Item| Ok(Data(&data, it.id.0));
    match key {
        None => tos_package::write_package(&m, open, &mut sink).map(drop),
        Some(k) => tos_package::write_package_encrypted(&m, open, &mut sink, k).map(drop),
    }
    .unwrap();
}

/// Lần quét mới: file 1 như cũ, file 2 đổi cỡ và ngày sửa, file 3 mới.
fn new_scan(base: &BaseInput) -> (Manifest, Files) {
    let mut m = manifest(
        INC,
        vec![
            file(1, r"a\giu.bin", 70_000, 10),
            file(2, r"a\doi.bin", 6_000, 20),
            file(3, r"a\moi.bin", 3_000, 20),
        ],
    );
    m.base = Some(base.base_ref());
    let data = Files::from([
        (1, vec![1; 70_000]),
        (2, vec![7; 6_000]),
        (3, vec![8; 3_000]),
    ]);
    (m, data)
}

/// Nguồn trong RAM từ các blob đã `fetch`.
#[derive(Default)]
struct Mem(HashMap<String, Vec<u8>>);

impl PackageSource for Mem {
    fn list(&mut self) -> io::Result<Vec<String>> {
        let mut v: Vec<String> = self.0.keys().cloned().collect();
        v.sort();
        Ok(v)
    }
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        self.0
            .get(name)
            .cloned()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

fn fetch_base(link: &mut PairedLink) -> Mem {
    Mem([MANIFEST, INDEX]
        .into_iter()
        .map(|n| (n.to_string(), link.fetch(BASE, n).unwrap()))
        .collect())
}

fn candidate(id: &str) -> BaseCandidate {
    BaseCandidate {
        package_id: id.into(),
        created_unix: 1_700_000_000,
        source_hostname: HOST.into(),
    }
}

fn offer(ids: &'static [&'static str]) -> impl FnMut(&InfoContext) -> TargetReply + Send {
    |_| TargetReply {
        target: b"{}".to_vec(),
        bases: ids.iter().map(|id| candidate(id)).collect(),
    }
}

/// Hàm `fetch` như agent sẽ làm: đọc từ thư mục gói qua `FileSource` (chặn cỡ trước khi cấp phát).
fn serve_from(
    root: &Path,
    calls: Arc<AtomicU32>,
) -> impl FnMut(&FetchRequest<'_>) -> Result<Vec<u8>, FetchRefusal> + Send + use<> {
    let root = root.to_path_buf();
    move |req| {
        calls.fetch_add(1, Ordering::SeqCst);
        if !req.listed {
            return Err(FetchRefusal::NotListed);
        }
        FileSource::open(&root, req.package_id)
            .and_then(|mut s| s.get(req.name))
            .map_err(|_| FetchRefusal::Unreadable)
    }
}

/// Máy nhận (luồng riêng) luôn đồng ý mã; trả cả gói nền của gói vừa nhận.
type Served = JoinHandle<(io::Result<PathBuf>, Option<String>)>;

fn base_receiver(root: &Path, setup: impl FnOnce(&mut NetReceiver)) -> (SocketAddr, Seen, Served) {
    let mut r = NetReceiver::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    r.timeouts = quick();
    let seen = Seen::default();
    let s = seen.clone();
    r.on_event(move |e| s.lock().unwrap().push(e));
    setup(&mut r);
    let addr = r.local_addr().unwrap();
    let root = root.to_path_buf();
    let h = std::thread::spawn(move || {
        let got = r.serve(&root, &mut |_| true);
        let base = r.received_base().map(String::from);
        (got, base)
    });
    (addr, seen, h)
}

/// Chờ tới khi có một sự kiện thỏa `want` (sự kiện của các phiên trước, ví dụ mất kết nối khi drop link,
/// có thể tới trước). Hạn 10 giây chỉ là lưới an toàn.
fn wait_event(seen: &Seen, want: impl Fn(&SessionEvent) -> bool) -> Vec<SessionEvent> {
    wait_until(seen, |ev| ev.iter().any(&want))
}

/// Chờ tới khi danh sách sự kiện thỏa `done`.
fn wait_until(seen: &Seen, done: impl Fn(&[SessionEvent]) -> bool) -> Vec<SessionEvent> {
    let end = Instant::now() + Duration::from_secs(10);
    while !done(&seen.lock().unwrap()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    seen.lock().unwrap().clone()
}

fn protocol_event(seen: &Seen, what: &str) -> bool {
    let ev = wait_event(
        seen,
        |e| matches!(&e.kind, EventKind::Protocol(m) if m.contains(what)),
    );
    ev.iter()
        .any(|e| e.peer && matches!(&e.kind, EventKind::Protocol(m) if m.contains(what)))
}

fn refusal<T>(r: io::Result<T>) -> FetchRefusal {
    let Err(e) = r else {
        panic!("phải bị từ chối");
    };
    match e.get_ref().and_then(|x| x.downcast_ref::<Error>()) {
        Some(Error::BaseRefused(r)) => *r,
        _ => panic!("không phải BaseRefused: {e}"),
    }
}

/// Mật khẩu thử sinh lúc chạy (không có mật khẩu cố định trong mã).
fn test_password() -> Password {
    let nanos = std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_nanos();
    Password::new(format!("thu-{nanos:x}-{}", std::process::id())).unwrap()
}

fn read_back(root: &Path, m: &Manifest, want: &Files) {
    let (got, mut reader) = PackageReader::open_with_base(
        FileSource::open(root, INC).unwrap(),
        FileSource::open(root, BASE).unwrap(),
    )
    .unwrap();
    assert_eq!(got.items.len(), m.items.len());
    for item in &m.items {
        let mut buf = vec![];
        reader
            .item_data(item.id)
            .unwrap()
            .stream(None)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(&buf, &want[&item.id.0], "mục {}", item.id.0);
    }
}

#[test]
fn incremental_package_borrows_base_over_network_and_resumes_on_pinned_link() {
    let root = tmpdir("net-base-plain");
    write_base(&root, BASE, None);
    let calls = Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let r = root.clone();
    let (addr, _, h) = base_receiver(&root, move |rx| {
        rx.set_target_info(offer(&[BASE]));
        rx.set_fetch(serve_from(&r, c));
        rx.set_prune_check(|_| Ok(()));
    });
    let mut snd = sender();
    let mut link = snd.pair(addr, &mut |_| true).unwrap();
    assert!(link.paired_by_code());
    assert_eq!(link.base_candidates(), [candidate(BASE)]);
    let mut mem = fetch_base(&mut link);
    // Byte đúng như máy nhận lưu.
    let on_disk = fs::read(root.join(BASE).join(INDEX)).unwrap();
    assert_eq!(mem.0[INDEX], on_disk);
    let base = BaseInput::open(&mut mem).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(link); // người dùng còn chọn mục; kết nối đứt

    // Nối lại máy đã ghim trong lần chạy này (không hỏi mã): danh sách vẫn là gói đã cho lúc so mã, `fetch`
    // lại được (ADR 0016 mục 6: đứt giữa chừng thì kết nối lại và Fetch lại).
    let mut link = snd.pair(addr, &mut no_prompt).unwrap();
    assert!(!link.paired_by_code());
    assert_eq!(link.base_candidates(), [candidate(BASE)]);
    assert_eq!(link.fetch(BASE, INDEX).unwrap(), on_disk);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    let (m, data) = new_scan(&base);
    let apply: u64 = 70_000 + 6_000 + 3_000;
    let mut sink = link.open_incremental(INC, BASE, 9_000, apply).unwrap();
    sink.enable_prune();
    let index =
        tos_package::write_package_incremental(&m, |it| Ok(Data(&data, it.id.0)), &mut sink, &base)
            .unwrap();
    assert!(
        index.segments.iter().any(|s| s.base),
        "file 1 mượn khối nền"
    );
    let (dir, got_base) = h.join().unwrap();
    assert_eq!(dir.unwrap(), root.join(INC));
    assert_eq!(got_base.as_deref(), Some(BASE));
    assert!(
        root.join(BASE).join(MANIFEST).is_file(),
        "gói nền còn nguyên"
    );

    let mut sink = FileSink::create(&root, INC).unwrap();
    assert!(matches!(
        sink.verify_with_base(&root.join(BASE)),
        Ok(Completeness::Verified)
    ));
    read_back(&root, &m, &data);

    // Lỗi phân biệt được bằng kiểu: thiếu gói nền, gói nền khác.
    assert!(matches!(
        sink.verify_with_base(&root.join("khong-co")),
        Err(ModelError::BaseMissing(_))
    ));
    write_base(&root, "goi-khac", None);
    assert!(matches!(
        sink.verify_with_base(&root.join("goi-khac")),
        Err(ModelError::BaseMismatch(_))
    ));
    // `verify` không có gói nền không nhận gói tăng dần.
    assert!(sink.verify().is_err());
}

#[test]
fn encrypted_incremental_over_network_is_received_unverified_and_unlocks_with_base() {
    let root = tmpdir("net-base-enc");
    let pw = test_password();
    write_base(&root, BASE, Some(&PackageKey::derive(&pw, BASE).unwrap()));
    let r = root.clone();
    let (addr, _, h) = base_receiver(&root, move |rx| {
        rx.set_target_info(offer(&[BASE]));
        rx.set_fetch(serve_from(&r, Arc::default()));
        rx.set_prune_check(|_| Ok(()));
    });
    let mut snd = sender();
    let mut link = snd.pair(addr, &mut |_| true).unwrap();
    let mut mem = fetch_base(&mut link);
    // Dẫn xuất khóa chậm (bản debug, máy bận): không giữ kết nối chờ `open` trong lúc đó, vì máy nhận
    // chỉ chờ tới `Timeouts::idle`. Đóng kết nối, dẫn xuất xong mới nối lại máy đã ghim.
    drop(link);
    // Máy nhận trả bản mã như đang lưu.
    assert!(tos_package::is_encrypted_blob(&mem.0[MANIFEST]));
    let base = BaseInput::open_encrypted(&mut mem, &pw).unwrap();
    let (m, data) = new_scan(&base);
    let key = PackageKey::derive(&pw, INC).unwrap();
    let base_before = snapshot(&root.join(BASE));

    // Lần ghi trước dừng giữa chừng, để lại khối thừa và file tạm trong thư mục gói tăng dần.
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open_incremental(INC, BASE, 9_000, 79_000)
        .unwrap();
    let stale = tos_package::chunk_name(40);
    sink.put(&stale, &[5; 300]).unwrap();
    drop(sink);
    fs::write(root.join(INC).join("chunks").join("x.tmp"), b"tam").unwrap();

    // Nối lại máy đã ghim; writer mã hóa ghi thẳng qua mạng: index → prune → manifest.
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open_incremental(INC, BASE, 9_000, 79_000)
        .unwrap();
    sink.enable_prune();
    tos_package::write_package_incremental_encrypted(
        &m,
        |it| Ok(Data(&data, it.id.0)),
        &mut sink,
        &base,
        &key,
    )
    .unwrap();
    let (dir, got_base) = h.join().unwrap();
    assert!(!root.join(INC).join(&stale).exists(), "khối thừa đã dọn");
    assert!(!root.join(INC).join("chunks").join("x.tmp").exists());
    // Gói nền không đổi byte nào.
    assert_eq!(snapshot(&root.join(BASE)), base_before);
    assert_eq!(dir.unwrap(), root.join(INC));
    assert_eq!(got_base.as_deref(), Some(BASE));
    // Chưa có mật khẩu: chỉ "đủ blob".
    assert!(matches!(
        FileSink::create(&root, INC)
            .unwrap()
            .verify_with_base(&root.join(BASE)),
        Ok(Completeness::ReceivedUnverified)
    ));
    tos_package::unlock_with_base(
        &mut FileSource::open(&root, INC).unwrap(),
        &mut FileSource::open(&root, BASE).unwrap(),
        &pw,
    )
    .unwrap();
}

/// Mọi file trong thư mục (đường dẫn tương đối → byte).
fn snapshot(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.insert(p.strip_prefix(dir).unwrap().into(), fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// Index rõ của gói `id` (một khối).
fn index_json(id: &str, chunk: &[u8]) -> Vec<u8> {
    let index = tos_package::PackageIndex {
        package_id: id.into(),
        chunks: vec![tos_package::ChunkInfo {
            n: 0,
            blake3: hash(chunk),
            raw_size: chunk.len() as u64,
            stored_size: chunk.len() as u64,
        }],
        segments: vec![],
    };
    serde_json::to_vec(&index).unwrap()
}

fn prune_refusal(r: io::Result<()>) -> PruneRefusal {
    let e = r.expect_err("phải bị từ chối");
    match e.get_ref().and_then(|x| x.downcast_ref::<Error>()) {
        Some(Error::PruneRefused(r)) => *r,
        _ => panic!("không phải PruneRefused: {e}"),
    }
}

#[test]
fn prune_follows_writer_order_and_refuses_with_fixed_reasons() {
    let root = tmpdir("net-prune");
    let (addr, seen, h) = base_receiver(&root, |rx| {
        rx.set_prune_check(|id| match id {
            "goi-da-ap" => Err(PruneRefusal::Applied),
            "goi-dang-lam-nen" => Err(PruneRefusal::InUseAsBase),
            _ => Ok(()),
        });
    });
    let mut snd = sender();
    let chunk = vec![4; 500];
    let keep = tos_package::PackageIndex {
        package_id: String::new(),
        chunks: vec![],
        segments: vec![],
    };
    let stale = tos_package::chunk_name(9);
    let mut refused = 0;
    let mut check = |sink: io::Result<()>, want: PruneRefusal| {
        assert_eq!(prune_refusal(sink), want);
        refused += 1;
        let n = refused;
        let ev = wait_until(&seen, |ev| {
            ev.iter()
                .filter(|e| matches!(e.kind, EventKind::PruneRefused(_)))
                .count()
                >= n
        });
        assert!(
            ev.iter()
                .any(|e| matches!(e.kind, EventKind::PruneRefused(r) if r == want)),
            "{want:?}: {ev:?}"
        );
    };
    // Lần đầu so mã; các lần sau là nối lại máy đã ghim.
    let mut open = |id: &str| {
        let mut sink = snd.pair(addr, &mut |_| true).unwrap().open(id, 0).unwrap();
        sink.enable_prune();
        sink.put(&tos_package::chunk_name(0), &chunk).unwrap();
        sink
    };

    // Chưa có index trong kết nối này.
    let mut sink = open("p");
    check(sink.prune(&keep), PruneRefusal::NoIndex);
    // Kết nối đã cắt.
    assert!(sink.put(INDEX, &index_json("p", &chunk)).is_err());

    // Index có từ kết nối trước trên đĩa vẫn không đủ: phải nhận và kiểm trong chính kết nối này.
    let mut sink = open("p");
    sink.put(INDEX, &index_json("p", &chunk)).unwrap();
    drop(sink);
    let mut sink = open("p");
    check(sink.prune(&keep), PruneRefusal::NoIndex);

    // Đứt sau index; nối lại máy đã ghim, writer gửi lại index rồi prune: dọn được một lần; lần thứ hai theo
    // cùng index bị từ chối.
    let mut sink = open("p");
    sink.put(&stale, b"thua").unwrap();
    sink.put(INDEX, &index_json("p", &chunk)).unwrap();
    drop(sink);
    let mut sink = open("p");
    sink.put(INDEX, &index_json("p", &chunk)).unwrap();
    sink.prune(&keep).unwrap();
    assert!(!root.join("p").join(&stale).exists());
    assert!(
        root.join("p").join(tos_package::chunk_name(0)).exists(),
        "khối được index giữ"
    );
    check(sink.prune(&keep), PruneRefusal::Repeated);

    // Manifest tới trước prune.
    let mut sink = open("p");
    sink.put(INDEX, &index_json("p", &chunk)).unwrap();
    sink.put(MANIFEST, b"TOSENC manifest").unwrap();
    check(sink.prune(&keep), PruneRefusal::ManifestFirst);

    // Index thuộc gói khác.
    let mut sink = open("p");
    sink.put(INDEX, &index_json("goi-khac", &chunk)).unwrap();
    check(sink.prune(&keep), PruneRefusal::BadIndex);

    // Gói đang/đã áp, gói đang là gói nền của lần nhận khác (theo agent).
    for (id, want) in [
        ("goi-da-ap", PruneRefusal::Applied),
        ("goi-dang-lam-nen", PruneRefusal::InUseAsBase),
    ] {
        let mut sink = open(id);
        sink.put(&stale, b"thua").unwrap();
        sink.put(INDEX, &index_json(id, &chunk)).unwrap();
        check(sink.prune(&keep), want);
        assert!(
            root.join(id).join(&stale).exists(),
            "từ chối thì không xóa gì"
        );
    }

    // Trên dây chỉ có giá trị cố định.
    let m = Msg::PruneNack {
        reason: PruneRefusal::InUseAsBase,
    };
    assert_eq!(
        serde_json::to_string(&m).unwrap(),
        r#"{"t":"prune_nack","reason":"in_use_as_base"}"#
    );
    assert_eq!(
        serde_json::to_string(&Msg::Prune).unwrap(),
        r#"{"t":"prune"}"#
    );

    // Máy nhận vẫn phục vụ.
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open("q", 0)
        .unwrap();
    seal(&mut sink, "q", &[]);
    assert_eq!(h.join().unwrap().0.unwrap(), root.join("q"));
}

#[test]
fn prune_stays_local_until_the_sender_enables_it() {
    // Máy nhận chưa đặt `prune_check` (agent, CLI trước P6-1b), máy gửi chưa bật `prune`.
    let root = tmpdir("net-prune-off");
    let (addr, seen, h) = base_receiver(&root, |_| {});
    let m = manifest("p", vec![file(1, r"a\x.bin", 3_000, 10)]);
    let data = Files::from([(1, vec![6; 3_000])]);
    // (1) Gói rõ: writer bỏ qua `Unsupported`, gửi xong như trước giao thức 4.
    let mut sink = sender()
        .pair(addr, &mut |_| true)
        .unwrap()
        .open("p", 3_000)
        .unwrap();
    tos_package::write_package(&m, |it| Ok(Data(&data, it.id.0)), &mut sink).unwrap();
    assert_eq!(h.join().unwrap().0.unwrap(), root.join("p"));
    let keep = tos_package::PackageIndex {
        package_id: "p".into(),
        chunks: vec![],
        segments: vec![],
    };
    assert_eq!(
        sink.prune(&keep).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "{:?}",
        seen.lock().unwrap()
    );

    // (2) Gói mã hóa: lỗi tại máy gửi, không có `prune` trên dây (máy nhận chỉ thấy mất kết nối).
    let root = tmpdir("net-prune-off-enc");
    let (addr, seen, _h) = base_receiver(&root, |_| {});
    let key = PackageKey::derive(&test_password(), "q").unwrap();
    let m = manifest("q", vec![file(1, r"a\x.bin", 3_000, 10)]);
    let mut sink = sender()
        .pair(addr, &mut |_| true)
        .unwrap()
        .open("q", 3_000)
        .unwrap();
    let r =
        tos_package::write_package_encrypted(&m, |it| Ok(Data(&data, it.id.0)), &mut sink, &key);
    assert!(r.is_err());
    drop(sink);
    let ev = wait_event(&seen, |e| matches!(e.kind, EventKind::ConnectionLost));
    assert!(
        ev.iter()
            .any(|e| matches!(e.kind, EventKind::ConnectionLost)),
        "{ev:?}"
    );
    assert!(
        !ev.iter()
            .any(|e| matches!(e.kind, EventKind::PruneRefused(_) | EventKind::Protocol(_))),
        "{ev:?}"
    );
    assert!(root.join("q").join(INDEX).is_file());
    assert!(!root.join("q").join(MANIFEST).exists());
}

#[test]
fn prune_is_refused_until_the_receiver_can_check_package_state() {
    // Chưa đặt `set_prune_check` (agent trước P6-1b): mặc định từ chối, cắt kết nối, không đụng thư mục gói.
    let root = tmpdir("net-prune-none");
    let (addr, seen, h) = base_receiver(&root, |_| {});
    let mut snd = sender();
    let chunk = vec![4; 500];
    let stale = tos_package::chunk_name(9);
    let mut sink = snd.pair(addr, &mut |_| true).unwrap().open("p", 0).unwrap();
    sink.enable_prune(); // như máy gửi sửa đổi: gửi `prune` thô
    sink.put(&stale, b"thua").unwrap();
    sink.put(&tos_package::chunk_name(0), &chunk).unwrap();
    sink.put(INDEX, &index_json("p", &chunk)).unwrap();
    let before = snapshot(&root.join("p"));
    let keep = tos_package::PackageIndex {
        package_id: "p".into(),
        chunks: vec![],
        segments: vec![],
    };
    assert_eq!(prune_refusal(sink.prune(&keep)), PruneRefusal::NotReady);
    let ev = wait_event(&seen, |e| matches!(e.kind, EventKind::PruneRefused(_)));
    assert!(
        ev.iter()
            .any(|e| matches!(e.kind, EventKind::PruneRefused(PruneRefusal::NotReady))),
        "{ev:?}"
    );
    // Kết nối đã cắt; thư mục gói không đổi.
    assert!(sink.put(MANIFEST, b"{}").is_err());
    assert_eq!(snapshot(&root.join("p")), before);
    assert_eq!(
        serde_json::to_string(&Msg::PruneNack {
            reason: PruneRefusal::NotReady
        })
        .unwrap(),
        r#"{"t":"prune_nack","reason":"not_ready"}"#
    );
    // Máy nhận vẫn phục vụ.
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open("q", 0)
        .unwrap();
    seal(&mut sink, "q", &[]);
    assert_eq!(h.join().unwrap().0.unwrap(), root.join("q"));
}

#[test]
fn fetch_refusals_carry_fixed_reasons() {
    let root = tmpdir("net-base-nack");
    let (addr, _, h) = base_receiver(&root, |rx| {
        rx.set_target_info(offer(&[BASE]));
        rx.set_fetch(|req| match (req.listed, req.package_id) {
            (true, _) if req.name == INDEX => Err(FetchRefusal::Unreadable),
            (true, _) => Ok(b"manifest".to_vec()),
            (false, "goi-ro") => Err(FetchRefusal::NotEncrypted),
            (false, "goi-da-ap") => Err(FetchRefusal::Applied),
            // Hàm trả byte cho gói không có trong danh sách: transport vẫn không gửi.
            (false, _) => Ok(b"khong duoc gui".to_vec()),
        });
    });
    let mut link = sender().pair(addr, &mut |_| true).unwrap();
    assert_eq!(link.fetch(BASE, MANIFEST).unwrap(), b"manifest");
    assert_eq!(refusal(link.fetch(BASE, INDEX)), FetchRefusal::Unreadable);
    let ro = refusal(link.fetch("goi-ro", MANIFEST));
    assert_eq!(ro, FetchRefusal::NotEncrypted);
    assert_eq!(
        Error::BaseRefused(ro).to_string(),
        "Bản gửi trước chưa mã hóa, không dùng làm nền qua mạng được; gửi lại bản đầy đủ."
    );
    assert_eq!(
        refusal(link.fetch("goi-da-ap", INDEX)),
        FetchRefusal::Applied
    );
    assert_eq!(
        refusal(link.fetch("goi-la", MANIFEST)),
        FetchRefusal::NotListed
    );
    // Từ chối không làm hỏng kết nối.
    let mut sink = link.open("p", 0).unwrap();
    seal(&mut sink, "p", &[]);
    assert_eq!(h.join().unwrap().0.unwrap(), root.join("p"));

    // Trên dây chỉ có giá trị cố định.
    let m = Msg::FetchNack {
        name: INDEX.into(),
        reason: FetchRefusal::NotEncrypted,
    };
    assert_eq!(
        serde_json::to_string(&m).unwrap(),
        r#"{"t":"fetch_nack","name":"index.json","reason":"not_encrypted"}"#
    );
    let e = serde_json::from_str::<Msg>(r#"{"t":"fetch_nack","name":"x","reason":"/duong/dan"}"#);
    assert!(e.is_err());
}

#[test]
fn fetch_or_prune_before_agreed_cuts_the_connection() {
    let root = tmpdir("net-base-before-agreed");
    let calls = Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let r = root.clone();
    write_base(&root, BASE, None);
    let base_before = snapshot(&root.join(BASE));
    let (addr, seen, _h) = base_receiver(&root, move |rx| {
        rx.set_target_info(offer(&[BASE]));
        rx.set_fetch(serve_from(&r, c));
    });
    let d = quick().io;
    let fetch = Msg::Fetch {
        package_id: BASE.into(),
        name: MANIFEST.into(),
    };
    let protocol = |ev: &[SessionEvent]| {
        ev.iter()
            .filter(|e| matches!(e.kind, EventKind::Protocol(_)))
            .count()
    };
    // Gửi `m` thay cho bước tiếp theo của bắt tay; máy nhận phải cắt kết nối, không trả gì.
    let cut = |me: &Identity, m: &Msg, want_commit: bool| {
        let n = protocol(&seen.lock().unwrap());
        let (rt, mut s) = raw_client_as(addr, me);
        let got = rt.block_on(async {
            let hello = recv(&mut s, SMALL, d, "test").await.unwrap();
            let Msg::Hello { commit, .. } = hello else {
                panic!("{hello:?}")
            };
            assert_eq!(commit.is_some(), want_commit);
            send(&mut s, m, d).await.unwrap();
            recv(&mut s, SMALL, d, "test").await
        });
        assert!(got.is_err(), "{}: {got:?}", m.tag());
        let ev = wait_until(&seen, |ev| protocol(ev) > n);
        assert!(protocol(&ev) > n, "{}: {ev:?}", m.tag());
    };
    let me = Identity::new().unwrap();
    // Chưa so mã (máy nhận chưa ghim ai): `fetch`/`prune` thay cho `nonce`.
    cut(&me, &fetch, true);
    cut(&me, &Msg::Prune, true);
    // So mã xong (ghim `me`), rồi đứt.
    let (rt, mut s) = raw_client_as(addr, &me);
    rt.block_on(async {
        recv(&mut s, SMALL, d, "test").await.unwrap(); // hello
        assert!(matches!(agree(&mut s, d).await, Msg::Info { .. }));
    });
    drop((s, rt));
    // Nối lại máy đã ghim nhưng chưa gửi `agreed`: `fetch`/`prune` thay cho `agreed`.
    cut(&me, &fetch, false);
    cut(&me, &Msg::Prune, false);
    // Máy khác (ghim không khớp): bị từ chối ngay sau TLS, không đọc gì của nó.
    let (rt, mut s) = raw_client_as(addr, &Identity::new().unwrap());
    let got = rt.block_on(recv(&mut s, SMALL, d, "test"));
    assert!(matches!(got, Ok(Msg::Reject { .. })), "{got:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "không đọc gói nền");
    assert_eq!(snapshot(&root.join(BASE)), base_before);
}

#[test]
fn fetch_of_other_blobs_or_too_many_fetches_cuts_the_connection() {
    // Tên blob không phải manifest/index: cắt kết nối, không hỏi hàm `fetch`.
    let calls = Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let root = tmpdir("net-base-name");
    let r = root.clone();
    let (addr, seen, _h) = base_receiver(&root, move |rx| {
        rx.set_target_info(offer(&[BASE]));
        rx.set_fetch(serve_from(&r, c));
    });
    let mut link = sender().pair(addr, &mut |_| true).unwrap();
    assert_eq!(
        link.fetch(BASE, "chunks/000000.zst").unwrap_err().kind(),
        io::ErrorKind::InvalidInput,
        "phía gửi tự chặn"
    );
    let d = quick().io;
    let fetch = Msg::Fetch {
        package_id: BASE.into(),
        name: "chunks/000000.zst".into(),
    };
    let got = link.rt.block_on(async {
        send(&mut link.s, &fetch, d).await.unwrap();
        recv(&mut link.s, SMALL, d, "test").await
    });
    assert!(got.is_err(), "{got:?}");
    assert!(protocol_event(&seen, "manifest/index"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Quá `MAX_FETCHES` lần trên một kết nối: lần thứ 33 bị cắt.
    let root = tmpdir("net-base-many");
    let (addr, seen, _h) = base_receiver(&root, |rx| {
        rx.set_target_info(offer(&[BASE]));
        rx.set_fetch(|_| Ok(b"{}".to_vec()));
    });
    let mut link = sender().pair(addr, &mut |_| true).unwrap();
    for _ in 0..MAX_FETCHES {
        assert_eq!(link.fetch(BASE, INDEX).unwrap(), b"{}");
    }
    assert!(link.fetch(BASE, INDEX).is_err());
    assert!(protocol_event(&seen, "quá 32 lần"));
    // Kết nối hỏng giữa `fetch`: không dùng tiếp.
    assert_eq!(
        link.fetch(BASE, INDEX).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn open_is_checked_before_touching_unfinished_packages() {
    let root = tmpdir("net-base-open");
    let (addr, seen, h) = base_receiver(&root, |rx| {
        rx.set_target_info(offer(&[BASE, "goi-dang-ap"]));
        rx.set_base_check(|b| {
            if b == "goi-dang-ap" {
                Err(FetchRefusal::Applied)
            } else {
                Ok(())
            }
        });
    });
    let mut snd = sender();
    let chunk = (tos_package::chunk_name(0), vec![3; 1000]);
    let mut sink = snd.pair(addr, &mut |_| true).unwrap().open("p", 0).unwrap();
    sink.put(&chunk.0, &chunk.1).unwrap();
    drop(sink);
    let partial = root.join("p").join(&chunk.0);
    assert!(partial.is_file());

    // Gói nền không có trong danh sách: phía gửi tự chặn; máy gửi sửa đổi thì `reject_base`.
    let e = refusal(link_open_incremental(&mut snd, addr, "q", "goi-la"));
    assert_eq!(e, FetchRefusal::NotListed);
    let e = refusal(
        snd.pair(addr, &mut no_prompt)
            .unwrap()
            .open_core("q", 1, 2, Some("goi-la")),
    );
    assert_eq!(e, FetchRefusal::NotListed);
    // Gói nền vừa chuyển sang đang áp.
    let e = refusal(link_open_incremental(&mut snd, addr, "q", "goi-dang-ap"));
    assert_eq!(e, FetchRefusal::Applied);
    let refused = |e: &SessionEvent| matches!(e.kind, EventKind::BaseRefused(_));
    let ev = wait_until(&seen, |ev| ev.iter().filter(|e| refused(e)).count() >= 2);
    assert!(ev.iter().filter(|e| refused(e)).count() >= 2, "{ev:?}");

    // Số sai, gói nền trùng mã gói, mã gói trùng gói nền: cắt kết nối.
    for (n, (id, total, apply, base)) in [
        ("q", 3, 2, Some(BASE)),
        ("q", 1, 2, None),
        ("q", 1, 1, Some("q")),
        (BASE, 1, 1, None),
    ]
    .into_iter()
    .enumerate()
    {
        let r = snd
            .pair(addr, &mut no_prompt)
            .unwrap()
            .open_core(id, total, apply, base);
        assert!(r.is_err(), "{id} {total} {apply} {base:?}");
        let protocol = |e: &SessionEvent| matches!(e.kind, EventKind::Protocol(_));
        let ev = wait_until(&seen, |ev| ev.iter().filter(|e| protocol(e)).count() > n);
        assert!(
            ev.iter().filter(|e| protocol(e)).count() > n,
            "{id} {total} {apply} {base:?}: {ev:?}"
        );
    }
    assert!(partial.is_file(), "từ chối không xóa gói dở");
    assert!(!root.join("q").exists());
    assert!(!root.join(BASE).exists(), "không tạo thư mục gói nền");

    // Gói dở vẫn tiếp tục được.
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open("p", 0)
        .unwrap();
    assert!(sink.has(&chunk.0, &hash(&chunk.1)).unwrap());
    seal(&mut sink, "p", std::slice::from_ref(&chunk));
    assert_eq!(h.join().unwrap().0.unwrap(), root.join("p"));
}

fn snd_pair(snd: &mut NetSender, addr: SocketAddr) -> PairedLink {
    snd.pair(addr, &mut no_prompt).unwrap()
}

fn link_open_incremental(
    snd: &mut NetSender,
    addr: SocketAddr,
    id: &str,
    base: &str,
) -> io::Result<NetSink> {
    snd_pair(snd, addr).open_incremental(id, base, 1, 2)
}

/// Máy gửi nối tới máy nhận giả. Các test dùng nó kiểm lỗi máy gửi báo khi máy nhận giả trả sai, không kiểm tốc độ
/// bắt tay, nên dùng `patient()` (như #111). Với `quick()`, bắt tay 5 s đua với luồng máy nhận giả (luồng đó tạo
/// chứng chỉ sau khi đã trả địa chỉ): khi máy nghẽn nặng, máy gửi trượt `Timeout("bắt tay TLS")` hoặc
/// `Timeout("lời chào")` thay cho lỗi cần kiểm.
fn sender_to_fake() -> NetSender {
    let mut s = sender();
    s.timeouts = patient();
    s
}

/// Máy nhận giả: ghép bằng mã, gửi `info` có `bases`, rồi chạy `reply` (thường là trả một `fetch`).
fn fake_with_bases(
    bases: Vec<BaseCandidate>,
    reply: impl FnOnce(&Runtime, &mut server::TlsStream<TcpStream>) + Send + 'static,
) -> SocketAddr {
    fake_receiver(move |rt, s| {
        let d = patient().io;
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
                target: proto::Opaque("{}".into()),
                bases,
            };
            send(s, &info, d).await.unwrap();
        });
        reply(rt, s);
    })
}

fn answer_fetch(
    reply: impl FnOnce(String) -> Vec<Msg> + Send + 'static,
    data: Vec<u8>,
) -> impl FnOnce(&Runtime, &mut server::TlsStream<TcpStream>) + Send + 'static {
    move |rt, s| {
        let d = patient().io;
        rt.block_on(async {
            let Msg::Fetch { name, .. } = recv(s, SMALL, d, "test").await.unwrap() else {
                panic!("phải là fetch");
            };
            let msgs = reply(name);
            for (i, m) in msgs.iter().enumerate() {
                send(s, m, d).await.unwrap();
                if i == 0 && matches!(m, Msg::Put { .. }) {
                    s.write_all(&data).await.unwrap();
                }
            }
        });
    }
}

/// Các thông điệp máy nhận giả trả cho một `fetch` (theo tên blob được hỏi).
type Reply = Box<dyn FnOnce(String) -> Vec<Msg> + Send>;

#[test]
fn bad_fetch_replies_from_a_fake_receiver_are_errors_not_panics() {
    let put = |name: &str, len: u64| Msg::Put {
        name: name.into(),
        len,
        raw_len: 0,
    };
    let cases: Vec<(&str, Reply, Vec<u8>)> = vec![
        (
            "quá lớn",
            Box::new(move |n| vec![put(&n, MAX_METADATA_BLOB as u64 + 1)]),
            vec![],
        ),
        (
            "sai băm",
            Box::new(move |n| {
                vec![
                    put(&n, 5),
                    Msg::Seal {
                        blake3: hash(b"khac!"),
                    },
                ]
            }),
            b"abcde".to_vec(),
        ),
        (
            "trả sai blob",
            Box::new(move |_| vec![put(INDEX, 0), Msg::Seal { blake3: hash(b"") }]),
            vec![],
        ),
        (
            "không mong đợi",
            Box::new(move |_| {
                vec![Msg::FetchNack {
                    name: INDEX.into(),
                    reason: FetchRefusal::NotListed,
                }]
            }),
            vec![],
        ),
    ];
    for (what, reply, data) in cases {
        let addr = fake_with_bases(vec![candidate(BASE)], answer_fetch(reply, data));
        let mut link = sender_to_fake().pair(addr, &mut |_| true).unwrap();
        let e = link.fetch(BASE, MANIFEST).unwrap_err();
        assert!(e.to_string().contains(what), "{what}: {e}");
        assert_eq!(
            link.fetch(BASE, MANIFEST).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe,
            "{what}"
        );
    }
}

#[test]
fn bad_base_lists_are_refused_on_both_sides() {
    // Máy nhận giả gửi danh sách sai: máy gửi không ghép.
    let many: Vec<BaseCandidate> = (0..=MAX_BASE_CANDIDATES)
        .map(|i| candidate(&format!("goi-{i}")))
        .collect();
    let twice = vec![candidate("goi-a"), candidate("GOI-A")];
    let bad_id = vec![candidate(r"..\ngoai")];
    for (bases, what) in [
        (many, "quá nhiều"),
        (twice, "trùng"),
        (bad_id, "không hợp lệ"),
    ] {
        let addr = fake_with_bases(bases, |_, _| {});
        let e = sender_to_fake().pair(addr, &mut |_| true).err().unwrap();
        assert!(e.to_string().contains(what), "{what}: {e}");
    }

    // Agent máy đích đưa danh sách sai: lỗi của bên gọi, `serve` dừng với InvalidInput.
    let (addr, _, h) = base_receiver(&tmpdir("net-base-badlist"), |rx| {
        rx.set_target_info(|_| TargetReply {
            target: b"{}".to_vec(),
            bases: vec![candidate("goi-a"), candidate("goi-a")],
        });
    });
    assert!(sender().pair(addr, &mut |_| true).is_err());
    let e = h.join().unwrap().0.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");

    // Tên máy nguồn không lộ qua `Debug` (log chỉ có mã gói).
    assert!(!format!("{:?}", candidate(BASE)).contains(HOST));
}

#[test]
fn version_3_peers_stop_at_hello_both_ways() {
    // Máy gửi bản 4 gặp máy nhận bản 3: lỗi rõ, không gửi tiếp.
    let addr = fake_receiver(|rt, s| {
        let hello = Msg::Hello {
            version: 3,
            commit: Some([1; 32]),
        };
        rt.block_on(send(s, &hello, patient().io)).unwrap();
    });
    let e = sender_to_fake().pair(addr, &mut no_prompt).err().unwrap();
    assert!(e.to_string().contains("phiên bản 3, máy này 4"), "{e}");

    // Máy nhận bản 4 gặp máy gửi bản 3 (đọc lời chào bản 4 rồi đóng): máy nhận báo sự kiện, không treo,
    // vẫn phục vụ máy gửi bản 4 sau đó.
    let root = tmpdir("net-v3-sender");
    let (addr, seen, h) = base_receiver(&root, |_| {});
    let (rt, mut s) = raw_client(addr);
    let hello = rt
        .block_on(recv(&mut s, SMALL, quick().io, "test"))
        .unwrap();
    assert!(matches!(hello, Msg::Hello { version: 4, .. }), "{hello:?}");
    drop((s, rt));
    let ev = wait_events(&seen, 1);
    assert!(!ev[0].peer, "{ev:?}");
    let mut sink = sender().connect(addr, "p", &mut |_| true).unwrap();
    seal(&mut sink, "p", &[]);
    h.join().unwrap().0.unwrap();
}

fn open_refusal<T>(r: io::Result<T>) -> OpenRefusal {
    let Err(e) = r else {
        panic!("phải bị từ chối");
    };
    match e.get_ref().and_then(|x| x.downcast_ref::<Error>()) {
        Some(Error::OpenRefused(r)) => {
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(e.to_string(), r.to_string(), "máy gửi hiện lời cố định");
            *r
        }
        _ => panic!("không phải OpenRefused: {e}"),
    }
}

#[test]
fn open_is_refused_by_package_state_before_any_byte_is_written() {
    // ADR 0016 mục 5: gói cùng mã đang áp, đã áp hay đang làm nền của lần nhận dở thì không nhận đè.
    let root = tmpdir("net-open-check");
    // Gói "da-ap" còn thư mục từ lần nhận trước: không được đụng tới.
    let old = root.join("da-ap");
    fs::create_dir_all(old.join("chunks")).unwrap();
    fs::write(old.join(INDEX), b"index cu").unwrap();
    fs::write(old.join("chunks").join("c0.bin"), b"khoi cu").unwrap();
    let before = snapshot(&old);
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let a = asked.clone();
    let (addr, seen, h) = base_receiver(&root, move |rx| {
        rx.set_target_info(offer(&[BASE]));
        rx.set_open_check(move |id| {
            a.lock().unwrap().push(id.into());
            match id {
                "dang-ap" => Err(OpenRefusal::Applying),
                "da-ap" => Err(OpenRefusal::Applied),
                "lam-nen" => Err(OpenRefusal::InUseAsBase),
                _ => Ok(()),
            }
        });
    });
    let mut snd = sender();

    let link = snd.pair(addr, &mut |_| true).unwrap();
    assert_eq!(
        open_refusal(link.open("dang-ap", 10)),
        OpenRefusal::Applying
    );
    let link = snd.pair(addr, &mut no_prompt).unwrap();
    assert_eq!(open_refusal(link.open("da-ap", 10)), OpenRefusal::Applied);
    // Gói tăng dần: kiểm theo mã gói chạy trước khi đụng gói nền.
    let link = snd.pair(addr, &mut no_prompt).unwrap();
    assert_eq!(
        open_refusal(link.open_incremental("lam-nen", BASE, 5, 10)),
        OpenRefusal::InUseAsBase
    );

    let want = [
        OpenRefusal::Applying,
        OpenRefusal::Applied,
        OpenRefusal::InUseAsBase,
    ];
    let ev = wait_until(&seen, |ev| {
        want.iter()
            .all(|w| ev.iter().any(|e| e.kind == EventKind::OpenRefused(*w)))
    });
    for w in want {
        assert!(
            ev.iter().any(|e| e.kind == EventKind::OpenRefused(w)),
            "{ev:?}"
        );
    }
    // Không ghi byte nào: thư mục gói mới không có, thư mục cũ y nguyên.
    assert!(!root.join("dang-ap").exists());
    assert!(!root.join("lam-nen").exists());
    assert_eq!(snapshot(&old), before);
    assert_eq!(
        serde_json::to_string(&Msg::RejectOpen {
            reason: OpenRefusal::InUseAsBase
        })
        .unwrap(),
        r#"{"t":"reject_open","reason":"in_use_as_base"}"#
    );

    // Máy nhận vẫn phục vụ; gói được phép thì nhận như thường.
    let mut sink = snd
        .pair(addr, &mut no_prompt)
        .unwrap()
        .open("moi", 0)
        .unwrap();
    seal(&mut sink, "moi", &[]);
    assert_eq!(h.join().unwrap().0.unwrap(), root.join("moi"));
    assert_eq!(
        *asked.lock().unwrap(),
        ["dang-ap", "da-ap", "lam-nen", "moi"]
    );
}
