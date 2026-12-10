//! Khứ hồi writer → reader qua sink/source trong bộ nhớ.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

use proptest::prelude::*;
use tos_model::*;

use crate::write::{compressor, write_with};
use crate::*;

#[path = "crypt_tests.rs"]
mod crypt_tests;
#[path = "incremental_tests.rs"]
mod incremental_tests;
#[path = "narrow_tests.rs"]
mod narrow_tests;
#[path = "setting_tests.rs"]
mod setting_tests;

/// Gói trong bộ nhớ, đóng vai cả sink lẫn source.
#[derive(Clone, Default)]
struct Mem {
    blobs: BTreeMap<String, Vec<u8>>,
    puts: Vec<String>,
    /// `put` thứ `n` (đếm từ 0) báo lỗi: giả lập đứt giữa chừng.
    fail_at: Option<usize>,
    finished: bool,
}

impl PackageSink for Mem {
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        if self.fail_at == Some(self.puts.len()) {
            return Err(io::Error::other("đứt kết nối"));
        }
        self.blobs.insert(name.into(), data.to_vec());
        self.puts.push(name.into());
        Ok(())
    }
    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        Ok(self
            .blobs
            .get(name)
            .is_some_and(|b| blake3::hash(b).to_hex().as_str() == blake3))
    }
    fn finish(&mut self) -> io::Result<()> {
        self.finished = true;
        Ok(())
    }
    /// Xóa khối index không nhắc tới, như `FileSink::prune` (ADR 0015 mục 7).
    fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> {
        let keep: BTreeSet<String> = keep.chunks.iter().map(|c| chunk_name(c.n)).collect();
        self.blobs
            .retain(|name, _| !name.starts_with("chunks/") || keep.contains(name));
        Ok(())
    }
}

impl PackageSource for Mem {
    fn list(&mut self) -> io::Result<Vec<String>> {
        Ok(self.blobs.keys().cloned().collect())
    }
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        self.blobs
            .get(name)
            .cloned()
            .ok_or(io::ErrorKind::NotFound.into())
    }
}

/// Nội dung từng luồng: (mục, luồng) → byte.
type Files = BTreeMap<(ItemId, Option<String>), Vec<u8>>;
/// (nội dung chính, các luồng ADS)
type FileSpec<'a> = (Vec<u8>, Vec<(&'a str, Vec<u8>)>);

struct Data<'a>(&'a Files, ItemId);

impl ItemData for Data<'_> {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        Ok(Box::new(&self.0[&(self.1, name.map(String::from))][..]))
    }
}

/// Mỗi phần tử: (nội dung chính, các luồng ADS). Mục 0 là thư mục: mục không phải file bị bỏ qua.
fn package(files: Vec<FileSpec>) -> (Manifest, Files) {
    let item = |i: usize, kind| Item {
        id: ItemId(i as u64),
        group: "Tài liệu".into(),
        context: RunContext::Admin,
        owner: None,
        kind,
    };
    let mut items = vec![item(
        0,
        ItemKind::Directory(DirItem {
            path: LogicalPath::new(PathRoot::ProgramData, "a").unwrap(),
            attributes: 0,
            sddl: None,
        }),
    )];
    let mut data = Files::new();
    for (i, (main, ads)) in files.into_iter().enumerate() {
        let id = ItemId(i as u64 + 1);
        let alt_streams = ads
            .iter()
            .map(|(name, d)| AltStream {
                name: (*name).into(),
                size: d.len() as u64,
            })
            .collect();
        items.push(item(
            i + 1,
            ItemKind::File(FileItem {
                path: LogicalPath::new(PathRoot::ProgramData, format!(r"a\{i}.bin")).unwrap(),
                size: main.len() as u64,
                attributes: 0,
                created_ft: 0,
                modified_ft: 0,
                sddl: None,
                alt_streams,
                blake3: None,
            }),
        ));
        data.insert((id, None), main);
        for (name, d) in ads {
            data.insert((id, Some(name.into())), d);
        }
    }
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: "goi-thu".into(),
        created_unix: 0,
        source: MachineInfo {
            hostname: "may-cu".into(),
            os_product: "Windows 10 Pro".into(),
            os_build: 19045,
            os_display_version: "22H2".into(),
            arch: Arch::X64,
            locale: "vi-VN".into(),
        },
        users: vec![],
        items,
        apps: vec![],
    };
    (manifest, data)
}

fn write(
    m: &Manifest,
    files: &Files,
    sink: &mut Mem,
    chunk: usize,
) -> Result<PackageIndex, ModelError> {
    write_with(m, |item| Ok(Data(files, item.id)), sink, chunk)
}

/// Đọc lại mọi luồng qua `PackageReader` và so với dữ liệu gốc.
fn assert_reads_back(mem: &Mem, m: &Manifest, files: &Files) {
    let (manifest, mut reader) = PackageReader::open(mem.clone()).unwrap();
    assert_eq!(&manifest, m);
    assert!(
        reader.item_data(ItemId(0)).is_none(),
        "thư mục không có dữ liệu"
    );
    for ((id, name), want) in files {
        let mut data = reader.item_data(*id).unwrap();
        let mut got = vec![];
        data.stream(name.as_deref())
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == *want, "{id:?} {name:?}");
    }
}

fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
}

fn chunk_error(mem: Mem) -> String {
    let (_, mut reader) = PackageReader::open(mem).unwrap();
    let mut item = reader.item_data(ItemId(1)).unwrap();
    let mut r = item.stream(None).unwrap();
    r.read_to_end(&mut vec![]).unwrap_err().to_string()
}

#[test]
fn many_small_files_share_chunks_and_ads_round_trip() {
    let mut files: Vec<_> = (0..40).map(|i| (bytes(i * 7, i as u8), vec![])).collect();
    files.push((vec![], vec![])); // file rỗng
    let ads = vec![("Zone.Identifier", bytes(30, 1)), ("rong", vec![])];
    files.push((bytes(500, 9), ads));
    let (m, data) = package(files);
    let mut mem = Mem::default();
    let index = write(&m, &data, &mut mem, 256).unwrap();

    assert!(mem.finished);
    assert_eq!(mem.puts.last().map(String::as_str), Some(MANIFEST));
    let raw: Vec<u64> = index.chunks.iter().map(|c| c.raw_size).collect();
    assert!(raw[..raw.len() - 1].iter().all(|&r| r == 256), "{raw:?}");
    assert!(index.segments.iter().filter(|s| s.chunk == 0).count() > 1);
    let stored: PackageIndex = serde_json::from_slice(&mem.blobs[INDEX]).unwrap();
    assert_eq!(stored, index);
    assert_reads_back(&mem, &m, &data);
}

#[test]
fn exactly_and_just_over_chunk_size() {
    let c = CHUNK_SIZE as usize;
    let (m, data) = package(vec![(bytes(c, 0), vec![]), (bytes(c + 1, 7), vec![])]);
    let mut mem = Mem::default();
    let index = write_package(&m, |item| Ok(Data(&data, item.id)), &mut mem).unwrap();
    let sizes: Vec<u64> = index.chunks.iter().map(|c| c.raw_size).collect();
    assert_eq!(sizes, [CHUNK_SIZE, CHUNK_SIZE, 1]);
    assert_reads_back(&mem, &m, &data);
}

#[test]
fn resume_does_not_resend_chunks_already_there() {
    let (m, data) = package((0..10).map(|i| (bytes(300, i), vec![])).collect());
    let mut mem = Mem {
        fail_at: Some(4),
        ..Mem::default()
    };
    let err = write(&m, &data, &mut mem, 256).unwrap_err();
    assert!(
        err.to_string().contains("đứt kết nối"),
        "phải báo lỗi gốc của sink: {err}"
    );
    assert_eq!(mem.puts.len(), 4);
    assert!(
        !mem.blobs.contains_key(MANIFEST),
        "chưa xong thì chưa có manifest"
    );

    let first = std::mem::take(&mut mem.puts);
    mem.fail_at = None;
    let index = write(&m, &data, &mut mem, 256).unwrap();
    let chunk_puts = mem.puts.iter().filter(|n| n.starts_with("chunks/")).count();
    assert_eq!(chunk_puts, index.chunks.len() - 4);
    assert!(
        mem.puts.iter().all(|n| !first.contains(n)),
        "khối đã có bị gửi lại"
    );
    assert_reads_back(&mem, &m, &data);
}

#[test]
fn chunk_from_an_older_package_is_resent() {
    let (m, data) = package(vec![(bytes(100, 1), vec![])]);
    let mut mem = Mem::default();
    mem.blobs.insert(chunk_name(0), b"khoi cu".to_vec());
    write(&m, &data, &mut mem, 256).unwrap();
    assert!(mem.puts.contains(&chunk_name(0)));
    assert_reads_back(&mem, &m, &data);
}

#[test]
fn tampered_chunk_is_rejected_before_decompressing() {
    let (m, data) = package(vec![(bytes(1000, 3), vec![])]);
    let mut mem = Mem::default();
    write(&m, &data, &mut mem, 256).unwrap();
    mem.blobs.get_mut(&chunk_name(2)).unwrap()[5] ^= 1;
    let err = chunk_error(mem);
    assert!(err.contains("khối 2 sai băm"), "{err}");
}

#[test]
fn chunk_not_matching_raw_size_is_rejected() {
    let (m, data) = package(vec![(bytes(1000, 3), vec![])]);
    let mut mem = Mem::default();
    write(&m, &data, &mut mem, 4096).unwrap();
    // Kẻ gian sửa cả blob lẫn index cho khớp băm: blob giải ra nhiều (bom nén) hoặc ít hơn raw_size.
    for evil in [vec![0; 50_000_000], bytes(999, 0)] {
        let blob = zstd::bulk::compress(&evil, 1).unwrap();
        let mut index: PackageIndex = serde_json::from_slice(&mem.blobs[INDEX]).unwrap();
        index.chunks[0].blake3 = blake3::hash(&blob).to_hex().to_string();
        index.chunks[0].stored_size = blob.len() as u64;
        let mut bad = mem.clone();
        bad.blobs.insert(chunk_name(0), blob);
        bad.blobs
            .insert(INDEX.into(), serde_json::to_vec(&index).unwrap());
        let err = chunk_error(bad);
        assert!(err.contains("khối 0"), "{err}");
    }
}

#[test]
fn stream_size_must_match_manifest() {
    for len in [99, 101] {
        let (m, mut data) = package(vec![(bytes(100, 0), vec![])]);
        data.insert((ItemId(1), None), bytes(len, 0));
        let err = write(&m, &data, &mut Mem::default(), 256).unwrap_err();
        assert!(err.to_string().contains("đổi kích thước"), "{err}");
    }
}

#[test]
fn missing_data_for_an_item_is_an_error_not_an_empty_file() {
    let (m, data) = package(vec![(bytes(10, 0), vec![])]);
    let mut mem = Mem::default();
    write(&m, &data, &mut mem, 256).unwrap();
    let mut index: PackageIndex = serde_json::from_slice(&mem.blobs[INDEX]).unwrap();
    index.segments.clear();
    mem.blobs
        .insert(INDEX.into(), serde_json::to_vec(&index).unwrap());
    // Bản 4 (ADR 0016 mục 3): gói phải phủ mọi luồng cỡ > 0, thiếu đoạn bị từ chối ngay khi mở.
    let err = PackageReader::open(mem.clone()).err().unwrap();
    assert!(err.to_string().contains("thiếu dữ liệu"), "{err}");
    // Bản 1–3: mục không có đoạn = không nằm trong gói; mở được, đọc mục đó thì lỗi.
    set_version(&mut mem, 3);
    let (_, mut reader) = PackageReader::open(mem).unwrap();
    assert!(reader.item_data(ItemId(1)).unwrap().stream(None).is_err());
}

/// Ghi lại `manifest.json` (rõ) của gói trong `mem` với `schema_version` khác.
fn set_version(mem: &mut Mem, v: u32) {
    let mut m: Manifest = serde_json::from_slice(&mem.blobs[MANIFEST]).unwrap();
    m.schema_version = v;
    mem.blobs
        .insert(MANIFEST.into(), serde_json::to_vec(&m).unwrap());
}

/// Nén cùng dữ liệu bằng bộ nén của writer với 1, 2, 4 luồng: phải ra cùng byte.
fn assert_deterministic(len: u32) {
    let data: Vec<u8> = (0..len)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 & 0x3f)
        .collect();
    let out: Vec<Vec<u8>> = [1, 2, 4, 1]
        .into_iter()
        .map(|workers| compressor(workers).unwrap().compress(&data).unwrap())
        .collect();
    assert!(out.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn compression_is_deterministic() {
    // Tiếp tục khi đứt dựa vào việc nén lại cùng dữ liệu ra cùng băm, dù máy có bao nhiêu lõi.
    assert_deterministic(3_000_000);
}

#[test]
fn compression_is_deterministic_for_a_full_chunk() {
    assert_deterministic(CHUNK_SIZE as u32 - 1);
}

/// Đo pipeline: `cargo test -p tos-package --release -- --ignored --nocapture measure`.
/// Có pipeline thì "gửi 110 MB/s" ≈ max(đóng gói, gửi), không phải tổng hai số.
#[test]
#[ignore = "đo tốc độ, chạy tay bản release"]
fn measure_pipeline() {
    const FILE: u64 = 64 << 20;
    /// File giả: số giả ngẫu nhiên, file chẵn chỉ dùng 4 bit (nén được), file lẻ không nén được.
    struct Gen(u64, u64, u8);
    impl Read for Gen {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = out.len().min(self.1 as usize);
            for b in &mut out[..n] {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = (self.0 >> 32) as u8 & self.2;
            }
            self.1 -= n as u64;
            Ok(n)
        }
    }
    struct GenData(ItemId);
    impl ItemData for GenData {
        fn stream(&mut self, _: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
            let mask = if self.0.0.is_multiple_of(2) {
                0x0f
            } else {
                0xff
            };
            Ok(Box::new(Gen(self.0.0 * 7919 + 1, FILE, mask)))
        }
    }
    /// Sink giả lập đường truyền `mbps` (None = vô hạn).
    struct Wire(Option<f64>);
    impl PackageSink for Wire {
        fn put(&mut self, _: &str, data: &[u8]) -> io::Result<()> {
            if let Some(mbps) = self.0 {
                let secs = data.len() as f64 / (mbps * 1e6);
                std::thread::sleep(std::time::Duration::from_secs_f64(secs));
            }
            Ok(())
        }
        fn has(&mut self, _: &str, _: &str) -> io::Result<bool> {
            Ok(false)
        }
        fn finish(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let (mut m, _) = package(vec![]);
    let (template, _) = package(vec![(vec![], vec![])]);
    for i in 1..=8 {
        let mut item = template.items[1].clone();
        item.id = ItemId(i);
        if let ItemKind::File(f) = &mut item.kind {
            f.size = FILE;
            f.path.rel = format!("f{i}.bin");
        }
        m.items.push(item);
    }
    let total_mb = 8.0 * FILE as f64 / 1e6;
    let t = std::time::Instant::now();
    for it in &m.items[1..] {
        io::copy(&mut GenData(it.id).stream(None).unwrap(), &mut io::sink()).unwrap();
    }
    println!("riêng sinh dữ liệu giả: {:.2} s", t.elapsed().as_secs_f64());
    let mut stored = 0;
    for wire in [None, Some(110.0)] {
        let t = std::time::Instant::now();
        let index = write_package(&m, |it| Ok(GenData(it.id)), &mut Wire(wire)).unwrap();
        let secs = t.elapsed().as_secs_f64();
        stored = index.chunks.iter().map(|c| c.stored_size).sum::<u64>();
        println!(
            "dây {wire:?} MB/s: {secs:.2} s, {:.0} MB/s gốc",
            total_mb / secs
        );
    }
    println!(
        "gửi riêng {:.2} s ({:.0} MB sau nén / 110 MB/s)",
        stored as f64 / 110e6,
        stored as f64 / 1e6
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn any_layout_round_trips(
        sizes in proptest::collection::vec((0usize..300, proptest::option::of(0usize..40)), 0..8),
        chunk in 1usize..100,
    ) {
        let files = sizes
            .iter()
            .enumerate()
            .map(|(i, &(main, ads))| {
                let ads = ads.map(|n| ("Zone.Identifier", bytes(n, 200))).into_iter().collect();
                (bytes(main, i as u8), ads)
            })
            .collect();
        let (m, data) = package(files);
        let mut mem = Mem::default();
        let index = write(&m, &data, &mut mem, chunk).unwrap();
        validate(&m, &index, None).unwrap();
        prop_assert!(index.chunks.iter().all(|c| c.raw_size as usize <= chunk && c.raw_size > 0));
        assert_reads_back(&mem, &m, &data);
    }
}

/// ADR 0008 mục 2: lỗi đọc manifest/index hỏng không trích dữ liệu đầu vào (bí mật giả).
#[test]
fn corrupt_manifest_error_does_not_quote_input() {
    const SECRET: &str = "test-password";
    let (m, data) = package(vec![(bytes(10, 0), vec![])]);
    let mut mem = Mem::default();
    write(&m, &data, &mut mem, 256).unwrap();
    let good: serde_json::Value = serde_json::from_slice(&mem.blobs[MANIFEST]).unwrap();

    let mut wrong_type = good.clone();
    wrong_type["schema_version"] = SECRET.into();
    let mut unknown_variant = good.clone();
    unknown_variant["items"][0]["kind"]["type"] = SECRET.into();
    let cases = [
        (MANIFEST, serde_json::to_vec(&wrong_type).unwrap()),
        (MANIFEST, serde_json::to_vec(&unknown_variant).unwrap()),
        (
            MANIFEST,
            format!(r#"{{"package_id": "{SECRET}""#).into_bytes(),
        ),
        (INDEX, format!(r#"{{"package_id": {SECRET}}}"#).into_bytes()),
    ];
    for (name, blob) in cases {
        let mut bad = mem.clone();
        bad.blobs.insert(name.into(), blob);
        let err = PackageReader::open(bad).err().unwrap().to_string();
        assert!(!err.contains(SECRET), "lộ dữ liệu đầu vào: {err}");
        assert!(err.contains(name) && err.contains("dòng 1"), "{err}");
    }
}
