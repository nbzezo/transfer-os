//! ADR 0016: gói tăng dần (mục "Kiểm tra (tiêu chí xong của P6-1a)"). Module con của `rw_tests`. Mật khẩu thử sinh
//! lúc chạy (`crypt_tests::pw_str`), Argon2 tham số nhỏ nhất.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Read};

use tos_model::*;

use super::crypt_tests::{argon2_runs, key_for, pw, pw_str, unlock_pw, wrong_pw_str};
use super::{Files, Mem, bytes, package, set_version};
use crate::crypt::seal_manifest;
use crate::write::write_core;
use crate::*;

const BASE: &str = "goi-nen";
const INC: &str = "goi-moi";
const CHUNK: usize = 256;

/// Một file của lần quét: đường dẫn (dưới `ProgramData`), nội dung, ngày sửa, các ADS.
struct F {
    rel: &'static str,
    data: Vec<u8>,
    mtime: u64,
    ads: Vec<(&'static str, Vec<u8>)>,
}

fn f(rel: &'static str, data: Vec<u8>, mtime: u64) -> F {
    F {
        rel,
        data,
        mtime,
        ads: vec![],
    }
}

/// Manifest của một lần quét: id từ `first_id`, theo thứ tự `files` (id không ổn định giữa hai lần quét).
fn scan(package_id: &str, first_id: u64, files: &[F]) -> (Manifest, Files) {
    let (mut m, _) = package(vec![]);
    m.package_id = package_id.into();
    m.items.clear();
    let mut data = Files::new();
    for (i, file) in files.iter().enumerate() {
        let id = ItemId(first_id + i as u64);
        m.items.push(Item {
            id,
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: None,
            kind: ItemKind::File(FileItem {
                path: LogicalPath::new(PathRoot::ProgramData, file.rel).unwrap(),
                size: file.data.len() as u64,
                attributes: 0,
                created_ft: 0,
                modified_ft: file.mtime,
                sddl: None,
                alt_streams: file
                    .ads
                    .iter()
                    .map(|(name, d)| AltStream {
                        name: (*name).into(),
                        size: d.len() as u64,
                    })
                    .collect(),
                blake3: None,
            }),
        });
        data.insert((id, None), file.data.clone());
        for (name, d) in &file.ads {
            data.insert((id, Some((*name).into())), d.clone());
        }
    }
    (m, data)
}

/// Nguồn giả đếm lần mở mục và lần đọc luồng chính.
#[derive(Default)]
struct Counts {
    opened: RefCell<Vec<ItemId>>,
    mains: RefCell<Vec<ItemId>>,
}

struct Counted<'a> {
    files: &'a Files,
    id: ItemId,
    counts: &'a Counts,
}

impl ItemData for Counted<'_> {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        if name.is_none() {
            self.counts.mains.borrow_mut().push(self.id);
        }
        Ok(Box::new(
            &self.files[&(self.id, name.map(String::from))][..],
        ))
    }
}

fn write_inc(
    m: &Manifest,
    files: &Files,
    sink: &mut Mem,
    base: &BaseInput,
    key: Option<&PackageKey>,
    counts: &Counts,
) -> Result<PackageIndex, ModelError> {
    let open = |item: &Item| {
        counts.opened.borrow_mut().push(item.id);
        Ok(Counted {
            files,
            id: item.id,
            counts,
        })
    };
    write_core(m, open, sink, CHUNK, key, Some(base))
}

fn plain_base(files: &[F]) -> (Mem, Manifest, Files) {
    let (m, data) = scan(BASE, 1, files);
    let mut mem = Mem::default();
    super::write(&m, &data, &mut mem, CHUNK).unwrap();
    (mem, m, data)
}

/// Mọi luồng của mọi mục `File` đọc qua `reader`.
fn read_all(reader: &mut PackageReader<Mem>, m: &Manifest) -> Result<Files, String> {
    let mut out = Files::new();
    for item in &m.items {
        let ItemKind::File(file) = &item.kind else {
            continue;
        };
        let names =
            std::iter::once(None).chain(file.alt_streams.iter().map(|s| Some(s.name.clone())));
        for name in names {
            let mut buf = vec![];
            let mut data = reader.item_data(item.id).ok_or("item_data = None")?;
            data.stream(name.as_deref())
                .map_err(|e| e.to_string())?
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            out.insert((item.id, name), buf);
        }
    }
    Ok(out)
}

fn base_files() -> Vec<F> {
    vec![
        f(r"a\a.bin", bytes(700, 1), 10), // trải nhiều khối, không đổi
        f(r"a\b.bin", bytes(300, 2), 10), // đổi cỡ
        f(r"a\c.bin", bytes(200, 3), 10), // giữ cỡ, đổi ngày sửa (và nội dung)
        f(r"a\d.bin", bytes(100, 4), 10), // bị xóa
        F {
            rel: r"a\e.bin", // nội dung không đổi, ADS đổi
            data: bytes(400, 5),
            mtime: 10,
            ads: vec![("Zone.Identifier", bytes(20, 6))],
        },
    ]
}

fn new_files() -> Vec<F> {
    vec![
        f(r"a\f.bin", bytes(50, 8), 30),   // mới
        f(r"A\A.BIN", bytes(700, 1), 10),  // không đổi (so `rel` không phân biệt hoa thường)
        f(r"a\b.bin", bytes(310, 2), 20),  // đổi cỡ
        f(r"a\c.bin", bytes(200, 30), 20), // giữ cỡ, đổi ngày sửa
        F {
            rel: r"a\e.bin",
            data: bytes(400, 5),
            mtime: 10,
            ads: vec![("Zone.Identifier", bytes(25, 7))],
        },
    ]
}

/// Gói nền + gói tăng dần (rõ) của kịch bản chính. Trả (nền, tăng dần, manifest mới, dữ liệu mới, index).
fn scenario() -> (Mem, Mem, Manifest, Files, PackageIndex, Counts) {
    let (mut base_mem, _, _) = plain_base(&base_files());
    let base = BaseInput::open(&mut base_mem).unwrap();
    let (mut m, data) = scan(INC, 11, &new_files());
    m.base = Some(base.base_ref());
    let counts = Counts::default();
    let mut inc = Mem::default();
    let index = write_inc(&m, &data, &mut inc, &base, None, &counts).unwrap();
    (base_mem, inc, m, data, index, counts)
}

#[test]
fn incremental_writes_only_changed_data_and_reads_the_new_scan() {
    let (base_mem, inc, m, data, index, counts) = scenario();
    let (fid, aid, bid, cid, eid) = (ItemId(11), ItemId(12), ItemId(13), ItemId(14), ItemId(15));
    // File không đổi không được mở; file chỉ đổi ADS được mở nhưng không đọc luồng chính.
    assert_eq!(*counts.opened.borrow(), [fid, bid, cid, eid]);
    assert_eq!(*counts.mains.borrow(), [fid, bid, cid]);
    // Khối của gói tăng dần chỉ chứa dữ liệu đổi/mới: f + b + c + ADS mới của e.
    let raw: u64 = index.chunks.iter().map(|c| c.raw_size).sum();
    assert_eq!(raw, 50 + 310 + 200 + 25);
    // Luồng chính của a và e mượn khối nền, item theo id mới.
    let borrowed: Vec<_> = index.segments.iter().filter(|s| s.base).collect();
    assert!(borrowed.iter().all(|s| s.stream.is_none()));
    let lens = |id| {
        borrowed
            .iter()
            .filter(|s| s.item == id)
            .map(|s| s.len)
            .sum::<u64>()
    };
    assert_eq!((lens(aid), lens(eid)), (700, 400));
    assert!(borrowed.len() > 2, "a.bin trải nhiều khối nền");
    // File đã xóa không có trong manifest.
    let rels: Vec<_> = m
        .items
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::File(f) => Some(f.path.rel.to_lowercase()),
            _ => None,
        })
        .collect();
    assert!(!rels.contains(&r"a\d.bin".to_string()));
    // Đọc ra đúng byte của lần quét mới.
    let (back, mut reader) = PackageReader::open_with_base(inc.clone(), base_mem.clone()).unwrap();
    assert_eq!(back, m);
    assert_eq!(read_all(&mut reader, &m).unwrap(), data);
    assert!(!reader.encrypted());
    // check_complete_with_base: khối của gói và mọi khối nền được mượn.
    let (mut src, mut base_src) = (inc, base_mem);
    assert_eq!(
        check_complete_with_base(&mut src, &mut base_src, INC).unwrap(),
        Completeness::Verified
    );
}

/// Dùng lại theo khóa chặt `strict_key` (P6-3): `a\K.bin` dùng lại `a\k.bin` của gói nền, còn `a\\u{212A}.bin`
/// (dấu Kelvin, NTFS coi là tệp khác) cùng cỡ và giờ sửa thì không mượn nội dung của `a\k.bin`.
#[test]
fn reuse_key_follows_ntfs_names() {
    let (mut base_mem, _, _) = plain_base(&[f(r"a\k.bin", bytes(100, 1), 10)]);
    let base = BaseInput::open(&mut base_mem).unwrap();
    for (rel, reused) in [(r"a\K.bin", true), ("a\\\u{212A}.bin", false)] {
        let (mut m, data) = scan(INC, 11, &[f(rel, bytes(100, 1), 10)]);
        m.base = Some(base.base_ref());
        let counts = Counts::default();
        let mut inc = Mem::default();
        let index = write_inc(&m, &data, &mut inc, &base, None, &counts).unwrap();
        assert_eq!(index.segments.iter().any(|s| s.base), reused, "{rel:?}");
    }
}

/// `reused_bytes` khớp đúng gói tăng dần đã ghi: bằng tổng đoạn mượn, và tổng byte trừ nó bằng byte đã đóng gói.
#[test]
fn reused_bytes_matches_the_written_incremental_package() {
    let (mut base_mem, _, m, _, index, _) = scenario();
    let base = BaseInput::open(&mut base_mem).unwrap();
    let reused = reused_bytes(&m, &base);
    let borrowed: u64 = index
        .segments
        .iter()
        .filter(|s| s.base)
        .map(|s| s.len)
        .sum();
    assert_eq!(reused, borrowed);
    assert_eq!(reused, 700 + 400);
    let total: u64 = m
        .items
        .iter()
        .map(|i| match &i.kind {
            ItemKind::File(f) => f.size + f.alt_streams.iter().map(|s| s.size).sum::<u64>(),
            _ => 0,
        })
        .sum();
    let packed: u64 = index.chunks.iter().map(|c| c.raw_size).sum();
    assert_eq!(total - reused, packed);
    // Gói nền mã hóa: cùng quy tắc (cùng `Reuse`).
    let (enc_base, inc, m, _) = encrypted_scenario();
    let mut enc_src = enc_base;
    let base = BaseInput::open_encrypted(&mut enc_src, &pw()).unwrap();
    let idx: PackageIndex = serde_json::from_slice(&inc.blobs[INDEX]).unwrap();
    let borrowed: u64 = idx.segments.iter().filter(|s| s.base).map(|s| s.len).sum();
    assert_eq!(reused_bytes(&m, &base), borrowed);
}

#[test]
fn incremental_without_changes_has_no_chunks_and_still_reads() {
    let files = vec![f(r"a\a.bin", bytes(700, 1), 10), f(r"a\z.bin", vec![], 10)];
    let (mut base_mem, _, _) = plain_base(&files);
    let base = BaseInput::open(&mut base_mem).unwrap();
    let (mut m, data) = scan(INC, 40, &files);
    m.base = Some(base.base_ref());
    let counts = Counts::default();
    let mut inc = Mem::default();
    let index = write_inc(&m, &data, &mut inc, &base, None, &counts).unwrap();
    assert!(index.chunks.is_empty());
    assert!(counts.opened.borrow().is_empty());
    assert!(!inc.blobs.keys().any(|k| k.starts_with("chunks/")));
    let (_, mut reader) = PackageReader::open_with_base(inc.clone(), base_mem.clone()).unwrap();
    assert_eq!(read_all(&mut reader, &m).unwrap(), data);
    assert_eq!(
        check_complete_with_base(&mut inc, &mut base_mem, INC).unwrap(),
        Completeness::Verified
    );
}

#[test]
fn incremental_write_is_deterministic() {
    let (_, first, ..) = scenario();
    let (_, again, ..) = scenario();
    assert_eq!(first.blobs, again.blobs);
}

/// Như `scenario` nhưng thay `blob` của gói nền sau khi ghi gói tăng dần.
fn with_base_blob(name: &str, edit: impl FnOnce(Vec<u8>) -> Vec<u8>) -> (Mem, Mem) {
    let (mut base, inc, ..) = scenario();
    let old = base.blobs.remove(name).unwrap();
    base.blobs.insert(name.into(), edit(old));
    (base, inc)
}

fn open_err(inc: &Mem, base: &Mem) -> ModelError {
    PackageReader::open_with_base(inc.clone(), base.clone())
        .err()
        .unwrap()
}

/// Ghi lại `index.json` (rõ) của gói tăng dần sau khi sửa.
fn edit_index(mem: &mut Mem, edit: impl FnOnce(&mut PackageIndex)) {
    let mut ix: PackageIndex = serde_json::from_slice(&mem.blobs[INDEX]).unwrap();
    edit(&mut ix);
    mem.blobs
        .insert(INDEX.into(), serde_json::to_vec(&ix).unwrap());
}

fn edit_manifest(mem: &mut Mem, edit: impl FnOnce(&mut Manifest)) {
    let mut m: Manifest = serde_json::from_slice(&mem.blobs[MANIFEST]).unwrap();
    edit(&mut m);
    mem.blobs
        .insert(MANIFEST.into(), serde_json::to_vec(&m).unwrap());
}

#[test]
fn open_with_base_rejects_a_different_base() {
    // Cùng nội dung, khác byte (JSON gọn thay vì có thụt lề): băm khác → BaseMismatch.
    let compact = |b: Vec<u8>| {
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        serde_json::to_vec(&v).unwrap()
    };
    for (name, what) in [(INDEX, "index.json"), (MANIFEST, "manifest.json")] {
        let (base, inc) = with_base_blob(name, compact);
        let err = open_err(&inc, &base);
        assert!(
            matches!(&err, ModelError::BaseMismatch(w) if w.contains(what)),
            "{err}"
        );
    }
    // Sai băm trong `manifest.base` của gói tăng dần (gói rõ: sửa được, vẫn bị bắt).
    for field in 0..2 {
        let (base, mut inc, ..) = scenario();
        edit_manifest(&mut inc, |m| {
            let r = m.base.as_mut().unwrap();
            let h = if field == 0 {
                &mut r.index_blake3
            } else {
                &mut r.manifest_blake3
            };
            *h = "0".repeat(64);
        });
        let err = open_err(&inc, &base);
        assert!(matches!(err, ModelError::BaseMismatch(_)), "{err}");
    }
    // Gói nền là gói tăng dần.
    let (_, inc, ..) = scenario();
    let err = BaseInput::open(&mut inc.clone()).unwrap_err();
    assert!(matches!(err, ModelError::BaseMismatch(_)), "{err}");
    let err = open_err(&inc, &inc);
    assert!(matches!(err, ModelError::BaseMismatch(_)), "{err}");
}

#[test]
fn missing_base_is_base_missing() {
    let (base, inc, m, _, index, _) = scenario();
    // Không đưa gói nền: kiểu lỗi riêng, không phải so chuỗi.
    let err = PackageReader::open(inc.clone()).err().unwrap();
    assert!(matches!(err, ModelError::BaseMissing(_)), "{err}");
    assert!(matches!(
        validate(&m, &index, None),
        Err(ModelError::BaseMissing(_))
    ));
    assert!(matches!(
        check_complete(&mut inc.clone(), INC),
        Err(ModelError::BaseMissing(_))
    ));
    // Thư mục gói nền trống hoặc thiếu một blob metadata.
    let err = open_err(&inc, &Mem::default());
    assert!(matches!(err, ModelError::BaseMissing(_)), "{err}");
    for name in [INDEX, MANIFEST] {
        let mut b = base.clone();
        b.blobs.remove(name);
        let err = open_err(&inc, &b);
        assert!(matches!(err, ModelError::BaseMissing(_)), "{name}: {err}");
    }
    // Thiếu một khối nền được mượn.
    let mut b = base.clone();
    let borrowed = index.segments.iter().find(|s| s.base).unwrap().chunk;
    b.blobs.remove(&chunk_name(borrowed));
    let err = check_complete_with_base(&mut inc.clone(), &mut b, INC).unwrap_err();
    assert!(matches!(err, ModelError::BaseMissing(_)), "{err}");
}

#[test]
fn open_with_base_rejects_bad_borrowed_segments() {
    let (base, inc, ..) = scenario();
    // Đoạn mượn trong gói không có `base`.
    let mut no_base = inc.clone();
    edit_manifest(&mut no_base, |m| m.base = None);
    let err = PackageReader::open(no_base.clone()).err().unwrap();
    assert!(err.to_string().contains("đoạn mượn"), "{err}");
    let err = open_err(&no_base, &base);
    assert!(err.to_string().contains("không phải gói tăng dần"), "{err}");
    // Khối nền không tồn tại.
    let mut bad = inc.clone();
    edit_index(&mut bad, |ix| {
        ix.segments.iter_mut().find(|s| s.base).unwrap().chunk = 999
    });
    let err = open_err(&bad, &base);
    assert!(err.to_string().contains("không có trong gói nền"), "{err}");
    // `offset + len` vượt `raw_size` của khối nền.
    let mut bad = inc.clone();
    edit_index(&mut bad, |ix| {
        let s = ix.segments.iter_mut().find(|s| s.base).unwrap();
        s.offset = CHUNK as u64 - s.len + 1;
    });
    let err = open_err(&bad, &base);
    assert!(err.to_string().contains("vượt giới hạn khối nền"), "{err}");
    // Dạng đoạn mượn (bước 1): luồng ADS, độ dài 0.
    for edit in [
        (|s: &mut Segment| s.stream = Some("Zone.Identifier".into())) as fn(&mut Segment),
        |s: &mut Segment| s.len = 0,
    ] {
        let mut bad = inc.clone();
        edit_index(&mut bad, |ix| {
            edit(ix.segments.iter_mut().find(|s| s.base).unwrap())
        });
        let err = open_err(&bad, &base);
        assert!(err.to_string().contains("đoạn mượn"), "{err}");
    }
}

#[test]
fn modified_base_chunk_is_caught() {
    let (_, _, _, _, index, _) = scenario();
    let n = index.segments.iter().find(|s| s.base).unwrap().chunk;
    // Sửa một byte, giữ nguyên cỡ.
    let (mut base, mut inc) = with_base_blob(&chunk_name(n), |mut b| {
        b[5] ^= 1;
        b
    });
    let err = check_complete_with_base(&mut inc, &mut base, INC).unwrap_err();
    assert!(matches!(err, ModelError::BaseMismatch(_)), "{err}");
    // Mở được (metadata đúng), đọc tới khối hỏng thì lỗi sai băm, không ra byte sai.
    let (m, mut reader) = PackageReader::open_with_base(inc, base).unwrap();
    let err = read_all(&mut reader, &m).unwrap_err();
    assert!(err.contains("sai băm"), "{err}");
}

#[test]
fn incremental_into_the_base_package_is_refused_before_writing() {
    let (mut base_mem, _, _) = plain_base(&base_files());
    let base = BaseInput::open(&mut base_mem).unwrap();
    let before = base_mem.blobs.clone();
    for id in ["GOI-NEN", BASE] {
        let (mut m, data) = scan(id, 11, &new_files());
        m.base = Some(base.base_ref());
        let counts = Counts::default();
        let mut sink = base_mem.clone();
        let err = write_inc(&m, &data, &mut sink, &base, None, &counts).unwrap_err();
        assert!(err.to_string().contains("mã gói nền"), "{err}");
        assert_eq!(sink.blobs, before, "thư mục gói nền không đổi byte nào");
        assert_eq!(sink.puts, base_mem.puts, "không put gì thêm");
        assert!(counts.opened.borrow().is_empty());
    }
    // Manifest không tham chiếu đúng gói nền đã đưa, hoặc thiếu `base`.
    let (mut m, data) = scan(INC, 11, &new_files());
    let counts = Counts::default();
    let err = write_inc(&m, &data, &mut Mem::default(), &base, None, &counts).unwrap_err();
    assert!(err.to_string().contains("không tham chiếu"), "{err}");
    let mut r = base.base_ref();
    r.index_blake3 = "0".repeat(64);
    m.base = Some(r);
    let err = write_inc(&m, &data, &mut Mem::default(), &base, None, &counts).unwrap_err();
    assert!(err.to_string().contains("gói nền khác"), "{err}");
    m.base = Some(base.base_ref());
    let err = write_package(&m, |i| Ok(super::Data(&data, i.id)), &mut Mem::default()).unwrap_err();
    assert!(
        err.to_string().contains("write_package_incremental"),
        "{err}"
    );
}

/// Nguồn đếm số lần `get` từng blob.
struct CountingSource {
    inner: Mem,
    gets: BTreeMap<String, usize>,
}

impl PackageSource for CountingSource {
    fn list(&mut self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        *self.gets.entry(name.into()).or_default() += 1;
        self.inner.get(name)
    }
}

#[test]
fn base_input_reads_each_blob_once() {
    let (mem, m, _) = plain_base(&base_files());
    let mut src = CountingSource {
        inner: mem.clone(),
        gets: BTreeMap::new(),
    };
    let base = BaseInput::open(&mut src).unwrap();
    assert_eq!(
        src.gets,
        BTreeMap::from([(INDEX.into(), 1), (MANIFEST.into(), 1)])
    );
    assert_eq!(base.manifest(), &m);
    assert_eq!(base.package_id(), BASE);
    let r = base.base_ref();
    assert_eq!(
        r.index_blake3,
        blake3::hash(&mem.blobs[INDEX]).to_hex().as_str()
    );
    assert_eq!(
        r.manifest_blake3,
        blake3::hash(&mem.blobs[MANIFEST]).to_hex().as_str()
    );
    // Debug không in manifest (ADR 0008).
    let dbg = format!("{base:?}");
    assert!(!dbg.contains("a.bin") && dbg.contains(BASE), "{dbg}");

    // Gói nền mã hóa: cũng một lần mỗi blob, kể cả giải mã + xác thực.
    let enc = encrypted_base(&base_files());
    let mut src = CountingSource {
        inner: enc,
        gets: BTreeMap::new(),
    };
    BaseInput::open_encrypted(&mut src, &pw()).unwrap();
    assert_eq!(
        src.gets,
        BTreeMap::from([(INDEX.into(), 1), (MANIFEST.into(), 1)])
    );
}

// --- mã hóa ---

fn encrypted_base(files: &[F]) -> Mem {
    let (m, data) = scan(BASE, 1, files);
    let mut mem = Mem::default();
    let key = key_for(BASE);
    write_core(
        &m,
        |i| Ok(super::Data(&data, i.id)),
        &mut mem,
        CHUNK,
        Some(&key),
        None,
    )
    .unwrap();
    mem
}

/// Gói nền + gói tăng dần cùng mã hóa với một mật khẩu.
fn encrypted_scenario() -> (Mem, Mem, Manifest, Files) {
    let mut base_mem = encrypted_base(&base_files());
    let base = BaseInput::open_encrypted(&mut base_mem, &pw()).unwrap();
    assert!(base.encrypted());
    let (mut m, data) = scan(INC, 11, &new_files());
    m.base = Some(base.base_ref());
    let mut inc = Mem::default();
    let key = key_for(INC);
    write_inc(&m, &data, &mut inc, &base, Some(&key), &Counts::default()).unwrap();
    (base_mem, inc, m, data)
}

#[test]
fn encrypted_incremental_with_one_password() {
    let (mut base, mut inc, m, data) = encrypted_scenario();
    // Bên không có mật khẩu: bước 1 không từ chối đoạn mượn.
    assert_eq!(
        check_complete(&mut inc, INC).unwrap(),
        Completeness::ReceivedUnverified
    );
    assert_eq!(
        check_complete_with_base(&mut inc, &mut base, INC).unwrap(),
        Completeness::ReceivedUnverified
    );
    // Một mật khẩu, Argon2 hai lần (salt theo từng mã gói).
    let before = argon2_runs();
    let keys = unlock_with_base(&mut inc, &mut base, &unlock_pw(pw_str())).unwrap();
    assert_eq!(argon2_runs() - before, 2);
    assert_eq!(
        (keys.key.package_id(), keys.base_key.package_id()),
        (INC, BASE)
    );
    let (back, mut reader) = PackageReader::open_encrypted_with_base(
        inc.clone(),
        &keys.key,
        base.clone(),
        &keys.base_key,
    )
    .unwrap();
    assert_eq!(back, m);
    assert!(reader.encrypted());
    assert_eq!(read_all(&mut reader, &m).unwrap(), data);
    // `unlock` không có gói nền: lỗi có kiểu riêng.
    let err = unlock(&mut inc, &unlock_pw(pw_str())).unwrap_err();
    assert!(matches!(err, UnlockError::BaseMissing(_)), "{err}");
    let err = unlock_with_base(&mut inc, &mut base, &unlock_pw(&wrong_pw_str())).unwrap_err();
    assert!(matches!(err, UnlockError::WrongPassword), "{err}");
    // Thiếu gói nền khi mở khóa.
    let err = unlock_with_base(&mut inc, &mut Mem::default(), &unlock_pw(pw_str())).unwrap_err();
    assert!(matches!(err, UnlockError::BaseMissing(_)), "{err}");
}

#[test]
fn encrypted_base_chunk_tampering_and_swaps_are_caught() {
    let (base, inc, ..) = encrypted_scenario();
    let ix: PackageIndex = serde_json::from_slice(&inc.blobs[INDEX]).unwrap();
    let n = ix.segments.iter().find(|s| s.base).unwrap().chunk;
    let mut bad = base.clone();
    bad.blobs.get_mut(&chunk_name(n)).unwrap()[HEADER_POS] ^= 1;
    let err = check_complete_with_base(&mut inc.clone(), &mut bad, INC).unwrap_err();
    assert!(matches!(err, ModelError::BaseMismatch(_)), "{err}");
    // Gói nền mã hóa khác (cùng mã, cùng mật khẩu, nội dung khác): băm không khớp `manifest.base`.
    let mut other = base_files();
    other[0].data = bytes(700, 99);
    let mut swapped = encrypted_base(&other);
    let err = unlock_with_base(&mut inc.clone(), &mut swapped, &unlock_pw(pw_str())).unwrap_err();
    assert!(matches!(err, UnlockError::BaseMismatch(_)), "{err}");
    // Đổi một byte bản mã manifest gói tăng dần (chỗ chứa `base`): lỗi xác thực.
    let mut forged = inc.clone();
    let blob = forged.blobs.get_mut(MANIFEST).unwrap();
    let last = blob.len() - 20;
    blob[last] ^= 1;
    let err = unlock_with_base(&mut forged, &mut base.clone(), &unlock_pw(pw_str())).unwrap_err();
    assert!(matches!(err, UnlockError::Corrupt(_)), "{err}");
}

/// Vị trí một byte trong bản mã (sau header 76 byte) của khối.
const HEADER_POS: usize = 80;

#[test]
fn mixing_encrypted_and_plain_is_refused() {
    let (mut plain_mem, _, _) = plain_base(&base_files());
    let plain = BaseInput::open(&mut plain_mem).unwrap();
    let mut enc_mem = encrypted_base(&base_files());
    let enc = BaseInput::open_encrypted(&mut enc_mem, &pw()).unwrap();
    let (mut m, data) = scan(INC, 11, &new_files());
    let counts = Counts::default();
    m.base = Some(plain.base_ref());
    let err = write_inc(
        &m,
        &data,
        &mut Mem::default(),
        &plain,
        Some(&key_for(INC)),
        &counts,
    )
    .unwrap_err();
    assert!(err.to_string().contains("cùng mã hóa"), "{err}");
    m.base = Some(enc.base_ref());
    let err = write_inc(&m, &data, &mut Mem::default(), &enc, None, &counts).unwrap_err();
    assert!(err.to_string().contains("cùng mã hóa"), "{err}");
    assert!(counts.opened.borrow().is_empty());
    // Bên đọc: gói nền mã hóa khi gói tăng dần rõ, và ngược lại.
    assert!(BaseInput::open(&mut enc_mem.clone()).is_err());
    let err = BaseInput::open_encrypted(&mut plain_mem.clone(), &pw()).unwrap_err();
    assert!(matches!(err, UnlockError::NotEncrypted), "{err}");
    let (_, enc_inc, ..) = encrypted_scenario();
    let err = unlock_with_base(
        &mut enc_inc.clone(),
        &mut plain_mem.clone(),
        &unlock_pw(pw_str()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("không mã hóa"), "{err}");
    let (_, plain_inc, ..) = scenario();
    let err = open_err(&plain_inc, &enc_mem);
    assert!(err.to_string().contains("mã hóa"), "{err}");
}

#[test]
fn borrowed_segment_without_base_is_refused_in_step_two_for_encrypted_packages() {
    // Gói mã hóa thường (không `base`), index có đoạn mượn, manifest niêm phong lại đúng với index đó: bước 1 (trước
    // Argon2) cho qua, bước 2 (sau giải mã) từ chối.
    let (m, data) = scan(INC, 1, &[f(r"a\a.bin", bytes(10, 1), 10)]);
    let key = key_for(INC);
    let mut mem = Mem::default();
    let mut ix = write_core(
        &m,
        |i| Ok(super::Data(&data, i.id)),
        &mut mem,
        CHUNK,
        Some(&key),
        None,
    )
    .unwrap();
    ix.segments[0].base = true;
    let index_json = serde_json::to_vec_pretty(&ix).unwrap();
    let manifest_json = serde_json::to_vec_pretty(&m).unwrap();
    mem.blobs.insert(INDEX.into(), index_json.clone());
    mem.blobs.insert(
        MANIFEST.into(),
        seal_manifest(&key, &index_json, &manifest_json).unwrap(),
    );
    assert_eq!(
        check_complete(&mut mem, INC).unwrap(),
        Completeness::ReceivedUnverified
    );
    let err = unlock(&mut mem, &unlock_pw(pw_str())).unwrap_err();
    assert!(
        matches!(&err, UnlockError::Corrupt(w) if w.contains("đoạn mượn")),
        "{err}"
    );
}

// --- Hợp đồng P6-3 (a2): mở gói khi chưa biết gói nền, dấu `Pin`, `BaseWrongPassword` ---

/// Gói tăng dần mã hóa (mã `INC`, mật khẩu `key`) trên gói nền `base_mem` (mở bằng mật khẩu chung `pw()`), lần quét
/// `files`.
fn encrypted_inc_on(base_mem: &mut Mem, files: &[F], key: &PackageKey) -> Mem {
    let base = BaseInput::open_encrypted(base_mem, &pw()).unwrap();
    let (mut m, data) = scan(INC, 11, files);
    m.base = Some(base.base_ref());
    let mut inc = Mem::default();
    write_inc(&m, &data, &mut inc, &base, Some(key), &Counts::default()).unwrap();
    inc
}

/// Lần quét khác của cùng máy: một file mới đổi nội dung (gói cùng mã, cùng mật khẩu, nội dung khác).
fn other_new_files() -> Vec<F> {
    let mut v = new_files();
    v[0].data = bytes(50, 99);
    v
}

/// `find` chỉ được gọi với gói tăng dần, đúng một lần, với `BaseRef` đã xác thực, sau Argon2 lần một; gói đầy đủ
/// không gọi `find`. Argon2: một lần cho gói đầy đủ, hai lần cho gói tăng dần.
#[test]
fn unlock_find_base_calls_find_only_for_incremental() {
    let (base, mut inc, m, data) = encrypted_scenario();
    let calls = RefCell::new(Vec::new());
    let before = argon2_runs();
    let got = unlock_find_base(&mut inc, &unlock_pw(pw_str()), |r| {
        calls.borrow_mut().push(r.clone());
        assert_eq!(argon2_runs() - before, 1, "find sau Argon2 lần một");
        Ok(base.clone())
    })
    .unwrap();
    assert_eq!(argon2_runs() - before, 2);
    assert_eq!(calls.into_inner(), vec![m.base.clone().unwrap()]);
    let Unlocked::Incremental { keys, base_source } = got else {
        panic!("phải là gói tăng dần")
    };
    assert_eq!(keys.pin.base, m.base);
    assert_eq!(
        (keys.key.package_id(), keys.base_key.package_id()),
        (INC, BASE)
    );
    let (back, mut reader) = PackageReader::open_encrypted_with_base_pinned(
        inc.clone(),
        &keys.key,
        base_source,
        &keys.base_key,
        &keys.pin,
    )
    .unwrap();
    assert_eq!(back, m);
    assert_eq!(read_all(&mut reader, &m).unwrap(), data);
    assert_eq!(
        check_complete_with_base_pinned(&mut inc, &mut base.clone(), INC, &keys.pin).unwrap(),
        Completeness::ReceivedUnverified
    );

    // Gói đầy đủ mã hóa: `Full`, không gọi `find`, một lần Argon2.
    let mut full = encrypted_base(&base_files());
    let before = argon2_runs();
    let got = unlock_find_base(&mut full, &unlock_pw(pw_str()), |_| -> Result<Mem, _> {
        panic!("gói đầy đủ không được gọi find")
    })
    .unwrap();
    assert_eq!(argon2_runs() - before, 1);
    let Unlocked::Full { key, pin } = got else {
        panic!("phải là gói đầy đủ")
    };
    assert_eq!(pin.base, None);
    PackageReader::open_encrypted_pinned(full, &key, &pin).unwrap();
}

/// Sai mật khẩu gói tăng dần: `WrongPassword`, không gọi `find` (không đọc byte nào của gói nền), một lần Argon2.
/// Manifest hỏng ở phần kiểm không cần index nền (mã gói nền trùng mã gói này): lỗi, không gọi `find`.
#[test]
fn unlock_find_base_touches_no_base_before_the_key_and_step_one() {
    let (_, mut inc, mut m, _) = encrypted_scenario();
    let never = |_: &BaseRef| -> Result<Mem, UnlockError> { panic!("không được gọi find") };
    let before = argon2_runs();
    let err = unlock_find_base(&mut inc.clone(), &unlock_pw(&wrong_pw_str()), never)
        .err()
        .unwrap();
    assert!(matches!(err, UnlockError::WrongPassword), "{err}");
    assert_eq!(argon2_runs() - before, 1);

    // Niêm phong lại manifest với `base.package_id` trùng mã gói này (bước 1 của manifest từ chối).
    m.base.as_mut().unwrap().package_id = INC.to_uppercase();
    let index_json = inc.blobs[INDEX].clone();
    let manifest_json = serde_json::to_vec_pretty(&m).unwrap();
    inc.blobs.insert(
        MANIFEST.into(),
        seal_manifest(&key_for(INC), &index_json, &manifest_json).unwrap(),
    );
    let err = unlock_find_base(&mut inc, &unlock_pw(pw_str()), never)
        .err()
        .unwrap();
    assert!(
        matches!(&err, UnlockError::Corrupt(w) if w.contains("mã gói nền")),
        "{err}"
    );
}

/// Gói nền khác (cùng mã, cùng mật khẩu, nội dung khác) hay manifest nền bị sửa: `BaseMismatch` **trước** Argon2
/// lần hai. Gói nền đúng byte mà gói tăng dần dùng mật khẩu khác (gói tăng dần tự tạo trỏ vào gói nền thật):
/// `BaseWrongPassword(mã gói nền)`, không phải `WrongPassword`, ở cả `unlock_find_base` lẫn `unlock_with_base`.
#[test]
fn base_hashes_are_checked_before_the_second_argon2() {
    let (base, mut inc, ..) = encrypted_scenario();
    let mut other = base_files();
    other[0].data = bytes(700, 99);
    let swapped = encrypted_base(&other);
    let before = argon2_runs();
    let err = unlock_find_base(&mut inc.clone(), &unlock_pw(pw_str()), |_| {
        Ok(swapped.clone())
    })
    .err()
    .unwrap();
    assert!(matches!(err, UnlockError::BaseMismatch(_)), "{err}");
    assert_eq!(
        argon2_runs() - before,
        1,
        "không chạy Argon2 cho gói nền sai"
    );
    let mut forged = base.clone();
    let blob = forged.blobs.get_mut(MANIFEST).unwrap();
    blob[10] ^= 1; // tham số Argon2 trong header: bị bắt bởi băm trước khi đọc tham số
    let before = argon2_runs();
    let err = unlock_with_base(&mut inc, &mut forged, &unlock_pw(pw_str()))
        .err()
        .unwrap();
    assert!(matches!(err, UnlockError::BaseMismatch(_)), "{err}");
    assert_eq!(argon2_runs() - before, 1);

    // Gói tăng dần do người khác tạo bằng mật khẩu khác, trỏ vào gói nền thật.
    let other_pw = wrong_pw_str();
    let other_key = PackageKey::derive_for_test(&Password::new(other_pw.clone()).unwrap(), INC);
    let mut fake = encrypted_inc_on(&mut base.clone(), &new_files(), &other_key);
    let before = argon2_runs();
    let err = unlock_find_base(&mut fake.clone(), &unlock_pw(&other_pw), |_| {
        Ok(base.clone())
    })
    .err()
    .unwrap();
    assert!(
        matches!(&err, UnlockError::BaseWrongPassword(id) if id == BASE),
        "{err}"
    );
    assert_eq!(argon2_runs() - before, 2);
    let err = unlock_with_base(&mut fake, &mut base.clone(), &unlock_pw(&other_pw))
        .err()
        .unwrap();
    assert!(
        matches!(&err, UnlockError::BaseWrongPassword(id) if id == BASE),
        "{err}"
    );
}

/// Gói bị tráo trên ổ rời sau khi mở khóa (cùng mã, cùng mật khẩu, nội dung khác): mọi lần đọc lại `*_pinned` từ
/// chối `BaseMismatch("gói đã đổi sau khi mở khóa")`; đọc bản đúng thì được.
#[test]
fn pinned_reads_refuse_a_package_swapped_after_unlock() {
    let changed = |e: &ModelError| matches!(e, ModelError::BaseMismatch(w) if w.contains("đã đổi sau khi mở khóa"));
    // Gói tăng dần mã hóa.
    let (mut base, mut inc, ..) = encrypted_scenario();
    let keys = unlock_with_base(&mut inc, &mut base, &unlock_pw(pw_str())).unwrap();
    let mut swapped = encrypted_inc_on(&mut base.clone(), &other_new_files(), &key_for(INC));
    let err = check_complete_with_base_pinned(&mut swapped, &mut base.clone(), INC, &keys.pin)
        .err()
        .unwrap();
    assert!(changed(&err), "{err}");
    let err = PackageReader::open_encrypted_with_base_pinned(
        swapped,
        &keys.key,
        base.clone(),
        &keys.base_key,
        &keys.pin,
    )
    .err()
    .unwrap();
    assert!(changed(&err), "{err}");
    // Metadata bị thay bằng JSON hỏng: vẫn là "đã đổi" (so dấu trước khi parse), không phải lỗi parse.
    let mut junk = inc.clone();
    junk.blobs.insert(INDEX.into(), b"{".to_vec());
    let err = PackageReader::open_encrypted_with_base_pinned(
        junk.clone(),
        &keys.key,
        base.clone(),
        &keys.base_key,
        &keys.pin,
    )
    .err()
    .unwrap();
    assert!(changed(&err), "{err}");
    let err = check_complete_with_base_pinned(&mut junk, &mut base.clone(), INC, &keys.pin)
        .err()
        .unwrap();
    assert!(changed(&err), "{err}");
    // Gói nền bị tráo (cùng mã, cùng mật khẩu): kiểm đủ có dấu bắt được dù không có mật khẩu; mở bằng khóa báo
    // `BaseMismatch` (so băm trước khi giải mã), không phải lỗi giải mã.
    let mut other_base = base_files();
    other_base[2].data = bytes(200, 55);
    let base_swapped = encrypted_base(&other_base);
    let err = check_complete_with_base_pinned(
        &mut inc.clone(),
        &mut base_swapped.clone(),
        INC,
        &keys.pin,
    )
    .err()
    .unwrap();
    assert!(
        matches!(&err, ModelError::BaseMismatch(w) if w.contains("gói nền đã đổi")),
        "{err}"
    );
    let err = PackageReader::open_encrypted_with_base(
        inc.clone(),
        &keys.key,
        base_swapped,
        &keys.base_key,
    )
    .err()
    .unwrap();
    assert!(
        matches!(&err, ModelError::BaseMismatch(w) if w.contains("gói nền đã đổi")),
        "{err}"
    );
    let mut base_forged = base.clone();
    base_forged.blobs.get_mut(MANIFEST).unwrap()[HEADER_POS] ^= 1;
    let err = PackageReader::open_encrypted_with_base(
        inc.clone(),
        &keys.key,
        base_forged,
        &keys.base_key,
    )
    .err()
    .unwrap();
    assert!(matches!(&err, ModelError::BaseMismatch(_)), "{err}");
    PackageReader::open_encrypted_with_base_pinned(inc, &keys.key, base, &keys.base_key, &keys.pin)
        .unwrap();

    // Gói đầy đủ mã hóa.
    let mut full = encrypted_base(&base_files());
    let (key, pin) = unlock_pinned(&mut full, &unlock_pw(pw_str())).unwrap();
    let mut other = base_files();
    other[1].data = bytes(300, 77);
    let err = PackageReader::open_encrypted_pinned(encrypted_base(&other), &key, &pin)
        .err()
        .unwrap();
    assert!(changed(&err), "{err}");

    // Gói rõ: `plain_pin`.
    let (base_mem, mut plain_inc, m, ..) = scenario();
    let pin = plain_pin(&mut plain_inc).unwrap();
    assert_eq!(pin.base, m.base);
    let mut plain_base_mem = base_mem.clone();
    assert_eq!(plain_pin(&mut plain_base_mem).unwrap().base, None);
    PackageReader::open_pinned(base_mem.clone(), &plain_pin(&mut plain_base_mem).unwrap()).unwrap();
    let mut plain_swap = Mem::default();
    let b = BaseInput::open(&mut base_mem.clone()).unwrap();
    let (mut m2, data2) = scan(INC, 11, &other_new_files());
    m2.base = Some(b.base_ref());
    write_inc(&m2, &data2, &mut plain_swap, &b, None, &Counts::default()).unwrap();
    let err =
        check_complete_with_base_pinned(&mut plain_swap.clone(), &mut base_mem.clone(), INC, &pin)
            .err()
            .unwrap();
    assert!(changed(&err), "{err}");
    let err = PackageReader::open_with_base_pinned(plain_swap, base_mem.clone(), &pin)
        .err()
        .unwrap();
    assert!(changed(&err), "{err}");
    // JSON hỏng thay cho manifest: "đã đổi" (so dấu trước khi parse) ở cả hai đường gói rõ.
    let mut junk = plain_inc.clone();
    junk.blobs.insert(MANIFEST.into(), b"{".to_vec());
    let err = PackageReader::open_with_base_pinned(junk.clone(), base_mem.clone(), &pin)
        .err()
        .unwrap();
    assert!(changed(&err), "{err}");
    let err = check_complete_with_base_pinned(&mut junk, &mut base_mem.clone(), INC, &pin)
        .err()
        .unwrap();
    assert!(changed(&err), "{err}");
    let mut junk_full = base_mem.clone();
    junk_full.blobs.insert(MANIFEST.into(), b"{".to_vec());
    let full_pin = plain_pin(&mut base_mem.clone()).unwrap();
    let err = PackageReader::open_pinned(junk_full, &full_pin)
        .err()
        .unwrap();
    assert!(changed(&err), "{err}");
    PackageReader::open_with_base_pinned(plain_inc, base_mem, &pin).unwrap();
    // Gói mã hóa: `plain_pin` từ chối.
    let err = plain_pin(&mut encrypted_base(&base_files())).err().unwrap();
    assert!(err.to_string().contains("cần mật khẩu"), "{err}");
}

/// `Pin` chỉ khóa index và manifest: lúc **áp** (đọc dữ liệu), từng khối — của gói tăng dần và khối mượn của gói
/// nền — vẫn được kiểm lại khi đọc (cỡ + băm theo index, rồi thẻ GCM), không chỉ ở `check_complete_with_base`. Bản
/// gói rõ: `modified_base_chunk_is_caught`.
#[test]
fn every_chunk_is_rechecked_when_reading_encrypted_incremental() {
    let (mut base, mut inc, m, _) = encrypted_scenario();
    let keys = unlock_with_base(&mut inc, &mut base, &unlock_pw(pw_str())).unwrap();
    let ix: PackageIndex = serde_json::from_slice(&inc.blobs[INDEX]).unwrap();
    let borrowed = ix.segments.iter().find(|s| s.base).unwrap().chunk;
    let own = ix.segments.iter().find(|s| !s.base).unwrap().chunk;
    for (on_base, n) in [(true, borrowed), (false, own)] {
        let (mut b, mut i) = (base.clone(), inc.clone());
        let target = if on_base { &mut b } else { &mut i };
        target.blobs.get_mut(&chunk_name(n)).unwrap()[HEADER_POS] ^= 1;
        // Metadata đúng: mở (kể cả `*_pinned`) được; đọc tới khối hỏng thì lỗi, không ra byte sai.
        let (back, mut reader) = PackageReader::open_encrypted_with_base_pinned(
            i,
            &keys.key,
            b,
            &keys.base_key,
            &keys.pin,
        )
        .unwrap();
        assert_eq!(back, m);
        let err = read_all(&mut reader, &m).err().unwrap();
        assert!(err.contains("sai băm"), "{on_base}: {err}");
    }
}

// --- validate bản 4 ---

fn v4() -> (Manifest, PackageIndex) {
    let (m, _) = scan(INC, 1, &[]);
    let ix = PackageIndex {
        package_id: INC.into(),
        chunks: vec![],
        segments: vec![],
    };
    (m, ix)
}

fn base_ref(id: &str) -> BaseRef {
    BaseRef {
        package_id: id.into(),
        index_blake3: "a".repeat(64),
        manifest_blake3: "b".repeat(64),
    }
}

fn base_ix(id: &str) -> PackageIndex {
    PackageIndex {
        package_id: id.into(),
        chunks: vec![],
        segments: vec![],
    }
}

#[test]
fn validate_v4_base_and_presync_rules() {
    let (m, ix) = v4();
    validate(&m, &ix, None).unwrap();
    let mut presync = m.clone();
    presync.presync = true;
    validate(&presync, &ix, None).unwrap();
    let mut inc = m.clone();
    inc.base = Some(base_ref(BASE));
    validate(&inc, &ix, Some(&base_ix(BASE))).unwrap();
    // Mã gói nền khác mã trong `manifest.base`.
    assert!(matches!(
        validate(&inc, &ix, Some(&base_ix("goi-khac"))),
        Err(ModelError::BaseMismatch(_))
    ));
    // Đưa gói nền cho gói không tăng dần: lỗi bên gọi.
    assert!(validate(&m, &ix, Some(&base_ix(BASE))).is_err());

    let rejected = |edit: &dyn Fn(&mut Manifest), why: &str| {
        let mut bad = m.clone();
        edit(&mut bad);
        let err = validate(&bad, &ix, Some(&base_ix(BASE))).unwrap_err();
        assert!(matches!(err, ModelError::InvalidPackage(_)), "{why}: {err}");
    };
    for v in 1..4 {
        rejected(
            &|m| (m.schema_version, m.base) = (v, Some(base_ref(BASE))),
            "base ở bản < 4",
        );
        rejected(
            &|m| (m.schema_version, m.presync) = (v, true),
            "presync ở bản < 4",
        );
    }
    rejected(&|m| m.base = Some(base_ref(INC)), "trỏ chính nó");
    rejected(
        &|m| m.base = Some(base_ref("GOI-MOI")),
        "trỏ chính nó, khác hoa thường",
    );
    rejected(
        &|m| (m.base, m.presync) = (Some(base_ref(BASE)), true),
        "base + presync",
    );
    rejected(
        &|m| m.base = Some(base_ref("con")),
        "mã gói nền không hợp lệ",
    );
    rejected(
        &|m| {
            let mut r = base_ref(BASE);
            r.index_blake3 = "A".repeat(64);
            m.base = Some(r);
        },
        "băm chữ hoa",
    );
    rejected(
        &|m| {
            let mut r = base_ref(BASE);
            r.manifest_blake3.pop();
            m.base = Some(r);
        },
        "băm ngắn",
    );
    // Vẫn chạy `check_apps` (ADR 0013, 0014): ứng dụng trùng số.
    let app: AppRecord = serde_json::from_value(serde_json::json!({
        "id": 4, "name": "Zalo", "version": "24.1", "publisher": "VNG", "install_dir": null,
        "sources": ["uninstall_key"], "winget_id": "VNG.ZaloPC", "tier": "green",
        "reasons": [], "strategy": "reinstall", "components": []
    }))
    .unwrap();
    rejected(&|m| m.apps = vec![app.clone(), app.clone()], "check_apps");
}

#[test]
fn version_3_packages_still_open() {
    let (m, data) = scan(INC, 1, &[f(r"a\a.bin", bytes(300, 1), 10)]);
    let mut mem = Mem::default();
    super::write(&m, &data, &mut mem, CHUNK).unwrap();
    set_version(&mut mem, 3);
    let (back, mut reader) = PackageReader::open(mem).unwrap();
    assert_eq!(back.schema_version, 3);
    assert!(back.base.is_none() && !back.presync);
    assert_eq!(read_all(&mut reader, &back).unwrap(), data);
    // JSON bản 3 không có hai trường mới; bản 4 không ghi chúng khi mặc định.
    let json = serde_json::to_string(&m).unwrap();
    assert!(!json.contains("\"base\"") && !json.contains("\"presync\""));
}
