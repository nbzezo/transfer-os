//! Test tất định: vòng chờ chạy với đồng hồ giả ([`FakeClock`], giờ chỉ trôi khi vòng chờ ngủ),
//! "dịch vụ đồng bộ" ghi tiếp trong callback tiến độ. Không test nào ngủ đoán giờ; test có luồng
//! ghi thật chờ tín hiệu trên kênh, hạn giờ chỉ là lưới an toàn.

use std::cell::Cell;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use tos_package::{ChunkInfo, PackageIndex, PackageReader, PackageSink};

use super::*;
use crate::{FileSink, FileSource};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tos-transport-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn hash(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}

/// Giờ chỉ trôi khi vòng chờ ngủ (hoặc test gọi `advance`).
struct FakeClock {
    base: Instant,
    offset: Cell<Duration>,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            offset: Cell::new(Duration::ZERO),
        }
    }

    fn elapsed(&self) -> Duration {
        self.offset.get()
    }

    fn advance(&self, d: Duration) {
        self.offset.set(self.offset.get() + d);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        self.base + self.offset.get()
    }
    fn sleep(&self, d: Duration) {
        self.advance(d);
    }
}

/// Gói giả trong một "thư mục đồng bộ": dữ liệu khối, index, manifest (không phải JSON: giả lập
/// manifest mã hóa, hàm chờ không được parse nó).
struct Pkg {
    root: PathBuf,
    dir: PathBuf,
    chunks: Vec<Vec<u8>>,
}

const ID: &str = "goi-cloud";
const MANIFEST_BYTES: &[u8] = b"TOSENC\x00\x01 not json";

impl Pkg {
    fn new(tag: &str, n: usize) -> Self {
        let root = tmpdir(tag);
        let dir = root.join(ID);
        fs::create_dir_all(dir.join("chunks")).unwrap();
        let chunks = (0..n).map(|i| vec![i as u8 + 1; 3000 + i * 100]).collect();
        Self { root, dir, chunks }
    }

    fn index_bytes(&self, package_id: &str) -> Vec<u8> {
        let index = PackageIndex {
            package_id: package_id.into(),
            chunks: self
                .chunks
                .iter()
                .enumerate()
                .map(|(i, d)| ChunkInfo {
                    n: i as u32,
                    blake3: hash(d),
                    raw_size: d.len() as u64,
                    stored_size: d.len() as u64,
                })
                .collect(),
            segments: vec![],
        };
        serde_json::to_vec(&index).unwrap()
    }

    fn chunk_path(&self, i: usize) -> PathBuf {
        self.dir.join(chunk_name(i as u32))
    }

    fn write_chunk(&self, i: usize) {
        fs::write(self.chunk_path(i), &self.chunks[i]).unwrap();
    }

    fn write_index(&self) {
        fs::write(self.dir.join(INDEX), self.index_bytes(ID)).unwrap();
    }

    fn write_manifest(&self) {
        fs::write(self.dir.join(MANIFEST), MANIFEST_BYTES).unwrap();
    }

    fn write_all(&self) {
        for i in 0..self.chunks.len() {
            self.write_chunk(i);
        }
        self.write_index();
        self.write_manifest();
    }

    fn total(&self) -> u64 {
        self.chunks.iter().map(|c| c.len() as u64).sum()
    }
}

fn quick(timeout_ms: u64) -> WaitOptions {
    WaitOptions {
        first_retry: Duration::from_millis(5),
        max_retry: Duration::from_millis(20),
        corrupt_checks: 3,
        corrupt_after: Duration::ZERO,
        ..WaitOptions::new(Duration::from_millis(timeout_ms))
    }
}

fn no_placeholders(_: &Path, _: &fs::Metadata) -> u32 {
    0
}

struct Run {
    result: Result<CloudPackage, WaitError>,
    seen: Vec<SyncProgress>,
    /// Giờ giả đã trôi.
    elapsed: Duration,
}

/// Chạy chờ với đồng hồ giả, ghi lại mọi tiến độ; `step(lý do, lượt)` chạy sau mỗi lượt chưa xong
/// (giả lập dịch vụ đồng bộ ghi tiếp).
fn run_on(
    root: &Path,
    id: &str,
    opts: &WaitOptions,
    probe: &dyn AttributeProbe,
    mut step: impl FnMut(&Pending, u32),
) -> Run {
    let clock = FakeClock::new();
    let mut seen = Vec::new();
    let result = wait_with_clock(
        root,
        id,
        None,
        opts,
        probe,
        &clock,
        &mut |s: &SyncProgress| {
            seen.push(s.clone());
            if let Some(w) = &s.waiting
                && *w != Pending::Verifying
            {
                step(w, s.round);
            }
        },
    );
    Run {
        result,
        seen,
        elapsed: clock.elapsed(),
    }
}

fn run(
    p: &Pkg,
    opts: &WaitOptions,
    probe: &dyn AttributeProbe,
    step: impl FnMut(&Pending, u32),
) -> (Result<CloudPackage, WaitError>, Vec<SyncProgress>) {
    let r = run_on(&p.root, ID, opts, probe, step);
    (r.result, r.seen)
}

/// Lý do chờ ở cuối các lượt (bỏ tiến độ giữa lượt).
fn reasons(seen: &[SyncProgress]) -> Vec<Pending> {
    seen.iter()
        .filter_map(|s| s.waiting.clone())
        .filter(|w| *w != Pending::Verifying)
        .collect()
}

fn timed_out_reason(r: Result<CloudPackage, WaitError>) -> Pending {
    match r {
        Err(WaitError::TimedOut { reason, .. }) => reason,
        Err(e) => panic!("{e}"),
        Ok(p) => panic!("{p:?}"),
    }
}

#[test]
fn ready_package_is_reported_without_writing_into_the_folder() {
    let p = Pkg::new("cloud-ready", 3);
    p.write_all();
    let before: Vec<_> = fs::read_dir(&p.dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let (r, seen) = run(&p, &quick(20_000), &no_placeholders, |_, _| {});
    let pkg = r.unwrap();
    assert_eq!(pkg.dir, p.dir);
    assert_eq!((pkg.chunks, pkg.bytes), (3, p.total()));
    let last = seen.last().unwrap();
    assert_eq!(last.waiting, None);
    assert_eq!((last.ready_bytes, last.total_bytes), (p.total(), p.total()));
    assert_eq!((last.ready_chunks, last.total_chunks), (3, 3));
    // Lượt đầu: manifest vừa thấy, chưa ổn định; lượt hai sẵn sàng.
    assert_eq!(reasons(&seen), [Pending::ManifestUnsettled]);
    // Không ghi gì vào thư mục gói (sẽ bị đồng bộ ngược về máy cũ).
    let after: Vec<_> = fs::read_dir(&p.dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(before, after);
    assert_eq!(fs::read_dir(p.dir.join("chunks")).unwrap().count(), 3);
}

/// Luồng khác (dịch vụ đồng bộ) ghi khối khi vòng chờ thật đang chạy. Luồng ghi chờ tín hiệu "đã
/// thấy thiếu khối 1", không ngủ đoán giờ; hạn 60 s chỉ là lưới an toàn.
#[test]
fn late_chunk_written_by_another_thread() {
    let p = Pkg::new("cloud-late", 3);
    for i in [0, 2] {
        p.write_chunk(i);
    }
    p.write_index();
    p.write_manifest();
    let (path, data) = (p.chunk_path(1), p.chunks[1].clone());
    let (tx, rx) = mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
        if rx.recv().is_ok() {
            fs::write(path, data).unwrap();
        }
    });
    let mut seen = Vec::new();
    let r = wait_for_package(
        &p.root,
        ID,
        &quick(60_000),
        &no_placeholders,
        &mut |s: &SyncProgress| {
            seen.push(s.clone());
            if s.waiting == Some(Pending::ChunkMissing(1)) {
                let _ = tx.send(());
            }
        },
    );
    drop(tx);
    writer.join().unwrap();
    r.unwrap();
    assert!(
        seen.iter()
            .any(|s| s.total_chunks == 3 && s.ready_chunks == 2)
    );
    // Tiến độ tăng dần, không vượt tổng.
    let ready: Vec<u64> = seen.iter().map(|s| s.ready_bytes).collect();
    assert!(ready.windows(2).all(|w| w[0] <= w[1]), "{ready:?}");
    assert!(seen.iter().all(|s| s.ready_bytes <= p.total()));
}

#[test]
fn truncated_chunk_then_complete() {
    let p = Pkg::new("cloud-trunc", 2);
    p.write_all();
    fs::write(p.chunk_path(0), &p.chunks[0][..1000]).unwrap();
    let (r, seen) = run(&p, &quick(20_000), &no_placeholders, |w, _| {
        if *w == Pending::ChunkIncomplete(0) {
            p.write_chunk(0);
        }
    });
    r.unwrap();
    assert!(reasons(&seen).contains(&Pending::ChunkIncomplete(0)));
}

#[test]
fn half_written_index_then_complete() {
    let p = Pkg::new("cloud-index", 2);
    p.write_all();
    let full = p.index_bytes(ID);
    fs::write(p.dir.join(INDEX), &full[..full.len() / 2]).unwrap();
    let (r, seen) = run(&p, &quick(20_000), &no_placeholders, |w, _| {
        if *w == Pending::IndexIncomplete {
            fs::write(p.dir.join(INDEX), &full).unwrap();
        }
    });
    r.unwrap();
    assert_eq!(reasons(&seen)[0], Pending::IndexIncomplete);
    // Chưa đọc được index thì chưa biết tổng.
    assert_eq!(seen[0].total_bytes, 0);
}

#[test]
fn manifest_arrives_before_chunks() {
    let p = Pkg::new("cloud-order", 3);
    p.write_manifest();
    p.write_index();
    let mut next = 0;
    let (r, seen) = run(&p, &quick(20_000), &no_placeholders, |w, _| {
        if let Pending::ChunkMissing(n) = w {
            assert_eq!(*n as usize, next);
            p.write_chunk(next);
            next += 1;
        }
    });
    r.unwrap();
    assert_eq!(next, 3);
    // Có manifest mà khối chưa đủ: chưa sẵn sàng.
    assert!(
        seen.iter()
            .any(|s| s.waiting == Some(Pending::ChunkMissing(2)) && s.ready_chunks == 2)
    );
}

#[test]
fn empty_or_missing_manifest_is_not_ready() {
    let p = Pkg::new("cloud-manifest", 1);
    p.write_chunk(0);
    p.write_index();
    // Manifest rỗng qua vài lượt vẫn chưa sẵn sàng; ghi nội dung một lần, lượt sau thấy ổn định.
    let mut written = false;
    let (r, seen) = run(&p, &quick(20_000), &no_placeholders, |w, round| match w {
        Pending::ManifestMissing => fs::write(p.dir.join(MANIFEST), b"").unwrap(),
        Pending::ManifestUnsettled if round > 3 && !written => {
            p.write_manifest();
            written = true;
        }
        _ => {}
    });
    r.unwrap();
    let rs = reasons(&seen);
    assert_eq!(rs[0], Pending::ManifestMissing);
    assert!(rs[1..].iter().all(|r| *r == Pending::ManifestUnsettled));
    assert!(rs.len() >= 5, "{rs:?}");
}

#[test]
fn stable_wrong_hash_is_corrupt() {
    let p = Pkg::new("cloud-corrupt", 2);
    p.write_all();
    let mut bad = p.chunks[1].clone();
    bad[10] ^= 0xff;
    fs::write(p.chunk_path(1), &bad).unwrap();
    let (r, seen) = run(&p, &quick(20_000), &no_placeholders, |_, _| {});
    let e = r.unwrap_err();
    assert!(
        matches!(e, WaitError::Corrupt(Corrupt::ChunkHash(1))),
        "{e}"
    );
    // Lượt 1, 2 sai (chưa đủ 3 lượt), lượt 3 trả lỗi.
    assert_eq!(reasons(&seen).len(), 2, "{seen:?}");
    let e = io::Error::from(e);
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("chunks/000001.zst sai băm"), "{e}");

    // Chưa đủ lâu (`corrupt_after`): chỉ là chưa đồng bộ xong, hết giờ thì báo lý do đó.
    let opts = WaitOptions {
        corrupt_after: Duration::from_secs(3600),
        ..quick(1000)
    };
    let (r, _) = run(&p, &opts, &no_placeholders, |_, _| {});
    assert_eq!(timed_out_reason(r), Pending::ChunkHashMismatch(1));
}

/// Tham số mặc định: khối đủ cỡ sai băm mà file không đổi chỉ là "hỏng" sau 10 phút và ít nhất 3
/// lần băm; giữa đó chỉ băm lại mỗi 200 giây.
#[test]
fn default_options_wait_ten_minutes_before_corrupt() {
    let p = Pkg::new("cloud-default", 1);
    p.write_all();
    let mut bad = p.chunks[0].clone();
    bad[0] ^= 1;
    put_stamped(&p, 0, &bad, 5_000_000);
    let opts = WaitOptions::new(Duration::from_secs(3600));
    let r = run_on(&p.root, ID, &opts, &no_placeholders, |_, _| {});
    assert!(
        matches!(r.result, Err(WaitError::Corrupt(Corrupt::ChunkHash(0)))),
        "{:?}",
        r.result
    );
    assert!(r.elapsed >= Duration::from_secs(600), "{:?}", r.elapsed);
    // Băm ở 0 s, rồi mỗi ≥ 200 s (mỗi lần trễ tối đa một nhịp `max_retry` = 10 s): lần thứ tư,
    // ở mốc 600–630 s, là lần đầu vừa đủ 3 lượt vừa quá 600 s.
    assert!(r.elapsed <= Duration::from_secs(630), "{:?}", r.elapsed);

    // Bản đúng tới ở phút thứ 9 (cùng cỡ, giờ sửa mới): sẵn sàng, không hỏng.
    put_stamped(&p, 0, &bad, 5_000_001);
    let mut fixed = false;
    let clock = FakeClock::new();
    let r = wait_with_clock(
        &p.root,
        ID,
        None,
        &opts,
        &no_placeholders,
        &clock,
        &mut |s| {
            if !fixed && clock.elapsed() >= Duration::from_secs(540) {
                assert_eq!(s.waiting, Some(Pending::ChunkHashMismatch(0)));
                put_stamped(&p, 0, &p.chunks[0], 5_000_002);
                fixed = true;
            }
        },
    );
    r.unwrap();
    assert!(fixed);
}

/// Ghi `data` vào khối `i` với giờ sửa cố định `secs` (giả lập dịch vụ đồng bộ đặt lại giờ sửa gốc).
fn put_stamped(p: &Pkg, i: usize, data: &[u8], secs: u64) {
    fs::write(p.chunk_path(i), data).unwrap();
    let f = fs::File::options()
        .write(true)
        .open(p.chunk_path(i))
        .unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
}

#[test]
fn mismatch_count_restarts_after_chunk_goes_missing() {
    let p = Pkg::new("cloud-gap", 1);
    p.write_index();
    p.write_manifest();
    let mut bad = p.chunks[0].clone();
    bad[0] ^= 1;
    put_stamped(&p, 0, &bad, 2_000_000);
    // Sai 3 lượt (lượt đầu lý do là manifest chưa ổn định), mất 1 lượt, trở lại đúng trạng thái
    // cũ: phải sai thêm đủ 4 lượt mới là hỏng, không cộng dồn với 3 lượt trước.
    let opts = WaitOptions {
        corrupt_checks: 4,
        ..quick(20_000)
    };
    let (mut wrong, mut gone, mut after) = (0, false, 0);
    let (r, _) = run(&p, &opts, &no_placeholders, |w, _| match w {
        Pending::ChunkHashMismatch(0) if !gone => {
            wrong += 1;
            if wrong == 2 {
                fs::remove_file(p.chunk_path(0)).unwrap();
                gone = true;
            }
        }
        Pending::ChunkMissing(0) => put_stamped(&p, 0, &bad, 2_000_000),
        Pending::ChunkHashMismatch(0) => after += 1,
        _ => {}
    });
    assert!(matches!(r, Err(WaitError::Corrupt(Corrupt::ChunkHash(0)))));
    // Lượt thứ 4 sau khi trở lại trả lỗi, không gọi tiến độ.
    assert_eq!(after, 3);
}

#[test]
fn verified_chunk_that_becomes_placeholder_again_is_reread() {
    let p = Pkg::new("cloud-dehydrate", 2);
    p.write_index();
    p.write_manifest();
    put_stamped(&p, 0, &p.chunks[0], 3_000_000);
    let online_only = AtomicBool::new(false);
    let target = p.chunk_path(0);
    let probe = |path: &Path, _: &fs::Metadata| {
        if path == target && online_only.load(Ordering::SeqCst) {
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        } else {
            0
        }
    };
    // Khối 0 đã kiểm đúng; dịch vụ "giải phóng chỗ" (cùng cỡ, cùng giờ sửa, nay là placeholder,
    // dữ liệu chưa có): không được tính là sẵn sàng theo kết quả cũ.
    let (r, seen) = run(&p, &quick(20_000), &probe, |w, _| match w {
        Pending::ChunkMissing(1) if !online_only.load(Ordering::SeqCst) => {
            put_stamped(&p, 0, &vec![0; p.chunks[0].len()], 3_000_000);
            online_only.store(true, Ordering::SeqCst);
            p.write_chunk(1);
        }
        Pending::ChunkDownloading(0) => {
            put_stamped(&p, 0, &p.chunks[0], 3_000_000);
            online_only.store(false, Ordering::SeqCst);
        }
        _ => {}
    });
    r.unwrap();
    assert!(reasons(&seen).contains(&Pending::ChunkDownloading(0)));
}

#[test]
fn unchanged_wrong_chunk_is_not_rehashed_every_round() {
    let p = Pkg::new("cloud-rehash", 1);
    p.write_index();
    p.write_manifest();
    let mut bad = p.chunks[0].clone();
    bad[0] ^= 1;
    put_stamped(&p, 0, &bad, 4_000_000);
    let opts = WaitOptions {
        corrupt_after: Duration::from_secs(3600),
        ..quick(2000)
    };
    // Sau lượt thấy sai, nội dung được sửa đúng nhưng cỡ và giờ sửa giữ nguyên: lượt sau không
    // băm lại (nhịp băm lại = 3600 s / 3), nên vẫn báo sai băm tới hết giờ.
    let mut fixed = false;
    let (r, _) = run(&p, &opts, &no_placeholders, |w, _| {
        if *w == Pending::ChunkHashMismatch(0) && !fixed {
            put_stamped(&p, 0, &p.chunks[0], 4_000_000);
            fixed = true;
        }
    });
    assert_eq!(timed_out_reason(r), Pending::ChunkHashMismatch(0));
    // Khi giờ sửa đổi thì băm lại ngay.
    put_stamped(&p, 0, &p.chunks[0], 4_000_001);
    run(&p, &opts, &no_placeholders, |_, _| {}).0.unwrap();
}

#[test]
fn oversized_metadata_is_corrupt() {
    let p = Pkg::new("cloud-bigmeta", 1);
    p.write_all();
    let grow = |name: &str, len: u64| {
        let f = fs::File::options()
            .write(true)
            .open(p.dir.join(name))
            .unwrap();
        f.set_len(len).unwrap();
    };
    grow(MANIFEST, MAX_METADATA + 1);
    let (r, _) = run(&p, &quick(20_000), &no_placeholders, |_, _| {});
    assert!(matches!(
        r,
        Err(WaitError::Corrupt(Corrupt::ManifestTooLarge))
    ));
    p.write_manifest();
    grow(INDEX, MAX_METADATA + 1);
    let (r, _) = run(&p, &quick(20_000), &no_placeholders, |_, _| {});
    assert!(matches!(
        r,
        Err(WaitError::Corrupt(Corrupt::IndexInvalid("quá lớn")))
    ));
    fs::remove_file(p.dir.join(MANIFEST)).unwrap();
    fs::remove_file(p.dir.join(INDEX)).unwrap();
}

#[test]
fn wrong_hash_that_keeps_changing_is_not_corrupt() {
    let p = Pkg::new("cloud-replace", 1);
    p.write_all();
    let wrong = |k: u8| {
        let mut b = p.chunks[0].clone();
        b[0] = b[0].wrapping_add(k);
        let f = fs::File::options()
            .write(true)
            .open(p.chunk_path(0))
            .unwrap();
        io::Write::write_all(&mut &f, &b).unwrap();
        f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + k as u64))
            .unwrap();
    };
    wrong(1);
    // Mỗi lượt dịch vụ đồng bộ thay khối bằng một bản khác (cùng cỡ, giờ sửa khác): bộ đếm lặp lại
    // từ đầu nên không bao giờ đủ 3 lượt cùng trạng thái; cuối cùng bản đúng tới.
    let (r, seen) = run(&p, &quick(20_000), &no_placeholders, |w, round| {
        if *w == Pending::ChunkHashMismatch(0) {
            if round < 6 {
                wrong(round as u8 + 1);
            } else {
                p.write_chunk(0);
            }
        }
    });
    r.unwrap();
    assert!(reasons(&seen).contains(&Pending::ChunkHashMismatch(0)));
}

#[test]
fn placeholder_with_wrong_data_is_never_corrupt() {
    let p = Pkg::new("cloud-ph", 2);
    p.write_all();
    fs::write(p.chunk_path(0), vec![0u8; p.chunks[0].len()]).unwrap();
    let target = p.chunk_path(0);
    let probe = move |path: &Path, _: &fs::Metadata| {
        if path == target {
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | 0x20
        } else {
            0x20
        }
    };
    let (r, seen) = run(&p, &quick(1000), &probe, |_, _| {});
    match r.unwrap_err() {
        WaitError::TimedOut {
            reason, stalled, ..
        } => {
            assert_eq!(reason, Pending::ChunkDownloading(0));
            assert!(!stalled);
        }
        e => panic!("{e}"),
    }
    // Hơn 40 lượt (nhịp 5 → 20 ms trong 1 s giả), `corrupt_after` = 0: vẫn không hỏng.
    assert!(seen.len() > 40, "phải qua nhiều lượt: {}", seen.len());
    assert!(seen.iter().all(|s| s.placeholders == 1));
}

#[test]
fn placeholder_hydrated_later_is_ready() {
    let p = Pkg::new("cloud-hydrate", 2);
    p.write_all();
    fs::write(p.chunk_path(1), vec![0u8; p.chunks[1].len()]).unwrap();
    let online_only = AtomicBool::new(true);
    let target = p.chunk_path(1);
    let probe = |path: &Path, _: &fs::Metadata| {
        if path == target && online_only.load(Ordering::SeqCst) {
            FILE_ATTRIBUTE_OFFLINE
        } else {
            0
        }
    };
    let (r, seen) = run(&p, &quick(20_000), &probe, |w, round| {
        if *w == Pending::ChunkDownloading(1) && round > 2 {
            p.write_chunk(1);
            online_only.store(false, Ordering::SeqCst);
        }
    });
    r.unwrap();
    assert!(reasons(&seen).contains(&Pending::ChunkDownloading(1)));
    assert_eq!(seen.last().unwrap().placeholders, 0);
}

#[test]
fn times_out_with_last_reason() {
    let p = Pkg::new("cloud-timeout", 2);
    p.write_chunk(0);
    p.write_index();
    p.write_manifest();
    let r = run_on(&p.root, ID, &quick(1000), &no_placeholders, |_, _| {});
    // Hết giờ đúng mốc: lần ngủ cuối được cắt cho vừa hạn.
    assert_eq!(r.elapsed, Duration::from_millis(1000));
    let e = r.result.unwrap_err();
    match &e {
        WaitError::TimedOut {
            reason,
            stalled,
            ready_bytes,
            total_bytes,
            waited,
        } => {
            assert_eq!(*reason, Pending::ChunkMissing(1));
            assert!(!stalled);
            assert_eq!((*ready_bytes, *total_bytes), (3000, p.total()));
            assert_eq!(*waited, Duration::from_millis(1000));
        }
        e => panic!("{e}"),
    }
    let e = io::Error::from(e);
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert!(
        e.to_string().contains("chưa có khối chunks/000001.zst"),
        "{e}"
    );

    // Chưa có cả thư mục gói.
    let empty = tmpdir("cloud-nodir");
    let r = run_on(&empty, ID, &quick(50), &no_placeholders, |_, _| {});
    assert_eq!(timed_out_reason(r.result), Pending::NoPackageDir);
}

#[test]
fn deadline_cuts_hashing_short() {
    let p = Pkg::new("cloud-deadline", 2);
    p.write_index();
    p.write_manifest();
    let clock = FakeClock::new();
    let opts = quick(1000);
    // Khối tới ở lượt 2; lúc dò khối 0 thì giờ đã quá hạn: không băm khối nào, lý do là "đang
    // kiểm", không phải "sai băm" hay "hỏng".
    let probe = |_: &Path, _: &fs::Metadata| {
        clock.advance(Duration::from_secs(5));
        0
    };
    let r = wait_with_clock(&p.root, ID, None, &opts, &probe, &clock, &mut |s| {
        if s.waiting == Some(Pending::ChunkMissing(0)) {
            p.write_chunk(0);
            p.write_chunk(1);
        }
    });
    match r {
        Err(WaitError::TimedOut {
            reason,
            ready_bytes,
            ..
        }) => {
            assert_eq!(reason, Pending::Verifying);
            assert_eq!(ready_bytes, 0);
        }
        r => panic!("{r:?}"),
    }
}

#[test]
fn stall_timeout_stops_early() {
    let p = Pkg::new("cloud-stall", 2);
    p.write_chunk(0);
    p.write_index();
    p.write_manifest();
    let opts = WaitOptions {
        stall_timeout: Some(Duration::from_millis(100)),
        ..quick(30_000)
    };
    let r = run_on(&p.root, ID, &opts, &no_placeholders, |_, _| {});
    // Tiến triển cuối ở lượt 2 (manifest đọc xong), dừng 100 ms sau đó.
    assert!(r.elapsed < Duration::from_millis(200), "{:?}", r.elapsed);
    match r.result.unwrap_err() {
        WaitError::TimedOut {
            stalled, reason, ..
        } => {
            assert!(stalled);
            assert_eq!(reason, Pending::ChunkMissing(1));
        }
        e => panic!("{e}"),
    }
}

#[test]
fn cancel_stops_waiting() {
    let p = Pkg::new("cloud-cancel", 1);
    p.write_index();
    let cancel = Arc::new(AtomicBool::new(false));
    let opts = WaitOptions {
        cancel: Some(cancel.clone()),
        ..quick(30_000)
    };
    let r = run_on(&p.root, ID, &opts, &no_placeholders, |_, round| {
        if round == 2 {
            cancel.store(true, Ordering::SeqCst);
        }
    });
    assert_eq!(r.seen.len(), 2);
    let e = r.result.unwrap_err();
    assert!(matches!(e, WaitError::Cancelled), "{e}");
    assert_eq!(io::Error::from(e).kind(), io::ErrorKind::Interrupted);
}

#[test]
fn index_of_another_package_is_corrupt_but_case_is_ignored() {
    let p = Pkg::new("cloud-id", 1);
    p.write_all();
    fs::write(p.dir.join(INDEX), p.index_bytes("goi-khac")).unwrap();
    let (r, _) = run(&p, &quick(20_000), &no_placeholders, |_, _| {});
    assert!(matches!(r, Err(WaitError::Corrupt(Corrupt::WrongPackage))));

    fs::write(p.dir.join(INDEX), p.index_bytes("GOI-Cloud")).unwrap();
    run(&p, &quick(20_000), &no_placeholders, |_, _| {})
        .0
        .unwrap();
    // Gọi bằng mã viết hoa: cùng thư mục (FileSink tạo thư mục viết thường).
    run_on(
        &p.root,
        "Goi-CLOUD",
        &quick(20_000),
        &no_placeholders,
        |_, _| {},
    )
    .result
    .unwrap();

    let e = run_on(&p.root, "..", &quick(10), &no_placeholders, |_, _| {});
    assert!(matches!(e.result, Err(WaitError::BadPackageId(_))));
}

#[test]
fn absurd_index_is_corrupt() {
    let p = Pkg::new("cloud-badindex", 2);
    p.write_all();
    let mut index: PackageIndex = serde_json::from_slice(&p.index_bytes(ID)).unwrap();
    index.chunks[1].n = 0;
    fs::write(p.dir.join(INDEX), serde_json::to_vec(&index).unwrap()).unwrap();
    let (r, _) = run(&p, &quick(20_000), &no_placeholders, |_, _| {});
    assert!(matches!(
        r,
        Err(WaitError::Corrupt(Corrupt::IndexInvalid("trùng khối")))
    ));
}

/// File tạm và bản xung đột của dịch vụ đồng bộ (Google Drive `.tmp.drivedownload`, `~$…`, đuôi
/// `.tmp`; OneDrive `index-TENMAY.json`), hay thư mục trùng tên khối, không được tính là khối.
#[test]
fn sync_temp_and_conflict_files_are_ignored() {
    let p = Pkg::new("cloud-stray", 3);
    p.write_chunk(0);
    p.write_index();
    p.write_manifest();
    let tmp = p.dir.join(".tmp.drivedownload");
    fs::create_dir_all(&tmp).unwrap();
    fs::write(tmp.join("000001.zst"), &p.chunks[1]).unwrap();
    fs::write(p.dir.join("chunks/000001.zst.tmp"), &p.chunks[1]).unwrap();
    fs::write(p.dir.join("chunks/~$000001.zst"), &p.chunks[1]).unwrap();
    fs::write(p.dir.join("index-MAYCU.json"), b"{}").unwrap();
    fs::create_dir_all(p.chunk_path(2)).unwrap();
    let (r, seen) = run(&p, &quick(1000), &no_placeholders, |_, _| {});
    assert_eq!(timed_out_reason(r), Pending::ChunkMissing(1));
    assert!(seen.iter().all(|s| s.ready_chunks <= 1));

    // Bản thật tới: sẵn sàng, file lạ vẫn nằm đó, không bị đụng tới.
    p.write_chunk(1);
    fs::remove_dir(p.chunk_path(2)).unwrap();
    p.write_chunk(2);
    run(&p, &quick(20_000), &no_placeholders, |_, _| {})
        .0
        .unwrap();
    assert!(p.dir.join("chunks/000001.zst.tmp").is_file());
    assert!(tmp.join("000001.zst").is_file());
}

/// Junction `link` → `target` (không cần quyền admin như symlink).
#[cfg(windows)]
fn junction(link: &Path, target: &Path) {
    let ok = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "mklink /J");
}

/// Thư mục gói hay `chunks` là junction: gói hỏng, không đọc theo. Gốc (`root`) do người dùng
/// chọn là junction thì được.
#[cfg(windows)]
#[test]
fn links_inside_package_are_refused() {
    // Thư mục gói là junction trỏ sang gói thật nằm chỗ khác.
    let p = Pkg::new("cloud-link-real", 1);
    p.write_all();
    let root = tmpdir("cloud-link-root");
    junction(&root.join(ID), &p.dir);
    let r = run_on(&root, ID, &quick(20_000), &no_placeholders, |_, _| {});
    assert!(
        matches!(&r.result, Err(WaitError::Corrupt(Corrupt::Link(n))) if n == "."),
        "{:?}",
        r.result
    );
    let e = io::Error::from(r.result.unwrap_err());
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("thư mục gói là liên kết"), "{e}");

    // `chunks` là junction.
    let q = Pkg::new("cloud-link-chunks", 1);
    q.write_all();
    let elsewhere = tmpdir("cloud-link-elsewhere");
    fs::rename(q.dir.join("chunks"), elsewhere.join("chunks")).unwrap();
    junction(&q.dir.join("chunks"), &elsewhere.join("chunks"));
    let (r, _) = run(&q, &quick(20_000), &no_placeholders, |_, _| {});
    assert!(
        matches!(&r, Err(WaitError::Corrupt(Corrupt::Link(n))) if n == "chunks"),
        "{r:?}"
    );

    // Gốc là junction tới thư mục chứa gói thật: được.
    let via = tmpdir("cloud-link-via").join("goc");
    junction(&via, &p.root);
    run_on(&via, ID, &quick(20_000), &no_placeholders, |_, _| {})
        .result
        .unwrap();
}

/// Máy cũ ghi gói bằng `FileSink` như ổ rời; máy mới chờ rồi mở bằng `FileSource` +
/// `PackageReader`. `received.jsonl` của máy gửi chưa đồng bộ tới cũng không sao.
#[test]
fn package_written_by_file_sink_opens_after_wait() {
    let root = tmpdir("cloud-sink");
    let manifest = tos_model::Manifest {
        schema_version: tos_model::SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: ID.into(),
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
    let chunk = b"khoi du lieu".to_vec();
    let index = PackageIndex {
        package_id: ID.into(),
        chunks: vec![ChunkInfo {
            n: 0,
            blake3: hash(&chunk),
            raw_size: 1,
            stored_size: chunk.len() as u64,
        }],
        segments: vec![],
    };
    let mut sink = FileSink::create(&root, ID).unwrap();
    sink.put("chunks/000000.zst", &chunk).unwrap();
    sink.put(INDEX, &serde_json::to_vec(&index).unwrap())
        .unwrap();
    sink.put(MANIFEST, &serde_json::to_vec(&manifest).unwrap())
        .unwrap();
    sink.finish().unwrap();
    drop(sink);
    fs::remove_file(root.join(ID).join(crate::file::RECEIVED_LOG)).unwrap();

    let calls = Mutex::new(0);
    let clock = FakeClock::new();
    let pkg = wait_with_clock(
        &root,
        ID,
        None,
        &quick(20_000),
        &NativeAttributes,
        &clock,
        &mut |_| {
            *calls.lock().unwrap() += 1;
        },
    )
    .unwrap();
    assert_eq!(pkg.chunks, 1);
    assert!(*calls.lock().unwrap() >= 2);
    let (m, _) = PackageReader::open(FileSource::open(&root, ID).unwrap()).unwrap();
    assert_eq!(m.package_id, ID);
}

#[test]
fn placeholder_attributes_and_cloud_errors() {
    assert!(!is_placeholder(0x20 | 0x80)); // ARCHIVE | NORMAL
    assert!(!is_placeholder(0x400)); // REPARSE_POINT thôi chưa đủ (file đã tải về)
    for a in [
        FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | 0x400 | 0x20,
    ] {
        assert!(is_placeholder(a), "{a:#x}");
    }
    // ERROR_CLOUD_FILE_*: SYNC_ROOT_METADATA_CORRUPT, PROVIDER_NOT_RUNNING, ...CHECKSUM_MISMATCH,
    // TOO_MANY_PROPERTY_BLOBS, NOT_IN_SYNC, VALIDATION_FAILED, AUTHENTICATION_FAILED,
    // NETWORK_UNAVAILABLE, REQUEST_CANCELED, PROVIDER_TERMINATED, REQUEST_TIMEOUT,
    // DEHYDRATION_DISALLOWED, US_MESSAGE_TIMEOUT, HYDRATION_NOT_AVAILABLE.
    for code in [
        358, 362, 366, 374, 377, 383, 386, 388, 398, 404, 426, 434, 475, 523,
    ] {
        assert!(
            is_cloud_file_error(&io::Error::from_raw_os_error(code)),
            "{code}"
        );
    }
    // Không phải Cloud Files, kể cả các khe trong dải 358–523.
    for code in [
        2, 5, 32, 359, 361, 367, 373, 376, 384, 385, 399, 400, 401, 476, 522, 524,
    ] {
        assert!(
            !is_cloud_file_error(&io::Error::from_raw_os_error(code)),
            "{code}"
        );
    }
    assert!(!is_cloud_file_error(&io::Error::other("x")));
    let p = unreadable("chunks/000003.zst", &io::Error::from_raw_os_error(362));
    assert!(p.to_string().contains("dịch vụ đồng bộ không chạy"), "{p}");
    // Chưa tải về được (523): chờ tiếp với lý do "không tải được từ đám mây", không phải hỏng.
    let p = unreadable("chunks/000001.zst", &io::Error::from_raw_os_error(523));
    assert!(
        matches!(p, Pending::Unreadable { cloud: true, .. }),
        "{p:?}"
    );
    let p = unreadable(".", &io::Error::from_raw_os_error(388));
    assert!(p.to_string().contains("không tải được thư mục gói"), "{p}");
}

#[test]
fn paths_inside_sync_roots() {
    let roots = [
        r"C:\Users\an\OneDrive",
        r"C:/Users/an/OneDrive - Cong Ty\",
        r"G:\My Drive",
        r"\\nas\share\Sync",
        r"C:\Users\an\OneDrive\Tai lieu\Nested",
        r"relative\root",
    ];
    let at = |p: &str| sync_root_of(Path::new(p), &roots);
    assert_eq!(at(r"C:\Users\an\OneDrive"), Some(0));
    assert_eq!(at(r"c:\users\AN\onedrive\"), Some(0));
    assert_eq!(at(r"C:\Users\an\OneDrive\Chuyen may\goi"), Some(0));
    assert_eq!(at(r"C:/Users/an/OneDrive//Chuyen may/./goi/"), Some(0));
    assert_eq!(at(r"\\?\C:\Users\an\OneDrive\goi"), Some(0));
    assert_eq!(at(r"C:\Users\an\OneDrive - Cong Ty\goi"), Some(1));
    assert_eq!(at(r"g:\my drive\x"), Some(2));
    assert_eq!(at(r"\\NAS\Share\sync\x"), Some(3));
    assert_eq!(at(r"\\?\UNC\nas\share\Sync\x"), Some(3));
    // Gốc lồng nhau: lấy gốc sâu nhất.
    assert_eq!(at(r"C:\Users\an\OneDrive\Tai lieu\Nested\x"), Some(4));
    // Không phải gốc: tên chỉ trùng phần đầu, thư mục cha, ổ khác, `..`, tương đối.
    for out in [
        r"C:\Users\an\OneDriveX",
        r"C:\Users\an\OneDriveX\goi",
        r"C:\Users\an",
        r"D:\Users\an\OneDrive\goi",
        r"C:\Users\an\OneDrive\..\Desktop",
        r"C:\Users\an\OneDrive\..\OneDrive\goi",
        r"Users\an\OneDrive",
        r"C:Users\an\OneDrive",
        r"relative\root\x",
        r"\\nas\share",
        r"\\nas\other\Sync",
        "",
    ] {
        assert_eq!(at(out), None, "{out:?}");
    }
    let none: [&str; 0] = [];
    assert_eq!(sync_root_of(Path::new(r"C:\x"), &none), None);
    // Gốc là cả ổ.
    assert_eq!(sync_root_of(Path::new(r"E:\goi"), &[r"E:\"]), Some(0));
    assert_eq!(
        sync_root_of(Path::new(r"E:\"), &[PathBuf::from(r"e:")]),
        None
    );
}

/// Đường dẫn đi qua junction vào thư mục đồng bộ: so chuỗi không nhận ra, bản giải liên kết thì
/// có, kể cả khi phần cuối (thư mục gói sắp tạo) chưa tồn tại.
#[cfg(windows)]
#[test]
fn sync_root_through_junction() {
    let base = tmpdir("cloud-root-junction");
    let onedrive = base.join("OneDrive");
    fs::create_dir_all(onedrive.join("Chuyen may")).unwrap();
    let docs = base.join("Tai lieu");
    junction(&docs, &onedrive);
    let target = docs.join("Chuyen may").join("goi-sap-tao");
    let roots = [onedrive.clone()];
    assert_eq!(sync_root_of(&target, &roots), None);
    assert_eq!(sync_root_of_resolved(&target, &roots), Some(0));
    // Gốc đưa vào qua junction, đường dẫn thật: cũng nhận ra.
    assert_eq!(
        sync_root_of_resolved(&onedrive.join("x"), std::slice::from_ref(&docs)),
        Some(0)
    );
    // Không thuộc gốc nào.
    assert_eq!(sync_root_of_resolved(&base.join("khac"), &roots), None);
}

// ---- ADR 0016 mục 6: gói tăng dần chờ cả khối nền được mượn ----

const BASE_ID: &str = "goi-nen";

/// Gói nền (khối 0, 1) và gói tăng dần `ID` (khối 0 của nó) mượn khối 1 của gói nền.
struct Incremental {
    root: PathBuf,
    base_dir: PathBuf,
    base_chunks: Vec<Vec<u8>>,
    own: Vec<u8>,
}

fn chunk_info(n: u32, d: &[u8]) -> ChunkInfo {
    ChunkInfo {
        n,
        blake3: hash(d),
        raw_size: d.len() as u64,
        stored_size: d.len() as u64,
    }
}

fn segment(chunk: u32, offset: u64, len: u64, base: bool) -> tos_package::Segment {
    tos_package::Segment {
        item: tos_model::ItemId(1),
        stream: None,
        chunk,
        offset,
        len,
        file_offset: 0,
        base,
    }
}

impl Incremental {
    fn new(tag: &str) -> Self {
        let root = tmpdir(tag);
        let base_dir = root.join(BASE_ID);
        fs::create_dir_all(base_dir.join("chunks")).unwrap();
        fs::create_dir_all(root.join(ID).join("chunks")).unwrap();
        Self {
            root,
            base_dir,
            base_chunks: vec![vec![1; 4000], vec![2; 5000]],
            own: vec![9; 3000],
        }
    }

    fn write_base_index(&self, package_id: &str) {
        let index = PackageIndex {
            package_id: package_id.into(),
            chunks: self
                .base_chunks
                .iter()
                .enumerate()
                .map(|(i, d)| chunk_info(i as u32, d))
                .collect(),
            segments: vec![],
        };
        fs::write(
            self.base_dir.join(INDEX),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();
    }

    fn write_base_chunk(&self, i: usize) {
        fs::write(
            self.base_dir.join(chunk_name(i as u32)),
            &self.base_chunks[i],
        )
        .unwrap();
    }

    /// Index gói tăng dần với các đoạn mượn `borrowed`.
    fn write_own(&self, borrowed: &[tos_package::Segment]) {
        let dir = self.root.join(ID);
        fs::write(dir.join(chunk_name(0)), &self.own).unwrap();
        let mut segments = vec![segment(0, 0, 3000, false)];
        segments.extend_from_slice(borrowed);
        let index = PackageIndex {
            package_id: ID.into(),
            chunks: vec![chunk_info(0, &self.own)],
            segments,
        };
        fs::write(dir.join(INDEX), serde_json::to_vec(&index).unwrap()).unwrap();
        fs::write(dir.join(MANIFEST), MANIFEST_BYTES).unwrap();
    }

    /// Gói nền đủ, trừ các khối trong `skip`.
    fn write_base(&self, skip: &[usize]) {
        self.write_base_index(BASE_ID);
        fs::write(self.base_dir.join(MANIFEST), MANIFEST_BYTES).unwrap();
        for i in 0..self.base_chunks.len() {
            if !skip.contains(&i) {
                self.write_base_chunk(i);
            }
        }
    }

    fn run(
        &self,
        base: Option<&Path>,
        probe: &dyn AttributeProbe,
        mut step: impl FnMut(&Pending, u32),
    ) -> (Result<CloudPackage, WaitError>, Vec<SyncProgress>) {
        let clock = FakeClock::new();
        let mut seen = Vec::new();
        let r = wait_with_clock(
            &self.root,
            ID,
            base,
            &quick(20_000),
            probe,
            &clock,
            &mut |s: &SyncProgress| {
                seen.push(s.clone());
                if let Some(w) = &s.waiting
                    && *w != Pending::Verifying
                {
                    step(w, s.round);
                }
            },
        );
        (r, seen)
    }
}

#[test]
fn incremental_waits_for_borrowed_base_chunks_only() {
    let p = Incremental::new("cloud-inc");
    p.write_own(&[segment(1, 0, 5000, true)]);
    // Khối nền 0 không được mượn: thiếu cũng không chờ. Khối nền 1 được mượn: chờ tới khi có.
    p.write_base(&[0, 1]);
    let (r, seen) = p.run(Some(&p.base_dir), &no_placeholders, |w, _| {
        if *w == Pending::Base(Box::new(Pending::ChunkMissing(1))) {
            p.write_base_chunk(1);
        }
    });
    let pkg = r.unwrap();
    // Tổng tính cả khối nền được mượn.
    assert_eq!((pkg.chunks, pkg.bytes), (2, 3000 + 5000));
    assert!(
        reasons(&seen).contains(&Pending::Base(Box::new(Pending::ChunkMissing(1)))),
        "{:?}",
        reasons(&seen)
    );
    let last = seen.last().unwrap();
    assert_eq!((last.ready_chunks, last.total_chunks), (2, 2));
    assert_eq!(
        Pending::Base(Box::new(Pending::ChunkMissing(1))).to_string(),
        "gói nền: chưa có khối chunks/000001.zst"
    );
    assert!(!p.base_dir.join(chunk_name(0)).exists());
}

#[test]
fn incremental_needs_its_base() {
    let p = Incremental::new("cloud-inc-nobase");
    p.write_own(&[segment(1, 0, 5000, true)]);
    p.write_base(&[]);
    // Không đưa gói nền: chờ thêm không giúp gì.
    let (r, _) = p.run(None, &no_placeholders, |_, _| {});
    assert!(matches!(r, Err(WaitError::BaseMissing)), "{r:?}");
    assert_eq!(
        io::Error::from(WaitError::BaseMissing).kind(),
        io::ErrorKind::NotFound
    );
    // Thư mục gói nền chưa có: còn chờ (báo ở phía gói nền), hết giờ thì lỗi rõ.
    let (r, _) = p.run(Some(&p.root.join("chua-co")), &no_placeholders, |_, _| {});
    assert_eq!(
        timed_out_reason(r),
        Pending::Base(Box::new(Pending::NoPackageDir))
    );
    // Tên thư mục gói nền không hợp lệ, hoặc trùng mã gói tăng dần.
    for bad in [p.root.join(ID), p.root.join("a b?")] {
        let (r, _) = p.run(Some(&bad), &no_placeholders, |_, _| {});
        assert!(matches!(r, Err(WaitError::BadPackageId(_))), "{r:?}");
    }
}

#[test]
fn bad_borrowed_segments_and_wrong_base_are_corrupt() {
    // Khối mượn không có trong index nền.
    let p = Incremental::new("cloud-inc-notin");
    p.write_own(&[segment(7, 0, 10, true)]);
    p.write_base(&[]);
    let (r, _) = p.run(Some(&p.base_dir), &no_placeholders, |_, _| {});
    assert!(
        matches!(r, Err(WaitError::Corrupt(Corrupt::NotInBase(7)))),
        "{r:?}"
    );
    // Đoạn mượn vượt `raw_size` khối nền, rỗng, hay của luồng ADS.
    let mut ads = segment(1, 0, 10, true);
    ads.stream = Some("Zone.Identifier".into());
    for bad in [
        segment(1, 4999, 2, true),
        segment(1, u64::MAX, 2, true),
        segment(1, 0, 0, true),
        ads,
    ] {
        let p = Incremental::new("cloud-inc-range");
        p.write_own(std::slice::from_ref(&bad));
        p.write_base(&[]);
        let (r, _) = p.run(Some(&p.base_dir), &no_placeholders, |_, _| {});
        assert!(
            matches!(r, Err(WaitError::Corrupt(Corrupt::IndexInvalid(_)))),
            "{bad:?}: {r:?}"
        );
    }
    // Index gói nền thuộc gói khác.
    let p = Incremental::new("cloud-inc-wrongbase");
    p.write_own(&[segment(1, 0, 5000, true)]);
    p.write_base(&[]);
    p.write_base_index("goi-khac");
    let (r, _) = p.run(Some(&p.base_dir), &no_placeholders, |_, _| {});
    let Err(WaitError::Corrupt(c)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(c, Corrupt::Base(Box::new(Corrupt::WrongPackage)));
    assert_eq!(c.to_string(), "gói nền: index.json thuộc gói khác");
}

#[test]
fn borrowed_base_chunk_that_is_a_placeholder_is_read() {
    let p = Incremental::new("cloud-inc-ph");
    p.write_own(&[segment(1, 0, 100, true), segment(1, 100, 100, true)]);
    p.write_base(&[]);
    let base_chunk = p.base_dir.join(chunk_name(1));
    let probe = move |path: &Path, _: &fs::Metadata| {
        if path == base_chunk {
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        } else {
            0
        }
    };
    let (r, seen) = p.run(Some(&p.base_dir), &probe, |_, _| {});
    // Hai đoạn cùng mượn một khối: khối đếm một lần.
    assert_eq!(r.unwrap().chunks, 2);
    assert!(seen.iter().any(|s| s.placeholders == 1), "{seen:?}");
}

#[test]
fn base_without_borrowed_segments_still_needs_index_and_manifest() {
    // Gói tăng dần không mượn đoạn nào (mọi file đều đổi) vẫn cần index và manifest của gói nền để mở.
    let p = Incremental::new("cloud-inc-none");
    p.write_own(&[]);
    p.write_base_index(BASE_ID);
    let (r, _) = p.run(Some(&p.base_dir), &no_placeholders, |w, _| {
        if *w == Pending::Base(Box::new(Pending::ManifestMissing)) {
            fs::write(p.base_dir.join(MANIFEST), MANIFEST_BYTES).unwrap();
        }
    });
    assert_eq!(r.unwrap().chunks, 1);
}
