//! Test qua loopback bằng chính xfer.exe: truyền 2 GB, ngắt giữa chừng rồi tiếp tục,
//! khối bị sửa bị từ chối, sai mã / không đồng ý thì không ghi gì.
//! Đổi cỡ dữ liệu: biến môi trường XFER_TEST_MB (mặc định 2048).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const CHUNK: u64 = 64 << 20;

fn xfer() -> Command {
    Command::new(env!("CARGO_BIN_EXE_xfer"))
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xfer-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Bộ dữ liệu xác định: file rỗng, tên tiếng Việt, ~nhiều file nhỏ nén được, file lớn ngẫu nhiên
/// (không nén được) và file lớn dạng log, kích thước lẻ để vắt qua ranh giới khối 64 MB.
fn gen_dataset(dir: &Path, total: u64) -> u64 {
    let w = |p: &str, data: &[u8]| {
        let p = dir.join(p);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    };
    w("rỗng.txt", b"");
    w("a/b/c/empty", b"");
    let note = "Xin chào, máy mới!";
    w("Tài liệu/ghi chú.txt", note.as_bytes());
    let mut written = note.len() as u64;
    let small_budget = (total / 4).min(32 << 20);
    let mut i = 0u64;
    while written < small_budget {
        let n = 1 + (i * 7919) % 32_768;
        let line = format!("dòng {i}: nội dung lặp lại để nén được. ");
        let data: Vec<u8> = line.bytes().cycle().take(n as usize).collect();
        w(&format!("small/d{}/f{i}.txt", i % 20), &data);
        written += n;
        i += 1;
    }
    let mut big = 0u64;
    fs::create_dir_all(dir.join("big")).unwrap();
    while written < total {
        let n = (total - written).min(300_000_123);
        let mut f = fs::File::create(dir.join(format!("big/file{big}.bin"))).unwrap();
        let mut xof = blake3::Hasher::new()
            .update(&big.to_le_bytes())
            .finalize_xof();
        let mut buf = vec![0u8; 1 << 20];
        let mut left = n;
        while left > 0 {
            let k = left.min(buf.len() as u64) as usize;
            if big.is_multiple_of(2) {
                xof.fill(&mut buf[..k]);
            } else {
                for (j, b) in buf[..k].iter_mut().enumerate() {
                    *b = b"2026-12-08 INFO log line\n"[(j + left as usize) % 25];
                }
            }
            f.write_all(&buf[..k]).unwrap();
            left -= k as u64;
        }
        written += n;
        big += 1;
    }
    written
}

fn hash_tree(root: &Path) -> BTreeMap<String, String> {
    fn go(root: &Path, dir: &Path, m: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                go(root, &p, m);
            } else {
                let mut h = blake3::Hasher::new();
                h.update_reader(fs::File::open(&p).unwrap()).unwrap();
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                m.insert(rel, h.finalize().to_hex().to_string());
            }
        }
    }
    let mut m = BTreeMap::new();
    go(root, root, &mut m);
    m
}

/// Chạy máy nhận trên cổng ngẫu nhiên; trả về tiến trình và cổng.
fn start_recv(out: &Path, extra: &[&str], stdin: Option<&str>) -> (Child, u16) {
    let mut child = xfer()
        .args([
            "recv",
            out.to_str().unwrap(),
            "--bind",
            "127.0.0.1",
            "--port",
            "0",
            "--no-mdns",
        ])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    if let Some(s) = stdin {
        input.write_all(s.as_bytes()).unwrap();
    }
    std::mem::forget(input); // giữ stdin mở: máy nhận chỉ đọc khi cần hỏi
    let (tx, rx) = mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(a) = line.strip_prefix("@listen ") {
                let _ = tx.send(a.rsplit(':').next().unwrap().parse::<u16>().unwrap());
            }
        }
    });
    let port = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("máy nhận không mở cổng");
    (child, port)
}

fn send_cmd(src: &Path, port: u16, extra: &[&str]) -> Command {
    let mut c = xfer();
    c.args([
        "send",
        src.to_str().unwrap(),
        "--to",
        &format!("127.0.0.1:{port}"),
        "--auto-accept",
    ]);
    c.args(extra).stdin(Stdio::null());
    c
}

fn received_ids(out: &Path) -> Vec<u32> {
    let Ok(s) = fs::read_to_string(out.join("received.jsonl")) else {
        return vec![];
    };
    s.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| v["id"].as_u64().unwrap() as u32)
        .collect()
}

fn stat(stdout: &str, key: &str) -> f64 {
    let line = stdout
        .lines()
        .find(|l| l.starts_with("@stats "))
        .expect("thiếu @stats");
    let kv = line
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .unwrap();
    kv.parse().unwrap()
}

#[test]
fn big_transfer_survives_kill_and_resumes_without_resending() {
    let total_mb: u64 = std::env::var("XFER_TEST_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2048);
    let root = scratch("big");
    let (src, out) = (root.join("src"), root.join("out"));
    let total = gen_dataset(&src, total_mb << 20);
    let n_chunks = total.div_ceil(CHUNK);
    assert!(n_chunks >= 8, "cần ít nhất 8 khối để ngắt giữa chừng");

    let (mut recv, port) = start_recv(&out, &["--auto-accept"], None);

    // Lần 1: ngắt máy gửi khi máy nhận đã có khoảng 1/4 số khối.
    let mut send1 = send_cmd(&src, port, &[])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while received_ids(&out).len() < (n_chunks / 4) as usize {
        assert!(
            send1.try_wait().unwrap().is_none(),
            "máy gửi kết thúc trước khi bị ngắt"
        );
        assert!(t.elapsed() < Duration::from_secs(300), "quá chậm");
        std::thread::sleep(Duration::from_millis(10));
    }
    send1.kill().unwrap();
    send1.wait().unwrap();
    let before = received_ids(&out).len() as f64;
    assert!(before < n_chunks as f64);

    // Lần 2: chạy lại, phải bỏ qua các khối đã kiểm băm.
    let o = send_cmd(&src, port, &[]).output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "lần gửi 2 lỗi: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let (sent, skipped) = (stat(&stdout, "sent"), stat(&stdout, "skipped"));
    eprintln!("lần 2: {stdout}");
    assert!(
        skipped >= before,
        "phải bỏ qua ít nhất {before} khối đã có, bỏ {skipped}"
    );
    assert_eq!(sent + skipped, n_chunks as f64);
    assert!(recv.wait().unwrap().success(), "máy nhận lỗi");

    // Mỗi khối được ghi nhận đúng một lần: không khối đã kiểm nào bị gửi lại.
    let ids = received_ids(&out);
    let uniq: BTreeSet<u32> = ids.iter().copied().collect();
    assert_eq!(ids.len(), uniq.len(), "có khối bị nhận hai lần");
    assert_eq!(uniq, (0..n_chunks as u32).collect());

    // Kiểm độc lập: băm mọi file nguồn và đích.
    assert_eq!(hash_tree(&src), hash_tree(&out.join("files")));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn tampered_chunk_is_rejected() {
    let root = scratch("tamper");
    let (src, out) = (root.join("src"), root.join("out"));
    gen_dataset(&src, 100 << 20); // 2 khối
    let (mut recv, port) = start_recv(&out, &["--auto-accept"], None);
    let o = send_cmd(&src, port, &["--test-corrupt-chunk", "1"])
        .output()
        .unwrap();
    assert!(!o.status.success(), "máy gửi phải báo lỗi");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("sai băm"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(received_ids(&out), vec![0], "chỉ khối 0 lành được ghi nhận");
    assert!(!out.join("chunks/000001.zst").exists());
    assert!(!out.join("files").exists(), "không giải gói khi thiếu khối");
    recv.kill().unwrap();
    let _ = recv.wait();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn wrong_code_or_no_accept_writes_nothing() {
    let root = scratch("reject");
    let src = root.join("src");
    gen_dataset(&src, 1 << 20);
    for (i, (args, stdin)) in [
        (&["--code", "khong-khop"][..], None),
        (&[][..], Some("n\n")),
    ]
    .into_iter()
    .enumerate()
    {
        let out = root.join(format!("out{i}"));
        let (mut recv, port) = start_recv(&out, args, stdin);
        let o = send_cmd(&src, port, &[]).output().unwrap();
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("từ chối"));
        assert!(
            !recv.wait().unwrap().success(),
            "máy nhận phải thoát lỗi khi từ chối"
        );
        assert!(!out.exists(), "từ chối thì không được tạo/ghi gì");
    }
    // Máy gửi không đồng ý: máy nhận không nhận được khối nào.
    let out = root.join("out-sender-no");
    let (mut recv, port) = start_recv(&out, &["--auto-accept"], None);
    let mut c = xfer();
    c.args([
        "send",
        src.to_str().unwrap(),
        "--to",
        &format!("127.0.0.1:{port}"),
        "--code",
        "khong-khop",
    ]);
    assert!(!c.output().unwrap().status.success());
    std::thread::sleep(Duration::from_millis(500));
    assert!(received_ids(&out).is_empty());
    assert_eq!(
        fs::read_dir(out.join("chunks"))
            .map(|d| d.count())
            .unwrap_or(0),
        0
    );
    recv.kill().unwrap();
    let _ = recv.wait();
    fs::remove_dir_all(root).unwrap();
}
