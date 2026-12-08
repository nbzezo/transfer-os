//! Đóng gói: mọi file nối thành một luồng byte theo thứ tự đường dẫn, cắt khối 64 MB
//! (file nhỏ tự gộp chung khối, file lớn tự bị chia). Mỗi khối nén zstd, băm blake3 trên dữ liệu gốc.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const CHUNK: usize = 64 << 20;
pub const ZSTD_LEVEL: i32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ChunkRec {
    pub id: u32,
    /// blake3 của dữ liệu gốc (trước nén), hex.
    pub hash: String,
    pub raw_len: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileRec {
    /// Đường dẫn tương đối, dấu `/`.
    pub path: String,
    pub size: u64,
    /// Vị trí bắt đầu trong luồng nối.
    pub offset: u64,
    pub hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Index {
    pub chunk_size: u64,
    pub chunks: Vec<ChunkRec>,
    pub files: Vec<FileRec>,
}

/// Liệt kê file thường, sắp theo đường dẫn để lần chạy lại cắt khối giống hệt.
pub fn walk(root: &Path) -> Result<Vec<FileRec>> {
    fn go(root: &Path, dir: &Path, out: &mut Vec<FileRec>) -> Result<()> {
        for e in fs::read_dir(dir).with_context(|| format!("không đọc được {}", dir.display()))?
        {
            let e = e?;
            let ft = e.file_type()?;
            let p = e.path();
            if ft.is_dir() {
                go(root, &p, out)?;
            } else if ft.is_file() {
                let rel = p
                    .strip_prefix(root)?
                    .to_str()
                    .context("tên file không phải Unicode")?;
                out.push(FileRec {
                    path: rel.replace('\\', "/"),
                    size: e.metadata()?.len(),
                    offset: 0,
                    hash: String::new(),
                });
            }
            // shortcut: bỏ qua symlink/junction và thư mục rỗng; bản thật (P1-3) giữ chúng.
        }
        Ok(())
    }
    let mut out = Vec::new();
    go(root, root, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    let mut off = 0;
    for f in &mut out {
        f.offset = off;
        off += f.size;
    }
    Ok(out)
}

/// Đọc luồng nối của các file, tính băm từng file trên đường đi.
pub struct FileStream {
    root: PathBuf,
    files: Vec<FileRec>,
    next: usize,
    cur: Option<(File, blake3::Hasher, u64)>,
}

impl FileStream {
    pub fn new(root: PathBuf, files: Vec<FileRec>) -> Self {
        Self {
            root,
            files,
            next: 0,
            cur: None,
        }
    }

    /// Đổ tối đa `max` byte vào `buf`; `buf` rỗng nghĩa là hết.
    pub fn fill(&mut self, buf: &mut Vec<u8>, max: usize) -> Result<()> {
        buf.clear();
        while buf.len() < max && self.next < self.files.len() {
            let (path, size) = (&self.files[self.next].path, self.files[self.next].size);
            if self.cur.is_none() {
                let file = File::open(self.root.join(path))
                    .with_context(|| format!("không mở được {path}"))?;
                self.cur = Some((file, blake3::Hasher::new(), size));
            }
            let (file, h, left) = self.cur.as_mut().expect("vừa mở");
            if *left > 0 {
                let want = (*left).min((max - buf.len()) as u64) as usize;
                let start = buf.len();
                buf.resize(start + want, 0);
                // shortcut: file đổi kích thước giữa chừng thì dừng; bản thật đọc từ snapshot VSS.
                file.read_exact(&mut buf[start..])
                    .with_context(|| format!("file nguồn bị đổi trong lúc đọc: {path}"))?;
                h.update(&buf[start..]);
                *left -= want as u64;
            }
            if *left == 0 {
                let hash = h.finalize().to_hex().to_string();
                self.files[self.next].hash = hash;
                self.next += 1;
                self.cur = None;
            }
        }
        Ok(())
    }

    pub fn into_files(self) -> Vec<FileRec> {
        self.files
    }
}

pub fn chunk_path(out: &Path, id: u32) -> PathBuf {
    out.join("chunks").join(format!("{id:06}.zst"))
}

/// Giải nén và kiểm băm một khối. Giới hạn dung lượng giải nén = raw_len (chống bom nén).
pub fn decode(zst: &[u8], c: &ChunkRec) -> Result<Vec<u8>> {
    ensure!(c.raw_len <= CHUNK as u64, "khối {} quá lớn", c.id);
    let raw = zstd::bulk::decompress(zst, c.raw_len as usize)
        .with_context(|| format!("khối {} giải nén lỗi", c.id))?;
    ensure!(
        raw.len() as u64 == c.raw_len && blake3::hash(&raw).to_hex().as_str() == c.hash,
        "khối {} sai băm, bị từ chối",
        c.id
    );
    Ok(raw)
}

pub fn received_path(out: &Path) -> PathBuf {
    out.join("received.jsonl")
}

/// Các khối đã kiểm băm. Dòng hỏng (bị ngắt giữa lúc ghi) bị bỏ qua; trùng id thì lấy dòng sau.
pub fn load_received(out: &Path) -> Result<BTreeMap<u32, ChunkRec>> {
    let mut m = BTreeMap::new();
    let Ok(f) = File::open(received_path(out)) else {
        return Ok(m);
    };
    for line in BufReader::new(f).lines() {
        if let Ok(c) = serde_json::from_str::<ChunkRec>(&line?) {
            m.insert(c.id, c);
        }
    }
    Ok(m)
}

/// Ghi khối đã kiểm: file tạm → đổi tên → thêm dòng vào received.jsonl.
pub fn store_chunk(out: &Path, log: &mut File, c: &ChunkRec, zst: &[u8]) -> Result<()> {
    decode(zst, c)?;
    let p = chunk_path(out, c.id);
    let tmp = p.with_extension("tmp");
    fs::write(&tmp, zst)?;
    fs::rename(&tmp, &p)?;
    // shortcut: không fsync; mất điện có thể để lại dòng cho khối chưa xuống đĩa — giải gói vẫn kiểm băm lại.
    // Một lần ghi cho cả dòng để không bị cắt giữa JSON và "\n".
    log.write_all(format!("{}\n", serde_json::to_string(c)?).as_bytes())?;
    Ok(())
}

/// Mở received.jsonl để ghi tiếp; cắt bỏ dòng cuối bị cụt để dòng mới không dính vào nó.
pub fn open_log(out: &Path) -> Result<File> {
    let path = received_path(out);
    if let Ok(data) = fs::read(&path) {
        let keep = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if keep < data.len() {
            OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_len(keep as u64)?;
        }
    }
    Ok(OpenOptions::new().create(true).append(true).open(path)?)
}

type Open<'a> = (BufWriter<File>, blake3::Hasher, u64, &'a FileRec);

fn open<'a>(dest: &Path, f: &'a FileRec) -> Result<Open<'a>> {
    let p = safe_join(dest, &f.path)?;
    fs::create_dir_all(p.parent().expect("có thư mục cha"))?;
    let w = BufWriter::with_capacity(1 << 20, File::create(p)?);
    Ok((w, blake3::Hasher::new(), f.size, f))
}

fn done((mut w, h, left, f): Open<'_>) -> Result<()> {
    ensure!(left == 0, "thiếu dữ liệu cho {}", f.path);
    w.flush()?;
    ensure!(
        h.finalize().to_hex().as_str() == f.hash,
        "file {} sai băm",
        f.path
    );
    Ok(())
}

/// Chặn đường dẫn thoát khỏi thư mục đích (`..`, ổ đĩa, gốc, ADS `:`).
pub fn safe_join(base: &Path, rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if rel.is_empty()
        || rel.contains(['\\', ':'])
        || !p.components().all(|c| matches!(c, Component::Normal(_)))
    {
        bail!("đường dẫn không hợp lệ trong index: {rel:?}");
    }
    Ok(base.join(p))
}

/// Kiểm index với received.jsonl, giải gói vào `out/files/`, kiểm băm từng file, ghi index.json.
pub fn finish(out: &Path, idx: &Index) -> Result<()> {
    let have = load_received(out)?;
    let mut total = 0;
    for (i, c) in idx.chunks.iter().enumerate() {
        ensure!(c.id as usize == i, "index: khối lệch thứ tự");
        ensure!(
            have.get(&c.id) == Some(c),
            "thiếu khối {} hoặc khác băm",
            c.id
        );
        total += c.raw_len;
    }
    let mut off = 0;
    for f in &idx.files {
        ensure!(f.offset == off, "index: vị trí file {} sai", f.path);
        off += f.size;
    }
    ensure!(off == total, "index: tổng kích thước file khác tổng khối");

    let dest = out.join("files");
    let mut files = idx.files.iter();
    let mut cur: Option<Open> = None;
    for c in &idx.chunks {
        let data = decode(&fs::read(chunk_path(out, c.id))?, c)?;
        let mut d = &data[..];
        loop {
            if cur.is_none() {
                let Some(f) = files.next() else { break };
                cur = Some(open(&dest, f)?);
            }
            let (w, h, left, _) = cur.as_mut().expect("vừa mở");
            let n = (*left).min(d.len() as u64) as usize;
            w.write_all(&d[..n])?;
            h.update(&d[..n]);
            *left -= n as u64;
            d = &d[n..];
            if *left > 0 {
                break; // hết dữ liệu khối này, file tiếp tục ở khối sau
            }
            done(cur.take().expect("đang mở"))?;
        }
        ensure!(d.is_empty(), "khối {} thừa dữ liệu", c.id);
    }
    if let Some(c) = cur.take() {
        done(c)?;
    }
    for f in files {
        done(open(&dest, f)?)?; // file rỗng ở cuối
    }
    fs::write(out.join("index.json"), serde_json::to_vec_pretty(idx)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_join_rejects_escapes() {
        let b = Path::new("out");
        for bad in [
            "",
            "../x",
            "a/../../x",
            "/x",
            "C:/x",
            "C:x",
            "a\\b",
            "a:stream",
            "./a",
        ] {
            assert!(safe_join(b, bad).is_err(), "{bad} phải bị chặn");
        }
        assert!(safe_join(b, "thư mục/tệp.txt").is_ok());
    }

    #[test]
    fn torn_log_line_is_cut_before_append() {
        let dir = std::env::temp_dir().join(format!("xfer-torn-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let line = |id| {
            let c = ChunkRec {
                id,
                hash: "ab".into(),
                raw_len: 1,
            };
            format!("{}\n", serde_json::to_string(&c).unwrap())
        };
        fs::write(received_path(&dir), format!("{}{{\"id\":1,\"ha", line(0))).unwrap();
        let mut log = open_log(&dir).unwrap();
        log.write_all(line(2).as_bytes()).unwrap();
        drop(log);
        let got: Vec<u32> = load_received(&dir).unwrap().into_keys().collect();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, [0, 2]);
    }

    #[test]
    fn decode_rejects_wrong_hash() {
        let raw = b"hello".to_vec();
        let z = zstd::bulk::compress(&raw, ZSTD_LEVEL).unwrap();
        let mut c = ChunkRec {
            id: 0,
            hash: blake3::hash(&raw).to_hex().to_string(),
            raw_len: 5,
        };
        assert_eq!(decode(&z, &c).unwrap(), raw);
        c.hash = blake3::hash(b"other").to_hex().to_string();
        assert!(decode(&z, &c).is_err());
    }
}
