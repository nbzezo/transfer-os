//! FileTransport (P1-5): gói nằm trong `<gốc>/<package_id>/` trên ổ rời.
//!
//! `received.jsonl` trong thư mục gói ghi mỗi blob đã ghi xong (tên, băm, cỡ); `has` dùng nó
//! nên tiếp tục không phải đọc lại từng khối. NetTransport phía nhận cũng ghi qua `FileSink`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, MAX_BLOB, PackageSink, PackageSource, check_blob_name};

pub const RECEIVED_LOG: &str = "received.jsonl";
/// Chừa lại trên ổ đích ngoài cỡ blob (file tạm, log, hệ thống tệp).
const SPACE_MARGIN: u64 = 16 * 1024 * 1024;

/// `package_id` thành tên thư mục: chỉ chữ, số, `-`, `_` (tới từ máy khác qua mạng).
pub fn check_package_id(id: &str) -> io::Result<()> {
    let ok = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::BadPackageId(id.into()).into())
    }
}

/// Thư mục của gói `package_id` dưới `root` (vd. `E:\` → `E:\<package_id>`).
pub fn package_dir(root: &Path, package_id: &str) -> io::Result<PathBuf> {
    check_package_id(package_id)?;
    Ok(root.join(package_id))
}

fn ensure_space(free: u64, len: u64) -> io::Result<()> {
    let need = len.saturating_add(SPACE_MARGIN);
    if free < need {
        return Err(Error::NoSpace {
            need_mb: need.div_ceil(1 << 20),
            free_mb: free >> 20,
        }
        .into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct LogLine {
    name: String,
    blake3: String,
    size: u64,
}

/// Ghi blob vào thư mục gói. Ổ USB nhận diện ở làn W (BusType); ở đây nhận đường dẫn người dùng chọn.
pub struct FileSink {
    dir: PathBuf,
    log: File,
    /// tên → (băm, cỡ) của blob đã ghi xong.
    have: HashMap<String, (String, u64)>,
}

/// Blob đang ghi dở vào file tạm (dùng cho cả `put` lẫn nhận từ mạng theo từng mẩu).
pub(crate) struct BlobWriter {
    name: String,
    tmp: PathBuf,
    file: File,
    hasher: blake3::Hasher,
    size: u64,
}

impl BlobWriter {
    pub(crate) fn write(&mut self, b: &[u8]) -> io::Result<()> {
        self.hasher.update(b);
        self.size += b.len() as u64;
        self.file.write_all(b)
    }
}

impl FileSink {
    /// Mở (hoặc tạo) thư mục gói; đọc `received.jsonl` để tiếp tục.
    pub fn create(root: &Path, package_id: &str) -> io::Result<Self> {
        let dir = package_dir(root, package_id)?;
        fs::create_dir_all(dir.join("chunks"))?;
        let mut log = OpenOptions::new()
            .read(true)
            .write(true) // không dùng append: Windows cấm set_len trên handle chỉ-append
            .create(true)
            .truncate(false)
            .open(dir.join(RECEIVED_LOG))?;
        let mut text = String::new();
        log.read_to_string(&mut text)?;
        // Dòng cuối bị cụt (tắt ngang lúc ghi): cắt bỏ để dòng mới không dính vào.
        let keep = text.rfind('\n').map_or(0, |i| i + 1);
        if keep < text.len() {
            log.set_len(keep as u64)?;
        }
        log.seek(SeekFrom::End(0))?;
        let mut have = HashMap::new();
        for line in text[..keep].lines() {
            if let Ok(l) = serde_json::from_str::<LogLine>(line)
                && check_blob_name(&l.name).is_ok()
            {
                have.insert(l.name, (l.blake3, l.size));
            }
        }
        Ok(Self { dir, log, have })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Các blob đã ghi xong: (tên, băm).
    pub(crate) fn have(&self) -> impl Iterator<Item = (&str, &str)> {
        self.have.iter().map(|(n, (h, _))| (n.as_str(), h.as_str()))
    }

    /// Kiểm tên và chỗ trống, mở file tạm.
    pub(crate) fn begin(&self, name: &str, len: u64) -> io::Result<BlobWriter> {
        check_blob_name(name)?;
        if len > MAX_BLOB {
            return Err(Error::Protocol(format!("blob {name} quá lớn: {len} byte")).into());
        }
        ensure_space(fs4::available_space(&self.dir)?, len)?;
        let tmp = self.dir.join(format!("{name}.tmp"));
        Ok(BlobWriter {
            name: name.into(),
            file: File::create(&tmp)?,
            tmp,
            hasher: blake3::Hasher::new(),
            size: 0,
        })
    }

    /// Băm khớp `blake3` → fsync → đổi tên → ghi log (fsync). Sai băm thì xóa file tạm.
    pub(crate) fn commit(&mut self, w: BlobWriter, blake3: &str) -> io::Result<()> {
        let BlobWriter {
            name,
            tmp,
            file,
            hasher,
            size,
        } = w;
        let got = hasher.finalize().to_hex();
        if !got.as_str().eq_ignore_ascii_case(blake3) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(Error::HashMismatch(name).into());
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.dir.join(&name))?;
        let mut line = serde_json::to_vec(&LogLine {
            name: name.clone(),
            blake3: got.to_string(),
            size,
        })?;
        line.push(b'\n');
        self.log.write_all(&line)?; // một lần ghi mỗi dòng
        self.log.sync_all()?;
        self.have.insert(name, (got.to_string(), size));
        Ok(())
    }
}

impl PackageSink for FileSink {
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        let mut w = self.begin(name, data.len() as u64)?;
        w.write(data)?;
        let hash = blake3::hash(data).to_hex();
        self.commit(w, &hash)
    }

    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        check_blob_name(name)?;
        let Some((h, size)) = self.have.get(name) else {
            return Ok(false);
        };
        // Log có dòng mà file mất/cụt (đổi tên chưa xuống đĩa khi mất điện) = chưa có.
        let on_disk = fs::metadata(self.dir.join(name)).is_ok_and(|m| m.len() == *size);
        Ok(h.eq_ignore_ascii_case(blake3) && on_disk)
    }

    fn finish(&mut self) -> io::Result<()> {
        self.log.sync_all()
    }
}

/// Đọc blob từ thư mục gói (ổ rời, hoặc thư mục NetTransport đã nhận vào).
pub struct FileSource {
    dir: PathBuf,
}

impl FileSource {
    pub fn open(root: &Path, package_id: &str) -> io::Result<Self> {
        let dir = package_dir(root, package_id)?;
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("không thấy gói {package_id} trong {}", root.display()),
            ));
        }
        Ok(Self { dir })
    }
}

impl PackageSource for FileSource {
    fn list(&mut self) -> io::Result<Vec<String>> {
        let mut out: Vec<String> = [tos_package::MANIFEST, tos_package::INDEX]
            .into_iter()
            .filter(|n| self.dir.join(n).is_file())
            .map(Into::into)
            .collect();
        if let Ok(rd) = fs::read_dir(self.dir.join("chunks")) {
            for e in rd {
                let e = e?;
                if let Some(n) = e.file_name().to_str().map(|n| format!("chunks/{n}"))
                    && check_blob_name(&n).is_ok()
                    && e.file_type()?.is_file()
                {
                    out.push(n);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        check_blob_name(name)?;
        let f = File::open(self.dir.join(name))?;
        let len = f.metadata()?.len();
        if len > MAX_BLOB {
            return Err(Error::Protocol(format!("blob {name} quá lớn: {len} byte")).into());
        }
        let mut b = Vec::with_capacity(len as usize);
        f.take(MAX_BLOB).read_to_end(&mut b)?;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tos-transport-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn hash(b: &[u8]) -> String {
        blake3::hash(b).to_hex().to_string()
    }

    #[test]
    fn roundtrip() {
        let root = tmpdir("file-rt");
        let mut s = FileSink::create(&root, "goi-1").unwrap();
        let blobs = [
            ("manifest.json", b"{}".to_vec()),
            ("chunks/000000.zst", vec![7; 100_000]),
            ("chunks/000001.zst", vec![]),
        ];
        for (n, d) in &blobs {
            s.put(n, d).unwrap();
            assert!(s.has(n, &hash(d)).unwrap());
        }
        s.finish().unwrap();
        // Rác trong thư mục không được liệt kê.
        fs::write(root.join("goi-1/chunks/000002.zst.tmp"), b"x").unwrap();
        fs::write(root.join("goi-1/chunks/abc.zst"), b"x").unwrap();

        let mut src = FileSource::open(&root, "goi-1").unwrap();
        assert_eq!(
            src.list().unwrap(),
            ["chunks/000000.zst", "chunks/000001.zst", "manifest.json"]
        );
        for (n, d) in &blobs {
            assert_eq!(&src.get(n).unwrap(), d);
        }
        assert!(src.get("../goi-1/manifest.json").is_err());
        assert!(FileSource::open(&root, "khac").is_err());
        assert!(FileSink::create(&root, "..").is_err());
        assert!(FileSink::create(&root, r"a\b").is_err());
        assert!(s.put("../x", b"x").is_err());
    }

    #[test]
    fn wrong_hash_is_not_counted_and_not_stored() {
        let root = tmpdir("file-hash");
        let mut s = FileSink::create(&root, "p").unwrap();
        s.put("index.json", b"v1").unwrap();
        // Cùng tên, khác băm (lần đóng gói trước) = chưa có.
        assert!(!s.has("index.json", &hash(b"v2")).unwrap());

        // Nhận từ mạng: băm khai báo không khớp dữ liệu → lỗi, không có file, không ghi log.
        let mut w = s.begin("chunks/000003.zst", 3).unwrap();
        w.write(b"abc").unwrap();
        let e = s.commit(w, &hash(b"abd")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(!root.join("p/chunks/000003.zst").exists());
        assert!(!root.join("p/chunks/000003.zst.tmp").exists());
        assert!(!s.has("chunks/000003.zst", &hash(b"abc")).unwrap());

        // File trên ổ bị cụt sau khi ghi → không tính là đã có.
        fs::write(root.join("p/index.json"), b"v").unwrap();
        assert!(!s.has("index.json", &hash(b"v1")).unwrap());
    }

    #[test]
    fn resumes_after_reopen_and_cuts_torn_log_line() {
        let root = tmpdir("file-resume");
        let mut s = FileSink::create(&root, "p").unwrap();
        s.put("chunks/000000.zst", b"a").unwrap();
        s.put("chunks/000001.zst", b"b").unwrap();
        drop(s); // đứt giữa chừng, chưa finish
        let log = root.join("p").join(RECEIVED_LOG);
        let mut f = OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(br#"{"name":"chunks/0000"#).unwrap(); // dòng cụt
        drop(f);

        let mut s = FileSink::create(&root, "p").unwrap();
        assert!(s.has("chunks/000000.zst", &hash(b"a")).unwrap());
        assert!(s.has("chunks/000001.zst", &hash(b"b")).unwrap());
        s.put("chunks/000002.zst", b"c").unwrap();
        let text = fs::read_to_string(&log).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(
            text.lines()
                .all(|l| serde_json::from_str::<LogLine>(l).is_ok())
        );
    }

    #[test]
    fn refuses_blob_larger_than_free_space() {
        const MB: u64 = 1 << 20;
        ensure_space(100 * MB, 64 * MB).unwrap();
        let e = ensure_space(70 * MB, 64 * MB).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        assert!(e.to_string().contains("cần 80 MB, còn 70 MB"), "{e}");
        let s = FileSink::create(&tmpdir("file-space"), "p").unwrap();
        let e = s.begin("chunks/000000.zst", MAX_BLOB + 1).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }
}
