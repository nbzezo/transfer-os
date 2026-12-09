//! FileTransport (P1-5): gói nằm trong `<gốc>/<package_id>/` trên ổ rời.
//!
//! `received.jsonl` trong thư mục gói ghi mỗi blob đã ghi xong (tên, băm, cỡ, cỡ gốc); `has` dùng nó
//! nên tiếp tục không phải đọc lại từng khối. NetTransport phía nhận cũng ghi qua `FileSink`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, MAX_BLOB, PackageSink, PackageSource, check_blob_name, raw_len_of};

pub const RECEIVED_LOG: &str = "received.jsonl";
/// Chừa lại trên ổ đích ngoài cỡ blob (file tạm, log, hệ thống tệp).
const SPACE_MARGIN: u64 = 16 * 1024 * 1024;

/// `package_id` thành tên thư mục: chỉ chữ, số, `-`, `_` (tới từ máy khác qua mạng), không phải
/// tên thiết bị Windows (`CON`, `NUL`, `COM1`...). Không có `.` nên không thể có đuôi kiểu `CON.txt`.
/// Id chỉ khác hoa thường là cùng một gói (NTFS không phân biệt): thư mục dùng chữ thường.
pub fn check_package_id(id: &str) -> io::Result<()> {
    let up = id.to_ascii_uppercase();
    let device = ["CON", "PRN", "AUX", "NUL"].contains(&up.as_str())
        || (up.len() == 4
            && (up.starts_with("COM") || up.starts_with("LPT"))
            && up.as_bytes()[3].is_ascii_digit());
    let ok = (1..=64).contains(&id.len())
        && !device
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
    Ok(root.join(package_id.to_ascii_lowercase()))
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
    /// Byte gốc trước nén (tiến độ). Dòng của bản cũ không có: 0.
    #[serde(default)]
    raw_len: u64,
}

/// Ghi blob vào thư mục gói. Ổ USB nhận diện ở làn W (BusType); ở đây nhận đường dẫn người dùng chọn.
pub struct FileSink {
    dir: PathBuf,
    log: File,
    /// tên → (băm, cỡ, cỡ gốc) của blob đã ghi xong.
    have: HashMap<String, (String, u64, u64)>,
}

/// Blob đang ghi dở vào file tạm (dùng cho cả `put` lẫn nhận từ mạng theo từng mẩu).
/// Drop khi chưa `commit` (mất mạng, lỗi đĩa) thì xóa file tạm.
pub(crate) struct BlobWriter {
    name: String,
    tmp: PathBuf,
    /// `None` sau khi `commit` đã lấy file.
    file: Option<File>,
    hasher: blake3::Hasher,
    size: u64,
}

/// Test: blob tên này giả lập ổ đầy sau mẩu đầu tiên (lỗi ghi giữa blob).
#[cfg(test)]
pub(crate) const FAIL_WRITE_NAME: &str = "chunks/999999.zst";

impl BlobWriter {
    pub(crate) fn write(&mut self, b: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if self.name == FAIL_WRITE_NAME && self.size > 0 {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "giả lập ổ đầy"));
        }
        self.hasher.update(b);
        self.size += b.len() as u64;
        self.file.as_mut().expect("chưa commit").write_all(b)
    }
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        if let Some(f) = self.file.take() {
            drop(f);
            let _ = fs::remove_file(&self.tmp);
        }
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
        // Đọc theo byte: log hỏng (không phải UTF-8) không được chặn việc tiếp tục.
        let mut text = Vec::new();
        log.read_to_end(&mut text)?;
        // Dòng cuối bị cụt (tắt ngang lúc ghi): cắt bỏ để dòng mới không dính vào.
        let keep = text.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if keep < text.len() {
            log.set_len(keep as u64)?;
        }
        log.seek(SeekFrom::End(0))?;
        let mut have = HashMap::new();
        for line in text[..keep].split(|&b| b == b'\n') {
            if let Ok(l) = serde_json::from_slice::<LogLine>(line)
                && check_blob_name(&l.name).is_ok()
            {
                have.insert(l.name, (l.blake3, l.size, l.raw_len));
            }
        }
        Ok(Self { dir, log, have })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Các blob đã ghi xong và **còn trên đĩa đúng cỡ**: (tên, băm, cỡ gốc). Cùng điều kiện với `has`.
    pub(crate) fn have(&self) -> impl Iterator<Item = (&str, &str, u64)> {
        self.have
            .iter()
            .filter(|(n, (_, size, _))| self.on_disk(n, *size))
            .map(|(n, (h, _, raw))| (n.as_str(), h.as_str(), *raw))
    }

    /// Gói đã đủ và hợp lệ (ADR 0011 mục 2): `manifest.json`, `index.json` qua
    /// `PackageReader::open`, manifest đúng mã gói (tên thư mục), mọi khối index nhắc tới đã ghi
    /// xong với đúng băm và còn trên đĩa đúng cỡ. Nội dung khối được kiểm lại khi đọc lúc áp.
    pub fn verify(&mut self) -> Result<(), String> {
        let id = self
            .dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let mut src = FileSource {
            dir: self.dir.clone(),
        };
        let index = src
            .get(tos_package::INDEX)
            .map_err(|e| format!("không đọc được index của gói: {e}"))?;
        let (manifest, _) =
            tos_package::PackageReader::open(src).map_err(|e| format!("gói không hợp lệ: {e}"))?;
        if !manifest.package_id.eq_ignore_ascii_case(&id) {
            return Err("manifest thuộc gói khác".into());
        }
        // Đã kiểm hợp lệ ở trên; chỉ lấy danh sách khối.
        let index: tos_package::PackageIndex =
            serde_json::from_slice(&index).map_err(|_| "index không đọc được".to_string())?;
        for c in &index.chunks {
            let name = tos_package::chunk_name(c.n);
            if !self.has(&name, &c.blake3).unwrap_or(false) {
                return Err(format!("thiếu khối {name} hoặc khối sai băm"));
            }
        }
        Ok(())
    }

    /// Log có dòng mà file mất/cụt (đổi tên chưa xuống đĩa khi mất điện) = chưa có.
    fn on_disk(&self, name: &str, size: u64) -> bool {
        fs::metadata(self.dir.join(name)).is_ok_and(|m| m.is_file() && m.len() == size)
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
            file: Some(File::create(&tmp)?),
            tmp,
            hasher: blake3::Hasher::new(),
            size: 0,
        })
    }

    /// Băm khớp `blake3` → fsync → đổi tên → ghi log (fsync). Hỏng trước khi đổi tên thì
    /// `w` drop và xóa file tạm.
    pub(crate) fn commit(
        &mut self,
        mut w: BlobWriter,
        blake3: &str,
        raw_len: u64,
    ) -> io::Result<()> {
        let got = w.hasher.finalize().to_hex();
        if !got.as_str().eq_ignore_ascii_case(blake3) {
            return Err(Error::HashMismatch(w.name.clone()).into());
        }
        w.file.as_ref().expect("chưa commit").sync_all()?;
        drop(w.file.take());
        let dest = self.dir.join(&w.name);
        if let Err(e) = fs::rename(&w.tmp, &dest) {
            let _ = fs::remove_file(&w.tmp);
            return Err(e);
        }
        let (name, size) = (std::mem::take(&mut w.name), w.size);
        let mut line = serde_json::to_vec(&LogLine {
            name: name.clone(),
            blake3: got.to_string(),
            size,
            raw_len,
        })?;
        line.push(b'\n');
        self.log.write_all(&line)?; // một lần ghi mỗi dòng
        self.log.sync_all()?;
        self.have.insert(name, (got.to_string(), size, raw_len));
        Ok(())
    }
}

impl PackageSink for FileSink {
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        let mut w = self.begin(name, data.len() as u64)?;
        w.write(data)?;
        let hash = blake3::hash(data).to_hex();
        self.commit(w, &hash, raw_len_of(name, data))
    }

    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool> {
        check_blob_name(name)?;
        let Some((h, size, _)) = self.have.get(name) else {
            return Ok(false);
        };
        Ok(h.eq_ignore_ascii_case(blake3) && self.on_disk(name, *size))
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
        let e = s.commit(w, &hash(b"abd"), 0).unwrap_err();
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

    #[test]
    fn package_ids_reject_device_names_and_ignore_case() {
        for bad in [
            "CON",
            "nul",
            "Com1",
            "LPT9",
            "aux",
            "",
            "a.b",
            "a b",
            &"x".repeat(65),
        ] {
            assert!(check_package_id(bad).is_err(), "{bad:?}");
        }
        for ok in ["COM", "COM10", "console", "goi-1_A"] {
            check_package_id(ok).unwrap();
        }
        // Chỉ khác hoa thường = cùng một gói, cùng thư mục.
        let root = tmpdir("file-case");
        let mut s = FileSink::create(&root, "Goi-A").unwrap();
        s.put("manifest.json", b"{}").unwrap();
        let mut s2 = FileSink::create(&root, "goi-a").unwrap();
        assert!(s2.has("manifest.json", &hash(b"{}")).unwrap());
        let mut src = FileSource::open(&root, "GOI-A").unwrap();
        assert_eq!(src.get("manifest.json").unwrap(), b"{}");
    }

    #[test]
    fn missing_or_truncated_blobs_are_not_advertised() {
        let root = tmpdir("file-have");
        let mut s = FileSink::create(&root, "p").unwrap();
        for n in [
            "chunks/000000.zst",
            "chunks/000001.zst",
            "chunks/000002.zst",
        ] {
            s.put(n, b"abcdef").unwrap();
        }
        drop(s);
        // Mất điện: một khối mất, một khối cụt; log vẫn còn dòng của cả hai.
        fs::remove_file(root.join("p/chunks/000000.zst")).unwrap();
        fs::write(root.join("p/chunks/000001.zst"), b"abc").unwrap();
        let s = FileSink::create(&root, "p").unwrap();
        let have: Vec<&str> = s.have().map(|(n, _, _)| n).collect();
        assert_eq!(have, ["chunks/000002.zst"]);
    }

    #[test]
    fn unfinished_blob_leaves_no_temp_file() {
        let root = tmpdir("file-tmp");
        let s = FileSink::create(&root, "p").unwrap();
        let mut w = s.begin("chunks/000004.zst", 10).unwrap();
        w.write(b"12345").unwrap();
        assert!(root.join("p/chunks/000004.zst.tmp").exists());
        drop(w); // mất mạng giữa blob
        assert!(!root.join("p/chunks/000004.zst.tmp").exists());

        let mut w = s.begin(FAIL_WRITE_NAME, 10).unwrap();
        w.write(b"12345").unwrap();
        let e = w.write(b"67890").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        drop(w);
        assert_eq!(fs::read_dir(root.join("p/chunks")).unwrap().count(), 0);
    }

    #[test]
    fn corrupt_log_bytes_do_not_block_resume() {
        let root = tmpdir("file-badlog");
        let mut s = FileSink::create(&root, "p").unwrap();
        s.put("index.json", b"x").unwrap();
        drop(s);
        let log = root.join("p").join(RECEIVED_LOG);
        let mut f = OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b"\xff\xfe r\xc3ac\n").unwrap(); // không phải UTF-8
        drop(f);
        let mut s = FileSink::create(&root, "p").unwrap();
        assert!(s.has("index.json", &hash(b"x")).unwrap());
    }
}
