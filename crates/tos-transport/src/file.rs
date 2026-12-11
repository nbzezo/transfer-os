//! FileTransport (P1-5): gói nằm trong `<gốc>/<package_id>/` trên ổ rời.
//!
//! `received.jsonl` trong thư mục gói ghi mỗi blob đã ghi xong (tên, băm, cỡ, cỡ gốc); `has` dùng nó
//! nên tiếp tục không phải đọc lại từng khối. NetTransport phía nhận cũng ghi qua `FileSink`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use tos_package::{INDEX, MANIFEST, MAX_METADATA_BLOB, PackageIndex, chunk_name};

use crate::{
    Completeness, Error, MAX_BLOB, PackageSink, PackageSource, check_blob_name, raw_len_of,
};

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

    /// Gói đã đủ (ADR 0011 mục 2, ADR 0015 mục 6): `tos_package::check_complete` trên thư mục
    /// gói, mã gói = tên thư mục. Băm lại byte thật của mọi khối (đọc hết gói một lượt), không
    /// tin `received.jsonl`.
    /// - Gói rõ → `Verified`: manifest và index hợp lệ, đúng mã gói, mọi khối có mặt đúng cỡ và băm.
    /// - Gói mã hóa → `ReceivedUnverified`: đủ blob, header nhất quán, **chưa xác thực**; bên gọi
    ///   chỉ coi gói là mở được sau `tos_package::unlock`.
    pub fn verify(&mut self) -> Result<Completeness, String> {
        let id = self
            .dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let mut src = FileSource {
            dir: self.dir.clone(),
        };
        // Thông báo của `ModelError` không chứa nội dung manifest (ADR 0008, ADR 0015 kiểm tra 13).
        tos_package::check_complete(&mut src, &id).map_err(|e| e.to_string())
    }

    /// Như [`Self::verify`] cho gói tăng dần (ADR 0016 mục 4): `tos_package::check_complete_with_base` với gói
    /// nền ở thư mục `base_dir` (mã gói nền = tên thư mục). Kiểm cả các khối nền được mượn. Lỗi giữ kiểu để
    /// bên gọi phân biệt: thiếu gói nền hay khối nền → `ModelError::BaseMissing`; gói nền khác hoặc khối nền
    /// bị sửa → `ModelError::BaseMismatch`; gói hỏng → `InvalidPackage`. Gói mã hóa: `ReceivedUnverified`
    /// (chưa so được `manifest.base`; bên gọi mở khóa bằng `tos_package::unlock_with_base`).
    pub fn verify_with_base(
        &mut self,
        base_dir: &Path,
    ) -> Result<Completeness, tos_model::ModelError> {
        let id = self
            .dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let mut src = FileSource {
            dir: self.dir.clone(),
        };
        let mut base = FileSource {
            dir: base_dir.to_path_buf(),
        };
        tos_package::check_complete_with_base(&mut src, &mut base, &id)
    }

    /// Ghi lại `received.jsonl` theo `have` (dùng sau `prune`). Ghi đè tại chỗ rồi fsync: tắt ngang
    /// giữa chừng chỉ mất bớt dòng (lần sau gửi lại khối đó), dòng cụt được `create` cắt bỏ.
    fn rewrite_log(&mut self) -> io::Result<()> {
        let mut names: Vec<&String> = self.have.keys().collect();
        names.sort();
        let mut text = Vec::new();
        for name in names {
            let (blake3, size, raw_len) = &self.have[name];
            serde_json::to_writer(
                &mut text,
                &LogLine {
                    name: name.clone(),
                    blake3: blake3.clone(),
                    size: *size,
                    raw_len: *raw_len,
                },
            )?;
            text.push(b'\n');
        }
        self.log.set_len(0)?;
        self.log.seek(SeekFrom::Start(0))?;
        self.log.write_all(&text)?;
        self.log.sync_all()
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

    /// Dọn blob thừa của lần ghi trước (ADR 0015 mục 7): xóa `chunks/*.zst` mà `keep` không tham
    /// chiếu và mọi `*.tmp` (ở thư mục gói và `chunks/`), rồi bỏ dòng của các khối đó khỏi
    /// `received.jsonl`. Không bao giờ xóa `manifest.json`, `index.json`, `received.jsonl`,
    /// `tos-export.log`, file tên lạ, hay thứ gì ngoài thư mục gói: chỉ xóa file thường (không
    /// xóa liên kết), và thư mục gói hay `chunks` là liên kết (junction/symlink) thì từ chối.
    ///
    /// Thứ tự: ghi lại log trước, rồi xóa file. Tắt ngang giữa chừng chỉ làm lần sau gửi lại vài
    /// khối (`has` = chưa có) hoặc để sót khối thừa cho lần `prune` sau dọn; không bao giờ để log
    /// nhận một khối không còn đúng.
    fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> {
        self.prune_counted(keep).map(drop)
    }
}

impl FileSink {
    /// [`PackageSink::prune`], trả số file và số byte đã xóa (cho log của máy nhận mạng).
    pub(crate) fn prune_counted(&mut self, keep: &PackageIndex) -> io::Result<(u32, u64)> {
        let keep: std::collections::HashSet<String> =
            keep.chunks.iter().map(|c| chunk_name(c.n)).collect();
        for d in [self.dir.clone(), self.dir.join("chunks")] {
            if fs::symlink_metadata(&d)?.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "thư mục gói là liên kết (junction/symlink); không dọn theo liên kết",
                ));
            }
        }
        // Tên viết thường (NTFS không phân biệt hoa thường): `000001.ZST` là cùng file với khối
        // `000001.zst` được giữ.
        let mut doomed = Vec::new();
        for (sub, prefix) in [("", ""), ("chunks", "chunks/")] {
            for e in fs::read_dir(self.dir.join(sub))? {
                let e = e?;
                if !e.file_type()?.is_file() {
                    continue;
                }
                let Some(name) = e.file_name().to_str().map(str::to_ascii_lowercase) else {
                    continue;
                };
                let blob = format!("{prefix}{name}");
                let stale_chunk = !prefix.is_empty()
                    && tos_package::is_valid_blob_name(&blob)
                    && !keep.contains(&blob);
                if stale_chunk || name.ends_with(".tmp") {
                    doomed.push((e.path(), e.metadata()?.len()));
                }
            }
        }
        let before = self.have.len();
        self.have
            .retain(|n, _| !n.starts_with("chunks/") || keep.contains(n));
        if self.have.len() != before {
            self.rewrite_log()?;
        }
        let (mut files, mut bytes) = (0u32, 0u64);
        for (path, len) in doomed {
            match fs::remove_file(&path) {
                Ok(()) => {
                    files = files.saturating_add(1);
                    bytes = bytes.saturating_add(len);
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                Err(_) => {}
            }
        }
        Ok((files, bytes))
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

    /// `index.json`/`manifest.json` chặn ở `MAX_METADATA_BLOB` (ADR 0015 mục 2) ngay từ cỡ file,
    /// trước khi cấp phát; khối ở `MAX_BLOB`.
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        check_blob_name(name)?;
        let limit = if name == INDEX || name == MANIFEST {
            MAX_METADATA_BLOB as u64
        } else {
            MAX_BLOB
        };
        let f = File::open(self.dir.join(name))?;
        let len = f.metadata()?.len();
        if len > limit {
            return Err(Error::Protocol(format!("blob {name} quá lớn: {len} byte")).into());
        }
        let mut b = Vec::with_capacity(len as usize);
        f.take(limit).read_to_end(&mut b)?;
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

    // ---- P6-2t: `prune`, `verify` qua `check_complete`, cỡ gốc khối mã hóa (ADR 0015) ----

    /// Dữ liệu mục: nội dung chính theo `ItemId`.
    struct Data<'a>(&'a HashMap<u64, Vec<u8>>, u64);

    impl tos_model::ItemData for Data<'_> {
        fn stream(
            &mut self,
            name: Option<&str>,
        ) -> Result<Box<dyn Read + '_>, tos_model::ModelError> {
            assert!(name.is_none());
            Ok(Box::new(&self.0[&self.1][..]))
        }
    }

    /// Manifest một file (mục 1) và dữ liệu của nó.
    fn one_file(id: &str, body: Vec<u8>) -> (tos_model::Manifest, HashMap<u64, Vec<u8>>) {
        use tos_model::*;
        let item = Item {
            id: ItemId(1),
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: None,
            kind: ItemKind::File(FileItem {
                path: LogicalPath::new(PathRoot::ProgramData, r"a\1.bin").unwrap(),
                size: body.len() as u64,
                attributes: 0,
                created_ft: 0,
                modified_ft: 0,
                sddl: None,
                alt_streams: vec![],
                blake3: None,
            }),
        };
        let manifest = Manifest {
            schema_version: SCHEMA_VERSION,
            base: None,
            presync: false,
            package_id: id.into(),
            created_unix: 0,
            source: MachineInfo {
                hostname: "may-cu".into(),
                os_product: "Windows 11 Pro".into(),
                os_build: 26100,
                os_display_version: "24H2".into(),
                arch: Arch::X64,
                locale: "vi-VN".into(),
            },
            users: vec![],
            items: vec![item],
            apps: vec![],
        };
        (manifest, HashMap::from([(1, body)]))
    }

    /// Mật khẩu thử sinh lúc chạy (không có mật khẩu cố định trong mã).
    fn test_password() -> tos_package::Password {
        let nanos = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap_or_default()
            .as_nanos();
        tos_package::Password::new(format!("thu-{nanos:x}-{}", std::process::id())).unwrap()
    }

    /// Khối thừa của "lần ghi trước" (dữ liệu nhỏ đi): có trong log và trên đĩa.
    fn plant_stale_chunk(s: &mut FileSink) {
        s.put("chunks/000007.zst", b"khoi cu cua lan truoc")
            .unwrap();
        assert!(
            s.has("chunks/000007.zst", &hash(b"khoi cu cua lan truoc"))
                .unwrap()
        );
    }

    #[test]
    fn plain_package_verifies_and_prunes_stale_chunks() {
        let root = tmpdir("file-plain");
        let (m, data) = one_file("goi-ro", vec![5; 5000]);
        let mut s = FileSink::create(&root, "goi-ro").unwrap();
        plant_stale_chunk(&mut s);
        let index = tos_package::write_package(&m, |it| Ok(Data(&data, it.id.0)), &mut s).unwrap();
        assert_eq!(index.chunks.len(), 1);
        // Writer gọi `prune` trước manifest: khối thừa mất khỏi đĩa và khỏi `has`.
        assert!(!root.join("goi-ro/chunks/000007.zst").exists());
        assert!(
            !s.has("chunks/000007.zst", &hash(b"khoi cu cua lan truoc"))
                .unwrap()
        );
        assert_eq!(s.verify(), Ok(Completeness::Verified));
        // Cỡ gốc trong log = `raw_size` của index (khung zstd).
        let raw: Vec<u64> = s
            .have()
            .filter(|(n, _, _)| n.starts_with("chunks/"))
            .map(|(_, _, r)| r)
            .collect();
        assert_eq!(raw, [index.chunks[0].raw_size]);
    }

    /// Gói mã hóa ghi ra `FileSink` (cần `prune`, nếu không writer trả `Unsupported`), `verify`
    /// trả `ReceivedUnverified`; sửa một byte khối giữ nguyên cỡ và log thì bị bắt.
    #[test]
    fn encrypted_package_is_received_unverified_and_byte_flips_are_caught() {
        let root = tmpdir("file-enc");
        let id = "goi-ma-hoa";
        let (m, data) = one_file(id, (0..20_000u32).map(|i| (i * 7) as u8).collect());
        let key = tos_package::PackageKey::derive(&test_password(), id).unwrap();
        let mut s = FileSink::create(&root, id).unwrap();
        plant_stale_chunk(&mut s);
        let index =
            tos_package::write_package_encrypted(&m, |it| Ok(Data(&data, it.id.0)), &mut s, &key)
                .unwrap();
        assert!(!root.join(id).join("chunks/000007.zst").exists());
        assert_eq!(s.verify(), Ok(Completeness::ReceivedUnverified));
        // Cỡ gốc của khối mã hóa đọc từ header `TOSENC01`, không phải 0.
        let raw: Vec<u64> = s
            .have()
            .filter(|(n, _, _)| n.starts_with("chunks/"))
            .map(|(_, _, r)| r)
            .collect();
        assert_eq!(raw, [index.chunks[0].raw_size]);
        assert!(index.chunks[0].raw_size > 0);

        let chunk = root.join(id).join(chunk_name(0));
        let log_before = fs::read(root.join(id).join(RECEIVED_LOG)).unwrap();
        let mut b = fs::read(&chunk).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        fs::write(&chunk, &b).unwrap();
        assert_eq!(
            fs::read(root.join(id).join(RECEIVED_LOG)).unwrap(),
            log_before
        );
        let e = FileSink::create(&root, id).unwrap().verify().unwrap_err();
        assert!(e.contains("khối 0 sai băm"), "{e}");
        assert!(!e.contains(&m.source.hostname), "{e}");
    }

    #[test]
    fn verify_reports_missing_manifest_and_wrong_package() {
        let root = tmpdir("file-verify");
        let (m, data) = one_file("goi-a", vec![1; 100]);
        let mut s = FileSink::create(&root, "goi-a").unwrap();
        tos_package::write_package(&m, |it| Ok(Data(&data, it.id.0)), &mut s).unwrap();
        fs::remove_file(root.join("goi-a").join(MANIFEST)).unwrap();
        let e = s.verify().unwrap_err();
        assert!(e.contains("chưa có manifest.json"), "{e}");

        // Gói của mã khác chép vào thư mục này.
        let (m, data) = one_file("goi-b", vec![1; 100]);
        let mut other = FileSink::create(&root, "goi-b").unwrap();
        tos_package::write_package(&m, |it| Ok(Data(&data, it.id.0)), &mut other).unwrap();
        for n in [MANIFEST, INDEX] {
            fs::copy(root.join("goi-b").join(n), root.join("goi-a").join(n)).unwrap();
        }
        let e = s.verify().unwrap_err();
        assert!(e.contains("gói khác"), "{e}");
    }

    #[test]
    fn prune_removes_only_unreferenced_chunks_and_temp_files() {
        let root = tmpdir("file-prune");
        let mut s = FileSink::create(&root, "p").unwrap();
        for n in [0, 1, 2] {
            s.put(&chunk_name(n), format!("khoi {n}").as_bytes())
                .unwrap();
        }
        s.put(INDEX, b"{}").unwrap();
        s.put(MANIFEST, b"{}").unwrap();
        let dir = root.join("p");
        // Rác và file không được đụng: khối không có trong log, file tạm, chữ hoa, tên lạ, thư mục.
        fs::write(dir.join("chunks/000003.zst"), b"x").unwrap();
        fs::write(dir.join("chunks/000004.ZST"), b"x").unwrap();
        fs::write(dir.join("chunks/000006.ZST"), b"giu").unwrap();
        fs::write(dir.join("chunks/000001.zst.tmp"), b"x").unwrap();
        fs::write(dir.join("index.json.tmp"), b"x").unwrap();
        fs::write(dir.join("tos-export.log"), b"nhat ky").unwrap();
        fs::write(dir.join("chunks/doc-toi.txt"), b"x").unwrap();
        fs::create_dir_all(dir.join("chunks/000005.zst")).unwrap();
        fs::write(root.join("ngoai-goi.tmp"), b"x").unwrap();
        let keep_chunk = |n: u32| tos_package::ChunkInfo {
            n,
            blake3: "0".repeat(64),
            raw_size: 1,
            stored_size: 1,
        };
        let keep = PackageIndex {
            package_id: "p".into(),
            chunks: vec![keep_chunk(0), keep_chunk(2), keep_chunk(6)],
            segments: vec![],
        };
        s.prune(&keep).unwrap();

        let mut left: Vec<String> = fs::read_dir(dir.join("chunks"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "000000.zst",
                "000002.zst",
                "000005.zst",
                "000006.ZST",
                "doc-toi.txt"
            ]
        );
        let mut top: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        top.sort();
        assert_eq!(
            top,
            [
                "chunks",
                "index.json",
                "manifest.json",
                "received.jsonl",
                "tos-export.log"
            ]
        );
        assert!(root.join("ngoai-goi.tmp").exists());

        assert!(!s.has(&chunk_name(1), &hash(b"khoi 1")).unwrap());
        assert!(s.has(&chunk_name(0), &hash(b"khoi 0")).unwrap());
        // Log ghi lại: mở lại vẫn đúng, không còn dòng khối 1.
        let mut s = FileSink::create(&root, "p").unwrap();
        assert!(s.has(&chunk_name(2), &hash(b"khoi 2")).unwrap());
        assert!(s.has(INDEX, &hash(b"{}")).unwrap());
        assert!(s.has(MANIFEST, &hash(b"{}")).unwrap());
        assert!(!s.has(&chunk_name(1), &hash(b"khoi 1")).unwrap());
        let log = fs::read_to_string(dir.join(RECEIVED_LOG)).unwrap();
        assert_eq!(log.lines().count(), 4, "{log}");
        // Ghi tiếp sau khi dọn: dòng mới không dính dòng cũ.
        s.put(&chunk_name(1), b"khoi 1 moi").unwrap();
        let s = FileSink::create(&root, "p").unwrap();
        assert_eq!(s.have().count(), 5);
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

    /// `chunks` hay thư mục gói là junction: không dọn theo liên kết, file ngoài gói còn nguyên.
    #[cfg(windows)]
    #[test]
    fn prune_does_not_follow_junctions() {
        let root = tmpdir("file-prune-link");
        let outside = tmpdir("file-prune-outside");
        fs::write(outside.join("000009.zst"), b"cua nguoi khac").unwrap();
        fs::write(outside.join("x.tmp"), b"cua nguoi khac").unwrap();
        let mut s = FileSink::create(&root, "p").unwrap();
        let chunks = root.join("p").join("chunks");
        fs::remove_dir(&chunks).unwrap();
        junction(&chunks, &outside);
        let keep = PackageIndex {
            package_id: "p".into(),
            chunks: vec![],
            segments: vec![],
        };
        let e = s.prune(&keep).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(outside.join("000009.zst").exists());
        assert!(outside.join("x.tmp").exists());

        // Thư mục gói là junction.
        let real = tmpdir("file-prune-real");
        fs::create_dir_all(real.join("chunks")).unwrap();
        fs::write(real.join("chunks/000009.zst"), b"x").unwrap();
        let root2 = tmpdir("file-prune-link2");
        junction(&root2.join("q"), &real);
        let mut s = FileSink::create(&root2, "q").unwrap();
        assert!(s.prune(&keep).is_err());
        assert!(real.join("chunks/000009.zst").exists());
    }

    #[test]
    fn metadata_blob_over_limit_is_refused_before_reading() {
        let root = tmpdir("file-meta-cap");
        let mut s = FileSink::create(&root, "p").unwrap();
        s.put(INDEX, b"{}").unwrap();
        let f = OpenOptions::new()
            .write(true)
            .open(root.join("p").join(INDEX))
            .unwrap();
        f.set_len(MAX_METADATA_BLOB as u64 + 1).unwrap();
        drop(f);
        let e = FileSource::open(&root, "p")
            .unwrap()
            .get(INDEX)
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        fs::remove_file(root.join("p").join(INDEX)).unwrap();
    }

    #[test]
    fn raw_len_of_plain_and_encrypted_chunks() {
        let plain = zstd::bulk::compress(&[3u8; 1000], 3).unwrap();
        assert_eq!(raw_len_of("chunks/000000.zst", &plain), 1000);
        assert_eq!(raw_len_of(MANIFEST, &plain), 0);
        assert_eq!(raw_len_of("chunks/000000.zst", b"khong phai zstd"), 0);
    }
}
