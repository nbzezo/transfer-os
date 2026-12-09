//! Dữ liệu file của cài đặt đi bằng luồng trong gói (ADR 0010): chép theo bộ đệm cố định kèm
//! băm, so file ứng viên mà không đọc cả file, đưa dữ liệu ra chỗ an toàn **trước** khi ghi
//! journal (mục 5, bước 1–4).
//!
//! Dùng chung cho font (P2-8) và hình nền (P2-5):
//! 1. `data_source`: payload + `streams` + `ctx.manifest_version` → luồng, base64 cũ (chỉ bản 1)
//!    hoặc thiếu (→ `Manual`).
//! 2. `stage`: trong agent chép luồng vào file `journal.reserve_backup()` (chỉ admin đọc, journal
//!    giữ và dọn), trong phiên user đọc một lượt để băm (luồng đã là file staging của agent);
//!    đếm **byte thực**, vượt trần của loại → `TooLarge`.
//! 3. Applier chọn đích bằng `file_matches` (so độ dài trước, chỉ băm khi cùng độ dài), rồi
//!    `journal.record` với `Digest`, rồi `Staged::write_to` vào file đích vừa tạo (kiểm lại băm).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::{ApplyContext, ItemData, Journal, ModelError, SettingItem};

/// Bộ đệm cố định khi chép/băm.
pub(crate) const BUF: usize = 64 * 1024;

/// Độ dài và BLAKE3 (hex) của nội dung file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Digest {
    pub len: u64,
    pub blake3: String,
}

#[derive(Debug)]
pub(crate) enum CopyError {
    /// Vượt trần: đã dừng đọc ngay khi quá `max` byte.
    TooLarge,
    Io(io::Error),
}

impl From<io::Error> for CopyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Đọc hết `r` bằng bộ đệm cố định, ghi sang `w` (nếu có), đếm byte thực và băm.
/// Quá `max` byte → `TooLarge` (không đọc tiếp).
pub(crate) fn copy_hashing(
    r: &mut dyn Read,
    mut w: Option<&mut dyn Write>,
    max: u64,
) -> Result<Digest, CopyError> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; BUF];
    let mut len = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        len += n as u64;
        if len > max {
            return Err(CopyError::TooLarge);
        }
        hasher.update(&buf[..n]);
        if let Some(w) = w.as_deref_mut() {
            w.write_all(&buf[..n])?;
        }
    }
    Ok(Digest {
        len,
        blake3: hasher.finalize().to_hex().to_string(),
    })
}

/// Băm cả file bằng bộ đệm cố định.
pub(crate) fn digest_file(path: &Path) -> io::Result<Digest> {
    match copy_hashing(&mut File::open(path)?, None, u64::MAX) {
        Ok(d) => Ok(d),
        Err(CopyError::Io(e)) => Err(e),
        Err(CopyError::TooLarge) => unreachable!("không có trần"),
    }
}

/// `path` có đúng nội dung `want` không. Chưa có → `None`; khác độ dài → `Some(false)` mà
/// **không đọc** nội dung; cùng độ dài → băm (bộ đệm cố định).
pub(crate) fn file_matches(path: &Path, want: &Digest) -> io::Result<Option<bool>> {
    let md = match std::fs::metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !md.is_file() || md.len() != want.len {
        return Ok(Some(false));
    }
    Ok(Some(digest_file(path)? == *want))
}

/// Dữ liệu của một file trong payload, sau khi xét phiên bản manifest.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DataSource<'a> {
    /// Luồng có khai trong `SettingItem::streams` (manifest ≥ 2).
    Stream(&'a str),
    /// Nội dung base64 cũ trong payload (chỉ manifest 1, ADR 0010 mục 7).
    Inline(&'a [u8]),
    /// Payload nhắc tên luồng không có trong `streams`, hoặc không có dữ liệu: `Manual`.
    Missing,
}

/// Chọn nguồn dữ liệu (ADR 0010 mục 1, 7):
/// - `inline` (trường base64 cũ, đã giải): chỉ dùng khi `ctx.manifest_version == 1`; bản khác
///   (kể cả 0 = không rõ) → lỗi "gói không đúng định dạng" (`Failed`).
/// - `stream` (tên luồng trong payload): có trong `streams` → `Stream`; không có → `Missing`.
/// - không có cả hai → `Missing`.
pub(crate) fn data_source<'a>(
    setting: &'a SettingItem,
    stream: Option<&'a str>,
    inline: Option<&'a [u8]>,
    ctx: &ApplyContext,
) -> Result<DataSource<'a>, ModelError> {
    if let Some(bytes) = inline {
        if ctx.manifest_version != 1 {
            return Err(ModelError::Other(format!(
                "gói không đúng định dạng: mục \"{}\" chứa dữ liệu file trong manifest bản {}",
                setting.name, ctx.manifest_version
            )));
        }
        return Ok(DataSource::Inline(bytes));
    }
    Ok(match stream {
        Some(name) if setting.streams.iter().any(|s| s.name == name) => DataSource::Stream(name),
        _ => DataSource::Missing,
    })
}

/// Dữ liệu đã đưa ra chỗ an toàn, biết độ dài + băm; sẵn sàng để `journal.record` rồi chép.
#[derive(Debug)]
pub(crate) enum Staged<'a> {
    /// File tạm từ `journal.reserve_backup()` (applier trong agent).
    Temp { path: PathBuf, digest: Digest },
    /// Đọc lại luồng `name` khi chép (phiên user: luồng là file staging chỉ đọc của agent).
    Reread { name: String, digest: Digest },
    /// Base64 cũ (manifest 1), đã ở trong RAM.
    Inline { bytes: &'a [u8], digest: Digest },
}

#[derive(Debug)]
pub(crate) enum StageOutcome<'a> {
    Ready(Staged<'a>),
    /// Vượt trần riêng của loại (đếm byte thực): `Manual`.
    TooLarge,
    /// Không có dữ liệu (`DataSource::Missing`): `Manual`.
    Missing,
}

/// Bước 1 của ADR 0010 mục 5. `in_agent`: applier chạy trong agent (mục `RunContext::Admin`)
/// thì chép vào file `reserve_backup`; trong phiên user thì đọc một lượt để băm.
/// Luồng khai báo nhưng gói không có dữ liệu (`data = None` hoặc lỗi đọc) → lỗi (`Failed`),
/// không chuyển sang base64.
pub(crate) fn stage<'a>(
    src: DataSource<'a>,
    data: Option<&mut dyn ItemData>,
    journal: &mut dyn Journal,
    in_agent: bool,
    max: u64,
) -> Result<StageOutcome<'a>, ModelError> {
    let name = match src {
        DataSource::Missing => return Ok(StageOutcome::Missing),
        DataSource::Inline(bytes) => {
            if bytes.len() as u64 > max {
                return Ok(StageOutcome::TooLarge);
            }
            let digest = Digest {
                len: bytes.len() as u64,
                blake3: blake3::hash(bytes).to_hex().to_string(),
            };
            return Ok(StageOutcome::Ready(Staged::Inline { bytes, digest }));
        }
        DataSource::Stream(name) => name,
    };
    let data = data.ok_or_else(|| no_data(name))?;
    let mut reader = data.stream(Some(name))?;
    if in_agent {
        let path = journal.reserve_backup()?;
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| io_err("mở file tạm", e))?;
        let digest = match copy_hashing(&mut reader, Some(&mut file), max) {
            Ok(d) => d,
            // File tạm nằm trong thư mục journal: journal giữ và dọn nó.
            Err(CopyError::TooLarge) => return Ok(StageOutcome::TooLarge),
            Err(CopyError::Io(e)) => return Err(io_err(&format!("đọc luồng {name}"), e)),
        };
        file.sync_all().map_err(|e| io_err("ghi file tạm", e))?;
        Ok(StageOutcome::Ready(Staged::Temp { path, digest }))
    } else {
        match copy_hashing(&mut reader, None, max) {
            Ok(digest) => Ok(StageOutcome::Ready(Staged::Reread {
                name: name.to_string(),
                digest,
            })),
            Err(CopyError::TooLarge) => Ok(StageOutcome::TooLarge),
            Err(CopyError::Io(e)) => Err(io_err(&format!("đọc luồng {name}"), e)),
        }
    }
}

impl Staged<'_> {
    pub(crate) fn digest(&self) -> &Digest {
        match self {
            Self::Temp { digest, .. }
            | Self::Reread { digest, .. }
            | Self::Inline { digest, .. } => digest,
        }
    }

    /// Bước 4: chép vào `dest` (file đích **vừa tạo mới**), kiểm lại độ dài + băm. Sai (luồng đổi
    /// giữa hai lượt đọc, file tạm bị sửa) → lỗi; bên gọi xóa file đích vừa tạo.
    pub(crate) fn write_to(
        &self,
        data: Option<&mut dyn ItemData>,
        dest: &mut dyn Write,
    ) -> Result<(), ModelError> {
        let want = self.digest();
        let got = match self {
            Self::Inline { bytes, .. } => {
                dest.write_all(bytes)
                    .map_err(|e| io_err("ghi file đích", e))?;
                return Ok(());
            }
            Self::Temp { path, .. } => {
                let mut f = File::open(path).map_err(|e| io_err("mở file tạm", e))?;
                copy_hashing(&mut f, Some(dest), want.len)
            }
            Self::Reread { name, .. } => {
                let data = data.ok_or_else(|| no_data(name))?;
                let mut r = data.stream(Some(name))?;
                copy_hashing(&mut r, Some(dest), want.len)
            }
        };
        match got {
            Ok(d) if d == *want => Ok(()),
            Ok(_) | Err(CopyError::TooLarge) => Err(ModelError::Other(
                "dữ liệu đổi giữa lúc kiểm và lúc chép".into(),
            )),
            Err(CopyError::Io(e)) => Err(io_err("chép dữ liệu", e)),
        }
    }
}

/// Mượn lại `Option<&mut dyn ItemData>` để truyền nhiều lần (cho `stage` rồi `write_to`);
/// `as_deref_mut` không rút ngắn được thời gian sống của trait object.
pub(crate) fn reborrow<'s>(
    data: &'s mut Option<&mut dyn ItemData>,
) -> Option<&'s mut dyn ItemData> {
    data.as_mut().map(|d| &mut **d as &mut dyn ItemData)
}

fn no_data(name: &str) -> ModelError {
    ModelError::Other(format!("gói không có dữ liệu của luồng {name}"))
}

/// Lỗi I/O: chỉ nêu việc đang làm và loại lỗi, không trích dữ liệu.
fn io_err(what: &str, e: io::Error) -> ModelError {
    ModelError::Io(io::Error::new(e.kind(), format!("{what}: {e}")))
}

#[cfg(test)]
pub(crate) mod testing {
    //! `ItemData` giả cho test applier có luồng.

    use std::collections::BTreeMap;
    use std::io::Read;

    use tos_model::{ItemData, ModelError};

    /// Luồng trong bộ nhớ; đếm số lần mở từng luồng.
    #[derive(Default)]
    pub(crate) struct MemData {
        pub streams: BTreeMap<String, Vec<u8>>,
        pub opened: BTreeMap<String, u32>,
    }

    impl MemData {
        pub(crate) fn with(name: &str, bytes: &[u8]) -> Self {
            let mut d = Self::default();
            d.streams.insert(name.into(), bytes.to_vec());
            d
        }
    }

    impl ItemData for MemData {
        fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
            let name = name.ok_or_else(|| ModelError::Other("không có luồng chính".into()))?;
            *self.opened.entry(name.into()).or_default() += 1;
            let bytes = self
                .streams
                .get(name)
                .ok_or_else(|| ModelError::Other(format!("không có luồng {name}")))?;
            Ok(Box::new(bytes.as_slice()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::MemData;
    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::RecJournal;
    use tos_model::{LogicalPath, PathRoot, SettingKind, SettingStream};

    fn setting(streams: &[&str]) -> SettingItem {
        SettingItem {
            kind: SettingKind::Font,
            name: "x".into(),
            payload: serde_json::json!({}),
            streams: streams
                .iter()
                .map(|n| SettingStream {
                    name: (*n).into(),
                    size: 3,
                    source: LogicalPath::new(PathRoot::Drive('C'), "a").unwrap(),
                })
                .collect(),
        }
    }

    fn ctx(v: u32) -> ApplyContext {
        ApplyContext {
            manifest_version: v,
            ..Default::default()
        }
    }

    #[test]
    fn chooses_source_by_manifest_version() {
        let s = setting(&["file"]);
        assert_eq!(
            data_source(&s, Some("file"), None, &ctx(2)).unwrap(),
            DataSource::Stream("file")
        );
        assert_eq!(
            data_source(&s, Some("other"), None, &ctx(2)).unwrap(),
            DataSource::Missing
        );
        assert_eq!(
            data_source(&s, None, None, &ctx(2)).unwrap(),
            DataSource::Missing
        );
        assert_eq!(
            data_source(&s, None, Some(b"abc"), &ctx(1)).unwrap(),
            DataSource::Inline(b"abc")
        );
        for v in [0, 2, 3] {
            let e = data_source(&s, None, Some(b"abc"), &ctx(v)).unwrap_err();
            assert!(e.to_string().contains("không đúng định dạng"), "{v}");
        }
    }

    #[test]
    fn copies_with_cap_counting_real_bytes() {
        let mut out = Vec::new();
        let d = copy_hashing(&mut &b"hello"[..], Some(&mut out), 5).unwrap();
        assert_eq!((d.len, out.as_slice()), (5, &b"hello"[..]));
        assert_eq!(d.blake3, blake3::hash(b"hello").to_hex().to_string());
        assert!(matches!(
            copy_hashing(&mut &b"hello!"[..], None, 5),
            Err(CopyError::TooLarge)
        ));
    }

    #[test]
    fn file_matches_skips_reading_when_length_differs() {
        let dir = TempDir::new("tos-test-stream-match").unwrap();
        let p = dir.0.join("a");
        let want = Digest {
            len: 3,
            blake3: blake3::hash(b"abc").to_hex().to_string(),
        };
        assert_eq!(file_matches(&p, &want).unwrap(), None);
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(file_matches(&p, &want).unwrap(), Some(true));
        std::fs::write(&p, b"abd").unwrap();
        assert_eq!(file_matches(&p, &want).unwrap(), Some(false));
        // File lớn khác độ dài: kết luận từ metadata, không cần đọc (mở độc quyền vẫn được).
        std::fs::write(&p, vec![0u8; 4 * BUF]).unwrap();
        assert_eq!(file_matches(&p, &want).unwrap(), Some(false));
    }

    #[test]
    fn stages_in_agent_via_reserve_backup_and_in_user_by_reread() {
        let s = setting(&["file"]);
        for in_agent in [true, false] {
            let mut data = MemData::with("file", b"font-bytes");
            let mut journal = RecJournal::new(String::new);
            let src = data_source(&s, Some("file"), None, &ctx(2)).unwrap();
            let StageOutcome::Ready(staged) =
                stage(src, Some(&mut data), &mut journal, in_agent, 100).unwrap()
            else {
                panic!("không sẵn sàng")
            };
            assert_eq!(staged.digest().len, 10);
            assert!(journal.entries.is_empty(), "stage không được ghi journal");
            let mut out = Vec::new();
            staged.write_to(Some(&mut data), &mut out).unwrap();
            assert_eq!(out, b"font-bytes");
            assert_eq!(matches!(staged, Staged::Temp { .. }), in_agent);
            // Trong agent luồng chỉ đọc một lần; phiên user đọc lại khi chép.
            assert_eq!(data.opened["file"], if in_agent { 1 } else { 2 });
        }
    }

    #[test]
    fn stage_reports_too_large_missing_and_absent_data() {
        let s = setting(&["file"]);
        let mut journal = RecJournal::new(String::new);
        let mut data = MemData::with("file", b"0123456789");
        let src = data_source(&s, Some("file"), None, &ctx(2)).unwrap();
        assert!(matches!(
            stage(src, Some(&mut data), &mut journal, true, 9).unwrap(),
            StageOutcome::TooLarge
        ));
        let src = data_source(&s, Some("nope"), None, &ctx(2)).unwrap();
        assert!(matches!(
            stage(src, None, &mut journal, true, 9).unwrap(),
            StageOutcome::Missing
        ));
        // Luồng khai báo mà gói không có dữ liệu: lỗi, không âm thầm Manual.
        let src = data_source(&s, Some("file"), None, &ctx(2)).unwrap();
        assert!(stage(src, None, &mut journal, false, 99).is_err());
    }

    #[test]
    fn write_to_detects_changed_stream() {
        let s = setting(&["file"]);
        let mut journal = RecJournal::new(String::new);
        let mut data = MemData::with("file", b"first");
        let src = data_source(&s, Some("file"), None, &ctx(2)).unwrap();
        let StageOutcome::Ready(staged) =
            stage(src, Some(&mut data), &mut journal, false, 99).unwrap()
        else {
            panic!()
        };
        data.streams.insert("file".into(), b"other".to_vec());
        let mut out = Vec::new();
        assert!(staged.write_to(Some(&mut data), &mut out).is_err());
    }
}
