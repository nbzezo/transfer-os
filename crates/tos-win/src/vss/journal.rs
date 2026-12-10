//! Journal ShadowID của đường WMI (ADR 0002, "Từ review PR #4"): bản chụp `ClientAccessible`
//! bền, tiến trình chết giữa chừng là sót bản chụp chiếm dung lượng. Mỗi ID được ghi (và
//! flush) vào journal **trước** khi dùng bản chụp, xóa khỏi journal sau khi `DeleteInstance`
//! thành công; khi khởi động chỉ xóa các ID có trong journal.
//!
//! Chỗ đặt file do bên gọi chỉ định (máy nguồn chỉ đọc, ADR 0013). Định dạng: mỗi dòng một ID
//! `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`; dòng không đúng định dạng (ghi dở khi mất điện) bị
//! bỏ qua. Ngoài file journal chỉ ghi thêm `<journal>.tmp` cạnh nó khi xóa ID (thay nguyên tử).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use windows::core::GUID;

use crate::{Ctx, Result};

/// Một tiến trình chỉ sửa journal tuần tự (nhiều `Snapshot` cùng journal).
static LOCK: Mutex<()> = Mutex::new(());

/// ID bản chụp (`Win32_ShadowCopy.ID`, cũng là snapshot ID của VSS), dạng
/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` chữ hoa. Định dạng đã kiểm (chỉ hex và `-`), nên
/// ghép vào đường dẫn đối tượng WMI không chèn được gì.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ShadowId(String);

impl ShadowId {
    /// `None` nếu không đúng định dạng GUID có ngoặc nhọn.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
            return None;
        }
        let ok = b[1..37].iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
        ok.then(|| Self(s.to_ascii_uppercase()))
    }

    pub(crate) fn from_guid(g: &GUID) -> Self {
        let d = g.data4;
        Self(format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ShadowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Các ID hợp lệ trong nội dung journal, theo thứ tự, không trùng.
fn parse(text: &str) -> Vec<ShadowId> {
    let mut ids: Vec<ShadowId> = Vec::new();
    for id in text.lines().filter_map(|l| ShadowId::parse(l.trim())) {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

fn read_text(path: &Path) -> Result<Option<String>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).ctx(format!("đọc journal bản chụp {}", path.display())),
    }
}

/// ID có trong journal; file không có = rỗng.
pub fn read_journal(path: &Path) -> Result<Vec<ShadowId>> {
    Ok(read_text(path)?.as_deref().map(parse).unwrap_or_default())
}

/// Thêm `id` vào cuối journal và flush xuống đĩa. Gọi trước khi dùng bản chụp.
pub(crate) fn add(path: &Path, id: &ShadowId) -> Result<()> {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let what = || format!("ghi journal bản chụp {}", path.display());
    let mut f = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .ctx(what())?;
    let mut old = Vec::new();
    f.read_to_end(&mut old).ctx(what())?;
    if parse(&String::from_utf8_lossy(&old)).contains(id) {
        return Ok(());
    }
    // Dòng cuối ghi dở (không có xuống dòng) thì sang dòng mới, không dính vào ID này.
    let sep = if old.last().is_some_and(|&c| c != b'\n') {
        "\n"
    } else {
        ""
    };
    f.write_all(format!("{sep}{id}\n").as_bytes()).ctx(what())?;
    f.sync_all().ctx(what())
}

/// Bỏ `id` khỏi journal (thay file nguyên tử); journal hết ID thì xóa file.
pub(crate) fn remove(path: &Path, id: &ShadowId) -> Result<()> {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(text) = read_text(path)? else {
        return Ok(());
    };
    let rest: Vec<ShadowId> = parse(&text).into_iter().filter(|i| i != id).collect();
    rewrite(path, &rest)
}

/// Ghi lại journal chỉ còn `ids`; rỗng thì xóa file.
fn rewrite(path: &Path, ids: &[ShadowId]) -> Result<()> {
    let what = || format!("ghi journal bản chụp {}", path.display());
    if ids.is_empty() {
        return match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e).ctx(what()),
            _ => Ok(()),
        };
    }
    let tmp = tmp_path(path);
    let body: String = ids.iter().map(|i| format!("{i}\n")).collect();
    let mut f = File::create(&tmp).ctx(what())?;
    f.write_all(body.as_bytes()).ctx(what())?;
    f.sync_all().ctx(what())?;
    drop(f);
    fs::rename(&tmp, path).ctx(what())
}

/// Journal chỉ có dòng hỏng (không còn ID nào) thì xóa file.
pub(crate) fn drop_if_empty(path: &Path) -> Result<()> {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match read_text(path)? {
        Some(text) if parse(&text).is_empty() => rewrite(path, &[]),
        _ => Ok(()),
    }
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;

    const A: &str = "{0D2F6B5C-1A2B-4C3D-8E9F-001122334455}";
    const B: &str = "{AABBCCDD-EEFF-0011-2233-445566778899}";

    fn id(s: &str) -> ShadowId {
        ShadowId::parse(s).unwrap()
    }

    #[test]
    fn parses_only_braced_guids() {
        assert_eq!(id(&A.to_lowercase()).as_str(), A);
        for bad in [
            "",
            "0D2F6B5C-1A2B-4C3D-8E9F-001122334455",
            "{0D2F6B5C-1A2B-4C3D-8E9F-00112233445}",
            "{0D2F6B5C-1A2B-4C3D-8E9F-0011223344550}",
            "{0D2F6B5C_1A2B-4C3D-8E9F-001122334455}",
            "{0D2F6B5C-1A2B-4C3D-8E9F-00112233445G}",
            "{0D2F6B5C-1A2B-4C3D-8E9F-0011223344\"}",
        ] {
            assert!(ShadowId::parse(bad).is_none(), "{bad}");
        }
        let g = GUID::from_u128(0x0d2f6b5c_1a2b_4c3d_8e9f_001122334455);
        assert_eq!(ShadowId::from_guid(&g).as_str(), A);
    }

    #[test]
    fn add_writes_before_use_and_remove_deletes_empty_file() {
        let dir = TempDir::new("tos-test-journal").unwrap();
        let path = dir.0.join("shadows.journal");
        assert!(read_journal(&path).unwrap().is_empty());

        add(&path, &id(A)).unwrap();
        // Đã nằm trên đĩa ngay khi `add` trả về (đọc lại bằng handle khác).
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{A}\n"));
        add(&path, &id(B)).unwrap();
        add(&path, &id(A)).unwrap();
        assert_eq!(read_journal(&path).unwrap(), [id(A), id(B)]);

        remove(&path, &id(A)).unwrap();
        assert_eq!(read_journal(&path).unwrap(), [id(B)]);
        assert!(!tmp_path(&path).exists());
        remove(&path, &id(A)).unwrap();
        remove(&path, &id(B)).unwrap();
        assert!(!path.exists(), "journal rỗng phải bị xóa");
        // Lặp lại được: file không còn.
        remove(&path, &id(B)).unwrap();
    }

    #[test]
    fn torn_last_line_is_ignored_and_not_glued() {
        let dir = TempDir::new("tos-test-journal").unwrap();
        let path = dir.0.join("j");
        // Mất điện giữa lúc ghi ID thứ hai: dòng cuối dở, không có xuống dòng.
        fs::write(&path, format!("{A}\n{{AABBCC")).unwrap();
        assert_eq!(read_journal(&path).unwrap(), [id(A)]);
        add(&path, &id(B)).unwrap();
        assert_eq!(read_journal(&path).unwrap(), [id(A), id(B)]);
        // Rác nhị phân, CRLF, khoảng trắng.
        fs::write(
            &path,
            b"\xff\xfe garbage\r\n  {aabbccdd-eeff-0011-2233-445566778899}  \r\n",
        )
        .unwrap();
        assert_eq!(read_journal(&path).unwrap(), [id(B)]);
        // Chỉ còn dòng hỏng → xóa file.
        fs::write(&path, "{0D2F").unwrap();
        drop_if_empty(&path).unwrap();
        assert!(!path.exists());
    }
}
