//! Mở file/thư mục từng cấp từ một gốc đã tin cậy, không đi qua liên kết (R-P1-14).
//!
//! Mỗi cấp được mở **tương đối theo handle của cấp cha** (`NtCreateFile` với `RootDirectory`)
//! và với `FILE_OPEN_REPARSE_POINT`. Cấp nào là reparse point (junction, symlink, OneDrive...)
//! thì bị từ chối. Mở theo handle nên không có khe hở thời gian: ai đó đổi một thư mục trên
//! đường thành junction sau khi đã kiểm cũng không làm handle trỏ ra chỗ khác. Đây là chỗ
//! `tos-core` (applier) thay cho kiểm `symlink_metadata` rồi mới ghi theo đường dẫn.
//!
//! Handle trả về là `std::fs::File` đồng bộ, dùng được với `Read`/`Write`, `set_len`,
//! `metadata` và các hàm theo handle khác (đổi tên, ACL).

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path};

use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
    NtCreateFile,
};
use windows::Win32::Foundation::{
    HANDLE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_MODE, FILE_TRAVERSE, SYNCHRONIZE,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::core::PWSTR;

use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, Result, WinError, verbatim};

/// Cách mở cấp cuối của đường dẫn. Các cấp giữa luôn là thư mục có sẵn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    /// Thư mục có sẵn.
    Dir,
    /// Thư mục; chưa có thì tạo.
    DirOrCreate,
    /// File có sẵn.
    File,
    /// File mới; đã có (kể cả liên kết cùng tên) → lỗi `AlreadyExists`.
    NewFile,
}

impl Open {
    fn nt(self) -> (NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS) {
        match self {
            Self::Dir => (FILE_OPEN, FILE_DIRECTORY_FILE),
            Self::DirOrCreate => (FILE_OPEN_IF, FILE_DIRECTORY_FILE),
            Self::File => (FILE_OPEN, FILE_NON_DIRECTORY_FILE),
            Self::NewFile => (FILE_CREATE, FILE_NON_DIRECTORY_FILE),
        }
    }
}

/// Mở `root\rel` từng cấp, không đi qua liên kết.
///
/// - `root`: gốc đã tin cậy (thư mục hồ sơ, gốc ổ), mở theo đường dẫn bình thường.
/// - `rel`: chỉ gồm tên thường; `..`, `.`, ổ đĩa, gốc tuyệt đối hay tên có `:` (luồng ADS) bị
///   từ chối.
/// - `access`, `share`: bit `FILE_ACCESS_RIGHTS`/`FILE_SHARE_MODE` cho cấp cuối.
///   `SYNCHRONIZE | FILE_READ_ATTRIBUTES` luôn được thêm.
///
/// Lỗi I/O giữ `ErrorKind` (`NotFound`, `AlreadyExists`, `PermissionDenied`); gặp liên kết →
/// `WinError::Invalid`. `rel` rỗng → mở chính `root`.
pub fn open_beneath(root: &Path, rel: &Path, open: Open, access: u32, share: u32) -> Result<File> {
    let mut names = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(n) => names.push(n),
            _ => {
                return Err(WinError::Invalid(format!(
                    "đường dẫn tương đối không hợp lệ: {}",
                    rel.display()
                )));
            }
        }
    }
    let Some((last, middle)) = names.split_last() else {
        return open_root(root, access | FILE_TRAVERSE.0);
    };
    let mut dir = open_root(root, FILE_TRAVERSE.0)?;
    let mut shown = root.to_path_buf();
    for name in middle {
        shown.push(name);
        dir = open_one(&dir, name, Open::Dir, FILE_TRAVERSE.0, SHARE_ALL, &shown)?;
    }
    shown.push(last);
    open_one(&dir, last, open, access, share, &shown)
}

/// Mở một tên ngay dưới thư mục `parent` (handle từ `open_beneath`), không đi qua liên kết.
/// Dùng khi giữ handle thư mục để tạo nhiều file trong đó.
pub fn open_child(
    parent: &File,
    name: &OsStr,
    open: Open,
    access: u32,
    share: u32,
) -> Result<File> {
    open_one(parent, name, open, access, share, Path::new(name))
}

fn open_root(root: &Path, access: u32) -> Result<File> {
    OpenOptions::new()
        .access_mode(access | SYNCHRONIZE.0 | FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(verbatim(root)?)
        .ctx(format!("mở {}", root.display()))
}

fn open_one(
    parent: &File,
    name: &OsStr,
    open: Open,
    access: u32,
    share: u32,
    shown: &Path,
) -> Result<File> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let bad = wide.is_empty()
        || wide.len() > 255
        || name == "."
        || name == ".."
        || wide.iter().any(|&c| {
            c == 0 || c == u16::from(b'\\') || c == u16::from(b'/') || c == u16::from(b':')
        });
    if bad {
        return Err(WinError::Invalid(format!(
            "tên không hợp lệ: {}",
            shown.display()
        )));
    }
    let bytes = (wide.len() * 2) as u16;
    let uname = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(wide.as_ptr().cast_mut()),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(parent.as_raw_handle()),
        ObjectName: &uname,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let (disposition, kind) = open.nt();
    let options =
        kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
    let mut handle = HANDLE::default();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `uname` points into `wide`, and both it and `attrs` outlive the call; the parent
    // handle is open; on success `handle` is a new handle owned by the File below.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_ACCESS_RIGHTS(access | SYNCHRONIZE.0 | FILE_READ_ATTRIBUTES.0),
            &attrs,
            &mut iosb,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_MODE(share),
            disposition,
            options,
            None,
            0,
        )
    };
    if status.is_err() {
        // SAFETY: pure conversion of a status code.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(std::io::Error::from_raw_os_error(code as i32))
            .ctx(format!("mở {}", shown.display()));
    }
    // SAFETY: NtCreateFile succeeded, so `handle` is an open handle we now own.
    let file = unsafe { File::from_raw_handle(handle.0) };
    let attrs = file
        .metadata()
        .ctx(format!("đọc thuộc tính {}", shown.display()))?
        .file_attributes();
    if attrs & REPARSE != 0 {
        return Err(WinError::Invalid(format!(
            "{} là liên kết (junction/symlink) hoặc thư mục đám mây, không đi qua",
            shown.display()
        )));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use std::fs;
    use std::io::{ErrorKind, Read, Write};
    use windows::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE};

    const R: u32 = FILE_GENERIC_READ.0;
    const W: u32 = FILE_GENERIC_WRITE.0;

    fn kind(e: &WinError) -> Option<ErrorKind> {
        match e {
            WinError::Io { source, .. } => Some(source.kind()),
            _ => None,
        }
    }

    /// Junction (không cần admin) hoặc symlink (cần Developer Mode hay admin, có thì kiểm) ở
    /// giữa hoặc ở cuối đường dẫn đều bị từ chối; đường thật vẫn mở được.
    #[test]
    fn refuses_links_anywhere_on_the_path() {
        let tmp = TempDir::new("tos-test-nofollow").unwrap();
        let root = &tmp.0;
        fs::create_dir_all(root.join(r"a\b")).unwrap();
        fs::write(root.join(r"a\b\f.txt"), "ok").unwrap();
        crate::walk::tests::junction(&root.join("j"), &root.join("a"));

        let mut s = String::new();
        open_beneath(root, Path::new(r"a\b\f.txt"), Open::File, R, SHARE_ALL)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "ok");

        let mut bad = vec![
            (r"j\b\f.txt", Open::File),
            (r"j\b", Open::Dir),
            ("j", Open::Dir),
            ("j", Open::DirOrCreate),
        ];
        if std::os::windows::fs::symlink_dir(root.join("a"), root.join("sd")).is_ok() {
            bad.extend([(r"sd\b\f.txt", Open::File), ("sd", Open::Dir)]);
        }
        if std::os::windows::fs::symlink_file(root.join(r"a\b\f.txt"), root.join(r"a\sf")).is_ok() {
            bad.push((r"a\sf", Open::File));
        }
        for (rel, open) in bad {
            let err = open_beneath(root, Path::new(rel), open, R, SHARE_ALL).unwrap_err();
            assert!(err.to_string().contains("liên kết"), "{rel}: {err}");
        }
    }

    #[test]
    fn rejects_bad_relative_paths() {
        let tmp = TempDir::new("tos-test-nofollow").unwrap();
        fs::create_dir(tmp.0.join("a")).unwrap();
        for rel in [r"a\..\a", r".\a", r"C:\a", r"\a", "a:ads"] {
            let err = open_beneath(&tmp.0, Path::new(rel), Open::Dir, R, SHARE_ALL).unwrap_err();
            assert!(matches!(err, WinError::Invalid(_)), "{rel}: {err}");
        }
    }

    #[test]
    fn creates_and_reports_error_kinds() {
        let tmp = TempDir::new("tos-test-nofollow").unwrap();
        let root = &tmp.0;
        let d = open_beneath(root, Path::new("d"), Open::DirOrCreate, R, SHARE_ALL).unwrap();
        open_beneath(root, Path::new("d"), Open::DirOrCreate, R, SHARE_ALL).unwrap();
        let mut f = open_child(&d, OsStr::new("n.txt"), Open::NewFile, W, 0).unwrap();
        f.write_all(b"new").unwrap();
        drop(f);
        assert_eq!(fs::read_to_string(root.join(r"d\n.txt")).unwrap(), "new");

        let again = open_beneath(root, Path::new(r"d\n.txt"), Open::NewFile, W, 0).unwrap_err();
        assert_eq!(kind(&again), Some(ErrorKind::AlreadyExists), "{again}");
        let missing = open_beneath(root, Path::new(r"x\y"), Open::File, R, SHARE_ALL).unwrap_err();
        assert_eq!(kind(&missing), Some(ErrorKind::NotFound), "{missing}");
        // Cấp giữa là file, hoặc mở file như thư mục: lỗi, không tạo gì.
        assert!(
            open_beneath(
                root,
                Path::new(r"d\n.txt\z"),
                Open::DirOrCreate,
                R,
                SHARE_ALL
            )
            .is_err()
        );
        assert!(open_beneath(root, Path::new(r"d\n.txt"), Open::Dir, R, SHARE_ALL).is_err());
        assert!(open_child(&d, OsStr::new(".."), Open::Dir, R, SHARE_ALL).is_err());
    }
}
