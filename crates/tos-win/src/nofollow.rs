//! Mở file/thư mục từng cấp từ một gốc đã tin cậy, không đi qua liên kết (R-P1-14).
//!
//! Mỗi cấp được mở **tương đối theo handle của cấp cha** (`NtCreateFile` với `RootDirectory`)
//! và với `FILE_OPEN_REPARSE_POINT`. Cấp nào là reparse point (junction, symlink, OneDrive...)
//! thì bị từ chối. Mở theo handle nên không có khe hở thời gian: ai đó đổi một thư mục trên
//! đường thành junction sau khi đã kiểm cũng không làm handle trỏ ra chỗ khác. Đây là chỗ
//! `tos-core` (applier) thay cho kiểm `symlink_metadata` rồi mới ghi theo đường dẫn.
//!
//! Handle trả về là `std::fs::File` đồng bộ, dùng được với `Read`/`Write`, `set_len`,
//! `metadata` và các hàm theo handle khác (ACL).
//!
//! Applier (`tos-core/src/applier.rs`) dùng:
//! - mở/tạo: `open_beneath`, `open_child` (`create_dir`, file `.tos-part`);
//! - xóa: `remove_beneath`;
//! - đổi tên không ghi đè: `rename_no_replace_beneath`;
//! - xem có gì ở đó: `stat_beneath`;
//! - đường dẫn tuyệt đối trong journal: tách bằng `split_volume`;
//! - đặt thời gian: `File::set_times` của std trên `File` mở bằng `open_beneath` với
//!   `FILE_WRITE_ATTRIBUTES` (có test), không cần hàm riêng.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, Metadata, OpenOptions};
use std::io::ErrorKind;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};

use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_INFORMATION_CLASS, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT, FileDispositionInformationEx, FileRenameInformation,
    NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    NtSetInformationFile,
};
use windows::Win32::Foundation::{
    ERROR_NO_MORE_FILES, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
    UNICODE_STRING,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FULL_DIR_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_MODE, FILE_TRAVERSE,
    FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx, SYNCHRONIZE,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::core::{HSTRING, PWSTR};

use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, Result, WinError, verbatim};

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
    let names = split_rel(rel)?;
    let Some((last, middle)) = names.split_last() else {
        return open_root(root, access | FILE_TRAVERSE.0);
    };
    let (dir, shown) = open_parent(root, middle)?;
    open_one(&dir, last, open, access, share, &shown.join(last))
}

fn split_rel(rel: &Path) -> Result<Vec<&OsStr>> {
    rel.components()
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(WinError::Invalid(format!(
                "đường dẫn tương đối không hợp lệ: {}",
                rel.display()
            ))),
        })
        .collect()
}

/// Mở `root` rồi từng thư mục trong `dirs`; trả handle cấp cuối và đường dẫn để hiện.
fn open_parent(root: &Path, dirs: &[&OsStr]) -> Result<(File, PathBuf)> {
    let mut dir = open_root(root, FILE_TRAVERSE.0)?;
    let mut shown = root.to_path_buf();
    for name in dirs {
        shown.push(name);
        dir = open_one(&dir, name, Open::Dir, FILE_TRAVERSE.0, SHARE_ALL, &shown)?;
    }
    Ok((dir, shown))
}

/// Như `open_parent` cho `rel` có ít nhất một tên; một cấp cha không còn → `None`.
fn open_parent_of<'a>(root: &Path, rel: &'a Path) -> Result<Option<(File, PathBuf, &'a OsStr)>> {
    let names = split_rel(rel)?;
    let Some((last, middle)) = names.split_last() else {
        return Err(WinError::Invalid(
            "cần đường dẫn tương đối có ít nhất một tên".into(),
        ));
    };
    match open_parent(root, middle) {
        Ok((dir, shown)) => Ok(Some((dir, shown.join(last), last))),
        Err(e) if is_not_found(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn is_not_found(e: &WinError) -> bool {
    matches!(e, WinError::Io { source, .. } if source.kind() == ErrorKind::NotFound)
}

/// Cấp cuối khi xóa.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remove {
    File,
    /// Thư mục rỗng; còn mục con → lỗi `ErrorKind::DirectoryNotEmpty`, không xóa.
    EmptyDir,
}

/// Xóa `root\rel` qua handle, không đi qua liên kết ở các cấp cha.
///
/// Dùng trong applier: hoàn tác `FileCreated`/`FileReplaced` (`remove_file_force`, `Remove::File`)
/// và `DirCreated` (`remove_dir_if_empty`, `Remove::EmptyDir`). Với đường dẫn tuyệt đối trong
/// journal, tách bằng `split_volume` để mọi cấp từ gốc ổ đều được kiểm (thay `no_link_ancestors`).
///
/// - Không có (cấp cuối hoặc một cấp cha) → `Ok`.
/// - Cấp cuối là liên kết → xóa chính liên kết (như `Existing::Link`), bất kể `kind`.
/// - Sai loại (file/thư mục) → lỗi, không xóa.
/// - Xóa kiểu POSIX (tên biến mất ngay cả khi tiến trình khác còn mở), bỏ qua cờ chỉ đọc.
pub fn remove_beneath(root: &Path, rel: &Path, kind: Remove) -> Result<()> {
    let Some((dir, shown, last)) = open_parent_of(root, rel)? else {
        return Ok(());
    };
    let file = match nt_open(
        &dir,
        last,
        DELETE.0,
        SHARE_ALL,
        FILE_OPEN,
        NTCREATEFILE_CREATE_OPTIONS(0),
        &shown,
    ) {
        Ok(f) => f,
        Err(e) if is_not_found(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    let md = file
        .metadata()
        .ctx(format!("đọc thuộc tính {}", shown.display()))?;
    if md.file_attributes() & REPARSE == 0 {
        match (kind, md.is_dir()) {
            (Remove::File, true) => {
                return Err(WinError::Invalid(format!(
                    "{} là thư mục, không xóa",
                    shown.display()
                )));
            }
            (Remove::EmptyDir, false) => {
                return Err(WinError::Invalid(format!(
                    "{} là file, không phải thư mục",
                    shown.display()
                )));
            }
            _ => {}
        }
    }
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    nt_set(
        &file,
        FileDispositionInformationEx,
        (&raw const info).cast(),
        size_of::<FILE_DISPOSITION_INFO_EX>(),
    )
    .ctx(format!("xóa {}", shown.display()))
}

/// `NtSetInformationFile` trên handle mở có quyền phù hợp; lỗi giữ `ErrorKind` của mã Win32.
fn nt_set(
    file: &File,
    class: FILE_INFORMATION_CLASS,
    info: *const c_void,
    len: usize,
) -> std::io::Result<()> {
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: open handle; the caller passes a complete info structure of `len` bytes.
    let status = unsafe {
        NtSetInformationFile(
            HANDLE(file.as_raw_handle()),
            &mut iosb,
            info,
            len as u32,
            class,
        )
    };
    nt_io(status)
}

fn nt_io(status: NTSTATUS) -> std::io::Result<()> {
    if status.is_ok() {
        return Ok(());
    }
    // SAFETY: pure conversion of a status code.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(std::io::Error::from_raw_os_error(code as i32))
}

/// Đổi tên `root\from_rel` thành `root\to_rel`, **không ghi đè** (đích đã có, kể cả liên kết
/// cùng tên → lỗi `ErrorKind::AlreadyExists`). Cả hai đầu mở từng cấp không theo liên kết;
/// nguồn phải là file thật (thư mục hay liên kết → lỗi).
///
/// Dùng trong applier: bước cuối ghi file, `.tos-part` → tên thật (`WinFs::rename_no_replace`).
pub fn rename_no_replace_beneath(root: &Path, from_rel: &Path, to_rel: &Path) -> Result<()> {
    let from = open_beneath(root, from_rel, Open::File, DELETE.0, SHARE_ALL)?;
    let names = split_rel(to_rel)?;
    let Some((last, middle)) = names.split_last() else {
        return Err(WinError::Invalid("tên đích rỗng".into()));
    };
    check_name(last, &root.join(to_rel))?;
    let (to_dir, _) = open_parent(root, middle)?;
    let name: Vec<u16> = last.encode_wide().collect();
    let head = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = head + (name.len() + 1) * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `buf` is 8-byte aligned and holds the header plus `name` and a NUL; the name is
    // written inside the buffer starting at FileName.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = false;
        (*info).RootDirectory = HANDLE(to_dir.as_raw_handle());
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
    }
    // `from` has DELETE access and `to_dir` stays open for the call.
    nt_set(&from, FileRenameInformation, buf.as_ptr().cast(), size).ctx(format!(
        "đổi tên {} thành {}",
        root.join(from_rel).display(),
        root.join(to_rel).display()
    ))
}

/// Mục ở cuối đường dẫn, không theo liên kết.
#[derive(Debug)]
pub enum Stat {
    File(Metadata),
    Dir(Metadata),
    /// Junction, symlink hay reparse point khác (thư mục đám mây).
    Link,
}

/// Loại mục tại `root\rel` mà không theo liên kết; `None` = không có (kể cả khi một cấp cha
/// không có). Cấp cha là liên kết → lỗi.
///
/// Dùng trong applier thay `existing()` (`symlink_metadata`): xung đột tên, `identical`,
/// `DirMetadataChanged`. `Metadata` có `len()`, `last_write_time()`, `file_attributes()`.
pub fn stat_beneath(root: &Path, rel: &Path) -> Result<Option<Stat>> {
    let Some((dir, shown, last)) = open_parent_of(root, rel)? else {
        return Ok(None);
    };
    let file = match nt_open(
        &dir,
        last,
        0,
        SHARE_ALL,
        FILE_OPEN,
        NTCREATEFILE_CREATE_OPTIONS(0),
        &shown,
    ) {
        Ok(f) => f,
        Err(e) if is_not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let md = file
        .metadata()
        .ctx(format!("đọc thuộc tính {}", shown.display()))?;
    Ok(Some(if md.file_attributes() & REPARSE != 0 {
        Stat::Link
    } else if md.is_dir() {
        Stat::Dir(md)
    } else {
        Stat::File(md)
    }))
}

/// Tách đường dẫn tuyệt đối thành (gốc ổ hoặc share, phần còn lại) để dùng với các hàm `_beneath`
/// khi chỉ có đường dẫn tuyệt đối (journal): mọi cấp dưới gốc ổ đều được kiểm.
/// `C:\a\b` → (`C:\`, `a\b`); `\\?\C:\a` → (`\\?\C:\`, `a`).
pub fn split_volume(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let mut parts = path.components();
    match (parts.next(), parts.next()) {
        (Some(Component::Prefix(p)), Some(Component::RootDir)) => {
            let mut root = p.as_os_str().to_os_string();
            root.push(r"\");
            Ok((PathBuf::from(root), parts.as_path().to_path_buf()))
        }
        _ => Err(WinError::Invalid(format!(
            "không phải đường dẫn tuyệt đối có ổ: {}",
            path.display()
        ))),
    }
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
    let (disposition, kind) = open.nt();
    let file = nt_open(parent, name, access, share, disposition, kind, shown)?;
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

/// Một tên đơn: không rỗng, không `.`/`..`, không chứa `\`, `/`, `:` (ADS) hay NUL.
fn check_name(name: &OsStr, shown: &Path) -> Result<Vec<u16>> {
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
    Ok(wide)
}

/// `NtCreateFile` một tên tương đối `parent`, với `FILE_OPEN_REPARSE_POINT` (mở chính liên kết
/// nếu có, không đi theo). Không tự từ chối liên kết: bên gọi quyết định.
fn nt_open(
    parent: &File,
    name: &OsStr,
    access: u32,
    share: u32,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    kind: NTCREATEFILE_CREATE_OPTIONS,
    shown: &Path,
) -> Result<File> {
    let wide = check_name(name, shown)?;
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
    nt_io(status).ctx(format!("mở {}", shown.display()))?;
    // SAFETY: NtCreateFile succeeded, so `handle` is an open handle we now own.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

// ---------------------------------------------------------------------------------------------
// Theo handle thư mục cha: tạo có security descriptor, xóa, liệt kê (staging, ADR 0010 mục 6)
// ---------------------------------------------------------------------------------------------

/// Loại mục tạo mới bằng [`create_child_secure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum New {
    File,
    Dir,
}

/// Tạo mới `name` ngay dưới thư mục `parent` (`FILE_CREATE`: đã có, kể cả liên kết cùng tên →
/// lỗi `ErrorKind::AlreadyExists`, không mở cái có sẵn), với security descriptor `sddl` gắn
/// **ngay lúc tạo** (`OBJECT_ATTRIBUTES.SecurityDescriptor`): không có lúc nào mục mới mang ACL
/// kế thừa từ cha. Bên tạo vẫn nhận đủ quyền `access` đã xin, kể cả khi `sddl` không cho.
pub fn create_child_secure(
    parent: &File,
    name: &OsStr,
    kind: New,
    access: u32,
    share: u32,
    sddl: &str,
) -> Result<File> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: HSTRING is NUL-terminated and alive; `sd` receives a LocalAlloc'd descriptor.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .ctx(format!("SDDL không hợp lệ: {sddl}"))?;
    let _sd = LocalMem(sd.0);
    let options = match kind {
        New::File => FILE_NON_DIRECTORY_FILE,
        New::Dir => FILE_DIRECTORY_FILE,
    };
    nt_create_with_sd(
        parent,
        name,
        access,
        share,
        options,
        sd.0.cast_const().cast(),
        Path::new(name),
    )
}

/// `NtCreateFile` một tên mới tương đối `parent` với `FILE_CREATE` và security descriptor `sd`
/// (sống tới hết lời gọi).
fn nt_create_with_sd(
    parent: &File,
    name: &OsStr,
    access: u32,
    share: u32,
    kind: NTCREATEFILE_CREATE_OPTIONS,
    sd: *const SECURITY_DESCRIPTOR,
    shown: &Path,
) -> Result<File> {
    let wide = check_name(name, shown)?;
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
        SecurityDescriptor: sd,
        ..Default::default()
    };
    let options =
        kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
    let mut handle = HANDLE::default();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `uname` points into `wide`; `uname`, `attrs` and the descriptor behind `sd` outlive
    // the call; the parent handle is open; on success `handle` is a new handle owned below.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_ACCESS_RIGHTS(access | SYNCHRONIZE.0 | FILE_READ_ATTRIBUTES.0),
            &attrs,
            &mut iosb,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_MODE(share),
            FILE_CREATE,
            options,
            None,
            0,
        )
    };
    nt_io(status).ctx(format!("tạo {}", shown.display()))?;
    // SAFETY: NtCreateFile succeeded, so `handle` is an open handle we now own.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

/// Xóa `name` ngay dưới thư mục `parent` qua handle, như cấp cuối của [`remove_beneath`]:
/// không có → `Ok`; là liên kết → xóa chính liên kết; sai loại → lỗi, không xóa; xóa kiểu POSIX,
/// bỏ qua cờ chỉ đọc. Tiến trình khác giữ file mà không chia sẻ xóa → lỗi (vi phạm chia sẻ).
pub fn remove_child(parent: &File, name: &OsStr, kind: Remove) -> Result<()> {
    let shown = Path::new(name);
    let file = match nt_open(
        parent,
        name,
        DELETE.0,
        SHARE_ALL,
        FILE_OPEN,
        NTCREATEFILE_CREATE_OPTIONS(0),
        shown,
    ) {
        Ok(f) => f,
        Err(e) if is_not_found(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    let md = file
        .metadata()
        .ctx(format!("đọc thuộc tính {}", shown.display()))?;
    if md.file_attributes() & REPARSE == 0 {
        match (kind, md.is_dir()) {
            (Remove::File, true) => {
                return Err(WinError::Invalid(format!(
                    "{} là thư mục, không xóa",
                    shown.display()
                )));
            }
            (Remove::EmptyDir, false) => {
                return Err(WinError::Invalid(format!(
                    "{} là file, không phải thư mục",
                    shown.display()
                )));
            }
            _ => {}
        }
    }
    delete_opened(&file).ctx(format!("xóa {}", shown.display()))
}

/// Đánh dấu xóa (POSIX, bỏ qua cờ chỉ đọc) mục mà `file` đang mở; `file` phải có quyền `DELETE`.
/// Tên biến mất khi đóng handle này, kể cả khi handle khác (có chia sẻ xóa) còn mở. Thư mục còn
/// mục con → lỗi `ErrorKind::DirectoryNotEmpty`.
pub fn delete_opened(file: &File) -> std::io::Result<()> {
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    nt_set(
        file,
        FileDispositionInformationEx,
        (&raw const info).cast(),
        size_of::<FILE_DISPOSITION_INFO_EX>(),
    )
}

/// Một mục con của thư mục, đọc từ handle; chưa mở, chưa theo liên kết.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Child {
    pub name: OsString,
    /// `FILE_ATTRIBUTE_*` lúc liệt kê (có thể đổi trước khi mở: bên gọi mở lại bằng hàm không
    /// theo liên kết và kiểm lại).
    pub attributes: u32,
}

/// Liệt kê mục con của thư mục `dir` (mở với `FILE_LIST_DIRECTORY`) theo handle, bỏ `.` và `..`.
pub fn list_children(dir: &File) -> Result<Vec<Child>> {
    let mut buf = vec![0u64; 8 * 1024];
    let mut out = Vec::new();
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: 8-byte aligned buffer of the size passed; the handle is an open directory.
        let got = unsafe {
            GetFileInformationByHandleEx(
                HANDLE(dir.as_raw_handle()),
                class,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
            )
        };
        match got {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_NO_MORE_FILES.to_hresult() => return Ok(out),
            Err(e) => return Err(e).ctx("liệt kê thư mục"),
        }
        class = FileFullDirectoryInfo;
        let base = buf.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            // SAFETY: the call filled the buffer with a chain of FILE_FULL_DIR_INFO records, each
            // 8-byte aligned at `offset`, whose names lie inside the buffer.
            let (next, attributes, name) = unsafe {
                let entry = base.add(offset).cast::<FILE_FULL_DIR_INFO>();
                let len = (*entry).FileNameLength as usize / 2;
                let name =
                    std::slice::from_raw_parts((&raw const (*entry).FileName).cast::<u16>(), len);
                (
                    (*entry).NextEntryOffset as usize,
                    (*entry).FileAttributes,
                    OsString::from_wide(name),
                )
            };
            if name != "." && name != ".." {
                out.push(Child { name, attributes });
            }
            if next == 0 {
                break;
            }
            offset += next;
        }
    }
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

    fn stat(root: &Path, rel: &str) -> std::result::Result<Option<&'static str>, String> {
        stat_beneath(root, Path::new(rel))
            .map(|s| {
                s.map(|s| match s {
                    Stat::File(_) => "file",
                    Stat::Dir(_) => "dir",
                    Stat::Link => "link",
                })
            })
            .map_err(|e| e.to_string())
    }

    #[test]
    fn stat_and_remove_without_following_links() {
        let tmp = TempDir::new("tos-test-nofollow").unwrap();
        let root = &tmp.0;
        fs::create_dir_all(root.join(r"a\sub")).unwrap();
        fs::create_dir_all(root.join(r"a\full")).unwrap();
        fs::write(root.join(r"a\full\x"), "x").unwrap();
        fs::write(root.join(r"a\f.txt"), "f").unwrap();
        let mut ro = fs::metadata(root.join(r"a\f.txt")).unwrap().permissions();
        ro.set_readonly(true);
        fs::set_permissions(root.join(r"a\f.txt"), ro).unwrap();
        crate::walk::tests::junction(&root.join("j"), &root.join("a"));

        assert_eq!(stat(root, r"a\f.txt"), Ok(Some("file")));
        assert_eq!(stat(root, r"a\sub"), Ok(Some("dir")));
        assert_eq!(stat(root, "j"), Ok(Some("link")));
        assert_eq!(stat(root, "none"), Ok(None));
        assert_eq!(stat(root, r"none\deeper"), Ok(None));
        assert!(stat(root, r"j\f.txt").unwrap_err().contains("liên kết"));

        // File chỉ đọc vẫn xóa được; xóa lại (không còn) → Ok.
        remove_beneath(root, Path::new(r"a\f.txt"), Remove::File).unwrap();
        assert!(!root.join(r"a\f.txt").exists());
        remove_beneath(root, Path::new(r"a\f.txt"), Remove::File).unwrap();
        remove_beneath(root, Path::new(r"none\z"), Remove::File).unwrap();
        // Sai loại → lỗi, không xóa.
        assert!(remove_beneath(root, Path::new(r"a\sub"), Remove::File).is_err());
        assert!(root.join(r"a\sub").is_dir());
        remove_beneath(root, Path::new(r"a\sub"), Remove::EmptyDir).unwrap();
        assert!(!root.join(r"a\sub").exists());
        // Thư mục còn mục con → DirectoryNotEmpty, giữ nguyên.
        let e = remove_beneath(root, Path::new(r"a\full"), Remove::EmptyDir).unwrap_err();
        assert_eq!(kind(&e), Some(ErrorKind::DirectoryNotEmpty), "{e}");
        assert!(root.join(r"a\full\x").exists());
        // Qua junction ở cấp cha → lỗi, file thật không bị xóa.
        let e = remove_beneath(root, Path::new(r"j\full\x"), Remove::File).unwrap_err();
        assert!(e.to_string().contains("liên kết"), "{e}");
        assert!(root.join(r"a\full\x").exists());
        // Cấp cuối là junction → xóa chính junction, nội dung đích còn nguyên.
        remove_beneath(root, Path::new("j"), Remove::EmptyDir).unwrap();
        assert!(!root.join("j").exists() && root.join(r"a\full\x").exists());
    }

    #[test]
    fn rename_without_replacing_or_following_links() {
        let tmp = TempDir::new("tos-test-nofollow").unwrap();
        let root = &tmp.0;
        fs::create_dir_all(root.join("d")).unwrap();
        fs::create_dir_all(root.join("e")).unwrap();
        fs::write(root.join(r"d\p.part"), "new").unwrap();
        fs::write(root.join(r"d\taken.txt"), "old").unwrap();
        crate::walk::tests::junction(&root.join("j"), &root.join("e"));

        let e = rename_no_replace_beneath(root, Path::new(r"d\p.part"), Path::new(r"d\taken.txt"))
            .unwrap_err();
        assert_eq!(kind(&e), Some(ErrorKind::AlreadyExists), "{e}");
        assert_eq!(
            fs::read_to_string(root.join(r"d\taken.txt")).unwrap(),
            "old"
        );
        // Đích là junction cùng tên: không ghi đè, không đi qua.
        assert!(rename_no_replace_beneath(root, Path::new(r"d\p.part"), Path::new("j")).is_err());
        // Thư mục đích qua junction → lỗi.
        let e =
            rename_no_replace_beneath(root, Path::new(r"d\p.part"), Path::new(r"j\x")).unwrap_err();
        assert!(e.to_string().contains("liên kết"), "{e}");
        assert!(!root.join(r"e\x").exists());

        rename_no_replace_beneath(root, Path::new(r"d\p.part"), Path::new(r"d\final.txt")).unwrap();
        assert_eq!(
            fs::read_to_string(root.join(r"d\final.txt")).unwrap(),
            "new"
        );
        rename_no_replace_beneath(root, Path::new(r"d\final.txt"), Path::new(r"e\moved.txt"))
            .unwrap();
        assert_eq!(
            fs::read_to_string(root.join(r"e\moved.txt")).unwrap(),
            "new"
        );
    }

    /// Applier đặt thời gian qua `File::set_times` của std trên handle từ `open_beneath`.
    #[test]
    fn std_set_times_works_on_beneath_handle() {
        use std::os::windows::fs::FileTimesExt;
        use windows::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
        let tmp = TempDir::new("tos-test-nofollow").unwrap();
        fs::write(tmp.0.join("t.txt"), "t").unwrap();
        let f = open_beneath(
            &tmp.0,
            Path::new("t.txt"),
            Open::File,
            FILE_WRITE_ATTRIBUTES.0,
            SHARE_ALL,
        )
        .unwrap();
        let when =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        f.set_times(fs::FileTimes::new().set_modified(when).set_created(when))
            .unwrap();
        let md = fs::metadata(tmp.0.join("t.txt")).unwrap();
        assert_eq!(md.modified().unwrap(), when);
        assert_eq!(md.created().unwrap(), when);
    }

    #[test]
    fn splits_absolute_paths_at_volume_root() {
        let s = |p: &str| split_volume(Path::new(p)).map(|(a, b)| (a, b.display().to_string()));
        assert_eq!(
            s(r"C:\Users\a\x.txt").unwrap(),
            (PathBuf::from(r"C:\"), r"Users\a\x.txt".into())
        );
        assert_eq!(
            s(r"\\?\D:\a").unwrap(),
            (PathBuf::from(r"\\?\D:\"), "a".into())
        );
        assert_eq!(s(r"C:\").unwrap(), (PathBuf::from(r"C:\"), String::new()));
        assert!(s(r"rel\x").is_err());
        assert!(s(r"C:rel").is_err());
    }
}
