//! Đọc/ghi file giữ metadata (P1-3, Phụ lục A.3).
//!
//! - Máy nguồn: [`FileSource`] đọc từng luồng (chính, ADS) của một file — thường trong bản chụp
//!   VSS — qua `FILE_FLAG_BACKUP_SEMANTICS` (bật `SeBackupPrivilege` thì qua được ACL).
//! - Máy đích: [`write_file`]/[`create_dir`] dựng lại file/thư mục từ `FileItem`/`DirItem`
//!   (ADS, ACL dạng SDDL, thuộc tính, thời gian).
//! - Cùng máy: [`copy_file`] chép nguyên khối bằng `BackupRead`/`BackupWrite` (journal hoàn tác).
//! - Thao tác lẻ cho applier (`tos_core::FsOps`): [`attributes`]/[`set_attributes`],
//!   [`rename_no_replace`], [`sync_dir`]. Không thao tác nào đi theo reparse point.
//! - Khóa thư mục journal chỉ cho admin: [`protect_dir`] + [`ADMIN_ONLY_DIR_SDDL`].

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use tos_model::{DirItem, FileItem, ItemData, ModelError};
use windows::Win32::Foundation::{GENERIC_WRITE, HANDLE};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
    GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SetKernelObjectSecurity,
};
use windows::Win32::Storage::FileSystem::{
    BackupRead, BackupWrite, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
    FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO, FILE_WRITE_ATTRIBUTES, FileBasicInfo,
    GetFileInformationByHandleEx, MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL,
    SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};
use windows::core::{BOOL, HSTRING};

use crate::walk::{CLOUD_ATTRS, OPEN_FLAGS, REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, Result, WinError, verbatim};

/// Thuộc tính đặt lại được bằng `SetFileInformationByHandle`; nén/mã hóa/sparse/reparse thì không.
const SETTABLE_ATTRS: u32 = FILE_ATTRIBUTE_READONLY.0
    | FILE_ATTRIBUTE_HIDDEN.0
    | FILE_ATTRIBUTE_SYSTEM.0
    | FILE_ATTRIBUTE_ARCHIVE.0
    | FILE_ATTRIBUTE_TEMPORARY.0
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0;

/// Một file trên máy nguồn (thường là đường dẫn trong bản chụp, xem `vss::Snapshot::map`).
pub struct FileSource {
    path: PathBuf,
}

impl FileSource {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl ItemData for FileSource {
    fn stream(
        &mut self,
        name: Option<&str>,
    ) -> std::result::Result<Box<dyn Read + '_>, ModelError> {
        let base = verbatim(&self.path)?;
        let path = match name {
            None => base,
            Some(n) => stream_path(&base, n)?,
        };
        Ok(Box::new(open_read(&path)?))
    }
}

/// `file:tên` của một luồng ADS. Tên đến từ manifest (có thể từ máy khác): chặn `:` `\` `/`.
fn stream_path(file: &Path, name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.contains([':', '\\', '/', '\0']) {
        return Err(WinError::Invalid(format!(
            "tên luồng ADS không hợp lệ: {name:?}"
        )));
    }
    let mut s = file.as_os_str().to_owned();
    s.push(":");
    s.push(name);
    Ok(s.into())
}

/// Mở để đọc dữ liệu; từ chối file đám mây/reparse (đọc sẽ kích tải hoặc đi theo liên kết).
fn open_read(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_ALL)
        .custom_flags(OPEN_FLAGS)
        .open(path)
        .ctx(format!("mở {}", path.display()))?;
    let attrs = file
        .metadata()
        .ctx(format!("đọc thuộc tính {}", path.display()))?
        .file_attributes();
    if attrs & (CLOUD_ATTRS | REPARSE) != 0 {
        return Err(WinError::Invalid(format!(
            "không đọc file đám mây/liên kết: {}",
            path.display()
        )));
    }
    Ok(file)
}

/// Dựng một file trên máy đích từ dữ liệu gói: nội dung chính, từng ADS trong
/// `item.alt_streams`, ACL theo `sddl` (đã đổi SID cũ → mới), rồi thuộc tính và thời gian.
///
/// Không ghi đè: file đã có thì lỗi (applier ghi journal/đổi tên trước). Lỗi giữa chừng thì
/// xóa file vừa tạo. Đặt chủ sở hữu là SID khác cần `privilege::enable_backup_restore()` (máy đích).
pub fn write_file(
    dest: &Path,
    item: &FileItem,
    sddl: Option<&str>,
    data: &mut dyn ItemData,
) -> Result<()> {
    let dest = verbatim(dest)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(GENERIC_WRITE.0 | WRITE_DAC.0 | WRITE_OWNER.0)
        .custom_flags(OPEN_FLAGS)
        .open(&dest)
        .ctx(format!("tạo {}", dest.display()))?;
    let written = (|| {
        copy_stream(data, None, item.size, &mut file, &dest)?;
        for s in &item.alt_streams {
            let ads = stream_path(&dest, &s.name)?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(OPEN_FLAGS)
                .open(&ads)
                .ctx(format!("tạo {}", ads.display()))?;
            copy_stream(data, Some(&s.name), s.size, &mut f, &ads)?;
        }
        // ACL và thuộc tính (có thể là READONLY) đặt sau cùng, trên handle đã có quyền ghi.
        if let Some(sddl) = sddl {
            set_security(&file, sddl)?;
        }
        let attrs = item.attributes & SETTABLE_ATTRS;
        set_basic_info(
            &file,
            FILE_BASIC_INFO {
                CreationTime: item.created_ft as i64,
                LastWriteTime: item.modified_ft as i64,
                // 0 = giữ nguyên thuộc tính; NORMAL mới xóa được ARCHIVE mặc định.
                FileAttributes: if attrs == 0 {
                    FILE_ATTRIBUTE_NORMAL.0
                } else {
                    attrs
                },
                ..Default::default()
            },
        )
    })();
    if written.is_err() {
        drop(file);
        let _ = fs::remove_file(&dest);
    }
    written
}

fn copy_stream(
    data: &mut dyn ItemData,
    name: Option<&str>,
    expected: u64,
    to: &mut File,
    path: &Path,
) -> Result<()> {
    let mut from = data
        .stream(name)
        .map_err(|e| WinError::Invalid(format!("đọc dữ liệu cho {}: {e}", path.display())))?;
    let n = io::copy(&mut from, to).ctx(format!("ghi {}", path.display()))?;
    // Dữ liệu gói cụt/thừa: không để ra file sai mà vẫn báo thành công.
    if n != expected {
        return Err(WinError::Invalid(format!(
            "{}: nhận {n} byte, manifest ghi {expected} byte",
            path.display()
        )));
    }
    Ok(())
}

/// Tạo thư mục trên máy đích với ACL và thuộc tính của `item`. Thư mục đã có thì lỗi.
pub fn create_dir(dest: &Path, item: &DirItem, sddl: Option<&str>) -> Result<()> {
    let dest = verbatim(dest)?;
    fs::create_dir(&dest).ctx(format!("tạo {}", dest.display()))?;
    let done = (|| {
        let dir = OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES.0 | WRITE_DAC.0 | WRITE_OWNER.0)
            .custom_flags(OPEN_FLAGS)
            .open(&dest)
            .ctx(format!("mở {}", dest.display()))?;
        if let Some(sddl) = sddl {
            set_security(&dir, sddl)?;
        }
        let attrs = item.attributes & SETTABLE_ATTRS;
        if attrs != 0 {
            set_basic_info(
                &dir,
                FILE_BASIC_INFO {
                    FileAttributes: attrs,
                    ..Default::default()
                },
            )?;
        }
        Ok(())
    })();
    if done.is_err() {
        let _ = fs::remove_dir(&dest);
    }
    done
}

/// Đặt chủ sở hữu/nhóm/DACL có trong `sddl` lên một file/thư mục có sẵn (applier đổi ACL
/// thư mục đã có; ghi journal bằng `walk::read_sddl` trước).
pub fn set_sddl(path: &Path, sddl: &str) -> Result<()> {
    let path = verbatim(path)?;
    let f = OpenOptions::new()
        .access_mode(WRITE_DAC.0 | WRITE_OWNER.0)
        .custom_flags(OPEN_FLAGS)
        .open(&path)
        .ctx(format!("mở {}", path.display()))?;
    set_security(&f, sddl)
}

/// Thư mục chỉ admin (ADR 0007 mục 5, ADR 0008 mục 6): chủ sở hữu Administrators; DACL được bảo
/// vệ (không kế thừa từ cha), Administrators + SYSTEM toàn quyền, kế thừa xuống file/thư mục con.
pub const ADMIN_ONLY_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";

/// Đặt chủ sở hữu và DACL **được bảo vệ** (`PROTECTED_DACL`) của `sddl` lên thư mục `dir`, rồi
/// lan các ACE kế thừa xuống file/thư mục con đang có (journal cũ, `backup/`...).
///
/// Khác [`set_sddl`] (`SetKernelObjectSecurity`, đặt nguyên văn lên một đối tượng, không lan xuống
/// con): ở đây dùng `SetSecurityInfo`, hàm tự lan kế thừa. Con có DACL được bảo vệ riêng thì giữ
/// nguyên DACL của nó: muốn chắc thì gọi lại hàm này cho từng con cần khóa.
///
/// `dir` phải là thư mục thật: liên kết (junction, symlink) thì lỗi, không đặt ACL chỗ nó trỏ tới.
/// Chủ sở hữu là nhóm (`O:BA`) thì tiến trình phải có nhóm đó trong token (chạy admin), không thì
/// Windows từ chối cả lệnh, không đổi gì.
pub fn protect_dir(dir: &Path, sddl: &str) -> Result<()> {
    let dir = verbatim(dir)?;
    let f = OpenOptions::new()
        .access_mode(READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0)
        .share_mode(SHARE_ALL)
        .custom_flags(OPEN_FLAGS)
        .open(&dir)
        .ctx(format!("mở {}", dir.display()))?;
    let meta = f.metadata().ctx(format!("đọc {}", dir.display()))?;
    if meta.file_attributes() & REPARSE != 0 || !meta.is_dir() {
        return Err(WinError::Invalid(format!(
            "{} không phải thư mục thật (liên kết hoặc file)",
            dir.display()
        )));
    }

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
    let mut owner = PSID::default();
    let mut acl = std::ptr::null_mut();
    let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
    // SAFETY: `sd` is a valid descriptor until `_sd` drops; out-pointers are locals.
    unsafe {
        GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted).ctx("đọc chủ sở hữu")?;
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted).ctx("đọc DACL")?;
    }
    if owner.is_invalid() || !present.as_bool() || acl.is_null() {
        return Err(WinError::Invalid(format!(
            "SDDL bảo vệ thư mục phải có chủ sở hữu và DACL: {sddl}"
        )));
    }
    let info = OWNER_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: handle is open with READ_CONTROL/WRITE_DAC/WRITE_OWNER; `owner` and `acl` point into
    // `sd`, which stays alive (`_sd`) for the call.
    unsafe {
        SetSecurityInfo(
            HANDLE(f.as_raw_handle()),
            SE_FILE_OBJECT,
            info,
            Some(owner),
            None,
            Some(acl),
            None,
        )
    }
    .ok()
    .ctx(format!("đặt DACL bảo vệ cho {}", dir.display()))
}

/// Đặt nguyên văn (không tính lại kế thừa từ thư mục cha), giống `BackupWrite`.
fn set_security(f: &File, sddl: &str) -> Result<()> {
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
    let mut info = 0;
    let mut sid = PSID::default();
    let mut acl = std::ptr::null_mut();
    let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
    // SAFETY: `sd` is a valid descriptor until `_sd` drops; out-pointers are locals.
    unsafe {
        GetSecurityDescriptorOwner(sd, &mut sid, &mut defaulted).ctx("đọc chủ sở hữu")?;
        if !sid.is_invalid() {
            info |= OWNER_SECURITY_INFORMATION.0;
        }
        GetSecurityDescriptorGroup(sd, &mut sid, &mut defaulted).ctx("đọc nhóm")?;
        if !sid.is_invalid() {
            info |= GROUP_SECURITY_INFORMATION.0;
        }
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted).ctx("đọc DACL")?;
        if present.as_bool() {
            info |= DACL_SECURITY_INFORMATION.0;
        }
    }
    // SAFETY: handle is open with WRITE_DAC/WRITE_OWNER; `sd` is valid.
    unsafe {
        SetKernelObjectSecurity(
            HANDLE(f.as_raw_handle()),
            OBJECT_SECURITY_INFORMATION(info),
            sd,
        )
    }
    .ctx("đặt ACL")
}

fn basic_info(f: &File) -> Result<FILE_BASIC_INFO> {
    let mut info = FILE_BASIC_INFO::default();
    // SAFETY: buffer is a FILE_BASIC_INFO of the size passed; handle is open.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(f.as_raw_handle()),
            FileBasicInfo,
            &mut info as *mut _ as *mut c_void,
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .ctx("đọc thời gian/thuộc tính")?;
    Ok(info)
}

/// Trường bằng 0 = giữ nguyên.
fn set_basic_info(f: &File, info: FILE_BASIC_INFO) -> Result<()> {
    // SAFETY: buffer is a FILE_BASIC_INFO of the size passed; handle has FILE_WRITE_ATTRIBUTES.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(f.as_raw_handle()),
            FileBasicInfo,
            &info as *const _ as *const c_void,
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .ctx("đặt thời gian/thuộc tính")
}

/// Chép một file trên cùng máy kèm ADS, ACL (chủ sở hữu, nhóm, DACL), thuộc tính, thời gian
/// bằng `BackupRead`/`BackupWrite`, rồi flush xuống đĩa (`FlushFileBuffers`). Dùng cho journal
/// hoàn tác: sao lưu bản gốc trước khi ghi đè, chép trả khi hoàn tác.
/// `replace = false`: `dest` đã có thì lỗi. `true`: ghi đè file `dest` có sẵn (file giữ chỗ rỗng
/// của journal). Lỗi giữa chừng thì xóa `dest`.
/// File của user khác: bật `privilege::enable_backup_restore()` trước.
pub fn copy_file(src: &Path, dest: &Path, replace: bool) -> Result<()> {
    let src = verbatim(src)?;
    let dest = verbatim(dest)?;
    let from = open_read(&src)?;
    let to = OpenOptions::new()
        .write(true)
        .create_new(!replace)
        .create(replace)
        .truncate(replace)
        .access_mode(GENERIC_WRITE.0 | WRITE_DAC.0 | WRITE_OWNER.0)
        .custom_flags(OPEN_FLAGS)
        .open(&dest)
        .ctx(format!("tạo {}", dest.display()))?;
    let copied = (|| {
        let mut reader = BackupCtx::new(&from, false);
        let mut writer = BackupCtx::new(&to, true);
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write(&buf[..n])?;
        }
        drop((reader, writer));
        let mut info = basic_info(&from)?;
        let attrs = info.FileAttributes & SETTABLE_ATTRS;
        info.FileAttributes = if attrs == 0 {
            FILE_ATTRIBUTE_NORMAL.0
        } else {
            attrs
        };
        info.ChangeTime = 0;
        set_basic_info(&to, info)?;
        to.sync_all().ctx(format!("flush {}", dest.display()))
    })();
    if copied.is_err() {
        drop(to);
        let _ = fs::remove_file(&dest);
    }
    copied
}

/// `FILE_ATTRIBUTE_*` của file/thư mục, không đi theo liên kết.
pub fn attributes(path: &Path) -> Result<u32> {
    Ok(fs::symlink_metadata(verbatim(path)?)
        .ctx(format!("đọc thuộc tính {}", path.display()))?
        .file_attributes())
}

/// Đặt các thuộc tính đặt được (READONLY, HIDDEN, SYSTEM, ARCHIVE, TEMPORARY, NOT_CONTENT_INDEXED)
/// đúng bằng `attrs`; bit khác bỏ qua. Không đi theo reparse point.
pub fn set_attributes(path: &Path, attrs: u32) -> Result<()> {
    let path = verbatim(path)?;
    let f = OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(OPEN_FLAGS)
        .open(&path)
        .ctx(format!("mở {}", path.display()))?;
    let attrs = attrs & SETTABLE_ATTRS;
    set_basic_info(
        &f,
        FILE_BASIC_INFO {
            // 0 = giữ nguyên; NORMAL mới xóa hết (cả với thư mục).
            FileAttributes: if attrs == 0 {
                FILE_ATTRIBUTE_NORMAL.0
            } else {
                attrs
            },
            ..Default::default()
        },
    )
}

/// Đổi tên, **không** ghi đè: `to` đã có (kể cả liên kết) thì lỗi. Ghi xuyên xuống đĩa
/// (`MOVEFILE_WRITE_THROUGH`) để đổi tên còn nguyên sau mất điện.
pub fn rename_no_replace(from: &Path, to: &Path) -> Result<()> {
    let (f, t) = (verbatim(from)?, verbatim(to)?);
    // SAFETY: both HSTRINGs are NUL-terminated and alive for the call.
    unsafe {
        MoveFileExW(
            &HSTRING::from(f.as_os_str()),
            &HSTRING::from(t.as_os_str()),
            MOVEFILE_WRITE_THROUGH,
        )
    }
    .ctx(format!("đổi tên {} → {}", from.display(), to.display()))
}

/// Flush mục thư mục (file vừa tạo/đổi tên trong `dir`) xuống đĩa: `FlushFileBuffers` trên
/// handle thư mục mở có quyền ghi. `dir` là liên kết thì lỗi, không flush chỗ nó trỏ tới.
pub fn sync_dir(dir: &Path) -> Result<()> {
    let dir = verbatim(dir)?;
    let f = OpenOptions::new()
        .write(true)
        .share_mode(SHARE_ALL)
        .custom_flags(OPEN_FLAGS)
        .open(&dir)
        .ctx(format!("mở {}", dir.display()))?;
    let attrs = f
        .metadata()
        .ctx(format!("đọc {}", dir.display()))?
        .file_attributes();
    if attrs & REPARSE != 0 {
        return Err(WinError::Invalid(format!(
            "{} là liên kết, không phải thư mục",
            dir.display()
        )));
    }
    f.sync_all().ctx(format!("flush {}", dir.display()))
}

/// Ngữ cảnh của một chuỗi lệnh `BackupRead`/`BackupWrite`; drop gọi lệnh hủy để giải phóng.
struct BackupCtx<'a> {
    file: &'a File,
    ctx: *mut c_void,
    write: bool,
}

impl<'a> BackupCtx<'a> {
    fn new(file: &'a File, write: bool) -> Self {
        Self {
            file,
            ctx: std::ptr::null_mut(),
            write,
        }
    }

    fn handle(&self) -> HANDLE {
        HANDLE(self.file.as_raw_handle())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut n = 0;
        // SAFETY: handle open with GENERIC_READ; `ctx` is owned by this struct across calls.
        unsafe { BackupRead(self.handle(), buf, &mut n, false, true, &mut self.ctx) }
            .ctx("BackupRead")?;
        Ok(n as usize)
    }

    fn write(&mut self, buf: &[u8]) -> Result<()> {
        let mut n = 0;
        // SAFETY: handle open with GENERIC_WRITE|WRITE_DAC|WRITE_OWNER; `ctx` owned as above.
        unsafe { BackupWrite(self.handle(), buf, &mut n, false, true, &mut self.ctx) }
            .ctx("BackupWrite")?;
        if n as usize != buf.len() {
            return Err(WinError::Invalid(format!(
                "BackupWrite chỉ ghi {n}/{} byte",
                buf.len()
            )));
        }
        Ok(())
    }
}

impl Drop for BackupCtx<'_> {
    fn drop(&mut self) {
        if self.ctx.is_null() {
            return;
        }
        let mut n = 0;
        // SAFETY: bAbort = TRUE releases `ctx`, which came from the same API on this handle.
        unsafe {
            let _ = if self.write {
                BackupWrite(self.handle(), &[], &mut n, true, false, &mut self.ctx)
            } else {
                BackupRead(self.handle(), &mut [], &mut n, true, false, &mut self.ctx)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::profile::current_user_sid;
    use crate::walk::{Exclusions, tests::add_attributes, walk};
    use tos_model::{ItemKind, LogicalPath, PathRoot};

    fn files(dir: &Path) -> Vec<FileItem> {
        let root = LogicalPath::new(PathRoot::Drive('C'), "").unwrap();
        walk(dir, &root, &Exclusions::new::<&str>([]))
            .unwrap()
            .items
            .into_iter()
            .filter_map(|i| match i {
                ItemKind::File(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    /// File nguồn: ADS, DACL riêng có bảo vệ, READONLY + HIDDEN.
    fn make_source(dir: &Path) -> PathBuf {
        let src = dir.join("a.txt");
        fs::write(&src, "nội dung chính").unwrap();
        fs::write(
            dir.join("a.txt:Zone.Identifier"),
            "[ZoneTransfer]\r\nZoneId=3",
        )
        .unwrap();
        fs::write(dir.join("a.txt:ghi chú"), "ads thứ hai").unwrap();
        let me = current_user_sid().unwrap();
        set_sddl(&src, &format!("O:{me}D:P(A;;FA;;;{me})(A;;FR;;;WD)")).unwrap();
        add_attributes(&src, FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_HIDDEN.0);
        src
    }

    fn assert_same(src_dir: &Path, dest_dir: &Path) {
        let (a, b) = (files(src_dir), files(dest_dir));
        assert_eq!(a.len(), 1);
        assert_eq!(a, b);
        assert!(
            a[0].sddl.as_deref().unwrap().contains("D:P"),
            "{:?}",
            a[0].sddl
        );
        for s in ["", ":Zone.Identifier", ":ghi chú"] {
            let read = |d: &Path| fs::read(format!("{}{s}", d.join("a.txt").display())).unwrap();
            assert_eq!(read(src_dir), read(dest_dir), "luồng {s:?}");
        }
    }

    /// Không cần admin: FileSource (máy nguồn) → write_file (máy đích) giữ nguyên mọi metadata.
    #[test]
    fn write_file_roundtrip_keeps_metadata() {
        let (s, d) = (
            TempDir::new("tos-test-src").unwrap(),
            TempDir::new("tos-test-dst").unwrap(),
        );
        let src = make_source(&s.0);
        let item = files(&s.0).remove(0);
        write_file(
            &d.0.join("a.txt"),
            &item,
            item.sddl.as_deref(),
            &mut FileSource::new(&src),
        )
        .unwrap();
        assert_same(&s.0, &d.0);

        // Không ghi đè file có sẵn, và không xóa nó.
        let again = write_file(&d.0.join("a.txt"), &item, None, &mut FileSource::new(&src));
        assert!(again.is_err());
        assert!(d.0.join("a.txt").exists());

        // Luồng ADS thiếu trong nguồn → lỗi, file dở dang bị xóa.
        let mut bad = item.clone();
        bad.alt_streams[0].name = "khong-co".into();
        assert!(write_file(&d.0.join("b.txt"), &bad, None, &mut FileSource::new(&src)).is_err());
        assert!(!d.0.join("b.txt").exists());

        // Số byte nhận được lệch manifest (gói cụt) → lỗi, không để lại file sai.
        let mut short = item.clone();
        short.size += 1;
        let err = write_file(&d.0.join("c.txt"), &short, None, &mut FileSource::new(&src));
        assert!(err.unwrap_err().to_string().contains("byte"));
        assert!(!d.0.join("c.txt").exists());
        let mut short_ads = item.clone();
        short_ads.alt_streams[1].size -= 1;
        assert!(
            write_file(
                &d.0.join("d.txt"),
                &short_ads,
                None,
                &mut FileSource::new(&src)
            )
            .is_err()
        );
        assert!(!d.0.join("d.txt").exists());
    }

    /// Không cần admin: BackupRead/BackupWrite chép đủ ADS, ACL, thuộc tính, thời gian.
    #[test]
    fn copy_file_roundtrip_keeps_metadata() {
        let (s, d) = (
            TempDir::new("tos-test-src").unwrap(),
            TempDir::new("tos-test-dst").unwrap(),
        );
        let src = make_source(&s.0);
        copy_file(&src, &d.0.join("a.txt"), false).unwrap();
        assert_same(&s.0, &d.0);
        assert!(copy_file(&src, &d.0.join("a.txt"), false).is_err());
        // Ghi đè file giữ chỗ rỗng (journal): kết quả như chép mới.
        let d2 = TempDir::new("tos-test-dst").unwrap();
        fs::write(d2.0.join("a.txt"), "").unwrap();
        copy_file(&src, &d2.0.join("a.txt"), true).unwrap();
        assert_same(&s.0, &d2.0);
    }

    #[test]
    fn rename_never_replaces_and_attributes_roundtrip() {
        let d = TempDir::new("tos-test-ren").unwrap();
        let (a, b) = (d.0.join("a"), d.0.join("b"));
        fs::write(&a, "a").unwrap();
        fs::write(&b, "b").unwrap();
        assert!(rename_no_replace(&a, &b).is_err());
        assert_eq!(fs::read(&b).unwrap(), b"b");
        fs::remove_file(&b).unwrap();
        let want = FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_HIDDEN.0;
        set_attributes(&a, want).unwrap();
        rename_no_replace(&a, &b).unwrap(); // file chỉ đọc vẫn đổi tên được
        // NTFS tự bật ARCHIVE khi đổi tên.
        let got = attributes(&b).unwrap() & SETTABLE_ATTRS & !FILE_ATTRIBUTE_ARCHIVE.0;
        assert_eq!(got, want);
        set_attributes(&b, 0).unwrap();
        assert_eq!(attributes(&b).unwrap() & SETTABLE_ATTRS, 0);

        // Thư mục: đặt rồi xóa HIDDEN; flush được.
        let sub = d.0.join("sub");
        fs::create_dir(&sub).unwrap();
        set_attributes(&sub, FILE_ATTRIBUTE_HIDDEN.0).unwrap();
        assert_ne!(attributes(&sub).unwrap() & FILE_ATTRIBUTE_HIDDEN.0, 0);
        set_attributes(&sub, 0).unwrap();
        assert_eq!(attributes(&sub).unwrap() & SETTABLE_ATTRS, 0);
        sync_dir(&sub).unwrap();
        sync_dir(&d.0).unwrap();
    }

    /// Không cần admin (chủ sở hữu là chính user này): DACL được bảo vệ, lan xuống con đang có,
    /// con mới kế thừa; junction và SDDL thiếu chủ sở hữu bị từ chối. Bản chỉ BA + SY (cần admin)
    /// do `tos-core` kiểm (`win_fs_journal_dir_admin_only_as_admin`).
    #[test]
    fn protect_dir_is_protected_and_inherited() {
        let d = TempDir::new("tos-test-protect").unwrap();
        let me = current_user_sid().unwrap();
        let (old_file, old_sub) = (d.0.join("old.txt"), d.0.join("sub"));
        fs::write(&old_file, "cũ").unwrap();
        fs::create_dir(&old_sub).unwrap();
        let sddl = format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})");
        protect_dir(&d.0, &sddl).unwrap();
        let new_file = d.0.join("new.txt");
        fs::write(&new_file, "mới").unwrap();

        let got = crate::walk::read_sddl(&d.0).unwrap();
        assert!(got.starts_with(&format!("O:{me}")), "{got}");
        let dacl = &got[got.find("D:").unwrap()..];
        assert!(dacl.starts_with("D:P"), "{got}");
        assert!(
            dacl.contains("(A;OICI;FA;;;SY)") && dacl.contains(&format!("(A;OICI;FA;;;{me})")),
            "{got}"
        );
        assert_eq!(dacl.matches('(').count(), 2, "chỉ 2 ACE: {got}");
        for child in [&old_file, &new_file] {
            let s = crate::walk::read_sddl(child).unwrap();
            let dacl = &s[s.find("D:").unwrap()..];
            assert!(!dacl.starts_with("D:P"), "con kế thừa, không bảo vệ: {s}");
            assert!(
                dacl.contains("(A;ID;FA;;;SY)") && dacl.contains(&format!("(A;ID;FA;;;{me})")),
                "{s}"
            );
            assert_eq!(dacl.matches('(').count(), 2, "{s}");
        }
        let s = crate::walk::read_sddl(&old_sub).unwrap();
        assert!(s.contains("(A;OICIID;FA;;;SY)"), "{s}");

        assert!(protect_dir(&old_file, &sddl).is_err(), "file");
        assert!(
            protect_dir(&d.0, "D:P(A;OICI;FA;;;SY)").is_err(),
            "thiếu O:"
        );
        let (target, link) = (d.0.join("target"), d.0.join("link"));
        fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink /J");
        let before = crate::walk::read_sddl(&target).unwrap();
        assert!(protect_dir(&link, &sddl).is_err(), "junction");
        assert_eq!(crate::walk::read_sddl(&target).unwrap(), before);
    }

    /// Junction trỏ sang thư mục khác: đổi thuộc tính và flush không đi theo nó.
    #[test]
    fn link_is_not_followed() {
        let d = TempDir::new("tos-test-link").unwrap();
        let (target, link) = (d.0.join("target"), d.0.join("link"));
        fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink /J");
        assert!(sync_dir(&link).is_err());
        set_attributes(&link, FILE_ATTRIBUTE_HIDDEN.0).unwrap();
        assert_eq!(attributes(&target).unwrap() & FILE_ATTRIBUTE_HIDDEN.0, 0);
        assert!(rename_no_replace(&target, &link).is_err());
    }

    #[test]
    fn create_dir_sets_acl_and_attributes() {
        let d = TempDir::new("tos-test-dir").unwrap();
        let me = current_user_sid().unwrap();
        let sddl = format!("O:{me}D:P(A;OICI;FA;;;{me})");
        let item = DirItem {
            path: LogicalPath::new(PathRoot::Drive('C'), "x").unwrap(),
            attributes: FILE_ATTRIBUTE_HIDDEN.0,
            sddl: Some(sddl.clone()),
        };
        create_dir(&d.0.join("x"), &item, Some(&sddl)).unwrap();
        let got = crate::walk::read_sddl(&d.0.join("x")).unwrap();
        assert!(
            got.starts_with(&format!("O:{me}")) && got.contains("D:P"),
            "{got}"
        );
        let attrs = fs::metadata(d.0.join("x")).unwrap().file_attributes();
        assert_ne!(attrs & FILE_ATTRIBUTE_HIDDEN.0, 0);
        assert!(create_dir(&d.0.join("x"), &item, None).is_err());
    }

    #[test]
    fn rejects_bad_stream_names() {
        let mut src = FileSource::new(r"C:\x.txt");
        for bad in ["", "a:b", r"..\..\x", "a/b"] {
            assert!(src.stream(Some(bad)).is_err(), "{bad:?}");
        }
    }

    /// File có DACL rỗng (không ai được đọc).
    fn denied_file(dir: &Path) -> PathBuf {
        let p = dir.join("denied.bin");
        fs::write(&p, "bí mật").unwrap();
        set_sddl(&p, "D:P").unwrap();
        p
    }

    #[test]
    fn denied_file_is_unreadable_without_backup_privilege() {
        let d = TempDir::new("tos-test-denied").unwrap();
        let p = denied_file(&d.0);
        // Mở thường không có BACKUP_SEMANTICS: bị chặn cả khi chạy admin.
        assert_eq!(
            File::open(&p).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // Chạy admin thì test khác có thể đã bật SeBackupPrivilege cho cả tiến trình;
        // trường hợp đó do `denied_file_is_readable_with_backup_privilege` kiểm (CI chạy).
        if !crate::privilege::is_elevated().unwrap() {
            assert!(FileSource::new(&p).stream(None).is_err());
        }
    }

    /// Cần admin: ACL từ chối hết, chỉ đọc được nhờ SeBackupPrivilege.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-win -- --ignored denied_file`
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege)"]
    fn denied_file_is_readable_with_backup_privilege() {
        crate::privilege::enable_backup().unwrap();
        let d = TempDir::new("tos-test-denied").unwrap();
        let p = denied_file(&d.0);
        assert!(File::open(&p).is_err(), "ACL phải chặn mở thường");
        let mut got = String::new();
        FileSource::new(&p)
            .stream(None)
            .unwrap()
            .read_to_string(&mut got)
            .unwrap();
        assert_eq!(got, "bí mật");
    }
}
