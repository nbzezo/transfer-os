//! File sao lưu cho việc phiên user (ADR 0007 mục 5–6, 8).
//!
//! Applier chạy trong phiên GUI (quyền user) cần nơi chép bản gốc trước khi sửa. Agent (admin):
//!
//! - **Giữ chỗ** ([`UserBackups::reserve`]): tạo file mới trong `<journal>/backup` (thư mục chỉ
//!   Administrators + SYSTEM, do `FileJournal` khóa) bằng handle, `CREATE_NEW`, security descriptor
//!   gắn **ngay lúc tạo**: Administrators + SYSTEM toàn quyền, SID của task đọc + ghi. Không có lúc
//!   nào file mang quyền khác. User không có quyền gì trên thư mục: không liệt kê, không tạo
//!   hardlink hay junction trong đó; mở thẳng đường dẫn đầy đủ nhờ "Bypass traverse checking".
//! - **Niêm phong** ([`UserBackups::seal`]) trước khi ghi dòng journal: mở bằng handle không chia
//!   sẻ (còn handle nào đang mở → lỗi, xem [`is_in_use`]), không đi theo liên kết; kiểm là file
//!   thường và đúng 1 hardlink; rồi mới đổi DACL thành Administrators + SYSTEM toàn quyền, SID của
//!   task **chỉ đọc** (hoàn tác chạy trong phiên user đó cần đọc lại, ADR 0007 mục 3, 7) và
//!   `FlushFileBuffers`. Kiểm sai → lỗi, không đổi gì.
//! - **Dọn** ([`UserBackups::remove`]): file giữ chỗ chưa niêm phong lúc `UserTaskDone`.
//!
//! Tên file `u-<task_id>-<16 hex ngẫu nhiên>`: không trùng tên số của `FileJournal`, không đoán
//! trước được, không trùng sau khi agent khởi động lại (`task_id` bắt đầu lại từ đầu).

use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use tos_model::Sid;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_TRAVERSE, GetFileInformationByHandle,
    READ_CONTROL, WRITE_DAC,
};

use crate::nofollow::{
    New, Open, Remove, create_child_secure, open_beneath, open_child, remove_child,
};
use crate::staging::set_protected;
use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, Result, WinError};

/// Tiền tố tên file giữ chỗ.
const PREFIX: &str = "u-";
/// Số byte ngẫu nhiên trong tên file (16 chữ hex).
const NAME_RANDOM_BYTES: usize = 8;
/// `ERROR_SHARING_VIOLATION`.
const SHARING_VIOLATION: i32 = 32;

/// Quyền của user trên file giữ chỗ: đọc + ghi (không `WRITE_DAC`, không xóa).
const USER_RW: u32 = FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0;

/// Thư mục `<journal>/backup`, giữ bằng handle: mọi thao tác đi theo handle này, không theo tên.
#[derive(Debug)]
pub struct UserBackups {
    dir: File,
    path: PathBuf,
    /// Nhóm quản trị trong SDDL: `BA` khi chạy thật (test không cần admin dùng SID của mình).
    admin: String,
}

/// Lỗi của [`UserBackups::seal`] vì file còn handle đang mở (GUI chưa đóng file): agent trả
/// `ErrorCode::InvalidState` (ADR 0007 mục 6).
pub fn is_in_use(e: &WinError) -> bool {
    matches!(e, WinError::Io { source, .. } if source.raw_os_error() == Some(SHARING_VIOLATION))
}

impl UserBackups {
    /// Mở `backup_dir` (đường dẫn tuyệt đối `<journal>/backup`, đã có, đã khóa chỉ admin bởi
    /// `FileJournal`). Cấp cuối không được là liên kết.
    pub fn open(backup_dir: &Path) -> Result<Self> {
        Self::open_with(backup_dir, "BA")
    }

    fn open_with(backup_dir: &Path, admin: &str) -> Result<Self> {
        if !backup_dir.is_absolute() {
            return Err(WinError::Invalid(format!(
                "thư mục sao lưu phải là đường dẫn tuyệt đối: {}",
                backup_dir.display()
            )));
        }
        let (Some(parent), Some(name)) = (backup_dir.parent(), backup_dir.file_name()) else {
            return Err(WinError::Invalid(format!(
                "thư mục sao lưu không hợp lệ: {}",
                backup_dir.display()
            )));
        };
        // SHARE_ALL: không chặn `FileJournal` dọn thư mục; thư mục chỉ admin đổi tên/xóa được, và
        // mọi thao tác ở đây đi theo handle nên đổi tên cũng không đưa sang chỗ khác.
        let dir = open_beneath(
            parent,
            Path::new(name),
            Open::Dir,
            FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_ADD_FILE.0 | DELETE.0,
            SHARE_ALL,
        )?;
        Ok(Self {
            dir,
            path: backup_dir.to_path_buf(),
            admin: admin.into(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Giữ chỗ một file cho task `task_id` của `user` (SID tài khoản user). Trả đường dẫn tuyệt
    /// đối cho `Reply::BackupPath`. Lỗi → không có file nào được tạo.
    pub fn reserve(&self, task_id: u64, user: &Sid) -> Result<PathBuf> {
        check_user(user)?;
        let name = format!(
            "{PREFIX}{task_id}-{}",
            crate::pipe::random_hex(NAME_RANDOM_BYTES)?
        );
        let sddl = format!(
            "D:P(A;;FA;;;{admin})(A;;FA;;;SY)(A;;0x{USER_RW:x};;;{user})",
            admin = self.admin,
            user = user.0
        );
        // Handle tạo ra bị đóng ngay: GUI mở lại theo đường dẫn.
        create_child_secure(&self.dir, OsStr::new(&name), New::File, 0, 0, &sddl)
            .map_err(|e| self.at(e))?;
        Ok(self.path.join(name))
    }

    /// Niêm phong file `path` (từ [`Self::reserve`]) của `user`. Gọi lại khi đã niêm phong vẫn
    /// `Ok`. Lỗi ở bước kiểm → không đổi gì; còn handle mở → lỗi [`is_in_use`].
    pub fn seal(&self, path: &Path, user: &Sid) -> Result<()> {
        check_user(user)?;
        let name = self.own_name(path)?;
        // Không chia sẻ: GUI còn handle nào (đọc, ghi, xóa) thì lỗi. Ghi để `FlushFileBuffers`.
        let file = open_child(
            &self.dir,
            name,
            Open::File,
            FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | READ_CONTROL.0 | WRITE_DAC.0,
            0,
        )
        .map_err(|e| match e {
            WinError::Io { source, .. } if source.raw_os_error() == Some(SHARING_VIOLATION) => {
                WinError::Io {
                    what: format!(
                        "file sao lưu {} còn đang mở: đóng file trước khi ghi journal",
                        path.display()
                    ),
                    source,
                }
            }
            e => self.at(e),
        })?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` is an open handle; `info` is a valid out-pointer.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .ctx("GetFileInformationByHandle")?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | REPARSE) != 0 {
            return Err(WinError::Invalid(format!(
                "file sao lưu {} không phải file thường",
                path.display()
            )));
        }
        if info.nNumberOfLinks != 1 {
            return Err(WinError::Invalid(format!(
                "file sao lưu {} có {} liên kết cứng, cần đúng 1",
                path.display(),
                info.nNumberOfLinks
            )));
        }
        set_protected(
            &file,
            &format!(
                "D:P(A;;FA;;;{admin})(A;;FA;;;SY)(A;;FR;;;{user})",
                admin = self.admin,
                user = user.0
            ),
        )?;
        file.sync_all()
            .ctx(format!("ghi xuống đĩa file sao lưu {}", path.display()))
    }

    /// Xóa file giữ chỗ `path` (chưa niêm phong, lúc `UserTaskDone`). Không có → `Ok`.
    pub fn remove(&self, path: &Path) -> Result<()> {
        let name = self.own_name(path)?;
        remove_child(&self.dir, name, Remove::File).map_err(|e| self.at(e))
    }

    /// Tên file của `path`, chỉ khi `path` nằm ngay trong thư mục này và đúng dạng tên giữ chỗ.
    fn own_name<'a>(&self, path: &'a Path) -> Result<&'a OsStr> {
        let ok = path.parent() == Some(self.path.as_path())
            && path
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(valid_name);
        if !ok {
            return Err(WinError::Invalid(format!(
                "{} không phải file sao lưu đã giữ chỗ trong {}",
                path.display(),
                self.path.display()
            )));
        }
        Ok(path.file_name().unwrap_or_default())
    }

    fn at(&self, e: WinError) -> WinError {
        match e {
            WinError::Io { what, source } => WinError::Io {
                what: format!("{what} (trong {})", self.path.display()),
                source,
            },
            e => e,
        }
    }
}

/// `u-<số>-<16 hex>`.
fn valid_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(PREFIX) else {
        return false;
    };
    let Some((task, random)) = rest.split_once('-') else {
        return false;
    };
    !task.is_empty()
        && task.bytes().all(|b| b.is_ascii_digit())
        && random.len() == 2 * NAME_RANDOM_BYTES
        && random
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// SID tài khoản user (`S-1-5-21-…`/`S-1-12-1-…`): chặn SID hệ thống và chuỗi chèn ACE vào SDDL.
fn check_user(user: &Sid) -> Result<()> {
    if crate::profile::is_user_sid(&user.0) {
        Ok(())
    } else {
        Err(WinError::Invalid(format!(
            "{} không phải SID tài khoản user",
            user.0
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::walk::read_sddl;
    use crate::walk::tests::junction;
    use std::fs::{self, OpenOptions};
    use std::io::{ErrorKind, Write};

    /// SID user giả của task: SDDL nhận SID bất kỳ, không cần tài khoản có thật.
    const USER: &str = "S-1-5-21-1-2-3-1002";

    fn me() -> String {
        crate::profile::current_user_sid().unwrap()
    }

    fn user() -> Sid {
        Sid(USER.into())
    }

    /// Không cần admin: chính user chạy test đóng vai Administrators.
    fn open_test(tmp: &TempDir) -> UserBackups {
        let dir = tmp.0.join("backup");
        fs::create_dir_all(&dir).unwrap();
        UserBackups::open_with(&dir, &me()).unwrap()
    }

    fn dacl(path: &Path) -> String {
        let s = read_sddl(path).unwrap();
        s[s.find("D:").unwrap()..].to_string()
    }

    fn write(path: &Path, data: &[u8]) {
        let mut f = OpenOptions::new().write(true).open(path).unwrap();
        f.write_all(data).unwrap();
    }

    #[test]
    fn reserve_sets_acl_at_creation_and_seal_makes_it_read_only() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let me = me();
        let b = open_test(&tmp);
        let p = b.reserve(7, &user()).unwrap();
        assert!(p.is_absolute());
        assert_eq!(p.parent(), Some(b.path()));
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("u-7-") && valid_name(name), "{name}");
        assert_ne!(p, b.reserve(7, &user()).unwrap(), "tên không đoán trước");
        assert_eq!(
            dacl(&p),
            format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;0x12019f;;;{USER})")
        );
        assert_eq!(fs::read(&p).unwrap(), b"", "file rỗng");

        write(&p, b"ban goc");
        b.seal(&p, &user()).unwrap();
        assert_eq!(
            dacl(&p),
            format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FR;;;{USER})")
        );
        assert_eq!(fs::read(&p).unwrap(), b"ban goc");
        // Gọi lại: vẫn Ok, không đổi gì.
        b.seal(&p, &user()).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"ban goc");
    }

    #[test]
    fn open_handle_fails_seal_without_changes() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let b = open_test(&tmp);
        let p = b.reserve(1, &user()).unwrap();
        let before = dacl(&p);
        // GUI quên đóng file (kể cả handle chỉ đọc).
        let open = OpenOptions::new().read(true).open(&p).unwrap();
        let e = b.seal(&p, &user()).unwrap_err();
        assert!(is_in_use(&e), "{e}");
        assert!(e.to_string().contains("còn đang mở"), "{e}");
        assert_eq!(dacl(&p), before, "không niêm phong dở");
        drop(open);
        b.seal(&p, &user()).unwrap();
    }

    #[test]
    fn extra_hardlink_fails_seal_without_changes() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let outside = tmp.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let b = open_test(&tmp);
        let p = b.reserve(1, &user()).unwrap();
        let before = dacl(&p);
        fs::hard_link(&p, outside.join("h")).unwrap();
        let e = b.seal(&p, &user()).unwrap_err();
        assert!(e.to_string().contains("liên kết cứng"), "{e}");
        assert!(!is_in_use(&e));
        assert_eq!(dacl(&p), before);
        fs::remove_file(outside.join("h")).unwrap();
        b.seal(&p, &user()).unwrap();
    }

    #[test]
    fn replaced_by_directory_fails_seal() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let b = open_test(&tmp);
        let p = b.reserve(1, &user()).unwrap();
        fs::remove_file(&p).unwrap();
        fs::create_dir(&p).unwrap();
        assert!(b.seal(&p, &user()).is_err());
        fs::remove_dir(&p).unwrap();
        // Không còn file: lỗi NotFound, không tạo mới.
        let e = b.seal(&p, &user()).unwrap_err();
        assert!(
            matches!(&e, WinError::Io { source, .. } if source.kind() == ErrorKind::NotFound),
            "{e}"
        );
        assert!(!p.exists());
    }

    #[test]
    fn foreign_paths_and_bad_sids_are_refused() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let b = open_test(&tmp);
        let p = b.reserve(1, &user()).unwrap();
        let outside = tmp.0.join("u-1-0123456789abcdef");
        fs::write(&outside, b"x").unwrap();
        let nested = b.path().join("sub").join(p.file_name().unwrap());
        let journal = b.path().join("00000001");
        fs::write(&journal, b"journal").unwrap();
        let dotdot = b.path().join("..").join(p.file_name().unwrap());
        for bad in [&outside, &nested, &journal, &dotdot] {
            assert!(b.seal(bad, &user()).is_err(), "{}", bad.display());
            assert!(b.remove(bad).is_err(), "{}", bad.display());
        }
        assert_eq!(fs::read(&outside).unwrap(), b"x");
        assert_eq!(fs::read(&journal).unwrap(), b"journal");
        let before = fs::read_dir(b.path()).unwrap().count();
        for sid in ["S-1-5-18", "S-1-5-21-1)(A;;FA;;;WD", "BA", ""] {
            assert!(b.reserve(2, &Sid(sid.into())).is_err(), "{sid}");
            assert!(b.seal(&p, &Sid(sid.into())).is_err(), "{sid}");
        }
        assert_eq!(fs::read_dir(b.path()).unwrap().count(), before);
        assert!(UserBackups::open_with(Path::new("backup"), &me()).is_err());
    }

    #[test]
    fn remove_deletes_reserved_file_and_is_repeatable() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let b = open_test(&tmp);
        let p = b.reserve(3, &user()).unwrap();
        write(&p, b"do dang");
        b.remove(&p).unwrap();
        assert!(!p.exists());
        b.remove(&p).unwrap();
    }

    #[test]
    fn junction_backup_dir_is_refused() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let outside = tmp.0.join("outside");
        fs::create_dir(&outside).unwrap();
        junction(&tmp.0.join("backup"), &outside);
        let e = UserBackups::open_with(&tmp.0.join("backup"), &me()).unwrap_err();
        assert!(e.to_string().contains("liên kết"), "{e}");
    }

    /// Cần admin: Administrators thật trong DACL. Chạy (PowerShell "Run as administrator"):
    /// `cargo test -p tos-win -- --ignored backup_admin_`
    #[test]
    #[ignore = "cần quyền Administrator (DACL BA + SY thật)"]
    fn backup_admin_reserve_and_seal() {
        let tmp = TempDir::new("tos-test-userbackup").unwrap();
        let dir = tmp.0.join("backup");
        fs::create_dir_all(&dir).unwrap();
        crate::backup::protect_dir(&dir, crate::backup::ADMIN_ONLY_DIR_SDDL).unwrap();
        let b = UserBackups::open(&dir).unwrap();
        let me = me();
        let task = Sid(me.clone());
        let p = b.reserve(1, &task).unwrap();
        assert_eq!(
            dacl(&p),
            format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x12019f;;;{me})")
        );
        write(&p, b"ban goc");
        b.seal(&p, &task).unwrap();
        assert_eq!(
            dacl(&p),
            format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;{me})")
        );
        assert_eq!(fs::read(&p).unwrap(), b"ban goc");
        let q = b.reserve(1, &task).unwrap();
        b.remove(&q).unwrap();
        assert!(!q.exists());
    }
}
