//! Thư mục nhật ký của agent `data_dir\logs` (CP-6, ADR 0018 mục 8).
//!
//! - `logs` mở từng cấp từ gốc ổ theo handle, không đi qua liên kết; chưa có thì tạo; luôn đặt lại chủ sở hữu
//!   Administrators và DACL được bảo vệ Administrators + SYSTEM ([`ADMIN_ONLY_DIR_SDDL`]), như `staging`.
//! - File nhật ký mới tạo với security descriptor gắn **ngay lúc tạo**: chủ sở hữu Administrators tường minh
//!   ([`LOG_FILE_SDDL`]), không lúc nào mang ACL kế thừa.
//! - File có sẵn chỉ được dùng khi không phải liên kết, chủ sở hữu là Administrators hoặc SYSTEM (user thường không
//!   đặt được chủ sở hữu đó) và có đúng một liên kết cứng (không phải hardlink tới file khác). Không thì từ chối, không
//!   xóa, không sửa.
//! - Mở ghi nối, chia sẻ chỉ `FILE_SHARE_READ`: quản trị viên đọc được trong lúc agent chạy; tiến trình khác không
//!   ghi, không xóa, không đổi tên được. Agent khác đang giữ → [`LogDir::open_append`] trả `Ok(None)`.

use std::ffi::OsStr;
use std::fs::File;
use std::io::ErrorKind;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ADD_FILE, FILE_APPEND_DATA, FILE_LIST_DIRECTORY,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, GetFileInformationByHandle, READ_CONTROL,
    WRITE_DAC, WRITE_OWNER,
};

use crate::backup::ADMIN_ONLY_DIR_SDDL;
use crate::nofollow::{
    New, Open, Remove, create_child_secure, open_beneath, open_child, remove_child,
    rename_no_replace_beneath, split_volume,
};
use crate::{Ctx, Result, WinError};

/// Tên thư mục nhật ký dưới thư mục dữ liệu.
pub const LOGS_DIR: &str = "logs";

/// Security descriptor của file nhật ký mới: chủ sở hữu Administrators, DACL được bảo vệ Administrators + SYSTEM.
pub const LOG_FILE_SDDL: &str = "O:BAG:SYD:P(A;;FA;;;BA)(A;;FA;;;SY)";

/// SID chuỗi của Administrators và SYSTEM: chủ sở hữu được nhận của file có sẵn.
const ADMINS: &str = "S-1-5-32-544";
const SYSTEM: &str = "S-1-5-18";

/// Handle thư mục `logs`: không chia sẻ xóa, nên không ai đổi tên hay xóa thư mục trong lúc agent giữ.
const KEEP_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;

/// Quyền trên file nhật ký: chỉ ghi nối (mọi lần ghi vào cuối file), đọc chủ sở hữu.
const FILE_ACCESS: u32 = FILE_APPEND_DATA.0 | READ_CONTROL.0;

/// Thư mục `data_dir\logs` đã mở và khóa.
#[derive(Debug)]
pub struct LogDir {
    dir: File,
    /// Gốc ổ và đường dẫn tương đối của `logs` (đổi tên đi lại từ gốc, không theo liên kết).
    root: PathBuf,
    rel: PathBuf,
    file_sddl: String,
    /// Chủ sở hữu được nhận của file có sẵn.
    owners: Vec<String>,
}

impl LogDir {
    /// Mở (chưa có thì tạo) `data_dir\logs`. Cần chạy quyền admin. `data_dir` phải là đường dẫn tuyệt đối có ổ; cấp
    /// nào chưa có thì tạo từng cấp từ gốc ổ theo handle, gặp liên kết thì dừng (không tạo gì ở đích của liên kết).
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_with(
            data_dir,
            ADMIN_ONLY_DIR_SDDL,
            LOG_FILE_SDDL,
            vec![ADMINS.into(), SYSTEM.into()],
        )
    }

    /// Như [`open`](Self::open) với SDDL và chủ sở hữu được nhận khác (test không cần admin).
    fn open_with(
        data_dir: &Path,
        dir_sddl: &str,
        file_sddl: &str,
        owners: Vec<String>,
    ) -> Result<Self> {
        let (root, data_rel) = split_volume(data_dir)?;
        // Không dùng `create_dir_all` (đi theo junction): mỗi cấp mở lại từ gốc ổ, không theo liên kết.
        let mut level = PathBuf::new();
        for name in data_rel.components() {
            level.push(name);
            open_beneath(&root, &level, Open::DirOrCreate, 0, KEEP_SHARE)?;
        }
        let rel = data_rel.join(LOGS_DIR);
        let dir = open_beneath(
            &root,
            &rel,
            Open::DirOrCreate,
            FILE_LIST_DIRECTORY.0
                | FILE_TRAVERSE.0
                | FILE_ADD_FILE.0
                | READ_CONTROL.0
                | WRITE_DAC.0
                | WRITE_OWNER.0,
            KEEP_SHARE,
        )?;
        crate::staging::set_protected(&dir, dir_sddl)?;
        Ok(Self {
            dir,
            root,
            rel,
            file_sddl: file_sddl.into(),
            owners,
        })
    }

    /// Mở `name` để ghi nối, chưa có thì tạo; trả file và cỡ hiện tại. `Ok(None)`: tiến trình khác đang giữ file.
    /// File có sẵn lạ (liên kết, chủ sở hữu khác, nhiều liên kết cứng) → `WinError::Invalid`.
    pub fn open_append(&self, name: &str) -> Result<Option<(File, u64)>> {
        let name = OsStr::new(name);
        for _ in 0..2 {
            match open_child(&self.dir, name, Open::File, FILE_ACCESS, FILE_SHARE_READ.0) {
                Ok(f) => {
                    self.check_existing(&f)?;
                    return with_len(f).map(Some);
                }
                Err(e) if is_sharing(&e) => return Ok(None),
                Err(e) if kind(&e) == Some(ErrorKind::NotFound) => {}
                Err(e) => return Err(e),
            }
            match create_child_secure(
                &self.dir,
                name,
                New::File,
                FILE_ACCESS,
                FILE_SHARE_READ.0,
                &self.file_sddl,
            ) {
                Ok(f) => return with_len(f).map(Some),
                // Vừa có người tạo cùng tên: mở lại một lần (kiểm như file có sẵn).
                Err(e) if kind(&e) == Some(ErrorKind::AlreadyExists) => {}
                Err(e) if is_sharing(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Err(WinError::Invalid("file nhật ký vừa tạo lại bị thay".into()))
    }

    /// Xóa `name` (không có thì thôi). Liên kết thì xóa chính liên kết.
    pub fn remove(&self, name: &str) -> Result<()> {
        match remove_child(&self.dir, OsStr::new(name), Remove::File) {
            Err(e) if kind(&e) == Some(ErrorKind::NotFound) => Ok(()),
            r => r,
        }
    }

    /// Đổi tên `from` → `to` trong `logs`, không ghi đè; `from` không có thì thôi.
    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        match rename_no_replace_beneath(&self.root, &self.rel.join(from), &self.rel.join(to)) {
            Err(e) if kind(&e) == Some(ErrorKind::NotFound) => Ok(()),
            r => r,
        }
    }

    fn check_existing(&self, f: &File) -> Result<()> {
        let owner = crate::hive_copy::owner_of(f)
            .ok_or_else(|| WinError::Invalid("không đọc được chủ sở hữu file nhật ký".into()))?;
        if !self.owners.iter().any(|o| o.eq_ignore_ascii_case(&owner)) {
            return Err(WinError::Invalid(
                "file nhật ký có sẵn có chủ sở hữu không phải Administrators/SYSTEM".into(),
            ));
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: handle is open; `info` is a local out-parameter.
        unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) }
            .ctx("đọc số liên kết của file nhật ký")?;
        if info.nNumberOfLinks != 1 {
            return Err(WinError::Invalid(
                "file nhật ký có sẵn có nhiều liên kết cứng".into(),
            ));
        }
        Ok(())
    }
}

fn with_len(f: File) -> Result<(File, u64)> {
    let len = f.metadata().ctx("đọc cỡ file nhật ký")?.len();
    Ok((f, len))
}

fn kind(e: &WinError) -> Option<ErrorKind> {
    match e {
        WinError::Io { source, .. } => Some(source.kind()),
        _ => None,
    }
}

fn is_sharing(e: &WinError) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    matches!(e, WinError::Io { source, .. } if source.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::walk::tests::junction;
    use std::fs;
    use std::io::{Read, Write};

    /// Như `open` nhưng chủ sở hữu là user đang chạy test (không cần admin).
    fn open_as_me(data_dir: &Path) -> Result<LogDir> {
        let me = crate::profile::current_user_sid().unwrap();
        LogDir::open_with(
            data_dir,
            &format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)"),
            &format!("O:{me}D:P(A;;FA;;;{me})(A;;FA;;;SY)"),
            vec![me],
        )
    }

    fn data_dir() -> TempDir {
        TempDir::new("logfile").unwrap()
    }

    #[test]
    fn creates_appends_and_reopens() {
        let t = data_dir();
        let logs = open_as_me(&t.0).unwrap();
        let (mut f, len) = logs.open_append("agent.log").unwrap().unwrap();
        assert_eq!(len, 0);
        f.write_all(b"mot\n").unwrap();
        drop(f);
        let (mut f, len) = logs.open_append("agent.log").unwrap().unwrap();
        assert_eq!(len, 4);
        f.write_all(b"hai\n").unwrap();
        drop(f);
        let text = fs::read_to_string(t.0.join(LOGS_DIR).join("agent.log")).unwrap();
        assert_eq!(text, "mot\nhai\n");
    }

    #[test]
    fn second_writer_is_refused_reader_allowed() {
        let t = data_dir();
        let logs = open_as_me(&t.0).unwrap();
        let (mut f, _) = logs.open_append("agent.log").unwrap().unwrap();
        f.write_all(b"x\n").unwrap();
        let other = open_as_me(&t.0).unwrap();
        assert!(other.open_append("agent.log").unwrap().is_none());
        let mut s = String::new();
        fs::File::open(t.0.join(LOGS_DIR).join("agent.log"))
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "x\n");
    }

    #[test]
    fn existing_file_with_other_owner_is_refused() {
        let t = data_dir();
        fs::create_dir_all(t.0.join(LOGS_DIR)).unwrap();
        fs::write(t.0.join(LOGS_DIR).join("agent.log"), b"cua user").unwrap();
        // Chủ sở hữu mặc định tùy token: user đang chạy, hay Administrators khi đã nâng quyền (runner CI). Đọc chủ thật
        // rồi chỉ nhận một chủ khác nó (SYSTEM), để test không phụ thuộc cách chạy.
        let owner = crate::hive_copy::owner_of(
            &fs::File::open(t.0.join(LOGS_DIR).join("agent.log")).unwrap(),
        )
        .unwrap();
        assert_ne!(owner, SYSTEM);
        let me = crate::profile::current_user_sid().unwrap();
        let logs = LogDir::open_with(
            &t.0,
            &format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)"),
            &format!("O:{me}D:P(A;;FA;;;{me})(A;;FA;;;SY)"),
            vec![SYSTEM.into()],
        )
        .unwrap();
        let err = logs.open_append("agent.log").unwrap_err();
        assert!(err.to_string().contains("chủ sở hữu"), "{err}");
        assert_eq!(
            fs::read(t.0.join(LOGS_DIR).join("agent.log")).unwrap(),
            b"cua user"
        );
    }

    #[test]
    fn hardlinked_file_is_refused() {
        let t = data_dir();
        // File tạo bằng `fs::write` có chủ là user hay Administrators (token đã nâng quyền): nhận cả hai, để chỉ bước kiểm
        // liên kết cứng quyết định.
        let me = crate::profile::current_user_sid().unwrap();
        let logs = LogDir::open_with(
            &t.0,
            &format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)"),
            &format!("O:{me}D:P(A;;FA;;;{me})(A;;FA;;;SY)"),
            vec![me, ADMINS.into()],
        )
        .unwrap();
        let other = t.0.join("khac.txt");
        fs::write(&other, b"bi mat").unwrap();
        fs::hard_link(&other, t.0.join(LOGS_DIR).join("agent.log")).unwrap();
        let err = logs.open_append("agent.log").unwrap_err();
        assert!(err.to_string().contains("liên kết cứng"), "{err}");
        assert_eq!(fs::read(&other).unwrap(), b"bi mat");
    }

    #[test]
    fn junction_logs_dir_is_refused() {
        let t = data_dir();
        let target = TempDir::new("logfile-dich").unwrap();
        junction(&t.0.join(LOGS_DIR), &target.0);
        assert!(open_as_me(&t.0).is_err());
        assert!(fs::read_dir(&target.0).unwrap().next().is_none());
    }

    /// Junction ở một cấp giữa của `data_dir`, cấp dưới chưa có: không tạo gì ở đích junction.
    #[test]
    fn junction_inside_data_dir_creates_nothing_at_target() {
        let t = data_dir();
        let target = TempDir::new("logfile-dich-giua").unwrap();
        junction(&t.0.join("noi"), &target.0);
        assert!(open_as_me(&t.0.join("noi").join("moi")).is_err());
        assert!(fs::read_dir(&target.0).unwrap().next().is_none());
    }

    /// Các cấp của `data_dir` chưa có được tạo (từng cấp, theo handle).
    #[test]
    fn missing_data_dir_levels_are_created() {
        let t = data_dir();
        let deep = t.0.join("a").join("b");
        let logs = open_as_me(&deep).unwrap();
        drop(logs.open_append("agent.log").unwrap().unwrap());
        assert!(deep.join(LOGS_DIR).join("agent.log").exists());
    }

    #[test]
    fn rotate_names() {
        let t = data_dir();
        let logs = open_as_me(&t.0).unwrap();
        drop(logs.open_append("agent.log").unwrap().unwrap());
        logs.remove("agent.2.log").unwrap();
        logs.rename("agent.1.log", "agent.2.log").unwrap();
        logs.rename("agent.log", "agent.1.log").unwrap();
        let dir = t.0.join(LOGS_DIR);
        assert!(dir.join("agent.1.log").exists() && !dir.join("agent.log").exists());
    }
}
