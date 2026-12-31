//! Thư mục staging cho mục cài đặt chạy trong phiên user (ADR 0010 mục 6).
//!
//! Agent giải luồng của mục ra file tạm mà chỉ user của task đọc được, gửi đường dẫn cho GUI
//! (`StreamFile.path`), rồi xóa khi task kết thúc:
//!
//! ```text
//! <data_dir>\staging\            DACL bảo vệ: Administrators + SYSTEM (như journal)
//!            <run_id>\           mỗi lần agent chạy một thư mục mới, run_id hex ngẫu nhiên
//!                <task_id>\      Administrators + SYSTEM toàn quyền, user của task đọc + duyệt
//!                    0, 1, …     Administrators + SYSTEM toàn quyền, user của task chỉ đọc
//! ```
//!
//! Mọi cấp mở/tạo bằng handle tương đối thư mục cha, không theo liên kết ([`crate::nofollow`]);
//! thư mục run/task và file tạo `CREATE_NEW` với security descriptor gắn ngay lúc tạo. GUI mở
//! file theo đường dẫn tuyệt đối: user không cần quyền duyệt `staging\` và `<run_id>\` nhờ
//! đặc quyền "Bypass traverse checking" (mặc định mọi user có).
//!
//! Làn C dùng:
//! - khởi động agent: [`StagingRoot::open`], [`StagingRoot::cleanup_stale`], [`StagingRoot::new_run`];
//! - mỗi task phiên user có luồng: [`RunDir::task`], rồi với từng luồng theo thứ tự `streams`
//!   [`TaskDir::create_file`] → chép → [`TaskDir::seal`] → đóng; [`TaskDir::path_of`] cho
//!   `StreamFile.path`;
//! - mọi đường kết thúc task: [`TaskDir::remove`]; lỗi → giữ [`Leftover`] trong danh sách chờ,
//!   [`Leftover::retry`] khi task kế tiếp kết thúc và khi agent dừng.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tos_model::Sid;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorOwner, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SetKernelObjectSecurity,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
    FILE_ATTRIBUTE_DIRECTORY, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_LIST_DIRECTORY, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    GetFileInformationByHandle, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::core::{BOOL, HSTRING};

use crate::backup::ADMIN_ONLY_DIR_SDDL;
use crate::nofollow::{
    Child, New, Open, Remove, create_child_secure, delete_opened, list_children, open_beneath,
    open_child, remove_child,
};
use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, Result, WinError};

/// Tên thư mục staging dưới thư mục dữ liệu của agent.
pub const STAGING_DIR: &str = "staging";

/// Số byte ngẫu nhiên của `run_id` (16 chữ hex).
const RUN_ID_BYTES: usize = 8;

/// Chia sẻ của handle thư mục gốc/run mà agent giữ: không chia sẻ xóa, nên không ai đổi tên hay
/// xóa thư mục trong lúc agent đang dùng.
const KEEP_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;

/// Quyền của user trên thư mục task: đọc (liệt kê) và duyệt.
const USER_DIR_RIGHTS: u32 = FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0;

/// Độ sâu tối đa khi dọn run cũ (`<run_id>\<task_id>\<file>` là 3; dư cho rác lạ).
const MAX_DEPTH: usize = 8;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Thư mục `staging\` đã mở bằng handle, DACL được bảo vệ.
#[derive(Debug)]
pub struct StagingRoot {
    dir: File,
    path: PathBuf,
    /// Nhóm quản trị trong SDDL của thư mục/file tạo ra: `BA` khi chạy thật.
    admin: String,
    /// `run_id` do chính đối tượng này tạo: `cleanup_stale` không xóa.
    runs: Mutex<Vec<String>>,
}

impl StagingRoot {
    /// Mở `data_dir\staging` không theo liên kết, đặt chủ sở hữu Administrators và DACL được bảo vệ
    /// Administrators + SYSTEM ([`ADMIN_ONLY_DIR_SDDL`]). Gốc dữ liệu và `staging` mở/tạo trước bằng
    /// [`crate::data_root::open_data_root`] (CP-7): lệch mẫu chỉ admin thì lỗi, không đụng gì. Cần chạy quyền admin.
    pub fn open(data_dir: &Path) -> Result<Self> {
        crate::data_root::open_data_root(data_dir)?;
        Self::open_with(data_dir, ADMIN_ONLY_DIR_SDDL, "BA")
    }

    /// Như `open` với SDDL thư mục gốc và nhóm quản trị khác (test không cần admin).
    fn open_with(data_dir: &Path, root_sddl: &str, admin: &str) -> Result<Self> {
        let path = std::path::absolute(data_dir)
            .ctx(format!("đường dẫn {}", data_dir.display()))?
            .join(STAGING_DIR);
        let dir = open_beneath(
            data_dir,
            Path::new(STAGING_DIR),
            Open::DirOrCreate,
            FILE_LIST_DIRECTORY.0
                | FILE_TRAVERSE.0
                | FILE_ADD_SUBDIRECTORY.0
                | READ_CONTROL.0
                | WRITE_DAC.0
                | WRITE_OWNER.0,
            KEEP_SHARE,
        )?;
        set_protected(&dir, root_sddl).map_err(|e| match e {
            WinError::Api { what, source } => WinError::Api {
                what: format!("{what} cho {}", path.display()),
                source,
            },
            other => other,
        })?;
        Ok(Self {
            dir,
            path,
            admin: admin.into(),
            runs: Mutex::new(Vec::new()),
        })
    }

    /// Đường dẫn tuyệt đối của `staging\` (planner cộng chỗ trống vào ổ này).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Xóa mọi mục trong `staging\` (run của lần chạy trước, rác), trừ run do chính đối tượng
    /// này tạo. Xóa từng mục bằng handle, đi xuống thư mục thật, liên kết thì xóa chính liên
    /// kết, không đi theo. Trả lỗi của các mục chưa xóa được (đường dẫn + lỗi, không có nội dung).
    pub fn cleanup_stale(&self) -> Vec<String> {
        let ours = lock(&self.runs).clone();
        let mut errors = Vec::new();
        match list_children(&self.dir) {
            Ok(children) => {
                for c in children
                    .iter()
                    .filter(|c| !ours.iter().any(|r| c.name == **r))
                {
                    remove_tree(
                        &self.dir,
                        c,
                        &self.path.join(&c.name),
                        0,
                        MAX_DEPTH,
                        &mut errors,
                    );
                }
            }
            Err(e) => errors.push(format!("{}: {e}", self.path.display())),
        }
        errors
    }

    /// Thư mục mới cho lần chạy này: `staging\<run_id>` với `run_id` hex ngẫu nhiên,
    /// `CREATE_NEW` (đã có, kể cả liên kết → lỗi), DACL được bảo vệ Administrators + SYSTEM.
    pub fn new_run(&self) -> Result<RunDir> {
        self.new_run_named(&crate::pipe::random_hex(RUN_ID_BYTES)?)
    }

    fn new_run_named(&self, run_id: &str) -> Result<RunDir> {
        let path = self.path.join(run_id);
        let dir = create_child_secure(
            &self.dir,
            OsStr::new(run_id),
            New::Dir,
            FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_ADD_SUBDIRECTORY.0,
            KEEP_SHARE,
            &format!("D:P(A;;FA;;;{})(A;;FA;;;SY)", self.admin),
        )
        .map_err(|e| in_dir(e, &self.path))?;
        lock(&self.runs).push(run_id.into());
        Ok(RunDir {
            dir,
            path,
            run_id: run_id.into(),
            admin: self.admin.clone(),
        })
    }
}

/// Thư mục `staging\<run_id>` của lần chạy này.
#[derive(Debug)]
pub struct RunDir {
    dir: File,
    path: PathBuf,
    run_id: String,
    admin: String,
}

impl RunDir {
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Thư mục `<run_id>\<task_id>` cho một task của `user`: `CREATE_NEW`, DACL được bảo vệ
    /// Administrators + SYSTEM toàn quyền, `user` đọc + duyệt. `user` phải là SID tài khoản user
    /// (`S-1-5-21-…`/`S-1-12-1-…`).
    pub fn task(&self, task_id: u64, user: &Sid) -> Result<TaskDir> {
        if !crate::profile::is_user_sid(&user.0) {
            return Err(WinError::Invalid(format!(
                "{} không phải SID tài khoản user",
                user.0
            )));
        }
        let name = task_id.to_string();
        let admin = &self.admin;
        let dir = create_child_secure(
            &self.dir,
            OsStr::new(&name),
            New::Dir,
            FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_ADD_FILE.0 | DELETE.0,
            KEEP_SHARE,
            &format!(
                "D:P(A;;FA;;;{admin})(A;;FA;;;SY)(A;;0x{USER_DIR_RIGHTS:x};;;{})",
                user.0
            ),
        )
        .map_err(|e| in_dir(e, &self.path))?;
        Ok(TaskDir {
            dir,
            path: self.path.join(&name),
            file_sddl: format!("D:P(A;;FA;;;{admin})(A;;FA;;;SY)(A;;FR;;;{})", user.0),
            created: Mutex::new(BTreeSet::new()),
        })
    }
}

/// Thư mục `<run_id>\<task_id>` của một task; nhớ các file đã tạo để xóa.
#[derive(Debug)]
pub struct TaskDir {
    /// Mở với `DELETE`: xóa chính thư mục qua handle này.
    dir: File,
    path: PathBuf,
    file_sddl: String,
    created: Mutex<BTreeSet<usize>>,
}

impl TaskDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// File `<index>` mới (`CREATE_NEW`, đã có → lỗi `ErrorKind::AlreadyExists`), DACL được
    /// bảo vệ: Administrators + SYSTEM toàn quyền, user của task chỉ đọc. Handle trả về đọc +
    /// ghi, không chia sẻ: chép luồng vào, rồi [`TaskDir::seal`], rồi đóng.
    pub fn create_file(&self, index: usize) -> Result<File> {
        let file = create_child_secure(
            &self.dir,
            OsStr::new(&index.to_string()),
            New::File,
            FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
            0,
            &self.file_sddl,
        )
        .map_err(|e| in_dir(e, &self.path))?;
        lock(&self.created).insert(index);
        Ok(file)
    }

    /// Ghi xuống đĩa (`FlushFileBuffers`) rồi kiểm lại `file` (từ `create_file`): file thường,
    /// không phải reparse point, đúng một tên (không ai thêm hardlink ra chỗ khác).
    pub fn seal(&self, file: &File) -> Result<()> {
        file.sync_all().ctx(format!(
            "ghi xuống đĩa file staging trong {}",
            self.path.display()
        ))?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: open file handle; `info` is a valid out-pointer.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .ctx("GetFileInformationByHandle")?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | REPARSE) != 0 {
            return Err(WinError::Invalid(format!(
                "file staging trong {} không phải file thường",
                self.path.display()
            )));
        }
        if info.nNumberOfLinks != 1 {
            return Err(WinError::Invalid(format!(
                "file staging trong {} có {} liên kết cứng, cần đúng 1",
                self.path.display(),
                info.nNumberOfLinks
            )));
        }
        Ok(())
    }

    /// Đường dẫn tuyệt đối của file `<index>`, cho `StreamFile.path`.
    pub fn path_of(&self, index: usize) -> String {
        self.path
            .join(index.to_string())
            .to_string_lossy()
            .into_owned()
    }

    /// Xóa từng file đã tạo bằng handle (không theo liên kết), rồi chính thư mục task.
    /// Còn mục chưa xóa được (GUI còn giữ handle không chia sẻ xóa...) → [`Leftover`] giữ thư mục
    /// và lỗi để thử lại; không bao giờ báo đã dọn khi file còn.
    pub fn remove(self) -> std::result::Result<(), Leftover> {
        let mut errors = Vec::new();
        lock(&self.created).retain(|&i| {
            match remove_child(&self.dir, OsStr::new(&i.to_string()), Remove::File) {
                Ok(()) => false,
                Err(e) => {
                    errors.push(format!("{}: {e}", self.path_of(i)));
                    true
                }
            }
        });
        if errors.is_empty()
            && let Err(e) = delete_opened(&self.dir)
        {
            errors.push(format!("xóa {}: {e}", self.path.display()));
        }
        if errors.is_empty() {
            // Thư mục biến mất khi handle `self.dir` đóng ở đây.
            Ok(())
        } else {
            Err(Leftover { task: self, errors })
        }
    }
}

/// Thư mục task chưa dọn hết. Giữ trong danh sách chờ (bộ nhớ) và gọi [`Leftover::retry`] khi
/// task kế tiếp kết thúc và khi agent dừng.
#[derive(Debug)]
pub struct Leftover {
    task: TaskDir,
    /// Lỗi của lần thử vừa rồi: đường dẫn + lỗi Windows, không có nội dung file.
    pub errors: Vec<String>,
}

impl Leftover {
    /// Thử xóa lại các file còn lại rồi thư mục task.
    pub fn retry(self) -> std::result::Result<(), Leftover> {
        self.task.remove()
    }

    pub fn path(&self) -> &Path {
        self.task.path()
    }
}

/// Gắn thư mục cha vào lỗi của hàm `nofollow` (chỉ biết tên cấp cuối).
fn in_dir(e: WinError, dir: &Path) -> WinError {
    match e {
        WinError::Io { what, source } => WinError::Io {
            what: format!("{what} (trong {})", dir.display()),
            source,
        },
        WinError::Invalid(m) => WinError::Invalid(format!("{m} (trong {})", dir.display())),
        other => other,
    }
}

/// Xóa `child` của `parent` bằng handle: thư mục thật thì xóa nội dung trước, liên kết thì xóa
/// chính liên kết. Đổi loại giữa lúc liệt kê và lúc mở → hàm mở/xóa không theo liên kết từ chối.
/// Sâu tới `max_depth` cấp thì dừng, báo lỗi. Cũng dùng cho thư mục WebView2 tạm (ADR 0018).
pub(crate) fn remove_tree(
    parent: &File,
    child: &Child,
    shown: &Path,
    depth: usize,
    max_depth: usize,
    errors: &mut Vec<String>,
) {
    let is_dir =
        child.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 && child.attributes & REPARSE == 0;
    if is_dir {
        if depth >= max_depth {
            errors.push(format!(
                "{}: thư mục lồng quá sâu, không dọn",
                shown.display()
            ));
            return;
        }
        let dir = match open_child(
            parent,
            &child.name,
            Open::Dir,
            FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0,
            SHARE_ALL,
        ) {
            Ok(d) => d,
            Err(e) => {
                errors.push(format!("{}: {e}", shown.display()));
                return;
            }
        };
        match list_children(&dir) {
            Ok(children) => {
                for c in &children {
                    remove_tree(&dir, c, &shown.join(&c.name), depth + 1, max_depth, errors);
                }
            }
            Err(e) => {
                errors.push(format!("{}: {e}", shown.display()));
                return;
            }
        }
    }
    let kind = if is_dir {
        Remove::EmptyDir
    } else {
        Remove::File
    };
    if let Err(e) = remove_child(parent, &child.name, kind) {
        errors.push(format!("{}: {e}", shown.display()));
    }
}

/// Đặt nguyên văn chủ sở hữu (nếu `sddl` có) và DACL được bảo vệ lên handle (mở với
/// `WRITE_DAC`, và `WRITE_OWNER` nếu có chủ sở hữu). Không lan xuống con: mọi con trong staging
/// đều có DACL riêng gắn lúc tạo.
pub(crate) fn set_protected(f: &File, sddl: &str) -> Result<()> {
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
    let mut defaulted = BOOL(0);
    // SAFETY: `sd` is a valid descriptor until `_sd` drops; out-pointers are locals.
    unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) }.ctx("đọc chủ sở hữu")?;
    let mut info = DACL_SECURITY_INFORMATION.0 | PROTECTED_DACL_SECURITY_INFORMATION.0;
    if !owner.is_invalid() {
        info |= OWNER_SECURITY_INFORMATION.0;
    }
    // SAFETY: handle is open with WRITE_DAC/WRITE_OWNER; `sd` is valid until `_sd` drops.
    unsafe {
        SetKernelObjectSecurity(
            HANDLE(f.as_raw_handle()),
            OBJECT_SECURITY_INFORMATION(info),
            sd,
        )
    }
    .ctx("đặt DACL bảo vệ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::walk::read_sddl;
    use crate::walk::tests::junction;
    use std::fs::{self, OpenOptions};
    use std::io::{ErrorKind, Write};
    use std::os::windows::fs::OpenOptionsExt;

    /// SID user giả của task: SDDL nhận SID bất kỳ, không cần tài khoản có thật.
    const USER: &str = "S-1-5-21-1-2-3-1002";

    fn me() -> String {
        crate::profile::current_user_sid().unwrap()
    }

    /// Staging không cần admin: chính user chạy test đóng vai Administrators.
    fn open_test(data_dir: &Path) -> StagingRoot {
        let me = me();
        StagingRoot::open_with(
            data_dir,
            &format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)"),
            &me,
        )
        .unwrap()
    }

    fn dacl(path: &str) -> String {
        let s = read_sddl(Path::new(path)).unwrap();
        s[s.find("D:").unwrap()..].to_string()
    }

    fn kind(e: &WinError) -> Option<ErrorKind> {
        match e {
            WinError::Io { source, .. } => Some(source.kind()),
            _ => None,
        }
    }

    fn write_sealed(task: &TaskDir, index: usize, data: &[u8]) {
        let mut f = task.create_file(index).unwrap();
        f.write_all(data).unwrap();
        task.seal(&f).unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn security_descriptors_are_set_at_creation() {
        let tmp = TempDir::new("tos-test-staging").unwrap();
        let me = me();
        let root = open_test(&tmp.0);
        let staging = tmp.0.join(STAGING_DIR);
        assert_eq!(root.path(), staging);
        assert_eq!(
            dacl(&staging.to_string_lossy()),
            format!("D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)")
        );
        // Mở lại thư mục đã có: vẫn được, DACL đặt lại như cũ.
        drop(root);
        let root = open_test(&tmp.0);

        let run = root.new_run().unwrap();
        assert_eq!(run.run_id().len(), RUN_ID_BYTES * 2);
        assert!(run.run_id().bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(run.run_id(), root.new_run().unwrap().run_id());
        assert_eq!(
            dacl(&run.path().to_string_lossy()),
            format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)")
        );

        let task = run.task(7, &Sid(USER.into())).unwrap();
        assert_eq!(task.path(), staging.join(run.run_id()).join("7"));
        assert_eq!(
            dacl(&task.path().to_string_lossy()),
            format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;0x1200a9;;;{USER})")
        );

        write_sealed(&task, 0, b"luong");
        let p0 = task.path_of(0);
        assert_eq!(
            p0,
            staging
                .join(run.run_id())
                .join("7")
                .join("0")
                .to_string_lossy()
        );
        // Người dùng chỉ FR: không ghi, không đổi ACL.
        assert_eq!(
            dacl(&p0),
            format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FR;;;{USER})")
        );
        assert_eq!(fs::read(&p0).unwrap(), b"luong");

        let again = task.create_file(0).unwrap_err();
        assert_eq!(kind(&again), Some(ErrorKind::AlreadyExists), "{again}");
        assert_eq!(fs::read(&p0).unwrap(), b"luong", "không ghi đè");

        // SID không phải tài khoản user (hay chuỗi chèn thêm ACE) → từ chối, không tạo gì.
        for bad in ["S-1-5-18", "S-1-5-21-1)(A;;FA;;;WD", "BA"] {
            assert!(run.task(8, &Sid(bad.into())).is_err(), "{bad}");
        }
        assert!(!run.path().join("8").exists());
        task.remove().unwrap();
    }

    #[test]
    fn preplaced_junctions_are_refused() {
        let tmp = TempDir::new("tos-test-staging").unwrap();
        let outside = tmp.0.join("outside");
        fs::create_dir(&outside).unwrap();

        // `staging` là junction.
        let data = tmp.0.join("data");
        fs::create_dir(&data).unwrap();
        junction(&data.join(STAGING_DIR), &outside);
        let me = me();
        let err = StagingRoot::open_with(&data, &format!("O:{me}D:P(A;OICI;FA;;;{me})"), &me)
            .unwrap_err();
        assert!(err.to_string().contains("liên kết"), "{err}");

        // Junction cài sẵn đúng tên run/task: CREATE_NEW từ chối, không đi qua.
        let root = open_test(&tmp.0);
        junction(&root.path().join("abcd"), &outside);
        let err = root.new_run_named("abcd").unwrap_err();
        assert_eq!(kind(&err), Some(ErrorKind::AlreadyExists), "{err}");

        let run = root.new_run().unwrap();
        junction(&run.path().join("7"), &outside);
        let err = run.task(7, &Sid(USER.into())).unwrap_err();
        assert_eq!(kind(&err), Some(ErrorKind::AlreadyExists), "{err}");
        assert!(names(&outside).is_empty(), "không tạo gì ngoài staging");
    }

    #[test]
    fn extra_hardlink_fails_seal() {
        let tmp = TempDir::new("tos-test-staging").unwrap();
        let outside = tmp.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let root = open_test(&tmp.0);
        let run = root.new_run().unwrap();
        let task = run.task(1, &Sid(USER.into())).unwrap();
        let mut f = task.create_file(0).unwrap();
        f.write_all(b"x").unwrap();
        fs::hard_link(task.path_of(0), outside.join("h")).unwrap();
        let err = task.seal(&f).unwrap_err();
        assert!(err.to_string().contains("liên kết cứng"), "{err}");
        drop(f);
        task.remove().unwrap();
        assert!(!run.path().join("1").exists());
    }

    #[test]
    fn remove_cleans_and_retries_after_handle_is_closed() {
        let tmp = TempDir::new("tos-test-staging").unwrap();
        let root = open_test(&tmp.0);
        let run = root.new_run().unwrap();

        // GUI giữ file có chia sẻ xóa (mặc định của std): vẫn xóa được ngay.
        let task = run.task(1, &Sid(USER.into())).unwrap();
        write_sealed(&task, 0, b"a");
        write_sealed(&task, 1, b"b");
        let shared = File::open(task.path_of(0)).unwrap();
        task.remove().unwrap();
        drop(shared);
        assert!(names(run.path()).is_empty());

        // GUI giữ file không chia sẻ xóa: báo lỗi, file và thư mục còn; đóng rồi thử lại → sạch.
        let task = run.task(2, &Sid(USER.into())).unwrap();
        let dir = task.path().to_path_buf();
        write_sealed(&task, 0, b"a");
        write_sealed(&task, 1, b"b");
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(task.path_of(1))
            .unwrap();
        let left = task.remove().unwrap_err();
        assert_eq!(left.errors.len(), 1, "{:?}", left.errors);
        assert!(left.errors[0].contains(r"\2\1"), "{:?}", left.errors);
        assert_eq!(left.path(), dir);
        assert_eq!(names(&dir), ["1"]);
        let left = left.retry().unwrap_err();
        assert_eq!(names(&dir), ["1"]);
        drop(held);
        left.retry().unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn cleanup_stale_removes_old_runs_without_following_junctions() {
        let tmp = TempDir::new("tos-test-staging").unwrap();
        let outside = tmp.0.join("outside");
        fs::create_dir_all(outside.join("sub")).unwrap();
        fs::write(outside.join("keep.txt"), "giữ").unwrap();
        fs::write(outside.join(r"sub\keep2.txt"), "giữ").unwrap();

        let root = open_test(&tmp.0);
        let run = root.new_run().unwrap();
        let run_id = run.run_id().to_string();
        let task = run.task(3, &Sid(USER.into())).unwrap();
        write_sealed(&task, 0, b"cu");
        write_sealed(&task, 1, b"cu");
        // Rác của lần chạy cũ: thư mục lồng, junction ở giữa và ở gốc, file lẻ.
        let staging = root.path().to_path_buf();
        fs::create_dir_all(staging.join(r"old\x")).unwrap();
        fs::write(staging.join(r"old\x\f.bin"), "rác").unwrap();
        junction(&staging.join(r"old\x\j"), &outside);
        junction(&staging.join("jtop"), &outside);
        junction(&run.path().join("jin"), &outside);
        fs::write(staging.join("lose.txt"), "rác").unwrap();

        // Run của chính mình không bị dọn.
        assert_eq!(root.cleanup_stale(), Vec::<String>::new());
        assert_eq!(names(&staging), [run_id.as_str()]);

        // Lần chạy sau: dọn sạch run cũ, nội dung ngoài junction còn nguyên.
        drop((task, run, root));
        let root = open_test(&tmp.0);
        assert_eq!(root.cleanup_stale(), Vec::<String>::new());
        assert!(names(&staging).is_empty());
        assert_eq!(names(&outside), ["keep.txt", "sub"]);
        assert_eq!(
            fs::read_to_string(outside.join(r"sub\keep2.txt")).unwrap(),
            "giữ"
        );
    }

    /// Cần admin: chủ sở hữu Administrators và DACL BA + SY thật.
    /// Chạy: PowerShell "Run as administrator" →
    /// `cargo test -p tos-win -- --ignored staging::tests::admin_staging_flow`
    #[test]
    #[ignore = "cần quyền Administrator (chủ sở hữu BA, DACL chỉ BA + SY)"]
    fn admin_staging_flow() {
        let tmp = TempDir::new("tos-test-staging").unwrap();
        // Gốc dữ liệu mới (CP-7): thư mục tạm có ACL kế thừa thì `open_data_root` từ chối.
        let data = tmp.0.join("TransferOS");
        let root = StagingRoot::open(&data).unwrap();
        let s = read_sddl(root.path()).unwrap();
        assert!(
            s.starts_with("O:BA") && s.contains("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"),
            "{s}"
        );
        let run = root.new_run().unwrap();
        let me = me();
        let task = run.task(1, &Sid(me.clone())).unwrap();
        write_sealed(&task, 0, b"a");
        assert_eq!(
            dacl(&task.path_of(0)),
            format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;{me})")
        );
        task.remove().unwrap();
        drop((run, root));
        let root = StagingRoot::open(&data).unwrap();
        assert!(root.cleanup_stale().is_empty());
        assert!(names(root.path()).is_empty());
    }
}
