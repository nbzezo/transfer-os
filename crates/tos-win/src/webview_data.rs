//! Thư mục dữ liệu WebView2 tạm của GUI, mỗi lần chạy một thư mục (ADR 0018 mục 1).
//!
//! ```text
//! %TEMP%\                         của tài khoản chạy GUI
//!     tos-wv-<32 hex>\            chủ: tài khoản đó; DACL bảo vệ: tài khoản + SYSTEM, kế thừa xuống con
//!         .lock                   mở không chia sẻ suốt lần chạy: thư mục còn chủ
//!         EBWebView\…             WebView2 ghi
//! ```
//!
//! - [`WebviewDataDir::create`]: tạo mới (đã có tên đó → lỗi, không mở lại), security descriptor gắn ngay lúc tạo,
//!   rồi tạo `.lock` và giữ handle. Handle thư mục giữ không chia sẻ xóa: không ai đổi tên hay xóa thư mục khi
//!   GUI đang chạy.
//! - [`WebviewDataDir::remove`]: sau khi trình duyệt WebView2 thoát hẳn; xóa theo handle.
//! - [`cleanup_stale`]: lúc khởi động, dọn thư mục của lần chạy trước (bị giết, hết hạn chờ khi thoát).
//!
//! Mọi bước mở/xóa đi theo handle thư mục cha, không theo liên kết ([`crate::nofollow`]); không xóa lại theo
//! chuỗi đường dẫn sau khi đã kiểm.

use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DIRECTORY, FILE_LIST_DIRECTORY,
    FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, READ_CONTROL,
};

use crate::nofollow::{
    New, Open, create_child_secure, delete_opened, list_children, open_beneath, open_child,
};
use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, Result, WinError};

/// Tiền tố tên thư mục trong `%TEMP%`.
pub const PREFIX: &str = "tos-wv-";

/// Tên file khóa trong thư mục.
pub const LOCK_FILE: &str = ".lock";

/// Số byte ngẫu nhiên của tên (32 chữ hex).
const ID_BYTES: usize = 16;

/// Thư mục không có `.lock` (lần chạy bị giết giữa lúc tạo thư mục và tạo khóa) chỉ dọn khi đã cũ hơn chừng
/// này: lần chạy khác có thể đang ở đúng khoảnh khắc đó.
const NO_LOCK_GRACE: Duration = Duration::from_secs(10 * 60);

/// Thời gian chờ tối đa để tên mục con đã xóa biến mất hẳn trước khi xóa thư mục gốc.
const SETTLE: Duration = Duration::from_secs(2);

/// Độ sâu tối đa khi xóa (`EBWebView\Default\Service Worker\CacheStorage\…` sâu 7–8 cấp; dư cho bản sau).
const MAX_DEPTH: usize = 32;

/// Quyền giữ trên thư mục của lần chạy này: liệt kê, tạo con, xóa con và chính nó.
const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY.0
    | FILE_TRAVERSE.0
    | FILE_ADD_FILE.0
    | FILE_ADD_SUBDIRECTORY.0
    | DELETE.0
    | READ_CONTROL.0;

/// Chia sẻ của handle thư mục mà GUI giữ: không chia sẻ xóa.
const KEEP_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;

/// Security descriptor của thư mục: chủ là `sid`, DACL bảo vệ (không kế thừa từ `%TEMP%`), toàn quyền cho
/// `sid` và SYSTEM, kế thừa xuống file và thư mục con (`OICI`).
pub fn dir_sddl(sid: &str) -> String {
    format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)")
}

/// `tos-wv-` + đúng 32 chữ hex thường.
pub fn is_dir_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|n| n.strip_prefix(PREFIX))
        .is_some_and(|id| {
            id.len() == ID_BYTES * 2 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Thư mục dữ liệu WebView2 của lần chạy này. Drop chỉ đóng handle (thư mục còn lại cho lần dọn sau); xóa bằng
/// [`WebviewDataDir::remove`] sau khi trình duyệt WebView2 đã thoát.
#[derive(Debug)]
pub struct WebviewDataDir {
    dir: File,
    lock: File,
    path: PathBuf,
}

impl WebviewDataDir {
    /// Tạo `temp\tos-wv-<32 hex>` cho tài khoản đang chạy. `temp` là `%TEMP%` của tài khoản đó, đã tin cậy.
    pub fn create(temp: &Path) -> Result<Self> {
        Self::create_named(
            temp,
            &format!("{PREFIX}{}", crate::pipe::random_hex(ID_BYTES)?),
            &crate::profile::current_user_sid()?,
        )
    }

    fn create_named(temp: &Path, name: &str, sid: &str) -> Result<Self> {
        let parent = open_beneath(
            temp,
            Path::new(""),
            Open::Dir,
            FILE_LIST_DIRECTORY.0 | FILE_ADD_SUBDIRECTORY.0,
            SHARE_ALL,
        )?;
        let path = std::path::absolute(temp)
            .ctx(format!("đường dẫn {}", temp.display()))?
            .join(name);
        let dir = create_child_secure(
            &parent,
            OsStr::new(name),
            New::Dir,
            DIR_ACCESS,
            KEEP_SHARE,
            &dir_sddl(sid),
        )
        .map_err(|e| in_dir(e, temp))?;
        // Không chia sẻ gì: lần chạy khác mở thử `.lock` là biết thư mục còn chủ.
        let lock = match open_child(
            &dir,
            OsStr::new(LOCK_FILE),
            Open::NewFile,
            FILE_READ_DATA.0 | DELETE.0,
            0,
        ) {
            Ok(f) => f,
            Err(e) => {
                let _ = delete_opened(&dir);
                return Err(in_dir(e, &path));
            }
        };
        Ok(Self { dir, lock, path })
    }

    /// Đường dẫn tuyệt đối, đưa cho `WebviewWindowBuilder::data_directory`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Xóa thư mục và mọi thứ trong đó theo handle; gọi sau khi trình duyệt WebView2 đã thoát (còn file đang mở
    /// thì mục đó lỗi). Trả lỗi của các mục chưa xóa được (đường dẫn + lỗi); phần còn lại để lần dọn sau.
    pub fn remove(self) -> std::result::Result<(), Vec<String>> {
        let Self { dir, lock, path } = self;
        let mut errors = Vec::new();
        empty_dir(&dir, &path, &mut errors);
        if errors.is_empty() {
            finish(&dir, lock, &path, &mut errors);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    #[cfg(test)]
    fn handle(&self) -> &File {
        &self.dir
    }
}

/// Dọn thư mục `tos-wv-*` sót lại ngay trong `temp` của tài khoản đang chạy: chỉ thư mục thật (không phải liên
/// kết), chủ sở hữu là tài khoản này, và `.lock` mở độc quyền được (không lần chạy nào đang giữ). Thư mục chưa
/// có `.lock` chỉ dọn khi đã cũ hơn 10 phút. Trả lỗi của các mục chưa xóa được; thư mục đang có chủ không tính
/// là lỗi.
pub fn cleanup_stale(temp: &Path) -> Vec<String> {
    match crate::profile::current_user_sid() {
        Ok(sid) => cleanup_stale_as(temp, &sid, SystemTime::now()),
        Err(e) => vec![format!("{}: {e}", temp.display())],
    }
}

fn cleanup_stale_as(temp: &Path, sid: &str, now: SystemTime) -> Vec<String> {
    let mut errors = Vec::new();
    let parent = match open_beneath(
        temp,
        Path::new(""),
        Open::Dir,
        FILE_LIST_DIRECTORY.0,
        SHARE_ALL,
    ) {
        Ok(p) => p,
        Err(e) => return vec![format!("{}: {e}", temp.display())],
    };
    let children = match list_children(&parent) {
        Ok(c) => c,
        Err(e) => return vec![format!("{}: {e}", temp.display())],
    };
    for c in children.iter().filter(|c| {
        is_dir_name(&c.name)
            && c.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
            && c.attributes & REPARSE == 0
    }) {
        let shown = temp.join(&c.name);
        if let Err(e) = remove_if_stale(&parent, &c.name, &shown, sid, now, &mut errors) {
            errors.push(format!("{}: {e}", shown.display()));
        }
    }
    errors
}

/// Một thư mục ứng viên: kiểm chủ sở hữu và `.lock` trên handle đã mở, rồi xóa theo chính handle đó.
fn remove_if_stale(
    parent: &File,
    name: &OsStr,
    shown: &Path,
    sid: &str,
    now: SystemTime,
    errors: &mut Vec<String>,
) -> Result<()> {
    // Lần chạy đang sống giữ handle không chia sẻ xóa: mở với DELETE vi phạm chia sẻ → bỏ qua.
    let dir = match open_child(parent, name, Open::Dir, DIR_ACCESS, SHARE_ALL) {
        Ok(d) => d,
        Err(e) if is_busy(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    if owner_sid(&dir)? != sid {
        return Ok(());
    }
    let lock = match open_child(
        &dir,
        OsStr::new(LOCK_FILE),
        Open::File,
        FILE_READ_DATA.0 | DELETE.0,
        0,
    ) {
        Ok(l) => Some(l),
        Err(e) if is_busy(&e) => return Ok(()),
        Err(e) if is_not_found(&e) => {
            let created = dir
                .metadata()
                .and_then(|m| m.created())
                .ctx(format!("đọc thời điểm tạo {}", shown.display()))?;
            if now.duration_since(created).unwrap_or_default() < NO_LOCK_GRACE {
                return Ok(());
            }
            None
        }
        Err(e) => return Err(e),
    };
    // `.lock` còn giữ tới khi mọi thứ khác đã xóa: xóa dở thì lần chạy sau vẫn thấy `.lock` và dọn tiếp ngay,
    // không phải chờ hạn của thư mục chưa có `.lock`.
    let before = errors.len();
    empty_dir(&dir, shown, errors);
    if errors.len() == before {
        match lock {
            Some(lock) => finish(&dir, lock, shown, errors),
            None => delete_settled(&dir).ctx(format!("xóa {}", shown.display()))?,
        }
    }
    Ok(())
}

/// Thư mục đã rỗng trừ `.lock`: xóa `.lock` (tên chỉ mất khi đóng handle) rồi xóa thư mục, theo handle.
fn finish(dir: &File, lock: File, shown: &Path, errors: &mut Vec<String>) {
    let deleted = delete_opened(&lock);
    drop(lock);
    if let Err(e) = deleted {
        errors.push(format!("{}: {e}", shown.join(LOCK_FILE).display()));
    } else if let Err(e) = delete_settled(dir) {
        errors.push(format!("{}: {e}", shown.display()));
    }
}

/// Xóa thư mục gốc đã dọn hết: tên của mục con vừa xóa có thể còn một lúc khi tiến trình khác (quét virus,
/// đánh chỉ mục) đang giữ handle, nên "không rỗng" thì chờ và thử lại, tối đa [`SETTLE`].
fn delete_settled(dir: &File) -> std::io::Result<()> {
    let start = std::time::Instant::now();
    loop {
        match delete_opened(dir) {
            Err(e)
                if e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                    && start.elapsed() < SETTLE =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            r => return r,
        }
    }
}

/// Xóa mọi mục trong `dir` trừ `.lock` theo handle (thư mục thật đi xuống, liên kết xóa chính liên kết).
fn empty_dir(dir: &File, shown: &Path, errors: &mut Vec<String>) {
    match list_children(dir) {
        Ok(children) => {
            for c in children.iter().filter(|c| c.name != LOCK_FILE) {
                crate::staging::remove_tree(dir, c, &shown.join(&c.name), 0, MAX_DEPTH, errors);
            }
        }
        Err(e) => errors.push(format!("{}: {e}", shown.display())),
    }
}

/// SID chủ sở hữu của file/thư mục mở với `READ_CONTROL`.
fn owner_sid(f: &File) -> Result<String> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: handle is open with READ_CONTROL; `owner` points into `sd`, a LocalAlloc'd descriptor freed by `_sd`.
    unsafe {
        GetSecurityInfo(
            HANDLE(f.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .ctx("GetSecurityInfo")?;
    let _sd = LocalMem(sd.0);
    // SAFETY: `owner` is valid while `sd` lives.
    unsafe { crate::profile::sid_string(owner) }
}

fn io_kind(e: &WinError) -> Option<std::io::ErrorKind> {
    match e {
        WinError::Io { source, .. } => Some(source.kind()),
        _ => None,
    }
}

/// Vi phạm chia sẻ: lần chạy khác đang giữ.
fn is_busy(e: &WinError) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    matches!(e, WinError::Io { source, .. } if source.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
}

fn is_not_found(e: &WinError) -> bool {
    io_kind(e) == Some(std::io::ErrorKind::NotFound)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::walk::read_sddl;
    use crate::walk::tests::junction;
    use std::fs;

    fn names(dir: &Path) -> Vec<std::ffi::OsString> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        v.sort();
        v
    }

    /// ACE của DACL dạng (quyền, SID), bỏ cờ kế thừa; và DACL có ACE kế thừa (`ID`) không.
    fn aces(dacl: &str) -> (Vec<(String, String)>, bool) {
        let mut v = Vec::new();
        let mut inherited = false;
        for ace in dacl.split('(').skip(1) {
            let f: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
            inherited |= f[1].contains("ID");
            v.push((f[2].to_string(), f[5].to_string()));
        }
        v.sort();
        (v, inherited)
    }

    fn me() -> String {
        crate::profile::current_user_sid().unwrap()
    }

    fn sddl(path: &Path) -> String {
        read_sddl(path).unwrap()
    }

    /// Owner + DACL, bỏ phần nhóm (G:) mà hệ thống tự gắn.
    fn owner_dacl(path: &Path) -> (String, String) {
        let s = sddl(path);
        let owner = s[..s.find("G:").unwrap()].to_string();
        let dacl = s[s.find("D:").unwrap()..].to_string();
        (owner, dacl)
    }

    #[test]
    fn name_is_prefix_and_32_lowercase_hex() {
        assert!(is_dir_name(OsStr::new(&format!(
            "{PREFIX}{}",
            "0a".repeat(16)
        ))));
        for bad in [
            "tos-wv-",
            "tos-wv-0a",
            &format!("tos-wv-{}", "0A".repeat(16)),
            &format!("tos-wv-{}", "0a".repeat(17)),
            &format!("tos-wx-{}", "0a".repeat(16)),
            &format!("tos-wv-{}x", "0a".repeat(15)),
        ] {
            assert!(!is_dir_name(OsStr::new(bad)), "{bad}");
        }
    }

    #[test]
    fn created_with_owner_and_protected_dacl_inherited_by_children() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let me = me();
        let wv = WebviewDataDir::create(&tmp.0).unwrap();
        let name = wv.path().file_name().unwrap().to_owned();
        assert!(is_dir_name(&name), "{name:?}");
        assert_eq!(wv.path(), tmp.0.join(&name));
        assert_eq!(
            owner_dacl(wv.path()),
            (
                format!("O:{me}"),
                format!("D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)")
            )
        );
        // Con do WebView2 tạo nhận DACL kế thừa (không phải DACL mặc định của token).
        let sub = wv.path().join("EBWebView");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("Local State"), b"{}").unwrap();
        let mut want = vec![
            ("FA".to_string(), me.clone()),
            ("FA".to_string(), "SY".to_string()),
        ];
        want.sort();
        for p in [
            sub.clone(),
            sub.join("Local State"),
            wv.path().join(LOCK_FILE),
        ] {
            let (_, dacl) = owner_dacl(&p);
            assert_eq!(aces(&dacl), (want.clone(), true), "{}: {dacl}", p.display());
        }
        // Hai lần tạo, hai tên khác nhau.
        let other = WebviewDataDir::create(&tmp.0).unwrap();
        assert_ne!(other.path(), wv.path());
        wv.remove().unwrap();
        other.remove().unwrap();
        assert!(names(&tmp.0).is_empty());
    }

    #[test]
    fn existing_name_is_an_error_not_reused() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let name = format!("{PREFIX}{}", "11".repeat(16));
        fs::create_dir(tmp.0.join(&name)).unwrap();
        let e = WebviewDataDir::create_named(&tmp.0, &name, &me()).unwrap_err();
        assert_eq!(io_kind(&e), Some(std::io::ErrorKind::AlreadyExists), "{e}");
        // Liên kết cùng tên cũng không được mở theo.
        let target = TempDir::new("tos-test-wv-target").unwrap();
        let link = format!("{PREFIX}{}", "22".repeat(16));
        junction(&tmp.0.join(&link), &target.0);
        assert!(WebviewDataDir::create_named(&tmp.0, &link, &me()).is_err());
        assert!(names(&target.0).is_empty());
    }

    #[test]
    fn lock_is_exclusive_and_dir_cannot_be_renamed_while_running() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let wv = WebviewDataDir::create(&tmp.0).unwrap();
        let e = fs::OpenOptions::new()
            .read(true)
            .open(wv.path().join(LOCK_FILE))
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(32), "{e}");
        assert!(fs::rename(wv.path(), tmp.0.join("moved")).is_err());
        // Trong lúc chạy, dọn không đụng tới.
        assert!(cleanup_stale_as(&tmp.0, &me(), SystemTime::now()).is_empty());
        assert!(wv.path().join(LOCK_FILE).exists());
        let _ = wv.handle();
        wv.remove().unwrap();
    }

    #[test]
    fn remove_deletes_nested_content() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let wv = WebviewDataDir::create(&tmp.0).unwrap();
        let deep = wv.path().join(r"EBWebView\Default\Cache");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("data_0"), b"x").unwrap();
        wv.remove().unwrap();
        assert!(names(&tmp.0).is_empty());
    }

    #[test]
    fn remove_does_not_follow_a_junction_inside() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let outside = TempDir::new("tos-test-wv-outside").unwrap();
        fs::write(outside.0.join("keep.txt"), b"keep").unwrap();
        let wv = WebviewDataDir::create(&tmp.0).unwrap();
        junction(&wv.path().join("link"), &outside.0);
        wv.remove().unwrap();
        assert!(names(&tmp.0).is_empty());
        assert_eq!(fs::read(outside.0.join("keep.txt")).unwrap(), b"keep");
    }

    #[test]
    fn stale_dir_of_a_killed_run_is_cleaned() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let wv = WebviewDataDir::create(&tmp.0).unwrap();
        let path = wv.path().to_path_buf();
        fs::create_dir_all(path.join(r"EBWebView\Default")).unwrap();
        fs::write(path.join(r"EBWebView\Default\Preferences"), b"{}").unwrap();
        drop(wv); // tiến trình bị giết: handle đóng, thư mục còn đó
        assert!(path.exists());
        assert!(cleanup_stale_as(&tmp.0, &me(), SystemTime::now()).is_empty());
        assert!(names(&tmp.0).is_empty());
    }

    /// Mở file không chia sẻ xóa, như tiến trình WebView2 chưa thoát hẳn còn giữ file.
    fn hold(path: &Path) -> fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(1) // FILE_SHARE_READ
            .open(path)
            .unwrap()
    }

    #[test]
    fn interrupted_removal_keeps_lock_so_next_start_retries_at_once() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let wv = WebviewDataDir::create(&tmp.0).unwrap();
        let path = wv.path().to_path_buf();
        let busy = path.join(r"EBWebView\Default\Cookies");
        fs::create_dir_all(busy.parent().unwrap()).unwrap();
        fs::write(&busy, b"x").unwrap();
        fs::write(path.join(r"EBWebView\Local State"), b"{}").unwrap();

        // Đóng app: một file còn bị giữ → xóa dở, `.lock` vẫn còn.
        let held = hold(&busy);
        assert!(wv.remove().is_err());
        assert!(path.join(LOCK_FILE).exists());
        assert!(!path.join(r"EBWebView\Local State").exists());

        // Lần mở sau, file vẫn bị giữ: lại dở, `.lock` vẫn còn (không thành "thư mục chưa có `.lock`").
        assert!(!cleanup_stale_as(&tmp.0, &me(), SystemTime::now()).is_empty());
        assert!(path.join(LOCK_FILE).exists());

        // File được nhả: lần mở kế tiếp dọn ngay, không chờ hạn 10 phút.
        drop(held);
        assert!(cleanup_stale_as(&tmp.0, &me(), SystemTime::now()).is_empty());
        assert!(names(&tmp.0).is_empty());
    }

    /// SID không phải tài khoản đang chạy: với nó, mọi thư mục test đều "chủ khác".
    const OTHER_SID: &str = "S-1-5-21-1-2-3-1002";

    /// Thư mục `name` trong `temp`, chủ là tài khoản này, không có `.lock` (lần chạy bị giết trước khi tạo khóa).
    fn without_lock(temp: &Path, name: &str) -> PathBuf {
        let WebviewDataDir { dir, lock, path } =
            WebviewDataDir::create_named(temp, name, &me()).unwrap();
        delete_opened(&lock).unwrap();
        drop(lock);
        drop(dir);
        assert!(path.exists() && !path.join(LOCK_FILE).exists());
        assert_eq!(owner_dacl(&path).0, format!("O:{}", me()));
        path
    }

    #[test]
    fn cleanup_skips_other_owner_other_names_links_and_fresh_dirs_without_lock() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        // Thư mục có `.lock` sót; lần dọn đầu chạy với SID khác nên chủ sở hữu không khớp.
        let other =
            WebviewDataDir::create_named(&tmp.0, &format!("{PREFIX}{}", "33".repeat(16)), &me())
                .unwrap();
        let other_path = other.path().to_path_buf();
        drop(other);
        // Tên khác mẫu.
        fs::create_dir(tmp.0.join("tos-wv-keep")).unwrap();
        fs::create_dir(tmp.0.join("unrelated")).unwrap();
        // Liên kết mang tên đúng mẫu, trỏ ra ngoài.
        let outside = TempDir::new("tos-test-wv-outside").unwrap();
        fs::write(outside.0.join("keep.txt"), b"keep").unwrap();
        junction(
            &tmp.0.join(format!("{PREFIX}{}", "44".repeat(16))),
            &outside.0,
        );
        // Thư mục đúng mẫu nhưng chưa có `.lock` (đang được tạo), chủ đặt rõ là tài khoản này: thư mục tạo bằng
        // `fs::create_dir` trong tiến trình nâng quyền (runner CI) có chủ mặc định là Administrators.
        let fresh = without_lock(&tmp.0, &format!("{PREFIX}{}", "55".repeat(16)));

        assert!(cleanup_stale_as(&tmp.0, OTHER_SID, SystemTime::now()).is_empty());
        assert!(other_path.exists());
        assert!(fresh.exists());
        assert!(tmp.0.join("tos-wv-keep").exists() && tmp.0.join("unrelated").exists());
        assert_eq!(fs::read(outside.0.join("keep.txt")).unwrap(), b"keep");

        // Đúng chủ: thư mục có `.lock` sót được dọn; thư mục không `.lock` còn mới thì chưa.
        assert!(cleanup_stale_as(&tmp.0, &me(), SystemTime::now()).is_empty());
        assert!(!other_path.exists());
        assert!(fresh.exists());
        // Quá 10 phút nhưng chủ khác: vẫn không dọn thư mục không `.lock`.
        let later = SystemTime::now() + NO_LOCK_GRACE + Duration::from_secs(1);
        assert!(cleanup_stale_as(&tmp.0, OTHER_SID, later).is_empty());
        assert!(fresh.exists());
        // Quá 10 phút, đúng chủ: dọn cả thư mục không `.lock`.
        assert!(cleanup_stale_as(&tmp.0, &me(), later).is_empty());
        assert!(!fresh.exists());
        assert_eq!(fs::read(outside.0.join("keep.txt")).unwrap(), b"keep");
        assert!(tmp.0.join("tos-wv-keep").exists() && tmp.0.join("unrelated").exists());
    }

    #[test]
    fn missing_temp_is_reported() {
        let tmp = TempDir::new("tos-test-wv").unwrap();
        let errors = cleanup_stale_as(&tmp.0.join("missing"), &me(), SystemTime::now());
        assert_eq!(errors.len(), 1, "{errors:?}");
    }
}
