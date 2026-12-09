//! P4-12: cảnh báo file OneDrive chưa tải lên. OneDrive bị bỏ qua khi chuyển (P2-14, chỉ nhắc
//! đăng nhập trên máy mới), nên file chưa lên đám mây sẽ không có trên máy mới.
//!
//! Chỉ đọc: liệt kê thư mục bằng `FindFirstFileExW`, quyết định bằng thuộc tính file, reparse
//! tag và Cloud Files API (`CfGetPlaceholderStateFromAttributeTag`, `CfGetPlaceholderInfo`), không
//! đọc dữ liệu file nên không kích tải. Không đi theo junction/symlink/điểm gắn; không liệt kê thư
//! mục đám mây chưa có danh sách con trên máy (liệt kê sẽ kích tải). Có giới hạn số mục và thời gian.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tos_model::UserProfile;
use windows::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE};
use windows::Win32::Storage::CloudFilters::{
    CF_IN_SYNC_STATE_IN_SYNC, CF_PLACEHOLDER_BASIC_INFO, CF_PLACEHOLDER_INFO_BASIC,
    CF_PLACEHOLDER_STATE, CF_PLACEHOLDER_STATE_IN_SYNC, CF_PLACEHOLDER_STATE_PARTIAL,
    CF_PLACEHOLDER_STATE_PLACEHOLDER, CF_PLACEHOLDER_STATE_SYNC_ROOT, CF_SYNC_ROOT_BASIC_INFO,
    CF_SYNC_ROOT_INFO_BASIC, CfGetPlaceholderInfo, CfGetPlaceholderStateFromAttributeTag,
    CfGetSyncRootInfoByPath,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES, FIND_FIRST_EX_LARGE_FETCH, FindClose,
    FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, WIN32_FIND_DATAW,
};
use windows::core::{HSTRING, PCWSTR};

use crate::profile::UserHive;
use crate::settings::cloud::{CloudFolder, CloudProvider, detect_cloud_folders};
use crate::walk::{OPEN_FLAGS, SHARE_ALL};
use crate::{Result, WinError, verbatim};

/// Giới hạn một lượt duyệt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanLimits {
    /// Số mục (file + thư mục) tối đa được xem.
    pub max_entries: u64,
    /// Thời gian tối đa.
    pub max_time: Duration,
    /// Số tên file mẫu tối đa trong kết quả.
    pub max_samples: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_entries: 200_000,
            max_time: Duration::from_secs(20),
            max_samples: 5,
        }
    }
}

/// Vì sao dừng trước khi duyệt hết.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStop {
    EntryLimit,
    TimeLimit,
}

/// Tóm tắt file chưa tải lên trong một thư mục OneDrive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingUploads {
    /// Số file chưa đồng bộ (chưa lên đám mây hoặc có thay đổi chưa tải lên).
    pub files: u64,
    /// Tổng kích thước các file đó.
    pub bytes: u64,
    /// Vài file mẫu, đường dẫn tương đối so với gốc OneDrive (hiện cho người dùng, không ghi log).
    pub samples: Vec<String>,
    /// Số mục đã xem.
    pub scanned: u64,
    /// `None` = đã duyệt hết; có giá trị = con số trên là tối thiểu.
    pub stopped: Option<ScanStop>,
    /// Thư mục không liệt kê được (bị từ chối, biến mất giữa chừng).
    pub unreadable_dirs: u64,
}

/// File OneDrive không đồng bộ (bỏ qua để không báo nhầm): file hệ thống của Explorer, file
/// khóa tạm của Office/LibreOffice, file tạm.
fn ignored(name: &str) -> bool {
    let n = name.to_lowercase();
    matches!(n.as_str(), "desktop.ini" | "thumbs.db" | ".ds_store")
        || n.starts_with("~$")
        || n.starts_with(".~lock.")
        || n.ends_with(".tmp")
}

/// Thẻ reparse của Cloud Files (`IO_REPARSE_TAG_CLOUD`, `_CLOUD_1`..`_CLOUD_F`): placeholder
/// OneDrive, không phải liên kết.
fn is_cloud_tag(tag: u32) -> bool {
    tag & 0xFFFF_0FFF == 0x9000_001A
}

/// Reparse tag chỉ có nghĩa khi có thuộc tính reparse.
fn tag_of(fd: &WIN32_FIND_DATAW) -> u32 {
    if fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        fd.dwReserved0
    } else {
        0
    }
}

fn cf_state(attrs: u32, tag: u32) -> CF_PLACEHOLDER_STATE {
    // SAFETY: pure function of the two integers; no pointers.
    unsafe { CfGetPlaceholderStateFromAttributeTag(attrs, tag) }
}

/// Là liên kết (junction, symlink, điểm gắn...) chứ không phải placeholder đám mây.
fn is_link(fd: &WIN32_FIND_DATAW) -> bool {
    fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 && !is_cloud_tag(fd.dwReserved0)
}

/// Thư mục liệt kê được mà không kích tải: danh sách con đã có trên máy.
fn listing_is_local(fd: &WIN32_FIND_DATAW) -> bool {
    let attrs = fd.dwFileAttributes;
    attrs & (FILE_ATTRIBUTE_RECALL_ON_OPEN.0 | FILE_ATTRIBUTE_OFFLINE.0) == 0
        && cf_state(attrs, tag_of(fd)).0 & CF_PLACEHOLDER_STATE_PARTIAL.0 == 0
}

/// File chưa đồng bộ: chưa là placeholder (OneDrive chưa nhận) hoặc placeholder chưa in-sync.
/// Thuộc tính không đủ để kết luận thì hỏi `CfGetPlaceholderInfo` qua handle chỉ đọc thuộc tính.
fn is_pending(path: &Path, fd: &WIN32_FIND_DATAW) -> bool {
    let state = cf_state(fd.dwFileAttributes, tag_of(fd)).0;
    if state & CF_PLACEHOLDER_STATE_PLACEHOLDER.0 == 0 {
        return true;
    }
    if state & CF_PLACEHOLDER_STATE_IN_SYNC.0 != 0 {
        return false;
    }
    // Không mở được (đang bị giữ, thường là đang tải lên) thì tính là chưa đồng bộ.
    in_sync_by_handle(path) != Some(true)
}

fn in_sync_by_handle(path: &Path) -> Option<bool> {
    // FILE_FLAG_OPEN_REPARSE_POINT: mở chính placeholder, không kích tải dữ liệu.
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_ALL)
        .custom_flags(OPEN_FLAGS)
        .open(path)
        .ok()?;
    // Phần cố định + FileIdentity tối đa 4 KiB (CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH).
    let mut buf = [0u64; 520];
    let len = std::mem::size_of_val(&buf) as u32;
    // SAFETY: `f` is an open handle alive for the call; `buf` is 8-byte aligned and `len`
    // bytes long, enough for CF_PLACEHOLDER_BASIC_INFO plus the largest identity.
    unsafe {
        CfGetPlaceholderInfo(
            HANDLE(f.as_raw_handle()),
            CF_PLACEHOLDER_INFO_BASIC,
            buf.as_mut_ptr().cast(),
            len,
            None,
        )
    }
    .ok()?;
    // SAFETY: the call above filled the fixed part; `buf` is aligned for the struct.
    let info = unsafe { &*buf.as_ptr().cast::<CF_PLACEHOLDER_BASIC_INFO>() };
    Some(info.InSyncState == CF_IN_SYNC_STATE_IN_SYNC)
}

/// Liệt kê một thư mục (`dir\*`), không theo liên kết; drop = `FindClose`.
struct Find {
    handle: Option<HANDLE>,
    first: Option<WIN32_FIND_DATAW>,
    /// `FindNextFileW` dừng vì lỗi thật (không phải `ERROR_NO_MORE_FILES`): danh sách thiếu.
    failed: bool,
}

impl Find {
    fn open(pattern: &Path) -> Result<Self> {
        let mut fd = WIN32_FIND_DATAW::default();
        // SAFETY: HSTRING is NUL-terminated and alive; `fd` is a valid out-struct.
        let handle = unsafe {
            FindFirstFileExW(
                &HSTRING::from(pattern.as_os_str()),
                FindExInfoBasic,
                (&mut fd as *mut WIN32_FIND_DATAW).cast(),
                FindExSearchNameMatch,
                None,
                FIND_FIRST_EX_LARGE_FETCH,
            )
        }
        .map_err(|source| WinError::Api {
            what: format!("liệt kê {}", pattern.display()),
            source,
        })?;
        Ok(Self {
            handle: Some(handle),
            first: Some(fd),
            failed: false,
        })
    }
}

impl Iterator for Find {
    type Item = WIN32_FIND_DATAW;

    fn next(&mut self) -> Option<WIN32_FIND_DATAW> {
        if let Some(fd) = self.first.take() {
            return Some(fd);
        }
        let handle = self.handle?;
        if self.failed {
            return None;
        }
        let mut fd = WIN32_FIND_DATAW::default();
        // SAFETY: `handle` is an open find handle; `fd` is a valid out-struct.
        match unsafe { FindNextFileW(handle, &mut fd) } {
            Ok(()) => Some(fd),
            Err(e) => {
                self.failed = e.code() != ERROR_NO_MORE_FILES.to_hresult();
                None
            }
        }
    }
}

impl Drop for Find {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            // SAFETY: closes the handle FindFirstFileExW returned, once.
            let _ = unsafe { FindClose(h) };
        }
    }
}

fn name_of(fd: &WIN32_FIND_DATAW) -> OsString {
    let len = fd
        .cFileName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fd.cFileName.len());
    OsString::from_wide(&fd.cFileName[..len])
}

/// Mục của chính `path` (không liệt kê bên trong).
fn stat(path: &Path) -> Result<WIN32_FIND_DATAW> {
    Find::open(path)?
        .next()
        .ok_or_else(|| WinError::Invalid(format!("không đọc được {}", path.display())))
}

/// `root` nằm trong thư mục đồng bộ đám mây đã đăng ký (Cloud Files).
fn is_sync_root(root: &Path, fd: &WIN32_FIND_DATAW) -> bool {
    if cf_state(fd.dwFileAttributes, tag_of(fd)).0 & CF_PLACEHOLDER_STATE_SYNC_ROOT.0 != 0 {
        return true;
    }
    let mut info = CF_SYNC_ROOT_BASIC_INFO::default();
    let wide: Vec<u16> = root.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated and alive; `info` is a valid out-buffer of the given size.
    unsafe {
        CfGetSyncRootInfoByPath(
            PCWSTR(wide.as_ptr()),
            CF_SYNC_ROOT_INFO_BASIC,
            (&mut info as *mut CF_SYNC_ROOT_BASIC_INFO).cast(),
            std::mem::size_of::<CF_SYNC_ROOT_BASIC_INFO>() as u32,
            None,
        )
    }
    .is_ok()
}

/// File chưa tải lên trong thư mục OneDrive `root`. Lỗi nếu `root` là liên kết hoặc không nằm
/// trong thư mục đồng bộ đám mây (khi đó mọi file đều trông như "chưa đồng bộ").
/// Thư mục của user khác cần chạy quyền admin.
pub fn pending_uploads(root: &Path, limits: &ScanLimits) -> Result<PendingUploads> {
    let root = verbatim(root)?;
    let fd = stat(&root)?;
    if fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 || is_link(&fd) {
        return Err(WinError::Invalid(format!(
            "{} không phải thư mục OneDrive (là file hoặc liên kết)",
            root.display()
        )));
    }
    if !listing_is_local(&fd) {
        return Err(WinError::Invalid(format!(
            "{} chưa có danh sách file trên máy (chỉ có trên đám mây), không duyệt để tránh tải về",
            root.display()
        )));
    }
    if !is_sync_root(&root, &fd) {
        return Err(WinError::Invalid(format!(
            "{} không phải thư mục đồng bộ OneDrive",
            root.display()
        )));
    }
    Ok(scan(&root, limits, &is_pending))
}

/// Mỗi thư mục OneDrive (cá nhân, cơ quan) của `user` kèm kết quả duyệt; mỗi thư mục có giới
/// hạn riêng. `hive`: HKCU của user (xem `detect_cloud_folders`).
pub fn pending_uploads_for_user(
    user: &UserProfile,
    hive: Option<&UserHive>,
    limits: &ScanLimits,
) -> Vec<(CloudFolder, Result<PendingUploads>)> {
    detect_cloud_folders(user, hive)
        .into_iter()
        .filter(|f| {
            matches!(
                f.provider,
                CloudProvider::OneDrive | CloudProvider::OneDriveBusiness
            )
        })
        .filter_map(|f| {
            let path = PathBuf::from(f.path.as_deref()?);
            let r = pending_uploads(&path, limits);
            Some((f, r))
        })
        .collect()
}

/// Duyệt theo chiều sâu, không theo liên kết, không liệt kê thư mục chưa có danh sách con.
fn scan(
    root: &Path,
    limits: &ScanLimits,
    pending: &dyn Fn(&Path, &WIN32_FIND_DATAW) -> bool,
) -> PendingUploads {
    let deadline = Instant::now().checked_add(limits.max_time);
    let mut out = PendingUploads::default();
    let mut stack = vec![PathBuf::new()];
    let late = || deadline.is_some_and(|d| Instant::now() >= d);
    while let Some(rel) = stack.pop() {
        if late() {
            out.stopped = Some(ScanStop::TimeLimit);
            return out;
        }
        let Ok(mut find) = Find::open(&root.join(&rel).join("*")) else {
            out.unreadable_dirs += 1;
            continue;
        };
        for fd in find.by_ref() {
            let name = name_of(&fd);
            if name == "." || name == ".." {
                continue;
            }
            if late() {
                out.stopped = Some(ScanStop::TimeLimit);
                return out;
            }
            if out.scanned >= limits.max_entries {
                out.stopped = Some(ScanStop::EntryLimit);
                return out;
            }
            out.scanned += 1;
            if is_link(&fd) {
                continue;
            }
            let child = rel.join(&name);
            if fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
                if listing_is_local(&fd) {
                    stack.push(child);
                }
                continue;
            }
            if ignored(&name.to_string_lossy()) || !pending(&root.join(&child), &fd) {
                continue;
            }
            out.files += 1;
            out.bytes += (u64::from(fd.nFileSizeHigh) << 32) | u64::from(fd.nFileSizeLow);
            if out.samples.len() < limits.max_samples {
                out.samples.push(child.display().to_string());
            }
        }
        if find.failed {
            out.unreadable_dirs += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::walk::tests::{add_attributes, junction};
    use std::fs;

    /// Cây tạm: 6 file thường ở 2 cấp, file bỏ qua, thư mục OFFLINE (đám mây chưa có danh sách con), junction
    /// trỏ ra thư mục có file. Thư mục tạm không phải thư mục đồng bộ nên file thường đều
    /// "chưa đồng bộ" (chưa là placeholder).
    fn tree() -> (TempDir, TempDir) {
        let tmp = TempDir::new("tos-test-onedrive").unwrap();
        let outside = TempDir::new("tos-test-onedrive-out").unwrap();
        let d = &tmp.0;
        fs::create_dir_all(d.join(r"a\b")).unwrap();
        for (i, f) in [
            "1.txt",
            "2.txt",
            r"a\3.txt",
            r"a\4.txt",
            r"a\b\5.txt",
            r"a\b\6.txt",
        ]
        .iter()
        .enumerate()
        {
            fs::write(d.join(f), vec![b'x'; 10 * (i + 1)]).unwrap();
        }
        fs::write(d.join("desktop.ini"), "x").unwrap();
        fs::write(d.join(r"a\~$tai-lieu.docx"), "x").unwrap();
        fs::create_dir(d.join("cloud")).unwrap();
        fs::write(d.join(r"cloud\7.txt"), "x").unwrap();
        add_attributes(&d.join("cloud"), FILE_ATTRIBUTE_OFFLINE.0);
        fs::write(outside.0.join("ngoai.txt"), "x").unwrap();
        junction(&d.join("link"), &outside.0);
        (tmp, outside)
    }

    #[test]
    fn counts_pending_without_following_links_or_cloud_dirs() {
        let (tmp, _outside) = tree();
        let root = verbatim(&tmp.0).unwrap();
        let limits = ScanLimits {
            max_samples: 2,
            ..Default::default()
        };
        let r = scan(&root, &limits, &is_pending);
        assert_eq!(r.files, 6, "{r:?}");
        assert_eq!(r.bytes, 10 + 20 + 30 + 40 + 50 + 60);
        assert_eq!(r.samples.len(), 2);
        assert!(
            r.samples
                .iter()
                .all(|s| !s.contains("ngoai") && !s.contains('7'))
        );
        assert_eq!(r.stopped, None);
        // 6 file + 2 bỏ qua + a, a\b, cloud, link.
        assert_eq!(r.scanned, 12);
        assert_eq!(r.unreadable_dirs, 0);
    }

    #[test]
    fn stops_at_entry_and_time_limits() {
        let (tmp, _outside) = tree();
        let root = verbatim(&tmp.0).unwrap();
        let r = scan(
            &root,
            &ScanLimits {
                max_entries: 4,
                ..Default::default()
            },
            &is_pending,
        );
        assert_eq!((r.scanned, r.stopped), (4, Some(ScanStop::EntryLimit)));
        // Đúng bằng số mục thì không tính là dừng sớm.
        let r = scan(
            &root,
            &ScanLimits {
                max_entries: 12,
                ..Default::default()
            },
            &is_pending,
        );
        assert_eq!((r.scanned, r.stopped), (12, None));
        let r = scan(
            &root,
            &ScanLimits {
                max_time: Duration::ZERO,
                ..Default::default()
            },
            &is_pending,
        );
        assert_eq!((r.scanned, r.stopped), (0, Some(ScanStop::TimeLimit)));
    }

    #[test]
    fn refuses_links_and_non_sync_roots() {
        let (tmp, _outside) = tree();
        let err = pending_uploads(&tmp.0.join("link"), &ScanLimits::default()).unwrap_err();
        assert!(err.to_string().contains("liên kết"), "{err}");
        let err = pending_uploads(&tmp.0, &ScanLimits::default()).unwrap_err();
        assert!(
            err.to_string().contains("không phải thư mục đồng bộ"),
            "{err}"
        );
        // Gốc chưa có danh sách con trên máy: không liệt kê (sẽ kích tải).
        let err = pending_uploads(&tmp.0.join("cloud"), &ScanLimits::default()).unwrap_err();
        assert!(err.to_string().contains("chưa có danh sách file"), "{err}");
    }

    #[test]
    fn classifies_tags_and_names() {
        assert!(
            is_cloud_tag(0x9000_001A) && is_cloud_tag(0x9000_F01A) && is_cloud_tag(0x9000_101A)
        );
        // Junction, symlink, WCI, OneDrive cũ (IO_REPARSE_TAG_ONEDRIVE).
        for tag in [0xA000_0003, 0xA000_000C, 0x8000_0018, 0x8000_0021] {
            assert!(!is_cloud_tag(tag), "{tag:#x}");
        }
        for n in [
            "desktop.ini",
            "Thumbs.db",
            "~$bao-cao.xlsx",
            ".~lock.a.odt#",
            "x.TMP",
        ] {
            assert!(ignored(n), "{n}");
        }
        for n in ["bao-cao.xlsx", "tmp.txt", "a~$b.docx"] {
            assert!(!ignored(n), "{n}");
        }
    }

    /// Chờ thử máy thật: thư mục OneDrive của user đang chạy (nếu có), chỉ in tóm tắt.
    /// Chạy: `cargo test -p tos-win -- --ignored --nocapture real_onedrive`
    #[test]
    #[ignore = "cần OneDrive thật đã đăng nhập"]
    fn real_onedrive_summary() {
        let root = std::env::var_os("OneDrive").expect("biến OneDrive không có");
        let r = pending_uploads(Path::new(&root), &ScanLimits::default()).unwrap();
        println!(
            "chưa tải lên: {} file, {} byte, đã xem {}, dừng {:?}, mẫu {:?}",
            r.files, r.bytes, r.scanned, r.stopped, r.samples
        );
    }
}
