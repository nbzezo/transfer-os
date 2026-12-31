//! Lớp bọc API Windows: VSS, registry, ACL, profile, service, task, cài đặt hệ thống. Làn W.
//!
//! - [`profile`]: liệt kê user, hồ sơ và Known Folders (P1-1).
//! - [`walk`]: duyệt file một gốc ra `FileItem`/`DirItem` (P1-2).
//! - [`backup`], [`privilege`], [`vss`]: đọc/ghi giữ metadata, đặc quyền, bản chụp VSS (P1-3;
//!   dự phòng WMI, journal ShadowID, tiến độ từng bước: P4-12).
//! - [`system`] (thông tin máy, chống ngủ), [`disk`] (ổ, bus USB), [`net`] (card mạng),
//!   [`firewall`] (luật tạm cho cổng nhận): phần nối cho `tos-cli` (P1-11).
//! - [`pipe`]: named pipe GUI ↔ agent, khởi động agent qua UAC (ADR 0003, R-P3-3).
//! - [`nofollow`]: mở file/thư mục từng cấp từ một gốc, không đi qua liên kết (R-P1-14).
//! - [`locks`]: tiến trình đang giữ file (Restart Manager, ADR 0009).
//! - [`launch`]: chạy thử exe chính của app chép nguyên khối trong Job Object (P5-6, ADR 0014 mục 9).
//! - [`settings`]: cài đặt hệ thống, mỗi loại một cặp Collector/Applier (Phase 2).
//! - [`access`]: token user ở đầu kia pipe, kiểm quyền đọc thay user (ADR 0010 mục 4).
//! - [`regkey`]: thu/áp/hoàn tác khóa registry của ứng dụng (P4-3 phần W).
//! - [`staging`]: file tạm cho mục cài đặt phiên user, tạo/xóa bằng handle (ADR 0010 mục 6).
//! - [`onedrive`]: file OneDrive chưa tải lên, để cảnh báo trước khi chuyển (P4-12).
//! - [`take_env_var_at_startup`], [`child_command`]: mật khẩu gói qua biến môi trường, lấy rồi xóa lúc
//!   khởi động, không truyền sang tiến trình con (ADR 0015 mục 7).
//! - [`read_console_password`]: hỏi mật khẩu gói trên cửa sổ lệnh, không hiện chữ (ADR 0017 mục 5).

// Chỉ có trên Windows: mọi module và các item ở gốc (`WinError::Api`, `Ctx`, `LocalMem`, ...) dùng crate `windows`, mà
// `windows` chỉ khai cho đích Windows (Cargo.toml). Ngoài Windows crate rỗng, để workspace kiểm được trên Linux.
#![cfg(windows)]
// Test được gọi `Command::new` (clippy.toml `disallowed-methods`); bản lib không cfg(test) vẫn bị `clippy --all-targets` kiểm.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

// VSS từ chối requester WOW64 (ADR 0002, gotcha 5).
#[cfg(target_pointer_width = "32")]
compile_error!("tos-win chỉ build 64-bit (x86_64/aarch64): VSS từ chối tiến trình 32-bit.");

pub mod access;
pub mod apps;
pub mod backup;
mod console;
pub mod data_root;
pub mod disk;
pub mod firewall;
mod hive_copy;
pub mod known_folder;
pub mod launch;
pub mod locks;
pub mod logfile;
pub mod net;
pub mod nofollow;
pub mod onedrive;
pub mod pipe;
pub mod privilege;
pub mod profile;
pub mod regkey;
mod secret_env;
pub mod settings;
pub mod staging;
pub mod system;
pub mod user_backup;
pub mod vss;
pub mod walk;
#[cfg(feature = "webview2")]
pub mod webview2;
pub mod webview_data;
pub mod winget;
mod wlan;

#[cfg(test)]
mod name_tests;

use std::path::{Component, Path, PathBuf, Prefix};

pub use console::read_console_password;
pub use secret_env::{PACKAGE_PASSWORD_ENV, child_command, take_env_var_at_startup};

#[derive(Debug, thiserror::Error)]
pub enum WinError {
    #[error("{what}: {source}")]
    Api {
        what: String,
        #[source]
        source: windows::core::Error,
    },
    #[error("{what}: {source}")]
    Io {
        what: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cần chạy quyền Administrator (tài khoản chưa có {0})")]
    PrivilegeNotHeld(String),
    #[error("{0}")]
    Invalid(String),
    #[error("bản chụp ổ đĩa (VSS): {0}")]
    Vss(String),
    #[error(
        "Bạn đã chọn \"Không\" ở hộp thoại UAC. Transfer OS cần quyền quản trị để chạy phần xử lý nền; hãy chạy lại và chọn \"Có\"."
    )]
    UacCancelled,
    /// Gốc dữ liệu `%ProgramData%\TransferOS` hay một mục con có sẵn không đạt mẫu chỉ admin (CP-7,
    /// [`data_root`]): không dùng, không sửa, không xóa. Câu cố định, không đường dẫn.
    #[error("{}", tos_model::DATA_DIR_UNTRUSTED)]
    DataDirUntrusted,
    /// Tạo/mở gốc dữ liệu mà token không phải admin (bản phát hành, CP-7): không dựng mẫu do user sở hữu.
    #[error(
        "cần chạy quyền Administrator: thư mục dữ liệu của Transfer OS chỉ được tạo bằng quyền quản trị"
    )]
    NotElevated,
}

pub type Result<T> = std::result::Result<T, WinError>;

impl From<WinError> for tos_model::ModelError {
    fn from(e: WinError) -> Self {
        match e {
            WinError::Io { what, source } => Self::Io(std::io::Error::new(
                source.kind(),
                format!("{what}: {source}"),
            )),
            WinError::DataDirUntrusted => Self::DataDirUntrusted,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Gắn ngữ cảnh (việc đang làm, đường dẫn) vào lỗi.
pub(crate) trait Ctx<T> {
    fn ctx(self, what: impl Into<String>) -> Result<T>;
}

impl<T> Ctx<T> for windows::core::Result<T> {
    fn ctx(self, what: impl Into<String>) -> Result<T> {
        self.map_err(|source| WinError::Api {
            what: what.into(),
            source,
        })
    }
}

impl<T> Ctx<T> for std::io::Result<T> {
    fn ctx(self, what: impl Into<String>) -> Result<T> {
        self.map_err(|source| WinError::Io {
            what: what.into(),
            source,
        })
    }
}

/// Bộ nhớ Windows cấp bằng `LocalAlloc` (SID, SD, chuỗi SDDL): `LocalFree` khi drop.
pub(crate) struct LocalMem(pub *mut std::ffi::c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer came from an API documented to allocate with LocalAlloc; freed once.
            unsafe {
                windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                    self.0,
                )))
            };
        }
    }
}

/// Thư mục tạm riêng cho test, xóa khi drop. Bản chép hive dùng `hive_copy` (ADR 0018 mục 4).
#[cfg(test)]
pub(crate) struct TempDir(pub PathBuf);

#[cfg(test)]
impl TempDir {
    pub(crate) fn new(prefix: &str) -> Result<Self> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        std::fs::create_dir(&path).ctx(format!("tạo {}", path.display()))?;
        Ok(Self(path))
    }
}

#[cfg(test)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Điểm gắn (có `\` cuối) của volume chứa `abs` (đường dẫn tuyệt đối), ví dụ `C:\` hoặc
/// thư mục gắn ổ `D:\mnt\vol\`.
pub(crate) fn volume_path_name(abs: &Path) -> Result<String> {
    let mut mount = [0u16; 1024];
    // SAFETY: HSTRING is NUL-terminated and alive; the wrapper passes the output slice length.
    unsafe {
        windows::Win32::Storage::FileSystem::GetVolumePathNameW(
            &windows::core::HSTRING::from(abs.as_os_str()),
            &mut mount,
        )
    }
    .ctx(format!("GetVolumePathNameW({})", abs.display()))?;
    let len = mount.iter().position(|&c| c == 0).unwrap_or(mount.len());
    Ok(String::from_utf16_lossy(&mount[..len]))
}

/// Điểm gắn volume của `path`, dạng `\\?\` có `\` cuối. Trong bản chụp VSS
/// (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\…`) là thư mục gốc của bản chụp.
pub(crate) fn volume_mount(path: &Path) -> Result<PathBuf> {
    const GLOBALROOT: &str = r"\\?\GLOBALROOT\Device\";
    let v = verbatim(path)?;
    let s = v.to_string_lossy();
    if let Some(rest) = s
        .get(..GLOBALROOT.len())
        .filter(|head| head.eq_ignore_ascii_case(GLOBALROOT))
        .map(|_| &s[GLOBALROOT.len()..])
    {
        let device = rest.split('\\').next().unwrap_or(rest);
        return Ok(PathBuf::from(format!(r"{GLOBALROOT}{device}\")));
    }
    let abs = std::path::absolute(path).ctx(format!("đường dẫn {}", path.display()))?;
    verbatim(Path::new(&volume_path_name(&abs)?))
}

/// Đường dẫn tuyệt đối dạng `\\?\` (bỏ giới hạn 260 ký tự, không chuẩn hóa tên).
/// `\\server\share` → `\\?\UNC\server\share`; đường dẫn đã là `\\?\`/`\\.\` giữ nguyên.
pub fn verbatim(path: &Path) -> Result<PathBuf> {
    let abs = std::path::absolute(path).ctx(format!("đường dẫn {}", path.display()))?;
    let Some(Component::Prefix(prefix)) = abs.components().next() else {
        return Err(WinError::Invalid(format!(
            "đường dẫn không có ổ đĩa: {}",
            abs.display()
        )));
    };
    let s = abs.as_os_str().to_str().ok_or_else(|| {
        WinError::Invalid(format!("đường dẫn không phải Unicode: {}", abs.display()))
    })?;
    Ok(match prefix.kind() {
        Prefix::UNC(..) => PathBuf::from(format!(r"\\?\UNC\{}", &s[2..])),
        Prefix::Disk(_) => PathBuf::from(format!(r"\\?\{s}")),
        Prefix::Verbatim(_) | Prefix::VerbatimUNC(..) | Prefix::VerbatimDisk(_) => abs,
        Prefix::DeviceNS(_) => abs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbatim_forms() {
        let v = |s: &str| verbatim(Path::new(s)).unwrap();
        assert_eq!(v(r"C:\a\..\b"), PathBuf::from(r"\\?\C:\b"));
        assert_eq!(v(r"\\srv\share\x"), PathBuf::from(r"\\?\UNC\srv\share\x"));
        assert_eq!(v(r"\\?\C:\a"), PathBuf::from(r"\\?\C:\a"));
        let shadow = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users";
        assert_eq!(v(shadow), PathBuf::from(shadow));
    }
}
