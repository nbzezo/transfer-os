//! Known folder của **tiến trình gọi** (token hiện tại), cho bên không được có `unsafe` (GUI): gốc `ApplyContext.roots` của
//! mục user áp trong phiên user đích (ADR 0014 mục 9, "`roots` của mục user áp trong phiên GUI").
//!
//! Luôn qua `SHGetKnownFolderPath` (cờ mặc định), không đọc biến môi trường (`ProgramFiles`, `USERPROFILE`... user đặt
//! được biến đè). Lỗi → `Err`; bên gọi không có mặc định (fail-closed).

use std::ffi::c_void;
use std::path::PathBuf;

use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86,
    KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::GUID;

use crate::{Ctx, Result, WinError};

/// Thư mục tra được. Ứng với các gốc `PathRoot` trừ `Drive` (ổ dữ liệu không phải known folder).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KnownFolder {
    ProgramFiles,
    ProgramFilesX86,
    ProgramData,
    /// Hồ sơ của user của tiến trình gọi (`C:\Users\<tên>`).
    Profile,
}

impl KnownFolder {
    fn id(self) -> &'static GUID {
        match self {
            Self::ProgramFiles => &FOLDERID_ProgramFiles,
            Self::ProgramFilesX86 => &FOLDERID_ProgramFilesX86,
            Self::ProgramData => &FOLDERID_ProgramData,
            Self::Profile => &FOLDERID_Profile,
        }
    }
}

/// Đường dẫn của `folder` theo token của tiến trình gọi.
pub fn known_folder(folder: KnownFolder) -> Result<PathBuf> {
    // SAFETY: the id is a static GUID; a null token means the current process token. On success the shell returns a
    // CoTaskMemAlloc'ed NUL-terminated string.
    let p = unsafe { SHGetKnownFolderPath(folder.id(), KF_FLAG_DEFAULT, None) }
        .ctx(format!("SHGetKnownFolderPath({folder:?})"))?;
    // SAFETY: `p` is a valid NUL-terminated wide string returned by the API above.
    let s = unsafe { p.to_string() };
    // SAFETY: `p` was allocated by the shell with CoTaskMemAlloc; freed once, not used afterwards.
    unsafe { CoTaskMemFree(Some(p.0 as *const c_void)) };
    s.map(PathBuf::from)
        .map_err(|_| WinError::Invalid(format!("đường dẫn {folder:?} không hợp lệ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mỗi thư mục tra được là đường dẫn tuyệt đối; `ProgramData` trùng hàm của gốc dữ liệu.
    #[test]
    fn every_folder_is_absolute_and_program_data_matches_data_root() {
        for f in [
            KnownFolder::ProgramFiles,
            KnownFolder::ProgramFilesX86,
            KnownFolder::ProgramData,
            KnownFolder::Profile,
        ] {
            let p = known_folder(f).unwrap();
            assert!(p.is_absolute(), "{f:?}: {}", p.display());
        }
        assert_eq!(
            known_folder(KnownFolder::ProgramData).unwrap(),
            crate::data_root::program_data_dir().unwrap()
        );
    }
}
