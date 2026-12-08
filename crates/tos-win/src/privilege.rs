//! Quyền admin và đặc quyền token (Phụ lục A.1).

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_PRIVILEGE_ENABLED, TOKEN_ACCESS_MASK, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::HSTRING;

use crate::{Ctx, Result, WinError};

/// Đọc mọi file bất kể ACL (mở với `FILE_FLAG_BACKUP_SEMANTICS`), nạp hive.
pub const BACKUP: &str = "SeBackupPrivilege";
/// Ghi mọi file, đặt chủ sở hữu bất kỳ.
pub const RESTORE: &str = "SeRestorePrivilege";

pub(crate) fn process_token(access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle> {
    let mut token = HANDLE::default();
    // SAFETY: pseudo-handle of the current process; `token` is a valid out-pointer.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) }.ctx("OpenProcessToken")?;
    // SAFETY: OpenProcessToken succeeded, so `token` is an open handle we now own.
    Ok(unsafe { OwnedHandle::from_raw_handle(token.0) })
}

/// Tiến trình đang chạy quyền Administrator (đã qua UAC)?
pub fn is_elevated() -> Result<bool> {
    let token = process_token(TOKEN_QUERY)?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0;
    // SAFETY: buffer is a TOKEN_ELEVATION of the size passed; handle is open.
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    }
    .ctx("GetTokenInformation(TokenElevation)")?;
    Ok(elevation.TokenIsElevated != 0)
}

/// Bật các đặc quyền có sẵn nhưng đang tắt trong token. Tài khoản không có quyền đó
/// (chưa chạy admin) → `WinError::PrivilegeNotHeld`.
pub fn enable_privileges(names: &[&str]) -> Result<()> {
    let token = process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    for name in names {
        let mut luid = LUID::default();
        // SAFETY: `name` is a NUL-terminated HSTRING alive for the call; `luid` is an out-pointer.
        unsafe { LookupPrivilegeValueW(None, &HSTRING::from(*name), &mut luid) }
            .ctx(format!("LookupPrivilegeValueW({name})"))?;
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `state` is a valid TOKEN_PRIVILEGES with one entry; handle is open.
        unsafe {
            AdjustTokenPrivileges(
                HANDLE(token.as_raw_handle()),
                false,
                Some(&state),
                0,
                None,
                None,
            )
        }
        .ctx(format!("AdjustTokenPrivileges({name})"))?;
        // AdjustTokenPrivileges succeeds even when the account lacks the privilege.
        // SAFETY: reads this thread's last-error value, set by the call just above.
        if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
            return Err(WinError::PrivilegeNotHeld((*name).to_string()));
        }
    }
    Ok(())
}

/// Máy nguồn (chỉ đọc): bật riêng `SeBackupPrivilege` — đọc file/hive của user khác, đọc bản chụp.
/// Không bật SeRestore ở phía nguồn để lỡ có lệnh ghi cũng không vượt được ACL.
pub fn enable_backup() -> Result<()> {
    enable_privileges(&[BACKUP])
}

/// Máy đích: `SeBackupPrivilege` + `SeRestorePrivilege` (ghi file của user khác, đặt chủ sở hữu bất kỳ).
pub fn enable_backup_restore() -> Result<()> {
    enable_privileges(&[BACKUP, RESTORE])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_privilege_matches_elevation() {
        let elevated = is_elevated().unwrap();
        match enable_privileges(&[BACKUP]) {
            Ok(()) => assert!(elevated, "chưa elevated mà bật được SeBackupPrivilege"),
            Err(WinError::PrivilegeNotHeld(name)) => {
                assert!(!elevated);
                assert_eq!(name, BACKUP);
            }
            Err(e) => panic!("{e}"),
        }
    }
}
