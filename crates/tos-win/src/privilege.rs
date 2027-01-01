//! Quyền admin và đặc quyền token (Phụ lục A.1).

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, ImpersonateSelf, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SecurityImpersonation, TOKEN_ACCESS_MASK,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES,
    TOKEN_QUERY, TokenElevation,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};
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
    enable_on(
        &process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?,
        names,
    )
}

/// Chạy `f` với `names` bật **chỉ trên token của luồng này** (bản sao token tiến trình, bỏ khi xong, kể cả khi lỗi hay
/// panic); token tiến trình không đổi. Dùng khi máy nguồn cần SeRestore cho đúng một lời gọi (nạp, gỡ bản chép hive;
/// ADR 0018 mục 4). Không gọi khi luồng đang mạo danh user khác: danh tính đó bị thay.
pub(crate) fn with_thread_privileges<T>(
    names: &[&str],
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    // SAFETY: gives only the calling thread a copy of the process token; undone by `_revert`.
    unsafe { ImpersonateSelf(SecurityImpersonation) }.ctx("ImpersonateSelf")?;
    let _revert = crate::access::RevertGuard;
    let mut token = HANDLE::default();
    // SAFETY: pseudo-handle of the current thread; `token` is a valid out-pointer.
    unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            true,
            &mut token,
        )
    }
    .ctx("OpenThreadToken")?;
    // SAFETY: OpenThreadToken succeeded, so `token` is an open handle we now own.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    enable_on(&token, names)?;
    f()
}

/// Bật `names` trên `token` (mở với `TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY`).
fn enable_on(token: &OwnedHandle, names: &[&str]) -> Result<()> {
    set_on(token, names, SE_PRIVILEGE_ENABLED)
}

fn set_on(
    token: &OwnedHandle,
    names: &[&str],
    attributes: TOKEN_PRIVILEGES_ATTRIBUTES,
) -> Result<()> {
    for name in names {
        let mut luid = LUID::default();
        // SAFETY: `name` is a NUL-terminated HSTRING alive for the call; `luid` is an out-pointer.
        unsafe { LookupPrivilegeValueW(None, &HSTRING::from(*name), &mut luid) }
            .ctx(format!("LookupPrivilegeValueW({name})"))?;
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: attributes,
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
pub(crate) mod tests {
    use super::*;

    /// Tắt `names` trên token tiến trình (test chạy một luồng), để chứng minh mã chỉ cần quyền ở token luồng.
    pub(crate) fn disable_on_process(names: &[&str]) {
        let token = process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY).unwrap();
        set_on(&token, names, TOKEN_PRIVILEGES_ATTRIBUTES(0)).unwrap();
        assert!(names.iter().all(|n| !enabled(&token, n)));
    }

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

    /// Quyền `name` đang bật trên `token`?
    fn enabled(token: &OwnedHandle, name: &str) -> bool {
        let mut luid = LUID::default();
        // SAFETY: NUL-terminated HSTRING alive for the call; `luid` is an out-pointer.
        unsafe { LookupPrivilegeValueW(None, &HSTRING::from(name), &mut luid) }.unwrap();
        let mut set = windows::Win32::Security::PRIVILEGE_SET {
            PrivilegeCount: 1,
            Control: 1, // PRIVILEGE_SET_ALL_NECESSARY
            Privilege: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut held = windows::core::BOOL(0);
        // SAFETY: token open with TOKEN_QUERY; both pointers are valid locals.
        unsafe {
            windows::Win32::Security::PrivilegeCheck(
                HANDLE(token.as_raw_handle()),
                &mut set,
                &mut held,
            )
        }
        .unwrap();
        held.as_bool()
    }

    /// SeRestore bật cho luồng trong `f` mà token tiến trình không đổi; hết `f` luồng thôi mạo danh, kể cả khi `f` lỗi.
    /// Không elevated → `PrivilegeNotHeld`, `f` không chạy. Quyền chọn để kiểm không được test nào khác bật.
    #[test]
    fn thread_privileges_leave_the_process_token_alone() {
        const NAME: &str = "SeTakeOwnershipPrivilege";
        let thread_token = || {
            let mut h = HANDLE::default();
            // SAFETY: pseudo-handle of the current thread; `h` is a valid out-pointer.
            unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut h) }
                .ok()
                // SAFETY: the handle was just opened and is owned here.
                .map(|()| unsafe { OwnedHandle::from_raw_handle(h.0) })
        };
        let process = || enabled(&process_token(TOKEN_QUERY).unwrap(), NAME);
        let before = process();
        let mut ran = false;
        let r = with_thread_privileges(&[NAME], || {
            ran = true;
            assert!(enabled(&thread_token().unwrap(), NAME));
            assert_eq!(process(), before, "token tiến trình không đổi");
            Err::<(), _>(WinError::Invalid("lỗi của f".into()))
        });
        assert_eq!(ran, is_elevated().unwrap());
        match r {
            Err(WinError::Invalid(m)) if ran => assert_eq!(m, "lỗi của f"),
            Err(WinError::PrivilegeNotHeld(n)) if !ran => assert_eq!(n, NAME),
            other => panic!("{other:?}"),
        }
        assert!(thread_token().is_none(), "luồng đã thôi mạo danh");
        assert_eq!(process(), before);
    }
}
