//! Token của user ở đầu kia pipe và kiểm quyền đọc thay user (ADR 0010 mục 4).
//!
//! Agent đọc file nguồn bằng quyền admin + `SeBackupPrivilege`, nên một collector phiên user có
//! thể khai `source` là file chỉ admin đọc được để mượn agent lấy hộ. Làn C chặn bằng hai bước:
//! 1. [`pipe_client_token`]: lấy token của chính tiến trình GUI qua kết nối pipe, kiểm SID bằng SID
//!    user của task, giữ bản sao mạo danh mức Identification (chỉ dùng để kiểm quyền, không
//!    dùng để mở gì).
//! 2. [`can_read`]: với file nguồn đã mở **trong bản chụp**, đọc security descriptor từ chính
//!    handle đó rồi `AccessCheck` cho `FILE_READ_DATA` với token ở bước 1.

use std::fmt;
use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use tos_model::Sid;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{
    AccessCheck, DACL_SECURITY_INFORMATION, DuplicateTokenEx, GENERIC_MAPPING,
    GROUP_SECURITY_INFORMATION, MapGenericMask, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    RevertToSelf, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_QUERY, TokenImpersonation,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_DATA,
};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows::core::BOOL;

use crate::pipe::Pipe;
use crate::{Ctx, LocalMem, Result, WinError};

/// Token mạo danh mức Identification của một user: chỉ dùng cho `AccessCheck`, không mạo danh
/// để mở đối tượng. `Debug` không in gì về token.
pub struct UserToken(OwnedHandle);

impl fmt::Debug for UserToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserToken(..)")
    }
}

impl UserToken {
    /// Token của chính tiến trình này (test, hoặc agent kiểm với quyền của mình).
    pub fn current_process() -> Result<Self> {
        let process = crate::privilege::process_token(TOKEN_QUERY | TOKEN_DUPLICATE)?;
        duplicate_for_check(&process)
    }

    /// SID user của token, dạng `S-1-…`.
    pub fn sid(&self) -> Result<String> {
        crate::profile::token_user_sid(&self.0)
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
}

/// Bản sao `TokenImpersonation` mức `SecurityIdentification`, quyền `TOKEN_QUERY` (đủ cho
/// `AccessCheck` và đọc SID). `token` mở với `TOKEN_DUPLICATE`.
fn duplicate_for_check(token: &OwnedHandle) -> Result<UserToken> {
    let mut dup = HANDLE::default();
    // SAFETY: `token` is open with TOKEN_DUPLICATE; `dup` is a valid out-pointer.
    unsafe {
        DuplicateTokenEx(
            HANDLE(token.as_raw_handle()),
            TOKEN_QUERY,
            None,
            SecurityIdentification,
            TokenImpersonation,
            &mut dup,
        )
    }
    .ctx("DuplicateTokenEx")?;
    // SAFETY: DuplicateTokenEx succeeded, so `dup` is an open handle we now own.
    Ok(UserToken(unsafe { OwnedHandle::from_raw_handle(dup.0) }))
}

/// Thôi mạo danh khi ra khỏi phạm vi, kể cả khi lỗi hay panic. Không thôi được thì luồng sẽ chạy
/// tiếp dưới danh tính của user: dừng cả tiến trình thay vì làm tiếp.
pub(crate) struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: no arguments; reverts only the calling thread's impersonation (a no-op when the
        // thread is not impersonating).
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    }
}

/// Token của tiến trình ở đầu kia `pipe` (GUI), kiểm SID bằng `expected` (user của task).
///
/// `ImpersonateNamedPipeClient` → `OpenThreadToken` (`OpenAsSelf`, vì token mức Identification
/// không dùng để mở đối tượng được) → `RevertToSelf` (luôn chạy) → `DuplicateTokenEx` thành token
/// mạo danh mức Identification. Phải đã đọc dữ liệu từ pipe trước khi gọi (agent gọi sau khi
/// nhận khung `UserTaskDone`). Front nối với `SECURITY_IDENTIFICATION`, đủ cho `AccessCheck`.
pub fn pipe_client_token(pipe: &Pipe, expected: &Sid) -> Result<UserToken> {
    let thread_token = {
        let _revert = RevertGuard;
        // SAFETY: open pipe handle owned by `pipe` for the call; impersonation is undone by
        // `_revert` on every path out of this block.
        unsafe { ImpersonateNamedPipeClient(pipe.raw_handle()) }
            .ctx("ImpersonateNamedPipeClient")?;
        let mut h = HANDLE::default();
        // SAFETY: pseudo-handle of the current thread; `h` is a valid out-pointer.
        unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                true,
                &mut h,
            )
        }
        .ctx("OpenThreadToken")?;
        // SAFETY: OpenThreadToken succeeded, so `h` is an open handle we now own.
        unsafe { OwnedHandle::from_raw_handle(h.0) }
    };
    let token = duplicate_for_check(&thread_token)?;
    let sid = token.sid()?;
    if !sid.eq_ignore_ascii_case(&expected.0) {
        return Err(WinError::Invalid(format!(
            "tiến trình ở đầu kia pipe chạy dưới {sid}, không phải user của task {}",
            expected.0
        )));
    }
    Ok(token)
}

/// User của `token` có được đọc dữ liệu (`FILE_READ_DATA`) của `file` không, theo security
/// descriptor đọc từ **chính handle** `file` (mở với `READ_CONTROL`). Không xét đặc quyền
/// (`SeBackupPrivilege`) của tiến trình đang chạy.
pub fn can_read(file: &File, token: &UserToken) -> Result<bool> {
    let info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: handle is open (READ_CONTROL); `sd` receives a LocalAlloc'd descriptor freed by
    // `_sd`.
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            info,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .ctx("GetSecurityInfo")?;
    let _sd = LocalMem(sd.0);

    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ.0,
        GenericWrite: FILE_GENERIC_WRITE.0,
        GenericExecute: FILE_GENERIC_EXECUTE.0,
        GenericAll: FILE_ALL_ACCESS.0,
    };
    let mut desired = FILE_READ_DATA.0;
    // SAFETY: both pointers are to locals.
    unsafe { MapGenericMask(&mut desired, &mapping) };

    // PRIVILEGE_SET có độ dài thay đổi: bắt đầu với chỗ cho vài đặc quyền, thiếu thì cấp lại.
    let mut privileges = vec![0u64; 32];
    loop {
        let mut len = (privileges.len() * 8) as u32;
        let (mut granted, mut status) = (0u32, BOOL(0));
        // SAFETY: `sd` is valid until `_sd` drops; the token is an impersonation token opened with
        // TOKEN_QUERY; the privilege buffer is 8-byte aligned and `len` bytes long; out-pointers
        // are locals.
        let checked = unsafe {
            AccessCheck(
                sd,
                token.raw(),
                desired,
                &mapping,
                Some(privileges.as_mut_ptr().cast()),
                &mut len,
                &mut granted,
                &mut status,
            )
        };
        match checked {
            Ok(()) => return Ok(status.as_bool()),
            Err(e)
                if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult()
                    && len as usize > privileges.len() * 8 =>
            {
                privileges.resize((len as usize).div_ceil(8), 0);
            }
            Err(e) => return Err(e).ctx("AccessCheck"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::backup::set_sddl;
    use crate::pipe::{Peer, PipeServer, connect, random_pipe_name};
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::Duration;
    use windows::Win32::Foundation::ERROR_NO_TOKEN;
    use windows::Win32::Storage::FileSystem::READ_CONTROL;

    fn me() -> String {
        crate::profile::current_user_sid().unwrap()
    }

    /// Handle `READ_CONTROL` tới file có DACL được bảo vệ `dacl`. Mở trước khi đổi DACL: sau đó
    /// `CreateFileW` (luôn xin thêm `SYNCHRONIZE`) không mở lại được nữa. `GetSecurityInfo` trên
    /// handle đọc DACL hiện tại, không phải lúc mở.
    fn file_with(dir: &Path, name: &str, dacl: &str) -> File {
        let p = dir.join(name);
        fs::write(&p, "nội dung").unwrap();
        let f = OpenOptions::new()
            .access_mode(READ_CONTROL.0)
            .open(&p)
            .unwrap();
        set_sddl(&p, dacl).unwrap();
        f
    }

    #[test]
    fn can_read_follows_the_dacl_of_the_handle() {
        let d = TempDir::new("tos-test-access").unwrap();
        let token = UserToken::current_process().unwrap();
        assert_eq!(token.sid().unwrap(), me());
        assert_eq!(format!("{token:?}"), "UserToken(..)");

        let system_only = file_with(&d.0, "sy.bin", "D:P(A;;FA;;;SY)");
        assert!(!can_read(&system_only, &token).unwrap());
        let readable = file_with(
            &d.0,
            "me.bin",
            &format!("D:P(A;;FA;;;SY)(A;;FR;;;{})", me()),
        );
        assert!(can_read(&readable, &token).unwrap());
        // Chỉ được ghi, không được đọc → false.
        let write_only = file_with(&d.0, "w.bin", &format!("D:P(A;;FA;;;SY)(A;;FW;;;{})", me()));
        assert!(!can_read(&write_only, &token).unwrap());
    }

    /// Đầu server và client của một pipe trong cùng tiến trình test: server là `PipeServer` thật
    /// (DACL user + SYSTEM), client nối bằng `connect` (`SECURITY_IDENTIFICATION`) như GUI.
    fn pipe_pair() -> (Pipe, Pipe) {
        let name = random_pipe_name().unwrap();
        let me = Peer::open(std::process::id()).unwrap();
        let server = PipeServer::create(&name, &me).unwrap();
        let client = connect(&name, &me, Duration::from_secs(5)).unwrap();
        let server = server.accept(&me).unwrap();
        (server, client)
    }

    fn thread_is_impersonating() -> bool {
        let mut h = HANDLE::default();
        // SAFETY: pseudo-handle of the current thread; `h` is a valid out-pointer.
        match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut h) } {
            Ok(()) => {
                // SAFETY: OpenThreadToken succeeded; we own and close `h` right away.
                drop(unsafe { OwnedHandle::from_raw_handle(h.0) });
                true
            }
            Err(e) => {
                assert_eq!(e.code(), ERROR_NO_TOKEN.to_hresult(), "{e}");
                false
            }
        }
    }

    #[test]
    fn pipe_client_token_checks_the_sid_and_reverts() {
        let d = TempDir::new("tos-test-access").unwrap();
        let (server, client) = pipe_pair();
        (&client).write_all(b"x").unwrap();
        let mut one = [0u8; 1];
        (&server).read_exact(&mut one).unwrap();

        let token = pipe_client_token(&server, &Sid(me())).unwrap();
        assert!(!thread_is_impersonating(), "phải thôi mạo danh");
        assert_eq!(token.sid().unwrap(), me());
        // Token mức Identification dùng được cho AccessCheck.
        let readable = file_with(
            &d.0,
            "me.bin",
            &format!("D:P(A;;FA;;;SY)(A;;FR;;;{})", me()),
        );
        assert!(can_read(&readable, &token).unwrap());
        assert!(!can_read(&file_with(&d.0, "sy.bin", "D:P(A;;FA;;;SY)"), &token).unwrap());

        let err = pipe_client_token(&server, &Sid("S-1-5-21-1-2-3-1002".into())).unwrap_err();
        assert!(
            err.to_string().contains("không phải user của task"),
            "{err}"
        );
        assert!(!thread_is_impersonating(), "lỗi SID vẫn phải thôi mạo danh");
    }
}
