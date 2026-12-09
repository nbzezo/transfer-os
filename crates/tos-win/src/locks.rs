//! Tiến trình đang giữ file, bằng Restart Manager (ADR 0009 mục 1, cảnh báo file đang mở).

use std::collections::BTreeSet;
use std::path::PathBuf;

use windows::Win32::Foundation::{ERROR_MORE_DATA, WIN32_ERROR};
use windows::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::{Ctx, Result};

/// Tên các tiến trình đang giữ một trong `paths` (gộp trùng, theo thứ tự chữ). Không ai giữ →
/// rỗng. Lỗi API → `Err`, không trả rỗng.
///
/// Chỉ là ảnh chụp lúc gọi: tiến trình có thể mở hoặc đóng file ngay sau đó.
pub fn locked_by(paths: &[PathBuf]) -> Result<Vec<String>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let session = Session::start()?;
    let names: Vec<HSTRING> = paths.iter().map(|p| HSTRING::from(p.as_os_str())).collect();
    let ptrs: Vec<PCWSTR> = names.iter().map(|n| PCWSTR(n.as_ptr())).collect();
    // SAFETY: valid session; `ptrs` point into `names`, both alive for the call.
    unsafe { RmRegisterResources(session.0, Some(&ptrs), None, None) }
        .ok()
        .ctx("RmRegisterResources")?;
    let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
    loop {
        let (mut needed, mut count, mut reasons) = (0u32, infos.len() as u32, 0u32);
        // SAFETY: valid session; the array has `count` elements (none on the first call).
        let code = unsafe {
            RmGetList(
                session.0,
                &mut needed,
                &mut count,
                (!infos.is_empty()).then_some(infos.as_mut_ptr()),
                &mut reasons,
            )
        };
        if code == ERROR_MORE_DATA {
            infos.resize(needed as usize, RM_PROCESS_INFO::default());
            continue;
        }
        code.ok().ctx("RmGetList")?;
        infos.truncate(count as usize);
        break;
    }
    let names: BTreeSet<String> = infos.iter().map(app_name).collect();
    Ok(names.into_iter().collect())
}

/// Tên Restart Manager báo (tên hiển thị của app hoặc tên exe); trống thì dùng PID.
fn app_name(info: &RM_PROCESS_INFO) -> String {
    let raw = &info.strAppName;
    let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    match String::from_utf16_lossy(&raw[..len]).trim() {
        "" => format!("tiến trình {}", info.Process.dwProcessId),
        name => name.to_string(),
    }
}

/// Phiên Restart Manager, luôn `RmEndSession` khi drop (kể cả khi lỗi giữa chừng).
struct Session(u32);

impl Session {
    fn start() -> Result<Self> {
        let mut handle = 0u32;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        // SAFETY: out-pointer is a local; the key buffer has CCH_RM_SESSION_KEY + 1 units.
        unsafe { RmStartSession(&mut handle, None, PWSTR(key.as_mut_ptr())) }
            .ok()
            .ctx("RmStartSession")?;
        Ok(Self(handle))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: session handle from a successful RmStartSession, ended exactly once.
        let _: WIN32_ERROR = unsafe { RmEndSession(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn nobody_holds_a_closed_file() {
        let tmp = TempDir::new("tos-test-locks").unwrap();
        let f = tmp.0.join("free.txt");
        fs::write(&f, "x").unwrap();
        assert_eq!(locked_by(&[f]).unwrap(), Vec::<String>::new());
        assert_eq!(locked_by(&[]).unwrap(), Vec::<String>::new());
    }

    /// Restart Manager thấy tiến trình cùng user đang giữ file mà không cần admin: dùng chính
    /// tiến trình test.
    #[test]
    fn reports_this_process_holding_a_file() {
        let tmp = TempDir::new("tos-test-locks").unwrap();
        let f = tmp.0.join("held.txt");
        let g = tmp.0.join("held2.txt");
        let _a = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(&f)
            .unwrap();
        let _b = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(&g)
            .unwrap();
        let names = locked_by(&[f, g]).unwrap();
        assert_eq!(names.len(), 1, "gộp trùng: {names:?}");
        let exe = std::env::current_exe().unwrap();
        let stem = exe.file_stem().unwrap().to_string_lossy().to_lowercase();
        assert!(
            names[0].to_lowercase().contains(&stem),
            "{names:?} / {stem}"
        );
    }
}
