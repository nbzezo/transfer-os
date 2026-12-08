//! Thông tin máy (cho manifest và kiểm tra trước) và chống ngủ máy (Phụ lục A.7).

use tos_model::{Arch, MachineInfo};
use windows::Win32::System::Power::{ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

use crate::{Ctx, Result, WinError};

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const SESSION_ENV: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Tên máy, phiên bản Windows, kiến trúc **của máy** (không phải của tiến trình), ngôn ngữ.
/// Đọc từ registry, không chạy công cụ nào.
pub fn machine_info() -> Result<MachineInfo> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let cv = hklm
        .open_subkey_with_flags(CURRENT_VERSION, KEY_READ)
        .ctx("mở khóa phiên bản Windows")?;
    let build: u32 = cv
        .get_value::<String, _>("CurrentBuildNumber")
        .ctx("đọc CurrentBuildNumber")?
        .parse()
        .map_err(|_| WinError::Invalid("CurrentBuildNumber không phải số".into()))?;
    let product: String = cv.get_value("ProductName").unwrap_or_default();
    let arch: String = hklm
        .open_subkey_with_flags(SESSION_ENV, KEY_READ)
        .and_then(|k| k.get_value("PROCESSOR_ARCHITECTURE"))
        .ctx("đọc PROCESSOR_ARCHITECTURE")?;
    Ok(MachineInfo {
        hostname: std::env::var("COMPUTERNAME").unwrap_or_default(),
        os_product: product_name(&product, build),
        os_build: build,
        os_display_version: cv.get_value("DisplayVersion").unwrap_or_default(),
        arch: match arch.to_ascii_uppercase().as_str() {
            "ARM64" => Arch::Arm64,
            "X86" => Arch::X86,
            _ => Arch::X64,
        },
        locale: RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(r"Control Panel\International", KEY_READ)
            .and_then(|k| k.get_value("LocaleName"))
            .unwrap_or_default(),
    })
}

/// `ProductName` của Windows 11 vẫn ghi "Windows 10 …" (Microsoft giữ cho tương thích);
/// bản dựng ≥ 22000 là Windows 11.
fn product_name(raw: &str, build: u32) -> String {
    if build >= 22000 {
        raw.replacen("Windows 10", "Windows 11", 1)
    } else {
        raw.to_string()
    }
}

/// Bật/tắt giữ máy không ngủ (`ES_SYSTEM_REQUIRED`). Trạng thái gắn với **luồng gọi**:
/// bật và tắt trên cùng một luồng.
pub fn set_keep_awake(on: bool) -> Result<()> {
    let flags = if on {
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED
    } else {
        ES_CONTINUOUS
    };
    // SAFETY: no pointers; only changes this thread's execution state.
    if unsafe { SetThreadExecutionState(flags) }.0 == 0 {
        return Err(WinError::Invalid(
            "không giữ được máy thức (SetThreadExecutionState)".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_machine() {
        let m = machine_info().unwrap();
        assert!(m.os_build >= 19045, "{m:?}");
        assert!(m.os_product.starts_with("Windows"), "{m:?}");
        assert!(!m.hostname.is_empty());
        assert_eq!(
            product_name("Windows 10 Pro", 26100),
            "Windows 11 Pro".to_string()
        );
        assert_eq!(product_name("Windows 10 Pro", 19045), "Windows 10 Pro");
    }

    #[test]
    fn keep_awake_toggles() {
        set_keep_awake(true).unwrap();
        set_keep_awake(false).unwrap();
    }
}
