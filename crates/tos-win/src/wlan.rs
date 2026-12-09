//! `wlanapi.dll` nạp lúc dùng (R-P2-5), không liên kết thẳng. Windows Server không cài tính
//! năng WLAN thì không có DLL này; liên kết thẳng làm cả exe không chạy được.
//!
//! Tên và chữ ký hàm giống hệt `windows::Win32::NetworkManagement::WiFi`, nên `settings::wifi`
//! chỉ đổi dòng `use`. Không nạp được DLL → `WlanOpenHandle` trả `ERROR_SERVICE_NOT_ACTIVE`,
//! `settings::wifi` coi như máy không có Wi-Fi (thu: bỏ qua; áp: `Manual`).
#![allow(non_snake_case)] // reason: giữ đúng tên hàm Win32 để chỗ gọi không phải đổi

use std::ffi::c_void;
use std::sync::OnceLock;

use windows::Win32::Foundation::{ERROR_DLL_INIT_FAILED, ERROR_SERVICE_NOT_ACTIVE, HANDLE};
use windows::Win32::NetworkManagement::WiFi::{WLAN_INTERFACE_INFO_LIST, WLAN_PROFILE_INFO_LIST};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::core::{BOOL, GUID, PCWSTR, PWSTR, Param, s, w};

/// Kiểu `GetProcAddress` trả về (bên trong `FARPROC`).
type Proc = unsafe extern "system" fn() -> isize;
type Open = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type Close = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
type EnumInterfaces =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32;
type FreeMemory = unsafe extern "system" fn(*const c_void);
type GetProfile = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    PCWSTR,
    *const c_void,
    *mut PWSTR,
    *mut u32,
    *mut u32,
) -> u32;
type GetProfileList = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    *const c_void,
    *mut *mut WLAN_PROFILE_INFO_LIST,
) -> u32;
type SetProfile = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    u32,
    PCWSTR,
    PCWSTR,
    BOOL,
    *const c_void,
    *mut u32,
) -> u32;
type DeleteProfile = unsafe extern "system" fn(HANDLE, *const GUID, PCWSTR, *const c_void) -> u32;

struct Api {
    open: Open,
    close: Close,
    enum_interfaces: EnumInterfaces,
    free_memory: FreeMemory,
    get_profile: GetProfile,
    get_profile_list: GetProfileList,
    set_profile: SetProfile,
    delete_profile: DeleteProfile,
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| load(w!("wlanapi.dll"))).as_ref()
}

/// Nạp DLL từ System32 (không từ thư mục exe) và lấy đủ 8 hàm; thiếu một hàm → `None`.
/// DLL không bao giờ được giải phóng: con trỏ hàm dùng tới hết tiến trình.
fn load(dll: PCWSTR) -> Option<Api> {
    // SAFETY: NUL-terminated literal; restricting the search to System32 avoids DLL planting.
    let module = unsafe { LoadLibraryExW(dll, None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok()?;
    // SAFETY: each symbol is a wlanapi export whose documented signature matches the fn
    // pointer type of the field it is transmuted into.
    unsafe {
        Some(Api {
            open: std::mem::transmute::<Proc, Open>(GetProcAddress(module, s!("WlanOpenHandle"))?),
            close: std::mem::transmute::<Proc, Close>(GetProcAddress(
                module,
                s!("WlanCloseHandle"),
            )?),
            enum_interfaces: std::mem::transmute::<Proc, EnumInterfaces>(GetProcAddress(
                module,
                s!("WlanEnumInterfaces"),
            )?),
            free_memory: std::mem::transmute::<Proc, FreeMemory>(GetProcAddress(
                module,
                s!("WlanFreeMemory"),
            )?),
            get_profile: std::mem::transmute::<Proc, GetProfile>(GetProcAddress(
                module,
                s!("WlanGetProfile"),
            )?),
            get_profile_list: std::mem::transmute::<Proc, GetProfileList>(GetProcAddress(
                module,
                s!("WlanGetProfileList"),
            )?),
            set_profile: std::mem::transmute::<Proc, SetProfile>(GetProcAddress(
                module,
                s!("WlanSetProfile"),
            )?),
            delete_profile: std::mem::transmute::<Proc, DeleteProfile>(GetProcAddress(
                module,
                s!("WlanDeleteProfile"),
            )?),
        })
    }
}

/// Các hàm dưới chỉ được gọi sau khi `WlanOpenHandle` thành công, tức DLL đã nạp; nhánh `None`
/// của chúng chỉ để không bao giờ gọi con trỏ rỗng.
const NOT_LOADED: u32 = ERROR_DLL_INIT_FAILED.0;

pub unsafe fn WlanOpenHandle(
    dwclientversion: u32,
    preserved: Option<*const c_void>,
    pdwnegotiatedversion: *mut u32,
    phclienthandle: *mut HANDLE,
) -> u32 {
    let Some(api) = api() else {
        return ERROR_SERVICE_NOT_ACTIVE.0;
    };
    // SAFETY: caller upholds the WlanOpenHandle contract; arguments are forwarded unchanged.
    unsafe {
        (api.open)(
            dwclientversion,
            preserved.unwrap_or(std::ptr::null()),
            pdwnegotiatedversion,
            phclienthandle,
        )
    }
}

pub unsafe fn WlanCloseHandle(hclienthandle: HANDLE, preserved: Option<*const c_void>) -> u32 {
    let Some(api) = api() else {
        return NOT_LOADED;
    };
    // SAFETY: caller upholds the WlanCloseHandle contract.
    unsafe { (api.close)(hclienthandle, preserved.unwrap_or(std::ptr::null())) }
}

pub unsafe fn WlanEnumInterfaces(
    hclienthandle: HANDLE,
    preserved: Option<*const c_void>,
    ppinterfacelist: *mut *mut WLAN_INTERFACE_INFO_LIST,
) -> u32 {
    let Some(api) = api() else {
        return NOT_LOADED;
    };
    // SAFETY: caller upholds the WlanEnumInterfaces contract.
    unsafe {
        (api.enum_interfaces)(
            hclienthandle,
            preserved.unwrap_or(std::ptr::null()),
            ppinterfacelist,
        )
    }
}

pub unsafe fn WlanFreeMemory(pmemory: *const c_void) {
    if let Some(api) = api() {
        // SAFETY: caller passes memory allocated by wlanapi.
        unsafe { (api.free_memory)(pmemory) }
    }
}

pub unsafe fn WlanGetProfile<P2: Param<PCWSTR>>(
    hclienthandle: HANDLE,
    pinterfaceguid: *const GUID,
    strprofilename: P2,
    preserved: Option<*const c_void>,
    pstrprofilexml: *mut PWSTR,
    pdwflags: Option<*mut u32>,
    pdwgrantedaccess: Option<*mut u32>,
) -> u32 {
    let Some(api) = api() else {
        return NOT_LOADED;
    };
    // SAFETY: caller upholds the WlanGetProfile contract; the name stays alive for the call.
    unsafe {
        (api.get_profile)(
            hclienthandle,
            pinterfaceguid,
            strprofilename.param().abi(),
            preserved.unwrap_or(std::ptr::null()),
            pstrprofilexml,
            pdwflags.unwrap_or(std::ptr::null_mut()),
            pdwgrantedaccess.unwrap_or(std::ptr::null_mut()),
        )
    }
}

pub unsafe fn WlanGetProfileList(
    hclienthandle: HANDLE,
    pinterfaceguid: *const GUID,
    preserved: Option<*const c_void>,
    ppprofilelist: *mut *mut WLAN_PROFILE_INFO_LIST,
) -> u32 {
    let Some(api) = api() else {
        return NOT_LOADED;
    };
    // SAFETY: caller upholds the WlanGetProfileList contract.
    unsafe {
        (api.get_profile_list)(
            hclienthandle,
            pinterfaceguid,
            preserved.unwrap_or(std::ptr::null()),
            ppprofilelist,
        )
    }
}

#[allow(clippy::too_many_arguments)] // reason: mirrors the Win32 signature one-to-one
pub unsafe fn WlanSetProfile<P3: Param<PCWSTR>, P4: Param<PCWSTR>>(
    hclienthandle: HANDLE,
    pinterfaceguid: *const GUID,
    dwflags: u32,
    strprofilexml: P3,
    stralluserprofilesecurity: P4,
    boverwrite: bool,
    preserved: Option<*const c_void>,
    pdwreasoncode: *mut u32,
) -> u32 {
    let Some(api) = api() else {
        return NOT_LOADED;
    };
    // SAFETY: caller upholds the WlanSetProfile contract; strings stay alive for the call.
    unsafe {
        (api.set_profile)(
            hclienthandle,
            pinterfaceguid,
            dwflags,
            strprofilexml.param().abi(),
            stralluserprofilesecurity.param().abi(),
            boverwrite.into(),
            preserved.unwrap_or(std::ptr::null()),
            pdwreasoncode,
        )
    }
}

pub unsafe fn WlanDeleteProfile<P2: Param<PCWSTR>>(
    hclienthandle: HANDLE,
    pinterfaceguid: *const GUID,
    strprofilename: P2,
    preserved: Option<*const c_void>,
) -> u32 {
    let Some(api) = api() else {
        return NOT_LOADED;
    };
    // SAFETY: caller upholds the WlanDeleteProfile contract; the name stays alive for the call.
    unsafe {
        (api.delete_profile)(
            hclienthandle,
            pinterfaceguid,
            strprofilename.param().abi(),
            preserved.unwrap_or(std::ptr::null()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;

    #[test]
    fn missing_dll_is_none() {
        assert!(load(w!("tos-khong-co-dll-nay.dll")).is_none());
    }

    /// Exe test vừa khởi động (chưa gọi Wi-Fi) không được có `wlanapi.dll` trong tiến trình:
    /// nếu còn liên kết thẳng, Windows nạp DLL ngay khi chạy exe.
    #[test]
    fn wlanapi_is_not_loaded_at_startup() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "wlan::tests::probe_child",
                "--ignored",
                "--nocapture",
            ])
            .env("TOS_WLAN_PROBE", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("wlanapi chưa nạp"), "{stdout}");
    }

    #[test]
    #[ignore = "tiến trình con của wlanapi_is_not_loaded_at_startup, không chạy riêng"]
    fn probe_child() {
        if std::env::var_os("TOS_WLAN_PROBE").is_none() {
            return; // chạy chung với test khác thì DLL có thể đã được nạp hợp lệ
        }
        // SAFETY: NUL-terminated literal; only queries whether the module is loaded.
        let loaded = unsafe { GetModuleHandleW(w!("wlanapi.dll")) }.is_ok();
        assert!(!loaded, "wlanapi.dll đã nạp lúc khởi động");
        println!("wlanapi chưa nạp");
    }
}
