//! Spike P0-4: create a VSS snapshot from Rust, read a locked file from it, delete it.
//! Route 1 = COM IVssBackupComponents (com.rs), route 2 = WMI Win32_ShadowCopy (shadow_wmi.rs).

mod com;
mod shadow_wmi;

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::{CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, SE_BACKUP_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
    TokenElevation,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoInitializeSecurity, EOAC_DYNAMIC_CLOAKING,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IDENTIFY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use wmi::WMIConnection;

const USAGE: &str = "Cách dùng (chạy trong PowerShell quyền Administrator):
  vss-spike create C: [--com|--wmi]          tạo snapshot, in đường dẫn thiết bị, rồi xóa
  vss-spike copy <file> <đích> [--com|--wmi] chép file (kể cả đang bị khóa) qua snapshot, so băm
  vss-spike selftest                         tự tạo file bị khóa, thử cả COM và WMI
Mặc định thử COM trước, lỗi thì chuyển sang WMI.";

const NOT_ADMIN: &str = "vss-spike cần quyền Administrator để tạo bản chụp ổ đĩa (VSS).
Hãy mở PowerShell bằng \"Run as administrator\" rồi chạy lại lệnh.";

/// Opens a file even when its ACL would deny us (needs SeBackupPrivilege enabled).
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const ERROR_SHARING_VIOLATION: i32 = 32;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    Auto,
    Com,
    Wmi,
}

enum Snapshot {
    Com(com::ComSnapshot),
    Wmi(shadow_wmi::WmiSnapshot),
}

impl Snapshot {
    fn take(con: &WMIConnection, volume: &str, route: Route) -> Result<Self> {
        match route {
            Route::Com => com::create(volume).map(Self::Com),
            Route::Wmi => shadow_wmi::create(con, volume).map(Self::Wmi),
            Route::Auto => com::create(volume).map(Self::Com).or_else(|e| {
                eprintln!("COM lỗi ({e:#}), chuyển sang WMI.");
                shadow_wmi::create(con, volume).map(Self::Wmi)
            }),
        }
    }

    fn device(&self) -> &str {
        match self {
            Self::Com(s) => &s.device,
            Self::Wmi(s) => &s.device,
        }
    }

    fn route(&self) -> Route {
        match self {
            Self::Com(_) => Route::Com,
            Self::Wmi(_) => Route::Wmi,
        }
    }

    /// COM: BackupComplete, then drop deletes. WMI: drop deletes.
    fn release(self) -> Result<()> {
        match self {
            Self::Com(s) => s.complete(),
            Self::Wmi(s) => {
                drop(s);
                Ok(())
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let route = if args.iter().any(|a| a == "--com") {
        Route::Com
    } else if args.iter().any(|a| a == "--wmi") {
        Route::Wmi
    } else {
        Route::Auto
    };
    let pos: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--"))
        .collect();
    if !matches!(pos.first(), Some(&("create" | "copy" | "selftest"))) {
        eprintln!("{USAGE}");
        return ExitCode::from(1);
    }
    match is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("{NOT_ADMIN}");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("Không kiểm tra được quyền Administrator: {e:#}");
            return ExitCode::from(2);
        }
    }
    match run(&pos, route) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Lỗi: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(pos: &[&str], route: Route) -> Result<()> {
    enable_backup_privilege()?;
    // SAFETY: first COM calls of this (single-threaded) process; no pointers passed.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .context("CoInitializeEx")?;
        // Same settings as the SDK's vshadow sample; WMI sets its own proxy blanket.
        CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IDENTIFY,
            None,
            EOAC_DYNAMIC_CLOAKING,
            None,
        )
        .context("CoInitializeSecurity")?;
    }
    let con = WMIConnection::new().context("kết nối WMI")?;
    match pos {
        ["create", vol] => {
            let volume = volume_root(vol)?;
            let before = shadow_wmi::count(&con)?;
            let snap = Snapshot::take(&con, &volume, route)?;
            println!("{}", snap.device());
            println!(
                "đường: {:?}; shadow trước/trong lúc: {before}/{}",
                snap.route(),
                shadow_wmi::count(&con)?
            );
            snap.release()?;
            expect_count(&con, before)
        }
        ["copy", src, dest] => {
            let hash = copy_via_snapshot(&con, route, Path::new(src), Path::new(dest))?;
            println!("ĐẠT: đã chép, blake3 {hash}");
            Ok(())
        }
        ["selftest"] => selftest(&con),
        _ => bail!("{USAGE}"),
    }
}

/// Snapshot the file's volume, copy the file out of the snapshot, release the snapshot,
/// check no shadow is left, and check the copy's hash equals the snapshot file's hash.
fn copy_via_snapshot(
    con: &WMIConnection,
    route: Route,
    src: &Path,
    dest: &Path,
) -> Result<blake3::Hash> {
    let src = std::path::absolute(src)?;
    let volume = volume_root(src.to_str().context("đường dẫn không phải UTF-8")?)?;
    let before = shadow_wmi::count(con)?;
    let snap = Snapshot::take(con, &volume, route)?;
    let during = shadow_wmi::count(con)?;
    println!(
        "snapshot {:?}: {} (shadow trước/trong lúc: {before}/{during})",
        snap.route(),
        snap.device()
    );
    let copied = (|| {
        // Otherwise "nothing left after" proves nothing for this route.
        if during != before + 1 {
            bail!("WMI không thấy snapshot vừa tạo (trước {before}, trong lúc {during})");
        }
        let shadow_src = shadow_path(&src, snap.device())?;
        std::io::copy(&mut open_source(&shadow_src)?, &mut File::create(dest)?)
            .with_context(|| format!("chép {}", shadow_src.display()))?;
        let src_hash = hash(open_source(&shadow_src)?)?;
        let dest_hash = hash(File::open(dest)?)?;
        if src_hash != dest_hash {
            bail!("băm khác nhau: nguồn {src_hash}, đích {dest_hash}");
        }
        Ok(src_hash)
    })();
    let released = snap.release();
    let hash = copied?;
    released?;
    expect_count(con, before)?;
    Ok(hash)
}

/// Holds a file with share mode 0 (like Outlook holds a PST) and copies it via both routes.
fn selftest(con: &WMIConnection) -> Result<()> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let locked = dir.join(format!("vss-spike-locked-{pid}.bin"));
    let mut data = vec![0u8; 8 << 20];
    blake3::Hasher::new()
        .update(b"vss-spike")
        .finalize_xof()
        .fill(&mut data);
    let expected = blake3::hash(&data);

    let mut holder = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(0)
        .open(&locked)
        .with_context(|| format!("tạo {}", locked.display()))?;
    holder.write_all(&data)?;
    holder.sync_all()?;

    let mut failed = 0;
    match File::open(&locked) {
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
            println!("file đang bị khóa (mở thường lỗi 32): {}", locked.display())
        }
        other => {
            println!("TRƯỢT: file không bị khóa như mong đợi: {other:?}");
            failed += 1;
        }
    }
    for route in [Route::Com, Route::Wmi] {
        let dest = dir.join(format!("vss-spike-copy-{route:?}-{pid}.bin"));
        match copy_via_snapshot(con, route, &locked, &dest) {
            Ok(h) if h == expected => {
                println!("{route:?}: ĐẠT (băm khớp dữ liệu gốc, không còn sót shadow)")
            }
            Ok(h) => {
                println!("{route:?}: TRƯỢT: băm {h} khác dữ liệu gốc {expected}");
                failed += 1;
            }
            Err(e) => {
                println!("{route:?}: TRƯỢT: {e:#}");
                failed += 1;
            }
        }
        let _ = std::fs::remove_file(&dest);
    }
    drop(holder);
    let _ = std::fs::remove_file(&locked);
    if failed > 0 {
        bail!("{failed} bước trượt");
    }
    println!("selftest ĐẠT");
    Ok(())
}

fn expect_count(con: &WMIConnection, before: usize) -> Result<()> {
    let after = shadow_wmi::count(con)?;
    if after != before {
        bail!("còn sót shadow: trước {before}, sau {after}");
    }
    Ok(())
}

fn open_source(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .with_context(|| format!("mở {}", path.display()))
}

fn hash(file: File) -> Result<blake3::Hash> {
    Ok(blake3::Hasher::new().update_reader(file)?.finalize())
}

/// `C:`, `c:\`, `C:\Users\x`, `\\?\C:\x` → `C:\` (VSS wants the trailing backslash).
fn volume_root(path: &str) -> Result<String> {
    let p = path.strip_prefix(r"\\?\").unwrap_or(path).as_bytes();
    match p {
        [d, b':'] | [d, b':', b'\\', ..] if d.is_ascii_alphabetic() => {
            Ok(format!("{}:\\", d.to_ascii_uppercase() as char))
        }
        _ => bail!("cần ổ đĩa dạng C: hoặc đường dẫn tuyệt đối C:\\...: {path}"),
    }
}

/// `C:\Users\a.pst` + `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3`
/// → `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users\a.pst`.
fn shadow_path(file: &Path, device: &str) -> Result<PathBuf> {
    let s = file.to_str().context("đường dẫn không phải UTF-8")?;
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    volume_root(s)?;
    let rest = s.get(3..).context("đường dẫn phải dạng C:\\...")?;
    Ok(PathBuf::from(format!(
        "{}\\{rest}",
        device.trim_end_matches('\\')
    )))
}

fn is_elevated() -> Result<bool> {
    let mut token = HANDLE::default();
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0;
    // SAFETY: pseudo-handle of our own process; out-pointers are locals of the right size;
    // the token handle is closed before returning.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .context("OpenProcessToken")?;
        let r = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        r.context("GetTokenInformation(TokenElevation)")?;
    }
    Ok(elevation.TokenIsElevated != 0)
}

fn enable_backup_privilege() -> Result<()> {
    let mut token = HANDLE::default();
    let mut tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    // SAFETY: as in is_elevated; `tp` outlives the call; handle closed before returning.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .context("OpenProcessToken")?;
        let r = LookupPrivilegeValueW(None, SE_BACKUP_NAME, &mut tp.Privileges[0].Luid)
            .and_then(|()| AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None));
        // AdjustTokenPrivileges "succeeds" even when the privilege is missing.
        let last = GetLastError();
        let _ = CloseHandle(token);
        r.context("bật SeBackupPrivilege")?;
        if last == ERROR_NOT_ALL_ASSIGNED {
            bail!("tài khoản không có SeBackupPrivilege");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_root_accepts_drive_forms() {
        assert_eq!(volume_root("C:").unwrap(), "C:\\");
        assert_eq!(volume_root("d:\\").unwrap(), "D:\\");
        assert_eq!(volume_root(r"\\?\C:\Users\a").unwrap(), "C:\\");
        assert!(volume_root("C").is_err());
        assert!(volume_root(r"\\server\share\x").is_err());
        assert!(volume_root("1:").is_err());
        assert!(volume_root("CC:").is_err());
    }

    #[test]
    fn shadow_path_maps_file_into_snapshot() {
        let dev = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3";
        assert_eq!(
            shadow_path(Path::new(r"C:\Users\a\Outlook.pst"), dev).unwrap(),
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users\a\Outlook.pst")
        );
        assert_eq!(
            shadow_path(Path::new(r"\\?\C:\x.db"), &format!("{dev}\\")).unwrap(),
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\x.db")
        );
        assert!(shadow_path(Path::new(r"\\srv\share\x"), dev).is_err());
    }
}
