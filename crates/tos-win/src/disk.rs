//! Ổ đĩa cục bộ: chỗ trống, loại bus (nhận ổ cứng rời USB) — Phụ lục A.7, P1-5.

use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BusTypeNvme, BusTypeSata, BusTypeSd, BusTypeUsb, GetDiskFreeSpaceExW, GetDriveTypeW,
    GetLogicalDrives, GetVolumeInformationW,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR,
    STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
};
use windows::core::HSTRING;

use crate::walk::SHARE_ALL;
use crate::{Ctx, Result};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BusType {
    Usb,
    Sata,
    Nvme,
    Sd,
    /// Giá trị `STORAGE_BUS_TYPE` khác (SCSI, RAID, ổ ảo...).
    Other(i32),
}

#[derive(Clone, Debug, PartialEq)]
pub struct VolumeInfo {
    /// `E:\`
    pub root: PathBuf,
    pub letter: char,
    /// `None`: không hỏi được loại bus (ổ ảo, thiếu quyền).
    pub bus: Option<BusType>,
    /// Ổ tháo rời (thẻ nhớ, USB flash); ổ cứng rời USB thường báo `false` nhưng `bus = Usb`.
    pub removable: bool,
    /// Số byte trống tiến trình này dùng được (đã trừ hạn mức).
    pub free: u64,
    pub total: u64,
    pub label: String,
}

impl VolumeInfo {
    /// Ổ cắm ngoài: bus USB/SD hoặc ổ tháo rời.
    pub fn is_external(&self) -> bool {
        self.removable || matches!(self.bus, Some(BusType::Usb | BusType::Sd))
    }
}

/// Các ổ cục bộ có chữ (cố định + tháo rời; bỏ ổ mạng, CD, RAM disk), theo thứ tự chữ ổ.
pub fn volumes() -> Result<Vec<VolumeInfo>> {
    // SAFETY: no arguments; returns a bitmask.
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for (i, letter) in ('A'..='Z').enumerate() {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!(r"{letter}:\");
        let hroot = HSTRING::from(root.as_str());
        // SAFETY: NUL-terminated HSTRING alive for the call.
        let kind = unsafe { GetDriveTypeW(&hroot) };
        if kind != DRIVE_FIXED && kind != DRIVE_REMOVABLE {
            continue;
        }
        let (mut free, mut total) = (0u64, 0u64);
        // SAFETY: out-pointers are locals; HSTRING alive.
        let space = unsafe { GetDiskFreeSpaceExW(&hroot, Some(&mut free), Some(&mut total), None) };
        if space.is_err() {
            continue; // khe thẻ nhớ trống, ổ chưa định dạng
        }
        let mut label = [0u16; 261];
        // SAFETY: the wrapper passes the buffer length; HSTRING alive.
        let _ = unsafe { GetVolumeInformationW(&hroot, Some(&mut label), None, None, None, None) };
        let len = label.iter().position(|&c| c == 0).unwrap_or(label.len());
        let (bus, removable) = match device_descriptor(letter) {
            Ok((bus, removable)) => (Some(bus), removable),
            Err(_) => (None, false),
        };
        out.push(VolumeInfo {
            root: root.into(),
            letter,
            bus,
            removable: removable || kind == DRIVE_REMOVABLE,
            free,
            total,
            label: String::from_utf16_lossy(&label[..len]),
        });
    }
    Ok(out)
}

/// `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)` trên `\\.\X:`; mở không cần quyền đọc
/// (access 0), nên chạy được không cần admin.
fn device_descriptor(letter: char) -> Result<(BusType, bool)> {
    let dev = OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .open(format!(r"\\.\{letter}:"))
        .ctx(format!("mở ổ {letter}:"))?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        ..Default::default()
    };
    // Mô tả + các chuỗi hãng/model nằm sau; 1 KB đủ, căn 8 byte.
    let mut buf = [0u64; 128];
    let mut got = 0u32;
    // SAFETY: input is a STORAGE_PROPERTY_QUERY of the size passed; output buffer is 1 KB,
    // 8-byte aligned; handle is open; synchronous call (no OVERLAPPED).
    unsafe {
        DeviceIoControl(
            HANDLE(dev.as_raw_handle()),
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const _),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr().cast()),
            size_of_val(&buf) as u32,
            Some(&mut got),
            None,
        )
    }
    .ctx(format!("hỏi loại ổ {letter}:"))?;
    if (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return Err(crate::WinError::Invalid(format!(
            "ổ {letter}: trả mô tả thiết bị quá ngắn"
        )));
    }
    // SAFETY: the driver filled at least a full STORAGE_DEVICE_DESCRIPTOR (checked above);
    // the buffer is suitably aligned.
    let d = unsafe { &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    let bus = match d.BusType {
        b if b == BusTypeUsb => BusType::Usb,
        b if b == BusTypeSata => BusType::Sata,
        b if b == BusTypeNvme => BusType::Nvme,
        b if b == BusTypeSd => BusType::Sd,
        b => BusType::Other(b.0),
    };
    Ok((bus, d.RemovableMedia))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_system_drive_with_space() {
        let sys = std::env::var("SystemDrive").unwrap_or("C:".into());
        let letter = sys.chars().next().unwrap().to_ascii_uppercase();
        let vols = volumes().unwrap();
        let c = vols.iter().find(|v| v.letter == letter).unwrap();
        assert!(c.total > 0 && c.free > 0 && c.free <= c.total, "{c:?}");
        assert!(c.bus.is_some(), "không hỏi được loại bus ổ hệ thống: {c:?}");
        assert!(!c.is_external(), "{c:?}");
    }
}
