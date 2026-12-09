//! HKCU của user đích theo SID, mở để **ghi**: dùng khi hoàn tác cài đặt của user (R-P2-2).
//!
//! Applier của mục user chạy trong phiên user đích nên ghi `HKEY_CURRENT_USER`. Hoàn tác thì có
//! thể chạy ở nơi khác (agent quyền SYSTEM/admin, phiên user khác), nên phải ghi đúng hive của
//! `JournalEntry::user`, không phải HKCU của tiến trình đang chạy:
//! - user đang đăng nhập (hive đã nạp): `HKEY_USERS\<SID>`;
//! - chưa nạp: `NTUSER.DAT` của SID theo `ProfileList`, nạp bằng `RegLoadAppKeyW` (hive riêng
//!   của tiến trình, ghi thẳng vào file, không cần tên trong `HKEY_USERS` hay
//!   `SeRestorePrivilege`); nhân tự gỡ khi khóa đóng, kể cả khi tiến trình chết giữa chừng.
//!
//! Gỡ hive: mọi handle khóa con mở từ khóa gốc phải đóng trước khóa gốc (drop theo thứ tự).

use std::io;
#[cfg(test)]
use std::{collections::BTreeMap, path::PathBuf};

use tos_model::Sid;
use winreg::RegKey;
use winreg::enums::{HKEY_USERS, KEY_READ, KEY_WRITE};

use crate::{Ctx, Result, WinError};

/// Nơi tìm hive của user theo SID. Test thay bằng khóa tạm hoặc file hive giả.
pub(crate) enum UserHives {
    Machine,
    #[cfg(test)]
    Fake(BTreeMap<Sid, FakeHive>),
}

#[cfg(test)]
pub(crate) enum FakeHive {
    /// "Đã nạp": khóa con của `HKEY_CURRENT_USER` (thường dưới `Software\TransferOS-test\…`).
    Loaded(String),
    /// "Chưa nạp": file hive tạo bằng `RegKey::load_app_key`.
    File(PathBuf),
}

impl UserHives {
    /// Khóa gốc hive của `sid`, quyền đọc + ghi. Hive nạp riêng được gỡ khi khóa trả về drop.
    /// SID không có dạng SID user (`.DEFAULT`, `S-1-5-18`, `…_Classes`, có `\`) → lỗi: chuỗi
    /// trong journal/manifest không được dẫn tới hive khác.
    pub(crate) fn open(&self, sid: &Sid) -> Result<RegKey> {
        super::common::check_sid(sid).map_err(|e| WinError::Invalid(e.to_string()))?;
        let what = format!("mở registry của user {}", sid.0);
        match self {
            Self::Machine => match RegKey::predef(HKEY_USERS)
                .open_subkey_with_flags(&sid.0, KEY_READ | KEY_WRITE)
            {
                Ok(key) => Ok(key),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let dir = crate::profile::profile_dir(sid).ok_or_else(|| {
                        WinError::Invalid(format!(
                            "không tìm thấy hồ sơ của user {} trên máy này",
                            sid.0
                        ))
                    })?;
                    load_file(&std::path::Path::new(&dir).join("NTUSER.DAT")).ctx(what)
                }
                Err(e) => Err(e).ctx(what),
            },
            #[cfg(test)]
            Self::Fake(map) => match map.get(sid) {
                Some(FakeHive::Loaded(path)) => RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
                    .create_subkey_with_flags(path, KEY_READ | KEY_WRITE)
                    .map(|(k, _)| k)
                    .ctx(what),
                Some(FakeHive::File(path)) => load_file(path).ctx(what),
                None => Err(WinError::Invalid(format!(
                    "không tìm thấy hồ sơ của user {}",
                    sid.0
                ))),
            },
        }
    }
}

fn load_file(path: &std::path::Path) -> io::Result<RegKey> {
    RegKey::load_app_key_with_flags(path, KEY_READ | KEY_WRITE, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;

    #[test]
    fn writes_into_unloaded_hive_file_and_unloads() {
        let dir = TempDir::new("tos-test-hivew").unwrap();
        let path = dir.0.join("NTUSER.DAT");
        drop(RegKey::load_app_key(&path, false).unwrap());
        let sid = Sid("S-1-5-21-7-7-7-1001".into());
        let hives = UserHives::Fake([(sid.clone(), FakeHive::File(path.clone()))].into());
        {
            let root = hives.open(&sid).unwrap();
            let (k, _) = root.create_subkey("Environment").unwrap();
            k.set_value("X", &"1").unwrap();
        }
        // Đã gỡ: đổi tên được file hive (đang nạp thì bị khóa).
        let moved = dir.0.join("moved.DAT");
        std::fs::rename(&path, &moved).unwrap();
        let root = RegKey::load_app_key(&moved, false).unwrap();
        let v: String = root
            .open_subkey("Environment")
            .unwrap()
            .get_value("X")
            .unwrap();
        assert_eq!(v, "1");
        assert!(hives.open(&Sid("S-1-5-21-9".into())).is_err());
    }
}
