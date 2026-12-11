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
    /// "Chưa nạp", đường thật của [`UserHives::open_for_write`]: file hive nạp bằng `RegLoadKeyW` (cần admin).
    Ntuser(PathBuf),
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
                Some(FakeHive::File(path) | FakeHive::Ntuser(path)) => load_file(path).ctx(what),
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

/// Tiền tố tên hive nạp tạm dưới `HKEY_USERS` ([`UserHives::open_for_write`]). Nạp, gỡ và dọn cùng dùng
/// [`loaded_name`] và [`stale_sid`].
pub(crate) const LOADED_PREFIX: &str = "TransferOS-";

/// Tên điểm nạp `NTUSER.DAT` của `sid` dưới `HKEY_USERS`: `TransferOS-<SID>`.
pub(crate) fn loaded_name(sid: &Sid) -> String {
    format!("{LOADED_PREFIX}{}", sid.0)
}

/// Ngược của [`loaded_name`]: tên dưới `HKEY_USERS` đúng mẫu `TransferOS-<SID user hợp lệ>` (phân biệt hoa thường) →
/// SID; mọi tên khác (SID của user thật, `.DEFAULT`, `…_Classes`, tiền tố lệch) → `None`, không bao giờ gỡ.
pub(crate) fn stale_sid(name: &str) -> Option<Sid> {
    let sid = Sid(name.strip_prefix(LOADED_PREFIX)?.to_string());
    super::common::check_sid(&sid).ok()?;
    (loaded_name(&sid) == name).then_some(sid)
}

/// Gỡ mọi hive Transfer OS còn nạp dưới `HKEY_USERS` (tiến trình áp/hoàn tác chết giữa chừng): còn nạp thì user đó đăng
/// nhập sẽ bị hồ sơ tạm. Chỉ tên đúng [`stale_sid`]. Lỗi từng khóa bỏ qua, ghi warn chỉ kèm SID; trả số hive đã gỡ.
/// Gọi lúc agent khởi tạo và đầu lần áp/hoàn tác của `tos-cli`.
pub fn unload_stale_hives() -> usize {
    let names: Vec<String> = RegKey::predef(HKEY_USERS)
        .enum_keys()
        .filter_map(|k| k.ok())
        .collect();
    let mut done = 0;
    for name in names {
        let Some(sid) = stale_sid(&name) else {
            continue;
        };
        if let Err(e) = crate::privilege::enable_privileges(&[
            crate::privilege::BACKUP,
            crate::privilege::RESTORE,
        ])
        .and_then(|()| unload(&name))
        {
            tracing::warn!(sid = %sid.0, error = %e, "unload stale user hive failed");
            continue;
        }
        tracing::info!(sid = %sid.0, "stale user hive unloaded");
        done += 1;
    }
    done
}

/// Hive của user đích mở để ghi khóa registry của app (P4-3): `HKEY_USERS\<SID>` khi user đang đăng nhập, không thì
/// `NTUSER.DAT` nạp bằng `RegLoadKeyW` vào `HKEY_USERS\TransferOS-<SID>` (hive thường: khóa mới kế thừa ACL khóa cha
/// trong hive của user, đặt được quyền từng khóa; `RegLoadAppKeyW` thì không, và từ chối hive có nhiều bộ mô tả bảo
/// mật như `NTUSER.DAT` thật). Hive tự nạp được gỡ bằng [`UserHive::close`] (lỗi gỡ → lỗi) hoặc khi drop (cố gỡ, ghi log).
pub(crate) struct UserHive {
    key: Option<RegKey>,
    /// Tên dưới `HKEY_USERS` khi hive do hàm này nạp; `None` khi user đang đăng nhập (Windows quản lý hive).
    loaded: Option<String>,
}

impl UserHive {
    pub(crate) fn key(&self) -> &RegKey {
        self.key
            .as_ref()
            .expect("khóa gốc hive còn mở tới khi close/drop")
    }

    /// Đóng khóa gốc rồi gỡ hive đã nạp (mọi khóa con mở từ đây phải đóng trước). Lỗi gỡ → lỗi: hive còn nạp thì
    /// user đích đăng nhập sẽ bị hồ sơ tạm.
    pub(crate) fn close(mut self) -> Result<()> {
        self.key = None;
        match self.loaded.take() {
            Some(name) => unload(&name),
            None => Ok(()),
        }
    }
}

impl Drop for UserHive {
    fn drop(&mut self) {
        self.key = None;
        if let Some(name) = self.loaded.take()
            && let Err(e) = unload(&name)
        {
            // Khóa con còn handle mở: không panic; lần dọn sau (`unload_stale_hives`) gỡ.
            let sid = stale_sid(&name).map(|s| s.0).unwrap_or_default();
            tracing::warn!(sid = %sid, error = %e, "unload user hive failed");
        }
    }
}

impl UserHives {
    /// Như [`UserHives::open`] nhưng nạp `NTUSER.DAT` bằng `RegLoadKeyW` (cần `SeBackupPrivilege`,
    /// `SeRestorePrivilege`), xem [`UserHive`].
    pub(crate) fn open_for_write(&self, sid: &Sid) -> Result<UserHive> {
        super::common::check_sid(sid).map_err(|e| WinError::Invalid(e.to_string()))?;
        let what = format!("mở registry của user {}", sid.0);
        let ntuser = match self {
            Self::Machine => match RegKey::predef(HKEY_USERS)
                .open_subkey_with_flags(&sid.0, KEY_READ | KEY_WRITE)
            {
                Ok(key) => return Ok(signed_in(key)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let dir = crate::profile::profile_dir(sid).ok_or_else(|| {
                        WinError::Invalid(format!(
                            "không tìm thấy hồ sơ của user {} trên máy này",
                            sid.0
                        ))
                    })?;
                    std::path::Path::new(&dir).join("NTUSER.DAT")
                }
                Err(e) => return Err(e).ctx(what),
            },
            #[cfg(test)]
            Self::Fake(map) => match map.get(sid) {
                Some(FakeHive::Loaded(_) | FakeHive::File(_)) => {
                    return self.open(sid).map(signed_in);
                }
                Some(FakeHive::Ntuser(path)) => path.clone(),
                None => {
                    return Err(WinError::Invalid(format!(
                        "không tìm thấy hồ sơ của user {}",
                        sid.0
                    )));
                }
            },
        };
        load_into_users(sid, &ntuser).ctx(what)
    }
}

/// Hive Windows đã nạp (user đang đăng nhập) hoặc hive riêng của test: không gỡ.
fn signed_in(key: RegKey) -> UserHive {
    UserHive {
        key: Some(key),
        loaded: None,
    }
}

/// User đang đăng nhập trên máy này (hive đã nạp ở `HKEY_USERS\<SID>`). Lỗi đọc → lỗi (nơi gọi coi như đang đăng nhập).
pub fn user_signed_in(sid: &Sid) -> Result<bool> {
    super::common::check_sid(sid).map_err(|e| WinError::Invalid(e.to_string()))?;
    match RegKey::predef(HKEY_USERS).open_subkey_with_flags(&sid.0, KEY_READ) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).ctx(format!("kiểm user {} có đang đăng nhập", sid.0)),
    }
}

/// `RegLoadKeyW(HKEY_USERS, TransferOS-<SID>, file)`. Tên đó còn nạp từ lần trước (tiến trình chết giữa chừng) → gỡ trước.
fn load_into_users(sid: &Sid, file: &std::path::Path) -> io::Result<UserHive> {
    use windows::Win32::System::Registry::{HKEY_USERS as HKU, RegLoadKeyW};
    use windows::core::HSTRING;
    crate::privilege::enable_privileges(&[crate::privilege::BACKUP, crate::privilege::RESTORE])
        .map_err(io::Error::other)?;
    check_hive_file(sid, file).map_err(io::Error::other)?;
    let name = loaded_name(sid);
    if RegKey::predef(HKEY_USERS).open_subkey(&name).is_ok() {
        unload(&name).map_err(io::Error::other)?;
    }
    // SAFETY: HKU is a predefined key; both HSTRINGs are NUL-terminated and outlive the call.
    let rc = unsafe {
        RegLoadKeyW(
            HKU,
            &HSTRING::from(name.as_str()),
            &HSTRING::from(file.as_os_str()),
        )
    };
    if rc.is_err() {
        return Err(io::Error::from_raw_os_error(rc.0 as i32));
    }
    let mut hive = UserHive {
        key: None,
        loaded: Some(name.clone()),
    };
    // Thu hẹp khe giữa lần kiểm và `RegLoadKeyW`: kiểm lại reparse bằng `symlink_metadata` (không mở handle, chạy được khi
    // hive đang giữ file độc quyền). Đã thành liên kết → `hive` drop, gỡ ngay; cùng câu `unsafe_hive`.
    check_no_reparse(sid, file).map_err(io::Error::other)?;
    // Mở lỗi → `hive` drop, gỡ ngay.
    hive.key =
        Some(RegKey::predef(HKEY_USERS).open_subkey_with_flags(&name, KEY_READ | KEY_WRITE)?);
    Ok(hive)
}

/// Câu cố định khi `NTUSER.DAT` của user đích không an toàn để nạp (chỉ kèm SID, không kèm đường dẫn).
fn unsafe_hive(sid: &Sid) -> WinError {
    WinError::Invalid(format!(
        "không nạp hồ sơ registry của user {}: thư mục hồ sơ hoặc NTUSER.DAT là liên kết, có nhiều liên kết cứng, \
         hoặc không thuộc user đó, SYSTEM hay Administrators",
        sid.0
    ))
}

/// SID được làm chủ `NTUSER.DAT` của `sid`: chính user đó, SYSTEM, Administrators.
const HIVE_OWNERS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// Kiểm (1) của [`check_hive_file`]: thư mục hồ sơ và `NTUSER.DAT` không phải reparse point. Chỉ `symlink_metadata`
/// (không mở handle), nên chạy lại được ngay sau `RegLoadKeyW` khi hive đang giữ file độc quyền.
fn check_no_reparse(sid: &Sid, file: &std::path::Path) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    let reparse = |p: &std::path::Path| -> Result<bool> {
        let m =
            std::fs::symlink_metadata(p).ctx(format!("kiểm hồ sơ registry của user {}", sid.0))?;
        Ok(m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
    };
    let dir = file
        .parent()
        .ok_or_else(|| WinError::Invalid(format!("đường hồ sơ của user {} không hợp lệ", sid.0)))?;
    if reparse(dir)? || reparse(file)? {
        return Err(unsafe_hive(sid));
    }
    Ok(())
}

/// Trước `RegLoadKeyW` bằng quyền admin + `SeBackup`/`SeRestore` (lead chính, P4-3b): thư mục hồ sơ do user đích kiểm
/// soát, nên user đó có thể trỏ `NTUSER.DAT` sang hive khác. Đòi:
/// 1. thư mục hồ sơ và `NTUSER.DAT` không phải reparse point (junction, symlink);
/// 2. `NTUSER.DAT` có đúng một liên kết cứng;
/// 3. chủ sở hữu `NTUSER.DAT` là SID đích, SYSTEM hoặc Administrators.
///
/// Không đạt → [`unsafe_hive`], không nạp. File mở bằng `FILE_FLAG_OPEN_REPARSE_POINT` (không đi theo liên kết) để đọc số
/// liên kết và chủ sở hữu. Còn khe giữa lần kiểm và lần `RegLoadKeyW` mở lại theo đường dẫn (hive cần mở độc quyền,
/// không giữ handle qua được); `load_into_users` thu hẹp khe bằng cách kiểm lại (1) ngay sau khi nạp.
pub(crate) fn check_hive_file(sid: &Sid, file: &std::path::Path) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, GetFileInformationByHandle,
        READ_CONTROL,
    };
    let what = || format!("kiểm hồ sơ registry của user {}", sid.0);
    check_no_reparse(sid, file)?;
    let f = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0)
        .share_mode(7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(file)
        .ctx(what())?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `f` is an open file handle; `info` is a valid out-pointer.
    unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) }.ctx(what())?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || info.nNumberOfLinks != 1 {
        return Err(unsafe_hive(sid));
    }
    let owner = crate::hive_copy::owner_of(&f).ok_or_else(|| unsafe_hive(sid))?;
    if owner != sid.0 && !HIVE_OWNERS.contains(&owner.as_str()) {
        return Err(unsafe_hive(sid));
    }
    Ok(())
}

/// `RegUnLoadKeyW`; vài lần thử khi khóa con vừa đóng còn giữ hive.
fn unload(name: &str) -> Result<()> {
    use windows::Win32::System::Registry::{HKEY_USERS as HKU, RegUnLoadKeyW};
    use windows::core::HSTRING;
    let mut last = windows::Win32::Foundation::ERROR_SUCCESS;
    for _ in 0..20 {
        // SAFETY: HKU is a predefined key; the HSTRING is NUL-terminated and outlives the call.
        last = unsafe { RegUnLoadKeyW(HKU, &HSTRING::from(name)) };
        if last.is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(io::Error::from_raw_os_error(last.0 as i32)).ctx(format!("gỡ hive {name}"))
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

    /// Kiểm `NTUSER.DAT` trước khi nạp (lead chính): thư mục hồ sơ là junction, file có hai liên kết cứng, chủ sở hữu lạ
    /// → câu cố định chỉ kèm SID, không nạp. File thường của chính user đích → qua.
    #[test]
    fn unsafe_hive_files_are_refused_before_loading() {
        let tmp = TempDir::new("tos-test-hive-check").unwrap();
        let profile = tmp.0.join("an");
        std::fs::create_dir(&profile).unwrap();
        let file = profile.join("NTUSER.DAT");
        std::fs::write(&file, b"hive").unwrap();
        let other = Sid("S-1-5-21-7-7-7-1003".into());
        let refused = |sid: &Sid, f: &std::path::Path| {
            let e = check_hive_file(sid, f).unwrap_err().to_string();
            assert_eq!(e, unsafe_hive(sid).to_string());
            assert!(
                !e.contains("NTUSER.DAT\\") && !e.contains(&*tmp.0.to_string_lossy()),
                "{e}"
            );
        };
        // Chủ sở hữu là SID đích (hoặc Administrators khi chạy elevated): qua.
        let owner = {
            let f = std::fs::File::open(&file).unwrap();
            Sid(crate::hive_copy::owner_of(&f).unwrap())
        };
        check_hive_file(&owner, &file).unwrap();
        // (3) Chủ sở hữu lạ. Elevated: chủ mặc định là Administrators (được phép) → đổi chủ sang SID khác trước.
        if crate::privilege::is_elevated().unwrap() {
            crate::privilege::enable_privileges(&[crate::privilege::RESTORE]).unwrap();
            crate::backup::set_sddl(&file, &format!("O:{}", other.0)).unwrap();
            refused(&Sid("S-1-5-21-7-7-7-1004".into()), &file);
            crate::backup::set_sddl(&file, "O:BA").unwrap();
        } else {
            refused(&other, &file);
        }
        // (1) Thư mục hồ sơ là junction trỏ sang thư mục có NTUSER.DAT thật.
        let link = tmp.0.join("lien-ket");
        crate::walk::tests::junction(&link, &profile);
        refused(&owner, &link.join("NTUSER.DAT"));
        // Kiểm lại sau `RegLoadKeyW` chỉ dùng `symlink_metadata`: vẫn chạy khi file đang bị mở độc quyền (như hive đã
        // nạp), và bắt junction.
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _held = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&file)
                .unwrap();
            check_no_reparse(&owner, &file).unwrap();
            let e = check_no_reparse(&owner, &link.join("NTUSER.DAT")).unwrap_err();
            assert_eq!(e.to_string(), unsafe_hive(&owner).to_string());
        }
        // (2) NTUSER.DAT có liên kết cứng thứ hai (trỏ cùng hive với nơi khác).
        std::fs::hard_link(&file, tmp.0.join("hive-khac.DAT")).unwrap();
        refused(&owner, &file);
    }

    /// Chỉ tên đúng mẫu `TransferOS-<SID user>` mới bị dọn; SID của user thật đang nạp và mọi tên khác thì không.
    #[test]
    fn stale_names_match_only_our_mount_points() {
        let sid = Sid("S-1-5-21-1-2-3-1001".into());
        assert_eq!(loaded_name(&sid), "TransferOS-S-1-5-21-1-2-3-1001");
        assert_eq!(stale_sid(&loaded_name(&sid)), Some(sid.clone()));
        assert_eq!(
            stale_sid("TransferOS-S-1-12-1-4-5-6-7"),
            Some(Sid("S-1-12-1-4-5-6-7".into()))
        );
        for name in [
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001_Classes",
            ".DEFAULT",
            "S-1-5-18",
            "TransferOS-",
            "TransferOS-S-1-5-18",
            "TransferOS-S-1-5-21-1-2-3-1001_Classes",
            "TransferOS-.DEFAULT",
            "transferos-S-1-5-21-1-2-3-1001",
            "TRANSFEROS-S-1-5-21-1-2-3-1001",
            "XTransferOS-S-1-5-21-1-2-3-1001",
            "TransferOS-S-1-5-21-1-2-3-1001\\x",
            "TransferOS-TransferOS-S-1-5-21-1-2-3-1001",
            " TransferOS-S-1-5-21-1-2-3-1001",
        ] {
            assert_eq!(stale_sid(name), None, "{name}");
        }
        // Không có hive nào của Transfer OS đang nạp: không gỡ gì (không cần admin).
        assert_eq!(unload_stale_hives(), 0);
    }
}
