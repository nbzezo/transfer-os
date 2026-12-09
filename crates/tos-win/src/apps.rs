//! Đọc registry (chỉ đọc) cho quét ứng dụng đã cài (P4-1): khóa Uninstall của HKLM (nhánh 64-bit và
//! WOW6432Node) và HKCU từng user, kho gói Store/Appx theo user. Chỉ trả dữ liệu thô (tên khóa con và
//! value); lọc, khử trùng, chuẩn hóa nằm ở `tos-apps::scan`.
//!
//! Hive của user: đang đăng nhập thì đọc `HKEY_USERS\<SID>` (và `HKEY_USERS\<SID>_Classes`); không thì
//! nạp **bản chép** của `NTUSER.DAT`/`UsrClass.dat` bằng [`UserHive::load_copy`] (cần admin), không
//! nạp hive thật.

use std::io;
use std::path::Path;

use tos_model::UserProfile;
use winreg::enums::{
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD,
    REG_SZ,
};
use winreg::types::FromRegValue;
use winreg::{RegKey, RegValue};

use crate::profile::{UserHive, is_user_sid};
use crate::{Ctx, Result, WinError};

/// Khóa Uninstall nhánh gốc (64-bit trên máy 64-bit), dưới HKLM và dưới HKCU của user.
pub const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// Khóa Uninstall của app 32-bit dưới HKLM.
pub const UNINSTALL_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
/// Kho gói Appx của user, tính từ gốc hive `Classes` của user (`HKCU\Software\Classes`, file
/// `UsrClass.dat`). Mỗi khóa con là một `PackageFullName`.
pub const APPX_REPOSITORY: &str =
    r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

/// Dữ liệu một value, đủ cho quét app. Chuỗi không mở rộng biến môi trường.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegData {
    /// `REG_SZ`, `REG_EXPAND_SZ`.
    Str(String),
    /// `REG_DWORD`, `REG_QWORD`.
    Num(u64),
    /// Kiểu khác (nhị phân, nhiều chuỗi): không dùng khi quét.
    Other,
}

/// Một khóa con và các value của nó.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubkeyValues {
    /// Tên khóa con (ví dụ mã sản phẩm MSI `{…}` hoặc `PackageFullName`).
    pub name: String,
    pub values: Vec<(String, RegData)>,
}

/// Mọi khóa con trực tiếp của `HKLM\<path>` (nhìn theo nhánh 64-bit, đường dẫn `WOW6432Node` viết
/// thẳng), kèm value. Khóa không có → rỗng; khóa con không đọc được → bỏ qua.
pub fn machine_subkeys(path: &str) -> Result<Vec<SubkeyValues>> {
    match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => Ok(read_children(&KeyTree(&key), "")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).ctx(format!(r"đọc HKLM\{path}")),
    }
}

/// Khóa con của `Software\Microsoft\Windows\CurrentVersion\Uninstall` trong HKCU của `user`.
/// Hive chưa nạp: đọc bản chép của `NTUSER.DAT` (cần admin).
pub fn user_uninstall(user: &UserProfile) -> Result<Vec<SubkeyValues>> {
    check_user(user)?;
    let hive = UserHive::open(user)?;
    Ok(read_children(&HiveTree(&hive), UNINSTALL))
}

/// Gói Appx đăng ký cho `user` (khóa con của [`APPX_REPOSITORY`] trong hive `Classes` của user).
/// Hive chưa nạp: đọc bản chép của `UsrClass.dat` (cần admin).
pub fn user_packages(user: &UserProfile) -> Result<Vec<SubkeyValues>> {
    check_user(user)?;
    let classes = format!("{}_Classes", user.sid.0);
    if let Ok(key) = RegKey::predef(HKEY_USERS).open_subkey_with_flags(&classes, KEY_READ) {
        return Ok(read_children(&KeyTree(&key), APPX_REPOSITORY));
    }
    let file = Path::new(&user.profile_dir).join(r"AppData\Local\Microsoft\Windows\UsrClass.dat");
    let hive = UserHive::load_copy(&file)?;
    Ok(read_children(&HiveTree(&hive), APPX_REPOSITORY))
}

/// SID dùng để ghép đường dẫn `HKEY_USERS\…`: chỉ SID user thật, không `\`, không `_Classes`.
fn check_user(user: &UserProfile) -> Result<()> {
    if is_user_sid(&user.sid.0) {
        Ok(())
    } else {
        Err(WinError::Invalid(format!(
            "SID không phải của user: {}",
            user.sid.0
        )))
    }
}

/// Cây registry đọc được: khóa mở sẵn hoặc [`UserHive`].
trait Tree {
    fn subkeys(&self, path: &str) -> Vec<String>;
    fn values(&self, path: &str) -> io::Result<Vec<(String, RegValue<'static>)>>;
}

struct KeyTree<'a>(&'a RegKey);

impl KeyTree<'_> {
    fn open(&self, path: &str) -> io::Result<RegKey> {
        // Chuỗi rỗng mở lại chính khóa (RegOpenKeyEx với lpSubKey rỗng).
        self.0.open_subkey_with_flags(path, KEY_READ)
    }
}

impl Tree for KeyTree<'_> {
    fn subkeys(&self, path: &str) -> Vec<String> {
        self.open(path)
            .map(|k| k.enum_keys().filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    fn values(&self, path: &str) -> io::Result<Vec<(String, RegValue<'static>)>> {
        self.open(path)?
            .enum_values()
            .map(|r| {
                r.map(|(name, v)| {
                    (
                        name,
                        RegValue {
                            bytes: v.bytes.into_owned().into(),
                            vtype: v.vtype,
                        },
                    )
                })
            })
            .collect()
    }
}

struct HiveTree<'a>(&'a UserHive);

impl Tree for HiveTree<'_> {
    fn subkeys(&self, path: &str) -> Vec<String> {
        self.0.subkeys(path)
    }

    fn values(&self, path: &str) -> io::Result<Vec<(String, RegValue<'static>)>> {
        self.0.values(path)
    }
}

fn read_children(tree: &dyn Tree, path: &str) -> Vec<SubkeyValues> {
    let mut out = Vec::new();
    for name in tree.subkeys(path) {
        let sub = if path.is_empty() {
            name.clone()
        } else {
            format!(r"{path}\{name}")
        };
        if let Ok(values) = tree.values(&sub) {
            out.push(SubkeyValues {
                name,
                values: values.iter().map(|(n, v)| (n.clone(), data(v))).collect(),
            });
        }
    }
    out
}

fn data(v: &RegValue) -> RegData {
    match v.vtype {
        REG_SZ | REG_EXPAND_SZ => String::from_reg_value(v).map_or(RegData::Other, RegData::Str),
        REG_DWORD => u32::from_reg_value(v).map_or(RegData::Other, |n| RegData::Num(n.into())),
        REG_QWORD => u64::from_reg_value(v).map_or(RegData::Other, RegData::Num),
        _ => RegData::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::{HKEY_CURRENT_USER, REG_BINARY};

    #[test]
    fn value_kinds() {
        let sz = RegValue {
            bytes: "abc\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
                .into(),
            vtype: REG_SZ,
        };
        assert_eq!(data(&sz), RegData::Str("abc".into()));
        let dw = RegValue {
            bytes: 7u32.to_le_bytes().to_vec().into(),
            vtype: REG_DWORD,
        };
        assert_eq!(data(&dw), RegData::Num(7));
        let qw = RegValue {
            bytes: 9u64.to_le_bytes().to_vec().into(),
            vtype: REG_QWORD,
        };
        assert_eq!(data(&qw), RegData::Num(9));
        let bin = RegValue {
            bytes: vec![1, 2].into(),
            vtype: REG_BINARY,
        };
        assert_eq!(data(&bin), RegData::Other);
    }

    /// Đọc khóa con dưới một khóa tạm trong HKCU (không cần admin).
    #[test]
    fn reads_children_of_a_key() {
        let base = format!(r"Software\TransferOS-test\apps-{}", std::process::id());
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (root, _) = hkcu.create_subkey(&base).unwrap();
        let (a, _) = root.create_subkey("{A}").unwrap();
        a.set_value("DisplayName", &"App A").unwrap();
        a.set_value("WindowsInstaller", &1u32).unwrap();
        root.create_subkey("Empty").unwrap();
        drop(a);
        drop(root);

        let opened = hkcu.open_subkey_with_flags(&base, KEY_READ).unwrap();
        let mut got = read_children(&KeyTree(&opened), "");
        got.sort_by(|x, y| x.name.cmp(&y.name));
        drop(opened);
        hkcu.delete_subkey_all(&base).unwrap();

        assert_eq!(got.len(), 2);
        assert_eq!(got[0].name, "Empty");
        assert!(got[0].values.is_empty());
        let mut values = got[1].values.clone();
        values.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(
            values,
            vec![
                ("DisplayName".into(), RegData::Str("App A".into())),
                ("WindowsInstaller".into(), RegData::Num(1)),
            ]
        );
    }

    #[test]
    fn machine_uninstall_is_readable_without_admin() {
        let apps = machine_subkeys(UNINSTALL).unwrap();
        assert!(!apps.is_empty());
        assert!(
            machine_subkeys(r"SOFTWARE\TransferOS-test-missing")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_non_user_sid() {
        let user = UserProfile {
            sid: tos_model::Sid(r"S-1-5-21-1\..\x".into()),
            account: "x".into(),
            profile_dir: r"C:\Users\x".into(),
            is_domain: false,
        };
        assert!(user_uninstall(&user).is_err());
        assert!(user_packages(&user).is_err());
    }
}
