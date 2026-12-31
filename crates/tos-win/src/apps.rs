//! Đọc registry (chỉ đọc) cho quét ứng dụng đã cài (P4-1): khóa Uninstall của HKLM (nhánh 64-bit và
//! WOW6432Node) và HKCU từng user, kho gói Store/Appx theo user. Chỉ trả dữ liệu thô (tên khóa con và
//! value); lọc, khử trùng, chuẩn hóa nằm ở `tos-apps::scan`.
//!
//! Hive của user: đang đăng nhập thì đọc `HKEY_USERS\<SID>` (và `HKEY_USERS\<SID>_Classes`); không thì
//! nạp **bản chép** của `NTUSER.DAT`/`UsrClass.dat` bằng [`UserHive::load_copy`] (cần admin), không
//! nạp hive thật.
//!
//! [`ExportDir`]: thư mục file tạm của `winget export` (`<temp>\TransferOS-export`), DACL bảo vệ gắn
//! lúc tạo, mở theo handle không đi qua liên kết, tên file ngẫu nhiên 128 bit.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use tos_model::UserProfile;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SetKernelObjectSecurity,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ADD_FILE, FILE_GENERIC_READ, FILE_LIST_DIRECTORY, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::core::HSTRING;
use winreg::enums::{
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD,
    REG_SZ,
};
use winreg::types::FromRegValue;
use winreg::{RegKey, RegValue};

use crate::nofollow::{
    New, Open, Remove, create_child_secure, list_children, open_beneath, open_child, remove_child,
};
use crate::profile::{UserHive, is_user_sid};
use crate::walk::SHARE_ALL;
use crate::{Ctx, LocalMem, Result, WinError};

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

/// Như [`machine_subkeys`] nhưng **nghiêm**, cho planner máy đích dò "đã cài" (ADR 0014 mục 7, PR C2):
/// lỗi mở, liệt kê hay đọc khóa con nào cũng trả `Err` (máy đích không đọc được thì chặn, không coi là
/// "chưa có"). Khóa gốc không có → rỗng; khóa con biến mất giữa lúc liệt kê và lúc đọc → bỏ qua.
pub fn machine_subkeys_strict(path: &str) -> Result<Vec<SubkeyValues>> {
    let what = || format!(r"đọc HKLM\{path}");
    match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => read_children_strict(&KeyTree(&key), "").ctx(what()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).ctx(what()),
    }
}

/// Như [`user_uninstall`] nhưng nghiêm như [`machine_subkeys_strict`]. Hive: [`UserHive::open_strict`]
/// (đã nạp: `HKEY_USERS\<SID>` chỉ đọc; chưa nạp: bản chép của `NTUSER.DAT`; lỗi mở khác → `Err`).
pub fn user_uninstall_strict(user: &UserProfile) -> Result<Vec<SubkeyValues>> {
    check_user(user)?;
    let hive = UserHive::open_strict(user)?;
    read_children_strict(&HiveTree(&hive), UNINSTALL).ctx(format!(r"đọc HKCU\{UNINSTALL}"))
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
    /// Như `subkeys` nhưng báo lỗi: khóa không có → rỗng; lỗi mở hay liệt kê → `Err`.
    fn try_subkeys(&self, path: &str) -> io::Result<Vec<String>>;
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

    fn try_subkeys(&self, path: &str) -> io::Result<Vec<String>> {
        match self.open(path) {
            Ok(k) => k.enum_keys().collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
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

    fn try_subkeys(&self, path: &str) -> io::Result<Vec<String>> {
        self.0.try_subkeys(path)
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

/// Như `read_children` nhưng mọi lỗi liệt kê/đọc khóa con trả `Err`; khóa con biến mất giữa lúc
/// liệt kê và lúc đọc (`NotFound`) → bỏ qua.
fn read_children_strict(tree: &dyn Tree, path: &str) -> io::Result<Vec<SubkeyValues>> {
    let mut out = Vec::new();
    for name in tree.try_subkeys(path)? {
        let sub = if path.is_empty() {
            name.clone()
        } else {
            format!(r"{path}\{name}")
        };
        match tree.values(&sub) {
            Ok(values) => out.push(SubkeyValues {
                name,
                values: values.iter().map(|(n, v)| (n.clone(), data(v))).collect(),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn data(v: &RegValue) -> RegData {
    match v.vtype {
        REG_SZ | REG_EXPAND_SZ => String::from_reg_value(v).map_or(RegData::Other, RegData::Str),
        REG_DWORD => u32::from_reg_value(v).map_or(RegData::Other, |n| RegData::Num(n.into())),
        REG_QWORD => u64::from_reg_value(v).map_or(RegData::Other, RegData::Num),
        _ => RegData::Other,
    }
}

/// Tên thư mục file tạm của `winget export` dưới thư mục tạm của tiến trình.
pub const EXPORT_DIR: &str = "TransferOS-export";

/// Trần kích thước file export đọc vào (file thật vài chục KB).
const EXPORT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Chia sẻ của handle thư mục: không chia sẻ xóa, nên không ai đổi tên hay xóa thư mục khi đang dùng.
const KEEP_SHARE: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0;

/// Thư mục `<temp>\TransferOS-export` đã mở bằng handle: chủ sở hữu là tài khoản đang chạy, DACL
/// được bảo vệ (không kế thừa từ `%TEMP%`) chỉ cho tài khoản đang chạy, SYSTEM, Administrators,
/// kế thừa xuống file con (file winget tạo ra). File trong đó chỉ đọc/xóa theo handle, không đi qua
/// liên kết.
#[derive(Debug)]
pub struct ExportDir {
    dir: File,
    path: PathBuf,
}

impl ExportDir {
    /// Mở (chưa có thì tạo) `temp\TransferOS-export`. `temp` là thư mục tạm của tiến trình
    /// (`std::env::temp_dir()`), đã tin cậy. Thư mục mới: DACL gắn ngay lúc tạo; đã có: là liên kết
    /// thì lỗi, không thì đặt lại chủ sở hữu và DACL bảo vệ.
    pub fn open(temp: &Path) -> Result<Self> {
        let me = crate::profile::current_user_sid()?;
        Self::open_with(
            temp,
            &format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        )
    }

    fn open_with(temp: &Path, sddl: &str) -> Result<Self> {
        let path = std::path::absolute(temp)
            .ctx(format!("đường dẫn {}", temp.display()))?
            .join(EXPORT_DIR);
        let parent = open_beneath(
            temp,
            Path::new(""),
            Open::Dir,
            FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_ADD_FILE.0,
            SHARE_ALL,
        )?;
        let access = FILE_LIST_DIRECTORY.0
            | FILE_TRAVERSE.0
            | FILE_ADD_FILE.0
            | READ_CONTROL.0
            | WRITE_DAC.0
            | WRITE_OWNER.0;
        let name = OsStr::new(EXPORT_DIR);
        let dir = match create_child_secure(&parent, name, New::Dir, access, KEEP_SHARE, sddl) {
            Ok(dir) => dir,
            Err(WinError::Io { source, .. }) if source.kind() == io::ErrorKind::AlreadyExists => {
                // Mở lại không theo liên kết (liên kết → lỗi), rồi khóa lại DACL.
                let dir = open_child(&parent, name, Open::Dir, access, KEEP_SHARE)?;
                set_protected(&dir, sddl)?;
                dir
            }
            Err(e) => return Err(e),
        };
        Ok(Self { dir, path })
    }

    /// Đường dẫn tuyệt đối của thư mục.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Tên file mới, chưa tạo: 128 bit ngẫu nhiên (hex) + `.json`.
    pub fn new_name(&self) -> Result<String> {
        Ok(format!("{}.json", crate::pipe::random_hex(16)?))
    }

    /// Tạo file mới `name` (đã có, kể cả liên kết cùng tên → lỗi) theo handle thư mục, mở để ghi, chỉ chia sẻ đọc.
    /// DACL kế thừa từ thư mục. Dùng làm stdout của `winget source export` (P6-3 I-2).
    pub fn create(&self, name: &str) -> Result<File> {
        open_child(
            &self.dir,
            OsStr::new(name),
            Open::NewFile,
            windows::Win32::Storage::FileSystem::FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ.0,
        )
    }

    /// Đọc file `name` trong thư mục theo handle, không theo liên kết. Không có → `None`; lớn hơn
    /// 16 MiB → lỗi.
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let mut f = match open_child(
            &self.dir,
            OsStr::new(name),
            Open::File,
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ.0,
        ) {
            Ok(f) => f,
            Err(WinError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        (&mut f)
            .take(EXPORT_MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .ctx("đọc file danh sách winget")?;
        if bytes.len() as u64 > EXPORT_MAX_BYTES {
            return Err(WinError::Invalid(
                "file danh sách winget quá lớn".to_string(),
            ));
        }
        Ok(Some(bytes))
    }

    /// Xóa file `name` theo handle (không có → `Ok`; liên kết → xóa chính liên kết).
    pub fn remove(&self, name: &str) -> Result<()> {
        remove_child(&self.dir, OsStr::new(name), Remove::File)
    }

    /// Xóa mọi file sót trong thư mục (lần chạy trước bị dừng giữa chừng). Trả (số đã xóa, số không
    /// xóa được); thư mục con không xóa, tính là không xóa được.
    pub fn cleanup(&self) -> (usize, usize) {
        let Ok(children) = list_children(&self.dir) else {
            return (0, 1);
        };
        let mut done = (0, 0);
        for c in children {
            match remove_child(&self.dir, &c.name, Remove::File) {
                Ok(()) => done.0 += 1,
                Err(_) => done.1 += 1,
            }
        }
        done
    }
}

/// Đặt nguyên văn chủ sở hữu và DACL được bảo vệ của `sddl` lên handle (mở với `WRITE_DAC`,
/// `WRITE_OWNER`), như `staging.rs`.
pub(crate) fn set_protected(f: &File, sddl: &str) -> Result<()> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: HSTRING is NUL-terminated and alive; `sd` receives a LocalAlloc'd descriptor.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .ctx(format!("SDDL không hợp lệ: {sddl}"))?;
    let _sd = LocalMem(sd.0);
    let info = OWNER_SECURITY_INFORMATION.0
        | DACL_SECURITY_INFORMATION.0
        | PROTECTED_DACL_SECURITY_INFORMATION.0;
    // SAFETY: handle is open with WRITE_DAC/WRITE_OWNER; `sd` is valid until `_sd` drops.
    unsafe {
        SetKernelObjectSecurity(
            HANDLE(f.as_raw_handle()),
            OBJECT_SECURITY_INFORMATION(info),
            sd,
        )
    }
    .ctx("đặt DACL bảo vệ")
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

    /// Cây giả: khóa con `{A}` đọc được, `{Gone}` biến mất sau khi liệt kê, `{Denied}` lỗi đọc
    /// (tùy `denied`); `fail_list`: liệt kê lỗi.
    struct FakeTree {
        denied: bool,
        fail_list: bool,
    }

    impl Tree for FakeTree {
        fn subkeys(&self, path: &str) -> Vec<String> {
            self.try_subkeys(path).unwrap_or_default()
        }

        fn try_subkeys(&self, _: &str) -> io::Result<Vec<String>> {
            if self.fail_list {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mut v = vec!["{A}".to_string(), "{Gone}".to_string()];
            if self.denied {
                v.push("{Denied}".into());
            }
            Ok(v)
        }

        fn values(&self, path: &str) -> io::Result<Vec<(String, RegValue<'static>)>> {
            match path {
                r"U\{A}" => Ok(vec![(
                    "DisplayName".into(),
                    RegValue {
                        bytes: b"A\0\0\0".to_vec().into(),
                        vtype: REG_SZ,
                    },
                )]),
                r"U\{Gone}" => Err(io::ErrorKind::NotFound.into()),
                _ => Err(io::ErrorKind::PermissionDenied.into()),
            }
        }
    }

    /// Đường nghiêm (PR C2): lỗi đọc khóa con hay lỗi liệt kê → `Err`; khóa con biến mất → bỏ qua.
    /// Đường cũ (phía nguồn) vẫn bỏ qua khóa con lỗi.
    #[test]
    fn strict_read_reports_subkey_errors() {
        let names = |v: Vec<SubkeyValues>| v.into_iter().map(|k| k.name).collect::<Vec<_>>();
        let ok = FakeTree {
            denied: false,
            fail_list: false,
        };
        let got = read_children_strict(&ok, "U").unwrap();
        assert_eq!(
            got[0].values,
            [("DisplayName".into(), RegData::Str("A".into()))]
        );
        assert_eq!(names(got), ["{A}"]);
        let denied = FakeTree {
            denied: true,
            fail_list: false,
        };
        assert_eq!(
            read_children_strict(&denied, "U").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(names(read_children(&denied, "U")), ["{A}"]);
        let list = FakeTree {
            denied: false,
            fail_list: true,
        };
        assert!(read_children_strict(&list, "U").is_err());
    }

    #[test]
    fn machine_uninstall_strict_matches_lenient_without_errors() {
        let strict = machine_subkeys_strict(UNINSTALL).unwrap();
        assert!(!strict.is_empty());
        assert!(strict.len() <= machine_subkeys(UNINSTALL).unwrap().len());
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

    /// Thư mục export: DACL bảo vệ (tài khoản chạy, SYSTEM, Administrators), mở lại được, đọc/xóa
    /// theo tên, dọn file sót. Không cần admin.
    #[test]
    fn export_dir_lifecycle() {
        let temp = crate::TempDir::new("tos-export").unwrap();
        let me = crate::profile::current_user_sid().unwrap();
        let d = ExportDir::open(&temp.0).unwrap();
        assert_eq!(d.path(), temp.0.join(EXPORT_DIR));
        let sddl = crate::walk::read_sddl(d.path()).unwrap();
        assert!(sddl.starts_with(&format!("O:{me}")), "{sddl}");
        assert!(sddl.contains("D:P"), "{sddl}");
        for who in [me.as_str(), "SY", "BA"] {
            assert!(sddl.contains(&format!(";;;{who})")), "{who}: {sddl}");
        }
        assert!(
            !sddl.contains(";;;WD)") && !sddl.contains(";;;BU)"),
            "{sddl}"
        );

        let a = d.new_name().unwrap();
        let b = d.new_name().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32 + ".json".len());
        assert!(
            a.trim_end_matches(".json")
                .bytes()
                .all(|c| c.is_ascii_hexdigit())
        );

        assert_eq!(d.read(&a).unwrap(), None);
        std::fs::write(d.path().join(&a), b"{}").unwrap();
        // File tạo trong thư mục kế thừa DACL bảo vệ, không kế thừa từ %TEMP%.
        let file_sddl = crate::walk::read_sddl(&d.path().join(&a)).unwrap();
        assert!(!file_sddl.contains(";;;BU)"), "{file_sddl}");
        assert_eq!(d.read(&a).unwrap().as_deref(), Some(&b"{}"[..]));
        d.remove(&a).unwrap();
        assert_eq!(d.read(&a).unwrap(), None);
        d.remove(&a).unwrap();
        assert!(d.read(r"..\x").is_err());

        std::fs::write(d.path().join(&a), b"1").unwrap();
        std::fs::write(d.path().join(&b), b"2").unwrap();
        drop(d);
        // Mở lại thư mục đã có: dọn file sót.
        let d = ExportDir::open(&temp.0).unwrap();
        assert_eq!(d.cleanup(), (2, 0));
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    /// `TransferOS-export` là junction (ai đó đặt trước) → từ chối, không đi theo.
    #[test]
    fn export_dir_rejects_junction() {
        let temp = crate::TempDir::new("tos-export-j").unwrap();
        let target = temp.0.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        crate::walk::tests::junction(&temp.0.join(EXPORT_DIR), &target);
        assert!(ExportDir::open(&temp.0).is_err());
    }
}
