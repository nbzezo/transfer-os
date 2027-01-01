//! Khóa registry của ứng dụng (P4-3 phần W): thu cây khóa trên máy nguồn, áp
//! `ItemKind::RegistryKey` trên máy đích và hoàn tác.
//!
//! - **Thu** (máy nguồn, chỉ đọc): [`collect_key_tree`] đọc một khóa và mọi khóa con, mỗi khóa
//!   một `RegistryItem` (đường dẫn đầy đủ dưới hive, value thô đúng kiểu `RegData`, SDDL chủ sở
//!   hữu/nhóm/DACL như file). Hive của user đọc qua [`SourceHive::user`]: `HKEY_USERS\<SID>` nếu
//!   user đang đăng nhập, không thì bản chép `NTUSER.DAT` (`hive_copy`).
//!   Không đi theo liên kết registry: mọi khóa mở bằng `REG_OPTION_OPEN_LINK`, khóa là liên kết
//!   thì bỏ + cảnh báo. Trần độ sâu, số khóa, tổng byte value ([`Limits`]): vượt thì dừng phần
//!   đó + cảnh báo tiếng Việt, không lỗi cả lượt. Khóa không có → rỗng. Danh sách cấm **đọc**
//!   ([`READ_BLOCKED_KEYS`]: `HKLM\SAM`, `HKLM\SECURITY`) tách khỏi danh sách cấm **ghi**: bị từ
//!   chối bất kể quy tắc nói gì; vùng chỉ cấm ghi (`Classes`, `Run`...) vẫn thu được.
//! - **Thứ tự**: một cây khóa bung thành nhiều `RegistryItem`, khóa cha đứng trước khóa con.
//!   Bên gọi áp theo đúng thứ tự đó (cha trước con) và hoàn tác ngược lại (con trước cha, tức thứ
//!   tự ngược của journal). Applier vẫn đúng nếu lệch thứ tự: khóa con áp trước làm khóa cha "đã
//!   có", bản sao lưu của cha khi đó chứa luôn khóa con vừa tạo, hoàn tác ngược vẫn về trạng thái cũ.
//! - **Áp** (máy đích): [`RegistryApplier`]. Ghi trước (write-ahead): khóa đã có → `RegSaveKeyExW`
//!   cả cây vào file `Journal::reserve_backup()` (cần `SeBackupPrivilege`), flush, `record`, rồi
//!   mới ghi; khóa chưa có → `record` với `backup: None` cho **cấp đầu tiên chưa có** (hoàn tác
//!   xóa luôn các khóa cha do Transfer OS tạo). Value trùng tên: ghi đè (bản cũ nằm trong sao lưu),
//!   riêng `ConflictPolicy::Skip` giữ value có sẵn; value chỉ có ở máy đích giữ nguyên. SID trong
//!   SDDL đổi bằng `remap_sddl`, đường dẫn trong `Sz`/`ExpandSz`/`MultiSz` đổi theo
//!   `ApplyContext::path_rewrites` (`Binary` và `Other` giữ nguyên byte).
//! - **Hoàn tác** lặp lại được: `backup: None` → xóa cây khóa nếu có (cây có liên kết bị lớp kiểm
//!   động từ chối; hàm xóa cấp thấp cũng không bao giờ đi theo liên kết); có backup → `RegRestoreKeyW(REG_FORCE_RESTORE)` thay cả cây
//!   bằng bản cũ (cần `SeRestorePrivilege`). Mục của user hoàn tác vào hive của
//!   `JournalEntry::user` (`settings::hive::UserHives`), không vào HKCU của tiến trình.
//! - Khóa nguy hiểm bị từ chối khi áp **và** khi hoàn tác, kiểm ngay trong applier (gói tự dựng
//!   cũng không qua được). Hai lớp, cả hai chạy ở **cả áp lẫn hoàn tác**:
//!   1. *Tĩnh* trên đường dẫn ([`blocked_reason`]): khớp một mẫu [`BLOCKED_KEYS`]; hoặc là **tổ
//!      tiên** (tiền tố đúng, từ gốc hive) của đường cố định của một mẫu — sinh tự động từ
//!      `pattern` và [`BlockedKey::homes`] (`Software\Microsoft\Windows\CurrentVersion` là tổ tiên
//!      của `Run`, `SYSTEM` của `Services`, `Software\Microsoft\Windows NT\CurrentVersion` của
//!      `Image File Execution Options`); hoặc nằm trong [`TOO_BROAD_KEYS`] (bổ sung).
//!   2. *Động* trên cây con **hiện có** ở máy đích: trước khi sao lưu/ghi đè một khóa đã có, trước
//!      `RegRestoreKeyW` và trước khi xóa cây khi hoàn tác, applier duyệt cây đó (mở
//!      `REG_OPTION_OPEN_LINK`, không đi theo liên kết, trần độ sâu/số khóa như [`Limits`]). Có hậu
//!      duệ khớp danh sách chặn (kể cả mẫu ở bất kỳ vị trí nào như `Policies`, `Run`, `Classes`),
//!      có liên kết registry, hoặc vượt trần duyệt → từ chối cả mục: lúc áp ra `Failed`, lúc hoàn
//!      tác trả lỗi kèm việc cần làm tay; không sao lưu, khôi phục hay xóa một phần. Bản sao lưu
//!      chỉ được tạo sau khi cây đã qua lớp này.
//! - Hive lớp riêng của user (`HKEY_USERS\<SID>_Classes`, UsrClass.dat) không có đường mở:
//!   `RegHive::User(sid)` chỉ dẫn tới hive chính, SID dạng `…_Classes` bị `check_sid` từ chối.
//! - Không log hay đưa nội dung value vào thông báo (ADR 0008): chỉ khóa và số value.

use std::ffi::c_void;
use std::fmt;
use std::fs::OpenOptions;
use std::io;
use std::marker::PhantomData;
use std::path::Path;

use tos_model::{
    Applier, ApplyContext, ConflictPolicy, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, PathRoot, RegData, RegHive, RegValue,
    RegView, RegistryItem, Sid, UserProfile, remap_sddl,
};
use windows::Wdk::System::Registry::NtDeleteKey;
use windows::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
    GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER};
use windows::Win32::System::Registry::{
    HKEY, KEY_CREATE_SUB_KEY, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE, REG_CREATE_KEY_DISPOSITION, REG_FORCE_RESTORE,
    REG_LATEST_FORMAT, REG_LINK, REG_OPENED_EXISTING_KEY, REG_OPTION_NON_VOLATILE,
    REG_OPTION_OPEN_LINK, REG_SAM_FLAGS, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
    RegEnumKeyExW, RegEnumValueW, RegGetKeySecurity, RegOpenKeyExW, RegQueryValueExW,
    RegRestoreKeyW, RegSaveKeyExW, RegSetKeySecurity, RegSetValueExW,
};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR, w};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};

use crate::hive_copy::{HiveCopy, LoadedCopy};
use crate::settings::common::check_sid;
use crate::settings::env::rewrite_paths;
use crate::settings::hive::{UserHive, UserHives};
use crate::{Ctx, LocalMem, Result, WinError};

/// `Applier::name()` và `JournalEntry::owner`.
pub const NAME: &str = "registry";

// ---- giới hạn ----

/// Trần khi thu một cây khóa. Vượt → dừng phần đó + cảnh báo, không lỗi cả lượt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Số cấp khóa con tối đa dưới khóa gốc (khóa gốc là cấp 0); sâu hơn thì bỏ khóa con.
    pub max_depth: usize,
    /// Số khóa tối đa của cả cây; đủ thì dừng thu.
    pub max_keys: usize,
    /// Tổng byte dữ liệu value tối đa của cả cây; vượt thì dừng thu từ khóa làm vượt.
    pub max_value_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_keys: 10_000,
            max_value_bytes: 64 * 1024 * 1024,
        }
    }
}

// ---- đường dẫn khóa và danh sách chặn ----

/// Tách đường dẫn khóa dưới hive (`Software\Zalo`) thành từng tên. Bỏ `\` ở hai đầu; rỗng, tên
/// rỗng giữa đường (`a\\b`), tên dài quá 255 ký tự hoặc có NUL → lỗi (dữ liệu không tin cậy).
pub fn parse_key(key: &str) -> std::result::Result<Vec<&str>, String> {
    let trimmed = key.trim_matches('\\');
    if trimmed.is_empty() {
        return Err("đường dẫn khóa registry rỗng (cả hive)".into());
    }
    let comps: Vec<&str> = trimmed.split('\\').collect();
    for c in &comps {
        if c.is_empty() || c.contains('\0') || c.encode_utf16().count() > 255 {
            return Err(format!("đường dẫn khóa registry không hợp lệ: {key}"));
        }
    }
    Ok(comps)
}

/// Hive mà một mẫu chặn áp dụng.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockScope {
    /// Chỉ `HKEY_LOCAL_MACHINE`, khớp từ gốc hive.
    MachineRoot,
    /// Mọi hive (HKLM và HKCU của user), khớp ở **bất kỳ vị trí nào** trong đường dẫn.
    Anywhere,
}

/// Một mẫu khóa bị từ chối khi áp/hoàn tác.
#[derive(Clone, Copy, Debug)]
pub struct BlockedKey {
    pub scope: BlockScope,
    /// Dãy tên khóa liên tiếp, phân cách `\`, so không phân biệt hoa thường; tên kết thúc `*`
    /// khớp tiền tố của một tên (`Run*` khớp `Run`, `RunOnce`). So theo từng tên, không theo
    /// tiền tố chuỗi thô: `Software\ClassesX` không khớp `Software\Classes`.
    pub pattern: &'static str,
    /// Lý do (tiếng Việt) đưa vào thông báo.
    pub reason: &'static str,
    /// Khóa cha cố định đã biết của mẫu `Anywhere` (từ gốc hive, đã bỏ `WOW6432Node`; `""` = gốc
    /// hive). Mọi tiền tố đúng của `home\pattern` là tổ tiên của vùng bị chặn nên cũng bị từ chối
    /// (ghi đè/hoàn tác cả cây tổ tiên sẽ chạm vùng bị chặn). Mẫu `MachineRoot` khớp từ gốc nên
    /// tổ tiên sinh thẳng từ `pattern`, để trống.
    pub homes: &'static [&'static str],
}

/// Khóa bị từ chối ghi. Trước khi so, mọi tên `WOW6432Node` bị bỏ khỏi đường dẫn, nên mỗi mẫu
/// chặn cả nhánh 32-bit (`SOFTWARE\WOW6432Node\Classes` = `SOFTWARE\Classes`).
pub const BLOCKED_KEYS: &[BlockedKey] = &[
    BlockedKey {
        scope: BlockScope::MachineRoot,
        pattern: "SYSTEM",
        reason: "cấu hình hệ thống (HKLM\\SYSTEM: service, driver, ControlSet)",
        homes: &[],
    },
    BlockedKey {
        scope: BlockScope::MachineRoot,
        pattern: "SAM",
        reason: "cơ sở dữ liệu tài khoản (SAM)",
        homes: &[],
    },
    BlockedKey {
        scope: BlockScope::MachineRoot,
        pattern: "SECURITY",
        reason: "chính sách bảo mật cục bộ (SECURITY)",
        homes: &[],
    },
    BlockedKey {
        scope: BlockScope::MachineRoot,
        pattern: "HARDWARE",
        reason: "thông tin phần cứng (HARDWARE)",
        homes: &[],
    },
    BlockedKey {
        scope: BlockScope::MachineRoot,
        pattern: "BCD00000000",
        reason: "cấu hình khởi động (BCD)",
        homes: &[],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"CurrentControlSet\Services",
        reason: "service và driver (Services)",
        homes: &["SYSTEM"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"ControlSet*\Services",
        reason: "service và driver (Services)",
        homes: &["SYSTEM"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Software\Classes",
        reason: "liên kết file, ProgID và COM (Classes) — đi đường cài đặt riêng",
        homes: &[""],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Classes\CLSID",
        reason: "đăng ký COM (CLSID)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: "Policies",
        reason: "chính sách (Policies)",
        homes: &["Software", r"Software\Microsoft\Windows\CurrentVersion"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows\CurrentVersion\Run*",
        reason: "chương trình tự chạy (Run, RunOnce)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: "Image File Execution Options",
        reason: "chặn/thay chương trình khi chạy (Image File Execution Options)",
        homes: &[r"Software\Microsoft\Windows NT\CurrentVersion"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: "SilentProcessExit",
        reason: "chạy chương trình khi tiến trình thoát (SilentProcessExit)",
        homes: &[r"Software\Microsoft\Windows NT\CurrentVersion"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows NT\CurrentVersion\Winlogon",
        reason: "đăng nhập Windows (Winlogon)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows NT\CurrentVersion\Windows",
        reason: "DLL nạp vào mọi chương trình (AppInit_DLLs)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows NT\CurrentVersion\ProfileList",
        reason: "danh sách hồ sơ user (ProfileList)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Active Setup\Installed Components",
        reason: "lệnh chạy khi đăng nhập (Active Setup)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Command Processor",
        reason: "lệnh tự chạy của cmd (Command Processor)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
        reason: "thư mục hệ thống của user (Shell Folders)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        reason: "thư mục hệ thống của user (User Shell Folders)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
        reason: "tiện ích nạp vào Explorer (Browser Helper Objects)",
        homes: &["Software"],
    },
    BlockedKey {
        scope: BlockScope::Anywhere,
        pattern: r"Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad",
        reason: "đối tượng Explorer tự nạp (ShellServiceObjectDelayLoad)",
        homes: &["Software"],
    },
];

/// Khóa dùng chung quá rộng để ghi đè/hoàn tác cả cây (so nguyên đường dẫn, bỏ `WOW6432Node`).
/// Chỉ là phần bổ sung: tổ tiên của mọi mẫu trong [`BLOCKED_KEYS`] đã được sinh tự động
/// (xem [`BlockedKey::homes`]); các mục dưới đây cũng nằm trong số đó (có test).
pub const TOO_BROAD_KEYS: &[&str] = &[
    "Software",
    r"Software\Microsoft",
    r"Software\Microsoft\Windows",
    r"Software\Microsoft\Windows\CurrentVersion",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer",
    r"Software\Microsoft\Windows NT",
    r"Software\Microsoft\Windows NT\CurrentVersion",
];

/// Khóa bị từ chối **đọc** trên máy nguồn bất kể quy tắc (bí mật tài khoản, chính sách bảo mật),
/// tách khỏi danh sách cấm ghi [`BLOCKED_KEYS`]. Khớp từ gốc `HKEY_LOCAL_MACHINE`, theo từng tên,
/// không phân biệt hoa thường.
pub const READ_BLOCKED_KEYS: &[BlockedKey] = &[
    BlockedKey {
        scope: BlockScope::MachineRoot,
        pattern: "SAM",
        reason: "cơ sở dữ liệu tài khoản (SAM) không bao giờ được đọc",
        homes: &[],
    },
    BlockedKey {
        scope: BlockScope::MachineRoot,
        pattern: "SECURITY",
        reason: "chính sách bảo mật và bí mật LSA (SECURITY) không bao giờ được đọc",
        homes: &[],
    },
];

/// Lý do từ chối đọc `comps` của `hive` trên máy nguồn; `None` = được đọc.
fn read_blocked(hive: &RegHive, comps: &[&str]) -> Option<&'static str> {
    if !matches!(hive, RegHive::LocalMachine) {
        return None;
    }
    READ_BLOCKED_KEYS
        .iter()
        .find(|b| {
            let pat: Vec<&str> = b.pattern.split('\\').collect();
            comps.len() >= pat.len() && pat.iter().zip(comps).all(|(p, n)| name_matches(p, n))
        })
        .map(|b| b.reason)
}

fn name_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix)),
        None => name.eq_ignore_ascii_case(pattern),
    }
}

/// Các đường cố định (từ gốc hive, đã bỏ `WOW6432Node`) nơi mẫu `b` nằm: `MachineRoot` là chính
/// mẫu, `Anywhere` là `home\pattern` với mỗi [`BlockedKey::homes`].
fn fixed_paths(b: &BlockedKey) -> Vec<Vec<&'static str>> {
    let pat = || b.pattern.split('\\');
    match b.scope {
        BlockScope::MachineRoot => vec![pat().collect()],
        BlockScope::Anywhere => b
            .homes
            .iter()
            .map(|h| {
                h.split('\\')
                    .filter(|c| !c.is_empty())
                    .chain(pat())
                    .collect()
            })
            .collect(),
    }
}

/// `norm` (đã bỏ `WOW6432Node`) là tổ tiên — tiền tố đúng, khớp từ gốc hive — của một đường cố
/// định trong [`BLOCKED_KEYS`] → lý do của mẫu đó. Sinh từ danh sách chặn, không liệt kê tay.
fn ancestor_of_blocked(hive: &RegHive, norm: &[&str]) -> Option<&'static str> {
    BLOCKED_KEYS
        .iter()
        .filter(|b| b.scope == BlockScope::Anywhere || matches!(hive, RegHive::LocalMachine))
        .find(|b| {
            fixed_paths(b).iter().any(|full| {
                norm.len() < full.len() && full.iter().zip(norm).all(|(p, n)| name_matches(p, n))
            })
        })
        .map(|b| b.reason)
}

/// Lý do từ chối ghi khóa `comps` (đã qua [`parse_key`]) của `hive`; `None` = được ghi.
/// Từ chối: khớp một mẫu [`BLOCKED_KEYS`]; là tổ tiên của đường cố định của một mẫu
/// ([`ancestor_of_blocked`]); hoặc nằm trong [`TOO_BROAD_KEYS`] (bổ sung).
fn blocked_comps(hive: &RegHive, comps: &[&str]) -> Option<String> {
    let norm: Vec<&str> = comps
        .iter()
        .copied()
        .filter(|c| !c.eq_ignore_ascii_case("WOW6432Node"))
        .collect();
    if norm.is_empty() {
        return Some("khóa quá rộng (cả hive)".into());
    }
    for b in BLOCKED_KEYS {
        let pat: Vec<&str> = b.pattern.split('\\').collect();
        let hit = match b.scope {
            BlockScope::MachineRoot => {
                matches!(hive, RegHive::LocalMachine)
                    && norm.len() >= pat.len()
                    && pat.iter().zip(&norm).all(|(p, n)| name_matches(p, n))
            }
            BlockScope::Anywhere => norm
                .windows(pat.len())
                .any(|w| pat.iter().zip(w).all(|(p, n)| name_matches(p, n))),
        };
        if hit {
            return Some(b.reason.into());
        }
    }
    if let Some(reason) = ancestor_of_blocked(hive, &norm) {
        return Some(format!(
            "khóa cha của vùng bị chặn ({reason}), quá rộng để ghi đè hay hoàn tác cả cây"
        ));
    }
    let joined = norm.join("\\");
    if TOO_BROAD_KEYS
        .iter()
        .any(|k| k.eq_ignore_ascii_case(&joined))
    {
        return Some("khóa dùng chung quá rộng để ghi đè cả cây".into());
    }
    None
}

/// Lý do từ chối ghi `hive\key` trên máy đích; `None` = được ghi. Đường dẫn không hợp lệ cũng
/// bị từ chối.
pub fn blocked_reason(hive: &RegHive, key: &str) -> Option<String> {
    match parse_key(key) {
        Ok(comps) => blocked_comps(hive, &comps),
        Err(e) => Some(e),
    }
}

/// Tên hiển thị `HKLM\…` / `HKCU\…` cho thông báo và log (không chứa value).
fn label(hive: &RegHive, key: &str) -> String {
    match hive {
        RegHive::LocalMachine => format!(r"HKLM\{key}"),
        RegHive::User(_) => format!(r"HKCU\{key}"),
    }
}

/// Cây con **hiện có** trên máy đích dưới khóa sắp bị ghi đè/khôi phục/xóa
/// (kết quả của [`scan_subtree`]).
#[derive(Debug, Default, PartialEq, Eq)]
struct Subtree {
    /// Đường dẫn đầy đủ dưới hive của khóa gốc và mọi hậu duệ đã duyệt.
    keys: Vec<String>,
    /// Khóa là liên kết registry (không đi vào).
    links: Vec<String>,
    /// Vượt trần duyệt (độ sâu/số khóa): mô tả, phần còn lại chưa duyệt.
    over_limit: Option<String>,
}

/// Lớp kiểm động: cây con hiện có → lý do từ chối thao tác trên **cả cây**; `None` = được.
/// Từ chối khi có hậu duệ khớp danh sách chặn (kể cả mẫu `Anywhere` như `Policies`, `Run`,
/// `Classes`), có liên kết registry, có tên khóa không hợp lệ, hoặc vượt trần duyệt (không kiểm
/// hết thì coi như không an toàn).
fn subtree_refusal(hive: &RegHive, tree: &Subtree) -> Option<String> {
    if let Some(l) = tree.links.first() {
        return Some(format!("trong cây có liên kết registry {}", label(hive, l)));
    }
    for k in &tree.keys {
        let why = match parse_key(k) {
            Ok(comps) => blocked_comps(hive, &comps),
            Err(e) => Some(e),
        };
        if let Some(why) = why {
            return Some(format!(
                "trong cây có khóa {} thuộc vùng không được đụng tới: {why}",
                label(hive, k)
            ));
        }
    }
    tree.over_limit
        .as_ref()
        .map(|o| format!("cây khóa {o} nên không kiểm hết được"))
}

// ---- RegData ↔ byte thô ----

fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn wide_units(bytes: &[u8]) -> Option<Vec<u16>> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    Some(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect(),
    )
}

fn units_to_bytes(units: impl IntoIterator<Item = u16>) -> Vec<u8> {
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}

/// Chuỗi + NUL.
fn sz_bytes(s: &str) -> Vec<u8> {
    units_to_bytes(s.encode_utf16().chain([0]))
}

/// Mỗi chuỗi + NUL, thêm NUL cuối; danh sách rỗng = hai NUL.
fn multi_sz_bytes(v: &[String]) -> Vec<u8> {
    if v.is_empty() {
        return vec![0; 4];
    }
    units_to_bytes(
        v.iter()
            .flat_map(|s| s.encode_utf16().chain([0]))
            .chain([0]),
    )
}

/// REG_SZ/REG_EXPAND_SZ: UTF-16 hợp lệ, bỏ NUL cuối, không có NUL giữa chuỗi.
fn decode_sz(bytes: &[u8]) -> Option<String> {
    let mut units = wide_units(bytes)?;
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.contains(&0) {
        return None;
    }
    String::from_utf16(&units).ok()
}

/// REG_MULTI_SZ, chỉ khi ghi lại ra đúng từng byte.
fn decode_multi_sz(bytes: &[u8]) -> Option<Vec<String>> {
    let units = wide_units(bytes)?;
    let list = if units == [0, 0] {
        Vec::new()
    } else {
        let body = units.strip_suffix(&[0, 0])?;
        body.split(|&u| u == 0)
            .map(|s| String::from_utf16(s).ok())
            .collect::<Option<Vec<_>>>()?
    };
    (multi_sz_bytes(&list) == bytes).then_some(list)
}

/// Value thô → `RegData`. Dữ liệu không khớp kiểu (DWORD khác 4 byte, chuỗi lẻ byte...) giữ
/// nguyên byte trong `Other` để áp lại y hệt.
pub fn to_reg_data(vtype: u32, data: &[u8]) -> RegData {
    let other = || RegData::Other {
        reg_type: vtype,
        hex: hex(data),
    };
    match vtype {
        0 if data.is_empty() => RegData::None,
        1 => decode_sz(data).map_or_else(other, RegData::Sz),
        2 => decode_sz(data).map_or_else(other, RegData::ExpandSz),
        3 => RegData::Binary(hex(data)),
        4 => match data {
            [a, b, c, d] => RegData::Dword(u32::from_le_bytes([*a, *b, *c, *d])),
            _ => other(),
        },
        7 => decode_multi_sz(data).map_or_else(other, RegData::MultiSz),
        11 => match <[u8; 8]>::try_from(data) {
            Ok(b) => RegData::Qword(u64::from_le_bytes(b)),
            Err(_) => other(),
        },
        _ => other(),
    }
}

/// `RegData` (từ gói, không tin cậy) → `(REG_*, byte)` để ghi; đổi đường dẫn trong chuỗi.
/// REG_LINK (6) bị từ chối: chỉ có nghĩa trong khóa liên kết, Transfer OS không tạo liên kết.
pub fn from_reg_data(
    d: &RegData,
    rewrites: &[(String, String)],
) -> std::result::Result<(u32, Vec<u8>), String> {
    let no_nul = |s: &str| {
        if s.contains('\0') {
            Err("chuỗi trong value registry chứa ký tự NUL".to_string())
        } else {
            Ok(rewrite_paths(s, rewrites))
        }
    };
    let bad_hex = || "dữ liệu hex của value registry không hợp lệ".to_string();
    Ok(match d {
        RegData::Sz(s) => (1, sz_bytes(&no_nul(s)?)),
        RegData::ExpandSz(s) => (2, sz_bytes(&no_nul(s)?)),
        RegData::MultiSz(v) => {
            let v = v
                .iter()
                .map(|s| no_nul(s))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            (7, multi_sz_bytes(&v))
        }
        RegData::Dword(v) => (4, v.to_le_bytes().to_vec()),
        RegData::Qword(v) => (11, v.to_le_bytes().to_vec()),
        RegData::Binary(h) => (3, unhex(h).ok_or_else(bad_hex)?),
        RegData::None => (0, Vec::new()),
        RegData::Other { reg_type, .. } if *reg_type == REG_LINK.0 => {
            return Err("value kiểu REG_LINK (liên kết registry) không được ghi".into());
        }
        RegData::Other { reg_type, hex } => (*reg_type, unhex(hex).ok_or_else(bad_hex)?),
    })
}

/// DACL có ACE đặt riêng (không kế thừa) hoặc chặn kế thừa (`P`), hay DACL rỗng/null: cần đặt
/// lại trên máy đích. DACL chỉ gồm ACE kế thừa (`ID`) thì để máy đích tự kế thừa từ khóa cha.
pub fn has_explicit_dacl(sddl: &str) -> bool {
    let mut depth = 0i32;
    let mut start = None;
    for (i, c) in sddl.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            'D' if depth == 0 && sddl[i..].starts_with("D:") => {
                start = Some(i + 2);
                break;
            }
            _ => {}
        }
    }
    let Some(start) = start else {
        return false;
    };
    let rest = &sddl[start..];
    let flags_end = rest.find('(').unwrap_or(rest.len());
    let flags = &rest[..flags_end];
    if flags.contains('P') || flags.starts_with("NO_ACCESS_CONTROL") {
        return true;
    }
    // Các ACE `(...)` liên tiếp; dừng ở phần sau DACL (`S:` của SACL).
    let mut aces = 0;
    let mut rest = &rest[flags_end..];
    while rest.starts_with('(') {
        let mut depth = 0i32;
        let Some(end) = rest.char_indices().find_map(|(i, c)| {
            depth += match c {
                '(' => 1,
                ')' => -1,
                _ => 0,
            };
            (depth == 0).then_some(i)
        }) else {
            return true;
        };
        let ace = &rest[1..end];
        let ace_flags = ace.split(';').nth(1).unwrap_or("");
        if !ace_flags.as_bytes().chunks(2).any(|c| c == b"ID") {
            return true;
        }
        aces += 1;
        rest = &rest[end + 1..];
    }
    aces == 0
}

// ---- handle khóa ----

/// Handle khóa registry. `owned` = tự đóng khi drop; khóa mượn (HKLM, gốc hive trong một
/// `RegKey`) không đóng và không sống quá chủ của nó (`'a`).
struct Key<'a> {
    h: HKEY,
    owned: bool,
    _owner: PhantomData<&'a RegKey>,
}

impl Key<'static> {
    fn owned(h: HKEY) -> Self {
        Self {
            h,
            owned: true,
            _owner: PhantomData,
        }
    }
}

impl<'a> Key<'a> {
    fn borrow(k: &'a RegKey) -> Self {
        Self {
            h: HKEY(k.raw_handle()),
            owned: false,
            _owner: PhantomData,
        }
    }
}

impl Drop for Key<'_> {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: handle returned by RegOpenKeyExW/RegCreateKeyExW, closed exactly once here.
            let _ = unsafe { RegCloseKey(self.h) };
        }
    }
}

fn win(e: WIN32_ERROR) -> io::Result<()> {
    if e == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(e.0 as i32))
    }
}

/// Lỗi "khóa là liên kết registry": không đi theo.
#[derive(Debug)]
struct LinkFound;

impl fmt::Display for LinkFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("khóa là liên kết registry (symbolic link), Transfer OS không đi theo")
    }
}

impl std::error::Error for LinkFound {}

fn is_link_err(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|i| i.is::<LinkFound>())
}

fn view_flag(view: RegView) -> REG_SAM_FLAGS {
    match view {
        RegView::Native => KEY_WOW64_64KEY,
        RegView::Wow64_32 => KEY_WOW64_32KEY,
    }
}

fn sam(access: u32) -> REG_SAM_FLAGS {
    REG_SAM_FLAGS(access)
}

/// Khóa liên kết có value `SymbolicLinkValue` kiểu REG_LINK (bắt buộc để liên kết hoạt động).
fn is_link(key: &Key) -> bool {
    let mut ty = REG_VALUE_TYPE::default();
    // SAFETY: handle open with KEY_QUERY_VALUE; only the type is requested, no data buffer.
    let e = unsafe {
        RegQueryValueExW(
            key.h,
            w!("SymbolicLinkValue"),
            None,
            Some(&mut ty),
            None,
            None,
        )
    };
    e == ERROR_SUCCESS && ty == REG_LINK
}

/// Mở khóa con `name` **không đi theo liên kết** (`REG_OPTION_OPEN_LINK`): nếu là liên kết thì
/// handle trỏ vào chính khóa liên kết.
fn open_raw(
    parent: &Key,
    name: &HSTRING,
    access: REG_SAM_FLAGS,
    view: RegView,
) -> io::Result<Key<'static>> {
    let mut h = HKEY::default();
    // SAFETY: parent handle is open; `name` is NUL-terminated and alive; `h` is an out-pointer.
    win(unsafe {
        RegOpenKeyExW(
            parent.h,
            name,
            Some(REG_OPTION_OPEN_LINK.0),
            access | KEY_QUERY_VALUE | view_flag(view),
            &mut h,
        )
    })?;
    Ok(Key::owned(h))
}

/// Như [`open_raw`] nhưng khóa là liên kết → lỗi [`LinkFound`].
fn open_child(
    parent: &Key,
    name: &HSTRING,
    access: REG_SAM_FLAGS,
    view: RegView,
) -> io::Result<Key<'static>> {
    let key = open_raw(parent, name, access, view)?;
    if is_link(&key) {
        return Err(io::Error::other(LinkFound));
    }
    Ok(key)
}

/// Mở `comps` dưới `root` từng cấp, không cấp nào được là liên kết. `comps` rỗng = mở lại `root`.
fn open_path(
    root: &Key,
    comps: &[&str],
    access: REG_SAM_FLAGS,
    view: RegView,
) -> io::Result<Key<'static>> {
    if comps.is_empty() {
        let mut h = HKEY::default();
        // SAFETY: root handle is open; empty sub-key name reopens the same key; `h` is an out-pointer.
        win(unsafe { RegOpenKeyExW(root.h, w!(""), None, access | view_flag(view), &mut h) })?;
        return Ok(Key::owned(h));
    }
    let mut cur: Option<Key<'static>> = None;
    for (i, c) in comps.iter().enumerate() {
        let a = if i + 1 == comps.len() {
            access
        } else {
            KEY_QUERY_VALUE
        };
        let next = open_child(cur.as_ref().unwrap_or(root), &HSTRING::from(*c), a, view)?;
        cur = Some(next);
    }
    Ok(cur.expect("comps không rỗng"))
}

/// Số tên đầu của `comps` đã có dưới `root` (dừng ở tên đầu tiên chưa có).
fn existing_prefix(root: &Key, comps: &[&str], view: RegView) -> io::Result<usize> {
    let mut cur: Option<Key<'static>> = None;
    for (i, c) in comps.iter().enumerate() {
        match open_child(
            cur.as_ref().unwrap_or(root),
            &HSTRING::from(*c),
            KEY_QUERY_VALUE,
            view,
        ) {
            Ok(k) => cur = Some(k),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(i),
            Err(e) => return Err(e),
        }
    }
    Ok(comps.len())
}

/// Mở `comps` dưới `root`, tạo cấp nào còn thiếu; không đi qua liên kết.
fn create_path(
    root: &Key,
    comps: &[&str],
    access: REG_SAM_FLAGS,
    view: RegView,
) -> io::Result<Key<'static>> {
    let mut cur: Option<Key<'static>> = None;
    for (i, c) in comps.iter().enumerate() {
        let a = if i + 1 == comps.len() {
            access
        } else {
            KEY_QUERY_VALUE | KEY_CREATE_SUB_KEY
        };
        let parent = cur.as_ref().unwrap_or(root);
        let name = HSTRING::from(*c);
        let next = match open_child(parent, &name, a, view) {
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::NotFound => create_child(parent, &name, a, view)?,
            Err(e) => return Err(e),
        };
        cur = Some(next);
    }
    Ok(cur.expect("comps không rỗng"))
}

fn create_child(
    parent: &Key,
    name: &HSTRING,
    access: REG_SAM_FLAGS,
    view: RegView,
) -> io::Result<Key<'static>> {
    let mut h = HKEY::default();
    let mut disp = REG_CREATE_KEY_DISPOSITION::default();
    // SAFETY: parent handle is open; `name` is NUL-terminated and alive; no class or security
    // attributes; `h` and `disp` are out-pointers.
    win(unsafe {
        RegCreateKeyExW(
            parent.h,
            name,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            access | KEY_QUERY_VALUE | view_flag(view),
            None,
            &mut h,
            Some(&mut disp),
        )
    })?;
    let key = Key::owned(h);
    if disp == REG_OPENED_EXISTING_KEY {
        // Có tiến trình khác vừa tạo (có thể là liên kết mà RegCreateKeyExW đã đi theo):
        // mở lại không đi theo liên kết.
        drop(key);
        return open_child(parent, name, access, view);
    }
    Ok(key)
}

/// Tên các khóa con trực tiếp (UTF-16 thô; tên khóa tối đa 255 ký tự).
fn subkey_names(key: &Key) -> io::Result<Vec<Vec<u16>>> {
    let mut out = Vec::new();
    let mut buf = [0u16; 256];
    for index in 0.. {
        let mut len = buf.len() as u32;
        // SAFETY: `buf` is alive and its length is passed in `len`; other outputs not requested.
        let e = unsafe {
            RegEnumKeyExW(
                key.h,
                index,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if e == ERROR_NO_MORE_ITEMS {
            break;
        }
        win(e)?;
        out.push(buf[..len as usize].to_vec());
    }
    Ok(out)
}

/// Một value thô. `Debug` không in dữ liệu (ADR 0008).
struct RawVal {
    name: Vec<u16>,
    vtype: u32,
    data: Vec<u8>,
}

impl fmt::Debug for RawVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawVal(type {}, {} byte)", self.vtype, self.data.len())
    }
}

/// Mọi value của khóa, giữ nguyên kiểu số (kể cả kiểu tự đặt > 11) và byte.
fn values(key: &Key) -> io::Result<Vec<RawVal>> {
    let mut out = Vec::new();
    let mut name = vec![0u16; 16_384];
    let mut data = vec![0u8; 4096];
    let mut index = 0;
    loop {
        let mut name_len = name.len() as u32;
        let mut data_len = data.len() as u32;
        let mut vtype = 0u32;
        // SAFETY: both buffers are alive and their lengths are passed in `name_len`/`data_len`.
        let e = unsafe {
            RegEnumValueW(
                key.h,
                index,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut vtype),
                Some(data.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if e == ERROR_NO_MORE_ITEMS {
            break;
        }
        if e == ERROR_MORE_DATA {
            let want = (data_len as usize).max(data.len() * 2);
            data.resize(want, 0);
            continue;
        }
        win(e)?;
        out.push(RawVal {
            name: name[..name_len as usize].to_vec(),
            vtype,
            data: data[..data_len as usize].to_vec(),
        });
        index += 1;
    }
    Ok(out)
}

fn set_value(key: &Key, name: &str, vtype: u32, data: &[u8]) -> io::Result<()> {
    // SAFETY: handle open with KEY_SET_VALUE; `name` HSTRING and `data` alive for the call.
    win(unsafe {
        RegSetValueExW(
            key.h,
            &HSTRING::from(name),
            None,
            REG_VALUE_TYPE(vtype),
            Some(data),
        )
    })
}

/// Xóa chính khóa của handle (mở bằng `REG_OPTION_OPEN_LINK` + `DELETE`: liên kết thì xóa liên
/// kết, không xóa đích).
fn delete_key(key: &Key) -> io::Result<()> {
    // SAFETY: handle is open with DELETE access; NtDeleteKey only marks that key for deletion.
    unsafe { NtDeleteKey(HANDLE(key.h.0)) }
        .ok()
        .map_err(io::Error::other)
}

/// Xóa khóa và mọi khóa con; khóa con là liên kết thì chỉ xóa liên kết.
fn delete_tree(key: &Key, view: RegView) -> io::Result<()> {
    let access = sam(DELETE.0) | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE;
    for name in subkey_names(key)? {
        match open_raw(key, &HSTRING::from_wide(&name), access, view) {
            Ok(child) if is_link(&child) => delete_key(&child)?,
            Ok(child) => delete_tree(&child, view)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    delete_key(key)
}

/// Xóa cây `comps` dưới `root` nếu có (lặp lại được). Đường dẫn đi qua liên kết → lỗi.
fn delete_path(root: &Key, comps: &[&str], view: RegView) -> io::Result<()> {
    let (last, parents) = comps.split_last().expect("comps không rỗng");
    let parent = if parents.is_empty() {
        None
    } else {
        match open_path(root, parents, KEY_QUERY_VALUE, view) {
            Ok(p) => Some(p),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    };
    let access = sam(DELETE.0) | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE;
    match open_raw(
        parent.as_ref().unwrap_or(root),
        &HSTRING::from(*last),
        access,
        view,
    ) {
        Ok(k) if is_link(&k) => delete_key(&k),
        Ok(k) => delete_tree(&k, view),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Duyệt cây con hiện có của `comps` dưới `root` (cho [`subtree_refusal`]): mở bằng
/// `REG_OPTION_OPEN_LINK`, không đi theo liên kết (ghi vào `links`), dừng ở trần độ sâu/số khóa
/// của `limits`. Khóa chưa có → cây rỗng. Không mở được một khóa con → lỗi (không kiểm được).
fn scan_subtree(root: &Key, comps: &[&str], view: RegView, limits: &Limits) -> io::Result<Subtree> {
    let mut out = Subtree::default();
    let base = comps.join("\\");
    match open_path(root, comps, KEY_ENUMERATE_SUB_KEYS, view) {
        Ok(key) => scan_into(&key, base, 0, view, limits, &mut out)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) if is_link_err(&e) => out.links.push(base),
        Err(e) => return Err(e),
    }
    Ok(out)
}

fn scan_into(
    key: &Key,
    path: String,
    depth: usize,
    view: RegView,
    limits: &Limits,
    out: &mut Subtree,
) -> io::Result<()> {
    if out.keys.len() >= limits.max_keys {
        out.over_limit = Some(format!("có hơn {} khóa", limits.max_keys));
        return Ok(());
    }
    let names = subkey_names(key)?;
    out.keys.push(path.clone());
    if names.is_empty() {
        return Ok(());
    }
    if depth >= limits.max_depth {
        out.over_limit = Some(format!("lồng nhau hơn {} cấp", limits.max_depth));
        return Ok(());
    }
    for wname in names {
        let child_path = format!(r"{path}\{}", String::from_utf16_lossy(&wname));
        match open_raw(
            key,
            &HSTRING::from_wide(&wname),
            KEY_ENUMERATE_SUB_KEYS,
            view,
        ) {
            Ok(child) if is_link(&child) => out.links.push(child_path),
            Ok(child) => scan_into(&child, child_path, depth + 1, view, limits, out)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if out.over_limit.is_some() {
            return Ok(());
        }
    }
    Ok(())
}

// ---- SDDL ----

const SD_INFO: OBJECT_SECURITY_INFORMATION = OBJECT_SECURITY_INFORMATION(
    OWNER_SECURITY_INFORMATION.0 | GROUP_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0,
);

fn sd_to_sddl(sd: PSECURITY_DESCRIPTOR) -> Result<String> {
    let mut s = PWSTR::null();
    // SAFETY: caller passes a valid descriptor; `s` receives a LocalAlloc'd string.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            SD_INFO,
            &mut s,
            None,
        )
    }
    .ctx("ConvertSecurityDescriptorToStringSecurityDescriptorW")?;
    let _s = LocalMem(s.0.cast());
    // SAFETY: `s` is a NUL-terminated UTF-16 string from the call above.
    unsafe { s.to_string() }.map_err(|e| WinError::Invalid(e.to_string()))
}

/// Mô tả bảo mật từ SDDL; `LocalMem` giữ bộ nhớ tới khi drop.
fn parse_sddl(sddl: &str) -> Result<(PSECURITY_DESCRIPTOR, LocalMem)> {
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
    .ctx("SDDL của khóa không hợp lệ")?;
    Ok((sd, LocalMem(sd.0)))
}

/// SDDL (chủ sở hữu, nhóm, DACL) của khóa, dạng Windows viết (bí danh chưa mở rộng).
fn key_sddl(key: &Key) -> Result<String> {
    let mut len = 0u32;
    // SAFETY: size query: no buffer, `len` receives the needed size.
    let _ = unsafe { RegGetKeySecurity(key.h, SD_INFO, None, &mut len) };
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr().cast::<c_void>());
    // SAFETY: `buf` is 8-aligned, at least `len` bytes and alive for the call; handle has READ_CONTROL.
    win(unsafe { RegGetKeySecurity(key.h, SD_INFO, Some(sd), &mut len) })
        .ctx("RegGetKeySecurity")?;
    sd_to_sddl(sd)
}

/// Dạng chuẩn trên máy này (đổi qua lại SDDL ↔ mô tả) để so hai SDDL.
fn canonical_sddl(sddl: &str) -> Result<String> {
    let (sd, _mem) = parse_sddl(sddl)?;
    sd_to_sddl(sd)
}

/// Đặt nguyên văn chủ sở hữu/nhóm/DACL có trong SDDL (`dacl_only`: chỉ DACL).
fn set_key_sddl(key: &Key, sddl: &str, dacl_only: bool) -> Result<()> {
    let (sd, _mem) = parse_sddl(sddl)?;
    let mut info = 0;
    let mut sid = PSID::default();
    let mut acl = std::ptr::null_mut();
    let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
    // SAFETY: `sd` is a valid descriptor until `_mem` drops; out-pointers are locals.
    unsafe {
        GetSecurityDescriptorOwner(sd, &mut sid, &mut defaulted).ctx("đọc chủ sở hữu")?;
        if !sid.is_invalid() && !dacl_only {
            info |= OWNER_SECURITY_INFORMATION.0;
        }
        GetSecurityDescriptorGroup(sd, &mut sid, &mut defaulted).ctx("đọc nhóm")?;
        if !sid.is_invalid() && !dacl_only {
            info |= GROUP_SECURITY_INFORMATION.0;
        }
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted).ctx("đọc DACL")?;
        if present.as_bool() {
            info |= DACL_SECURITY_INFORMATION.0;
        }
    }
    // SAFETY: handle open with WRITE_DAC (+ WRITE_OWNER unless `dacl_only`); `sd` is valid.
    win(unsafe { RegSetKeySecurity(key.h, OBJECT_SECURITY_INFORMATION(info), sd) })
        .ctx("RegSetKeySecurity")
}

// ---- thu (máy nguồn) ----

/// Hive nguồn để thu khóa, mở chỉ đọc.
pub struct SourceHive {
    // Thứ tự trường = thứ tự drop: đóng khóa (gỡ hive) trước, rồi mới xóa thư mục tạm.
    root: RegKey,
    /// `HKEY_USERS\<SID>_Classes` (đích của liên kết `Software\Classes`), khi user đang đăng nhập.
    classes: Option<RegKey>,
    hive: RegHive,
    _temp: Option<LoadedCopy>,
}

impl SourceHive {
    /// `HKEY_LOCAL_MACHINE`.
    pub fn local_machine() -> Self {
        Self {
            root: RegKey::predef(HKEY_LOCAL_MACHINE),
            classes: None,
            hive: RegHive::LocalMachine,
            _temp: None,
        }
    }

    /// HKCU của `user`: `HKEY_USERS\<SID>` nếu đang đăng nhập, không thì chép `NTUSER.DAT`
    /// (kèm `.LOG1`/`.LOG2`) ra thư mục tạm và nạp bản chép như `profile::UserHive`
    /// ([`HiveCopy::load`], không ghi gì vào hive thật). User khác cần admin + `SeBackupPrivilege`.
    pub fn user(user: &UserProfile) -> Result<Self> {
        check_sid(&user.sid).map_err(|e| WinError::Invalid(e.to_string()))?;
        let hive = RegHive::User(user.sid.clone());
        let hku = RegKey::predef(HKEY_USERS);
        if let Ok(root) = hku.open_subkey_with_flags(&user.sid.0, winreg::enums::KEY_READ) {
            let classes = hku
                .open_subkey_with_flags(format!("{}_Classes", user.sid.0), winreg::enums::KEY_READ)
                .ok();
            return Ok(Self {
                root,
                classes,
                hive,
                _temp: None,
            });
        }
        let ntuser = Path::new(&user.profile_dir).join("NTUSER.DAT");
        // Cùng chỗ chép với `profile::UserHive` (ADR 0018 mục 4).
        let (temp, root) = HiveCopy::of(&ntuser)?
            .load()
            .ctx(format!("nạp hive {}", ntuser.display()))?;
        Ok(Self {
            root,
            classes: None,
            hive,
            _temp: Some(temp),
        })
    }

    /// Test: gốc hive bất kỳ (khóa tạm dưới HKCU) đóng vai `hive`.
    #[cfg(test)]
    fn from_key(root: RegKey, hive: RegHive) -> Self {
        Self {
            root,
            classes: None,
            hive,
            _temp: None,
        }
    }

    pub fn hive(&self) -> &RegHive {
        &self.hive
    }
}

/// Kết quả thu một cây khóa: các khóa (khóa gốc trước, rồi từng khóa con theo chiều sâu) và
/// cảnh báo tiếng Việt (khóa bỏ qua, chạm trần). Cảnh báo không chứa dữ liệu value.
#[derive(Debug, Default)]
pub struct KeyTree {
    pub items: Vec<RegistryItem>,
    pub warnings: Vec<String>,
}

/// Thu khóa `key` (dưới hive của `source`, nhánh `view`) và mọi khóa con, chỉ đọc.
/// Khóa không có → rỗng. Khóa con không đọc được, là liên kết, tên/giá trị không phải Unicode
/// → bỏ + cảnh báo. `Err` chỉ khi đường dẫn không hợp lệ hoặc không mở được chính khóa gốc.
///
/// `Software\Classes` của user là liên kết tới hive lớp riêng (`<SID>_Classes`): đọc thẳng từ hive
/// đó khi user đang đăng nhập; không thì rỗng + cảnh báo. (Applier từ chối ghi `Classes`.)
///
/// Khóa trong [`READ_BLOCKED_KEYS`] không được mở: rỗng + cảnh báo. Kết quả: khóa cha trước khóa
/// con (áp theo thứ tự này, hoàn tác ngược lại).
pub fn collect_key_tree(
    source: &SourceHive,
    key: &str,
    view: RegView,
    limits: &Limits,
) -> Result<KeyTree> {
    let comps = parse_key(key).map_err(WinError::Invalid)?;
    let path = comps.join("\\");
    let top = label(&source.hive, &path);
    if let Some(reason) = read_blocked(&source.hive, &comps) {
        return Ok(KeyTree {
            items: Vec::new(),
            warnings: vec![format!("không đọc {top}: {reason}")],
        });
    }
    let classes = matches!(source.hive, RegHive::User(_))
        && comps.len() >= 2
        && comps[0].eq_ignore_ascii_case("Software")
        && comps[1].eq_ignore_ascii_case("Classes");
    let (base, rel) = if classes {
        match &source.classes {
            Some(c) => (c, &comps[2..]),
            None => {
                return Ok(KeyTree {
                    items: Vec::new(),
                    warnings: vec![format!(
                        "bỏ qua {top}: phần Classes của user chỉ đọc được khi user đang đăng nhập"
                    )],
                });
            }
        }
    } else {
        (&source.root, &comps[..])
    };
    let root = Key::borrow(base);
    let start = match open_path(&root, rel, KEY_READ, view) {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(KeyTree::default()),
        Err(e) if is_link_err(&e) => {
            return Ok(KeyTree {
                items: Vec::new(),
                warnings: vec![format!("bỏ qua {top}: đường dẫn đi qua liên kết registry")],
            });
        }
        Err(e) => return Err(e).ctx(format!("mở {top}")),
    };
    let sids = crate::profile::machine_sids().ok();
    let mut walk = Walk {
        tree: KeyTree::default(),
        bytes: 0,
        limits,
        hive: &source.hive,
        view,
        top: &top,
        sids,
    };
    walk.visit(&start, path, 0);
    tracing::debug!(
        key = %top,
        keys = walk.tree.items.len(),
        warnings = walk.tree.warnings.len(),
        "registry tree collected"
    );
    Ok(walk.tree)
}

struct Walk<'a> {
    tree: KeyTree,
    bytes: u64,
    limits: &'a Limits,
    hive: &'a RegHive,
    view: RegView,
    top: &'a str,
    sids: Option<&'static crate::profile::MachineSids>,
}

impl Walk<'_> {
    fn warn(&mut self, msg: String) {
        self.tree.warnings.push(msg);
    }

    /// Thu `key` (đường dẫn `path`, cấp `depth`) rồi các khóa con. `false` = chạm trần số
    /// khóa/byte, dừng cả cây.
    fn visit(&mut self, key: &Key, path: String, depth: usize) -> bool {
        let here = label(self.hive, &path);
        if self.tree.items.len() >= self.limits.max_keys {
            self.warn(format!(
                "{}: có hơn {} khóa nên chỉ chuyển một phần, dừng ở {here}",
                self.top, self.limits.max_keys
            ));
            return false;
        }
        let raw = match values(key) {
            Ok(v) => v,
            Err(e) => {
                self.warn(format!("bỏ qua {here}: không đọc được giá trị ({e})"));
                return true;
            }
        };
        let mut vals = Vec::with_capacity(raw.len());
        let mut bytes = 0u64;
        for v in raw {
            let Ok(name) = String::from_utf16(&v.name) else {
                self.warn(format!("bỏ một giá trị có tên không đọc được ở {here}"));
                continue;
            };
            if v.vtype == REG_LINK.0 {
                self.warn(format!("bỏ giá trị kiểu liên kết registry ở {here}"));
                continue;
            }
            bytes += v.data.len() as u64;
            vals.push(RegValue {
                data: to_reg_data(v.vtype, &v.data),
                name,
            });
        }
        if self.bytes + bytes > self.limits.max_value_bytes {
            self.warn(format!(
                "{}: dữ liệu lớn hơn {} MiB nên chỉ chuyển một phần, dừng ở {here}",
                self.top,
                self.limits.max_value_bytes / (1024 * 1024)
            ));
            return false;
        }
        self.bytes += bytes;
        // Bí danh gắn máy (`LA`, `DA`...) mở rộng thành SID đầy đủ như với file; không biết SID
        // của máy thì không gửi ACL (máy đích để khóa tự kế thừa).
        let sddl = self.sids.and_then(|m| {
            key_sddl(key)
                .ok()
                .map(|s| crate::walk::expand_sid_aliases(&s, &m.account, m.domain.as_deref()))
        });
        self.tree.items.push(RegistryItem {
            hive: self.hive.clone(),
            key: path.clone(),
            view: self.view,
            sddl,
            values: vals,
        });
        let names = match subkey_names(key) {
            Ok(n) => n,
            Err(e) => {
                self.warn(format!("không liệt kê được khóa con của {here} ({e})"));
                return true;
            }
        };
        if names.is_empty() {
            return true;
        }
        if depth >= self.limits.max_depth {
            self.warn(format!(
                "{here} có quá nhiều cấp lồng nhau (hơn {}), các khóa con bên dưới không được chuyển",
                self.limits.max_depth
            ));
            return true;
        }
        for wname in names {
            let Ok(name) = String::from_utf16(&wname) else {
                self.warn(format!("bỏ một khóa con có tên không đọc được của {here}"));
                continue;
            };
            let child_path = format!(r"{path}\{name}");
            match open_child(key, &HSTRING::from_wide(&wname), KEY_READ, self.view) {
                Ok(child) => {
                    if !self.visit(&child, child_path, depth + 1) {
                        return false;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) if is_link_err(&e) => {
                    let l = label(self.hive, &child_path);
                    self.warn(format!("bỏ qua {l}: là liên kết registry"));
                }
                Err(e) => {
                    let l = label(self.hive, &child_path);
                    self.warn(format!("bỏ qua {l}: không mở được ({e})"));
                }
            }
        }
        true
    }
}

// ---- áp (máy đích) ----

/// Áp `ItemKind::RegistryKey`. Mục của máy ghi HKLM; mục của user ghi hive của SID đích
/// (`ApplyContext::sid_map`), đang nạp hoặc nạp `NTUSER.DAT` (như `for_target_hives()` của các
/// applier cài đặt). Chạy trong agent (admin): sao lưu/khôi phục cần `SeBackupPrivilege` và
/// `SeRestorePrivilege`; không có thì khóa đã có trên máy đích báo `Failed`.
pub struct RegistryApplier {
    /// Gốc "HKLM". Test: khóa tạm dưới HKCU.
    machine: RegKey,
    hives: UserHives,
}

impl Default for RegistryApplier {
    fn default() -> Self {
        Self::new()
    }
}

/// SID user đích của khóa HKCU: `sid_map[nguồn]`, không có thì chính SID nguồn. Khóa HKLM → `None`.
/// Chủ mục (`Item::owner`) khác SID trong `hive` → lỗi (gói tự dựng không được trỏ sang user khác).
fn target_user(
    r: &RegistryItem,
    owner: Option<&Sid>,
    ctx: &ApplyContext,
) -> std::result::Result<Option<Sid>, ModelError> {
    match &r.hive {
        RegHive::LocalMachine => Ok(None),
        RegHive::User(src) => {
            check_sid(src)?;
            if owner.is_some_and(|o| o != src) {
                return Err(ModelError::Other(
                    "khóa HKCU trong gói thuộc user khác chủ của mục".into(),
                ));
            }
            // Ánh xạ đã qua kiểm của planner (`tos_core::admin_applies_user_item`): có gốc hồ sơ của user nguồn.
            // `sid_map` thiếu khi SID đích trùng SID nguồn (tài khoản domain), nên không dùng nó để kiểm.
            if !ctx.roots.contains_key(&PathRoot::Profile(src.clone())) {
                return Err(ModelError::Other(
                    "chưa ánh xạ tài khoản trên máy mới cho user của khóa này; chưa ghi gì".into(),
                ));
            }
            let target = ctx.sid_map.get(src).unwrap_or(src).clone();
            check_sid(&target)?;
            Ok(Some(target))
        }
    }
}

/// Value đã chuyển sang byte để ghi. `Debug` không in dữ liệu.
struct Wanted {
    name: String,
    vtype: u32,
    data: Vec<u8>,
}

impl RegistryApplier {
    pub fn new() -> Self {
        Self {
            machine: RegKey::predef(HKEY_LOCAL_MACHINE),
            hives: UserHives::machine(),
        }
    }

    #[cfg(test)]
    fn with_roots(machine: RegKey, hives: UserHives) -> Self {
        Self { machine, hives }
    }

    /// Gốc để ghi: HKLM (mượn), hoặc hive của user đích mở vào `slot` (nạp `NTUSER.DAT` nếu user chưa đăng nhập).
    /// Nơi gọi gỡ hive bằng `UserHive::close` sau khi mọi khóa con đã đóng; lỗi mở/nạp → lỗi, chưa ghi gì.
    fn root<'a>(&'a self, user: Option<&Sid>, slot: &'a mut Option<UserHive>) -> Result<Key<'a>> {
        match user {
            None => Ok(Key::borrow(&self.machine)),
            Some(sid) => Ok(Key::borrow(
                slot.insert(self.hives.open_for_write(sid)?).key(),
            )),
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
        hive: &mut Option<UserHive>,
    ) -> std::result::Result<(ItemStatus, String), ModelError> {
        let ItemKind::RegistryKey(r) = &item.kind else {
            return Err(ModelError::Other("mục không phải khóa registry".into()));
        };
        let comps = parse_key(&r.key).map_err(ModelError::Other)?;
        let path = comps.join("\\");
        let here = label(&r.hive, &path);
        if let Some(reason) = blocked_comps(&r.hive, &comps) {
            return Ok((
                ItemStatus::Failed,
                format!("không chuyển khóa {here} vì thuộc vùng hệ thống nhạy cảm: {reason}"),
            ));
        }
        let user = target_user(r, item.owner.as_ref(), ctx)?;
        let wanted = self.wanted(r, ctx, &here)?;
        let explicit = r.sddl.as_deref().filter(|s| has_explicit_dacl(s));
        // Hive của user: không đặt chủ sở hữu/DACL của máy cũ. Khóa mới kế thừa ACL khóa cha trong hive của user đích
        // (user đích toàn quyền như khóa app tự tạo); khóa đã có giữ quyền đang có. SID và quyền của máy cũ không đáng tin
        // ở đây, DACL bảo vệ có thể khóa user ra ngoài, và `RegSetKeySecurity` thay cả DACL, không gộp ACE kế thừa.
        let sddl = match &user {
            Some(_) => None,
            None => explicit.map(|s| remap_sddl(s, &ctx.sid_map)),
        };
        let acl_kept = user.is_some() && explicit.is_some();

        let root = self.root(user.as_ref(), hive)?;
        let have = existing_prefix(&root, &comps, r.view).map_err(|e| {
            ModelError::Other(if is_link_err(&e) {
                format!("không ghi khóa {here}: đường dẫn đi qua liên kết registry")
            } else {
                format!("không mở được khóa {here}: {e}")
            })
        })?;
        let entry = |key: String, backup: Option<String>| JournalEntry {
            owner: NAME.into(),
            user: user.clone(),
            action: JournalAction::RegistryKey {
                hive: match &user {
                    Some(sid) => RegHive::User(sid.clone()),
                    None => RegHive::LocalMachine,
                },
                key,
                view: r.view,
                backup,
            },
        };
        let rw = KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY;

        let (key, writes, set_acl, created) = if have == comps.len() {
            let key = open_path(&root, &comps, rw, r.view).ctx(format!("mở khóa {here}"))?;
            let current = values(&key).ctx(format!("đọc khóa {here}"))?;
            let find = |name: &str| {
                current.iter().find(|c| {
                    String::from_utf16(&c.name).is_ok_and(|n| n.eq_ignore_ascii_case(name))
                })
            };
            let writes: Vec<&Wanted> = wanted
                .iter()
                .filter(|w| match find(&w.name) {
                    None => true,
                    Some(c) if c.vtype == w.vtype && c.data == w.data => false,
                    Some(_) => ctx.on_conflict != ConflictPolicy::Skip,
                })
                .collect();
            let set_acl = match &sddl {
                Some(s) => canonical_sddl(s)? != key_sddl(&key)?,
                None => false,
            };
            if writes.is_empty() && !set_acl {
                let kept = wanted
                    .iter()
                    .any(|w| find(&w.name).is_some_and(|c| c.vtype != w.vtype || c.data != w.data));
                let msg = if kept {
                    format!(
                        "máy mới đã có khóa {here}; giữ nguyên các giá trị đang có vì bạn chọn bỏ qua khi trùng"
                    )
                } else {
                    format!("máy mới đã có khóa {here} giống máy cũ")
                };
                return Ok((ItemStatus::Skipped, msg));
            }
            // Lớp kiểm động: sao lưu rồi hoàn tác bằng RegRestoreKeyW thay **cả cây** hiện có,
            // nên cây đó không được chứa vùng bị chặn hay liên kết.
            let existing = scan_subtree(&root, &comps, r.view, &Limits::default())
                .ctx(format!("kiểm cây khóa {here} trên máy mới"))?;
            if let Some(why) = subtree_refusal(&r.hive, &existing) {
                return Ok((
                    ItemStatus::Failed,
                    format!("không ghi khóa {here} vì {why}; chưa thay đổi gì trên máy mới"),
                ));
            }
            let backup = save_backup(&key, journal, &here)?;
            journal.record(entry(path.clone(), Some(backup.clone())))?;
            let wrote = write_values(&key, &writes, &here);
            if let Err(e) = wrote {
                drop(key);
                return Err(self.revert(&root, r, &comps, Some(&backup), &here, e));
            }
            (key, writes, set_acl, false)
        } else {
            // Ghi trước: cấp đầu tiên chưa có; hoàn tác xóa nó cùng mọi khóa con. Cấp đó là khóa
            // dùng chung quá rộng (hive mới chưa có `Software`) thì ghi cấp sâu hơn gần nhất
            // không bị chặn, để hoàn tác không bị từ chối; khóa chung đã tạo được giữ lại.
            let first = (have..comps.len())
                .find(|&j| blocked_comps(&r.hive, &comps[..=j]).is_none())
                .unwrap_or(comps.len() - 1);
            journal.record(entry(comps[..=first].join("\\"), None))?;
            let writes: Vec<&Wanted> = wanted.iter().collect();
            let created = create_path(&root, &comps, rw, r.view)
                .map_err(|e| {
                    ModelError::Other(if is_link_err(&e) {
                        format!("không ghi khóa {here}: đường dẫn đi qua liên kết registry")
                    } else {
                        format!("không tạo được khóa {here}: {e}")
                    })
                })
                .and_then(|key| write_values(&key, &writes, &here).map(|()| key));
            let key = match created {
                Ok(key) => key,
                Err(e) => return Err(self.revert(&root, r, &comps[..=first], None, &here, e)),
            };
            (key, writes, sddl.is_some(), true)
        };
        drop(key);
        let mut message = if created {
            format!("đã tạo khóa {here} với {} giá trị", writes.len())
        } else {
            format!(
                "đã ghi {} giá trị vào khóa {here}; bản cũ được sao lưu để hoàn tác",
                writes.len()
            )
        };
        if set_acl
            && let Some(s) = &sddl
            && apply_acl(&root, &comps, r.view, s).is_err()
        {
            message.push_str("; chưa đặt được quyền truy cập của khóa");
        }
        if acl_kept {
            message.push_str("; quyền truy cập theo khóa cha trong hồ sơ của user trên máy mới");
        }
        // Không ghi đường dẫn khóa (tên hồ sơ Outlook, tên người dùng... trong tên khóa; ADR 0008).
        tracing::info!(values = writes.len(), created, "registry key applied");
        Ok((ItemStatus::Done, message))
    }

    /// Ghi lỗi giữa chừng sau khi đã ghi journal: trả ngay khóa về như trước bước đó (cùng cách hoàn tác), để mục
    /// `Failed` không để lại khóa ghi một nửa. Bước vẫn nằm trong journal; hoàn tác lặp lại được.
    fn revert(
        &self,
        root: &Key,
        r: &RegistryItem,
        comps: &[&str],
        backup: Option<&str>,
        here: &str,
        e: ModelError,
    ) -> ModelError {
        match undo_at(root, &r.hive, comps, r.view, backup, here) {
            Ok(()) => ModelError::Other(format!("{e}; đã trả khóa {here} về như trước")),
            Err(u) => ModelError::Other(format!(
                "{e}; chưa trả được khóa {here} về như trước ({u}): chạy hoàn tác"
            )),
        }
    }

    /// Value của gói → byte để ghi (đổi đường dẫn trong chuỗi). Dữ liệu hỏng/kiểu cấm → lỗi.
    fn wanted(
        &self,
        r: &RegistryItem,
        ctx: &ApplyContext,
        here: &str,
    ) -> std::result::Result<Vec<Wanted>, ModelError> {
        let mut total = 0u64;
        let mut out = Vec::with_capacity(r.values.len());
        for v in &r.values {
            if v.name.contains('\0') || v.name.encode_utf16().count() > 16_383 {
                return Err(ModelError::Other(format!(
                    "tên giá trị trong khóa {here} không hợp lệ"
                )));
            }
            let (vtype, data) = from_reg_data(&v.data, &ctx.path_rewrites)
                .map_err(|e| ModelError::Other(format!("khóa {here}: {e}")))?;
            total += data.len() as u64;
            out.push(Wanted {
                name: v.name.clone(),
                vtype,
                data,
            });
        }
        if total > Limits::default().max_value_bytes {
            return Err(ModelError::Other(format!(
                "dữ liệu của khóa {here} quá lớn ({} MiB)",
                total / (1024 * 1024)
            )));
        }
        Ok(out)
    }
}

/// `RegSaveKeyExW` cả cây `key` vào file mới của journal, flush; trả đường dẫn file.
fn save_backup(
    key: &Key,
    journal: &mut dyn Journal,
    here: &str,
) -> std::result::Result<String, ModelError> {
    crate::privilege::enable_privileges(&[crate::privilege::BACKUP]).map_err(|e| {
        ModelError::Other(format!(
            "không ghi khóa {here} vì chưa sao lưu được bản cũ trên máy mới: {e}"
        ))
    })?;
    let path = journal.reserve_backup()?;
    // RegSaveKeyExW chỉ ghi vào file chưa có: bỏ file rỗng vừa giữ chỗ, giữ nguyên tên.
    std::fs::remove_file(&path)
        .or_else(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(e)
            }
        })
        .ctx(format!("chuẩn bị file sao lưu {}", path.display()))?;
    // SAFETY: handle is open; path HSTRING NUL-terminated and alive; default security.
    win(unsafe {
        RegSaveKeyExW(
            key.h,
            &HSTRING::from(path.as_os_str()),
            None,
            REG_LATEST_FORMAT,
        )
    })
    .ctx(format!("sao lưu khóa {here}"))?;
    OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|f| f.sync_all())
        .ctx(format!("flush {}", path.display()))?;
    if let Some(dir) = path.parent() {
        crate::backup::sync_dir(dir)?;
    }
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| ModelError::Other("đường dẫn file sao lưu không phải Unicode".into()))
}

/// Đặt chủ sở hữu/nhóm/DACL; không đặt được chủ sở hữu (thiếu `SeRestorePrivilege`) thì chỉ DACL.
fn apply_acl(root: &Key, comps: &[&str], view: RegView, sddl: &str) -> Result<()> {
    let _ = crate::privilege::enable_privileges(&[crate::privilege::RESTORE]);
    let full = sam(READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0);
    let full_result = open_path(root, comps, full, view)
        .ctx("mở khóa để đặt quyền")
        .and_then(|k| set_key_sddl(&k, sddl, false));
    if full_result.is_ok() {
        return Ok(());
    }
    let k = open_path(root, comps, sam(READ_CONTROL.0 | WRITE_DAC.0), view)
        .ctx("mở khóa để đặt quyền")?;
    set_key_sddl(&k, sddl, true)
}

impl Applier for RegistryApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::RegistryKey(_))
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let mut hive = None;
        let applied = self.apply_inner(item, ctx, journal, &mut hive);
        // Mọi khóa con đã đóng khi `apply_inner` trả về: gỡ hive tự nạp, trên mọi đường.
        let closed = hive.map_or(Ok(()), UserHive::close);
        let (status, message) = match (applied, closed) {
            (Ok(done), Ok(())) => done,
            (Ok((_, m)), Err(u)) => (ItemStatus::Failed, unload_failed(&m, &u)),
            (Err(e), Ok(())) => (ItemStatus::Failed, e.to_string()),
            (Err(e), Err(u)) => (ItemStatus::Failed, unload_failed(&e.to_string(), &u)),
        };
        ItemResult {
            id: item.id,
            status,
            message: Some(message),
        }
    }

    fn undo(&self, entry: &JournalEntry) -> std::result::Result<(), ModelError> {
        let JournalAction::RegistryKey {
            hive,
            key,
            view,
            backup,
        } = &entry.action
        else {
            return Err(ModelError::Other(
                "bản ghi hoàn tác không phải khóa registry".into(),
            ));
        };
        let comps = parse_key(key).map_err(ModelError::Other)?;
        let here = label(hive, &comps.join("\\"));
        if let Some(reason) = blocked_comps(hive, &comps) {
            return Err(ModelError::Other(format!(
                "không hoàn tác khóa {here}: {reason}"
            )));
        }
        let user = match hive {
            RegHive::LocalMachine => None,
            RegHive::User(sid) => {
                let u = entry.user.as_ref().ok_or_else(|| {
                    ModelError::Other(format!(
                        "bản ghi hoàn tác khóa {here} của user thiếu SID user đích"
                    ))
                })?;
                if u != sid {
                    return Err(ModelError::Other(format!(
                        "bản ghi hoàn tác khóa {here} có SID user không khớp"
                    )));
                }
                check_sid(u)?;
                Some(u)
            }
        };
        let mut slot = None;
        let done = self
            .root(user, &mut slot)
            .map_err(ModelError::from)
            .and_then(|root| undo_at(&root, hive, &comps, *view, backup.as_deref(), &here));
        let closed = slot.map_or(Ok(()), UserHive::close);
        done?;
        closed.map_err(|u| ModelError::Other(format!("đã hoàn tác khóa {here} nhưng {u}")))?;
        tracing::info!(restored = backup.is_some(), "registry key undone");
        Ok(())
    }
}

/// Xóa (`backup: None`) hoặc khôi phục từ bản sao lưu cây khóa `comps` dưới `root`: phần chung của hoàn tác và của
/// tự trả lại khi ghi lỗi giữa chừng. Cây hiện có không qua lớp kiểm động → lỗi, chưa làm gì.
fn undo_at(
    root: &Key,
    hive: &RegHive,
    comps: &[&str],
    view: RegView,
    backup: Option<&str>,
    here: &str,
) -> std::result::Result<(), ModelError> {
    // Lớp kiểm động: xóa/khôi phục thay cả cây hiện có. Có vùng bị chặn, liên kết hoặc không
    // kiểm hết → từ chối cả bản ghi, không làm một phần.
    let existing = scan_subtree(root, comps, view, &Limits::default())
        .ctx(format!("kiểm cây khóa {here} trước khi hoàn tác"))?;
    if let Some(why) = subtree_refusal(hive, &existing) {
        let manual = match backup {
            None => format!(
                "Cần làm tay: mở Registry Editor, xem cây {here} và chỉ xóa phần do Transfer OS tạo khi đã chắc chắn"
            ),
            Some(file) => format!(
                "Cần làm tay: mở Registry Editor, xem cây {here}; bản cũ nằm trong file sao lưu {file} (mở bằng File > Load Hive) để tự chép lại phần cần"
            ),
        };
        return Err(ModelError::Other(format!(
            "không hoàn tác khóa {here} vì {why}; chưa xóa hay khôi phục gì. {manual}"
        )));
    }
    match backup {
        None => delete_path(root, comps, view).ctx(format!("xóa khóa {here}"))?,
        Some(file) => {
            if !Path::new(file).is_file() {
                return Err(ModelError::Other(format!(
                    "mất file sao lưu của khóa {here}, không hoàn tác được"
                )));
            }
            crate::privilege::enable_privileges(&[
                crate::privilege::BACKUP,
                crate::privilege::RESTORE,
            ])?;
            let k = create_path(root, comps, KEY_READ | KEY_WRITE, view)
                .ctx(format!("mở khóa {here}"))?;
            // SAFETY: handle is open; file HSTRING NUL-terminated and alive. REG_FORCE_RESTORE
            // replaces the whole subtree even if other processes hold handles beneath it.
            win(unsafe { RegRestoreKeyW(k.h, &HSTRING::from(file), REG_FORCE_RESTORE) })
                .ctx(format!("khôi phục khóa {here}"))?;
        }
    }
    Ok(())
}

/// Ghi các value vào khóa đã mở.
fn write_values(key: &Key, writes: &[&Wanted], here: &str) -> std::result::Result<(), ModelError> {
    for w in writes {
        set_value(key, &w.name, w.vtype, &w.data).ctx(format!("ghi giá trị vào khóa {here}"))?;
    }
    Ok(())
}

/// Thông điệp khi không gỡ được hive `NTUSER.DAT` đã nạp: mục thành `Failed`.
pub(crate) fn unload_failed(message: &str, e: &WinError) -> String {
    format!(
        "{message}; không gỡ được hồ sơ registry của user đích ({e}): khởi động lại máy trước khi user đó đăng nhập, \
         rồi hoàn tác hoặc kiểm tra lại mục này"
    )
}

/// User đích đang đăng nhập (hive ở `HKEY_USERS\\<SID>`): ứng dụng đang chạy có thể ghi đè khóa vừa áp. Lỗi đọc → lỗi.
pub fn user_signed_in(sid: &Sid) -> std::result::Result<bool, ModelError> {
    Ok(crate::settings::hive::user_signed_in(sid)?)
}

/// Gỡ hive `HKEY_USERS\\TransferOS-<SID>` còn sót do lần áp/hoàn tác trước chết giữa chừng (xem
/// `settings::hive::unload_stale_hives`). Trả số hive đã gỡ; lỗi từng khóa chỉ ghi warn.
pub fn unload_stale_hives() -> usize {
    crate::settings::hive::unload_stale_hives()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::{RecJournal, TestKey};
    use crate::settings::hive::FakeHive;
    use std::collections::BTreeMap;
    use tos_model::{ItemId, RunContext};
    use winreg::enums::HKEY_CURRENT_USER;

    const SOURCE: &str = "S-1-5-21-1-2-3-1001";
    const TARGET: &str = "S-1-5-21-4-5-6-1002";

    fn hkcu() -> RegKey {
        RegKey::predef(HKEY_CURRENT_USER)
    }

    fn item(n: u64, owner: Option<Sid>, r: &RegistryItem) -> Item {
        Item {
            id: ItemId(n),
            group: "Ứng dụng".into(),
            context: RunContext::Admin,
            owner,
            kind: ItemKind::RegistryKey(r.clone()),
        }
    }

    fn reg(hive: RegHive, key: &str, values: Vec<RegValue>) -> RegistryItem {
        RegistryItem {
            hive,
            key: key.into(),
            view: RegView::Native,
            sddl: None,
            values,
        }
    }

    fn val(name: &str, data: RegData) -> RegValue {
        RegValue {
            name: name.into(),
            data,
        }
    }

    /// Ghi value thô (kể cả kiểu tự đặt) vào khóa tạm.
    fn put(k: &RegKey, name: &str, vtype: u32, data: &[u8]) {
        set_value(&Key::borrow(k), name, vtype, data).unwrap();
    }

    fn exists(path: &str) -> bool {
        hkcu().open_subkey(path).is_ok()
    }

    fn find<'a>(tree: &'a KeyTree, suffix: &str) -> &'a RegistryItem {
        tree.items
            .iter()
            .find(|i| i.key.ends_with(suffix))
            .unwrap_or_else(|| panic!("thiếu khóa {suffix}"))
    }

    fn data<'a>(r: &'a RegistryItem, name: &str) -> &'a RegData {
        &r.values.iter().find(|v| v.name == name).unwrap().data
    }

    fn undo_entry(hive: RegHive, key: &str) -> JournalEntry {
        JournalEntry {
            owner: NAME.into(),
            user: None,
            action: JournalAction::RegistryKey {
                hive,
                key: key.into(),
                view: RegView::Native,
                backup: None,
            },
        }
    }

    // ---- thuần ----

    #[test]
    fn parses_and_rejects_key_paths() {
        assert_eq!(parse_key(r"\Software\Zalo\").unwrap(), ["Software", "Zalo"]);
        let long = "x".repeat(256);
        for bad in ["", r"\", r"Software\\Zalo", "Soft\0ware", long.as_str()] {
            assert!(parse_key(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn blocks_every_listed_pattern_case_insensitively() {
        let m = RegHive::LocalMachine;
        let u = RegHive::User(Sid(SOURCE.into()));
        let blocked: &[(&RegHive, &str)] = &[
            (&m, r"SYSTEM\Setup"),
            (&m, r"system\CurrentControlSet\Services\Tcpip"),
            (&m, r"SYSTEM\ControlSet001\Services\x"),
            (&m, r"SYSTEM\ControlSet002\Services"),
            (&u, r"Vendor\CurrentControlSet\Services"),
            (&u, r"Vendor\ControlSet003\services\y"),
            (&m, "SAM"),
            (&m, r"SAM\SAM\Domains"),
            (&m, r"SECURITY\Policy"),
            (&m, r"HARDWARE\DESCRIPTION"),
            (&m, r"BCD00000000\Objects"),
            (&m, r"SOFTWARE\Classes\.txt"),
            (&m, r"SOFTWARE\WOW6432Node\Classes\CLSID\{x}"),
            (&m, r"Software\Classes\Wow6432Node\CLSID"),
            (&u, r"Software\Classes\*\shell\x"),
            (&u, r"SOFTWARE\Classes"),
            (&m, r"SOFTWARE\Vendor\Classes\CLSID\{y}"),
            (&m, r"SOFTWARE\Policies\Google"),
            (
                &u,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            ),
            (&u, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (&u, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
            (
                &m,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
            ),
            (
                &m,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\a.exe",
            ),
            (
                &m,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\a.exe",
            ),
            (&m, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
            (&m, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"),
            (
                &m,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1",
            ),
            (
                &m,
                r"SOFTWARE\Microsoft\Active Setup\Installed Components\{z}",
            ),
            (&u, r"Software\Microsoft\Command Processor"),
            (
                &u,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
            ),
            (
                &u,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ),
            (
                &m,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\{b}",
            ),
            (
                &m,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad",
            ),
            (&u, "Software"),
            (&m, r"SOFTWARE\WOW6432Node"),
            (&u, r"Software\Microsoft"),
            (&m, r"SOFTWARE\Microsoft\Windows\CurrentVersion"),
            (&u, r"software\microsoft\windows nt\currentversion"),
            (&m, ""),
            (&m, r"a\\b"),
        ];
        for (hive, key) in blocked {
            assert!(blocked_reason(hive, key).is_some(), "{hive:?} {key}");
        }
        // Mỗi mẫu trong danh sách công khai có ít nhất một ca chặn ở trên.
        for b in BLOCKED_KEYS {
            let pat: Vec<&str> = b.pattern.split('\\').collect();
            let covered = blocked.iter().any(|(h, k)| {
                let comps: Vec<&str> = k
                    .split('\\')
                    .filter(|c| !c.eq_ignore_ascii_case("WOW6432Node"))
                    .collect();
                let in_scope =
                    b.scope == BlockScope::Anywhere || matches!(h, RegHive::LocalMachine);
                in_scope
                    && comps
                        .windows(pat.len())
                        .any(|w| pat.iter().zip(w).all(|(p, n)| name_matches(p, n)))
            });
            assert!(covered, "mẫu {} chưa có test", b.pattern);
        }
        let allowed: &[(&RegHive, &str)] = &[
            (&u, r"Software\Zalo"),
            (&u, r"Software\ClassesX\y"),
            (&u, r"Software\XClasses"),
            (&m, r"SOFTWARE\SystemX"),
            (&u, r"SYSTEM\Something"), // HKCU không có SYSTEM của máy
            (&u, r"SAM\x"),
            (&u, r"Software\Microsoft\Windows\CurrentVersion\TaskManager"),
            (&u, r"Software\Microsoft\Office\16.0\Outlook"),
            (&u, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts"),
            (&u, "Network"),
            (&m, r"SOFTWARE\WOW6432Node\Vendor\App"),
            (&m, r"SOFTWARE\Vendor\ServicesX"),
            (&m, r"SOFTWARE\Vendor\Services"),
            (&u, r"Software\Vendor\PoliciesX"),
        ];
        for (hive, key) in allowed {
            assert_eq!(blocked_reason(hive, key), None, "{hive:?} {key}");
        }
    }

    #[test]
    fn refuses_ancestors_generated_from_blocked_keys() {
        let m = RegHive::LocalMachine;
        let u = RegHive::User(Sid(SOURCE.into()));
        let ancestors: &[(&RegHive, &str)] = &[
            (&u, r"Software\Microsoft\Windows\CurrentVersion"), // tổ tiên Run
            (&m, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"),
            (&m, "SYSTEM"),                    // cha của Services
            (&u, "System"),                    // home của mẫu Services, mọi hive
            (&u, r"SYSTEM\CurrentControlSet"), // tổ tiên CurrentControlSet\Services
            (&m, r"SYSTEM\ControlSet001"),
            (&m, r"Software\Microsoft\Windows NT\CurrentVersion"), // tổ tiên IFEO
            (&u, r"software\microsoft\windows nt\currentversion"),
            (&m, r"SOFTWARE\Microsoft\Active Setup"), // không có trong TOO_BROAD_KEYS
            (&u, r"Software\Microsoft\Windows\CurrentVersion\Explorer"),
            (&m, "Software"), // cha của Software\Classes, Software\Policies
        ];
        for (hive, key) in ancestors {
            let comps = parse_key(key).unwrap();
            let norm: Vec<&str> = comps
                .iter()
                .copied()
                .filter(|c| !c.eq_ignore_ascii_case("WOW6432Node"))
                .collect();
            assert!(
                ancestor_of_blocked(hive, &norm).is_some(),
                "sinh từ BLOCKED_KEYS: {hive:?} {key}"
            );
            assert!(blocked_reason(hive, key).is_some(), "{hive:?} {key}");
        }
        // Danh sách tay chỉ là bổ sung: mọi mục đều đã được sinh ra.
        for key in TOO_BROAD_KEYS {
            let comps = parse_key(key).unwrap();
            assert!(ancestor_of_blocked(&u, &comps).is_some(), "{key}");
        }
        // Mỗi mẫu Anywhere có đường cố định; mọi tiền tố đúng của nó bị từ chối.
        for b in BLOCKED_KEYS {
            let paths = fixed_paths(b);
            assert!(!paths.is_empty(), "mẫu {} thiếu homes", b.pattern);
            let hive = if b.scope == BlockScope::Anywhere {
                &u
            } else {
                &m
            };
            for full in &paths {
                assert!(blocked_comps(hive, full).is_some(), "{full:?}");
                for n in 1..full.len() {
                    if full[..n].iter().all(|c| !c.ends_with('*')) {
                        assert!(
                            blocked_comps(hive, &full[..n]).is_some(),
                            "{:?}",
                            &full[..n]
                        );
                    }
                }
            }
        }
        let allowed: &[(&RegHive, &str)] = &[
            (&u, r"Software\Vendor\App"),
            (&m, r"SOFTWARE\Vendor\App"),
            (&m, r"SOFTWARE\WOW6432Node\Vendor"),
            (&u, r"Software\Microsoft\Office"),
            (&u, r"Software\Microsoft\Windows\Shell"),
            (&u, r"Software\Vendor\Microsoft\Windows\CurrentVersion"), // không từ gốc
            (&u, r"SYSTEM\Something"),
        ];
        for (hive, key) in allowed {
            assert_eq!(blocked_reason(hive, key), None, "{hive:?} {key}");
        }
    }

    #[test]
    fn subtree_refusal_decides_from_descendant_paths() {
        let m = RegHive::LocalMachine;
        let u = RegHive::User(Sid(SOURCE.into()));
        let base = r"Software\Vendor\App";
        let tree = |children: &[&str]| Subtree {
            keys: std::iter::once(base.to_string())
                .chain(children.iter().map(|c| format!(r"{base}\{c}")))
                .collect(),
            ..Default::default()
        };
        let oks: [&[&str]; 3] = [
            &[],
            &["Sub", r"Sub\Deep"],
            &["PoliciesX", r"Sub\Runner", "ClassesX"],
        ];
        for ok in oks {
            assert_eq!(subtree_refusal(&u, &tree(ok)), None, "{ok:?}");
            assert_eq!(subtree_refusal(&m, &tree(ok)), None, "{ok:?}");
        }
        for (hive, bad) in [
            (&u, r"Sub\Policies"),
            (&m, r"Sub\policies\Google"),
            (&u, r"x\Microsoft\Windows\CurrentVersion\Run"),
            (
                &m,
                r"x\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (&u, r"Software\Classes\.txt"),
            (&m, r"Classes\CLSID\{x}"),
            (&m, r"CurrentControlSet\Services\x"),
            (&u, "Image File Execution Options"),
        ] {
            let why =
                subtree_refusal(hive, &tree(&["Sub", bad])).unwrap_or_else(|| panic!("{bad}"));
            assert!(why.contains(bad), "{why}");
        }
        let mut linked = tree(&["Sub"]);
        linked.links.push(format!(r"{base}\Sub\Link"));
        assert!(subtree_refusal(&u, &linked).unwrap().contains("liên kết"));
        let over = Subtree {
            over_limit: Some("có hơn 2 khóa".into()),
            ..tree(&["Sub"])
        };
        assert!(
            subtree_refusal(&u, &over)
                .unwrap()
                .contains("không kiểm hết")
        );
        let bad_name = tree(&["a\0b"]);
        assert!(subtree_refusal(&u, &bad_name).is_some());
    }

    #[test]
    fn reg_data_roundtrips_raw_bytes() {
        let cases: Vec<(u32, Vec<u8>)> = vec![
            (1, sz_bytes(r"C:\x")),
            (2, sz_bytes(r"%APPDATA%\x")),
            (7, multi_sz_bytes(&["a".into(), "".into(), "b".into()])),
            (7, vec![0, 0, 0, 0]),
            (4, 7u32.to_le_bytes().to_vec()),
            (11, u64::MAX.to_le_bytes().to_vec()),
            (3, vec![1, 2, 255]),
            (0, vec![]),
            (0, vec![9]),
            (0x40, vec![9, 9]),
            (4, vec![1, 2, 3]),
            (1, vec![b'a']),
            (7, units_to_bytes([b'a' as u16, 0])),
        ];
        for (t, bytes) in &cases {
            let d = to_reg_data(*t, bytes);
            assert_eq!(
                from_reg_data(&d, &[]).unwrap(),
                (*t, bytes.clone()),
                "{d:?}"
            );
        }
        // Chuỗi thiếu NUL vẫn là chuỗi; ghi lại có NUL.
        let no_nul = units_to_bytes("abc".encode_utf16());
        assert_eq!(to_reg_data(1, &no_nul), RegData::Sz("abc".into()));
        assert_eq!(
            to_reg_data(4, &[1, 2, 3]),
            RegData::Other {
                reg_type: 4,
                hex: "010203".into()
            }
        );
        assert_eq!(to_reg_data(7, &[0, 0, 0, 0]), RegData::MultiSz(vec![]));
        assert!(matches!(to_reg_data(1, b"a"), RegData::Other { .. }));
        // Dữ liệu hỏng từ gói → lỗi, không panic.
        for bad in [
            RegData::Binary("zz".into()),
            RegData::Binary("abc".into()),
            RegData::Binary("+f".into()),
            RegData::Other {
                reg_type: 6,
                hex: String::new(),
            },
            RegData::Sz("a\0b".into()),
            RegData::MultiSz(vec!["a\0".into()]),
        ] {
            assert!(from_reg_data(&bad, &[]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rewrites_paths_in_strings_not_in_binary() {
        let rw = vec![(r"C:\Users\old".to_string(), r"C:\Users\new".to_string())];
        let sz = |s: &str| from_reg_data(&RegData::Sz(s.into()), &rw).unwrap().1;
        assert_eq!(
            sz(r"c:\users\OLD\AppData\x"),
            sz_bytes(r"C:\Users\new\AppData\x")
        );
        assert_eq!(sz(r"C:\Users\older\x"), sz_bytes(r"C:\Users\older\x"));
        let ex = from_reg_data(&RegData::ExpandSz(r"C:\Users\old".into()), &rw).unwrap();
        assert_eq!(ex, (2, sz_bytes(r"C:\Users\new")));
        let multi = RegData::MultiSz(vec![r"C:\Users\old\a".into(), "b".into()]);
        assert_eq!(
            from_reg_data(&multi, &rw).unwrap().1,
            multi_sz_bytes(&[r"C:\Users\new\a".into(), "b".into()])
        );
        let raw = units_to_bytes(r"C:\Users\old".encode_utf16());
        let bin = RegData::Binary(hex(&raw));
        assert_eq!(from_reg_data(&bin, &rw).unwrap().1, raw);
        let other = RegData::Other {
            reg_type: 1,
            hex: hex(&raw),
        };
        assert_eq!(from_reg_data(&other, &rw).unwrap().1, raw);
    }

    #[test]
    fn detects_explicit_dacl() {
        assert!(!has_explicit_dacl(
            "O:BAG:SYD:AI(A;CIID;KA;;;BA)(A;CIID;KR;;;BU)"
        ));
        assert!(!has_explicit_dacl("O:BAG:SY"));
        assert!(has_explicit_dacl("O:BAG:SYD:PAI(A;CIID;KA;;;BA)"));
        assert!(has_explicit_dacl(
            "D:AI(A;CIID;KA;;;BA)(A;CI;KA;;;S-1-5-21-1-2-3-1001)"
        ));
        assert!(has_explicit_dacl("D:(A;OICI;KA;;;SY)"));
        assert!(has_explicit_dacl("D:NO_ACCESS_CONTROL"));
        assert!(has_explicit_dacl("D:"), "DACL rỗng = cấm hết: phải đặt");
        // Cờ `CIIO` không chứa `ID` khi đọc theo từng cặp.
        assert!(has_explicit_dacl("D:AI(A;CIIO;KA;;;CO)"));
        assert!(!has_explicit_dacl(
            "D:AI(A;CIIOID;KA;;;CO)S:(AU;SA;KA;;;WD)"
        ));
    }

    #[test]
    fn maps_user_hive_through_sid_map() {
        let src = Sid(SOURCE.into());
        let ctx = mapped_ctx(&src, Some(TARGET));
        let r = reg(RegHive::User(src.clone()), r"Software\A", vec![]);
        assert_eq!(
            target_user(&r, Some(&src), &ctx).unwrap(),
            Some(Sid(TARGET.into()))
        );
        // Không có trong sid_map (user domain) → chính SID nguồn.
        assert_eq!(
            target_user(&r, None, &mapped_ctx(&src, None)).unwrap(),
            Some(src.clone())
        );
        // Chưa ánh xạ (không có gốc hồ sơ), kể cả khi `sid_map` có → lỗi.
        let only_map = ApplyContext {
            sid_map: ctx.sid_map.clone(),
            ..Default::default()
        };
        assert!(target_user(&r, Some(&src), &only_map).is_err());
        let m = reg(RegHive::LocalMachine, r"SOFTWARE\A", vec![]);
        assert_eq!(target_user(&m, None, &ctx).unwrap(), None);
        // Chủ mục khác SID trong hive; SID hệ thống; hive lớp `_Classes`; SID đích hỏng → lỗi.
        assert!(target_user(&r, Some(&Sid(TARGET.into())), &ctx).is_err());
        let sys = reg(RegHive::User(Sid("S-1-5-18".into())), r"Software\A", vec![]);
        assert!(target_user(&sys, None, &ctx).is_err());
        let classes = reg(
            RegHive::User(Sid(format!("{SOURCE}_Classes"))),
            r"x\y",
            vec![],
        );
        assert!(target_user(&classes, None, &ctx).is_err());
        let bad_map = ApplyContext {
            sid_map: BTreeMap::from([(src.clone(), Sid(r"S-1-5-21-1\..\x".into()))]),
            ..Default::default()
        };
        assert!(target_user(&r, None, &bad_map).is_err());
    }

    // ---- Windows, không cần admin (khóa tạm dưới HKCU) ----

    /// Cây mẫu `<tạm>\App`: đủ kiểu value, khóa con nhiều cấp, một khóa có DACL riêng.
    fn sample(tk: &TestKey) -> String {
        let app = tk.key("App");
        put(&app, "", 1, &sz_bytes("mặc định"));
        put(&app, "Path", 1, &sz_bytes(r"C:\Users\old\AppData\Zalo"));
        put(&app, "Exp", 2, &sz_bytes(r"%APPDATA%\Zalo"));
        put(
            &app,
            "Multi",
            7,
            &multi_sz_bytes(&[r"C:\Users\old\a".into(), "b".into()]),
        );
        put(&app, "D", 4, &7u32.to_le_bytes());
        put(&app, "Q", 11, &(1u64 << 60).to_le_bytes());
        put(
            &app,
            "Bin",
            3,
            &units_to_bytes(r"C:\Users\old".encode_utf16()),
        );
        put(&app, "Nothing", 0, &[]);
        put(&app, "Custom", 0x4000_0001, &[1, 2, 3]);
        put(&app, "BadDword", 4, &[1, 2]);
        put(&tk.key(r"App\Sub\Deep"), "Level", 4, &3u32.to_le_bytes());
        tk.key(r"App\Empty");
        let me = crate::profile::current_user_sid().unwrap();
        put(&tk.key(r"App\Locked"), "X", 4, &1u32.to_le_bytes());
        let locked = hkcu()
            .open_subkey_with_flags(
                format!(r"{}\App\Locked", tk.0),
                winreg::enums::KEY_ALL_ACCESS,
            )
            .unwrap();
        set_key_sddl(
            &Key::borrow(&locked),
            &format!("O:{me}D:P(A;CI;KA;;;{me})(A;CI;KA;;;SY)"),
            false,
        )
        .unwrap();
        format!(r"{}\App", tk.0)
    }

    #[test]
    fn collects_deletes_reapplies_and_undoes_tree() {
        let tk = TestKey::new("regkey-rt");
        let key = sample(&tk);
        let src = SourceHive::from_key(hkcu(), RegHive::LocalMachine);
        let tree = collect_key_tree(&src, &key, RegView::Native, &Limits::default()).unwrap();
        assert!(tree.warnings.is_empty(), "{:?}", tree.warnings);
        assert_eq!(tree.items.len(), 5, "App, Empty, Locked, Sub, Sub\\Deep");
        assert_eq!(tree.items[0].key, key, "khóa gốc trước");
        let app = &tree.items[0];
        assert_eq!(app.values.len(), 10);
        assert_eq!(data(app, ""), &RegData::Sz("mặc định".into()));
        assert_eq!(
            data(app, "Exp"),
            &RegData::ExpandSz(r"%APPDATA%\Zalo".into())
        );
        assert_eq!(data(app, "D"), &RegData::Dword(7));
        assert_eq!(data(app, "Q"), &RegData::Qword(1 << 60));
        assert_eq!(data(app, "Nothing"), &RegData::None);
        assert_eq!(
            data(app, "Custom"),
            &RegData::Other {
                reg_type: 0x4000_0001,
                hex: "010203".into()
            }
        );
        assert_eq!(
            data(app, "BadDword"),
            &RegData::Other {
                reg_type: 4,
                hex: "0102".into()
            }
        );
        // ACE chép từ khóa cha chỉ có cờ `ID` khi DACL cha có `AI`: ở đây có thể là ACE riêng.
        assert!(app.sddl.as_deref().is_some_and(|s| s.contains("D:")));
        let locked = find(&tree, r"App\Locked");
        assert!(
            locked.sddl.as_deref().is_some_and(has_explicit_dacl),
            "{:?}",
            locked.sddl
        );
        assert_eq!(data(find(&tree, r"Sub\Deep"), "Level"), &RegData::Dword(3));

        // Xóa nguồn rồi áp lại từ RegistryItem ("HKLM" của applier = HKCU của test).
        hkcu().delete_subkey_all(&key).unwrap();
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let ctx = ApplyContext {
            path_rewrites: vec![(r"C:\Users\old".into(), r"C:\Users\new".into())],
            ..Default::default()
        };
        let mut journal = RecJournal::new(|| exists(&key).to_string());
        for (n, r) in tree.items.iter().enumerate() {
            let res = applier.apply(&item(n as u64, None, r), None, &ctx, &mut journal);
            assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        }
        // Ghi trước: bản ghi của App (chưa có) được ghi khi khóa chưa tồn tại.
        assert_eq!(journal.entries.len(), 5);
        let (first, snapshot) = &journal.entries[0];
        assert_eq!(snapshot, "false");
        assert_eq!(first.owner, NAME);
        assert_eq!(first.user, None);
        assert!(matches!(
            &first.action,
            JournalAction::RegistryKey { hive: RegHive::LocalMachine, key: k, backup: None, .. }
                if *k == key
        ));

        let again = collect_key_tree(&src, &key, RegView::Native, &Limits::default()).unwrap();
        assert_eq!(again.items.len(), tree.items.len());
        let app2 = &again.items[0];
        assert_eq!(
            data(app2, "Path"),
            &RegData::Sz(r"C:\Users\new\AppData\Zalo".into())
        );
        assert_eq!(
            data(app2, "Multi"),
            &RegData::MultiSz(vec![r"C:\Users\new\a".into(), "b".into()])
        );
        assert_eq!(
            data(app2, "Bin"),
            data(app, "Bin"),
            "Binary giữ nguyên byte"
        );
        for name in ["", "Exp", "D", "Q", "Nothing", "Custom", "BadDword"] {
            assert_eq!(data(app2, name), data(app, name), "{name}");
        }
        for (a, b) in tree.items.iter().zip(&again.items) {
            assert_eq!(a.key, b.key);
            assert_eq!(a.sddl, b.sddl, "{}", a.key);
            if a.key != key {
                assert_eq!(a.values, b.values, "{}", a.key);
            }
        }

        // Áp lần nữa: giống hệt → Skipped, không ghi journal, không cần sao lưu.
        let mut j2 = RecJournal::new(String::new);
        for (n, r) in again.items.iter().enumerate() {
            let res = applier.apply(&item(n as u64, None, r), None, &ctx, &mut j2);
            assert_eq!(res.status, ItemStatus::Skipped, "{:?}", res.message);
        }
        assert!(j2.entries.is_empty());

        // Hoàn tác ngược thứ tự: xóa sạch; chạy lại lần hai vẫn đúng.
        for _ in 0..2 {
            for (e, _) in journal.entries.iter().rev() {
                applier.undo(e).unwrap();
            }
            assert!(!exists(&key));
        }
        assert!(exists(&tk.0), "không xóa khóa cha có sẵn");
    }

    #[test]
    fn creates_missing_parents_and_undo_removes_them() {
        let tk = TestKey::new("regkey-parents");
        tk.key("");
        let key = format!(r"{}\Vendor\Suite\App", tk.0);
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let r = reg(
            RegHive::LocalMachine,
            &key,
            vec![val("V", RegData::Dword(1))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &item(1, None, &r),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        let entry = &journal.entries[0].0;
        assert!(matches!(
            &entry.action,
            JournalAction::RegistryKey { key: k, backup: None, .. }
                if *k == format!(r"{}\Vendor", tk.0)
        ));
        applier.undo(entry).unwrap();
        assert!(!exists(&format!(r"{}\Vendor", tk.0)));
        assert!(exists(&tk.0));
    }

    #[test]
    fn blocked_and_broken_items_fail_without_touching_registry() {
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let mut journal = RecJournal::new(String::new);
        let ctx = ApplyContext::default();
        for key in [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Classes\txtfile",
            r"Software\Policies\X",
            "Software",
        ] {
            let r = reg(
                RegHive::LocalMachine,
                key,
                vec![val("x", RegData::Dword(1))],
            );
            let res = applier.apply(&item(1, None, &r), None, &ctx, &mut journal);
            assert_eq!(res.status, ItemStatus::Failed, "{key}");
            assert!(res.message.unwrap().contains("không chuyển khóa"));
            let e = undo_entry(RegHive::LocalMachine, key);
            assert!(applier.undo(&e).is_err(), "hoàn tác cũng từ chối {key}");
        }
        let tk = TestKey::new("regkey-bad");
        let key = format!(r"{}\App", tk.0);
        let secret = "test-secret-value";
        for values in [
            vec![val("b", RegData::Binary("zz".into()))],
            vec![val(
                "l",
                RegData::Other {
                    reg_type: 6,
                    hex: String::new(),
                },
            )],
            vec![val("a\0b", RegData::Sz(secret.into()))],
        ] {
            let r = reg(RegHive::LocalMachine, &key, values);
            let res = applier.apply(&item(1, None, &r), None, &ctx, &mut journal);
            assert_eq!(res.status, ItemStatus::Failed);
            assert!(!res.message.unwrap().contains(secret));
        }
        assert!(journal.entries.is_empty());
        assert!(!exists(&key));
        // Khóa HKCU của user nhưng chủ mục là user khác.
        let r = reg(RegHive::User(Sid(SOURCE.into())), r"Software\A", vec![]);
        let res = applier.apply(
            &item(1, Some(Sid(TARGET.into())), &r),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Failed);
        assert!(journal.entries.is_empty());
    }

    #[test]
    fn applies_user_key_into_target_sid_hive_and_undoes_there() {
        let tk = TestKey::new("regkey-user");
        let target_root = format!(r"{}\target-hive", tk.0);
        let hives = UserHives::fake(BTreeMap::from([(
            Sid(TARGET.into()),
            FakeHive::Loaded(target_root.clone()),
        )]));
        let applier = RegistryApplier::with_roots(hkcu(), hives);
        let src = Sid(SOURCE.into());
        let ctx = mapped_ctx(&src, Some(TARGET));
        let r = reg(
            RegHive::User(src.clone()),
            r"Software\Vendor\App",
            vec![val("Name", RegData::Sz("x".into()))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(&item(1, Some(src), &r), None, &ctx, &mut journal);
        assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        let written = format!(r"{target_root}\Software\Vendor\App");
        let v: String = hkcu()
            .open_subkey(&written)
            .unwrap()
            .get_value("Name")
            .unwrap();
        assert_eq!(v, "x");
        let entry = &journal.entries[0].0;
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        assert!(matches!(
            &entry.action,
            JournalAction::RegistryKey { hive: RegHive::User(s), .. } if s.0 == TARGET
        ));
        // Thiếu SID / SID lệch → lỗi, không đoán HKCU của tiến trình.
        let mut no_user = entry.clone();
        no_user.user = None;
        assert!(applier.undo(&no_user).is_err());
        let mut other = entry.clone();
        other.user = Some(Sid(SOURCE.into()));
        assert!(applier.undo(&other).is_err());
        for _ in 0..2 {
            applier.undo(entry).unwrap();
        }
        assert!(!exists(&format!(r"{target_root}\Software\Vendor")));
        assert!(exists(&format!(r"{target_root}\Software")));
    }

    #[test]
    fn existing_key_without_backup_privilege_fails_untouched() {
        if crate::privilege::is_elevated().unwrap() {
            return; // admin: regkey_admin_overwrite_then_undo_restores_old_tree kiểm.
        }
        let tk = TestKey::new("regkey-nopriv");
        put(&tk.key("App"), "V", 4, &1u32.to_le_bytes());
        let key = format!(r"{}\App", tk.0);
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let r = reg(
            RegHive::LocalMachine,
            &key,
            vec![val("V", RegData::Dword(2))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &item(1, None, &r),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Failed);
        assert!(res.message.unwrap().contains("sao lưu"));
        assert!(journal.entries.is_empty());
        let v: u32 = hkcu().open_subkey(&key).unwrap().get_value("V").unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    fn conflict_skip_keeps_existing_values() {
        let tk = TestKey::new("regkey-skip");
        put(&tk.key("App"), "V", 4, &1u32.to_le_bytes());
        let key = format!(r"{}\App", tk.0);
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let r = reg(
            RegHive::LocalMachine,
            &key,
            vec![val("V", RegData::Dword(2))],
        );
        let ctx = ApplyContext {
            on_conflict: ConflictPolicy::Skip,
            ..Default::default()
        };
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(&item(1, None, &r), None, &ctx, &mut journal);
        assert_eq!(res.status, ItemStatus::Skipped, "{:?}", res.message);
        assert!(journal.entries.is_empty());
        let v: u32 = hkcu().open_subkey(&key).unwrap().get_value("V").unwrap();
        assert_eq!(v, 1);
    }

    /// Lớp kiểm động trên khóa thật (không cần admin: kiểm chạy trước khi sao lưu/khôi phục).
    #[test]
    fn existing_tree_with_blocked_descendant_is_refused_on_apply_and_undo() {
        let tk = TestKey::new("regkey-desc");
        put(&tk.key("App"), "V", 4, &1u32.to_le_bytes());
        put(&tk.key(r"App\Sub\Policies"), "P", 4, &7u32.to_le_bytes());
        let key = format!(r"{}\App", tk.0);
        let policies = format!(r"{key}\Sub\Policies");
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let r = reg(
            RegHive::LocalMachine,
            &key,
            vec![val("V", RegData::Dword(2))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &item(1, None, &r),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Failed, "{:?}", res.message);
        let msg = res.message.unwrap();
        assert!(msg.contains(r"Sub\Policies"), "{msg}");
        assert!(
            journal.entries.is_empty(),
            "không sao lưu, không ghi journal"
        );
        let v: u32 = hkcu().open_subkey(&key).unwrap().get_value("V").unwrap();
        assert_eq!(v, 1);

        // Hoàn tác `backup: None` (xóa cây) và có backup (khôi phục cả cây): đều từ chối, cây
        // còn nguyên.
        let dir = TempDir::new("tos-regkey-desc").unwrap();
        let file = dir.0.join("backup.hiv");
        std::fs::write(&file, b"x").unwrap();
        let mut with_backup = undo_entry(RegHive::LocalMachine, &key);
        if let JournalAction::RegistryKey { backup, .. } = &mut with_backup.action {
            *backup = Some(file.to_str().unwrap().into());
        }
        for e in [undo_entry(RegHive::LocalMachine, &key), with_backup] {
            let err = applier.undo(&e).unwrap_err().to_string();
            assert!(err.contains(r"Sub\Policies"), "{err}");
            assert!(err.contains("Cần làm tay"), "{err}");
            assert!(exists(&policies));
            let v: u32 = hkcu().open_subkey(&key).unwrap().get_value("V").unwrap();
            assert_eq!(v, 1);
        }
        // Undo ở khóa con không chứa vùng bị chặn vẫn chạy.
        tk.key(r"App\Other\Deep");
        applier
            .undo(&undo_entry(RegHive::LocalMachine, &format!(r"{key}\Other")))
            .unwrap();
        assert!(!exists(&format!(r"{key}\Other")));
    }

    #[test]
    fn scan_stops_at_limits_and_refuses() {
        let tk = TestKey::new("regkey-scanlim");
        tk.key(r"App\A\B\C");
        tk.key(r"App\Z");
        let hk = hkcu();
        let root = Key::borrow(&hk);
        let comps: Vec<&str> = tk.0.split('\\').chain(["App"]).collect();
        let lim = |max_depth, max_keys| Limits {
            max_depth,
            max_keys,
            ..Limits::default()
        };
        let scan = |l: Limits| scan_subtree(&root, &comps, RegView::Native, &l).unwrap();
        let full = scan(Limits::default());
        assert_eq!(full.keys.len(), 5, "{:?}", full.keys);
        assert_eq!(full.over_limit, None);
        assert_eq!(subtree_refusal(&RegHive::LocalMachine, &full), None);
        for l in [lim(32, 2), lim(1, 100)] {
            let t = scan(l);
            assert!(t.over_limit.is_some(), "{l:?}");
            assert!(subtree_refusal(&RegHive::LocalMachine, &t).is_some());
        }
        let missing: Vec<&str> = tk.0.split('\\').chain(["none"]).collect();
        let none = scan_subtree(&root, &missing, RegView::Native, &Limits::default()).unwrap();
        assert_eq!(none, Subtree::default());
    }

    #[test]
    fn limits_stop_collection_with_warnings() {
        let tk = TestKey::new("regkey-limits");
        put(&tk.key("App"), "Big", 3, &[0u8; 100]);
        put(&tk.key(r"App\A\B\C"), "x", 4, &1u32.to_le_bytes());
        put(&tk.key(r"App\Z"), "y", 3, &[0u8; 100]);
        let key = format!(r"{}\App", tk.0);
        let src = SourceHive::from_key(hkcu(), RegHive::LocalMachine);
        let lim = |max_depth, max_keys, max_value_bytes| Limits {
            max_depth,
            max_keys,
            max_value_bytes,
        };
        let collect = |l: Limits| collect_key_tree(&src, &key, RegView::Native, &l).unwrap();
        assert_eq!(collect(Limits::default()).items.len(), 5);

        let t = collect(lim(1, 100, 1 << 20));
        assert_eq!(t.items.len(), 3, "App, A, Z");
        assert!(
            t.warnings.iter().any(|w| w.contains("hơn 1)")),
            "{:?}",
            t.warnings
        );

        let t = collect(lim(32, 2, 1 << 20));
        assert_eq!(t.items.len(), 2);
        assert!(
            t.warnings.iter().any(|w| w.contains("hơn 2 khóa")),
            "{:?}",
            t.warnings
        );

        let t = collect(lim(32, 100, 150));
        assert_eq!(t.items.len(), 4, "dừng ở Z (vượt 150 byte)");
        assert!(
            t.warnings.iter().any(|w| w.contains("dữ liệu lớn hơn")),
            "{:?}",
            t.warnings
        );

        // Khóa không có → rỗng, không lỗi; đường dẫn rỗng → lỗi.
        let none = collect_key_tree(
            &src,
            &format!(r"{key}\none"),
            RegView::Native,
            &Limits::default(),
        )
        .unwrap();
        assert!(none.items.is_empty() && none.warnings.is_empty());
        assert!(collect_key_tree(&src, "", RegView::Native, &Limits::default()).is_err());
    }

    #[test]
    fn collector_refuses_sam_and_security_but_reads_write_only_blocked_keys() {
        let tk = TestKey::new("regkey-readblock");
        put(&tk.key(r"SAM\Domains"), "F", 3, &[1, 2]);
        put(&tk.key(r"Security\Policy"), "S", 3, &[3]);
        put(
            &tk.key(r"SOFTWARE\Classes\.zalo"),
            "",
            1,
            &sz_bytes("Zalo.File"),
        );
        let root = || {
            hkcu()
                .open_subkey_with_flags(&tk.0, winreg::enums::KEY_READ)
                .unwrap()
        };
        // Khóa tạm đóng vai gốc HKLM.
        let machine = SourceHive::from_key(root(), RegHive::LocalMachine);
        for key in ["SAM", r"sam\Domains", "SECURITY", r"Security\Policy"] {
            let t = collect_key_tree(&machine, key, RegView::Native, &Limits::default()).unwrap();
            assert!(t.items.is_empty(), "{key}");
            assert!(
                t.warnings.iter().any(|w| w.contains("không đọc")),
                "{key}: {:?}",
                t.warnings
            );
        }
        // Chỉ cấm ghi: vẫn thu được (applier từ chối lúc áp).
        let t = collect_key_tree(
            &machine,
            r"SOFTWARE\Classes\.zalo",
            RegView::Native,
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(t.items.len(), 1);
        assert!(blocked_reason(&RegHive::LocalMachine, &t.items[0].key).is_some());
        // Hive user không có SAM của máy: tên trùng vẫn đọc được.
        let user = SourceHive::from_key(root(), RegHive::User(Sid(SOURCE.into())));
        let t = collect_key_tree(&user, "SAM", RegView::Native, &Limits::default()).unwrap();
        assert_eq!(t.items.len(), 2);
    }

    /// Tạo khóa liên kết `<tạm>\<name>` trỏ tới `target` (đường dẫn dưới HKCU). `None` nếu Windows
    /// không cho tạo.
    pub(crate) fn make_link(tk: &TestKey, name: &str, target: &str) -> Option<()> {
        use windows::Win32::System::Registry::{
            KEY_ALL_ACCESS, KEY_CREATE_LINK, REG_OPTION_CREATE_LINK, REG_OPTION_VOLATILE,
        };
        let parent = tk.key("");
        let mut h = HKEY::default();
        // SAFETY: parent handle open; name alive; out-pointer local.
        let e = unsafe {
            RegCreateKeyExW(
                HKEY(parent.raw_handle()),
                &HSTRING::from(name),
                None,
                PCWSTR::null(),
                REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE,
                KEY_ALL_ACCESS | KEY_CREATE_LINK,
                None,
                &mut h,
                None,
            )
        };
        if e != ERROR_SUCCESS {
            eprintln!("không tạo được liên kết registry: {e:?}");
            return None;
        }
        let link = Key::owned(h);
        let me = crate::profile::current_user_sid().unwrap();
        let dest = format!(r"\REGISTRY\USER\{me}\{target}");
        let bytes = units_to_bytes(dest.encode_utf16());
        // SAFETY: link handle open with KEY_SET_VALUE; data alive.
        let e = unsafe {
            RegSetValueExW(
                link.h,
                w!("SymbolicLinkValue"),
                None,
                REG_LINK,
                Some(&bytes),
            )
        };
        if e != ERROR_SUCCESS {
            let _ = delete_key(&link);
            eprintln!("không đặt được đích liên kết: {e:?}");
            return None;
        }
        Some(())
    }

    #[test]
    fn does_not_follow_registry_links() {
        let tk = TestKey::new("regkey-link");
        let target = format!(r"{}\Target", tk.0);
        put(&tk.key("Target"), "Secret", 4, &5u32.to_le_bytes());
        tk.key("App");
        if make_link(&tk, r"App\Link", &target).is_none() {
            return;
        }
        let hk = hkcu();
        let root = Key::borrow(&hk);
        let src = SourceHive::from_key(hkcu(), RegHive::LocalMachine);
        let app = format!(r"{}\App", tk.0);
        // Thu: khóa liên kết bị bỏ + cảnh báo, không có value của đích.
        let tree = collect_key_tree(&src, &app, RegView::Native, &Limits::default()).unwrap();
        assert_eq!(tree.items.len(), 1, "{:?}", tree.items);
        assert!(
            tree.warnings.iter().any(|w| w.contains("liên kết")),
            "{:?}",
            tree.warnings
        );
        // Thu thẳng khóa liên kết: rỗng + cảnh báo.
        let direct = collect_key_tree(
            &src,
            &format!(r"{app}\Link"),
            RegView::Native,
            &Limits::default(),
        )
        .unwrap();
        assert!(direct.items.is_empty() && !direct.warnings.is_empty());
        // Áp qua liên kết: từ chối, không ghi journal.
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let r = reg(
            RegHive::LocalMachine,
            &format!(r"{app}\Link\X"),
            vec![val("v", RegData::Dword(1))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &item(1, None, &r),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Failed, "{:?}", res.message);
        assert!(journal.entries.is_empty());
        // Ghi đè App đang có (cây chứa liên kết): lớp kiểm động từ chối trước khi sao lưu.
        let r = reg(
            RegHive::LocalMachine,
            &app,
            vec![val("v", RegData::Dword(1))],
        );
        let res = applier.apply(
            &item(2, None, &r),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Failed, "{:?}", res.message);
        assert!(res.message.unwrap().contains("liên kết"));
        assert!(journal.entries.is_empty());
        // Hoàn tác `backup: None` của App: từ chối cả cây, không xóa gì.
        let err = applier
            .undo(&undo_entry(RegHive::LocalMachine, &app))
            .unwrap_err()
            .to_string();
        assert!(err.contains("liên kết"), "{err}");
        assert!(exists(&format!(r"{app}\Link")));
        // Hàm xóa cấp thấp: chỉ xóa chính liên kết, đích còn nguyên.
        delete_path(&root, &parse_key(&app).unwrap(), RegView::Native).unwrap();
        assert!(!exists(&app));
        let v: u32 = hkcu()
            .open_subkey(&target)
            .unwrap()
            .get_value("Secret")
            .unwrap();
        assert_eq!(v, 5, "đích của liên kết không bị xóa");
    }

    // ---- cần admin (SeBackupPrivilege/SeRestorePrivilege) ----

    /// Khóa `Software\TOS-admin\App` dưới gốc hive `hive_root` (đường dẫn dưới HKCU) có sẵn;
    /// áp đè rồi hoàn tác hai lần: cây trở lại đúng bản cũ.
    fn overwrite_then_undo(applier: &RegistryApplier, hive_root: &str, hive: RegHive) {
        let key_rel = r"Software\TOS-admin\App";
        let full = format!(r"{hive_root}\{key_rel}");
        {
            let (k, _) = hkcu().create_subkey(&full).unwrap();
            put(&k, "Keep", 4, &1u32.to_le_bytes());
            put(&k, "Change", 1, &sz_bytes("cũ"));
            let (sub, _) = k.create_subkey("Old").unwrap();
            put(&sub, "x", 4, &9u32.to_le_bytes());
        }
        let src = SourceHive::from_key(hkcu(), RegHive::LocalMachine);
        let snapshot = || collect_key_tree(&src, &full, RegView::Native, &Limits::default());
        let before = snapshot().unwrap();
        let owner = match &hive {
            RegHive::User(s) => Some(s.clone()),
            RegHive::LocalMachine => None,
        };
        let r = reg(
            hive,
            key_rel,
            vec![
                val("Change", RegData::Sz("mới".into())),
                val("Add", RegData::Dword(2)),
            ],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &item(1, owner.clone(), &r),
            None,
            &owner.map_or_else(ApplyContext::default, |s| mapped_ctx(&s, None)),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        let entry = journal.entries[0].0.clone();
        let JournalAction::RegistryKey {
            backup: Some(file), ..
        } = &entry.action
        else {
            panic!("phải có sao lưu");
        };
        assert!(Path::new(file).metadata().unwrap().len() > 0);
        let k = hkcu().open_subkey(&full).unwrap();
        assert_eq!(k.get_value::<String, _>("Change").unwrap(), "mới");
        assert_eq!(k.get_value::<u32, _>("Add").unwrap(), 2);
        assert_eq!(
            k.get_value::<u32, _>("Keep").unwrap(),
            1,
            "value chỉ có ở máy đích giữ nguyên"
        );
        drop(k);
        // Thêm khóa con sau khi áp: hoàn tác thay cả cây bằng bản cũ.
        hkcu().create_subkey(format!(r"{full}\New")).unwrap();
        for _ in 0..2 {
            applier.undo(&entry).unwrap();
            assert_eq!(snapshot().unwrap().items, before.items);
        }
    }

    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-win -- --ignored regkey_admin_`
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege, SeRestorePrivilege)"]
    fn regkey_admin_overwrite_then_undo_restores_old_tree() {
        let tk = TestKey::new("regkey-admin");
        tk.key("");
        // "HKLM" của applier = khóa tạm.
        let machine = hkcu()
            .open_subkey_with_flags(&tk.0, winreg::enums::KEY_ALL_ACCESS)
            .unwrap();
        let applier = RegistryApplier::with_roots(machine, UserHives::fake(BTreeMap::new()));
        overwrite_then_undo(&applier, &tk.0, RegHive::LocalMachine);
    }

    /// Hive user đích đang nạp (khóa tạm đóng vai `HKEY_USERS\<SID>`).
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege, SeRestorePrivilege)"]
    fn regkey_admin_user_hive_overwrite_then_undo() {
        let tk = TestKey::new("regkey-admin-user");
        let root = format!(r"{}\hive", tk.0);
        let hives = UserHives::fake(BTreeMap::from([(
            Sid(TARGET.into()),
            FakeHive::Loaded(root.clone()),
        )]));
        let applier = RegistryApplier::with_roots(hkcu(), hives);
        overwrite_then_undo(&applier, &root, RegHive::User(Sid(TARGET.into())));
    }

    /// Đường thật có đặc quyền: cây có sẵn chứa `Policies` → áp `Failed` trước khi sao lưu; cây đã
    /// áp (có sao lưu) bị thêm `Policies` sau đó → hoàn tác từ chối, không khôi phục một phần; bỏ
    /// `Policies` đi thì hoàn tác khôi phục đúng bản cũ.
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege, SeRestorePrivilege)"]
    fn regkey_admin_blocked_descendant_refuses_apply_and_undo() {
        let tk = TestKey::new("regkey-admin-desc");
        put(&tk.key(r"Software\Vendor\App"), "V", 4, &1u32.to_le_bytes());
        put(
            &tk.key(r"Software\Vendor\Bad\Sub\Policies"),
            "P",
            4,
            &7u32.to_le_bytes(),
        );
        let machine = hkcu()
            .open_subkey_with_flags(&tk.0, winreg::enums::KEY_ALL_ACCESS)
            .unwrap();
        let applier = RegistryApplier::with_roots(machine, UserHives::fake(BTreeMap::new()));
        let ctx = ApplyContext::default();
        let read_v = |rel: &str| -> u32 {
            hkcu()
                .open_subkey(format!(r"{}\{rel}", tk.0))
                .unwrap()
                .get_value("V")
                .unwrap()
        };

        // Cây có sẵn chứa Policies: Failed, không sao lưu, không ghi.
        put(&tk.key(r"Software\Vendor\Bad"), "V", 4, &1u32.to_le_bytes());
        let bad = reg(
            RegHive::LocalMachine,
            r"Software\Vendor\Bad",
            vec![val("V", RegData::Dword(2))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(&item(1, None, &bad), None, &ctx, &mut journal);
        assert_eq!(res.status, ItemStatus::Failed, "{:?}", res.message);
        assert!(res.message.unwrap().contains("Policies"));
        assert!(journal.entries.is_empty());
        assert_eq!(read_v(r"Software\Vendor\Bad"), 1);

        // Áp App (có sao lưu), rồi thêm Policies vào cây: hoàn tác từ chối, cây giữ nguyên.
        let app = reg(
            RegHive::LocalMachine,
            r"Software\Vendor\App",
            vec![val("V", RegData::Dword(2))],
        );
        let res = applier.apply(&item(2, None, &app), None, &ctx, &mut journal);
        assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        let entry = journal.entries[0].0.clone();
        assert!(matches!(
            &entry.action,
            JournalAction::RegistryKey {
                backup: Some(_),
                ..
            }
        ));
        tk.key(r"Software\Vendor\App\Policies");
        let err = applier.undo(&entry).unwrap_err().to_string();
        assert!(
            err.contains("Policies") && err.contains("Cần làm tay"),
            "{err}"
        );
        assert_eq!(
            read_v(r"Software\Vendor\App"),
            2,
            "không khôi phục một phần"
        );
        assert!(exists(&format!(r"{}\Software\Vendor\App\Policies", tk.0)));

        hkcu()
            .delete_subkey(format!(r"{}\Software\Vendor\App\Policies", tk.0))
            .unwrap();
        applier.undo(&entry).unwrap();
        assert_eq!(read_v(r"Software\Vendor\App"), 1);
    }

    /// Hive của user khác chưa đăng nhập: thu từ bản chép `NTUSER.DAT` (cần admin và một user
    /// cục bộ khác chưa đăng nhập trên máy).
    #[test]
    #[ignore = "chờ thử máy thật"]
    fn other_unloaded_user_hive_collects() {
        crate::privilege::enable_backup().unwrap();
        let me = crate::profile::current_user_sid().unwrap();
        let other = crate::profile::list_profiles()
            .unwrap()
            .into_iter()
            .map(|p| p.user)
            .find(|u| u.sid.0 != me && RegKey::predef(HKEY_USERS).open_subkey(&u.sid.0).is_err())
            .expect("cần một user khác chưa đăng nhập");
        let src = SourceHive::user(&other).unwrap();
        let tree = collect_key_tree(
            &src,
            r"Software\Microsoft",
            RegView::Native,
            &Limits {
                max_keys: 50,
                ..Limits::default()
            },
        )
        .unwrap();
        assert!(!tree.items.is_empty());
    }

    /// Ngữ cảnh có ánh xạ user đã qua kiểm của planner: gốc hồ sơ của `src`, và `sid_map` khi SID đích khác.
    fn mapped_ctx(src: &Sid, target: Option<&str>) -> ApplyContext {
        let mut ctx = ApplyContext::default();
        ctx.roots
            .insert(PathRoot::Profile(src.clone()), r"C:\Users\dich".into());
        if let Some(t) = target {
            ctx.sid_map.insert(src.clone(), Sid(t.into()));
        }
        ctx
    }

    fn user_item(r: &RegistryItem) -> Item {
        Item {
            context: RunContext::User,
            ..item(1, Some(Sid(SOURCE.into())), r)
        }
    }

    /// Điều kiện 1 (P4-3b): khóa của user chỉ ghi khi ánh xạ đã qua kiểm (có gốc hồ sơ), kể cả khi `sid_map` có SID.
    #[test]
    fn user_key_without_checked_mapping_fails_untouched() {
        let tk = TestKey::new("regkey-unmapped");
        let target_root = format!(r"{}\hive", tk.0);
        let hives = UserHives::fake(BTreeMap::from([(
            Sid(TARGET.into()),
            FakeHive::Loaded(target_root.clone()),
        )]));
        let applier = RegistryApplier::with_roots(hkcu(), hives);
        let r = reg(
            RegHive::User(Sid(SOURCE.into())),
            r"Software\Vendor\App",
            vec![val("V", RegData::Dword(1))],
        );
        let ctx = ApplyContext {
            sid_map: BTreeMap::from([(Sid(SOURCE.into()), Sid(TARGET.into()))]),
            ..Default::default()
        };
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(&user_item(&r), None, &ctx, &mut journal);
        assert_eq!(res.status, ItemStatus::Failed, "{:?}", res.message);
        assert!(journal.entries.is_empty());
        assert!(!exists(&format!(r"{target_root}\Software")));
        // Cùng SID (tài khoản domain, `sid_map` trống) mà có gốc hồ sơ: ghi vào hive của chính SID đó.
        let same = UserHives::fake(BTreeMap::from([(
            Sid(SOURCE.into()),
            FakeHive::Loaded(target_root.clone()),
        )]));
        let applier = RegistryApplier::with_roots(hkcu(), same);
        let res = applier.apply(
            &user_item(&r),
            None,
            &mapped_ctx(&Sid(SOURCE.into()), None),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        assert_eq!(journal.entries[0].0.user, Some(Sid(SOURCE.into())));
        assert!(exists(&format!(r"{target_root}\Software\Vendor\App")));
    }

    /// Điều kiện 2: nạp `NTUSER.DAT` lỗi (file không có; không phải admin thì không bật được đặc quyền nạp) → `Failed`,
    /// journal không có bước, không ghi gì.
    #[test]
    fn user_hive_load_failure_fails_untouched() {
        let dir = TempDir::new("tos-test-regkey-noload").unwrap();
        let hives = UserHives::fake(BTreeMap::from([(
            Sid(TARGET.into()),
            FakeHive::Ntuser(dir.0.join("NTUSER.DAT")),
        )]));
        let applier = RegistryApplier::with_roots(hkcu(), hives);
        let r = reg(
            RegHive::User(Sid(SOURCE.into())),
            r"Software\Vendor\App",
            vec![val("V", RegData::Dword(1))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &user_item(&r),
            None,
            &mapped_ctx(&Sid(SOURCE.into()), Some(TARGET)),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Failed, "{:?}", res.message);
        assert!(journal.entries.is_empty());
    }

    /// Điều kiện 3 (đường không cần admin): ở hive của user, DACL của máy cũ không được đặt; khóa mới kế thừa ACL
    /// của khóa cha trong hive đích (không bảo vệ, không có SID nguồn).
    #[test]
    fn user_hive_key_inherits_parent_acl_not_package_acl() {
        let tk = TestKey::new("regkey-user-acl");
        let target_root = format!(r"{}\hive", tk.0);
        tk.key(r"hive\Software");
        let hives = UserHives::fake(BTreeMap::from([(
            Sid(TARGET.into()),
            FakeHive::Loaded(target_root.clone()),
        )]));
        let applier = RegistryApplier::with_roots(hkcu(), hives);
        let mut r = reg(
            RegHive::User(Sid(SOURCE.into())),
            r"Software\Vendor\App",
            vec![val("V", RegData::Dword(1))],
        );
        r.sddl = Some(format!("O:BAD:P(A;;KR;;;{SOURCE})"));
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &user_item(&r),
            None,
            &mapped_ctx(&Sid(SOURCE.into()), Some(TARGET)),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        assert!(
            res.message.as_deref().unwrap().contains("khóa cha"),
            "{:?}",
            res.message
        );
        let parent = hkcu()
            .open_subkey(format!(r"{target_root}\Software"))
            .unwrap();
        let child = hkcu()
            .open_subkey(format!(r"{target_root}\Software\Vendor\App"))
            .unwrap();
        let (parent, child) = (
            key_sddl(&Key::borrow(&parent)).unwrap(),
            key_sddl(&Key::borrow(&child)).unwrap(),
        );
        assert!(!child.contains(SOURCE), "{child}");
        // Khóa mới mang đúng các ACE kế thừa được của khóa cha (registry không gắn cờ ID khi tạo khóa).
        let dacl = |s: &str| s[s.find("D:").unwrap()..].to_string();
        assert_eq!(dacl(&child), dacl(&parent));
    }

    /// Ghi lỗi giữa chừng sau khi đã ghi journal: tự trả lại ngay, mục `Failed`, cây đích như trước; bước vẫn trong
    /// journal và hoàn tác lại vẫn đúng.
    #[test]
    fn write_failure_after_journal_reverts_at_once() {
        let tk = TestKey::new("regkey-revert");
        drop(tk.key("Locked"));
        let locked = hkcu()
            .open_subkey_with_flags(format!(r"{}\Locked", tk.0), KEY_READ.0 | WRITE_DAC.0)
            .unwrap();
        // Chỉ đọc cho mọi người: tạo khóa con bị từ chối (chủ khóa vẫn đổi lại được DACL khi dọn).
        set_key_sddl(&Key::borrow(&locked), "D:P(A;;KR;;;WD)", true).unwrap();
        drop(locked);
        let applier = RegistryApplier::with_roots(hkcu(), UserHives::fake(BTreeMap::new()));
        let r = reg(
            RegHive::LocalMachine,
            &format!(r"{}\Locked\New\Deep", tk.0),
            vec![val("V", RegData::Dword(1))],
        );
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &item(1, None, &r),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Failed, "{:?}", res.message);
        assert!(
            res.message.as_deref().unwrap().contains("đã trả khóa"),
            "{:?}",
            res.message
        );
        assert_eq!(journal.entries.len(), 1, "bước đã ghi giữ trong journal");
        assert!(!exists(&format!(r"{}\Locked\New", tk.0)));
        applier.undo(&journal.entries[0].0).unwrap();
        assert!(exists(&format!(r"{}\Locked", tk.0)));
        let k = hkcu()
            .open_subkey_with_flags(format!(r"{}\Locked", tk.0), KEY_READ.0 | WRITE_DAC.0)
            .unwrap();
        set_key_sddl(&Key::borrow(&k), "D:(A;;KA;;;WD)", true).unwrap();
    }

    const PROTECTED_ROOTS: &str = r"Software\Microsoft\SystemCertificates\Root\ProtectedRoots";

    /// File hive `file` như `NTUSER.DAT` của tài khoản `sid` đã đăng nhập tương tác: gốc DACL riêng, khóa con `keys` kế
    /// thừa, và `ProtectedRoots` không cấp quyền cho quản trị viên nên `RegLoadAppKeyW` từ chối (1009); chủ sở hữu `sid`.
    /// Cần admin.
    pub(crate) fn save_signed_in_hive(file: &Path, sid: &str, keys: &[&str]) {
        crate::privilege::enable_privileges(&[crate::privilege::BACKUP, crate::privilege::RESTORE])
            .unwrap();
        let tk = TestKey::new("signed-in-hive");
        drop(tk.key(""));
        // `TestKey::key` mở với KEY_READ | KEY_WRITE (không có WRITE_DAC): đặt DACL cần mở lại với WRITE_DAC.
        let root = hkcu()
            .open_subkey_with_flags(&tk.0, KEY_READ.0 | WRITE_DAC.0)
            .unwrap();
        set_key_sddl(
            &Key::borrow(&root),
            &format!("D:P(A;OICI;KA;;;{sid})(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)"),
            true,
        )
        .unwrap();
        for k in keys {
            drop(tk.key(k));
        }
        drop(tk.key(PROTECTED_ROOTS));
        let locked = hkcu()
            .open_subkey_with_flags(format!(r"{}\{PROTECTED_ROOTS}", tk.0), WRITE_DAC.0)
            .unwrap();
        let locked_sddl = format!("D:P(A;CI;KA;;;SY)(A;CI;KR;;;{sid})");
        set_key_sddl(&Key::borrow(&locked), &locked_sddl, true).unwrap();
        // SAFETY: handle is open; path HSTRING NUL-terminated and alive; default security.
        win(unsafe {
            RegSaveKeyExW(
                HKEY(root.raw_handle()),
                &HSTRING::from(file.as_os_str()),
                None,
                REG_LATEST_FORMAT,
            )
        })
        .unwrap();
        // Mở lại quyền để `TestKey` xóa được.
        set_key_sddl(&Key::borrow(&locked), "D:(A;;KA;;;WD)", true).unwrap();
        // Như hồ sơ thật: `NTUSER.DAT` thuộc user đích (`check_hive_file` đòi chủ là user đích, SYSTEM hoặc
        // Administrators; chủ mặc định của file vừa lưu tùy cấu hình máy CI). Đặt chủ tùy ý cần SeRestorePrivilege (đã bật).
        crate::backup::set_sddl(file, &format!("O:{sid}")).unwrap();
        let refused = RegKey::load_app_key_with_flags(file, KEY_READ.0, 0).unwrap_err();
        assert_eq!(
            refused.raw_os_error(),
            Some(1009),
            "hive mẫu phải bị từ chối"
        );
    }

    /// Điều kiện 2, 3 trên đường thật: `NTUSER.DAT` như của tài khoản đã đăng nhập (gốc DACL riêng, khóa con kế thừa) nạp bằng
    /// `RegLoadKeyW`; khóa mới kế thừa quyền toàn phần của SID user đích, không mang SID/DACL máy cũ; hive được gỡ
    /// sau khi áp (đổi tên file được) và sau khi hoàn tác.
    #[test]
    #[ignore = "cần quyền Administrator (SeBackupPrivilege, SeRestorePrivilege)"]
    fn regkey_admin_ntuser_new_key_inherits_target_acl_and_unloads() {
        let dir = TempDir::new("tos-test-regkey-ntuser").unwrap();
        let file = dir.0.join("NTUSER.DAT");
        save_signed_in_hive(&file, TARGET, &["Software"]);
        let hives = || {
            UserHives::fake(BTreeMap::from([(
                Sid(TARGET.into()),
                FakeHive::Ntuser(file.clone()),
            )]))
        };
        let applier = RegistryApplier::with_roots(hkcu(), hives());
        let mut r = reg(
            RegHive::User(Sid(SOURCE.into())),
            r"Software\Vendor\App",
            vec![val("V", RegData::Dword(1))],
        );
        r.sddl = Some(format!("O:BAD:P(A;;KR;;;{SOURCE})"));
        let mut journal = RecJournal::new(String::new);
        let res = applier.apply(
            &user_item(&r),
            None,
            &mapped_ctx(&Sid(SOURCE.into()), Some(TARGET)),
            &mut journal,
        );
        assert_eq!(res.status, ItemStatus::Done, "{:?}", res.message);
        // Đã gỡ: đổi tên được file hive.
        let moved = dir.0.join("moved.DAT");
        std::fs::rename(&file, &moved).unwrap();
        std::fs::rename(&moved, &file).unwrap();
        // Mở lại như Windows (hive thường) và đọc quyền của khóa mới.
        let hive = hives().open_for_write(&Sid(TARGET.into())).unwrap();
        let sddl = {
            let k = hive.key().open_subkey(r"Software\Vendor\App").unwrap();
            key_sddl(&Key::borrow(&k)).unwrap()
        };
        hive.close().unwrap();
        assert!(!sddl.contains("D:P"), "{sddl}");
        assert!(!sddl.contains(SOURCE), "{sddl}");
        // ACE của SID đích từ gốc hive (OICI) có trên khóa mới, quyền toàn phần (KA).
        assert!(
            sddl.split('(').any(|a| a.starts_with("A;")
                && a.contains(";KA;")
                && a.ends_with(&format!(";{TARGET})"))),
            "SID đích phải có quyền toàn phần kế thừa: {sddl}"
        );
        applier.undo(&journal.entries[0].0).unwrap();
        std::fs::rename(&file, &moved).unwrap();
    }
}
