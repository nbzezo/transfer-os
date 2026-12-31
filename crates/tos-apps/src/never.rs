//! Đường dẫn và khóa không bao giờ chép (điều kiện lead chính, #125 và P4-9): dữ liệu đăng nhập Outlook, Office,
//! Windows (DPAPI, Credential Manager, token), hồ sơ Teams/Skype, bộ đệm hộp thư. Test quét `rules/apps`
//! (`repo_rules_secrets.rs`) và module [`crate::outlook`] (lúc chạy) dùng chung. So theo từng thành phần đường dẫn: một
//! mục nằm trên, bằng hoặc dưới đường dẫn cấm đều trúng.

use crate::rules::glob_match;

/// Thư mục không bao giờ chép, viết theo `%USERPROFILE%`. Trong mẫu, `*` khớp một thành phần (glob).
pub const NEVER_DIRS: &[&str] = &[
    r"%USERPROFILE%\AppData\Local\Microsoft\Credentials",
    r"%USERPROFILE%\AppData\Roaming\Microsoft\Credentials",
    r"%USERPROFILE%\AppData\Roaming\Microsoft\Protect",
    r"%USERPROFILE%\AppData\Local\Microsoft\Vault",
    r"%USERPROFILE%\AppData\Roaming\Microsoft\Vault",
    r"%USERPROFILE%\AppData\Local\Microsoft\TokenBroker",
    r"%USERPROFILE%\AppData\Local\Microsoft\IdentityCache",
    r"%USERPROFILE%\AppData\Local\Microsoft\OneAuth",
    r"%USERPROFILE%\AppData\Local\Microsoft\Office\Licenses",
    r"%USERPROFILE%\AppData\Local\Microsoft\Office\*.0\Licensing",
    r"%USERPROFILE%\AppData\Local\.IdentityService",
    // Token Azure CLI; `config`, `clouds.config` thì được.
    r"%USERPROFILE%\.azure\msal_token_cache*",
    r"%USERPROFILE%\.azure\msal_http_cache*",
    r"%USERPROFILE%\.azure\service_principal_entries*",
    r"%USERPROFILE%\.azure\accessTokens.json",
    // Hồ sơ Electron/WebView2 (cookie, token đăng nhập Microsoft) của Teams cổ điển, Teams mới, Skype.
    r"%USERPROFILE%\AppData\Roaming\Microsoft\Teams",
    r"%USERPROFILE%\AppData\Local\Packages\MSTeams_*",
    r"%USERPROFILE%\AppData\Roaming\Microsoft\Skype for Desktop",
    r"%USERPROFILE%\AppData\Local\Packages\Microsoft.AAD.BrokerPlugin_*",
    // .ost/.nst, .pst, RoamCache: chỉ module Outlook (P4-9) chọn từng file, quy tắc không chép thư mục này.
    r"%USERPROFILE%\AppData\Local\Microsoft\Outlook",
    // Bộ đệm ảnh bitmap màn hình các phiên RDP: lộ nội dung máy từ xa, vô dụng trên máy mới.
    r"%USERPROFILE%\AppData\Local\Microsoft\Terminal Server Client\Cache",
];

/// Đuôi file không bao giờ chép: bộ đệm hộp thư Exchange/M365/IMAP, đồng bộ lại từ máy chủ.
pub const NEVER_EXT: &[&str] = &[".ost", ".nst"];

/// Khóa HKCU không bao giờ chép. `*.0` khớp số phiên bản Office (12.0…16.0), không khớp `Office\Teams`.
pub const NEVER_KEYS: &[&str] = &[
    r"HKCU\SOFTWARE\Microsoft\Office\*.0\Outlook\Profiles",
    r"HKCU\SOFTWARE\Microsoft\Office\*.0\Common\Identity",
    r"HKCU\SOFTWARE\Microsoft\Office\*.0\Common\Licensing",
    // Không theo phiên bản: chưa kiểm hết nội dung, muốn chép khóa con nào phải liệt kê và được duyệt.
    r"HKCU\SOFTWARE\Microsoft\Office\Common",
    r"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles",
    r"HKCU\SOFTWARE\Microsoft\IdentityCRL",
    r"HKCU\SOFTWARE\Microsoft\Protected Storage System Provider",
];

/// Thành phần chữ thường, biến hồ sơ quy về `%USERPROFILE%`, hive quy về `hkcu`/`hklm`.
pub fn parts(path: &str) -> Vec<String> {
    let mut p = path.replace('/', r"\");
    for (var, full) in [
        ("%APPDATA%", r"%USERPROFILE%\AppData\Roaming"),
        ("%LOCALAPPDATA%", r"%USERPROFILE%\AppData\Local"),
        ("HKEY_CURRENT_USER", "HKCU"),
        ("HKEY_LOCAL_MACHINE", "HKLM"),
    ] {
        // `get`: cắt theo byte giữa một ký tự nhiều byte (`é`) thì không khớp, không panic.
        if let (Some(head), Some(rest)) = (p.get(..var.len()), p.get(var.len()..))
            && head.eq_ignore_ascii_case(var)
        {
            p = format!("{full}{rest}");
        }
    }
    p.split('\\')
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// `path` nằm trên, bằng hoặc dưới mẫu `never` (so từng thành phần, `*` trong mẫu là glob).
pub fn overlaps(never: &str, path: &str) -> bool {
    let (n, p) = (parts(never), parts(path));
    n.iter().zip(&p).all(|(n, p)| glob_match(n, p))
}

pub fn hits(path: &str, never: &[&str]) -> Vec<String> {
    never
        .iter()
        .filter(|n| overlaps(n, path))
        .map(|n| n.to_string())
        .collect()
}
