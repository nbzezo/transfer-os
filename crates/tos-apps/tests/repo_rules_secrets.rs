//! Không quy tắc nào trong `rules/apps` chạm dữ liệu đăng nhập Outlook, Office hay Windows (điều kiện của lead
//! chính cho P4-9): hồ sơ Outlook (mật khẩu POP/IMAP/SMTP mã hóa DPAPI), token và giấy phép Office, Credential
//! Manager, khóa DPAPI, bộ đệm `.ost`. So theo từng thành phần đường dẫn: một mục nằm trên, bằng hoặc dưới đường dẫn
//! cấm đều không được.

use std::path::Path;

use tos_apps::load_rules;
use tos_apps::rules::glob_match;

/// Thư mục không bao giờ chép, viết theo `%USERPROFILE%`. Trong mẫu, `*` khớp một thành phần (glob).
const NEVER_DIRS: &[&str] = &[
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
];

/// Đuôi file không bao giờ chép: bộ đệm hộp thư Exchange/M365/IMAP, đồng bộ lại từ máy chủ.
const NEVER_EXT: &[&str] = &[".ost", ".nst"];

/// Khóa HKCU không bao giờ chép. `*.0` khớp số phiên bản Office (12.0…16.0), không khớp `Office\Teams`.
const NEVER_KEYS: &[&str] = &[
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
fn parts(path: &str) -> Vec<String> {
    let mut p = path.replace('/', r"\");
    for (var, full) in [
        ("%APPDATA%", r"%USERPROFILE%\AppData\Roaming"),
        ("%LOCALAPPDATA%", r"%USERPROFILE%\AppData\Local"),
        ("HKEY_CURRENT_USER", "HKCU"),
        ("HKEY_LOCAL_MACHINE", "HKLM"),
    ] {
        if p.len() >= var.len() && p[..var.len()].eq_ignore_ascii_case(var) {
            p = format!("{full}{}", &p[var.len()..]);
        }
    }
    p.split('\\')
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// `path` nằm trên, bằng hoặc dưới mẫu `never` (so từng thành phần, `*` trong mẫu là glob).
fn overlaps(never: &str, path: &str) -> bool {
    let (n, p) = (parts(never), parts(path));
    n.iter().zip(&p).all(|(n, p)| glob_match(n, p))
}

fn hits(path: &str, never: &[&str]) -> Vec<String> {
    never
        .iter()
        .filter(|n| overlaps(n, path))
        .map(|n| n.to_string())
        .collect()
}

#[test]
fn overlap_compares_whole_components() {
    // Thư mục cha, chính nó, thư mục con, khác biến, khác hoa thường, dấu `/`: đều trúng.
    for p in [
        r"%LOCALAPPDATA%\Microsoft\",
        r"%LOCALAPPDATA%\Microsoft\TokenBroker\",
        r"%USERPROFILE%\AppData\Local\Microsoft\tokenbroker\Cache\x.tbres",
        r"%USERPROFILE%\",
        "%localappdata%/Microsoft/IdentityCache/",
        r"%USERPROFILE%\AppData\Local\Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\",
        r"%LOCALAPPDATA%\Microsoft\Office\16.0\Licensing\",
        r"%USERPROFILE%\.azure\",
        r"%USERPROFILE%\.azure\msal_token_cache.bin",
        r"%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\",
    ] {
        assert!(!hits(p, NEVER_DIRS).is_empty(), "{p}");
    }
    // Chỉ trùng tiền tố chữ, không trùng thành phần: không trúng.
    for p in [
        r"%LOCALAPPDATA%\Microsoft\TokenBrokerX\",
        r"%LOCALAPPDATA%\Microsoft\Outlook2\",
        r"%APPDATA%\Microsoft\Signatures\",
        r"%USERPROFILE%\.azure\config",
        r"%LOCALAPPDATA%\Microsoft\Office\16.0\OfficeFileCache\",
        r"%LOCALAPPDATA%\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\",
    ] {
        assert!(hits(p, NEVER_DIRS).is_empty(), "{p}");
    }
    for k in [
        r"HKCU\SOFTWARE\Microsoft\Office\16.0",
        r"HKCU\Software\Microsoft\Office",
        r"HKEY_CURRENT_USER\Software\Microsoft\Office\15.0\Outlook\Profiles\Outlook",
        r"HKCU\SOFTWARE\Microsoft\Office\16.0\Common\Identity\Identities",
        r"HKCU\SOFTWARE\Microsoft\Office\Common\Roaming",
        r"HKCU\SOFTWARE",
    ] {
        assert!(!hits(k, NEVER_KEYS).is_empty(), "{k}");
    }
    for k in [
        r"HKCU\SOFTWARE\Microsoft\Office\16.0\Word\Options",
        r"HKCU\SOFTWARE\Microsoft\Office\16.0\Outlook\Preferences",
        r"HKCU\SOFTWARE\Microsoft\Office\16.0\Common\General",
        r"HKCU\SOFTWARE\Microsoft\Office\Teams",
        r"HKLM\SOFTWARE\Microsoft\Office\16.0\Common\Identity",
    ] {
        assert!(hits(k, NEVER_KEYS).is_empty(), "{k}");
    }
}

/// Mọi quy tắc của repo: không file, thư mục hay khóa nào chạm đường dẫn cấm.
#[test]
fn no_rule_touches_sign_in_data() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps");
    let rules = load_rules(&dir).unwrap();
    let mut bad = Vec::new();
    for r in &rules {
        // Chỉ mục được chép; `exclude` loại bớt nên được phép trỏ vào đường dẫn cấm.
        for f in &r.files {
            for n in hits(f, NEVER_DIRS) {
                bad.push(format!("{}: {f} chạm {n}", r.name));
            }
            if parts(f)
                .iter()
                .any(|c| NEVER_EXT.iter().any(|e| c.ends_with(e)))
            {
                bad.push(format!("{}: {f} là bộ đệm hộp thư", r.name));
            }
        }
        for k in &r.registry {
            for n in hits(k, NEVER_KEYS) {
                bad.push(format!("{}: {k} chạm {n}", r.name));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Credential Manager không còn quy tắc chép file: collector P2-13 chuyển qua API. Script nhập không sinh lại
/// (bộ lọc `dpapi_dir`, test hành vi ở `rules/tools/test_import_win11migrator.py`; sinh lại thì test trên đỏ).
#[test]
fn credential_manager_has_no_file_rule() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    assert!(!root.join("apps/windows-credential-manager.json").exists());
    let rules = load_rules(&root.join("apps")).unwrap();
    assert!(
        rules
            .iter()
            .all(|r| !r.name.to_lowercase().contains("credential")),
        "còn quy tắc Credential"
    );
}
