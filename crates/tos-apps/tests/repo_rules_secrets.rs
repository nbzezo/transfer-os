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
    // Bộ đệm ảnh bitmap màn hình các phiên RDP: lộ nội dung máy từ xa, vô dụng trên máy mới.
    r"%USERPROFILE%\AppData\Local\Microsoft\Terminal Server Client\Cache",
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
        r"%LOCALAPPDATA%\Microsoft\Terminal Server Client\",
        r"%LOCALAPPDATA%\Microsoft\Terminal Server Client\Cache\bcache24.bmc",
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

// ---------------------------------------------------------------------------------------------------------------
// Rà soát toàn bộ `rules/apps` theo nhóm (lead chính, 2026-12-11). Mỗi quy tắc thuộc đúng một nhóm trong `GROUPS`;
// đổi nhóm của một quy tắc phải ghi lý do trong mô tả PR.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Group {
    /// Không có bí mật hay phiên đăng nhập đáng kể.
    Plain,
    /// A: bí mật mang đi được, thuộc người dùng (khóa SSH, `.aws`, phiên FileZilla...): `sensitive: true`
    /// (mặc định không tích, GUI cảnh báo theo ADR 0013), chỉ đúng file cần.
    Portable,
    /// B: phiên hay token đăng nhập lại được qua máy chủ: không chép phiên, token, cookie, bộ đệm; chỉ file cài
    /// đặt chắc chắn không có bí mật, hoặc rỗng và hướng dẫn trong `post`.
    Session,
    /// C: bí mật gắn máy (DPAPI) hoặc kho mật khẩu của app: không chép, hướng dẫn trong `post`.
    Bound,
}
use Group::*;

const GROUPS: &[(&str, Group)] = &[
    ("1password", Session),
    ("7-zip-settings", Plain),
    ("adobe-acrobat-reader", Session),
    ("adobe-creative-cloud", Session),
    ("android-studio", Portable),
    ("anydesk", Bound),
    ("audacity", Plain),
    ("autocad", Session),
    ("aws-cli", Portable),
    ("azure-cli", Session),
    ("battle-net", Session),
    ("beyond-compare", Portable),
    ("bitwarden", Session),
    ("blender", Plain),
    ("box-drive", Session),
    ("brave-browser", Session),
    ("calibre", Portable),
    ("camtasia", Plain),
    ("ccleaner", Plain),
    ("cisco-anyconnect-vpn", Session),
    ("cisco-webex", Session),
    ("coc-coc", Session),
    ("context-menu-customizations", Plain),
    ("cursor-ide", Plain),
    ("davinci-resolve", Plain),
    ("dbeaver", Portable),
    ("discord", Session),
    ("ditto-clipboard-manager", Portable),
    ("docker-desktop", Portable),
    ("dropbox-settings", Session),
    ("ea-desktop", Session),
    ("eclipse-ide", Plain),
    ("epic-games-launcher", Session),
    ("evernote", Session),
    ("everything-search", Plain),
    ("evkey", Plain),
    ("f-lux", Plain),
    ("figma", Session),
    ("file-explorer-quick-access", Plain),
    ("filezilla-sessions", Portable),
    ("font-settings", Plain),
    ("foobar2000", Plain),
    ("foxit-pdf-reader", Plain),
    ("gimp", Plain),
    ("git-configuration", Portable),
    ("go-configuration", Plain),
    ("gog-galaxy", Session),
    ("google-chrome", Session),
    ("google-cloud-sdk", Session),
    ("google-drive-settings", Session),
    ("gradle", Portable),
    ("greenshot", Portable),
    ("handbrake", Plain),
    ("heidisql", Portable),
    ("helm", Portable),
    ("htkk", Plain),
    ("inkscape", Plain),
    ("insomnia", Session),
    ("irfanview", Plain),
    ("itunes", Session),
    ("jetbrains-ides", Bound),
    ("joplin", Session),
    ("kdenlive", Plain),
    ("keepass", Bound),
    ("krita", Plain),
    ("kubernetes-kubectl", Portable),
    ("libreoffice", Portable),
    ("lightshot", Plain),
    ("logitech-options", Plain),
    ("logseq", Plain),
    ("mapped-network-drives", Plain),
    ("maven", Portable),
    ("mediamonkey", Plain),
    ("mendeley", Session),
    ("microsoft-edge", Session),
    ("microsoft-office-365", Session),
    ("microsoft-onenote", Session),
    ("microsoft-outlook", Session),
    ("microsoft-teams", Session),
    ("misa-sme", Bound),
    ("mobaxterm", Portable),
    ("mozilla-firefox", Session),
    ("mremoteng", Portable),
    ("musicbee", Plain),
    ("neovim", Plain),
    ("nextcloud", Session),
    ("nordvpn", Session),
    ("notepad-settings", Plain),
    ("notion", Session),
    ("npm-configuration", Portable),
    ("obs-studio", Session),
    ("obs-studio-profiles", Session),
    ("obsidian", Session),
    ("onedrive-settings", Session),
    ("openvpn", Portable),
    ("opera", Session),
    ("paint-net", Plain),
    ("pdf-xchange-editor", Plain),
    ("pip-configuration", Portable),
    ("plex-media-player", Session),
    ("pnpm-configuration", Portable),
    ("postman", Session),
    ("powerbi-desktop", Session),
    ("powershell-profiles", Plain),
    ("process-hacker", Plain),
    ("putty-sessions", Portable),
    ("qbittorrent", Portable),
    ("qbittorrent-settings", Portable),
    ("razer-synapse", Session),
    ("rdp-connection-history", Plain),
    ("remote-desktop-manager", Portable),
    ("royalts", Portable),
    ("rufus", Plain),
    ("rust-cargo", Plain),
    ("sap-gui", Plain),
    ("screenpresso", Plain),
    ("securecrt", Portable),
    ("sharex", Portable),
    ("shotcut", Plain),
    ("signal", Bound),
    ("skype", Session),
    ("slack", Session),
    ("snagit", Plain),
    ("spotify", Session),
    ("spotify-preferences", Session),
    ("sql-server-management-studio", Bound),
    ("ssh-keys", Portable),
    ("startup-programs", Plain),
    ("steam", Session),
    ("sticky-notes", Plain),
    ("sublime-text-settings", Plain),
    ("sumatrapdf", Plain),
    ("tableau", Session),
    ("tailscale", Session),
    ("teamviewer", Session),
    ("telegram", Session),
    ("terraform", Portable),
    ("thunderbird", Bound),
    ("todoist", Session),
    ("total-commander", Portable),
    ("treesize", Plain),
    ("ubisoft-connect", Session),
    ("ultraviewer", Session),
    ("unikey", Plain),
    ("veracrypt", Plain),
    ("vim", Plain),
    ("visual-studio", Session),
    ("vivaldi", Session),
    ("vlc-settings", Plain),
    ("vn-ca-token-manager", Bound),
    ("vpn-connections-ras", Plain),
    ("vs-code", Plain),
    ("whatsapp", Session),
    ("windows-quick-access-pins", Plain),
    ("windows-task-scheduler-custom-tasks", Plain),
    ("windows-terminal", Plain),
    ("windsurf-ide", Plain),
    ("winmerge", Plain),
    ("winrar", Plain),
    ("winscp-sessions", Portable),
    ("winzip", Plain),
    ("wireguard", Bound),
    ("wireshark", Portable),
    ("xmind", Session),
    ("yarn-configuration", Portable),
    ("zalo", Session),
    ("zoom", Session),
    ("zotero", Session),
];

/// Thư mục cũ của quy tắc nhóm B/C (bản nhập Win11Migrator): hồ sơ ứng dụng có phiên, token, cookie hay bộ đệm.
/// Không quy tắc nào được chép chính nó hay thư mục cha của nó.
const SESSION_DIRS: &[&str] = &[
    r"%APPDATA%\Adobe",
    r"%APPDATA%\Adobe\Acrobat",
    r"%APPDATA%\AnyDesk",
    r"%APPDATA%\Apple Computer\iTunes",
    r"%APPDATA%\Autodesk",
    r"%APPDATA%\Battle.net",
    r"%APPDATA%\Bitwarden",
    r"%APPDATA%\Dropbox",
    r"%APPDATA%\Figma",
    r"%APPDATA%\Insomnia",
    r"%APPDATA%\JetBrains",
    r"%APPDATA%\Joplin",
    r"%APPDATA%\KeePass",
    r"%APPDATA%\Microsoft\Office",
    r"%APPDATA%\Microsoft\OneNote",
    r"%APPDATA%\Microsoft\Outlook",
    r"%APPDATA%\Microsoft\SQL Server Management Studio",
    r"%APPDATA%\Microsoft\Skype for Desktop",
    r"%APPDATA%\Microsoft\Teams",
    r"%APPDATA%\Nextcloud",
    r"%APPDATA%\Notion",
    r"%APPDATA%\Postman",
    r"%APPDATA%\Signal",
    r"%APPDATA%\Slack",
    r"%APPDATA%\Spotify",
    r"%APPDATA%\Tableau",
    r"%APPDATA%\TeamViewer",
    r"%APPDATA%\Telegram Desktop",
    r"%APPDATA%\Thunderbird",
    r"%APPDATA%\Todoist",
    r"%APPDATA%\WhatsApp",
    r"%APPDATA%\XMind",
    r"%APPDATA%\Zoom",
    r"%APPDATA%\Zoom\data",
    r"%APPDATA%\Zotero\Zotero",
    r"%APPDATA%\discord",
    r"%APPDATA%\obsidian",
    r"%LOCALAPPDATA%\1Password",
    r"%LOCALAPPDATA%\Autodesk",
    r"%LOCALAPPDATA%\Box",
    r"%LOCALAPPDATA%\Cisco\Cisco AnyConnect",
    r"%LOCALAPPDATA%\Dropbox",
    r"%LOCALAPPDATA%\Electronic Arts",
    r"%LOCALAPPDATA%\EpicGamesLauncher\Saved\Config",
    r"%LOCALAPPDATA%\Evernote",
    r"%LOCALAPPDATA%\GOG.com\Galaxy\Configuration",
    r"%LOCALAPPDATA%\Google\DriveFS",
    r"%LOCALAPPDATA%\Mendeley Ltd",
    r"%LOCALAPPDATA%\Microsoft\OneDrive\settings",
    r"%LOCALAPPDATA%\Microsoft\OneNote",
    r"%LOCALAPPDATA%\Microsoft\Outlook\RoamCache",
    r"%LOCALAPPDATA%\Microsoft\Power BI Desktop",
    r"%LOCALAPPDATA%\Microsoft\VisualStudio",
    r"%LOCALAPPDATA%\NordVPN",
    r"%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe",
    r"%LOCALAPPDATA%\Plex Media Server",
    r"%LOCALAPPDATA%\Razer",
    r"%LOCALAPPDATA%\Spotify\Storage",
    r"%LOCALAPPDATA%\Ubisoft Game Launcher",
    r"%LOCALAPPDATA%\WebEx",
    r"%PROGRAMFILES(X86)%\Steam\config",
    r"%PROGRAMFILES(X86)%\Steam\userdata",
    r"%USERPROFILE%\.azure",
    // Bộ đệm token SSO/phiên của AWS CLI: đăng nhập lại bằng `aws sso login`, không mang đi.
    r"%USERPROFILE%\.aws\sso\cache",
    r"%USERPROFILE%\.aws\cli\cache",
    // Token Google Cloud (credentials.db, access_tokens.db, ADC): đăng nhập lại bằng `gcloud auth login`.
    r"%APPDATA%\gcloud",
    // Hồ sơ OBS: khóa phát và token OAuth của dịch vụ phát.
    r"%APPDATA%\obs-studio",
    r"%APPDATA%\obs-studio\basic\profiles",
    // Zalo: chưa tách được tin nhắn khỏi phiên đăng nhập (chờ thử máy thật).
    r"%LOCALAPPDATA%\ZaloPC",
];

/// Khóa cũ của quy tắc nhóm B/C; như `SESSION_DIRS`.
const SESSION_KEYS: &[&str] = &[
    r"HKCU\SOFTWARE\Adobe",
    r"HKCU\SOFTWARE\Adobe\Acrobat Reader",
    r"HKCU\SOFTWARE\Adobe\Adobe Acrobat",
    r"HKCU\SOFTWARE\AnyDesk",
    r"HKCU\SOFTWARE\Apple Computer, Inc.\iTunes",
    r"HKCU\SOFTWARE\Autodesk",
    r"HKCU\SOFTWARE\Cisco\Cisco AnyConnect",
    r"HKCU\SOFTWARE\Electronic Arts",
    r"HKCU\SOFTWARE\Evernote",
    r"HKCU\SOFTWARE\GOG.com",
    r"HKCU\SOFTWARE\Microsoft\Office\16.0",
    r"HKCU\SOFTWARE\Microsoft\Office\16.0\OneNote",
    r"HKCU\SOFTWARE\Microsoft\Office\16.0\Outlook",
    r"HKCU\SOFTWARE\Microsoft\Office\Common",
    r"HKCU\SOFTWARE\Microsoft\Office\Teams",
    r"HKCU\SOFTWARE\Microsoft\OneDrive",
    r"HKCU\SOFTWARE\Microsoft\Skype",
    r"HKCU\SOFTWARE\Microsoft\VisualStudio",
    r"HKCU\SOFTWARE\Mozilla\Mozilla Thunderbird",
    r"HKCU\SOFTWARE\Razer",
    r"HKCU\SOFTWARE\Tailscale IPN",
    r"HKCU\SOFTWARE\TeamViewer",
    r"HKCU\SOFTWARE\Ubisoft",
    r"HKCU\SOFTWARE\Valve\Steam",
    r"HKCU\SOFTWARE\WebEx",
    r"HKCU\SOFTWARE\WireGuard",
    r"HKCU\SOFTWARE\Zoom",
];

/// Bí mật mang đi được: quy tắc nào chạm (trên, bằng, dưới) phải thuộc nhóm A và `sensitive: true`.
const PORTABLE_PATHS: &[&str] = &[
    r"%USERPROFILE%\.ssh",
    r"%USERPROFILE%\.aws",
    r"%USERPROFILE%\.kube",
    r"%USERPROFILE%\.npmrc",
    r"%USERPROFILE%\.yarnrc",
    r"%USERPROFILE%\.yarnrc.yml",
    r"%USERPROFILE%\.pypirc",
    r"%USERPROFILE%\.netrc",
    r"%USERPROFILE%\_netrc",
    r"%USERPROFILE%\.git-credentials",
    r"%USERPROFILE%\.gnupg",
    r"%USERPROFILE%\.docker\config.json",
    r"%USERPROFILE%\.m2\settings.xml",
    r"%USERPROFILE%\.gradle\gradle.properties",
    r"%USERPROFILE%\.cargo\credentials",
    r"%USERPROFILE%\.cargo\credentials.toml",
    r"%USERPROFILE%\.terraform.d",
    r"%USERPROFILE%\.android\debug.keystore",
    r"%USERPROFILE%\.android\adbkey",
    r"%USERPROFILE%\OpenVPN\config",
    r"%USERPROFILE%\Documents\ShareX",
    r"%APPDATA%\gnupg",
    r"%APPDATA%\terraform.rc",
    r"%APPDATA%\pip\pip.ini",
    r"%APPDATA%\helm",
    r"%APPDATA%\FileZilla\sitemanager.xml",
    r"%APPDATA%\FileZilla\recentservers.xml",
    r"%APPDATA%\WinSCP.ini",
    r"%APPDATA%\HeidiSQL",
    r"%APPDATA%\DBeaverData",
    r"%APPDATA%\MobaXterm",
    r"%APPDATA%\mRemoteNG",
    r"%APPDATA%\VanDyke",
    r"%APPDATA%\code4ward",
    r"%APPDATA%\GHISLER",
    r"%APPDATA%\Ditto",
    r"%APPDATA%\LibreOffice",
    r"%USERPROFILE%\.gitconfig",
    r"%APPDATA%\qBittorrent",
    r"%LOCALAPPDATA%\qBittorrent",
    r"%APPDATA%\Wireshark",
    r"%APPDATA%\Scooter Software",
    r"%APPDATA%\calibre",
    r"%APPDATA%\Greenshot",
    r"%LOCALAPPDATA%\Devolutions\RemoteDesktopManager",
    r"%LOCALAPPDATA%\pnpm\config",
];

/// Khóa chứa bí mật mang đi được; như `PORTABLE_PATHS`.
const PORTABLE_KEYS: &[&str] = &[
    r"HKCU\SOFTWARE\SimonTatham\PuTTY\Sessions",
    r"HKCU\SOFTWARE\Martin Prikryl\WinSCP 2\Sessions",
    r"HKCU\SOFTWARE\HeidiSQL",
];

/// Tên file/thư mục không bao giờ chép, ở bất kỳ thành phần nào của đường dẫn (glob, không phân biệt hoa thường).
const NEVER_NAMES: &[&str] = &[
    "Cookies",
    "Cookies-journal",
    "Local Storage",
    "Session Storage",
    "IndexedDB",
    "Login Data",
    "Login Data For Account",
    "Web Data",
    "Local State",
    "Secure Preferences",
    "tdata",
    "key3.db",
    "key4.db",
    "logins.json",
    "logins-backup.json",
    "signons.sqlite",
    "cookies.sqlite",
    "sessionstore.jsonlz4",
    "msal_token_cache*",
    "c.kdbx",
    "c.pwd",
    "ProtectedUserKey.bin",
    "loginusers.vdf",
    "credentials.db",
    "access_tokens.db",
    "legacy_credentials",
    "application_default_credentials.json",
];

/// Mục nhóm B/C được chép kèm lý do: mọi thư mục, và mọi file nằm dưới `SESSION_DIRS` (lead chính duyệt).
const SAFE_DIRS: &[(&str, &str)] = &[
    // Lead chính chốt (#125): mẫu, từ điển riêng, thư mục khởi động là dữ liệu người dùng.
    ("microsoft-office-365", r"%APPDATA%\Microsoft\Templates\"),
    ("microsoft-office-365", r"%APPDATA%\Microsoft\UProof\"),
    ("microsoft-office-365", r"%APPDATA%\Microsoft\Proof\"),
    ("microsoft-office-365", r"%APPDATA%\Microsoft\Excel\"),
    ("microsoft-office-365", r"%APPDATA%\Microsoft\Word\"),
    ("microsoft-office-365", r"%APPDATA%\Microsoft\PowerPoint\"),
    ("microsoft-outlook", r"%APPDATA%\Microsoft\Signatures\"),
    // Cấu hình dự án, tài khoản mặc định của gcloud; không có token (token ở credentials.db, access_tokens.db).
    ("google-cloud-sdk", r"%APPDATA%\gcloud\configurations\"),
    ("google-cloud-sdk", r"%APPDATA%\gcloud\active_config"),
    // Cấu hình Azure CLI (#125): không có token (token ở msal_token_cache).
    ("azure-cli", r"%USERPROFILE%\.azure\config"),
    ("azure-cli", r"%USERPROFILE%\.azure\clouds.config"),
    // Danh sách kho ghi chú Obsidian (đường dẫn, không có tài khoản).
    ("obsidian", r"%APPDATA%\obsidian\obsidian.json"),
    // Cấu hình KeePass (đường dẫn CSDL gần đây); không có ProtectedUserKey.bin.
    ("keepass", r"%APPDATA%\KeePass\KeePass.config.xml"),
];

/// Thư mục nhóm A được chép (A chỉ chép đúng file cần; thư mục phải có lý do).
const PORTABLE_DIRS: &[(&str, &str)] = &[
    // Khóa SSH: cả thư mục là bộ khóa, known_hosts, config.
    ("ssh-keys", r"%USERPROFILE%\.ssh\"),
    // Kết nối, script SQL; credentials-config.json mã hóa bằng khóa cố định của DBeaver (mang đi được).
    ("dbeaver", r"%APPDATA%\DBeaverData\workspace6\"),
    // Tệp .ovpn kèm chứng chỉ, khóa riêng.
    ("openvpn", r"%USERPROFILE%\OpenVPN\config\"),
    // Phiên SecureCRT (mỗi phiên một tệp .ini).
    ("securecrt", r"%APPDATA%\VanDyke\Config\"),
    // Script khởi tạo Gradle đi kèm gradle.properties.
    ("gradle", r"%USERPROFILE%\.gradle\init.d\"),
    // Thư mục cấu hình của các công cụ quản lý kết nối: tệp kết nối và cài đặt nằm chung.
    ("heidisql", r"%APPDATA%\HeidiSQL\"),
    ("mremoteng", r"%APPDATA%\mRemoteNG\"),
    (
        "remote-desktop-manager",
        r"%LOCALAPPDATA%\Devolutions\RemoteDesktopManager\",
    ),
    ("royalts", r"%APPDATA%\code4ward\"),
    ("total-commander", r"%APPDATA%\GHISLER\"),
    // Cấu hình và lịch sử ShareX (token tải lên trong UploadersConfig.json).
    ("sharex", r"%USERPROFILE%\Documents\ShareX\"),
    // CSDL lịch sử bộ nhớ tạm.
    ("ditto-clipboard-manager", r"%APPDATA%\Ditto\"),
    // Hồ sơ người dùng LibreOffice (cài đặt, mật khẩu đã lưu mã hóa bằng mật khẩu chính).
    ("libreoffice", r"%APPDATA%\LibreOffice\4\user\"),
    // Cài đặt, torrent đang tải (BT_backup có tracker kèm passkey).
    ("qbittorrent", r"%APPDATA%\qBittorrent\"),
    ("qbittorrent-settings", r"%LOCALAPPDATA%\qBittorrent\"),
    // Hồ sơ Wireshark (bảng khóa giải mã).
    ("wireshark", r"%APPDATA%\Wireshark\"),
    // Cấu hình Beyond Compare, hồ sơ kết nối FTP/đám mây.
    ("beyond-compare", r"%APPDATA%\Scooter Software\"),
    // Cấu hình calibre (SMTP gửi sách có mật khẩu); thư viện sách nằm ngoài.
    ("calibre", r"%APPDATA%\calibre\"),
    // greenshot.ini (token tải ảnh lên).
    ("greenshot", r"%APPDATA%\Greenshot\"),
];

/// Khóa nhóm B/C được chép, kèm lý do.
const SAFE_KEYS: &[(&str, &str)] = &[
    // #125: tùy chọn của Word, Excel, PowerPoint; không có token.
    (
        "microsoft-office-365",
        r"HKCU\SOFTWARE\Microsoft\Office\16.0\Word\Options",
    ),
    (
        "microsoft-office-365",
        r"HKCU\SOFTWARE\Microsoft\Office\16.0\Excel\Options",
    ),
    (
        "microsoft-office-365",
        r"HKCU\SOFTWARE\Microsoft\Office\16.0\PowerPoint\Options",
    ),
];

/// `path` bằng hoặc nằm trên (thư mục cha của) `dir`.
fn covers(path: &str, dir: &str) -> bool {
    let (p, d) = (parts(path), parts(dir));
    p.len() <= d.len() && p.iter().zip(&d).all(|(p, d)| p == d)
}

/// `(slug, mục)` có trong danh sách duyệt (so không phân biệt hoa thường).
fn listed(list: &[(&str, &str)], slug: &str, item: &str) -> bool {
    list.iter()
        .any(|(s, d)| *s == slug && d.eq_ignore_ascii_case(item))
}

/// Vi phạm của một quy tắc thuộc nhóm `g`.
fn violations(slug: &str, g: Group, r: &tos_apps::AppRule) -> Vec<String> {
    let mut bad = Vec::new();
    if (g == Portable) != r.sensitive {
        bad.push(format!("{slug}: nhóm {g:?} mà sensitive = {}", r.sensitive));
    }
    for f in &r.files {
        for c in parts(f) {
            if NEVER_NAMES.iter().any(|n| glob_match(n, &c)) {
                bad.push(format!("{slug}: {f} có tên cấm {c}"));
            }
        }
        for d in SESSION_DIRS.iter().filter(|d| covers(f, d)) {
            bad.push(format!("{slug}: {f} chép cả hồ sơ ứng dụng {d}"));
        }
        if g != Portable {
            for p in PORTABLE_PATHS.iter().filter(|p| overlaps(p, f)) {
                bad.push(format!("{slug}: {f} chạm bí mật {p} mà không thuộc nhóm A"));
            }
        }
        let is_dir = f.ends_with('\\');
        if is_dir && g == Portable && !listed(PORTABLE_DIRS, slug, f) {
            bad.push(format!(
                "{slug}: nhóm A chỉ chép đúng file cần, thư mục {f} chưa được duyệt"
            ));
        }
        if is_dir && matches!(g, Session | Bound) && !listed(SAFE_DIRS, slug, f) {
            bad.push(format!(
                "{slug}: nhóm {g:?} chỉ chép file cụ thể, thư mục {f} chưa được duyệt"
            ));
        }
        // Mọi nhóm: file trong hồ sơ ứng dụng cũ (có thể là token) phải được duyệt, kể cả khi xếp nhầm nhóm.
        let in_session = SESSION_DIRS.iter().any(|d| overlaps(d, f));
        if !is_dir && in_session && !listed(SAFE_DIRS, slug, f) {
            bad.push(format!(
                "{slug}: nhóm {g:?}, file {f} nằm trong hồ sơ ứng dụng mà chưa được duyệt"
            ));
        }
    }
    for k in &r.registry {
        for d in SESSION_KEYS.iter().filter(|d| covers(k, d)) {
            bad.push(format!("{slug}: {k} chép cả khóa ứng dụng {d}"));
        }
        if g != Portable {
            for p in PORTABLE_KEYS.iter().filter(|p| overlaps(p, k)) {
                bad.push(format!("{slug}: {k} chạm bí mật {p} mà không thuộc nhóm A"));
            }
        }
        if matches!(g, Session | Bound) && !listed(SAFE_KEYS, slug, k) {
            bad.push(format!("{slug}: nhóm {g:?} chép khóa {k} chưa được duyệt"));
        }
    }
    if matches!(g, Session | Bound) && r.post.iter().all(|p| p.trim().is_empty()) {
        bad.push(format!("{slug}: nhóm {g:?} cần post hướng dẫn"));
    }
    bad
}

#[test]
fn rules_follow_their_group() {
    let mut bad = Vec::new();
    for (slug, r) in repo_rules() {
        if let Some((_, g)) = GROUPS.iter().find(|(s, _)| *s == slug) {
            bad.extend(violations(&slug, *g, &r));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Quy tắc giả để kiểm từng khẳng định của `violations` có bắt được lỗi.
fn fake(files: &[&str], registry: &[&str], sensitive: bool, post: &[&str]) -> tos_apps::AppRule {
    serde_json::from_value(serde_json::json!({
        "name": "Gia", "category": "Other", "display_match": ["Gia"], "always": false,
        "winget_id": null, "files": files, "registry": registry, "sensitive": sensitive,
        "notes": [], "post": post, "source": "tos"
    }))
    .unwrap()
}

#[test]
fn violations_catch_each_case() {
    let ok =
        |slug: &str, g, r: &tos_apps::AppRule| assert!(violations(slug, g, r).is_empty(), "{slug}");
    let bad = |slug: &str, g, r: &tos_apps::AppRule, want: &str| {
        let v = violations(slug, g, r);
        assert!(v.iter().any(|m| m.contains(want)), "{slug}: {v:?}");
    };
    let post = ["Đăng nhập lại."];
    // Hồ sơ Electron (thư mục cũ trong SESSION_DIRS) hay thư mục cha: nhóm nào cũng không được.
    bad(
        "x",
        Plain,
        &fake(&[r"%APPDATA%\Slack\"], &[], false, &[]),
        "hồ sơ ứng dụng",
    );
    bad(
        "x",
        Plain,
        &fake(&[r"%APPDATA%\"], &[], false, &[]),
        "hồ sơ ứng dụng",
    );
    bad(
        "x",
        Plain,
        &fake(&[], &[r"HKCU\SOFTWARE\Zoom"], false, &[]),
        "khóa ứng dụng",
    );
    // Tên cấm ở bất kỳ thành phần nào.
    bad(
        "x",
        Plain,
        &fake(&[r"%APPDATA%\App\Local Storage\"], &[], false, &[]),
        "tên cấm",
    );
    bad(
        "x",
        Session,
        &fake(&[r"%APPDATA%\App\tdata\key"], &[], false, &post),
        "tên cấm",
    );
    // A <=> sensitive; bí mật mang đi được ngoài nhóm A.
    bad(
        "x",
        Portable,
        &fake(&[r"%USERPROFILE%\.npmrc"], &[], false, &[]),
        "sensitive",
    );
    bad(
        "x",
        Plain,
        &fake(&[r"%USERPROFILE%\.npmrc"], &[], true, &[]),
        "sensitive",
    );
    bad(
        "x",
        Plain,
        &fake(&[r"%USERPROFILE%\.aws\config"], &[], false, &[]),
        "không thuộc nhóm A",
    );
    bad(
        "x",
        Session,
        &fake(&[], &[r"HKCU\SOFTWARE\HeidiSQL"], false, &post),
        "không thuộc nhóm A",
    );
    // A: thư mục phải được duyệt; file cụ thể thì được.
    bad(
        "x",
        Portable,
        &fake(&[r"%USERPROFILE%\.kube\"], &[], true, &[]),
        "nhóm A chỉ chép",
    );
    ok(
        "x",
        Portable,
        &fake(&[r"%USERPROFILE%\.kube\config"], &[], true, &[]),
    );
    ok(
        "ssh-keys",
        Portable,
        &fake(&[r"%USERPROFILE%\.ssh\"], &[], true, &[]),
    );
    // B/C: thư mục, khóa phải được duyệt; cần post.
    bad(
        "x",
        Session,
        &fake(&[r"%APPDATA%\NewApp\"], &[], false, &post),
        "chỉ chép file cụ thể",
    );
    bad(
        "x",
        Bound,
        &fake(&[], &[r"HKCU\SOFTWARE\NewApp"], false, &post),
        "chưa được duyệt",
    );
    bad("x", Session, &fake(&[], &[], false, &[" "]), "cần post");
    ok(
        "x",
        Session,
        &fake(&[r"%APPDATA%\NewApp\settings.json"], &[], false, &post),
    );
    // File con của hồ sơ ứng dụng cũ (có thể là token) phải được duyệt, ở mọi nhóm.
    bad(
        "x",
        Plain,
        &fake(&[r"%APPDATA%\Slack\token.json"], &[], false, &[]),
        "chưa được duyệt",
    );
    bad(
        "x",
        Portable,
        &fake(&[r"%APPDATA%\Slack\token.json"], &[], true, &[]),
        "chưa được duyệt",
    );
    bad(
        "x",
        Session,
        &fake(&[r"%APPDATA%\Slack\token.json"], &[], false, &post),
        "chưa được duyệt",
    );
    ok(
        "obsidian",
        Session,
        &fake(&[r"%APPDATA%\obsidian\obsidian.json"], &[], false, &post),
    );
    ok("zalo", Session, &fake(&[], &[], false, &post));
    // Quy tắc thường không chạm gì cấm thì qua.
    ok(
        "x",
        Plain,
        &fake(
            &[r"%APPDATA%\WinRAR\"],
            &[r"HKCU\SOFTWARE\WinRAR"],
            false,
            &[],
        ),
    );
}

#[test]
fn group_lists_are_consistent() {
    let rules = repo_rules();
    let rule = |slug: &str| rules.iter().find(|(s, _)| s == slug).map(|(_, r)| r);
    // Mỗi mục duyệt thuộc quy tắc đúng nhóm, có thật trong quy tắc đó, không trùng, không chứa tên cấm.
    for (list, groups, regs) in [
        (SAFE_DIRS, &[Session, Bound][..], false),
        (SAFE_KEYS, &[Session, Bound][..], true),
        (PORTABLE_DIRS, &[Portable][..], false),
    ] {
        for (i, (slug, item)) in list.iter().enumerate() {
            assert!(
                GROUPS.iter().any(|(s, g)| s == slug && groups.contains(g)),
                "{slug}: nhóm"
            );
            let r = rule(slug).unwrap_or_else(|| panic!("{slug}: không có quy tắc"));
            let have = if regs { &r.registry } else { &r.files };
            assert!(
                have.iter().any(|x| x.eq_ignore_ascii_case(item)),
                "{slug}: {item} không có trong quy tắc"
            );
            assert!(!list[..i].contains(&(slug, item)), "{slug}: {item} trùng");
            assert!(
                parts(item)
                    .iter()
                    .all(|c| !NEVER_NAMES.iter().any(|n| glob_match(n, c))),
                "{item}"
            );
        }
    }
    // Bộ so `covers` theo thành phần: cha và chính nó trúng, con và tên gần giống thì không.
    assert!(covers(r"%APPDATA%\", r"%APPDATA%\Slack"));
    assert!(covers(r"%APPDATA%\slack\", r"%APPDATA%\Slack"));
    assert!(covers(
        r"%USERPROFILE%\AppData\Roaming\Slack",
        r"%APPDATA%\Slack"
    ));
    assert!(!covers(
        r"%APPDATA%\Slack\settings.json",
        r"%APPDATA%\Slack"
    ));
    assert!(!covers(r"%APPDATA%\SlackX\", r"%APPDATA%\Slack"));
}
/// Mọi quy tắc trong `rules/apps` theo tên file (slug).
fn repo_rules() -> Vec<(String, tos_apps::AppRule)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps");
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            let rule = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            out.push((p.file_stem().unwrap().to_string_lossy().into_owned(), rule));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn every_rule_has_exactly_one_group() {
    let slugs: Vec<String> = repo_rules().into_iter().map(|(s, _)| s).collect();
    let table: Vec<String> = GROUPS.iter().map(|(s, _)| s.to_string()).collect();
    let mut sorted = table.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(table, sorted, "GROUPS phải sắp xếp, không trùng");
    assert_eq!(
        slugs, table,
        "GROUPS phải có đúng mọi quy tắc trong rules/apps"
    );
}
