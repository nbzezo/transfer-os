//! P4-8: trình duyệt: dấu trang, lịch sử, cài đặt; danh sách tiện ích kèm link cài lại.
//!
//! ## Không bao giờ chép
//! Mật khẩu, cookie, phiên đăng nhập, dữ liệu tự điền, token tài khoản và khóa giải mã của chúng ([`NEVER_COPY`]):
//! được mã hóa bằng DPAPI/App-Bound Encryption gắn máy và user cũ, chép sang cũng không giải mã được, và là bí mật.
//! Quy tắc trình duyệt thay bằng `post`: bật đồng bộ tài khoản hoặc xuất/nhập mật khẩu bằng chức năng của trình duyệt.
//! Làm khác phải có ADR. `Preferences` (Chromium), `prefs.js` (Firefox) là cấu hình (trang chủ, công cụ tìm kiếm, email
//! tài khoản đồng bộ), không chứa mật khẩu hay token: được chép.
//!
//! ## Chia việc
//! - Quy tắc `rules/apps` (đường dẫn cố định): hồ sơ `Default` của Chromium (Opera: chính `Opera Stable`), chỉ các file
//!   trong [`CHROMIUM_FILES`], không thư mục nào.
//! - Module này: những gì quy tắc không diễn tả được. Hồ sơ Firefox (tên ngẫu nhiên, đọc từ `profiles.ini`), danh sách
//!   tiện ích (thành `ManualTask` có link, ADR 0013), hồ sơ phụ của Chromium (không chép: thiếu `Local State` thì trình
//!   duyệt mới không thấy hồ sơ phụ; báo người dùng bật đồng bộ trong hồ sơ đó).
//!
//! ## Điều kiện khi nối vào manifest
//! - File SQLite (`History`, `places.sqlite`...) và file `-journal`/`-wal` đi kèm phải đọc từ **cùng một bản chụp VSS**
//!   (ADR 0002) để nhất quán khi trình duyệt đang chạy. Module không checkpoint hay mở CSDL nào.
//! - [`scan_user`] chỉ đọc, không ghi; không log đường dẫn hay nội dung. File trong danh sách mà không có thì bỏ qua.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use tos_model::{LogicalPath, ManualTask, PathRoot, Sid};

use crate::rules::FileTarget;

/// Họ trình duyệt: cách đọc hồ sơ và tiện ích.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Chromium,
    Firefox,
}

/// Một trình duyệt được hỗ trợ.
#[derive(Debug)]
pub struct Browser {
    /// `name` của quy tắc trong `rules/apps`.
    pub rule: &'static str,
    /// Tên ngắn hiện cho người dùng.
    pub label: &'static str,
    pub engine: Engine,
    /// Thư mục dữ liệu, tương đối với thư mục hồ sơ user.
    pub user_data: &'static str,
    /// `user_data` chính là một hồ sơ (Opera), không có `Default`/`Profile N` bên trong.
    pub single_profile: bool,
}

pub const BROWSERS: &[Browser] = &[
    Browser {
        rule: "Google Chrome",
        label: "Chrome",
        engine: Engine::Chromium,
        user_data: r"AppData\Local\Google\Chrome\User Data",
        single_profile: false,
    },
    Browser {
        rule: "Microsoft Edge",
        label: "Edge",
        engine: Engine::Chromium,
        user_data: r"AppData\Local\Microsoft\Edge\User Data",
        single_profile: false,
    },
    Browser {
        rule: "Brave Browser",
        label: "Brave",
        engine: Engine::Chromium,
        user_data: r"AppData\Local\BraveSoftware\Brave-Browser\User Data",
        single_profile: false,
    },
    Browser {
        rule: "Vivaldi",
        label: "Vivaldi",
        engine: Engine::Chromium,
        user_data: r"AppData\Local\Vivaldi\User Data",
        single_profile: false,
    },
    Browser {
        rule: "Coc Coc",
        label: "Cốc Cốc",
        engine: Engine::Chromium,
        user_data: r"AppData\Local\CocCoc\Browser\User Data",
        single_profile: false,
    },
    Browser {
        rule: "Opera",
        label: "Opera",
        engine: Engine::Chromium,
        user_data: r"AppData\Roaming\Opera Software\Opera Stable",
        single_profile: true,
    },
    Browser {
        rule: "Mozilla Firefox",
        label: "Firefox",
        engine: Engine::Firefox,
        user_data: r"AppData\Roaming\Mozilla\Firefox",
        single_profile: false,
    },
];

/// Tên file/thư mục (so không phân biệt hoa thường) không bao giờ chép, ở bất kỳ đâu trong dữ liệu trình duyệt.
pub const NEVER_COPY: &[&str] = &[
    // Chromium
    "Login Data",
    "Login Data-journal",
    "Login Data For Account",
    "Login Data For Account-journal",
    "Cookies",
    "Cookies-journal",
    "Extension Cookies",
    "Network",
    "Web Data",
    "Web Data-journal",
    "Local State",
    "Secure Preferences",
    "Sessions",
    "Current Session",
    "Last Session",
    // Firefox
    "key4.db",
    "key3.db",
    "logins.json",
    "logins-backup.json",
    "signons.sqlite",
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "formhistory.sqlite",
    "cert9.db",
    "sessionstore.jsonlz4",
    "sessionstore-backups",
];

/// File chép của một hồ sơ Chromium (quy tắc liệt kê đúng các file này cho hồ sơ `Default`).
pub const CHROMIUM_FILES: &[&str] = &[
    "Bookmarks",
    "Preferences",
    "History",
    "History-journal",
    "History-wal",
    "Favicons",
    "Favicons-journal",
    "Favicons-wal",
    "Top Sites",
    "Top Sites-journal",
    "Top Sites-wal",
];

/// File chép của một hồ sơ Firefox.
pub const FIREFOX_FILES: &[&str] = &[
    "places.sqlite",
    "places.sqlite-wal",
    "favicons.sqlite",
    "favicons.sqlite-wal",
    "prefs.js",
    "xulstore.json",
    "search.json.mozlz4",
    "containers.json",
    "handlers.json",
];

/// File ở gốc thư mục Firefox: danh sách hồ sơ và hồ sơ mặc định theo bản cài.
pub const FIREFOX_META: &[&str] = &["profiles.ini", "installs.ini"];

/// Tên thuộc [`NEVER_COPY`].
pub fn is_never_copied(name: &str) -> bool {
    NEVER_COPY.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// Một tiện ích người dùng tự cài.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// Tên hiển thị của hồ sơ chứa tiện ích.
    pub profile: String,
    pub id: String,
    pub name: String,
    /// Trang cài lại trong cửa hàng; `None` = không có link đáng tin (chỉ báo tên).
    pub url: Option<String>,
}

/// Điều người dùng cần biết, thành [`ManualTask`]. Không chứa đường dẫn đầy đủ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// Hồ sơ phụ của Chromium: không chép.
    OtherProfile { dir: String, name: String },
    /// Có hồ sơ Firefox ngoài thư mục chuẩn (đường dẫn tuyệt đối, `..`, liên kết): không chép hồ sơ Firefox nào.
    FirefoxProfileOutside { name: String },
    /// Không đọc được một phần (JSON/ini hỏng, lỗi đọc, liên kết); `what` là tên file và hồ sơ, không có đường dẫn.
    Unreadable { what: String },
}

/// Dữ liệu một trình duyệt của một user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub rule: &'static str,
    pub label: &'static str,
    /// File cần chép ngoài quy tắc (hiện chỉ hồ sơ Firefox).
    pub files: Vec<FileTarget>,
    pub extensions: Vec<Extension>,
    pub warnings: Vec<Warning>,
}

/// Đọc dữ liệu trình duyệt của một user. `root` là thư mục hồ sơ của user đó, đọc được (sống hoặc trong bản chụp).
/// Trình duyệt không có thư mục dữ liệu thì không có trong kết quả.
pub fn scan_user(sid: &Sid, root: &Path) -> Vec<Found> {
    let mut out = Vec::new();
    for b in BROWSERS {
        let Some(dir) = plain_dir_under(root, b.user_data) else {
            continue;
        };
        let mut found = Found {
            rule: b.rule,
            label: b.label,
            files: Vec::new(),
            extensions: Vec::new(),
            warnings: Vec::new(),
        };
        match b.engine {
            Engine::Chromium => chromium(b, &dir, &mut found),
            Engine::Firefox => firefox(sid, b, &dir, &mut found),
        }
        out.push(found);
    }
    out
}

/// Việc làm tay cho người dùng từ kết quả [`scan_user`] (tiếng Việt). `app` để trống: gắn `AppId` khi nối manifest.
pub fn manual_tasks(found: &[Found]) -> Vec<ManualTask> {
    let mut tasks = Vec::new();
    for f in found {
        if !f.extensions.is_empty() {
            let detail = f
                .extensions
                .iter()
                .map(|e| match &e.url {
                    Some(url) => format!("- {} (hồ sơ {}): {url}", e.name, e.profile),
                    None => format!(
                        "- {} (hồ sơ {}): tìm theo tên trong cửa hàng tiện ích của {}",
                        e.name, e.profile, f.label
                    ),
                })
                .collect::<Vec<_>>()
                .join("\n");
            tasks.push(ManualTask {
                title: format!("Cài lại tiện ích {}", f.label),
                detail,
                app: None,
            });
        }
        for w in &f.warnings {
            let (title, detail) = match w {
                Warning::OtherProfile { dir, name } => (
                    format!("Hồ sơ {} \"{name}\" chưa được chép", f.label),
                    format!(
                        "Hồ sơ \"{name}\" ({dir}) không được chép. Trên máy mới, thêm hồ sơ, đăng nhập và bật đồng bộ; \
                         chỉ dữ liệu đã đồng bộ mới khôi phục được."
                    ),
                ),
                Warning::FirefoxProfileOutside { name } => (
                    "Hồ sơ Firefox chưa được chép".to_string(),
                    format!(
                        "Hồ sơ \"{name}\" nằm ngoài thư mục chuẩn của Firefox nên không chép hồ sơ Firefox nào. \
                         Bật Firefox Sync trên máy cũ rồi đăng nhập trên máy mới."
                    ),
                ),
                Warning::Unreadable { what } => (
                    format!("Kiểm tra lại {}", f.label),
                    format!(
                        "Không đọc được {what}: kiểm tra lại dấu trang và tiện ích của {} trên máy mới.",
                        f.label
                    ),
                ),
            };
            tasks.push(ManualTask {
                title,
                detail,
                app: None,
            });
        }
    }
    tasks
}

fn chromium(b: &Browser, dir: &Path, found: &mut Found) {
    if b.single_profile {
        read_chromium_extensions(dir, b.label, found);
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        found.warnings.push(Warning::Unreadable {
            what: "danh sách hồ sơ".into(),
        });
        return;
    };
    let mut profiles: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n == "Default" || n.starts_with("Profile "))
        .collect();
    profiles.sort();
    for p in profiles {
        let Some(pdir) = plain_dir_under(dir, &p) else {
            continue;
        };
        if plain_file(&pdir.join("Preferences")).is_none() {
            continue;
        }
        let name = read_json(&pdir.join("Preferences"))
            .ok()
            .and_then(|v| v.pointer("/profile/name")?.as_str().map(str::to_string))
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| p.clone());
        read_chromium_extensions(&pdir, &name, found);
        if p != "Default" {
            found.warnings.push(Warning::OtherProfile {
                dir: p.clone(),
                name,
            });
        }
    }
}

/// Tiện ích tự cài trong `extensions.settings` của `Preferences` và `Secure Preferences` (chỉ đọc, không chép).
fn read_chromium_extensions(pdir: &Path, profile: &str, found: &mut Found) {
    let mut by_id: BTreeMap<String, Extension> = BTreeMap::new();
    for file in ["Preferences", "Secure Preferences"] {
        let path = pdir.join(file);
        if !path.exists() {
            continue;
        }
        let json = match plain_file(&path).ok_or(()).and_then(|p| read_json(&p)) {
            Ok(v) => v,
            Err(()) => {
                found.warnings.push(Warning::Unreadable {
                    what: format!("{file} (hồ sơ {profile})"),
                });
                continue;
            }
        };
        let Some(settings) = json
            .pointer("/extensions/settings")
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (id, s) in settings {
            if !is_chromium_id(id)
                || s.get("location").and_then(Value::as_i64) != Some(1)
                || s.get("was_installed_by_default").and_then(Value::as_bool) == Some(true)
                || s.get("was_installed_by_oem").and_then(Value::as_bool) == Some(true)
            {
                continue;
            }
            let manifest = s.get("manifest");
            let name = manifest
                .and_then(|m| m.get("name")?.as_str())
                .filter(|n| !n.trim().is_empty() && !n.starts_with("__MSG_"))
                .map(str::to_string);
            let url = manifest
                .and_then(|m| m.get("update_url")?.as_str())
                .and_then(|u| store_url(u, id));
            let e = by_id.entry(id.clone()).or_insert_with(|| Extension {
                profile: profile.to_string(),
                id: id.clone(),
                name: id.clone(),
                url: None,
            });
            if let Some(n) = name {
                e.name = n;
            }
            if e.url.is_none() {
                e.url = url;
            }
        }
    }
    found.extensions.extend(by_id.into_values());
}

/// Id tiện ích Chromium: 32 chữ `a`–`p`.
fn is_chromium_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| (b'a'..=b'p').contains(&c))
}

/// Link cửa hàng theo host chính xác của `update_url`; host khác = `None`.
fn store_url(update_url: &str, id: &str) -> Option<String> {
    let rest = update_url.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    match host.to_ascii_lowercase().as_str() {
        "clients2.google.com" => Some(format!("https://chromewebstore.google.com/detail/{id}")),
        "edge.microsoft.com" => Some(format!(
            "https://microsoftedge.microsoft.com/addons/detail/{id}"
        )),
        _ => None,
    }
}

fn firefox(sid: &Sid, b: &Browser, dir: &Path, found: &mut Found) {
    let ini =
        match plain_file(&dir.join("profiles.ini")).and_then(|p| std::fs::read_to_string(p).ok()) {
            Some(t) => t,
            None => {
                found.warnings.push(Warning::Unreadable {
                    what: "profiles.ini".into(),
                });
                return;
            }
        };
    let mut profiles = Vec::new();
    let mut all_inside = true;
    for p in parse_profiles_ini(&ini) {
        match firefox_profile_dir(dir, &p) {
            Some((parts, pdir)) => profiles.push((p.name, parts, pdir)),
            None => {
                all_inside = false;
                found
                    .warnings
                    .push(Warning::FirefoxProfileOutside { name: p.name });
            }
        }
    }
    for (name, _, pdir) in &profiles {
        read_firefox_extensions(pdir, name, found);
    }
    // Chỉ chép khi mọi hồ sơ trong profiles.ini đều nằm trong thư mục chuẩn: chép profiles.ini nguyên vẹn mà thiếu
    // hồ sơ nó trỏ tới thì Firefox mới có thể chọn sai hồ sơ.
    if !all_inside || profiles.is_empty() {
        return;
    }
    let mut add = |rel: String| {
        if let Ok(path) = LogicalPath::new(PathRoot::Profile(sid.clone()), &rel) {
            found.files.push(FileTarget {
                path,
                is_dir: false,
                owner: Some(sid.clone()),
            });
        }
    };
    for f in FIREFOX_META {
        if plain_file(&dir.join(f)).is_some() {
            add(format!(r"{}\{f}", b.user_data));
        }
    }
    for (_, rel, pdir) in &profiles {
        for f in FIREFOX_FILES {
            if plain_file(&pdir.join(f)).is_some() {
                add(format!(r"{}\{}\{f}", b.user_data, rel.join(r"\")));
            }
        }
    }
}

struct IniProfile {
    name: String,
    path: String,
    relative: bool,
}

/// Mục `[Profile*]` của `profiles.ini`. Thiếu `Path` thì bỏ.
fn parse_profiles_ini(text: &str) -> Vec<IniProfile> {
    let mut out = Vec::new();
    let mut cur: Option<(Option<String>, Option<String>, bool)> = None;
    let flush = |cur: &mut Option<(Option<String>, Option<String>, bool)>,
                 out: &mut Vec<IniProfile>| {
        if let Some((name, Some(path), relative)) = cur.take() {
            out.push(IniProfile {
                name: name.unwrap_or_else(|| path.clone()),
                path,
                relative,
            });
        }
    };
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut cur, &mut out);
            if line[1..line.len() - 1].starts_with("Profile") {
                cur = Some((None, None, false));
            }
        } else if let (Some(c), Some((k, v))) = (cur.as_mut(), line.split_once('=')) {
            match k.trim() {
                "Name" => c.0 = Some(v.trim().to_string()),
                "Path" => c.1 = Some(v.trim().to_string()),
                "IsRelative" => c.2 = v.trim() == "1",
                _ => {}
            }
        }
    }
    flush(&mut cur, &mut out);
    out
}

/// Thư mục hồ sơ Firefox nếu nằm hẳn trong `dir`: `IsRelative=1`, chỉ thành phần thường (không gốc, ổ, UNC, `.`,
/// `..`, `:`), mọi cấp không phải liên kết. Trả (thành phần, đường dẫn đọc).
fn firefox_profile_dir(dir: &Path, p: &IniProfile) -> Option<(Vec<String>, PathBuf)> {
    let parts = profile_parts(p)?;
    let pdir = plain_dir_under(dir, &parts.join(r"\"))?;
    Some((parts, pdir))
}

fn profile_parts(p: &IniProfile) -> Option<Vec<String>> {
    if !p.relative || p.path.starts_with(['/', '\\']) || p.path.contains(':') {
        return None;
    }
    let parts: Vec<String> = p.path.split(['/', '\\']).map(str::to_string).collect();
    let ok = parts.iter().all(|s| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && !s.ends_with(['.', ' '])
            && Path::new(s).components().count() == 1
            && matches!(Path::new(s).components().next(), Some(Component::Normal(_)))
    });
    ok.then_some(parts)
}

/// Tiện ích tự cài trong `extensions.json` (chỉ đọc). Link AMO theo GUID chưa xác nhận: `url = None`.
fn read_firefox_extensions(pdir: &Path, profile: &str, found: &mut Found) {
    let path = pdir.join("extensions.json");
    if !path.exists() {
        return;
    }
    let json = match plain_file(&path).ok_or(()).and_then(|p| read_json(&p)) {
        Ok(v) => v,
        Err(()) => {
            found.warnings.push(Warning::Unreadable {
                what: format!("extensions.json (hồ sơ {profile})"),
            });
            return;
        }
    };
    let Some(addons) = json.get("addons").and_then(Value::as_array) else {
        return;
    };
    for a in addons {
        if a.get("type").and_then(Value::as_str) != Some("extension")
            || a.get("location").and_then(Value::as_str) != Some("app-profile")
        {
            continue;
        }
        let Some(id) = a
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let name = a
            .pointer("/defaultLocale/name")
            .and_then(Value::as_str)
            .filter(|n| !n.trim().is_empty())
            .unwrap_or(id);
        found.extensions.push(Extension {
            profile: profile.to_string(),
            id: id.to_string(),
            name: name.to_string(),
            url: None,
        });
    }
}

fn read_json(path: &Path) -> Result<Value, ()> {
    let text = std::fs::read(path).map_err(|_| ())?;
    serde_json::from_slice(&text).map_err(|_| ())
}

/// `base\rel` nếu mọi cấp từ `base` xuống là thư mục thật (không liên kết, không junction).
fn plain_dir_under(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = base.to_path_buf();
    for part in rel.split('\\') {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if !meta.is_dir() || is_link(&meta) {
            return None;
        }
    }
    Some(cur)
}

/// `path` nếu là file thường (không liên kết).
fn plain_file(path: &Path) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    (meta.is_file() && !is_link(&meta)).then(|| path.to_path_buf())
}

fn is_link(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_url_uses_exact_host() {
        let id = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
        assert_eq!(
            store_url("https://clients2.google.com/service/update2/crx", id).as_deref(),
            Some("https://chromewebstore.google.com/detail/cjpalhdlnbpafiamejdnhcphjbkeiagm")
        );
        assert!(
            store_url(
                "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
                id
            )
            .is_some()
        );
        for u in [
            "https://clients2.google.com.evil.example/crx",
            "https://evil.example/clients2.google.com/crx",
            "http://clients2.google.com/service/update2/crx",
            "https://extension-updates.opera.com/api/omaha/update/",
            "",
        ] {
            assert_eq!(store_url(u, id), None, "{u}");
        }
    }

    #[test]
    fn chromium_ids_are_checked() {
        assert!(is_chromium_id("cjpalhdlnbpafiamejdnhcphjbkeiagm"));
        assert!(!is_chromium_id("cjpalhdlnbpafiamejdnhcphjbkeiagz"));
        assert!(!is_chromium_id("../../x"));
        assert!(!is_chromium_id(""));
    }

    #[test]
    fn profile_paths_must_stay_inside() {
        let p = |path: &str, relative: bool| IniProfile {
            name: "x".into(),
            path: path.into(),
            relative,
        };
        assert!(profile_parts(&p("Profiles/abc.default-release", true)).is_some());
        assert!(profile_parts(&p(r"Profiles\abc.default", true)).is_some());
        for (path, rel) in [
            ("Profiles/abc", false),
            ("../x", true),
            ("Profiles/../../x", true),
            ("/abs", true),
            (r"\\server\share", true),
            (r"C:\x", true),
            ("C:x", true),
            ("Profiles//x", true),
            ("Profiles/./x", true),
            ("Profiles/x.", true),
            ("", true),
        ] {
            assert!(profile_parts(&p(path, rel)).is_none(), "{path}");
        }
    }

    #[test]
    fn profiles_ini_is_parsed() {
        let ini = "[Install4F96D1932A9F858E]\nDefault=Profiles/abc.default-release\n\n\
                   [Profile1]\nName=default\nIsRelative=1\nPath=Profiles/xyz.default\n\n\
                   [Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n\n\
                   [General]\nStartWithLastProfile=1\nVersion=2\n";
        let p = parse_profiles_ini(ini);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "default");
        assert_eq!(p[1].path, "Profiles/abc.default-release");
        assert!(p.iter().all(|p| p.relative));
    }
}
