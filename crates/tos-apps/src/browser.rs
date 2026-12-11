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
    "cookies.sqlite-shm",
    // Tương đương Web Data: dữ liệu tự điền.
    "formhistory.sqlite",
    "formhistory.sqlite-wal",
    "formhistory.sqlite-shm",
    "cert9.db",
    // Token Firefox Account.
    "signedInUser.json",
    // Phiên đang mở, có cookie phiên.
    "sessionstore.jsonlz4",
    "sessionstore-backups",
    // Dữ liệu trang web và tiện ích (localStorage, IndexedDB): có thể chứa token.
    "storage",
    "browser-extension-data",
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
    "places.sqlite-journal",
    "favicons.sqlite",
    "favicons.sqlite-wal",
    "favicons.sqlite-journal",
    "prefs.js",
    "xulstore.json",
    "search.json.mozlz4",
    "containers.json",
    "handlers.json",
    // Danh sách tiện ích đã cài, đi cùng thư mục `extensions` (file .xpi đã ký, không gắn máy).
    "extensions.json",
];

/// Thư mục chép nguyên của một hồ sơ Firefox: file tiện ích (.xpi) và bản sao lưu dấu trang tự động.
/// Không chứa dữ liệu của tiện ích (nằm trong `storage`, `browser-extension-data`: không chép).
pub const FIREFOX_DIRS: &[&str] = &["extensions", "bookmarkbackups"];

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
    /// `profiles.ini`/`installs.ini` có mục không kiểm được (hồ sơ ngoài thư mục chuẩn, đường dẫn tuyệt đối, `..`,
    /// liên kết, thiếu `Path`, hồ sơ mặc định của bản cài không thuộc các hồ sơ đã kiểm): không chép hồ sơ Firefox nào.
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
/// Trình duyệt không có thư mục dữ liệu thì không có trong kết quả; có mà không đọc được (từ chối truy cập, liên kết)
/// thì có, kèm cảnh báo.
pub fn scan_user(sid: &Sid, root: &Path) -> Vec<Found> {
    let mut out = Vec::new();
    for b in BROWSERS {
        let mut found = Found {
            rule: b.rule,
            label: b.label,
            files: Vec::new(),
            extensions: Vec::new(),
            warnings: Vec::new(),
        };
        match probe_dir_under(root, b.user_data) {
            Probe::Missing => continue,
            Probe::Bad => found.warnings.push(Warning::Unreadable {
                what: "thư mục dữ liệu".into(),
            }),
            Probe::Found(dir) => match b.engine {
                Engine::Chromium => chromium(b, &dir, &mut found),
                Engine::Firefox => firefox(sid, b, &dir, &mut found),
            },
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
        let pdir = match probe_dir_under(dir, &p) {
            Probe::Found(d) => d,
            Probe::Missing => continue,
            Probe::Bad => {
                found.warnings.push(Warning::Unreadable {
                    what: format!("hồ sơ {p}"),
                });
                continue;
            }
        };
        match probe(&pdir.join("Preferences"), false) {
            Probe::Found(_) => {}
            // Không có Preferences: không phải hồ sơ.
            Probe::Missing => continue,
            Probe::Bad => {
                found.warnings.push(Warning::Unreadable {
                    what: format!("Preferences (hồ sơ {p})"),
                });
                continue;
            }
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
        let json = match probe(&pdir.join(file), false) {
            Probe::Missing => continue,
            Probe::Found(p) => read_json(&p),
            Probe::Bad => Err(()),
        };
        let Ok(json) = json else {
            found.warnings.push(Warning::Unreadable {
                what: format!("{file} (hồ sơ {profile})"),
            });
            continue;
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
    let ini = match probe(&dir.join("profiles.ini"), false) {
        Probe::Found(p) => std::fs::read_to_string(p).ok(),
        _ => None,
    };
    let Some(ini) = ini else {
        found.warnings.push(Warning::Unreadable {
            what: "profiles.ini".into(),
        });
        return;
    };
    let ini = parse_ini(&ini);
    let mut profiles = Vec::new();
    let mut all_inside = true;
    for p in ini_profiles(&ini) {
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
    // Hồ sơ mặc định của từng bản cài (`[Install*]` trong profiles.ini, mọi mục của installs.ini) phải là một hồ sơ đã
    // kiểm; installs.ini có mà không đọc được thì không chép.
    let known: Vec<String> = profiles
        .iter()
        .map(|(_, parts, _)| parts.join(r"\").to_lowercase())
        .collect();
    let mut defaults: Vec<String> = install_defaults(&ini, Some("Install"));
    let installs = match probe(&dir.join("installs.ini"), false) {
        Probe::Missing => Some(String::new()),
        Probe::Found(p) => std::fs::read_to_string(p).ok(),
        Probe::Bad => None,
    };
    match installs {
        Some(t) => defaults.extend(install_defaults(&parse_ini(&t), None)),
        // Có mà không đọc được (từ chối truy cập, liên kết, lỗi đọc): không chép, báo ngay ở nhánh lỗi.
        None => {
            all_inside = false;
            found.warnings.push(Warning::Unreadable {
                what: "installs.ini".into(),
            });
        }
    }
    for d in defaults {
        if !known.contains(&d.replace('/', r"\").to_lowercase()) {
            all_inside = false;
            found.warnings.push(Warning::FirefoxProfileOutside {
                name: "mặc định của bản cài".into(),
            });
            break;
        }
    }
    // Chỉ chép khi mọi mục của profiles.ini/installs.ini đều kiểm được: chép metadata nguyên vẹn mà thiếu hồ sơ nó trỏ
    // tới thì Firefox mới có thể chọn sai hồ sơ.
    if !all_inside || profiles.is_empty() {
        return;
    }
    let sid_root = PathRoot::Profile(sid.clone());
    let add = |found: &mut Found, rel: String, is_dir: bool| {
        if let Ok(path) = LogicalPath::new(sid_root.clone(), &rel) {
            found.files.push(FileTarget {
                path,
                is_dir,
                owner: Some(sid.clone()),
            });
        }
    };
    for f in FIREFOX_META {
        if let Probe::Found(_) = probe(&dir.join(f), false) {
            add(found, format!(r"{}\{f}", b.user_data), false);
        }
    }
    for (name, rel, pdir) in &profiles {
        let base = format!(r"{}\{}", b.user_data, rel.join(r"\"));
        for (entry, is_dir) in FIREFOX_FILES
            .iter()
            .map(|f| (*f, false))
            .chain(FIREFOX_DIRS.iter().map(|d| (*d, true)))
        {
            // Thư mục là liên kết/junction thì bỏ; bên trong, bộ chép (tos-win walk) không đi theo liên kết.
            match probe(&pdir.join(entry), is_dir) {
                Probe::Found(_) => add(found, format!(r"{base}\{entry}"), is_dir),
                Probe::Missing => {}
                Probe::Bad => found.warnings.push(Warning::Unreadable {
                    what: format!("{entry} (hồ sơ {name})"),
                }),
            }
        }
    }
}

struct IniProfile {
    name: String,
    /// `None` = mục thiếu `Path`.
    path: Option<String>,
    relative: bool,
}

type Ini = Vec<(String, Vec<(String, String)>)>;

/// INI đơn giản: các mục và cặp `khóa=giá trị` (cắt khoảng trắng); dòng ngoài mục bỏ qua.
fn parse_ini(text: &str) -> Ini {
    let mut out: Ini = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            out.push((line[1..line.len() - 1].to_string(), Vec::new()));
        } else if let (Some((_, kv)), Some((k, v))) = (out.last_mut(), line.split_once('=')) {
            kv.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn ini_get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Mục `[Profile*]` của `profiles.ini`.
fn ini_profiles(ini: &Ini) -> Vec<IniProfile> {
    ini.iter()
        .filter(|(sec, _)| sec.starts_with("Profile"))
        .map(|(sec, kv)| IniProfile {
            name: ini_get(kv, "Name")
                .filter(|n| !n.is_empty())
                .unwrap_or(sec)
                .to_string(),
            path: ini_get(kv, "Path").map(str::to_string),
            relative: ini_get(kv, "IsRelative") == Some("1"),
        })
        .collect()
}

/// Giá trị `Default` của các mục (chỉ mục bắt đầu bằng `prefix` nếu có).
fn install_defaults(ini: &Ini, prefix: Option<&str>) -> Vec<String> {
    ini.iter()
        .filter(|(sec, _)| prefix.is_none_or(|p| sec.starts_with(p)))
        .filter_map(|(_, kv)| ini_get(kv, "Default").map(str::to_string))
        .collect()
}

/// Thư mục hồ sơ Firefox nếu nằm hẳn trong `dir`: `IsRelative=1`, chỉ thành phần thường (không gốc, ổ, UNC, `.`,
/// `..`, `:`), mọi cấp không phải liên kết. Trả (thành phần, đường dẫn đọc).
fn firefox_profile_dir(dir: &Path, p: &IniProfile) -> Option<(Vec<String>, PathBuf)> {
    let parts = profile_parts(p)?;
    match probe_dir_under(dir, &parts.join(r"\")) {
        Probe::Found(pdir) => Some((parts, pdir)),
        _ => None,
    }
}

fn profile_parts(p: &IniProfile) -> Option<Vec<String>> {
    let path = p.path.as_deref()?;
    if !p.relative || path.starts_with(['/', '\\']) || path.contains(':') {
        return None;
    }
    let parts: Vec<String> = path.split(['/', '\\']).map(str::to_string).collect();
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
    let json = match probe(&pdir.join("extensions.json"), false) {
        Probe::Missing => return,
        Probe::Found(p) => read_json(&p),
        Probe::Bad => Err(()),
    };
    let Ok(json) = json else {
        found.warnings.push(Warning::Unreadable {
            what: format!("extensions.json (hồ sơ {profile})"),
        });
        return;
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

/// Kết quả xem một mục trên đĩa (dùng chung với [`crate::outlook`]): có (đúng loại, không liên kết), không có, hoặc có mà không dùng được (sai loại,
/// liên kết/junction, lỗi đọc như từ chối truy cập).
pub(crate) enum Probe {
    Found(PathBuf),
    Missing,
    Bad,
}

/// Mọi reparse point đều là `Bad`, kể cả file giữ chỗ của OneDrive hay file dedup: cố ý, đã duyệt (lead chính,
/// #124). Chỉ sinh cảnh báo, không mất an toàn. Đừng nới thành "chỉ symlink/junction" mà không có ADR.
pub(crate) fn probe(path: &Path, want_dir: bool) -> Probe {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Probe::Missing,
        Err(_) => Probe::Bad,
        Ok(m) if is_link(&m) => Probe::Bad,
        Ok(m) if (want_dir && m.is_dir()) || (!want_dir && m.is_file()) => {
            Probe::Found(path.to_path_buf())
        }
        Ok(_) => Probe::Bad,
    }
}

/// `base\rel` nếu mọi cấp từ `base` xuống là thư mục thật; cấp đầu tiên không có/không dùng được quyết định kết quả.
pub(crate) fn probe_dir_under(base: &Path, rel: &str) -> Probe {
    let mut cur = base.to_path_buf();
    for part in rel.split('\\') {
        cur.push(part);
        if let p @ (Probe::Missing | Probe::Bad) = probe(&cur, true) {
            return p;
        }
    }
    Probe::Found(cur)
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
            path: Some(path.into()),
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
        let no_path = IniProfile {
            name: "x".into(),
            path: None,
            relative: true,
        };
        assert!(profile_parts(&no_path).is_none());
    }

    #[test]
    fn profiles_ini_is_parsed() {
        let ini = "[Install4F96D1932A9F858E]\nDefault=Profiles/abc.default-release\n\n\
                   [Profile1]\nName=default\nIsRelative=1\nPath=Profiles/xyz.default\n\n\
                   [Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n\n\
                   [General]\nStartWithLastProfile=1\nVersion=2\n";
        let parsed = parse_ini(ini);
        let p = ini_profiles(&parsed);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "default");
        assert_eq!(p[1].path.as_deref(), Some("Profiles/abc.default-release"));
        assert!(p.iter().all(|p| p.relative));
        assert_eq!(
            install_defaults(&parsed, Some("Install")),
            ["Profiles/abc.default-release"]
        );
        // Mục Profile thiếu Path vẫn có mặt (để bị từ chối), tên lấy theo mục khi thiếu Name.
        let p = ini_profiles(&parse_ini("[Profile0]\nIsRelative=1\n"));
        assert_eq!(
            (p[0].name.as_str(), p[0].path.as_deref()),
            ("Profile0", None)
        );
    }
}
