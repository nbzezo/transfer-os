//! P4-8: trình duyệt. Chính sách "không bao giờ chép bí mật" cho cả quy tắc lẫn module, đọc hồ sơ và tiện ích.

// File test tích hợp: được gọi `Command::new` (clippy.toml `disallowed-methods`).
#![allow(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};

use tos_apps::browser::{
    self, BROWSERS, CHROMIUM_FILES, Engine, Extension, FIREFOX_DIRS, FIREFOX_FILES, FIREFOX_META,
    Found, NEVER_COPY, Warning, is_never_copied, manual_tasks, scan_user,
};
use tos_apps::rules::RuleSet;
use tos_model::{PathRoot, Sid};

const SID: &str = "S-1-5-21-1-2-3-1001";

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tos-browser-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Nối đường dẫn tương đối kiểu Windows (`\` ngăn cách) vào `base` theo từng thành phần, để cây thư mục
/// giống nhau trên mọi nền tảng (trên Linux `Path::join` coi cả chuỗi có `\` là một tên).
fn at(base: &Path, rel: &str) -> PathBuf {
    rel.split('\\')
        .fold(base.to_path_buf(), |p, part| p.join(part))
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps")
}

fn sid() -> Sid {
    Sid(SID.into())
}

/// Đường dẫn tương đối (trong hồ sơ user) của các mục module trả về; thư mục có `\` ở cuối.
fn rels(f: &Found) -> Vec<String> {
    f.files
        .iter()
        .map(|t| {
            assert_eq!(t.path.root, PathRoot::Profile(sid()));
            assert_eq!(t.owner, Some(sid()));
            // Không thành phần nào của đường dẫn là tên bí mật.
            for part in t.path.rel.split('\\') {
                assert!(!is_never_copied(part), "{}", t.path.rel);
            }
            if t.is_dir {
                format!("{}\\", t.path.rel)
            } else {
                t.path.rel.clone()
            }
        })
        .collect()
}

fn last(rel: &str) -> &str {
    rel.rsplit('\\').next().unwrap()
}

/// Mọi file bí mật thường gặp, đặt vào một hồ sơ để chắc chúng không bị trả về.
fn plant_secrets(dir: &Path) {
    for n in NEVER_COPY {
        if [
            "Network",
            "sessionstore-backups",
            "storage",
            "browser-extension-data",
        ]
        .contains(n)
        {
            write(&dir.join(n).join("Cookies"), "secret");
        } else {
            write(&dir.join(n), "secret");
        }
    }
}

#[test]
fn allow_lists_never_include_secrets() {
    for f in CHROMIUM_FILES
        .iter()
        .chain(FIREFOX_FILES)
        .chain(FIREFOX_META)
        .chain(FIREFOX_DIRS)
    {
        assert!(!is_never_copied(f), "{f}");
    }
    // Các file lead chính nêu tên phải nằm trong danh sách cấm (so không phân biệt hoa thường).
    for f in [
        // Chromium
        "Login Data",
        "Cookies",
        "Web Data",
        "Local State",
        // Firefox
        "key4.db",
        "logins.json",
        "logins-backup.json",
        "cookies.sqlite",
        "cookies.sqlite-wal",
        "cookies.sqlite-shm",
        "cert9.db",
        "formhistory.sqlite",
        "signedInUser.json",
        "sessionstore.jsonlz4",
        "sessionstore-backups",
        "login data",
        "KEY4.DB",
    ] {
        assert!(is_never_copied(f), "{f}");
    }
}

#[test]
fn browser_rules_copy_only_allowed_files() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    for b in BROWSERS {
        let rule = set
            .by_name(b.rule)
            .unwrap_or_else(|| panic!("thiếu quy tắc {}", b.rule));
        assert_eq!(rule.source, "tos", "{}", b.rule);
        assert!(rule.exclude.is_empty(), "{}", b.rule);
        // Lời nhắc mật khẩu luôn có.
        assert!(!rule.post.is_empty(), "{}", b.rule);
        for f in &rule.files {
            assert!(!f.ends_with('\\'), "{}: chép cả thư mục {f}", b.rule);
            let name = last(f);
            assert!(!is_never_copied(name), "{}: {f}", b.rule);
            match b.engine {
                Engine::Chromium => {
                    assert!(CHROMIUM_FILES.contains(&name), "{}: {f}", b.rule);
                }
                Engine::Firefox => panic!("{}: file Firefox do module giải: {f}", b.rule),
            }
        }
        // Mỗi file Chromium cho phép đều có, đúng một lần.
        if b.engine == Engine::Chromium {
            let mut names: Vec<&str> = rule.files.iter().map(|f| last(f)).collect();
            names.sort();
            let mut want = CHROMIUM_FILES.to_vec();
            want.sort();
            assert_eq!(names, want, "{}", b.rule);
        }
    }
}

const ID_A: &str = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
const ID_B: &str = "nngceckbapebfimnlniiiahkandclblb";
const ID_C: &str = "aapbdbdomjkkjkaonfhkkikfgjllcleb";
const ID_D: &str = "ghbmnnjooekpmoecnnnilnnbdlolhkhi";
const ID_E: &str = "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm";

fn chrome_prefs(name: &str, settings: &str) -> String {
    format!(r#"{{"profile":{{"name":"{name}"}},"extensions":{{"settings":{{{settings}}}}}}}"#)
}

fn ext(location: i64, name: &str, update_url: &str, extra: &str) -> String {
    format!(
        r#"{{"location":{location}{extra},"manifest":{{"name":"{name}","update_url":"{update_url}"}}}}"#
    )
}

const GOOGLE: &str = "https://clients2.google.com/service/update2/crx";

#[test]
fn chromium_lists_store_extensions_and_other_profiles_copies_nothing_itself() {
    let t = Tmp::new("chromium");
    let ud = at(&t.0, r"AppData\Local\Google\Chrome\User Data");
    let def = ud.join("Default");
    let settings = [
        format!(r#""{ID_A}":{}"#, ext(1, "uBlock Origin", GOOGLE, "")),
        // Thành phần, cài sẵn, cài bởi OEM: bỏ.
        format!(r#""{ID_B}":{}"#, ext(5, "Component", GOOGLE, "")),
        format!(
            r#""{ID_C}":{}"#,
            ext(
                1,
                "Preinstalled",
                GOOGLE,
                r#","was_installed_by_default":true"#
            )
        ),
        format!(
            r#""{ID_D}":{}"#,
            ext(1, "OEM", GOOGLE, r#","was_installed_by_oem":true"#)
        ),
        // Id không hợp lệ: bỏ.
        format!(r#""../evil":{}"#, ext(1, "Evil", GOOGLE, "")),
    ]
    .join(",");
    // File bí mật trước; Secure Preferences (cũng trong danh sách cấm) ghi lại ngay dưới với nội dung thật.
    plant_secrets(&def);
    write(&def.join("Preferences"), &chrome_prefs("An", &settings));
    // Secure Preferences: tên dạng __MSG_ ở Preferences được thay bằng id; mục chỉ có ở đây vẫn được lấy.
    write(
        &def.join("Secure Preferences"),
        &format!(
            r#"{{"extensions":{{"settings":{{"{ID_E}":{}}}}}}}"#,
            ext(1, "__MSG_appName__", "https://evil.example/crx", "")
        ),
    );
    write(&def.join("Bookmarks"), "{}");
    let p1 = ud.join("Profile 1");
    write(
        &p1.join("Preferences"),
        &chrome_prefs(
            "Công việc",
            &format!(r#""{ID_A}":{}"#, ext(1, "uBlock Origin", GOOGLE, "")),
        ),
    );
    // Không phải hồ sơ: bỏ.
    write(&ud.join("Guest Profile").join("Preferences"), "{}");
    write(&ud.join("Profile 2").join("Bookmarks"), "{}");

    let found = scan_user(&sid(), &t.0);
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!(f.rule, "Google Chrome");
    assert!(
        f.files.is_empty(),
        "Chromium chép qua quy tắc, không qua module"
    );
    assert_eq!(
        f.extensions,
        [
            Extension {
                profile: "An".into(),
                id: ID_A.into(),
                name: "uBlock Origin".into(),
                url: Some(format!("https://chromewebstore.google.com/detail/{ID_A}")),
            },
            Extension {
                profile: "An".into(),
                id: ID_E.into(),
                name: ID_E.into(),
                url: None,
            },
            Extension {
                profile: "Công việc".into(),
                id: ID_A.into(),
                name: "uBlock Origin".into(),
                url: Some(format!("https://chromewebstore.google.com/detail/{ID_A}")),
            },
        ]
    );
    assert_eq!(
        f.warnings,
        [Warning::OtherProfile {
            dir: "Profile 1".into(),
            name: "Công việc".into()
        }]
    );

    let tasks = manual_tasks(&found);
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].title, "Cài lại tiện ích Chrome");
    assert!(tasks[0].detail.contains(&format!(
        "uBlock Origin (hồ sơ An): https://chromewebstore.google.com/detail/{ID_A}"
    )));
    assert!(tasks[0].detail.contains("tìm theo tên"));
    assert!(tasks[1].detail.contains("Công việc"));
    assert!(tasks.iter().all(|t| t.app.is_none()));
    // Việc làm tay không mang đường dẫn máy nguồn.
    let root = t.0.to_string_lossy().to_string();
    assert!(tasks.iter().all(|t| !t.detail.contains(&root)));
}

#[test]
fn opera_profile_is_the_data_dir_and_edge_links_to_edge_store() {
    let t = Tmp::new("opera-edge");
    write(
        &at(
            &t.0,
            r"AppData\Roaming\Opera Software\Opera Stable\Preferences",
        ),
        &chrome_prefs(
            "x",
            &format!(
                r#""{ID_A}":{}"#,
                ext(
                    1,
                    "Opera Ad",
                    "https://extension-updates.opera.com/api/omaha/update/",
                    ""
                )
            ),
        ),
    );
    write(
        &at(
            &t.0,
            r"AppData\Local\Microsoft\Edge\User Data\Default\Preferences",
        ),
        &chrome_prefs(
            "Hồ sơ 1",
            &format!(
                r#""{ID_B}":{}"#,
                ext(
                    1,
                    "Edge Ext",
                    "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
                    ""
                )
            ),
        ),
    );
    let found = scan_user(&sid(), &t.0);
    let by = |rule: &str| found.iter().find(|f| f.rule == rule).unwrap();
    let opera = by("Opera");
    assert_eq!(opera.extensions.len(), 1);
    assert_eq!(opera.extensions[0].url, None);
    assert!(opera.warnings.is_empty());
    let edge = by("Microsoft Edge");
    assert_eq!(
        edge.extensions[0].url.as_deref(),
        Some(format!("https://microsoftedge.microsoft.com/addons/detail/{ID_B}").as_str())
    );
}

const FF: &str = r"AppData\Roaming\Mozilla\Firefox";

fn firefox_tree(root: &Path, ini: &str) -> PathBuf {
    let ff = at(root, FF);
    write(&ff.join("profiles.ini"), ini);
    write(
        &ff.join("installs.ini"),
        "[308046B0AF4A39CB]\nDefault=Profiles/abc.default-release\n",
    );
    ff
}

fn firefox_profile(dir: &Path) {
    for f in FIREFOX_FILES {
        write(&dir.join(f), "data");
    }
    write(&at(dir, r"extensions\uBlock0@raymondhill.net.xpi"), "xpi");
    write(
        &at(dir, r"bookmarkbackups\bookmarks-2026-12-01.jsonlz4"),
        "b",
    );
    plant_secrets(dir);
    write(
        &dir.join("extensions.json"),
        r#"{"addons":[
            {"id":"uBlock0@raymondhill.net","type":"extension","location":"app-profile","defaultLocale":{"name":"uBlock Origin"}},
            {"id":"formautofill@mozilla.org","type":"extension","location":"app-system-defaults","defaultLocale":{"name":"Form Autofill"}},
            {"id":"theme@x","type":"theme","location":"app-profile","defaultLocale":{"name":"Theme"}},
            {"id":"noname@x","type":"extension","location":"app-profile"}
        ]}"#,
    );
}

const TWO_PROFILES: &str = "[Profile1]\nName=default\nIsRelative=1\nPath=Profiles/xyz.default\n\n\
    [Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n\n\
    [General]\nStartWithLastProfile=1\nVersion=2\n";

#[test]
fn firefox_copies_allowed_files_of_every_profile_and_never_secrets() {
    let t = Tmp::new("firefox");
    let ff = firefox_tree(&t.0, TWO_PROFILES);
    firefox_profile(&at(&ff, r"Profiles\abc.default-release"));
    firefox_profile(&at(&ff, r"Profiles\xyz.default"));
    // Thư mục khác trong Firefox không phải hồ sơ: không chép.
    write(&at(&ff, r"Crash Reports\x.dmp"), "x");

    let found = scan_user(&sid(), &t.0);
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!(f.rule, "Mozilla Firefox");
    assert!(f.warnings.is_empty(), "{:?}", f.warnings);
    let mut got = rels(f);
    got.sort();
    let mut want = vec![format!(r"{FF}\profiles.ini"), format!(r"{FF}\installs.ini")];
    for p in ["abc.default-release", "xyz.default"] {
        for file in FIREFOX_FILES {
            want.push(format!(r"{FF}\Profiles\{p}\{file}"));
        }
        for d in FIREFOX_DIRS {
            want.push(format!(r"{FF}\Profiles\{p}\{d}\"));
        }
    }
    want.sort();
    assert_eq!(got, want);
    for r in &got {
        assert!(!is_never_copied(last(r)), "{r}");
    }
    // Journal rollback đi cùng CSDL (kiểm độc lập với FIREFOX_FILES).
    for f in [
        "places.sqlite",
        "places.sqlite-wal",
        "places.sqlite-journal",
        "favicons.sqlite",
        "favicons.sqlite-wal",
        "favicons.sqlite-journal",
        "extensions.json",
    ] {
        assert!(
            got.contains(&format!(r"{FF}\Profiles\abc.default-release\{f}")),
            "{f}"
        );
    }
    let names: Vec<(&str, &str, Option<&str>)> = f
        .extensions
        .iter()
        .map(|e| (e.profile.as_str(), e.name.as_str(), e.url.as_deref()))
        .collect();
    assert_eq!(
        names,
        [
            ("default", "uBlock Origin", None),
            ("default", "noname@x", None),
            ("default-release", "uBlock Origin", None),
            ("default-release", "noname@x", None),
        ]
    );
}

#[test]
fn firefox_profile_outside_blocks_all_firefox_files() {
    let t = Tmp::new("firefox-outside");
    let ini = "[Profile0]\nName=main\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n\n\
               [Profile1]\nName=khac\nIsRelative=0\nPath=D:\\Firefox\\khac\n\n\
               [Profile2]\nName=leo\nIsRelative=1\nPath=../../leo\n";
    let ff = firefox_tree(&t.0, ini);
    firefox_profile(&at(&ff, r"Profiles\abc.default-release"));
    let found = scan_user(&sid(), &t.0);
    let f = &found[0];
    assert!(f.files.is_empty(), "{:?}", rels(f));
    assert_eq!(
        f.warnings,
        [
            Warning::FirefoxProfileOutside {
                name: "khac".into()
            },
            Warning::FirefoxProfileOutside { name: "leo".into() },
        ]
    );
    // Tiện ích của hồ sơ hợp lệ vẫn được báo.
    assert_eq!(f.extensions.len(), 2);
    let tasks = manual_tasks(&found);
    assert!(tasks.iter().any(|t| t.detail.contains("Firefox Sync")));
}

/// Mỗi ca: profiles.ini/installs.ini có một mục không kiểm được → không chép file Firefox nào, có cảnh báo.
#[test]
fn firefox_unverifiable_metadata_blocks_copy() {
    let good =
        "[Profile0]\nName=main\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n";
    let cases = [
        (
            "thiếu Path",
            format!("{good}\n[Profile1]\nName=hong\nIsRelative=1\n"),
            None,
            "hong",
        ),
        (
            "Install trỏ ra ngoài",
            format!("[InstallAAA]\nDefault=Profiles/khac.default\n\n{good}"),
            None,
            "mặc định của bản cài",
        ),
        (
            "installs.ini là thư mục (không đọc được)",
            good.to_string(),
            Some("THU_MUC"),
            "",
        ),
        (
            "installs.ini trỏ ra ngoài",
            good.to_string(),
            Some("[AAA]\nDefault=C:\\Firefox\\khac\n"),
            "mặc định của bản cài",
        ),
    ];
    for (case, ini, installs, name) in cases {
        let t = Tmp::new("ff-meta");
        let ff = firefox_tree(&t.0, &ini);
        match installs {
            Some("THU_MUC") => {
                std::fs::remove_file(ff.join("installs.ini")).unwrap();
                std::fs::create_dir(ff.join("installs.ini")).unwrap();
            }
            Some(text) => write(&ff.join("installs.ini"), text),
            None => {}
        }
        firefox_profile(&at(&ff, r"Profiles\abc.default-release"));
        let found = scan_user(&sid(), &t.0);
        let f = &found[0];
        assert!(f.files.is_empty(), "{case}: {:?}", rels(f));
        let want = if name.is_empty() {
            Warning::Unreadable {
                what: "installs.ini".into(),
            }
        } else {
            Warning::FirefoxProfileOutside { name: name.into() }
        };
        assert!(f.warnings.contains(&want), "{case}: {:?}", f.warnings);
    }
    // Đối chứng: cùng cây, metadata hợp lệ (Install trỏ đúng hồ sơ, khác hoa thường và dấu `/`) thì chép.
    let t = Tmp::new("ff-meta-ok");
    let ff = firefox_tree(
        &t.0,
        &format!("[InstallAAA]\nDefault=PROFILES/abc.default-release\n\n{good}"),
    );
    firefox_profile(&at(&ff, r"Profiles\abc.default-release"));
    let f = &scan_user(&sid(), &t.0)[0];
    assert!(f.warnings.is_empty(), "{:?}", f.warnings);
    assert!(!f.files.is_empty());
}

#[test]
fn firefox_wrong_kind_entry_is_reported_not_copied() {
    let t = Tmp::new("ff-kind");
    let ff = firefox_tree(&t.0, TWO_PROFILES);
    let abc = at(&ff, r"Profiles\abc.default-release");
    firefox_profile(&abc);
    firefox_profile(&at(&ff, r"Profiles\xyz.default"));
    // prefs.js là thư mục, bookmarkbackups là file: sai loại → không chép, báo; phần còn lại vẫn chép.
    std::fs::remove_file(abc.join("prefs.js")).unwrap();
    std::fs::create_dir(abc.join("prefs.js")).unwrap();
    std::fs::remove_dir_all(abc.join("bookmarkbackups")).unwrap();
    write(&abc.join("bookmarkbackups"), "x");
    let f = &scan_user(&sid(), &t.0)[0];
    let got = rels(f);
    assert!(
        !got.iter()
            .any(|r| r.ends_with(r"abc.default-release\prefs.js"))
    );
    assert!(
        !got.iter()
            .any(|r| r.contains(r"abc.default-release\bookmarkbackups"))
    );
    assert!(
        got.iter()
            .any(|r| r.ends_with(r"abc.default-release\places.sqlite"))
    );
    assert!(got.iter().any(|r| r.ends_with(r"xyz.default\prefs.js")));
    assert_eq!(
        f.warnings,
        [
            Warning::Unreadable {
                what: "prefs.js (hồ sơ default-release)".into()
            },
            Warning::Unreadable {
                what: "bookmarkbackups (hồ sơ default-release)".into()
            },
        ]
    );
}

#[test]
fn broken_files_warn_without_losing_the_rest() {
    let t = Tmp::new("broken");
    let ud = at(&t.0, r"AppData\Local\Vivaldi\User Data");
    write(&at(&ud, r"Default\Preferences"), "{ hỏng");
    write(
        &at(&ud, r"Profile 3\Preferences"),
        &chrome_prefs("Ba", &format!(r#""{ID_A}":{}"#, ext(1, "A", GOOGLE, ""))),
    );
    let ff = firefox_tree(&t.0, TWO_PROFILES);
    firefox_profile(&at(&ff, r"Profiles\abc.default-release"));
    firefox_profile(&at(&ff, r"Profiles\xyz.default"));
    write(&at(&ff, r"Profiles\xyz.default\extensions.json"), "[");

    let found = scan_user(&sid(), &t.0);
    let by = |rule: &str| found.iter().find(|f| f.rule == rule).unwrap();
    let v = by("Vivaldi");
    assert_eq!(v.extensions.len(), 1);
    assert!(v.warnings.contains(&Warning::Unreadable {
        what: "Preferences (hồ sơ Default)".into()
    }));
    let f = by("Mozilla Firefox");
    assert!(
        !f.files.is_empty(),
        "file hồ sơ vẫn chép dù extensions.json hỏng"
    );
    assert!(f.warnings.contains(&Warning::Unreadable {
        what: "extensions.json (hồ sơ default)".into()
    }));
    // Thiếu profiles.ini: không chép gì, báo.
    std::fs::remove_file(ff.join("profiles.ini")).unwrap();
    let f = scan_user(&sid(), &t.0)
        .into_iter()
        .find(|f| f.rule == "Mozilla Firefox")
        .unwrap();
    assert!(f.files.is_empty() && f.extensions.is_empty());
    assert_eq!(
        f.warnings,
        [Warning::Unreadable {
            what: "profiles.ini".into()
        }]
    );
}

#[test]
fn nothing_installed_finds_nothing() {
    let t = Tmp::new("empty");
    assert!(scan_user(&sid(), &t.0).is_empty());
    assert!(manual_tasks(&[]).is_empty());
    // Module chỉ đọc: cây không đổi.
    assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 0);
    let _ = browser::BROWSERS.len();
}

/// Junction (không cần quyền admin) trỏ ra ngoài: không đi theo.
#[cfg(windows)]
fn junction(link: &Path, target: &Path) {
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    let ok = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "mklink /J");
}

#[cfg(windows)]
#[test]
fn junctions_are_not_followed() {
    let t = Tmp::new("junction");
    let outside = Tmp::new("junction-outside");
    // Hồ sơ Firefox là junction ra ngoài: coi như ngoài thư mục chuẩn.
    let ff = firefox_tree(&t.0, TWO_PROFILES);
    firefox_profile(&at(&ff, r"Profiles\abc.default-release"));
    firefox_profile(&outside.0);
    junction(&at(&ff, r"Profiles\xyz.default"), &outside.0);
    // User Data của Chrome là junction: không đọc.
    let chrome_target = outside.0.join("chrome");
    write(
        &at(&chrome_target, r"Default\Preferences"),
        &chrome_prefs("x", &format!(r#""{ID_A}":{}"#, ext(1, "A", GOOGLE, ""))),
    );
    junction(
        &at(&t.0, r"AppData\Local\Google\Chrome\User Data"),
        &chrome_target,
    );

    let found = scan_user(&sid(), &t.0);
    // User Data là junction: không đọc, nhưng báo để người dùng biết dữ liệu Chrome chưa được chuyển.
    let chrome = found.iter().find(|f| f.rule == "Google Chrome").unwrap();
    assert!(chrome.extensions.is_empty() && chrome.files.is_empty());
    assert_eq!(
        chrome.warnings,
        [Warning::Unreadable {
            what: "thư mục dữ liệu".into()
        }]
    );
    let f = found.iter().find(|f| f.rule == "Mozilla Firefox").unwrap();
    assert!(f.files.is_empty());
    assert_eq!(
        f.warnings,
        [Warning::FirefoxProfileOutside {
            name: "default".into()
        }]
    );
    // Gỡ junction trước khi xóa cây (remove_dir_all không đi theo junction, nhưng gỡ rõ cho chắc).
    std::fs::remove_dir(at(&ff, r"Profiles\xyz.default")).unwrap();
    std::fs::remove_dir(at(&t.0, r"AppData\Local\Google\Chrome\User Data")).unwrap();
}
