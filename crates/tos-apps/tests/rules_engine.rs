//! Engine quy tắc (P4-3) qua API công khai: kiểm trường mới, khớp tên app, giải đường dẫn và khóa.

use std::collections::BTreeMap;

use tos_apps::AppRule;
use tos_apps::rules::{
    AppDataDirs, FileTarget, KnownFolders, RegTarget, RuleSet, SYSTEM_PROCESSES, glob_match,
};
use tos_model::{LogicalPath, PathRoot, RegHive, RegView, Sid, UserProfile};

const A: &str = "S-1-5-21-1-2-3-1001";
const B: &str = "S-1-5-21-1-2-3-1002";

fn sid(s: &str) -> Sid {
    Sid(s.into())
}

fn users() -> Vec<UserProfile> {
    [(A, "an"), (B, "bình")]
        .into_iter()
        .map(|(s, name)| UserProfile {
            sid: sid(s),
            account: format!(r"MAY\{name}"),
            profile_dir: format!(r"C:\Users\{name}"),
            is_domain: false,
        })
        .collect()
}

fn rule(name: &str, display_match: &[&str]) -> AppRule {
    AppRule {
        name: name.into(),
        category: "Utilities".into(),
        display_match: display_match.iter().map(|s| s.to_string()).collect(),
        always: false,
        winget_id: None,
        files: vec![r"%APPDATA%\App\".into()],
        exclude: vec![],
        registry: vec![],
        sensitive: false,
        stop_processes: vec![],
        notes: vec![],
        license: None,
        post: vec![],
        source: "tos".into(),
    }
}

fn path(root: PathRoot, rel: &str) -> LogicalPath {
    LogicalPath::new(root, rel).unwrap()
}

fn profile(s: &str) -> PathRoot {
    PathRoot::Profile(sid(s))
}

fn file(p: LogicalPath, is_dir: bool, owner: Option<&str>) -> FileTarget {
    FileTarget {
        path: p,
        is_dir,
        owner: owner.map(sid),
    }
}

// ---------- định dạng ----------

#[test]
fn old_json_without_new_fields_still_parses() {
    let json = r#"{"name":"X","category":"Other","display_match":["X*"],
        "files":["%APPDATA%\\X\\"],"source":"tos"}"#;
    let r: AppRule = serde_json::from_str(json).unwrap();
    r.validate().unwrap();
    assert!(r.exclude.is_empty() && r.stop_processes.is_empty() && r.post.is_empty());
    assert_eq!(r.license, None);
    // Ghi lại không sinh trường mới rỗng (file cũ giữ nguyên khi nhập lại).
    let out = serde_json::to_string(&r).unwrap();
    for f in ["exclude", "stop_processes", "license", "post"] {
        assert!(!out.contains(f), "{f}");
    }
}

#[test]
fn new_fields_parse_and_validate() {
    let json = r#"{"name":"Zalo","category":"Communication","display_match":["Zalo*"],
        "files":["%APPDATA%\\ZaloPC\\"],"exclude":["%APPDATA%\\ZaloPC\\logs\\"],
        "stop_processes":["Zalo.exe","ZaloCall.EXE"],
        "license":"Miễn phí.","post":["Đăng nhập lại Zalo bằng mã QR."],"source":"tos"}"#;
    let r: AppRule = serde_json::from_str(json).unwrap();
    r.validate().unwrap();
    assert_eq!(r.stop_processes.len(), 2);
    assert_eq!(r.post, ["Đăng nhập lại Zalo bằng mã QR."]);
}

#[test]
fn unknown_field_is_rejected() {
    let json = r#"{"name":"X","category":"Other","display_match":["X*"],
        "files":["%APPDATA%\\X\\"],"source":"tos","pre":["x"]}"#;
    assert!(serde_json::from_str::<AppRule>(json).is_err());
}

#[test]
fn guidance_only_rule_needs_post() {
    let json = r#"{"name":"X","category":"Other","display_match":["X*"],"source":"tos"}"#;
    let mut r: AppRule = serde_json::from_str(json).unwrap();
    assert_eq!(
        r.validate().unwrap_err(),
        "không có files, registry lẫn post"
    );
    // notes/license không đủ: phải nói người dùng làm gì.
    r.notes = vec!["Dữ liệu nằm trong token.".into()];
    r.license = Some("Cần đăng ký lại giấy phép.".into());
    assert!(r.validate().is_err());
    // post trắng không phải hướng dẫn.
    r.post = vec!["   ".into()];
    assert!(r.validate().is_err());
    r.post = vec!["Cắm token và cài lại Token Manager.".into()];
    r.validate().unwrap();
    let t = r.resolve(&[], None).unwrap();
    assert!(t.files.is_empty() && t.registry.is_empty());
    assert_eq!(t.post, ["Cắm token và cài lại Token Manager."]);
    assert_eq!(t.notes, ["Dữ liệu nằm trong token."]);
    assert_eq!(t.license.as_deref(), Some("Cần đăng ký lại giấy phép."));
}

#[test]
fn validate_rejects_each_new_constraint() {
    let long = "a".repeat(501);
    type Edit = Box<dyn Fn(&mut AppRule)>;
    let cases: Vec<(&str, Edit)> = vec![
        // stop_processes
        (
            "process without .exe",
            Box::new(|r| r.stop_processes = vec!["Zalo".into()]),
        ),
        (
            "bare .exe",
            Box::new(|r| r.stop_processes = vec![".exe".into()]),
        ),
        (
            "process with path",
            Box::new(|r| r.stop_processes = vec![r"C:\Zalo.exe".into()]),
        ),
        (
            "process with slash",
            Box::new(|r| r.stop_processes = vec!["a/Zalo.exe".into()]),
        ),
        (
            "process with *",
            Box::new(|r| r.stop_processes = vec!["Za*.exe".into()]),
        ),
        (
            "process with quote",
            Box::new(|r| r.stop_processes = vec!["\"Zalo.exe".into()]),
        ),
        (
            "empty process",
            Box::new(|r| r.stop_processes = vec![String::new()]),
        ),
        (
            "process > 64 chars",
            Box::new(|r| r.stop_processes = vec![format!("{}.exe", "a".repeat(61))]),
        ),
        (
            "9 processes",
            Box::new(|r| r.stop_processes = (0..9).map(|i| format!("p{i}.exe")).collect()),
        ),
        (
            "duplicate process",
            Box::new(|r| r.stop_processes = vec!["a.exe".into(), "A.EXE".into()]),
        ),
        // exclude
        (
            "exclude outside files",
            Box::new(|r| r.exclude = vec![r"%APPDATA%\Other\Cache\".into()]),
        ),
        (
            "exclude equal to files",
            Box::new(|r| r.exclude = vec![r"%APPDATA%\App\".into()]),
        ),
        (
            "exclude under a file entry",
            Box::new(|r| {
                r.files = vec![r"%APPDATA%\App\config.json".into()];
                r.exclude = vec![r"%APPDATA%\App\config.json\x".into()];
            }),
        ),
        (
            "exclude other root",
            Box::new(|r| r.exclude = vec![r"%PROGRAMDATA%\App\Cache\".into()]),
        ),
        (
            "exclude with ..",
            Box::new(|r| r.exclude = vec![r"%APPDATA%\App\..\..\x".into()]),
        ),
        (
            "exclude without var",
            Box::new(|r| r.exclude = vec![r"C:\x".into()]),
        ),
        (
            "exclude prefix but not component",
            Box::new(|r| r.exclude = vec![r"%APPDATA%\AppX\Cache".into()]),
        ),
        // notes/post/license
        (
            "note > 500 chars",
            Box::new(move |r| r.notes = vec![long.clone()]),
        ),
        (
            "9 notes",
            Box::new(|r| r.notes = (0..9).map(|i| format!("Câu {i}.")).collect()),
        ),
        ("blank post", Box::new(|r| r.post = vec!["  ".into()])),
        (
            "9 posts",
            Box::new(|r| r.post = (0..9).map(|i| format!("Việc {i}.")).collect()),
        ),
        (
            "post > 500 chars",
            Box::new(|r| r.post = vec!["ạ".repeat(501)]),
        ),
        (
            "blank license",
            Box::new(|r| r.license = Some(String::new())),
        ),
        (
            "license > 500 chars",
            Box::new(|r| r.license = Some("x".repeat(501))),
        ),
        (
            "control char in note",
            Box::new(|r| r.notes = vec!["a\u{7}b".into()]),
        ),
        // đường dẫn và khóa
        (
            "whole root dir",
            Box::new(|r| r.files = vec![r"%APPDATA%\".into()]),
        ),
        (
            "bare variable",
            Box::new(|r| r.files = vec!["%PROGRAMFILES%".into()]),
        ),
        (
            "device name",
            Box::new(|r| r.files = vec![r"%APPDATA%\App\CON".into()]),
        ),
        (
            "double backslash",
            Box::new(|r| r.files = vec![r"%APPDATA%\App\\x".into()]),
        ),
        (
            "forbidden char",
            Box::new(|r| r.files = vec![r"%APPDATA%\A|b".into()]),
        ),
        (
            "empty key segment",
            Box::new(|r| r.registry = vec![r"HKCU\Software\\X".into()]),
        ),
        (
            "bare wow6432node",
            Box::new(|r| r.registry = vec![r"HKLM\SOFTWARE\WOW6432Node".into()]),
        ),
        (
            "star-only pattern",
            Box::new(|r| r.display_match = vec!["**".into()]),
        ),
        (
            "blank pattern",
            Box::new(|r| r.display_match = vec!["Zalo*".into(), " ".into()]),
        ),
    ];
    for (why, f) in cases {
        let mut r = rule("App", &["App*"]);
        f(&mut r);
        assert!(r.validate().is_err(), "{why}");
        assert!(r.resolve(&users(), None).is_err(), "{why}");
    }
}

#[test]
fn system_processes_are_never_stopped() {
    let names = [
        "explorer.exe",
        "svchost.exe",
        "winlogon.exe",
        "csrss.exe",
        "lsass.exe",
        "dwm.exe",
        "services.exe",
        "smss.exe",
        "wininit.exe",
        "sihost.exe",
        "taskhostw.exe",
        "RuntimeBroker.exe",
    ];
    assert_eq!(SYSTEM_PROCESSES.len(), names.len());
    for name in names {
        for n in [name.to_string(), name.to_ascii_uppercase()] {
            let mut r = rule("App", &["App*"]);
            r.stop_processes = vec!["App.exe".into(), n.clone()];
            assert!(r.validate().is_err(), "{n}");
        }
    }
    let mut r = rule("App", &["App*"]);
    r.stop_processes = vec!["explorer2.exe".into(), "MyExplorer.exe".into()];
    r.validate().unwrap();
}

#[test]
fn validate_accepts_limits() {
    let mut r = rule("App", &["App*"]);
    r.stop_processes = (0..8).map(|i| format!("p{i}.exe")).collect();
    r.stop_processes[0] = format!("{}.exe", "ứ".repeat(60)); // 64 ký tự
    r.notes = (0..8).map(|_| "ạ".repeat(500)).collect();
    r.post = vec!["Đăng nhập lại.".into()];
    r.license = Some("b".repeat(500));
    r.exclude = vec![
        r"%APPDATA%\App\Cache\".into(),
        r"%USERPROFILE%\AppData\Roaming\App\logs".into(),
        r"%appdata%\App\x".into(),
    ];
    // `%appdata%` chữ thường không phải biến: bị từ chối, còn lại hợp lệ.
    assert!(r.validate().is_err());
    r.exclude.pop();
    r.validate().unwrap();
}

// ---------- khớp tên app ----------

#[test]
fn glob_matches_whole_name_case_insensitive() {
    assert!(glob_match("*Chrome*", "Google Chrome"));
    assert!(glob_match("google chrome", "Google Chrome"));
    assert!(glob_match("Zalo*", "zalo 24.1"));
    assert!(!glob_match("Zalo", "Zalo 24.1"));
    assert!(!glob_match("Zalo*", "My Zalo"));
    assert!(glob_match("*7-Zip*", "7-Zip 24.08 (x64)"));
    assert!(glob_match("a*b*c", "aXbYbZc"));
    assert!(!glob_match("a*b*c", "aXbYbZ"));
    assert!(glob_match("*", ""));
    assert!(glob_match("Zalo", "  Zalo "));
    // Không phải ký tự đại diện: `?`, `.`.
    assert!(!glob_match("Zal?", "Zalo"));
    assert!(glob_match("Zal?", "zal?"));
}

#[test]
fn glob_is_unicode_safe() {
    assert!(glob_match(
        "*Phần mềm Kế toán*",
        "PHẦN MỀM KẾ TOÁN MISA SME 2024"
    ));
    assert!(glob_match("ứng dụng*", "Ứng Dụng Hóa Đơn"));
    assert!(glob_match("*ĐƠN", "hóa đơn"));
    assert!(!glob_match("*Hoá đơn*", "Hóa đơn")); // khác chữ (vị trí dấu), không đoán
    assert!(glob_match("Đ*n", "đơn"));
    assert!(glob_match("*日本*", "日本語"));
}

fn chrome_set() -> RuleSet {
    RuleSet::from(vec![
        rule("Google Chrome", &["*Google Chrome*", "*Chrome*"]),
        rule("Chrome Remote Desktop", &["*Chrome Remote Desktop*"]),
        rule("Zalo", &["Zalo*"]),
        rule("Zalo PC", &["*Zalo PC Desktop*"]),
        rule("Zeta", &["Same*"]),
        rule("Alpha", &["Same*"]),
    ])
}

#[test]
fn most_specific_rule_wins() {
    let set = chrome_set();
    let name = |d: &str| set.match_app(d).map(|r| r.name.as_str());
    assert_eq!(name("Google Chrome"), Some("Google Chrome"));
    assert_eq!(
        name("Chrome Remote Desktop Host"),
        Some("Chrome Remote Desktop")
    );
    assert_eq!(
        name("chrome remote desktop host"),
        Some("Chrome Remote Desktop")
    );
    assert_eq!(name("Chromebook Recovery Utility"), Some("Google Chrome")); // mẫu `*Chrome*` quá rộng
    assert_eq!(name("Zalo 24.1"), Some("Zalo"));
    assert_eq!(name("Zalo PC Desktop"), Some("Zalo PC"));
    assert_eq!(name("Same thing"), Some("Alpha")); // hòa: theo tên
    assert_eq!(name("Firefox"), None);
    let all: Vec<&str> = set
        .matching("Chrome Remote Desktop Host")
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(all, ["Chrome Remote Desktop", "Google Chrome"]);
}

#[test]
fn always_rules_are_listed_and_never_matched_by_name() {
    let mut ssh = rule("SSH Keys", &[]);
    ssh.always = true;
    ssh.files = vec![r"%USERPROFILE%\.ssh\".into()];
    ssh.validate().unwrap();
    let set = RuleSet::from(vec![ssh, rule("Zalo", &["Zalo*"])]);
    let always: Vec<&str> = set.always_rules().map(|r| r.name.as_str()).collect();
    assert_eq!(always, ["SSH Keys"]);
    assert_eq!(set.match_app("SSH Keys"), None);
    assert_eq!(set.by_name("Zalo").map(|r| r.always), Some(false));
    assert_eq!(set.by_name("zalo"), None);
}

// ---------- giải đường dẫn ----------

#[test]
fn each_variable_resolves_per_user_or_machine() {
    let mut r = rule("App", &["App*"]);
    r.files = vec![
        r"%USERPROFILE%\.app\config".into(),
        r"%APPDATA%\App\".into(),
        r"%LOCALAPPDATA%\App\Settings\".into(),
        r"%PROGRAMDATA%\App\".into(),
        r"%PROGRAMFILES%\App\app.ini".into(),
        r"%PROGRAMFILES(X86)%\App\".into(),
    ];
    let t = r.resolve(&users(), None).unwrap();
    assert_eq!(
        t.files,
        [
            file(path(profile(A), r".app\config"), false, Some(A)),
            file(path(profile(B), r".app\config"), false, Some(B)),
            file(path(profile(A), r"AppData\Roaming\App"), true, Some(A)),
            file(path(profile(B), r"AppData\Roaming\App"), true, Some(B)),
            file(
                path(profile(A), r"AppData\Local\App\Settings"),
                true,
                Some(A)
            ),
            file(
                path(profile(B), r"AppData\Local\App\Settings"),
                true,
                Some(B)
            ),
            file(path(PathRoot::ProgramData, "App"), true, None),
            file(path(PathRoot::ProgramFiles, r"App\app.ini"), false, None),
            file(path(PathRoot::ProgramFilesX86, "App"), true, None),
        ]
    );
    assert_eq!(t.rule, "App");

    // Không có user: chỉ còn mục của máy.
    let t = r.resolve(&[], None).unwrap();
    assert_eq!(t.files.len(), 3);
    assert!(t.files.iter().all(|f| f.owner.is_none()));
}

#[test]
fn duplicate_and_nested_entries_collapse() {
    let mut r = rule("App", &["App*"]);
    r.files = vec![
        r"%APPDATA%\App\settings.ini".into(),
        r"%APPDATA%\App\".into(),
        r"%USERPROFILE%\AppData\Roaming\app\".into(),
        r"%APPDATA%\App\profiles\".into(),
        r"%APPDATA%\AppX\".into(),
    ];
    let t = r.resolve(&users()[..1], None).unwrap();
    assert_eq!(
        t.files,
        [
            file(path(profile(A), r"AppData\Roaming\App"), true, Some(A)),
            file(path(profile(A), r"AppData\Roaming\AppX"), true, Some(A)),
        ]
    );
}

#[test]
fn excludes_resolve_like_files() {
    let mut r = rule("App", &["App*"]);
    r.files = vec![r"%LOCALAPPDATA%\App\".into(), r"%PROGRAMDATA%\App\".into()];
    r.exclude = vec![
        r"%LOCALAPPDATA%\App\GPUCache\".into(),
        r"%USERPROFILE%\AppData\Local\App\logs\app.log".into(),
        r"%PROGRAMDATA%\App\Cache\".into(),
    ];
    let t = r.resolve(&users(), None).unwrap();
    assert_eq!(
        t.excludes,
        [
            path(profile(A), r"AppData\Local\App\GPUCache"),
            path(profile(B), r"AppData\Local\App\GPUCache"),
            path(profile(A), r"AppData\Local\App\logs\app.log"),
            path(profile(B), r"AppData\Local\App\logs\app.log"),
            path(PathRoot::ProgramData, r"App\Cache"),
        ]
    );
}

#[test]
fn known_folders_relocate_appdata() {
    let mut r = rule("App", &["App*"]);
    r.files = vec![
        r"%APPDATA%\App\".into(),
        r"%LOCALAPPDATA%\App\".into(),
        r"%USERPROFILE%\.app".into(),
    ];
    r.exclude = vec![r"%APPDATA%\App\Cache\".into()];
    let known: KnownFolders = BTreeMap::from([(
        sid(A),
        AppDataDirs {
            roaming: Some(path(PathRoot::Drive('D'), r"Redirect\an\AppData")),
            local: None,
        },
    )]);
    let t = r.resolve(&users(), Some(&known)).unwrap();
    assert_eq!(
        t.files,
        [
            file(
                path(PathRoot::Drive('D'), r"Redirect\an\AppData\App"),
                true,
                Some(A)
            ),
            file(path(profile(B), r"AppData\Roaming\App"), true, Some(B)),
            file(path(profile(A), r"AppData\Local\App"), true, Some(A)),
            file(path(profile(B), r"AppData\Local\App"), true, Some(B)),
            file(path(profile(A), ".app"), false, Some(A)),
            file(path(profile(B), ".app"), false, Some(B)),
        ]
    );
    assert_eq!(
        t.excludes[0],
        path(PathRoot::Drive('D'), r"Redirect\an\AppData\App\Cache")
    );

    // Bản đồ hỏng (đường dẫn không hợp lệ) là lỗi, không đoán.
    let bad: KnownFolders = BTreeMap::from([(
        sid(A),
        AppDataDirs {
            roaming: Some(LogicalPath {
                root: PathRoot::Drive('D'),
                rel: r"..\x".into(),
            }),
            local: None,
        },
    )]);
    assert!(r.resolve(&users(), Some(&bad)).is_err());
}

#[test]
fn texts_and_flags_are_carried_over() {
    let mut r = rule("Zalo", &["Zalo*"]);
    r.sensitive = true;
    r.stop_processes = vec!["Zalo.exe".into()];
    r.notes = vec!["Ghi chú.".into()];
    r.post = vec!["Đăng nhập lại Zalo bằng mã QR.".into()];
    r.license = Some("Miễn phí.".into());
    let t = r.resolve(&users(), None).unwrap();
    assert!(t.sensitive);
    assert_eq!(t.stop_processes, ["Zalo.exe"]);
    assert_eq!(t.notes, r.notes);
    assert_eq!(t.post, r.post);
    assert_eq!(t.license, r.license);
}

// ---------- giải khóa registry ----------

#[test]
fn registry_keys_resolve_per_hive_and_view() {
    let mut r = rule("App", &["App*"]);
    r.registry = vec![
        r"HKCU\Software\App".into(),
        r"HKLM\SOFTWARE\App".into(),
        r"HKLM\SOFTWARE\WOW6432Node\App\Sub".into(),
        r"HKLM\Software\wow6432node\Other".into(),
        r"HKCU\Software\Classes\*\shell".into(),
    ];
    let t = r.resolve(&users(), None).unwrap();
    let user = |s: &str, key: &str| RegTarget {
        hive: RegHive::User(sid(s)),
        key: key.into(),
        view: RegView::Native,
        owner: Some(sid(s)),
    };
    let machine = |key: &str, view| RegTarget {
        hive: RegHive::LocalMachine,
        key: key.into(),
        view,
        owner: None,
    };
    assert_eq!(
        t.registry,
        [
            user(A, r"Software\App"),
            user(B, r"Software\App"),
            machine(r"SOFTWARE\App", RegView::Native),
            machine(r"SOFTWARE\App\Sub", RegView::Wow64_32),
            machine(r"Software\Other", RegView::Wow64_32),
            user(A, r"Software\Classes\*\shell"),
            user(B, r"Software\Classes\*\shell"),
        ]
    );
    // Không có user: HKCU không ra gì, HKLM vẫn có.
    assert_eq!(r.resolve(&[], None).unwrap().registry.len(), 3);
}
