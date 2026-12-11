//! Kiểm tra quy tắc rules/apps/notepad-settings.json (P4-7). Chép từng file cấu hình trong `%APPDATA%\Notepad++`;
//! không chép `backup\` (nội dung tài liệu chưa lưu), `session.xml`, `plugins\` (NppFTP lưu mật khẩu máy chủ).

use std::path::{Path, PathBuf};

use tos_apps::never::overlaps;
use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "notepad-settings";
const USER: &str = "S-1-5-21-1-2-3-1001";

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps")
}

/// Đọc đúng file của quy tắc này (không qua cả thư mục) để lỗi chỉ thẳng vào nó.
fn this_rule() -> AppRule {
    let text = std::fs::read_to_string(rules_dir().join(format!("{SLUG}.json"))).unwrap();
    let rule: AppRule = serde_json::from_str(&text).unwrap();
    rule.validate().unwrap();
    assert_eq!(slug(&rule.name), SLUG);
    rule
}

fn user() -> UserProfile {
    UserProfile {
        sid: Sid(USER.into()),
        account: r"MAY\an".into(),
        profile_dir: r"C:\Users\an".into(),
        is_domain: false,
    }
}

fn matched(set: &RuleSet, name: &str) -> Option<String> {
    set.match_app(name).map(|r| r.name.clone())
}

#[test]
fn file_is_valid() {
    let rule = this_rule();
    assert_eq!(rule.winget_id.as_deref(), Some("Notepad++.Notepad++"));
    assert_eq!(rule.source, "tos");
    assert!(!rule.sensitive);
    assert!(rule.registry.is_empty());
    assert!(!rule.notes.is_empty());
    assert!(!rule.post.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị thật của bản 64-bit, 32-bit, ARM64.
    for name in [
        "Notepad++ (64-bit x64)",
        "Notepad++ (32-bit x86)",
        "Notepad++ (ARM64)",
    ] {
        assert_eq!(
            matched(&set, name).as_deref(),
            Some("Notepad++ Settings"),
            "{name}"
        );
    }
    for name in ["Notepad3 6.23.203.2", "Notepad Next", "Notepad"] {
        assert_ne!(
            matched(&set, name).as_deref(),
            Some("Notepad++ Settings"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    let target = |name: &str, is_dir| FileTarget {
        path: LogicalPath::new(
            PathRoot::Profile(sid.clone()),
            format!(r"AppData\Roaming\Notepad++\{name}"),
        )
        .unwrap(),
        is_dir,
        owner: Some(sid.clone()),
    };
    let mut want: Vec<FileTarget> = [
        "config.xml",
        "shortcuts.xml",
        "stylers.xml",
        "langs.xml",
        "contextMenu.xml",
        "tabContextMenu.xml",
        "toolbarButtonsConf.xml",
        "nativeLang.xml",
        "userDefineLang.xml",
    ]
    .into_iter()
    .map(|n| target(n, false))
    .collect();
    want.extend(
        ["userDefineLangs", "themes", "functionList"]
            .into_iter()
            .map(|n| target(n, true)),
    );
    assert_eq!(t.files, want);
    assert!(t.excludes.is_empty());
    assert!(t.registry.is_empty());
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}

#[test]
fn never_copies_documents_or_plugin_secrets() {
    let rule = this_rule();
    for never in [
        r"%APPDATA%\Notepad++\backup",
        r"%APPDATA%\Notepad++\session.xml",
        // Bản dự phòng của session.xml, có trên máy thật (P6-5 kiểm 2026-12-12).
        r"%APPDATA%\Notepad++\session.xml.inCaseOfCorruption.bak",
        r"%APPDATA%\Notepad++\plugins",
        r"%APPDATA%\Notepad++\plugins\config\NppFTP",
    ] {
        for f in &rule.files {
            assert!(!overlaps(never, f), "{f} chạm {never}");
        }
    }
}
