//! Kiểm tra quy tắc rules/apps/vs-code.json (P4-7). Chép cài đặt của hồ sơ mặc định trong
//! `%APPDATA%\Code\User`; không chép `globalStorage` (phiên đăng nhập, token tiện ích), `tasks.json`, bộ nhớ đệm, tiện
//! ích. `settings.json` có thể chứa thông tin đăng nhập proxy của chính user; chép nguyên vì cùng user và gói mã hóa
//! mặc định (lead chính, #183).

use std::path::{Path, PathBuf};

use tos_apps::never::overlaps;
use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "vs-code";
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
    assert_eq!(
        rule.winget_id.as_deref(),
        Some("Microsoft.VisualStudioCode")
    );
    assert_eq!(rule.source, "tos");
    assert!(!rule.sensitive);
    assert!(rule.registry.is_empty());
    assert!(!rule.notes.is_empty());
    assert!(!rule.post.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Bản cài cho một user và cho cả máy: `DisplayName` không có số phiên bản.
    for name in [
        "Microsoft Visual Studio Code (User)",
        "Microsoft Visual Studio Code",
    ] {
        assert_eq!(matched(&set, name).as_deref(), Some("VS Code"), "{name}");
    }
    // Insiders, VSCodium lưu ở thư mục khác (`Code - Insiders`, `VSCodium`) và có mã winget khác;
    // Visual Studio là app khác.
    for name in [
        "Microsoft Visual Studio Code Insiders (User)",
        "Microsoft Visual Studio Code Insiders",
        "VSCodium (User)",
        "Visual Studio Community 2022",
        "Microsoft Visual Studio Installer",
    ] {
        assert_ne!(matched(&set, name).as_deref(), Some("VS Code"), "{name}");
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    let target = |rel: &str, is_dir| FileTarget {
        path: LogicalPath::new(PathRoot::Profile(sid.clone()), rel).unwrap(),
        is_dir,
        owner: Some(sid.clone()),
    };
    assert_eq!(
        t.files,
        [
            target(r"AppData\Roaming\Code\User\settings.json", false),
            target(r"AppData\Roaming\Code\User\keybindings.json", false),
            target(r"AppData\Roaming\Code\User\snippets", true),
        ]
    );
    assert!(t.excludes.is_empty());
    assert!(t.registry.is_empty());
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}

#[test]
fn never_copies_sign_in_state_or_caches() {
    let rule = this_rule();
    for never in [
        // state.vscdb: phiên GitHub/Microsoft, token tiện ích (mã hóa DPAPI, gắn máy cũ).
        r"%APPDATA%\Code\User\globalStorage",
        r"%APPDATA%\Code\User\workspaceStorage",
        r"%APPDATA%\Code\User\History",
        // Hồ sơ khác hồ sơ mặc định có globalStorage riêng.
        r"%APPDATA%\Code\User\profiles",
        r"%APPDATA%\Code\User\sync",
        // Tác vụ: `command`, `args`, `options.env` có thể chứa token/mật khẩu (Codex, #183).
        r"%APPDATA%\Code\User\tasks.json",
        r"%APPDATA%\Code\Cache",
        r"%APPDATA%\Code\CachedData",
        r"%APPDATA%\Code\Cookies",
        r"%APPDATA%\Code\Local Storage",
        r"%USERPROFILE%\.vscode\extensions",
    ] {
        for f in &rule.files {
            assert!(!overlaps(never, f), "{f} chạm {never}");
        }
    }
}
