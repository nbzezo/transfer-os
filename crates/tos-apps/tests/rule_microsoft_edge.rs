//! Test cho quy tắc `rules/apps/microsoft-edge.json` (P4-8), theo mẫu `rule_winrar.rs`.

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "microsoft-edge";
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
    assert_eq!(rule.source, "tos");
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

#[test]
fn file_is_valid() {
    let rule = this_rule();
    assert_eq!(rule.winget_id.as_deref(), Some("Microsoft.Edge"));
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị của Edge ổn định.
    for name in ["Microsoft Edge", "microsoft edge"] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("Microsoft Edge"),
            "{name}"
        );
    }
    // App khác có tên gần giống (bản khác dùng thư mục dữ liệu khác) không được khớp quy tắc này.
    for name in [
        "Microsoft Edge WebView2 Runtime",
        "Microsoft Edge Update",
        "Microsoft Edge Beta",
        "Microsoft Edge Dev",
    ] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("Microsoft Edge"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    let want: Vec<FileTarget> = [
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
    ]
    .into_iter()
    .map(|f| FileTarget {
        path: LogicalPath::new(
            PathRoot::Profile(sid.clone()),
            format!(r"AppData\Local\Microsoft\Edge\User Data\Default\{f}"),
        )
        .unwrap(),
        is_dir: false,
        owner: Some(sid.clone()),
    })
    .collect();
    assert_eq!(t.files, want);
    assert!(t.excludes.is_empty());
    assert!(t.registry.is_empty());
    assert!(!t.sensitive);
    assert_eq!(t.stop_processes, ["msedge.exe"]);
    // Không chép mật khẩu: luôn có hướng dẫn đồng bộ/xuất nhập.
    assert!(t.post.iter().any(|p| p.contains("mật khẩu")));
}
