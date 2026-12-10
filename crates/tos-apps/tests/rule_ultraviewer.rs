//! Test cho quy tắc `rules/apps/ultraviewer.json` (P4-7), theo mẫu `rule_winrar.rs`.

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "ultraviewer";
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
    assert_eq!(rule.winget_id.as_deref(), Some("DucFabulous.UltraViewer"));
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị của bộ cài Inno: "UltraViewer version <x.y.z>".
    for name in [
        "UltraViewer version 6.6.124",
        "UltraViewer version 6.4",
        "ultraviewer",
    ] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("UltraViewer"),
            "{name}"
        );
    }
    // App khác có tên gần giống không được khớp quy tắc này.
    for name in ["UltraVNC", "TeamViewer", "UltraEdit"] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("UltraViewer"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    assert_eq!(
        t.files,
        [
            FileTarget {
                path: LogicalPath::new(
                    PathRoot::Profile(sid.clone()),
                    r"AppData\Roaming\UltraViewer\ConnectionOutHistory.ini"
                )
                .unwrap(),
                is_dir: false,
                owner: Some(sid.clone()),
            },
            FileTarget {
                path: LogicalPath::new(
                    PathRoot::Profile(sid.clone()),
                    r"AppData\Roaming\UltraViewer\ChatSuggestion.ini"
                )
                .unwrap(),
                is_dir: false,
                owner: Some(sid.clone()),
            },
        ]
    );
    assert!(t.excludes.is_empty());
    assert!(t.registry.is_empty());
    assert!(!t.sensitive);
    assert_eq!(t.stop_processes, ["UltraViewer_Desktop.exe"]);
    assert!(!t.post.is_empty());
}
