//! Quy tắc `rules/apps/startup-programs.json`: mã tự chạy khi đăng nhập (lead chính, #128): mặc định không tích, có cảnh báo.

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "startup-programs";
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

#[test]
fn file_is_valid() {
    let rule = this_rule();
    assert_eq!(rule.winget_id.as_deref(), None);
    assert_eq!(rule.source, "tos");
    // Mặc định không tích, kèm cảnh báo cho người dùng.
    assert!(rule.sensitive);
    assert!(rule.notes.iter().any(|n| n.contains("tự chạy")));
    assert!(rule.notes.iter().any(|n| n.contains("Mặc định không tích")));
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    assert!(this_rule().always);
    assert!(this_rule().display_match.is_empty());
    assert!(set.always_rules().any(|r| r.name == "Startup Programs"));
    for name in ["Autoruns", "Startup Delayer 3.0"] {
        assert!(
            !set.matching(name)
                .iter()
                .any(|r| r.name == "Startup Programs"),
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
        [FileTarget {
            path: LogicalPath::new(
                PathRoot::Profile(sid.clone()),
                r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
            )
            .unwrap(),
            is_dir: true,
            owner: Some(sid.clone()),
        }]
    );
    assert_eq!(
        t.registry,
        [RegTarget {
            hive: RegHive::User(sid.clone()),
            key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            view: RegView::Native,
            owner: Some(sid),
        }]
    );
    assert!(t.excludes.is_empty());
    assert!(t.sensitive);
    assert!(t.stop_processes.is_empty());
}
