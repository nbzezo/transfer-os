//! Kiểm tra quy tắc rules/apps/putty-sessions.json.

use std::path::{Path, PathBuf};
use tos_apps::rules::{RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "putty-sessions";
const USER: &str = "S-1-5-21-1-2-3-1001";

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps")
}

/// Đọc riêng file để xác định đúng quy tắc bị lỗi.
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
    assert_eq!(rule.winget_id.as_deref(), Some("PuTTY.PuTTY"));
    assert_eq!(rule.source, "tos");
    assert!(rule.sensitive);
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị của các bản cài Windows.
    for name in ["PuTTY release 0.81 (64-bit)", "PuTTY release 0.80 (32-bit)"] {
        assert!(
            set.matching(name)
                .iter()
                .any(|r| r.name == "PuTTY Sessions"),
            "{name}"
        );
    }
    for name in ["KiTTY 0.76.1.13", "WinSCP 6.3.4"] {
        assert!(
            !set.matching(name)
                .iter()
                .any(|r| r.name == "PuTTY Sessions"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    assert_eq!(t.files, Vec::<tos_apps::rules::FileTarget>::new());
    assert_eq!(
        t.registry,
        [
            RegTarget {
                hive: RegHive::User(sid.clone()),
                key: "SOFTWARE\\SimonTatham\\PuTTY\\Sessions".into(),
                view: RegView::Native,
                owner: Some(sid.clone())
            },
            RegTarget {
                hive: RegHive::User(sid.clone()),
                key: "SOFTWARE\\SimonTatham\\PuTTY\\SshHostKeys".into(),
                view: RegView::Native,
                owner: Some(sid.clone())
            }
        ]
    );
    assert_eq!(t.excludes, Vec::<tos_model::LogicalPath>::new());
    assert!(t.sensitive);
    assert_eq!(t.stop_processes, Vec::<String>::new());
}
