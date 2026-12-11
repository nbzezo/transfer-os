//! Kiểm tra quy tắc rules/apps/securecrt.json.

use std::path::{Path, PathBuf};
use tos_apps::rules::{FileTarget, RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "securecrt";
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
    assert_eq!(rule.winget_id.as_deref(), Some("VanDyke.SecureCRT"));
    assert_eq!(rule.source, "tos");
    assert!(rule.sensitive);
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị của các bản cài Windows.
    for name in ["SecureCRT 9.5", "SecureCRT 9.4"] {
        assert!(
            set.matching(name).iter().any(|r| r.name == "SecureCRT"),
            "{name}"
        );
    }
    for name in ["PuTTY release 0.81 (64-bit)", "WinSCP 6.3.4"] {
        assert!(
            !set.matching(name).iter().any(|r| r.name == "SecureCRT"),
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
                "AppData\\Roaming\\VanDyke\\Config"
            )
            .unwrap(),
            is_dir: true,
            owner: Some(sid.clone())
        }]
    );
    assert_eq!(
        t.registry,
        [RegTarget {
            hive: RegHive::User(sid.clone()),
            key: "SOFTWARE\\VanDyke".into(),
            view: RegView::Native,
            owner: Some(sid.clone())
        }]
    );
    assert_eq!(t.excludes, Vec::<tos_model::LogicalPath>::new());
    assert!(t.sensitive);
    assert_eq!(t.stop_processes, Vec::<String>::new());
}
