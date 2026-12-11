//! Quy tắc `rules/apps/windows-task-manager-settings.json`: cài đặt Trình quản lý tác vụ (khóa `TaskManager`); trước đây tên nhầm là "Windows Task Scheduler Custom
//! Tasks" (lead chính, #128).

use std::path::{Path, PathBuf};

use tos_apps::rules::{RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "windows-task-manager-settings";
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
    assert!(!rule.sensitive);
    assert!(rule.files.is_empty());
    // Tên cũ đã bỏ, không còn file nào mang tên đó.
    assert!(
        !rules_dir()
            .join("windows-task-scheduler-custom-tasks.json")
            .exists()
    );
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    assert!(this_rule().always);
    assert!(this_rule().display_match.is_empty());
    assert!(
        set.always_rules()
            .any(|r| r.name == "Windows Task Manager Settings")
    );
    assert!(set.by_name("Windows Task Scheduler Custom Tasks").is_none());
    for name in ["Process Explorer", "Task Manager DeLuxe"] {
        assert!(
            !set.matching(name)
                .iter()
                .any(|r| r.name == "Windows Task Manager Settings"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    assert!(t.files.is_empty() && t.excludes.is_empty());
    assert_eq!(
        t.registry,
        [RegTarget {
            hive: RegHive::User(sid.clone()),
            key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\TaskManager".into(),
            view: RegView::Native,
            owner: Some(sid),
        }]
    );
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}
