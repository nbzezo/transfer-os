//! Test mẫu cho một quy tắc (`rules/apps/winrar.json`). P4-7 chép file này cho từng app:
//! đổi `SLUG`, tên hiển thị thật, tên gần giống, và đường dẫn/khóa mong đợi.

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "winrar";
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
    assert_eq!(rule.winget_id.as_deref(), Some("RARLab.WinRAR"));
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị thật trong khóa Uninstall (bản 64-bit, 32-bit).
    for name in [
        "WinRAR 7.01 (64-bit)",
        "WinRAR 6.24 (32-bit)",
        "winrar 5.91",
    ] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("WinRAR"),
            "{name}"
        );
    }
    // App khác có tên gần giống không được khớp quy tắc này.
    for name in [
        "WinZip 28.0 (64-bit)",
        "RAR Password Recovery",
        "7-Zip 24.08 (x64)",
    ] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("WinRAR"),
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
            path: LogicalPath::new(PathRoot::Profile(sid.clone()), r"AppData\Roaming\WinRAR")
                .unwrap(),
            is_dir: true,
            owner: Some(sid.clone()),
        }]
    );
    assert!(t.excludes.is_empty());
    assert_eq!(
        t.registry,
        [RegTarget {
            hive: RegHive::User(sid.clone()),
            key: r"SOFTWARE\WinRAR".into(),
            view: RegView::Native,
            owner: Some(sid),
        }]
    );
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}
