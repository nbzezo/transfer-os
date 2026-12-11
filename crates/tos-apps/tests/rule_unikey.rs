//! Test cho quy tắc `rules/apps/unikey.json` (P4-7), theo mẫu `rule_winrar.rs`.

use std::path::{Path, PathBuf};

use tos_apps::rules::{RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "unikey";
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
    assert_eq!(rule.winget_id.as_deref(), Some("UniKey.UniKey"));
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Bản winget (portable, DisplayName = PackageName) và bộ cài Inno cũ.
    for name in ["UniKey", "unikey", "UniKey version 4.2 RC4"] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("UniKey"),
            "{name}"
        );
    }
    // App khác có tên gần giống không được khớp quy tắc này.
    for name in ["UniKeyboard", "EVKey", "OpenKey"] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("UniKey"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    assert!(t.files.is_empty());
    assert!(t.excludes.is_empty());
    assert_eq!(
        t.registry,
        [RegTarget {
            hive: RegHive::User(sid.clone()),
            key: r"SOFTWARE\PkLong\UniKey".into(),
            view: RegView::Native,
            owner: Some(sid.clone()),
        },]
    );
    assert!(!t.sensitive);
    assert_eq!(t.stop_processes, ["UnikeyNT.exe"]);
    assert!(!t.post.is_empty());
}
