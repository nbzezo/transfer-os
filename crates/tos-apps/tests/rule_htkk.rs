//! Test cho quy tắc `rules/apps/htkk.json` (P4-7), theo mẫu `rule_winrar.rs`.

use std::path::{Path, PathBuf};

use tos_apps::rules::RuleSet;
use tos_apps::{AppRule, slug};
use tos_model::{Sid, UserProfile};

const SLUG: &str = "htkk";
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
    assert_eq!(rule.winget_id.as_deref(), None);
}

#[test]
fn matches_assumed_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị chưa xác nhận trên máy thật: khớp mọi tên chứa HTKK. Tên giả định từ nguồn phụ, chờ thử máy thật; thay bằng tên trong khóa Uninstall khi có.
    for name in ["HTKK", "HTKK 5.2.5", "Phần mềm HTKK"] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("HTKK"),
            "{name}"
        );
    }
    // App khác có tên gần giống không được khớp quy tắc này.
    for name in ["iTaxViewer 2.6.2", "MISA SME.NET 2015", "HTK Kit"] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("HTKK"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    assert!(t.files.is_empty());
    assert!(t.excludes.is_empty());
    assert!(t.registry.is_empty());
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
    // Quy tắc chỉ hướng dẫn: không chép gì, phải có việc làm tay.
    assert!(!t.post.is_empty());
}
