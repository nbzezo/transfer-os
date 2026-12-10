//! Test cho quy tắc `rules/apps/vn-ca-token-manager.json` (P4-7), theo mẫu `rule_winrar.rs`.

use std::path::{Path, PathBuf};

use tos_apps::rules::RuleSet;
use tos_apps::{AppRule, slug};
use tos_model::{Sid, UserProfile};

const SLUG: &str = "vn-ca-token-manager";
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
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Token Manager và plugin của các nhà cung cấp chữ ký số Việt Nam.
    for name in [
        "Viettel Token Manager",
        "Viettel Token Manager v1",
        "VNPT-CA Token Manager v10 (Remove only)",
        "VNPT-CA Plugin",
        "VNPT CAMS Token Manager",
        "BkavCA Token Manager 2.6.0.3",
        "FPT-CA Token Manager v4",
    ] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("VN CA Token Manager"),
            "{name}"
        );
    }
    // App khác có tên gần giống không được khớp quy tắc này.
    for name in [
        "SafeNet Authentication Client 10.8",
        "VNPT SmartCA",
        "VNPT-CA eSign Client",
        "Viettel Pay",
    ] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("VN CA Token Manager"),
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
