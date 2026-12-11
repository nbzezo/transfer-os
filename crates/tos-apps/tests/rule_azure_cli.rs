//! Quy tắc `rules/apps/azure-cli.json`: chỉ chép `config`, `clouds.config`; không chép token MSAL.
use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "azure-cli";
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
    assert_eq!(rule.winget_id.as_deref(), Some("Microsoft.AzureCLI"));
    assert_eq!(rule.source, "tos");
    assert!(rule.registry.is_empty() && !rule.post.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    assert!(
        set.matching("Microsoft Azure CLI (64-bit)")
            .iter()
            .any(|r| r.name == "Azure CLI")
    );
    for name in [
        "Microsoft Azure Storage Explorer version 1.35.0",
        "AWS Command Line Interface v2",
    ] {
        assert!(
            !set.matching(name).iter().any(|r| r.name == "Azure CLI"),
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
        ["config", "clouds.config"].map(|f| FileTarget {
            path: LogicalPath::new(PathRoot::Profile(sid.clone()), format!(r".azure\{f}")).unwrap(),
            is_dir: false,
            owner: Some(sid.clone()),
        })
    );
    assert!(t.excludes.is_empty() && t.registry.is_empty());
    assert!(!t.sensitive);
}
