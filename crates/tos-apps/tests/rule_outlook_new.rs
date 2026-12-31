//! Test cho quy tắc `rules/apps/outlook-new.json` (P4-9): Outlook mới (`olk.exe`) chỉ có hướng dẫn.

use std::path::{Path, PathBuf};

use tos_apps::rules::RuleSet;
use tos_apps::{AppRule, slug};
use tos_model::{Sid, UserProfile};

const SLUG: &str = "outlook-new";
const NAME: &str = "Outlook (new)";

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps")
}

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
        sid: Sid("S-1-5-21-1-2-3-1001".into()),
        account: r"MAY\an".into(),
        profile_dir: r"C:\Users\an".into(),
        is_domain: false,
    }
}

#[test]
fn file_is_valid() {
    let rule = this_rule();
    // Chỉ hướng dẫn: không chép bộ đệm hay token của Outlook mới.
    assert!(rule.files.is_empty() && rule.registry.is_empty());
    assert!(!rule.sensitive);
    assert!(!rule.post.is_empty() && !rule.notes.is_empty());
}

#[test]
fn new_outlook_does_not_take_classic_rule() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Gói Store (tên định danh khi DisplayName là ms-resource) và tên hiển thị.
    for name in [
        "Microsoft.OutlookForWindows",
        "Outlook (new)",
        "Outlook (mới)",
    ] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some(NAME),
            "{name}"
        );
    }
    // Outlook cổ điển vẫn theo quy tắc của nó.
    for name in ["Microsoft Outlook", "Microsoft Outlook 2016"] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("Microsoft Outlook"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    assert!(t.files.is_empty() && t.excludes.is_empty() && t.registry.is_empty());
    assert_eq!(t.stop_processes, ["olk.exe"]);
    assert!(!t.post.is_empty());
}
