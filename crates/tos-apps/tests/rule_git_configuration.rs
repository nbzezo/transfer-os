//! Quy tắc `rules/apps/git-configuration.json`: nhạy cảm (cấu hình Git có thể kèm token).

use std::path::{Path, PathBuf};
use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "git-configuration";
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
    assert_eq!(rule.winget_id.as_deref(), Some("Git.Git"));
    assert_eq!(rule.source, "tos");
    assert!(rule.sensitive);
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    for name in ["Git", "Git version 2.47.0"] {
        assert!(
            set.matching(name)
                .iter()
                .any(|r| r.name == "Git Configuration"),
            "{name}"
        );
    }
    for name in [
        "Mercurial 6.8.1 (64-bit)",
        "TortoiseSVN 1.14.7.29687 (64 bit)",
    ] {
        assert!(
            !set.matching(name)
                .iter()
                .any(|r| r.name == "Git Configuration"),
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
        [
            FileTarget {
                path: LogicalPath::new(PathRoot::Profile(sid.clone()), r".gitconfig").unwrap(),
                is_dir: false,
                owner: Some(sid.clone()),
            },
            FileTarget {
                path: LogicalPath::new(PathRoot::Profile(sid.clone()), r".gitignore_global")
                    .unwrap(),
                is_dir: false,
                owner: Some(sid.clone()),
            }
        ]
    );
    assert!(t.registry.is_empty() && t.excludes.is_empty());
    assert!(t.sensitive);
    assert!(t.stop_processes.is_empty());
}
