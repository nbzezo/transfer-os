//! Test cho quy tắc `rules/apps/coc-coc.json` (P4-7), theo mẫu `rule_winrar.rs`.

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "coc-coc";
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
    assert_eq!(rule.winget_id.as_deref(), Some("CocCoc.CocCoc"));
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị thật (manifest winget CocCoc.CocCoc: PackageName "Cốc Cốc"), cả hoa thường có dấu.
    for name in ["Cốc Cốc", "CỐC CỐC", "Coc Coc"] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("Coc Coc"),
            "{name}"
        );
    }
    // App khác có tên gần giống không được khớp quy tắc này.
    for name in ["Cốc Cốc Từ điển", "Google Chrome", "Microsoft Edge"] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("Coc Coc"),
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
                path: LogicalPath::new(
                    PathRoot::Profile(sid.clone()),
                    r"AppData\Local\CocCoc\Browser\User Data\Default\Bookmarks"
                )
                .unwrap(),
                is_dir: false,
                owner: Some(sid.clone()),
            },
            FileTarget {
                path: LogicalPath::new(
                    PathRoot::Profile(sid.clone()),
                    r"AppData\Local\CocCoc\Browser\User Data\Default\Preferences"
                )
                .unwrap(),
                is_dir: false,
                owner: Some(sid.clone()),
            },
        ]
    );
    assert!(t.excludes.is_empty());
    assert!(t.registry.is_empty());
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
    assert!(!t.post.is_empty());
}
