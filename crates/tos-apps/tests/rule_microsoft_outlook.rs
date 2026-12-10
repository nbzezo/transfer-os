//! Quy tắc `rules/apps/microsoft-outlook.json`: chỉ chép chữ ký. Không chép hồ sơ Outlook (mật khẩu DPAPI),
//! `.ost`; `.pst`, mẫu, tự điền do module Outlook (P4-9).

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "microsoft-outlook";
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
    assert_eq!(rule.winget_id.as_deref(), Some("Microsoft.Office"));
    assert_eq!(rule.source, "tos");
    assert!(rule.registry.is_empty(), "{:?}", rule.registry);
    assert!(!rule.post.is_empty() && !rule.notes.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    for name in ["Microsoft Outlook 2016 - en-us", "Microsoft Outlook 2019"] {
        assert!(
            set.matching(name)
                .iter()
                .any(|r| r.name == "Microsoft Outlook"),
            "{name}"
        );
    }
    for name in [
        "Microsoft Word 2016 - en-us",
        "Thunderbird 128.3.1 (x64 vi)",
    ] {
        assert!(
            !set.matching(name)
                .iter()
                .any(|r| r.name == "Microsoft Outlook"),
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
                r"AppData\Roaming\Microsoft\Signatures"
            )
            .unwrap(),
            is_dir: true,
            owner: Some(sid),
        }]
    );
    assert!(t.excludes.is_empty());
    assert_eq!(t.registry, Vec::<RegTarget>::new());
    assert!(!t.sensitive);
    assert_eq!(t.stop_processes, ["outlook.exe"]);
}
