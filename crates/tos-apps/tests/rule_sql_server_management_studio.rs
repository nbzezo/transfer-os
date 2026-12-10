//! Kiểm tra quy tắc rules/apps/sql-server-management-studio.json.

use std::path::{Path, PathBuf};
use tos_apps::rules::RuleSet;
use tos_apps::{AppRule, slug};
use tos_model::{Sid, UserProfile};

const SLUG: &str = "sql-server-management-studio";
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
    assert_eq!(
        rule.winget_id.as_deref(),
        Some("Microsoft.SQLServerManagementStudio")
    );
    assert_eq!(rule.source, "tos");
    assert!(!rule.sensitive);
    assert!(rule.files.is_empty());
    assert!(rule.registry.is_empty());
    assert!(!rule.post.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị của các bản cài Windows.
    for name in [
        "Microsoft SQL Server Management Studio - 20.2",
        "Microsoft SQL Server Management Studio - 19.3",
    ] {
        assert!(
            set.matching(name)
                .iter()
                .any(|r| r.name == "SQL Server Management Studio"),
            "{name}"
        );
    }
    for name in ["Microsoft SQL Server 2022 (64-bit)", "Azure Data Studio"] {
        assert!(
            !set.matching(name)
                .iter()
                .any(|r| r.name == "SQL Server Management Studio"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    assert_eq!(t.files, Vec::<tos_apps::rules::FileTarget>::new());
    assert_eq!(t.registry, Vec::<tos_apps::rules::RegTarget>::new());
    assert_eq!(t.excludes, Vec::<tos_model::LogicalPath>::new());
    assert!(!t.sensitive);
    assert_eq!(t.stop_processes, Vec::<String>::new());
}
