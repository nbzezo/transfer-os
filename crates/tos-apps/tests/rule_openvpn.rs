//! Kiểm tra quy tắc rules/apps/openvpn.json.

use std::path::{Path, PathBuf};
use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "openvpn";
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
        Some("OpenVPNTechnologies.OpenVPN")
    );
    assert_eq!(rule.source, "tos");
    assert!(rule.sensitive);
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị của các bản cài Windows.
    for name in ["OpenVPN 2.6.10-I001 amd64", "OpenVPN Connect"] {
        assert!(
            set.matching(name).iter().any(|r| r.name == "OpenVPN"),
            "{name}"
        );
    }
    for name in ["WireGuard", "NordVPN"] {
        assert!(
            !set.matching(name).iter().any(|r| r.name == "OpenVPN"),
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
            path: LogicalPath::new(PathRoot::Profile(sid.clone()), "OpenVPN\\config").unwrap(),
            is_dir: true,
            owner: Some(sid.clone())
        }]
    );
    assert_eq!(t.registry, Vec::<tos_apps::rules::RegTarget>::new());
    assert_eq!(t.excludes, Vec::<tos_model::LogicalPath>::new());
    assert!(t.sensitive);
    assert_eq!(t.stop_processes, Vec::<String>::new());
}
