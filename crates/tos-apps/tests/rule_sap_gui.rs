//! Quy tắc `rules/apps/sap-gui.json`: chỉ danh sách hệ thống SAP Logon (`SAP\Common`), không chép cả `%APPDATA%\SAP` (lead chính, #128).

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "sap-gui";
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
    assert_eq!(rule.winget_id.as_deref(), Some("SAP.SAPGui"));
    assert_eq!(rule.source, "tos");
    assert!(!rule.sensitive);
    // Không chép cả thư mục SAP (SAP Secure Login, SNC nằm ngoài `Common`).
    assert_eq!(rule.files, [r"%APPDATA%\SAP\Common\"]);
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    for name in [
        "SAP GUI for Windows 8.00 (Patch 10)",
        "SAP Logon",
        "SAP Business Client 8.0",
    ] {
        assert!(
            set.matching(name).iter().any(|r| r.name == "SAP GUI"),
            "{name}"
        );
    }
    for name in [
        "SAP Crystal Reports runtime engine for .NET Framework (64-bit)",
        "SAPIEN PowerShell Studio 2024",
    ] {
        assert!(
            !set.matching(name).iter().any(|r| r.name == "SAP GUI"),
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
                r"AppData\Roaming\SAP\Common"
            )
            .unwrap(),
            is_dir: true,
            owner: Some(sid.clone()),
        }]
    );
    assert_eq!(
        t.registry,
        [RegTarget {
            hive: RegHive::User(sid.clone()),
            key: r"SOFTWARE\SAP".into(),
            view: RegView::Native,
            owner: Some(sid),
        }]
    );
    assert!(t.excludes.is_empty());
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}
