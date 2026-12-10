//! Quy tắc `rules/apps/libreoffice.json`: nhạy cảm (mật khẩu đã lưu, mã hóa bằng mật khẩu chính).

use std::path::{Path, PathBuf};
use tos_apps::rules::{FileTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, Sid, UserProfile};

const SLUG: &str = "libreoffice";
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
        Some("TheDocumentFoundation.LibreOffice")
    );
    assert_eq!(rule.source, "tos");
    assert!(rule.sensitive);
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    for name in ["LibreOffice 24.8.2.1", "LibreOffice 7.6.7.2"] {
        assert!(
            set.matching(name).iter().any(|r| r.name == "LibreOffice"),
            "{name}"
        );
    }
    for name in [
        "Apache OpenOffice 4.1.15",
        "ONLYOFFICE Desktop Editors 8.2.0 (x64)",
    ] {
        assert!(
            !set.matching(name).iter().any(|r| r.name == "LibreOffice"),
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
                r"AppData\Roaming\LibreOffice\4\user"
            )
            .unwrap(),
            is_dir: true,
            owner: Some(sid.clone()),
        }]
    );
    assert!(t.registry.is_empty() && t.excludes.is_empty());
    assert!(t.sensitive);
    assert!(t.stop_processes.is_empty());
}
