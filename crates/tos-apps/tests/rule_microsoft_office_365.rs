//! Quy tắc `rules/apps/microsoft-office-365.json`: chỉ chép `Options` của Word, Excel, PowerPoint; không chép
//! token, giấy phép Office (`Common\Identity`, `Licensing`) hay cả khóa `Office\16.0`/`Office\Common`. Thư mục:
//! mẫu (Normal.dotm), từ điển riêng, thư mục khởi động Word/Excel/PowerPoint.

use std::path::{Path, PathBuf};

use tos_apps::rules::{FileTarget, RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{LogicalPath, PathRoot, RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "microsoft-office-365";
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
    assert!(rule.license.is_some() && !rule.post.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    for name in [
        "Microsoft 365 Apps for business - en-us",
        "Microsoft Office Professional Plus 2019 - vi-vn",
        "Microsoft Office Home and Student 2016 - en-us",
    ] {
        assert!(
            set.matching(name)
                .iter()
                .any(|r| r.name == "Microsoft Office 365"),
            "{name}"
        );
    }
    for name in [
        "Microsoft OneDrive",
        "Microsoft Teams",
        "LibreOffice 24.8.2.1",
    ] {
        assert!(
            !set.matching(name)
                .iter()
                .any(|r| r.name == "Microsoft Office 365"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    // Không chép `Microsoft\Office` (lịch sử tài liệu Recent, nội dung chưa kiểm).
    let dirs = [
        "Templates",
        "UProof",
        "Proof",
        "Excel",
        "Word",
        "PowerPoint",
    ];
    assert_eq!(
        t.files,
        dirs.map(|d| FileTarget {
            path: LogicalPath::new(
                PathRoot::Profile(sid.clone()),
                format!(r"AppData\Roaming\Microsoft\{d}")
            )
            .unwrap(),
            is_dir: true,
            owner: Some(sid.clone()),
        })
    );
    assert!(t.excludes.is_empty());
    assert_eq!(
        t.registry,
        ["Word", "Excel", "PowerPoint"].map(|a| RegTarget {
            hive: RegHive::User(sid.clone()),
            key: format!(r"SOFTWARE\Microsoft\Office\16.0\{a}\Options"),
            view: RegView::Native,
            owner: Some(sid.clone()),
        })
    );
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}
