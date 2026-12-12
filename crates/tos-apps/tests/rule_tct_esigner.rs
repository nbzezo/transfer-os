//! Test cho quy tắc `rules/apps/tct-esigner.json` (P4-7 đợt 2), theo mẫu `rule_winrar.rs`.

use std::path::{Path, PathBuf};

use tos_apps::rules::RuleSet;
use tos_apps::{AppRule, slug};
use tos_model::{Sid, UserProfile};

const SLUG: &str = "tct-esigner";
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
    assert_eq!(rule.winget_id.as_deref(), None);
}

#[test]
fn matches_assumed_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Phần mềm ký số của cổng thuế. Tên hiển thị chưa xác nhận trên máy thật (giả định theo tên bộ cài "eSigner", "TCT SigningHub"); thay bằng tên trong khóa Uninstall khi có.
    for name in [
        "eSigner",
        "eSigner 1.1.0",
        "TCT SigningHub",
        "TCT SigningHub 1.0.2",
    ] {
        assert_eq!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("TCT eSigner"),
            "{name}"
        );
    }
    // App khác có tên gần giống không được khớp quy tắc này.
    for name in [
        "VNPT-CA Plugin",
        "VNPT-CA eSign Client",
        "Viettel Token Manager",
        "SSL.com eSigner CodeSignTool",
        // Sản phẩm khác cùng chữ đầu "eSigner": chỉ nhận "eSigner" kèm số phiên bản.
        "eSigner IS Barclays Suite MSIs",
    ] {
        assert_ne!(
            set.match_app(name).map(|r| r.name.as_str()),
            Some("TCT eSigner"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    assert!(t.files.is_empty());
    assert!(t.excludes.is_empty());
    assert!(t.registry.is_empty());
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
    // Chỉ cài lại: không chép chứng thư, khóa hay cấu hình nào (khóa nằm trong token), phải có việc làm tay.
    assert!(!t.post.is_empty());
}
