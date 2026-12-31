//! Kiểm tra quy tắc rules/apps/7-zip-settings.json (P4-7). Cài đặt 7-Zip nằm hết trong `HKCU\SOFTWARE\7-Zip`;
//! 7-Zip không lưu mật khẩu nén.

use std::path::{Path, PathBuf};

use tos_apps::never::overlaps;
use tos_apps::rules::{RegTarget, RuleSet};
use tos_apps::{AppRule, slug};
use tos_model::{RegHive, RegView, Sid, UserProfile};

const SLUG: &str = "7-zip-settings";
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

fn matched(set: &RuleSet, name: &str) -> Option<String> {
    set.match_app(name).map(|r| r.name.clone())
}

#[test]
fn file_is_valid() {
    let rule = this_rule();
    assert_eq!(rule.winget_id.as_deref(), Some("7zip.7zip"));
    assert_eq!(rule.source, "tos");
    assert!(!rule.sensitive);
    assert!(rule.files.is_empty());
    assert!(!rule.notes.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Bản MSI và bản exe, 64-bit và 32-bit.
    for name in [
        "7-Zip 24.08 (x64)",
        "7-Zip 24.08 (x64 edition)",
        "7-Zip 23.01",
    ] {
        assert_eq!(
            matched(&set, name).as_deref(),
            Some("7-Zip Settings"),
            "{name}"
        );
    }
    for name in [
        "WinRAR 7.01 (64-bit)",
        "PeaZip 9.9.1 (WIN64)",
        "WinZip 28.0 (64-bit)",
        "Bandizip",
    ] {
        assert_ne!(
            matched(&set, name).as_deref(),
            Some("7-Zip Settings"),
            "{name}"
        );
    }
}

#[test]
fn resolves_for_one_user() {
    let t = this_rule().resolve(&[user()], None).unwrap();
    let sid = Sid(USER.into());
    assert!(t.files.is_empty());
    assert!(t.excludes.is_empty());
    assert_eq!(
        t.registry,
        [RegTarget {
            hive: RegHive::User(sid.clone()),
            key: r"SOFTWARE\7-Zip".into(),
            view: RegView::Native,
            owner: Some(sid),
        }]
    );
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}

#[test]
fn never_copies_machine_keys() {
    // Chỉ khóa của user; khóa HKLM (đường dẫn cài, `Path64`) do trình cài trên máy mới ghi.
    let rule = this_rule();
    assert!(rule.registry.iter().all(|k| k.starts_with(r"HKCU\")));
    assert!(
        !rule
            .registry
            .iter()
            .any(|k| overlaps(r"HKLM\SOFTWARE\7-Zip", k))
    );
}
