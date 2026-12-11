//! Kiểm tra quy tắc rules/apps/foxit-pdf-reader.json (P4-7). Chưa chép gì, chỉ cài lại và hướng dẫn (`post`): không chép
//! `%APPDATA%\Foxit Software` (dữ liệu tài khoản Foxit, bộ nhớ đệm, chữ ký tay), không chép `HKCU\SOFTWARE\Foxit Software`
//! (khóa chung mọi sản phẩm Foxit, chưa xác minh không có thông tin đăng nhập; chờ lượt VM).

use std::path::{Path, PathBuf};

use tos_apps::never::overlaps;
use tos_apps::rules::RuleSet;
use tos_apps::{AppRule, slug};
use tos_model::{Sid, UserProfile};

const SLUG: &str = "foxit-pdf-reader";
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
    assert_eq!(rule.winget_id.as_deref(), Some("Foxit.FoxitReader"));
    assert_eq!(rule.source, "tos");
    assert!(!rule.sensitive);
    assert!(rule.files.is_empty());
    assert!(!rule.notes.is_empty());
    assert!(!rule.post.is_empty());
}

#[test]
fn matches_real_display_names_only() {
    let set = RuleSet::load(&rules_dir()).unwrap();
    // Tên hiển thị bản mới (từ 10.0) và bản cũ.
    for name in ["Foxit PDF Reader", "Foxit Reader", "Foxit Reader 9.7.1"] {
        assert_eq!(
            matched(&set, name).as_deref(),
            Some("Foxit PDF Reader"),
            "{name}"
        );
    }
    // Foxit PDF Editor (PhantomPDF) là app trả phí khác, mã winget khác.
    for name in [
        "Foxit PDF Editor",
        "Foxit PhantomPDF",
        "Adobe Acrobat (64-bit)",
        "PDF-XChange Editor",
    ] {
        assert_ne!(
            matched(&set, name).as_deref(),
            Some("Foxit PDF Reader"),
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
    assert!(!this_rule().post.is_empty(), "hướng dẫn làm tay");
    assert!(!t.sensitive);
    assert!(t.stop_processes.is_empty());
}

#[test]
fn never_copies_account_data() {
    let rule = this_rule();
    for never in [
        r"%APPDATA%\Foxit Software",
        r"%LOCALAPPDATA%\Foxit Software",
    ] {
        for f in &rule.files {
            assert!(!overlaps(never, f), "{f} chạm {never}");
        }
    }
    for never in [
        r"HKCU\SOFTWARE\Foxit Software",
        r"HKCU\SOFTWARE\Foxit Software\Foxit PDF Reader",
    ] {
        for k in &rule.registry {
            assert!(!overlaps(never, k), "{k} chạm {never}");
        }
    }
}
