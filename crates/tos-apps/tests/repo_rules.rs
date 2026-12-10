//! Kiểm toàn bộ thư mục `rules/` của repo qua API công khai.

use std::path::Path;

use tos_apps::rules::RuleSet;
use tos_apps::{is_winget_id, load_rules};
use tos_model::{Sid, UserProfile};

/// Mọi file trong `rules/` của repo phải đọc được và hợp lệ.
#[test]
fn repo_rules_are_valid() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let rules = load_rules(&root.join("apps")).unwrap();
    assert!(rules.len() >= 100, "chỉ có {} quy tắc", rules.len());
    // Chép các file này của Chromium sang máy mới làm trình duyệt mất đăng nhập.
    for r in &rules {
        for f in &r.files {
            let bound = [r"\Login Data", r"\Local State", r"\Cookies", r"\Web Data"];
            assert!(!bound.iter().any(|b| f.ends_with(b)), "{}: {f}", r.name);
        }
    }

    let map: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(root.join("winget-map.json")).unwrap())
            .unwrap();
    for (name, id) in &map {
        assert!(!name.is_empty() && is_winget_id(id), "{name} -> {id}");
    }

    let excluded: Vec<String> =
        serde_json::from_str(&std::fs::read_to_string(root.join("excluded.json")).unwrap())
            .unwrap();
    assert!(excluded.iter().all(|p| !p.trim().is_empty()));
}

/// Mọi quy tắc của repo giải được cho hai user giả.
#[test]
fn repo_rules_resolve() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/apps");
    let set = RuleSet::load(&dir).unwrap();
    let users: Vec<UserProfile> = ["S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"]
        .into_iter()
        .enumerate()
        .map(|(i, s)| UserProfile {
            sid: Sid(s.into()),
            account: format!(r"MAY\u{i}"),
            profile_dir: format!(r"C:\Users\u{i}"),
            is_domain: false,
        })
        .collect();
    for r in set.rules() {
        let t = r.resolve(&users, None).unwrap();
        // Quy tắc chỉ hướng dẫn (không files/registry) phải có việc làm tay (`post`).
        assert!(
            !t.files.is_empty() || !t.registry.is_empty() || !t.post.is_empty(),
            "{}",
            r.name
        );
    }
    assert!(set.always_rules().count() >= 1);
}
