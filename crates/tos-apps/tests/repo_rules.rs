//! Kiểm toàn bộ thư mục `rules/` của repo qua API công khai.

use std::path::Path;

use tos_apps::{is_winget_id, load_rules};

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
