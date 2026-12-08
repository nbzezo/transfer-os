//! JSON Schema của hợp đồng nằm trong `docs/schema/` để GUI và người review đọc.
//! Test này hỏng khi kiểu Rust đổi mà schema chưa được tạo lại.
//! Tạo lại: `$env:UPDATE_SCHEMA=1; cargo test -p tos-ipc --test schema`

use std::path::PathBuf;

use schemars::{JsonSchema, schema_for};

fn check<T: JsonSchema>(file: &str) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema");
    let path = dir.join(file);
    let want = serde_json::to_string_pretty(&schema_for!(T)).unwrap() + "\n";
    if std::env::var_os("UPDATE_SCHEMA").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, &want).unwrap();
        return;
    }
    let have = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        have == want,
        "{file} đã cũ. Chạy: $env:UPDATE_SCHEMA=1; cargo test -p tos-ipc --test schema"
    );
}

#[test]
fn schemas_up_to_date() {
    check::<tos_model::Manifest>("manifest.schema.json");
    check::<tos_model::Plan>("plan.schema.json");
    check::<tos_model::Report>("report.schema.json");
    check::<tos_package::PackageIndex>("index.schema.json");
    check::<tos_ipc::Frame>("ipc-frame.schema.json");
}
