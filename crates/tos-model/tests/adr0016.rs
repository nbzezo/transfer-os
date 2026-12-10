//! ADR 0016 mục 2: manifest bản 4 (`base`, `presync`, `BaseRef`), `ModelError::BaseMissing`/`BaseMismatch`.

use tos_model::{BaseRef, MIN_SCHEMA_VERSION, Manifest, ModelError, SCHEMA_VERSION};

const V3: &str = r#"{"schema_version":3,"package_id":"goi-nen","created_unix":0,
  "source":{"hostname":"MAY-CU","os_product":"Windows 11 Pro","os_build":26100,"os_display_version":"24H2",
    "arch":"x64","locale":"vi-VN"},
  "users":[],"items":[],"apps":[]}"#;

#[test]
fn version_4() {
    assert_eq!((MIN_SCHEMA_VERSION, SCHEMA_VERSION), (1, 4));
}

#[test]
fn old_manifest_has_no_base_and_round_trips_unchanged() {
    let m: Manifest = serde_json::from_str(V3).unwrap();
    assert_eq!((m.base.as_ref(), m.presync), (None, false));
    let json = serde_json::to_string(&m).unwrap();
    assert!(
        !json.contains("\"base\"") && !json.contains("\"presync\""),
        "{json}"
    );
}

#[test]
fn base_and_presync_round_trip() {
    let mut m: Manifest = serde_json::from_str(V3).unwrap();
    m.schema_version = 4;
    m.package_id = "goi-moi".into();
    m.base = Some(BaseRef {
        package_id: "goi-nen".into(),
        index_blake3: "a".repeat(64),
        manifest_blake3: "b".repeat(64),
    });
    let v = serde_json::to_value(&m).unwrap();
    assert_eq!(v["base"]["package_id"], "goi-nen");
    assert_eq!(v["base"]["index_blake3"], "a".repeat(64));
    assert!(v.get("presync").is_none());
    assert_eq!(serde_json::from_value::<Manifest>(v).unwrap(), m);

    let mut presync: Manifest = serde_json::from_str(V3).unwrap();
    presync.schema_version = 4;
    presync.presync = true;
    let v = serde_json::to_value(&presync).unwrap();
    assert_eq!(v["presync"], true);
    assert_eq!(serde_json::from_value::<Manifest>(v).unwrap(), presync);
}

#[test]
fn base_errors_are_distinct_variants() {
    let missing = ModelError::BaseMissing("x".into());
    let mismatch = ModelError::BaseMismatch("y".into());
    assert!(matches!(missing, ModelError::BaseMissing(_)));
    assert!(matches!(mismatch, ModelError::BaseMismatch(_)));
    assert!(missing.to_string().contains("thiếu gói nền"));
    assert!(mismatch.to_string().contains("gói nền không khớp"));
}
