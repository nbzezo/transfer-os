//! ADR 0010: `SettingItem::streams`, `SettingStream`, phiên bản manifest, `ApplyContext::manifest_version`.

use serde_json::json;
use tos_model::{
    ApplyContext, Item, ItemKind, LogicalPath, MAX_SETTING_PAYLOAD, MAX_SETTING_STREAMS,
    MIN_SCHEMA_VERSION, PathRoot, SCHEMA_VERSION, SettingItem, SettingKind, SettingStream, Sid,
};

#[test]
fn versions_and_caps() {
    // ADR 0013 tăng lên 3, ADR 0016 lên 4; bên đọc vẫn nhận từ 1.
    assert_eq!(SCHEMA_VERSION, 4);
    assert_eq!(MIN_SCHEMA_VERSION, 1);
    assert_eq!(MAX_SETTING_PAYLOAD, 64 * 1024);
    assert_eq!(MAX_SETTING_STREAMS, 16);
    assert_eq!(ApplyContext::default().manifest_version, 0, "0 = không rõ");
}

/// Hai JSON mẫu trong ADR 0010 mục 1 giải mã được và khứ hồi.
#[test]
fn adr_samples_round_trip() {
    let font = r#"{"id":120,"group":"Phông chữ","context":"admin","owner":null,
 "kind":{"type":"setting","kind":"font","name":"Roboto Bold (TrueType)",
   "payload":{"file_name":"Roboto-Bold.ttf","stream":"file"},
   "streams":[{"name":"file","size":167404,
     "source":{"root":{"kind":"drive","value":"C"},"rel":"Windows\\Fonts\\Roboto-Bold.ttf"}}]}}"#;
    let wallpaper = r#"{"id":121,"group":"Cá nhân hóa","context":"user","owner":"S-1-5-21-1-2-3-1001",
 "kind":{"type":"setting","kind":"personalization","name":"Hình nền và màu",
   "payload":{"values":[],"wallpaper":{"file_name":"beach.jpg","stream":"wallpaper"}},
   "streams":[{"name":"wallpaper","size":2483117,
     "source":{"root":{"kind":"drive","value":"D"},"rel":"Pictures\\beach.jpg"}}]}}"#;

    let item: Item = serde_json::from_str(font).unwrap();
    let ItemKind::Setting(s) = &item.kind else {
        panic!("phải là cài đặt")
    };
    assert_eq!(s.kind, SettingKind::Font);
    assert_eq!(
        s.streams,
        [SettingStream {
            name: "file".into(),
            size: 167_404,
            source: LogicalPath::new(PathRoot::Drive('C'), r"Windows\Fonts\Roboto-Bold.ttf")
                .unwrap(),
        }]
    );
    let back: Item = serde_json::from_str(&serde_json::to_string(&item).unwrap()).unwrap();
    assert_eq!(back, item);

    let item: Item = serde_json::from_str(wallpaper).unwrap();
    assert_eq!(item.owner, Some(Sid("S-1-5-21-1-2-3-1001".into())));
    let ItemKind::Setting(s) = &item.kind else {
        panic!("phải là cài đặt")
    };
    assert_eq!(s.streams[0].source.root, PathRoot::Drive('D'));
}

/// Manifest bản 1 (không có `streams`) đọc được; mục không có luồng ghi ra JSON như bản 1.
#[test]
fn streams_is_optional_on_the_wire() {
    let v1 =
        json!({ "kind": "font", "name": "a", "payload": { "file_name": "a.ttf", "data": "QUJD" } });
    let s: SettingItem = serde_json::from_value(v1.clone()).unwrap();
    assert!(s.streams.is_empty());
    assert_eq!(
        serde_json::to_value(&s).unwrap(),
        v1,
        "không thêm `streams: []`"
    );
}

#[test]
fn stream_names() {
    let long = "a".repeat(32);
    for ok in ["file", "wallpaper", "s0", "a_b-c", long.as_str()] {
        assert!(SettingStream::valid_name(ok), "{ok}");
    }
    let too_long = "a".repeat(33);
    for bad in [
        "",
        ".",
        "..",
        "NUL",
        "nul.",
        "a ",
        "a.b",
        "File",
        "a/b",
        "a\\b",
        "a:b",
        "đ",
        too_long.as_str(),
    ] {
        assert!(!SettingStream::valid_name(bad), "{bad:?}");
    }
}

/// ADR 0008: `Debug` của mục có luồng vẫn ẩn payload; luồng chỉ có tên, kích thước, nguồn.
#[test]
fn debug_shows_streams_but_not_payload() {
    const SECRET: &str = "test-password";
    let s = SettingItem {
        kind: SettingKind::Font,
        name: "Roboto".into(),
        payload: json!({ "stream": "file", "data": SECRET }),
        streams: vec![SettingStream {
            name: "file".into(),
            size: 7,
            source: LogicalPath::new(PathRoot::Drive('C'), r"Windows\Fonts\r.ttf").unwrap(),
        }],
    };
    let d = format!("{s:?}");
    assert!(!d.contains(SECRET), "{d}");
    assert!(
        d.contains("payload: <ẩn>") && d.contains("\"file\"") && d.contains("size: 7"),
        "{d}"
    );
}
