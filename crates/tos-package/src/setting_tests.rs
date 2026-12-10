//! ADR 0010: luồng dữ liệu của mục cài đặt (`SettingItem::streams`): validate, ghi, đọc, tiếp tục.
//! Module con của `rw_tests` để dùng lại `Mem`, `Data`, `package`, `write`, `bytes`.

use std::collections::BTreeSet;
use std::io::Read;

use tos_model::*;

use super::{Data, Files, Mem, bytes, package, set_version, write};
use crate::write::write_with;
use crate::*;

const SETTING: ItemId = ItemId(100);

fn source(name: &str) -> LogicalPath {
    // Tên luồng sai (`..`, `a:b`) không được làm hỏng đường dẫn: test đó chỉ thử tên luồng.
    let file = format!("f{}.ttf", name.len());
    LogicalPath::new(PathRoot::Drive('C'), format!(r"Windows\Fonts\{file}")).unwrap()
}

fn stream(name: &str, size: u64) -> SettingStream {
    SettingStream {
        name: name.into(),
        size,
        source: source(name),
    }
}

fn setting_item(id: ItemId, payload: serde_json::Value, streams: Vec<SettingStream>) -> Item {
    Item {
        id,
        group: "Phông chữ".into(),
        context: RunContext::Admin,
        owner: None,
        kind: ItemKind::Setting(SettingItem {
            kind: SettingKind::Font,
            name: format!("font {}", id.0),
            payload,
            streams,
        }),
    }
}

/// Gói có hai file thường (để luồng cài đặt nằm giữa dòng khối) và mục cài đặt `SETTING` với
/// các luồng cho trước, cộng một mục cài đặt không có luồng.
fn package_with_setting(streams: Vec<(&str, Vec<u8>)>) -> (Manifest, Files) {
    let (mut m, mut data) = package(vec![(bytes(300, 1), vec![]), (bytes(50, 2), vec![])]);
    let decl = streams
        .iter()
        .map(|(n, d)| stream(n, d.len() as u64))
        .collect();
    m.items.insert(
        2,
        setting_item(SETTING, serde_json::json!({ "stream": "file" }), decl),
    );
    m.items.push(setting_item(
        ItemId(101),
        serde_json::json!({ "x": 1 }),
        vec![],
    ));
    for (n, d) in streams {
        data.insert((SETTING, Some(n.into())), d);
    }
    (m, data)
}

fn read_stream(mem: &Mem, id: ItemId, name: Option<&str>) -> Result<Vec<u8>, String> {
    let (_, mut reader) = PackageReader::open(mem.clone()).unwrap();
    let mut data = reader.item_data(id).ok_or("item_data = None")?;
    let mut out = vec![];
    data.stream(name)
        .map_err(|e| e.to_string())?
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

#[test]
fn setting_streams_round_trip_across_chunks() {
    // Một luồng dài hơn một khối (256), một luồng rỗng.
    let (m, data) = package_with_setting(vec![("file", bytes(700, 5)), ("rong", vec![])]);
    let mut mem = Mem::default();
    let index = write(&m, &data, &mut mem, 256).unwrap();

    let segs: Vec<_> = index
        .segments
        .iter()
        .filter(|s| s.item == SETTING)
        .collect();
    assert!(segs.iter().all(|s| s.stream.as_deref() == Some("file")));
    assert!(
        segs.iter().map(|s| s.chunk).collect::<BTreeSet<_>>().len() > 1,
        "luồng phải trải qua nhiều khối"
    );
    // Đọc lại đúng byte: file thường và cả hai luồng cài đặt.
    super::assert_reads_back(&mem, &m, &data);
    assert_eq!(read_stream(&mem, SETTING, Some("rong")).unwrap(), b"");

    let (_, mut reader) = PackageReader::open(mem.clone()).unwrap();
    let mut item = reader.item_data(SETTING).expect("mục cài đặt có luồng");
    let err = item.stream(None).err().unwrap().to_string();
    assert!(err.contains("không có luồng"), "{err}");
    assert!(
        reader.item_data(ItemId(101)).is_none(),
        "mục cài đặt không có luồng không có dữ liệu"
    );
}

#[test]
fn resume_does_not_resend_chunks_with_setting_streams() {
    let (m, data) = package_with_setting(vec![("file", bytes(2000, 9))]);
    let mut full = Mem::default();
    let all = write(&m, &data, &mut full, 256).unwrap();
    let with_setting: BTreeSet<u32> = all
        .segments
        .iter()
        .filter(|s| s.item == SETTING)
        .map(|s| s.chunk)
        .collect();

    // Đứt sau khi đã gửi một nửa số khối, trong đó có khối chứa luồng cài đặt.
    let cut = all.chunks.len() / 2;
    assert!(with_setting.iter().any(|&c| (c as usize) < cut));
    let mut mem = Mem {
        fail_at: Some(cut),
        ..Mem::default()
    };
    assert!(write(&m, &data, &mut mem, 256).is_err());
    let first = std::mem::take(&mut mem.puts);
    mem.fail_at = None;
    let index = write(&m, &data, &mut mem, 256).unwrap();
    assert_eq!(index, all, "cùng manifest → cùng khối, cùng băm");
    assert!(
        mem.puts.iter().all(|n| !first.contains(n)),
        "khối đã có bị gửi lại"
    );
    assert_eq!(
        read_stream(&mem, SETTING, Some("file")).unwrap(),
        bytes(2000, 9)
    );
}

#[test]
fn setting_stream_size_must_match_manifest() {
    for len in [99, 101] {
        let (m, mut data) = package_with_setting(vec![("file", bytes(100, 0))]);
        data.insert((SETTING, Some("file".into())), bytes(len, 0));
        let err = write(&m, &data, &mut Mem::default(), 256).unwrap_err();
        let err = err.to_string();
        assert!(
            err.contains("đổi kích thước") && err.contains("font 100"),
            "{err}"
        );
    }
}

#[test]
fn declared_setting_stream_without_segments_fails_on_read() {
    let (m, data) = package_with_setting(vec![("file", bytes(10, 0)), ("rong", vec![])]);
    let mut mem = Mem::default();
    write(&m, &data, &mut mem, 256).unwrap();
    let mut index: PackageIndex = serde_json::from_slice(&mem.blobs[INDEX]).unwrap();
    index.segments.retain(|s| s.item != SETTING);
    mem.blobs
        .insert(INDEX.into(), serde_json::to_vec(&index).unwrap());
    // Bản 4 từ chối ngay khi mở (ADR 0016 mục 3); bản 1–3: mục không nằm trong gói, lỗi khi đọc.
    let err = PackageReader::open(mem.clone()).err().unwrap();
    assert!(err.to_string().contains("thiếu dữ liệu"), "{err}");
    set_version(&mut mem, 3);
    let err = read_stream(&mem, SETTING, Some("file")).unwrap_err();
    assert!(err.contains("không chứa dữ liệu"), "{err}");
    // Luồng rỗng không cần đoạn nào.
    assert_eq!(read_stream(&mem, SETTING, Some("rong")).unwrap(), b"");
}

#[test]
fn writer_only_writes_current_schema_version() {
    // Writer chỉ ghi bản hiện tại (4 từ ADR 0016): bản 1–3 và bản sau đều bị từ chối.
    assert_eq!(SCHEMA_VERSION, 4);
    for v in [1, 2, 3, 5] {
        let (mut m, data) = package_with_setting(vec![]);
        m.schema_version = v;
        let err = write(&m, &data, &mut Mem::default(), 256).unwrap_err();
        assert!(err.to_string().contains("bản 4"), "{err}");
    }
    let (m, data) = package_with_setting(vec![]);
    let mut mem = Mem::default();
    write(&m, &data, &mut mem, 256).unwrap();
    let written: Manifest = serde_json::from_slice(&mem.blobs[MANIFEST]).unwrap();
    assert_eq!(written.schema_version, 4);
}

/// Gói bản 1 do bản cũ ghi: nội dung font nằm trong payload dạng base64 (> 64 KiB), không có luồng.
#[test]
fn version_1_package_with_large_base64_payload_still_opens() {
    let (mut m, _) = package(vec![]);
    m.schema_version = 1;
    let base64 = "QUJD".repeat(40_000); // 160 KB
    m.items.push(setting_item(
        SETTING,
        serde_json::json!({ "file_name": "a.ttf", "data": base64 }),
        vec![],
    ));
    let index = PackageIndex {
        package_id: m.package_id.clone(),
        chunks: vec![],
        segments: vec![],
    };
    let mut mem = Mem::default();
    mem.blobs
        .insert(MANIFEST.into(), serde_json::to_vec(&m).unwrap());
    mem.blobs
        .insert(INDEX.into(), serde_json::to_vec(&index).unwrap());
    let (back, mut reader) = PackageReader::open(mem).unwrap();
    assert_eq!(back, m);
    assert!(reader.item_data(SETTING).is_none());
}

// --- validate ---

fn empty_index(m: &Manifest) -> PackageIndex {
    PackageIndex {
        package_id: m.package_id.clone(),
        chunks: vec![],
        segments: vec![],
    }
}

fn manifest_with(version: u32, item: Item) -> Manifest {
    let (mut m, _) = package(vec![]);
    m.schema_version = version;
    m.items.push(item);
    m
}

fn check(
    version: u32,
    payload: serde_json::Value,
    streams: Vec<SettingStream>,
) -> Result<(), String> {
    let m = manifest_with(version, setting_item(SETTING, payload, streams));
    validate(&m, &empty_index(&m), None).map_err(|e| e.to_string())
}

#[test]
fn validate_accepts_versions_1_to_4_only() {
    // 2: gói trước ADR 0013 (thiếu trường app mới) vẫn đọc được; 3: ADR 0013; 4: ADR 0016.
    assert_eq!((MIN_SCHEMA_VERSION, SCHEMA_VERSION), (1, 4));
    for v in MIN_SCHEMA_VERSION..=SCHEMA_VERSION {
        check(v, serde_json::json!({}), vec![]).unwrap();
    }
    // Bản cũ gặp gói mới (và bản này gặp gói của bản sau): từ chối rõ ràng, không áp nửa chừng.
    for v in [0, SCHEMA_VERSION + 1] {
        let err = check(v, serde_json::json!({}), vec![]).unwrap_err();
        assert!(err.contains(&format!("phiên bản manifest {v}")), "{err}");
    }
}

#[test]
fn validate_rejects_bad_setting_streams() {
    let long = "a".repeat(33);
    for name in [
        ".",
        "..",
        "NUL",
        "Font",
        "a b",
        "a.",
        "a:b",
        "",
        long.as_str(),
    ] {
        let err = check(2, serde_json::json!({}), vec![stream(name, 1)]).unwrap_err();
        assert!(err.contains("tên luồng cài đặt"), "{name:?}: {err}");
    }
    let ok = "a".repeat(32);
    check(
        2,
        serde_json::json!({}),
        vec![stream(&ok, 1), stream("x_1-y", 0)],
    )
    .unwrap();

    let err = check(
        2,
        serde_json::json!({}),
        vec![stream("file", 1), stream("file", 2)],
    )
    .unwrap_err();
    assert!(err.contains("trùng luồng"), "{err}");

    let many = (0..=MAX_SETTING_STREAMS)
        .map(|i| stream(&format!("s{i}"), 1))
        .collect();
    let err = check(2, serde_json::json!({}), many).unwrap_err();
    assert!(err.contains("quá nhiều luồng"), "{err}");
    let max = (0..MAX_SETTING_STREAMS)
        .map(|i| stream(&format!("s{i}"), 1))
        .collect();
    check(2, serde_json::json!({}), max).unwrap();

    let mut escape = stream("file", 1);
    escape.source.rel = r"..\..\x".into();
    assert!(check(2, serde_json::json!({}), vec![escape]).is_err());
}

#[test]
fn validate_payload_cap_applies_from_version_2() {
    // `{"d":"…"}` = 8 byte + nội dung.
    let at_cap = serde_json::json!({ "d": "x".repeat(MAX_SETTING_PAYLOAD - 8) });
    assert_eq!(
        serde_json::to_vec(&at_cap).unwrap().len(),
        MAX_SETTING_PAYLOAD
    );
    let over = serde_json::json!({ "d": "x".repeat(MAX_SETTING_PAYLOAD - 7) });
    // Trần áp cho mọi bản ≥ 2 (gồm 3 của ADR 0013, 4 của ADR 0016).
    for v in [2, 3, 4] {
        check(v, at_cap.clone(), vec![]).unwrap();
        let err = check(v, over.clone(), vec![]).unwrap_err();
        assert!(err.contains("quá lớn") && !err.contains("xxx"), "{err}");
    }
    check(1, over, vec![]).unwrap();
}

/// ADR 0013 mục 8: manifest bản 2 dạng JSON, có app cũ (thiếu mọi trường mới, có `winget_id`), vẫn qua `validate`.
#[test]
fn version_2_manifest_with_old_app_still_validates() {
    let (m, _) = package(vec![]);
    let mut v = serde_json::to_value(&m).unwrap();
    v["schema_version"] = serde_json::json!(2);
    v["apps"] = serde_json::json!([{
        "id": 4, "name": "Zalo", "version": "24.1", "publisher": "VNG", "install_dir": null,
        "sources": ["uninstall_key"], "winget_id": "VNG.ZaloPC", "tier": "green",
        "reasons": [], "strategy": "reinstall", "components": []
    }]);
    let old: Manifest = serde_json::from_value(v).unwrap();
    assert_eq!(old.schema_version, 2);
    assert!(old.apps[0].scope.is_none() && old.apps[0].winget_match.is_none());
    validate(&old, &empty_index(&old), None).unwrap();
}

#[test]
fn validate_rejects_streams_in_version_1() {
    let err = check(1, serde_json::json!({}), vec![stream("file", 1)]).unwrap_err();
    assert!(err.contains("bản 1"), "{err}");
}

fn seg(stream: Option<&str>, offset: u64, len: u64, file_offset: u64) -> Segment {
    Segment {
        item: SETTING,
        stream: stream.map(Into::into),
        chunk: 0,
        offset,
        len,
        file_offset,
        base: false,
    }
}

#[test]
fn validate_checks_setting_segments_like_file_segments() {
    let m = manifest_with(
        2,
        setting_item(
            SETTING,
            serde_json::json!({}),
            vec![stream("file", 10), stream("rong", 0)],
        ),
    );
    let index = |segments| PackageIndex {
        chunks: vec![ChunkInfo {
            n: 0,
            blake3: "0".repeat(64),
            raw_size: 20,
            stored_size: 5,
        }],
        segments,
        ..empty_index(&m)
    };
    validate(
        &m,
        &index(vec![seg(Some("file"), 0, 4, 0), seg(Some("file"), 4, 6, 4)]),
        None,
    )
    .unwrap();
    // Luồng không có đoạn nào: mục không nằm trong gói (hợp lệ, lỗi khi đọc).
    validate(&m, &index(vec![]), None).unwrap();

    let bad = [
        vec![seg(Some("file"), 0, 9, 0)], // thiếu 1 byte
        vec![seg(Some("file"), 0, 6, 0), seg(Some("file"), 4, 6, 4)], // chồng nhau
        vec![seg(Some("file"), 15, 10, 0)], // vượt khối
        vec![seg(Some("file"), 0, 11, 0)], // vượt luồng
        vec![seg(None, 0, 10, 0)],        // mục cài đặt không có luồng chính
        vec![seg(Some("khac"), 0, 10, 0)], // luồng không khai báo
    ];
    for (i, segs) in bad.into_iter().enumerate() {
        assert!(validate(&m, &index(segs), None).is_err(), "case {i}");
    }
}

/// `Data` dùng chung với file thường: mục cài đặt chỉ được hỏi luồng tên.
#[test]
fn writer_asks_only_for_declared_setting_streams() {
    let (m, data) = package_with_setting(vec![("file", bytes(5, 0))]);
    let mut asked = vec![];
    write_with(
        &m,
        |item| {
            asked.push(item.id);
            Ok(Data(&data, item.id))
        },
        &mut Mem::default(),
        256,
    )
    .unwrap();
    assert!(asked.contains(&SETTING));
    assert!(
        !asked.contains(&ItemId(101)),
        "mục không có luồng không cần mở"
    );
}
