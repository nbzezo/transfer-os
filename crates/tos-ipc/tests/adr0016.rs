//! ADR 0016 mục 7: trường IPC của gửi trước / chuyển tăng dần, mã lỗi, tương thích JSON cũ.

use tos_ipc::*;
use tos_model::{Arch, MachineInfo};

fn request(json: &str) -> Call {
    match decode(json).unwrap() {
        Frame::Request(r) => r.call,
        f => panic!("{f:?}"),
    }
}

fn round_trip(f: &Frame) {
    let line = encode(f);
    assert_eq!(&decode(line.trim_end()).unwrap(), f, "{line}");
}

#[test]
fn start_accepts_old_and_new_forms() {
    // GUI trước ADR 0016 gửi `start` không có `params`.
    for json in [
        r#"{"frame":"request","id":1,"method":"start"}"#,
        r#"{"frame":"request","id":1,"method":"start","params":null}"#,
    ] {
        assert_eq!(request(json), Call::Start(None), "{json}");
    }
    assert_eq!(
        request(r#"{"frame":"request","id":1,"method":"start","params":{}}"#),
        Call::Start(Some(StartOptions::default()))
    );
    assert_eq!(
        request(
            r#"{"frame":"request","id":1,"method":"start","params":{"base":"goi-nen","presync":false}}"#
        ),
        Call::Start(Some(StartOptions {
            base: Some("goi-nen".into()),
            presync: false,
            password: None,
        }))
    );
    for call in [
        Call::Start(None),
        Call::Start(Some(StartOptions {
            base: None,
            presync: true,
            password: None,
        })),
    ] {
        round_trip(&Frame::Request(Request { id: 3, call }));
    }
    // Mặc định không ghi trường nào.
    let json = serde_json::to_string(&StartOptions::default()).unwrap();
    assert_eq!(json, "{}");
}

#[test]
fn export_and_import_take_optional_base() {
    assert_eq!(
        request(r#"{"frame":"request","id":1,"method":"export_to","params":{"dir":"E:\\"}}"#),
        Call::ExportTo {
            dir: "E:\\".into(),
            base_dir: None,
            presync: false,
            password: None,
        }
    );
    assert_eq!(
        request(r#"{"frame":"request","id":1,"method":"import_from","params":{"dir":"E:\\goi"}}"#),
        Call::ImportFrom {
            dir: "E:\\goi".into(),
            base_dir: None,
            password: None,
        }
    );
    for call in [
        Call::ExportTo {
            dir: "E:\\".into(),
            base_dir: Some("E:\\goi-nen".into()),
            presync: false,
            password: None,
        },
        Call::ExportTo {
            dir: "E:\\".into(),
            base_dir: None,
            presync: true,
            password: None,
        },
        Call::ImportFrom {
            dir: "E:\\goi-moi".into(),
            base_dir: Some("E:\\goi-nen".into()),
            password: None,
        },
    ] {
        round_trip(&Frame::Request(Request { id: 4, call }));
    }
}

#[test]
fn package_ready_carries_base_and_presync() {
    let source = MachineInfo {
        hostname: "MAY-CU".into(),
        os_product: "Windows 11 Pro".into(),
        os_build: 26100,
        os_display_version: "24H2".into(),
        arch: Arch::X64,
        locale: "vi-VN".into(),
    };
    let ready = |base: Option<&str>, presync| {
        Frame::Event(Event::PackageReady {
            package_id: "goi-moi".into(),
            source: source.clone(),
            total_items: 2,
            total_bytes: 10,
            base: base.map(Into::into),
            presync,
            encrypted: false,
        })
    };
    round_trip(&ready(Some("goi-nen"), false));
    round_trip(&ready(None, true));
    // Gói đầy đủ: JSON như trước ADR 0016.
    let line = encode(&ready(None, false));
    assert!(
        !line.contains("\"base\"") && !line.contains("\"presync\""),
        "{line}"
    );
}

#[test]
fn target_info_lists_base_candidates() {
    let old = r#"{"drives":[],"program_files_drive":"C","program_files_x86_drive":"C",
        "program_data_drive":"C","profiles_drive":"C","journal_drive":"C"}"#;
    let info: TargetInfo = serde_json::from_str(old).unwrap();
    assert!(info.base_candidates.is_empty());
    let mut with = info.clone();
    with.base_candidates.push(BaseCandidate {
        package_id: "goi-nen".into(),
        created_unix: 1_765_000_000,
        source_hostname: "MAY-CU".into(),
    });
    let json = serde_json::to_string(&with).unwrap();
    assert!(json.contains(r#""base_candidates":[{"package_id":"goi-nen","created_unix":1765000000,"source_hostname":"MAY-CU"}]"#), "{json}");
    assert_eq!(serde_json::from_str::<TargetInfo>(&json).unwrap(), with);
    assert!(
        !serde_json::to_string(&info)
            .unwrap()
            .contains("base_candidates")
    );
}

#[test]
fn base_error_codes() {
    for (code, name) in [
        (ErrorCode::BaseMissing, "base_missing"),
        (ErrorCode::BaseMismatch, "base_mismatch"),
        (ErrorCode::BaseAlreadyApplied, "base_already_applied"),
    ] {
        assert_eq!(serde_json::to_value(code).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<ErrorCode>(name.into()).unwrap(),
            code
        );
    }
}

#[test]
fn protocol_version_unchanged() {
    // Trường mới đều tùy chọn, `start` cũ vẫn giải được: không tăng phiên bản pipe.
    assert_eq!(PROTOCOL_VERSION, 1);
}
