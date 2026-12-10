//! ADR 0015 mục 7, ADR 0016 mục 5 (P6-1b): mở gói mã hóa nhận qua mạng (`Unlock`), liệt kê gói đã nhận
//! (`ListReceived`), `PackageLocked`. Mật khẩu thử sinh lúc chạy, không có hằng số trong mã.

use std::hash::{BuildHasher, RandomState};

use tos_ipc::*;

fn test_password() -> String {
    let a = RandomState::new().hash_one(std::time::SystemTime::now());
    format!("thu-{a:016x}")
}

fn request(json: &str) -> Call {
    match decode(json).unwrap() {
        Frame::Request(r) => r.call,
        f => panic!("{f:?}"),
    }
}

fn round_trip(f: &Frame) {
    let line = encode(f);
    assert_eq!(&decode(line.trim_end()).unwrap(), f);
}

const ID: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn unlock_takes_package_id_and_optional_password() {
    let pw = test_password();
    let json = format!(
        r#"{{"frame":"request","id":1,"method":"unlock","params":{{"package_id":"{ID}","password":"{pw}"}}}}"#
    );
    let Call::Unlock {
        package_id,
        password: Some(password),
    } = request(&json)
    else {
        panic!("phải là unlock có mật khẩu")
    };
    assert_eq!(package_id, ID);
    assert_eq!(password.expose(), pw);

    // Mở lại gói rõ đã nhận: không có mật khẩu (thiếu trường hay `null` đều là `None`), không ghi trường.
    for json in [
        format!(
            r#"{{"frame":"request","id":1,"method":"unlock","params":{{"package_id":"{ID}"}}}}"#
        ),
        format!(
            r#"{{"frame":"request","id":1,"method":"unlock","params":{{"package_id":"{ID}","password":null}}}}"#
        ),
    ] {
        assert_eq!(
            request(&json),
            Call::Unlock {
                package_id: ID.into(),
                password: None,
            }
        );
    }
    let plain = encode(&Frame::Request(Request {
        id: 1,
        call: Call::Unlock {
            package_id: ID.into(),
            password: None,
        },
    }));
    assert!(!plain.contains("password"), "{plain}");

    // Không có trường đường dẫn: thiếu mã gói, hay đưa đường dẫn thay mã gói, là lỗi; lỗi không lộ mật khẩu.
    for bad in [
        format!(r#"{{"frame":"request","id":1,"method":"unlock","params":{{"password":"{pw}"}}}}"#),
        format!(
            r#"{{"frame":"request","id":1,"method":"unlock","params":{{"dir":"E:\\goi","password":"{pw}"}}}}"#
        ),
    ] {
        let e = decode(&bad).unwrap_err();
        assert!(!e.to_string().contains(&pw), "lộ mật khẩu: {e}");
    }

    let f = Frame::Request(Request {
        id: 2,
        call: Call::Unlock {
            package_id: ID.into(),
            password: Some(Secret::new(pw.clone())),
        },
    });
    round_trip(&f);
    assert_eq!(
        encode(&f).trim_end(),
        format!(
            r#"{{"frame":"request","id":2,"method":"unlock","params":{{"package_id":"{ID}","password":"{pw}"}}}}"#
        )
    );
}

/// ADR 0008 / ADR 0015 mục 7: `{:?}` của khung `Unlock` (cả khung giải mã lại từ dây) không lộ mật khẩu.
#[test]
fn unlock_frame_hides_password_in_debug() {
    let pw = test_password();
    let f = Frame::Request(Request {
        id: 1,
        call: Call::Unlock {
            package_id: ID.into(),
            password: Some(Secret::new(pw.clone())),
        },
    });
    let back = decode(encode(&f).trim_end()).unwrap();
    for text in [format!("{f:?}"), format!("{f:#?}"), format!("{back:?}")] {
        assert!(!text.contains(&pw), "{text}");
        assert!(text.contains("<ẩn>"), "{text}");
    }
}

#[test]
fn list_received_and_reply() {
    assert_eq!(
        request(r#"{"frame":"request","id":1,"method":"list_received"}"#),
        Call::ListReceived
    );
    let opened = ReceivedPackage {
        package_id: ID.into(),
        received_unix: 1_765_400_000,
        encrypted: true,
        incremental: false,
        apply: ApplyState::None,
        opened: Some(OpenedInfo {
            source_hostname: "MAY-CU".into(),
            created_unix: 1_765_300_000,
            presync: true,
        }),
    };
    let locked = ReceivedPackage {
        package_id: "fedcba9876543210fedcba9876543210".into(),
        received_unix: 1_765_500_000,
        encrypted: true,
        incremental: true,
        apply: ApplyState::RolledBack,
        opened: None,
    };
    let f = Frame::Response(Response::Ok {
        id: 1,
        result: Reply::Received(vec![locked.clone(), opened]),
    });
    round_trip(&f);
    // Chưa đọc được manifest: không ghi `opened`.
    let line = encode(&Frame::Response(Response::Ok {
        id: 2,
        result: Reply::Received(vec![locked]),
    }));
    assert!(!line.contains("opened"), "{line}");
    assert!(line.contains(r#""type":"received""#), "{line}");
    assert!(line.contains(r#""apply":"rolled_back""#), "{line}");
    assert_eq!(MAX_RECEIVED_LISTED, 64);
}

#[test]
fn apply_state_wire_names() {
    for (s, wire) in [
        (ApplyState::None, "\"none\""),
        (ApplyState::Applying, "\"applying\""),
        (ApplyState::Applied, "\"applied\""),
        (ApplyState::RolledBack, "\"rolled_back\""),
    ] {
        assert_eq!(serde_json::to_string(&s).unwrap(), wire);
        assert_eq!(serde_json::from_str::<ApplyState>(wire).unwrap(), s);
    }
}

#[test]
fn package_locked_event_carries_only_package_id() {
    let f = Frame::Event(Event::PackageLocked {
        package_id: ID.into(),
    });
    round_trip(&f);
    assert_eq!(
        encode(&f).trim_end(),
        format!(r#"{{"frame":"event","event":"package_locked","data":{{"package_id":"{ID}"}}}}"#)
    );
}

/// Phương án B (ADR 0016 mục 6): gói chưa mở ở máy đích vẫn vào danh sách gói nền, tên máy rỗng, thời gian là lúc
/// nhận; `ReceivedPackage` thiếu `opened` (gói chưa mở) đọc thành `None`.
#[test]
fn unopened_packages_in_lists() {
    let unopened = BaseCandidate {
        package_id: ID.into(),
        created_unix: 1_765_400_000,
        source_hostname: String::new(),
    };
    let info: TargetInfo = serde_json::from_value(serde_json::json!({
        "drives": [],
        "program_files_drive": "C",
        "program_files_x86_drive": "C",
        "program_data_drive": "C",
        "profiles_drive": "C",
        "journal_drive": "C",
        "base_candidates": [
            {"package_id": ID, "created_unix": 1_765_400_000, "source_hostname": ""}
        ]
    }))
    .unwrap();
    assert_eq!(info.base_candidates, vec![unopened]);
    let f = Frame::Response(Response::Ok {
        id: 1,
        result: Reply::TargetInfo(info),
    });
    round_trip(&f);
    assert!(encode(&f).contains(r#""source_hostname":"""#));

    let got: ReceivedPackage = serde_json::from_value(serde_json::json!({
        "package_id": ID,
        "received_unix": 1_765_400_000,
        "encrypted": true,
        "incremental": false,
        "apply": "none"
    }))
    .unwrap();
    assert_eq!(got.opened, None);
    assert_eq!(got.apply, ApplyState::None);
}
