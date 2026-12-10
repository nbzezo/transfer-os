//! ADR 0015 mục 7: mật khẩu gói qua IPC (`Secret`), mã lỗi mật khẩu, `PackageReady::encrypted`.
//! Mật khẩu thử sinh lúc chạy, không có hằng số trong mã.

use std::hash::{BuildHasher, RandomState};

use tos_ipc::*;
use tos_model::{Arch, MachineInfo};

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

#[test]
fn export_and_import_carry_optional_password() {
    let pw = test_password();
    // JSON trước ADR 0015 (không có `password`) vẫn đọc được: `None`.
    assert_eq!(
        request(r#"{"frame":"request","id":1,"method":"import_from","params":{"dir":"E:\\goi"}}"#),
        Call::ImportFrom {
            dir: "E:\\goi".into(),
            base_dir: None,
            password: None,
        }
    );
    let json = format!(
        r#"{{"frame":"request","id":2,"method":"export_to","params":{{"dir":"E:\\","password":"{pw}"}}}}"#
    );
    let Call::ExportTo {
        password: Some(got),
        ..
    } = request(&json)
    else {
        panic!("phải có mật khẩu")
    };
    assert_eq!(got.expose(), pw);

    for call in [
        Call::ExportTo {
            dir: "E:\\".into(),
            base_dir: None,
            presync: false,
            password: Some(Secret::new(pw.clone())),
        },
        Call::ImportFrom {
            dir: "E:\\goi".into(),
            base_dir: None,
            password: Some(Secret::new(pw.clone())),
        },
    ] {
        let f = Frame::Request(Request { id: 3, call });
        round_trip(&f);
        // Trên dây là chuỗi JSON thường.
        assert!(encode(&f).contains(&format!(r#""password":"{pw}""#)));
    }
    // Không mật khẩu: không ghi trường (JSON như trước).
    let line = encode(&Frame::Request(Request {
        id: 4,
        call: Call::ImportFrom {
            dir: "E:\\goi".into(),
            base_dir: None,
            password: None,
        },
    }));
    assert!(!line.contains("password"), "{line}");
}

/// ADR 0008 / ADR 0015 mục 7: `{:?}` của `Secret`, của `Call`, `Request`, `Frame` bao ngoài không lộ mật khẩu.
#[test]
fn secret_is_hidden_in_debug_of_frames() {
    let pw = test_password();
    let secret = Secret::new(pw.clone());
    assert_eq!(format!("{secret:?}"), "<ẩn>");
    let frames = [
        Frame::Request(Request {
            id: 1,
            call: Call::ExportTo {
                dir: "E:\\".into(),
                base_dir: None,
                presync: false,
                password: Some(secret.clone()),
            },
        }),
        Frame::Request(Request {
            id: 2,
            call: Call::ImportFrom {
                dir: "E:\\goi".into(),
                base_dir: None,
                password: Some(secret),
            },
        }),
    ];
    for f in &frames {
        for text in [format!("{f:?}"), format!("{f:#?}")] {
            assert!(!text.contains(&pw), "{text}");
            assert!(text.contains("<ẩn>"), "{text}");
        }
        // Khung giải mã lại từ dây cũng ẩn.
        let back = decode(encode(f).trim_end()).unwrap();
        assert!(!format!("{back:?}").contains(&pw));
    }
}

/// Khung hỏng mang mật khẩu (sai kiểu, trường lạ, chuỗi có ký tự thoát, cụt giữa chừng): lỗi giải mã không trích
/// mật khẩu.
#[test]
fn malformed_frames_do_not_leak_password() {
    let pw = test_password();
    let bad = [
        // Sai kiểu ở trường bên cạnh.
        format!(
            r#"{{"frame":"request","id":1,"method":"import_from","params":{{"dir":1,"password":"{pw}"}}}}"#
        ),
        // Mật khẩu đặt vào chỗ cần số.
        format!(r#"{{"frame":"request","id":"{pw}","method":"ping"}}"#),
        // Mật khẩu sai kiểu.
        format!(
            r#"{{"frame":"request","id":1,"method":"export_to","params":{{"dir":"E:\\","password":["{pw}"]}}}}"#
        ),
        // Ký tự thoát trong mật khẩu, khung cụt.
        format!(
            r#"{{"frame":"request","id":1,"method":"export_to","params":{{"dir":"E:\\","password":"{pw}\"\\"#
        ),
        // Biến thể lạ mang mật khẩu.
        format!(r#"{{"frame":"request","id":1,"method":"{pw}","params":{{}}}}"#),
    ];
    for line in &bad {
        let e = decode(line).unwrap_err();
        for text in [e.to_string(), format!("{e:?}")] {
            assert!(!text.contains(&pw), "lộ mật khẩu: {text}");
        }
    }
}

#[test]
fn password_error_codes_and_package_ready_encrypted() {
    for (code, wire) in [
        (ErrorCode::PasswordRequired, "\"password_required\""),
        (ErrorCode::WrongPassword, "\"wrong_password\""),
    ] {
        assert_eq!(serde_json::to_string(&code).unwrap(), wire);
    }
    let ready = |encrypted| {
        Frame::Event(Event::PackageReady {
            package_id: "goi".into(),
            source: MachineInfo {
                hostname: "MAY-CU".into(),
                os_product: "Windows 11 Pro".into(),
                os_build: 26100,
                os_display_version: "24H2".into(),
                arch: Arch::X64,
                locale: "vi-VN".into(),
            },
            total_items: 1,
            total_bytes: 1,
            base: None,
            presync: false,
            encrypted,
        })
    };
    for encrypted in [true, false] {
        let f = ready(encrypted);
        round_trip(&f);
        // Luôn ghi, kể cả `false`: màn nhập hiện rõ gói có mã hóa không.
        assert!(encode(&f).contains(&format!(r#""encrypted":{encrypted}"#)));
    }
    // Agent cũ không gửi `encrypted`: coi như không mã hóa.
    let old = encode(&ready(false)).replace(r#","encrypted":false"#, "");
    assert!(!old.contains("encrypted"));
    assert_eq!(decode(old.trim_end()).unwrap(), ready(false));
}

/// ADR 0015 mục 7 (sửa 2026-12-10): `StartOptions.password` cho gửi qua mạng, cùng tính chất `Secret`.
#[test]
fn start_options_carry_hidden_password() {
    let pw = test_password();
    let json = format!(
        r#"{{"frame":"request","id":1,"method":"start","params":{{"presync":true,"password":"{pw}"}}}}"#
    );
    let Call::Start(Some(o)) = request(&json) else {
        panic!("phải có tùy chọn")
    };
    assert!(o.presync && o.base.is_none());
    assert_eq!(o.password.as_ref().map(Secret::expose), Some(pw.as_str()));
    let f = Frame::Request(Request {
        id: 1,
        call: Call::Start(Some(o)),
    });
    round_trip(&f);
    assert!(!format!("{f:?}").contains(&pw));
    // Không mật khẩu: JSON như trước.
    assert_eq!(
        serde_json::to_string(&StartOptions::default()).unwrap(),
        "{}"
    );
}

/// "Mật khẩu không bao giờ đi qua dây mạng" (ADR 0015 mục 1) kiểm bằng kiểu: giao thức mạng ở `tos-transport`,
/// crate đó không phụ thuộc `tos-ipc` nên không thông điệp nào của nó chứa được `Secret`.
#[test]
fn transport_cannot_carry_secret() {
    let toml = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tos-transport/Cargo.toml"),
    )
    .unwrap();
    assert!(
        !toml.contains("tos-ipc"),
        "tos-transport không được phụ thuộc tos-ipc"
    );
}
