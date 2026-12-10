//! ADR 0011 mục 2: `Event::PackageReady`, `Event::PackageSent`, `Call::GetManifest`. JSON mẫu chép
//! nguyên văn từ `docs/adr/0011-goi-toi-may-dich-va-lua-chon.md`.

use tos_ipc::*;
use tos_model::{
    Arch, Item, ItemId, ItemKind, MachineInfo, Manifest, RunContext, SCHEMA_VERSION, SettingItem,
    SettingKind,
};

const READY: &str = r#"{"frame":"event","event":"package_ready","data":{"package_id":"7c1e0a52d9f04b1c","source":{"hostname":"MAY-CU",
  "os_product":"Windows 11 Pro","os_build":26100,"os_display_version":"24H2","arch":"x64","locale":"vi-VN"},
  "total_items":48211,"total_bytes":91834773504}}"#;
const GET: &str = r#"{"frame":"request","id":12,"method":"get_manifest","params":{"package_id":"7c1e0a52d9f04b1c"}}"#;
const SENT: &str =
    r#"{"frame":"event","event":"package_sent","data":{"package_id":"7c1e0a52d9f04b1c"}}"#;

fn machine() -> MachineInfo {
    MachineInfo {
        hostname: "MAY-CU".into(),
        os_product: "Windows 11 Pro".into(),
        os_build: 26100,
        os_display_version: "24H2".into(),
        arch: Arch::X64,
        locale: "vi-VN".into(),
    }
}

fn round_trip(f: &Frame) {
    let line = encode(f);
    assert!(line.ends_with('\n') && !line.trim_end().contains('\n'));
    assert_eq!(&decode(line.trim_end()).unwrap(), f, "{line}");
}

#[test]
fn adr_samples_decode_and_round_trip() {
    let ready = decode(&READY.replace('\n', "")).unwrap();
    assert_eq!(
        ready,
        Frame::Event(Event::PackageReady {
            package_id: "7c1e0a52d9f04b1c".into(),
            source: machine(),
            total_items: 48_211,
            total_bytes: 91_834_773_504,
            base: None,
            presync: false,
            encrypted: false,
        })
    );
    let get = decode(GET).unwrap();
    assert_eq!(
        get,
        Frame::Request(Request {
            id: 12,
            call: Call::GetManifest {
                package_id: "7c1e0a52d9f04b1c".into()
            },
        })
    );
    let sent = decode(SENT).unwrap();
    assert_eq!(
        sent,
        Frame::Event(Event::PackageSent {
            package_id: "7c1e0a52d9f04b1c".into()
        })
    );
    for f in [&ready, &get, &sent] {
        round_trip(f);
    }
}

#[test]
fn get_manifest_needs_package_id() {
    assert!(decode(r#"{"frame":"request","id":1,"method":"get_manifest"}"#).is_err());
    assert!(decode(r#"{"frame":"request","id":1,"method":"get_manifest","params":{}}"#).is_err());
}

/// ADR 0008 / ADR 0011 mục 5: trả lời `get_manifest` mang payload có bí mật; `Debug` không in nó.
#[test]
fn manifest_reply_debug_hides_secrets() {
    const SECRET: &str = "test-password";
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: "7c1e0a52d9f04b1c".into(),
        created_unix: 0,
        source: machine(),
        users: vec![],
        items: vec![Item {
            id: ItemId(1),
            group: "Wi-Fi".into(),
            context: RunContext::Admin,
            owner: None,
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::WifiProfile,
                name: "NhaRieng".into(),
                payload: serde_json::json!({ "key": SECRET }),
                streams: vec![],
            }),
        }],
        apps: vec![],
    };
    let f = Frame::Response(Response::Ok {
        id: 12,
        result: Reply::Manifest(Box::new(manifest)),
    });
    let d = format!("{f:?}");
    assert!(!d.contains(SECRET) && d.contains("NhaRieng"), "{d}");
    round_trip(&f);
}
