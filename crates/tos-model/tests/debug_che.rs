//! ADR 0008 mục 1, 7: `{:?}` của mục, journal không in bí mật (chỉ dùng bí mật giả).

use serde_json::json;
use tos_model::{
    AppId, Item, ItemId, ItemKind, JournalAction, JournalEntry, ManualTask, RegData, RegHive,
    RegValue, RegView, RegistryItem, RunContext, SettingItem, SettingKind,
};

const SECRET: &str = "test-password";

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

fn assert_hidden(debug: &str) {
    assert!(!debug.contains(SECRET), "lộ bí mật giả trong Debug");
    assert!(
        !debug.contains(&hex(SECRET)),
        "lộ hex bí mật giả trong Debug"
    );
}

fn item(kind: ItemKind) -> Item {
    Item {
        id: ItemId(1),
        group: "Wi-Fi".into(),
        context: RunContext::Admin,
        owner: None,
        kind,
    }
}

#[test]
fn setting_payload_is_hidden() {
    let it = item(ItemKind::Setting(SettingItem {
        kind: SettingKind::WifiProfile,
        name: "NhaRieng".into(),
        payload: json!({ "xml": format!("<keyMaterial>{SECRET}</keyMaterial>"), "key": SECRET }),
        streams: vec![],
    }));
    let d = format!("{it:?}");
    assert_hidden(&d);
    let pretty = format!("{it:#?}");
    assert_hidden(&pretty);
    // Vẫn đủ để gỡ lỗi: loại và tên.
    assert!(d.contains("WifiProfile") && d.contains("NhaRieng"), "{d}");
    assert!(d.contains("payload: <ẩn>"), "{d}");
}

#[test]
fn reg_data_is_hidden() {
    let values = vec![
        RegValue {
            name: "Token".into(),
            data: RegData::Sz(SECRET.into()),
        },
        RegValue {
            name: "Path".into(),
            data: RegData::ExpandSz(format!("%APPDATA%/{SECRET}")),
        },
        RegValue {
            name: "List".into(),
            data: RegData::MultiSz(vec![SECRET.into(), "x".into()]),
        },
        RegValue {
            name: "Blob".into(),
            data: RegData::Binary(hex(SECRET)),
        },
        RegValue {
            name: "Odd".into(),
            data: RegData::Other {
                reg_type: 11,
                hex: hex(SECRET),
            },
        },
        RegValue {
            name: "Count".into(),
            data: RegData::Dword(42),
        },
        RegValue {
            name: "Big".into(),
            data: RegData::Qword(1 << 60),
        },
        RegValue {
            name: "Empty".into(),
            data: RegData::None,
        },
    ];
    let it = item(ItemKind::RegistryKey(RegistryItem {
        hive: RegHive::LocalMachine,
        key: r"Software\Zalo".into(),
        view: RegView::Native,
        sddl: None,
        values,
    }));
    let d = format!("{it:?}");
    assert_hidden(&d);
    assert_hidden(&format!("{it:#?}"));
    for want in [
        "Sz(<ẩn, 13 ký tự>)",
        "MultiSz(<ẩn, 2 chuỗi>)",
        "Binary(<ẩn, 13 byte>)",
        "Other { reg_type: 11, hex: <ẩn, 13 byte> }",
        "Dword(42)",
        "Qword(1152921504606846976)",
        "data: None",
    ] {
        assert!(d.contains(want), "thiếu {want:?} trong {d}");
    }
}

#[test]
fn journal_setting_undo_is_hidden() {
    let entry = JournalEntry {
        owner: "wifi".into(),
        user: None,
        action: JournalAction::Setting {
            kind: SettingKind::WifiProfile,
            name: "NhaRieng".into(),
            undo: json!({ "old_key": SECRET }),
        },
    };
    let d = format!("{entry:?}");
    assert_hidden(&d);
    assert!(d.contains("NhaRieng") && d.contains("undo: <ẩn>"), "{d}");

    // Biến thể khác in như `derive`.
    let other = JournalAction::FileReplaced {
        path: "C:/a.txt".into(),
        backup: "C:/b".into(),
    };
    assert_eq!(
        format!("{other:?}"),
        r#"FileReplaced { path: "C:/a.txt", backup: "C:/b" }"#
    );
}

#[test]
fn manual_task_title_detail_are_hidden() {
    // Dữ liệu giả, cùng dạng việc làm tay của Outlook (P4-9): email, máy chủ, đường dẫn.
    let email = "user@example.com";
    let server = "mail.example.com";
    let path = r"C:\Users\nguoidung\Documents\Outlook Files\thu.pst";
    let task = ManualTask {
        title: format!("Thêm lại tài khoản {email}"),
        detail: format!("Máy chủ {server}, tệp {path}"),
        app: Some(AppId(4242)),
    };
    for d in [format!("{task:?}"), format!("{task:#?}")] {
        for leak in [email, server, path, "nguoidung", "thu.pst"] {
            assert!(!d.contains(leak), "lộ {leak:?} trong Debug: {d}");
        }
        assert!(d.contains("AppId(") && d.contains("4242"), "{d}");
    }
    let d = format!("{task:?}");
    let title_len = task.title.chars().count();
    let detail_len = task.detail.chars().count();
    assert_eq!(
        d,
        format!(
            "ManualTask {{ title: <ẩn, {title_len} ký tự>, detail: <ẩn, {detail_len} ký tự>, app: Some(AppId(4242)) }}"
        )
    );
}
