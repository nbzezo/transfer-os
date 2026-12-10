//! ADR 0013 mục 3, 4.7: `Event::App`, `UserOp::Winget`, `UserTaskOutcome::{WingetRan, WingetProbe,
//! WingetUnavailable}`.

use serde_json::json;
use tos_ipc::*;
use tos_model::{AppId, AppOutcome, Sid, UninstallEntry};

fn round_trip(f: &Frame) {
    let line = encode(f);
    assert!(line.ends_with('\n') && !line.trim_end().contains('\n'));
    assert_eq!(&decode(line.trim_end()).unwrap(), f, "{line}");
}

#[test]
fn app_event_json() {
    let f = Frame::Event(Event::App {
        app: AppId(7),
        state: AppState::Installing { attempt: 2 },
    });
    round_trip(&f);
    let v: serde_json::Value = serde_json::from_str(&encode(&f)).unwrap();
    assert_eq!(
        v,
        json!({"frame": "event", "event": "app", "data": {"app": 7, "state": {"state": "installing", "attempt": 2}}})
    );
    for state in [
        AppState::Applying,
        AppState::Done {
            outcome: AppOutcome::Uncertain,
        },
    ] {
        round_trip(&Frame::Event(Event::App {
            app: AppId(7),
            state,
        }));
    }
}

/// Trường `action` nằm cạnh tag `op` của `UserOp` (không trùng tên).
#[test]
fn user_op_winget_sits_beside_op_tag() {
    let op = UserOp::Winget {
        app: AppId(3),
        winget_id: "Zoom.Zoom".into(),
        action: WingetAction::Probe,
        product_code: None,
    };
    assert_eq!(
        serde_json::to_value(&op).unwrap(),
        json!({"op": "winget", "app": 3, "winget_id": "Zoom.Zoom", "action": "probe"})
    );
    for (action, product_code) in [
        (WingetAction::Probe, None),
        (WingetAction::Install, None),
        (
            WingetAction::Uninstall,
            Some("{11111111-2222-3333-4444-555555555555}".into()),
        ),
    ] {
        round_trip(&Frame::Event(Event::UserTask {
            task_id: 1,
            user: Sid("S-1-5-21-1-2-3-1001".into()),
            op: UserOp::Winget {
                app: AppId(3),
                winget_id: "Zoom.Zoom".into(),
                action,
                product_code,
            },
        }));
    }
    let un = UserOp::Winget {
        app: AppId(3),
        winget_id: "Zoom.Zoom".into(),
        action: WingetAction::Uninstall,
        product_code: Some("ZoomUMX".into()),
    };
    assert_eq!(
        serde_json::to_value(&un).unwrap()["product_code"],
        json!("ZoomUMX")
    );
    // Debug không lộ mã winget hay mã sản phẩm (ADR 0013 mục 9).
    let d = format!("{un:?}");
    assert!(!d.contains("Zoom") && d.contains("Uninstall"), "{d}");
}

#[test]
fn product_code_shape() {
    for ok in [
        "{11111111-2222-3333-4444-555555555555}",
        "ZoomUMX",
        "Git_is1",
        "Mozilla Firefox 120.0 (x64 vi)",
    ] {
        assert!(is_product_code(ok), "{ok}");
    }
    let long = "a".repeat(256);
    for bad in [
        "",
        "-h",
        "--all",
        r"a\b",
        "a/b",
        "a\nb",
        "a\u{0}b",
        long.as_str(),
    ] {
        assert!(!is_product_code(bad), "{bad:?}");
    }
}

#[test]
fn winget_outcomes_round_trip_and_keep_none_apart_from_empty() {
    let entry = UninstallEntry {
        key: r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Uninstall\Zoom"
            .into(),
        display_name: "Zoom".into(),
        display_version: None,
        install_location: None,
        last_write: 1,
    };
    let outcomes = [
        UserTaskOutcome::WingetRan {
            exit_code: Some(0),
            timed_out: false,
        },
        UserTaskOutcome::WingetRan {
            exit_code: None,
            timed_out: true,
        },
        UserTaskOutcome::WingetProbe {
            list_exit_code: Some(0),
            entries: Some(vec![entry]),
        },
        UserTaskOutcome::WingetProbe {
            list_exit_code: Some(-1_978_335_212),
            entries: Some(vec![]),
        },
        UserTaskOutcome::WingetProbe {
            list_exit_code: None,
            entries: None,
        },
        UserTaskOutcome::WingetUnavailable {
            message: "Máy chưa có winget.".into(),
        },
    ];
    for o in &outcomes {
        let v = serde_json::to_value(o).unwrap();
        assert_eq!(&serde_json::from_value::<UserTaskOutcome>(v).unwrap(), o);
    }
    let none = serde_json::to_value(&outcomes[4]).unwrap();
    let empty = serde_json::to_value(&outcomes[3]).unwrap();
    assert_eq!(none["value"]["entries"], json!(null));
    assert_eq!(empty["value"]["entries"], json!([]));
}
