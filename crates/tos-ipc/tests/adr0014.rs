//! ADR 0014 mục 9: `UserOp::Apply.app`, `AppApplyContext`, `UserOp::LaunchCheck`, `UserTaskOutcome::Launched`,
//! `AppState::Checking`.

use serde_json::json;
use tos_ipc::*;
use tos_model::{AppId, LaunchOutcome};

const EXE: &str = r"C:\Program Files\Vendor\App\app.exe";

#[test]
fn launch_check_round_trips_and_hides_exe_in_debug() {
    let op = UserOp::LaunchCheck {
        app: AppId(3),
        exe: EXE.into(),
        timeout_secs: 15,
    };
    let j = serde_json::to_value(&op).unwrap();
    assert_eq!(
        j,
        json!({"op": "launch_check", "app": 3, "exe": EXE, "timeout_secs": 15})
    );
    assert_eq!(serde_json::from_value::<UserOp>(j).unwrap(), op);
    let dbg = format!("{op:?}");
    assert!(!dbg.contains("Vendor"), "{dbg}");
}

#[test]
fn launched_outcome_round_trips() {
    let o = UserTaskOutcome::Launched(LaunchOutcome::Exited { code: 0 });
    let j = serde_json::to_value(&o).unwrap();
    assert_eq!(
        j,
        json!({"type": "launched", "value": {"status": "exited", "code": 0}})
    );
    assert_eq!(serde_json::from_value::<UserTaskOutcome>(j).unwrap(), o);
}

#[test]
fn app_state_checking() {
    assert_eq!(
        serde_json::to_value(AppState::Checking).unwrap(),
        json!({"state": "checking"})
    );
}

/// `Apply` cũ (thiếu `app`) đọc được; có `app` thì vòng tròn đúng, `Debug` không in đường dẫn.
#[test]
fn apply_carries_optional_app_context() {
    let old = json!({
        "op": "apply",
        "item": {"id": 4, "group": "App", "context": "user", "owner": "S-1-5-21-1-2-3-1001",
                 "kind": {"type": "setting", "kind": "shortcut", "name": "App", "payload": {}}},
        "data_file": null
    });
    let op: UserOp = serde_json::from_value(old.clone()).unwrap();
    let UserOp::Apply { app, .. } = &op else {
        panic!("không phải apply")
    };
    assert!(app.is_none());
    assert!(serde_json::to_value(&op).unwrap().get("app").is_none());

    let mut with = old;
    with["app"] = json!({
        "package_id": "7c1e0a52d9f04b1c",
        "run_id": "0123456789abcdef0123456789abcdef",
        "app_files": [r"c:\program files\vendor\app\app.exe"],
        "install_dir": r"c:\program files\vendor\app"
    });
    let op: UserOp = serde_json::from_value(with.clone()).unwrap();
    assert_eq!(serde_json::to_value(&op).unwrap(), with);
    let UserOp::Apply { app: Some(ctx), .. } = &op else {
        panic!("thiếu app")
    };
    assert_eq!(ctx.app_files.len(), 1);
    let dbg = format!("{ctx:?}");
    assert!(!dbg.contains("vendor"), "{dbg}");
}
