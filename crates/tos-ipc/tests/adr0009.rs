//! ADR 0009: JSON mẫu trong ADR giải mã được, khứ hồi serde cho mọi biến thể mới, journal cũ vẫn đọc
//! được. JSON mẫu chép nguyên văn từ `docs/adr/0009-kiem-tra-truoc-huy-ghep-doi-cho-trong-ho-so.md`.

use tos_ipc::*;
use tos_model::{
    Check, CheckCode, CheckSeverity, JournalAction, JournalEntry, Preflight, SCHEMA_VERSION, Sid,
};

fn round_trip(f: Frame) {
    let line = encode(&f);
    assert!(line.ends_with('\n') && !line.trim_end().contains('\n'));
    assert_eq!(decode(line.trim_end()).unwrap(), f, "{line}");
}

fn request(id: u64, call: Call) -> Frame {
    Frame::Request(Request { id, call })
}

fn ok(id: u64, result: Reply) -> Frame {
    Frame::Response(Response::Ok { id, result })
}

#[test]
fn versions_unchanged() {
    assert_eq!(PROTOCOL_VERSION, 1);
    // ADR 0009 không đổi phiên bản; ADR 0010 tăng manifest lên 2, ADR 0013 lên 3, ADR 0016 lên 4.
    assert_eq!(SCHEMA_VERSION, 4);
}

// --- Mục 1: preflight ---

fn sample_preflight() -> Preflight {
    Preflight {
        checks: vec![
            Check {
                code: CheckCode::LowSpace,
                severity: CheckSeverity::Error,
                title: "Ổ C: trên máy mới thiếu chỗ".into(),
                detail: "Cần khoảng 120,0 GB, còn trống 80,5 GB. Bỏ bớt mục hoặc dọn ổ C: rồi kiểm tra lại."
                    .into(),
            },
            Check {
                code: CheckCode::Wholesale,
                severity: CheckSeverity::Warning,
                title: "2 ứng dụng sẽ được chép nguyên khối".into(),
                detail: "Zalo, Foxit Reader. Có thể cần cài lại nếu không chạy.".into(),
            },
            Check {
                code: CheckCode::Admin,
                severity: CheckSeverity::Ok,
                title: "Đang chạy với quyền quản trị".into(),
                detail: String::new(),
            },
        ],
        total_bytes: 128_849_018_880,
        estimate_secs: 5400,
    }
}

#[test]
fn adr_preflight_samples() {
    assert_eq!(
        decode(r#"{"frame":"request","id":9,"method":"preflight"}"#).unwrap(),
        request(9, Call::Preflight)
    );
    let reply = r#"{"frame":"response","id":9,"result":{"type":"preflight","value":{
  "checks":[
    {"code":"low_space","severity":"error","title":"Ổ C: trên máy mới thiếu chỗ",
     "detail":"Cần khoảng 120,0 GB, còn trống 80,5 GB. Bỏ bớt mục hoặc dọn ổ C: rồi kiểm tra lại."},
    {"code":"wholesale","severity":"warning","title":"2 ứng dụng sẽ được chép nguyên khối",
     "detail":"Zalo, Foxit Reader. Có thể cần cài lại nếu không chạy."},
    {"code":"admin","severity":"ok","title":"Đang chạy với quyền quản trị","detail":""}
  ],
  "total_bytes":128849018880,"estimate_secs":5400}}}"#;
    assert_eq!(
        decode(reply).unwrap(),
        ok(9, Reply::Preflight(Box::new(sample_preflight())))
    );
}

#[test]
fn every_check_code_and_severity_round_trips() {
    let codes = [
        (CheckCode::PlanInvalid, "plan_invalid"),
        (CheckCode::TargetAccount, "target_account"),
        (CheckCode::TargetPath, "target_path"),
        (CheckCode::LowSpace, "low_space"),
        (CheckCode::Admin, "admin"),
        (CheckCode::WindowsVersion, "windows_version"),
        (CheckCode::Arch, "arch"),
        (CheckCode::License, "license"),
        (CheckCode::Wholesale, "wholesale"),
        (CheckCode::Antivirus, "antivirus"),
        (CheckCode::Onedrive, "onedrive"),
        (CheckCode::LockedFiles, "locked_files"),
        (CheckCode::MachineAcl, "machine_acl"),
        (CheckCode::ProfileCreate, "profile_create"),
    ];
    for (code, wire) in codes {
        assert_eq!(serde_json::to_value(code).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CheckCode>(wire.into()).unwrap(),
            code
        );
    }
    let severities = [
        (CheckSeverity::Error, "error"),
        (CheckSeverity::Warning, "warning"),
        (CheckSeverity::Info, "info"),
        (CheckSeverity::Ok, "ok"),
    ];
    for (s, wire) in severities {
        assert_eq!(serde_json::to_value(s).unwrap(), wire);
    }
    // Thứ tự khai báo là thứ tự sắp xếp (ADR 0009: error → warning → info → ok).
    let mut sorted = [
        CheckSeverity::Ok,
        CheckSeverity::Info,
        CheckSeverity::Error,
        CheckSeverity::Warning,
    ];
    sorted.sort();
    assert_eq!(sorted, severities.map(|(s, _)| s));

    for check in sample_preflight().checks {
        let all = Preflight {
            checks: vec![check],
            total_bytes: 0,
            estimate_secs: 0,
        };
        round_trip(ok(1, Reply::Preflight(Box::new(all))));
    }
}

// --- Mục 2: hủy ghép đôi ---

#[test]
fn adr_cancel_pair_samples() {
    assert_eq!(
        decode(r#"{"frame":"request","id":4,"method":"cancel_pair"}"#).unwrap(),
        request(4, Call::CancelPair)
    );
    assert_eq!(
        decode(r#"{"frame":"response","id":4,"result":{"type":"ok"}}"#).unwrap(),
        ok(4, Reply::Ok)
    );
    assert_eq!(
        decode(r#"{"frame":"event","event":"unpaired","data":{"reason":"peer_cancelled"}}"#)
            .unwrap(),
        Frame::Event(Event::Unpaired {
            reason: UnpairReason::PeerCancelled
        })
    );
    round_trip(request(5, Call::CancelPair));
    for reason in [UnpairReason::PeerCancelled, UnpairReason::ConnectionLost] {
        round_trip(Frame::Event(Event::Unpaired { reason }));
    }
    assert!(decode(r#"{"frame":"event","event":"unpaired","data":{"reason":"bored"}}"#).is_err());
}

// --- Mục 3: chỗ trống máy đích ---

#[test]
fn adr_target_info_samples() {
    assert_eq!(
        decode(r#"{"frame":"request","id":6,"method":"target_info"}"#).unwrap(),
        request(6, Call::TargetInfo)
    );
    let reply = r#"{"frame":"response","id":6,"result":{"type":"target_info","value":{
  "drives":[{"letter":"C","free_bytes":86436216832,"total_bytes":511101108224,"removable":false},
            {"letter":"D","free_bytes":402653184000,"total_bytes":1000203087872,"removable":false}],
  "program_files_drive":"C","program_files_x86_drive":"C","program_data_drive":"C",
  "profiles_drive":"C","journal_drive":"C"}}}"#;
    let info = TargetInfo {
        drives: vec![
            DriveSpace {
                letter: 'C',
                free_bytes: 86_436_216_832,
                total_bytes: 511_101_108_224,
                removable: false,
            },
            DriveSpace {
                letter: 'D',
                free_bytes: 402_653_184_000,
                total_bytes: 1_000_203_087_872,
                removable: false,
            },
        ],
        program_files_drive: 'C',
        program_files_x86_drive: 'C',
        program_data_drive: 'C',
        profiles_drive: 'C',
        journal_drive: 'C',
        base_candidates: vec![],
    };
    assert_eq!(
        decode(reply).unwrap(),
        ok(6, Reply::TargetInfo(info.clone()))
    );
    round_trip(ok(7, Reply::TargetInfo(info)));
    // Chữ ổ là đúng một ký tự.
    assert!(decode(&reply.replace(r#""journal_drive":"C""#, r#""journal_drive":"CD""#)).is_err());
}

// --- Mục 4: hồ sơ đã tạo trong journal ---

const PROFILE_ENTRY: &str = r#"{"owner":"profile","user":"S-1-5-21-1-2-3-1002",
 "action":{"type":"profile_created","sid":"S-1-5-21-1-2-3-1002","path":"C:\\Users\\lan",
           "dir_id":"00000000a1b2c3d4-0000000000000000000500000000a3f1"}}"#;

fn profile_entry() -> JournalEntry {
    let sid = Sid("S-1-5-21-1-2-3-1002".into());
    JournalEntry {
        owner: "profile".into(),
        user: Some(sid.clone()),
        action: JournalAction::ProfileCreated {
            sid,
            path: r"C:\Users\lan".into(),
            dir_id: "00000000a1b2c3d4-0000000000000000000500000000a3f1".into(),
        },
    }
}

#[test]
fn adr_profile_created_sample() {
    let entry: JournalEntry = serde_json::from_str(PROFILE_ENTRY).unwrap();
    assert_eq!(entry, profile_entry());
    // Một dòng journal (`journal.jsonl`) khứ hồi.
    let line = serde_json::to_string(&entry).unwrap();
    assert_eq!(serde_json::from_str::<JournalEntry>(&line).unwrap(), entry);
    // Debug in đủ ba trường (không phải bí mật, ADR 0008).
    let d = format!("{:?}", entry.action);
    assert!(
        d.starts_with("ProfileCreated {")
            && d.contains("S-1-5-21-1-2-3-1002")
            && d.contains("a3f1"),
        "{d}"
    );
    // Đi qua IPC (`user_task` hoàn tác mang `JournalEntry`).
    round_trip(Frame::Event(Event::UserTask {
        task_id: 1,
        user: Sid("S-1-5-21-1-2-3-1002".into()),
        op: UserOp::Undo {
            entry: profile_entry(),
        },
    }));
}

/// Journal ghi trước ADR 0009 (không có `profile_created`) vẫn đọc được từng dòng.
#[test]
fn old_journal_lines_still_decode() {
    let old = [
        r#"{"owner":"file","user":null,"action":{"type":"file_created","path":"C:\\a.txt"}}"#,
        r#"{"owner":"file","user":"S-1-5-21-1-1001","action":{"type":"file_replaced","path":"C:\\b.txt","backup":"C:\\ProgramData\\TransferOS\\journal\\backup\\00000"}}"#,
        r#"{"owner":"file","user":null,"action":{"type":"dir_created","path":"C:\\d"}}"#,
        r#"{"owner":"file","user":null,"action":{"type":"dir_metadata_changed","path":"C:\\d","sddl":null,"attributes":16}}"#,
        r#"{"owner":"registry","user":null,"action":{"type":"registry_key","hive":{"kind":"local_machine"},"key":"Software\\Zalo","view":"native","backup":null}}"#,
        r#"{"owner":"env","user":null,"action":{"type":"setting","kind":"env_var","name":"PATH","undo":{"old":null}}}"#,
        r#"{"owner":"winget","user":null,"action":{"type":"app_installed","winget_id":"Zalo.Zalo"}}"#,
    ];
    for line in old {
        let entry: JournalEntry = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!(
                "dòng journal cũ không đọc được ({:?}): {line}",
                e.classify()
            )
        });
        assert_eq!(
            serde_json::to_value(&entry).unwrap(),
            serde_json::from_str::<serde_json::Value>(line).unwrap(),
            "ghi lại phải ra đúng dạng cũ"
        );
    }
}
