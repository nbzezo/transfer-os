//! ADR 0010 mục 6: `UserOp::Apply.stream_files`. JSON mẫu chép nguyên văn từ
//! `docs/adr/0010-luong-du-lieu-cho-cai-dat.md`.

use tos_ipc::*;
use tos_model::{ItemKind, Sid};

const SAMPLE: &str = r#"{"frame":"event","event":"user_task","data":{"task_id":7,"user":"S-1-5-21-1-2-3-1002","op":{"op":"apply",
  "item":{"id":121,"group":"Cá nhân hóa","context":"user","owner":"S-1-5-21-1-2-3-1001","kind":{"type":"setting",
    "kind":"personalization","name":"Hình nền và màu","payload":{"values":[],"wallpaper":{"file_name":"beach.jpg",
    "stream":"wallpaper"}},"streams":[{"name":"wallpaper","size":2483117,"source":{"root":{"kind":"drive",
    "value":"D"},"rel":"Pictures\\beach.jpg"}}]}},
  "data_file":null,
  "stream_files":[{"stream":"wallpaper",
    "path":"C:\\ProgramData\\TransferOS\\staging\\5f3a9c0e\\7\\0"}]}}}"#;

fn sample() -> Frame {
    // Mẫu trải nhiều dòng; một khung trên dây là một dòng.
    decode(&SAMPLE.replace('\n', "")).unwrap()
}

#[test]
fn adr_sample_decodes_and_round_trips() {
    let f = sample();
    let Frame::Event(Event::UserTask { task_id, user, op }) = &f else {
        panic!("phải là user_task: {f:?}")
    };
    assert_eq!((*task_id, user), (7, &Sid("S-1-5-21-1-2-3-1002".into())));
    let UserOp::Apply {
        item,
        data_file,
        stream_files,
        ..
    } = op
    else {
        panic!("phải là apply")
    };
    assert!(data_file.is_none());
    assert_eq!(
        stream_files,
        &[StreamFile {
            stream: "wallpaper".into(),
            path: r"C:\ProgramData\TransferOS\staging\5f3a9c0e\7\0".into(),
        }]
    );
    let ItemKind::Setting(s) = &item.kind else {
        panic!("phải là cài đặt")
    };
    assert_eq!(s.streams[0].name, stream_files[0].stream);

    let line = encode(&f);
    assert_eq!(decode(line.trim_end()).unwrap(), f, "{line}");
}

/// GUI/agent cũ không có `stream_files`: thiếu = rỗng, rỗng thì không ghi ra (dây như cũ).
#[test]
fn stream_files_is_optional_on_the_wire() {
    let Frame::Event(Event::UserTask { op, .. }) = sample() else {
        unreachable!()
    };
    let UserOp::Apply { item, .. } = op else {
        unreachable!()
    };
    let old = UserOp::Apply {
        item,
        data_file: Some(r"C:\t\1".into()),
        stream_files: vec![],
        app: None,
    };
    let json = serde_json::to_value(&old).unwrap();
    assert!(json.get("stream_files").is_none(), "{json}");
    let mut without = json.clone();
    without.as_object_mut().unwrap().remove("stream_files");
    assert_eq!(serde_json::from_value::<UserOp>(without).unwrap(), old);
}
