//! `tos-agent.exe` thật qua named pipe (ADR 0003), chế độ test `--no-elevate`: chạy được cả khi có
//! hay không có quyền admin.
#![cfg(windows)]

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use tos_ipc::{Call, ErrorCode, Frame, PROTOCOL_VERSION, Reply, Request, Response};
use tos_win::pipe::{
    CONNECT_TIMEOUT, DEFAULT_MAX_FRAME, FrameReader, connect, launch_agent, random_pipe_name,
    write_frame,
};

fn request(id: u64, call: Call) -> Vec<u8> {
    serde_json::to_vec(&Frame::Request(Request { id, call })).unwrap()
}

#[test]
fn hello_ping_bad_frame_then_clean_exit() {
    let data = tempfile::tempdir().unwrap();
    let name = random_pipe_name().unwrap();
    let pid = std::process::id().to_string();
    let data_dir = data.path().to_string_lossy().into_owned();
    let agent = launch_agent(
        Path::new(env!("CARGO_BIN_EXE_tos-agent")),
        &[
            "--pipe",
            &name,
            "--client-pid",
            &pid,
            "--no-elevate",
            "--data-dir",
            &data_dir,
        ],
        false,
    )
    .unwrap();
    let pipe = connect(&name, &agent, CONNECT_TIMEOUT).unwrap();
    let mut reader = FrameReader::new(&pipe, DEFAULT_MAX_FRAME);
    let mut roundtrip = |line: &[u8]| -> Response {
        write_frame(&pipe, line, DEFAULT_MAX_FRAME).unwrap();
        let bytes = reader.read_frame().unwrap().expect("agent đóng pipe");
        match tos_ipc::decode(std::str::from_utf8(&bytes).unwrap()).unwrap() {
            Frame::Response(r) => r,
            f => panic!("không phải response: {f:?}"),
        }
    };

    let hello = roundtrip(&request(
        1,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    ));
    assert_eq!(
        hello,
        Response::Ok {
            id: 1,
            result: Reply::Hello {
                protocol: PROTOCOL_VERSION,
                // `--no-elevate`: agent mang token của tiến trình test (CI chạy admin).
                elevated: tos_win::privilege::is_elevated().unwrap()
            }
        }
    );
    let Response::Err { id: 0, error } = roundtrip(b"{khong phai json") else {
        panic!("khung hỏng phải trả lỗi id 0");
    };
    assert_eq!(error.code, ErrorCode::BadRequest);
    assert_eq!(
        roundtrip(&request(2, Call::Ping)),
        Response::Ok {
            id: 2,
            result: Reply::Pong
        },
        "khung hỏng không làm sập agent"
    );

    // Client đóng pipe: agent tự thoát mã 0.
    (&pipe).flush().unwrap();
    drop(reader);
    drop(pipe);
    assert_eq!(agent.wait(Duration::from_secs(10)), Some(0));
}
