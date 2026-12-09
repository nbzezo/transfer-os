//! Test tự động ở chế độ --no-elevate (không cần bấm UAC).

use std::os::windows::io::AsHandle;
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

use p0_5_agent_pipe::{
    Client, connect, handle_sddl, is_elevated, pipe_sddl, process_user_sid, random_pipe_name,
};
use serde_json::{Value, json};

const AGENT: &str = env!("CARGO_BIN_EXE_agent");
const FRONT: &str = env!("CARGO_BIN_EXE_front");
const PING: &[u8] = br#"{"id":1,"method":"ping"}"#;

/// Agent chờ đúng tiến trình test này làm client.
struct Agent(Child);

impl Agent {
    fn start(pipe: &str) -> Self {
        let child = Command::new(AGENT)
            .args([
                "--pipe",
                pipe,
                "--user-sid",
                &process_user_sid(None).unwrap(),
            ])
            .args([
                "--client-pid",
                &std::process::id().to_string(),
                "--no-elevate",
            ])
            .env("__COMPAT_LAYER", "RunAsInvoker")
            .spawn()
            .unwrap();
        Agent(child)
    }

    fn client(&self, pipe: &str) -> Client {
        let file = connect(
            pipe,
            self.0.id(),
            Some(self.0.as_handle()),
            Duration::from_secs(10),
        );
        Client::new(file.unwrap()).unwrap()
    }

    /// Một tiến trình khác (front --connect) thử mở pipe và ping.
    fn intruder(&self, pipe: &str) -> Output {
        Command::new(FRONT)
            .args(["--connect", pipe, "--server-pid", &self.0.id().to_string()])
            .output()
            .unwrap()
    }

    fn wait_exit(&mut self) -> i32 {
        let start = Instant::now();
        loop {
            if let Some(s) = self.0.try_wait().unwrap() {
                return s.code().unwrap();
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "agent did not exit"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn pong() -> Value {
    json!({"id":1,"result":{"pong":true,"elevated":is_elevated().unwrap()}})
}

#[test]
fn front_launches_agent_and_pings() {
    let out = Command::new(FRONT).arg("--no-elevate").output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resp: Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
    assert_eq!(resp, pong());
}

#[test]
fn other_process_is_rejected() {
    let pipe = random_pipe_name().unwrap();
    let mut agent = Agent::start(&pipe);

    // Cùng user nhưng không phải tiến trình đã khởi động agent → bị ngắt, không có trả lời.
    let out = agent.intruder(&pipe);
    assert!(
        !out.status.success(),
        "intruder got: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    let mut client = agent.client(&pipe);
    assert_eq!(client.call(PING).unwrap(), pong());

    // Khi client đúng đang nối, tiến trình khác không mở được pipe (chỉ 1 instance).
    let out = agent.intruder(&pipe);
    assert!(
        !out.status.success(),
        "intruder got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(client.call(PING).unwrap(), pong());

    drop(client);
    assert_eq!(
        agent.wait_exit(),
        0,
        "agent must exit cleanly when the client disconnects"
    );
}

#[test]
fn malformed_json_gets_error_not_crash() {
    let pipe = random_pipe_name().unwrap();
    let agent = Agent::start(&pipe);
    let mut client = agent.client(&pipe);

    let r = client.call(b"{\"id\":1,\"method\":").unwrap();
    assert_eq!(
        (r["id"].clone(), r["error"]["code"].clone()),
        (Value::Null, json!(-32700))
    );
    let r = client.call(b"\xff\xfe not utf8").unwrap();
    assert_eq!(r["error"]["code"], -32700);
    let r = client.call(br#"{"id":5,"method":"format_c"}"#).unwrap();
    assert_eq!(
        (r["id"].clone(), r["error"]["code"].clone()),
        (json!(5), json!(-32601))
    );

    assert_eq!(client.call(PING).unwrap(), pong());
}

#[test]
fn pipe_acl_allows_only_user_and_system() {
    let pipe = random_pipe_name().unwrap();
    let agent = Agent::start(&pipe);
    let file = connect(&pipe, agent.0.id(), None, Duration::from_secs(10)).unwrap();
    let sid = process_user_sid(None).unwrap();
    // Khi đọc lại Windows đổi GA thành FA (toàn quyền file) và gắn cờ AI cho SACL; còn lại phải y nguyên.
    let expected = pipe_sddl(&sid)
        .replace("(A;;GA;;;SY)", "(A;;FA;;;SY)")
        .replace("S:(", "S:AI(");
    let mut got = handle_sddl(file.as_handle()).unwrap();
    // Tài khoản Administrator gốc của máy (RID 500, như runner CI) được Windows viết tắt là "LA"
    // khi xuất SDDL: đổi lại thành SID đầy đủ. Chỉ áp dụng khi user chạy test đúng là tài khoản đó.
    if sid.ends_with("-500") {
        got = got.replace(";;;LA)", &format!(";;;{sid})"));
    }
    assert_eq!(got, expected);
}

#[test]
fn pipe_name_squatting_is_refused() {
    let pipe = random_pipe_name().unwrap();
    let first = Agent::start(&pipe);
    let _client = first.client(&pipe); // pipe chắc chắn đã tồn tại
    let mut second = Agent::start(&pipe);
    assert_ne!(
        second.wait_exit(),
        0,
        "second agent must not share an existing pipe name"
    );
}

#[test]
fn agent_manifest_requires_admin() {
    if is_elevated().unwrap() {
        eprintln!("skip: test process is already elevated");
        return;
    }
    let err = Command::new(AGENT).spawn().unwrap_err();
    assert_eq!(
        err.raw_os_error(),
        Some(740),
        "ERROR_ELEVATION_REQUIRED expected"
    );
}
