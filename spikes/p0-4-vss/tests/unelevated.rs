use std::process::Command;

/// Unelevated, every snapshot command must refuse with exit code 2 and a Vietnamese message,
/// before touching VSS. Elevated, the bad volume "1:" fails with exit 1 instead and creates nothing.
#[test]
fn refuses_to_run_unelevated() {
    let out = Command::new(env!("CARGO_BIN_EXE_vss-spike"))
        .args(["create", "1:"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.code() == Some(1) && stderr.contains("cần ổ đĩa") {
        eprintln!("test chạy với quyền Administrator: bỏ qua kiểm tra từ chối");
        return;
    }
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stderr.contains("cần quyền Administrator"),
        "stderr: {stderr}"
    );
}
