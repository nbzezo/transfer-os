//! Test nhật ký agent (CP-6): xoay vòng, cắt dòng, hai agent, panic, mức cố định, chuyển vai.

use super::*;
use std::path::Path;
use std::process::Command;

/// Biến môi trường chọn ca chạy trong tiến trình con (panic hook, `RUST_LOG`: đổi trạng thái toàn cục).
const CHILD: &str = "TOS_AGENT_LOG_CHILD";
const CHILD_DIR: &str = "TOS_AGENT_LOG_CHILD_DIR";

fn small() -> Limits {
    Limits {
        ram: 2048,
        file: 1000,
        files: 3,
        line: 200,
    }
}

fn read_log(data: &Path, name: &str) -> String {
    std::fs::read_to_string(data.join("logs").join(name)).unwrap_or_default()
}

fn log_files(data: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(data.join("logs"))
        .map(|r| {
            r.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Ghi `n` dòng `tracing::info!` của crate `tos_core` qua subscriber của `log` (luồng này).
fn emit(log: &AgentLog, n: usize, text: &str) {
    tracing::subscriber::with_default(log.subscriber(false), || {
        for i in 0..n {
            tracing::info!(i, "{text}");
        }
    });
}

#[test]
fn ram_until_activate_then_flushed_in_order() {
    let tmp = tempfile::tempdir().unwrap();
    let log = AgentLog::new(plain_store(tmp.path().into()), Limits::default());
    emit(&log, 3, "truoc khi mo");
    assert!(
        !tmp.path().join("logs").exists(),
        "chưa activate thì không tạo gì"
    );
    log.activate();
    emit(&log, 1, "sau khi mo");
    let text = read_log(tmp.path(), LOG_FILE);
    let order: Vec<_> = text.lines().map(|l| l.contains("sau khi mo")).collect();
    assert_eq!(order, [false, false, false, true], "{text}");
}

#[test]
fn ram_buffer_drops_oldest() {
    let tmp = tempfile::tempdir().unwrap();
    let log = AgentLog::new(plain_store(tmp.path().into()), small());
    emit(&log, 100, "dong");
    log.activate();
    let text = read_log(tmp.path(), LOG_FILE);
    assert!(!text.contains(" i=0 ") && text.contains("i=99"), "{text}");
}

#[test]
fn rotation_keeps_at_most_three_files_each_under_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let limits = small();
    let log = AgentLog::new(plain_store(tmp.path().into()), limits);
    log.activate();
    emit(&log, 200, "xoay vong");
    let files = log_files(tmp.path());
    assert_eq!(
        files,
        ["agent.1.log", "agent.2.log", "agent.log"],
        "{files:?}"
    );
    for f in &files {
        let len = std::fs::metadata(tmp.path().join("logs").join(f))
            .unwrap()
            .len();
        assert!(len <= limits.file, "{f}: {len}");
    }
    assert!(read_log(tmp.path(), LOG_FILE).contains("i=199"));
}

#[test]
fn existing_full_file_rotates_before_first_write() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("logs");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(LOG_FILE), vec![b'x'; 1000]).unwrap();
    let log = AgentLog::new(plain_store(tmp.path().into()), small());
    log.activate();
    emit(&log, 1, "moi");
    assert_eq!(
        std::fs::metadata(dir.join("agent.1.log")).unwrap().len(),
        1000
    );
    assert!(read_log(tmp.path(), LOG_FILE).contains("moi"));
}

#[test]
fn long_line_is_cut_on_char_boundary() {
    let cut = cut_line("ắ".repeat(100).as_bytes(), 64);
    assert!(cut.len() <= 64, "{}", cut.len());
    let s = std::str::from_utf8(&cut).expect("UTF-8 nguyên vẹn");
    assert!(s.ends_with(CUT_MARK), "{s}");
    assert_eq!(&*cut_line(b"ngan\n", 64), b"ngan\n");

    let tmp = tempfile::tempdir().unwrap();
    let log = AgentLog::new(plain_store(tmp.path().into()), small());
    log.activate();
    emit(&log, 1, &"a".repeat(500));
    let text = read_log(tmp.path(), LOG_FILE);
    assert!(text.ends_with(CUT_MARK) && text.len() <= 200, "{text}");
}

#[test]
fn second_agent_falls_back_to_ram() {
    let tmp = tempfile::tempdir().unwrap();
    let first = AgentLog::new(plain_store(tmp.path().into()), Limits::default());
    first.activate();
    emit(&first, 1, "agent thu nhat");
    let second = AgentLog::new(plain_store(tmp.path().into()), Limits::default());
    second.activate();
    emit(&second, 1, "agent thu hai");
    emit(&first, 1, "van ghi tiep");
    let text = read_log(tmp.path(), LOG_FILE);
    if cfg!(windows) {
        assert!(!text.contains("agent thu hai"), "{text}");
        assert_eq!(log_files(tmp.path()), [LOG_FILE]);
    }
    assert!(text.contains("van ghi tiep"), "{text}");
}

#[test]
fn source_before_target_never_opens_file() {
    let tmp = tempfile::tempdir().unwrap();
    let log = AgentLog::new(plain_store(tmp.path().into()), Limits::default());
    emit(&log, 1, "quet may nguon");
    log.to_source();
    log.activate();
    emit(&log, 1, "sau do");
    assert!(!tmp.path().join("logs").exists());
}

#[test]
fn target_then_source_closes_with_fixed_line() {
    let tmp = tempfile::tempdir().unwrap();
    let log = AgentLog::new(plain_store(tmp.path().into()), Limits::default());
    log.activate();
    emit(&log, 1, "may dich");
    log.to_source();
    emit(&log, 1, "may nguon");
    log.activate();
    emit(&log, 1, "may nguon nua");
    let text = read_log(tmp.path(), LOG_FILE);
    assert!(text.ends_with(SOURCE_LINE), "{text}");
    assert!(
        !text.contains("may nguon nua") && !text.contains("i=0 may nguon"),
        "{text}"
    );
}

#[test]
fn failed_open_stays_in_ram() {
    let log = AgentLog::new(
        Box::new(|| Err(io::Error::from_raw_os_error(5))),
        Limits::default(),
    );
    tracing::subscriber::with_default(log.subscriber(false), || log.activate());
    let st = log.lock();
    assert!(matches!(st.mode, Mode::RamOnly));
    assert!(
        st.ram
            .iter()
            .any(|l| String::from_utf8_lossy(l).contains("os_code=Some(5)"))
    );
}

/// Mọi crate `tos-*` của workspace có trong [`TOS_CRATES`] và ngược lại.
#[test]
fn tos_crates_cover_workspace() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = Vec::new();
    for e in std::fs::read_dir(crates).unwrap() {
        let toml = e.unwrap().path().join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&toml) else {
            continue;
        };
        let name = text
            .lines()
            .find_map(|l| l.strip_prefix("name = \""))
            .and_then(|r| r.strip_suffix('"'))
            .unwrap();
        if name.starts_with("tos-") {
            found.push(name.replace('-', "_"));
        }
    }
    found.sort();
    assert_eq!(found, TOS_CRATES, "thêm crate mới vào TOS_CRATES");
}

/// Chạy lại chính test `name` trong tiến trình con với ca `case`; trả nội dung `agent.log`.
fn run_child(name: &str, case: &str, envs: &[(&str, &str)]) -> String {
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, case)
        .env(CHILD_DIR, tmp.path());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "tiến trình con lỗi: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    read_log(tmp.path(), LOG_FILE)
}

/// Nhánh con: dựng nhật ký thật (toàn cục) trên thư mục cha đưa.
fn child_log() -> Option<AgentLog> {
    let dir = std::env::var_os(CHILD_DIR)?;
    let log = AgentLog::new(plain_store(dir.into()), Limits::default());
    log.install(false).unwrap();
    log.activate();
    Some(log)
}

#[test]
fn panic_hook_logs_location_not_payload() {
    if std::env::var(CHILD).as_deref() == Ok("panic") {
        let _log = child_log().unwrap();
        std::panic::set_hook(AgentLog::panic_hook());
        let r = std::panic::catch_unwind(|| panic!("PANIC-marker {}", "bi-mat"));
        assert!(r.is_err());
        return;
    }
    let text = run_child(
        "agent_log::tests::panic_hook_logs_location_not_payload",
        "panic",
        &[],
    );
    assert!(
        text.contains("agent dừng vì lỗi không lường trước"),
        "{text}"
    );
    assert!(text.contains("agent_log_tests.rs"), "{text}");
    assert!(
        !text.contains("PANIC-marker") && !text.contains("bi-mat"),
        "{text}"
    );
}

#[test]
fn rust_log_is_ignored() {
    if std::env::var(CHILD).as_deref() == Ok("rust_log") {
        let _log = child_log().unwrap();
        tracing::trace!("TRACE-tos");
        tracing::debug!("DEBUG-tos");
        tracing::info!("INFO-tos");
        tracing::info!(target: "hyper", "INFO-ngoai");
        tracing::warn!(target: "hyper", "WARN-ngoai");
        return;
    }
    let text = run_child(
        "agent_log::tests::rust_log_is_ignored",
        "rust_log",
        &[("RUST_LOG", "trace")],
    );
    assert!(
        text.contains("INFO-tos") && text.contains("WARN-ngoai"),
        "{text}"
    );
    for no in ["TRACE-tos", "DEBUG-tos", "INFO-ngoai"] {
        assert!(!text.contains(no), "{no}: {text}");
    }
}

#[test]
fn debug_level_raises_only_tos_crates() {
    let tmp = tempfile::tempdir().unwrap();
    let log = AgentLog::new(plain_store(tmp.path().into()), Limits::default());
    log.activate();
    tracing::subscriber::with_default(log.subscriber(true), || {
        tracing::debug!("DEBUG-tos");
        tracing::trace!("TRACE-tos");
        tracing::debug!(target: "rustls", "DEBUG-ngoai");
        tracing::info!(target: "rustls", "INFO-ngoai");
    });
    let text = read_log(tmp.path(), LOG_FILE);
    assert!(text.contains("DEBUG-tos"), "{text}");
    for no in ["TRACE-tos", "DEBUG-ngoai", "INFO-ngoai"] {
        assert!(!text.contains(no), "{no}: {text}");
    }
}
