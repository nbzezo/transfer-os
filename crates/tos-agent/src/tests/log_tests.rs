//! CP-6 (ADR 0018 mục 8): nhật ký agent mở trễ theo vai. File nhật ký thật (`plain_store`, thư mục tạm) nối qua
//! `Agent::set_log`; sự kiện từ mọi luồng tới đó qua subscriber toàn cục của tệp test (`ROUTE`). Các test này chạy nối
//! tiếp (`SERIAL`); mật khẩu và đường dẫn đánh dấu là chuỗi riêng của từng test, nên dòng lạc từ test song song khác
//! không làm sai kết luận "không lộ".

use std::sync::MutexGuard;

use tos_core::agent_log::{AgentLog, LOG_FILE, Limits, SOURCE_LINE, plain_store};
use tos_package::BaseInput;

use super::*;

const BASE: &str = "goi-nen-log";
const FAKE: &str = "goi-gia-log";
/// Tên thư mục đánh dấu "đường dẫn của người dùng": không được xuất hiện trong nhật ký.
const MARKER: &str = "NGUOI-DUNG-marker";

static SERIAL: Mutex<()> = Mutex::new(());

/// Gắn nhật ký thật (thư mục dữ liệu của agent) vào agent của `l` và vào `ROUTE`; gỡ `ROUTE` khi drop.
struct Routed {
    data: PathBuf,
    _serial: MutexGuard<'static, ()>,
}

impl Routed {
    fn new(l: &mut Lab) -> Self {
        let serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        global_log();
        let data = l.agent.cfg.data_dir.clone();
        let log = AgentLog::new(plain_store(data.clone()), Limits::default());
        *ROUTE.lock().unwrap_or_else(|p| p.into_inner()) = Some(log.clone());
        l.agent.set_log(log);
        Self {
            data,
            _serial: serial,
        }
    }

    fn text(&self) -> String {
        fs::read_to_string(self.data.join("logs").join(LOG_FILE)).unwrap_or_default()
    }

    /// Có file nhật ký nào trong `logs`. Thư mục `logs` rỗng có thể có: máy đích tạo gốc dữ liệu và cả sáu mục con
    /// (CP-7) trước khi biết nhật ký có được mở hay không.
    fn has_log_files(&self) -> bool {
        std::fs::read_dir(self.data.join("logs")).is_ok_and(|mut d| d.next().is_some())
    }
}

impl Drop for Routed {
    fn drop(&mut self) {
        *ROUTE.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

/// Nhật ký không chứa bí mật nào (mật khẩu, đường dẫn đánh dấu). Có test riêng chứng minh hàm này bắt được lộ.
fn assert_clean(log: &str, secrets: &[&str]) {
    for s in secrets {
        assert!(!log.contains(s), "nhật ký lộ {s:?}: {log}");
    }
}

#[test]
#[should_panic(expected = "nhật ký lộ")]
fn assert_clean_catches_a_leak() {
    let pw = test_password();
    assert_clean(&format!("INFO tos_agent: argon2 password={pw}"), &[&pw]);
}

/// Gói gửi trước P và gói tăng dần T (`PKG`) trên "ổ rời" `dir`, cùng mật khẩu `pw`; thêm gói giả `FAKE` mượn khối
/// của P nhưng mã hóa bằng `other` (mở P bằng `other` → sai mật khẩu gói nền).
fn drive_packages(dir: &Path, pw: &str, other: &str) {
    let base_m = Manifest {
        presync: true,
        ..test_manifest(BASE, vec![])
    };
    write_manifest(dir, &base_m, Some(&key_for(pw, BASE)), None);
    let base = BaseInput::open_encrypted(
        &mut FileSource::open(dir, BASE).unwrap(),
        &Password::new(pw.to_owned()).unwrap(),
    )
    .unwrap();
    for (id, key) in [(PKG, pw), (FAKE, other)] {
        let m = Manifest {
            base: Some(base.base_ref()),
            ..test_manifest(id, vec![])
        };
        write_manifest(dir, &m, Some(&key_for(key, id)), Some(&base));
    }
}

fn import_from(l: &mut Lab, dir: &Path, pw: &str) -> Response {
    send(
        &mut l.agent,
        Call::ImportFrom {
            dir: dir.to_string_lossy().into_owned(),
            base_dir: None,
            password: Some(Secret::new(pw.to_owned())),
        },
    )
}

/// Đặc tả CP-6 mục 5 test 1, máy đích: `ImportFrom` sai mật khẩu (gói và gói nền), rồi đúng, gói nằm dưới thư mục
/// đánh dấu. Nhật ký có dòng thời gian Argon2, không có mật khẩu nào và không có đường dẫn đánh dấu.
#[test]
fn target_log_has_argon2_but_no_password_or_user_path() {
    let mut l = lab();
    let r = Routed::new(&mut l);
    let pw = format!("mật-khẩu-{}", test_password());
    let wrong = format!("sai-{}", test_password());
    let usb = l.root.join(MARKER);
    drive_packages(&usb, &pw, &wrong);

    let e = error_of(import_from(&mut l, &usb.join(PKG), &wrong));
    assert_eq!(e.code, ErrorCode::WrongPassword, "{e:?}");
    let e = error_of(import_from(&mut l, &usb.join(FAKE), &wrong));
    assert_eq!(
        e.code,
        ErrorCode::BaseMismatch,
        "sai mật khẩu gói nền: {e:?}"
    );
    assert!(matches!(
        import_from(&mut l, &usb.join(PKG), &pw),
        Response::Ok { .. }
    ));

    let text = r.text();
    assert!(
        text.contains("argon2: drive package unlocked") && text.contains(&format!("package={PKG}")),
        "{text}"
    );
    assert_clean(&text, &[&pw, &wrong, MARKER]);
}

/// Đặc tả CP-6 mục 5 test 1, máy đích qua mạng: `Unlock` sai mật khẩu rồi đúng trên gói tăng dần nhận được (có gói
/// nền). Nhật ký có dòng thời gian Argon2, không có mật khẩu nào.
#[test]
fn target_unlock_logs_argon2_but_no_password() {
    use super::received_tests::{presync_then_incremental, unlock};
    let mut l = lab();
    let r = Routed::new(&mut l);
    let pw = format!("mật-khẩu-mạng-{}", test_password());
    let wrong = format!("sai-mạng-{}", test_password());
    presync_then_incremental(&mut l, &pw);
    let e = error_of(unlock(&mut l, PKG, Some(&wrong)));
    assert_eq!(e.code, ErrorCode::WrongPassword, "{e:?}");
    assert!(matches!(
        unlock(&mut l, PKG, Some(&pw)),
        Response::Ok { .. }
    ));
    let text = r.text();
    assert!(
        text.contains("argon2: package unlocked") && text.contains(&format!("package={PKG}")),
        "{text}"
    );
    assert_clean(&text, &[&pw, &wrong]);
}

/// Đặc tả CP-6 mục 5 test 1 và 2, máy nguồn: `Hello`, `Scan`, `ExportTo` có mật khẩu (thư mục đích có đường dẫn đánh
/// dấu). Thư mục dữ liệu không có `logs`, thư mục đích không có file nhật ký nào.
#[test]
fn source_never_writes_a_log_file() {
    let mut l = lab();
    let r = Routed::new(&mut l);
    let replies = source_lab(&mut l);
    ok(
        &mut l.agent,
        Call::Hello {
            protocol: PROTOCOL_VERSION,
        },
    );
    let m = scan_done(&mut l, &replies);
    plan_all_files(&mut l, &m);
    while l.events.try_recv().is_ok() {}
    let pw = test_password();
    let out = l.root.join(MARKER);
    ok(
        &mut l.agent,
        Call::ExportTo {
            dir: out.to_string_lossy().into_owned(),
            base_dir: None,
            presync: false,
            password: Some(Secret::new(pw.clone())),
        },
    );
    export_done(&mut l, &m.package_id);
    assert!(!r.has_log_files(), "máy nguồn không tạo logs");
    let logs: Vec<_> = walk(&out)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "log"))
        .collect();
    assert!(logs.is_empty(), "{logs:?}");
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p.clone());
            }
            out.push(p);
        }
    }
    out
}

/// Đổi vai trong một tiến trình (lead chính): `Pair Target` mở file; `Scan` sau đó ghi dòng cố định rồi ngừng ghi.
#[test]
fn target_then_source_stops_logging_with_fixed_line() {
    let mut l = lab();
    let r = Routed::new(&mut l);
    let replies = source_lab(&mut l);
    ok(
        &mut l.agent,
        Call::Pair {
            role: Role::Target,
            peer: None,
        },
    );
    assert!(r.has_log_files(), "Pair Target mở nhật ký");
    ok(&mut l.agent, Call::CancelPair);
    let _m = scan_done(&mut l, &replies);
    tracing::info!("sau khi chuyen vai");
    let text = r.text();
    assert!(text.ends_with(SOURCE_LINE), "{text}");
    assert!(!text.contains("sau khi chuyen vai"), "{text}");
}

/// Đổi vai ngược lại: `Scan` trước, `Pair Target` sau → không bao giờ mở file (chưa mở thì không mở chỉ để ghi dòng
/// cố định).
#[test]
fn source_then_target_never_opens_file() {
    let mut l = lab();
    let r = Routed::new(&mut l);
    let replies = source_lab(&mut l);
    let _m = scan_done(&mut l, &replies);
    ok(
        &mut l.agent,
        Call::Pair {
            role: Role::Target,
            peer: None,
        },
    );
    ok(&mut l.agent, Call::CancelPair);
    assert!(!r.has_log_files());
}

/// Lệnh máy đích bị từ chối (chưa có gói, máy nguồn chưa quét) không mở nhật ký (Codex: mở sau kiểm vai và trạng thái).
#[test]
fn refused_target_calls_do_not_open_log() {
    let mut l = lab();
    let r = Routed::new(&mut l);
    let e = fails(
        &mut l.agent,
        Call::Unlock {
            package_id: PKG.into(),
            password: Some(Secret::new(test_password())),
        },
    );
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    let e = fails(&mut l.agent, Call::Start(None));
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    let e = fails(
        &mut l.agent,
        Call::Rollback {
            package_id: PKG.into(),
        },
    );
    assert_eq!(e.code, ErrorCode::InvalidState, "{e:?}");
    assert!(!r.has_log_files());
}
