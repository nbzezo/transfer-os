//! GUI side of the GUI ↔ agent link (ADR 0003, 0007, P3-6).
//!
//! The first call starts `tos-agent.exe` (next to `tos.exe`) through UAC and opens its pipe; the link then lives
//! until the agent goes away, and the next call starts a new agent (one more UAC prompt, ADR 0003 "Hệ quả").
//! Responses go back to the caller waiting on that request id; events go to the webview as `ipc-event`, except
//! `user_task`, which this process runs in the user's session and answers itself (`crate::user_task`).

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};

use tos_ipc::{
    Call, ErrorCode, Event, Frame, IpcError, Reply, Request, Response, UserOp, UserTaskOutcome,
};
use tos_model::{JournalEntry, ModelError, Sid, UserProfile};

use crate::user_task::{self, Tables};

/// Largest frame read from the agent: a manifest of tens of thousands of items (ADR 0011 mục 4). The agent is
/// the trusted side (admin service).
// shortcut: same values as the pipe constants lane W adds to tos-win (ADR 0011 mục 4); use those once merged.
const FROM_AGENT_MAX: usize = 256 * 1024 * 1024;
/// Largest frame sent to the agent (a `set_plan` of about 2 million ids); the agent refuses more.
const TO_AGENT_MAX: usize = 16 * 1024 * 1024;

pub type Answer = Result<Reply, IpcError>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn failed(message: impl Into<String>) -> IpcError {
    IpcError {
        code: ErrorCode::Failed,
        message: message.into(),
    }
}

fn lost() -> IpcError {
    failed(
        "Mất kết nối với phần xử lý nền của Transfer OS. Làm lại thao tác vừa rồi; khi Windows hỏi quyền quản trị, chọn \"Có\".",
    )
}

/// One open pipe to an agent: writes requests, hands each response to the caller waiting on its id.
pub struct Conn {
    out: Mutex<Box<dyn Write + Send>>,
    /// `None` once the pipe is closed: waiting and later callers get `lost()`.
    pending: Mutex<Option<HashMap<u64, mpsc::Sender<Answer>>>>,
    next_id: AtomicU64,
}

impl Conn {
    pub fn new(out: Box<dyn Write + Send>) -> Self {
        Self {
            out: Mutex::new(out),
            pending: Mutex::new(Some(HashMap::new())),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn is_open(&self) -> bool {
        lock(&self.pending).is_some()
    }

    /// Send `call` and wait for its answer. Blocks: run it off the UI thread.
    pub fn call(&self, call: Call) -> Answer {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        match lock(&self.pending).as_mut() {
            Some(map) => map.insert(id, tx),
            None => return Err(lost()),
        };
        let bytes = serde_json::to_vec(&Frame::Request(Request { id, call }))
            .map_err(|e| failed(format!("Không mã hóa được lệnh: {e}")))?;
        let sent = {
            let mut out = lock(&self.out);
            if bytes.len() > TO_AGENT_MAX {
                Err(failed("Lệnh quá lớn để gửi cho phần xử lý nền."))
            } else {
                out.write_all(&bytes)
                    .and_then(|()| out.write_all(b"\n"))
                    .and_then(|()| out.flush())
                    .map_err(|_| lost())
            }
        };
        if let Err(e) = sent {
            if let Some(map) = lock(&self.pending).as_mut() {
                map.remove(&id);
            }
            return Err(e);
        }
        rx.recv().unwrap_or_else(|_| Err(lost()))
    }

    /// Take one frame read from the agent: answers go to their caller, events are returned.
    pub fn receive(&self, line: &[u8]) -> Option<Event> {
        // Never log the frame itself: it may carry manifest items (ADR 0008).
        let frame = std::str::from_utf8(line).ok().map(tos_ipc::decode);
        match frame {
            Some(Ok(Frame::Response(r))) => {
                let (id, answer) = match r {
                    Response::Ok { id, result } => (id, Ok(result)),
                    Response::Err { id, error } => (id, Err(error)),
                };
                let tx = lock(&self.pending).as_mut().and_then(|m| m.remove(&id));
                if let Some(tx) = tx {
                    let _ = tx.send(answer);
                }
                None
            }
            Some(Ok(Frame::Event(e))) => Some(e),
            Some(Ok(Frame::Request(_))) | Some(Err(_)) | None => {
                eprintln!("tos: bỏ qua một khung tin không hợp lệ từ agent");
                None
            }
        }
    }

    /// The pipe is gone: fail every waiting call and refuse new ones.
    pub fn close(&self) {
        lock(&self.pending).take();
    }
}

/// `user_task` from the agent (ADR 0007): work that must run in this user's session. Only for `me`, the user
/// this GUI runs as; the journal of an apply goes back to the agent through `IpcJournal`. Answered with
/// `user_task_done` once every staging file is closed.
pub fn user_task(
    conn: &Conn,
    task_id: u64,
    user: &Sid,
    op: &UserOp,
    me: Option<&UserProfile>,
    tables: &Tables,
) {
    let outcome = match me {
        Some(me) if me.sid.0.eq_ignore_ascii_case(&user.0) => {
            let mut journal = IpcJournal { conn, task_id };
            user_task::run(op, me, tables, &mut journal)
        }
        _ => UserTaskOutcome::Failed {
            message: "Việc này phải chạy trong phiên của một tài khoản khác. Đăng nhập tài khoản đó, mở Transfer OS và chạy lại.".into(),
        },
    };
    if let Err(e) = conn.call(Call::UserTaskDone { task_id, outcome }) {
        eprintln!("tos: user_task_done lỗi: {:?}", e.code);
    }
}

/// `tos_model::Journal` for appliers running in this process (ADR 0007 mục 9): the journal lives in the agent.
pub struct IpcJournal<'a> {
    pub conn: &'a Conn,
    pub task_id: u64,
}

impl tos_model::Journal for IpcJournal<'_> {
    fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
        let task_id = self.task_id;
        match self.conn.call(Call::JournalRecord { task_id, entry }) {
            Ok(Reply::Ok) => Ok(()),
            Ok(_) => Err(ModelError::Other(
                "agent trả lời sai loại cho journal_record".into(),
            )),
            Err(e) => Err(ModelError::Other(e.message)),
        }
    }

    fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
        let task_id = self.task_id;
        match self.conn.call(Call::ReserveBackup { task_id }) {
            Ok(Reply::BackupPath { path }) => Ok(PathBuf::from(path)),
            Ok(_) => Err(ModelError::Other(
                "agent trả lời sai loại cho reserve_backup".into(),
            )),
            Err(e) => Err(ModelError::Other(e.message)),
        }
    }
}

/// The app's link to its agent, started on first use.
#[derive(Default)]
pub struct AgentLink(Mutex<Option<Arc<Conn>>>);

impl AgentLink {
    /// `emit` sends an agent event to the webview.
    pub fn call(&self, call: Call, emit: impl Fn(&Event) + Send + 'static) -> Answer {
        let conn = {
            // Held while starting, so concurrent first calls share one UAC prompt.
            let mut slot = lock(&self.0);
            match slot.as_ref() {
                Some(c) if c.is_open() => c.clone(),
                _ => {
                    let c = start(emit)?;
                    *slot = Some(c.clone());
                    c
                }
            }
        };
        conn.call(call)
    }
}

#[cfg(windows)]
fn start(emit: impl Fn(&Event) + Send + 'static) -> Result<Arc<Conn>, IpcError> {
    use tos_win::WinError;
    use tos_win::pipe::{
        CONNECT_TIMEOUT, FrameReader, Pipe, connect, launch_agent, random_pipe_name,
    };

    struct Writer(Arc<Pipe>);
    impl Write for Writer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            (&*self.0).write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let start_failed = |e: WinError| match e {
        WinError::UacCancelled => IpcError {
            code: ErrorCode::Cancelled,
            message: e.to_string(),
        },
        e => failed(format!(
            "Không khởi động được phần xử lý nền của Transfer OS: {e}"
        )),
    };
    // Installed side by side under Program Files; the agent checks that its client runs from its own folder.
    let exe = std::env::current_exe()
        .map_err(|e| failed(format!("Không rõ thư mục của Transfer OS: {e}")))?
        .with_file_name("tos-agent.exe");
    if !exe.is_file() {
        return Err(failed(format!("Không tìm thấy {}.", exe.display())));
    }
    let name = random_pipe_name().map_err(start_failed)?;
    let pid = std::process::id().to_string();
    let agent =
        launch_agent(&exe, &["--pipe", &name, "--client-pid", &pid], true).map_err(start_failed)?;
    let pipe = Arc::new(connect(&name, &agent, CONNECT_TIMEOUT).map_err(start_failed)?);
    let conn = Arc::new(Conn::new(Box::new(Writer(pipe.clone()))));
    let me = user_task::me();

    let reader = conn.clone();
    std::thread::spawn(move || {
        let mut frames = FrameReader::new(&*pipe, FROM_AGENT_MAX);
        while let Ok(Some(line)) = frames.read_frame() {
            match reader.receive(&line) {
                Some(Event::UserTask { task_id, user, op }) => {
                    // Off the reader thread: answering is itself a call that waits for a response.
                    let (conn, me) = (reader.clone(), me.clone());
                    std::thread::spawn(move || {
                        let tables = user_task::tables();
                        user_task(&conn, task_id, &user, &op, me.as_ref(), &tables)
                    });
                }
                Some(e) => emit(&e),
                None => {}
            }
        }
        reader.close();
        drop(agent);
    });
    Ok(conn)
}

#[cfg(not(windows))]
fn start(_emit: impl Fn(&Event) + Send + 'static) -> Result<Arc<Conn>, IpcError> {
    Err(failed("Transfer OS chỉ chạy trên Windows."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user_task::tests as ut;
    use tos_model::{Journal, JournalAction};

    /// Captures what the GUI writes; tests answer like the agent through `Conn::receive`.
    #[derive(Clone, Default)]
    struct Sent(Arc<Mutex<Vec<u8>>>);
    impl Write for Sent {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            lock(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn requests(sent: &Sent) -> Vec<Request> {
        String::from_utf8(lock(&sent.0).clone())
            .unwrap()
            .lines()
            .map(|l| match tos_ipc::decode(l).unwrap() {
                Frame::Request(r) => r,
                f => panic!("not a request: {f:?}"),
            })
            .collect()
    }

    /// Answer the n-th request (1-based id) once it has been written.
    fn answer(conn: &Arc<Conn>, sent: &Sent, id: u64, result: Answer) {
        while requests(sent).len() < id as usize {
            std::thread::yield_now();
        }
        let r = match result {
            Ok(result) => Response::Ok { id, result },
            Err(error) => Response::Err { id, error },
        };
        assert!(
            conn.receive(tos_ipc::encode(&Frame::Response(r)).trim_end().as_bytes())
                .is_none()
        );
    }

    fn setup() -> (Arc<Conn>, Sent) {
        let sent = Sent::default();
        (Arc::new(Conn::new(Box::new(sent.clone()))), sent)
    }

    #[test]
    fn answers_reach_their_caller_and_events_pass_through() {
        let (conn, sent) = setup();
        let c = conn.clone();
        let waiting = std::thread::spawn(move || c.call(Call::Ping));
        answer(&conn, &sent, 1, Ok(Reply::Pong));
        assert_eq!(waiting.join().unwrap(), Ok(Reply::Pong));

        let c = conn.clone();
        let waiting = std::thread::spawn(move || c.call(Call::Start(None)));
        answer(
            &conn,
            &sent,
            2,
            Err(IpcError {
                code: ErrorCode::InvalidState,
                message: "x".into(),
            }),
        );
        assert_eq!(
            waiting.join().unwrap().unwrap_err().code,
            ErrorCode::InvalidState
        );

        let ev = conn.receive(br#"{"frame":"event","event":"warning","data":{"message":"m"}}"#);
        assert!(matches!(ev, Some(Event::Warning { .. })));
        assert!(
            conn.receive(b"{not json").is_none(),
            "a bad frame is dropped, not a crash"
        );
    }

    #[test]
    fn closing_fails_waiting_and_later_calls() {
        let (conn, sent) = setup();
        let c = conn.clone();
        let waiting = std::thread::spawn(move || c.call(Call::Ping));
        while requests(&sent).is_empty() {
            std::thread::yield_now();
        }
        conn.close();
        assert_eq!(waiting.join().unwrap(), Err(lost()));
        assert_eq!(conn.call(Call::Ping), Err(lost()));
        assert!(!conn.is_open());
    }

    #[test]
    fn user_task_of_another_account_is_refused_with_a_message() {
        let (conn, sent) = setup();
        let c = conn.clone();
        let op = UserOp::Collect {
            collector: "printer".into(),
        };
        let t = std::thread::spawn(move || {
            let tables = ut::tables(&Arc::default());
            user_task(
                &c,
                7,
                &Sid("S-1-5-21-1".into()),
                &op,
                Some(&ut::me()),
                &tables,
            );
            user_task(&c, 8, &Sid(ut::ME.into()), &op, None, &tables);
        });
        answer(&conn, &sent, 1, Ok(Reply::Ok));
        answer(&conn, &sent, 2, Ok(Reply::Ok));
        t.join().unwrap();
        for (i, task) in [(0, 7), (1, 8)] {
            let Call::UserTaskDone {
                task_id,
                outcome: UserTaskOutcome::Failed { message },
            } = &requests(&sent)[i].call
            else {
                panic!("expected user_task_done");
            };
            assert_eq!(*task_id, task);
            assert!(message.contains("tài khoản khác"), "other user's task");
        }
    }

    /// An apply in this session: the journal steps go to the agent on the task, then the result.
    #[test]
    fn user_task_apply_journals_through_the_agent_then_answers() {
        let (conn, sent) = setup();
        let c = conn.clone();
        let dir = ut::Dir::new();
        let staged = dir.file("wallpaper", b"anh nen");
        let op = UserOp::Apply {
            item: Box::new(ut::item(
                tos_model::SettingKind::Printer,
                &[("wallpaper", 7)],
            )),
            data_file: None,
            stream_files: vec![staged.clone()],
            app: None,
        };
        let seen = Arc::default();
        let s = Arc::clone(&seen);
        let t = std::thread::spawn(move || {
            let tables = ut::tables(&s);
            user_task(
                &c,
                5,
                &Sid(ut::ME.to_lowercase()),
                &op,
                Some(&ut::me()),
                &tables,
            )
        });
        answer(
            &conn,
            &sent,
            1,
            Ok(Reply::BackupPath {
                path: r"C:\j\backups\1".into(),
            }),
        );
        answer(&conn, &sent, 2, Ok(Reply::Ok));
        answer(&conn, &sent, 3, Ok(Reply::Ok));
        t.join().unwrap();
        let calls: Vec<_> = requests(&sent).into_iter().map(|r| r.call).collect();
        assert!(matches!(calls[0], Call::ReserveBackup { task_id: 5 }));
        let Call::JournalRecord { task_id: 5, entry } = &calls[1] else {
            panic!("expected journal_record");
        };
        assert_eq!(entry.user, Some(Sid(ut::ME.into())));
        assert!(matches!(
            &calls[2],
            Call::UserTaskDone {
                task_id: 5,
                outcome: UserTaskOutcome::Applied(r),
            } if r.status == tos_model::ItemStatus::Done
        ));
        assert_eq!(seen.lock().unwrap().applied.len(), 1);
        std::fs::remove_file(&staged.path).expect("closed before answering");
    }

    #[test]
    fn user_task_undo_runs_in_the_session_and_answers_undone() {
        let (conn, sent) = setup();
        let c = conn.clone();
        let op = UserOp::Undo {
            entry: JournalEntry {
                owner: "printer".into(),
                user: Some(Sid(ut::ME.into())),
                action: JournalAction::Setting {
                    kind: tos_model::SettingKind::Printer,
                    name: "HP".into(),
                    undo: serde_json::json!({}),
                },
            },
        };
        let t = std::thread::spawn(move || {
            let tables = ut::tables(&Arc::default());
            user_task(&c, 9, &Sid(ut::ME.into()), &op, Some(&ut::me()), &tables)
        });
        answer(&conn, &sent, 1, Ok(Reply::Ok));
        t.join().unwrap();
        assert!(matches!(
            requests(&sent)[0].call,
            Call::UserTaskDone {
                task_id: 9,
                outcome: UserTaskOutcome::Undone
            }
        ));
    }

    #[test]
    fn ipc_journal_maps_to_journal_calls() {
        let (conn, sent) = setup();
        let c = conn.clone();
        let t = std::thread::spawn(move || {
            let mut j = IpcJournal {
                conn: &c,
                task_id: 3,
            };
            let path = j.reserve_backup().unwrap();
            let entry = JournalEntry {
                owner: "printer".into(),
                user: Some(Sid("S-1-5-21-1".into())),
                action: JournalAction::Setting {
                    kind: tos_model::SettingKind::Printer,
                    name: "HP".into(),
                    undo: serde_json::json!({}),
                },
            };
            (path, j.record(entry))
        });
        answer(
            &conn,
            &sent,
            1,
            Ok(Reply::BackupPath {
                path: r"C:\j\backups\1".into(),
            }),
        );
        answer(
            &conn,
            &sent,
            2,
            Err(IpcError {
                code: ErrorCode::BadRequest,
                message: "sai SID".into(),
            }),
        );
        let (path, recorded) = t.join().unwrap();
        assert_eq!(path, PathBuf::from(r"C:\j\backups\1"));
        assert!(matches!(recorded, Err(ModelError::Other(m)) if m == "sai SID"));
        let calls: Vec<_> = requests(&sent).into_iter().map(|r| r.call).collect();
        assert!(matches!(calls[0], Call::ReserveBackup { task_id: 3 }));
        assert!(matches!(calls[1], Call::JournalRecord { task_id: 3, .. }));
    }
}
