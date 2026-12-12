//! Tiến trình quyền admin (R-P3-4): nối pipe của ADR 0003 vào bộ xử lý lệnh `tos_agent::Agent`.
//!
//! `tos-agent --pipe tos-<hex> --client-pid <PID> [--no-elevate] [--data-dir <thư mục>]`
//!
//! - Một client: đúng tiến trình `--client-pid` (kiểm PID; SID lấy từ token của nó, ADR 0003).
//! - `--no-elevate`: chế độ test (`launch_agent(.., false)`), **chỉ có ở bản debug**: không đòi quyền
//!   admin, không kiểm thư mục exe của client (test chạy từ `target\debug\deps`).
//! - `--data-dir`: thư mục dữ liệu khác `<ProgramData>\TransferOS` (known folder, chung với `tos-cli`), **chỉ có ở bản
//!   debug** (test): bản phát hành gặp tham số này thì thoát mã 2. Bản debug in cảnh báo ra stderr; ngoài mô hình đe
//!   dọa (CP-7, ADR 0018 mục 9).
//! - `--log-debug`: nhật ký mức debug cho crate `tos-*`, **chỉ có ở bản debug**. Mức không đọc từ `RUST_LOG`.
//!
//! Nhật ký (CP-6, ADR 0018 mục 8): vùng đệm RAM từ đầu; `data_dir\logs\agent.log` chỉ mở ở lần đầu agent làm việc của
//! máy đích; máy nguồn không bao giờ ghi nhật ký ra đĩa.
//!
//! Mã thoát: 0 = client ngắt bình thường; 2 = sai tham số hoặc không đủ quyền; 1 = lỗi khác.

#[cfg(windows)]
fn main() {
    // ADR 0015 mục 7: lấy rồi bỏ ngay TOS_PACKAGE_PASSWORD, trước mọi luồng. Agent không dùng biến này (mật khẩu đi
    // qua IPC), nhưng khi GUI mở agent bằng quyền admin (`ShellExecuteExW` "runas") thì agent thừa hưởng môi trường
    // của GUI; không xóa thì tiến trình con của agent (winget, bước cài ứng dụng...) sẽ thấy mật khẩu. Lỗi (biến không
    // phải Unicode) thì biến vẫn đã bị xóa: bỏ qua.
    drop(tos_win::take_env_var_at_startup(
        tos_win::PACKAGE_PASSWORD_ENV,
    ));
    std::process::exit(match win::run() {
        Ok(()) => 0,
        Err((code, msg)) => {
            eprintln!("tos-agent: {msg}");
            code
        }
    });
}

#[cfg(not(windows))]
fn main() {
    eprintln!("tos-agent chỉ chạy trên Windows");
    std::process::exit(2);
}

#[cfg(windows)]
mod win {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use tos_agent::real::{NetPairing, WinMachine};
    use tos_agent::{Agent, Config, deliver_to, pairing_channel};
    use tos_core::agent_log::{AgentLog, Limits, win_store};
    use tos_ipc::Frame;
    use tos_win::pipe::{
        AGENT_TO_GUI_MAX_FRAME, FrameReader, GUI_TO_AGENT_MAX_FRAME, Peer, PipeServer, write_frame,
    };

    struct Args {
        pipe: String,
        client_pid: u32,
        no_elevate: bool,
        data_dir: Option<PathBuf>,
        log_debug: bool,
    }

    fn args() -> Result<Args, String> {
        let mut it = std::env::args().skip(1);
        let (mut pipe, mut pid, mut no_elevate, mut data_dir) = (None, None, false, None);
        let mut log_debug = false;
        while let Some(a) = it.next() {
            match a.as_str() {
                "--pipe" => pipe = it.next(),
                "--client-pid" => pid = it.next().and_then(|p| p.parse().ok()),
                // Chỉ bản debug (test): bản phát hành không bỏ kiểm tra client được (review PR #3).
                "--no-elevate" if cfg!(debug_assertions) => no_elevate = true,
                // Chỉ bản debug (CP-7): bản phát hành luôn dùng `<ProgramData>\TransferOS` từ known folder.
                "--data-dir" if cfg!(debug_assertions) => data_dir = it.next().map(PathBuf::from),
                // Chỉ bản debug, như `--no-elevate`: bản phát hành không có đường nào nâng mức nhật ký.
                "--log-debug" if cfg!(debug_assertions) => log_debug = true,
                // Không có `--user-sid`: SID lấy từ token của client (review PR #3).
                _ => return Err(format!("tham số lạ {a:?}")),
            }
        }
        Ok(Args {
            pipe: pipe.ok_or("thiếu --pipe")?,
            client_pid: pid.ok_or("thiếu hoặc sai --client-pid")?,
            no_elevate,
            data_dir,
            log_debug,
        })
    }

    pub fn run() -> Result<(), (i32, String)> {
        tos_win::pipe::harden_dll_search().map_err(|e| (1, e.to_string()))?;
        let a = args().map_err(|e| (2, e))?;
        let data_dir = match a.data_dir.clone() {
            Some(d) => {
                eprintln!(
                    "tos-agent: cảnh báo: --data-dir chỉ dành cho test (bản debug), không kiểm thư mục cha là ProgramData"
                );
                d
            }
            // Known folder, không đọc biến môi trường (CP-7).
            None => tos_win::data_root::default_data_dir().map_err(|e| (1, e.to_string()))?,
        };
        // Nhật ký: RAM trước, file mở khi biết là máy đích (`Agent::enter_target`). Panic hook không ghi payload.
        let log = AgentLog::new(win_store(data_dir.clone()), Limits::default());
        if let Err(e) = log.install(a.log_debug) {
            eprintln!("tos-agent: {e}");
        }
        std::panic::set_hook(AgentLog::panic_hook());
        tracing::info!(version = env!("CARGO_PKG_VERSION"), "tos-agent start");
        let elevated = tos_win::privilege::is_elevated().map_err(|e| (1, e.to_string()))?;
        if !elevated && !a.no_elevate {
            return Err((2, "cần chạy với quyền quản trị".into()));
        }
        let peer = Peer::open(a.client_pid).map_err(|e| (1, e.to_string()))?;
        if !a.no_elevate {
            let exe = std::env::current_exe().map_err(|e| (1, e.to_string()))?;
            let dir = exe
                .parent()
                .ok_or((1, "không rõ thư mục agent".to_string()))?;
            peer.check_launcher(dir).map_err(|e| (2, e.to_string()))?;
        }
        let pipe = PipeServer::create(&a.pipe, &peer)
            .and_then(|s| s.accept(&peer))
            .map_err(|e| (1, e.to_string()))?;
        let pipe = Arc::new(pipe);

        // Một khóa cho mọi lần ghi để khung trả lời và khung sự kiện không xen nhau.
        let writer = Arc::new(Mutex::new(()));
        let send = {
            let (pipe, writer) = (pipe.clone(), writer.clone());
            move |frame: &Frame| {
                let Ok(bytes) = serde_json::to_vec(frame) else {
                    return;
                };
                let _g = writer.lock().unwrap_or_else(|p| p.into_inner());
                // ADR 0011 mục 4: manifest, báo cáo lớn đi được trong một khung.
                if let Err(e) = write_frame(&*pipe, &bytes, AGENT_TO_GUI_MAX_FRAME) {
                    tracing::warn!(error = %e, "ghi pipe lỗi");
                }
            }
        };
        let send = Arc::new(send);
        let emit = {
            let send = send.clone();
            Arc::new(move |ev| send(&Frame::Event(ev)))
        };
        let cfg = Config { data_dir, elevated };
        // Kết quả ghép đôi đi từ luồng mạng qua kênh vào agent (luồng mạng không chờ khóa agent).
        let (deliver, inbox) = pairing_channel();
        let machine = Arc::new(WinMachine::new());
        let mut pairing = NetPairing::new(deliver, cfg.incoming_dir());
        // Gói nền, `Fetch`, `prune` theo `state.json` (ADR 0016 mục 5–6, P6-1b).
        pairing.set_store(tos_core::received::ReceivedStore::new(&cfg.data_dir));
        // `info` gửi máy nguồn khi ghép đôi/nối lại: chỗ trống lúc đó (ADR 0011 mục 3).
        let (m, journal) = (machine.clone(), cfg.journal_dir());
        pairing.set_info(move || match tos_agent::target_info(m.as_ref(), &journal) {
            Ok(t) => serde_json::to_vec(&t).unwrap_or_default(),
            Err(e) => {
                tracing::warn!(error = %e.message, "không dựng được info máy đích");
                b"{}".to_vec()
            }
        });
        // Staging (ADR 0010 mục 6, ADR 0018): không mở lúc khởi động; mở ở mục user có luồng đầu
        // tiên của một lần áp, khi đã giữ journal (quyền áp độc quyền của máy) nên dọn run cũ
        // không đụng run của agent khác. Cần admin; không mở được thì như khi không có staging.
        let staging = {
            let data_dir = cfg.data_dir.clone();
            Arc::new(tos_agent::LazyStaging::new(move |journal| {
                let s = tos_core::win::Staging::open(&data_dir, journal)?;
                Ok(Arc::new(s) as Arc<dyn tos_agent::StageArea>)
            }))
        };
        let gui_user = peer.user_sid().ok().map(tos_model::Sid);
        // File sao lưu cho việc phiên user (ADR 0007 mục 5, 6, 8) trong `<journal>/backup`.
        let backups = tos_agent::real::JournalBackups::new(&cfg.journal_dir());
        let mut agent = Agent::new(cfg, machine, Box::new(pairing), emit);
        agent.set_session(gui_user, Some(staging));
        agent.set_user_backups(Arc::new(backups));
        agent.set_log(log);
        // Máy nguồn (ADR 0011 phần C): `scan` trả lời trễ; token GUI cho AccessCheck luồng của mục
        // phiên user (ADR 0010 mục 4) lấy từ client của pipe này.
        let respond = {
            let send = send.clone();
            Arc::new(move |r| send(&Frame::Response(r)))
        };
        agent.set_responder(respond);
        let token_pipe = pipe.clone();
        agent.set_source(Arc::new(tos_agent::source::RealSource {
            vss: elevated,
            token: Box::new(move |user| {
                tos_win::access::pipe_client_token(&token_pipe, user)
                    .map_err(|e| tracing::warn!(error = %e, "không lấy được token GUI"))
                    .ok()
            }),
        }));
        let agent = Arc::new(Mutex::new(agent));
        deliver_to(agent.clone(), inbox);
        let lock = || agent.lock().unwrap_or_else(|p| p.into_inner());
        // ADR 0011 mục 4: `set_plan` với nhiều mục cần khung lớn; một khung đang đọc mỗi kết nối.
        let mut reader = FrameReader::new(&*pipe, GUI_TO_AGENT_MAX_FRAME);
        loop {
            match reader.read_frame() {
                Ok(Some(bytes)) => {
                    let mut agent = lock();
                    if let Some(reply) = agent.handle_frame(&bytes) {
                        send(&reply);
                    }
                    // Sự kiện phải tới sau lời trả lời (`import_from` → `PackageReady`).
                    agent.after_reply();
                }
                Ok(None) => break,
                Err(e) => {
                    // Khung quá dài hoặc đứt giữa chừng: luồng byte không còn tin được.
                    tracing::warn!(error = %e, "đọc pipe lỗi; đóng kết nối");
                    break;
                }
            }
        }
        lock().shutdown();
        Ok(())
    }
}
