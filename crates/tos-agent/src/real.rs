//! Máy thật (Windows): `Machine` bằng `tos_core::win` và `tos_win::disk`.

use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tos_core::win::{WinFs, WinProbe, WinProfiles};
use tos_core::{DestProbe, FsOps, ProfileOps, TargetMachine};
use tos_ipc::DriveSpace;
use tos_model::ModelError;

use tos_core::received::{BaseLock, ReceivedStore};
use tos_ipc::{LinkKind, Role, UnpairReason};
use tos_package::{INDEX, MANIFEST};
use tos_transport::net::{
    BaseCandidate, CancelHandle, DEFAULT_PORT, EventKind, FetchRefusal, PairedLink, PruneRefusal,
    TargetReply, Timeouts, advertise, discover_with, space_check,
};
use tos_transport::{NetReceiver, NetSender};
use tos_win::WinError;
use tos_win::firewall::InboundRule;
use tos_win::user_backup::{UserBackups, is_in_use};

use crate::received;
use crate::{
    BackupError, BaseUnlock, Deliver, HeldLock, Machine, Pairing, PairingEvent, SendError, SendJob,
    SendOrder, StageArea, StagedFiles, UserBackupArea,
};

pub struct WinMachine {
    fs: WinFs,
    profiles: WinProfiles,
}

impl WinMachine {
    pub fn new() -> Self {
        Self {
            fs: WinFs,
            profiles: WinProfiles,
        }
    }
}

impl Default for WinMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl Machine for WinMachine {
    fn target(&self, accounts: &[&str], journal_dir: &Path) -> Result<TargetMachine, ModelError> {
        tos_core::win::detect_target(accounts, journal_dir)
    }

    fn drives(&self) -> Result<Vec<DriveSpace>, ModelError> {
        let vols = tos_win::disk::volumes().map_err(|e| ModelError::Other(e.to_string()))?;
        Ok(vols
            .iter()
            .map(|v| DriveSpace {
                letter: v.letter.to_ascii_uppercase(),
                free_bytes: v.free,
                total_bytes: v.total,
                removable: v.is_external(),
            })
            .collect())
    }

    fn profiles(&self) -> &dyn ProfileOps {
        &self.profiles
    }

    fn fs(&self) -> &dyn FsOps {
        &self.fs
    }

    fn probe(&self) -> &dyn DestProbe {
        &WinProbe
    }

    fn settings(&self) -> Vec<Box<dyn tos_model::Applier>> {
        tos_core::win::setting_appliers()
    }

    fn apps(&self) -> Vec<Box<dyn tos_model::Applier>> {
        tos_core::win::app_appliers()
    }

    fn user_signed_in(&self, sid: &tos_model::Sid) -> bool {
        tos_core::win::user_signed_in(sid)
    }

    fn unload_stale_hives(&self) {
        tos_core::win::unload_stale_hives();
    }

    fn fill_setting_space(
        &self,
        target: &mut TargetMachine,
        manifest: &tos_model::Manifest,
        plan: &tos_model::Plan,
    ) {
        tos_core::win::fill_setting_space(target, manifest, plan);
    }
}

/// Staging thật (ADR 0010 mục 6): thư mục `staging\<run_id>\<task_id>\` có DACL từ lúc tạo.
impl StageArea for tos_core::win::Staging {
    fn stage(
        &self,
        task_id: u64,
        user: &tos_model::Sid,
        item: &tos_model::Item,
        data: &mut dyn tos_model::ItemData,
    ) -> Result<Box<dyn StagedFiles>, ModelError> {
        Ok(Box::new(tos_core::win::Staging::stage(
            self, task_id, user, item, data,
        )?))
    }
}

impl StagedFiles for tos_core::win::Staged {
    fn files(&self) -> Vec<tos_ipc::StreamFile> {
        tos_core::win::Staged::files(self)
            .iter()
            .map(|(stream, path)| tos_ipc::StreamFile {
                stream: stream.clone(),
                path: path.clone(),
            })
            .collect()
    }
}

/// File sao lưu thật cho việc phiên user (ADR 0007 mục 5, 6, 8): `UserBackups` (làn W) trên
/// `<journal>/backup`. Mở lại mỗi lần: thư mục chỉ có khi journal đã mở (agent kiểm trước khi giữ
/// chỗ). Agent giữ nguyên văn đường dẫn `reserve` trả cho `seal`/`remove` (`UserBackups` so
/// nguyên văn với thư mục của nó).
pub struct JournalBackups {
    dir: PathBuf,
}

impl JournalBackups {
    pub fn new(journal_dir: &Path) -> Self {
        let dir = tos_core::FileJournal::backup_dir(journal_dir);
        Self {
            dir: std::path::absolute(&dir).unwrap_or(dir),
        }
    }

    fn open(&self) -> Result<UserBackups, WinError> {
        UserBackups::open(&self.dir)
    }
}

impl UserBackupArea for JournalBackups {
    fn reserve(&self, task_id: u64, user: &tos_model::Sid) -> Result<PathBuf, BackupError> {
        self.open()
            .and_then(|b| b.reserve(task_id, user))
            .map_err(backup_error)
    }

    fn seal(&self, path: &Path, user: &tos_model::Sid) -> Result<(), BackupError> {
        self.open()
            .and_then(|b| b.seal(path, user))
            .map_err(backup_error)
    }

    fn remove(&self, path: &Path) -> Result<(), String> {
        self.open()
            .and_then(|b| b.remove(path))
            .map_err(|e| e.to_string())
    }
}

/// Còn handle mở (GUI chưa đóng file) → `InUse` để agent trả `InvalidState` (ADR 0007 mục 6).
fn backup_error(e: WinError) -> BackupError {
    if is_in_use(&e) {
        BackupError::InUse
    } else {
        BackupError::Other(e.to_string())
    }
}

/// Ghép đôi qua mạng cho máy đích (làn T, ADR 0004, ADR 0009 mục 2): nghe cổng, mở tường lửa,
/// quảng bá mDNS, hiện mã, nhận gói vào `incoming`. Mỗi lần `start` là một thế hệ; `cancel` gửi
/// thông điệp hủy (nếu đang kết nối), đóng cổng, gỡ luật tường lửa, dừng mDNS rồi mới trả về.
pub struct NetPairing {
    deliver: Deliver,
    incoming: PathBuf,
    /// `0.0.0.0:DEFAULT_PORT`; test dùng `127.0.0.1:0`.
    pub addr: SocketAddr,
    /// Mở luật tường lửa và quảng bá mDNS (tắt trong test: cần admin, chạm mạng thật).
    pub expose: bool,
    listening: Arc<Mutex<Option<SocketAddr>>>,
    run: Option<Run>,
    info: Option<Info>,
    /// `state.json` của gói đã nhận (ADR 0016 mục 5): danh sách gói nền, `Fetch`, `Open { base }`, `prune`. Không
    /// đặt: không gói nền nào, mọi `prune` bị transport từ chối.
    store: Option<ReceivedStore>,
    /// Gói nền của lần nhận đang chạy ([`Pairing::held_base`]).
    held: Arc<Mutex<Option<String>>>,
    /// Khóa dùng gói nền đó (`held.lock`, giữa các tiến trình); đi theo `Received` tới khi `state.json` đã ghi.
    held_lock: Arc<Mutex<Option<BaseLock>>>,
    /// Thời hạn của máy nhận (`NetReceiver::timeouts`); `None` = mặc định của transport. Test đặt `idle` ngắn để
    /// kiểm máy nguồn không chạy Argon2 khi đang giữ kết nối (ADR 0016 mục 6).
    pub receiver_timeouts: Option<Timeouts>,
}

/// Dựng `info` (JSON `TargetInfo`) cho máy nguồn mỗi lần ghép đôi/nối lại.
type Info = Arc<dyn Fn() -> Vec<u8> + Send + Sync>;

/// ADR 0011 mục 2: tiến độ phát tối đa 4 lần/giây.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

struct Run {
    generation: u64,
    cancel: CancelHandle,
    decide: mpsc::Sender<bool>,
    /// Máy nguồn: việc gửi gói giao cho luồng giữ kết nối.
    orders: Option<mpsc::Sender<SendOrder>>,
    thread: JoinHandle<()>,
}

/// `serve` dừng vì chính agent máy này đưa transport thông tin sai (`InvalidInput`, ví dụ danh sách gói nền vượt
/// `MAX_BASE_CANDIDATES`; `received::base_candidates` đã cắt ở 16 nên chỉ là lưới an toàn): câu cố định cho người dùng,
/// chi tiết chỉ vào log.
pub const BAD_TARGET_INFO: &str = "Ghép đôi dừng vì máy này gửi thông tin không hợp lệ cho máy cũ (lỗi của Transfer OS, đã ghi vào log). Ghép đôi lại; nếu vẫn lỗi, chuyển bằng ổ rời.";

/// Sự kiện ghép đôi khi `serve` của máy đích lỗi (không phải chính máy này hủy).
fn serve_failed(e: &std::io::Error) -> PairingEvent {
    match EventKind::of(e) {
        EventKind::PeerCancelled(_) | EventKind::Declined(_) => {
            PairingEvent::Lost(UnpairReason::PeerCancelled)
        }
        EventKind::ConnectionLost => PairingEvent::Lost(UnpairReason::ConnectionLost),
        _ if e.kind() == std::io::ErrorKind::InvalidInput => {
            tracing::error!(error = %e, "transport từ chối thông tin máy đích");
            PairingEvent::Failed(BAD_TARGET_INFO.into())
        }
        _ => PairingEvent::Failed(format!("Ghép đôi dừng: {e}")),
    }
}

/// Máy đích (P6-1b): `info` kèm gói nền, `Fetch`, kiểm `Open { base }`, `prune` theo `state.json`, cùng một hàm điều
/// kiện (`received::base_candidate`) ở mọi bước, kiểm lại ở từng lần (ADR 0016 mục 6). Gói nền qua được `Open` thì
/// giữ trong `held` tới khi lần nhận kết thúc. `open` (nhận đè gói đang/đã áp, gói đang làm nền) bị chặn trước khi
/// ghi byte nào (`received::open_verdict`, ADR 0016 mục 5).
fn wire_received(
    rx: &mut NetReceiver,
    store: ReceivedStore,
    incoming: &Path,
    info: Option<Info>,
    held: &Arc<Mutex<Option<String>>>,
    held_lock: &Arc<Mutex<Option<BaseLock>>>,
) {
    let (st, inc) = (store.clone(), incoming.to_path_buf());
    rx.set_target_info(move |_ctx| TargetReply {
        target: info.as_ref().map_or_else(|| b"{}".to_vec(), |f| f()),
        // Kết nối nối lại: transport chỉ giữ gói đã cho ở lần ghép bằng mã gần nhất.
        bases: received::base_candidates(&st, &inc),
    });
    let (st, inc) = (store.clone(), incoming.to_path_buf());
    rx.set_fetch(move |req| {
        if !req.listed {
            // Chỉ để có lý do; không đọc byte nào.
            received::base_candidate(&st, &inc, req.package_id).map_err(received::fetch_refusal)?;
            return Err(tos_transport::net::FetchRefusal::NotListed);
        }
        received::fetch(&st, &inc, req.package_id, req.name)
    });
    let (st, inc, hold, slot) = (
        store.clone(),
        incoming.to_path_buf(),
        held.clone(),
        held_lock.clone(),
    );
    rx.set_base_check(move |base| {
        let lock = received::hold_base(&hold, &st, &inc, base).map_err(received::fetch_refusal)?;
        // Khóa mới lấy xong mới thả khóa cũ (cùng gói: hai khóa dùng chung được).
        *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(lock);
        Ok(())
    });
    let st = store.clone();
    rx.set_open_check(move |id| received::open_verdict(&st, id));
    rx.set_prune_check(move |id| received::prune_verdict(&store, id));
}

/// Máy nguồn: thời gian tối đa cố nối lại sau khi đứt trong lúc gửi (như `tos-cli send --retry`).
const SEND_RETRY: Duration = Duration::from_secs(10 * 60);
/// Máy nguồn: chờ giữa hai lần nối lại.
const RECONNECT_EVERY: Duration = Duration::from_secs(5);
/// Máy nguồn: một lượt dò mDNS khi `pair` không có địa chỉ.
const DISCOVER_FOR: Duration = Duration::from_secs(3);

impl NetPairing {
    pub fn new(deliver: Deliver, incoming: PathBuf) -> Self {
        Self {
            deliver,
            incoming,
            addr: SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT)),
            expose: true,
            listening: Arc::default(),
            run: None,
            info: None,
            store: None,
            held: Arc::default(),
            held_lock: Arc::default(),
            receiver_timeouts: None,
        }
    }

    /// Kho `state.json` (`<data>\packages`) cho máy đích; cùng thư mục dữ liệu với agent.
    pub fn set_store(&mut self, store: ReceivedStore) {
        self.store = Some(store);
    }

    /// `info` gửi máy nguồn (ADR 0011 mục 3). Không đặt thì gửi `{}`.
    pub fn set_info(&mut self, f: impl Fn() -> Vec<u8> + Send + Sync + 'static) {
        self.info = Some(Arc::new(f));
    }

    /// Địa chỉ đang nghe của lần ghép đôi gần nhất (test kết nối vào cổng 0).
    pub fn listening(&self) -> Arc<Mutex<Option<SocketAddr>>> {
        self.listening.clone()
    }

    fn stop(&mut self) {
        if let Some(run) = self.run.take() {
            let Run {
                decide,
                cancel,
                orders,
                thread,
                ..
            } = run;
            let _ = decide.send(false);
            cancel.cancel();
            drop(orders); // luồng đang chờ việc gửi thì thôi chờ
            let _ = thread.join();
        }
    }

    /// Máy nguồn, chưa có địa chỉ: dò máy nhận bằng mDNS, phát `PeerFound` cho mỗi máy mới thấy,
    /// tới khi `cancel`. GUI chọn máy rồi gọi `pair` lại kèm địa chỉ.
    fn start_discovery(&mut self, generation: u64) {
        let cancel = CancelHandle::new();
        let (decide, _) = mpsc::channel();
        let (deliver, stop) = (self.deliver.clone(), cancel.clone());
        let thread = std::thread::spawn(move || {
            let mut seen = std::collections::BTreeSet::new();
            let mut warned = false;
            while !stop.is_cancelled() {
                match discover_with(DISCOVER_FOR, &stop) {
                    Ok(peers) => {
                        for p in peers {
                            let Some(addr) = p.addrs.first() else {
                                continue;
                            };
                            if seen.insert(addr.to_string()) {
                                let name = p.name.split('.').next().unwrap_or(&p.name).to_string();
                                deliver(
                                    generation,
                                    PairingEvent::PeerFound {
                                        name,
                                        addr: addr.to_string(),
                                        link: LinkKind::Other,
                                    },
                                );
                            }
                        }
                    }
                    Err(_) if stop.is_cancelled() => return,
                    Err(e) => {
                        if !warned {
                            tracing::warn!(error = %e, "mdns discover");
                            warned = true;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });
        self.run = Some(Run {
            generation,
            cancel,
            decide,
            orders: None,
            thread,
        });
    }

    /// Máy nguồn có địa chỉ máy nhận: ghép đôi (so mã), nhận `info`, giữ kết nối chờ việc gửi
    /// (ADR 0011 mục 3). Gửi: `open` trên kết nối đó; đứt thì nối lại máy đã ghim (không hỏi mã),
    /// `open` lại cùng gói, bỏ khối máy nhận đã có.
    fn start_source(&mut self, generation: u64, peer: &str) -> Result<(), String> {
        let addr = resolve(peer)?;
        let mut sender = NetSender::new().map_err(|e| format!("Chuẩn bị kết nối: {e}"))?;
        let cancel = sender.cancel_handle();
        // R-P1-17: máy nhận hủy trong lúc người dùng máy này còn đang so mã.
        let deliver = self.deliver.clone();
        sender.on_event(move |ev| {
            if let EventKind::PeerCancelled(_) | EventKind::Declined(_) = ev.kind {
                deliver(generation, PairingEvent::Lost(UnpairReason::PeerCancelled));
            }
        });
        let (decide, decided) = mpsc::channel();
        let (orders, ordered) = mpsc::channel::<SendOrder>();
        let (deliver, stopped) = (self.deliver.clone(), cancel.clone());
        let thread = std::thread::spawn(move || {
            let fail = |e: &std::io::Error| match EventKind::of(e) {
                EventKind::PeerCancelled(_) | EventKind::Declined(_) => {
                    PairingEvent::Lost(UnpairReason::PeerCancelled)
                }
                EventKind::ConnectionLost => PairingEvent::Lost(UnpairReason::ConnectionLost),
                _ => PairingEvent::Failed(format!("Ghép đôi dừng: {e}")),
            };
            let mut confirm = |code: &str| {
                deliver(generation, PairingEvent::Code(code.into()));
                decided.recv().unwrap_or(false)
            };
            let link = match sender.pair(addr, &mut confirm) {
                Ok(l) => l,
                Err(_) if stopped.is_cancelled() => return,
                Err(e) => return deliver(generation, fail(&e)),
            };
            deliver(
                generation,
                PairingEvent::Paired {
                    peer: addr.to_string(),
                },
            );
            deliver(generation, target_info(&link));
            let Ok(order) = ordered.recv() else {
                // Hủy ghép đôi trước khi gửi: báo máy nhận.
                let _ = link.cancel();
                return;
            };
            send_loop(
                &mut sender,
                addr,
                link,
                order,
                &deliver,
                generation,
                &stopped,
            );
        });
        self.run = Some(Run {
            generation,
            cancel,
            decide,
            orders: Some(orders),
            thread,
        });
        Ok(())
    }
}

impl Drop for NetPairing {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Pairing for NetPairing {
    fn held_base(&self) -> Option<String> {
        self.held.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn start(&mut self, generation: u64, role: Role, peer: Option<&str>) -> Result<(), String> {
        self.stop();
        if role == Role::Source {
            match peer {
                Some(p) => return self.start_source(generation, p),
                None => {
                    self.start_discovery(generation);
                    return Ok(());
                }
            }
        }
        fs::create_dir_all(&self.incoming).map_err(|e| format!("Tạo thư mục nhận: {e}"))?;
        let mut rx = NetReceiver::bind(self.addr).map_err(|e| format!("Mở cổng nhận: {e}"))?;
        if let Some(t) = self.receiver_timeouts {
            rx.timeouts = t;
        }
        let local = rx.local_addr().map_err(|e| e.to_string())?;
        *self.listening.lock().unwrap_or_else(|p| p.into_inner()) = Some(local);
        let (rule, advert) = if self.expose {
            let rule = InboundRule::allow_tcp(local.port())
                .map_err(|e| tracing::warn!(error = %e, "firewall rule"))
                .ok();
            let name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Transfer OS".into());
            let advert = advertise(&name, local.port())
                .map_err(|e| tracing::warn!(error = %e, "mdns"))
                .ok();
            (rule, advert)
        } else {
            (None, None)
        };
        // R-P1-9: thiếu chỗ (dưới 2 × cỡ gói máy cũ báo) thì từ chối trước khi nhận khối nào.
        let space_dir = self.incoming.clone();
        rx.set_space_check(move |total| {
            let free = tos_win::disk::free_bytes_of(&space_dir).map_err(|e| e.to_string())?;
            space_check(total, free)
        });
        if let Some(store) = self.store.clone() {
            wire_received(
                &mut rx,
                store,
                &self.incoming,
                self.info.clone(),
                &self.held,
                &self.held_lock,
            );
        } else if let Some(info) = self.info.clone() {
            rx.set_info(move || info());
        }
        // Tiến độ nhận theo byte gốc, giãn nhịp; lần cuối (đủ byte) luôn phát.
        let (deliver, mut last) = (self.deliver.clone(), None::<Instant>);
        rx.on_progress(move |done, total| {
            let now = Instant::now();
            if done < total && last.is_some_and(|t| now - t < PROGRESS_EVERY) {
                return;
            }
            last = Some(now);
            deliver(
                generation,
                PairingEvent::Progress {
                    done_bytes: done,
                    total_bytes: total,
                },
            );
        });
        let paired = Arc::new(AtomicBool::new(false));
        // R-P1-17: phiên đứt mà máy này vẫn chờ kết nối khác.
        let (deliver, seen) = (self.deliver.clone(), paired.clone());
        rx.on_event(move |ev| {
            if !ev.peer {
                tracing::info!("phiên mạng của máy lạ kết thúc: {ev}");
                return;
            }
            let lost = match ev.kind {
                EventKind::PeerCancelled(_) | EventKind::Declined(_) => {
                    PairingEvent::Lost(UnpairReason::PeerCancelled)
                }
                _ if seen.load(Ordering::Acquire) => PairingEvent::Interrupted(ev.to_string()),
                _ => PairingEvent::Lost(UnpairReason::ConnectionLost),
            };
            deliver(generation, lost);
        });
        let cancel = rx.cancel_handle();
        let (decide, decided) = mpsc::channel();
        let (deliver, incoming, stopped, held, held_lock) = (
            self.deliver.clone(),
            self.incoming.clone(),
            cancel.clone(),
            self.held.clone(),
            self.held_lock.clone(),
        );
        let thread = std::thread::spawn(move || {
            let mut confirm = |code: &str| {
                deliver(generation, PairingEvent::Code(code.into()));
                let ok = decided.recv().unwrap_or(false);
                if ok {
                    paired.store(true, Ordering::Release);
                    deliver(
                        generation,
                        PairingEvent::Paired {
                            peer: "máy cũ".into(),
                        },
                    );
                }
                ok
            };
            let r = rx.serve(&incoming, &mut confirm);
            drop((advert, rule)); // dừng mDNS, gỡ luật tường lửa
            let base = rx.received_base().map(str::to_owned);
            *held.lock().unwrap_or_else(|p| p.into_inner()) = None;
            // Khóa dùng gói nền: nhận xong thì đi theo `Received` (agent nhả sau khi ghi `state.json`), lỗi thì nhả.
            let lock = held_lock.lock().unwrap_or_else(|p| p.into_inner()).take();
            let ev = match r {
                Ok(dir) => PairingEvent::Received {
                    dir,
                    base,
                    hold: HeldLock::new(lock),
                },
                Err(_) if stopped.is_cancelled() => return, // chính máy này hủy
                Err(e) => serve_failed(&e),
            };
            deliver(generation, ev);
        });
        self.run = Some(Run {
            generation,
            cancel,
            decide,
            orders: None,
            thread,
        });
        Ok(())
    }

    fn send(&mut self, generation: u64, order: SendOrder) -> Result<(), String> {
        match &self.run {
            Some(Run {
                generation: g,
                orders: Some(orders),
                ..
            }) if *g == generation => orders
                .send(order)
                .map_err(|_| "Kết nối với máy mới đã đóng; ghép đôi lại.".to_string()),
            _ => Err("Chưa ghép đôi với máy mới.".into()),
        }
    }

    fn confirm(&mut self, generation: u64) -> Result<(), String> {
        match &self.run {
            Some(run) if run.generation == generation => run
                .decide
                .send(true)
                .map_err(|_| "Lần ghép đôi này đã kết thúc.".to_string()),
            _ => Err("Chưa ghép đôi.".into()),
        }
    }

    fn cancel(&mut self, _generation: u64) -> Result<(), String> {
        self.stop();
        Ok(())
    }
}

/// `info` của máy đích kèm danh sách gói nền transport cho dùng trên kết nối này (đã lọc theo lần ghép bằng mã).
fn target_info(link: &PairedLink) -> PairingEvent {
    PairingEvent::TargetInfo {
        info: link.target_info().to_vec(),
        bases: link
            .base_candidates()
            .iter()
            .map(|b| tos_ipc::BaseCandidate {
                package_id: b.package_id.clone(),
                created_unix: b.created_unix,
                source_hostname: b.source_hostname.clone(),
            })
            .collect(),
    }
}

/// Máy mới đang giữ một gói cùng mã làm bản gửi trước: transport máy nhận cắt `open` đó bằng lỗi giao thức, nên máy
/// này dừng hẳn trước khi gửi (không thử lại tới hết hạn). Mã gói ngẫu nhiên 128 bit: ca này chỉ có khi có lỗi.
pub const LISTED_AS_BASE: &str = "Máy mới đang giữ một gói cùng mã làm bản gửi trước nên không nhận đè; quét lại để tạo gói mới.";

fn listed(bases: &[BaseCandidate], id: &str) -> bool {
    bases.iter().any(|b| b.package_id.eq_ignore_ascii_case(id))
}

/// Kết quả một lần dùng kết nối đã ghép.
enum Opened {
    /// Gói đã mở, sẵn sàng đóng gói.
    Sink(Box<tos_transport::net::NetSink>),
    /// Đã lấy xong gói nền và bỏ kết nối (hoặc máy mới từ chối gói nền và cắt kết nối): nối lại ngay.
    Again,
}

/// Một lần dùng kết nối `l` theo ADR 0016 mục 6: gói tăng dần chưa có gói nền thì `fetch` hai blob, **bỏ kết nối**
/// rồi mới mở gói nền (Argon2 khi không giữ kết nối); có rồi thì `open` gói tăng dần, không thì `open` gói đầy đủ.
/// Gói nền không còn trong danh sách của kết nối này (máy mới khởi động lại, ghép lại) hoặc bị từ chối → gói đầy đủ.
///
/// `unlock`: mật khẩu chỉ còn để mở gói nền (từ `SendJob::prepare`); bị drop khi gói nền được mở hoặc bị bỏ.
fn use_link(
    id: &str,
    job: &mut dyn SendJob,
    unlock: &mut Option<BaseUnlock>,
    mut l: PairedLink,
) -> Result<Opened, SendError> {
    if listed(l.base_candidates(), id) {
        return Err(SendError::Fatal(LISTED_AS_BASE.into()));
    }
    if let Some(chosen) = job.pending_base().map(str::to_owned) {
        if !listed(l.base_candidates(), &chosen) {
            *unlock = None;
            job.drop_base(FetchRefusal::NotListed.to_string());
        } else {
            let fetched = l
                .fetch(&chosen, INDEX)
                .and_then(|index| Ok((index, l.fetch(&chosen, MANIFEST)?)));
            match fetched {
                Ok((index, manifest)) => {
                    drop(l); // không giữ kết nối trong lúc chạy Argon2 của gói nền
                    job.take_base(index, manifest, unlock.take());
                    return Ok(Opened::Again);
                }
                // Máy mới từ chối (kết nối vẫn dùng được): gửi bản đầy đủ trên chính kết nối này.
                Err(e) => match EventKind::of(&e) {
                    EventKind::BaseRefused(r) => {
                        *unlock = None;
                        job.drop_base(r.to_string());
                    }
                    _ => return Err(SendError::Sink(e)),
                },
            }
        }
    }
    let (total, apply) = job.bytes();
    let opened = match job.incremental().map(str::to_owned) {
        Some(base) if !listed(l.base_candidates(), &base) => {
            job.drop_base(FetchRefusal::NotListed.to_string());
            let (_, apply) = job.bytes();
            l.open(id, apply)
        }
        Some(base) => match l.open_incremental(id, &base, total, apply) {
            Err(e) => match EventKind::of(&e) {
                EventKind::BaseRefused(r) => {
                    job.drop_base(r.to_string());
                    return Ok(Opened::Again);
                }
                _ => Err(e),
            },
            ok => ok,
        },
        None => l.open(id, apply),
    };
    opened
        .map(|s| Opened::Sink(Box::new(s)))
        .map_err(SendError::Sink)
}

/// Gửi gói trên kết nối đã ghép; đứt thì nối lại máy đã ghim tới [`SEND_RETRY`]. Kết cục:
/// `Sent` (máy nhận đã kiểm, `done`) hoặc `SendFailed`; bị hủy từ máy này thì im lặng.
///
/// Gói mã hóa: bỏ kết nối đang giữ (không gửi hủy; máy nhận chờ nối lại, giữ ghim và danh sách gói nền) rồi mới dẫn
/// xuất khóa gói mới, để máy nhận không bao giờ chờ `open` trong lúc máy này chạy Argon2 (ADR 0016 mục 6).
fn send_loop(
    sender: &mut NetSender,
    addr: SocketAddr,
    link: PairedLink,
    order: SendOrder,
    deliver: &Deliver,
    generation: u64,
    stopped: &CancelHandle,
) {
    // Mật khẩu tách khỏi việc gửi ngay: chỉ còn trong `prepare` (và `unlock` nếu có gói nền chờ mở).
    let SendOrder {
        package_id: id,
        mut job,
        password,
    } = order;
    let mut link = Some(link);
    if password.is_some() {
        drop(link.take());
    }
    let mut unlock = match job.prepare(password) {
        Ok(u) => u,
        Err(e) => {
            let m = match e {
                SendError::Fatal(m) => m,
                SendError::Sink(e) => e.to_string(),
                SendError::Retry => "Không chuẩn bị được gói.".into(),
            };
            return deliver(generation, PairingEvent::SendFailed(m));
        }
    };
    let mut deadline: Option<Instant> = None;
    loop {
        if stopped.is_cancelled() {
            return;
        }
        let opened = match link.take() {
            Some(l) => Ok(l),
            // Máy đã ghim: không hỏi mã lại.
            None => sender.pair(addr, &mut |_| false),
        }
        .map_err(SendError::Sink)
        .and_then(|l| use_link(&id, job.as_mut(), &mut unlock, l));
        // Lần nối này có gửi thêm được không: có thì hạn nối lại tính lại từ lần đứt sau.
        let moved = Arc::new(AtomicBool::new(false));
        let r = match opened {
            Ok(Opened::Again) => continue,
            Ok(Opened::Sink(mut sink)) => {
                let (d, mut last) = (deliver.clone(), None::<Instant>);
                let (mv, mut first) = (moved.clone(), None::<u64>);
                sink.on_progress(move |done, total| {
                    if *first.get_or_insert(done) < done {
                        mv.store(true, Ordering::Release);
                    }
                    let now = Instant::now();
                    if done < total && last.is_some_and(|t| now - t < PROGRESS_EVERY) {
                        return;
                    }
                    last = Some(now);
                    d(
                        generation,
                        PairingEvent::Progress {
                            done_bytes: done,
                            total_bytes: total,
                        },
                    );
                });
                // P6-1b: máy nhận (agent, CLI) kiểm trạng thái gói trước khi dọn khối thừa (ADR 0015 mục 7).
                sink.enable_prune();
                job.pack(&mut *sink)
            }
            Err(e) => Err(e),
        };
        let e = match r {
            Ok(()) => {
                return deliver(
                    generation,
                    PairingEvent::Sent {
                        package_id: id.clone(),
                    },
                );
            }
            Err(SendError::Retry) => continue,
            Err(_) if stopped.is_cancelled() => return,
            Err(SendError::Fatal(m)) => return deliver(generation, PairingEvent::SendFailed(m)),
            Err(SendError::Sink(e)) => e,
        };
        if let Some(why) = send_stopped(&e) {
            return deliver(generation, PairingEvent::SendFailed(why));
        }
        if moved.load(Ordering::Acquire) {
            deadline = None;
        }
        let end = *deadline.get_or_insert_with(|| Instant::now() + SEND_RETRY);
        if Instant::now() >= end {
            return deliver(
                generation,
                PairingEvent::SendFailed(format!(
                    "Mất kết nối với máy mới quá lâu ({e}); quét lại để gửi lại."
                )),
            );
        }
        deliver(generation, PairingEvent::Interrupted(e.to_string()));
        let wake = Instant::now() + RECONNECT_EVERY;
        while Instant::now() < wake {
            if stopped.is_cancelled() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Lỗi gửi mà nối lại cũng không qua: máy mới hủy, hoặc từ chối dọn khối cũ (`prune`, ADR 0015 mục 7: từ chối theo
/// trạng thái gói trên máy mới, lần sau vẫn vậy). `None`: lỗi mạng, thử nối lại.
fn send_stopped(e: &std::io::Error) -> Option<String> {
    match EventKind::of(e) {
        EventKind::PeerCancelled(_) | EventKind::Declined(_) => {
            Some(format!("Máy mới dừng nhận gói: {e}"))
        }
        EventKind::PruneRefused(r) => Some(prune_refused(r)),
        // Máy mới từ chối nhận đè ngay ở `open` (ADR 0016 mục 5): lý do cố định của làn T, lần sau vẫn vậy.
        EventKind::OpenRefused(r) => Some(r.to_string()),
        _ => None,
    }
}

/// Câu cố định khi máy mới từ chối `prune` (chỉ theo lý do, không kèm gì khác).
pub fn prune_refused(r: PruneRefusal) -> String {
    match r {
        PruneRefusal::Applied => {
            "Gói này đang được áp hoặc đã áp trên máy mới nên không gửi đè được; quét lại để tạo gói mới.".into()
        }
        PruneRefusal::InUseAsBase => {
            "Gói này đang là gói nền của một lần nhận khác trên máy mới; chờ lần nhận đó xong rồi gửi lại.".into()
        }
        PruneRefusal::NotReady => {
            "Máy mới chưa nhận được gói mã hóa qua mạng; cập nhật Transfer OS ở máy mới, hoặc xuất gói ra ổ rời.".into()
        }
        other => format!("Máy mới từ chối dọn khối cũ ({other}); quét lại để gửi lại."),
    }
}

/// `máy`, `máy:cổng`, IPv4/IPv6 trần (cổng mặc định) hoặc `[IPv6]:cổng` (như `tos-cli send --to`).
fn resolve(to: &str) -> Result<SocketAddr, String> {
    let to = to.trim();
    if let Ok(a) = to.parse::<SocketAddr>() {
        return Ok(a);
    }
    let bare = to
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(to);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok((ip, DEFAULT_PORT).into());
    }
    let found = match to.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => {
            to.to_socket_addrs()
        }
        _ => (to, DEFAULT_PORT).to_socket_addrs(),
    };
    found
        .ok()
        .and_then(|mut a| a.next())
        .ok_or_else(|| format!("Không tìm thấy máy \"{to}\"."))
}

#[cfg(test)]
mod resolve_tests {
    use super::*;

    #[test]
    fn resolve_addresses() {
        let p = DEFAULT_PORT;
        assert_eq!(
            resolve("192.168.1.20").unwrap(),
            SocketAddr::from(([192, 168, 1, 20], p))
        );
        assert_eq!(resolve("[::1]:5000").unwrap().port(), 5000);
        assert_eq!(resolve("::1").unwrap().port(), p);
        assert!(resolve("127.0.0.1:47821").unwrap().ip().is_loopback());
        assert!(resolve("khong-co-may-nay.invalid").is_err());
    }
}

/// Lớp kiểm của transport vẫn giữ: đưa thẳng 17 gói nền vào `set_target_info` → transport từ chối, `serve` dừng; agent
/// đổi lỗi đó thành câu cố định (không để người dùng thấy ghép đôi dừng mà không rõ lý do).
#[cfg(test)]
mod serve_failure_tests {
    use super::*;
    use tos_transport::net::{BaseCandidate, MAX_BASE_CANDIDATES};

    /// Máy mới từ chối `prune` → dừng hẳn với câu cố định (không thử nối lại tới hết hạn); mất kết nối → thử lại.
    #[test]
    fn prune_refusal_stops_sending() {
        for (r, want) in [
            (PruneRefusal::Applied, "đã áp"),
            (PruneRefusal::InUseAsBase, "gói nền"),
            (PruneRefusal::NotReady, "ổ rời"),
            (PruneRefusal::BadIndex, "dọn khối cũ"),
        ] {
            let e: std::io::Error = tos_transport::Error::PruneRefused(r).into();
            let got = send_stopped(&e).expect("dừng hẳn");
            assert_eq!(got, prune_refused(r));
            assert!(got.contains(want), "{r:?}: {got}");
        }
        let lost = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(send_stopped(&lost), None);
    }

    /// Máy mới từ chối `open` (nhận đè gói đang/đã áp, gói đang làm nền) → dừng hẳn với lý do cố định của làn T.
    #[test]
    fn open_refusal_stops_sending() {
        use tos_transport::net::OpenRefusal;
        for r in [
            OpenRefusal::Applying,
            OpenRefusal::Applied,
            OpenRefusal::InUseAsBase,
        ] {
            let e: std::io::Error = tos_transport::Error::OpenRefused(r).into();
            assert_eq!(send_stopped(&e), Some(r.to_string()), "{r:?}");
        }
    }

    #[test]
    fn too_many_bases_from_agent_is_reported_plainly() {
        let dir = tempfile::tempdir().unwrap();
        let mut rx = NetReceiver::bind((std::net::Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let bases: Vec<BaseCandidate> = (0..=MAX_BASE_CANDIDATES)
            .map(|i| BaseCandidate {
                package_id: format!("goi-nen-{i:02}"),
                created_unix: 1_700_000_000,
                source_hostname: "MAY".into(),
            })
            .collect();
        assert_eq!(bases.len(), 17);
        rx.set_target_info(move |_| TargetReply {
            target: b"{}".to_vec(),
            bases: bases.clone(),
        });
        let addr = rx.local_addr().unwrap();
        let root = dir.path().to_path_buf();
        let h = std::thread::spawn(move || rx.serve(&root, &mut |_| true));
        let mut tx = NetSender::new().unwrap();
        assert!(tx.pair(addr, &mut |_| true).is_err(), "máy gửi không ghép");
        let e = h.join().unwrap().unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
        match serve_failed(&e) {
            PairingEvent::Failed(m) => assert_eq!(m, BAD_TARGET_INFO),
            ev => panic!("{ev:?}"),
        }
    }
}

/// `use_link` qua loopback thật (ADR 0016 mục 6): không gửi đè mã có trong danh sách gói nền; gói nền vắng khỏi danh
/// sách của kết nối (máy mới khởi động lại, mất grants) → gửi bản đầy đủ; bỏ kết nối (không hủy) rồi nối lại thì máy
/// nhận vẫn giữ ghim và danh sách gói nền của lần ghép bằng mã.
#[cfg(test)]
mod use_link_tests {
    use super::*;
    use crate::SendSink;

    #[derive(Default)]
    struct Job {
        pending: Option<String>,
        inc: Option<String>,
        dropped: Arc<Mutex<Vec<String>>>,
    }

    impl SendJob for Job {
        fn prepare(
            &mut self,
            _: Option<tos_package::Password>,
        ) -> Result<Option<BaseUnlock>, SendError> {
            Ok(None)
        }
        fn pending_base(&self) -> Option<&str> {
            self.pending.as_deref()
        }
        fn take_base(&mut self, _: Vec<u8>, _: Vec<u8>, _: Option<BaseUnlock>) -> bool {
            panic!("không fetch gói nền vắng khỏi danh sách")
        }
        fn drop_base(&mut self, why: String) {
            (self.pending, self.inc) = (None, None);
            self.dropped.lock().unwrap().push(why);
        }
        fn incremental(&self) -> Option<&str> {
            self.inc.as_deref()
        }
        fn bytes(&self) -> (u64, u64) {
            (10, 10)
        }
        fn pack(&mut self, _: &mut dyn SendSink) -> Result<(), SendError> {
            unreachable!()
        }
    }

    fn candidate(id: &str) -> BaseCandidate {
        BaseCandidate {
            package_id: id.into(),
            created_unix: 1_700_000_000,
            source_hostname: String::new(),
        }
    }

    #[test]
    fn listed_id_stops_and_missing_base_sends_full() {
        let dir = tempfile::tempdir().unwrap();
        let mut rx = NetReceiver::bind((std::net::Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        rx.set_target_info(|_| TargetReply {
            target: b"{}".to_vec(),
            bases: vec![candidate("goi-truoc")],
        });
        let addr = rx.local_addr().unwrap();
        let stop = rx.cancel_handle();
        let root = dir.path().to_path_buf();
        let h = std::thread::spawn(move || rx.serve(&root, &mut |_| true));
        let mut tx = NetSender::new().unwrap();

        // Ghép bằng mã, bỏ kết nối như trước Argon2 (không gửi hủy), nối lại: máy đã ghim (không hỏi mã), cùng danh
        // sách gói nền (grants).
        let first = tx.pair(addr, &mut |_| true).unwrap();
        assert!(first.paired_by_code());
        assert_eq!(first.base_candidates(), [candidate("goi-truoc")]);
        drop(first);
        let again = tx
            .pair(addr, &mut |_| panic!("máy đã ghim: không hỏi mã lại"))
            .unwrap();
        assert!(!again.paired_by_code());
        assert_eq!(again.base_candidates(), [candidate("goi-truoc")]);
        let mut links = Some(again);
        let mut link = || {
            links
                .take()
                .unwrap_or_else(|| tx.pair(addr, &mut |_| panic!("không hỏi mã lại")).unwrap())
        };

        // Mã gói đang gửi trùng một gói gửi trước (khác hoa thường): dừng hẳn trước khi gửi gì.
        let mut job = Job::default();
        match use_link("GOI-TRUOC", &mut job, &mut None, link()) {
            Err(SendError::Fatal(m)) => assert_eq!(m, LISTED_AS_BASE),
            _ => panic!("phải dừng hẳn"),
        }

        // Gói nền đã chọn (chưa fetch) hoặc đang dùng (đã kiểm) không còn trong danh sách → bản đầy đủ.
        for (pending, inc) in [(Some("goi-khac"), None), (None, Some("goi-khac"))] {
            let dropped = Arc::new(Mutex::new(Vec::new()));
            let mut job = Job {
                pending: pending.map(Into::into),
                inc: inc.map(Into::into),
                dropped: dropped.clone(),
            };
            match use_link("goi-moi", &mut job, &mut None, link()) {
                Ok(Opened::Sink(_)) => {}
                Ok(Opened::Again) => panic!("phải mở gói đầy đủ ngay trên kết nối này"),
                Err(_) => panic!("phải mở được gói đầy đủ"),
            }
            assert_eq!(
                *dropped.lock().unwrap(),
                [FetchRefusal::NotListed.to_string()]
            );
        }
        stop.cancel();
        assert!(h.join().unwrap().is_err());
    }
}

#[cfg(test)]
mod backup_tests {
    use super::*;
    use tos_model::Sid;

    fn user() -> Sid {
        Sid("S-1-5-21-1-2-3-1001".into())
    }

    /// Journal chưa mở (chưa có `backup/`): lỗi thường, không phải `InUse`, không tạo gì.
    #[test]
    fn missing_backup_dir_is_plain_error() {
        let d = tempfile::tempdir().unwrap();
        let journal = d.path().join("journal");
        let b = JournalBackups::new(&journal);
        assert!(matches!(b.reserve(1, &user()), Err(BackupError::Other(_))));
        let path = journal.join("backup").join("u-1-0000000000000000");
        assert!(matches!(b.seal(&path, &user()), Err(BackupError::Other(_))));
        assert!(b.remove(&path).is_err());
        assert!(!journal.exists());
    }

    /// Đủ vòng trên thư mục thật của `FileJournal` (chỉ admin): giữ chỗ → còn handle mở thì
    /// `InUse` → đóng thì niêm phong, lặp lại được → file chưa niêm phong xóa được, xóa lại vẫn Ok.
    #[test]
    #[ignore = "cần admin, chạy ở bước CI admin"]
    fn agent_admin_reserve_seal_remove_on_journal_backup_dir() {
        let d = tempfile::tempdir().unwrap();
        let journal = d.path().join("journal");
        let _j = tos_core::FileJournal::resume(&journal).unwrap();
        let b = JournalBackups::new(&journal);
        let a = b.reserve(7, &user()).unwrap();
        assert_eq!(a.parent(), Some(b.dir.as_path()));
        assert!(a.is_file());
        let held = fs::File::open(&a).unwrap();
        assert!(matches!(b.seal(&a, &user()), Err(BackupError::InUse)));
        drop(held);
        b.seal(&a, &user()).unwrap();
        b.seal(&a, &user()).unwrap();
        let c = b.reserve(7, &user()).unwrap();
        b.remove(&c).unwrap();
        assert!(!c.exists());
        b.remove(&c).unwrap();
        assert!(a.is_file(), "file đã niêm phong còn nguyên");
    }
}
