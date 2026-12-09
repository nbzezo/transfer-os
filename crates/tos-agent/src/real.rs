//! Máy thật (Windows): `Machine` bằng `tos_core::win` và `tos_win::disk`.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tos_core::win::{WinFs, WinProbe, WinProfiles};
use tos_core::{DestProbe, FsOps, ProfileOps, TargetMachine};
use tos_ipc::DriveSpace;
use tos_model::ModelError;

use tos_ipc::{Role, UnpairReason};
use tos_transport::NetReceiver;
use tos_transport::net::{CancelHandle, DEFAULT_PORT, EventKind, advertise, space_check};
use tos_win::firewall::InboundRule;

use crate::{Deliver, Machine, Pairing, PairingEvent, StageArea, StagedFiles};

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
}

/// Dựng `info` (JSON `TargetInfo`) cho máy nguồn mỗi lần ghép đôi/nối lại.
type Info = Arc<dyn Fn() -> Vec<u8> + Send + Sync>;

/// ADR 0011 mục 2: tiến độ phát tối đa 4 lần/giây.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

struct Run {
    generation: u64,
    cancel: CancelHandle,
    decide: mpsc::Sender<bool>,
    thread: JoinHandle<()>,
}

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
        }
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
            let _ = run.decide.send(false);
            run.cancel.cancel();
            let _ = run.thread.join();
        }
    }
}

impl Drop for NetPairing {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Pairing for NetPairing {
    fn start(&mut self, generation: u64, role: Role, _peer: Option<&str>) -> Result<(), String> {
        self.stop();
        if role != Role::Target {
            // TODO(C-3): máy nguồn qua agent cần `scan`/`export_to` trong agent.
            return Err(
                "Agent này chỉ nhận dữ liệu qua mạng; trên máy cũ dùng `tos-cli send`.".into(),
            );
        }
        fs::create_dir_all(&self.incoming).map_err(|e| format!("Tạo thư mục nhận: {e}"))?;
        let mut rx = NetReceiver::bind(self.addr).map_err(|e| format!("Mở cổng nhận: {e}"))?;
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
        if let Some(info) = self.info.clone() {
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
        let (deliver, incoming, stopped) =
            (self.deliver.clone(), self.incoming.clone(), cancel.clone());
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
            let ev = match r {
                Ok(dir) => PairingEvent::Received { dir },
                Err(_) if stopped.is_cancelled() => return, // chính máy này hủy
                Err(e) => match EventKind::of(&e) {
                    EventKind::PeerCancelled(_) | EventKind::Declined(_) => {
                        PairingEvent::Lost(UnpairReason::PeerCancelled)
                    }
                    EventKind::ConnectionLost => PairingEvent::Lost(UnpairReason::ConnectionLost),
                    _ => PairingEvent::Failed(format!("Ghép đôi dừng: {e}")),
                },
            };
            deliver(generation, ev);
        });
        self.run = Some(Run {
            generation,
            cancel,
            decide,
            thread,
        });
        Ok(())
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
