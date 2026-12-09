//! Bản chụp VSS (ADR 0002): đường chính COM `IVssBackupComponents`, dự phòng WMI
//! `Win32_ShadowCopy` (P4-12).
//!
//! Đã sửa theo "Từ review PR #4":
//! - COM chạy trên một luồng MTA riêng do crate sở hữu, `CoInitializeEx`/`CoUninitialize` bọc guard;
//!   `CoInitializeSecurity` (cấu hình cả tiến trình) gọi đúng một lần.
//! - Bước `IVssAsync` chỉ xong khi `QueryStatus` trả `VSS_S_ASYNC_FINISHED`; có giới hạn thời gian,
//!   quá hạn thì `Cancel`.
//! - Sau `PrepareForBackup`/`DoSnapshotSet`/`BackupComplete` đọc trạng thái writer, writer lỗi → cảnh báo theo app.
//! - Kiểm `m_pwszSnapshotDeviceObject` khác null.
//! - Ánh xạ ổ ↔ bản chụp bằng volume GUID, không theo chữ ổ.
//! - Chỉ xóa snapshot set của mình (`DeleteSnapshots(set_id)`); bản chụp không bền nên tiến trình
//!   chết thì Windows tự xóa (test `snapshot_disappears_when_process_is_killed`).
//!
//! Đường dự phòng WMI (P4-12): chỉ dùng khi COM lỗi **và** bên gọi đưa journal ShadowID
//! (`SnapshotOptions::wmi_fallback`, mặc định tắt). Bản chụp WMI bền: ID ghi vào journal trước khi dùng, xóa
//! khỏi journal sau `DeleteInstance`; khi khởi động gọi [`cleanup_stale_shadows`]. Phép kiểm
//! "không sót" chỉ đếm ID của mình ([`count_existing_shadows`]).
//!
//! Tiến độ: mỗi bước báo một [`VssProgress`] (bước, chỉ số, tổng số bước của đường đang chạy).

// The #[interface] macro rejects attributes; method names mirror vsbackup.h.
#![allow(non_snake_case)]

mod journal;
mod wmi;

pub use journal::{ShadowId, read_journal};

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::RPC_E_TOO_LATE;
use windows::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
use windows::Win32::Storage::Vss::{
    IVssAsync, VSS_BACKUP_TYPE, VSS_BT_COPY, VSS_E_OBJECT_NOT_FOUND, VSS_OBJECT_SNAPSHOT_SET,
    VSS_OBJECT_TYPE, VSS_S_ASYNC_FINISHED, VSS_S_ASYNC_PENDING, VSS_SNAPSHOT_PROP,
    VSS_WRITER_STATE, VSS_WS_FAILED_AT_IDENTIFY,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoInitializeSecurity, CoUninitialize,
    EOAC_DYNAMIC_CLOAKING, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IDENTIFY,
};
use windows::core::{
    BOOL, BSTR, GUID, HRESULT, HSTRING, IUnknown, IUnknown_Vtbl, Interface, PCWSTR, interface,
};

use crate::{Ctx, Result, WinError};

/// Mỗi bước bất đồng bộ; `GatherWriterMetadata` đã thấy mất vài chục giây (ADR 0002).
const STEP_TIMEOUT_MS: u32 = 5 * 60 * 1000;

// `CreateVssBackupComponents` / `VssFreeSnapshotProperties` are FORCEINLINE wrappers in
// vsbackup.h; the DLL exports only the `...Internal` names below.
windows::core::link!("vssapi.dll" "system" fn CreateVssBackupComponentsInternal(backup: *mut *mut c_void) -> HRESULT);
windows::core::link!("vssapi.dll" "system" fn VssFreeSnapshotPropertiesInternal(prop: *mut VSS_SNAPSHOT_PROP));

/// Vtable order copied from vsbackup.h (SDK 10.0.26100). Slots we never call are declared
/// without parameters only to keep the order: calling them would be undefined behaviour.
#[interface("665c1d5f-c218-414d-a05d-7fef5f9d5c86")]
unsafe trait IVssBackupComponents: IUnknown {
    unsafe fn GetWriterComponentsCount(&self) -> HRESULT;
    unsafe fn GetWriterComponents(&self) -> HRESULT;
    unsafe fn InitializeForBackup(&self, xml: *const u16) -> HRESULT;
    unsafe fn SetBackupState(
        &self,
        select_components: bool,
        bootable_system_state: bool,
        backup_type: VSS_BACKUP_TYPE,
        partial_file_support: bool,
    ) -> HRESULT;
    unsafe fn InitializeForRestore(&self) -> HRESULT;
    unsafe fn SetRestoreState(&self) -> HRESULT;
    unsafe fn GatherWriterMetadata(&self, op: *mut Option<IVssAsync>) -> HRESULT;
    unsafe fn GetWriterMetadataCount(&self) -> HRESULT;
    unsafe fn GetWriterMetadata(&self) -> HRESULT;
    unsafe fn FreeWriterMetadata(&self) -> HRESULT;
    unsafe fn AddComponent(&self) -> HRESULT;
    unsafe fn PrepareForBackup(&self, op: *mut Option<IVssAsync>) -> HRESULT;
    unsafe fn AbortBackup(&self) -> HRESULT;
    unsafe fn GatherWriterStatus(&self, op: *mut Option<IVssAsync>) -> HRESULT;
    unsafe fn GetWriterStatusCount(&self, count: *mut u32) -> HRESULT;
    unsafe fn FreeWriterStatus(&self) -> HRESULT;
    unsafe fn GetWriterStatus(
        &self,
        index: u32,
        instance_id: *mut GUID,
        writer_id: *mut GUID,
        writer_name: *mut BSTR,
        state: *mut VSS_WRITER_STATE,
        failure: *mut HRESULT,
    ) -> HRESULT;
    unsafe fn SetBackupSucceeded(&self) -> HRESULT;
    unsafe fn SetBackupOptions(&self) -> HRESULT;
    unsafe fn SetSelectedForRestore(&self) -> HRESULT;
    unsafe fn SetRestoreOptions(&self) -> HRESULT;
    unsafe fn SetAdditionalRestores(&self) -> HRESULT;
    unsafe fn SetPreviousBackupStamp(&self) -> HRESULT;
    unsafe fn SaveAsXML(&self) -> HRESULT;
    unsafe fn BackupComplete(&self, op: *mut Option<IVssAsync>) -> HRESULT;
    unsafe fn AddAlternativeLocationMapping(&self) -> HRESULT;
    unsafe fn AddRestoreSubcomponent(&self) -> HRESULT;
    unsafe fn SetFileRestoreStatus(&self) -> HRESULT;
    unsafe fn AddNewTarget(&self) -> HRESULT;
    unsafe fn SetRangesFilePath(&self) -> HRESULT;
    unsafe fn PreRestore(&self) -> HRESULT;
    unsafe fn PostRestore(&self) -> HRESULT;
    unsafe fn SetContext(&self) -> HRESULT;
    unsafe fn StartSnapshotSet(&self, set_id: *mut GUID) -> HRESULT;
    unsafe fn AddToSnapshotSet(
        &self,
        volume: PCWSTR,
        provider_id: GUID,
        snapshot_id: *mut GUID,
    ) -> HRESULT;
    unsafe fn DoSnapshotSet(&self, op: *mut Option<IVssAsync>) -> HRESULT;
    unsafe fn DeleteSnapshots(
        &self,
        source_id: GUID,
        source_type: VSS_OBJECT_TYPE,
        force: BOOL,
        deleted: *mut i32,
        not_deleted: *mut GUID,
    ) -> HRESULT;
    unsafe fn ImportSnapshots(&self) -> HRESULT;
    unsafe fn BreakSnapshotSet(&self) -> HRESULT;
    unsafe fn GetSnapshotProperties(
        &self,
        snapshot_id: GUID,
        prop: *mut VSS_SNAPSHOT_PROP,
    ) -> HRESULT;
}

/// Đường đã dùng để chụp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotMethod {
    /// `IVssBackupComponents`: có writer, bản chụp không bền (tự mất khi tiến trình chết).
    Com,
    /// `Win32_ShadowCopy` (`ClientAccessible`): không có writer, bản chụp bền, theo dõi bằng journal.
    Wmi,
}

/// Tùy chọn chụp.
#[derive(Clone, Debug, Default)]
pub struct SnapshotOptions {
    /// Bật đường dự phòng WMI, kèm file journal ShadowID. Mặc định `None` = tắt (COM lỗi là
    /// lỗi): WMI tắt mặc định theo lead, chờ người dùng quyết. Chỗ đặt file do bên gọi quyết
    /// (ADR 0013); dùng cùng file cho [`cleanup_stale_shadows`] lúc khởi động.
    pub wmi_fallback: Option<PathBuf>,
}

/// Một bước của quá trình chụp hoặc giải phóng bản chụp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VssStep {
    /// Khởi tạo requester COM (`InitializeForBackup`, `SetBackupState`) hoặc kết nối WMI.
    Initialize,
    /// `GatherWriterMetadata` (chỉ COM): chờ các writer trả lời, có thể mất vài chục giây.
    GatherWriters,
    /// `StartSnapshotSet`, `AddToSnapshotSet`, `PrepareForBackup` (chỉ COM).
    Prepare,
    /// Tạo bản chụp: `DoSnapshotSet` (COM) hoặc `Win32_ShadowCopy.Create` (WMI).
    Commit,
    /// Lấy đường dẫn thiết bị của bản chụp.
    Mapped,
    /// `BackupComplete` (chỉ COM, khi `finish`).
    Complete,
    /// Xóa bản chụp.
    Delete,
}

const COM_CREATE: &[VssStep] = &[
    VssStep::Initialize,
    VssStep::GatherWriters,
    VssStep::Prepare,
    VssStep::Commit,
    VssStep::Mapped,
];
const COM_RELEASE: &[VssStep] = &[VssStep::Complete, VssStep::Delete];
const WMI_CREATE: &[VssStep] = &[VssStep::Initialize, VssStep::Commit, VssStep::Mapped];
const WMI_RELEASE: &[VssStep] = &[VssStep::Delete];

impl VssStep {
    /// Nhãn tiếng Việt cho người dùng; không chứa đường dẫn hay dữ liệu người dùng.
    pub fn label(self) -> &'static str {
        match self {
            Self::Initialize => "Đang khởi động dịch vụ chụp ổ đĩa",
            Self::GatherWriters => {
                "Đang hỏi các ứng dụng đang chạy (bước này có thể mất vài chục giây)"
            }
            Self::Prepare => "Các ứng dụng đang chuẩn bị dữ liệu để chụp",
            Self::Commit => "Đang chụp ổ đĩa",
            Self::Mapped => "Đang mở bản chụp ổ đĩa vừa tạo",
            Self::Complete => "Đang hoàn tất chụp ổ đĩa",
            Self::Delete => "Đang xóa bản chụp",
        }
    }
}

/// Báo một bước bắt đầu. `index` (từ 1) trên `total` bước của cùng giai đoạn (tạo hoặc giải
/// phóng) và cùng `method`: làn C chuyển thành `Progress { phase: Snapshot, done_items: index - 1,
/// total_items: total, current: step.label() }`. COM lỗi rồi chuyển WMI thì chỉ số bắt đầu lại từ 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VssProgress {
    pub method: SnapshotMethod,
    pub step: VssStep,
    pub index: u32,
    pub total: u32,
}

impl VssProgress {
    fn of(method: SnapshotMethod, step: VssStep) -> Self {
        let (create, release) = match method {
            SnapshotMethod::Com => (COM_CREATE, COM_RELEASE),
            SnapshotMethod::Wmi => (WMI_CREATE, WMI_RELEASE),
        };
        let steps = if release.contains(&step) {
            release
        } else {
            create
        };
        let index = steps.iter().position(|&s| s == step).map_or(0, |i| i + 1);
        Self {
            method,
            step,
            index: index as u32,
            total: steps.len() as u32,
        }
    }
}

#[derive(Clone, Debug)]
struct Volume {
    /// `\\?\Volume{…}\`
    guid: String,
    /// `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`
    device: String,
    /// ID của bản chụp ổ này (`Win32_ShadowCopy.ID`).
    id: ShadowId,
}

type Ready = Result<(Vec<Volume>, Vec<String>)>;

/// Tin từ luồng COM: các bước, rồi kết quả chụp.
enum Event {
    Step(VssStep),
    Ready(Ready),
}

enum Backend {
    Com {
        release: mpsc::Sender<bool>,
        events: mpsc::Receiver<Event>,
        worker: JoinHandle<Result<Vec<String>>>,
    },
    Wmi {
        journal: PathBuf,
    },
}

/// Bản chụp các ổ. Drop = hủy và xóa bản chụp (đường WMI: xóa cả ID khỏi journal).
pub struct Snapshot {
    volumes: Vec<Volume>,
    warnings: Vec<String>,
    method: SnapshotMethod,
    com_error: Option<String>,
    backend: Option<Backend>,
}

/// Cảnh báo cho người dùng khi phải dùng đường WMI (không có writer).
const WMI_WARNING: &str = "Không chụp được ổ đĩa theo cách thông thường nên đã dùng cách dự \
     phòng. Dữ liệu của các ứng dụng đang mở (Outlook, trình duyệt...) có thể chưa được lưu đầy \
     đủ trong bản chụp. Nên đóng các ứng dụng này rồi chạy lại.";

impl Snapshot {
    /// Chụp mọi ổ chứa `paths` (gộp theo volume GUID) trong một snapshot set, chỉ đường COM.
    /// Cần quyền admin; bật `SeBackupPrivilege` cho cả tiến trình để đọc file trong bản chụp qua ACL.
    pub fn create(paths: &[&Path]) -> Result<Self> {
        Self::create_with(paths, &SnapshotOptions::default(), &mut |_| {})
    }

    /// Như [`Snapshot::create`]; COM lỗi mà bên gọi bật `opts.wmi_fallback` thì thử WMI. `progress`
    /// được gọi trên luồng gọi khi mỗi bước bắt đầu.
    pub fn create_with(
        paths: &[&Path],
        opts: &SnapshotOptions,
        progress: &mut dyn FnMut(VssProgress),
    ) -> Result<Self> {
        crate::privilege::enable_backup()?;
        let vols = volumes_of(paths)?;
        let guids: Vec<String> = vols.iter().map(|(_, g)| g.clone()).collect();
        let wmi = opts.wmi_fallback.as_deref().map(|j| {
            let vols = &vols;
            move |p: &mut dyn FnMut(VssProgress)| Self::create_wmi(vols, j, p)
        });
        let (mut snap, com_error) = select(
            progress,
            |p: &mut dyn FnMut(VssProgress)| Self::create_com(guids, p),
            wmi,
        )?;
        snap.com_error = com_error;
        Ok(snap)
    }

    fn create_com(guids: Vec<String>, progress: &mut dyn FnMut(VssProgress)) -> Result<Self> {
        let (events_tx, events) = mpsc::channel::<Event>();
        let (release, release_rx) = mpsc::channel::<bool>();
        let worker = thread::Builder::new()
            .name("tos-vss".into())
            .spawn(move || worker(&guids, &events_tx, &release_rx))
            .ctx("tạo luồng VSS")?;
        let ready = loop {
            match events.recv() {
                Ok(Event::Step(s)) => progress(VssProgress::of(SnapshotMethod::Com, s)),
                Ok(Event::Ready(r)) => break Some(r),
                Err(_) => break None,
            }
        };
        match ready {
            Some(Ok((volumes, warnings))) => Ok(Self {
                volumes,
                warnings,
                method: SnapshotMethod::Com,
                com_error: None,
                backend: Some(Backend::Com {
                    release,
                    events,
                    worker,
                }),
            }),
            Some(Err(e)) => {
                let _ = worker.join();
                Err(e)
            }
            None => {
                let _ = worker.join();
                Err(WinError::Vss("luồng VSS dừng bất thường".into()))
            }
        }
    }

    fn create_wmi(
        vols: &[(String, String)],
        journal: &Path,
        progress: &mut dyn FnMut(VssProgress),
    ) -> Result<Self> {
        let mounts: Vec<String> = vols.iter().map(|(m, _)| m.clone()).collect();
        let created = wmi::on_mta(
            &mut |s| progress(VssProgress::of(SnapshotMethod::Wmi, s)),
            |step| wmi::create_all(&mounts, journal, step),
        )?;
        let volumes = vols
            .iter()
            .zip(created)
            .map(|((_, guid), (id, device))| Volume {
                guid: guid.clone(),
                device,
                id,
            })
            .collect();
        Ok(Self {
            volumes,
            warnings: vec![WMI_WARNING.to_string()],
            method: SnapshotMethod::Wmi,
            com_error: None,
            backend: Some(Backend::Wmi {
                journal: journal.to_path_buf(),
            }),
        })
    }

    /// Cảnh báo đến lúc chụp xong (tiếng Việt, mỗi app một dòng; đường WMI thêm một dòng).
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Đường đã dùng.
    pub fn method(&self) -> SnapshotMethod {
        self.method
    }

    /// Lỗi của đường COM khi đã phải chuyển sang WMI (để ghi log kỹ thuật).
    pub fn com_error(&self) -> Option<&str> {
        self.com_error.as_deref()
    }

    /// ID các bản chụp của mình (mỗi ổ một ID), cho phép kiểm "không sót".
    pub fn shadow_ids(&self) -> Vec<ShadowId> {
        self.volumes.iter().map(|v| v.id.clone()).collect()
    }

    /// Đường dẫn tương ứng của `path` trong bản chụp, ví dụ
    /// `C:\Users\a\x.pst` → `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users\a\x.pst`.
    pub fn map(&self, path: &Path) -> Result<PathBuf> {
        let (mount, guid) = volume_of(path)?;
        let vol = self
            .volumes
            .iter()
            .find(|v| v.guid.eq_ignore_ascii_case(&guid))
            .ok_or_else(|| {
                WinError::Invalid(format!("ổ chứa {} không có trong bản chụp", path.display()))
            })?;
        let abs = std::path::absolute(path).ctx(format!("đường dẫn {}", path.display()))?;
        abs.to_str()
            .and_then(|s| under_device(s, &mount, &vol.device))
            .ok_or_else(|| {
                WinError::Invalid(format!("không ánh xạ được {} vào bản chụp", path.display()))
            })
    }

    /// Báo các writer là sao lưu đã xong (`BackupComplete`, chỉ COM) rồi xóa bản chụp.
    /// Trả mọi cảnh báo (kể cả lúc chụp).
    pub fn finish(self) -> Result<Vec<String>> {
        self.finish_with(&mut |_| {})
    }

    /// Như [`Snapshot::finish`], báo tiến độ từng bước giải phóng.
    pub fn finish_with(mut self, progress: &mut dyn FnMut(VssProgress)) -> Result<Vec<String>> {
        self.release_with(true, progress)
    }

    fn release_with(
        &mut self,
        complete: bool,
        progress: &mut dyn FnMut(VssProgress),
    ) -> Result<Vec<String>> {
        let method = self.method;
        let mut warnings = std::mem::take(&mut self.warnings);
        match self.backend.take() {
            None => Ok(warnings),
            Some(Backend::Com {
                release,
                events,
                worker,
            }) => {
                let _ = release.send(complete);
                // Kênh đóng khi luồng COM kết thúc.
                for ev in events.iter() {
                    if let Event::Step(s) = ev {
                        progress(VssProgress::of(method, s));
                    }
                }
                match worker.join() {
                    Ok(r) => {
                        warnings.extend(r?);
                        Ok(warnings)
                    }
                    Err(_) => Err(WinError::Vss("luồng VSS dừng bất thường".into())),
                }
            }
            Some(Backend::Wmi { journal }) => {
                let ids = self.shadow_ids();
                wmi::on_mta(&mut |s| progress(VssProgress::of(method, s)), |step| {
                    wmi::delete_all(&ids, &journal, step)
                })?;
                Ok(warnings)
            }
        }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if let Err(e) = self.release_with(false, &mut |_| {}) {
            tracing::warn!(error = %e, "VSS snapshot release on drop failed");
        }
    }
}

/// (điểm gắn, volume GUID) của các ổ chứa `paths`, gộp theo GUID.
fn volumes_of(paths: &[&Path]) -> Result<Vec<(String, String)>> {
    let mut vols: Vec<(String, String)> = Vec::new();
    for p in paths {
        let (mount, guid) = volume_of(p)?;
        if !vols.iter().any(|(_, g)| g.eq_ignore_ascii_case(&guid)) {
            vols.push((mount, guid));
        }
    }
    if vols.is_empty() {
        return Err(WinError::Invalid("không có ổ nào để chụp".into()));
    }
    Ok(vols)
}

/// Thử COM; lỗi mà có đường WMI thì thử WMI. Trả kết quả và lỗi COM (nếu đã chuyển WMI).
fn select<T>(
    progress: &mut dyn FnMut(VssProgress),
    com: impl FnOnce(&mut dyn FnMut(VssProgress)) -> Result<T>,
    wmi: Option<impl FnOnce(&mut dyn FnMut(VssProgress)) -> Result<T>>,
) -> Result<(T, Option<String>)> {
    let com_err = match com(progress) {
        Ok(t) => return Ok((t, None)),
        Err(e) => e,
    };
    let Some(wmi) = wmi else {
        return Err(com_err);
    };
    tracing::warn!(error = %com_err, "VSS COM snapshot failed, falling back to WMI");
    match wmi(progress) {
        Ok(t) => Ok((t, Some(com_err.to_string()))),
        Err(e) => Err(WinError::Vss(format!(
            "cả hai cách chụp đều lỗi. Cách chính (COM): {com_err}. Cách dự phòng (WMI): {e}"
        ))),
    }
}

/// Kết quả dọn bản chụp cũ.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StaleShadows {
    /// Vừa xóa.
    pub deleted: usize,
    /// Đã không còn (Windows hoặc lần dọn trước đã xóa).
    pub already_gone: usize,
}

/// Dọn khi khởi động: xóa các bản chụp WMI có ID trong `journal` (tiến trình trước chết giữa
/// chừng), không bao giờ đụng bản chụp khác. Lặp lại được; ID xóa lỗi thì còn trong journal và
/// trả lỗi. Không có journal thì không làm gì. Không gọi khi đang có `Snapshot` dùng cùng journal.
pub fn cleanup_stale_shadows(journal: &Path) -> Result<StaleShadows> {
    let ids = read_journal(journal)?;
    if ids.is_empty() {
        journal::drop_if_empty(journal)?;
        return Ok(StaleShadows::default());
    }
    crate::privilege::enable_backup()?;
    wmi::on_mta(&mut |_| {}, |_| {
        let w = wmi::Wmi::connect()?;
        let mut out = StaleShadows::default();
        let mut failed = None;
        for id in &ids {
            match wmi::delete_tracked(&w, journal, id) {
                Ok(true) => out.deleted += 1,
                Ok(false) => out.already_gone += 1,
                Err(e) => {
                    failed.get_or_insert(e);
                }
            }
        }
        match failed {
            None => Ok(out),
            Some(e) => Err(WinError::Vss(format!(
                "không xóa được bản chụp cũ, sẽ thử lại lần sau: {e}"
            ))),
        }
    })
}

/// Số bản chụp trong `ids` còn tồn tại (phép kiểm "không sót" chỉ đếm ID của mình). Cần admin.
pub fn count_existing_shadows(ids: &[ShadowId]) -> Result<usize> {
    wmi::on_mta(&mut |_| {}, |_| {
        let w = wmi::Wmi::connect()?;
        let mut n = 0;
        for id in ids {
            n += usize::from(w.exists(id)?);
        }
        Ok(n)
    })
}

/// `abs` nằm dưới điểm gắn `mount` (`C:\` hoặc thư mục gắn ổ) → cùng đường dẫn dưới `device`.
fn under_device(abs: &str, mount: &str, device: &str) -> Option<PathBuf> {
    let rest = abs
        .get(..mount.len())
        .filter(|head| head.to_lowercase() == mount.to_lowercase())
        .map(|_| &abs[mount.len()..])?;
    Some(PathBuf::from(format!(r"{device}\{rest}")))
}

/// (điểm gắn có `\` cuối, tên volume GUID `\\?\Volume{…}\`) của ổ chứa `path`.
fn volume_of(path: &Path) -> Result<(String, String)> {
    let abs = std::path::absolute(path).ctx(format!("đường dẫn {}", path.display()))?;
    let mount = crate::volume_path_name(&abs)?;
    let mut guid = [0u16; 64];
    // SAFETY: HSTRING is NUL-terminated and alive; output slice length is passed.
    unsafe { GetVolumeNameForVolumeMountPointW(&HSTRING::from(mount.as_str()), &mut guid) }.ctx(
        format!("GetVolumeNameForVolumeMountPointW({})", abs.display()),
    )?;
    let len = guid.iter().position(|&c| c == 0).unwrap_or(guid.len());
    Ok((mount, String::from_utf16_lossy(&guid[..len])))
}

/// Toàn bộ vòng đời COM của một snapshot set, trên luồng riêng.
fn worker(
    guids: &[String],
    events: &mpsc::Sender<Event>,
    release: &mpsc::Receiver<bool>,
) -> Result<Vec<String>> {
    let step = |s| {
        let _ = events.send(Event::Step(s));
    };
    // Thứ tự biến = drop ngược: nhả IVssBackupComponents trước CoUninitialize.
    let _com = match ComGuard::init() {
        Ok(g) => g,
        Err(e) => {
            let _ = events.send(Event::Ready(Err(e)));
            return Ok(Vec::new());
        }
    };
    let session = match Session::create(guids, &step) {
        Ok(s) => s,
        Err(e) => {
            let _ = events.send(Event::Ready(Err(e)));
            return Ok(Vec::new());
        }
    };
    let _ = events.send(Event::Ready(Ok((
        session.volumes.clone(),
        session.warnings.clone(),
    ))));
    // Kênh đóng (Snapshot bị drop, kể cả khi panic) = hủy.
    let complete = release.recv().unwrap_or(false);
    session.release(complete, &step)
}

/// COM MTA trên luồng hiện tại (luồng riêng do crate sở hữu); drop = `CoUninitialize`.
pub(crate) struct ComGuard;

impl ComGuard {
    fn init() -> Result<Self> {
        let guard = Self::mta()?;
        init_security()?;
        Ok(guard)
    }

    pub(crate) fn mta() -> Result<Self> {
        // SAFETY: first COM call on this thread, which we own; no pointers passed.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .ok()
            .ctx("CoInitializeEx")?;
        Ok(ComGuard)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        // SAFETY: balances the successful CoInitializeEx on this same thread.
        unsafe { CoUninitialize() };
    }
}

/// `CoInitializeSecurity` là cấu hình cả tiến trình và chỉ gọi được một lần. Đã có bên khác
/// gọi trước (`RPC_E_TOO_LATE`) thì dùng cấu hình đó; VSS từ chối thì lỗi hiện ở bước sau.
fn init_security() -> Result<()> {
    static RESULT: OnceLock<HRESULT> = OnceLock::new();
    let hr = *RESULT.get_or_init(|| {
        // SAFETY: no pointers passed; same settings as the SDK's vshadow sample (ADR 0002).
        unsafe {
            CoInitializeSecurity(
                None,
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IDENTIFY,
                None,
                EOAC_DYNAMIC_CLOAKING,
                None,
            )
        }
        .map_or_else(|e| e.code(), |()| HRESULT(0))
    });
    if hr.is_ok() || hr == RPC_E_TOO_LATE {
        Ok(())
    } else {
        Err(windows::core::Error::from_hresult(hr)).ctx("CoInitializeSecurity")
    }
}

/// Chạy một bước bất đồng bộ đến khi `QueryStatus` trả `VSS_S_ASYNC_FINISHED`.
/// `Wait` trả S_OK cả khi thao tác thất bại (ADR 0002, gotcha 3).
fn run_async(step: &str, start: impl FnOnce(*mut Option<IVssAsync>) -> HRESULT) -> Result<()> {
    let mut op = None;
    start(&mut op).ok().ctx(step.to_string())?;
    let op = op.ok_or_else(|| WinError::Vss(format!("{step}: không có IVssAsync")))?;
    let mut hr = HRESULT(0);
    // SAFETY: `op` is a live IVssAsync returned by VSS; `hr` outlives the call.
    let (waited, queried) = unsafe {
        (
            op.Wait(STEP_TIMEOUT_MS),
            op.QueryStatus(&mut hr, std::ptr::null_mut()),
        )
    };
    queried.ctx(format!("{step}: QueryStatus"))?;
    if hr == VSS_S_ASYNC_FINISHED {
        return Ok(());
    }
    if hr == VSS_S_ASYNC_PENDING {
        // SAFETY: same live `op`; cancelling a pending operation is the documented recovery.
        let _ = unsafe { op.Cancel() };
        return Err(WinError::Vss(format!(
            "bước {step} quá {} phút chưa xong, đã hủy",
            STEP_TIMEOUT_MS / 60_000
        )));
    }
    waited.ctx(format!("{step}: Wait"))?;
    let err = if hr.is_err() {
        windows::core::Error::from_hresult(hr).to_string()
    } else {
        format!("trạng thái không mong đợi {:#010x}", hr.0)
    };
    Err(WinError::Vss(format!("bước {step}: {err}")))
}

struct Session {
    bc: IVssBackupComponents,
    set_id: GUID,
    completed: bool,
    deleted: bool,
    volumes: Vec<Volume>,
    warnings: Vec<String>,
}

impl Session {
    fn create(guids: &[String], step: &dyn Fn(VssStep)) -> Result<Self> {
        step(VssStep::Initialize);
        let mut raw = std::ptr::null_mut();
        // SAFETY: out-pointer is valid; on success it holds an owned IVssBackupComponents.
        unsafe { CreateVssBackupComponentsInternal(&mut raw) }
            .ok()
            .ctx("CreateVssBackupComponents")?;
        if raw.is_null() {
            return Err(WinError::Vss(
                "CreateVssBackupComponents trả con trỏ rỗng".into(),
            ));
        }
        // SAFETY: non-null owned pointer of the declared interface; we take its reference.
        let bc = unsafe { IVssBackupComponents::from_raw(raw) };
        let mut set_id = GUID::zeroed();
        // SAFETY: `bc` is live; pointers point to locals that outlive each call; slot
        // signatures match vsbackup.h.
        unsafe {
            bc.InitializeForBackup(std::ptr::null())
                .ok()
                .ctx("InitializeForBackup")?;
            // VSS_BT_COPY: không đổi lịch sử sao lưu của phần mềm backup khác.
            bc.SetBackupState(false, false, VSS_BT_COPY, false)
                .ok()
                .ctx("SetBackupState")?;
            step(VssStep::GatherWriters);
            run_async("GatherWriterMetadata", |op| bc.GatherWriterMetadata(op))?;
            step(VssStep::Prepare);
            bc.StartSnapshotSet(&mut set_id)
                .ok()
                .ctx("StartSnapshotSet")?;
        }
        // Từ đây Drop dọn dẹp.
        let mut s = Session {
            bc,
            set_id,
            completed: false,
            deleted: false,
            volumes: Vec::new(),
            warnings: Vec::new(),
        };
        let mut ids = Vec::new();
        for guid in guids {
            let name = HSTRING::from(guid.as_str());
            let mut id = GUID::zeroed();
            // SAFETY: `name` is NUL-terminated and alive; `id` is an out-pointer.
            unsafe {
                s.bc.AddToSnapshotSet(PCWSTR(name.as_ptr()), GUID::zeroed(), &mut id)
            }
            .ok()
            .ctx(format!("AddToSnapshotSet({guid})"))?;
            ids.push((guid.clone(), id));
        }
        // SAFETY: `bc` is live and in the state each call expects.
        let prepared = run_async("PrepareForBackup", |op| unsafe {
            s.bc.PrepareForBackup(op)
        });
        s.after_step("PrepareForBackup", prepared)?;
        step(VssStep::Commit);
        // SAFETY: as above.
        let done = run_async("DoSnapshotSet", |op| unsafe { s.bc.DoSnapshotSet(op) });
        s.after_step("DoSnapshotSet", done)?;
        step(VssStep::Mapped);
        for (guid, id) in ids {
            let mut prop = VSS_SNAPSHOT_PROP::default();
            // SAFETY: `prop` is an out-struct; its strings are freed below by VSS's own helper.
            let device = unsafe {
                s.bc.GetSnapshotProperties(id, &mut prop)
                    .ok()
                    .ctx("GetSnapshotProperties")?;
                let p = prop.m_pwszSnapshotDeviceObject;
                let device = if p.is_null() {
                    None
                } else {
                    PCWSTR(p).to_string().ok()
                };
                VssFreeSnapshotPropertiesInternal(&mut prop);
                device
            };
            let device = device
                .ok_or_else(|| WinError::Vss(format!("không có đường dẫn bản chụp cho {guid}")))?;
            s.volumes.push(Volume {
                guid,
                device,
                id: ShadowId::from_guid(&id),
            });
        }
        Ok(s)
    }

    /// Writer lỗi → một cảnh báo cho mỗi app (lần đầu thấy lỗi).
    /// Đọc trạng thái writer sau một bước, kể cả khi bước đó lỗi: lỗi thì nêu tên app có
    /// writer lỗi trong thông báo (thường là nguyên nhân).
    fn after_step(&mut self, step: &str, result: Result<()>) -> Result<()> {
        let failed = self.check_writers(step);
        match (result, failed) {
            (Ok(()), failed) => failed.map(drop),
            (Err(e), Ok(apps)) if !apps.is_empty() => Err(WinError::Vss(format!(
                "{e}. Ứng dụng báo lỗi: {}. Hãy đóng các ứng dụng này rồi chạy lại.",
                apps.join(", ")
            ))),
            (Err(e), _) => Err(e),
        }
    }

    /// Trả tên các writer đang lỗi.
    fn check_writers(&mut self, step: &str) -> Result<Vec<String>> {
        // SAFETY: `bc` is live.
        run_async("GatherWriterStatus", |op| unsafe {
            self.bc.GatherWriterStatus(op)
        })?;
        let mut count = 0;
        // SAFETY: `count` is an out-pointer.
        unsafe { self.bc.GetWriterStatusCount(&mut count) }
            .ok()
            .ctx("GetWriterStatusCount")?;
        let mut result = Ok(());
        let mut failed = Vec::new();
        for i in 0..count {
            let (mut instance, mut writer) = (GUID::zeroed(), GUID::zeroed());
            let mut name = BSTR::new();
            let mut state = VSS_WRITER_STATE::default();
            let mut failure = HRESULT(0);
            // SAFETY: `i` < count; out-pointers are locals; `name` takes ownership of the BSTR.
            let hr = unsafe {
                self.bc.GetWriterStatus(
                    i,
                    &mut instance,
                    &mut writer,
                    &mut name,
                    &mut state,
                    &mut failure,
                )
            };
            if let Err(e) = hr.ok() {
                result = Err(e).ctx("GetWriterStatus");
                break;
            }
            if state.0 < VSS_WS_FAILED_AT_IDENTIFY.0 && failure.is_ok() {
                continue;
            }
            let tag = format!("\"{name}\"");
            failed.push(tag.clone());
            if !self.warnings.iter().any(|w| w.contains(&tag)) {
                self.warnings.push(format!(
                    "Ứng dụng {tag} báo lỗi khi chụp ổ đĩa (bước {step}, trạng thái {}, mã {:#010x}): \
                     dữ liệu của ứng dụng này có thể không nhất quán, nên đóng ứng dụng rồi chạy lại.",
                    state.0, failure.0
                ));
            }
        }
        // SAFETY: frees the status list gathered above.
        let _ = unsafe { self.bc.FreeWriterStatus() };
        result.map(|()| failed)
    }

    /// Trả các cảnh báo writer mới (sau `BackupComplete`).
    fn release(mut self, complete: bool, step: &dyn Fn(VssStep)) -> Result<Vec<String>> {
        let before = self.warnings.len();
        let completed = if complete {
            step(VssStep::Complete);
            // SAFETY: `bc` is live and in the post-DoSnapshotSet state.
            run_async("BackupComplete", |op| unsafe { self.bc.BackupComplete(op) }).and_then(|()| {
                self.completed = true;
                self.check_writers("BackupComplete").map(drop)
            })
        } else {
            Ok(())
        };
        step(VssStep::Delete);
        let deleted = self.delete();
        completed?;
        deleted?;
        Ok(self.warnings.split_off(before))
    }

    /// Chỉ xóa snapshot set của mình.
    fn delete(&mut self) -> Result<()> {
        if self.deleted {
            return Ok(());
        }
        self.deleted = true;
        let mut deleted = 0;
        let mut not_deleted = GUID::zeroed();
        // SAFETY: `bc` is live; out-pointers are locals.
        let hr = unsafe {
            if !self.completed {
                let _ = self.bc.AbortBackup();
            }
            self.bc.DeleteSnapshots(
                self.set_id,
                VSS_OBJECT_SNAPSHOT_SET,
                true.into(),
                &mut deleted,
                &mut not_deleted,
            )
        };
        // Không thấy = chưa kịp tạo (lỗi trước DoSnapshotSet) hoặc đã mất.
        if hr.is_err() && hr != VSS_E_OBJECT_NOT_FOUND {
            return Err(WinError::Vss(format!(
                "không xóa được bản chụp {not_deleted:?}: {}",
                windows::core::Error::from_hresult(hr)
            )));
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Lỗi ở đây không báo được; bản chụp không bền nên vẫn mất khi nhả `bc`.
        let _ = self.delete();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::backup::FileSource;
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use tos_model::ItemData;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::core::{s, w};

    /// Không cần admin: tên export ta link tới có trong `vssapi.dll` của máy này.
    #[test]
    fn vssapi_exports_exist() {
        // SAFETY: loading a system DLL by name and looking up exports has no side effects.
        unsafe {
            let dll = LoadLibraryW(w!("vssapi.dll")).expect("vssapi.dll");
            assert!(GetProcAddress(dll, s!("CreateVssBackupComponentsInternal")).is_some());
            assert!(GetProcAddress(dll, s!("VssFreeSnapshotPropertiesInternal")).is_some());
        }
    }

    #[test]
    fn maps_paths_by_volume() {
        let tmp = std::env::temp_dir();
        let (mount, guid) = volume_of(&tmp).unwrap();
        assert!(
            guid.starts_with(r"\\?\Volume{") && guid.ends_with('\\'),
            "{guid}"
        );
        assert!(mount.ends_with('\\'), "{mount}");
        let dev = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7";
        assert_eq!(
            under_device(r"c:\Users\a\x.pst", r"C:\", dev),
            Some(PathBuf::from(format!(r"{dev}\Users\a\x.pst")))
        );
        assert_eq!(
            under_device(r"C:\", r"C:\", dev),
            Some(PathBuf::from(format!(r"{dev}\")))
        );
        assert_eq!(
            under_device(r"D:\mnt\vol\a", r"D:\mnt\vol\", dev),
            Some(PathBuf::from(format!(r"{dev}\a")))
        );
        assert_eq!(under_device(r"D:\a", r"C:\", dev), None);
    }

    #[test]
    fn refuses_without_admin() {
        // Chạy admin thì `create` chụp thật: phần đó do các test `snapshot_*` (#[ignore], CI chạy) kiểm.
        if !crate::privilege::is_elevated().unwrap() {
            let err = Snapshot::create(&[&std::env::temp_dir()]).err().unwrap();
            assert!(matches!(err, WinError::PrivilegeNotHeld(_)), "{err}");
        }
    }

    /// Cần admin: đọc file đang bị khóa (share mode 0, như Outlook giữ PST) từ bản chụp,
    /// duyệt được thư mục trong bản chụp, và bản chụp mất sau `finish`.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-win -- --ignored snapshot_`
    #[test]
    #[ignore = "cần quyền Administrator (VSS)"]
    fn snapshot_reads_locked_file() {
        let dir = TempDir::new("tos-test-vss").unwrap();
        let path = dir.0.join("locked.pst");
        let data: Vec<u8> = (0..(4 << 20)).map(|i| (i % 251) as u8).collect();
        let mut holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        holder.write_all(&data).unwrap();
        holder.sync_all().unwrap();
        assert_eq!(fs::read(&path).unwrap_err().raw_os_error(), Some(32));

        let mut steps = Vec::new();
        let snap = Snapshot::create_with(&[&path], &SnapshotOptions::default(), &mut |p| {
            steps.push(p)
        })
        .unwrap();
        assert_eq!(snap.method(), SnapshotMethod::Com);
        assert_steps(&steps, SnapshotMethod::Com, COM_CREATE);
        let ids = snap.shadow_ids();
        assert_eq!(count_existing_shadows(&ids).unwrap(), 1);
        let shadow = snap.map(&path).unwrap();
        let mut got = Vec::new();
        FileSource::new(&shadow)
            .stream(None)
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == data, "dữ liệu đọc từ bản chụp khác bản gốc");

        let root = tos_model::LogicalPath::new(tos_model::PathRoot::Drive('C'), "").unwrap();
        let walk =
            crate::walk::walk(&snap.map(&dir.0).unwrap(), &root, &Default::default()).unwrap();
        assert_eq!(walk.total_bytes, data.len() as u64);

        let mut released = Vec::new();
        let warnings = snap.finish_with(&mut |p| released.push(p)).unwrap();
        println!("cảnh báo writer: {warnings:?}");
        assert_steps(&released, SnapshotMethod::Com, COM_RELEASE);
        assert!(fs::metadata(&shadow).is_err(), "bản chụp còn sau finish");
        assert_eq!(count_existing_shadows(&ids).unwrap(), 0);
    }

    fn assert_steps(got: &[VssProgress], method: SnapshotMethod, want: &[VssStep]) {
        let steps: Vec<VssStep> = got.iter().map(|p| p.step).collect();
        assert_eq!(steps, want);
        for (i, p) in got.iter().enumerate() {
            assert_eq!(p.method, method);
            assert_eq!((p.index, p.total), (i as u32 + 1, want.len() as u32));
        }
    }

    /// File 4 MiB giữ với share mode 0 (như Outlook giữ PST): mở thường lỗi 32.
    fn locked_file(dir: &Path) -> (fs::File, PathBuf, Vec<u8>) {
        let path = dir.join("locked.pst");
        let data: Vec<u8> = (0..(4 << 20)).map(|i| (i % 251) as u8).collect();
        let mut holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        holder.write_all(&data).unwrap();
        holder.sync_all().unwrap();
        assert_eq!(fs::read(&path).unwrap_err().raw_os_error(), Some(32));
        (holder, path, data)
    }

    fn com_err() -> WinError {
        WinError::Vss("COM hỏng (giả lập)".into())
    }

    type Attempt = Box<dyn FnOnce(&mut dyn FnMut(VssProgress)) -> Result<&'static str>>;

    /// Chọn đường bằng giả lập lỗi: COM được thì không đụng WMI; COM lỗi thì WMI chỉ khi có
    /// journal; cả hai lỗi thì báo cả hai; tiến độ của cả hai đường đều tới bên gọi.
    #[test]
    fn selects_com_then_wmi_on_failure() {
        let com_ok: Attempt = Box::new(|p| {
            p(VssProgress::of(SnapshotMethod::Com, VssStep::Initialize));
            Ok("com")
        });
        let com_fail: fn() -> Attempt = || {
            Box::new(|p| {
                p(VssProgress::of(SnapshotMethod::Com, VssStep::Initialize));
                Err(com_err())
            })
        };
        let wmi_ok: fn() -> Attempt = || {
            Box::new(|p| {
                p(VssProgress::of(SnapshotMethod::Wmi, VssStep::Initialize));
                Ok("wmi")
            })
        };
        let wmi_panics: Attempt = Box::new(|_| panic!("không được thử WMI khi COM chạy được"));
        let mut seen = Vec::new();

        let r = select(&mut |p| seen.push(p.method), com_ok, Some(wmi_panics)).unwrap();
        assert_eq!(r, ("com", None));
        assert_eq!(seen, [SnapshotMethod::Com]);

        seen.clear();
        let (got, why) = select(&mut |p| seen.push(p.method), com_fail(), Some(wmi_ok())).unwrap();
        assert_eq!(got, "wmi");
        assert!(why.unwrap().contains("COM hỏng"));
        assert_eq!(seen, [SnapshotMethod::Com, SnapshotMethod::Wmi]);

        // WMI tắt (mặc định, chưa có journal): lỗi COM trả nguyên, không thử WMI.
        assert!(SnapshotOptions::default().wmi_fallback.is_none());
        let err = select(&mut |_| {}, com_fail(), None::<Attempt>).unwrap_err();
        assert!(
            matches!(&err, WinError::Vss(m) if m == "COM hỏng (giả lập)"),
            "{err}"
        );

        let wmi_fail: Attempt = Box::new(|_| Err(WinError::Vss("WMI hỏng (giả lập)".into())));
        let err = select(&mut |_| {}, com_fail(), Some(wmi_fail))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("COM hỏng") && err.contains("WMI hỏng"),
            "{err}"
        );
    }

    #[test]
    fn steps_have_positions_and_plain_labels() {
        for (method, groups) in [
            (SnapshotMethod::Com, [COM_CREATE, COM_RELEASE]),
            (SnapshotMethod::Wmi, [WMI_CREATE, WMI_RELEASE]),
        ] {
            for steps in groups {
                let got: Vec<VssProgress> =
                    steps.iter().map(|&s| VssProgress::of(method, s)).collect();
                assert_steps(&got, method, steps);
            }
        }
        let all = [
            VssStep::Initialize,
            VssStep::GatherWriters,
            VssStep::Prepare,
            VssStep::Commit,
            VssStep::Mapped,
            VssStep::Complete,
            VssStep::Delete,
        ];
        let mut labels: Vec<&str> = all.iter().map(|s| s.label()).collect();
        for l in &labels {
            assert!(l.starts_with("Đang") || l.starts_with("Các"), "{l}");
            assert!(!l.contains(['\\', '/', ':', '{', '%']), "{l}");
        }
        labels.sort();
        labels.dedup();
        assert_eq!(labels.len(), all.len(), "nhãn trùng nhau");
    }

    /// Cần admin: đường WMI tạo bản chụp, ghi ID vào journal trước khi dùng, đọc file đang bị
    /// khóa, xóa bằng `DeleteInstance`; đếm đúng ID của mình về 0 (đếm cả khi bước chép lỗi).
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-win -- --ignored snapshot_wmi`
    #[test]
    #[ignore = "cần quyền Administrator (VSS)"]
    fn snapshot_wmi_reads_locked_file() {
        crate::privilege::enable_backup().unwrap();
        let dir = TempDir::new("tos-test-vss-wmi").unwrap();
        let (_holder, path, data) = locked_file(&dir.0);
        let journal = dir.0.join("shadows.journal");
        let vols = volumes_of(&[&path]).unwrap();

        let mut steps = Vec::new();
        let snap = Snapshot::create_wmi(&vols, &journal, &mut |p| steps.push(p)).unwrap();
        assert_eq!(snap.method(), SnapshotMethod::Wmi);
        assert_eq!(snap.warnings(), [WMI_WARNING]);
        assert_steps(&steps, SnapshotMethod::Wmi, WMI_CREATE);
        let ids = snap.shadow_ids();
        assert_eq!(ids.len(), 1);
        assert_eq!(
            read_journal(&journal).unwrap(),
            ids,
            "ID phải vào journal trước khi dùng"
        );
        assert_eq!(count_existing_shadows(&ids).unwrap(), 1);

        let copied = (|| -> std::result::Result<Vec<u8>, String> {
            let shadow = snap.map(&path).map_err(|e| e.to_string())?;
            let mut got = Vec::new();
            FileSource::new(&shadow)
                .stream(None)
                .map_err(|e| e.to_string())?
                .read_to_end(&mut got)
                .map_err(|e| e.to_string())?;
            Ok(got)
        })();
        let mut released = Vec::new();
        let finished = snap.finish_with(&mut |p| released.push(p));
        // Phép kiểm "không sót" chạy trước khi xét kết quả chép.
        assert_eq!(count_existing_shadows(&ids).unwrap(), 0, "còn sót bản chụp");
        assert!(!journal.exists(), "journal phải bị xóa khi hết ID");
        finished.unwrap();
        assert_steps(&released, SnapshotMethod::Wmi, WMI_RELEASE);
        assert!(
            copied.unwrap() == data,
            "dữ liệu đọc từ bản chụp khác bản gốc"
        );
    }

    /// Cần admin: tiến trình "chết" (không `finish`, không drop) để lại bản chụp WMI; lần khởi
    /// động sau `cleanup_stale_shadows` xóa đúng ID trong journal, không đụng bản chụp COM khác
    /// đang sống, chạy lại được.
    #[test]
    #[ignore = "cần quyền Administrator (VSS)"]
    fn snapshot_wmi_cleanup_removes_only_journaled() {
        crate::privilege::enable_backup().unwrap();
        let dir = TempDir::new("tos-test-vss-stale").unwrap();
        let journal = dir.0.join("shadows.journal");
        let vols = volumes_of(&[&dir.0]).unwrap();
        let leaked = Snapshot::create_wmi(&vols, &journal, &mut |_| {}).unwrap();
        let ids = leaked.shadow_ids();
        std::mem::forget(leaked);
        let gone = ShadowId::parse("{00000000-0000-0000-0000-0000000000A1}").unwrap();
        journal::add(&journal, &gone).unwrap();
        let other = Snapshot::create(&[&dir.0]).unwrap();
        let other_ids = other.shadow_ids();
        assert_eq!(count_existing_shadows(&ids).unwrap(), 1);

        let r = cleanup_stale_shadows(&journal).unwrap();
        assert_eq!(
            r,
            StaleShadows {
                deleted: 1,
                already_gone: 1
            }
        );
        assert_eq!(count_existing_shadows(&ids).unwrap(), 0);
        assert_eq!(
            count_existing_shadows(&other_ids).unwrap(),
            1,
            "xóa nhầm bản chụp khác"
        );
        assert!(!journal.exists());
        assert_eq!(
            cleanup_stale_shadows(&journal).unwrap(),
            StaleShadows::default()
        );
        other.finish().unwrap();
    }

    /// Cần admin: tiến trình con tạo bản chụp rồi bị kill → Windows tự xóa bản chụp.
    /// Chạy: như `snapshot_reads_locked_file`. CI chạy test này (runner có quyền admin).
    #[test]
    #[ignore = "cần quyền Administrator (VSS)"]
    fn snapshot_disappears_when_process_is_killed() {
        if std::env::var_os("TOS_VSS_CHILD").is_some() {
            let snap = Snapshot::create(&[&std::env::temp_dir()]).unwrap();
            println!(
                "DEVICE={}",
                snap.map(&std::env::temp_dir()).unwrap().display()
            );
            std::io::stdout().flush().unwrap();
            thread::sleep(Duration::from_secs(300));
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "vss::tests::snapshot_disappears_when_process_is_killed",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("TOS_VSS_CHILD", "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let device = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(|l| l.ok())
            .find_map(|l| l.strip_prefix("DEVICE=").map(PathBuf::from))
            .expect("tiến trình con không tạo được bản chụp");
        assert!(
            fs::metadata(&device).is_ok(),
            "chưa thấy bản chụp {}",
            device.display()
        );
        child.kill().unwrap();
        child.wait().unwrap();
        let start = Instant::now();
        while fs::metadata(&device).is_ok() {
            // Dọn theo cơ chế thu hồi tham chiếu COM, có thể mất vài phút; quá 8 phút là sót thật.
            assert!(
                start.elapsed() < Duration::from_secs(8 * 60),
                "bản chụp {} còn sau khi kill tiến trình",
                device.display()
            );
            thread::sleep(Duration::from_millis(500));
        }
        println!("bản chụp mất sau {:?} kể từ khi kill", start.elapsed());
    }
}
