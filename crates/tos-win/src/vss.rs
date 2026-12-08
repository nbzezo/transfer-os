//! Bản chụp VSS qua COM `IVssBackupComponents` (ADR 0002, đường chính).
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
//! Chưa chuyển đường dự phòng WMI của spike (cần journal ShadowID, xem mô tả PR).

// The #[interface] macro rejects attributes; method names mirror vsbackup.h.
#![allow(non_snake_case)]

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

#[derive(Clone, Debug)]
struct Volume {
    /// `\\?\Volume{…}\`
    guid: String,
    /// `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`
    device: String,
}

type Ready = Result<(Vec<Volume>, Vec<String>)>;

/// Một snapshot set không bền (`VSS_CTX_BACKUP`, `VSS_BT_COPY`). Drop = hủy và xóa bản chụp.
pub struct Snapshot {
    volumes: Vec<Volume>,
    warnings: Vec<String>,
    release: Option<mpsc::Sender<bool>>,
    worker: Option<JoinHandle<Result<Vec<String>>>>,
}

impl Snapshot {
    /// Chụp mọi ổ chứa `paths` (gộp theo volume GUID) trong một snapshot set. Cần quyền admin;
    /// bật `SeBackupPrivilege` cho cả tiến trình để đọc file trong bản chụp qua ACL.
    pub fn create(paths: &[&Path]) -> Result<Self> {
        crate::privilege::enable_backup()?;
        let mut guids: Vec<String> = Vec::new();
        for p in paths {
            let (_, guid) = volume_of(p)?;
            if !guids.iter().any(|g| g.eq_ignore_ascii_case(&guid)) {
                guids.push(guid);
            }
        }
        if guids.is_empty() {
            return Err(WinError::Invalid("không có ổ nào để chụp".into()));
        }
        let (ready_tx, ready_rx) = mpsc::channel::<Ready>();
        let (release_tx, release_rx) = mpsc::channel::<bool>();
        let worker = thread::Builder::new()
            .name("tos-vss".into())
            .spawn(move || worker(&guids, &ready_tx, &release_rx))
            .ctx("tạo luồng VSS")?;
        match ready_rx.recv() {
            Ok(Ok((volumes, warnings))) => Ok(Self {
                volumes,
                warnings,
                release: Some(release_tx),
                worker: Some(worker),
            }),
            Ok(Err(e)) => {
                let _ = worker.join();
                Err(e)
            }
            Err(_) => {
                let _ = worker.join();
                Err(WinError::Vss("luồng VSS dừng bất thường".into()))
            }
        }
    }

    /// Cảnh báo writer đến lúc chụp xong (tiếng Việt, mỗi app một dòng).
    pub fn warnings(&self) -> &[String] {
        &self.warnings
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

    /// Báo các writer là sao lưu đã xong (`BackupComplete`) rồi xóa bản chụp.
    /// Trả mọi cảnh báo writer (kể cả lúc chụp).
    pub fn finish(mut self) -> Result<Vec<String>> {
        self.release_with(true)
    }

    fn release_with(&mut self, complete: bool) -> Result<Vec<String>> {
        let (Some(tx), Some(worker)) = (self.release.take(), self.worker.take()) else {
            return Ok(Vec::new());
        };
        let _ = tx.send(complete);
        let mut warnings = std::mem::take(&mut self.warnings);
        match worker.join() {
            Ok(r) => {
                warnings.extend(r?);
                Ok(warnings)
            }
            Err(_) => Err(WinError::Vss("luồng VSS dừng bất thường".into())),
        }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = self.release_with(false);
    }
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
    ready: &mpsc::Sender<Ready>,
    release: &mpsc::Receiver<bool>,
) -> Result<Vec<String>> {
    // Thứ tự biến = drop ngược: nhả IVssBackupComponents trước CoUninitialize.
    let _com = match ComGuard::init() {
        Ok(g) => g,
        Err(e) => {
            let _ = ready.send(Err(e));
            return Ok(Vec::new());
        }
    };
    let session = match Session::create(guids) {
        Ok(s) => s,
        Err(e) => {
            let _ = ready.send(Err(e));
            return Ok(Vec::new());
        }
    };
    let _ = ready.send(Ok((session.volumes.clone(), session.warnings.clone())));
    // Kênh đóng (Snapshot bị drop, kể cả khi panic) = hủy.
    let complete = release.recv().unwrap_or(false);
    session.release(complete)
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
    fn create(guids: &[String]) -> Result<Self> {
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
            run_async("GatherWriterMetadata", |op| bc.GatherWriterMetadata(op))?;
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
        // SAFETY: as above.
        let done = run_async("DoSnapshotSet", |op| unsafe { s.bc.DoSnapshotSet(op) });
        s.after_step("DoSnapshotSet", done)?;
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
            s.volumes.push(Volume { guid, device });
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
    fn release(mut self, complete: bool) -> Result<Vec<String>> {
        let before = self.warnings.len();
        let completed = if complete {
            // SAFETY: `bc` is live and in the post-DoSnapshotSet state.
            run_async("BackupComplete", |op| unsafe { self.bc.BackupComplete(op) }).and_then(|()| {
                self.completed = true;
                self.check_writers("BackupComplete").map(drop)
            })
        } else {
            Ok(())
        };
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

        let snap = Snapshot::create(&[&path]).unwrap();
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

        let warnings = snap.finish().unwrap();
        println!("cảnh báo writer: {warnings:?}");
        assert!(fs::metadata(&shadow).is_err(), "bản chụp còn sau finish");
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
