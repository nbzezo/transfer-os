//! Route 1: VSS through COM `IVssBackupComponents` (vssapi.dll).
//!
//! The `windows` crate (0.62) ships `IVssAsync`, `VSS_SNAPSHOT_PROP` and the constants,
//! but NOT `IVssBackupComponents` nor `CreateVssBackupComponents` (vsbackup.h declares
//! the interface as a C++ class with no IDL, so win32metadata skips it). We declare it
//! here from vsbackup.h (SDK 10.0.26100) and import the real exports from vssapi.dll.

// The #[interface] macro rejects attributes; its method names mirror vsbackup.h.
#![allow(non_snake_case)]

use std::ffi::c_void;

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::E_POINTER;
use windows::Win32::Storage::Vss::{
    IVssAsync, VSS_BACKUP_TYPE, VSS_BT_COPY, VSS_E_OBJECT_NOT_FOUND, VSS_OBJECT_SNAPSHOT_SET,
    VSS_OBJECT_TYPE, VSS_S_ASYNC_CANCELLED, VSS_SNAPSHOT_PROP,
};
use windows::core::{
    BOOL, GUID, HRESULT, HSTRING, IUnknown, IUnknown_Vtbl, Interface, PCWSTR, interface,
};

// `CreateVssBackupComponents` / `VssFreeSnapshotProperties` are FORCEINLINE wrappers in
// vsbackup.h; the DLL exports only the `...Internal` names below.
windows::core::link!("vssapi.dll" "system" fn CreateVssBackupComponentsInternal(backup: *mut *mut c_void) -> HRESULT);
windows::core::link!("vssapi.dll" "system" fn VssFreeSnapshotPropertiesInternal(prop: *mut VSS_SNAPSHOT_PROP));

/// Vtable order copied from vsbackup.h. Slots we never call are declared without
/// parameters only to keep the order: calling them would be undefined behaviour.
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
    unsafe fn GatherWriterStatus(&self) -> HRESULT;
    unsafe fn GetWriterStatusCount(&self) -> HRESULT;
    unsafe fn FreeWriterStatus(&self) -> HRESULT;
    unsafe fn GetWriterStatus(&self) -> HRESULT;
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

/// A non-persistent backup snapshot. Dropping it aborts (if not completed) and deletes it.
pub struct ComSnapshot {
    bc: IVssBackupComponents,
    set_id: GUID,
    pub device: String,
    completed: bool,
}

/// Runs an async VSS call to the end. `Wait` returns S_OK even when the operation
/// failed, so the real result must be read with `QueryStatus`.
fn run_async(step: &str, start: impl FnOnce(*mut Option<IVssAsync>) -> HRESULT) -> Result<()> {
    let mut op = None;
    start(&mut op).ok().with_context(|| step.to_string())?;
    let op = op.context(step.to_string())?;
    let mut hr = HRESULT(0);
    // SAFETY: `op` is a live IVssAsync returned by VSS; `hr` outlives the call.
    unsafe {
        op.Wait(u32::MAX).with_context(|| format!("{step}: Wait"))?;
        op.QueryStatus(&mut hr, std::ptr::null_mut())
            .with_context(|| format!("{step}: QueryStatus"))?;
    }
    if hr.is_err() || hr == VSS_S_ASYNC_CANCELLED {
        bail!("{step}: {}", windows::core::Error::from_hresult(hr));
    }
    Ok(())
}

/// `volume` must end with a backslash, e.g. `C:\`. COM must already be initialised (MTA).
pub fn create(volume: &str) -> Result<ComSnapshot> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: out-pointer is valid; on success it holds an owned IVssBackupComponents.
    unsafe { CreateVssBackupComponentsInternal(&mut raw) }
        .ok()
        .context("CreateVssBackupComponentsInternal")?;
    if raw.is_null() {
        return Err(windows::core::Error::from_hresult(E_POINTER))
            .context("CreateVssBackupComponentsInternal");
    }
    // SAFETY: non-null owned pointer of the declared interface; we take its reference.
    let bc = unsafe { IVssBackupComponents::from_raw(raw) };

    // SAFETY (whole block): `bc` is live; every pointer passed points to a local that
    // outlives the call; slot signatures match vsbackup.h.
    unsafe {
        bc.InitializeForBackup(std::ptr::null())
            .ok()
            .context("InitializeForBackup")?;
        // VSS_BT_COPY: does not touch other backup apps' history.
        bc.SetBackupState(false, false, VSS_BT_COPY, false)
            .ok()
            .context("SetBackupState")?;
        run_async("GatherWriterMetadata", |op| bc.GatherWriterMetadata(op))?;
        let mut set_id = GUID::zeroed();
        bc.StartSnapshotSet(&mut set_id)
            .ok()
            .context("StartSnapshotSet")?;
        // From here on, Drop cleans up.
        let mut snap = ComSnapshot {
            bc,
            set_id,
            device: String::new(),
            completed: false,
        };
        let mut snapshot_id = GUID::zeroed();
        snap.bc
            .AddToSnapshotSet(
                PCWSTR(HSTRING::from(volume).as_ptr()),
                GUID::zeroed(),
                &mut snapshot_id,
            )
            .ok()
            .with_context(|| format!("AddToSnapshotSet({volume})"))?;
        run_async("PrepareForBackup", |op| snap.bc.PrepareForBackup(op))?;
        run_async("DoSnapshotSet", |op| snap.bc.DoSnapshotSet(op))?;
        let mut prop = VSS_SNAPSHOT_PROP::default();
        snap.bc
            .GetSnapshotProperties(snapshot_id, &mut prop)
            .ok()
            .context("GetSnapshotProperties")?;
        let device = PCWSTR(prop.m_pwszSnapshotDeviceObject).to_string();
        VssFreeSnapshotPropertiesInternal(&mut prop);
        snap.device = device.context("snapshot device name is not UTF-16")?;
        Ok(snap)
    }
}

impl ComSnapshot {
    /// Tells writers the backup succeeded. The snapshot itself is deleted on drop.
    pub fn complete(mut self) -> Result<()> {
        // SAFETY: `bc` is live and in the post-DoSnapshotSet state.
        run_async("BackupComplete", |op| unsafe { self.bc.BackupComplete(op) })?;
        self.completed = true;
        Ok(())
    }
}

impl Drop for ComSnapshot {
    fn drop(&mut self) {
        let mut deleted = 0;
        let mut not_deleted = GUID::zeroed();
        // SAFETY: `bc` is live; out-pointers are locals.
        unsafe {
            if !self.completed {
                let _ = self.bc.AbortBackup();
            }
            // Releasing `bc` also deletes a VSS_CTX_BACKUP snapshot; deleting explicitly
            // makes a leak show up as an error instead of silently.
            let hr = self.bc.DeleteSnapshots(
                self.set_id,
                VSS_OBJECT_SNAPSHOT_SET,
                true.into(),
                &mut deleted,
                &mut not_deleted,
            );
            // Not found = nothing was created (failed before DoSnapshotSet) or already gone.
            if hr.is_err() && hr != VSS_E_OBJECT_NOT_FOUND {
                eprintln!("Cảnh báo: DeleteSnapshots lỗi {hr:?} (snapshot {not_deleted:?})");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::core::{s, w};

    /// Runs unelevated: proves the export names we link against exist in this Windows.
    #[test]
    fn vssapi_exports_exist() {
        // SAFETY: loading a system DLL by name and looking up exports has no side effects.
        unsafe {
            let dll = LoadLibraryW(w!("vssapi.dll")).expect("vssapi.dll");
            assert!(GetProcAddress(dll, s!("CreateVssBackupComponentsInternal")).is_some());
            assert!(GetProcAddress(dll, s!("VssFreeSnapshotPropertiesInternal")).is_some());
        }
    }
}
