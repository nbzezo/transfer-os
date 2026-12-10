//! Đường dự phòng WMI `Win32_ShadowCopy` (ADR 0002): `Create(Volume, Context="ClientAccessible")`
//! → `ShadowID`, đọc `DeviceObject`, xóa bằng `IWbemServices::DeleteInstance`. Gọi COM
//! `IWbemServices` trực tiếp qua crate `windows` (không thêm crate `wmi`). Mọi quyết định theo
//! HRESULT và `ReturnValue`, không đọc chữ.
//!
//! Bản chụp `ClientAccessible` bền và không có writer: mọi ID đi qua journal (`journal.rs`).

use std::path::Path;
use std::sync::mpsc;
use std::thread;

use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, IWbemServices, WBEM_E_NOT_FOUND,
    WBEM_FLAG_RETURN_WBEM_COMPLETE, WbemLocator,
};
use windows::core::{BSTR, PCWSTR, w};

use super::journal::{self, ShadowId};
use super::{ComGuard, VssStep};
use crate::{Ctx, Result, WinError};

/// `rpcdce.h`: xác thực NTLM/Kerberos mặc định, không phân quyền thêm (như mẫu WMI của SDK).
const RPC_C_AUTHN_WINNT: u32 = 10;
const RPC_C_AUTHZ_NONE: u32 = 0;
const CLASS: &str = "Win32_ShadowCopy";

/// Chạy `f` trên một luồng MTA riêng (COM + `CoInitializeSecurity` như đường COM); các bước
/// `f` báo qua `step` được gọi lại `progress` trên luồng gọi.
pub(super) fn on_mta<T: Send>(
    progress: &mut dyn FnMut(VssStep),
    f: impl FnOnce(&dyn Fn(VssStep)) -> Result<T> + Send,
) -> Result<T> {
    thread::scope(|sc| {
        let (tx, rx) = mpsc::channel::<VssStep>();
        let worker = thread::Builder::new()
            .name("tos-vss-wmi".into())
            .spawn_scoped(sc, move || {
                let _com = ComGuard::init()?;
                f(&|s| {
                    let _ = tx.send(s);
                })
            })
            .ctx("tạo luồng WMI")?;
        // Kênh đóng khi luồng xong (kể cả panic).
        rx.iter().for_each(&mut *progress);
        worker
            .join()
            .unwrap_or_else(|_| Err(WinError::Vss("luồng WMI dừng bất thường".into())))
    })
}

/// Kết nối `ROOT\CIMV2`; chỉ dùng trên luồng đã `ComGuard::init`.
pub(super) struct Wmi {
    svc: IWbemServices,
}

impl Wmi {
    pub(super) fn connect() -> Result<Self> {
        // SAFETY: COM is initialised (MTA) on this thread by the caller.
        let loc: IWbemLocator =
            unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
                .ctx("CoCreateInstance(WbemLocator)")?;
        let empty = BSTR::new();
        // SAFETY: `loc` is live; every BSTR argument outlives the call.
        let svc = unsafe {
            loc.ConnectServer(
                &BSTR::from(r"ROOT\CIMV2"),
                &empty,
                &empty,
                &empty,
                0,
                &empty,
                None,
            )
        }
        .ctx(r"WMI ConnectServer(ROOT\CIMV2)")?;
        // `CoInitializeSecurity` của tiến trình đặt IDENTIFY (cho VSS); WMI cần IMPERSONATE trên proxy.
        // SAFETY: `svc` is a live proxy; no other pointers passed.
        unsafe {
            CoSetProxyBlanket(
                &svc,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
        }
        .ctx("CoSetProxyBlanket (WMI)")?;
        Ok(Self { svc })
    }

    /// `Win32_ShadowCopy.Create(volume, "ClientAccessible")`; `volume` là điểm gắn có `\` cuối.
    pub(super) fn create(&self, volume: &str) -> Result<ShadowId> {
        let mut class = None;
        // SAFETY: `svc` is live; out-pointers are locals; BSTRs outlive the calls.
        let out = unsafe {
            self.svc
                .GetObject(
                    &BSTR::from(CLASS),
                    WBEM_FLAG_RETURN_WBEM_COMPLETE,
                    None,
                    Some(&mut class),
                    None,
                )
                .ctx("WMI GetObject(Win32_ShadowCopy)")?;
            let class =
                class.ok_or_else(|| WinError::Vss("WMI không trả lớp Win32_ShadowCopy".into()))?;
            let mut sig = None;
            class
                .GetMethod(w!("Create"), 0, &mut sig, std::ptr::null_mut())
                .ctx("WMI GetMethod(Create)")?;
            let sig =
                sig.ok_or_else(|| WinError::Vss("WMI không trả tham số của Create".into()))?;
            let input = sig.SpawnInstance(0).ctx("WMI SpawnInstance")?;
            input
                .Put(w!("Volume"), 0, &VARIANT::from(volume), 0)
                .ctx("WMI Put(Volume)")?;
            input
                .Put(w!("Context"), 0, &VARIANT::from("ClientAccessible"), 0)
                .ctx("WMI Put(Context)")?;
            let mut out = None;
            self.svc
                .ExecMethod(
                    &BSTR::from(CLASS),
                    &BSTR::from("Create"),
                    WBEM_FLAG_RETURN_WBEM_COMPLETE,
                    None,
                    &input,
                    Some(&mut out),
                    None,
                )
                .ctx("WMI Win32_ShadowCopy.Create")?;
            out.ok_or_else(|| WinError::Vss("Win32_ShadowCopy.Create không trả kết quả".into()))?
        };
        let code =
            u32::try_from(&get(&out, w!("ReturnValue"))?).ctx("WMI ReturnValue của Create")?;
        if code != 0 {
            return Err(WinError::Vss(format!(
                "Win32_ShadowCopy.Create trả mã {code}: {}",
                create_error(code)
            )));
        }
        let id = BSTR::try_from(&get(&out, w!("ShadowID"))?).ctx("WMI ShadowID của Create")?;
        ShadowId::parse(&id.to_string()).ok_or_else(|| {
            WinError::Vss("Win32_ShadowCopy.Create trả ShadowID sai định dạng".into())
        })
    }

    /// `DeviceObject` của bản chụp `id`; `None` = không còn.
    pub(super) fn device_of(&self, id: &ShadowId) -> Result<Option<String>> {
        let Some(obj) = self.object(id)? else {
            return Ok(None);
        };
        let v = get(&obj, w!("DeviceObject"))?;
        let device = BSTR::try_from(&v).ctx("WMI DeviceObject")?.to_string();
        if device.is_empty() {
            return Err(WinError::Vss(format!(
                "bản chụp {id} không có DeviceObject"
            )));
        }
        Ok(Some(device))
    }

    pub(super) fn exists(&self, id: &ShadowId) -> Result<bool> {
        Ok(self.object(id)?.is_some())
    }

    /// `true` = vừa xóa; `false` = đã không còn (lặp lại được).
    pub(super) fn delete(&self, id: &ShadowId) -> Result<bool> {
        // SAFETY: `svc` is live; the BSTR outlives the call.
        let r = unsafe {
            self.svc.DeleteInstance(
                &BSTR::from(path_of(id)),
                WBEM_FLAG_RETURN_WBEM_COMPLETE,
                None,
                None,
            )
        };
        match r {
            Ok(()) => Ok(true),
            Err(e) if e.code().0 == WBEM_E_NOT_FOUND.0 => Ok(false),
            Err(e) => Err(e).ctx(format!("WMI DeleteInstance({id})")),
        }
    }

    fn object(&self, id: &ShadowId) -> Result<Option<IWbemClassObject>> {
        let mut obj = None;
        // SAFETY: `svc` is live; `obj` is an out-pointer local.
        let r = unsafe {
            self.svc.GetObject(
                &BSTR::from(path_of(id)),
                WBEM_FLAG_RETURN_WBEM_COMPLETE,
                None,
                Some(&mut obj),
                None,
            )
        };
        match r {
            Ok(()) => Ok(obj),
            Err(e) if e.code().0 == WBEM_E_NOT_FOUND.0 => Ok(None),
            Err(e) => Err(e).ctx(format!("WMI GetObject({id})")),
        }
    }
}

/// `ShadowId` đã kiểm định dạng (hex, `-`, ngoặc nhọn) nên ghép thẳng được.
fn path_of(id: &ShadowId) -> String {
    format!("{CLASS}.ID=\"{id}\"")
}

fn get(obj: &IWbemClassObject, name: PCWSTR) -> Result<VARIANT> {
    let mut v = VARIANT::default();
    // SAFETY: `obj` is live; `name` is a static NUL-terminated string; `v` is an out VARIANT
    // owned (and cleared on drop) by us.
    unsafe { obj.Get(name, 0, &mut v, None, None) }.ctx("WMI Get")?;
    Ok(v)
}

/// Mã trả về của `Win32_ShadowCopy.Create` theo tài liệu.
fn create_error(code: u32) -> &'static str {
    match code {
        1 => "bị từ chối truy cập",
        2 => "tham số không hợp lệ",
        3 => "không tìm thấy ổ",
        4 => "ổ không hỗ trợ chụp",
        5 => "không hỗ trợ kiểu bản chụp này",
        6 => "không đủ dung lượng trống",
        7 => "ổ đang bận",
        8 => "đã đạt số bản chụp tối đa",
        9 => "đang có thao tác chụp khác",
        10 => "trình cung cấp bản chụp từ chối",
        11 => "trình cung cấp bản chụp chưa đăng ký",
        12 => "trình cung cấp bản chụp lỗi",
        _ => "lỗi không rõ",
    }
}

/// Xóa `id`, kiểm lại là đã mất, rồi bỏ khỏi journal. `true` = vừa xóa, `false` = đã không còn.
pub(super) fn delete_tracked(w: &Wmi, journal: &Path, id: &ShadowId) -> Result<bool> {
    let deleted = w.delete(id)?;
    if w.exists(id)? {
        return Err(WinError::Vss(format!("bản chụp {id} vẫn còn sau khi xóa")));
    }
    journal::remove(journal, id)?;
    Ok(deleted)
}

/// Tạo một bản chụp cho mỗi điểm gắn, ghi ID vào journal ngay sau `Create` (trước khi dùng).
/// Lỗi giữa chừng thì xóa các bản đã tạo. Trả (ID, `DeviceObject`) theo thứ tự `mounts`.
pub(super) fn create_all(
    mounts: &[String],
    journal: &Path,
    step: &dyn Fn(VssStep),
) -> Result<Vec<(ShadowId, String)>> {
    step(VssStep::Initialize);
    let w = Wmi::connect()?;
    let mut created = Vec::new();
    let r = create_into(&w, mounts, journal, step, &mut created);
    if r.is_err() {
        for id in &created {
            if let Err(e) = delete_tracked(&w, journal, id) {
                tracing::warn!(%id, error = %e, "WMI shadow cleanup after failed create");
            }
        }
    }
    r
}

fn create_into(
    w: &Wmi,
    mounts: &[String],
    journal: &Path,
    step: &dyn Fn(VssStep),
    created: &mut Vec<ShadowId>,
) -> Result<Vec<(ShadowId, String)>> {
    step(VssStep::Commit);
    for mount in mounts {
        let id = w.create(mount)?;
        // Khoảng giữa `Create` trả về và dòng này là chỗ duy nhất journal chưa có ID (vài ms):
        // WMI chỉ cho biết ID sau khi tạo.
        if let Err(e) = journal::add(journal, &id) {
            let _ = w.delete(&id);
            return Err(e);
        }
        created.push(id);
    }
    step(VssStep::Mapped);
    created
        .iter()
        .map(|id| {
            let device = w
                .device_of(id)?
                .ok_or_else(|| WinError::Vss(format!("bản chụp {id} biến mất ngay sau khi tạo")))?;
            Ok((id.clone(), device))
        })
        .collect()
}

/// Xóa các bản chụp của mình; vẫn thử hết khi một bản lỗi. Lỗi còn lại thì ID vẫn nằm trong
/// journal để lần khởi động sau dọn.
pub(super) fn delete_all(ids: &[ShadowId], journal: &Path, step: &dyn Fn(VssStep)) -> Result<()> {
    step(VssStep::Delete);
    let w = Wmi::connect()?;
    let mut first = None;
    for id in ids {
        if let Err(e) = delete_tracked(&w, journal, id) {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}
