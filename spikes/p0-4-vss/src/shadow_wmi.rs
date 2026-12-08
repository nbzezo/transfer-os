//! Route 2 (fallback): WMI `Win32_ShadowCopy.Create` / delete via the `wmi` crate.
//! WMI shadows are persistent ("ClientAccessible"), so they MUST be deleted: Drop does it.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use wmi::WMIConnection;

#[derive(Deserialize, Debug)]
#[serde(rename = "Win32_ShadowCopy")]
pub struct ShadowCopy {
    #[serde(rename = "DeviceObject")]
    pub device_object: String,
}

#[derive(Serialize)]
struct CreateIn {
    #[serde(rename = "Volume")]
    volume: String,
    #[serde(rename = "Context")]
    context: String,
}

#[derive(Deserialize)]
struct CreateOut {
    #[serde(rename = "ReturnValue")]
    return_value: u32,
    #[serde(rename = "ShadowID")]
    shadow_id: Option<String>,
}

pub struct WmiSnapshot {
    con: WMIConnection,
    id: String,
    pub device: String,
}

/// Every shadow copy on the machine (all volumes). Used to prove nothing leaks.
pub fn count(con: &WMIConnection) -> Result<usize> {
    Ok(con
        .query::<ShadowCopy>()
        .context("query Win32_ShadowCopy")?
        .len())
}

/// `volume` must end with a backslash, e.g. `C:\`.
pub fn create(con: &WMIConnection, volume: &str) -> Result<WmiSnapshot> {
    let out: CreateOut = con
        .exec_class_method::<ShadowCopy, _>(
            "Create",
            CreateIn {
                volume: volume.into(),
                context: "ClientAccessible".into(),
            },
        )
        .context("Win32_ShadowCopy.Create")?;
    let id = match (out.return_value, out.shadow_id) {
        (0, Some(id)) => id,
        (code, _) => bail!(
            "Win32_ShadowCopy.Create trả mã {code} ({})",
            create_error(code)
        ),
    };
    // From here on, Drop deletes the shadow even if the lookup below fails.
    let mut snap = WmiSnapshot {
        con: con.clone(),
        id,
        device: String::new(),
    };
    let found: Vec<ShadowCopy> = con
        .raw_query(format!(
            "SELECT ID, DeviceObject FROM Win32_ShadowCopy WHERE ID = '{}'",
            snap.id
        ))
        .context("query new shadow")?;
    snap.device = found
        .into_iter()
        .next()
        .context("new shadow not found")?
        .device_object;
    Ok(snap)
}

/// Return codes documented for Win32_ShadowCopy.Create.
fn create_error(code: u32) -> &'static str {
    match code {
        1 => "Access denied",
        2 => "Invalid argument",
        3 => "Specified volume not found",
        4 => "Specified volume not supported",
        5 => "Unsupported shadow copy context",
        6 => "Insufficient storage",
        7 => "Volume is in use",
        8 => "Maximum number of shadow copies reached",
        9 => "Another shadow copy operation is already in progress",
        10 => "Shadow copy provider vetoed the operation",
        11 => "Shadow copy provider not registered",
        12 => "Shadow copy provider failure",
        _ => "Unknown error",
    }
}

impl Drop for WmiSnapshot {
    fn drop(&mut self) {
        let path = format!("Win32_ShadowCopy.ID=\"{}\"", self.id);
        if let Err(e) = self.con.delete_instance(&path) {
            eprintln!("Cảnh báo: không xóa được shadow {}: {e}", self.id);
        }
    }
}
