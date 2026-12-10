//! Screen state that must survive a webview reload (ADR 0011 mục 2) without browser storage (ADR 0018 mục 1):
//! kept in this process's memory, gone when the app closes, never written to disk. Only these small fields: no
//! manifest, no password, no user path other than the drive folder the user chose.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Longest accepted string field (a Windows path with `\\?\`, or a package id).
const MAX_LEN: usize = 32 * 1024;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Source,
    Target,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Link {
    Network,
    Drive,
}

/// What `src/uiState.ts` keeps. Absent fields are `None`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UiState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Link>,
    /// Folder on the drive the old machine writes the package to (ADR 0011 mục 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_dir: Option<String>,
    /// Package this machine has open (ADR 0011 mục 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Package of the finished transfer, for the Done screen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_package: Option<String>,
}

impl UiState {
    fn check(&self) -> Result<(), String> {
        for v in [&self.drive_dir, &self.package, &self.finished_package]
            .into_iter()
            .flatten()
        {
            if v.len() > MAX_LEN || v.contains('\0') {
                return Err("Trạng thái màn hình không hợp lệ.".into());
            }
        }
        Ok(())
    }
}

#[tauri::command]
pub fn ui_state_get(state: tauri::State<'_, Mutex<UiState>>) -> UiState {
    state.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Replace the whole state.
#[tauri::command]
pub fn ui_state_set(state: tauri::State<'_, Mutex<UiState>>, value: UiState) -> Result<(), String> {
    value.check()?;
    *state.lock().unwrap_or_else(|p| p.into_inner()) = value;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_the_webview_shape() {
        let s: UiState = serde_json::from_str(
            r#"{"role":"source","link":"drive","drive_dir":"E:\\TransferOS","package":"ab12","finished_package":"cd34"}"#,
        )
        .unwrap();
        assert_eq!(s.role, Some(Role::Source));
        assert_eq!(s.link, Some(Link::Drive));
        let back = serde_json::to_value(&s).unwrap();
        assert_eq!(back["drive_dir"], "E:\\TransferOS");
        assert_eq!(serde_json::to_string(&UiState::default()).unwrap(), "{}");
    }

    #[test]
    fn rejects_unknown_fields_bad_values_and_oversized_strings() {
        assert!(serde_json::from_str::<UiState>(r#"{"manifest":{}}"#).is_err());
        assert!(serde_json::from_str::<UiState>(r#"{"role":"admin"}"#).is_err());
        let big = UiState {
            drive_dir: Some("x".repeat(MAX_LEN + 1)),
            ..Default::default()
        };
        assert!(big.check().is_err());
        let nul = UiState {
            package: Some("a\0b".into()),
            ..Default::default()
        };
        assert!(nul.check().is_err());
        assert!(UiState::default().check().is_ok());
    }
}
