//! Máy thật (Windows): `Machine` bằng `tos_core::win` và `tos_win::disk`.

use std::path::Path;

use tos_core::win::{WinFs, WinProbe, WinProfiles};
use tos_core::{DestProbe, FsOps, ProfileOps, TargetMachine};
use tos_ipc::DriveSpace;
use tos_model::ModelError;

use crate::Machine;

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
}
