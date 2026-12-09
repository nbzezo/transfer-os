//! Máy thật (Windows): `Machine` bằng `tos_core::win` và `tos_win::disk`.

use std::path::Path;

use tos_core::win::WinFs;
use tos_core::{FsOps, ProfileCreated, ProfileOps, TargetMachine};
use tos_ipc::DriveSpace;
use tos_model::{ModelError, Sid};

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
}

/// Hồ sơ trên máy thật. Thiếu hàm làn W (W2-2) nên tạo/xóa báo lỗi rõ thay vì đoán.
pub struct WinProfiles;

impl ProfileOps for WinProfiles {
    fn find(&self, sid: &Sid) -> Result<Option<String>, ModelError> {
        // TODO(C-2b, W2-2): đọc ProfileList phân biệt "không có" với "lỗi đọc"; hàm hiện có gộp
        // hai trường hợp thành `None` (khi đó `create` bên dưới vẫn dừng `start`).
        Ok(tos_win::profile::profile_dir(sid))
    }

    fn create(&self, _sid: &Sid, name: &str) -> Result<ProfileCreated, ModelError> {
        // TODO(C-2b, W2-2): `create_profile` trả `Created { path, dir_id }`/`Existed { path }`.
        // Không có `dir_id` thì không ghi được `ProfileCreated` đúng ADR 0009 mục 4: dừng.
        Err(ModelError::Other(format!(
            "Bản agent này chưa tạo được hồ sơ cho tài khoản {name} (chưa đăng nhập lần nào). \
             Hãy đăng nhập tài khoản đó một lần trên máy mới rồi bắt đầu lại."
        )))
    }

    fn delete(&self, sid: &Sid, path: &str, _dir_id: &str) -> Result<(), ModelError> {
        // TODO(C-2b, W2-2): `delete_profile(sid, path, dir_id)` theo các bước ADR 0009 mục 4.
        Err(ModelError::Other(format!(
            "Bản agent này chưa xóa được hồ sơ {path} (tài khoản {}); journal giữ nguyên.",
            sid.0
        )))
    }
}
