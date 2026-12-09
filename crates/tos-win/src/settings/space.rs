//! Chỗ trống trên máy đích cho mục cài đặt có luồng (ADR 0010 mục 5): agent gọi
//! [`setting_space`] cho mỗi mục cài đặt có `streams` trước khi lập kế hoạch, đưa kết quả vào
//! `TargetMachine.setting_space`; `Err` → planner cộng `size` vào ổ hệ thống và cảnh báo.

use std::path::Path;

use tos_model::{Item, ItemKind, ModelError, SettingKind, Sid, UserProfile};

use crate::profile::{UserHive, known_folders, profile_dir, profiles_directory};

/// Các ổ và số byte mục `item` sẽ chiếm trên máy đích. `target_user`: SID đích của mục user
/// (`sid_map[owner]`), `None` với mục của máy. Mục không có luồng → rỗng.
pub fn setting_space(
    item: &Item,
    target_user: Option<&Sid>,
) -> Result<Vec<(char, u64)>, ModelError> {
    let ItemKind::Setting(s) = &item.kind else {
        return Ok(Vec::new());
    };
    if s.streams.is_empty() {
        return Ok(Vec::new());
    }
    match s.kind {
        SettingKind::Font => super::font::space(item, target_user),
        SettingKind::Personalization => super::personalization::space(item, target_user),
        SettingKind::Vpn => super::vpn::space(item, target_user),
        other => Err(ModelError::Other(format!(
            "chưa ước lượng được chỗ cho cài đặt loại {other:?}"
        ))),
    }
}

/// Chữ ổ (hoa) của đường dẫn tuyệt đối `C:\…` hoặc `\\?\C:\…`; UNC/khác → `None`.
pub(crate) fn drive_of(path: &Path) -> Option<char> {
    let s = path.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let b = s.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| char::from(b[0].to_ascii_uppercase()))
}

/// Ổ chứa `%WINDIR%` của máy đích.
pub(crate) fn windows_drive() -> Result<char, ModelError> {
    let dir = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .ok_or_else(|| ModelError::Other("không biết thư mục Windows".into()))?;
    drive_of(Path::new(&dir))
        .ok_or_else(|| ModelError::Other("thư mục Windows không nằm trên ổ có chữ".into()))
}

/// Thư mục đặc biệt `name` (tên trong `profile::known_folders`: "AppData", "LocalAppData"...)
/// của user đích `sid` trên máy này, theo `User Shell Folders` của hive (thư mục bị chuyển hướng
/// được tính đúng ổ). User chưa có hồ sơ (ADR 0009) → `None`: dùng [`new_profile_drive`].
pub(crate) fn user_folder(sid: &Sid, name: &str) -> Result<Option<String>, ModelError> {
    let Some(dir) = profile_dir(sid) else {
        return Ok(None);
    };
    let user = UserProfile {
        sid: sid.clone(),
        account: String::new(),
        profile_dir: dir,
        is_domain: false,
    };
    // Không đọc được hive → thư mục mặc định trong hồ sơ (cùng cách `list_profiles`).
    let hive = UserHive::open(&user).ok();
    Ok(known_folders(hive.as_ref(), &user)
        .into_iter()
        .find(|f| f.name == name)
        .map(|f| f.path))
}

/// Ổ của thư mục chứa hồ sơ mới (`GetProfilesDirectoryW`).
pub(crate) fn new_profile_drive() -> Result<char, ModelError> {
    let dir = profiles_directory()?;
    drive_of(&dir).ok_or_else(|| ModelError::Other("thư mục hồ sơ không nằm trên ổ có chữ".into()))
}

/// Ổ của thư mục `folder` của user đích; chưa có hồ sơ → ổ chứa hồ sơ mới.
pub(crate) fn user_folder_drive(sid: &Sid, folder: &str) -> Result<char, ModelError> {
    match user_folder(sid, folder)? {
        Some(path) => drive_of(Path::new(&path)).ok_or_else(|| {
            ModelError::Other(format!(
                "thư mục {folder} của user đích không nằm trên ổ có chữ"
            ))
        }),
        None => new_profile_drive(),
    }
}

/// Cộng các mục `(ổ, byte)` trùng ổ.
pub(crate) fn merge(parts: impl IntoIterator<Item = (char, u64)>) -> Vec<(char, u64)> {
    let mut out: Vec<(char, u64)> = Vec::new();
    for (d, n) in parts {
        match out.iter_mut().find(|(x, _)| *x == d) {
            Some((_, total)) => *total = total.saturating_add(n),
            None => out.push((d, n)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_drive_letters_and_merges() {
        assert_eq!(drive_of(Path::new(r"c:\Windows")), Some('C'));
        assert_eq!(drive_of(Path::new(r"\\?\D:\x")), Some('D'));
        assert_eq!(drive_of(Path::new(r"\\srv\share")), None);
        assert_eq!(merge([('C', 1), ('D', 2), ('C', 3)]), [('C', 4), ('D', 2)]);
        assert!(windows_drive().is_ok());
        assert!(new_profile_drive().is_ok());
    }

    /// Chỉ đọc: thư mục AppData của chính user chạy test.
    #[test]
    fn finds_current_users_folder_drive() {
        let me = Sid(crate::profile::current_user_sid().unwrap());
        let d = user_folder_drive(&me, "AppData").unwrap();
        let appdata = std::env::var("APPDATA").unwrap();
        assert_eq!(Some(d), drive_of(Path::new(&appdata)));
        // SID không có hồ sơ → ổ chứa hồ sơ mới.
        let none = Sid("S-1-5-21-1-2-3-999999".into());
        assert_eq!(
            user_folder_drive(&none, "AppData").unwrap(),
            new_profile_drive().unwrap()
        );
    }
}
