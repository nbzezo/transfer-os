//! P2-14: phát hiện thư mục đồng bộ đám mây (OneDrive, Google Drive, Dropbox).
//!
//! Không chép dữ liệu của chúng: loại khỏi lượt duyệt và nhắc người dùng đăng nhập trên máy
//! mới để tự đồng bộ. Chỉ đọc registry của user và file cấu hình, không chạy công cụ nào.

use std::fs;
use std::path::Path;

use serde_json::Value;
use tos_model::{LogicalPath, ManualTask, UserProfile};

use crate::profile::{UserHive, known_folders, to_logical};

const ONEDRIVE_ACCOUNTS: &str = r"Software\Microsoft\OneDrive\Accounts";
const DRIVEFS: &str = r"Software\Google\DriveFS";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloudProvider {
    OneDrive,
    OneDriveBusiness,
    GoogleDrive,
    Dropbox,
}

impl CloudProvider {
    /// Tên hiện cho người dùng.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::OneDrive => "OneDrive",
            Self::OneDriveBusiness => "OneDrive (cơ quan/trường học)",
            Self::GoogleDrive => "Google Drive",
            Self::Dropbox => "Dropbox",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CloudFolder {
    pub provider: CloudProvider,
    /// Thư mục thật trên máy nguồn; `None` = có cài nhưng không rõ thư mục (Google Drive).
    pub path: Option<String>,
    /// Đường dẫn logic của `path` (trong hồ sơ hoặc ổ cục bộ); `None` = UNC/ổ ảo không rõ.
    pub logical: Option<LogicalPath>,
    /// Email tài khoản nếu nhà cung cấp ghi ra (OneDrive).
    pub account: Option<String>,
}

impl CloudFolder {
    /// `path` nằm trong (hoặc chính là) thư mục đồng bộ này, ví dụ Documents đã chuyển vào
    /// OneDrive: không được duyệt gốc đó, vì mẫu loại trừ chỉ so với mục con của gốc duyệt.
    pub fn covers(&self, path: &LogicalPath) -> bool {
        let Some(own) = &self.logical else {
            return false;
        };
        let (rel, own_rel) = (path.rel.to_lowercase(), own.rel.to_lowercase());
        own.root == path.root
            && (own_rel.is_empty() || rel == own_rel || rel.starts_with(&format!(r"{own_rel}\")))
    }
}

/// Thư mục đồng bộ của `user`. `hive`: HKCU của user (`None` thì chỉ dò file cấu hình).
pub fn detect_cloud_folders(user: &UserProfile, hive: Option<&UserHive>) -> Vec<CloudFolder> {
    let local = known_folders(hive, user)
        .into_iter()
        .find(|f| f.name == "LocalAppData")
        .map(|f| f.path)
        .unwrap_or_else(|| format!(r"{}\AppData\Local", user.profile_dir));
    let accounts = hive
        .map(|h| h.subkeys(ONEDRIVE_ACCOUNTS))
        .unwrap_or_default();
    detect(
        user,
        &accounts,
        &|key, value| hive.and_then(|h| h.get_string(key, value)),
        Path::new(&local),
    )
}

/// `accounts`: tên khóa con dưới `ONEDRIVE_ACCOUNTS` (`Personal`, `Business1`...);
/// `reg(khóa con HKCU, tên value)`. Tách khỏi `UserHive` để test không cần registry thật.
fn detect(
    user: &UserProfile,
    accounts: &[String],
    reg: &dyn Fn(&str, &str) -> Option<String>,
    local_appdata: &Path,
) -> Vec<CloudFolder> {
    let folder = |provider, path: Option<String>, account| CloudFolder {
        provider,
        logical: path.as_deref().and_then(|p| to_logical(p, user)),
        path,
        account,
    };
    let mut out = Vec::new();

    for account in accounts {
        let provider = if account.eq_ignore_ascii_case("Personal") {
            CloudProvider::OneDrive
        } else if account.to_ascii_lowercase().starts_with("business") {
            CloudProvider::OneDriveBusiness
        } else {
            continue;
        };
        let key = format!(r"{ONEDRIVE_ACCOUNTS}\{account}");
        let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        if let Some(path) = non_empty(reg(&key, "UserFolder")) {
            out.push(folder(
                provider,
                Some(path),
                non_empty(reg(&key, "UserEmail")),
            ));
        }
    }

    // Google Drive for desktop (DriveFS): ổ ảo theo `PerAccountPreferences`, chế độ "phản chiếu"
    // mặc định ở `%USERPROFILE%\My Drive`. Email chỉ có trong CSDL của DriveFS nên không đọc.
    let prefs = reg(DRIVEFS, "PerAccountPreferences");
    if prefs.is_some() || local_appdata.join(r"Google\DriveFS").is_dir() {
        let mut paths = prefs.as_deref().map(drivefs_mounts).unwrap_or_default();
        let mirror = Path::new(&user.profile_dir).join("My Drive");
        if mirror.is_dir() {
            paths.push(mirror.display().to_string());
        }
        if paths.is_empty() {
            out.push(folder(CloudProvider::GoogleDrive, None, None));
        }
        out.extend(
            paths
                .into_iter()
                .map(|p| folder(CloudProvider::GoogleDrive, Some(p), None)),
        );
    }

    // Dropbox: `info.json` có `{"personal": {"path": ...}, "business": {"path": ...}}`, không có email.
    if let Ok(text) = fs::read_to_string(local_appdata.join(r"Dropbox\info.json")) {
        out.extend(
            dropbox_paths(&text)
                .into_iter()
                .map(|p| folder(CloudProvider::Dropbox, Some(p), None)),
        );
    }
    out
}

/// Đường dẫn trong `info.json` của Dropbox; JSON hỏng → rỗng.
fn dropbox_paths(json: &str) -> Vec<String> {
    let Ok(Value::Object(accounts)) = serde_json::from_str::<Value>(json) else {
        return Vec::new();
    };
    accounts
        .values()
        .filter_map(|a| a.get("path")?.as_str())
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// Mọi `mount_point_path` trong JSON `PerAccountPreferences` của DriveFS; chữ ổ `G` → `G:\`.
fn drivefs_mounts(json: &str) -> Vec<String> {
    fn find(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, v) in map {
                    match (k.as_str(), v.as_str()) {
                        ("mount_point_path", Some(p)) if !p.is_empty() => {
                            out.push(match p.as_bytes() {
                                [c] if c.is_ascii_alphabetic() => {
                                    format!(r"{}:\", p.to_ascii_uppercase())
                                }
                                _ => p.to_string(),
                            })
                        }
                        _ => find(v, out),
                    }
                }
            }
            Value::Array(list) => list.iter().for_each(|v| find(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_str::<Value>(json) {
        find(&v, &mut out);
    }
    out
}

/// Mẫu cho `Exclusions::new`: đường dẫn logic tương đối với gốc của thư mục đồng bộ (gốc hồ sơ
/// hoặc gốc ổ). Mẫu chỉ khớp mục con của gốc duyệt; gốc nằm trong thư mục đồng bộ thì dùng
/// `CloudFolder::covers` để bỏ cả gốc.
pub fn exclusion_patterns(folders: &[CloudFolder]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for rel in folders
        .iter()
        .filter_map(|f| f.logical.as_ref())
        .map(|l| l.rel.clone())
        .filter(|r| !r.is_empty())
    {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&rel)) {
            out.push(rel);
        }
    }
    out
}

/// Một lời nhắc cho mỗi (nhà cung cấp, tài khoản). Chỉ nêu email đã thấy, không nêu đường dẫn.
pub fn manual_tasks(folders: &[CloudFolder]) -> Vec<ManualTask> {
    let mut seen: Vec<(CloudProvider, Option<&str>)> = Vec::new();
    let mut out = Vec::new();
    for f in folders {
        let key = (f.provider, f.account.as_deref());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let name = f.provider.display_name();
        let who = match &f.account {
            Some(email) => email.clone(),
            None => "tài khoản đã dùng trên máy cũ".to_string(),
        };
        out.push(ManualTask {
            title: format!("Đăng nhập {name}"),
            detail: format!(
                "Đăng nhập {name} bằng {who} trên máy mới; dữ liệu sẽ tự đồng bộ, không chép qua gói."
            ),
            app: None,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::walk::Exclusions;
    use tos_model::{PathRoot, Sid};

    fn user(dir: &str) -> UserProfile {
        UserProfile {
            sid: Sid("S-1-5-21-1-2-3-1001".into()),
            account: r"PC\test".into(),
            profile_dir: dir.into(),
            is_domain: false,
        }
    }

    #[test]
    fn parses_dropbox_and_drivefs_json() {
        let info = r#"{"personal": {"path": "C:\\Users\\test\\Dropbox", "host": 1, "is_team": false},
                       "business": {"path": "D:\\Dropbox (Cty)", "is_team": true}}"#;
        let mut got = dropbox_paths(info);
        got.sort();
        assert_eq!(got, [r"C:\Users\test\Dropbox", r"D:\Dropbox (Cty)"]);
        assert!(dropbox_paths("not json").is_empty());
        let prefs = r#"{"per_account_preferences":[{"key":"1","value":{"mount_point_path":"g"}},
                        {"key":"2","value":{"mount_point_path":"E:\\Drive"}}]}"#;
        assert_eq!(drivefs_mounts(prefs), [r"G:\", r"E:\Drive"]);
    }

    #[test]
    fn detects_folders_and_builds_exclusions_and_tasks() {
        let tmp = TempDir::new("tos-test-cloud").unwrap();
        let profile = tmp.0.display().to_string();
        let local = tmp.0.join(r"AppData\Local");
        fs::create_dir_all(local.join("Dropbox")).unwrap();
        fs::create_dir_all(local.join(r"Google\DriveFS")).unwrap();
        fs::create_dir_all(tmp.0.join("My Drive")).unwrap();
        let dropbox = tmp.0.join("Dropbox").display().to_string();
        fs::write(
            local.join(r"Dropbox\info.json"),
            serde_json::json!({ "personal": { "path": dropbox } }).to_string(),
        )
        .unwrap();
        let od = format!(r"{profile}\OneDrive");
        let odb = format!(r"{profile}\OneDrive - Cty");
        let reg = |key: &str, value: &str| -> Option<String> {
            let key = key.strip_prefix(ONEDRIVE_ACCOUNTS)?;
            match (key, value) {
                (r"\Personal", "UserFolder") => Some(od.clone()),
                (r"\Personal", "UserEmail") => Some("test@example.invalid".into()),
                // Quá Business9: trước đây dò tên cố định nên bỏ sót.
                (r"\Business12", "UserFolder") => Some(odb.clone()),
                (r"\Business12", "UserEmail") => Some(String::new()),
                _ => None,
            }
        };
        let u = user(&profile);

        let accounts = ["Personal", "Business1", "Business12", "Other"].map(String::from);
        let found = detect(&u, &accounts, &reg, &local);

        let summary: Vec<_> = found
            .iter()
            .map(|f| (f.provider, f.logical.as_ref().map(|l| l.rel.as_str())))
            .collect();
        assert_eq!(
            summary,
            [
                (CloudProvider::OneDrive, Some("OneDrive")),
                (CloudProvider::OneDriveBusiness, Some("OneDrive - Cty")),
                (CloudProvider::GoogleDrive, Some("My Drive")),
                (CloudProvider::Dropbox, Some("Dropbox")),
            ]
        );
        assert_eq!(found[0].account.as_deref(), Some("test@example.invalid"));
        assert_eq!(found[1].account, None);

        let patterns = exclusion_patterns(&found);
        assert_eq!(
            patterns,
            ["OneDrive", "OneDrive - Cty", "My Drive", "Dropbox"]
        );
        let ex = Exclusions::new(&patterns);
        assert!(ex.matches("onedrive") && ex.matches("Dropbox"));
        assert!(!ex.matches(r"Documents\OneDrive") && !ex.matches("OneDrive2"));

        let docs_in_onedrive =
            LogicalPath::new(PathRoot::Profile(u.sid.clone()), r"OneDrive\Documents").unwrap();
        assert!(found[0].covers(&docs_in_onedrive));
        assert!(!found[3].covers(&docs_in_onedrive));

        let tasks = manual_tasks(&found);
        assert_eq!(tasks.len(), 4);
        assert_eq!(tasks[0].title, "Đăng nhập OneDrive");
        assert_eq!(
            tasks[0].detail,
            "Đăng nhập OneDrive bằng test@example.invalid trên máy mới; dữ liệu sẽ tự đồng bộ, \
             không chép qua gói."
        );
        assert!(tasks[3].detail.contains("tài khoản đã dùng trên máy cũ"));
        // Không lộ đường dẫn/tên user trong lời nhắc.
        assert!(tasks.iter().all(|t| !t.detail.contains(&profile)));
    }

    #[test]
    fn google_drive_without_known_path_still_reminds() {
        let tmp = TempDir::new("tos-test-cloud-g").unwrap();
        let local = tmp.0.join(r"AppData\Local");
        fs::create_dir_all(local.join(r"Google\DriveFS")).unwrap();
        let found = detect(
            &user(&tmp.0.display().to_string()),
            &[],
            &|_, _| None,
            &local,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].provider, CloudProvider::GoogleDrive);
        assert!(exclusion_patterns(&found).is_empty());
        assert_eq!(manual_tasks(&found)[0].title, "Đăng nhập Google Drive");
    }

    #[test]
    fn nothing_installed_finds_nothing() {
        let tmp = TempDir::new("tos-test-cloud-none").unwrap();
        let u = user(&tmp.0.display().to_string());
        assert!(detect_cloud_folders(&u, None).is_empty());
    }
}
