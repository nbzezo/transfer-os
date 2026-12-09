//! Quy tắc ứng dụng (`rules/apps/*.json`): kiểu `AppRule`, kiểm hợp lệ, đọc thư mục. P4-3 mở rộng engine
//! (giải biến đường dẫn theo user, việc trước/sau, ghi chú bản quyền) ở đây.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::winget::is_winget_id;

/// Biến được phép ở đầu đường dẫn trong quy tắc. Máy nguồn tự giải theo hồ sơ của từng user.
pub const PATH_VARS: [&str; 6] = [
    "%USERPROFILE%",
    "%APPDATA%",
    "%LOCALAPPDATA%",
    "%PROGRAMDATA%",
    "%PROGRAMFILES%",
    "%PROGRAMFILES(X86)%",
];

/// Một quy tắc: app này có những thư mục, khóa registry nào cần mang sang.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AppRule {
    pub name: String,
    /// Nhóm (tiếng Anh, GUI dịch khi hiển thị), ví dụ "Browser".
    pub category: String,
    /// Mẫu `*` khớp `DisplayName` trong khóa Uninstall, không phân biệt hoa thường.
    #[serde(default)]
    pub display_match: Vec<String>,
    /// Không gắn với app đã cài (ví dụ khóa SSH): luôn đề xuất nếu thư mục tồn tại.
    #[serde(default)]
    pub always: bool,
    #[serde(default)]
    pub winget_id: Option<String>,
    /// Thư mục/file, bắt đầu bằng một biến trong `PATH_VARS`; kết thúc bằng `\` là thư mục.
    #[serde(default)]
    pub files: Vec<String>,
    /// Khóa registry, bắt đầu bằng `HKCU\` hoặc `HKLM\`. `*` là tên khóa thật (ví dụ `Classes\*`), không phải ký tự đại diện.
    #[serde(default)]
    pub registry: Vec<String>,
    /// Chứa bí mật (khóa riêng, token): mặc định không tích, hỏi người dùng.
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Nguồn của quy tắc, ví dụ "win11migrator@<commit>" hoặc "tos".
    pub source: String,
}

impl AppRule {
    /// Kiểm một quy tắc; trả lý do sai đầu tiên.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.category.trim().is_empty() {
            return Err("thiếu name hoặc category".into());
        }
        if !self.always && self.display_match.iter().all(|m| m.trim().is_empty()) {
            return Err("cần display_match hoặc always".into());
        }
        if self.files.is_empty() && self.registry.is_empty() {
            return Err("không có files lẫn registry".into());
        }
        for f in &self.files {
            let Some(rest) = PATH_VARS.iter().find_map(|v| f.strip_prefix(v)) else {
                return Err(format!("đường dẫn phải bắt đầu bằng biến cho phép: {f}"));
            };
            if !(rest.is_empty() || rest.starts_with('\\'))
                || rest.split('\\').any(|p| p == "..")
                || rest.contains(['/', ':', '*', '?'])
            {
                return Err(format!("đường dẫn không hợp lệ: {f}"));
            }
        }
        for r in &self.registry {
            let ok = (r.starts_with(r"HKCU\") || r.starts_with(r"HKLM\"))
                && r.len() > 5
                && !r.contains('/')
                && !r.ends_with('\\');
            if !ok {
                return Err(format!("khóa registry không hợp lệ: {r}"));
            }
        }
        if let Some(id) = &self.winget_id
            && !is_winget_id(id)
        {
            return Err(format!("winget_id không hợp lệ: {id}"));
        }
        Ok(())
    }
}

/// Tên file của quy tắc: chữ thường, chữ số, `-`.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

/// Đọc và kiểm mọi quy tắc trong thư mục `rules/apps`.
pub fn load_rules(dir: &Path) -> Result<Vec<AppRule>, String> {
    let mut rules = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let at = |e: String| format!("{}: {e}", path.display());
        let text = std::fs::read_to_string(&path).map_err(|e| at(e.to_string()))?;
        let rule: AppRule = serde_json::from_str(&text).map_err(|e| at(e.to_string()))?;
        rule.validate().map_err(at)?;
        let want = format!("{}.json", slug(&rule.name));
        if path.file_name().and_then(|n| n.to_str()) != Some(want.as_str()) {
            return Err(at(format!("tên file phải là {want}")));
        }
        rules.push(rule);
    }
    rules.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> AppRule {
        AppRule {
            name: "Zalo".into(),
            category: "Communication".into(),
            display_match: vec!["Zalo*".into()],
            always: false,
            winget_id: Some("VNG.ZaloPC".into()),
            files: vec![r"%APPDATA%\ZaloPC\".into()],
            registry: vec![r"HKCU\Software\Zalo".into()],
            sensitive: false,
            notes: vec![],
            source: "tos".into(),
        }
    }

    #[test]
    fn slug_names() {
        assert_eq!(slug("Visual Studio Code"), "visual-studio-code");
        assert_eq!(slug("Notepad++ (x64)"), "notepad-x64");
        assert_eq!(slug("7-Zip Settings"), "7-zip-settings");
    }

    #[test]
    fn validate_catches_bad_rules() {
        rule().validate().unwrap();
        let bad: [fn(&mut AppRule); 7] = [
            |r| r.files = vec![r"C:\Users\x\AppData".into()],
            |r| r.files = vec![r"%APPDATA%\..\..\Windows".into()],
            |r| r.files = vec![r"%APPDATA%x".into()],
            |r| r.registry = vec![r"HKCU:\Software\X".into()],
            |r| r.display_match = vec![],
            |r| r.winget_id = Some("not an id".into()),
            |r| {
                r.files.clear();
                r.registry.clear()
            },
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut r = rule();
            f(&mut r);
            assert!(r.validate().is_err(), "case {i}");
        }
    }
}
