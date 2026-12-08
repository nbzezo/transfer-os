//! Quét ứng dụng, phân loại Xanh/Vàng/Đỏ, engine quy tắc, cài winget, chép nguyên khối. Làn A.
//!
//! Quy tắc ứng dụng nằm ở `rules/apps/*.json` (mỗi app một file), xem `rules/README.md`.

use std::path::Path;

use serde::{Deserialize, Serialize};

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

/// Mã winget dạng `Hãng.Tên` (có thể nhiều đoạn), không khoảng trắng.
pub fn is_winget_id(id: &str) -> bool {
    id.contains('.')
        && !id.starts_with('.')
        && !id.ends_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))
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

    /// Mọi file trong `rules/` của repo phải đọc được và hợp lệ.
    #[test]
    fn repo_rules_are_valid() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let rules = load_rules(&root.join("apps")).unwrap();
        assert!(rules.len() >= 100, "chỉ có {} quy tắc", rules.len());
        // Chép các file này của Chromium sang máy mới làm trình duyệt mất đăng nhập.
        for r in &rules {
            for f in &r.files {
                let bound = [r"\Login Data", r"\Local State", r"\Cookies", r"\Web Data"];
                assert!(!bound.iter().any(|b| f.ends_with(b)), "{}: {f}", r.name);
            }
        }

        let map: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&std::fs::read_to_string(root.join("winget-map.json")).unwrap())
                .unwrap();
        for (name, id) in &map {
            assert!(!name.is_empty() && is_winget_id(id), "{name} -> {id}");
        }

        let excluded: Vec<String> =
            serde_json::from_str(&std::fs::read_to_string(root.join("excluded.json")).unwrap())
                .unwrap();
        assert!(excluded.iter().all(|p| !p.trim().is_empty()));
    }
}
