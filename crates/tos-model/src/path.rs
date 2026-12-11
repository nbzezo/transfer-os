use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{ModelError, Sid};

/// Gốc của một đường dẫn logic. Máy đích tự quyết gốc này nằm ở đâu
/// (ví dụ hồ sơ `olduser` trên máy cũ → `C:\Users\newuser` trên máy mới).
#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PathRoot {
    /// Thư mục hồ sơ của user có SID này (`C:\Users\<tên>`).
    Profile(Sid),
    ProgramFiles,
    ProgramFilesX86,
    ProgramData,
    /// Ổ dữ liệu khác, ví dụ `D`. Chỉ chữ cái A–Z.
    Drive(char),
}

/// Đường dẫn không phụ thuộc máy: gốc + đường dẫn tương đối, phân cách bằng `\`.
#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
pub struct LogicalPath {
    pub root: PathRoot,
    /// Tương đối với gốc, không có `\` ở đầu; rỗng = chính thư mục gốc.
    pub rel: String,
}

impl LogicalPath {
    pub fn new(root: PathRoot, rel: impl Into<String>) -> Result<Self, ModelError> {
        let path = Self {
            root,
            rel: rel.into(),
        };
        path.validate()?;
        Ok(path)
    }

    /// Manifest đến từ máy khác hoặc qua mạng: phải kiểm tra trước khi dùng để ghi file,
    /// nếu không một gói độc có thể ghi ra ngoài thư mục gốc (`..\..\Windows`).
    /// Chặn cả các tên Windows tự đổi nghĩa: dấu chấm/cách ở cuối, tên thiết bị (`CON`, `NUL.txt`...).
    pub fn validate(&self) -> Result<(), ModelError> {
        let bad = |why: &str| Err(ModelError::InvalidPath(format!("{}: {why}", self.rel)));
        if let PathRoot::Drive(c) = self.root
            && !c.is_ascii_alphabetic()
        {
            return bad("ổ đĩa không hợp lệ");
        }
        if self.rel.is_empty() {
            return Ok(());
        }
        if self
            .rel
            .chars()
            .any(|c| c < ' ' || matches!(c, '/' | ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return bad("chứa ký tự cấm");
        }
        for part in self.rel.split('\\') {
            if part.is_empty() || part == "." || part == ".." {
                return bad("thành phần đường dẫn không hợp lệ");
            }
            if part.ends_with(['.', ' ']) {
                return bad("tên kết thúc bằng dấu chấm hoặc dấu cách");
            }
            let stem = part.split('.').next().unwrap_or(part).to_ascii_uppercase();
            let is_device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || (stem.len() == 4
                    && (stem.starts_with("COM") || stem.starts_with("LPT"))
                    && stem.as_bytes()[3].is_ascii_digit());
            if is_device {
                return bad("tên thiết bị của Windows");
            }
        }
        Ok(())
    }

    /// Ghép với thư mục gốc thật trên máy đang chạy.
    ///
    /// Chỉ kiểm chữ. Bên ghi (applier) vẫn phải mở từng cấp thư mục bằng handle
    /// với `FILE_FLAG_OPEN_REPARSE_POINT` và không đi theo junction/symlink sẵn có trên máy đích,
    /// để một junction không đưa file ra ngoài gốc.
    pub fn resolve(&self, root_dir: &str) -> Result<PathBuf, ModelError> {
        self.validate()?;
        let mut path = PathBuf::from(root_dir);
        if !self.rel.is_empty() {
            path.extend(self.rel.split('\\'));
        }
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> PathRoot {
        PathRoot::Profile(Sid("S-1-5-21-1-2-3-1001".into()))
    }

    #[test]
    fn resolves_under_root() {
        // Kết quả mong đợi dựng bằng `join` theo từng thành phần, không viết sẵn chuỗi có `\`,
        // để test chạy được cả trên Linux (ở đó `\` không phải dấu phân cách của `PathBuf`).
        let base = r"C:\Users\newuser";
        let p = LogicalPath::new(profile(), r"Documents\Báo cáo\a.txt").unwrap();
        assert_eq!(
            p.resolve(base).unwrap(),
            PathBuf::from(base)
                .join("Documents")
                .join("Báo cáo")
                .join("a.txt")
        );
        let root = LogicalPath::new(profile(), "").unwrap();
        assert_eq!(root.resolve(base).unwrap(), PathBuf::from(base));
    }

    #[test]
    fn rejects_escape_from_root() {
        for rel in [
            r"..\Windows",
            r"a\..\..\b",
            r"\abs",
            r"C:\x",
            "a/b",
            r"a\\b",
            r"a\.\b",
            "a\0b",
            r"a\b.",
            r"a\b ",
            "CON",
            r"x\nul.txt",
            r"x\COM1",
            "a?b",
        ] {
            assert!(LogicalPath::new(profile(), rel).is_err(), "{rel}");
        }
        assert!(LogicalPath::new(PathRoot::Drive('1'), "a").is_err());
        for ok in [r"console\a.txt", r"COM10", "a.b.c", r"Báo cáo\x .txt"] {
            assert!(LogicalPath::new(profile(), ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn deserialized_bad_path_is_caught_on_resolve() {
        let json = r#"{"root":{"kind":"program_data"},"rel":"..\\..\\Windows"}"#;
        let p: LogicalPath = serde_json::from_str(json).unwrap();
        assert!(p.resolve(r"C:\ProgramData").is_err());
    }
}
