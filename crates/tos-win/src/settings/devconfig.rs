//! P2-12: cấu hình công cụ lập trình trong hồ sơ (`.ssh`, `.gitconfig`...).
//!
//! Ra mục file/thư mục thường, không cần applier riêng: `FileApplier` của tos-core áp chúng,
//! giữ ACL và đổi SID (quan trọng với `.ssh`: OpenSSH từ chối khóa mà người khác đọc được).

use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::Path;

use tos_model::{
    Collected, Collector, ItemKind, LogicalPath, ModelError, PathRoot, RunContext, Sid, UserProfile,
};

use crate::Ctx;
use crate::walk::{CLOUD_ATTRS, DEFAULT_EXCLUDES, Exclusions, REPARSE, walk};

/// Đường dẫn tương đối trong hồ sơ; thư mục thì lấy cả cây con.
///
/// - Bỏ `.git-credentials`: token Git ở dạng chữ rõ; đăng nhập lại trên máy mới an toàn hơn.
/// - Chép cả thư mục `.aws` (kể cả `credentials`), `.npmrc`, `.docker\config.json` dù có thể
///   chứa token: người dùng chủ động chuyển máy của chính mình, thiếu chúng thì công cụ hỏng
///   âm thầm; ACL gốc được giữ nên trên máy mới vẫn chỉ chủ hồ sơ đọc được.
pub const DEV_CONFIG_PATHS: &[&str] = &[
    ".ssh",
    ".gitconfig",
    r".config\git",
    ".npmrc",
    ".yarnrc",
    ".condarc",
    ".pip",
    // Vị trí pip cũ trên Windows (`%USERPROFILE%\pip\pip.ini`) và vị trí hiện tại.
    "pip",
    r"AppData\Roaming\pip",
    ".aws",
    r".kube\config",
    r".docker\config.json",
    ".wslconfig",
    ".vimrc",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".editorconfig",
    ".ideavimrc",
];

pub struct DevConfigCollector;

impl Collector for DevConfigCollector {
    fn name(&self) -> &'static str {
        "dev_config"
    }

    fn context(&self) -> RunContext {
        RunContext::User
    }

    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        let mut out = Vec::new();
        for user in users {
            out.extend(
                collect_user(Path::new(&user.profile_dir), &user.sid)?
                    .into_iter()
                    .map(|kind| Collected {
                        owner: Some(user.sid.clone()),
                        kind,
                    }),
            );
        }
        Ok(out)
    }
}

/// Mục của `DEV_CONFIG_PATHS` có thật trong `profile_dir`. Metadata đọc bằng `walk` trên thư
/// mục cha, loại mọi mục anh em không thuộc danh sách (`Exclusions` chỉ loại trừ được).
fn collect_user(profile_dir: &Path, sid: &Sid) -> Result<Vec<ItemKind>, ModelError> {
    // Gom theo thư mục cha: mỗi thư mục cha duyệt một lần.
    let mut by_parent: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for rel in DEV_CONFIG_PATHS {
        let (parent, name) = rel.rsplit_once('\\').unwrap_or(("", rel));
        by_parent.entry(parent).or_default().push(name);
    }
    let mut items = Vec::new();
    for (parent, names) in by_parent {
        let dir = if parent.is_empty() {
            profile_dir.to_path_buf()
        } else {
            profile_dir.join(parent)
        };
        // Thiếu, là liên kết hoặc thư mục đám mây: bỏ qua (walk từ chối gốc như vậy).
        match fs::symlink_metadata(&dir) {
            Ok(md) if md.is_dir() && md.file_attributes() & (REPARSE | CLOUD_ATTRS) == 0 => {}
            _ => continue,
        }
        let rel_of = |name: &str| {
            if parent.is_empty() {
                name.to_string()
            } else {
                format!(r"{parent}\{name}")
            }
        };
        let wanted: Vec<String> = names.iter().map(|n| rel_of(n).to_lowercase()).collect();
        let siblings: Vec<String> = fs::read_dir(&dir)
            .ctx(format!("đọc {}", dir.display()))?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .map(|n| rel_of(&n))
            .filter(|r| !wanted.contains(&r.to_lowercase()))
            .collect();
        let excludes = Exclusions::new(
            DEFAULT_EXCLUDES
                .iter()
                .map(|s| s.to_string())
                .chain(siblings),
        );
        let root = LogicalPath::new(PathRoot::Profile(sid.clone()), parent)?;
        // Lọc lại: mục anh em mới tạo giữa lúc liệt kê và lúc duyệt không lọt vào.
        items.extend(walk(&dir, &root, &excludes)?.items.into_iter().filter(|k| {
            let rel = match k {
                ItemKind::File(f) => &f.path.rel,
                ItemKind::Directory(d) => &d.path.rel,
                _ => return false,
            }
            .to_lowercase();
            wanted
                .iter()
                .any(|t| rel == *t || rel.starts_with(&format!(r"{t}\")))
        }));
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;

    #[test]
    fn collects_only_listed_dev_config() {
        let tmp = TempDir::new("tos-test-devconfig").unwrap();
        let p = &tmp.0;
        for d in [
            ".ssh",
            r".config\git",
            r".config\other",
            r".kube\cache",
            r"AppData\Roaming\pip",
            r"AppData\Roaming\Other",
        ] {
            fs::create_dir_all(p.join(d)).unwrap();
        }
        for (f, body) in [
            (r".ssh\id_ed25519", "FAKE TEST KEY - not a real private key"),
            (r".ssh\known_hosts", "example.invalid ssh-ed25519 FAKE"),
            (".gitconfig", "[user]\n\tname = Test\n"),
            (".git-credentials", "https://user:FAKE@example.invalid"),
            ("notes.txt", "x"),
            (r".config\git\ignore", "*.tmp"),
            (r".config\other\x", "x"),
            (r".kube\config", "apiVersion: v1"),
            (r".kube\cache\z", "z"),
            (r"AppData\Roaming\pip\pip.ini", "[global]"),
            (r"AppData\Roaming\Other\y", "y"),
        ] {
            fs::write(p.join(f), body).unwrap();
        }
        let sid = Sid("S-1-5-21-1-2-3-1001".into());
        let user = UserProfile {
            sid: sid.clone(),
            account: r"PC\test".into(),
            profile_dir: p.display().to_string(),
            is_domain: false,
        };

        let got = DevConfigCollector.collect(&[user]).unwrap();

        let mut rels: Vec<&str> = got
            .iter()
            .map(|c| {
                assert_eq!(c.owner, Some(sid.clone()));
                let path = match &c.kind {
                    ItemKind::File(f) => &f.path,
                    ItemKind::Directory(d) => &d.path,
                    other => panic!("{other:?}"),
                };
                assert_eq!(path.root, PathRoot::Profile(sid.clone()));
                path.rel.as_str()
            })
            .collect();
        rels.sort();
        assert_eq!(
            rels,
            [
                r".config\git",
                r".config\git\ignore",
                ".gitconfig",
                r".kube\config",
                ".ssh",
                r".ssh\id_ed25519",
                r".ssh\known_hosts",
                r"AppData\Roaming\pip",
                r"AppData\Roaming\pip\pip.ini",
            ]
        );
        // ACL của `.ssh` đi kèm để applier giữ quyền riêng tư.
        let ssh = got.iter().find_map(|c| match &c.kind {
            ItemKind::Directory(d) if d.path.rel == ".ssh" => Some(d),
            _ => None,
        });
        assert!(ssh.unwrap().sddl.as_deref().unwrap().starts_with("O:"));
        assert_eq!(DevConfigCollector.name(), "dev_config");
    }

    #[test]
    fn missing_profile_yields_nothing() {
        let tmp = TempDir::new("tos-test-devconfig-empty").unwrap();
        let got = collect_user(&tmp.0.join("none"), &Sid("S-1-5-21-1".into())).unwrap();
        assert!(got.is_empty());
    }
}
