//! Kiểm bản ghi ứng dụng trong manifest (ADR 0013 mục 1, ADR 0014 mục 10).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    AppBlock, AppStrategy, InstallScope, InstallTree, ItemId, ItemKind, LogicalPath,
    MAX_APP_NOTE_CHARS, MAX_APP_NOTES, MAX_APP_RULE_CHARS, MAX_APP_RUNTIMES, Manifest, ModelError,
    Tier, WINGET_CONFIDENT, WingetHow,
};

/// Bản đầu tiên của manifest được mang 4 `SettingKind` tầng B và trường tầng B của `AppRecord` (ADR 0014 mục 10).
const TIER_B_SCHEMA: u32 = 3;

impl Manifest {
    /// Kiểm `apps` theo ADR 0013 mục 1. `tos_package::validate` gọi hàm này ở cả hai đầu.
    /// Gói tạo trước ADR 0013 (thiếu mọi trường mới) luôn qua. Phần tầng B (ADR 0014 mục 10): xem `check_tier_b`.
    pub fn check_apps(&self) -> Result<(), ModelError> {
        let bad = |why: String| Err(ModelError::InvalidPackage(why));
        self.check_tier_b()?;
        let users: BTreeSet<_> = self.users.iter().map(|u| &u.sid).collect();
        let mut ids = BTreeSet::new();
        for a in &self.apps {
            let n = a.id.0;
            if !ids.insert(a.id) {
                return bad(format!("ứng dụng số {n} trùng"));
            }
            let comps: BTreeSet<_> = a.components.iter().collect();
            if !a.guessed.iter().all(|i| comps.contains(i)) {
                return bad(format!("ứng dụng số {n}: mục đoán không thuộc thành phần"));
            }
            if !a.sensitive.iter().all(|i| comps.contains(i)) {
                return bad(format!(
                    "ứng dụng số {n}: mục nhạy cảm không thuộc thành phần"
                ));
            }
            if let Some(m) = a.winget_match {
                if a.winget_id.is_none() {
                    return bad(format!(
                        "ứng dụng số {n}: có cách tìm mã winget mà không có mã"
                    ));
                }
                if m.confidence > 100 {
                    return bad(format!("ứng dụng số {n}: độ tin cậy winget quá 100"));
                }
                if m.how == WingetHow::Fuzzy && m.confidence >= WINGET_CONFIDENT {
                    return bad(format!(
                        "ứng dụng số {n}: tìm mờ không được đạt ngưỡng tin cậy"
                    ));
                }
            }
            if a.tier != Tier::Red
                && a.blocks.iter().any(|b| {
                    matches!(
                        b,
                        AppBlock::Driver | AppBlock::Antivirus | AppBlock::MachineLicense
                    )
                })
            {
                return bad(format!("ứng dụng số {n}: lý do chặn đòi mức đỏ"));
            }
            if let Some(InstallScope::User(sid)) = &a.scope
                && !users.contains(sid)
            {
                return bad(format!("ứng dụng số {n}: user cài không có trong gói"));
            }
            if a.notes.len() > MAX_APP_NOTES
                || a.notes
                    .iter()
                    .any(|s| s.chars().count() > MAX_APP_NOTE_CHARS)
            {
                return bad(format!("ứng dụng số {n}: ghi chú quá dài"));
            }
            if a.rule
                .as_ref()
                .is_some_and(|r| r.chars().count() > MAX_APP_RULE_CHARS)
            {
                return bad(format!("ứng dụng số {n}: tên quy tắc quá dài"));
            }
        }
        Ok(())
    }

    /// Kiểm phần tầng B (ADR 0014 mục 10). Payload của 4 loại cài đặt mới không kiểm ở đây (applier tự kiểm).
    fn check_tier_b(&self) -> Result<(), ModelError> {
        let bad = |why: String| Err(ModelError::InvalidPackage(why));
        let items: BTreeMap<ItemId, &ItemKind> =
            self.items.iter().map(|i| (i.id, &i.kind)).collect();
        if self.schema_version < TIER_B_SCHEMA {
            if self
                .items
                .iter()
                .any(|i| matches!(&i.kind, ItemKind::Setting(s) if s.kind.is_tier_b()))
            {
                return bad("gói bản cũ có cài đặt của ứng dụng chép nguyên khối".into());
            }
            if self.apps.iter().any(|a| {
                !a.runtimes.is_empty()
                    || a.main_exe.is_some()
                    || a.install_tree != InstallTree::default()
            }) {
                return bad("gói bản cũ có trường của ứng dụng chép nguyên khối".into());
            }
        }
        // Số app có mục trong `components`, theo mục.
        let mut owners: BTreeMap<ItemId, usize> = BTreeMap::new();
        for a in &self.apps {
            let comps: BTreeSet<_> = a.components.iter().collect();
            for id in comps {
                *owners.entry(*id).or_default() += 1;
            }
        }
        let owned_once = |id: &ItemId| owners.get(id) == Some(&1);
        for item in &self.items {
            if let ItemKind::Setting(s) = &item.kind
                && s.kind.is_tier_b()
                && !owned_once(&item.id)
            {
                return bad(format!(
                    "mục số {}: thành phần thực thi phải thuộc đúng một ứng dụng",
                    item.id.0
                ));
            }
        }
        for a in &self.apps {
            let n = a.id.0;
            if a.runtimes.len() > MAX_APP_RUNTIMES {
                return bad(format!("ứng dụng số {n}: quá nhiều runtime"));
            }
            let mut seen = BTreeSet::new();
            for r in &a.runtimes {
                if !is_winget_id(r) {
                    return bad(format!("ứng dụng số {n}: mã runtime không hợp lệ"));
                }
                if !seen.insert(r.to_lowercase()) {
                    return bad(format!("ứng dụng số {n}: runtime trùng"));
                }
            }
            if a.strategy == AppStrategy::CopyWhole && !a.blocks.is_empty() {
                return bad(format!(
                    "ứng dụng số {n}: có lý do chặn mà vẫn chép nguyên khối"
                ));
            }
            let dir = a.install_dir.as_ref();
            if let Some(exe) = &a.main_exe {
                let in_comps = a
                    .components
                    .iter()
                    .any(|id| matches!(items.get(id), Some(ItemKind::File(f)) if f.path == *exe));
                if exe.validate().is_err() || !dir.is_some_and(|d| is_under(exe, d)) || !in_comps {
                    return bad(format!(
                        "ứng dụng số {n}: exe chính không phải tệp của ứng dụng trong thư mục cài"
                    ));
                }
            }
            if let Some(d) = dir {
                let (mut files, mut dirs) = (0u64, 0u64);
                for kind in items.values() {
                    match kind {
                        ItemKind::File(f) if is_under(&f.path, d) => files += 1,
                        ItemKind::Directory(x) if is_under(&x.path, d) => dirs += 1,
                        _ => {}
                    }
                }
                if u64::from(a.install_tree.files) < files || u64::from(a.install_tree.dirs) < dirs
                {
                    return bad(format!(
                        "ứng dụng số {n}: số mục thư mục cài vượt số máy nguồn ghi"
                    ));
                }
            }
            if a.strategy != AppStrategy::CopyWhole {
                continue;
            }
            for id in &a.components {
                let path = match items.get(id) {
                    Some(ItemKind::File(f)) => &f.path,
                    Some(ItemKind::Directory(x)) => &x.path,
                    _ => continue,
                };
                if path.rel.is_empty() || dir.is_some_and(|d| is_strict_ancestor(path, d)) {
                    return bad(format!(
                        "ứng dụng số {n}: thành phần là thư mục gốc hoặc thư mục cha của thư mục cài"
                    ));
                }
            }
            if let Some(d) = dir {
                for item in &self.items {
                    if let ItemKind::File(f) = &item.kind
                        && is_under(&f.path, d)
                        && !owned_once(&item.id)
                    {
                        return bad(format!(
                            "mục số {}: tệp trong thư mục cài phải thuộc đúng một ứng dụng",
                            item.id.0
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Dạng mã winget: có `.`, không ở đầu/cuối, chỉ chữ số ASCII và `._-+`. Cùng luật `tos_apps::winget::is_winget_id`.
fn is_winget_id(id: &str) -> bool {
    id.contains('.')
        && !id.starts_with('.')
        && !id.ends_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))
}

/// `p` nằm dưới hoặc bằng `dir` (cùng gốc, so từng thành phần, không phân biệt hoa thường).
fn is_under(p: &LogicalPath, dir: &LogicalPath) -> bool {
    p.root == dir.root && rel_prefix(&dir.rel, &p.rel)
}

/// `p` là thư mục cha (không bằng) của `dir`.
fn is_strict_ancestor(p: &LogicalPath, dir: &LogicalPath) -> bool {
    p.root == dir.root && !p.rel.eq_ignore_ascii_case(&dir.rel) && rel_prefix(&p.rel, &dir.rel)
}

/// `prefix` là tiền tố theo thành phần của `rel` (hoặc bằng nó).
fn rel_prefix(prefix: &str, rel: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let (prefix, rel) = (prefix.to_lowercase(), rel.to_lowercase());
    rel == prefix
        || rel
            .strip_prefix(&prefix)
            .is_some_and(|r| r.starts_with('\\'))
}
