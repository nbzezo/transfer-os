//! Manifest của gói gửi đi theo lựa chọn trên máy nguồn (ADR 0011 mục 1).

use std::collections::{BTreeMap, BTreeSet};

use crate::{AppStrategy, ItemId, ItemKind, LogicalPath, Manifest, ModelError, PathRoot, Plan};

impl Manifest {
    /// Manifest của gói gửi đi:
    /// - `items`: mục trong `plan.selected`, cộng mục `Directory` là thư mục cha (cùng gốc) của mục
    ///   file/thư mục đã chọn, giữ thứ tự gốc. Thư mục cha mang ACL/thuộc tính nên không bỏ.
    /// - `apps`: ứng dụng trong `plan.apps` trừ `Skip`, `strategy` theo lựa chọn, `components` lọc
    ///   theo `items`. Ứng dụng không có trong `plan.apps` bị bỏ.
    /// - `users`, `schema_version`, `package_id`, `created_unix`, `source`: giữ nguyên.
    ///
    /// Lỗi khi `plan.package_id` khác, `selected`/`apps` có id lạ hoặc trùng, hoặc chọn `Reinstall`
    /// cho ứng dụng không có `winget_id`. `user_map`, `on_conflict` không dùng (máy đích quyết).
    pub fn narrowed(&self, plan: &Plan) -> Result<Manifest, ModelError> {
        let bad = |why: String| Err(ModelError::Other(why));
        if plan.package_id != self.package_id {
            return bad("lựa chọn không thuộc lần quét này".into());
        }

        let known: BTreeSet<ItemId> = self.items.iter().map(|i| i.id).collect();
        let mut keep = BTreeSet::new();
        for id in &plan.selected {
            if !known.contains(id) {
                return bad(format!("mục số {} không có trong lần quét", id.0));
            }
            if !keep.insert(*id) {
                return bad(format!("mục số {} được chọn hai lần", id.0));
            }
        }

        // Thư mục cha của mục đã chọn: (gốc, đường dẫn chữ thường) của mọi tiền tố.
        let mut parents: BTreeSet<(PathRoot, String)> = BTreeSet::new();
        for item in self.items.iter().filter(|i| keep.contains(&i.id)) {
            if let Some(p) = path_of(&item.kind) {
                let rel = p.rel.to_lowercase();
                parents.insert((p.root.clone(), String::new()));
                for (i, _) in rel.match_indices('\\') {
                    parents.insert((p.root.clone(), rel[..i].to_string()));
                }
            }
        }
        for item in &self.items {
            if let ItemKind::Directory(d) = &item.kind
                && parents.contains(&(d.path.root.clone(), d.path.rel.to_lowercase()))
            {
                keep.insert(item.id);
            }
        }
        let items: Vec<_> = self
            .items
            .iter()
            .filter(|i| keep.contains(&i.id))
            .cloned()
            .collect();

        let records: BTreeMap<_, _> = self.apps.iter().map(|a| (a.id, a)).collect();
        let mut chosen = BTreeMap::new();
        for c in &plan.apps {
            let Some(rec) = records.get(&c.app) else {
                return bad(format!("ứng dụng số {} không có trong lần quét", c.app.0));
            };
            if c.strategy == AppStrategy::Reinstall && rec.winget_id.is_none() {
                return bad(format!(
                    "{} không cài lại được (không có mã winget)",
                    rec.name
                ));
            }
            if chosen.insert(c.app, c.strategy).is_some() {
                return bad(format!("ứng dụng số {} được chọn hai lần", c.app.0));
            }
        }
        let apps = self
            .apps
            .iter()
            .filter_map(|a| match chosen.get(&a.id) {
                None | Some(AppStrategy::Skip) => None,
                Some(&strategy) => {
                    let mut a = a.clone();
                    a.strategy = strategy;
                    a.components.retain(|id| keep.contains(id));
                    a.guessed.retain(|id| keep.contains(id));
                    a.sensitive.retain(|id| keep.contains(id));
                    // Exe chính bị bỏ chọn = không chạy thử (ADR 0014 mục 9).
                    if a.main_exe.as_ref().is_some_and(|exe| {
                        !self.items.iter().any(|i| {
                            keep.contains(&i.id)
                                && a.components.contains(&i.id)
                                && matches!(&i.kind, ItemKind::File(f) if f.path == *exe)
                        })
                    }) {
                        a.main_exe = None;
                    }
                    Some(a)
                }
            })
            .collect::<Vec<_>>();
        // Thành phần thực thi tầng B chỉ có nghĩa với app của nó (ADR 0014 mục 7, 10): app bị bỏ thì bỏ cả mục.
        let owned: BTreeSet<ItemId> = apps
            .iter()
            .flat_map(|a| a.components.iter().copied())
            .collect();
        let items: Vec<_> = items
            .into_iter()
            .filter(|i| {
                !matches!(&i.kind, ItemKind::Setting(s) if s.kind.is_tier_b())
                    || owned.contains(&i.id)
            })
            .collect();

        Ok(Manifest {
            schema_version: self.schema_version,
            base: self.base.clone(),
            presync: self.presync,
            package_id: self.package_id.clone(),
            created_unix: self.created_unix,
            source: self.source.clone(),
            users: self.users.clone(),
            items,
            apps,
        })
    }

    /// Tổng byte dữ liệu gốc của gói: nội dung file, luồng ADS, luồng cài đặt (ADR 0011 mục 2).
    pub fn data_bytes(&self) -> u64 {
        self.items
            .iter()
            .map(|i| match &i.kind {
                ItemKind::File(f) => f
                    .alt_streams
                    .iter()
                    .fold(f.size, |n, s| n.saturating_add(s.size)),
                ItemKind::Setting(s) => {
                    s.streams.iter().fold(0u64, |n, s| n.saturating_add(s.size))
                }
                _ => 0,
            })
            .fold(0u64, u64::saturating_add)
    }
}

fn path_of(kind: &ItemKind) -> Option<&LogicalPath> {
    match kind {
        ItemKind::File(f) => Some(&f.path),
        ItemKind::Directory(d) => Some(&d.path),
        _ => None,
    }
}
