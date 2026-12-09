//! Kiểm bản ghi ứng dụng trong manifest (ADR 0013 mục 1).

use std::collections::BTreeSet;

use crate::{
    AppBlock, InstallScope, MAX_APP_NOTE_CHARS, MAX_APP_NOTES, MAX_APP_RULE_CHARS, Manifest,
    ModelError, Tier, WINGET_CONFIDENT, WingetHow,
};

impl Manifest {
    /// Kiểm `apps` theo ADR 0013 mục 1. `tos_package::validate` gọi hàm này ở cả hai đầu.
    /// Gói tạo trước ADR 0013 (thiếu mọi trường mới) luôn qua.
    pub fn check_apps(&self) -> Result<(), ModelError> {
        let bad = |why: String| Err(ModelError::InvalidPackage(why));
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
}
