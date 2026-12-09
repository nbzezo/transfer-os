//! Hồ sơ do Transfer OS tạo cho tài khoản đích chưa đăng nhập lần nào (ADR 0009 mục 4).
//!
//! Phần chạm máy (ProfileList, `CreateProfile`, `DeleteProfileW`) đi qua [`ProfileOps`] để test
//! bằng bản giả. Bản thật cần hàm làn W (W2-2) nên chưa có: xem `win::WinProfiles`.

use tos_model::{
    Applier, ApplyContext, Item, ItemData, ItemKind, ItemResult, ItemStatus, Journal,
    JournalAction, JournalEntry, ModelError, Sid,
};

/// Tên applier ghi/hoàn tác bước `ProfileCreated`.
pub const PROFILE_APPLIER: &str = "profile";

/// Kết quả tạo hồ sơ. Chỉ `Created` mới được ghi journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileCreated {
    Created {
        path: String,
        dir_id: String,
    },
    /// Hồ sơ đã có (ai đó vừa đăng nhập, hoặc `ERROR_ALREADY_EXISTS`): không phải do mình tạo.
    Existed {
        path: String,
    },
}

/// Thao tác hồ sơ trên máy đích. Mọi phép đọc phân biệt "không có" với "lỗi đọc".
pub trait ProfileOps {
    /// Thư mục hồ sơ của `sid`; `Ok(None)` = chưa có hồ sơ; `Err` = không đọc được.
    fn find(&self, sid: &Sid) -> Result<Option<String>, ModelError>;
    /// `CreateProfile` cho `sid` (`name` là tên ngắn của tài khoản).
    fn create(&self, sid: &Sid, name: &str) -> Result<ProfileCreated, ModelError>;
    /// Hoàn tác `ProfileCreated` theo các bước của ADR 0009 mục 4 (lặp lại được).
    fn delete(&self, sid: &Sid, path: &str, dir_id: &str) -> Result<(), ModelError>;
}

/// Tạo hồ sơ rồi mới ghi journal (ngoại lệ có chủ đích của quy tắc ghi trước, ADR 0009 mục 4):
/// ghi trước rồi mất điện trước khi tạo thì lần hoàn tác sau có thể xóa hồ sơ thật của user.
/// Trả thư mục hồ sơ (đã tạo hoặc đã có).
pub fn create_profile_journaled(
    ops: &dyn ProfileOps,
    journal: &mut dyn Journal,
    sid: &Sid,
    name: &str,
) -> Result<String, ModelError> {
    if let Some(path) = ops.find(sid)? {
        return Ok(path);
    }
    match ops.create(sid, name)? {
        ProfileCreated::Existed { path } => Ok(path),
        ProfileCreated::Created { path, dir_id } => {
            journal.record(JournalEntry {
                owner: PROFILE_APPLIER.into(),
                user: Some(sid.clone()),
                action: JournalAction::ProfileCreated {
                    sid: sid.clone(),
                    path: path.clone(),
                    dir_id,
                },
            })?;
            Ok(path)
        }
    }
}

/// Applier `"profile"`: chỉ để hoàn tác (`can_apply` luôn `false`).
pub struct ProfileApplier<'a> {
    ops: &'a dyn ProfileOps,
}

impl<'a> ProfileApplier<'a> {
    pub fn new(ops: &'a dyn ProfileOps) -> Self {
        Self { ops }
    }
}

impl Applier for ProfileApplier<'_> {
    fn name(&self) -> &'static str {
        PROFILE_APPLIER
    }

    fn can_apply(&self, _kind: &ItemKind) -> bool {
        false
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        _ctx: &ApplyContext,
        _journal: &mut dyn Journal,
    ) -> ItemResult {
        ItemResult {
            id: item.id,
            status: ItemStatus::Failed,
            message: Some("bộ hồ sơ không áp mục nào".into()),
        }
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        match &entry.action {
            JournalAction::ProfileCreated { sid, path, dir_id } => {
                self.ops.delete(sid, path, dir_id)
            }
            _ => Err(ModelError::Other(
                "bước của bộ hồ sơ không phải tạo hồ sơ; không hoàn tác được".into(),
            )),
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    /// Hồ sơ trong bộ nhớ. `fail_read`: `find` lỗi; `fail_delete`: `delete` lỗi.
    #[derive(Default)]
    pub struct FakeProfiles {
        pub existing: RefCell<BTreeMap<String, String>>,
        pub created: RefCell<Vec<String>>,
        pub deleted: RefCell<Vec<String>>,
        pub fail_read: bool,
        pub fail_delete: bool,
        /// `create` trả `Existed` (ai đó vừa đăng nhập).
        pub race_existed: bool,
    }

    impl ProfileOps for FakeProfiles {
        fn find(&self, sid: &Sid) -> Result<Option<String>, ModelError> {
            if self.fail_read {
                return Err(ModelError::Other("đọc ProfileList lỗi (giả lập)".into()));
            }
            Ok(self.existing.borrow().get(&sid.0).cloned())
        }

        fn create(&self, sid: &Sid, name: &str) -> Result<ProfileCreated, ModelError> {
            let path = format!(r"C:\Users\{name}");
            self.existing
                .borrow_mut()
                .insert(sid.0.clone(), path.clone());
            if self.race_existed {
                return Ok(ProfileCreated::Existed { path });
            }
            self.created.borrow_mut().push(sid.0.clone());
            Ok(ProfileCreated::Created {
                path,
                dir_id: format!("{:016x}-{:032x}", 1, 2),
            })
        }

        fn delete(&self, sid: &Sid, _path: &str, _dir_id: &str) -> Result<(), ModelError> {
            if self.fail_delete {
                return Err(ModelError::Other("xóa hồ sơ lỗi (giả lập)".into()));
            }
            self.existing.borrow_mut().remove(&sid.0);
            self.deleted.borrow_mut().push(sid.0.clone());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeProfiles;
    use super::*;
    use crate::FileJournal;

    fn sid() -> Sid {
        Sid("S-1-5-21-1-2-3-1002".into())
    }

    #[test]
    fn created_profile_is_journaled_after_creation() {
        let dir = tempfile::tempdir().unwrap();
        let ops = FakeProfiles::default();
        let mut j = FileJournal::resume(dir.path()).unwrap();
        let path = create_profile_journaled(&ops, &mut j, &sid(), "lan").unwrap();
        assert_eq!(path, r"C:\Users\lan");
        assert_eq!(
            j.entries(),
            &[JournalEntry {
                owner: "profile".into(),
                user: Some(sid()),
                action: JournalAction::ProfileCreated {
                    sid: sid(),
                    path: path.clone(),
                    dir_id: format!("{:016x}-{:032x}", 1, 2),
                },
            }]
        );
        // Lần sau đã có hồ sơ: không tạo, không ghi.
        assert_eq!(
            create_profile_journaled(&ops, &mut j, &sid(), "lan").unwrap(),
            path
        );
        assert_eq!(ops.created.borrow().len(), 1);
        assert_eq!(j.entries().len(), 1);
    }

    #[test]
    fn existed_or_read_error_is_not_journaled() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(dir.path()).unwrap();
        let race = FakeProfiles {
            race_existed: true,
            ..Default::default()
        };
        create_profile_journaled(&race, &mut j, &sid(), "lan").unwrap();
        let broken = FakeProfiles {
            fail_read: true,
            ..Default::default()
        };
        assert!(create_profile_journaled(&broken, &mut j, &sid(), "lan").is_err());
        assert!(broken.created.borrow().is_empty(), "lỗi đọc thì không tạo");
        assert!(j.entries().is_empty());
    }

    #[test]
    fn applier_only_undoes_profile_created() {
        let ops = FakeProfiles::default();
        let a = ProfileApplier::new(&ops);
        assert_eq!(a.name(), "profile");
        assert!(!a.can_apply(&ItemKind::Directory(tos_model::DirItem {
            path: tos_model::LogicalPath {
                root: tos_model::PathRoot::ProgramData,
                rel: "x".into(),
            },
            attributes: 0,
            sddl: None,
        })));
        let other = JournalEntry {
            owner: "profile".into(),
            user: None,
            action: JournalAction::FileCreated { path: "x".into() },
        };
        assert!(a.undo(&other).is_err());
        assert!(ops.deleted.borrow().is_empty());
    }
}
