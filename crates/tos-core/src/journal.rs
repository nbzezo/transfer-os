//! Journal hoàn tác bền trên đĩa (P1-9), theo thứ tự ghi trước của ADR 0001:
//! sao lưu + flush → `record` (ghi một dòng JSON + fsync) → mới sửa máy.
//!
//! Bố cục thư mục journal: `journal.jsonl` (mỗi dòng một `JournalEntry`) và `backup/` (bản gốc
//! của file bị ghi đè, do applier tự đặt tên trong đó).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use tos_model::{Applier, Journal, JournalEntry, ModelError};

const JOURNAL_FILE: &str = "journal.jsonl";
const BACKUP_DIR: &str = "backup";

pub struct FileJournal {
    dir: PathBuf,
    file: File,
    entries: Vec<JournalEntry>,
}

impl FileJournal {
    /// Mở (hoặc tạo) journal trong `dir`. Dòng cuối bị cụt do mất điện (thiếu `\n`, không đọc
    /// được, hoặc toàn byte 0) bị cắt bỏ; dòng hỏng ở giữa file là lỗi vì không thể là ghi dở.
    pub fn open(dir: &Path) -> Result<Self, ModelError> {
        fs::create_dir_all(dir.join(BACKUP_DIR))?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(JOURNAL_FILE))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;

        let mut entries = Vec::new();
        let mut good_len = 0;
        let mut rest = &bytes[..];
        while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
            let line = &rest[..nl];
            match serde_json::from_slice::<JournalEntry>(line) {
                Ok(entry) => entries.push(entry),
                Err(_) if rest[nl + 1..].iter().all(|&b| b == 0 || b == b'\n') => break,
                Err(e) => {
                    return Err(ModelError::Other(format!(
                        "journal hỏng ở byte {good_len}: {e}; không hoàn tác tự động được"
                    )));
                }
            }
            good_len += nl + 1;
            rest = &rest[nl + 1..];
        }
        if good_len < bytes.len() {
            tracing::warn!(
                dropped = bytes.len() - good_len,
                "journal: cắt dòng cuối ghi dở"
            );
            file.set_len(good_len as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(good_len as u64))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            entries,
        })
    }

    /// Thư mục cho bản sao lưu; applier tự đặt tên file (không trùng) trong đó.
    pub fn backup_dir(&self) -> PathBuf {
        self.dir.join(BACKUP_DIR)
    }

    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    /// Hoàn tác mọi bước theo thứ tự ngược. Không dừng ở bước lỗi: làm tiếp các bước còn lại,
    /// trả danh sách lỗi (tiếng Việt). Không sửa journal, nên chạy lại bao nhiêu lần cũng được
    /// (mỗi `Applier::undo` phải lặp lại được); mất điện giữa chừng thì chạy lại từ đầu.
    pub fn rollback(&self, appliers: &[&dyn Applier]) -> Vec<String> {
        let mut failures = Vec::new();
        for (i, entry) in self.entries.iter().enumerate().rev() {
            let Some(applier) = appliers.iter().find(|a| a.name() == entry.owner) else {
                failures.push(format!(
                    "bước {i}: không có bộ áp dụng \"{}\" để hoàn tác",
                    entry.owner
                ));
                continue;
            };
            if let Err(e) = applier.undo(entry) {
                tracing::error!(step = i, owner = %entry.owner, error = %e, "undo failed");
                failures.push(format!("bước {i}: {e}"));
            }
        }
        failures
    }
}

impl Journal for FileJournal {
    fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
        let mut line = serde_json::to_vec(&entry).map_err(|e| ModelError::Other(e.to_string()))?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()?;
        self.entries.push(entry);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use tos_model::{ApplyContext, Item, ItemData, ItemKind, ItemResult, JournalAction};

    use super::*;

    fn entry(owner: &str, path: &str) -> JournalEntry {
        JournalEntry {
            owner: owner.into(),
            user: None,
            action: JournalAction::FileCreated { path: path.into() },
        }
    }

    /// Ghi lại thứ tự undo; lỗi ở các đường dẫn trong `fail`.
    struct Recorder {
        undone: RefCell<Vec<String>>,
        fail: Vec<&'static str>,
    }

    impl Applier for Recorder {
        fn name(&self) -> &'static str {
            "rec"
        }
        fn can_apply(&self, _: &ItemKind) -> bool {
            false
        }
        fn apply(
            &self,
            _: &Item,
            _: Option<&mut dyn ItemData>,
            _: &ApplyContext,
            _: &mut dyn Journal,
        ) -> ItemResult {
            unreachable!()
        }
        fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
            let JournalAction::FileCreated { path } = &entry.action else {
                unreachable!()
            };
            self.undone.borrow_mut().push(path.clone());
            if self.fail.contains(&path.as_str()) {
                return Err(ModelError::Other("giả lập lỗi".into()));
            }
            Ok(())
        }
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::open(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        j.record(entry("rec", "b")).unwrap();
        drop(j);
        let mut j = FileJournal::open(dir.path()).unwrap();
        assert_eq!(j.entries(), &[entry("rec", "a"), entry("rec", "b")]);
        j.record(entry("rec", "c")).unwrap();
        drop(j);
        assert_eq!(FileJournal::open(dir.path()).unwrap().entries().len(), 3);
        assert!(dir.path().join(BACKUP_DIR).is_dir());
    }

    #[test]
    fn torn_tail_is_dropped_then_appends_cleanly() {
        for tail in [
            &br#"{"owner":"rec","user":nu"#[..],
            b"\0\0\0\0\0\0",
            b"{\"owner\"\n",
            b"\0\0\0\n\0\0",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut j = FileJournal::open(dir.path()).unwrap();
            j.record(entry("rec", "a")).unwrap();
            drop(j);
            let path = dir.path().join(JOURNAL_FILE);
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(tail).unwrap();
            drop(f);

            let mut j = FileJournal::open(dir.path()).unwrap();
            assert_eq!(j.entries(), &[entry("rec", "a")], "{tail:?}");
            j.record(entry("rec", "b")).unwrap();
            drop(j);
            let j = FileJournal::open(dir.path()).unwrap();
            assert_eq!(j.entries(), &[entry("rec", "a"), entry("rec", "b")]);
        }
    }

    #[test]
    fn corrupt_middle_line_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::open(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        drop(j);
        let path = dir.path().join(JOURNAL_FILE);
        let good = fs::read(&path).unwrap();
        let mut bad = b"rac\n".to_vec();
        bad.extend_from_slice(&good);
        fs::write(&path, &bad).unwrap();
        assert!(FileJournal::open(dir.path()).is_err());
        assert_eq!(
            fs::read(&path).unwrap(),
            bad,
            "không được cắt khi hỏng ở giữa"
        );
    }

    #[test]
    fn rollback_reverse_order_continues_after_failure_and_repeats() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::open(dir.path()).unwrap();
        for p in ["a", "b", "c"] {
            j.record(entry("rec", p)).unwrap();
        }
        j.record(entry("khac", "d")).unwrap();
        let rec = Recorder {
            undone: RefCell::new(vec![]),
            fail: vec!["b"],
        };
        let failures = j.rollback(&[&rec]);
        assert_eq!(*rec.undone.borrow(), ["c", "b", "a"]);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[0].contains("khac"));

        // Chạy lại (sau mất điện giữa lúc hoàn tác): làm lại toàn bộ, cùng thứ tự.
        rec.undone.borrow_mut().clear();
        drop(j);
        let j = FileJournal::open(dir.path()).unwrap();
        j.rollback(&[&rec]);
        assert_eq!(*rec.undone.borrow(), ["c", "b", "a"]);
    }
}
