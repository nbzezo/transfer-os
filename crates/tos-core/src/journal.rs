//! Journal hoàn tác bền trên đĩa (P1-9), theo thứ tự ghi trước của ADR 0001:
//! sao lưu + flush → `record` (ghi một dòng JSON + fsync) → mới sửa máy.
//!
//! Bố cục thư mục journal: `journal.jsonl` (lần chuyển hiện tại, mỗi dòng một `JournalEntry`),
//! `backup/` (bản gốc của file bị ghi đè) và `journal.<trạng thái>.<n>.jsonl` (lần đã xong).
//!
//! Vòng đời: `start` (lần mới; từ chối nếu còn lần cũ chưa xong) → `record`... →
//! `finish` (người dùng chấp nhận) hoặc `rollback`. `resume` mở lại lần đang dở để làm tiếp
//! hoặc hoàn tác. Lần đã xong được đổi tên nên không bao giờ bị hoàn tác lại.
//!
//! Tạo/đổi tên file journal và file sao lưu đều flush thư mục chứa nó (`FlushFileBuffers` trên
//! handle thư mục, qua tos-win) để mục thư mục còn nguyên khi mất điện.
//!
//! Journal chứa bản gốc có thể là bí mật (khóa Wi-Fi cũ trong `undo`), nên mỗi lần mở, thư mục
//! journal và `backup/` được khóa chỉ cho Administrators + SYSTEM (`FsOps::protect_dir`, ADR 0007
//! mục 5, ADR 0008 mục 6) **trước khi** tạo hay đọc file nào trong đó. Khóa lỗi thì không mở.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use tos_model::{Applier, Journal, JournalEntry, ModelError};

use crate::applier::FsOps;

const JOURNAL_FILE: &str = "journal.jsonl";
const BACKUP_DIR: &str = "backup";

/// Lỗi nhập/xuất kèm đường dẫn, cho người dùng biết file nào.
pub(crate) fn io_at(path: &Path) -> impl FnOnce(io::Error) -> ModelError + '_ {
    move |e| ModelError::Other(format!("lỗi nhập/xuất ở {}: {e}", path.display()))
}

fn sync_dir(dir: &Path) -> Result<(), ModelError> {
    #[cfg(windows)]
    return crate::win::sync_dir(dir);
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(())
    }
}

pub struct FileJournal {
    dir: PathBuf,
    file: File,
    entries: Vec<JournalEntry>,
    /// Độ dài phần đã ghi trọn vẹn.
    good_len: u64,
    /// Một lần ghi đã lỗi: từ chối mọi `record` sau, chỉ còn hoàn tác được.
    broken: bool,
    next_backup: u64,
    /// Test: lần `record` kế tiếp chỉ ghi được chừng này byte rồi lỗi (giả lập đĩa đầy).
    #[cfg(test)]
    fail_write_at: Option<usize>,
}

impl FileJournal {
    /// Bắt đầu một lần chuyển mới. Còn journal của lần trước chưa xong thì từ chối:
    /// ghi tiếp vào đó sẽ làm lần hoàn tác sau chạy lại cả các bước cũ.
    /// Trên Windows khóa thư mục bằng `WinFs` (xem [`Self::start_with`]).
    pub fn start(dir: &Path) -> Result<Self, ModelError> {
        Self::start_checked(Self::resume(dir)?, dir)
    }

    /// Như [`Self::start`], khóa thư mục bằng `ops.protect_dir`.
    pub fn start_with(dir: &Path, ops: &dyn FsOps) -> Result<Self, ModelError> {
        Self::start_checked(Self::resume_with(dir, ops)?, dir)
    }

    fn start_checked(j: Self, dir: &Path) -> Result<Self, ModelError> {
        if !j.entries.is_empty() {
            return Err(ModelError::Other(format!(
                "còn một lần chuyển chưa xong ({} bước) trong {}; hãy tiếp tục hoặc hoàn tác lần đó trước",
                j.entries.len(),
                dir.display()
            )));
        }
        Ok(j)
    }

    /// Mở lại lần chuyển đang dở (để làm tiếp hoặc hoàn tác); chưa có thì tạo rỗng.
    /// Dòng cuối bị cụt do mất điện (thiếu `\n`, không đọc được, hoặc toàn byte 0) bị cắt bỏ;
    /// dòng hỏng ở giữa file là lỗi vì không thể là ghi dở.
    /// Trên Windows khóa thư mục bằng `WinFs` (xem [`Self::resume_with`]); nơi khác không có ACL.
    pub fn resume(dir: &Path) -> Result<Self, ModelError> {
        #[cfg(windows)]
        return Self::resume_with(dir, &crate::win::WinFs);
        #[cfg(not(windows))]
        Self::open(dir, &|_| Ok(()))
    }

    /// Như [`Self::resume`], khóa thư mục journal rồi `backup/` bằng `ops.protect_dir` trước khi
    /// tạo/đọc file nào trong đó. Khóa lỗi thì trả lỗi, không mở journal.
    pub fn resume_with(dir: &Path, ops: &dyn FsOps) -> Result<Self, ModelError> {
        Self::open(dir, &|d| ops.protect_dir(d))
    }

    fn open(
        dir: &Path,
        protect: &dyn Fn(&Path) -> Result<(), ModelError>,
    ) -> Result<Self, ModelError> {
        fs::create_dir_all(dir).map_err(io_at(dir))?;
        protect(dir)?;
        let backup = dir.join(BACKUP_DIR);
        fs::create_dir_all(&backup).map_err(io_at(&backup))?;
        // Thường đã kế thừa từ `dir`; khóa lại phòng `backup/` có sẵn với DACL riêng.
        protect(&backup)?;
        let path = dir.join(JOURNAL_FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(io_at(&path))?;
        sync_dir(dir)?; // journal.jsonl có thể vừa được tạo
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(io_at(&path))?;

        let mut entries = Vec::new();
        let mut good_len = 0;
        let mut rest = &bytes[..];
        while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
            let line = &rest[..nl];
            match serde_json::from_slice::<JournalEntry>(line) {
                Ok(entry) => entries.push(entry),
                Err(_) if rest[nl + 1..].iter().all(|&b| b == 0 || b == b'\n') => break,
                Err(e) => {
                    // Không nối `{e}`: thông báo của serde trích nguyên văn dữ liệu (ADR 0008 mục 2).
                    return Err(ModelError::Other(format!(
                        "journal {} hỏng ở dòng {}, cột {} (lỗi {:?}); không hoàn tác tự động được",
                        path.display(),
                        entries.len() + 1,
                        e.column(),
                        e.classify()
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
            file.set_len(good_len as u64).map_err(io_at(&path))?;
            file.sync_all().map_err(io_at(&path))?;
        }
        file.seek(SeekFrom::Start(good_len as u64))
            .map_err(io_at(&path))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            entries,
            good_len: good_len as u64,
            broken: false,
            next_backup: 0,
            #[cfg(test)]
            fail_write_at: None,
        })
    }

    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    /// Hoàn tác mọi bước theo thứ tự ngược. Không dừng ở bước lỗi: làm tiếp các bước còn lại,
    /// trả danh sách lỗi (tiếng Việt). Có lỗi thì journal giữ nguyên để chạy lại (mỗi
    /// `Applier::undo` lặp lại được; mất điện giữa chừng cũng chạy lại từ đầu). Không lỗi thì
    /// journal được lưu trữ là "rolled-back" và không bao giờ bị hoàn tác lần nữa.
    pub fn rollback(self, appliers: &[&dyn Applier]) -> Result<Vec<String>, ModelError> {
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
        if failures.is_empty() {
            self.archive("rolled-back")?;
        }
        Ok(failures)
    }

    /// Người dùng chấp nhận kết quả: lưu trữ journal, lần chuyển này không hoàn tác được nữa.
    /// Bản sao lưu trong `backup/` được giữ lại. Trả đường dẫn journal đã lưu trữ.
    pub fn finish(self) -> Result<PathBuf, ModelError> {
        self.archive("finished")
    }

    fn archive(self, state: &str) -> Result<PathBuf, ModelError> {
        let Self { dir, file, .. } = self;
        drop(file); // Windows không đổi tên được file đang mở
        let from = dir.join(JOURNAL_FILE);
        let mut n = 0;
        loop {
            let to = dir.join(format!("journal.{state}.{n}.jsonl"));
            if fs::symlink_metadata(&to).is_err() {
                fs::rename(&from, &to).map_err(io_at(&from))?;
                sync_dir(&dir)?;
                return Ok(to);
            }
            n += 1;
        }
    }

    fn append(&mut self, line: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(n) = self.fail_write_at.take() {
            self.file.write_all(&line[..n.min(line.len())])?;
            return Err(io::Error::other("đĩa đầy (giả lập)"));
        }
        self.file.write_all(line)?;
        self.file.sync_data()
    }
}

impl Journal for FileJournal {
    fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
        if self.broken {
            return Err(ModelError::Other(
                "journal đã lỗi ghi; không làm thêm bước nào, chỉ còn hoàn tác được".into(),
            ));
        }
        let mut line = serde_json::to_vec(&entry).map_err(|e| ModelError::Other(e.to_string()))?;
        line.push(b'\n');
        if let Err(e) = self.append(&line) {
            // Cắt nửa dòng (nếu có) để journal vẫn đọc lại được. Dù cắt không được, dòng dở
            // vẫn nằm cuối file vì không ghi gì thêm, và `resume` sẽ cắt nó.
            self.broken = true;
            let _ = self.file.set_len(self.good_len);
            let _ = self.file.seek(SeekFrom::Start(self.good_len));
            let _ = self.file.sync_all();
            return Err(io_at(&self.dir.join(JOURNAL_FILE))(e));
        }
        self.good_len += line.len() as u64;
        self.entries.push(entry);
        Ok(())
    }

    fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
        let dir = self.dir.join(BACKUP_DIR);
        let mut n = self.next_backup;
        loop {
            let path = dir.join(format!("{n:08}"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => {
                    self.next_backup = n + 1;
                    sync_dir(&dir)?;
                    return Ok(path);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
                Err(e) => return Err(io_at(&path)(e)),
            }
        }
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
        let mut j = FileJournal::resume(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        j.record(entry("rec", "b")).unwrap();
        drop(j);
        let mut j = FileJournal::resume(dir.path()).unwrap();
        assert_eq!(j.entries(), &[entry("rec", "a"), entry("rec", "b")]);
        j.record(entry("rec", "c")).unwrap();
        drop(j);
        assert_eq!(FileJournal::resume(dir.path()).unwrap().entries().len(), 3);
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
            let mut j = FileJournal::resume(dir.path()).unwrap();
            j.record(entry("rec", "a")).unwrap();
            drop(j);
            let path = dir.path().join(JOURNAL_FILE);
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(tail).unwrap();
            drop(f);

            let mut j = FileJournal::resume(dir.path()).unwrap();
            assert_eq!(j.entries(), &[entry("rec", "a")], "{tail:?}");
            j.record(entry("rec", "b")).unwrap();
            drop(j);
            let j = FileJournal::resume(dir.path()).unwrap();
            assert_eq!(j.entries(), &[entry("rec", "a"), entry("rec", "b")]);
        }
    }

    #[test]
    fn corrupt_middle_line_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        drop(j);
        let path = dir.path().join(JOURNAL_FILE);
        let good = fs::read(&path).unwrap();
        let mut bad = b"rac\n".to_vec();
        bad.extend_from_slice(&good);
        fs::write(&path, &bad).unwrap();
        assert!(FileJournal::resume(dir.path()).is_err());
        assert_eq!(
            fs::read(&path).unwrap(),
            bad,
            "không được cắt khi hỏng ở giữa"
        );
    }

    /// ADR 0008 mục 2: lỗi đọc journal không trích nội dung dòng (có thể là `undo` chứa bí mật).
    #[test]
    fn corrupt_line_error_does_not_quote_content() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        drop(j);
        let path = dir.path().join(JOURNAL_FILE);
        let good = fs::read(&path).unwrap();
        // Biến thể lạ: thông báo gốc của serde là "unknown variant `test-password`...".
        for (bad_line, category) in [
            (
                &br#"{"owner":"rec","user":null,"action":{"type":"test-password"}}"#[..],
                "Data",
            ),
            (
                br#"{"owner":"rec","user":null,"action":{"type":"file_created","path":"test-password"},}"#,
                "Syntax",
            ),
        ] {
            let mut bad = good.clone();
            bad.extend_from_slice(bad_line);
            bad.push(b'\n');
            bad.extend_from_slice(&good);
            fs::write(&path, &bad).unwrap();
            let err = FileJournal::resume(dir.path()).err().unwrap().to_string();
            assert!(!err.contains("test-password"), "{err}");
            assert!(err.contains("dòng 2, cột"), "{err}");
            assert!(err.contains(category), "{err}");
        }
    }

    /// Thư mục journal rồi `backup/` được khóa trước khi tạo file nào trong đó; khóa lỗi thì
    /// không mở (không âm thầm chạy tiếp với thư mục hở).
    #[test]
    fn protects_dirs_before_any_file_and_fails_closed() {
        use crate::applier::fake::FakeOps;

        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("journal");
        let backup = dir.join(BACKUP_DIR);
        let ops = FakeOps::default();
        let mut j = FileJournal::start_with(&dir, &ops).unwrap();
        assert_eq!(*ops.protected.borrow(), [dir.clone(), backup.clone()]);
        j.record(entry("rec", "a")).unwrap();
        drop(j);
        // Mở lại (resume) cũng khóa lại.
        ops.protected.borrow_mut().clear();
        assert_eq!(
            FileJournal::resume_with(&dir, &ops)
                .unwrap()
                .entries()
                .len(),
            1
        );
        assert_eq!(*ops.protected.borrow(), [dir.clone(), backup.clone()]);

        // Khóa thư mục journal lỗi: chưa tạo `backup/` hay `journal.jsonl`.
        let fresh = root.path().join("moi");
        let ops = FakeOps::default();
        ops.fail_protect.borrow_mut().push(fresh.clone());
        let err = FileJournal::start_with(&fresh, &ops).err().unwrap();
        assert!(err.to_string().contains("DACL"), "{err}");
        assert!(!fresh.join(BACKUP_DIR).exists());
        assert!(!fresh.join(JOURNAL_FILE).exists());

        // Khóa `backup/` lỗi: chưa tạo `journal.jsonl`; journal cũ cũng không mở được.
        let ops = FakeOps::default();
        ops.fail_protect.borrow_mut().push(fresh.join(BACKUP_DIR));
        assert!(FileJournal::resume_with(&fresh, &ops).is_err());
        assert!(!fresh.join(JOURNAL_FILE).exists());
        let ops = FakeOps::default();
        ops.fail_protect.borrow_mut().push(backup);
        assert!(FileJournal::resume_with(&dir, &ops).is_err());
        assert!(FileJournal::start_with(&dir, &ops).is_err());
    }

    #[test]
    fn rollback_reverse_order_continues_after_failure_and_repeats() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(dir.path()).unwrap();
        for p in ["a", "b", "c"] {
            j.record(entry("rec", p)).unwrap();
        }
        j.record(entry("khac", "d")).unwrap();
        let rec = Recorder {
            undone: RefCell::new(vec![]),
            fail: vec!["b"],
        };
        let failures = j.rollback(&[&rec]).unwrap();
        assert_eq!(*rec.undone.borrow(), ["c", "b", "a"]);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[0].contains("khac"));

        // Có lỗi: journal giữ nguyên; chạy lại làm lại toàn bộ, cùng thứ tự.
        rec.undone.borrow_mut().clear();
        let j = FileJournal::resume(dir.path()).unwrap();
        assert_eq!(j.entries().len(), 4);
        j.rollback(&[&rec]).unwrap();
        assert_eq!(*rec.undone.borrow(), ["c", "b", "a"]);
    }

    #[test]
    fn lifecycle_start_refuses_unfinished_and_archives() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::start(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        drop(j);
        let err = FileJournal::start(dir.path()).err().unwrap();
        assert!(err.to_string().contains("chưa xong"), "{err}");

        // Hoàn tác xong: lưu trữ, mở lại thấy rỗng, hoàn tác lần nữa không làm gì.
        let rec = Recorder {
            undone: RefCell::new(vec![]),
            fail: vec![],
        };
        let j = FileJournal::resume(dir.path()).unwrap();
        assert!(j.rollback(&[&rec]).unwrap().is_empty());
        assert!(dir.path().join("journal.rolled-back.0.jsonl").is_file());
        let j = FileJournal::resume(dir.path()).unwrap();
        assert!(j.entries().is_empty());
        j.rollback(&[&rec]).unwrap();
        assert_eq!(*rec.undone.borrow(), ["a"]);

        // Lần mới rồi chấp nhận: lưu trữ thành "finished", lần sau bắt đầu được.
        let mut j = FileJournal::start(dir.path()).unwrap();
        j.record(entry("rec", "b")).unwrap();
        let archived = j.finish().unwrap();
        assert!(archived.ends_with("journal.finished.0.jsonl"));
        assert!(FileJournal::start(dir.path()).unwrap().entries().is_empty());
    }

    #[test]
    fn failed_write_truncates_and_blocks_further_records() {
        for cut in [0, 5, 30] {
            let dir = tempfile::tempdir().unwrap();
            let mut j = FileJournal::start(dir.path()).unwrap();
            j.record(entry("rec", "a")).unwrap();
            j.fail_write_at = Some(cut);
            assert!(j.record(entry("rec", "b")).is_err());
            let err = j.record(entry("rec", "c")).err().unwrap();
            assert!(err.to_string().contains("lỗi ghi"), "{err}");
            assert_eq!(j.entries(), &[entry("rec", "a")]);
            drop(j);
            let path = dir.path().join(JOURNAL_FILE);
            assert!(
                fs::read(&path).unwrap().ends_with(b"}\n"),
                "không còn nửa dòng"
            );
            let j = FileJournal::resume(dir.path()).unwrap();
            assert_eq!(j.entries(), &[entry("rec", "a")], "cut={cut}");
        }
    }

    #[test]
    fn backups_never_reuse_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::start(dir.path()).unwrap();
        let a = j.reserve_backup().unwrap();
        let b = j.reserve_backup().unwrap();
        drop(j);
        let mut j = FileJournal::resume(dir.path()).unwrap();
        let c = j.reserve_backup().unwrap();
        assert!(a != b && b != c && a != c);
        assert!(c.is_file());
    }
}
