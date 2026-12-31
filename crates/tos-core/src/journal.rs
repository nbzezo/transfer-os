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
//!
//! `FileJournal` còn sống = giữ quyền áp độc quyền của máy (ADR 0018): `journal.jsonl` mở không
//! chia sẻ, nên tiến trình thứ hai mở cùng thư mục journal bị từ chối tới khi lần này bỏ journal
//! hoặc lưu trữ nó. Việc chỉ được làm khi đang áp (dọn staging cũ) nhận `&FileJournal` làm bằng.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf, Prefix};

use tos_model::name::eq_name_loose;
use tos_model::{Applier, Journal, JournalAction, JournalEntry, ModelError};

use crate::applier::FsOps;

const JOURNAL_FILE: &str = "journal.jsonl";
const BACKUP_DIR: &str = "backup";

/// Lỗi nhập/xuất kèm đường dẫn, cho người dùng biết file nào.
pub(crate) fn io_at(path: &Path) -> impl FnOnce(io::Error) -> ModelError + '_ {
    move |e| ModelError::Other(format!("lỗi nhập/xuất ở {}: {e}", path.display()))
}

/// `ERROR_SHARING_VIOLATION`: tiến trình khác đang giữ journal mở.
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Lỗi mở `journal.jsonl`: đang bị giữ → nói rõ có lần chuyển khác đang chạy.
fn busy_or_io(path: &Path, e: io::Error) -> ModelError {
    if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
        return ModelError::Other(format!(
            "máy này đang có một lần chuyển hoặc hoàn tác khác chạy (journal {} đang mở ở \
             Transfer OS khác hoặc tos-cli); chờ lần đó xong rồi thử lại",
            path.display()
        ));
    }
    io_at(path)(e)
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

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Rà mục có sẵn trong thư mục journal và trong `backup/` (một tầng), sau khi đã khóa hai thư mục.
///
/// Thư mục journal mặc định nằm trong `%ProgramData%`, nơi user thường tạo được file và làm chủ
/// sở hữu nó. Một user có thể tạo sẵn `journal.jsonl` (hay file trong `backup/`) với DACL được bảo
/// vệ cho riêng họ: khóa thư mục cha không đè DACL đó, và chủ sở hữu luôn đổi lại DACL được. Ghi
/// `undo` (khóa Wi-Fi cũ...) vào đó là lộ bí mật. Nên mục nào là reparse point, có DACL được bảo vệ
/// hoặc chủ sở hữu không phải BA/SY/chủ của thư mục journal (= user chạy, khi không admin) thì từ
/// chối mở. Không tự xóa, không tự sửa: người dùng kiểm tra rồi xử lý bằng tay. Mục do chính
/// journal tạo có chủ BA (hay SY) và DACL kế thừa nên qua được.
///
/// `Meta::sddl = None` (FsOps không có ACL): chỉ kiểm reparse point.
fn check_entries(dir: &Path, ops: &dyn FsOps) -> Result<(), ModelError> {
    let dir_owner = ops
        .read_meta(dir)?
        .sddl
        .as_deref()
        .and_then(sddl_owner)
        .map(str::to_string);
    let backup = dir.join(BACKUP_DIR);
    let mut todo = vec![dir.to_path_buf()];
    while let Some(parent) = todo.pop() {
        for e in fs::read_dir(&parent).map_err(io_at(&parent))? {
            let path = e.map_err(io_at(&parent))?.path();
            let reason = strange_entry(&path, ops, dir_owner.as_deref(), path == backup)?;
            if let Some(reason) = reason {
                return Err(ModelError::Other(format!(
                    "thư mục journal có mục lạ {} ({reason}), có thể do người khác tạo sẵn để đọc \
                     bản sao lưu; không mở journal. Hãy kiểm tra, xóa hoặc hoàn tác mục đó bằng tay \
                     rồi chạy lại",
                    path.display()
                )));
            }
            if path == backup {
                todo.push(path);
            }
        }
    }
    Ok(())
}

/// Lý do `path` không phải mục journal tự tạo, hoặc `None` nếu bình thường.
/// `is_backup_dir`: chính `backup/`, DACL được bảo vệ do `protect_dir` vừa đặt.
fn strange_entry(
    path: &Path,
    ops: &dyn FsOps,
    dir_owner: Option<&str>,
    is_backup_dir: bool,
) -> Result<Option<&'static str>, ModelError> {
    const LINK: &str = "là liên kết/reparse point";
    let fs_meta = fs::symlink_metadata(path).map_err(io_at(path))?;
    #[cfg(windows)]
    let fs_reparse = std::os::windows::fs::MetadataExt::file_attributes(&fs_meta)
        & FILE_ATTRIBUTE_REPARSE_POINT
        != 0;
    #[cfg(not(windows))]
    let fs_reparse = false;
    if fs_reparse || fs_meta.file_type().is_symlink() {
        return Ok(Some(LINK));
    }
    let meta = ops.read_meta(path)?;
    if meta.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(Some(LINK));
    }
    let Some(sddl) = meta.sddl.as_deref() else {
        return Ok(None);
    };
    if !is_backup_dir && dacl_protected(sddl) {
        return Ok(Some(
            "có DACL riêng được bảo vệ, không kế thừa từ thư mục journal",
        ));
    }
    let owner = sddl_owner(sddl);
    if !matches!(owner, Some("BA" | "SY")) && (owner.is_none() || owner != dir_owner) {
        return Ok(Some("chủ sở hữu không phải Administrators/SYSTEM"));
    }
    Ok(None)
}

/// Chủ sở hữu (`O:`) trong SDDL, ví dụ `BA` hoặc `S-1-5-21-...`.
fn sddl_owner(sddl: &str) -> Option<&str> {
    let rest = sddl.strip_prefix("O:")?;
    let end = ["G:", "D:", "S:"]
        .iter()
        .filter_map(|t| rest.find(t))
        .min()
        .unwrap_or(rest.len());
    Some(&rest[..end]).filter(|s| !s.is_empty())
}

/// DACL có cờ bảo vệ (`D:P...`): không nhận kế thừa từ thư mục cha.
fn dacl_protected(sddl: &str) -> bool {
    let Some(i) = sddl.find("D:") else {
        return false;
    };
    let flags = &sddl[i + 2..];
    let end = flags.find(['(', 'S']).unwrap_or(flags.len());
    flags[..end].contains('P')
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
    /// Dòng cuối bị cụt do mất điện (thiếu `\n`, không phải JSON, hoặc toàn byte 0) bị cắt bỏ;
    /// dòng hỏng ở giữa file là lỗi vì không thể là ghi dở. Dòng là một đối tượng JSON đầy đủ
    /// mà không giải mã được (bước do bản mới hơn ghi) luôn là lỗi, kể cả ở cuối (ADR 0009 mục 4).
    /// Trên Windows khóa thư mục bằng `WinFs` (xem [`Self::resume_with`]); nơi khác không có ACL.
    /// Thư mục sao lưu của journal ở `dir` (`<journal>/backup`), chỉ admin. Agent giữ chỗ file
    /// sao lưu cho việc phiên user trong đó (ADR 0007 mục 5).
    pub fn backup_dir(dir: &Path) -> PathBuf {
        dir.join(BACKUP_DIR)
    }

    pub fn resume(dir: &Path) -> Result<Self, ModelError> {
        #[cfg(windows)]
        return Self::resume_with(dir, &crate::win::WinFs);
        #[cfg(not(windows))]
        Self::open(dir, None)
    }

    /// Như [`Self::resume`], khóa thư mục journal rồi `backup/` bằng `ops.protect_dir` và rà mục
    /// có sẵn trong đó ([`check_entries`]) trước khi tạo/đọc file journal. Lỗi thì không mở.
    pub fn resume_with(dir: &Path, ops: &dyn FsOps) -> Result<Self, ModelError> {
        Self::open(dir, Some(ops))
    }

    fn open(dir: &Path, ops: Option<&dyn FsOps>) -> Result<Self, ModelError> {
        // Một cấp (CP-7): `journal` của thư mục dữ liệu thật do `FsOps::open_data_root` tạo trước; quên thì cha thiếu →
        // lỗi, không tạo gốc `%ProgramData%\TransferOS` với ACL kế thừa.
        crate::create_one(dir)?;
        let backup = dir.join(BACKUP_DIR);
        if let Some(ops) = ops {
            ops.protect_dir(dir)?;
            crate::create_one(&backup)?;
            // Thường đã kế thừa từ `dir`; khóa lại phòng `backup/` có sẵn với DACL riêng.
            ops.protect_dir(&backup)?;
            check_entries(dir, ops)?;
        } else {
            crate::create_one(&backup)?;
        }
        let path = dir.join(JOURNAL_FILE);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        // Khóa áp độc quyền của máy (ADR 0018): mở không chia sẻ, giữ tới khi journal được bỏ hay
        // lưu trữ. Tiến trình thứ hai (agent của GUI khác, `tos-cli`) không mở được journal nên
        // không áp, không hoàn tác và không dọn staging trong lúc lần này đang chạy.
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut opts, 0);
        let mut file = opts.open(&path).map_err(|e| busy_or_io(&path, e))?;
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
                Err(e) if is_json_object(line) => {
                    // Không cắt: cắt là mất lặng lẽ một bước cần hoàn tác.
                    return Err(ModelError::Other(format!(
                        "Journal có bước bản này không hiểu, có thể do bản Transfer OS mới hơn \
                         ghi; dùng bản mới hơn để hoàn tác ({}, dòng {}, cột {}, lỗi {:?})",
                        path.display(),
                        entries.len() + 1,
                        e.column(),
                        e.classify()
                    )));
                }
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

    /// Journal trong `dir` có ít nhất một byte trên đĩa (đã ghi bước, hay dòng ghi dở). Không mở file (tiến trình
    /// khác có thể đang giữ nó độc quyền, ADR 0018), chỉ đọc cỡ. Thiếu file → `false`; lỗi đọc khác → `true` (coi như
    /// còn lần chuyển dở). Dùng để biết marker gói của bên gọi có còn nghĩa: journal trống thì marker có thể là của
    /// một lần `start` bị từ chối trước bước ghi đầu (P6-3 (a2)).
    pub fn has_steps_on_disk(dir: &Path) -> bool {
        match fs::metadata(dir.join(JOURNAL_FILE)) {
            Ok(m) => m.len() > 0,
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        }
    }

    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    /// Hoàn tác mọi bước theo thứ tự ngược. Không dừng ở bước lỗi: làm tiếp các bước còn lại,
    /// trả danh sách lỗi (tiếng Việt). Có lỗi thì journal giữ nguyên để chạy lại (mỗi
    /// `Applier::undo` lặp lại được; mất điện giữa chừng cũng chạy lại từ đầu). Không lỗi thì
    /// journal được lưu trữ là "rolled-back" và không bao giờ bị hoàn tác lần nữa.
    ///
    /// Bước `ProfileCreated` chạy **sau cùng** và **chỉ khi** các bước khác không lỗi: xóa hồ sơ
    /// khi còn bước chưa hoàn tác là xóa luôn thứ đang nằm trong đó (ADR 0009 mục 4).
    ///
    /// `undo` trả `ModelError::UndoBlocked { keep }` (ADR 0014 mục 2.4, ADR 0007 mục 7 ý 3): bước
    /// đó lỗi, và mọi bản ghi file **cũ hơn** (`FileCreated`, `FileReplaced`, `DirCreated`,
    /// `DirMetadataChanged`) có đường dẫn nằm dưới hoặc bằng một `keep` không được hoàn tác: thứ
    /// còn sống đang dùng chúng. Mọi bản ghi khác vẫn hoàn tác. Mỗi `keep` có bản ghi bị giữ thêm
    /// một dòng lỗi (gộp, vì thư mục cài có thể có hàng nghìn file).
    pub fn rollback(self, appliers: &[&dyn Applier]) -> Result<Vec<String>, ModelError> {
        let mut failures = Vec::new();
        let is_profile =
            |e: &JournalEntry| matches!(e.action, JournalAction::ProfileCreated { .. });
        let steps = self.entries.iter().enumerate().rev();
        let (profiles, others): (Vec<_>, Vec<_>) = steps.partition(|(_, e)| is_profile(e));
        let mut kept: Vec<Kept> = Vec::new();
        for (i, entry) in others {
            // Duyệt ngược: `kept` chỉ gồm `keep` của bản ghi mới hơn bản ghi này.
            let held = file_path(&entry.action)
                .and_then(|p| kept.iter_mut().find(|k| is_within(Path::new(p), &k.path)));
            if let Some(k) = held {
                k.held += 1;
                continue;
            }
            if let Some((reason, keep)) = undo_step(appliers, i, entry, &mut failures) {
                for path in keep {
                    kept.push(Kept {
                        path,
                        step: i,
                        reason: reason.clone(),
                        held: 0,
                    });
                }
            }
        }
        for k in kept.iter().filter(|k| k.held > 0) {
            failures.push(format!(
                "giữ {} mục trong {} vì bước {} chưa hoàn tác được: {}; gỡ kẹt rồi chạy lại hoàn tác",
                k.held,
                k.path.display(),
                k.step,
                k.reason
            ));
        }
        if failures.is_empty() {
            for (i, entry) in profiles {
                undo_step(appliers, i, entry, &mut failures);
            }
        } else {
            for (i, entry) in profiles {
                if let JournalAction::ProfileCreated { sid, path, .. } = &entry.action {
                    failures.push(format!(
                        "bước {i}: Giữ hồ sơ của {} ({path}) vì còn bước chưa hoàn tác",
                        sid.0
                    ));
                }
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

/// Thư mục bị giữ vì một bước trả `UndoBlocked` (ADR 0014 mục 2.4).
struct Kept {
    path: PathBuf,
    /// Bước đã trả `keep` này và lý do của nó.
    step: usize,
    reason: String,
    /// Số bản ghi file cũ hơn không hoàn tác vì nằm dưới `path`.
    held: usize,
}

/// Đường dẫn của bốn hành động file mà `keep` chặn.
fn file_path(action: &JournalAction) -> Option<&str> {
    match action {
        JournalAction::FileCreated { path }
        | JournalAction::FileReplaced { path, .. }
        | JournalAction::DirCreated { path }
        | JournalAction::DirMetadataChanged { path, .. } => Some(path),
        _ => None,
    }
}

/// Một thành phần đường dẫn để so (giữ nguyên chữ; so bằng [`is_within`]); `\\?\C:` và `C:` như
/// nhau, `\\?\UNC\m\s` và `\\m\s` như nhau.
fn component_key(c: Component) -> Option<String> {
    match c {
        Component::Prefix(p) => Some(match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                format!("{}:", char::from(d).to_ascii_uppercase())
            }
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => format!(
                r"\\{}\{}",
                server.to_string_lossy(),
                share.to_string_lossy()
            ),
            _ => p.as_os_str().to_string_lossy().into_owned(),
        }),
        Component::RootDir | Component::CurDir => None,
        Component::ParentDir => Some("..".into()),
        Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
    }
}

/// `path` nằm dưới hoặc bằng `keep`, so theo **thành phần** (`C:\App` không chứa `C:\App2`).
/// Không so chắc được (có `..`, `keep` không tuyệt đối) thì coi là nằm dưới: giữ file thừa an toàn
/// hơn xóa file thứ khác đang dùng. Khớp là giữ lại (chặn hoàn tác), nên so từng thành phần theo
/// bậc **lỏng** của `tos_model::name` (P6-3): không bỏ sót tên NTFS coi là một (`ΑΣ`/`ασ`).
fn is_within(path: &Path, keep: &Path) -> bool {
    let keys = |p: &Path| p.components().filter_map(component_key).collect::<Vec<_>>();
    let (p, k) = (keys(path), keys(keep));
    let dotdot = |v: &[String]| v.iter().any(|c| c == "..");
    if dotdot(&p) || dotdot(&k) || !keep.is_absolute() {
        return true;
    }
    p.len() >= k.len() && p.iter().zip(&k).all(|(a, b)| eq_name_loose(a, b))
}

/// Hoàn tác một bước; lỗi thì thêm vào `failures`. Bước bị chặn (`UndoBlocked`) thì trả lý do và
/// `keep`.
fn undo_step(
    appliers: &[&dyn Applier],
    i: usize,
    entry: &JournalEntry,
    failures: &mut Vec<String>,
) -> Option<(String, Vec<PathBuf>)> {
    let Some(applier) = appliers.iter().find(|a| a.name() == entry.owner) else {
        failures.push(format!(
            "bước {i}: không có bộ áp dụng \"{}\" để hoàn tác",
            entry.owner
        ));
        return None;
    };
    match applier.undo(entry) {
        Ok(()) => None,
        // Khớp trước khi đổi lỗi thành chuỗi (ADR 0014 mục 2.4).
        Err(ModelError::UndoBlocked { reason, keep }) => {
            tracing::warn!(step = i, owner = %entry.owner, "undo blocked");
            failures.push(format!("bước {i}: {reason}"));
            Some((reason, keep))
        }
        Err(e) => {
            tracing::error!(step = i, owner = %entry.owner, os_code = ?crate::received::os_code(&e), "undo failed");
            failures.push(format!("bước {i}: {e}"));
            None
        }
    }
}

/// Dòng là một đối tượng JSON đầy đủ (không phải ghi dở).
fn is_json_object(line: &[u8]) -> bool {
    matches!(
        serde_json::from_slice::<serde_json::Value>(line),
        Ok(serde_json::Value::Object(_))
    )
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
            let path = file_path(&entry.action).unwrap().to_string();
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

    /// ADR 0009 mục 4: dòng cuối đầy đủ mang bước lạ (bản mới hơn ghi) là lỗi, không cắt.
    #[test]
    fn unknown_step_at_tail_is_an_error_not_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        drop(j);
        let path = dir.path().join(JOURNAL_FILE);
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(br#"{"owner":"moi","user":null,"action":{"type":"tuong_lai","x":1}}"#)
            .unwrap();
        f.write_all(b"\n").unwrap();
        drop(f);
        let len = fs::metadata(&path).unwrap().len();
        let err = FileJournal::resume(dir.path()).err().unwrap().to_string();
        assert!(err.contains("bản Transfer OS mới hơn"), "{err}");
        assert_eq!(fs::metadata(&path).unwrap().len(), len, "không được cắt");
        // Cùng dòng đó mà thiếu xuống dòng (ghi dở) thì vẫn được cắt như cũ.
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        assert_eq!(
            FileJournal::resume(dir.path()).unwrap().entries(),
            &[entry("rec", "a")]
        );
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

    /// Liên kết thư mục `link` → `target` (junction trên Windows).
    fn dir_link(target: &Path, link: &Path) {
        #[cfg(windows)]
        {
            let made = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .unwrap();
            assert!(made.status.success(), "mklink /J");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    /// Mục cài sẵn trong thư mục journal hay `backup/` (user thường tạo được trong ProgramData):
    /// DACL riêng được bảo vệ, chủ sở hữu lạ, liên kết → không mở journal, không ghi gì thêm.
    /// Journal bình thường (mục chủ BA, DACL kế thừa) vẫn mở lại được.
    #[test]
    fn refuses_planted_entries() {
        use crate::applier::fake::FakeOps;

        const DIR_SDDL: &str = "O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";
        const OURS: &str = "O:BAG:SYD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)";
        const PLANTED_PROTECTED: &str = "O:BAD:P(A;;FA;;;BA)(A;;FR;;;S-1-5-21-1-2-3-1001)";
        const FOREIGN_OWNER: &str = "O:S-1-5-21-1-2-3-1001D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)";

        let setup = || {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("journal");
            let ops = FakeOps::default();
            let mut j = FileJournal::start_with(&dir, &ops).unwrap();
            j.record(entry("rec", "a")).unwrap();
            let backup_file = j.reserve_backup().unwrap();
            drop(j);
            ops.write_meta(&dir, Some(DIR_SDDL), 0).unwrap();
            ops.write_meta(&dir.join(BACKUP_DIR), Some(DIR_SDDL), 0)
                .unwrap();
            for p in [dir.join(JOURNAL_FILE), backup_file] {
                ops.write_meta(&p, Some(OURS), 0).unwrap();
            }
            (root, dir, ops)
        };
        let journal_bytes = |dir: &Path| fs::read(dir.join(JOURNAL_FILE)).unwrap();

        // Bình thường: mở lại được, cả khi không có ACL để kiểm (FsOps không có SDDL).
        let (_root, dir, ops) = setup();
        assert_eq!(
            FileJournal::resume_with(&dir, &ops)
                .unwrap()
                .entries()
                .len(),
            1
        );
        let plain = FakeOps::default();
        assert_eq!(
            FileJournal::resume_with(&dir, &plain)
                .unwrap()
                .entries()
                .len(),
            1
        );

        // `journal.jsonl` có DACL được bảo vệ, hay chủ sở hữu lạ.
        for sddl in [PLANTED_PROTECTED, FOREIGN_OWNER] {
            let (_root, dir, ops) = setup();
            let before = journal_bytes(&dir);
            ops.write_meta(&dir.join(JOURNAL_FILE), Some(sddl), 0)
                .unwrap();
            let err = FileJournal::resume_with(&dir, &ops).err().unwrap();
            assert!(err.to_string().contains("mục lạ"), "{err}");
            assert!(err.to_string().contains(JOURNAL_FILE), "{err}");
            assert!(FileJournal::start_with(&dir, &ops).is_err());
            assert_eq!(journal_bytes(&dir), before, "không ghi thêm gì");
        }

        // Thư mục chưa có journal: file cài sẵn trong `backup/` → không tạo `journal.jsonl`.
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("journal");
        fs::create_dir_all(dir.join(BACKUP_DIR)).unwrap();
        let planted = dir.join(BACKUP_DIR).join("00000000");
        fs::write(&planted, "").unwrap();
        let ops = FakeOps::default();
        ops.write_meta(&planted, Some(PLANTED_PROTECTED), 0)
            .unwrap();
        assert!(FileJournal::start_with(&dir, &ops).is_err());
        assert!(!dir.join(JOURNAL_FILE).exists());
        assert_eq!(fs::read(&planted).unwrap(), b"");

        // Thư mục con lạ (không phải `backup/`) chủ sở hữu lạ.
        let (_root, dir, ops) = setup();
        let sub = dir.join("khac");
        fs::create_dir(&sub).unwrap();
        ops.write_meta(&sub, Some(FOREIGN_OWNER), 0).unwrap();
        assert!(FileJournal::resume_with(&dir, &ops).is_err());

        // Junction trong `backup/` (trỏ ra ngoài thư mục journal).
        let (root, dir, ops) = setup();
        let outside = root.path().join("ngoai");
        fs::create_dir(&outside).unwrap();
        dir_link(&outside, &dir.join(BACKUP_DIR).join("00000001"));
        let before = journal_bytes(&dir);
        let err = FileJournal::resume_with(&dir, &ops).err().unwrap();
        assert!(err.to_string().contains("liên kết"), "{err}");
        assert_eq!(journal_bytes(&dir), before);
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn sddl_parsing() {
        assert_eq!(sddl_owner("O:BAG:SYD:P(A;;FA;;;BA)"), Some("BA"));
        assert_eq!(sddl_owner("O:S-1-5-21-1-2D:AI"), Some("S-1-5-21-1-2"));
        assert_eq!(sddl_owner("G:SYD:P"), None);
        assert!(dacl_protected("O:BAD:PAI(A;OICI;FA;;;BA)"));
        assert!(!dacl_protected("O:BAD:AI(A;ID;FA;;;BA)"));
        assert!(!dacl_protected("O:BAD:NO_ACCESS_CONTROL"));
        assert!(!dacl_protected("O:BA"));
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

    /// Applier cài đặt giả: `undo` của tên trong `blocked` trả `UndoBlocked { keep }`.
    #[cfg(windows)] // chỉ test chỉ-Windows dùng
    struct Blocker {
        undone: RefCell<Vec<String>>,
        blocked: RefCell<Vec<(&'static str, &'static str)>>,
    }

    #[cfg(windows)] // chỉ test chỉ-Windows dùng
    impl Applier for Blocker {
        fn name(&self) -> &'static str {
            "svc"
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
            let JournalAction::Setting { name, .. } = &entry.action else {
                unreachable!()
            };
            self.undone.borrow_mut().push(name.clone());
            match self.blocked.borrow().iter().find(|(n, _)| n == name) {
                Some((_, keep)) => Err(ModelError::UndoBlocked {
                    reason: format!("dịch vụ {name} còn chạy"),
                    keep: vec![PathBuf::from(keep)],
                }),
                None => Ok(()),
            }
        }
    }

    #[cfg(windows)] // chỉ test chỉ-Windows dùng
    fn setting(name: &str) -> JournalEntry {
        JournalEntry {
            owner: "svc".into(),
            user: None,
            action: JournalAction::Setting {
                kind: tos_model::SettingKind::EnvVar,
                name: name.into(),
                undo: serde_json::json!({}),
            },
        }
    }

    #[cfg(windows)] // chỉ test chỉ-Windows dùng
    fn dir(path: &str) -> JournalEntry {
        JournalEntry {
            owner: "rec".into(),
            user: None,
            action: JournalAction::DirCreated { path: path.into() },
        }
    }

    /// ADR 0007 mục 7 ý 3, ADR 0014 mục 2.4: `UndoBlocked { keep }` giữ bản ghi file **cũ hơn**
    /// dưới `keep` (so theo thành phần, không phân biệt hoa thường, kể cả `\\?\`); bản ghi file
    /// ngoài `keep`, bản ghi mới hơn và `Setting` khác vẫn hoàn tác. Journal giữ; hết kẹt thì xong.
    /// Chỉ Windows: đường dẫn kiểu `C:\`, `\\?\` chỉ tách thành phần và là tuyệt đối trên Windows.
    #[cfg(windows)]
    #[test]
    fn undo_blocked_keeps_older_files_under_keep() {
        let d = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(d.path()).unwrap();
        for e in [
            dir(r"C:\App"),
            entry("rec", r"C:\App\a.exe"),
            entry("rec", r"\\?\C:\APP\lib\b.dll"),
            entry("rec", r"C:\App2\c.exe"),
            entry("rec", r"C:\Other\d.txt"),
            setting("A"),
            setting("B"),
            entry("rec", r"C:\App\new.log"),
        ] {
            j.record(e).unwrap();
        }
        let rec = Recorder {
            undone: RefCell::new(vec![]),
            fail: vec![],
        };
        let svc = Blocker {
            undone: RefCell::new(vec![]),
            blocked: RefCell::new(vec![("A", r"c:\app")]),
        };
        let failures = j.rollback(&[&rec, &svc]).unwrap();
        assert_eq!(
            *rec.undone.borrow(),
            [r"C:\App\new.log", r"C:\Other\d.txt", r"C:\App2\c.exe"],
            "mới hơn bản ghi chặn, ngoài keep (C:\\App2 không nằm trong C:\\App)"
        );
        assert_eq!(*svc.undone.borrow(), ["B", "A"], "Setting khác vẫn chạy");
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert_eq!(failures[0], "bước 5: dịch vụ A còn chạy");
        // Lệch đã chấp nhận (phiên điều phối, 2026-12-10): một dòng mỗi `keep`, ghi đủ đường dẫn
        // keep, số mục bị giữ và lý do.
        assert_eq!(
            failures[1],
            r"giữ 3 mục trong c:\app vì bước 5 chưa hoàn tác được: dịch vụ A còn chạy; gỡ kẹt rồi chạy lại hoàn tác"
        );

        // Journal giữ nguyên; hết kẹt thì chạy lại hoàn tác hết và lưu trữ.
        let j = FileJournal::resume(d.path()).unwrap();
        assert_eq!(j.entries().len(), 8);
        rec.undone.borrow_mut().clear();
        svc.blocked.borrow_mut().clear();
        assert!(j.rollback(&[&rec, &svc]).unwrap().is_empty());
        // Điều kiện của lead chính (#110): bản ghi bị giữ vẫn nằm trong journal và được hoàn tác
        // khi chạy lại sau khi gỡ nguyên nhân.
        assert_eq!(
            *rec.undone.borrow(),
            [
                r"C:\App\new.log",
                r"C:\Other\d.txt",
                r"C:\App2\c.exe",
                r"\\?\C:\APP\lib\b.dll",
                r"C:\App\a.exe",
                r"C:\App",
            ]
        );
        assert_eq!(FileJournal::resume(d.path()).unwrap().entries().len(), 0);
    }

    /// `UndoBlocked` không có bản ghi file nào dưới `keep`: chỉ lỗi của bước đó, không dòng giữ.
    /// Chỉ Windows: đường dẫn kiểu `C:\`, `\\?\` chỉ tách thành phần và là tuyệt đối trên Windows.
    #[cfg(windows)]
    #[test]
    fn undo_blocked_without_files_reports_only_reason() {
        let d = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(d.path()).unwrap();
        j.record(entry("rec", r"C:\Other\x")).unwrap();
        j.record(setting("A")).unwrap();
        let rec = Recorder {
            undone: RefCell::new(vec![]),
            fail: vec![],
        };
        let svc = Blocker {
            undone: RefCell::new(vec![]),
            blocked: RefCell::new(vec![("A", r"C:\App")]),
        };
        let failures = j.rollback(&[&rec, &svc]).unwrap();
        assert_eq!(failures, ["bước 1: dịch vụ A còn chạy"]);
        assert_eq!(*rec.undone.borrow(), [r"C:\Other\x"]);
    }

    /// Chỉ Windows: đường dẫn kiểu `C:\`, `\\?\` chỉ tách thành phần và là tuyệt đối trên Windows.
    #[cfg(windows)]
    #[test]
    fn is_within_compares_components() {
        let w = |p: &str, k: &str| is_within(Path::new(p), Path::new(k));
        assert!(w(r"C:\App", r"C:\App"));
        assert!(w(r"c:\app\X\y.txt", r"C:\App"));
        assert!(w(r"\\?\C:\App\x", r"C:\App"));
        assert!(w(r"C:\App\x", r"\\?\c:\APP\"));
        assert!(w(r"\\Srv\Share\App\x", r"\\srv\share\app"));
        assert!(!w(r"C:\App2\x", r"C:\App"));
        assert!(!w(r"C:\Ap", r"C:\App"));
        assert!(!w(r"D:\App\x", r"C:\App"));
        // Không so chắc được: coi là nằm dưới (giữ).
        assert!(w(r"C:\Other\..\App\x", r"C:\App"));
        assert!(w(r"C:\Other\x", r"App"));
        // Bậc lỏng (khớp = giữ lại; P6-3): tên NTFS coi là một (`ΑΣ`/`ασ`, mà `to_lowercase` cũ tách vì Σ
        // cuối) và tên `to_lowercase` cũ gộp (Kelvin) đều giữ.
        assert!(w(r"C:\ασ\x", r"C:\ΑΣ"));
        assert!(w("C:\\\u{212A}app\\x", r"C:\kapp"));
        assert!(w(r"\\?\UNC\Srv\Share\App\x", r"\\srv\share\app"));
    }

    /// ADR 0009 mục 4: `ProfileCreated` hoàn tác sau cùng, và chỉ khi các bước khác không lỗi.
    #[test]
    fn profile_step_runs_last_and_only_without_failures() {
        use crate::profile::{ProfileApplier, fake::FakeProfiles};
        let sid = tos_model::Sid("S-1-5-21-1-2-3-1002".into());
        let profile_entry = JournalEntry {
            owner: "profile".into(),
            user: Some(sid.clone()),
            action: JournalAction::ProfileCreated {
                sid: sid.clone(),
                path: r"C:\Users\lan".into(),
                dir_id: format!("{:016x}-{:032x}", 1, 2),
            },
        };
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::resume(dir.path()).unwrap();
        j.record(profile_entry.clone()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        j.record(entry("rec", "b")).unwrap();
        drop(j);

        let profiles = FakeProfiles::default();
        let pa = ProfileApplier::new(&profiles);
        let rec = Recorder {
            undone: RefCell::new(vec![]),
            fail: vec!["a"],
        };
        let failures = FileJournal::resume(dir.path())
            .unwrap()
            .rollback(&[&rec, &pa])
            .unwrap();
        assert!(
            profiles.deleted.borrow().is_empty(),
            "còn lỗi thì giữ hồ sơ"
        );
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[1].contains("Giữ hồ sơ của S-1-5-21-1-2-3-1002"));
        assert_eq!(FileJournal::resume(dir.path()).unwrap().entries().len(), 3);

        let rec = Recorder {
            undone: RefCell::new(vec![]),
            fail: vec![],
        };
        let failures = FileJournal::resume(dir.path())
            .unwrap()
            .rollback(&[&rec, &pa])
            .unwrap();
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(*rec.undone.borrow(), ["b", "a"]);
        assert_eq!(*profiles.deleted.borrow(), [sid.0.as_str()]);
        assert!(
            FileJournal::resume(dir.path())
                .unwrap()
                .entries()
                .is_empty()
        );

        // Xóa hồ sơ lỗi: journal giữ nguyên để chạy lại.
        let mut j = FileJournal::resume(dir.path()).unwrap();
        j.record(profile_entry).unwrap();
        let broken = FakeProfiles {
            fail_delete: true,
            ..Default::default()
        };
        let failures = j.rollback(&[&ProfileApplier::new(&broken)]).unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(FileJournal::resume(dir.path()).unwrap().entries().len(), 1);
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

    /// Quyền áp độc quyền (ADR 0018): journal đang mở thì lần mở thứ hai (tiến trình khác, hay
    /// handle khác cùng tiến trình) bị từ chối với lời báo rõ; bỏ hay lưu trữ journal là nhả.
    #[cfg(windows)]
    #[test]
    fn open_journal_is_exclusive_until_dropped_or_archived() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::start(dir.path()).unwrap();
        j.record(entry("rec", "a")).unwrap();
        let err = FileJournal::resume(dir.path()).err().unwrap().to_string();
        assert!(err.contains("đang có một lần chuyển"), "{err}");
        assert!(FileJournal::start(dir.path()).is_err());
        drop(j);
        let j = FileJournal::resume(dir.path()).unwrap();
        assert_eq!(j.entries(), [entry("rec", "a")]);
        let held = FileJournal::resume(dir.path());
        assert!(held.is_err());
        j.finish().unwrap();
        let j = FileJournal::start(dir.path()).unwrap();
        assert!(j.entries().is_empty());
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
