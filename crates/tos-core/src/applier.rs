//! Áp file và thư mục lên máy đích (P1-8): ánh xạ gốc/SID, đổi đường dẫn trong file cấu hình,
//! xử lý trùng tên theo `ConflictPolicy`, không đi theo junction/symlink có sẵn trên máy đích.

use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use tos_model::{
    Applier, ApplyContext, ConflictPolicy, DirItem, FileItem, Item, ItemData, ItemKind, ItemResult,
    ItemStatus, Journal, JournalAction, JournalEntry, LogicalPath, ModelError, Sid, remap_sddl,
};

use crate::rewrite::{MAX_REWRITE_BYTES, is_config_file, rewrite_bytes};

/// `Applier::name()` của bộ áp dụng file/thư mục, ghi trong `JournalEntry::owner`.
pub const FILE_APPLIER: &str = "file";

/// FILE_ATTRIBUTE_* đặt được bằng SetFileAttributesW (READONLY, HIDDEN, SYSTEM, ARCHIVE, TEMPORARY,
/// NOT_CONTENT_INDEXED). Bỏ các cờ trạng thái như REPARSE_POINT, OFFLINE, RECALL_ON_DATA_ACCESS.
pub const SETTABLE_ATTRIBUTES: u32 = 0x1 | 0x2 | 0x4 | 0x20 | 0x100 | 0x2000;

/// ACL và thuộc tính hiện tại của một file/thư mục.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Meta {
    pub sddl: Option<String>,
    pub attributes: u32,
}

/// Thao tác cần API Windows thật, làn W cung cấp trong `tos-win`; test dùng bản giả.
pub trait FsOps {
    /// Chép nguyên file kể cả ADS, ACL, thuộc tính, thời gian rồi flush xuống đĩa; ghi đè `to`.
    /// tos-win: `BackupRead` → `BackupWrite` (SeBackup/SeRestore) + `FlushFileBuffers`.
    fn copy_full(&self, from: &Path, to: &Path) -> Result<(), ModelError>;
    /// tos-win: `GetNamedSecurityInfoW` (owner, group, DACL) + `GetFileAttributesW`.
    fn read_meta(&self, path: &Path) -> Result<Meta, ModelError>;
    /// `sddl = None`: giữ ACL hiện có. tos-win: `SetNamedSecurityInfoW` (đặt owner cần SeRestore),
    /// `SetFileAttributesW`. Không đi theo reparse point.
    fn write_meta(
        &self,
        path: &Path,
        sddl: Option<&str>,
        attributes: u32,
    ) -> Result<(), ModelError>;
}

pub struct FileApplier<'a> {
    ops: &'a dyn FsOps,
    backup_dir: PathBuf,
    on_conflict: ConflictPolicy,
    next_backup: Cell<u64>,
}

impl<'a> FileApplier<'a> {
    /// `backup_dir`: thường là `FileJournal::backup_dir()`.
    pub fn new(ops: &'a dyn FsOps, backup_dir: PathBuf, on_conflict: ConflictPolicy) -> Self {
        Self {
            ops,
            backup_dir,
            on_conflict,
            next_backup: Cell::new(0),
        }
    }

    /// Giữ chỗ một tên file sao lưu chưa dùng (kể cả bản của lần chạy trước).
    fn reserve_backup(&self) -> Result<PathBuf, ModelError> {
        let mut n = self.next_backup.get();
        loop {
            let path = self.backup_dir.join(format!("{n:08}"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => {
                    self.next_backup.set(n + 1);
                    return Ok(path);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn apply_file(
        &self,
        f: &FileItem,
        data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
        user: &Option<Sid>,
    ) -> Result<(ItemStatus, Option<String>), ModelError> {
        let data =
            data.ok_or_else(|| ModelError::Other("thiếu dữ liệu của file trong gói".into()))?;
        let target = prepare_parents(&f.path, ctx, journal, user)?;
        let rewritable = !ctx.path_rewrites.is_empty() && is_config_file(&f.path.rel);
        let mut note = None;
        let mut replaced = false;
        let dest = match existing(&target)? {
            Existing::None => target,
            Existing::Link => return Err(link_error(&target)),
            Existing::Dir => {
                return Err(ModelError::Other(format!(
                    "{} đã là thư mục trên máy mới",
                    target.display()
                )));
            }
            Existing::File(m) => {
                if file_time(&m) == Some(f.modified_ft) && (m.len() == f.size || rewritable) {
                    return Ok((
                        ItemStatus::Skipped,
                        Some("máy mới đã có file này (cùng kích thước và ngày sửa)".into()),
                    ));
                }
                match self.on_conflict {
                    ConflictPolicy::Skip => {
                        return Ok((
                            ItemStatus::Skipped,
                            Some("máy mới đã có file cùng tên, giữ nguyên".into()),
                        ));
                    }
                    ConflictPolicy::KeepBoth => {
                        let free = free_name(&target)?;
                        note = Some(format!(
                            "máy mới đã có file cùng tên; bản từ máy cũ lưu thành \"{}\"",
                            free.file_name().unwrap_or_default().to_string_lossy()
                        ));
                        free
                    }
                    ConflictPolicy::Overwrite => {
                        let backup = self.reserve_backup()?;
                        self.ops.copy_full(&target, &backup)?;
                        record(
                            journal,
                            user,
                            JournalAction::FileReplaced {
                                path: path_str(&target),
                                backup: path_str(&backup),
                            },
                        )?;
                        remove_file_force(&target)?;
                        replaced = true;
                        note = Some("đã ghi đè; bản cũ trên máy mới được lưu để hoàn tác".into());
                        target
                    }
                }
            }
        };
        if !replaced {
            record(
                journal,
                user,
                JournalAction::FileCreated {
                    path: path_str(&dest),
                },
            )?;
        }
        // Ghi vào file tạm rồi mới đổi tên: chết giữa chừng thì tên thật không bao giờ chứa bản dở.
        // ACL đặt sau khi đổi tên; chết đúng khe đó thì lần chạy lại coi file là đã có (thiếu ACL).
        let part = part_path(&dest);
        remove_file_force(&part)?;
        write_file(&part, f, data, ctx, rewritable)?;
        fs::rename(&part, &dest)?;
        self.ops.write_meta(
            &dest,
            f.sddl
                .as_deref()
                .map(|s| remap_sddl(s, &ctx.sid_map))
                .as_deref(),
            f.attributes & SETTABLE_ATTRIBUTES,
        )?;
        Ok((ItemStatus::Done, note))
    }

    fn apply_dir(
        &self,
        d: &DirItem,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
        user: &Option<Sid>,
    ) -> Result<(ItemStatus, Option<String>), ModelError> {
        let target = prepare_parents(&d.path, ctx, journal, user)?;
        let sddl = d.sddl.as_deref().map(|s| remap_sddl(s, &ctx.sid_map));
        let attributes = d.attributes & SETTABLE_ATTRIBUTES;
        match existing(&target)? {
            Existing::Link => Err(link_error(&target)),
            Existing::File(_) => Err(ModelError::Other(format!(
                "{} đã là file trên máy mới",
                target.display()
            ))),
            Existing::None => {
                record(
                    journal,
                    user,
                    JournalAction::DirCreated {
                        path: path_str(&target),
                    },
                )?;
                fs::create_dir(&target)?;
                self.ops.write_meta(&target, sddl.as_deref(), attributes)?;
                Ok((ItemStatus::Done, None))
            }
            Existing::Dir => {
                let cur = self.ops.read_meta(&target)?;
                if sddl.as_ref().is_none_or(|s| cur.sddl.as_ref() == Some(s))
                    && cur.attributes & SETTABLE_ATTRIBUTES == attributes
                {
                    return Ok((ItemStatus::Done, None));
                }
                record(
                    journal,
                    user,
                    JournalAction::DirMetadataChanged {
                        path: path_str(&target),
                        sddl: cur.sddl,
                        attributes: cur.attributes,
                    },
                )?;
                self.ops.write_meta(&target, sddl.as_deref(), attributes)?;
                Ok((ItemStatus::Done, None))
            }
        }
    }
}

impl Applier for FileApplier<'_> {
    fn name(&self) -> &'static str {
        FILE_APPLIER
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::File(_) | ItemKind::Directory(_))
    }

    fn apply(
        &self,
        item: &Item,
        data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        let user = item
            .owner
            .as_ref()
            .map(|s| ctx.sid_map.get(s).unwrap_or(s).clone());
        let result = match &item.kind {
            ItemKind::File(f) => self.apply_file(f, data, ctx, journal, &user),
            ItemKind::Directory(d) => self.apply_dir(d, ctx, journal, &user),
            _ => Err(ModelError::Other(
                "bộ áp dụng file không xử lý loại mục này".into(),
            )),
        };
        let (status, message) = result.unwrap_or_else(|e| {
            tracing::warn!(id = item.id.0, error = %e, "apply failed");
            (ItemStatus::Failed, Some(e.to_string()))
        });
        ItemResult {
            id: item.id,
            status,
            message,
        }
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        match &entry.action {
            JournalAction::FileCreated { path } => {
                remove_file_force(&part_path(Path::new(path)))?;
                remove_file_force(Path::new(path))
            }
            JournalAction::FileReplaced { path, backup } => {
                let (path, backup) = (Path::new(path), Path::new(backup));
                if !backup.is_file() {
                    return Err(ModelError::Other(format!(
                        "mất bản sao lưu {} của {}",
                        backup.display(),
                        path.display()
                    )));
                }
                // Xóa trước để không ghi xuyên qua một liên kết đặt vào chỗ file.
                remove_file_force(&part_path(path))?;
                remove_file_force(path)?;
                self.ops.copy_full(backup, path)
            }
            JournalAction::DirCreated { path } => remove_dir_if_empty(Path::new(path)),
            JournalAction::DirMetadataChanged {
                path,
                sddl,
                attributes,
            } => match existing(Path::new(path))? {
                Existing::Dir => self.ops.write_meta(
                    Path::new(path),
                    sddl.as_deref(),
                    attributes & SETTABLE_ATTRIBUTES,
                ),
                _ => Ok(()),
            },
            _ => Err(ModelError::Other(
                "bước này không do bộ áp dụng file ghi".into(),
            )),
        }
    }
}

enum Existing {
    None,
    Link,
    Dir,
    File(fs::Metadata),
}

/// Không đi theo liên kết: `is_symlink` của std đúng với cả symlink và junction (mount point).
fn existing(path: &Path) -> Result<Existing, ModelError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Ok(Existing::Link),
        Ok(m) if m.is_dir() => Ok(Existing::Dir),
        Ok(m) => Ok(Existing::File(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Existing::None),
        Err(e) => Err(e.into()),
    }
}

fn link_error(path: &Path) -> ModelError {
    ModelError::Other(format!(
        "{} trên máy mới là liên kết (junction/symlink); không ghi theo liên kết",
        path.display()
    ))
}

/// Kiểm từng cấp thư mục cha dưới gốc: cấp nào là liên kết thì dừng, cấp nào thiếu thì tạo
/// (ghi journal trước). Trả đường dẫn đầy đủ của mục.
///
/// shortcut: kiểm-rồi-mở bằng std có khe hở (race) giữa `symlink_metadata` và lúc tạo file;
/// thay bằng mở từng cấp theo handle (`NtCreateFile` tương đối + `FILE_FLAG_OPEN_REPARSE_POINT`)
/// khi tos-win có API đó.
fn prepare_parents(
    path: &LogicalPath,
    ctx: &ApplyContext,
    journal: &mut dyn Journal,
    user: &Option<Sid>,
) -> Result<PathBuf, ModelError> {
    let target = ctx.resolve(path)?;
    let mut cur = PathBuf::from(&ctx.roots[&path.root]);
    let parts: Vec<&str> = path.rel.split('\\').filter(|p| !p.is_empty()).collect();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push(part);
        match existing(&cur)? {
            Existing::Dir => {}
            Existing::Link => return Err(link_error(&cur)),
            Existing::File(_) => {
                return Err(ModelError::Other(format!(
                    "{} trên máy mới là file, không phải thư mục",
                    cur.display()
                )));
            }
            Existing::None => {
                record(
                    journal,
                    user,
                    JournalAction::DirCreated {
                        path: path_str(&cur),
                    },
                )?;
                fs::create_dir(&cur)?;
            }
        }
    }
    Ok(target)
}

/// "a.txt" → "a (máy cũ).txt", rồi "a (máy cũ 2).txt"...
fn free_name(path: &Path) -> Result<PathBuf, ModelError> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (&*name, String::new()),
    };
    for n in 1..1000 {
        let tag = if n == 1 {
            "máy cũ".to_string()
        } else {
            format!("máy cũ {n}")
        };
        let candidate = path.with_file_name(format!("{stem} ({tag}){ext}"));
        if matches!(existing(&candidate)?, Existing::None) {
            return Ok(candidate);
        }
    }
    Err(ModelError::Other(format!(
        "không tìm được tên trống cho {}",
        path.display()
    )))
}

fn record(
    journal: &mut dyn Journal,
    user: &Option<Sid>,
    action: JournalAction,
) -> Result<(), ModelError> {
    journal.record(JournalEntry {
        owner: FILE_APPLIER.into(),
        user: user.clone(),
        action,
    })
}

/// File tạm cạnh file đích trong lúc ghi.
fn part_path(dest: &Path) -> PathBuf {
    let mut p = dest.as_os_str().to_owned();
    p.push(".tos-part");
    PathBuf::from(p)
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Ghi luồng chính (đổi đường dẫn nếu là file cấu hình), từng ADS, rồi thời gian của file.
/// `dest` vừa được xóa: `create_new` không ghi xuyên liên kết.
fn write_file(
    dest: &Path,
    f: &FileItem,
    data: &mut dyn ItemData,
    ctx: &ApplyContext,
    rewritable: bool,
) -> Result<(), ModelError> {
    let mut out = OpenOptions::new().write(true).create_new(true).open(dest)?;
    {
        let mut main = data.stream(None)?;
        if rewritable && f.size <= MAX_REWRITE_BYTES {
            let mut bytes = Vec::new();
            main.read_to_end(&mut bytes)?;
            match rewrite_bytes(&bytes, &ctx.path_rewrites) {
                Some(new) => out.write_all(&new)?,
                None => out.write_all(&bytes)?,
            }
        } else {
            io::copy(&mut main, &mut out)?;
        }
    }
    for ads in &f.alt_streams {
        if ads.name.is_empty() || ads.name.contains([':', '\\', '/', '\0']) {
            return Err(ModelError::InvalidPath(format!(
                "tên luồng ADS không hợp lệ: {}",
                ads.name
            )));
        }
        let mut stream_path = dest.as_os_str().to_owned();
        stream_path.push(format!(":{}", ads.name));
        let mut s = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stream_path)?;
        io::copy(&mut data.stream(Some(&ads.name))?, &mut s)?;
        s.sync_all()?;
    }
    set_times(&out, f.created_ft, f.modified_ft)?;
    out.sync_all()?;
    Ok(())
}

/// Xóa file (bỏ cờ chỉ đọc nếu có); không có thì thôi. Liên kết chỉ bị xóa chính nó.
fn remove_file_force(path: &Path) -> Result<(), ModelError> {
    match existing(path)? {
        Existing::None => Ok(()),
        Existing::Dir => Err(ModelError::Other(format!(
            "{} là thư mục, không xóa",
            path.display()
        ))),
        Existing::Link => Ok(fs::remove_file(path).or_else(|_| fs::remove_dir(path))?),
        Existing::File(m) => {
            if m.permissions().readonly() {
                let mut p = m.permissions();
                #[allow(clippy::permissions_set_readonly_false)] // chỉ bỏ cờ READONLY của Windows
                p.set_readonly(false);
                fs::set_permissions(path, p)?;
            }
            Ok(fs::remove_file(path)?)
        }
    }
}

/// Thư mục còn file (của người dùng thêm sau, hoặc bước khác chưa hoàn tác được) thì để nguyên.
fn remove_dir_if_empty(path: &Path) -> Result<(), ModelError> {
    match existing(path)? {
        Existing::None => Ok(()),
        Existing::Link => Ok(fs::remove_dir(path)?),
        Existing::File(_) => Err(ModelError::Other(format!(
            "{} là file, không phải thư mục đã tạo",
            path.display()
        ))),
        Existing::Dir => match fs::remove_dir(path) {
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {
                tracing::warn!(path = %path.display(), "undo: directory not empty, kept");
                Ok(())
            }
            r => Ok(r?),
        },
    }
}

/// FILETIME (100 ns từ 1601) của lần sửa cuối.
fn file_time(m: &fs::Metadata) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        Some(m.last_write_time())
    }
    #[cfg(not(windows))]
    {
        let _ = m;
        None
    }
}

fn set_times(file: &File, created_ft: u64, modified_ft: u64) -> Result<(), ModelError> {
    let mut times = fs::FileTimes::new();
    if let Some(t) = from_filetime(modified_ft) {
        times = times.set_modified(t);
    }
    #[cfg(windows)]
    if let Some(t) = from_filetime(created_ft) {
        use std::os::windows::fs::FileTimesExt;
        times = times.set_created(t);
    }
    #[cfg(not(windows))]
    let _ = created_ft;
    Ok(file.set_times(times)?)
}

fn from_filetime(ft: u64) -> Option<std::time::SystemTime> {
    const UNIX_EPOCH_FT: u64 = 116_444_736_000_000_000;
    let since = ft.checked_sub(UNIX_EPOCH_FT)?;
    let d = std::time::Duration::new(since / 10_000_000, (since % 10_000_000) as u32 * 100);
    std::time::UNIX_EPOCH.checked_add(d)
}

#[cfg(test)]
pub(crate) mod fake {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    /// ACL/thuộc tính giữ trong bộ nhớ; chép file bằng std (CopyFileExW chép cả ADS).
    #[derive(Default)]
    pub struct FakeOps {
        pub meta: RefCell<BTreeMap<PathBuf, Meta>>,
    }

    impl FsOps for FakeOps {
        fn copy_full(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
            fs::copy(from, to)?;
            OpenOptions::new().write(true).open(to)?.sync_all()?;
            let mut meta = self.meta.borrow_mut();
            match meta.get(from).cloned() {
                Some(m) => meta.insert(to.to_path_buf(), m),
                None => meta.remove(to),
            };
            Ok(())
        }

        fn read_meta(&self, path: &Path) -> Result<Meta, ModelError> {
            fs::symlink_metadata(path)?;
            Ok(self.meta.borrow().get(path).cloned().unwrap_or_default())
        }

        fn write_meta(
            &self,
            path: &Path,
            sddl: Option<&str>,
            attributes: u32,
        ) -> Result<(), ModelError> {
            fs::symlink_metadata(path)?;
            let mut meta = self.meta.borrow_mut();
            let m = meta.entry(path.to_path_buf()).or_default();
            if let Some(s) = sddl {
                m.sddl = Some(s.to_string());
            }
            m.attributes =
                (m.attributes & !SETTABLE_ATTRIBUTES) | (attributes & SETTABLE_ATTRIBUTES);
            Ok(())
        }
    }
}
