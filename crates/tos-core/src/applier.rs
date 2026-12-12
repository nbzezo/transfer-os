//! Áp file và thư mục lên máy đích (P1-8): ánh xạ gốc/SID, đổi đường dẫn trong file cấu hình,
//! xử lý trùng tên theo `ConflictPolicy`, không đi theo junction/symlink có sẵn trên máy đích.
//!
//! Ghi một file: (sao lưu bản cũ + `FileReplaced` nếu ghi đè) → `FileCreated(<tên>.<n>.tos-part)`
//! → ghi dữ liệu, thời gian, ACL vào file tạm → `FileCreated(<tên>)` → đổi tên **không ghi đè**.
//! Tên thật không bao giờ chứa bản ghi dở, và file mang tên thật luôn đủ ACL.
//!
//! Kiểm, tạo, đọc, xóa (và `WinFs::rename_no_replace`) mở từng cấp từ gốc ổ theo handle
//! (`tos_win::nofollow`, R-P1-14): cấp nào là liên kết thì từ chối, và junction cài vào giữa lúc
//! kiểm và lúc ghi cũng không kéo việc ghi ra ngoài gốc.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use tos_model::{
    Applier, ApplyContext, ConflictPolicy, DirItem, FileItem, Item, ItemData, ItemKind, ItemResult,
    ItemStatus, Journal, JournalAction, JournalEntry, LogicalPath, ModelError, Sid, remap_sddl,
};

use crate::journal::io_at;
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
    /// Đổi tên trong cùng thư mục, lỗi nếu `to` đã có (kể cả file chỉ đọc ở `from`).
    /// tos-win: `MoveFileExW(from, to, 0)` (không `MOVEFILE_REPLACE_EXISTING`).
    fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), ModelError>;
    /// Khóa thư mục journal/sao lưu: DACL được bảo vệ, chỉ Administrators + SYSTEM, kế thừa xuống
    /// con (ADR 0007 mục 5, ADR 0008 mục 6). Lỗi thì journal không được mở.
    /// tos-win: `backup::protect_dir` (`SetSecurityInfo`, không đi theo reparse point).
    fn protect_dir(&self, dir: &Path) -> Result<(), ModelError>;
    /// Mở/tạo gốc dữ liệu `data_dir` (`%ProgramData%\TransferOS`) và sáu mục con chỉ admin (CP-7, ADR 0018 mục 9).
    /// Hợp đồng: chưa có → tạo với security descriptor gắn ngay lúc tạo; có sẵn và khớp mẫu → không đổi gì; có sẵn mà
    /// lệch mẫu, là liên kết, hay cha không phải `ProgramData` → lỗi (`ModelError::DataDirUntrusted` khi lệch mẫu),
    /// không sửa, không xóa; gọi lại nhiều lần không sao. Mọi điểm ghi đầu tiên vào thư mục dữ liệu (agent, tos-cli)
    /// gọi hàm này trước; journal, kho gói, báo cáo chỉ tạo một cấp bên dưới, không bao giờ tạo gốc.
    /// tos-win: `data_root::open_data_root`. Bản giả của test: [`crate::plain_data_root`].
    fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError>;
}

/// Bản giả của [`FsOps::open_data_root`] **chỉ cho test** (`FsOps` giả): tạo gốc (một cấp, cha phải có sẵn) và mục
/// con bằng std fs, không ACL, không kiểm liên kết. Agent và tos-cli dùng `WinFs` (`tos_win::data_root`).
pub fn plain_data_root(data_dir: &Path) -> Result<(), ModelError> {
    create_one(data_dir)?;
    for c in DATA_CHILDREN {
        create_one(&data_dir.join(c))?;
    }
    Ok(())
}

/// Tên mục con ngay dưới gốc dữ liệu (như `tos_win::data_root::DATA_CHILDREN`; có test giữ khớp trên Windows).
pub const DATA_CHILDREN: [&str; 6] = [
    "incoming", "packages", "journal", "logs", "staging", "reports",
];

/// Tạo đúng một cấp `dir` (cha phải có sẵn); đã có thì thôi. Thay `create_dir_all` trên đường dữ liệu: không bao giờ
/// tạo gốc `%ProgramData%\TransferOS` với ACL kế thừa khi bên gọi quên [`FsOps::open_data_root`] (cha thiếu → lỗi).
pub fn create_one(dir: &Path) -> Result<(), ModelError> {
    match std::fs::create_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(crate::journal::io_at(dir)(e)),
    }
}

pub struct FileApplier<'a> {
    ops: &'a dyn FsOps,
}

impl<'a> FileApplier<'a> {
    pub fn new(ops: &'a dyn FsOps) -> Self {
        Self { ops }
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
                if identical(&target, &m, f, rewritable)? {
                    return Ok((
                        ItemStatus::Skipped,
                        Some("máy mới đã có file này (giống hệt)".into()),
                    ));
                }
                match ctx.on_conflict {
                    ConflictPolicy::Skip => {
                        return Ok((
                            ItemStatus::Skipped,
                            Some("máy mới đã có file cùng tên, giữ nguyên".into()),
                        ));
                    }
                    ConflictPolicy::KeepBoth => match keep_both_name(&target, f, rewritable)? {
                        Ok(free) => {
                            note = Some(format!(
                                "máy mới đã có file cùng tên; bản từ máy cũ lưu thành \"{}\"",
                                file_name(&free)
                            ));
                            free
                        }
                        Err(same) => {
                            return Ok((
                                ItemStatus::Skipped,
                                Some(format!("đã có bản giống hệt \"{}\"", file_name(&same))),
                            ));
                        }
                    },
                    ConflictPolicy::Overwrite => {
                        let backup = journal.reserve_backup()?;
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

        let part = free_part_name(&dest)?;
        record(
            journal,
            user,
            JournalAction::FileCreated {
                path: path_str(&part),
            },
        )?;
        write_file(&part, f, data, ctx, rewritable)?;
        self.ops.write_meta(
            &part,
            f.sddl
                .as_deref()
                .map(|s| remap_sddl(s, &ctx.sid_map))
                .as_deref(),
            f.attributes & SETTABLE_ATTRIBUTES,
        )?;
        if !replaced {
            // Ghi đè: `FileReplaced` đã lo tên thật khi hoàn tác.
            record(
                journal,
                user,
                JournalAction::FileCreated {
                    path: path_str(&dest),
                },
            )?;
        }
        self.ops.rename_no_replace(&part, &dest)?;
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
                disk::create_dir(&target)?;
                self.ops.write_meta(&target, sddl.as_deref(), attributes)?;
                Ok((ItemStatus::Done, None))
            }
            Existing::Dir => {
                // Gốc có sẵn (thư mục hồ sơ, ổ): chỉ đổi thuộc tính, không thay DACL của máy mới.
                let sddl = if d.path.rel.is_empty() { None } else { sddl };
                let cur = self.ops.read_meta(&target)?;
                if sddl.as_ref().is_none_or(|s| cur.sddl.as_ref() == Some(s))
                    && cur.attributes & SETTABLE_ATTRIBUTES == attributes
                {
                    return Ok((ItemStatus::Done, None));
                }
                let Some(old_sddl) = cur.sddl else {
                    return Err(ModelError::Other(format!(
                        "không đọc được ACL hiện có của {}; không đổi để còn hoàn tác được",
                        target.display()
                    )));
                };
                record(
                    journal,
                    user,
                    JournalAction::DirMetadataChanged {
                        path: path_str(&target),
                        sddl: Some(old_sddl),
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
            // Nhật ký không có câu lỗi (có đường dẫn người dùng, ADR 0008): chỉ mã mục và mã OS.
            tracing::warn!(id = item.id.0, os_code = ?crate::received::os_code(&e), "apply failed");
            (ItemStatus::Failed, Some(e.to_string()))
        });
        ItemResult {
            id: item.id,
            status,
            message,
        }
    }

    /// Đường dẫn trong journal là tuyệt đối: kiểm **mọi** cấp cha không phải liên kết trước khi
    /// xóa/khôi phục, để một junction cài vào sau không kéo việc xóa ra ngoài gốc.
    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let path = match &entry.action {
            JournalAction::FileCreated { path }
            | JournalAction::FileReplaced { path, .. }
            | JournalAction::DirCreated { path }
            | JournalAction::DirMetadataChanged { path, .. } => Path::new(path),
            _ => {
                return Err(ModelError::Other(
                    "bước này không do bộ áp dụng file ghi".into(),
                ));
            }
        };
        if !no_link_ancestors(path)? {
            return Ok(()); // một cấp cha không còn: không có gì để hoàn tác ở đây
        }
        match &entry.action {
            JournalAction::FileCreated { .. } => remove_file_force(path),
            JournalAction::FileReplaced { backup, .. } => {
                let backup = Path::new(backup);
                if !backup.is_file() {
                    return Err(ModelError::Other(format!(
                        "mất bản sao lưu {} của {}",
                        backup.display(),
                        path.display()
                    )));
                }
                // Xóa trước để không ghi xuyên qua một liên kết đặt vào chỗ file.
                remove_file_force(path)?;
                self.ops.copy_full(backup, path)
            }
            JournalAction::DirCreated { .. } => remove_dir_if_empty(path),
            JournalAction::DirMetadataChanged {
                sddl, attributes, ..
            } => match existing(path)? {
                Existing::Dir => {
                    self.ops
                        .write_meta(path, sddl.as_deref(), attributes & SETTABLE_ATTRIBUTES)
                }
                _ => Ok(()),
            },
            _ => unreachable!("đã lọc ở trên"),
        }
    }
}

enum Existing {
    None,
    Link,
    Dir,
    File(fs::Metadata),
}

/// Mục ở `path`, không đi theo liên kết. Trên Windows mọi cấp cha cũng được mở theo handle: một
/// cấp cha là liên kết → lỗi.
fn existing(path: &Path) -> Result<Existing, ModelError> {
    disk::existing(path)
}

fn link_error(path: &Path) -> ModelError {
    ModelError::Other(format!(
        "{} trên máy mới là liên kết (junction/symlink); không ghi theo liên kết",
        path.display()
    ))
}

/// Mọi cấp cha của `path` (tới gốc ổ) đều là thư mục thật. Liên kết → lỗi;
/// một cấp không tồn tại → `false` (bên dưới không thể có gì).
fn no_link_ancestors(path: &Path) -> Result<bool, ModelError> {
    for dir in path.ancestors().skip(1) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        match existing(dir)? {
            Existing::Dir => {}
            Existing::None => return Ok(false),
            Existing::Link => return Err(link_error(dir)),
            Existing::File(_) => {
                return Err(ModelError::Other(format!(
                    "{} là file, không phải thư mục",
                    dir.display()
                )));
            }
        }
    }
    Ok(true)
}

/// Kiểm gốc và mọi cấp trên nó, rồi từng cấp thư mục cha dưới gốc: cấp nào là liên kết thì dừng,
/// cấp nào thiếu thì tạo (ghi journal trước). Trả đường dẫn đầy đủ của mục.
fn prepare_parents(
    path: &LogicalPath,
    ctx: &ApplyContext,
    journal: &mut dyn Journal,
    user: &Option<Sid>,
) -> Result<PathBuf, ModelError> {
    let target = ctx.resolve(path)?;
    let mut cur = PathBuf::from(&ctx.roots[&path.root]);
    let root_ok = match existing(&cur)? {
        Existing::Dir => no_link_ancestors(&cur)?,
        Existing::Link => return Err(link_error(&cur)),
        _ => false,
    };
    if !root_ok {
        return Err(ModelError::Other(format!(
            "thư mục đích {} không tồn tại trên máy mới",
            cur.display()
        )));
    }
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
                disk::create_dir(&cur)?;
            }
        }
    }
    Ok(target)
}

/// File có sẵn là chính file này: cùng ngày sửa, và cùng kích thước + băm (file cấu hình đã đổi
/// đường dẫn thì nội dung khác bản gốc, chỉ so ngày sửa).
fn identical(
    path: &Path,
    m: &fs::Metadata,
    f: &FileItem,
    rewritable: bool,
) -> Result<bool, ModelError> {
    if file_time(m) != Some(f.modified_ft) {
        return Ok(false);
    }
    if rewritable {
        return Ok(true);
    }
    if m.len() != f.size {
        return Ok(false);
    }
    let Some(want) = &f.blake3 else {
        return Ok(true);
    };
    let mut hasher = blake3::Hasher::new();
    let mut file = disk::open_read(path)?;
    io::copy(&mut file, &mut hasher).map_err(io_at(path))?;
    Ok(hasher.finalize().to_hex().eq_ignore_ascii_case(want))
}

/// "a.txt" → "a (máy cũ).txt", rồi "a (máy cũ 2).txt"... `Ok(tên trống)`, hoặc `Err(tên)` khi
/// đã có một bản giống hệt (chạy lại sau khi chết).
fn keep_both_name(
    path: &Path,
    f: &FileItem,
    rewritable: bool,
) -> Result<Result<PathBuf, PathBuf>, ModelError> {
    let name = file_name(path);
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
        match existing(&candidate)? {
            Existing::None => return Ok(Ok(candidate)),
            Existing::File(m) if identical(&candidate, &m, f, rewritable)? => {
                return Ok(Err(candidate));
            }
            _ => {}
        }
    }
    Err(ModelError::Other(format!(
        "không tìm được tên trống cho {}",
        path.display()
    )))
}

/// `<tên>.<n>.tos-part` chưa có; không bao giờ đụng tới file lạ cùng kiểu tên.
fn free_part_name(dest: &Path) -> Result<PathBuf, ModelError> {
    for n in 0..1000 {
        let mut p = dest.as_os_str().to_owned();
        p.push(format!(".{n}.tos-part"));
        let p = PathBuf::from(p);
        if matches!(existing(&p)?, Existing::None) {
            return Ok(p);
        }
    }
    Err(ModelError::Other(format!(
        "không tìm được tên file tạm cho {}",
        dest.display()
    )))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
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

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Ghi luồng chính (đổi đường dẫn nếu là file cấu hình), từng ADS, rồi thời gian của file.
/// `create_new` không ghi xuyên liên kết và không đè file có sẵn.
fn write_file(
    dest: &Path,
    f: &FileItem,
    data: &mut dyn ItemData,
    ctx: &ApplyContext,
    rewritable: bool,
) -> Result<(), ModelError> {
    let mut out = disk::create_new(dest)?;
    {
        let mut main = data.stream(None)?;
        if rewritable {
            // Không tin `f.size` (manifest từ máy khác): đọc tối đa giới hạn + 1.
            let mut bytes = Vec::new();
            (&mut main)
                .take(MAX_REWRITE_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(io_at(dest))?;
            let name = f.path.rel.rsplit('\\').next().unwrap_or_default();
            match (bytes.len() as u64 <= MAX_REWRITE_BYTES)
                .then(|| rewrite_bytes(&bytes, &ctx.path_rewrites, name))
                .flatten()
            {
                Some(new) => out.write_all(&new).map_err(io_at(dest))?,
                None => {
                    out.write_all(&bytes).map_err(io_at(dest))?;
                    io::copy(&mut main, &mut out).map_err(io_at(dest))?;
                }
            }
        } else {
            io::copy(&mut main, &mut out).map_err(io_at(dest))?;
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
        let stream_path = PathBuf::from(stream_path);
        // shortcut: luồng ADS mở theo đường dẫn (`nofollow` của tos-win không nhận tên có `:`);
        // file chính vừa tạo theo handle nên chỉ còn khe hở ở cấp cha. Đổi khi tos-win mở được
        // ADS theo handle của file.
        let mut s = create_new_path(&stream_path).map_err(io_at(&stream_path))?;
        io::copy(&mut data.stream(Some(&ads.name))?, &mut s).map_err(io_at(&stream_path))?;
        s.sync_all().map_err(io_at(&stream_path))?;
    }
    set_times(&out, f.created_ft, f.modified_ft).map_err(io_at(dest))?;
    out.sync_all().map_err(io_at(dest))
}

/// Tạo file theo đường dẫn (chỉ còn dùng cho luồng ADS); `create_new` không ghi xuyên liên kết
/// ở cấp cuối và không đè file có sẵn. `FILE_FLAG_BACKUP_SEMANTICS`: đã bật SeRestore thì ghi
/// được cả khi ACL vừa đặt theo máy cũ không cho admin ghi.
fn create_new_path(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS
    }
    o.open(path)
}

/// Xóa file (kể cả khi chỉ đọc); không có thì thôi. Liên kết chỉ bị xóa chính nó; thư mục → lỗi.
fn remove_file_force(path: &Path) -> Result<(), ModelError> {
    disk::remove_file(path)
}

/// Thư mục còn file (của người dùng thêm sau, hoặc bước khác chưa hoàn tác được) thì để nguyên.
fn remove_dir_if_empty(path: &Path) -> Result<(), ModelError> {
    match disk::remove_empty_dir(path) {
        Err(ModelError::Io(e)) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {
            tracing::warn!("undo: directory not empty, kept");
            Ok(())
        }
        r => r,
    }
}

/// Thao tác đĩa của applier, không đi theo liên kết. Windows: mở từng cấp từ gốc ổ theo handle.
#[cfg(windows)]
mod disk {
    use super::*;
    use tos_win::nofollow::{self, Open, Remove, Stat};

    /// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`, như `OpenOptions` của std.
    const SHARE: u32 = 0x7;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;

    fn split(path: &Path) -> Result<(PathBuf, PathBuf), ModelError> {
        Ok(nofollow::split_volume(path)?)
    }

    pub(super) fn existing(path: &Path) -> Result<Existing, ModelError> {
        let (root, rel) = split(path)?;
        if rel.as_os_str().is_empty() {
            return Ok(Existing::Dir); // gốc ổ
        }
        Ok(match nofollow::stat_beneath(&root, &rel)? {
            None => Existing::None,
            Some(Stat::Link) => Existing::Link,
            Some(Stat::Dir(_)) => Existing::Dir,
            Some(Stat::File(m)) => Existing::File(m),
        })
    }

    /// File mới để ghi; đã có (kể cả liên kết cùng tên) → lỗi. Mở với
    /// `FILE_OPEN_FOR_BACKUP_INTENT` (như `FILE_FLAG_BACKUP_SEMANTICS`).
    pub(super) fn create_new(path: &Path) -> Result<File, ModelError> {
        let (root, rel) = split(path)?;
        Ok(nofollow::open_beneath(
            &root,
            &rel,
            Open::NewFile,
            FILE_GENERIC_WRITE,
            SHARE,
        )?)
    }

    pub(super) fn open_read(path: &Path) -> Result<File, ModelError> {
        let (root, rel) = split(path)?;
        Ok(nofollow::open_beneath(
            &root,
            &rel,
            Open::File,
            FILE_GENERIC_READ,
            SHARE,
        )?)
    }

    pub(super) fn create_dir(path: &Path) -> Result<(), ModelError> {
        let (root, rel) = split(path)?;
        nofollow::open_beneath(&root, &rel, Open::DirOrCreate, 0, SHARE)?;
        Ok(())
    }

    pub(super) fn remove_file(path: &Path) -> Result<(), ModelError> {
        let (root, rel) = split(path)?;
        Ok(nofollow::remove_beneath(&root, &rel, Remove::File)?)
    }

    /// Còn mục con → `ModelError::Io` với `DirectoryNotEmpty`.
    pub(super) fn remove_empty_dir(path: &Path) -> Result<(), ModelError> {
        let (root, rel) = split(path)?;
        match nofollow::remove_beneath(&root, &rel, Remove::EmptyDir) {
            Err(tos_win::WinError::Io { source, .. })
                if source.kind() == io::ErrorKind::DirectoryNotEmpty =>
            {
                Err(ModelError::Io(source))
            }
            r => Ok(r?),
        }
    }
}

/// Ngoài Windows (chỉ để biên dịch): kiểm cấp cuối bằng `symlink_metadata`.
#[cfg(not(windows))]
mod disk {
    use super::*;

    pub(super) fn existing(path: &Path) -> Result<Existing, ModelError> {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => Ok(Existing::Link),
            Ok(m) if m.is_dir() => Ok(Existing::Dir),
            Ok(m) => Ok(Existing::File(m)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Existing::None),
            Err(e) => Err(io_at(path)(e)),
        }
    }

    pub(super) fn create_new(path: &Path) -> Result<File, ModelError> {
        create_new_path(path).map_err(io_at(path))
    }

    pub(super) fn open_read(path: &Path) -> Result<File, ModelError> {
        File::open(path).map_err(io_at(path))
    }

    pub(super) fn create_dir(path: &Path) -> Result<(), ModelError> {
        fs::create_dir(path).map_err(io_at(path))
    }

    pub(super) fn remove_file(path: &Path) -> Result<(), ModelError> {
        match existing(path)? {
            Existing::None => Ok(()),
            Existing::Dir => Err(ModelError::Other(format!(
                "{} là thư mục, không xóa",
                path.display()
            ))),
            _ => fs::remove_file(path).map_err(io_at(path)),
        }
    }

    pub(super) fn remove_empty_dir(path: &Path) -> Result<(), ModelError> {
        match existing(path)? {
            Existing::None => Ok(()),
            Existing::File(_) => Err(ModelError::Other(format!(
                "{} là file, không phải thư mục đã tạo",
                path.display()
            ))),
            _ => fs::remove_dir(path).map_err(ModelError::Io),
        }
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

fn set_times(file: &File, created_ft: u64, modified_ft: u64) -> io::Result<()> {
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
    file.set_times(times)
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
        /// Giả lập chết ngay trước khi đổi tên file tạm.
        pub fail_rename: std::cell::Cell<bool>,
        /// Thư mục đã khóa bằng `protect_dir`, theo thứ tự gọi.
        pub protected: RefCell<Vec<PathBuf>>,
        /// `protect_dir` lỗi ở các thư mục này.
        pub fail_protect: RefCell<Vec<PathBuf>>,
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

        fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
            if self.fail_rename.get() {
                return Err(ModelError::Other("giả lập mất điện".into()));
            }
            if fs::symlink_metadata(to).is_ok() {
                return Err(ModelError::Other(format!("{} đã có", to.display())));
            }
            fs::rename(from, to)?;
            let mut meta = self.meta.borrow_mut();
            match meta.remove(from) {
                Some(m) => meta.insert(to.to_path_buf(), m),
                None => meta.remove(to),
            };
            Ok(())
        }

        fn protect_dir(&self, dir: &Path) -> Result<(), ModelError> {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(ModelError::Other(format!(
                    "{} không phải thư mục",
                    dir.display()
                )));
            }
            if self.fail_protect.borrow().iter().any(|p| p == dir) {
                return Err(ModelError::Other("giả lập lỗi đặt DACL".into()));
            }
            self.protected.borrow_mut().push(dir.to_path_buf());
            Ok(())
        }

        fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError> {
            crate::plain_data_root(data_dir)
        }
    }
}
