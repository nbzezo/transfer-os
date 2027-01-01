//! Duyệt file một gốc (P1-2) ra `FileItem`/`DirItem`, Phụ lục A.3.
//!
//! - Không đi theo junction/symlink/mọi reparse point (quyết định từ thuộc tính trong dữ liệu
//!   liệt kê thư mục, không mở file); handle đọc metadata mở với `FILE_FLAG_OPEN_REPARSE_POINT`.
//! - Bỏ file/thư mục đám mây chưa có trên máy (OneDrive `RECALL_ON_*`, `OFFLINE`, `PINNED`...),
//!   không mở dữ liệu nên không kích tải.
//! - Đường dẫn `\\?\` (dài hơn 260 ký tự được).
//! - Duyệt trong bản chụp VSS: bản chụp không đổi, nên kiểm reparse lúc duyệt là đủ.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use tos_model::{AltStream, DirItem, FileItem, ItemKind, LogicalPath};
use windows::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, HANDLE,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_PINNED,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_UNPINNED, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_STREAM_INFO, FileStreamInfo, GetFileInformationByHandleEx, READ_CONTROL,
};
use windows::core::PWSTR;

use crate::{Ctx, LocalMem, Result, WinError, verbatim};

/// File/thư mục đám mây hoặc HSM: dữ liệu (hoặc danh sách con) có thể chưa nằm trên máy,
/// mở ra là kích tải. OneDrive không chép, chỉ nhắc đăng nhập (P2-14).
pub(crate) const CLOUD_ATTRS: u32 = FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0
    | FILE_ATTRIBUTE_PINNED.0
    | FILE_ATTRIBUTE_UNPINNED.0;
pub(crate) const REPARSE: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0;
pub(crate) const SHARE_ALL: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0;
/// Mở được thư mục, qua ACL nếu đã bật SeBackup/SeRestore, không đi theo reparse point.
pub(crate) const OPEN_FLAGS: u32 = FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0;

/// Loại trừ mặc định, so với đường dẫn logic (`rel`), không phân biệt hoa thường.
/// `*` khớp một phần tên; `**\` ở đầu = ở bất kỳ độ sâu nào.
pub const DEFAULT_EXCLUDES: &[&str] = &[
    r"**\$Recycle.Bin",
    r"**\System Volume Information",
    r"**\Thumbs.db",
    // File khóa tạm của Office.
    r"**\~$*",
    r"pagefile.sys",
    r"hiberfil.sys",
    r"swapfile.sys",
    // Hive của user: chuyển qua registry, không chép file.
    r"NTUSER.DAT*",
    r"ntuser.ini",
    r"AppData\Local\Microsoft\Windows\UsrClass.dat*",
    r"AppData\Local\Temp",
    r"AppData\Local\CrashDumps",
    r"AppData\Local\Microsoft\Windows\INetCache",
    r"AppData\Local\Microsoft\Windows\Explorer",
    r"AppData\Local\Microsoft\Windows\WER",
    r"AppData\Local\Packages\*\AC\INetCache",
    r"AppData\Local\Mozilla\Firefox\Profiles\*\cache2",
];

/// Trình duyệt nhân Chromium: `AppData\Local\<trình duyệt>\User Data\<hồ sơ>\<cache>`.
const CHROMIUM: &[&str] = &[
    r"Google\Chrome",
    r"Microsoft\Edge",
    r"CocCoc\Browser",
    r"BraveSoftware\Brave-Browser",
];
const CHROMIUM_CACHES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    r"Service Worker\CacheStorage",
];

/// Danh sách mẫu loại trừ đã tách thành từng phần, chữ thường.
#[derive(Clone, Debug)]
pub struct Exclusions(Vec<Vec<String>>);

impl Exclusions {
    pub fn new<S: AsRef<str>>(patterns: impl IntoIterator<Item = S>) -> Self {
        Self(
            patterns
                .into_iter()
                .map(|p| p.as_ref().split('\\').map(str::to_lowercase).collect())
                .collect(),
        )
    }

    /// Thêm mẫu (cùng cú pháp `new`), ví dụ mặc định + thư mục đồng bộ đám mây của một gốc
    /// (`CloudExclusions::patterns_for`), để `walk` cắt ngay khi duyệt.
    pub fn with<S: AsRef<str>>(mut self, extra: impl IntoIterator<Item = S>) -> Self {
        self.0.extend(Self::new(extra).0);
        self
    }

    /// `rel`: đường dẫn logic tương đối với gốc, phân cách `\`.
    pub fn matches(&self, rel: &str) -> bool {
        let parts: Vec<String> = rel.split('\\').map(str::to_lowercase).collect();
        self.0.iter().any(|pat| match pat.split_first() {
            Some((first, rest)) if first == "**" => {
                parts.len() >= rest.len() && parts_match(rest, &parts[parts.len() - rest.len()..])
            }
            _ => parts_match(pat, &parts),
        })
    }
}

impl Default for Exclusions {
    fn default() -> Self {
        let chromium = CHROMIUM.iter().flat_map(|b| {
            CHROMIUM_CACHES
                .iter()
                .map(move |c| format!(r"AppData\Local\{b}\User Data\*\{c}"))
        });
        Self::new(
            DEFAULT_EXCLUDES
                .iter()
                .map(|s| s.to_string())
                .chain(chromium),
        )
    }
}

fn parts_match(pat: &[String], parts: &[String]) -> bool {
    pat.len() == parts.len()
        && pat
            .iter()
            .zip(parts)
            .all(|(p, s)| glob(p.as_bytes(), s.as_bytes()))
}

/// `*` khớp mọi chuỗi (an toàn với UTF-8: byte `*` không xuất hiện trong ký tự nhiều byte).
fn glob(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| glob(rest, &s[i..])),
        Some((c, rest)) => s.first() == Some(c) && glob(rest, &s[1..]),
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Walk {
    /// Cha luôn đứng trước con. Không gồm chính thư mục gốc.
    pub items: Vec<ItemKind>,
    /// Tổng dung lượng file (nội dung chính + ADS).
    pub total_bytes: u64,
    pub skipped: Vec<Skipped>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Skipped {
    pub path: PathBuf,
    pub reason: SkipReason,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SkipReason {
    Excluded,
    Link,
    Cloud,
    BadName,
    Error(String),
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Excluded => f.write_str("nằm trong danh sách loại trừ (file tạm, cache...)"),
            Self::Link => f.write_str("là liên kết (junction/symlink), không đi theo"),
            Self::Cloud => f.write_str("là file đám mây (OneDrive...), không tải về"),
            Self::BadName => f.write_str("tên không dùng được trên máy khác"),
            Self::Error(e) => write!(f, "không đọc được: {e}"),
        }
    }
}

/// Duyệt `dir`, gắn đường dẫn logic dưới `root` (đường dẫn logic của chính `dir`, ví dụ
/// `Profile(sid)` + `""`, hoặc `Drive('D')` + `"Docs"` cho thư mục Documents đã chuyển sang ổ D).
/// `dir` có thể nằm trong bản chụp VSS. Lỗi từng mục ghi vào `skipped`, không dừng cả lượt.
pub fn walk(dir: &Path, root: &LogicalPath, excludes: &Exclusions) -> Result<Walk> {
    root.validate()
        .map_err(|e| WinError::Invalid(e.to_string()))?;
    let base = verbatim(dir)?;
    check_root(&base)?;
    if !fs::symlink_metadata(&base)
        .ctx(format!("mở {}", dir.display()))?
        .is_dir()
    {
        return Err(WinError::Invalid(format!(
            "không phải thư mục: {}",
            dir.display()
        )));
    }
    let mut walk = Walk::default();
    let mut stack = vec![(base, root.rel.clone())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries = Vec::new();
        match fs::read_dir(&dir) {
            Ok(list) => {
                for entry in list {
                    match entry {
                        Ok(e) => entries.push(e),
                        Err(e) => walk.skip(&dir, SkipReason::Error(e.to_string())),
                    }
                }
            }
            Err(e) => walk.skip(&dir, SkipReason::Error(e.to_string())),
        }
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                walk.skip(&path, SkipReason::BadName);
                continue;
            };
            let child = if rel.is_empty() {
                name
            } else {
                format!(r"{rel}\{name}")
            };
            if excludes.matches(&child) {
                walk.skip(&path, SkipReason::Excluded);
                continue;
            }
            // Trên Windows lấy từ dữ liệu liệt kê thư mục, không mở file.
            let md = match entry.metadata() {
                Ok(md) => md,
                Err(e) => {
                    walk.skip(&path, SkipReason::Error(e.to_string()));
                    continue;
                }
            };
            let attrs = md.file_attributes();
            if attrs & CLOUD_ATTRS != 0 {
                walk.skip(&path, SkipReason::Cloud);
                continue;
            }
            if attrs & REPARSE != 0 {
                walk.skip(&path, SkipReason::Link);
                continue;
            }
            let Ok(logical) = LogicalPath::new(root.root.clone(), child.as_str()) else {
                walk.skip(&path, SkipReason::BadName);
                continue;
            };
            let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
            let (sddl, main_size, alt_streams) = match read_meta(&path, !is_dir) {
                Ok(m) => m,
                Err(e) => {
                    walk.skip(&path, SkipReason::Error(e.to_string()));
                    continue;
                }
            };
            if is_dir {
                walk.items.push(ItemKind::Directory(DirItem {
                    path: logical,
                    attributes: attrs,
                    sddl: Some(sddl),
                }));
                stack.push((path, child));
            } else {
                let size = main_size.unwrap_or(md.file_size());
                walk.total_bytes += size + alt_streams.iter().map(|s| s.size).sum::<u64>();
                walk.items.push(ItemKind::File(FileItem {
                    path: logical,
                    size,
                    attributes: attrs,
                    created_ft: md.creation_time(),
                    modified_ft: md.last_write_time(),
                    sddl: Some(sddl),
                    alt_streams,
                    blake3: None,
                }));
            }
        }
    }
    Ok(walk)
}

/// Kiểm gốc đúng như [`walk`] làm trước khi duyệt ([`check_root`]): `dir` và mọi thư mục cha dưới điểm gắn volume
/// không là reparse point (junction, symlink) hay thư mục đám mây. Cho bên gọi tự liệt kê một cây trên bản chụp (đếm
/// mục, tìm tệp) mà không đi ra ngoài bản chụp qua liên kết (P5-1b). Lỗi có đường dẫn: bên gọi không log nguyên văn.
pub fn check_walk_root(dir: &Path) -> Result<()> {
    check_root(&verbatim(dir)?)
}

/// Thuộc tính (lấy từ dữ liệu liệt kê thư mục) của mục mà [`walk`] không đi vào: reparse point hay đám mây/HSM.
pub fn is_link_or_cloud(attributes: u32) -> bool {
    attributes & (REPARSE | CLOUD_ATTRS) != 0
}

/// Gốc và mọi thư mục cha dưới điểm gắn volume không được là reparse point hay thư mục đám mây:
/// junction có thể dẫn ra ngoài bản chụp (về ổ thật), liệt kê thư mục OneDrive có thể kích tải
/// (ghi lên máy nguồn). `symlink_metadata` mở với `FILE_FLAG_OPEN_REPARSE_POINT`, không đi theo.
fn check_root(base: &Path) -> Result<()> {
    let mount = crate::volume_mount(base)?;
    let mount_len = mount
        .as_os_str()
        .to_string_lossy()
        .trim_end_matches('\\')
        .len();
    let mut dir = Some(base);
    while let Some(d) = dir {
        if d.as_os_str().to_string_lossy().trim_end_matches('\\').len() <= mount_len {
            break;
        }
        let attrs = fs::symlink_metadata(d)
            .ctx(format!("mở {}", d.display()))?
            .file_attributes();
        if attrs & (REPARSE | CLOUD_ATTRS) != 0 {
            return Err(WinError::Invalid(format!(
                "Không duyệt {}: {} là liên kết (junction/symlink) hoặc thư mục đám mây (OneDrive). \
                 Hãy chọn thư mục thật mà nó trỏ tới.",
                base.display(),
                d.display()
            )));
        }
        dir = d.parent();
    }
    Ok(())
}

impl Walk {
    fn skip(&mut self, path: &Path, reason: SkipReason) {
        self.skipped.push(Skipped {
            path: path.to_path_buf(),
            reason,
        });
    }
}

/// Handle chỉ có `READ_CONTROL`: không xung đột share mode (đọc được ACL của file đang bị
/// khóa như PST), không đi theo reparse point.
fn open_meta(path: &Path) -> Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL.0)
        .share_mode(SHARE_ALL)
        .custom_flags(OPEN_FLAGS)
        .open(path)
        .ctx(format!("mở {}", path.display()))
}

type Meta = (String, Option<u64>, Vec<AltStream>);

fn read_meta(path: &Path, want_streams: bool) -> Result<Meta> {
    let f = open_meta(path)?;
    let sddl = sddl_of(&f)?;
    let (size, alt) = if want_streams {
        streams(&f)?
    } else {
        (None, Vec::new())
    };
    Ok((sddl, size, alt))
}

/// SDDL (chủ sở hữu, nhóm, DACL) của file/thư mục; dùng cho journal trước khi đổi ACL.
pub fn read_sddl(path: &Path) -> Result<String> {
    sddl_of(&open_meta(&verbatim(path)?)?)
}

fn sddl_of(f: &File) -> Result<String> {
    let info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: handle is open with READ_CONTROL; `sd` receives a LocalAlloc'd descriptor.
    unsafe {
        GetSecurityInfo(
            HANDLE(f.as_raw_handle()),
            SE_FILE_OBJECT,
            info,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .ctx("GetSecurityInfo")?;
    let _sd = LocalMem(sd.0);
    let mut s = PWSTR::null();
    // SAFETY: `sd` is valid until `_sd` drops; `s` receives a LocalAlloc'd string.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut s,
            None,
        )
    }
    .ctx("ConvertSecurityDescriptorToStringSecurityDescriptorW")?;
    let _s = LocalMem(s.0.cast());
    // SAFETY: `s` is a NUL-terminated UTF-16 string from the call above.
    let sddl = unsafe { s.to_string() }.map_err(|e| WinError::Invalid(e.to_string()))?;
    let sids = crate::profile::machine_sids()?;
    Ok(expand_sid_aliases(
        &sddl,
        &sids.account,
        sids.domain.as_deref(),
    ))
}

/// Bí danh SDDL mà Windows tự dùng cho SID gắn với máy (`LA` = Administrator cục bộ RID 500)
/// hoặc domain của máy (`DA` = Domain Admins RID 512...). Sang máy khác chúng chỉ người khác,
/// còn `tos_model::remap_sddl` chỉ thay chuỗi `S-1-…`, nên phải mở rộng thành SID đầy đủ.
/// Bí danh không phụ thuộc máy (`SY`, `BA`, `BU`, `WD`, `CO`...) giữ nguyên.
const MACHINE_ALIASES: &[(&str, u32)] = &[("LA", 500), ("LG", 501)];
const DOMAIN_ALIASES: &[(&str, u32)] = &[
    ("DA", 512),
    ("DU", 513),
    ("DG", 514),
    ("DC", 515),
    ("DD", 516),
    ("CA", 517),
    ("PA", 520),
    ("CN", 522),
    ("AP", 525),
    ("KA", 526),
    ("RS", 553),
];
// shortcut: bí danh của domain gốc forest (`SA`, `EA`, `RO`, `EK`) giữ nguyên; chỉ đúng khi máy
// đích cùng forest. Mở rộng khi cần chuyển máy giữa các forest.

/// Thay bí danh gắn máy/domain bằng SID đầy đủ, chỉ ở vị trí SID (sau `O:`, `G:`, trường thứ 6
/// của ACE), vì cùng hai chữ có thể là quyền (`KA` = KEY_ALL_ACCESS, `DC` = xóa con).
/// `account_sid`: SID của máy; `domain_sid`: SID domain máy tham gia, `None` nếu workgroup.
pub fn expand_sid_aliases(sddl: &str, account_sid: &str, domain_sid: Option<&str>) -> String {
    let expand = |sid: &str| -> String {
        let lookup = |table: &[(&str, u32)], base: Option<&str>| {
            let base = base?;
            table
                .iter()
                .find(|(alias, _)| *alias == sid)
                .map(|(_, rid)| format!("{base}-{rid}"))
        };
        lookup(MACHINE_ALIASES, Some(account_sid))
            .or_else(|| lookup(DOMAIN_ALIASES, domain_sid))
            .unwrap_or_else(|| sid.to_string())
    };
    let mut out = String::with_capacity(sddl.len());
    let mut rest = sddl;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("O:") || rest.starts_with("G:") {
            let token = &rest[2..];
            let len = if token.starts_with("S-") {
                token
                    .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
                    .unwrap_or(token.len())
            } else {
                token.len().min(2)
            };
            out.push_str(&rest[..2]);
            out.push_str(&expand(&token[..len]));
            rest = &token[len..];
        } else if c == '(' {
            // ACE, có thể chứa biểu thức điều kiện lồng ngoặc.
            let mut depth = 0;
            let end = rest
                .char_indices()
                .find_map(|(i, ch)| {
                    depth += match ch {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                    (depth == 0).then_some(i)
                })
                .unwrap_or(rest.len() - 1);
            let mut fields: Vec<String> = rest[1..end].splitn(7, ';').map(str::to_string).collect();
            if let Some(sid) = fields.get_mut(5) {
                *sid = expand(sid);
            }
            out.push('(');
            out.push_str(&fields.join(";"));
            out.push_str(&rest[end..=end]);
            rest = &rest[end + 1..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// (kích thước nội dung chính `::$DATA`, các luồng ADS `:tên:$DATA`). Đọc qua handle nên đúng cả
/// với file đang mở ghi (PST), khi kích thước trong dữ liệu liệt kê thư mục còn cũ.
fn streams(f: &File) -> Result<(Option<u64>, Vec<AltStream>)> {
    // u64: FILE_STREAM_INFO cần căn 8 byte.
    let mut buf = vec![0u64; 512];
    loop {
        // SAFETY: buffer pointer and byte size match; handle is open.
        let r = unsafe {
            GetFileInformationByHandleEx(
                HANDLE(f.as_raw_handle()),
                FileStreamInfo,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
            )
        };
        match r {
            Ok(()) => break,
            Err(e) if e.code() == ERROR_HANDLE_EOF.to_hresult() => return Ok((None, Vec::new())),
            Err(e)
                if (e.code() == ERROR_MORE_DATA.to_hresult()
                    || e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult())
                    && buf.len() < 1 << 20 =>
            {
                buf.resize(buf.len() * 4, 0);
            }
            Err(e) => return Err(e).ctx("GetFileInformationByHandleEx(FileStreamInfo)"),
        }
    }
    let base = buf.as_ptr().cast::<u8>();
    let mut out = Vec::new();
    let mut main = None;
    let mut offset = 0usize;
    loop {
        // SAFETY: the API filled the buffer with a chain of FILE_STREAM_INFO entries;
        // `offset` only follows NextEntryOffset values it wrote, all inside the buffer.
        let (info, name) = unsafe {
            let entry = base.add(offset).cast::<FILE_STREAM_INFO>();
            let info = entry.read_unaligned();
            let name_ptr = std::ptr::addr_of!((*entry).StreamName).cast::<u16>();
            let name = std::slice::from_raw_parts(name_ptr, info.StreamNameLength as usize / 2);
            (info, name)
        };
        let name = String::from_utf16(name)
            .map_err(|_| WinError::Invalid("tên luồng ADS không phải Unicode".into()))?;
        match name
            .strip_prefix(':')
            .and_then(|n| n.strip_suffix(":$DATA"))
        {
            Some("") => main = Some(info.StreamSize as u64),
            Some(n) => out.push(AltStream {
                name: n.to_string(),
                size: info.StreamSize as u64,
            }),
            None => {}
        }
        if info.NextEntryOffset == 0 {
            break;
        }
        offset += info.NextEntryOffset as usize;
    }
    Ok((main, out))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::TempDir;
    use std::process::Command;
    use tos_model::{PathRoot, Sid};
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_FLAGS_AND_ATTRIBUTES, GetFileAttributesW, SetFileAttributesW,
    };
    use windows::core::HSTRING;

    pub(crate) fn add_attributes(path: &Path, attrs: u32) {
        let p = HSTRING::from(verbatim(path).unwrap().as_os_str());
        // SAFETY: NUL-terminated path alive for both calls.
        unsafe {
            let old = GetFileAttributesW(&p);
            SetFileAttributesW(&p, FILE_FLAGS_AND_ATTRIBUTES(old | attrs)).unwrap();
        }
    }

    /// `mklink /J` không cần admin.
    pub(crate) fn junction(link: &Path, target: &Path) {
        let ok = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J lỗi");
    }

    /// Junction ở gốc hoặc ở thư mục cha có thể dẫn ra ngoài bản chụp; thư mục đám mây ở gốc
    /// có thể kích tải. Cả hai phải bị từ chối, không duyệt.
    #[test]
    fn refuses_root_through_junction_or_cloud() {
        let tmp = TempDir::new("tos-test-walk-root").unwrap();
        fs::create_dir_all(tmp.0.join(r"real\sub")).unwrap();
        fs::write(tmp.0.join(r"real\sub\x.txt"), "x").unwrap();
        junction(&tmp.0.join("j"), &tmp.0.join("real"));
        let ex = Exclusions::default();
        for bad in [tmp.0.join("j"), tmp.0.join(r"j\sub")] {
            let err = walk(&bad, &root(), &ex).unwrap_err().to_string();
            assert!(err.contains("liên kết"), "{err}");
        }
        assert_eq!(
            walk(&tmp.0.join("real"), &root(), &ex).unwrap().items.len(),
            2
        );
        fs::create_dir(tmp.0.join("cloud")).unwrap();
        add_attributes(&tmp.0.join("cloud"), FILE_ATTRIBUTE_OFFLINE.0);
        assert!(walk(&tmp.0.join("cloud"), &root(), &ex).is_err());
    }

    fn root() -> LogicalPath {
        LogicalPath::new(PathRoot::Profile(Sid("S-1-5-21-1-2-3-1001".into())), "").unwrap()
    }

    #[test]
    fn expands_machine_and_domain_aliases_only_in_sid_positions() {
        let machine = "S-1-5-21-1-2-3";
        let domain = "S-1-5-21-7-8-9";
        let sddl = concat!(
            "O:LAG:DUD:PAI(A;OICI;FA;;;LA)(A;;0x1200a9;;;LG)(A;;FA;;;SY)(A;;FA;;;BA)",
            "(A;;KA;;;DA)(A;;DC;;;WD)(A;;FA;;;S-1-5-21-1-2-3-1001)",
            "(XA;;FX;;;DC;(WIN://SYSAPPID Contains \"x\"))S:(AU;SA;FA;;;LA)",
        );
        let got = expand_sid_aliases(sddl, machine, Some(domain));
        assert_eq!(
            got,
            concat!(
                "O:S-1-5-21-1-2-3-500G:S-1-5-21-7-8-9-513D:PAI(A;OICI;FA;;;S-1-5-21-1-2-3-500)",
                "(A;;0x1200a9;;;S-1-5-21-1-2-3-501)(A;;FA;;;SY)(A;;FA;;;BA)",
                "(A;;KA;;;S-1-5-21-7-8-9-512)(A;;DC;;;WD)(A;;FA;;;S-1-5-21-1-2-3-1001)",
                "(XA;;FX;;;S-1-5-21-7-8-9-515;(WIN://SYSAPPID Contains \"x\"))",
                "S:(AU;SA;FA;;;S-1-5-21-1-2-3-500)",
            ),
        );
        // Workgroup: không có domain thì bí danh domain giữ nguyên; SID đầy đủ không đổi.
        assert_eq!(
            expand_sid_aliases("O:S-1-5-21-1-2-3-1001G:DUD:(A;;FA;;;DA)", machine, None),
            "O:S-1-5-21-1-2-3-1001G:DUD:(A;;FA;;;DA)"
        );
        // Sau khi mở rộng, remap_sddl của tos-model đổi được cả Administrator cục bộ.
        let map = [(
            Sid(format!("{machine}-500")),
            Sid("S-1-5-21-4-5-6-500".into()),
        )]
        .into();
        let remapped = tos_model::remap_sddl(
            &expand_sid_aliases("O:LAD:(A;;FA;;;LA)", machine, None),
            &map,
        );
        assert_eq!(
            remapped,
            "O:S-1-5-21-4-5-6-500D:(A;;FA;;;S-1-5-21-4-5-6-500)"
        );
    }

    /// SDDL thu thập không còn bí danh gắn máy (CI chạy bằng Administrator RID 500 → `LA`).
    #[test]
    fn collected_sddl_has_no_machine_aliases() {
        let tmp = TempDir::new("tos-test-alias").unwrap();
        let sddl = read_sddl(&tmp.0).unwrap();
        let me = crate::profile::current_user_sid().unwrap();
        assert!(
            sddl.starts_with(&format!("O:{me}")) || sddl.starts_with("O:BA"),
            "{sddl}"
        );
        assert!(!sddl.contains(";LA)") && !sddl.contains("O:LA"), "{sddl}");
    }

    #[test]
    fn exclusion_patterns() {
        let ex = Exclusions::default();
        for yes in [
            r"$RECYCLE.BIN",
            r"Documents\x\$Recycle.Bin",
            r"Pictures\Thumbs.db",
            r"Documents\~$Báo cáo.docx",
            r"NTUSER.DAT.LOG1",
            r"appdata\local\temp",
            r"AppData\Local\Google\Chrome\User Data\Profile 1\Code Cache",
            r"AppData\Local\CocCoc\Browser\User Data\Default\Cache",
            r"AppData\Local\Mozilla\Firefox\Profiles\ab.default\cache2",
        ] {
            assert!(ex.matches(yes), "{yes}");
        }
        for no in [
            r"Documents\NTUSER.DAT",
            r"AppData\Local\Temp2",
            r"Documents\AppData\Local\Temp",
            r"AppData\Local\Google\Chrome\User Data\Default\Bookmarks",
            r"AppData\Local\Google\Chrome\User Data\Default",
            r"Documents\Cache",
        ] {
            assert!(!ex.matches(no), "{no}");
        }
        let ex = Exclusions::default().with([r"OneDrive", r"Documents\Dropbox"]);
        assert!(ex.matches("OneDrive") && ex.matches(r"documents\dropbox"));
        assert!(!ex.matches(r"Documents\Dropbox2") && !ex.matches("Documents"));
        assert_eq!(
            ex.matches(r"AppData\Local\Temp"),
            Exclusions::default().matches(r"AppData\Local\Temp"),
            "giữ mẫu mặc định"
        );
        assert!(Exclusions::new([r"a*b*c"]).matches("aXXbYc"));
        assert!(!Exclusions::new([r"a*b*c"]).matches("aXXbYcd"));
    }

    /// Không cần admin: cây thư mục tạm có ADS, junction, file OFFLINE, tên cấm, đường dẫn > 260.
    #[test]
    fn walks_tree_with_links_streams_and_long_paths() {
        let tmp = TempDir::new("tos-test-walk").unwrap();
        let d = verbatim(&tmp.0).unwrap();
        fs::write(d.join("a.txt"), "hello").unwrap();
        fs::write(
            d.join("a.txt:Zone.Identifier"),
            "[ZoneTransfer]\r\nZoneId=3",
        )
        .unwrap();
        add_attributes(&d.join("a.txt"), FILE_ATTRIBUTE_HIDDEN.0);
        fs::create_dir_all(d.join(r"sub\empty")).unwrap();
        fs::write(d.join(r"sub\b.bin"), vec![7u8; 1000]).unwrap();
        fs::create_dir_all(d.join(r"AppData\Local\Temp")).unwrap();
        fs::write(d.join(r"AppData\Local\Temp\x.tmp"), "x").unwrap();
        let chrome = d.join(r"AppData\Local\Google\Chrome\User Data\Default");
        fs::create_dir_all(chrome.join("Cache")).unwrap();
        fs::write(chrome.join(r"Cache\c"), "c").unwrap();
        fs::write(chrome.join("Bookmarks"), "{}").unwrap();
        fs::write(d.join("Thumbs.db"), "t").unwrap();
        fs::write(d.join("offline.txt"), "o").unwrap();
        add_attributes(&d.join("offline.txt"), FILE_ATTRIBUTE_OFFLINE.0);
        fs::write(d.join("bad."), "b").unwrap();
        let long_dir = (0..6).fold(d.clone(), |p, i| p.join(format!("{i}{}", "d".repeat(50))));
        fs::create_dir_all(&long_dir).unwrap();
        fs::write(long_dir.join("long.txt"), "long").unwrap();
        // Junction trỏ ngược về gốc như "Application Data": đi theo là lặp vô hạn.
        junction(&tmp.0.join("loop"), &tmp.0);

        let walk = walk(&tmp.0, &root(), &Exclusions::default()).unwrap();

        let rels: Vec<&str> = walk
            .items
            .iter()
            .map(|i| match i {
                ItemKind::File(f) => f.path.rel.as_str(),
                ItemKind::Directory(d) => d.path.rel.as_str(),
                _ => unreachable!(),
            })
            .collect();
        let long_rel = (0..6)
            .map(|i| format!("{i}{}", "d".repeat(50)))
            .collect::<Vec<_>>()
            .join("\\");
        let mut expected = vec![
            "a.txt".to_string(),
            "sub".into(),
            r"sub\empty".into(),
            r"sub\b.bin".into(),
            "AppData".into(),
            r"AppData\Local".into(),
            r"AppData\Local\Google".into(),
            r"AppData\Local\Google\Chrome".into(),
            r"AppData\Local\Google\Chrome\User Data".into(),
            r"AppData\Local\Google\Chrome\User Data\Default".into(),
            r"AppData\Local\Google\Chrome\User Data\Default\Bookmarks".into(),
            format!(r"{long_rel}\long.txt"),
        ];
        expected
            .extend((1..=6).map(|n| long_rel.split('\\').take(n).collect::<Vec<_>>().join("\\")));
        let mut got: Vec<String> = rels.iter().map(|s| s.to_string()).collect();
        // Cha đứng trước con.
        for (i, r) in got.iter().enumerate() {
            if let Some((parent, _)) = r.rsplit_once('\\') {
                assert!(
                    got[..i].iter().any(|p| p == parent),
                    "{r} đứng trước {parent}"
                );
            }
        }
        got.sort();
        expected.sort();
        assert_eq!(got, expected);
        assert!(long_rel.len() > 260);

        let a = walk
            .items
            .iter()
            .find_map(|i| match i {
                ItemKind::File(f) if f.path.rel == "a.txt" => Some(f),
                _ => None,
            })
            .unwrap();
        assert_eq!(a.size, 5);
        assert_ne!(a.attributes & FILE_ATTRIBUTE_HIDDEN.0, 0);
        assert_eq!(
            a.alt_streams,
            vec![AltStream {
                name: "Zone.Identifier".into(),
                size: 24
            }]
        );
        assert!(a.sddl.as_deref().unwrap().starts_with("O:"));
        assert_eq!(walk.total_bytes, 5 + 24 + 1000 + 2 + 4);

        let reason = |name: &str| {
            walk.skipped
                .iter()
                .find(|s| s.path.file_name().unwrap() == name)
                .map(|s| s.reason.clone())
        };
        assert_eq!(reason("loop"), Some(SkipReason::Link));
        assert_eq!(reason("offline.txt"), Some(SkipReason::Cloud));
        assert_eq!(reason("bad."), Some(SkipReason::BadName));
        assert_eq!(reason("Temp"), Some(SkipReason::Excluded));
        assert_eq!(reason("Cache"), Some(SkipReason::Excluded));
        assert_eq!(reason("Thumbs.db"), Some(SkipReason::Excluded));
        assert_eq!(walk.skipped.len(), 6, "{:#?}", walk.skipped);
    }

    #[test]
    fn walk_under_subpath_keeps_logical_prefix() {
        let tmp = TempDir::new("tos-test-walk-sub").unwrap();
        fs::write(tmp.0.join("x.txt"), "x").unwrap();
        let root = LogicalPath::new(PathRoot::Drive('D'), "Docs").unwrap();
        let walk = walk(&tmp.0, &root, &Exclusions::default()).unwrap();
        let ItemKind::File(f) = &walk.items[0] else {
            panic!()
        };
        assert_eq!(
            f.path,
            LogicalPath::new(PathRoot::Drive('D'), r"Docs\x.txt").unwrap()
        );
        assert!(super::walk(&tmp.0.join("x.txt"), &root, &Exclusions::default()).is_err());
    }
}
