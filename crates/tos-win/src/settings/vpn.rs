//! Kết nối VPN của user (P2-10): danh bạ `rasphone.pbk` trong `%APPDATA%` của user.
//!
//! - Thu: mỗi user một `SettingItem { kind: Vpn, name: "Kết nối VPN" }` (`owner = SID nguồn`,
//!   `RunContext::User`) nếu `<AppData>\Microsoft\Network\Connections\Pbk\rasphone.pbk` có ít
//!   nhất một mục. Nội dung file đi bằng luồng [`PBK_STREAM`] (ADR 0010, tối đa [`MAX_PBK`]),
//!   payload chỉ giữ tên các mục. Danh bạ chung của máy (`%ProgramData%`) ngoài phạm vi.
//!   Pbk không chứa mật khẩu (LSA/Credential Manager giữ), mật khẩu không đi kèm.
//! - Áp: chỉ trong phiên của user đích (`common::require_session_user`, ADR 0007). Pbk đích tính
//!   từ `FOLDERID_RoamingAppData` của phiên, không lấy từ gói. Tách file theo byte ([`parse_pbk`]),
//!   **chỉ thêm vào cuối** các mục VPN an toàn ([`is_safe_entry`]) chưa có trên máy đích (so tên
//!   không phân biệt hoa thường ASCII), bỏ dòng có khóa chứa `Password`/`Secret`/`PreSharedKey`;
//!   byte của máy đích giữ nguyên. Mục trùng tên giữ bản máy mới; mục không an toàn (DLL, script,
//!   không phải VPN) báo làm tay. Ghi nguyên tử (`common::write_atomic`).
//! - Hoàn tác: chỉ bỏ các khối mình đã thêm còn đúng tên và băm (khối đã bị sửa thì giữ); file do
//!   mình tạo mà còn nguyên → xóa file. Lặp lại được.
//!
//! Giới hạn đã biết:
//! - Tên mục phải là UTF-8 (Windows 10/11 ghi `rasphone.pbk` UTF-8, `Encoding=1`); tiêu đề không
//!   phải UTF-8 = tiêu đề hỏng → cả file không hỗ trợ (làm tay). Không chuyển mã giữa hai máy.
//! - Xuống dòng thêm vào cuối file đích (file cũ thiếu xuống dòng cuối) và thư mục `Pbk` do áp
//!   tạo không bị gỡ khi hoàn tác (vô hại với RAS).
//! - Nối VPN lần đầu sẽ hỏi mật khẩu/chứng chỉ; Transfer OS không đọc, không lưu credential.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::name::eq_name;
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, SettingStream, Sid,
    UserProfile,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

use super::common::{
    collected, decode, encode, require_session_user, setting_of, target_user, to_result, undo_of,
    write_atomic,
};
use super::space::user_folder_drive;
use super::stream::{self, Digest, StageOutcome, reborrow};
use crate::profile::{UserHive, known_folders, to_logical};
use crate::{Ctx, WinError};

/// `Collector::name()`, `Applier::name()`, `JournalEntry::owner`: snake_case của `SettingKind::Vpn`.
pub const NAME: &str = "vpn";

/// `SettingItem::name` của mục (một mục mỗi user).
pub const ITEM_NAME: &str = "Kết nối VPN";

/// Trần kích thước `rasphone.pbk` đi kèm gói; lớn hơn thì không khai luồng (lúc thu) hoặc dừng
/// đọc (lúc áp, đếm byte thực), applier báo làm tay.
pub const MAX_PBK: u64 = 1024 * 1024;

/// Tên luồng chứa `rasphone.pbk` (`SettingStream::name`, `VpnPayload::stream`).
pub const PBK_STREAM: &str = "pbk";

/// Đường dẫn danh bạ dưới `%APPDATA%` (Roaming) của user.
const PBK_REL: &str = r"Microsoft\Network\Connections\Pbk\rasphone.pbk";

/// Độ dài tối đa (ký tự) của tên mục trong danh bạ.
const MAX_NAME: usize = 256;

/// Độ dài tối đa (đơn vị UTF-16) của đường dẫn trong undo.
const MAX_PATH_LEN: usize = 260;

/// Số mục tối đa liệt kê trong payload/undo (chốt an toàn với gói không tin cậy).
const MAX_ENTRIES: usize = 4096;

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Đuôi file trong giá trị làm mục bị coi là không an toàn (chạy mã khi quay số).
const BAD_EXTENSIONS: &[&[u8]] = &[b".exe", b".dll", b".scp", b".cmd", b".bat", b".ps1"];

/// Khóa chứa một trong các chuỗi này (không phân biệt hoa thường) → bỏ dòng khi thêm.
const SECRET_KEYS: &[&[u8]] = &[b"password", b"secret", b"presharedkey"];

/// `SettingItem.payload` của `SettingKind::Vpn`:
///
/// ```json
/// { "entries": ["Office VPN"], "stream": "pbk" }
/// ```
/// - `entries`: tên mọi mục trong `rasphone.pbk` của máy nguồn (để báo làm tay khi thiếu dữ liệu).
/// - `stream`: tên luồng chứa nguyên văn file. Luồng không có trong `SettingItem::streams` = dữ liệu
///   không đi kèm (lớn hơn [`MAX_PBK`], đường dẫn không ánh xạ được): applier báo làm tay.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VpnPayload {
    pub entries: Vec<String>,
    pub stream: String,
}

/// `JournalAction::Setting.undo`:
///
/// ```json
/// { "path": "C:\\Users\\an\\AppData\\Roaming\\Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk",
///   "added": [{ "name": "Office VPN", "blake3": "<64 hex>" }],
///   "created_digest": null }
/// ```
/// - `path`: pbk đã sửa; hoàn tác tính lại từ phiên hiện tại và phải trùng.
/// - `added`: mỗi khối đã thêm (dòng tiêu đề tới hết mục, kèm xuống dòng) với băm BLAKE3 của nó;
///   hoàn tác chỉ bỏ khối còn đúng tên và băm.
/// - `created_digest`: độ dài + băm cả file khi file do lần áp này tạo; hoàn tác xóa file nếu còn
///   khớp. `null` = file đã có từ trước.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VpnUndo {
    pub path: String,
    pub added: Vec<AddedEntry>,
    pub created_digest: Option<Digest>,
}

/// Một khối đã thêm: `{ "name": "Office VPN", "blake3": "<64 hex>" }`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AddedEntry {
    pub name: String,
    pub blake3: String,
}

// ---- tách/gộp pbk (thuần, theo byte) ----

/// Lý do danh bạ không được hỗ trợ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PbkError {
    /// Có BOM UTF-16.
    Utf16,
    /// Dòng bắt đầu bằng `[` ở cột 0 nhưng không phải tiêu đề hợp lệ.
    BadHeader,
    /// Hai mục cùng tên (không phân biệt hoa thường ASCII).
    Duplicate,
}

impl PbkError {
    /// Lý do cho thông báo.
    fn reason(&self) -> &'static str {
        match self {
            Self::Utf16 => "mã hóa UTF-16",
            Self::BadHeader => "tiêu đề mục hỏng",
            Self::Duplicate => "hai mục trùng tên",
        }
    }
}

/// Danh bạ đã tách: `head` (BOM UTF-8 nếu có + phần trước mục đầu) rồi các mục nối liền;
/// `head` + các `block` = nguyên văn file.
#[derive(Debug)]
pub(crate) struct Pbk<'a> {
    pub head: &'a [u8],
    pub entries: Vec<PbkEntry<'a>>,
}

/// Một mục: tên và khối byte từ dòng `[tên]` tới trước dòng tiêu đề kế (kể cả `MEDIA=`, `DEVICE=`).
#[derive(Debug)]
pub(crate) struct PbkEntry<'a> {
    pub name: String,
    pub block: &'a [u8],
}

/// Phần nội dung của dòng (bỏ `\n` và `\r` ngay trước nó).
fn body(line: &[u8]) -> &[u8] {
    let b = line.strip_suffix(b"\n").unwrap_or(line);
    b.strip_suffix(b"\r").unwrap_or(b)
}

/// Tên trong dòng tiêu đề `[tên]` (dòng đã bắt đầu bằng `[`).
fn header_name(line: &[u8]) -> Result<String, PbkError> {
    let b = body(line);
    let inner = b
        .strip_prefix(b"[")
        .and_then(|r| r.strip_suffix(b"]"))
        .ok_or(PbkError::BadHeader)?;
    let name = std::str::from_utf8(inner).map_err(|_| PbkError::BadHeader)?;
    if is_valid_name(name) {
        Ok(name.to_string())
    } else {
        Err(PbkError::BadHeader)
    }
}

/// Tên mục: 1–256 ký tự, không `]`, không ký tự điều khiển.
fn is_valid_name(name: &str) -> bool {
    let n = name.chars().count();
    (1..=MAX_NAME).contains(&n) && !name.chars().any(|c| c == ']' || c.is_control())
}

/// Tách danh bạ theo byte. BOM UTF-16, tiêu đề hỏng hoặc tên trùng → không hỗ trợ.
pub(crate) fn parse_pbk(bytes: &[u8]) -> Result<Pbk<'_>, PbkError> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(PbkError::Utf16);
    }
    let mut pos = if bytes.starts_with(UTF8_BOM) {
        UTF8_BOM.len()
    } else {
        0
    };
    let mut starts: Vec<(usize, String)> = Vec::new();
    for line in bytes[pos..].split_inclusive(|&b| b == b'\n') {
        if line.first() == Some(&b'[') {
            let name = header_name(line)?;
            if starts.iter().any(|(_, n)| n.eq_ignore_ascii_case(&name)) {
                return Err(PbkError::Duplicate);
            }
            starts.push((pos, name));
        }
        pos += line.len();
    }
    let head_end = starts.first().map_or(bytes.len(), |(s, _)| *s);
    let entries = starts
        .iter()
        .enumerate()
        .map(|(i, (start, name))| {
            let end = starts.get(i + 1).map_or(bytes.len(), |(s, _)| *s);
            PbkEntry {
                name: name.clone(),
                block: &bytes[*start..end],
            }
        })
        .collect();
    Ok(Pbk {
        head: &bytes[..head_end],
        entries,
    })
}

/// Các dòng (không kèm xuống dòng) của một khối.
fn lines(block: &[u8]) -> impl Iterator<Item = &[u8]> {
    block.split_inclusive(|&b| b == b'\n').map(body)
}

/// `khóa=giá trị` (tách ở `=` đầu tiên, bỏ khoảng trắng ASCII hai đầu); dòng không có `=` → `None`.
fn key_value(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = line.iter().position(|&b| b == b'=')?;
    Some((line[..i].trim_ascii(), line[i + 1..].trim_ascii()))
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_secret_key(key: &[u8]) -> bool {
    SECRET_KEYS.iter().any(|s| contains_ci(key, s))
}

/// Mục VPN an toàn để chép: có `Type=2` (mọi dòng `Type` đều là 2), không khóa nào chứa `dll` có
/// giá trị, `Script` rỗng hoặc `0`, không giá trị nào chứa `.exe`, `.dll`, `.scp`, `.cmd`, `.bat`,
/// `.ps1` (không phân biệt hoa thường).
pub(crate) fn is_safe_entry(block: &[u8]) -> bool {
    let mut vpn = false;
    for line in lines(block).skip(1) {
        let Some((k, v)) = key_value(line) else {
            continue;
        };
        if k.eq_ignore_ascii_case(b"Type") {
            if v != b"2" {
                return false;
            }
            vpn = true;
        }
        if contains_ci(k, b"dll") && !v.is_empty() {
            return false;
        }
        if k.eq_ignore_ascii_case(b"Script") && !(v.is_empty() || v == b"0") {
            return false;
        }
        if BAD_EXTENSIONS.iter().any(|e| contains_ci(v, e)) {
            return false;
        }
    }
    vpn
}

/// Khối sẽ thêm: các dòng của `block` kết thúc bằng `nl`, bỏ dòng có khóa bí mật (trừ tiêu đề).
fn block_to_add(block: &[u8], nl: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.len() + 16);
    for (i, line) in lines(block).enumerate() {
        if i > 0 && key_value(line).is_some_and(|(k, _)| is_secret_key(k)) {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(nl);
    }
    out
}

/// Xuống dòng của file: CRLF nếu file đang dùng CRLF hoặc chưa có dòng nào, không thì LF.
fn newline_of(bytes: &[u8]) -> &'static [u8] {
    if bytes.windows(2).any(|w| w == b"\r\n") || !bytes.contains(&b'\n') {
        b"\r\n"
    } else {
        b"\n"
    }
}

fn hash_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn digest_of(bytes: &[u8]) -> Digest {
    Digest {
        len: bytes.len() as u64,
        blake3: hash_hex(bytes),
    }
}

/// Danh bạ nào không hỗ trợ khi gộp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MergeError {
    Source(PbkError),
    Target(PbkError),
}

/// Kết quả gộp danh bạ nguồn vào đích.
#[derive(Debug)]
pub(crate) struct Merged {
    /// Nội dung đích mới: nguyên văn đích (thêm xuống dòng cuối nếu thiếu) + các khối thêm.
    pub content: Vec<u8>,
    /// (tên, băm khối) theo thứ tự thêm.
    pub added: Vec<AddedEntry>,
    /// Mục nguồn trùng tên trên đích: giữ bản máy mới.
    pub duplicates: Vec<String>,
    /// Mục nguồn không an toàn hoặc không phải VPN: làm tay.
    pub unsafe_entries: Vec<String>,
}

/// Gộp `source` vào `target` (cả hai là byte file; đích chưa có = rỗng).
pub(crate) fn merge_pbk(target: &[u8], source: &[u8]) -> Result<Merged, MergeError> {
    let src = parse_pbk(source).map_err(MergeError::Source)?;
    let dst = parse_pbk(target).map_err(MergeError::Target)?;
    let nl = newline_of(target);
    let mut content = target.to_vec();
    if !content.is_empty() && !content.ends_with(b"\n") {
        content.extend_from_slice(nl);
    }
    let mut out = Merged {
        content: Vec::new(),
        added: Vec::new(),
        duplicates: Vec::new(),
        unsafe_entries: Vec::new(),
    };
    for e in &src.entries {
        if dst
            .entries
            .iter()
            .any(|d| d.name.eq_ignore_ascii_case(&e.name))
        {
            out.duplicates.push(e.name.clone());
        } else if !is_safe_entry(e.block) {
            out.unsafe_entries.push(e.name.clone());
        } else {
            let block = block_to_add(e.block, nl);
            out.added.push(AddedEntry {
                name: e.name.clone(),
                blake3: hash_hex(&block),
            });
            content.extend_from_slice(&block);
        }
    }
    out.content = content;
    Ok(out)
}

/// Bỏ các khối có tên (không phân biệt hoa thường ASCII) và băm khớp một phần tử của `added`.
/// `None` = không bỏ khối nào.
pub(crate) fn remove_added(
    bytes: &[u8],
    added: &[AddedEntry],
) -> Result<Option<Vec<u8>>, PbkError> {
    let pbk = parse_pbk(bytes)?;
    let mut out = pbk.head.to_vec();
    let mut removed = false;
    for e in &pbk.entries {
        let ours = added.iter().any(|a| {
            a.name.eq_ignore_ascii_case(&e.name)
                && a.blake3.eq_ignore_ascii_case(&hash_hex(e.block))
        });
        if ours {
            removed = true;
        } else {
            out.extend_from_slice(e.block);
        }
    }
    Ok(removed.then_some(out))
}

// ---- kiểm dữ liệu không tin cậy ----

/// Đường dẫn cục bộ thường `X:\…`: ≤ 260 đơn vị UTF-16, không ký tự điều khiển, không `.`/`..`,
/// không `/`, không `:` ngoài chữ ổ (luồng ADS); đường dẫn thiết bị `\\?\`, `\\.\`, UNC bị loại vì
/// không bắt đầu bằng chữ ổ.
fn is_plain_local_path(p: &str) -> bool {
    let b = p.as_bytes();
    p.encode_utf16().count() <= MAX_PATH_LEN
        && b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && !p[2..].contains([':', '/'])
        && !p.chars().any(char::is_control)
        && !p.split('\\').any(|c| c == "." || c == "..")
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check_payload(p: &VpnPayload) -> Result<(), ModelError> {
    if p.entries.len() > MAX_ENTRIES || !p.entries.iter().all(|n| is_valid_name(n)) {
        return Err(ModelError::Other(
            "danh sách VPN trong gói không hợp lệ".into(),
        ));
    }
    Ok(())
}

fn check_undo(u: &VpnUndo) -> Result<(), ModelError> {
    let ok = is_plain_local_path(&u.path)
        && u.added.len() <= MAX_ENTRIES
        && u.added
            .iter()
            .all(|a| is_valid_name(&a.name) && is_hex64(&a.blake3))
        && u.created_digest
            .as_ref()
            .is_none_or(|d| is_hex64(&d.blake3));
    if ok {
        Ok(())
    } else {
        Err(ModelError::Other(
            "bản ghi hoàn tác danh bạ VPN không hợp lệ".into(),
        ))
    }
}

/// `"A", "B"` cho thông báo.
fn quoted(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

// ---- collector ----

/// Đọc tối đa `max` byte của `path`; chưa có file → `None`.
fn read_capped(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// Payload và luồng của một user có thư mục AppData (Roaming) `appdata`; `None` = không có danh bạ
/// hoặc danh bạ không có mục. Danh bạ không hỗ trợ (UTF-16, tiêu đề hỏng) vẫn thu với `entries`
/// rỗng để máy đích báo làm tay.
fn collect_user(
    user: &UserProfile,
    appdata: &Path,
) -> crate::Result<Option<(VpnPayload, Vec<SettingStream>)>> {
    let path = appdata.join(PBK_REL);
    let Some(bytes) = read_capped(&path, MAX_PBK + 1).ctx(format!("đọc {}", path.display()))?
    else {
        return Ok(None);
    };
    let too_large = bytes.len() as u64 > MAX_PBK;
    let entries = if too_large {
        // Chỉ đọc MAX_PBK + 1 byte: liệt kê tên trong phần đã đọc, bỏ dòng dở cuối.
        let cut = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        parse_pbk(&bytes[..cut]).map_or_else(|_| Vec::new(), names_of)
    } else {
        match parse_pbk(&bytes) {
            Ok(p) if p.entries.is_empty() => return Ok(None),
            Ok(p) => names_of(p),
            Err(_) => Vec::new(),
        }
    };
    let stream = (!too_large)
        .then(|| path.to_str().and_then(|p| to_logical(p, user)))
        .flatten()
        .map(|source| SettingStream {
            name: PBK_STREAM.into(),
            size: bytes.len() as u64,
            source,
        });
    let payload = VpnPayload {
        entries,
        stream: PBK_STREAM.into(),
    };
    Ok(Some((payload, stream.into_iter().collect())))
}

fn names_of(p: Pbk<'_>) -> Vec<String> {
    p.entries.into_iter().map(|e| e.name).collect()
}

/// Thu danh bạ VPN của từng user (chỉ đọc).
pub struct VpnCollector;

impl Collector for VpnCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::User
    }

    fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        let mut out = Vec::new();
        for user in users {
            // Không đọc được hive → thư mục AppData mặc định trong hồ sơ (như `space::user_folder`).
            let hive = UserHive::open(user).ok();
            let appdata = known_folders(hive.as_ref(), user)
                .into_iter()
                .find(|f| f.name == "AppData")
                .map(|f| PathBuf::from(f.path))
                .unwrap_or_else(|| Path::new(&user.profile_dir).join(r"AppData\Roaming"));
            if let Some((payload, streams)) = collect_user(user, &appdata)? {
                let mut c = collected(
                    Some(user.sid.clone()),
                    SettingKind::Vpn,
                    ITEM_NAME,
                    &payload,
                )?;
                if let ItemKind::Setting(s) = &mut c.kind {
                    s.streams = streams;
                }
                out.push(c);
            }
        }
        Ok(out)
    }
}

// ---- applier ----

/// `%APPDATA%` (Roaming) của phiên đang chạy (token của tiến trình).
fn session_appdata() -> crate::Result<PathBuf> {
    // SAFETY: FOLDERID_RoamingAppData is a static GUID; a null token means the current process
    // token. On success the shell returns a CoTaskMemAlloc'ed NUL-terminated string.
    let p = unsafe { SHGetKnownFolderPath(&FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, None) }
        .ctx("SHGetKnownFolderPath(RoamingAppData)")?;
    // SAFETY: `p` is a valid NUL-terminated wide string returned by the API above.
    let s = unsafe { p.to_string() };
    // SAFETY: `p` was allocated by the shell with CoTaskMemAlloc; it is freed exactly once and not
    // used afterwards.
    unsafe { CoTaskMemFree(Some(p.0 as *const _)) };
    s.map(PathBuf::from)
        .map_err(|_| WinError::Invalid("đường dẫn AppData của phiên không hợp lệ".into()))
}

/// Đọc cả file; chưa có → `None`.
fn read_existing(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Áp danh bạ VPN. Chạy trong phiên user đích.
pub struct VpnApplier {
    /// `%APPDATA%` (Roaming) của phiên; `None` = hỏi `SHGetKnownFolderPath`. Test: thư mục tạm.
    appdata: Option<PathBuf>,
    /// SID của phiên đang chạy; test đặt hàm giả.
    session_sid: fn() -> crate::Result<String>,
}

impl Default for VpnApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl VpnApplier {
    pub fn new() -> Self {
        Self {
            appdata: None,
            session_sid: crate::profile::current_user_sid,
        }
    }

    /// `rasphone.pbk` của phiên hiện tại; đường dẫn lạ (dài, thiết bị...) → lỗi.
    fn pbk_path(&self) -> Result<PathBuf, ModelError> {
        let appdata = match &self.appdata {
            Some(a) => a.clone(),
            None => session_appdata()?,
        };
        let path = appdata.join(PBK_REL);
        if !path.to_str().is_some_and(is_plain_local_path) {
            return Err(ModelError::Other(
                "đường dẫn danh bạ VPN của phiên này không được hỗ trợ".into(),
            ));
        }
        Ok(path)
    }

    fn apply_inner(
        &self,
        item: &Item,
        mut data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Vpn)?;
        if item.owner.is_none() || item.context != RunContext::User {
            return Err(ModelError::Other(
                "danh bạ VPN phải là mục của một user, chạy trong phiên user".into(),
            ));
        }
        let user = target_user(item, ctx);
        require_session_user(user.as_ref(), self.session_sid)?;
        let payload: VpnPayload = decode(&s.payload, "danh bạ VPN trong gói")?;
        check_payload(&payload)?;
        let listed = if payload.entries.is_empty() {
            "các VPN".to_string()
        } else {
            format!("VPN {}", quoted(&payload.entries))
        };

        // Dữ liệu nguồn: đọc luồng một lượt để băm, rồi đọc lại (kiểm băm) vào RAM (≤ MAX_PBK).
        let src = stream::data_source(s, Some(&payload.stream), None, ctx)?;
        let outcome = stream::stage(src, reborrow(&mut data), journal, false, MAX_PBK)?;
        let staged = match outcome {
            StageOutcome::Ready(st) => st,
            StageOutcome::Missing | StageOutcome::TooLarge => {
                return Ok((
                    ItemStatus::Manual,
                    format!(
                        "Danh bạ VPN của máy cũ không đi kèm gói (lớn hơn {} MiB hoặc không đọc \
                         được): hãy tạo lại {listed} bằng tay.",
                        MAX_PBK / (1024 * 1024)
                    ),
                ));
            }
        };
        let mut source = Vec::with_capacity(staged.digest().len as usize);
        staged.write_to(reborrow(&mut data), &mut source)?;

        let path = self.pbk_path()?;
        let current = read_existing(&path).ctx(format!("đọc {}", path.display()))?;
        let created = current.is_none();
        let current = current.unwrap_or_default();
        let m = match merge_pbk(&current, &source) {
            Ok(m) => m,
            Err(MergeError::Source(e)) => {
                return Ok((
                    ItemStatus::Manual,
                    format!(
                        "Danh bạ VPN của máy cũ có định dạng không hỗ trợ ({}): hãy tạo lại \
                         {listed} bằng tay.",
                        e.reason()
                    ),
                ));
            }
            Err(MergeError::Target(e)) => {
                return Ok((
                    ItemStatus::Manual,
                    format!(
                        "Danh bạ VPN trên máy mới có định dạng không hỗ trợ ({}) nên không sửa: \
                         hãy tạo lại {listed} bằng tay.",
                        e.reason()
                    ),
                ));
            }
        };
        let mut notes = Vec::new();
        if !m.duplicates.is_empty() {
            notes.push(format!(
                "máy mới đã có VPN {}, giữ bản của máy mới",
                quoted(&m.duplicates)
            ));
        }
        if !m.unsafe_entries.is_empty() {
            notes.push(format!(
                "hãy tạo lại VPN {} bằng tay (dùng DLL/script hoặc không phải VPN)",
                quoted(&m.unsafe_entries)
            ));
        }
        let tail = if notes.is_empty() {
            String::new()
        } else {
            format!("; {}", notes.join("; "))
        };
        if m.added.is_empty() {
            return Ok(if m.unsafe_entries.is_empty() {
                (
                    ItemStatus::Skipped,
                    format!("không có VPN mới để thêm{tail}"),
                )
            } else {
                (ItemStatus::Manual, format!("không thêm VPN nào{tail}"))
            });
        }

        let before = (!created).then(|| digest_of(&current));
        let undo = VpnUndo {
            path: path.to_string_lossy().into_owned(),
            added: m.added.clone(),
            created_digest: created.then(|| digest_of(&m.content)),
        };
        journal.record(JournalEntry {
            owner: NAME.into(),
            user,
            action: JournalAction::Setting {
                kind: SettingKind::Vpn,
                name: s.name.clone(),
                undo: encode(&undo)?,
            },
        })?;
        // Danh bạ đích phải còn như lúc đọc (không ghi đè thay đổi của RAS/người khác).
        let now = read_existing(&path).ctx(format!("đọc lại {}", path.display()))?;
        if now.as_deref().map(digest_of) != before {
            return Err(ModelError::Other(
                "danh bạ VPN trên máy mới vừa bị sửa trong lúc áp; chưa ghi gì, hãy thử lại".into(),
            ));
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).ctx(format!("tạo {}", dir.display()))?;
        }
        write_atomic(&path, &m.content)?;
        let names: Vec<String> = m.added.iter().map(|a| a.name.clone()).collect();
        let msg = format!(
            "đã thêm VPN {} (mật khẩu không đi kèm, nhập lại khi kết nối lần đầu){tail}",
            quoted(&names)
        );
        Ok(if m.unsafe_entries.is_empty() {
            (ItemStatus::Done, msg)
        } else {
            (ItemStatus::Manual, msg)
        })
    }
}

impl Applier for VpnApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Vpn)
    }

    fn apply(
        &self,
        item: &Item,
        data: Option<&mut dyn ItemData>,
        ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        to_result(item, self.apply_inner(item, data, ctx, journal))
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Vpn)?;
        let undo: VpnUndo = decode(undo, "hoàn tác danh bạ VPN")?;
        check_undo(&undo)?;
        require_session_user(entry.user.as_ref(), self.session_sid)?;
        let path = self.pbk_path()?;
        // Khớp thì hoàn tác (xóa/ghi tệp): bậc chặt (P6-3).
        if !eq_name(&path.to_string_lossy(), &undo.path) {
            return Err(ModelError::Other(
                "danh bạ VPN cần hoàn tác không thuộc phiên này".into(),
            ));
        }
        let Some(bytes) = read_existing(&path).ctx(format!("đọc {}", path.display()))? else {
            return Ok(());
        };
        if undo.created_digest.as_ref().is_some_and(|d| {
            d.len == bytes.len() as u64 && d.blake3.eq_ignore_ascii_case(&hash_hex(&bytes))
        }) {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    Err(e).ctx(format!("xóa {}", path.display()))?
                }
                _ => Ok(()),
            };
        }
        let new = remove_added(&bytes, &undo.added).map_err(|_| {
            ModelError::Other(
                "danh bạ VPN trên máy mới đã đổi sang định dạng không hỗ trợ; chưa gỡ được VPN đã \
                 thêm"
                    .into(),
            )
        })?;
        if let Some(new) = new {
            write_atomic(&path, &new)?;
        }
        Ok(())
    }
}

/// Chỗ trên máy đích (ADR 0010 mục 5), gọi từ `space::setting_space`: trên ổ `%APPDATA%` của user
/// đích cần `2 × size` (file gộp + file tạm khi ghi nguyên tử). User chưa có hồ sơ → ổ chứa hồ sơ
/// mới. Thiếu SID đích → lỗi.
pub(crate) fn space(
    item: &Item,
    target_user: Option<&Sid>,
) -> Result<Vec<(char, u64)>, ModelError> {
    let s = setting_of(item, SettingKind::Vpn)?;
    let sid =
        target_user.ok_or_else(|| ModelError::Other("danh bạ VPN phải thuộc một user".into()))?;
    let size = s
        .streams
        .iter()
        .fold(0u64, |n, st| n.saturating_add(st.size));
    Ok(vec![(
        user_folder_drive(sid, "AppData")?,
        size.saturating_mul(2),
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use crate::settings::common::testing::RecJournal;
    use crate::settings::stream::testing::MemData;
    use tos_model::{ItemId, LogicalPath, MAX_SETTING_PAYLOAD, PathRoot, SettingItem};

    const SOURCE: &str = "S-1-5-21-1-1001";
    const TARGET: &str = "S-1-5-21-2-1002";

    fn sid_target() -> crate::Result<String> {
        Ok(TARGET.into())
    }

    fn sid_other() -> crate::Result<String> {
        Ok("S-1-5-21-9-9999".into())
    }

    const OFFICE: &str = "[Office VPN]\r\nEncoding=1\r\nType=2\r\nPassword=hunter2\r\n\
        PreSharedKey=abc\r\nMEDIA=rastapi\r\nPort=VPN2-0\r\nDEVICE=vpn\r\nPhoneNumber=vpn.example.com\r\n\r\n";
    const HOME: &str = "[Home VPN]\r\nType=2\r\nCustomDialDll=\r\nScript=0\r\nDEVICE=vpn\r\n\r\n";
    const DIAL: &str = "[Dialup]\r\nType=1\r\nDEVICE=modem\r\n\r\n";
    const DLL: &str = "[Plugin VPN]\r\nType=2\r\nCustomDialDll=C:\\x\\dial.dll\r\n\r\n";
    const SCRIPT: &str = "[Script VPN]\r\nType=2\r\nScript=1\r\n\r\n";
    const EXE: &str = "[Exe VPN]\r\nType=2\r\nComment=run c:\\a\\SETUP.EXE\r\n\r\n";

    fn user(dir: &Path) -> UserProfile {
        UserProfile {
            sid: Sid(SOURCE.into()),
            account: r"PC\an".into(),
            profile_dir: dir.display().to_string(),
            is_domain: false,
        }
    }

    fn item_with(payload: serde_json::Value, streams: Vec<SettingStream>) -> Item {
        Item {
            id: ItemId(7),
            group: "Cài đặt".into(),
            context: RunContext::User,
            owner: Some(Sid(SOURCE.into())),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Vpn,
                name: ITEM_NAME.into(),
                payload,
                streams,
            }),
        }
    }

    fn pbk_item(source: &[u8], entries: &[&str]) -> Item {
        let payload = encode(&VpnPayload {
            entries: entries.iter().map(|s| s.to_string()).collect(),
            stream: PBK_STREAM.into(),
        })
        .unwrap();
        item_with(
            payload,
            vec![SettingStream {
                name: PBK_STREAM.into(),
                size: source.len() as u64,
                source: LogicalPath::new(PathRoot::Profile(Sid(SOURCE.into())), PBK_REL).unwrap(),
            }],
        )
    }

    fn ctx() -> ApplyContext {
        let mut c = ApplyContext {
            manifest_version: 2,
            ..Default::default()
        };
        c.sid_map.insert(Sid(SOURCE.into()), Sid(TARGET.into()));
        c
    }

    /// Applier ghi vào `<dir>\AppData\...`, phiên giả là user đích.
    fn applier(dir: &Path) -> VpnApplier {
        VpnApplier {
            appdata: Some(dir.join("AppData")),
            session_sid: sid_target,
        }
    }

    fn pbk_of(dir: &Path) -> PathBuf {
        dir.join("AppData").join(PBK_REL)
    }

    fn put(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn read(path: &Path) -> Option<Vec<u8>> {
        read_existing(path).unwrap()
    }

    fn run(a: &VpnApplier, item: &Item, source: &[u8], journal: &mut RecJournal<'_>) -> ItemResult {
        let mut data = MemData::with(PBK_STREAM, source);
        a.apply(item, Some(&mut data), &ctx(), journal)
    }

    // ---- tách/gộp ----

    #[test]
    fn parses_blocks_keeping_every_byte() {
        let text = format!("; comment\r\n\r\n{OFFICE}{HOME}");
        let p = parse_pbk(text.as_bytes()).unwrap();
        assert_eq!(p.head, b"; comment\r\n\r\n");
        assert_eq!(
            p.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["Office VPN", "Home VPN"]
        );
        // MEDIA=/DEVICE= con thuộc mục.
        assert_eq!(p.entries[0].block, OFFICE.as_bytes());
        let mut joined = p.head.to_vec();
        p.entries
            .iter()
            .for_each(|e| joined.extend_from_slice(e.block));
        assert_eq!(joined, text.as_bytes());

        // LF, BOM UTF-8 giữ trong head, mục cuối không có xuống dòng.
        let lf = b"\xEF\xBB\xBF[A]\nType=2\n[b]\nType=2";
        let p = parse_pbk(lf).unwrap();
        assert_eq!(p.head, UTF8_BOM);
        assert_eq!(p.entries[0].block, b"[A]\nType=2\n");
        assert_eq!(p.entries[1].block, b"[b]\nType=2");

        assert_eq!(parse_pbk(b"").unwrap().entries.len(), 0);
        assert_eq!(
            parse_pbk(b"\xFF\xFE[\0A\0]\0").unwrap_err(),
            PbkError::Utf16
        );
        assert_eq!(parse_pbk(b"\xFE\xFF\0[").unwrap_err(), PbkError::Utf16);
        for bad in [
            &b"[A\r\nType=2\r\n"[..],
            b"[]\r\n",
            b"[a]b]\r\n",
            b"[a\x01b]\r\n",
            b"[a] \r\n",
            b"[\xC3\x28]\r\n",
        ] {
            assert_eq!(parse_pbk(bad).unwrap_err(), PbkError::BadHeader, "{bad:?}");
        }
        let long = format!("[{}]\r\n", "x".repeat(257));
        assert_eq!(parse_pbk(long.as_bytes()).unwrap_err(), PbkError::BadHeader);
        let ok = format!("[{}]\r\n", "đ".repeat(256));
        assert!(parse_pbk(ok.as_bytes()).is_ok());
        // Không phải cột 0: không phải tiêu đề.
        assert_eq!(parse_pbk(b" [x\r\n").unwrap().entries.len(), 0);
        assert_eq!(
            parse_pbk(b"[Vpn]\r\n[VPN]\r\n").unwrap_err(),
            PbkError::Duplicate
        );
    }

    #[test]
    fn classifies_safe_vpn_entries() {
        assert!(is_safe_entry(OFFICE.as_bytes()));
        assert!(is_safe_entry(HOME.as_bytes()), "DLL rỗng, Script=0");
        for bad in [DIAL, DLL, SCRIPT, EXE, "[x]\r\nDEVICE=vpn\r\n"] {
            assert!(!is_safe_entry(bad.as_bytes()), "{bad}");
        }
        assert!(!is_safe_entry(b"[x]\nType=2\nType=1\n"));
        assert!(!is_safe_entry(b"[x]\nType=2\nX=a.Ps1\n"));
        assert!(!is_safe_entry(b"[x]\nType=2\ncustomRASdialDLL = x\n"));
        // Tiêu đề chứa ".exe" không phải giá trị.
        assert!(is_safe_entry(b"[setup.exe]\nType=2\n"));
    }

    #[test]
    fn merges_with_target_newline_and_drops_secret_lines() {
        // Đích LF thiếu xuống dòng cuối: thêm "\n" rồi khối dùng LF.
        let m = merge_pbk(b"[Mine]\nType=2", OFFICE.as_bytes()).unwrap();
        let block = "[Office VPN]\nEncoding=1\nType=2\nMEDIA=rastapi\nPort=VPN2-0\nDEVICE=vpn\n\
                     PhoneNumber=vpn.example.com\n\n";
        assert_eq!(
            String::from_utf8(m.content.clone()).unwrap(),
            format!("[Mine]\nType=2\n{block}")
        );
        assert_eq!(m.added[0].blake3, hash_hex(block.as_bytes()));
        let text = String::from_utf8(m.content).unwrap();
        assert!(!text.contains("hunter2") && !text.contains("PreSharedKey"));

        // Đích CRLF giữ nguyên byte, chỉ thêm vào cuối.
        let target = HOME.to_string();
        let m = merge_pbk(target.as_bytes(), OFFICE.as_bytes()).unwrap();
        assert!(m.content.starts_with(target.as_bytes()));
        assert!(m.content[target.len()..].starts_with(b"[Office VPN]\r\nEncoding=1\r\n"));

        // Đích chưa có: CRLF. Nguồn LF → khối CRLF.
        let m = merge_pbk(
            b"",
            b"[A]\nType=2\n[B]\nType=1\n[c]\nType=2\n[home vpn]\nType=2",
        )
        .unwrap();
        assert_eq!(
            m.content,
            b"[A]\r\nType=2\r\n[c]\r\nType=2\r\n[home vpn]\r\nType=2\r\n"
        );
        assert_eq!(m.unsafe_entries, ["B"]);

        // Trùng tên (không phân biệt hoa thường) → giữ bản máy mới.
        let m = merge_pbk(b"[HOME VPN]\r\nType=2\r\n", HOME.as_bytes()).unwrap();
        assert!(m.added.is_empty());
        assert_eq!(m.duplicates, ["Home VPN"]);

        assert_eq!(
            merge_pbk(b"\xFF\xFE", HOME.as_bytes()).unwrap_err(),
            MergeError::Target(PbkError::Utf16)
        );
        assert_eq!(
            merge_pbk(b"", b"\xFF\xFE").unwrap_err(),
            MergeError::Source(PbkError::Utf16)
        );
    }

    #[test]
    fn removes_only_matching_blocks() {
        let m = merge_pbk(HOME.as_bytes(), OFFICE.as_bytes()).unwrap();
        assert_eq!(
            remove_added(&m.content, &m.added).unwrap().unwrap(),
            HOME.as_bytes()
        );
        // Khối đã sửa (thêm dòng) → giữ.
        let mut edited = m.content.clone();
        edited.extend_from_slice("Comment=sửa\r\n".as_bytes());
        assert_eq!(remove_added(&edited, &m.added).unwrap(), None);
        assert_eq!(remove_added(HOME.as_bytes(), &m.added).unwrap(), None);
    }

    #[test]
    fn checks_untrusted_paths() {
        assert!(is_plain_local_path(
            r"C:\Users\an\AppData\Roaming\x\rasphone.pbk"
        ));
        for bad in [
            r"\\?\C:\x\rasphone.pbk",
            r"\\.\C:\x",
            r"\\srv\share\rasphone.pbk",
            r"C:\a\..\b",
            r"C:\a\.\b",
            r"C:\a\b:ads",
            "C:\\a\u{1}b",
            r"C:/a/b",
            "rasphone.pbk",
        ] {
            assert!(!is_plain_local_path(bad), "{bad}");
        }
        assert!(!is_plain_local_path(&format!(r"C:\{}", "a".repeat(260))));
    }

    // ---- collector ----

    #[test]
    fn collects_entry_names_and_declares_stream() {
        let dir = TempDir::new("tos-test-vpn-collect").unwrap();
        let appdata = dir.0.join(r"AppData\Roaming");
        let u = user(&dir.0);
        assert!(
            collect_user(&u, &appdata).unwrap().is_none(),
            "chưa có file"
        );
        let path = appdata.join(PBK_REL);
        put(&path, b"; only comment\r\n");
        assert!(
            collect_user(&u, &appdata).unwrap().is_none(),
            "không có mục"
        );

        let text = format!("{OFFICE}{DIAL}");
        put(&path, text.as_bytes());
        let (payload, streams) = collect_user(&u, &appdata).unwrap().unwrap();
        assert_eq!(
            payload,
            VpnPayload {
                entries: vec!["Office VPN".into(), "Dialup".into()],
                stream: PBK_STREAM.into(),
            }
        );
        assert_eq!(
            streams,
            vec![SettingStream {
                name: PBK_STREAM.into(),
                size: text.len() as u64,
                source: LogicalPath::new(
                    PathRoot::Profile(Sid(SOURCE.into())),
                    format!(r"AppData\Roaming\{PBK_REL}")
                )
                .unwrap(),
            }]
        );
        let json = encode(&payload).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "entries": ["Office VPN", "Dialup"], "stream": "pbk" })
        );
        assert!(serde_json::to_vec(&json).unwrap().len() < MAX_SETTING_PAYLOAD);

        // Định dạng không hỗ trợ: vẫn thu (đích báo làm tay), không liệt kê tên.
        put(&path, b"\xFF\xFE[\0");
        let (payload, streams) = collect_user(&u, &appdata).unwrap().unwrap();
        assert!(payload.entries.is_empty());
        assert_eq!(streams.len(), 1);
    }

    #[test]
    fn no_stream_when_too_large_or_unmappable() {
        let dir = TempDir::new("tos-test-vpn-nostream").unwrap();
        let appdata = dir.0.join(r"AppData\Roaming");
        let u = user(&dir.0);
        let path = appdata.join(PBK_REL);
        let mut big = OFFICE.as_bytes().to_vec();
        big.resize(MAX_PBK as usize + 10, b' ');
        put(&path, &big);
        let (payload, streams) = collect_user(&u, &appdata).unwrap().unwrap();
        assert!(streams.is_empty());
        assert_eq!(payload.stream, PBK_STREAM);
        assert_eq!(payload.entries, ["Office VPN"]);

        // `\\?\` không ánh xạ được về `LogicalPath`.
        put(&path, OFFICE.as_bytes());
        let verbatim = PathBuf::from(format!(r"\\?\{}", appdata.display()));
        let (payload, streams) = collect_user(&u, &verbatim).unwrap().unwrap();
        assert!(streams.is_empty());
        assert_eq!(payload.entries, ["Office VPN"]);
    }

    // ---- applier ----

    #[test]
    fn apply_then_undo_restores_existing_file_twice() {
        let dir = TempDir::new("tos-test-vpn-apply").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        let original = HOME.to_string();
        put(&path, original.as_bytes());
        let source = format!("{OFFICE}{DIAL}");
        let item = pbk_item(source.as_bytes(), &["Office VPN", "Dialup"]);
        let mut journal =
            RecJournal::new(|| String::from_utf8(read(&path).unwrap_or_default()).unwrap());
        let r = run(&a, &item, source.as_bytes(), &mut journal);
        // Dialup (Type=1) phải làm tay.
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        let msg = r.message.unwrap();
        assert!(
            msg.contains("\"Office VPN\"") && msg.contains("\"Dialup\""),
            "{msg}"
        );
        assert!(!msg.contains("hunter2"));
        let (entry, at_record) = &journal.entries[0];
        // Journal ghi trước khi sửa file.
        assert_eq!(at_record, &original);
        assert_eq!(entry.user, Some(Sid(TARGET.into())));
        assert_eq!(entry.owner, NAME);
        let now = String::from_utf8(read(&path).unwrap()).unwrap();
        assert!(now.starts_with(&original) && now.contains("[Office VPN]"));
        assert!(!now.contains("Dialup") && !now.contains("hunter2"));
        let (_, undo) = undo_of(entry, SettingKind::Vpn).unwrap();
        let u: VpnUndo = decode(undo, "x").unwrap();
        assert_eq!(u.path, path.to_string_lossy());
        assert_eq!(u.created_digest, None);
        assert_eq!(u.added.len(), 1);
        assert_eq!(undo["added"][0]["name"], "Office VPN");

        for _ in 0..2 {
            a.undo(entry).unwrap();
            assert_eq!(read(&path).unwrap(), original.as_bytes());
        }
    }

    #[test]
    fn created_file_is_deleted_on_undo_unless_changed() {
        let dir = TempDir::new("tos-test-vpn-create").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let mut journal = RecJournal::new(String::new);
        let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let created = read(&path).unwrap();
        let entry = journal.entries[0].0.clone();
        let (_, undo) = undo_of(&entry, SettingKind::Vpn).unwrap();
        assert_eq!(
            undo["created_digest"],
            serde_json::json!({ "len": created.len(), "blake3": hash_hex(&created) })
        );
        a.undo(&entry).unwrap();
        assert_eq!(read(&path), None);
        a.undo(&entry).unwrap();

        // File tạo rồi bị RAS thêm mục khác: chỉ gỡ khối của mình, giữ file.
        let mut journal = RecJournal::new(String::new);
        run(&a, &item, OFFICE.as_bytes(), &mut journal);
        let mut later = read(&path).unwrap();
        later.extend_from_slice(HOME.as_bytes());
        fs::write(&path, &later).unwrap();
        a.undo(&journal.entries[0].0).unwrap();
        assert_eq!(read(&path).unwrap(), HOME.as_bytes());
    }

    #[test]
    fn undo_keeps_edited_block() {
        let dir = TempDir::new("tos-test-vpn-edited").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        put(&path, HOME.as_bytes());
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let mut journal = RecJournal::new(String::new);
        run(&a, &item, OFFICE.as_bytes(), &mut journal);
        let mut edited = read(&path).unwrap();
        edited.extend_from_slice(b"IpPrioritizeRemote=0\r\n");
        fs::write(&path, &edited).unwrap();
        a.undo(&journal.entries[0].0).unwrap();
        assert_eq!(read(&path).unwrap(), edited);
    }

    #[test]
    fn same_entries_skip_without_journal() {
        let dir = TempDir::new("tos-test-vpn-same").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        put(&path, b"[office vpn]\r\nType=2\r\n");
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let mut journal = RecJournal::new(String::new);
        let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Skipped, "{:?}", r.message);
        assert!(r.message.unwrap().contains("giữ bản của máy mới"));
        assert!(journal.entries.is_empty());
        assert_eq!(read(&path).unwrap(), b"[office vpn]\r\nType=2\r\n");
    }

    #[test]
    fn unsafe_or_non_vpn_entries_are_manual_without_journal() {
        let dir = TempDir::new("tos-test-vpn-unsafe").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        let source = format!("{DLL}{SCRIPT}{EXE}{DIAL}");
        let item = pbk_item(source.as_bytes(), &[]);
        let mut journal = RecJournal::new(String::new);
        let r = run(&a, &item, source.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        let msg = r.message.unwrap();
        for n in ["Plugin VPN", "Script VPN", "Exe VPN", "Dialup"] {
            assert!(msg.contains(n), "{msg}");
        }
        assert!(journal.entries.is_empty());
        assert_eq!(read(&path), None);
    }

    #[test]
    fn utf16_pbk_is_manual() {
        let dir = TempDir::new("tos-test-vpn-utf16").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        // Nguồn UTF-16.
        let item = pbk_item(b"\xFF\xFE[\0", &["Office VPN"]);
        let mut journal = RecJournal::new(String::new);
        let r = run(&a, &item, b"\xFF\xFE[\0", &mut journal);
        assert_eq!(r.status, ItemStatus::Manual);
        assert!(r.message.unwrap().contains("\"Office VPN\""));
        // Đích UTF-16: không sửa.
        put(&path, b"\xFF\xFE[\0x\0]\0");
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual);
        assert!(journal.entries.is_empty());
        assert_eq!(read(&path).unwrap(), b"\xFF\xFE[\0x\0]\0");
    }

    #[test]
    fn missing_stream_in_manifest_2_is_manual() {
        let dir = TempDir::new("tos-test-vpn-missing").unwrap();
        let a = applier(&dir.0);
        let payload = encode(&VpnPayload {
            entries: vec!["Office VPN".into()],
            stream: PBK_STREAM.into(),
        })
        .unwrap();
        let item = item_with(payload, vec![]);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(&item, None, &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
        assert!(r.message.unwrap().contains("\"Office VPN\""));
        assert!(journal.entries.is_empty());
        assert_eq!(read(&pbk_of(&dir.0)), None);
    }

    #[test]
    fn read_error_fails_without_journal() {
        let dir = TempDir::new("tos-test-vpn-readerr").unwrap();
        let a = applier(&dir.0);
        // pbk là thư mục: đọc lỗi (không phải "chưa có").
        fs::create_dir_all(pbk_of(&dir.0)).unwrap();
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let mut journal = RecJournal::new(String::new);
        let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert!(journal.entries.is_empty());
    }

    #[test]
    fn journal_failure_changes_nothing() {
        let dir = TempDir::new("tos-test-vpn-jfail").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        put(&path, HOME.as_bytes());
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let mut journal = RecJournal::new(String::new);
        journal.fail = true;
        let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(read(&path).unwrap(), HOME.as_bytes());
        // Chưa có file: không tạo.
        fs::remove_file(&path).unwrap();
        let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(read(&path), None);
    }

    #[test]
    fn target_changed_between_record_and_write_fails() {
        let dir = TempDir::new("tos-test-vpn-race").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        put(&path, HOME.as_bytes());
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let changed = b"[Other]\r\nType=2\r\n";
        let mut journal = RecJournal::new(|| {
            fs::write(&path, changed).unwrap();
            String::new()
        });
        let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        assert_eq!(journal.entries.len(), 1);
        assert_eq!(read(&path).unwrap(), changed);
        // Hoàn tác bản ghi đó vô hại: không có khối của mình.
        a.undo(&journal.entries[0].0).unwrap();
        assert_eq!(read(&path).unwrap(), changed);

        // Chưa có file lúc đọc, có ngay trước khi ghi → cũng lỗi, không ghi đè.
        let dir2 = TempDir::new("tos-test-vpn-race2").unwrap();
        let a2 = applier(&dir2.0);
        let path2 = pbk_of(&dir2.0);
        let mut journal = RecJournal::new(|| {
            put(&path2, changed);
            String::new()
        });
        let r = run(&a2, &item, OFFICE.as_bytes(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(read(&path2).unwrap(), changed);
    }

    #[test]
    fn other_session_user_is_refused() {
        let dir = TempDir::new("tos-test-vpn-session").unwrap();
        let path = pbk_of(&dir.0);
        put(&path, HOME.as_bytes());
        let good = applier(&dir.0);
        let item = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);
        let mut journal = RecJournal::new(String::new);
        assert_eq!(
            run(&good, &item, OFFICE.as_bytes(), &mut journal).status,
            ItemStatus::Done
        );
        let after = read(&path).unwrap();
        let entry = journal.entries[0].0.clone();

        let other = VpnApplier {
            appdata: Some(dir.0.join("AppData")),
            session_sid: sid_other,
        };
        let mut data = MemData::with(PBK_STREAM, OFFICE.as_bytes());
        let mut journal = RecJournal::new(String::new);
        let r = other.apply(&item, Some(&mut data), &ctx(), &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(data.opened.is_empty(), "không được đọc luồng");
        assert!(journal.entries.is_empty());
        assert!(other.undo(&entry).is_err());
        assert_eq!(read(&path).unwrap(), after);
        // Bản ghi thiếu SID user → lỗi.
        let mut no_user = entry.clone();
        no_user.user = None;
        assert!(good.undo(&no_user).is_err());
        assert_eq!(read(&path).unwrap(), after);
    }

    #[test]
    fn rejects_bad_payload_and_undo() {
        let dir = TempDir::new("tos-test-vpn-bad").unwrap();
        let a = applier(&dir.0);
        let path = pbk_of(&dir.0);
        let mut journal = RecJournal::new(String::new);
        let good = pbk_item(OFFICE.as_bytes(), &["Office VPN"]);

        let mut no_owner = good.clone();
        no_owner.owner = None;
        let mut admin = good.clone();
        admin.context = RunContext::Admin;
        let bad_name = pbk_item(OFFICE.as_bytes(), &["a\u{7}b"]);
        let broken = item_with(serde_json::json!({ "entries": "x" }), vec![]);
        for item in [no_owner, admin, bad_name, broken] {
            let r = run(&a, &item, OFFICE.as_bytes(), &mut journal);
            assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
        }
        assert!(journal.entries.is_empty());
        assert_eq!(read(&path), None);

        // Undo hỏng/độc: đường dẫn khác phiên, `..`, `\\?\`, băm sai.
        put(&path, HOME.as_bytes());
        run(&a, &good, OFFICE.as_bytes(), &mut journal);
        let applied = read(&path).unwrap();
        let entry = journal.entries[0].0.clone();
        let with_undo = |undo: serde_json::Value| {
            let mut e = entry.clone();
            if let JournalAction::Setting { undo: u, .. } = &mut e.action {
                *u = undo;
            }
            e
        };
        let (_, undo) = undo_of(&entry, SettingKind::Vpn).unwrap();
        let p = path.to_string_lossy().into_owned();
        let other_dir = TempDir::new("tos-test-vpn-bad-other").unwrap();
        let elsewhere = pbk_of(&other_dir.0).to_string_lossy().into_owned();
        for bad_path in [
            elsewhere,
            format!(r"\\?\{p}"),
            p.replace(r"\AppData\", r"\x\..\AppData\"),
        ] {
            let mut u = undo.clone();
            u["path"] = serde_json::json!(bad_path);
            assert!(a.undo(&with_undo(u)).is_err(), "{bad_path}");
        }
        let mut u = undo.clone();
        u["added"][0]["blake3"] = serde_json::json!("zz");
        assert!(a.undo(&with_undo(u)).is_err());
        assert!(
            a.undo(&with_undo(serde_json::json!({ "path": 1 })))
                .is_err()
        );
        assert_eq!(read(&path).unwrap(), applied);
    }

    #[test]
    fn space_is_twice_the_stream_on_appdata_drive() {
        let me = Sid(crate::profile::current_user_sid().unwrap());
        let item = pbk_item(&[0u8; 100], &[]);
        let d = user_folder_drive(&me, "AppData").unwrap();
        assert_eq!(space(&item, Some(&me)).unwrap(), [(d, 200)]);
        assert_eq!(
            super::super::space::setting_space(&item, Some(&me)).unwrap(),
            [(d, 200)]
        );
        assert!(space(&item, None).is_err());
    }

    /// Chỉ đọc: `%APPDATA%` của phiên test qua `SHGetKnownFolderPath`.
    #[test]
    fn session_appdata_matches_env() {
        let got = session_appdata().unwrap();
        let env = std::env::var("APPDATA").unwrap();
        assert_eq!(got.to_string_lossy().to_lowercase(), env.to_lowercase());
    }

    /// Áp/hoàn tác vào `rasphone.pbk` thật của user đang chạy (VM).
    #[test]
    #[ignore = "gom vào lượt VM"]
    fn real_session_apply_and_undo() {
        let me = crate::profile::current_user_sid().unwrap();
        let a = VpnApplier::new();
        let path = a.pbk_path().unwrap();
        let before = read(&path);
        let source = b"[TransferOS test VPN]\r\nEncoding=1\r\nType=2\r\nDEVICE=vpn\r\n\
                       PhoneNumber=vpn.invalid\r\n";
        let mut item = pbk_item(source, &["TransferOS test VPN"]);
        item.owner = Some(Sid(me.clone()));
        let mut c = ctx();
        c.sid_map.clear();
        let mut data = MemData::with(PBK_STREAM, source);
        let mut journal = RecJournal::new(String::new);
        let r = a.apply(&item, Some(&mut data), &c, &mut journal);
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        a.undo(&journal.entries[0].0).unwrap();
        assert_eq!(read(&path), before);
    }
}
