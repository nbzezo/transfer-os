//! File hosts (P2-9): chép các dòng ánh xạ tên của máy cũ sang máy mới, **chỉ thêm** dòng còn
//! thiếu vào cuối file, không bao giờ ghi đè hay xóa dòng của máy đích.
//!
//! - Thu: mục của máy (`owner = None`, `RunContext::Admin`), một mục cho cả file nếu có ít nhất
//!   một dòng ánh xạ.
//! - Áp: tên đã có trên máy đích (bất kỳ IP) thì không thêm; cùng tên khác IP chỉ liệt kê trong
//!   thông báo. Tên thuộc miền của Microsoft (Windows Update, Office...) không bao giờ thêm, chỉ
//!   báo làm tay: Defender coi hosts trỏ các miền đó là `HostsFileHijack`. Trước khi sửa: chép
//!   nguyên bản file vào `Journal::reserve_backup()` (giữ bản gốc), ghi journal, rồi mới ghi.
//! - Ghi nguyên tử: nội dung mới vào file tạm cùng thư mục, flush, rồi `ReplaceFileW` (giữ ACL,
//!   thuộc tính của hosts); mất điện giữa chừng thì hosts là bản cũ hoặc bản mới, không dở dang.
//! - Hoàn tác: xóa đúng khối liền sau dòng đánh dấu riêng của lần áp đó (mã duy nhất mỗi lần), không
//!   thay cả file bằng bản sao lưu (giữ thay đổi của người khác sau đó); chỉ khi hosts mất hoặc rỗng
//!   mới khôi phục từ bản sao lưu. Lặp lại được.
//!
//! Đường dẫn: `<thư mục Windows>\System32\drivers\etc\hosts` (không đọc `DataBasePath` của
//! Tcpip; máy đổi vị trí hosts rất hiếm).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde::{Deserialize, Serialize};
use tos_model::{
    Applier, ApplyContext, Collected, Collector, Item, ItemData, ItemKind, ItemResult, ItemStatus,
    Journal, JournalAction, JournalEntry, ModelError, RunContext, SettingKind, UserProfile,
};
use windows::Win32::Storage::FileSystem::{REPLACE_FILE_FLAGS, ReplaceFileW};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::core::{HSTRING, PCWSTR};

use super::common::{collected, decode, encode, setting_of, to_result, undo_of};
use crate::{Ctx, verbatim};

/// `Collector::name()`, `Applier::name()` và `JournalEntry::owner` (snake_case của `SettingKind::Hosts`).
pub const NAME: &str = "hosts";

/// `SettingItem::name` của mục duy nhất.
pub const ITEM_NAME: &str = "File hosts";

/// Đầu dòng đánh dấu đứng trước khối dòng được thêm; sau nó là mã riêng của lần áp. Chỉ ASCII:
/// hosts thường là ANSI, không đổi mã hóa.
const MARKER_PREFIX: &str = "# Transfer OS";

/// Tên máy dài nhất cho phép (DNS).
const MAX_NAME: usize = 253;

/// Miền không được trỏ qua hosts (khớp chính miền hoặc miền con): Defender gắn cờ
/// `HostsFileHijack` và chặn/khôi phục hosts.
const PROTECTED_DOMAINS: &[&str] = &[
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "msft.net",
    "live.com",
    "bing.com",
    "office.com",
    "microsoftonline.com",
    "msedge.net",
    "azureedge.net",
];

fn is_protected(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    PROTECTED_DOMAINS
        .iter()
        .any(|d| n == *d || n.ends_with(&format!(".{d}")))
}

/// Dòng đánh dấu duy nhất cho một lần áp: thời điểm unix, PID, số thứ tự trong tiến trình.
fn new_marker() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!(
        "{MARKER_PREFIX} {secs}-{}-{}: added from the old PC",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// Một dòng ánh xạ: IP và các tên trỏ về nó.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HostsEntry {
    pub ip: String,
    pub names: Vec<String>,
}

/// Payload của `SettingItem` loại `Hosts`:
///
/// ```json
/// { "entries": [{ "ip": "10.0.0.5", "names": ["srv.local", "srv"] }] }
/// ```
/// Dòng chú thích, dòng trống và dòng không bắt đầu bằng IP không được thu.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HostsPayload {
    pub entries: Vec<HostsEntry>,
}

/// `undo` trong `JournalAction::Setting { kind: Hosts, .. }`:
///
/// ```json
/// { "backup": "C:\\…\\journal\\backup\\00000003",
///   "added": ["# Transfer OS 1765260000-4242-0: added from the old PC", "10.0.0.5 srv.local srv"],
///   "newline_added": false, "file_created": false }
/// ```
/// - `backup`: bản sao nguyên văn file hosts trước khi thêm; chỉ dùng khi hosts mất hoặc rỗng.
/// - `added`: dòng đánh dấu (mã riêng lần áp này) rồi các dòng đã thêm, không kèm xuống dòng.
/// - `newline_added`: file cũ không kết thúc bằng xuống dòng nên đã thêm một cái trước khối.
/// - `file_created`: máy đích chưa có hosts, lần áp đã tạo file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HostsUndo {
    pub backup: String,
    pub added: Vec<String>,
    #[serde(default)]
    pub newline_added: bool,
    #[serde(default)]
    pub file_created: bool,
}

/// `<thư mục Windows>\System32\drivers\etc\hosts` của máy đang chạy.
pub fn system_hosts_path() -> crate::Result<PathBuf> {
    let mut buf = [0u16; 512];
    // SAFETY: the wrapper passes the slice pointer and length; the API writes at most that many.
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(windows::core::Error::from_thread()).ctx("GetSystemWindowsDirectoryW");
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len])).join(r"System32\drivers\etc\hosts"))
}

/// Các dòng ánh xạ trong nội dung hosts: bỏ phần sau `#`, dòng trống, dòng mà từ đầu không phải
/// IP hoặc không có tên.
pub fn parse_hosts(text: &str) -> Vec<HostsEntry> {
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("");
            let mut words = line.split_whitespace();
            let ip = words.next()?;
            ip.parse::<IpAddr>().ok()?;
            let names: Vec<String> = words.map(str::to_string).collect();
            (!names.is_empty()).then(|| HostsEntry {
                ip: ip.to_string(),
                names,
            })
        })
        .collect()
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Kết quả so payload với hosts của máy đích.
#[derive(Debug, Default, PartialEq, Eq)]
struct Merge {
    /// Dòng cần thêm (`ip tên…`), chỉ gồm tên chưa có trên máy đích.
    lines: Vec<String>,
    /// Tên đã có trên máy đích với IP khác: không ghi đè, chỉ báo.
    conflicts: Vec<String>,
    /// Tên thuộc miền Microsoft (`PROTECTED_DOMAINS`): không thêm, người dùng tự quyết.
    protected: Vec<String>,
    /// Số dòng/tên trong gói không hợp lệ, bị bỏ.
    invalid: usize,
}

fn merge(target: &str, wanted: &[HostsEntry]) -> Merge {
    // tên (chữ thường) → các IP trên máy đích.
    let mut existing: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for e in parse_hosts(target) {
        let Ok(ip) = e.ip.parse::<IpAddr>() else {
            continue;
        };
        for n in e.names {
            existing
                .entry(n.to_ascii_lowercase())
                .or_default()
                .insert(ip);
        }
    }
    let mut out = Merge::default();
    let mut seen = BTreeSet::new();
    for e in wanted {
        let Ok(ip) = e.ip.trim().parse::<IpAddr>() else {
            out.invalid += 1;
            continue;
        };
        let mut names = Vec::new();
        for n in &e.names {
            if !valid_name(n) {
                out.invalid += 1;
                continue;
            }
            let low = n.to_ascii_lowercase();
            if !seen.insert(low.clone()) {
                continue;
            }
            if is_protected(&low) {
                out.protected.push(n.clone());
                continue;
            }
            match existing.get(&low) {
                Some(ips) if ips.contains(&ip) => {}
                Some(_) => out.conflicts.push(n.clone()),
                None => names.push(n.as_str()),
            }
        }
        if !names.is_empty() {
            out.lines.push(format!("{ip} {}", names.join(" ")));
        }
    }
    out
}

/// Xuống dòng của file: CRLF nếu file đang dùng CRLF hoặc chưa có dòng nào, không thì LF.
fn newline_of(bytes: &[u8]) -> &'static str {
    if bytes.windows(2).any(|w| w == b"\r\n") || !bytes.contains(&b'\n') {
        "\r\n"
    } else {
        "\n"
    }
}

/// Bỏ khối của một lần áp: dòng đánh dấu `added[0]` (lần xuất hiện cuối, so nguyên dòng, không
/// tính `\r\n`) và các dòng liền sau nó khớp lần lượt `added[1..]`; dừng ở dòng đầu tiên không
/// khớp (dòng người khác chèn vào giữa được giữ). `None` = không còn dòng đánh dấu.
/// Trả nội dung mới và khối có nằm ở cuối file không.
fn remove_block(bytes: &[u8], added: &[String]) -> Option<(Vec<u8>, bool)> {
    fn body(l: &[u8]) -> &[u8] {
        let b = l.strip_suffix(b"\n").unwrap_or(l);
        b.strip_suffix(b"\r").unwrap_or(b)
    }
    let marker = added.first()?;
    // Mỗi phần tử: một dòng kèm ký tự xuống dòng của nó.
    let lines: Vec<&[u8]> = bytes.split_inclusive(|&b| b == b'\n').collect();
    let start = lines.iter().rposition(|l| body(l) == marker.as_bytes())?;
    let mut end = start + 1;
    for want in &added[1..] {
        if lines.get(end).is_some_and(|l| body(l) == want.as_bytes()) {
            end += 1;
        } else {
            break;
        }
    }
    let at_end = end == lines.len();
    Some(([&lines[..start], &lines[end..]].concat().concat(), at_end))
}

/// Thay nội dung `path` một cách nguyên tử: ghi file tạm cùng thư mục + flush, rồi
/// `ReplaceFileW` (giữ ACL, thuộc tính, luồng của file cũ) hoặc, khi `path` chưa có, đổi tên
/// ghi xuyên (`MOVEFILE_WRITE_THROUGH`). Lỗi thì xóa file tạm, `path` giữ nguyên.
fn write_atomic(path: &Path, bytes: &[u8]) -> crate::Result<()> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map_or("hosts".into(), |n| n.to_string_lossy());
    let tmp = dir.join(format!(
        "{name}.tos-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .ctx(format!("tạo {}", tmp.display()))?;
            f.write_all(bytes)
                .and_then(|_| f.sync_all())
                .ctx(format!("ghi {}", tmp.display()))?;
        }
        if path.exists() {
            let (target, source) = (verbatim(path)?, verbatim(&tmp)?);
            // SAFETY: both HSTRINGs are NUL-terminated and alive for the call; no backup name,
            // exclude/reserved pointers are null as documented.
            unsafe {
                ReplaceFileW(
                    &HSTRING::from(target.as_os_str()),
                    &HSTRING::from(source.as_os_str()),
                    PCWSTR::null(),
                    REPLACE_FILE_FLAGS(0),
                    None,
                    None,
                )
            }
            .ctx(format!("thay {}", path.display()))?;
        } else {
            crate::backup::rename_no_replace(&tmp, path)?;
        }
        crate::backup::sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

// ---- collector ----

/// Thu dòng ánh xạ của file hosts máy nguồn (chỉ đọc).
pub struct HostsCollector {
    path: Option<PathBuf>,
}

impl HostsCollector {
    pub fn new() -> Self {
        Self { path: None }
    }

    /// Đọc file khác (test).
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }
}

impl Default for HostsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for HostsCollector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn context(&self) -> RunContext {
        RunContext::Admin
    }

    fn collect(&self, _users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
        let path = match &self.path {
            Some(p) => p.clone(),
            None => system_hosts_path()?,
        };
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => Err(e).ctx(format!("đọc {}", path.display()))?,
        };
        let entries = parse_hosts(&String::from_utf8_lossy(&bytes));
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![collected(
            None,
            SettingKind::Hosts,
            ITEM_NAME,
            &HostsPayload { entries },
        )?])
    }
}

// ---- applier ----

/// Áp file hosts: chỉ thêm dòng còn thiếu vào cuối (cần admin).
pub struct HostsApplier {
    path: Option<PathBuf>,
}

impl HostsApplier {
    pub fn new() -> Self {
        Self { path: None }
    }

    /// Ghi file khác (test).
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }

    fn path(&self) -> Result<PathBuf, ModelError> {
        match &self.path {
            Some(p) => Ok(p.clone()),
            None => Ok(system_hosts_path()?),
        }
    }

    fn apply_inner(
        &self,
        item: &Item,
        journal: &mut dyn Journal,
    ) -> Result<(ItemStatus, String), ModelError> {
        let s = setting_of(item, SettingKind::Hosts)?;
        if item.owner.is_some() {
            return Err(ModelError::Other(
                "file hosts là cài đặt của máy, không thuộc user nào".into(),
            ));
        }
        let payload: HostsPayload = decode(&s.payload, "file hosts trong gói")?;
        let path = self.path()?;
        let (current, file_created) = match fs::read(&path) {
            Ok(b) => (b, false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), true),
            Err(e) => Err(e).ctx(format!("đọc {}", path.display()))?,
        };
        let m = merge(&String::from_utf8_lossy(&current), &payload.entries);
        let mut notes = Vec::new();
        if !m.conflicts.is_empty() {
            notes.push(format!(
                "máy mới đã trỏ {} về địa chỉ khác, giữ nguyên (xem lại nếu cần)",
                m.conflicts.join(", ")
            ));
        }
        if !m.protected.is_empty() {
            notes.push(format!(
                "không thêm {} (miền của Microsoft, Windows Defender sẽ chặn file hosts); nếu \
                 thật sự cần thì tự thêm bằng tay",
                m.protected.join(", ")
            ));
        }
        if m.invalid > 0 {
            notes.push(format!("bỏ {} mục không hợp lệ trong gói", m.invalid));
        }
        let tail = if notes.is_empty() {
            String::new()
        } else {
            format!("; {}", notes.join("; "))
        };
        if m.lines.is_empty() {
            if m.conflicts.is_empty() && m.protected.is_empty() && m.invalid == 0 {
                return Ok((
                    ItemStatus::Skipped,
                    "file hosts của máy mới đã có mọi dòng của máy cũ".into(),
                ));
            }
            if m.conflicts.is_empty() && m.protected.is_empty() {
                return Err(ModelError::Other(format!(
                    "không có dòng hợp lệ nào để thêm vào file hosts{tail}"
                )));
            }
            return Ok((
                ItemStatus::Manual,
                format!("không thêm dòng nào vào file hosts{tail}"),
            ));
        }

        // Giữ bản gốc trước, rồi journal, rồi mới sửa.
        let backup = journal.reserve_backup()?;
        {
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&backup)
                .ctx(format!("mở {}", backup.display()))?;
            f.write_all(&current)
                .and_then(|_| f.sync_all())
                .ctx(format!("chép bản gốc hosts vào {}", backup.display()))?;
        }
        let nl = newline_of(&current);
        let newline_added = !current.is_empty() && !current.ends_with(b"\n");
        let mut added = vec![new_marker()];
        added.extend(m.lines.iter().cloned());
        let undo = HostsUndo {
            backup: backup.display().to_string(),
            added: added.clone(),
            newline_added,
            file_created,
        };
        journal.record(JournalEntry {
            owner: NAME.into(),
            user: None,
            action: JournalAction::Setting {
                kind: SettingKind::Hosts,
                name: s.name.clone(),
                undo: encode(&undo)?,
            },
        })?;
        let mut text = current;
        if newline_added {
            text.extend_from_slice(nl.as_bytes());
        }
        for l in &added {
            text.extend_from_slice(l.as_bytes());
            text.extend_from_slice(nl.as_bytes());
        }
        write_atomic(&path, &text)?;
        Ok((
            ItemStatus::Done,
            format!(
                "đã thêm {} dòng vào file hosts; bản gốc được lưu để hoàn tác{tail}",
                m.lines.len()
            ),
        ))
    }
}

impl Default for HostsApplier {
    fn default() -> Self {
        Self::new()
    }
}

impl Applier for HostsApplier {
    fn name(&self) -> &'static str {
        NAME
    }

    fn can_apply(&self, kind: &ItemKind) -> bool {
        matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Hosts)
    }

    fn apply(
        &self,
        item: &Item,
        _data: Option<&mut dyn ItemData>,
        _ctx: &ApplyContext,
        journal: &mut dyn Journal,
    ) -> ItemResult {
        to_result(item, self.apply_inner(item, journal))
    }

    fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
        let (_, undo) = undo_of(entry, SettingKind::Hosts)?;
        let undo: HostsUndo = decode(undo, "hoàn tác file hosts")?;
        if !undo
            .added
            .first()
            .is_some_and(|m| m.starts_with(MARKER_PREFIX))
        {
            return Err(ModelError::Other(
                "bản ghi hoàn tác file hosts thiếu dòng đánh dấu".into(),
            ));
        }
        let path = self.path()?;
        let current = match fs::read(&path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Err(e).ctx(format!("đọc {}", path.display()))?,
        };
        let current = match current {
            Some(b) if !b.trim_ascii().is_empty() => b,
            // Hosts mất hoặc rỗng (mất điện lúc ghi, bị xóa): trả bản gốc nếu bản gốc có nội dung.
            missing => {
                if undo.file_created {
                    if missing.is_some() {
                        fs::remove_file(&path).ctx(format!("xóa {}", path.display()))?;
                    }
                    return Ok(());
                }
                let original = match fs::read(&undo.backup) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => Err(e).ctx(format!("đọc bản gốc hosts {}", undo.backup))?,
                };
                if !original.trim_ascii().is_empty() {
                    write_atomic(&path, &original)?;
                }
                return Ok(());
            }
        };
        let Some((mut out, at_end)) = remove_block(&current, &undo.added) else {
            return Ok(());
        };
        // Khối của mình ở cuối file (không ai thêm gì sau): bỏ luôn xuống dòng đã chèn trước khối.
        if undo.newline_added && at_end {
            if out.ends_with(b"\r\n") {
                out.truncate(out.len() - 2);
            } else if out.ends_with(b"\n") {
                out.truncate(out.len() - 1);
            }
        }
        if undo.file_created && out.trim_ascii().is_empty() {
            fs::remove_file(&path).ctx(format!("xóa {}", path.display()))?;
            return Ok(());
        }
        write_atomic(&path, &out)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::common::testing::RecJournal;
    use super::*;
    use crate::TempDir;
    use tos_model::{ItemId, SettingItem, Sid};

    const TARGET: &str = "# Copyright (c) Microsoft\r\n#\r\n127.0.0.1 localhost\r\n10.0.0.9 Printer.lan # máy in\r\n192.168.1.2 nas";
    const SOURCE: &str = "# comment\n\n10.0.0.5\tsrv.local srv  # file server\n10.0.0.9 printer.lan\n10.0.0.7 nas extra\nnot-an-ip host\n::1 v6.local\n10.0.0.8\n";

    fn item(payload: serde_json::Value, owner: Option<Sid>) -> Item {
        Item {
            id: ItemId(3),
            group: "Mạng".into(),
            context: RunContext::Admin,
            owner,
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Hosts,
                name: ITEM_NAME.into(),
                payload,
                streams: vec![],
            }),
        }
    }

    #[test]
    fn parses_mapping_lines_only() {
        assert_eq!(
            parse_hosts(SOURCE),
            [
                HostsEntry {
                    ip: "10.0.0.5".into(),
                    names: vec!["srv.local".into(), "srv".into()]
                },
                HostsEntry {
                    ip: "10.0.0.9".into(),
                    names: vec!["printer.lan".into()]
                },
                HostsEntry {
                    ip: "10.0.0.7".into(),
                    names: vec!["nas".into(), "extra".into()]
                },
                HostsEntry {
                    ip: "::1".into(),
                    names: vec!["v6.local".into()]
                },
            ]
        );
    }

    #[test]
    fn collects_from_file_snapshot() {
        let dir = TempDir::new("tos-test-hosts-c").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, SOURCE).unwrap();
        let got = HostsCollector::at(&p).collect(&[]).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].owner, None);
        let ItemKind::Setting(s) = &got[0].kind else {
            panic!()
        };
        assert_eq!((s.kind, s.name.as_str()), (SettingKind::Hosts, ITEM_NAME));
        assert_eq!(
            s.payload,
            serde_json::json!({ "entries": [
                { "ip": "10.0.0.5", "names": ["srv.local", "srv"] },
                { "ip": "10.0.0.9", "names": ["printer.lan"] },
                { "ip": "10.0.0.7", "names": ["nas", "extra"] },
                { "ip": "::1", "names": ["v6.local"] },
            ]})
        );
        // Chỉ chú thích, hoặc không có file: không có mục.
        fs::write(&p, "# only\r\n127.0.0.1\r\n").unwrap();
        assert!(HostsCollector::at(&p).collect(&[]).unwrap().is_empty());
        assert!(
            HostsCollector::at(dir.0.join("none"))
                .collect(&[])
                .unwrap()
                .is_empty()
        );
        assert_eq!(HostsCollector::new().context(), RunContext::Admin);
    }

    #[test]
    fn merges_without_overriding() {
        let m = merge(TARGET, &parse_hosts(SOURCE));
        assert_eq!(
            m.lines,
            ["10.0.0.5 srv.local srv", "10.0.0.7 extra", "::1 v6.local"]
        );
        assert_eq!(m.conflicts, ["nas"]);
        assert_eq!(m.invalid, 0);
        let bad = [HostsEntry {
            ip: "10.0.0.1\r\n6.6.6.6".into(),
            names: vec!["x".into()],
        }];
        assert_eq!(merge("", &bad).invalid, 1);
        let bad = [HostsEntry {
            ip: "10.0.0.1".into(),
            names: vec![
                "ok".into(),
                "a b".into(),
                "evil\nline".into(),
                String::new(),
            ],
        }];
        let m = merge("", &bad);
        assert_eq!((m.lines, m.invalid), (vec!["10.0.0.1 ok".to_string()], 3));
    }

    /// Áp chỉ thêm cuối, journal ghi trước khi sửa, bản gốc được giữ, hoàn tác 2 lần chỉ bỏ dòng đã thêm.
    #[test]
    fn apply_appends_then_undo_removes_only_added() {
        let dir = TempDir::new("tos-test-hosts-a").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, TARGET).unwrap();
        let applier = HostsApplier::at(&p);
        let payload = encode(&HostsPayload {
            entries: parse_hosts(SOURCE),
        })
        .unwrap();
        let mut journal = RecJournal::new(|| fs::read_to_string(&p).unwrap());
        let r = applier.apply(
            &item(payload.clone(), None),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let msg = r.message.unwrap();
        assert!(msg.contains("3 dòng") && msg.contains("nas"), "{msg}");
        assert_eq!(journal.entries.len(), 1);
        let (entry, at_record) = &journal.entries[0].clone();
        assert_eq!(at_record, TARGET, "journal phải ghi trước khi sửa");
        assert_eq!((entry.owner.as_str(), entry.user.as_ref()), (NAME, None));
        let (_, undo) = undo_of(entry, SettingKind::Hosts).unwrap();
        let undo: HostsUndo = decode(undo, "x").unwrap();
        assert!(undo.newline_added && !undo.file_created);
        assert_eq!(fs::read_to_string(&undo.backup).unwrap(), TARGET);
        let marker = &undo.added[0];
        assert!(
            marker.is_ascii() && marker.starts_with(MARKER_PREFIX),
            "{marker}"
        );
        let after = fs::read_to_string(&p).unwrap();
        assert_eq!(
            after,
            format!(
                "{TARGET}\r\n{marker}\r\n10.0.0.5 srv.local srv\r\n10.0.0.7 extra\r\n::1 v6.local\r\n"
            )
        );
        // Ghi nguyên tử: không sót file tạm.
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);

        // Áp lần nữa: không thiếu gì nhưng có tên trùng khác IP → Manual, không ghi.
        let r = applier.apply(
            &item(payload, None),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Manual);
        assert_eq!(journal.entries.len(), 1);

        // Người khác thêm dòng sau đó: hoàn tác giữ dòng đó.
        let mut later = fs::read_to_string(&p).unwrap();
        later.push_str("10.1.1.1 later\r\n");
        fs::write(&p, &later).unwrap();
        for _ in 0..2 {
            applier.undo(entry).unwrap();
            assert_eq!(
                fs::read_to_string(&p).unwrap(),
                format!("{TARGET}\r\n10.1.1.1 later\r\n")
            );
        }
    }

    #[test]
    fn identical_hosts_is_skipped_and_lf_file_keeps_lf() {
        let dir = TempDir::new("tos-test-hosts-s").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, "10.0.0.5 srv\n").unwrap();
        let applier = HostsApplier::at(&p);
        let mut journal = RecJournal::new(String::new);
        let one = |names: &[&str]| {
            encode(&HostsPayload {
                entries: vec![HostsEntry {
                    ip: "10.0.0.5".into(),
                    names: names.iter().map(|s| s.to_string()).collect(),
                }],
            })
            .unwrap()
        };
        let ctx = ApplyContext::default();
        let r = applier.apply(&item(one(&["SRV"]), None), None, &ctx, &mut journal);
        assert_eq!(r.status, ItemStatus::Skipped);
        assert!(journal.entries.is_empty());
        let r = applier.apply(&item(one(&["new"]), None), None, &ctx, &mut journal);
        assert_eq!(r.status, ItemStatus::Done);
        let marker = marker_of(&journal.entries[0].0);
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            format!("10.0.0.5 srv\n{marker}\n10.0.0.5 new\n")
        );
        applier.undo(&journal.entries[0].0).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "10.0.0.5 srv\n");
    }

    fn marker_of(entry: &JournalEntry) -> String {
        let (_, undo) = undo_of(entry, SettingKind::Hosts).unwrap();
        decode::<HostsUndo>(undo, "x").unwrap().added[0].clone()
    }

    fn one_entry(ip: &str, names: &[&str]) -> serde_json::Value {
        encode(&HostsPayload {
            entries: vec![HostsEntry {
                ip: ip.into(),
                names: names.iter().map(|s| s.to_string()).collect(),
            }],
        })
        .unwrap()
    }

    /// Hai lần chuyển cùng dòng: hoàn tác lần đầu (cả hai lần gọi) không đụng khối của lần sau.
    #[test]
    fn undo_removes_only_its_own_block() {
        let dir = TempDir::new("tos-test-hosts-blk").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, "127.0.0.1 localhost\r\n").unwrap();
        let applier = HostsApplier::at(&p);
        let ctx = ApplyContext::default();
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &item(one_entry("10.0.0.1", &["a"]), None),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done);
        // Lần chuyển sau (sau khi người dùng xóa dòng `a` bằng tay) thêm lại đúng dòng đó.
        let first = marker_of(&journal.entries[0].0);
        fs::write(&p, format!("127.0.0.1 localhost\r\n{first}\r\n")).unwrap();
        let r = applier.apply(
            &item(one_entry("10.0.0.1", &["a"]), None),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done);
        let second = marker_of(&journal.entries[1].0);
        assert_ne!(first, second, "mỗi lần áp một mã riêng");
        let expected_after = format!("127.0.0.1 localhost\r\n{second}\r\n10.0.0.1 a\r\n");
        for _ in 0..2 {
            applier.undo(&journal.entries[0].0).unwrap();
            assert_eq!(fs::read_to_string(&p).unwrap(), expected_after);
        }
        applier.undo(&journal.entries[1].0).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "127.0.0.1 localhost\r\n");
    }

    /// Dòng người khác chèn vào giữa khối được giữ; khối chỉ bỏ phần liền sau dòng đánh dấu.
    #[test]
    fn remove_block_stops_at_foreign_line() {
        let added = vec![
            "# Transfer OS 1-2-3: x".to_string(),
            "1.1.1.1 a".into(),
            "2.2.2.2 b".into(),
        ];
        let text = b"x\n# Transfer OS 1-2-3: x\n1.1.1.1 a\n9.9.9.9 mine\n2.2.2.2 b\n";
        let (out, at_end) = remove_block(text, &added).unwrap();
        assert_eq!(out, b"x\n9.9.9.9 mine\n2.2.2.2 b\n");
        assert!(!at_end);
        assert!(remove_block(b"x\n1.1.1.1 a\n", &added).is_none());
    }

    /// Hosts chưa có: áp tạo file, hoàn tác xóa file (lặp lại được).
    #[test]
    fn creates_missing_hosts_and_undo_deletes_it() {
        let dir = TempDir::new("tos-test-hosts-new").unwrap();
        let p = dir.0.join("hosts");
        let applier = HostsApplier::at(&p);
        let mut journal = RecJournal::new(|| p.exists().to_string());
        let r = applier.apply(
            &item(one_entry("10.0.0.1", &["a"]), None),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done, "{:?}", r.message);
        let (entry, at_record) = &journal.entries[0];
        assert_eq!(at_record, "false");
        let (_, undo) = undo_of(entry, SettingKind::Hosts).unwrap();
        assert!(decode::<HostsUndo>(undo, "x").unwrap().file_created);
        assert!(p.exists());
        for _ in 0..2 {
            applier.undo(entry).unwrap();
            assert!(!p.exists());
        }
    }

    /// Hosts bị mất/rỗng (mất điện, bị xóa): hoàn tác trả lại bản gốc từ bản sao lưu.
    #[test]
    fn undo_restores_backup_when_hosts_lost() {
        let dir = TempDir::new("tos-test-hosts-lost").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, TARGET).unwrap();
        let applier = HostsApplier::at(&p);
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &item(one_entry("10.0.0.1", &["a"]), None),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done);
        let entry = journal.entries[0].0.clone();
        fs::write(&p, "").unwrap();
        applier.undo(&entry).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), TARGET);
        fs::remove_file(&p).unwrap();
        applier.undo(&entry).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), TARGET);
        // Có nội dung (không mất): không thay bằng bản gốc.
        fs::write(&p, "10.9.9.9 other\r\n").unwrap();
        applier.undo(&entry).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "10.9.9.9 other\r\n");
    }

    /// Tên thuộc miền Microsoft không được thêm (Defender `HostsFileHijack`), chỉ báo làm tay.
    #[test]
    fn never_adds_microsoft_domains() {
        for n in [
            "microsoft.com",
            "WWW.Microsoft.com",
            "x.windowsupdate.com",
            "login.live.com.",
            "a.b.azureedge.net",
        ] {
            assert!(is_protected(n), "{n}");
        }
        for n in [
            "notmicrosoft.com",
            "microsoft.com.evil",
            "live.co",
            "srv.local",
        ] {
            assert!(!is_protected(n), "{n}");
        }
        let dir = TempDir::new("tos-test-hosts-ms").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, "127.0.0.1 localhost\r\n").unwrap();
        let applier = HostsApplier::at(&p);
        let ctx = ApplyContext::default();
        let mut journal = RecJournal::new(String::new);
        let r = applier.apply(
            &item(
                one_entry("0.0.0.0", &["update.microsoft.com", "telemetry.bing.com"]),
                None,
            ),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Manual);
        assert!(r.message.unwrap().contains("update.microsoft.com"));
        assert!(journal.entries.is_empty());
        assert_eq!(fs::read_to_string(&p).unwrap(), "127.0.0.1 localhost\r\n");
        let r = applier.apply(
            &item(one_entry("10.0.0.2", &["intranet", "office.com"]), None),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Done);
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.contains("10.0.0.2 intranet\r\n") && !text.contains("office.com"));
    }

    #[test]
    fn rejects_corrupt_or_user_payload_without_writing() {
        let dir = TempDir::new("tos-test-hosts-f").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, TARGET).unwrap();
        let applier = HostsApplier::at(&p);
        let mut journal = RecJournal::new(String::new);
        let ctx = ApplyContext::default();
        let bad =
            serde_json::json!({ "entries": [{ "ip": "test-secret", "names": "test-secret" }] });
        let r = applier.apply(&item(bad, None), None, &ctx, &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(!r.message.unwrap().contains("test-secret"));
        let only_bad = encode(&HostsPayload {
            entries: vec![HostsEntry {
                ip: "x".into(),
                names: vec!["y".into()],
            }],
        })
        .unwrap();
        let r = applier.apply(&item(only_bad, None), None, &ctx, &mut journal);
        assert_eq!(r.status, ItemStatus::Failed);
        let owned = encode(&HostsPayload { entries: vec![] }).unwrap();
        let r = applier.apply(
            &item(owned, Some(Sid("S-1-5-21-1".into()))),
            None,
            &ctx,
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        assert!(journal.entries.is_empty());
        assert_eq!(fs::read_to_string(&p).unwrap(), TARGET);
    }

    #[test]
    fn journal_failure_leaves_file_untouched() {
        let dir = TempDir::new("tos-test-hosts-j").unwrap();
        let p = dir.0.join("hosts");
        fs::write(&p, TARGET).unwrap();
        let mut journal = RecJournal::new(String::new);
        journal.fail = true;
        let payload = encode(&HostsPayload {
            entries: parse_hosts(SOURCE),
        })
        .unwrap();
        let r = HostsApplier::at(&p).apply(
            &item(payload, None),
            None,
            &ApplyContext::default(),
            &mut journal,
        );
        assert_eq!(r.status, ItemStatus::Failed);
        assert_eq!(fs::read_to_string(&p).unwrap(), TARGET);
    }

    /// Chỉ đọc: tìm được file hosts thật của máy chạy test.
    #[test]
    fn finds_system_hosts_path() {
        let p = system_hosts_path().unwrap();
        assert!(
            p.ends_with(r"System32\drivers\etc\hosts"),
            "{}",
            p.display()
        );
        assert_eq!(
            serde_json::to_value(SettingKind::Hosts).unwrap(),
            serde_json::json!(NAME)
        );
    }
}
