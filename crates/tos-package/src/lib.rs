//! Định dạng gói: manifest.json + chunks/*.zst + index.json, băm blake3. Làn M.
//!
//! Một gói là tập "blob" có tên. Mạng và ổ rời chỉ khác nhau ở chỗ cất blob (`tos-transport`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

use tos_model::name::LooseKeys;
use tos_model::{
    ItemId, ItemKind, LogicalPath, MAX_SETTING_PAYLOAD, MAX_SETTING_STREAMS, Manifest, ModelError,
    PathRoot, SettingStream,
};

mod base;
mod crypt;
mod read;
mod write;

pub use base::BaseInput;
pub use crypt::{
    Completeness, Encryption, KdfParams, MIN_PASSWORD_CHARS, PackageKey, Password, PasswordError,
    Pin, UnlockError, Unlocked, UnlockedWithBase, blob_raw_len, check_complete,
    check_complete_with_base, check_complete_with_base_pinned, encryption, is_encrypted_blob,
    plain_pin, unlock, unlock_find_base, unlock_pinned, unlock_with_base,
};
pub use read::{ItemReader, PackageReader};
pub use write::{
    reused_bytes, write_package, write_package_encrypted, write_package_incremental,
    write_package_incremental_encrypted,
};

/// Phía gửi ghi blob vào đây (thư mục trên ổ rời, hoặc kết nối mạng tới máy đích).
/// Hợp đồng ADR 0001 §5; implementation ở `tos-transport` (dùng lại qua `tos_transport::PackageSink`).
/// Mỗi sink gắn với **một** `package_id` khi tạo; blob của gói khác không bao giờ được tính.
pub trait PackageSink {
    /// Chỉ trả `Ok` khi bên nhận đã kiểm blake3 và đã flush blob xuống đĩa.
    fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()>;
    /// Bên nhận đã có blob này **với đúng băm** `blake3` (hex) → bỏ qua khi gửi lại.
    /// Cùng tên mà khác băm (lần đóng gói trước) = chưa có.
    fn has(&mut self, name: &str, blake3: &str) -> io::Result<bool>;
    /// Báo đã gửi đủ.
    fn finish(&mut self) -> io::Result<()>;
    /// Dọn blob thừa của lần ghi trước mà `keep` không tham chiếu (ADR 0015 mục 7). Writer gọi
    /// đúng một lần, sau `put(index.json)` và trước `put(manifest.json)`. Mặc định: `Unsupported`
    /// (không im lặng thành công) — gói mã hóa coi đó là lỗi ghi, gói rõ bỏ qua.
    fn prune(&mut self, keep: &PackageIndex) -> io::Result<()> {
        let _ = keep;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "chỗ lưu gói không dọn được khối cũ còn sót từ lần ghi trước",
        ))
    }
}

/// Phía nhận/áp đọc blob từ đây.
pub trait PackageSource {
    fn list(&mut self) -> io::Result<Vec<String>>;
    /// Bên gọi tự kiểm băm theo index trước khi giải nén.
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>>;
}

/// Nguồn mượn (`&mut nguồn`), để truyền nguồn đang giữ vào hàm nhận nguồn theo giá trị (`unlock_with_base` qua
/// `unlock_find_base`).
impl<S: PackageSource + ?Sized> PackageSource for &mut S {
    fn list(&mut self) -> io::Result<Vec<String>> {
        (**self).list()
    }
    fn get(&mut self, name: &str) -> io::Result<Vec<u8>> {
        (**self).get(name)
    }
}

pub const MANIFEST: &str = "manifest.json";
pub const INDEX: &str = "index.json";
/// Khối dữ liệu tối đa trước nén.
pub const CHUNK_SIZE: u64 = 64 * 1024 * 1024;
/// Số khối lớn nhất còn đặt tên được bằng 6 chữ số.
pub const MAX_CHUNK: u32 = 999_999;
/// Cỡ tối đa của `index.json`, `manifest.json` (bằng khung pipe lớn của ADR 0011 mục 4); kiểm
/// ngay sau khi đọc, trước khi parse/giải mã (ADR 0015 mục 2).
pub const MAX_METADATA_BLOB: usize = 256 * 1024 * 1024;
/// Số đoạn tối đa trong index.
pub const MAX_SEGMENTS: usize = 1 << 24;
/// Độ dài tối đa (byte) của tên luồng ADS / luồng cài đặt.
pub const MAX_STREAM_NAME: usize = 255;

/// Tên blob của khối thứ `n`: `chunks/000001.zst`.
pub fn chunk_name(n: u32) -> String {
    format!("chunks/{n:06}.zst")
}

/// Tên blob đến từ máy khác: chỉ cho đúng 3 dạng trên, chặn ghi ra ngoài thư mục gói.
pub fn is_valid_blob_name(name: &str) -> bool {
    if name == MANIFEST || name == INDEX {
        return true;
    }
    name.strip_prefix("chunks/")
        .and_then(|rest| rest.strip_suffix(".zst"))
        .is_some_and(|n| n.len() == 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// "Nằm ở đâu": vị trí dữ liệu của từng mục trong các khối.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct PackageIndex {
    pub package_id: String,
    pub chunks: Vec<ChunkInfo>,
    /// File lớn trải nhiều khối: nhiều đoạn cùng `item`, theo thứ tự `file_offset`.
    pub segments: Vec<Segment>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct ChunkInfo {
    pub n: u32,
    /// blake3 hex của blob đã nén (kiểm khi nhận, trước khi giải nén).
    pub blake3: String,
    pub raw_size: u64,
    pub stored_size: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Segment {
    pub item: ItemId,
    /// `None` = nội dung chính; `Some("Zone.Identifier")` = luồng ADS.
    pub stream: Option<String>,
    pub chunk: u32,
    /// Vị trí trong khối đã giải nén.
    pub offset: u64,
    pub len: u64,
    /// Vị trí trong file gốc.
    pub file_offset: u64,
    /// `true` = đoạn mượn khối của gói nền (ADR 0016 mục 3): `chunk`, `offset`, `len` theo index **gói nền**; chỉ
    /// cho luồng chính (`stream = None`) của mục `File`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub base: bool,
}

/// Kiểm manifest + index đến từ máy khác **trước khi** đọc khối hay ghi file nào.
/// Khi giải nén, bên đọc còn phải chặn kích thước ra ở `ChunkInfo::raw_size` (≤ `CHUNK_SIZE`).
///
/// `base`: index của gói nền đã kiểm (`BaseInput::index`) khi manifest là gói tăng dần (ADR 0016 mục 3, bước 2).
/// Thứ tự: mọi kiểm không cần gói nền (manifest, mục, index của chính gói) chạy trước; rồi mới đòi gói nền
/// (`ModelError::BaseMissing` khi manifest có `base` mà bên gọi không đưa index nền, kể cả khi không có đoạn mượn
/// nào) và kiểm đoạn mượn theo index nền.
pub fn validate(
    manifest: &Manifest,
    index: &PackageIndex,
    base: Option<&PackageIndex>,
) -> Result<(), ModelError> {
    let bad = |why: String| Err(ModelError::InvalidPackage(why));
    let streams = check_manifest(manifest)?;
    if index.package_id != manifest.package_id {
        return bad("index không thuộc gói này".into());
    }
    index_limits(index)?;
    let chunks = chunk_sizes(index)?;
    // Đoạn của chính gói: nằm trong khối, thuộc luồng có thật. Đoạn mượn để sau khi có index nền.
    let mut covered: BTreeMap<StreamKey, Vec<(u64, u64)>> = BTreeMap::new();
    let mut borrowed = Vec::new();
    for s in &index.segments {
        let key = (s.item, s.stream.as_deref());
        let Some(&size) = streams.get(&key) else {
            return bad(format!("đoạn trỏ tới luồng không có: {key:?}"));
        };
        let in_file = s
            .file_offset
            .checked_add(s.len)
            .is_some_and(|end| end <= size);
        if !in_file {
            return bad(format!("đoạn vượt giới hạn: {key:?}"));
        }
        if s.base {
            if manifest.base.is_none() {
                return bad("đoạn mượn khối của gói nền trong gói không có gói nền".into());
            }
            borrowed.push(s);
        } else {
            let Some(&raw) = chunks.get(&s.chunk) else {
                return bad(format!("đoạn trỏ tới khối không có: {}", s.chunk));
            };
            if !s.offset.checked_add(s.len).is_some_and(|end| end <= raw) {
                return bad(format!("đoạn vượt giới hạn: {key:?}"));
            }
        }
        covered.entry(key).or_default().push((s.file_offset, s.len));
    }
    for (key, parts) in &mut covered {
        parts.sort_unstable();
        let mut next = 0;
        for &(off, len) in parts.iter() {
            if off != next {
                return bad(format!("đoạn chồng hoặc hở: {key:?}"));
            }
            next += len;
        }
        if next != streams[key] {
            return bad(format!("thiếu dữ liệu: {key:?}"));
        }
    }
    // Bản ≥ 4 (ADR 0016 mục 3): gói hoàn tất phủ mọi luồng cỡ > 0. Bản 1–3 giữ mức kiểm cũ.
    if manifest.schema_version >= 4
        && let Some((key, _)) = streams
            .iter()
            .find(|(key, size)| **size > 0 && !covered.contains_key(*key))
    {
        return bad(format!("thiếu dữ liệu: {key:?}"));
    }

    // Bước 2: tham chiếu gói nền.
    let base_chunks = match (&manifest.base, base) {
        (None, None) => return Ok(()),
        (None, Some(_)) => {
            return bad("bên gọi đưa gói nền cho gói không phải gói tăng dần".into());
        }
        (Some(_), None) => {
            return Err(ModelError::BaseMissing(
                "gói tăng dần cần gói nền để kiểm và đọc".into(),
            ));
        }
        (Some(r), Some(ix)) => {
            if !ix.package_id.eq_ignore_ascii_case(&r.package_id) {
                return Err(ModelError::BaseMismatch("mã gói nền khác".into()));
            }
            chunk_sizes(ix)?
        }
    };
    for s in borrowed {
        let Some(&raw) = base_chunks.get(&s.chunk) else {
            return bad(format!("đoạn mượn khối {} không có trong gói nền", s.chunk));
        };
        if !s.offset.checked_add(s.len).is_some_and(|end| end <= raw) {
            return bad(format!("đoạn mượn vượt giới hạn khối nền {}", s.chunk));
        }
    }
    Ok(())
}

/// Phần của `validate` chỉ cần manifest (không cần index): bên ghi gọi trước khi đọc file nào.
pub(crate) fn validate_manifest(manifest: &Manifest) -> Result<(), ModelError> {
    check_manifest(manifest).map(|_| ())
}

/// Phiên bản, mã gói, `base`/`presync` (ADR 0016 mục 2), ứng dụng (ADR 0013), mục. Trả kích thước từng luồng.
fn check_manifest(manifest: &Manifest) -> Result<BTreeMap<StreamKey<'_>, u64>, ModelError> {
    let bad = |why: String| Err(ModelError::InvalidPackage(why));
    let version = manifest.schema_version;
    if !(tos_model::MIN_SCHEMA_VERSION..=tos_model::SCHEMA_VERSION).contains(&version) {
        return bad(format!("phiên bản manifest {version}"));
    }
    if !valid_package_id(&manifest.package_id) {
        return bad("mã gói không hợp lệ".into());
    }
    if version < 4 && (manifest.base.is_some() || manifest.presync) {
        return bad(format!(
            "manifest bản {version} không có gói nền hay gửi trước"
        ));
    }
    if let Some(r) = &manifest.base {
        // `file::package_dir` đưa mã về chữ thường: hai mã chỉ khác hoa thường là cùng một thư mục.
        if !valid_package_id(&r.package_id)
            || r.package_id.eq_ignore_ascii_case(&manifest.package_id)
        {
            return bad("mã gói nền không hợp lệ".into());
        }
        if !is_hex64_lower(&r.index_blake3) || !is_hex64_lower(&r.manifest_blake3) {
            return bad("băm gói nền không hợp lệ".into());
        }
        if manifest.presync {
            return bad("gói gửi trước không được là gói tăng dần".into());
        }
    }
    // Bản ghi ứng dụng (ADR 0013 mục 1).
    manifest.check_apps()?;

    // Mục: id không trùng, đường dẫn và tên luồng hợp lệ, không trùng; ghi nhớ kích thước từng luồng.
    let mut ids = BTreeSet::new();
    let mut streams: BTreeMap<StreamKey, u64> = BTreeMap::new();
    // NTFS không phân biệt hoa thường: hai mục `A.txt` và `a.txt` sẽ ghi đè nhau ở máy đích. Chặn: bậc lỏng của
    // `tos_model::name` (gồm mọi cặp NTFS coi là một và mọi cặp `to_lowercase` cũ coi là một), không bắc cầu nên
    // dùng ba tập, trùng ở tập nào cũng là trùng (P6-3).
    let mut paths: [BTreeSet<(PathRoot, String)>; 3] = Default::default();
    let mut unique_path = |p: &LogicalPath| {
        p.validate()?;
        if !insert_loose(&mut paths, &p.root, &p.rel) {
            return Err(ModelError::InvalidPackage(format!(
                "trùng đường dẫn {:?}",
                p.rel
            )));
        }
        Ok(())
    };
    for item in &manifest.items {
        if !ids.insert(item.id) {
            return bad(format!("trùng mục {:?}", item.id));
        }
        match &item.kind {
            ItemKind::File(f) => {
                unique_path(&f.path)?;
                let mut ads: [BTreeSet<((), String)>; 3] = Default::default();
                if f.blake3.as_deref().is_some_and(|h| !is_hex64(h)) {
                    return bad(format!("băm không hợp lệ ở {:?}", item.id));
                }
                streams.insert((item.id, None), f.size);
                for s in &f.alt_streams {
                    if s.name.len() > MAX_STREAM_NAME {
                        return bad(format!("tên luồng ADS quá dài ở {:?}", item.id));
                    }
                    if s.name.is_empty() || s.name.chars().any(|c| c < ' ' || "\\/:".contains(c)) {
                        return bad(format!("tên luồng ADS không hợp lệ: {:?}", s.name));
                    }
                    if !insert_loose(&mut ads, &(), &s.name) {
                        return bad(format!("trùng luồng ADS {:?}", s.name));
                    }
                    streams.insert((item.id, Some(&s.name)), s.size);
                }
            }
            ItemKind::Directory(d) => unique_path(&d.path)?,
            ItemKind::Setting(s) => {
                // Bản 1: nội dung nằm trong payload (base64), chưa có luồng, không có trần.
                if version < 2 {
                    if !s.streams.is_empty() {
                        return bad(format!("manifest bản {version} không có luồng cài đặt"));
                    }
                    continue;
                }
                let payload = serde_json::to_vec(&s.payload)
                    .map_err(|_| ModelError::InvalidPackage(format!("payload {:?}", item.id)))?;
                if payload.len() > MAX_SETTING_PAYLOAD {
                    return bad(format!("payload của {:?} quá lớn", item.id));
                }
                if s.streams.len() > MAX_SETTING_STREAMS {
                    return bad(format!("{:?} có quá nhiều luồng", item.id));
                }
                for st in &s.streams {
                    if !SettingStream::valid_name(&st.name) {
                        return bad(format!("tên luồng cài đặt không hợp lệ: {:?}", st.name));
                    }
                    // Đường dẫn nguồn: chỉ kiểm cú pháp, không phải chỗ ghi trên máy đích.
                    st.source.validate()?;
                    if streams.insert((item.id, Some(&st.name)), st.size).is_some() {
                        return bad(format!("trùng luồng {:?} ở {:?}", st.name, item.id));
                    }
                }
            }
            ItemKind::RegistryKey(_) => {}
        }
    }
    Ok(streams)
}

/// Khối: số không trùng, kích thước trong giới hạn. Trả số khối → `raw_size`.
fn chunk_sizes(index: &PackageIndex) -> Result<BTreeMap<u32, u64>, ModelError> {
    let bad = |why: String| Err(ModelError::InvalidPackage(why));
    let mut chunks = BTreeMap::new();
    for c in &index.chunks {
        if c.n > MAX_CHUNK || c.raw_size > CHUNK_SIZE || !is_hex64(&c.blake3) {
            return bad(format!("khối {} không hợp lệ", c.n));
        }
        if chunks.insert(c.n, c.raw_size).is_some() {
            return bad(format!("trùng khối {}", c.n));
        }
    }
    Ok(chunks)
}

/// Trần của index (ADR 0015 mục 2): mã gói như tên thư mục gói, số đoạn, độ dài tên luồng.
fn index_limits(index: &PackageIndex) -> Result<(), ModelError> {
    index_limits_with(index, MAX_SEGMENTS)
}

pub(crate) fn index_limits_with(
    index: &PackageIndex,
    max_segments: usize,
) -> Result<(), ModelError> {
    let bad = |why: &str| Err(ModelError::InvalidPackage(why.into()));
    if !valid_package_id(&index.package_id) {
        return bad("mã gói không hợp lệ");
    }
    if index.segments.len() > max_segments {
        return bad("index có quá nhiều đoạn");
    }
    let long = |s: &Segment| s.stream.as_ref().is_some_and(|n| n.len() > MAX_STREAM_NAME);
    if index.segments.iter().any(long) {
        return bad("tên luồng trong index quá dài");
    }
    // Đoạn mượn (ADR 0016 mục 3, bước 1): chỉ kiểm dạng; khối nằm trong gói nền, kiểm ở `validate`.
    let bad_borrow = |s: &Segment| {
        s.stream.is_some()
            || s.len == 0
            || s.chunk > MAX_CHUNK
            || s.offset.checked_add(s.len).is_none()
            || s.file_offset.checked_add(s.len).is_none()
    };
    if index.segments.iter().any(|s| s.base && bad_borrow(s)) {
        return bad("đoạn mượn khối của gói nền không hợp lệ");
    }
    Ok(())
}

/// Cùng quy tắc với `tos_transport::check_package_id` (mã gói là tên thư mục trên đĩa):
/// 1–64 ký tự `[A-Za-z0-9_-]`, không phải tên thiết bị Windows.
fn valid_package_id(id: &str) -> bool {
    let up = id.to_ascii_uppercase();
    let device = ["CON", "PRN", "AUX", "NUL"].contains(&up.as_str())
        || (up.len() == 4
            && (up.starts_with("COM") || up.starts_with("LPT"))
            && up.as_bytes()[3].is_ascii_digit());
    (1..=64).contains(&id.len())
        && !device
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Phần của `validate` chỉ cần index: mã khối, cỡ, băm hex, đoạn nằm trong khối. Dùng khi chưa
/// có manifest để đối chiếu (gói mã hóa chưa mở khóa, ADR 0015 mục 6). Đoạn mượn chỉ kiểm dạng
/// (`index_limits`), không đòi khối có trong index của chính gói (ADR 0016 mục 3, bước 1).
pub(crate) fn validate_index(index: &PackageIndex) -> Result<(), ModelError> {
    index_limits(index)?;
    let chunks = chunk_sizes(index)?;
    for s in index.segments.iter().filter(|s| !s.base) {
        let Some(&raw) = chunks.get(&s.chunk) else {
            return Err(ModelError::InvalidPackage(format!(
                "đoạn trỏ tới khối không có: {}",
                s.chunk
            )));
        };
        if !s.offset.checked_add(s.len).is_some_and(|end| end <= raw) {
            return Err(ModelError::InvalidPackage(format!(
                "đoạn vượt giới hạn khối {}",
                s.chunk
            )));
        }
    }
    Ok(())
}

/// (mục, luồng ADS hoặc None = nội dung chính).
type StreamKey<'a> = (ItemId, Option<&'a str>);

/// Thêm `name` vào ba tập khóa lỏng ([`LooseKeys`]); `false` nếu trùng ở bất kỳ tập nào.
fn insert_loose<R: Ord + Clone>(
    sets: &mut [BTreeSet<(R, String)>; 3],
    root: &R,
    name: &str,
) -> bool {
    let keys = LooseKeys::new(name);
    let dup = sets
        .iter()
        .zip(keys.keys())
        .any(|(set, k)| set.contains(&(root.clone(), k.clone())));
    for (set, k) in sets.iter_mut().zip(keys.keys()) {
        set.insert((root.clone(), k.clone()));
    }
    !dup
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Băm trong `BaseRef`: 64 hex chữ thường (so bằng `==` với `blake3::Hash::to_hex`).
fn is_hex64_lower(s: &str) -> bool {
    is_hex64(s) && !s.bytes().any(|b| b.is_ascii_uppercase())
}

#[cfg(test)]
mod rw_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tos_model::*;

    const H: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn manifest() -> Manifest {
        Manifest {
            schema_version: SCHEMA_VERSION,
            base: None,
            presync: false,
            package_id: "p1".into(),
            created_unix: 0,
            source: MachineInfo {
                hostname: "may-cu".into(),
                os_product: "Windows 10 Pro".into(),
                os_build: 19045,
                os_display_version: "22H2".into(),
                arch: Arch::X64,
                locale: "vi-VN".into(),
            },
            users: vec![],
            items: vec![Item {
                id: ItemId(1),
                group: "Tài liệu".into(),
                context: RunContext::Admin,
                owner: None,
                kind: ItemKind::File(FileItem {
                    path: LogicalPath::new(PathRoot::ProgramData, r"a\b.txt").unwrap(),
                    size: 10,
                    attributes: 0,
                    created_ft: u64::MAX,
                    modified_ft: 0,
                    sddl: None,
                    alt_streams: vec![AltStream {
                        name: "Zone.Identifier".into(),
                        size: 3,
                    }],
                    blake3: None,
                }),
            }],
            apps: vec![],
        }
    }

    fn seg(stream: Option<&str>, offset: u64, len: u64, file_offset: u64) -> Segment {
        Segment {
            item: ItemId(1),
            stream: stream.map(Into::into),
            chunk: 1,
            offset,
            len,
            file_offset,
            base: false,
        }
    }

    fn index(segments: Vec<Segment>) -> PackageIndex {
        PackageIndex {
            package_id: "p1".into(),
            chunks: vec![ChunkInfo {
                n: 1,
                blake3: H.into(),
                raw_size: 13,
                stored_size: 5,
            }],
            segments,
        }
    }

    #[test]
    fn accepts_complete_index() {
        let ix = index(vec![
            seg(None, 0, 4, 0),
            seg(None, 4, 6, 4),
            seg(Some("Zone.Identifier"), 10, 3, 0),
        ]);
        validate(&manifest(), &ix, None).unwrap();
        // Bản 1–3: không có đoạn nào cho một mục = mục không có trong gói (hợp lệ).
        let mut v3 = manifest();
        v3.schema_version = 3;
        validate(&v3, &index(vec![]), None).unwrap();
        // Bản 4 (ADR 0016 mục 3): mọi luồng cỡ > 0 phải có đoạn, kể cả ADS.
        let err = validate(&manifest(), &index(vec![]), None).unwrap_err();
        assert!(err.to_string().contains("thiếu dữ liệu"), "{err}");
        let main_only = index(vec![seg(None, 0, 10, 0)]);
        let err = validate(&manifest(), &main_only, None).unwrap_err();
        assert!(err.to_string().contains("Zone.Identifier"), "{err}");
        validate(&v3, &main_only, None).unwrap();
    }

    #[test]
    fn rejects_bad_indexes() {
        let cases = [
            vec![seg(None, 0, 9, 0)],                     // thiếu 1 byte
            vec![seg(None, 0, 6, 0), seg(None, 4, 6, 4)], // chồng nhau
            vec![seg(None, 10, 10, 0)],                   // vượt khối
            vec![seg(None, u64::MAX, 2, 0)],              // tràn số
            vec![seg(Some("khong-co"), 0, 3, 0)],         // luồng không có
            vec![Segment {
                chunk: 2,
                ..seg(None, 0, 10, 0)
            }], // khối không có
        ];
        for (i, segs) in cases.into_iter().enumerate() {
            assert!(
                validate(&manifest(), &index(segs), None).is_err(),
                "case {i}"
            );
        }
        let mut other = index(vec![]);
        other.package_id = "p2".into();
        assert!(validate(&manifest(), &other, None).is_err());
        let mut unnamable = index(vec![]);
        unnamable.chunks[0].n = MAX_CHUNK + 1; // "chunks/1000000.zst" không phải tên blob hợp lệ
        assert!(validate(&manifest(), &unnamable, None).is_err());
    }

    #[test]
    fn rejects_bad_manifest_paths() {
        let mut m = manifest();
        if let ItemKind::File(f) = &mut m.items[0].kind {
            f.path.rel = r"..\..\Windows\x".into();
        }
        assert!(validate(&m, &index(vec![]), None).is_err());
    }

    #[test]
    fn rejects_duplicate_paths_and_streams_ignoring_case() {
        let mut m = manifest();
        let mut dup = m.items[0].clone();
        dup.id = ItemId(2);
        if let ItemKind::File(f) = &mut dup.kind {
            f.path.rel = r"A\B.TXT".into();
            f.alt_streams.clear();
        }
        m.items.push(dup);
        assert!(validate(&m, &index(vec![]), None).is_err());

        // Thư mục trùng đường dẫn với file cũng không được.
        m.items[1].kind = ItemKind::Directory(DirItem {
            path: LogicalPath::new(PathRoot::ProgramData, r"a\B.txt").unwrap(),
            attributes: 0,
            sddl: None,
        });
        assert!(validate(&m, &index(vec![]), None).is_err());

        // Cùng tên nhưng khác gốc thì được.
        m.items[1].kind = ItemKind::Directory(DirItem {
            path: LogicalPath::new(PathRoot::ProgramFiles, r"a\b.txt").unwrap(),
            attributes: 0,
            sddl: None,
        });
        let full = index(vec![
            seg(None, 0, 10, 0),
            seg(Some("Zone.Identifier"), 10, 3, 0),
        ]);
        validate(&m, &full, None).unwrap();

        let mut m = manifest();
        if let ItemKind::File(f) = &mut m.items[0].kind {
            let again = AltStream {
                name: "zone.identifier".into(),
                size: 3,
            };
            f.alt_streams.push(again);
        }
        assert!(validate(&m, &index(vec![]), None).is_err());
    }

    /// Trùng theo NTFS mà `to_lowercase` cũ để lọt (`ΑΣ`/`ασ`: Σ cuối thành `ς`), và trùng theo `to_lowercase` cũ mà
    /// NTFS coi là khác (Kelvin `\u{212A}`/`k`): cả hai đều bị từ chối (bậc lỏng ⊇ NTFS ∪ bản cũ; P6-3).
    #[test]
    fn rejects_duplicates_under_loose_names() {
        for (a, b) in [
            ("ΑΣ", "ασ"),
            ("\u{212A}.txt", "k.txt"),
            ("\u{1F88}", "\u{1F80}"),
            ("\u{131}x", "Ix"),
        ] {
            let mut m = manifest();
            if let ItemKind::File(f) = &mut m.items[0].kind {
                f.path.rel = a.into();
                f.alt_streams.clear();
            }
            let mut dup = m.items[0].clone();
            dup.id = ItemId(2);
            if let ItemKind::File(f) = &mut dup.kind {
                f.path.rel = b.into();
            }
            m.items.push(dup);
            assert!(validate(&m, &index(vec![]), None).is_err(), "{a:?} {b:?}");
        }
    }

    #[test]
    fn filetime_is_string_on_the_wire() {
        let json = serde_json::to_string(&manifest()).unwrap();
        assert!(json.contains("\"created_ft\":\"18446744073709551615\""));
        let back: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, manifest());
    }

    #[test]
    fn blob_names() {
        assert_eq!(chunk_name(1), "chunks/000001.zst");
        for ok in [MANIFEST, INDEX, "chunks/000001.zst", "chunks/999999.zst"] {
            assert!(is_valid_blob_name(ok), "{ok}");
        }
        for bad in [
            "",
            "../manifest.json",
            "chunks/../../x.zst",
            "chunks/1.zst",
            "chunks/00000a.zst",
            r"chunks\000001.zst",
            "/chunks/000001.zst",
            "chunks/000001.zst/..",
        ] {
            assert!(!is_valid_blob_name(bad), "{bad}");
        }
    }
}
