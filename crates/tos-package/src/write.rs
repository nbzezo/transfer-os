//! Bên ghi gói: nối mọi luồng dữ liệu thành một dòng byte, cắt mỗi `CHUNK_SIZE` (file nhỏ tự
//! nằm chung khối, file lớn tự bị chia), nén zstd, băm blake3 trên blob đã nén.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread;

use tos_model::name::strict_key;
use tos_model::{
    FileItem, Item, ItemData, ItemKind, Manifest, ModelError, PathRoot, SCHEMA_VERSION,
};
use zeroize::Zeroizing;

use crate::crypt::{seal_chunk, seal_manifest};
use crate::{
    BaseInput, CHUNK_SIZE, ChunkInfo, INDEX, MANIFEST, MAX_CHUNK, MAX_SEGMENTS, PackageIndex,
    PackageKey, PackageSink, Segment, chunk_name, validate, validate_manifest,
};

/// Mức zstd. Đổi mức (hoặc phiên bản zstd) làm blob khác băm → lần tiếp tục sau đó gửi lại hết.
const ZSTD_LEVEL: i32 = 1;

/// (tên blob, blake3 hex, dữ liệu)
type Blob = (String, String, Vec<u8>);

/// Đóng gói dữ liệu mọi mục `File` và mọi luồng của mục `Setting` (`SettingItem::streams`) của
/// `manifest` vào `sink`, rồi ghi `index.json`, `manifest.json`, `finish()`. `manifest` phải là bản
/// `SCHEMA_VERSION` và không đổi trong lúc ghi (ADR 0010).
///
/// `open(item)` mở dữ liệu của một mục (đọc từ snapshot); với mục cài đặt, `stream(Some(tên))` trả
/// luồng tên đó. Mỗi luồng phải dài **đúng** kích thước trong manifest, khác thì báo lỗi. Gọi lại với cùng dữ liệu sau khi đứt: khối giống hệt sẽ có
/// cùng băm, khối bên nhận đã có (`has`) thì không gửi lại. Khối sau được đọc + nén trong lúc
/// khối trước đang gửi.
pub fn write_package<D: ItemData>(
    manifest: &Manifest,
    open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
) -> Result<PackageIndex, ModelError> {
    write_with(manifest, open, sink, CHUNK_SIZE as usize)
}

/// Như `write_package` nhưng mã hóa mọi khối và `manifest.json` bằng `key` (ADR 0015): nén →
/// mã hóa → băm; `index.json` ghi rõ, manifest mã hóa gắn băm index. `key` phải được suy cho đúng
/// `manifest.package_id`, khác thì từ chối trước khi đọc gì.
pub fn write_package_encrypted<D: ItemData>(
    manifest: &Manifest,
    open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
    key: &PackageKey,
) -> Result<PackageIndex, ModelError> {
    write_core(manifest, open, sink, CHUNK_SIZE as usize, Some(key), None)
}

/// Ghi **gói tăng dần** trên gói nền `base` (ADR 0016 mục 4). `manifest` là manifest đầy đủ của lần quét mới với
/// `manifest.base == Some(base.base_ref())` (bên gọi đặt) và không `presync`. Mục `File` **không đổi** so với gói nền
/// — gói nền có mục `File` cùng gốc và `rel` (không phân biệt hoa thường, bậc chặt `tos_model::name::strict_key`; P6-3), cùng `size`, `modified_ft`, và đoạn luồng
/// chính trong index nền phủ liền đủ `size` — không bị đọc lại luồng chính: index mượn đoạn của gói nền
/// (`Segment::base`). `open(item)` chỉ được gọi cho mục còn luồng phải đọc (file đổi/mới, ADS, luồng cài đặt).
///
/// Giới hạn đã chấp nhận (ADR 0016 mục 8): file đổi nội dung mà giữ cỡ và ngày sửa bị coi là không đổi. Nếu cả hai
/// bên đều có `FileItem::blake3` mà khác nhau thì file được đọc lại.
///
/// Mọi kiểm chạy trước khi đọc hay ghi gì: mã gói khác mã gói nền (không phân biệt hoa thường, nên không bao giờ ghi
/// vào thư mục gói nền theo mã); gói nền mã hóa thì phải dùng `write_package_incremental_encrypted`. Thư mục đích
/// trùng thư mục gói nền theo đường dẫn: bên gọi/sink kiểm (tos-package không biết đường dẫn).
pub fn write_package_incremental<D: ItemData>(
    manifest: &Manifest,
    open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
    base: &BaseInput,
) -> Result<PackageIndex, ModelError> {
    write_core(manifest, open, sink, CHUNK_SIZE as usize, None, Some(base))
}

/// Như `write_package_incremental` cho gói mã hóa: gói nền phải mã hóa (một mật khẩu cho cả hai, ADR 0016 mục 4).
pub fn write_package_incremental_encrypted<D: ItemData>(
    manifest: &Manifest,
    open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
    base: &BaseInput,
    key: &PackageKey,
) -> Result<PackageIndex, ModelError> {
    write_core(
        manifest,
        open,
        sink,
        CHUNK_SIZE as usize,
        Some(key),
        Some(base),
    )
}

/// Byte gốc mà gói tăng dần của `manifest` trên gói nền `base` **mượn** của gói nền thay vì đọc và gửi: cỡ luồng
/// chính của mọi mục `File` không đổi, theo đúng quy tắc `write_package_incremental` dùng (cùng `Reuse`). Byte phải
/// truyền (`total_bytes` của `open` gói tăng dần, ADR 0016 mục 7) = tổng byte dữ liệu của `manifest` trừ số này; ADS
/// và luồng cài đặt luôn được gửi lại.
pub fn reused_bytes(manifest: &Manifest, base: &BaseInput) -> u64 {
    let reuse = Reuse::from_base(base);
    manifest
        .items
        .iter()
        .filter_map(|item| match &item.kind {
            ItemKind::File(f) if reuse.segments(f).is_some() => Some(f.size),
            _ => None,
        })
        .fold(0, u64::saturating_add)
}

pub(crate) fn write_with<D: ItemData>(
    manifest: &Manifest,
    open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
    chunk_size: usize,
) -> Result<PackageIndex, ModelError> {
    write_core(manifest, open, sink, chunk_size, None, None)
}

pub(crate) fn write_core<D: ItemData>(
    manifest: &Manifest,
    mut open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
    chunk_size: usize,
    key: Option<&PackageKey>,
    base: Option<&BaseInput>,
) -> Result<PackageIndex, ModelError> {
    if let Some(key) = key
        && !key.package_id().eq_ignore_ascii_case(&manifest.package_id)
    {
        return Err(ModelError::Other("khóa mã hóa không thuộc gói này".into()));
    }
    // Hỏng manifest (đường dẫn, trùng id...) thì dừng trước khi đọc file nào.
    let mut index = PackageIndex {
        package_id: manifest.package_id.clone(),
        chunks: vec![],
        segments: vec![],
    };
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(ModelError::Other(format!(
            "chỉ ghi được manifest bản {SCHEMA_VERSION}, không phải {}",
            manifest.schema_version
        )));
    }
    // Gồm: mã gói, `base` khác mã gói này (không phân biệt hoa thường), không cùng `presync`.
    validate_manifest(manifest)?;
    let reuse = match (base, &manifest.base) {
        (None, None) => Reuse::default(),
        (None, Some(_)) => {
            return Err(ModelError::Other(
                "gói tăng dần phải ghi bằng write_package_incremental".into(),
            ));
        }
        (Some(_), None) => {
            return Err(ModelError::Other(
                "manifest không tham chiếu gói nền đã đưa".into(),
            ));
        }
        (Some(b), Some(r)) => {
            if *r != b.base_ref() {
                return Err(ModelError::Other(
                    "manifest tham chiếu gói nền khác gói nền đã đưa".into(),
                ));
            }
            if key.is_some() != b.encrypted() {
                return Err(ModelError::Other(
                    "gói tăng dần và gói nền phải cùng mã hóa hoặc cùng không mã hóa".into(),
                ));
            }
            Reuse::from_base(b)
        }
    };

    let (tx, rx) = sync_channel::<Blob>(1);
    let (packed, sent) = thread::scope(|s| {
        let sink = &mut *sink;
        let sender = s.spawn(move || -> io::Result<()> {
            for (name, hash, data) in rx {
                if !sink.has(&name, &hash)? {
                    sink.put(&name, &data)?;
                }
            }
            Ok(())
        });
        let mut packer = Packer::new(chunk_size, tx, key)?;
        let packed = manifest.items.iter().try_for_each(|item| match &item.kind {
            ItemKind::File(f) => {
                let ads = f
                    .alt_streams
                    .iter()
                    .map(|s| (Some(s.name.as_str()), s.size));
                match reuse.segments(f) {
                    // Không đổi: mượn đoạn luồng chính của gói nền, chỉ đọc ADS (nếu có).
                    Some(segments) => {
                        for s in segments {
                            push_segment(
                                &mut index,
                                Segment {
                                    item: item.id,
                                    base: true,
                                    ..(*s).clone()
                                },
                            )?;
                        }
                        if f.alt_streams.is_empty() {
                            return Ok(());
                        }
                        packer.add(item, &f.path.rel, ads, &mut open, &mut index)
                    }
                    None => {
                        let streams = std::iter::once((None, f.size)).chain(ads);
                        packer.add(item, &f.path.rel, streams, &mut open, &mut index)
                    }
                }
            }
            ItemKind::Setting(s) if !s.streams.is_empty() => {
                let what = format!("cài đặt \"{}\"", s.name);
                let streams = s.streams.iter().map(|st| (Some(st.name.as_str()), st.size));
                packer.add(item, &what, streams, &mut open, &mut index)
            }
            _ => Ok(()),
        });
        let packed = packed.and_then(|()| packer.flush(&mut index));
        drop(packer); // đóng kênh để luồng gửi kết thúc
        let sent = sender
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p));
        Ok::<_, ModelError>((packed, sent))
    })?;
    // Luồng gửi lỗi thì bên đóng gói chỉ thấy "kênh đã đóng": báo lỗi gốc của luồng gửi.
    sent?;
    packed?;
    // Kiểm cả trong bản release: phủ đủ mọi luồng (bản ≥ 4), đoạn mượn nằm trong khối nền, trần số đoạn.
    validate(manifest, &index, base.map(BaseInput::index))?;

    let index_json = to_json(&index)?;
    sink.put(INDEX, &index_json)?;
    // Blob thừa của lần trước phải được dọn trước khi có manifest (ADR 0015 mục 7). Gói mã hóa:
    // mọi lỗi, kể cả `Unsupported`, là lỗi ghi; gói rõ giữ hành vi cũ với sink không dọn được.
    match sink.prune(&index) {
        Err(e) if key.is_none() && e.kind() == io::ErrorKind::Unsupported => {}
        r => r?,
    }
    let manifest_json = Zeroizing::new(to_json(manifest)?);
    match key {
        Some(key) => sink.put(MANIFEST, &seal_manifest(key, &index_json, &manifest_json)?)?,
        None => sink.put(MANIFEST, &manifest_json)?,
    }
    sink.finish()?;
    Ok(index)
}

struct Packer<'k> {
    buf: Vec<u8>,
    chunk_size: usize,
    zstd: zstd::bulk::Compressor<'static>,
    tx: SyncSender<Blob>,
    key: Option<&'k PackageKey>,
}

impl<'k> Packer<'k> {
    fn new(
        chunk_size: usize,
        tx: SyncSender<Blob>,
        key: Option<&'k PackageKey>,
    ) -> io::Result<Self> {
        // Một lõi nén không theo kịp 1 GbE khi máy bận (đo ở ADR 0004); chừa lõi cho đọc và gửi.
        let workers = thread::available_parallelism().map_or(1, |n| n.get() / 2);
        let zstd = compressor(workers as u32)?;
        Ok(Self {
            buf: Vec::with_capacity(chunk_size),
            chunk_size,
            zstd,
            tx,
            key,
        })
    }

    /// Nối các luồng `(tên, kích thước)` của một mục vào dòng khối. `what`: tên mục cho thông báo lỗi.
    fn add<'m, D: ItemData>(
        &mut self,
        item: &Item,
        what: &str,
        streams: impl Iterator<Item = (Option<&'m str>, u64)>,
        open: &mut impl FnMut(&Item) -> Result<D, ModelError>,
        index: &mut PackageIndex,
    ) -> Result<(), ModelError> {
        let changed = || ModelError::Other(format!("{what} đã đổi kích thước so với lúc quét"));
        let mut data = open(item)?;
        for (name, size) in streams {
            let mut r = data.stream(name)?;
            let mut file_offset = 0;
            while file_offset < size {
                if self.buf.len() == self.chunk_size {
                    self.flush(index)?;
                }
                let start = self.buf.len();
                let len = ((self.chunk_size - start) as u64).min(size - file_offset);
                self.buf.resize(start + len as usize, 0);
                r.read_exact(&mut self.buf[start..])
                    .map_err(|e| match e.kind() {
                        io::ErrorKind::UnexpectedEof => changed(),
                        _ => e.into(),
                    })?;
                push_segment(
                    index,
                    Segment {
                        item: item.id,
                        stream: name.map(Into::into),
                        chunk: index.chunks.len() as u32,
                        offset: start as u64,
                        len,
                        file_offset,
                        base: false,
                    },
                )?;
                file_offset += len;
            }
            if r.read(&mut [0])? != 0 {
                return Err(changed());
            }
        }
        Ok(())
    }

    /// Nén, (mã hóa,) băm và chuyển khối đang gom sang luồng gửi.
    fn flush(&mut self, index: &mut PackageIndex) -> Result<(), ModelError> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let n = index.chunks.len() as u32;
        if n > MAX_CHUNK {
            return Err(ModelError::Other("dữ liệu quá lớn cho một gói".into()));
        }
        let frame = self.zstd.compress(&self.buf)?;
        // Nén trước, mã hóa sau; băm trong index là băm blob đã lưu (ADR 0015 mục 3).
        let stored = match self.key {
            Some(key) => seal_chunk(key, n, self.buf.len() as u64, &frame)?,
            None => frame,
        };
        let hash = blake3::hash(&stored).to_hex().to_string();
        index.chunks.push(ChunkInfo {
            n,
            blake3: hash.clone(),
            raw_size: self.buf.len() as u64,
            stored_size: stored.len() as u64,
        });
        self.buf.clear();
        self.tx
            .send((chunk_name(n), hash, stored))
            .map_err(|_| ModelError::Other("luồng gửi đã dừng".into()))
    }
}

/// Thêm đoạn, dừng sớm khi vượt `MAX_SEGMENTS` (không gom hết rồi mới bị `validate` từ chối).
fn push_segment(index: &mut PackageIndex, s: Segment) -> Result<(), ModelError> {
    if index.segments.len() >= MAX_SEGMENTS {
        return Err(ModelError::Other(
            "dữ liệu quá nhiều đoạn cho một gói".into(),
        ));
    }
    index.segments.push(s);
    Ok(())
}

/// Mục `File` của gói nền dùng lại được, theo (gốc, `rel` viết thường) như `validate` so trùng đường dẫn.
#[derive(Default)]
struct Reuse<'b> {
    files: BTreeMap<(PathRoot, String), (&'b FileItem, Vec<&'b Segment>)>,
}

impl<'b> Reuse<'b> {
    fn from_base(base: &'b BaseInput) -> Self {
        let mut main: BTreeMap<_, Vec<&Segment>> = BTreeMap::new();
        for s in &base.index().segments {
            // Gói nền không tăng dần (`BaseInput` đã kiểm), nhưng không bao giờ mượn lại đoạn mượn.
            if s.stream.is_none() && !s.base {
                main.entry(s.item).or_default().push(s);
            }
        }
        let mut files = BTreeMap::new();
        for item in &base.manifest().items {
            let ItemKind::File(f) = &item.kind else {
                continue;
            };
            let mut segments = main.remove(&item.id).unwrap_or_default();
            segments.sort_by_key(|s| s.file_offset);
            // Chỉ dùng lại khi đoạn luồng chính phủ liền đúng `size` (gói nền có thể thiếu mục đã chọn bớt).
            let mut next = 0u64;
            let covers = segments.iter().all(|s| {
                let ok = s.file_offset == next;
                next = next.saturating_add(s.len);
                ok
            }) && next == f.size;
            if covers {
                // Tra cứu nội dung để dùng lại: khóa chặt `strict_key` (bắc cầu; P6-3). Khóa hạ chữ từng cho tệp
                // `\u{212A}.txt` mượn nội dung của `k.txt` cùng kích thước và giờ sửa; tách nhầm chỉ làm mất dùng lại.
                let key = (f.path.root.clone(), strict_key(&f.path.rel));
                files.insert(key, (f, segments));
            }
        }
        Self { files }
    }

    /// Đoạn luồng chính của gói nền nếu `f` không đổi so với gói nền.
    fn segments(&self, f: &FileItem) -> Option<&[&'b Segment]> {
        let (old, segments) = self
            .files
            .get(&(f.path.root.clone(), strict_key(&f.path.rel)))?;
        let hash_differs =
            matches!((&old.blake3, &f.blake3), (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b));
        (old.size == f.size && old.modified_ft == f.modified_ft && !hash_differs)
            .then_some(segments.as_slice())
    }
}

/// Bộ nén của writer. Kết quả không phụ thuộc số luồng, miễn là ≥ 1
/// (test `compression_is_deterministic`); 0 = chế độ một luồng, ra byte khác.
pub(crate) fn compressor(workers: u32) -> io::Result<zstd::bulk::Compressor<'static>> {
    let mut z = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
    z.set_parameter(zstd::zstd_safe::CParameter::NbWorkers(workers.max(1)))?;
    Ok(z)
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, ModelError> {
    serde_json::to_vec_pretty(v).map_err(|e| ModelError::Other(e.to_string()))
}
