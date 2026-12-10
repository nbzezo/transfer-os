//! Bên ghi gói: nối mọi luồng dữ liệu thành một dòng byte, cắt mỗi `CHUNK_SIZE` (file nhỏ tự
//! nằm chung khối, file lớn tự bị chia), nén zstd, băm blake3 trên blob đã nén.

use std::io::{self, Read};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread;

use tos_model::{Item, ItemData, ItemKind, Manifest, ModelError, SCHEMA_VERSION};
use zeroize::Zeroizing;

use crate::crypt::{seal_chunk, seal_manifest};
use crate::{
    CHUNK_SIZE, ChunkInfo, INDEX, MANIFEST, MAX_CHUNK, PackageIndex, PackageKey, PackageSink,
    Segment, chunk_name, validate,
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
    write_core(manifest, open, sink, CHUNK_SIZE as usize, Some(key))
}

pub(crate) fn write_with<D: ItemData>(
    manifest: &Manifest,
    open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
    chunk_size: usize,
) -> Result<PackageIndex, ModelError> {
    write_core(manifest, open, sink, chunk_size, None)
}

pub(crate) fn write_core<D: ItemData>(
    manifest: &Manifest,
    mut open: impl FnMut(&Item) -> Result<D, ModelError>,
    sink: &mut (impl PackageSink + Send),
    chunk_size: usize,
    key: Option<&PackageKey>,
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
    validate(manifest, &index)?;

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
                let streams = std::iter::once((None, f.size)).chain(
                    f.alt_streams
                        .iter()
                        .map(|s| (Some(s.name.as_str()), s.size)),
                );
                packer.add(item, &f.path.rel, streams, &mut open, &mut index)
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
    debug_assert!(validate(manifest, &index).is_ok());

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
                index.segments.push(Segment {
                    item: item.id,
                    stream: name.map(Into::into),
                    chunk: index.chunks.len() as u32,
                    offset: start as u64,
                    len,
                    file_offset,
                });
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
