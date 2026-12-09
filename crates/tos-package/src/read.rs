//! Bên đọc gói: kiểm manifest + index, kiểm băm từng khối **trước** khi giải nén, giải nén không
//! quá `raw_size`, trả dữ liệu từng mục qua `ItemData` cho applier.

use std::collections::BTreeMap;
use std::io::{self, Read};

use tos_model::{ItemData, ItemId, ItemKind, Manifest, ModelError};

use crate::{INDEX, MANIFEST, PackageIndex, PackageSource, chunk_name, validate};

pub struct PackageReader<S> {
    source: S,
    index: PackageIndex,
    /// số khối → vị trí trong `index.chunks`
    chunks: BTreeMap<u32, usize>,
    streams: BTreeMap<(ItemId, Option<String>), Stream>,
    /// Khối vừa giải nén: mục đọc theo thứ tự nên phần lớn lần đọc trúng khối này.
    cache: Option<(u32, Vec<u8>)>,
}

struct Stream {
    size: u64,
    /// vị trí trong `index.segments`, theo `file_offset`
    segments: Vec<usize>,
}

impl<S: PackageSource> PackageReader<S> {
    /// Đọc và kiểm manifest + index. Trả manifest riêng để bên gọi duyệt mục trong lúc đọc dữ liệu.
    pub fn open(mut source: S) -> Result<(Manifest, Self), ModelError> {
        let manifest: Manifest = parse(&source.get(MANIFEST)?, MANIFEST)?;
        let index: PackageIndex = parse(&source.get(INDEX)?, INDEX)?;
        validate(&manifest, &index)?;

        let mut streams = BTreeMap::new();
        for item in &manifest.items {
            let declared: Vec<(Option<String>, u64)> = match &item.kind {
                ItemKind::File(f) => std::iter::once((None, f.size))
                    .chain(f.alt_streams.iter().map(|s| (Some(s.name.clone()), s.size)))
                    .collect(),
                // Mục cài đặt không có luồng chính, chỉ có luồng tên (ADR 0010).
                ItemKind::Setting(s) => s
                    .streams
                    .iter()
                    .map(|st| (Some(st.name.clone()), st.size))
                    .collect(),
                _ => continue,
            };
            for (name, size) in declared {
                let segments = vec![];
                streams.insert((item.id, name), Stream { size, segments });
            }
        }
        for (i, s) in index.segments.iter().enumerate() {
            if let Some(st) = streams.get_mut(&(s.item, s.stream.clone())) {
                st.segments.push(i); // validate: mọi đoạn đều thuộc một luồng có thật
            }
        }
        for st in streams.values_mut() {
            st.segments.sort_by_key(|&i| index.segments[i].file_offset);
        }
        let chunks = index.chunks.iter().enumerate().map(|(i, c)| (c.n, i));
        let reader = Self {
            chunks: chunks.collect(),
            source,
            index,
            streams,
            cache: None,
        };
        Ok((manifest, reader))
    }

    /// Dữ liệu của mục `id` cho `Applier::apply`; `None` nếu mục không khai báo luồng nào
    /// (thư mục, registry, cài đặt không có `streams`).
    pub fn item_data(&mut self, id: ItemId) -> Option<ItemReader<'_, S>> {
        // `None` < `Some(_)`: khóa nhỏ nhất của mục `id` (nếu có) đứng đầu khoảng này.
        let has = self
            .streams
            .range((id, None)..)
            .next()
            .is_some_and(|((i, _), _)| *i == id);
        has.then_some(ItemReader { pkg: self, id })
    }

    fn chunk(&mut self, n: u32) -> Result<&[u8], ModelError> {
        if !matches!(&self.cache, Some((c, _)) if *c == n) {
            self.cache = None;
            let bad = |why: &str| ModelError::InvalidPackage(format!("khối {n} {why}"));
            let info = self
                .chunks
                .get(&n)
                .map(|&i| &self.index.chunks[i])
                .ok_or_else(|| bad("không có trong index"))?;
            let blob = self.source.get(&chunk_name(n))?;
            let hash = blake3::hash(&blob);
            if blob.len() as u64 != info.stored_size
                || !hash.to_hex().eq_ignore_ascii_case(&info.blake3)
            {
                return Err(bad("sai băm"));
            }
            // Chống bom nén: không bao giờ giải ra quá raw_size (≤ CHUNK_SIZE, validate đã kiểm).
            let raw = zstd::bulk::decompress(&blob, info.raw_size as usize)
                .map_err(|_| bad("giải nén lỗi hoặc vượt kích thước khai báo"))?;
            if raw.len() as u64 != info.raw_size {
                return Err(bad("sai kích thước sau giải nén"));
            }
            self.cache = Some((n, raw));
        }
        match &self.cache {
            Some((_, raw)) => Ok(raw),
            None => unreachable!("vừa nạp khối"),
        }
    }
}

/// Dữ liệu một mục (file hoặc cài đặt có luồng) trong gói.
pub struct ItemReader<'a, S> {
    pkg: &'a mut PackageReader<S>,
    id: ItemId,
}

impl<S: PackageSource> ItemData for ItemReader<'_, S> {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        let id = self.id;
        let st = self
            .pkg
            .streams
            .get(&(id, name.map(String::from)))
            .ok_or_else(|| ModelError::InvalidPackage(format!("{id:?} không có luồng {name:?}")))?;
        if st.size > 0 && st.segments.is_empty() {
            return Err(ModelError::InvalidPackage(format!(
                "gói không chứa dữ liệu của {id:?}"
            )));
        }
        let segments = st.segments.clone();
        Ok(Box::new(StreamReader {
            pkg: &mut *self.pkg,
            segments,
            next: 0,
            pos: 0,
        }))
    }
}

struct StreamReader<'a, S> {
    pkg: &'a mut PackageReader<S>,
    segments: Vec<usize>,
    next: usize,
    /// đã đọc bao nhiêu byte của đoạn `segments[next]`
    pos: u64,
}

impl<S: PackageSource> Read for StreamReader<'_, S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while let Some(&i) = self.segments.get(self.next) {
            let s = &self.pkg.index.segments[i];
            let (chunk, offset, len) = (s.chunk, s.offset, s.len);
            if self.pos == len {
                self.next += 1;
                self.pos = 0;
                continue;
            }
            let data = self.pkg.chunk(chunk).map_err(io::Error::other)?;
            let start = (offset + self.pos) as usize; // validate: đoạn nằm trong khối
            let n = out.len().min((len - self.pos) as usize);
            out[..n].copy_from_slice(&data[start..start + n]);
            self.pos += n as u64;
            return Ok(n);
        }
        Ok(0)
    }
}

/// Lỗi chỉ ghi loại lỗi và vị trí: `Display` của lỗi serde có thể trích dữ liệu đầu vào
/// (mật khẩu Wi-Fi trong payload...), ADR 0008 mục 2.
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8], name: &str) -> Result<T, ModelError> {
    serde_json::from_slice(bytes).map_err(|e| {
        let kind = match e.classify() {
            serde_json::error::Category::Io => "lỗi đọc",
            serde_json::error::Category::Syntax => "sai cú pháp JSON",
            serde_json::error::Category::Data => "sai cấu trúc dữ liệu",
            serde_json::error::Category::Eof => "hết dữ liệu giữa chừng",
        };
        // Dòng 0: lỗi trong phần serde đọc trước vào bộ đệm (enum có tag), không rõ vị trí.
        let at = match e.line() {
            0 => String::new(),
            line => format!(" ở dòng {line}, cột {}", e.column()),
        };
        ModelError::InvalidPackage(format!("{name} hỏng: {kind}{at}"))
    })
}
