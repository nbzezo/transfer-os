//! Bên đọc gói: kiểm manifest + index, kiểm băm từng khối **trước** khi giải nén, giải nén không
//! quá `raw_size`, trả dữ liệu từng mục qua `ItemData` cho applier.

use std::collections::BTreeMap;
use std::io::{self, Read};

use tos_model::{ItemData, ItemId, ItemKind, Manifest, ModelError};

use crate::crypt::{self, Pin, ReadKey};
use crate::{
    BaseInput, INDEX, MANIFEST, MAX_METADATA_BLOB, PackageIndex, PackageKey, PackageSource,
    chunk_name, is_encrypted_blob, validate, validate_index,
};

pub struct PackageReader<S> {
    source: S,
    index: PackageIndex,
    /// số khối → vị trí trong `index.chunks`
    chunks: BTreeMap<u32, usize>,
    streams: BTreeMap<(ItemId, Option<String>), Stream>,
    /// Khối vừa giải nén (`true` = khối của gói nền, số khối): mục đọc theo thứ tự nên phần lớn lần đọc trúng
    /// khối này.
    cache: Option<(bool, u32, Vec<u8>)>,
    /// `Some` = gói mã hóa (ADR 0015): mọi khối phải mã hóa với cùng thông tin khóa.
    key: Option<ReadKey>,
    /// Gói nền của gói tăng dần (ADR 0016): nơi lấy khối cho đoạn `base = true`.
    base: Option<BaseSide<S>>,
}

struct BaseSide<S> {
    source: S,
    index: PackageIndex,
    chunks: BTreeMap<u32, usize>,
    key: Option<ReadKey>,
}

fn chunk_map(index: &PackageIndex) -> BTreeMap<u32, usize> {
    index
        .chunks
        .iter()
        .enumerate()
        .map(|(i, c)| (c.n, i))
        .collect()
}

struct Stream {
    size: u64,
    /// vị trí trong `index.segments`, theo `file_offset`
    segments: Vec<usize>,
}

impl<S: PackageSource> PackageReader<S> {
    /// Đọc và kiểm manifest + index của gói **không mã hóa**. Trả manifest riêng để bên gọi duyệt
    /// mục trong lúc đọc dữ liệu. Gói mã hóa → lỗi "cần mật khẩu" (dùng `open_encrypted`).
    pub fn open(source: S) -> Result<(Manifest, Self), ModelError> {
        Self::open_core(source, None)
    }

    /// Như `open`, và byte `index.json`/`manifest.json` phải đúng bản đã kiểm (`pin` từ `plain_pin`): lệch →
    /// `BaseMismatch("gói đã đổi sau khi mở khóa")` (hợp đồng P6-3 (a2)).
    pub fn open_pinned(source: S, pin: &Pin) -> Result<(Manifest, Self), ModelError> {
        Self::open_core(source, Some(pin))
    }

    fn open_core(mut source: S, pin: Option<&Pin>) -> Result<(Manifest, Self), ModelError> {
        let manifest_blob = get_meta(&mut source, MANIFEST)?;
        let (manifest, index) = read_plain(&mut source, &manifest_blob, pin)?;
        let reader = Self::build(source, &manifest, index, None);
        Ok((manifest, reader))
    }

    /// Mở gói **đã mã hóa** bằng khóa (từ `unlock`): xác thực lại manifest + index với khóa, kiểm
    /// salt theo `package_id` và khóa đúng gói. Gói không mã hóa → lỗi, không bao giờ hạ cấp.
    pub fn open_encrypted(source: S, key: &PackageKey) -> Result<(Manifest, Self), ModelError> {
        Self::open_encrypted_core(source, key, None)
    }

    /// Như `open_encrypted`, và byte đọc lại phải đúng bản đã mở khóa (`pin` từ `unlock_pinned` hay
    /// `unlock_find_base`).
    pub fn open_encrypted_pinned(
        source: S,
        key: &PackageKey,
        pin: &Pin,
    ) -> Result<(Manifest, Self), ModelError> {
        Self::open_encrypted_core(source, key, Some(pin))
    }

    fn open_encrypted_core(
        mut source: S,
        key: &PackageKey,
        pin: Option<&Pin>,
    ) -> Result<(Manifest, Self), ModelError> {
        let (manifest, index, key) = crypt::open_encrypted_parts(&mut source, key, pin)?;
        let reader = Self::build(source, &manifest, index, Some(key));
        Ok((manifest, reader))
    }

    /// Mở gói tăng dần **không mã hóa** cùng gói nền của nó (ADR 0016 mục 4): kiểm bước 1 index → gói nền như
    /// `BaseInput::open` (mỗi blob một lần) → so băm hai blob nền với `manifest.base` (`BaseMismatch`) → `validate`
    /// với index nền. Đoạn mượn đọc khối từ `base_source`, kiểm cỡ + băm theo index nền như mọi khối. Gói không phải
    /// gói tăng dần → lỗi (dùng `open`).
    pub fn open_with_base(source: S, base_source: S) -> Result<(Manifest, Self), ModelError> {
        Self::open_with_base_core(source, base_source, None)
    }

    /// Như `open_with_base`, và byte đọc lại của gói tăng dần phải đúng bản đã kiểm (`pin` từ `plain_pin`). Gói nền
    /// được khóa qua `manifest.base` (băm hai blob nền) của chính manifest đó.
    pub fn open_with_base_pinned(
        source: S,
        base_source: S,
        pin: &Pin,
    ) -> Result<(Manifest, Self), ModelError> {
        Self::open_with_base_core(source, base_source, Some(pin))
    }

    fn open_with_base_core(
        mut source: S,
        mut base_source: S,
        pin: Option<&Pin>,
    ) -> Result<(Manifest, Self), ModelError> {
        let manifest_blob = get_meta(&mut source, MANIFEST)?;
        if is_encrypted_blob(&manifest_blob) {
            return Err(ModelError::InvalidPackage(
                "gói đã mã hóa, cần mật khẩu".into(),
            ));
        }
        let index_bytes = get_meta(&mut source, INDEX)?;
        Pin::check(pin, &index_bytes, &manifest_blob)?;
        let manifest: Manifest = parse(&manifest_blob, MANIFEST)?;
        let index: PackageIndex = parse(&index_bytes, INDEX)?;
        validate_index(&index)?;
        let Some(r) = &manifest.base else {
            return Err(ModelError::InvalidPackage(
                "gói không phải gói tăng dần".into(),
            ));
        };
        let base = BaseInput::open(&mut base_source)?;
        base.matches(r)?;
        validate(&manifest, &index, Some(base.index()))?;
        let (base_index, _) = base.into_parts();
        let mut reader = Self::build(source, &manifest, index, None);
        reader.base = Some(BaseSide {
            source: base_source,
            chunks: chunk_map(&base_index),
            index: base_index,
            key: None,
        });
        Ok((manifest, reader))
    }

    /// Như `open_with_base` cho gói tăng dần **đã mã hóa**: `key` của gói tăng dần, `base_key` của gói nền (từ
    /// `unlock_with_base`). Hai manifest được xác thực lại từ byte vừa đọc. Trộn mã hóa/không mã hóa → lỗi.
    pub fn open_encrypted_with_base(
        source: S,
        key: &PackageKey,
        base_source: S,
        base_key: &PackageKey,
    ) -> Result<(Manifest, Self), ModelError> {
        Self::open_encrypted_with_base_core(source, key, base_source, base_key, None)
    }

    /// Như `open_encrypted_with_base`, và byte đọc lại của gói tăng dần phải đúng bản đã mở khóa (`keys.pin` từ
    /// `unlock_with_base`/`unlock_find_base`). Gói nền được khóa qua `manifest.base` của chính manifest đó.
    pub fn open_encrypted_with_base_pinned(
        source: S,
        key: &PackageKey,
        base_source: S,
        base_key: &PackageKey,
        pin: &Pin,
    ) -> Result<(Manifest, Self), ModelError> {
        Self::open_encrypted_with_base_core(source, key, base_source, base_key, Some(pin))
    }

    fn open_encrypted_with_base_core(
        mut source: S,
        key: &PackageKey,
        mut base_source: S,
        base_key: &PackageKey,
        pin: Option<&Pin>,
    ) -> Result<(Manifest, Self), ModelError> {
        let p = crypt::open_encrypted_parts_with_base(
            &mut source,
            key,
            &mut base_source,
            base_key,
            pin,
        )?;
        let mut reader = Self::build(source, &p.manifest, p.index, Some(p.key));
        reader.base = Some(BaseSide {
            source: base_source,
            chunks: chunk_map(&p.base_index),
            index: p.base_index,
            key: Some(p.base_key),
        });
        Ok((p.manifest, reader))
    }

    /// Gói mở bằng `open_encrypted*` (true) hay `open*` (false). Theo hàm dựng đã dùng, không đọc
    /// từ gói.
    pub fn encrypted(&self) -> bool {
        self.key.is_some()
    }

    fn build(source: S, manifest: &Manifest, index: PackageIndex, key: Option<ReadKey>) -> Self {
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
        Self {
            chunks: chunk_map(&index),
            source,
            index,
            streams,
            cache: None,
            key,
            base: None,
        }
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

    /// Khối `n` đã giải nén, của gói nền khi `base`.
    fn chunk(&mut self, n: u32, base: bool) -> Result<&[u8], ModelError> {
        if !matches!(&self.cache, Some((b, c, _)) if *c == n && *b == base) {
            self.cache = None;
            let raw = if base {
                let side = self.base.as_mut().ok_or_else(|| {
                    ModelError::InvalidPackage("đoạn mượn khối nhưng gói nền chưa được mở".into())
                })?;
                load_chunk(
                    &mut side.source,
                    &side.index,
                    &side.chunks,
                    side.key.as_ref(),
                    n,
                    true,
                )?
            } else {
                let key = self.key.as_ref();
                load_chunk(&mut self.source, &self.index, &self.chunks, key, n, false)?
            };
            self.cache = Some((base, n, raw));
        }
        match &self.cache {
            Some((_, _, raw)) => Ok(raw),
            None => unreachable!("vừa nạp khối"),
        }
    }
}

/// Đọc, kiểm, (giải mã,) giải nén khối `n` theo `index`. `base`: khối của gói nền: thiếu blob → `BaseMissing`,
/// sai cỡ/băm → `BaseMismatch` (ADR 0016 mục 4).
fn load_chunk<S: PackageSource>(
    source: &mut S,
    index: &PackageIndex,
    chunks: &BTreeMap<u32, usize>,
    key: Option<&ReadKey>,
    n: u32,
    base: bool,
) -> Result<Vec<u8>, ModelError> {
    let what = if base { "khối nền" } else { "khối" };
    let bad = |why: &str| ModelError::InvalidPackage(format!("{what} {n} {why}"));
    let info = chunks
        .get(&n)
        .map(|&i| &index.chunks[i])
        .ok_or_else(|| bad("không có trong index"))?;
    let mut blob = match source.get(&chunk_name(n)) {
        Err(e) if base && e.kind() == io::ErrorKind::NotFound => {
            return Err(ModelError::BaseMissing(format!("thiếu khối nền {n}")));
        }
        r => r?,
    };
    if !crypt::stored_matches(info, &blob) {
        if base {
            return Err(ModelError::BaseMismatch(format!("khối nền {n} sai băm")));
        }
        return Err(bad("sai băm"));
    }
    // ADR 0015 mục 6: cỡ + băm → header → thẻ GCM → giải nén → `raw_len` của header.
    let (frame, header_raw) = match key {
        Some(key) => {
            let (plain, raw_len) = crypt::open_chunk(key, n, &mut blob)?;
            (plain, Some(raw_len))
        }
        None if is_encrypted_blob(&blob) => {
            return Err(bad(
                "có mã hóa nhưng gói này không mã hóa (lẫn khối của gói khác)",
            ));
        }
        None => (0..blob.len(), None),
    };
    // Chống bom nén: không bao giờ giải ra quá raw_size (≤ CHUNK_SIZE, validate đã kiểm).
    let raw = zstd::bulk::decompress(&blob[frame], info.raw_size as usize)
        .map_err(|_| bad("giải nén lỗi hoặc vượt kích thước khai báo"))?;
    if raw.len() as u64 != info.raw_size {
        return Err(bad("sai kích thước sau giải nén"));
    }
    if header_raw.is_some_and(|r| r != info.raw_size) {
        return Err(bad("có header sai kích thước gốc"));
    }
    Ok(raw)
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
            let (chunk, offset, len, base) = (s.chunk, s.offset, s.len, s.base);
            if self.pos == len {
                self.next += 1;
                self.pos = 0;
                continue;
            }
            let data = self.pkg.chunk(chunk, base).map_err(io::Error::other)?;
            let start = (offset + self.pos) as usize; // validate: đoạn nằm trong khối
            let n = out.len().min((len - self.pos) as usize);
            out[..n].copy_from_slice(&data[start..start + n]);
            self.pos += n as u64;
            return Ok(n);
        }
        Ok(0)
    }
}

/// Manifest (byte đã đọc) + index của gói không mã hóa, đã qua `validate`.
pub(crate) fn read_plain(
    source: &mut impl PackageSource,
    manifest_blob: &[u8],
    pin: Option<&Pin>,
) -> Result<(Manifest, PackageIndex), ModelError> {
    if is_encrypted_blob(manifest_blob) {
        return Err(ModelError::InvalidPackage(
            "gói đã mã hóa, cần mật khẩu".into(),
        ));
    }
    let index_bytes = get_meta(source, INDEX)?;
    Pin::check(pin, &index_bytes, manifest_blob)?;
    let manifest: Manifest = parse(manifest_blob, MANIFEST)?;
    let index: PackageIndex = parse(&index_bytes, INDEX)?;
    validate(&manifest, &index, None)?;
    Ok((manifest, index))
}

/// Đọc `index.json`/`manifest.json`, từ chối ngay nếu lớn hơn `MAX_METADATA_BLOB` (trước khi
/// parse hay giải mã, ADR 0015 mục 2).
pub(crate) fn get_meta(source: &mut impl PackageSource, name: &str) -> Result<Vec<u8>, ModelError> {
    let blob = source.get(name)?;
    if blob.len() > MAX_METADATA_BLOB {
        return Err(ModelError::InvalidPackage(format!("{name} quá lớn")));
    }
    Ok(blob)
}

/// Lỗi chỉ ghi loại lỗi và vị trí: `Display` của lỗi serde có thể trích dữ liệu đầu vào
/// (mật khẩu Wi-Fi trong payload...), ADR 0008 mục 2.
pub(crate) fn parse<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    name: &str,
) -> Result<T, ModelError> {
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
