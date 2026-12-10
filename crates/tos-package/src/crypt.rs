//! Mã hóa gói lưu trên đĩa (ADR 0015): mật khẩu → Argon2id → khóa gốc → khóa con BLAKE3;
//! mỗi blob (khối, `manifest.json`) mang header 76 byte rồi bản mã AES-256-GCM-SIV (RFC 8452),
//! nonce suy từ tên blob. `index.json` để rõ, được xác thực qua AAD của manifest.
//!
//! Không bao giờ đưa mật khẩu, khóa, `check` hay bản rõ vào thông báo lỗi (ADR 0008).

use std::fmt;
use std::io;
use std::ops::Range;
use std::sync::{Mutex, PoisonError};

use aes_gcm_siv::aead::{AeadInPlace, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Key, Nonce, Tag};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use tos_model::{Manifest, ModelError};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::read::{get_meta, parse, read_plain};
use crate::{
    CHUNK_SIZE, ChunkInfo, INDEX, MANIFEST, PackageIndex, PackageSource, chunk_name, validate,
    validate_index,
};

/// Magic đầu mỗi blob mã hóa; `01` = phiên bản định dạng.
const MAGIC: &[u8; 8] = b"TOSENC01";
/// Cỡ header trước bản mã (ADR 0015 mục 3).
pub(crate) const HEADER_LEN: usize = 76;
pub(crate) const TAG_LEN: usize = 16;
/// Phần header phải giống nhau giữa mọi blob của một gói: tham số, salt, `check`.
const KEY_INFO: Range<usize> = 8..68;
const SALT: Range<usize> = 20..36;
const CHECK: Range<usize> = 36..68;
const RAW_LEN: Range<usize> = 68..76;

/// Số ký tự Unicode tối thiểu (sau NFC) của mật khẩu dùng để ghi gói.
pub const MIN_PASSWORD_CHARS: usize = 8;

const CTX_SALT: &str = "transfer-os package salt v1";
const CTX_ENC: &str = "transfer-os package aes-256-gcm-siv key v1";
const CTX_NONCE: &str = "transfer-os package nonce key v1";
const CTX_CHECK: &str = "transfer-os package key check v1";

/// Thông báo của `UnlockError::WrongPassword` (ADR 0015 mục 7): không phân biệt được hai trường hợp.
const WRONG_PASSWORD: &str = "Mật khẩu không đúng, hoặc thông tin khóa trong gói bị hỏng.";

/// Tham số Argon2id ghi trong header mỗi blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Bộ nhớ, KiB.
    pub m_kib: u32,
    /// Số lượt.
    pub t: u32,
    /// Số làn.
    pub p: u32,
}

impl KdfParams {
    /// Tham số khi ghi: RFC 9106 mục 4, lựa chọn thứ hai.
    pub const DEFAULT: Self = Self {
        m_kib: 65_536,
        t: 3,
        p: 4,
    };

    /// Tham số nhỏ nhất bên đọc chấp nhận: chỉ để test chạy nhanh.
    #[cfg(test)]
    pub(crate) const TEST: Self = Self {
        m_kib: 8192,
        t: 1,
        p: 1,
    };

    /// Giới hạn khi đọc (ADR 0015 mục 2), kiểm **trước** khi chạy Argon2.
    pub fn within_read_limits(self) -> bool {
        (8192..=262_144).contains(&self.m_kib)
            && (1..=6).contains(&self.t)
            && (1..=8).contains(&self.p)
            && self.m_kib >= 8 * self.p
    }

    fn from_header(h: &[u8; HEADER_LEN]) -> Self {
        Self {
            m_kib: u32_at(h, 8),
            t: u32_at(h, 12),
            p: u32_at(h, 16),
        }
    }
}

fn u32_at(h: &[u8; HEADER_LEN], at: usize) -> u32 {
    let mut b = [0; 4];
    b.copy_from_slice(&h[at..at + 4]);
    u32::from_le_bytes(b)
}

fn raw_len(h: &[u8; HEADER_LEN]) -> u64 {
    let mut b = [0; 8];
    b.copy_from_slice(&h[RAW_LEN]);
    u64::from_le_bytes(b)
}

/// Mật khẩu gói, đã chuẩn hóa NFC, xóa khỏi bộ nhớ khi drop. Không `Clone`, không `Display`.
pub struct Password(Zeroizing<String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("Mật khẩu phải có ít nhất {MIN_PASSWORD_CHARS} ký tự.")]
    TooShort,
}

impl Password {
    /// Mật khẩu để **ghi** gói: NFC, tối thiểu `MIN_PASSWORD_CHARS` ký tự. Chuỗi đầu vào bị xóa.
    pub fn new(input: String) -> Result<Self, PasswordError> {
        let password = Self::for_unlock(input);
        if !password.long_enough() {
            return Err(PasswordError::TooShort);
        }
        Ok(password)
    }

    /// Mật khẩu để **mở** gói: NFC, không kiểm độ dài (sai thì chỉ là sai mật khẩu).
    pub fn for_unlock(mut input: String) -> Self {
        // Cấp đúng cỡ trước để bộ đệm không phải cấp lại (bản cũ sẽ nằm lại trong bộ nhớ đã trả).
        let len = input.nfc().map(char::len_utf8).sum();
        let mut nfc = Zeroizing::new(String::with_capacity(len));
        nfc.extend(input.nfc());
        input.zeroize();
        Self(nfc)
    }

    fn long_enough(&self) -> bool {
        self.0.chars().count() >= MIN_PASSWORD_CHARS
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<ẩn>")
    }
}

/// Khóa của **một** gói (suy từ mật khẩu + `package_id`). Khóa con xóa khỏi bộ nhớ khi drop.
pub struct PackageKey {
    /// Mã gói (viết thường) khóa được suy cho.
    package_id: String,
    /// Byte 8..68 của header: tham số, salt, `check`.
    info: [u8; 60],
    /// Khóa AES-256-GCM-SIV của cả gói.
    k_enc: Zeroizing<[u8; 32]>,
    /// Khóa BLAKE3 keyed suy nonce từ tên blob.
    k_nonce: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for PackageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<ẩn>")
    }
}

impl PackageKey {
    /// Khóa để ghi gói `package_id` với tham số mặc định. Chạy Argon2 một lần (64 MiB RAM);
    /// bên gọi giữ khóa cho cả lần ghi. Mật khẩu ngắn hơn `MIN_PASSWORD_CHARS` bị từ chối kể cả khi
    /// tạo bằng `Password::for_unlock`.
    pub fn derive(password: &Password, package_id: &str) -> Result<Self, ModelError> {
        if !password.long_enough() {
            return Err(ModelError::Other(PasswordError::TooShort.to_string()));
        }
        Ok(Self::derive_with(password, package_id, KdfParams::DEFAULT)?)
    }

    /// Như `derive` nhưng tham số nhỏ nhất cho phép: chỉ cho test.
    #[cfg(test)]
    pub(crate) fn derive_for_test(password: &Password, package_id: &str) -> Self {
        Self::derive_with(password, package_id, KdfParams::TEST).unwrap()
    }

    pub(crate) fn derive_with(
        password: &Password,
        package_id: &str,
        params: KdfParams,
    ) -> io::Result<Self> {
        if !params.within_read_limits() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tham số Argon2 ngoài giới hạn",
            ));
        }
        let salt = salt_for(package_id);
        let root = argon2id(password.0.as_bytes(), &salt, params)?;
        let check = blake3::derive_key(CTX_CHECK, &root[..]);
        let mut info = [0; 60];
        info[0..4].copy_from_slice(&params.m_kib.to_le_bytes());
        info[4..8].copy_from_slice(&params.t.to_le_bytes());
        info[8..12].copy_from_slice(&params.p.to_le_bytes());
        info[12..28].copy_from_slice(&salt);
        info[28..60].copy_from_slice(&check);
        Ok(Self {
            package_id: package_id.to_ascii_lowercase(),
            info,
            k_enc: Zeroizing::new(blake3::derive_key(CTX_ENC, &root[..])),
            k_nonce: Zeroizing::new(blake3::derive_key(CTX_NONCE, &root[..])),
        })
    }

    /// Mã gói (viết thường) khóa được suy cho.
    pub fn package_id(&self) -> &str {
        &self.package_id
    }

    pub fn params(&self) -> KdfParams {
        let mut h = [0; HEADER_LEN];
        h[KEY_INFO].copy_from_slice(&self.info);
        KdfParams::from_header(&h)
    }

    pub(crate) fn read_key(&self) -> ReadKey {
        ReadKey {
            info: self.info,
            k_enc: self.k_enc.clone(),
            k_nonce: self.k_nonce.clone(),
        }
    }
}

/// Phần khóa bên đọc cần: so header và giải mã.
pub(crate) struct ReadKey {
    info: [u8; 60],
    k_enc: Zeroizing<[u8; 32]>,
    k_nonce: Zeroizing<[u8; 32]>,
}

/// Một phép Argon2 một lúc trong cả tiến trình (ADR 0015 mục 2).
static ARGON2: Mutex<()> = Mutex::new(());

#[cfg(test)]
thread_local! {
    /// Số lần chạy Argon2 trên luồng này: test "lỗi trước khi chạy Argon2".
    pub(crate) static ARGON2_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn argon2id(pwd: &[u8], salt: &[u8; 16], p: KdfParams) -> io::Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(p.m_kib, p.t, p.p, Some(32))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "tham số Argon2 không hợp lệ"))?;
    let _one = ARGON2.lock().unwrap_or_else(PoisonError::into_inner);
    #[cfg(test)]
    ARGON2_RUNS.with(|n| n.set(n.get() + 1));
    // Hết RAM thành lỗi thay vì abort tiến trình.
    let blocks = params.block_count();
    let mut memory = Zeroizing::new(Vec::<Block>::new());
    memory.try_reserve_exact(blocks).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "không đủ bộ nhớ để tạo khóa từ mật khẩu",
        )
    })?;
    memory.resize(blocks, Block::default());
    let mut out = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(pwd, salt, &mut out[..], &mut memory[..])
        .map_err(|_| io::Error::other("không tạo được khóa từ mật khẩu"))?;
    Ok(out)
}

/// 16 byte đầu của `derive_key(CTX_SALT, package_id viết thường)`.
fn salt_for(package_id: &str) -> [u8; 16] {
    let full = blake3::derive_key(CTX_SALT, package_id.to_ascii_lowercase().as_bytes());
    let mut salt = [0; 16];
    salt.copy_from_slice(&full[..16]);
    salt
}

/// Blob bắt đầu bằng magic `TOSENC01`.
pub fn is_encrypted_blob(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

/// Header của blob mã hóa, nếu blob có magic và đủ dài cho header + thẻ.
fn header(blob: &[u8]) -> Option<[u8; HEADER_LEN]> {
    if !is_encrypted_blob(blob) || blob.len() < HEADER_LEN + TAG_LEN {
        return None;
    }
    let mut h = [0; HEADER_LEN];
    h.copy_from_slice(&blob[..HEADER_LEN]);
    Some(h)
}

/// Tham số + salt + `check` giống nhau; `check` so bằng `blake3::Hash` (thời gian hằng).
fn same_key_info(h: &[u8; HEADER_LEN], info: &[u8; 60]) -> bool {
    let mut ours = [0; 32];
    ours.copy_from_slice(&info[28..60]);
    let mut theirs = [0; 32];
    theirs.copy_from_slice(&h[CHECK]);
    h[8..36] == info[..28] && blake3::Hash::from(theirs) == blake3::Hash::from(ours)
}

/// Cỡ gốc (trước nén) của blob cho tiến độ: từ header `TOSENC01` hoặc từ đầu khung zstd.
/// 0 cho blob không phải khối hoặc không đọc được; không vượt `CHUNK_SIZE`.
pub fn blob_raw_len(name: &str, data: &[u8]) -> u64 {
    if !name.starts_with("chunks/") {
        return 0;
    }
    let raw = if is_encrypted_blob(data) {
        data.get(RAW_LEN).map_or(0, |b| {
            let mut v = [0; 8];
            v.copy_from_slice(b);
            u64::from_le_bytes(v)
        })
    } else {
        zstd::zstd_safe::get_frame_content_size(data)
            .ok()
            .flatten()
            .unwrap_or(0)
    };
    raw.min(CHUNK_SIZE)
}

/// Độ dài tên (u32 LE) ‖ tên: dữ liệu suy nonce, và phần của AAD ngay sau header.
fn name_part(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + name.len());
    // Tên blob là tên ngắn cố định (`is_valid_blob_name`), không bao giờ vượt u32.
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

/// AAD = 76 byte header ‖ độ dài tên ‖ tên ‖ (manifest) `blake3(index.json)` (ADR 0015 mục 3).
fn aad(header: &[u8], name: &str, index_hash: Option<&blake3::Hash>) -> Vec<u8> {
    let mut out = header.to_vec();
    out.extend_from_slice(&name_part(name));
    if let Some(h) = index_hash {
        out.extend_from_slice(h.as_bytes());
    }
    out
}

/// Nonce 96 bit = 12 byte đầu của `keyed_hash(k_nonce, độ dài tên ‖ tên)` (mục 4).
fn nonce_for(k_nonce: &[u8; 32], name: &str) -> [u8; 12] {
    let hash = blake3::keyed_hash(k_nonce, &name_part(name));
    let mut nonce = [0; 12];
    nonce.copy_from_slice(&hash.as_bytes()[..12]);
    nonce
}

/// AES-256-GCM-SIV (RFC 8452): mã hóa `buf` tại chỗ, trả thẻ 16 byte. Cùng `aead_open` là chỗ
/// duy nhất gọi thuật toán. `None` khi bản rõ quá dài cho thuật toán.
pub(crate) fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Option<[u8; TAG_LEN]> {
    let tag = Aes256GcmSiv::new(Key::<Aes256GcmSiv>::from_slice(key))
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf)
        .ok()?;
    Some(tag.into())
}

/// Giải mã `buf` tại chỗ nếu thẻ đúng; thẻ sai → `false`.
fn aead_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag: &[u8]) -> bool {
    Aes256GcmSiv::new(Key::<Aes256GcmSiv>::from_slice(key))
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf, Tag::from_slice(tag))
        .is_ok()
}

/// Blob mã hóa của khối `n`: `frame` là khung zstd, `raw_len` cỡ trước nén.
pub(crate) fn seal_chunk(
    key: &PackageKey,
    n: u32,
    raw_len: u64,
    frame: &[u8],
) -> Result<Vec<u8>, ModelError> {
    seal(key, &chunk_name(n), raw_len, None, frame)
}

/// Blob mã hóa của `manifest.json`, gắn `blake3(index.json)` đúng byte đã lưu.
pub(crate) fn seal_manifest(
    key: &PackageKey,
    index_json: &[u8],
    manifest_json: &[u8],
) -> Result<Vec<u8>, ModelError> {
    let index_hash = blake3::hash(index_json);
    seal(key, MANIFEST, 0, Some(&index_hash), manifest_json)
}

/// Header ‖ bản mã ‖ thẻ (ADR 0015 mục 3, 4). `raw_len`: cỡ gốc của khối, 0 cho manifest;
/// `index_hash`: chỉ với manifest.
fn seal(
    key: &PackageKey,
    name: &str,
    raw_len: u64,
    index_hash: Option<&blake3::Hash>,
    plain: &[u8],
) -> Result<Vec<u8>, ModelError> {
    let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&key.info);
    out.extend_from_slice(&raw_len.to_le_bytes());
    let aad = aad(&out, name, index_hash);
    out.extend_from_slice(plain);
    let nonce = nonce_for(&key.k_nonce, name);
    let tag = aead_seal(&key.k_enc, &nonce, &aad, &mut out[HEADER_LEN..])
        .ok_or_else(|| ModelError::Other(format!("{name} quá lớn để mã hóa")))?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Giải mã tại chỗ và kiểm thẻ. `blob` đã qua `header()` (đủ dài). Trả vùng bản rõ trong `blob`.
fn open_blob(
    key: &ReadKey,
    name: &str,
    index_hash: Option<&blake3::Hash>,
    blob: &mut [u8],
) -> Option<Range<usize>> {
    let len = blob.len();
    let (head, rest) = blob.split_at_mut(HEADER_LEN);
    let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
    let aad = aad(head, name, index_hash);
    let nonce = nonce_for(&key.k_nonce, name);
    aead_open(&key.k_enc, &nonce, &aad, body, tag).then_some(HEADER_LEN..len - TAG_LEN)
}

/// Khối của gói mã hóa đã qua kiểm cỡ + băm theo index: kiểm header giống manifest (magic, tham
/// số, salt, `check`; không so `raw_len`) rồi giải mã tại chỗ. Trả (vùng khung zstd,
/// `raw_len` của header).
pub(crate) fn open_chunk(
    key: &ReadKey,
    n: u32,
    blob: &mut [u8],
) -> Result<(Range<usize>, u64), ModelError> {
    let bad = |why: &str| ModelError::InvalidPackage(format!("khối {n} {why}"));
    let h = chunk_header(blob, &key.info).map_err(bad)?;
    let plain = open_blob(key, &chunk_name(n), None, blob)
        .ok_or_else(|| bad("bị sửa hoặc bị hỏng (sai thẻ xác thực)"))?;
    Ok((plain, raw_len(&h)))
}

/// Header khối trong gói mã hóa có `info` của manifest. Lỗi: lý do (không chứa dữ liệu).
fn chunk_header(blob: &[u8], info: &[u8; 60]) -> Result<[u8; HEADER_LEN], &'static str> {
    if !is_encrypted_blob(blob) {
        return Err("chưa mã hóa nhưng gói này có mã hóa (lẫn khối của gói khác)");
    }
    let h = header(blob).ok_or("quá ngắn")?;
    if !same_key_info(&h, info) {
        return Err("không cùng khóa với manifest.json (lẫn khối của gói khác, hoặc khối bị hỏng)");
    }
    Ok(h)
}

/// Header manifest mã hóa hợp lệ: đủ dài, tham số trong giới hạn, salt suy từ `package_id`,
/// `raw_len` = 0. Kiểm trước khi chạy Argon2. Lỗi: lý do (không chứa dữ liệu).
fn manifest_header(blob: &[u8], package_id: &str) -> Result<[u8; HEADER_LEN], String> {
    let h = header(blob).ok_or("manifest.json mã hóa quá ngắn")?;
    if !KdfParams::from_header(&h).within_read_limits() {
        return Err("tham số Argon2 của manifest.json ngoài giới hạn".into());
    }
    if h[SALT] != salt_for(package_id) {
        return Err("salt của manifest.json không khớp mã gói".into());
    }
    if raw_len(&h) != 0 {
        return Err("header manifest.json sai kích thước gốc".into());
    }
    Ok(h)
}

/// Giải mã manifest với AAD gắn `blake3(index.json đã lưu)` rồi đọc JSON. Bản rõ bị xóa sau đó.
fn decrypt_manifest(
    key: &ReadKey,
    index_bytes: &[u8],
    blob: &mut [u8],
) -> Result<Manifest, ModelError> {
    let index_hash = blake3::hash(index_bytes);
    let plain = open_blob(key, MANIFEST, Some(&index_hash), blob).ok_or_else(|| {
        ModelError::InvalidPackage(
            "manifest.json hoặc index.json đã bị sửa hoặc bị hỏng (không qua kiểm tra xác thực)"
                .into(),
        )
    })?;
    let manifest = parse(&blob[plain.clone()], MANIFEST);
    blob[plain].zeroize();
    manifest
}

/// Đọc `index.json`: byte đúng như đã lưu + bản đã qua phần index của `validate`.
fn load_index(source: &mut impl PackageSource) -> Result<(Vec<u8>, PackageIndex), ModelError> {
    let bytes = get_meta(source, INDEX)?;
    let index: PackageIndex = parse(&bytes, INDEX)?;
    validate_index(&index)?;
    Ok((bytes, index))
}

/// Gói mã hóa: manifest + index đã xác thực bằng `key`, cho `PackageReader::open_encrypted`.
pub(crate) fn open_encrypted_parts(
    source: &mut impl PackageSource,
    key: &PackageKey,
) -> Result<(Manifest, PackageIndex, ReadKey), ModelError> {
    let (index_bytes, index) = load_index(source)?;
    let mut blob = get_meta(source, MANIFEST)?;
    if !is_encrypted_blob(&blob) {
        return Err(ModelError::InvalidPackage("gói không mã hóa".into()));
    }
    let h = manifest_header(&blob, &index.package_id).map_err(ModelError::InvalidPackage)?;
    if !key.package_id.eq_ignore_ascii_case(&index.package_id) {
        return Err(ModelError::InvalidPackage(
            "khóa không thuộc gói này".into(),
        ));
    }
    if !same_key_info(&h, &key.info) {
        return Err(ModelError::InvalidPackage(WRONG_PASSWORD.into()));
    }
    let read_key = key.read_key();
    let manifest = decrypt_manifest(&read_key, &index_bytes, &mut blob)?;
    validate(&manifest, &index)?;
    Ok((manifest, index, read_key))
}

/// Gói rõ hay mã hóa, chỉ đọc `manifest.json`. Chỉ để giao diện biết có phải hỏi mật khẩu:
/// **không** phải căn cứ an ninh (gói có thể bị tráo giữa lúc hỏi và lúc mở).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    Plain,
    Encrypted { params: KdfParams },
}

pub fn encryption(source: &mut impl PackageSource) -> Result<Encryption, ModelError> {
    let blob = get_meta(source, MANIFEST)?;
    if !is_encrypted_blob(&blob) {
        return Ok(Encryption::Plain);
    }
    let h = header(&blob)
        .ok_or_else(|| ModelError::InvalidPackage("manifest.json mã hóa quá ngắn".into()))?;
    let params = KdfParams::from_header(&h);
    if !params.within_read_limits() {
        return Err(ModelError::InvalidPackage(
            "tham số Argon2 của manifest.json ngoài giới hạn".into(),
        ));
    }
    Ok(Encryption::Encrypted { params })
}

#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("gói không mã hóa")]
    NotEncrypted,
    /// Mật khẩu sai **hoặc** tham số/salt/`check` trong gói bị sửa: không phân biệt được.
    #[error("{}", WRONG_PASSWORD)]
    WrongPassword,
    #[error("gói hỏng: {0}")]
    Corrupt(String),
    #[error("lỗi nhập/xuất: {0}")]
    Io(#[from] io::Error),
}

impl From<ModelError> for UnlockError {
    fn from(e: ModelError) -> Self {
        match e {
            ModelError::Io(e) => Self::Io(e),
            ModelError::InvalidPackage(why) => Self::Corrupt(why),
            other => Self::Corrupt(other.to_string()),
        }
    }
}

/// Mở khóa gói mã hóa (ADR 0015 mục 6). Thành công = manifest và index đã được xác thực và
/// hợp lệ. Thứ tự: index → header manifest (magic, tham số, salt theo `index.package_id`; chưa
/// chạy Argon2) → Argon2 → `check` → giải mã manifest với AAD gắn băm index → `validate`.
pub fn unlock(
    source: &mut impl PackageSource,
    password: &Password,
) -> Result<PackageKey, UnlockError> {
    let (index_bytes, index) = load_index(source)?;
    let mut blob = get_meta(source, MANIFEST)?;
    if !is_encrypted_blob(&blob) {
        return Err(UnlockError::NotEncrypted);
    }
    let h = manifest_header(&blob, &index.package_id).map_err(UnlockError::Corrupt)?;
    let key = PackageKey::derive_with(password, &index.package_id, KdfParams::from_header(&h))?;
    if !same_key_info(&h, &key.info) {
        return Err(UnlockError::WrongPassword);
    }
    let manifest = decrypt_manifest(&key.read_key(), &index_bytes, &mut blob)?;
    validate(&manifest, &index)?;
    Ok(key)
}

/// Kết quả `check_complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completeness {
    /// Gói rõ: manifest + index hợp lệ, đúng mã gói, mọi khối có mặt đúng cỡ và băm.
    Verified,
    /// Gói mã hóa: đủ blob, header nhất quán, **chưa xác thực** (cần `unlock`).
    ReceivedUnverified,
}

/// Gói trong `source` đã nhận đủ chưa (không cần khóa), cho đường truyền (ADR 0015 mục 6).
/// Băm lại byte thật của từng khối lấy qua `source.get` (đọc hết gói một lượt), không tin nhật ký.
pub fn check_complete(
    source: &mut impl PackageSource,
    package_id: &str,
) -> Result<Completeness, ModelError> {
    let manifest_blob = match get_meta(source, MANIFEST) {
        Err(ModelError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Err(ModelError::InvalidPackage("chưa có manifest.json".into()));
        }
        r => r?,
    };
    if !is_encrypted_blob(&manifest_blob) {
        let (manifest, index) = read_plain(source, &manifest_blob)?;
        if !manifest.package_id.eq_ignore_ascii_case(package_id) {
            return Err(ModelError::InvalidPackage("manifest thuộc gói khác".into()));
        }
        check_chunks(source, &index, |c, blob| {
            if is_encrypted_blob(blob) {
                return Err(ModelError::InvalidPackage(format!(
                    "khối {} có mã hóa nhưng gói này không mã hóa (lẫn khối của gói khác)",
                    c.n
                )));
            }
            Ok(())
        })?;
        return Ok(Completeness::Verified);
    }

    let (_, index) = load_index(source)?;
    if !index.package_id.eq_ignore_ascii_case(package_id) {
        return Err(ModelError::InvalidPackage("index thuộc gói khác".into()));
    }
    let h =
        manifest_header(&manifest_blob, &index.package_id).map_err(ModelError::InvalidPackage)?;
    let mut info = [0; 60];
    info.copy_from_slice(&h[KEY_INFO]);
    check_chunks(source, &index, |c, blob| {
        let bad = |why: &str| ModelError::InvalidPackage(format!("khối {} {why}", c.n));
        let ch = chunk_header(blob, &info).map_err(bad)?;
        if raw_len(&ch) != c.raw_size {
            return Err(bad("có header sai kích thước gốc"));
        }
        Ok(())
    })?;
    Ok(Completeness::ReceivedUnverified)
}

/// Mọi khối index nhắc tới có mặt, đúng cỡ và băm (băm lại byte thật), rồi `extra`.
fn check_chunks<S: PackageSource>(
    source: &mut S,
    index: &PackageIndex,
    mut extra: impl FnMut(&ChunkInfo, &[u8]) -> Result<(), ModelError>,
) -> Result<(), ModelError> {
    for c in &index.chunks {
        let name = chunk_name(c.n);
        let blob = match source.get(&name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(ModelError::InvalidPackage(format!("thiếu khối {name}")));
            }
            r => r?,
        };
        if !stored_matches(c, &blob) {
            return Err(ModelError::InvalidPackage(format!("khối {} sai băm", c.n)));
        }
        extra(c, &blob)?;
    }
    Ok(())
}

/// Blob đúng `stored_size` và `blake3` của index.
pub(crate) fn stored_matches(c: &ChunkInfo, blob: &[u8]) -> bool {
    blob.len() as u64 == c.stored_size
        && blake3::hash(blob).to_hex().eq_ignore_ascii_case(&c.blake3)
}

#[cfg(test)]
pub(crate) use test_api::*;

#[cfg(test)]
mod test_api {
    use super::*;

    /// Manifest mã hóa giả với tham số cho trước (salt theo mã gói, `check` toàn 0).
    pub(crate) fn fake_manifest(package_id: &str, p: KdfParams) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&p.m_kib.to_le_bytes());
        b.extend_from_slice(&p.t.to_le_bytes());
        b.extend_from_slice(&p.p.to_le_bytes());
        b.extend_from_slice(&salt_for(package_id));
        b.resize(HEADER_LEN + TAG_LEN + 10, 0);
        b
    }
}
