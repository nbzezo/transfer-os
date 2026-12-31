//! Gói nền của gói tăng dần (ADR 0016 mục 4): manifest + index đã kiểm, kèm băm byte blob đúng như lưu.

use std::fmt;
use std::io;

use tos_model::{BaseRef, Manifest, ModelError};

use crate::crypt::{self, UnlockError};
use crate::read::{get_meta, parse};
use crate::{
    INDEX, MANIFEST, PackageIndex, PackageKey, PackageSource, Password, is_encrypted_blob,
    validate, validate_index,
};

/// Gói nền đã kiểm. Chỉ dựng được qua `open`/`open_encrypted` (trường riêng tư): manifest, index và hai băm luôn
/// là của **cùng** các byte đã đọc và đã kiểm, bên gọi không sửa được.
///
/// `Debug` không in manifest hay index (ADR 0008).
pub struct BaseInput {
    manifest: Manifest,
    index: PackageIndex,
    index_blake3: String,
    manifest_blake3: String,
    encrypted: bool,
    /// Khóa gói nền khi mở bằng mật khẩu (`open_encrypted`), để `unlock_with_base` trả cho bên đọc.
    key: Option<PackageKey>,
}

impl fmt::Debug for BaseInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaseInput")
            .field("package_id", &self.index.package_id)
            .field("items", &self.manifest.items.len())
            .field("chunks", &self.index.chunks.len())
            .field("encrypted", &self.encrypted)
            .finish_non_exhaustive()
    }
}

/// Byte `index.json` (đã qua kiểm bước 1) và `manifest.json` của gói nền, mỗi blob đọc **đúng một lần**.
/// Thiếu blob → `BaseMissing`.
pub(crate) struct BaseMeta {
    pub(crate) index_bytes: Vec<u8>,
    pub(crate) index: PackageIndex,
    pub(crate) manifest_blob: Vec<u8>,
}

pub(crate) fn read_base_meta(source: &mut impl PackageSource) -> Result<BaseMeta, ModelError> {
    let index_bytes = get_base_blob(source, INDEX)?;
    let index: PackageIndex = parse(&index_bytes, INDEX)?;
    validate_index(&index)?;
    let manifest_blob = get_base_blob(source, MANIFEST)?;
    Ok(BaseMeta {
        index_bytes,
        index,
        manifest_blob,
    })
}

impl BaseMeta {
    /// Gói nền này đúng là gói `r` tham chiếu: mã gói, băm byte `index.json` và `manifest.json` vừa đọc (trước khi
    /// giải mã). Sai → `BaseMismatch`.
    pub(crate) fn matches(&self, r: &BaseRef) -> Result<(), ModelError> {
        let mismatch = |why: &str| Err(ModelError::BaseMismatch(why.into()));
        if !self.index.package_id.eq_ignore_ascii_case(&r.package_id) {
            return mismatch("mã gói nền khác");
        }
        if hex(&self.index_bytes) != r.index_blake3 {
            return mismatch("index.json của gói nền đã đổi");
        }
        if hex(&self.manifest_blob) != r.manifest_blake3 {
            return mismatch("manifest.json của gói nền đã đổi");
        }
        Ok(())
    }
}

fn get_base_blob(source: &mut impl PackageSource, name: &str) -> Result<Vec<u8>, ModelError> {
    match get_meta(source, name) {
        Err(ModelError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Err(
            ModelError::BaseMissing(format!("không thấy {name} của gói nền")),
        ),
        r => r,
    }
}

fn hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

impl BaseInput {
    /// Gói nền **không mã hóa**. Gói nền mã hóa → lỗi "cần mật khẩu" (dùng `open_encrypted`).
    pub fn open(source: &mut impl PackageSource) -> Result<Self, ModelError> {
        let meta = read_base_meta(source)?;
        if is_encrypted_blob(&meta.manifest_blob) {
            return Err(ModelError::InvalidPackage(
                "gói nền đã mã hóa, cần mật khẩu".into(),
            ));
        }
        let manifest: Manifest = parse(&meta.manifest_blob, MANIFEST)?;
        Self::checked(
            manifest,
            meta.index,
            hex(&meta.index_bytes),
            hex(&meta.manifest_blob),
            false,
            None,
        )
    }

    /// Gói nền **đã mã hóa**, mở bằng mật khẩu (Argon2id theo mã gói nền, ADR 0016 mục 4). Như `unlock`: mật khẩu
    /// sai → `WrongPassword` chung. Gói nền không mã hóa → `NotEncrypted`.
    pub fn open_encrypted(
        source: &mut impl PackageSource,
        password: &Password,
    ) -> Result<Self, UnlockError> {
        let mut meta = read_base_meta(source)?;
        // Băm bản mã đúng như lưu, trước khi giải mã tại chỗ.
        let manifest_blake3 = hex(&meta.manifest_blob);
        let (key, manifest) = crypt::unlock_core(
            &meta.index_bytes,
            &meta.index,
            &mut meta.manifest_blob,
            password,
        )?;
        Ok(Self::checked(
            manifest,
            meta.index,
            hex(&meta.index_bytes),
            manifest_blake3,
            true,
            Some(key),
        )?)
    }

    /// Gói nền **đã mã hóa** mà gói tăng dần tham chiếu bằng `r`, mở bằng mật khẩu của gói tăng dần (ADR 0016 mục 4,
    /// hợp đồng P6-3 (a2)). Thứ tự: đọc hai blob (giới hạn cỡ) → trộn mã hóa (`Corrupt`) → mã gói và băm byte đúng như
    /// lưu so với `r` (`BaseMismatch`) **trước** Argon2 → header (tham số trong giới hạn) → Argon2 → `check`.
    /// `check` sai → `BaseWrongPassword(mã gói nền)`, không phải `WrongPassword`: bên gọi đếm lần sai theo mã gói
    /// nền (chống dò mật khẩu gói nền bằng một gói tăng dần tự tạo).
    pub(crate) fn open_encrypted_for(
        source: &mut impl PackageSource,
        password: &Password,
        r: &BaseRef,
    ) -> Result<Self, UnlockError> {
        let mut meta = read_base_meta(source)?;
        if !is_encrypted_blob(&meta.manifest_blob) {
            return Err(UnlockError::Corrupt(
                "gói tăng dần mã hóa nhưng gói nền không mã hóa".into(),
            ));
        }
        meta.matches(r)?;
        let index_blake3 = hex(&meta.index_bytes);
        let manifest_blake3 = hex(&meta.manifest_blob);
        let (key, manifest) = match crypt::unlock_core(
            &meta.index_bytes,
            &meta.index,
            &mut meta.manifest_blob,
            password,
        ) {
            Err(UnlockError::WrongPassword) => {
                return Err(UnlockError::BaseWrongPassword(meta.index.package_id));
            }
            r => r?,
        };
        Ok(Self::checked(
            manifest,
            meta.index,
            index_blake3,
            manifest_blake3,
            true,
            Some(key),
        )?)
    }

    /// Gói nền mã hóa mở bằng khóa đã có (không chạy Argon2 lại), cho `open_encrypted_with_base`.
    pub(crate) fn open_with_key(
        source: &mut impl PackageSource,
        key: &PackageKey,
        r: &BaseRef,
    ) -> Result<Self, ModelError> {
        let mut meta = read_base_meta(source)?;
        if !is_encrypted_blob(&meta.manifest_blob) {
            return Err(ModelError::InvalidPackage(
                "gói tăng dần mã hóa nhưng gói nền không mã hóa".into(),
            ));
        }
        // So byte vừa đọc với `r` trước khi giải mã: gói nền bị tráo → `BaseMismatch`, không phải lỗi giải mã.
        meta.matches(r)?;
        let manifest_blake3 = hex(&meta.manifest_blob);
        let manifest =
            crypt::open_core(&meta.index_bytes, &meta.index, &mut meta.manifest_blob, key)?;
        Self::checked(
            manifest,
            meta.index,
            hex(&meta.index_bytes),
            manifest_blake3,
            true,
            None,
        )
    }

    fn checked(
        manifest: Manifest,
        index: PackageIndex,
        index_blake3: String,
        manifest_blake3: String,
        encrypted: bool,
        key: Option<PackageKey>,
    ) -> Result<Self, ModelError> {
        // Một tầng (ADR 0016 mục 1): kiểm trước `validate`, vốn sẽ đòi gói nền của gói nền.
        if manifest.base.is_some() {
            return Err(ModelError::BaseMismatch(
                "gói được chọn làm gói nền là gói tăng dần".into(),
            ));
        }
        validate(&manifest, &index, None)?;
        Ok(Self {
            manifest,
            index,
            index_blake3,
            manifest_blake3,
            encrypted,
            key,
        })
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn index(&self) -> &PackageIndex {
        &self.index
    }

    pub fn package_id(&self) -> &str {
        &self.index.package_id
    }

    /// Gói nền có mã hóa không.
    pub fn encrypted(&self) -> bool {
        self.encrypted
    }

    /// Giá trị `Manifest::base` của gói tăng dần dựng trên gói nền này.
    pub fn base_ref(&self) -> BaseRef {
        BaseRef {
            package_id: self.index.package_id.clone(),
            index_blake3: self.index_blake3.clone(),
            manifest_blake3: self.manifest_blake3.clone(),
        }
    }

    /// Gói nền này đúng là gói `r` tham chiếu: cùng mã (không phân biệt hoa thường), cùng băm hai blob.
    pub(crate) fn matches(&self, r: &BaseRef) -> Result<(), ModelError> {
        let mismatch = |why: &str| Err(ModelError::BaseMismatch(why.into()));
        if !self.index.package_id.eq_ignore_ascii_case(&r.package_id) {
            return mismatch("mã gói nền khác");
        }
        if self.index_blake3 != r.index_blake3 {
            return mismatch("index.json của gói nền đã đổi");
        }
        if self.manifest_blake3 != r.manifest_blake3 {
            return mismatch("manifest.json của gói nền đã đổi");
        }
        Ok(())
    }

    pub(crate) fn into_parts(self) -> (PackageIndex, Option<PackageKey>) {
        (self.index, self.key)
    }
}
