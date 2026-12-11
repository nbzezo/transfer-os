//! Trạng thái bền của gói đã nhận, `<data>\packages\<mã>\state.json` (ADR 0016 mục 5, ADR 0015 mục 7). Làn C.
//!
//! Agent và `tos-cli` đích ghi một file cho mỗi gói nhận qua mạng: gói có mã hóa không, gói nền theo `open.base`, trạng
//! thái áp, và (sau khi đọc được manifest đã xác thực) vài trường chỉ để hiển thị. Không bao giờ chứa mật khẩu, khóa
//! hay thứ gì dẫn xuất từ mật khẩu: các trường cố định dưới đây là tất cả (`deny_unknown_fields`).
//!
//! Thư mục `packages` khóa như journal (chỉ Administrators + SYSTEM, `FsOps::protect_dir`). Ghi bền: file tạm cùng thư
//! mục, flush, đổi tên đè, flush thư mục. Đọc hỏng, thiếu, là liên kết hay quá cỡ → [`Load::Corrupt`]/[`Load::Missing`];
//! bên gọi coi cả hai là "không có `state.json`" (không làm gói nền được, không liệt kê, `Unlock` từ chối) và không bao
//! giờ đoán `apply = none` cho file hỏng.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tos_model::ModelError;

use crate::FsOps;

/// Thư mục con của thư mục dữ liệu chứa trạng thái các gói đã nhận.
pub const PACKAGES_DIR: &str = "packages";
/// Tên file trạng thái trong `packages\<mã>\`.
pub const STATE_FILE: &str = "state.json";
const TEMP_FILE: &str = "state.json.tmp";
/// `state.json` thật dưới 2 KiB; lớn hơn trần này là file lạ.
const MAX_STATE_BYTES: u64 = 16 * 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Gói tới máy này qua đường nào.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    Network,
    Drive,
}

/// Trạng thái áp của gói trên máy này (như `tos_ipc::ApplyState`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Apply {
    #[default]
    None,
    /// `start` đã mở journal cho gói này.
    Applying,
    Applied,
    /// Hoàn tác thành công.
    RolledBack,
}

impl Apply {
    /// Chưa áp lên máy này (hoặc đã hoàn tác): làm gói nền được.
    pub fn not_applied(self) -> bool {
        matches!(self, Apply::None | Apply::RolledBack)
    }
}

/// Trường đọc từ manifest đã xác thực, **chỉ để hiển thị** (ADR 0016 mục 5). Gắn với băm byte `manifest.json` và
/// `index.json` lúc ghi: băm trên ổ khác thì coi như không có ([`opened_on_disk`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opened {
    pub manifest_blake3: String,
    pub index_blake3: String,
    pub source_hostname: String,
    pub created_unix: i64,
    pub presync: bool,
}

/// Nội dung `state.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageState {
    pub via: Via,
    pub received_unix: i64,
    pub encrypted: bool,
    /// Mã gói nền theo `open.base` lúc nhận (chưa xác thực; `Unlock` đòi `manifest.base` khớp hai chiều).
    #[serde(default)]
    pub base: Option<String>,
    pub apply: Apply,
    #[serde(default)]
    pub opened: Option<Opened>,
}

/// Lý do một gói không làm gói nền qua mạng được (ADR 0016 mục 6). Cùng một hàm cho danh sách `Info`, `Fetch` và
/// `Open { base }`; agent và CLI đổi sang `FetchRefusal` của làn T.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotBase {
    /// Không có `state.json` đọc được, nhận từ ổ rời, hoặc chính nó là gói tăng dần.
    NotListed,
    NotEncrypted,
    /// Đang áp, đã áp (hay `state.json` hỏng: coi như có thể đã áp).
    Applied,
    /// Thư mục gói thiếu `manifest.json`/`index.json` hoặc là liên kết.
    Unreadable,
}

impl PackageState {
    /// Gói này (theo `state.json`, chưa xét ổ) làm gói nền qua mạng được không.
    pub fn base_refusal(&self) -> Option<NotBase> {
        if self.via != Via::Network || self.base.is_some() {
            Some(NotBase::NotListed)
        } else if !self.encrypted {
            Some(NotBase::NotEncrypted)
        } else if !self.apply.not_applied() {
            Some(NotBase::Applied)
        } else {
            None
        }
    }
}

/// Lý do không dọn khối thừa của gói đang nhận theo `prune` của máy gửi (ADR 0015 mục 7); agent và CLI đổi sang
/// `PruneRefusal` của làn T.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoPrune {
    /// Đang áp, đã áp (hay `state.json` hỏng: coi như có thể đã áp).
    Applied,
    /// Là gói nền của một gói tăng dần chưa áp trên máy này.
    InUseAsBase,
}

/// Lý do không nhận (đè) gói `id` ngay ở bước `open` của máy gửi (ADR 0016 mục 5); agent và CLI đổi sang
/// `OpenRefusal` của làn T. Chặn sau khi nhận xong (`already_applied`) vẫn giữ làm lớp dự phòng.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoOpen {
    /// `state.json` ghi `applying`.
    Applying,
    /// Đã áp, hay `state.json` hỏng (không chắc là chưa áp).
    Applied,
    /// Là gói nền của một gói tăng dần chưa áp trên máy này (nhận đè sẽ làm hỏng gói tăng dần đó).
    InUseAsBase,
}

/// Kết quả đọc `state.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Load {
    Missing,
    /// Có mà không đọc được (hỏng, quá cỡ, là liên kết, trường lạ). Coi như có thể đã áp.
    Corrupt,
    Found(PackageState),
}

impl Load {
    pub fn found(self) -> Option<PackageState> {
        match self {
            Load::Found(s) => Some(s),
            _ => None,
        }
    }
}

/// Kho `state.json` dưới `<data>\packages`.
#[derive(Clone, Debug)]
pub struct ReceivedStore {
    dir: PathBuf,
}

/// Mã gói hợp lệ làm tên thư mục (như `tos_transport::file::check_package_id`; bên gọi đã kiểm, đây là chốt chặn).
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Mục ở `path` là liên kết/reparse point (hoặc không đọc được thuộc tính).
pub fn is_link(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    let reparse = std::os::windows::fs::MetadataExt::file_attributes(&meta)
        & FILE_ATTRIBUTE_REPARSE_POINT
        != 0;
    #[cfg(not(windows))]
    let reparse = {
        let _ = FILE_ATTRIBUTE_REPARSE_POINT;
        false
    };
    Ok(reparse || meta.file_type().is_symlink())
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> ModelError + '_ {
    move |e| ModelError::Other(format!("lỗi nhập/xuất ở {}: {e}", path.display()))
}

impl ReceivedStore {
    /// Kho của thư mục dữ liệu `data_dir` (`%ProgramData%\TransferOS`). Không tạo gì.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join(PACKAGES_DIR),
        }
    }

    fn package_dir(&self, id: &str) -> Option<PathBuf> {
        valid_id(id).then(|| self.dir.join(id.to_ascii_lowercase()))
    }

    /// Đọc `state.json` của gói `id`. Không bao giờ panic; log chỉ ghi mã gói.
    pub fn read(&self, id: &str) -> Load {
        let Some(dir) = self.package_dir(id) else {
            return Load::Missing;
        };
        let path = dir.join(STATE_FILE);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Thư mục gói có mà không có file (ghi dở trước khi đổi tên): như chưa có.
                return Load::Missing;
            }
            Err(_) => return Load::Corrupt,
            Ok(_) => {}
        }
        let read = || -> Option<PackageState> {
            if is_link(&self.dir).ok()? || is_link(&dir).ok()? || is_link(&path).ok()? {
                return None;
            }
            let f = File::open(&path).ok()?;
            if f.metadata().ok()?.len() > MAX_STATE_BYTES {
                return None;
            }
            let mut bytes = Vec::new();
            f.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes).ok()?;
            let state: PackageState = serde_json::from_slice(&bytes).ok()?;
            state.base.as_deref().is_none_or(valid_id).then_some(state)
        };
        match read() {
            Some(s) => Load::Found(s),
            None => {
                tracing::warn!(package = %id, "state.json hỏng, coi như chưa có");
                Load::Corrupt
            }
        }
    }

    /// Ghi bền `state.json` của gói `id`: khóa `packages` và `packages\<id>` (chỉ Administrators + SYSTEM; thư mục con
    /// có sẵn với DACL riêng cũng bị khóa lại), từ chối liên kết, ghi file tạm, flush, đổi tên đè, flush thư mục.
    pub fn write(&self, id: &str, state: &PackageState, ops: &dyn FsOps) -> Result<(), ModelError> {
        let dir = self
            .package_dir(id)
            .ok_or_else(|| ModelError::Other(format!("mã gói không hợp lệ: {id}")))?;
        fs::create_dir_all(&self.dir).map_err(io_at(&self.dir))?;
        if is_link(&self.dir).map_err(io_at(&self.dir))? {
            return Err(ModelError::Other(format!(
                "{} là liên kết; không ghi trạng thái gói",
                self.dir.display()
            )));
        }
        ops.protect_dir(&self.dir)?;
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_at(&dir)(e)),
        }
        if is_link(&dir).map_err(io_at(&dir))? {
            return Err(ModelError::Other(format!(
                "{} là liên kết; không ghi trạng thái gói",
                dir.display()
            )));
        }
        ops.protect_dir(&dir)?;
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| ModelError::Other(format!("state.json: {e}")))?;
        let tmp = dir.join(TEMP_FILE);
        // File tạm còn sót (hay liên kết ai đó đặt sẵn): xóa trước, rồi tạo mới hẳn.
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_at(&tmp)(e)),
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(io_at(&tmp))?;
        f.write_all(&bytes).map_err(io_at(&tmp))?;
        f.sync_all().map_err(io_at(&tmp))?;
        drop(f);
        let path = dir.join(STATE_FILE);
        fs::rename(&tmp, &path).map_err(io_at(&path))?;
        sync_dir(&dir)
    }

    /// Đổi `apply` của gói `id` nếu đã có `state.json` đọc được. `Ok(false)`: không có (gói từ ổ rời) hoặc hỏng.
    pub fn set_apply(&self, id: &str, apply: Apply, ops: &dyn FsOps) -> Result<bool, ModelError> {
        let Load::Found(mut s) = self.read(id) else {
            return Ok(false);
        };
        if s.apply == apply {
            return Ok(true);
        }
        s.apply = apply;
        self.write(id, &s, ops)?;
        Ok(true)
    }

    /// Dọn khối thừa của gói `id` đang nhận được không: không khi gói đang/đã áp (hay `state.json` hỏng), không khi gói
    /// là gói nền của một gói tăng dần chưa áp. Gói chưa có `state.json` (gói mới) thì được.
    pub fn prune_refusal(&self, id: &str) -> Option<NoPrune> {
        match self.read(id) {
            Load::Corrupt => return Some(NoPrune::Applied),
            Load::Found(s) if !s.apply.not_applied() => return Some(NoPrune::Applied),
            _ => {}
        }
        self.base_of_unapplied(id).then_some(NoPrune::InUseAsBase)
    }

    /// Nhận (đè) gói `id` được không, kiểm ngay ở `open` trước khi ghi byte nào: không khi `state.json` ghi
    /// `applying`/`applied` hay hỏng, không khi gói là gói nền của một gói tăng dần chưa áp. Chưa có `state.json`
    /// (gói mới) hay `none`/`rolled_back` thì được.
    pub fn open_refusal(&self, id: &str) -> Option<NoOpen> {
        match self.read(id) {
            Load::Corrupt => return Some(NoOpen::Applied),
            Load::Found(s) if s.apply == Apply::Applying => return Some(NoOpen::Applying),
            Load::Found(s) if s.apply == Apply::Applied => return Some(NoOpen::Applied),
            _ => {}
        }
        self.base_of_unapplied(id).then_some(NoOpen::InUseAsBase)
    }

    /// Gói `id` là gói nền của một gói tăng dần chưa áp xong (`none`, `applying`, `rolled_back`) trên máy này.
    fn base_of_unapplied(&self, id: &str) -> bool {
        self.list().into_iter().any(|(other, load)| {
            !other.eq_ignore_ascii_case(id)
                && matches!(load, Load::Found(s)
                    if s.base.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(id))
                        && s.apply != Apply::Applied)
        })
    }

    /// Gói `id` là gói nền của một gói tăng dần đang áp/đã áp trên máy này (áp xong sẽ dọn cả gói nền): không cho làm
    /// gói nền của lần nhận khác nữa (ADR 0016 mục 5–6).
    pub fn consumed_as_base(&self, id: &str) -> bool {
        self.list().into_iter().any(|(other, load)| {
            !other.eq_ignore_ascii_case(id)
                && matches!(load, Load::Found(s)
                    if s.base.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(id))
                        && !s.apply.not_applied())
        })
    }

    /// Mọi gói có thư mục trong `packages`, mới nhận trước (file hỏng xếp cuối). Bỏ qua tên không phải mã gói.
    pub fn list(&self) -> Vec<(String, Load)> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        if is_link(&self.dir).unwrap_or(true) {
            return Vec::new();
        }
        let mut all: Vec<(String, Load)> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|n| valid_id(n))
            .map(|n| {
                let load = self.read(&n);
                (n, load)
            })
            .collect();
        let when = |l: &Load| match l {
            Load::Found(s) => s.received_unix,
            _ => i64::MIN,
        };
        all.sort_by(|a, b| when(&b.1).cmp(&when(&a.1)).then_with(|| a.0.cmp(&b.0)));
        all
    }
}

/// Nhận lại gói đang áp/đã áp (ADR 0016 mục 5): câu cố định cho agent và CLI, chỉ kèm mã gói. Không mở, không áp bản
/// vừa nhận và không ghi đè `state.json` (giữ `apply` và `opened` cũ).
pub fn already_applied(id: &str) -> String {
    format!("Gói {id} đang được áp hoặc đã áp trên máy này; không mở bản vừa nhận.")
}

/// Băm BLAKE3 (hex) byte của file `path`, đọc theo dòng.
pub fn file_blake3(path: &Path) -> io::Result<String> {
    let mut h = blake3::Hasher::new();
    let mut f = File::open(path)?;
    io::copy(&mut f, &mut h)?;
    Ok(h.finalize().to_hex().to_string())
}

/// `opened` của `state` nếu băm `manifest.json`/`index.json` trong thư mục gói `pkg_dir` còn đúng như lúc ghi; khác,
/// thiếu hay thư mục là liên kết → `None` (coi như chưa mở).
pub fn opened_on_disk<'a>(state: &'a PackageState, pkg_dir: &Path) -> Option<&'a Opened> {
    let opened = state.opened.as_ref()?;
    if is_link(pkg_dir).unwrap_or(true) {
        return None;
    }
    let same = |name: &str, want: &str| {
        file_blake3(&pkg_dir.join(name)).is_ok_and(|h| h.eq_ignore_ascii_case(want))
    };
    (same(tos_package::MANIFEST, &opened.manifest_blake3)
        && same(tos_package::INDEX, &opened.index_blake3))
    .then_some(opened)
}

fn sync_dir(dir: &Path) -> Result<(), ModelError> {
    #[cfg(windows)]
    return crate::win::sync_dir(dir);
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Meta;

    /// `FsOps` chỉ đếm `protect_dir` (không có ACL ngoài Windows).
    #[derive(Default)]
    struct Ops(std::sync::Mutex<Vec<PathBuf>>);

    impl FsOps for Ops {
        fn copy_full(&self, _: &Path, _: &Path) -> Result<(), ModelError> {
            unreachable!()
        }
        fn read_meta(&self, _: &Path) -> Result<Meta, ModelError> {
            unreachable!()
        }
        fn write_meta(&self, _: &Path, _: Option<&str>, _: u32) -> Result<(), ModelError> {
            unreachable!()
        }
        fn rename_no_replace(&self, _: &Path, _: &Path) -> Result<(), ModelError> {
            unreachable!()
        }
        fn protect_dir(&self, dir: &Path) -> Result<(), ModelError> {
            self.0.lock().unwrap().push(dir.to_path_buf());
            Ok(())
        }
    }

    fn state(received_unix: i64) -> PackageState {
        PackageState {
            via: Via::Network,
            received_unix,
            encrypted: true,
            base: None,
            apply: Apply::None,
            opened: None,
        }
    }

    #[test]
    fn writes_reads_and_locks_the_packages_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let ops = Ops::default();
        assert_eq!(store.read("Goi-1"), Load::Missing);
        let mut s = state(5);
        s.base = Some("nen-1".into());
        store.write("Goi-1", &s, &ops).unwrap();
        // Không phân biệt hoa thường, như thư mục gói của làn T.
        assert_eq!(store.read("goi-1"), Load::Found(s.clone()));
        assert!(
            tmp.path()
                .join("packages")
                .join("goi-1")
                .join("state.json")
                .is_file()
        );
        assert!(
            !tmp.path()
                .join("packages")
                .join("goi-1")
                .join("state.json.tmp")
                .exists()
        );
        // Khóa cả `packages` lẫn thư mục gói (thư mục con có sẵn với DACL riêng cũng bị khóa lại).
        assert_eq!(
            *ops.0.lock().unwrap(),
            vec![
                tmp.path().join("packages"),
                tmp.path().join("packages").join("goi-1")
            ]
        );
        // Đổi trạng thái áp ghi đè, không đổi trường khác.
        assert!(store.set_apply("goi-1", Apply::Applying, &ops).unwrap());
        assert_eq!(
            store.read("goi-1").found().unwrap(),
            PackageState {
                apply: Apply::Applying,
                ..s
            }
        );
        assert!(!store.set_apply("khac", Apply::Applied, &ops).unwrap());
        assert_eq!(store.read("khac"), Load::Missing);
    }

    /// ADR 0016 mục 5: nhận đè bị chặn ngay ở `open` theo `state.json`.
    #[test]
    fn open_refusal_follows_state() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let ops = Ops::default();
        assert_eq!(store.open_refusal("goi-moi"), None, "chưa có state.json");
        for (apply, want) in [
            (Apply::None, None),
            (Apply::RolledBack, None),
            (Apply::Applying, Some(NoOpen::Applying)),
            (Apply::Applied, Some(NoOpen::Applied)),
        ] {
            store
                .write("goi-1", &PackageState { apply, ..state(1) }, &ops)
                .unwrap();
            assert_eq!(store.open_refusal("GOI-1"), want, "{apply:?}");
        }
        fs::write(
            tmp.path().join("packages").join("goi-1").join("state.json"),
            b"{",
        )
        .unwrap();
        assert_eq!(store.open_refusal("goi-1"), Some(NoOpen::Applied), "hỏng");

        // Gói nền của gói tăng dần chưa áp xong; áp xong thì gói nền nhận lại được.
        store.write("nen-1", &state(1), &ops).unwrap();
        for (apply, want) in [
            (Apply::None, Some(NoOpen::InUseAsBase)),
            (Apply::Applying, Some(NoOpen::InUseAsBase)),
            (Apply::RolledBack, Some(NoOpen::InUseAsBase)),
            (Apply::Applied, None),
        ] {
            let inc = PackageState {
                base: Some("NEN-1".into()),
                apply,
                ..state(2)
            };
            store.write("tang-1", &inc, &ops).unwrap();
            assert_eq!(store.open_refusal("nen-1"), want, "{apply:?}");
        }
    }

    #[test]
    fn wire_names_are_fixed() {
        let mut s = state(7);
        s.apply = Apply::RolledBack;
        s.opened = Some(Opened {
            manifest_blake3: "aa".into(),
            index_blake3: "bb".into(),
            source_hostname: "MAY-CU".into(),
            created_unix: 3,
            presync: true,
        });
        let v: serde_json::Value = serde_json::to_value(&s).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "via": "network", "received_unix": 7, "encrypted": true, "base": null,
                "apply": "rolled_back",
                "opened": { "manifest_blake3": "aa", "index_blake3": "bb", "source_hostname": "MAY-CU",
                            "created_unix": 3, "presync": true }
            })
        );
    }

    #[test]
    fn corrupt_or_strange_files_are_not_states() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let dir = tmp.path().join("packages").join("g");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(STATE_FILE);
        for bad in [
            &b""[..],
            b"{",
            b"\0\0\0",
            br#"{"via":"network","received_unix":1,"encrypted":true,"apply":"none","password":"x"}"#,
            br#"{"via":"network","received_unix":1,"encrypted":true,"apply":"later"}"#,
            br#"{"via":"network","received_unix":1,"encrypted":true,"apply":"none","base":"..\\x"}"#,
        ] {
            fs::write(&path, bad).unwrap();
            assert_eq!(store.read("g"), Load::Corrupt, "{}", String::from_utf8_lossy(bad));
        }
        fs::write(&path, vec![b' '; MAX_STATE_BYTES as usize + 1]).unwrap();
        assert_eq!(store.read("g"), Load::Corrupt);
        // Thư mục gói có mà chưa có file (ghi dở trước khi đổi tên): như chưa có.
        fs::remove_file(&path).unwrap();
        fs::write(dir.join(TEMP_FILE), b"{").unwrap();
        assert_eq!(store.read("g"), Load::Missing);
        // Tên không phải mã gói không bao giờ thành đường dẫn.
        assert_eq!(store.read(r"..\g"), Load::Missing);
        assert!(store.write(r"..\g", &state(1), &Ops::default()).is_err());
    }

    #[test]
    fn list_is_newest_first_with_corrupt_last() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let ops = Ops::default();
        store.write("a", &state(1), &ops).unwrap();
        store.write("b", &state(9), &ops).unwrap();
        fs::create_dir_all(tmp.path().join("packages").join("c")).unwrap();
        fs::write(
            tmp.path().join("packages").join("c").join("state.json"),
            b"{",
        )
        .unwrap();
        fs::create_dir_all(tmp.path().join("packages").join("khong hop le")).unwrap();
        let ids: Vec<(String, bool)> = store
            .list()
            .into_iter()
            .map(|(id, l)| (id, matches!(l, Load::Found(_))))
            .collect();
        assert_eq!(
            ids,
            vec![("b".into(), true), ("a".into(), true), ("c".into(), false)]
        );
    }

    #[test]
    fn base_refusal_follows_adr_0016() {
        let ok = state(1);
        assert_eq!(ok.base_refusal(), None);
        let rolled = PackageState {
            apply: Apply::RolledBack,
            ..ok.clone()
        };
        assert_eq!(rolled.base_refusal(), None);
        for (s, why) in [
            (
                PackageState {
                    via: Via::Drive,
                    ..ok.clone()
                },
                NotBase::NotListed,
            ),
            (
                PackageState {
                    base: Some("x".into()),
                    ..ok.clone()
                },
                NotBase::NotListed,
            ),
            (
                PackageState {
                    encrypted: false,
                    ..ok.clone()
                },
                NotBase::NotEncrypted,
            ),
            (
                PackageState {
                    apply: Apply::Applying,
                    ..ok.clone()
                },
                NotBase::Applied,
            ),
            (
                PackageState {
                    apply: Apply::Applied,
                    ..ok.clone()
                },
                NotBase::Applied,
            ),
        ] {
            assert_eq!(s.base_refusal(), Some(why), "{s:?}");
        }
    }

    #[test]
    fn opened_counts_only_while_hashes_match() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join("g");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join(tos_package::MANIFEST), b"m").unwrap();
        fs::write(pkg.join(tos_package::INDEX), b"i").unwrap();
        let mut s = state(1);
        assert!(opened_on_disk(&s, &pkg).is_none());
        s.opened = Some(Opened {
            manifest_blake3: blake3::hash(b"m").to_hex().to_string(),
            index_blake3: blake3::hash(b"i").to_hex().to_string(),
            source_hostname: "MAY-CU".into(),
            created_unix: 2,
            presync: true,
        });
        assert_eq!(
            opened_on_disk(&s, &pkg).map(|o| o.source_hostname.as_str()),
            Some("MAY-CU")
        );
        fs::write(pkg.join(tos_package::INDEX), b"i2").unwrap();
        assert!(opened_on_disk(&s, &pkg).is_none());
        fs::remove_dir_all(&pkg).unwrap();
        assert!(opened_on_disk(&s, &pkg).is_none());
    }
}
