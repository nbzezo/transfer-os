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

#[cfg(feature = "net")]
pub mod net;

/// Thư mục con của thư mục dữ liệu chứa trạng thái các gói đã nhận.
pub const PACKAGES_DIR: &str = "packages";
/// Tên file trạng thái trong `packages\<mã>\`.
pub const STATE_FILE: &str = "state.json";
const TEMP_FILE: &str = "state.json.tmp";
/// Khóa giữ gói (làm gói nền, đang dọn) trong `packages\<mã>\`, file rỗng (ADR 0016 mục 5; [`BaseLock`]).
pub const LOCK_FILE: &str = "held.lock";
/// Khóa đọc–sửa–ghi `state.json` trong `packages\<mã>\`, file rỗng, độc quyền ([`ReceivedStore::update`]).
pub const STATE_LOCK_FILE: &str = "state.lock";
/// `update` chờ khóa [`STATE_LOCK_FILE`] tối đa chừng này rồi báo bận.
pub const STATE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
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
    /// Thư mục gói trong `incoming` đã (hoặc đang) được dọn sau khi áp ([`ReceivedStore::remove_received`]): không
    /// làm gói nền, không mở lại được. Lúc ghi dấu (giây Unix). Nhận lại cùng mã thì ghi `state.json` mới, không dấu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_unix: Option<i64>,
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
    /// Thư mục gói thiếu `manifest.json`/`index.json`, là liên kết, đã được dọn, hoặc đang bị dọn (khóa).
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
        } else if self.removed_unix.is_some() {
            Some(NotBase::Unreadable)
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

/// Lý do không ghi mục `via = drive` cho gói áp từ ổ rời ([`ReceivedStore::begin_drive_apply`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoDrive {
    /// Máy này đã nhận gói cùng mã qua mạng (`state.json` `via = network`): nhập từ `incoming`.
    Network,
    /// `state.json` của gói hỏng: coi như có thể đã áp.
    Corrupt,
}

/// Lỗi của [`ReceivedStore::begin_drive_apply`].
#[derive(Debug)]
pub enum DriveError {
    Refused(NoDrive),
    Store(ModelError),
}

impl From<ModelError> for DriveError {
    fn from(e: ModelError) -> Self {
        Self::Store(e)
    }
}

/// Lý do từ chối một lần áp ở kiểm đối xứng ([`ReceivedStore::apply_refusal`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoApply {
    /// Gói tăng dần: gói nền đang/đã áp (hay không chắc là chưa áp), hoặc đã làm nền cho gói tăng dần khác.
    BaseApplied,
    /// Gói đầy đủ: đã làm nền cho một gói tăng dần đang áp, đã áp hay đã hoàn tác.
    ConsumedAsBase,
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

/// Phần câu của [`state_error`] đứng trước mã lỗi OS; [`os_code`] đọc lại mã theo đúng dấu này.
const OS_CODE_TAG: &str = "(mã lỗi ";

/// Lỗi ghi trạng thái gói `id`: câu cố định kèm mã gói và mã lỗi OS, **không** kèm đường dẫn (như [`state_busy`]).
fn state_error(id: &str) -> impl Fn(io::Error) -> ModelError + '_ {
    move |e| match e.raw_os_error() {
        Some(n) => ModelError::Other(format!(
            "Không ghi được trạng thái gói {id} trên máy này {OS_CODE_TAG}{n})."
        )),
        None => ModelError::Other(format!("Không ghi được trạng thái gói {id} trên máy này.")),
    }
}

/// Mã lỗi OS của một lỗi ghi `state.json` (`set_apply`, `record_received`, `begin_drive_apply`...), cho **nhật ký**:
/// nhật ký không chép câu lỗi, vì lỗi lớp dưới (khóa DACL thư mục, flush thư mục) có thể kèm đường dẫn
/// `%ProgramData%`; chỉ câu cố định cộng mã này, như [`state_busy`] (Lead-P6, sau #193). `Io` → mã của nó; câu của
/// [`state_error`] → mã trong câu; còn lại (bận, liên kết, hỏng...) → `None`.
pub fn os_code(e: &ModelError) -> Option<i32> {
    match e {
        ModelError::Io(e) => e.raw_os_error(),
        ModelError::Other(s) => s
            .rsplit_once(OS_CODE_TAG)
            .and_then(|(_, rest)| rest.split(')').next())
            .and_then(|n| n.trim().parse().ok()),
        _ => None,
    }
}

/// Thư mục trạng thái của gói `id` (hay `packages`) là liên kết: câu cố định, không kèm đường dẫn.
fn state_dir_linked(id: &str) -> ModelError {
    ModelError::Other(format!(
        "Thư mục trạng thái của gói {id} là liên kết; không ghi trạng thái gói."
    ))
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

    /// Ghi đè cả `state.json` của gói `id` bằng `state`, qua [`update`](Self::update) (dưới `state.lock`). Chỉ cho
    /// trạng thái dựng hẳn từ đầu (test, mục mới); sửa một trường của trạng thái đang có thì dùng `update`, để không
    /// mất trường bên khác vừa ghi.
    pub fn write(&self, id: &str, state: &PackageState, ops: &dyn FsOps) -> Result<(), ModelError> {
        self.update(id, ops, |_| Ok::<_, ModelError>(Some(state.clone())))
            .map(drop)
    }

    /// Đọc–sửa–ghi `state.json` của gói `id` dưới khóa độc quyền theo mã (`packages\<mã>\state.lock`, P6-3 (a2)):
    /// tạo và khóa thư mục như [`write`](Self::write) → lấy khóa (bận thì thử lại tới [`STATE_LOCK_WAIT`] rồi báo
    /// bận, **không** ghi khi chưa có khóa) → đọc → `f(đọc được)` → `Some(trạng thái mới)` thì ghi bền (file tạm, flush,
    /// đổi tên đè, flush thư mục) → nhả khóa. `None`: không ghi. Trả trạng thái đã ghi.
    ///
    /// Thứ tự khóa: journal (ADR 0018) → `held.lock` ([`lock`](Self::lock)) → `state.lock`. `state.lock` luôn trong
    /// cùng và chỉ giữ trong lúc đọc–sửa–ghi: trong `f` không lấy khóa nào khác, không chạy Argon2, không gọi mạng,
    /// không gọi `update`/`write` (cùng hay khác mã). Đọc (`read`, `list`) không cần khóa: file được thay nguyên tử.
    pub fn update<E: From<ModelError>>(
        &self,
        id: &str,
        ops: &dyn FsOps,
        f: impl FnOnce(Load) -> Result<Option<PackageState>, E>,
    ) -> Result<Option<PackageState>, E> {
        let dir = self.prepare_dir(id, ops)?;
        let _lock = state_lock(id, &dir.join(STATE_LOCK_FILE))?;
        let Some(state) = f(self.read(id))? else {
            return Ok(None);
        };
        write_state(id, &dir, &state)?;
        Ok(Some(state))
    }

    /// Tạo `packages` và `packages\<id>` (chỉ Administrators + SYSTEM; thư mục con có sẵn với DACL riêng cũng bị khóa
    /// lại), từ chối liên kết.
    fn prepare_dir(&self, id: &str, ops: &dyn FsOps) -> Result<PathBuf, ModelError> {
        let dir = self
            .package_dir(id)
            .ok_or_else(|| ModelError::Other(format!("mã gói không hợp lệ: {id}")))?;
        let fail = state_error(id);
        // Gốc dữ liệu do bên gọi mở trước (`FsOps::open_data_root`); chỉ tạo một cấp, không bao giờ tạo gốc.
        crate::create_one(&self.dir)?;
        if is_link(&self.dir).map_err(&fail)? {
            return Err(state_dir_linked(id));
        }
        ops.protect_dir(&self.dir)?;
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(fail(e)),
        }
        if is_link(&dir).map_err(&fail)? {
            return Err(state_dir_linked(id));
        }
        ops.protect_dir(&dir)?;
        Ok(dir)
    }

    /// Đổi `apply` của gói `id` nếu đã có `state.json` đọc được, giữ mọi trường khác như đang có lúc ghi.
    /// `Ok(false)`: không có (gói từ ổ rời) hoặc hỏng; khi đó không tạo gì.
    pub fn set_apply(&self, id: &str, apply: Apply, ops: &dyn FsOps) -> Result<bool, ModelError> {
        // Đọc trước không khóa: gói từ ổ rời không có thư mục trong `packages`, không tạo thư mục rỗng cho nó.
        if !matches!(self.read(id), Load::Found(_)) {
            return Ok(false);
        }
        let mut found = false;
        self.update(id, ops, |load| {
            let Load::Found(mut s) = load else {
                return Ok::<_, ModelError>(None);
            };
            found = true;
            if s.apply == apply {
                return Ok(None);
            }
            s.apply = apply;
            Ok(Some(s))
        })?;
        Ok(found)
    }

    /// Đặt `opened` (chỉ để hiển thị, ADR 0016 mục 5) của gói `id` nếu đã có `state.json` đọc được, giữ mọi trường
    /// khác như đang có lúc ghi (`apply` bên áp vừa đổi không bị ghi đè). `Ok(false)`: không có hoặc hỏng.
    pub fn set_opened(
        &self,
        id: &str,
        opened: Option<Opened>,
        ops: &dyn FsOps,
    ) -> Result<bool, ModelError> {
        if !matches!(self.read(id), Load::Found(_)) {
            return Ok(false);
        }
        let mut found = false;
        self.update(id, ops, |load| {
            let Load::Found(mut s) = load else {
                return Ok::<_, ModelError>(None);
            };
            found = true;
            if s.opened == opened {
                return Ok(None);
            }
            s.opened = opened;
            Ok(Some(s))
        })?;
        Ok(found)
    }

    /// Dọn khối thừa của gói `id` đang nhận được không: không khi gói đang/đã áp (hay `state.json` hỏng), không khi gói
    /// là gói nền của một gói tăng dần chưa áp. Gói chưa có `state.json` (gói mới) thì được.
    pub fn prune_refusal(&self, id: &str) -> Option<NoPrune> {
        match self.read(id) {
            Load::Corrupt => return Some(NoPrune::Applied),
            Load::Found(s) if s.via == Via::Drive || !s.apply.not_applied() => {
                return Some(NoPrune::Applied);
            }
            _ => {}
        }
        self.base_of_unapplied(id).then_some(NoPrune::InUseAsBase)
    }

    /// Nhận (đè) gói `id` được không, kiểm ngay ở `open` trước khi ghi byte nào: không khi `state.json` ghi
    /// `applying`/`applied` hay hỏng, không khi máy này đã áp gói cùng mã từ ổ rời (mục `via = drive`, P6-3 (a2)),
    /// không khi gói là gói nền của một gói tăng dần chưa áp. Chưa có `state.json` (gói mới) hay `none`/`rolled_back`
    /// thì được.
    pub fn open_refusal(&self, id: &str) -> Option<NoOpen> {
        match self.read(id) {
            Load::Corrupt => return Some(NoOpen::Applied),
            Load::Found(s) if s.via == Via::Drive => return Some(NoOpen::Applied),
            Load::Found(s) if s.apply == Apply::Applying => return Some(NoOpen::Applying),
            Load::Found(s) if s.apply == Apply::Applied => return Some(NoOpen::Applied),
            _ => {}
        }
        self.base_of_unapplied(id).then_some(NoOpen::InUseAsBase)
    }

    /// Gói `id` là gói nền của một gói tăng dần **nhận qua mạng** chưa áp xong (`none`, `applying`, `rolled_back`) trên
    /// máy này mà **còn áp được**. Không tính: gói tăng dần đã dọn (`removed_unix`, thư mục gói không còn), gói tăng dần
    /// mà gói nền đã bị một gói tăng dần **khác** dùng **hẳn** (`applied` hay `rolled_back`: gói đó không bao giờ áp được
    /// nữa, nên không giữ gói nền mãi trên ổ; gói khác chỉ đang `applying` thì chưa chắc, đua nhau, bên thua trả về cũ:
    /// vẫn giữ), và mục `via = drive` (P6-3 (a2)): gói ổ rời đọc gói nền trên ổ rời, không cần gì trong `incoming`.
    /// Lịch sử áp ([`Self::consumed_as_base_by_other`], [`Self::settled_base_of_other`]) thì đếm mọi `via`.
    pub fn base_of_unapplied(&self, id: &str) -> bool {
        self.list().into_iter().any(|(other, load)| {
            !other.eq_ignore_ascii_case(id)
                && matches!(load, Load::Found(s)
                    if s.via == Via::Network
                        && s.base.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(id))
                        && s.apply != Apply::Applied
                        && s.removed_unix.is_none())
                && !self.settled_base_of_other(id, &other)
        })
    }

    /// Có gói tăng dần nào khác `except` đã dùng hẳn gói `id` làm nền (`applied` hay `rolled_back`).
    /// Như [`Self::consumed_as_base_by_other`], chỉ xét `Load::Found`: `state.json` hỏng của gói khác bị bỏ qua (nghiêng
    /// về cho phép, xem ở đó).
    fn settled_base_of_other(&self, id: &str, except: &str) -> bool {
        self.list().into_iter().any(|(other, load)| {
            !other.eq_ignore_ascii_case(id)
                && !other.eq_ignore_ascii_case(except)
                && matches!(load, Load::Found(s)
                    if s.base.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(id))
                        && matches!(s.apply, Apply::Applied | Apply::RolledBack))
        })
    }

    /// Gói `id` đã bị một gói tăng dần dùng làm nền để áp (`applying`, `applied` hay `rolled_back`): không cho làm gói
    /// nền của lần nhận khác nữa (ADR 0016 mục 5–6). Cùng điều kiện với bên áp ([`Self::consumed_as_base_by_other`]).
    pub fn consumed_as_base(&self, id: &str) -> bool {
        self.consumed_as_base_by_other(id, None)
    }

    /// Có gói tăng dần nào khác `except` đã dùng gói `id` làm nền để áp: đang áp, đã áp **hay đã hoàn tác** (kể cả đã
    /// dọn). Gói tăng dần chỉ mang phần khác so với gói nền, không so với gói nền cộng một gói tăng dần khác đã áp, nên
    /// áp chồng sẽ trộn lẫn (ADR 0016 mục 5, sửa 2026-12-12); hoàn tác cũng chặn cho đơn giản (máy nguồn gửi bản đầy đủ).
    /// Chỉ xét `Load::Found`: `state.json` hỏng (`Corrupt`) của gói khác bị bỏ qua, tức nghiêng về **cho phép**. Chấp
    /// nhận vì `state.json` ghi thay nguyên tử, chỉ admin ghi được, và không biết `base` của gói hỏng thì không chặn đúng
    /// chỗ được. Ca này **chưa** được xử lý; đừng hiểu nhầm là đã xử lý.
    pub fn consumed_as_base_by_other(&self, id: &str, except: Option<&str>) -> bool {
        self.list().into_iter().any(|(other, load)| {
            !other.eq_ignore_ascii_case(id)
                && !except.is_some_and(|e| e.eq_ignore_ascii_case(&other))
                && matches!(load, Load::Found(s)
                    if s.base.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(id))
                        && s.apply != Apply::None)
        })
    }

    /// Áp gói `id` **từ ổ rời** (P6-3 (a2), phương án A): ghi `apply = applying` vào mục `via = drive` của gói, qua
    /// [`update`](Self::update). Bên gọi đã giữ journal (khóa áp độc quyền, ADR 0018) và đã đọc manifest đã xác thực
    /// (`base`, `encrypted`). Chưa có `state.json` → tạo mục mới; mục `drive` có sẵn → giữ mọi trường, chỉ đổi `apply`.
    /// Mục `via = network` → [`NoDrive::Network`] (nhập từ `incoming`), `state.json` hỏng → [`NoDrive::Corrupt`] (coi như
    /// có thể đã áp); hai ca này không ghi gì. Trả `apply` cũ (`None` = vừa tạo mục) cho [`Self::undo_drive_apply`].
    pub fn begin_drive_apply(
        &self,
        id: &str,
        base: Option<&str>,
        encrypted: bool,
        ops: &dyn FsOps,
    ) -> Result<Option<Apply>, DriveError> {
        let mut before = None;
        self.update(id, ops, |load| match load {
            Load::Missing => Ok(Some(PackageState {
                via: Via::Drive,
                received_unix: unix_now(),
                encrypted,
                base: base.map(str::to_ascii_lowercase),
                apply: Apply::Applying,
                opened: None,
                removed_unix: None,
            })),
            Load::Found(s) if s.via == Via::Drive => {
                before = Some(s.apply);
                Ok(Some(PackageState {
                    apply: Apply::Applying,
                    ..s
                }))
            }
            Load::Found(_) => Err(DriveError::Refused(NoDrive::Network)),
            Load::Corrupt => Err(DriveError::Refused(NoDrive::Corrupt)),
        })?;
        Ok(before)
    }

    /// Từ chối áp gói ổ rời `id` **trước khi đụng máy** (sau [`Self::begin_drive_apply`]): trả `apply` về đúng giá trị
    /// cũ (`before`); mục vừa tạo (`before = None`) thì xóa `state.json`, như chưa từng áp. Chỉ đụng mục `drive` đang
    /// `applying`; mục khác (bên khác vừa ghi) giữ nguyên.
    pub fn undo_drive_apply(
        &self,
        id: &str,
        before: Option<Apply>,
        ops: &dyn FsOps,
    ) -> Result<(), ModelError> {
        if let Some(a) = before {
            return self.set_apply(id, a, ops).map(drop);
        }
        let dir = self.prepare_dir(id, ops)?;
        let _lock = state_lock(id, &dir.join(STATE_LOCK_FILE))?;
        if !matches!(self.read(id), Load::Found(s) if s.via == Via::Drive && s.apply == Apply::Applying)
        {
            return Ok(());
        }
        match fs::remove_file(dir.join(STATE_FILE)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(state_error(id)(e)),
        }
        sync_dir(&dir)
    }

    /// Kiểm đối xứng của mọi lần áp (P6-3 (a2), ADR 0016 mục 5), gọi **sau khi** đã ghi `applying` của gói `id`:
    /// - gói tăng dần (`base = Some(P)`): gói nền P đang/đã áp, `state.json` của P hỏng, P đã làm nền cho gói tăng dần
    ///   khác (`consumed_as_base_by_other`), hay P chưa có `state.json` mà marker journal **đọc trước khi mở journal
    ///   lần này** (`marker`) chỉ P (gói ổ rời áp trước (a2), chưa hoàn tác hay giữ kết quả) → [`NoApply::BaseApplied`];
    /// - gói đầy đủ: gói đã làm nền cho một gói tăng dần đang áp, đã áp hay đã hoàn tác → [`NoApply::ConsumedAsBase`]
    ///   (áp chồng sẽ trộn lẫn), cả đường mạng lẫn ổ rời.
    ///
    /// Lịch sử đếm mọi `via`: cùng mã là cùng nội dung, áp chồng trộn lẫn bất kể gói đến bằng đường nào. Không hồi tố
    /// cho gói ổ rời áp trước (a2): chúng không có `state.json`, marker mất sau `accept` hay lần chuyển sau.
    pub fn apply_refusal(
        &self,
        id: &str,
        base: Option<&str>,
        marker: Option<&str>,
    ) -> Option<NoApply> {
        let Some(p) = base else {
            return self
                .consumed_as_base_by_other(id, None)
                .then_some(NoApply::ConsumedAsBase);
        };
        let applied = match self.read(p) {
            Load::Found(s) => !s.apply.not_applied(),
            Load::Corrupt => true,
            Load::Missing => marker.is_some_and(|m| m.trim().eq_ignore_ascii_case(p)),
        };
        (applied || self.consumed_as_base_by_other(p, Some(id))).then_some(NoApply::BaseApplied)
    }

    /// Khóa giữ gói `id` (`packages\<mã>\held.lock`), khóa đọc–ghi bằng chế độ chia sẻ của Windows:
    /// [`LockMode::Use`] cho nhiều bên cùng lúc, [`LockMode::Clean`] độc quyền. `Ok(None)`: bên kia đang giữ
    /// (sharing violation). `Err`: thư mục chưa có, là liên kết, file là reparse point hay lỗi khác; bên dùng thì từ
    /// chối, bên dọn thì không xóa. Mở như journal (ADR 0018): không đi theo reparse point, dưới `packages` chỉ admin
    /// ghi được. Tạo file nếu chưa có (`OPEN_ALWAYS`), không bao giờ xóa; drop [`BaseLock`] (hay tiến trình chết) là
    /// nhả.
    pub fn lock(&self, id: &str, mode: LockMode) -> Result<Option<BaseLock>, LockError> {
        let dir = self.package_dir(id).ok_or(LockError { os_code: None })?;
        for d in [&self.dir, &dir] {
            match is_link(d) {
                Ok(false) => {}
                Ok(true) => return Err(LockError { os_code: None }),
                Err(e) => return Err(LockError::of(&e)),
            }
        }
        match open_lock(&dir.join(LOCK_FILE), mode) {
            Ok(file) => Ok(Some(BaseLock { _file: file })),
            Err(e) if is_sharing_violation(&e) => Ok(None),
            Err(e) => Err(LockError::of(&e)),
        }
    }

    /// Ghi `state.json` của gói vừa nhận, **rồi** mới nhả khóa dùng gói nền của lần nhận (`hold`, bỏ giá trị là nhả):
    /// khi khóa nhả, `state.base` đã bền, nên bên dọn (tính lại "còn gói chưa áp dùng gói nền này" khi cầm khóa độc
    /// quyền) thấy gói vừa nhận. Ghi lỗi mà gói là gói tăng dần: xóa thư mục gói vừa nhận `dir` trước khi nhả (không có
    /// `state.json` thì gói không mở được nữa, phải nhận lại), để không còn gói tăng dần nào trên ổ mà gói nền của nó có
    /// thể bị dọn.
    ///
    /// Ghi qua [`update`](Self::update): `apply` lấy theo `state.json` đang có lúc ghi (nhận lại không đặt lại
    /// `apply`), không theo `state.apply` bên gọi đọc trước đó. Gói đã thành đang/đã áp trong lúc nhận, hay
    /// `state.json` hỏng → từ chối ([`already_applied`]) và **không** xóa thư mục gói (bên áp đang dùng nó). Chỉ xóa
    /// khi đã kiểm dưới `state.lock` rằng gói chưa áp mà lần ghi sau đó lỗi; lỗi trước khi kiểm được (bận quá
    /// [`STATE_LOCK_WAIT`], không tạo được thư mục `packages`) thì giữ thư mục gói: chưa biết bên áp có đang dùng nó
    /// không. Gói giữ lại như vậy không có `state.json` mới nên không mở được, lần nhận sau ghi đè.
    pub fn record_received<H>(
        &self,
        id: &str,
        state: &PackageState,
        dir: &Path,
        ops: &dyn FsOps,
        hold: H,
    ) -> Result<(), ModelError> {
        enum Refused {
            Applied,
            Drive,
            Store(ModelError),
        }
        impl From<ModelError> for Refused {
            fn from(e: ModelError) -> Self {
                Self::Store(e)
            }
        }
        let mut checked = false;
        let written = self.update(id, ops, |load| {
            let apply = match load {
                // Máy này đã áp (hay đang áp) gói cùng mã từ ổ rời (P6-3 (a2)): đã kiểm dưới khóa, bỏ gói vừa nhận như
                // khi ghi lỗi (không ai áp gói này từ `incoming`).
                Load::Found(s) if s.via == Via::Drive => return Err(Refused::Drive),
                Load::Found(s) if s.apply.not_applied() => s.apply,
                Load::Missing => Apply::None,
                Load::Found(_) | Load::Corrupt => return Err(Refused::Applied),
            };
            checked = true;
            Ok(Some(PackageState {
                apply,
                ..state.clone()
            }))
        });
        let written = match written {
            Ok(_) => Ok(()),
            Err(Refused::Applied) => Err(ModelError::Other(already_applied(id))),
            Err(Refused::Drive) => {
                if state.base.is_some()
                    && let Err(e) = fs::remove_dir_all(dir)
                {
                    tracing::warn!(package = %id, os_code = ?e.raw_os_error(), "không xóa được gói tăng dần vừa nhận");
                }
                Err(ModelError::Other(applied_from_drive(id)))
            }
            Err(Refused::Store(e)) => {
                if checked
                    && state.base.is_some()
                    && let Err(e) = fs::remove_dir_all(dir)
                {
                    tracing::warn!(package = %id, os_code = ?e.raw_os_error(), "không xóa được gói tăng dần vừa nhận");
                }
                Err(e)
            }
        };
        drop(hold);
        written
    }

    /// Dọn thư mục gói `id` (`pkg_dir` = `incoming\<mã>`) sau khi áp, chỉ khi an toàn. Thứ tự, **đang cầm khóa
    /// độc quyền** ([`LockMode::Clean`]): tính lại "không gói chưa áp nào dùng `id` làm nền" → ghi `removed_unix`
    /// vào `state.json` (ghi thay nguyên tử) → xóa `manifest.json` → xóa cả thư mục → nhả khóa. Bên dùng thấy dấu
    /// hoặc thiếu manifest thì từ chối, nên xóa dở giữa chừng không bao giờ để lại gói nền trông còn nguyên; lần dọn
    /// sau xóa tiếp (gói đã có dấu vẫn qua đúng các bước này). Mọi lỗi nghiêng về giữ lại.
    pub fn remove_received(&self, id: &str, pkg_dir: &Path, ops: &dyn FsOps) -> Removal {
        let _lock = match self.lock(id, LockMode::Clean) {
            Ok(Some(l)) => l,
            Ok(None) => return Removal::Kept(Kept::InUse),
            Err(e) => return Removal::Kept(Kept::Error(e)),
        };
        if self.base_of_unapplied(id) {
            return Removal::Kept(Kept::BaseOfUnapplied);
        }
        if !matches!(self.read(id), Load::Found(_)) {
            return Removal::Kept(Kept::NoState);
        }
        let mut found = false;
        let marked = self.update(id, ops, |load| {
            let Load::Found(mut state) = load else {
                return Ok::<_, ModelError>(None);
            };
            found = true;
            if state.removed_unix.is_some() {
                return Ok(None);
            }
            state.removed_unix = Some(unix_now());
            Ok(Some(state))
        });
        match marked {
            Err(_) => return Removal::Kept(Kept::Error(LockError { os_code: None })),
            Ok(_) if !found => return Removal::Kept(Kept::NoState),
            Ok(_) => {}
        }
        match is_link(pkg_dir) {
            Ok(false) => {}
            Ok(true) => return Removal::Kept(Kept::Error(LockError { os_code: None })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Removal::Removed,
            Err(e) => return Removal::Kept(Kept::Error(LockError::of(&e))),
        }
        match fs::remove_file(pkg_dir.join(tos_package::MANIFEST)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Removal::Kept(Kept::Error(LockError::of(&e))),
        }
        match fs::remove_dir_all(pkg_dir) {
            Ok(()) => Removal::Removed,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Removal::Removed,
            Err(e) => Removal::Partial(LockError::of(&e)),
        }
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

/// Chế độ mở [`LOCK_FILE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockMode {
    /// Bên dùng gói (giữ làm nền khi nhận, áp gói tăng dần nền này): quyền đọc, chia sẻ đọc. Nhiều bên dùng cùng
    /// lúc được; thất bại khi bên dọn đang giữ.
    Use,
    /// Bên dọn: đọc + ghi, không chia sẻ. Thất bại khi còn bất kỳ bên dùng nào.
    Clean,
}

/// Khóa trên [`LOCK_FILE`] của một gói; drop là nhả. Không chứa gì ngoài handle.
#[derive(Debug)]
pub struct BaseLock {
    _file: File,
}

/// Kết cục [`ReceivedStore::remove_received`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Removal {
    /// Đã xóa thư mục gói (hoặc thư mục không còn).
    Removed,
    /// Đã ghi dấu và xóa `manifest.json`, xóa phần còn lại lỗi; lần dọn sau xóa tiếp.
    Partial(LockError),
    /// Giữ nguyên thư mục gói.
    Kept(Kept),
}

/// Lý do giữ lại thư mục gói.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kept {
    /// Bên dùng (lần nhận, lần áp khác) đang giữ khóa.
    InUse,
    /// Còn gói tăng dần chưa áp dùng gói này làm nền.
    BaseOfUnapplied,
    /// Không có `state.json` đọc được.
    NoState,
    Error(LockError),
}

/// Lỗi khóa hay dọn gói: câu cố định cộng mã lỗi OS, **không** kèm đường dẫn (lên log và giao diện được).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockError {
    /// `io::Error::raw_os_error`; `None`: thư mục là liên kết, file là reparse point, mã gói sai, ghi `state.json` lỗi.
    pub os_code: Option<i32>,
}

impl LockError {
    fn of(e: &io::Error) -> Self {
        Self {
            os_code: e.raw_os_error(),
        }
    }
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.os_code {
            Some(n) => write!(f, "không khóa hoặc dọn được gói trên máy này (mã lỗi {n})"),
            None => write!(f, "không khóa hoặc dọn được gói trên máy này"),
        }
    }
}

#[cfg(windows)]
fn open_lock(path: &Path, mode: LockMode) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let (access, share) = match mode {
        LockMode::Use => (GENERIC_READ, FILE_SHARE_READ),
        LockMode::Clean => (GENERIC_READ | GENERIC_WRITE, 0),
    };
    // `write(true)` chỉ để std cho tạo file (`OPEN_ALWAYS`, không cắt); quyền thật là `access_mode`. Bên dùng chỉ xin
    // quyền đọc, cả lúc tạo: xin ghi mà chia sẻ đọc thì hai bên dùng chặn nhau.
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .access_mode(access)
        .share_mode(share)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
        return Err(io::Error::other("held.lock không phải file thường"));
    }
    Ok(file)
}

/// Ngoài Windows (test Linux): không có chế độ chia sẻ, mở là có khóa. Agent và `tos-cli` đích chỉ chạy Windows.
#[cfg(not(windows))]
fn open_lock(path: &Path, _mode: LockMode) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// Câu báo khi `state.lock` của gói `id` bận quá [`STATE_LOCK_WAIT`].
pub fn state_busy(id: &str) -> String {
    format!("Trạng thái gói {id} đang được chương trình khác ghi; thử lại sau ít giây.")
}

/// Lấy khóa độc quyền `state.lock` ở `path`, thử lại tới [`STATE_LOCK_WAIT`]. Hết giờ → lỗi bận ([`state_busy`]).
fn state_lock(id: &str, path: &Path) -> Result<File, ModelError> {
    let deadline = std::time::Instant::now() + STATE_LOCK_WAIT;
    loop {
        match open_state_lock(path) {
            Ok(Some(f)) => return Ok(f),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(retry_pause());
            }
            Ok(None) => return Err(ModelError::Other(state_busy(id))),
            Err(e) => return Err(state_error(id)(e)),
        }
    }
}

/// Chờ 2–17 ms trước lần thử lại, lệch theo đồng hồ: hai bên đang chờ không thử cùng nhịp, và bên vừa nhả khóa (ghi
/// liền nhau) khó lấy lại trước bên đang chờ mãi. Bận quá [`STATE_LOCK_WAIT`] vẫn có thể xảy ra (đĩa chậm, ghi dồn
/// dập); khi đó `update` báo bận và không ghi.
fn retry_pause() -> std::time::Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    std::time::Duration::from_millis(2 + u64::from(nanos % 16))
}

/// Windows: như `held.lock` của bên dọn (đọc + ghi, chia sẻ 0, không đi theo reparse point); sharing violation → bận.
#[cfg(windows)]
fn open_state_lock(path: &Path) -> io::Result<Option<File>> {
    match open_lock(path, LockMode::Clean) {
        Ok(f) => Ok(Some(f)),
        Err(e) if is_sharing_violation(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Ngoài Windows (test Linux): khóa file độc quyền của hệ điều hành, để `update` vẫn tuần tự khi chạy test ở đó.
#[cfg(not(windows))]
fn open_state_lock(path: &Path) -> io::Result<Option<File>> {
    let f = open_lock(path, LockMode::Clean)?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Ghi bền `state.json` vào thư mục gói `dir` (đã qua `prepare_dir`, đang cầm `state.lock`): file tạm, flush, đổi
/// tên đè, flush thư mục.
fn write_state(id: &str, dir: &Path, state: &PackageState) -> Result<(), ModelError> {
    let fail = state_error(id);
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| ModelError::Other(format!("state.json: {e}")))?;
    let tmp = dir.join(TEMP_FILE);
    // File tạm còn sót (hay liên kết ai đó đặt sẵn): xóa trước, rồi tạo mới hẳn.
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(e)),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(&fail)?;
    f.write_all(&bytes).map_err(&fail)?;
    f.sync_all().map_err(&fail)?;
    drop(f);
    fs::rename(&tmp, dir.join(STATE_FILE)).map_err(&fail)?;
    sync_dir(dir)
}

fn is_sharing_violation(e: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    cfg!(windows) && e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Nhận lại gói đang áp/đã áp (ADR 0016 mục 5): câu cố định cho agent và CLI, chỉ kèm mã gói. Không mở, không áp bản
/// vừa nhận và không ghi đè `state.json` (giữ `apply` và `opened` cũ).
pub fn already_applied(id: &str) -> String {
    format!("Gói {id} đang được áp hoặc đã áp trên máy này; không mở bản vừa nhận.")
}

/// Nhận qua mạng gói mà máy này đã áp (hay đang áp) gói cùng mã từ ổ rời (P6-3 (a2)): câu cố định, chỉ kèm mã gói.
pub fn applied_from_drive(id: &str) -> String {
    format!("Máy này đã áp gói {id} từ ổ rời; không nhận lại gói này qua mạng.")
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

    /// Nhật ký lỗi ghi `state.json` chỉ mang mã OS: đọc được từ câu của `state_error` và từ `Io`; bận hay lỗi khác
    /// thì không có mã (không đoán). Khóa định dạng: `os_code` tách mã từ câu, nên đổi câu của `state_error` mà làm
    /// mất mã thì test này hỏng (Lead-P6).
    #[test]
    fn os_code_reads_the_code_without_the_message() {
        for n in [5, 32, 112, 1450] {
            let e = state_error("goi-1")(io::Error::from_raw_os_error(n));
            assert_eq!(os_code(&e), Some(n), "{e}");
            assert_eq!(
                e.to_string(),
                format!("Không ghi được trạng thái gói goi-1 trên máy này (mã lỗi {n}).")
            );
        }
        assert_eq!(
            os_code(&ModelError::Io(io::Error::from_raw_os_error(32))),
            Some(32)
        );
        assert_eq!(os_code(&ModelError::Other(state_busy("goi-1"))), None);
        assert_eq!(os_code(&state_dir_linked("goi-1")), None);
        let e = state_error("goi-1")(io::Error::other("không có mã"));
        assert_eq!(os_code(&e), None, "{e}");
    }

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
        fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError> {
            crate::plain_data_root(data_dir)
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
            removed_unix: None,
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
    /// Hai luồng cùng `update` một mã (đọc–sửa–ghi, mỗi luồng cộng 1 vào `received_unix` 100 lần): không mất lần ghi
    /// nào. Song song đó `set_apply` và `set_opened` đua nhau trên mã khác: trường của mỗi bên còn nguyên.
    ///
    /// Bận (chờ quá `STATE_LOCK_WAIT`, gặp trên runner CI đĩa chậm) là kết quả hợp lệ của hợp đồng nếu `f` không chạy
    /// và không có gì được ghi: lần đó được thử lại (đếm số lần bận), và tổng vẫn phải đúng 200 — bận mà vẫn ghi, hay
    /// ghi mà không khóa, đều làm lệch tổng. Lỗi khác bận → test đỏ.
    #[test]
    fn concurrent_updates_lose_no_write() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let ops = Ops::default();
        store.write("goi-1", &state(0), &ops).unwrap();
        store.write("goi-2", &state(0), &ops).unwrap();
        let opened = Opened {
            manifest_blake3: "a".repeat(64),
            index_blake3: "b".repeat(64),
            source_hostname: "MAY-CU".into(),
            created_unix: 7,
            presync: false,
        };
        let busy = std::sync::atomic::AtomicUsize::new(0);
        let is_busy = |e: &ModelError, id: &str| {
            e.to_string() == ModelError::Other(state_busy(id)).to_string()
        };
        // Thử lại `op` tới khi không bận; trả kết quả, đếm số lần bận. Có trần (cả test: ≤ `MAX_BUSY` lần bận và
        // ≤ `MAX_TIME`): khóa không bao giờ được nhả → test đỏ với câu rõ, không treo CI.
        const MAX_BUSY: usize = 50;
        const MAX_TIME: std::time::Duration = std::time::Duration::from_secs(60);
        let started = std::time::Instant::now();
        let until_not_busy = |id: &str, op: &mut dyn FnMut() -> Result<bool, ModelError>| loop {
            match op() {
                Err(e) if is_busy(&e, id) => {
                    let n = busy.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    assert!(
                        n <= MAX_BUSY && started.elapsed() <= MAX_TIME,
                        "state.lock bận {n} lần trong {:?} (trần {MAX_BUSY} lần, {MAX_TIME:?}): khóa có thể không \
                         bao giờ được nhả",
                        started.elapsed()
                    );
                }
                r => return r.unwrap(),
            }
        };
        std::thread::scope(|sc| {
            for _ in 0..2 {
                sc.spawn(|| {
                    for _ in 0..100 {
                        until_not_busy("goi-1", &mut || {
                            let mut called = false;
                            let r = store.update("goi-1", &ops, |load| {
                                called = true;
                                let Load::Found(mut s) = load else {
                                    panic!("phải có state.json")
                                };
                                s.received_unix += 1;
                                Ok::<_, ModelError>(Some(s))
                            });
                            if let Err(e) = &r {
                                assert!(
                                    !(is_busy(e, "goi-1") && called),
                                    "bận thì không được gọi f"
                                );
                            }
                            r.map(|w| w.is_some())
                        });
                    }
                });
            }
            sc.spawn(|| {
                for i in 0..50 {
                    let a = if i % 2 == 0 {
                        Apply::Applying
                    } else {
                        Apply::None
                    };
                    assert!(until_not_busy("goi-2", &mut || store.set_apply("goi-2", a, &ops)));
                }
                assert!(until_not_busy("goi-2", &mut || store.set_apply(
                    "goi-2",
                    Apply::Applied,
                    &ops
                )));
            });
            sc.spawn(|| {
                for i in 0..50 {
                    let o = (i % 2 == 0).then(|| opened.clone());
                    assert!(until_not_busy("goi-2", &mut || store.set_opened(
                        "goi-2",
                        o.clone(),
                        &ops
                    )));
                }
                assert!(until_not_busy("goi-2", &mut || store.set_opened(
                    "goi-2",
                    Some(opened.clone()),
                    &ops
                )));
            });
        });
        assert_eq!(store.read("goi-1").found().unwrap().received_unix, 200);
        let s2 = store.read("goi-2").found().unwrap();
        assert_eq!((s2.apply, s2.opened), (Apply::Applied, Some(opened)));
        // Số lần bận chỉ để đọc khi test đỏ; không có ngưỡng (phụ thuộc tốc độ đĩa).
        eprintln!("bận {} lần", busy.into_inner());
    }

    /// `state.lock` đang bị giữ: `update` chờ tới `STATE_LOCK_WAIT` rồi báo bận, không gọi `f`, không ghi. Nhả thì ghi
    /// được. `set_apply`/`set_opened` trên gói chưa có `state.json` không tạo thư mục.
    #[test]
    fn busy_state_lock_reports_busy_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let ops = Ops::default();
        store.write("goi-1", &state(5), &ops).unwrap();
        let lock_path = tmp
            .path()
            .join("packages")
            .join("goi-1")
            .join(STATE_LOCK_FILE);
        let held = open_state_lock(&lock_path).unwrap().expect("khóa rảnh");
        let started = std::time::Instant::now();
        let err = store
            .update("goi-1", &ops, |_| -> Result<_, ModelError> {
                panic!("không được gọi f khi chưa có khóa")
            })
            .unwrap_err();
        assert!(started.elapsed() >= STATE_LOCK_WAIT);
        assert_eq!(
            err.to_string(),
            ModelError::Other(state_busy("goi-1")).to_string()
        );
        let err = store.set_apply("goi-1", Apply::Applying, &ops).unwrap_err();
        assert!(
            err.to_string().contains("đang được chương trình khác ghi"),
            "{err}"
        );
        assert_eq!(store.read("goi-1"), Load::Found(state(5)));
        drop(held);
        assert!(store.set_apply("goi-1", Apply::Applying, &ops).unwrap());
        assert!(!store.set_apply("khac", Apply::Applying, &ops).unwrap());
        assert!(!store.set_opened("khac", None, &ops).unwrap());
        assert!(!tmp.path().join("packages").join("khac").exists());
    }

    /// `state.lock` và `held.lock` là hai khóa riêng: giữ một không chặn lấy khóa kia (thứ tự khóa: `held.lock` rồi
    /// mới `state.lock`, ví dụ `remove_received` ghi dấu dọn khi đang cầm khóa dọn).
    #[test]
    fn state_lock_and_held_lock_are_independent() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let ops = Ops::default();
        store.write("goi-1", &state(5), &ops).unwrap();
        let lock_path = tmp
            .path()
            .join("packages")
            .join("goi-1")
            .join(STATE_LOCK_FILE);
        let held_state = open_state_lock(&lock_path).unwrap().expect("khóa rảnh");
        let clean = store.lock("goi-1", LockMode::Clean).unwrap();
        assert!(clean.is_some(), "state.lock không chặn held.lock");
        drop(held_state);
        assert!(
            store.set_apply("goi-1", Apply::Applied, &ops).unwrap(),
            "held.lock không chặn update"
        );
    }

    /// Gói thành đang áp trong lúc nhận lại (sau lần đọc của bên nhận, trước lần ghi): `record_received` kiểm lại dưới
    /// `state.lock`, từ chối, không ghi đè `apply`, không xóa thư mục gói (bên áp đang dùng nó). Nhận lại gói chưa áp:
    /// giữ `apply` đang có (`rolled_back`), không theo `state.apply` bên gọi đưa vào.
    #[test]
    fn record_received_rechecks_apply_under_the_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let ops = Ops::default();
        let dir = tmp.path().join("incoming").join("goi-1");
        fs::create_dir_all(&dir).unwrap();
        let mut incoming = state(9);
        incoming.base = Some("nen-1".into());
        store
            .write(
                "goi-1",
                &PackageState {
                    apply: Apply::RolledBack,
                    ..state(1)
                },
                &ops,
            )
            .unwrap();
        store
            .record_received("goi-1", &incoming, &dir, &ops, ())
            .unwrap();
        let s = store.read("goi-1").found().unwrap();
        assert_eq!((s.received_unix, s.apply), (9, Apply::RolledBack));
        for apply in [Apply::Applying, Apply::Applied] {
            assert!(store.set_apply("goi-1", apply, &ops).unwrap());
            let err = store
                .record_received(
                    "goi-1",
                    &PackageState {
                        received_unix: 10,
                        ..incoming.clone()
                    },
                    &dir,
                    &ops,
                    (),
                )
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                ModelError::Other(already_applied("goi-1")).to_string()
            );
            let s = store.read("goi-1").found().unwrap();
            assert_eq!((s.received_unix, s.apply), (9, apply));
            assert!(dir.is_dir(), "không xóa thư mục gói đang áp");
        }
        // `state.lock` bận (bên áp đang ghi): chưa kiểm được trạng thái → báo bận, giữ thư mục gói tăng dần.
        assert!(store.set_apply("goi-1", Apply::RolledBack, &ops).unwrap());
        let lock_path = tmp
            .path()
            .join("packages")
            .join("goi-1")
            .join(STATE_LOCK_FILE);
        let held = open_state_lock(&lock_path).unwrap().expect("khóa rảnh");
        let err = store
            .record_received("goi-1", &incoming, &dir, &ops, ())
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            ModelError::Other(state_busy("goi-1")).to_string()
        );
        assert!(dir.is_dir(), "không xóa khi chưa kiểm được trạng thái");
        drop(held);
    }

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

/// Khóa đọc–ghi `held.lock` và dọn gói (ADR 0016 mục 5): hai handle trong cùng tiến trình, chế độ chia sẻ của Windows
/// áp theo handle như giữa hai tiến trình.
#[cfg(all(test, windows))]
mod lock_tests {
    use super::*;
    use crate::Meta;

    struct NoAcl;

    impl FsOps for NoAcl {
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
        fn protect_dir(&self, _: &Path) -> Result<(), ModelError> {
            Ok(())
        }
        fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError> {
            crate::plain_data_root(data_dir)
        }
    }

    const P: &str = "goi-nen";

    fn state(base: Option<&str>, apply: Apply) -> PackageState {
        PackageState {
            via: Via::Network,
            received_unix: 1,
            encrypted: true,
            base: base.map(str::to_owned),
            apply,
            opened: None,
            removed_unix: None,
        }
    }

    /// Kho có gói nền `P` (`state.json`, thư mục gói `incoming\P` có manifest + index + một khối).
    fn lab() -> (tempfile::TempDir, ReceivedStore, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        store.write(P, &state(None, Apply::None), &NoAcl).unwrap();
        let pkg = tmp.path().join("incoming").join(P);
        fs::create_dir_all(pkg.join("chunks")).unwrap();
        for f in [tos_package::MANIFEST, tos_package::INDEX, r"chunks\0"] {
            fs::write(pkg.join(f), b"x").unwrap();
        }
        (tmp, store, pkg)
    }

    fn lock_path(tmp: &tempfile::TempDir) -> PathBuf {
        tmp.path().join(PACKAGES_DIR).join(P).join(LOCK_FILE)
    }

    /// Ca 1: hai bên dùng cùng lúc đều được, kể cả khi cùng tạo `held.lock` lúc file chưa có (chỉ xin quyền đọc).
    #[test]
    fn two_users_share_even_when_creating_the_file() {
        let (tmp, store, _) = lab();
        let store = std::sync::Arc::new(store);
        for _ in 0..20 {
            let _ = fs::remove_file(lock_path(&tmp));
            let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
            let both: Vec<_> = (0..2)
                .map(|_| {
                    let (store, gate) = (store.clone(), gate.clone());
                    std::thread::spawn(move || {
                        gate.wait();
                        store.lock(P, LockMode::Use).unwrap().is_some()
                    })
                })
                .collect();
            for t in both {
                assert!(t.join().unwrap(), "bên dùng bị chặn");
            }
        }
        let a = store.lock(P, LockMode::Use).unwrap();
        let b = store.lock(P, LockMode::Use).unwrap();
        assert!(a.is_some() && b.is_some());
    }

    /// Ca 2 và 3: bên dùng chặn bên dọn; bên dọn chặn bên dùng và bên dọn khác. Nhả thì mở lại được; `held.lock` còn
    /// lại, rỗng.
    #[test]
    fn user_blocks_cleaner_and_cleaner_blocks_user() {
        let (tmp, store, pkg) = lab();
        let user = store.lock(P, LockMode::Use).unwrap().expect("bên dùng");
        assert!(store.lock(P, LockMode::Clean).unwrap().is_none());
        assert_eq!(
            store.remove_received(P, &pkg, &NoAcl),
            Removal::Kept(Kept::InUse)
        );
        assert!(pkg.join(tos_package::MANIFEST).is_file(), "còn nguyên");
        assert_eq!(store.read(P).found().unwrap().removed_unix, None);
        drop(user);

        let cleaner = store.lock(P, LockMode::Clean).unwrap().expect("bên dọn");
        assert!(store.lock(P, LockMode::Use).unwrap().is_none());
        assert!(store.lock(P, LockMode::Clean).unwrap().is_none());
        drop(cleaner);
        assert!(store.lock(P, LockMode::Use).unwrap().is_some());
        assert_eq!(fs::metadata(lock_path(&tmp)).unwrap().len(), 0);
    }

    /// Dọn: còn gói tăng dần chưa áp dùng P → giữ; không còn → ghi dấu, xóa thư mục, P không làm nền được nữa. Xóa dở
    /// (một file đang mở không chia sẻ) → dấu và thiếu manifest, lần sau xóa tiếp.
    /// Hai gói tăng dần Q, R cùng nền P (ADR 0016 mục 5, sửa 2026-12-12): P được giữ khi còn gói tăng dần có thể áp; khi
    /// cả hai chỉ đang `applying` (đua nhau, một bên sẽ trả về cũ) thì không bên nào được coi là hết đường (Codex), nên
    /// `open`/`prune` P vẫn bị chặn. Chỉ khi một gói đã dùng hẳn P (`applied`/`rolled_back`) thì gói kia mới hết đường.
    #[test]
    fn base_kept_while_a_racing_incremental_may_still_apply() {
        let (_tmp, store, _pkg) = lab();
        let put = |id: &str, a: Apply| store.write(id, &state(Some(P), a), &NoAcl).unwrap();
        put("q", Apply::Applying);
        put("r", Apply::Applying);
        assert!(store.base_of_unapplied(P));
        assert_eq!(store.open_refusal(P), Some(NoOpen::InUseAsBase));
        assert_eq!(store.prune_refusal(P), Some(NoPrune::InUseAsBase));
        assert!(store.consumed_as_base(P));
        put("r", Apply::None);
        assert!(store.base_of_unapplied(P), "Q đang áp");
        put("q", Apply::Applied);
        assert!(!store.base_of_unapplied(P), "R không bao giờ áp được nữa");
        assert!(store.consumed_as_base_by_other(P, Some("r")));
        put("q", Apply::RolledBack);
        assert!(store.base_of_unapplied(P), "Q đã hoàn tác áp lại được");
        assert!(
            !store.consumed_as_base_by_other(P, Some("q")),
            "không tự chặn mình"
        );
        assert!(
            store.consumed_as_base_by_other(P, Some("r")),
            "hoàn tác cũng chặn gói khác"
        );
    }

    #[test]
    fn removal_marks_then_deletes_and_resumes() {
        let (_tmp, store, pkg) = lab();
        store
            .write("tang-1", &state(Some(P), Apply::Applying), &NoAcl)
            .unwrap();
        assert_eq!(
            store.remove_received(P, &pkg, &NoAcl),
            Removal::Kept(Kept::BaseOfUnapplied)
        );
        assert!(pkg.join(tos_package::MANIFEST).is_file());
        store.set_apply("tang-1", Apply::Applied, &NoAcl).unwrap();

        let busy = {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(pkg.join(r"chunks\0"))
                .unwrap()
        };
        assert!(matches!(
            store.remove_received(P, &pkg, &NoAcl),
            Removal::Partial(_)
        ));
        let s = store.read(P).found().unwrap();
        assert!(s.removed_unix.is_some(), "dấu đã dọn ghi trước khi xóa");
        assert_eq!(s.base_refusal(), Some(NotBase::Unreadable));
        assert!(
            !pkg.join(tos_package::MANIFEST).exists(),
            "manifest xóa trước"
        );
        assert!(pkg.exists());
        drop(busy);
        assert_eq!(store.remove_received(P, &pkg, &NoAcl), Removal::Removed);
        assert!(!pkg.exists());
        // Gói tăng dần đã dọn rồi hoàn tác: không còn thư mục để áp lại, không giữ gói nền của nó.
        let mut t = state(Some("nen-2"), Apply::RolledBack);
        store.write("tang-2", &t, &NoAcl).unwrap();
        assert!(store.base_of_unapplied("nen-2"));
        t.removed_unix = Some(1);
        store.write("tang-2", &t, &NoAcl).unwrap();
        assert!(!store.base_of_unapplied("nen-2"));
        // Không có `state.json` (chưa có thư mục trạng thái: không khóa được; có thư mục mà thiếu file) → giữ lại.
        let other = pkg.with_file_name("la");
        fs::create_dir_all(&other).unwrap();
        assert!(matches!(
            store.remove_received("la", &other, &NoAcl),
            Removal::Kept(Kept::Error(_))
        ));
        fs::create_dir_all(_tmp.path().join(PACKAGES_DIR).join("la")).unwrap();
        assert_eq!(
            store.remove_received("la", &other, &NoAcl),
            Removal::Kept(Kept::NoState)
        );
        assert!(other.exists());
    }

    /// `held.lock` là liên kết tượng trưng (reparse point): không đi theo, bên dùng không lấy được khóa, bên dọn không
    /// xóa. Tạo symlink cần quyền (Developer Mode hay admin); không có thì bỏ qua ca này và in lý do.
    #[test]
    fn linked_lock_file_is_refused() {
        let (tmp, store, pkg) = lab();
        let target = tmp.path().join("dich.txt");
        fs::write(&target, b"").unwrap();
        if let Err(e) = std::os::windows::fs::symlink_file(&target, lock_path(&tmp)) {
            eprintln!("bỏ qua: không tạo được symlink ({e})");
            return;
        }
        assert!(store.lock(P, LockMode::Use).is_err());
        assert!(store.lock(P, LockMode::Clean).is_err());
        assert!(matches!(
            store.remove_received(P, &pkg, &NoAcl),
            Removal::Kept(Kept::Error(_))
        ));
        assert!(pkg.join(tos_package::MANIFEST).is_file());
    }

    /// Thư mục trạng thái của gói là liên kết (junction): bên dùng không lấy được khóa, bên dọn không xóa.
    #[test]
    fn linked_state_dir_is_refused() {
        let (tmp, store, pkg) = lab();
        let real = tmp.path().join(PACKAGES_DIR).join(P);
        let moved = tmp.path().join("noi-khac");
        fs::rename(&real, &moved).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&real)
            .arg(&moved)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J");
        assert!(store.lock(P, LockMode::Use).is_err());
        assert!(matches!(
            store.remove_received(P, &pkg, &NoAcl),
            Removal::Kept(Kept::Error(_))
        ));
        assert!(pkg.join(tos_package::MANIFEST).is_file());
    }
}

/// P6-3 (a2), phương án A: mục `via = drive` cho gói áp từ ổ rời, trùng mã giữa hai đường, kiểm đối xứng.
#[cfg(test)]
mod drive_tests {
    use super::*;

    struct NoAcl;
    impl FsOps for NoAcl {
        fn copy_full(&self, _: &Path, _: &Path) -> Result<(), ModelError> {
            unreachable!()
        }
        fn read_meta(&self, _: &Path) -> Result<crate::Meta, ModelError> {
            unreachable!()
        }
        fn write_meta(&self, _: &Path, _: Option<&str>, _: u32) -> Result<(), ModelError> {
            unreachable!()
        }
        fn rename_no_replace(&self, _: &Path, _: &Path) -> Result<(), ModelError> {
            unreachable!()
        }
        fn protect_dir(&self, _: &Path) -> Result<(), ModelError> {
            Ok(())
        }
        fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError> {
            crate::plain_data_root(data_dir)
        }
    }

    fn net(base: Option<&str>, apply: Apply) -> PackageState {
        PackageState {
            via: Via::Network,
            received_unix: 1,
            encrypted: true,
            base: base.map(str::to_owned),
            apply,
            opened: None,
            removed_unix: None,
        }
    }

    fn drive(base: Option<&str>, apply: Apply) -> PackageState {
        PackageState {
            via: Via::Drive,
            ..net(base, apply)
        }
    }

    fn corrupt(tmp: &tempfile::TempDir, id: &str) {
        let dir = tmp.path().join(PACKAGES_DIR).join(id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(STATE_FILE), b"{").unwrap();
    }

    /// Tạo mục khi chưa có, giữ mọi trường của mục có sẵn (chỉ đổi `apply`), trả về đúng giá trị cũ khi từ chối.
    #[test]
    fn drive_entry_is_created_kept_and_undone() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let before = store
            .begin_drive_apply("tang-1", Some("NEN-1"), false, &NoAcl)
            .unwrap();
        assert_eq!(before, None, "vừa tạo");
        let s = store.read("tang-1").found().unwrap();
        assert_eq!(
            (
                s.via,
                s.apply,
                s.base.as_deref(),
                s.encrypted,
                s.opened,
                s.removed_unix
            ),
            (
                Via::Drive,
                Apply::Applying,
                Some("nen-1"),
                false,
                None,
                None
            )
        );
        // Từ chối trước khi đụng máy: mục vừa tạo biến mất, như chưa từng áp.
        store.undo_drive_apply("tang-1", before, &NoAcl).unwrap();
        assert_eq!(store.read("tang-1"), Load::Missing);

        // Mục có sẵn (đã áp lần trước): giữ mọi trường, chỉ đổi `apply`; trả về đúng `applied`.
        let old = PackageState {
            received_unix: 7,
            ..drive(Some("nen-1"), Apply::Applied)
        };
        store.write("tang-1", &old, &NoAcl).unwrap();
        let before = store
            .begin_drive_apply("tang-1", Some("khac"), true, &NoAcl)
            .unwrap();
        assert_eq!(before, Some(Apply::Applied));
        assert_eq!(
            store.read("tang-1").found().unwrap(),
            PackageState {
                apply: Apply::Applying,
                ..old.clone()
            }
        );
        store.undo_drive_apply("tang-1", before, &NoAcl).unwrap();
        assert_eq!(store.read("tang-1").found().unwrap(), old);

        // Mục vừa tạo mà bên khác đã đổi (không còn `applying`): giữ nguyên.
        store
            .write("goi-2", &drive(None, Apply::Applied), &NoAcl)
            .unwrap();
        store.undo_drive_apply("goi-2", None, &NoAcl).unwrap();
        assert_eq!(store.read("goi-2").found().unwrap().apply, Apply::Applied);
    }

    /// Trùng mã giữa hai đường: ổ rời gặp mục mạng (hay hỏng) → từ chối, không ghi; mạng gặp mục ổ rời → từ chối ở
    /// `open` và (dự phòng) ở `record_received`, bỏ gói tăng dần vừa nhận, giữ nguyên mục ổ rời.
    #[test]
    fn same_id_on_both_paths_is_refused_both_ways() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let n = net(None, Apply::None);
        store.write("goi-mang", &n, &NoAcl).unwrap();
        assert!(matches!(
            store.begin_drive_apply("GOI-MANG", None, true, &NoAcl),
            Err(DriveError::Refused(NoDrive::Network))
        ));
        assert_eq!(store.read("goi-mang").found().unwrap(), n);
        corrupt(&tmp, "goi-hong");
        assert!(matches!(
            store.begin_drive_apply("goi-hong", None, true, &NoAcl),
            Err(DriveError::Refused(NoDrive::Corrupt))
        ));
        assert_eq!(store.read("goi-hong"), Load::Corrupt);

        for apply in [
            Apply::None,
            Apply::Applying,
            Apply::Applied,
            Apply::RolledBack,
        ] {
            let d = drive(Some("nen-1"), apply);
            store.write("goi-o", &d, &NoAcl).unwrap();
            assert_eq!(
                store.open_refusal("goi-o"),
                Some(NoOpen::Applied),
                "{apply:?}"
            );
            assert_eq!(
                store.prune_refusal("goi-o"),
                Some(NoPrune::Applied),
                "{apply:?}"
            );
            let dir = tmp.path().join("incoming").join("goi-o");
            fs::create_dir_all(&dir).unwrap();
            let err = store
                .record_received("goi-o", &net(Some("nen-1"), Apply::None), &dir, &NoAcl, ())
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                ModelError::Other(applied_from_drive("goi-o")).to_string()
            );
            assert_eq!(store.read("goi-o").found().unwrap(), d, "giữ mục ổ rời");
            assert!(!dir.exists(), "bỏ gói tăng dần vừa nhận");
        }
    }

    /// Giữ dữ liệu `incoming`: chỉ gói giữ nhận qua mạng; lịch sử áp: mọi `via`.
    #[test]
    fn only_network_holders_keep_a_base_but_history_counts_every_via() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        store
            .write("nen-1", &net(None, Apply::None), &NoAcl)
            .unwrap();
        store
            .write("tang-o", &drive(Some("nen-1"), Apply::None), &NoAcl)
            .unwrap();
        assert!(
            !store.base_of_unapplied("nen-1"),
            "mục ổ rời không giữ gói nền"
        );
        assert_eq!(store.open_refusal("nen-1"), None);
        assert_eq!(store.prune_refusal("nen-1"), None);
        store
            .write("tang-m", &net(Some("nen-1"), Apply::None), &NoAcl)
            .unwrap();
        assert!(store.base_of_unapplied("nen-1"), "gói giữ nhận qua mạng");
        // T (ổ rời) đã áp trên P: R (mạng, chưa áp) hết đường, nên không giữ P nữa.
        store
            .write("tang-o", &drive(Some("nen-1"), Apply::Applied), &NoAcl)
            .unwrap();
        assert!(store.consumed_as_base_by_other("nen-1", Some("tang-m")));
        assert!(!store.base_of_unapplied("nen-1"));
        assert!(store.consumed_as_base("nen-1"));
    }

    /// Hai tiến trình đua thật (hai kho cùng thư mục, rào chắn, nhiều lượt): một bên áp gói tăng dần T (ổ rời) trên P,
    /// bên kia áp gói đầy đủ P (ổ rời); mỗi bên ghi `applying` của mình rồi mới kiểm đối xứng. Không lượt nào cả hai
    /// cùng đi tiếp.
    #[test]
    fn incremental_and_full_base_never_both_apply() {
        use std::sync::{Arc, Barrier};
        let tmp = tempfile::tempdir().unwrap();
        let mut seen = [0usize; 4];
        for _ in 0..40 {
            let _ = fs::remove_dir_all(tmp.path().join(PACKAGES_DIR));
            let gate = Arc::new(Barrier::new(2));
            let side = |id: &'static str, base: Option<&'static str>| {
                let (gate, store) = (gate.clone(), ReceivedStore::new(tmp.path()));
                std::thread::spawn(move || {
                    gate.wait();
                    store.begin_drive_apply(id, base, false, &NoAcl).unwrap();
                    store.apply_refusal(id, base, None).is_none()
                })
            };
            let (t, p) = (side("tang-1", Some("nen-1")), side("nen-1", None));
            let (t, p) = (t.join().unwrap(), p.join().unwrap());
            assert!(!(t && p), "cả hai cùng áp");
            seen[usize::from(t) * 2 + usize::from(p)] += 1;
        }
        assert_eq!(seen[3], 0, "{seen:?}");
    }

    /// Kiểm đối xứng: gói tăng dần trên gói nền đã áp (theo `state.json` hay marker journal), gói đầy đủ đã làm nền.
    #[test]
    fn apply_refusal_is_symmetric() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReceivedStore::new(tmp.path());
        let t = Some("nen-1");
        // P chưa có `state.json`: marker journal (đọc trước khi mở journal) quyết định.
        assert_eq!(store.apply_refusal("tang-1", t, None), None);
        assert_eq!(store.apply_refusal("tang-1", t, Some("tang-1")), None);
        assert_eq!(
            store.apply_refusal("tang-1", t, Some("NEN-1\r\n")),
            Some(NoApply::BaseApplied),
            "gói ổ rời áp trước (a2)"
        );
        // P có `state.json` (mạng hay ổ rời, như nhau): theo `apply`.
        for via in [Via::Network, Via::Drive] {
            for (apply, want) in [
                (Apply::None, None),
                (Apply::RolledBack, None),
                (Apply::Applying, Some(NoApply::BaseApplied)),
                (Apply::Applied, Some(NoApply::BaseApplied)),
            ] {
                let s = PackageState {
                    via,
                    ..net(None, apply)
                };
                store.write("nen-1", &s, &NoAcl).unwrap();
                assert_eq!(
                    store.apply_refusal("tang-1", t, Some("nen-1")),
                    want,
                    "{via:?} {apply:?}"
                );
            }
        }
        corrupt(&tmp, "nen-1");
        assert_eq!(
            store.apply_refusal("tang-1", t, None),
            Some(NoApply::BaseApplied),
            "hỏng"
        );
        store
            .write("nen-1", &net(None, Apply::None), &NoAcl)
            .unwrap();

        // Gói đầy đủ P: chưa ai dùng làm nền → được; T (chính nó, ổ rời) đang áp trên P → T không bị tự chặn, P bị.
        assert_eq!(store.apply_refusal("nen-1", None, None), None);
        store
            .write("tang-1", &drive(t, Apply::None), &NoAcl)
            .unwrap();
        assert_eq!(store.apply_refusal("nen-1", None, None), None, "T chưa áp");
        for apply in [Apply::Applying, Apply::Applied, Apply::RolledBack] {
            store.write("tang-1", &drive(t, apply), &NoAcl).unwrap();
            assert_eq!(store.apply_refusal("tang-1", t, None), None, "{apply:?}");
            assert_eq!(
                store.apply_refusal("NEN-1", None, None),
                Some(NoApply::ConsumedAsBase),
                "{apply:?}"
            );
            // R (gói tăng dần khác, mạng) trên cùng P.
            assert_eq!(
                store.apply_refusal("tang-2", t, None),
                Some(NoApply::BaseApplied),
                "{apply:?}"
            );
        }
    }
}
