//! Nối lõi với API Windows thật (`tos-win`): `FsOps`, `SleepBlocker`, thông tin máy đích.
//! Không có `unsafe` ở đây.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tos_model::{ItemData, ItemKind, ModelError, SettingItem, SettingKind, Sid};
use tos_win::nofollow::Open;
use tos_win::settings::guard::{self, AclVerdict, TreeCheck, program_tree_secure};
use tos_win::{access, backup, disk, locks, nofollow, privilege, profile, staging, system};

use crate::applier::{FsOps, Meta};
use crate::planner::{
    DestProbe, TargetMachine, TargetUser, UninstallName, protected_drives, same_account,
};
use crate::profile::{ProfileCreated, ProfileOps};
use crate::run::SleepBlocker;
use crate::streams::{DroppedStream, copy_exact, normalize_user_streams};

/// `FsOps` trên NTFS thật: BackupRead/BackupWrite, SDDL, thuộc tính, không đi theo reparse point.
/// Ghi file của user khác cần `privilege::enable_backup_restore()` trước.
pub struct WinFs;

impl FsOps for WinFs {
    fn copy_full(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
        // `to` là file giữ chỗ rỗng của journal, hoặc chưa có (hoàn tác đã xóa trước).
        Ok(backup::copy_file(from, to, true)?)
    }

    fn read_meta(&self, path: &Path) -> Result<Meta, ModelError> {
        Ok(Meta {
            sddl: Some(tos_win::walk::read_sddl(path)?),
            attributes: backup::attributes(path)?,
        })
    }

    fn write_meta(
        &self,
        path: &Path,
        sddl: Option<&str>,
        attributes: u32,
    ) -> Result<(), ModelError> {
        // Thuộc tính trước: chủ sở hữu luôn đổi được DACL, còn DACL mới có thể không cho ta
        // ghi thuộc tính nữa (khi không có SeRestore).
        backup::set_attributes(path, attributes)?;
        if let Some(s) = sddl {
            backup::set_sddl(path, s)?;
        }
        Ok(())
    }

    /// Mở từng cấp theo handle (R-P1-14), rồi flush thư mục để tên mới còn sau mất điện.
    fn rename_no_replace(&self, from: &Path, to: &Path) -> Result<(), ModelError> {
        let (root, from_rel) = nofollow::split_volume(from)?;
        let (to_root, to_rel) = nofollow::split_volume(to)?;
        if root != to_root {
            return Err(ModelError::Other(format!(
                "đổi tên khác ổ: {} → {}",
                from.display(),
                to.display()
            )));
        }
        nofollow::rename_no_replace_beneath(&root, &from_rel, &to_rel)?;
        match to.parent() {
            Some(dir) => sync_dir(dir),
            None => Ok(()),
        }
    }

    fn protect_dir(&self, dir: &Path) -> Result<(), ModelError> {
        if privilege::is_elevated()? {
            return Ok(backup::protect_dir(dir, backup::ADMIN_ONLY_DIR_SDDL)?);
        }
        // Không chạy admin: chỉ gặp trong test (tos-cli thật đòi admin ở `main`, agent chạy
        // SYSTEM). Đặt `O:BA` sẽ bị Windows từ chối, còn bỏ user này khỏi DACL thì tự khóa mình
        // ngoài thư mục. Nên vẫn khóa (chặn user khác), giữ thêm quyền cho chính user này.
        let me = tos_win::profile::current_user_sid()?;
        tracing::warn!(
            dir = %dir.display(),
            "journal: not elevated, journal directory also grants the current user"
        );
        Ok(backup::protect_dir(
            dir,
            &format!("O:{me}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})"),
        )?)
    }

    fn open_data_root(&self, data_dir: &Path) -> Result<(), ModelError> {
        Ok(tos_win::data_root::open_data_root(data_dir)?)
    }
}

/// `SetThreadExecutionState`: bật và tắt trên cùng một luồng (`AwakeGuard` lo việc này).
pub struct WinSleep;

impl SleepBlocker for WinSleep {
    fn block(&self) -> Result<(), ModelError> {
        Ok(system::set_keep_awake(true)?)
    }

    fn release(&self) {
        if let Err(e) = system::set_keep_awake(false) {
            tracing::warn!(error = %e, "release keep-awake");
        }
    }
}

/// Flush mục thư mục (file vừa tạo/đổi tên) xuống đĩa.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), ModelError> {
    Ok(backup::sync_dir(dir)?)
}

/// Thu thập máy này làm máy đích: user có hồ sơ (ProfileList), cộng các tài khoản trong
/// `accounts` (tên user đích người dùng chọn) chưa đăng nhập lần nào (`profile_dir = None`),
/// chỗ trống từng ổ, thư mục chuẩn, ổ cần bảo vệ. `journal_dir`: nơi đặt journal (lấy chữ ổ).
pub fn detect_target(accounts: &[&str], journal_dir: &Path) -> Result<TargetMachine, ModelError> {
    let mut users: Vec<TargetUser> = profile::list_profiles()?
        .into_iter()
        .map(|p| TargetUser {
            account: p.user.account,
            sid: p.user.sid,
            profile_dir: Some(p.user.profile_dir),
        })
        .collect();
    for name in accounts {
        if users.iter().any(|u| same_account(&u.account, name)) {
            continue;
        }
        // Không có tài khoản thì để planner báo "máy mới chưa có tài khoản ...".
        if let Ok((sid, account)) = profile::lookup_account_name(name)
            && !users.iter().any(|u| u.sid == sid)
        {
            users.push(TargetUser {
                profile_dir: WinProfiles.find(&sid)?,
                account,
                sid,
            });
        }
    }
    let vols = disk::volumes()?;
    let mut free_bytes: BTreeMap<char, u64> = vols.iter().map(|v| (v.letter, v.free)).collect();
    let profiles_dir = profile::profiles_directory()?;
    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
    let journal_drive = journal_dir
        .to_str()
        .and_then(|s| {
            let s = s.strip_prefix(r"\\?\").unwrap_or(s);
            s.chars()
                .next()
                .filter(|c| c.is_ascii_alphabetic() && s[1..].starts_with(':'))
        })
        .map(|c| c.to_ascii_uppercase())
        .ok_or_else(|| {
            ModelError::Other(format!(
                "thư mục journal {} phải nằm trên ổ cục bộ có chữ ổ",
                journal_dir.display()
            ))
        })?;
    // Ổ journal và ổ hồ sơ luôn có số chỗ trống (kể cả khi gắn kiểu thư mục, không có trong
    // `volumes()`): planner cộng bản sao lưu và hồ sơ mới vào hai ổ này.
    for dir in [journal_dir, profiles_dir.as_path()] {
        if let Ok(letter) = disk::volume_of(dir)
            && !free_bytes.contains_key(&letter)
        {
            free_bytes.insert(letter, disk::free_bytes_of(dir)?);
        }
    }
    // OneDrive (b): chỉ dò user đích được chọn có hồ sơ (đọc hive tốn công); lỗi → cảnh báo.
    let onedrive_folders = users
        .iter()
        .filter(|u| u.profile_dir.is_some() && accounts.iter().any(|a| same_account(&u.account, a)))
        .map(|u| {
            let r = profile::known_folders_in_onedrive(&u.sid).map_err(|e| e.to_string());
            (u.sid.clone(), r)
        })
        .collect();
    Ok(TargetMachine {
        info: system::machine_info()?,
        is_admin: privilege::is_elevated()?,
        users,
        free_bytes,
        program_files: env("ProgramFiles", r"C:\Program Files"),
        program_files_x86: env("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        // Known folder, không đọc biến môi trường (CP-7).
        program_data: tos_win::data_root::program_data_dir()?
            .to_string_lossy()
            .into_owned(),
        protected_drives: protected_drives(vols.iter().map(|v| v.letter)),
        journal_drive,
        profiles_dir: profiles_dir.to_string_lossy().into_owned(),
        onedrive_folders,
        setting_space: BTreeMap::new(),
    })
}

/// Đọc file đích cho planner (ADR 0009 mục 1): kích thước theo handle không đi qua liên kết
/// (R-P1-14), tiến trình đang giữ file bằng Restart Manager.
pub struct WinProbe;

impl DestProbe for WinProbe {
    fn size(&self, path: &Path) -> Result<Option<u64>, String> {
        let (root, rel) = nofollow::split_volume(path).map_err(|e| e.to_string())?;
        match nofollow::stat_beneath(&root, &rel).map_err(|e| e.to_string())? {
            None => Ok(None),
            Some(nofollow::Stat::File(m)) => Ok(Some(m.len())),
            Some(_) => Err(format!("{} không phải file thường", path.display())),
        }
    }

    fn locked_by(&self, paths: &[PathBuf]) -> Result<Vec<String>, String> {
        locks::locked_by(paths).map_err(|e| e.to_string())
    }

    /// HKLM (nhánh gốc và WOW6432Node) và HKCU của từng user đích (hive chưa nạp: bản chép của
    /// `NTUSER.DAT`). Khóa không có `DisplayName` bỏ qua.
    fn uninstall_names(&self, users: &[TargetUser]) -> Result<Vec<UninstallName>, String> {
        use tos_win::apps::{
            UNINSTALL, UNINSTALL_WOW, machine_subkeys_strict, user_uninstall_strict,
        };
        uninstall_names_from(
            machine_subkeys_strict(UNINSTALL),
            machine_subkeys_strict(UNINSTALL_WOW),
            users,
            |u, dir| {
                user_uninstall_strict(&tos_model::UserProfile {
                    sid: u.sid.clone(),
                    account: u.account.clone(),
                    profile_dir: dir.to_string(),
                    is_domain: false,
                })
            },
        )
    }

    fn exists(&self, path: &Path) -> Result<bool, String> {
        let (root, rel) = nofollow::split_volume(path).map_err(|e| e.to_string())?;
        Ok(nofollow::stat_beneath(&root, &rel)
            .map_err(|e| e.to_string())?
            .is_some())
    }

    /// Service: theo tên trong payload (applier tạo theo tên đó), `OpenServiceW` chỉ đọc. Task: `GetTask`
    /// chỉ đọc. Gốc Classes có `path`: mở không theo liên kết, máy hoặc hive của user đích (`user`);
    /// gốc không có `path` và loại khác: không chặn (ADR 0014 mục 2.3).
    fn component_exists(&self, item: &SettingItem, user: Option<&Sid>) -> Result<bool, String> {
        use serde::Deserialize as _;
        use tos_win::settings::{classes, service, task};
        let bad = |_| "mục cài đặt hỏng".to_string();
        match item.kind {
            SettingKind::Service => {
                let p = service::ServicePayload::deserialize(&item.payload).map_err(bad)?;
                service::Scm::exists(&service::Win32Scm, &p.name).map_err(|e| e.to_string())
            }
            SettingKind::ScheduledTask => {
                let p = task::TaskPayload::deserialize(&item.payload).map_err(bad)?;
                task::exists(&p.path).map_err(|e| e.to_string())
            }
            SettingKind::ClassRegistration => {
                let p = classes::ClassPayload::deserialize(&item.payload).map_err(bad)?;
                if !p.has_path() {
                    return Ok(false);
                }
                classes::root_exists(p.scope, p.view, &p.root, user).map_err(|e| e.to_string())
            }
            _ => Ok(false),
        }
    }

    fn runs_elevated(&self, item: &SettingItem) -> bool {
        guard::runs_elevated(item)
    }

    fn sddl_secure(&self, sddl: &str) -> bool {
        guard::sddl_secure(sddl)
    }

    fn service_dependencies(&self, item: &SettingItem) -> Result<Vec<String>, String> {
        use serde::Deserialize as _;
        use tos_win::settings::service;
        let p = service::ServicePayload::deserialize(&item.payload)
            .map_err(|_| "mục cài đặt hỏng".to_string())?;
        Ok(p.dependencies)
    }

    /// Nhóm (`+Nhóm`) không dò: `Err`, coi như thiếu (fail-closed).
    fn service_exists(&self, name: &str) -> Result<bool, String> {
        use tos_win::settings::service;
        if name.starts_with('+') {
            return Err("không dò nhóm dịch vụ".into());
        }
        service::Scm::exists(&service::Win32Scm, name).map_err(|e| e.to_string())
    }

    fn class_rank(&self, item: &SettingItem) -> Option<u8> {
        use serde::Deserialize as _;
        use tos_win::settings::classes::{ClassKind, ClassPayload};
        let p = ClassPayload::deserialize(&item.payload).ok()?;
        Some(match p.class {
            ClassKind::TypeLib => 0,
            ClassKind::Clsid => 1,
            ClassKind::ProgId => 2,
            ClassKind::FileExt => 3,
        })
    }
}

/// Gộp khóa Uninstall cho [`WinProbe::uninstall_names`] (ADR 0014 mục 7): HKLM nhánh gốc, WOW6432Node,
/// rồi HKCU của từng user đích **có hồ sơ** (`user(u, thư mục hồ sơ)`; user chưa có hồ sơ không có HKCU,
/// không phải lỗi). Lỗi đọc bất kỳ → `Err`. Khóa không có `DisplayName` (chuỗi) bỏ qua.
fn uninstall_names_from(
    machine: tos_win::Result<Vec<tos_win::apps::SubkeyValues>>,
    wow: tos_win::Result<Vec<tos_win::apps::SubkeyValues>>,
    users: &[TargetUser],
    user: impl Fn(&TargetUser, &str) -> tos_win::Result<Vec<tos_win::apps::SubkeyValues>>,
) -> Result<Vec<UninstallName>, String> {
    let err = |e: tos_win::WinError| e.to_string();
    let mut keys = machine.map_err(err)?;
    keys.extend(wow.map_err(err)?);
    for u in users {
        if let Some(dir) = &u.profile_dir {
            keys.extend(user(u, dir).map_err(err)?);
        }
    }
    let text = |k: &tos_win::apps::SubkeyValues, name: &str| {
        k.values.iter().find_map(|(n, v)| match v {
            tos_win::apps::RegData::Str(s) if n.eq_ignore_ascii_case(name) => Some(s.clone()),
            _ => None,
        })
    };
    Ok(keys
        .iter()
        .filter_map(|k| {
            Some(UninstallName {
                name: text(k, "DisplayName")?,
                publisher: text(k, "Publisher"),
            })
        })
        .collect())
}

/// Hồ sơ trên máy thật (ADR 0009 mục 4): ProfileList, `CreateProfile`, `DeleteProfileW`. Tạo và
/// xóa cần admin.
pub struct WinProfiles;

impl ProfileOps for WinProfiles {
    /// Lỗi đọc ProfileList → `Err` (không coi là "chưa có").
    fn find(&self, sid: &Sid) -> Result<Option<String>, ModelError> {
        match profile::profile_state(sid)? {
            None => Ok(None),
            Some(profile::ProfileEntry { path: Some(p) }) => Ok(Some(p)),
            Some(profile::ProfileEntry { path: None }) => Err(ModelError::Other(format!(
                "ProfileList có khóa của {} nhưng không ghi thư mục hồ sơ",
                sid.0
            ))),
        }
    }

    /// `name`: tên tài khoản, có thể kèm `MÁY\`; Windows đặt tên thư mục theo phần sau.
    fn create(&self, sid: &Sid, name: &str) -> Result<ProfileCreated, ModelError> {
        let name = name.rsplit('\\').next().unwrap_or(name);
        Ok(match profile::create_profile_ex(sid, name)? {
            profile::ProfileCreate::Created { path, dir_id } => {
                ProfileCreated::Created { path, dir_id }
            }
            profile::ProfileCreate::Existed { path } => ProfileCreated::Existed { path },
        })
    }

    fn delete(&self, sid: &Sid, path: &str, dir_id: &str) -> Result<(), ModelError> {
        Ok(profile::delete_profile(sid, path, dir_id)?)
    }
}

/// SID của user chạy tiến trình (test và cấu hình thử).
pub fn current_user() -> Result<(Sid, String), ModelError> {
    let sid = Sid(profile::current_user_sid()?);
    let dir = profile::profile_dir(&sid).unwrap_or_default();
    Ok((sid, dir))
}

/// Hàm kiểm ACL cây chương trình gốc của [`TreeCache`] (bản thật: `guard::program_tree_secure`).
type BaseTreeCheck = dyn Fn(&Path) -> tos_win::Result<AclVerdict>;

/// Khóa của [`TreeCache`]: đường dẫn **nguyên văn**, chỉ bỏ tiền tố `\\?\` và đổi `/` thành `\`.
/// Không đổi hoa thường (lead chính, PR C): `to_lowercase` theo Unicode khác bảng upcase của NTFS
/// (`\u{212A}app` ký hiệu Kelvin và `kapp` thành cùng chuỗi mà là hai thư mục), nên gộp có thể cho thư
/// mục ACL yếu dùng lại kết quả "đạt" của thư mục khác. Hai cách viết hoa thường của cùng thư mục thì
/// kiểm hai lần. `service::normalize_file_path` nay cũng giữ nguyên chữ (P6-3), nhưng còn đổi chuỗi hỏng
/// bằng `to_string_lossy`, nên khóa cache vẫn dùng hàm riêng này.
/// Đường dẫn không phải Unicode hợp lệ (UTF-16 có surrogate lẻ, tên hợp lệ trên NTFS) → `None`:
/// không cache, vì `to_string_lossy` sẽ đổi mọi surrogate lẻ thành `U+FFFD` và gộp hai thư mục.
fn tree_cache_key(dir: &Path) -> Option<String> {
    let s = dir.to_str()?.replace('/', "\\");
    Some(match s.strip_prefix(r"\\?\") {
        Some(rest) => rest.to_string(),
        None => s,
    })
}

/// Kết quả kiểm ACL cây chương trình theo thư mục cài, trong **một** bảng applier, tức một lần áp
/// (ADR 0014 mục 2.2a; Lead-P5 cho PR C): service, task và đăng ký lớp của cùng app chung một lần
/// kiểm. Mỗi lần gọi [`setting_appliers`] dựng cache mới, nên không dùng lại giữa các lần chạy, và
/// hoàn tác (bảng riêng, không kiểm ACL) không dùng chung với áp. Lần kiểm đầu tiên của một app
/// rơi vào mục tầng B đầu tiên của app, sau mọi `Directory`/`File` (thứ tự `Job.items`), tức sau
/// khi đã chép thư mục cài. Khóa: [`tree_cache_key`] của thư mục cài. Verdict (đạt hay
/// không) được nhớ; lỗi khi kiểm không nhớ (lần sau kiểm lại). Pha bật không dùng cache này: lõi
/// gọi kiểm mới ngay trước khi bật (ADR 0014 mục 2.10).
#[derive(Clone)]
struct TreeCache {
    verdicts: Arc<Mutex<HashMap<String, AclVerdict>>>,
    base: Arc<BaseTreeCheck>,
}

impl TreeCache {
    fn new(base: Arc<BaseTreeCheck>) -> Self {
        Self {
            verdicts: Arc::default(),
            base,
        }
    }

    /// Hàm kiểm tiêm vào một applier (`with_tree_check`); mọi bản dùng chung cache.
    fn check(&self) -> Box<TreeCheck> {
        let cache = self.clone();
        Box::new(move |dir| cache.verdict(dir))
    }

    fn verdict(&self, dir: &Path) -> tos_win::Result<AclVerdict> {
        let Some(key) = tree_cache_key(dir) else {
            return (self.base)(dir);
        };
        if let Some(v) = lock(&self.verdicts).get(&key) {
            return Ok(*v);
        }
        let v = (self.base)(dir)?;
        lock(&self.verdicts).insert(key, v);
        Ok(v)
    }
}

/// Applier cài đặt của máy thật (R-P2-9, ADR 0010/0012), dùng chung cho `tos-cli` và agent: áp
/// mục theo `can_apply`, hoàn tác theo `name()` (các tên khác nhau). Applier phiên user (font của
/// user, hình nền, máy in, ổ mạng, VPN, Credential, chứng chỉ) tự kiểm phiên đúng user đích
/// (`common::require_session_user`); nơi gọi vẫn không đưa mục `RunContext::User` cho chúng khi
/// không chạy trong phiên đó (R-P2-11).
///
/// Bốn applier tầng B (ADR 0014; PR C): service, task, đăng ký lớp dùng chung một [`TreeCache`]
/// mới của lần gọi này; lối tắt không kiểm ACL. Đăng ký lớp ghi mục user vào HKCU của phiên
/// (`ClassApplier::new`): mục user chỉ áp trong phiên user đích (GUI), hoàn tác qua phiên đó.
/// Nơi gọi định tuyến mục tầng B bằng [`crate::app_apply::route`] trước khi tra applier.
pub fn setting_appliers() -> Vec<Box<dyn tos_model::Applier>> {
    setting_appliers_with(Arc::new(program_tree_secure))
}

fn setting_appliers_with(base: Arc<BaseTreeCheck>) -> Vec<Box<dyn tos_model::Applier>> {
    use tos_win::settings::{
        certificate, classes, credential, drive, env, font, hosts, personalization, power, printer,
        proxy, regional, service, shortcut, task, vpn, wifi,
    };
    let tree = TreeCache::new(base);
    vec![
        Box::new(wifi::WifiApplier),
        Box::new(env::EnvApplier::new()),
        Box::new(regional::RegionalApplier::new()),
        Box::new(power::PowerApplier::new()),
        Box::new(hosts::HostsApplier::new()),
        Box::new(proxy::ProxyApplier::new()),
        Box::new(font::FontApplier::new()),
        Box::new(personalization::PersonalizationApplier::new()),
        Box::new(printer::PrinterApplier::new()),
        Box::new(drive::DriveApplier::new()),
        Box::new(vpn::VpnApplier::new()),
        Box::new(credential::CredentialApplier::new()),
        Box::new(certificate::CertificateApplier::new()),
        Box::new(service::ServiceApplier::with_tree_check(tree.check())),
        Box::new(task::TaskApplier::with_tree_check(tree.check())),
        Box::new(shortcut::ShortcutApplier::new()),
        Box::new(classes::ClassApplier::with_tree_check(tree.check())),
    ]
}

/// Applier thành phần ứng dụng tầng A của máy thật (P4-3, ADR 0013), tách khỏi
/// [`setting_appliers`]: `tos_win::regkey::RegistryApplier` áp `ItemKind::RegistryKey`. Chạy với
/// quyền admin (agent hoặc `tos-cli`), cả mục của user khi `crate::admin_applies_user_item` cho phép: applier tự ghi vào
/// hive của SID đích (`HKEY_USERS\<SID>`, hoặc `NTUSER.DAT` nạp tạm rồi gỡ), không qua phiên user, nên không có dòng
/// `session:` nào.
///
/// Nơi gọi: áp mục theo `can_apply` theo đúng thứ tự `Job::items` (planner giữ thứ tự manifest giữa
/// các mục registry; collector `regkey::collect_key_tree` xếp khóa cha trước khóa con); hoàn tác bằng `FileJournal::rollback` với danh sách applier có các applier này
/// (bước `JournalAction::RegistryKey` mang owner `tos_win::regkey::NAME`). Sao lưu/khôi phục khóa
/// đã có cần `privilege::enable_backup_restore()` trước.
pub fn app_appliers() -> Vec<Box<dyn tos_model::Applier>> {
    vec![Box::new(tos_win::regkey::RegistryApplier::new())]
}

/// User đích đang đăng nhập trên máy này: hive đã nạp ở `HKEY_USERS\<SID>` (P4-3b). Khóa registry của user vẫn áp, nơi
/// gọi cảnh báo bằng `crate::signed_in_warnings`. Lỗi đọc → coi như đang đăng nhập (không âm thầm bỏ cảnh báo).
pub fn user_signed_in(sid: &tos_model::Sid) -> bool {
    tos_win::regkey::user_signed_in(sid).unwrap_or(true)
}

/// ACL cây chương trình `install_dir` đạt (ADR 0014 mục 2.10), kiểm **mới** ngay trước pha bật của một app
/// (`tos_win::settings::guard::program_tree_secure`, không cache). Lỗi → không đạt.
pub fn tree_secure_now(install_dir: &Path) -> bool {
    guard::program_tree_secure(install_dir).is_ok_and(|v| v.secure)
}

/// Gỡ hive `HKEY_USERS\TransferOS-<SID>` còn sót do lần áp/hoàn tác trước chết giữa chừng (còn nạp thì user đó đăng
/// nhập bị hồ sơ tạm, ADR 0013). Agent gọi lúc khởi tạo, `tos-cli` gọi đầu lần áp và hoàn tác. Trả số hive đã gỡ.
pub fn unload_stale_hives() -> usize {
    tos_win::regkey::unload_stale_hives()
}

/// Điền `target.setting_space` cho các mục cài đặt có luồng đã chọn (ADR 0010 mục 5), trước
/// khi lập kế hoạch. Mục chưa ánh xạ được user thì bỏ (planner báo thiếu ánh xạ và cảnh báo chỗ).
pub fn fill_setting_space(
    target: &mut TargetMachine,
    manifest: &tos_model::Manifest,
    plan: &tos_model::Plan,
) {
    use tos_model::ItemKind;
    let mut out = BTreeMap::new();
    for item in &manifest.items {
        let ItemKind::Setting(s) = &item.kind else {
            continue;
        };
        if s.streams.is_empty() || !plan.selected.contains(&item.id) {
            continue;
        }
        let Some(sid) = crate::planner::target_sid_of(item, plan, target) else {
            continue;
        };
        let space =
            tos_win::settings::space::setting_space(item, sid.as_ref()).map_err(|e| e.to_string());
        out.insert(item.id, space);
    }
    target.setting_space = out;
}

/// `READ_CONTROL`: đủ để đọc security descriptor từ handle (`GetSecurityInfo`).
const READ_CONTROL: u32 = 0x0002_0000;
/// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
const SHARE_ALL: u32 = 0x7;

/// ADR 0010 mục 4 bước 2: user của `token` có đọc được file nguồn `root\rel` của một luồng không.
/// `root` là gốc ổ **trong bản chụp**, `rel` là đường dẫn dưới gốc đó. Mở từng cấp không theo
/// reparse point (`FILE_OPEN_FOR_BACKUP_INTENT`), kiểm là file thường dài đúng `size`, rồi
/// `AccessCheck` trên security descriptor đọc **từ chính handle đó**. Lỗi bất kỳ → `false`
/// (bỏ luồng); chỉ ghi log loại lỗi, không ghi đường dẫn nguồn hay nội dung.
pub fn user_can_read(root: &Path, rel: &Path, size: u64, token: &access::UserToken) -> bool {
    let check = || -> Result<bool, ModelError> {
        let file = nofollow::open_beneath(root, rel, Open::File, READ_CONTROL, SHARE_ALL)?;
        let md = file.metadata()?;
        if !md.is_file() || md.len() != size {
            return Ok(false);
        }
        Ok(access::can_read(&file, token)?)
    };
    match check() {
        Ok(ok) => ok,
        Err(e) => {
            tracing::warn!(error = %e, "setting stream source check failed");
            false
        }
    }
}

/// ADR 0010 mục 4: chuẩn hóa luồng của các mục phiên user thuộc `user` trước khi ghi gói.
/// `token`: token của tiến trình GUI lấy khi nhận `UserTaskDone { Collected }`
/// (`access::pipe_client_token`); `None` (không lấy được, SID khác) → bỏ mọi luồng của user đó.
/// `locate`: gốc ổ trong bản chụp và đường dẫn dưới gốc của `source`; `None` → bỏ luồng.
/// Nối vào agent ở C-4 (thu phiên user qua `UserTask Collect`, ADR 0011).
pub fn normalize_with_token(
    items: &mut [tos_model::Item],
    user: &Sid,
    token: Option<&access::UserToken>,
    locate: impl Fn(&tos_model::LogicalPath) -> Option<(PathBuf, PathBuf)>,
) -> Vec<DroppedStream> {
    normalize_user_streams(items, user, |st| {
        let (Some(token), Some((root, rel))) = (token, locate(&st.source)) else {
            return false;
        };
        user_can_read(&root, &rel, st.size, token)
    })
}

/// Staging của agent cho mục chạy trong phiên user (ADR 0010 mục 6): `staging\<run_id>\` mới mỗi
/// lần chạy, mỗi task một thư mục con, file `0`, `1`, … theo thứ tự `streams`, DACL từ lúc tạo
/// (Administrators + SYSTEM, user của task chỉ đọc). Thư mục task chưa xóa được (GUI còn giữ
/// handle) vào danh sách chờ, thử lại khi task kế tiếp kết thúc và khi `Staging` bị hủy.
/// Nối vào agent ở C-4 (job áp định tuyến mục user qua `UserTask Apply`).
pub struct Staging {
    run: staging::RunDir,
    pending: Arc<Mutex<Vec<staging::Leftover>>>,
    _root: staging::StagingRoot,
}

impl Staging {
    /// Mở `data_dir\staging` (cần admin), xóa mọi run cũ (lần agent chạy trước), tạo run mới.
    /// Lỗi dọn run cũ chỉ ghi log: không chặn lần chạy này.
    ///
    /// `_apply`: journal đang mở của lần áp này, tức đang giữ quyền áp độc quyền của máy (ADR 0018):
    /// tiến trình khác không thể đang áp nên không có run nào của nó đang dùng bị dọn mất.
    pub fn open(data_dir: &Path, _apply: &crate::FileJournal) -> Result<Self, ModelError> {
        let root = staging::StagingRoot::open(data_dir)?;
        // Câu lỗi có đường dẫn (có thể dưới hồ sơ người dùng): nhật ký chỉ ghi số mục (ADR 0008, ADR 0018 mục 8).
        let left = root.cleanup_stale().len();
        if left > 0 {
            tracing::warn!(left, "stale staging not removed");
        }
        Ok(Self {
            run: root.new_run()?,
            pending: Arc::default(),
            _root: root,
        })
    }

    /// Đường dẫn `staging\<run_id>` của lần chạy này.
    pub fn run_path(&self) -> &Path {
        self.run.path()
    }

    /// Giải các luồng của `item` ra `<run_id>\<task_id>\` cho `user` (SID tài khoản user): tạo
    /// file bằng handle, chép đúng `size` byte với bộ đệm cố định, flush, kiểm file thường một
    /// liên kết. Lỗi bất kỳ → dọn ngay (qua `Drop` của [`Staged`]) và trả lỗi: không gửi
    /// `UserTask`, mục `Failed`. Mục không có luồng → không tạo thư mục.
    pub fn stage(
        &self,
        task_id: u64,
        user: &Sid,
        item: &tos_model::Item,
        data: &mut dyn ItemData,
    ) -> Result<Staged, ModelError> {
        let streams = match &item.kind {
            ItemKind::Setting(s) => s.streams.as_slice(),
            _ => &[],
        };
        let mut staged = Staged {
            task: None,
            files: Vec::new(),
            pending: self.pending.clone(),
        };
        if streams.is_empty() {
            return Ok(staged);
        }
        let task = staged.task.insert(self.run.task(task_id, user)?);
        for (i, st) in streams.iter().enumerate() {
            let mut file = task.create_file(i)?;
            copy_exact(&mut *data.stream(Some(&st.name))?, &mut file, st.size)?;
            task.seal(&file)?;
            drop(file);
            staged.files.push((st.name.clone(), task.path_of(i)));
        }
        Ok(staged)
    }

    /// Thử xóa lại các thư mục task trong danh sách chờ; trả lỗi của mục vẫn còn.
    pub fn retry_pending(&self) -> Vec<String> {
        retry(&self.pending)
    }
}

impl Drop for Staging {
    /// Agent dừng: thử dọn lần cuối; còn sót thì lần khởi động sau `cleanup_stale` xóa.
    fn drop(&mut self) {
        let left = self.retry_pending().len();
        if left > 0 {
            tracing::warn!(left, "staging left behind at shutdown");
        }
    }
}

/// File staging của một task. Hủy (`Drop`) là dọn: trên mọi đường kết thúc task (`UserTaskDone`,
/// lỗi trước khi gửi, hủy task, GUI mất kết nối) chỉ cần bỏ giá trị này.
pub struct Staged {
    task: Option<staging::TaskDir>,
    files: Vec<(String, String)>,
    pending: Arc<Mutex<Vec<staging::Leftover>>>,
}

impl Staged {
    /// (tên luồng, đường dẫn tuyệt đối) theo thứ tự `streams`, cho `UserOp::Apply.stream_files`.
    pub fn files(&self) -> &[(String, String)] {
        &self.files
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some(task) = self.task.take()
            && let Err(left) = task.remove()
        {
            tracing::warn!(left = left.errors.len(), "staging file not removed yet");
            lock(&self.pending).push(left);
        }
        // Task kết thúc: thử lại các thư mục còn chờ.
        retry(&self.pending);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Thử lại từng thư mục chờ; giữ lại cái còn lỗi.
fn retry(pending: &Mutex<Vec<staging::Leftover>>) -> Vec<String> {
    let mut list = lock(pending);
    let mut errors = Vec::new();
    for left in std::mem::take(&mut *list) {
        if let Err(left) = left.retry() {
            errors.extend(left.errors.iter().cloned());
            list.push(left);
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn reg_kind() -> ItemKind {
        ItemKind::RegistryKey(tos_model::RegistryItem {
            hive: tos_model::RegHive::LocalMachine,
            key: r"Software\Acme".into(),
            view: tos_model::RegView::Native,
            sddl: None,
            values: vec![],
        })
    }

    /// Mục `RegistryKey` có đúng một applier nhận (applier khóa registry thật), tên không trùng
    /// applier nào khác của nơi gọi (hoàn tác chọn applier theo tên), và applier cài đặt không
    /// nhận nó (nên thêm `app_appliers()` vào danh sách không đổi cách áp mục `Setting`).
    #[test]
    fn app_appliers_take_registry_keys_only() {
        let apps = app_appliers();
        let settings = setting_appliers();
        let reg = reg_kind();
        let takers: Vec<_> = apps
            .iter()
            .chain(&settings)
            .filter(|a| a.can_apply(&reg))
            .map(|a| a.name())
            .collect();
        assert_eq!(takers, [tos_win::regkey::NAME]);
        let mut names: Vec<_> = apps
            .iter()
            .chain(&settings)
            .map(|a| a.name())
            .chain([crate::FILE_APPLIER, crate::PROFILE_APPLIER])
            .collect();
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n, "{names:?}");
        let file = ItemKind::Directory(tos_model::DirItem {
            path: tos_model::LogicalPath::new(tos_model::PathRoot::Drive('d'), "x").unwrap(),
            attributes: 0x10,
            sddl: None,
        });
        assert!(apps.iter().all(|a| !a.can_apply(&file)));
    }

    /// Không cần admin: các thao tác `FsOps` thật trên thư mục tạm của chính user này.
    #[test]
    fn win_fs_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let (a, b, c) = (d.path().join("a"), d.path().join("b"), d.path().join("c"));
        fs::write(&a, "dữ liệu").unwrap();
        fs::write(format!("{}:ads", a.display()), "luồng phụ").unwrap();
        let ops = WinFs;
        let (me, _) = current_user().unwrap();
        let sddl = format!("O:{}D:P(A;;FA;;;{})", me.0, me.0);
        ops.write_meta(&a, Some(&sddl), 0x2 | 0x1).unwrap();
        let m = ops.read_meta(&a).unwrap();
        let got = m.sddl.clone().unwrap();
        assert!(got.starts_with(&format!("O:{}", me.0)), "{got}");
        assert!(got.contains(&format!("D:P(A;;FA;;;{})", me.0)), "{got}");
        assert_eq!(m.attributes & 0x3, 0x3);

        // copy_full ghi đè file giữ chỗ, giữ ADS + ACL + thuộc tính.
        fs::write(&b, "").unwrap();
        ops.copy_full(&a, &b).unwrap();
        assert_eq!(fs::read(&b).unwrap(), "dữ liệu".as_bytes());
        assert_eq!(
            fs::read(format!("{}:ads", b.display())).unwrap(),
            "luồng phụ".as_bytes()
        );
        assert_eq!(ops.read_meta(&b).unwrap(), m);

        assert!(ops.rename_no_replace(&a, &b).is_err());
        ops.rename_no_replace(&a, &c).unwrap();
        assert!(!a.exists() && c.exists());
        // `sddl = None`: giữ ACL cũ, chỉ đổi thuộc tính.
        ops.write_meta(&c, None, 0).unwrap();
        let m2 = ops.read_meta(&c).unwrap();
        assert_eq!(m2.sddl, m.sddl);
        assert_eq!(m2.attributes & 0x3, 0);
    }

    /// Cần admin: đặt chủ sở hữu là SID khác (SYSTEM) cần SeRestore; `copy_full` giữ nguyên nó.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-core -- --ignored win_fs_`
    #[test]
    #[ignore = "cần quyền Administrator (SeRestorePrivilege)"]
    fn win_fs_sets_foreign_owner_as_admin() {
        privilege::enable_backup_restore().unwrap();
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        fs::write(&a, "x").unwrap();
        let ops = WinFs;
        // DACL không có admin: chỉ đọc/chép được nhờ SeBackup/SeRestore.
        ops.write_meta(&a, Some("O:SYD:P(A;;FA;;;SY)"), 0).unwrap();
        fs::write(&b, "").unwrap();
        ops.copy_full(&a, &b).unwrap();
        let m = ops.read_meta(&b).unwrap();
        assert!(m.sddl.as_deref().unwrap().starts_with("O:SY"), "{m:?}");
        assert_eq!(ops.read_meta(&a).unwrap().sddl, m.sddl);
    }

    /// Phần DACL của một chuỗi SDDL: (cờ sau `D:`, danh sách `(cờ ACE, quyền, SID)` của ACE cho phép).
    fn dacl(sddl: &str) -> (String, Vec<(String, String, String)>) {
        let d = &sddl[sddl.find("D:").expect(sddl) + 2..];
        let d = d.split("S:").next().unwrap();
        let flags = d[..d.find('(').unwrap_or(d.len())].to_string();
        let aces = d
            .split(['(', ')'])
            .filter(|s| !s.is_empty() && s.contains(';'))
            .map(|ace| {
                let f: Vec<&str> = ace.split(';').collect();
                assert_eq!(f[0], "A", "chỉ ACE cho phép: {sddl}");
                (f[1].to_string(), f[2].to_string(), f[5].to_string())
            })
            .collect();
        (flags, aces)
    }

    /// Mở journal thật (`FileJournal::resume` → `WinFs`), ghi một bước và giữ chỗ một bản sao lưu;
    /// trả SDDL của thư mục journal, `backup/`, `journal.jsonl`, file sao lưu, file có từ trước.
    fn open_real_journal(dir: &Path) -> [String; 5] {
        use tos_model::{Journal, JournalAction, JournalEntry};
        // Journal cũ (trước khi có DACL): file có sẵn kế thừa ACL của thư mục tạm.
        fs::create_dir_all(dir).unwrap();
        let old = dir.join("journal.finished.0.jsonl");
        fs::write(&old, "").unwrap();
        let mut j = crate::FileJournal::resume(dir).unwrap();
        j.record(JournalEntry {
            owner: "rec".into(),
            user: None,
            action: JournalAction::FileCreated { path: "a".into() },
        })
        .unwrap();
        let backup_file = j.reserve_backup().unwrap();
        drop(j);
        let read = |p: &Path| tos_win::walk::read_sddl(p).unwrap();
        [
            read(dir),
            read(&dir.join("backup")),
            read(&dir.join("journal.jsonl")),
            read(&backup_file),
            read(&old),
        ]
    }

    /// Kiểm SDDL của `open_real_journal`: hai thư mục được bảo vệ, file con kế thừa (`ID`), mọi
    /// ACE toàn quyền và chỉ cho đúng `sids`.
    fn assert_journal_dacl(sddls: &[String; 5], owner: &str, sids: &[&str]) {
        let mut want: Vec<&str> = sids.to_vec();
        want.sort();
        for (i, s) in sddls.iter().enumerate() {
            let (flags, aces) = dacl(s);
            let is_dir = i < 2;
            assert_eq!(flags.contains('P'), is_dir, "bảo vệ chỉ ở thư mục: {s}");
            let mut got: Vec<&str> = aces.iter().map(|(_, _, sid)| sid.as_str()).collect();
            got.sort();
            assert_eq!(got, want, "{s}");
            for (f, rights, _) in &aces {
                assert_eq!(rights, "FA", "{s}");
                if is_dir {
                    assert!(
                        f.contains("OI") && f.contains("CI"),
                        "kế thừa xuống con: {s}"
                    );
                } else {
                    assert_eq!(f, "ID", "file kế thừa: {s}");
                }
            }
        }
        assert!(sddls[0].starts_with(&format!("O:{owner}")), "{}", sddls[0]);
    }

    /// Không cần admin: chạy thường thì thư mục vẫn được bảo vệ (chặn user khác) nhưng giữ quyền cho
    /// chính user này; chạy admin (CI) thì chỉ BA + SY.
    #[test]
    fn win_fs_journal_dir_is_protected() {
        let d = tempfile::tempdir().unwrap();
        let sddls = open_real_journal(&d.path().join("journal"));
        if privilege::is_elevated().unwrap() {
            assert_journal_dacl(&sddls, "BA", &["BA", "SY"]);
        } else {
            let (me, _) = current_user().unwrap();
            assert_journal_dacl(&sddls, &me.0, &["BA", "SY", &me.0]);
        }
    }

    /// Không cần admin: `journal.jsonl` cài sẵn với DACL riêng được bảo vệ (khóa thư mục cha
    /// không đè được) → không mở journal, file giữ nguyên.
    #[test]
    fn win_fs_planted_protected_journal_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("journal");
        fs::create_dir_all(&dir).unwrap();
        let planted = dir.join("journal.jsonl");
        fs::write(&planted, "").unwrap();
        let (me, _) = current_user().unwrap();
        backup::set_sddl(&planted, &format!("D:P(A;;FA;;;{})", me.0)).unwrap();
        let err = crate::FileJournal::resume(&dir).err().unwrap().to_string();
        assert!(
            err.contains("mục lạ") && err.contains("journal.jsonl"),
            "{err}"
        );
        assert_eq!(fs::read(&planted).unwrap(), b"");
        let s = tos_win::walk::read_sddl(&planted).unwrap();
        assert!(
            s.contains(&format!("D:P(A;;FA;;;{})", me.0)),
            "không sửa ACL: {s}"
        );
    }

    /// Cần admin: thư mục journal và `backup/` chỉ Administrators + SYSTEM (ADR 0007 mục 5), chủ
    /// sở hữu Administrators; file trong đó (kể cả file có từ trước) kế thừa đúng hai ACE đó.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-core -- --ignored win_fs_`
    #[test]
    #[ignore = "cần quyền Administrator"]
    fn win_fs_journal_dir_admin_only_as_admin() {
        assert!(privilege::is_elevated().unwrap(), "chạy bằng quyền admin");
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("journal");
        let sddls = open_real_journal(&dir);
        assert_journal_dacl(&sddls, "BA", &["BA", "SY"]);
        // Mở lại journal đã khóa vẫn được (admin có toàn quyền).
        assert_eq!(crate::FileJournal::resume(&dir).unwrap().entries().len(), 1);
    }

    /// Bản giả của test (`plain_data_root`) tạo đúng các mục con của bản thật.
    #[test]
    fn data_children_match_tos_win() {
        assert_eq!(crate::DATA_CHILDREN, tos_win::data_root::DATA_CHILDREN);
    }

    /// `mklink /J link target`.
    fn junction(link: &Path, target: &Path) {
        let ok = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J");
    }

    fn is_empty(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().next().is_none()
    }

    /// Chủ sở hữu và DACL (bỏ phần `G:`) của `path`, đọc không theo liên kết.
    fn owner_dacl(path: &Path) -> String {
        let s = tos_win::walk::read_sddl(path).unwrap();
        let owner = &s[..s.find("G:").or_else(|| s.find("D:")).unwrap()];
        format!("{owner}{}", &s[s.find("D:").unwrap()..])
    }

    /// CP-7 (ADR 0018 mục 9) bằng quyền admin: gốc mới và sáu mục con có chủ sở hữu Administrators và đúng DACL
    /// `P(BA)(SY)` ngay lúc tạo (không ACE kế thừa); mở lại không đổi gì. Agent, `tos-cli`, staging, nhật ký đều qua
    /// đường này. Chạy: PowerShell "Run as administrator" → `cargo test -p tos-core -- --ignored win_fs_`
    #[test]
    #[ignore = "cần quyền Administrator"]
    fn win_fs_data_root_new_is_admin_only() {
        assert!(privilege::is_elevated().unwrap(), "chạy bằng quyền admin");
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("TransferOS");
        WinFs.open_data_root(&data).unwrap();
        let want = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";
        assert_eq!(owner_dacl(&data), want);
        for c in crate::DATA_CHILDREN {
            assert_eq!(owner_dacl(&data.join(c)), want, "{c}");
        }
        WinFs.open_data_root(&data).unwrap();
        assert_eq!(owner_dacl(&data), want, "mở lại không đổi");
        // Bên dưới tạo từng cấp, kế thừa đúng hai ACE.
        let journal = crate::FileJournal::resume_with(&data.join("journal"), &WinFs).unwrap();
        drop(journal);
        let agent_log = crate::agent_log::win_store(data.clone());
        assert!(agent_log().is_ok());
    }

    /// Gốc có sẵn sai mẫu (bản thử trước CP-7: ACL kế thừa của cha; chủ sở hữu là user; thêm ACE Users) → lỗi
    /// `DataDirUntrusted`, không sửa SD, không tạo mục con. Staging và nhật ký cũng dừng ở đó.
    #[test]
    #[ignore = "cần quyền Administrator"]
    fn win_fs_data_root_existing_wrong_root_is_refused() {
        assert!(privilege::is_elevated().unwrap(), "chạy bằng quyền admin");
        let me = tos_win::profile::current_user_sid().unwrap();
        for sddl in [
            None,
            Some(format!("O:{me}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")),
            Some("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)".to_string()),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let data = tmp.path().join("TransferOS");
            fs::create_dir(&data).unwrap();
            if let Some(s) = &sddl {
                tos_win::backup::set_sddl(&data, s).unwrap();
            }
            let before = owner_dacl(&data);
            assert!(
                matches!(
                    WinFs.open_data_root(&data),
                    Err(ModelError::DataDirUntrusted)
                ),
                "{sddl:?}"
            );
            assert!(tos_win::staging::StagingRoot::open(&data).is_err());
            assert!(tos_win::logfile::LogDir::open(&data).is_err());
            assert_eq!(owner_dacl(&data), before, "không sửa SD");
            assert!(is_empty(&data), "không tạo mục con");
        }
    }

    /// Gốc là junction, hay một mục con của gốc đúng mẫu là junction → lỗi, không ghi gì ở đích; kể cả staging,
    /// nhật ký, journal và kho gói đã nhận (những chỗ bắt đầu bằng `open_data_root`).
    #[test]
    #[ignore = "cần quyền Administrator"]
    fn win_fs_data_root_junctions_are_refused() {
        assert!(privilege::is_elevated().unwrap(), "chạy bằng quyền admin");
        let tmp = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let data = tmp.path().join("TransferOS");
        junction(&data, target.path());
        assert!(WinFs.open_data_root(&data).is_err());
        assert!(is_empty(target.path()));
        fs::remove_dir(&data).unwrap();

        for child in crate::DATA_CHILDREN {
            let tmp = tempfile::tempdir().unwrap();
            let data = tmp.path().join("TransferOS");
            WinFs.open_data_root(&data).unwrap();
            fs::remove_dir(data.join(child)).unwrap();
            junction(&data.join(child), target.path());
            assert!(
                matches!(
                    WinFs.open_data_root(&data),
                    Err(ModelError::DataDirUntrusted)
                ),
                "{child}"
            );
            assert!(
                tos_win::staging::StagingRoot::open(&data).is_err(),
                "{child}"
            );
            assert!(tos_win::logfile::LogDir::open(&data).is_err(), "{child}");
            assert!(is_empty(target.path()), "{child}: không ghi gì ở đích");
            fs::remove_dir(data.join(child)).unwrap();
        }
    }

    /// Kích thước theo handle; liên kết ở giữa → lỗi; file đang mở bởi chính tiến trình này thì
    /// Restart Manager nêu tên nó.
    #[test]
    fn win_probe_sizes_and_locks() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.txt");
        fs::write(&a, "12345").unwrap();
        assert_eq!(WinProbe.size(&a), Ok(Some(5)));
        assert_eq!(WinProbe.size(&d.path().join("khong")), Ok(None));
        assert!(WinProbe.size(d.path()).is_err(), "thư mục");
        let link = d.path().join("lk");
        let ok = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(d.path())
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J");
        let e = WinProbe.size(&link.join("a.txt")).unwrap_err();
        assert!(e.contains("liên kết"), "{e}");

        assert_eq!(WinProbe.locked_by(std::slice::from_ref(&a)), Ok(vec![]));
        let _open = fs::File::open(&a).unwrap();
        let by = WinProbe.locked_by(std::slice::from_ref(&a)).unwrap();
        assert_eq!(by.len(), 1, "{by:?}");
    }

    /// Đọc ProfileList không cần admin: user đang chạy có hồ sơ, SID lạ thì không.
    #[test]
    fn win_profiles_find() {
        let (me, dir) = current_user().unwrap();
        let found = WinProfiles.find(&me).unwrap().unwrap();
        assert!(found.eq_ignore_ascii_case(&dir), "{found} / {dir}");
        assert_eq!(
            WinProfiles
                .find(&Sid("S-1-5-21-1-2-3-999999".into()))
                .unwrap(),
            None
        );
    }

    /// ADR 0009 mục 4 trên máy thật: tạo hồ sơ cho một tài khoản cục bộ chưa đăng nhập lần nào
    /// (tên trong `TOS_TEST_NEW_ACCOUNT`, người chạy tự tạo trên VM), ghi `ProfileCreated`, rồi
    /// hoàn tác xóa cả khóa ProfileList lẫn thư mục.
    #[test]
    #[ignore = "cần admin và một tài khoản chưa đăng nhập — gom vào lượt VM"]
    fn win_profiles_create_then_rollback_deletes() {
        let name = std::env::var("TOS_TEST_NEW_ACCOUNT").expect("TOS_TEST_NEW_ACCOUNT");
        let (sid, _) = profile::lookup_account_name(&name).unwrap();
        assert_eq!(
            WinProfiles.find(&sid).unwrap(),
            None,
            "tài khoản đã có hồ sơ"
        );
        let jdir = tempfile::tempdir().unwrap();
        let mut j = crate::FileJournal::resume(jdir.path()).unwrap();
        let dir = crate::create_profile_journaled(&WinProfiles, &mut j, &sid, &name).unwrap();
        assert!(Path::new(&dir).is_dir());
        assert!(matches!(
            j.entries(),
            [tos_model::JournalEntry {
                action: tos_model::JournalAction::ProfileCreated { .. },
                ..
            }]
        ));
        let fails = j
            .rollback(&[&crate::ProfileApplier::new(&WinProfiles)])
            .unwrap();
        assert!(fails.is_empty(), "{fails:?}");
        assert_eq!(WinProfiles.find(&sid).unwrap(), None);
        assert!(!Path::new(&dir).exists());
    }

    #[test]
    fn detects_this_machine() {
        let d = tempfile::tempdir().unwrap();
        let (_, dir) = current_user().unwrap();
        let me = std::env::var("USERNAME").unwrap();
        let t = detect_target(&[&me, "khong-co-tai-khoan-nay"], d.path()).unwrap();
        let mine: Vec<_> = t
            .users
            .iter()
            .filter(|u| same_account(&u.account, &me))
            .collect();
        assert_eq!(mine.len(), 1, "{:?}", t.users);
        assert_eq!(mine[0].profile_dir.as_deref(), Some(dir.as_str()));
        assert!(t.free_bytes.contains_key(&t.journal_drive));
        assert!(t.info.os_build > 0);
    }

    #[test]
    fn keep_awake_guard() {
        let _g = crate::AwakeGuard::new(&WinSleep).unwrap();
    }

    /// Luồng dữ liệu giả trong bộ nhớ: tên luồng → byte.
    struct Mem(Vec<(&'static str, &'static [u8])>);

    impl tos_model::ItemData for Mem {
        fn stream(
            &mut self,
            name: Option<&str>,
        ) -> Result<Box<dyn std::io::Read + '_>, ModelError> {
            let (_, b) = self
                .0
                .iter()
                .find(|(n, _)| Some(*n) == name)
                .ok_or_else(|| ModelError::Other("không có luồng".into()))?;
            Ok(Box::new(*b))
        }
    }

    fn stream_item(owner: &Sid, streams: &[(&str, &str, u64)]) -> tos_model::Item {
        use tos_model::{
            Item, ItemId, LogicalPath, PathRoot, RunContext, SettingItem, SettingKind,
        };
        Item {
            id: ItemId(5),
            group: String::new(),
            context: RunContext::User,
            owner: Some(owner.clone()),
            kind: ItemKind::Setting(SettingItem {
                kind: SettingKind::Personalization,
                name: "Hình nền".into(),
                payload: serde_json::json!({}),
                streams: streams
                    .iter()
                    .map(|(name, rel, size)| tos_model::SettingStream {
                        name: (*name).into(),
                        size: *size,
                        source: LogicalPath::new(PathRoot::Drive('D'), *rel).unwrap(),
                    })
                    .collect(),
            }),
        }
    }

    fn stream_names(item: &tos_model::Item) -> Vec<String> {
        match &item.kind {
            ItemKind::Setting(s) => s.streams.iter().map(|st| st.name.clone()).collect(),
            _ => vec![],
        }
    }

    /// Không cần admin. ADR 0010 mục 4: kiểm bằng token trên security descriptor của chính handle
    /// file nguồn; chỉ được `READ_CONTROL` (không đọc dữ liệu), sai cỡ, thiếu file, không định vị
    /// được, không có token → bỏ luồng.
    #[test]
    fn win_streams_are_checked_with_the_user_token() {
        let tmp = tempfile::tempdir().unwrap();
        let me = profile::current_user_sid().unwrap();
        let token = access::UserToken::current_process().unwrap();
        for (name, dacl) in [
            ("doc.jpg", format!("D:P(A;;FA;;;SY)(A;;FR;;;{me})")),
            // READ_CONTROL | SYNCHRONIZE | FILE_READ_ATTRIBUTES: mở được, không đọc được dữ liệu.
            ("cam.jpg", format!("D:P(A;;FA;;;SY)(A;;0x120080;;;{me})")),
        ] {
            let p = tmp.path().join(name);
            std::fs::write(&p, "abc").unwrap();
            backup::set_sddl(&p, &dacl).unwrap();
        }
        let root = tmp.path().to_path_buf();
        assert!(user_can_read(&root, Path::new("doc.jpg"), 3, &token));
        assert!(!user_can_read(&root, Path::new("doc.jpg"), 4, &token));
        assert!(!user_can_read(&root, Path::new("cam.jpg"), 3, &token));
        assert!(!user_can_read(&root, Path::new("khong-co.jpg"), 3, &token));

        let user = Sid(me);
        let mut items = vec![stream_item(
            &user,
            &[
                ("doc", "doc.jpg", 3),
                ("cam", "cam.jpg", 3),
                ("ngoai", "ngoai.jpg", 3),
            ],
        )];
        let locate = |p: &tos_model::LogicalPath| {
            (p.rel != "ngoai.jpg").then(|| (root.clone(), PathBuf::from(&p.rel)))
        };
        let dropped = normalize_with_token(&mut items, &user, Some(&token), locate);
        let names: Vec<&str> = dropped.iter().map(|d| d.stream.as_str()).collect();
        assert_eq!(names, ["cam", "ngoai"]);
        assert_eq!(stream_names(&items[0]), ["doc"]);
        // Không lấy được token của GUI → mọi luồng của user bị bỏ.
        let dropped = normalize_with_token(&mut items, &user, None, locate);
        assert_eq!(dropped.len(), 1);
        assert!(stream_names(&items[0]).is_empty());
    }

    /// Cần admin (`staging\` có chủ sở hữu Administrators). ADR 0010 mục 6: run cũ bị xóa khi mở;
    /// luồng giải ra `<run_id>\<task_id>\0,1` đúng byte; bỏ `Staged` là dọn; lỗi giữa chừng dọn
    /// ngay; file GUI còn giữ không chia sẻ xóa → danh sách chờ, thử lại sau khi đóng.
    /// Chạy: PowerShell "Run as administrator" → `cargo test -p tos-core -- --ignored win_fs_`
    #[test]
    #[ignore = "cần quyền Administrator (chủ sở hữu BA của staging)"]
    fn win_fs_staging_streams_and_cleanup() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        // Gốc dữ liệu mới chỉ admin (CP-7); run cũ đặt bên trong `staging` đã đúng mẫu.
        let data = tmp.path().join("TransferOS");
        WinFs.open_data_root(&data).unwrap();
        let old = data.join("staging").join("cu").join("1");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("0"), "cũ").unwrap();
        let journal = crate::FileJournal::resume(&data.join("journal")).unwrap();
        let st = Staging::open(&data, &journal).unwrap();
        assert!(!data.join("staging").join("cu").exists(), "run cũ bị xóa");

        let user = Sid("S-1-5-21-1-2-3-1002".into());
        let item = stream_item(&user, &[("a", "a.jpg", 3), ("b", "b.jpg", 2)]);
        let good = || Mem(vec![("a", b"abc"), ("b", b"de")]);
        let staged = st.stage(7, &user, &item, &mut good()).unwrap();
        let files = staged.files().to_vec();
        assert_eq!(files.len(), 2);
        assert_eq!((files[0].0.as_str(), files[1].0.as_str()), ("a", "b"));
        let task7 = st.run_path().join("7");
        assert_eq!(Path::new(&files[0].1), task7.join("0"));
        assert_eq!(Path::new(&files[1].1), task7.join("1"));
        assert_eq!(std::fs::read(&files[0].1).unwrap(), b"abc");
        assert_eq!(std::fs::read(&files[1].1).unwrap(), b"de");
        drop(staged);
        assert!(!task7.exists(), "kết thúc task là dọn");

        // Luồng dài khác cỡ đã khai: lỗi, thư mục task dọn ngay.
        let mut bad = Mem(vec![("a", b"abcd"), ("b", b"de")]);
        assert!(st.stage(8, &user, &item, &mut bad).is_err());
        assert!(!st.run_path().join("8").exists());

        // GUI còn giữ file không chia sẻ xóa: thư mục còn, vào danh sách chờ; đóng rồi thử lại.
        let staged = st.stage(9, &user, &item, &mut good()).unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&staged.files()[1].1)
            .unwrap();
        drop(staged);
        assert!(st.run_path().join("9").exists());
        assert_eq!(st.retry_pending().len(), 1);
        drop(held);
        assert!(st.retry_pending().is_empty());
        assert!(!st.run_path().join("9").exists());

        // Mục không có luồng: không tạo thư mục.
        let none = stream_item(&user, &[]);
        let staged = st.stage(10, &user, &none, &mut good()).unwrap();
        assert!(staged.files().is_empty());
        assert!(!st.run_path().join("10").exists());
    }

    fn verdict(secure: bool) -> AclVerdict {
        use tos_win::settings::guard::AclRule;
        AclVerdict {
            secure,
            rule: if secure {
                AclRule::Pass
            } else {
                AclRule::WriteAce
            },
        }
    }

    /// Hàm kiểm gốc giả: đếm số lần gọi; kết quả lấy từ `answers` theo lượt (hết thì đạt).
    fn counting(answers: Vec<Option<bool>>) -> (Arc<BaseTreeCheck>, Arc<Mutex<usize>>) {
        let calls = Arc::new(Mutex::new(0usize));
        let seen = calls.clone();
        let base = move |_: &Path| {
            let mut n = lock(&seen);
            let answer = answers.get(*n).copied().unwrap_or(Some(true));
            *n += 1;
            match answer {
                Some(ok) => Ok(verdict(ok)),
                None => Err(tos_win::WinError::Io {
                    what: "kiểm ACL".into(),
                    source: std::io::Error::other("giả"),
                }),
            }
        };
        (Arc::new(base), calls)
    }

    /// Service, task, đăng ký lớp của cùng app (cùng chuỗi thư mục cài, kể cả viết bằng `/` hay có
    /// `\\?\`) trong một bảng applier: kiểm ACL một lần; thư mục khác: kiểm riêng. Khác hoa thường thì
    /// kiểm lại ([`tree_cache_key`] không đổi hoa thường; trước đây gộp, nay thắt chặt).
    #[test]
    fn tree_cache_is_shared_within_one_table() {
        let (base, calls) = counting(vec![]);
        let cache = TreeCache::new(base);
        let (svc, task, class) = (cache.check(), cache.check(), cache.check());
        assert!(svc(Path::new(r"C:\Program Files\Acme")).unwrap().secure);
        assert!(task(Path::new(r"C:\Program Files\Acme")).unwrap().secure);
        assert!(task(Path::new("C:/Program Files/Acme")).unwrap().secure);
        assert!(
            class(Path::new(r"\\?\C:\Program Files\Acme"))
                .unwrap()
                .secure
        );
        assert_eq!(*lock(&calls), 1);
        assert!(svc(Path::new(r"c:\program files\ACME")).unwrap().secure);
        assert_eq!(*lock(&calls), 2, "khác hoa thường: kiểm lại");
        assert!(svc(Path::new(r"C:\Program Files\Other")).unwrap().secure);
        assert_eq!(*lock(&calls), 3);
    }

    /// Chữ hoa thường theo Unicode không gộp hai thư mục NTFS khác nhau: `Kapp` và `\u{212A}app` (ký
    /// hiệu Kelvin), `İ` (U+0130) và `i\u{0307}` → mỗi tên một lần kiểm.
    #[test]
    fn tree_cache_key_keeps_unicode_case_apart() {
        let (base, calls) = counting(vec![]);
        let check = TreeCache::new(base).check();
        for dir in [
            "C:\\Program Files\\Kapp",
            "C:\\Program Files\\\u{212A}app",
            "C:\\Program Files\\kapp",
            "C:\\Program Files\\\u{130}",
            "C:\\Program Files\\i\u{307}",
        ] {
            assert!(check(Path::new(dir)).unwrap().secure);
        }
        assert_eq!(*lock(&calls), 5);
        assert_eq!(
            tree_cache_key(Path::new(r"\\?\C:\X")).as_deref(),
            Some(r"C:\X")
        );
        assert_eq!(tree_cache_key(Path::new("C:/X")).as_deref(), Some(r"C:\X"));
        assert_eq!(
            tree_cache_key(Path::new("C:/Kapp")).as_deref(),
            Some(r"C:\Kapp")
        );
    }

    /// Tên có UTF-16 surrogate lẻ (hợp lệ trên NTFS): hai thư mục khác surrogate không gộp chung một
    /// kết quả (`to_string_lossy` sẽ đổi cả hai thành `U+FFFD`); cùng một tên như vậy cũng kiểm lại mỗi
    /// lần (không cache).
    #[test]
    fn tree_cache_skips_paths_with_lone_surrogates() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        let dir = |s: u16| {
            let mut w: Vec<u16> = r"C:\Program Files\A".encode_utf16().collect();
            w.push(s);
            PathBuf::from(OsString::from_wide(&w))
        };
        let (a, b) = (dir(0xD800), dir(0xD801));
        assert_ne!(a, b);
        assert_eq!(tree_cache_key(&a), None);
        let (base, calls) = counting(vec![]);
        let check = TreeCache::new(base).check();
        assert!(check(&a).unwrap().secure);
        assert!(check(&b).unwrap().secure);
        assert_eq!(*lock(&calls), 2, "hai surrogate lẻ khác nhau: kiểm riêng");
        assert!(check(&a).unwrap().secure);
        assert_eq!(*lock(&calls), 3, "không cache");
    }

    /// Hai lần áp (hai bảng): ACL đổi giữa hai lần thì lần sau thấy kết quả mới.
    #[test]
    fn tree_cache_rechecks_in_next_run() {
        let (base, calls) = counting(vec![Some(true), Some(false)]);
        let dir = Path::new(r"C:\Program Files\Acme");
        let first = TreeCache::new(base.clone()).check();
        assert!(first(dir).unwrap().secure);
        assert!(first(dir).unwrap().secure);
        let second = TreeCache::new(base).check();
        assert!(!second(dir).unwrap().secure);
        // Kết quả không đạt cũng được nhớ trong lần áp đó.
        assert!(!second(dir).unwrap().secure);
        assert_eq!(*lock(&calls), 2);
    }

    /// Lỗi khi kiểm không được nhớ: lần sau kiểm lại.
    #[test]
    fn tree_cache_does_not_keep_errors() {
        let (base, calls) = counting(vec![None, Some(true)]);
        let check = TreeCache::new(base).check();
        let dir = Path::new(r"C:\Program Files\Acme");
        assert!(check(dir).is_err());
        assert!(check(dir).unwrap().secure);
        assert!(check(dir).unwrap().secure);
        assert_eq!(*lock(&calls), 2);
    }

    /// Khóa Uninstall (ADR 0014 mục 7, PR C2): trùng ở HKLM, WOW6432Node, HKCU của user đích đều
    /// thấy; user chưa có hồ sơ không đọc HKCU (không lỗi); lỗi đọc ở bất kỳ nguồn nào → `Err`.
    #[test]
    fn uninstall_names_cover_machine_wow_and_mapped_users() {
        use tos_win::apps::{RegData, SubkeyValues};
        let key = |name: &str| SubkeyValues {
            name: format!("{{{name}}}"),
            values: vec![
                ("DisplayName".into(), RegData::Str(name.into())),
                ("Publisher".into(), RegData::Str("Acme".into())),
            ],
        };
        let no_name = SubkeyValues {
            name: "KB1".into(),
            values: vec![("Publisher".into(), RegData::Str("Acme".into()))],
        };
        let user = |sid: &str, dir: Option<&str>| TargetUser {
            account: format!(r"MAY\{sid}"),
            sid: Sid(sid.into()),
            profile_dir: dir.map(Into::into),
        };
        let users = [
            user("S-1-5-21-1", Some(r"C:\Users\a")),
            user("S-1-5-21-2", None),
        ];
        let asked = Mutex::new(Vec::new());
        let names = uninstall_names_from(
            Ok(vec![key("Hklm"), no_name]),
            Ok(vec![key("Wow")]),
            &users,
            |u, dir| {
                lock(&asked).push((u.sid.0.clone(), dir.to_string()));
                Ok(vec![key("Hkcu")])
            },
        )
        .unwrap();
        let got: Vec<&str> = names.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(got, ["Hklm", "Wow", "Hkcu"]);
        assert!(names.iter().all(|n| n.publisher.as_deref() == Some("Acme")));
        assert_eq!(
            *lock(&asked),
            [("S-1-5-21-1".to_string(), r"C:\Users\a".to_string())],
            "user chưa có hồ sơ: không đọc HKCU"
        );
        let fail = || -> tos_win::Result<Vec<SubkeyValues>> {
            Err(tos_win::WinError::Io {
                what: "đọc".into(),
                source: std::io::Error::other("giả"),
            })
        };
        assert!(uninstall_names_from(fail(), Ok(vec![]), &[], |_, _| Ok(vec![])).is_err());
        assert!(uninstall_names_from(Ok(vec![]), fail(), &[], |_, _| Ok(vec![])).is_err());
        assert!(uninstall_names_from(Ok(vec![]), Ok(vec![]), &users, |_, _| fail()).is_err());
    }

    /// Ảnh PE x64 tối thiểu (header DOS, `PE\0\0`, file header `0x8664`, optional header PE32+), như
    /// `guard::minimal_pe` của tos-win (hàm đó chỉ có trong test của tos-win).
    fn minimal_pe() -> Vec<u8> {
        let mut v = vec![0u8; 0x40 + 4 + 20 + 0xF0];
        v[..2].copy_from_slice(b"MZ");
        v[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        v[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        v[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        v[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
        let opt = coff + 20;
        v[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        v[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        v
    }

    /// Journal ghi lại mọi bản ghi (test kiểm không có bản ghi nào).
    #[derive(Default)]
    struct Steps(Vec<tos_model::JournalEntry>);

    impl tos_model::Journal for Steps {
        fn record(&mut self, entry: tos_model::JournalEntry) -> Result<(), ModelError> {
            self.0.push(entry);
            Ok(())
        }
        fn reserve_backup(&mut self) -> Result<PathBuf, ModelError> {
            Err(ModelError::Other("test không giữ chỗ sao lưu".into()))
        }
    }

    /// Vòng đời cache trên **bảng applier thật** (`setting_appliers_with`, `ServiceApplier` thật): trong một bảng, áp
    /// hai lần cùng app chỉ kiểm ACL một lần; bảng thứ hai (lần áp sau) kiểm lại (bắt lỗi bảng vô tình dùng chung
    /// cache). Hàm kiểm giả luôn trả "không đạt" (lần đầu), rồi lỗi (lần sau): applier dừng ở `Manual` trước mọi lời
    /// gọi SCM thật và không ghi journal; "đạt" sẽ đi tiếp tới SCM thật nên không dùng ở đây.
    #[test]
    fn tree_cache_lifecycle_on_real_tables() {
        use std::collections::BTreeSet;
        use tos_model::{ApplyContext, ApplyPhase, Item, ItemId, ItemStatus, PathRoot};
        use tos_win::settings::service::normalize_file_path;
        // Thư mục tạm cạnh tệp test: đường dẫn dạng thường (thư mục tạm của hệ thống có thể là tên 8.3 `~`).
        let near = std::env::current_exe().unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("tos-tree-cache")
            .tempdir_in(near.parent().unwrap())
            .unwrap();
        let pf = tmp.path().join("PF");
        fs::create_dir_all(pf.join("Acme")).unwrap();
        let exe = pf.join(r"Acme\AcmeSvc.exe");
        fs::write(&exe, minimal_pe()).unwrap();
        let ctx = ApplyContext {
            roots: BTreeMap::from([(PathRoot::ProgramFiles, pf.to_string_lossy().into_owned())]),
            run_id: "0123456789abcdef0123456789abcdef".into(),
            app_files: BTreeSet::from([normalize_file_path(&exe)]),
            install_dir: Some(normalize_file_path(&pf.join("Acme"))),
            phase: ApplyPhase::Create,
            ..ApplyContext::default()
        };
        let item = Item {
            id: ItemId(7),
            group: "Acme".into(),
            context: tos_model::RunContext::Admin,
            owner: None,
            kind: ItemKind::Setting(tos_model::SettingItem {
                kind: tos_model::SettingKind::Service,
                name: "AcmeSync".into(),
                payload: serde_json::json!({"name":"AcmeSync","display_name":"Acme Sync Service",
                    "description":null,"service_type":"own_process","start":"auto",
                    "error_control":"normal",
                    "exe":{"root":{"kind":"program_files"},"rel":"Acme\\AcmeSvc.exe"},
                    "args":[],"load_order_group":null,"dependencies":[],
                    "account":{"kind":"local_system"},"sid_type":"unrestricted",
                    "required_privileges":[],"parameters":[],"parameters_truncated":false}),
                streams: vec![],
            }),
        };
        let (base, calls) = counting(vec![Some(false), None]);
        let apply = |table: &[Box<dyn tos_model::Applier>]| {
            let a = table.iter().find(|a| a.can_apply(&item.kind)).unwrap();
            let mut steps = Steps::default();
            let r = a.apply(&item, None, &ctx, &mut steps);
            assert_eq!(r.status, ItemStatus::Manual, "{:?}", r.message);
            assert!(
                r.message
                    .as_deref()
                    .unwrap()
                    .contains("quyền tệp chương trình"),
                "{:?}",
                r.message
            );
            assert!(steps.0.is_empty());
        };
        let first = setting_appliers_with(base.clone());
        apply(&first);
        apply(&first);
        assert_eq!(*lock(&calls), 1, "một bảng: kiểm một lần");
        let second = setting_appliers_with(base);
        apply(&second);
        assert_eq!(*lock(&calls), 2, "bảng mới: kiểm lại");
    }

    /// Bốn loại tầng B, mỗi loại đúng một applier nhận, đúng tên của loại (hoàn tác tra theo tên).
    #[test]
    fn setting_appliers_take_tier_b_kinds() {
        use tos_model::{SettingItem, SettingKind};
        use tos_win::settings::{classes, service, shortcut, task};
        let all = setting_appliers();
        for (kind, name) in [
            (SettingKind::Service, service::NAME),
            (SettingKind::ScheduledTask, task::NAME),
            (SettingKind::Shortcut, shortcut::NAME),
            (SettingKind::ClassRegistration, classes::NAME),
        ] {
            let item = ItemKind::Setting(SettingItem {
                kind,
                name: "x".into(),
                payload: serde_json::Value::Null,
                streams: vec![],
            });
            let takers: Vec<_> = all
                .iter()
                .filter(|a| a.can_apply(&item))
                .map(|a| a.name())
                .collect();
            assert_eq!(takers, [name], "{kind:?}");
        }
    }
}
