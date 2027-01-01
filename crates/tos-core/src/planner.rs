//! Planner (P1-7): từ `Manifest` + `Plan` + thông tin máy đích ra danh sách việc theo thứ tự,
//! `ApplyContext`, các kiểm tra trước và ước tính thời gian.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use tos_model::{
    AppChoice, AppRecord, AppStrategy, ApplyContext, Arch, Check, CheckCode, CheckSeverity,
    ConflictPolicy, Item, ItemId, ItemKind, MachineInfo, Manifest, PathRoot, Plan, Preflight,
    RunContext, SettingItem, Sid, Tier, UserProfile,
};

use crate::app_apply::{Components, components};
use crate::tier_b::{AppInputs, AppPlan, PackageOrigin, plan_apps};

/// Bản dựng thấp nhất được hỗ trợ: Windows 10 22H2.
pub const MIN_BUILD: u32 = 19045;
/// Chi phí cố định cho mỗi file (mở, tạo, đặt ACL), dùng để ước tính.
const PER_FILE_MS: u64 = 5;

/// Máy đích; làn W thu thập (ProfileList, GetDiskFreeSpaceExW, RtlGetVersion, token admin).
#[derive(Clone, Debug)]
pub struct TargetMachine {
    pub info: MachineInfo,
    pub is_admin: bool,
    pub users: Vec<TargetUser>,
    /// Chữ ổ (hoa) → số byte trống.
    pub free_bytes: BTreeMap<char, u64>,
    pub program_files: String,
    pub program_files_x86: String,
    pub program_data: String,
    /// Ổ hệ thống và ổ có `Windows`, `Users` hoặc `Program Files` (xem `protected_drives`):
    /// mục `PathRoot::Drive` của manifest (không tin cậy) không được ghi vào các ổ này, vì với
    /// quyền admin nó ghi được vào `Windows\System32`, hồ sơ user khác, thư mục Startup.
    pub protected_drives: BTreeSet<char>,
    /// Ổ chứa journal: bản sao lưu file bị ghi đè nằm ở đây.
    pub journal_drive: char,
    /// Thư mục `ProfilesDirectory`: hồ sơ sắp tạo nằm ở đây (ADR 0009 mục 1).
    pub profiles_dir: String,
    /// Known Folder của user đích có nằm trong OneDrive; `Err` = không dò được. Thiếu SID = chưa
    /// dò (không sinh kiểm tra).
    pub onedrive_folders: BTreeMap<Sid, Result<bool, String>>,
    /// Chỗ mục cài đặt có luồng sẽ chiếm trên máy đích (ADR 0010 mục 5): `(ổ, byte)` theo thư
    /// mục thật của loại. `Err` hoặc thiếu mục → planner cộng cỡ luồng vào ổ hệ thống và cảnh báo.
    pub setting_space: BTreeMap<ItemId, Result<Vec<(char, u64)>, String>>,
}

/// SID đích của mục theo `plan.user_map`: `Some(None)` = mục của máy; `None` = chưa ánh xạ được
/// (planner tự báo thiếu ánh xạ).
pub fn target_sid_of(item: &Item, plan: &Plan, target: &TargetMachine) -> Option<Option<Sid>> {
    let Some(owner) = &item.owner else {
        return Some(None);
    };
    let account = plan
        .user_map
        .iter()
        .find(|m| &m.source == owner)
        .map(|m| m.target_account.as_str())?;
    target
        .users
        .iter()
        .find(|u| same_account(&u.account, account))
        .map(|u| Some(u.sid.clone()))
}

/// Dò ổ cần bảo vệ trong `letters`: ổ `%SystemDrive%` và ổ có `Windows`, `Users`,
/// `Program Files` ở gốc.
pub fn protected_drives(letters: impl IntoIterator<Item = char>) -> BTreeSet<char> {
    let system = std::env::var("SystemDrive")
        .ok()
        .and_then(|d| drive_letter(&d))
        .unwrap_or('C');
    let mut out = BTreeSet::from([system]);
    for c in letters {
        let c = c.to_ascii_uppercase();
        if ["Windows", "Users", "Program Files"]
            .iter()
            .any(|d| Path::new(&format!("{c}:\\{d}")).exists())
        {
            out.insert(c);
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct TargetUser {
    /// "MAY\\ten" hoặc "DOMAIN\\ten".
    pub account: String,
    pub sid: Sid,
    /// `None`: có tài khoản nhưng chưa đăng nhập lần nào nên chưa có hồ sơ.
    pub profile_dir: Option<String>,
}

/// Mỗi hồ sơ sắp tạo chiếm thêm chừng này trên ổ `ProfilesDirectory` (ADR 0009 mục 1).
pub const NEW_PROFILE_BYTES: u64 = 256 * 1024 * 1024;
/// Sau khi chép mà ổ còn dưới chừng này thì cảnh báo `low_space`.
pub const LOW_SPACE_MARGIN: u64 = 2 * 1024 * 1024 * 1024;

/// Đọc file đích sau khi đã dựng `ApplyContext` (ADR 0009 mục 1, "hàm planner thứ hai"): planner
/// không tự đọc đĩa. Bản thật: `win::WinProbe`.
pub trait DestProbe {
    /// Kích thước luồng chính của file đích đang có (`Ok(None)` = chưa có), không theo liên kết,
    /// để ước lượng bản sao lưu khi ghi đè. Không tính ADS.
    fn size(&self, path: &Path) -> Result<Option<u64>, String>;
    /// Tên các tiến trình đang giữ một trong `paths` (Restart Manager), gộp trùng.
    fn locked_by(&self, paths: &[PathBuf]) -> Result<Vec<String>, String>;

    // ---- Chặn chép nguyên khối trên máy đích (ADR 0014 mục 7, 2.2a; PR C2) --------------------
    // Mặc định **từ chối** (fail-closed): bản dò chưa cài phương thức nào thì app `CopyWhole` bị
    // chặn "không kiểm tra được máy mới", phần chạy quyền cao coi như có và ACL coi như không đạt.

    /// Tên (`DisplayName`) và nhà phát hành của mọi khóa Uninstall trên máy đích: HKLM, WOW6432Node
    /// và HKCU của từng user trong `users` (đã có hồ sơ). Lỗi đọc → `Err`, không coi là "chưa có".
    fn uninstall_names(&self, users: &[TargetUser]) -> Result<Vec<UninstallName>, String> {
        let _ = users;
        Err(NOT_PROBED.into())
    }
    /// Đường dẫn đã có trên máy đích (thư mục, file hay liên kết), không theo liên kết.
    fn exists(&self, path: &Path) -> Result<bool, String> {
        let _ = path;
        Err(NOT_PROBED.into())
    }
    /// Máy đích đã có đối tượng **cùng tên** chặn chép (ADR 0014 mục 2.3, 7): service cùng tên, task
    /// cùng đường dẫn, gốc Classes có giá trị `path` cùng tên (của máy, hoặc của `user` với mục
    /// user). Lối tắt và gốc Classes không có `path` → `Ok(false)` (không chặn).
    fn component_exists(&self, item: &SettingItem, user: Option<&Sid>) -> Result<bool, String> {
        let _ = (item, user);
        Err(NOT_PROBED.into())
    }
    /// Mục là phần chạy quyền cao (`tos_win::settings::guard::runs_elevated`).
    fn runs_elevated(&self, item: &SettingItem) -> bool {
        let _ = item;
        true
    }
    /// SDDL (đã đổi SID) đạt luật "cây chương trình" (`tos_win::settings::guard::sddl_secure`).
    fn sddl_secure(&self, sddl: &str) -> bool {
        let _ = sddl;
        false
    }

    // ---- Vòng áp app chép nguyên khối (ADR 0014 mục 2.10, 6; PR C3a) ----------------------------
    // Mặc định từ chối: service không đọc được phụ thuộc thì không tạo, phụ thuộc coi như thiếu.

    /// `dependencies` của mục service theo payload (tên service, hay `+Nhóm`). Payload hỏng → `Err`.
    fn service_dependencies(&self, item: &SettingItem) -> Result<Vec<String>, String> {
        let _ = item;
        Err(NOT_PROBED.into())
    }
    /// Máy đích đã có service `name` (chỉ đọc, `OpenServiceW`). Lỗi dò → `Err` (nơi gọi coi như thiếu).
    fn service_exists(&self, name: &str) -> Result<bool, String> {
        let _ = name;
        Err(NOT_PROBED.into())
    }
    /// Thứ tự tạo của mục `class_registration` (mục 6): type_lib 0, clsid 1, prog_id 2, file_ext 3;
    /// không đọc được → `None` (xếp sau).
    fn class_rank(&self, item: &SettingItem) -> Option<u8> {
        let _ = item;
        None
    }
}

/// Lý do lỗi của các phương thức dò mặc định của [`DestProbe`].
pub const NOT_PROBED: &str = "bản dò máy đích chưa hỗ trợ";

/// Một khóa Uninstall trên máy đích ([`DestProbe::uninstall_names`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallName {
    pub name: String,
    pub publisher: Option<String>,
}

/// Không `Clone`: `origin` có thể mang bằng chứng ghép đôi chỉ dùng một lần (ADR 0014 mục 2.9).
#[derive(Debug)]
pub struct Job {
    /// Thư mục trước (nông → sâu), rồi file, registry (theo thứ tự manifest), cài đặt.
    pub items: Vec<Item>,
    pub ctx: ApplyContext,
    /// Sắp theo mức rồi theo thứ tự khai báo của `CheckCode` (ADR 0009 mục 1).
    pub checks: Vec<Check>,
    /// Tài khoản đích có mục được chọn mà chưa có hồ sơ (`profile_create`): phải tạo hồ sơ rồi
    /// lập kế hoạch lại trước khi áp; mục của họ chưa có gốc trong `ctx`.
    pub create_profiles: Vec<TargetUser>,
    pub total_bytes: u64,
    pub estimate_secs: u64,
    /// Kế hoạch từng app có trong `Plan.apps` và trong gói (ADR 0014 mục 7, 8; PR C2): cách
    /// chuyển, thành phần theo `ItemId` (thứ tự `items`), lý do chặn trên máy đích.
    pub apps: Vec<AppPlan>,
    /// Nguồn gốc gói (ADR 0014 mục 2.9). Planner luôn đặt `PlainFile`; **bên mở gói** đặt lại khi
    /// có bằng chứng (PR C3), không suy từ gói hay thư mục.
    pub origin: PackageOrigin,
    /// Thông tin mục tầng B của `items` dò qua `DestProbe` (chạy quyền cao, thứ tự class, phụ thuộc
    /// service; PR C3a): vòng áp theo app (`crate::app_apply`) dùng.
    pub components: Components,
}

impl Job {
    /// Không còn kiểm tra mức `error`.
    pub fn can_start(&self) -> bool {
        self.checks
            .iter()
            .all(|c| c.severity != CheckSeverity::Error)
    }

    /// Áp được ngay: `can_start` và không còn hồ sơ phải tạo.
    pub fn ready_to_apply(&self) -> bool {
        self.can_start() && self.create_profiles.is_empty()
    }

    pub fn preflight(&self) -> Preflight {
        Preflight {
            checks: self.checks.clone(),
            total_bytes: self.total_bytes,
            estimate_secs: self.estimate_secs,
        }
    }

    /// `title` các kiểm tra mức `error`, nối bằng "; " (lời từ chối `start`).
    pub fn error_titles(&self) -> String {
        self.checks
            .iter()
            .filter(|c| c.severity == CheckSeverity::Error)
            .map(|c| c.title.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[derive(Default)]
struct Checks(Vec<Check>);

impl Checks {
    fn add(&mut self, code: CheckCode, severity: CheckSeverity, title: String, detail: String) {
        self.0.push(Check {
            code,
            severity,
            title,
            detail,
        });
    }
    fn error(&mut self, code: CheckCode, title: String, detail: impl Into<String>) {
        self.add(code, CheckSeverity::Error, title, detail.into());
    }
    fn warn(&mut self, code: CheckCode, title: String, detail: impl Into<String>) {
        self.add(code, CheckSeverity::Warning, title, detail.into());
    }
    fn has(&self, code: CheckCode) -> bool {
        self.0.iter().any(|c| c.code == code)
    }
}

/// Máy đích chỉ đổi được cách chuyển ứng dụng theo bảng ADR 0011 mục 1 (từ cách ghi trong gói).
/// `Skip`, `ManualOnly` luôn được; `Reinstall` từ `CopyWhole` cần `winget_id`.
fn strategy_allowed(rec: &AppRecord, want: AppStrategy) -> bool {
    use AppStrategy::*;
    match (rec.strategy, want) {
        (_, Skip | ManualOnly) => true,
        (CopyWhole, CopyWhole) | (Reinstall, Reinstall) => true,
        (CopyWhole, Reinstall) => rec.winget_id.is_some(),
        _ => false,
    }
}

/// ADR 0011 mục 1: cách chuyển ngoài bảng → `PlanInvalid`; `CopyWhole` mà gói hoặc `selected`
/// thiếu thành phần → `Warning` (không tự suy dữ liệu từ `install_dir`).
fn app_choices(manifest: &Manifest, plan: &Plan, checks: &mut Checks) {
    use CheckCode as C;
    let apps: BTreeMap<_, _> = manifest.apps.iter().map(|a| (&a.id, a)).collect();
    let in_package: BTreeSet<ItemId> = manifest.items.iter().map(|i| i.id).collect();
    let selected: BTreeSet<ItemId> = plan
        .selected
        .iter()
        .copied()
        .filter(|id| in_package.contains(id))
        .collect();
    for c in &plan.apps {
        let Some(rec) = apps.get(&c.app) else {
            continue; // đã báo ở "không có trong gói"
        };
        if !strategy_allowed(rec, c.strategy) {
            checks.error(
                C::PlanInvalid,
                format!("Ứng dụng {} không có dữ liệu cho cách chuyển này", rec.name),
                "Máy mới chỉ giữ cách chuyển máy cũ đã chọn, đổi sang cài tay hoặc bỏ qua. \
                 Chọn lại rồi kiểm tra lại.",
            );
            continue;
        }
        if c.strategy == AppStrategy::CopyWhole {
            let missing = rec
                .components
                .iter()
                .filter(|id| !selected.contains(id))
                .count();
            if missing > 0 {
                checks.warn(
                    C::Wholesale,
                    format!(
                        "Ứng dụng {} thiếu {missing} thành phần; có thể không chạy",
                        rec.name
                    ),
                    "Tích lại các thành phần của ứng dụng, hoặc chọn cài lại/cài tay.",
                );
            }
        }
    }
}

/// Như [`plan_with`] không đọc file đích: bản sao lưu khi ghi đè tính bằng kích thước file mới,
/// không có `locked_files`.
pub fn plan(manifest: &Manifest, plan: &Plan, target: &TargetMachine, bytes_per_sec: u64) -> Job {
    plan_with(manifest, plan, target, bytes_per_sec, None)
}

/// Lập kế hoạch và sinh mọi kiểm tra trước (ADR 0009 mục 1). Không sửa máy, không tự đọc đĩa:
/// mọi thông tin máy đích đến từ `target` và `probe`.
/// `bytes_per_sec`: tốc độ đường truyền ước lượng (ổ rời hoặc LAN).
pub fn plan_with(
    manifest: &Manifest,
    plan: &Plan,
    target: &TargetMachine,
    bytes_per_sec: u64,
    probe: Option<&dyn DestProbe>,
) -> Job {
    use CheckCode as C;
    let mut checks = Checks::default();

    if plan.package_id != manifest.package_id {
        checks.error(
            C::PlanInvalid,
            "Lựa chọn không thuộc gói dữ liệu này".into(),
            "Chọn lại mục từ gói đang mở.",
        );
    }

    let by_id: BTreeMap<_, _> = manifest.items.iter().map(|i| (i.id, i)).collect();
    let mut items = Vec::new();
    let mut unknown = Vec::new();
    for id in &plan.selected {
        match by_id.get(id) {
            Some(item) => items.push((*item).clone()),
            None => unknown.push(id.0.to_string()),
        }
    }
    let apps: BTreeMap<_, _> = manifest.apps.iter().map(|a| (&a.id, a)).collect();
    let unknown_apps = plan
        .apps
        .iter()
        .filter(|c| !apps.contains_key(&c.app))
        .count();
    if !unknown.is_empty() || unknown_apps > 0 {
        let mut detail = Vec::new();
        if !unknown.is_empty() {
            detail.push(format!(
                "{} mục (số {}) không có trong gói",
                unknown.len(),
                name_list(&unknown, "mục")
            ));
        }
        if unknown_apps > 0 {
            detail.push(format!("{unknown_apps} ứng dụng không có trong gói"));
        }
        checks.error(
            C::PlanInvalid,
            "Lựa chọn có mục không có trong gói".into(),
            format!("{}. Chọn lại rồi kiểm tra lại.", detail.join("; ")),
        );
    }
    app_choices(manifest, plan, &mut checks);

    let mut ctx = ApplyContext {
        roots: BTreeMap::from([
            (PathRoot::ProgramFiles, target.program_files.clone()),
            (PathRoot::ProgramFilesX86, target.program_files_x86.clone()),
            (PathRoot::ProgramData, target.program_data.clone()),
        ]),
        on_conflict: plan.on_conflict,
        // ADR 0010 mục 2: applier chỉ đọc base64 cũ trong payload khi gói bản 1.
        manifest_version: manifest.schema_version,
        // ADR 0014 mục 2.2: mã gói vào bản ghi của applier tầng B. `run_id` do bên áp đặt mỗi lần `start`.
        package_id: manifest.package_id.clone(),
        ..Default::default()
    };
    // Gốc hồ sơ sắp tạo: chỉ để tính chỗ trống, không vào `ctx`.
    let mut pending_roots: BTreeMap<PathRoot, String> = BTreeMap::new();
    let mut create_profiles: Vec<TargetUser> = Vec::new();
    let mut mapped: Vec<&TargetUser> = Vec::new();

    // User nguồn liên quan tới các mục đã chọn: chủ sở hữu hoặc gốc hồ sơ.
    let mut sources: Vec<&Sid> = items
        .iter()
        .flat_map(|i| [i.owner.as_ref(), profile_root(&i.kind)])
        .flatten()
        .collect();
    sources.sort();
    sources.dedup();
    for sid in sources {
        let src = manifest.users.iter().find(|u| &u.sid == sid);
        let name = src.map_or(sid.0.as_str(), |u| u.account.as_str());
        let Some(mapping) = plan.user_map.iter().find(|m| &m.source == sid) else {
            checks.error(
                C::TargetAccount,
                format!("Chưa chọn tài khoản trên máy mới cho {name}"),
                "Chọn tài khoản nhận dữ liệu của user này, hoặc bỏ các mục của user đó.",
            );
            continue;
        };
        let found: Vec<&TargetUser> = target
            .users
            .iter()
            .filter(|u| same_account(&u.account, &mapping.target_account))
            .collect();
        let dst = match found[..] {
            [dst] => dst,
            [] => {
                checks.error(
                    C::TargetAccount,
                    format!("Máy mới chưa có tài khoản {}", mapping.target_account),
                    "Hãy tạo tài khoản trước rồi kiểm tra lại.",
                );
                continue;
            }
            _ => {
                checks.error(
                    C::TargetAccount,
                    format!(
                        "Tên tài khoản {} khớp nhiều tài khoản trên máy mới",
                        mapping.target_account
                    ),
                    format!(
                        "Các tài khoản: {}. Hãy ghi rõ dạng MÁY\\tên.",
                        found
                            .iter()
                            .map(|u| u.account.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
                continue;
            }
        };
        mapped.push(dst);
        let Some(dst_dir) = &dst.profile_dir else {
            if !create_profiles.iter().any(|u| u.sid == dst.sid) {
                checks.add(
                    C::ProfileCreate,
                    CheckSeverity::Info,
                    format!("Sẽ tạo hồ sơ cho tài khoản {}", dst.account),
                    "Tài khoản này chưa đăng nhập lần nào trên máy mới; hồ sơ được tạo khi bắt đầu \
                     chép."
                        .into(),
                );
                create_profiles.push(dst.clone());
            }
            let planned = format!(
                "{}\\{}",
                target.profiles_dir.trim_end_matches('\\'),
                short_name(&dst.account)
            );
            pending_roots.insert(PathRoot::Profile(sid.clone()), planned);
            continue;
        };
        ctx.roots
            .insert(PathRoot::Profile(sid.clone()), dst_dir.clone());
        if dst.sid != *sid {
            ctx.sid_map.insert(sid.clone(), dst.sid.clone());
        }
        if let Some(UserProfile { profile_dir, .. }) = src {
            ctx.path_rewrites
                .extend(path_variants(profile_dir, dst_dir));
        }
    }

    // Chỗ trống theo ổ của thư mục đích (và ổ journal cho bản sao lưu khi ghi đè).
    let mut need: BTreeMap<char, u64> = BTreeMap::new();
    let mut total_bytes = Some(0u64);
    let mut overflow = false;
    let mut files = 0u64;
    let mut unsized_files = 0u64;
    // Mục cài đặt có luồng mà không ước lượng được chỗ (ADR 0010 mục 5).
    let mut unsized_settings = 0u64;
    let system_drive = drive_letter(&target.program_files).unwrap_or('C');
    // File đích sẽ bị ghi đè (đang có): kiểm tiến trình giữ file (`locked_files`).
    let mut overwritten: Vec<PathBuf> = Vec::new();
    let mut bad_drives: BTreeSet<char> = BTreeSet::new();
    let mut bad_dirs: BTreeSet<String> = BTreeSet::new();
    let mut add = |need: &mut BTreeMap<char, u64>, drive: char, n: u64| {
        let slot = need.entry(drive).or_default();
        match slot.checked_add(n) {
            Some(v) => *slot = v,
            None => overflow = true,
        }
    };
    if !create_profiles.is_empty() {
        match drive_letter(&target.profiles_dir) {
            Some(d) => add(
                &mut need,
                d,
                NEW_PROFILE_BYTES.saturating_mul(create_profiles.len() as u64),
            ),
            None => {
                bad_dirs.insert(target.profiles_dir.clone());
            }
        }
    }
    for item in &items {
        let (path, size) = match &item.kind {
            ItemKind::File(f) => (&f.path, f.size),
            ItemKind::Directory(d) => (&d.path, 0),
            ItemKind::Setting(s) if !s.streams.is_empty() => {
                let size = s
                    .streams
                    .iter()
                    .try_fold(0u64, |t, st| t.checked_add(st.size));
                let Some(size) = size else {
                    total_bytes = None; // tràn số: báo `plan_invalid` như file
                    continue;
                };
                match target.setting_space.get(&item.id) {
                    Some(Ok(parts)) => {
                        for (d, n) in parts {
                            add(&mut need, d.to_ascii_uppercase(), *n);
                        }
                    }
                    _ => {
                        unsized_settings += 1;
                        add(&mut need, system_drive, size);
                    }
                }
                if item.context == RunContext::User {
                    // Phiên user nhận luồng qua file staging của agent (ADR 0010 mục 6).
                    add(&mut need, target.journal_drive.to_ascii_uppercase(), size);
                }
                total_bytes = total_bytes.and_then(|t| t.checked_add(size));
                continue;
            }
            _ => continue,
        };
        files += u64::from(matches!(item.kind, ItemKind::File(_)));
        let root_dir = match &path.root {
            PathRoot::Drive(c) if target.protected_drives.contains(&c.to_ascii_uppercase()) => {
                // Không thêm gốc: `ApplyContext::resolve` sẽ từ chối mục này.
                bad_drives.insert(c.to_ascii_uppercase());
                continue;
            }
            PathRoot::Drive(c) => {
                let dir = format!("{}:\\", c.to_ascii_uppercase());
                ctx.roots.insert(path.root.clone(), dir.clone());
                dir
            }
            r => match ctx.roots.get(r).or_else(|| pending_roots.get(r)) {
                Some(d) => d.clone(),
                None => continue, // đã báo thiếu ánh xạ user ở trên
            },
        };
        match drive_letter(&root_dir) {
            Some(d) => add(&mut need, d, size),
            None => {
                bad_dirs.insert(root_dir);
            }
        }
        if plan.on_conflict == ConflictPolicy::Overwrite && matches!(item.kind, ItemKind::File(_)) {
            // Bản sao lưu của file sẽ bị ghi đè: kích thước file đích đang có; không đọc được
            // thì lấy kích thước file mới và báo.
            let backup = match (probe, ctx.resolve(path)) {
                (Some(probe), Ok(dst)) => match probe.size(&dst) {
                    Ok(Some(n)) => {
                        overwritten.push(dst);
                        n
                    }
                    Ok(None) => 0,
                    Err(_) => {
                        unsized_files += 1;
                        size
                    }
                },
                _ => size,
            };
            add(&mut need, target.journal_drive.to_ascii_uppercase(), backup);
        }
        total_bytes = total_bytes.and_then(|t| t.checked_add(size));
    }
    let total_bytes = total_bytes.unwrap_or_else(|| {
        overflow = true;
        u64::MAX
    });
    if overflow {
        checks.error(
            C::PlanInvalid,
            "Dung lượng ghi trong gói không hợp lệ (tràn số)".into(),
            "Gói có thể bị hỏng; tạo lại gói trên máy cũ.",
        );
    }
    for d in &bad_drives {
        checks.error(
            C::TargetPath,
            format!("Gói muốn ghi thẳng vào ổ {d}: (ổ có Windows/hồ sơ người dùng)"),
            "Không cho phép; bỏ các mục này khỏi lựa chọn.",
        );
    }
    for dir in &bad_dirs {
        checks.error(
            C::TargetPath,
            format!("Thư mục đích {dir} không nằm trên ổ đĩa cục bộ"),
            "Chỉ ghi được vào ổ cục bộ có chữ ổ.",
        );
    }
    let mut space = Vec::new();
    for (drive, bytes) in &need {
        match target.free_bytes.get(drive) {
            None => checks.error(
                C::TargetPath,
                format!("Máy mới không có ổ {drive}:"),
                "Bỏ các mục ghi vào ổ này hoặc gắn ổ rồi kiểm tra lại.",
            ),
            Some(&free) if free < *bytes => checks.error(
                C::LowSpace,
                format!("Ổ {drive}: trên máy mới thiếu chỗ"),
                format!(
                    "Cần khoảng {}, còn trống {}. Bỏ bớt mục hoặc dọn ổ {drive}: rồi kiểm tra lại.",
                    fmt_bytes(*bytes),
                    fmt_bytes(free)
                ),
            ),
            Some(&free) if free - bytes < LOW_SPACE_MARGIN => checks.warn(
                C::LowSpace,
                format!("Ổ {drive}: trên máy mới sẽ gần đầy"),
                format!(
                    "Sau khi chép chỉ còn khoảng {}; Windows cần chỗ trống để chạy ổn định.",
                    fmt_bytes(free - bytes)
                ),
            ),
            Some(&free) => space.push(format!(
                "Ổ {drive}: cần khoảng {}, còn trống {}",
                fmt_bytes(*bytes),
                fmt_bytes(free)
            )),
        }
    }
    if unsized_settings > 0 {
        checks.warn(
            C::LowSpace,
            format!("Không kiểm tra được chỗ cho {unsized_settings} cài đặt"),
            format!("Đã ước lượng bằng cỡ dữ liệu đi kèm, tính vào ổ {system_drive}:."),
        );
    }
    if unsized_files > 0 {
        checks.warn(
            C::LowSpace,
            format!("Không kiểm tra được kích thước {unsized_files} file sẽ bị ghi đè"),
            "Đã ước lượng bản sao lưu bằng kích thước file mới.",
        );
    }
    if !checks.has(C::LowSpace) {
        let detail = if space.is_empty() {
            "Không có file nào cần chép.".to_string()
        } else {
            format!("{}.", space.join("; "))
        };
        checks.add(
            C::LowSpace,
            CheckSeverity::Ok,
            "Đủ chỗ trống".into(),
            detail,
        );
    }

    let needs_admin = items
        .iter()
        .any(|i| i.context == tos_model::RunContext::Admin);
    if needs_admin && !target.is_admin {
        checks.error(
            C::Admin,
            "Cần chạy với quyền quản trị (admin) trên máy mới".into(),
            "Một số mục chỉ ghi được bằng quyền quản trị.",
        );
    } else {
        let title = if target.is_admin {
            "Đang chạy với quyền quản trị"
        } else {
            "Các mục đã chọn không cần quyền quản trị"
        };
        checks.add(C::Admin, CheckSeverity::Ok, title.into(), String::new());
    }

    let before = checks.0.len();
    if target.info.os_build < MIN_BUILD {
        checks.warn(
            C::WindowsVersion,
            "Máy mới chạy Windows cũ hơn Windows 10 22H2".into(),
            format!(
                "{} (bản dựng {}) chưa được hỗ trợ đầy đủ.",
                target.info.os_product, target.info.os_build
            ),
        );
    }
    if target.info.os_build < manifest.source.os_build {
        checks.warn(
            C::WindowsVersion,
            "Máy mới chạy Windows cũ hơn máy cũ".into(),
            "Một số cài đặt có thể không áp được.",
        );
    }
    if checks.0.len() == before {
        checks.add(
            C::WindowsVersion,
            CheckSeverity::Ok,
            "Phiên bản Windows trên máy mới được hỗ trợ".into(),
            format!(
                "{} (bản dựng {}).",
                target.info.os_product, target.info.os_build
            ),
        );
    }
    if target.info.arch != manifest.source.arch {
        checks.warn(
            C::Arch,
            format!(
                "Khác kiến trúc máy ({} → {})",
                arch_name(manifest.source.arch),
                arch_name(target.info.arch)
            ),
            "Ứng dụng chép nguyên khối có thể không chạy.",
        );
    }

    // App được chuyển (người dùng không đặt `skip`).
    let moved: Vec<(&AppChoice, &AppRecord)> = plan
        .apps
        .iter()
        .filter(|c| c.strategy != AppStrategy::Skip)
        .filter_map(|c| apps.get(&c.app).map(|a| (c, *a)))
        .collect();
    let names = |pick: &dyn Fn(&AppChoice, &AppRecord) -> bool| {
        let n: Vec<String> = moved
            .iter()
            .filter(|(c, a)| pick(c, a))
            .map(|(_, a)| a.name.clone())
            .collect();
        (n.len(), name_list(&n, "ứng dụng"))
    };
    let (n, list) =
        names(&|c, _| matches!(c.strategy, AppStrategy::Reinstall | AppStrategy::CopyWhole));
    if n > 0 {
        checks.add(
            C::License,
            CheckSeverity::Info,
            format!("{n} ứng dụng có thể cần đăng nhập hoặc kích hoạt lại bản quyền"),
            format!("{list}."),
        );
    }
    let (n, list) = names(&|c, _| c.strategy == AppStrategy::CopyWhole);
    if n > 0 {
        checks.warn(
            C::Wholesale,
            format!("{n} ứng dụng sẽ được chép nguyên khối"),
            format!("{list}. Có thể cần cài lại nếu không chạy."),
        );
    }
    let (n, list) = names(&|c, a| a.tier == Tier::Red || c.strategy == AppStrategy::ManualOnly);
    if n > 0 {
        checks.warn(
            C::Antivirus,
            format!("{n} ứng dụng phải cài tay trên máy mới"),
            format!(
                "{list}. Antivirus, driver hoặc bản quyền gắn máy không chuyển tự động được; \
                 việc cần làm có trong báo cáo sau khi chuyển."
            ),
        );
    }

    let in_onedrive = items
        .iter()
        .filter(|i| profile_root(&i.kind).is_some() && under_onedrive(&i.kind))
        .count();
    if in_onedrive > 0 {
        checks.warn(
            C::Onedrive,
            format!("{in_onedrive} mục nằm trong thư mục OneDrive"),
            "Nên đăng nhập OneDrive trên máy mới để tự tải về; chép tay dễ bị trùng. File chỉ có \
             trên mây đã bị bỏ qua lúc quét.",
        );
    }
    mapped.sort_by(|a, b| a.sid.cmp(&b.sid));
    mapped.dedup_by(|a, b| a.sid == b.sid);
    for u in &mapped {
        match target.onedrive_folders.get(&u.sid) {
            Some(Ok(true)) => checks.warn(
                C::Onedrive,
                format!("Thư mục của tài khoản {} đang đồng bộ OneDrive", u.account),
                "Tài liệu, Màn hình nền hoặc Ảnh nằm trong OneDrive: file chép vào sẽ bị tải lên.",
            ),
            Some(Err(_)) => checks.warn(
                C::Onedrive,
                format!("Không kiểm tra được OneDrive của tài khoản {}", u.account),
                String::new(),
            ),
            // `None`: không dò (user không có hồ sơ: chưa có Known Folder nào).
            Some(Ok(false)) | None => {}
        }
    }
    if let (Some(probe), false) = (probe, overwritten.is_empty()) {
        match probe.locked_by(&overwritten) {
            Ok(names) if names.is_empty() => {}
            Ok(names) => checks.warn(
                C::LockedFiles,
                "Có file sẽ bị ghi đè đang được chương trình khác mở".into(),
                format!(
                    "{}. Đóng các chương trình này trước khi bắt đầu, nếu không các file đó sẽ không \
                     ghi được.",
                    name_list(&names, "chương trình")
                ),
            ),
            Err(_) => checks.warn(
                C::LockedFiles,
                "Không kiểm tra được file sẽ bị ghi đè có đang mở không".into(),
                String::new(),
            ),
        }
    }

    let machine_bound = items
        .iter()
        .filter(|i| {
            let sddl = match &i.kind {
                ItemKind::File(f) => f.sddl.as_deref(),
                ItemKind::Directory(d) => d.sddl.as_deref(),
                ItemKind::RegistryKey(r) => r.sddl.as_deref(),
                ItemKind::Setting(_) => None,
            };
            sddl.is_some_and(has_machine_alias)
        })
        .count();
    if machine_bound > 0 {
        checks.warn(
            C::MachineAcl,
            format!("{machine_bound} mục có quyền (ACL) theo tài khoản riêng của máy/miền cũ"),
            "Bí danh LA, LG, DA, DU...; quyền đó có thể không đúng trên máy mới.",
        );
    }

    // Khóa registry theo vị trí trong manifest, không theo thứ tự chọn: collector xếp khóa cha
    // trước khóa con (`tos_win::regkey`, ADR 0013), applier áp đúng thứ tự đó.
    let position: BTreeMap<ItemId, usize> = manifest
        .items
        .iter()
        .enumerate()
        .map(|(n, i)| (i.id, n))
        .collect();
    items.sort_by_key(|i| match &i.kind {
        ItemKind::Directory(d) => (0, d.path.rel.split('\\').count()),
        ItemKind::File(_) => (1, 0),
        ItemKind::RegistryKey(_) => (2, position.get(&i.id).copied().unwrap_or(usize::MAX)),
        ItemKind::Setting(_) => (3, 0),
    });
    // Chặn chép nguyên khối trên máy đích (ADR 0014 mục 7, 2.2a): sau khi xếp `items` (thứ tự của
    // `AppPlan.items`), trước khi xếp kiểm tra.
    let homes: Vec<TargetUser> = mapped
        .iter()
        .filter(|u| u.profile_dir.is_some())
        .map(|u| (*u).clone())
        .collect();
    let app_plans = plan_apps(&AppInputs {
        manifest,
        plan,
        items: &items,
        ctx: &ctx,
        target,
        homes: &homes,
        probe,
    });
    copy_blocked_checks(&app_plans, &mut checks);
    let components = components(&items, probe);
    let mut checks = checks.0;
    checks.sort_by_key(|c| (c.severity, c.code));

    let estimate_ms = (total_bytes as u128 * 1000 / bytes_per_sec.max(1) as u128
        + files as u128 * PER_FILE_MS as u128)
        .min(u64::MAX as u128) as u64;
    Job {
        items,
        ctx,
        checks,
        create_profiles,
        total_bytes,
        estimate_secs: estimate_ms.div_ceil(1000),
        apps: app_plans,
        origin: PackageOrigin::PlainFile,
        components,
    }
}

/// `CopyBlocked` (ADR 0014 mục 7, 2.2a), `Warning`: một kiểm cho app bị chặn hẳn, một kiểm cho app chỉ
/// bị chặn phần chạy quyền cao. `detail` liệt kê "tên: lý do".
fn copy_blocked_checks(apps: &[AppPlan], checks: &mut Checks) {
    let lines = |pick: &dyn Fn(&AppPlan) -> Option<&String>| {
        apps.iter()
            .filter_map(|a| pick(a).map(|why| format!("{}: {why}", a.name)))
            .collect::<Vec<_>>()
    };
    let blocked = lines(&|a| a.blocked.as_ref());
    if !blocked.is_empty() {
        checks.warn(
            CheckCode::CopyBlocked,
            format!("{} ứng dụng không chép nguyên khối được", blocked.len()),
            format!(
                "{}. Chọn cài lại hoặc cài tay các ứng dụng này; dữ liệu đã chọn vẫn được chép.",
                list_lines(&blocked)
            ),
        );
    }
    let elevated = lines(&|a| a.elevated_blocked.as_ref());
    if !elevated.is_empty() {
        checks.warn(
            CheckCode::CopyBlocked,
            format!(
                "{} ứng dụng chép được nhưng dịch vụ, tác vụ chạy quyền cao phải làm tay",
                elevated.len()
            ),
            format!(
                "{}. Tệp chương trình vẫn được chép; dịch vụ, tác vụ, đăng ký lớp chạy quyền cao \
                 thành việc làm tay trong báo cáo.",
                list_lines(&elevated)
            ),
        );
    }
}

/// Như [`name_list`], nối bằng "; " (mỗi dòng đã có dấu phẩy bên trong).
fn list_lines(lines: &[String]) -> String {
    let mut s = lines
        .iter()
        .take(10)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if lines.len() > 10 {
        s.push_str(&format!(" và {} ứng dụng khác", lines.len() - 10));
    }
    s
}

/// Tối đa 10 tên, còn lại "và N <unit> khác".
fn name_list(names: &[String], unit: &str) -> String {
    let mut s = names
        .iter()
        .take(10)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > 10 {
        s.push_str(&format!(" và {} {unit} khác", names.len() - 10));
    }
    s
}

/// Mục nằm dưới `OneDrive` hoặc `OneDrive - <tổ chức>` ở gốc hồ sơ.
fn under_onedrive(kind: &ItemKind) -> bool {
    let rel = match kind {
        ItemKind::File(f) => &f.path.rel,
        ItemKind::Directory(d) => &d.path.rel,
        _ => return false,
    };
    let first = rel.split('\\').next().unwrap_or_default().to_lowercase();
    first == "onedrive" || first.starts_with("onedrive - ")
}

/// "MAY\\ten" → "ten".
fn short_name(account: &str) -> &str {
    account.rsplit('\\').next().unwrap_or(account)
}

/// Bí danh SID trong SDDL chỉ có nghĩa với máy hoặc miền đã sinh ra nó (Administrator/Guest
/// cục bộ, các nhóm của domain). Làn W mở rộng thành SID đầy đủ lúc thu thập; còn sót thì cảnh báo.
const MACHINE_ALIASES: &[&str] = &[
    "LA", "LG", "DA", "DU", "DG", "DC", "DD", "CA", "EA", "SA", "PA", "RS", "RO", "CN",
];

/// Chỉ xét chỗ đứng của người được cấp quyền: sau `O:`/`G:` và trường cuối của mỗi ACE
/// (các trường khác có chữ trùng, ví dụ quyền `DC`).
fn has_machine_alias(sddl: &str) -> bool {
    let is_alias = |t: &str| MACHINE_ALIASES.contains(&t);
    let owner_group = ["O:", "G:"].iter().any(|p| {
        sddl.find(p)
            .and_then(|i| sddl.get(i + 2..i + 4))
            .is_some_and(is_alias)
    });
    owner_group
        || sddl
            .split('(')
            .skip(1)
            .filter_map(|ace| ace.split(')').next())
            .any(|ace| ace.rsplit(';').next().is_some_and(is_alias))
}

fn profile_root(kind: &ItemKind) -> Option<&Sid> {
    let path = match kind {
        ItemKind::File(f) => &f.path,
        ItemKind::Directory(d) => &d.path,
        _ => return None,
    };
    match &path.root {
        PathRoot::Profile(sid) => Some(sid),
        _ => None,
    }
}

/// "MAY\\an" khớp "an" và "may\\AN" (tên tài khoản Windows không phân biệt hoa thường).
pub(crate) fn same_account(a: &str, b: &str) -> bool {
    let name = |s: &str| s.rsplit('\\').next().unwrap_or(s).to_lowercase();
    if a.contains('\\') && b.contains('\\') {
        a.to_lowercase() == b.to_lowercase()
    } else {
        name(a) == name(b)
    }
}

/// Đường dẫn hồ sơ cũ → mới ở 3 dạng hay gặp trong file cấu hình: `\`, `\\` (JSON) và `/`.
fn path_variants(old: &str, new: &str) -> Vec<(String, String)> {
    if old.eq_ignore_ascii_case(new) {
        return vec![];
    }
    vec![
        (old.to_string(), new.to_string()),
        (old.replace('\\', r"\\"), new.replace('\\', r"\\")),
        (old.replace('\\', "/"), new.replace('\\', "/")),
    ]
}

fn drive_letter(dir: &str) -> Option<char> {
    let mut c = dir.chars();
    match (c.next(), c.next()) {
        (Some(d), Some(':')) if d.is_ascii_alphabetic() => Some(d.to_ascii_uppercase()),
        _ => None,
    }
}

pub(crate) fn arch_name(a: Arch) -> &'static str {
    match a {
        Arch::X64 => "x64",
        Arch::Arm64 => "ARM64",
        Arch::X86 => "x86",
    }
}

/// "1,5 GB" (dấu phẩy thập phân kiểu Việt).
pub fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u]).replace('.', ",")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use tos_model::{
        AppId, ConflictPolicy, DirItem, FileItem, ItemId, LogicalPath, RunContext, SCHEMA_VERSION,
        UserMapping,
    };

    use super::*;

    pub(crate) const OLD: &str = "S-1-5-21-1-2-3-1001";
    pub(crate) const NEW: &str = "S-1-5-21-9-8-7-1002";

    fn machine(build: u32, arch: Arch) -> MachineInfo {
        MachineInfo {
            hostname: "MAY".into(),
            os_product: "Windows 11 Pro".into(),
            os_build: build,
            os_display_version: "24H2".into(),
            arch,
            locale: "vi-VN".into(),
        }
    }

    fn item(id: u64, kind: ItemKind) -> Item {
        Item {
            id: ItemId(id),
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: Some(Sid(OLD.into())),
            kind,
        }
    }

    fn file(rel: &str, size: u64, root: PathRoot) -> ItemKind {
        ItemKind::File(FileItem {
            path: LogicalPath::new(root, rel).unwrap(),
            size,
            attributes: 0x20,
            created_ft: 0,
            modified_ft: 0,
            sddl: None,
            alt_streams: vec![],
            blake3: None,
        })
    }

    fn dir(rel: &str) -> ItemKind {
        ItemKind::Directory(DirItem {
            path: LogicalPath::new(PathRoot::Profile(Sid(OLD.into())), rel).unwrap(),
            attributes: 0x10,
            sddl: None,
        })
    }

    pub(crate) fn fixture() -> (Manifest, Plan, TargetMachine) {
        let p = || PathRoot::Profile(Sid(OLD.into()));
        let manifest = Manifest {
            schema_version: SCHEMA_VERSION,
            base: None,
            presync: false,
            package_id: "abc".into(),
            created_unix: 0,
            source: machine(19045, Arch::X64),
            users: vec![UserProfile {
                sid: Sid(OLD.into()),
                account: r"MAYCU\an".into(),
                profile_dir: r"C:\Users\an".into(),
                is_domain: false,
            }],
            items: vec![
                item(1, file(r"Documents\a\b.txt", 3_000_000, p())),
                item(2, dir(r"Documents\a")),
                item(3, dir("Documents")),
                item(4, file("x.bin", 1_000_000, PathRoot::Drive('d'))),
                item(5, file("khong-chon.txt", 1, p())),
            ],
            apps: vec![],
        };
        let plan = Plan {
            package_id: "abc".into(),
            selected: vec![ItemId(1), ItemId(2), ItemId(3), ItemId(4)],
            user_map: vec![UserMapping {
                source: Sid(OLD.into()),
                target_account: "AN.TUAN".into(),
            }],
            apps: vec![],
            on_conflict: ConflictPolicy::KeepBoth,
        };
        let target = TargetMachine {
            info: machine(26100, Arch::X64),
            is_admin: true,
            users: vec![TargetUser {
                account: r"MAYMOI\an.tuan".into(),
                sid: Sid(NEW.into()),
                profile_dir: Some(r"C:\Users\an.tuan".into()),
            }],
            // Đủ rộng để không chạm ngưỡng `LOW_SPACE_MARGIN`; test cần thiếu chỗ thì tự đặt.
            free_bytes: BTreeMap::from([('C', 100 << 30), ('D', 100 << 30)]),
            program_files: r"C:\Program Files".into(),
            program_files_x86: r"C:\Program Files (x86)".into(),
            program_data: r"C:\ProgramData".into(),
            protected_drives: BTreeSet::from(['C']),
            journal_drive: 'C',
            profiles_dir: r"C:\Users".into(),
            onedrive_folders: BTreeMap::new(),
            setting_space: BTreeMap::new(),
        };
        (manifest, plan, target)
    }

    /// (mã, mức, tiêu đề + nội dung) của mọi kiểm tra.
    fn all(job: &Job) -> Vec<(CheckCode, CheckSeverity, String)> {
        job.checks
            .iter()
            .map(|c| (c.code, c.severity, format!("{} | {}", c.title, c.detail)))
            .collect()
    }

    /// Kiểm tra mức `error`: (mã, tiêu đề + nội dung).
    fn blockers(job: &Job) -> Vec<(CheckCode, String)> {
        all(job)
            .into_iter()
            .filter(|c| c.1 == CheckSeverity::Error)
            .map(|c| (c.0, c.2))
            .collect()
    }

    fn has(b: &[(CheckCode, String)], code: CheckCode, text: &str) -> bool {
        b.iter().any(|(c, m)| *c == code && m.contains(text))
    }

    #[test]
    fn builds_context_order_and_estimate() {
        let (m, p, t) = fixture();
        let job = plan(&m, &p, &t, 1_000_000);
        assert!(job.can_start(), "{:?}", job.checks);
        // Chỉ các mã "luôn có", đều đạt.
        assert_eq!(
            all(&job).iter().map(|c| (c.0, c.1)).collect::<Vec<_>>(),
            [
                (CheckCode::LowSpace, CheckSeverity::Ok),
                (CheckCode::Admin, CheckSeverity::Ok),
                (CheckCode::WindowsVersion, CheckSeverity::Ok),
            ],
            "{:?}",
            job.checks
        );
        let ids: Vec<u64> = job.items.iter().map(|i| i.id.0).collect();
        assert_eq!(ids, [3, 2, 1, 4]);
        assert_eq!(
            job.ctx.roots[&PathRoot::Profile(Sid(OLD.into()))],
            r"C:\Users\an.tuan"
        );
        assert_eq!(job.ctx.roots[&PathRoot::Drive('d')], r"D:\");
        assert_eq!(job.ctx.sid_map[&Sid(OLD.into())], Sid(NEW.into()));
        assert_eq!(
            job.ctx.path_rewrites,
            [
                (r"C:\Users\an".into(), r"C:\Users\an.tuan".into()),
                (r"C:\\Users\\an".into(), r"C:\\Users\\an.tuan".into()),
                ("C:/Users/an".into(), "C:/Users/an.tuan".into()),
            ]
        );
        assert_eq!(job.total_bytes, 4_000_000);
        // 4 s dữ liệu + 2 file × 5 ms.
        assert_eq!(job.estimate_secs, 5);
    }

    /// Mọi blocker cũ của planner còn nguyên, mang đúng mã và mức `error` (ADR 0009 mục 1).
    #[test]
    fn blockers_for_space_admin_users_and_ids() {
        let (m, mut p, mut t) = fixture();
        t.free_bytes.insert('C', 1000);
        t.free_bytes.remove(&'D');
        t.is_admin = false;
        p.selected.push(ItemId(99));
        p.selected.push(ItemId(98));
        let job = plan(&m, &p, &t, 1);
        let b = blockers(&job);
        assert!(!job.can_start());
        assert!(
            has(&b, CheckCode::LowSpace, "Ổ C: trên máy mới thiếu chỗ"),
            "{b:?}"
        );
        assert!(has(&b, CheckCode::TargetPath, "không có ổ D:"), "{b:?}");
        assert!(has(&b, CheckCode::Admin, "quản trị"), "{b:?}");
        // Một kiểm tra cho cả nhóm mục lạ, nêu số mục.
        let invalid: Vec<_> = b.iter().filter(|c| c.0 == CheckCode::PlanInvalid).collect();
        assert_eq!(invalid.len(), 1, "{b:?}");
        assert!(invalid[0].1.contains("2 mục (số 99, 98)"), "{b:?}");
        assert!(
            !all(&job)
                .iter()
                .any(|c| c.0 == CheckCode::Admin && c.1 == CheckSeverity::Ok)
        );

        let (m, mut p, mut t) = fixture();
        p.package_id = "khac".into();
        assert!(has(
            &blockers(&plan(&m, &p, &t, 1)),
            CheckCode::PlanInvalid,
            "không thuộc gói"
        ));
        let (_, mut p, _) = fixture();
        p.user_map[0].target_account = "khach".into();
        let b = blockers(&plan(&m, &p, &t, 1));
        assert!(
            has(&b, CheckCode::TargetAccount, "chưa có tài khoản khach"),
            "{b:?}"
        );
        p.user_map.clear();
        let b = blockers(&plan(&m, &p, &t, 1));
        assert!(has(&b, CheckCode::TargetAccount, r"MAYCU\an"), "{b:?}");

        // Chưa có hồ sơ: không còn là blocker mà là `profile_create` (info).
        let (_, p, _) = fixture();
        t.users[0].profile_dir = None;
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start(), "{:?}", job.checks);
        assert!(!job.ready_to_apply());
        assert!(all(&job).iter().any(|c| c.0 == CheckCode::ProfileCreate
            && c.1 == CheckSeverity::Info
            && c.2.contains(r"Sẽ tạo hồ sơ cho tài khoản MAYMOI\an.tuan")));
        assert_eq!(job.create_profiles.len(), 1);
        assert!(
            !job.ctx
                .roots
                .contains_key(&PathRoot::Profile(Sid(OLD.into()))),
            "chưa có hồ sơ thì chưa có gốc để áp"
        );
    }

    /// Hồ sơ sắp tạo: mục của user đó và 256 MiB mỗi hồ sơ tính vào ổ `ProfilesDirectory`.
    fn setting(id: u64, context: RunContext, size: u64) -> Item {
        Item {
            id: ItemId(id),
            group: "Cài đặt".into(),
            context,
            owner: (context == RunContext::User).then(|| Sid(OLD.into())),
            kind: ItemKind::Setting(tos_model::SettingItem {
                kind: tos_model::SettingKind::Font,
                name: format!("mục {id}"),
                payload: serde_json::json!({"stream": "file"}),
                streams: vec![tos_model::SettingStream {
                    name: "file".into(),
                    size,
                    source: LogicalPath::new(PathRoot::Drive('C'), r"Windows\Fonts\a.ttf").unwrap(),
                }],
            }),
        }
    }

    /// ADR 0010 mục 5: chỗ của luồng cài đặt theo `setting_space`; thiếu/lỗi → ổ hệ thống và
    /// cảnh báo; mục phiên user cộng thêm file staging vào ổ journal. `manifest_version` vào ctx.
    #[test]
    fn setting_streams_space_staging_and_version() {
        let (mut m, mut p, mut t) = fixture();
        m.items.push(setting(6, RunContext::Admin, 1_500));
        m.items.push(setting(7, RunContext::User, 2_000));
        p.selected.extend([ItemId(6), ItemId(7)]);
        assert_eq!(target_sid_of(&m.items[5], &p, &t), Some(None));
        assert_eq!(
            target_sid_of(&m.items[6], &p, &t),
            Some(Some(Sid(NEW.into())))
        );
        t.setting_space.insert(ItemId(6), Ok(vec![('d', 1_500)]));
        t.free_bytes.insert('D', 1_000_000 + 1_500 - 1);
        let b = blockers(&plan(&m, &p, &t, 1));
        assert!(has(&b, CheckCode::LowSpace, "Ổ D:"), "{b:?}");

        // Ổ C: file 3 MB + mục 7 không ước lượng được (2 000, ổ hệ thống) + staging (2 000).
        t.free_bytes.insert('D', u64::MAX / 4);
        t.free_bytes.insert('C', 3_000_000 + 4_000 - 1);
        let b = blockers(&plan(&m, &p, &t, 1));
        assert!(has(&b, CheckCode::LowSpace, "Ổ C:"), "{b:?}");
        t.free_bytes
            .insert('C', 3_000_000 + 4_000 + LOW_SPACE_MARGIN);
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start(), "{:?}", job.checks);
        assert!(
            all(&job).iter().any(|c| c.0 == CheckCode::LowSpace
                && c.1 == CheckSeverity::Warning
                && c.2.contains("Không kiểm tra được chỗ cho 1 cài đặt")),
            "{:?}",
            job.checks
        );
        assert_eq!(job.total_bytes, 4_000_000 + 3_500);
        assert_eq!(job.ctx.manifest_version, SCHEMA_VERSION);

        // `Err` của `setting_space` cũng tính vào ổ hệ thống.
        t.setting_space
            .insert(ItemId(7), Err("không dò được".into()));
        assert!(
            all(&plan(&m, &p, &t, 1))
                .iter()
                .any(|c| c.2.contains("Không kiểm tra được chỗ cho 1 cài đặt"))
        );
    }

    #[test]
    fn profile_create_space_counts_on_profiles_drive() {
        let (m, p, mut t) = fixture();
        t.users[0].profile_dir = None;
        t.profiles_dir = r"D:\Users".into();
        t.free_bytes
            .insert('D', NEW_PROFILE_BYTES + 3_000_000 + 1_000_000 - 1);
        t.free_bytes.insert('C', u64::MAX);
        let b = blockers(&plan(&m, &p, &t, 1));
        assert!(has(&b, CheckCode::LowSpace, "Ổ D:"), "{b:?}");
        t.free_bytes
            .insert('D', NEW_PROFILE_BYTES + 4_000_000 + LOW_SPACE_MARGIN);
        assert!(plan(&m, &p, &t, 1).can_start());
    }

    #[test]
    fn low_space_margin_warning_and_ok_detail() {
        let (m, p, mut t) = fixture();
        t.free_bytes.insert('C', 3_000_000 + LOW_SPACE_MARGIN - 1);
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start());
        let c = all(&job);
        assert!(
            c.iter().any(|c| c.0 == CheckCode::LowSpace
                && c.1 == CheckSeverity::Warning
                && c.2.contains("Ổ C:")),
            "{c:?}"
        );
        assert!(
            !c.iter()
                .any(|c| c.0 == CheckCode::LowSpace && c.1 == CheckSeverity::Ok),
            "có cảnh báo thì không có dấu tích"
        );
        let (m, p, mut t) = fixture();
        t.free_bytes = BTreeMap::from([('C', u64::MAX / 2), ('D', u64::MAX / 2)]);
        let ok = all(&plan(&m, &p, &t, 1))
            .into_iter()
            .find(|c| c.0 == CheckCode::LowSpace)
            .unwrap();
        assert_eq!(ok.1, CheckSeverity::Ok);
        assert!(ok.2.starts_with("Đủ chỗ trống | Ổ C: cần khoảng"), "{ok:?}");
        assert!(ok.2.contains("; Ổ D:"), "{ok:?}");
    }

    /// `DestProbe` giả: kích thước cố định cho mọi file đích, và kết quả Restart Manager.
    struct Probe {
        size: Result<Option<u64>, String>,
        locked: Result<Vec<String>, String>,
        asked: std::cell::RefCell<Vec<PathBuf>>,
    }

    impl Probe {
        fn new(size: Result<Option<u64>, String>) -> Self {
            Self {
                size,
                locked: Ok(vec![]),
                asked: Default::default(),
            }
        }
    }

    impl DestProbe for Probe {
        fn size(&self, _: &Path) -> Result<Option<u64>, String> {
            self.size.clone()
        }
        fn locked_by(&self, paths: &[PathBuf]) -> Result<Vec<String>, String> {
            self.asked.borrow_mut().extend_from_slice(paths);
            self.locked.clone()
        }
    }

    /// Bản sao lưu khi ghi đè tính theo kích thước file đích đang có (ADR 0009 mục 1).
    #[test]
    fn overwrite_backup_uses_existing_dest_size() {
        let (m, mut p, mut t) = fixture();
        p.on_conflict = ConflictPolicy::Overwrite;
        // C cần 3 MB file mới + sao lưu; D 1 MB.
        t.free_bytes.insert('C', 3_000_100);
        let job = plan_with(&m, &p, &t, 1, Some(&Probe::new(Ok(Some(10)))));
        assert!(job.can_start(), "{:?}", job.checks);
        assert!(plan_with(&m, &p, &t, 1, Some(&Probe::new(Ok(None)))).can_start());
        // Không có probe: cận trên cũ (kích thước file mới) → thiếu chỗ ở C.
        assert!(!plan(&m, &p, &t, 1).can_start());
        // Không đọc được: lấy kích thước file mới và báo.
        let job = plan_with(&m, &p, &t, 1, Some(&Probe::new(Err("x".into()))));
        assert!(!job.can_start());
        assert!(
            all(&job).iter().any(|c| c.0 == CheckCode::LowSpace
                && c.1 == CheckSeverity::Warning
                && c.2.contains("Không kiểm tra được kích thước 2 file")),
            "{:?}",
            job.checks
        );
    }

    /// `locked_files` (ADR 0009 mục 1): chỉ khi ghi đè, chỉ hỏi file đích đang có, mức warning,
    /// `detail` nêu tối đa 10 tên.
    #[test]
    fn locked_files_only_for_existing_files_on_overwrite() {
        let (m, mut p, t) = fixture();
        let locked = |p: &Plan, probe: &Probe| {
            all(&plan_with(&m, p, &t, 1, Some(probe)))
                .into_iter()
                .filter(|c| c.0 == CheckCode::LockedFiles)
                .collect::<Vec<_>>()
        };
        let names: Vec<String> = (1..=12).map(|i| format!("app{i}.exe")).collect();
        let mut busy = Probe::new(Ok(Some(1)));
        busy.locked = Ok(names);
        assert!(locked(&p, &busy).is_empty(), "keep_both: không ghi đè");
        assert!(busy.asked.borrow().is_empty());

        p.on_conflict = ConflictPolicy::Overwrite;
        let c = locked(&p, &busy);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].1, CheckSeverity::Warning);
        assert!(c[0].2.contains("app10.exe và 2 chương trình khác"), "{c:?}");
        assert_eq!(busy.asked.borrow().len(), 2, "hai file trong fixture");

        let mut fresh = Probe::new(Ok(None));
        fresh.locked = Ok(vec!["x.exe".into()]);
        assert!(locked(&p, &fresh).is_empty(), "file đích chưa có");
        assert!(fresh.asked.borrow().is_empty());

        assert!(
            locked(&p, &Probe::new(Ok(Some(1)))).is_empty(),
            "không ai giữ"
        );
        let mut broken = Probe::new(Ok(Some(1)));
        broken.locked = Err("RmStartSession".into());
        let c = locked(&p, &broken);
        assert_eq!(c.len(), 1);
        assert!(
            c[0].2.starts_with("Không kiểm tra được file sẽ bị ghi đè"),
            "{c:?}"
        );
    }

    fn app(id: u64, name: &str, tier: Tier) -> AppRecord {
        AppRecord {
            runtimes: Default::default(),
            main_exe: Default::default(),
            install_tree: Default::default(),
            id: AppId(id),
            name: name.into(),
            version: None,
            publisher: None,
            install_dir: None,
            sources: vec![],
            winget_id: None,
            tier,
            reasons: vec![],
            strategy: AppStrategy::Reinstall,
            components: vec![],
            scope: None,
            arch: None,
            winget_match: None,
            rule: None,
            guessed: vec![],
            sensitive: vec![],
            blocks: vec![],
            notes: vec![],
        }
    }

    /// Máy cũ chọn chép nguyên khối: gói ghi `CopyWhole` (`Manifest::narrowed`).
    fn whole(mut a: AppRecord) -> AppRecord {
        a.strategy = AppStrategy::CopyWhole;
        a
    }

    /// ADR 0011 mục 1: ma trận cách chuyển máy đích được chọn theo cách ghi trong gói; ngoài bảng
    /// → `PlanInvalid`. `CopyWhole` thiếu thành phần (ngoài gói hoặc bỏ chọn) → `Warning`.
    #[test]
    fn app_strategy_matrix_and_missing_components() {
        use AppStrategy::*;
        let (mut m, mut p, t) = fixture();
        for (n, (pkg, want, winget, ok)) in [
            (CopyWhole, CopyWhole, false, true),
            (CopyWhole, Reinstall, true, true),
            (CopyWhole, Reinstall, false, false),
            (CopyWhole, ManualOnly, false, true),
            (CopyWhole, Skip, false, true),
            (Reinstall, Reinstall, true, true),
            (Reinstall, CopyWhole, true, false),
            (Reinstall, ManualOnly, true, true),
            (Reinstall, Skip, true, true),
            (ManualOnly, ManualOnly, false, true),
            (ManualOnly, Skip, false, true),
            (ManualOnly, CopyWhole, false, false),
            (ManualOnly, Reinstall, true, false),
        ]
        .into_iter()
        .enumerate()
        {
            let mut a = app(1, "Zalo", Tier::Yellow);
            a.strategy = pkg;
            a.winget_id = winget.then(|| "Zalo.Zalo".into());
            m.apps = vec![a];
            p.apps = vec![AppChoice {
                launch_check: true,
                app: AppId(1),
                strategy: want,
            }];
            let job = plan(&m, &p, &t, 1);
            let bad = has(
                &blockers(&job),
                CheckCode::PlanInvalid,
                "Ứng dụng Zalo không có dữ liệu cho cách chuyển này",
            );
            assert_eq!(bad, !ok, "ca {n}: {pkg:?} → {want:?}");
        }

        // Thành phần: 1 đã chọn, 5 có trong gói nhưng bỏ chọn, 99 không có trong gói.
        let mut a = whole(app(1, "Zalo", Tier::Yellow));
        a.components = vec![ItemId(1), ItemId(5), ItemId(99)];
        m.apps = vec![a];
        p.apps = vec![AppChoice {
            launch_check: true,
            app: AppId(1),
            strategy: CopyWhole,
        }];
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start());
        let c = all(&job);
        assert!(
            c.iter().any(|x| x.0 == CheckCode::Wholesale
                && x.1 == CheckSeverity::Warning
                && x.2
                    .starts_with("Ứng dụng Zalo thiếu 2 thành phần; có thể không chạy")),
            "{c:?}"
        );
        p.selected.push(ItemId(5));
        a = m.apps[0].clone();
        a.components.pop();
        m.apps = vec![a];
        let c = all(&plan(&m, &p, &t, 1));
        assert!(!c.iter().any(|x| x.2.contains("thiếu")), "{c:?}");
        // Cài tay: không cảnh báo thiếu thành phần.
        p.apps[0].strategy = ManualOnly;
        p.selected.retain(|id| id.0 != 5);
        let c = all(&plan(&m, &p, &t, 1));
        assert!(!c.iter().any(|x| x.2.contains("thiếu")), "{c:?}");
    }

    #[test]
    fn app_checks_license_wholesale_antivirus() {
        let (mut m, mut p, t) = fixture();
        m.apps = vec![
            whole(app(1, "Zalo", Tier::Yellow)),
            whole(app(2, "Foxit Reader", Tier::Yellow)),
            app(3, "Kaspersky", Tier::Red),
            app(4, "VLC", Tier::Green),
            app(5, "Bỏ qua", Tier::Red),
        ];
        p.apps = vec![
            AppChoice {
                launch_check: true,
                app: AppId(1),
                strategy: AppStrategy::CopyWhole,
            },
            AppChoice {
                launch_check: true,
                app: AppId(2),
                strategy: AppStrategy::CopyWhole,
            },
            AppChoice {
                launch_check: true,
                app: AppId(3),
                strategy: AppStrategy::ManualOnly,
            },
            AppChoice {
                launch_check: true,
                app: AppId(4),
                strategy: AppStrategy::Reinstall,
            },
            AppChoice {
                launch_check: true,
                app: AppId(5),
                strategy: AppStrategy::Skip,
            },
        ];
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start());
        let c = all(&job);
        let find = |code| c.iter().find(|x| x.0 == code).cloned().unwrap();
        let lic = find(CheckCode::License);
        assert_eq!(lic.1, CheckSeverity::Info);
        assert!(
            lic.2.contains("3 ứng dụng") && lic.2.contains("Zalo, Foxit Reader, VLC"),
            "{lic:?}"
        );
        let w = find(CheckCode::Wholesale);
        assert_eq!(
            (w.1, w.2.as_str()),
            (
                CheckSeverity::Warning,
                "2 ứng dụng sẽ được chép nguyên khối | Zalo, Foxit Reader. Có thể cần cài lại nếu không chạy."
            )
        );
        let av = find(CheckCode::Antivirus);
        assert_eq!(av.1, CheckSeverity::Warning);
        assert!(av.2.starts_with("1 ứng dụng phải cài tay") && av.2.contains("Kaspersky"));
        assert!(
            !c.iter().any(|x| x.2.contains("Bỏ qua")),
            "app đặt skip không tính"
        );

        // Hơn 10 tên: "và N ứng dụng khác"; app không có trong gói: plan_invalid.
        m.apps = (1..=12)
            .map(|i| app(i, &format!("A{i}"), Tier::Green))
            .collect();
        p.apps = (1..=13)
            .map(|i| AppChoice {
                launch_check: true,
                app: AppId(i),
                strategy: AppStrategy::Reinstall,
            })
            .collect();
        let job = plan(&m, &p, &t, 1);
        assert!(
            all(&job)
                .iter()
                .any(|x| x.0 == CheckCode::License && x.2.contains("A10 và 2 ứng dụng khác"))
        );
        assert!(has(
            &blockers(&job),
            CheckCode::PlanInvalid,
            "1 ứng dụng không có trong gói"
        ));
    }

    #[test]
    fn onedrive_items_and_target_folders() {
        let (mut m, mut p, mut t) = fixture();
        let root = || PathRoot::Profile(Sid(OLD.into()));
        m.items.push(item(6, file(r"OneDrive\a.txt", 1, root())));
        m.items
            .push(item(7, file(r"OneDrive - Cong Ty\b.txt", 1, root())));
        m.items
            .push(item(8, file(r"OneDriveKhac\c.txt", 1, root())));
        p.selected.extend([ItemId(6), ItemId(7), ItemId(8)]);
        let c = all(&plan(&m, &p, &t, 1));
        let od: Vec<_> = c.iter().filter(|x| x.0 == CheckCode::Onedrive).collect();
        assert_eq!(od.len(), 1, "{c:?}");
        assert!(
            od[0].2.starts_with("2 mục nằm trong thư mục OneDrive"),
            "{od:?}"
        );

        t.onedrive_folders.insert(Sid(NEW.into()), Ok(true));
        let c = all(&plan(&m, &p, &t, 1));
        assert!(
            c.iter()
                .any(|x| x.0 == CheckCode::Onedrive && x.2.contains("đang đồng bộ OneDrive"))
        );
        t.onedrive_folders
            .insert(Sid(NEW.into()), Err("lỗi".into()));
        let c = all(&plan(&m, &p, &t, 1));
        assert!(c.iter().any(|x| x.0 == CheckCode::Onedrive
            && x.1 == CheckSeverity::Warning
            && x.2.starts_with("Không kiểm tra được OneDrive")));
    }

    /// JSON mẫu của ADR 0009 mục 1 (low_space, wholesale, admin) là kết quả mong đợi.
    #[test]
    fn matches_adr_sample_checks() {
        const GB: u64 = 1024 * 1024 * 1024;
        let (mut m, mut p, mut t) = fixture();
        let ItemKind::File(f) = &mut m.items[0].kind else {
            unreachable!()
        };
        f.size = 120 * GB - 1_000_000;
        t.free_bytes.insert('C', 80 * GB + GB / 2);
        m.apps = vec![
            whole(app(1, "Zalo", Tier::Yellow)),
            whole(app(2, "Foxit Reader", Tier::Yellow)),
        ];
        p.apps = vec![
            AppChoice {
                launch_check: true,
                app: AppId(1),
                strategy: AppStrategy::CopyWhole,
            },
            AppChoice {
                launch_check: true,
                app: AppId(2),
                strategy: AppStrategy::CopyWhole,
            },
        ];
        let job = plan(&m, &p, &t, 1);
        let sample: Vec<Check> = serde_json::from_str(
            r#"[
    {"code":"low_space","severity":"error","title":"Ổ C: trên máy mới thiếu chỗ",
     "detail":"Cần khoảng 120,0 GB, còn trống 80,5 GB. Bỏ bớt mục hoặc dọn ổ C: rồi kiểm tra lại."},
    {"code":"wholesale","severity":"warning","title":"2 ứng dụng sẽ được chép nguyên khối",
     "detail":"Zalo, Foxit Reader. Có thể cần cài lại nếu không chạy."},
    {"code":"admin","severity":"ok","title":"Đang chạy với quyền quản trị","detail":""}
  ]"#,
        )
        .unwrap();
        let got: Vec<&Check> = job
            .checks
            .iter()
            .filter(|c| {
                matches!(
                    c.code,
                    CheckCode::LowSpace | CheckCode::Wholesale | CheckCode::Admin
                )
            })
            .collect();
        assert_eq!(got, sample.iter().collect::<Vec<_>>());
        assert_eq!(job.error_titles(), "Ổ C: trên máy mới thiếu chỗ");
        let pf = job.preflight();
        assert_eq!(
            (pf.total_bytes, pf.estimate_secs),
            (job.total_bytes, job.estimate_secs)
        );
    }

    #[test]
    fn checks_sorted_by_severity_then_code() {
        let (m, mut p, mut t) = fixture();
        t.info = machine(19044, Arch::Arm64);
        t.is_admin = false;
        p.user_map[0].target_account = "khach".into();
        let job = plan(&m, &p, &t, 1);
        let keys: Vec<_> = job.checks.iter().map(|c| (c.severity, c.code)).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        assert_eq!(keys[0].0, CheckSeverity::Error);
    }

    #[test]
    fn drive_items_never_target_system_drives() {
        let (mut m, mut p, t) = fixture();
        m.items.push(item(
            6,
            file(r"Windows\System32\evil.dll", 1, PathRoot::Drive('c')),
        ));
        p.selected.push(ItemId(6));
        let job = plan(&m, &p, &t, 1);
        let b = blockers(&job);
        assert!(has(&b, CheckCode::TargetPath, "ổ C:"), "{b:?}");
        assert!(has(&b, CheckCode::TargetPath, "Không cho phép"), "{b:?}");
        assert!(!job.ctx.roots.contains_key(&PathRoot::Drive('c')));
        assert!(job.ctx.roots.contains_key(&PathRoot::Drive('d')));
        let evil = job.items.iter().find(|i| i.id == ItemId(6)).unwrap();
        let ItemKind::File(f) = &evil.kind else {
            unreachable!()
        };
        assert!(job.ctx.resolve(&f.path).is_err(), "resolve phải từ chối");
    }

    #[test]
    fn protected_drives_includes_this_system_drive() {
        let sys = std::env::var("SystemDrive").unwrap_or("C:".into());
        let c = sys.chars().next().unwrap().to_ascii_uppercase();
        assert!(protected_drives([c]).contains(&c));
    }

    #[test]
    fn ambiguous_account_overflow_and_backup_space() {
        let (m, p, mut t) = fixture();
        t.users.push(TargetUser {
            account: r"CONGTY\an.tuan".into(),
            sid: Sid("S-1-5-21-5-5-5-1100".into()),
            profile_dir: Some(r"C:\Users\an.tuan.CONGTY".into()),
        });
        let b = plan(&m, &p, &t, 1);
        assert!(
            has(
                &blockers(&b),
                CheckCode::TargetAccount,
                "khớp nhiều tài khoản"
            ),
            "{:?}",
            b.checks
        );
        let mut p2 = p.clone();
        p2.user_map[0].target_account = r"MAYMOI\an.tuan".into();
        assert!(plan(&m, &p2, &t, 1).can_start());

        let (mut m, p, t) = fixture();
        for (i, it) in m.items.iter_mut().enumerate() {
            if let ItemKind::File(f) = &mut it.kind {
                f.size = u64::MAX - i as u64;
            }
        }
        let job = plan(&m, &p, &t, 1);
        assert!(
            has(&blockers(&job), CheckCode::PlanInvalid, "tràn số"),
            "{:?}",
            job.checks
        );

        // Ghi đè: ổ journal (C) phải đủ chỗ cho cả bản sao lưu.
        let (m, mut p, mut t) = fixture();
        t.free_bytes.insert('C', 5_000_000);
        assert!(plan(&m, &p, &t, 1).can_start());
        p.on_conflict = ConflictPolicy::Overwrite;
        let job = plan(&m, &p, &t, 1);
        assert!(
            has(&blockers(&job), CheckCode::LowSpace, "Ổ C:"),
            "{:?}",
            job.checks
        );
        assert_eq!(job.ctx.on_conflict, ConflictPolicy::Overwrite);
    }

    #[test]
    fn machine_bound_sid_aliases() {
        assert!(has_machine_alias("O:LAG:SYD:(A;;FA;;;SY)"));
        assert!(has_machine_alias("O:BAD:(A;OICI;FA;;;DU)"));
        assert!(!has_machine_alias(
            "O:BAG:SYD:(A;;DC;;;BA)(A;;FA;;;S-1-5-21-1-2-3-1001)"
        ));

        let (mut m, p, t) = fixture();
        let ItemKind::File(f) = &mut m.items[0].kind else {
            unreachable!()
        };
        f.sddl = Some("O:LAD:(A;;FA;;;LA)".into());
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start());
        assert!(
            all(&job).iter().any(|c| c.0 == CheckCode::MachineAcl
                && c.1 == CheckSeverity::Warning
                && c.2.contains("LA, LG")),
            "{:?}",
            job.checks
        );
    }

    #[test]
    fn warnings_for_version_and_arch() {
        let (m, p, mut t) = fixture();
        t.info = machine(19044, Arch::Arm64);
        let job = plan(&m, &p, &t, 1);
        assert!(job.can_start());
        let w: Vec<_> = all(&job)
            .into_iter()
            .filter(|c| c.1 == CheckSeverity::Warning)
            .collect();
        assert_eq!(w.len(), 3, "{w:?}");
        assert_eq!(
            w.iter().map(|c| c.0).collect::<Vec<_>>(),
            [
                CheckCode::WindowsVersion,
                CheckCode::WindowsVersion,
                CheckCode::Arch
            ]
        );
        assert!(w[2].2.contains("x64 → ARM64"));
        assert!(
            !all(&job)
                .iter()
                .any(|c| c.0 == CheckCode::WindowsVersion && c.1 == CheckSeverity::Ok)
        );
    }

    #[test]
    fn same_sid_no_rewrite_for_same_profile_dir() {
        let (m, p, mut t) = fixture();
        t.users[0].sid = Sid(OLD.into());
        t.users[0].profile_dir = Some(r"c:\users\AN".into());
        let job = plan(&m, &p, &t, 1);
        assert!(job.ctx.sid_map.is_empty());
        assert!(job.ctx.path_rewrites.is_empty());
    }

    #[test]
    fn bytes_format() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1,5 KB");
        assert_eq!(fmt_bytes(3 * 1024 * 1024 * 1024), "3,0 GB");
    }
}
