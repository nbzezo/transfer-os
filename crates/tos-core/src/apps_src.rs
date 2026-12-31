//! P5-1b: nối `tos_apps::build::build_apps` vào `source::prepare` trên máy nguồn thật (ADR 0013 mục 6, 9; ADR 0014
//! mục 2.5–2.8, 3–6, 8, 11). Module này là impl [`BuildSource`] thật ([`WinAppSource`]) và các bước quanh nó:
//!
//! 1. [`pre_scan`] (trước khi chụp VSS, C6): đọc quy tắc (`rules/apps`, `excluded.json`, `winget-map.json`), quét app
//!    (`tos_apps::scan::scan`, gồm `winget export` có sẵn, tới 300 giây), đổi `InstallLocation` sang `LogicalPath` theo
//!    bảng gốc [`AppRoots`]. Thư mục cài thật đưa vào danh sách ổ cần chụp. Thiếu quy tắc hay quét lỗi: không có app,
//!    một cảnh báo cố định, lần chạy vẫn tiếp tục.
//! 2. [`build_into`] (sau thư mục dữ liệu, Outlook và cài đặt): gọi `build_apps` với mọi mục `File`/`Directory` đã có
//!    làm `existing`, đưa mục mới vào `Scanned` kèm đường đọc thật (trong bản chụp), như thư mục dữ liệu.
//!
//! **Đọc trên bản chụp** (`read` ánh xạ đường thật vào bản chụp; không VSS thì chính đường thật): cây thư mục cài
//! ([`BuildSource::walk_install`]), tệp của quy tắc, `.lnk` (gốc vị trí trên bản chụp), danh sách AppData/ProgramData
//! cho heuristic, header PE, runtime, tìm tệp `.sys`, đăng ký lớp của user **không đăng nhập** (`UsrClass.dat` chép từ
//! bản chụp rồi nạp bản chép chỉ đọc, `classes::user_class_sources_from_snapshot`).
//!
//! **Không đi ra ngoài bản chụp qua liên kết:** trước **mọi** lần tự liệt kê (đếm cây, tìm `.sys`, danh sách heuristic,
//! thư mục cha của tệp quy tắc, PE, runtime), gốc và mọi thư mục cha dưới gốc ổ qua đúng kiểm của `walk`
//! (`walk::check_walk_root`); không đạt → lỗi theo hướng chặn (cây: `WalkError::Failed`; `.sys`: lỗi = coi như có driver).
//! Khi đệ quy không đi vào reparse point hay mục đám mây (`walk::is_link_or_cloud`, thuộc tính từ dữ liệu liệt kê).
//!
//! **Đọc sống, chỉ đọc** (ngoại lệ có chủ ý, lệch thời điểm với bản chụp vài giây tới vài phút; collector `tos-win` chưa
//! có đường đọc từ bản chụp):
//! - SCM (`collect_services`, `kernel_drivers_in`) và Task Scheduler (`collect_tasks`): là dịch vụ hệ thống, không có
//!   trong bản chụp ổ đĩa;
//! - `HKLM\SOFTWARE\Classes` (`machine_class_sources`) và khóa Uninstall (`read_inventory` trong `scan`);
//! - HKCU của user cho `RegistryKey` (`SourceHive::user`: `HKEY_USERS\<SID>` hay bản chép `NTUSER.DAT` thật, C5);
//! - danh sách `HKCU\Software` cho heuristic (`UserHive::open_with`: hive đã nạp, hay bản chép, bản chụp khi
//!   `NTUSER.DAT` bị giữ). Chấp nhận vì danh sách chỉ dùng để **đoán** quy tắc, mục đoán mặc định không được chọn;
//! - đăng ký lớp của user **đang đăng nhập** (`HKEY_USERS\<SID>_Classes`): hive đang nạp bị khóa, bản chép từ bản chụp
//!   thường bị `RegLoadAppKeyW` từ chối.
//!
//! Không bao giờ đọc HKCU của tiến trình này thay cho user khác.
//!
//! **Thiếu đăng ký lớp của user** (không mở được `UsrClass.dat`): `components_in` vẫn trả kết quả HKLM và của user mở
//! được; app cài theo user đó bị hạ khỏi `CopyWhole` ([`WinAppSource::walk_install`] từ chối cây, [`apply_class_gaps`]
//! đặt lý do [`REASON_USER_CLASSES_UNREADABLE`]); app cài cho cả máy giữ nguyên, thêm [`NOTE_USER_CLASSES_MISSING`].
//! User không đăng nhập: `RegLoadAppKeyW` có thể từ chối hive (1009) → hạ app user, chờ việc sửa đường nạp hive chung.
//!
//! **Chưa làm:** `TaskCollection` chưa trả task bị bỏ vì lý do khác ngoài quá lớn (C8): các task đó chỉ có trong log của
//! collector.
//!
//! **Log (ADR 0008, C4):** chỉ số đếm, `SettingKind`, loại collector. Không ghi tên hiển thị app, hãng, mã winget,
//! đường dẫn cài hay payload. Lỗi chi tiết của collector không vào log hay lời nhắn (có thể mang đường dẫn).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use tos_apps::build::{
    AppsInput, BuildSource, ExistingItem, LOSS_WARNINGS, MAX_INSTALL_ITEMS, REASON_TREE_UNREADABLE,
    WalkError, WalkedTree, build_apps, cap_notes_with,
};
use tos_apps::heuristic::{Entry, Listing};
use tos_apps::rules::{AppDataDirs, FileTarget, KnownFolders, RegTarget, RuleSet};
use tos_apps::runtime::RuntimeNeeds;
use tos_apps::scan::{ScanResult, Scope};
use tos_apps::tier_b::{DriverScan, FoundComponent, TierBSource};
use tos_apps::winget::WingetMap;
use tos_model::name;
use tos_model::{
    AppRecord, AppStrategy, Arch, Collected, DirItem, InstallScope, InstallTree, Item, ItemId,
    ItemKind, LogicalPath, MAX_APP_NOTE_CHARS, MAX_APP_NOTES, Manifest, PathRoot, RegHive,
    SettingItem, SettingKind, Sid, UserProfile,
};
use tos_win::profile::{KnownFolder, UserHive};
use tos_win::regkey::{Limits, SourceHive, collect_key_tree};
use tos_win::settings::classes::{
    ClassCollection, UserClasses, collect_classes, machine_class_sources,
    user_class_sources_from_snapshot,
};
use tos_win::settings::cloud::CloudFolder;
use tos_win::settings::guard::{normalize_path, normalize_path_with, points_into_path};
use tos_win::settings::service::{ServicePayload, collect_services, kernel_drivers_in};
use tos_win::settings::shortcut::{
    LinkShell, ShortcutCollection, ShortcutLocation, ShortcutSkip, Win32Shell, collect_shortcuts,
};
use tos_win::settings::task::{TaskPayload, TaskPrincipal, collect_tasks};
use tos_win::vss::Snapshot;
use tos_win::walk::{Exclusions, check_walk_root, is_link_or_cloud, read_sddl, walk};

use crate::source::{Notes, Scanned, item_bytes};

/// Không có hoặc không đọc được bộ quy tắc ứng dụng: không dựng danh sách app.
pub const WARN_NO_RULES: &str = "Không tìm thấy hoặc không đọc được bộ quy tắc ứng dụng (thư mục rules cạnh \
     chương trình): chưa liệt kê được ứng dụng để cài lại trên máy mới; dữ liệu và cài đặt vẫn được chuyển.";
/// Quét app lỗi (không đọc được khóa Uninstall của máy, `excluded.json` hỏng).
pub const WARN_SCAN_FAILED: &str = "Không đọc được danh sách ứng dụng đã cài của máy này: chưa liệt kê được ứng \
     dụng để cài lại trên máy mới; dữ liệu và cài đặt vẫn được chuyển.";
/// Danh sách app dựng ra không qua kiểm của gói (lỗi nội bộ): bỏ cả danh sách để gói vẫn ghi được.
pub const WARN_APPS_INVALID: &str = "Danh sách ứng dụng dựng ra không hợp lệ nên đã bỏ: dữ liệu và cài đặt vẫn \
     được chuyển; hãy báo lỗi này cho người hỗ trợ.";
/// Bước quét app (lời nhắn thông tin).
pub const SAY_SCANNING: &str = "Đang quét ứng dụng đã cài (có thể mất vài phút)...";

/// Đầu câu ghi chú app (một câu cho mọi loại, ADR 0014 mục 2.6, C8): thành phần tầng B trỏ vào thư mục cài mà không
/// mang sang được (quá lớn; lối tắt không đổi được đường dẫn hay trỏ ra ngoài thư mục cài). Sau đó là danh sách theo loại.
pub const NOTE_RECREATE_HEAD: &str = "Không mang sang được, tạo lại bằng tay trên máy mới:";

/// Lý do hạ app cài theo user khỏi chép nguyên khối khi không đọc được đăng ký lớp (`UsrClass.dat`) của user đó: liên
/// kết tệp, COM của app có thể nằm ở đó mà không mang sang được.
pub const REASON_USER_CLASSES_UNREADABLE: &str = "Không đọc được đăng ký lớp của người dùng (liên kết tệp, COM) nên \
     không chép nguyên khối được: cài lại bằng tay.";
/// Ghi chú app cài cho cả máy chép nguyên khối khi không đọc được đăng ký lớp của một số user.
pub const NOTE_USER_CLASSES_MISSING: &str = "Không đọc được đăng ký lớp (liên kết tệp, COM) của một số người dùng: \
     kiểm tra và đặt lại bằng tay trên máy mới nếu thiếu.";

/// Lý do hạ app khỏi chép nguyên khối khi một mục trong cây thư mục cài bị bỏ khỏi gói lúc đóng gói (đọc lỗi): cổng ở máy
/// đích (C3) cần số mục của cây trong gói **bằng** `install_tree`.
pub const REASON_INSTALL_TREE_INCOMPLETE: &str = "Không đọc được toàn bộ thư mục cài nên không chép nguyên khối \
     được: cài lại bằng tay.";
/// Ghi chú app khi một mục của app ngoài cây thư mục cài (tệp của quy tắc) bị bỏ khỏi gói vì đọc lỗi.
pub const NOTE_APP_ITEM_UNREADABLE: &str = "Có tệp cài đặt của ứng dụng không đọc được nên không mang sang: kiểm \
     tra và đặt lại bằng tay trên máy mới.";

/// Trần số mục khi tìm tệp `.sys` trong một thư mục cài (C1). Vượt → không kiểm hết → coi như có driver.
pub const MAX_SYS_SCAN: usize = 5 * MAX_INSTALL_ITEMS;
/// Trần số tên mỗi cấp của danh sách AppData/ProgramData/`HKCU\Software` cho heuristic.
const MAX_LISTING: usize = 4096;

/// Đường dẫn quy tắc ứng dụng và `winget.exe` cho quét app (P5-1b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppScanConfig {
    /// Thư mục quy tắc từng app (`rules/apps`).
    pub rules: PathBuf,
    /// `rules/excluded.json`.
    pub excluded: PathBuf,
    /// `rules/winget-map.json`.
    pub winget_map: PathBuf,
    /// `winget.exe` (đường dẫn tuyệt đối đã phân giải); `None` → bỏ nguồn winget, kèm cảnh báo của `scan`.
    pub winget: Option<PathBuf>,
}

impl AppScanConfig {
    /// Quy tắc trong thư mục `rules` (cùng bố cục với `rules/` của repo).
    pub fn in_rules_dir(dir: &Path, winget: Option<PathBuf>) -> Self {
        Self {
            rules: dir.join("apps"),
            excluded: dir.join("excluded.json"),
            winget_map: dir.join("winget-map.json"),
            winget,
        }
    }

    /// Quy tắc trong thư mục `rules` cạnh chương trình đang chạy (bản cài: thư mục chỉ admin ghi được). Không có
    /// `winget.exe`: phân giải `winget.exe` theo danh tính gói App Installer là việc của làn W (`tos_apps::install`).
    pub fn beside_exe() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        Some(Self::in_rules_dir(&exe.parent()?.join("rules"), None))
    }
}

// ---------------------------------------------------------------------------------------------
// Bảng gốc

/// Bảng gốc máy nguồn để đổi đường dẫn thật ↔ `LogicalPath`: `ProgramFiles`, `ProgramFilesX86`
/// (`service::machine_roots`), `ProgramData` (known folder, CP-7) và `Profile(SID)` của user trong gói.
#[derive(Clone, Debug, Default)]
pub(crate) struct AppRoots(Vec<(PathRoot, PathBuf)>);

impl AppRoots {
    pub(crate) fn of_machine(users: &[UserProfile]) -> Self {
        let mut t: Vec<(PathRoot, PathBuf)> = tos_win::settings::service::machine_roots()
            .into_iter()
            .filter(|(r, _)| *r != PathRoot::ProgramData)
            .collect();
        if let Ok(pd) = tos_win::data_root::program_data_dir() {
            t.push((PathRoot::ProgramData, pd));
        }
        Self(t).with_users(users)
    }

    /// Thêm gốc `Profile(SID)` của `users`.
    pub(crate) fn with_users(mut self, users: &[UserProfile]) -> Self {
        for u in users {
            self.0.push((
                PathRoot::Profile(u.sid.clone()),
                PathBuf::from(&u.profile_dir),
            ));
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn from_table(t: Vec<(PathRoot, PathBuf)>) -> Self {
        Self(t)
    }

    /// Đường thật của `p` trên máy nguồn; gốc không có trong bảng → `None`.
    pub(crate) fn real(&self, p: &LogicalPath) -> Option<PathBuf> {
        let (_, base) = self.0.iter().find(|(r, _)| *r == p.root)?;
        p.resolve(base.to_str()?).ok()
    }

    fn real_str(&self, p: &LogicalPath) -> Option<String> {
        self.real(p)?.to_str().map(str::to_string)
    }

    /// Đường thật (ở dạng thường của guard W0: không `~`, không tiền tố thiết bị, không UNC...) → `LogicalPath` theo
    /// gốc sâu nhất chứa nó (`service::to_logical`). Chính thư mục gốc, ổ khác, mạng → `None`.
    pub(crate) fn logical(&self, raw: &str) -> Option<LogicalPath> {
        let comps = normalize_path(raw.trim())?;
        let s = format!(r"{}\{}", comps[0], comps[1..].join("\\"));
        tos_win::settings::service::to_logical(&s, &self.0)
    }

    fn task_roots(&self) -> BTreeMap<PathRoot, String> {
        self.0
            .iter()
            .filter_map(|(r, p)| Some((r.clone(), p.to_str()?.to_string())))
            .collect()
    }
}

/// Đường đọc (trong bản chụp, hay chính đường thật khi không chụp) của đường thật; không ánh xạ được → `None`.
pub(crate) type ReadPath<'a> = &'a dyn Fn(&Path) -> Option<PathBuf>;

// ---------------------------------------------------------------------------------------------
// Trước khi chụp

/// Kết quả quét app trước khi chụp.
pub(crate) struct AppsPrepared {
    pub(crate) scan: ScanResult,
    pub(crate) rules: RuleSet,
    pub(crate) winget_map: WingetMap,
    pub(crate) roots: AppRoots,
    /// Thư mục cài (đã đổi được, bỏ trùng) và đường thật của nó.
    pub(crate) dirs: Vec<(LogicalPath, PathBuf)>,
    /// Chữ ổ của **mọi** `InstallLocation` trong `scan` ([`install_drive`]), kể cả thư mục không đổi được sang
    /// `LogicalPath` hay không còn trên máy: vào tập ổ cấm ghi gói (`Prepared::drives`), tách khỏi `dirs`.
    pub(crate) drives: BTreeSet<char>,
}

impl AppsPrepared {
    /// Đường thật của thư mục cài đang có trên máy: đưa vào danh sách cần chụp (C6).
    pub(crate) fn snapshot_paths(&self) -> Vec<PathBuf> {
        self.dirs
            .iter()
            .map(|(_, p)| p.clone())
            .filter(|p| p.is_dir())
            .collect()
    }
}

/// Đọc quy tắc rồi quét app (C6: trước khi chụp). Thiếu quy tắc hay quét lỗi → `None` kèm một cảnh báo cố định.
pub(crate) fn pre_scan(
    cfg: &AppScanConfig,
    users: &[UserProfile],
    notes: &mut dyn Notes,
) -> Option<AppsPrepared> {
    let (Ok(rules), Ok(winget_map)) = (RuleSet::load(&cfg.rules), WingetMap::load(&cfg.winget_map))
    else {
        tracing::warn!("app rules not found or invalid, apps skipped");
        notes.warn(WARN_NO_RULES);
        return None;
    };
    if !cfg.excluded.is_file() {
        tracing::warn!("app exclusion list not found, apps skipped");
        notes.warn(WARN_NO_RULES);
        return None;
    }
    notes.say(SAY_SCANNING);
    let scan = match tos_apps::scan::scan(users, &cfg.excluded, cfg.winget.as_deref()) {
        Ok(s) => s,
        Err(_) => {
            tracing::warn!("installed app scan failed, apps skipped");
            notes.warn(WARN_SCAN_FAILED);
            return None;
        }
    };
    // Cảnh báo của `scan`: câu cố định, chỉ có tên tài khoản hay mã lỗi (không tên app hay đường dẫn).
    scan.warnings.iter().for_each(|w| notes.warn(w));
    Some(prepared_from(scan, rules, winget_map, users, &process_env))
}

/// Phần sau quét của [`pre_scan`] (không chạy gì, không đọc khóa Uninstall): thư mục cài đổi được và tập ổ của mọi
/// thư mục cài. `env`: nguồn biến môi trường để giải `%VAR%` ([`process_env`]; test truyền bảng giả).
pub(crate) fn prepared_from(
    scan: ScanResult,
    rules: RuleSet,
    winget_map: WingetMap,
    users: &[UserProfile],
    env: EnvLookup,
) -> AppsPrepared {
    let drives = scan
        .apps
        .iter()
        .filter_map(|a| install_drive(a.install_location.as_deref()?, env))
        .collect();
    let roots = AppRoots::of_machine(users);
    let mut dirs: Vec<(LogicalPath, PathBuf)> = Vec::new();
    for app in &scan.apps {
        let Some(dir) = app
            .install_location
            .as_deref()
            .and_then(|l| roots.logical(l))
        else {
            continue;
        };
        if dirs.iter().any(|(d, _)| name::same_path(d, &dir)) {
            continue;
        }
        if let Some(real) = roots.real(&dir) {
            dirs.push((dir, real));
        }
    }
    tracing::info!(
        apps = scan.apps.len(),
        rules = rules.len(),
        install_dirs = dirs.len(),
        "installed apps scanned"
    );
    AppsPrepared {
        scan,
        rules,
        winget_map,
        roots,
        dirs,
        drives,
    }
}

/// Nguồn biến môi trường để giải `%VAR%`: biến của tiến trình, cùng nguồn với `normalize_path` của guard W0.
pub(crate) type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Biến môi trường của tiến trình (như `normalize_path`).
pub(crate) fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Chữ ổ (hoa) của một `InstallLocation` thô, cho tập ổ cấm ghi gói; **không** xem thư mục có tồn tại.
/// - Dạng thường của guard W0 (`normalize_path_with` với `env`: bỏ ngoặc kép, giải `%VAR%`) → ổ của nó.
/// - Không thì bỏ khoảng trắng, một cặp ngoặc kép, giải **một** `%VAR%` ở đầu bằng `env` (một lượt như guard W0; chỉ
///   phần đầu quyết định chữ ổ, nên `%APPROOT%\Acme\..\Beta` vẫn ra ổ của `APPROOT`), bỏ tiền tố thiết bị `\\?\`,
///   `\\.\` hay `\??\`, rồi lấy `X:` ở đầu (không phân biệt hoa thường): `D:\Apps`, `\\?\d:\Program Files\…`.
/// - UNC (`\\máy\chia-sẻ\…`, `\\?\UNC\…`) không phải ổ cục bộ của máy nguồn: bỏ qua.
/// - Chuỗi không phân tích được (biến chưa định nghĩa, đường tương đối…): bỏ qua. Đường đó không đổi được sang
///   `LogicalPath` nên app không được đọc từ đó, không có ổ nào cần bảo vệ.
pub(crate) fn install_drive(raw: &str, env: EnvLookup) -> Option<char> {
    if let Some(c) = normalize_path_with(raw.trim(), env) {
        return c[0].chars().next().map(|l| l.to_ascii_uppercase());
    }
    let s = raw.trim();
    let s = s
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(s);
    let expanded;
    let s = match s.strip_prefix('%').and_then(|t| t.split_once('%')) {
        Some((var, rest)) => {
            expanded = env(var)? + rest;
            expanded.as_str()
        }
        None => s,
    };
    let s = [r"\\?\", r"\\.\", r"\??\"]
        .iter()
        .find_map(|p| s.strip_prefix(p))
        .unwrap_or(s);
    let mut c = s.chars();
    match (c.next(), c.next()) {
        (Some(l), Some(':')) if l.is_ascii_alphabetic() => Some(l.to_ascii_uppercase()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Dựng

/// Phần dữ liệu của [`build_into`] (ngoài `BuildSource`).
pub(crate) struct BuildParts<'a> {
    pub(crate) scan: &'a ScanResult,
    pub(crate) rules: &'a RuleSet,
    pub(crate) winget_map: &'a WingetMap,
    pub(crate) users: &'a [UserProfile],
    pub(crate) known: &'a KnownFolders,
    pub(crate) listing: &'a Listing,
    pub(crate) outlook_items: &'a [ItemId],
}

/// Gọi `build_apps` trên `scan` hiện có (mọi `File`/`Directory` đã có làm `existing`) rồi đưa mục mới vào `scan`:
/// `File` kèm đường đọc `read_file` (trong bản chụp), cộng byte. Trả `AppRecord` và mã mục mới đầu tiên (mọi mục từ
/// mã đó trở đi là của app, để bên gọi bỏ nếu manifest không qua kiểm).
pub(crate) fn build_into(
    parts: &BuildParts,
    src: &dyn BuildSource,
    read_file: &dyn Fn(&LogicalPath) -> Option<PathBuf>,
    scan: &mut Scanned,
    notes: &mut dyn Notes,
) -> (Vec<AppRecord>, u64) {
    let existing: Vec<ExistingItem> = scan
        .items
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::File(f) => Some(ExistingItem {
                id: i.id,
                path: f.path.clone(),
                is_dir: false,
            }),
            ItemKind::Directory(d) => Some(ExistingItem {
                id: i.id,
                path: d.path.clone(),
                is_dir: true,
            }),
            _ => None,
        })
        .collect();
    let first = scan.items.len() as u64;
    let built = build_apps(
        &AppsInput {
            scan: parts.scan,
            rules: parts.rules,
            winget_map: parts.winget_map,
            users: parts.users,
            known: Some(parts.known),
            listing: parts.listing,
            target_arch: None,
            first_item_id: first,
            existing: &existing,
            outlook_items: parts.outlook_items,
        },
        src,
    );
    // Câu cố định (không tên app, hãng, mã winget hay đường dẫn).
    built.warnings.iter().for_each(|w| notes.warn(w));
    let (mut files, mut unreadable) = (0usize, 0usize);
    for item in built.items {
        // `build_apps` cấp mã tuần tự từ `first`, đúng vị trí trong `scan.items` (như mọi bước khác của `prepare`).
        debug_assert_eq!(item.id.0, scan.items.len() as u64);
        if let ItemKind::File(f) = &item.kind {
            files += 1;
            match read_file(&f.path) {
                Some(p) => {
                    scan.paths.insert(item.id, p);
                }
                // Không có đường đọc: đóng gói báo đọc lỗi đúng mục này, `drop_unreadable` bỏ nó.
                None => unreadable += 1,
            }
            scan.total_bytes = scan.total_bytes.saturating_add(item_bytes(&item));
        }
        scan.items.push(item);
    }
    let new_items = scan.items.len() as u64 - first;
    tracing::info!(
        apps = built.records.len(),
        items = new_items,
        files,
        unreadable,
        "apps built"
    );
    (built.records, first)
}

/// Thêm ghi chú "tạo lại bằng tay" vào `notes` của app (≤ `MAX_APP_NOTES` câu, mỗi câu ≤ `MAX_APP_NOTE_CHARS` ký tự).
/// Đã đủ câu thì câu cuối (thường là `post` của quy tắc) nhường chỗ.
pub(crate) fn add_notes(record: &mut AppRecord, add: &[String]) {
    const _: () = assert!(LOSS_WARNINGS.len() + CORE_LOSS_KINDS <= MAX_APP_NOTES);
    record.notes = cap_notes_with(record.notes.iter().chain(add), is_core_loss);
}

/// Số loại câu báo mất dữ liệu mà module này thêm (mỗi loại tối đa một câu mỗi app): [`NOTE_RECREATE_HEAD`],
/// [`NOTE_APP_ITEM_UNREADABLE`], [`NOTE_USER_CLASSES_MISSING`].
const CORE_LOSS_KINDS: usize = 3;

/// Câu báo mất dữ liệu do module này thêm sau `build_apps`: giữ như `LOSS_WARNINGS` của `tos-apps` (ghi chú khác,
/// trước tiên của quy tắc, nhường chỗ).
fn is_core_loss(n: &str) -> bool {
    n == NOTE_APP_ITEM_UNREADABLE
        || n == NOTE_USER_CLASSES_MISSING
        || n.starts_with(NOTE_RECREATE_HEAD)
}

fn clip(s: &str) -> String {
    if s.chars().count() <= MAX_APP_NOTE_CHARS {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX_APP_NOTE_CHARS - 1).collect();
    out.push('…');
    out
}

/// `AppDataDirs` theo SID từ Known Folder đã đọc (vị trí thật khi khác mặc định).
pub(crate) fn known_folders(users: &[UserProfile], folders: &[Vec<KnownFolder>]) -> KnownFolders {
    users
        .iter()
        .zip(folders)
        .map(|(u, f)| {
            let at = |name: &str| f.iter().find(|k| k.name == name)?.logical.clone();
            (
                u.sid.clone(),
                AppDataDirs {
                    roaming: at("AppData"),
                    local: at("LocalAppData"),
                },
            )
        })
        .collect()
}

/// Tên thư mục con hai cấp của AppData (roaming, local), ProgramData (trên bản chụp) và khóa con hai cấp của
/// `HKCU\Software` (qua `UserHive::open_with`) của mọi user, gộp không phân biệt hoa thường.
pub(crate) fn listing(
    users: &[UserProfile],
    folders: &[Vec<KnownFolder>],
    read: ReadPath,
    snapshot: Option<&Snapshot>,
) -> Listing {
    let mut l = Listing::default();
    for (u, f) in users.iter().zip(folders) {
        let at = |name: &str| {
            f.iter()
                .find(|k| k.name == name)
                .map(|k| PathBuf::from(&k.path))
        };
        if let Some(p) = at("AppData") {
            merge(&mut l.roaming, list_two(read, &p));
        }
        if let Some(p) = at("LocalAppData") {
            merge(&mut l.local, list_two(read, &p));
        }
        match UserHive::open_with(u, snapshot) {
            Ok(h) => {
                let entries = h
                    .subkeys("Software")
                    .into_iter()
                    .take(MAX_LISTING)
                    .map(|name| {
                        let mut children = h.subkeys(&format!(r"Software\{name}"));
                        children.truncate(MAX_LISTING);
                        Entry { name, children }
                    })
                    .collect();
                merge(&mut l.hkcu_software, entries);
            }
            Err(_) => tracing::info!("user hive not readable for app heuristics"),
        }
    }
    if let Ok(pd) = tos_win::data_root::program_data_dir() {
        merge(&mut l.program_data, list_two(read, &pd));
    }
    l
}

/// Thư mục con (không liên kết) hai cấp của `real`, đọc trên đường đọc của nó.
fn list_two(read: ReadPath, real: &Path) -> Vec<Entry> {
    let Some(at) = read(real) else {
        return Vec::new();
    };
    subdirs(&at)
        .into_iter()
        .map(|name| {
            let children = subdirs(&at.join(&name));
            Entry { name, children }
        })
        .collect()
}

fn subdirs(dir: &Path) -> Vec<String> {
    if check_walk_root(dir).is_err() {
        return Vec::new();
    }
    let Ok(list) = fs::read_dir(dir) else {
        return Vec::new();
    };
    list.flatten()
        .filter(|e| plain(e) == Some(true))
        .filter_map(|e| e.file_name().into_string().ok())
        .take(MAX_LISTING)
        .collect()
}

fn merge(into: &mut Vec<Entry>, add: Vec<Entry>) {
    for e in add {
        match into.iter_mut().find(|x| name::eq_name(&x.name, &e.name)) {
            Some(x) => {
                for c in e.children {
                    if !x.children.iter().any(|y| name::eq_name(y, &c)) {
                        x.children.push(c);
                    }
                }
            }
            None => into.push(e),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Thành phần tầng B: payload thô → `FoundComponent`

/// `exe` (đường thật) trỏ vào `dir` (đường thật) theo guard W0 (`points_into_path`: dạng thường, theo thành phần, không
/// phân biệt hoa thường). Không đổi được về đường thật → coi như trỏ vào (mặc định chặn: thành phần thành "dùng chung").
fn points_into(exe: Option<&str>, dir: &str) -> bool {
    exe.is_none_or(|e| points_into_path(e, dir))
}

/// Một `FoundComponent` cho **mỗi** thư mục cài trong `dirs` mà một trong `exes` trỏ vào.
fn found_for(
    item: &Collected,
    exes: &[Option<String>],
    dirs: &[(LogicalPath, String)],
) -> Vec<FoundComponent> {
    dirs.iter()
        .filter(|(_, real)| exes.iter().any(|e| points_into(e.as_deref(), real)))
        .map(|(d, _)| FoundComponent {
            item: item.clone(),
            install_dir: d.clone(),
        })
        .collect()
}

/// Service (payload thô của `collect_services`) → `SettingItem` (`name` = tên service) và `FoundComponent` cho mỗi thư
/// mục cài exe của nó trỏ vào. Service luôn của máy: không chủ (ADR 0014 mục 3).
pub(crate) fn service_found(
    p: &ServicePayload,
    dirs: &[(LogicalPath, String)],
    roots: &AppRoots,
) -> Vec<FoundComponent> {
    let Ok(payload) = serde_json::to_value(p) else {
        return Vec::new();
    };
    let item = Collected {
        owner: None,
        kind: ItemKind::Setting(SettingItem {
            kind: SettingKind::Service,
            name: p.name.clone(),
            payload,
            streams: vec![],
        }),
    };
    found_for(&item, &[roots.real_str(&p.exe)], dirs)
}

/// Task (payload thô của `collect_tasks`) → `SettingItem` (`name` = đường dẫn task) và `FoundComponent` cho mỗi thư mục
/// cài mà chương trình của một hành động trỏ vào. Chủ (C3): SID nguồn khi principal là user có trong `users`
/// (`Manifest.users`), không thì `None`; ngữ cảnh luôn `Admin` (do `build_apps` đặt).
pub(crate) fn task_found(
    p: &TaskPayload,
    dirs: &[(LogicalPath, String)],
    roots: &AppRoots,
    users: &[UserProfile],
) -> Vec<FoundComponent> {
    let Ok(payload) = serde_json::to_value(p) else {
        return Vec::new();
    };
    let item = Collected {
        owner: task_owner(&p.principal, users),
        kind: ItemKind::Setting(SettingItem {
            kind: SettingKind::ScheduledTask,
            name: p.path.clone(),
            payload,
            streams: vec![],
        }),
    };
    let exes: Vec<Option<String>> = p.actions.iter().map(|a| roots.real_str(&a.exe)).collect();
    found_for(&item, &exes, dirs)
}

/// Chủ của task (C3).
pub(crate) fn task_owner(principal: &TaskPrincipal, users: &[UserProfile]) -> Option<Sid> {
    match principal {
        TaskPrincipal::User { sid } if users.iter().any(|u| &u.sid == sid) => Some(sid.clone()),
        _ => None,
    }
}

/// Thành phần tầng B không mang sang được của một lần thu (ADR 0014 mục 2.6, C8: chỉ những gì collector trả).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Issues {
    pub(crate) services: Vec<String>,
    pub(crate) tasks: Vec<String>,
    pub(crate) shortcuts: Vec<String>,
    /// Lối tắt trỏ vào thư mục cài mà bị bỏ (không đổi được đường dẫn, ngoài thư mục cài, giá trị lạ).
    pub(crate) shortcuts_skipped: u32,
    pub(crate) classes: Vec<String>,
}

impl Issues {
    fn any(&self) -> bool {
        self != &Self::default()
    }

    fn of_shortcuts(&mut self, sc: &ShortcutCollection) {
        self.shortcuts.extend(sc.too_large.iter().cloned());
        self.shortcuts_skipped += sc
            .skipped
            .iter()
            .filter(|(why, _)| {
                matches!(
                    why,
                    ShortcutSkip::Unconvertible
                        | ShortcutSkip::OutsideInstall
                        | ShortcutSkip::Invalid
                )
            })
            .map(|(_, n)| *n)
            .sum::<u32>();
    }

    fn of_classes(&mut self, cc: &ClassCollection) {
        self.classes.extend(cc.too_large.iter().cloned());
    }

    /// Ghi chú "tạo lại bằng tay" của app.
    /// Ghi chú "tạo lại bằng tay" của app: **một** câu ([`NOTE_RECREATE_HEAD`] rồi từng loại kèm tên), cắt
    /// `MAX_APP_NOTE_CHARS` ký tự; không có vấn đề → rỗng.
    pub(crate) fn notes(&self) -> Vec<String> {
        let mut parts = Vec::new();
        let mut named = |what: &str, names: &[String]| {
            if !names.is_empty() {
                parts.push(format!("{what} {}", names.join(", ")));
            }
        };
        named("dịch vụ", &self.services);
        named("tác vụ định kỳ", &self.tasks);
        named("lối tắt", &self.shortcuts);
        named("đăng ký lớp hay liên kết đuôi tệp", &self.classes);
        if self.shortcuts_skipped > 0 {
            parts.push(format!("{} lối tắt khác", self.shortcuts_skipped));
        }
        if parts.is_empty() {
            return Vec::new();
        }
        vec![clip(&format!("{NOTE_RECREATE_HEAD} {}.", parts.join("; ")))]
    }
}

// ---------------------------------------------------------------------------------------------
// BuildSource thật

/// [`BuildSource`] trên máy nguồn thật (xem doc module: đọc trên bản chụp, ngoại lệ đọc sống).
pub(crate) struct WinAppSource<'a> {
    users: &'a [UserProfile],
    folders: &'a [Vec<KnownFolder>],
    clouds: &'a [CloudFolder],
    roots: &'a AppRoots,
    /// Mọi thư mục cài (đường thật) của lần quét.
    all_dirs: Vec<PathBuf>,
    /// Thư mục cài (đổi được) và phạm vi cài của app quét được, để biết thư mục nào của app cài theo user.
    scopes: Vec<(LogicalPath, Scope)>,
    read: ReadPath<'a>,
    /// Bản chụp: hive lớp của user (`UsrClass.dat`) chép từ đây.
    snapshot: Option<&'a Snapshot>,
    cache: RefCell<Cache>,
}

/// Kết quả `components_in` đã lưu.
type Found = Result<Vec<FoundComponent>, String>;

#[derive(Default)]
struct Cache {
    /// (khóa = thư mục đã hỏi, chữ thường, sắp) → kết quả `components_in`.
    components: Option<(Vec<String>, Found)>,
    /// Vấn đề của lần thu với mọi thư mục: có thì mới thu lại riêng từng thư mục để gắn ghi chú.
    issues: Issues,
    /// Có driver nào trong mọi thư mục cài không (một lần duyệt SCM thay vì một lần mỗi app).
    any_driver: Option<Result<bool, ()>>,
    /// Hive user cho `reg_tree` (mở một lần mỗi user); `None` = không mở được.
    hives: HashMap<String, Option<SourceHive>>,
    /// Đăng ký lớp của user (`UsrClass.dat`, mở một lần mỗi user, giữ tới hết lần dựng); `None` = không mở được.
    classes: HashMap<String, Option<UserClasses>>,
    /// Thư mục cài đã từ chối duyệt vì không đọc được đăng ký lớp của user cài app.
    refused: Vec<LogicalPath>,
}

impl<'a> WinAppSource<'a> {
    pub(crate) fn new(
        users: &'a [UserProfile],
        folders: &'a [Vec<KnownFolder>],
        clouds: &'a [CloudFolder],
        roots: &'a AppRoots,
        dirs: &[(LogicalPath, PathBuf)],
        read: ReadPath<'a>,
    ) -> Self {
        Self {
            users,
            folders,
            clouds,
            roots,
            all_dirs: dirs.iter().map(|(_, p)| p.clone()).collect(),
            scopes: Vec::new(),
            read,
            snapshot: None,
            cache: RefCell::new(Cache::default()),
        }
    }

    /// Đăng ký lớp của user: chép từ `snapshot`; `scopes` (thư mục cài, phạm vi cài) để biết app nào cài theo user.
    pub(crate) fn with_user_classes(
        mut self,
        scopes: Vec<(LogicalPath, Scope)>,
        snapshot: Option<&'a Snapshot>,
    ) -> Self {
        self.scopes = scopes;
        self.snapshot = snapshot;
        self
    }

    /// Mở (một lần) đăng ký lớp của user `sid` trong gói; `false` = không mở được (thiếu file, lỗi nạp).
    fn classes_ok(&self, sid: &Sid) -> bool {
        let mut cache = self.cache.borrow_mut();
        cache
            .classes
            .entry(sid.0.clone())
            .or_insert_with(|| {
                let user = self.users.iter().find(|u| &u.sid == sid)?;
                user_class_sources_from_snapshot(user, self.snapshot)
                    .inspect_err(|_| tracing::warn!("user class hive not readable"))
                    .ok()
            })
            .is_some()
    }

    /// Thư mục cài `dir` thuộc app cài theo một user mà đăng ký lớp của user đó không đọc được.
    fn user_classes_missing_for(&self, dir: &LogicalPath) -> bool {
        self.scopes.iter().any(|(d, scope)| {
            name::same_path_loose(d, dir)
                && matches!(scope, Scope::User(sid) if !self.classes_ok(sid))
        })
    }

    /// Có user trong gói mà đăng ký lớp không đọc được (sau khi đã thử mở cho mọi user).
    fn any_user_classes_missing(&self) -> bool {
        self.users.iter().any(|u| !self.classes_ok(&u.sid))
    }

    /// Thư mục cài đã từ chối vì thiếu đăng ký lớp của user.
    fn refused(&self) -> Vec<LogicalPath> {
        self.cache.borrow().refused.clone()
    }

    /// Đường đọc của `p`: `Ok(None)` khi đường thật không có trên máy, `Err(NotSnapshotted)` khi có mà không ánh xạ
    /// được vào bản chụp.
    fn read_of(&self, p: &LogicalPath) -> Result<Option<PathBuf>, WalkError> {
        let real = self
            .roots
            .real(p)
            .ok_or_else(|| WalkError::Failed("gốc đường dẫn không có trên máy".into()))?;
        match (self.read)(&real) {
            Some(at) => Ok(Some(at)),
            None if fs::symlink_metadata(&real).is_err() => Ok(None),
            None => Err(WalkError::NotSnapshotted),
        }
    }

    /// Vị trí shortcut: menu Start, màn hình nền của từng user (Known Folder đã đọc) và chung (`SHGetKnownFolderPath`),
    /// gốc trên bản chụp. Màn hình nền trong thư mục đồng bộ đám mây bị bỏ (đọc `.lnk` chưa tải có thể kích tải).
    fn shortcut_locations(&self) -> Vec<(ShortcutLocation, Option<Sid>, PathBuf)> {
        let mut out = Vec::new();
        for (u, f) in self.users.iter().zip(self.folders) {
            let folder = |name: &str| f.iter().find(|k| k.name == name);
            if let Some(k) = folder("AppData") {
                let p = Path::new(&k.path).join(r"Microsoft\Windows\Start Menu\Programs");
                if let Some(at) = (self.read)(&p) {
                    out.push((ShortcutLocation::UserStartMenu, Some(u.sid.clone()), at));
                }
            }
            if let Some(k) = folder("Desktop") {
                let synced = k
                    .logical
                    .as_ref()
                    .is_none_or(|l| self.clouds.iter().any(|c| c.covers(l)));
                if !synced && let Some(at) = (self.read)(Path::new(&k.path)) {
                    out.push((ShortcutLocation::UserDesktop, Some(u.sid.clone()), at));
                }
            }
        }
        for loc in [
            ShortcutLocation::CommonStartMenu,
            ShortcutLocation::CommonDesktop,
        ] {
            if let Ok(p) = Win32Shell.location_dir(loc)
                && let Some(at) = (self.read)(&p)
            {
                out.push((loc, None, at));
            }
        }
        out
    }

    /// Thu 4 loại với `reals` (đường thật), đổi sang `FoundComponent` cho `dirs`, kèm vấn đề của lần thu.
    fn collect(
        &self,
        dirs: &[(LogicalPath, String)],
        reals: &[PathBuf],
    ) -> Result<(Vec<FoundComponent>, Issues), String> {
        let roots_table = &self.roots.0;
        let mut out = Vec::new();
        let mut issues = Issues::default();
        let fail = |kind: &str| {
            tracing::warn!(collector = kind, "tier B collector failed");
            format!("không thu được {kind}")
        };
        let services = collect_services(reals, roots_table).map_err(|_| fail("service"))?;
        for p in &services.services {
            out.extend(service_found(p, dirs, self.roots));
        }
        issues.services = services.too_large;
        let tasks =
            collect_tasks(reals, &self.roots.task_roots()).map_err(|_| fail("scheduled_task"))?;
        for p in &tasks.tasks {
            out.extend(task_found(p, dirs, self.roots, self.users));
        }
        issues.tasks = tasks.skipped_too_large;
        let shortcuts = collect_shortcuts(&self.shortcut_locations(), reals, roots_table)
            .map_err(|_| fail("shortcut"))?;
        issues.of_shortcuts(&shortcuts);
        let by_real = |p: &PathBuf| dirs.iter().find(|(_, r)| Path::new(r) == p.as_path());
        for f in shortcuts.items {
            if let Some((d, _)) = by_real(&f.install_dir) {
                out.push(FoundComponent {
                    item: Collected {
                        owner: f.owner,
                        kind: ItemKind::Setting(f.item),
                    },
                    install_dir: d.clone(),
                });
            }
        }
        // HKLM rồi `UsrClass.dat` của từng user mở được (thiếu thì `classes_ok` ghi nhận, `apply_class_gaps` hạ app).
        let sources = machine_class_sources().map_err(|_| fail("class_registration"))?;
        let mut classes = collect_classes(&sources, reals, roots_table)
            .map_err(|_| fail("class_registration"))?;
        for u in self.users {
            if !self.classes_ok(&u.sid) {
                continue;
            }
            let cache = self.cache.borrow();
            let Some(Some(uc)) = cache.classes.get(&u.sid.0) else {
                continue;
            };
            let more = collect_classes(uc.sources(), reals, roots_table)
                .map_err(|_| fail("class_registration"))?;
            classes.items.extend(more.items);
            classes.too_large.extend(more.too_large);
            for (why, n) in more.skipped {
                *classes.skipped.entry(why).or_default() += n;
            }
        }
        issues.of_classes(&classes);
        for f in classes.items {
            if let Some((d, _)) = by_real(&f.install_dir) {
                out.push(FoundComponent {
                    item: Collected {
                        owner: f.owner,
                        kind: ItemKind::Setting(f.item),
                    },
                    install_dir: d.clone(),
                });
            }
        }
        let count = |k: SettingKind| {
            out.iter()
                .filter(|f| matches!(&f.item.kind, ItemKind::Setting(s) if s.kind == k))
                .count()
        };
        tracing::info!(
            services = count(SettingKind::Service),
            tasks = count(SettingKind::ScheduledTask),
            shortcuts = count(SettingKind::Shortcut),
            classes = count(SettingKind::ClassRegistration),
            problems = issues.any(),
            "tier B components collected"
        );
        Ok((out, issues))
    }

    /// Ghi chú "tạo lại bằng tay" của app có thư mục cài `dir` (chỉ gọi cho app `CopyWhole`). Lần thu với mọi thư mục
    /// không có vấn đề → rỗng, không thu lại; có → thu lại riêng thư mục này để biết vấn đề có thuộc app không.
    pub(crate) fn recreate_notes(&self, dir: &LogicalPath) -> Vec<String> {
        if !self.cache.borrow().issues.any() {
            return Vec::new();
        }
        let Some(real) = self.roots.real(dir) else {
            return Vec::new();
        };
        let Some(real_s) = real.to_str().map(str::to_string) else {
            return Vec::new();
        };
        match self.collect(&[(dir.clone(), real_s)], &[real]) {
            Ok((_, issues)) => issues.notes(),
            Err(_) => Vec::new(),
        }
    }

    fn any_driver(&self) -> Result<bool, ()> {
        if let Some(r) = self.cache.borrow().any_driver {
            return r;
        }
        let r = kernel_drivers_in(&self.all_dirs)
            .map(|d| !d.is_empty())
            .map_err(|_| ());
        self.cache.borrow_mut().any_driver = Some(r);
        r
    }

    /// Tệp `.sys` trong cây `at` (đường đọc). Trước khi liệt kê: gốc và mọi thư mục cha qua đúng kiểm của `walk`
    /// (`check_walk_root`); không đạt (junction, thư mục đám mây) → lỗi, tức coi như có driver (mặc định chặn). Không đi
    /// vào reparse point hay mục đám mây. Vượt [`MAX_SYS_SCAN`] mục → lỗi.
    fn has_sys(at: &Path) -> Result<bool, String> {
        match fs::symlink_metadata(at) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            _ => {}
        }
        check_walk_root(at).map_err(|_| "thư mục cài là liên kết hay đám mây".to_string())?;
        let mut stack = vec![at.to_path_buf()];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            let list = fs::read_dir(&dir).map_err(|_| "không đọc được thư mục".to_string())?;
            for e in list {
                let e = e.map_err(|_| "không đọc được thư mục".to_string())?;
                seen += 1;
                if seen > MAX_SYS_SCAN {
                    return Err("quá nhiều tệp".into());
                }
                let Some(is_dir) = plain(&e) else {
                    continue;
                };
                if is_dir {
                    stack.push(e.path());
                } else if is_sys_name(&e.file_name().to_string_lossy()) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn hive_items(&self, sid: &Sid, t: &RegTarget) -> Result<Vec<ItemKind>, String> {
        let mut cache = self.cache.borrow_mut();
        let hive = cache.hives.entry(sid.0.clone()).or_insert_with(|| {
            let user = self.users.iter().find(|u| &u.sid == sid)?;
            SourceHive::user(user)
                .inspect_err(|_| tracing::warn!("user hive not readable for app registry keys"))
                .ok()
        });
        let Some(hive) = hive else {
            return Err("không mở được hive của user".into());
        };
        tree_items(hive, t)
    }
}

/// `collect_key_tree` → mục `RegistryKey`. Thu được một phần (có cảnh báo) vẫn giữ phần đã thu; không thu được gì mà
/// có cảnh báo → lỗi (ghi chú "không đọc được một phần cài đặt").
fn tree_items(hive: &SourceHive, t: &RegTarget) -> Result<Vec<ItemKind>, String> {
    let tree = collect_key_tree(hive, &t.key, t.view, &Limits::default())
        .map_err(|_| "không đọc được khóa".to_string())?;
    if !tree.warnings.is_empty() {
        tracing::warn!(
            warnings = tree.warnings.len(),
            keys = tree.items.len(),
            "app registry key partly read"
        );
        if tree.items.is_empty() {
            return Err("không đọc được khóa".into());
        }
    }
    Ok(tree.items.into_iter().map(ItemKind::RegistryKey).collect())
}

/// Cây thư mục cài trên đường đọc `at` (`dir` là đường dẫn logic của chính nó), gồm cả `Directory` của `dir`. Mọi mục
/// `walk` bỏ (loại trừ trong `excludes`, liên kết, tệp đám mây, tên lạ, lỗi đọc) tính vào `skipped`. Trước mọi lần liệt
/// kê: gốc và mọi thư mục cha qua đúng kiểm của `walk` (`check_walk_root`: junction ở bất kỳ cấp nào có thể dẫn ra
/// ngoài bản chụp) → không đạt thì `Failed`. Đếm trước bằng `read_dir` (thuộc tính từ dữ liệu liệt kê, không đi vào
/// reparse point hay mục đám mây): quá `max_items` thì dừng ngay, không giữ cả cây lớn trong bộ nhớ.
pub(crate) fn walk_tree(
    at: &Path,
    dir: &LogicalPath,
    excludes: &Exclusions,
    max_items: usize,
) -> Result<WalkedTree, WalkError> {
    let md = fs::symlink_metadata(at).map_err(|e| WalkError::Failed(e.kind().to_string()))?;
    if !md.is_dir() || is_link_or_cloud(md.file_attributes()) {
        return Err(WalkError::Failed("không phải thư mục thường".into()));
    }
    check_walk_root(at).map_err(|_| {
        WalkError::Failed("thư mục cài nằm dưới liên kết hay thư mục đám mây".into())
    })?;
    if count_over(at, max_items) {
        return Ok(WalkedTree {
            items: Vec::new(),
            over_limit: true,
            skipped: 0,
        });
    }
    let sddl = read_sddl(at).map_err(|_| WalkError::Failed("không đọc được quyền".into()))?;
    let w = walk(at, dir, excludes).map_err(|_| WalkError::Failed("không duyệt được".into()))?;
    let mut items = Vec::with_capacity(w.items.len() + 1);
    items.push(ItemKind::Directory(DirItem {
        path: dir.clone(),
        attributes: md.file_attributes(),
        sddl: Some(sddl),
    }));
    items.extend(w.items);
    Ok(WalkedTree {
        over_limit: items.len() > max_items,
        items,
        skipped: w.skipped.len(),
    })
}

/// Cây dưới `at` (tính cả `at`, gốc đã qua `check_walk_root`) có hơn `max` mục không. Không đi vào reparse point hay
/// mục đám mây; thư mục không đọc được bỏ qua (`walk` sẽ báo, tính vào `skipped`).
fn count_over(at: &Path, max: usize) -> bool {
    let mut n = 1usize;
    let mut stack = vec![at.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(list) = fs::read_dir(&dir) else {
            continue;
        };
        for e in list.flatten() {
            n += 1;
            if n > max {
                return true;
            }
            if plain(&e) == Some(true) {
                stack.push(e.path());
            }
        }
    }
    false
}

/// Tên tệp có đuôi `.sys`, so bậc lỏng (`name::eq_name_loose`: khớp = chặn chép nguyên khối vì có driver).
fn is_sys_name(file: &str) -> bool {
    let n = file.chars().count();
    n >= 4 && name::eq_name_loose(&file.chars().skip(n - 4).collect::<String>(), ".sys")
}

/// Mục thường để đi tiếp: `Some(là thư mục)`; reparse point, mục đám mây hay không đọc được thuộc tính → `None`. Thuộc
/// tính lấy từ dữ liệu liệt kê thư mục (không mở mục), cùng phép thử `walk` dùng (`is_link_or_cloud`).
fn plain(e: &fs::DirEntry) -> Option<bool> {
    let md = e.metadata().ok()?;
    (!is_link_or_cloud(md.file_attributes())).then(|| md.is_dir())
}

impl TierBSource for WinAppSource<'_> {
    fn components_in(&self, install_dirs: &[LogicalPath]) -> Result<Vec<FoundComponent>, String> {
        let mut key: Vec<String> = install_dirs
            .iter()
            .map(|d| format!("{:?}\u{1f}{}", d.root, name::strict_key(&d.rel)))
            .collect();
        key.sort();
        key.dedup();
        if let Some((k, r)) = &self.cache.borrow().components
            && *k == key
        {
            return r.clone();
        }
        let dirs: Vec<(LogicalPath, String)> = install_dirs
            .iter()
            .filter_map(|d| Some((d.clone(), self.roots.real_str(d)?)))
            .collect();
        let reals: Vec<PathBuf> = dirs.iter().map(|(_, r)| PathBuf::from(r)).collect();
        let r = self.collect(&dirs, &reals);
        let mut cache = self.cache.borrow_mut();
        let found = match r {
            Ok((found, issues)) => {
                cache.issues = issues;
                Ok(found)
            }
            Err(e) => Err(e),
        };
        cache.components = Some((key, found.clone()));
        found
    }

    fn drivers_in(&self, install_dir: &LogicalPath) -> Result<DriverScan, String> {
        let real = self
            .roots
            .real(install_dir)
            .ok_or_else(|| "gốc đường dẫn không có trên máy".to_string())?;
        let drivers = match self.any_driver() {
            Ok(false) => Vec::new(),
            Ok(true) => kernel_drivers_in(std::slice::from_ref(&real))
                .map_err(|_| "không đọc được danh sách driver".to_string())?,
            Err(()) => return Err("không đọc được danh sách driver".into()),
        };
        let has_sys_file = match self.read_of(install_dir) {
            Ok(Some(at)) => Self::has_sys(&at)?,
            Ok(None) => false,
            Err(_) => return Err("ổ chứa thư mục cài không có trong bản chụp".into()),
        };
        Ok(DriverScan {
            drivers,
            has_sys_file,
        })
    }

    fn pe_arch(&self, file: &LogicalPath) -> Option<Arch> {
        let at = self.read_of(file).ok()??;
        check_walk_root(at.parent()?).ok()?;
        if is_link_or_cloud(fs::symlink_metadata(&at).ok()?.file_attributes()) {
            return None;
        }
        let mut f = fs::File::open(&at).ok()?;
        let len = f.metadata().ok()?.len();
        tos_apps::runtime::pe_arch(&mut f, len)
    }

    fn resolve_under(&self, raw: &str, install_dir: &LogicalPath) -> Option<LogicalPath> {
        self.roots
            .logical(raw)
            .filter(|p| name::path_under(p, install_dir))
    }

    /// Bậc chặt (`name::path_under`): `build_apps` dùng cho exe chính (cấp lòng tin chạy thử) và gán thành phần.
    fn is_under(&self, path: &LogicalPath, dir: &LogicalPath) -> bool {
        name::path_under(path, dir)
    }
}

impl BuildSource for WinAppSource<'_> {
    /// `InstallLocation` → `LogicalPath` theo bảng gốc ([`AppRoots::logical`]); phạm vi cài không đổi kết quả (gốc
    /// `Profile` chỉ có cho user trong gói).
    fn to_logical(&self, install_location: &str, _scope: &Scope) -> Option<LogicalPath> {
        self.roots.logical(install_location)
    }

    /// Duyệt trên bản chụp, **không** loại trừ gì: mọi mục `walk` bỏ đều tính vào `skipped` (cổng ADR 0014 mục 8 ở
    /// máy đích không mở khi thiếu tệp).
    fn walk_install(&self, dir: &LogicalPath, max_items: usize) -> Result<WalkedTree, WalkError> {
        // App cài theo user mà đăng ký lớp của user đó không đọc được: không chép nguyên khối (liên kết tệp, COM của app
        // có thể thiếu). `build_apps` hạ app với lý do cây không đọc được, `apply_class_gaps` thay bằng lý do đúng.
        if self.user_classes_missing_for(dir) {
            self.cache.borrow_mut().refused.push(dir.clone());
            return Err(WalkError::Failed(
                "không đọc được đăng ký lớp của người dùng".into(),
            ));
        }
        let at = self
            .read_of(dir)?
            .ok_or_else(|| WalkError::Failed("thư mục cài không có".into()))?;
        walk_tree(&at, dir, &Exclusions::new(Vec::<String>::new()), max_items)
    }

    fn walk_target(
        &self,
        t: &FileTarget,
        excludes: &[LogicalPath],
    ) -> Result<Vec<ItemKind>, String> {
        let at = match self.read_of(&t.path) {
            Ok(Some(at)) => at,
            Ok(None) => return Ok(Vec::new()),
            Err(_) => return Err("ổ không có trong bản chụp".into()),
        };
        let md = match fs::symlink_metadata(&at) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err("không đọc được".into()),
        };
        // Liên kết: không đi theo (như `walk`).
        if md.file_attributes() & 0x400 != 0 {
            return Ok(Vec::new());
        }
        let patterns: Vec<String> = excludes
            .iter()
            .filter(|x| x.root == t.path.root)
            .map(|x| x.rel.clone())
            .collect();
        if t.is_dir {
            if !md.is_dir() {
                return Ok(Vec::new());
            }
            let ex = Exclusions::default().with(patterns);
            let w = walk(&at, &t.path, &ex).map_err(|_| "không duyệt được".to_string())?;
            return Ok(w.items);
        }
        if !md.is_file() {
            return Ok(Vec::new());
        }
        target_file(&at, &t.path)
    }

    fn reg_tree(&self, t: &RegTarget) -> Result<Vec<ItemKind>, String> {
        match &t.hive {
            RegHive::LocalMachine => tree_items(&SourceHive::local_machine(), t),
            RegHive::User(sid) => self.hive_items(sid, t),
        }
    }

    fn runtimes(&self, dir: &LogicalPath) -> RuntimeNeeds {
        match self.read_of(dir) {
            Ok(Some(at)) if check_walk_root(&at).is_ok() => tos_apps::runtime::detect_runtimes(&at),
            _ => RuntimeNeeds::default(),
        }
    }
}

/// Mục `File` của một tệp (đường đọc `at`, đường dẫn logic `path`): duyệt thư mục cha **trên đường đọc**, loại mọi anh
/// em (như `outlook::add_files`), chỉ giữ `File` khớp đúng tên.
fn target_file(at: &Path, path: &LogicalPath) -> Result<Vec<ItemKind>, String> {
    let Some(parent) = at.parent() else {
        return Ok(Vec::new());
    };
    check_walk_root(parent)
        .map_err(|_| "thư mục nằm dưới liên kết hay thư mục đám mây".to_string())?;
    let (dir_rel, file) = path.rel.rsplit_once('\\').unwrap_or(("", &path.rel));
    let join = |n: &str| {
        if dir_rel.is_empty() {
            n.to_string()
        } else {
            format!(r"{dir_rel}\{n}")
        }
    };
    // Bậc chặt (`name::eq_name`, như NTFS): tệp đúng tên quy tắc; mọi anh em khác bị loại.
    let want = join(file);
    let siblings: Vec<String> = fs::read_dir(parent)
        .map_err(|_| "không đọc được thư mục".to_string())?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .map(|n| join(&n))
        .filter(|r| !name::eq_name(r, &want))
        .collect();
    let logical = LogicalPath::new(path.root.clone(), dir_rel).map_err(|e| e.to_string())?;
    let w = walk(parent, &logical, &Exclusions::new(siblings))
        .map_err(|_| "không duyệt được".to_string())?;
    Ok(w.items
        .into_iter()
        .filter(|k| matches!(k, ItemKind::File(f) if name::eq_name(&f.path.rel, &want)))
        .collect())
}

/// Thiếu đăng ký lớp của user (CHẶN 2 soát #241): app có thư mục cài bị [`WinAppSource::walk_install`] từ chối (đã bị
/// `build_apps` hạ khỏi `CopyWhole` với [`REASON_TREE_UNREADABLE`]) nhận lý do đúng
/// [`REASON_USER_CLASSES_UNREADABLE`]; còn user thiếu thì app cài cho cả máy vẫn chép nguyên khối nhận
/// [`NOTE_USER_CLASSES_MISSING`].
pub(crate) fn apply_class_gaps(
    records: &mut [AppRecord],
    refused: &[LogicalPath],
    any_missing: bool,
) {
    for r in records.iter_mut() {
        let was_refused = r
            .install_dir
            .as_ref()
            .is_some_and(|d| refused.iter().any(|x| name::same_path_loose(x, d)));
        if was_refused
            && r.strategy == AppStrategy::ManualOnly
            && r.reasons.last().map(String::as_str) == Some(REASON_TREE_UNREADABLE)
        {
            r.reasons.pop();
            r.reasons.push(REASON_USER_CLASSES_UNREADABLE.into());
        }
        if any_missing
            && r.strategy == AppStrategy::CopyWhole
            && matches!(r.scope, Some(InstallScope::Machine))
        {
            add_notes(r, &[NOTE_USER_CLASSES_MISSING.to_string()]);
        }
    }
}

/// [`apply_class_gaps`] với kết quả của `src` (thử mở đăng ký lớp của mọi user trong gói).
pub(crate) fn class_gaps(records: &mut [AppRecord], src: &WinAppSource) {
    // Chỉ mở hive lớp của mọi user khi có app cho cả máy còn chép nguyên khối (cần ghi chú).
    let machine_copy = records.iter().any(|r| {
        r.strategy == AppStrategy::CopyWhole && matches!(r.scope, Some(InstallScope::Machine))
    });
    let missing = machine_copy && src.any_user_classes_missing();
    apply_class_gaps(records, &src.refused(), missing);
    if missing {
        tracing::warn!("app records adjusted for unreadable user class hives");
    }
}

/// Ghi chú "tạo lại bằng tay" cho mọi app `CopyWhole` (doc [`WinAppSource::recreate_notes`]).
pub(crate) fn add_recreate_notes(records: &mut [AppRecord], src: &WinAppSource) {
    for r in records.iter_mut() {
        if r.strategy != AppStrategy::CopyWhole {
            continue;
        }
        let Some(dir) = r.install_dir.clone() else {
            continue;
        };
        let add = src.recreate_notes(&dir);
        if !add.is_empty() {
            add_notes(r, &add);
        }
    }
}

/// Bỏ mọi tham chiếu tới `ids` khỏi bản ghi app (mục bị bỏ khỏi gói): `components`, `guessed`, `sensitive`; `main_exe`
/// trỏ vào tệp bị bỏ → `None`. Số mục `install_tree` giữ nguyên (con số máy nguồn ghi; cổng máy đích sẽ đóng).
pub(crate) fn forget_items(
    records: &mut [AppRecord],
    ids: &BTreeSet<ItemId>,
    paths: &[LogicalPath],
) {
    for r in records {
        r.components.retain(|i| !ids.contains(i));
        r.guessed.retain(|i| !ids.contains(i));
        r.sensitive.retain(|i| !ids.contains(i));
        if r.main_exe.as_ref().is_some_and(|e| paths.contains(e)) {
            r.main_exe = None;
        }
    }
}

/// Mục `id` (đường dẫn `path` nếu là tệp/thư mục) **đã bị bỏ** khỏi `m.items` sau `build_apps` (đọc lỗi khi đóng gói).
/// Giữ bất biến cổng máy đích (C3: số mục của cây cài trong gói bằng `install_tree` với mọi app `CopyWhole`):
/// - mọi app `CopyWhole` có thư mục cài chứa `path` (app sở hữu và các app tổ tiên, vì `install_tree` của chúng đều
///   đếm mục này) bị hạ như `build_apps` hạ (`strategy = ManualOnly`, câu lý do cuối thay bằng
///   [`REASON_INSTALL_TREE_INCOMPLETE`], bỏ cây và thành phần tầng B, `main_exe = None`); mục cây và tầng B của app
///   bị hạ mà do bước dựng app thêm (mã ≥ `built_from`) bị bỏ khỏi gói, mục đã có trước (thư mục dữ liệu) giữ lại;
///   `install_tree` = số mục còn lại dưới thư mục (như `build_apps` làm với app không chép nguyên khối);
/// - app khác có mục trong `components` (tệp của quy tắc): chỉ gỡ mục, thêm [`NOTE_APP_ITEM_UNREADABLE`].
///
/// Trả các mục đã bỏ thêm khỏi `m.items` (bên gọi bỏ đường đọc, luồng, byte).
pub(crate) fn drop_app_item(
    m: &mut Manifest,
    id: ItemId,
    path: Option<&LogicalPath>,
    built_from: u64,
) -> Vec<Item> {
    let owners: Vec<usize> = (0..m.apps.len())
        .filter(|&i| m.apps[i].components.contains(&id))
        .collect();
    let victims: Vec<usize> = (0..m.apps.len())
        .filter(|&i| {
            let a = &m.apps[i];
            a.strategy == AppStrategy::CopyWhole
                && path.is_some_and(|p| {
                    a.install_dir
                        .as_ref()
                        .is_some_and(|d| name::path_under_loose(p, d))
                })
        })
        .collect();
    let paths: Vec<LogicalPath> = path.cloned().into_iter().collect();
    forget_items(&mut m.apps, &BTreeSet::from([id]), &paths);
    let mut gone: BTreeSet<ItemId> = BTreeSet::new();
    for &v in &victims {
        let a = &mut m.apps[v];
        let Some(dir) = a.install_dir.clone() else {
            continue;
        };
        a.strategy = AppStrategy::ManualOnly;
        a.reasons.pop();
        a.reasons.push(REASON_INSTALL_TREE_INCOMPLETE.into());
        a.main_exe = None;
        for item in &m.items {
            if !a.components.contains(&item.id) {
                continue;
            }
            let tree_or_tier_b = match &item.kind {
                ItemKind::File(f) => name::path_under_loose(&f.path, &dir),
                ItemKind::Directory(d) => name::path_under_loose(&d.path, &dir),
                ItemKind::Setting(s) => s.kind.is_tier_b(),
                _ => false,
            };
            if tree_or_tier_b {
                gone.insert(item.id);
            }
        }
    }
    forget_items(&mut m.apps, &gone, &[]);
    let (removed, kept): (Vec<Item>, Vec<Item>) = std::mem::take(&mut m.items)
        .into_iter()
        .partition(|i| gone.contains(&i.id) && i.id.0 >= built_from);
    m.items = kept;
    for &v in &victims {
        let Some(dir) = m.apps[v].install_dir.clone() else {
            continue;
        };
        m.apps[v].install_tree = tree_count(&m.items, &dir);
    }
    for o in owners {
        if !victims.contains(&o) {
            add_notes(&mut m.apps[o], &[NOTE_APP_ITEM_UNREADABLE.to_string()]);
        }
    }
    tracing::warn!(
        demoted = victims.len(),
        removed = removed.len(),
        "app item unreadable, app records adjusted"
    );
    removed
}

/// Số `File`/`Directory` trong `items` nằm dưới (hoặc bằng) `dir`, cùng cách `build_apps` và `Manifest::check_apps` đếm.
pub(crate) fn tree_count(items: &[Item], dir: &LogicalPath) -> InstallTree {
    let mut t = InstallTree::default();
    for i in items {
        match &i.kind {
            ItemKind::File(f) if name::path_under_loose(&f.path, dir) => t.files += 1,
            ItemKind::Directory(d) if name::path_under_loose(&d.path, dir) => t.dirs += 1,
            _ => {}
        }
    }
    t
}

/// Khẳng định cho test: mọi app còn `CopyWhole` có `install_tree` **bằng** số mục của cây trong gói (cổng máy đích, C3).
#[cfg(test)]
pub(crate) fn assert_install_trees(m: &Manifest) {
    for a in &m.apps {
        if a.strategy != AppStrategy::CopyWhole {
            continue;
        }
        let dir = a
            .install_dir
            .as_ref()
            .expect("CopyWhole phải có thư mục cài");
        assert_eq!(
            a.install_tree,
            tree_count(&m.items, dir),
            "install_tree của app số {} khác số mục của cây trong gói",
            a.id.0
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use tos_apps::scan::ScannedApp;
    use tos_model::{AppSource, FileItem, MachineInfo, RunContext, SCHEMA_VERSION};
    use tos_win::settings::task::{TaskAction, TaskLogonType, TaskRunLevel};

    use super::*;

    fn sid(n: u32) -> Sid {
        Sid(format!("S-1-5-21-1-2-3-{n}"))
    }

    fn user(n: u32, dir: &str) -> UserProfile {
        UserProfile {
            sid: sid(n),
            account: format!(r"MAY\u{n}"),
            profile_dir: dir.into(),
            is_domain: false,
        }
    }

    fn pf(rel: &str) -> LogicalPath {
        LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
    }

    fn roots() -> AppRoots {
        AppRoots::from_table(vec![(PathRoot::ProgramFiles, PathBuf::from(r"C:\PF"))])
    }

    fn dirs(rels: &[&str]) -> Vec<(LogicalPath, String)> {
        rels.iter()
            .map(|r| (pf(r), format!(r"C:\PF\{r}")))
            .collect()
    }

    fn service(exe: &str) -> ServicePayload {
        serde_json::from_value(serde_json::json!({
            "name": "AcmeSync", "display_name": "Acme Sync", "description": null,
            "service_type": "own_process", "start": "auto", "error_control": "normal",
            "exe": {"root": {"kind": "program_files"}, "rel": exe},
            "args": [], "load_order_group": null, "dependencies": [],
            "account": {"kind": "local_system"}, "sid_type": "unrestricted",
            "required_privileges": [], "parameters": [], "parameters_truncated": false
        }))
        .unwrap()
    }

    fn task(principal: TaskPrincipal, exes: &[&str]) -> TaskPayload {
        TaskPayload {
            path: r"\Acme\Updater".into(),
            xml: "<Task/>".into(),
            principal,
            logon_type: TaskLogonType::InteractiveToken,
            run_level: TaskRunLevel::Limited,
            enabled: true,
            actions: exes
                .iter()
                .map(|e| TaskAction {
                    exe: pf(e),
                    args: vec![],
                    working_dir: None,
                })
                .collect(),
        }
    }

    fn found_dirs(f: &[FoundComponent]) -> Vec<String> {
        f.iter().map(|c| c.install_dir.rel.clone()).collect()
    }

    /// Service: một `FoundComponent` cho **mỗi** thư mục cài exe trỏ vào (thư mục lồng nhau → cả hai), không cho thư
    /// mục cùng tiền tố chuỗi (`Acme` với `Acme2`); `SettingItem` đúng loại, tên, payload; không chủ.
    #[test]
    fn service_payload_to_found_per_dir() {
        let d = dirs(&["Acme", r"Acme\Sub", "Acme2", "Other"]);
        let f = service_found(&service(r"Acme\Sub\svc.exe"), &d, &roots());
        assert_eq!(found_dirs(&f), ["Acme", r"Acme\Sub"]);
        let ItemKind::Setting(s) = &f[0].item.kind else {
            panic!("phải là Setting")
        };
        assert_eq!(s.kind, SettingKind::Service);
        assert_eq!(s.name, "AcmeSync");
        assert_eq!(
            serde_json::from_value::<ServicePayload>(s.payload.clone()).unwrap(),
            service(r"Acme\Sub\svc.exe")
        );
        assert!(f.iter().all(|c| c.item.owner.is_none()));
        let only = service_found(&service(r"Acme\svc.exe"), &d, &roots());
        assert_eq!(found_dirs(&only), ["Acme"]);
        // Thư mục chữ khác hoa/thường vẫn là một (guard so theo thành phần, không phân biệt hoa thường).
        let upper = service_found(&service(r"ACME\svc.exe"), &d, &roots());
        assert_eq!(found_dirs(&upper), ["Acme"]);
    }

    /// Task: mỗi thư mục cài mà **một** hành động trỏ vào (hai thư mục không lồng nhau → hai mục); tên = đường dẫn task.
    #[test]
    fn task_payload_to_found_per_dir() {
        let d = dirs(&["Acme", "Beta", r"Acme\Tools", "Gamma"]);
        let t = task(
            TaskPrincipal::System,
            &[r"Acme\Tools\up.exe", r"Beta\b.exe"],
        );
        let f = task_found(&t, &d, &roots(), &[]);
        assert_eq!(found_dirs(&f), ["Acme", "Beta", r"Acme\Tools"]);
        let ItemKind::Setting(s) = &f[0].item.kind else {
            panic!("phải là Setting")
        };
        assert_eq!(s.kind, SettingKind::ScheduledTask);
        assert_eq!(s.name, r"\Acme\Updater");
    }

    /// C3: chủ của task = SID nguồn khi principal là user trong gói; user ngoài gói hay tài khoản máy → không chủ.
    #[test]
    fn task_owner_only_for_users_in_package() {
        let users = [user(1001, r"C:\Users\an")];
        let d = dirs(&["Acme"]);
        let owner = |p: TaskPrincipal| {
            let f = task_found(&task(p, &[r"Acme\a.exe"]), &d, &roots(), &users);
            assert_eq!(f.len(), 1);
            f[0].item.owner.clone()
        };
        assert_eq!(
            owner(TaskPrincipal::User { sid: sid(1001) }),
            Some(sid(1001))
        );
        assert_eq!(owner(TaskPrincipal::User { sid: sid(1002) }), None);
        assert_eq!(owner(TaskPrincipal::System), None);
        assert_eq!(owner(TaskPrincipal::LocalService), None);
    }

    /// Cây thư mục cài: gồm `Directory` của chính thư mục; mục bị `Exclusions` bỏ tính vào `skipped`; quá trần →
    /// `over_limit`, không giữ cây.
    #[test]
    fn walk_tree_counts_skipped_and_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let at = tmp.path().join("Acme");
        fs::create_dir_all(at.join("bin")).unwrap();
        fs::write(at.join("acme.exe"), b"MZ").unwrap();
        fs::write(at.join(r"bin\lib.dll"), b"x").unwrap();
        fs::write(at.join("Thumbs.db"), b"x").unwrap();
        let dir = pf("Acme");
        let none = Exclusions::new(Vec::<String>::new());
        let all = walk_tree(&at, &dir, &none, 100).unwrap();
        assert_eq!(all.skipped, 0);
        assert!(!all.over_limit);
        assert_eq!(all.items.len(), 5, "gốc + bin + 3 tệp");
        assert!(matches!(&all.items[0], ItemKind::Directory(d) if d.path == dir));
        let ex = walk_tree(&at, &dir, &Exclusions::default(), 100).unwrap();
        assert_eq!(ex.skipped, 1, "Thumbs.db bị loại trừ phải tính là bỏ sót");
        assert_eq!(ex.items.len(), 4);
        let big = walk_tree(&at, &dir, &none, 3).unwrap();
        assert!(big.over_limit);
        assert!(big.items.is_empty());
        assert!(matches!(
            walk_tree(&tmp.path().join("khong-co"), &dir, &none, 100),
            Err(WalkError::Failed(_))
        ));
    }

    fn source<'a>(
        users: &'a [UserProfile],
        roots: &'a AppRoots,
        read: ReadPath<'a>,
    ) -> WinAppSource<'a> {
        WinAppSource::new(users, &[], &[], roots, &[], read)
    }

    /// Thư mục cài có trên máy mà ổ không có trong bản chụp → `NotSnapshotted`; thư mục không có → lỗi khác; ổ có trong
    /// bản chụp → duyệt trên đường đọc.
    #[test]
    fn walk_install_not_snapshotted() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join(r"AppData\Local\Programs\Acme")).unwrap();
        fs::write(tmp.path().join(r"AppData\Local\Programs\Acme\a.exe"), b"MZ").unwrap();
        let u = [user(1001, &tmp.path().to_string_lossy())];
        let roots = AppRoots::default().with_users(&u);
        let dir =
            LogicalPath::new(PathRoot::Profile(sid(1001)), r"AppData\Local\Programs\Acme").unwrap();
        let no_snapshot = |_: &Path| None;
        let src = source(&u, &roots, &no_snapshot);
        assert_eq!(
            src.walk_install(&dir, 100).unwrap_err(),
            WalkError::NotSnapshotted
        );
        let gone =
            LogicalPath::new(PathRoot::Profile(sid(1001)), r"AppData\Local\Programs\Gone").unwrap();
        let live = |p: &Path| Some(p.to_path_buf());
        let src = source(&u, &roots, &live);
        assert!(matches!(
            src.walk_install(&gone, 100),
            Err(WalkError::Failed(_))
        ));
        let w = src.walk_install(&dir, 100).unwrap();
        assert_eq!(w.items.len(), 2);
        assert_eq!(w.skipped, 0);
        // Gốc không có trong bảng (ổ khác) → không phải lỗi chụp.
        assert!(matches!(
            src.walk_install(&pf("Acme"), 100),
            Err(WalkError::Failed(_))
        ));
    }

    /// Soát #241 lần 3: chữ ổ của `InstallLocation` thô cho tập ổ cấm, không cần thư mục tồn tại hay đổi được.
    #[test]
    fn install_drive_forms() {
        for (raw, want) in [
            (r"D:\Apps\Acme", Some('D')),
            (r#"  "e:\Apps\Acme\"  "#, Some('E')),
            (r"\\?\d:\Program Files\Acme", Some('D')),
            (r"\\.\F:\Apps", Some('F')),
            (r"\??\g:\Apps", Some('G')),
            (r"D:\Apps\..\Acme", Some('D')),
            (r"\\server\share\Acme", None),
            (r"\\?\UNC\server\share\Acme", None),
            (r"%KHONG_CO_BIEN_NAY%\Acme", None),
            (r"Apps\Acme", None),
            ("", None),
        ] {
            assert_eq!(install_drive(raw, &process_env), want, "{raw}");
        }
        let sys = std::env::var("SystemDrive").unwrap();
        let want = sys.chars().next().map(|c| c.to_ascii_uppercase());
        assert_eq!(install_drive(r"%SystemDrive%\Apps", &process_env), want);
        // Biến ở đầu kèm `..` (guard W0 không nhận): vẫn giải biến rồi lấy ổ.
        let env = |n: &str| (n == "APPROOT").then(|| r"d:\Apps".to_string());
        assert_eq!(install_drive(r"%APPROOT%\Acme\..\Beta", &env), Some('D'));
        assert_eq!(
            install_drive(r#""%APPROOT%\Acme\..\Beta""#, &env),
            Some('D')
        );
        assert_eq!(install_drive(r"%KHAC%\Acme\..\Beta", &env), None);
    }

    /// Đổi `InstallLocation`: dạng thường dưới gốc trong bảng (ngoặc kép, `\` cuối được); tên 8.3, gốc, ổ khác, mạng → `None`.
    #[test]
    fn install_location_to_logical() {
        let r = AppRoots::from_table(vec![
            (PathRoot::ProgramFiles, PathBuf::from(r"C:\Program Files")),
            (PathRoot::Profile(sid(1001)), PathBuf::from(r"C:\Users\an")),
        ]);
        assert_eq!(r.logical(r"C:\Program Files\Acme\"), Some(pf("Acme")));
        assert_eq!(
            r.logical(r#""c:\program files\Acme App""#),
            Some(pf("Acme App"))
        );
        assert_eq!(
            r.logical(r"C:\Users\an\AppData\Local\Programs\X"),
            Some(
                LogicalPath::new(PathRoot::Profile(sid(1001)), r"AppData\Local\Programs\X")
                    .unwrap()
            )
        );
        for bad in [
            r"C:\PROGRA~1\Acme",
            r"C:\Program Files",
            r"D:\Apps\Acme",
            r"\\srv\share\Acme",
            r"C:\Program Files\..\Windows",
            "",
        ] {
            assert_eq!(r.logical(bad), None, "{bad}");
        }
    }

    /// Ghi chú "tạo lại bằng tay": có tên, cắt ≤ 500 ký tự, tối đa 8 câu (câu cuối nhường chỗ), không trùng.
    #[test]
    fn recreate_notes_bounded() {
        let issues = Issues {
            services: vec!["AcmeSvc".into()],
            tasks: vec!["x".repeat(600)],
            shortcuts: vec![],
            shortcuts_skipped: 2,
            classes: vec![],
        };
        let n = issues.notes();
        assert_eq!(n.len(), 1, "một câu cho mọi loại");
        assert!(n[0].starts_with(NOTE_RECREATE_HEAD) && n[0].contains("AcmeSvc"));
        assert_eq!(n[0].chars().count(), MAX_APP_NOTE_CHARS, "cắt");
        let short = Issues {
            shortcuts_skipped: 2,
            ..Issues::default()
        }
        .notes();
        assert_eq!(short, [format!("{NOTE_RECREATE_HEAD} 2 lối tắt khác.")]);
        let mut r = record(vec![]);
        r.notes = (0..MAX_APP_NOTES).map(|i| format!("câu {i}")).collect();
        add_notes(&mut r, &n);
        assert_eq!(r.notes.len(), MAX_APP_NOTES);
        assert!(r.notes.contains(&n[0]));
        add_notes(&mut r, &n);
        assert_eq!(r.notes.len(), MAX_APP_NOTES, "không thêm trùng");
        assert!(!Issues::default().any());
        assert!(Issues::default().notes().is_empty());
    }

    fn record(components: Vec<ItemId>) -> AppRecord {
        AppRecord {
            id: tos_model::AppId(0),
            name: "Acme".into(),
            version: None,
            publisher: None,
            install_dir: None,
            sources: vec![],
            winget_id: None,
            tier: tos_model::Tier::Yellow,
            reasons: vec![],
            strategy: AppStrategy::ManualOnly,
            components,
            scope: None,
            arch: None,
            winget_match: None,
            rule: None,
            guessed: vec![],
            sensitive: vec![],
            blocks: vec![],
            notes: vec![],
            runtimes: vec![],
            main_exe: None,
            install_tree: Default::default(),
        }
    }

    /// Bỏ mục khỏi gói: bỏ khỏi thành phần, đoán, nhạy cảm; `main_exe` trỏ vào tệp bị bỏ → `None`.
    #[test]
    fn forget_dropped_items() {
        let mut r = record(vec![ItemId(1), ItemId(2)]);
        r.guessed = vec![ItemId(2)];
        r.sensitive = vec![ItemId(2)];
        r.main_exe = Some(pf(r"Acme\a.exe"));
        let mut rs = [r];
        forget_items(&mut rs, &BTreeSet::from([ItemId(2)]), &[pf(r"Acme\a.exe")]);
        assert_eq!(rs[0].components, [ItemId(1)]);
        assert!(rs[0].guessed.is_empty() && rs[0].sensitive.is_empty());
        assert_eq!(rs[0].main_exe, None);
    }

    // ---- build_into với BuildSource giả ----

    /// App giả cài ở `ProgramFiles\Acme`: cây hai tệp, một service. Thư mục trong danh sách: từ chối duyệt (như
    /// [`WinAppSource::walk_install`] khi thiếu đăng ký lớp của user).
    struct Fake(Vec<LogicalPath>);

    impl TierBSource for Fake {
        fn components_in(&self, dirs: &[LogicalPath]) -> Result<Vec<FoundComponent>, String> {
            let svc = service(r"Acme\acme.exe");
            Ok(service_found(
                &svc,
                &dirs
                    .iter()
                    .map(|d| (d.clone(), format!(r"C:\PF\{}", d.rel)))
                    .collect::<Vec<_>>(),
                &roots(),
            ))
        }
        fn drivers_in(&self, _: &LogicalPath) -> Result<DriverScan, String> {
            Ok(DriverScan::default())
        }
        fn pe_arch(&self, _: &LogicalPath) -> Option<Arch> {
            Some(Arch::X64)
        }
        fn resolve_under(&self, _: &str, _: &LogicalPath) -> Option<LogicalPath> {
            None
        }
        fn is_under(&self, p: &LogicalPath, d: &LogicalPath) -> bool {
            name::path_under(p, d)
        }
    }

    fn file(rel: &str) -> ItemKind {
        ItemKind::File(FileItem {
            path: pf(rel),
            size: 3,
            attributes: 0x20,
            created_ft: 0,
            modified_ft: 0,
            sddl: None,
            alt_streams: vec![],
            blake3: None,
        })
    }

    impl BuildSource for Fake {
        fn to_logical(&self, loc: &str, _: &Scope) -> Option<LogicalPath> {
            AppRoots::from_table(vec![
                (PathRoot::ProgramFiles, PathBuf::from(r"C:\PF")),
                (PathRoot::Profile(sid(1001)), PathBuf::from(r"C:\Users\an")),
            ])
            .logical(loc)
        }
        fn walk_install(&self, dir: &LogicalPath, _: usize) -> Result<WalkedTree, WalkError> {
            if self.0.iter().any(|d| name::same_path_loose(d, dir)) {
                return Err(WalkError::Failed("từ chối".into()));
            }
            Ok(WalkedTree {
                items: vec![
                    ItemKind::Directory(DirItem {
                        path: dir.clone(),
                        attributes: 0x10,
                        sddl: None,
                    }),
                    file(r"Acme\acme.exe"),
                    file(r"Acme\data.bin"),
                ],
                over_limit: false,
                skipped: 0,
            })
        }
        fn walk_target(&self, _: &FileTarget, _: &[LogicalPath]) -> Result<Vec<ItemKind>, String> {
            Ok(vec![])
        }
        fn reg_tree(&self, _: &RegTarget) -> Result<Vec<ItemKind>, String> {
            Ok(vec![])
        }
        fn runtimes(&self, _: &LogicalPath) -> RuntimeNeeds {
            RuntimeNeeds::default()
        }
    }

    #[derive(Default)]
    struct Quiet(Vec<String>);

    impl Notes for Quiet {
        fn say(&mut self, _: &str) {}
        fn warn(&mut self, m: &str) {
            self.0.push(m.into());
        }
    }

    /// `build_into` trên `Scanned` có sẵn một tệp dữ liệu: mục app nối tiếp mã, tệp có đường đọc, cộng byte; manifest
    /// dựng từ kết quả qua `Manifest::check_apps` (gồm `check_tier_b`).
    #[test]
    fn build_into_manifest_passes_check_apps() {
        let u = user(1001, r"C:\Users\an");
        let mut scan = Scanned::default();
        let doc = LogicalPath::new(PathRoot::Profile(u.sid.clone()), r"Documents\a.txt").unwrap();
        scan.items.push(Item {
            id: ItemId(0),
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: Some(u.sid.clone()),
            kind: ItemKind::File(FileItem {
                path: doc,
                size: 5,
                attributes: 0x20,
                created_ft: 0,
                modified_ft: 0,
                sddl: None,
                alt_streams: vec![],
                blake3: None,
            }),
        });
        scan.paths.insert(ItemId(0), PathBuf::from(r"X:\a.txt"));
        scan.total_bytes = 5;
        let apps = ScanResult {
            apps: vec![scanned("Acme", r"C:\PF\Acme", Scope::Machine)],
            winget_installed: Default::default(),
            warnings: vec![],
        };
        let users = [u];
        let parts = BuildParts {
            scan: &apps,
            rules: &RuleSet::default(),
            winget_map: &WingetMap::default(),
            users: &users,
            known: &BTreeMap::new(),
            listing: &Listing::default(),
            outlook_items: &[],
        };
        let mut notes = Quiet::default();
        let read = |p: &LogicalPath| Some(PathBuf::from(format!(r"\\?\GLOBALROOT\snap\{}", p.rel)));
        let (records, first) = build_into(&parts, &Fake(vec![]), &read, &mut scan, &mut notes);
        assert_eq!(first, 1);
        assert_eq!(records.len(), 1);
        let a = &records[0];
        assert_eq!(a.strategy, AppStrategy::CopyWhole, "{:?}", a.reasons);
        assert_eq!(a.main_exe, Some(pf(r"Acme\acme.exe")));
        for (i, item) in scan.items.iter().enumerate() {
            assert_eq!(item.id.0, i as u64);
        }
        // Gốc, hai tệp, service.
        assert_eq!(scan.items.len(), 5);
        let files: Vec<ItemId> = scan
            .items
            .iter()
            .skip(1)
            .filter(|i| matches!(i.kind, ItemKind::File(_)))
            .map(|i| i.id)
            .collect();
        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|id| scan.paths.contains_key(id)));
        assert_eq!(scan.total_bytes, 11);
        assert!(scan.items.iter().any(
            |i| matches!(&i.kind, ItemKind::Setting(s) if s.kind == SettingKind::Service)
                && a.components.contains(&i.id)
        ));
        manifest(&users, &scan, records).check_apps().unwrap();
        assert!(notes.0.is_empty(), "{:?}", notes.0);
    }

    pub(crate) fn scanned(name: &str, loc: &str, scope: Scope) -> ScannedApp {
        ScannedApp {
            name: name.into(),
            version: Some("1.0".into()),
            publisher: Some("Hãng".into()),
            install_location: Some(loc.into()),
            sources: vec![AppSource::UninstallKey],
            scope,
            arch: Some(Arch::X64),
            uninstall_keys: vec![],
            uninstall_string: None,
            msi_product_code: None,
            package_full_name: None,
            package_family: None,
            estimated_size_kb: None,
            display_icon: None,
        }
    }

    fn manifest(users: &[UserProfile], scan: &Scanned, apps: Vec<AppRecord>) -> Manifest {
        Manifest {
            schema_version: SCHEMA_VERSION,
            base: None,
            presync: false,
            package_id: "goi-app".into(),
            created_unix: 0,
            source: MachineInfo {
                hostname: "may".into(),
                os_product: "Windows 11 Pro".into(),
                os_build: 26100,
                os_display_version: "24H2".into(),
                arch: tos_model::Arch::X64,
                locale: "vi-VN".into(),
            },
            users: users.to_vec(),
            items: scan.items.clone(),
            apps,
        }
    }

    /// CHẶN 2 (soát #241): không mở được đăng ký lớp của user → app cài theo user đó bị `build_apps` hạ khỏi
    /// `CopyWhole` (cây bị từ chối) và nhận lý do cố định; app cài cho cả máy vẫn chép nguyên khối, thêm ghi chú; gói
    /// vẫn qua `check_apps`.
    #[test]
    fn missing_user_classes_demotes_user_app_only() {
        let users = [user(1001, r"C:\Users\an")];
        let user_dir =
            LogicalPath::new(PathRoot::Profile(sid(1001)), r"AppData\Local\Programs\Beta").unwrap();
        let apps = ScanResult {
            apps: vec![
                scanned("Acme", r"C:\PF\Acme", Scope::Machine),
                scanned(
                    "Beta",
                    r"C:\Users\an\AppData\Local\Programs\Beta",
                    Scope::User(sid(1001)),
                ),
            ],
            winget_installed: Default::default(),
            warnings: vec![],
        };
        let parts = BuildParts {
            scan: &apps,
            rules: &RuleSet::default(),
            winget_map: &WingetMap::default(),
            users: &users,
            known: &BTreeMap::new(),
            listing: &Listing::default(),
            outlook_items: &[],
        };
        let mut scan = Scanned::default();
        let read = |p: &LogicalPath| Some(PathBuf::from(format!(r"X:\{}", p.rel)));
        let fake = Fake(vec![user_dir.clone()]);
        let (mut records, _) = build_into(&parts, &fake, &read, &mut scan, &mut Quiet::default());
        apply_class_gaps(&mut records, std::slice::from_ref(&user_dir), true);
        let by = |n: &str| records.iter().find(|r| r.name == n).unwrap();
        let beta = by("Beta");
        assert_eq!(beta.strategy, AppStrategy::ManualOnly);
        assert_eq!(
            beta.reasons.last().map(String::as_str),
            Some(REASON_USER_CLASSES_UNREADABLE)
        );
        assert!(beta.components.is_empty() && beta.main_exe.is_none());
        let acme = by("Acme");
        assert_eq!(acme.strategy, AppStrategy::CopyWhole, "{:?}", acme.reasons);
        assert!(acme.notes.iter().any(|n| n == NOTE_USER_CLASSES_MISSING));
        assert!(!beta.notes.iter().any(|n| n == NOTE_USER_CLASSES_MISSING));
        manifest(&users, &scan, records.clone())
            .check_apps()
            .unwrap();
        // Đủ đăng ký lớp: không đổi gì.
        let mut again = records.clone();
        let before = again.clone();
        apply_class_gaps(&mut again, &[], false);
        assert_eq!(again, before);
    }

    /// `WinAppSource::walk_install`: app cài theo user mà `UsrClass.dat` của user không mở được (không có file; tệp có
    /// mà nạp lỗi, như `RegLoadAppKeyW` 1009 trên máy thật; SID giả không nạp) → từ chối duyệt, ghi nhận thư mục, không
    /// panic; app cài cho cả máy duyệt bình thường.
    #[test]
    fn walk_install_refuses_user_app_without_classes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("an");
        let home2 = tmp.path().join("binh");
        let pf_dir = tmp.path().join("PF");
        fs::create_dir_all(home.join(r"AppData\Local\Programs\Beta")).unwrap();
        fs::create_dir_all(home2.join(r"AppData\Local\Programs\Gamma")).unwrap();
        let hive2 = home2.join(tos_win::settings::classes::USR_CLASS_DAT);
        fs::create_dir_all(hive2.parent().unwrap()).unwrap();
        fs::write(&hive2, vec![0u8; 8192]).unwrap();
        fs::create_dir_all(pf_dir.join("Acme")).unwrap();
        fs::write(pf_dir.join(r"Acme\a.exe"), b"MZ").unwrap();
        let u = [
            user(1001, &home.to_string_lossy()),
            user(1002, &home2.to_string_lossy()),
        ];
        let roots =
            AppRoots::from_table(vec![(PathRoot::ProgramFiles, pf_dir.clone())]).with_users(&u);
        let beta =
            LogicalPath::new(PathRoot::Profile(sid(1001)), r"AppData\Local\Programs\Beta").unwrap();
        let gamma = LogicalPath::new(
            PathRoot::Profile(sid(1002)),
            r"AppData\Local\Programs\Gamma",
        )
        .unwrap();
        let scopes = vec![
            (beta.clone(), Scope::User(sid(1001))),
            (gamma.clone(), Scope::User(sid(1002))),
            (pf("Acme"), Scope::Machine),
        ];
        let live = |p: &Path| Some(p.to_path_buf());
        let src =
            WinAppSource::new(&u, &[], &[], &roots, &[], &live).with_user_classes(scopes, None);
        assert!(matches!(
            src.walk_install(&beta, 100),
            Err(WalkError::Failed(_))
        ));
        assert!(matches!(
            src.walk_install(&gamma, 100),
            Err(WalkError::Failed(_))
        ));
        assert_eq!(src.refused(), [beta, gamma]);
        assert_eq!(src.walk_install(&pf("Acme"), 100).unwrap().items.len(), 2);
        assert!(src.any_user_classes_missing());
    }

    /// CHẶN 1 (soát #241): thư mục cài nằm dưới junction (dẫn ra ngoài bản chụp) → không liệt kê gì qua junction:
    /// `walk_tree` lỗi, `has_sys` lỗi (coi như có driver), danh sách heuristic rỗng. Junction **bên trong** thư mục cài
    /// không được đi vào: không đếm, không tìm `.sys` qua nó, `walk` tính nó vào `skipped`.
    #[test]
    fn junction_never_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(real.join(r"Acme\bin")).unwrap();
        fs::write(real.join(r"Acme\a.exe"), b"MZ").unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("drv.sys"), b"x").unwrap();
        for i in 0..10 {
            fs::write(outside.join(format!("f{i}")), b"x").unwrap();
        }
        let junction = |link: &Path, target: &Path| {
            let ok = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "mklink /J lỗi");
        };
        junction(&tmp.path().join("j"), &real);
        junction(&real.join(r"Acme\link"), &outside);
        let dir = pf("Acme");
        let none = Exclusions::new(Vec::<String>::new());
        // Gốc dưới junction.
        let via = tmp.path().join(r"j\Acme");
        assert!(matches!(
            walk_tree(&via, &dir, &none, 100),
            Err(WalkError::Failed(_))
        ));
        assert!(WinAppSource::has_sys(&via).is_err());
        assert!(subdirs(&tmp.path().join("j")).is_empty());
        assert!(matches!(
            walk_tree(&tmp.path().join("j"), &dir, &none, 100),
            Err(WalkError::Failed(_))
        ));
        // Junction bên trong: không đi vào.
        let at = real.join("Acme");
        assert_eq!(WinAppSource::has_sys(&at), Ok(false));
        assert!(!count_over(&at, 4), "gốc + bin + a.exe + link = 4");
        let w = walk_tree(&at, &dir, &none, 4).unwrap();
        assert!(!w.over_limit);
        assert_eq!(w.skipped, 1, "junction tính là bỏ sót");
        assert_eq!(w.items.len(), 3, "gốc + bin + a.exe");
        assert_eq!(subdirs(&real), ["Acme"]);
        assert_eq!(subdirs(&at), ["bin"]);
    }

    /// NÊN 4 (soát #241): thư mục con bị từ chối đọc (ACE cấm liệt kê cho chính user chạy test) → không làm hỏng cả lượt,
    /// mục bỏ sót tính vào `skipped` (cổng chép nguyên khối đóng, `build_apps` hạ app).
    #[test]
    fn denied_subdir_counts_as_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let at = tmp.path().join("Acme");
        let locked = at.join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(at.join("a.exe"), b"MZ").unwrap();
        fs::write(locked.join("secret.dat"), b"x").unwrap();
        let me = tos_win::profile::current_user_sid().unwrap();
        let icacls = |args: &[&str]| {
            std::process::Command::new("icacls")
                .arg(&locked)
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        };
        struct Unlock<F: Fn(&[&str]) -> bool>(F, String);
        impl<F: Fn(&[&str]) -> bool> Drop for Unlock<F> {
            fn drop(&mut self) {
                (self.0)(&["/remove:d", self.1.as_str()]);
            }
        }
        let grant = format!("*{me}");
        assert!(icacls(&["/deny", &format!("{grant}:(RD)")]), "icacls /deny");
        let _unlock = Unlock(icacls, grant);
        let w = walk_tree(
            &at,
            &pf("Acme"),
            &Exclusions::new(Vec::<String>::new()),
            100,
        )
        .unwrap();
        assert!(w.skipped >= 1, "thư mục không đọc được phải tính là bỏ sót");
        assert!(
            !w.items
                .iter()
                .any(|k| matches!(k, ItemKind::File(f) if f.path.rel.ends_with("secret.dat")))
        );
        assert!(
            w.items
                .iter()
                .any(|k| matches!(k, ItemKind::File(f) if f.path.rel.ends_with("a.exe")))
        );
    }

    /// Dựng gói một app `CopyWhole` (`Fake`: gốc, `acme.exe`, `data.bin`, một service) trên một tệp dữ liệu có sẵn và một
    /// tệp quy tắc giả của app ngoài thư mục cài.
    fn built_package() -> (Manifest, u64, ItemId) {
        let users = [user(1001, r"C:\Users\an")];
        let mut scan = Scanned::default();
        let apps = ScanResult {
            apps: vec![scanned("Acme", r"C:\PF\Acme", Scope::Machine)],
            winget_installed: Default::default(),
            warnings: vec![],
        };
        let parts = BuildParts {
            scan: &apps,
            rules: &RuleSet::default(),
            winget_map: &WingetMap::default(),
            users: &users,
            known: &BTreeMap::new(),
            listing: &Listing::default(),
            outlook_items: &[],
        };
        let read = |p: &LogicalPath| Some(PathBuf::from(format!(r"X:\{}", p.rel)));
        let (mut records, first) = build_into(
            &parts,
            &Fake(vec![]),
            &read,
            &mut scan,
            &mut Quiet::default(),
        );
        // Tệp quy tắc của app (ngoài thư mục cài).
        let rc = ItemId(scan.items.len() as u64);
        scan.items.push(Item {
            id: rc,
            group: "Acme".into(),
            context: RunContext::User,
            owner: Some(sid(1001)),
            kind: ItemKind::File(FileItem {
                path: LogicalPath::new(PathRoot::Profile(sid(1001)), ".acmerc").unwrap(),
                size: 1,
                attributes: 0x20,
                created_ft: 0,
                modified_ft: 0,
                sddl: None,
                alt_streams: vec![],
                blake3: None,
            }),
        });
        records[0].components.push(rc);
        let m = manifest(&users, &scan, records);
        m.check_apps().unwrap();
        assert_install_trees(&m);
        assert_eq!(m.apps[0].strategy, AppStrategy::CopyWhole);
        (m, first, rc)
    }

    fn take(m: &mut Manifest, rel: &str) -> (ItemId, LogicalPath) {
        let pos = m
            .items
            .iter()
            .position(|i| matches!(&i.kind, ItemKind::File(f) if f.path.rel == rel))
            .unwrap();
        let item = m.items.remove(pos);
        let ItemKind::File(f) = item.kind else {
            unreachable!()
        };
        (item.id, f.path)
    }

    /// Yêu cầu bổ sung soát #241: một tệp trong cây cài không đọc được → app hạ khỏi `CopyWhole` (lý do cố định), bỏ cây
    /// và service của app khỏi gói, `install_tree` = số mục còn lại; gói vẫn qua `check_apps`. Tệp ngoài cây (quy tắc) giữ.
    #[test]
    fn unreadable_tree_file_demotes_copy_whole() {
        let (mut m, first, rc) = built_package();
        let (id, path) = take(&mut m, r"Acme\data.bin");
        let removed = drop_app_item(&mut m, id, Some(&path), first);
        let a = &m.apps[0];
        assert_eq!(a.strategy, AppStrategy::ManualOnly);
        assert_eq!(
            a.reasons.last().map(String::as_str),
            Some(REASON_INSTALL_TREE_INCOMPLETE)
        );
        assert_eq!(a.main_exe, None);
        assert_eq!(a.components, [rc], "chỉ còn tệp quy tắc");
        assert_eq!(removed.len(), 3, "gốc, acme.exe, service");
        assert!(
            !m.items
                .iter()
                .any(|i| matches!(&i.kind, ItemKind::Setting(s) if s.kind.is_tier_b()))
        );
        assert_eq!(a.install_tree, InstallTree::default());
        m.check_apps().unwrap();
        assert_install_trees(&m);
    }

    /// Tệp của app ngoài cây cài không đọc được → chỉ gỡ khỏi bản ghi, thêm ghi chú; app vẫn chép nguyên khối, cây giữ.
    #[test]
    fn unreadable_rule_file_only_noted() {
        let (mut m, first, rc) = built_package();
        let before = m.apps[0].install_tree;
        let (id, path) = take(&mut m, ".acmerc");
        assert_eq!(id, rc);
        assert!(drop_app_item(&mut m, id, Some(&path), first).is_empty());
        let a = &m.apps[0];
        assert_eq!(a.strategy, AppStrategy::CopyWhole);
        assert!(!a.components.contains(&rc));
        assert!(a.notes.iter().any(|n| n == NOTE_APP_ITEM_UNREADABLE));
        assert_eq!(a.install_tree, before);
        m.check_apps().unwrap();
        assert_install_trees(&m);
    }

    /// Yêu cầu sau #248: app đã đủ `MAX_APP_NOTES` ghi chú (có cảnh báo mất dữ liệu của `tos-apps`) cộng một mục không
    /// đọc được, thiếu đăng ký lớp và thành phần phải tạo lại → mọi câu báo mất dữ liệu còn, ghi chú của quy tắc nhường
    /// chỗ, không vượt trần, gói vẫn qua `check_apps`.
    #[test]
    fn full_notes_keep_loss_warnings() {
        let (mut m, first, rc) = built_package();
        let mut notes: Vec<String> = (0..MAX_APP_NOTES - 1)
            .map(|i| format!("quy tắc {i}"))
            .collect();
        notes.insert(2, LOSS_WARNINGS[0].to_string());
        m.apps[0].notes = notes;
        let (id, path) = take(&mut m, ".acmerc");
        assert_eq!(id, rc);
        drop_app_item(&mut m, id, Some(&path), first);
        apply_class_gaps(&mut m.apps, &[], true);
        let recreate = Issues {
            services: vec!["AcmeSvc".into()],
            ..Issues::default()
        }
        .notes();
        add_notes(&mut m.apps[0], &recreate);
        let n = &m.apps[0].notes;
        assert_eq!(n.len(), MAX_APP_NOTES);
        for must in [
            LOSS_WARNINGS[0],
            NOTE_APP_ITEM_UNREADABLE,
            NOTE_USER_CLASSES_MISSING,
            recreate[0].as_str(),
        ] {
            assert!(n.iter().any(|x| x == must), "thiếu {must}");
        }
        assert_eq!(n[0], "quy tắc 0", "thứ tự giữ");
        m.check_apps().unwrap();
        assert_install_trees(&m);
    }
}
