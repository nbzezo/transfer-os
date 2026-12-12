//! P5-1b: dựng `Manifest.apps` (và các mục của app) ở máy nguồn từ kết quả quét, logic thuần (ADR 0013 mục 1, 6, 9;
//! ADR 0014 mục 2.8, 7–11).
//!
//! Đầu vào là kết quả quét ([`ScanResult`]), bộ quy tắc, bảng winget, danh sách AppData cho heuristic, các mục đã có trong
//! manifest (thư mục dữ liệu, Outlook) và một [`BuildSource`] cho mọi thứ phải hỏi máy (đổi đường dẫn, duyệt cây, đọc
//! registry, collector tầng B). Module này không gọi `tos-win`, không đọc đĩa hay registry, không ghi log: phần nối
//! Windows (impl [`BuildSource`]) làm ở lõi.
//!
//! **Mỗi app, theo thứ tự quét:**
//! 1. `scan_blocks`;
//! 2. khớp quy tắc (`RuleSet::match_app` → `resolve`), không có thì đoán (`guess_rule`, mọi mục vào `guessed`);
//! 3. tìm mã winget (`find_winget`);
//! 4. đổi thư mục cài sang `LogicalPath` ([`BuildSource::to_logical`]);
//! 5. có thư mục cài → dò driver ([`TierBSource::drivers_in`]) **cho mọi app**, lỗi cũng tính là có driver;
//! 6. `classify`; app có `AppBlock::System` bị bỏ;
//! 7. chỉ app ra `CopyWhole`: duyệt cây thư mục cài rồi [`assemble`], gộp khối chặn của `assemble` rồi `classify` lại.
//!
//! **Hạ khỏi `CopyWhole` không thêm `AppBlock`:** không có thư mục cài, trùng thư mục cài với app đứng trước, cây vượt
//! [`MAX_INSTALL_ITEMS`], lỗi duyệt cây (kể cả bỏ sót mục), ổ không được chụp, tên trùng theo bậc lỏng trong cây
//! ([`REASON_NAME_CASE`]) → `strategy = ManualOnly`, giữ `tier`,
//! câu lý do cuối của `classify` (câu về chép nguyên khối) thay bằng một câu cố định `REASON_*`, bỏ cây và thành phần
//! tầng B. `check_apps` chỉ cấm `CopyWhole` có `blocks`, nên `ManualOnly` không `blocks` vẫn hợp lệ. Thư mục cài không
//! ánh xạ được (`install_dir_unmapped`) thì thêm `AppBlock::InstallDirUnmapped` **trước khi duyệt**, kết quả như
//! `assemble` nhưng không phải duyệt cả gốc `Program Files`.
//!
//! **Gán `ItemId`:** tuần tự từ `first_item_id`. Mục cùng đường dẫn (so không phân biệt hoa thường) với mục đã có
//! ([`ExistingItem`]) hay mục vừa thêm thì dùng lại `ItemId`. Cây thư mục cài của các app `CopyWhole` được thêm trước, rồi
//! mục quy tắc, khóa registry, thành phần tầng B theo thứ tự app.
//!
//! **Sở hữu (bước cuối, trên mọi mục `File`/`Directory`, kể cả mục đã có):** mục dưới thư mục cài của app `CopyWhole`
//! thuộc app `CopyWhole` có thư mục **sâu nhất** chứa nó: có trong `components` của app đó, bị bỏ khỏi `components` của
//! mọi app khác. App cài trong `Documents` vì vậy nhận lại các mục thư mục dữ liệu đã có, không nhân đôi. App
//! `CopyWhole` không giữ thành phần là gốc hay thư mục cha của thư mục cài. `install_tree` của **mọi** app có thư mục
//! cài = max(giá trị của `assemble`, số mục thật trong manifest cuối dưới thư mục đó). Bảng kiểm kê giữ mọi `ItemId`,
//! kể cả mục đã có trùng đường dẫn. Cờ, theo thứ tự: (1) `sensitive`/`guessed` đi theo `ItemId`: mục đã nhạy cảm hay
//! đoán ở bất kỳ app nào thì vẫn thế ở mọi app giữ nó cuối cùng; (2) bỏ `guessed` khỏi mọi `File`/`Directory` dưới
//! (hoặc bằng) thư mục cài mà app `CopyWhole` sở hữu: cây cài là phần bắt buộc của chép nguyên khối, không phải cài đặt
//! đoán, và planner không cho bỏ chọn tệp trong cây; `sensitive` thì **giữ** (không chép âm thầm thứ nhạy cảm, GUI báo
//! người dùng); (3) lọc `guessed`/`sensitive` ⊆ `components`.
//!
//! **So đường dẫn** (P6-3): dùng đúng các hàm công khai của [`tos_model::name`] mà `Manifest::check_apps` dùng, không
//! chép riêng, để mọi manifest dựng ra qua `check_apps`: sở hữu, đếm `install_tree`, "thành phần là cha" theo bậc
//! **lỏng** (chặn); exe chính dưới thư mục cài theo bậc **chặt** (cấp lòng tin). Dùng lại `ItemId` (tra cứu) theo khóa
//! chặt [`strict_key`] (bắc cầu); va chạm theo bậc lỏng (`K` và `\u{212A}`) phát hiện bằng ba tập như
//! `tos_package::validate`, mục sau bị bỏ thay vì tạo hai mục mà gói sẽ từ chối, và không dùng lại mã của mục kia:
//! va chạm trong cây thư mục cài (với chính cây, mục đã có hay cây đứng trước) → hạ app khỏi `CopyWhole`
//! ([`REASON_NAME_CASE`]) trước khi thêm mục nào của cây; mục quy tắc bị bỏ → ghi chú [`NOTE_ITEM_CLASH_DROPPED`] (quy
//! tắc nhạy cảm: [`NOTE_ITEM_CLASH_DROPPED_SENSITIVE`]). Cùng đường dẫn mà khác loại (tệp và thư mục, đổi giữa lúc quét)
//! cũng là xung đột: không dùng lại mã khác loại; trong cây thư mục cài → hạ app ([`REASON_KIND_CHANGED`]), mục quy tắc
//! → bỏ với cùng ghi chú.
//!
//! **Outlook:** app đầu tiên khớp quy tắc có `stop_processes` chứa `outlook.exe` nhận `outlook_items`; không có thì app
//! đầu tiên của quy tắc [`OFFICE_RULE`] (Office Click-to-Run không có khóa Uninstall riêng cho Outlook).
//!
//! **Ngữ cảnh mục (ADR 0014 mục 2.8):** cây thư mục cài và tệp quy tắc: `Admin`, chủ là user khi ở gốc `Profile`;
//! service, task: `Admin` (task có chủ là user khi principal là user trong gói, ADR 0014 mục 4); shortcut, class có chủ:
//! `User`, không chủ: `Admin`; `RegistryKey` HKCU: `User`, chủ là SID của hive; HKLM: `Admin`, không chủ.
//!
//! **Lọc khóa (ADR 0014 mục 11):** khóa dưới `Software\Classes`, `SYSTEM\<ControlSet>\Services` hay
//! `…\Schedule\TaskCache` không bao giờ thành `RegistryKey` ([`forbidden_app_key`]).
//!
//! **Ghi chú:** `license`, `notes` của quy tắc, ghi chú tầng B/dựng, ghi chú runtime, rồi `post`; bỏ trùng, tối đa
//! `MAX_APP_NOTES` câu, mỗi câu tối đa `MAX_APP_NOTE_CHARS` ký tự. Câu báo mất dữ liệu ([`LOSS_WARNINGS`]) luôn được
//! giữ: các câu khác nhường chỗ.
//!
//! Chưa làm: quy tắc `always` (P5-1c); `AppBlock::Antivirus`, `AppBlock::MachineLicense` chưa có nguồn dữ liệu.
//! `warnings` là câu cố định, không có tên app, hãng, mã winget hay đường dẫn (ADR 0008, ADR 0013 mục 9).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use tos_model::name::{
    LooseKeys, depth, path_strictly_under_loose, path_under, path_under_loose, same_path_loose,
    strict_key,
};
use tos_model::{
    AppBlock, AppId, AppRecord, AppStrategy, Arch, Collected, InstallScope, InstallTree, Item,
    ItemId, ItemKind, LogicalPath, MAX_APP_NOTE_CHARS, MAX_APP_NOTES, MAX_APP_RULE_CHARS,
    MAX_APP_RUNTIMES, PathRoot, RegHive, RegView, RunContext, SettingKind, Sid, UserProfile,
};

use crate::classify::{Classification, ClassifyInput, classify, scan_blocks};
use crate::heuristic::{Listing, guess_rule};
use crate::outlook::STOP_PROCESSES as OUTLOOK_PROCESSES;
use crate::rules::{FileTarget, KnownFolders, RegTarget, RuleSet, RuleTargets};
use crate::runtime::RuntimeNeeds;
use crate::scan::{ScanResult, ScannedApp, Scope};
use crate::tier_b::{
    NOTE_DRIVERS_UNREADABLE, NOTE_MAIN_EXE_NOT_PE, NOTE_NO_MAIN_EXE, NOTE_SHARED_COMPONENT,
    TierBSource, assemble, component_identity, install_dir_unmapped,
};
use crate::winget::{WingetCandidate, WingetMap, find_winget, is_winget_id};

/// Trần số mục (`File` + `Directory`, tính cả thư mục cài) của cây thư mục cài; vượt thì không chép nguyên khối.
pub const MAX_INSTALL_ITEMS: usize = 100_000;

/// Hạ khỏi `CopyWhole`: không có thư mục cài.
pub const REASON_NO_INSTALL_DIR: &str =
    "Không xác định được thư mục cài nên không chép nguyên khối được: cài lại bằng tay.";
/// Hạ khỏi `CopyWhole`: một app đứng trước trong danh sách đã dùng cùng thư mục cài.
pub const REASON_SAME_INSTALL_DIR: &str = "Dùng chung thư mục cài với một ứng dụng khác nên không chép nguyên khối được: cài lại bằng tay.";
/// Hạ khỏi `CopyWhole`: cây thư mục cài vượt [`MAX_INSTALL_ITEMS`].
pub const REASON_TREE_TOO_LARGE: &str =
    "Thư mục cài có quá nhiều tệp nên không chép nguyên khối được: cài lại bằng tay.";
/// Hạ khỏi `CopyWhole`: lỗi duyệt hay bỏ sót mục trong cây thư mục cài.
pub const REASON_TREE_UNREADABLE: &str =
    "Không đọc hết được thư mục cài nên không chép nguyên khối được: cài lại bằng tay.";
/// Hạ khỏi `CopyWhole`: ổ chứa thư mục cài không được chụp (VSS).
pub const REASON_NOT_SNAPSHOTTED: &str =
    "Không chụp được ổ chứa thư mục cài nên không chép nguyên khối được: cài lại bằng tay.";

/// Hạ khỏi `CopyWhole`: cây thư mục cài có hai tên mà cách so lỏng coi là một (`K`/`\u{212A}`, `ς`/`σ`, `İ`/`i̇`) hoặc
/// trùng lỏng một mục đã có. Gói từ chối hai mục như vậy (`tos_package::validate`), nên không chép đủ cây được.
pub const REASON_NAME_CASE: &str = "Thư mục cài có tên tệp chỉ khác tên khác về chữ hoa/thường nên không chép nguyên khối được: cài lại bằng tay.";

/// Hạ khỏi `CopyWhole`: cây thư mục cài có một đường dẫn vừa là tệp vừa là thư mục (với chính cây, mục đã có hay cây
/// đứng trước; đổi loại giữa lúc quét). Không dùng lại mã của mục khác loại, nên cây không chép đủ được.
pub const REASON_KIND_CHANGED: &str = "Thư mục cài có mục vừa là tệp vừa là thư mục (đổi giữa lúc quét) nên không chép nguyên khối được: cài lại bằng tay.";

/// Mục tệp/thư mục của quy tắc bị bỏ vì xung đột với một mục đã có: chỉ khác tên về chữ hoa/thường (gói không mang được
/// cả hai), hoặc cùng đường dẫn mà khác loại (tệp và thư mục).
pub const NOTE_ITEM_CLASH_DROPPED: &str = "Có tệp cài đặt trùng tên với một mục khác (chỉ khác chữ hoa/thường, hoặc tệp trùng thư mục) nên không mang sang được.";
/// Như [`NOTE_ITEM_CLASH_DROPPED`], quy tắc đánh dấu nhạy cảm.
pub const NOTE_ITEM_CLASH_DROPPED_SENSITIVE: &str = "Có tệp cài đặt nhạy cảm trùng tên với một mục khác (chỉ khác chữ hoa/thường, hoặc tệp trùng thư mục) nên không mang sang được.";

/// Quy tắc của app giải lỗi: không có mục cài đặt nào từ quy tắc.
pub const NOTE_RULE_UNRESOLVED: &str =
    "Không đọc được quy tắc của ứng dụng: cài đặt của ứng dụng không được mang sang.";
/// Duyệt tệp hay đọc khóa registry của quy tắc lỗi.
pub const NOTE_SETTINGS_UNREADABLE: &str =
    "Không đọc được một phần cài đặt của ứng dụng trên máy cũ: phần đó không được mang sang.";

/// `AppRule::name` của quy tắc Office (`rules/apps/microsoft-office-365.json`): Office Click-to-Run chỉ có một khóa
/// Uninstall nên Outlook đi kèm không có app riêng. Không app nào khớp quy tắc Outlook thì app đầu tiên có quy tắc này
/// nhận `outlook_items`.
pub const OFFICE_RULE: &str = "Microsoft Office 365";

/// Bỏ app cài cho tài khoản không có trong gói.
pub const WARN_OTHER_USER: &str = "Bỏ qua ứng dụng cài riêng cho tài khoản không được chuyển.";
/// Quy tắc trỏ vào khóa cấm hoặc cây khóa có khóa con cấm (ADR 0014 mục 11).
pub const WARN_FORBIDDEN_KEY: &str = "Bỏ khóa registry đăng ký lớp, dịch vụ hay tác vụ định kỳ khỏi cài đặt ứng dụng: các mục này chỉ đi theo ứng dụng chép nguyên khối.";
/// Tên quy tắc dài hơn `MAX_APP_RULE_CHARS`.
pub const WARN_RULE_NAME_TOO_LONG: &str =
    "Có quy tắc ứng dụng tên quá dài: máy mới sẽ không tra được quy tắc đó.";

/// Một mục `File`/`Directory` đã có trong manifest trước khi dựng app (thư mục dữ liệu, Outlook).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingItem {
    pub id: ItemId,
    pub path: LogicalPath,
    pub is_dir: bool,
}

/// Đầu vào của [`build_apps`].
pub struct AppsInput<'a> {
    pub scan: &'a ScanResult,
    pub rules: &'a RuleSet,
    pub winget_map: &'a WingetMap,
    /// `Manifest.users`.
    pub users: &'a [UserProfile],
    pub known: Option<&'a KnownFolders>,
    /// Cho `guess_rule`.
    pub listing: &'a Listing,
    /// `None` ở máy nguồn.
    pub target_arch: Option<Arch>,
    /// `ItemId` của mục mới đầu tiên; mọi `ItemId` của `existing` phải nhỏ hơn.
    pub first_item_id: u64,
    pub existing: &'a [ExistingItem],
    /// Mục Outlook (`tos_core::outlook`), cũng có trong `existing`.
    pub outlook_items: &'a [ItemId],
}

/// Cây thư mục cài đã duyệt.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WalkedTree {
    /// `File`/`Directory` dưới thư mục cài, **gồm cả** `Directory` của chính thư mục cài.
    pub items: Vec<ItemKind>,
    /// Đã dừng vì vượt `max_items`.
    pub over_limit: bool,
    /// Số mục bỏ qua vì không đọc được (lỗi quyền, reparse point…); > 0 thì cây không đầy đủ.
    pub skipped: usize,
}

/// Duyệt cây thư mục cài không được.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalkError {
    /// Ổ chứa thư mục cài không có trong bản chụp (VSS bật mà ổ đó chụp lỗi).
    NotSnapshotted,
    /// Lỗi khác; chuỗi chỉ để chẩn đoán, không đưa vào log hay ghi chú.
    Failed(String),
}

/// Những gì [`build_apps`] cần hỏi máy nguồn, ngoài [`TierBSource`]. Bản thật nối ở lõi (đọc trên bản chụp), test
/// dùng bản giả.
pub trait BuildSource: TierBSource {
    /// `InstallLocation` thật → `LogicalPath`; không đổi được (ổ mạng, đường lạ) → `None`.
    fn to_logical(&self, install_location: &str, scope: &Scope) -> Option<LogicalPath>;
    /// Cây `File`/`Directory` dưới `dir`, gồm cả `Directory` của chính `dir`. Không áp loại trừ của thư mục dữ liệu:
    /// mọi mục không lấy được phải tính vào [`WalkedTree::skipped`]. Dừng khi quá `max_items` mục
    /// ([`WalkedTree::over_limit`]).
    fn walk_install(&self, dir: &LogicalPath, max_items: usize) -> Result<WalkedTree, WalkError>;
    /// Mục `File`/`Directory` của một đích tệp của quy tắc (cả cây nếu `is_dir`), bỏ `excludes`. Không tồn tại → rỗng.
    fn walk_target(
        &self,
        t: &FileTarget,
        excludes: &[LogicalPath],
    ) -> Result<Vec<ItemKind>, String>;
    /// Các mục `RegistryKey` của khóa `t` và mọi khóa con. Không tồn tại → rỗng.
    fn reg_tree(&self, t: &RegTarget) -> Result<Vec<ItemKind>, String>;
    /// Runtime app cài ở `dir` cần (`runtime::detect_runtimes` trên bản chụp).
    fn runtimes(&self, dir: &LogicalPath) -> RuntimeNeeds;
}

/// Kết quả [`build_apps`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppsBuilt {
    pub records: Vec<AppRecord>,
    /// Mục mới, `ItemId` tuần tự từ `first_item_id`. Đường đọc thật của `File` do bên nối tra theo `FileItem::path`.
    pub items: Vec<Item>,
    /// Câu cố định cho người dùng (không tên app hay đường dẫn), đã bỏ trùng.
    pub warnings: Vec<String>,
}

/// Khóa (đường dẫn trong hive) không bao giờ thành `RegistryKey` của app (ADR 0014 mục 11): dưới `Software\Classes`
/// (cả `Software\Wow6432Node\Classes`), `SYSTEM\<ControlSet>\Services`, hay có đoạn `Schedule\TaskCache`.
pub fn forbidden_app_key(key: &str) -> bool {
    let parts: Vec<String> = key
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect();
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let classes = matches!(
        p.as_slice(),
        ["software", "classes", ..] | ["software", "wow6432node", "classes", ..]
    );
    let services = matches!(p.as_slice(), ["system", _, "services", ..]);
    let task_cache = p.windows(2).any(|w| w == ["schedule", "taskcache"]);
    classes || services || task_cache
}

/// Dựng `AppRecord` và mục mới cho mọi app đã quét (xem doc module).
pub fn build_apps(input: &AppsInput, src: &dyn BuildSource) -> AppsBuilt {
    let mut warnings = Vec::new();
    let user_sids: BTreeSet<&Sid> = input.users.iter().map(|u| &u.sid).collect();

    let mut work: Vec<Work> = Vec::new();
    for app in &input.scan.apps {
        if let Scope::User(sid) = &app.scope
            && !user_sids.contains(sid)
        {
            warn(&mut warnings, WARN_OTHER_USER);
            continue;
        }
        let w = prepare(app, input, src, &mut warnings);
        if w.class.in_manifest {
            work.push(w);
        }
    }

    // Thư mục cài của mọi app trong manifest: thành phần tầng B chỉ gắn vào app có thư mục sâu nhất.
    let mut all_dirs: Vec<LogicalPath> = Vec::new();
    for d in work.iter().filter_map(|w| w.install_dir.as_ref()) {
        if !all_dirs.iter().any(|a| same_path_loose(a, d)) {
            all_dirs.push(d.clone());
        }
    }
    let mut taken: Vec<LogicalPath> = Vec::new();
    for w in work.iter_mut() {
        if w.class.strategy == AppStrategy::CopyWhole {
            tier_b_stage(w, &all_dirs, &mut taken, input.target_arch, src);
        }
    }
    clear_nested_main_exe(&mut work);

    let mut items = Items::new(input);
    // Cây thư mục cài trước: mục quy tắc trùng đường dẫn dùng lại mã và nhóm của cây. Cây có tên trùng lỏng (với chính
    // nó hay mục đã có, cây đứng trước) thì không chép đủ được: hạ app trước khi thêm mục nào của cây.
    for w in work.iter_mut() {
        if w.tree.is_empty() {
            continue;
        }
        if let Some(reason) = items.collides(&w.tree) {
            w.demote(reason);
            continue;
        }
        let group = w.app.name.as_str();
        for kind in &w.tree {
            let owner = profile_owner(fs_path(kind));
            items.fs_item(kind.clone(), group, owner);
        }
    }
    for w in work.iter_mut() {
        add_rule_items(w, src, &mut items, &mut warnings);
        add_tier_b_items(w, &user_sids, &mut items);
        if w.class.strategy == AppStrategy::CopyWhole
            && let Some(dir) = &w.install_dir
        {
            let needs = src.runtimes(dir);
            for id in needs.winget_ids {
                if w.runtimes.len() < MAX_APP_RUNTIMES
                    && is_winget_id(&id)
                    && !w.runtimes.iter().any(|r| r.eq_ignore_ascii_case(&id))
                {
                    w.runtimes.push(id);
                }
            }
            w.runtime_notes = needs.notes;
        }
    }
    // Outlook: app đầu tiên khớp quy tắc Outlook; không có thì app đầu tiên của quy tắc Office.
    let outlook_app = work.iter().position(|w| w.outlook).or_else(|| {
        work.iter()
            .position(|w| w.rule.as_deref() == Some(OFFICE_RULE))
    });
    if let Some(i) = outlook_app {
        for id in input.outlook_items {
            work[i].components.push(*id);
        }
    }
    settle_ownership(&mut work, &items);

    let records = work
        .into_iter()
        .enumerate()
        .map(|(n, w)| w.into_record(AppId(n as u64)))
        .collect();
    AppsBuilt {
        records,
        items: items.new,
        warnings,
    }
}

// ---------------------------------------------------------------------------------------------
// Từng app

struct Work<'a> {
    app: &'a ScannedApp,
    install_dir: Option<LogicalPath>,
    has_rule: bool,
    /// `AppRecord::rule` (chỉ quy tắc thật).
    rule: Option<String>,
    /// Quy tắc thật là quy tắc Outlook cổ điển (`stop_processes` có `outlook.exe`).
    outlook: bool,
    targets: Option<RuleTargets>,
    /// `targets` từ quy tắc đoán.
    guessed: bool,
    /// `license`, `notes` của quy tắc thật.
    rule_head: Vec<String>,
    /// `post` của quy tắc thật.
    rule_post: Vec<String>,
    winget: Option<WingetCandidate>,
    blocks: Vec<AppBlock>,
    class: Classification,
    arch: Option<Arch>,
    /// Ghi chú dựng và tầng B.
    notes: Vec<String>,
    /// Cây thư mục cài (chỉ app `CopyWhole` cuối).
    tree: Vec<ItemKind>,
    /// Thành phần tầng B (chỉ app `CopyWhole` cuối).
    tier_b: Vec<Collected>,
    main_exe: Option<LogicalPath>,
    install_tree: InstallTree,
    components: IdList,
    guessed_ids: IdList,
    sensitive_ids: IdList,
    runtimes: Vec<String>,
    runtime_notes: Vec<String>,
}

impl Work<'_> {
    fn reclassify(&mut self, target_arch: Option<Arch>) {
        self.class = classify(&ClassifyInput {
            has_rule: self.has_rule,
            winget: self.winget.as_ref().map(WingetCandidate::to_match),
            blocks: self.blocks.clone(),
            arch: self.app.arch,
            target_arch,
        });
    }

    /// Hạ khỏi `CopyWhole` (doc module). `classify` luôn đặt câu về chép nguyên khối ở cuối `reasons` khi ra
    /// `CopyWhole` (dòng 4, 5 của bảng), câu đó thay bằng `reason`.
    fn demote(&mut self, reason: &str) {
        debug_assert_eq!(self.class.strategy, AppStrategy::CopyWhole);
        self.class.strategy = AppStrategy::ManualOnly;
        self.class.reasons.pop();
        self.class.reasons.push(reason.into());
        self.tree.clear();
        self.tier_b.clear();
        self.main_exe = None;
        self.install_tree = InstallTree::default();
    }

    fn into_record(self, id: AppId) -> AppRecord {
        let notes = cap_notes(
            self.rule_head
                .iter()
                .chain(&self.notes)
                .chain(&self.runtime_notes)
                .chain(&self.rule_post),
        );
        AppRecord {
            id,
            name: self.app.name.clone(),
            version: self.app.version.clone(),
            publisher: self.app.publisher.clone(),
            install_dir: self.install_dir,
            sources: self.app.sources.clone(),
            winget_id: self.winget.as_ref().map(|w| w.id.clone()),
            tier: self.class.tier,
            reasons: self.class.reasons,
            strategy: self.class.strategy,
            components: self.components.order,
            scope: Some(match &self.app.scope {
                Scope::Machine => InstallScope::Machine,
                Scope::User(sid) => InstallScope::User(sid.clone()),
            }),
            arch: self.arch,
            winget_match: self.winget.as_ref().map(WingetCandidate::to_match),
            rule: self.rule,
            guessed: self.guessed_ids.order,
            sensitive: self.sensitive_ids.order,
            blocks: self.class.blocks,
            notes,
            runtimes: self.runtimes,
            main_exe: self.main_exe,
            install_tree: self.install_tree,
        }
    }
}

/// Bước 1–6 của doc module cho một app.
fn prepare<'a>(
    app: &'a ScannedApp,
    input: &AppsInput,
    src: &dyn BuildSource,
    warnings: &mut Vec<String>,
) -> Work<'a> {
    let mut blocks = scan_blocks(app);
    let mut notes: Vec<String> = Vec::new();
    let mut w_rule = None;
    let mut outlook = false;
    let mut rule_head = Vec::new();
    let mut rule_post = Vec::new();
    let mut rule_winget = None;
    let has_rule;
    let guessed;
    let targets = match input.rules.match_app(&app.name) {
        Some(r) => {
            has_rule = true;
            guessed = false;
            if r.name.chars().count() <= MAX_APP_RULE_CHARS {
                w_rule = Some(r.name.clone());
            } else {
                warn(warnings, WARN_RULE_NAME_TOO_LONG);
            }
            outlook = r.stop_processes.iter().any(|p| {
                OUTLOOK_PROCESSES
                    .iter()
                    .any(|o| p.trim().eq_ignore_ascii_case(o))
            });
            rule_head.extend(r.license.iter().cloned());
            rule_head.extend(r.notes.iter().cloned());
            rule_post.extend(r.post.iter().cloned());
            rule_winget = r.winget_id.clone();
            match r.resolve(input.users, input.known) {
                Ok(t) => Some(t),
                Err(_) => {
                    notes.push(NOTE_RULE_UNRESOLVED.into());
                    None
                }
            }
        }
        None => {
            has_rule = false;
            guessed = true;
            // Đoán không giải được (tên lạ) thì coi như không đoán được gì.
            guess_rule(&app.name, app.publisher.as_deref(), input.listing)
                .and_then(|g| g.resolve(input.users, input.known).ok())
        }
    };
    let winget = find_winget(
        &app.name,
        app.publisher.as_deref(),
        rule_winget.as_deref(),
        &input.scan.winget_installed,
        input.winget_map,
    );
    let install_dir = app
        .install_location
        .as_deref()
        .and_then(|l| src.to_logical(l, &app.scope));
    // C1: dò driver với mọi app có thư mục cài, trước khi phân loại (app có winget tin cậy cũng vậy).
    if let Some(dir) = &install_dir {
        match src.drivers_in(dir) {
            Ok(d) => {
                if !d.drivers.is_empty() || d.has_sys_file {
                    blocks.push(AppBlock::Driver);
                }
            }
            Err(_) => {
                blocks.push(AppBlock::Driver);
                notes.push(NOTE_DRIVERS_UNREADABLE.into());
            }
        }
    }
    let mut w = Work {
        app,
        install_dir,
        has_rule,
        rule: w_rule,
        outlook,
        targets,
        guessed,
        rule_head,
        rule_post,
        winget,
        blocks,
        class: classify(&ClassifyInput::default()),
        arch: app.arch,
        notes,
        tree: Vec::new(),
        tier_b: Vec::new(),
        main_exe: None,
        install_tree: InstallTree::default(),
        components: IdList::default(),
        guessed_ids: IdList::default(),
        sensitive_ids: IdList::default(),
        runtimes: Vec::new(),
        runtime_notes: Vec::new(),
    };
    w.reclassify(input.target_arch);
    w
}

/// Bước 7: app sơ bộ ra `CopyWhole`. `taken`: thư mục cài của các app `CopyWhole` đứng trước.
fn tier_b_stage(
    w: &mut Work,
    all_dirs: &[LogicalPath],
    taken: &mut Vec<LogicalPath>,
    target_arch: Option<Arch>,
    src: &dyn BuildSource,
) {
    let Some(dir) = w.install_dir.clone() else {
        // `assemble` không thư mục cài chỉ thêm `NOTE_NO_INSTALL_DIR`.
        let parts = assemble(w.app, None, all_dirs, &[], src);
        push_notes(&mut w.notes, &parts.notes);
        w.demote(REASON_NO_INSTALL_DIR);
        return;
    };
    if install_dir_unmapped(&dir) {
        w.blocks.push(AppBlock::InstallDirUnmapped);
        w.reclassify(target_arch);
        return;
    }
    if taken.iter().any(|t| same_path_loose(t, &dir)) {
        w.demote(REASON_SAME_INSTALL_DIR);
        return;
    }
    taken.push(dir.clone());
    let walked = match src.walk_install(&dir, MAX_INSTALL_ITEMS) {
        Ok(t) => t,
        Err(WalkError::NotSnapshotted) => return w.demote(REASON_NOT_SNAPSHOTTED),
        Err(WalkError::Failed(_)) => return w.demote(REASON_TREE_UNREADABLE),
    };
    if walked.over_limit || walked.items.len() > MAX_INSTALL_ITEMS {
        return w.demote(REASON_TREE_TOO_LARGE);
    }
    if walked.skipped > 0 {
        return w.demote(REASON_TREE_UNREADABLE);
    }
    // Bỏ mục trùng đường dẫn bậc chặt (NTFS: cùng một tên, một mục): `assemble` đếm `install_tree` trên đúng danh sách
    // này, và mỗi phần tử thành đúng một mục (hoặc cả cây bị hạ vì va chạm lỏng), nên với app còn `CopyWhole`,
    // `install_tree` bằng số mục `File`/`Directory` dưới thư mục cài trong manifest (đếm lỏng như `check_apps`).
    // Cùng đường dẫn mà khác loại (tệp và thư mục): không có mục nào đúng cho cả hai, hạ app.
    let mut seen: HashMap<(PathRoot, String), bool> = HashMap::new();
    let mut tree: Vec<ItemKind> = Vec::new();
    for k in walked.items {
        if !matches!(k, ItemKind::File(_) | ItemKind::Directory(_))
            || !path_under_loose(fs_path(&k), &dir)
        {
            continue;
        }
        let is_dir = matches!(k, ItemKind::Directory(_));
        match seen.get(&path_key(fs_path(&k))) {
            Some(d) if *d != is_dir => return w.demote(REASON_KIND_CHANGED),
            Some(_) => {}
            None => {
                seen.insert(path_key(fs_path(&k)), is_dir);
                tree.push(k);
            }
        }
    }
    let has_root = tree
        .iter()
        .any(|k| matches!(k, ItemKind::Directory(d) if same_path_loose(&d.path, &dir)));
    if !has_root {
        return w.demote(REASON_TREE_UNREADABLE);
    }
    let parts = assemble(w.app, Some(&dir), all_dirs, &tree, src);
    w.blocks.extend(parts.blocks.iter().copied());
    w.reclassify(target_arch);
    push_notes(&mut w.notes, &parts.notes);
    w.arch = parts.arch;
    if w.class.strategy == AppStrategy::CopyWhole {
        w.tree = tree;
        w.tier_b = parts.components;
        w.main_exe = parts.main_exe;
        w.install_tree = parts.install_tree;
    }
}

/// C7: exe chính của app cha nằm trong thư mục cài của một app con (thư mục sâu hơn, bất kể chiến lược) → không chạy
/// thử. `settle_ownership` kiểm lại sau khi đã có `components`.
fn clear_nested_main_exe(work: &mut [Work]) {
    let dirs: Vec<Option<LogicalPath>> = work.iter().map(|w| w.install_dir.clone()).collect();
    for (i, w) in work.iter_mut().enumerate() {
        let (Some(exe), Some(dir)) = (&w.main_exe, &w.install_dir) else {
            continue;
        };
        let nested = dirs.iter().enumerate().any(|(j, d)| {
            j != i
                && d.as_ref()
                    .is_some_and(|d| path_strictly_under_loose(d, dir) && path_under_loose(exe, d))
        });
        if nested {
            w.clear_main_exe();
        }
    }
}

impl Work<'_> {
    fn clear_main_exe(&mut self) {
        self.main_exe = None;
        self.arch = self.app.arch;
        self.notes.retain(|n| n != NOTE_MAIN_EXE_NOT_PE);
        push_notes(&mut self.notes, &[NOTE_NO_MAIN_EXE.to_string()]);
    }
}

/// Mục tệp và registry của quy tắc (thật hoặc đoán).
fn add_rule_items(
    w: &mut Work,
    src: &dyn BuildSource,
    items: &mut Items,
    warnings: &mut Vec<String>,
) {
    let Some(targets) = w.targets.take() else {
        return;
    };
    let group = w.app.name.clone();
    let mut ids = IdList::default();
    let mut unreadable = false;
    let mut dropped = false;
    for t in &targets.files {
        match src.walk_target(t, &targets.excludes) {
            Ok(kinds) => {
                for kind in kinds {
                    if !matches!(kind, ItemKind::File(_) | ItemKind::Directory(_))
                        || !path_under_loose(fs_path(&kind), &t.path)
                    {
                        continue;
                    }
                    match items.fs_item(kind, &group, t.owner.clone()) {
                        Some(id) => ids.push(id),
                        // Trùng lỏng hay khác loại một mục đã có: không dùng lại mã của mục kia, báo thiếu.
                        None => dropped = true,
                    }
                }
            }
            Err(_) => unreadable = true,
        }
    }
    for t in &targets.registry {
        if forbidden_app_key(&t.key) {
            warn(warnings, WARN_FORBIDDEN_KEY);
            continue;
        }
        match src.reg_tree(t) {
            Ok(kinds) => {
                for kind in kinds {
                    let ItemKind::RegistryKey(r) = &kind else {
                        continue;
                    };
                    if forbidden_app_key(&r.key) {
                        warn(warnings, WARN_FORBIDDEN_KEY);
                        continue;
                    }
                    ids.push(items.reg_item(kind, &group));
                }
            }
            Err(_) => unreadable = true,
        }
    }
    if unreadable {
        push_notes(&mut w.notes, &[NOTE_SETTINGS_UNREADABLE.to_string()]);
    }
    if dropped {
        let note = if targets.sensitive {
            NOTE_ITEM_CLASH_DROPPED_SENSITIVE
        } else {
            NOTE_ITEM_CLASH_DROPPED
        };
        push_notes(&mut w.notes, &[note.to_string()]);
    }
    for id in ids.order {
        w.components.push(id);
        if w.guessed {
            w.guessed_ids.push(id);
        }
        if targets.sensitive {
            w.sensitive_ids.push(id);
        }
    }
}

/// Thành phần tầng B của app `CopyWhole` cuối.
fn add_tier_b_items(w: &mut Work, users: &BTreeSet<&Sid>, items: &mut Items) {
    let group = w.app.name.clone();
    for c in std::mem::take(&mut w.tier_b) {
        let ItemKind::Setting(s) = &c.kind else {
            continue;
        };
        if !s.kind.is_tier_b() {
            continue;
        }
        let known_owner = c.owner.as_ref().filter(|o| users.contains(o)).cloned();
        let (context, owner) = match s.kind {
            // Service luôn của máy; task: chủ là user trong gói, không thì của máy (ADR 0014 mục 4).
            SettingKind::Service => (RunContext::Admin, None),
            SettingKind::ScheduledTask => (RunContext::Admin, known_owner),
            // Shortcut, class: có chủ = của user (chạy trong phiên user); chủ không có trong gói → bỏ.
            _ => match (&c.owner, known_owner) {
                (None, _) => (RunContext::Admin, None),
                (Some(_), Some(o)) => (RunContext::User, Some(o)),
                (Some(_), None) => continue,
            },
        };
        if let Some(id) = items.setting_item(c.kind, &group, context, owner) {
            w.components.push(id);
        }
    }
}

/// Bước cuối: sở hữu mục dưới thư mục cài của app `CopyWhole`, `install_tree`, `main_exe` (doc module).
fn settle_ownership(work: &mut [Work], items: &Items) {
    let copy_whole: Vec<(usize, LogicalPath)> = work
        .iter()
        .enumerate()
        .filter(|(_, w)| w.class.strategy == AppStrategy::CopyWhole)
        .filter_map(|(i, w)| w.install_dir.clone().map(|d| (i, d)))
        .collect();
    let copy_whole_keys: Vec<(usize, PathRoot, LooseKeys, usize)> = copy_whole
        .iter()
        .map(|(i, d)| (*i, d.root.clone(), LooseKeys::new(&d.rel), depth(&d.rel)))
        .collect();
    let mut owned: BTreeMap<ItemId, usize> = BTreeMap::new();
    for e in &items.fs {
        let deepest = copy_whole_keys
            .iter()
            .filter(|(_, root, keys, _)| e.under(root, keys))
            .max_by_key(|(_, _, _, depth)| *depth);
        if let Some((i, _, _, _)) = deepest {
            owned.insert(e.id, *i);
        }
    }
    // Cờ đi theo `ItemId`: mục đã nhạy cảm/đoán ở bất kỳ app nào thì vẫn thế ở mọi app giữ nó cuối cùng (kể cả app
    // `CopyWhole` vừa nhận mục từ app khác), để GUI không mặc định tích.
    let sensitive_all: HashSet<ItemId> = work
        .iter()
        .flat_map(|w| w.sensitive_ids.order.iter().copied())
        .collect();
    let guessed_all: HashSet<ItemId> = work
        .iter()
        .flat_map(|w| w.guessed_ids.order.iter().copied())
        .collect();
    let fs_index: BTreeMap<ItemId, (&LogicalPath, bool)> = items
        .fs
        .iter()
        .map(|e| (e.id, (&e.path, e.is_dir)))
        .collect();
    for (i, w) in work.iter_mut().enumerate() {
        w.components
            .retain(|id| owned.get(id).is_none_or(|o| *o == i));
        if w.class.strategy == AppStrategy::CopyWhole
            && let Some(dir) = w.install_dir.clone()
        {
            for (id, o) in &owned {
                if *o == i {
                    w.components.push(*id);
                }
            }
            // `check_apps`: app `CopyWhole` không có thành phần là gốc hay thư mục cha của thư mục cài.
            w.components.retain(|id| {
                fs_index
                    .get(id)
                    .is_none_or(|(p, _)| !p.rel.is_empty() && !path_strictly_under_loose(&dir, p))
            });
            let exe_ok = w.main_exe.as_ref().is_some_and(|exe| {
                path_under(exe, &dir)
                    && w.components.order.iter().any(|id| {
                        fs_index
                            .get(id)
                            .is_some_and(|(p, is_dir)| !is_dir && *p == exe)
                    })
            });
            if w.main_exe.is_some() && !exe_ok {
                w.clear_main_exe();
            }
        }
        // Thứ tự: (1) cờ theo chủ cuối; (2) bỏ `guessed` khỏi cây thư mục cài mà app `CopyWhole` này sở hữu (phần bắt
        // buộc của chép nguyên khối, planner không cho bỏ chọn); `sensitive` giữ nguyên; (3) lọc ⊆ `components`.
        for id in &w.components.order {
            if sensitive_all.contains(id) {
                w.sensitive_ids.push(*id);
            }
            if guessed_all.contains(id) {
                w.guessed_ids.push(*id);
            }
        }
        if w.class.strategy == AppStrategy::CopyWhole {
            w.guessed_ids.retain(|id| owned.get(id) != Some(&i));
        }
        let comps = &w.components;
        w.guessed_ids.retain(|id| comps.contains(id));
        w.sensitive_ids.retain(|id| comps.contains(id));
        if let Some(dir) = &w.install_dir {
            let keys = LooseKeys::new(&dir.rel);
            let (mut files, mut dirs) = (0u32, 0u32);
            for e in &items.fs {
                if e.under(&dir.root, &keys) {
                    if e.is_dir {
                        dirs = dirs.saturating_add(1);
                    } else {
                        files = files.saturating_add(1);
                    }
                }
            }
            w.install_tree.files = w.install_tree.files.max(files);
            w.install_tree.dirs = w.install_tree.dirs.max(dirs);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Mục

/// Mục mới và bảng tra để dùng lại `ItemId`.
struct Items {
    next: u64,
    new: Vec<Item>,
    /// (gốc, [`strict_key`] của `rel`) → mã, mục `File`/`Directory` đã có và mới (tra cứu: khóa chặt, bắc cầu).
    /// Khóa chặt → (mã, là thư mục).
    paths: BTreeMap<(PathRoot, String), (ItemId, bool)>,
    /// Ba tập khóa lỏng (gốc, khóa thứ i của [`LooseKeys`]): phát hiện va chạm như `tos_package::validate`.
    loose: [BTreeSet<(PathRoot, String)>; 3],
    /// Khóa registry (hive, nhánh, khóa chữ thường) → mã.
    regs: BTreeMap<String, ItemId>,
    /// Định danh đầy đủ của thành phần tầng B ([`component_identity`], dùng chung với `tier_b::assemble`) → mã.
    settings: HashMap<String, ItemId>,
    /// Mọi mục `File`/`Directory` (đã có trước, rồi mới) cho bước sở hữu.
    fs: Vec<FsEntry>,
}

/// Một mục `File`/`Directory` kèm khóa lỏng tính sẵn (bước cuối so hàng trăm nghìn mục với từng thư mục cài).
struct FsEntry {
    id: ItemId,
    path: LogicalPath,
    is_dir: bool,
    keys: LooseKeys,
}

impl FsEntry {
    fn new(id: ItemId, path: LogicalPath, is_dir: bool) -> Self {
        let keys = LooseKeys::new(&path.rel);
        Self {
            id,
            path,
            is_dir,
            keys,
        }
    }

    /// Như [`path_under_loose`] (cùng hàm `check_apps` dùng) với khóa đã tính sẵn.
    fn under(&self, root: &PathRoot, dir: &LooseKeys) -> bool {
        self.path.root == *root && self.keys.under(dir)
    }
}

impl Items {
    fn new(input: &AppsInput) -> Self {
        let mut s = Self {
            next: input.first_item_id,
            new: Vec::new(),
            paths: BTreeMap::new(),
            loose: Default::default(),
            regs: BTreeMap::new(),
            settings: HashMap::new(),
            fs: Vec::new(),
        };
        // Bảng kiểm kê (`fs`) giữ **mọi** mục đã có, kể cả mục trùng đường dẫn khác `ItemId` (đếm `install_tree`,
        // sở hữu); bảng dùng lại mã chỉ giữ mã đầu tiên làm đại diện.
        for e in input.existing {
            s.paths.entry(path_key(&e.path)).or_insert((e.id, e.is_dir));
            let entry = FsEntry::new(e.id, e.path.clone(), e.is_dir);
            s.note_loose(&entry);
            s.fs.push(entry);
        }
        s
    }

    fn push(
        &mut self,
        group: &str,
        context: RunContext,
        owner: Option<Sid>,
        kind: ItemKind,
    ) -> ItemId {
        let id = ItemId(self.next);
        self.next += 1;
        self.new.push(Item {
            id,
            group: group.to_string(),
            context,
            owner,
            kind,
        });
        id
    }

    /// `tree` (chỉ `File`/`Directory`, đã khử trùng bậc chặt) có mục mà [`Self::fs_item`] sẽ bỏ, kèm lý do hạ app:
    /// trùng chặt một mục đã có mà khác loại ([`REASON_KIND_CHANGED`]); hay khác mọi mục đã có và mục khác của chính nó
    /// theo bậc chặt nhưng trùng một trong số đó theo bậc lỏng ([`REASON_NAME_CASE`]). Không thêm gì.
    fn collides(&self, tree: &[ItemKind]) -> Option<&'static str> {
        let mut strict: HashSet<(PathRoot, String)> = HashSet::new();
        let mut loose: [HashSet<(PathRoot, String)>; 3] = Default::default();
        for kind in tree {
            let path = fs_path(kind);
            let key = path_key(path);
            if let Some((_, is_dir)) = self.paths.get(&key) {
                if *is_dir != matches!(kind, ItemKind::Directory(_)) {
                    return Some(REASON_KIND_CHANGED);
                }
                // Trùng chặt mục đã có cùng loại: dùng lại mã; khóa lỏng của mục đó đã nằm trong `self.loose`.
                continue;
            }
            if !strict.insert(key) {
                continue;
            }
            let keys = LooseKeys::new(&path.rel);
            for ((mine, theirs), k) in loose.iter_mut().zip(&self.loose).zip(keys.keys()) {
                let e = (path.root.clone(), k.clone());
                if theirs.contains(&e) || !mine.insert(e) {
                    return Some(REASON_NAME_CASE);
                }
            }
        }
        None
    }

    /// Mục `File`/`Directory`: `Admin`, chủ `owner` (ADR 0014 mục 2.8, như thư mục dữ liệu). Trùng đường dẫn cùng loại
    /// → mã cũ. `None` (mục **không** được thêm, không dùng lại mã kia): trùng đường dẫn mà khác loại (tệp và thư mục),
    /// hay trùng lỏng một mục đã có (gói sẽ từ chối hai mục).
    fn fs_item(&mut self, kind: ItemKind, group: &str, owner: Option<Sid>) -> Option<ItemId> {
        let (path, is_dir) = match &kind {
            ItemKind::File(f) => (f.path.clone(), false),
            ItemKind::Directory(d) => (d.path.clone(), true),
            _ => return None,
        };
        let key = path_key(&path);
        if let Some((id, d)) = self.paths.get(&key) {
            return (*d == is_dir).then_some(*id);
        }
        // Khác mọi mục theo bậc chặt nhưng trùng một mục theo bậc lỏng (`K` và `\u{212A}`): gói sẽ từ chối hai mục
        // này (`tos_package::validate`), nên bỏ mục sau.
        let mut probe = FsEntry::new(ItemId(0), path, is_dir);
        if self
            .loose
            .iter()
            .zip(probe.keys.keys())
            .any(|(set, k)| set.contains(&(probe.path.root.clone(), k.clone())))
        {
            return None;
        }
        let id = self.push(group, RunContext::Admin, owner, kind);
        self.paths.insert(key, (id, is_dir));
        probe.id = id;
        self.note_loose(&probe);
        self.fs.push(probe);
        Some(id)
    }

    fn note_loose(&mut self, e: &FsEntry) {
        for (set, k) in self.loose.iter_mut().zip(e.keys.keys()) {
            set.insert((e.path.root.clone(), k.clone()));
        }
    }

    /// Mục `RegistryKey`: HKCU → `User`, chủ là SID của hive; HKLM → `Admin`, không chủ.
    fn reg_item(&mut self, kind: ItemKind, group: &str) -> ItemId {
        let ItemKind::RegistryKey(r) = &kind else {
            unreachable!("reg_item chỉ nhận RegistryKey");
        };
        let (hive, context, owner) = match &r.hive {
            RegHive::LocalMachine => ("hklm".to_string(), RunContext::Admin, None),
            RegHive::User(sid) => (format!("u:{}", sid.0), RunContext::User, Some(sid.clone())),
        };
        let view = match r.view {
            RegView::Native => "n",
            RegView::Wow64_32 => "w",
        };
        let key = format!("{hive}|{view}|{}", r.key.to_lowercase());
        if let Some(id) = self.regs.get(&key) {
            return *id;
        }
        let id = self.push(group, context, owner, kind);
        self.regs.insert(key, id);
        id
    }

    /// Thành phần tầng B: mỗi định danh đầy đủ ([`component_identity`]) một mục, thuộc đúng một app; gặp lại → `None`
    /// (không gắn lần hai).
    fn setting_item(
        &mut self,
        kind: ItemKind,
        group: &str,
        context: RunContext,
        owner: Option<Sid>,
    ) -> Option<ItemId> {
        let ItemKind::Setting(s) = &kind else {
            return None;
        };
        let key = component_identity(s, owner.as_ref());
        if self.settings.contains_key(&key) {
            return None;
        }
        let id = self.push(group, context, owner, kind);
        self.settings.insert(key, id);
        Some(id)
    }
}

// ---------------------------------------------------------------------------------------------
// Tiện ích

fn warn(warnings: &mut Vec<String>, msg: &str) {
    if !warnings.iter().any(|w| w == msg) {
        warnings.push(msg.to_string());
    }
}

/// Danh sách `ItemId` giữ thứ tự thêm, kiểm trùng bằng tập (cây thư mục cài tới 100 000 mục: không `Vec::contains`).
#[derive(Default)]
struct IdList {
    order: Vec<ItemId>,
    set: HashSet<ItemId>,
}

impl IdList {
    fn push(&mut self, id: ItemId) {
        if self.set.insert(id) {
            self.order.push(id);
        }
    }

    fn contains(&self, id: &ItemId) -> bool {
        self.set.contains(id)
    }

    fn retain(&mut self, mut keep: impl FnMut(&ItemId) -> bool) {
        let set = &mut self.set;
        self.order.retain(|id| {
            let k = keep(id);
            if !k {
                set.remove(id);
            }
            k
        });
    }
}

fn push_notes(notes: &mut Vec<String>, add: &[String]) {
    for n in add {
        if !notes.contains(n) {
            notes.push(n.clone());
        }
    }
}

/// Câu báo **mất dữ liệu** do code thêm: luôn giữ trong `AppRecord::notes`, ghi chú khác (của quy tắc trước tiên vì
/// đứng đầu) nhường chỗ. Thêm câu cảnh báo mất dữ liệu mới thì thêm vào đây.
///
/// Đã rà mọi câu ghi chú của `build.rs`, `tier_b.rs`, `runtime.rs`: câu báo **bỏ hay mất** mục/thành phần là năm câu
/// dưới đây. Các câu khác báo chiến lược (`NOTE_NO_INSTALL_DIR`, `NOTE_COMPONENTS_UNREADABLE`: app không chép nguyên
/// khối, có lý do riêng trong `reasons`), chạy thử (`NOTE_NO_MAIN_EXE`, `NOTE_MAIN_EXE_NOT_PE`), xếp hạng
/// (`NOTE_DRIVERS_UNREADABLE`) hay việc cần làm thêm (ghi chú runtime) — không có mục nào bị bỏ.
pub const LOSS_WARNINGS: [&str; 5] = [
    NOTE_ITEM_CLASH_DROPPED,
    NOTE_ITEM_CLASH_DROPPED_SENSITIVE,
    NOTE_RULE_UNRESOLVED,
    NOTE_SETTINGS_UNREADABLE,
    NOTE_SHARED_COMPONENT,
];

/// Ghi chú cuối của app: giữ thứ tự, cắt từng câu ([`clip_note`]), bỏ rỗng và trùng, tối đa `MAX_APP_NOTES` câu.
/// Mọi câu trong [`LOSS_WARNINGS`] có mặt đều được giữ (số câu này nhỏ hơn `MAX_APP_NOTES`); chỗ còn lại cho các câu
/// khác theo thứ tự, nên khi quy tắc đã đủ `MAX_APP_NOTES` câu thì câu cuối của quy tắc bị bỏ để dành chỗ.
fn cap_notes<'a>(all: impl Iterator<Item = &'a String>) -> Vec<String> {
    const _: () = assert!(LOSS_WARNINGS.len() < MAX_APP_NOTES);
    cap_notes_with(all, |_| false)
}

/// [`cap_notes`] cho ghi chú thêm **sau** `build_apps` (P5-1b, `tos-core`: thiếu đăng ký lớp, mục đọc lỗi khi đóng gói,
/// thành phần phải tạo lại bằng tay): câu có `also_loss` đúng cũng là câu báo mất dữ liệu, giữ như [`LOSS_WARNINGS`].
/// Bên gọi bảo đảm tổng số loại câu báo mất dữ liệu không vượt `MAX_APP_NOTES`; nếu vượt, giữ các câu đứng trước.
pub fn cap_notes_with<'a>(
    all: impl Iterator<Item = &'a String>,
    also_loss: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut uniq: Vec<String> = Vec::new();
    for n in all {
        let n = clip_note(n);
        if !n.trim().is_empty() && !uniq.contains(&n) {
            uniq.push(n);
        }
    }
    let is_warning = |n: &String| LOSS_WARNINGS.contains(&n.as_str()) || also_loss(n);
    let mut warnings = 0usize;
    let mut room = MAX_APP_NOTES.saturating_sub(uniq.iter().filter(|n| is_warning(n)).count());
    uniq.retain(|n| {
        if is_warning(n) {
            warnings += 1;
            return warnings <= MAX_APP_NOTES;
        }
        let keep = room > 0;
        room = room.saturating_sub(1);
        keep
    });
    uniq
}

/// Cắt câu ghi chú về `MAX_APP_NOTE_CHARS` ký tự.
fn clip_note(s: &str) -> String {
    if s.chars().count() <= MAX_APP_NOTE_CHARS {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX_APP_NOTE_CHARS - 1).collect();
    out.push('…');
    out
}

/// Đường dẫn của mục `File`/`Directory` (bên gọi đã lọc loại).
fn fs_path(kind: &ItemKind) -> &LogicalPath {
    match kind {
        ItemKind::File(f) => &f.path,
        ItemKind::Directory(d) => &d.path,
        _ => unreachable!("fs_path chỉ nhận File/Directory"),
    }
}

/// Chủ của mục dưới gốc hồ sơ.
fn profile_owner(path: &LogicalPath) -> Option<Sid> {
    match &path.root {
        PathRoot::Profile(sid) => Some(sid.clone()),
        _ => None,
    }
}

fn path_key(p: &LogicalPath) -> (PathRoot, String) {
    (p.root.clone(), strict_key(&p.rel))
}
