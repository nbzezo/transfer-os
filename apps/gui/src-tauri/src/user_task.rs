//! Work the agent hands to this user's session (ADR 0007, ADR 0010 mục 4 và 6, ADR 0011): `UserOp::Collect` on
//! the old machine, `UserOp::Apply` and `UserOp::Undo` on the new one. The appliers and collectors are the
//! library ones of Phase 2 (`tos_core::win::setting_appliers`, `tos_win::settings`); they cannot tell whether they
//! run here or in the agent, and the journal goes back to the agent through `IpcJournal` (ADR 0007 mục 9).
//!
//! Never log an item, a payload, a stream or an error text of an applier/collector: they may carry printer
//! servers, credential targets, certificate names (ADR 0008). Messages sent back are fixed Vietnamese sentences.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use tos_ipc::{AppApplyContext, StreamFile, UserOp, UserTaskOutcome};
use tos_model::{
    Applier, ApplyContext, ApplyPhase, Collector, Item, ItemData, ItemKind, Journal, JournalEntry,
    LaunchOutcome, ModelError, PathRoot, RunContext, SettingKind, Sid, UserProfile,
};

/// Runs an app's main exe in this session and closes it (`tos_win::launch::launch_check`, ADR 0014 mục 9).
pub type Launcher = Box<dyn Fn(&Path, u32) -> LaunchOutcome + Send + Sync>;

/// The appliers and collectors a user task may run, and the launcher of `UserOp::LaunchCheck`.
pub struct Tables {
    pub appliers: Vec<Box<dyn Applier>>,
    /// `RunContext::User` collectors, found by `Collector::name()`.
    pub collectors: Vec<Box<dyn Collector>>,
    /// `None` off Windows: a launch check is then refused.
    pub launch: Option<Launcher>,
    /// Known folders of this session (`tos_win::known_folder`), the roots of an item applied with its app's context.
    pub known: KnownFolders,
}

/// A known folder of this session, by `SHGetKnownFolderPath` in `tos-win` (never an environment variable).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    ProgramFiles,
    ProgramFilesX86,
    ProgramData,
    /// The profile of the user this GUI runs as.
    Profile,
}

/// Looks up a known folder; `None` when Windows does not give it (that root is then left out: no default).
pub type KnownFolders = Box<dyn Fn(Known) -> Option<PathBuf> + Send + Sync>;

/// `ERROR_INVALID_PARAMETER`: what `launch_check` answers for a path not in plain form, and what this file answers
/// for an `exe` it refuses before calling it. Not always the same code for the same input: `launch_check` checks
/// the caller's token first (an elevated GUI gets 5 there), this check comes before it.
pub const BAD_EXE: u32 = 87;

/// Run one task for `me`, the user this GUI runs as; the caller has checked that the task is for `me`.
pub fn run(
    op: &UserOp,
    me: &UserProfile,
    tables: &Tables,
    journal: &mut dyn Journal,
) -> UserTaskOutcome {
    match op {
        UserOp::Collect { collector } => collect(collector, me, tables),
        UserOp::Apply {
            item,
            data_file,
            stream_files,
            app,
        } => apply(
            item,
            data_file.is_some(),
            stream_files,
            app.as_ref(),
            me,
            tables,
            journal,
        ),
        UserOp::Undo { entry } => undo(entry, me, tables),
        // ADR 0013 mục 4.7: chạy winget trong phiên user là việc của P4-10. Tới đó trả `WingetUnavailable`, agent để
        // app thành việc làm tay.
        UserOp::Winget { .. } => UserTaskOutcome::WingetUnavailable {
            message: "Bản Transfer OS này chưa cài được ứng dụng trong phiên người dùng.".into(),
        },
        UserOp::LaunchCheck {
            exe, timeout_secs, ..
        } => match &tables.launch {
            Some(launcher) => UserTaskOutcome::Launched(launch(exe, *timeout_secs, launcher)),
            None => failed("Chỉ chạy thử được ứng dụng trên Windows."),
        },
    }
}

/// A service or scheduled task never runs in a user's session: only the agent applies them (ADR 0014 mục 9).
const MACHINE_ONLY: &str = "Dịch vụ và tác vụ hẹn giờ của ứng dụng chỉ được áp bằng quyền quản trị, không trong phiên người dùng.";
/// The undo of a service or scheduled task step: only the agent undoes them (ADR 0014 mục 9).
const MACHINE_ONLY_UNDO: &str = "Dịch vụ và tác vụ hẹn giờ của ứng dụng chỉ được hoàn tác bằng quyền quản trị, không trong phiên người dùng.";

/// A step of the service or scheduled task appliers, by owner (`tos_win::settings::{service, task}::NAME`) or by
/// the kind it records: the shared table has those appliers (they run in the agent), never their undo here.
fn machine_step(entry: &JournalEntry) -> bool {
    matches!(entry.owner.as_str(), "service" | "scheduled_task")
        || matches!(
            &entry.action,
            tos_model::JournalAction::Setting {
                kind: SettingKind::Service | SettingKind::ScheduledTask,
                ..
            }
        )
}

/// `AppApplyContext` comes only with a `shortcut` or `class_registration` of this user (tos-ipc).
const CONTEXT_NOT_FOR_ITEM: &str =
    "Thông tin ứng dụng đi kèm không khớp với loại mục này, nên Transfer OS không áp mục này.";
/// `AppApplyContext` whose `run_id` or `package_id` is not in form (ADR 0014 mục 9).
const BAD_CONTEXT: &str =
    "Thông tin ứng dụng đi kèm mục này không hợp lệ, nên Transfer OS không áp mục này.";

/// ADR 0014 mục 9: the agent builds `AppApplyContext` from the job it applies (the GUI does not match it with any
/// package); the GUI only checks its form: `run_id` 32 lowercase hex, `package_id` as a package folder name
/// ([`package_id_in_form`]).
fn context_in_form(app: &AppApplyContext) -> bool {
    app.run_id.len() == 32
        && app
            .run_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && package_id_in_form(&app.package_id)
}

/// The rule of package ids (`tos_transport::file::check_package_id`, `tos_package`): 1–64 `[A-Za-z0-9_-]`, not a
/// Windows device name. Written out here: neither crate is a dependency of the GUI, and `tos-transport` would bring
/// the network stack with it.
fn package_id_in_form(id: &str) -> bool {
    let up = id.to_ascii_uppercase();
    let device = ["CON", "PRN", "AUX", "NUL"].contains(&up.as_str())
        || (up.len() == 4
            && (up.starts_with("COM") || up.starts_with("LPT"))
            && up.as_bytes()[3].is_ascii_digit());
    (1..=64).contains(&id.len())
        && !device
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `ApplyContext.roots` for an item of `owner` applied in this session (ADR 0014 mục 9): `ProgramFiles`,
/// `ProgramFilesX86`, `ProgramData` from this machine's known folders, and `Profile(owner)` → this user's profile
/// only when `sid_map` pairs `owner` with this user. Any other root, a profile of someone else, or a folder Windows
/// does not give stays out, so resolving a path under it fails; nothing comes from the package.
fn session_roots(
    owner: Option<&Sid>,
    sid_map: &BTreeMap<Sid, Sid>,
    me: &UserProfile,
    known: &KnownFolders,
) -> BTreeMap<PathRoot, String> {
    let dir = |k| known(k).and_then(|p| p.to_str().map(str::to_owned));
    let mut roots: BTreeMap<PathRoot, String> = [
        (PathRoot::ProgramFiles, Known::ProgramFiles),
        (PathRoot::ProgramFilesX86, Known::ProgramFilesX86),
        (PathRoot::ProgramData, Known::ProgramData),
    ]
    .into_iter()
    .filter_map(|(root, k)| Some((root, dir(k)?)))
    .collect();
    if let Some(owner) = owner.filter(|o| sid_map.get(*o) == Some(&me.sid))
        && let Some(profile) = dir(Known::Profile)
    {
        roots.insert(PathRoot::Profile(owner.clone()), profile);
    }
    roots
}

/// ADR 0014 mục 9: run the exe the agent named only when it still looks like one (`launch_check` checks it again
/// and opens it without following links); otherwise answer `StartFailed { 87 }` without running anything. The
/// timeout goes as is: `launch_check` makes 0 the default and caps it. Never log the path (ADR 0008).
fn launch(exe: &str, timeout_secs: u32, launcher: &Launcher) -> LaunchOutcome {
    if !plain_exe_path(exe) {
        return LaunchOutcome::StartFailed { win32: BAD_EXE };
    }
    launcher(Path::new(exe), timeout_secs)
}

/// `X:\dir\app.exe`: a local-looking absolute path in plain form, as the agent builds it from `app_files`. No
/// UNC or device prefix (`\\`, `\\?\`, `\??\`), no `/`, `%`, `"`, control characters, `~` (short names), no empty,
/// `.` or `..` part, no part ending in a dot or space, and the last part ends in `.exe` (any case).
fn plain_exe_path(exe: &str) -> bool {
    let b = exe.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    if exe
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '%' | '"' | '~' | '<' | '>' | '|' | '?' | '*'))
    {
        return false;
    }
    let parts: Vec<&str> = exe[3..].split('\\').collect();
    let file = parts.last().copied().unwrap_or_default();
    parts.iter().all(|p| {
        !p.is_empty() && *p != "." && *p != ".." && !p.contains(':') && !p.ends_with(['.', ' '])
    }) && file.len() > 4
        && file
            .get(file.len() - 4..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"))
}

fn failed(message: &str) -> UserTaskOutcome {
    UserTaskOutcome::Failed {
        message: message.into(),
    }
}

/// Old machine: run the named collector for this user only, and send back only this user's items (the agent
/// checks the streams they name against this process's token, ADR 0010 mục 4).
fn collect(name: &str, me: &UserProfile, tables: &Tables) -> UserTaskOutcome {
    let Some(c) = tables
        .collectors
        .iter()
        .find(|c| c.name() == name && c.context() == RunContext::User)
    else {
        return failed("Phiên bản Transfer OS này chưa hỗ trợ thu loại cài đặt này.");
    };
    match c.collect(std::slice::from_ref(me)) {
        Ok(items) => UserTaskOutcome::Collected(
            items
                .into_iter()
                .filter(|i| i.owner.as_ref() == Some(&me.sid))
                .collect(),
        ),
        Err(_) => failed("Không đọc được cài đặt này trên máy cũ."),
    }
}

/// New machine: apply one item of this user with the shared applier table. Its streams come as files the agent
/// staged (ADR 0010 mục 6): each is opened once, by handle, and closed before the task is answered.
#[allow(clippy::too_many_arguments)] // one per field of `UserOp::Apply`, plus the session
fn apply(
    item: &Item,
    has_data_file: bool,
    stream_files: &[StreamFile],
    app: Option<&AppApplyContext>,
    me: &UserProfile,
    tables: &Tables,
    journal: &mut dyn Journal,
) -> UserTaskOutcome {
    if item.context != RunContext::User {
        return failed("Mục này cần quyền quản trị nên không áp dụng được trong phiên người dùng.");
    }
    let kind = match &item.kind {
        ItemKind::Setting(s) => Some(s.kind),
        _ => None,
    };
    if matches!(
        kind,
        Some(SettingKind::Service | SettingKind::ScheduledTask)
    ) {
        return failed(MACHINE_ONLY);
    }
    if let Some(app) = app {
        if !matches!(
            kind,
            Some(SettingKind::Shortcut | SettingKind::ClassRegistration)
        ) {
            return failed(CONTEXT_NOT_FOR_ITEM);
        }
        if !context_in_form(app) {
            return failed(BAD_CONTEXT);
        }
    }
    if has_data_file {
        // The agent sends only setting items, whose data come as streams; a data file is not read anywhere.
        return failed("Phiên bản Transfer OS này chưa đọc được dữ liệu kèm theo mục này.");
    }
    let Some(applier) = tables.appliers.iter().find(|a| a.can_apply(&item.kind)) else {
        return failed("Phiên bản Transfer OS này chưa hỗ trợ áp dụng loại cài đặt này.");
    };
    let mut data = match Staged::open(item, stream_files) {
        Ok(d) => d,
        Err(message) => return failed(message),
    };
    // The item's user is this session's user: `JournalEntry::user` and the hive the applier writes are `me`.
    // shortcut: `UserOp::Apply` carries no `path_rewrites` nor `manifest_version` (tos-ipc); an old-format
    // package (version 1, base64 content) is refused by the applier, and user paths in values stay as on the old
    // machine. Listed for lane C in the PR.
    let mut ctx = ApplyContext {
        sid_map: item
            .owner
            .iter()
            .map(|o| (o.clone(), me.sid.clone()))
            .collect(),
        ..ApplyContext::default()
    };
    // ADR 0014 mục 9: a shortcut or class registration of an app copied whole gets the app's context as the agent
    // sent it, the roots of this session, and the `Create` phase (a user item has no `Activate` step).
    if let Some(app) = app {
        ctx.roots = session_roots(item.owner.as_ref(), &ctx.sid_map, me, &tables.known);
        ctx.package_id = app.package_id.clone();
        ctx.run_id = app.run_id.clone();
        ctx.app_files = app.app_files.iter().cloned().collect();
        ctx.install_dir = Some(app.install_dir.clone());
        ctx.phase = ApplyPhase::Create;
    }
    let result = applier.apply(
        item,
        data.as_mut().map(|d| d as &mut dyn ItemData),
        &ctx,
        journal,
    );
    drop(data); // the agent removes the staging files once the task is answered
    if result.id != item.id {
        return failed("Kết quả áp dụng không khớp với mục đã chọn.");
    }
    UserTaskOutcome::Applied(result)
}

/// Undo one step a user-session applier recorded (ADR 0007 mục 7): only in the session of the step's user.
fn undo(entry: &JournalEntry, me: &UserProfile, tables: &Tables) -> UserTaskOutcome {
    if machine_step(entry) {
        return failed(MACHINE_ONLY_UNDO);
    }
    if entry.user.as_ref() != Some(&me.sid) {
        return failed(
            "Bước hoàn tác này thuộc tài khoản khác. Hãy đăng nhập tài khoản đó, mở Transfer OS rồi hoàn tác lại.",
        );
    }
    let Some(applier) = tables.appliers.iter().find(|a| a.name() == entry.owner) else {
        return failed("Phiên bản Transfer OS này chưa hỗ trợ hoàn tác loại cài đặt này.");
    };
    match applier.undo(entry) {
        Ok(()) => UserTaskOutcome::Undone,
        Err(_) => failed("Không hoàn tác được cài đặt này. Thử hoàn tác lại sau."),
    }
}

/// The streams of one item, from the files the agent staged: opened once each, read only through that handle.
struct Staged {
    files: BTreeMap<String, File>,
}

/// A staging file that is missing, renamed, of another size, or not one the item declares.
const BAD_STAGING: &str =
    "Không đọc được dữ liệu kèm theo mục này, hoặc dữ liệu không khớp với gói.";

impl Staged {
    /// `None` when the item has no staged stream (the applier then sees no data and answers `Manual`).
    fn open(item: &Item, stream_files: &[StreamFile]) -> Result<Option<Self>, &'static str> {
        if stream_files.is_empty() {
            return Ok(None);
        }
        let declared = match &item.kind {
            ItemKind::Setting(s) => s.streams.as_slice(),
            _ => &[],
        };
        let mut files = BTreeMap::new();
        for sf in stream_files {
            let Some(st) = declared.iter().find(|d| d.name == sf.stream) else {
                return Err(BAD_STAGING);
            };
            if files.contains_key(&sf.stream) {
                return Err(BAD_STAGING);
            }
            let file = open_read(Path::new(&sf.path)).map_err(|_| BAD_STAGING)?;
            let md = file.metadata().map_err(|_| BAD_STAGING)?;
            if !md.is_file() || md.len() != st.size {
                return Err(BAD_STAGING);
            }
            files.insert(sf.stream.clone(), file);
        }
        Ok(Some(Self { files }))
    }
}

impl ItemData for Staged {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        let file = name.and_then(|n| self.files.get_mut(n)).ok_or_else(|| {
            ModelError::InvalidPackage("không có luồng này trong dữ liệu đi kèm".into())
        })?;
        file.seek(SeekFrom::Start(0))?;
        Ok(Box::new(file))
    }
}

/// Read only, without following a reparse point (the agent made the file a plain one in a folder only admins
/// can write, ADR 0010 mục 6; this checks it again), and nobody else may write it while it is open.
#[cfg(windows)]
fn open_read(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(windows))]
fn open_read(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

/// The real tables: the appliers shared with the agent and `tos-cli`, and the collectors that read what only
/// this user's session sees.
// shortcut: no shared table of user-session collectors exists in the crates (tos-cli keeps its own list); move
// this into tos-core next to `setting_appliers` when the agent sends `UserOp::Collect` (C-4 phần 3).
#[cfg(windows)]
pub fn tables() -> Tables {
    use tos_win::settings::{
        certificate, credential, drive, env, font, personalization, printer, proxy, regional, vpn,
    };
    // `dev_config` is left out: its items are files of the profile, which the agent reads from the snapshot.
    Tables {
        appliers: tos_core::win::setting_appliers(),
        launch: Some(Box::new(tos_win::launch::launch_check)),
        known: Box::new(|k| {
            use tos_win::known_folder::{KnownFolder, known_folder};
            known_folder(match k {
                Known::ProgramFiles => KnownFolder::ProgramFiles,
                Known::ProgramFilesX86 => KnownFolder::ProgramFilesX86,
                Known::ProgramData => KnownFolder::ProgramData,
                Known::Profile => KnownFolder::Profile,
            })
            .ok()
        }),
        collectors: vec![
            Box::new(env::EnvCollector::users()),
            Box::new(regional::RegionalCollector::users()),
            Box::new(proxy::ProxyCollector::users()),
            Box::new(font::FontCollector::users()),
            Box::new(personalization::PersonalizationCollector),
            Box::new(printer::PrinterCollector::connections()),
            Box::new(drive::DriveCollector::new()),
            Box::new(vpn::VpnCollector),
            Box::new(credential::CredentialCollector),
            Box::new(certificate::CertificateCollector),
        ],
    }
}

/// The user this process runs as. `None` when Windows does not say (every task is then refused).
#[cfg(windows)]
pub fn me() -> Option<UserProfile> {
    let (sid, profile_dir) = tos_core::win::current_user().ok()?;
    if profile_dir.is_empty() {
        return None;
    }
    let name = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    Some(UserProfile {
        sid,
        account: format!("{domain}\\{name}"),
        profile_dir,
        is_domain: !domain.is_empty() && !domain.eq_ignore_ascii_case(&computer),
    })
}

#[cfg(not(windows))]
pub fn tables() -> Tables {
    Tables {
        appliers: Vec::new(),
        collectors: Vec::new(),
        launch: None,
        known: Box::new(|_| None),
    }
}

#[cfg(not(windows))]
pub fn me() -> Option<UserProfile> {
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use tos_model::{
        Collected, ItemId, ItemResult, ItemStatus, JournalAction, LogicalPath, SettingItem,
        SettingStream,
    };

    pub const ME: &str = "S-1-5-21-9-9-9-1001";
    pub const SOURCE: &str = "S-1-5-21-1-2-3-1001";
    const OTHER: &str = "S-1-5-21-9-9-9-1002";
    /// An error text that must never reach the agent's report.
    const SECRET: &str = "\\\\printsrv\\KeToan";

    pub fn me() -> UserProfile {
        UserProfile {
            sid: Sid(ME.into()),
            account: "MAYMOI\\lan".into(),
            profile_dir: r"C:\Users\lan".into(),
            is_domain: false,
        }
    }

    /// A user item of `kind`, declaring `streams` as (name, size).
    pub fn item(kind: SettingKind, streams: &[(&str, u64)]) -> Item {
        Item {
            id: ItemId(7),
            group: "Máy in mạng".into(),
            context: RunContext::User,
            owner: Some(Sid(SOURCE.into())),
            kind: ItemKind::Setting(SettingItem {
                kind,
                name: "HP".into(),
                payload: serde_json::json!({}),
                streams: streams
                    .iter()
                    .map(|(n, size)| SettingStream {
                        name: (*n).into(),
                        size: *size,
                        source: LogicalPath {
                            root: PathRoot::Drive('D'),
                            rel: "x".into(),
                        },
                    })
                    .collect(),
            }),
        }
    }

    /// What the fake applier saw.
    /// One apply: the item, the `sid_map` it got, every stream read.
    pub type Applied = (ItemId, BTreeMap<Sid, Sid>, Vec<Vec<u8>>);

    #[derive(Default, Debug)]
    pub struct Seen {
        pub applied: Vec<Applied>,
        pub undone: Vec<String>,
    }

    /// Printer applier: reads every declared stream twice, records one journal step, then answers `Applied`.
    pub struct FakeApplier {
        pub seen: Arc<Mutex<Seen>>,
        pub undo_fails: bool,
    }

    impl Applier for FakeApplier {
        fn name(&self) -> &'static str {
            "printer"
        }
        fn can_apply(&self, kind: &ItemKind) -> bool {
            matches!(kind, ItemKind::Setting(s) if s.kind == SettingKind::Printer)
        }
        fn apply(
            &self,
            item: &Item,
            data: Option<&mut dyn ItemData>,
            ctx: &ApplyContext,
            journal: &mut dyn Journal,
        ) -> ItemResult {
            let mut read = Vec::new();
            if let (Some(data), ItemKind::Setting(s)) = (data, &item.kind) {
                for st in &s.streams {
                    for _ in 0..2 {
                        let mut buf = Vec::new();
                        data.stream(Some(&st.name))
                            .unwrap()
                            .read_to_end(&mut buf)
                            .unwrap();
                        read.push(buf);
                    }
                }
                assert!(data.stream(None).is_err(), "a setting has no main stream");
            }
            let user = ctx.sid_map.get(item.owner.as_ref().unwrap()).cloned();
            journal.reserve_backup().unwrap();
            journal
                .record(JournalEntry {
                    owner: "printer".into(),
                    user,
                    action: JournalAction::Setting {
                        kind: SettingKind::Printer,
                        name: "HP".into(),
                        undo: serde_json::json!({}),
                    },
                })
                .unwrap();
            self.seen
                .lock()
                .unwrap()
                .applied
                .push((item.id, ctx.sid_map.clone(), read));
            ItemResult {
                id: item.id,
                status: ItemStatus::Done,
                message: None,
            }
        }
        fn undo(&self, entry: &JournalEntry) -> Result<(), ModelError> {
            if self.undo_fails {
                return Err(ModelError::Other(SECRET.into()));
            }
            self.seen.lock().unwrap().undone.push(entry.owner.clone());
            Ok(())
        }
    }

    struct FakeCollector {
        context: RunContext,
        fails: bool,
        users: Arc<Mutex<Vec<Sid>>>,
    }

    impl Collector for FakeCollector {
        fn name(&self) -> &'static str {
            "printer"
        }
        fn context(&self) -> RunContext {
            self.context
        }
        fn collect(&self, users: &[UserProfile]) -> Result<Vec<Collected>, ModelError> {
            if self.fails {
                return Err(ModelError::Other(SECRET.into()));
            }
            assert_eq!(
                self.context,
                RunContext::User,
                "only the user collector runs"
            );
            self.users
                .lock()
                .unwrap()
                .extend(users.iter().map(|u| u.sid.clone()));
            Ok([ME, OTHER]
                .iter()
                .map(|s| Collected {
                    owner: Some(Sid((*s).into())),
                    kind: item(SettingKind::Printer, &[]).kind,
                })
                .collect())
        }
    }

    pub fn tables(seen: &Arc<Mutex<Seen>>) -> Tables {
        Tables {
            appliers: vec![Box::new(FakeApplier {
                seen: seen.clone(),
                undo_fails: false,
            })],
            collectors: Vec::new(),
            launch: None,
            known: no_known(),
        }
    }

    /// Known folders that must not be looked up (no item here comes with an app context).
    pub fn no_known() -> KnownFolders {
        Box::new(|k| panic!("không tra {k:?}"))
    }

    /// Records journal calls; the real one (`IpcJournal`) is tested in `agent`.
    #[derive(Default)]
    struct Steps(Vec<String>);
    impl Journal for Steps {
        fn record(&mut self, entry: JournalEntry) -> Result<(), ModelError> {
            self.0.push(format!("record {:?}", entry.user));
            Ok(())
        }
        fn reserve_backup(&mut self) -> Result<std::path::PathBuf, ModelError> {
            self.0.push("reserve".into());
            Ok("b".into())
        }
    }

    /// A fresh folder under the temp dir, removed on drop.
    pub struct Dir(pub std::path::PathBuf);
    impl Dir {
        pub fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "tos-gui-user-task-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        pub fn file(&self, name: &str, content: &[u8]) -> StreamFile {
            let path = self.0.join(name);
            std::fs::write(&path, content).unwrap();
            StreamFile {
                stream: name.into(),
                path: path.to_string_lossy().into(),
            }
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn apply_op(item: Item, stream_files: Vec<StreamFile>) -> UserOp {
        UserOp::Apply {
            item: Box::new(item),
            data_file: None,
            stream_files,
            app: None,
        }
    }

    fn message(o: UserTaskOutcome) -> String {
        match o {
            UserTaskOutcome::Failed { message } => message,
            o => panic!("expected failed, got {o:?}"),
        }
    }

    #[test]
    fn apply_reads_staged_streams_by_handle_maps_the_owner_to_me_and_closes_them() {
        let seen = Arc::default();
        let dir = Dir::new();
        let wallpaper = dir.file("wallpaper", b"anh nen");
        let op = apply_op(
            item(SettingKind::Printer, &[("wallpaper", 7)]),
            vec![wallpaper.clone()],
        );
        let mut journal = Steps::default();
        let out = run(&op, &me(), &tables(&seen), &mut journal);
        assert_eq!(
            out,
            UserTaskOutcome::Applied(ItemResult {
                id: ItemId(7),
                status: ItemStatus::Done,
                message: None
            })
        );
        let seen = seen.lock().unwrap();
        let (id, sid_map, read) = &seen.applied[0];
        assert_eq!(*id, ItemId(7));
        assert_eq!(sid_map[&Sid(SOURCE.into())], Sid(ME.into()));
        assert_eq!(
            read,
            &vec![b"anh nen".to_vec(); 2],
            "read from the start each time"
        );
        assert_eq!(
            journal.0,
            ["reserve", "record Some(Sid(\"S-1-5-21-9-9-9-1001\"))"]
        );
        // Closed before answering: the agent can remove its staging file (Windows refuses while it is open).
        std::fs::remove_file(&wallpaper.path).expect("staging file still open");
    }

    #[test]
    fn apply_without_streams_gives_the_applier_no_data() {
        let seen = Arc::default();
        let op = apply_op(item(SettingKind::Printer, &[("wallpaper", 7)]), vec![]);
        let out = run(&op, &me(), &tables(&seen), &mut Steps::default());
        assert!(matches!(out, UserTaskOutcome::Applied(_)));
        assert!(seen.lock().unwrap().applied[0].2.is_empty());
    }

    #[test]
    fn apply_refuses_staging_that_does_not_match_the_item() {
        let dir = Dir::new();
        let ok = dir.file("wallpaper", b"anh nen");
        let missing = StreamFile {
            stream: "wallpaper".into(),
            path: dir.0.join("gone").to_string_lossy().into(),
        };
        type Case<'a> = (&'a str, Vec<(&'a str, u64)>, Vec<StreamFile>);
        let cases: Vec<Case> = vec![
            ("other size", vec![("wallpaper", 8)], vec![ok.clone()]),
            ("not declared", vec![("file", 7)], vec![ok.clone()]),
            (
                "twice",
                vec![("wallpaper", 7)],
                vec![ok.clone(), ok.clone()],
            ),
            ("missing file", vec![("wallpaper", 7)], vec![missing]),
            (
                "a folder",
                vec![("wallpaper", 0)],
                vec![StreamFile {
                    stream: "wallpaper".into(),
                    path: dir.0.to_string_lossy().into(),
                }],
            ),
        ];
        for (case, streams, files) in cases {
            let seen = Arc::default();
            let op = apply_op(item(SettingKind::Printer, &streams), files);
            let out = run(&op, &me(), &tables(&seen), &mut Steps::default());
            assert_eq!(message(out), BAD_STAGING, "{case}");
            assert!(
                seen.lock().unwrap().applied.is_empty(),
                "{case}: not applied"
            );
        }
    }

    #[test]
    fn apply_refuses_what_the_session_must_not_apply() {
        let seen = Arc::default();
        let t = tables(&seen);
        let mut admin = item(SettingKind::Printer, &[]);
        admin.context = RunContext::Admin;
        assert!(
            message(run(
                &apply_op(admin, vec![]),
                &me(),
                &t,
                &mut Steps::default()
            ))
            .contains("quyền quản trị")
        );
        let op = UserOp::Apply {
            item: Box::new(item(SettingKind::Printer, &[])),
            data_file: Some(r"C:\x".into()),
            stream_files: vec![],
            app: None,
        };
        assert!(message(run(&op, &me(), &t, &mut Steps::default())).contains("dữ liệu kèm theo"));
        let op = apply_op(item(SettingKind::Vpn, &[]), vec![]);
        assert!(message(run(&op, &me(), &t, &mut Steps::default())).contains("áp dụng loại"));
        assert!(seen.lock().unwrap().applied.is_empty());
    }

    #[test]
    fn collect_runs_the_user_collector_for_me_and_keeps_only_my_items() {
        let users = Arc::default();
        let t = Tables {
            appliers: vec![],
            collectors: vec![
                Box::new(FakeCollector {
                    context: RunContext::Admin,
                    fails: false,
                    users: Arc::clone(&users),
                }),
                Box::new(FakeCollector {
                    context: RunContext::User,
                    fails: false,
                    users: Arc::clone(&users),
                }),
            ],
            launch: None,
            known: no_known(),
        };
        let op = UserOp::Collect {
            collector: "printer".into(),
        };
        let UserTaskOutcome::Collected(items) = run(&op, &me(), &t, &mut Steps::default()) else {
            panic!("expected collected");
        };
        assert_eq!(*users.lock().unwrap(), [Sid(ME.into())]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].owner, Some(Sid(ME.into())));

        let op = UserOp::Collect {
            collector: "vpn".into(),
        };
        assert!(message(run(&op, &me(), &t, &mut Steps::default())).contains("hỗ trợ thu"));
    }

    /// ADR 0013 mục 4.7: tới P4-10, mọi việc winget trả `WingetUnavailable` (app thành việc làm tay), không chạy gì.
    #[test]
    fn winget_is_unavailable_until_p4_10() {
        let t = Tables {
            appliers: vec![],
            collectors: vec![],
            launch: None,
            known: no_known(),
        };
        for action in [tos_ipc::WingetAction::Probe, tos_ipc::WingetAction::Install] {
            let op = UserOp::Winget {
                app: tos_model::AppId(1),
                winget_id: "Zoom.Zoom".into(),
                action,
            };
            let mut journal = Steps::default();
            let UserTaskOutcome::WingetUnavailable { message } = run(&op, &me(), &t, &mut journal)
            else {
                panic!("expected WingetUnavailable");
            };
            assert!(message.contains("chưa cài được ứng dụng"), "{message}");
            assert!(journal.0.is_empty(), "không ghi journal");
        }
    }

    #[test]
    fn errors_go_back_without_their_text() {
        let t = Tables {
            appliers: vec![Box::new(FakeApplier {
                seen: Arc::default(),
                undo_fails: true,
            })],
            collectors: vec![Box::new(FakeCollector {
                context: RunContext::User,
                fails: true,
                users: Arc::default(),
            })],
            launch: None,
            known: no_known(),
        };
        let entry = JournalEntry {
            owner: "printer".into(),
            user: Some(Sid(ME.into())),
            action: JournalAction::Setting {
                kind: SettingKind::Printer,
                name: "HP".into(),
                undo: serde_json::json!({}),
            },
        };
        for op in [
            UserOp::Collect {
                collector: "printer".into(),
            },
            UserOp::Undo { entry },
        ] {
            let m = message(run(&op, &me(), &t, &mut Steps::default()));
            assert!(!m.contains("printsrv"), "{m}");
        }
    }

    #[test]
    fn undo_goes_to_the_applier_that_recorded_the_step_and_only_for_its_user() {
        let seen = Arc::default();
        let t = tables(&seen);
        let entry = |owner: &str, user: &str| UserOp::Undo {
            entry: JournalEntry {
                owner: owner.into(),
                user: Some(Sid(user.into())),
                action: JournalAction::Setting {
                    kind: SettingKind::Printer,
                    name: "HP".into(),
                    undo: serde_json::json!({}),
                },
            },
        };
        assert_eq!(
            run(&entry("printer", ME), &me(), &t, &mut Steps::default()),
            UserTaskOutcome::Undone
        );
        assert!(
            message(run(
                &entry("printer", OTHER),
                &me(),
                &t,
                &mut Steps::default()
            ))
            .contains("tài khoản khác")
        );
        assert!(
            message(run(&entry("vpn", ME), &me(), &t, &mut Steps::default()))
                .contains("hỗ trợ hoàn tác")
        );
        assert_eq!(seen.lock().unwrap().undone, ["printer"]);
    }

    fn launch_op(exe: &str, timeout_secs: u32) -> UserOp {
        UserOp::LaunchCheck {
            app: tos_model::AppId(4),
            exe: exe.into(),
            timeout_secs,
        }
    }

    /// Tables whose launcher records each call and answers `answer`.
    fn launching(answer: LaunchOutcome, calls: &Arc<Mutex<Vec<(String, u32)>>>) -> Tables {
        let calls = calls.clone();
        Tables {
            appliers: vec![],
            collectors: vec![],
            launch: Some(Box::new(move |exe, timeout| {
                calls
                    .lock()
                    .unwrap()
                    .push((exe.to_string_lossy().into_owned(), timeout));
                answer
            })),
            known: no_known(),
        }
    }

    /// ADR 0014 mục 9: a plain local exe path runs once, with the agent's timeout as is (0 included: `launch_check`
    /// picks the default), and whatever it answers goes back untouched; no journal step.
    #[test]
    fn launch_check_runs_the_named_exe_and_returns_its_outcome() {
        let answers = [
            LaunchOutcome::Running,
            LaunchOutcome::Exited { code: 0 },
            LaunchOutcome::Exited { code: 0xC000_0135 },
            LaunchOutcome::StartFailed { win32: 740 },
        ];
        for (answer, (exe, timeout)) in answers.into_iter().zip([
            (r"C:\Program Files\KeToan\KeToan.exe", 15),
            (r"D:\Apps\Zalo\zalo.EXE", 0),
            (r"C:\Users\lan\AppData\Local\Phần mềm\Sổ sách.exe", 120),
            (r"c:\x.exe", 500),
        ]) {
            let calls = Arc::default();
            let mut journal = Steps::default();
            let out = run(
                &launch_op(exe, timeout),
                &me(),
                &launching(answer, &calls),
                &mut journal,
            );
            assert_eq!(out, UserTaskOutcome::Launched(answer), "{exe}");
            assert_eq!(*calls.lock().unwrap(), [(exe.to_string(), timeout)]);
            assert!(journal.0.is_empty(), "không ghi journal");
        }
    }

    /// An `exe` that is not a plain local path to an `.exe` is refused with `StartFailed { 87 }` (the code
    /// `launch_check` gives such paths) and nothing runs.
    #[test]
    fn launch_check_refuses_a_malformed_exe_without_running_it() {
        for exe in [
            "",
            "KeToan.exe",
            r"\KeToan.exe",
            r"C:KeToan.exe",
            "C:/Apps/KeToan.exe",
            r"C:\Apps/KeToan.exe",
            r"\\server\share\KeToan.exe",
            r"\\?\C:\Apps\KeToan.exe",
            r"\??\C:\Apps\KeToan.exe",
            r"\\.\C:\Apps\KeToan.exe",
            r"1:\Apps\KeToan.exe",
            r"C:\Apps\..\Windows\notepad.exe",
            r"C:\Apps\.\KeToan.exe",
            r"C:\Apps\\KeToan.exe",
            r"C:\Apps\KeToan.exe\",
            r"C:\Apps\KeToan.exe ",
            r"C:\Apps\KeToan.exe.",
            r"C:\Apps\KeToan.exe:stream",
            r"C:\PROGRA~1\KeToan.exe",
            r"%ProgramFiles%\KeToan.exe",
            r#""C:\Apps\KeToan.exe""#,
            "C:\\Apps\\Ke\nToan.exe",
            "C:\\Apps\\Ke\0Toan.exe",
            r"C:\Apps\KeToan.exe|x",
            r"C:\Apps\Ke*.exe",
            r"C:\Apps\KeToan.bat",
            r"C:\Apps\KeToan.lnk",
            r"C:\Apps\KeToan.exe.txt",
            r"C:\Apps\.exe",
            r"C:\Apps\Sổexe",
            r"C:\",
        ] {
            let calls = Arc::default();
            let out = run(
                &launch_op(exe, 15),
                &me(),
                &launching(LaunchOutcome::Running, &calls),
                &mut Steps::default(),
            );
            assert_eq!(
                out,
                UserTaskOutcome::Launched(LaunchOutcome::StartFailed { win32: BAD_EXE }),
                "{exe:?}"
            );
            assert!(calls.lock().unwrap().is_empty(), "{exe:?}: không chạy");
        }
    }

    /// Without a launcher (off Windows) a launch check is refused, not answered with a made-up Win32 code.
    #[test]
    fn launch_check_without_a_launcher_is_refused() {
        let t = Tables {
            appliers: vec![],
            collectors: vec![],
            launch: None,
            known: no_known(),
        };
        let m = message(run(
            &launch_op(r"C:\Apps\KeToan.exe", 15),
            &me(),
            &t,
            &mut Steps::default(),
        ));
        assert!(m.contains("Windows"), "{m}");
    }

    const RUN_ID: &str = "0123456789abcdef0123456789abcdef";

    fn app_ctx(package_id: &str, run_id: &str) -> tos_ipc::AppApplyContext {
        tos_ipc::AppApplyContext {
            package_id: package_id.into(),
            run_id: run_id.into(),
            app_files: vec![
                r"c:\program files\ketoan\ketoan.exe".into(),
                r"c:\program files\ketoan\ketoan.ico".into(),
            ],
            install_dir: r"c:\program files\ketoan".into(),
        }
    }

    /// A user item of `kind` whose payload lists the paths the fake tier-B applier resolves.
    fn tier_b_item(kind: SettingKind, paths: &[LogicalPath]) -> Item {
        let mut i = item(kind, &[]);
        if let ItemKind::Setting(s) = &mut i.kind {
            s.payload = serde_json::to_value(paths).unwrap();
        }
        i
    }

    /// What the fake tier-B applier got: its context, and each payload path resolved against `ctx.roots`.
    type TierB = (ApplyContext, Vec<Result<std::path::PathBuf, String>>);

    /// Stands for `ShortcutApplier`/`ClassApplier` (and claims service/task too, so a refusal is the GUI's own).
    struct FakeTierB(Arc<Mutex<Vec<TierB>>>);

    impl Applier for FakeTierB {
        fn name(&self) -> &'static str {
            "shortcut"
        }
        fn can_apply(&self, kind: &ItemKind) -> bool {
            matches!(kind, ItemKind::Setting(s) if matches!(
                s.kind,
                SettingKind::Shortcut
                    | SettingKind::ClassRegistration
                    | SettingKind::Service
                    | SettingKind::ScheduledTask
                    | SettingKind::Printer
            ))
        }
        fn apply(
            &self,
            item: &Item,
            _data: Option<&mut dyn ItemData>,
            ctx: &ApplyContext,
            _journal: &mut dyn Journal,
        ) -> ItemResult {
            let ItemKind::Setting(s) = &item.kind else {
                unreachable!()
            };
            let paths: Vec<LogicalPath> = serde_json::from_value(s.payload.clone()).unwrap();
            let resolved = paths
                .iter()
                .map(|p| ctx.resolve(p).map_err(|e| e.to_string()))
                .collect();
            self.0.lock().unwrap().push((ctx.clone(), resolved));
            ItemResult {
                id: item.id,
                status: ItemStatus::Done,
                message: None,
            }
        }
        fn undo(&self, _entry: &JournalEntry) -> Result<(), ModelError> {
            Ok(())
        }
    }

    /// Fake known folders of this session; `missing` ones are not given by Windows.
    fn known(missing: &'static [Known]) -> KnownFolders {
        Box::new(move |k| {
            (!missing.contains(&k)).then(|| {
                std::path::PathBuf::from(match k {
                    Known::ProgramFiles => r"C:\Program Files",
                    Known::ProgramFilesX86 => r"C:\Program Files (x86)",
                    Known::ProgramData => r"C:\ProgramData",
                    Known::Profile => r"C:\Users\lan",
                })
            })
        })
    }

    fn tier_b_tables(seen: &Arc<Mutex<Vec<TierB>>>, missing: &'static [Known]) -> Tables {
        Tables {
            appliers: vec![Box::new(FakeTierB(seen.clone()))],
            collectors: vec![],
            launch: None,
            known: known(missing),
        }
    }

    fn tier_b_op(item: Item, app: Option<tos_ipc::AppApplyContext>) -> UserOp {
        UserOp::Apply {
            item: Box::new(item),
            data_file: None,
            stream_files: vec![],
            app,
        }
    }

    fn lp(root: PathRoot, rel: &str) -> LogicalPath {
        LogicalPath {
            root,
            rel: rel.into(),
        }
    }

    /// ADR 0014 mục 9, ca "owner khớp": a shortcut and a class registration of this user get the app's context as
    /// sent, phase `Create`, and roots from this session's known folders; `Profile(owner)` is this user's profile.
    #[test]
    fn tier_b_item_gets_the_app_context_and_this_sessions_roots() {
        for kind in [SettingKind::Shortcut, SettingKind::ClassRegistration] {
            let seen = Arc::default();
            let paths = [
                lp(PathRoot::ProgramFiles, r"KeToan\KeToan.exe"),
                lp(PathRoot::ProgramFilesX86, r"Chung\a.dll"),
                lp(PathRoot::ProgramData, r"KeToan\cfg"),
                lp(
                    PathRoot::Profile(Sid(SOURCE.into())),
                    r"AppData\Roaming\KeToan",
                ),
            ];
            let op = tier_b_op(
                tier_b_item(kind, &paths),
                Some(app_ctx("pkg_2026-12-12", RUN_ID)),
            );
            let out = run(
                &op,
                &me(),
                &tier_b_tables(&seen, &[]),
                &mut Steps::default(),
            );
            assert!(
                matches!(out, UserTaskOutcome::Applied(_)),
                "{kind:?}: {out:?}"
            );
            let seen = seen.lock().unwrap();
            let (ctx, resolved) = &seen[0];
            assert_eq!(ctx.package_id, "pkg_2026-12-12");
            assert_eq!(ctx.run_id, RUN_ID);
            assert_eq!(
                ctx.app_files.iter().collect::<Vec<_>>(),
                [
                    r"c:\program files\ketoan\ketoan.exe",
                    r"c:\program files\ketoan\ketoan.ico"
                ]
            );
            assert_eq!(ctx.install_dir.as_deref(), Some(r"c:\program files\ketoan"));
            assert_eq!(ctx.phase, ApplyPhase::Create);
            assert_eq!(ctx.sid_map[&Sid(SOURCE.into())], Sid(ME.into()));
            assert_eq!(ctx.roots.len(), 4, "{:?}", ctx.roots);
            let resolved: Vec<_> = resolved
                .iter()
                .map(|r| r.as_ref().unwrap().clone())
                .collect();
            assert_eq!(
                resolved,
                [
                    r"C:\Program Files\KeToan\KeToan.exe",
                    r"C:\Program Files (x86)\Chung\a.dll",
                    r"C:\ProgramData\KeToan\cfg",
                    r"C:\Users\lan\AppData\Roaming\KeToan",
                ]
                .map(std::path::PathBuf::from)
            );
        }
    }

    /// Ca "owner không khớp": a path under the profile of another SID than the item's owner is never mapped to
    /// this user's profile (nor anywhere): resolving it fails. A `Drive` root is no known folder either.
    #[test]
    fn tier_b_paths_of_another_profile_or_a_drive_do_not_resolve() {
        let seen = Arc::default();
        let paths = [
            lp(PathRoot::Profile(Sid(OTHER.into())), r"AppData\x"),
            lp(PathRoot::Profile(Sid(ME.into())), r"AppData\x"),
            lp(PathRoot::Drive('D'), r"KeToan"),
        ];
        let op = tier_b_op(
            tier_b_item(SettingKind::Shortcut, &paths),
            Some(app_ctx("p", RUN_ID)),
        );
        run(
            &op,
            &me(),
            &tier_b_tables(&seen, &[]),
            &mut Steps::default(),
        );
        let seen = seen.lock().unwrap();
        let (ctx, resolved) = &seen[0];
        assert!(resolved.iter().all(Result::is_err), "{resolved:?}");
        assert_eq!(
            ctx.roots
                .keys()
                .filter(|r| matches!(r, PathRoot::Profile(_)))
                .collect::<Vec<_>>(),
            [&PathRoot::Profile(Sid(SOURCE.into()))],
            "chỉ hồ sơ của owner đã ghép"
        );
    }

    /// Ca "gốc không tra được": a folder Windows does not give is left out, with no default in its place.
    #[test]
    fn tier_b_roots_windows_does_not_give_are_left_out() {
        let seen = Arc::default();
        let paths = [
            lp(PathRoot::ProgramFiles, r"KeToan\KeToan.exe"),
            lp(PathRoot::Profile(Sid(SOURCE.into())), r"AppData\x"),
            lp(PathRoot::ProgramData, r"KeToan"),
        ];
        let op = tier_b_op(
            tier_b_item(SettingKind::ClassRegistration, &paths),
            Some(app_ctx("p", RUN_ID)),
        );
        let tables = tier_b_tables(&seen, &[Known::ProgramFiles, Known::Profile]);
        run(&op, &me(), &tables, &mut Steps::default());
        let seen = seen.lock().unwrap();
        let (ctx, resolved) = &seen[0];
        assert!(resolved[0].is_err() && resolved[1].is_err(), "{resolved:?}");
        assert_eq!(
            resolved[2].as_ref().unwrap(),
            std::path::Path::new(r"C:\ProgramData\KeToan")
        );
        assert_eq!(
            ctx.roots.keys().collect::<Vec<_>>(),
            [&PathRoot::ProgramFilesX86, &PathRoot::ProgramData]
        );
    }

    /// ADR 0014 mục 9: a context out of form is refused before any applier runs or any journal step.
    #[test]
    fn tier_b_context_out_of_form_is_refused() {
        let long = "a".repeat(65);
        for (package_id, run_id) in [
            ("p", "0123456789ABCDEF0123456789ABCDEF"),
            ("p", "0123456789abcdef0123456789abcde"),
            ("p", "0123456789abcdef0123456789abcdef0"),
            ("p", "0123456789abcdef0123456789abcdeg"),
            ("p", ""),
            ("", RUN_ID),
            (long.as_str(), RUN_ID),
            ("goi.1", RUN_ID),
            (r"..\x", RUN_ID),
            ("CON", RUN_ID),
            ("nul", RUN_ID),
            ("Com7", RUN_ID),
            ("LPT1", RUN_ID),
            ("gói", RUN_ID),
            ("a b", RUN_ID),
        ] {
            let seen = Arc::default();
            let mut journal = Steps::default();
            let op = tier_b_op(
                tier_b_item(SettingKind::Shortcut, &[]),
                Some(app_ctx(package_id, run_id)),
            );
            let out = run(&op, &me(), &tier_b_tables(&seen, &[]), &mut journal);
            assert_eq!(message(out), BAD_CONTEXT, "{package_id:?} {run_id:?}");
            assert!(seen.lock().unwrap().is_empty(), "không gọi applier");
            assert!(journal.0.is_empty(), "không ghi journal");
        }
        // The edges of the rule are accepted.
        let seen = Arc::default();
        for package_id in ["a".repeat(64).as_str(), "A-z_0", "COM", "CONX", "COMX"] {
            let op = tier_b_op(
                tier_b_item(SettingKind::Shortcut, &[]),
                Some(app_ctx(package_id, RUN_ID)),
            );
            let out = run(
                &op,
                &me(),
                &tier_b_tables(&seen, &[]),
                &mut Steps::default(),
            );
            assert!(matches!(out, UserTaskOutcome::Applied(_)), "{package_id}");
        }
    }

    /// A service or scheduled task is never applied in the session, with or without a context; a context sent
    /// with another kind of item is refused. No applier runs.
    #[test]
    fn machine_parts_and_mismatched_contexts_are_refused() {
        for (kind, app, want) in [
            (
                SettingKind::Service,
                Some(app_ctx("p", RUN_ID)),
                MACHINE_ONLY,
            ),
            (SettingKind::Service, None, MACHINE_ONLY),
            (
                SettingKind::ScheduledTask,
                Some(app_ctx("p", RUN_ID)),
                MACHINE_ONLY,
            ),
            (SettingKind::ScheduledTask, None, MACHINE_ONLY),
            (
                SettingKind::Printer,
                Some(app_ctx("p", RUN_ID)),
                CONTEXT_NOT_FOR_ITEM,
            ),
        ] {
            let seen = Arc::default();
            let out = run(
                &tier_b_op(tier_b_item(kind, &[]), app),
                &me(),
                &tier_b_tables(&seen, &[]),
                &mut Steps::default(),
            );
            assert_eq!(message(out), want, "{kind:?}");
            assert!(
                seen.lock().unwrap().is_empty(),
                "{kind:?}: không gọi applier"
            );
        }
    }

    /// `session_roots` itself: `Profile(owner)` only when `sid_map` pairs the owner with this user; an owner left out
    /// of the map, paired with someone else, or no owner gives no profile root at all.
    #[test]
    fn session_roots_map_the_profile_only_for_the_owner_paired_with_me() {
        let src = Sid(SOURCE.into());
        let all = known(&[]);
        let pairs = |to: &str| BTreeMap::from([(src.clone(), Sid(to.into()))]);
        let profiles = |roots: &BTreeMap<PathRoot, String>| {
            roots
                .iter()
                .filter(|(r, _)| matches!(r, PathRoot::Profile(_)))
                .map(|(r, d)| (r.clone(), d.clone()))
                .collect::<Vec<_>>()
        };
        let roots = session_roots(Some(&src), &pairs(ME), &me(), &all);
        assert_eq!(
            profiles(&roots),
            [(PathRoot::Profile(src.clone()), r"C:\Users\lan".to_string())]
        );
        assert_eq!(roots.len(), 4);
        for (owner, map) in [
            (Some(&src), BTreeMap::new()),
            (Some(&src), pairs(OTHER)),
            (None, pairs(ME)),
        ] {
            let roots = session_roots(owner, &map, &me(), &all);
            assert!(profiles(&roots).is_empty(), "{owner:?} {map:?}");
            assert_eq!(roots.len(), 3, "máy vẫn có 3 gốc");
        }
    }

    /// Two source SIDs both paired with this user (one person had two accounts on the old machine): only the
    /// item's owner gets a profile root, so a path under the other source profile does not resolve.
    #[test]
    fn session_roots_with_two_sources_paired_with_me_map_only_the_items_owner() {
        let (src, src2) = (Sid(SOURCE.into()), Sid(OTHER.into()));
        let map = BTreeMap::from([
            (src.clone(), Sid(ME.into())),
            (src2.clone(), Sid(ME.into())),
        ]);
        let roots = session_roots(Some(&src), &map, &me(), &known(&[]));
        let profiles: Vec<_> = roots
            .keys()
            .filter(|r| matches!(r, PathRoot::Profile(_)))
            .collect();
        assert_eq!(profiles, [&PathRoot::Profile(src.clone())]);
        let ctx = ApplyContext {
            roots,
            sid_map: map,
            ..ApplyContext::default()
        };
        assert_eq!(
            ctx.resolve(&lp(PathRoot::Profile(src), r"AppData\x"))
                .unwrap(),
            std::path::Path::new(r"C:\Users\lan\AppData\x")
        );
        assert!(
            ctx.resolve(&lp(PathRoot::Profile(src2), r"AppData\x"))
                .is_err()
        );
    }

    /// The undo of a service or scheduled task step never runs in the session, whether found by its owner or by
    /// the kind it records; no applier is called.
    #[test]
    fn undo_of_a_service_or_task_step_is_refused() {
        let seen = Arc::default();
        let t = tables(&seen);
        let step = |owner: &str, kind: SettingKind| UserOp::Undo {
            entry: JournalEntry {
                owner: owner.into(),
                user: Some(Sid(ME.into())),
                action: JournalAction::Setting {
                    kind,
                    name: "KeToanSvc".into(),
                    undo: serde_json::json!({}),
                },
            },
        };
        for op in [
            step("service", SettingKind::Service),
            step("scheduled_task", SettingKind::ScheduledTask),
            step("printer", SettingKind::Service),
            step("printer", SettingKind::ScheduledTask),
            step("service", SettingKind::Printer),
        ] {
            assert_eq!(
                message(run(&op, &me(), &t, &mut Steps::default())),
                MACHINE_ONLY_UNDO
            );
        }
        assert!(seen.lock().unwrap().undone.is_empty(), "không gọi undo");
    }

    /// With the real shortcut applier: a target under a root Windows did not give fails, and nothing is journaled;
    /// the same item with the root found fails for another reason (the test exe is not on disk), so the first
    /// failure is the missing root, not a default. Nothing is written either way (the role check reads the file
    /// before any link is made).
    #[cfg(windows)]
    #[test]
    fn real_shortcut_applier_fails_closed_without_the_root() {
        let payload = serde_json::json!({
            "location": "user_start_menu",
            "rel": r"TosTestKhongCo\TosTestKhongCo.lnk",
            "target": {"root": {"kind": "program_files"}, "rel": r"TosTestKhongCo\TosTestKhongCo.exe"},
            "arguments": [],
            "working_dir": null,
            "icon": null,
            "description": "",
            "show_cmd": 1,
            "hotkey": 0,
            "app_user_model_id": null
        });
        let mut it = item(SettingKind::Shortcut, &[]);
        if let ItemKind::Setting(s) = &mut it.kind {
            s.name = r"TosTestKhongCo\TosTestKhongCo.lnk".into();
            s.payload = payload;
        }
        let mut ctx = app_ctx("p", RUN_ID);
        ctx.install_dir = r"c:\program files\tostestkhongco".into();
        ctx.app_files = vec![r"c:\program files\tostestkhongco\tostestkhongco.exe".into()];
        let op = tier_b_op(it, Some(ctx));
        let mut messages = Vec::new();
        for missing in [&[Known::ProgramFiles][..], &[]] {
            let t = Tables {
                appliers: tos_core::win::setting_appliers(),
                collectors: vec![],
                launch: None,
                known: known(missing),
            };
            let mut journal = Steps::default();
            let UserTaskOutcome::Applied(r) = run(&op, &me(), &t, &mut journal) else {
                panic!("expected applied");
            };
            assert_eq!(r.status, ItemStatus::Failed, "{:?}", r.message);
            assert!(journal.0.is_empty(), "không ghi journal: {:?}", journal.0);
            messages.push(r.message.unwrap_or_default());
        }
        assert_ne!(messages[0], messages[1], "lỗi đầu là do thiếu gốc");
    }

    /// A tier-B item without its context still goes to its applier with no app context and no roots (the applier
    /// then answers `Failed`, ADR 0014 mục 2.2), as before this change.
    #[test]
    fn tier_b_item_without_context_has_no_roots_nor_install_dir() {
        let seen = Arc::default();
        let op = tier_b_op(tier_b_item(SettingKind::Shortcut, &[]), None);
        run(
            &op,
            &me(),
            &tier_b_tables(&seen, &[]),
            &mut Steps::default(),
        );
        let seen = seen.lock().unwrap();
        let (ctx, _) = &seen[0];
        assert!(ctx.roots.is_empty() && ctx.install_dir.is_none() && ctx.run_id.is_empty());
    }

    /// Every collector of the real table is a user one with an applier of the same name (apply and undo find it).
    #[cfg(windows)]
    #[test]
    fn real_tables_pair_each_user_collector_with_its_applier() {
        let t = super::tables();
        let mut names: Vec<_> = t.collectors.iter().map(|c| c.name()).collect();
        for c in &t.collectors {
            assert_eq!(c.context(), RunContext::User, "{}", c.name());
            assert!(
                t.appliers.iter().any(|a| a.name() == c.name()),
                "no applier for {}",
                c.name()
            );
        }
        names.sort();
        names.dedup();
        assert_eq!(names.len(), t.collectors.len(), "one collector per name");
    }

    /// Collect every user kind in this real session: only this user's items come back. Reads Credential Manager,
    /// printers, mapped drives of whoever runs it; no change to the machine.
    #[cfg(windows)]
    #[test]
    #[ignore = "gom vào lượt VM"]
    fn real_collect_in_this_session() {
        let me = super::me().expect("current user");
        let t = super::tables();
        for c in &t.collectors {
            let op = UserOp::Collect {
                collector: c.name().into(),
            };
            match run(&op, &me, &t, &mut Steps::default()) {
                UserTaskOutcome::Collected(items) => {
                    assert!(
                        items.iter().all(|i| i.owner.as_ref() == Some(&me.sid)),
                        "{}",
                        c.name()
                    )
                }
                o => panic!("{}: {o:?}", c.name()),
            }
        }
    }
}
