//! P5-1b (1/2): `build::build_apps` trên dữ liệu giả, mọi nền tảng. Mọi ca dựng manifest đều gọi
//! `Manifest::check_apps()` (gồm `check_tier_b`) và phải qua.

use std::cell::RefCell;
use std::collections::BTreeSet;

use serde_json::json;
use tos_apps::build::{
    AppsBuilt, AppsInput, BuildSource, ExistingItem, MAX_INSTALL_ITEMS, NOTE_RULE_UNRESOLVED,
    NOTE_SETTINGS_UNREADABLE, REASON_NO_INSTALL_DIR, REASON_NOT_SNAPSHOTTED,
    REASON_SAME_INSTALL_DIR, REASON_TREE_TOO_LARGE, REASON_TREE_UNREADABLE, WARN_FORBIDDEN_KEY,
    WARN_OTHER_USER, WalkError, WalkedTree, build_apps, forbidden_app_key,
};
use tos_apps::heuristic::{Entry, Listing};
use tos_apps::rules::{AppRule, FileTarget, RegTarget, RuleSet};
use tos_apps::runtime::RuntimeNeeds;
use tos_apps::scan::{ScanResult, ScannedApp, Scope};
use tos_apps::tier_b::{
    DriverScan, FoundComponent, NOTE_DRIVERS_UNREADABLE, NOTE_NO_INSTALL_DIR, NOTE_NO_MAIN_EXE,
    NOTE_SHARED_COMPONENT, TierBSource,
};
use tos_apps::winget::WingetMap;
use tos_model::{
    AppBlock, AppRecord, AppSource, AppStrategy, Arch, Collected, DirItem, FileItem, InstallScope,
    InstallTree, Item, ItemId, ItemKind, LogicalPath, MAX_APP_NOTE_CHARS, MAX_APP_NOTES,
    MachineInfo, Manifest, PathRoot, RegHive, RegistryItem, RunContext, SCHEMA_VERSION,
    SettingItem, SettingKind, Sid, Tier, UserProfile, WingetHow,
};

// ---------------------------------------------------------------------------------------------
// Dữ liệu

const SID: &str = "S-1-5-21-1-2-3-1001";

fn sid() -> Sid {
    Sid(SID.into())
}

fn user() -> UserProfile {
    UserProfile {
        sid: sid(),
        account: r"MAY\an".into(),
        profile_dir: r"C:\Users\an".into(),
        is_domain: false,
    }
}

fn pf(rel: &str) -> LogicalPath {
    LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
}

fn prof(rel: &str) -> LogicalPath {
    LogicalPath::new(PathRoot::Profile(sid()), rel).unwrap()
}

fn file(p: LogicalPath) -> ItemKind {
    ItemKind::File(FileItem {
        path: p,
        size: 1,
        attributes: 0,
        created_ft: 0,
        modified_ft: 0,
        sddl: None,
        alt_streams: vec![],
        blake3: None,
    })
}

fn dir(p: LogicalPath) -> ItemKind {
    ItemKind::Directory(DirItem {
        path: p,
        attributes: 0,
        sddl: None,
    })
}

fn setting(kind: SettingKind, name: &str, owner: Option<Sid>) -> Collected {
    Collected {
        owner,
        kind: ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload: json!({ "token": "SECRET-123" }),
            streams: vec![],
        }),
    }
}

fn setting_with(
    kind: SettingKind,
    name: &str,
    owner: Option<Sid>,
    payload: serde_json::Value,
) -> Collected {
    Collected {
        owner,
        kind: ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload,
            streams: vec![],
        }),
    }
}

fn app(name: &str, location: Option<&str>, icon: Option<&str>) -> ScannedApp {
    ScannedApp {
        name: name.into(),
        version: Some("1.0".into()),
        publisher: Some("Acme Corp".into()),
        install_location: location.map(String::from),
        sources: vec![AppSource::UninstallKey],
        scope: Scope::Machine,
        arch: Some(Arch::X64),
        uninstall_keys: vec![],
        uninstall_string: None,
        msi_product_code: None,
        package_full_name: None,
        package_family: None,
        estimated_size_kb: None,
        display_icon: icon.map(String::from),
    }
}

fn rule(name: &str, pattern: &str, files: &[&str], registry: &[&str]) -> AppRule {
    AppRule {
        name: name.into(),
        category: "Test".into(),
        display_match: vec![pattern.into()],
        always: false,
        winget_id: None,
        files: files.iter().map(|s| s.to_string()).collect(),
        exclude: vec![],
        registry: registry.iter().map(|s| s.to_string()).collect(),
        sensitive: false,
        stop_processes: vec![],
        notes: vec![],
        license: None,
        post: vec!["Đăng nhập lại.".into()],
        source: "tos".into(),
    }
}

// ---------------------------------------------------------------------------------------------
// Bản giả

fn rel_under(prefix: &str, rel: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let p: Vec<String> = prefix.split('\\').map(str::to_lowercase).collect();
    let r: Vec<String> = rel.split('\\').map(str::to_lowercase).collect();
    r.len() >= p.len() && r[..p.len()] == p[..]
}

fn under(path: &LogicalPath, dir: &LogicalPath) -> bool {
    path.root == dir.root && rel_under(&dir.rel, &path.rel)
}

fn same(a: &LogicalPath, b: &LogicalPath) -> bool {
    under(a, b) && under(b, a)
}

/// Đường dẫn thật giả định → `LogicalPath` (chỉ vài gốc của bản giả).
fn to_lp(raw: &str) -> Option<LogicalPath> {
    let roots = [
        (r"c:\program files (x86)", PathRoot::ProgramFilesX86),
        (r"c:\program files", PathRoot::ProgramFiles),
        (r"c:\users\an", PathRoot::Profile(sid())),
        (r"d:", PathRoot::Drive('D')),
    ];
    let trimmed = raw.trim_end_matches('\\');
    let lower = trimmed.to_lowercase();
    for (p, root) in roots {
        if lower == p {
            return LogicalPath::new(root, "").ok();
        }
        if lower.starts_with(p) && lower[p.len()..].starts_with('\\') {
            return LogicalPath::new(root, &trimmed[p.len() + 1..]).ok();
        }
    }
    None
}

#[derive(Default)]
struct Fake {
    trees: Vec<(LogicalPath, Result<WalkedTree, WalkError>)>,
    targets: Vec<(LogicalPath, Result<Vec<ItemKind>, String>)>,
    /// Khóa đích (chữ thường) → các khóa (kể cả khóa con) `reg_tree` trả.
    regs: Vec<(String, Result<Vec<String>, String>)>,
    components: Vec<(Collected, Vec<LogicalPath>)>,
    drivers: Vec<(LogicalPath, Result<DriverScan, String>)>,
    pe: Vec<(LogicalPath, Arch)>,
    runtimes: Vec<(LogicalPath, RuntimeNeeds)>,
    walked: RefCell<Vec<LogicalPath>>,
}

impl Fake {
    fn tree(mut self, d: LogicalPath, items: Vec<ItemKind>) -> Self {
        self.trees.push((
            d,
            Ok(WalkedTree {
                items,
                ..Default::default()
            }),
        ));
        self
    }

    fn walk(mut self, d: LogicalPath, r: Result<WalkedTree, WalkError>) -> Self {
        self.trees.push((d, r));
        self
    }

    fn target(mut self, p: LogicalPath, items: Vec<ItemKind>) -> Self {
        self.targets.push((p, Ok(items)));
        self
    }

    fn component(mut self, c: Collected, targets: &[LogicalPath]) -> Self {
        self.components.push((c, targets.to_vec()));
        self
    }

    fn driver(mut self, d: LogicalPath, r: Result<DriverScan, String>) -> Self {
        self.drivers.push((d, r));
        self
    }

    fn walked(&self) -> Vec<LogicalPath> {
        self.walked.borrow().clone()
    }
}

impl TierBSource for Fake {
    fn components_in(&self, install_dirs: &[LogicalPath]) -> Result<Vec<FoundComponent>, String> {
        let mut out = Vec::new();
        for (item, targets) in &self.components {
            for d in install_dirs {
                if targets.iter().any(|t| under(t, d)) {
                    out.push(FoundComponent {
                        item: item.clone(),
                        install_dir: d.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    fn drivers_in(&self, install_dir: &LogicalPath) -> Result<DriverScan, String> {
        self.drivers
            .iter()
            .find(|(d, _)| same(d, install_dir))
            .map(|(_, r)| r.clone())
            .unwrap_or_else(|| Ok(DriverScan::default()))
    }

    fn pe_arch(&self, f: &LogicalPath) -> Option<Arch> {
        self.pe.iter().find(|(p, _)| same(p, f)).map(|(_, a)| *a)
    }

    fn resolve_under(&self, raw: &str, install_dir: &LogicalPath) -> Option<LogicalPath> {
        to_lp(raw).filter(|p| under(p, install_dir))
    }

    fn is_under(&self, path: &LogicalPath, dir: &LogicalPath) -> bool {
        under(path, dir)
    }
}

impl BuildSource for Fake {
    fn to_logical(&self, install_location: &str, _scope: &Scope) -> Option<LogicalPath> {
        to_lp(install_location)
    }

    fn walk_install(&self, d: &LogicalPath, max_items: usize) -> Result<WalkedTree, WalkError> {
        assert_eq!(max_items, MAX_INSTALL_ITEMS);
        self.walked.borrow_mut().push(d.clone());
        self.trees
            .iter()
            .find(|(t, _)| same(t, d))
            .map(|(_, r)| r.clone())
            .unwrap_or_else(|| {
                Ok(WalkedTree {
                    items: vec![dir(d.clone())],
                    ..Default::default()
                })
            })
    }

    fn walk_target(
        &self,
        t: &FileTarget,
        excludes: &[LogicalPath],
    ) -> Result<Vec<ItemKind>, String> {
        let items = match self.targets.iter().find(|(p, _)| same(p, &t.path)) {
            Some((_, r)) => r.clone()?,
            None if t.is_dir => vec![dir(t.path.clone())],
            None => vec![file(t.path.clone())],
        };
        Ok(items
            .into_iter()
            .filter(|k| {
                let p = match k {
                    ItemKind::File(f) => &f.path,
                    ItemKind::Directory(d) => &d.path,
                    _ => return true,
                };
                !excludes.iter().any(|x| under(p, x))
            })
            .collect())
    }

    fn reg_tree(&self, t: &RegTarget) -> Result<Vec<ItemKind>, String> {
        let keys = match self
            .regs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&t.key))
        {
            Some((_, r)) => r.clone()?,
            None => vec![t.key.clone()],
        };
        Ok(keys
            .into_iter()
            .map(|key| {
                ItemKind::RegistryKey(RegistryItem {
                    hive: t.hive.clone(),
                    key,
                    view: t.view,
                    sddl: None,
                    values: vec![],
                })
            })
            .collect())
    }

    fn runtimes(&self, d: &LogicalPath) -> RuntimeNeeds {
        self.runtimes
            .iter()
            .find(|(p, _)| same(p, d))
            .map(|(_, r)| r.clone())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------------
// Chạy

#[derive(Default)]
struct Case {
    apps: Vec<ScannedApp>,
    rules: Vec<AppRule>,
    exported: BTreeSet<String>,
    listing: Listing,
    /// Mục đã có (thư mục dữ liệu), mã 0..n.
    existing: Vec<ItemKind>,
    outlook: Vec<ItemId>,
    /// User thêm ngoài `user()`.
    extra_users: Vec<UserProfile>,
}

struct Out {
    built: AppsBuilt,
    manifest: Manifest,
    first: u64,
}

impl Out {
    fn app(&self, name: &str) -> &AppRecord {
        self.built
            .records
            .iter()
            .find(|a| a.name == name)
            .unwrap_or_else(|| panic!("không có app {name}"))
    }

    fn item(&self, id: ItemId) -> &Item {
        self.manifest.items.iter().find(|i| i.id == id).unwrap()
    }

    fn id_of(&self, p: &LogicalPath) -> Option<ItemId> {
        self.manifest.items.iter().find_map(|i| match &i.kind {
            ItemKind::File(f) if f.path == *p => Some(i.id),
            ItemKind::Directory(d) if d.path == *p => Some(i.id),
            _ => None,
        })
    }

    fn settings(&self, a: &AppRecord) -> Vec<(SettingKind, String)> {
        a.components
            .iter()
            .filter_map(|id| match &self.item(*id).kind {
                ItemKind::Setting(s) => Some((s.kind, s.name.clone())),
                _ => None,
            })
            .collect()
    }

    /// Đường dẫn `File`/`Directory` trong `components` của app.
    fn paths(&self, a: &AppRecord) -> Vec<LogicalPath> {
        a.components
            .iter()
            .filter_map(|id| match &self.item(*id).kind {
                ItemKind::File(f) => Some(f.path.clone()),
                ItemKind::Directory(d) => Some(d.path.clone()),
                _ => None,
            })
            .collect()
    }
}

fn machine() -> MachineInfo {
    MachineInfo {
        hostname: "MAY".into(),
        os_product: "Windows 11 Pro".into(),
        os_build: 26100,
        os_display_version: "24H2".into(),
        arch: tos_model::Arch::X64,
        locale: "vi-VN".into(),
    }
}

fn run(case: &Case, fake: &Fake) -> Out {
    let mut users = vec![user()];
    users.extend(case.extra_users.iter().cloned());
    let scan = ScanResult {
        apps: case.apps.clone(),
        winget_installed: case.exported.clone(),
        warnings: vec![],
    };
    let rules = RuleSet::from(case.rules.clone());
    let map = WingetMap::default();
    let existing_items: Vec<Item> = case
        .existing
        .iter()
        .enumerate()
        .map(|(n, kind)| Item {
            id: ItemId(n as u64),
            group: "Tài liệu".into(),
            context: RunContext::Admin,
            owner: Some(sid()),
            kind: kind.clone(),
        })
        .collect();
    let existing: Vec<ExistingItem> = existing_items
        .iter()
        .map(|i| match &i.kind {
            ItemKind::File(f) => ExistingItem {
                id: i.id,
                path: f.path.clone(),
                is_dir: false,
            },
            ItemKind::Directory(d) => ExistingItem {
                id: i.id,
                path: d.path.clone(),
                is_dir: true,
            },
            _ => panic!("mục đã có chỉ là File/Directory"),
        })
        .collect();
    let first = existing.len() as u64 + 10;
    let input = AppsInput {
        scan: &scan,
        rules: &rules,
        winget_map: &map,
        users: &users,
        known: None,
        listing: &case.listing,
        target_arch: None,
        first_item_id: first,
        existing: &existing,
        outlook_items: &case.outlook,
    };
    let built = build_apps(&input, fake);
    // Mã mục mới tuần tự từ `first_item_id`.
    for (n, item) in built.items.iter().enumerate() {
        assert_eq!(item.id, ItemId(first + n as u64));
    }
    let mut items = existing_items;
    items.extend(built.items.iter().cloned());
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        package_id: "0123456789abcdef".into(),
        created_unix: 0,
        source: machine(),
        users,
        items,
        apps: built.records.clone(),
        base: None,
        presync: false,
    };
    if let Err(e) = manifest.check_apps() {
        panic!("check_apps: {e}");
    }
    let ids: BTreeSet<ItemId> = manifest.items.iter().map(|i| i.id).collect();
    for a in &manifest.apps {
        // Cổng máy đích (C3): app `CopyWhole` có `install_tree` **bằng** số mục của cây trong gói (đếm lỏng).
        if a.strategy == AppStrategy::CopyWhole
            && let Some(d) = &a.install_dir
        {
            let (mut files, mut dirs) = (0u32, 0u32);
            for i in &manifest.items {
                match &i.kind {
                    ItemKind::File(f) if tos_model::name::path_under_loose(&f.path, d) => {
                        files += 1
                    }
                    ItemKind::Directory(x) if tos_model::name::path_under_loose(&x.path, d) => {
                        dirs += 1
                    }
                    _ => {}
                }
            }
            assert_eq!(
                (a.install_tree.files, a.install_tree.dirs),
                (files, dirs),
                "{}: install_tree khác số mục của cây",
                a.name
            );
        }
        assert!(a.components.iter().all(|id| ids.contains(id)), "{}", a.name);
        assert!(a.notes.len() <= MAX_APP_NOTES);
        assert!(
            a.notes
                .iter()
                .all(|n| n.chars().count() <= MAX_APP_NOTE_CHARS)
        );
    }
    Out {
        built,
        manifest,
        first,
    }
}

// ---------------------------------------------------------------------------------------------
// Tổ hợp

#[test]
fn every_combination_passes_check_apps() {
    let mut alpha = rule(
        "Alpha",
        "Alpha*",
        &[r"%APPDATA%\Alpha\"],
        &[r"HKCU\Software\Alpha"],
    );
    alpha.winget_id = Some("Alpha.Alpha".into());
    let mut beta = rule("Beta", "Beta*", &[r"%PROGRAMDATA%\Beta\"], &[]);
    beta.notes = vec!["Ghi chú của Beta.".into()];
    let case = Case {
        apps: vec![
            app("Alpha Reinstall", Some(r"C:\Program Files\Alpha"), None),
            app(
                "Beta Copy",
                Some(r"C:\Program Files\Beta"),
                Some(r#""C:\Program Files\Beta\beta.exe",0"#),
            ),
            {
                let mut a = app("Gamma Tool", Some(r"C:\Program Files\Gamma"), None);
                a.publisher = Some("Gamma Soft".into());
                a
            },
            app("Delta Driver", Some(r"C:\Program Files\Delta"), None),
            app("Epsilon NoDir", None, None),
            app("Zeta Root", Some(r"C:\Program Files"), None),
            app("Eta Huge", Some(r"C:\Program Files\Eta"), None),
            {
                let mut a = app(
                    "Theta Store",
                    Some(r"C:\Program Files\WindowsApps\Theta"),
                    None,
                );
                a.sources = vec![AppSource::Appx];
                a.arch = None;
                a
            },
        ],
        rules: vec![
            alpha,
            beta,
            rule("Delta", "Delta*", &[], &[]),
            rule("Epsilon", "Epsilon*", &[], &[]),
            rule("Zeta", "Zeta*", &[], &[]),
            rule("Eta", "Eta*", &[], &[]),
        ],
        exported: ["Alpha.Alpha".to_string()].into(),
        listing: Listing {
            roaming: vec![Entry::new("Gamma Tool", &[])],
            ..Default::default()
        },
        ..Default::default()
    };
    let mut fake = Fake::default()
        .tree(
            pf("Beta"),
            vec![
                dir(pf("Beta")),
                file(pf(r"Beta\beta.exe")),
                file(pf(r"Beta\unins000.exe")),
                dir(pf(r"Beta\bin")),
                file(pf(r"Beta\bin\x.dll")),
            ],
        )
        .tree(
            pf("Gamma"),
            vec![dir(pf("Gamma")), file(pf(r"Gamma\gamma.exe"))],
        )
        .walk(
            pf("Eta"),
            Ok(WalkedTree {
                items: vec![dir(pf("Eta"))],
                over_limit: true,
                skipped: 0,
            }),
        )
        .driver(
            pf("Delta"),
            Ok(DriverScan {
                drivers: vec![],
                has_sys_file: true,
            }),
        )
        .component(
            setting(SettingKind::Service, "BetaSvc", None),
            &[pf(r"Beta\beta.exe")],
        );
    fake.pe.push((pf(r"Beta\beta.exe"), Arch::Arm64));
    fake.runtimes.push((
        pf("Beta"),
        RuntimeNeeds {
            winget_ids: vec!["Microsoft.VCRedist.2015+.x64".into(), "bad id".into()],
            notes: vec![],
        },
    ));
    let out = run(&case, &fake);
    assert_eq!(out.built.records.len(), 8);
    // Chỉ app sơ bộ `CopyWhole` có thư mục cài ánh xạ được mới bị duyệt cây.
    assert_eq!(fake.walked(), vec![pf("Beta"), pf("Gamma"), pf("Eta")]);

    let a = out.app("Alpha Reinstall");
    assert_eq!((a.tier, a.strategy), (Tier::Green, AppStrategy::Reinstall));
    assert_eq!(a.winget_id.as_deref(), Some("Alpha.Alpha"));
    assert_eq!(a.winget_match.unwrap().how, WingetHow::Catalog);
    assert_eq!(a.rule.as_deref(), Some("Alpha"));
    assert_eq!(a.scope, Some(InstallScope::Machine));
    assert_eq!(a.install_dir, Some(pf("Alpha")));
    assert_eq!(a.main_exe, None);
    assert_eq!(a.install_tree, InstallTree::default());
    assert!(a.guessed.is_empty() && a.sensitive.is_empty());
    assert_eq!(a.components.len(), 2);
    assert!(out.paths(a).contains(&prof(r"AppData\Roaming\Alpha")));

    let b = out.app("Beta Copy");
    assert_eq!((b.tier, b.strategy), (Tier::Green, AppStrategy::CopyWhole));
    assert_eq!(b.winget_id, None);
    assert!(b.blocks.is_empty());
    assert_eq!(b.main_exe, Some(pf(r"Beta\beta.exe")));
    assert_eq!(b.arch, Some(Arch::Arm64));
    assert_eq!(b.install_tree, InstallTree { files: 3, dirs: 2 });
    assert_eq!(b.runtimes, ["Microsoft.VCRedist.2015+.x64"]);
    assert_eq!(
        out.settings(b),
        [(SettingKind::Service, "BetaSvc".to_string())]
    );
    assert!(b.notes.contains(&"Ghi chú của Beta.".to_string()));
    for p in [pf("Beta"), pf(r"Beta\beta.exe"), pf(r"Beta\bin\x.dll")] {
        assert!(out.paths(b).contains(&p), "{p:?}");
    }

    let g = out.app("Gamma Tool");
    assert_eq!((g.tier, g.strategy), (Tier::Yellow, AppStrategy::CopyWhole));
    assert_eq!(g.rule, None);
    assert!(!g.guessed.is_empty());
    assert!(g.guessed.iter().all(|id| g.components.contains(id)));
    assert_eq!(g.main_exe, Some(pf(r"Gamma\gamma.exe")));

    let d = out.app("Delta Driver");
    assert_eq!((d.tier, d.strategy), (Tier::Red, AppStrategy::ManualOnly));
    assert_eq!(d.blocks, [AppBlock::Driver]);
    assert_eq!(d.main_exe, None);

    let e = out.app("Epsilon NoDir");
    assert_eq!(e.strategy, AppStrategy::ManualOnly);
    assert_eq!(e.tier, Tier::Green);
    assert!(e.blocks.is_empty());
    assert_eq!(
        e.reasons.last().map(String::as_str),
        Some(REASON_NO_INSTALL_DIR)
    );
    assert!(e.notes.contains(&NOTE_NO_INSTALL_DIR.to_string()));
    assert_eq!(e.install_dir, None);

    let z = out.app("Zeta Root");
    assert_eq!(z.strategy, AppStrategy::ManualOnly);
    assert_eq!(z.blocks, [AppBlock::InstallDirUnmapped]);
    // `install_tree` của app ở gốc đếm mọi mục dưới gốc trong manifest (`check_apps`).
    assert_eq!(z.install_tree, InstallTree { files: 4, dirs: 3 });

    let h = out.app("Eta Huge");
    assert_eq!(h.strategy, AppStrategy::ManualOnly);
    assert!(h.blocks.is_empty());
    assert_eq!(
        h.reasons.last().map(String::as_str),
        Some(REASON_TREE_TOO_LARGE)
    );
    assert_eq!(h.install_tree, InstallTree::default());
    assert_eq!(out.id_of(&pf("Eta")), None);

    let t = out.app("Theta Store");
    assert_eq!(t.strategy, AppStrategy::ManualOnly);
    assert_eq!(t.blocks, [AppBlock::Packaged]);

    // Không app nào chép nguyên khối mà không có cây.
    for a in &out.built.records {
        if a.strategy == AppStrategy::CopyWhole {
            assert!(
                a.install_tree.files > 0 && a.install_tree.dirs > 0,
                "{}",
                a.name
            );
        } else {
            assert_eq!(a.main_exe, None, "{}", a.name);
            assert!(out.settings(a).is_empty(), "{}", a.name);
        }
    }
}

#[test]
fn guessed_and_sensitive_are_subsets() {
    let mut keys = rule(
        "Keys",
        "Keys*",
        &[r"%USERPROFILE%\.keys\"],
        &[r"HKCU\Software\Keys"],
    );
    keys.sensitive = true;
    let case = Case {
        apps: vec![app("Keys Vault", None, None), {
            let mut a = app("Foo Tool", None, None);
            a.publisher = Some("Bar Labs".into());
            a
        }],
        rules: vec![keys],
        listing: Listing {
            roaming: vec![Entry::new("Foo Tool", &[])],
            hkcu_software: vec![Entry::new("Bar Labs", &["Foo Tool"])],
            ..Default::default()
        },
        ..Default::default()
    };
    let fake = Fake::default().target(
        prof(".keys"),
        vec![dir(prof(".keys")), file(prof(r".keys\id"))],
    );
    let out = run(&case, &fake);
    let k = out.app("Keys Vault");
    assert_eq!(k.components.len(), 3);
    assert_eq!(k.sensitive, k.components);
    assert!(k.guessed.is_empty());
    let f = out.app("Foo Tool");
    assert_eq!(f.rule, None);
    assert_eq!(f.guessed, f.components);
    assert_eq!(f.components.len(), 2, "thư mục Roaming và khóa HKCU đoán");
    assert!(f.sensitive.is_empty());
}

#[test]
fn shared_component_of_unnested_dirs_belongs_to_nobody() {
    let case = Case {
        apps: vec![
            app("Acme", Some(r"C:\Program Files\Acme"), None),
            app("Beta", Some(r"C:\Program Files\Beta"), None),
        ],
        rules: vec![
            rule("Acme", "Acme", &[], &[]),
            rule("Beta", "Beta", &[], &[]),
        ],
        ..Default::default()
    };
    let fake = Fake::default()
        .component(
            setting(SettingKind::Service, "Shared", None),
            &[pf(r"Acme\a.exe"), pf(r"Beta\b.dll")],
        )
        .component(
            setting(SettingKind::Shortcut, "Acme.lnk", None),
            &[pf(r"Acme\a.exe")],
        );
    let out = run(&case, &fake);
    for name in ["Acme", "Beta"] {
        let a = out.app(name);
        assert_eq!(a.strategy, AppStrategy::CopyWhole);
        assert!(
            a.notes.contains(&NOTE_SHARED_COMPONENT.to_string()),
            "{name}"
        );
        assert!(
            !out.settings(a).iter().any(|(_, n)| n == "Shared"),
            "{name}"
        );
    }
    assert_eq!(
        out.settings(out.app("Acme")),
        [(SettingKind::Shortcut, "Acme.lnk".to_string())]
    );
    assert!(!out.manifest.items.iter().any(|i| matches!(
        &i.kind,
        ItemKind::Setting(s) if s.name == "Shared"
    )));
}

#[test]
fn blocked_app_has_no_main_exe_nor_tree() {
    let case = Case {
        apps: vec![app(
            "Acme",
            Some(r"C:\Program Files\Acme"),
            Some(r"C:\Program Files\Acme\acme.exe"),
        )],
        rules: vec![rule("Acme", "Acme", &[], &[])],
        ..Default::default()
    };
    let fake = Fake::default()
        .tree(
            pf("Acme"),
            vec![dir(pf("Acme")), file(pf(r"Acme\acme.exe"))],
        )
        .driver(
            pf("Acme"),
            Ok(DriverScan {
                drivers: vec!["acmedrv".into()],
                has_sys_file: false,
            }),
        )
        .component(
            setting(SettingKind::Service, "AcmeSvc", None),
            &[pf(r"Acme\acme.exe")],
        );
    let out = run(&case, &fake);
    let a = out.app("Acme");
    assert_eq!((a.tier, a.strategy), (Tier::Red, AppStrategy::ManualOnly));
    assert_eq!(a.main_exe, None);
    assert_eq!(a.install_tree, InstallTree::default());
    assert!(a.components.is_empty());
    assert!(fake.walked().is_empty());
    assert!(out.built.items.is_empty());
}

/// `.sys` chỉ thấy khi duyệt cây (`assemble`) → phân loại lại thành Đỏ, bỏ cây và thành phần tầng B.
#[test]
fn sys_file_in_tree_reclassifies_to_red() {
    let case = Case {
        apps: vec![app(
            "Acme",
            Some(r"C:\Program Files\Acme"),
            Some(r"C:\Program Files\Acme\acme.exe"),
        )],
        rules: vec![rule("Acme", "Acme", &[], &[])],
        ..Default::default()
    };
    let fake = Fake::default()
        .tree(
            pf("Acme"),
            vec![
                dir(pf("Acme")),
                file(pf(r"Acme\acme.exe")),
                file(pf(r"Acme\drv\acme.sys")),
            ],
        )
        .component(
            setting(SettingKind::Service, "AcmeSvc", None),
            &[pf(r"Acme\acme.exe")],
        );
    let out = run(&case, &fake);
    let a = out.app("Acme");
    assert_eq!((a.tier, a.strategy), (Tier::Red, AppStrategy::ManualOnly));
    assert_eq!(a.blocks, [AppBlock::Driver]);
    assert_eq!(a.main_exe, None);
    assert!(a.components.is_empty());
    assert!(out.built.items.is_empty());
    assert_eq!(fake.walked(), vec![pf("Acme")]);
}

#[test]
fn existing_items_are_reused() {
    let case = Case {
        apps: vec![app("Acme", None, None)],
        rules: vec![rule("Acme", "Acme", &[r"%APPDATA%\Acme\"], &[])],
        existing: vec![
            dir(prof(r"AppData\Roaming\Acme")),
            file(prof(r"AppData\Roaming\ACME\settings.json")),
        ],
        ..Default::default()
    };
    let fake = Fake::default().target(
        prof(r"AppData\Roaming\Acme"),
        vec![
            dir(prof(r"AppData\Roaming\Acme")),
            file(prof(r"AppData\Roaming\Acme\settings.json")),
            file(prof(r"AppData\Roaming\Acme\new.json")),
        ],
    );
    let out = run(&case, &fake);
    let a = out.app("Acme");
    assert_eq!(a.components.len(), 3);
    assert!(a.components.contains(&ItemId(0)));
    assert!(a.components.contains(&ItemId(1)));
    assert!(a.components.contains(&ItemId(out.first)));
    assert_eq!(out.built.items.len(), 1);
    let new = &out.built.items[0];
    assert_eq!(new.group, "Acme");
    assert_eq!(
        (new.context, new.owner.clone()),
        (RunContext::Admin, Some(sid()))
    );
}

#[test]
fn class_service_task_cache_keys_never_become_registry_items() {
    for (k, bad) in [
        (r"Software\Classes\AcmeFile", true),
        (r"SOFTWARE\WOW6432Node\Classes\CLSID\{1}", true),
        (r"SYSTEM\CurrentControlSet\Services\Acme", true),
        (r"SYSTEM\ControlSet001\Services\Acme\Parameters", true),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Acme",
            true,
        ),
        (r"Software\Acme", false),
        (r"Software\ClassesX", false),
        (r"SOFTWARE\Acme\Classes", false),
    ] {
        assert_eq!(forbidden_app_key(k), bad, "{k}");
    }

    let case = Case {
        apps: vec![app("Acme", None, None)],
        rules: vec![rule(
            "Acme",
            "Acme",
            &[],
            &[
                r"HKCU\Software\Acme",
                r"HKCU\Software\Classes\AcmeFile",
                r"HKLM\SYSTEM\CurrentControlSet\Services\Acme",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Acme",
                r"HKLM\SOFTWARE",
            ],
        )],
        ..Default::default()
    };
    let mut fake = Fake::default();
    fake.regs.push((
        "SOFTWARE".into(),
        Ok(vec![
            r"SOFTWARE".into(),
            r"SOFTWARE\Acme".into(),
            r"SOFTWARE\Classes\.acme".into(),
            r"SOFTWARE\WOW6432Node\Classes\CLSID".into(),
        ]),
    ));
    let out = run(&case, &fake);
    let keys: Vec<(RegHive, String, RunContext, Option<Sid>)> = out
        .built
        .items
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::RegistryKey(r) => {
                Some((r.hive.clone(), r.key.clone(), i.context, i.owner.clone()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        keys,
        [
            (
                RegHive::User(sid()),
                r"Software\Acme".to_string(),
                RunContext::User,
                Some(sid())
            ),
            (
                RegHive::LocalMachine,
                "SOFTWARE".to_string(),
                RunContext::Admin,
                None
            ),
            (
                RegHive::LocalMachine,
                r"SOFTWARE\Acme".to_string(),
                RunContext::Admin,
                None
            ),
        ]
    );
    assert_eq!(out.app("Acme").components.len(), 3);
    assert_eq!(out.built.warnings, [WARN_FORBIDDEN_KEY]);
}

#[test]
fn outlook_app_gets_outlook_items() {
    let mut outlook = rule(
        "Microsoft Outlook",
        "*Outlook*",
        &[r"%APPDATA%\Microsoft\Signatures\"],
        &[],
    );
    outlook.stop_processes = vec!["outlook.exe".into()];
    let case = Case {
        apps: vec![
            app("Microsoft Outlook 2016", None, None),
            app("Outlook Helper", None, None),
        ],
        rules: vec![outlook],
        existing: vec![
            file(prof(r"Documents\Outlook Files\a.pst")),
            file(prof(r"AppData\Local\Microsoft\Outlook\b.pst")),
        ],
        outlook: vec![ItemId(0), ItemId(1)],
        ..Default::default()
    };
    let out = run(&case, &Fake::default());
    let o = out.app("Microsoft Outlook 2016");
    assert_eq!(o.rule.as_deref(), Some("Microsoft Outlook"));
    assert!(o.components.contains(&ItemId(0)) && o.components.contains(&ItemId(1)));
    assert!(o.guessed.is_empty() && o.sensitive.is_empty());
    // Mục Outlook chỉ gắn vào app Outlook đầu tiên.
    let h = out.app("Outlook Helper");
    assert!(!h.components.contains(&ItemId(0)));
}

#[test]
fn notes_are_capped_in_count_and_length() {
    let mut r = rule("Acme", "Acme", &[], &[]);
    r.license = Some("Bản quyền gắn tài khoản.".into());
    r.notes = (1..=4).map(|n| format!("Ghi chú {n}.")).collect();
    r.post = (1..=8).map(|n| format!("Việc sau {n}.")).collect();
    let case = Case {
        apps: vec![app("Acme", Some(r"C:\Program Files\Acme"), None)],
        rules: vec![r],
        ..Default::default()
    };
    let mut fake = Fake::default().tree(pf("Acme"), vec![dir(pf("Acme")), file(pf(r"Acme\a.exe"))]);
    fake.runtimes.push((
        pf("Acme"),
        RuntimeNeeds {
            winget_ids: vec![],
            notes: vec!["Rất dài ".repeat(100)],
        },
    ));
    let out = run(&case, &fake);
    let a = out.app("Acme");
    assert_eq!(a.strategy, AppStrategy::CopyWhole);
    assert_eq!(a.notes.len(), MAX_APP_NOTES);
    assert_eq!(a.notes[0], "Bản quyền gắn tài khoản.");
    let long = a.notes.iter().find(|n| n.starts_with("Rất dài")).unwrap();
    assert_eq!(long.chars().count(), MAX_APP_NOTE_CHARS);
    assert!(long.ends_with('…'));
}

#[test]
fn warnings_and_fixed_texts_carry_no_names_or_paths() {
    let mut r = rule(
        "Lambda",
        "Lambda*",
        &[r"%APPDATA%\SECRETDIR\"],
        &[r"HKCU\Software\Classes\SECRETKEY"],
    );
    r.winget_id = Some("Secret.Name".into());
    r.post = vec![];
    r.files.push(r"%PROGRAMDATA%\SECRETDATA\".into());
    let case = Case {
        apps: vec![
            {
                let mut a = app(
                    "Lambda SECRETNAME",
                    Some(r"C:\Program Files\SECRETDIR"),
                    None,
                );
                a.publisher = Some("SECRETPUB".into());
                a
            },
            {
                let mut a = app("Other SECRETNAME", Some(r"C:\Users\x\SECRETDIR"), None);
                a.scope = Scope::User(Sid("S-1-5-21-9-9-9-1009".into()));
                a
            },
        ],
        rules: vec![r],
        ..Default::default()
    };
    let mut fake = Fake::default().driver(pf("SECRETDIR"), Err("denied SECRETDIR".into()));
    fake.targets.push((
        LogicalPath::new(PathRoot::ProgramData, "SECRETDATA").unwrap(),
        Err("SECRETDATA".into()),
    ));
    let out = run(&case, &fake);
    assert_eq!(out.built.records.len(), 1);
    let a = out.app("Lambda SECRETNAME");
    assert_eq!(a.tier, Tier::Red);
    assert!(a.notes.contains(&NOTE_DRIVERS_UNREADABLE.to_string()));
    assert!(a.notes.contains(&NOTE_SETTINGS_UNREADABLE.to_string()));
    assert_eq!(out.built.warnings, [WARN_OTHER_USER, WARN_FORBIDDEN_KEY]);
    let texts = out.built.warnings.iter().chain(&a.notes).chain(&a.reasons);
    for t in texts {
        for bad in ["SECRET", "Secret.Name", "Lambda", r"C:\", "S-1-5"] {
            assert!(!t.contains(bad), "{t}");
        }
    }
}

/// `build.rs` không ghi log: tên app, hãng, mã winget, đường dẫn không thể lọt vào log (ADR 0008, C4).
#[test]
fn build_module_does_not_log() {
    let code = include_str!("../src/build.rs");
    for bad in ["tracing", "println!", "eprintln!", "log::", "dbg!"] {
        assert!(!code.contains(bad), "{bad}");
    }
}

#[test]
fn rule_that_fails_to_resolve_gives_a_note() {
    // Biến lạ: `validate` của quy tắc lỗi khi giải.
    let bad = rule("Acme", "Acme", &[r"%WINDIR%\Acme\"], &[]);
    let case = Case {
        apps: vec![app("Acme", None, None)],
        rules: vec![bad],
        ..Default::default()
    };
    let out = run(&case, &Fake::default());
    let a = out.app("Acme");
    assert!(a.notes.contains(&NOTE_RULE_UNRESOLVED.to_string()));
    assert!(a.components.is_empty());
    assert_eq!(a.rule.as_deref(), Some("Acme"));
}

// ---------------------------------------------------------------------------------------------
// C9

#[test]
fn confident_winget_with_driver_is_red_not_reinstall() {
    let mut r = rule("Acme", "Acme", &[], &[]);
    r.winget_id = Some("Acme.Acme".into());
    let case = Case {
        apps: vec![
            app("Acme", Some(r"C:\Program Files\Acme"), None),
            app("Acme2", Some(r"C:\Program Files\Acme2"), None),
        ],
        rules: vec![r.clone(), {
            let mut r2 = r;
            r2.name = "Acme2".into();
            r2.display_match = vec!["Acme2".into()];
            r2
        }],
        exported: ["Acme.Acme".to_string()].into(),
        ..Default::default()
    };
    let fake = Fake::default()
        .driver(
            pf("Acme"),
            Ok(DriverScan {
                drivers: vec![],
                has_sys_file: true,
            }),
        )
        .driver(pf("Acme2"), Err("lỗi".into()));
    let out = run(&case, &fake);
    for name in ["Acme", "Acme2"] {
        let a = out.app(name);
        assert_eq!(
            (a.tier, a.strategy),
            (Tier::Red, AppStrategy::ManualOnly),
            "{name}"
        );
        assert_eq!(a.blocks, [AppBlock::Driver]);
        assert!(a.winget_match.is_some());
    }
    assert!(
        out.app("Acme2")
            .notes
            .contains(&NOTE_DRIVERS_UNREADABLE.to_string())
    );
    assert!(fake.walked().is_empty());
}

#[test]
fn blocked_app_inside_documents_passes_check_apps() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        existing: vec![
            dir(prof("Documents")),
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\tool.exe")),
            file(prof(r"Documents\Tool\drv.sys")),
            file(prof(r"Documents\report.docx")),
        ],
        ..Default::default()
    };
    let fake = Fake::default().driver(
        prof(r"Documents\Tool"),
        Ok(DriverScan {
            drivers: vec![],
            has_sys_file: true,
        }),
    );
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!((t.tier, t.strategy), (Tier::Red, AppStrategy::ManualOnly));
    assert_eq!(t.scope, Some(InstallScope::User(sid())));
    assert_eq!(t.install_tree, InstallTree { files: 2, dirs: 1 });
    assert!(t.components.is_empty());
}

#[test]
fn copy_whole_app_inside_documents_owns_existing_items_once() {
    let mut a = app(
        "Tool",
        Some(r"C:\Users\an\Documents\Tool"),
        Some(r"C:\Users\an\Documents\Tool\tool.exe"),
    );
    a.scope = Scope::User(sid());
    // App thứ hai có quy tắc `sensitive` cùng thu `tool.exe` (mục đã có): mục chỉ thuộc app chép nguyên khối, và vẫn
    // mang cờ nhạy cảm.
    let mut vault = rule(
        "Vault",
        "Vault",
        &[r"%USERPROFILE%\Documents\Tool\tool.exe"],
        &[],
    );
    vault.sensitive = true;
    let case = Case {
        apps: vec![a, app("Vault", None, None)],
        rules: vec![
            rule("Tool", "Tool", &[r"%USERPROFILE%\Documents\Tool\"], &[]),
            vault,
        ],
        existing: vec![
            dir(prof("Documents")),
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\tool.exe")),
            file(prof(r"Documents\report.docx")),
        ],
        ..Default::default()
    };
    let fake = Fake::default().tree(
        prof(r"Documents\Tool"),
        vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\tool.exe")),
            file(prof(r"Documents\Tool\lib.dll")),
        ],
    );
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!(t.strategy, AppStrategy::CopyWhole);
    assert_eq!(t.main_exe, Some(prof(r"Documents\Tool\tool.exe")));
    assert_eq!(t.install_tree, InstallTree { files: 2, dirs: 1 });
    // Không nhân đôi: chỉ `lib.dll` là mục mới.
    assert_eq!(out.built.items.len(), 1);
    assert!(t.components.contains(&ItemId(1)) && t.components.contains(&ItemId(2)));
    assert!(!t.components.contains(&ItemId(3)));
    // Thu hồi khỏi app kia, cờ nhạy cảm đi theo mục sang chủ cuối.
    let v = out.app("Vault");
    assert!(!v.components.contains(&ItemId(2)));
    assert!(v.sensitive.is_empty());
    assert_eq!(t.sensitive, [ItemId(2)]);
    assert!(t.guessed.is_empty());
    let new = &out.built.items[0];
    assert_eq!(
        (new.context, new.owner.clone()),
        (RunContext::Admin, Some(sid()))
    );
}

#[test]
fn same_install_dir_keeps_the_first_app_only() {
    let case = Case {
        apps: vec![
            app("Acme", Some(r"C:\Program Files\Acme"), None),
            app("Acme Extra", Some(r"C:\Program Files\ACME\"), None),
        ],
        rules: vec![
            rule("Acme", "Acme", &[], &[]),
            rule("Acme Extra", "Acme Extra", &[], &[]),
        ],
        ..Default::default()
    };
    let fake = Fake::default()
        .tree(
            pf("Acme"),
            vec![dir(pf("Acme")), file(pf(r"Acme\acme.exe"))],
        )
        .component(
            setting(SettingKind::Service, "AcmeSvc", None),
            &[pf(r"Acme\acme.exe")],
        );
    let out = run(&case, &fake);
    let first = out.app("Acme");
    assert_eq!(first.strategy, AppStrategy::CopyWhole);
    assert_eq!(out.settings(first).len(), 1);
    let second = out.app("Acme Extra");
    assert_eq!(
        (second.tier, second.strategy),
        (Tier::Green, AppStrategy::ManualOnly)
    );
    assert!(second.blocks.is_empty());
    assert_eq!(
        second.reasons.last().map(String::as_str),
        Some(REASON_SAME_INSTALL_DIR)
    );
    assert!(second.components.is_empty());
    assert_eq!(second.main_exe, None);
    assert_eq!(second.install_tree, InstallTree { files: 1, dirs: 1 });
    assert_eq!(fake.walked(), vec![pf("Acme")]);
}

#[test]
fn nested_apps_sharing_an_exe() {
    let exe = r"C:\Program Files\Acme\Tool\tool.exe";
    let case = Case {
        apps: vec![
            app("Acme", Some(r"C:\Program Files\Acme"), Some(exe)),
            app("Acme Tool", Some(r"C:\Program Files\Acme\Tool"), Some(exe)),
        ],
        rules: vec![
            rule("Acme", "Acme", &[], &[]),
            rule("Acme Tool", "Acme Tool", &[], &[]),
        ],
        ..Default::default()
    };
    let child = vec![
        dir(pf(r"Acme\Tool")),
        file(pf(r"Acme\Tool\tool.exe")),
        file(pf(r"Acme\Tool\t.dll")),
    ];
    let mut parent = vec![dir(pf("Acme")), file(pf(r"Acme\readme.txt"))];
    parent.extend(child.clone());
    let fake = Fake::default()
        .tree(pf("Acme"), parent)
        .tree(pf(r"Acme\Tool"), child)
        .component(
            setting(SettingKind::Service, "ToolSvc", None),
            &[pf(r"Acme\Tool\tool.exe")],
        );
    let out = run(&case, &fake);
    let p = out.app("Acme");
    let c = out.app("Acme Tool");
    assert_eq!(p.strategy, AppStrategy::CopyWhole);
    assert_eq!(c.strategy, AppStrategy::CopyWhole);
    assert_eq!(p.main_exe, None);
    assert!(p.notes.contains(&NOTE_NO_MAIN_EXE.to_string()));
    assert_eq!(c.main_exe, Some(pf(r"Acme\Tool\tool.exe")));
    // Tệp trong thư mục con chỉ thuộc app con; app cha đếm cả cây.
    assert_eq!(out.paths(p), [pf("Acme"), pf(r"Acme\readme.txt")]);
    assert_eq!(out.paths(c).len(), 3);
    assert_eq!(p.install_tree, InstallTree { files: 3, dirs: 2 });
    assert_eq!(c.install_tree, InstallTree { files: 2, dirs: 1 });
    // Thành phần trỏ vào thư mục sâu nhất thuộc app con.
    assert!(out.settings(p).is_empty());
    assert_eq!(
        out.settings(c),
        [(SettingKind::Service, "ToolSvc".to_string())]
    );
}

#[test]
fn tier_b_item_context_and_owner() {
    let other = Sid("S-1-5-21-9-9-9-1009".into());
    let case = Case {
        apps: vec![app("Acme", Some(r"C:\Program Files\Acme"), None)],
        rules: vec![rule("Acme", "Acme", &[], &[])],
        ..Default::default()
    };
    let at = [pf(r"Acme\acme.exe")];
    let fake = Fake::default()
        .component(setting(SettingKind::Service, "Svc", None), &at)
        .component(
            setting(SettingKind::ScheduledTask, r"\Acme\User", Some(sid())),
            &at,
        )
        .component(
            setting(
                SettingKind::ScheduledTask,
                r"\Acme\Other",
                Some(other.clone()),
            ),
            &at,
        )
        .component(
            setting(SettingKind::ScheduledTask, r"\Acme\System", None),
            &at,
        )
        .component(setting(SettingKind::Shortcut, "user.lnk", Some(sid())), &at)
        .component(setting(SettingKind::Shortcut, "common.lnk", None), &at)
        .component(
            setting(SettingKind::Shortcut, "other.lnk", Some(other)),
            &at,
        )
        .component(
            setting(SettingKind::ClassRegistration, "AcmeFile", Some(sid())),
            &at,
        )
        .component(setting(SettingKind::ClassRegistration, "CLSID", None), &at);
    let out = run(&case, &fake);
    let a = out.app("Acme");
    let got: Vec<(String, RunContext, Option<Sid>)> = a
        .components
        .iter()
        .filter_map(|id| {
            let i = out.item(*id);
            match &i.kind {
                ItemKind::Setting(s) => Some((s.name.clone(), i.context, i.owner.clone())),
                _ => None,
            }
        })
        .collect();
    let want = [
        ("Svc", RunContext::Admin, None),
        (r"\Acme\User", RunContext::Admin, Some(sid())),
        (r"\Acme\Other", RunContext::Admin, None),
        (r"\Acme\System", RunContext::Admin, None),
        ("user.lnk", RunContext::User, Some(sid())),
        ("common.lnk", RunContext::Admin, None),
        ("AcmeFile", RunContext::User, Some(sid())),
        ("CLSID", RunContext::Admin, None),
    ];
    let want: Vec<(String, RunContext, Option<Sid>)> = want
        .into_iter()
        .map(|(n, c, o)| (n.to_string(), c, o))
        .collect();
    assert_eq!(got, want);
    for i in &out.built.items {
        assert_eq!(i.group, "Acme");
    }
}

#[test]
fn install_dir_on_unsnapshotted_drive_is_not_copied_whole() {
    let mut a = app(
        "Kappa",
        Some(r"C:\Users\an\AppData\Local\Programs\Kappa"),
        None,
    );
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Kappa", "Kappa", &[], &[])],
        ..Default::default()
    };
    let fake = Fake::default().walk(
        prof(r"AppData\Local\Programs\Kappa"),
        Err(WalkError::NotSnapshotted),
    );
    let out = run(&case, &fake);
    let k = out.app("Kappa");
    assert_eq!((k.tier, k.strategy), (Tier::Green, AppStrategy::ManualOnly));
    assert!(k.blocks.is_empty());
    assert_eq!(
        k.reasons.last().map(String::as_str),
        Some(REASON_NOT_SNAPSHOTTED)
    );
    assert!(k.components.is_empty());
    assert!(out.built.items.is_empty());
}

#[test]
fn walk_failing_midway_is_not_copied_whole() {
    let cases: Vec<Result<WalkedTree, WalkError>> = vec![
        Err(WalkError::Failed("lỗi giữa chừng".into())),
        Ok(WalkedTree {
            items: vec![dir(pf("Acme")), file(pf(r"Acme\a.exe"))],
            over_limit: false,
            skipped: 1,
        }),
        // Thiếu mục gốc: cây không đúng hợp đồng.
        Ok(WalkedTree {
            items: vec![file(pf(r"Acme\a.exe"))],
            ..Default::default()
        }),
    ];
    for walked in cases {
        let case = Case {
            apps: vec![app("Acme", Some(r"C:\Program Files\Acme"), None)],
            rules: vec![rule("Acme", "Acme", &[], &[])],
            ..Default::default()
        };
        let fake = Fake::default().walk(pf("Acme"), walked).component(
            setting(SettingKind::Service, "AcmeSvc", None),
            &[pf(r"Acme\a.exe")],
        );
        let out = run(&case, &fake);
        let a = out.app("Acme");
        assert_eq!(a.strategy, AppStrategy::ManualOnly);
        assert_eq!(
            a.reasons.last().map(String::as_str),
            Some(REASON_TREE_UNREADABLE)
        );
        assert!(a.components.is_empty());
        assert!(out.built.items.is_empty());
    }
}

// ---------------------------------------------------------------------------------------------
// Sau soát #234

/// Cây thư mục cài của app chép nguyên khối không bao giờ mang cờ "đoán" (planner không cho bỏ chọn tệp trong cây):
/// cả khi heuristic của chính app đoán đúng thư mục cài, lẫn khi mục đến từ quy tắc đoán của app khác. Mục đoán ngoài
/// cây vẫn là "đoán".
#[test]
fn guessed_flag_dropped_inside_copy_whole_tree() {
    let mut own = app("Foo", Some(r"C:\Users\an\AppData\Local\Foo"), None);
    own.scope = Scope::User(sid());
    own.publisher = Some("Bar Labs".into());
    let mut other = app("Qux", None, None);
    other.publisher = Some("Zed".into());
    let case = Case {
        apps: vec![own, other],
        listing: Listing {
            local: vec![Entry::new("Foo", &[]), Entry::new("Qux", &[])],
            hkcu_software: vec![Entry::new("Bar Labs", &["Foo"])],
            ..Default::default()
        },
        ..Default::default()
    };
    // Quy tắc đoán của `Foo` có một mục trùng gốc cây cài (`Local\Foo`) và một mục ngoài cây (khóa HKCU). `Qux` không
    // có thư mục cài, mục đoán `Local\Qux` của nó nằm ngoài mọi cây.
    let fake = Fake::default().tree(
        prof(r"AppData\Local\Foo"),
        vec![
            dir(prof(r"AppData\Local\Foo")),
            file(prof(r"AppData\Local\Foo\foo.exe")),
        ],
    );
    let out = run(&case, &fake);
    let f = out.app("Foo");
    assert_eq!((f.tier, f.strategy), (Tier::Yellow, AppStrategy::CopyWhole));
    assert_eq!(f.rule, None);
    let root = out.id_of(&prof(r"AppData\Local\Foo")).unwrap();
    let exe = out.id_of(&prof(r"AppData\Local\Foo\foo.exe")).unwrap();
    assert!(f.components.contains(&root) && f.components.contains(&exe));
    // Chỉ khóa HKCU đoán (ngoài cây) còn cờ.
    assert_eq!(f.guessed.len(), 1);
    assert!(matches!(
        &out.item(f.guessed[0]).kind,
        ItemKind::RegistryKey(r) if r.key == r"Software\Bar Labs\Foo"
    ));
    for a in &out.built.records {
        assert!(
            !a.guessed.contains(&root) && !a.guessed.contains(&exe),
            "{}",
            a.name
        );
    }
    assert!(
        !out.app("Qux").guessed.is_empty(),
        "mục đoán ngoài cây giữ cờ"
    );
}

/// Mục đoán của app khác nằm trong thư mục cài của app chép nguyên khối: mục sang app chép nguyên khối, không còn cờ
/// "đoán" ở đâu.
#[test]
fn guessed_item_of_other_app_in_copy_whole_tree() {
    let mut launcher = app("Foo Launcher", Some(r"C:\Users\an\AppData\Local\Foo"), None);
    launcher.scope = Scope::User(sid());
    let mut foo = app("Foo", None, None);
    foo.publisher = Some("Bar Labs".into());
    let case = Case {
        apps: vec![launcher, foo],
        rules: vec![rule("Foo Launcher", "Foo Launcher", &[], &[])],
        listing: Listing {
            local: vec![Entry::new("Foo", &[])],
            ..Default::default()
        },
        ..Default::default()
    };
    let fake = Fake::default().tree(
        prof(r"AppData\Local\Foo"),
        vec![
            dir(prof(r"AppData\Local\Foo")),
            file(prof(r"AppData\Local\Foo\foo.exe")),
        ],
    );
    let out = run(&case, &fake);
    let l = out.app("Foo Launcher");
    assert_eq!(l.strategy, AppStrategy::CopyWhole);
    let root = out.id_of(&prof(r"AppData\Local\Foo")).unwrap();
    assert!(l.components.contains(&root));
    assert!(l.guessed.is_empty());
    let f = out.app("Foo");
    assert!(f.components.is_empty() && f.guessed.is_empty());
}

/// Hai shortcut chỉ khác hoa thường, của hai user: hai mục, không gộp.
#[test]
fn tier_b_identity_keeps_case_and_owner() {
    let sid2 = Sid("S-1-5-21-1-2-3-1002".into());
    let binh = UserProfile {
        sid: sid2.clone(),
        account: r"MAY\binh".into(),
        profile_dir: r"C:\Users\binh".into(),
        is_domain: false,
    };
    let case = Case {
        apps: vec![app("Acme", Some(r"C:\Program Files\Acme"), None)],
        rules: vec![rule("Acme", "Acme", &[], &[])],
        extra_users: vec![binh],
        ..Default::default()
    };
    let at = [pf(r"Acme\acme.exe")];
    let fake = Fake::default()
        .component(
            setting_with(
                SettingKind::Shortcut,
                "Tool.lnk",
                Some(sid()),
                json!({ "location": "user_desktop", "rel": "Tool.lnk" }),
            ),
            &at,
        )
        .component(
            setting_with(
                SettingKind::Shortcut,
                "tool.lnk",
                Some(sid2.clone()),
                json!({ "location": "user_desktop", "rel": "tool.lnk" }),
            ),
            &at,
        );
    let out = run(&case, &fake);
    let a = out.app("Acme");
    let got: Vec<(String, Option<Sid>)> = a
        .components
        .iter()
        .filter_map(|id| {
            let i = out.item(*id);
            match &i.kind {
                ItemKind::Setting(s) => Some((s.name.clone(), i.owner.clone())),
                _ => None,
            }
        })
        .collect();
    assert_eq!(
        got,
        [
            ("Tool.lnk".to_string(), Some(sid())),
            ("tool.lnk".to_string(), Some(sid2)),
        ]
    );
}

/// Hai mục đã có khác `ItemId` mà cùng đường dẫn, dưới thư mục cài của app chép nguyên khối: cả hai được đếm và thuộc
/// app đó.
#[test]
fn duplicate_existing_paths_are_all_inventoried() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        existing: vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\dup.txt")),
            file(prof(r"Documents\Tool\dup.txt")),
        ],
        ..Default::default()
    };
    let fake = Fake::default().tree(
        prof(r"Documents\Tool"),
        vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\dup.txt")),
        ],
    );
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!(t.strategy, AppStrategy::CopyWhole);
    assert!(t.components.contains(&ItemId(1)) && t.components.contains(&ItemId(2)));
    assert_eq!(t.install_tree, InstallTree { files: 2, dirs: 1 });
    assert!(out.built.items.is_empty());
}

/// So đường dẫn bằng hàm của `tos_model::name` (P6-3): `k.txt` dùng lại mã của `K.txt` (bậc chặt, tra cứu); `\u{212A}.txt`
/// (dấu Kelvin, NTFS coi khác `K`) dùng lại mã của chính nó; cả hai thuộc app theo bậc lỏng (sở hữu); `check_apps` qua.
#[test]
fn path_folding_matches_tos_model() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let kelvin = prof("Documents\\Tool\\\u{212A}.txt");
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        existing: vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\K.txt")),
            file(kelvin.clone()),
        ],
        ..Default::default()
    };
    let fake = Fake::default().tree(
        prof(r"Documents\Tool"),
        vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\k.txt")),
            file(kelvin),
        ],
    );
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!(t.strategy, AppStrategy::CopyWhole);
    // Không mục mới: `k.txt` và `\u{212A}.txt` dùng lại mã của mục đã có.
    assert!(out.built.items.is_empty());
    assert!(t.components.contains(&ItemId(1)) && t.components.contains(&ItemId(2)));
    assert!(t.install_tree.files >= 2);
}

/// Cây thư mục cài có tên chỉ trùng theo bậc lỏng (NTFS coi là hai tệp) với chính cây hay mục đã có: gói không mang
/// được cả hai (`tos_package::validate`), nên không chép nguyên khối. Hạ app trước khi thêm mục nào của cây, không dùng
/// lại mã của mục kia; `check_apps` vẫn qua (`run`).
fn tree_collision_demotes(tree: &[&str], existing: &[&str]) {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let mut have = Vec::new();
    if !existing.is_empty() {
        have.push(dir(prof(r"Documents\Tool")));
    }
    have.extend(
        existing
            .iter()
            .map(|e| file(prof(&format!(r"Documents\Tool\{e}")))),
    );
    let n_existing = have.len();
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        existing: have,
        ..Default::default()
    };
    let mut walked = vec![dir(prof(r"Documents\Tool"))];
    walked.extend(
        tree.iter()
            .map(|f| file(prof(&format!(r"Documents\Tool\{f}")))),
    );
    let fake = Fake::default().tree(prof(r"Documents\Tool"), walked);
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!(t.strategy, AppStrategy::ManualOnly);
    assert_eq!(
        t.reasons.last().map(String::as_str),
        Some(tos_apps::build::REASON_NAME_CASE)
    );
    assert!(t.main_exe.is_none());
    assert!(out.built.items.is_empty(), "không thêm mục nào của cây");
    assert!(t.components.iter().all(|id| id.0 < n_existing as u64));
}

#[test]
fn kelvin_pair_in_install_tree_demotes() {
    tree_collision_demotes(&["K.txt", "\u{212A}.txt"], &[]);
}

#[test]
fn dotted_capital_i_pair_in_install_tree_demotes() {
    tree_collision_demotes(&["İx.txt", "i\u{307}x.txt"], &[]);
}

#[test]
fn final_sigma_pair_in_install_tree_demotes() {
    tree_collision_demotes(&["ΑΣ.txt", "ας.txt"], &[]);
}

#[test]
fn install_tree_name_colliding_with_existing_item_demotes() {
    tree_collision_demotes(&["\u{212A}.txt"], &["K.txt"]);
}

/// Đối chứng: sigma giữa từ (`ΑΣΑ`/`ασα`) là **một** tên trên NTFS (bậc chặt bằng): dùng lại một mục, không hạ. (Cây
/// thật trên NTFS không có cả hai tên; bản giả đưa cả hai để kiểm đường dùng lại mã.)
#[test]
fn medial_sigma_pair_in_install_tree_is_one_item() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        ..Default::default()
    };
    let fake = Fake::default().tree(
        prof(r"Documents\Tool"),
        vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\ΑΣΑ.txt")),
            file(prof(r"Documents\Tool\ασα.txt")),
        ],
    );
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!(t.strategy, AppStrategy::CopyWhole);
    assert_eq!(out.built.items.len(), 2, "thư mục và một tệp");
    assert_eq!((t.install_tree.dirs, t.install_tree.files), (1, 1));
}

/// Mục tệp của quy tắc (ngoài cây cài) trùng lỏng một mục đã có: bỏ mục, không dùng lại mã của mục kia, ghi chú thiếu
/// dữ liệu; quy tắc nhạy cảm thì ghi chú nói rõ. `check_apps` vẫn qua.
fn rule_item_collision(sensitive: bool) {
    let mut r = rule("Cfg", "Cfg*", &[r"%USERPROFILE%\.cfg\"], &[]);
    r.sensitive = sensitive;
    let case = Case {
        apps: vec![app("Cfg Tool", None, None)],
        rules: vec![r],
        existing: vec![dir(prof(".cfg")), file(prof(r".cfg\K.txt"))],
        ..Default::default()
    };
    let fake = Fake::default().target(
        prof(".cfg"),
        vec![
            dir(prof(".cfg")),
            file(prof(".cfg\\\u{212A}.txt")),
            file(prof(r".cfg\a.txt")),
        ],
    );
    let out = run(&case, &fake);
    let a = out.app("Cfg Tool");
    assert_eq!(out.built.items.len(), 1, "chỉ a.txt mới");
    assert!(a.components.contains(&ItemId(0)));
    assert!(
        !a.components.contains(&ItemId(1)),
        "không mang mã của K.txt"
    );
    let note = if sensitive {
        tos_apps::build::NOTE_ITEM_CLASH_DROPPED_SENSITIVE
    } else {
        tos_apps::build::NOTE_ITEM_CLASH_DROPPED
    };
    assert!(a.notes.iter().any(|n| n == note), "{:?}", a.notes);
    if sensitive {
        assert_eq!(a.sensitive, a.components);
    } else {
        assert!(a.sensitive.is_empty());
    }
}

#[test]
fn rule_item_loose_collision_is_dropped_with_note() {
    rule_item_collision(false);
}

#[test]
fn sensitive_rule_item_loose_collision_is_dropped_with_note() {
    rule_item_collision(true);
}

fn office_rule() -> AppRule {
    rule("Microsoft Office 365", "*Microsoft 365*", &[], &[])
}

fn outlook_rule() -> AppRule {
    let mut r = rule("Microsoft Outlook", "*Outlook*", &[], &[]);
    r.stop_processes = vec!["outlook.exe".into()];
    r
}

#[test]
fn office_gets_outlook_items_without_outlook_app() {
    let case = Case {
        apps: vec![
            app("Acme", None, None),
            app("Microsoft 365 Apps for enterprise - en-us", None, None),
        ],
        rules: vec![office_rule()],
        existing: vec![file(prof(r"Documents\Outlook Files\a.pst"))],
        outlook: vec![ItemId(0)],
        ..Default::default()
    };
    let out = run(&case, &Fake::default());
    let o = out.app("Microsoft 365 Apps for enterprise - en-us");
    assert_eq!(o.rule.as_deref(), Some(tos_apps::build::OFFICE_RULE));
    assert!(o.components.contains(&ItemId(0)));
    assert!(!out.app("Acme").components.contains(&ItemId(0)));
}

#[test]
fn outlook_app_wins_over_office() {
    let case = Case {
        apps: vec![
            app("Microsoft 365 Apps for enterprise - en-us", None, None),
            app("Microsoft Outlook 2016", None, None),
        ],
        rules: vec![office_rule(), outlook_rule()],
        existing: vec![file(prof(r"Documents\Outlook Files\a.pst"))],
        outlook: vec![ItemId(0)],
        ..Default::default()
    };
    let out = run(&case, &Fake::default());
    assert!(
        out.app("Microsoft Outlook 2016")
            .components
            .contains(&ItemId(0))
    );
    assert!(
        !out.app("Microsoft 365 Apps for enterprise - en-us")
            .components
            .contains(&ItemId(0))
    );
}

/// Cây lớn (50 000 tệp): gắn mục và sở hữu không được bậc hai (`IdList`, bảng chữ thường dựng một lần).
#[test]
fn large_tree_is_handled() {
    let mut tree = vec![dir(pf("Big"))];
    tree.extend((0..50_000).map(|n| file(pf(&format!(r"Big\f{n}.dat")))));
    let case = Case {
        apps: vec![app("Big", Some(r"C:\Program Files\Big"), None)],
        rules: vec![rule("Big", "Big", &[], &[])],
        ..Default::default()
    };
    let out = run(&case, &Fake::default().tree(pf("Big"), tree));
    let b = out.app("Big");
    assert_eq!(b.strategy, AppStrategy::CopyWhole);
    assert_eq!(b.components.len(), 50_001);
    assert_eq!(
        b.install_tree,
        InstallTree {
            files: 50_000,
            dirs: 1
        }
    );
}

// ---------------------------------------------------------------------------------------------
// Vòng 3: định danh tầng B dùng chung với `tier_b::assemble`; tổ tiên Unicode như tos-model

fn binh() -> UserProfile {
    UserProfile {
        sid: Sid("S-1-5-21-1-2-3-1002".into()),
        account: r"MAY\binh".into(),
        profile_dir: r"C:\Users\binh".into(),
        is_domain: false,
    }
}

/// (chủ, payload) của các thành phần tầng B của app.
fn tier_b_of(out: &Out, a: &AppRecord) -> Vec<(Option<Sid>, serde_json::Value)> {
    a.components
        .iter()
        .filter_map(|id| {
            let i = out.item(*id);
            match &i.kind {
                ItemKind::Setting(s) => Some((i.owner.clone(), s.payload.clone())),
                _ => None,
            }
        })
        .collect()
}

/// Hai thành phần tầng B cùng loại, cùng `name` nguyên văn, khác đúng một trường. (1) Cả hai trỏ vào cùng một app → app
/// giữ cả hai. (2) Mỗi mục trỏ vào một trong hai app không lồng nhau → mỗi app giữ đúng mục của mình, không có ghi chú
/// thành phần dùng chung.
fn assert_identity_pair(first: Collected, second: Collected) {
    let want = |c: &Collected| match &c.kind {
        ItemKind::Setting(s) => (c.owner.clone(), s.payload.clone()),
        _ => unreachable!(),
    };

    let case = Case {
        apps: vec![app("Acme", Some(r"C:\Program Files\Acme"), None)],
        rules: vec![rule("Acme", "Acme", &[], &[])],
        extra_users: vec![binh()],
        ..Default::default()
    };
    let at = [pf(r"Acme\acme.exe")];
    let fake = Fake::default()
        .component(first.clone(), &at)
        .component(second.clone(), &at);
    let out = run(&case, &fake);
    let a = out.app("Acme");
    assert_eq!(a.strategy, AppStrategy::CopyWhole);
    assert_eq!(tier_b_of(&out, a), [want(&first), want(&second)]);

    let case = Case {
        apps: vec![
            app("Acme", Some(r"C:\Program Files\Acme"), None),
            app("Beta", Some(r"C:\Program Files\Beta"), None),
        ],
        rules: vec![
            rule("Acme", "Acme", &[], &[]),
            rule("Beta", "Beta", &[], &[]),
        ],
        extra_users: vec![binh()],
        ..Default::default()
    };
    let fake = Fake::default()
        .component(first.clone(), &[pf(r"Acme\acme.exe")])
        .component(second.clone(), &[pf(r"Beta\beta.exe")]);
    let out = run(&case, &fake);
    for (name, c) in [("Acme", &first), ("Beta", &second)] {
        let a = out.app(name);
        assert_eq!(a.strategy, AppStrategy::CopyWhole, "{name}");
        assert!(
            !a.notes.contains(&NOTE_SHARED_COMPONENT.to_string()),
            "{name}"
        );
        assert_eq!(tier_b_of(&out, a), [want(c)], "{name}");
    }
}

#[test]
fn tier_b_identity_same_name_other_owner() {
    let p = json!({ "location": "user_desktop", "rel": "Tool.lnk" });
    assert_identity_pair(
        setting_with(SettingKind::Shortcut, "Tool.lnk", Some(sid()), p.clone()),
        setting_with(SettingKind::Shortcut, "Tool.lnk", Some(binh().sid), p),
    );
}

#[test]
fn tier_b_identity_same_name_other_shortcut_location() {
    assert_identity_pair(
        setting_with(
            SettingKind::Shortcut,
            "Tool.lnk",
            None,
            json!({ "location": "common_desktop", "rel": "Tool.lnk" }),
        ),
        setting_with(
            SettingKind::Shortcut,
            "Tool.lnk",
            None,
            json!({ "location": "common_start_menu", "rel": "Tool.lnk" }),
        ),
    );
}

#[test]
fn tier_b_identity_same_name_other_class_scope() {
    assert_identity_pair(
        setting_with(
            SettingKind::ClassRegistration,
            ".acme",
            Some(sid()),
            json!({ "scope": "machine", "view": "native" }),
        ),
        setting_with(
            SettingKind::ClassRegistration,
            ".acme",
            Some(sid()),
            json!({ "scope": "user", "view": "native" }),
        ),
    );
}

#[test]
fn tier_b_identity_same_name_other_class_view() {
    assert_identity_pair(
        setting_with(
            SettingKind::ClassRegistration,
            ".acme",
            None,
            json!({ "scope": "machine", "view": "native" }),
        ),
        setting_with(
            SettingKind::ClassRegistration,
            ".acme",
            None,
            json!({ "scope": "machine", "view": "wow64_32" }),
        ),
    );
}

/// Mục thư mục đã có, chỉ khác thư mục cài về hoa thường theo bậc lỏng, ở **cùng độ sâu** (`existing`). `build.rs` và
/// `check_apps` dùng cùng hàm `tos_model::name` nên phải cùng kết quả (`run` gọi `check_apps`).
///
/// Đổi kỳ vọng (P6-3): trước đây `check_apps` coi `\u{212A}app` là thư mục **cha** của `Kapp` vì "bằng" chỉ so ASCII còn
/// tiền tố so Unicode. Nay "hẳn dưới" xét theo số thành phần: cùng độ sâu thì không phải cha. Còn lại hai trường hợp:
/// - NTFS coi là **một** tên (`Ứng`/`ứng`, bậc chặt bằng): cùng một thư mục, mục đã có thuộc app, vẫn chép nguyên khối;
/// - NTFS coi là **hai** tên mà cách so lỏng coi là một (Kelvin, Σ cuối): hai thư mục khác nhau, gói không mang được cả
///   hai (`tos_package::validate`), nên cây cài không chép đủ được ⇒ hạ app (`REASON_NAME_CASE`, Codex của Lead-P5
///   trên #244), không thêm mục nào của cây.
fn same_dir_loosely(install: &str, existing: &str, same_on_ntfs: bool) {
    let mut a = app(
        "Tool",
        Some(&format!(r"C:\Users\an\Documents\{install}")),
        None,
    );
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        existing: vec![dir(prof(&format!(r"Documents\{existing}")))],
        ..Default::default()
    };
    let root = prof(&format!(r"Documents\{install}"));
    let fake = Fake::default().tree(
        root.clone(),
        vec![
            dir(root.clone()),
            file(prof(&format!(r"Documents\{install}\a.txt"))),
        ],
    );
    // Hai đường cùng hàm: quan hệ `tos_model::name` trực tiếp…
    let ex = prof(&format!(r"Documents\{existing}"));
    assert!(tos_model::name::path_under_loose(&ex, &root));
    assert!(!tos_model::name::path_strictly_under_loose(&root, &ex));
    assert_eq!(tos_model::name::same_path(&ex, &root), same_on_ntfs);
    // …và `build_apps` + `check_apps` (trong `run`).
    let out = run(&case, &fake);
    let t = out.app("Tool");
    if same_on_ntfs {
        assert_eq!(t.strategy, AppStrategy::CopyWhole);
        assert!(t.components.contains(&ItemId(0)));
        assert!(t.install_tree.dirs >= 1 && t.install_tree.files >= 1);
    } else {
        assert_eq!(t.strategy, AppStrategy::ManualOnly);
        assert_eq!(
            t.reasons.last().map(String::as_str),
            Some(tos_apps::build::REASON_NAME_CASE)
        );
        assert!(out.built.items.is_empty());
    }
}

#[test]
fn kelvin_existing_dir_at_install_root_demotes() {
    same_dir_loosely("Kapp", "\u{212A}app", false);
}

#[test]
fn kelvin_install_dir_with_ascii_existing_dir_demotes() {
    same_dir_loosely("\u{212A}app", "Kapp", false);
}

#[test]
fn final_sigma_existing_dir_demotes() {
    same_dir_loosely("ΑΣ", "ας", false);
}

#[test]
fn vietnamese_case_existing_dir_is_owned() {
    same_dir_loosely("Ứng", "ứng", true);
}

/// Thư mục cha thật sự theo bậc lỏng (`ας` của thư mục cài `ΑΣ\bin`): `build.rs` bỏ khỏi thành phần, đúng như
/// `check_apps` cấm (cùng `path_strictly_under_loose`).
#[test]
fn loose_parent_of_install_dir_is_not_a_component() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\ΑΣ\bin"), None);
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        existing: vec![dir(prof(r"Documents\ας"))],
        ..Default::default()
    };
    let root = prof(r"Documents\ΑΣ\bin");
    let fake = Fake::default().tree(
        root.clone(),
        vec![dir(root.clone()), file(prof(r"Documents\ΑΣ\bin\a.txt"))],
    );
    assert!(tos_model::name::path_strictly_under_loose(
        &root,
        &prof(r"Documents\ας")
    ));
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!(t.strategy, AppStrategy::CopyWhole);
    assert!(!t.components.contains(&ItemId(0)));
}

// ---------------------------------------------------------------------------------------------
// Lead-P5 Codex lần 2 trên #244: ghi chú mất dữ liệu không bị cắt; nhiều app

/// Quy tắc đã đủ `MAX_APP_NOTES` câu ghi chú cộng một mục bị bỏ vì va chạm: câu báo mất dữ liệu vẫn còn, câu cuối của
/// quy tắc nhường chỗ, tổng không vượt giới hạn, thứ tự giữ nguyên.
#[test]
fn loss_warning_survives_full_rule_notes() {
    for sensitive in [false, true] {
        let mut r = rule("Cfg", "Cfg*", &[r"%USERPROFILE%\.cfg\"], &[]);
        r.sensitive = sensitive;
        r.notes = (1..=MAX_APP_NOTES)
            .map(|n| format!("Ghi chú {n}."))
            .collect();
        r.post = vec![];
        let case = Case {
            apps: vec![app("Cfg Tool", None, None)],
            rules: vec![r],
            existing: vec![dir(prof(".cfg")), file(prof(r".cfg\K.txt"))],
            ..Default::default()
        };
        let fake = Fake::default().target(
            prof(".cfg"),
            vec![dir(prof(".cfg")), file(prof(".cfg\\\u{212A}.txt"))],
        );
        let out = run(&case, &fake);
        let a = out.app("Cfg Tool");
        let warning = if sensitive {
            tos_apps::build::NOTE_ITEM_CLASH_DROPPED_SENSITIVE
        } else {
            tos_apps::build::NOTE_ITEM_CLASH_DROPPED
        };
        let mut expected: Vec<String> = (1..MAX_APP_NOTES)
            .map(|n| format!("Ghi chú {n}."))
            .collect();
        expected.push(warning.into());
        assert_eq!(a.notes, expected, "sensitive = {sensitive}");
    }
}

/// Mọi câu trong `LOSS_WARNINGS` cùng lúc vẫn để chỗ cho ghi chú khác.
#[test]
fn loss_warnings_fit_with_room_to_spare() {
    assert!(tos_apps::build::LOSS_WARNINGS.len() < MAX_APP_NOTES);
}

/// App cha và app con lồng nhau, cả hai thứ tự: mỗi tệp đúng một mã, thuộc app sâu nhất; `install_tree` bằng số mục
/// của cây (kiểm trong `run`).
#[test]
fn nested_trees_in_both_orders_own_exact_ids() {
    let parent_app = || app("Acme", Some(r"C:\Program Files\Acme"), None);
    let child_app = || app("Acme Tool", Some(r"C:\Program Files\Acme\Tool"), None);
    let child = vec![
        dir(pf(r"Acme\Tool")),
        file(pf(r"Acme\Tool\tool.exe")),
        file(pf(r"Acme\Tool\t.dll")),
    ];
    let mut parent = vec![dir(pf("Acme")), file(pf(r"Acme\readme.txt"))];
    parent.extend(child.clone());
    for parent_first in [true, false] {
        let apps = if parent_first {
            vec![parent_app(), child_app()]
        } else {
            vec![child_app(), parent_app()]
        };
        let case = Case {
            apps,
            rules: vec![
                rule("Acme", "Acme", &[], &[]),
                rule("Acme Tool", "Acme Tool", &[], &[]),
            ],
            ..Default::default()
        };
        let fake = Fake::default()
            .tree(pf("Acme"), parent.clone())
            .tree(pf(r"Acme\Tool"), child.clone());
        let out = run(&case, &fake);
        assert_eq!(out.built.items.len(), 5, "mỗi đường dẫn một mục");
        let id = |rel: &str| out.id_of(&pf(rel)).unwrap();
        let sorted = |a: &AppRecord| {
            let mut c = a.components.clone();
            c.sort();
            c
        };
        let mut want_p = vec![id("Acme"), id(r"Acme\readme.txt")];
        want_p.sort();
        let mut want_c = vec![
            id(r"Acme\Tool"),
            id(r"Acme\Tool\tool.exe"),
            id(r"Acme\Tool\t.dll"),
        ];
        want_c.sort();
        let (p, c) = (out.app("Acme"), out.app("Acme Tool"));
        assert_eq!(
            (p.strategy, c.strategy),
            (AppStrategy::CopyWhole, AppStrategy::CopyWhole)
        );
        assert_eq!(sorted(p), want_p, "parent_first = {parent_first}");
        assert_eq!(sorted(c), want_c, "parent_first = {parent_first}");
        assert_eq!(p.install_tree, InstallTree { files: 3, dirs: 2 });
        assert_eq!(c.install_tree, InstallTree { files: 2, dirs: 1 });
        // Thứ tự app quyết định mã: app đứng trước thêm cây trước.
        let first_tree_root = if parent_first { "Acme" } else { r"Acme\Tool" };
        assert_eq!(id(first_tree_root), ItemId(out.first));
    }
}

/// Cây của app sau trùng lỏng cây của app đứng trước. Thư mục cài trùng lỏng (`Kapp`/`\u{212A}app`) đã bị luật "dùng
/// chung thư mục cài" bắt trước; ở đây app sau nằm trong cây app trước và có tệp `\u{212A}.txt` trùng lỏng `K.txt`
/// của cây trước: app sau bị hạ, không thêm mục nào của nó, app trước giữ nguyên cây.
#[test]
fn tree_colliding_with_previous_app_tree_demotes_the_later_app() {
    let mut first = app("Outer", Some(r"C:\Users\an\Documents\P"), None);
    first.scope = Scope::User(sid());
    let mut second = app("Inner", Some(r"C:\Users\an\Documents\P\Sub"), None);
    second.scope = Scope::User(sid());
    let case = Case {
        apps: vec![first, second],
        rules: vec![
            rule("Outer", "Outer", &[], &[]),
            rule("Inner", "Inner", &[], &[]),
        ],
        ..Default::default()
    };
    let fake = Fake::default()
        .tree(
            prof(r"Documents\P"),
            vec![
                dir(prof(r"Documents\P")),
                dir(prof(r"Documents\P\Sub")),
                file(prof(r"Documents\P\Sub\K.txt")),
            ],
        )
        .tree(
            prof(r"Documents\P\Sub"),
            vec![
                dir(prof(r"Documents\P\Sub")),
                file(prof("Documents\\P\\Sub\\\u{212A}.txt")),
            ],
        );
    let out = run(&case, &fake);
    let (a, b) = (out.app("Outer"), out.app("Inner"));
    assert_eq!(a.strategy, AppStrategy::CopyWhole);
    assert_eq!(b.strategy, AppStrategy::ManualOnly);
    assert_eq!(
        b.reasons.last().map(String::as_str),
        Some(tos_apps::build::REASON_NAME_CASE)
    );
    assert_eq!(out.built.items.len(), 3, "chỉ cây của app trước");
    let mut ca = a.components.clone();
    ca.sort();
    assert_eq!(
        ca,
        [
            ItemId(out.first),
            ItemId(out.first + 1),
            ItemId(out.first + 2)
        ]
    );
    assert!(b.components.is_empty());
    assert_eq!(a.install_tree, InstallTree { files: 1, dirs: 2 });
    // App không chép nguyên khối vẫn đếm mục có trong manifest dưới thư mục cài (doc module): `Sub`, `K.txt`.
    assert_eq!(b.install_tree, InstallTree { files: 1, dirs: 1 });
}

/// Thư mục cài trùng lỏng thư mục cài của app trước (`Kapp`/`\u{212A}app`): luật dùng chung thư mục cài hạ app sau.
#[test]
fn install_dir_loosely_equal_to_previous_app_dir_demotes_the_later_app() {
    let mut first = app("Kay", Some(r"C:\Users\an\Documents\Kapp"), None);
    first.scope = Scope::User(sid());
    let mut second = app(
        "Kelvin",
        Some("C:\\Users\\an\\Documents\\\u{212A}app"),
        None,
    );
    second.scope = Scope::User(sid());
    let case = Case {
        apps: vec![first, second],
        rules: vec![
            rule("Kay", "Kay", &[], &[]),
            rule("Kelvin", "Kelvin", &[], &[]),
        ],
        ..Default::default()
    };
    let k = prof(r"Documents\Kapp");
    let kelvin = prof("Documents\\\u{212A}app");
    let fake = Fake::default()
        .tree(
            k.clone(),
            vec![dir(k.clone()), file(prof(r"Documents\Kapp\a.txt"))],
        )
        .tree(
            kelvin.clone(),
            vec![
                dir(kelvin.clone()),
                file(prof("Documents\\\u{212A}app\\b.txt")),
            ],
        );
    let out = run(&case, &fake);
    let (a, b) = (out.app("Kay"), out.app("Kelvin"));
    assert_eq!(a.strategy, AppStrategy::CopyWhole);
    assert_eq!(b.strategy, AppStrategy::ManualOnly);
    assert_eq!(
        b.reasons.last().map(String::as_str),
        Some(REASON_SAME_INSTALL_DIR)
    );
    assert_eq!(out.built.items.len(), 2, "chỉ cây của app trước");
    assert_eq!(a.install_tree, InstallTree { files: 1, dirs: 1 });
}

/// App bị hạ vì va chạm trong cây vẫn nhận mục quy tắc không va chạm, giữ cờ nhạy cảm.
#[test]
fn demoted_app_keeps_non_colliding_sensitive_rule_items() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let mut r = rule("Tool", "Tool", &[r"%USERPROFILE%\.cfg\"], &[]);
    r.sensitive = true;
    let case = Case {
        apps: vec![a],
        rules: vec![r],
        ..Default::default()
    };
    let root = prof(r"Documents\Tool");
    let fake = Fake::default()
        .tree(
            root.clone(),
            vec![
                dir(root.clone()),
                file(prof(r"Documents\Tool\K.txt")),
                file(prof("Documents\\Tool\\\u{212A}.txt")),
            ],
        )
        .target(
            prof(".cfg"),
            vec![dir(prof(".cfg")), file(prof(r".cfg\a.txt"))],
        );
    let out = run(&case, &fake);
    let t = out.app("Tool");
    assert_eq!(t.strategy, AppStrategy::ManualOnly);
    assert_eq!(
        t.reasons.last().map(String::as_str),
        Some(tos_apps::build::REASON_NAME_CASE)
    );
    let cfg = out.id_of(&prof(".cfg")).unwrap();
    let a_txt = out.id_of(&prof(r".cfg\a.txt")).unwrap();
    assert_eq!(out.built.items.len(), 2, "chỉ mục quy tắc");
    let mut comps = t.components.clone();
    comps.sort();
    let mut want = vec![cfg, a_txt];
    want.sort();
    assert_eq!(comps, want);
    let mut sens = t.sensitive.clone();
    sens.sort();
    assert_eq!(sens, want);
    assert_eq!(t.install_tree, InstallTree::default());
}

// ---------------------------------------------------------------------------------------------
// Lead-P5 Codex trên #248: mọi câu báo mất dữ liệu được giữ; mục trùng đường dẫn khác loại

fn eight_notes() -> Vec<String> {
    (1..=MAX_APP_NOTES)
        .map(|n| format!("Ghi chú {n}."))
        .collect()
}

fn rule_notes(n: usize) -> Vec<String> {
    (1..=n).map(|n| format!("Ghi chú {n}.")).collect()
}

/// Thành phần dùng chung bị bỏ (`NOTE_SHARED_COMPONENT`) vẫn được báo khi quy tắc đã đủ 8 câu.
#[test]
fn shared_component_warning_survives_full_rule_notes() {
    let mut acme = rule("Acme", "Acme", &[], &[]);
    acme.notes = eight_notes();
    acme.post = vec![];
    let case = Case {
        apps: vec![
            app("Acme", Some(r"C:\Program Files\Acme"), None),
            app("Beta", Some(r"C:\Program Files\Beta"), None),
        ],
        rules: vec![acme, rule("Beta", "Beta", &[], &[])],
        ..Default::default()
    };
    let fake = Fake::default().component(
        setting(SettingKind::Service, "Shared", None),
        &[pf(r"Acme\a.exe"), pf(r"Beta\b.dll")],
    );
    let out = run(&case, &fake);
    let a = out.app("Acme");
    assert!(
        a.notes.contains(&NOTE_SHARED_COMPONENT.to_string()),
        "{:?}",
        a.notes
    );
    assert_eq!(a.notes.len(), MAX_APP_NOTES);
    assert_eq!(a.notes[0], "Ghi chú 1.");
    assert!(tos_apps::build::LOSS_WARNINGS.contains(&NOTE_SHARED_COMPONENT));
}

/// Nhiều cảnh báo thật cùng lúc (đọc lỗi hai lần, va chạm) qua `cap_notes`: mỗi câu một lần, đều giữ, ghi chú quy tắc
/// nhường chỗ theo thứ tự.
#[test]
fn several_real_loss_warnings_are_all_kept_once() {
    let mut r = rule(
        "Cfg",
        "Cfg*",
        &[
            r"%USERPROFILE%\.a\",
            r"%USERPROFILE%\.b\",
            r"%USERPROFILE%\.c\",
        ],
        &[],
    );
    r.notes = eight_notes();
    r.post = vec![];
    let case = Case {
        apps: vec![app("Cfg Tool", None, None)],
        rules: vec![r],
        existing: vec![dir(prof(".c")), file(prof(r".c\K.txt"))],
        ..Default::default()
    };
    let mut fake = Fake::default().target(
        prof(".c"),
        vec![dir(prof(".c")), file(prof(".c\\\u{212A}.txt"))],
    );
    fake.targets.push((prof(".a"), Err("lỗi đọc".into())));
    fake.targets.push((prof(".b"), Err("lỗi đọc".into())));
    let out = run(&case, &fake);
    let mut want = rule_notes(MAX_APP_NOTES - 2);
    want.push(NOTE_SETTINGS_UNREADABLE.into());
    want.push(tos_apps::build::NOTE_ITEM_CLASH_DROPPED.into());
    assert_eq!(out.app("Cfg Tool").notes, want);
}

/// Quy tắc không giải được cộng 8 câu ghi chú: câu báo vẫn còn.
#[test]
fn unresolved_rule_warning_survives_full_rule_notes() {
    let mut bad = rule("Acme", "Acme", &[r"%WINDIR%\Acme\"], &[]);
    bad.notes = eight_notes();
    bad.post = vec![];
    let case = Case {
        apps: vec![app("Acme", None, None)],
        rules: vec![bad],
        ..Default::default()
    };
    let out = run(&case, &Fake::default());
    let mut want = rule_notes(MAX_APP_NOTES - 1);
    want.push(NOTE_RULE_UNRESOLVED.into());
    assert_eq!(out.app("Acme").notes, want);
}

fn assert_kind_changed(a: &AppRecord) {
    assert_eq!(a.strategy, AppStrategy::ManualOnly, "{}", a.name);
    assert_eq!(
        a.reasons.last().map(String::as_str),
        Some(tos_apps::build::REASON_KIND_CHANGED),
        "{}",
        a.name
    );
    assert!(a.main_exe.is_none());
}

/// Cây có tệp `Tool\x` mà mục đã có là thư mục `Tool\x`: không dùng lại mã khác loại, hạ app, không thêm mục nào của
/// cây.
#[test]
fn tree_file_over_existing_dir_demotes() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        existing: vec![dir(prof(r"Documents\Tool\x"))],
        ..Default::default()
    };
    let fake = Fake::default().tree(
        prof(r"Documents\Tool"),
        vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\x")),
        ],
    );
    let out = run(&case, &fake);
    assert_kind_changed(out.app("Tool"));
    assert!(out.built.items.is_empty());
}

/// Cùng đường dẫn vừa là tệp vừa là thư mục trong chính cây (đổi giữa lúc quét): hạ app.
#[test]
fn same_path_with_two_kinds_in_one_tree_demotes() {
    let mut a = app("Tool", Some(r"C:\Users\an\Documents\Tool"), None);
    a.scope = Scope::User(sid());
    let case = Case {
        apps: vec![a],
        rules: vec![rule("Tool", "Tool", &[], &[])],
        ..Default::default()
    };
    let fake = Fake::default().tree(
        prof(r"Documents\Tool"),
        vec![
            dir(prof(r"Documents\Tool")),
            file(prof(r"Documents\Tool\x")),
            dir(prof(r"Documents\Tool\x")),
        ],
    );
    let out = run(&case, &fake);
    assert_kind_changed(out.app("Tool"));
    assert!(out.built.items.is_empty());
}

/// Cây của app sau có thư mục `P\Sub\x` mà cây app trước có tệp `P\Sub\x`: app sau bị hạ, app trước giữ cây.
#[test]
fn tree_kind_clash_with_previous_app_tree_demotes_the_later_app() {
    let mut first = app("Outer", Some(r"C:\Users\an\Documents\P"), None);
    first.scope = Scope::User(sid());
    let mut second = app("Inner", Some(r"C:\Users\an\Documents\P\Sub"), None);
    second.scope = Scope::User(sid());
    let case = Case {
        apps: vec![first, second],
        rules: vec![
            rule("Outer", "Outer", &[], &[]),
            rule("Inner", "Inner", &[], &[]),
        ],
        ..Default::default()
    };
    let fake = Fake::default()
        .tree(
            prof(r"Documents\P"),
            vec![
                dir(prof(r"Documents\P")),
                dir(prof(r"Documents\P\Sub")),
                file(prof(r"Documents\P\Sub\x")),
            ],
        )
        .tree(
            prof(r"Documents\P\Sub"),
            vec![
                dir(prof(r"Documents\P\Sub")),
                dir(prof(r"Documents\P\Sub\x")),
            ],
        );
    let out = run(&case, &fake);
    let (a, b) = (out.app("Outer"), out.app("Inner"));
    assert_eq!(a.strategy, AppStrategy::CopyWhole);
    assert_kind_changed(b);
    assert_eq!(out.built.items.len(), 3, "chỉ cây của app trước");
    assert_eq!(a.install_tree, InstallTree { files: 1, dirs: 2 });
    assert!(b.components.is_empty());
}

/// Mục quy tắc khác loại với mục đã có cùng đường dẫn: bỏ, không dùng lại mã, ghi chú (nhạy cảm nếu quy tắc nhạy cảm).
#[test]
fn rule_item_of_other_kind_is_dropped_with_note() {
    for sensitive in [false, true] {
        let mut r = rule("Cfg", "Cfg*", &[r"%USERPROFILE%\.cfg\"], &[]);
        r.sensitive = sensitive;
        let case = Case {
            apps: vec![app("Cfg Tool", None, None)],
            rules: vec![r],
            existing: vec![dir(prof(".cfg")), file(prof(r".cfg\x"))],
            ..Default::default()
        };
        let fake = Fake::default().target(
            prof(".cfg"),
            vec![
                dir(prof(".cfg")),
                dir(prof(r".cfg\x")),
                file(prof(r".cfg\a.txt")),
            ],
        );
        let out = run(&case, &fake);
        let a = out.app("Cfg Tool");
        assert_eq!(out.built.items.len(), 1, "chỉ a.txt mới");
        assert!(a.components.contains(&ItemId(0)));
        assert!(
            !a.components.contains(&ItemId(1)),
            "không mang mã của tệp x"
        );
        let note = if sensitive {
            tos_apps::build::NOTE_ITEM_CLASH_DROPPED_SENSITIVE
        } else {
            tos_apps::build::NOTE_ITEM_CLASH_DROPPED
        };
        assert!(a.notes.iter().any(|n| n == note), "{:?}", a.notes);
    }
}
