//! P5-1a: phần tầng B của `AppRecord` (ADR 0014 mục 7, 8, 9) trên dữ liệu giả, mọi nền tảng.
//!
//! Bản giả [`Fake`] của `TierBSource` so đường dẫn theo thành phần, không phân biệt hoa thường, và chặn `~`, ký tự điều
//! khiển như guard W0.

use std::collections::BTreeMap;

use serde_json::json;
use tos_apps::scan::{ScannedApp, Scope};
use tos_apps::tier_b::{
    DriverScan, FoundComponent, MAIN_EXE_EXCLUDED, NOTE_COMPONENTS_UNREADABLE,
    NOTE_DRIVERS_UNREADABLE, NOTE_MAIN_EXE_NOT_PE, NOTE_NO_INSTALL_DIR, NOTE_NO_MAIN_EXE,
    NOTE_SHARED_COMPONENT, TierBParts, TierBSource, assemble, install_dir_unmapped,
    main_exe_excluded, parse_display_icon,
};
use tos_model::{
    AppBlock, AppSource, Arch, Collected, DirItem, FileItem, InstallTree, ItemKind, LogicalPath,
    PathRoot, SettingItem, SettingKind, Sid,
};

// ---------------------------------------------------------------------------------------------
// Bản giả

fn sid() -> Sid {
    Sid("S-1-5-21-1-2-3-1001".into())
}

fn pf(rel: &str) -> LogicalPath {
    LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
}

fn rel_under(prefix: &str, rel: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let p: Vec<String> = prefix.split('\\').map(str::to_lowercase).collect();
    let r: Vec<String> = rel.split('\\').map(str::to_lowercase).collect();
    r.len() >= p.len() && r[..p.len()] == p[..]
}

fn under(path: &LogicalPath, dir: &LogicalPath) -> bool {
    path.root == dir.root
        && (dir.rel.is_empty() || (!path.rel.is_empty() && rel_under(&dir.rel, &path.rel)))
}

#[derive(Default)]
struct Fake {
    /// Thành phần và các file thật mà nó trỏ vào.
    components: Vec<(Collected, Vec<LogicalPath>)>,
    /// Thành phần collector trả kèm thư mục cài không có trong danh sách đã hỏi.
    stray: Vec<FoundComponent>,
    components_err: bool,
    drivers: BTreeMap<String, Result<DriverScan, String>>,
    pe: Vec<(LogicalPath, Arch)>,
}

impl Fake {
    fn with(mut self, item: Collected, targets: &[LogicalPath]) -> Self {
        self.components.push((item, targets.to_vec()));
        self
    }
}

impl TierBSource for Fake {
    fn components_in(&self, install_dirs: &[LogicalPath]) -> Result<Vec<FoundComponent>, String> {
        if self.components_err {
            return Err("access denied SECRET".into());
        }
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
        out.extend(self.stray.iter().cloned());
        Ok(out)
    }

    fn drivers_in(&self, install_dir: &LogicalPath) -> Result<DriverScan, String> {
        self.drivers
            .get(&install_dir.rel.to_lowercase())
            .cloned()
            .unwrap_or_else(|| Ok(DriverScan::default()))
    }

    fn pe_arch(&self, file: &LogicalPath) -> Option<Arch> {
        self.pe
            .iter()
            .find(|(p, _)| under(p, file) && under(file, p))
            .map(|(_, a)| *a)
    }

    fn resolve_under(&self, raw: &str, install_dir: &LogicalPath) -> Option<LogicalPath> {
        if raw.contains('~') || raw.chars().any(char::is_control) {
            return None;
        }
        let lower = raw.to_lowercase();
        let roots = [
            (r"c:\program files (x86)\", PathRoot::ProgramFilesX86),
            (r"c:\program files\", PathRoot::ProgramFiles),
            (r"c:\users\an\", PathRoot::Profile(sid())),
        ];
        let (root, rel) = roots
            .iter()
            .find(|(p, _)| lower.starts_with(p))
            .map(|(p, r)| (r.clone(), &raw[p.len()..]))?;
        let lp = LogicalPath::new(root, rel).ok()?;
        under(&lp, install_dir).then_some(lp)
    }

    fn is_under(&self, path: &LogicalPath, dir: &LogicalPath) -> bool {
        under(path, dir)
    }
}

// ---------------------------------------------------------------------------------------------
// Dữ liệu

fn app(icon: Option<&str>) -> ScannedApp {
    ScannedApp {
        name: "Acme".into(),
        version: Some("1.0".into()),
        publisher: Some("Acme Corp".into()),
        install_location: Some(r"C:\Program Files\Acme".into()),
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

fn comp(kind: SettingKind, name: &str) -> Collected {
    Collected {
        owner: None,
        kind: ItemKind::Setting(SettingItem {
            kind,
            name: name.into(),
            payload: json!({ "password": "SECRET-123", "exe": r"C:\Program Files\Acme\SECRET.exe" }),
            streams: vec![],
        }),
    }
}

fn names(parts: &TierBParts) -> Vec<(SettingKind, String)> {
    parts
        .components
        .iter()
        .map(|c| match &c.kind {
            ItemKind::Setting(s) => (s.kind, s.name.clone()),
            _ => panic!("không phải Setting"),
        })
        .collect()
}

/// Cây chuẩn của Acme: thư mục, một exe chính, một exe gỡ, thư mục con có DLL.
fn acme_tree() -> Vec<ItemKind> {
    vec![
        dir(pf("Acme")),
        file(pf(r"Acme\acme.exe")),
        file(pf(r"Acme\unins000.exe")),
        dir(pf(r"Acme\bin")),
        file(pf(r"Acme\bin\core.dll")),
    ]
}

fn run(
    fake: &Fake,
    a: &ScannedApp,
    d: &LogicalPath,
    all: &[LogicalPath],
    tree: &[ItemKind],
) -> TierBParts {
    assemble(a, Some(d), all, tree, fake)
}

// ---------------------------------------------------------------------------------------------
// Thư mục cài không ánh xạ

#[test]
fn install_dir_mapping() {
    for (d, unmapped) in [
        (pf("Acme"), false),
        (
            LogicalPath::new(PathRoot::ProgramFilesX86, "Acme").unwrap(),
            false,
        ),
        (
            LogicalPath::new(PathRoot::Profile(sid()), r"AppData\Local\Acme").unwrap(),
            false,
        ),
        (
            LogicalPath::new(PathRoot::Drive('D'), r"Apps\X").unwrap(),
            true,
        ),
        (LogicalPath::new(PathRoot::Drive('C'), "X").unwrap(), true),
        (
            LogicalPath::new(PathRoot::ProgramData, "Acme").unwrap(),
            true,
        ),
        (pf(""), true),
        (
            LogicalPath::new(PathRoot::Profile(sid()), "").unwrap(),
            true,
        ),
    ] {
        assert_eq!(install_dir_unmapped(&d), unmapped, "{d:?}");
        let parts = run(&Fake::default(), &app(None), &d, &[], &[]);
        assert_eq!(
            parts.blocks.contains(&AppBlock::InstallDirUnmapped),
            unmapped,
            "{d:?}"
        );
    }
}

#[test]
fn no_install_dir() {
    let parts = assemble(&app(None), None, &[], &acme_tree(), &Fake::default());
    assert!(parts.components.is_empty());
    assert_eq!(parts.main_exe, None);
    assert_eq!(parts.install_tree, InstallTree::default());
    assert_eq!(parts.arch, Some(Arch::X64));
    assert_eq!(parts.notes, [NOTE_NO_INSTALL_DIR]);
}

// ---------------------------------------------------------------------------------------------
// Gắn thành phần

#[test]
fn app_prefix_does_not_match_apple() {
    let fake = Fake::default()
        .with(comp(SettingKind::Service, "AppSvc"), &[pf(r"App\svc.exe")])
        .with(
            comp(SettingKind::Service, "AppleSvc"),
            &[pf(r"Apple\svc.exe")],
        );
    let all = [pf("App"), pf("Apple")];
    let tree = vec![
        dir(pf("App")),
        file(pf(r"App\app.exe")),
        dir(pf("Apple")),
        file(pf(r"Apple\apple.exe")),
        file(pf(r"Apple\b.exe")),
    ];
    let parts = run(&fake, &app(None), &pf("App"), &all, &tree);
    assert_eq!(names(&parts), [(SettingKind::Service, "AppSvc".into())]);
    assert_eq!(parts.install_tree, InstallTree { files: 1, dirs: 1 });
    assert_eq!(parts.main_exe, Some(pf(r"App\app.exe")));

    let parts = run(&fake, &app(None), &pf("Apple"), &all, &tree);
    assert_eq!(names(&parts), [(SettingKind::Service, "AppleSvc".into())]);
    assert_eq!(parts.install_tree, InstallTree { files: 2, dirs: 1 });
}

#[test]
fn case_insensitive_match() {
    let fake = Fake::default().with(comp(SettingKind::Shortcut, "Acme"), &[pf(r"ACME\Acme.EXE")]);
    let parts = run(&fake, &app(None), &pf("acme"), &[], &acme_tree());
    assert_eq!(names(&parts), [(SettingKind::Shortcut, "Acme".into())]);
    assert_eq!(parts.install_tree, InstallTree { files: 3, dirs: 2 });
    assert_eq!(parts.main_exe, Some(pf(r"Acme\acme.exe")));
}

#[test]
fn other_apps_components_are_dropped() {
    let mut fake = Fake::default()
        .with(
            comp(SettingKind::Service, "AcmeSvc"),
            &[pf(r"Acme\svc.exe")],
        )
        .with(
            comp(SettingKind::ScheduledTask, "OtherTask"),
            &[pf(r"Other\o.exe")],
        );
    // Collector trả thêm thành phần gắn với thư mục không ai hỏi: bỏ.
    fake.stray.push(FoundComponent {
        item: comp(SettingKind::ClassRegistration, "Stray"),
        install_dir: pf("Stray"),
    });
    let parts = run(
        &fake,
        &app(None),
        &pf("Acme"),
        &[pf("Acme"), pf("Other")],
        &acme_tree(),
    );
    assert_eq!(names(&parts), [(SettingKind::Service, "AcmeSvc".into())]);
    assert!(!parts.notes.iter().any(|n| n == NOTE_SHARED_COMPONENT));

    // Không có thành phần nào trỏ vào Acme.
    let fake = Fake::default().with(
        comp(SettingKind::Service, "OtherSvc"),
        &[pf(r"Other\o.exe")],
    );
    let parts = run(&fake, &app(None), &pf("Acme"), &[pf("Other")], &acme_tree());
    assert!(parts.components.is_empty());
}

#[test]
fn nested_apps_attach_to_deepest() {
    let fake = Fake::default()
        .with(
            comp(SettingKind::Service, "PluginSvc"),
            &[pf(r"Acme\Plugin\p.exe")],
        )
        .with(comp(SettingKind::Service, "AcmeSvc"), &[pf(r"Acme\a.exe")])
        .with(
            comp(SettingKind::ScheduledTask, "Mixed"),
            &[pf(r"Acme\a.exe"), pf(r"Acme\Plugin\p.exe")],
        );
    let all = [pf("Acme"), pf(r"Acme\Plugin")];
    let parts = run(&fake, &app(None), &pf("Acme"), &all, &acme_tree());
    assert_eq!(names(&parts), [(SettingKind::Service, "AcmeSvc".into())]);
    let parts = run(&fake, &app(None), &pf(r"Acme\Plugin"), &all, &[]);
    assert_eq!(
        names(&parts),
        [
            (SettingKind::Service, "PluginSvc".into()),
            (SettingKind::ScheduledTask, "Mixed".into()),
        ]
    );
    assert!(!parts.notes.iter().any(|n| n == NOTE_SHARED_COMPONENT));
}

#[test]
fn component_in_two_unrelated_apps_goes_nowhere() {
    let fake = Fake::default().with(
        comp(SettingKind::ScheduledTask, "Both"),
        &[pf(r"Acme\a.exe"), pf(r"Other\o.exe")],
    );
    let all = [pf("Acme"), pf("Other")];
    for d in &all {
        let parts = run(&fake, &app(None), d, &all, &[]);
        assert!(parts.components.is_empty(), "{d:?}");
        assert!(parts.notes.iter().any(|n| n == NOTE_SHARED_COMPONENT));
    }
}

#[test]
fn components_dedup_by_kind_and_name() {
    let fake = Fake::default()
        .with(comp(SettingKind::Service, "Acme"), &[pf(r"Acme\a.exe")])
        .with(comp(SettingKind::Service, "Acme"), &[pf(r"Acme\b.exe")])
        .with(comp(SettingKind::Shortcut, "Acme"), &[pf(r"Acme\a.exe")]);
    let parts = run(&fake, &app(None), &pf("Acme"), &[], &acme_tree());
    assert_eq!(
        names(&parts),
        [
            (SettingKind::Service, "Acme".into()),
            (SettingKind::Shortcut, "Acme".into()),
        ]
    );
}

#[test]
fn non_tier_b_items_are_dropped() {
    let fake = Fake::default()
        .with(comp(SettingKind::EnvVar, "PATH"), &[pf(r"Acme\a.exe")])
        .with(
            Collected {
                owner: None,
                kind: file(pf(r"Acme\a.exe")),
            },
            &[pf(r"Acme\a.exe")],
        );
    let parts = run(&fake, &app(None), &pf("Acme"), &[], &acme_tree());
    assert!(parts.components.is_empty());
}

#[test]
fn components_error_blocks_copy_whole() {
    let fake = Fake {
        components_err: true,
        ..Fake::default()
    };
    let parts = run(&fake, &app(None), &pf("Acme"), &[], &acme_tree());
    assert!(parts.components.is_empty());
    assert!(parts.notes.iter().any(|n| n == NOTE_COMPONENTS_UNREADABLE));
    assert_eq!(parts.blocks, [AppBlock::ComponentsUnreadable]);
    assert!(tos_apps::classify::forbids_copy_whole(&parts.blocks));
    assert!(!tos_apps::classify::forces_red(&parts.blocks));
    // Lỗi của collector không lọt vào ghi chú.
    assert!(!format!("{parts:?}").contains("SECRET"));

    // Đọc được → không chặn.
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &acme_tree());
    assert!(parts.blocks.is_empty());
    assert!(!parts.notes.iter().any(|n| n == NOTE_COMPONENTS_UNREADABLE));
}

// ---------------------------------------------------------------------------------------------
// Driver

fn with_driver(scan: Result<DriverScan, String>) -> Fake {
    let mut fake = Fake::default();
    fake.drivers.insert("acme".into(), scan);
    fake
}

#[test]
fn drivers_block() {
    let none = run(
        &with_driver(Ok(DriverScan::default())),
        &app(None),
        &pf("Acme"),
        &[],
        &acme_tree(),
    );
    assert!(!none.blocks.contains(&AppBlock::Driver));

    let named = DriverScan {
        drivers: vec!["acmeflt".into()],
        has_sys_file: false,
    };
    let parts = run(
        &with_driver(Ok(named)),
        &app(None),
        &pf("Acme"),
        &[],
        &acme_tree(),
    );
    assert_eq!(parts.blocks, [AppBlock::Driver]);

    let sys = DriverScan {
        drivers: vec![],
        has_sys_file: true,
    };
    let parts = run(
        &with_driver(Ok(sys)),
        &app(None),
        &pf("Acme"),
        &[],
        &acme_tree(),
    );
    assert_eq!(parts.blocks, [AppBlock::Driver]);
}

#[test]
fn sys_file_in_subdirectory_of_tree_blocks() {
    let mut tree = acme_tree();
    tree.push(dir(pf(r"Acme\drivers\x64")));
    tree.push(file(pf(r"Acme\drivers\x64\AcmeFlt.SYS")));
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &tree);
    assert_eq!(parts.blocks, [AppBlock::Driver]);

    // `.sys` ngoài thư mục cài, hay tên chỉ chứa "sys" → không chặn.
    let mut tree = acme_tree();
    tree.push(file(pf(r"Other\flt.sys")));
    tree.push(file(pf(r"Acme\sysinfo.dll")));
    tree.push(file(pf(r"Acme\.sys")));
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &tree);
    assert!(parts.blocks.is_empty(), "{:?}", parts.blocks);
}

#[test]
fn drivers_error_counts_as_driver() {
    let parts = run(
        &with_driver(Err("SECRET".into())),
        &app(None),
        &pf("Acme"),
        &[],
        &acme_tree(),
    );
    assert_eq!(parts.blocks, [AppBlock::Driver]);
    assert!(parts.notes.iter().any(|n| n == NOTE_DRIVERS_UNREADABLE));
    assert!(!format!("{parts:?}").contains("SECRET"));
}

// ---------------------------------------------------------------------------------------------
// install_tree

#[test]
fn install_tree_counts_dir_itself_and_ignores_outside() {
    let mut tree = acme_tree();
    tree.push(dir(pf("Other")));
    tree.push(file(pf(r"Other\x.exe")));
    tree.push(dir(pf("")));
    tree.push(ItemKind::Setting(SettingItem {
        kind: SettingKind::Shortcut,
        name: "x".into(),
        payload: json!({}),
        streams: vec![],
    }));
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &tree);
    assert_eq!(parts.install_tree, InstallTree { files: 3, dirs: 2 });
}

#[test]
fn empty_tree() {
    let parts = run(
        &Fake::default(),
        &app(Some(r"C:\Program Files\Acme\acme.exe")),
        &pf("Acme"),
        &[],
        &[],
    );
    assert_eq!(parts.install_tree, InstallTree::default());
    assert_eq!(parts.main_exe, None);
    assert!(parts.notes.iter().any(|n| n == NOTE_NO_MAIN_EXE));
    assert_eq!(parts.arch, Some(Arch::X64));
}

// ---------------------------------------------------------------------------------------------
// main_exe bước 2, 3

#[test]
fn single_root_exe_after_exclusions() {
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &acme_tree());
    assert_eq!(parts.main_exe, Some(pf(r"Acme\acme.exe")));
    assert!(!parts.notes.iter().any(|n| n == NOTE_NO_MAIN_EXE));
}

#[test]
fn two_root_exes_give_none() {
    let mut tree = acme_tree();
    tree.push(file(pf(r"Acme\tool.exe")));
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &tree);
    assert_eq!(parts.main_exe, None);
    assert!(parts.notes.iter().any(|n| n == NOTE_NO_MAIN_EXE));
}

#[test]
fn root_exe_is_not_recursive() {
    let tree = vec![
        dir(pf("Acme")),
        dir(pf(r"Acme\bin")),
        file(pf(r"Acme\bin\acme.exe")),
        file(pf(r"Acme\readme.txt")),
        file(pf(r"Acme\acme.exe.config")),
    ];
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &tree);
    assert_eq!(parts.main_exe, None);
}

#[test]
fn each_excluded_name_is_skipped() {
    for (name, excluded) in [
        ("unins000.exe", true),
        ("Setup.exe", true),
        ("AcmeInstaller.exe", true),
        ("update.exe", true),
        ("AcmeUpdater.EXE", true),
        ("CrashSender.exe", true),
        ("acme_helper.exe", true),
        ("BugReport.exe", true),
        ("acme.exe", false),
        ("Acme.EXE", false),
    ] {
        assert_eq!(main_exe_excluded(name), excluded, "{name}");
        let tree = vec![dir(pf("Acme")), file(pf(&format!(r"Acme\{name}")))];
        let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &tree);
        let want = (!excluded).then(|| pf(&format!(r"Acme\{name}")));
        assert_eq!(parts.main_exe, want, "{name}");
    }
    for x in MAIN_EXE_EXCLUDED {
        assert!(
            main_exe_excluded(&format!("a{}b.exe", x.to_uppercase())),
            "{x}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// arch

#[test]
fn arch_from_pe_of_main_exe() {
    let mut fake = Fake::default();
    fake.pe.push((pf(r"Acme\acme.exe"), Arch::Arm64));
    let parts = run(&fake, &app(None), &pf("Acme"), &[], &acme_tree());
    assert_eq!(parts.arch, Some(Arch::Arm64));
    assert!(!parts.notes.iter().any(|n| n == NOTE_MAIN_EXE_NOT_PE));

    // Có main_exe nhưng không đọc được PE: giữ kiến trúc theo quét, ghi chú.
    let parts = run(&Fake::default(), &app(None), &pf("Acme"), &[], &acme_tree());
    assert_eq!(parts.arch, Some(Arch::X64));
    assert!(parts.notes.iter().any(|n| n == NOTE_MAIN_EXE_NOT_PE));

    // Không có main_exe: giữ kiến trúc theo quét.
    let mut a = app(None);
    a.arch = None;
    let parts = run(&fake, &a, &pf("Acme"), &[], &[]);
    assert_eq!(parts.arch, None);
}

// ---------------------------------------------------------------------------------------------
// DisplayIcon

#[test]
fn display_icon_table() {
    // Hai exe ở gốc: bước 2 không chọn được, nên main_exe chỉ đến từ DisplayIcon.
    let mut tree = acme_tree();
    tree.push(file(pf(r"Acme\tool.exe")));
    tree.push(file(pf(r"Acme\acme.ico")));
    tree.push(file(pf(r"Acme\bin\Acme Core.exe")));
    let exe = Some(pf(r"Acme\acme.exe"));
    let core = Some(pf(r"Acme\bin\Acme Core.exe"));
    let cases: &[(&str, Option<&str>, Option<LogicalPath>)] = &[
        // (DisplayIcon, kết quả parse_display_icon, main_exe mong đợi)
        (
            r"C:\Program Files\Acme\acme.exe,0",
            Some(r"C:\Program Files\Acme\acme.exe"),
            exe.clone(),
        ),
        (
            r"C:\Program Files\Acme\acme.exe,-101",
            Some(r"C:\Program Files\Acme\acme.exe"),
            exe.clone(),
        ),
        (
            r#""C:\Program Files\Acme\acme.exe""#,
            Some(r"C:\Program Files\Acme\acme.exe"),
            exe.clone(),
        ),
        (
            r#""C:\Program Files\Acme\acme.exe",0"#,
            Some(r"C:\Program Files\Acme\acme.exe"),
            exe.clone(),
        ),
        (
            r#" "C:\Program Files\Acme\acme.exe" , 0 "#,
            Some(r"C:\Program Files\Acme\acme.exe"),
            exe.clone(),
        ),
        (
            r"C:\PROGRAM FILES\ACME\ACME.EXE",
            Some(r"C:\PROGRAM FILES\ACME\ACME.EXE"),
            exe.clone(),
        ),
        (
            r"C:\Program Files\Acme\bin\Acme Core.exe,2",
            Some(r"C:\Program Files\Acme\bin\Acme Core.exe"),
            core,
        ),
        // Trỏ ra ngoài thư mục cài.
        (
            r"C:\Program Files\Other\o.exe",
            Some(r"C:\Program Files\Other\o.exe"),
            None,
        ),
        (
            r"C:\Program Files\Acme\..\Other\o.exe",
            Some(r"C:\Program Files\Acme\..\Other\o.exe"),
            None,
        ),
        // Không có trong cây.
        (
            r"C:\Program Files\Acme\missing.exe",
            Some(r"C:\Program Files\Acme\missing.exe"),
            None,
        ),
        (r"C:\Program Files\Acme\acme.ico", None, None),
        (r"C:\Program Files\Acme\bin\core.dll,0", None, None),
        // `~` hợp lệ về chữ, guard (resolve_under) chặn.
        (
            r"C:\PROGRA~1\Acme\acme.exe",
            Some(r"C:\PROGRA~1\Acme\acme.exe"),
            None,
        ),
        (r"\\server\share\Acme\acme.exe", None, None),
        (r"\\?\C:\Program Files\Acme\acme.exe", None, None),
        (r"\\.\C:\Program Files\Acme\acme.exe", None, None),
        (r"\??\C:\Program Files\Acme\acme.exe", None, None),
        (r"%ProgramFiles%\Acme\acme.exe", None, None),
        (r"C:\Program Files\Acme\%x%.exe", None, None),
        ("", None, None),
        ("   ", None, None),
        (",0", None, None),
        (r#""C:\Program Files\Acme\acme.exe"#, None, None),
        ("C:\\Program Files\\Acme\\ac\tme.exe", None, None),
        (r"acme.exe", None, None),
        (r"C:acme.exe", None, None),
        (r"C:\Program Files\Acme\acme.exe,1a", None, None),
    ];
    for (raw, parsed, want) in cases {
        assert_eq!(parse_display_icon(raw), *parsed, "parse {raw:?}");
        let parts = run(&Fake::default(), &app(Some(raw)), &pf("Acme"), &[], &tree);
        assert_eq!(&parts.main_exe, want, "main_exe {raw:?}");
        assert_eq!(
            parts.notes.iter().any(|n| n == NOTE_NO_MAIN_EXE),
            want.is_none(),
            "{raw:?}"
        );
    }
}

#[test]
fn display_icon_wins_over_root_exe_and_falls_back() {
    // DisplayIcon trỏ vào exe trong thư mục con: thắng exe duy nhất ở gốc.
    let mut tree = acme_tree();
    tree.push(file(pf(r"Acme\bin\real.exe")));
    let parts = run(
        &Fake::default(),
        &app(Some(r"C:\Program Files\Acme\bin\real.exe,0")),
        &pf("Acme"),
        &[],
        &tree,
    );
    assert_eq!(parts.main_exe, Some(pf(r"Acme\bin\real.exe")));
    // DisplayIcon không đạt (ngoài thư mục cài) → bước 2.
    let parts = run(
        &Fake::default(),
        &app(Some(r"C:\Windows\System32\shell32.dll,-3")),
        &pf("Acme"),
        &[],
        &tree,
    );
    assert_eq!(parts.main_exe, Some(pf(r"Acme\acme.exe")));
}

// ---------------------------------------------------------------------------------------------
// ADR 0008

#[test]
fn debug_hides_payload() {
    let fake = Fake::default()
        .with(comp(SettingKind::Service, "AcmeSvc"), &[pf(r"Acme\a.exe")])
        .with(
            comp(SettingKind::ClassRegistration, "Acme.Doc"),
            &[pf(r"Acme\a.exe")],
        );
    let parts = run(&fake, &app(None), &pf("Acme"), &[], &acme_tree());
    assert_eq!(parts.components.len(), 2);
    let dbg = format!("{parts:?} {parts:#?}");
    assert!(!dbg.contains("SECRET"), "{dbg}");
    assert!(dbg.contains("AcmeSvc"));
    assert!(parts.notes.iter().all(|n| !n.contains("SECRET")));
}
