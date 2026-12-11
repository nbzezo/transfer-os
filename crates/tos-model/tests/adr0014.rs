//! ADR 0014 mục 1, 2.2, 2.4, 7, 9, 10: 4 `SettingKind` tầng B, trường tầng B của `AppRecord`, `AppChoice::launch_check`,
//! `LaunchOutcome`, `ModelError::UndoBlocked`, kiểm gói tầng B và `narrowed`.

use std::path::PathBuf;

use serde_json::json;
use tos_model::*;

fn pf(rel: &str) -> LogicalPath {
    LogicalPath::new(PathRoot::ProgramFiles, rel).unwrap()
}

fn item(id: u64, kind: ItemKind) -> Item {
    Item {
        id: ItemId(id),
        group: "App".into(),
        context: RunContext::Admin,
        owner: None,
        kind,
    }
}

fn dir(id: u64, rel: &str) -> Item {
    item(
        id,
        ItemKind::Directory(DirItem {
            path: pf(rel),
            attributes: 0,
            sddl: None,
        }),
    )
}

fn file(id: u64, rel: &str) -> Item {
    item(
        id,
        ItemKind::File(FileItem {
            path: pf(rel),
            size: 1,
            attributes: 0,
            created_ft: 0,
            modified_ft: 0,
            sddl: None,
            alt_streams: vec![],
            blake3: None,
        }),
    )
}

fn setting(id: u64, kind: SettingKind) -> Item {
    item(
        id,
        ItemKind::Setting(SettingItem {
            kind,
            name: "AppSvc".into(),
            payload: json!({}),
            streams: vec![],
        }),
    )
}

/// App chép nguyên khối: thư mục `Vendor\App` (mục 1), exe (2), dll (3), service (4).
fn app() -> AppRecord {
    AppRecord {
        id: AppId(1),
        name: "App".into(),
        version: Some("1.0".into()),
        publisher: Some("Vendor".into()),
        install_dir: Some(pf(r"Vendor\App")),
        sources: vec![AppSource::UninstallKey],
        winget_id: None,
        tier: Tier::Yellow,
        reasons: vec![],
        strategy: AppStrategy::CopyWhole,
        components: vec![ItemId(1), ItemId(2), ItemId(3), ItemId(4)],
        scope: Some(InstallScope::Machine),
        arch: Some(Arch::X64),
        winget_match: None,
        rule: None,
        guessed: vec![],
        sensitive: vec![],
        blocks: vec![],
        notes: vec![],
        runtimes: vec!["Microsoft.VCRedist.2015+.x64".into()],
        main_exe: Some(pf(r"Vendor\App\app.exe")),
        install_tree: InstallTree { files: 2, dirs: 1 },
    }
}

fn manifest(items: Vec<Item>, apps: Vec<AppRecord>) -> Manifest {
    Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id: "7c1e0a52d9f04b1c".into(),
        created_unix: 1_765_000_000,
        source: MachineInfo {
            hostname: "MAY-CU".into(),
            os_product: "Windows 11 Pro".into(),
            os_build: 26100,
            os_display_version: "24H2".into(),
            arch: Arch::X64,
            locale: "vi-VN".into(),
        },
        users: vec![],
        items,
        apps,
    }
}

fn items() -> Vec<Item> {
    vec![
        dir(1, r"Vendor\App"),
        file(2, r"Vendor\App\app.exe"),
        file(3, r"Vendor\App\core.dll"),
        setting(4, SettingKind::Service),
    ]
}

fn good() -> Manifest {
    manifest(items(), vec![app()])
}

fn rejected(m: &Manifest) -> String {
    m.check_apps().unwrap_err().to_string()
}

#[test]
fn tier_b_setting_kinds_use_snake_case() {
    for (k, s) in [
        (SettingKind::Service, "service"),
        (SettingKind::ScheduledTask, "scheduled_task"),
        (SettingKind::Shortcut, "shortcut"),
        (SettingKind::ClassRegistration, "class_registration"),
    ] {
        assert_eq!(serde_json::to_value(k).unwrap(), json!(s));
        assert_eq!(serde_json::from_value::<SettingKind>(json!(s)).unwrap(), k);
        assert!(k.is_tier_b());
    }
    assert!(!SettingKind::Credential.is_tier_b());
}

#[test]
fn new_enum_variants_serialize() {
    assert_eq!(
        serde_json::to_value(AppBlock::InstallDirUnmapped).unwrap(),
        json!("install_dir_unmapped")
    );
    assert_eq!(
        serde_json::to_value(AppBlock::ComponentsUnreadable).unwrap(),
        json!("components_unreadable")
    );
    assert_eq!(
        serde_json::from_value::<AppBlock>(json!("components_unreadable")).unwrap(),
        AppBlock::ComponentsUnreadable
    );
    assert_eq!(
        serde_json::to_value(AppOutcome::Copied).unwrap(),
        json!("copied")
    );
    assert_eq!(
        serde_json::to_value(AppOutcome::CopiedPartly).unwrap(),
        json!("copied_partly")
    );
    assert_eq!(
        serde_json::to_value(CheckCode::CopyBlocked).unwrap(),
        json!("copy_blocked")
    );
    // Thứ tự khai báo là thứ tự sắp xếp của `Preflight`: mã mới đứng sau `Winget`.
    assert!(CheckCode::Winget < CheckCode::CopyBlocked);
}

#[test]
fn launch_outcome_round_trips() {
    for (o, j) in [
        (LaunchOutcome::Running, json!({"status": "running"})),
        (
            LaunchOutcome::Exited { code: 0 },
            json!({"status": "exited", "code": 0}),
        ),
        (
            LaunchOutcome::StartFailed { win32: 740 },
            json!({"status": "start_failed", "win32": 740}),
        ),
    ] {
        assert_eq!(serde_json::to_value(o).unwrap(), j);
        assert_eq!(serde_json::from_value::<LaunchOutcome>(j).unwrap(), o);
    }
    assert_eq!(LAUNCH_TIMEOUT_SECS, 15);
}

/// `AppResult` của ADR 0013 (thiếu `launch`) đọc được; `None` không ghi ra.
#[test]
fn app_result_launch_is_optional() {
    let old = json!({
        "app": 1, "name": "App", "outcome": "copied", "message": null, "exit_code": null, "attempts": 0
    });
    let r: AppResult = serde_json::from_value(old).unwrap();
    assert_eq!(r.launch, None);
    assert!(serde_json::to_value(&r).unwrap().get("launch").is_none());
    let with = AppResult {
        launch: Some(LaunchOutcome::Running),
        ..r
    };
    let back: AppResult = serde_json::from_value(serde_json::to_value(&with).unwrap()).unwrap();
    assert_eq!(back, with);
}

/// Plan cũ thiếu `launch_check`: mặc định bật.
#[test]
fn app_choice_launch_check_defaults_on() {
    let c: AppChoice = serde_json::from_value(json!({"app": 1, "strategy": "copy_whole"})).unwrap();
    assert!(c.launch_check);
    let off: AppChoice =
        serde_json::from_value(json!({"app": 1, "strategy": "copy_whole", "launch_check": false}))
            .unwrap();
    assert!(!off.launch_check);
}

/// Gói ADR 0013 (thiếu trường tầng B) đọc được: rỗng, `install_tree` = 0, không ghi `runtimes`/`main_exe` ra.
#[test]
fn record_without_tier_b_fields_reads_with_defaults() {
    let old = json!({
        "id": 4, "name": "Zalo", "version": "24.1", "publisher": "VNG", "install_dir": null,
        "sources": ["uninstall_key"], "winget_id": "VNG.ZaloPC", "tier": "green",
        "reasons": [], "strategy": "reinstall", "components": []
    });
    let a: AppRecord = serde_json::from_value(old).unwrap();
    assert!(a.runtimes.is_empty());
    assert_eq!(a.main_exe, None);
    assert_eq!(a.install_tree, InstallTree { files: 0, dirs: 0 });
    let out = serde_json::to_value(&a).unwrap();
    assert!(out.get("runtimes").is_none() && out.get("main_exe").is_none());
    assert_eq!(out["install_tree"], json!({"files": 0, "dirs": 0}));
    let back: AppRecord = serde_json::from_value(out).unwrap();
    assert_eq!(back, a);
}

#[test]
fn tier_b_record_round_trips_and_passes() {
    let m = good();
    let back: Manifest = serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
    assert_eq!(back, m);
    m.check_apps().unwrap();
}

#[test]
fn undo_blocked_displays_reason() {
    let e = ModelError::UndoBlocked {
        reason: "dịch vụ AppSvc còn chạy: dừng nó rồi chạy lại hoàn tác".into(),
        keep: vec![PathBuf::from(r"c:\program files\vendor\app")],
    };
    assert_eq!(
        e.to_string(),
        "dịch vụ AppSvc còn chạy: dừng nó rồi chạy lại hoàn tác"
    );
    let ModelError::UndoBlocked { keep, .. } = e else {
        unreachable!()
    };
    assert_eq!(keep.len(), 1);
}

#[test]
fn apply_context_defaults_to_create_phase() {
    let c = ApplyContext::default();
    assert_eq!(c.phase, ApplyPhase::Create);
    assert!(c.app_files.is_empty() && c.install_dir.is_none());
    assert!(c.package_id.is_empty() && c.run_id.is_empty());
}

/// Gói bản < 3 không được mang phần tầng B (ADR 0014 mục 10).
#[test]
fn old_schema_rejects_tier_b_parts() {
    let mut m = good();
    m.schema_version = 2;
    assert!(rejected(&m).contains("gói bản cũ"));

    let mut m = manifest(vec![dir(1, "X"), setting(4, SettingKind::Service)], vec![]);
    m.schema_version = 2;
    assert!(rejected(&m).contains("gói bản cũ có cài đặt"));

    let mut a = app();
    a.strategy = AppStrategy::Reinstall;
    a.winget_id = Some("Vendor.App".into());
    a.components = vec![];
    a.main_exe = None;
    a.install_tree = InstallTree::default();
    let mut m = manifest(vec![dir(1, "X")], vec![a]);
    m.schema_version = 2;
    assert!(rejected(&m).contains("gói bản cũ có trường"));
}

#[test]
fn check_rejects_each_tier_b_rule() {
    type Edit = fn(&mut Manifest);
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "quá 8 runtime",
            |m| m.apps[0].runtimes = (0..9).map(|i| format!("Vendor.Rt{i}")).collect(),
            "quá nhiều runtime",
        ),
        (
            "runtime trùng (khác hoa thường)",
            |m| {
                m.apps[0].runtimes = vec!["Vendor.Rt".into(), "vendor.rt".into()];
            },
            "runtime trùng",
        ),
        (
            "mã runtime sai dạng",
            |m| m.apps[0].runtimes = vec!["--force".into()],
            "mã runtime không hợp lệ",
        ),
        (
            "có lý do chặn mà CopyWhole",
            |m| m.apps[0].blocks = vec![AppBlock::InstallDirUnmapped],
            "có lý do chặn",
        ),
        (
            "không đọc được thành phần mà CopyWhole",
            |m| m.apps[0].blocks = vec![AppBlock::ComponentsUnreadable],
            "có lý do chặn",
        ),
        (
            "exe chính ngoài thư mục cài",
            |m| m.apps[0].main_exe = Some(pf(r"Vendor\Other\app.exe")),
            "exe chính",
        ),
        (
            "exe chính không phải thành phần",
            |m| m.apps[0].components.retain(|i| *i != ItemId(2)),
            "exe chính",
        ),
        (
            "exe chính mà không có thư mục cài",
            |m| m.apps[0].install_dir = None,
            "exe chính",
        ),
        (
            "install_tree nhỏ hơn số file",
            |m| m.apps[0].install_tree.files = 1,
            "số mục thư mục cài",
        ),
        (
            "install_tree nhỏ hơn số thư mục",
            |m| m.apps[0].install_tree.dirs = 0,
            "số mục thư mục cài",
        ),
        (
            "cài đặt tầng B không thuộc app nào",
            |m| m.apps[0].components.retain(|i| *i != ItemId(4)),
            "thuộc đúng một ứng dụng",
        ),
        (
            "cài đặt tầng B thuộc hai app",
            |m| {
                let mut b = m.apps[0].clone();
                b.id = AppId(2);
                b.strategy = AppStrategy::ManualOnly;
                b.install_dir = None;
                b.main_exe = None;
                b.components = vec![ItemId(4)];
                m.apps.push(b);
            },
            "thuộc đúng một ứng dụng",
        ),
        (
            "file trong thư mục cài không thuộc app",
            |m| {
                m.items.push(file(5, r"vendor\app\extra.dll"));
                m.apps[0].install_tree.files = 3;
            },
            "tệp trong thư mục cài",
        ),
        (
            "thành phần là thư mục cha của thư mục cài",
            |m| {
                m.items.push(dir(5, "Vendor"));
                m.apps[0].components.push(ItemId(5));
            },
            "thư mục cha",
        ),
        (
            "thành phần là chính gốc",
            |m| {
                m.items.push(dir(5, ""));
                m.apps[0].components.push(ItemId(5));
            },
            "thư mục gốc",
        ),
    ];
    for (name, edit, want) in cases {
        let mut m = good();
        edit(&mut m);
        let err = rejected(&m);
        assert!(err.contains(want), "{name}: {err}");
    }
}

/// So thư mục theo thành phần: `Vendor\App2` không nằm dưới `Vendor\App`; khác hoa thường vẫn là một.
#[test]
fn install_dir_compares_by_component() {
    let mut m = good();
    m.items.push(file(5, r"Vendor\App2\x.dll"));
    m.check_apps().unwrap();
    m.apps[0].main_exe = Some(pf(r"VENDOR\APP\app.exe"));
    // Exe khác hoa thường không khớp mục `File` nào (so `LogicalPath` nguyên văn).
    assert!(rejected(&m).contains("exe chính"));
}

/// App không chép nguyên khối không bị luật thư mục cài/tổ tiên ràng buộc, nhưng `runtimes`/`install_tree` vẫn kiểm.
#[test]
fn non_copy_whole_skips_copy_rules() {
    let mut m = good();
    m.apps[0].strategy = AppStrategy::ManualOnly;
    m.items.push(dir(5, "Vendor"));
    m.apps[0].components.push(ItemId(5));
    m.apps[0].blocks = vec![AppBlock::InstallDirUnmapped];
    m.check_apps().unwrap();
}

fn plan(m: &Manifest, selected: &[u64], strategy: AppStrategy) -> Plan {
    Plan {
        package_id: m.package_id.clone(),
        selected: selected.iter().map(|&i| ItemId(i)).collect(),
        user_map: vec![],
        apps: vec![AppChoice {
            app: AppId(1),
            strategy,
            launch_check: true,
        }],
        on_conflict: ConflictPolicy::KeepBoth,
    }
}

/// Bỏ chọn exe chính → không chạy thử; gói thu hẹp vẫn qua kiểm.
#[test]
fn narrowed_drops_unselected_main_exe() {
    let m = good();
    let mut a = app();
    a.strategy = AppStrategy::ManualOnly;
    let m = Manifest { apps: vec![a], ..m };
    let n = m
        .narrowed(&plan(&m, &[1, 3, 4], AppStrategy::ManualOnly))
        .unwrap();
    assert_eq!(n.apps[0].main_exe, None);
    n.check_apps().unwrap();
    let n = m
        .narrowed(&plan(&m, &[1, 2, 3, 4], AppStrategy::CopyWhole))
        .unwrap();
    assert_eq!(n.apps[0].main_exe, Some(pf(r"Vendor\App\app.exe")));
    n.check_apps().unwrap();
}

/// App bị bỏ (`Skip`) thì cài đặt tầng B của nó không đi theo gói, dù mục đã chọn.
#[test]
fn narrowed_drops_tier_b_settings_of_skipped_apps() {
    let m = good();
    let n = m
        .narrowed(&plan(&m, &[1, 2, 3, 4], AppStrategy::Skip))
        .unwrap();
    assert!(n.apps.is_empty());
    assert!(n.items.iter().all(|i| i.id != ItemId(4)));
    n.check_apps().unwrap();
}
