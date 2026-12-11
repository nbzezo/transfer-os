//! ADR 0013 mục 1, 2, 4.5: trường mới của `AppRecord`, `Manifest::check_apps`, `narrowed`, `Report::apps`,
//! `JournalAction::{AppInstallStarted, AppInstalled}`, `UninstallEntry`.

use serde_json::json;
use tos_model::*;

const SID: &str = "S-1-5-21-1-2-3-1001";

fn app(id: u64, components: &[u64]) -> AppRecord {
    AppRecord {
        runtimes: Default::default(),
        main_exe: Default::default(),
        install_tree: Default::default(),
        id: AppId(id),
        name: format!("App {id}"),
        version: None,
        publisher: None,
        install_dir: None,
        sources: vec![AppSource::UninstallKey],
        winget_id: Some("Vendor.App".into()),
        tier: Tier::Green,
        reasons: vec![],
        strategy: AppStrategy::Reinstall,
        components: components.iter().map(|&i| ItemId(i)).collect(),
        scope: Some(InstallScope::Machine),
        arch: Some(Arch::X64),
        winget_match: Some(WingetMatch {
            how: WingetHow::Rule,
            confidence: 90,
        }),
        rule: Some("App".into()),
        guessed: vec![],
        sensitive: vec![],
        blocks: vec![],
        notes: vec![],
    }
}

fn dir(id: u64, rel: &str) -> Item {
    Item {
        id: ItemId(id),
        group: "App".into(),
        context: RunContext::Admin,
        owner: None,
        kind: ItemKind::Directory(DirItem {
            path: LogicalPath::new(PathRoot::ProgramData, rel).unwrap(),
            attributes: 0,
            sddl: None,
        }),
    }
}

fn manifest(apps: Vec<AppRecord>) -> Manifest {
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
        users: vec![UserProfile {
            sid: Sid(SID.into()),
            account: r"MAY-CU\an".into(),
            profile_dir: r"C:\Users\an".into(),
            is_domain: false,
        }],
        items: vec![dir(1, "A"), dir(2, "B"), dir(3, "C")],
        apps,
    }
}

#[test]
fn install_scope_uses_adjacent_tag() {
    assert_eq!(
        serde_json::to_value(InstallScope::Machine).unwrap(),
        json!({"type": "machine"})
    );
    let user = InstallScope::User(Sid(SID.into()));
    assert_eq!(
        serde_json::to_value(&user).unwrap(),
        json!({"type": "user", "user": SID})
    );
    let back: InstallScope = serde_json::from_value(json!({"type": "user", "user": SID})).unwrap();
    assert_eq!(back, user);
}

/// Gói tạo trước ADR 0013: thiếu mọi trường mới, có `winget_id`. Đọc được, mặc định "không biết", qua kiểm.
#[test]
fn old_app_record_reads_and_passes() {
    let old = json!({
        "id": 4, "name": "Zalo", "version": "24.1", "publisher": "VNG", "install_dir": null,
        "sources": ["uninstall_key"], "winget_id": "VNG.ZaloPC", "tier": "green",
        "reasons": [], "strategy": "reinstall", "components": [1]
    });
    let a: AppRecord = serde_json::from_value(old).unwrap();
    assert_eq!(a.scope, None);
    assert_eq!(a.winget_match, None);
    assert!(a.guessed.is_empty() && a.sensitive.is_empty() && a.blocks.is_empty());
    manifest(vec![a.clone()]).check_apps().unwrap();
    // Không ghi lại trường rỗng: JSON giữ như bản cũ.
    let v = serde_json::to_value(&a).unwrap();
    for k in [
        "scope",
        "arch",
        "winget_match",
        "rule",
        "guessed",
        "sensitive",
        "blocks",
        "notes",
    ] {
        assert!(v.get(k).is_none(), "{k}");
    }
}

#[test]
fn new_fields_round_trip() {
    let mut a = app(1, &[1, 2, 3]);
    a.scope = Some(InstallScope::User(Sid(SID.into())));
    a.guessed = vec![ItemId(2)];
    a.sensitive = vec![ItemId(3)];
    a.blocks = vec![AppBlock::Packaged, AppBlock::MachineLicense];
    a.tier = Tier::Red;
    a.strategy = AppStrategy::ManualOnly;
    a.notes = vec!["Đăng nhập lại bằng mã QR.".into()];
    let v = serde_json::to_value(&a).unwrap();
    assert_eq!(v["winget_match"], json!({"how": "rule", "confidence": 90}));
    assert_eq!(v["blocks"], json!(["packaged", "machine_license"]));
    let back: AppRecord = serde_json::from_value(v).unwrap();
    assert_eq!(back, a);
    manifest(vec![a]).check_apps().unwrap();
}

#[test]
fn blocks_without_red_reason_keep_any_tier() {
    // Chỉ `Driver`, `Antivirus`, `MachineLicense` đòi `Red`; `Packaged`, `System` không ràng buộc mức.
    let mut a = app(1, &[1]);
    a.blocks = vec![AppBlock::Packaged, AppBlock::System];
    manifest(vec![a.clone()]).check_apps().unwrap();
    for b in [
        AppBlock::Driver,
        AppBlock::Antivirus,
        AppBlock::MachineLicense,
    ] {
        a.blocks = vec![b];
        a.tier = Tier::Red;
        a.strategy = AppStrategy::ManualOnly;
        manifest(vec![a.clone()]).check_apps().unwrap();
    }
}

#[test]
fn check_apps_rejects_each_rule() {
    type Edit = Box<dyn Fn(&mut Vec<AppRecord>)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("trùng", Box::new(|v| v.push(app(1, &[])))),
        ("đoán", Box::new(|v| v[0].guessed = vec![ItemId(9)])),
        ("nhạy cảm", Box::new(|v| v[0].sensitive = vec![ItemId(9)])),
        ("không có mã", Box::new(|v| v[0].winget_id = None)),
        (
            "quá 100",
            Box::new(|v| v[0].winget_match.as_mut().unwrap().confidence = 101),
        ),
        (
            "tìm mờ",
            Box::new(|v| {
                v[0].winget_match = Some(WingetMatch {
                    how: WingetHow::Fuzzy,
                    confidence: WINGET_CONFIDENT,
                })
            }),
        ),
        (
            "user",
            Box::new(|v| v[0].scope = Some(InstallScope::User(Sid("S-1-5-21-9".into())))),
        ),
        (
            "ghi chú",
            Box::new(|v| v[0].notes = vec!["x".into(); MAX_APP_NOTES + 1]),
        ),
        (
            "ghi chú",
            Box::new(|v| v[0].notes = vec!["ă".repeat(MAX_APP_NOTE_CHARS + 1)]),
        ),
        (
            "quy tắc",
            Box::new(|v| v[0].rule = Some("r".repeat(MAX_APP_RULE_CHARS + 1))),
        ),
        ("mức đỏ", Box::new(|v| v[0].blocks = vec![AppBlock::Driver])),
        (
            "mức đỏ",
            Box::new(|v| {
                v[0].tier = Tier::Yellow;
                v[0].blocks = vec![AppBlock::Antivirus];
            }),
        ),
        (
            "mức đỏ",
            Box::new(|v| v[0].blocks = vec![AppBlock::Packaged, AppBlock::MachineLicense]),
        ),
    ];
    for (want, f) in cases {
        let mut apps = vec![app(1, &[1, 2])];
        f(&mut apps);
        let err = manifest(apps).check_apps().unwrap_err().to_string();
        assert!(err.contains(want), "{want}: {err}");
    }
    // Biên: đúng trần vẫn qua; tìm mờ dưới ngưỡng qua.
    let mut a = app(1, &[1]);
    a.notes = vec!["ă".repeat(MAX_APP_NOTE_CHARS); MAX_APP_NOTES];
    a.rule = Some("r".repeat(MAX_APP_RULE_CHARS));
    a.winget_match = Some(WingetMatch {
        how: WingetHow::Fuzzy,
        confidence: WINGET_CONFIDENT - 1,
    });
    manifest(vec![a]).check_apps().unwrap();
}

/// Bỏ chọn một mục đoán/nhạy cảm: `narrowed` lọc theo, gói thu hẹp vẫn qua kiểm.
#[test]
fn narrowed_keeps_guessed_and_sensitive_inside_components() {
    let mut a = app(1, &[1, 2, 3]);
    a.guessed = vec![ItemId(2), ItemId(3)];
    a.sensitive = vec![ItemId(3)];
    let m = manifest(vec![a]);
    let plan = Plan {
        package_id: m.package_id.clone(),
        selected: vec![ItemId(1), ItemId(2)],
        user_map: vec![],
        apps: vec![AppChoice {
            launch_check: true,
            app: AppId(1),
            strategy: AppStrategy::Reinstall,
        }],
        on_conflict: ConflictPolicy::KeepBoth,
    };
    let n = m.narrowed(&plan).unwrap();
    let a = &n.apps[0];
    assert_eq!(a.components, vec![ItemId(1), ItemId(2)]);
    assert_eq!(a.guessed, vec![ItemId(2)]);
    assert!(a.sensitive.is_empty());
    n.check_apps().unwrap();
}

#[test]
fn report_apps_default_and_round_trip() {
    let old = json!({"package_id": "p", "started_unix": 1, "finished_unix": 2, "results": [], "manual_tasks": []});
    let r: Report = serde_json::from_value(old).unwrap();
    assert!(r.apps.is_empty());

    let res = AppResult {
        launch: None,
        app: AppId(3),
        name: "Zoom".into(),
        outcome: AppOutcome::InstalledRebootRequired,
        message: Some("Cần khởi động lại máy.".into()),
        exit_code: Some(-1_978_335_215),
        attempts: 2,
        reversible: true,
    };
    let v = serde_json::to_value(&res).unwrap();
    assert_eq!(v["outcome"], "installed_reboot_required");
    assert_eq!(serde_json::from_value::<AppResult>(v).unwrap(), res);
    // `reversible` thiếu = false.
    let no_rev = json!({"app": 3, "name": "Zoom", "outcome": "uncertain", "message": null,
        "exit_code": null, "attempts": 1});
    assert!(
        !serde_json::from_value::<AppResult>(no_rev)
            .unwrap()
            .reversible
    );
}

fn entry() -> UninstallEntry {
    UninstallEntry {
        key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{1F8C2A00-0000-0000-0000-000000000000}"
            .into(),
        display_name: "Zoom Workplace".into(),
        display_version: Some("6.2.11".into()),
        install_location: Some(r"C:\Program Files\Zoom".into()),
        last_write: 134_100_000_000_000_123, // vượt 2^53
    }
}

#[test]
fn uninstall_entry_debug_hides_identity() {
    let d = format!("{:?}", entry());
    assert!(
        !d.contains("Zoom") && !d.contains("HK") && d.contains("last_write"),
        "{d}"
    );
}

#[test]
fn uninstall_entry_last_write_is_string() {
    let v = serde_json::to_value(entry()).unwrap();
    assert_eq!(v["last_write"], json!("134100000000000123"));
    assert_eq!(
        serde_json::from_value::<UninstallEntry>(v).unwrap(),
        entry()
    );
    let bad = json!({"key": "k", "display_name": "n", "display_version": null,
        "install_location": null, "last_write": 5});
    assert!(serde_json::from_value::<UninstallEntry>(bad).is_err());
}

#[test]
fn app_journal_actions() {
    // Journal cũ: `AppInstalled { winget_id }` đọc được, không có danh tính ⇒ hoàn tác không gỡ.
    let old: JournalAction =
        serde_json::from_value(json!({"type": "app_installed", "winget_id": "Zoom.Zoom"})).unwrap();
    assert_eq!(
        old,
        JournalAction::AppInstalled {
            winget_id: "Zoom.Zoom".into(),
            scope: InstallScope::Machine,
            installed: vec![],
            match_names: vec![],
        }
    );

    for a in [
        JournalAction::AppInstallStarted {
            winget_id: "Zoom.Zoom".into(),
            scope: InstallScope::User(Sid(SID.into())),
        },
        JournalAction::AppInstalled {
            winget_id: "Zoom.Zoom".into(),
            scope: InstallScope::Machine,
            installed: vec![entry()],
            match_names: vec!["Zoom*".into()],
        },
    ] {
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(serde_json::from_value::<JournalAction>(v).unwrap(), a);
        // ADR 0013 mục 9: Debug che mã winget, khóa, tên, mẫu khớp, SID.
        let d = format!("{a:?}");
        assert!(
            !d.contains("Zoom") && !d.contains("Uninstall") && !d.contains(SID),
            "{d}"
        );
        assert!(d.starts_with("AppInstall"), "{d}");
    }
    let v = serde_json::to_value(JournalAction::AppInstallStarted {
        winget_id: "Zoom.Zoom".into(),
        scope: InstallScope::Machine,
    })
    .unwrap();
    assert_eq!(
        v,
        json!({"type": "app_install_started", "winget_id": "Zoom.Zoom", "scope": {"type": "machine"}})
    );
}

#[test]
fn check_code_winget_name() {
    assert_eq!(
        serde_json::to_value(CheckCode::Winget).unwrap(),
        json!("winget")
    );
}
