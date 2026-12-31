//! P4-5: phân loại Xanh/Vàng/Đỏ (bảng ở `tos_apps::classify`).

use tos_apps::classify::{
    ClassifyInput, arch_mismatch, block_reason, classify, forbids_copy_whole, forces_red,
    scan_blocks, winget_confident,
};
use tos_apps::scan::{ScannedApp, Scope};
use tos_model::{
    AppBlock, AppId, AppRecord, AppSource, AppStrategy, Arch, InstallScope, InstallTree,
    MachineInfo, Manifest, SCHEMA_VERSION, Tier, WINGET_CONFIDENT, WingetHow, WingetMatch,
};

const ALL_BLOCKS: [AppBlock; 7] = [
    AppBlock::Driver,
    AppBlock::Antivirus,
    AppBlock::MachineLicense,
    AppBlock::System,
    AppBlock::Packaged,
    AppBlock::InstallDirUnmapped,
    AppBlock::ComponentsUnreadable,
];

fn wm(how: WingetHow, confidence: u8) -> Option<WingetMatch> {
    Some(WingetMatch { how, confidence })
}

fn input(has_rule: bool, winget: Option<WingetMatch>, blocks: &[AppBlock]) -> ClassifyInput {
    ClassifyInput {
        has_rule,
        winget,
        blocks: blocks.to_vec(),
        arch: None,
        target_arch: None,
    }
}

/// Dòng 1: Driver/Antivirus/MachineLicense ⇒ Đỏ, `ManualOnly`, kể cả khi có quy tắc và mã winget tin cậy.
#[test]
fn red_wins_over_rule_and_winget() {
    for b in [
        AppBlock::Driver,
        AppBlock::Antivirus,
        AppBlock::MachineLicense,
    ] {
        for (rule, winget) in [
            (false, None),
            (true, None),
            (true, wm(WingetHow::Catalog, 100)),
            (false, wm(WingetHow::Rule, 90)),
        ] {
            let c = classify(&input(rule, winget, &[b, AppBlock::System]));
            assert_eq!(c.tier, Tier::Red, "{b:?}");
            assert_eq!(c.strategy, AppStrategy::ManualOnly, "{b:?}");
            assert!(c.reasons[0].contains(block_reason(c.blocks[0])));
        }
    }
}

/// Dòng 2: thành phần hệ thống không vào manifest, kể cả có mã winget tin cậy; Vàng/`Skip` chỉ giữ chỗ.
#[test]
fn system_component_is_left_out_of_manifest() {
    let c = classify(&input(
        true,
        wm(WingetHow::Catalog, 100),
        &[AppBlock::System],
    ));
    assert!(!c.in_manifest);
    assert_eq!((c.tier, c.strategy), (Tier::Yellow, AppStrategy::Skip));
    assert_eq!(c.reasons, [block_reason(AppBlock::System)]);
    // Có thêm lý do Đỏ: mức vẫn Đỏ, nhưng vẫn không vào manifest (ADR 0013 mục 1).
    let red = classify(&input(false, None, &[AppBlock::System, AppBlock::Driver]));
    assert!(!red.in_manifest);
    assert_eq!(
        (red.tier, red.strategy),
        (Tier::Red, AppStrategy::ManualOnly)
    );
}

/// Dòng 3: mã winget tin cậy ⇒ Xanh, `Reinstall`, với mọi cách khớp không mờ.
#[test]
fn confident_winget_reinstalls() {
    for how in [WingetHow::Catalog, WingetHow::Rule, WingetHow::Map] {
        for rule in [false, true] {
            let c = classify(&input(rule, wm(how, WINGET_CONFIDENT), &[]));
            assert_eq!(
                (c.tier, c.strategy),
                (Tier::Green, AppStrategy::Reinstall),
                "{how:?}"
            );
        }
    }
    // Gói Store có mã tin cậy: vẫn cài lại được.
    let c = classify(&input(
        false,
        wm(WingetHow::Catalog, 100),
        &[AppBlock::Packaged],
    ));
    assert_eq!((c.tier, c.strategy), (Tier::Green, AppStrategy::Reinstall));
    assert_eq!(c.blocks, [AppBlock::Packaged]);
}

/// Ngưỡng: 79 không đủ, 80 đủ; `Fuzzy` không bao giờ đủ (kể cả dữ liệu sai báo 100); > 100 là dữ liệu sai.
#[test]
fn winget_threshold() {
    assert!(!winget_confident(&WingetMatch {
        how: WingetHow::Map,
        confidence: WINGET_CONFIDENT - 1
    }));
    assert!(winget_confident(&WingetMatch {
        how: WingetHow::Map,
        confidence: WINGET_CONFIDENT
    }));
    assert!(!winget_confident(&WingetMatch {
        how: WingetHow::Fuzzy,
        confidence: 100
    }));
    assert!(!winget_confident(&WingetMatch {
        how: WingetHow::Rule,
        confidence: 101
    }));
}

/// Dòng 4: có quy tắc, không có mã tin cậy ⇒ Xanh, chép nguyên khối (hoặc làm tay nếu bị cấm).
#[test]
fn rule_without_confident_winget() {
    for winget in [None, wm(WingetHow::Fuzzy, 79), wm(WingetHow::Map, 60)] {
        let c = classify(&input(true, winget, &[]));
        assert_eq!((c.tier, c.strategy), (Tier::Green, AppStrategy::CopyWhole));
    }
    let c = classify(&input(true, None, &[AppBlock::Packaged]));
    assert_eq!((c.tier, c.strategy), (Tier::Green, AppStrategy::ManualOnly));
}

/// `InstallDirUnmapped` và `ComponentsUnreadable` chặn chép nguyên khối nhưng không chặn cài lại, không buộc Đỏ
/// (ADR 0014 mục 7).
#[test]
fn copy_only_blocks_still_reinstall() {
    for b in [AppBlock::InstallDirUnmapped, AppBlock::ComponentsUnreadable] {
        assert!(forbids_copy_whole(&[b]), "{b:?}");
        assert!(!forces_red(&[b]), "{b:?}");
        let c = classify(&input(true, wm(WingetHow::Catalog, 100), &[b]));
        assert_eq!(
            (c.tier, c.strategy),
            (Tier::Green, AppStrategy::Reinstall),
            "{b:?}"
        );
        assert_eq!(c.blocks, [b]);
        let c = classify(&input(true, None, &[b]));
        assert_eq!(c.strategy, AppStrategy::ManualOnly, "{b:?}");
        assert!(
            c.reasons.iter().any(|r| r.contains(block_reason(b))),
            "{b:?}"
        );
    }
}

/// Dòng 5: không quy tắc, không mã tin cậy ⇒ Vàng.
#[test]
fn everything_else_is_yellow() {
    let c = classify(&input(false, None, &[]));
    assert_eq!((c.tier, c.strategy), (Tier::Yellow, AppStrategy::CopyWhole));
    assert!(
        c.reasons
            .iter()
            .any(|r| r.contains("Không tìm thấy trên winget"))
    );

    let c = classify(&input(false, wm(WingetHow::Fuzzy, 79), &[]));
    assert_eq!((c.tier, c.strategy), (Tier::Yellow, AppStrategy::CopyWhole));
    assert!(c.reasons.iter().any(|r| r.contains("đoán")));

    let c = classify(&input(false, None, &[AppBlock::Packaged]));
    assert_eq!(
        (c.tier, c.strategy),
        (Tier::Yellow, AppStrategy::ManualOnly)
    );
}

/// Khác kiến trúc không đổi mức hay chiến lược (planner phía đích kiểm); chỉ thêm cảnh báo khi đề xuất chép nguyên khối.
#[test]
fn arch_mismatch_only_warns_for_copy_whole() {
    let mismatched = |mut i: ClassifyInput| {
        i.arch = Some(Arch::X64);
        i.target_arch = Some(Arch::Arm64);
        classify(&i)
    };
    // Winget tin cậy: vẫn Xanh, `Reinstall` (winget tự chọn bản đúng kiến trúc), không câu kiến trúc.
    let c = mismatched(input(false, wm(WingetHow::Catalog, 100), &[]));
    assert_eq!((c.tier, c.strategy), (Tier::Green, AppStrategy::Reinstall));
    assert!(!c.reasons.iter().any(|r| r.contains("kiến trúc")));
    // Có quy tắc, không mã: vẫn Xanh, `CopyWhole`, có cảnh báo, không khẳng định chép được.
    for (rule, tier) in [(true, Tier::Green), (false, Tier::Yellow)] {
        let c = mismatched(input(rule, None, &[]));
        assert_eq!(
            (c.tier, c.strategy),
            (tier, AppStrategy::CopyWhole),
            "{rule}"
        );
        assert!(
            c.reasons
                .iter()
                .any(|r| r == "Bản cài khác kiến trúc máy mới.")
        );
        assert!(!c.reasons.iter().any(|r| r == "Chỉ chép nguyên khối được."));
        assert!(c.reasons.last().unwrap().contains("máy mới sẽ kiểm lại"));
    }
    // Bị cấm chép nguyên khối: không cần câu kiến trúc.
    let c = mismatched(input(false, None, &[AppBlock::Packaged]));
    assert_eq!(c.strategy, AppStrategy::ManualOnly);
    assert!(!c.reasons.iter().any(|r| r.contains("kiến trúc")));
}

#[test]
fn arch_matrix() {
    use Arch::*;
    let cases = [
        (X86, X64, false),
        (X86, Arm64, false),
        (X86, X86, false),
        (X64, X64, false),
        (X64, Arm64, true),
        (X64, X86, true),
        (Arm64, Arm64, false),
        (Arm64, X64, true),
        (Arm64, X86, true),
    ];
    for (a, t, want) in cases {
        assert_eq!(arch_mismatch(Some(a), Some(t)), want, "{a:?} trên {t:?}");
    }
    assert!(!arch_mismatch(None, Some(Arm64)));
    assert!(!arch_mismatch(Some(X64), None));
}

/// `blocks` đầu ra sắp và bỏ trùng; mọi tổ hợp có Driver/Antivirus/MachineLicense đều Đỏ (khớp `check_apps`);
/// không tổ hợp nào ra `CopyWhole` khi bị cấm chép nguyên khối.
#[test]
fn every_block_combination_is_consistent() {
    for mask in 0u32..(1 << ALL_BLOCKS.len()) {
        let blocks: Vec<AppBlock> = ALL_BLOCKS
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, b)| *b)
            .collect();
        let mut doubled = blocks.clone();
        doubled.extend(blocks.iter().rev());
        for (rule, winget) in [(false, None), (true, wm(WingetHow::Catalog, 100))] {
            let c = classify(&input(rule, winget, &doubled));
            let mut want = blocks.clone();
            want.sort();
            assert_eq!(c.blocks, want);
            assert_eq!(c.tier == Tier::Red, forces_red(&blocks), "{blocks:?}");
            if forbids_copy_whole(&blocks) {
                assert_ne!(c.strategy, AppStrategy::CopyWhole, "{blocks:?}");
            }
            // ADR 0014 mục 7, 10: `check_apps` từ chối app có mã chặn bất kỳ mà `CopyWhole`.
            if !blocks.is_empty() {
                assert_ne!(c.strategy, AppStrategy::CopyWhole, "{blocks:?}");
            }
            assert!(!c.reasons.is_empty());
        }
    }
}

#[test]
fn appx_is_packaged() {
    let mut app = ScannedApp {
        name: "Ứng dụng mẫu".into(),
        version: None,
        publisher: None,
        install_location: None,
        sources: vec![AppSource::UninstallKey, AppSource::Msi],
        scope: Scope::Machine,
        arch: None,
        uninstall_keys: vec![],
        uninstall_string: None,
        msi_product_code: None,
        package_full_name: None,
        package_family: None,
        estimated_size_kb: None,
        display_icon: None,
    };
    assert!(scan_blocks(&app).is_empty());
    app.sources.push(AppSource::Appx);
    assert_eq!(scan_blocks(&app), [AppBlock::Packaged]);
}

/// Lý do tiếng Việt cho mọi mã, không rỗng, kết thúc bằng dấu chấm.
#[test]
fn every_block_has_a_reason() {
    for b in ALL_BLOCKS {
        let r = block_reason(b);
        assert!(!r.is_empty() && r.ends_with('.'), "{b:?}");
    }
}

fn record(id: u64, i: &ClassifyInput, c: &tos_apps::classify::Classification) -> AppRecord {
    AppRecord {
        id: AppId(id),
        name: format!("Ứng dụng {id}"),
        version: None,
        publisher: None,
        install_dir: None,
        sources: vec![AppSource::UninstallKey],
        winget_id: i.winget.map(|_| "Vendor.App".into()),
        tier: c.tier,
        reasons: c.reasons.clone(),
        strategy: c.strategy,
        components: vec![],
        scope: Some(InstallScope::Machine),
        arch: i.arch,
        winget_match: i.winget,
        rule: i.has_rule.then(|| "App".into()),
        guessed: vec![],
        sensitive: vec![],
        blocks: c.blocks.clone(),
        notes: vec![],
        runtimes: vec![],
        main_exe: None,
        install_tree: InstallTree::default(),
    }
}

/// Mọi kết quả vào manifest đều qua `Manifest::check_apps` và luật cưỡng chế Plan (ADR 0013 mục 5): mọi tổ hợp lý do
/// chặn × mã winget (không có, dưới ngưỡng, mờ, tin cậy) × quy tắc × kiến trúc.
#[test]
fn every_result_passes_check_apps_and_plan_rules() {
    let wingets = [
        None,
        wm(WingetHow::Catalog, WINGET_CONFIDENT - 1),
        wm(WingetHow::Fuzzy, WINGET_CONFIDENT - 1),
        wm(WingetHow::Map, WINGET_CONFIDENT),
        wm(WingetHow::Rule, 100),
    ];
    let arches = [
        (None, None),
        (Some(Arch::X64), Some(Arch::X64)),
        (Some(Arch::Arm64), Some(Arch::X64)),
        (Some(Arch::X86), Some(Arch::Arm64)),
    ];
    let mut apps = Vec::new();
    for mask in 0u32..(1 << ALL_BLOCKS.len()) {
        let blocks: Vec<AppBlock> = ALL_BLOCKS
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, b)| *b)
            .collect();
        for winget in wingets {
            for rule in [false, true] {
                for (arch, target_arch) in arches {
                    let i = ClassifyInput {
                        has_rule: rule,
                        winget,
                        blocks: blocks.clone(),
                        arch,
                        target_arch,
                    };
                    let c = classify(&i);
                    let ctx = format!("{blocks:?} {winget:?} {rule} {arch:?}/{target_arch:?}");
                    // Mọi app có `System` bị bỏ, kể cả Đỏ.
                    assert_eq!(c.in_manifest, !blocks.contains(&AppBlock::System), "{ctx}");
                    if !c.in_manifest {
                        continue;
                    }
                    // Lệch kiến trúc không chặn `Reinstall`.
                    // Điều kiện ADR viết lại độc lập với mã đang kiểm.
                    let red = blocks.iter().any(|b| {
                        matches!(
                            b,
                            AppBlock::Driver | AppBlock::Antivirus | AppBlock::MachineLicense
                        )
                    });
                    let confident = winget.is_some_and(|m| {
                        m.how != WingetHow::Fuzzy
                            && (WINGET_CONFIDENT..=100).contains(&m.confidence)
                    });
                    // ADR 0013 mục 5 + ADR 0014: mọi lý do chặn đều cấm chép nguyên khối.
                    let no_copy = !blocks.is_empty();
                    assert_eq!(c.tier == Tier::Red, red, "{ctx}");
                    if !red && confident {
                        assert_eq!(
                            (c.tier, c.strategy),
                            (Tier::Green, AppStrategy::Reinstall),
                            "{ctx}"
                        );
                    }
                    // Luật cưỡng chế Plan ở máy đích.
                    if c.strategy == AppStrategy::Reinstall {
                        assert!(i.winget.is_some(), "{ctx}");
                    }
                    if no_copy {
                        assert_ne!(c.strategy, AppStrategy::CopyWhole, "{ctx}");
                    }
                    if c.tier == Tier::Red {
                        assert!(
                            matches!(c.strategy, AppStrategy::ManualOnly | AppStrategy::Skip),
                            "{ctx}"
                        );
                    }
                    manifest(vec![record(1, &i, &c)])
                        .check_apps()
                        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
                    apps.push(record(apps.len() as u64 + 1, &i, &c));
                }
            }
        }
    }
    // Cả lô trong một gói.
    manifest(apps).check_apps().unwrap();
}

fn manifest(apps: Vec<AppRecord>) -> Manifest {
    Manifest {
        schema_version: SCHEMA_VERSION,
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
        items: vec![],
        apps,
        base: None,
        presync: false,
    }
}
