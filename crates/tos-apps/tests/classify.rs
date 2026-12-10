//! P4-5: phân loại Xanh/Vàng/Đỏ (bảng ở `tos_apps::classify`).

use tos_apps::classify::{
    ClassifyInput, arch_mismatch, block_reason, classify, forbids_copy_whole, forces_red,
    scan_blocks, winget_confident,
};
use tos_apps::scan::{ScannedApp, Scope};
use tos_model::{
    AppBlock, AppSource, AppStrategy, Arch, Tier, WINGET_CONFIDENT, WingetHow, WingetMatch,
};

const ALL_BLOCKS: [AppBlock; 6] = [
    AppBlock::Driver,
    AppBlock::Antivirus,
    AppBlock::MachineLicense,
    AppBlock::System,
    AppBlock::Packaged,
    AppBlock::InstallDirUnmapped,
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

/// Dòng 2: thành phần hệ thống ⇒ Vàng, `Skip`, kể cả có mã winget tin cậy.
#[test]
fn system_component_is_skipped() {
    let c = classify(&input(
        true,
        wm(WingetHow::Catalog, 100),
        &[AppBlock::System],
    ));
    assert_eq!((c.tier, c.strategy), (Tier::Yellow, AppStrategy::Skip));
    assert_eq!(c.reasons, [block_reason(AppBlock::System)]);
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

/// Khác kiến trúc: không cài lại tự động, không Xanh (kể cả có quy tắc).
#[test]
fn arch_mismatch_is_yellow() {
    let mut i = input(true, wm(WingetHow::Catalog, 100), &[]);
    i.arch = Some(Arch::X64);
    i.target_arch = Some(Arch::Arm64);
    let c = classify(&i);
    assert_eq!((c.tier, c.strategy), (Tier::Yellow, AppStrategy::CopyWhole));
    assert!(c.reasons.iter().any(|r| r.contains("kiến trúc")));
    // Cùng kiến trúc, hoặc chưa biết máy đích: không lệch.
    i.target_arch = Some(Arch::X64);
    assert_eq!(classify(&i).strategy, AppStrategy::Reinstall);
    i.target_arch = None;
    assert_eq!(classify(&i).strategy, AppStrategy::Reinstall);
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
