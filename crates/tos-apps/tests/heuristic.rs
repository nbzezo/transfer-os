//! P4-4: heuristic cho app chưa có quy tắc (bảng khớp ở `tos_apps::heuristic`).

use tos_apps::heuristic::*;
use tos_apps::rules::AppRule;
use tos_model::{Sid, UserProfile};

fn e(name: &str, children: &[&str]) -> Entry {
    Entry::new(name, children)
}

fn roaming(entries: Vec<Entry>) -> Listing {
    Listing {
        roaming: entries,
        ..Listing::default()
    }
}

/// `(gốc, đường dẫn tương đối nối bằng \, cách khớp)` để so gọn.
fn flat(gs: &[Guess]) -> Vec<(Base, String, Via)> {
    gs.iter()
        .map(|g| (g.base, g.rel.join("\\"), g.via))
        .collect()
}

#[test]
fn tokens_are_whole_words_without_company_noise() {
    assert_eq!(
        tokens("Zoom Video Communications, Inc."),
        ["zoom", "video", "communications"]
    );
    assert_eq!(
        tokens("The Git Development Community"),
        ["git", "development", "community"]
    );
    assert_eq!(tokens("Công ty Cổ phần MISA"), ["misa"]);
    assert_eq!(tokens("Notepad++"), ["notepad"]);
    assert_eq!(tokens("7-Zip"), ["7", "zip"]);
}

#[test]
fn git_does_not_take_github() {
    let l = Listing {
        roaming: vec![e("GitHub Desktop", &[]), e("GitHub", &[])],
        local: vec![e("GitHubDesktop", &[])],
        hkcu_software: vec![e("GitHub", &["Git"])],
        ..Listing::default()
    };
    assert!(guess("Git", Some("The Git Development Community"), &l).is_empty());
    // Thư mục đúng tên thì khớp.
    let mut l = l;
    l.roaming.push(e("Git", &[]));
    assert_eq!(
        flat(&guess("Git", Some("The Git Development Community"), &l)),
        [(Base::Roaming, "Git".into(), Via::Name)]
    );
    // Ngược lại: GitHub Desktop không lấy thư mục `Git`.
    let l = roaming(vec![e("Git", &[])]);
    assert!(guess("GitHub Desktop", Some("GitHub, Inc."), &l).is_empty());
}

#[test]
fn zoom_and_zoomit_stay_apart() {
    let l = roaming(vec![e("Zoom", &["data", "logs"]), e("ZoomIt", &[])]);
    // Thương hiệu là phần đầu của cả publisher lẫn tên app: lấy cả thư mục `Zoom`.
    assert_eq!(
        flat(&guess(
            "Zoom Workplace (64-bit)",
            Some("Zoom Video Communications, Inc."),
            &l
        )),
        [(Base::Roaming, "Zoom".into(), Via::Brand)]
    );
    // ZoomIt không lấy `Zoom`; `ZoomIt` đúng tên thì lấy.
    assert_eq!(
        flat(&guess(
            "ZoomIt",
            Some("Sysinternals - www.sysinternals.com"),
            &l
        )),
        [(Base::Roaming, "ZoomIt".into(), Via::Name)]
    );
}

#[test]
fn code_is_not_vs_code() {
    let l = Listing {
        roaming: vec![e("Code", &["User"]), e("Visual Studio", &[])],
        hkcu_software: vec![e("Microsoft", &["VSCode"]), e("Classes", &["vscode"])],
        ..Listing::default()
    };
    assert!(
        guess(
            "Microsoft Visual Studio Code (User)",
            Some("Microsoft Corporation"),
            &l
        )
        .is_empty()
    );
    // Không publisher, phần đầu tên app không đủ làm thương hiệu.
    assert!(guess("Visual Studio Code", None, &l).is_empty());
}

#[test]
fn brand_folder_prefers_the_app_child() {
    let l = Listing {
        roaming: vec![e("Mozilla", &["Firefox", "Extensions"])],
        local: vec![e("Mozilla", &["Firefox", "updates"])],
        program_data: vec![e("Mozilla", &["logs"])],
        hkcu_software: vec![e("Mozilla", &["Mozilla Firefox", "Firefox"])],
    };
    assert_eq!(
        flat(&guess("Mozilla Firefox (x64 en-US)", Some("Mozilla"), &l)),
        [
            (Base::Roaming, r"Mozilla\Firefox".into(), Via::BrandChild),
            (Base::Local, r"Mozilla\Firefox".into(), Via::BrandChild),
            // Không con nào mang tên app: cả thư mục thương hiệu.
            (Base::ProgramData, "Mozilla".into(), Via::Brand),
            (
                Base::HkcuSoftware,
                r"Mozilla\Mozilla Firefox".into(),
                Via::BrandChild
            ),
            (
                Base::HkcuSoftware,
                r"Mozilla\Firefox".into(),
                Via::BrandChild
            ),
        ]
    );
    let l = Listing {
        local: vec![e("Google", &["Chrome", "Update", "DriveFS"])],
        hkcu_software: vec![e("Google", &["Chrome"])],
        ..Listing::default()
    };
    assert_eq!(
        flat(&guess("Google Chrome", Some("Google LLC"), &l)),
        [
            (Base::Local, r"Google\Chrome".into(), Via::BrandChild),
            (Base::HkcuSoftware, r"Google\Chrome".into(), Via::BrandChild),
        ]
    );
}

#[test]
fn vietnamese_publisher() {
    let l = roaming(vec![e("MISA", &["SME", "Common"])]);
    assert_eq!(
        flat(&guess("MISA SME", Some("Công ty Cổ phần MISA"), &l)),
        [(Base::Roaming, r"MISA\SME".into(), Via::BrandChild)]
    );
}

#[test]
fn version_and_arch_are_ignored_in_the_app_name() {
    let l = roaming(vec![e("7-Zip", &[])]);
    assert_eq!(
        flat(&guess("7-Zip 23.01 (x64)", Some("Igor Pavlov"), &l)),
        [(Base::Roaming, "7-Zip".into(), Via::Name)]
    );
    let l = roaming(vec![e("Notepad++", &["plugins"])]);
    assert_eq!(
        flat(&guess("Notepad++ (64-bit x64)", Some("Notepad++ Team"), &l)),
        [(Base::Roaming, "Notepad++".into(), Via::Name)]
    );
}

#[test]
fn excluded_and_short_names_are_never_chosen() {
    for name in EXCLUDED_NAMES {
        let l = Listing {
            roaming: vec![e(name, &[name])],
            local: vec![e(name, &[])],
            program_data: vec![e(name, &[])],
            hkcu_software: vec![e(name, &[name])],
        };
        assert!(guess(name, Some(name), &l).is_empty(), "{name}");
    }
    // Microsoft là publisher: không bao giờ lấy thư mục thương hiệu `Microsoft`.
    let l = Listing {
        local: vec![e("Microsoft", &["Teams"])],
        hkcu_software: vec![e("Microsoft", &["Teams"])],
        ..Listing::default()
    };
    assert!(guess("Microsoft Teams", Some("Microsoft Corporation"), &l).is_empty());
    // Dưới 3 ký tự.
    let l = roaming(vec![e("Qt", &[]), e("R", &[])]);
    assert!(guess("Qt", Some("Qt"), &l).is_empty());
    assert!(guess("R", None, &l).is_empty());
}

/// Không khóa đoán nào nằm dưới `Software\Classes`, `Software\Policies` hay `Software\Microsoft` (nơi chứa mọi mẫu
/// `BLOCKED_KEYS` của hive user), với mọi tên app thử.
#[test]
fn guessed_keys_never_reach_blocked_trees() {
    let hkcu = vec![
        e("Classes", &["Acme", "Acme Writer"]),
        e("Policies", &["Acme", "Acme Writer"]),
        e("Microsoft", &["Acme", "Acme Writer", "Windows"]),
        e("Wow6432Node", &["Acme"]),
        e("Acme", &["Acme Writer", "Writer", "Classes"]),
    ];
    let l = Listing {
        hkcu_software: hkcu,
        ..Listing::default()
    };
    for (app, publisher) in [
        ("Acme Writer", Some("Acme")),
        ("Acme Writer", Some("Acme Inc.")),
        ("Classes", Some("Classes")),
        ("Policies", None),
        ("Windows Writer", Some("Microsoft")),
    ] {
        for g in guess(app, publisher, &l) {
            let top = g.rel[0].to_lowercase();
            assert!(
                !["classes", "policies", "microsoft", "wow6432node"].contains(&top.as_str()),
                "{app}: {:?}",
                g.rel
            );
            assert!(g.rel.iter().all(|r| !r.eq_ignore_ascii_case("classes")));
        }
    }
}

#[test]
fn duplicates_are_merged_and_count_is_capped() {
    let l = roaming(vec![e("Acme", &[]), e("ACME", &[]), e("acme", &[])]);
    assert_eq!(guess("Acme", None, &l).len(), 1);
    let many: Vec<Entry> = (0..20)
        .map(|i| e("Acme", &[&format!("Acme {i}")]))
        .chain([e("Acme", &["x"])])
        .collect();
    let l = Listing {
        roaming: many.clone(),
        local: many.clone(),
        program_data: many.clone(),
        hkcu_software: many,
    };
    assert!(guess("Acme Writer", Some("Acme"), &l).len() <= MAX_GUESSES);
}

fn user() -> UserProfile {
    UserProfile {
        sid: Sid("S-1-5-21-1-2-3-1001".into()),
        account: r"MAY-CU\an".into(),
        profile_dir: r"C:\Users\an".into(),
        is_domain: false,
    }
}

#[test]
fn guess_rule_is_a_valid_rule_that_resolves() {
    let l = Listing {
        roaming: vec![e("Mozilla", &["Firefox"])],
        program_data: vec![e("Mozilla", &[])],
        hkcu_software: vec![e("Mozilla", &["Firefox"])],
        ..Listing::default()
    };
    let rule: AppRule = guess_rule("Mozilla Firefox", Some("Mozilla"), &l).unwrap();
    assert_eq!(rule.source, HEURISTIC_SOURCE);
    assert_eq!(rule.display_match, ["Mozilla Firefox"]);
    assert_eq!(
        rule.files,
        [r"%APPDATA%\Mozilla\Firefox\", r"%PROGRAMDATA%\Mozilla\"]
    );
    assert_eq!(rule.registry, [r"HKCU\Software\Mozilla\Firefox"]);
    assert!(!rule.sensitive && rule.winget_id.is_none() && rule.stop_processes.is_empty());
    rule.validate().unwrap();
    let t = rule.resolve(&[user()], None).unwrap();
    assert_eq!(t.files.len(), 2);
    assert_eq!(t.registry.len(), 1);
}

#[test]
fn guess_rule_drops_names_a_rule_cannot_hold() {
    // `|` không hợp lệ trong đường dẫn: mục đó bị bỏ, mục còn lại giữ.
    let l = Listing {
        roaming: vec![e("Acme", &["Writer|"])],
        local: vec![e("Acme Writer", &[])],
        ..Listing::default()
    };
    let rule = guess_rule("Acme Writer", Some("Acme"), &l).unwrap();
    assert_eq!(rule.files, [r"%LOCALAPPDATA%\Acme Writer\"]);
    // Không còn mục nào: không có quy tắc.
    let l = roaming(vec![e("Acme", &["Writer|"])]);
    assert_eq!(guess_rule("Acme Writer", Some("Acme"), &l), None);
    assert_eq!(guess_rule("Acme Writer", None, &Listing::default()), None);
}
