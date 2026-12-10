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

fn all_bases(entries: Vec<Entry>) -> Listing {
    Listing {
        roaming: entries.clone(),
        local: entries.clone(),
        program_data: entries.clone(),
        hkcu_software: entries,
    }
}

/// `(gốc, đường dẫn tương đối nối bằng \, cách khớp)` để so gọn.
fn flat(gs: &[Guess]) -> Vec<(Base, String, Via)> {
    gs.iter()
        .map(|g| (g.base, g.rel.join("\\"), g.via))
        .collect()
}

#[test]
fn tokens_keep_every_word_publisher_drops_legal_suffixes() {
    assert_eq!(tokens("Acme Software"), ["acme", "software"]);
    assert_eq!(tokens("Notepad++"), ["notepad++"]);
    assert_eq!(tokens("7-Zip"), ["7", "zip"]);
    assert_eq!(tokens("C# Studio"), ["c#", "studio"]);
    // Chữ Việt dạng NFD (chữ + dấu kết hợp) không bị cắt đôi.
    assert_eq!(
        tokens("Co\u{302}\u{309} phần"),
        ["co\u{302}\u{309}", "phần"]
    );
    assert_eq!(
        publisher_tokens("Zoom Video Communications, Inc."),
        ["zoom", "video", "communications"]
    );
    assert_eq!(
        publisher_tokens("The Git Development Community"),
        ["git", "development", "community"]
    );
    assert_eq!(publisher_tokens("Công ty Cổ phần MISA"), ["misa"]);
    // "Software" không phải hậu tố pháp nhân: giữ.
    assert_eq!(publisher_tokens("Acme Software GmbH"), ["acme", "software"]);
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
    let mut l = l;
    l.roaming.push(e("Git", &[]));
    assert_eq!(
        flat(&guess("Git", Some("Johannes Schindelin"), &l)),
        [(Base::Roaming, "Git".into(), Via::Name)]
    );
    // Đánh đổi có chủ ý: `Git` là một đoạn của publisher nên có thể là thư mục hãng, không lấy nguyên.
    assert!(guess("Git", Some("The Git Development Community"), &l).is_empty());
    // Ngược lại: GitHub Desktop không lấy thư mục `Git`.
    let l = roaming(vec![e("Git", &[])]);
    assert!(guess("GitHub Desktop", Some("GitHub, Inc."), &l).is_empty());
}

#[test]
fn zoom_and_zoomit_stay_apart() {
    let l = roaming(vec![e("Zoom", &["data", "logs"]), e("ZoomIt", &[])]);
    // `Zoom` là thư mục hãng nhưng không con nào mang tên app: không lấy cả thư mục hãng.
    assert!(
        guess(
            "Zoom Workplace (64-bit)",
            Some("Zoom Video Communications, Inc."),
            &l
        )
        .is_empty()
    );
    // Hãng là phần đầu của cả publisher lẫn tên app: con mang phần còn lại của tên app thì lấy.
    let l2 = roaming(vec![e("Zoom", &["Workplace", "data"])]);
    assert_eq!(
        flat(&guess(
            "Zoom Workplace (64-bit)",
            Some("Zoom Video Communications, Inc."),
            &l2
        )),
        [(Base::Roaming, r"Zoom\Workplace".into(), Via::BrandChild)]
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
        roaming: vec![e("Code", &["User"]), e("Visual Studio", &["Code"])],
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
    // Không publisher: phần đầu tên app không đủ làm hãng.
    assert!(guess("Visual Studio Code", None, &l).is_empty());
}

#[test]
fn whole_words_only_no_joining_no_dropping() {
    // Ghép từ không khớp.
    let l = roaming(vec![e("FooBar", &[]), e("A BC", &[])]);
    assert!(guess("Foo Bar", None, &l).is_empty());
    assert!(guess("AB C", None, &l).is_empty());
    // Không bỏ từ của tên app hay tên thư mục.
    let l = roaming(vec![e("Acme Software", &[]), e("Acme Technologies", &[])]);
    assert!(guess("Acme", None, &l).is_empty());
    let l = roaming(vec![e("Notepad", &[])]);
    assert!(guess("Notepad++ (64-bit x64)", Some("Notepad++ Team"), &l).is_empty());
    let l = roaming(vec![e("Notepad++", &["plugins"])]);
    assert!(guess("Notepad", None, &l).is_empty());
    assert_eq!(
        flat(&guess("Notepad++ (64-bit x64)", Some("Don Ho"), &l)),
        [(Base::Roaming, "Notepad++".into(), Via::Name)]
    );
    // Đánh đổi có chủ ý: tên app là phần đầu publisher ⇒ có thể là thư mục hãng, không lấy nguyên.
    assert!(guess("Notepad++ (64-bit x64)", Some("Notepad++ Team"), &l).is_empty());
}

/// Thư mục hãng không có con mang tên app: không lấy gì (không kéo dữ liệu của app khác cùng hãng).
#[test]
fn brand_folder_alone_is_never_taken() {
    let l = all_bases(vec![e("Acme", &["OtherApp", "Common", "Secrets"])]);
    assert!(guess("Acme Writer", Some("Acme"), &l).is_empty());
    assert!(guess("Acme Writer", Some("Acme Inc."), &l).is_empty());
    assert_eq!(guess_rule("Acme Writer", Some("Acme"), &l), None);
}

#[test]
fn brand_folder_child_is_taken() {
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
    // Publisher không nằm đầu tên app: con mang đúng tên app vẫn được chọn.
    assert_eq!(
        flat(&guess("Firefox", Some("Mozilla Corporation"), &l))[..2],
        [
            (Base::Roaming, r"Mozilla\Firefox".into(), Via::BrandChild),
            (Base::Local, r"Mozilla\Firefox".into(), Via::BrandChild),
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
}

#[test]
fn excluded_and_short_names_are_never_chosen() {
    for name in EXCLUDED_NAMES {
        let l = all_bases(vec![e(name, &[name])]);
        assert!(guess(name, Some(name), &l).is_empty(), "{name}");
    }
    // Microsoft là publisher: không bao giờ lấy gì dưới thư mục `Microsoft`.
    let l = Listing {
        local: vec![e("Microsoft", &["Teams"])],
        hkcu_software: vec![e("Microsoft", &["Teams"])],
        ..Listing::default()
    };
    assert!(guess("Microsoft Teams", Some("Microsoft Corporation"), &l).is_empty());
    // Con bị loại dưới thư mục hãng hợp lệ.
    let l = roaming(vec![e("Acme", &["Temp", "Cache"])]);
    assert!(guess("Temp", Some("Acme"), &l).is_empty());
    // Dưới 3 ký tự chữ.
    let l = roaming(vec![e("Qt", &[]), e("R", &[]), e("C++", &[])]);
    assert!(guess("Qt", Some("Qt"), &l).is_empty());
    assert!(guess("R", None, &l).is_empty());
    assert!(guess("C++", None, &l).is_empty());
}

/// Không khóa đoán nào nằm dưới `Software\Classes`, `Software\Policies`, `Software\Microsoft` hay `Wow6432Node`.
#[test]
fn guessed_keys_never_reach_blocked_trees() {
    let l = Listing {
        hkcu_software: tricky_keys(),
        ..Listing::default()
    };
    for (app, publisher) in tricky_apps() {
        for g in guess(app, publisher, &l) {
            assert!(
                g.rel
                    .iter()
                    .all(|r| !["classes", "policies", "microsoft", "wow6432node"]
                        .contains(&r.to_lowercase().as_str())),
                "{app}: {:?}",
                g.rel
            );
        }
    }
}

fn tricky_keys() -> Vec<Entry> {
    vec![
        e("Classes", &["Acme", "Acme Writer", "CLSID"]),
        e("Policies", &["Acme", "Acme Writer", "Microsoft"]),
        e(
            "Microsoft",
            &["Acme", "Acme Writer", "Windows", "Command Processor"],
        ),
        e("Wow6432Node", &["Acme"]),
        e("Acme", &["Acme Writer", "Writer", "Classes", "Policies"]),
        e("Acme Writer", &[]),
    ]
}

fn tricky_apps() -> Vec<(&'static str, Option<&'static str>)> {
    vec![
        ("Acme Writer", Some("Acme")),
        ("Acme Writer", Some("Acme Inc.")),
        ("Classes", Some("Classes")),
        ("Policies", None),
        ("Windows Writer", Some("Microsoft")),
        ("Command Processor", Some("Microsoft Corporation")),
        ("Writer", Some("Acme")),
    ]
}

/// Trên Windows: đối chiếu thẳng với danh sách chặn của bộ áp (`tos_win::regkey::blocked_reason`).
#[cfg(windows)]
#[test]
fn guessed_keys_pass_the_applier_block_list() {
    use tos_model::RegHive;
    let hive = RegHive::User(Sid("S-1-5-21-1-2-3-1001".into()));
    // Danh sách chặn có hiệu lực với các cây này.
    assert!(tos_win::regkey::blocked_reason(&hive, r"Software\Classes\Acme").is_some());
    assert!(tos_win::regkey::blocked_reason(&hive, r"Software\Policies\Acme").is_some());
    let l = Listing {
        hkcu_software: tricky_keys(),
        ..Listing::default()
    };
    let mut seen = 0;
    for (app, publisher) in tricky_apps() {
        let Some(rule) = guess_rule(app, publisher, &l) else {
            continue;
        };
        for r in &rule.registry {
            let key = r.strip_prefix(r"HKCU\").unwrap();
            assert_eq!(tos_win::regkey::blocked_reason(&hive, key), None, "{r}");
            seen += 1;
        }
    }
    assert!(seen > 0, "test phải có khóa đoán để đối chiếu");
}

#[test]
fn duplicates_are_merged_and_count_is_capped_in_order() {
    let l = roaming(vec![e("Acme", &[]), e("ACME", &[]), e("acme", &[])]);
    assert_eq!(guess("Acme", None, &l).len(), 1);
    // Mỗi gốc 3 mục thật sự khác nhau ⇒ 12 > 8: giữ 8 mục đầu theo thứ tự.
    let l = all_bases(vec![
        e("Acme Writer", &[]),
        e("Acme", &["Writer", "Acme Writer"]),
    ]);
    let gs = flat(&guess("Acme Writer", Some("Acme"), &l));
    assert_eq!(gs.len(), MAX_GUESSES);
    let per_base = |b| {
        [
            (b, "Acme Writer".to_string(), Via::Name),
            (b, r"Acme\Writer".to_string(), Via::BrandChild),
            (b, r"Acme\Acme Writer".to_string(), Via::BrandChild),
        ]
    };
    let mut want: Vec<_> = [Base::Roaming, Base::Local, Base::ProgramData]
        .into_iter()
        .flat_map(per_base)
        .collect();
    want.truncate(MAX_GUESSES);
    assert_eq!(gs, want);
}

/// Mục hỏng ở đầu không đẩy mục hợp lệ ở sau ra khỏi giới hạn.
#[test]
fn invalid_guesses_do_not_use_up_the_cap() {
    // Con mang tên app nhưng chứa ký tự cấm, ở mọi gốc, đứng trước mục hợp lệ duy nhất.
    let l = Listing {
        roaming: vec![e("Acme", &["Writer|", "Acme Writer|"])],
        local: vec![e("Acme", &["Writer|", "Acme Writer|"])],
        program_data: vec![e("Acme", &["Writer|", "Acme Writer|"])],
        hkcu_software: vec![
            e("Acme", &["Writer\u{1}", "Acme Writer\u{1}"]),
            e("Acme Writer", &[]),
        ],
    };
    // 8 mục hỏng đứng trước mục hợp lệ duy nhất.
    assert_eq!(guess("Acme Writer", Some("Acme"), &l).len(), MAX_GUESSES);
    let rule = guess_rule("Acme Writer", Some("Acme"), &l).unwrap();
    assert!(rule.files.is_empty());
    assert_eq!(rule.registry, [r"HKCU\Software\Acme Writer"]);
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
        program_data: vec![e("Mozilla Firefox", &[])],
        hkcu_software: vec![e("Mozilla", &["Firefox"])],
        ..Listing::default()
    };
    let rule: AppRule = guess_rule("Mozilla Firefox", Some("Mozilla"), &l).unwrap();
    assert_eq!(rule.source, HEURISTIC_SOURCE);
    assert_eq!(rule.display_match, ["Mozilla Firefox"]);
    assert_eq!(
        rule.files,
        [
            r"%APPDATA%\Mozilla\Firefox\",
            r"%PROGRAMDATA%\Mozilla Firefox\"
        ]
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

/// Tên app chứa `*` không có quy tắc đoán: `display_match` là mẫu glob, `*` sẽ khớp cả app khác.
#[test]
fn display_name_with_star_has_no_guess_rule() {
    let l = roaming(vec![e("Acme", &[]), e("Acme Star", &[])]);
    assert_eq!(guess_rule("Acme *", None, &l), None);
    assert_eq!(guess_rule("*", None, &l), None);
    // Quy tắc đoán chỉ khớp đúng tên app của nó.
    let rule = guess_rule("Acme Star", None, &l).unwrap();
    let set = tos_apps::rules::RuleSet::from(vec![rule]);
    assert!(set.match_app("Acme Star").is_some());
    assert!(set.match_app("Acme Star Pro").is_none());
}

/// App trùng tên hãng: thư mục hãng vẫn không bị lấy nguyên, ở mọi gốc.
#[test]
fn app_named_like_its_publisher_does_not_take_the_brand_folder() {
    let l = all_bases(vec![e("Acme", &["OtherApp", "Common", "Secrets"])]);
    assert!(guess("Acme", Some("Acme Inc."), &l).is_empty());
    assert!(guess("Acme", Some("Acme"), &l).is_empty());
    assert_eq!(guess_rule("Acme", Some("Acme Inc."), &l), None);
    // Không publisher thì thư mục `Acme` là tên app (không có bằng chứng đó là thư mục hãng).
    assert_eq!(guess("Acme", None, &l).len(), 4);
    // Con mang tên app dưới thư mục hãng thì lấy.
    let l = roaming(vec![e("Acme", &["Acme", "Common"])]);
    assert_eq!(
        flat(&guess("Acme", Some("Acme Inc."), &l)),
        [(Base::Roaming, r"Acme\Acme".into(), Via::BrandChild)]
    );
    // Tên app, publisher và thư mục cùng mang từ pháp nhân; hay thư mục mang pháp nhân khác.
    let l = all_bases(vec![
        e("Acme Inc.", &["OtherApp", "Secrets"]),
        e("Acme LLC", &["OtherApp"]),
    ]);
    assert!(guess("Acme Inc.", Some("Acme Inc."), &l).is_empty());
    assert!(guess("Acme", Some("Acme"), &l).is_empty());
    // Publisher chỉ gồm từ pháp nhân: vẫn là thư mục hãng, ở mọi gốc.
    let l = all_bases(vec![e("Company", &["OtherApp", "Secrets"])]);
    assert!(guess("Company", Some("Company"), &l).is_empty());
    assert!(guess("Company", Some("The Company"), &l).is_empty());
    let l = all_bases(vec![e("The Company", &["OtherApp"])]);
    assert!(guess("The Company", Some("The Company"), &l).is_empty());
    // Tên app là phần đầu (hay một đoạn) của publisher: thư mục đó có thể là của hãng.
    let l = all_bases(vec![
        e("Acme", &["OtherApp", "Secrets"]),
        e("Software", &["X"]),
    ]);
    assert!(guess("Acme", Some("Acme Software Inc."), &l).is_empty());
    assert_eq!(guess_rule("Acme", Some("Acme Software Inc."), &l), None);
    assert!(guess("Software", Some("Acme Software Inc."), &l).is_empty());
    // Kết hợp: thư mục mang pháp nhân khác, phần còn lại là đoạn của publisher.
    let l = all_bases(vec![e("Acme LLC", &["OtherApp", "Secrets"])]);
    assert!(guess("Acme LLC", Some("Acme Software Inc."), &l).is_empty());
    assert_eq!(guess_rule("Acme LLC", Some("Acme Software Inc."), &l), None);
    // Biến thể pháp nhân của thư mục khi publisher rút rỗng.
    let l = all_bases(vec![
        e("Company LLC", &["OtherApp", "Secrets"]),
        e("Company Inc.", &["OtherApp"]),
    ]);
    assert!(guess("Company LLC", Some("Company"), &l).is_empty());
    assert_eq!(guess_rule("Company LLC", Some("Company"), &l), None);
    assert!(guess("Company Inc.", Some("The Company"), &l).is_empty());
    assert_eq!(guess_rule("Company Inc.", Some("The Company"), &l), None);
    // Con mang tên app dưới các thư mục hãng đó vẫn được chọn.
    let l = roaming(vec![
        e("Company", &["Company", "OtherApp"]),
        e("The Company", &["Company"]),
        e("Company LLC", &["Company"]),
    ]);
    assert_eq!(
        flat(&guess("Company", Some("The Company"), &l)),
        [
            (Base::Roaming, r"Company\Company".into(), Via::BrandChild),
            (
                Base::Roaming,
                r"The Company\Company".into(),
                Via::BrandChild
            ),
            (
                Base::Roaming,
                r"Company LLC\Company".into(),
                Via::BrandChild
            ),
        ]
    );
    // Như vậy ở mọi gốc, qua `guess_rule`.
    let l = all_bases(vec![e("The Company", &["Company", "OtherApp"])]);
    let rule = guess_rule("Company", Some("The Company"), &l).unwrap();
    assert_eq!(
        rule.files,
        [
            r"%APPDATA%\The Company\Company\",
            r"%LOCALAPPDATA%\The Company\Company\",
            r"%PROGRAMDATA%\The Company\Company\",
        ]
    );
    assert_eq!(rule.registry, [r"HKCU\Software\The Company\Company"]);
    let l = roaming(vec![e("Acme Inc.", &["Acme Inc.", "Secrets"])]);
    assert_eq!(
        flat(&guess("Acme Inc.", Some("Acme Inc."), &l)),
        [(
            Base::Roaming,
            r"Acme Inc.\Acme Inc.".into(),
            Via::BrandChild
        )]
    );
}

#[test]
fn punctuation_inside_a_word_is_meaningful() {
    let l = roaming(vec![e("NET", &[]), e("dotnet", &[])]);
    assert!(guess(".NET", None, &l).is_empty());
    let l = roaming(vec![e(".NET", &[])]);
    assert!(guess("NET", None, &l).is_empty());
    assert_eq!(
        flat(&guess(".NET", None, &l)),
        [(Base::Roaming, ".NET".into(), Via::Name)]
    );
    // Tên bị loại vẫn bị loại khi có dấu (`Microsoft.`).
    let l = roaming(vec![e("Microsoft.", &[])]);
    assert!(guess("Microsoft.", None, &l).is_empty());
}

#[test]
fn legal_words_are_dropped_only_at_the_ends_of_the_publisher() {
    assert_eq!(
        publisher_tokens("Acme Co Labs, Inc."),
        ["acme", "co", "labs"]
    );
    assert_eq!(
        publisher_tokens("The Bank of the West Ltd."),
        ["bank", "of", "the", "west"]
    );
    assert_eq!(publisher_tokens("Inc."), Vec::<String>::new());
    // Dấu `.` của từ không phải pháp nhân được giữ.
    assert_eq!(publisher_tokens("Acme. Labs"), ["acme.", "labs"]);
    let l = roaming(vec![e("Acme Labs", &["Writer"])]);
    assert!(guess("Writer", Some("Acme. Labs"), &l).is_empty());
    // Thư mục hãng có từ pháp nhân ở giữa không bị nhầm với hãng ngắn hơn.
    let l = roaming(vec![
        e("Acme Labs", &["Writer"]),
        e("Acme Co Labs", &["Writer"]),
    ]);
    assert_eq!(
        flat(&guess("Writer", Some("Acme Co Labs, Inc."), &l)),
        [(
            Base::Roaming,
            r"Acme Co Labs\Writer".into(),
            Via::BrandChild
        )]
    );
}
