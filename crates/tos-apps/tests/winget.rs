//! P4-2: chuẩn hóa tên, thứ tự ưu tiên khi tìm mã winget, tìm mờ (ca âm), bảng map hỏng, bảng map thật của repo.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use tos_apps::winget::{
    CONFIDENCE_INSTALLED, CONFIDENCE_MAP, CONFIDENCE_RULE, FUZZY_MAX, FUZZY_MIN, JsonErrorKind,
    WINGET_CONFIDENT, WingetCandidate, WingetHow, WingetMap, WingetMapError, find_winget,
    normalize_name,
};

fn repo_map_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/winget-map.json")
}

fn repo_map() -> WingetMap {
    WingetMap::load(&repo_map_path()).unwrap()
}

fn none() -> BTreeSet<String> {
    BTreeSet::new()
}

fn set(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

fn cand(id: &str, how: WingetHow, confidence: u8) -> Option<WingetCandidate> {
    Some(WingetCandidate {
        id: id.into(),
        how,
        confidence,
    })
}

/// Tên hiển thị thật (khóa Uninstall) của các app trong `rules/apps` và `rules/winget-map.json`.
#[test]
fn normalize_table() {
    let cases = [
        ("7-Zip 23.01 (x64)", "7-zip"),
        ("Notepad++ (64-bit x64)", "notepad++"),
        ("Mozilla Firefox (x64 en-US)", "mozilla firefox"),
        ("Mozilla Thunderbird (x64 vi-VN)", "mozilla thunderbird"),
        ("Google Chrome", "google chrome"),
        (
            "Microsoft Visual Studio Code (User)",
            "microsoft visual studio code",
        ),
        ("Microsoft Edge", "microsoft edge"),
        (
            "Microsoft 365 Apps for enterprise - en-us",
            "microsoft 365 apps for enterprise",
        ),
        (
            "Microsoft Office Professional Plus 2019 - vi-vn",
            "microsoft office professional plus 2019",
        ),
        ("PowerShell 7-x64", "powershell 7"),
        ("Python 3.12.4 (64-bit)", "python"),
        ("GIMP 2.10.38", "gimp"),
        ("VLC media player", "vlc media player"),
        ("WinRAR 7.01 (64-bit)", "winrar"),
        ("Zoom Workplace (64-bit)", "zoom workplace"),
        ("Adobe Acrobat (64-bit)", "adobe acrobat"),
        ("Paint.NET", "paint.net"),
        ("Battle.net", "battle.net"),
        ("Git version 2.45.1", "git"),
        ("PuTTY release 0.81 (64-bit)", "putty"),
        ("Node.js", "node.js"),
        ("HeidiSQL 12.8.0.6908", "heidisql"),
        ("KeePass Password Safe 2.57", "keepass password safe"),
        ("FileZilla 3.67.0", "filezilla"),
        ("WinSCP 6.3.3", "winscp"),
        ("Wireshark 4.2.5 x64", "wireshark"),
        ("DBeaver 24.1.0 (current user)", "dbeaver"),
        (
            "Microsoft Visual Studio 2022",
            "microsoft visual studio 2022",
        ),
        ("Docker Desktop", "docker desktop"),
        ("Telegram Desktop", "telegram desktop"),
        ("TeamViewer", "teamviewer"),
        ("Cốc Cốc", "cốc cốc"),
        ("Spotify®", "spotify"),
        ("Bitwarden 2024.6.4 (all users)", "bitwarden"),
        ("Inkscape 1.3.2 (x86)", "inkscape"),
        ("AWS CLI v2", "aws cli"),
        ("SumatraPDF", "sumatrapdf"),
        ("logitech options+", "logitech options+"),
        (
            "Microsoft Teams Meeting Add-in for Microsoft Office",
            "microsoft teams meeting add-in for microsoft office",
        ),
    ];
    for (name, want) in cases {
        assert_eq!(normalize_name(name), want, "{name}");
    }
}

#[test]
fn normalize_caps_long_names() {
    let long = format!("Contoso {} 1.2.3", "x".repeat(10_000));
    let n = normalize_name(&long);
    assert!(n.chars().count() <= 256, "{}", n.len());
    // Không hoảng loạn, không trả kết quả lạ với bảng thật.
    assert_eq!(
        find_winget(&long, Some(&long), None, &none(), &repo_map()),
        None
    );
}

fn small_map() -> WingetMap {
    WingetMap::from_json(
        r#"{
            "zalo": "VNG.ZaloPC",
            "7-zip": "7zip.7zip",
            "acme writer": "Acme.Writer",
            "acme reader": "Acme.Reader"
        }"#,
    )
    .unwrap()
}

#[test]
fn priority_order() {
    let map = small_map();
    let rule = Some("VNG.Zalo");

    // 1. Quy tắc có id, id đó có trong winget export: Installed 100, theo cách viết của export.
    let found = find_winget(
        "Zalo 24.7.1",
        None,
        rule,
        &set(&["vng.zalo", "VNG.ZaloPC"]),
        &map,
    );
    assert_eq!(
        found,
        cand("vng.zalo", WingetHow::Installed, CONFIDENCE_INSTALLED)
    );

    // 2. Id của bảng map có trong export (id của quy tắc thì không): Installed 100.
    let found = find_winget("Zalo 24.7.1", None, rule, &set(&["VNG.ZaloPC"]), &map);
    assert_eq!(
        found,
        cand("VNG.ZaloPC", WingetHow::Installed, CONFIDENCE_INSTALLED)
    );

    // 3. Có quy tắc, không có gì trong export: Rule 90, thắng bảng map.
    let found = find_winget("Zalo 24.7.1", None, rule, &set(&["Other.App"]), &map);
    assert_eq!(found, cand("VNG.Zalo", WingetHow::Rule, CONFIDENCE_RULE));

    // 4. Không quy tắc: Map 85.
    let found = find_winget(
        "7-Zip 23.01 (x64)",
        Some("Igor Pavlov"),
        None,
        &none(),
        &map,
    );
    assert_eq!(found, cand("7zip.7zip", WingetHow::Map, CONFIDENCE_MAP));

    // Id quy tắc sai dạng bị bỏ qua, rơi xuống bảng map.
    let found = find_winget("Zalo", None, Some("not an id"), &set(&["not an id"]), &map);
    assert_eq!(found, cand("VNG.ZaloPC", WingetHow::Map, CONFIDENCE_MAP));

    // 5. Không quy tắc, không khớp chính xác: tìm mờ, dưới ngưỡng tin cậy.
    let found = find_winget(
        "Acme Writer Pro 2024",
        None,
        None,
        &set(&["Acme.Writer"]),
        &map,
    )
    .expect("tìm mờ");
    assert_eq!(
        (found.id.as_str(), found.how),
        ("Acme.Writer", WingetHow::Fuzzy)
    );
    assert!((FUZZY_MIN..=FUZZY_MAX).contains(&found.confidence));
    assert!(!found.is_confident());

    // Không gì khớp.
    assert_eq!(
        find_winget("Contoso Paint", None, None, &none(), &map),
        None
    );
}

#[test]
fn fuzzy_tie_between_ids_is_ambiguous() {
    let map = small_map();
    assert_eq!(
        find_winget("Acme Writer Reader", None, None, &none(), &map),
        None
    );
}

#[test]
fn fuzzy_positive_cases() {
    let map = repo_map();
    let ms = Some("Microsoft Corporation");
    let cases = [
        (
            "Microsoft Visual Studio Code",
            None,
            "Microsoft.VisualStudioCode",
        ),
        (
            "Microsoft Visual Studio Code (User)",
            ms,
            "Microsoft.VisualStudioCode",
        ),
        (
            "Microsoft 365 Apps for enterprise - en-us",
            ms,
            "Microsoft.Office",
        ),
        (
            "Microsoft Office Professional Plus 2019 - en-us",
            ms,
            "Microsoft.Office",
        ),
        ("Bandi Zip", None, "Bandisoft.Bandizip"),
    ];
    for (name, publisher, id) in cases {
        let got = find_winget(name, publisher, None, &none(), &map).expect(name);
        assert_eq!((got.id.as_str(), got.how), (id, WingetHow::Fuzzy), "{name}");
        assert!(
            (FUZZY_MIN..=FUZZY_MAX).contains(&got.confidence),
            "{name}: {got:?}"
        );
    }
}

/// Tìm mờ không ghép phần bổ trợ, bản khác, hay app cùng tên của hãng khác vào app chính.
#[test]
fn fuzzy_negative_cases() {
    let map = repo_map();
    let cases = [
        (
            "Microsoft Teams Meeting Add-in for Microsoft Office",
            Some("Microsoft"),
        ),
        ("Teams Meeting Add-in", None),
        (
            "Teams Machine-Wide Installer",
            Some("Microsoft Corporation"),
        ),
        ("Chrome Remote Desktop Host", Some("Google LLC")),
        ("Google Chrome Beta", Some("Google LLC")),
        (
            "Zoom Outlook Plugin",
            Some("Zoom Video Communications, Inc."),
        ),
        ("Zoom Rooms", Some("Zoom Video Communications, Inc.")),
        ("Zoom Player MAX", Some("Inmatrix LTD")),
        (
            "Microsoft Edge WebView2 Runtime",
            Some("Microsoft Corporation"),
        ),
        ("Microsoft Edge Update", Some("Microsoft Corporation")),
        ("Mozilla Maintenance Service", Some("Mozilla")),
        (
            "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810",
            Some("Microsoft Corporation"),
        ),
        ("Python Launcher", Some("Python Software Foundation")),
        ("Dropbox Update Helper", Some("Dropbox, Inc.")),
        ("Java Auto Updater", Some("Oracle Corporation")),
        ("Adobe Acrobat Reader Extension", Some("Adobe Inc.")),
        ("Git Extensions", Some("Git Extensions Team")),
        ("Slack Deploy Toolbar", None),
    ];
    for (name, publisher) in cases {
        let got = find_winget(name, publisher, None, &none(), &map);
        assert_eq!(got, None, "{name}");
    }
    // Khớp chính xác vẫn phân biệt Chrome với Chrome Remote Desktop.
    assert_eq!(map.exact("Google Chrome"), Some("Google.Chrome"));
    assert_eq!(
        map.exact("Chrome Remote Desktop"),
        Some("Google.ChromeRemoteDesktop")
    );
}

/// Mọi khóa của bảng thật tìm ra chính mã của nó, bậc Map 85.
#[test]
fn repo_map_every_key_maps_to_itself() {
    let raw: BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(repo_map_path()).unwrap()).unwrap();
    let map = repo_map();
    assert!(map.len() >= 600, "chỉ có {}", map.len());
    for (key, id) in &raw {
        let got = find_winget(key, None, None, &none(), &map);
        assert_eq!(got, cand(id, WingetHow::Map, CONFIDENCE_MAP), "{key}");
    }
}

/// Tìm mờ không bao giờ đạt ngưỡng tin cậy, kể cả khi id có trong winget export.
#[test]
fn fuzzy_never_confident() {
    let raw: BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(repo_map_path()).unwrap()).unwrap();
    let map = repo_map();
    let exported: BTreeSet<String> = raw.values().cloned().collect();
    let mut fuzzy = 0;
    for key in raw.keys() {
        for name in [format!("{key} Studio Suite"), format!("Contoso {key}")] {
            if let Some(got) = find_winget(&name, None, None, &exported, &map) {
                if got.how == WingetHow::Fuzzy {
                    fuzzy += 1;
                }
                assert!(
                    got.how != WingetHow::Fuzzy || got.confidence < WINGET_CONFIDENT,
                    "{name}: {got:?}"
                );
            }
        }
    }
    assert!(fuzzy > 0);
}

fn temp_file(name: &str, text: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tos-winget-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn broken_map_errors_name_the_file() {
    // JSON sai: chỉ dòng/cột, không nối nguyên văn lỗi serde.
    let path = temp_file("bad-json.json", "{\n  \"zalo\": \"VNG.ZaloPC\",\n  oops\n}");
    let err = WingetMap::load(&path).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("bad-json.json") && msg.contains("dòng 3"),
        "{msg}"
    );
    assert!(
        !msg.contains("expected") && !msg.contains("key must be"),
        "{msg}"
    );
    assert!(matches!(
        err,
        WingetMapError::Json {
            kind: JsonErrorKind::Syntax,
            line: 3,
            ..
        }
    ));

    // Sai kiểu (mảng thay vì object, mã là số).
    for text in ["[\"VNG.ZaloPC\"]", "{\"zalo\": 1}"] {
        let err = WingetMap::from_json(text).unwrap_err();
        assert!(
            matches!(
                err,
                WingetMapError::Json {
                    kind: JsonErrorKind::Data,
                    ..
                }
            ),
            "{err}"
        );
        assert!(err.to_string().starts_with("winget-map.json: "), "{err}");
    }

    // JSON cụt.
    let err = WingetMap::from_json("{\"zalo\": ").unwrap_err();
    assert!(matches!(
        err,
        WingetMapError::Json {
            kind: JsonErrorKind::Eof,
            ..
        }
    ));

    // Mã sai dạng.
    let path = temp_file("bad-id.json", r#"{"zalo": "Zalo PC"}"#);
    let err = WingetMap::load(&path).unwrap_err();
    assert!(matches!(err, WingetMapError::BadId { .. }));
    assert_eq!(err.file(), path.as_path());
    assert!(err.to_string().contains("bad-id.json"), "{err}");

    // Khóa rỗng sau chuẩn hóa.
    let err = WingetMap::from_json(r#"{"- (en-us)": "A.B"}"#).unwrap_err();
    assert!(matches!(err, WingetMapError::EmptyKey { .. }), "{err}");

    // Hai khóa cùng chuẩn hóa nhưng khác mã.
    let err = WingetMap::from_json(r#"{"Foo App": "A.Foo", "foo app": "B.Foo"}"#).unwrap_err();
    assert!(matches!(err, WingetMapError::Conflict { .. }), "{err}");
    // Cùng mã thì được (như "heidiSQL" và "heidisql" trong bảng thật).
    WingetMap::from_json(r#"{"Foo App": "A.Foo", "foo app": "A.Foo"}"#).unwrap();

    // Không có file.
    let missing = path.with_file_name("missing.json");
    let err = WingetMap::load(&missing).unwrap_err();
    assert!(matches!(err, WingetMapError::Read { .. }));
    assert!(err.to_string().contains("missing.json"), "{err}");
    assert!(std::error::Error::source(&err).is_some());

    // File quá lớn.
    let path = temp_file("huge.json", &" ".repeat(2 << 20));
    let err = WingetMap::load(&path).unwrap_err();
    assert!(matches!(err, WingetMapError::TooLarge { .. }), "{err}");

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
