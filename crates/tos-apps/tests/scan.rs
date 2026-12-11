//! P4-1: lọc, khử trùng, chuẩn hóa tên, gói Appx, `winget export` trên dữ liệu giả (mọi nền tảng).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tos_apps::scan::{
    CommandRunner, Excluded, ExportFiles, Inventory, RawKey, RawValue, RunStatus, ScanResult,
    Scope, UninstallHive, WingetScan, build, normalize_name, normalize_publisher, package_arch,
    parse_package_full_name, parse_winget_export, winget_installed,
};
use tos_model::{AppSource, Arch, Sid};

fn s(v: &str) -> RawValue {
    RawValue::Str(v.into())
}

fn key(name: &str, values: &[(&str, RawValue)]) -> RawKey {
    RawKey {
        name: name.into(),
        values: values
            .iter()
            .map(|(n, v)| (n.to_string(), v.clone()))
            .collect(),
    }
}

fn app_key(key_name: &str, display: &str, extra: &[(&str, RawValue)]) -> RawKey {
    let mut values = vec![("DisplayName", s(display))];
    values.extend(extra.iter().cloned());
    key(key_name, &values)
}

fn inv(uninstall: Vec<(UninstallHive, RawKey)>, packages: Vec<(Sid, RawKey)>) -> Inventory {
    Inventory {
        machine_arch: Arch::X64,
        uninstall,
        packages,
        warnings: Vec::new(),
    }
}

fn run(inventory: Inventory) -> ScanResult {
    build(
        inventory,
        &Excluded::new(&["Microsoft Visual C++*", "*Redistributable*"]),
        WingetScan::default(),
    )
}

fn names(r: &ScanResult) -> Vec<&str> {
    r.apps.iter().map(|a| a.name.as_str()).collect()
}

fn sid(n: u32) -> Sid {
    Sid(format!("S-1-5-21-1-2-3-{n}"))
}

// ---------------------------------------------------------------------------------------------
// Luật bỏ

#[test]
fn skip_rules() {
    let m = UninstallHive::Machine64;
    let keep = app_key("Keep", "Notepad++ (64-bit x64)", &[]);
    let cases: Vec<(&str, RawKey)> = vec![
        ("không DisplayName", key("NoName", &[("Publisher", s("X"))])),
        ("DisplayName rỗng", app_key("Blank", "   ", &[])),
        (
            "SystemComponent = 1",
            app_key(
                "Sys",
                "Hidden Thing",
                &[("SystemComponent", RawValue::Num(1))],
            ),
        ),
        (
            "SystemComponent = \"1\"",
            app_key("Sys2", "Hidden Thing 2", &[("SystemComponent", s("1"))]),
        ),
        (
            "ParentKeyName",
            app_key(
                "Patch",
                "Some Patch",
                &[("ParentKeyName", s("Office16.PROPLUS"))],
            ),
        ),
        (
            "ReleaseType Update",
            app_key("U1", "Thing Update", &[("ReleaseType", s("Update"))]),
        ),
        (
            "ReleaseType Hotfix",
            app_key("U2", "Thing Fix", &[("ReleaseType", s("Hotfix"))]),
        ),
        (
            "ReleaseType Security Update",
            app_key("U3", "Thing Sec", &[("releasetype", s("Security Update"))]),
        ),
        (
            "tên KB",
            app_key(
                "U4",
                "Microsoft Office 2016 Language Pack (KB4011574) 64-Bit Edition",
                &[],
            ),
        ),
        (
            "tên Update for",
            app_key("U5", "Update for Windows 10 (KB123)", &[]),
        ),
        (
            "excluded.json",
            app_key(
                "VC",
                "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135",
                &[],
            ),
        ),
    ];
    for (why, k) in cases {
        let r = run(inv(vec![(m.clone(), keep.clone()), (m.clone(), k)], vec![]));
        assert_eq!(names(&r), ["Notepad++ (64-bit x64)"], "{why}");
    }
    // Không phải tên KB: chữ "KB" trong từ, hoặc không đủ chữ số.
    for name in ["KBox Manager", "Lenovo KB Driver Tool", "Toolkb1234567"] {
        let r = run(inv(vec![(m.clone(), app_key("K", name, &[]))], vec![]));
        assert_eq!(names(&r), [name]);
    }
    // ReleaseType khác (ví dụ "Product") không bị bỏ; SystemComponent = 0 giữ.
    let r = run(inv(
        vec![(
            m.clone(),
            app_key(
                "P",
                "Real App",
                &[
                    ("ReleaseType", s("Product")),
                    ("SystemComponent", RawValue::Num(0)),
                ],
            ),
        )],
        vec![],
    ));
    assert_eq!(names(&r), ["Real App"]);
}

#[test]
fn repo_excluded_file_loads_and_matches() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/excluded.json");
    let ex = Excluded::load(&path).unwrap();
    assert!(ex.matches("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135"));
    assert!(ex.matches("microsoft .net runtime - 8.0.1 (x64)"));
    assert!(!ex.matches("Notepad++ (64-bit x64)"));
    assert!(!ex.matches("Zalo"));

    let missing = Excluded::load(Path::new("khong-co/excluded.json")).unwrap_err();
    assert!(missing.to_string().contains("loại trừ"), "{missing}");
    let dir = scratch("excluded-bad");
    let bad = dir.join("excluded.json");
    std::fs::write(&bad, r#"["a", 1"#).unwrap();
    let err = Excluded::load(&bad).unwrap_err().to_string();
    assert!(err.contains("dòng 1"), "{err}");
    std::fs::remove_dir_all(dir).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Khử trùng

#[test]
fn same_app_in_64_wow_and_msi_is_one_record() {
    let code = "{23170F69-40C1-2702-2301-000001000000}";
    let r = run(inv(
        vec![
            (
                UninstallHive::Machine64,
                app_key(
                    "7-Zip",
                    "7-Zip 23.01 (x64)",
                    &[
                        ("DisplayVersion", s("23.01")),
                        ("Publisher", s("Igor Pavlov")),
                        ("InstallLocation", s(r"C:\Program Files\7-Zip\")),
                        (
                            "UninstallString",
                            s(r#""C:\Program Files\7-Zip\Uninstall.exe""#),
                        ),
                        ("EstimatedSize", RawValue::Num(5_000)),
                    ],
                ),
            ),
            (
                UninstallHive::Machine32,
                app_key(
                    "7-Zip",
                    "7-Zip 23.01",
                    &[
                        ("DisplayVersion", s("23.01")),
                        ("Publisher", s("Igor Pavlov")),
                    ],
                ),
            ),
            (
                UninstallHive::Machine64,
                app_key(
                    code,
                    "7-Zip 23.01 (x64 edition)",
                    &[
                        ("DisplayVersion", s("23.01.00.0")),
                        ("Publisher", s("Igor Pavlov")),
                        ("WindowsInstaller", RawValue::Num(1)),
                    ],
                ),
            ),
        ],
        vec![],
    ));
    // "(x64 edition)" không phải hậu tố kiến trúc thuần → tên chuẩn hóa khác → bản ghi riêng.
    assert_eq!(r.apps.len(), 2, "{:#?}", r.apps);

    let msi = |display: &str, version: &str| {
        (
            UninstallHive::Machine64,
            app_key(
                code,
                display,
                &[
                    ("DisplayVersion", s(version)),
                    ("Publisher", s("Igor Pavlov")),
                    ("WindowsInstaller", RawValue::Num(1)),
                ],
            ),
        )
    };
    let r = run(inv(
        vec![
            (
                UninstallHive::Machine64,
                app_key(
                    "7-Zip",
                    "7-Zip 23.01 (x64)",
                    &[
                        ("DisplayVersion", s("23.01")),
                        ("Publisher", s("Igor Pavlov")),
                        ("InstallLocation", s(r"C:\Program Files\7-Zip\")),
                        ("EstimatedSize", RawValue::Num(5_000)),
                    ],
                ),
            ),
            (
                UninstallHive::Machine32,
                app_key(
                    "7-Zip",
                    "7-Zip 23.01",
                    &[
                        ("DisplayVersion", s("23.01")),
                        ("Publisher", s("Igor Pavlov")),
                    ],
                ),
            ),
            msi("7-Zip (64-bit)", "23.01"),
        ],
        vec![],
    ));
    assert_eq!(r.apps.len(), 1, "{:#?}", r.apps);
    let a = &r.apps[0];
    assert_eq!(a.name, "7-Zip 23.01 (x64)");
    assert_eq!(a.scope, Scope::Machine);
    assert_eq!(a.arch, Some(Arch::X64));
    assert_eq!(a.sources, [AppSource::UninstallKey, AppSource::Msi]);
    assert_eq!(a.uninstall_keys.len(), 3);
    assert!(a.uninstall_keys[1].starts_with(r"HKLM\SOFTWARE\WOW6432Node\"));
    assert_eq!(a.msi_product_code.as_deref(), Some(code));
    assert_eq!(
        a.install_location.as_deref(),
        Some(r"C:\Program Files\7-Zip\")
    );
    assert_eq!(a.estimated_size_kb, Some(5_000));
}

#[test]
fn wow_only_app_is_x86_and_msi_code_needs_guid() {
    let r = run(inv(
        vec![(
            UninstallHive::Machine32,
            app_key("Foo_is1", "Foo", &[("WindowsInstaller", RawValue::Num(1))]),
        )],
        vec![],
    ));
    assert_eq!(r.apps[0].arch, Some(Arch::X86));
    assert_eq!(r.apps[0].msi_product_code, None);
    assert_eq!(r.apps[0].sources, [AppSource::UninstallKey, AppSource::Msi]);
}

#[test]
fn per_user_installs_are_separate_records() {
    let zalo = || app_key("Zalo", "Zalo", &[("Publisher", s("VNG Corp."))]);
    let r = run(inv(
        vec![
            (UninstallHive::User(sid(1001)), zalo()),
            (UninstallHive::User(sid(1002)), zalo()),
            (UninstallHive::Machine64, zalo()),
        ],
        vec![],
    ));
    let scopes: BTreeSet<_> = r.apps.iter().map(|a| a.scope.clone()).collect();
    assert_eq!(r.apps.len(), 3);
    assert_eq!(
        scopes,
        BTreeSet::from([
            Scope::Machine,
            Scope::User(sid(1001)),
            Scope::User(sid(1002))
        ])
    );
    let user = r
        .apps
        .iter()
        .find(|a| a.scope == Scope::User(sid(1001)))
        .unwrap();
    assert_eq!(user.arch, None);
    assert_eq!(
        user.uninstall_keys,
        [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Zalo"]
    );
}

#[test]
fn different_versions_or_publishers_stay_apart() {
    let py = |k: &str, v: &str| {
        (
            UninstallHive::Machine64,
            app_key(
                k,
                &format!("Python {v} (64-bit)"),
                &[
                    ("DisplayVersion", s(v)),
                    ("Publisher", s("Python Software Foundation")),
                ],
            ),
        )
    };
    let r = run(inv(vec![py("a", "3.11.9"), py("b", "3.12.1")], vec![]));
    assert_eq!(r.apps.len(), 2);

    let r = run(inv(
        vec![
            (
                UninstallHive::Machine64,
                app_key("a", "Tool", &[("Publisher", s("Alpha Inc."))]),
            ),
            (
                UninstallHive::Machine64,
                app_key("b", "Tool", &[("Publisher", s("Beta LLC"))]),
            ),
            (
                UninstallHive::Machine32,
                app_key("c", "Tool (x86)", &[("Publisher", s("alpha, inc"))]),
            ),
        ],
        vec![],
    ));
    assert_eq!(r.apps.len(), 2, "{:#?}", r.apps);
}

#[test]
fn name_normalization() {
    let cases = [
        ("7-Zip 23.01 (x64)", "7-zip"),
        ("Notepad++ (64-bit x64)", "notepad++"),
        ("  Google   Chrome ", "google chrome"),
        ("Mozilla Firefox (x64 en-US)", "mozilla firefox"),
        ("Python 3.12.1 (64-bit)", "python"),
        ("Zoom Workplace (64 bit)", "zoom workplace"),
        ("AnyDesk - v8.0", "anydesk"),
        ("Git x64", "git"),
        ("VLC media player", "vlc media player"),
        ("Microsoft 365", "microsoft 365"),
        ("Paint 3D", "paint 3d"),
        ("Foo [x86]", "foo"),
        ("WinRAR 7.01 (64-bit)", "winrar"),
        ("UniKey 4.6 RC2", "unikey 4.6 rc2"),
        ("Tool (Remove only)", "tool (remove only)"),
    ];
    for (raw, want) in cases {
        assert_eq!(normalize_name(raw), want, "{raw}");
    }
    assert_eq!(normalize_publisher("Microsoft Corporation"), "microsoft");
    assert_eq!(normalize_publisher("Google LLC"), "google");
    assert_eq!(normalize_publisher("Mozilla"), "mozilla");
    assert_eq!(normalize_publisher("VNG Corp."), "vng");
    assert_eq!(normalize_publisher("Foxit Software Inc."), "foxit software");
    assert_eq!(normalize_publisher("Co"), "co");
}

// ---------------------------------------------------------------------------------------------
// Appx

fn pkg(full: &str, display: &str, root: &str, extra: &[(&str, RawValue)]) -> RawKey {
    let mut values = vec![
        ("DisplayName", s(display)),
        ("PackageRootFolder", s(root)),
        ("PackageID", s(full)),
    ];
    values.extend(extra.iter().cloned());
    key(full, &values)
}

#[test]
fn appx_filters_and_names() {
    let wa = |full: &str| format!(r"C:\Program Files\WindowsApps\{full}");
    let u = sid(1001);
    let keep_full = "SpotifyAB.SpotifyMusic_1.250.0.0_x64__zpdnekdrzrea0";
    let keep_old = "SpotifyAB.SpotifyMusic_1.249.0.0_x64__zpdnekdrzrea0";
    let teams = "MSTeams_26304.1207.5384.858_arm64__8wekyb3d8bbwe";
    let neutral = "crm.example-F7C8E47D_1.0.0.0_neutral__3qf2hzpnj9phc";
    let skipped = [
        // framework
        pkg(
            "Microsoft.NET.Native.Framework.2.2_2.2.29512.0_x64__8wekyb3d8bbwe",
            "Microsoft .Net Native Framework Package 2.2",
            &wa("x"),
            &[("Framework", RawValue::Num(1))],
        ),
        // framework theo tên, không có cờ
        pkg(
            "Microsoft.VCLibs.140.00_14.0.33519.0_x64__8wekyb3d8bbwe",
            "Microsoft Visual C++ 2015 UWP Runtime Package",
            &wa("y"),
            &[],
        ),
        pkg(
            "Microsoft.UI.Xaml.2.8_8.2501.31001.0_x64__8wekyb3d8bbwe",
            "Microsoft.UI.Xaml.2.8",
            &wa("z"),
            &[],
        ),
        // gói tài nguyên
        pkg(
            "Microsoft.WindowsCalculator_11.2607.0.0_neutral_split.scale-125_8wekyb3d8bbwe",
            "Calculator",
            &wa("r"),
            &[],
        ),
        // gói hệ thống
        pkg(
            "Microsoft.Windows.ShellExperienceHost_10.0.26100.1_neutral_neutral_cw5n1h2txyewy",
            "@{Microsoft.Windows.ShellExperienceHost?ms-resource://x/y}",
            r"C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy",
            &[],
        ),
        pkg(
            "Microsoft.Windows.Photos_2608.1401.21.0_x64__8wekyb3d8bbwe",
            "ms-resource:AppStoreName",
            &wa("p"),
            &[],
        ),
        pkg(
            "Microsoft.HEVCVideoExtension_2.5.48.0_x64__8wekyb3d8bbwe",
            "ms-resource:AppStoreName",
            &wa("h"),
            &[],
        ),
        // app có sẵn trong Windows 11
        pkg(
            "Microsoft.WindowsCalculator_11.2607.0.0_x64__8wekyb3d8bbwe",
            "ms-resource:AppStoreName",
            &wa("c"),
            &[],
        ),
        // gói sparse của app Win32 (đã có trong khóa Uninstall)
        pkg(
            "NotepadPlusPlus_1.0.0.0_neutral__2247w0b46hfww",
            "Notepad++",
            r"C:\Program Files\Notepad++\contextMenu",
            &[],
        ),
        // thiếu thư mục, tên gói sai dạng
        key("NoRoot_1.0.0.0_x64__abc", &[("DisplayName", s("No Root"))]),
        pkg("bad-name", "Bad", &wa("b"), &[]),
    ];
    let mut packages: Vec<(Sid, RawKey)> = skipped.into_iter().map(|k| (u.clone(), k)).collect();
    packages.push((
        u.clone(),
        pkg(keep_old, "ms-resource:AppStoreName", &wa(keep_old), &[]),
    ));
    packages.push((
        u.clone(),
        pkg(
            keep_full,
            "@{SpotifyAB.SpotifyMusic_1.250.0.0_x64__zpdnekdrzrea0?ms-resource://Spotify/AppName}",
            &wa(keep_full),
            &[],
        ),
    ));
    packages.push((u.clone(), pkg(teams, "Microsoft Teams", &wa(teams), &[])));
    packages.push((sid(1002), pkg(teams, "Microsoft Teams", &wa(teams), &[])));
    packages.push((
        u.clone(),
        pkg(neutral, "Dự án · WorkFlow", &wa(neutral), &[]),
    ));

    let r = run(inv(vec![], packages));
    assert_eq!(
        names(&r),
        [
            "Dự án · WorkFlow",
            "Microsoft Teams",
            "Microsoft Teams",
            "SpotifyAB.SpotifyMusic"
        ],
        "{:#?}",
        r.apps
    );
    let spotify = r.apps.last().unwrap();
    assert_eq!(spotify.version.as_deref(), Some("1.250.0.0"));
    assert_eq!(spotify.package_full_name.as_deref(), Some(keep_full));
    assert_eq!(
        spotify.package_family.as_deref(),
        Some("SpotifyAB.SpotifyMusic_zpdnekdrzrea0")
    );
    assert_eq!(spotify.arch, Some(Arch::X64));
    assert_eq!(spotify.sources, [AppSource::Appx]);
    assert_eq!(spotify.scope, Scope::User(u.clone()));
    assert!(spotify.uninstall_keys.is_empty());
    assert_eq!(r.apps[1].arch, Some(Arch::Arm64));
    assert_eq!(r.apps[0].arch, None);
}

/// PWA do Edge/Chrome đóng gói có cả mục Uninstall HKCU và gói Appx: một bản ghi (mục Uninstall).
/// Gói cùng tên của user khác vẫn giữ.
#[test]
fn appx_same_name_as_user_uninstall_entry_is_dropped() {
    let full = "remotedesktop.google.com-906A0B3D_1.0.0.0_neutral__h2dphjv1brgng";
    let root = format!(r"C:\Program Files\WindowsApps\{full}");
    let r = run(inv(
        vec![(
            UninstallHive::User(sid(1001)),
            app_key(
                "msedge-pwa",
                "Chrome Remote Desktop",
                &[("DisplayVersion", s("1.0"))],
            ),
        )],
        vec![
            (sid(1001), pkg(full, "Chrome Remote Desktop", &root, &[])),
            (sid(1002), pkg(full, "Chrome Remote Desktop", &root, &[])),
        ],
    ));
    assert_eq!(r.apps.len(), 2, "{:#?}", r.apps);
    assert_eq!(r.apps[0].scope, Scope::User(sid(1001)));
    assert_eq!(r.apps[0].sources, [AppSource::UninstallKey]);
    assert_eq!(r.apps[1].scope, Scope::User(sid(1002)));
    assert_eq!(r.apps[1].sources, [AppSource::Appx]);
}

#[test]
fn package_full_name_parts() {
    let id = parse_package_full_name("Microsoft.WindowsTerminal_1.25.3131.0_x64__8wekyb3d8bbwe")
        .unwrap();
    assert_eq!(id.name, "Microsoft.WindowsTerminal");
    assert_eq!(id.version, "1.25.3131.0");
    assert_eq!(id.arch, "x64");
    assert_eq!(id.resource_id, "");
    assert_eq!(id.family(), "Microsoft.WindowsTerminal_8wekyb3d8bbwe");
    assert!(parse_package_full_name("a_b_c_d").is_none());
    assert!(parse_package_full_name("a_b_c_d_e_f").is_none());
    assert_eq!(package_arch("x64"), Some(Arch::X64));
    assert_eq!(package_arch("ARM64"), Some(Arch::Arm64));
    assert_eq!(package_arch("x86"), Some(Arch::X86));
    assert_eq!(package_arch("neutral"), None);
}

// ---------------------------------------------------------------------------------------------
// winget export

const EXPORT: &str = r#"{
	"$schema" : "https://aka.ms/winget-packages.schema.2.0.json",
	"CreationDate" : "2026-12-10T01:59:25.396-00:00",
	"Sources" :
	[
		{
			"Packages" : [
				{ "PackageIdentifier" : "Git.Git" },
				{ "PackageIdentifier" : "Microsoft.VisualStudioCode", "Version" : "1.95.0" },
				{ "PackageIdentifier" : "VNG.ZaloPC" }
			],
			"SourceDetails" : {
				"Argument" : "https://cdn.winget.microsoft.com/cache",
				"Identifier" : "Microsoft.Winget.Source_8wekyb3d8bbwe",
				"Name" : "winget",
				"Type" : "Microsoft.PreIndexed.Package"
			}
		},
		{
			"Packages" : [ { "PackageIdentifier" : "9NBLGGH4NNS1" } ],
			"SourceDetails" : {
				"Argument" : "https://storeedgefd.dsx.mp.microsoft.com/v9.0",
				"Identifier" : "StoreEdgeFD",
				"Name" : "msstore",
				"Type" : "Microsoft.Rest"
			}
		},
		{
			"Packages" : [ { "PackageIdentifier" : "Contoso.Internal" } ],
			"SourceDetails" : { "Name" : "contoso", "Identifier" : "x", "Type" : "Microsoft.Rest", "Argument" : "https://x" }
		}
	],
	"WinGetVersion" : "1.12.350"
}"#;

#[test]
fn winget_export_json() {
    let ids = parse_winget_export(EXPORT).unwrap();
    assert_eq!(
        ids,
        BTreeSet::from([
            "Git.Git".to_string(),
            "Microsoft.VisualStudioCode".to_string(),
            "VNG.ZaloPC".to_string()
        ])
    );
    // BOM đầu file.
    assert_eq!(
        parse_winget_export(&format!("\u{feff}{EXPORT}")).unwrap(),
        ids
    );
    // Nguồn winget đúng nhưng không có gói.
    let empty = EXPORT
        .replace(r#"{ "PackageIdentifier" : "Git.Git" },"#, "")
        .replace(
            r#"{ "PackageIdentifier" : "Microsoft.VisualStudioCode", "Version" : "1.95.0" },"#,
            "",
        )
        .replace(r#"{ "PackageIdentifier" : "VNG.ZaloPC" }"#, "");
    assert_ne!(empty, EXPORT);
    assert!(parse_winget_export(&empty).unwrap().is_empty());

    // Hỏng: câu tiếng Việt, có dòng/cột, không chép chữ của serde_json.
    for bad in ["", "{", "42", r#"{"Sources": "x"}"#, "not json"] {
        let e = parse_winget_export(bad).unwrap_err();
        assert!(e.contains("winget") && e.contains("dòng"), "{e}");
        assert!(!e.contains("expected"), "{e}");
    }
}

/// Nguồn tên `winget` lệch một trong 4 trường → bỏ cả tập (kể cả gói của nguồn khác), cảnh báo
/// không lộ mã gói.
#[test]
fn winget_source_must_be_official() {
    let fields = [
        (r#""Name" : "winget""#, r#""Name" : "Winget""#),
        (
            r#""Identifier" : "Microsoft.Winget.Source_8wekyb3d8bbwe""#,
            r#""Identifier" : "Contoso.Fake.Source""#,
        ),
        (
            r#""Type" : "Microsoft.PreIndexed.Package""#,
            r#""Type" : "Microsoft.Rest""#,
        ),
        (
            r#""Argument" : "https://cdn.winget.microsoft.com/cache""#,
            r#""Argument" : "https://evil.example/cache""#,
        ),
    ];
    for (good, bad) in fields {
        let changed = EXPORT.replacen(good, bad, 1);
        assert_ne!(changed, EXPORT, "{good}");
        let e = parse_winget_export(&changed).unwrap_err();
        assert!(e.contains("winget"), "{e}");
        assert!(!e.contains("Git.Git") && !e.contains("evil"), "{e}");
    }
    // Thiếu trường.
    let missing = EXPORT.replacen(
        r#""Argument" : "https://cdn.winget.microsoft.com/cache","#,
        "",
        1,
    );
    assert_ne!(missing, EXPORT);
    assert!(parse_winget_export(&missing).is_err());
    // Không có nguồn winget.
    for no_source in [
        "{}",
        r#"{"Sources": []}"#,
        r#"{"Sources": [{"Packages": [{"PackageIdentifier": "Git.Git"}]}]}"#,
        r#"{"Sources": [{"Packages": [], "SourceDetails": {"Name": "msstore", "Identifier": "StoreEdgeFD", "Type": "Microsoft.Rest", "Argument": "https://storeedgefd.dsx.mp.microsoft.com/v9.0"}}]}"#,
    ] {
        let e = parse_winget_export(no_source).unwrap_err();
        assert!(e.contains("không có nguồn winget"), "{e}");
    }
}

/// Runner giả: ghi `json` vào đường dẫn sau `-o` (nếu có) rồi trả `status`.
struct Fake {
    json: Option<&'static str>,
    status: io::Result<RunStatus>,
    seen: std::sync::Mutex<Vec<PathBuf>>,
}

impl Fake {
    fn new(json: Option<&'static str>, status: io::Result<RunStatus>) -> Self {
        Self {
            json,
            status,
            seen: Default::default(),
        }
    }
}

// `winget_installed` chỉ chạy winget theo đường dẫn tuyệt đối (`Path::is_absolute`), mà `C:\...` chỉ tuyệt đối trên
// Windows. Ngoài Windows dùng một đường dẫn tuyệt đối kiểu Unix để phần logic (mã thoát, file tạm, cảnh báo) vẫn được
// kiểm trên Linux; trên Windows giữ đường dẫn thật.
#[cfg(windows)]
const WINGET: &str = r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_x\winget.exe";
#[cfg(not(windows))]
const WINGET: &str = "/opt/WindowsApps/Microsoft.DesktopAppInstaller_x/winget.exe";
/// Dấu hiệu một đường dẫn tuyệt đối trong chữ cảnh báo (exe winget hay file tạm) trên nền đang chạy.
#[cfg(windows)]
const ABS_MARK: &str = r":\";
#[cfg(not(windows))]
const ABS_MARK: &str = "/";

impl CommandRunner for Fake {
    fn run(&self, program: &Path, args: &[OsString], timeout: Duration) -> io::Result<RunStatus> {
        assert_eq!(program, Path::new(WINGET));
        assert_eq!(timeout, Duration::from_secs(7));
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "export");
        assert_eq!(args[1], "-o");
        assert!(args.contains(&"--accept-source-agreements".to_string()));
        assert!(args.contains(&"--disable-interactivity".to_string()));
        let out = PathBuf::from(&args[2]);
        if let Some(j) = self.json {
            std::fs::write(&out, j).unwrap();
        }
        self.seen.lock().unwrap().push(out);
        match &self.status {
            Ok(s) => Ok(*s),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        }
    }
}

/// File tạm trong một thư mục thường (bản Windows thật dùng `tos_win::apps::ExportDir`).
struct PlainFiles(PathBuf);

impl ExportFiles for PlainFiles {
    fn new_file(&self) -> io::Result<PathBuf> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        Ok(self
            .0
            .join(format!("{}.json", NEXT.fetch_add(1, Ordering::Relaxed))))
    }

    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tos-apps-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn winget_runner_outcomes() {
    let dir = scratch("winget");
    let files = PlainFiles(dir.clone());
    let exe = Some(Path::new(WINGET));
    let t = Duration::from_secs(7);
    let cases: Vec<(Fake, bool)> = vec![
        (Fake::new(Some(EXPORT), Ok(RunStatus::Exited(0))), true),
        // Mã thoát khác 0 (dù có file) → rỗng + cảnh báo.
        (
            Fake::new(Some(EXPORT), Ok(RunStatus::Exited(-1978335212))),
            false,
        ),
        (Fake::new(None, Ok(RunStatus::TimedOut)), false),
        (
            Fake::new(None, Err(io::Error::from(io::ErrorKind::NotFound))),
            false,
        ),
        (
            Fake::new(None, Err(io::Error::from(io::ErrorKind::PermissionDenied))),
            false,
        ),
        // Mã 0 nhưng không có file, file hỏng, không có nguồn winget.
        (Fake::new(None, Ok(RunStatus::Exited(0))), false),
        (Fake::new(Some("{oops"), Ok(RunStatus::Exited(0))), false),
        (Fake::new(Some("{}"), Ok(RunStatus::Exited(0))), false),
    ];
    for (i, (fake, ok)) in cases.into_iter().enumerate() {
        let got = winget_installed(exe, &fake, &files, t);
        if ok {
            assert!(got.warnings.is_empty(), "case {i}: {:?}", got.warnings);
            assert_eq!(got.ids.len(), 3);
        } else {
            assert!(got.ids.is_empty(), "case {i}");
            assert_eq!(got.warnings.len(), 1, "case {i}");
            // Cảnh báo không có mã gói hay đường dẫn.
            let w = &got.warnings[0];
            assert!(
                !w.contains("Git.Git") && !w.contains(ABS_MARK),
                "case {i}: {w}"
            );
        }
        // File tạm nằm trong `dir` và đã bị xóa.
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].parent(), Some(dir.as_path()));
        assert!(!seen[0].exists(), "case {i}: file tạm còn");
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    let timed = winget_installed(exe, &Fake::new(None, Ok(RunStatus::TimedOut)), &files, t);
    assert!(timed.warnings[0].contains("7 giây"), "{:?}", timed.warnings);
    let code = winget_installed(
        exe,
        &Fake::new(None, Ok(RunStatus::Exited(-1978335212))),
        &files,
        t,
    );
    assert!(
        code.warnings[0].contains("0x8A150014"),
        "{:?}",
        code.warnings
    );

    // Không có đường dẫn winget, hoặc đường dẫn tương đối (sẽ tìm theo PATH): không chạy gì.
    for exe in [None, Some(Path::new("winget.exe"))] {
        let fake = Fake::new(Some(EXPORT), Ok(RunStatus::Exited(0)));
        let got = winget_installed(exe, &fake, &files, t);
        assert!(got.ids.is_empty());
        assert!(
            got.warnings[0].contains("chưa có winget"),
            "{:?}",
            got.warnings
        );
        assert!(fake.seen.lock().unwrap().is_empty());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn build_carries_winget_set_and_warnings() {
    let mut i = inv(vec![], vec![]);
    i.warnings.push("Không đọc được ứng dụng của B.".into());
    let r = build(
        i,
        &Excluded::default(),
        WingetScan {
            ids: BTreeSet::from(["Git.Git".to_string()]),
            warnings: vec!["winget lỗi".into()],
        },
    );
    assert!(r.apps.is_empty());
    assert_eq!(r.winget_installed.len(), 1);
    assert_eq!(r.warnings, ["Không đọc được ứng dụng của B.", "winget lỗi"]);
}

#[test]
fn display_icon_is_read_and_merged() {
    let r = run(inv(
        vec![
            (
                UninstallHive::Machine64,
                app_key(
                    "Acme",
                    "Acme",
                    &[("DisplayIcon", s(r#"  "C:\Program Files\Acme\acme.exe",0 "#))],
                ),
            ),
            (
                UninstallHive::Machine64,
                app_key("Bare", "Bare", &[("DisplayIcon", s("   "))]),
            ),
        ],
        vec![],
    ));
    let acme = r.apps.iter().find(|a| a.name == "Acme").unwrap();
    assert_eq!(
        acme.display_icon.as_deref(),
        Some(r#""C:\Program Files\Acme\acme.exe",0"#)
    );
    let bare = r.apps.iter().find(|a| a.name == "Bare").unwrap();
    assert_eq!(bare.display_icon, None);

    // Bản ghi 64-bit không có DisplayIcon, bản WOW có: gộp lấy của bản WOW.
    let r = run(inv(
        vec![
            (UninstallHive::Machine64, app_key("Foo", "Foo", &[])),
            (
                UninstallHive::Machine32,
                app_key("Foo", "Foo", &[("DisplayIcon", s(r"C:\Foo\foo.exe"))]),
            ),
        ],
        vec![],
    ));
    assert_eq!(r.apps.len(), 1, "{:#?}", r.apps);
    assert_eq!(r.apps[0].display_icon.as_deref(), Some(r"C:\Foo\foo.exe"));
}
