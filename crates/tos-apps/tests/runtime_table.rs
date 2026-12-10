//! Bảng `rules/runtimes.json` nhúng trong chương trình: hợp lệ, đủ các runtime P5-4 yêu cầu, đúng bằng file của repo.

use std::path::Path;

use tos_apps::is_winget_id;
use tos_apps::runtime::{
    Arch, EMBEDDED_TABLE_JSON, RuntimeKind, RuntimeTable, embedded_table, is_trusted,
};

fn repo_table() -> &'static RuntimeTable {
    embedded_table()
}

/// Mục vcredist nhận DLL `dll` cho kiến trúc `arch`.
fn vc_id(t: &RuntimeTable, dll: &str, arch: Arch) -> Option<String> {
    t.entries()
        .iter()
        .find(|e| {
            e.kind == RuntimeKind::Vcredist
                && e.arch == Some(arch)
                && e.imports.iter().any(|d| d.eq_ignore_ascii_case(dll))
        })
        .map(|e| e.id.clone())
}

#[test]
fn repo_runtime_table_is_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/runtimes.json");
    let on_disk = std::fs::read_to_string(path).unwrap();
    assert_eq!(on_disk, EMBEDDED_TABLE_JSON);
    let t = repo_table();
    assert!(t.entries().len() >= 29);
    assert!(
        t.entries()
            .iter()
            .all(|e| is_winget_id(&e.id) && is_trusted(&e.id))
    );
    assert!(!is_trusted("Contoso.Runtime"));
}

#[test]
fn vc_redist_versions_and_arches() {
    let t = repo_table();
    for arch in [Arch::X64, Arch::X86, Arch::Arm64] {
        let label = match arch {
            Arch::X64 => "x64",
            Arch::X86 => "x86",
            Arch::Arm64 => "arm64",
        };
        for dll in [
            "vcruntime140.dll",
            "vcruntime140_1.dll",
            "msvcp140.dll",
            "msvcp140_1.dll",
        ] {
            assert_eq!(
                vc_id(t, dll, arch),
                Some(format!("Microsoft.VCRedist.2015+.{label}")),
                "{dll}"
            );
        }
    }
    let older = [
        ("2013", "120"),
        ("2012", "110"),
        ("2010", "100"),
        ("2008", "90"),
        ("2005", "80"),
    ];
    for (year, n) in older {
        for (arch, label) in [(Arch::X64, "x64"), (Arch::X86, "x86")] {
            for dll in [format!("msvcr{n}.dll"), format!("msvcp{n}.dll")] {
                assert_eq!(
                    vc_id(t, &dll, arch),
                    Some(format!("Microsoft.VCRedist.{year}.{label}")),
                    "{dll}"
                );
            }
        }
        // Không có bản ARM64 cho VC++ trước 2015.
        assert_eq!(vc_id(t, &format!("msvcr{n}.dll"), Arch::Arm64), None);
    }
}

#[test]
fn dotnet_majors_6_to_10() {
    let t = repo_table();
    let families = [
        (
            "Microsoft.WindowsDesktop.App",
            "Microsoft.DotNet.DesktopRuntime",
        ),
        ("Microsoft.NETCore.App", "Microsoft.DotNet.Runtime"),
        ("Microsoft.AspNetCore.App", "Microsoft.DotNet.AspNetCore"),
    ];
    for (framework, prefix) in families {
        for major in 6..=10 {
            let e = t
                .entries()
                .iter()
                .find(|e| e.framework.as_deref() == Some(framework) && e.major == Some(major))
                .unwrap_or_else(|| panic!("{framework} {major}"));
            assert_eq!(e.id, format!("{prefix}.{major}"));
            assert_eq!(e.kind, RuntimeKind::Dotnet);
        }
    }
}

#[test]
fn webview2_signals() {
    let t = repo_table();
    let e = t
        .entries()
        .iter()
        .find(|e| e.kind == RuntimeKind::Webview2)
        .unwrap();
    assert_eq!(e.id, "Microsoft.EdgeWebView2Runtime");
    assert!(
        e.imports
            .iter()
            .any(|d| d.eq_ignore_ascii_case("WebView2Loader.dll"))
    );
    for f in ["WebView2Loader.dll", "EmbeddedBrowserWebView.dll"] {
        assert!(e.files.iter().any(|x| x.eq_ignore_ascii_case(f)), "{f}");
    }
}
