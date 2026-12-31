//! P4-6: logic cài winget (ADR 0013 mục 4.3–4.6), kể cả "Test bắt buộc ở P4-6". P6-3 (I-1): `RunEnd`, `WingetOps`,
//! `verify`, `prepare_request`, (f) theo mọi installer chạy được.

use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use tos_apps::install::*;
use tos_apps::rules::{AppRule, RuleSet};
use tos_apps::winget::WingetMap;
use tos_model::{
    AppId, AppOutcome, AppRecord, AppSource, AppStrategy, Arch, InstallScope, InstallTree,
    JournalAction, Sid, Tier, UninstallEntry,
};

const OK: i32 = 0;
const NOT_FOUND: i32 = 0x8A15_0014_u32 as i32;
const NO_INSTALLER: i32 = 0x8A15_0010_u32 as i32;
const NO_NETWORK: i32 = 0x8A15_0107_u32 as i32;
const REBOOT: i32 = 0x8A15_0109_u32 as i32;
const ALREADY: i32 = 0x8A15_0061_u32 as i32;
const HASH_MISMATCH: i32 = 0x8A15_0011_u32 as i32;

const UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_WOW: &str = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

fn entry(root: &str, key: &str, name: &str, version: &str, last_write: u64) -> UninstallEntry {
    UninstallEntry {
        key: format!(r"{root}\{key}"),
        display_name: name.into(),
        display_version: Some(version.into()),
        install_location: None,
        last_write,
    }
}

fn other_app() -> UninstallEntry {
    entry(UNINSTALL, "{OTHER}", "Ứng dụng khác", "1.0", 1)
}

fn writer() -> UninstallEntry {
    entry(UNINSTALL, "AcmeWriter", "Acme Writer 2.0", "2.0", 100)
}

fn names() -> Vec<String> {
    vec!["Acme Writer*".into()]
}

fn user() -> InstallScope {
    InstallScope::User(Sid("S-1-5-21-1-2-3-1001".into()))
}

fn facts(scope: InstallScope, codes: Option<Vec<String>>) -> InstallFacts {
    InstallFacts {
        scope,
        verified: true,
        match_names: names(),
        before: vec![other_app()],
        manifest_codes: codes,
    }
}

fn probe(list: Option<i32>, entries: Option<Vec<UninstallEntry>>) -> ProbeResult {
    ProbeResult {
        list_exit_code: list,
        entries,
    }
}

fn after_ok() -> ProbeResult {
    probe(Some(OK), Some(vec![other_app(), writer()]))
}

fn codes(c: &[&str]) -> Option<Vec<String>> {
    Some(c.iter().map(|s| s.to_string()).collect())
}

fn strs(v: &[OsString]) -> Vec<String> {
    v.iter().map(|s| s.to_string_lossy().into_owned()).collect()
}

// ---------------------------------------------------------------------------------------------
// Bảng mã

#[test]
fn each_code_is_in_exactly_one_group_per_command() {
    for cmd in [
        WingetCommand::List,
        WingetCommand::Install,
        WingetCommand::Download,
        WingetCommand::Uninstall,
    ] {
        let table = code_table(cmd);
        let mut seen = HashSet::new();
        for (code, group) in table {
            assert!(seen.insert(*code), "{cmd:?}: mã {code:#X} trùng");
            assert_ne!(*group, CodeGroup::Other, "{cmd:?}: {code:#X}");
            assert_eq!(code_group(cmd, *code as i32), *group);
        }
        // Mã ngoài bảng là lỗi khác.
        assert_eq!(code_group(cmd, HASH_MISMATCH), CodeGroup::Other);
        assert_eq!(code_group(cmd, 1), CodeGroup::Other);
        assert_eq!(code_group(cmd, -1), CodeGroup::Other);
    }
}

#[test]
fn key_codes_map_to_expected_groups() {
    use CodeGroup::*;
    use WingetCommand::*;
    assert_eq!(code_group(List, OK), Success);
    assert_eq!(code_group(List, NOT_FOUND), NotFound);
    assert_eq!(code_group(List, NO_NETWORK), Other);
    assert_eq!(code_group(Install, OK), Success);
    assert_eq!(code_group(Install, REBOOT), SuccessReboot);
    assert_eq!(code_group(Install, ALREADY), AlreadyInstalled);
    assert_eq!(code_group(Install, NO_INSTALLER), NotApplicable);
    assert_eq!(code_group(Install, NO_NETWORK), Transient);
    // Khởi động lại **rồi mới** cài: không phải thành công.
    assert_eq!(code_group(Install, 0x8A15_010A_u32 as i32), Other);
    assert_eq!(code_group(Uninstall, NOT_FOUND), NotFound);
}

// ---------------------------------------------------------------------------------------------
// Đối số

#[test]
fn args_are_fixed_arrays_with_scope() {
    let tail = [
        "--exact",
        "--source",
        "winget",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--scope",
    ];
    let list = strs(&list_args("Acme.Writer", CommandScope::User).unwrap());
    assert_eq!(list[..3], ["list", "--id", "Acme.Writer"]);
    assert_eq!(list[3..9], tail);
    assert_eq!(list[9], "user");

    let install = strs(&install_args("Acme.Writer", Some("2.0.1"), CommandScope::Machine).unwrap());
    assert_eq!(
        install,
        [
            "install",
            "--id",
            "Acme.Writer",
            "--version",
            "2.0.1",
            "--silent",
            "--accept-package-agreements",
            "--exact",
            "--source",
            "winget",
            "--accept-source-agreements",
            "--disable-interactivity",
            "--scope",
            "machine"
        ]
    );
    let no_v = strs(&install_args("Acme.Writer", None, CommandScope::Machine).unwrap());
    assert!(!no_v.contains(&"--version".to_string()));

    let dir = if cfg!(windows) {
        Path::new(r"C:\Temp\TransferOS-download\ab12")
    } else {
        Path::new("/tmp/TransferOS-download/ab12")
    };
    let dl = strs(&download_args("Acme.Writer", "2.0.1", dir).unwrap());
    assert_eq!(
        dl[..7],
        [
            "download",
            "--id",
            "Acme.Writer",
            "--version",
            "2.0.1",
            "--download-directory",
            &*dir.to_string_lossy()
        ]
    );
    assert_eq!(dl.last().unwrap(), "machine");

    let un = strs(
        &uninstall_args(
            "{11111111-2222-3333-4444-555555555555}",
            CommandScope::Machine,
        )
        .unwrap(),
    );
    assert_eq!(
        un[..4],
        [
            "uninstall",
            "--product-code",
            "{11111111-2222-3333-4444-555555555555}",
            "--silent"
        ]
    );
    assert!(!un.contains(&"--id".to_string()));
}

#[test]
fn bad_inputs_never_become_arguments() {
    assert_eq!(
        list_args("--force", CommandScope::User),
        Err(ArgError::WingetId)
    );
    assert_eq!(
        list_args("Acme Writer", CommandScope::User),
        Err(ArgError::WingetId)
    );
    let long = "9".repeat(MAX_VERSION_CHARS + 1);
    for v in ["", "-1", "1 2", "1;2", long.as_str()] {
        assert_eq!(
            install_args("Acme.Writer", Some(v), CommandScope::Machine),
            Err(ArgError::Version),
            "{v:?}"
        );
    }
    assert_eq!(
        download_args("Acme.Writer", "2.0", Path::new("relative")),
        Err(ArgError::DownloadDir)
    );
    assert_eq!(
        uninstall_args("-VendorApp", CommandScope::Machine),
        Err(ArgError::ProductCode)
    );
    assert_eq!(
        uninstall_args("AcmeWriter", CommandScope::User),
        Err(ArgError::UserUninstall)
    );
}

// ---------------------------------------------------------------------------------------------
// Dò trước khi cài

#[test]
fn pre_check_cases() {
    let n = names();
    assert_eq!(
        pre_check(&probe(Some(NOT_FOUND), Some(vec![other_app()])), &n),
        PreCheck::Install
    );
    assert_eq!(
        pre_check(&probe(Some(OK), Some(vec![])), &n),
        PreCheck::AlreadyInstalled
    );
    // `list` không thấy nhưng ảnh chụp có mục khớp.
    assert_eq!(
        pre_check(&probe(Some(NOT_FOUND), Some(vec![writer()])), &n),
        PreCheck::AlreadyInstalled
    );
    // Dò lỗi xét trước "đã có": đọc khóa lỗi dù `list` thấy, `list` lỗi/quá hạn dù ảnh có mục khớp.
    assert_eq!(pre_check(&probe(Some(OK), None), &n), PreCheck::Manual);
    assert_eq!(
        pre_check(&probe(None, Some(vec![writer()])), &n),
        PreCheck::Manual
    );
    assert_eq!(
        pre_check(&probe(Some(NO_NETWORK), Some(vec![writer()])), &n),
        PreCheck::Manual
    );
    assert_eq!(
        pre_check(&probe(Some(NOT_FOUND), None), &n),
        PreCheck::Manual
    );
    assert_eq!(pre_check(&probe(None, Some(vec![])), &n), PreCheck::Manual);
    assert_eq!(
        pre_check(&probe(Some(NO_NETWORK), Some(vec![])), &n),
        PreCheck::Manual
    );
}

// ---------------------------------------------------------------------------------------------
// (f) manifest V

fn inst(scope: Option<ManifestScope>, arch: Option<Arch>, c: &[&str]) -> ManifestInstaller {
    ManifestInstaller {
        scope,
        arch,
        product_codes: c.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn manifest_codes_filter_by_scope_and_arch() {
    let m = ManifestCodes {
        installers: vec![
            inst(Some(ManifestScope::User), Some(Arch::X64), &["UserOnly"]),
            inst(
                Some(ManifestScope::Machine),
                Some(Arch::Arm64),
                &["ArmOnly"],
            ),
            inst(
                Some(ManifestScope::Machine),
                Some(Arch::X64),
                &["AcmeWriter"],
            ),
        ],
    };
    assert_eq!(
        machine_codes(&m, runnable_arches(Arch::X64)),
        codes(&["acmewriter"])
    );
    // Không installer nào chạy được; không biết kiến trúc máy đích.
    assert_eq!(machine_codes(&m, runnable_arches(Arch::X86)), None);
    assert_eq!(machine_codes(&m, &[]), None);
    // Máy ARM64 chạy được cả installer arm64 lẫn x64: hai installer khai mã khác nhau ⇒ mơ hồ.
    assert_eq!(machine_codes(&m, runnable_arches(Arch::Arm64)), None);
    // Installer không khai scope hay kiến trúc không chứng minh được gì: không khớp.
    for i in [
        inst(None, None, &["AcmeWriter"]),
        inst(None, Some(Arch::X64), &["AcmeWriter"]),
        inst(Some(ManifestScope::Machine), None, &["AcmeWriter"]),
    ] {
        let one = ManifestCodes {
            installers: vec![i.clone()],
        };
        assert_eq!(
            machine_codes(&one, runnable_arches(Arch::X64)),
            None,
            "{i:?}"
        );
    }
}

#[test]
fn manifest_codes_refuse_ambiguous_or_empty() {
    let differ = ManifestCodes {
        installers: vec![
            inst(Some(ManifestScope::Machine), Some(Arch::X64), &["A"]),
            inst(Some(ManifestScope::Machine), Some(Arch::X64), &["B"]),
        ],
    };
    assert_eq!(machine_codes(&differ, &[Arch::X64]), None);
    let same = ManifestCodes {
        installers: vec![
            inst(Some(ManifestScope::Machine), Some(Arch::X64), &["A", "B"]),
            inst(Some(ManifestScope::Machine), Some(Arch::X64), &["b", "a"]),
        ],
    };
    assert_eq!(machine_codes(&same, &[Arch::X64]), codes(&["a", "b"]));
    let empty = ManifestCodes {
        installers: vec![inst(Some(ManifestScope::Machine), Some(Arch::X64), &[])],
    };
    assert_eq!(machine_codes(&empty, &[Arch::X64]), None);
    let many = ManifestCodes {
        installers: vec![machine_x64(&["A"]); MAX_MANIFEST_INSTALLERS + 1],
    };
    assert_eq!(machine_codes(&many, &[Arch::X64]), None);
}

/// Mã chỉ hạ chữ ASCII, cùng cách `proof_of_install` so tên khóa (`eq_ignore_ascii_case`): chữ ngoài ASCII giữ nguyên,
/// (`Ứ`, dấu Kelvin), nên "ỨNG" và "ứng" là hai mã khác nhau (không gộp kiểu Unicode).
#[test]
fn manifest_codes_fold_ascii_only() {
    let m = ManifestCodes {
        installers: vec![machine_x64(&["ỨNG-ABC", "Kelvin\u{212A}"])],
    };
    assert_eq!(
        machine_codes(&m, &[Arch::X64]),
        codes(&["kelvin\u{212A}", "Ứng-abc"])
    );
    let differ = ManifestCodes {
        installers: vec![machine_x64(&["ỨNG"]), machine_x64(&["ứng"])],
    };
    assert_eq!(machine_codes(&differ, &[Arch::X64]), None);
}

#[test]
fn manifest_yaml_without_installers_or_bad_size_is_rejected() {
    assert_eq!(
        read_manifest_codes(b"PackageIdentifier: Acme.Writer\n", "Acme.Writer", "1.0"),
        None
    );
    assert_eq!(
        read_manifest_codes(&vec![b'a'; MAX_MANIFEST_BYTES + 1], "Acme.Writer", "1.0"),
        None
    );
    assert_eq!(read_manifest_codes(b"", "Acme.Writer", "1.0"), None);
}

// ---------------------------------------------------------------------------------------------
// Bảng quyết định

#[test]
fn row_1_timeout_is_uncertain() {
    let f = facts(InstallScope::Machine, codes(&["AcmeWriter"]));
    assert_eq!(decide(None, &after_ok(), &f), Decision::Uncertain);
}

#[test]
fn row_2_probe_failure_is_uncertain_even_with_success_code() {
    let f = facts(InstallScope::Machine, codes(&["AcmeWriter"]));
    assert_eq!(
        decide(Some(OK), &probe(Some(OK), None), &f),
        Decision::Uncertain
    );
    assert_eq!(
        decide(Some(OK), &probe(None, Some(vec![writer()])), &f),
        Decision::Uncertain
    );
    assert_eq!(
        decide(Some(OK), &probe(Some(NO_NETWORK), Some(vec![writer()])), &f),
        Decision::Uncertain
    );
}

#[test]
fn row_3_machine_with_all_conditions_is_reversible() {
    let f = facts(InstallScope::Machine, codes(&["acmewriter"]));
    assert_eq!(
        decide(Some(OK), &after_ok(), &f),
        Decision::Installed {
            reboot: false,
            proof: Some(writer())
        }
    );
    assert_eq!(
        decide(Some(REBOOT), &after_ok(), &f),
        Decision::Installed {
            reboot: true,
            proof: Some(writer())
        }
    );
}

/// Dòng 4 và các ca bắt buộc: mỗi điều kiện thiếu ⇒ cài được nhưng không tự hoàn tác.
#[test]
fn row_4_missing_any_condition_is_not_reversible() {
    let installed_no_proof = Decision::Installed {
        reboot: false,
        proof: None,
    };
    let good = facts(InstallScope::Machine, codes(&["AcmeWriter"]));
    // App User luôn không tự hoàn tác.
    let mut f = good.clone();
    f.scope = user();
    assert_eq!(decide(Some(OK), &after_ok(), &f), installed_no_proof);
    // (a) mã chưa xác minh.
    let mut f = good.clone();
    f.verified = false;
    assert_eq!(decide(Some(OK), &after_ok(), &f), installed_no_proof);
    // Không có V / không lấy được manifest V.
    let f = facts(InstallScope::Machine, None);
    assert_eq!(decide(Some(OK), &after_ok(), &f), installed_no_proof);
    // Manifest V không khai mã của khóa mới (dù mã đó có ở phiên bản khác).
    let f = facts(InstallScope::Machine, codes(&["AcmeWriter_v1"]));
    assert_eq!(decide(Some(OK), &after_ok(), &f), installed_no_proof);
    // (d) hai mục mới.
    let two = probe(
        Some(OK),
        Some(vec![
            other_app(),
            writer(),
            entry(UNINSTALL, "AcmeHelper", "Acme Writer Helper", "1", 5),
        ]),
    );
    assert_eq!(decide(Some(OK), &two, &good), installed_no_proof);
    // (d) mục mới không khớp app.
    let stranger = probe(
        Some(OK),
        Some(vec![
            other_app(),
            entry(UNINSTALL, "AcmeWriter", "Lạ", "1", 5),
        ]),
    );
    assert_eq!(decide(Some(OK), &stranger, &good), installed_no_proof);
    // (d) mục cũ đổi.
    let mut changed = other_app();
    changed.last_write = 2;
    let ch = probe(Some(OK), Some(vec![changed, writer()]));
    assert_eq!(decide(Some(OK), &ch, &good), installed_no_proof);
    // (e) tên khóa trùng ở view khác (cùng có từ trước).
    let mut f = good.clone();
    let wow = entry(UNINSTALL_WOW, "AcmeWriter", "Cũ", "0.9", 7);
    f.before.push(wow.clone());
    let dup = probe(Some(OK), Some(vec![other_app(), wow, writer()]));
    assert_eq!(decide(Some(OK), &dup, &f), installed_no_proof);
    // (e) tên khóa không dùng được làm bộ chọn gỡ.
    let dash = entry(UNINSTALL, "-VendorApp", "Acme Writer", "2.0", 100);
    let f = facts(InstallScope::Machine, codes(&["-VendorApp"]));
    assert_eq!(
        decide(
            Some(OK),
            &probe(Some(OK), Some(vec![other_app(), dash])),
            &f
        ),
        installed_no_proof
    );
    // Gói MSIX: list thấy nhưng không có khóa ARP mới.
    let msix = probe(Some(OK), Some(vec![other_app()]));
    assert_eq!(decide(Some(OK), &msix, &good), installed_no_proof);
}

#[test]
fn row_5_success_but_not_listed_is_uncertain() {
    let f = facts(InstallScope::Machine, codes(&["AcmeWriter"]));
    let p = probe(Some(NOT_FOUND), Some(vec![other_app(), writer()]));
    assert_eq!(decide(Some(OK), &p, &f), Decision::Uncertain);
}

#[test]
fn row_6_failure_with_signs_of_change_is_uncertain() {
    let f = facts(InstallScope::Machine, codes(&["AcmeWriter"]));
    // Mã đòi nâng quyền nhưng `list` thấy app: không phải `Manual`.
    assert_eq!(
        decide(Some(NO_INSTALLER), &after_ok(), &f),
        Decision::Uncertain
    );
    // Mã "đã cài" kèm thấy app.
    assert_eq!(decide(Some(ALREADY), &after_ok(), &f), Decision::Uncertain);
    // Lỗi tạm nhưng có mục mới khớp app.
    let p = probe(Some(NOT_FOUND), Some(vec![other_app(), writer()]));
    assert_eq!(decide(Some(NO_NETWORK), &p, &f), Decision::Uncertain);
    // Lỗi khác nhưng mục cũ đổi.
    let p = probe(Some(NOT_FOUND), Some(vec![]));
    assert_eq!(decide(Some(HASH_MISMATCH), &p, &f), Decision::Uncertain);
}

#[test]
fn rows_7_8_9() {
    let f = facts(InstallScope::Machine, codes(&["AcmeWriter"]));
    let clean = probe(Some(NOT_FOUND), Some(vec![other_app()]));
    assert_eq!(decide(Some(NO_INSTALLER), &clean, &f), Decision::Manual);
    assert_eq!(decide(Some(NO_NETWORK), &clean, &f), Decision::Retry);
    assert_eq!(decide(Some(ALREADY), &clean, &f), Decision::Failed);
    assert_eq!(decide(Some(HASH_MISMATCH), &clean, &f), Decision::Failed);
    assert_eq!(decide(Some(12345), &clean, &f), Decision::Failed);
}

#[test]
fn retry_schedule() {
    assert_eq!(retry_delay(1), None);
    assert_eq!(retry_delay(2), Some(Duration::from_secs(30)));
    assert_eq!(retry_delay(3), Some(Duration::from_secs(60)));
    assert_eq!(retry_delay(MAX_ATTEMPTS + 1), None);
}

// ---------------------------------------------------------------------------------------------
// Hoàn tác

#[test]
fn undo_decision_cases() {
    let m = InstallScope::Machine;
    let n = names();
    let rec = [writer()];
    let now = vec![other_app(), writer()];
    assert_eq!(
        undo_decision(&m, &rec, &n, Some(&now)),
        UndoDecision::Uninstall {
            product_code: "AcmeWriter".into()
        }
    );
    // Journal cũ / thiếu danh tính: kiểm trước mọi thứ.
    assert_eq!(undo_decision(&m, &[], &n, Some(&now)), UndoDecision::Manual);
    assert_eq!(
        undo_decision(&m, &rec, &[], Some(&now)),
        UndoDecision::Manual
    );
    assert_eq!(
        undo_decision(&m, &[writer(), other_app()], &n, Some(&now)),
        UndoDecision::Manual
    );
    // App User: không bao giờ tự gỡ.
    assert_eq!(
        undo_decision(&user(), &rec, &n, Some(&now)),
        UndoDecision::Manual
    );
    // Đọc khóa lỗi.
    assert_eq!(undo_decision(&m, &rec, &n, None), UndoDecision::Manual);
    // Đã mất: xong.
    assert_eq!(
        undo_decision(&m, &rec, &n, Some(&[other_app()])),
        UndoDecision::Done
    );
    // Người dùng gỡ rồi tự cài lại (đổi thời điểm ghi).
    let mut reinstalled = writer();
    reinstalled.last_write = 999;
    assert_eq!(
        undo_decision(&m, &rec, &n, Some(&[reinstalled])),
        UndoDecision::Manual
    );
    // Có bản khác khớp app.
    let extra = entry(UNINSTALL_WOW, "{X}", "Acme Writer (x86)", "2.0", 3);
    assert_eq!(
        undo_decision(&m, &rec, &n, Some(&[writer(), extra])),
        UndoDecision::Manual
    );
    // Tên khóa trùng ở view khác.
    let dup = entry(UNINSTALL_WOW, "AcmeWriter", "Khác", "1", 3);
    assert_eq!(
        undo_decision(&m, &rec, &n, Some(&[writer(), dup])),
        UndoDecision::Manual
    );
}

#[test]
fn after_uninstall_needs_entry_gone() {
    let w = writer();
    assert_eq!(after_uninstall(Some(OK), &w, Some(&[])), UndoDecision::Done);
    assert_eq!(
        after_uninstall(Some(NOT_FOUND), &w, Some(&[])),
        UndoDecision::Done
    );
    assert_eq!(
        after_uninstall(Some(NOT_FOUND), &w, Some(&[writer()])),
        UndoDecision::Manual
    );
    assert_eq!(
        after_uninstall(Some(OK), &w, Some(&[writer()])),
        UndoDecision::Manual
    );
    assert_eq!(after_uninstall(None, &w, Some(&[])), UndoDecision::Manual);
    assert_eq!(after_uninstall(Some(OK), &w, None), UndoDecision::Manual);
}

// ---------------------------------------------------------------------------------------------
// Trình tự qua runner giả

#[derive(Default)]
struct Fake {
    exits: VecDeque<RunEnd>,
    snapshots: VecDeque<Option<Vec<UninstallEntry>>>,
    ran: Vec<Vec<String>>,
    waited: Vec<Duration>,
    /// Thứ tự gọi: "run", "snap", "idle".
    events: Vec<&'static str>,
}

impl Fake {
    /// `Some(c)` = thoát mã `c`, `None` = quá hạn.
    fn new(exits: &[Option<i32>], snapshots: Vec<Option<Vec<UninstallEntry>>>) -> Self {
        let ends: Vec<RunEnd> = exits
            .iter()
            .map(|e| e.map_or(RunEnd::TimedOut, RunEnd::Exited))
            .collect();
        Self::ends(&ends, snapshots)
    }

    fn ends(exits: &[RunEnd], snapshots: Vec<Option<Vec<UninstallEntry>>>) -> Self {
        Self {
            exits: exits.iter().copied().collect(),
            snapshots: snapshots.into(),
            ..Self::default()
        }
    }

    fn commands(&self) -> Vec<&str> {
        self.ran.iter().map(|a| a[0].as_str()).collect()
    }
}

impl WingetRunner for Fake {
    fn run(&mut self, args: &[OsString], _timeout: Duration) -> RunEnd {
        self.ran.push(strs(args));
        self.events.push("run");
        self.exits.pop_front().expect("thiếu mã thoát giả")
    }
    fn uninstall_entries(&mut self, _scope: CommandScope) -> Option<Vec<UninstallEntry>> {
        self.events.push("snap");
        self.snapshots.pop_front().expect("thiếu ảnh chụp giả")
    }
    fn wait(&mut self, d: Duration) {
        self.waited.push(d);
    }
    fn wait_installer_idle(&mut self, max: Duration) {
        assert_eq!(max, MSI_IDLE_WAIT);
        self.events.push("idle");
    }
}

/// Yêu cầu trên máy x64; `c` = mã khai của một installer x64 `machine` trong manifest V.
fn request(scope: InstallScope, version: Option<&str>, c: Option<Vec<String>>) -> InstallRequest {
    let manifest = c.map(|c| ManifestCodes {
        installers: vec![ManifestInstaller {
            scope: Some(ManifestScope::Machine),
            arch: Some(Arch::X64),
            product_codes: c,
        }],
    });
    request_with(scope, version, manifest)
}

fn request_with(
    scope: InstallScope,
    version: Option<&str>,
    manifest: Option<ManifestCodes>,
) -> InstallRequest {
    InstallRequest {
        winget_id: "Acme.Writer".into(),
        version: version.map(Into::into),
        scope,
        verified: true,
        match_names: names(),
        manifest,
        runnable: runnable_arches(Arch::X64).to_vec(),
    }
}

fn kinds(j: &[JournalAction]) -> Vec<&'static str> {
    j.iter()
        .map(|a| match a {
            JournalAction::AppInstallStarted { .. } => "started",
            JournalAction::AppInstalled { .. } => "installed",
            _ => "khác",
        })
        .collect()
}

fn run_install(fake: &mut Fake, req: &InstallRequest) -> (InstallReport, Vec<JournalAction>) {
    let mut j = Vec::new();
    let r = install_app(&mut LocalOps(fake), req, &mut |a| {
        j.push(a);
        Ok(())
    });
    (r, j)
}

#[test]
fn machine_install_with_proof_journals_installed() {
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), writer()])],
    );
    let (r, j) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), codes(&["acmewriter"])),
    );
    assert_eq!(
        (r.outcome, r.reversible, r.attempts),
        (AppOutcome::Installed, true, 1)
    );
    assert_eq!(kinds(&j), ["started", "installed"]);
    assert_eq!(fake.commands(), ["list", "install", "list"]);
    match &j[1] {
        JournalAction::AppInstalled {
            installed,
            match_names,
            scope,
            ..
        } => {
            assert_eq!(installed, &[writer()]);
            assert_eq!(match_names, &names());
            assert!(scope.is_machine());
        }
        _ => unreachable!(),
    }
}

/// App User cài thành công: không ghi `AppInstalled`, `reversible = false`.
#[test]
fn user_install_is_never_reversible() {
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), writer()])],
    );
    let (r, j) = run_install(&mut fake, &request(user(), None, codes(&["AcmeWriter"])));
    assert_eq!((r.outcome, r.reversible), (AppOutcome::Installed, false));
    assert_eq!(kinds(&j), ["started"]);
    assert!(fake.ran.iter().all(|a| a.last().unwrap() == "user"));
}

/// Không có V: vẫn cài, nhưng không tự hoàn tác (mã manifest bị bỏ qua).
#[test]
fn install_without_version_is_not_reversible() {
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), writer()])],
    );
    let (r, j) = run_install(
        &mut fake,
        &request(InstallScope::Machine, None, codes(&["AcmeWriter"])),
    );
    assert_eq!((r.outcome, r.reversible), (AppOutcome::Installed, false));
    assert_eq!(kinds(&j), ["started"]);
    assert!(!fake.ran[1].contains(&"--version".to_string()));
}

#[test]
fn already_installed_runs_no_install_and_writes_no_journal() {
    let mut fake = Fake::new(&[Some(OK)], vec![Some(vec![])]);
    let (r, j) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!((r.outcome, r.attempts), (AppOutcome::AlreadyInstalled, 0));
    assert!(j.is_empty());
    assert_eq!(fake.commands(), ["list"]);
}

#[test]
fn transient_failure_retries_then_succeeds() {
    let clean = Some(vec![other_app()]);
    let mut fake = Fake::new(
        &[
            Some(NOT_FOUND),
            Some(NO_NETWORK),
            Some(NOT_FOUND),
            Some(OK),
            Some(OK),
        ],
        vec![clean.clone(), clean, Some(vec![other_app(), writer()])],
    );
    let (r, _) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), codes(&["AcmeWriter"])),
    );
    assert_eq!(
        (r.outcome, r.attempts, r.reversible),
        (AppOutcome::Installed, 2, true)
    );
    assert_eq!(fake.waited, [RETRY_BASE]);
}

#[test]
fn transient_failure_gives_up_after_max_attempts() {
    let clean = || Some(vec![other_app()]);
    let mut exits = vec![Some(NOT_FOUND)];
    let mut snaps = vec![clean()];
    for _ in 0..MAX_ATTEMPTS {
        exits.extend([Some(NO_NETWORK), Some(NOT_FOUND)]);
        snaps.push(clean());
    }
    let mut fake = Fake::new(&exits, snaps);
    let (r, _) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!((r.outcome, r.attempts), (AppOutcome::Failed, MAX_ATTEMPTS));
    assert_eq!(fake.waited.len() as u32, MAX_ATTEMPTS - 1);
}

#[test]
fn timeout_is_uncertain_without_retry() {
    let mut fake = Fake::new(&[Some(NOT_FOUND), None], vec![Some(vec![other_app()])]);
    let (r, j) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!((r.outcome, r.attempts), (AppOutcome::Uncertain, 1));
    assert_eq!(kinds(&j), ["started"]);
    assert!(fake.waited.is_empty());
    // Không dò thêm, không thử lại.
    assert_eq!(fake.commands(), ["list", "install"]);
}

#[test]
fn journal_failure_before_install_runs_nothing() {
    let mut fake = Fake::new(&[Some(NOT_FOUND)], vec![Some(vec![other_app()])]);
    let r = install_app(
        &mut LocalOps(&mut fake),
        &request(InstallScope::Machine, Some("2.0"), None),
        &mut |_| Err("đĩa đầy".into()),
    );
    assert_eq!(r.outcome, AppOutcome::Failed);
    assert_eq!(fake.commands(), ["list"]);
}

#[test]
fn journal_failure_after_install_is_not_reversible() {
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), writer()])],
    );
    let mut calls = 0;
    let r = install_app(
        &mut LocalOps(&mut fake),
        &request(InstallScope::Machine, Some("2.0"), codes(&["AcmeWriter"])),
        &mut |_| {
            calls += 1;
            if calls == 1 {
                Ok(())
            } else {
                Err("lỗi ghi".into())
            }
        },
    );
    assert_eq!((r.outcome, r.reversible), (AppOutcome::Installed, false));
}

/// Hoàn tác `AppInstalled` của app User, hay journal thiếu danh tính: không chạy lệnh nào.
#[test]
fn undo_never_runs_uninstall_for_user_or_empty_journal() {
    for (scope, installed, n) in [
        (user(), vec![writer()], names()),
        (InstallScope::Machine, vec![], names()),
        (InstallScope::Machine, vec![writer()], vec![]),
    ] {
        let mut fake = Fake::new(&[], vec![]);
        assert_eq!(
            undo_app(&mut fake, &scope, &installed, &n),
            UndoDecision::Manual
        );
        // Không chạy lệnh, không chờ, không đọc khóa.
        assert!(fake.events.is_empty());
    }
}

#[test]
fn undo_uninstalls_by_product_code_from_journal() {
    let mut fake = Fake::new(
        &[Some(OK)],
        vec![Some(vec![other_app(), writer()]), Some(vec![other_app()])],
    );
    assert_eq!(
        undo_app(&mut fake, &InstallScope::Machine, &[writer()], &names()),
        UndoDecision::Done
    );
    assert_eq!(fake.ran.len(), 1);
    assert_eq!(
        fake.ran[0][..3],
        ["uninstall", "--product-code", "AcmeWriter"]
    );
    // Chờ Installer rảnh trước khi chụp và kiểm danh tính, rồi mới gỡ.
    assert_eq!(fake.events, ["idle", "snap", "run", "snap"]);
}

#[test]
fn undo_with_changed_entry_runs_nothing() {
    let mut reinstalled = writer();
    reinstalled.display_version = Some("3.0".into());
    let mut fake = Fake::new(&[], vec![Some(vec![reinstalled])]);
    assert_eq!(
        undo_app(&mut fake, &InstallScope::Machine, &[writer()], &names()),
        UndoDecision::Manual
    );
    assert!(fake.ran.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Test bắt buộc ở P4-6: (f) qua cả luồng `install_app` với runner giả

/// Cài app `Machine` phiên bản V trên máy x64: manifest V (nếu có) qua `machine_codes`, ảnh sau cài thêm `new`.
fn machine_install(
    manifest: Option<ManifestCodes>,
    new: UninstallEntry,
) -> (InstallReport, Vec<JournalAction>, Fake) {
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), new])],
    );
    let (r, j) = run_install(
        &mut fake,
        &request_with(InstallScope::Machine, Some("2.0"), manifest),
    );
    (r, j, fake)
}

fn machine_x64(c: &[&str]) -> ManifestInstaller {
    inst(Some(ManifestScope::Machine), Some(Arch::X64), c)
}

#[test]
fn required_cases_install_but_are_not_reversible() {
    let dash = entry(UNINSTALL, "-VendorApp", "Acme Writer", "2.0", 100);
    let cases: Vec<(&str, Option<ManifestCodes>, UninstallEntry)> = vec![
        ("có V nhưng không lấy được manifest", None, writer()),
        (
            "manifest V không khai mã của khóa mới",
            Some(ManifestCodes {
                installers: vec![machine_x64(&["AcmeWriter_v1"])],
            }),
            writer(),
        ),
        (
            "khóa tên -VendorApp",
            Some(ManifestCodes {
                installers: vec![machine_x64(&["-VendorApp"])],
            }),
            dash,
        ),
        (
            "mã chỉ có ở installer sai scope hay sai kiến trúc",
            Some(ManifestCodes {
                installers: vec![
                    inst(Some(ManifestScope::User), Some(Arch::X64), &["AcmeWriter"]),
                    inst(
                        Some(ManifestScope::Machine),
                        Some(Arch::Arm64),
                        &["AcmeWriter"],
                    ),
                ],
            }),
            writer(),
        ),
        (
            "nhiều installer khớp khai mã khác nhau",
            Some(ManifestCodes {
                installers: vec![machine_x64(&["AcmeWriter"]), machine_x64(&["AcmeWriterX"])],
            }),
            writer(),
        ),
    ];
    for (name, manifest, new) in cases {
        let (r, j, fake) = machine_install(manifest, new);
        assert_eq!(
            (r.outcome, r.reversible),
            (AppOutcome::Installed, false),
            "{name}"
        );
        assert_eq!(kinds(&j), ["started"], "{name}");
        assert_eq!(fake.commands(), ["list", "install", "list"], "{name}");
        assert!(r.message.is_some(), "{name}: thiếu việc làm tay");
    }
}

/// Đối chứng: đúng một installer khớp, mã bằng tên khóa mới ⇒ `AppInstalled`, `reversible = true`.
#[test]
fn required_control_case_is_reversible() {
    let manifest = ManifestCodes {
        installers: vec![
            inst(Some(ManifestScope::User), Some(Arch::X64), &["UserCode"]),
            machine_x64(&["AcmeWriter"]),
        ],
    };
    let (r, j, _) = machine_install(Some(manifest), writer());
    assert_eq!(
        (r.outcome, r.reversible, r.message),
        (AppOutcome::Installed, true, None)
    );
    assert_eq!(kinds(&j), ["started", "installed"]);
}

// ---------------------------------------------------------------------------------------------
// Đọc manifest YAML của V (`winget download`), điều kiện (f)

/// Manifest gộp (dạng `winget download` ghi ra) với hai installer: x64 machine (MSI) và x64 user (exe, kế thừa mã ở
/// gốc), thêm arm64 và neutral.
const ID: &str = "Acme.Writer";
const V: &str = "1.0";

const MANIFEST: &str = r#"# Manifest mẫu tự viết cho test.
PackageIdentifier: Acme.Writer
PackageVersion: "1.0"
PackageLocale: en-US
Publisher: Acme
PackageName: Acme Writer
License: Proprietary
ShortDescription: Trình soạn thảo mẫu.
Scope: user
ProductCode: "{11111111-1111-1111-1111-111111111111}"
Installers:
  - Architecture: x64
    InstallerType: msi
    Scope: machine
    InstallerUrl: https://example.invalid/acme-x64.msi
    InstallerSha256: 0000000000000000000000000000000000000000000000000000000000000000
    ProductCode: "{AAAAAAAA-0000-0000-0000-000000000001}"
    AppsAndFeaturesEntries:
      - DisplayName: Acme Writer
        ProductCode: "{AAAAAAAA-0000-0000-0000-000000000001}"
        UpgradeCode: "{BBBBBBBB-0000-0000-0000-000000000001}"
      - DisplayName: Acme Writer Helper
        ProductCode: "{AAAAAAAA-0000-0000-0000-000000000002}"
  - Architecture: x64
    InstallerType: exe
    InstallerUrl: https://example.invalid/acme-x64-user.exe
    InstallerSha256: 0000000000000000000000000000000000000000000000000000000000000000
  - Architecture: arm64
    InstallerType: msi
    Scope: machine
    ProductCode: "{CCCCCCCC-0000-0000-0000-000000000001}"
  - Architecture: neutral
    InstallerType: zip
    Scope: machine
ManifestType: singleton
ManifestVersion: 1.6.0
"#;

fn read_ok(yaml: &str) -> ManifestCodes {
    read_manifest_codes(yaml.as_bytes(), ID, V).expect("manifest hợp lệ")
}

#[test]
fn manifest_yaml_valid_reads_every_installer_with_inheritance() {
    let m = read_ok(MANIFEST);
    assert_eq!(
        m.installers,
        vec![
            inst(
                Some(ManifestScope::Machine),
                Some(Arch::X64),
                &[
                    "{AAAAAAAA-0000-0000-0000-000000000001}",
                    "{AAAAAAAA-0000-0000-0000-000000000002}",
                ],
            ),
            // Không khai Scope/ProductCode: lấy của gốc.
            inst(
                Some(ManifestScope::User),
                Some(Arch::X64),
                &["{11111111-1111-1111-1111-111111111111}"],
            ),
            inst(
                Some(ManifestScope::Machine),
                Some(Arch::Arm64),
                &["{CCCCCCCC-0000-0000-0000-000000000001}"],
            ),
            // `neutral` không bao giờ khớp kiến trúc đã cài; mã kế thừa từ gốc.
            inst(
                Some(ManifestScope::Machine),
                None,
                &["{11111111-1111-1111-1111-111111111111}"],
            ),
        ]
    );
    assert_eq!(
        read_manifest_codes(MANIFEST.as_bytes(), "Acme.Writer", "1.0"),
        Some(m)
    );
}

#[test]
fn manifest_yaml_installers_by_scope_and_arch_feed_machine_codes() {
    // Bản mẫu có installer `neutral` scope `machine`: winget có thể chọn nó trên mọi máy ⇒ mơ hồ.
    let m = read_ok(MANIFEST);
    for a in [Arch::X64, Arch::Arm64, Arch::X86] {
        assert_eq!(machine_codes(&m, runnable_arches(a)), None, "{a:?}");
    }
    // Bỏ installer `neutral`: x64 chỉ còn installer x64 machine (installer exe kế thừa scope `user` ở gốc bị bỏ qua).
    let no_neutral = MANIFEST.replace(
        "  - Architecture: neutral\n    InstallerType: zip\n    Scope: machine\n",
        "",
    );
    assert_ne!(no_neutral, MANIFEST);
    let m = read_ok(&no_neutral);
    assert_eq!(
        machine_codes(&m, runnable_arches(Arch::X64)),
        codes(&[
            "{aaaaaaaa-0000-0000-0000-000000000001}",
            "{aaaaaaaa-0000-0000-0000-000000000002}",
        ])
    );
    // ARM64 chạy được cả arm64 và x64, mã khác nhau ⇒ mơ hồ; máy x86 không chạy được installer nào.
    assert_eq!(machine_codes(&m, runnable_arches(Arch::Arm64)), None);
    assert_eq!(machine_codes(&m, runnable_arches(Arch::X86)), None);
    assert_eq!(
        machine_codes(&m, &[Arch::Arm64]),
        codes(&["{cccccccc-0000-0000-0000-000000000001}"])
    );
    // Hai installer x64 machine khai mã khác nhau ⇒ mơ hồ.
    let two = r#"
PackageIdentifier: Acme.Writer
PackageVersion: "1.0"
Installers:
  - Architecture: x64
    Scope: machine
    ProductCode: "{A}"
  - Architecture: x64
    Scope: machine
    ProductCode: "{B}"
"#;
    assert_eq!(machine_codes(&read_ok(two), &[Arch::X64]), None);
    // AppsAndFeaturesEntries ở gốc được áp cho installer không khai.
    let root_arp = r#"
PackageIdentifier: Acme.Writer
PackageVersion: "1.0"
AppsAndFeaturesEntries:
  - ProductCode: "{ROOT}"
Installers:
  - Architecture: x86
    Scope: machine
"#;
    assert_eq!(
        machine_codes(&read_ok(root_arp), runnable_arches(Arch::X64)),
        codes(&["{root}"])
    );
}

#[test]
fn manifest_yaml_over_size_limit_is_rejected() {
    let mut big = MANIFEST.to_string();
    big.push('#');
    big.push_str(&"x".repeat(MAX_MANIFEST_BYTES));
    big.push('\n');
    assert!(big.len() > MAX_MANIFEST_BYTES);
    assert_eq!(read_manifest_codes(big.as_bytes(), ID, V), None);
    assert_eq!(
        read_manifest_codes(big.as_bytes(), "Acme.Writer", "1.0"),
        None
    );
    // Vừa đúng giới hạn vẫn đọc.
    let mut fit = MANIFEST.to_string();
    fit.push('#');
    fit.push_str(&"x".repeat(MAX_MANIFEST_BYTES - fit.len() - 1));
    fit.push('\n');
    assert_eq!(fit.len(), MAX_MANIFEST_BYTES);
    assert!(read_manifest_codes(fit.as_bytes(), ID, V).is_some());
}

fn with_installers(n: usize) -> String {
    let mut y =
        String::from("PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n");
    for _ in 0..n {
        y.push_str("  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{A}\"\n");
    }
    y
}

#[test]
fn manifest_yaml_over_installer_limit_is_rejected() {
    let at = read_ok(&with_installers(MAX_MANIFEST_INSTALLERS));
    assert_eq!(at.installers.len(), MAX_MANIFEST_INSTALLERS);
    assert_eq!(
        read_manifest_codes(
            with_installers(MAX_MANIFEST_INSTALLERS + 1).as_bytes(),
            ID,
            V
        ),
        None
    );
    // Không installer nào: không chứng minh được gì.
    assert_eq!(
        read_manifest_codes(with_installers(0).as_bytes(), ID, V),
        None
    );
}

#[test]
fn manifest_yaml_broken_or_wrong_types_are_rejected() {
    let bad: &[&str] = &[
        // Cú pháp hỏng.
        "PackageIdentifier: [Acme.Writer\n",
        "Installers:\n  - Architecture: x64\n   Scope: machine\n",
        "\u{0}\u{1}\u{2}",
        // Không phải ánh xạ.
        "- a\n- b\n",
        "just text\n",
        // Thiếu trường bắt buộc.
        "PackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n",
        "PackageIdentifier: Acme.Writer\nInstallers:\n  - Architecture: x64\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Scope: machine\n",
        // Kiểu sai.
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers: x64\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n    ProductCode: [a, b]\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n    AppsAndFeaturesEntries: \"{A}\"\n",
        "PackageIdentifier: [a]\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n",
        // Giá trị lạ.
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x65\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n    Scope: system\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nScope: Machine\nInstallers:\n  - Architecture: x64\n",
        // Mơ hồ: khai trùng trường, nhiều tài liệu, mã rỗng.
        "PackageIdentifier: Acme.Writer\nPackageIdentifier: Evil.Other\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n    Scope: machine\n    Scope: user\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n---\nPackageIdentifier: Acme.Writer\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n    ProductCode: \"  \"\n",
        // Rỗng.
        "PackageIdentifier: \"\"\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n",
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"\"\nInstallers:\n  - Architecture: x64\n",
    ];
    for y in bad {
        assert_eq!(read_manifest_codes(y.as_bytes(), ID, V), None, "{y:?}");
    }
    // Không phải UTF-8.
    assert_eq!(
        read_manifest_codes(&[0xff, 0xfe, b'a', b':', b' ', 0xc3], ID, V),
        None
    );
}

#[test]
fn manifest_yaml_installer_without_codes_fails_f() {
    let y = r#"
PackageIdentifier: Acme.Writer
PackageVersion: "1.0"
Installers:
  - Architecture: x64
    Scope: machine
    InstallerType: exe
  - Architecture: x64
    Scope: machine
    AppsAndFeaturesEntries:
      - DisplayName: Acme Writer
"#;
    let m = read_ok(y);
    assert_eq!(
        m.installers,
        vec![
            inst(Some(ManifestScope::Machine), Some(Arch::X64), &[]),
            inst(Some(ManifestScope::Machine), Some(Arch::X64), &[]),
        ]
    );
    assert_eq!(machine_codes(&m, &[Arch::X64]), None);
}

#[test]
fn manifest_yaml_id_or_version_mismatch_is_rejected() {
    let y = MANIFEST.as_bytes();
    // Mã gói không phân biệt hoa thường.
    assert!(read_manifest_codes(y, "acme.WRITER", "1.0").is_some());
    assert_eq!(read_manifest_codes(y, "Acme.Writer2", "1.0"), None);
    assert_eq!(read_manifest_codes(y, "Acme", "1.0"), None);
    assert_eq!(read_manifest_codes(y, "", "1.0"), None);
    // Phiên bản phải đúng nguyên văn.
    assert_eq!(read_manifest_codes(y, "Acme.Writer", "1.00"), None);
    assert_eq!(read_manifest_codes(y, "Acme.Writer", "1"), None);
    assert_eq!(read_manifest_codes(y, "Acme.Writer", " 1.0"), None);
    assert_eq!(read_manifest_codes(y, "Acme.Writer", ""), None);
}

#[test]
fn manifest_yaml_plain_version_keeps_its_text() {
    // `1.10` không ngoặc là số với YAML: không được thành `1.1`.
    let y = "PackageIdentifier: Acme.Writer\nPackageVersion: 1.10\nInstallers:\n  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{A}\"\n";
    let got = read_manifest_codes(y.as_bytes(), "Acme.Writer", "1.10");
    assert!(got.is_some());
    assert_eq!(
        read_manifest_codes(y.as_bytes(), "Acme.Writer", "1.1"),
        None
    );
}

fn manifest_with(root_extra: &str, installers: &str) -> String {
    format!(
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\n{root_extra}Installers:\n{installers}"
    )
}

#[test]
fn manifest_yaml_anchors_and_aliases_are_rejected() {
    let big = "x".repeat(900_000);
    let mut bomb = format!(
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"1.0\"\nX: &s \"{big}\"\nInstallers:\n"
    );
    for _ in 0..MAX_MANIFEST_INSTALLERS {
        bomb.push_str("  - Architecture: x64\n    Scope: machine\n    ProductCode: *s\n");
    }
    assert!(bomb.len() <= MAX_MANIFEST_BYTES);
    let mut laughs = String::from("a: &a [x, x, x, x, x, x, x, x, x]\n");
    for c in b'b'..=b'i' {
        let p = (c - 1) as char;
        laughs.push_str(&format!(
            "{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n",
            c = c as char
        ));
    }
    let laughs = manifest_with(
        &laughs,
        "  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{A}\"\n",
    );
    let cases = [
        bomb,
        laughs,
        // Anchor không có alias, alias trong flow, alias làm khóa, anchor ở gốc tài liệu.
        manifest_with("", "  - &i Architecture: x64\n"),
        manifest_with(
            "",
            "  - {Architecture: x64, ProductCode: &c \"{A}\"}\n  - {Architecture: x86, ProductCode: *c}\n",
        ),
        manifest_with("X: &k Scope\n", "  - Architecture: x64\n    *k : machine\n"),
        format!("&root\n{}", manifest_with("", "  - Architecture: x64\n")),
        // Merge key `<<` cần alias.
        manifest_with(
            "Base: &b {Scope: machine}\n",
            "  - <<: *b\n    Architecture: x64\n",
        ),
    ];
    for y in &cases {
        assert_eq!(read_manifest_codes(y.as_bytes(), ID, V), None, "{:.80}", y);
    }
    // `&`, `*` trong chữ thường gặp không phải anchor/alias: vẫn đọc được.
    let ok = manifest_with(
        "ShortDescription: Save & share, 5 * 3\nPackageUrl: https://example.invalid/a?x=1&y=2*z\n",
        "  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{A}\"\n",
    );
    assert!(read_manifest_codes(ok.as_bytes(), ID, V).is_some());
}

#[test]
fn manifest_yaml_deep_nesting_is_bounded() {
    let inst = "  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{A}\"\n";
    let deep = |root_extra: String| manifest_with(&root_extra, inst);
    let expected = read_ok(&deep(String::new()));
    let start = std::time::Instant::now();
    // Lồng flow (libyaml tốn thời gian theo bình phương độ lồng): bị chặn trước khi parse, kể cả khi ngoặc đóng nằm
    // trong chuỗi trích dẫn (bộ đếm theo độ lồng thô chỉ thấy sâu 1).
    let n = 100_000;
    let flow = [
        deep(format!("X: {}{}\n", "[".repeat(n), "]".repeat(n))),
        deep(format!("X: {}x{}\n", "{a: ".repeat(n), "}".repeat(n))),
        deep(format!("X: {}x{}\n", "['[\"]\", ".repeat(n), "]".repeat(n))),
        deep(format!("X: {}x{}\n", "[\"]\", ".repeat(n), "]".repeat(n))),
    ];
    for y in &flow {
        assert!(y.len() <= MAX_MANIFEST_BYTES);
        assert_eq!(read_manifest_codes(y.as_bytes(), ID, V), None, "{:.60}", y);
    }
    // Lồng block ở trường bỏ qua (LF, CR đơn, CRLF; dãy, ánh xạ, dãy gọn `- - -`, khóa phức `? ? ?`): libyaml và
    // `serde_norway` xử lý tuyến tính, không giới hạn riêng: đọc đúng mã, nhanh.
    for eol in ["\n", "\r", "\r\n"] {
        let mut block_seq = format!("X:{eol}");
        let mut block_map = format!("X:{eol}");
        for i in 1..1_400 {
            block_seq.push_str(&format!("{}-{eol}", " ".repeat(i)));
            block_map.push_str(&format!("{}a:{eol}", " ".repeat(i)));
        }
        let cases = [
            deep(block_seq),
            deep(block_map),
            deep(format!("X:{eol}{}a{eol}", "- ".repeat(200_000))),
            deep(format!("X:{eol}  {}a{eol}", "? ".repeat(200_000))),
        ];
        for y in &cases {
            assert!(y.len() <= MAX_MANIFEST_BYTES);
            assert_eq!(
                read_manifest_codes(y.as_bytes(), ID, V).as_ref(),
                Some(&expected),
                "{eol:?} {:.40}",
                y
            );
        }
    }
    // Lồng sâu ở trường được đọc: sai kiểu hay quá giới hạn đệ quy ⇒ `None`.
    let kept = manifest_with(
        "",
        &format!(
            "  - Architecture: x64\n    ProductCode:\n{}a\n",
            (1..1_000)
                .map(|i| format!("{}- \n", " ".repeat(i + 4)))
                .collect::<String>()
        ),
    );
    assert_eq!(read_manifest_codes(kept.as_bytes(), ID, V), None);
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    // Giới hạn tổng số ngoặc mở: 1 024 (rải hay lồng, tính cả `{` của mã) vẫn đọc, 1 025 thì không.
    let base = deep(String::new())
        .bytes()
        .filter(|b| matches!(b, b'[' | b'{'))
        .count();
    let limit = 1_024 - base;
    let spread = |k: usize| deep(format!("ReleaseNotes: \"{}\"\n", "[x] ".repeat(k)));
    assert_eq!(
        read_manifest_codes(spread(limit).as_bytes(), ID, V),
        Some(expected.clone())
    );
    assert_eq!(
        read_manifest_codes(spread(limit + 1).as_bytes(), ID, V),
        None
    );
    let nested = |k: usize| deep(format!("Tags: {}x{}\n", "[".repeat(k), "]".repeat(k)));
    assert_eq!(
        read_manifest_codes(nested(limit).as_bytes(), ID, V),
        Some(expected)
    );
    assert_eq!(
        read_manifest_codes(nested(limit + 1).as_bytes(), ID, V),
        None
    );
}

#[test]
fn manifest_yaml_text_that_only_looks_like_yaml_syntax_is_read() {
    let inst = "  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{A}\"\n";
    let expected = read_ok(&manifest_with("", inst));
    let root = concat!(
        "PackageUrl: \"https://host.invalid/?&x=1\"\n",
        "ReleaseNotesUrl: https://host.invalid/notes?a=1&b=2*c\n",
        "Copyright: \"&copy; Acme\"\n",
        "ShortDescription: Save & share, 5 * 3, 2*x\n",
        "ReleaseNotes: |-\n",
        "  **New** [beta] [[docs]] {x} {{y}} [link](https://host.invalid/a?b&c)\n",
        "  - *Added* support for *.yaml and *.yml, a*b, &&, **\n",
        "  * item [1]\n",
        "                                                                                  deeply indented text\n",
        "Tags:\n",
        "  - c++\n",
        "  - \"[x]\"\n",
        "Description: >\n",
        "  [ { unbalanced\n",
    );
    let y = manifest_with(root, inst);
    assert_eq!(read_manifest_codes(y.as_bytes(), ID, V), Some(expected));
}

fn arp(n: usize, tag: &str) -> String {
    (0..n)
        .map(|k| format!("      - ProductCode: \"{{{tag}-{k}}}\"\n"))
        .collect()
}

#[test]
fn manifest_yaml_entry_and_code_limits() {
    let installer = |n: usize, tag: &str| {
        format!(
            "  - Architecture: x64\n    Scope: machine\n    AppsAndFeaturesEntries:\n{}",
            arp(n, tag)
        )
    };
    // Mỗi chỗ tối đa 16 mục AppsAndFeaturesEntries.
    let sixteen = manifest_with("", &installer(16, "A"));
    assert_eq!(
        read_manifest_codes(sixteen.as_bytes(), ID, V).map(|m| m.installers[0].product_codes.len()),
        Some(16)
    );
    assert_eq!(
        read_manifest_codes(manifest_with("", &installer(17, "A")).as_bytes(), ID, V),
        None
    );
    let root17 = manifest_with(
        &format!(
            "AppsAndFeaturesEntries:\n{}",
            arp(17, "R").replace("      -", "  -")
        ),
        "  - Architecture: x64\n",
    );
    assert_eq!(read_manifest_codes(root17.as_bytes(), ID, V), None);
    // Tổng mã tối đa 256 (kể cả mã kế thừa từ gốc).
    let inherit = |installers: usize| {
        manifest_with(
            &format!(
                "AppsAndFeaturesEntries:\n{}",
                arp(16, "R").replace("      -", "  -")
            ),
            &"  - Architecture: x64\n    Scope: machine\n".repeat(installers),
        )
    };
    assert!(read_manifest_codes(inherit(16).as_bytes(), ID, V).is_some());
    assert_eq!(read_manifest_codes(inherit(17).as_bytes(), ID, V), None);
    // ProductCode tối đa 255 ký tự.
    let code = |n: usize| {
        manifest_with(
            "",
            &format!(
                "  - Architecture: x64\n    ProductCode: \"{}\"\n",
                "é".repeat(n)
            ),
        )
    };
    assert!(read_manifest_codes(code(255).as_bytes(), ID, V).is_some());
    assert_eq!(read_manifest_codes(code(256).as_bytes(), ID, V), None);
    assert_eq!(read_manifest_codes(code(900_000).as_bytes(), ID, V), None);
    // Tổng đếm trước khi khử trùng: 16 installer × 17 mã giống nhau = 272 > 256.
    let same = |installers: usize| {
        manifest_with(
            "",
            &format!(
                "  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{{S}}\"\n    AppsAndFeaturesEntries:\n{}",
                "      - ProductCode: \"{S}\"\n".repeat(16)
            )
            .repeat(installers),
        )
    };
    assert_eq!(
        read_manifest_codes(same(15).as_bytes(), ID, V)
            .map(|m| m.installers[0].product_codes.clone()),
        Some(vec!["{S}".to_string()])
    );
    assert_eq!(read_manifest_codes(same(16).as_bytes(), ID, V), None);
    // Mã gói, phiên bản tối đa 128 ký tự; Scope, Architecture tối đa 16.
    let long_id = "A".repeat(129);
    let y = format!(
        "PackageIdentifier: {long_id}\nPackageVersion: \"1.0\"\nInstallers:\n  - Architecture: x64\n"
    );
    assert_eq!(read_manifest_codes(y.as_bytes(), &long_id, V), None);
    let long_v = "1".repeat(129);
    let y = format!(
        "PackageIdentifier: Acme.Writer\nPackageVersion: \"{long_v}\"\nInstallers:\n  - Architecture: x64\n"
    );
    assert_eq!(read_manifest_codes(y.as_bytes(), ID, &long_v), None);
    let y = manifest_with("", &format!("  - Architecture: x64{}\n", " x".repeat(10)));
    assert_eq!(read_manifest_codes(y.as_bytes(), ID, V), None);
    // Phần tử thứ 65 sai kiểu vẫn bị chặn vì vượt giới hạn (không được dựng).
    let y = format!("{}  - 42\n", with_installers(MAX_MANIFEST_INSTALLERS));
    assert_eq!(read_manifest_codes(y.as_bytes(), ID, V), None);
}

#[test]
fn manifest_yaml_codes_are_sorted_and_deduplicated() {
    let y = manifest_with(
        "",
        "  - Architecture: x64\n    Scope: machine\n    ProductCode: \"{B}\"\n    AppsAndFeaturesEntries:\n      - ProductCode: \"{B}\"\n      - ProductCode: \"{A}\"\n      - ProductCode: \"{B}\"\n      - DisplayName: no code\n",
    );
    assert_eq!(
        read_manifest_codes(y.as_bytes(), ID, V).map(|m| m.installers),
        Some(vec![inst(
            Some(ManifestScope::Machine),
            Some(Arch::X64),
            &["{A}", "{B}"]
        )])
    );
}

// ---------------------------------------------------------------------------------------------
// P6-3 (I-1): `RunEnd` qua cả trình tự

fn started_count(j: &[JournalAction]) -> usize {
    kinds(j).iter().filter(|k| **k == "started").count()
}

/// `list` trước cài không chạy được (không phân giải được winget, kiểm nguồn lỗi): việc làm tay, không ghi gì.
#[test]
fn probe_not_started_before_install_is_manual() {
    let mut fake = Fake::ends(&[RunEnd::NotStarted], vec![Some(vec![other_app()])]);
    let (r, j) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!((r.outcome, r.attempts), (AppOutcome::Manual, 0));
    assert!(j.is_empty());
    assert_eq!(fake.commands(), ["list"]);
}

/// Lần `install` đầu không chạy được: `Manual`, `attempts = 0`; `AppInstallStarted` đã ghi (hoàn tác nhắc kiểm tay).
#[test]
fn first_install_not_started_is_manual() {
    let mut fake = Fake::ends(
        &[RunEnd::Exited(NOT_FOUND), RunEnd::NotStarted],
        vec![Some(vec![other_app()])],
    );
    let (r, j) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), codes(&["AcmeWriter"])),
    );
    assert_eq!(
        (r.outcome, r.attempts, r.exit_code, r.reversible),
        (AppOutcome::Manual, 0, None, false)
    );
    assert_eq!(kinds(&j), ["started"]);
    assert!(fake.waited.is_empty());
    // Không dò sau cài.
    assert_eq!(fake.events, ["run", "snap", "run"]);
}

/// Lần thử lại không chạy được: `Failed`, giữ số lần đã chạy và mã của lần chạy trước.
#[test]
fn retry_not_started_is_failed_keeping_previous_run() {
    let clean = || Some(vec![other_app()]);
    let mut fake = Fake::ends(
        &[
            RunEnd::Exited(NOT_FOUND),
            RunEnd::Exited(NO_NETWORK),
            RunEnd::Exited(NOT_FOUND),
            RunEnd::NotStarted,
        ],
        vec![clean(), clean()],
    );
    let (r, j) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!(
        (r.outcome, r.attempts, r.exit_code),
        (AppOutcome::Failed, 1, Some(NO_NETWORK))
    );
    assert_eq!(started_count(&j), 1);
    assert_eq!(fake.waited, [RETRY_BASE]);
    assert_eq!(fake.commands(), ["list", "install", "list", "install"]);
}

/// `Lost` ở `install` = dòng 1; `TimedOut`, `Lost`, `NotStarted` ở lần dò sau cài = dòng 2 (dù mã thành công).
#[test]
fn lost_or_failed_probe_after_install_is_uncertain() {
    let mut fake = Fake::ends(
        &[RunEnd::Exited(NOT_FOUND), RunEnd::Lost],
        vec![Some(vec![other_app()])],
    );
    let (r, _) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!(
        (r.outcome, r.attempts, r.exit_code),
        (AppOutcome::Uncertain, 1, None)
    );
    for end in [RunEnd::TimedOut, RunEnd::Lost, RunEnd::NotStarted] {
        let mut fake = Fake::ends(
            &[RunEnd::Exited(NOT_FOUND), RunEnd::Exited(OK), end],
            vec![Some(vec![other_app()]), Some(vec![other_app(), writer()])],
        );
        let (r, j) = run_install(
            &mut fake,
            &request(InstallScope::Machine, Some("2.0"), codes(&["AcmeWriter"])),
        );
        assert_eq!(
            (r.outcome, r.reversible, r.exit_code),
            (AppOutcome::Uncertain, false, Some(OK)),
            "{end:?}"
        );
        assert_eq!(kinds(&j), ["started"], "{end:?}");
    }
}

/// App `User` không được mang phiên bản: từ chối, không chạy lệnh nào, không âm thầm bỏ `--version`.
#[test]
fn user_request_with_version_is_refused() {
    let mut fake = Fake::ends(&[], vec![]);
    let (r, j) = run_install(&mut fake, &request(user(), Some("2.0"), None));
    assert_eq!((r.outcome, r.attempts), (AppOutcome::Manual, 0));
    assert!(j.is_empty());
    assert!(fake.events.is_empty());
}

/// `AlreadyInstalled` báo phiên bản của mục khớp; chỉ `list` thấy (không mục nào khớp tên) ⇒ không biết phiên bản.
#[test]
fn already_installed_reports_found_version() {
    let mut fake = Fake::new(&[Some(NOT_FOUND)], vec![Some(vec![other_app(), writer()])]);
    let (r, _) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!(
        (r.outcome, r.found_version.as_deref()),
        (AppOutcome::AlreadyInstalled, Some("2.0"))
    );
    let mut fake = Fake::new(&[Some(OK)], vec![Some(vec![other_app()])]);
    let (r, _) = run_install(
        &mut fake,
        &request(InstallScope::Machine, Some("2.0"), None),
    );
    assert_eq!(
        (r.outcome, r.found_version),
        (AppOutcome::AlreadyInstalled, None)
    );
}

/// Ngữ cảnh agent: đối số không dựng được ⇒ `NotStarted`, không gọi runner chạy lệnh (vẫn đọc ảnh chụp).
#[test]
fn local_ops_bad_arguments_are_not_started() {
    let mut fake = Fake::ends(&[], vec![Some(vec![])]);
    let mut ops = LocalOps(&mut fake);
    let p = ops.probe("-bad id", CommandScope::Machine);
    assert_eq!((p.list, p.entries), (RunEnd::NotStarted, Some(vec![])));
    assert_eq!(
        ops.install("Acme.Writer", Some("-1"), CommandScope::Machine),
        RunEnd::NotStarted
    );
    assert!(fake.ran.is_empty());
}

/// Gỡ không chạy được (`NotStarted`) hay mất phản hồi: việc làm tay.
#[test]
fn undo_with_unstarted_uninstall_is_manual() {
    for end in [RunEnd::NotStarted, RunEnd::Lost] {
        let mut fake = Fake::ends(
            &[end],
            vec![
                Some(vec![other_app(), writer()]),
                Some(vec![other_app(), writer()]),
            ],
        );
        assert_eq!(
            undo_app(&mut fake, &InstallScope::Machine, &[writer()], &names()),
            UndoDecision::Manual,
            "{end:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// P6-3 (I-1): (f) theo mọi installer chạy được trên máy đích (đặc tả mục 5)

fn machine_inst(arch: Arch, c: &[&str]) -> ManifestInstaller {
    inst(Some(ManifestScope::Machine), Some(arch), c)
}

fn f_on(machine: Arch, installers: Vec<ManifestInstaller>, new_key: &str) -> InstallReport {
    let new = entry(UNINSTALL, new_key, "Acme Writer 2.0", "2.0", 100);
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), new])],
    );
    let mut req = request_with(
        InstallScope::Machine,
        Some("2.0"),
        Some(ManifestCodes { installers }),
    );
    req.runnable = runnable_arches(machine).to_vec();
    run_install(&mut fake, &req).0
}

#[test]
fn f_same_codes_on_every_runnable_installer_passes() {
    let r = f_on(
        Arch::X64,
        vec![
            machine_inst(Arch::X64, &["KeyA"]),
            machine_inst(Arch::X86, &["KeyA"]),
        ],
        "KeyA",
    );
    assert_eq!((r.outcome, r.reversible), (AppOutcome::Installed, true));
    // ARM64 chỉ có installer arm64.
    let r = f_on(
        Arch::Arm64,
        vec![machine_inst(Arch::Arm64, &["KeyA"])],
        "KeyA",
    );
    assert!(r.reversible);
}

#[test]
fn f_differing_runnable_installers_fail_whichever_key_appears() {
    for key in ["KeyA", "KeyB"] {
        let r = f_on(
            Arch::X64,
            vec![
                machine_inst(Arch::X64, &["KeyA"]),
                machine_inst(Arch::X86, &["KeyB"]),
            ],
            key,
        );
        assert_eq!(
            (r.outcome, r.reversible),
            (AppOutcome::Installed, false),
            "{key}"
        );
    }
}

#[test]
fn f_neutral_or_user_only_manifest_fails() {
    let neutral = inst(Some(ManifestScope::Machine), None, &["KeyA"]);
    let r = f_on(
        Arch::X64,
        vec![machine_inst(Arch::X64, &["KeyA"]), neutral],
        "KeyA",
    );
    assert!(!r.reversible);
    // `neutral` không khai scope cũng mơ hồ (winget có thể chọn nó cho `--scope machine`).
    let r = f_on(
        Arch::X64,
        vec![
            machine_inst(Arch::X64, &["KeyA"]),
            inst(None, None, &["KeyA"]),
        ],
        "KeyA",
    );
    assert!(!r.reversible);
    let r = f_on(
        Arch::X64,
        vec![inst(Some(ManifestScope::User), Some(Arch::X64), &["KeyA"])],
        "KeyA",
    );
    assert!(!r.reversible);
    // Không biết kiến trúc máy đích.
    let new = entry(UNINSTALL, "KeyA", "Acme Writer 2.0", "2.0", 100);
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), new])],
    );
    let mut req = request_with(
        InstallScope::Machine,
        Some("2.0"),
        Some(ManifestCodes {
            installers: vec![machine_inst(Arch::X64, &["KeyA"])],
        }),
    );
    req.runnable.clear();
    assert!(!run_install(&mut fake, &req).0.reversible);
}

/// Installer ngoài kiến trúc chạy được (arm64 trên x64) không làm (f) mơ hồ.
#[test]
fn f_ignores_installers_the_machine_cannot_run() {
    let r = f_on(
        Arch::X64,
        vec![
            machine_inst(Arch::X64, &["KeyA"]),
            machine_inst(Arch::Arm64, &["KeyZ"]),
        ],
        "KeyA",
    );
    assert!(r.reversible);
}

#[test]
fn runnable_arches_by_machine() {
    assert_eq!(runnable_arches(Arch::X64), [Arch::X64, Arch::X86]);
    assert_eq!(
        runnable_arches(Arch::Arm64),
        [Arch::Arm64, Arch::X64, Arch::X86]
    );
    assert_eq!(runnable_arches(Arch::X86), [Arch::X86]);
}

// ---------------------------------------------------------------------------------------------
// P6-3 (I-1): `verify` và `prepare_request` (đặc tả mục 4, 5)

fn record(rule: Option<&str>, winget_id: Option<&str>, scope: Option<InstallScope>) -> AppRecord {
    AppRecord {
        id: AppId(1),
        name: "Acme Writer 2.0".into(),
        version: Some("2.0".into()),
        publisher: None,
        install_dir: None,
        sources: vec![AppSource::UninstallKey],
        winget_id: winget_id.map(Into::into),
        tier: Tier::Green,
        reasons: vec![],
        strategy: AppStrategy::Reinstall,
        components: vec![],
        scope,
        arch: Some(Arch::X64),
        winget_match: None,
        rule: rule.map(Into::into),
        guessed: vec![],
        sensitive: vec![],
        blocks: vec![],
        notes: vec![],
        runtimes: vec![],
        main_exe: None,
        install_tree: InstallTree::default(),
    }
}

fn rule_set(rules: &[(&str, &[&str], Option<&str>)]) -> RuleSet {
    RuleSet::from(
        rules
            .iter()
            .map(|(name, display, id)| {
                serde_json::from_value::<AppRule>(serde_json::json!({
                    "name": name,
                    "category": "Office",
                    "source": "tos",
                    "display_match": display,
                    "winget_id": id,
                }))
                .expect("quy tắc mẫu")
            })
            .collect::<Vec<_>>(),
    )
}

fn map() -> WingetMap {
    WingetMap::from_json(
        r#"{"Beta Draw": "Beta.Draw", "beta draw pro": "Beta.Draw", "Acme Writer": "Acme.Writer"}"#,
    )
    .expect("bảng mẫu")
}

#[test]
fn verify_by_target_rule_uses_its_display_match() {
    let rules = rule_set(&[("Acme", &["Acme Writer*"], Some("acme.writer"))]);
    let v = verify(
        &record(
            Some("Acme"),
            Some("Acme.Writer"),
            Some(InstallScope::Machine),
        ),
        &rules,
        &WingetMap::default(),
    );
    assert_eq!(
        v,
        Verified {
            verified: true,
            match_names: vec!["Acme Writer*".into()],
        }
    );
}

#[test]
fn verify_by_map_uses_map_keys() {
    let v = verify(
        &record(None, Some("Beta.Draw"), Some(InstallScope::Machine)),
        &rule_set(&[]),
        &map(),
    );
    assert!(v.verified);
    assert_eq!(v.match_names, ["beta draw", "beta draw pro"]);
}

/// Gói ghép quy tắc A với mã của B: không lấy tên của A, chỉ tên của B (cùng bằng chứng với mã).
#[test]
fn verify_never_pairs_rule_names_with_another_id() {
    let rules = rule_set(&[("Acme", &["Acme Writer*"], Some("Acme.Writer"))]);
    let v = verify(
        &record(Some("Acme"), Some("Beta.Draw"), Some(InstallScope::Machine)),
        &rules,
        &map(),
    );
    assert!(v.verified);
    assert!(!v.match_names.iter().any(|n| n.contains("Acme")));
    assert_eq!(v.match_names, ["beta draw", "beta draw pro"]);
}

#[test]
fn verify_unknown_id_or_missing_rule_is_unverified() {
    let rules = rule_set(&[("Acme", &["Acme Writer*"], Some("Acme.Writer"))]);
    // Mã lạ (không trong quy tắc lẫn bảng).
    let v = verify(
        &record(
            Some("Acme"),
            Some("Other.Tool"),
            Some(InstallScope::Machine),
        ),
        &rules,
        &map(),
    );
    assert_eq!((v.verified, v.match_names.len()), (false, 1));
    // Quy tắc của gói không có trên máy đích ⇒ như không có quy tắc; bảng vẫn xác minh được.
    let v = verify(
        &record(
            Some("Missing"),
            Some("Acme.Writer"),
            Some(InstallScope::Machine),
        ),
        &rules,
        &map(),
    );
    assert_eq!(
        v,
        Verified {
            verified: true,
            match_names: vec!["acme writer".into()],
        }
    );
    let v = verify(
        &record(
            Some("Missing"),
            Some("Acme.Writer"),
            Some(InstallScope::Machine),
        ),
        &rules,
        &WingetMap::default(),
    );
    assert!(!v.verified);
    // Không có mã.
    let v = verify(&record(Some("Acme"), None, None), &rules, &map());
    assert!(!v.verified);
}

#[derive(Default)]
struct Fetch {
    yaml: Option<String>,
    asked: Vec<(String, String)>,
}

impl ManifestFetch for Fetch {
    fn manifest(&mut self, id: &str, version: &str) -> Option<Vec<u8>> {
        self.asked.push((id.into(), version.into()));
        self.yaml.clone().map(String::into_bytes)
    }
}

const V2: &str = r#"
PackageIdentifier: Acme.Writer
PackageVersion: "2.0"
Installers:
  - Architecture: x64
    Scope: machine
    ProductCode: AcmeWriter
"#;

fn ok_verified() -> Verified {
    Verified {
        verified: true,
        match_names: names(),
    }
}

#[test]
fn prepare_accepts_version_only_with_matching_manifest() {
    let rec = record(None, Some("Acme.Writer"), Some(InstallScope::Machine));
    let mut f = Fetch {
        yaml: Some(V2.into()),
        ..Fetch::default()
    };
    let req = prepare_request(&rec, ok_verified(), Some(Arch::X64), &mut f).unwrap();
    assert_eq!(req.version.as_deref(), Some("2.0"));
    assert!(req.manifest.is_some());
    assert_eq!(req.runnable, [Arch::X64, Arch::X86]);
    assert_eq!(f.asked, [("Acme.Writer".into(), "2.0".into())]);
    // Cả luồng: khóa mới đúng mã khai ⇒ tự hoàn tác được.
    let mut fake = Fake::new(
        &[Some(NOT_FOUND), Some(OK), Some(OK)],
        vec![Some(vec![other_app()]), Some(vec![other_app(), writer()])],
    );
    assert!(run_install(&mut fake, &req).0.reversible);
    assert!(fake.ran[1].contains(&"--version".to_string()));

    // Không lấy được manifest, hay manifest của phiên bản khác ⇒ không `--version`.
    for yaml in [None, Some(V2.replace("\"2.0\"", "\"2.1\""))] {
        let mut f = Fetch {
            yaml,
            ..Fetch::default()
        };
        let req = prepare_request(&rec, ok_verified(), Some(Arch::X64), &mut f).unwrap();
        assert_eq!((&req.version, &req.manifest), (&None, &None));
        let mut fake = Fake::new(
            &[Some(NOT_FOUND), Some(OK), Some(OK)],
            vec![Some(vec![other_app()]), Some(vec![other_app(), writer()])],
        );
        let (r, _) = run_install(&mut fake, &req);
        assert_eq!((r.outcome, r.reversible), (AppOutcome::Installed, false));
        assert!(!fake.ran[1].contains(&"--version".to_string()));
    }
}

#[test]
fn prepare_fetches_only_for_verified_machine_apps_with_valid_version() {
    let mut cases = vec![
        (
            record(None, Some("Acme.Writer"), Some(user())),
            ok_verified(),
        ),
        (
            record(None, Some("Acme.Writer"), Some(InstallScope::Machine)),
            Verified {
                verified: false,
                match_names: names(),
            },
        ),
    ];
    let mut bad_v = record(None, Some("Acme.Writer"), Some(InstallScope::Machine));
    bad_v.version = Some("-2.0".into());
    cases.push((bad_v, ok_verified()));
    let mut no_v = record(None, Some("Acme.Writer"), Some(InstallScope::Machine));
    no_v.version = None;
    cases.push((no_v, ok_verified()));
    for (rec, v) in cases {
        let mut f = Fetch {
            yaml: Some(V2.into()),
            ..Fetch::default()
        };
        let req = prepare_request(&rec, v, Some(Arch::X64), &mut f).unwrap();
        assert!(f.asked.is_empty(), "{rec:?}");
        assert_eq!((&req.version, &req.manifest), (&None, &None));
    }
}

#[test]
fn prepare_refuses_missing_id_or_scope() {
    let mut f = Fetch::default();
    assert_eq!(
        prepare_request(
            &record(None, None, Some(InstallScope::Machine)),
            ok_verified(),
            Some(Arch::X64),
            &mut f
        ),
        Err(PrepareError::NoWingetId)
    );
    assert_eq!(
        prepare_request(
            &record(None, Some("-x"), Some(InstallScope::Machine)),
            ok_verified(),
            Some(Arch::X64),
            &mut f
        ),
        Err(PrepareError::NoWingetId)
    );
    assert_eq!(
        prepare_request(
            &record(None, Some("Acme.Writer"), None),
            ok_verified(),
            Some(Arch::X64),
            &mut f
        ),
        Err(PrepareError::NoScope)
    );
    // Không biết kiến trúc máy đích: vẫn công nhận V, (f) không đạt.
    let mut f = Fetch {
        yaml: Some(V2.into()),
        ..Fetch::default()
    };
    let req = prepare_request(
        &record(None, Some("Acme.Writer"), Some(InstallScope::Machine)),
        ok_verified(),
        None,
        &mut f,
    )
    .unwrap();
    assert!(req.runnable.is_empty());
    assert_eq!(req.version.as_deref(), Some("2.0"));
}
