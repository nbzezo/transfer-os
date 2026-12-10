//! P4-1 trên Windows: quét chính máy chạy test (không cần admin), runner thật cho tiến trình.
//! Không gọi winget thật trừ test `#[ignore]`.

#![cfg(windows)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tos_apps::scan::{
    CommandRunner, Excluded, RunStatus, SystemRunner, normalize_name, normalize_publisher, scan,
    scan_with,
};
use tos_model::UserProfile;

fn excluded_file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/excluded.json")
}

fn system32(exe: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join(exe)
}

fn current_user() -> UserProfile {
    let me = tos_win::profile::current_user_sid().unwrap();
    tos_win::profile::list_profiles()
        .unwrap()
        .into_iter()
        .map(|p| p.user)
        .find(|u| u.sid.0.eq_ignore_ascii_case(&me))
        .expect("hồ sơ của user đang chạy test")
}

/// winget giả: không có trên máy.
struct NoWinget;

impl CommandRunner for NoWinget {
    fn run(&self, _: &Path, _: &[OsString], _: Duration) -> io::Result<RunStatus> {
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
}

#[test]
fn scan_this_machine() {
    let started = Instant::now();
    let users = [current_user()];
    let r = scan_with(
        &users,
        &excluded_file(),
        Some(&system32("winget-khong-co.exe")),
        &NoWinget,
        Duration::from_secs(5),
    )
    .unwrap();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(60), "quét mất {took:?}");
    assert!(!r.apps.is_empty(), "không thấy app nào");
    assert!(r.winget_installed.is_empty());
    assert!(
        r.warnings.iter().any(|w| w.contains("winget")),
        "{:?}",
        r.warnings
    );

    let excluded = Excluded::load(&excluded_file()).unwrap();
    let mut seen = BTreeSet::new();
    for a in &r.apps {
        assert!(!a.name.trim().is_empty());
        assert!(!a.sources.is_empty(), "{}", a.name);
        assert!(
            !excluded.matches(&a.name),
            "app bị loại trừ còn trong kết quả: {}",
            a.name
        );
        let key = (
            a.scope.clone(),
            normalize_name(&a.name),
            a.publisher.as_deref().map(normalize_publisher),
            a.version.clone(),
            a.package_family.clone(),
        );
        assert!(seen.insert(key), "trùng: {} ({:?})", a.name, a.scope);
        for k in &a.uninstall_keys {
            assert!(k.starts_with(r"HKLM\") || k.starts_with(r"HKCU\"), "{k}");
        }
    }
    // Xem tay danh sách: `TOS_SCAN_LIST=1 cargo test -p tos-apps --test scan_windows -- --nocapture`.
    if std::env::var_os("TOS_SCAN_LIST").is_some() {
        for a in &r.apps {
            eprintln!(
                "{} | {:?} | {:?} | {:?} | {:?} | {:?}",
                a.name, a.version, a.publisher, a.scope, a.arch, a.sources
            );
        }
        eprintln!("{:?}", r.warnings);
    }
    eprintln!(
        "{} app, {} cảnh báo, {:?}",
        r.apps.len(),
        r.warnings.len(),
        took
    );
}

#[test]
fn system_runner_exit_code_and_timeout() {
    let r = SystemRunner
        .run(
            &system32("cmd.exe"),
            &["/c".into(), "exit".into(), "3".into()],
            Duration::from_secs(30),
        )
        .unwrap();
    assert_eq!(r, RunStatus::Exited(3));

    let started = Instant::now();
    let r = SystemRunner
        .run(
            &system32("PING.EXE"),
            &["-n".into(), "30".into(), "127.0.0.1".into()],
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(r, RunStatus::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(10));

    let missing = SystemRunner
        .run(
            &system32("tos-khong-co-lenh-nay.exe"),
            &[],
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
}

/// Gọi `winget export` thật (chậm, cần mạng): chạy tay.
#[test]
#[ignore = "chờ thử máy thật"]
fn real_winget_export() {
    let users = [current_user()];
    // Bí danh App Installer của user đang chạy (phân giải theo danh tính gói là task W riêng).
    let winget = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join(r"Microsoft\WindowsApps\winget.exe");
    let r = scan(&users, &excluded_file(), Some(&winget)).unwrap();
    eprintln!(
        "winget: {} mã, cảnh báo {:?}",
        r.winget_installed.len(),
        r.warnings
    );
    assert!(!r.winget_installed.is_empty());
}

/// Hive của user khác chưa đăng nhập (bản chép `NTUSER.DAT`/`UsrClass.dat`): cần admin và một user
/// khác có hồ sơ trên máy.
#[test]
#[ignore = "chờ thử máy thật"]
fn other_users_hives() {
    let me = tos_win::profile::current_user_sid().unwrap();
    let others: Vec<UserProfile> = tos_win::profile::list_profiles()
        .unwrap()
        .into_iter()
        .map(|p| p.user)
        .filter(|u| !u.sid.0.eq_ignore_ascii_case(&me))
        .collect();
    assert!(!others.is_empty(), "cần ít nhất một user khác");
    for u in &others {
        tos_win::apps::user_uninstall(u).unwrap();
        let packages = tos_win::apps::user_packages(u).unwrap();
        eprintln!("{}: {} gói Appx", u.account, packages.len());
    }
    let r = scan_with(
        &others,
        &excluded_file(),
        None,
        &NoWinget,
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(
        r.warnings.iter().all(|w| w.contains("winget")),
        "{:?}",
        r.warnings
    );
}
