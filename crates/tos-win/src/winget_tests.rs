//! Test runner winget (P6-3 I-2). Không cần winget: chạy bản chép `cmd.exe` mang tên riêng thay cho `winget.exe`; test
//! winget thật (`#[ignore]`, máy thật) ở cuối.

use std::fs;
use std::process::Command;

use super::*;
use crate::settings::guard::normal_temp_dir;

static NO_CANCEL_FLAG: AtomicBool = AtomicBool::new(false);
const NO_CANCEL: &AtomicBool = &NO_CANCEL_FLAG;

fn system32(name: &str) -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    Path::new(&root).join("System32").join(name)
}

/// Bản chép `cmd.exe` tên riêng trong `dir` (tên duy nhất để đếm tiến trình còn sống theo tên ảnh).
fn fake_winget(dir: &Path) -> (PathBuf, String) {
    let name = format!("tos-wg-{}.exe", crate::pipe::random_hex(6).unwrap());
    let exe = dir.join(&name);
    fs::copy(system32("cmd.exe"), &exe).unwrap();
    (exe, name)
}

fn runner(exe: &Path) -> Winget {
    let mut w = Winget::at(exe, [1, 30, 0, 0]).expect("giữ được exe thử");
    w.msi_idle_max = Duration::from_secs(1);
    w
}

fn args(a: &[&str]) -> Vec<OsString> {
    a.iter().map(OsString::from).collect()
}

/// Còn tiến trình nào tên ảnh `image` (không đuôi `.exe`)? Quyết định theo mã thoát của PowerShell, không đọc chữ in ra.
fn alive(image: &str) -> bool {
    let name = image.trim_end_matches(".exe");
    let status = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("if (Get-Process -Name '{name}' -ErrorAction SilentlyContinue) {{ exit 1 }} else {{ exit 0 }}"))
        .status()
        .unwrap();
    assert!(matches!(status.code(), Some(0 | 1)), "{status:?}");
    status.code() == Some(1)
}

/// Bản chép `ping.exe` tên riêng (cháu sống dai).
fn fake_ping(dir: &Path) -> (PathBuf, String) {
    let name = format!("tos-wp-{}.exe", crate::pipe::random_hex(6).unwrap());
    let exe = dir.join(&name);
    fs::copy(system32("ping.exe"), &exe).unwrap();
    (exe, name)
}

// ---------------------------------------------------------------------------------------------
// Thuần

#[test]
fn package_version_parses_only_app_installer() {
    let ok = "Microsoft.DesktopAppInstaller_1.30.319.0_x64__8wekyb3d8bbwe";
    assert_eq!(app_installer_version(ok), Some([1, 30, 319, 0]));
    for bad in [
        "Microsoft.DesktopAppInstaller_1.30.319_x64__8wekyb3d8bbwe",
        "Microsoft.DesktopAppInstaller_1.30.319.0.1_x64__8wekyb3d8bbwe",
        "Microsoft.DesktopAppInstaller_1.30.x.0_x64__8wekyb3d8bbwe",
        "Microsoft.DesktopAppInstaller_1.30.70000.0_x64__8wekyb3d8bbwe",
        "Microsoft.DesktopAppInstaller_1.30.-1.0_x64__8wekyb3d8bbwe",
        "Microsoft.DesktopAppInstaller_1.30.319.0_x64__otherpublisher",
        "Contoso.DesktopAppInstaller_1.30.319.0_x64__8wekyb3d8bbwe",
        "microsoft.desktopappinstaller_1.30.319.0_x64__8wekyb3d8bbwe",
        "Microsoft.DesktopAppInstaller_1.30.319.0_x64_8wekyb3d8bbwe",
        "",
    ] {
        assert_eq!(app_installer_version(bad), None, "{bad}");
    }
}

#[test]
fn highest_package_at_or_above_minimum_wins() {
    let p = |v: &str| format!("Microsoft.DesktopAppInstaller_{v}_x64__8wekyb3d8bbwe");
    let names = vec![
        p("1.21.10.0"),
        p("1.30.319.0"),
        p("1.9.99.0"),
        "Other_9.9.9.9_x64__8wekyb3d8bbwe".to_string(),
    ];
    assert_eq!(pick_package(&names, [1, 21, 0, 0]), Some(names[1].as_str()));
    // So theo số, không theo chữ: 1.9 < 1.21.
    assert_eq!(
        pick_package(&names[..1], [1, 21, 0, 0]),
        Some(names[0].as_str())
    );
    assert_eq!(pick_package(&names[2..], [1, 21, 0, 0]), None);
    assert_eq!(pick_package(&names, [1, 31, 0, 0]), None);
    assert_eq!(pick_package(&[], [0, 0, 0, 0]), None);
}

#[test]
fn command_line_quotes_like_argv() {
    let exe = r"C:\Program Files\WindowsApps\P\winget.exe";
    let cl = command_line(
        exe,
        &args(&[
            "list", "--id", "Zz.Gia", "a b", "", r#"x"y"#, r"d\", r#"e\"f"#,
        ]),
    )
    .unwrap();
    assert_eq!(
        cl,
        r#""C:\Program Files\WindowsApps\P\winget.exe" list --id Zz.Gia "a b" "" "x\"y" d\ "e\\\"f""#
    );
    assert_eq!(command_line(r#"C:\a"b.exe"#, &[]), None);
    assert_eq!(command_line(exe, &args(&["a\0b"])), None);
}

#[test]
fn source_export_is_decoded_strictly() {
    let real = br#"{"Arg":"https://cdn.winget.microsoft.com/cache","Data":"Microsoft.Winget.Source_8wekyb3d8bbwe","Explicit":false,"Identifier":"Microsoft.Winget.Source_8wekyb3d8bbwe","Name":"winget","Priority":0,"TrustLevel":["Trusted","StoreOrigin"],"Type":"Microsoft.PreIndexed.Package"}"#;
    assert!(source_export_ok(real));
    let mut bom = b"\xEF\xBB\xBF".to_vec();
    bom.extend_from_slice(real);
    assert!(source_export_ok(&bom));
    let min = br#"{"Name":"winget","Arg":"https://cdn.winget.microsoft.com/cache","Identifier":"Microsoft.Winget.Source_8wekyb3d8bbwe","Type":"Microsoft.PreIndexed.Package"}"#;
    assert!(source_export_ok(min));
    let text = std::str::from_utf8(min).unwrap();
    let bad: Vec<String> = vec![
        text.replace("\"winget\"", "\"msstore\""),
        text.replace("cdn.winget.microsoft.com", "evil.example"),
        text.replace("Source_8wekyb3d8bbwe", "Source_x"),
        text.replace("PreIndexed", "Rest"),
        text.replace(",\"Type\":\"Microsoft.PreIndexed.Package\"", ""),
        text.replace("\"Name\":\"winget\",", ""),
        text.replace(
            "\"Name\":\"winget\"",
            "\"Name\":\"winget\",\"Name\":\"winget\"",
        ),
        text.replace("\"Name\":\"winget\"", "\"Name\":1"),
        text.replace("}", ",\"Data\":\"other\"}"),
        format!("[{text}]"),
        format!("{text}{text}"),
        format!("{text}\n{text}"),
        String::new(),
        "null".into(),
    ];
    for b in &bad {
        assert!(!source_export_ok(b.as_bytes()), "{b}");
    }
}

// ---------------------------------------------------------------------------------------------
// Chạy tiến trình

#[test]
fn exit_code_is_returned() {
    let tmp = normal_temp_dir("tos-wg-exit");
    let (exe, image) = fake_winget(&tmp.0);
    let w = runner(&exe);
    assert_eq!(
        w.spawn(
            &args(&["/c", "exit", "7"]),
            Duration::from_secs(30),
            NO_CANCEL,
            None
        ),
        Ran::Exited(7)
    );
    // HRESULT âm của winget giữ dấu.
    assert_eq!(
        w.spawn(
            &args(&["/c", "exit", "-1978335212"]),
            Duration::from_secs(30),
            NO_CANCEL,
            None
        ),
        Ran::Exited(-1_978_335_212)
    );
    assert!(!alive(&image));
}

#[test]
fn stdout_goes_only_to_the_given_file() {
    let tmp = normal_temp_dir("tos-wg-stdout");
    let (exe, _) = fake_winget(&tmp.0);
    let w = runner(&exe);
    let name = w.export.new_name().unwrap();
    let out = w.export.create(&name).unwrap();
    let ran = w.spawn(
        &args(&["/c", "echo", "ZZTenGia"]),
        Duration::from_secs(30),
        NO_CANCEL,
        Some(&out),
    );
    drop(out);
    assert_eq!(ran, Ran::Exited(0));
    let got = w.export.read(&name).unwrap().unwrap();
    w.export.remove(&name).unwrap();
    assert_eq!(String::from_utf8_lossy(&got).trim(), "ZZTenGia");
}

/// Kiểm nguồn không đạt (exe giả không in JSON nguồn) ⇒ `NotStarted`, lệnh nghiệp vụ không chạy.
#[test]
fn failed_source_check_does_not_run_the_command() {
    let tmp = normal_temp_dir("tos-wg-source");
    let (exe, _) = fake_winget(&tmp.0);
    let w = runner(&exe);
    let marker = tmp.0.join("ran");
    let cmd = vec![
        OsString::from("/c"),
        "mkdir".into(),
        marker.clone().into_os_string(),
    ];
    // Lệnh chạy được khi gọi thẳng (đối chứng)...
    assert_eq!(
        w.spawn(&cmd, Duration::from_secs(30), NO_CANCEL, None),
        Ran::Exited(0)
    );
    assert!(marker.is_dir());
    fs::remove_dir(&marker).unwrap();
    // ... nhưng qua `run` thì kiểm nguồn chặn trước.
    assert_eq!(
        w.run(&cmd, Duration::from_secs(30), NO_CANCEL),
        Ran::NotStarted
    );
    assert!(!marker.exists());
}

/// Quá hạn ⇒ cả cây (con, cháu tên ảnh riêng) chết trước khi trả, kết quả `TimedOut`.
#[test]
fn timeout_kills_the_whole_tree() {
    let tmp = normal_temp_dir("tos-wg-timeout");
    let (exe, image) = fake_winget(&tmp.0);
    let w = runner(&exe);
    // Con cùng tên ảnh, cháu là bản chép `ping` tên riêng: đường dẫn tạm không có dấu cách.
    let (ping, ping_image) = fake_ping(&tmp.0);
    let mut a = vec![
        OsString::from("/c"),
        exe.clone().into_os_string(),
        "/c".into(),
    ];
    a.push(ping.into_os_string());
    a.extend(args(&["-n", "120", "127.0.0.1"]));
    let started = Instant::now();
    let ran = w.spawn(&a, Duration::from_secs(3), NO_CANCEL, None);
    assert_eq!(ran, Ran::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(60));
    assert!(!alive(&image), "còn tiến trình sau khi trả");
    assert!(!alive(&ping_image), "cháu còn sống sau khi trả");
}

/// Hủy ⇒ như quá hạn.
#[test]
fn cancel_stops_like_timeout() {
    let tmp = normal_temp_dir("tos-wg-cancel");
    let (exe, image) = fake_winget(&tmp.0);
    let w = runner(&exe);
    let cancel = AtomicBool::new(true);
    let ran = w.spawn(
        &args(&["/c", "ping", "-n", "120", "127.0.0.1"]),
        Duration::from_secs(600),
        &cancel,
        None,
    );
    assert_eq!(ran, Ran::TimedOut);
    assert!(!alive(&image));
}

/// Gán Job lỗi ⇒ giết tiến trình còn treo, `Lost` (đã tạo tiến trình), lệnh không chạy.
#[test]
fn job_assign_failure_kills_and_is_lost() {
    let tmp = normal_temp_dir("tos-wg-job");
    let (exe, image) = fake_winget(&tmp.0);
    let mut w = runner(&exe);
    w.fail_assign = true;
    let marker = tmp.0.join("ran");
    let cmd = vec![
        OsString::from("/c"),
        "mkdir".into(),
        marker.clone().into_os_string(),
    ];
    assert_eq!(
        w.spawn(&cmd, Duration::from_secs(30), NO_CANCEL, None),
        Ran::Lost
    );
    assert!(!marker.exists());
    assert!(!alive(&image));
}

/// File ảnh của tiến trình không phải exe đã giữ ⇒ giết, `Lost`, lệnh không chạy.
#[test]
fn image_identity_mismatch_kills_and_is_lost() {
    let tmp = normal_temp_dir("tos-wg-image");
    let (exe, image) = fake_winget(&tmp.0);
    let mut w = runner(&exe);
    w.expected.id[0] ^= 0xFF;
    let marker = tmp.0.join("ran");
    let cmd = vec![
        OsString::from("/c"),
        "mkdir".into(),
        marker.clone().into_os_string(),
    ];
    assert_eq!(
        w.spawn(&cmd, Duration::from_secs(30), NO_CANCEL, None),
        Ran::Lost
    );
    assert!(!marker.exists());
    assert!(!alive(&image));
}

/// Sau phân giải, exe và thư mục cha bị giữ: không đổi tên, xóa, ghi đè hay thay bằng junction được; lần chạy sau vẫn
/// đúng exe đã kiểm.
#[test]
fn resolved_exe_and_parent_cannot_be_swapped() {
    let tmp = normal_temp_dir("tos-wg-held");
    let dir = tmp.0.join("pkg");
    fs::create_dir(&dir).unwrap();
    let (exe, _) = fake_winget(&dir);
    let w = runner(&exe);
    assert!(
        fs::rename(&dir, tmp.0.join("moved")).is_err(),
        "đổi tên cha"
    );
    assert!(fs::remove_dir_all(&dir).is_err(), "xóa cha");
    assert!(
        fs::rename(&exe, dir.join("old.exe")).is_err(),
        "đổi tên exe"
    );
    assert!(fs::remove_file(&exe).is_err(), "xóa exe");
    assert!(fs::write(&exe, b"MZ").is_err(), "ghi đè exe");
    assert!(dir.is_dir() && exe.is_file());
    assert_eq!(
        w.spawn(
            &args(&["/c", "exit", "3"]),
            Duration::from_secs(30),
            NO_CANCEL,
            None
        ),
        Ran::Exited(3)
    );
}

/// Junction trên đường dẫn ⇒ không phân giải.
#[test]
fn junction_on_the_path_is_refused() {
    let tmp = normal_temp_dir("tos-wg-junction");
    let real = tmp.0.join("real");
    fs::create_dir(&real).unwrap();
    let (exe, name) = fake_winget(&real);
    assert!(Winget::at(&exe, [1, 0, 0, 0]).is_some());
    crate::walk::tests::junction(&tmp.0.join("link"), &real);
    assert!(Winget::at(&tmp.0.join("link").join(&name), [1, 0, 0, 0]).is_none());
    // Junction ở cấp trên thư mục gói: đường dẫn cuối của handle khác đường dẫn đã cho.
    let pkg = real.join("pkg");
    fs::create_dir(&pkg).unwrap();
    fs::copy(&exe, pkg.join(&name)).unwrap();
    assert!(Winget::at(&pkg.join(&name), [1, 0, 0, 0]).is_some());
    assert!(Winget::at(&tmp.0.join(r"link\pkg").join(&name), [1, 0, 0, 0]).is_none());
}

/// Subscriber `tracing` tối thiểu: thu mọi trường và thông điệp của sự kiện thành chuỗi.
struct LogCapture(std::sync::Mutex<String>);

impl LogCapture {
    fn text(&self) -> String {
        self.0.lock().unwrap().clone()
    }
}

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut line = String::new();
        e.record(&mut Fields(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Log của runner chỉ có mã thoát và loại kết thúc: tên app, mã winget, đường dẫn không lọt vào (ADR 0013 mục 9).
#[test]
fn logs_carry_no_app_name_id_or_path() {
    let tmp = normal_temp_dir("tos-wg-log");
    let (exe, _) = fake_winget(&tmp.0);
    let mut w = runner(&exe);
    let cap = std::sync::Arc::new(LogCapture(std::sync::Mutex::new(String::new())));
    let a = args(&["/c", "exit", "3", "--id", "Zz.Gia", "ZZTenGia"]);
    tracing::subscriber::with_default(cap.clone(), || {
        // Kiểm nguồn lỗi (exe giả) ⇒ NotStarted.
        assert_eq!(
            w.run(&a, Duration::from_secs(30), NO_CANCEL),
            Ran::NotStarted
        );
        w.skip_source = true;
        assert_eq!(
            w.run(&a, Duration::from_secs(30), NO_CANCEL),
            Ran::Exited(3)
        );
        let cancel = AtomicBool::new(true);
        assert_eq!(w.run(&a, Duration::from_secs(30), &cancel), Ran::TimedOut);
    });
    let log = cap.text();
    assert!(log.contains("code=3"), "{log}");
    assert!(log.lines().count() >= 3, "{log}");
    for secret in [
        "ZZTenGia",
        "Zz.Gia",
        "tos-wg-",
        &tmp.0.display().to_string(),
    ] {
        assert!(!log.contains(secret), "lộ {secret}: {log}");
    }
}

/// Biến mật khẩu gói không vào tiến trình winget.
#[test]
fn package_password_is_not_inherited() {
    let tmp = normal_temp_dir("tos-wg-env");
    let (exe, _) = fake_winget(&tmp.0);
    let w = runner(&exe);
    let var = crate::secret_env::PACKAGE_PASSWORD_ENV;
    // SAFETY: test-only; no other thread of this test reads this variable concurrently.
    unsafe { std::env::set_var(var, "mat-khau-thu") };
    let probe = format!("if defined {var} (exit 9) else (exit 4)");
    let ran = w.spawn(
        &[OsString::from("/c"), OsString::from(probe)],
        Duration::from_secs(30),
        NO_CANCEL,
        None,
    );
    // SAFETY: as above.
    unsafe { std::env::remove_var(var) };
    assert_eq!(ran, Ran::Exited(4));
}

#[test]
fn msi_idle_wait_returns_promptly_when_cancelled() {
    let cancel = AtomicBool::new(true);
    let started = Instant::now();
    let _ = wait_msi_idle(Duration::from_secs(600), &cancel);
    assert!(started.elapsed() < Duration::from_secs(5));
}

// ---------------------------------------------------------------------------------------------
// Khóa Uninstall

#[test]
fn uninstall_snapshot_reads_both_scopes() {
    let machine = uninstall_entries(true).expect("đọc HKLM");
    assert!(!machine.is_empty());
    assert!(
        machine
            .iter()
            .all(|e| e.key.starts_with(KEY_MACHINE_64) || e.key.starts_with(KEY_MACHINE_32))
    );
    assert!(machine.iter().all(|e| e.last_write != 0));
    let user = uninstall_entries(false).expect("đọc HKCU");
    assert!(user.iter().all(|e| e.key.starts_with(KEY_USER)));
}

// ---------------------------------------------------------------------------------------------
// Thư mục tải

#[test]
fn download_run_reads_exactly_one_small_yaml_then_removes_itself() {
    let tmp = normal_temp_dir("tos-wg-dl");
    let dl = DownloadDir::open(&tmp.0).unwrap();
    let run = dl.new_run().unwrap();
    let path = run.path().to_path_buf();
    assert!(path.starts_with(tmp.0.join(DOWNLOAD_DIR)));
    assert!(run.single_yaml().is_none(), "rỗng");
    fs::write(path.join("Zz.Gia.installer.exe"), b"MZ").unwrap();
    fs::write(path.join("Zz.Gia.yaml"), b"PackageIdentifier: Zz.Gia\n").unwrap();
    assert_eq!(
        run.single_yaml().as_deref(),
        Some(&b"PackageIdentifier: Zz.Gia\n"[..])
    );
    fs::write(path.join("second.YAML"), b"x").unwrap();
    assert!(run.single_yaml().is_none(), "hai yaml");
    fs::remove_file(path.join("second.YAML")).unwrap();
    fs::write(
        path.join("Zz.Gia.yaml"),
        vec![b'a'; MANIFEST_MAX as usize + 1],
    )
    .unwrap();
    assert!(run.single_yaml().is_none(), "quá 1 MiB");
    fs::write(path.join("Zz.Gia.yaml"), vec![b'a'; MANIFEST_MAX as usize]).unwrap();
    assert!(run.single_yaml().is_some(), "đúng 1 MiB");
    fs::create_dir(path.join("sub")).unwrap();
    fs::write(path.join(r"sub\x.yaml"), b"x").unwrap();
    drop(run);
    assert!(!path.exists(), "thư mục con phải bị xóa");
}

/// `.yaml` là junction ⇒ không đọc. Thư mục con đang dùng không đổi tên/thay được.
#[test]
fn download_run_refuses_links_and_swaps() {
    let tmp = normal_temp_dir("tos-wg-dl-link");
    let outside = tmp.0.join("outside");
    fs::create_dir(&outside).unwrap();
    let dl = DownloadDir::open(&tmp.0).unwrap();
    let run = dl.new_run().unwrap();
    let path = run.path().to_path_buf();
    crate::walk::tests::junction(&path.join("m.yaml"), &outside);
    assert!(run.single_yaml().is_none());
    assert!(
        fs::rename(&path, tmp.0.join("moved")).is_err(),
        "đổi tên thư mục con"
    );
    assert!(fs::remove_dir(&path).is_err(), "xóa thư mục con");
    drop(run);
    assert!(!path.exists());
    assert!(outside.is_dir(), "không đi theo junction khi xóa");
}

/// Junction ở cấp trên `TransferOS-download` ⇒ không mở; các cấp trên bị giữ, không đổi tên được.
#[test]
fn download_dir_refuses_link_above_and_holds_ancestors() {
    let tmp = normal_temp_dir("tos-wg-dl-above");
    let real = tmp.0.join("real");
    fs::create_dir(&real).unwrap();
    crate::walk::tests::junction(&tmp.0.join("link"), &real);
    assert!(DownloadDir::open(&tmp.0.join("link")).is_err());
    let dl = DownloadDir::open(&real).unwrap();
    assert!(
        fs::rename(&real, tmp.0.join("moved")).is_err(),
        "đổi tên cấp trên"
    );
    drop(dl);
    fs::rename(&real, tmp.0.join("moved")).unwrap();
}

/// `sweep` xóa thư mục con sót, bỏ qua thư mục con đang được giữ.
#[test]
fn sweep_skips_runs_in_use() {
    let tmp = normal_temp_dir("tos-wg-sweep");
    let dl = DownloadDir::open(&tmp.0).unwrap();
    let left = dl.new_run().unwrap();
    let left_path = left.path().to_path_buf();
    fs::write(left_path.join("a.yaml"), b"x").unwrap();
    // Giả lượt chạy trước bị ngắt: đóng handle mà không xóa.
    let LeftOver { dir, .. } = LeftOver::from(left);
    drop(dir);
    let busy = dl.new_run().unwrap();
    let (removed, skipped) = dl.sweep();
    assert_eq!((removed, skipped), (1, 1));
    assert!(!left_path.exists());
    assert!(busy.path().is_dir());
    drop(busy);
    // Mở lại thư mục có sẵn được.
    assert!(DownloadDir::open(&tmp.0).is_ok());
}

/// Tách `DownloadRun` mà không chạy `Drop` (giả lượt chạy bị ngắt).
struct LeftOver {
    dir: File,
    #[allow(dead_code)]
    path: PathBuf,
}

impl From<DownloadRun> for LeftOver {
    fn from(r: DownloadRun) -> Self {
        let r = std::mem::ManuallyDrop::new(r);
        // SAFETY: `r` is never dropped; each field is moved out exactly once.
        unsafe {
            Self {
                dir: std::ptr::read(&r.dir),
                path: std::ptr::read(&r.path),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Máy thật

/// winget thật của user đang chạy test: phân giải, kiểm nguồn, `--version`. Chạy tay: `cargo test -p tos-win winget --
/// --ignored`.
#[test]
#[ignore = "cần App Installer thật"]
fn real_winget_resolves_and_runs() {
    let w = Winget::resolve([1, 21, 0, 0]).expect("phân giải App Installer");
    assert!(w.version() >= [1, 21, 0, 0]);
    let cancel = AtomicBool::new(false);
    assert!(w.source_ok(&cancel), "kiểm nguồn");
    assert_eq!(
        w.run(&args(&["--version"]), Duration::from_secs(120), &cancel),
        Ran::Exited(0)
    );
}

#[test]
fn final_path_must_match_name_by_name() {
    let want = r"C:\Program Files\WindowsApps\Pkg_1.0.0.0_x64__8wekyb3d8bbwe";
    assert!(same_dos_path(
        r"\\?\C:\Program Files\WindowsApps\Pkg_1.0.0.0_x64__8wekyb3d8bbwe",
        want
    ));
    assert!(same_dos_path(
        r"\\?\c:\PROGRAM FILES\windowsapps\pkg_1.0.0.0_X64__8wekyb3d8bbwe",
        want
    ));
    assert!(!same_dos_path(
        r"\\?\D:\Program Files\WindowsApps\Pkg_1.0.0.0_x64__8wekyb3d8bbwe",
        want
    ));
    assert!(!same_dos_path(
        r"\\?\C:\Evil\Pkg_1.0.0.0_x64__8wekyb3d8bbwe",
        want
    ));
    assert!(!same_dos_path(
        r"\\?\C:\Program Files\WindowsApps\Pkg_1.0.0.0_x64__8wekyb3d8bbwe\x",
        want
    ));
    assert!(!same_dos_path(
        r"C:\Program Files\WindowsApps\Pkg_1.0.0.0_x64__8wekyb3d8bbwe",
        want
    ));
    assert!(!same_dos_path(r"\\?\UNC\srv\share\Pkg", r"\\srv\share\Pkg"));
    // So theo NTFS (bảng hoa của volume), không theo Unicode: Kelvin K ≠ K.
    assert!(!same_dos_path("\\\\?\\C:\\\u{212A}", r"C:\K"));
}
