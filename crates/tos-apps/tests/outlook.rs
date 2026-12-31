//! P4-9: Outlook. Chỉ `.pst` trong hồ sơ user (không UNC, không qua reparse point), mẫu thư, tự điền từng file;
//! không đường dẫn hay khóa cấm nào vào danh sách chép; không đọc value mật khẩu của hồ sơ Outlook.

// File test tích hợp: được gọi `Command::new` (clippy.toml `disallowed-methods`).
#![allow(clippy::disallowed_methods)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use tos_apps::outlook::{
    Found, ProfileReader, ProfileValue, PstSkip, RegData, Warning, manual_tasks, scan_user,
};
use tos_model::{PathRoot, Sid, UserProfile};

mod common;
use common::never::{NEVER_DIRS, NEVER_EXT, NEVER_KEYS, hits, overlaps};

const SID: &str = "S-1-5-21-1-2-3-1001";
const DIR: &str = r"C:\Users\an";
const PROFILES: &str = r"Software\Microsoft\Office\16.0\Outlook\Profiles";
const ACCOUNTS: &str = "9375CFF0413111d3B88A00104B2A6676";

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tos-outlook-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Nối đường dẫn tương đối kiểu Windows (`\` ngăn cách) vào `base` theo từng thành phần, để cây thư mục
/// giống nhau trên mọi nền tảng (trên Linux `Path::join` coi cả chuỗi có `\` là một tên).
fn at(base: &Path, rel: &str) -> PathBuf {
    rel.split('\\')
        .fold(base.to_path_buf(), |p, part| p.join(part))
}

fn write(root: &Path, rel: &str, bytes: usize) {
    let p = at(root, rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, vec![b'x'; bytes]).unwrap();
}

fn user() -> UserProfile {
    UserProfile {
        sid: Sid(SID.into()),
        account: r"MAY\an".into(),
        profile_dir: DIR.into(),
        is_domain: false,
    }
}

fn utf16(s: &str) -> RegData {
    let mut b: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    b.extend([0, 0]);
    RegData::Binary(b)
}

/// HKCU giả: khóa → khóa con, (khóa, tên value) → dữ liệu. Ghi lại mọi value được hỏi.
#[derive(Default)]
struct Hkcu {
    keys: BTreeMap<String, Vec<String>>,
    values: BTreeMap<(String, String), RegData>,
    asked: RefCell<Vec<String>>,
    broken: bool,
    /// Mọi lần đọc value đều lỗi (như lỗi registry thật).
    values_broken: bool,
}

impl Hkcu {
    fn key(&mut self, key: &str, subs: &[&str]) {
        self.keys
            .insert(key.into(), subs.iter().map(|s| s.to_string()).collect());
    }

    fn set(&mut self, key: &str, name: &str, data: RegData) {
        self.values.insert((key.into(), name.into()), data);
    }
}

impl ProfileReader for Hkcu {
    fn subkeys(&self, key: &str) -> io::Result<Vec<String>> {
        if self.broken {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(self.keys.get(key).cloned().unwrap_or_default())
    }

    fn value(&self, key: &str, value: ProfileValue) -> io::Result<Option<RegData>> {
        self.asked.borrow_mut().push(value.name().to_string());
        if self.values_broken {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(self
            .values
            .get(&(key.to_string(), value.name().to_string()))
            .cloned())
    }
}

/// Hồ sơ "Outlook" có một tài khoản IMAP (kèm value mật khẩu) và các dịch vụ `.pst` trỏ tới `psts`.
fn hkcu(psts: &[&str]) -> Hkcu {
    let mut r = Hkcu::default();
    let profile = format!(r"{PROFILES}\Outlook");
    let services: Vec<String> = (0..psts.len()).map(|i| format!("svc{i}")).collect();
    let mut subs: Vec<&str> = vec![ACCOUNTS];
    subs.extend(services.iter().map(String::as_str));
    r.key(PROFILES, &["Outlook"]);
    r.key(&profile, &subs);
    let accounts = format!(r"{profile}\{ACCOUNTS}");
    r.key(&accounts, &["00000001", "00000002"]);
    let a1 = format!(r"{accounts}\00000001");
    r.set(&a1, "Account Name", utf16("an@vi.du"));
    r.set(&a1, "Email", utf16("an@vi.du"));
    r.set(&a1, "IMAP Server", utf16("imap.vi.du"));
    r.set(&a1, "SMTP Server", utf16("smtp.vi.du"));
    r.set(&a1, "IMAP Password", RegData::Binary(b"BI-MAT".to_vec()));
    r.set(&a1, "SMTP Password", RegData::Binary(b"BI-MAT".to_vec()));
    // Tài khoản Exchange: chỉ có tên tài khoản.
    let a2 = format!(r"{accounts}\00000002");
    r.set(&a2, "Account Name", utf16("an@congty.vn"));
    for (svc, pst) in services.iter().zip(psts) {
        r.set(&format!(r"{profile}\{svc}"), "001f6700", utf16(pst));
    }
    r
}

fn pst_rels(f: &Found) -> Vec<(String, u64)> {
    f.psts
        .iter()
        .map(|p| {
            assert_eq!(p.target.path.root, PathRoot::Profile(Sid(SID.into())));
            assert_eq!(p.target.owner, Some(Sid(SID.into())));
            assert!(!p.target.is_dir);
            assert!(p.target.path.rel.ends_with(&p.file_name));
            (p.target.path.rel.clone(), p.bytes)
        })
        .collect()
}

fn file_rels(f: &Found) -> Vec<String> {
    f.files.iter().map(|t| t.path.rel.clone()).collect()
}

#[test]
fn default_locations_one_level_only() {
    let t = Tmp::new("default");
    write(&t.0, r"Documents\Outlook Files\an.pst", 10);
    write(&t.0, r"Documents\Outlook Files\Lưu trữ.PST", 20);
    write(&t.0, r"Documents\Outlook Files\cu\sau.pst", 1);
    write(&t.0, r"Documents\Outlook Files\an@vi.du.ost", 1);
    write(&t.0, r"AppData\Local\Microsoft\Outlook\an@vi.du.ost", 1);
    write(&t.0, r"AppData\Local\Microsoft\Outlook\an@vi.du.nst", 1);
    write(&t.0, r"AppData\Local\Microsoft\Outlook\cu.pst", 30);
    write(
        &t.0,
        r"AppData\Local\Microsoft\Outlook\Offline Address Books\x.oab",
        1,
    );
    write(
        &t.0,
        r"AppData\Local\Microsoft\Outlook\RoamCache\Stream_Autocomplete_0_AB.dat",
        5,
    );
    write(
        &t.0,
        r"AppData\Local\Microsoft\Outlook\RoamCache\Stream_Calendar_0_AB.dat",
        5,
    );
    write(&t.0, r"AppData\Roaming\Microsoft\Templates\Bao gia.oft", 2);
    write(&t.0, r"AppData\Roaming\Microsoft\Templates\Normal.dotm", 2);
    write(&t.0, r"AppData\Roaming\Microsoft\Outlook\Outlook.nk2", 2);
    write(&t.0, r"AppData\Roaming\Microsoft\Outlook\Outlook.xml", 2);
    let f = scan_user(&user(), &t.0, &Hkcu::default());
    assert_eq!(
        pst_rels(&f),
        [
            (r"Documents\Outlook Files\Lưu trữ.PST".to_string(), 20),
            (r"Documents\Outlook Files\an.pst".to_string(), 10),
            (r"AppData\Local\Microsoft\Outlook\cu.pst".to_string(), 30),
        ]
    );
    assert_eq!(
        file_rels(&f),
        [
            r"AppData\Roaming\Microsoft\Templates\Bao gia.oft",
            r"AppData\Local\Microsoft\Outlook\RoamCache\Stream_Autocomplete_0_AB.dat",
            r"AppData\Roaming\Microsoft\Outlook\Outlook.nk2",
        ]
    );
    assert!(f.has_autocomplete());
    assert!(f.accounts.is_empty() && f.warnings.is_empty());
    assert_never_copied(&f);
}

#[test]
fn nothing_installed_gives_nothing() {
    let t = Tmp::new("empty");
    let f = scan_user(&user(), &t.0, &Hkcu::default());
    assert_eq!(f, Found::default());
    assert!(manual_tasks(&f).is_empty());
}

#[test]
fn profile_pst_paths_are_checked() {
    let t = Tmp::new("profile");
    write(&t.0, r"Documents\Outlook Files\an.pst", 10);
    write(&t.0, r"Documents\Luu tru\2019.pst", 40);
    write(&t.0, r"AppData\Local\Microsoft\Outlook\an@vi.du.ost", 1);
    let reg = hkcu(&[
        // Trùng vị trí mặc định (khác hoa thường): một lần.
        r"c:\users\AN\Documents\Outlook Files\an.pst",
        r"C:\Users\an\Documents\Luu tru\2019.pst",
        r"\\may-chu\thu\chung.pst",
        r"D:\Mail\cu.pst",
        r"C:\Users\binh\Documents\binh.pst",
        r"C:\Users\an\..\binh\x.pst",
        r"C:\Users\an\Documents\mat.pst",
        r"C:\Users\an\AppData\Local\Microsoft\Outlook\an@vi.du.ost",
        // Tên ngắn 8.3 có thể là bí danh thư mục cấm: tự chép.
        r"C:\Users\an\AppData\Local\MICROS~1\CREDEN~1\bidanh.pst",
    ]);
    let f = scan_user(&user(), &t.0, &reg);
    assert_eq!(
        pst_rels(&f),
        [
            (r"Documents\Outlook Files\an.pst".to_string(), 10),
            (r"Documents\Luu tru\2019.pst".to_string(), 40),
        ]
    );
    assert_eq!(
        f.warnings,
        [
            pst("chung.pst", PstSkip::Outside),
            pst("cu.pst", PstSkip::Outside),
            pst("binh.pst", PstSkip::Outside),
            pst("x.pst", PstSkip::Outside),
            pst("mat.pst", PstSkip::Missing),
            pst("bidanh.pst", PstSkip::Outside),
        ]
    );
    assert_never_copied(&f);
    // Việc làm tay chỉ có tên file, không đường dẫn.
    let tasks = manual_tasks(&f);
    let text: String = tasks
        .iter()
        .map(|t| format!("{}\n{}\n", t.title, t.detail))
        .collect();
    for bad in ["may-chu", r"D:\", r"Mail\", r"Users\", r"binh\", "CREDEN~1"] {
        assert!(!text.contains(bad), "{bad}: {text}");
    }
    for name in [
        "chung.pst",
        "cu.pst",
        "binh.pst",
        "mat.pst",
        "2019.pst",
        "bidanh.pst",
    ] {
        assert!(text.contains(name), "{name}");
    }
}

fn pst(name: &str, why: PstSkip) -> Warning {
    Warning::Pst {
        file_name: name.into(),
        why,
    }
}

#[test]
fn accounts_without_passwords() {
    let t = Tmp::new("accounts");
    let reg = hkcu(&[]);
    let f = scan_user(&user(), &t.0, &reg);
    assert_eq!(f.accounts.len(), 2);
    assert_eq!(f.accounts[0].email, "an@vi.du");
    assert_eq!(f.accounts[0].servers, ["imap.vi.du", "smtp.vi.du"]);
    assert_eq!(f.accounts[1].email, "an@congty.vn");
    assert!(f.accounts[1].servers.is_empty());
    // Chỉ hỏi value trong danh sách đóng; không bao giờ hỏi value mật khẩu.
    let asked = reg.asked.borrow();
    assert!(!asked.is_empty());
    let allowed: Vec<&str> = ProfileValue::ALL.iter().map(|v| v.name()).collect();
    for name in asked.iter() {
        assert!(allowed.contains(&name.as_str()), "{name}");
        assert!(!name.to_lowercase().contains("password"), "{name}");
    }
    let tasks = manual_tasks(&f);
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].title, "Thêm lại tài khoản email 1 trong Outlook");
    assert!(tasks[0].detail.contains("an@vi.du"));
    assert!(tasks[0].detail.contains("imap.vi.du") && tasks[0].detail.contains("smtp.vi.du"));
    assert!(tasks[1].detail.contains("an@congty.vn"));
    // Email và máy chủ không bao giờ nằm trong tiêu đề.
    for t in &tasks {
        assert!(
            !t.title.contains("vi.du") && !t.title.contains("congty"),
            "{}",
            t.title
        );
    }
    let text = format!("{tasks:?} {f:?}");
    assert!(!text.contains("BI-MAT"));
    // Debug của kết quả không in email hay máy chủ (không vào log nếu ai đó log nó).
    let debug = format!("{f:?}");
    assert!(
        !debug.contains("vi.du") && !debug.contains("congty"),
        "{debug}"
    );
}

#[test]
fn unreadable_profiles_are_reported() {
    let t = Tmp::new("broken");
    let reg = Hkcu {
        broken: true,
        ..Hkcu::default()
    };
    let f = scan_user(&user(), &t.0, &reg);
    assert_eq!(f.warnings.len(), 2, "{:?}", f.warnings);
    assert!(
        f.warnings
            .iter()
            .all(|w| matches!(w, Warning::Unreadable { .. }))
    );
    assert_eq!(manual_tasks(&f).len(), 2);
}

/// Không mục nào chạm đường dẫn cấm; dưới `%LOCALAPPDATA%\Microsoft\Outlook` (cấm với quy tắc) chỉ có `*.pst` ở gốc
/// và `RoamCache\Stream_Autocomplete*.dat`, từng file.
fn assert_never_copied(f: &Found) {
    let outlook_dir = r"%USERPROFILE%\AppData\Local\Microsoft\Outlook";
    let targets = f.psts.iter().map(|p| &p.target).chain(&f.files);
    for t in targets {
        assert!(!t.is_dir, "{}", t.path.rel);
        let full = format!(r"%USERPROFILE%\{}", t.path.rel);
        let low = full.to_lowercase();
        assert!(!NEVER_EXT.iter().any(|e| low.ends_with(e)), "{full}");
        for hit in hits(&full, NEVER_DIRS) {
            assert_eq!(hit, outlook_dir, "{full}");
            let rest = &low[outlook_dir.len() + 1..];
            let ok = (rest.ends_with(".pst") && !rest.contains('\\'))
                || (rest.starts_with(r"roamcache\stream_autocomplete")
                    && rest.ends_with(".dat")
                    && rest.matches('\\').count() == 1);
            assert!(ok, "{full}");
        }
        // Không phải khóa registry nào; dù sao cũng không trùng khóa cấm.
        assert!(NEVER_KEYS.iter().all(|k| !overlaps(k, &full)));
    }
}

#[cfg(windows)]
fn junction(link: &Path, target: &Path) {
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    let ok = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "mklink /J");
}

#[cfg(windows)]
#[test]
fn junctions_are_not_followed() {
    let t = Tmp::new("junction");
    let outside = Tmp::new("junction-outside");
    write(&outside.0, "ngoai.pst", 7);
    write(&outside.0, "mac-dinh.pst", 7);
    // Thư mục mặc định là junction: không đọc, báo.
    junction(&at(&t.0, r"Documents\Outlook Files"), &outside.0);
    // Thư mục hồ sơ Outlook trỏ tới là junction: tự chép.
    junction(&at(&t.0, r"Documents\Lien ket"), &outside.0);
    let reg = hkcu(&[r"C:\Users\an\Documents\Lien ket\ngoai.pst"]);
    let f = scan_user(&user(), &t.0, &reg);
    assert!(f.psts.is_empty(), "{:?}", f.psts);
    assert_eq!(
        f.warnings,
        [
            Warning::Unreadable {
                what: "thư mục Outlook Files".into()
            },
            pst("ngoai.pst", PstSkip::Unreadable),
        ]
    );
    let tasks = manual_tasks(&f);
    assert!(
        tasks
            .iter()
            .any(|t| t.title.contains("ngoai.pst") && t.title.starts_with("Tự chép"))
    );
}

#[test]
fn protected_folders_are_never_copied() {
    let t = Tmp::new("protected");
    for rel in [
        r"AppData\Local\Microsoft\Credentials\a.pst",
        r"AppData\Roaming\Microsoft\Protect\b.pst",
        r"AppData\Local\Microsoft\TokenBroker\c.pst",
        r"AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\d.pst",
        r"AppData\Local\Microsoft\Outlook\cu\e.pst",
    ] {
        write(&t.0, rel, 3);
    }
    let reg = hkcu(&[
        r"C:\Users\an\AppData\Local\Microsoft\Credentials\a.pst",
        r"C:\Users\an\AppData\Roaming\Microsoft\Protect\b.pst",
        r"C:\Users\an\AppData\Local\Microsoft\TokenBroker\c.pst",
        r"C:\Users\an\AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\d.pst",
        r"C:\Users\an\AppData\Local\Microsoft\Outlook\cu\e.pst",
    ]);
    let f = scan_user(&user(), &t.0, &reg);
    assert!(f.psts.is_empty(), "{:?}", f.psts);
    assert_eq!(
        f.warnings,
        ["a.pst", "b.pst", "c.pst", "d.pst", "e.pst"].map(|n| pst(n, PstSkip::Protected))
    );
    assert_never_copied(&f);
}

#[test]
fn registry_errors_are_reported_not_swallowed() {
    let t = Tmp::new("value-errors");
    let mut reg = hkcu(&[r"C:\Users\an\Documents\x.pst"]);
    reg.values_broken = true;
    let f = scan_user(&user(), &t.0, &reg);
    assert!(f.accounts.is_empty() && f.psts.is_empty());
    assert_eq!(
        f.warnings,
        [
            Warning::Unreadable {
                what: "một phần danh sách tài khoản Outlook".into()
            },
            Warning::Unreadable {
                what: "đường dẫn một tệp .pst trong hồ sơ Outlook".into()
            },
        ]
    );
    // Đường dẫn ANSI có byte ngoài ASCII (bảng mã không biết): báo, không bỏ im lặng.
    let mut reg = hkcu(&[]);
    let svc = format!(r"{PROFILES}\Outlook\ansi");
    reg.key(&format!(r"{PROFILES}\Outlook"), &[ACCOUNTS, "ansi"]);
    reg.set(
        &svc,
        "001e6700",
        RegData::Binary(b"C:\\Users\\an\\Th\xF4ng.pst\0".to_vec()),
    );
    let f = scan_user(&user(), &t.0, &reg);
    assert_eq!(
        f.warnings,
        [Warning::Unreadable {
            what: "đường dẫn một tệp .pst trong hồ sơ Outlook".into()
        }]
    );
}

#[cfg(windows)]
#[test]
fn junction_at_profile_root_copies_nothing() {
    let t = Tmp::new("root-junction");
    let outside = Tmp::new("root-outside");
    write(&outside.0, r"Documents\Outlook Files\a.pst", 5);
    write(&outside.0, r"AppData\Roaming\Microsoft\Templates\x.oft", 5);
    write(&outside.0, r"b.pst", 5);
    let root = t.0.join("an");
    junction(&root, &outside.0);
    let reg = hkcu(&[r"C:\Users\an\b.pst"]);
    let f = scan_user(&user(), &root, &reg);
    assert!(f.psts.is_empty() && f.files.is_empty(), "{f:?}");
    assert_eq!(
        f.warnings,
        [
            Warning::Unreadable {
                what: "thư mục người dùng".into()
            },
            pst("b.pst", PstSkip::Unreadable),
        ]
    );
    // Tài khoản vẫn đọc từ registry.
    assert_eq!(f.accounts.len(), 2);
}
