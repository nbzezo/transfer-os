//! P4-9: Outlook cổ điển: tệp dữ liệu `.pst`, mẫu thư `.oft`, danh sách tự điền; tài khoản thành việc làm tay.
//!
//! ## Không bao giờ chép (điều kiện lead chính, thay chỗ ADR 0013 nói "hồ sơ qua khóa registry")
//! - Hồ sơ Outlook (`HKCU\Software\Microsoft\Office\<ver>\Outlook\Profiles`): chứa mật khẩu POP/IMAP/SMTP mã hóa DPAPI
//!   gắn máy cũ. Module chỉ **đọc** đúng các value trong [`ProfileValue`] (tên, email, máy chủ, đường dẫn `.pst`);
//!   value mật khẩu (`* Password`) không có tên trong enum nên không đọc được qua [`ProfileReader`].
//! - Credential Manager, token Office/Identity, `.ost`/`.nst` (bộ đệm hộp thư, đồng bộ lại), và cả thư mục
//!   `%LOCALAPPDATA%\Microsoft\Outlook`: module chỉ chọn từng file trong đó (`*.pst` ở gốc, tự điền trong `RoamCache`).
//!
//! ## Chép
//! - `.pst` ở vị trí mặc định ([`PST_DIRS`], không đệ quy) và `.pst` hồ sơ Outlook trỏ tới. Đường dẫn phải nằm trong
//!   thư mục hồ sơ user, không UNC, không qua reparse point (junction, liên kết, file giữ chỗ OneDrive); không đạt thì
//!   thành [`ManualTask`] "tự chép file", chỉ có tên file. Không quét khắp ổ. `.pst` có mật khẩu: chỉ chép file.
//! - Mẫu thư `*.oft`, tự điền `RoamCache\Stream_Autocomplete*.dat` và `*.nk2` ([`EXTRA_FILES`]), từng file.
//! - Chữ ký (`%APPDATA%\Microsoft\Signatures`) do quy tắc `rules/apps/microsoft-outlook.json` chép, không ở đây.
//! - Tài khoản: [`ManualTask`] thêm lại, kèm email và tên máy chủ, không có mật khẩu.
//!
//! Outlook mới (`olk.exe`) chỉ có `post` trong quy tắc của nó, module này không đọc gì.
//!
//! ## Nối vào manifest (P4-9, `tos_core::outlook`)
//! - `.pst` đọc từ **bản chụp VSS** (ADR 0002). Máy nguồn **không** dừng [`STOP_PROCESSES`]: `.pst` đang bị giữ chỉ
//!   thành một cảnh báo "nên đóng Outlook trước khi chuyển" (lead chính, 2026-12-11; bản chụp nhất quán kiểu sau mất
//!   điện). Không có bản chụp: vẫn chép, file bị giữ thành lỗi "Hãy đóng Outlook rồi chạy lại". Đóng nhẹ ở máy đích
//!   (ADR 0013 mục 4.7) theo `AppRecord::rule`, P5-1b.
//! - Người dùng chọn từng `.pst` (GUI hiện [`Pst::bytes`]).
//! - [`scan_user`] chỉ đọc, không ghi, không log. Email, máy chủ, đường dẫn không vào log: [`Account`] và
//!   [`Pst`] không in nội dung qua `Debug`.

use std::collections::BTreeSet;
use std::path::Path;

use tos_model::{LogicalPath, ManualTask, PathRoot, UserProfile};

use crate::browser::{Probe, probe, probe_dir_under};
use crate::rules::FileTarget;

/// Tiến trình giữ `.pst` (khớp `stop_processes` của quy tắc Outlook): máy đích đóng nhẹ trước khi chép (ADR 0013
/// mục 4.7); máy nguồn chỉ cảnh báo.
pub const STOP_PROCESSES: &[&str] = &["outlook.exe"];

/// Phiên bản Office có hồ sơ Outlook dưới `Software\Microsoft\Office\<ver>\Outlook\Profiles` (2013 trở lên).
pub const OFFICE_VERSIONS: &[&str] = &["16.0", "15.0"];

/// Khóa con của một hồ sơ chứa danh sách tài khoản (mỗi tài khoản một khóa con `0000000N`).
pub const ACCOUNTS_KEY: &str = "9375CFF0413111d3B88A00104B2A6676";

/// Thư mục `.pst` mặc định, tương đối với hồ sơ user; chỉ file `*.pst` ngay trong thư mục, không đệ quy.
pub const PST_DIRS: &[&str] = &[
    r"Documents\Outlook Files",
    r"AppData\Local\Microsoft\Outlook",
];

/// File chép thêm: (thư mục tương đối với hồ sơ user, tiền tố tên, đuôi). Chỉ file ngay trong thư mục, so không phân
/// biệt hoa thường.
pub const EXTRA_FILES: &[(&str, &str, &str)] = &[
    (r"AppData\Roaming\Microsoft\Templates", "", ".oft"),
    (
        r"AppData\Local\Microsoft\Outlook\RoamCache",
        "Stream_Autocomplete",
        ".dat",
    ),
    (r"AppData\Roaming\Microsoft\Outlook", "", ".nk2"),
];

/// Đuôi không bao giờ chép: bộ đệm hộp thư Exchange/Microsoft 365/IMAP.
pub use crate::never::NEVER_EXT;

/// Value duy nhất module được đọc trong hồ sơ Outlook. Không có value mật khẩu: muốn đọc thêm phải sửa enum này
/// (và test `outlook.rs` khẳng định không tên nào chứa `Password`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProfileValue {
    AccountName,
    Email,
    ImapServer,
    Pop3Server,
    SmtpServer,
    /// `PR_PST_PATH_W`: đường dẫn `.pst` (UTF-16).
    PstPathW,
    /// `PR_PST_PATH`: đường dẫn `.pst` (ANSI, hồ sơ cũ).
    PstPathA,
}

impl ProfileValue {
    pub const ALL: &[ProfileValue] = &[
        Self::AccountName,
        Self::Email,
        Self::ImapServer,
        Self::Pop3Server,
        Self::SmtpServer,
        Self::PstPathW,
        Self::PstPathA,
    ];

    /// Tên value trong registry.
    pub fn name(self) -> &'static str {
        match self {
            Self::AccountName => "Account Name",
            Self::Email => "Email",
            Self::ImapServer => "IMAP Server",
            Self::Pop3Server => "POP3 Server",
            Self::SmtpServer => "SMTP Server",
            Self::PstPathW => "001f6700",
            Self::PstPathA => "001e6700",
        }
    }
}

/// Dữ liệu một value đọc được.
#[derive(Clone, PartialEq, Eq)]
pub enum RegData {
    Str(String),
    /// Outlook lưu chuỗi dạng nhị phân: UTF-16LE (value tên, email, máy chủ, `001f…`) hoặc ANSI (`001e…`).
    Binary(Vec<u8>),
    Other,
}

impl std::fmt::Debug for RegData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Str(_) => "Str(..)",
            Self::Binary(_) => "Binary(..)",
            Self::Other => "Other",
        })
    }
}

/// HKCU của một user, chỉ đọc. Khóa viết tương đối với gốc HKCU, ví dụ `Software\Microsoft\Office\16.0\Outlook`.
pub trait ProfileReader {
    /// Tên các khóa con trực tiếp; khóa không có → rỗng.
    fn subkeys(&self, key: &str) -> std::io::Result<Vec<String>>;
    /// Đúng một value; khóa hoặc value không có → `None`. Không được liệt kê value khác của khóa.
    fn value(&self, key: &str, value: ProfileValue) -> std::io::Result<Option<RegData>>;
}

#[cfg(windows)]
impl ProfileReader for tos_win::profile::UserHive {
    fn subkeys(&self, key: &str) -> std::io::Result<Vec<String>> {
        tos_win::profile::UserHive::try_subkeys(self, key)
    }

    fn value(&self, key: &str, value: ProfileValue) -> std::io::Result<Option<RegData>> {
        use tos_win::profile::HiveValue;
        Ok(
            tos_win::profile::UserHive::value(self, key, value.name())?.map(|v| match v {
                HiveValue::Str(s) => RegData::Str(s),
                HiveValue::Binary(b) => RegData::Binary(b),
                HiveValue::Other => RegData::Other,
            }),
        )
    }
}

/// Một tài khoản email cần thêm lại trên máy mới.
#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    /// Địa chỉ email (hoặc tên tài khoản khi không có value `Email`).
    pub email: String,
    /// Máy chủ IMAP/POP3/SMTP, không trùng, theo thứ tự đọc.
    pub servers: Vec<String>,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Account(.., {} máy chủ)", self.servers.len())
    }
}

/// Một tệp `.pst` chép được.
#[derive(Clone, PartialEq, Eq)]
pub struct Pst {
    pub target: FileTarget,
    /// Tên file (không đường dẫn), để hiện cho người dùng.
    pub file_name: String,
    /// Dung lượng lúc quét, để người dùng chọn.
    pub bytes: u64,
}

impl std::fmt::Debug for Pst {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pst(.., {} byte)", self.bytes)
    }
}

/// Vì sao một `.pst` hồ sơ Outlook trỏ tới không được chép.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PstSkip {
    /// Ngoài thư mục hồ sơ user: ổ khác, ổ mạng (UNC), đường dẫn có biến hay thành phần lạ.
    Outside,
    /// Trong hồ sơ nhưng qua reparse point (junction, liên kết, file giữ chỗ OneDrive) hoặc không đọc được.
    Unreadable,
    /// Không có file.
    Missing,
    /// Trong hồ sơ nhưng dưới thư mục không bao giờ chép ([`crate::never::NEVER_DIRS`]: Credential Manager, token...).
    Protected,
}

/// Điều người dùng cần biết, thành [`ManualTask`]. Không chứa đường dẫn đầy đủ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// `.pst` không chép được: chỉ tên file.
    Pst { file_name: String, why: PstSkip },
    /// Không đọc được một phần (hồ sơ Outlook một phiên bản, một thư mục); `what` không có đường dẫn.
    Unreadable { what: String },
}

/// Dữ liệu Outlook của một user. `Debug` chỉ in số lượng, không in đường dẫn hay email.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// `.pst` chép được, người dùng chọn từng file.
    pub psts: Vec<Pst>,
    /// Mẫu thư, tự điền: chép theo cùng lựa chọn với quy tắc Outlook.
    pub files: Vec<FileTarget>,
    pub accounts: Vec<Account>,
    pub warnings: Vec<Warning>,
}

impl std::fmt::Debug for Found {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Found({} pst, {} file, {} tài khoản, {:?})",
            self.psts.len(),
            self.files.len(),
            self.accounts.len(),
            self.warnings
        )
    }
}

impl Found {
    /// Có file tự điền (`Stream_Autocomplete*.dat` hoặc `.nk2`) trong [`Found::files`].
    pub fn has_autocomplete(&self) -> bool {
        self.files.iter().any(|f| {
            let name = file_name(&f.path.rel).to_lowercase();
            name.starts_with("stream_autocomplete") || name.ends_with(".nk2")
        })
    }
}

/// Đọc dữ liệu Outlook của `user`. `root` là thư mục hồ sơ của user đó, đọc được (sống hoặc trong bản chụp);
/// `user.profile_dir` là đường dẫn thật trên máy nguồn, để so đường dẫn `.pst` trong hồ sơ Outlook; `reg` là HKCU
/// của user.
pub fn scan_user(user: &UserProfile, root: &Path, reg: &dyn ProfileReader) -> Found {
    let mut found = Found::default();
    let mut seen = BTreeSet::new();
    // Chính gốc hồ sơ phải là thư mục thật (không junction/liên kết ra ngoài): không thì không chép file nào, chỉ đọc
    // tài khoản; `.pst` hồ sơ Outlook trỏ tới thành việc tự chép.
    let root_ok = matches!(probe(root, true), Probe::Found(_));
    if !root_ok {
        found.warnings.push(Warning::Unreadable {
            what: "thư mục người dùng".into(),
        });
    }
    for dir in PST_DIRS.iter().filter(|_| root_ok) {
        for (rel, file_name, bytes) in list_files(root, dir, "", ".pst", &mut found) {
            push_pst(user, &mut found, &mut seen, rel, file_name, bytes);
        }
    }
    for (dir, prefix, ext) in EXTRA_FILES.iter().filter(|_| root_ok) {
        for (rel, name, _) in list_files(root, dir, prefix, ext, &mut found) {
            if !allowed(&rel) {
                found.warnings.push(Warning::Unreadable {
                    what: format!("{name} (thư mục không được chép)"),
                });
                continue;
            }
            if let Ok(path) = LogicalPath::new(PathRoot::Profile(user.sid.clone()), rel) {
                found.files.push(FileTarget {
                    path,
                    is_dir: false,
                    owner: Some(user.sid.clone()),
                });
            }
        }
    }
    for ver in OFFICE_VERSIONS {
        let profiles = format!(r"Software\Microsoft\Office\{ver}\Outlook\Profiles");
        let names = match reg.subkeys(&profiles) {
            Ok(n) => n,
            Err(_) => {
                found.warnings.push(Warning::Unreadable {
                    what: format!("hồ sơ Outlook (Office {ver})"),
                });
                continue;
            }
        };
        for name in names {
            let profile = format!(r"{profiles}\{name}");
            read_accounts(reg, &profile, &mut found);
            read_pst_paths(user, root, root_ok, reg, &profile, &mut found, &mut seen);
        }
    }
    // Một cảnh báo giống hệt (lỗi đọc lặp lại ở nhiều khóa) chỉ thành một việc làm tay.
    let mut unique = Vec::with_capacity(found.warnings.len());
    for w in found.warnings.drain(..) {
        if !unique.contains(&w) {
            unique.push(w);
        }
    }
    found.warnings = unique;
    found
}

/// Việc làm tay cho người dùng từ kết quả [`scan_user`] (tiếng Việt). `app` để trống: gắn `AppId` khi nối manifest.
pub fn manual_tasks(found: &Found) -> Vec<ManualTask> {
    let mut tasks = Vec::new();
    // Email và máy chủ chỉ nằm trong `detail`, không trong `title` (lead chính, #132).
    for (i, a) in found.accounts.iter().enumerate() {
        let servers = if a.servers.is_empty() {
            String::new()
        } else {
            format!(" Máy chủ trên máy cũ: {}.", a.servers.join(", "))
        };
        tasks.push(ManualTask {
            title: format!("Thêm lại tài khoản email {} trong Outlook", i + 1),
            detail: format!(
                "Mở Outlook trên máy mới, chọn Tệp → Thêm tài khoản và nhập {}.{servers} Mật khẩu không được chép: \
                 nhập lại khi Outlook hỏi.",
                a.email
            ),
            app: None,
        });
    }
    if !found.psts.is_empty() {
        tasks.push(ManualTask {
            title: "Mở lại tệp dữ liệu Outlook (.pst)".into(),
            detail: format!(
                "Các tệp {} đã được chép về đúng chỗ cũ. Mở Outlook, chọn Tệp → Mở và Xuất → Mở tệp dữ liệu Outlook \
                 rồi chọn từng tệp. Tệp có mật khẩu vẫn dùng mật khẩu cũ.",
                found
                    .psts
                    .iter()
                    .map(|p| p.file_name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            app: None,
        });
    }
    if found.has_autocomplete() {
        tasks.push(ManualTask {
            title: "Khôi phục danh sách tự điền của Outlook".into(),
            detail: "Tệp tự điền cũ đã được chép, giữ nguyên tên. Tài khoản Exchange hoặc Microsoft 365 lưu danh sách \
                     tự điền trên máy chủ, thường không cần làm gì. Tài khoản khác: thêm tài khoản, mở Outlook một \
                     lần rồi đóng; trong %LOCALAPPDATA%\\Microsoft\\Outlook\\RoamCache, chép dự phòng tệp \
                     Stream_Autocomplete mới Outlook vừa tạo, rồi đổi tên tệp cũ của đúng tài khoản đó thành tên tệp \
                     mới. Tệp .nk2 (Outlook 2010 trở về trước): đổi tên thành <tên hồ sơ Outlook mới>.nk2 trong \
                     %APPDATA%\\Microsoft\\Outlook rồi chạy outlook.exe /importnk2. Cách này không bảo đảm khôi phục \
                     được mọi trường hợp."
                .into(),
            app: None,
        });
    }
    for w in &found.warnings {
        let (title, detail) = match w {
            Warning::Pst { file_name, why } => match why {
                PstSkip::Outside | PstSkip::Unreadable => (
                    format!("Tự chép tệp dữ liệu Outlook {file_name}"),
                    format!(
                        "Tệp {file_name} nằm ngoài thư mục người dùng (ổ khác, ổ mạng) hoặc là liên kết, tệp chưa tải \
                         về từ OneDrive, nên không được chép tự động. Đóng Outlook, tự chép tệp sang máy mới rồi mở \
                         bằng Tệp → Mở và Xuất → Mở tệp dữ liệu Outlook."
                    ),
                ),
                PstSkip::Protected => (
                    format!("Tệp dữ liệu Outlook {file_name} không được chép"),
                    format!(
                        "Tệp {file_name} nằm trong thư mục hệ thống chứa dữ liệu đăng nhập nên không được chép tự \
                         động. Nếu cần, hãy chuyển tệp sang thư mục Tài liệu trên máy cũ rồi tự chép."
                    ),
                ),
                PstSkip::Missing => (
                    format!("Không tìm thấy tệp dữ liệu Outlook {file_name}"),
                    format!(
                        "Hồ sơ Outlook trên máy cũ có tệp {file_name} nhưng không tìm thấy tệp này. Nếu còn cần, \
                         hãy tìm và tự chép sang máy mới."
                    ),
                ),
            },
            Warning::Unreadable { what } => (
                "Kiểm tra lại dữ liệu Outlook".to_string(),
                format!(
                    "Không đọc được {what}: kiểm tra lại tài khoản và tệp dữ liệu Outlook trên máy mới."
                ),
            ),
        };
        tasks.push(ManualTask {
            title,
            detail,
            app: None,
        });
    }
    tasks
}

/// File `prefix*ext` ngay trong `root\dir` (không đệ quy, so không phân biệt hoa thường): (đường dẫn tương đối với
/// hồ sơ, tên file, dung lượng). Thư mục không có → rỗng; thư mục hay file qua reparse point → cảnh báo.
fn list_files(
    root: &Path,
    dir: &str,
    prefix: &str,
    ext: &str,
    found: &mut Found,
) -> Vec<(String, String, u64)> {
    let last = dir.rsplit('\\').next().unwrap_or(dir);
    let path = match probe_dir_under(root, dir) {
        Probe::Found(p) => p,
        Probe::Missing => return Vec::new(),
        Probe::Bad => {
            found.warnings.push(Warning::Unreadable {
                what: format!("thư mục {last}"),
            });
            return Vec::new();
        }
    };
    let Ok(entries) = std::fs::read_dir(&path) else {
        found.warnings.push(Warning::Unreadable {
            what: format!("thư mục {last}"),
        });
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| {
            let low = n.to_lowercase();
            low.starts_with(&prefix.to_lowercase()) && low.ends_with(ext) && low.len() > ext.len()
        })
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let file = path.join(&name);
        match probe(&file, false) {
            Probe::Found(f) => {
                let bytes = std::fs::symlink_metadata(f).map(|m| m.len()).unwrap_or(0);
                out.push((format!(r"{dir}\{name}"), name, bytes));
            }
            Probe::Missing => {}
            Probe::Bad if ext == ".pst" => found.warnings.push(Warning::Pst {
                file_name: name,
                why: PstSkip::Unreadable,
            }),
            Probe::Bad => found.warnings.push(Warning::Unreadable {
                what: format!("{name} trong {last}"),
            }),
        }
    }
    out
}

fn push_pst(
    user: &UserProfile,
    found: &mut Found,
    seen: &mut BTreeSet<String>,
    rel: String,
    file_name: String,
    bytes: u64,
) {
    if !seen.insert(rel.to_lowercase()) {
        return;
    }
    if !allowed(&rel) {
        found.warnings.push(Warning::Pst {
            file_name,
            why: PstSkip::Protected,
        });
        return;
    }
    match LogicalPath::new(PathRoot::Profile(user.sid.clone()), rel) {
        Ok(path) => found.psts.push(Pst {
            target: FileTarget {
                path,
                is_dir: false,
                owner: Some(user.sid.clone()),
            },
            file_name,
            bytes,
        }),
        Err(_) => found.warnings.push(Warning::Pst {
            file_name,
            why: PstSkip::Outside,
        }),
    }
}

/// Tài khoản trong `profile\ACCOUNTS_KEY\*`: chỉ value tên, email, máy chủ.
fn read_accounts(reg: &dyn ProfileReader, profile: &str, found: &mut Found) {
    let key = format!(r"{profile}\{ACCOUNTS_KEY}");
    let Ok(accounts) = reg.subkeys(&key) else {
        found.warnings.push(Warning::Unreadable {
            what: "danh sách tài khoản Outlook".into(),
        });
        return;
    };
    let failed = std::cell::Cell::new(false);
    for sub in accounts {
        let k = format!(r"{key}\{sub}");
        let text = |v| match reg.value(&k, v) {
            Ok(d) => d.and_then(|d| decode(&d, false)),
            Err(_) => {
                failed.set(true);
                None
            }
        };
        let Some(email) = text(ProfileValue::Email).or_else(|| text(ProfileValue::AccountName))
        else {
            continue;
        };
        let mut servers = Vec::new();
        for v in [
            ProfileValue::ImapServer,
            ProfileValue::Pop3Server,
            ProfileValue::SmtpServer,
        ] {
            if let Some(s) = text(v)
                && !servers.iter().any(|x: &String| x.eq_ignore_ascii_case(&s))
            {
                servers.push(s);
            }
        }
        if found
            .accounts
            .iter()
            .any(|a| a.email.eq_ignore_ascii_case(&email))
        {
            continue;
        }
        found.accounts.push(Account { email, servers });
    }
    if failed.get() {
        found.warnings.push(Warning::Unreadable {
            what: "một phần danh sách tài khoản Outlook".into(),
        });
    }
}

/// Đường dẫn `.pst` ở các khóa con trực tiếp của hồ sơ (mỗi dịch vụ MAPI một khóa).
fn read_pst_paths(
    user: &UserProfile,
    root: &Path,
    root_ok: bool,
    reg: &dyn ProfileReader,
    profile: &str,
    found: &mut Found,
    seen: &mut BTreeSet<String>,
) {
    let Ok(subs) = reg.subkeys(profile) else {
        found.warnings.push(Warning::Unreadable {
            what: "hồ sơ Outlook".into(),
        });
        return;
    };
    for sub in subs {
        let k = format!(r"{profile}\{sub}");
        // Có value mà đọc hay giải mã không được (lỗi registry, ANSI ngoài ASCII): báo, không bỏ im lặng.
        let mut unreadable = false;
        let mut read = |v, ansi| match reg.value(&k, v) {
            Ok(None) => None,
            Ok(Some(d)) => decode_strict(&d, ansi).unwrap_or_else(|()| {
                unreadable = true;
                None
            }),
            Err(_) => {
                unreadable = true;
                None
            }
        };
        let path =
            read(ProfileValue::PstPathW, false).or_else(|| read(ProfileValue::PstPathA, true));
        let Some(path) = path else {
            if unreadable {
                found.warnings.push(Warning::Unreadable {
                    what: "đường dẫn một tệp .pst trong hồ sơ Outlook".into(),
                });
            }
            continue;
        };
        let name = file_name(&path).to_string();
        let low = name.to_lowercase();
        if NEVER_EXT.iter().any(|e| low.ends_with(e)) || !low.ends_with(".pst") {
            continue;
        }
        let Some(rel) = pst_rel(&path, &user.profile_dir) else {
            found.warnings.push(Warning::Pst {
                file_name: name,
                why: PstSkip::Outside,
            });
            continue;
        };
        if seen.contains(&rel.to_lowercase()) {
            continue;
        }
        let (dir, leaf) = rel.rsplit_once('\\').unwrap_or(("", &rel));
        let dir_ok = if !root_ok {
            Probe::Bad
        } else if dir.is_empty() {
            probe(root, true)
        } else {
            probe_dir_under(root, dir)
        };
        let file = match dir_ok {
            // Nối tên file vào thư mục đã dò từng cấp, không `root.join(&rel)`: `rel` ngăn cách bằng `\`, ngoài
            // Windows `join` coi cả chuỗi là một tên. Trên Windows cùng một đường dẫn.
            Probe::Found(d) => probe(&d.join(leaf), false),
            other => other,
        };
        match file {
            Probe::Found(f) => {
                let bytes = std::fs::symlink_metadata(f).map(|m| m.len()).unwrap_or(0);
                push_pst(user, found, seen, rel, name, bytes);
            }
            Probe::Missing => found.warnings.push(Warning::Pst {
                file_name: name,
                why: PstSkip::Missing,
            }),
            Probe::Bad => found.warnings.push(Warning::Pst {
                file_name: name,
                why: PstSkip::Unreadable,
            }),
        }
    }
}

/// Thư mục Outlook cục bộ: cấm với quy tắc, module chỉ chọn `*.pst` ở gốc và `RoamCache\Stream_Autocomplete*.dat`.
const OUTLOOK_LOCAL: &str = r"%USERPROFILE%\AppData\Local\Microsoft\Outlook";

/// `rel` (tương đối với hồ sơ user, một file) được chép: không đuôi [`NEVER_EXT`], không chạm
/// [`crate::never::NEVER_DIRS`], trừ đúng các file trên trong [`OUTLOOK_LOCAL`].
fn allowed(rel: &str) -> bool {
    let full = format!(r"%USERPROFILE%\{rel}");
    let low = full.to_lowercase();
    if NEVER_EXT.iter().any(|e| low.ends_with(e)) {
        return false;
    }
    crate::never::hits(&full, crate::never::NEVER_DIRS)
        .iter()
        .all(|hit| {
            hit == OUTLOOK_LOCAL && {
                let rest = &low[OUTLOOK_LOCAL.len() + 1..];
                (rest.ends_with(".pst") && !rest.contains('\\'))
                    || (rest.starts_with(r"roamcache\stream_autocomplete")
                        && rest.ends_with(".dat")
                        && rest.matches('\\').count() == 1)
            }
        })
}

/// Đường dẫn tương đối với hồ sơ user nếu `path` nằm hẳn trong `profile_dir`: tuyệt đối có ổ đĩa (không UNC, không
/// `\\?\`, không biến `%…%`), so tiền tố theo thành phần không phân biệt hoa thường, phần còn lại là đường dẫn logic hợp
/// lệ (không `.`/`..`, không `:`, không dấu chấm/cách cuối, không tên thiết bị).
pub fn pst_rel(path: &str, profile_dir: &str) -> Option<String> {
    let path = path.trim();
    if path.starts_with(['\\', '/']) || path.contains('%') || path.contains('/') {
        return None;
    }
    let b = path.as_bytes();
    if !(b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return None;
    }
    let dir = profile_dir.trim_end_matches('\\');
    let head = path.get(..dir.len())?;
    if head.to_lowercase() != dir.to_lowercase() {
        return None;
    }
    let rel = path[dir.len()..]
        .strip_prefix('\\')
        .filter(|r| !r.is_empty())?;
    LogicalPath::new(PathRoot::Drive('C'), rel).ok()?;
    // Tên ngắn 8.3 (`MICROS~1`) có thể là bí danh của thư mục cấm, so tên không bắt được. Như W0: thành phần nào có
    // `~` cũng coi như có thể chạm thư mục cấm, không chép, thành việc tự chép (lead chính, #132). Vị trí mặc định đọc
    // tên thật bằng `read_dir`, không qua hàm này.
    if rel.split('\\').any(|part| part.contains('~')) {
        return None;
    }
    Some(rel.to_string())
}

/// Chuỗi của một value: `Str` nguyên văn; `Binary` UTF-16LE (hoặc ANSI khi `ansi`, chỉ nhận ASCII), cắt ở NUL đầu
/// tiên. Rỗng sau khi cắt khoảng trắng hay kiểu khác → `None`; không giải mã được → `None`.
fn decode(d: &RegData, ansi: bool) -> Option<String> {
    decode_strict(d, ansi).ok().flatten()
}

/// Như [`decode`] nhưng phân biệt rỗng (`Ok(None)`) với không giải mã được (`Err`: UTF-16 lẻ byte hay hỏng, ANSI có
/// byte ngoài ASCII không biết bảng mã).
fn decode_strict(d: &RegData, ansi: bool) -> Result<Option<String>, ()> {
    let s = match d {
        RegData::Str(s) => s.clone(),
        RegData::Binary(b) if ansi => {
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            let b = &b[..end];
            if !b.is_ascii() {
                return Err(());
            }
            String::from_utf8(b.to_vec()).map_err(|_| ())?
        }
        RegData::Binary(b) => {
            if b.len() % 2 != 0 {
                return Err(());
            }
            let units: Vec<u16> = b
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16(&units).map_err(|_| ())?
        }
        RegData::Other => return Ok(None),
    };
    let s = s.trim_end_matches('\0').trim();
    Ok((!s.is_empty()).then(|| s.to_string()))
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = r"C:\Users\an";

    #[test]
    fn pst_paths_must_stay_in_profile() {
        assert_eq!(
            pst_rel(r"C:\Users\an\Documents\Outlook Files\a.pst", DIR).as_deref(),
            Some(r"Documents\Outlook Files\a.pst")
        );
        assert_eq!(
            pst_rel(r"c:\users\AN\Documents\x.pst", DIR).as_deref(),
            Some(r"Documents\x.pst")
        );
        assert_eq!(
            pst_rel(r"C:\Users\an\a.pst", r"C:\Users\an\").as_deref(),
            Some("a.pst")
        );
        for p in [
            r"\\server\share\a.pst",
            r"\\?\C:\Users\an\a.pst",
            r"\\.\C:\Users\an\a.pst",
            r"D:\Mail\a.pst",
            r"C:\Users\anh\a.pst",
            r"C:\Users\an",
            r"C:\Users\an\",
            r"C:\Users\an\..\binh\a.pst",
            r"C:\Users\an\.\a.pst",
            r"C:\Users\an\Docs\\a.pst",
            r"C:\Users\an\a.pst:stream",
            r"C:\Users\an\a.pst.",
            r"C:\Users\an\CON\a.pst",
            r"%USERPROFILE%\a.pst",
            r"C:\Users\an\AppData\Local\MICROS~1\CREDEN~1\a.pst",
            r"C:\Users\an\Documents\LUUTRU~1.PST",
            r"C:\Users\an\Documents\Ban sao ~ 2.pst",
            r"C:\Users\an\~\a.pst",
            "C:/Users/an/a.pst",
            r"Documents\a.pst",
            "",
        ] {
            assert_eq!(pst_rel(p, DIR), None, "{p}");
        }
    }

    #[test]
    fn protected_dirs_are_refused() {
        for rel in [
            r"Documents\Outlook Files\a.pst",
            r"AppData\Local\Microsoft\Outlook\a.pst",
            r"AppData\Local\Microsoft\Outlook\RoamCache\Stream_Autocomplete_0_AB.dat",
            r"AppData\Roaming\Microsoft\Templates\x.oft",
        ] {
            assert!(allowed(rel), "{rel}");
        }
        // Tên có dấu: không panic khi so tiền tố biến hồ sơ.
        assert!(allowed("éé.pst"));
        assert!(allowed(r"Tài liệu\Thư.pst"));
        for rel in [
            r"AppData\Local\Microsoft\Credentials\a.pst",
            r"AppData\Roaming\Microsoft\Protect\a.pst",
            r"AppData\Local\Microsoft\TokenBroker\a.pst",
            r"AppData\Local\Microsoft\Outlook\cu\a.pst",
            r"AppData\Local\Microsoft\Outlook\a.ost",
            r"AppData\Local\Microsoft\Outlook\RoamCache\Stream_Calendar_0.dat",
            r"AppData\Local\Microsoft\Outlook\RoamCache\x\Stream_Autocomplete_0.dat",
            r"AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\a.pst",
            r"Documents\a.nst",
        ] {
            assert!(!allowed(rel), "{rel}");
        }
    }

    #[test]
    fn strings_are_decoded() {
        let utf16 = |s: &str| {
            let mut b: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            b.extend([0, 0]);
            RegData::Binary(b)
        };
        assert_eq!(
            decode(&utf16("an@vi.du"), false).as_deref(),
            Some("an@vi.du")
        );
        assert_eq!(
            decode(&utf16(r"C:\Thư\ả.pst"), false).as_deref(),
            Some(r"C:\Thư\ả.pst")
        );
        assert_eq!(decode(&utf16(""), false), None);
        assert_eq!(decode(&RegData::Binary(vec![1, 2, 3]), false), None);
        assert_eq!(
            decode(&RegData::Binary(b"C:\\a.pst\0junk".to_vec()), true).as_deref(),
            Some(r"C:\a.pst")
        );
        assert_eq!(decode(&RegData::Binary(vec![0xE1, 0]), true), None);
        assert_eq!(
            decode_strict(&RegData::Binary(vec![0xE1, 0]), true),
            Err(())
        );
        assert_eq!(
            decode_strict(&RegData::Binary(vec![1, 2, 3]), false),
            Err(())
        );
        assert_eq!(decode_strict(&utf16(""), false), Ok(None));
        assert_eq!(
            decode(&RegData::Str(" x ".into()), false).as_deref(),
            Some("x")
        );
        assert_eq!(decode(&RegData::Other, false), None);
    }

    #[test]
    fn no_password_value_is_ever_named() {
        for v in ProfileValue::ALL {
            assert!(!v.name().to_lowercase().contains("password"), "{v:?}");
        }
    }

    #[test]
    fn debug_hides_personal_data() {
        let a = Account {
            email: "an@vi.du".into(),
            servers: vec!["imap.vi.du".into()],
        };
        let s = format!("{a:?} {:?}", RegData::Str("an@vi.du".into()));
        assert!(!s.contains("vi.du"), "{s}");
    }
}
