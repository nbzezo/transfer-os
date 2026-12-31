//! Máy nguồn: tìm thư mục dữ liệu, quét thành manifest (đọc từ bản chụp VSS), đóng gói. Dùng chung
//! cho `tos-cli` và agent (ADR 0011 phần C). Máy nguồn chỉ được đọc: mọi file đọc từ bản chụp; chỉ
//! ghi vào nơi nhận gói (`PackageSink`) do bên gọi chọn.
//!
//! Lời nhắn cho người dùng đi qua [`Notes`] (tos-cli in ra màn hình, agent đưa vào sự kiện/nhật ký);
//! không lời nhắn nào chứa payload hay nội dung file (ADR 0008).

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use tos_model::{
    Collected, Collector, Item, ItemData, ItemId, ItemKind, LogicalPath, Manifest, ModelError,
    PathRoot, RunContext, SCHEMA_VERSION, UserProfile,
};
use tos_package::{
    BaseInput, PackageIndex, PackageKey, PackageSink, write_package, write_package_encrypted,
    write_package_incremental, write_package_incremental_encrypted,
};
use tos_win::backup::FileSource;
use tos_win::onedrive::{PendingUploads, ScanLimits};
use tos_win::profile::{self, KnownFolder};
use tos_win::settings::certificate::CertificateCollector;
use tos_win::settings::cloud::{self, CloudFolder};
use tos_win::settings::credential::CredentialCollector;
use tos_win::settings::devconfig::DevConfigCollector;
use tos_win::settings::drive::DriveCollector;
use tos_win::settings::env::EnvCollector;
use tos_win::settings::font::FontCollector;
use tos_win::settings::hosts::HostsCollector;
use tos_win::settings::personalization::PersonalizationCollector;
use tos_win::settings::power::PowerCollector;
use tos_win::settings::printer::PrinterCollector;
use tos_win::settings::proxy::ProxyCollector;
use tos_win::settings::regional::RegionalCollector;
use tos_win::settings::vpn::VpnCollector;
use tos_win::settings::wifi::WifiCollector;
use tos_win::vss::{Snapshot, SnapshotOptions, VssProgress};
use tos_win::walk::{Exclusions, walk};

pub use crate::apps_src::AppScanConfig;
use crate::apps_src::{self, AppsPrepared, BuildParts, WinAppSource};

/// Nơi nhận lời nhắn khi quét/đóng gói. `say`: thông tin; `warn`: cảnh báo (không kèm tiền tố
/// "Cảnh báo:", bên nhận tự thêm nếu cần).
pub trait Notes {
    fn say(&mut self, msg: &str);
    fn warn(&mut self, msg: &str);
    /// Một bước chụp/giải phóng bản chụp VSS bắt đầu (P4-12). Mặc định: bỏ qua.
    fn vss(&mut self, _step: VssProgress) {}
}

/// Thư mục dữ liệu chuyển ở Phase 1: (tên Known Folder, nhóm hiển thị). Thư mục đích luôn là
/// vị trí mặc định trong hồ sơ (`<hồ sơ>\<tên>`), kể cả khi máy cũ đã chuyển nó sang ổ khác.
/// AppData (cài đặt ứng dụng) thuộc Phase 2/4.
pub const DATA_FOLDERS: &[(&str, &str)] = &[
    ("Desktop", "Màn hình nền"),
    ("Documents", "Tài liệu"),
    ("Downloads", "Tải về"),
    ("Pictures", "Ảnh"),
    ("Music", "Nhạc"),
    ("Videos", "Video"),
    ("Favorites", "Mục yêu thích"),
];

/// Hồ sơ user trên máy này kèm Known Folder của họ; cảnh báo của từng hồ sơ vào `notes`.
pub fn real_profiles(
    notes: &mut dyn Notes,
) -> Result<Vec<(UserProfile, Vec<KnownFolder>)>, ModelError> {
    Ok(profile::list_profiles()
        .map_err(|e| ModelError::Other(format!("liệt kê hồ sơ user: {e}")))?
        .into_iter()
        .map(|p| {
            p.warnings.iter().for_each(|w| notes.warn(w));
            (p.user, p.folders)
        })
        .collect())
}

/// Thư mục đồng bộ đám mây của `profiles` (P2-14). Không đọc được registry của user thì chỉ dò
/// theo file cấu hình (như `list_profiles`).
pub fn real_cloud<'a>(profiles: impl IntoIterator<Item = &'a UserProfile>) -> Vec<CloudFolder> {
    profiles
        .into_iter()
        .flat_map(|u| {
            let hive = profile::UserHive::open(u).ok();
            cloud::detect_cloud_folders(u, hive.as_ref())
        })
        .collect()
}

/// File OneDrive chưa tải lên của `user` (P4-12), mỗi thư mục OneDrive một kết quả. OneDrive
/// không được chuyển (P2-14): file chưa lên đám mây sẽ không có trên máy mới. Lỗi chỉ có thông
/// điệp chung, không có đường dẫn (ADR 0008).
pub fn real_pending_uploads(user: &UserProfile) -> Vec<Result<PendingUploads, String>> {
    let hive = profile::UserHive::open(user).ok();
    tos_win::onedrive::pending_uploads_for_user(user, hive.as_ref(), &ScanLimits::default())
        .into_iter()
        .map(|(_, r)| r.map_err(|e| e.to_string()))
        .collect()
}

/// Cảnh báo một dòng cho một thư mục OneDrive còn file chưa tải lên; `None` khi không có file
/// nào (kể cả khi duyệt chưa hết: không đoán).
pub fn onedrive_warning(account: &str, p: &PendingUploads) -> Option<String> {
    if p.files == 0 {
        return None;
    }
    let at_least = if p.stopped.is_some() {
        "ít nhất "
    } else {
        ""
    };
    Some(format!(
        "OneDrive của {account} còn {at_least}{} file ({}) chưa tải lên đám mây. OneDrive không \
         được chuyển sang máy mới: mở OneDrive trên máy cũ, đợi đồng bộ xong rồi hãy chuyển, nếu \
         không các file này sẽ không có trên máy mới.",
        p.files,
        crate::fmt_bytes(p.bytes)
    ))
}

/// User và thư mục sẽ quét, chưa đọc file nào.
pub struct Sources {
    profiles: Vec<UserProfile>,
    /// (vị trí user trong `profiles`, tên thư mục, nhóm, đường dẫn thật, đường dẫn logic của
    /// chỗ thật)
    roots: Vec<(usize, &'static str, &'static str, PathBuf, LogicalPath)>,
    /// Thư mục đồng bộ đám mây của các user đã chọn (P2-14): không chép, chỉ nhắc đăng nhập lại.
    cloud: Vec<CloudFolder>,
    /// Known Folder của từng user, cùng thứ tự `profiles` (AppData cho quy tắc app, vị trí lối tắt).
    folders: Vec<Vec<KnownFolder>>,
    /// Quét app (P5-1b); `None` = không quét, `Manifest.apps` rỗng (test, chạy không có quy tắc).
    apps: Option<AppScanConfig>,
}

impl Sources {
    /// User sẽ chuyển.
    pub fn profiles(&self) -> &[UserProfile] {
        &self.profiles
    }

    /// Bật (`Some`) hay tắt (`None`, mặc định của [`find_roots`]) quét app đã cài khi [`prepare`] (P5-1b).
    pub fn with_apps(mut self, apps: Option<AppScanConfig>) -> Self {
        self.apps = apps;
        self
    }

    /// Chữ ổ chứa dữ liệu được chuyển (thư mục dữ liệu và hồ sơ, nơi có cấu hình lập trình):
    /// cũng là các ổ được chụp VSS.
    pub fn drives(&self) -> BTreeSet<char> {
        self.snapshot_paths()
            .iter()
            .filter_map(|p| drive_letter(p))
            .collect()
    }

    fn snapshot_paths(&self) -> Vec<&Path> {
        self.roots
            .iter()
            .map(|r| r.3.as_path())
            .chain(self.profiles.iter().map(|u| Path::new(&u.profile_dir)))
            .collect()
    }
}

/// `rel` nằm trong (hoặc chính là) một thư mục khớp `synced`: thử từng thư mục cha, vì mẫu chỉ
/// khớp đúng số phần của đường dẫn.
fn under(synced: &Exclusions, rel: &str) -> bool {
    let mut end = 0;
    rel.split('\\').any(|part| {
        end += part.len();
        let hit = synced.matches(&rel[..end]);
        end += 1;
        hit
    })
}

fn join_rel(base: &str, rest: &str) -> String {
    if base.is_empty() {
        rest.to_string()
    } else {
        format!(r"{base}\{rest}")
    }
}

/// Chữ ổ (hoa) của đường dẫn tuyệt đối `X:\...` hoặc `\\?\X:\...`.
pub fn drive_letter(p: &Path) -> Option<char> {
    let s = p.to_str()?;
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let mut c = s.chars();
    match (c.next(), c.next()) {
        (Some(l), Some(':')) if l.is_ascii_alphabetic() => Some(l.to_ascii_uppercase()),
        _ => None,
    }
}

/// Thư mục dữ liệu ([`DATA_FOLDERS`]) của các user đã chọn. Bỏ (và báo) thư mục ở ổ mạng, nằm
/// trong thư mục đồng bộ đám mây, hoặc trùng/lồng thư mục đã lấy.
pub fn find_roots(
    profiles: Vec<(UserProfile, Vec<KnownFolder>)>,
    cloud: Vec<CloudFolder>,
    notes: &mut dyn Notes,
) -> Sources {
    let mut roots: Vec<(usize, &'static str, &'static str, PathBuf, LogicalPath)> = Vec::new();
    for (ui, (user, folders)) in profiles.iter().enumerate() {
        for &(name, group) in DATA_FOLDERS {
            let Some(kf) = folders.iter().find(|f| f.name == name) else {
                continue;
            };
            let Some(at) = kf.logical.clone() else {
                notes.warn(&format!(
                    "{}: {name} nằm ở ổ mạng ({}), không chuyển",
                    user.account, kf.path
                ));
                continue;
            };
            // Documents đã chuyển vào OneDrive...: dữ liệu tự đồng bộ lại khi đăng nhập trên máy mới.
            if let Some(c) = cloud.iter().find(|c| c.covers(&at)) {
                notes.warn(&format!(
                    "{}: {name} nằm trong thư mục {}, không chép (tự đồng bộ khi đăng nhập trên máy mới)",
                    user.account,
                    c.provider.display_name()
                ));
                continue;
            }
            let path = PathBuf::from(&kf.path);
            if !path.is_dir() {
                continue;
            }
            // Hai thư mục chuẩn trỏ cùng chỗ (hoặc lồng nhau) thì chỉ lấy lần đầu.
            let low = kf.path.trim_end_matches('\\').to_lowercase();
            let overlap = roots.iter().any(|(_, _, _, p, _)| {
                let other = p.to_string_lossy().trim_end_matches('\\').to_lowercase();
                low == other
                    || low.starts_with(&format!("{other}\\"))
                    || other.starts_with(&format!("{low}\\"))
            });
            if overlap {
                notes.warn(&format!(
                    "{}: {name} ({}) trùng thư mục khác, bỏ qua",
                    user.account, kf.path
                ));
                continue;
            }
            roots.push((ui, name, group, path, at));
        }
    }
    let (profiles, folders) = profiles.into_iter().unzip();
    Sources {
        profiles,
        roots,
        cloud,
        folders,
        apps: None,
    }
}

/// Collector cài đặt của máy thật. Mục của user vẫn thu vào gói (áp trong phiên user trên máy
/// mới, hoặc thành việc làm tay khi áp bằng tos-cli).
pub fn setting_collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(WifiCollector),
        Box::new(EnvCollector::system()),
        Box::new(EnvCollector::users()),
        Box::new(DevConfigCollector),
        Box::new(RegionalCollector::system()),
        Box::new(RegionalCollector::users()),
        Box::new(PowerCollector),
        Box::new(HostsCollector::new()),
        Box::new(ProxyCollector::system()),
        Box::new(ProxyCollector::users()),
        Box::new(FontCollector::system()),
        Box::new(FontCollector::users()),
        Box::new(PersonalizationCollector),
        Box::new(PrinterCollector::local()),
        Box::new(PrinterCollector::connections()),
        Box::new(DriveCollector::new()),
        Box::new(VpnCollector),
        Box::new(CredentialCollector),
        Box::new(CertificateCollector),
    ]
}

/// Nhóm hiển thị của mục do collector `name` thu.
pub fn group_of(collector: &str, context: RunContext) -> String {
    let base = match collector {
        "wifi_profile" => "Wi-Fi",
        "env_var" => "Biến môi trường",
        "dev_config" => "Cấu hình lập trình",
        "regional" if context == RunContext::Admin => "Múi giờ",
        "regional" => "Vùng và ngôn ngữ",
        "power_plan" => "Gói điện năng",
        "hosts" => "File hosts",
        "proxy" => "Proxy",
        "font" => "Phông chữ",
        "personalization" => "Cá nhân hóa",
        "printer" if context == RunContext::Admin => "Máy in cài trên máy",
        "printer" => "Máy in mạng",
        "mapped_drive" => "Ổ mạng",
        "vpn" => "VPN",
        "credential" => "Thông tin đăng nhập đã lưu",
        "certificate" => "Chứng chỉ cá nhân",
        other => other,
    };
    match (collector, context) {
        ("env_var" | "proxy" | "font", RunContext::Admin) => format!("{base} (máy)"),
        ("env_var" | "proxy" | "font", RunContext::User) => format!("{base} (user)"),
        _ => base.to_string(),
    }
}

/// Mục cài đặt đã thu: (nhóm hiển thị, ngữ cảnh, mục).
pub type Gathered = Vec<(String, RunContext, Collected)>;

/// Chạy `collectors` cho các user đã chọn. Một collector lỗi (dịch vụ tắt...) thì cảnh báo và bỏ
/// loại đó, không dừng cả lần chuyển. **Không** kiểm luồng của mục user (ADR 0010 mục 4): bên gọi
/// bỏ luồng (tos-cli) hoặc kiểm bằng token user (agent) trước [`prepare`].
pub fn collect_settings(
    collectors: &[Box<dyn Collector>],
    profiles: &[UserProfile],
    notes: &mut dyn Notes,
) -> Gathered {
    let mut out: Gathered = Vec::new();
    for c in collectors {
        let group = group_of(c.name(), c.context());
        let got = match c.collect(profiles) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(collector = c.name(), error = %e, "collector failed");
                notes.warn(&format!("không đọc được {group}: {e}"));
                continue;
            }
        };
        tracing::info!(collector = c.name(), count = got.len(), "collected");
        out.extend(got.into_iter().map(|col| (group.clone(), c.context(), col)));
    }
    out
}

/// File thật trên máy này của luồng cài đặt (trước khi ánh xạ vào bản chụp).
fn stream_sources<'a>(
    gathered: &'a Gathered,
    profiles: &'a [UserProfile],
) -> impl Iterator<Item = PathBuf> + 'a {
    gathered
        .iter()
        .filter_map(|(_, _, c)| match &c.kind {
            ItemKind::Setting(s) => Some(&s.streams),
            _ => None,
        })
        .flatten()
        .filter_map(|st| source_path(profiles, &st.source))
}

/// Đường dẫn thật trên máy cũ của `p`; gốc không biết → `None`.
pub fn source_path(profiles: &[UserProfile], p: &LogicalPath) -> Option<PathBuf> {
    let base = match &p.root {
        PathRoot::Profile(sid) => profiles.iter().find(|u| &u.sid == sid)?.profile_dir.clone(),
        PathRoot::Drive(c) => format!("{}:\\", c.to_ascii_uppercase()),
        PathRoot::ProgramFiles => std::env::var("ProgramFiles").ok()?,
        PathRoot::ProgramFilesX86 => std::env::var("ProgramFiles(x86)").ok()?,
        // Known folder, không đọc biến môi trường (CP-7).
        PathRoot::ProgramData => tos_win::data_root::program_data_dir()
            .ok()?
            .to_string_lossy()
            .into_owned(),
    };
    p.resolve(&base).ok()
}

/// Manifest đã quét và nơi đọc dữ liệu từng file (trong bản chụp, nếu có).
pub struct Prepared {
    pub manifest: Manifest,
    paths: HashMap<ItemId, PathBuf>,
    /// Luồng của mục cài đặt (ADR 0010): mục → (tên luồng, file trong bản chụp).
    streams: HashMap<ItemId, Vec<(String, PathBuf)>>,
    snapshot: Option<Snapshot>,
    /// Chữ ổ đọc dữ liệu (thư mục dữ liệu, hồ sơ, file của luồng): nơi không được ghi gói.
    drives: BTreeSet<char>,
    pub total_bytes: u64,
    pub skipped: usize,
    /// File đọc lỗi khi đóng gói (đã bỏ khỏi manifest): đường dẫn trong hồ sơ.
    pub unreadable: Vec<String>,
    /// Mã mục đầu tiên do bước dựng app thêm (mục từ mã này là của app, P5-1b).
    app_items_from: u64,
}

impl Prepared {
    /// Chữ ổ chứa dữ liệu được chuyển (cũng là ổ được chụp): không ghi gói lên các ổ này.
    pub fn drives(&self) -> &BTreeSet<char> {
        &self.drives
    }

    /// Thu gói về lựa chọn của máy nguồn (ADR 0011 mục 1, `Manifest::narrowed`); bỏ nơi đọc của
    /// mục không còn trong gói và tính lại `total_bytes`. Lỗi → không đổi gì.
    pub fn narrow(&mut self, plan: &tos_model::Plan) -> Result<(), ModelError> {
        let m = self.manifest.narrowed(plan)?;
        let keep: BTreeSet<ItemId> = m.items.iter().map(|i| i.id).collect();
        self.paths.retain(|id, _| keep.contains(id));
        self.streams.retain(|id, _| keep.contains(id));
        self.manifest = m;
        self.total_bytes = data_bytes(&self.manifest);
        Ok(())
    }

    /// ADR 0010 mục 4: chuẩn hóa luồng của mục phiên user thuộc `user` trước khi đóng gói. `token`:
    /// token của tiến trình GUI chạy bằng `user` (`None` → bỏ mọi luồng của user đó). Nguồn của
    /// luồng được kiểm **trong bản chụp** (nếu có), nơi agent sẽ đọc.
    pub fn normalize_user(
        &mut self,
        user: &tos_model::Sid,
        token: Option<&tos_win::access::UserToken>,
    ) -> Vec<crate::DroppedStream> {
        let profiles = self.manifest.users.clone();
        let snapshot = self.snapshot.as_ref();
        let locate = |p: &LogicalPath| -> Option<(PathBuf, PathBuf)> {
            let real = source_path(&profiles, p)?;
            let letter = drive_letter(&real)?;
            let root = PathBuf::from(format!("{letter}:\\"));
            let rel = real
                .to_str()?
                .strip_prefix(r"\\?\")
                .unwrap_or(real.to_str()?)
                .get(3..)?
                .to_string();
            let root = match snapshot {
                Some(s) => s.map(&root).ok()?,
                None => root,
            };
            Some((root, PathBuf::from(rel)))
        };
        let dropped =
            crate::win::normalize_with_token(&mut self.manifest.items, user, token, locate);
        for d in &dropped {
            if let Some(files) = self.streams.get_mut(&d.item) {
                files.retain(|(name, _)| name != &d.stream);
                if files.is_empty() {
                    self.streams.remove(&d.item);
                }
            }
        }
        if !dropped.is_empty() {
            tracing::info!(
                streams = dropped.len(),
                "user setting streams dropped by access check"
            );
            self.total_bytes = data_bytes(&self.manifest);
        }
        dropped
    }

    /// Bỏ mục đọc lỗi khỏi gói; lần đóng gói sau gửi tiếp các file khác. Trả lời nhắn cho người
    /// dùng (không kèm tiền tố "Cảnh báo:"); `None` nếu mục không còn trong gói. `reason`: lỗi đã
    /// định dạng (không chứa nội dung file).
    pub fn drop_unreadable(&mut self, id: ItemId, reason: &str) -> Option<String> {
        let pos = self.manifest.items.iter().position(|i| i.id == id)?;
        if let ItemKind::Setting(s) = &mut self.manifest.items[pos].kind {
            // ADR 0010 mục 1: bỏ luồng, giữ mục; payload còn tên luồng → máy mới làm tay.
            s.streams.clear();
            self.streams.remove(&id);
            let what = format!("dữ liệu đi kèm của \"{}\"", s.name);
            tracing::warn!(item = id.0, error = %reason, "setting stream unreadable");
            let msg = format!("không đọc được {what} ({reason}); máy mới sẽ làm tay mục này.");
            self.unreadable.push(what);
            return Some(msg);
        }
        let item = self.manifest.items.remove(pos);
        self.paths.remove(&id);
        // P5-1b: mục thuộc cây thư mục cài của app chép nguyên khối → hạ app đó (và app tổ tiên) khỏi `CopyWhole`, bỏ cây
        // và thành phần tầng B của nó (cổng máy đích C3: số mục của cây bằng `install_tree`); mục khác của app chỉ gỡ khỏi
        // bản ghi, kèm ghi chú. Gói vẫn qua `check_apps`.
        let path = match &item.kind {
            ItemKind::File(f) => Some(f.path.clone()),
            ItemKind::Directory(d) => Some(d.path.clone()),
            _ => None,
        };
        let removed = crate::apps_src::drop_app_item(
            &mut self.manifest,
            id,
            path.as_ref(),
            self.app_items_from,
        );
        for r in &removed {
            self.paths.remove(&r.id);
            self.streams.remove(&r.id);
            self.total_bytes = self.total_bytes.saturating_sub(item_bytes(r));
        }
        if let Some(name) = crate::outlook::pst_name(&item) {
            // P4-9: tệp `.pst` thường bị Outlook giữ (không có bản chụp); câu cố định, không đường dẫn, không lỗi gốc.
            tracing::warn!(item = id.0, "outlook data file unreadable, skipped");
            self.unreadable.push(name.to_string());
            return Some(format!(
                "không đọc được tệp dữ liệu Outlook {name}. {}; bỏ qua tệp này, tiếp tục các file khác.",
                crate::outlook::LOCKED
            ));
        }
        let rel = match &item.kind {
            ItemKind::File(f) => f.path.rel.clone(),
            _ => format!("mục {}", id.0),
        };
        // ADR 0008: log chỉ có mã mục; đường dẫn (tên app, thư mục) và lỗi thô chỉ ở câu cho người dùng.
        tracing::warn!(item = id.0, "unreadable, skipped");
        let msg =
            format!("không đọc được {rel} ({reason}); bỏ qua file này, tiếp tục các file khác.");
        self.unreadable.push(rel);
        Some(msg)
    }

    /// Báo VSS xong và xóa bản chụp; cảnh báo writer (app không ổn định lúc chụp).
    pub fn finish(self, notes: &mut dyn Notes) {
        if let Some(s) = self.snapshot {
            match s.finish_with(&mut |p| notes.vss(p)) {
                Ok(w) => w.iter().for_each(|w| notes.warn(w)),
                Err(e) => notes.warn(&format!("đóng bản chụp ổ đĩa lỗi: {e}")),
            }
        }
    }
}

/// Quét `src` thành manifest gói `package_id`, kèm mục cài đặt `gathered`. `vss`: đọc từ bản chụp
/// (cần admin; file đang mở như PST vẫn đọc được).
///
/// Thứ tự: quét app (nếu [`Sources::with_apps`] bật; gồm `winget export`, **trước** khi chụp để không giữ bản chụp
/// lâu, C6) → chụp (thêm ổ của mọi thư mục cài đổi được) → thư mục dữ liệu → Outlook → cài đặt → app
/// (`tos_apps::build::build_apps`, mục của app dùng lại mã của mục đã có cùng đường dẫn). Cài đặt đi **trước** app để
/// tệp cấu hình lập trình (`.gitconfig`, `.ssh`…) mà quy tắc app cũng chép thành một mục, không trùng đường dẫn trong gói.
pub fn prepare(
    src: Sources,
    gathered: Gathered,
    vss: bool,
    package_id: String,
    notes: &mut dyn Notes,
) -> Result<Prepared, ModelError> {
    // C6: quét app (winget export tới 300 giây) trước khi chụp.
    let apps_pre = src
        .apps
        .as_ref()
        .and_then(|cfg| apps_src::pre_scan(cfg, &src.profiles, notes));
    prepare_scanned(src, gathered, vss, package_id, apps_pre, notes)
}

/// [`prepare`] sau bước quét app (`apps_pre`: kết quả của `apps_src::pre_scan`, `None` khi tắt hay quét lỗi).
fn prepare_scanned(
    src: Sources,
    gathered: Gathered,
    vss: bool,
    package_id: String,
    apps_pre: Option<AppsPrepared>,
    notes: &mut dyn Notes,
) -> Result<Prepared, ModelError> {
    // Cài đặt đã thu trước khi chụp: file của luồng (font, hình nền ở ổ khác) phải nằm trong bản chụp.
    let extra: Vec<PathBuf> = stream_sources(&gathered, &src.profiles).collect();
    // Thư mục cài đang có trên máy vào danh sách chụp; ổ của **mọi** thư mục cài vào `drives` (tập ổ cấm ghi gói).
    let app_paths: Vec<PathBuf> = apps_pre
        .as_ref()
        .map(AppsPrepared::snapshot_paths)
        .unwrap_or_default();
    let no_apps = BTreeSet::new();
    let app_drives = apps_pre.as_ref().map_or(&no_apps, |p| &p.drives);
    let drives = read_drives(src.drives(), &extra, app_drives);
    let snapshot = if vss && !src.profiles.is_empty() {
        notes.say("Đang chụp ổ đĩa (VSS) để đọc cả file đang mở...");
        let mut at = src.snapshot_paths();
        at.extend(extra.iter().map(PathBuf::as_path));
        at.extend(app_paths.iter().map(PathBuf::as_path));
        // WMI dự phòng tắt (`wmi_fallback: None`): chờ người dùng quyết (P4-12).
        let s = Snapshot::create_with(&at, &SnapshotOptions::default(), &mut |p| notes.vss(p))
            .map_err(|e| ModelError::Other(format!("chụp ổ đĩa (VSS): {e}")))?;
        s.warnings().iter().for_each(|w| notes.warn(w));
        Some(s)
    } else {
        None
    };
    let Sources {
        profiles,
        roots,
        cloud: clouds,
        folders,
        apps: _,
    } = src;
    for t in cloud::manual_tasks(&clouds) {
        notes.say(&format!(
            "Việc làm tay trên máy mới: {}. {}",
            t.title, t.detail
        ));
    }
    // R-P2-3: mẫu theo gốc của chỗ thật (hồ sơ hoặc ổ), so với đường dẫn thật của từng mục.
    let in_cloud = cloud::exclusion_patterns(&clouds);

    let excludes = Exclusions::default();
    let mut scan = Scanned::default();
    let mut skipped = 0;
    for (ui, name, group, real, at) in &roots {
        let synced = Exclusions::new(in_cloud.patterns_for(&at.root));
        let user = &profiles[*ui];
        let dir = match &snapshot {
            Some(s) => s.map(real)?,
            None => real.clone(),
        };
        let logical = LogicalPath::new(PathRoot::Profile(user.sid.clone()), *name)?;
        let w = match walk(&dir, &logical, &excludes) {
            Ok(w) => w,
            Err(e) => {
                notes.warn(&format!("{}: không duyệt được {name}: {e}", user.account));
                continue;
            }
        };
        scan.total_bytes += w.total_bytes;
        skipped += w.skipped.len();
        for s in &w.skipped {
            tracing::info!(path = %s.path.display(), reason = %s.reason, "skipped");
        }
        for kind in w.items {
            let rel = match &kind {
                ItemKind::File(f) => f.path.rel.as_str(),
                ItemKind::Directory(d) => d.path.rel.as_str(),
                _ => "",
            };
            let rest = rel[name.len().min(rel.len())..].trim_start_matches('\\');
            if !rest.is_empty() && under(&synced, &join_rel(&at.rel, rest)) {
                if let ItemKind::File(f) = &kind {
                    scan.total_bytes -= f.size.min(scan.total_bytes);
                }
                skipped += 1;
                continue;
            }
            let id = ItemId(scan.items.len() as u64);
            if let ItemKind::File(f) = &kind {
                let rest = f.path.rel[name.len()..].trim_start_matches('\\');
                scan.paths.insert(id, dir.join(rest));
            }
            scan.items.push(Item {
                id,
                group: (*group).to_string(),
                context: RunContext::Admin,
                owner: Some(user.sid.clone()),
                kind,
            });
        }
    }
    // P4-9: dữ liệu Outlook quét trên bản chụp (một lời gọi riêng); P5-1b đưa các mã mục này vào
    // `AppRecord::components` của app Outlook.
    let outlook_items = add_outlook(&profiles, snapshot.as_ref(), &mut scan, notes);
    add_settings(gathered, &profiles, snapshot.as_ref(), &mut scan, notes)?;
    let (apps, first_app_item) = match &apps_pre {
        Some(pre) => add_apps(
            pre,
            &AppsEnv {
                profiles: &profiles,
                folders: &folders,
                clouds: &clouds,
                snapshot: snapshot.as_ref(),
            },
            &outlook_items,
            &mut scan,
            notes,
        ),
        None => (vec![], scan.items.len() as u64),
    };
    let mut manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        base: None,
        presync: false,
        package_id,
        created_unix: unix_now(),
        source: tos_win::system::machine_info()?,
        users: profiles,
        items: scan.items,
        apps,
    };
    // Lưới an toàn: danh sách app không qua kiểm của gói (lỗi nội bộ) thì bỏ cả danh sách và mục của app (luôn ở cuối),
    // để lần chạy vẫn đóng gói được dữ liệu và cài đặt.
    if !manifest.apps.is_empty() && manifest.check_apps().is_err() {
        tracing::warn!(apps = manifest.apps.len(), "app records invalid, dropped");
        notes.warn(apps_src::WARN_APPS_INVALID);
        let dropped = manifest.items.split_off(first_app_item as usize);
        for item in &dropped {
            scan.paths.remove(&item.id);
            scan.total_bytes = scan.total_bytes.saturating_sub(item_bytes(item));
        }
        manifest.apps.clear();
    }
    Ok(Prepared {
        manifest,
        paths: scan.paths,
        streams: scan.streams,
        snapshot,
        drives,
        total_bytes: scan.total_bytes,
        skipped,
        unreadable: vec![],
        app_items_from: first_app_item,
    })
}

/// Ổ máy nguồn được đọc (`Prepared::drives`, cũng là tập ổ **cấm ghi gói**): ổ của thư mục dữ liệu, của file luồng cài
/// đặt (`extra`) và ổ của mọi `InstallLocation` app (`apps`, P5-1b: `AppsPrepared::drives`, kể cả thư mục không chép
/// được). Bên ghi gói kiểm ổ đích với tập này **sau** `prepare` (agent: `check_export_dir` dùng bản quét), nên thư mục
/// cài ở ổ khác (Program Files trên D:) cũng bị chặn.
fn read_drives(
    mut base: BTreeSet<char>,
    extra: &[PathBuf],
    apps: &BTreeSet<char>,
) -> BTreeSet<char> {
    base.extend(extra.iter().filter_map(|p| drive_letter(p)));
    base.extend(apps);
    base
}

/// [`crate::outlook::add_items`] trên máy thật: đọc trong bản chụp nếu có; HKCU của user qua `UserHive` (không bao giờ
/// HKCU của tiến trình này); tiến trình giữ `.pst` qua Restart Manager.
fn add_outlook(
    profiles: &[UserProfile],
    snapshot: Option<&Snapshot>,
    scan: &mut Scanned,
    notes: &mut dyn Notes,
) -> Vec<ItemId> {
    let read_path = |p: &Path| match snapshot {
        Some(s) => s.map(p).ok(),
        None => Some(p.to_path_buf()),
    };
    let reader = |u: &UserProfile| -> Option<Box<dyn tos_apps::outlook::ProfileReader>> {
        match tos_win::profile::UserHive::open_with(u, snapshot) {
            Ok(h) => Some(Box::new(h)),
            // Hồ sơ chưa từng đăng nhập (không có NTUSER.DAT): không có hồ sơ Outlook, không cần cảnh báo.
            Err(_) if !Path::new(&u.profile_dir).join("NTUSER.DAT").exists() => {
                Some(Box::new(crate::outlook::NoProfiles))
            }
            Err(_) => None,
        }
    };
    let holders = |p: &[PathBuf]| tos_win::locks::locked_by(p).ok();
    let env = crate::outlook::Env {
        read_path: &read_path,
        reader: &reader,
        holders: &holders,
        snapshot: snapshot.is_some(),
    };
    crate::outlook::add_items(profiles, &env, scan, notes)
}

/// Phần máy nguồn mà bước dựng app cần.
struct AppsEnv<'a> {
    profiles: &'a [UserProfile],
    folders: &'a [Vec<KnownFolder>],
    clouds: &'a [CloudFolder],
    snapshot: Option<&'a Snapshot>,
}

/// P5-1b: dựng `Manifest.apps` và mục của app (`apps_src::build_into`) trên bản chụp nếu có, rồi thêm ghi chú "tạo lại
/// bằng tay" cho app chép nguyên khối. Trả bản ghi app và mã mục app đầu tiên (mục từ mã đó là của app).
fn add_apps(
    pre: &AppsPrepared,
    env: &AppsEnv,
    outlook_items: &[ItemId],
    scan: &mut Scanned,
    notes: &mut dyn Notes,
) -> (Vec<tos_model::AppRecord>, u64) {
    let snapshot = env.snapshot;
    let read = |p: &Path| match snapshot {
        Some(s) => s.map(p).ok(),
        None => Some(p.to_path_buf()),
    };
    let listing = apps_src::listing(env.profiles, env.folders, &read, snapshot);
    let known = apps_src::known_folders(env.profiles, env.folders);
    let scopes = pre
        .scan
        .apps
        .iter()
        .filter_map(|a| {
            let dir = pre.roots.logical(a.install_location.as_deref()?)?;
            Some((dir, a.scope.clone()))
        })
        .collect();
    let src = WinAppSource::new(
        env.profiles,
        env.folders,
        env.clouds,
        &pre.roots,
        &pre.dirs,
        &read,
    )
    .with_user_classes(scopes, snapshot);
    let read_file = |p: &LogicalPath| pre.roots.real(p).and_then(|r| read(&r));
    let parts = BuildParts {
        scan: &pre.scan,
        rules: &pre.rules,
        winget_map: &pre.winget_map,
        users: env.profiles,
        known: &known,
        listing: &listing,
        outlook_items,
    };
    let (mut records, first) = apps_src::build_into(&parts, &src, &read_file, scan, notes);
    apps_src::class_gaps(&mut records, &src);
    apps_src::add_recreate_notes(&mut records, &src);
    (records, first)
}

/// Tổng byte dữ liệu gốc của `m`: file (luồng chính + ADS) và luồng của mục cài đặt.
pub fn data_bytes(m: &Manifest) -> u64 {
    m.items.iter().map(item_bytes).fold(0, u64::saturating_add)
}

/// Byte dữ liệu gốc của một mục (0 với mục không có dữ liệu).
pub fn item_bytes(item: &Item) -> u64 {
    match &item.kind {
        ItemKind::File(f) => f
            .alt_streams
            .iter()
            .map(|s| s.size)
            .fold(f.size, u64::saturating_add),
        ItemKind::Setting(s) => s
            .streams
            .iter()
            .map(|st| st.size)
            .fold(0, u64::saturating_add),
        _ => 0,
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Mục và nơi đọc dữ liệu của chúng, dựng dần khi quét.
#[derive(Default)]
pub(crate) struct Scanned {
    pub(crate) items: Vec<Item>,
    pub(crate) paths: HashMap<ItemId, PathBuf>,
    pub(crate) streams: HashMap<ItemId, Vec<(String, PathBuf)>>,
    pub(crate) total_bytes: u64,
}

/// Đưa mục cài đặt vào manifest: file (cấu hình lập trình) và luồng (font, hình nền, VPN) đọc từ
/// bản chụp. Luồng không tìm được chỗ đọc thì bỏ khỏi `streams` (payload còn tên luồng → máy mới
/// làm tay, ADR 0010 mục 1).
fn add_settings(
    gathered: Gathered,
    profiles: &[UserProfile],
    snapshot: Option<&Snapshot>,
    out: &mut Scanned,
    notes: &mut dyn Notes,
) -> Result<(), ModelError> {
    let in_snapshot = |real: PathBuf| match snapshot {
        Some(s) => s.map(&real).ok(),
        None => Some(real),
    };
    for (group, context, col) in gathered {
        let id = ItemId(out.items.len() as u64);
        let mut kind = col.kind;
        match &mut kind {
            ItemKind::File(f) => {
                // File trong hồ sơ (cấu hình lập trình): đọc từ bản chụp như thư mục dữ liệu.
                let PathRoot::Profile(sid) = &f.path.root else {
                    continue;
                };
                let Some(user) = profiles.iter().find(|u| &u.sid == sid) else {
                    continue;
                };
                let real = f.path.resolve(&user.profile_dir)?;
                let real = match snapshot {
                    Some(s) => s.map(&real)?,
                    None => real,
                };
                out.paths.insert(id, real);
            }
            ItemKind::Setting(s) if !s.streams.is_empty() => {
                let before = s.streams.len();
                let mut files = Vec::new();
                s.streams.retain(|st| {
                    match source_path(profiles, &st.source).and_then(in_snapshot) {
                        Some(real) => {
                            files.push((st.name.clone(), real));
                            true
                        }
                        None => false,
                    }
                });
                if s.streams.len() < before {
                    notes.warn(&format!(
                        "{group}: không đọc được dữ liệu đi kèm của \"{}\"; máy mới sẽ làm tay.",
                        s.name
                    ));
                }
                let bytes = s.streams.iter().map(|st| st.size).sum::<u64>();
                out.total_bytes = out.total_bytes.saturating_add(bytes);
                if !files.is_empty() {
                    out.streams.insert(id, files);
                }
            }
            _ => {}
        }
        out.items.push(Item {
            id,
            group,
            context,
            owner: col.owner,
            kind,
        });
    }
    Ok(())
}

/// Đóng gói thất bại: do một file đọc lỗi (bỏ file đó bằng [`Prepared::drop_unreadable`] rồi làm
/// lại được) hay do nơi ghi/mạng.
#[derive(Debug)]
pub enum PackError {
    Unreadable(ItemId, ModelError),
    Other(ModelError),
}

/// Đóng gói `prep` vào `sink`. `on_open(item, n, total)`: trước khi mở dữ liệu của `item`, mục
/// thứ `n` trong `total` mục có dữ liệu. `key` có → gói mã hóa (ADR 0015; `key` suy cho đúng mã gói của
/// `prep`, `sink` phải cài `prune`).
///
/// `base` có → **gói tăng dần** trên gói nền đó (ADR 0016 mục 4): `prep.manifest.base` phải bằng
/// `base.base_ref()` (bên gọi đặt trước) và không `presync`; file không đổi so với gói nền không được mở, index mượn
/// đoạn của gói nền. `base` và `key` phải cùng mã hóa hoặc cùng không (gói nền mở bằng `BaseInput::open_encrypted`
/// thì gói này cũng phải có `key`). `None` → gói đầy đủ, `prep.manifest.base` phải là `None`. Sai một điều kiện →
/// `PackError::Other` trước khi đọc file nào.
pub fn pack(
    prep: &Prepared,
    sink: &mut (impl PackageSink + Send),
    key: Option<&PackageKey>,
    base: Option<&BaseInput>,
    on_open: &mut dyn FnMut(&Item, usize, usize),
) -> Result<PackageIndex, PackError> {
    let total = prep.paths.len() + prep.streams.len();
    let mut n = 0usize;
    let bad = Cell::new(None);
    let open = |item: &Item| -> Result<Watched<'_>, ModelError> {
        n += 1;
        on_open(item, n, total);
        let (src, sizes) = match (&item.kind, prep.paths.get(&item.id)) {
            (ItemKind::File(f), Some(path)) => (
                Src::File(FileSource::new(path)),
                std::iter::once((None, f.size))
                    .chain(f.alt_streams.iter().map(|s| (Some(s.name.clone()), s.size)))
                    .collect(),
            ),
            (ItemKind::Setting(s), _) if prep.streams.contains_key(&item.id) => (
                Src::Streams(
                    prep.streams[&item.id]
                        .iter()
                        .map(|(n, p)| (n.clone(), FileSource::new(p)))
                        .collect(),
                ),
                s.streams
                    .iter()
                    .map(|st| (Some(st.name.clone()), st.size))
                    .collect(),
            ),
            _ => {
                bad.set(Some(item.id));
                return Err(ModelError::Other(format!(
                    "mục {} không có dữ liệu",
                    item.id.0
                )));
            }
        };
        Ok(Watched {
            src,
            item: item.id,
            sizes,
            bad: &bad,
        })
    };
    let m = &prep.manifest;
    let written = match (key, base) {
        (Some(key), Some(base)) => write_package_incremental_encrypted(m, open, sink, base, key),
        (None, Some(base)) => write_package_incremental(m, open, sink, base),
        (Some(key), None) => write_package_encrypted(m, open, sink, key),
        (None, None) => write_package(m, open, sink),
    };
    written.map_err(|e| match bad.get() {
        Some(id) => PackError::Unreadable(id, e),
        None => PackError::Other(e),
    })
}

/// Nơi đọc dữ liệu của một mục: file (luồng chính + ADS) hoặc các file luồng của mục cài đặt.
enum Src {
    File(FileSource),
    Streams(Vec<(String, FileSource)>),
}

impl ItemData for Src {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        match (self, name) {
            (Src::File(f), _) => f.stream(name),
            (Src::Streams(list), Some(n)) => match list.iter_mut().find(|(s, _)| s == n) {
                Some((_, f)) => f.stream(None),
                None => Err(ModelError::Other(format!("không có luồng {n}"))),
            },
            (Src::Streams(_), None) => {
                Err(ModelError::Other("mục cài đặt không có luồng chính".into()))
            }
        }
    }
}

/// Dữ liệu một mục, ghi lại vào `bad` nếu chính mục này lỗi: mở/đọc lỗi hoặc dài khác lúc quét.
struct Watched<'a> {
    src: Src,
    item: ItemId,
    sizes: Vec<(Option<String>, u64)>,
    bad: &'a Cell<Option<ItemId>>,
}

impl ItemData for Watched<'_> {
    fn stream(&mut self, name: Option<&str>) -> Result<Box<dyn Read + '_>, ModelError> {
        let left = self
            .sizes
            .iter()
            .find(|(n, _)| n.as_deref() == name)
            .map_or(0, |s| s.1);
        let (item, bad) = (self.item, self.bad);
        match self.src.stream(name) {
            Ok(r) => Ok(Box::new(WatchedRead { r, left, item, bad })),
            Err(e) => {
                bad.set(Some(item));
                Err(e)
            }
        }
    }
}

struct WatchedRead<'a> {
    r: Box<dyn Read + 'a>,
    left: u64,
    item: ItemId,
    bad: &'a Cell<Option<ItemId>>,
}

impl Read for WatchedRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let r = self.r.read(buf);
        match &r {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => self.bad.set(Some(self.item)),
            Ok(0) if self.left > 0 && !buf.is_empty() => self.bad.set(Some(self.item)),
            Ok(n) if *n as u64 > self.left => self.bad.set(Some(self.item)),
            Ok(n) => self.left -= *n as u64,
        }
        r
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn onedrive_warning_counts_only() {
        let none = PendingUploads::default();
        assert_eq!(onedrive_warning("MAY\\an", &none), None);
        let p = PendingUploads {
            files: 3,
            bytes: 3 * 1024 * 1024,
            scanned: 10,
            stopped: None,
            unreadable_dirs: 0,
        };
        let w = onedrive_warning("MAY\\an", &p).unwrap();
        assert!(w.contains("OneDrive của MAY\\an còn 3 file (3"), "{w}");
        assert!(!w.contains("ít nhất"), "{w}");
        let cut = PendingUploads {
            stopped: Some(tos_win::onedrive::ScanStop::TimeLimit),
            ..p
        };
        assert!(
            onedrive_warning("an", &cut)
                .unwrap()
                .contains("ít nhất 3 file")
        );
    }

    /// Chụp VSS thật báo từng bước tạo rồi giải phóng (P4-12). Cần admin.
    #[test]
    #[ignore = "gom vào lượt VM"]
    fn vss_steps_reported() {
        #[derive(Default)]
        struct Steps(Vec<VssProgress>);
        impl Notes for Steps {
            fn say(&mut self, _: &str) {}
            fn warn(&mut self, _: &str) {}
            fn vss(&mut self, p: VssProgress) {
                self.0.push(p);
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let user = UserProfile {
            sid: tos_model::Sid("S-1-5-21-1-2-3-1001".into()),
            account: "MAY\\an".into(),
            profile_dir: tmp.path().to_string_lossy().into_owned(),
            is_domain: false,
        };
        let mut notes = Steps::default();
        let src = find_roots(vec![(user, vec![])], vec![], &mut notes);
        let prep = prepare(src, vec![], true, "goi-vss".into(), &mut notes).unwrap();
        crate::apps_src::assert_install_trees(&prep.manifest);
        let created = notes.0.len();
        assert!(created >= 3, "{:?}", notes.0);
        assert_eq!(notes.0[0].index, 1);
        prep.finish(&mut notes);
        assert!(notes.0.len() > created, "có bước giải phóng");
    }
    use std::fs;

    use tos_model::Sid;

    use super::*;

    #[derive(Default)]
    struct Collect {
        said: Vec<String>,
        warned: Vec<String>,
    }

    impl Notes for Collect {
        fn say(&mut self, msg: &str) {
            self.said.push(msg.into());
        }
        fn warn(&mut self, msg: &str) {
            self.warned.push(msg.into());
        }
    }

    /// Nơi nhận gói trong bộ nhớ.
    #[derive(Default)]
    struct Mem(HashMap<String, Vec<u8>>);

    impl PackageSink for Mem {
        fn put(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
            self.0.insert(name.into(), data.to_vec());
            Ok(())
        }
        fn has(&mut self, _: &str, _: &str) -> io::Result<bool> {
            Ok(false)
        }
        fn finish(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn user(dir: &Path) -> UserProfile {
        UserProfile {
            sid: Sid("S-1-5-21-1-2-3-1001".into()),
            account: r"MAY\an".into(),
            profile_dir: dir.to_string_lossy().into_owned(),
            is_domain: false,
        }
    }

    /// Nhóm hiển thị tách máy/user cho loại có cả hai; bảng collector máy thật có đủ các loại.
    #[test]
    fn groups_and_real_collectors() {
        assert_eq!(
            group_of("env_var", RunContext::User),
            "Biến môi trường (user)"
        );
        assert_eq!(group_of("font", RunContext::Admin), "Phông chữ (máy)");
        assert_eq!(group_of("regional", RunContext::Admin), "Múi giờ");
        assert_eq!(group_of("wifi_profile", RunContext::Admin), "Wi-Fi");
        assert_eq!(group_of("la", RunContext::User), "la");
        let names: BTreeSet<_> = setting_collectors().iter().map(|c| c.name()).collect();
        for n in [
            "wifi_profile",
            "env_var",
            "dev_config",
            "personalization",
            "vpn",
        ] {
            assert!(names.contains(n), "{n}");
        }
    }

    /// Luồng của mục user (hình nền trong hồ sơ): không có token → bỏ luồng, bỏ nơi đọc, tính lại
    /// byte; `narrow` chỉ giữ mục đã chọn (cộng thư mục cha) và tính lại byte; lựa chọn sai → lỗi,
    /// không đổi gì.
    #[test]
    fn narrow_and_normalize_user_streams() {
        let tmp = tempfile::tempdir().unwrap();
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("a.txt"), b"1234").unwrap();
        fs::write(docs.join("b.txt"), b"123456").unwrap();
        fs::write(tmp.path().join("nen.jpg"), b"hinh").unwrap();
        let u = user(tmp.path());
        let folders = profile::known_folders(None, &u);
        let mut notes = Collect::default();
        let src = find_roots(vec![(u.clone(), folders)], vec![], &mut notes);
        let wallpaper = Collected {
            owner: Some(u.sid.clone()),
            kind: ItemKind::Setting(tos_model::SettingItem {
                kind: tos_model::SettingKind::Personalization,
                name: "Hình nền".into(),
                payload: serde_json::json!({}),
                streams: vec![tos_model::SettingStream {
                    name: "wallpaper".into(),
                    size: 4,
                    source: LogicalPath::new(PathRoot::Profile(u.sid.clone()), "nen.jpg").unwrap(),
                }],
            }),
        };
        let gathered = vec![("Cá nhân hóa".to_string(), RunContext::User, wallpaper)];
        let mut prep = prepare(src, gathered, false, "goi-2".into(), &mut notes).unwrap();
        crate::apps_src::assert_install_trees(&prep.manifest);
        assert_eq!(prep.total_bytes, 14);
        assert_eq!(data_bytes(&prep.manifest), 14);
        assert!(prep.drives().contains(&drive_letter(tmp.path()).unwrap()));

        let dropped = prep.normalize_user(&u.sid, None);
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].stream, "wallpaper");
        assert_eq!(prep.total_bytes, 10);
        let mut opened = Vec::new();
        pack(&prep, &mut Mem::default(), None, None, &mut |i, _, _| {
            opened.push(i.id)
        })
        .unwrap();
        assert_eq!(opened.len(), 2, "chỉ còn hai file");

        let file = |name: &str| {
            prep.manifest
                .items
                .iter()
                .find(|i| matches!(&i.kind, ItemKind::File(f) if f.path.rel.ends_with(name)))
                .unwrap()
                .id
        };
        let a = file("a.txt");
        let mut plan = tos_model::Plan {
            package_id: "goi-2".into(),
            selected: vec![a],
            user_map: vec![],
            apps: vec![],
            on_conflict: tos_model::ConflictPolicy::default(),
        };
        let wrong = tos_model::Plan {
            package_id: "khac".into(),
            ..plan.clone()
        };
        assert!(prep.narrow(&wrong).is_err());
        assert_eq!(prep.total_bytes, 10, "lỗi không đổi gì");
        prep.narrow(&plan).unwrap();
        assert_eq!(prep.total_bytes, 4);
        assert!(prep.manifest.items.iter().any(|i| i.id == a));
        assert!(
            prep.manifest
                .items
                .iter()
                .all(|i| !matches!(&i.kind, ItemKind::File(f) if f.path.rel.ends_with("b.txt")))
        );
        let mut opened = Vec::new();
        pack(&prep, &mut Mem::default(), None, None, &mut |i, _, _| {
            opened.push(i.id)
        })
        .unwrap();
        assert_eq!(opened, [a]);
        plan.selected.push(ItemId(999));
        assert!(prep.narrow(&plan).is_err());
    }

    #[test]
    fn under_and_drive_letter() {
        let synced = Exclusions::new(vec![r"OneDrive".to_string()]);
        assert!(under(&synced, r"OneDrive\a\b.txt"));
        assert!(under(&synced, "OneDrive"));
        assert!(!under(&synced, r"Documents\OneDrive.txt"));
        assert_eq!(join_rel("", "a"), "a");
        assert_eq!(join_rel("Docs", "a"), r"Docs\a");
        assert_eq!(drive_letter(Path::new(r"\\?\d:\x")), Some('D'));
        assert_eq!(drive_letter(Path::new(r"\\srv\share")), None);
    }

    /// Quét thư mục dữ liệu thật (không VSS), đóng gói vào bộ nhớ; file biến mất sau khi quét →
    /// `Unreadable` đúng mục, bỏ mục rồi đóng gói lại được; thư mục trùng bị bỏ kèm cảnh báo.
    #[test]
    fn scan_pack_and_drop_unreadable() {
        let tmp = tempfile::tempdir().unwrap();
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(docs.join("sub")).unwrap();
        fs::write(docs.join("a.txt"), b"xin chao").unwrap();
        fs::write(docs.join("sub").join("b.txt"), b"tam biet!").unwrap();
        let u = user(tmp.path());
        let mut folders = profile::known_folders(None, &u);
        // Pictures trỏ trùng Documents: chỉ lấy lần đầu.
        if let Some(p) = folders.iter_mut().find(|f| f.name == "Pictures") {
            p.path = docs.to_string_lossy().into_owned();
        }
        let mut notes = Collect::default();
        let src = find_roots(vec![(u.clone(), folders)], vec![], &mut notes);
        assert_eq!(src.profiles(), std::slice::from_ref(&u));
        assert!(
            notes
                .warned
                .iter()
                .any(|w| w.contains("trùng thư mục khác")),
            "{:?}",
            notes.warned
        );
        let mut prep = prepare(src, vec![], false, "goi-1".into(), &mut notes).unwrap();
        crate::apps_src::assert_install_trees(&prep.manifest);
        assert_eq!(prep.total_bytes, 17);
        let files = prep
            .manifest
            .items
            .iter()
            .filter(|i| matches!(i.kind, ItemKind::File(_)))
            .count();
        assert_eq!(files, 2);

        let mut opened = Vec::new();
        pack(&prep, &mut Mem::default(), None, None, &mut |_, n, t| {
            opened.push((n, t))
        })
        .unwrap();
        assert_eq!(opened, [(1, 2), (2, 2)]);

        fs::remove_file(docs.join("a.txt")).unwrap();
        let Err(PackError::Unreadable(id, _)) =
            pack(&prep, &mut Mem::default(), None, None, &mut |_, _, _| {})
        else {
            panic!("phải báo mục đọc lỗi")
        };
        let msg = prep.drop_unreadable(id, "mất file").unwrap();
        assert!(
            msg.contains(r"Documents\a.txt") && msg.contains("mất file"),
            "{msg}"
        );
        assert_eq!(prep.unreadable, [r"Documents\a.txt"]);
        assert!(prep.drop_unreadable(id, "x").is_none(), "đã bỏ");
        pack(&prep, &mut Mem::default(), None, None, &mut |_, _, _| {}).unwrap();
        prep.finish(&mut notes);
    }

    /// Soát #241 lần 4: log nhánh bỏ mục đọc lỗi chỉ có mã mục, không đường dẫn hay lỗi thô (ADR 0008); câu cho người
    /// dùng giữ nguyên. Subscriber theo luồng, dựng lại bộ nhớ interest của callsite trước khi gọi.
    #[test]
    fn unreadable_log_has_item_id_only() {
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(docs.join("AcmeBiMat")).unwrap();
        fs::write(docs.join(r"AcmeBiMat\so-luong.txt"), b"abc").unwrap();
        let u = user(tmp.path());
        let folders = profile::known_folders(None, &u);
        let mut notes = Collect::default();
        let src = find_roots(vec![(u.clone(), folders)], vec![], &mut notes);
        let mut prep = prepare(src, vec![], false, "goi-log".into(), &mut notes).unwrap();
        let id = prep
            .manifest
            .items
            .iter()
            .find(|i| matches!(i.kind, ItemKind::File(_)))
            .unwrap()
            .id;
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .without_time()
            .finish();
        let reason = r"C:\Users\an\Documents\AcmeBiMat\so-luong.txt: Access is denied";
        let msg = tracing::subscriber::with_default(sub, || {
            tracing::callsite::rebuild_interest_cache();
            prep.drop_unreadable(id, reason).unwrap()
        });
        let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("unreadable, skipped"), "{log}");
        assert!(log.contains(&format!("item={}", id.0)), "{log}");
        assert!(
            !log.contains("AcmeBiMat") && !log.contains("Access"),
            "{log}"
        );
        assert!(
            msg.contains(r"AcmeBiMat\so-luong.txt") && msg.contains("Access is denied"),
            "{msg}"
        );
    }

    /// Soát #241 lần 2 và 3: ổ của **mọi** `InstallLocation` trong bản quét app vào tập ổ cấm ghi gói, đi qua
    /// `prepare` (không gọi thẳng `read_drives`), kể cả thư mục không đổi được sang `LogicalPath` hay không tồn tại
    /// (không chép, không chụp). UNC và chuỗi không phân tích được không thêm ổ.
    #[test]
    fn app_drive_is_forbidden_for_package() {
        use crate::apps_src::tests::scanned;
        use tos_apps::scan::{ScanResult, Scope};
        let tmp = tempfile::tempdir().unwrap();
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("a.txt"), b"abc").unwrap();
        let u = user(tmp.path());
        let folders = profile::known_folders(None, &u);
        let base = drive_letter(tmp.path()).unwrap();
        // Bảng biến giả (không `set_var`, không `unsafe`): `APPROOT` trỏ sang D.
        let env = |n: &str| (n == "APPROOT").then(|| r"D:\Apps".to_string());
        let run = |locs: &[&str]| {
            let mut notes = Collect::default();
            let src = find_roots(vec![(u.clone(), folders.clone())], vec![], &mut notes);
            let scan = ScanResult {
                apps: locs
                    .iter()
                    .enumerate()
                    .map(|(i, l)| scanned(&format!("App{i}"), l, Scope::Machine))
                    .collect(),
                ..ScanResult::default()
            };
            let pre = crate::apps_src::prepared_from(
                scan,
                Default::default(),
                Default::default(),
                std::slice::from_ref(&u),
                &env,
            );
            let prep =
                prepare_scanned(src, vec![], false, "goi-o".into(), Some(pre), &mut notes).unwrap();
            crate::apps_src::assert_install_trees(&prep.manifest);
            prep.drives().clone()
        };
        let want = BTreeSet::from([base, 'D']);
        // Không tồn tại, ngoài mọi gốc đã biết: bị lọc khỏi danh sách chép/chụp, ổ vẫn bị cấm.
        assert_eq!(run(&[r"D:\Apps\Acme-khong-co-that"]), want);
        // Tiền tố thiết bị, chữ thường: guard W0 không nhận, ổ vẫn bị cấm.
        assert_eq!(run(&[r"\\?\d:\Program Files\Acme"]), want);
        // Soát lần 4: `%VAR%` ở đầu kèm `..` (guard W0 không nhận): giải biến rồi lấy ổ.
        assert_eq!(run(&[r"%APPROOT%\Acme\..\Beta"]), want);
        // UNC, chuỗi không phân tích được: không có ổ cục bộ nào được đọc.
        let other = [
            r"\\server\share\Acme",
            r"\\?\UNC\server\share\Acme",
            r"%KHONG_CO_BIEN_NAY%\Acme",
            r"Acme",
        ];
        assert_eq!(run(&other), BTreeSet::from([base]));
    }

    /// P5-1b: bật quét app mà không có bộ quy tắc → không quét (không chạy winget, không đọc khóa Uninstall), `apps`
    /// rỗng, đúng một cảnh báo cố định, các mục khác như khi tắt quét app.
    #[test]
    fn prepare_apps_without_rules_warns_only() {
        let tmp = tempfile::tempdir().unwrap();
        let docs = tmp.path().join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("a.txt"), b"abc").unwrap();
        let u = user(tmp.path());
        let folders = profile::known_folders(None, &u);
        let run = |apps: Option<AppScanConfig>| {
            let mut notes = Collect::default();
            let src = find_roots(vec![(u.clone(), folders.clone())], vec![], &mut notes);
            let prep = prepare(
                src.with_apps(apps),
                vec![],
                false,
                "goi-app".into(),
                &mut notes,
            )
            .unwrap();
            crate::apps_src::assert_install_trees(&prep.manifest);
            (prep, notes)
        };
        let (off, off_notes) = run(None);
        let missing = tmp.path().join("khong-co-rules");
        let (on, on_notes) = run(Some(AppScanConfig::in_rules_dir(&missing, None)));
        assert!(on.manifest.apps.is_empty());
        assert_eq!(on.manifest.items, off.manifest.items);
        assert_eq!(on.total_bytes, off.total_bytes);
        let extra: Vec<&String> = on_notes
            .warned
            .iter()
            .filter(|w| !off_notes.warned.contains(w))
            .collect();
        assert_eq!(extra, [apps_src::WARN_NO_RULES]);
        assert!(!on_notes.said.iter().any(|s| s == apps_src::SAY_SCANNING));
        for n in on_notes.warned.iter().chain(&on_notes.said) {
            assert!(!n.contains(&*missing.to_string_lossy()), "{n}");
        }
    }

    /// P5-1b trên máy thật: app giả (khóa Uninstall HKLM + thư mục trong Program Files, không quy tắc, không winget) được
    /// quét trước khi chụp, chép nguyên khối từ bản chụp (đường đọc không phải đường thật), manifest qua `check_apps`
    /// và đóng gói được. Ghi HKLM và Program Files của máy chạy test (dọn khi xong).
    #[test]
    #[ignore = "chỉ chạy trên VM: cần admin (VSS), ghi HKLM Uninstall và Program Files"]
    fn vm_prepare_builds_copy_whole_app() {
        use std::process::Command;
        struct Cleanup(String, PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = Command::new("reg").args(["delete", &self.0, "/f"]).status();
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let tag = format!("{:08x}", std::process::id());
        let name = format!("TosVmTestApp{tag}");
        let pf_dir = PathBuf::from(std::env::var("ProgramFiles").unwrap()).join(&name);
        let key = format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}");
        let _cleanup = Cleanup(key.clone(), pf_dir.clone());
        fs::create_dir_all(pf_dir.join("lib")).unwrap();
        fs::write(pf_dir.join("tosvm.exe"), b"MZ").unwrap();
        fs::write(pf_dir.join(r"lib\a.dll"), b"dll").unwrap();
        for (v, d) in [
            ("DisplayName", name.as_str()),
            ("DisplayVersion", "1.0"),
            ("InstallLocation", &*pf_dir.to_string_lossy()),
        ] {
            let ok = Command::new("reg")
                .args(["add", &key, "/v", v, "/t", "REG_SZ", "/d", d, "/f"])
                .status()
                .unwrap()
                .success();
            assert!(ok, "reg add {v}");
        }
        let rules = tempfile::tempdir().unwrap();
        fs::create_dir_all(rules.path().join("apps")).unwrap();
        fs::write(rules.path().join("excluded.json"), b"[]").unwrap();
        fs::write(rules.path().join("winget-map.json"), b"{}").unwrap();
        let me = profile::current_user_sid().unwrap();
        let mut notes = Collect::default();
        let mut profiles = real_profiles(&mut notes).unwrap();
        profiles.retain(|(u, _)| u.sid.0 == me);
        assert_eq!(profiles.len(), 1, "hồ sơ của user chạy test");
        let src = find_roots(profiles, vec![], &mut notes)
            .with_apps(Some(AppScanConfig::in_rules_dir(rules.path(), None)));
        let prep = prepare(src, vec![], true, "goi-app-vm".into(), &mut notes).unwrap();
        crate::apps_src::assert_install_trees(&prep.manifest);
        prep.manifest.check_apps().unwrap();
        assert!(
            prep.drives().contains(&drive_letter(&pf_dir).unwrap()),
            "ổ của thư mục cài app phải nằm trong tập cấm ghi gói"
        );
        let app = prep
            .manifest
            .apps
            .iter()
            .find(|a| a.name == name)
            .unwrap_or_else(|| panic!("{:?}", notes.warned));
        assert_eq!(
            app.strategy,
            tos_model::AppStrategy::CopyWhole,
            "{:?}",
            app.reasons
        );
        let dir = LogicalPath::new(PathRoot::ProgramFiles, name.as_str()).unwrap();
        assert_eq!(app.install_dir.as_ref(), Some(&dir));
        assert_eq!(
            app.main_exe,
            Some(LogicalPath::new(PathRoot::ProgramFiles, format!(r"{name}\tosvm.exe")).unwrap())
        );
        assert_eq!((app.install_tree.files, app.install_tree.dirs), (2, 2));
        let files: Vec<&Item> = prep
            .manifest
            .items
            .iter()
            .filter(|i| app.components.contains(&i.id) && matches!(i.kind, ItemKind::File(_)))
            .collect();
        assert_eq!(files.len(), 2);
        for f in &files {
            assert!(
                !prep.paths[&f.id].starts_with(&pf_dir),
                "đọc trong bản chụp"
            );
        }
        pack(&prep, &mut Mem::default(), None, None, &mut |_, _, _| {}).unwrap();
        prep.finish(&mut notes);
        for n in notes.warned.iter().chain(&notes.said) {
            assert!(!n.contains(&name), "lời nhắn không có tên app: {n}");
        }
    }

    /// Mục `.pst` (nhóm Outlook) có tên `name` trong `prep`.
    fn outlook_pst<'a>(prep: &'a Prepared, name: &str) -> Vec<&'a Item> {
        prep.manifest
            .items
            .iter()
            .filter(|i| crate::outlook::pst_name(i) == Some(name))
            .collect()
    }

    /// P4-9, không bản chụp (lead chính câu 2: giữ `.pst`): `.pst` trong Tài liệu bị giữ độc quyền vẫn là một mục
    /// nhóm Outlook kèm cảnh báo không chụp và đang mở; đóng gói báo đọc lỗi đúng mục; bỏ mục bằng câu cố định "đóng
    /// Outlook rồi chạy lại", không đường dẫn, không lỗi gốc; các file khác vẫn đóng gói được.
    #[test]
    fn outlook_pst_held_without_snapshot() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Documents").join("Outlook Files");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("thu.pst"), b"pst").unwrap();
        fs::write(tmp.path().join("Documents").join("a.txt"), b"x").unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.join("thu.pst"))
            .unwrap();
        let u = user(tmp.path());
        let folders = profile::known_folders(None, &u);
        let mut notes = Collect::default();
        let src = find_roots(vec![(u, folders)], vec![], &mut notes);
        let mut prep = prepare(src, vec![], false, "goi-ol".into(), &mut notes).unwrap();
        crate::apps_src::assert_install_trees(&prep.manifest);
        let pst = outlook_pst(&prep, "thu.pst");
        assert_eq!(pst.len(), 1, "một file một mục");
        let pst_id = pst[0].id;
        for w in [crate::outlook::NO_SNAPSHOT, crate::outlook::RUNNING] {
            assert!(notes.warned.iter().any(|n| n == w), "{:?}", notes.warned);
        }
        let Err(PackError::Unreadable(id, e)) =
            pack(&prep, &mut Mem::default(), None, None, &mut |_, _, _| {})
        else {
            panic!("tệp bị giữ phải báo đọc lỗi")
        };
        assert_eq!(id, pst_id);
        let reason = e.to_string();
        let msg = prep.drop_unreadable(id, &reason).unwrap();
        assert!(
            msg.contains("thu.pst") && msg.contains(crate::outlook::LOCKED),
            "{msg}"
        );
        assert!(!msg.contains(&*tmp.path().to_string_lossy()) && !msg.contains(&reason));
        assert_eq!(prep.unreadable, ["thu.pst"]);
        pack(&prep, &mut Mem::default(), None, None, &mut |_, _, _| {}).unwrap();
        drop(held);
        prep.finish(&mut notes);
        for n in notes.warned.iter().chain(&notes.said) {
            assert!(!n.contains(&*tmp.path().to_string_lossy()), "{n}");
        }
    }

    /// P4-9 với VSS thật: `.pst` LocalAppData bị giữ độc quyền vẫn chép được từ bản chụp (cảnh báo đang mở, không
    /// cảnh báo không chụp); thay thư mục Outlook bằng junction **sau khi chụp** không đổi dữ liệu đọc.
    #[test]
    #[ignore = "cần quyền Administrator (VSS)"]
    fn win_fs_outlook_pst_from_snapshot() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let profile_dir = tmp.path().join("hoso");
        let local = profile_dir.join(r"AppData\Local\Microsoft\Outlook");
        fs::create_dir_all(&local).unwrap();
        fs::write(local.join("a.pst"), b"noi-dung-pst").unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(local.join("a.pst"))
            .unwrap();
        let u = user(&profile_dir);
        let mut notes = Collect::default();
        let src = find_roots(vec![(u, vec![])], vec![], &mut notes);
        let prep = prepare(src, vec![], true, "goi-ol-vss".into(), &mut notes).unwrap();
        crate::apps_src::assert_install_trees(&prep.manifest);
        let pst = outlook_pst(&prep, "a.pst");
        assert_eq!(pst.len(), 1, "{:?}", notes.warned);
        let id = pst[0].id;
        assert!(notes.warned.iter().any(|n| n == crate::outlook::RUNNING));
        assert!(
            !notes
                .warned
                .iter()
                .any(|n| n == crate::outlook::NO_SNAPSHOT)
        );
        assert!(
            !prep.paths[&id].starts_with(tmp.path()),
            "đọc trong bản chụp"
        );
        drop(held);
        // Sau khi chụp: thư mục Outlook thành junction trỏ ra ngoài.
        let outside = tmp.path().join("ngoai");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("a.pst"), b"khac").unwrap();
        fs::rename(&local, tmp.path().join("cu")).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&local)
            .arg(&outside)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J");
        assert_eq!(fs::read(&prep.paths[&id]).unwrap(), b"noi-dung-pst");
        pack(&prep, &mut Mem::default(), None, None, &mut |_, _, _| {}).unwrap();
        prep.finish(&mut notes);
    }
}
