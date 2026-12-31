//! P5-1a: phần tầng B (chép nguyên khối) của `AppRecord` cho **một** app, logic thuần (ADR 0014 mục 7, 8, 9, 10).
//!
//! Đầu vào là dữ liệu đã quét ([`ScannedApp`]), thư mục cài đã đổi sang `LogicalPath`, cây `File`/`Directory` lõi đã thu
//! dưới thư mục cài, và một [`TierBSource`] cho mọi thứ phải hỏi máy (collector tầng B, driver, header PE, phép so
//! đường dẫn của guard W0). Module này không gọi `tos-win`, không đọc đĩa hay registry, không chạy lệnh: phần nối
//! Windows (impl [`TierBSource`] bằng collector `tos-win`, gọi [`assemble`] trong luồng nguồn) làm ở tầng khác.
//!
//! Quy tắc:
//!
//! - Mọi phép "nằm dưới thư mục cài" (gắn thành phần, `main_exe`, `install_tree`) đi qua
//!   [`TierBSource::resolve_under`]/[`TierBSource::is_under`], không so tiền tố chuỗi.
//! - Thư mục cài không nằm dưới gốc `ProgramFiles`/`ProgramFilesX86`/`Profile(SID)`, hoặc là chính gốc đó →
//!   `AppBlock::InstallDirUnmapped` ([`install_dir_unmapped`]).
//! - Driver có `ImagePath` trong thư mục cài, hay file `.sys` trong thư mục cài (kể cả thư mục con) → `AppBlock::Driver`;
//!   [`TierBSource::drivers_in`] lỗi → coi như có driver.
//! - [`TierBSource::components_in`] lỗi → không gắn thành phần, `AppBlock::ComponentsUnreadable` (chặn `CopyWhole`,
//!   không chặn `Reinstall`), kèm ghi chú.
//! - Một thành phần chỉ gắn vào app có thư mục cài **sâu nhất** trong các thư mục nó trỏ vào; trỏ vào hai thư mục
//!   không lồng nhau → không gắn vào app nào.
//! - `main_exe` theo ba bước của ADR 0014 mục 9: `DisplayIcon` ([`parse_display_icon`]), rồi exe duy nhất ở thẳng gốc
//!   thư mục cài sau khi loại tên trong [`MAIN_EXE_EXCLUDED`], rồi `None`.
//!
//! ADR 0008: `notes` không mang payload hay đường dẫn của thành phần; `Debug` của [`TierBParts`] đi qua `Debug` của
//! `SettingItem` (payload in thành `<ẩn>`).

use tos_model::{
    AppBlock, Arch, Collected, InstallTree, ItemKind, LogicalPath, PathRoot, SettingItem, Sid,
};

use crate::scan::ScannedApp;

/// Một thành phần tầng B collector tìm thấy, kèm thư mục cài (trong danh sách đã hỏi) mà nó trỏ vào.
#[derive(Clone, Debug, PartialEq)]
pub struct FoundComponent {
    pub item: Collected,
    pub install_dir: LogicalPath,
}

/// Kết quả dò driver trong một thư mục cài.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverScan {
    /// Tên dịch vụ driver kernel/file system có `ImagePath` trong thư mục cài.
    pub drivers: Vec<String>,
    /// Có file `.sys` trong thư mục cài (đệ quy).
    pub has_sys_file: bool,
}

/// Những gì [`assemble`] cần hỏi máy nguồn. Bản thật nối collector `tos-win`; test dùng bản giả.
pub trait TierBSource {
    /// Thành phần `Setting` 4 loại (Service, ScheduledTask, Shortcut, ClassRegistration) trỏ vào một trong
    /// `install_dirs`. Một thành phần trỏ vào nhiều thư mục trong danh sách → một [`FoundComponent`] cho **mỗi**
    /// thư mục đó (để [`assemble`] chọn thư mục sâu nhất).
    fn components_in(&self, install_dirs: &[LogicalPath]) -> Result<Vec<FoundComponent>, String>;
    /// Driver kernel có `ImagePath` trong thư mục cài, và có file `.sys` trong thư mục cài hay không.
    fn drivers_in(&self, install_dir: &LogicalPath) -> Result<DriverScan, String>;
    /// Kiến trúc PE (đọc header); `None` = không phải PE / không đọc được.
    fn pe_arch(&self, file: &LogicalPath) -> Option<Arch>;
    /// Đổi đường dẫn thật (sau [`parse_display_icon`]) sang `LogicalPath` nếu ở dạng thường và nằm dưới `install_dir`
    /// (so theo thành phần, không phân biệt hoa thường; chặn `~`, ký tự điều khiển… theo guard W0). Không đạt → `None`.
    fn resolve_under(&self, raw: &str, install_dir: &LogicalPath) -> Option<LogicalPath>;
    /// `path` nằm dưới hoặc bằng `dir` (cùng gốc, so theo thành phần, không phân biệt hoa thường).
    fn is_under(&self, path: &LogicalPath, dir: &LogicalPath) -> bool;
}

/// Phần tầng B của `AppRecord`.
#[derive(Clone, Debug, PartialEq)]
pub struct TierBParts {
    /// Chỉ của app này, bỏ trùng theo (`SettingKind`, `name`).
    pub components: Vec<Collected>,
    pub main_exe: Option<LogicalPath>,
    pub arch: Option<Arch>,
    pub install_tree: InstallTree,
    /// Đã sắp, bỏ trùng.
    pub blocks: Vec<AppBlock>,
    /// Câu tiếng Việt cho người dùng (đi vào `AppRecord::notes`).
    pub notes: Vec<String>,
}

/// Tên exe ở gốc thư mục cài chứa một trong các chuỗi này (không phân biệt hoa thường) thì không phải exe chính
/// (ADR 0014 mục 9, bước 2).
pub const MAIN_EXE_EXCLUDED: &[&str] = &[
    "unins", "setup", "install", "update", "updater", "crash", "helper", "report",
];

/// Đuôi exe chính (so không phân biệt hoa thường).
pub const MAIN_EXE_EXT: &str = ".exe";

/// Tiền tố đường dẫn không nhận trong `DisplayIcon`: UNC, `\\?\`, `\\.\` (cùng bắt đầu bằng `\\`) và `\??\`.
pub const DISPLAY_ICON_REJECTED_PREFIXES: &[&str] = &[r"\\", r"\??\"];

pub const NOTE_NO_INSTALL_DIR: &str =
    "Không xác định được thư mục cài trên máy cũ: không chép nguyên khối được.";
pub const NOTE_COMPONENTS_UNREADABLE: &str = "Không đọc được dịch vụ, tác vụ định kỳ, lối tắt hay đăng ký COM của ứng dụng: không chép nguyên khối được.";
pub const NOTE_DRIVERS_UNREADABLE: &str =
    "Không kiểm tra được driver trong thư mục cài: coi như ứng dụng có driver.";
pub const NOTE_SHARED_COMPONENT: &str =
    "Có thành phần dùng chung với ứng dụng khác: không mang sang thành phần đó.";
pub const NOTE_NO_MAIN_EXE: &str =
    "Không xác định được tệp chạy chính: sẽ không chạy thử ứng dụng trên máy mới.";
pub const NOTE_MAIN_EXE_NOT_PE: &str =
    "Không đọc được kiến trúc của tệp chạy chính: giữ kiến trúc theo bản cài.";

/// `install_dir` không chép nguyên khối được vì không nằm **dưới** gốc `ProgramFiles`, `ProgramFilesX86` hay
/// `Profile(SID)` (ADR 0014 mục 7). Chính thư mục gốc (`rel` rỗng) cũng tính là không ánh xạ: chép nguyên khối nó là
/// chép cả gốc (ADR 0014 mục 2.2a, 10).
pub fn install_dir_unmapped(install_dir: &LogicalPath) -> bool {
    let mapped_root = matches!(
        install_dir.root,
        PathRoot::ProgramFiles | PathRoot::ProgramFilesX86 | PathRoot::Profile(_)
    );
    !mapped_root || install_dir.rel.is_empty()
}

/// Phân tích `DisplayIcon` thành đường dẫn exe thô (chưa đổi sang `LogicalPath`), ADR 0014 mục 9 bước 1:
/// bỏ khoảng trắng hai đầu; bỏ hậu tố `,<số>` (có thể âm); bỏ cặp ngoặc kép bao ngoài; không nhận chuỗi còn `"`,
/// ký tự điều khiển, `%` (biến môi trường chưa giải), tiền tố trong [`DISPLAY_ICON_REJECTED_PREFIXES`], hay không ở
/// dạng `X:\…`; chỉ nhận đuôi `.exe` (không phân biệt hoa thường). Không đạt → `None`.
pub fn parse_display_icon(raw: &str) -> Option<&str> {
    let mut s = strip_icon_index(raw.trim()).trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        s = inner.trim();
    }
    let bad_char = |c: char| c.is_control() || c == '"' || c == '%';
    if s.is_empty() || s.chars().any(bad_char) {
        return None;
    }
    if DISPLAY_ICON_REJECTED_PREFIXES
        .iter()
        .any(|p| s.starts_with(p))
    {
        return None;
    }
    let b = s.as_bytes();
    let drive_form = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    if !drive_form || !has_exe_ext(s) {
        return None;
    }
    Some(s)
}

/// Bỏ hậu tố `,<số>` (chỉ số biểu tượng, có thể âm) nếu có.
fn strip_icon_index(s: &str) -> &str {
    let Some((head, tail)) = s.rsplit_once(',') else {
        return s;
    };
    let digits = tail.trim();
    let digits = digits.strip_prefix('-').unwrap_or(digits);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        head
    } else {
        s
    }
}

fn has_exe_ext(name: &str) -> bool {
    name.len() > MAIN_EXE_EXT.len()
        && name
            .get(name.len() - MAIN_EXE_EXT.len()..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(MAIN_EXE_EXT))
}

/// Tên file (thành phần cuối) của `rel`.
fn file_name(rel: &str) -> &str {
    rel.rsplit('\\').next().unwrap_or(rel)
}

/// Số thành phần của `rel` (rỗng = 0).
fn depth(p: &LogicalPath) -> usize {
    if p.rel.is_empty() {
        0
    } else {
        p.rel.split('\\').count()
    }
}

/// Định danh đầy đủ của một thành phần tầng B (ADR 0014 mục 3–6), dùng chung cho mọi phép bỏ trùng và xác định thành
/// phần dùng chung (ở đây và trong `build`): loại, chủ, `name` **nguyên văn**, và phần định danh trong payload mà applier
/// dùng: `location` của shortcut (`name` chỉ là đường dẫn trong vị trí), `scope`/`view` của class (`name` chỉ là tên
/// gốc). Hai mục khác nhau ở một trong các trường đó là hai thành phần. `RunContext` không cần: nó suy từ loại và chủ.
pub fn component_identity(s: &SettingItem, owner: Option<&Sid>) -> String {
    let field = |k: &str| {
        s.payload
            .get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let sep = '\u{1f}';
    format!(
        "{:?}{sep}{}{sep}{}{sep}{}{sep}{}{sep}{}",
        s.kind,
        owner.map_or("", |o| o.0.as_str()),
        s.name,
        field("location"),
        field("scope"),
        field("view"),
    )
}

/// Exe ở gốc thư mục cài có tên bị loại (bước 2).
pub fn main_exe_excluded(name: &str) -> bool {
    let lower = name.to_lowercase();
    MAIN_EXE_EXCLUDED.iter().any(|x| lower.contains(x))
}

fn same_path(src: &dyn TierBSource, a: &LogicalPath, b: &LogicalPath) -> bool {
    src.is_under(a, b) && src.is_under(b, a)
}

fn tree_paths(tree: &[ItemKind]) -> impl Iterator<Item = (&LogicalPath, bool)> {
    tree.iter().filter_map(|k| match k {
        ItemKind::File(f) => Some((&f.path, true)),
        ItemKind::Directory(d) => Some((&d.path, false)),
        _ => None,
    })
}

/// Tính phần tầng B của `AppRecord` cho một app chép nguyên khối.
///
/// - `install_dir`: thư mục cài của app đã đổi sang `LogicalPath`; `None` = không có/không đổi được.
/// - `all_install_dirs`: thư mục cài của **mọi** app đang xét tầng B trong lần quét (có hay không có `install_dir`
///   đều được), để một thành phần trỏ vào thư mục lồng nhau chỉ gắn vào app sâu nhất.
/// - `tree`: mục `File`/`Directory` lõi đã thu dưới thư mục cài (mục khác và mục ngoài thư mục cài bị bỏ qua).
pub fn assemble(
    app: &ScannedApp,
    install_dir: Option<&LogicalPath>,
    all_install_dirs: &[LogicalPath],
    tree: &[ItemKind],
    src: &dyn TierBSource,
) -> TierBParts {
    let mut parts = TierBParts {
        components: Vec::new(),
        main_exe: None,
        arch: app.arch,
        install_tree: InstallTree::default(),
        blocks: Vec::new(),
        notes: Vec::new(),
    };
    let Some(dir) = install_dir else {
        parts.notes.push(NOTE_NO_INSTALL_DIR.into());
        return parts;
    };

    if install_dir_unmapped(dir) {
        parts.blocks.push(AppBlock::InstallDirUnmapped);
    }

    // Cây dưới thư mục cài: số mục cho cổng ADR 0014 mục 8, `.sys` cho chặn driver.
    let mut has_sys_in_tree = false;
    for (path, is_file) in tree_paths(tree) {
        if !src.is_under(path, dir) {
            continue;
        }
        if is_file {
            parts.install_tree.files = parts.install_tree.files.saturating_add(1);
            let name = file_name(&path.rel);
            if name.len() > 4
                && name
                    .get(name.len() - 4..)
                    .is_some_and(|e| e.eq_ignore_ascii_case(".sys"))
            {
                has_sys_in_tree = true;
            }
        } else {
            parts.install_tree.dirs = parts.install_tree.dirs.saturating_add(1);
        }
    }

    match src.drivers_in(dir) {
        Ok(d) => {
            if !d.drivers.is_empty() || d.has_sys_file || has_sys_in_tree {
                parts.blocks.push(AppBlock::Driver);
            }
        }
        Err(_) => {
            parts.blocks.push(AppBlock::Driver);
            parts.notes.push(NOTE_DRIVERS_UNREADABLE.into());
        }
    }

    attach_components(&mut parts, dir, all_install_dirs, src);

    parts.main_exe =
        main_exe_from_icon(app, dir, tree, src).or_else(|| main_exe_at_root(dir, tree, src));
    match &parts.main_exe {
        Some(exe) => match src.pe_arch(exe) {
            Some(a) => parts.arch = Some(a),
            None => parts.notes.push(NOTE_MAIN_EXE_NOT_PE.into()),
        },
        None => parts.notes.push(NOTE_NO_MAIN_EXE.into()),
    }

    parts.blocks.sort();
    parts.blocks.dedup();
    parts
}

/// Gắn thành phần của app có thư mục cài `dir`.
fn attach_components(
    parts: &mut TierBParts,
    dir: &LogicalPath,
    all_install_dirs: &[LogicalPath],
    src: &dyn TierBSource,
) {
    let mut asked: Vec<LogicalPath> = vec![dir.clone()];
    for d in all_install_dirs {
        if !asked.iter().any(|a| same_path(src, a, d)) {
            asked.push(d.clone());
        }
    }
    let found = match src.components_in(&asked) {
        Ok(f) => f,
        Err(_) => {
            parts.notes.push(NOTE_COMPONENTS_UNREADABLE.into());
            // Chặn chép nguyên khối, vẫn cho cài lại (ADR 0014 mục 7).
            parts.blocks.push(AppBlock::ComponentsUnreadable);
            return;
        }
    };

    let key = |c: &Collected| match &c.kind {
        ItemKind::Setting(s) if s.kind.is_tier_b() => Some(component_identity(s, c.owner.as_ref())),
        _ => None,
    };
    let mut shared = false;
    for f in &found {
        // Chỉ thành phần trỏ vào thư mục cài của app này; thư mục lạ (không có trong danh sách đã hỏi) cũng bỏ.
        if !same_path(src, &f.install_dir, dir) {
            continue;
        }
        let Some(k) = key(&f.item) else { continue };
        if parts.components.iter().any(|c| key(c).as_ref() == Some(&k)) {
            continue;
        }
        // Các thư mục cài khác mà cùng thành phần này trỏ vào. App này giữ thành phần khi mọi thư mục đó là tổ tiên
        // thật sự của `dir` (`dir` sâu nhất); còn thư mục sâu hơn hoặc không lồng nhau → không phải của app này.
        let others = found.iter().filter(|o| {
            key(&o.item).as_ref() == Some(&k)
                && asked.iter().any(|a| same_path(src, a, &o.install_dir))
                && !same_path(src, &o.install_dir, dir)
        });
        let mut deepest = true;
        let mut nested = true;
        for o in others {
            if src.is_under(&o.install_dir, dir) {
                deepest = false;
            } else if !src.is_under(dir, &o.install_dir) {
                nested = false;
            }
        }
        if !nested {
            shared = true;
        }
        if deepest && nested {
            parts.components.push(f.item.clone());
        }
    }
    if shared {
        parts.notes.push(NOTE_SHARED_COMPONENT.into());
    }
}

/// Bước 1: `DisplayIcon` trỏ vào một exe có trong cây dưới thư mục cài.
fn main_exe_from_icon(
    app: &ScannedApp,
    dir: &LogicalPath,
    tree: &[ItemKind],
    src: &dyn TierBSource,
) -> Option<LogicalPath> {
    let raw = parse_display_icon(app.display_icon.as_deref()?)?;
    let exe = src.resolve_under(raw, dir)?;
    if !src.is_under(&exe, dir) || !has_exe_ext(&exe.rel) {
        return None;
    }
    tree_paths(tree)
        .find(|(p, is_file)| *is_file && same_path(src, p, &exe))
        .map(|(p, _)| p.clone())
}

/// Bước 2: đúng một exe ở thẳng gốc thư mục cài, sau khi loại tên trong [`MAIN_EXE_EXCLUDED`].
fn main_exe_at_root(
    dir: &LogicalPath,
    tree: &[ItemKind],
    src: &dyn TierBSource,
) -> Option<LogicalPath> {
    let child_depth = depth(dir) + 1;
    let mut found = tree_paths(tree).filter(|(p, is_file)| {
        let name = file_name(&p.rel);
        *is_file
            && depth(p) == child_depth
            && src.is_under(p, dir)
            && has_exe_ext(name)
            && !main_exe_excluded(name)
    });
    let first = found.next()?;
    if found.next().is_some() {
        return None;
    }
    Some(first.0.clone())
}
