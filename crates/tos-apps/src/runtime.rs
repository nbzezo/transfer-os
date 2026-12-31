//! Dò runtime mà app tầng B cần (P5-4, ADR 0014 mục 9): VC++ redist, .NET (Core/5+), WebView2 → mã winget theo bảng
//! `rules/runtimes.json` nhúng lúc biên dịch. Java và .NET Framework 3.5 chỉ thành ghi chú (không có mã winget dùng
//! được). Máy đích chỉ cài mã qua [`is_trusted`].
//!
//! Chỉ đọc. Thư mục cài có thể nằm trong bản chụp VSS nên mọi file là dữ liệu không tin cậy: không panic, lỗi một file
//! thì bỏ file đó. Bảng PE tự đọc (không dùng crate), chỉ đọc header, bảng section và tên DLL trong bảng import, vài KiB
//! mỗi file.
//!
//! Tín hiệu theo `kind` của mục trong bảng:
//!
//! - `vcredist`: một PE (`.exe`, `.dll`) import (thường hoặc delay-load) một DLL trong `imports`, cùng kiến trúc với
//!   `arch`, mà thư mục chứa PE đó không có DLL ấy (cũng không có trong thư mục con `app_local_dirs`, kiểu
//!   `Microsoft.VC90.CRT` của VC++ 2005/2008). Kiến trúc theo `Machine` của PE: AMD64 → x64, I386 → x86, ARM64 → arm64.
//!   ARM64EC mang `Machine` = AMD64 trong header nên được coi là x64 (cần redist x64); máy dùng ARM64 thì gói
//!   `Microsoft.VCRedist.2015+.x64` cài được nhờ giả lập.
//! - `dotnet`: `*.runtimeconfig.json` có `runtimeOptions.framework` hoặc `runtimeOptions.frameworks[]` với `name` =
//!   `framework` và phiên bản chính = `major`. App self-contained (chỉ có `includedFrameworks`) không cần.
//! - `webview2`: PE import một DLL trong `imports` (bất kể kiến trúc, có sẵn cạnh PE vẫn cần), hoặc thư mục cài có file
//!   tên trong `files`.
//!
//! Duyệt không theo junction, symlink hay reparse point nào khác (kể cả file đám mây chưa tải về), có giới hạn số mục.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::winget::is_winget_id;

/// Tối đa số mã winget runtime của một app (ADR 0014 mục 9).
pub const MAX_RUNTIMES: usize = 8;
/// Tối đa số mục (file, thư mục) được duyệt trong thư mục cài.
pub const MAX_DIR_ENTRIES: usize = 20_000;
/// Tối đa số file PE được đọc.
pub const MAX_PE_FILES: usize = 2_000;
/// File PE lớn hơn thì bỏ qua.
pub const MAX_PE_SIZE: u64 = 256 << 20;
/// `*.runtimeconfig.json` và `*.exe.config` lớn hơn thì bỏ qua.
pub const MAX_CONFIG_SIZE: u64 = 1 << 20;

/// Loại runtime, quyết định cách đọc tín hiệu (xem doc module).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeKind {
    Vcredist,
    Dotnet,
    Webview2,
}

/// Kiến trúc của PE.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X64,
    X86,
    Arm64,
}

impl Arch {
    fn label(self) -> &'static str {
        match self {
            Arch::X64 => "x64",
            Arch::X86 => "x86",
            Arch::Arm64 => "arm64",
        }
    }
}

/// Một mục của `rules/runtimes.json`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeEntry {
    /// Mã winget, qua `is_winget_id`, không trùng trong bảng.
    pub id: String,
    pub name: String,
    pub kind: RuntimeKind,
    /// Bắt buộc với `vcredist`, bỏ trống với loại khác.
    #[serde(default)]
    pub arch: Option<Arch>,
    /// Tên DLL import (không phân biệt hoa thường), `vcredist` và `webview2`.
    #[serde(default)]
    pub imports: Vec<String>,
    /// Thư mục con cạnh PE chứa bản app-local của DLL (`vcredist`).
    #[serde(default)]
    pub app_local_dirs: Vec<String>,
    /// Tên file mà có mặt trong thư mục cài là đủ kết luận cần (`webview2`).
    #[serde(default)]
    pub files: Vec<String>,
    /// Tên framework trong `runtimeconfig.json` (`dotnet`).
    #[serde(default)]
    pub framework: Option<String>,
    /// Phiên bản chính của framework (`dotnet`).
    #[serde(default)]
    pub major: Option<u32>,
    /// Mã winget khác trong bảng phải cài kèm (ví dụ ASP.NET Core cần .NET Runtime cùng bản).
    #[serde(default)]
    pub requires: Vec<String>,
}

/// Tên file trần: không rỗng, không có dấu phân cách đường dẫn, không `..`.
fn is_plain_name(s: &str) -> bool {
    !s.trim().is_empty()
        && s != "."
        && s != ".."
        && !s.contains(['\\', '/', ':', '*', '?'])
        && !s.chars().any(char::is_control)
}

impl RuntimeEntry {
    /// Kiểm một mục; trả lý do sai đầu tiên.
    pub fn validate(&self) -> Result<(), String> {
        if !is_winget_id(&self.id) {
            return Err(format!("id không hợp lệ: {}", self.id));
        }
        if self.name.trim().is_empty() {
            return Err(format!("{}: thiếu name", self.id));
        }
        for n in self
            .imports
            .iter()
            .chain(&self.files)
            .chain(&self.app_local_dirs)
        {
            if !is_plain_name(n) {
                return Err(format!("{}: tên file không hợp lệ: {n}", self.id));
            }
        }
        if let Some(dll) = self
            .imports
            .iter()
            .find(|d| !d.is_ascii() || !d.to_ascii_lowercase().ends_with(".dll"))
        {
            return Err(format!("{}: imports phải là tên .dll: {dll}", self.id));
        }
        let dotnet_fields = self.framework.is_some() || self.major.is_some();
        match self.kind {
            RuntimeKind::Vcredist => {
                if self.arch.is_none() || self.imports.is_empty() {
                    return Err(format!("{}: vcredist cần arch và imports", self.id));
                }
                if !self.files.is_empty() || dotnet_fields {
                    return Err(format!(
                        "{}: vcredist chỉ dùng imports, app_local_dirs",
                        self.id
                    ));
                }
            }
            RuntimeKind::Dotnet => {
                let framework_ok = self
                    .framework
                    .as_deref()
                    .is_some_and(|f| !f.trim().is_empty());
                if !framework_ok || self.major.is_none_or(|m| m == 0) {
                    return Err(format!("{}: dotnet cần framework và major > 0", self.id));
                }
                if self.arch.is_some()
                    || !self.imports.is_empty()
                    || !self.files.is_empty()
                    || !self.app_local_dirs.is_empty()
                {
                    return Err(format!("{}: dotnet chỉ dùng framework, major", self.id));
                }
            }
            RuntimeKind::Webview2 => {
                if self.imports.is_empty() && self.files.is_empty() {
                    return Err(format!("{}: webview2 cần imports hoặc files", self.id));
                }
                if self.arch.is_some() || !self.app_local_dirs.is_empty() || dotnet_fields {
                    return Err(format!("{}: webview2 chỉ dùng imports, files", self.id));
                }
            }
        }
        Ok(())
    }
}

/// Bảng runtime đã kiểm hợp lệ.
#[derive(Clone, Debug, PartialEq)]
pub struct RuntimeTable {
    entries: Vec<RuntimeEntry>,
}

impl RuntimeTable {
    /// Kiểm từng mục và cả bảng: id không trùng, một tín hiệu không trỏ tới hai mục, `requires` trỏ tới mục có thật.
    pub fn new(entries: Vec<RuntimeEntry>) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("bảng runtime rỗng".into());
        }
        let mut ids = HashSet::new();
        let mut vc_signals = HashSet::new();
        let mut frameworks = HashSet::new();
        for e in &entries {
            e.validate()?;
            if !ids.insert(e.id.to_ascii_lowercase()) {
                return Err(format!("id trùng: {}", e.id));
            }
            if e.kind == RuntimeKind::Vcredist {
                for dll in &e.imports {
                    if !vc_signals.insert((dll.to_ascii_lowercase(), e.arch)) {
                        return Err(format!("{}: {dll} đã thuộc mục khác cùng arch", e.id));
                    }
                }
            }
            if let (Some(f), Some(m)) = (&e.framework, e.major)
                && !frameworks.insert((f.to_ascii_lowercase(), m))
            {
                return Err(format!("{}: {f} {m} đã thuộc mục khác", e.id));
            }
        }
        for e in &entries {
            for r in &e.requires {
                if r.eq_ignore_ascii_case(&e.id) || !ids.contains(&r.to_ascii_lowercase()) {
                    return Err(format!("{}: requires không hợp lệ: {r}", e.id));
                }
            }
        }
        Ok(Self { entries })
    }

    /// Đọc bảng từ chuỗi JSON (mảng các `RuntimeEntry`).
    pub fn from_json(text: &str) -> Result<Self, String> {
        let entries: Vec<RuntimeEntry> = serde_json::from_str(text).map_err(|e| e.to_string())?;
        Self::new(entries)
    }

    pub fn entries(&self) -> &[RuntimeEntry] {
        &self.entries
    }
}

/// Nội dung `rules/runtimes.json`, nhúng lúc biên dịch (ADR 0014 mục 9): không đọc bảng từ đĩa hay từ gói lúc chạy.
pub const EMBEDDED_TABLE_JSON: &str = include_str!("../../../rules/runtimes.json");

static EMBEDDED: LazyLock<RuntimeTable> = LazyLock::new(|| {
    // Bảng là dữ liệu của chính chương trình; test `embedded_table_is_valid` và `tests/runtime_table.rs` kiểm trước khi
    // phát hành, nên lỗi ở đây là lỗi build chứ không phải dữ liệu từ ngoài.
    RuntimeTable::from_json(EMBEDDED_TABLE_JSON).expect("rules/runtimes.json nhúng không hợp lệ")
});

/// Bảng runtime nhúng trong chương trình.
pub fn embedded_table() -> &'static RuntimeTable {
    &EMBEDDED
}

/// Máy đích chỉ cài runtime có mã trong bảng nhúng của chính chương trình đang chạy, không tin danh sách trong gói
/// (ADR 0014 mục 9). So khớp chính xác, phân biệt hoa thường.
pub fn is_trusted(id: &str) -> bool {
    embedded_table().entries.iter().any(|e| e.id == id)
}

/// Kết quả dò một thư mục cài.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeNeeds {
    /// Mã winget cần cài trước app: sắp xếp, không trùng, tối đa `MAX_RUNTIMES`.
    pub winget_ids: Vec<String>,
    /// Ghi chú tiếng Việt cho người dùng (Java, .NET Framework 3.5, runtime không cài tự động được, dò không hết).
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
struct Limits {
    entries: usize,
    pe_files: usize,
    pe_size: u64,
    config_size: u64,
}

const LIMITS: Limits = Limits {
    entries: MAX_DIR_ENTRIES,
    pe_files: MAX_PE_FILES,
    pe_size: MAX_PE_SIZE,
    config_size: MAX_CONFIG_SIZE,
};

/// Dò runtime cần cho app cài ở `install_dir` theo bảng nhúng. Chỉ đọc; thư mục không đọc được thì trả kết quả rỗng.
pub fn detect_runtimes(install_dir: &Path) -> RuntimeNeeds {
    detect_with(install_dir, embedded_table(), LIMITS)
}

const NOTE_TRUNCATED: &str = "Thư mục cài của ứng dụng quá lớn nên chỉ kiểm tra được một phần. \
                              Có thể còn thiếu thành phần cần cài thêm.";
const NOTE_NETFX3: &str = "Ứng dụng cần .NET Framework 3.5. Trên máy mới, hãy bật .NET Framework 3.5 trong \
                           \"Bật hoặc tắt tính năng Windows\".";
const NOTE_JAVA: &str = "Ứng dụng cần Java để chạy. Hãy cài Java trên máy mới, đúng phiên bản nhà sản xuất \
                         ứng dụng yêu cầu.";

fn note_dotnet_unknown(framework: &str, major: u32) -> String {
    // Tên gói người dùng thấy trên trang tải .NET; framework lạ thì giữ nguyên tên.
    let label = match framework.to_ascii_lowercase().as_str() {
        "microsoft.windowsdesktop.app" => ".NET Desktop Runtime",
        "microsoft.netcore.app" => ".NET Runtime",
        "microsoft.aspnetcore.app" => "ASP.NET Core Runtime",
        _ => framework,
    };
    format!(
        "Ứng dụng cần {label} {major} nhưng bản này không cài tự động được. \
         Bạn hãy tự cài nó trên máy mới."
    )
}

fn note_vc_no_package(dll: &str, arch: Arch) -> String {
    format!(
        "Ứng dụng cần thư viện {dll} ({}) nhưng không có gói cài tự động. \
         Ứng dụng có thể không chạy được trên máy mới.",
        arch.label()
    )
}

fn note_too_many(kept: usize) -> String {
    format!(
        "Ứng dụng cần hơn {kept} thành phần hỗ trợ. Chỉ {kept} thành phần đầu được cài tự động, \
         phần còn lại bạn cần cài tay."
    )
}

/// Chỉ mục tra nhanh từ bảng.
struct Index<'a> {
    /// DLL (chữ thường) → các mục vcredist.
    vc: HashMap<String, Vec<&'a RuntimeEntry>>,
    /// DLL import (chữ thường) → mục webview2.
    wv_imports: HashMap<String, &'a RuntimeEntry>,
    /// Tên file (chữ thường) → mục webview2.
    wv_files: HashMap<String, &'a RuntimeEntry>,
}

impl<'a> Index<'a> {
    fn new(table: &'a RuntimeTable) -> Self {
        let mut ix = Index {
            vc: HashMap::new(),
            wv_imports: HashMap::new(),
            wv_files: HashMap::new(),
        };
        for e in &table.entries {
            match e.kind {
                RuntimeKind::Vcredist => {
                    for d in &e.imports {
                        ix.vc.entry(d.to_ascii_lowercase()).or_default().push(e);
                    }
                }
                RuntimeKind::Webview2 => {
                    for d in &e.imports {
                        ix.wv_imports.entry(d.to_ascii_lowercase()).or_insert(e);
                    }
                    for f in &e.files {
                        ix.wv_files.entry(f.to_lowercase()).or_insert(e);
                    }
                }
                RuntimeKind::Dotnet => {}
            }
        }
        ix
    }
}

#[derive(Default)]
struct Found {
    ids: BTreeSet<String>,
    truncated: bool,
    dotnet_unknown: BTreeSet<(String, u32)>,
    vc_no_package: BTreeSet<(String, Arch)>,
    netfx3: bool,
    jar: bool,
    bundled_java: bool,
}

fn detect_with(install_dir: &Path, table: &RuntimeTable, limits: Limits) -> RuntimeNeeds {
    let ix = Index::new(table);
    let mut found = Found::default();
    let mut entries = 0usize;
    let mut pe_files = 0usize;
    let mut stack = vec![install_dir.to_path_buf()];
    'walk: while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            continue;
        };
        // Tên (chữ thường) mọi mục trong thư mục, để biết DLL có app-local không.
        let mut names = HashSet::new();
        let mut files: Vec<(PathBuf, String, u64)> = Vec::new();
        let mut stop = false;
        for entry in read {
            if entries >= limits.entries {
                found.truncated = true;
                stop = true;
                break;
            }
            entries += 1;
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse(&meta) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files.push((path, name.clone(), meta.len()));
            }
            names.insert(name);
        }
        let in_bin = dir
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("bin"));
        for (path, name, len) in files {
            if name.ends_with(".jar") {
                found.jar = true;
            }
            if in_bin && (name == "java.exe" || name == "javaw.exe") {
                found.bundled_java = true;
            }
            if let Some(e) = ix.wv_files.get(&name) {
                found.ids.insert(e.id.clone());
            }
            if name.ends_with(".runtimeconfig.json") && len <= limits.config_size {
                if let Ok(text) = fs::read_to_string(&path) {
                    dotnet_needs(&text, table, &mut found);
                }
                continue;
            }
            let is_exe = name.ends_with(".exe");
            if !(is_exe || name.ends_with(".dll")) || len > limits.pe_size {
                continue;
            }
            if pe_files >= limits.pe_files {
                found.truncated = true;
                continue;
            }
            pe_files += 1;
            let Some(pe) = File::open(&path)
                .ok()
                .and_then(|mut f| parse_pe(&mut f, len))
            else {
                continue;
            };
            pe_needs(&pe, &dir, &names, &ix, &mut found);
            if is_exe
                && pe
                    .clr_version
                    .as_deref()
                    .is_some_and(|v| v.starts_with("v1.") || v.starts_with("v2."))
                && !config_allows_v4(&path, limits.config_size)
            {
                found.netfx3 = true;
            }
        }
        if stop {
            break 'walk;
        }
    }
    finish(found, table)
}

/// Junction, symlink và mọi reparse point khác: không đi theo, không đọc.
fn is_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn pe_needs(pe: &PeInfo, dir: &Path, names: &HashSet<String>, ix: &Index, found: &mut Found) {
    for dll in &pe.imports {
        if let Some(e) = ix.wv_imports.get(dll) {
            found.ids.insert(e.id.clone());
        }
        let (Some(arch), Some(entries)) = (pe.arch, ix.vc.get(dll)) else {
            continue;
        };
        if names.contains(dll) {
            continue;
        }
        match entries.iter().find(|e| e.arch == Some(arch)) {
            Some(e) => {
                let local = e.app_local_dirs.iter().any(|d| {
                    names.contains(&d.to_lowercase())
                        && fs::symlink_metadata(dir.join(d).join(dll)).is_ok()
                });
                if !local {
                    found.ids.insert(e.id.clone());
                }
            }
            None => {
                found.vc_no_package.insert((dll.clone(), arch));
            }
        }
    }
}

/// Framework mà một `runtimeconfig.json` cần: (tên, phiên bản chính). App self-contained không có.
fn runtimeconfig_frameworks(text: &str) -> Vec<(String, u32)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}'))
    else {
        return Vec::new();
    };
    let Some(opts) = v.get("runtimeOptions") else {
        return Vec::new();
    };
    let mut list: Vec<&serde_json::Value> = opts.get("framework").into_iter().collect();
    if let Some(serde_json::Value::Array(a)) = opts.get("frameworks") {
        list.extend(a);
    }
    list.into_iter()
        .filter_map(|fw| {
            let name = fw.get("name")?.as_str()?.trim();
            let major = fw
                .get("version")?
                .as_str()?
                .split('.')
                .next()?
                .trim()
                .parse()
                .ok()?;
            (!name.is_empty()).then(|| (name.to_string(), major))
        })
        .collect()
}

fn dotnet_needs(text: &str, table: &RuntimeTable, found: &mut Found) {
    for (name, major) in runtimeconfig_frameworks(text) {
        let entry = table.entries.iter().find(|e| {
            e.kind == RuntimeKind::Dotnet
                && e.major == Some(major)
                && e.framework
                    .as_deref()
                    .is_some_and(|f| f.eq_ignore_ascii_case(&name))
        });
        match entry {
            Some(e) => {
                found.ids.insert(e.id.clone());
            }
            None => {
                found.dotnet_unknown.insert((name, major));
            }
        }
    }
}

/// `app.exe.config` cho phép chạy trên CLR 4 (`<supportedRuntime version="v4.0" />`): không cần .NET 3.5.
fn config_allows_v4(exe: &Path, max: u64) -> bool {
    let mut name = exe.as_os_str().to_owned();
    name.push(".config");
    let path = PathBuf::from(name);
    let ok =
        fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && !is_reparse(&m) && m.len() <= max);
    if !ok {
        return false;
    }
    let Ok(bytes) = fs::read(&path) else {
        return false;
    };
    let text: String = String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    text.contains("<supportedruntime")
        && (text.contains("version=\"v4") || text.contains("version='v4"))
}

fn finish(found: Found, table: &RuntimeTable) -> RuntimeNeeds {
    let mut ids = found.ids;
    // `requires` có thể nối tiếp nhau; bảng nhỏ nên lặp tới khi không thêm được nữa.
    loop {
        let more: Vec<String> = table
            .entries
            .iter()
            .filter(|e| ids.contains(&e.id))
            .flat_map(|e| e.requires.iter())
            .filter(|r| !ids.contains(*r))
            .cloned()
            .collect();
        if more.is_empty() {
            break;
        }
        ids.extend(more);
    }
    let mut notes = Vec::new();
    if found.truncated {
        notes.push(NOTE_TRUNCATED.to_string());
    }
    for (name, major) in &found.dotnet_unknown {
        notes.push(note_dotnet_unknown(name, *major));
    }
    for (dll, arch) in &found.vc_no_package {
        notes.push(note_vc_no_package(dll, *arch));
    }
    if found.netfx3 {
        notes.push(NOTE_NETFX3.to_string());
    }
    if found.jar && !found.bundled_java {
        notes.push(NOTE_JAVA.to_string());
    }
    let mut winget_ids: Vec<String> = ids.into_iter().collect();
    if winget_ids.len() > MAX_RUNTIMES {
        winget_ids.truncate(MAX_RUNTIMES);
        notes.push(note_too_many(MAX_RUNTIMES));
    }
    RuntimeNeeds { winget_ids, notes }
}

// ---------------------------------------------------------------------------------------------------------------------
// Đọc PE: chỉ header, bảng section, bảng import (thường + delay-load), header CLR. Mọi offset/độ dài đều kiểm.

/// Thông tin cần từ một PE.
#[derive(Debug, Default, PartialEq)]
struct PeInfo {
    /// `None`: `Machine` không thuộc x64/x86/arm64.
    arch: Option<Arch>,
    /// Tên DLL import, chữ thường, không trùng.
    imports: Vec<String>,
    /// Chuỗi phiên bản trong metadata CLR (`v2.0.50727`, `v4.0.30319`) nếu là assembly .NET.
    clr_version: Option<String>,
}

const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
/// Chỉ gặp trong file object; ảnh ARM64EC mang AMD64. Vẫn coi là x64 cho chắc.
const IMAGE_FILE_MACHINE_ARM64EC: u16 = 0xa641;
const DIR_IMPORT: usize = 1;
const DIR_DELAY_IMPORT: usize = 13;
const DIR_CLR: usize = 14;
const MAX_LFANEW: u64 = 1 << 20;
const MAX_SECTIONS: usize = 96;
const MAX_DESCRIPTORS: usize = 1024;
const MAX_IMPORTS: usize = 2048;
const MAX_NAME: usize = 256;
const CLR_METADATA_SIGNATURE: u32 = 0x424a_5342; // "BSJB"

struct Section {
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Đọc ngẫu nhiên trong file qua một cửa sổ đệm: header, bảng import và tên DLL thường nằm gần nhau nên mỗi PE chỉ tốn
/// vài lần đọc (đáng kể khi đọc từ bản chụp VSS).
struct PeReader<'a, R> {
    r: &'a mut R,
    len: u64,
    start: u64,
    buf: Vec<u8>,
}

/// Cỡ cửa sổ đệm.
const WINDOW: usize = 64 * 1024;

impl<'a, R: Read + Seek> PeReader<'a, R> {
    fn new(r: &'a mut R, len: u64) -> Self {
        Self {
            r,
            len,
            start: 0,
            buf: Vec::new(),
        }
    }

    /// Đúng `n` byte tại `off`; ra ngoài file thì `None`. Người gọi giữ `n` nhỏ (≤ 64 KiB).
    fn exact(&mut self, off: u64, n: usize) -> Option<Vec<u8>> {
        let end = off.checked_add(n as u64)?;
        if end > self.len {
            return None;
        }
        if off < self.start || end > self.start + self.buf.len() as u64 {
            let want = n.max(WINDOW) as u64;
            self.buf.clear();
            self.start = off;
            self.r.seek(SeekFrom::Start(off)).ok()?;
            self.r
                .by_ref()
                .take(want.min(self.len - off))
                .read_to_end(&mut self.buf)
                .ok()?;
        }
        let at = usize::try_from(off - self.start).ok()?;
        Some(self.buf.get(at..at.checked_add(n)?)?.to_vec())
    }

    /// Tối đa `n` byte tại `off`, cắt ở cuối file.
    fn upto(&mut self, off: u64, n: usize) -> Option<Vec<u8>> {
        let avail = self.len.checked_sub(off)?;
        let n = usize::try_from(avail).map_or(n, |a| a.min(n));
        self.exact(off, n)
    }
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<u64> {
    sections.iter().find_map(|s| {
        let delta = rva.checked_sub(s.va)?;
        (delta < s.raw_size).then(|| u64::from(s.raw_ptr) + u64::from(delta))
    })
}

/// Tên DLL ASCII kết thúc bằng NUL tại `rva`, chữ thường.
fn read_name<R: Read + Seek>(
    r: &mut PeReader<R>,
    sections: &[Section],
    rva: u32,
) -> Option<String> {
    let off = rva_to_offset(sections, rva)?;
    let buf = r.upto(off, MAX_NAME)?;
    let end = buf.iter().position(|&b| b == 0)?;
    let name = &buf[..end];
    if name.is_empty() || !name.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    Some(String::from_utf8_lossy(name).to_ascii_lowercase())
}

/// Kiến trúc (`Machine`) của PE đọc từ `file` (độ dài `file_len`) bằng bộ đọc của module này: không gọi API Windows,
/// chỉ đọc header, bảng section, bảng import và gốc CLR qua cửa sổ đệm 64 KiB (vài lần đọc mỗi file). Không phải PE,
/// hỏng header hay `Machine` lạ → `None`. ARM64EC tính là x64 như [`detect_runtimes`]. Dùng cho
/// `TierBSource::pe_arch` (P5-1b, ADR 0014 mục 9): file có thể nằm trong bản chụp, là dữ liệu không tin cậy.
pub fn pe_arch<R: Read + Seek>(file: &mut R, file_len: u64) -> Option<tos_model::Arch> {
    parse_pe(file, file_len)?.arch.map(|a| match a {
        Arch::X64 => tos_model::Arch::X64,
        Arch::X86 => tos_model::Arch::X86,
        Arch::Arm64 => tos_model::Arch::Arm64,
    })
}

/// Đọc PE từ `r` (độ dài `file_len`). File không phải PE hoặc hỏng phần header thì `None`; hỏng bảng import hay CLR
/// thì bỏ phần đó.
fn parse_pe<R: Read + Seek>(file: &mut R, file_len: u64) -> Option<PeInfo> {
    let r = &mut PeReader::new(file, file_len);
    let dos = r.exact(0, 64)?;
    if dos.get(..2)? != b"MZ" {
        return None;
    }
    let lfanew = u64::from(le32(&dos, 0x3c)?);
    if lfanew > MAX_LFANEW {
        return None;
    }
    let nt = r.exact(lfanew, 24)?;
    if nt.get(..4)? != b"PE\0\0" {
        return None;
    }
    let machine = le16(&nt, 4)?;
    let section_count = usize::from(le16(&nt, 6)?).min(MAX_SECTIONS);
    let opt_size = usize::from(le16(&nt, 20)?);
    let opt = r.exact(lfanew + 24, opt_size)?;
    let (image_base, dir_count_at, dirs_at) = match le16(&opt, 0)? {
        0x10b => (u64::from(le32(&opt, 28)?), 92, 96),
        0x20b => (le64(&opt, 24)?, 108, 112),
        _ => return None,
    };
    let dir_count = usize::try_from(le32(&opt, dir_count_at)?)
        .unwrap_or(usize::MAX)
        .min(16);
    let dir = |i: usize| -> Option<u32> {
        if i >= dir_count {
            return None;
        }
        le32(&opt, dirs_at + i * 8).filter(|&rva| rva != 0)
    };
    let table = r.exact(lfanew + 24 + opt_size as u64, section_count * 40)?;
    let sections: Vec<Section> = table
        .as_chunks::<40>()
        .0
        .iter()
        .filter_map(|s| {
            Some(Section {
                va: le32(s, 12)?,
                raw_size: le32(s, 16)?,
                raw_ptr: le32(s, 20)?,
            })
        })
        .collect();

    let arch = match machine {
        IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64EC => Some(Arch::X64),
        IMAGE_FILE_MACHINE_I386 => Some(Arch::X86),
        IMAGE_FILE_MACHINE_ARM64 => Some(Arch::Arm64),
        _ => None,
    };
    let mut imports = BTreeSet::new();
    // Import thường: IMAGE_IMPORT_DESCRIPTOR 20 byte, Name ở +12, kết thúc bằng mục toàn 0.
    if let Some(off) = dir(DIR_IMPORT).and_then(|rva| rva_to_offset(&sections, rva))
        && let Some(buf) = r.upto(off, MAX_DESCRIPTORS * 20)
    {
        for d in buf.as_chunks::<20>().0 {
            let Some(name_rva) = le32(d, 12).filter(|&n| n != 0) else {
                break;
            };
            if imports.len() >= MAX_IMPORTS {
                break;
            }
            if let Some(n) = read_name(r, &sections, name_rva) {
                imports.insert(n);
            }
        }
    }
    // Delay-load: IMAGE_DELAYLOAD_DESCRIPTOR 32 byte, Attributes ở +0, DllNameRVA ở +4. Bit 0 của Attributes = 0 là
    // kiểu cũ (VC6): tên là VA, trừ ImageBase.
    if let Some(off) = dir(DIR_DELAY_IMPORT).and_then(|rva| rva_to_offset(&sections, rva))
        && let Some(buf) = r.upto(off, MAX_DESCRIPTORS * 32)
    {
        for d in buf.as_chunks::<32>().0 {
            let (Some(attrs), Some(name)) = (le32(d, 0), le32(d, 4).filter(|&n| n != 0)) else {
                break;
            };
            if imports.len() >= MAX_IMPORTS {
                break;
            }
            let rva = if attrs & 1 == 1 {
                Some(name)
            } else {
                u64::from(name)
                    .checked_sub(image_base)
                    .and_then(|v| u32::try_from(v).ok())
            };
            if let Some(n) = rva.and_then(|rva| read_name(r, &sections, rva)) {
                imports.insert(n);
            }
        }
    }
    let clr_version = dir(DIR_CLR).and_then(|rva| clr_version(r, &sections, rva));
    Some(PeInfo {
        arch,
        imports: imports.into_iter().collect(),
        clr_version,
    })
}

/// IMAGE_COR20_HEADER: MetaData RVA ở +8. Gốc metadata: chữ ký "BSJB", độ dài chuỗi phiên bản ở +12, chuỗi ở +16.
fn clr_version<R: Read + Seek>(
    r: &mut PeReader<R>,
    sections: &[Section],
    rva: u32,
) -> Option<String> {
    let cor = r.exact(rva_to_offset(sections, rva)?, 16)?;
    let md = rva_to_offset(sections, le32(&cor, 8)?)?;
    let root = r.exact(md, 16)?;
    if le32(&root, 0)? != CLR_METADATA_SIGNATURE {
        return None;
    }
    let len = usize::try_from(le32(&root, 12)?)
        .ok()
        .filter(|&l| l <= MAX_NAME)?;
    let raw = r.exact(md.checked_add(16)?, len)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let v = &raw[..end];
    (!v.is_empty() && v.iter().all(u8::is_ascii_graphic))
        .then(|| String::from_utf8_lossy(v).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn table() -> RuntimeTable {
        RuntimeTable::from_json(EMBEDDED_TABLE_JSON).unwrap()
    }

    #[test]
    fn embedded_table_is_valid_and_trusted() {
        assert_eq!(embedded_table(), &table());
        for e in embedded_table().entries() {
            assert!(is_trusted(&e.id), "{}", e.id);
        }
        assert!(is_trusted("Microsoft.VCRedist.2015+.x64"));
        // Mã lạ, khác hoa thường hay có khoảng trắng: không tin.
        for bad in [
            "",
            "Evil.Runtime",
            "microsoft.vcredist.2015+.x64",
            " Microsoft.VCRedist.2015+.x64",
            "Microsoft.VCRedist.2015+.x64 ",
            "Microsoft.DotNet.Runtime.11",
        ] {
            assert!(!is_trusted(bad), "{bad:?}");
        }
    }

    /// Thư mục tạm, xóa khi drop (`remove_dir_all` không đi theo junction/symlink).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "tos-runtime-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn put(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Cách dựng PE tối thiểu cho test.
    struct PeSpec<'a> {
        machine: u16,
        pe32_plus: bool,
        imports: &'a [&'a str],
        delay: &'a [&'a str],
        /// Delay-load kiểu cũ (VC6): tên là VA.
        delay_va: bool,
        clr: Option<&'a str>,
    }

    impl Default for PeSpec<'_> {
        fn default() -> Self {
            Self {
                machine: IMAGE_FILE_MACHINE_AMD64,
                pe32_plus: true,
                imports: &[],
                delay: &[],
                delay_va: false,
                clr: None,
            }
        }
    }

    const IMAGE_BASE: u64 = 0x40_0000;
    const SECTION_RVA: u32 = 0x1000;
    const SECTION_PTR: usize = 0x200;

    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put16(b: &mut [u8], at: usize, v: u16) {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    /// PE tối thiểu theo đặc tả PE/COFF: header DOS (e_lfanew = 0x40), chữ ký `PE\0\0`, header COFF, header tùy chọn
    /// PE32/PE32+ với 16 data directory, một section `.rdata` (RVA 0x1000, file 0x200) chứa bảng import, bảng
    /// delay-load, tên DLL, header CLR và gốc metadata.
    fn build_pe(spec: &PeSpec) -> Vec<u8> {
        let rva = |off: usize| SECTION_RVA + off as u32;
        let mut sec = vec![0u8; (spec.imports.len() + 1) * 20];
        let delay_off = sec.len();
        sec.resize(delay_off + (spec.delay.len() + 1) * 32, 0);
        for (i, name) in spec.imports.iter().enumerate() {
            let at = sec.len();
            sec.extend_from_slice(name.as_bytes());
            sec.push(0);
            put32(&mut sec, i * 20 + 12, rva(at));
            put32(&mut sec, i * 20 + 16, rva(at)); // FirstThunk khác 0
        }
        for (i, name) in spec.delay.iter().enumerate() {
            let at = sec.len();
            sec.extend_from_slice(name.as_bytes());
            sec.push(0);
            let d = delay_off + i * 32;
            if spec.delay_va {
                put32(&mut sec, d, 0);
                put32(&mut sec, d + 4, (IMAGE_BASE as u32) + rva(at));
            } else {
                put32(&mut sec, d, 1);
                put32(&mut sec, d + 4, rva(at));
            }
        }
        let mut clr_dir = (0, 0);
        if let Some(version) = spec.clr {
            let cor = sec.len();
            sec.resize(cor + 72, 0);
            let md = sec.len();
            let vlen = (version.len() + 1).next_multiple_of(4);
            sec.resize(md + 16 + vlen, 0);
            put32(&mut sec, cor, 72);
            put16(&mut sec, cor + 4, 2);
            put16(&mut sec, cor + 6, 5);
            put32(&mut sec, cor + 8, rva(md));
            put32(&mut sec, cor + 12, (16 + vlen) as u32);
            put32(&mut sec, md, CLR_METADATA_SIGNATURE);
            put16(&mut sec, md + 4, 1);
            put16(&mut sec, md + 6, 1);
            put32(&mut sec, md + 12, vlen as u32);
            sec[md + 16..md + 16 + version.len()].copy_from_slice(version.as_bytes());
            clr_dir = (rva(cor), 72);
        }
        sec.resize(sec.len().next_multiple_of(0x200), 0);

        let opt_size = if spec.pe32_plus { 112 } else { 96 } + 16 * 8;
        let mut pe = vec![0u8; SECTION_PTR];
        pe[..2].copy_from_slice(b"MZ");
        put32(&mut pe, 0x3c, 0x40);
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        put16(&mut pe, 0x44, spec.machine);
        put16(&mut pe, 0x46, 1);
        put16(&mut pe, 0x54, opt_size as u16);
        put16(&mut pe, 0x56, 0x0022);
        let opt = 0x58;
        let dirs = if spec.pe32_plus {
            put16(&mut pe, opt, 0x20b);
            pe[opt + 24..opt + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
            put32(&mut pe, opt + 108, 16);
            opt + 112
        } else {
            put16(&mut pe, opt, 0x10b);
            put32(&mut pe, opt + 28, IMAGE_BASE as u32);
            put32(&mut pe, opt + 92, 16);
            opt + 96
        };
        if !spec.imports.is_empty() {
            put32(&mut pe, dirs + DIR_IMPORT * 8, rva(0));
            put32(
                &mut pe,
                dirs + DIR_IMPORT * 8 + 4,
                ((spec.imports.len() + 1) * 20) as u32,
            );
        }
        if !spec.delay.is_empty() {
            put32(&mut pe, dirs + DIR_DELAY_IMPORT * 8, rva(delay_off));
            put32(
                &mut pe,
                dirs + DIR_DELAY_IMPORT * 8 + 4,
                ((spec.delay.len() + 1) * 32) as u32,
            );
        }
        put32(&mut pe, dirs + DIR_CLR * 8, clr_dir.0);
        put32(&mut pe, dirs + DIR_CLR * 8 + 4, clr_dir.1);
        let s = opt + opt_size;
        pe[s..s + 6].copy_from_slice(b".rdata");
        put32(&mut pe, s + 8, sec.len() as u32);
        put32(&mut pe, s + 12, SECTION_RVA);
        put32(&mut pe, s + 16, sec.len() as u32);
        put32(&mut pe, s + 20, SECTION_PTR as u32);
        pe.extend_from_slice(&sec);
        pe
    }

    fn pe_importing(dlls: &[&str]) -> Vec<u8> {
        build_pe(&PeSpec {
            imports: dlls,
            ..Default::default()
        })
    }

    fn parse(bytes: &[u8]) -> Option<PeInfo> {
        parse_pe(&mut Cursor::new(bytes), bytes.len() as u64)
    }

    fn detect(dir: &TempDir) -> RuntimeNeeds {
        detect_runtimes(&dir.0)
    }

    fn ids(needs: &RuntimeNeeds) -> Vec<&str> {
        needs.winget_ids.iter().map(String::as_str).collect()
    }

    #[test]
    fn parses_imports_machine_and_clr() {
        let pe = build_pe(&PeSpec {
            imports: &["KERNEL32.dll", "VCRUNTIME140.dll"],
            delay: &["msvcp140.DLL"],
            clr: Some("v4.0.30319"),
            ..Default::default()
        });
        let info = parse(&pe).unwrap();
        assert_eq!(info.arch, Some(Arch::X64));
        assert_eq!(
            info.imports,
            ["kernel32.dll", "msvcp140.dll", "vcruntime140.dll"]
        );
        assert_eq!(info.clr_version.as_deref(), Some("v4.0.30319"));

        let pe32 = build_pe(&PeSpec {
            machine: IMAGE_FILE_MACHINE_I386,
            pe32_plus: false,
            delay: &["WebView2Loader.dll"],
            delay_va: true,
            ..Default::default()
        });
        let info = parse(&pe32).unwrap();
        assert_eq!(info.arch, Some(Arch::X86));
        assert_eq!(info.imports, ["webview2loader.dll"]);
        assert_eq!(info.clr_version, None);

        let arm = build_pe(&PeSpec {
            machine: IMAGE_FILE_MACHINE_ARM64,
            ..Default::default()
        });
        assert_eq!(parse(&arm).unwrap().arch, Some(Arch::Arm64));
        let other = build_pe(&PeSpec {
            machine: 0x01c4,
            ..Default::default()
        });
        assert_eq!(parse(&other).unwrap().arch, None);
    }

    #[test]
    fn pe_arch_reads_machine_only_from_pe() {
        let arch = |machine| {
            let pe = build_pe(&PeSpec {
                machine,
                ..Default::default()
            });
            pe_arch(&mut std::io::Cursor::new(&pe), pe.len() as u64)
        };
        assert_eq!(arch(IMAGE_FILE_MACHINE_AMD64), Some(tos_model::Arch::X64));
        assert_eq!(arch(IMAGE_FILE_MACHINE_ARM64EC), Some(tos_model::Arch::X64));
        assert_eq!(arch(IMAGE_FILE_MACHINE_I386), Some(tos_model::Arch::X86));
        assert_eq!(arch(IMAGE_FILE_MACHINE_ARM64), Some(tos_model::Arch::Arm64));
        assert_eq!(arch(0x01c4), None);
        let not_pe = b"MZ not really a PE file";
        assert_eq!(
            pe_arch(&mut std::io::Cursor::new(not_pe), not_pe.len() as u64),
            None
        );
        assert_eq!(pe_arch(&mut std::io::Cursor::new(b""), 0), None);
    }

    #[test]
    fn reader_window_matches_file() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut cur = Cursor::new(&data);
        let mut r = PeReader::new(&mut cur, data.len() as u64);
        for (off, n) in [
            (0, 64),
            (65_530, 20),
            (10, 30),
            (131_070, 68_000),
            (199_990, 10),
            (5, 0),
        ] {
            assert_eq!(
                r.exact(off as u64, n).as_deref(),
                Some(&data[off..off + n]),
                "{off}+{n}"
            );
        }
        assert_eq!(r.exact(199_995, 10), None);
        assert_eq!(r.exact(u64::MAX, 1), None);
        assert_eq!(r.upto(199_995, 10).as_deref(), Some(&data[199_995..]));
        assert_eq!(r.upto(300_000, 10), None);
    }

    #[test]
    fn broken_pe_never_panics() {
        let good = build_pe(&PeSpec {
            imports: &["vcruntime140.dll", "msvcp140.dll"],
            delay: &["webview2loader.dll"],
            clr: Some("v2.0.50727"),
            ..Default::default()
        });
        assert!(parse(&[]).is_none());
        assert!(parse(b"MZ").is_none());
        assert!(
            parse(b"not a pe file at all, just some text that is long enough to have a header")
                .is_none()
        );
        for cut in 0..good.len() {
            let _ = parse(&good[..cut]);
        }
        // Đột biến ngẫu nhiên xác định (xorshift), kể cả các trường độ dài và RVA.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..5000 {
            let mut b = good.clone();
            for _ in 0..(next() % 8 + 1) {
                let at = (next() % b.len() as u64) as usize;
                b[at] = next() as u8;
            }
            let _ = parse(&b);
        }
        let mut b = good.clone();
        put32(&mut b, 0x3c, u32::MAX);
        assert!(parse(&b).is_none());
    }

    #[test]
    fn vcredist_by_machine_unless_app_local() {
        let d = TempDir::new();
        d.put(
            "x64/app.exe",
            &pe_importing(&["KERNEL32.dll", "VCRUNTIME140.dll", "VCRUNTIME140_1.dll"]),
        );
        d.put(
            "x86/app.exe",
            &build_pe(&PeSpec {
                machine: IMAGE_FILE_MACHINE_I386,
                pe32_plus: false,
                delay: &["MSVCP140.dll"],
                ..Default::default()
            }),
        );
        d.put(
            "arm/app.exe",
            &build_pe(&PeSpec {
                machine: IMAGE_FILE_MACHINE_ARM64,
                imports: &["msvcp140.dll"],
                ..Default::default()
            }),
        );
        // App-local: DLL cạnh PE (khác hoa thường) thì không cần redist.
        d.put("local/tool.exe", &pe_importing(&["msvcr120.dll"]));
        d.put("local/MSVCR120.DLL", b"not checked");
        assert_eq!(
            ids(&detect(&d)),
            [
                "Microsoft.VCRedist.2015+.arm64",
                "Microsoft.VCRedist.2015+.x64",
                "Microsoft.VCRedist.2015+.x86"
            ]
        );
        assert!(detect(&d).notes.is_empty());
    }

    #[test]
    fn dll_in_parent_dir_is_not_app_local() {
        // Theo đặc tả P5-4: chỉ xét thư mục chứa chính PE đó.
        let d = TempDir::new();
        d.put("vcruntime140.dll", b"x");
        d.put("plugins/p.dll", &pe_importing(&["vcruntime140.dll"]));
        assert_eq!(ids(&detect(&d)), ["Microsoft.VCRedist.2015+.x64"]);
    }

    #[test]
    fn vc2008_private_assembly_dir_is_app_local() {
        let d = TempDir::new();
        let pe32 = |dlls| {
            build_pe(&PeSpec {
                machine: IMAGE_FILE_MACHINE_I386,
                pe32_plus: false,
                imports: dlls,
                ..Default::default()
            })
        };
        d.put("a/app.exe", &pe32(&["MSVCR90.dll"]));
        d.put("a/Microsoft.VC90.CRT/msvcr90.dll", b"x");
        assert!(detect(&d).winget_ids.is_empty());
        d.put("b/app.exe", &pe32(&["MSVCR90.dll"]));
        assert_eq!(ids(&detect(&d)), ["Microsoft.VCRedist.2008.x86"]);
    }

    #[test]
    fn vc_without_package_for_arch_is_a_note() {
        let d = TempDir::new();
        d.put(
            "app.exe",
            &build_pe(&PeSpec {
                machine: IMAGE_FILE_MACHINE_ARM64,
                imports: &["msvcr120.dll"],
                ..Default::default()
            }),
        );
        let needs = detect(&d);
        assert!(needs.winget_ids.is_empty());
        assert_eq!(
            needs.notes,
            [note_vc_no_package("msvcr120.dll", Arch::Arm64)]
        );
    }

    #[test]
    fn dotnet_from_runtimeconfig() {
        let d = TempDir::new();
        d.put(
            "Desk.runtimeconfig.json",
            br#"{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}}}"#,
        );
        d.put(
            "web/Web.runtimeconfig.json",
            "\u{feff}{\"runtimeOptions\":{\"frameworks\":[{\"name\":\"Microsoft.NETCore.App\",\"version\":\"9.0.0\"},\
             {\"name\":\"Microsoft.AspNetCore.App\",\"version\":\"9.0.1\"}]}}"
                .as_bytes(),
        );
        // Self-contained: không cần.
        d.put(
            "sc/Self.runtimeconfig.json",
            br#"{"runtimeOptions":{"includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.5"}]}}"#,
        );
        d.put("bad/Bad.runtimeconfig.json", b"{ not json");
        d.put("old/Old.runtimeconfig.json", br#"{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"3.1.0"}}}"#);
        let needs = detect(&d);
        assert_eq!(
            ids(&needs),
            [
                "Microsoft.DotNet.AspNetCore.9",
                "Microsoft.DotNet.DesktopRuntime.8",
                "Microsoft.DotNet.Runtime.9"
            ]
        );
        assert_eq!(
            needs.notes,
            [note_dotnet_unknown("Microsoft.NETCore.App", 3)]
        );
    }

    #[test]
    fn aspnetcore_pulls_base_runtime() {
        let d = TempDir::new();
        d.put("a.runtimeconfig.json", br#"{"runtimeOptions":{"framework":{"name":"Microsoft.AspNetCore.App","version":"8.0.0"}}}"#);
        assert_eq!(
            ids(&detect(&d)),
            [
                "Microsoft.DotNet.AspNetCore.8",
                "Microsoft.DotNet.Runtime.8"
            ]
        );
    }

    #[test]
    fn webview2_by_import_or_file() {
        let d = TempDir::new();
        // Import WebView2Loader.dll: cần runtime dù loader nằm cạnh exe.
        d.put(
            "a/app.exe",
            &build_pe(&PeSpec {
                delay: &["WebView2Loader.dll"],
                ..Default::default()
            }),
        );
        d.put("a/WebView2Loader.dll", b"x");
        assert_eq!(ids(&detect(&d)), ["Microsoft.EdgeWebView2Runtime"]);
        let d = TempDir::new();
        d.put("x/y/EmbeddedBrowserWebView.dll", b"x");
        assert_eq!(ids(&detect(&d)), ["Microsoft.EdgeWebView2Runtime"]);
    }

    #[test]
    fn broken_files_are_skipped() {
        let d = TempDir::new();
        d.put("broken.dll", b"MZ\x90\x00garbage");
        let mut truncated = pe_importing(&["vcruntime140.dll"]);
        truncated.truncate(0x210);
        d.put("truncated.exe", &truncated);
        d.put("empty.exe", b"");
        d.put("ok.exe", &pe_importing(&["msvcp100.dll"]));
        assert_eq!(ids(&detect(&d)), ["Microsoft.VCRedist.2010.x64"]);
    }

    #[test]
    fn java_is_only_a_note() {
        let d = TempDir::new();
        d.put("lib/app.jar", b"PK");
        let needs = detect(&d);
        assert!(needs.winget_ids.is_empty());
        assert_eq!(needs.notes, [NOTE_JAVA]);
        d.put("jre/bin/java.exe", b"x");
        assert!(detect(&d).notes.is_empty());
        let d = TempDir::new();
        d.put("app.jar", b"PK");
        d.put("runtime/bin/javaw.exe", b"x");
        assert!(detect(&d).notes.is_empty());
    }

    #[test]
    fn netfx35_is_only_a_note() {
        let d = TempDir::new();
        let v2 = build_pe(&PeSpec {
            machine: IMAGE_FILE_MACHINE_I386,
            pe32_plus: false,
            clr: Some("v2.0.50727"),
            ..Default::default()
        });
        d.put("a/old.exe", &v2);
        assert_eq!(detect(&d).notes, [NOTE_NETFX3]);
        // Có config cho chạy trên CLR 4 thì không cần.
        d.put("a/old.exe.config", b"<configuration><startup>\n<supportedRuntime version = \"v4.0\" /></startup></configuration>");
        assert!(detect(&d).notes.is_empty());
        // DLL v2 do host quyết định; exe v4 không cần.
        d.put("b/lib.dll", &v2);
        d.put(
            "c/new.exe",
            &build_pe(&PeSpec {
                clr: Some("v4.0.30319"),
                ..Default::default()
            }),
        );
        let needs = detect(&d);
        assert!(needs.notes.is_empty() && needs.winget_ids.is_empty());
    }

    #[test]
    fn caps_at_eight_runtimes() {
        let d = TempDir::new();
        for (i, fw) in ["Microsoft.NETCore.App", "Microsoft.WindowsDesktop.App"]
            .iter()
            .enumerate()
        {
            for major in 6..=10 {
                d.put(
                    &format!("{i}{major}.runtimeconfig.json"),
                    format!(r#"{{"runtimeOptions":{{"framework":{{"name":"{fw}","version":"{major}.0.0"}}}}}}"#).as_bytes(),
                );
            }
        }
        let needs = detect(&d);
        assert_eq!(needs.winget_ids.len(), MAX_RUNTIMES);
        assert!(needs.winget_ids.is_sorted());
        assert_eq!(needs.notes, [note_too_many(MAX_RUNTIMES)]);
    }

    #[test]
    fn limits_stop_the_walk() {
        let d = TempDir::new();
        d.put("a.exe", &pe_importing(&["vcruntime140.dll"]));
        d.put("b.exe", &pe_importing(&["msvcr120.dll"]));
        d.put("c.exe", &pe_importing(&["msvcr110.dll"]));
        let t = table();
        let one_pe = detect_with(
            &d.0,
            &t,
            Limits {
                pe_files: 1,
                ..LIMITS
            },
        );
        assert_eq!(one_pe.winget_ids.len(), 1);
        assert_eq!(one_pe.notes, [NOTE_TRUNCATED]);
        let few_entries = detect_with(
            &d.0,
            &t,
            Limits {
                entries: 2,
                ..LIMITS
            },
        );
        assert_eq!(few_entries.winget_ids.len(), 2);
        assert_eq!(few_entries.notes, [NOTE_TRUNCATED]);
        // PE quá lớn bị bỏ, không tính là dò thiếu.
        let small = detect_with(
            &d.0,
            &t,
            Limits {
                pe_size: 16,
                ..LIMITS
            },
        );
        assert_eq!(small, RuntimeNeeds::default());
        // runtimeconfig quá lớn bị bỏ.
        d.put("x.runtimeconfig.json", br#"{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}"#);
        assert!(
            !detect_with(
                &d.0,
                &t,
                Limits {
                    config_size: 8,
                    ..LIMITS
                }
            )
            .winget_ids
            .iter()
            .any(|i| i.contains("DotNet"))
        );
        assert_eq!(
            detect_runtimes(&d.0.join("missing")),
            RuntimeNeeds::default()
        );
    }

    #[cfg(windows)]
    fn link_dir(link: &Path, target: &Path) {
        // Junction tạo được không cần quyền admin hay Developer Mode; chỉ dùng mã thoát.
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "mklink /J");
    }

    #[cfg(unix)]
    fn link_dir(link: &Path, target: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    #[test]
    fn junctions_are_not_followed() {
        let outside = TempDir::new();
        outside.put("app.exe", &pe_importing(&["msvcr100.dll"]));
        let d = TempDir::new();
        d.put("app.exe", &pe_importing(&["vcruntime140.dll"]));
        fs::create_dir_all(d.0.join("sub")).unwrap();
        link_dir(&d.0.join("sub").join("loop"), &d.0);
        link_dir(&d.0.join("elsewhere"), &outside.0);
        assert!(fs::symlink_metadata(d.0.join("sub/loop/app.exe")).is_ok());
        let needs = detect(&d);
        assert_eq!(ids(&needs), ["Microsoft.VCRedist.2015+.x64"]);
        assert!(needs.notes.is_empty());
    }

    fn entry(json: &str) -> RuntimeEntry {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn table_validation() {
        let vc = r#"{"id":"Microsoft.VCRedist.2015+.x64","name":"VC","kind":"vcredist","arch":"x64","imports":["vcruntime140.dll"]}"#;
        let dn = r#"{"id":"Microsoft.DotNet.Runtime.8","name":"NET","kind":"dotnet","framework":"Microsoft.NETCore.App","major":8}"#;
        RuntimeTable::new(vec![entry(vc), entry(dn)]).unwrap();
        let bad = [
            r#"{"id":"not an id","name":"VC","kind":"vcredist","arch":"x64","imports":["a.dll"]}"#,
            r#"{"id":"A.B","name":" ","kind":"vcredist","arch":"x64","imports":["a.dll"]}"#,
            r#"{"id":"A.B","name":"VC","kind":"vcredist","imports":["a.dll"]}"#,
            r#"{"id":"A.B","name":"VC","kind":"vcredist","arch":"x64","imports":[]}"#,
            r#"{"id":"A.B","name":"VC","kind":"vcredist","arch":"x64","imports":["a.exe"]}"#,
            r#"{"id":"A.B","name":"VC","kind":"vcredist","arch":"x64","imports":["..\\a.dll"]}"#,
            r#"{"id":"A.B","name":"VC","kind":"vcredist","arch":"x64","imports":["a.dll"],"major":8}"#,
            r#"{"id":"A.B","name":"N","kind":"dotnet","framework":"Microsoft.NETCore.App"}"#,
            r#"{"id":"A.B","name":"N","kind":"dotnet","framework":"","major":8}"#,
            r#"{"id":"A.B","name":"N","kind":"dotnet","framework":"F","major":0}"#,
            r#"{"id":"A.B","name":"N","kind":"dotnet","framework":"F","major":8,"arch":"x64"}"#,
            r#"{"id":"A.B","name":"W","kind":"webview2"}"#,
            r#"{"id":"A.B","name":"W","kind":"webview2","files":["a/b.dll"]}"#,
        ];
        for (i, b) in bad.iter().enumerate() {
            assert!(entry(b).validate().is_err(), "case {i}");
        }
        let tables: [Vec<&str>; 5] = [
            vec![],
            vec![vc, vc],
            vec![
                vc,
                r#"{"id":"Other.VC","name":"VC","kind":"vcredist","arch":"x64","imports":["VCRUNTIME140.dll"]}"#,
            ],
            vec![
                dn,
                r#"{"id":"Other.Net","name":"N","kind":"dotnet","framework":"microsoft.netcore.app","major":8}"#,
            ],
            vec![
                r#"{"id":"A.B","name":"N","kind":"dotnet","framework":"F","major":8,"requires":["Missing.Id"]}"#,
            ],
        ];
        for (i, t) in tables.iter().enumerate() {
            assert!(
                RuntimeTable::new(t.iter().map(|j| entry(j)).collect()).is_err(),
                "table {i}"
            );
        }
        assert!(
            serde_json::from_str::<RuntimeEntry>(r#"{"id":"A.B","name":"N","kind":"java"}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<RuntimeEntry>(
                r#"{"id":"A.B","name":"N","kind":"webview2","files":["a"],"x":1}"#
            )
            .is_err()
        );
    }
}
