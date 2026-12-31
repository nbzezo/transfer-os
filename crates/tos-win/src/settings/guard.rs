//! Kiểm tra dùng chung của các loại tầng B (W0; ADR 0014 mục 2.1, 2.2, 2.2a, 2.4, 2.9).
//!
//! - Dòng lệnh (mục 2.1): [`split_args`], [`split_command_line`] theo đúng quy tắc
//!   `CommandLineToArgvW` (viết bằng Rust, không gọi API khi chạy; test vi sai với API thật),
//!   [`quote_arg`], [`join_args`], [`build_command_line`] (quy tắc ngược), [`looks_like_path`].
//! - "Trỏ vào thư mục cài" (mục 2.4): một lõi chuẩn hóa [`normalize_path`] **mặc định chặn** (chỉ
//!   nhận đường dẫn ở dạng thường `X:\…`; mọi dạng khác coi như trỏ vào/không đạt), ba lối vào:
//!   [`points_into_path`] (một đường dẫn, **không tách**: task `Path`/`WorkingDirectory`, giá trị
//!   `path` của Classes), [`points_into_command`] (ImagePath của service: tách, dò mọi tiền tố
//!   `CreateProcess` khi không ngoặc, xét đối số), [`points_into_args`] (chuỗi đối số của task).
//!   Không tách hay chuẩn hóa được → `true` (không bao giờ kết luận "của bên khác" khi chưa chứng
//!   minh được).
//! - Đường dẫn theo vai trò (mục 2.2): [`check_role`], mở từng cấp từ gốc ổ không qua liên kết.
//! - Phần chạy quyền cao (mục 2.2a): [`is_interpreter`], [`elevated_args_ok`],
//!   [`elevated_params_ok`], ACL cây chương trình và tổ tiên [`program_tree_secure`], SDDL trước
//!   khi ghi [`sddl_secure`]; [`runs_elevated`] (mục 2.9).
//! - Log (ADR 0008): kết quả không mang đường dẫn; chỉ log mã luật ([`AclRule`]).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tos_model::name::{eq_name, eq_name_loose};
use tos_model::{SettingItem, SettingKind};
use windows::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetLengthSid, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ID_BOTH_DIR_INFO,
    FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::{BOOL, GUID, HSTRING};

use super::task::TaskPayload;
use crate::nofollow::{Open, Stat, open_beneath, open_child, split_volume, stat_beneath};
use crate::walk::{REPARSE, SHARE_ALL};
use crate::{Ctx, LocalMem, WinError};

/// Tra biến môi trường (tiêm được trong test).
type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

// ---------------------------------------------------------------------------------------------
// Trình thông dịch (mục 2.2a)
// ---------------------------------------------------------------------------------------------

/// Trình thông dịch/host: mã thật chạy là script hay tham số, nằm ngoài kiểm PE. Danh sách chặn
/// tối thiểu của ADR 0014 mục 2.2a; thêm mọi tên bắt đầu bằng `python` (`pythonw`, `python3`...).
pub const INTERPRETERS: &[&str] = &[
    "rundll32",
    "regsvr32",
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "msiexec",
    "conhost",
    "wsl",
    "bash",
    "node",
    "java",
    "javaw",
];

/// Exe là trình thông dịch/host (ADR 0014 mục 2.2a): tên file chữ thường, bỏ phần mở rộng cuối
/// (`file_stem`, mọi đuôi chứ không riêng `.exe`), thuộc [`INTERPRETERS`] hoặc bắt đầu `python`.
/// Không có tên file hay tên không phải Unicode hợp lệ → `true` (bảo thủ).
pub fn is_interpreter(exe: &Path) -> bool {
    let Some(stem) = exe.file_name().map(Path::new).and_then(Path::file_stem) else {
        return true;
    };
    let Some(stem) = stem.to_str() else {
        return true;
    };
    let stem = stem.to_lowercase();
    stem.is_empty() || stem.starts_with("python") || INTERPRETERS.contains(&stem.as_str())
}

// ---------------------------------------------------------------------------------------------
// Dòng lệnh (mục 2.1)
// ---------------------------------------------------------------------------------------------

/// Token **trông như đường dẫn** (ADR 0014 mục 2.1): chứa `:\`, `:/` hoặc `%`, hay bắt đầu bằng
/// `\\` hoặc `//`.
pub fn looks_like_path(s: &str) -> bool {
    s.contains(":\\")
        || s.contains(":/")
        || s.contains('%')
        || s.starts_with("\\\\")
        || s.starts_with("//")
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Tách **phần đối số** (sau tên chương trình) theo đúng quy tắc của `CommandLineToArgvW` (API thật
/// là chuẩn duy nhất, không theo quy tắc CRT): cách nhau bởi dấu cách/tab ngoài ngoặc; 2n dấu `\`
/// trước `"` → n dấu `\` và `"` mở/đóng ngoặc; 2n+1 dấu `\` trước `"` → n dấu `\` và `"` thường;
/// `\` khác giữ nguyên; một dãy `"` liền nhau đếm theo bộ ba (mỗi bộ ba ra một `"` thường), dãy
/// kết thúc ở trạng thái "vừa đóng" thì ra khỏi ngoặc. Ví dụ đo trên API thật: `"a"" b" c` →
/// `a"`, `b c`.
///
/// Kết quả bằng `CommandLineToArgvW("x " + s)[1..]` (test vi sai). Chứa NUL → `None` (API dừng ở
/// NUL, phần sau sẽ bị bỏ qua lặng lẽ).
pub fn split_args(s: &str) -> Option<Vec<String>> {
    let tokens = split_args_marked(s, &|_| false)?;
    Some(tokens.into_iter().map(|(t, _)| t).collect())
}

/// [`split_args`] kèm cờ cho mỗi đối số: `true` khi một ký tự nào đã đọc cho đối số đó (kể cả
/// `\` và `"` đã tiêu) có vị trí byte `i` trong `s` mà `from_env(i)`.
fn split_args_marked(s: &str, from_env: &dyn Fn(usize) -> bool) -> Option<Vec<(String, bool)>> {
    if s.contains('\0') {
        return None;
    }
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        while i < chars.len() && is_blank(chars[i].1) {
            i += 1;
        }
        if i >= chars.len() {
            return Some(out);
        }
        let mut cur = String::new();
        let mut env = false;
        let (mut backslashes, mut quotes) = (0usize, 0u32);
        while i < chars.len() {
            let (at, c) = chars[i];
            if is_blank(c) && quotes == 0 {
                break;
            }
            env |= from_env(at);
            match c {
                '\\' => {
                    cur.push('\\');
                    backslashes += 1;
                    i += 1;
                }
                '"' => {
                    if backslashes % 2 == 0 {
                        // 2n dấu `\` + `"`: n dấu `\`, `"` là dấu ngoặc.
                        cur.truncate(cur.len() - backslashes / 2);
                        quotes += 1;
                    } else {
                        // 2n+1 dấu `\` + `"`: n dấu `\` rồi `"` thường.
                        cur.truncate(cur.len() - backslashes / 2 - 1);
                        cur.push('"');
                    }
                    backslashes = 0;
                    i += 1;
                    while i < chars.len() && chars[i].1 == '"' {
                        env |= from_env(chars[i].0);
                        quotes += 1;
                        if quotes == 3 {
                            cur.push('"');
                            quotes = 0;
                        }
                        i += 1;
                    }
                    if quotes == 2 {
                        quotes = 0;
                    }
                }
                c => {
                    cur.push(c);
                    backslashes = 0;
                    i += 1;
                }
            }
        }
        out.push((cur, env));
    }
}

/// Tách cả dòng lệnh theo `CommandLineToArgvW`: tên chương trình trong ngoặc kép thì tới dấu `"`
/// kế tiếp (không xử lý `\`), không ngoặc thì tới dấu cách/tab đầu tiên; sau đó là
/// [`split_args`]. Khi `Some`, kết quả bằng `CommandLineToArgvW(cmd)` (test vi sai).
///
/// `None` (bảo thủ, bên gọi coi như không tách được) ở những chỗ API cho kết quả dễ hiểu sai:
/// rỗng (API trả đường dẫn của chính tiến trình), có NUL, bắt đầu bằng dấu cách/tab (API cho
/// tên chương trình rỗng), ngoặc của tên chương trình không đóng hoặc dính liền ký tự sau.
pub fn split_command_line(cmd: &str) -> Option<Vec<String>> {
    let (exe, rest) = split_exe(cmd)?;
    let mut out = vec![exe.to_string()];
    out.extend(split_args(rest)?);
    Some(out)
}

/// Tên chương trình và phần đối số còn lại (đuôi của `cmd`) theo [`split_command_line`].
fn split_exe(cmd: &str) -> Option<(&str, &str)> {
    if cmd.is_empty() || cmd.contains('\0') || cmd.starts_with(is_blank) {
        return None;
    }
    Some(match cmd.strip_prefix('"') {
        Some(inner) => {
            let end = inner.find('"')?;
            let rest = &inner[end + 1..];
            if rest.chars().next().is_some_and(|c| !is_blank(c)) {
                return None;
            }
            (&inner[..end], rest)
        }
        None => {
            let end = cmd.find(is_blank).unwrap_or(cmd.len());
            (&cmd[..end], &cmd[end..])
        }
    })
}

/// Một đối số theo quy tắc ngược của `CommandLineToArgvW` (ADR 0014 mục 2.1): rỗng → `""`; không
/// có dấu cách, tab, `"` → giữ nguyên (`\` là ký tự thường); còn lại → bọc `"…"`, trong đó n dấu
/// `\` đứng trước `"` thành 2n+1 dấu `\` rồi `"`, n dấu `\` ở cuối thành 2n dấu `\` trước ngoặc
/// đóng, `\` khác giữ nguyên.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Ghép các đối số thành chuỗi đối số (ngược của [`split_args`]).
pub fn join_args(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Dòng lệnh đầy đủ: exe luôn trong ngoặc kép (đường dẫn Windows không chứa `"`), rồi từng token
/// theo [`quote_arg`]. [`split_command_line`] tách lại ra đúng exe và token.
pub fn build_command_line(exe: &Path, tokens: &[String]) -> String {
    let mut s = format!("\"{}\"", exe.display());
    for t in tokens {
        s.push(' ');
        s.push_str(&quote_arg(t));
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Chuẩn hóa đường dẫn và "trỏ vào thư mục cài" (mục 2.4): mặc định chặn
// ---------------------------------------------------------------------------------------------

fn env_lookup(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Thay `%TÊN%` bằng `lookup(TÊN)`, **một lượt** (giá trị thay vào không được giải tiếp); biến
/// không có giữ nguyên (cả hai dấu `%`).
fn expand_env(s: &str, lookup: Lookup<'_>) -> String {
    expand_env_marked(s, lookup).0
}

/// Như [`expand_env`], kèm cờ cho **từng byte** của kết quả: `true` khi byte đó đến từ giá trị
/// một biến thay vào (để biết đối số nào do biến tạo ra, và biến có làm xuất hiện `"` không).
fn expand_env_marked(s: &str, lookup: Lookup<'_>) -> (String, Vec<bool>) {
    fn push(out: &mut (String, Vec<bool>), t: &str, from_env: bool) {
        out.0.push_str(t);
        out.1.resize(out.0.len(), from_env);
    }
    let mut out = (String::with_capacity(s.len()), Vec::with_capacity(s.len()));
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        push(&mut out, &rest[..i], false);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) if j > 0 => {
                match lookup(&after[..j]) {
                    Some(v) => push(&mut out, &v, true),
                    None => push(&mut out, &rest[i..i + j + 2], false),
                }
                rest = &after[j + 1..];
            }
            _ => {
                push(&mut out, "%", false);
                rest = after;
            }
        }
    }
    push(&mut out, rest, false);
    out
}

/// Có ký tự điều khiển (trừ tab, là dấu phân cách đối số). Chuỗi thô có ký tự này thì coi như
/// trỏ vào, kiểm **trước** mọi bước cắt khoảng trắng (Codex lượt 4: `trim()` xóa `\r` rồi mới
/// kiểm).
fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control() && c != '\t')
}

/// Lượt giải biến làm xuất hiện dấu `"` (không có ở vị trí đó trong chuỗi gốc): cách tách
/// đối số đã đổi, coi như trỏ vào (như biến làm xuất hiện tiền tố thiết bị).
fn env_added_quote(expanded: &str, marks: &[bool]) -> bool {
    expanded.char_indices().any(|(i, c)| c == '"' && marks[i])
}

/// Bỏ **một** cặp ngoặc kép bao ngoài.
fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s)
}

/// Tên thiết bị DOS: Win32 đổi `X:\…\CON` thành `\\.\CON` (`GetFullPathNameW` không còn là phép
/// đồng nhất).
const DOS_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2", "LPT3",
    "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// Một thành phần ở **dạng thường**: không rỗng, không `.`/`..`, không tận cùng bằng dấu chấm
/// hay dấu cách, không `:` (ADS), không `~` (tên 8.3), không ký tự điều khiển (mọi
/// `char::is_control`: C0, DEL, C1) hay `<>"|?*`, không phải tên thiết bị DOS (kể cả có đuôi:
/// `nul.txt`).
fn normal_component(p: &str) -> bool {
    let stem = p.split('.').next().unwrap_or(p).trim_end_matches(' ');
    !p.is_empty()
        && !p.ends_with(['.', ' '])
        && !p
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '~'))
        && !DOS_DEVICES.iter().any(|d| d.eq_ignore_ascii_case(stem))
}

/// Dạng chuẩn của một đường dẫn (ADR 0014 mục 2.4) với biến môi trường của tiến trình. Xem
/// [`normalize_path_with`].
pub fn normalize_path(raw: &str) -> Option<Vec<String>> {
    normalize_path_with(raw, &env_lookup)
}

/// Dạng chuẩn của một đường dẫn ở **dạng thường**; mọi dạng khác → `None` (mặc định chặn: bên
/// gọi coi như "trỏ vào" hoặc "không đạt"). Bỏ một cặp ngoặc kép bao ngoài, giải `%VAR%` **một
/// lượt** bằng `env`, rồi chuỗi phải:
/// - bắt đầu bằng `X:\` (X là chữ cái), chỉ dùng `\` (có `/` → `None`); vì vậy không có tiền tố
///   thiết bị (`\\?\`, `\??\`, `\\.\`, `//?/`, `//./`…) và không phải UNC (`\\máy\chia-sẻ`);
/// - không còn `%` (biến lồng, biến chưa định nghĩa), không có NUL;
/// - mọi thành phần ở dạng thường ([`normal_component`]); được phép đúng một `\` cuối.
///
/// Kết quả: phần tử đầu là `X:`, sau đó các thành phần, **giữ nguyên chữ gốc** (dùng để mở). So
/// sánh luôn qua [`within`] (bậc chặt của `tos_model::name`, theo thành phần). Với dạng thường,
/// `GetFullPathNameW` là phép đồng nhất (test vi sai), nên không cần gọi nó hay
/// `GetLongPathNameW` trong đường quyết định.
pub fn normalize_path_with(raw: &str, env: Lookup<'_>) -> Option<Vec<String>> {
    normal_form(&expand_env(unquote(raw), env))
}

/// Kiểm dạng thường của một chuỗi **đã** giải biến (không giải lại).
fn normal_form(s: &str) -> Option<Vec<String>> {
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    if s.contains(['/', '%', '\0']) {
        return None;
    }
    let rest = &s[3..];
    if rest.starts_with('\\') {
        return None;
    }
    let rest = rest.strip_suffix('\\').unwrap_or(rest);
    let mut out = vec![s[..2].to_string()];
    if !rest.is_empty() {
        for p in rest.split('\\') {
            if !normal_component(p) {
                return None;
            }
            out.push(p.to_string());
        }
    }
    Some(out)
}

/// `path` nằm trong hoặc bằng `dir` (cả hai ở dạng thường), so **theo thành phần** (không so
/// tiền tố chuỗi: `C:\Apple` không nằm trong `C:\App`), bậc **chặt** của `tos_model::name`
/// ([`eq_name`], như bảng hoa/thường NTFS): dùng ở chỗ "khớp = cấp lòng tin" (P6-3).
fn within(path: &[String], dir: &[String]) -> bool {
    path.len() >= dir.len() && path.iter().zip(dir).all(|(a, b)| eq_name(a, b))
}

/// Như [`within`], bậc **lỏng** ([`eq_name_loose`]): dùng ở chỗ "khớp = chặn" (`points_into*`:
/// trỏ vào thư mục cài thì giữ bản ghi, không gỡ), để không bỏ sót tên NTFS coi là một (`ᾀ`/`ᾈ`).
fn within_loose(path: &[String], dir: &[String]) -> bool {
    path.len() >= dir.len() && path.iter().zip(dir).all(|(a, b)| eq_name_loose(a, b))
}

/// Đường dẫn tuyệt đối dựng lại từ các thành phần (chữ gốc).
fn joined(comps: &[String]) -> String {
    let mut s = comps[0].clone();
    s.push('\\');
    s.push_str(&comps[1..].join("\\"));
    s
}

/// Có tham chiếu biến `%TÊN%` (hai dấu `%` bao một tên không rỗng).
fn has_env_ref(t: &str) -> bool {
    let parts: Vec<&str> = t.split('%').collect();
    parts.len() >= 3 && parts[1..parts.len() - 1].iter().any(|p| !p.is_empty())
}

/// Bắt đầu bằng `X:` (X là chữ cái), sau khi bỏ một cặp ngoặc kép: cả đường dẫn tương đối theo
/// ổ (`C:App.exe`, thư mục hiện tại của ổ C).
fn drive_prefixed(s: &str) -> bool {
    let b = unquote(s).as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Đối số cần xét khi hỏi "trỏ vào" (một bộ nhận diện cho đối số dòng lệnh, chuỗi đối số của
/// task, `Parameters` và token chữ của phần quyền cao): chứa `:\`, `:/` hay `\`, bắt đầu bằng
/// `\\` hay `//`, có tham chiếu biến `%TÊN%`, hoặc bắt đầu bằng `X:` — chính token hay phần
/// sau dấu `=` đầu tiên (`/out=C:App.log`). Riêng `%` chỉ tính khi là tham chiếu biến: `50%` là
/// chữ, không thể là đường dẫn.
fn path_like_arg(t: &str) -> bool {
    t.contains(":\\")
        || t.contains(":/")
        || t.starts_with("\\\\")
        || t.starts_with("//")
        || t.contains('\\')
        || has_env_ref(t)
        || drive_prefixed(t)
        || t.split_once('=').is_some_and(|(_, v)| drive_prefixed(v))
}

/// Một đối số (đã giải biến) trỏ vào `dir`: đối số cần xét ([`path_like_arg`], hay có phần do
/// biến môi trường tạo ra: `from_env`) mà không ở dạng thường, hoặc ở dạng thường và nằm trong
/// `dir`.
fn arg_points_into(t: &str, from_env: bool, dir: &[String]) -> bool {
    (from_env || path_like_arg(t)) && normal_form(unquote(t)).is_none_or(|c| within_loose(&c, dir))
}

/// Một đường dẫn đơn (không tách: `C:\Other App\tool.exe` là một đường dẫn) trỏ vào (nằm dưới
/// hoặc bằng) `install_dir`. `path` hay `install_dir` không ở dạng thường → `true`.
pub fn points_into_path(path: &str, install_dir: &str) -> bool {
    points_into_path_with(path, install_dir, &env_lookup)
}

/// [`points_into_path`] với `env` tiêm vào.
pub fn points_into_path_with(path: &str, install_dir: &str, env: Lookup<'_>) -> bool {
    let Some(dir) = normalize_path_with(install_dir, env) else {
        return true;
    };
    has_control(path) || normalize_path_with(path, env).is_none_or(|c| within_loose(&c, &dir))
}

/// Chuỗi đối số (task `Arguments`) có một đối số trỏ vào `install_dir`: giải biến **một lượt** cho
/// cả chuỗi, tách theo [`split_args`], rồi xét từng đối số ([`arg_points_into`]; đối số có phần
/// do biến tạo ra luôn được xét). `true` khi không tách được, `install_dir` không ở dạng thường,
/// chuỗi thô có ký tự điều khiển (trừ tab), hay biến làm xuất hiện dấu `"`.
pub fn points_into_args(args: &str, install_dir: &str) -> bool {
    points_into_args_with(args, install_dir, &env_lookup)
}

/// [`points_into_args`] với `env` tiêm vào.
pub fn points_into_args_with(args: &str, install_dir: &str, env: Lookup<'_>) -> bool {
    let Some(dir) = normalize_path_with(install_dir, env) else {
        return true;
    };
    if has_control(args) {
        return true;
    }
    let (s, marks) = expand_env_marked(args, env);
    if env_added_quote(&s, &marks) {
        return true;
    }
    let Some(tokens) = split_args_marked(&s, &|i| marks[i]) else {
        return true;
    };
    tokens.iter().any(|(t, e)| arg_points_into(t, *e, &dir))
}

/// ImagePath như SCM dùng: bỏ dấu cách/tab hai đầu (chỉ hai ký tự này), `\SystemRoot\` →
/// `%SystemRoot%\`, giải biến môi trường **một lượt** cho cả dòng (các token sau đó không giải
/// lại; còn `%` → không ở dạng thường → coi như trỏ vào). Trả kèm cờ byte của
/// [`expand_env_marked`].
fn prepare_command(raw: &str, env: Lookup<'_>) -> (String, Vec<bool>) {
    let s = raw.trim_matches(is_blank);
    let s = match s.get(..12) {
        Some(head) if head.eq_ignore_ascii_case(r"\SystemRoot\") => {
            format!(r"%SystemRoot%\{}", &s[12..])
        }
        _ => s.to_string(),
    };
    expand_env_marked(&s, env)
}

/// Dòng lệnh (ImagePath của service) trỏ vào `install_dir`. `true` khi:
/// - `install_dir` không ở dạng thường, hay không tách được dòng lệnh ([`split_command_line`]);
/// - dòng thô có ký tự điều khiển (trừ tab), kiểm trước khi cắt khoảng trắng; hay biến làm xuất
///   hiện dấu `"`;
/// - exe không ở dạng thường hoặc nằm trong `install_dir`;
/// - dòng lệnh không ngoặc: một tiền tố tới dấu cách/tab mà `CreateProcess` sẽ thử không ở dạng
///   thường hoặc nằm trong `install_dir`;
/// - một đối số trỏ vào ([`arg_points_into`]).
///
/// Với exe có ngoặc, kết quả cho exe bằng [`points_into_path`] trên cùng đường dẫn (cùng một lượt
/// giải biến).
pub fn points_into_command(cmdline: &str, install_dir: &str) -> bool {
    points_into_command_with(cmdline, install_dir, &env_lookup)
}

/// [`points_into_command`] với `env` tiêm vào.
pub fn points_into_command_with(cmdline: &str, install_dir: &str, env: Lookup<'_>) -> bool {
    let Some(dir) = normalize_path_with(install_dir, env) else {
        return true;
    };
    if has_control(cmdline) {
        return true;
    }
    let (cmd, marks) = prepare_command(cmdline, env);
    if env_added_quote(&cmd, &marks) {
        return true;
    }
    let Some((exe, rest)) = split_exe(&cmd) else {
        return true;
    };
    let off = cmd.len() - rest.len();
    let Some(tokens) = split_args_marked(rest, &|i| marks[off + i]) else {
        return true;
    };
    let inside = |p: &str| normal_form(p).is_none_or(|c| within_loose(&c, &dir));
    if inside(exe) {
        return true;
    }
    if !cmd.starts_with('"') {
        // Mọi tiền tố `CreateProcess` có thể thử; tiền tố không ở dạng thường cũng tính (mặc định
        // chặn). Tiền tố tận cùng bằng khoảng trắng (hai dấu cách liền) trùng tiền tố trước nó.
        let mut prefixes = cmd
            .char_indices()
            .filter(|(_, c)| is_blank(*c))
            .map(|(i, _)| &cmd[..i])
            .filter(|p| !p.ends_with(is_blank))
            .chain([cmd.as_str()]);
        if prefixes.any(inside) {
            return true;
        }
    }
    tokens.iter().any(|(t, e)| arg_points_into(t, *e, &dir))
}

// ---------------------------------------------------------------------------------------------
// Đường dẫn theo vai trò (mục 2.2)
// ---------------------------------------------------------------------------------------------

/// Vai trò của một đường dẫn trong payload (ADR 0014 mục 2.2, bảng "Đường dẫn theo vai trò").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Mã chạy: exe của service/action task/đích shortcut, `InprocServer32`, `LocalServer32`,
    /// `shell\…\command`. File trong `app_files`, dưới thư mục cài, là PE, một liên kết cứng.
    Code,
    /// `TypeLib\…\win32`/`win64`: file trong `app_files`, dưới thư mục cài, một liên kết cứng;
    /// không cần là PE (là PE thì trả kiến trúc).
    TypeLib,
    /// Biểu tượng shortcut, `DefaultIcon`: file trong `app_files`, dưới thư mục cài.
    Resource,
    /// `working_dir`, `HELPDIR`: thư mục thật, bằng hoặc dưới thư mục cài.
    Dir,
    /// Token đối số `path`: giải được, tồn tại, không qua liên kết. Phạm vi thư mục cài cho phần
    /// chạy quyền cao kiểm ở [`elevated_args_ok`].
    ArgPath,
}

/// Thông tin header PE đọc từ chính handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeInfo {
    /// `IMAGE_FILE_HEADER.Machine` (`0x8664` x64, `0x14c` x86, `0xAA64` ARM64).
    pub machine: u16,
}

/// Kết quả đạt của [`check_role`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleOk {
    /// `Code`: luôn `Some`; `TypeLib`: `Some` nếu là PE; vai trò khác: `None`.
    pub pe: Option<PeInfo>,
}

/// Lý do không đạt của [`check_role`]; bên gọi đổi thành `Failed` (mục 2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RoleError {
    /// Không thuộc `app_files`, hoặc không có trên đĩa (hay sai loại file/thư mục).
    #[error("tệp chương trình chưa được chép")]
    NotCopied,
    /// Không nằm dưới thư mục cài, hoặc không chuẩn hóa được.
    #[error("đường dẫn ngoài thư mục cài")]
    OutsideInstall,
    /// Một cấp trên đường (từ gốc ổ) là liên kết/reparse point.
    #[error("đường dẫn đi qua liên kết (junction/symlink)")]
    Reparse,
    /// Đọc được phần đầu nhưng không phải tệp chương trình Windows (PE).
    #[error("tệp không phải chương trình Windows")]
    NotPe,
    /// Có chữ ký PE nhưng header bị cụt.
    #[error("phần đầu tệp chương trình bị hỏng")]
    BadHeader,
    /// Lỗi khi mở/đọc (bảo thủ: không đạt).
    #[error("không đọc được tệp")]
    Io,
    /// Tệp có hơn một liên kết cứng (có thể bị thay qua tên khác).
    #[error("tệp chương trình có nhiều liên kết cứng")]
    MultiLink,
}

/// Header PE: `MZ`, `e_lfanew` (offset `0x3C`) trỏ tới `PE\0\0`, rồi `Machine`. `Ok(None)` = đọc
/// được nhưng không phải PE (kể cả file quá ngắn); chữ ký PE có mà thiếu `Machine` → `BadHeader`;
/// lỗi I/O khác → `Io`.
fn pe_machine<R: Read + Seek>(f: &mut R) -> Result<Option<u16>, RoleError> {
    fn read<R: Read>(f: &mut R, buf: &mut [u8]) -> Result<bool, RoleError> {
        match f.read_exact(buf) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
            Err(_) => Err(RoleError::Io),
        }
    }
    let mut dos = [0u8; 64];
    if !read(f, &mut dos)? || dos[..2] != *b"MZ" {
        return Ok(None);
    }
    let offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]);
    if !(4..=0x1000_0000).contains(&offset) {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(offset.into()))
        .map_err(|_| RoleError::Io)?;
    let mut sig = [0u8; 4];
    if !read(f, &mut sig)? || sig != *b"PE\0\0" {
        return Ok(None);
    }
    let mut machine = [0u8; 2];
    if !read(f, &mut machine)? {
        return Err(RoleError::BadHeader);
    }
    Ok(Some(u16::from_le_bytes(machine)))
}

/// Có header PE hợp lệ (xem [`pe_machine`]). Chỉ test dùng: đường áp đi qua [`check_role`].
#[cfg(test)]
pub(crate) fn is_pe<R: Read + Seek>(f: &mut R) -> bool {
    matches!(pe_machine(f), Ok(Some(_)))
}

/// Dạng so của một mục `app_files`: bỏ `\\?\`, `/` → `\`, **giữ nguyên chữ** (chỉ để so bằng
/// [`eq_name`], không để mở). `app_files` cũ đã chữ thường Unicode vẫn so được theo hướng an toàn:
/// `kapp.exe` (hạ từ `\u{212A}app.exe`) hay `i̇app` (hạ từ `İApp`) khác tên thật → `NotCopied`.
fn file_key(raw: &str) -> String {
    let s = raw.replace('/', "\\");
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// `(gốc ổ, phần còn lại)` để mở từng cấp từ gốc ổ.
fn volume_parts(comps: &[String]) -> Option<(PathBuf, PathBuf)> {
    split_volume(Path::new(&joined(comps))).ok()
}

fn role_error(e: &WinError) -> RoleError {
    match e {
        WinError::Invalid(_) => RoleError::Reparse,
        WinError::Io { source, .. } if source.kind() == ErrorKind::NotFound => RoleError::NotCopied,
        _ => RoleError::Io,
    }
}

fn link_count(f: &File) -> Result<u32, RoleError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: open file handle; `info` is a valid out-pointer.
    unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) }
        .map_err(|_| RoleError::Io)?;
    Ok(info.nNumberOfLinks)
}

/// Phần thuần (không đụng đĩa) của [`check_role`]: chuẩn hóa → dưới `install_dir` theo thành phần
/// (trừ `ArgPath`; `Dir` tính cả chính nó) → thuộc `app_files` (`Code`, `TypeLib`, `Resource`).
/// Trả các thành phần đã chuẩn hóa. Bản giả Task Scheduler trong test dùng chung phần này để chỉ
/// giả phần đọc đĩa.
pub(crate) fn role_scope(
    path: &Path,
    role: Role,
    app_files: &BTreeSet<String>,
    install_dir: &str,
) -> Result<Vec<String>, RoleError> {
    let raw = path.to_str().ok_or(RoleError::OutsideInstall)?;
    let comps = normalize_path(raw).ok_or(RoleError::OutsideInstall)?;
    if role != Role::ArgPath {
        let dir = normalize_path(install_dir).ok_or(RoleError::OutsideInstall)?;
        let inside = within(&comps, &dir) && (role == Role::Dir || comps.len() > dir.len());
        if !inside {
            return Err(RoleError::OutsideInstall);
        }
    }
    let wanted = [file_key(raw), file_key(&joined(&comps))];
    if matches!(role, Role::Code | Role::TypeLib | Role::Resource)
        && !app_files.iter().any(|k| {
            let k = file_key(k);
            wanted.iter().any(|w| eq_name(w, &k))
        })
    {
        return Err(RoleError::NotCopied);
    }
    Ok(comps)
}

/// Kiểm một đường dẫn đã giải trên máy đích theo vai trò (ADR 0014 mục 2.2).
///
/// Thứ tự: chuẩn hóa ([`normalize_path`]) → dưới `install_dir` theo thành phần (trừ `ArgPath`;
/// `Dir` tính cả chính nó) → thuộc `app_files` (`Code`, `TypeLib`, `Resource`) → mở từng cấp từ
/// **gốc ổ** không qua liên kết (`nofollow`), nên junction ở thư mục cài hay tổ tiên bị bắt →
/// `Code`/`TypeLib`: đúng một liên kết cứng, đọc header PE từ chính handle.
pub fn check_role(
    path: &Path,
    role: Role,
    app_files: &BTreeSet<String>,
    install_dir: &str,
) -> Result<RoleOk, RoleError> {
    let comps = role_scope(path, role, app_files, install_dir)?;
    let (root, rel) = volume_parts(&comps).ok_or(RoleError::OutsideInstall)?;
    let none = RoleOk { pe: None };
    match role {
        Role::Code | Role::TypeLib => {
            let mut f = open_beneath(&root, &rel, Open::File, FILE_READ_DATA, FILE_SHARE_READ)
                .map_err(|e| role_error(&e))?;
            if link_count(&f)? != 1 {
                return Err(RoleError::MultiLink);
            }
            match pe_machine(&mut f)? {
                Some(machine) => Ok(RoleOk {
                    pe: Some(PeInfo { machine }),
                }),
                None if role == Role::TypeLib => Ok(none),
                None => Err(RoleError::NotPe),
            }
        }
        _ => {
            let stat = stat_beneath(&root, &rel).map_err(|e| role_error(&e))?;
            match (role, stat) {
                (_, Some(Stat::Link)) => Err(RoleError::Reparse),
                (Role::Resource, Some(Stat::File(_)))
                | (Role::Dir, Some(Stat::Dir(_)))
                | (Role::ArgPath, Some(Stat::File(_) | Stat::Dir(_))) => Ok(none),
                _ => Err(RoleError::NotCopied),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Phần chạy quyền cao: đối số, Parameters (mục 2.2a)
// ---------------------------------------------------------------------------------------------

/// Một token đối số đã giải trên máy đích: applier tự giải `LogicalPath` bằng `ctx.resolve`, guard
/// chỉ kiểm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedArg<'a> {
    Text(&'a str),
    Path(&'a Path),
}

/// Đối số của phần chạy quyền cao (ADR 0014 mục 2.2a): token `Path` nằm dưới (hoặc bằng)
/// `install_dir` theo thành phần; token `Text` không [`looks_like_path`], không là đối số cần xét
/// (`path_like_arg`, gồm `C:App.exe`) và không có ký tự điều khiển (trừ tab). Không đạt → lý do
/// tiếng Việt (không có giá trị đối số).
pub fn elevated_args_ok(args: &[ResolvedArg<'_>], install_dir: &str) -> Result<(), &'static str> {
    let dir = normalize_path(install_dir).ok_or("thư mục cài không hợp lệ")?;
    for a in args {
        match a {
            ResolvedArg::Text(t) if looks_like_path(t) || path_like_arg(t) || has_control(t) => {
                return Err("một đối số dạng chữ trông như đường dẫn");
            }
            ResolvedArg::Text(_) => {}
            ResolvedArg::Path(p) => {
                let inside = p
                    .to_str()
                    .and_then(normalize_path)
                    .is_some_and(|c| within(&c, &dir));
                if !inside {
                    return Err("một đối số đường dẫn nằm ngoài thư mục cài");
                }
            }
        }
    }
    Ok(())
}

/// Giá trị chuỗi `Parameters` của service (REG_SZ, REG_EXPAND_SZ, từng chuỗi của REG_MULTI_SZ;
/// ADR 0014 mục 2.2a gạch 5): chuỗi [`looks_like_path`] hay là đối số cần xét (`path_like_arg`,
/// cùng bộ nhận diện với đối số; gồm `C:App.exe`) phải chuẩn hóa được **và** nằm dưới (hoặc bằng)
/// `install_dir`; chuỗi có ký tự điều khiển (trừ tab) không đạt.
pub fn elevated_params_ok(values: &[&str], install_dir: &str) -> Result<(), &'static str> {
    let dir = normalize_path(install_dir).ok_or("thư mục cài không hợp lệ")?;
    let ok = values.iter().all(|v| {
        !has_control(v)
            && (!(looks_like_path(v) || path_like_arg(v))
                || normalize_path(v).is_some_and(|c| within(&c, &dir)))
    });
    ok.then_some(())
        .ok_or("một giá trị cấu hình trỏ ra ngoài thư mục cài")
}

/// Mục cài đặt là "phần chạy quyền cao" (ADR 0014 mục 2.2a, 2.9), để lõi chặn gói không mã hóa
/// mà không phải hiểu payload:
/// - service: luôn `true`;
/// - scheduled task: principal `system`/`local_service`/`network_service` hoặc
///   `run_level = highest`; payload hỏng (không đọc được hay không qua `validate`) → `true`;
/// - class_registration: `scope = machine` (COM của máy chạy trong mọi tiến trình, kể cả tiến
///   trình admin); payload hỏng (không đọc được hay không qua `validate`) → `true`;
/// - shortcut và loại khác: `false`.
pub fn runs_elevated(item: &SettingItem) -> bool {
    match item.kind {
        SettingKind::Service => true,
        SettingKind::ScheduledTask => match TaskPayload::deserialize(&item.payload) {
            Ok(p) if p.validate().is_ok() => super::task::runs_elevated(&p),
            _ => true,
        },
        SettingKind::ClassRegistration => {
            match super::classes::ClassPayload::deserialize(&item.payload) {
                Ok(p) if p.validate().is_ok() => super::classes::runs_elevated(&p),
                _ => true,
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// ACL cây chương trình và tổ tiên (mục 2.2a)
// ---------------------------------------------------------------------------------------------

/// SID tin cậy: SYSTEM, Administrators, TrustedInstaller.
pub const TRUSTED_SIDS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
/// `CREATOR OWNER`, `CREATOR GROUP`: ACE chỉ kế thừa của chúng bỏ qua.
const CREATOR_SIDS: [&str; 2] = ["S-1-3-0", "S-1-3-1"];
/// `INHERIT_ONLY_ACE`.
const INHERIT_ONLY: u8 = 0x08;
/// Trần duyệt cây (tính cả thư mục cài).
pub(crate) const MAX_TREE_ITEMS: usize = 100_000;

/// `FILE_WRITE_DATA`/`ADD_FILE`, `FILE_APPEND_DATA`/`ADD_SUBDIRECTORY`, `FILE_WRITE_EA`,
/// `FILE_DELETE_CHILD`, `FILE_WRITE_ATTRIBUTES`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`.
const TREE_DENIED: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000;
/// Tổ tiên: chỉ quyền thay/đổi tên một thành phần: `DELETE`, `FILE_DELETE_CHILD`, `WRITE_DAC`,
/// `WRITE_OWNER` (`GENERIC_ALL` qua ánh xạ).
const ANCESTOR_DENIED: u32 = 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000;
const READ_CONTROL: u32 = 0x2_0000;
const FILE_LIST_DIRECTORY: u32 = 0x1;
const FILE_READ_DATA: u32 = 0x1;
const FILE_SHARE_READ: u32 = 0x1;

/// Luật quyết định kết quả kiểm ACL (không chứa đường dẫn, ADR 0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclRule {
    /// Đạt.
    Pass,
    /// DACL null hoặc không có: ai cũng toàn quyền.
    NullDacl,
    /// Chủ sở hữu ngoài tập tin cậy (chủ sở hữu có quyền ngầm đổi DACL).
    Owner,
    /// Cây chương trình: ACE cho phép SID ngoài tập tin cậy ghi/xóa/đổi quyền.
    WriteAce,
    /// Tổ tiên: ACE cho phép SID ngoài tập tin cậy xóa/đổi tên/đổi quyền.
    AncestorAce,
    /// ACE loại không biết (không phải allow/deny thường, object, callback).
    UnknownAce,
    /// Có reparse point (junction, symlink...) trên đường hoặc trong cây.
    Reparse,
    /// Cây quá [`MAX_TREE_ITEMS`] mục.
    TooMany,
    /// Thư mục cài không nằm hẳn dưới gốc `ProgramFiles`/`ProgramFilesX86`.
    NotUnderProgramFiles,
    /// Lỗi khi mở/đọc/liệt kê.
    ReadError,
}

/// Kết quả [`program_tree_secure`]; `rule` là luật quyết định (`Pass` khi đạt).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AclVerdict {
    pub secure: bool,
    pub rule: AclRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AceKind {
    /// Mọi loại allow: thường, object, callback, callback-object.
    Allow,
    /// Mọi loại deny: bỏ qua (không cộng điểm).
    Deny,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Ace {
    kind: AceKind,
    sid: String,
    mask: u32,
    flags: u8,
}

/// Mô tả ACL của một đối tượng, đủ cho luật (hàm thuần, test không cần file).
#[derive(Clone, Debug, PartialEq, Eq)]
struct AclDesc {
    owner: Option<String>,
    /// `None` = DACL null hoặc không có.
    dacl: Option<Vec<Ace>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Tree,
    Ancestor,
}

/// Ánh xạ `GENERIC_*` sang `FILE_GENERIC_*`/`FILE_ALL_ACCESS`.
fn map_generic(mask: u32) -> u32 {
    let mut m = mask & 0x0FFF_FFFF;
    if mask & 0x8000_0000 != 0 {
        m |= 0x12_0089; // FILE_GENERIC_READ
    }
    if mask & 0x4000_0000 != 0 {
        m |= 0x12_0116; // FILE_GENERIC_WRITE
    }
    if mask & 0x2000_0000 != 0 {
        m |= 0x12_00A0; // FILE_GENERIC_EXECUTE
    }
    if mask & 0x1000_0000 != 0 {
        m |= 0x1F_01FF; // FILE_ALL_ACCESS
    }
    m
}

/// Luật ACL (ADR 0014 mục 2.2a, W0 mục 12) trên mô tả ACL: DACL null → `NullDacl`; chủ sở hữu
/// ngoài `trusted` → `Owner`; ACE loại không biết → `UnknownAce`; deny bỏ qua; ACE chỉ kế thừa
/// của `CREATOR OWNER`/`CREATOR GROUP` bỏ qua (ACE chỉ kế thừa khác vẫn xét); ACE allow cho SID
/// ngoài `trusted` có quyền cấm của `scope` (sau ánh xạ `GENERIC_*`) → `WriteAce`/`AncestorAce`.
fn judge_acl(d: &AclDesc, scope: Scope, trusted: &[&str]) -> AclRule {
    let Some(dacl) = &d.dacl else {
        return AclRule::NullDacl;
    };
    let is_trusted = |sid: &str| trusted.iter().any(|t| t.eq_ignore_ascii_case(sid));
    if !d.owner.as_deref().is_some_and(is_trusted) {
        return AclRule::Owner;
    }
    let (denied, rule) = match scope {
        Scope::Tree => (TREE_DENIED, AclRule::WriteAce),
        Scope::Ancestor => (ANCESTOR_DENIED, AclRule::AncestorAce),
    };
    for ace in dacl {
        match ace.kind {
            AceKind::Deny => continue,
            AceKind::Unknown => return AclRule::UnknownAce,
            AceKind::Allow => {}
        }
        if ace.flags & INHERIT_ONLY != 0 && CREATOR_SIDS.contains(&ace.sid.as_str()) {
            continue;
        }
        if !is_trusted(&ace.sid) && map_generic(ace.mask) & denied != 0 {
            return rule;
        }
    }
    AclRule::Pass
}

/// SID nhị phân → `S-1-…`; `None` nếu hỏng hay thiếu byte.
fn parse_sid(b: &[u8]) -> Option<String> {
    let n = usize::from(*b.get(1)?);
    if *b.first()? != 1 || n > 15 || b.len() < 8 + 4 * n {
        return None;
    }
    let auth = b[2..8].iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let mut s = if auth < (1 << 32) {
        format!("S-1-{auth}")
    } else {
        format!("S-1-0x{auth:012X}")
    };
    let (subs, _) = b[8..8 + 4 * n].as_chunks::<4>();
    for sub in subs {
        s.push_str(&format!("-{}", u32::from_le_bytes(*sub)));
    }
    Some(s)
}

/// ACL nhị phân (`ACL` + các ACE) → danh sách ACE; `None` nếu hỏng.
fn parse_acl(b: &[u8]) -> Option<Vec<Ace>> {
    let size = usize::from(u16::from_le_bytes([*b.get(2)?, *b.get(3)?]));
    let count = u16::from_le_bytes([*b.get(4)?, *b.get(5)?]);
    if size < 8 || size > b.len() {
        return None;
    }
    let b = &b[..size];
    let u32_at = |s: &[u8], o: usize| {
        s.get(o..o + 4)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
    };
    let mut off = 8;
    let mut out = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let h = b.get(off..off + 4)?;
        let (kind, flags, len) = (h[0], h[1], usize::from(u16::from_le_bytes([h[2], h[3]])));
        if len < 4 {
            return None;
        }
        let body = b.get(off..off + len)?;
        let ace = match kind {
            // ACCESS_{ALLOWED,DENIED}_ACE, ..._CALLBACK_ACE: header, mask, SID.
            0 | 1 | 9 | 10 => Ace {
                kind: if kind == 0 || kind == 9 {
                    AceKind::Allow
                } else {
                    AceKind::Deny
                },
                mask: u32_at(body, 4)?,
                sid: parse_sid(body.get(8..)?)?,
                flags,
            },
            // ..._OBJECT_ACE, ..._CALLBACK_OBJECT_ACE: header, mask, cờ, GUID tùy cờ, SID.
            5 | 6 | 11 | 12 => {
                let object_flags = u32_at(body, 8)?;
                let mut at = 12;
                if object_flags & 1 != 0 {
                    at += 16;
                }
                if object_flags & 2 != 0 {
                    at += 16;
                }
                Ace {
                    kind: if kind == 5 || kind == 11 {
                        AceKind::Allow
                    } else {
                        AceKind::Deny
                    },
                    mask: u32_at(body, 4)?,
                    sid: parse_sid(body.get(at..)?)?,
                    flags,
                }
            }
            _ => Ace {
                kind: AceKind::Unknown,
                sid: String::new(),
                mask: 0,
                flags,
            },
        };
        out.push(ace);
        off += len;
    }
    Some(out)
}

/// Chủ sở hữu và DACL của một security descriptor.
///
/// # Safety
/// `sd` phải là security descriptor hợp lệ, còn sống suốt lời gọi.
unsafe fn desc_of(sd: PSECURITY_DESCRIPTOR) -> Option<AclDesc> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
    // SAFETY: the caller guarantees `sd`; out-pointers are locals.
    unsafe {
        GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted).ok()?;
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted).ok()?;
    }
    let owner = if owner.is_invalid() {
        None
    } else {
        // SAFETY: `owner` points into `sd` (alive per the caller); it is validated before its
        // length is read, and the slice covers exactly that length.
        let bytes = unsafe {
            if !IsValidSid(owner).as_bool() {
                return None;
            }
            std::slice::from_raw_parts(
                owner.0.cast::<u8>().cast_const(),
                GetLengthSid(owner) as usize,
            )
        };
        Some(parse_sid(bytes)?)
    };
    let dacl = if !present.as_bool() || dacl.is_null() {
        None
    } else {
        // SAFETY: non-null ACL inside `sd`; `AclSize` is the byte size of the whole ACL.
        let bytes = unsafe {
            std::slice::from_raw_parts(dacl.cast::<u8>().cast_const(), usize::from((*dacl).AclSize))
        };
        Some(parse_acl(bytes)?)
    };
    Some(AclDesc { owner, dacl })
}

/// Chủ sở hữu và DACL đọc từ chính handle (mở với `READ_CONTROL`); lỗi → `None`.
fn read_acl(f: &File) -> Option<AclDesc> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle is open with READ_CONTROL; `sd` receives a LocalAlloc'd descriptor freed by
    // `_sd`.
    unsafe {
        GetSecurityInfo(
            HANDLE(f.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&raw mut sd),
        )
    }
    .ok()
    .ok()?;
    let _sd = LocalMem(sd.0);
    // SAFETY: `sd` came from GetSecurityInfo and stays alive until `_sd` drops.
    unsafe { desc_of(sd) }
}

fn judge_handle(f: &File, scope: Scope, trusted: &[&str]) -> AclRule {
    read_acl(f).map_or(AclRule::ReadError, |d| judge_acl(&d, scope, trusted))
}

fn open_rule(e: &WinError) -> AclRule {
    match e {
        WinError::Invalid(_) => AclRule::Reparse,
        _ => AclRule::ReadError,
    }
}

/// Mở một thư mục (theo thành phần đã chuẩn hóa) từ gốc ổ không qua liên kết và xét ACL.
fn check_dir(comps: &[String], scope: Scope, trusted: &[&str]) -> AclRule {
    let Some((root, rel)) = volume_parts(comps) else {
        return AclRule::ReadError;
    };
    match open_beneath(&root, &rel, Open::Dir, READ_CONTROL, SHARE_ALL) {
        Ok(f) => judge_handle(&f, scope, trusted),
        Err(e) => open_rule(&e),
    }
}

/// Liệt kê thư mục `dir` theo lô (`FileIdBothDirectoryInfo`), đếm trong lúc liệt kê (vượt `cap`
/// → `TooMany` ngay), xét ACL từng file; trả tên các thư mục con. Reparse point → `Reparse`.
fn scan_dir(
    dir: &File,
    count: &mut usize,
    cap: usize,
    trusted: &[&str],
) -> Result<Vec<OsString>, AclRule> {
    let mut buf = vec![0u64; 8 * 1024];
    let mut subdirs = Vec::new();
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        // SAFETY: 8-byte aligned buffer of the size passed; the handle is an open directory.
        let got = unsafe {
            GetFileInformationByHandleEx(
                HANDLE(dir.as_raw_handle()),
                class,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
            )
        };
        match got {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_NO_MORE_FILES.to_hresult() => return Ok(subdirs),
            Err(_) => return Err(AclRule::ReadError),
        }
        class = FileIdBothDirectoryInfo;
        let base = buf.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        let mut batch = Vec::new();
        loop {
            // SAFETY: the call filled the buffer with a chain of FILE_ID_BOTH_DIR_INFO records,
            // each 8-byte aligned at `offset`, whose names lie inside the buffer.
            let (next, attributes, name) = unsafe {
                let entry = base.add(offset).cast::<FILE_ID_BOTH_DIR_INFO>();
                let len = (*entry).FileNameLength as usize / 2;
                let name =
                    std::slice::from_raw_parts((&raw const (*entry).FileName).cast::<u16>(), len);
                (
                    (*entry).NextEntryOffset as usize,
                    (*entry).FileAttributes,
                    OsString::from_wide(name),
                )
            };
            if name != "." && name != ".." {
                batch.push((name, attributes));
            }
            if next == 0 {
                break;
            }
            offset += next;
        }
        for (name, attributes) in batch {
            *count += 1;
            if *count > cap {
                return Err(AclRule::TooMany);
            }
            if attributes & REPARSE != 0 {
                return Err(AclRule::Reparse);
            }
            if attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
                subdirs.push(name);
                continue;
            }
            let f = open_child(dir, &name, Open::File, READ_CONTROL, SHARE_ALL)
                .map_err(|e| open_rule(&e))?;
            let rule = judge_handle(&f, Scope::Tree, trusted);
            if rule != AclRule::Pass {
                return Err(rule);
            }
        }
    }
}

/// Duyệt thật cả cây dưới thư mục cài (tính cả nó), mỗi cấp mở theo handle cha không qua liên
/// kết; dừng ở luật đầu tiên không đạt.
fn check_tree(comps: &[String], cap: usize, trusted: &[&str]) -> AclRule {
    let Some((root, rel)) = volume_parts(comps) else {
        return AclRule::ReadError;
    };
    let access = READ_CONTROL | FILE_LIST_DIRECTORY;
    let top = match open_beneath(&root, &rel, Open::Dir, access, SHARE_ALL) {
        Ok(f) => f,
        Err(e) => return open_rule(&e),
    };
    let mut count = 1usize;
    let mut stack: Vec<(File, Vec<OsString>)> = Vec::new();
    let mut next = Some(top);
    loop {
        if let Some(dir) = next.take() {
            let rule = judge_handle(&dir, Scope::Tree, trusted);
            if rule != AclRule::Pass {
                return rule;
            }
            match scan_dir(&dir, &mut count, cap, trusted) {
                Ok(subdirs) => stack.push((dir, subdirs)),
                Err(rule) => return rule,
            }
        }
        let Some((parent, subdirs)) = stack.last_mut() else {
            return AclRule::Pass;
        };
        match subdirs.pop() {
            Some(name) => match open_child(parent, &name, Open::Dir, access, SHARE_ALL) {
                Ok(f) => next = Some(f),
                Err(e) => return open_rule(&e),
            },
            None => {
                stack.pop();
            }
        }
    }
}

/// Lõi của [`program_tree_secure`] với gốc `ProgramFiles*`, tập tin cậy và trần tiêm vào.
pub(crate) fn tree_verdict(
    install_dir: &Path,
    pf_roots: &[PathBuf],
    trusted: &[&str],
    cap: usize,
) -> AclVerdict {
    let rule = (|| {
        let Some(comps) = install_dir.to_str().and_then(normalize_path) else {
            return AclRule::NotUnderProgramFiles;
        };
        let pf = pf_roots
            .iter()
            .filter_map(|r| r.to_str().and_then(normalize_path))
            .filter(|r| comps.len() > r.len() && within(&comps, r))
            .max_by_key(Vec::len);
        let Some(pf) = pf else {
            return AclRule::NotUnderProgramFiles;
        };
        for n in pf.len()..comps.len() {
            let rule = check_dir(&comps[..n], Scope::Ancestor, trusted);
            if rule != AclRule::Pass {
                return rule;
            }
        }
        check_tree(&comps, cap, trusted)
    })();
    AclVerdict {
        secure: rule == AclRule::Pass,
        rule,
    }
}

fn known_folder(id: &GUID) -> crate::Result<PathBuf> {
    // SAFETY: `id` is a static GUID; a null token means the current process token. On success the
    // shell returns a CoTaskMemAlloc'ed NUL-terminated string.
    let p =
        unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.ctx("SHGetKnownFolderPath")?;
    // SAFETY: `p` is a valid NUL-terminated wide string returned by the API above.
    let s = unsafe { p.to_string() };
    // SAFETY: `p` was allocated by the shell with CoTaskMemAlloc; freed once, not used afterwards.
    unsafe { CoTaskMemFree(Some(p.0 as *const _)) };
    s.map(PathBuf::from)
        .map_err(|_| WinError::Invalid("đường dẫn Program Files không hợp lệ".into()))
}

/// Hàm kiểm ACL cây chương trình mà applier service/task nhận qua hàm dựng: bản thật là
/// [`program_tree_secure`]; test tiêm bản chạy trên thư mục tạm ([`tree_verdict`] với gốc
/// `ProgramFiles` giả). `Err` hay `secure = false` → phần chạy quyền cao thành `Manual`.
pub type TreeCheck = dyn Fn(&Path) -> crate::Result<AclVerdict>;

/// ACL của cây chương trình và tổ tiên (ADR 0014 mục 2.2a) trên máy đích; lõi gọi một lần cho
/// cả app trước phần chạy quyền cao đầu tiên.
///
/// - `install_dir` phải nằm hẳn dưới gốc `ProgramFiles`/`ProgramFilesX86` (known folder của máy
///   đang chạy), không thì `NotUnderProgramFiles`.
/// - Tổ tiên (từ gốc `ProgramFiles*`, tính cả gốc, tới cha thư mục cài; thư mục phía trên gốc
///   như `C:\` không xét): DACL không null, chủ sở hữu tin cậy, không ACE cho SID ngoài tập tin
///   cậy cấp `DELETE`, `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL`.
/// - Cây: thư mục cài và mọi thư mục/file thật bên dưới (duyệt thật, trần 100 000 mục, reparse
///   point bất kỳ → không đạt), luật "cây chương trình" (xem [`sddl_secure`]). Hard link không
///   vượt luật vì ACL nằm trên đối tượng file, không theo tên.
/// - Mọi cấp mở từ **gốc ổ** bằng handle không qua liên kết (`nofollow`); mọi lỗi mở/đọc → không
///   đạt (`ReadError`).
///
/// Gọi lặp được, không cache. Giới hạn: không thấy handle ghi đã mở sẵn trước khi ACL bị siết, và
/// còn khoảng giữa lúc kiểm và lúc tạo phần chạy quyền cao; đề nghị PR C gọi lại ngay trước pha
/// `Activate` (quyết định ở PR C). `Err` chỉ khi không lấy được gốc `ProgramFiles`.
pub fn program_tree_secure(install_dir: &Path) -> crate::Result<AclVerdict> {
    let mut roots = vec![known_folder(&FOLDERID_ProgramFiles)?];
    roots.extend(known_folder(&FOLDERID_ProgramFilesX86).ok());
    let v = tree_verdict(install_dir, &roots, &TRUSTED_SIDS, MAX_TREE_ITEMS);
    if v.secure {
        tracing::info!("program tree ACL is secure");
    } else {
        tracing::warn!(rule = ?v.rule, "program tree ACL is not secure");
    }
    Ok(v)
}

/// SDDL (đã đổi SID theo `sid_map`) của một mục dưới thư mục cài đạt luật "cây chương trình"
/// (ADR 0014 mục 2.2a, kiểm trước khi ghi của planner): DACL có và không null, chủ sở hữu thuộc
/// tập tin cậy (SDDL không có `O:` → không đạt), không ACE cho SID ngoài tập tin cậy cấp quyền
/// ghi/xóa/đổi quyền. SDDL hỏng → `false`.
pub fn sddl_secure(sddl: &str) -> bool {
    if sddl.contains('\0') {
        return false;
    }
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: HSTRING is NUL-terminated and alive; `sd` receives a LocalAlloc'd descriptor.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    };
    if converted.is_err() {
        return false;
    }
    let _sd = LocalMem(sd.0);
    // SAFETY: `sd` came from the conversion above and stays alive until `_sd` drops.
    let desc = unsafe { desc_of(sd) };
    desc.is_some_and(|d| judge_acl(&d, Scope::Tree, &TRUSTED_SIDS) == AclRule::Pass)
}

/// Thư mục tạm cho test, ở **dạng thường**: `%TEMP%` của máy CI là tên 8.3
/// (`C:\Users\RUNNER~1\…`), mà W0 mặc định chặn tên có `~`. Đổi sang tên dài bằng
/// `GetLongPathNameW` (chỉ trong test; đường quyết định không tra tên dài).
#[cfg(test)]
pub(crate) fn normal_temp_dir(prefix: &str) -> crate::TempDir {
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    let mut t = crate::TempDir::new(prefix).unwrap();
    let w = HSTRING::from(t.0.as_os_str());
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `buf` is a live, writable slice; the path is a NUL-terminated HSTRING.
    let len = unsafe { GetLongPathNameW(&w, Some(&mut buf)) } as usize;
    assert!(len > 0 && len < buf.len(), "GetLongPathNameW");
    t.0 = PathBuf::from(String::from_utf16(&buf[..len]).unwrap());
    assert!(
        normalize_path(t.0.to_str().unwrap()).is_some(),
        "thư mục tạm không ở dạng thường: {}",
        t.0.display()
    );
    t
}

/// Ảnh PE x64 tối thiểu nhưng đúng khuôn (không chỉ `MZ`) cho test của service/task: header DOS
/// 64 byte (`e_lfanew = 0x40`), chữ ký `PE\0\0`, `IMAGE_FILE_HEADER` (Machine `0x8664`, 0 section,
/// `SizeOfOptionalHeader = 0xF0`, `EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE`) và optional header
/// PE32+ (`Magic = 0x20B`, subsystem console). Không chạy được (không có section), chỉ để kiểm
/// header.
#[cfg(test)]
pub(crate) fn minimal_pe() -> Vec<u8> {
    let mut v = vec![0u8; 0x40 + 4 + 20 + 0xF0];
    v[..2].copy_from_slice(b"MZ");
    v[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    v[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
    v[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = coff + 20;
    v[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    // Subsystem (offset 68 trong optional header PE32+) = IMAGE_SUBSYSTEM_WINDOWS_CUI.
    v[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    v
}

#[cfg(test)]
mod tests {
    use std::fs;

    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    use windows::Win32::UI::Shell::CommandLineToArgvW;

    use super::*;
    use crate::TempDir;
    use crate::backup::set_sddl;

    // ---- trình thông dịch ----

    /// Gồm các ca của `service.rs`/`task.rs` cũ (`elevated_checks_are_manual`,
    /// `apply_elevated_task_rules`).
    #[test]
    fn interpreters_by_file_stem() {
        for (exe, blocked) in [
            (r"C:\x\cmd.com", true),
            (r"C:\x\CMD.EXE", true),
            (r"C:\x\pythonw3.11.exe", true),
            (r"C:\x\node", true),
            ("", true),
            (r"C:\x\PowerShell.EXE", true),
            (r"C:\x\pythonw.exe", true),
            (r"C:\x\python3.exe", true),
            (r"C:\x\cmd", true),
            (r"C:\x\javaw.exe", true),
            (r"C:\x\RunDll32.exe", true),
            (r"C:\x\update.exe", false),
            (r"C:\x\AcmeSvc.exe", false),
            (r"C:\x\nodejs-helper.exe", false),
        ] {
            assert_eq!(is_interpreter(Path::new(exe)), blocked, "{exe:?}");
        }
    }

    // ---- dòng lệnh ----

    /// `CommandLineToArgvW` thật (chuẩn duy nhất của [`split_args`]).
    fn api_argv(line: &str) -> Vec<String> {
        let h = HSTRING::from(line);
        let mut n = 0i32;
        // SAFETY: `h` is NUL-terminated and alive for the call; `n` is an out-param.
        let argv = unsafe { CommandLineToArgvW(&h, &mut n) };
        assert!(!argv.is_null(), "{line:?}");
        let _free = LocalMem(argv.cast());
        (0..n.max(0) as usize)
            // SAFETY: `argv` holds `n` valid NUL-terminated strings until `_free` drops.
            .map(|i| unsafe { (*argv.add(i)).to_string() }.unwrap())
            .collect()
    }

    /// Bảng ≥ 40 chuỗi đối số: bảng "Parsing C command-line arguments" của Microsoft, ca của hai
    /// bản cũ, ca cạnh (dãy `"`, `\` trước `"`, tab, Unicode).
    const ARG_TABLE: &[&str] = &[
        r#""a b c" d e"#,
        r#""ab\"c" "\\" d"#,
        r#"a\\\b d"e f"g h"#,
        r#"a\\\"b c d"#,
        r#"a\\\\"b c" d e"#,
        r#"a"b"" c d"#,
        "  \t a\t\"\" b  ",
        "",
        "   ",
        r#"/a "b c" d\"e  f\\"#,
        r#""C:\Program Files\x\\" -q"#,
        r#"a "" b"#,
        r#""a"" b" c"#,
        r#""""#,
        r#""""""#,
        r#"""""""#,
        r#""""""""#,
        r#"a""b"#,
        r#"a"""b"#,
        r#"a""""b"#,
        r#""a""""b""#,
        r"\",
        r"\\",
        r#"\""#,
        r#"\\""#,
        r#"\\\""#,
        r#""\""#,
        r#""\\""#,
        r#"a\"b"#,
        r#""a\\"b""#,
        "\"\t\"",
        "a\tb",
        "\"a\tb\"",
        r#""" """#,
        r#"" "#,
        r#"x" y"#,
        r#""x y"z w"#,
        r"C:\Program Files\Acme\svc.exe -k",
        r#"--conf="C:\a b\c.conf""#,
        "Xin chào \"thế giới\"",
        r"\\server\share\x",
        r#"a\\\\\"b"#,
        r#""a\\\\\"b c""#,
        "\"\"\"a\"\"\" b",
        r#"say "hi""#,
    ];

    /// Chuỗi giả ngẫu nhiên, hạt cố định (xorshift64).
    fn random_strings(seed: u64, count: usize) -> Vec<String> {
        let alphabet = ['a', 'b', ' ', '\t', '"', '"', '\\', '\\', 'ế', '/'];
        let mut x = seed;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        (0..count)
            .map(|_| {
                let len = (next() % 15) as usize;
                (0..len)
                    .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                    .collect()
            })
            .collect()
    }

    /// Bảng "Parsing C command-line arguments" của Microsoft (phần đối số); chuyển từ `service.rs`.
    #[test]
    fn splits_args_like_command_line_to_argv() {
        let cases: [(&str, &[&str]); 8] = [
            (r#""a b c" d e"#, &["a b c", "d", "e"]),
            (r#""ab\"c" "\\" d"#, &[r#"ab"c"#, r"\", "d"]),
            (r#"a\\\b d"e f"g h"#, &[r"a\\\b", "de fg", "h"]),
            (r#"a\\\"b c d"#, &[r#"a\"b"#, "c", "d"]),
            (r#"a\\\\"b c" d e"#, &[r"a\\b c", "d", "e"]),
            (r#"a"b"" c d"#, &[r#"ab""#, "c", "d"]),
            ("  \t a\t\"\" b  ", &["a", "", "b"]),
            ("", &[]),
        ];
        for (input, want) in cases {
            assert_eq!(split_args(input).unwrap(), want, "{input}");
        }
        // Đo trên API thật (đặc tả W0 mục 8): `""` trong ngoặc ra `"` và đóng ngoặc.
        assert_eq!(split_args(r#""a"" b" c"#).unwrap(), [r#"a""#, "b c"]);
        assert_eq!(split_args("a\0b"), None);
        assert_eq!(
            split_command_line(r#""C:\a b\x.exe" -s "x y""#).unwrap(),
            [r"C:\a b\x.exe", "-s", "x y"]
        );
        // Tên chương trình không xử lý `\`.
        assert_eq!(
            split_command_line(r#""C:\dir\\" a"#).unwrap(),
            [r"C:\dir\\", "a"]
        );
        assert_eq!(
            split_command_line(r"C:\Program Files\x.exe -k").unwrap(),
            [r"C:\Program", r"Files\x.exe", "-k"]
        );
        for bad in ["", "  ", r#""C:\open"#, r#""C:\a"b"#, "a\0b", " x"] {
            assert_eq!(split_command_line(bad), None, "{bad:?}");
        }
    }

    /// Chuyển từ `task.rs`.
    #[test]
    fn args_split_matches_command_line_to_argv() {
        assert!(split_args("").unwrap().is_empty());
        assert!(split_args("   ").unwrap().is_empty());
        assert_eq!(
            split_args(r#"/a "b c" d\"e  f\\"#).unwrap(),
            vec!["/a", "b c", r#"d"e"#, r"f\\"]
        );
        assert_eq!(
            split_args(r#""C:\Program Files\x\\" -q"#).unwrap(),
            vec![r"C:\Program Files\x\", "-q"]
        );
        assert_eq!(split_args(r#"a "" b"#).unwrap(), vec!["a", "", "b"]);
    }

    /// Vi sai với `CommandLineToArgvW` thật: `split_args(s)` = `API("x " + s)[1..]`.
    #[test]
    fn split_args_matches_real_api() {
        assert!(ARG_TABLE.len() >= 40);
        let random = random_strings(0x2545_F491_4F6C_DD1D, 600);
        for s in ARG_TABLE
            .iter()
            .copied()
            .chain(random.iter().map(String::as_str))
        {
            let api = api_argv(&format!("x {s}"));
            assert_eq!(split_args(s).unwrap(), api[1..], "{s:?}");
        }
    }

    /// `split_command_line` = `API(cmd)` khi `Some`; `None` chỉ ở các ca bảo thủ đã ghi.
    #[test]
    fn split_command_line_matches_real_api() {
        let conservative = |s: &str| {
            s.is_empty()
                || s.starts_with(is_blank)
                || s.strip_prefix('"')
                    .is_some_and(|inner| match inner.find('"') {
                        None => true,
                        Some(e) => inner[e + 1..].chars().next().is_some_and(|c| !is_blank(c)),
                    })
        };
        let mut lines: Vec<String> = Vec::new();
        for t in ARG_TABLE {
            lines.push(format!(r#""C:\a b\x.exe" {t}"#));
            lines.push(format!("x.exe {t}"));
            lines.push((*t).to_string());
        }
        lines.extend(random_strings(0x9E37_79B9_7F4A_7C15, 600));
        let mut some = 0;
        for s in &lines {
            match split_command_line(s) {
                Some(v) => {
                    some += 1;
                    assert_eq!(v, api_argv(s), "{s:?}");
                }
                None => assert!(conservative(s), "{s:?}"),
            }
        }
        assert!(some > 300, "{some}");
    }

    /// Chuyển từ `service.rs`, thêm so với API thật.
    #[test]
    fn command_line_roundtrips_tokens() {
        let exe = Path::new(r"C:\Program Files\Acme\svc.exe");
        assert_eq!(
            build_command_line(exe, &[]),
            r#""C:\Program Files\Acme\svc.exe""#
        );
        assert_eq!(
            build_command_line(
                exe,
                &[
                    String::new(),
                    "-x".into(),
                    r"C:\Program Files\Acme\".into(),
                    r#"a\\"b"#.into(),
                    r"C:\Acme\data\".into(),
                ]
            ),
            concat!(
                r#""C:\Program Files\Acme\svc.exe" "" -x "C:\Program Files\Acme\\""#,
                r#" "a\\\\\"b" C:\Acme\data\"#
            )
        );
        let tokens: Vec<String> = [
            "",
            "-service",
            r"C:\Program Files\Acme\",
            r"C:\Program Files\Acme\\\",
            r#"a\\\"b"#,
            r#"say "hi""#,
            "tab\there",
            r"\\server\share\x",
            r"x\\",
            "\"",
            r"\",
            r#"\""#,
            r#"""""#,
            "a\\ b",
            "Xin chào",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let cmd = build_command_line(exe, &tokens);
        let back = split_command_line(&cmd).unwrap();
        assert_eq!(back, api_argv(&cmd));
        assert_eq!(back[0], exe.to_string_lossy());
        assert_eq!(back[1..], tokens[..], "{cmd}");
        for t in &tokens {
            let one = build_command_line(exe, std::slice::from_ref(t));
            assert_eq!(
                split_command_line(&one).unwrap()[1..],
                *std::slice::from_ref(t),
                "{one}"
            );
        }
    }

    /// Chuyển từ `task.rs`, thêm so với API thật.
    #[test]
    fn args_split_build_split_roundtrip() {
        let cases: Vec<Vec<&str>> = vec![
            vec![],
            vec!["/silent"],
            vec!["a b"],
            vec![""],
            vec!["x", "", "y"],
            vec![r"C:\Program Files\Acme\"],
            vec![r#"say "hi""#],
            vec![r"a\\b", r"c\"],
            vec![r#"\""#, r#"\\""#],
            vec![r"\\server\share\dir\", "--k=v w"],
            vec!["tab\there", "line\nbreak"],
            vec![r#"a\"b"#, r#""quoted""#, r"trailing\\"],
            vec!["--name=Tiếng Việt", "%TEMP%"],
            vec![r#"a\\\"b"#, r#"x y\\\""#, r"\\\"],
        ];
        for case in cases {
            let args: Vec<String> = case.iter().map(|s| s.to_string()).collect();
            let line = join_args(&args);
            assert_eq!(split_args(&line).unwrap(), args, "dòng: {line}");
            assert_eq!(
                api_argv(&format!("x {line}"))[1..],
                args[..],
                "dòng: {line}"
            );
            // Tách → dựng → tách cho ra đúng các đối số.
            assert_eq!(
                split_args(&join_args(&split_args(&line).unwrap())).unwrap(),
                args
            );
        }
    }

    /// Các ca ADR 0014 mục 2.1 nêu tên, so đúng chuỗi dựng ra (chuyển từ `task.rs`).
    #[test]
    fn quote_arg_follows_adr_rules() {
        let cases = [
            // Token rỗng → `""`.
            ("", r#""""#),
            // Không có dấu cách, tab, `"`: giữ nguyên, `\` là ký tự thường.
            ("/silent", "/silent"),
            (r"C:\a\b\", r"C:\a\b\"),
            // Đường dẫn có dấu cách kết thúc bằng `\`: n dấu `\` cuối → 2n.
            (r"C:\Program Files\Acme\", r#""C:\Program Files\Acme\\""#),
            (r"C:\a b\\", r#""C:\a b\\\\""#),
            // `"` sau n dấu `\` → 2n+1 dấu `\` rồi `"`.
            (r#"a"b"#, r#""a\"b""#),
            (r#"a\"b"#, r#""a\\\"b""#),
            (r#"a\\\"b"#, r#""a\\\\\\\"b""#),
            // `\` không đứng trước `"` giữ nguyên.
            (r"a b\c", r#""a b\c""#),
            ("tab\there", "\"tab\there\""),
        ];
        for (arg, want) in cases {
            assert_eq!(quote_arg(arg), want, "{arg}");
            assert_eq!(
                split_args(&quote_arg(arg)).unwrap(),
                vec![arg.to_string()],
                "{arg}"
            );
        }
    }

    // ---- "trỏ vào thư mục cài" ----

    fn lookup(name: &str) -> Option<String> {
        [
            ("SystemRoot", r"C:\Windows"),
            ("ProgramFiles", r"C:\Program Files"),
        ]
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.to_string())
    }

    fn into(image: &str, dir: &str) -> bool {
        points_into_command_with(image, dir, &lookup)
    }

    /// ImagePath của service (chuyển nguyên từ `service.rs`, ADR 0014 mục 2.4 bản 4e15f6f).
    #[test]
    fn points_into_install_dir_after_normalizing() {
        let app = r"C:\App";
        // Khác hoa/thường.
        assert!(into(r#""c:\APP\svc.exe" -x"#, app));
        assert!(into(r"C:\app\bin\svc.exe", r"c:\APP\"));
        // So theo thành phần: C:\App không chứa C:\App2.
        assert!(!into(r"C:\App2\svc.exe", app));
        assert!(!into(r#""C:\App2\svc.exe" C:\App2\x.dll"#, app));
        // `..` không ở dạng thường → trỏ vào (mặc định chặn; bản cũ gộp rồi so: `!into`).
        assert!(into(r"C:\Other\..\App\svc.exe", app));
        assert!(into(r"C:\App\..\Other\svc.exe", app));
        // `\\?\`, `\??\`, `/`: không ở dạng thường → trỏ vào.
        assert!(into(r"\\?\C:\App\svc.exe", app));
        assert!(into(r"\??\C:\App\svc.exe", app));
        assert!(into("C:/App/svc.exe", app));
        // `%ProgramFiles%`.
        let acme = r"C:\Program Files\Acme";
        assert!(into(r#""%ProgramFiles%\Acme\svc.exe" -service"#, acme));
        assert!(!into(r#""%ProgramFiles%\Other\svc.exe""#, acme));
        // Tên 8.3 (`~`) ở ImagePath hoặc ở thư mục cài: không ở dạng thường → trỏ vào, không tra tên
        // dài (bản cũ: không tra được tên dài thì `!into`).
        assert!(into(r"C:\PROGRA~1\Acme\svc.exe", acme));
        assert!(into(r"C:\Program Files\Acme\svc.exe", r"C:\PROGRA~1\Acme"));
        assert!(into(r"C:\PROGRA~1\Acme\svc.exe", acme));
        // Không ngoặc, có dấu cách: mọi tiền tố CreateProcess sẽ thử.
        assert!(into(r"C:\Program Files\Acme\svc.exe -k", acme));
        // Đối số là đường dẫn trong thư mục cài.
        assert!(into(r#""C:\Other\host.exe" C:\App\plugin.dll"#, app));
        assert!(into(r#""C:\Other\host.exe" --dir=C:\App\data"#, app));
        assert!(into(r#""C:\Other\host.exe" "C:/App/x y""#, app));
        // Không tách/chuẩn hóa được → coi như có trỏ vào.
        for unknown in [
            "",
            r#""C:\App2\svc.exe"#,
            r#""C:\App2\svc.exe"x"#,
            "svc.exe -k",
            r"%NoSuchVar%\svc.exe",
            r"C:\..\..\svc.exe",
        ] {
            assert!(into(unknown, app), "{unknown:?}");
        }
        assert!(into(r"C:\Other\svc.exe", "khong-tuyet-doi"));
        // Service của Windows, thư mục khác: không trỏ vào.
        assert!(!into(r"%SystemRoot%\System32\svchost.exe -k netsvcs", acme));
        assert!(!into(r#""D:\Tools\x.exe" -p 50%"#, app));
    }

    /// Tên 8.3 thật của `%ProgramFiles%` (chuyển từ `service.rs`). Mặc định chặn: không mở rộng
    /// nữa; tên có `~` không ở dạng thường → trỏ vào (máy tắt 8.3 thì tên ngắn = tên dài, vẫn đúng).
    #[test]
    fn points_into_expands_real_short_names() {
        let long = std::env::var("ProgramFiles").unwrap();
        let w = HSTRING::from(long.as_str());
        let mut buf = vec![0u16; 1024];
        // SAFETY: `buf` is a live, writable slice; the path is a NUL-terminated HSTRING.
        let len = unsafe { GetShortPathNameW(&w, Some(&mut buf)) } as usize;
        assert!(len > 0 && len < buf.len());
        let short = String::from_utf16_lossy(&buf[..len]);
        let inside = format!(r"{long}\TransferOS-khong-co\svc.exe");
        let short_inside = format!(r"{short}\TransferOS-khong-co\svc.exe");
        assert!(points_into_command(&inside, &long));
        assert!(points_into_command(
            &short_inside,
            &format!(r"{long}\TransferOS-khong-co")
        ));
        assert!(points_into_command(
            &inside,
            &format!(r"{short}\TransferOS-khong-co")
        ));
        // Bản cũ: `!points_into(inside, …-khac)` với `inside` không ngoặc. Theo ma trận W0 mục 6,
        // dòng lệnh không ngoặc có dấu cách tách ra mảnh `Files\…` không chuẩn hóa được → `true`
        // (chặt hơn); ca "không trỏ vào" giữ ở dạng có ngoặc và ở đường dẫn đơn.
        let other = format!(r"{long}\TransferOS-khac");
        assert!(points_into_command(&inside, &other));
        assert!(!points_into_command(&format!(r#""{inside}""#), &other));
        assert!(!points_into_path(&inside, &other));
        assert!(points_into_path(
            &short_inside,
            &format!(r"{long}\TransferOS-khong-co")
        ));
    }

    /// Đường dẫn đơn của task (chuyển nguyên từ `task.rs`).
    #[test]
    fn points_into_normalizes_before_comparing() {
        let env = |n: &str| (n == "ProgramFiles").then(|| r"C:\Program Files".to_string());
        let install = normalize_path_with(r"C:\Program Files\Acme", &env).unwrap();
        let into = |s: &str| points_into_path_with(s, r"C:\Program Files\Acme", &env);
        // Hoa/thường, ngoặc kép; `/` không ở dạng thường → trỏ vào.
        assert!(into(r"c:\PROGRAM FILES\acme\a.exe"));
        assert!(into(r#""C:/Program Files/Acme/a.exe""#));
        // Chính thư mục cài.
        assert!(into(r"C:\Program Files\Acme"));
        assert!(into(r"C:\Program Files\Acme\"));
        // 8.3 (`~`): không ở dạng thường → trỏ vào (bản cũ: mở rộng rồi so, cùng kết quả).
        assert!(into(r"C:\PROGRA~1\Acme\a.exe"));
        assert!(into(r"C:\PROGRA~1\ACME\chua-co\b.exe"));
        // `\\?\`, `\\?\UNC\`. Bản cũ: UNC khác ổ → `false`. Lead-P5 siết: UNC có thể là chính
        // máy này (`\\localhost\C$`), không chứng minh được là không → coi như trỏ vào.
        assert!(into(r"\\?\C:\Program Files\Acme\a.exe"));
        assert!(into(r"\\?\UNC\srv\share\Acme\a.exe"));
        // `%ProgramFiles%`.
        assert!(into(r"%ProgramFiles%\Acme\a.exe"));
        // So theo thành phần: `Acme` không chứa `Acme2`.
        assert!(!into(r"C:\Program Files\Acme2\a.exe"));
        assert!(!into(r"C:\Program Files\a.exe"));
        assert!(!into(r"D:\Program Files\Acme\a.exe"));
        // Không chuẩn hóa được → coi như có trỏ vào (`.`/`..` gộp rồi so, vẫn nằm trong).
        for bad in [
            "a.exe",
            r"Acme\a.exe",
            r"%NOPE%\Acme\a.exe",
            r"C:\Program Files\Other\..\Acme\a.exe",
            r"C:\Program Files\.\Acme",
            r"\\srv",
            "",
        ] {
            assert!(into(bad), "{bad:?}");
        }
        // Thư mục cài viết dạng 8.3: bản cũ mở rộng ra cùng thành phần; mặc định chặn → `None`
        // (mọi kết quả với thư mục cài này là "trỏ vào").
        assert_eq!(install.len(), 3);
        assert_eq!(normalize_path_with(r"c:\progra~1\acme", &env), None);
        assert!(points_into_path_with(r"D:\x", r"c:\progra~1\acme", &env));
    }

    /// Ma trận quyết định của W0 (mục 6, 7).
    #[test]
    fn points_into_decision_matrix() {
        let app = r"C:\App";
        let path = |p: &str| points_into_path_with(p, app, &lookup);
        let cmd = |c: &str| points_into_command_with(c, app, &lookup);
        let args = |a: &str| points_into_args_with(a, app, &lookup);
        // `.`/`..`: không ở dạng thường → true (bản cũ gộp theo từ vựng: `!path` ở dòng 2).
        assert!(path(r"C:\Other\..\App\x.exe"));
        assert!(path(r"C:\App\..\Other\x.exe"));
        assert!(path(r"C:\..\x.exe"));
        assert!(path(r"C:\App\.\x.exe"));
        // Tiền tố thiết bị nào cũng không ở dạng thường → true (bản cũ bỏ tiền tố rồi so:
        // `!path(\\.\C:\Other…)`).
        assert!(path(r"\\?\C:\App\x.exe"));
        assert!(path(r"\??\C:\App\x.exe"));
        assert!(path(r"\\.\C:\App\x.exe"));
        assert!(path(r"\\.\C:\Other\x.exe"));
        let unc = r"\\srv\share\App";
        for p in [
            r"\\?\UNC\srv\share\App\x",
            r"\\.\UNC\srv\share\App\x",
            r"\\srv\share\app\x",
        ] {
            assert!(points_into_path_with(p, unc, &lookup), "{p}");
        }
        // Thư mục cài UNC không ở dạng thường → mọi kết quả là trỏ vào (bản cũ: cùng chia sẻ thì so
        // theo thành phần, `!…App2`).
        assert!(points_into_path_with(r"\\srv\share\App2\x", unc, &lookup));
        // UNC: mọi đường dẫn UNC coi như trỏ vào, kể cả khi trông như ở chỗ khác, vì chia sẻ có
        // thể là chính ổ máy này (loopback, admin share).
        for p in [
            r"\\localhost\c$\App\x.exe",
            r"\\localhost\C$\Other\x.exe",
            r"\\127.0.0.1\c$\App\x.exe",
            r"\\?\UNC\localhost\c$\App\x.exe",
            r"\\?\UNC\127.0.0.1\c$\Other\x.exe",
            r"\\.\UNC\srv\share\x.exe",
            r"\\srv\share\Other\x.exe",
            "//srv/share/x.exe",
        ] {
            assert!(path(p), "{p}");
            assert!(cmd(&format!("\"{p}\" -k")), "{p}");
            assert!(cmd(&format!(r#""C:\Tools\x.exe" {p}"#)), "{p}");
            assert!(args(&format!("/q {p}")), "{p}");
            assert!(args(&format!(r#"--conf "{p}""#)), "{p}");
        }
        // Đối số UNC trong dòng lệnh không ngoặc; UNC khác máy hay khác chia sẻ với thư mục cài UNC.
        assert!(cmd(r"C:\Tools\x.exe \\localhost\c$\Other\a.conf"));
        for p in [r"\\other\share\App\x", r"\\srv\other\App\x"] {
            assert!(points_into_path_with(p, unc, &lookup), "{p}");
        }
        // Thư mục cài UNC: kể cả đường dẫn cục bộ cũng ra trỏ vào (bản cũ: `!`).
        assert!(points_into_path_with(r"C:\App\x", unc, &lookup));
        assert!(path(r"\\?\GLOBALROOT\Device\HarddiskVolume3\Other\x.exe"));
        assert!(path(r"\\.\pipe\x"));
        assert!(path(
            r"\\?\Volume{0b6a1d4c-0000-0000-0000-100000000000}\Other\x.exe"
        ));
        // Dấu chấm/cách cuối thành phần: không ở dạng thường → true (bản cũ bỏ theo Win32 rồi so:
        // `!path(C:\App2.…)`)…
        assert!(path(r"C:\App.\x.exe"));
        assert!(path(r"C:\App \x.exe"));
        assert!(path(r"C:\App. .\x.exe"));
        assert!(path(r"C:\App2.\x.exe"));
        assert!(path(r"C:\Other\...\x.exe"));
        // …kể cả đường dẫn `\\?\` (bản cũ giữ `App.` là thư mục khác: `!path`).
        assert!(path(r"\\?\C:\App.\x.exe"));
        assert!(path(r"\\?\C:\APP\x.exe"));
        // `\\?\` có `.`/`..` (không gộp; cả hai bản cũ cho true) → true.
        assert!(path(r"\\?\C:\Other\..\App\x.exe"));
        assert!(path(r"\\?\C:\App\..\Other\x.exe"));
        assert!(path(r"\\?\C:\Other\.\x.exe"));
        // Ký tự không hợp lệ (luồng ADS, `"`, ký tự đại diện) → true.
        assert!(path(r"C:\Other\x.exe:stream"));
        assert!(path(r"C:\Other\a*.exe"));
        assert!(path(r#"C:\Other\a"b.exe"#));
        // Đường dẫn đơn không tách: `C:\Other App\tool.exe` là một đường dẫn…
        assert!(!points_into_path_with(
            r"C:\Other App\tool.exe",
            r"C:\Other",
            &lookup
        ));
        // …còn dòng lệnh không ngoặc thì dò mọi tiền tố: `C:\Other` trỏ vào → true.
        assert!(points_into_command_with(
            r"C:\Other App\tool.exe",
            r"C:\Other",
            &lookup
        ));
        assert!(cmd(r"C:\App\svc.exe -k"));
        assert!(!cmd(r"C:\Tools\svc.exe -k"));
        assert!(cmd(r"\SystemRoot\..\App\svc.exe"));
        // Đối số trông như đường dẫn (hoặc có `\`) mà không chuẩn hóa được → true; `50%` là chữ.
        assert!(cmd(r#""C:\Tools\x.exe" %UNKNOWN%\x"#));
        assert!(cmd(r#""C:\Tools\x.exe" %UNKNOWN%"#));
        assert!(cmd(r#""C:\Tools\x.exe" rel\x"#));
        assert!(!cmd(r#""C:\Tools\x.exe" -p 50% /q"#));
        assert!(args(r"%UNKNOWN%\x"));
        assert!(args(r"--conf=D:\Other\a.conf"));
        assert!(args(r#"--conf "C:\App\a b.conf""#));
        assert!(!args(r"/q D:\Other\a.conf -p 50%"));
        assert!(!args(""));
        assert!(args("a\0b"));
        // Thư mục cài không chuẩn hóa được → true.
        assert!(points_into_args_with("/q", "App", &lookup));
        assert!(points_into_path_with(r"D:\x", "App", &lookup));
        assert!(points_into_command_with(r"D:\x.exe", "App", &lookup));
    }

    /// Không chạm tới đường dẫn UNC (không kết nối SMB tới máy do gói chọn). Mặc định chặn: chuẩn
    /// hóa không còn tra tên dài, UNC không ở dạng thường → `None` (bản cũ: chuẩn hóa được, chỉ
    /// không tra).
    #[test]
    fn unc_paths_are_never_looked_up() {
        assert_eq!(normalize_path_with(r"\\srv\share\a\b", &lookup), None);
        assert_eq!(normalize_path_with(r"\\?\UNC\srv\share\a", &lookup), None);
        assert_eq!(normalize_path_with(r"C:\a", &lookup), comps(&["C:", "a"]));
    }

    // ---- vai trò (mục 2.2) ----

    fn pe(offset: u32, sig: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; 256];
        v[..2].copy_from_slice(b"MZ");
        v[60..64].copy_from_slice(&offset.to_le_bytes());
        let o = offset as usize;
        if o + sig.len() <= v.len() {
            v[o..o + sig.len()].copy_from_slice(sig);
        }
        v
    }

    /// Chuyển từ `task.rs`, thêm `Machine`.
    #[test]
    fn pe_header_is_checked() {
        use std::io::Cursor;
        assert!(is_pe(&mut Cursor::new(pe(0x80, b"PE\0\0"))));
        assert!(!is_pe(&mut Cursor::new(pe(0x80, b"NE\0\0"))));
        // e_lfanew trỏ ra ngoài file, quá lớn, hoặc bằng 0.
        assert!(!is_pe(&mut Cursor::new(pe(0x200, b""))));
        assert!(!is_pe(&mut Cursor::new(pe(0xFFFF_FFF0, b""))));
        assert!(!is_pe(&mut Cursor::new(pe(0, b""))));
        let mut not_mz = pe(0x80, b"PE\0\0");
        not_mz[0] = b'Z';
        assert!(!is_pe(&mut Cursor::new(not_mz)));
        assert!(!is_pe(&mut Cursor::new(b"MZ".to_vec())));
        assert!(!is_pe(&mut Cursor::new(Vec::new())));
        // Script đổi đuôi thành .exe.
        assert!(!is_pe(&mut Cursor::new(
            b"@echo off\r\nexit /b 0\r\n".repeat(8)
        )));
        assert_eq!(
            pe_machine(&mut Cursor::new(pe(0x80, b"PE\0\0\x64\x86"))),
            Ok(Some(0x8664))
        );
        assert_eq!(
            pe_machine(&mut Cursor::new(pe(0xFC, b"PE\0\0"))),
            Err(RoleError::BadHeader)
        );
    }

    #[test]
    fn check_role_by_kind() {
        let tmp = normal_temp_dir("tos-test-guard-role");
        let app = tmp.0.join("App");
        let other = tmp.0.join("Other");
        fs::create_dir_all(app.join("data")).unwrap();
        fs::create_dir_all(&other).unwrap();
        let x64 = pe(0x80, b"PE\0\0\x64\x86");
        let write = |p: &Path, b: &[u8]| fs::write(p, b).unwrap();
        write(&app.join("svc.exe"), &x64);
        write(&app.join("fake.exe"), b"MZ");
        write(&app.join("lib.tlb"), b"MSFT typelib");
        write(&app.join("x64.tlb"), &x64);
        write(&app.join("icon.ico"), b"ico");
        write(&app.join("hl.exe"), &x64);
        fs::hard_link(app.join("hl.exe"), app.join("hl2.exe")).unwrap();
        write(&other.join("o.exe"), &x64);
        crate::walk::tests::junction(&app.join("j"), &other);

        let key = |p: &Path| file_key(p.to_str().unwrap());
        let mut files: BTreeSet<String> = [
            "svc.exe", "fake.exe", "lib.tlb", "x64.tlb", "icon.ico", "hl.exe", "gone.exe",
        ]
        .iter()
        .map(|n| key(&app.join(n)))
        .collect();
        files.insert(key(&other.join("o.exe")));
        files.insert(key(&app.join(r"j\o.exe")));
        let install = app.to_str().unwrap();
        let check = |p: &Path, role| check_role(p, role, &files, install);
        let pe_of = |m| {
            Ok(RoleOk {
                pe: Some(PeInfo { machine: m }),
            })
        };
        let plain = Ok(RoleOk { pe: None });

        // Mã chạy: PE, trả kiến trúc.
        assert_eq!(check(&app.join("svc.exe"), Role::Code), pe_of(0x8664));
        assert_eq!(
            check(&app.join("fake.exe"), Role::Code),
            Err(RoleError::NotPe)
        );
        assert_eq!(
            check(&app.join("icon.ico"), Role::Code),
            Err(RoleError::NotPe)
        );
        // Không thuộc app_files, hoặc không có trên đĩa.
        assert_eq!(
            check(&app.join("x.exe"), Role::Code),
            Err(RoleError::NotCopied)
        );
        assert_eq!(
            check(&app.join("gone.exe"), Role::Code),
            Err(RoleError::NotCopied)
        );
        // Ngoài thư mục cài (dù có trong app_files); chính thư mục cài; không tuyệt đối.
        assert_eq!(
            check(&other.join("o.exe"), Role::Code),
            Err(RoleError::OutsideInstall)
        );
        assert_eq!(check(&app, Role::Code), Err(RoleError::OutsideInstall));
        assert_eq!(
            check(Path::new(r"App\svc.exe"), Role::Code),
            Err(RoleError::OutsideInstall)
        );
        // Qua junction trong thư mục cài; nhiều liên kết cứng.
        assert_eq!(
            check(&app.join(r"j\o.exe"), Role::Code),
            Err(RoleError::Reparse)
        );
        assert_eq!(
            check(&app.join("hl.exe"), Role::Code),
            Err(RoleError::MultiLink)
        );
        // Thư viện kiểu: không cần PE; là PE thì trả kiến trúc.
        assert_eq!(check(&app.join("lib.tlb"), Role::TypeLib), plain);
        assert_eq!(check(&app.join("x64.tlb"), Role::TypeLib), pe_of(0x8664));
        // Tài nguyên.
        assert_eq!(check(&app.join("icon.ico"), Role::Resource), plain);
        assert_eq!(
            check(&app.join("data"), Role::Resource),
            Err(RoleError::NotCopied)
        );
        // Thư mục: chính thư mục cài hoặc dưới nó, thư mục thật.
        assert_eq!(check(&app, Role::Dir), plain);
        assert_eq!(check(&app.join("data"), Role::Dir), plain);
        assert_eq!(
            check(&app.join("icon.ico"), Role::Dir),
            Err(RoleError::NotCopied)
        );
        assert_eq!(check(&other, Role::Dir), Err(RoleError::OutsideInstall));
        assert_eq!(check(&app.join("j"), Role::Dir), Err(RoleError::Reparse));
        // Token đối số: không bắt dưới thư mục cài; tồn tại, không qua liên kết.
        assert_eq!(check(&other.join("o.exe"), Role::ArgPath), plain);
        assert_eq!(check(&other, Role::ArgPath), plain);
        assert_eq!(
            check(&other.join("khong-co"), Role::ArgPath),
            Err(RoleError::NotCopied)
        );
        assert_eq!(
            check(&app.join(r"j\o.exe"), Role::ArgPath),
            Err(RoleError::Reparse)
        );
        assert_eq!(
            RoleError::NotCopied.to_string(),
            "tệp chương trình chưa được chép"
        );
        assert_eq!(
            RoleError::OutsideInstall.to_string(),
            "đường dẫn ngoài thư mục cài"
        );
    }

    // ---- phần chạy quyền cao ----

    #[test]
    fn elevated_args_and_parameters() {
        let pf = std::env::var("ProgramFiles").unwrap();
        let install = format!(r"{pf}\Acme");
        let p = |rel: &str| PathBuf::from(format!(r"{pf}\{rel}"));
        let (conf, home, other, sibling) =
            (p(r"Acme\a.conf"), p("Acme"), p(r"Other\a"), p(r"Acme2\a"));
        let ok = |a: &[ResolvedArg<'_>]| elevated_args_ok(a, &install).is_ok();
        assert!(ok(&[
            ResolvedArg::Text("-service"),
            ResolvedArg::Path(&conf),
            ResolvedArg::Path(&home),
        ]));
        assert!(ok(&[]));
        assert!(!ok(&[ResolvedArg::Text(r"--log=C:\x.log")]));
        assert!(!ok(&[ResolvedArg::Text("50%")]));
        assert!(!ok(&[ResolvedArg::Path(&other)]));
        assert!(!ok(&[ResolvedArg::Path(&sibling)]));
        assert!(!ok(&[ResolvedArg::Path(Path::new(r"Acme\a.conf"))]));
        assert!(elevated_args_ok(&[], "Acme").is_err());

        let params = |v: &[&str]| elevated_params_ok(v, &install).is_ok();
        let inside = format!(r"{pf}\Acme\data");
        assert!(params(&["8080", "plain text", &inside]));
        assert!(params(&[r"%ProgramFiles%\Acme\x.ini"]));
        assert!(params(&[]));
        assert!(!params(&[r"C:\Other\x.ini"]));
        assert!(!params(&["8080", r"%UNKNOWN%\x"]));
        assert!(!params(&["50%"]));
        assert!(!params(&[&format!(r"{pf}\Acme\a;C:\Other")]));
        assert!(elevated_params_ok(&[], "Acme").is_err());
    }

    fn item(kind: SettingKind, payload: serde_json::Value) -> SettingItem {
        SettingItem {
            kind,
            name: "x".into(),
            payload,
            streams: Vec::new(),
        }
    }

    #[test]
    fn runs_elevated_by_kind() {
        let task = |principal: serde_json::Value, logon: &str, level: &str| {
            item(
                SettingKind::ScheduledTask,
                serde_json::json!({"path":"\\Acme\\Acme Updater","xml":"<Task/>",
                    "principal":principal,"logon_type":logon,"run_level":level,"enabled":true,
                    "actions":[{"exe":{"root":{"kind":"program_files"},"rel":"Acme\\update.exe"},
                        "args":[],"working_dir":null}]}),
            )
        };
        let user = serde_json::json!({"kind":"user","sid":"S-1-5-21-1-2-3-1001"});
        assert!(!runs_elevated(&task(
            user.clone(),
            "interactive_token",
            "limited"
        )));
        assert!(runs_elevated(&task(
            user.clone(),
            "interactive_token",
            "highest"
        )));
        for machine in ["system", "local_service", "network_service"] {
            let p = serde_json::json!({ "kind": machine });
            assert!(
                runs_elevated(&task(p, "service_account", "limited")),
                "{machine}"
            );
        }
        // Payload hỏng: không đọc được, hoặc không qua `validate` → true.
        assert!(runs_elevated(&item(
            SettingKind::ScheduledTask,
            serde_json::json!({})
        )));
        assert!(runs_elevated(&task(user, "service_account", "limited")));
        assert!(runs_elevated(&item(
            SettingKind::Service,
            serde_json::json!({})
        )));
        // class_registration: theo `scope`; payload hỏng hay ngoài bảng → true.
        let class = |scope: &str, view: &str, server: &str| {
            item(
                SettingKind::ClassRegistration,
                serde_json::json!({"scope":scope,"view":view,"class":"clsid",
                    "root":"CLSID\\{01234567-89AB-CDEF-0123-456789ABCDEF}",
                    "keys":[{"path":"","values":[]},{"path":server,"values":[
                        {"name":"","value":{"type":"path","path":{"root":{"kind":"program_files"},
                            "rel":"Acme\\acme.dll"}}}]}]}),
            )
        };
        assert!(runs_elevated(&class("machine", "native", "InprocServer32")));
        assert!(runs_elevated(&class(
            "machine",
            "wow64_32",
            "InprocServer32"
        )));
        assert!(!runs_elevated(&class("user", "native", "InprocServer32")));
        assert!(!runs_elevated(&class("user", "wow64_32", "InprocServer32")));
        assert!(runs_elevated(&class("user", "native", "TreatAs")));
        assert!(runs_elevated(&class("user", "sideways", "InprocServer32")));
        assert!(runs_elevated(&item(
            SettingKind::ClassRegistration,
            serde_json::json!({})
        )));
        assert!(!runs_elevated(&item(
            SettingKind::Shortcut,
            serde_json::json!({})
        )));
        assert!(!runs_elevated(&item(
            SettingKind::EnvVar,
            serde_json::json!({})
        )));
        // Lối xuất của `settings` (ADR 0014 mục 2.9).
        assert!(crate::settings::runs_elevated(&item(
            SettingKind::Service,
            serde_json::Value::Null
        )));
    }

    // ---- ACL ----

    const SY: &str = "S-1-5-18";
    const BA: &str = "S-1-5-32-544";
    const BU: &str = "S-1-5-32-545";
    const USER: &str = "S-1-5-21-1-2-3-1001";

    fn ace(kind: AceKind, sid: &str, mask: u32, flags: u8) -> Ace {
        Ace {
            kind,
            sid: sid.into(),
            mask,
            flags,
        }
    }

    fn judge(owner: Option<&str>, dacl: Option<Vec<Ace>>, scope: Scope) -> AclRule {
        let d = AclDesc {
            owner: owner.map(str::to_string),
            dacl,
        };
        judge_acl(&d, scope, &TRUSTED_SIDS)
    }

    /// `(luật cây, luật tổ tiên)` của cùng một ACL.
    fn both(owner: Option<&str>, aces: Vec<Ace>) -> (AclRule, AclRule) {
        (
            judge(owner, Some(aces.clone()), Scope::Tree),
            judge(owner, Some(aces), Scope::Ancestor),
        )
    }

    /// Luật thuần trên mô tả ACL (ADR 0014 mục 2.2a, W0 mục 12).
    #[test]
    fn acl_rules_on_descriptions() {
        use AceKind::{Allow, Deny, Unknown};
        use AclRule::{AncestorAce, NullDacl, Owner, Pass, UnknownAce, WriteAce};
        let ti = TRUSTED_SIDS[2];
        // DACL null; chủ sở hữu là user thường hoặc không có.
        assert_eq!(judge(Some(BA), None, Scope::Tree), NullDacl);
        assert_eq!(judge(Some(BA), None, Scope::Ancestor), NullDacl);
        assert_eq!(both(Some(USER), vec![]), (Owner, Owner));
        assert_eq!(both(None, vec![]), (Owner, Owner));
        // DACL rỗng, chủ sở hữu tin cậy → đạt.
        assert_eq!(both(Some(ti), vec![]), (Pass, Pass));
        // ACL kiểu `C:\Program Files`: đạt cả hai vùng.
        let pf = vec![
            ace(Allow, ti, 0x1F_01FF, 0),
            ace(Allow, SY, 0x1301BF, 0),
            ace(Allow, SY, 0x1000_0000, 0x0B),
            ace(Allow, BA, 0x1301BF, 0),
            ace(Allow, BA, 0x1000_0000, 0x0B),
            ace(Allow, BU, 0x1200A9, 0),
            ace(Allow, BU, 0xA000_0000, 0x0B),
            ace(Allow, "S-1-3-0", 0x1000_0000, 0x0B),
            ace(Allow, "S-1-15-2-1", 0x1200A9, 0),
            ace(Allow, "S-1-15-2-1", 0xA000_0000, 0x0B),
        ];
        assert_eq!(both(Some(ti), pf), (Pass, Pass));
        // Users sửa (Modify): cây và tổ tiên đều không đạt (có DELETE).
        assert_eq!(
            both(Some(BA), vec![ace(Allow, BU, 0x1301BF, 0)]),
            (WriteAce, AncestorAce)
        );
        // Tạo file/thư mục con: cây không đạt, tổ tiên không xét.
        assert_eq!(
            both(Some(BA), vec![ace(Allow, BU, 0x6, 0)]),
            (WriteAce, Pass)
        );
        // FILE_DELETE_CHILD (thư mục `plugins\`), DELETE, WRITE_DAC, WRITE_OWNER: cả hai.
        for m in [0x40, 0x1_0000, 0x4_0000, 0x8_0000] {
            let a = vec![ace(Allow, BU, m, 0)];
            assert_eq!(both(Some(BA), a), (WriteAce, AncestorAce), "{m:#x}");
        }
        // Ghi dữ liệu, thêm, ghi EA, ghi thuộc tính: chỉ cây.
        for m in [0x2, 0x4, 0x10, 0x100] {
            let a = vec![ace(Allow, BU, m, 0)];
            assert_eq!(both(Some(BA), a), (WriteAce, Pass), "{m:#x}");
        }
        // GENERIC_*: ánh xạ trước khi so.
        assert_eq!(
            both(Some(BA), vec![ace(Allow, BU, 0x4000_0000, 0)]),
            (WriteAce, Pass)
        );
        assert_eq!(
            both(Some(BA), vec![ace(Allow, BU, 0x1000_0000, 0)]),
            (WriteAce, AncestorAce)
        );
        assert_eq!(
            both(Some(BA), vec![ace(Allow, BU, 0xA000_0000, 0)]),
            (Pass, Pass)
        );
        // CREATOR OWNER/GROUP chỉ kế thừa: bỏ qua; không chỉ kế thừa: xét.
        for sid in ["S-1-3-0", "S-1-3-1"] {
            let io = vec![ace(Allow, sid, 0x1000_0000, 0x0B)];
            assert_eq!(both(Some(BA), io), (Pass, Pass), "{sid}");
            let not_io = vec![ace(Allow, sid, 0x1000_0000, 0x03)];
            assert_eq!(both(Some(BA), not_io), (WriteAce, AncestorAce), "{sid}");
        }
        // ACE chỉ kế thừa của SID khác vẫn xét; ACE kế thừa (ID) xét như thường.
        assert_eq!(
            both(Some(BA), vec![ace(Allow, BU, 0x1000_0000, 0x0B)]),
            (WriteAce, AncestorAce)
        );
        assert_eq!(
            both(Some(BA), vec![ace(Allow, BU, 0x1301BF, 0x10)]),
            (WriteAce, AncestorAce)
        );
        // Deny bỏ qua (không cộng điểm); loại ACE không biết → không đạt.
        let deny = vec![ace(Deny, BU, 0x1F_01FF, 0), ace(Allow, BA, 0x1F_01FF, 0)];
        assert_eq!(both(Some(BA), deny), (Pass, Pass));
        let deny_then_allow = vec![ace(Deny, BU, 0x2, 0), ace(Allow, BU, 0x2, 0)];
        assert_eq!(both(Some(BA), deny_then_allow), (WriteAce, Pass));
        assert_eq!(
            both(Some(BA), vec![ace(Unknown, "", 0, 0)]),
            (UnknownAce, UnknownAce)
        );
        // SID tin cậy toàn quyền: đạt.
        let trusted = TRUSTED_SIDS
            .iter()
            .map(|s| ace(Allow, s, 0x1F_01FF, 0))
            .collect();
        assert_eq!(both(Some(SY), trusted), (Pass, Pass));
    }

    #[test]
    fn sddl_secure_follows_tree_rules() {
        let ti = TRUSTED_SIDS[2];
        for good in [
            "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)".to_string(),
            "O:SYD:".to_string(),
            format!("O:{ti}D:(A;;FA;;;{ti})(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;BU)"),
            "O:BAD:(D;;FA;;;WD)(A;;FA;;;BA)".to_string(),
            // ACE object và callback (allow) đọc được SID: SID tin cậy → đạt.
            "O:BAD:(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e2;;SY)".to_string(),
            "O:BAD:(XA;;FA;;;SY;(Member_of {SID(BA)}))".to_string(),
        ] {
            assert!(sddl_secure(&good), "{good}");
        }
        for bad in [
            "O:BAD:(A;;FW;;;BU)".to_string(),
            "O:BAD:(A;ID;0x1301bf;;;AU)".to_string(),
            "O:BAD:(A;OICIIO;GA;;;BU)".to_string(),
            "O:BAD:(A;;0x40;;;BU)".to_string(),
            "O:BAD:(OA;;FW;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)".to_string(),
            "O:BAD:(XA;;FW;;;WD;(Member_of {SID(BA)}))".to_string(),
            "O:BAD:NO_ACCESS_CONTROL".to_string(),
            "O:BA".to_string(),
            "D:(A;;FA;;;BA)".to_string(),
            format!("O:{USER}D:(A;;FA;;;BA)"),
            "không phải SDDL".to_string(),
            String::new(),
            "O:BAD:(A;;FA;;;BA)\0".to_string(),
        ] {
            assert!(!sddl_secure(&bad), "{bad:?}");
        }
    }

    #[test]
    fn parses_binary_sids_and_acls() {
        // S-1-5-32-544.
        let ba = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
        assert_eq!(parse_sid(&ba).as_deref(), Some(BA));
        assert_eq!(parse_sid(&ba[..12]), None);
        assert_eq!(parse_sid(&[2, 0, 0, 0, 0, 0, 0, 5]), None);
        // ACL: một ACE allow (BA, FA, cờ ID), một ACE loại lạ.
        let mut acl = vec![2u8, 0, 0, 0, 2, 0, 0, 0];
        acl.extend([0u8, 0x10, 24, 0]);
        acl.extend(0x1F_01FFu32.to_le_bytes());
        acl.extend(ba);
        acl.extend([0x7Fu8, 0, 4, 0]);
        let len = acl.len() as u16;
        acl[2..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(
            parse_acl(&acl),
            Some(vec![
                ace(AceKind::Allow, BA, 0x1F_01FF, 0x10),
                ace(AceKind::Unknown, "", 0, 0)
            ])
        );
        // Kích thước ACE vượt ACL, ACL cụt → hỏng.
        let mut long_ace = acl.clone();
        long_ace[10] = 200;
        assert_eq!(parse_acl(&long_ace), None);
        assert_eq!(parse_acl(&acl[..20]), None);
    }

    /// Cây thật trong thư mục tạm: `pf` đóng vai gốc Program Files, `pf\App` là thư mục cài. User
    /// đang chạy test được coi là tin cậy (không đặt được chủ sở hữu SYSTEM khi không phải admin),
    /// trừ ca kiểm chủ sở hữu.
    struct AclTree {
        _tmp: TempDir,
        pf: PathBuf,
        app: PathBuf,
        me: String,
    }

    impl AclTree {
        fn new() -> Self {
            let tmp = normal_temp_dir("tos-test-guard-acl");
            let me = crate::profile::current_user_sid().unwrap();
            let pf = tmp.0.join("PF");
            fs::create_dir(&pf).unwrap();
            set_sddl(&pf, &Self::sddl(&me, "")).unwrap();
            let app = pf.join("App");
            fs::create_dir_all(app.join("bin")).unwrap();
            fs::create_dir_all(app.join("plugins")).unwrap();
            fs::write(app.join(r"bin\app.exe"), b"MZ").unwrap();
            fs::write(app.join("a.dll"), b"MZ").unwrap();
            fs::write(app.join(r"plugins\p.dll"), b"MZ").unwrap();
            let t = Self {
                _tmp: tmp,
                pf,
                app,
                me,
            };
            for rel in [
                "",
                "bin",
                r"bin\app.exe",
                "a.dll",
                "plugins",
                r"plugins\p.dll",
            ] {
                t.set_app(rel, "");
            }
            t
        }

        fn sddl(me: &str, extra: &str) -> String {
            format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me}){extra}")
        }

        fn set_app(&self, rel: &str, extra: &str) {
            set_sddl(&self.app.join(rel), &Self::sddl(&self.me, extra)).unwrap();
        }

        fn set_pf(&self, extra: &str) {
            set_sddl(&self.pf, &Self::sddl(&self.me, extra)).unwrap();
        }

        fn rule_with(&self, install: &Path, trusted: &[&str], cap: usize) -> AclRule {
            let v = tree_verdict(install, std::slice::from_ref(&self.pf), trusted, cap);
            assert_eq!(v.secure, v.rule == AclRule::Pass);
            v.rule
        }

        fn rule(&self, install: &Path, cap: usize) -> AclRule {
            let trusted = [TRUSTED_SIDS[0], TRUSTED_SIDS[1], TRUSTED_SIDS[2], &self.me];
            self.rule_with(install, &trusted, cap)
        }
    }

    #[test]
    fn program_tree_acl_on_real_files() {
        let t = AclTree::new();
        let app = t.app.clone();
        let all = MAX_TREE_ITEMS;
        assert_eq!(t.rule(&app, all), AclRule::Pass);
        // Trần: thư mục cài + bin, app.exe, a.dll, plugins, p.dll = 6 mục.
        assert_eq!(t.rule(&app, 6), AclRule::Pass);
        assert_eq!(t.rule(&app, 5), AclRule::TooMany);

        // `Users` sửa một DLL con trong khi exe an toàn.
        t.set_app("a.dll", "(A;;0x1301bf;;;BU)");
        assert_eq!(t.rule(&app, all), AclRule::WriteAce);
        t.set_app("a.dll", "");
        // `plugins\` cho `Users` FILE_DELETE_CHILD.
        t.set_app("plugins", "(A;;0x40;;;BU)");
        assert_eq!(t.rule(&app, all), AclRule::WriteAce);
        t.set_app("plugins", "");
        // DACL null trên một file.
        set_sddl(&app.join(r"plugins\p.dll"), "D:NO_ACCESS_CONTROL").unwrap();
        assert_eq!(t.rule(&app, all), AclRule::NullDacl);
        t.set_app(r"plugins\p.dll", "");
        assert_eq!(t.rule(&app, all), AclRule::Pass);

        // Tổ tiên cho `Users` DELETE → không đạt; chỉ cho tạo mục mới → không xét.
        t.set_pf("(A;;SD;;;BU)");
        assert_eq!(t.rule(&app, all), AclRule::AncestorAce);
        t.set_pf("(A;;0x6;;;BU)");
        assert_eq!(t.rule(&app, all), AclRule::Pass);
        t.set_pf("");

        // Chủ sở hữu là user thường (tập tin cậy chuẩn).
        assert_eq!(t.rule_with(&app, &TRUSTED_SIDS, all), AclRule::Owner);

        // Thư mục cài không nằm hẳn dưới gốc; không tuyệt đối; chưa có.
        let outside = t.pf.parent().unwrap().join("Other");
        assert_eq!(t.rule(&t.pf, all), AclRule::NotUnderProgramFiles);
        assert_eq!(t.rule(&outside, all), AclRule::NotUnderProgramFiles);
        assert_eq!(t.rule(Path::new("App"), all), AclRule::NotUnderProgramFiles);
        assert_eq!(t.rule(&t.pf.join("khong-co"), all), AclRule::ReadError);

        // Reparse point trong cây, hoặc ở tổ tiên.
        fs::create_dir(&outside).unwrap();
        crate::walk::tests::junction(&app.join(r"bin\j"), &outside);
        assert_eq!(t.rule(&app, all), AclRule::Reparse);
        fs::remove_dir(app.join(r"bin\j")).unwrap();
        crate::walk::tests::junction(&t.pf.join("link"), &t.pf);
        assert_eq!(t.rule(&t.pf.join(r"link\App"), all), AclRule::Reparse);
        assert_eq!(t.rule(&app, all), AclRule::Pass);
    }

    // ---- phản biện Codex: verbatim và gấp chữ ----

    fn norm(raw: &str) -> Option<Vec<String>> {
        normalize_path_with(raw, &lookup)
    }

    fn comps(v: &[&str]) -> Option<Vec<String>> {
        Some(v.iter().map(|s| s.to_string()).collect())
    }

    /// Bản cũ: verbatim nhận ra trước mọi thao tác cắt, giữ dấu cách/chấm cuối; không verbatim theo
    /// luật Win32. Mặc định chặn: mọi dạng đó → `None` (giữ đủ các ca cũ).
    #[test]
    fn verbatim_paths_keep_trailing_spaces_and_dots() {
        for p in [
            r"\\?\C:\App ",
            r#""\\?\C:\App ""#,
            r"\\?\C:\App \svc.exe",
            r"\\?\C:\App\svc.exe. ",
            r"\??\C:\App.\x",
            r"\\?\UNC\srv\share\A ",
            r"\\?\C:\App/x",
            r" \\?\C:\App",
            r#""\\?\C:\App" "#,
            "/??/C:/App",
            r"  C:\App\svc.exe .  ",
            r"C:\App.\x",
            r"C:\App.\",
            r"C:\App \x",
            r"C:\App..\x",
            r"C:\App .\x",
            r"C:\App\...",
        ] {
            assert_eq!(norm(p), None, "{p:?}");
        }
        // Chữ gốc được giữ để mở.
        assert_eq!(
            norm(r"c:\Program Files\ACME"),
            comps(&["c:", "Program Files", "ACME"])
        );

        let path = |p: &str, dir: &str| points_into_path_with(p, dir, &lookup);
        // Thư mục cài verbatim có dấu cách cuối: không ở dạng thường → mọi kết quả là trỏ vào.
        assert!(path(r"\\?\C:\App \svc.exe", r"\\?\C:\App "));
        assert!(path(r#""\\?\C:\App \svc.exe""#, r"\\?\C:\App "));
        // Bản cũ: `App` và `App ` khác nhau → `!path`; nay một bên không ở dạng thường → trỏ vào.
        assert!(path(r"\\?\C:\App \svc.exe", r"C:\App"));
        assert!(path(r"C:\App\svc.exe", r"\\?\C:\App "));
        assert!(path(r"\\?\C:\App\svc.exe", r"\\?\C:\App "));
        // Dòng lệnh và đối số.
        let cmd = |c: &str, dir: &str| points_into_command_with(c, dir, &lookup);
        assert!(cmd(r#""\\?\C:\App \svc.exe" -k"#, r"\\?\C:\App "));
        assert!(cmd(r#""\\?\C:\App \svc.exe" -k"#, r"C:\App"));
        assert!(points_into_args_with(
            r#"--x "\\?\C:\App \a.conf""#,
            r"\\?\C:\App ",
            &lookup
        ));
    }

    /// `within` (cấp lòng tin) theo bậc chặt NTFS; `points_into*` (chặn) theo bậc lỏng (P6-3).
    #[test]
    fn within_is_strict_and_points_into_is_loose() {
        let c = |s: &str| normalize_path(s).unwrap();
        // Hoa/thường thường: cả hai bậc.
        assert!(within(&c(r"C:\APP\x.exe"), &c(r"c:\app")));
        assert!(within(&c(r"C:\ỨNG DỤNG\x.exe"), &c(r"c:\ứng dụng")));
        // Tên NTFS coi là khác: bậc chặt tách (Kelvin, `İApp`/`i̇App`, `ı`, `ς`).
        for (p, d) in [
            ("C:\\\u{212A}app\\x.exe", r"C:\kapp"),
            (r"C:\İApp\x.exe", "C:\\i\u{307}App"),
            ("C:\\i\u{307}App\\x.exe", r"C:\İApp"),
            (r"C:\ıapp\x.exe", r"C:\IAPP"),
            (r"C:\ας\x.exe", r"C:\ασ"),
        ] {
            assert!(!within(&c(p), &c(d)), "{p:?} {d:?}");
            // Chặn: bậc lỏng coi là trỏ vào.
            assert!(points_into_path_with(p, d, &lookup), "{p:?} {d:?}");
        }
        assert!(within(&c(r"C:\İApp\x.exe"), &c(r"C:\İAPP")));
        let path = |p: &str, dir: &str| points_into_path_with(p, dir, &lookup);
        assert!(path(r"C:\APP\x.exe", r"c:\app"));
        assert!(path(r"c:\app\x.exe", r"C:\APP\"));
        // NTFS coi là một (`ᾀ`/`ᾈ`), bậc chặt tách: chặn vẫn bắt.
        assert!(path("C:\\\u{1F80}\\x.exe", "C:\\\u{1F88}"));
        assert!(!path(r"C:\Other\x.exe", r"C:\App"));
    }

    /// Đường dẫn để mở dựng từ chữ gốc: `İApp` và `i̇App` (U+0069 U+0307), `Sp` và `Sp ` (tạo qua
    /// `\\?\`) là bốn thư mục khác nhau; `check_role` mở đúng đối tượng. `Sp ` (verbatim) không ở
    /// dạng thường → `OutsideInstall` (bản cũ: mở đúng `Sp ` và đạt).
    #[test]
    fn check_role_opens_the_exact_object() {
        let tmp = normal_temp_dir("tos-test-guard-exact");
        let root = tmp.0.to_str().unwrap().to_string();
        let x64 = pe(0x80, b"PE\0\0\x64\x86");
        let dotted = "i\u{307}App";
        let dirs = [
            (format!(r"{root}\İApp"), &x64[..]),
            (format!(r"{root}\{dotted}"), &b"MZ"[..]),
            (format!(r"\\?\{root}\Sp "), &x64[..]),
            (format!(r"{root}\Sp"), &b"MZ"[..]),
        ];
        let mut files = BTreeSet::new();
        for (dir, body) in &dirs {
            fs::create_dir(dir).unwrap();
            let exe = format!(r"{dir}\svc.exe");
            fs::write(&exe, body).unwrap();
            files.insert(exe);
        }
        let x = |dir: &str| {
            check_role(
                Path::new(&format!(r"{dir}\svc.exe")),
                Role::Code,
                &files,
                dir,
            )
        };
        let ok = Ok(RoleOk {
            pe: Some(PeInfo { machine: 0x8664 }),
        });
        assert_eq!(x(&dirs[0].0), ok);
        assert_eq!(x(&dirs[1].0), Err(RoleError::NotPe));
        assert_eq!(x(&dirs[2].0), Err(RoleError::OutsideInstall));
        assert_eq!(x(&dirs[3].0), Err(RoleError::NotPe));
        // `app_files` của lõi đã chữ thường: `i̇app` khớp `i̇App`, không khớp `İApp`.
        let lowered: BTreeSet<String> = files.iter().map(|f| f.to_lowercase()).collect();
        let lx = |dir: &str| {
            check_role(
                Path::new(&format!(r"{dir}\svc.exe")),
                Role::Code,
                &lowered,
                dir,
            )
        };
        assert_eq!(lx(&dirs[0].0), Err(RoleError::NotCopied));
        assert_eq!(lx(&dirs[1].0), Err(RoleError::NotPe));
        assert_eq!(lx(&dirs[2].0), Err(RoleError::OutsideInstall));
    }

    /// ACL xét đúng thư mục: `İApp` cho Users ghi, `i̇App` an toàn; `Sp` cho Users ghi. `Sp `
    /// (verbatim, an toàn) không ở dạng thường → `NotUnderProgramFiles` (bản cũ: `Pass`).
    #[test]
    fn program_tree_acl_checks_the_exact_directory() {
        let t = AclTree::new();
        let pf = t.pf.to_str().unwrap().to_string();
        let dotted = format!("{pf}\\i\u{307}App");
        let cases = [
            (
                format!(r"{pf}\İApp"),
                "(A;;0x1301bf;;;BU)",
                AclRule::WriteAce,
            ),
            (dotted, "", AclRule::Pass),
            (format!(r"\\?\{pf}\Sp "), "", AclRule::NotUnderProgramFiles),
            (format!(r"{pf}\Sp"), "(A;;0x1301bf;;;BU)", AclRule::WriteAce),
        ];
        for (dir, extra, _) in &cases {
            fs::create_dir(dir).unwrap();
            fs::write(format!(r"{dir}\svc.exe"), b"MZ").unwrap();
            set_sddl(Path::new(dir), &AclTree::sddl(&t.me, extra)).unwrap();
            set_sddl(
                Path::new(&format!(r"{dir}\svc.exe")),
                &AclTree::sddl(&t.me, ""),
            )
            .unwrap();
        }
        for (dir, _, want) in &cases {
            assert_eq!(t.rule(Path::new(dir), MAX_TREE_ITEMS), *want, "{dir:?}");
        }
    }

    // ---- phản biện Codex lượt 2 ----

    /// (A) Dòng lệnh: `\??\`/`\\?\` đi qua nhánh verbatim, không bị bỏ tiền tố rồi chuẩn hóa như
    /// Win32 (`App.` giữ nguyên dấu chấm).
    #[test]
    fn command_line_keeps_verbatim_prefixes() {
        let cmd = |c: &str, dir: &str| points_into_command_with(c, dir, &lookup);
        for c in [
            r"\??\C:\App.\svc.exe",
            r"\??\C:\App.\svc.exe -k",
            r#""\??\C:\App.\svc.exe" -k"#,
            r"\\?\C:\App.\svc.exe",
            r#""\\?\C:\App.\svc.exe""#,
            r#""C:\Tools\x.exe" \??\C:\App.\a.conf"#,
        ] {
            // Thư mục cài hợp lệ (Codex lượt 4: thư mục cài verbatim thì mọi kết quả là `true`, không
            // chứng minh gì về dòng lệnh). Bản cũ: `App.` (verbatim) và `App` là hai thư mục khác
            // nhau → `!cmd`. Mặc định chặn: tiền tố thiết bị không ở dạng thường → trỏ vào, kể cả
            // khi thư mục cài ở chỗ khác hẳn.
            assert!(cmd(c, r"C:\App"), "{c:?}");
            assert!(cmd(c, r"D:\Khac"), "{c:?}");
            // Thư mục cài verbatim: không ở dạng thường → trỏ vào.
            assert!(cmd(c, r"\\?\C:\App."), "{c:?}");
            assert!(cmd(c, r"\??\C:\App."), "{c:?}");
        }
        // Đối chứng: cùng dòng lệnh ở dạng thường, thư mục cài khác → không trỏ vào.
        assert!(!cmd(r#""C:\Tools\x.exe" C:\Other\a.conf"#, r"C:\App"));
        assert!(!cmd(r"C:\Other\svc.exe -k", r"C:\App"));
        // Đường dẫn NT bình thường: cũng trỏ vào (bản cũ so được: `!cmd(…Other…)`).
        assert!(cmd(r"\??\C:\App\svc.exe", r"C:\App"));
        assert!(cmd(r"\??\C:\Other\svc.exe -k", r"C:\App"));
    }

    /// (B) Biến môi trường làm xuất hiện tiền tố thiết bị → không chuẩn hóa được (→ "trỏ vào",
    /// kiểm vai trò không đạt).
    #[test]
    fn env_vars_cannot_introduce_device_prefixes() {
        let env = |n: &str| match n.to_ascii_uppercase().as_str() {
            "ROOT" => Some(r"\\?\C:\App.".to_string()),
            "OTHER" => Some(r"\\?\C:\Other".to_string()),
            "NT" => Some(r"\??\C:\Other".to_string()),
            "DEV" => Some("//./C:/Other".to_string()),
            "PLAIN" => Some(r"C:\Other".to_string()),
            _ => None,
        };
        let dir = r"\\?\C:\App.";
        for p in [r"%ROOT%\svc.exe", r"%OTHER%\x", r"%NT%\x", r"%DEV%\x"] {
            assert_eq!(normalize_path_with(p, &env), None, "{p}");
            assert!(points_into_path_with(p, dir, &env), "{p}");
            assert!(points_into_path_with(p, r"C:\App", &env), "{p}");
            assert!(
                points_into_args_with(&format!("/c {p}"), r"C:\App", &env),
                "{p}"
            );
            for c in [
                format!("\"{p}\" -k"),
                format!("{p} -k"),
                format!(r"C:\Tools\x.exe {p}"),
            ] {
                assert!(points_into_command_with(&c, r"C:\App", &env), "{c}");
                assert!(points_into_command_with(&c, dir, &env), "{c}");
            }
        }
        // Biến không mang tiền tố thiết bị: như cũ.
        assert_eq!(
            normalize_path_with(r"%PLAIN%\x", &env),
            comps(&["C:", "Other", "x"])
        );
        assert!(!points_into_path_with(r"%PLAIN%\x", r"C:\App", &env));
        assert!(!points_into_command_with(
            r#""%PLAIN%\x.exe" -k"#,
            r"C:\App",
            &env
        ));
        // Tiền tố có sẵn trong chuỗi gốc thì biến phía sau không bị chặn.
        assert_eq!(
            normalize_path_with(r"\\?\C:\%PLAIN%\x", &env),
            None,
            "`:` trong thành phần"
        );
        assert_eq!(normalize_path_with(r"\\?\C:\App\%MISSING%", &env), None);

        // check_role và phần quyền cao đọc biến của tiến trình: tên riêng của test này.
        let name = "TOS_TEST_W0_DEVICE_ROOT";
        // SAFETY: on Windows std serializes environment access behind its own lock and the OS
        // calls are thread-safe; the variable name is used by this test only.
        unsafe { std::env::set_var(name, r"\\?\C:\Windows") };
        let files = BTreeSet::from([r"c:\windows\system32\cmd.exe".to_string()]);
        let p = format!(r"%{name}%\System32\cmd.exe");
        assert_eq!(normalize_path(&p), None);
        assert_eq!(
            check_role(Path::new(&p), Role::Code, &files, r"C:\Windows"),
            Err(RoleError::OutsideInstall)
        );
        assert!(elevated_params_ok(&[&p], r"C:\Windows").is_err());
        assert!(points_into_path(&p, r"D:\Khac"));
        // SAFETY: as above.
        unsafe { std::env::remove_var(name) };
    }

    // ---- mặc định chặn (lead chính, sau phản biện Codex lượt 3) ----

    /// Biến cho các test mặc định chặn: `DEVROOT` thành tiền tố thiết bị, `OUTER` lồng `INNER`.
    fn strict_env(n: &str) -> Option<String> {
        let v = match n.to_ascii_uppercase().as_str() {
            "DEVROOT" => r"\\?\C:\App",
            "SLASHROOT" => "//?/C:/App",
            "OUTER" => "%INNER%",
            "INNER" => r"C:\Other",
            "LOOP" => "%LOOP%",
            "APP" => r"C:\App",
            "OTHER" => r"C:\Other",
            "PF" => r"C:\Program Files",
            "Q" => r#""C:\Other\x.exe""#,
            "WORD" => "hello",
            "SP" => "a b",
            _ => return None,
        };
        Some(v.to_string())
    }

    /// Bảng dạng không thường (xem [`non_normal_forms_table`]).
    const NON_NORMAL: &[(&str, &str)] = &[
        ("verbatim", r"\\?\C:\Other\x.exe"),
        ("verbatim, App.", r"\\?\C:\App.\x.exe"),
        ("NT", r"\??\C:\Other\x.exe"),
        ("thiết bị", r"\\.\C:\Other\x.exe"),
        ("//?/", "//?/C:/Other/x.exe"),
        (r"\\?/", r"\\?/C:\Other\x.exe"),
        (r"\??/", r"\??/C:\Other\x.exe"),
        ("//./", "//./C:/Other/x.exe"),
        (r"\\./", r"\\./C:\Other\x.exe"),
        (r"/\?\", r"/\?\C:\Other\x.exe"),
        ("/ trộn \\", r"C:\Other/x.exe"),
        ("toàn /", "C:/Other/x.exe"),
        ("ổ rồi /", r"C:/Other\x.exe"),
        ("App.", r"C:\App.\x.exe"),
        ("Other.", r"C:\Other.\x.exe"),
        ("dấu cách cuối", r"C:\Other \x.exe"),
        ("tên cuối có chấm", r"C:\Other\x.exe."),
        ("ADS", r"C:\App\a.exe:s"),
        ("ADS khác thư mục", r"C:\Other\a.exe:s"),
        ("ADS ở thư mục", r"C:\Other:s\a.exe"),
        ("8.3", r"C:\PROGRA~1\x.exe"),
        ("8.3 giữa", r"C:\Other\LONGNA~1\x.exe"),
        ("..", r"C:\App\..\Other\x.exe"),
        (".", r"C:\Other\.\x.exe"),
        ("thành phần rỗng", r"C:\Other\\x.exe"),
        ("hai \\ sau ổ", r"C:\\Other\x.exe"),
        ("UNC localhost", r"\\localhost\c$\Other\x.exe"),
        ("UNC 127.0.0.1", r"\\127.0.0.1\C$\App\x.exe"),
        ("UNC máy khác", r"\\may-khac\share\x.exe"),
        ("UNC verbatim", r"\\?\UNC\may-khac\share\x.exe"),
        ("UNC /", "//may-khac/share/x.exe"),
        ("biến thành tiền tố", r"%DEVROOT%\x.exe"),
        ("biến thành //?/", r"%SLASHROOT%\x.exe"),
        ("biến lồng", r"%OUTER%\x.exe"),
        ("biến tự lồng", r"%LOOP%\x.exe"),
        ("biến chưa định nghĩa", r"%NOPE%\x.exe"),
        ("ký tự cấm *", r"C:\Other\a*.exe"),
        ("ký tự cấm ?", r"C:\Other\a?.exe"),
        ("ký tự cấm <", r"C:\Other\a<b.exe"),
        ("ký tự cấm |", r"C:\Other\a|b.exe"),
        ("ký tự điều khiển", "C:\\Other\\a\u{1}b.exe"),
        ("thiết bị DOS", r"C:\Other\nul.txt"),
        ("thiết bị DOS COM1", r"C:\Other\COM1"),
        ("ổ không phải chữ", r"1:\Other\x.exe"),
        ("ổ thiếu \\", r"C:Other\x.exe"),
        ("gốc ổ hiện tại", r"\Other\x.exe"),
        ("tương đối", r"Other\x.exe"),
        // Codex lượt 4.
        ("DEL", "C:\\Other\\a\u{7f}.exe"),
        ("C1 NEL", "C:\\App\\a\u{85}.ini"),
        ("C1 NEL khác thư mục", "C:\\Other\\a\u{85}.ini"),
        ("C1 CSI", "C:\\Other\\a\u{9b}.exe"),
        ("CR cuối", "C:\\Other\\x.exe\r"),
        ("LF giữa", "C:\\Other\\x\n.exe"),
        ("tương đối theo ổ", "C:App.exe"),
        ("tương đối theo ổ, khác thư mục", "C:Other.exe"),
        ("biến có ngoặc kép", "%Q%"),
        ("biến có ngoặc kép, ghép", r"%Q%\x.exe"),
        ("biến ra chữ", "%WORD%"),
    ];

    /// Bảng dạng không thường: mỗi dòng phải ra "trỏ vào" ở vị trí đường dẫn đơn, exe có ngoặc,
    /// exe không ngoặc, đối số (dòng lệnh và chuỗi đối số của task), và "không đạt" ở phần quyền
    /// cao/`check_role`; viết làm thư mục cài thì mọi kết quả là "trỏ vào"/"không đạt". Phần lớn
    /// dòng nhắm vào `C:\Other` (đoán theo Win32 sẽ ra "không trỏ vào"), vài dòng vào `C:\App`.
    #[test]
    fn non_normal_forms_table() {
        let table = NON_NORMAL;
        let app = r"C:\App";
        for (name, p) in table {
            let why = format!("{name}: {p:?}");
            assert_eq!(normalize_path_with(p, &strict_env), None, "{why}");
            // Đường dẫn đơn.
            assert!(points_into_path_with(p, app, &strict_env), "path {why}");
            // Exe có ngoặc, exe không ngoặc.
            let cmd = |c: &str| points_into_command_with(c, app, &strict_env);
            assert!(cmd(&format!("\"{p}\" -k")), "exe có ngoặc {why}");
            assert!(cmd(&format!("{p} -k")), "exe không ngoặc {why}");
            // Đối số (dòng lệnh service, chuỗi đối số của task), không ngoặc và có ngoặc.
            let quoted = format!("\"{p}\"");
            for a in [*p, quoted.as_str()] {
                assert!(cmd(&format!(r#""C:\Tools\x.exe" {a}"#)), "đối số {why}");
                assert!(
                    points_into_args_with(&format!("/q {a}"), app, &strict_env),
                    "đối số task {why}"
                );
            }
            // Thư mục cài ở dạng này: mọi kết quả là trỏ vào.
            assert!(
                points_into_path_with(r"D:\Khac\x.exe", p, &strict_env),
                "thư mục cài {why}"
            );
            assert!(
                points_into_command_with(r#""D:\Khac\x.exe" -k"#, p, &strict_env),
                "thư mục cài {why}"
            );
            assert!(
                points_into_args_with(r"/q D:\Khac\a.conf", p, &strict_env),
                "thư mục cài {why}"
            );
        }
        // Phần quyền cao và check_role đọc biến của tiến trình: chỉ các dòng không dùng biến tiêm.
        for (name, p) in table.iter().filter(|(_, p)| !p.contains('%')) {
            let why = format!("{name}: {p:?}");
            assert!(
                elevated_args_ok(&[ResolvedArg::Path(Path::new(p))], app).is_err(),
                "{why}"
            );
            assert!(elevated_args_ok(&[], p).is_err(), "{why}");
            assert!(elevated_params_ok(&[], p).is_err(), "{why}");
            // `Parameters` và token chữ: cùng bộ nhận diện với đối số, nhận mọi dòng của bảng
            // (Codex lượt 4: trước đây bỏ qua dòng mà `looks_like_path` không nhận).
            assert!(path_like_arg(p), "{why}");
            assert!(elevated_params_ok(&[p], app).is_err(), "{why}");
            assert!(
                elevated_args_ok(&[ResolvedArg::Text(p)], app).is_err(),
                "{why}"
            );
            let files = BTreeSet::from([p.to_string()]);
            assert_eq!(
                check_role(Path::new(p), Role::Code, &files, app),
                Err(RoleError::OutsideInstall),
                "{why}"
            );
            assert_eq!(
                check_role(Path::new(r"C:\Windows"), Role::Dir, &files, p),
                Err(RoleError::OutsideInstall),
                "{why}"
            );
        }

        // Đối chứng dạng thường: cùng thư mục → trỏ vào; khác thư mục → không.
        let path = |p: &str| points_into_path_with(p, app, &strict_env);
        let cmd = |c: &str| points_into_command_with(c, app, &strict_env);
        let args = |a: &str| points_into_args_with(a, app, &strict_env);
        for p in [r"C:\App\x.exe", r"%APP%\x.exe", r"C:\App\sub dir\x.exe"] {
            assert!(path(p), "{p}");
            assert!(cmd(&format!("\"{p}\" -k")), "{p}");
            assert!(cmd(&format!(r#""C:\Tools\x.exe" "{p}""#)), "{p}");
            assert!(args(&format!("/q \"{p}\"")), "{p}");
        }
        assert!(cmd(r"C:\App\x.exe -k"));
        assert!(args(r"/q C:\App\x.exe"));
        for p in [r"C:\Other\x.exe", r"%OTHER%\x.exe", r"D:\App\x.exe"] {
            assert!(!path(p), "{p}");
            assert!(!cmd(&format!("\"{p}\" -k")), "{p}");
            assert!(!cmd(&format!("{p} -k")), "{p}");
            assert!(!cmd(&format!(r#""C:\Tools\x.exe" {p}"#)), "{p}");
            assert!(!args(&format!("/q {p}")), "{p}");
            assert!(!args(&format!("/q \"{p}\"")), "{p}");
        }
        let a = Path::new(r"C:\App\a");
        assert!(elevated_args_ok(&[ResolvedArg::Path(a)], app).is_ok());
        assert!(elevated_params_ok(&[r"C:\App\a.ini", "8080"], app).is_ok());
        assert!(elevated_params_ok(&[r"C:\Other\a.ini"], app).is_err());
    }

    /// Bất biến (Codex lượt 4): chuỗi nào ra "trỏ vào" ở vị trí đường dẫn đơn thì cũng ra "trỏ
    /// vào" khi đứng làm exe (có ngoặc, không ngoặc) và khi đứng làm một đối số (dòng lệnh
    /// service, chuỗi đối số của task). Xét mọi dòng của bảng dạng không thường và vài dòng đối
    /// chứng ở dạng thường.
    #[test]
    fn path_verdict_carries_to_command_and_args() {
        let app = r"C:\App";
        let controls = [
            r"C:\App\x.exe",
            r"%APP%\x.exe",
            r"C:\App\sub dir\x.exe",
            r"C:\Other\x.exe",
            r"%OTHER%\x.exe",
            r"C:\Other\%SP%.exe",
            r"%INNER%\x.exe",
        ];
        let inputs = NON_NORMAL.iter().map(|(_, p)| *p).chain(controls);
        let mut checked = 0;
        for s in inputs {
            if !points_into_path_with(s, app, &strict_env) {
                continue;
            }
            checked += 1;
            let cmd = |c: &str| points_into_command_with(c, app, &strict_env);
            let args = |a: &str| points_into_args_with(a, app, &strict_env);
            let tok = quote_arg(s);
            assert!(cmd(&format!("\"{s}\"")), "exe có ngoặc {s:?}");
            assert!(cmd(&format!("\"{s}\" -k")), "exe có ngoặc {s:?}");
            if !s.contains(is_blank) {
                assert!(cmd(s), "exe không ngoặc {s:?}");
                assert!(cmd(&format!("{s} -k")), "exe không ngoặc {s:?}");
            }
            assert!(cmd(&format!(r#""C:\Tools\x.exe" {tok}"#)), "đối số {s:?}");
            assert!(args(&tok), "đối số task {s:?}");
            assert!(args(&format!("/q {tok} -v")), "đối số task {s:?}");
        }
        assert!(
            checked > NON_NORMAL.len(),
            "bảng và đối chứng trong thư mục cài"
        );
    }

    /// Các ca Codex lượt 4 nêu (thư mục cài `C:\App`), ngoài bảng.
    #[test]
    fn codex_round4_cases() {
        let app = r"C:\App";
        let path = |p: &str| points_into_path_with(p, app, &strict_env);
        let cmd = |c: &str| points_into_command_with(c, app, &strict_env);
        let args = |a: &str| points_into_args_with(a, app, &strict_env);

        // 1. DEL, C1.
        let del = "C:\\Other\\a\u{7f}.exe";
        assert!(path(del) && cmd(&format!("\"{del}\" -k")) && args(&format!("/q {del}")));
        assert!(elevated_params_ok(&["C:\\App\\a\u{85}.ini"], app).is_err());
        assert!(elevated_params_ok(&["abc\u{7f}"], app).is_err());
        assert!(elevated_args_ok(&[ResolvedArg::Text("abc\u{85}")], app).is_err());

        // 2. Đường dẫn tương đối theo ổ, cả sau dấu `=`.
        assert!(args("C:App.exe"));
        assert!(args(r#""C:App.exe""#));
        assert!(args("/out=C:App.log"));
        assert!(args("--log=\"C:App.log\""));
        assert!(cmd(r#""C:\Tools\x.exe" C:App.exe"#));
        assert!(cmd(r#""C:\Tools\x.exe" /out=C:App.log"#));
        assert!(elevated_params_ok(&["C:App.exe"], app).is_err());
        assert!(elevated_params_ok(&["log=C:App.log"], app).is_err());
        assert!(elevated_args_ok(&[ResolvedArg::Text("C:App.exe")], app).is_err());
        assert!(elevated_args_ok(&[ResolvedArg::Path(Path::new("C:App.exe"))], app).is_err());
        // Chữ thường không đổi: không phải đường dẫn.
        assert!(!args("/q -v 8080 50% a=b"));
        assert!(elevated_params_ok(&["8080", "a=b"], app).is_ok());

        // 3a. Ký tự điều khiển ở cuối: kiểm trước khi cắt khoảng trắng.
        let cr = "C:\\Other\\x.exe\r";
        assert!(path(cr));
        assert!(cmd(cr) && cmd(&format!("\"{cr}\"")) && cmd(&format!("{cr} -k")));
        assert!(cmd("\"C:\\Tools\\x.exe\" -k\r"));
        assert!(args("/q\r") && args("\u{85}/q"));
        // Chỉ dấu cách và tab được cắt; tab vẫn là dấu phân cách đối số.
        assert!(!cmd(" \t\"C:\\Other\\x.exe\"\t-k\t "));
        assert!(!cmd("\"C:\\Other\\x.exe\"\t-k"));
        assert!(!args("/q\tC:\\Other\\a.conf\t"));
        assert!(cmd("\t\"C:\\App\\x.exe\" -k"));

        // 3b. Biến làm xuất hiện dấu `"`.
        assert!(path("%Q%"));
        assert!(cmd("%Q%") && cmd("%Q% -k") && cmd("\"C:\\Tools\\x.exe\" %Q%"));
        assert!(args("%Q%") && args("/q %Q%"));
        // Dấu `"` có sẵn trong chuỗi gốc thì không chặn: `"%OTHER%\x.exe"` như cũ.
        assert!(!cmd(r#""%OTHER%\x.exe" -k"#) && !args(r#"/q "%OTHER%\x.exe""#));

        // Đối số có phần do biến tạo ra luôn được xét (như ở vị trí đường dẫn đơn).
        assert!(args("/u %WORD%") && args("/u=%WORD%"));
        assert!(cmd(r#""C:\Tools\x.exe" %WORD%"#));
        // Biến ra dấu cách: tách sau khi giải; cả hai mảnh đều do biến tạo ra.
        assert!(args("%SP%"));
        assert!(!path(r"C:\Other\%SP%.exe") && !args(r#""C:\Other\%SP%.exe""#));
    }

    /// So theo thành phần (không so tiền tố chuỗi), gấp chữ, bỏ `\` cuối của cả hai bên; ở vị trí
    /// đường dẫn đơn, dòng lệnh (exe và đối số) và chuỗi đối số của task.
    #[test]
    fn normal_paths_compare_by_component() {
        // (đường dẫn, thư mục cài, trỏ vào?)
        let cases = [
            // `C:\Apple` có tiền tố chuỗi `C:\App` nhưng là thư mục khác.
            (r"C:\Apple\x.exe", r"C:\App", false),
            (r"C:\Apple\x.exe", r"C:\App\", false),
            (r"C:\App\x.exe", r"C:\App\", true),
            (r"C:\App\x.exe\", r"C:\App", true),
            (r"C:\APP\X.EXE", r"c:\app", true),
            (r"c:\app\x.exe", r"C:\APP\", true),
            (
                r"C:\Program Files\Acme\x.exe",
                r"C:\PROGRAM FILES\acme",
                true,
            ),
            (r"C:\App2\x.exe", r"C:\App", false),
            (r"C:\x.exe", r"C:\App", false),
            // Chính thư mục cài: coi như trỏ vào (giữ hành vi cũ; `check_role` thì `Dir` đạt, còn
            // `Code` ra `OutsideInstall` — xem `check_role_by_kind`).
            (r"C:\App", r"C:\App", true),
            (r"C:\App\", r"C:\App", true),
            (r"c:\app", r"C:\App\", true),
            // Thư mục cài là gốc ổ: mọi thứ trên ổ đó.
            (r"C:\Other\x.exe", r"C:\", true),
            (r"D:\Other\x.exe", r"C:\", false),
        ];
        for (p, dir, want) in cases {
            let why = format!("{p:?} / {dir:?}");
            assert_eq!(points_into_path_with(p, dir, &lookup), want, "path {why}");
            assert_eq!(
                points_into_command_with(&format!("\"{p}\" -k"), dir, &lookup),
                want,
                "exe có ngoặc {why}"
            );
            // Không ngoặc: có dấu cách thì một tiền tố `CreateProcess` thử là thư mục cài.
            assert_eq!(
                points_into_command_with(&format!("{p} -k"), dir, &lookup),
                want,
                "exe không ngoặc {why}"
            );
            assert_eq!(
                points_into_command_with(&format!(r#""D:\Tools\x.exe" "{p}""#), dir, &lookup),
                want,
                "đối số {why}"
            );
            assert_eq!(
                points_into_args_with(&format!("/q \"{p}\""), dir, &lookup),
                want,
                "đối số task {why}"
            );
        }
        assert_eq!(norm(r"C:\App\"), comps(&["C:", "App"]));
        assert_eq!(norm(r"C:\"), comps(&["C:"]));
        assert_eq!(norm(r"C:\\"), None);
        assert_eq!(norm(r"C:\App\\"), None);
    }

    /// Một lượt giải biến tổng cộng; đường dẫn đơn, dòng lệnh và chuỗi đối số cho cùng kết quả
    /// (Codex lượt 3: `OUTER=%INNER%`, `INNER=C:\Other` → bản cũ: path `true`, command `false`).
    #[test]
    fn env_vars_expand_once_and_path_matches_command() {
        let app = r"C:\App";
        let path = |p: &str| points_into_path_with(p, app, &strict_env);
        let cmd = |c: &str| points_into_command_with(c, app, &strict_env);
        let args = |a: &str| points_into_args_with(a, app, &strict_env);
        assert_eq!(normalize_path_with(r"%OUTER%\svc.exe", &strict_env), None);
        assert!(path(r"%OUTER%\svc.exe"));
        assert!(cmd(r#""%OUTER%\svc.exe" -k"#));
        assert!(cmd(r"%OUTER%\svc.exe -k"));
        assert!(cmd(r#""C:\Tools\x.exe" %OUTER%\a.conf"#));
        assert!(args(r"/c %OUTER%\a.conf"));
        for p in [
            r"%OUTER%\svc.exe",
            r"%INNER%\svc.exe",
            r"%LOOP%\svc.exe",
            r"%NOPE%\svc.exe",
            r"%APP%\svc.exe",
            r"%APP%\..\Other\svc.exe",
            r"%OTHER%\svc.exe",
            r"%DEVROOT%\svc.exe",
            r"%PF%\Acme\svc.exe",
            r"C:\App\svc.exe",
            r"C:\Other\svc.exe",
            r"C:\Other\50%\svc.exe",
            r"\\?\C:\Other\svc.exe",
            "//?/C:/Other/svc.exe",
        ] {
            let want = path(p);
            assert_eq!(cmd(&format!("\"{p}\" -k")), want, "exe {p}");
            assert_eq!(
                cmd(&format!(r#""C:\Tools\x.exe" "{p}""#)),
                want,
                "đối số {p}"
            );
            assert_eq!(args(&format!("/q \"{p}\"")), want, "đối số task {p}");
        }
        assert!(!path(r"%INNER%\svc.exe"));
        assert!(!cmd(r#""%INNER%\svc.exe" -k"#));
        assert!(path(r"%APP%\svc.exe"));
        assert!(!path(r"%PF%\Acme\svc.exe"));
        // Giá trị biến có dấu cách trong dòng lệnh không ngoặc: tách sau khi giải (như SCM).
        assert!(!cmd(r#""%PF%\Acme\svc.exe""#));
        assert!(points_into_command_with(
            r"%PF%\Acme\svc.exe -k",
            r"C:\Program Files\Acme",
            &strict_env
        ));
    }

    /// Với dạng thường, `GetFullPathNameW` là phép đồng nhất (vi sai với API thật), nên không cần
    /// gọi nó trong đường quyết định.
    #[cfg(windows)]
    #[test]
    fn get_full_path_name_is_identity_on_normal_forms() {
        use windows::Win32::Storage::FileSystem::GetFullPathNameW;
        let full = |p: &str| {
            let w = HSTRING::from(p);
            let mut buf = vec![0u16; 4096];
            // SAFETY: `buf` is a live, writable slice; the path is a NUL-terminated HSTRING; no
            // file-part pointer is requested.
            let len = unsafe { GetFullPathNameW(&w, Some(&mut buf), None) } as usize;
            assert!(len > 0 && len < buf.len(), "{p:?}");
            String::from_utf16_lossy(&buf[..len])
        };
        let inputs = [
            r"C:\",
            r"C:\App",
            r"C:\App\x.exe",
            r"c:\Program Files\Acme\svc.exe",
            r"D:\a b\c d.txt",
            r"C:\App\a..b\x",
            r"C:\App\.hidden\x",
            r"C:\App\x.tar.gz",
            r"C:\Ứng dụng\Tiếng Việt.exe",
            "C:\\i\u{307}App\\x",
            r"C:\App\conx\nulx.txt",
            r"C:\App\a;b,c=d+e[f]{g}'h`i!j@k#l$m&n(o)p",
            r"Z:\deep\x\y\z",
        ];
        for p in inputs {
            let c = normal_form(p).unwrap_or_else(|| panic!("{p:?}"));
            assert_eq!(full(p), p, "{p:?}");
            // Dựng lại từ thành phần cũng ra cùng chuỗi.
            let back = if c.len() == 1 {
                format!(r"{}\", c[0])
            } else {
                joined(&c)
            };
            assert_eq!(back, p, "{p:?}");
        }
        // Đối chứng: các dạng bị loại này thì API đổi chuỗi, nên không thể coi là đồng nhất.
        for p in [
            r"C:\App.\x",
            r"C:\App\x.",
            r"C:\App\..\x",
            r"C:\App\.\x",
            "C:/App/x",
            r"C:\App\\x",
        ] {
            assert_eq!(normal_form(p), None, "{p:?}");
            assert_ne!(full(p), p, "{p:?}");
        }
    }

    /// Chỉ đọc: ACL mặc định của `Program Files` (Windows 11) đạt cả luật tổ tiên lẫn luật cây;
    /// `C:\` nằm trên gốc nên không xét.
    #[test]
    fn default_program_files_acl_passes_read_only() {
        let pf = known_folder(&FOLDERID_ProgramFiles).unwrap();
        let comps = normalize_path(pf.to_str().unwrap()).unwrap();
        assert_eq!(comps.len(), 2, "{comps:?}");
        assert_eq!(
            check_dir(&comps, Scope::Ancestor, &TRUSTED_SIDS),
            AclRule::Pass
        );
        assert_eq!(check_dir(&comps, Scope::Tree, &TRUSTED_SIDS), AclRule::Pass);
        let v = program_tree_secure(&pf.join("TransferOS-khong-co")).unwrap();
        assert_eq!(
            v,
            AclVerdict {
                secure: false,
                rule: AclRule::ReadError
            }
        );
        let v = program_tree_secure(Path::new(r"C:\TransferOS-khong-co")).unwrap();
        assert_eq!(v.rule, AclRule::NotUnderProgramFiles);
        let v = program_tree_secure(&pf).unwrap();
        assert_eq!(v.rule, AclRule::NotUnderProgramFiles);
    }
}
