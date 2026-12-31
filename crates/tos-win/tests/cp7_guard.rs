//! CP-7 (ADR 0018 mục 9): hai quy tắc kiểm bằng quét mã nguồn của cả workspace (như `disallowed-methods` của
//! `clippy.toml`, nhưng clippy không cấm được theo đối số):
//!
//! 1. Không mã nào (trừ test) đọc `ProgramData`, `PROGRAMDATA` hay `ALLUSERSPROFILE` từ biến môi trường: user thường
//!    đặt được biến của tiến trình mình, và thư mục dữ liệu phải lấy từ known folder
//!    (`tos_win::data_root::program_data_dir`).
//! 2. Các file ghi vào thư mục dữ liệu không gọi `create_dir_all` (trừ test): gốc và mục con chỉ tạo qua
//!    `data_root::open_data_root`, bên dưới chỉ tạo từng cấp (`tos_core::create_one`).
//!
//! Phần test bị bỏ: file `*tests.rs`, thư mục `tests`, và từ dòng `#[cfg(test)]` có `mod` ngay sau trở đi.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if p.is_dir() {
            if name != "tests" && name != "target" && name != "node_modules" {
                rust_files(&p, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            out.push(p);
        }
    }
}

/// Mã không phải test của `text`: cắt ở `#[cfg(test)]` đứng ngay trước một `mod`.
fn non_test(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut end = lines.len();
    for (i, l) in lines.iter().enumerate() {
        if l.trim() == "#[cfg(test)]"
            && lines.get(i + 1).is_some_and(|n| {
                n.trim_start().starts_with("mod ") || n.trim_start().starts_with("pub mod ")
            })
        {
            end = i;
            break;
        }
    }
    lines[..end].join("\n")
}

/// Bỏ chú thích dòng (`//`, `///`, `//!`): cho phép tài liệu nhắc tên hàm bị cấm.
fn code_only(text: &str) -> String {
    text.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn compact(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn sources() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_files(&workspace().join("crates"), &mut files);
    let gui = workspace()
        .join("apps")
        .join("gui")
        .join("src-tauri")
        .join("src");
    if gui.is_dir() {
        rust_files(&gui, &mut files);
    }
    assert!(files.len() > 50, "quét được quá ít file: {}", files.len());
    files
        .into_iter()
        .map(|p| {
            let text = fs::read_to_string(&p).unwrap();
            (p, code_only(&non_test(&text)))
        })
        .collect()
}

#[test]
fn no_program_data_from_environment() {
    let mut bad = Vec::new();
    for (p, code) in sources() {
        let c = compact(&code);
        for name in ["programdata", "allusersprofile"] {
            for call in ["env::var(", "env::var_os(", "getenvironmentvariable"] {
                if c.contains(&format!("{call}\"{name}\""))
                    || c.contains(&format!("{call}w!(\"{name}\")"))
                {
                    bad.push(format!("{} đọc {name} từ biến môi trường", p.display()));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn no_create_dir_all_on_data_paths() {
    let data_files = [
        "crates/tos-core/src/journal.rs",
        "crates/tos-core/src/received.rs",
        "crates/tos-core/src/report.rs",
        "crates/tos-core/src/run.rs",
        "crates/tos-core/src/applier.rs",
        "crates/tos-cli/src/target.rs",
        "crates/tos-cli/src/lib.rs",
        "crates/tos-agent/src/real.rs",
        "crates/tos-agent/src/lib.rs",
        "crates/tos-agent/src/received.rs",
        "crates/tos-win/src/staging.rs",
        "crates/tos-win/src/logfile.rs",
        "crates/tos-win/src/data_root.rs",
    ];
    let mut bad = Vec::new();
    for f in data_files {
        let text = fs::read_to_string(workspace().join(f)).unwrap();
        if code_only(&non_test(&text)).contains("create_dir_all") {
            bad.push(f);
        }
    }
    assert!(bad.is_empty(), "create_dir_all trên đường dữ liệu: {bad:?}");
}

#[test]
fn guard_sees_what_it_bans() {
    // Quét phải bắt được cách viết thường gặp, kể cả xuống dòng do rustfmt.
    let c = compact(&code_only(
        "let b = std::env::var(\n    \"ProgramData\",\n)?;",
    ));
    assert!(c.contains("env::var(\"programdata\""));
    assert_eq!(non_test("a\n#[cfg(test)]\nmod tests {\nb\n}"), "a");
    assert_eq!(code_only("x // create_dir_all"), "x ");
}
