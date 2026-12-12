//! Mật khẩu gói qua biến môi trường (ADR 0015 mục 7, ADR 0017 mục 5): lấy ra rồi xóa ngay lúc khởi
//! động, và không truyền sang tiến trình con.
//!
//! `std::env::remove_var` là `unsafe` ở edition 2024 (luồng khác có thể đang đọc môi trường), nên lớp
//! bọc nằm ở đây (`unsafe` chỉ ở `tos-win`, AGENTS.md). Mọi chỗ sinh tiến trình con ngoài test trong
//! `tos-win`/`tos-apps`/`tos-core` dựng `Command` qua [`child_command`].

use std::ffi::OsStr;
use std::process::Command;

use windows::Win32::Foundation::{ERROR_ENVVAR_NOT_FOUND, GetLastError, SetLastError, WIN32_ERROR};
use windows::Win32::System::Environment::GetEnvironmentVariableW;
use windows::core::HSTRING;
use zeroize::Zeroizing;

use crate::{Result, WinError};

/// Tên biến môi trường chứa mật khẩu gói (`tos-cli`, chế độ không người; ADR 0015 mục 7).
pub const PACKAGE_PASSWORD_ENV: &str = "TOS_PACKAGE_PASSWORD";

/// Các biến bí mật không bao giờ truyền sang tiến trình con: danh sách **duy nhất**, dùng cho
/// [`child_command`] và [`child_environment_block`] (khối môi trường của `CreateProcessW` trong
/// `launch`).
pub const SECRET_ENV_VARS: &[&str] = &[PACKAGE_PASSWORD_ENV];

/// Tên biến thuộc [`SECRET_ENV_VARS`] (tên biến Windows không phân biệt hoa thường).
fn is_secret_env(name: &OsStr) -> bool {
    SECRET_ENV_VARS.iter().any(|s| name.eq_ignore_ascii_case(s))
}

/// Khối môi trường Unicode cho `CreateProcessW`/`CreateProcessAsUserW` (cùng cờ
/// `CREATE_UNICODE_ENVIRONMENT`): môi trường hiện tại trừ [`SECRET_ENV_VARS`].
pub fn child_environment_block() -> Vec<u16> {
    environment_block(std::env::vars_os())
}

/// Dựng khối `TÊN=giá trị\0…\0` từ các cặp, bỏ biến bí mật, sắp theo tên không phân biệt hoa
/// thường (thứ tự Windows yêu cầu). Khối rỗng vẫn kết thúc bằng hai NUL.
fn environment_block(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut kept: Vec<(Vec<u16>, Vec<u16>)> = vars
        .into_iter()
        .filter(|(k, _)| !k.is_empty() && !is_secret_env(k))
        .map(|(k, v)| (k.encode_wide().collect(), v.encode_wide().collect()))
        .collect();
    let upper = |k: &[u16]| -> Vec<u16> {
        String::from_utf16_lossy(k)
            .to_uppercase()
            .encode_utf16()
            .collect()
    };
    kept.sort_by_cached_key(|(k, _)| upper(k));
    let mut block = Vec::new();
    for (k, v) in kept {
        block.extend_from_slice(&k);
        block.push(u16::from(b'='));
        block.extend_from_slice(&v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// Lấy biến `name` rồi xóa nó khỏi môi trường của tiến trình này; giá trị trả trong `Zeroizing`.
///
/// **Chỉ gọi ở đầu `main`, trước khi sinh luồng nào** (kể cả runtime tokio, log ghi nền): xóa biến
/// khi luồng khác đang đọc môi trường là hành vi không xác định. Gọi một lần cho mỗi biến.
///
/// - Không có biến → `Ok(None)`.
/// - Có biến nhưng không phải Unicode hợp lệ → vẫn xóa, trả `WinError::Invalid` (không nuốt lặng lẽ
///   thành `None`).
/// - `name` rỗng hoặc chứa `=`/NUL → `WinError::Invalid`, không đụng môi trường.
///
/// Giá trị đi thẳng từ khối môi trường vào bộ đệm UTF-16 `Zeroizing`, rồi giải mã vào `String`
/// `Zeroizing` đã cấp đủ chỗ (không cấp lại giữa chừng): không có bản sao trung gian nào không được
/// xóa. Không log giá trị. Hàm chỉ bảo đảm biến không còn đọc được qua `std::env`/Win32 và tiến trình
/// con sinh sau không kế thừa nó; bộ nhớ cũ của khối môi trường do Windows quản lý.
pub fn take_env_var_at_startup(name: &str) -> Result<Option<Zeroizing<String>>> {
    if name.is_empty() || name.contains(['=', '\0']) {
        return Err(WinError::Invalid(format!(
            "tên biến môi trường không hợp lệ: {name:?}"
        )));
    }
    let wide = HSTRING::from(name);
    // Thiếu chỗ thì cấp bộ đệm mới (bộ cũ chưa nhận gì, tự xóa khi bỏ), không `resize`.
    let mut buf: Zeroizing<Vec<u16>> = Zeroizing::new(vec![0; 128]);
    // SAFETY: theo hợp đồng của hàm, bên gọi gọi ở đầu `main` trước khi sinh luồng nào, nên không
    // luồng nào khác đọc hay ghi môi trường cùng lúc (điều kiện của `remove_var`). `wide` là chuỗi
    // kết thúc NUL sống suốt khối; `buf` là slice hợp lệ, Win32 ghi không quá `buf.len()` phần tử.
    // `name` đã kiểm không rỗng, không có `=`/NUL.
    let got: std::result::Result<usize, WIN32_ERROR> = unsafe {
        let got = loop {
            SetLastError(WIN32_ERROR(0));
            let n = GetEnvironmentVariableW(&wide, Some(&mut buf[..])) as usize;
            if n == 0 {
                match GetLastError() {
                    ERROR_ENVVAR_NOT_FOUND => return Ok(None),
                    WIN32_ERROR(0) => break Ok(0), // biến rỗng
                    e => break Err(e),
                }
            }
            if n < buf.len() {
                break Ok(n); // số ký tự đã chép, không kể NUL
            }
            buf = Zeroizing::new(vec![0; n]); // `n` = cỡ cần, kể cả NUL
        };
        std::env::remove_var(name);
        got
    };
    let len = got.map_err(|e| WinError::Api {
        what: format!("đọc biến môi trường {name}"),
        source: e.into(),
    })?;
    let mut out = Zeroizing::new(String::with_capacity(len * 3));
    for c in char::decode_utf16(buf[..len].iter().copied()) {
        match c {
            Ok(ch) => out.push(ch), // ≤ 3 byte UTF-8 cho mỗi đơn vị UTF-16: không cấp lại
            Err(_) => {
                return Err(WinError::Invalid(format!(
                    "biến môi trường {name} không phải Unicode hợp lệ (đã xóa)"
                )));
            }
        }
    }
    Ok(Some(out))
}

/// `Command` cho mọi tiến trình con ngoài test: luôn bỏ [`SECRET_ENV_VARS`] (gồm
/// [`PACKAGE_PASSWORD_ENV`]) khỏi môi trường của tiến trình con, kể cả khi tiến trình này chưa gọi [`take_env_var_at_startup`].
pub fn child_command(program: impl AsRef<OsStr>) -> Command {
    // Chỗ duy nhất trong mã sản phẩm được gọi `Command::new` (clippy.toml `disallowed-methods`): ngay sau đó bỏ biến
    // mật khẩu gói.
    #[allow(clippy::disallowed_methods)]
    let mut cmd = Command::new(program);
    for name in SECRET_ENV_VARS {
        cmd.env_remove(name);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::process::Output;

    use super::*;

    /// Tiến trình con chạy đúng một test `#[ignore]` của file này; chỉ làm việc khi có cờ
    /// `TOS_SECRET_ENV_CHILD` (chạy `--ignored` cả bộ thì các test con trả về ngay).
    const CHILD: &str = "TOS_SECRET_ENV_CHILD";
    const EXPECT: &str = "TOS_SECRET_ENV_EXPECT";

    /// Chạy test con trong tiến trình riêng, một luồng test (`remove_var` cần không có luồng khác đọc
    /// môi trường). `expect`: giá trị mong đợi cho test con so sánh (chỉ mật khẩu thử).
    fn run_child(test: &str, password: Option<&OsStr>, expect: Option<&str>) -> Output {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            &format!("secret_env::tests::{test}"),
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1");
        if let Some(e) = expect {
            cmd.env(EXPECT, e);
        }
        match password {
            Some(p) => cmd.env(PACKAGE_PASSWORD_ENV, p),
            None => cmd.env_remove(PACKAGE_PASSWORD_ENV),
        };
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "tiến trình con {test} lỗi: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn said(out: &Output, marker: &str) -> bool {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.ends_with(marker)) // libtest in dấu hiệu sau "test <tên> ... "
    }

    /// Mật khẩu thử sinh lúc chạy (không có mật khẩu cố định trong mã).
    fn test_password() -> String {
        let nanos = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap_or_default()
            .as_nanos();
        format!("thu-{nanos:x}-{}", std::process::id())
    }

    /// (a) Có biến: trả đúng giá trị, sau đó `std::env::var` là `NotPresent`.
    #[test]
    fn taken_password_is_returned_and_removed() {
        let pw = test_password();
        let out = run_child("child_takes_password", Some(OsStr::new(&pw)), Some(&pw));
        assert!(
            said(&out, "TAKEN-OK"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&pw));
    }

    #[test]
    #[ignore = "tiến trình con của taken_password_is_returned_and_removed"]
    fn child_takes_password() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let want = std::env::var(EXPECT).unwrap();
        let got = take_env_var_at_startup(PACKAGE_PASSWORD_ENV)
            .unwrap()
            .unwrap();
        assert_eq!(*got, want);
        assert_eq!(
            std::env::var(PACKAGE_PASSWORD_ENV),
            Err(std::env::VarError::NotPresent)
        );
        // Gọi lại: không còn gì.
        assert!(
            take_env_var_at_startup(PACKAGE_PASSWORD_ENV)
                .unwrap()
                .is_none()
        );
        println!("TAKEN-OK");
    }

    /// (b) Tiến trình con dựng bằng `child_command` không thấy biến, kể cả khi tiến trình cha còn biến
    /// (chưa gọi `take_env_var_at_startup`). Đối chứng: `Command` thường thấy biến.
    #[test]
    fn child_command_hides_the_password_from_children() {
        let pw = test_password();
        let out = run_child("child_spawns_cmd", Some(OsStr::new(&pw)), None);
        assert!(
            said(&out, "HIDDEN-OK"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&pw));
    }

    #[test]
    #[ignore = "tiến trình con của child_command_hides_the_password_from_children"]
    fn child_spawns_cmd() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let pw = std::env::var(PACKAGE_PASSWORD_ENV).unwrap();
        // `set TÊN` in biến và trả 0 khi có; không có thì trả 1 và không in gì ra stdout.
        let set = ["/c", "set", PACKAGE_PASSWORD_ENV];
        let hidden = child_command("cmd").args(set).output().unwrap();
        assert!(!hidden.status.success());
        assert!(!String::from_utf8_lossy(&hidden.stdout).contains(&pw));
        let seen = Command::new("cmd").args(set).output().unwrap();
        assert!(
            seen.status.success(),
            "đối chứng: Command thường phải thấy biến"
        );
        assert!(String::from_utf8_lossy(&seen.stdout).contains(&pw));
        println!("HIDDEN-OK");
    }

    /// (b2) Khối môi trường cho `CreateProcessW` (`launch`) không có biến bí mật, kể cả khi tiến
    /// trình cha còn biến; vẫn có các biến khác.
    #[test]
    fn environment_block_hides_the_password() {
        let pw = test_password();
        let out = run_child("child_builds_block", Some(OsStr::new(&pw)), None);
        assert!(
            said(&out, "BLOCK-OK"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&pw));
    }

    #[test]
    #[ignore = "tiến trình con của environment_block_hides_the_password"]
    fn child_builds_block() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let pw = std::env::var(PACKAGE_PASSWORD_ENV).unwrap();
        let block = String::from_utf16(&child_environment_block()).unwrap();
        assert!(block.ends_with("\0\0"));
        let names: Vec<String> = block
            .split('\0')
            .filter(|e| !e.is_empty())
            .map(|e| {
                // Tên kết thúc ở `=` đầu tiên sau ký tự đầu (`=C:=C:\\` có tên `=C:`).
                let end = e
                    .char_indices()
                    .skip(1)
                    .find(|&(_, c)| c == '=')
                    .map_or(e.len(), |(i, _)| i);
                e[..end].to_string()
            })
            .collect();
        assert!(
            !names
                .iter()
                .any(|n| n.eq_ignore_ascii_case(PACKAGE_PASSWORD_ENV))
        );
        assert!(!block.contains(&pw));
        assert!(names.iter().any(|n| n.eq_ignore_ascii_case("SystemRoot")));
        assert!(names.iter().any(|n| n.eq_ignore_ascii_case(CHILD)));
        println!("BLOCK-OK");
    }

    /// Dựng khối thuần: bỏ biến bí mật không phân biệt hoa thường, sắp theo tên không phân biệt
    /// hoa thường, `=C:` giữ nguyên, khối rỗng là hai NUL.
    #[test]
    fn environment_block_format() {
        let pair = |k: &str, v: &str| (OsString::from(k), OsString::from(v));
        let block = environment_block([
            pair("zeta", "1"),
            pair("tos_package_password", "bi-mat-gia"),
            pair("Alpha", "a=b"),
            pair("=C:", r"C:\x"),
            pair(PACKAGE_PASSWORD_ENV, "bi-mat-gia"),
            pair("beta", ""),
        ]);
        let text = String::from_utf16(&block).unwrap();
        assert_eq!(text, "=C:=C:\\x\0Alpha=a=b\0beta=\0zeta=1\0\0");
        assert_eq!(environment_block([]), vec![0, 0]);
        assert_eq!(SECRET_ENV_VARS, [PACKAGE_PASSWORD_ENV]);
    }

    /// (c) Không có biến → `None`.
    #[test]
    fn missing_password_is_none() {
        let out = run_child("child_finds_nothing", None, None);
        assert!(
            said(&out, "NONE-OK"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[test]
    #[ignore = "tiến trình con của missing_password_is_none"]
    fn child_finds_nothing() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        assert!(
            take_env_var_at_startup(PACKAGE_PASSWORD_ENV)
                .unwrap()
                .is_none()
        );
        println!("NONE-OK");
    }

    /// Biến không phải Unicode hợp lệ (UTF-16 lẻ cặp) → lỗi riêng, và biến vẫn bị xóa.
    #[test]
    fn invalid_unicode_is_an_error_and_still_removed() {
        let bad = OsString::from_wide(&[0x0061, 0xD800, 0x0062]);
        let out = run_child("child_rejects_invalid", Some(&bad), None);
        assert!(
            said(&out, "INVALID-OK"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[test]
    #[ignore = "tiến trình con của invalid_unicode_is_an_error_and_still_removed"]
    fn child_rejects_invalid() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        assert!(std::env::var_os(PACKAGE_PASSWORD_ENV).is_some());
        assert!(matches!(
            take_env_var_at_startup(PACKAGE_PASSWORD_ENV),
            Err(WinError::Invalid(_))
        ));
        assert!(std::env::var_os(PACKAGE_PASSWORD_ENV).is_none());
        println!("INVALID-OK");
    }

    /// Tên sai: lỗi, không đụng môi trường (không cần tiến trình con: không xóa gì).
    #[test]
    fn bad_names_are_refused() {
        for name in ["", "A=B", "A\0B"] {
            assert!(matches!(
                take_env_var_at_startup(name),
                Err(WinError::Invalid(_))
            ));
        }
    }
}
