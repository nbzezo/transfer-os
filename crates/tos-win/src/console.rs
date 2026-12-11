//! Hỏi mật khẩu gói trên cửa sổ lệnh, không hiện chữ (ADR 0015 mục 7, ADR 0017 mục 5).
//!
//! Đọc thẳng từ `CONIN$` bằng `ReadConsoleW` vào bộ đệm UTF-16 `Zeroizing` cấp sẵn, rồi giải mã vào `String`
//! `Zeroizing` đã cấp đủ chỗ (như [`crate::take_env_var_at_startup`]): không có bản sao trung gian nào không được
//! xóa. Câu hỏi ghi ra `CONOUT$`, nên vẫn hỏi được khi stdin/stdout của tiến trình bị chuyển hướng.
//!
//! Giới hạn: Ctrl+C lúc đang gõ dùng trình xử lý mặc định của Windows, tức là kết thúc tiến trình ngay, nên guard
//! không kịp bật lại chế độ hiện chữ. PowerShell (PSReadLine) và cmd tự đặt lại chế độ console khi hiện dấu nhắc
//! lệnh kế tiếp.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, GetConsoleMode, ReadConsoleW,
    SetConsoleMode, WriteConsoleW,
};
use windows::core::w;
use zeroize::Zeroizing;

use crate::{Ctx, Result, WinError};

/// Số đơn vị UTF-16 tối đa của một lần gõ, kể cả `\r\n` cuối. Dài hơn → lỗi (phần thừa được đọc bỏ).
const MAX_UNITS: usize = 1024;

/// Hỏi `question` trên cửa sổ lệnh rồi đọc một dòng không hiện chữ.
///
/// - Không có cửa sổ lệnh (mở `CONIN$`/`CONOUT$` lỗi: tiến trình chạy nền, dịch vụ) → `Ok(None)`.
/// - Dòng gõ quá [`MAX_UNITS`] đơn vị UTF-16, không phải UTF-16 hợp lệ, hoặc không nhận được gì → `WinError::Invalid`
///   (không trả chuỗi rỗng lặng lẽ). Lời lỗi không chứa chữ đã gõ.
/// - Gõ Enter ngay → `Ok(Some(""))`: bên gọi tự kiểm độ dài.
///
/// Chế độ hiện chữ được bật lại khi hàm trả về, kể cả khi lỗi hay panic (guard `Drop`).
pub fn read_console_password(question: &str) -> Result<Option<Zeroizing<String>>> {
    let Some(input) = open_console(w!("CONIN$")) else {
        return Ok(None);
    };
    let Some(output) = open_console(w!("CONOUT$")) else {
        return Ok(None);
    };
    let out = HANDLE(output.as_raw_handle());
    let question: Vec<u16> = question.encode_utf16().collect();
    // SAFETY: `out` là handle console mở ở trên, còn sống tới cuối hàm; `question` là slice hợp lệ.
    unsafe { WriteConsoleW(out, &question, None, None) }.ctx("ghi câu hỏi ra cửa sổ lệnh")?;
    let line = {
        let echo_off = EchoOff::new(HANDLE(input.as_raw_handle()))?;
        let line = read_line(echo_off.input);
        drop(echo_off);
        // Đã tắt hiện chữ nên phím Enter không xuống dòng: tự xuống dòng cho câu sau.
        // SAFETY: như lần ghi ở trên.
        unsafe { WriteConsoleW(out, &[u16::from(b'\r'), u16::from(b'\n')], None, None) }
            .ctx("ghi ra cửa sổ lệnh")?;
        line?
    };
    decode_line(&line).map(Some)
}

/// Mở `CONIN$`/`CONOUT$` của cửa sổ lệnh đang gắn với tiến trình. Không có → `None`.
fn open_console(name: windows::core::PCWSTR) -> Option<OwnedHandle> {
    // SAFETY: `name` là chuỗi hằng kết thúc NUL; handle trả về được `OwnedHandle` nhận ngay.
    let h = unsafe {
        CreateFileW(
            name,
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()?;
    // SAFETY: CreateFileW thành công nên `h` là handle đang mở, chưa ai sở hữu.
    Some(unsafe { OwnedHandle::from_raw_handle(h.0) })
}

/// Tắt hiện chữ trên `CONIN$`; `Drop` đặt lại chế độ cũ (cả khi lỗi hay panic). Phải bỏ trước handle `input`.
struct EchoOff {
    input: HANDLE,
    old: CONSOLE_MODE,
}

impl EchoOff {
    fn new(input: HANDLE) -> Result<Self> {
        let mut old = CONSOLE_MODE(0);
        // SAFETY: `input` là handle `CONIN$` đang mở; `old` là con trỏ ra hợp lệ.
        unsafe { GetConsoleMode(input, &mut old) }.ctx("đọc chế độ cửa sổ lệnh")?;
        // Đọc theo dòng (Enter kết thúc), không hiện chữ.
        let quiet = CONSOLE_MODE((old.0 | ENABLE_LINE_INPUT.0) & !ENABLE_ECHO_INPUT.0);
        // SAFETY: như trên.
        unsafe { SetConsoleMode(input, quiet) }.ctx("tắt hiện chữ trên cửa sổ lệnh")?;
        Ok(Self { input, old })
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: `input` còn mở: bên tạo giữ handle sống lâu hơn guard. Lỗi ở đây không làm gì thêm được.
        let _ = unsafe { SetConsoleMode(self.input, self.old) };
    }
}

/// Đọc một dòng vào bộ đệm cấp sẵn (không cấp lại). Dòng dài quá thì đọc bỏ phần thừa rồi báo lỗi, để phần
/// thừa không rơi vào lần đọc sau.
fn read_line(input: HANDLE) -> Result<Zeroizing<Vec<u16>>> {
    let mut buf: Zeroizing<Vec<u16>> = Zeroizing::new(vec![0; MAX_UNITS]);
    let n = read_into(input, &mut buf)?;
    buf.truncate(n); // không cấp lại; phần sau `n` vẫn được xóa khi bỏ (Zeroizing xóa cả dung lượng)
    if n == MAX_UNITS && buf.last() != Some(&u16::from(b'\n')) {
        let mut rest: Zeroizing<Vec<u16>> = Zeroizing::new(vec![0; MAX_UNITS]);
        loop {
            let m = read_into(input, &mut rest)?;
            if m == 0 || rest[m - 1] == u16::from(b'\n') {
                break;
            }
        }
    }
    Ok(buf)
}

fn read_into(input: HANDLE, buf: &mut [u16]) -> Result<usize> {
    let mut n = 0u32;
    // SAFETY: `buf` là vùng ghi hợp lệ `buf.len()` đơn vị u16 (≤ MAX_UNITS nên vừa u32); `n` là con trỏ ra.
    unsafe {
        ReadConsoleW(
            input,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut n,
            None,
        )
    }
    .ctx("đọc bàn phím")?;
    Ok(n as usize)
}

/// Cắt đúng một `\r\n` (hoặc `\n`) cuối rồi giải mã UTF-16 vào `String` `Zeroizing` cấp đủ chỗ.
/// Không có xuống dòng (dòng quá dài, không nhận được gì) hoặc UTF-16 lẻ cặp → lỗi.
fn decode_line(units: &[u16]) -> Result<Zeroizing<String>> {
    let body = match units {
        [] => return Err(WinError::Invalid("không nhận được gì từ bàn phím".into())),
        [rest @ .., 0x0D, 0x0A] | [rest @ .., 0x0A] => rest,
        _ if units.len() >= MAX_UNITS => {
            return Err(WinError::Invalid(format!(
                "mật khẩu dài quá {} ký tự",
                MAX_UNITS - 2
            )));
        }
        _ => {
            return Err(WinError::Invalid(
                "mật khẩu chưa kết thúc bằng Enter".into(),
            ));
        }
    };
    let mut out = Zeroizing::new(String::with_capacity(body.len() * 3));
    for c in char::decode_utf16(body.iter().copied()) {
        match c {
            Ok(ch) => out.push(ch), // ≤ 3 byte UTF-8 cho mỗi đơn vị UTF-16: không cấp lại
            Err(_) => {
                return Err(WinError::Invalid(
                    "mật khẩu có ký tự không hợp lệ (không phải Unicode)".into(),
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn strips_exactly_one_line_end() {
        assert_eq!(
            decode_line(&units("mat-khau\r\n")).unwrap().as_str(),
            "mat-khau"
        );
        assert_eq!(
            decode_line(&units("mat-khau\n")).unwrap().as_str(),
            "mat-khau"
        );
        assert_eq!(decode_line(&units("a\r\n\r\n")).unwrap().as_str(), "a\r\n");
        assert_eq!(
            decode_line(&units(" có dấu \r\n")).unwrap().as_str(),
            " có dấu "
        );
        assert_eq!(decode_line(&units("\r\n")).unwrap().as_str(), "");
        // Ký tự ngoài BMP (cặp UTF-16) giải mã đúng, không cấp lại.
        let s = decode_line(&units("🔑khóa\r\n")).unwrap();
        assert_eq!(s.as_str(), "🔑khóa");
    }

    #[test]
    fn bad_input_is_an_error_not_empty() {
        assert!(decode_line(&[]).is_err());
        assert!(decode_line(&units("thiếu-enter")).is_err());
        let mut lone = units("ab");
        lone.push(0xD800); // nửa cặp UTF-16
        lone.extend(units("\r\n"));
        let err = decode_line(&lone).unwrap_err().to_string();
        assert!(!err.contains("ab"), "lời lỗi không chứa chữ đã gõ: {err}");
        let long = vec![u16::from(b'x'); MAX_UNITS];
        assert!(
            decode_line(&long)
                .unwrap_err()
                .to_string()
                .contains("dài quá")
        );
    }

    /// Cờ cho tiến trình con của [`no_console_is_none`].
    const CHILD: &str = "TOS_CONSOLE_CHILD";

    /// Tiến trình không có cửa sổ lệnh (`DETACHED_PROCESS`) → `Ok(None)`, không lỗi, không treo.
    #[test]
    fn no_console_is_none() {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "console::tests::no_console_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .creation_flags(DETACHED_PROCESS)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
    }

    #[test]
    #[ignore = "chỉ chạy làm tiến trình con của no_console_is_none"]
    fn no_console_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        assert!(read_console_password("không hiện: ").unwrap().is_none());
    }

    /// Guard bật lại chế độ cũ cả khi panic. Không có cửa sổ lệnh (CI chạy nền) thì bỏ qua.
    #[test]
    fn echo_guard_restores_mode_even_on_panic() {
        let Some(input) = open_console(w!("CONIN$")) else {
            return;
        };
        let h = HANDLE(input.as_raw_handle());
        let mut before = CONSOLE_MODE(0);
        // SAFETY: `h` là handle `CONIN$` đang mở; `before` là con trỏ ra hợp lệ.
        if unsafe { GetConsoleMode(h, &mut before) }.is_err() {
            return;
        }
        let r = std::panic::catch_unwind(|| {
            let g = EchoOff::new(h).unwrap();
            let mut now = CONSOLE_MODE(0);
            // SAFETY: như trên.
            unsafe { GetConsoleMode(g.input, &mut now) }.unwrap();
            assert!(!now.contains(ENABLE_ECHO_INPUT));
            panic!("thử panic khi đang tắt hiện chữ");
        });
        assert!(r.is_err());
        let mut after = CONSOLE_MODE(0);
        // SAFETY: như trên.
        unsafe { GetConsoleMode(h, &mut after) }.unwrap();
        assert_eq!(after, before);
    }
}
