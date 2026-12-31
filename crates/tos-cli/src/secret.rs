//! Mật khẩu gói của `tos-cli` (P6-2c; ADR 0015 mục 7, ADR 0017 mục 5).
//!
//! Nguồn, theo thứ tự: `--password-file <file>` (hoặc `password_file` trong file cấu hình), biến môi trường
//! `TOS_PACKAGE_PASSWORD` (lấy rồi xóa ở đầu `main`, [`tos_win::take_env_var_at_startup`]), rồi hỏi bàn phím
//! không hiện chữ. Không bao giờ nhận mật khẩu qua đối số dòng lệnh. Có cả file lẫn biến → mã 2 (không đoán).
//!
//! Mật khẩu chỉ nằm trong `Zeroizing`/[`Password`]; không in, không log, không vào lời báo lỗi.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::Result;
use tos_package::{MIN_PASSWORD_CHARS, Password, UnlockError};
use zeroize::Zeroizing;

use crate::{EXIT_BAD_PACKAGE, EXIT_PASSWORD, EXIT_USAGE, Warn, fail};

/// Tên biến môi trường mang mật khẩu gói (chạy không người, ADR 0015 mục 7).
pub const PASSWORD_ENV: &str = tos_win::PACKAGE_PASSWORD_ENV;
/// File mật khẩu lớn hơn chừng này thì chắc chắn chọn nhầm file.
const MAX_PASSWORD_FILE: u64 = 4096;
/// Số lần hỏi bàn phím (mở gói: số lần sai mật khẩu, ADR 0015 mục 7; đặt mật khẩu: số lần nhập lại).
pub const MAX_TRIES: usize = 3;

/// Lời từ chối `--password <x>`: câu cố định, không bao giờ kèm giá trị đã gõ.
pub const PASSWORD_ARG_REFUSED: &str = "tos-cli không nhận mật khẩu trên dòng lệnh (lộ trong danh sách tiến trình \
     và lịch sử lệnh). Dùng --password-file <file>, biến môi trường TOS_PACKAGE_PASSWORD, hoặc bỏ --password để \
     được hỏi mật khẩu";
const BOTH_SOURCES: &str = "có cả --password-file (hoặc `password_file` trong file cấu hình) lẫn biến môi trường \
     TOS_PACKAGE_PASSWORD; chỉ dùng một trong hai";
const NO_ENCRYPT_WITH_PASSWORD: &str = "đã chọn không mã hóa (--no-encrypt hoặc `encrypt = false`) nhưng vẫn có \
     mật khẩu (--password-file, `password_file` hoặc biến TOS_PACKAGE_PASSWORD). Bỏ một trong hai rồi chạy lại";
const EMPTY_ENV: &str = "biến môi trường TOS_PACKAGE_PASSWORD để trống";
/// Lời dặn hiện một lần lúc đặt mật khẩu (ADR 0015 mục 7 (a)).
pub const NO_RECOVERY: &str = "Không có cách lấy lại mật khẩu. Quên mật khẩu = không mở được gói.";
const ASK_NEW: &str = "Mật khẩu gói (ít nhất 8 ký tự, không hiện khi gõ): ";
const ASK_AGAIN: &str = "Nhập lại mật khẩu: ";
const NO_INPUT: &str = "không đọc được mật khẩu từ bàn phím. Khi chạy không có cửa sổ lệnh, hãy dùng --password-file \
     hoặc biến TOS_PACKAGE_PASSWORD. Đã dừng, chưa ghi gì";

/// Hỏi mật khẩu không hiện chữ. `None` = không có bàn phím (hết dữ liệu vào, không có console).
pub type Prompt = Box<dyn FnMut(&str) -> Option<Zeroizing<String>> + Send>;

/// Nguồn mật khẩu và lựa chọn mã hóa của một lệnh.
#[derive(Default)]
pub struct Secrets {
    /// `TOS_PACKAGE_PASSWORD`, đã lấy ra (và xóa khỏi môi trường) ở đầu `main`.
    pub from_env: Option<Zeroizing<String>>,
    /// `--password-file` hoặc `password_file` của file cấu hình.
    pub file: Option<PathBuf>,
    /// `--no-encrypt` / `encrypt = false`: ghi gói không mã hóa.
    pub no_encrypt: bool,
    /// `require_encrypted = true`: máy mới từ chối gói không mã hóa (mã 9, không hỏi).
    pub require_encrypted: bool,
    /// Chạy không người (`run`, ADR 0017 mục 4): gói không mã hóa → mã 9, không hỏi.
    pub unattended: bool,
    /// Bàn phím; `None` khi chạy không người.
    pub prompt: Option<Prompt>,
}

impl Secrets {
    /// Máy thật: hỏi trên cửa sổ lệnh, không hiện chữ ([`tos_win::read_console_password`]).
    pub fn keyboard() -> Self {
        Self {
            prompt: Some(Box::new(read_hidden)),
            ..Self::default()
        }
    }

    /// Mật khẩu từ file hoặc biến (không hỏi). Có cả hai hoặc rỗng → mã 2 (biến vẫn giữ để lần gọi sau báo cùng lỗi).
    /// Biến được **lấy ra** (không chép): sau lần gọi này `from_env` rỗng, bản rõ chỉ còn trong giá trị trả về.
    fn fixed(&mut self) -> Result<Option<Zeroizing<String>>> {
        match (&self.file, &self.from_env) {
            (Some(_), Some(_)) => Err(fail(EXIT_USAGE, BOTH_SOURCES)),
            (Some(f), None) => read_password_file(f).map(Some),
            (None, Some(v)) if v.is_empty() => Err(fail(EXIT_USAGE, EMPTY_ENV)),
            (None, Some(_)) => Ok(self.from_env.take()),
            (None, None) => Ok(None),
        }
    }

    /// Kiểm nguồn mật khẩu khi gói không cần mật khẩu (gói rõ): file + biến, biến hay file rỗng vẫn là mã 2, không
    /// lặng lẽ bỏ qua. Mật khẩu đọc được bị xóa ngay.
    pub fn check_sources(&mut self) -> Result<()> {
        self.fixed().map(drop)
    }

    /// Mật khẩu để **ghi** gói (`export`, `send`). `None` = không mã hóa (`--no-encrypt`). Hỏi hai lần khi không có
    /// file hay biến; hai lần khác nhau hoặc quá ngắn thì hỏi lại, tối đa [`MAX_TRIES`] lượt. Không có bàn phím → mã 7.
    pub fn for_writing(&mut self, warn: &mut Warn) -> Result<Option<Password>> {
        if self.no_encrypt {
            if self.file.is_some() || self.from_env.is_some() {
                return Err(fail(EXIT_USAGE, NO_ENCRYPT_WITH_PASSWORD));
            }
            return Ok(None);
        }
        let password = match self.fixed()? {
            Some(mut p) => Password::new(std::mem::take(&mut *p)).map_err(|_| {
                fail(
                    EXIT_USAGE,
                    format!("mật khẩu gói quá ngắn: cần ít nhất {MIN_PASSWORD_CHARS} ký tự"),
                )
            })?,
            None => self.ask_new(warn)?,
        };
        warn(NO_RECOVERY);
        Ok(Some(password))
    }

    fn ask_new(&mut self, warn: &mut Warn) -> Result<Password> {
        let Some(prompt) = self.prompt.as_mut() else {
            return Err(fail(
                EXIT_PASSWORD,
                "cần mật khẩu để mã hóa gói nhưng không có ai nhập: dùng --password-file (hoặc `password_file`), \
                 biến môi trường TOS_PACKAGE_PASSWORD, hoặc tắt mã hóa (--no-encrypt, `encrypt = false`)",
            ));
        };
        for _ in 0..MAX_TRIES {
            let mut first = prompt(ASK_NEW).ok_or_else(|| fail(EXIT_PASSWORD, NO_INPUT))?;
            let second = prompt(ASK_AGAIN).ok_or_else(|| fail(EXIT_PASSWORD, NO_INPUT))?;
            if *first != *second {
                warn("Hai lần nhập không khớp; nhập lại.");
                continue;
            }
            match Password::new(std::mem::take(&mut *first)) {
                Ok(p) => return Ok(p),
                Err(_) => warn(&format!(
                    "Mật khẩu phải có ít nhất {MIN_PASSWORD_CHARS} ký tự; nhập lại."
                )),
            }
        }
        Err(fail(
            EXIT_PASSWORD,
            format!(
                "chưa đặt được mật khẩu sau {MAX_TRIES} lượt nhập (hai lần gõ không khớp hoặc quá ngắn); đã dừng, \
                 chưa ghi gì. Chạy lại lệnh để nhập lại"
            ),
        ))
    }

    /// Mở khóa gói mã hóa `id`: gọi `try_unlock` với mật khẩu theo thứ tự nguồn. Mật khẩu từ file/biến: sai là
    /// dừng ngay (mã 7). Bàn phím: sai thì hỏi lại, tối đa [`MAX_TRIES`] lần sai rồi mã 7. Sai mật khẩu luôn là mã 7,
    /// không bao giờ 9 (ADR 0017 mục 7); gói hỏng → 9. Lời báo chỉ có câu cố định và mã gói.
    pub fn unlock<T>(
        &mut self,
        warn: &mut Warn,
        id: &str,
        mut try_unlock: impl FnMut(&Password) -> Result<T, UnlockError>,
    ) -> Result<T> {
        if let Some(mut p) = self.fixed()? {
            let password = Password::for_unlock(std::mem::take(&mut *p));
            return try_unlock(&password).map_err(|e| unlock_error(e, id));
        }
        let Some(prompt) = self.prompt.as_mut() else {
            return Err(fail(
                EXIT_PASSWORD,
                format!(
                    "gói {id} đã mã hóa, cần mật khẩu: dùng --password-file (hoặc `password_file`) hoặc biến môi \
                     trường TOS_PACKAGE_PASSWORD"
                ),
            ));
        };
        for n in 1..=MAX_TRIES {
            let mut input = prompt(&format!("Mật khẩu của gói {id} (không hiện khi gõ): "))
                .ok_or_else(|| fail(EXIT_PASSWORD, NO_INPUT))?;
            let password = Password::for_unlock(std::mem::take(&mut *input));
            match try_unlock(&password) {
                Ok(t) => return Ok(t),
                Err(UnlockError::WrongPassword) if n < MAX_TRIES => {
                    warn(&format!("{} Nhập lại.", UnlockError::WrongPassword));
                }
                Err(UnlockError::WrongPassword) => {
                    return Err(fail(
                        EXIT_PASSWORD,
                        format!(
                            "sai mật khẩu {MAX_TRIES} lần; đã dừng, chưa thay đổi gì trên máy này. Chạy lại \
                             lệnh khi đã có đúng mật khẩu của gói"
                        ),
                    ));
                }
                Err(e) => return Err(unlock_error(e, id)),
            }
        }
        unreachable!("vòng hỏi luôn trả về ở lần cuối")
    }
}

/// Lỗi mở khóa → lỗi có mã thoát: sai mật khẩu 7, gói hỏng 9.
fn unlock_error(e: UnlockError, id: &str) -> anyhow::Error {
    match e {
        UnlockError::WrongPassword => fail(
            EXIT_PASSWORD,
            format!("gói {id}: {}", UnlockError::WrongPassword),
        ),
        UnlockError::Io(e) => anyhow::Error::from(e).context(format!("đọc gói {id}")),
        // Gói tăng dần mở được, gói nền (đúng byte) thì không: như gói nền không khớp (hợp đồng P6-3 (a2)).
        e @ UnlockError::BaseWrongPassword(_) => fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id}: {e}; chưa thay đổi gì trên máy này"),
        ),
        // Gói tăng dần: gói nền thiếu hay không khớp (câu cố định của tos-package / `find_base`, chỉ kèm mã gói nền).
        UnlockError::BaseMissing(why) | UnlockError::BaseMismatch(why) => fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id}: {why}; chưa thay đổi gì trên máy này"),
        ),
        // Lý do kiểm manifest đã giải mã có thể mang tên luồng, đường dẫn trong gói: không chép (P6-3 (a2), như #180).
        UnlockError::Corrupt(_) => fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id} hỏng hoặc không hợp lệ; chưa thay đổi gì trên máy này"),
        ),
        other => fail(
            EXIT_BAD_PACKAGE,
            format!("gói {id} hỏng hoặc không hợp lệ: {other}"),
        ),
    }
}

/// Đọc file mật khẩu: UTF-8 (bỏ BOM của Notepad: là mã hóa ký tự, không phải chữ của mật khẩu), bỏ **đúng một**
/// `\n` hoặc `\r\n` cuối, không cắt gì khác. Không đọc được → mã 7; rỗng, quá lớn, không phải UTF-8 → mã 2.
fn read_password_file(path: &Path) -> Result<Zeroizing<String>> {
    let unreadable = || {
        fail(
            EXIT_PASSWORD,
            format!("không đọc được file mật khẩu {}", path.display()),
        )
    };
    let file = fs::File::open(path).map_err(|_| unreadable())?;
    // Cấp đủ trước để bộ đệm không phải cấp lại (bản cũ sẽ nằm lại trong bộ nhớ đã trả).
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_FILE as usize + 64));
    file.take(MAX_PASSWORD_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() as u64 > MAX_PASSWORD_FILE {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "file mật khẩu {} quá lớn (tối đa {MAX_PASSWORD_FILE} byte): chọn nhầm file?",
                path.display()
            ),
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        fail(
            EXIT_USAGE,
            format!(
                "file mật khẩu {} phải lưu dạng UTF-8 (Notepad: Save as → Encoding UTF-8)",
                path.display()
            ),
        )
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if text.is_empty() {
        return Err(fail(
            EXIT_USAGE,
            format!("file mật khẩu {} để trống", path.display()),
        ));
    }
    Ok(Zeroizing::new(text.to_owned()))
}

/// Hỏi mật khẩu trên cửa sổ lệnh, không hiện chữ. Không có cửa sổ lệnh → `None` (bên gọi dừng mã 7, câu
/// [`NO_INPUT`]). Lỗi đọc (dòng quá dài, Unicode hỏng) in lý do (không chứa chữ đã gõ) rồi cũng trả `None`.
fn read_hidden(question: &str) -> Option<Zeroizing<String>> {
    match tos_win::read_console_password(question) {
        Ok(got) => got,
        Err(e) => {
            eprintln!("Lỗi khi đọc mật khẩu: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Mật khẩu thử sinh lúc chạy (không có mật khẩu thật trong mã).
    fn fresh() -> String {
        crate::new_package_id().unwrap()
    }

    fn collect() -> (Warn, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (
            Box::new(move |m| s.lock().unwrap().push(m.to_string())),
            seen,
        )
    }

    fn scripted(answers: Vec<String>) -> Prompt {
        let mut it = answers.into_iter();
        Box::new(move |_| it.next().map(Zeroizing::new))
    }

    fn code(e: &anyhow::Error) -> i32 {
        crate::exit_code(e)
    }

    #[test]
    fn password_file_strips_exactly_one_newline() {
        let dir = tempfile::tempdir().unwrap();
        let pw = fresh();
        for (body, want) in [
            (format!("{pw}\n"), pw.clone()),
            (format!("{pw}\r\n"), pw.clone()),
            (format!("{pw}\n\n"), format!("{pw}\n")),
            (format!("{pw}\r\n\r\n"), format!("{pw}\r\n")),
            (format!(" {pw} \n"), format!(" {pw} ")),
            (format!("\u{feff}{pw}\n"), pw.clone()),
            (pw.clone(), pw.clone()),
        ] {
            let f = dir.path().join("mk.txt");
            fs::write(&f, &body).unwrap();
            assert_eq!(*read_password_file(&f).unwrap(), want, "{body:?}");
        }
    }

    #[test]
    fn empty_or_bad_password_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("mk.txt");
        for body in [&b""[..], b"\n", b"\r\n", &[0xff, 0xfe, 0x41]] {
            fs::write(&f, body).unwrap();
            let e = read_password_file(&f).unwrap_err();
            assert_eq!(code(&e), EXIT_USAGE, "{body:?}");
        }
        fs::write(&f, vec![b'a'; MAX_PASSWORD_FILE as usize + 1]).unwrap();
        assert_eq!(code(&read_password_file(&f).unwrap_err()), EXIT_USAGE);
        let missing = dir.path().join("khong-co.txt");
        assert_eq!(
            code(&read_password_file(&missing).unwrap_err()),
            EXIT_PASSWORD
        );
    }

    #[test]
    fn file_and_env_together_is_usage_error() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("mk.txt");
        let pw = fresh();
        fs::write(&f, &pw).unwrap();
        let (mut warn, _) = collect();
        let mut s = Secrets {
            file: Some(f),
            from_env: Some(Zeroizing::new(pw.clone())),
            ..Secrets::default()
        };
        let e = s.for_writing(&mut warn).unwrap_err();
        assert_eq!(code(&e), EXIT_USAGE);
        assert!(!format!("{e:#}").contains(&pw));
        let e = s.unlock(&mut warn, "g", |_| Ok(())).unwrap_err();
        assert_eq!(code(&e), EXIT_USAGE);
    }

    #[test]
    fn empty_env_is_usage_error_and_short_is_refused() {
        let (mut warn, _) = collect();
        let mut s = Secrets {
            from_env: Some(Zeroizing::new(String::new())),
            ..Secrets::default()
        };
        assert_eq!(code(&s.for_writing(&mut warn).unwrap_err()), EXIT_USAGE);
        assert_eq!(
            code(&s.unlock(&mut warn, "g", |_| Ok(())).unwrap_err()),
            EXIT_USAGE
        );
        let mut s = Secrets {
            from_env: Some(Zeroizing::new("ngan".into())),
            ..Secrets::default()
        };
        assert_eq!(code(&s.for_writing(&mut warn).unwrap_err()), EXIT_USAGE);
    }

    #[test]
    fn env_password_is_taken_not_copied() {
        let (mut warn, _) = collect();
        let mut s = Secrets {
            from_env: Some(Zeroizing::new(fresh())),
            ..Secrets::default()
        };
        assert!(s.for_writing(&mut warn).unwrap().is_some());
        assert!(
            s.from_env.is_none(),
            "biến phải được lấy ra, không giữ bản sao"
        );
        let mut s = Secrets {
            from_env: Some(Zeroizing::new(fresh())),
            ..Secrets::default()
        };
        s.unlock(&mut warn, "g", |_| Ok(())).unwrap();
        assert!(s.from_env.is_none());
    }

    #[test]
    fn no_encrypt_with_a_password_source_is_usage_error() {
        let (mut warn, seen) = collect();
        let mut s = Secrets {
            no_encrypt: true,
            from_env: Some(Zeroizing::new(fresh())),
            ..Secrets::default()
        };
        assert_eq!(code(&s.for_writing(&mut warn).unwrap_err()), EXIT_USAGE);
        let mut s = Secrets {
            no_encrypt: true,
            ..Secrets::default()
        };
        assert!(s.for_writing(&mut warn).unwrap().is_none());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn unattended_without_password_is_exit_7() {
        let (mut warn, _) = collect();
        let mut s = Secrets::default();
        assert_eq!(code(&s.for_writing(&mut warn).unwrap_err()), EXIT_PASSWORD);
        assert_eq!(
            code(&s.unlock(&mut warn, "g", |_| Ok(())).unwrap_err()),
            EXIT_PASSWORD
        );
    }

    #[test]
    fn keyboard_asks_again_on_mismatch_and_short() {
        let (mut warn, seen) = collect();
        let pw = fresh();
        let mut s = Secrets {
            prompt: Some(scripted(vec![
                pw.clone(),
                format!("{pw}x"),
                "ngan".into(),
                "ngan".into(),
                pw.clone(),
                pw.clone(),
            ])),
            ..Secrets::default()
        };
        assert!(s.for_writing(&mut warn).unwrap().is_some());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert_eq!(seen[2], NO_RECOVERY);
        assert!(seen.iter().all(|m| !m.contains(&pw)));
    }

    #[test]
    fn keyboard_gives_up_after_three_rounds() {
        let (mut warn, _) = collect();
        let mut s = Secrets {
            prompt: Some(scripted(
                (0..6).map(|i| format!("khong-khop-{i}")).collect(),
            )),
            ..Secrets::default()
        };
        assert_eq!(code(&s.for_writing(&mut warn).unwrap_err()), EXIT_PASSWORD);
        // Hết dữ liệu vào giữa chừng → mã 7.
        let mut s = Secrets {
            prompt: Some(scripted(vec![fresh()])),
            ..Secrets::default()
        };
        assert_eq!(code(&s.for_writing(&mut warn).unwrap_err()), EXIT_PASSWORD);
    }

    #[test]
    fn wrong_password_is_7_three_tries_on_keyboard_one_otherwise() {
        let (mut warn, _) = collect();
        let tries = Arc::new(Mutex::new(0));
        let wrong = |t: Arc<Mutex<i32>>| {
            move |_: &Password| -> Result<(), UnlockError> {
                *t.lock().unwrap() += 1;
                Err(UnlockError::WrongPassword)
            }
        };
        let mut s = Secrets {
            prompt: Some(scripted((0..5).map(|_| fresh()).collect())),
            ..Secrets::default()
        };
        let e = s.unlock(&mut warn, "g", wrong(tries.clone())).unwrap_err();
        assert_eq!(code(&e), EXIT_PASSWORD);
        assert_eq!(*tries.lock().unwrap(), MAX_TRIES as i32);

        *tries.lock().unwrap() = 0;
        let mut s = Secrets {
            from_env: Some(Zeroizing::new(fresh())),
            prompt: Some(scripted((0..5).map(|_| fresh()).collect())),
            ..Secrets::default()
        };
        let e = s.unlock(&mut warn, "g", wrong(tries.clone())).unwrap_err();
        assert_eq!(code(&e), EXIT_PASSWORD);
        assert_eq!(
            *tries.lock().unwrap(),
            1,
            "biến môi trường: dừng ở lần sai đầu"
        );

        let mut s = Secrets {
            prompt: Some(scripted(vec![fresh(), fresh()])),
            ..Secrets::default()
        };
        let mut n = 0;
        let ok = s.unlock(&mut warn, "g", |_| {
            n += 1;
            if n == 2 {
                Ok(7)
            } else {
                Err(UnlockError::WrongPassword)
            }
        });
        assert_eq!(ok.unwrap(), 7);
        let e = s
            .unlock(&mut warn, "g", |_| -> Result<(), _> {
                Err(UnlockError::Corrupt("x".into()))
            })
            .unwrap_err();
        assert_eq!(code(&e), EXIT_PASSWORD, "hết dữ liệu vào trước khi thử");
        let mut s = Secrets {
            from_env: Some(Zeroizing::new(fresh())),
            ..Secrets::default()
        };
        let e = s
            .unlock(&mut warn, "g", |_| -> Result<(), _> {
                Err(UnlockError::Corrupt("x".into()))
            })
            .unwrap_err();
        assert_eq!(code(&e), EXIT_BAD_PACKAGE);
        // Gói tăng dần mở được, gói nền thì không (hợp đồng P6-3 (a2)): mã 9, không hỏi lại, câu cố định.
        let mut s = Secrets {
            prompt: Some(scripted(vec![fresh(), fresh()])),
            ..Secrets::default()
        };
        let mut tries = 0;
        let e = s
            .unlock(&mut warn, "g", |_| -> Result<(), _> {
                tries += 1;
                Err(UnlockError::BaseWrongPassword("nen".into()))
            })
            .unwrap_err();
        assert_eq!((code(&e), tries), (EXIT_BAD_PACKAGE, 1));
        assert!(
            format!("{e:#}").contains("mật khẩu khác hoặc gói nền hỏng"),
            "{e:#}"
        );
    }
}
