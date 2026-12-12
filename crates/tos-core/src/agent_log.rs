//! Nhật ký `tracing` (CP-6, ADR 0018 mục 8): bộ lọc mức log cố định dùng chung cho `tos-agent` và `tos-cli`, và nhật
//! ký của agent **mở trễ theo vai**.
//!
//! - Không bao giờ đọc `RUST_LOG`: agent thừa hưởng môi trường của GUI (người dùng kiểm soát), và mức debug/trace của
//!   crate bên thứ ba có thể ghi dữ liệu khung hay header. Mức cố định: crate `tos-*` [`TOS_CRATES`] ở mức chọn, crate
//!   khác `warn`.
//! - Agent ghi vào **vùng đệm RAM** có giới hạn ngay từ đầu `main`. File `data_dir\logs\agent.log` chỉ mở ở lần đầu
//!   agent làm việc của máy đích ([`AgentLog::activate`]); máy nguồn không bao giờ ghi nhật ký ra đĩa
//!   ([`AgentLog::to_source`] khóa vĩnh viễn trong tiến trình).
//! - Mỗi dòng tối đa [`Limits::line`] byte; tối đa [`Limits::files`] file × [`Limits::file`] byte, xoay vòng.

use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

/// Crate của dự án (tên crate Rust). Thêm crate `tos-*` mới vào workspace thì thêm vào đây (test
/// `tos_crates_cover_workspace` báo thiếu).
pub const TOS_CRATES: &[&str] = &[
    "tos_agent",
    "tos_apps",
    "tos_cli",
    "tos_core",
    "tos_ipc",
    "tos_model",
    "tos_package",
    "tos_transport",
    "tos_win",
];

/// Tên file nhật ký đang ghi; file cũ là `agent.1.log`, `agent.2.log`...
pub const LOG_FILE: &str = "agent.log";

/// Dòng cuối ghi vào file khi agent chuyển sang vai máy nguồn.
pub const SOURCE_LINE: &str = "agent chuyển sang vai máy nguồn, ngừng ghi nhật ký\n";

/// Dấu cuối dòng bị cắt (tính trong [`Limits::line`]).
const CUT_MARK: &str = " …[cắt]\n";

/// Bộ lọc cố định: crate `tos-*` ở `tos`, crate khác ở `other`. Không đọc biến môi trường nào.
pub fn log_filter(tos: LevelFilter, other: LevelFilter) -> EnvFilter {
    let mut directives = other.to_string().to_ascii_lowercase();
    for c in TOS_CRATES {
        directives.push_str(&format!(",{c}={}", tos.to_string().to_ascii_lowercase()));
    }
    EnvFilter::new(directives)
}

/// Mức của crate `tos-*`: `info`, hay `debug` khi có `--log-debug`.
pub fn tos_level(debug: bool) -> LevelFilter {
    if debug {
        LevelFilter::DEBUG
    } else {
        LevelFilter::INFO
    }
}

/// Giới hạn cỡ của nhật ký agent.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Vùng đệm RAM (byte); đầy thì bỏ dòng cũ nhất.
    pub ram: usize,
    /// Cỡ tối đa một file (byte).
    pub file: u64,
    /// Số file tối đa, kể cả file đang ghi.
    pub files: u8,
    /// Cỡ tối đa một dòng (byte), kể cả dấu cắt.
    pub line: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            ram: 256 * 1024,
            file: 10 * 1024 * 1024,
            files: 3,
            line: 4 * 1024,
        }
    }
}

/// Thư mục nhật ký đã mở. Bản Windows: [`win_store`]; bản không ACL cho test: [`plain_store`].
pub trait LogStore: Send {
    /// Mở `name` để ghi nối (chưa có thì tạo); trả file và cỡ hiện tại. `Ok(None)`: tiến trình khác đang giữ.
    #[allow(clippy::type_complexity)]
    fn open_append(&self, name: &str) -> io::Result<Option<(Box<dyn Write + Send>, u64)>>;
    /// Xóa `name`; không có thì thôi.
    fn remove(&self, name: &str) -> io::Result<()>;
    /// Đổi tên `from` → `to`, không ghi đè; `from` không có thì thôi.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
}

/// Mở (tạo nếu cần) thư mục nhật ký; chỉ gọi ở [`AgentLog::activate`].
pub type OpenStore = Box<dyn Fn() -> io::Result<Box<dyn LogStore>> + Send + Sync>;

/// Tên file thứ `i` (0 = đang ghi).
fn file_name(i: u8) -> String {
    match i {
        0 => LOG_FILE.into(),
        n => format!("agent.{n}.log"),
    }
}

thread_local! {
    /// Luồng này đang giữ khóa nhật ký: panic hook không ghi (tránh tự khóa).
    static IN_LOG: Cell<bool> = const { Cell::new(false) };
}

enum Mode {
    /// Chưa biết vai: chỉ RAM, chờ `activate`.
    Ram,
    /// Đang mở file (ngoài khóa); dòng mới vẫn vào RAM.
    Activating,
    File {
        store: Box<dyn LogStore>,
        file: Box<dyn Write + Send>,
        len: u64,
    },
    /// Không mở được file (agent khác giữ, lỗi): chỉ RAM tới hết tiến trình.
    RamOnly,
    /// Đã làm việc máy nguồn: chỉ RAM tới hết tiến trình, không bao giờ mở file.
    SourceSeen,
}

struct State {
    mode: Mode,
    ram: VecDeque<Box<[u8]>>,
    ram_bytes: usize,
}

struct Inner {
    state: Mutex<State>,
    /// Báo khi `activate` rời `Activating` (để `to_source` chờ, không để file được tạo sau khi đã sang vai nguồn).
    settled: Condvar,
    limits: Limits,
    open_store: OpenStore,
}

/// Nhật ký của agent. Rẻ khi `clone` (dùng chung một trạng thái).
#[derive(Clone)]
pub struct AgentLog(Arc<Inner>);

/// Kết quả một lần thử mở file, để báo **sau khi** nhả khóa.
enum Opened {
    Done,
    Busy,
    Failed(Option<i32>),
}

impl AgentLog {
    pub fn new(open_store: OpenStore, limits: Limits) -> Self {
        Self(Arc::new(Inner {
            state: Mutex::new(State {
                mode: Mode::Ram,
                ram: VecDeque::new(),
                ram_bytes: 0,
            }),
            settled: Condvar::new(),
            limits,
            open_store,
        }))
    }

    /// Subscriber ghi vào nhật ký này, mức cố định ([`log_filter`]).
    pub fn subscriber(&self, debug: bool) -> impl tracing::Subscriber + Send + Sync + use<> {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(self.clone())
            .with_env_filter(log_filter(tos_level(debug), LevelFilter::WARN))
            .finish()
    }

    /// Đặt làm subscriber toàn cục. Gọi một lần ở đầu `main` của agent.
    pub fn install(&self, debug: bool) -> Result<(), tos_model::ModelError> {
        tracing::subscriber::set_global_default(self.subscriber(debug))
            .map_err(|e| tos_model::ModelError::Other(format!("không dựng được nhật ký: {e}")))
    }

    fn lock(&self) -> Guard<'_> {
        IN_LOG.with(|f| f.set(true));
        Guard(Some(
            self.0.state.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    }

    /// Agent bắt đầu làm việc của máy đích: mở `logs\agent.log` (lần đầu), xả vùng đệm RAM vào. Gọi lại thì không làm
    /// gì. Đã có [`to_source`](Self::to_source), hay lần mở trước thất bại → không mở.
    pub fn activate(&self) {
        {
            let mut st = self.lock();
            if !matches!(st.mode, Mode::Ram) {
                return;
            }
            st.mode = Mode::Activating;
        }
        // Mở ngoài khóa: dòng log của luồng khác (kể cả của chính bước mở) vẫn vào RAM.
        let opened = (self.0.open_store)().and_then(|store| {
            Ok(store
                .open_append(LOG_FILE)?
                .map(|(file, len)| (store, file, len)))
        });
        let report = {
            let mut st = self.lock();
            // `to_source` chờ tới khi rời `Activating` (xem đó), nên ở đây vẫn là `Activating`.
            let report = match opened {
                Ok(Some((store, file, len))) => {
                    st.mode = Mode::File { store, file, len };
                    let lines: Vec<_> = st.ram.drain(..).collect();
                    st.ram_bytes = 0;
                    for line in lines {
                        st.append(line, &self.0.limits);
                    }
                    Opened::Done
                }
                Ok(None) => {
                    st.mode = Mode::RamOnly;
                    Opened::Busy
                }
                Err(e) => {
                    st.mode = Mode::RamOnly;
                    Opened::Failed(e.raw_os_error())
                }
            };
            self.0.settled.notify_all();
            report
        };
        match report {
            Opened::Done => {}
            Opened::Busy => {
                tracing::warn!(
                    "agent khác đang giữ file nhật ký; nhật ký lần này chỉ giữ trong bộ nhớ"
                )
            }
            Opened::Failed(os_code) => {
                tracing::warn!(
                    ?os_code,
                    "không mở được file nhật ký; nhật ký lần này chỉ giữ trong bộ nhớ"
                )
            }
        }
    }

    /// Agent làm việc của máy nguồn: file đang mở thì ghi [`SOURCE_LINE`] rồi đóng; từ đó tới hết tiến trình chỉ RAM,
    /// không mở file nữa. Chưa từng mở thì không mở chỉ để ghi dòng này.
    ///
    /// Luồng khác đang mở file (`Activating`) thì chờ nó xong rồi mới đóng: khi hàm này trả về, không còn đường nào
    /// tạo hay ghi file nhật ký.
    pub fn to_source(&self) {
        let mut st = self.lock();
        while matches!(st.mode, Mode::Activating) {
            let g = st.0.take().expect("đang giữ khóa");
            st.0 = Some(
                self.0
                    .settled
                    .wait(g)
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
        if matches!(st.mode, Mode::File { .. }) {
            // Qua đường ghi chung: kiểm trần cỡ, xoay như mọi dòng.
            st.append(SOURCE_LINE.as_bytes().into(), &self.0.limits);
            if let Mode::File { file, .. } = &mut st.mode {
                let _ = file.flush();
            }
        }
        st.mode = Mode::SourceSeen;
    }

    /// Panic hook: chỉ vị trí (file:dòng) và một câu cố định; **không** đọc payload (có thể chứa giá trị đã format).
    /// Thay hook mặc định (hook mặc định in payload ra stderr).
    pub fn panic_hook() -> Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Send + Sync + 'static> {
        Box::new(|info| {
            // Panic ngay trong lúc giữ khóa nhật ký: ghi nữa là tự khóa.
            if IN_LOG.with(Cell::get) {
                return;
            }
            match info.location() {
                Some(l) => tracing::error!(
                    file = l.file(),
                    line = l.line(),
                    "agent dừng vì lỗi không lường trước"
                ),
                None => tracing::error!("agent dừng vì lỗi không lường trước"),
            }
        })
    }

    fn push(&self, line: Box<[u8]>) {
        let mut st = self.lock();
        st.append(line, &self.0.limits);
    }
}

/// Khóa trạng thái; nhả thì xóa cờ `IN_LOG`.
struct Guard<'a>(Option<MutexGuard<'a, State>>);

impl std::ops::Deref for Guard<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        self.0.as_ref().expect("đang giữ khóa")
    }
}

impl std::ops::DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.0.as_mut().expect("đang giữ khóa")
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.take();
        IN_LOG.with(|f| f.set(false));
    }
}

impl State {
    /// Một đường ghi duy nhất (dòng mới và xả RAM): file thì kiểm trần cỡ, xoay trước khi vượt; lỗi ghi hay xoay →
    /// `RamOnly` và giữ dòng trong RAM.
    fn append(&mut self, line: Box<[u8]>, limits: &Limits) {
        if let Mode::File { len, .. } = &self.mode
            && *len > 0
            && *len + line.len() as u64 > limits.file
            && !self.rotate(limits)
        {
            self.mode = Mode::RamOnly;
        }
        if let Mode::File { file, len, .. } = &mut self.mode {
            match file.write_all(&line) {
                Ok(()) => {
                    *len += line.len() as u64;
                    return;
                }
                Err(_) => self.mode = Mode::RamOnly,
            }
        }
        self.keep(line, limits);
    }

    fn keep(&mut self, line: Box<[u8]>, limits: &Limits) {
        self.ram_bytes += line.len();
        self.ram.push_back(line);
        while self.ram_bytes > limits.ram {
            match self.ram.pop_front() {
                Some(old) => self.ram_bytes -= old.len(),
                None => break,
            }
        }
    }

    /// Đóng file đang ghi, dời `agent.log` → `agent.1.log` → ... (bỏ file cũ nhất), mở `agent.log` mới.
    fn rotate(&mut self, limits: &Limits) -> bool {
        let Mode::File { store, .. } = std::mem::replace(&mut self.mode, Mode::RamOnly) else {
            return false;
        };
        // File đang mở chia sẻ chỉ đọc: phải đóng (handle đã drop ở trên) trước khi đổi tên.
        let last = limits.files.max(1) - 1;
        let moved = (|| -> io::Result<()> {
            if last == 0 {
                return store.remove(LOG_FILE);
            }
            store.remove(&file_name(last))?;
            for i in (0..last).rev() {
                store.rename(&file_name(i), &file_name(i + 1))?;
            }
            Ok(())
        })();
        if moved.is_err() {
            return false;
        }
        match store.open_append(LOG_FILE) {
            Ok(Some((file, len))) => {
                self.mode = Mode::File { store, file, len };
                true
            }
            _ => false,
        }
    }
}

/// Cắt `buf` còn tối đa `max` byte kể cả dấu cắt, không cắt giữa một ký tự UTF-8.
fn cut_line(buf: &[u8], max: usize) -> Box<[u8]> {
    if buf.len() <= max {
        return buf.into();
    }
    let mut end = max.saturating_sub(CUT_MARK.len()).min(buf.len());
    while end > 0 && buf[end] & 0xC0 == 0x80 {
        end -= 1;
    }
    let mut out = Vec::with_capacity(end + CUT_MARK.len());
    out.extend_from_slice(&buf[..end]);
    out.extend_from_slice(CUT_MARK.as_bytes());
    out.into_boxed_slice()
}

/// Bộ ghi của một sự kiện (`fmt` định dạng cả dòng rồi gọi `write_all` một lần).
pub struct LineWriter<'a>(&'a AgentLog);

impl Write for LineWriter<'_> {
    /// Luôn tiêu thụ hết `buf` và trả `Ok(buf.len())`, kể cả khi bản lưu bị cắt hay bị bỏ: không để `fmt` gọi lại
    /// với phần còn lại (sẽ thành dòng thứ hai).
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !buf.is_empty() {
            self.0.push(cut_line(buf, self.0.0.limits.line));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for AgentLog {
    type Writer = LineWriter<'a>;
    fn make_writer(&'a self) -> Self::Writer {
        LineWriter(self)
    }
}

/// Thư mục nhật ký không ACL trên `data_dir\logs` (std fs). **Chỉ cho test** (không cần admin); agent thật dùng
/// [`win_store`]. Trên Windows vẫn mở chia sẻ chỉ đọc như bản thật.
pub fn plain_store(data_dir: PathBuf) -> OpenStore {
    Box::new(move || {
        let dir = data_dir.join("logs");
        std::fs::create_dir_all(&dir)?;
        Ok(Box::new(PlainStore(dir)) as Box<dyn LogStore>)
    })
}

struct PlainStore(PathBuf);

impl LogStore for PlainStore {
    fn open_append(&self, name: &str) -> io::Result<Option<(Box<dyn Write + Send>, u64)>> {
        let mut o = std::fs::OpenOptions::new();
        o.append(true).create(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 1;
            o.share_mode(FILE_SHARE_READ);
        }
        match o.open(self.0.join(name)) {
            Ok(f) => {
                let len = f.metadata()?.len();
                Ok(Some((Box::new(f), len)))
            }
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(32) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        match std::fs::remove_file(self.0.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (self.0.join(from), self.0.join(to));
        if !from.exists() {
            return Ok(());
        }
        if to.exists() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        std::fs::rename(from, to)
    }
}

/// Thư mục nhật ký thật trên Windows (`tos_win::logfile::LogDir`): mở theo handle, chủ sở hữu Administrators, DACL
/// được bảo vệ. Cấp nào của `data_dir` chưa có thì tạo từng cấp theo handle, không đi qua liên kết. Cần quyền admin.
#[cfg(windows)]
pub fn win_store(data_dir: PathBuf) -> OpenStore {
    Box::new(move || {
        let data_dir = std::path::absolute(&data_dir)?;
        let dir = tos_win::logfile::LogDir::open(&data_dir).map_err(win_io)?;
        Ok(Box::new(WinStore(dir)) as Box<dyn LogStore>)
    })
}

#[cfg(windows)]
struct WinStore(tos_win::logfile::LogDir);

#[cfg(windows)]
impl LogStore for WinStore {
    fn open_append(&self, name: &str) -> io::Result<Option<(Box<dyn Write + Send>, u64)>> {
        Ok(self
            .0
            .open_append(name)
            .map_err(win_io)?
            .map(|(f, len)| (Box::new(f) as Box<dyn Write + Send>, len)))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name).map_err(win_io)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to).map_err(win_io)
    }
}

/// Lỗi của `tos-win` → `io::Error`, giữ mã OS nếu có (chỉ mã OS được ghi vào nhật ký, không câu lỗi có đường dẫn).
#[cfg(windows)]
fn win_io(e: tos_win::WinError) -> io::Error {
    match e {
        tos_win::WinError::Io { source, .. } => source,
        tos_win::WinError::Api { source, .. } => {
            io::Error::from_raw_os_error(source.code().0 & 0xFFFF)
        }
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
#[path = "agent_log_tests.rs"]
mod tests;
