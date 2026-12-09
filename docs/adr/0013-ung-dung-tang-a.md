# ADR 0013 — Ứng dụng tầng A: bản ghi app, cài winget, kết quả từng app, lý do chặn

Trạng thái: đề xuất · 2026-12-10 · Lead-P4 · làn M (+ cài đặt ở làn A, C, U, W) · mã: `crates/tos-model/src/{manifest,plan,apply}.rs`,
`crates/tos-ipc/src/lib.rs`, `docs/schema/`

## Bối cảnh

Phase 4 cài lại app bằng winget rồi chép cài đặt của app (tầng A). Hợp đồng hiện có:

- `AppRecord { id, name, version, publisher, install_dir, sources, winget_id, tier, reasons, strategy, components }`.
- `JournalAction::AppInstalled { winget_id }` (chưa ai ghi).
- `Report { results: Vec<ItemResult>, manual_tasks }`: chỉ có kết quả từng **mục**, không có kết quả từng **app**.
- `tos-ipc`: `Phase::Installing` có sẵn, không có sự kiện trạng thái từng app.
- `CheckCode::{Arch, License, Wholesale, Antivirus}`: planner đã cảnh báo theo `strategy`/`tier`.

Thiếu, theo task:

| Task | Cần |
|---|---|
| P4-1 | Biết app cài cho cả máy hay cho một user (quyết định cách cài trên máy đích), kiến trúc bản cài |
| P4-2 | Mã winget kèm nguồn và độ tin cậy (GUI hiện "đoán", planner không đề xuất cài lại khi tin cậy thấp) |
| P4-3, P4-4 | Quy tắc nào đã khớp; mục nào là **đoán** (heuristic) để mặc định không tích; ghi chú bản quyền; tiến trình phải đóng trước khi chép cài đặt |
| P4-5, P5-5 | Lý do chặn dạng mã máy đọc được, không chỉ chuỗi tiếng Việt |
| P4-6 | Cài trên máy đích: ai chạy winget (agent admin hay phiên user), journal, kết quả từng app, sự kiện tiến độ từng app, kiểm tra trước "máy đích có winget" |
| P4-10 | GUI cần các trường trên để vẽ sheet từng app |
| P4-12 | Tiến độ bước VSS, cảnh báo OneDrive chờ tải lên, journal `ShadowID` (ADR 0002 "Việc sau") |

Thứ tự gộp hợp đồng giữa ba lead: ADR 0013 → 0014 (tầng B, Lead-P5) → 0016 (tăng dần, Lead-P6). ADR 0014 sẽ thêm biến
thể vào các enum dưới đây (ví dụ `AppOutcome::Copied`, kết quả chạy thử exe), nên ADR này giữ chỗ cho việc đó.

## Quyết định (đề xuất)

### 1. `AppRecord` thêm trường (manifest)

```rust
pub struct AppRecord {
    // ... các trường hiện có giữ nguyên ...
    /// Cài cho cả máy hay cho một user. Thiếu trong JSON = `Machine` (gói cũ).
    #[serde(default)]
    pub scope: InstallScope,
    /// Kiến trúc của bản cài trên máy nguồn; `None` = không rõ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Cách tìm ra `winget_id`; `None` khi `winget_id` là `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget_match: Option<WingetMatch>,
    /// `AppRule::name` của quy tắc đã khớp (`rules/apps`); `None` = không có quy tắc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Tập con của `components` do heuristic đoán (P4-4): máy nguồn mặc định không tích, GUI ghi "đoán".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guessed: Vec<ItemId>,
    /// Lý do không chuyển tự động được, dạng mã. `reasons` vẫn là câu tiếng Việt cho người đọc.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<AppBlock>,
    /// Ghi chú của quy tắc cho người dùng (tiếng Việt): bản quyền, đăng nhập lại, đồng bộ trình duyệt.
    /// Máy đích chép thành `ManualTask` khi app được chuyển.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Tên file exe (không đường dẫn) phải đóng trên máy đích sau khi cài và trước khi chép
    /// `components` (trình cài hay tự mở app: Zoom, Teams, Zalo).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stop_processes: Vec<String>,
}

#[serde(tag = "type", content = "user", rename_all = "snake_case")]
pub enum InstallScope {
    #[default]
    Machine,
    /// Cài trong hồ sơ của user nguồn này (khóa Uninstall trong HKCU của họ, Appx của họ).
    User(Sid),
}

pub struct WingetMatch {
    pub how: WingetHow,
    /// 0–100. Planner chỉ đề xuất `Reinstall` khi ≥ `WINGET_CONFIDENT` (= 80).
    pub confidence: u8,
}

#[serde(rename_all = "snake_case")]
pub enum WingetHow {
    /// Chính winget trên máy nguồn báo app này cài từ nguồn winget (`winget export`).
    Installed,
    /// `winget_id` trong quy tắc `rules/apps`.
    Rule,
    /// Bảng `rules/winget-map.json` theo tên chuẩn hóa.
    Map,
    /// Tìm mờ theo tên/hãng.
    Fuzzy,
}

/// Lý do chặn, máy đọc được. Thêm biến thể là đổi hợp đồng (qua ADR).
#[serde(rename_all = "snake_case")]
pub enum AppBlock {
    /// Có driver hoặc service kernel/file system (khóa `Services\*\Type` 1, 2).
    Driver,
    /// Antivirus/tường lửa của hãng thứ ba (đăng ký với Security Center hoặc theo danh sách).
    Antivirus,
    /// Bản quyền gắn phần cứng/máy (theo quy tắc hoặc danh sách).
    MachineLicense,
    /// Thành phần hệ thống (`SystemComponent = 1`, cập nhật Windows, runtime đi kèm máy).
    System,
    /// Gói Store/MSIX: không chép nguyên khối được, chỉ cài lại.
    Packaged,
}

pub const WINGET_CONFIDENT: u8 = 80;
```

Ràng buộc kiểm trong `Manifest::validate` (lỗi = gói hỏng):

- `guessed ⊆ components`; `winget_match.is_some() == winget_id.is_some()`; `confidence ≤ 100`.
- `InstallScope::User(sid)`: `sid` có trong `Manifest::users`.
- `stop_processes`: mỗi tên 1–64 ký tự, kết thúc `.exe` (không phân biệt hoa thường), không chứa `\ / : * ? " < > |`, không
  phải `.exe` trơn; tối đa 8 tên.
- `notes`: tối đa 8 câu, mỗi câu ≤ 500 ký tự; `rule` ≤ 128 ký tự.

`tier` vẫn là kết luận cho người dùng; `blocks` là lý do. Quy ước (P4-5 cài, test): có `Driver`, `Antivirus` hoặc
`MachineLicense` ⇒ `Red`. `System` ⇒ app không vào manifest (bị bỏ như `excluded.json`), biến thể này chỉ dùng khi
người dùng bật "hiện cả app hệ thống" về sau. `Packaged` không chặn `Reinstall`, chỉ chặn `CopyWhole` (P5-5).
"Khác kiến trúc" không phải `AppBlock`: máy nguồn không biết máy đích; planner so `arch` với `TargetInfo` như `CheckCode::Arch`
hiện nay.

### 2. Kết quả từng app trong `Report`

```rust
pub struct Report {
    // ... hiện có ...
    /// Kết quả từng app có trong Plan (kể cả `Skip`, `ManualOnly`). Thiếu trong JSON = rỗng (báo cáo cũ).
    #[serde(default)]
    pub apps: Vec<AppResult>,
}

pub struct AppResult {
    pub app: AppId,
    pub name: String,
    pub outcome: AppOutcome,
    /// Tiếng Việt, một hai câu; không chứa chữ in ra của winget.
    pub message: Option<String>,
    /// Mã thoát winget của lần chạy cuối (`i32` của HRESULT), để hỗ trợ tra cứu; `None` nếu không chạy.
    pub exit_code: Option<i32>,
    /// Số lần chạy winget install (0 nếu không chạy).
    pub attempts: u32,
}

#[serde(rename_all = "snake_case")]
pub enum AppOutcome {
    /// winget cài xong; journal có `AppInstalled`.
    Installed,
    /// Cài xong nhưng cần khởi động lại; cài đặt của app vẫn được chép.
    InstalledRebootRequired,
    /// Máy đích đã có app này từ trước: không cài, không ghi journal, hoàn tác không gỡ.
    AlreadyInstalled,
    /// Hết lượt thử hoặc lỗi không thử lại được. Cài đặt của app **không** chép (mục thành `Skipped`).
    Failed,
    /// Vượt thời gian chờ ở lần thử cuối (tiến trình winget bị dừng). Như `Failed`.
    TimedOut,
    /// `ManualOnly`, `Red`, hoặc không có winget/mạng trên máy đích: thành việc làm tay.
    Manual,
    /// Người dùng đặt `Skip`.
    Skipped,
}
```

Quy tắc ghép mục với app: một mục thuộc `components` của app có kết quả `Failed`/`TimedOut`/`Manual` thì `ItemResult`
là `Skipped` với `message` "Chưa cài được <tên app>, cài đặt của app chưa được chép." và một `ManualTask { app: Some(id) }`.
Ghi chú `notes` của app thành `ManualTask` khi kết quả là `Installed*`, `AlreadyInstalled`.

### 3. Sự kiện từng app (IPC)

```rust
pub enum Event {
    // ... hiện có ...
    /// Máy đích: trạng thái một app trong lúc cài/chép (P4-6). Tổng thể vẫn dùng `Progress { phase: Installing }`
    /// với `done_items`/`total_items` = số app đã xong/sẽ cài.
    App { app: AppId, state: AppState },
}

#[serde(tag = "state", rename_all = "snake_case")]
pub enum AppState {
    Installing { attempt: u32 },
    /// Đang đóng `stop_processes` và chép `components`.
    Applying,
    Done { outcome: AppOutcome },
}
```

`PROTOCOL_VERSION` giữ 1: GUI và agent build cùng nhau (như ADR 0011). `types.ts` của GUI sinh lại.

### 4. Cài trên máy đích (P4-6)

1. **Thứ tự**: planner cài mọi app `Reinstall` trước (pha `Installing`, tuần tự — winget/MSI không chạy song song được),
   rồi mới áp mục (pha `Applying`). Mục của một app chỉ áp khi app đó `Installed*` hoặc `AlreadyInstalled`.
2. **Ai chạy winget**: agent (admin, phiên của người bấm UAC) cho `scope = Machine`:
   `winget install --id <id> --exact --source winget --scope machine --silent --accept-package-agreements
   --accept-source-agreements --disable-interactivity`. App `scope = User(sid)`: chạy trong phiên của user đích ánh xạ
   từ `sid` bằng `UserOp::Install` (dưới), `--scope user`, không nâng quyền. Gói không có trình cài cho scope đó
   (mã thoát "không có trình cài phù hợp") thì thử lại **một lần** không có `--scope` ở đúng ngữ cảnh đó.
3. **Kiểm có sẵn trước**: `winget list --id <id> --exact --source winget` trong cùng ngữ cảnh; tìm thấy ⇒
   `AlreadyInstalled`, không ghi journal. Không thấy ⇒ ghi `JournalAction::AppInstalled` (flush) **rồi** mới cài
   (write-ahead như mọi bước). Hoàn tác = `winget uninstall --id <id> --exact --silent` cùng ngữ cảnh
   (`JournalEntry::user` = user đích với `scope = User`); "không tìm thấy gói" khi gỡ = đã xong (lặp lại được).
4. **Quyết định bằng mã thoát**, không đọc chữ in ra của winget (AGENTS.md). Bảng mã ở `tos-apps/src/install.rs`,
   lấy theo tài liệu `returnCodes.md` của winget-cli, có test. Nhóm: thành công; thành công cần khởi động lại; đã có
   sẵn; không có trình cài cho scope; lỗi tạm (mạng, tải, trình cài đang bận) ⇒ thử lại; lỗi hẳn (băm sai, chặn bởi
   chính sách, gói không còn) ⇒ dừng.
5. **Thời gian chờ và thử lại**: mặc định 20 phút một lần chạy, tối đa 3 lần cho lỗi tạm, chờ 30 giây × lần thử.
   Quá hạn: dừng cây tiến trình winget, kết quả `TimedOut`. Hủy (`Call::Cancel`) dừng lần chạy hiện tại.
6. **Đóng tiến trình**: trước khi chép `components`, đóng các tiến trình có tên trong `stop_processes` **chạy trong
   phiên của user đích** (đóng nhẹ rồi mới kết thúc sau 10 giây). Không đóng tiến trình của user khác hay của hệ thống.

```rust
pub enum UserOp {
    // ... hiện có ...
    /// Máy đích: chạy winget trong phiên user này (app `InstallScope::User`). `uninstall = true` khi hoàn tác.
    Install { app: AppId, winget_id: String, uninstall: bool },
}

pub enum UserTaskOutcome {
    // ... hiện có ...
    /// Kết quả một lần chạy winget trong phiên user: mã thoát thô; agent phân loại bằng bảng ở `tos-apps`.
    Ran { exit_code: i32, timed_out: bool },
}
```

`UserOp::Install` chỉ mang mã winget (đã kiểm dạng `is_winget_id`), GUI dựng dòng lệnh cố định ở trên; GUI không nhận
dòng lệnh tùy ý từ agent.

### 5. Kiểm tra trước: `CheckCode::Winget`

Thêm `CheckCode::Winget` (sau `ProfileCreate`). Plan có app `Reinstall` mà máy đích không chạy được winget (không có,
quá cũ, chưa chấp nhận nguồn, không mạng tới nguồn winget): `Warning` "N ứng dụng sẽ phải cài tay", các app đó thành
`Manual` lúc chạy. Không là `Error`: dữ liệu và cài đặt khác vẫn chuyển được. Agent dò bằng `winget --version` và
`winget source list` theo mã thoát.

### 6. Máy nguồn: `winget export` (P4-1)

Biết app nào cài từ winget bằng `winget export -o <file tạm> --accept-source-agreements --disable-interactivity`
rồi đọc JSON (không đọc chữ in ra). File tạm nằm trong `%TEMP%` của tiến trình và xóa ngay, như bản chép hive ở
`UserHive::load_copy`. Không có winget ⇒ bỏ nguồn này, không lỗi.

### 7. P4-12 không đổi hợp đồng

- Tiến độ từng bước VSS: `Progress { phase: Snapshot, done_items: bước, total_items: số bước, current: nhãn tiếng Việt }`
  (kiểu hiện có). Nhãn do `tos-win` cấp, không chứa đường dẫn.
- File OneDrive chờ tải lên: `Event::Warning` trên máy nguồn (một dòng tóm tắt số file, dung lượng).
- Journal `ShadowID` của đường dự phòng WMI là file riêng của `tos-win` (định dạng nội bộ, không vào `tos-model`);
  bên gọi truyền đường dẫn. **Chỗ đặt file — cần người dùng duyệt** (máy nguồn chỉ đọc):
  - (a) **Đề xuất**: `%ProgramData%\TransferOS\vss\shadows.json` trên máy nguồn, **chỉ ghi khi đường COM lỗi và phải
    dùng WMI**, xóa khi rỗng. Lý do: bản chụp WMI bền (không tự mất khi tiến trình chết như COM), nên phải có chỗ bền để
    lần chạy sau xóa đúng bản chụp của mình; bản thân bản chụp VSS đã là ghi vào vùng lưu shadow của máy nguồn.
  - (b) Không journal: đường WMI chỉ dùng khi tiến trình còn sống; chết giữa chừng thì bản chụp sót lại tới khi
    Windows dọn theo hạn mức shadow storage. Không ghi gì, nhưng có thể sót bản chụp vài GB.
  - (c) Ghi trong thư mục gói khi xuất ra ổ rời; mạng thì như (b).

### 8. Phiên bản manifest

`SCHEMA_VERSION` giữ 2. Mọi trường mới có `serde(default)`, thiếu = "không biết" (gói cũ đọc được, hành vi như hôm nay).
Bản cũ đọc gói mới: `AppRecord` không `deny_unknown_fields` nên bỏ qua trường lạ; hai máy dùng cùng bản (giao thức mạng
VERSION 3) nên không phát sinh thực tế.

### 9. Bảo mật (ADR 0008)

Trường mới không chứa bí mật. `exit_code` là số. `message` do agent dựng từ bảng mã, không nối chữ in ra của winget.
Log một app chỉ dùng `AppId`, `name`, `winget_id`.

## Tương thích

| Thay đổi | Bên cũ gặp bên mới | Cần chuyển đổi |
|---|---|---|
| Trường mới của `AppRecord` | gói cũ: trường thiếu = mặc định | không |
| `Report::apps` | báo cáo cũ: rỗng | không |
| `Event::App`, `UserOp::Install`, `UserTaskOutcome::Ran` | GUI/agent build cùng nhau | không |
| `CheckCode::Winget` | — | không |

## Việc cài đặt

| Làn | Việc | Task |
|---|---|---|
| M (Lead-P4) | Kiểu, `validate`, schema `docs/schema/*`, test (mục 1, 2, 3, 4, 5), hằng `WINGET_CONFIDENT` | ADR 0013 |
| A | Điền `scope`, `arch` (P4-1), `winget_match` (P4-2), `rule`, `notes`, `stop_processes` (P4-3), `guessed` (P4-4), `blocks`, `tier` (P4-5); bảng mã winget, dựng dòng lệnh, chính sách thử lại (P4-6, có runner giả để test) | P4-1..P4-6 |
| C | Planner: pha `Installing`, `AppResult`, `Event::App`, ghép mục với app, `CheckCode::Winget`; applier gọi `tos-apps::install`; hoàn tác `AppInstalled` | P4-6 (sau C-4) |
| U | Sheet app (P4-10): nhãn màu, lý do, `guessed` không tích, `notes`; hàng app khi cài theo `Event::App`; `UserOp::Install` | P4-10 (sau C-4) |
| W | P4-12 theo mục 7 | P4-12 |

Test bắt buộc ở làn M: `validate` từ chối từng ràng buộc mục 1; JSON thiếu trường mới đọc được (gói schema 2 cũ);
vòng tuần tự hóa của `AppResult`, `Event::App`, `UserOp::Install`; schema sinh lại khớp file.

## Hệ quả

- GUI có đủ dữ liệu cho sheet app mà không suy đoán từ chuỗi `reasons`.
- Hoàn tác không gỡ app người dùng đã có trước (kiểm có sẵn trước khi ghi journal).
- App cài cho user được cài đúng hồ sơ user đích, không lọt vào hồ sơ admin bấm UAC.
- ADR 0014 thêm biến thể vào `AppOutcome`, `AppBlock` và trường vào `AppResult` theo cùng khuôn.

## Phản biện

(điền sau khi chạy `codex exec -s read-only`)
