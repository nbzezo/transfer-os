# ADR 0009 — Kiểm tra trước, hủy ghép đôi, chỗ trống máy đích, hoàn tác hồ sơ đã tạo

Trạng thái: đã duyệt · 2026-12-09 (người duyệt: người dùng qua phiên điều phối) · làn M (+ cài đặt ở làn C, W, T, U) · mã: `crates/tos-ipc/src/lib.rs`,
`crates/tos-model/src/plan.rs`, `crates/tos-model/src/apply.rs`

## Bối cảnh

Phase 3 nối GUI với `tos-ipc` và lộ ra bốn chỗ hợp đồng còn thiếu:

- **Kiểm tra trước** (PR #19, P3-5): màn Kiểm tra trước không có lệnh để lấy kết quả kiểm tra, nên vẫn hiện danh
  sách giả. Planner (`tos-core/src/planner.rs`) đã có `Check { severity: Blocker | Warning, message }` nội bộ, nhưng
  không có mã máy đọc được và không đi qua IPC.
- **Hủy ghép đôi** (PR #20, P3-3): nút Quay lại ở màn Kết nối không hủy được `pair`. `Cancel` là để dừng việc đang
  chạy (quét, chuyển); dùng nó cho ghép đôi thì dễ lỡ tay dừng một lần chuyển.
- **Chỗ trống máy đích** (PR #22, P3-4): màn Chọn không biết máy mới còn trống bao nhiêu, nên đã bỏ dòng "Máy mới còn
  trống" và "Ước tính".
- **Hồ sơ do Transfer OS tạo** (PR #15, P1-11): `tos_core::win::create_profile` gọi `CreateProfile` cho tài khoản
  đích chưa đăng nhập lần nào, nhưng không ghi journal, nên `rollback` không xóa hồ sơ đó (`TON-DONG.md`).

ADR này chốt hợp đồng cho cả bốn. Vòng này chỉ là tài liệu; mã và schema đổi ở vòng sau theo mục "Việc cài đặt".

## Quyết định

### Chung

- **Thêm, không sửa**: chỉ thêm biến thể vào `Call`, `Reply`, `Event`, `JournalAction` và thêm kiểu mới. Không đổi
  hay bỏ trường hiện có.
- **`PROTOCOL_VERSION` giữ là 1.** Giao thức chưa phát hành, GUI và agent luôn build cùng nhau (như ADR 0007 mục 10).
  Bên cũ nhận lệnh mới thì trả lỗi giải mã như gặp lệnh lạ (ADR 0001 mục 8), không sập.
- **`SCHEMA_VERSION` của manifest giữ là 1**: `Manifest`, `Item`, `Plan`, `Report`, `PackageIndex` không đổi.
- Chuỗi tiếng Việt do agent dựng (`Check.title`, `Check.detail`, `IpcError.message`) tuân ADR 0008 mục 4: không chứa
  payload, `undo`, `RegData` hay dạng serialize của mục. Được dùng: tên tài khoản, chữ ổ, tên app (`AppRecord.name`),
  `SettingItem.name`, tên tiến trình, số byte, số mục.
- Kiểu dùng chung giữa planner (`tos-core`) và IPC nằm trong `tos-model`, để `tos-core` không phụ thuộc `tos-ipc`.
- **Phép dò lỗi không bao giờ thành "đạt"**: kiểm tra nào không làm được (đọc registry lỗi, Restart Manager lỗi) sinh
  `Check` mức `warning` với tiêu đề "Không kiểm tra được …" và mã của kiểm tra đó, không bỏ qua, không sinh `ok`.

### 1. Kiểm tra trước: `Call::Preflight` → `Reply::Preflight`

**Kiểu Rust** (`tos-model/src/plan.rs`):

```rust
/// Kết quả kiểm tra trước trên máy đích cho `Plan` hiện tại.
pub struct Preflight {
    /// Sắp theo mức (error → warning → info → ok), rồi theo thứ tự khai báo của `CheckCode`.
    pub checks: Vec<Check>,
    /// Tổng byte file sẽ ghi; như `Job::total_bytes`.
    pub total_bytes: u64,
    /// Ước tính thời gian chép và ghi file, giây; như `Job::estimate_secs`. Chưa tính cài app và áp cài đặt.
    pub estimate_secs: u64,
}

pub struct Check {
    pub code: CheckCode,
    pub severity: CheckSeverity,
    /// Tiếng Việt, một dòng, GUI hiện nguyên văn.
    pub title: String,
    /// Tiếng Việt, có thể nhiều câu; rỗng nếu không có gì thêm.
    pub detail: String,
}

#[serde(rename_all = "snake_case")]
pub enum CheckSeverity { Error, Warning, Info, Ok }

#[serde(rename_all = "snake_case")]
pub enum CheckCode {
    PlanInvalid, TargetAccount, TargetPath, LowSpace, Admin, WindowsVersion, Arch,
    License, Wholesale, Antivirus, Onedrive, LockedFiles, MachineAcl, ProfileCreate,
}
```

`Preflight` thêm `total_bytes` và `estimate_secs` so với đề xuất `Vec<Check>` của PR #19: planner đã tính sẵn và màn
Kiểm tra trước cần hiện chúng (PR #22 dời "Ước tính" sang màn này). Trường `action` của PR #19 **để sau**: GUI hiện tại
chỉ cần biết có/không; thêm sau là thêm trường tùy chọn (`Option`, `#[serde(default)]`), tương thích.

**IPC** (`tos-ipc`): `Call::Preflight` (không tham số) → `Reply::Preflight(Box<Preflight>)`.

```json
{"frame":"request","id":9,"method":"preflight"}
{"frame":"response","id":9,"result":{"type":"preflight","value":{
  "checks":[
    {"code":"low_space","severity":"error","title":"Ổ C: trên máy mới thiếu chỗ",
     "detail":"Cần khoảng 120,0 GB, còn trống 80,5 GB. Bỏ bớt mục hoặc dọn ổ C: rồi kiểm tra lại."},
    {"code":"wholesale","severity":"warning","title":"2 ứng dụng sẽ được chép nguyên khối",
     "detail":"Zalo, Foxit Reader. Có thể cần cài lại nếu không chạy."},
    {"code":"admin","severity":"ok","title":"Đang chạy với quyền quản trị","detail":""}
  ],
  "total_bytes":128849018880,"estimate_secs":5400}}}
```

**Ai gửi, ai nhận**: GUI (hoặc CLI) máy đích gửi, agent máy đích trả. Chỉ hợp lệ khi agent đã có manifest của gói
và `Plan` (sau `set_plan`) và chưa có việc đang chạy; ngược lại trả `ErrorCode::InvalidState`. Agent chạy kiểm tra
trên trạng thái máy **lúc nhận lệnh** (chỗ trống, tài khoản, quyền, file bị giữ), không lưu kết quả cũ. `Preflight`
không sửa máy.

**Mã kiểm tra** — mỗi mã khi nào sinh, mức nào. "Luôn có" nghĩa là đạt thì vẫn sinh một `Check` mức `ok` để GUI hiện
dấu tích; các mã còn lại chỉ sinh khi có chuyện. **Mọi blocker hiện có của planner được giữ** và mang mã theo bảng;
blocker thêm sau này phải có mã (thêm mã = đổi hợp đồng, qua ADR).

| Mã | Mức | Khi nào | Nguồn dữ liệu |
|---|---|---|---|
| `plan_invalid` | error | `Plan.package_id` khác gói; `selected` có id không có trong manifest (một `Check` cho cả nhóm, `detail` nêu số mục); tổng dung lượng tràn số | planner (đã có) |
| `target_account` | error | user nguồn có mục được chọn mà chưa chọn tài khoản đích, tài khoản đích không có trên máy, hoặc tên khớp nhiều tài khoản; mỗi user nguồn một `Check` | planner (đã có) |
| `target_path` | error | mục gốc `drive` ghi thẳng vào ổ được bảo vệ (`protected_drives`); thư mục đích không nằm trên ổ cục bộ có chữ ổ; ổ đích không có trên máy | planner (đã có) |
| `low_space` | error / warning / ok, **luôn có** | error: thiếu chỗ trên một ổ (mỗi ổ một `Check`); warning: sau khi chép ổ còn dưới 2 GiB; ok: một `Check` "Đủ chỗ trống", `detail` nêu từng ổ. Là **ước lượng** (xem dưới) | planner + `TargetMachine.free_bytes` + kích thước file đích sẵn có |
| `admin` | error / ok, **luôn có** | error: agent không chạy quyền admin mà có mục `RunContext::Admin` | planner (đã có) |
| `windows_version` | warning / ok, **luôn có** | warning: bản dựng < `MIN_BUILD`, hoặc máy mới chạy Windows cũ hơn máy cũ (mỗi trường hợp một `Check`) | planner (đã có) |
| `arch` | warning | khác kiến trúc nguồn/đích | planner (đã có) |
| `license` | info | có app được chuyển (`strategy` `reinstall` hoặc `copy_whole`): một `Check` nhắc đăng nhập/kích hoạt lại bản quyền, `detail` liệt kê tên app (tối đa 10, còn lại ghi "và N ứng dụng khác") | `Plan.apps` + `AppRecord` |
| `wholesale` | warning | có app `strategy = copy_whole` trong `Plan.apps`: chép nguyên khối có thể thiếu dịch vụ/driver, cần kiểm lại sau | `Plan.apps` |
| `antivirus` | warning | có app `tier = red` hoặc `strategy = manual_only` mà người dùng chưa đặt `skip`: phải cài tay (antivirus, driver, bản quyền gắn máy); việc cụ thể vào `Report.manual_tasks` sau khi chuyển | `Plan.apps` + `AppRecord` |
| `onedrive` | warning | (a) mục được chọn nằm dưới thư mục `OneDrive` hoặc `OneDrive - *` ở gốc hồ sơ nguồn (`rel` bắt đầu bằng tên đó): nên đăng nhập OneDrive trên máy mới để tự tải, chép tay dễ trùng; file chỉ có trên mây đã bị bỏ qua lúc quét. (b) Known Folder của user đích (Tài liệu, Màn hình nền, Ảnh) đang chuyển hướng vào OneDrive: file chép vào sẽ bị tải lên | (a) `LogicalPath` của mục; (b) `TargetMachine` thêm trường do làn W dò (dưới) |
| `locked_files` | warning | `on_conflict = overwrite` và có file đích đã tồn tại đang bị tiến trình khác giữ; `detail` nêu tên tiến trình (tối đa 10) | agent gọi Restart Manager của làn W trên các file sẽ bị ghi đè, sau khi planner dựng `ApplyContext` |
| `machine_acl` | warning | mục có SDDL mang bí danh tài khoản riêng của máy/miền cũ | planner (đã có) |
| `profile_create` | info | tài khoản đích có nhưng chưa có hồ sơ: "Sẽ tạo hồ sơ cho tài khoản X" (mục 4) | planner + `TargetUser.profile_dir` |

**Chỗ trống là ước lượng, nhưng không được thấp hơn thực tế vì lý do biết trước**:

- File mới: `FileItem.size` (như hiện nay).
- Bản sao lưu khi `on_conflict = overwrite`: agent đọc **kích thước file đích đang có** (không phải kích thước file mới
  như planner đang làm) cho các file sẽ bị ghi đè và cộng vào ổ journal; không đọc được thì cộng kích thước file mới và
  thêm `low_space` mức warning "Không kiểm tra được kích thước N file sẽ bị ghi đè". ADS của file đích không tính.
- Hồ sơ sắp tạo: mục gốc `profile` của user có `profile_create` được tính vào ổ của `ProfilesDirectory`, cộng thêm
  256 MiB cho mỗi hồ sơ mới.
- Planner nhận các số này qua đầu vào (không tự đọc đĩa): thêm vào `TargetMachine` (dưới).

**Đầu vào mới của planner** (`tos-core`, không phải hợp đồng công khai; ghi để làn W và C khớp nhau):
`TargetMachine.profiles_dir: String` (thư mục `ProfilesDirectory`), `TargetMachine.onedrive_folders:
BTreeMap<Sid, Result<bool, String>>` (Known Folder của user đích có nằm trong OneDrive; `Err` = không dò được → warning
"Không kiểm tra được"). Kích thước file đích và kết quả Restart Manager: agent tính sau bước planner đầu tiên (cần
`ApplyContext` để ra đường dẫn đích) rồi đưa vào hàm planner thứ hai thêm `Check` (`low_space`, `locked_files`).

**`Start` chặn ở agent và trả lời ngay khi đã nhận việc**:

1. Chạy lại đủ kiểm tra như `Preflight`. Còn `Check` mức `error` → `IpcError { code: InvalidState, message }`,
   `message` là các `title` mức `error` nối bằng "; ".
2. Tạo hồ sơ cho các tài khoản `profile_create` (mục 4), **đồng bộ trong lúc xử lý `start`** (`CreateProfile` mất vài
   giây).
3. Lập kế hoạch lại với thư mục hồ sơ thật và chạy lại toàn bộ kiểm tra. Còn `error` → trả `InvalidState` như bước 1;
   hồ sơ đã tạo vẫn nằm trong journal (người dùng sửa rồi `start` lại, lần sau không còn `profile_create`; hoặc
   `rollback`).
4. Trả `Ok` rồi mới chạy việc chuyển/áp trên luồng riêng; tiến độ đi qua `Event::Progress`, kết thúc bằng
   `Event::Finished`.

**Vòng xử lý pipe khi đang có việc** (làm rõ ADR 0007 mục 4: request vẫn xử lý tuần tự, nhưng việc dài không chạy trong
hàm xử lý request): trong lúc việc chạy, agent tiếp tục nhận `hello`, `ping`, `pause`, `resume`, `cancel`,
`journal_record`, `reserve_backup`, `user_task_done`, `target_info`, `get_report`. Các lệnh `scan`, `pair`,
`cancel_pair`, `confirm_code`, `set_plan`, `preflight`, `start`, `export_to`, `import_from`, `rollback` trả
`InvalidState`. `Plan` đang dùng không đổi được tới khi việc kết thúc.

### 2. Hủy ghép đôi: `Call::CancelPair` + `Event::Unpaired`

**Kiểu Rust** (`tos-ipc`):

```rust
// trong enum Call
/// Dừng ghép đôi đang chờ/đang dò, hoặc bỏ cặp đã ghép khi chưa có việc nào được nhận.
CancelPair,

// trong enum Event
/// Ghép đôi kết thúc không do lệnh `CancelPair` (hay `confirm_code` không khớp) của chính GUI này.
Unpaired { reason: UnpairReason },

#[serde(rename_all = "snake_case")]
pub enum UnpairReason {
    /// Máy bên kia hủy (`CancelPair`) hoặc báo mã không khớp, và đã gửi thông điệp hủy.
    PeerCancelled,
    /// Mất kết nối tới máy bên kia mà không nhận được thông điệp hủy.
    ConnectionLost,
}
```

```json
{"frame":"request","id":4,"method":"cancel_pair"}
{"frame":"response","id":4,"result":{"type":"ok"}}
{"frame":"event","event":"unpaired","data":{"reason":"peer_cancelled"}}
```

**Ai gửi, ai nhận**: GUI máy nào cũng gửi `cancel_pair` cho agent của mình. Agent máy bên kia phát `unpaired` cho
GUI của nó.

**Hành vi agent** (trạng thái ghép đôi do làn C giữ, làn T cung cấp thao tác):

- Hợp lệ khi đang ghép đôi (đã nhận `pair`: đang dò, đang nghe, đang hiện mã, chờ `confirm_code`) hoặc đã `paired`
  mà **chưa có việc nào được nhận**. "Được nhận" là lúc agent trả `Ok` cho `start`/`export_to`/`import_from`: một
  `start` bị từ chối (`InvalidState` vì kiểm tra trước) không khóa `cancel_pair`.
- Khi hủy: nếu đã có kết nối tới máy kia, gửi **thông điệp hủy** trên kết nối ghép đôi (làn T định nghĩa trong giao
  thức mạng, không phải IPC) rồi mới đóng; dừng dò (mDNS), đóng cổng nghe và **gỡ luật tường lửa**; bỏ mã ghép đôi;
  về trạng thái chưa ghép. Trả `Ok` sau khi dọn xong.
- Chưa ghép đôi: trả `Ok` (lặp lại được; bấm Quay lại hai lần không lỗi).
- Đã có việc được nhận (đang chuyển, đang áp): trả `InvalidState` ("Đang chuyển dữ liệu; dùng Dừng chuyển"). Dừng
  việc đang chạy vẫn là `Cancel`.
- `confirm_code { matches: false }`: bên đó dọn như `CancelPair` (gửi thông điệp hủy, không phát `Unpaired` cho
  chính GUI đã bấm); bên kia nhận `Unpaired { peer_cancelled }`.
- Nhận thông điệp hủy từ máy kia → dọn như trên, phát `Unpaired { peer_cancelled }`. Kết nối đứt trước khi có việc
  được nhận mà không có thông điệp hủy → dọn, phát `Unpaired { connection_lost }`.
- **Thế hệ ghép đôi**: mỗi lần `pair` agent tăng một bộ đếm nội bộ; mọi kết quả dò, mã, xác nhận, kết nối đến muộn
  mang thế hệ cũ thì bị bỏ, không phát `Event` nào. Nhờ vậy hủy rồi ghép lại không nhận nhầm kết quả của lần trước.
- Sau `Unpaired` hay `CancelPair`, muốn ghép lại thì GUI gọi `pair` lần nữa (như luồng mã không khớp của PR #20).

### 3. Chỗ trống máy đích: `Call::TargetInfo` → `Reply::TargetInfo`

Dùng lệnh hỏi (không dùng `Event`): màn Chọn hỏi khi mở và khi người dùng bấm làm mới; chỗ trống đổi theo thời gian
nên không gắn vào `hello` hay `paired`. Kết luận đủ/thiếu chỗ vẫn là `low_space` của `Preflight` (tính cả bản sao lưu,
hồ sơ mới); `TargetInfo` chỉ để màn Chọn hiện ước lượng khi người dùng tích chọn.

**Kiểu Rust** (`tos-ipc`, chỉ dùng cho IPC):

```rust
pub struct TargetInfo {
    /// Ổ cố định cục bộ có chữ ổ (không gồm ổ mạng, ổ CD).
    pub drives: Vec<DriveSpace>,
    /// Ổ của từng gốc logic trên máy đích, lấy từ cùng nguồn với planner (`TargetMachine`).
    pub program_files_drive: char,
    pub program_files_x86_drive: char,
    pub program_data_drive: char,
    /// Ổ của `ProfilesDirectory`: mục gốc `profile` của tài khoản chưa có hồ sơ rơi vào đây.
    pub profiles_drive: char,
    /// Ổ journal: bản gốc của file bị ghi đè được sao lưu vào đây.
    pub journal_drive: char,
}

pub struct DriveSpace {
    /// Chữ hoa, ví dụ "C".
    pub letter: char,
    /// Số byte trống agent dùng được (đã trừ hạn mức), như `VolumeInfo::free`.
    pub free_bytes: u64,
    pub total_bytes: u64,
    /// Ổ tháo rời hoặc bus USB (GUI có thể làm mờ).
    pub removable: bool,
}
```

`char` ra JSON là chuỗi một ký tự. Số byte ghi dạng số (dưới 2^53, như `Progress.done_bytes`).

```json
{"frame":"request","id":6,"method":"target_info"}
{"frame":"response","id":6,"result":{"type":"target_info","value":{
  "drives":[{"letter":"C","free_bytes":86436216832,"total_bytes":511101108224,"removable":false},
            {"letter":"D","free_bytes":402653184000,"total_bytes":1000203087872,"removable":false}],
  "program_files_drive":"C","program_files_x86_drive":"C","program_data_drive":"C",
  "profiles_drive":"C","journal_drive":"C"}}}
```

**Ai gửi, ai nhận**: GUI máy đích gửi, agent máy đích trả; hợp lệ bất cứ lúc nào sau `hello`, kể cả khi đang có việc.
GUI ánh xạ mục sang ổ: `profile` → `profiles_drive` (hồ sơ có sẵn gần như luôn cùng ổ; số chính xác ở `Preflight`);
`program_files`, `program_files_x86`, `program_data` → trường tương ứng; `drive` (chữ ổ X) → X.

### 4. `JournalAction::ProfileCreated` và hoàn tác bằng `DeleteProfileW`

**Kiểu Rust** (`tos-model/src/apply.rs`):

```rust
// trong enum JournalAction
/// Hồ sơ do Transfer OS tạo (`CreateProfile`) cho tài khoản đích chưa đăng nhập lần nào:
/// hoàn tác = `DeleteProfileW`, chỉ khi thư mục vẫn đúng là thư mục đã tạo.
ProfileCreated {
    sid: Sid,
    /// Thư mục hồ sơ `CreateProfile` trả về.
    path: String,
    /// Định danh thư mục trên volume lúc tạo: số serial volume (16 chữ số hex) + "-" + file ID 128 bit
    /// (32 chữ số hex), từ `GetFileInformationByHandleEx(FileIdInfo)`. Tạo lại thư mục cùng tên ra ID khác.
    dir_id: String,
},
```

So với đề bài (`{ sid, path }`), thêm `dir_id`: SID và đường dẫn không chứng minh đây vẫn là hồ sơ đã tạo (hồ sơ có thể
bị xóa rồi Windows tạo lại cùng chỗ khi user đăng nhập).

```json
{"owner":"profile","user":"S-1-5-21-1-2-3-1002",
 "action":{"type":"profile_created","sid":"S-1-5-21-1-2-3-1002","path":"C:\\Users\\lan",
           "dir_id":"00000000a1b2c3d4-0000000000000000000500000000a3f1"}}
```

`Debug` viết tay của `JournalAction` (ADR 0008) thêm một nhánh in cả ba trường (không phải bí mật).

**Ai ghi, ai hoàn tác**: chỉ agent ghi, khi xử lý `start` (mục 1, bước 2); `owner = "profile"`, `user = Some(sid)`.
Một `Applier` tên `"profile"` trong `tos-core` (làn C) chỉ để hoàn tác: `can_apply` luôn `false`, `undo` gọi hàm làn W.
`Call::JournalRecord` từ GUI mang `ProfileCreated` bị từ chối (`BadRequest`): ADR 0007 mục 4 chỉ cho phép `Setting`.

**Thứ tự — ngoại lệ có chủ đích của quy tắc ghi trước** (ADR 0001 mục 6): tạo hồ sơ **trước**, ghi journal **sau**.

1. Kiểm lại hồ sơ của `sid` chưa có (hàm làn W phân biệt "không có" với "lỗi đọc"; lỗi đọc → dừng `start`).
2. Gọi `CreateProfile`. Hàm làn W trả **`Created { path, dir_id }` hoặc `Existed { path }`** (hiện trả `Ok(dir)` cho
   cả hai). Chỉ `Created` mới ghi `ProfileCreated` + flush; `Existed` (ai đó vừa đăng nhập, hoặc
   `ERROR_ALREADY_EXISTS`) thì không ghi.
3. Lập kế hoạch lại và kiểm tra lại (mục 1, bước 3).

Lý do: nếu ghi journal trước rồi mất điện trước khi tạo, sau đó user tự đăng nhập (Windows tạo hồ sơ thật), thì hoàn
tác sẽ xóa hồ sơ thật của họ. Ngược lại, mất điện giữa bước 2 và ghi journal chỉ để lại một hồ sơ rỗng không có trong
journal: giống hành vi hiện nay, không mất dữ liệu.

**Hoàn tác chỉ khi mọi bước khác đã hoàn tác xong**: `FileJournal::rollback` làm tiếp sau bước lỗi, nên một bước file
hay cài đặt lỗi vẫn có thể được theo sau bởi việc xóa hồ sơ chứa nó. Quy tắc: `rollback` chạy các bước
`ProfileCreated` **sau cùng** và **chỉ khi chưa có lỗi nào** ở các bước khác của lần hoàn tác đó (kể cả bước phiên user
chưa làm được vì user chưa đăng nhập, ADR 0007 mục 7). Có lỗi thì bỏ qua với lỗi "Giữ hồ sơ của X vì còn bước chưa
hoàn tác"; journal giữ nguyên để chạy lại.

**`undo` của `ProfileCreated`** (lặp lại được; mọi phép đọc phân biệt "không có" với "lỗi", lỗi đọc → trả lỗi, không
xóa):

1. User đang đăng nhập (hive `HKEY_USERS\<sid>` đang nạp) → lỗi "Tài khoản X đang đăng nhập; đăng xuất rồi hoàn tác
   lại".
2. Đọc khóa ProfileList của `sid` (có/không) và thư mục `path` (có/không; mở bằng `FILE_FLAG_OPEN_REPARSE_POINT |
   FILE_FLAG_BACKUP_SEMANTICS`, là reparse point → lỗi, không xóa).
3. Thư mục có mà `dir_id` khác → hồ sơ hiện tại không phải hồ sơ đã tạo (hồ sơ của mình đã mất, Windows tạo lại):
   **không xóa**, trả `Ok` và ghi cảnh báo vào log kỹ thuật (SID, không ghi gì khác).
4. Khóa có (thư mục có và `dir_id` khớp, hoặc thư mục không có) → kiểm lại bước 1 và `dir_id` ngay trước khi gọi, rồi
   `DeleteProfileW(sid, path, NULL)`.
5. **Hậu kiểm**: thành công chỉ khi **cả** khóa ProfileList **và** thư mục đều không còn. Còn một trong hai (xóa dở,
   mất điện giữa chừng, `DeleteProfileW` trả lỗi) → lỗi "Xóa hồ sơ của X chưa xong; …", journal giữ nguyên. Lần chạy
   lại bắt đầu từ bước 1; khóa không còn mà thư mục còn (đúng `dir_id`) → lỗi cần xử lý tay, không tự xóa thư mục.
6. Khóa và thư mục đều không có ngay từ đầu → `Ok`.

`DeleteProfileW` xóa **cả thư mục hồ sơ**, gồm những gì user tạo nếu đã đăng nhập thử rồi đăng xuất trước khi hoàn
tác. Hộp xác nhận hoàn tác (GUI, CLI) phải ghi rõ: "Hồ sơ của tài khoản X do Transfer OS tạo sẽ bị xóa cùng mọi thứ
trong đó." Sau `finish` journal được lưu trữ, không hoàn tác lại nữa (như hiện nay).

**Tương thích**: biến thể mới chỉ thêm vào. Journal cũ (không có `ProfileCreated`) đọc bình thường; hồ sơ do bản cũ
tạo không có trong journal nên hoàn tác không xóa — không chuyển đổi, không đoán. Journal không có số phiên bản riêng
và không thêm ở ADR này; `SCHEMA_VERSION` của manifest không đổi.

**Sửa cách đọc journal trước khi ghi biến thể mới** (làn C, cùng vòng cài đặt): `FileJournal::open` hiện coi mọi dòng
giải mã lỗi mà phía sau chỉ còn `\n`/byte 0 là dòng ghi dở và **cắt bỏ**. Một dòng đầy đủ mang biến thể bản này không
hiểu (journal do bản mới hơn ghi) sẽ bị cắt lặng lẽ. Quy tắc mới: dòng kết thúc bằng `\n` mà đọc được là một đối tượng
JSON (`serde_json::Value::Object`) nhưng không giải mã được thành `JournalEntry` → **lỗi**, không cắt ("Journal có bước
bản này không hiểu, có thể do bản Transfer OS mới hơn ghi; dùng bản mới hơn để hoàn tác"). Chỉ phần không phải JSON
hợp lệ ở cuối (ghi dở, byte 0) mới được cắt. Có test: journal có dòng cuối là biến thể lạ thì `open` báo lỗi và file
không đổi kích thước.

### Tương thích ngược — tóm tắt

| Thay đổi | Dữ liệu cũ | Bên cũ gặp dữ liệu mới | Cần chuyển đổi |
|---|---|---|---|
| `Call::Preflight`, `Reply::Preflight`, kiểu `Preflight`/`Check` | không ảnh hưởng | lệnh lạ → lỗi giải mã, `BadRequest` | không |
| `Start` kiểm tra lại, tạo hồ sơ, trả lời khi đã nhận việc | — | — | không (CLI hiện cũng chặn bằng planner) |
| `Call::CancelPair`, `Event::Unpaired` | không ảnh hưởng | lệnh/sự kiện lạ → lỗi giải mã | không |
| `Call::TargetInfo`, `Reply::TargetInfo` | không ảnh hưởng | lệnh lạ → lỗi giải mã | không |
| `JournalAction::ProfileCreated` | journal cũ đọc được | bản có quy tắc đọc mới: báo lỗi, không tự hoàn tác. Bản **hiện tại** (trước vòng 2) cắt mất dòng cuối nếu đó là `ProfileCreated`: chỉ xảy ra khi hạ cấp bản dựng dev giữa một lần chuyển, chấp nhận vì chưa phát hành | không |

Schema: chỉ `docs/schema/ipc-frame.schema.json` đổi (có `Call`, `Reply`, `Event`, và `JournalAction` qua
`JournalRecord`/`UserOp::Undo`). `manifest`, `plan`, `report`, `index` không đổi vì `Preflight`/`Check` không nằm
trong `Plan` hay `Report`.

## Việc cài đặt (vòng 2)

- **M**: kiểu ở các mục 1–4 trong `tos-model`/`tos-ipc`, nhánh `Debug` của `ProfileCreated`, tạo lại
  `ipc-frame.schema.json`, test khứ hồi JSON cho từng lệnh mới (dùng đúng JSON mẫu ở trên).
- **C**: planner sinh `tos_model::Check` có mã, giữ mọi blocker hiện có (test: mỗi blocker hiện có ra đúng mã ở bảng
  mục 1), đổi `profile_dir = None` thành `profile_create` và tính chỗ theo `ProfilesDirectory`, sinh
  `license`/`wholesale`/`antivirus`/`onedrive`, dùng kích thước file đích sẵn có cho bản sao lưu; agent xử lý
  `preflight`, `start` (bốn bước mục 1), `cancel_pair` (thế hệ ghép đôi), `target_info`, danh sách lệnh được phép khi
  có việc; applier `"profile"`; `rollback` chạy `ProfileCreated` sau cùng và chỉ khi chưa có lỗi; quy tắc đọc journal
  mới. `tos-cli` in `Check` theo mức và xin xác nhận xóa hồ sơ khi `rollback`.
- **W**: `create_profile` trả `Created { path, dir_id }`/`Existed { path }`; đọc hồ sơ phân biệt không có/lỗi;
  `delete_profile(sid, path, dir_id)` theo các bước mục 4; `profiles_directory()`; `locked_by(paths) -> Result<Vec<tên
  tiến trình>>` bằng Restart Manager; `known_folders_in_onedrive(sid) -> Result<bool>`. Test cần admin cho tạo/xóa hồ
  sơ (gồm hậu kiểm, `dir_id` khác, user đang đăng nhập) chạy trên testlab (P1-12).
- **T**: thông điệp hủy trên kết nối ghép đôi; dừng dò/nghe và đóng kết nối theo yêu cầu; báo mất kết nối trước khi có
  việc được nhận, phân biệt với nhận thông điệp hủy.
- **U**: màn Kiểm tra trước dùng `preflight`; Kết nối gọi `cancel_pair` khi Quay lại và xử lý `unpaired`; Chọn hiện
  "Máy mới còn trống" từ `target_info`; hộp xác nhận hoàn tác nhắc xóa hồ sơ.

## Hệ quả

- GUI bỏ được dữ liệu giả ở màn Kiểm tra trước, Quay lại ở màn Kết nối dọn đúng tường lửa và cổng nghe, màn Chọn có lại
  dòng chỗ trống.
- Hoàn tác xóa được hồ sơ do Transfer OS tạo, đổi lại có thể xóa thứ user làm trong hồ sơ đó trước khi hoàn tác; hộp
  xác nhận phải nói rõ. Hồ sơ bị giữ lại (không xóa) khi còn bước hoàn tác lỗi hoặc khi không chắc đó là hồ sơ đã tạo.
- `start` không còn là một lệnh dài chặn pipe: trả lời khi đã nhận việc; lỗi trong lúc chạy đi qua `Report`.
- `license` và `antivirus` chỉ dựa trên `tier`/`strategy` nên còn thô (mọi app được chuyển đều nhắc kích hoạt lại).
  Khi quy tắc app (`rules/apps/`, làn A) có cờ bản quyền máy đọc được thì thu hẹp; đó là đổi `AppRecord`, cần ADR khác.
- `estimate_secs` chưa tính cài app và áp cài đặt.
- Chưa có `CheckAction` (bỏ một nhóm khỏi plan, mở hướng dẫn).

## Phản biện

Phản biện Codex (chỉ đọc, 2026-12-09) nêu 13 điểm trên bản nháp; cả 13 đã đưa vào ADR:
hồ sơ bị xóa khi bước hoàn tác khác còn lỗi (mục 4, "Hoàn tác chỉ khi…"); SID + đường dẫn không chứng minh là hồ sơ
đã tạo (`dir_id`); hậu kiểm cả khóa ProfileList lẫn thư mục sau khi xóa (mục 4, bước 5); blocker hiện có của planner
không có mã (`target_path`, `plan_invalid` gồm tràn số, yêu cầu giữ mọi blocker); bản cũ **cắt** chứ không báo lỗi
dòng journal cuối mang biến thể lạ (quy tắc đọc journal mới); hồ sơ chưa có thì chỗ trống không được tính (tính theo
`ProfilesDirectory`, kiểm tra lại sau khi tạo); bản sao lưu tính theo kích thước file mới thay vì file đích (dùng kích
thước file đích, `low_space` là ước lượng); `start` bị từ chối không được khóa `cancel_pair`, kết quả ghép đôi đến muộn
(nhận việc khi trả `Ok`, thế hệ ghép đôi); `start` chặn pipe khi có task phiên user (trả lời khi nhận việc, danh sách
lệnh được phép); phân biệt hủy với mất kết nối (thông điệp hủy của làn T); không phân biệt "không có" với "lỗi đọc"
(lỗi đọc chặn xóa, kiểm lại sát lúc xóa); phép dò lỗi và phạm vi ước tính (warning "Không kiểm tra được", ghi rõ phạm
vi `estimate_secs`); gộp các gốc vào một `system_drive` (mỗi gốc một trường).

## Phương án đã loại

- **Dùng `Cancel` cho cả ghép đôi**: không đổi schema, nhưng cùng một lệnh vừa bỏ ghép đôi vừa dừng lần chuyển đang
  chạy; GUI bấm Quay lại muộn có thể dừng chuyển. Loại.
- **`Check.code` dạng chuỗi tự do** (đề xuất của PR #19): GUI không cần bảng mã nhưng mất kiểm tra kiểu; agent và GUI
  build cùng nhau nên enum không gây khó khi thêm mã. Loại.
- **Chỗ trống trong `Event`** (agent tự đẩy định kỳ): thêm việc cho agent, GUI chỉ cần lúc mở màn Chọn. Loại.
- **Kèm danh sách tài khoản đích và ổ hồ sơ của từng người trong `TargetInfo`**: giúp màn Chọn kiểm tên "Sang người
  dùng", nhưng là việc khác (gợi ý tài khoản), để ADR sau nếu GUI cần.
- **Ghi `ProfileCreated` trước khi tạo hồ sơ** (đúng quy tắc ghi trước): có thể xóa hồ sơ thật của user (mục 4). Loại.
- **Không xóa hồ sơ khi hoàn tác, chỉ đưa vào việc làm tay**: an toàn hơn cho dữ liệu user tạo sau, nhưng để lại tài
  khoản có hồ sơ chứa một phần dữ liệu đã hoàn tác; người dùng chọn hoàn tác là muốn máy về như cũ. Loại; thay bằng các
  điều kiện giữ lại hồ sơ khi không chắc chắn.
- **Thêm số phiên bản cho journal**: quy tắc "dòng JSON đầy đủ mà không giải mã được là lỗi" đủ để không cắt nhầm và
  không cần chuyển đổi file cũ. Loại cho tới khi có thay đổi không chỉ là thêm biến thể.
