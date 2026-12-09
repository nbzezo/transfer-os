# ADR 0010 — Luồng dữ liệu trong gói cho mục cài đặt (`SettingItem.streams`)

Trạng thái: đã duyệt · 2026-12-09 (người duyệt: người dùng qua phiên điều phối) · làn M (+ cài đặt ở làn C, W, U) · mã: `crates/tos-model/src/{manifest,apply}.rs`,
`crates/tos-package/src/{lib,write,read}.rs`, `crates/tos-ipc/src/lib.rs`

## Bối cảnh

Gói chỉ chở dữ liệu cho `ItemKind::File`: `write_package` chỉ đọc luồng của mục `File`, `validate` chỉ đếm luồng
của `File` (luồng chính + ADS), `PackageReader::item_data` chỉ trả dữ liệu cho mục có luồng chính. Mục `Setting` chỉ
có `payload` (JSON).

PR #38 (làn W, P2-5..P2-9) vì vậy đưa nội dung file của cài đặt vào `payload` dạng base64 (`common::Blob`): font
(`FontPayload.data`, tối đa 64 MiB mỗi file) và hình nền (`WallpaperFile.data`, tối đa 32 MiB). Hệ quả:

- Manifest có thể lên hàng trăm MB (base64 phình 4/3). Manifest được đọc hết vào RAM ở cả hai máy, `validate` chạy
  trên nó, và được gửi nguyên cho GUI qua IPC (`Reply::Manifest`).
- Mục cài đặt của user được thu trong phiên user (`UserOp::Collect`) rồi gửi về agent qua pipe
  (`UserTaskOutcome::Collected`): hình nền 32 MiB đi qua một dòng JSON.
- Dữ liệu không được nén, không có băm khối, không tiếp tục được khi đứt như dữ liệu file.

Người dùng đã quyết: tạm giữ base64 để gộp #38, và làn M viết ADR cho phép mục cài đặt có luồng dữ liệu trong gói.

## Quyết định

### 1. Mô hình: mục cài đặt khai báo luồng, payload chỉ còn metadata

**Kiểu Rust** (`tos-model/src/manifest.rs`):

```rust
pub struct SettingItem {
    pub kind: SettingKind,
    pub name: String,
    /// Metadata nhỏ (≤ `MAX_SETTING_PAYLOAD` byte JSON khi schema_version ≥ 2), không chứa nội dung file.
    pub payload: serde_json::Value,
    /// Luồng dữ liệu của mục trong gói (nội dung file đi kèm cài đặt). Thiếu trong JSON = rỗng.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<SettingStream>,
}

pub struct SettingStream {
    /// Tên logic trong mục, ví dụ "file", "wallpaper": 1–32 ký tự `a-z`, `0-9`, `_`, `-`.
    pub name: String,
    /// Số byte. Nguồn đổi kích thước giữa lúc quét và lúc đóng gói → lỗi như file.
    pub size: u64,
    /// File trên **máy nguồn** để đọc khi đóng gói (trong bản chụp VSS, như `FileItem.path`).
    /// Máy đích không dùng trường này để ghi.
    pub source: LogicalPath,
}

/// Trần payload JSON (tuần tự hóa gọn) của một `SettingItem`, áp cho manifest schema_version ≥ 2.
pub const MAX_SETTING_PAYLOAD: usize = 64 * 1024;
/// Trần số luồng của một `SettingItem`.
pub const MAX_SETTING_STREAMS: usize = 16;
```

`Debug` viết tay của `SettingItem` (ADR 0008) thêm `streams`; `SettingStream` dùng `derive(Debug)` vì chỉ có tên,
kích thước, đường dẫn nguồn — không có nội dung.

Tên luồng hẹp hơn tên ADS có chủ đích: chỉ chữ thường ASCII, số, `_`, `-`, nên không thể là `.`, `..`, `NUL`, tên có
dấu cách/chấm cuối, và so trùng không phụ thuộc hoa thường. Tên luồng **không bao giờ** được ghép vào đường dẫn file
(mục 6).

**Quy tắc cho payload** (làn W theo khi viết collector/applier):

- **Nội dung file luôn đi bằng luồng**, bất kể kích thước. `payload` chỉ giữ metadata (tên file, thuộc tính, value
  registry...) và **tên luồng** chứa dữ liệu (ví dụ `"stream": "file"`).
- Payload nhắc tới một tên luồng không có trong `streams` = "dữ liệu không đi kèm" (quá trần riêng của loại, không đọc
  được, user không có quyền đọc — mục 4): applier trả `Manual`. Đây là cách duy nhất biểu diễn thiếu dữ liệu; lõi
  dùng nó khi bỏ luồng (mục 4) mà không phải hiểu payload của từng loại.
- `MAX_SETTING_PAYLOAD = 64 KiB` là chốt an toàn, không phải ngưỡng chọn: `validate` từ chối manifest
  schema_version ≥ 2 có payload vượt trần (đo `serde_json::to_vec(&payload).len()`). Hồ sơ Wi-Fi (vài KB), giá trị
  registry của cài đặt đều dưới xa.
- Trần riêng của loại (`MAX_FONT_BYTES`, `MAX_WALLPAPER`) giữ nguyên; làn W kiểm lúc thu và lúc áp, và lúc áp đếm
  **số byte thực đọc**, không chỉ tin `SettingStream.size`.

**JSON mẫu** (một mục font của máy, manifest schema_version 2):

```json
{"id":120,"group":"Phông chữ","context":"admin","owner":null,
 "kind":{"type":"setting","kind":"font","name":"Roboto Bold (TrueType)",
   "payload":{"file_name":"Roboto-Bold.ttf","stream":"file"},
   "streams":[{"name":"file","size":167404,
     "source":{"root":{"kind":"drive","value":"C"},"rel":"Windows\\Fonts\\Roboto-Bold.ttf"}}]}}
```

Hình nền của user (mục `RunContext::User`, `owner` = SID nguồn; ảnh gốc nằm ở ổ D):

```json
{"id":121,"group":"Cá nhân hóa","context":"user","owner":"S-1-5-21-1-2-3-1001",
 "kind":{"type":"setting","kind":"personalization","name":"Hình nền và màu",
   "payload":{"values":[],"wallpaper":{"file_name":"beach.jpg","stream":"wallpaper"}},
   "streams":[{"name":"wallpaper","size":2483117,
     "source":{"root":{"kind":"drive","value":"D"},"rel":"Pictures\\beach.jpg"}}]}}
```

(`values` rút gọn; payload thật của personalization do làn W định nghĩa.)

### 2. Phiên bản manifest: `SCHEMA_VERSION` 1 → 2

`manifest.rs` ghi "tăng khi đổi manifest theo cách bản cũ không đọc được". Bản cũ đọc manifest có `streams` sẽ bỏ qua
trường lạ rồi gặp đoạn index trỏ tới luồng nó không biết, hoặc applier thấy payload không có `data` mà không biết vì
sao. Nên tăng:

- `SCHEMA_VERSION = 2`; thêm `MIN_SCHEMA_VERSION = 1`. Writer luôn ghi 2.
- `validate` nhận `MIN_SCHEMA_VERSION..=SCHEMA_VERSION`; ngoài khoảng → "phiên bản manifest N".
- Manifest **1**: `streams` phải rỗng (có → từ chối); **không** áp `MAX_SETTING_PAYLOAD` (gói cũ có font base64 lớn
  vẫn đọc được).
- Manifest **2**: áp `MAX_SETTING_PAYLOAD`, `MAX_SETTING_STREAMS` và các quy tắc mục 3.
- Bản cũ (chỉ biết 1) gặp gói 2 → từ chối rõ ràng "phiên bản manifest 2", không áp nửa chừng.
- Applier biết phiên bản qua **`ApplyContext.manifest_version: u32`** (trường mới, `tos-model`; lõi điền từ
  `Manifest.schema_version`). Nhánh đọc base64 cũ chỉ được dùng khi `manifest_version == 1` (mục 7).
- `PROTOCOL_VERSION` của IPC giữ 1 (chỉ thêm trường tùy chọn, mục 6); index (`PackageIndex`) không đổi.

### 3. `tos-package`: đếm, ghi, đọc luồng của mục cài đặt

**Không đổi định dạng index.** `Segment { item, stream: Option<String>, chunk, offset, len, file_offset }` đã đủ: luồng
cài đặt là `stream = Some(name)`, giống ADS. Mục cài đặt **không có luồng chính** (`stream = None`).

**`validate`** (thêm, cho mục `Setting` khi schema_version = 2):

- Tên luồng đúng quy tắc mục 1; không trùng trong mục; số luồng ≤ `MAX_SETTING_STREAMS`.
- `source.validate()` (cú pháp đường dẫn logic). Không đưa `source` vào kiểm trùng đường dẫn đích.
- Ghi `(item, Some(name)) → size` vào bảng luồng; phần kiểm đoạn hiện có (nằm trong khối, nối liền từ 0 tới đúng kích
  thước, không chồng, không tràn số) áp nguyên cho luồng này.
- Payload ≤ `MAX_SETTING_PAYLOAD`.
- **Luồng không có đoạn nào** được chấp nhận, như mục `File` hiện nay (test `accepts_complete_index`: "không có đoạn
  nào cho một mục = mục không có trong gói", và writer gọi `validate` với index rỗng để kiểm manifest trước khi ghi).
  Có đoạn thì phải phủ đủ. Khi đọc: luồng `size = 0` trả EOF ngay; luồng `size > 0` không có đoạn → lỗi "gói không có
  dữ liệu của luồng" ở `stream()`, applier nhận lỗi (không âm thầm chuyển sang base64).

**Writer** (`write_package`): duyệt mục theo thứ tự manifest như hiện nay; với mục `Setting` có `streams` không rỗng:
gọi `open(item)` một lần, rồi đọc lần lượt `data.stream(Some(name))` theo thứ tự `streams`, mỗi luồng phải dài đúng
`size` (thiếu/thừa → "… đã đổi kích thước so với lúc quét", như file). Byte nối vào cùng dòng khối với file, nên nén
zstd, băm blake3 trên blob đã nén, `has`/`put`, và **tiếp tục khi đứt** đi y như dữ liệu file (ADR 0006): cùng manifest
→ cùng khối → cùng băm. Manifest đưa vào writer là **bất biến**: mọi việc bỏ luồng (mục 4) xong trước khi gọi writer.
Không thêm blob hay tên blob mới.

**Reader**: `PackageReader::open` dựng bảng luồng cho cả mục `Setting` (từ `streams`). `item_data(id)` trả
`Some(ItemReader)` khi mục có **ít nhất một** luồng khai báo (luồng chính hoặc luồng tên); hiện chỉ xét luồng chính.
`ItemReader::stream(Some(name))` đọc dần qua các đoạn. `stream(None)` trên mục cài đặt → lỗi "không có luồng".

**Bộ nhớ — nói đúng phạm vi**: đọc luồng cài đặt không làm tăng RAM so với đọc file: reader giữ một khối đã giải nén
(≤ 64 MiB) cộng blob nén đang kiểm. Các giới hạn đã biết **không** được ADR này giải quyết: `PackageSource::get` vẫn
trả cả blob trước khi kiểm `stored_size` (ADR 0006, "Chưa làm"); manifest và index vẫn đọc hết rồi mới `validate`, nên
trần payload chỉ chặn manifest phình về sau, không chặn một manifest độc lớn ngay từ đầu. Manifest 1 không có trần.

**Hợp đồng `ItemData`** (`tos-model/src/apply.rs`) chỉ đổi doc: `Some(name)` là luồng ADS của `FileItem` **hoặc**
luồng tên của `SettingItem.streams`.

### 4. Máy nguồn: lõi đọc luồng cài đặt từ bản chụp, kiểm quyền thay user

- Collector chỉ khai báo `SettingStream { name, size, source }`, **không đọc nội dung** lúc thu (hiện #38 đọc file vào
  payload lúc thu). Kích thước lấy lúc thu.
- Khi đóng gói, closure `open(item)` của lõi (làn C) trả một `ItemData` mà `stream(Some(name))` mở `source` **trong bản
  chụp VSS**, cùng cách mở `FileItem.path` (ánh xạ gốc logic sang ổ chụp, mở từng cấp không theo reparse point,
  `FILE_FLAG_BACKUP_SEMANTICS`). Dữ liệu nhất quán với lúc chụp, file đang bị khóa vẫn đọc được.
- **Chặn đọc hộ quá quyền.** Collector phiên user (`RunContext::User`) chạy trong GUI quyền user, còn lõi đọc bằng quyền
  admin + `SeBackupPrivilege`; một tiến trình user có thể khai `source = C:\Windows\System32\config\SAM` để mượn agent
  lấy file. Quy tắc (làn C, hàm Windows ở làn W):
  1. Khi nhận `UserTaskDone { Collected }` của task thu, agent lấy **token của chính tiến trình GUI** bằng
     `ImpersonateNamedPipeClient` trên kết nối pipe, kiểm SID của token bằng SID user của task, nhân bản thành token
     mạo danh (`DuplicateTokenEx`) rồi giữ tới khi chuẩn hóa xong. Không lấy được token hoặc SID khác → mọi luồng của
     các mục từ task đó bị bỏ.
  2. **Chuẩn hóa manifest** sau khi có bản chụp và **trước khi** gọi writer: với mỗi luồng của mục `RunContext::User`,
     mở file nguồn **trong bản chụp** (như khi đóng gói), đọc security descriptor **từ chính handle đó**
     (`GetSecurityInfo`), rồi `AccessCheck` với token ở bước 1 cho `FILE_READ_DATA`. Bản chụp chỉ đọc, nên đối tượng
     được kiểm đúng là đối tượng sẽ đọc khi đóng gói. Không đạt, lỗi, hoặc kích thước khác `size` → **bỏ luồng khỏi
     `streams`** (payload giữ nguyên tên luồng → applier đích trả `Manual`, mục 1). Không đổi gì khác của mục.
  3. Không giới hạn gốc của `source`: ảnh nền ở `D:\Pictures`, AppData chuyển hướng đều được, miễn user đọc được.
     Token GUI là token đã lọc của UAC (không chạy nâng quyền), nên quyền admin của user không lọt vào phép kiểm.
- Mục của collector chạy trong agent (`RunContext::Admin`) do mã của chính agent khai báo: không kiểm thêm.
- Chuẩn hóa phải **tất định** với cùng bản chụp và cùng kết quả thu, để lần tiếp tục ra cùng manifest, cùng khối.
  Khác đi (bản chụp mới sau khi khởi động lại) chỉ làm gửi lại khối, không sai dữ liệu.

### 5. Máy đích: chỗ trống và applier

**Chỗ trống** — tùy loại cài đặt, nên làn W ước lượng, planner cộng:

- Làn W cung cấp `setting_space(item, target_user: Option<&Sid>) -> Result<Vec<(char, u64)>>`: các ổ và số byte mục đó
  sẽ chiếm trên máy đích, theo thư mục thật của loại (font máy → ổ `%WINDIR%\Fonts`; font user → ổ
  `%LOCALAPPDATA%` của user đích; hình nền → ổ thư mục `Themes` trong `%APPDATA%` của user đích **cộng** bản sao lưu
  `TranscodedWallpaper` cũ (kích thước thật nếu có) **cộng** dự phòng cho ảnh Windows chuyển mã lại = `size`). User đích
  chưa có hồ sơ (ADR 0009) → ổ `ProfilesDirectory`.
- Agent gọi hàm này cho mỗi mục cài đặt có luồng trước khi lập kế hoạch và đưa kết quả vào planner qua
  `TargetMachine.setting_space: BTreeMap<ItemId, Result<Vec<(char, u64)>, String>>`. `Err` → cộng `size` vào ổ hệ thống
  và thêm `low_space` mức warning "Không kiểm tra được chỗ cho N cài đặt" (ADR 0009, phép dò lỗi không thành đạt).
- Mục chạy trong phiên user (mục 6) cần thêm chỗ cho file tạm: planner cộng tổng `size` các luồng của mục đó vào ổ
  journal.
- `total_bytes` và `estimate_secs` tính luồng cài đặt như byte file (không cộng chi phí mỗi file).

**Applier: ghi theo dòng và vẫn giữ quy tắc ghi trước** (ADR 0001 mục 6). Font #38 hiện băm cả `Blob` trong RAM trước
`journal.record`. Với luồng, thứ tự bắt buộc:

1. **Đưa dữ liệu ra file tạm đã có journal bảo vệ, băm trong lúc chép**:
   - trong agent: `journal.reserve_backup()` → file rỗng chỉ admin đọc, trong thư mục journal, journal giữ và dọn nó;
     chép `data.stream(Some(..))` vào đó với bộ đệm cố định, tính độ dài + BLAKE3, dừng khi vượt trần riêng của loại,
     flush;
   - trong phiên user: luồng đã là file staging do agent giải (mục 6); applier đọc nó một lượt với bộ đệm cố định để
     tính độ dài + BLAKE3 (không cần file tạm thứ hai).
2. Chọn tên đích **không đọc cả file ứng viên vào RAM**: so độ dài trước, rồi BLAKE3 tính bằng bộ đệm cố định
   (thay `fs::read` trong `choose_dest` của font và `wallpaper_target` của hình nền).
3. `journal.record(Setting { undo })` với đích, độ dài, BLAKE3 đã biết.
4. Chép từ file tạm sang đích (tạo mới, không ghi đè; flush), rồi đăng ký (font: registry + `AddFontResourceW`;
   hình nền: như #38).
5. Mất điện giữa 1 và 3: file tạm nằm trong thư mục journal (hoặc staging), không có dòng journal → không có gì để hoàn
   tác, file tạm bị dọn cùng journal/staging. Giữa 3 và 4: hoàn tác thấy đích không có hoặc khác độ dài/băm → không
   xóa (đã đúng với `undo` của #38).

Lõi truyền `Some(item_data)` cho `Applier::apply` khi mục cài đặt có luồng (hiện chỉ truyền cho `File`).

### 6. Mục chạy trong phiên user: `UserOp::Apply.stream_files`

Applier phiên user (hình nền, font của user) chạy trong GUI, không đọc gói. `UserOp::Apply { item, data_file }` hiện
chỉ có một file cho luồng chính. Thêm (`tos-ipc`):

```rust
UserOp::Apply {
    item: Box<Item>,
    data_file: Option<String>,
    /// Mỗi luồng tên có dữ liệu trong gói: agent giải ra file tạm, user của task chỉ đọc được.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    stream_files: Vec<StreamFile>,
}

pub struct StreamFile {
    /// Tên logic, trùng `SettingStream.name`. Không phải tên file.
    pub stream: String,
    /// Đường dẫn tuyệt đối do agent đặt; GUI dùng nguyên văn, chỉ đọc.
    pub path: String,
}
```

```json
{"frame":"event","event":"user_task","data":{"task_id":7,"user":"S-1-5-21-1-2-3-1002","op":{"op":"apply",
  "item":{"id":121,"group":"Cá nhân hóa","context":"user","owner":"S-1-5-21-1-2-3-1001","kind":{"type":"setting",
    "kind":"personalization","name":"Hình nền và màu","payload":{"values":[],"wallpaper":{"file_name":"beach.jpg",
    "stream":"wallpaper"}},"streams":[{"name":"wallpaper","size":2483117,"source":{"root":{"kind":"drive",
    "value":"D"},"rel":"Pictures\\beach.jpg"}}]}},
  "data_file":null,
  "stream_files":[{"stream":"wallpaper",
    "path":"C:\\ProgramData\\TransferOS\\staging\\5f3a9c0e\\7\\0"}]}}}
```

**Tạo staging** (làn C, hàm handle/ACL của làn W — cùng nguyên tắc ADR 0007 mục 5–6 và hàm mở từng cấp của #34):

- Thư mục gốc `staging\` nằm trong thư mục dữ liệu của agent, DACL được bảo vệ Administrators + SYSTEM (như journal,
  ADR 0008 mục 6). Mỗi lần agent chạy tạo một thư mục mới `staging\<run_id>\` (`run_id` ngẫu nhiên hex), mỗi task một
  thư mục con `<task_id>\`; không bao giờ dùng lại thư mục của lần chạy trước.
- Mở từng cấp bằng handle, không theo reparse point; tạo thư mục và file bằng `CREATE_NEW` với security descriptor
  **ngay lúc tạo** (Administrators + SYSTEM toàn quyền, SID user của task chỉ đọc); tên file do agent đặt: số thứ tự
  `0`, `1`, … theo thứ tự `streams`. Chép luồng vào bằng handle vừa tạo, flush, đóng; kiểm lại là file thường, số
  hardlink = 1. Lỗi bất kỳ → không gửi `UserTask`, dọn, mục `Failed`.
- GUI dựng một `ItemData` đọc các file này (`stream(Some(name))` mở `path` chỉ đọc) rồi gọi applier như trong agent.

**Dọn staging**:

- Trên **mọi** đường kết thúc task: `UserTaskDone` (thành công hay lỗi), lỗi trước khi gửi `UserTask`, task bị hủy,
  GUI mất kết nối. Xóa từng file đã tạo bằng handle (không xóa đệ quy theo liên kết), rồi thư mục task.
- Xóa không được (GUI còn giữ handle) → ghi vào danh sách chờ trong bộ nhớ, thử lại khi task kế tiếp kết thúc và khi
  agent dừng; không báo đã dọn khi file còn.
- Khi khởi động, agent xóa mọi `staging\<run_id>\` cũ theo cùng cách (sau khi agent chết, các thư mục này chỉ admin
  đọc được).

Bản cũ của GUI không biết `stream_files` thì bỏ qua (trường lạ); applier của nó không thấy dữ liệu → `Manual`. Agent
và GUI build cùng nhau nên không xảy ra ngoài lúc phát triển.

Thu trên máy nguồn **không cần lệnh mới**: collector phiên user chỉ khai báo `streams` (mục 4),
`UserTaskOutcome::Collected` nhỏ lại vì không còn base64.

### 7. Tương thích với dữ liệu base64 đã có (#38)

- Gói/manifest **1** (font/hình nền base64 trong payload) vẫn đọc được (mục 2). Applier làn W đọc trường base64 cũ
  (`data`) **chỉ khi** `ctx.manifest_version == 1`.
- Manifest **2** có trường nội dung base64 cũ trong payload → applier trả `Failed` ("gói không đúng định dạng"), không
  dùng. Luồng khai báo nhưng thiếu/hỏng (lỗi khi đọc) → `Failed`, không chuyển sang base64.
- Collector mới không bao giờ ghi base64 nội dung file nữa. Trước khi phát hành, bỏ nhánh base64 cùng việc nâng
  `MIN_SCHEMA_VERSION` lên 2 — cần ADR khác.
- Journal không đổi: hoàn tác font vẫn dựa trên `undo` (độ dài + BLAKE3 của file đã tạo), không đọc lại gói.

### 8. Bảo mật (ADR 0008)

- Luồng có thể chứa bí mật nếu sau này dùng cho chứng chỉ (PFX, P2-11) hay Credential (P2-13). Nội dung luồng không
  bao giờ nằm trong `Debug`, log, thông báo, `Report` (không có trong struct nào ngoài bộ đệm đọc). `Debug` của
  `SettingStream` chỉ có tên, kích thước, đường dẫn nguồn.
- File staging: DACL từ lúc tạo, user của task chỉ đọc, dọn trên mọi đường (mục 6); không đặt trong `%TEMP%` của user.
- File tạm trong agent dùng `reserve_backup` (thư mục journal, chỉ admin).
- Lỗi đọc/kiểm luồng (`validate`, đổi kích thước, sai băm, `AccessCheck`) chỉ nêu id mục, tên luồng, số khối — không
  trích dữ liệu.
- Gói vẫn chưa mã hóa cho tới P6-2; cảnh báo lưu gói (ADR 0008 mục 5) giữ nguyên.
- Đường dẫn `source` (máy nguồn) đi trong manifest sang máy đích như `FileItem.path`; không phải bí mật.

### Tương thích ngược — tóm tắt

| Thay đổi | Dữ liệu cũ | Bên cũ gặp dữ liệu mới | Cần chuyển đổi |
|---|---|---|---|
| `SettingItem.streams` (tùy chọn) + `SCHEMA_VERSION` 2 | manifest 1 đọc được, base64 vẫn áp được | từ chối "phiên bản manifest 2" | không |
| `MAX_SETTING_PAYLOAD`, quy tắc tên luồng | không áp cho manifest 1 | — | không |
| `ApplyContext.manifest_version` | — (không tuần tự hóa) | — | không |
| Index, tên blob, `PackageSink`/`PackageSource` | không đổi | — | không |
| `UserOp::Apply.stream_files` (tùy chọn) | không ảnh hưởng | bỏ qua trường lạ, mục thành `Manual` | không |

Schema: `manifest.schema.json` (thêm `streams`, `SettingStream`) và `ipc-frame.schema.json` (manifest nằm trong
`Reply::Manifest`; `UserOp::Apply.stream_files`) tạo lại. `plan`, `report`, `index` không đổi.

## Việc cài đặt

- **M**: `SettingItem.streams`, `SettingStream`, `MAX_SETTING_PAYLOAD`, `MAX_SETTING_STREAMS`, `SCHEMA_VERSION = 2`,
  `MIN_SCHEMA_VERSION = 1`, `ApplyContext.manifest_version`; `Debug` của `SettingItem` thêm `streams`; `validate` theo
  mục 2–3; writer/reader theo mục 3; `UserOp::Apply.stream_files`, `StreamFile`; tạo lại schema. Test:
  - khứ hồi gói có mục cài đặt 2 luồng (một luồng > 1 khối khi `chunk_size` nhỏ, một luồng `size = 0`), đọc lại đúng byte;
  - tiếp tục sau đứt: lần ghi thứ hai không `put` lại khối đã có, kể cả khối chứa luồng cài đặt;
  - `validate` từ chối: tên luồng sai (`.`, `..`, `NUL`, chữ hoa, dấu cách, > 32 ký tự), trùng, quá 16 luồng, payload
    > 64 KiB ở bản 2, `streams` ở bản 1, đoạn hở/chồng/thiếu của luồng cài đặt, `stream = None` cho mục cài đặt,
    phiên bản 0 và 3; chấp nhận luồng không có đoạn nào;
  - manifest 1 có payload base64 > 64 KiB vẫn qua `validate`;
  - luồng đổi kích thước lúc đóng gói → lỗi; `item_data` trả `Some` cho mục cài đặt có luồng; `stream(None)` lỗi;
    luồng `size > 0` không có đoạn → lỗi khi đọc;
  - `Debug` của mục có luồng không chứa nội dung; JSON mẫu của ADR giải mã được.
- **C**: `open(item)` cho mục cài đặt đọc `source` trong bản chụp; lấy và giữ token GUI khi thu; bước chuẩn hóa manifest
  (mục 4) trước writer; điền `ApplyContext.manifest_version`; truyền `item_data` cho applier cài đặt; planner dùng
  `TargetMachine.setting_space` và cộng staging vào ổ journal (mục 5); staging tạo/dọn theo mục 6, điền `stream_files`;
  `tos-cli` dùng cùng đường. Test: khai `source` user không đọc được → luồng bị bỏ, mục đích ra `Manual`; staging không
  theo junction cài sẵn; dọn khi GUI mất kết nối.
- **W**: font và hình nền chuyển từ base64 sang luồng (khai `SettingStream` khi thu, áp theo các bước mục 5 với
  `reserve_backup`/staging và bộ đệm cố định), nhánh base64 chỉ khi `manifest_version == 1`; `choose_dest`,
  `wallpaper_target` không đọc cả file; `setting_space`; hàm token/`AccessCheck` trên handle; hàm tạo/xóa file
  staging bằng handle với security descriptor lúc tạo. Test: áp từ `ItemData` giả có luồng; áp từ payload base64 khi
  bản 1, từ chối khi bản 2; luồng vượt trần riêng của loại (đếm byte thực) → `Manual`; file đích ứng viên lớn hơn nhiều
  so với luồng đến không bị đọc hết; mất điện giữa bước 1–3 và 3–4 hoàn tác đúng.
- **U**: applier phiên user nhận `stream_files`, dựng `ItemData` từ file; đóng handle trước khi trả `UserTaskDone`;
  sinh lại kiểu từ schema nếu dùng; màn Chọn có thể hiện dung lượng cài đặt từ `streams[].size`.
- **T**: không có việc (blob và tên blob không đổi).

## Hệ quả

- Manifest nhỏ lại (chỉ metadata), IPC gửi manifest và kết quả thu phiên user nhỏ lại; dữ liệu cài đặt được nén, băm,
  tiếp tục khi đứt như file.
- Lõi thêm một bước chuẩn hóa manifest có kiểm quyền bằng token user, và quản lý staging cho applier phiên user.
- Applier phiên user nhận dữ liệu qua file tạm: thêm chỗ trên ổ journal bằng tổng luồng của mục đó.
- Giới hạn RAM tổng thể khi đọc gói không độc vẫn chưa có (mục 3, "Bộ nhớ").
- Mở đường cho chứng chỉ (PFX), Credential, VPN (`rasphone.pbk`) dùng luồng thay vì base64 — nhưng nguồn không phải file
  (dữ liệu xuất từ API) **chưa** được hỗ trợ: `source` là file trên đĩa. Đã chốt ở ADR 0012: dữ liệu từ API, không có
  file nguồn, ≤ 32 KiB (PFX P2-11, Credential P2-13) đi trong payload — ngoại lệ hẹp của "nội dung file luôn đi bằng
  luồng".

## Phản biện

Phản biện Codex (chỉ đọc, 2026-12-09) nêu 13 điểm trên bản nháp; cả 13 đã đưa vào ADR:
`AccessCheck` trên file sống không chứng minh quyền với file trong bản chụp, chưa chốt token (kiểm trên handle của bản
chụp bằng token GUI lấy qua `ImpersonateNamedPipeClient`, mục 4); tên luồng làm tên file staging (`..`, `NUL`; tên luồng
hẹp lại, tên file do agent đặt, mục 1, 6); staging chỉ có DACL (tạo bằng handle, `CREATE_NEW`, ACL lúc tạo, hardlink,
thư mục mỗi lần chạy, mục 6); `validate` cho qua luồng không có đoạn (ghi rõ hành vi, lỗi khi đọc, mục 3); chép theo
dòng phá thứ tự ghi trước của font (năm bước, `reserve_backup`, mục 5); chỗ trống hình nền thiếu bản sao lưu và ảnh
chuyển mã, ổ đích suy từ `owner` sai khi thư mục bị chuyển hướng (`setting_space` của làn W, mục 5); tuyên bố giới hạn
RAM quá mức (mục 3, "Bộ nhớ"); nhánh base64 không gắn với phiên bản (`ApplyContext.manifest_version`, mục 2, 7); "bỏ
luồng, Manual" chưa định nghĩa và không được sửa manifest giữa lúc ghi (payload nhắc tên luồng không có = Manual, chuẩn
hóa trước writer, mục 1, 4); giới hạn `Profile(owner)` loại nguồn hợp lệ (bỏ giới hạn gốc, dựa vào `AccessCheck`);
`choose_dest`/`wallpaper_target` đọc cả file (mục 5 bước 2); dọn staging thiếu đường lỗi/mất kết nối (mục 6).

## Phương án đã loại

- **Giữ base64 trong payload, chỉ nén manifest**: manifest vẫn nạp hết vào RAM, vẫn đi nguyên qua IPC, không tiếp tục
  được theo khối. Loại.
- **Biến dữ liệu cài đặt thành mục `File` riêng** (mục cài đặt trỏ tới `ItemId` của một `FileItem`): dùng lại toàn bộ
  đường file, nhưng applier file của lõi sẽ ghi file đó vào máy đích theo `path` như dữ liệu người dùng (sai chỗ, sai
  ACL), planner và GUI phải giấu mục đó, và người dùng có thể bỏ chọn một nửa. Loại.
- **Blob riêng cho mỗi luồng cài đặt** (`settings/<id>/<tên>`): thêm tên blob, đổi `is_valid_blob_name`, `has`/`put`,
  làn T; không lợi gì so với nối vào dòng khối chung. Loại.
- **Không tăng `SCHEMA_VERSION`**: bản cũ có thể đọc gói mới rồi hỏng ở giữa (đoạn lạ, payload thiếu dữ liệu). Loại.
- **Ngưỡng theo kích thước (≤ 64 KiB thì vẫn base64)**: hai đường cho cùng một loại dữ liệu, applier phải xử lý cả
  hai mãi mãi. Loại; nội dung file luôn đi bằng luồng, 64 KiB chỉ là trần an toàn của payload.
- **Chỉ cho `source` trong hồ sơ của user (`Profile(owner)`)**: dễ kiểm hơn nhưng loại ảnh nền ở ổ khác và AppData
  chuyển hướng, và vẫn không chứng minh user đọc được file. Loại; kiểm quyền bằng token user là chốt thật.
- **GUI tự đọc file nguồn và gửi nội dung qua pipe**: không cần kiểm quyền thay user, nhưng đưa lại đúng vấn đề dữ liệu
  lớn qua một dòng JSON, và mất tính nhất quán của bản chụp. Loại.
