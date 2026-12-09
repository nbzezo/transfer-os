# ADR 0008 — Che bí mật trong `Debug`, log, thông báo lỗi và gói chưa mã hóa

Trạng thái: đã duyệt · 2026-12-09 (người dùng duyệt qua phiên điều phối) · làn M (+ quy ước làn C, W, U) · mã: `crates/tos-model/src/manifest.rs`, `crates/tos-model/src/apply.rs`

## Bối cảnh

Phase 2 bắt đầu đưa bí mật vào manifest và journal:

- `SettingItem.payload` của Wi-Fi (P2-1) chứa XML hồ sơ có `keyMaterial` dạng rõ. Sắp tới: chứng chỉ PFX + mật khẩu
  tạm (P2-11), mục Credential Manager (P2-13).
- `JournalAction::Setting.undo` lưu giá trị cũ trên máy đích để hoàn tác; với Wi-Fi/Credential đó là khóa cũ dạng rõ.
- `RegData` (khóa registry của app, Phase 4) có thể chứa token do app lưu.
- Collector `dev_config` (P2-12) chép `.aws`, `.npmrc`, `.docker\config.json` — có thể chứa token (là file, không
  nằm trong manifest).

`SettingItem`, `RegData`, `ItemKind`, `Item`, `JournalEntry`, `JournalAction` đều `derive(Debug)`, nên một `{:?}`
(log, thông báo lỗi) là lộ khóa. Lỗi `serde_json` khi đọc manifest/journal/IPC hỏng có thể trích một đoạn dữ liệu đầu
vào, và lỗi đó đang được nối nguyên văn vào `ModelError` (`tos-package/src/read.rs`, `tos-core/src/journal.rs`,
`tos-ipc/src/lib.rs`). Gói chưa mã hóa cho tới P6-2, kể cả gói nhận qua mạng: TLS chỉ bảo vệ đường truyền, bên nhận
vẫn ghi gói xuống đĩa bằng `FileSink`.

Phản biện chỉ đọc bằng Codex (2026-12-09) đã bổ sung các điểm về `RegData`, lỗi serde, kênh thông báo, DACL journal
và cảnh báo theo việc lưu gói.

## Quyết định

1. **`Debug` viết tay ở kiểu lá, che dữ liệu** (đổi trong `tos-model`, không đổi serde/JSON Schema):
   - `SettingItem`: in `kind` và `name`; `payload` in thành `<ẩn>`.
   - `JournalAction::Setting`: in `kind` và `name`; `undo` in thành `<ẩn>`.
   - `RegData`: in kiểu và độ dài (`Sz(<ẩn, 42 ký tự>)`, `Binary(<ẩn, 16 byte>)`); `Dword`, `Qword`, `None` in như cũ.
   - Các kiểu bao ngoài (`ItemKind`, `Item`, `Manifest`, `Collected`, `JournalEntry`, khung IPC) **giữ `derive`**:
     chúng gọi `Debug` của kiểu lá nên tự được che.
   - Áp cho **mọi** `SettingKind`, không đánh dấu riêng loại nào: không phụ thuộc làn W nhớ đánh dấu.
2. **Lỗi giải mã không trích dữ liệu đầu vào** (làn M, C): mọi chỗ chuyển lỗi `serde_json` thành `ModelError` hay thông
   báo — đọc manifest/index gói, đọc journal, đọc khung IPC, đọc payload/undo trong applier — chỉ ghi vị trí và loại lỗi
   (`e.line()`, `e.column()`, `e.classify()`), không `{e}`.
3. **Cấm ghi dạng serialize của dữ liệu mục ra log hay thông báo** (thêm vào `AGENTS.md` mục Cấm), dưới mọi dạng
   (`to_string`, `to_vec`, `Value::to_string`, `Display` của `Value`): `Manifest`, `Item`, `Collected`, `SettingItem`,
   `payload`, `undo`, `JournalEntry`, `JournalAction`, `RegData`, khung IPC mang chúng. Log mục chỉ dùng `ItemId`,
   `SettingKind`, `name`.
4. **Mọi chuỗi cho người dùng và log không chứa bí mật**: `ItemResult.message`, `ManualTask`, `Check.message`,
   `IpcError.message`, `UserTaskOutcome::Failed`, `Event::Warning`, `Progress.current`, báo cáo JSON/HTML (escape HTML
   chỉ chống markup, không che). Payload/undo riêng của từng loại có trường bí mật thì `Debug` viết tay (như `wifi.rs`).
5. **Cảnh báo cố định khi lưu gói xuống đĩa, cho tới khi có P6-2**: lúc xuất gói ra ổ rời và lúc nhận gói qua mạng
   (cả hai đều ghi gói xuống đĩa), CLI và GUI hiện một cảnh báo tiếng Việt: gói chưa mã hóa, có thể chứa mật khẩu
   Wi-Fi và token; giữ ổ cẩn thận, xóa gói sau khi chuyển xong. Luôn hiện, không dò nội dung gói (planner không biết
   đường truyền, manifest không ghi collector nào sinh mục). Không chặn chuyển. Làn C (`tos-cli`) và làn U (GUI, chuỗi
   trong `vi.json`).
6. **Journal trên máy đích chứa bí mật cũ → phải có DACL trước khi dùng thật.** `undo` có thể chứa khóa cũ của chính máy
   đích. ADR 0007 mục 5 quy định DACL thư mục journal (Administrators + SYSTEM) nhưng **chưa được cài đặt** (`FileJournal`
   tạo thư mục bằng `std::fs`). Điều kiện: cài DACL đó (làn W hàm DACL, làn C gọi khi mở journal) và có test, **trước
   khi** P1-12 E2E chạy có Wi-Fi và trước khi gộp P2-11, P2-13. Không mã hóa thêm journal; xóa journal sau khi hết thời
   gian hoàn tác là việc của P6.
7. **Test**: chỉ dùng bí mật giả rõ ràng (`test-password`). `assert_eq!` trên chính `payload`/`undo` (kiểu
   `serde_json::Value`) vẫn in nguyên văn khi thất bại — chấp nhận được vì dữ liệu test là giả. Thêm test trong
   `tos-model`: `format!("{:?}", item)` của một `Item` chứa bí mật giả trong payload và trong `RegData` không chứa chuỗi
   bí mật đó.

## Hệ quả

- Đổi `Debug` là đổi hợp đồng công khai của `tos-model` (làn M) nhưng không đổi dữ liệu: manifest, journal, schema,
  IPC giữ nguyên; không cần chuyển đổi phiên bản.
- Mất chi tiết payload/registry khi gỡ lỗi bằng `{:?}`; muốn xem thì đọc manifest trên máy thử, không đưa vào log.
- Việc mới: đổi `Debug` + test (M); sửa chỗ nối `{e}` của serde (M, C); cảnh báo lưu gói (C, U); DACL journal (W, C).

## Phương án đã loại

- **Kiểu `Secret<T>` trong payload**: payload là `serde_json::Value`, không mang kiểu được; muốn dùng phải đổi payload
  sang enum có kiểu cho từng loại — đổi hợp đồng lớn, trái ADR 0001 (payload do làn W tự định nghĩa).
- **Cờ `secret: bool` trong `SettingItem`**: đổi schema, và an toàn phụ thuộc collector nhớ bật cờ.
- **Cảnh báo trong planner theo loại mục đã chọn**: planner không biết đường truyền, manifest không ghi collector; cảnh
  báo cố định lúc lưu gói đơn giản hơn và đúng cả với gói nhận qua mạng.
- **Mã hóa riêng trường bí mật trong manifest ngay bây giờ**: trùng việc với P6-2 (mã hóa cả gói); khóa phải đi kèm
  gói hoặc hỏi người dùng — đúng là phạm vi P6-2.
