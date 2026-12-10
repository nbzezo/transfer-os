# ADR 0007 — Applier phiên user giữ chỗ file sao lưu qua IPC (`ReserveBackup`)

Trạng thái: đã duyệt · 2026-12-10 (người dùng duyệt qua phiên điều phối; đề xuất 2026-12-09) · làn M · mã: `crates/tos-ipc/src/lib.rs`

## Bối cảnh

ADR 0001 mục 6–7: applier ghi bản gốc trước khi sửa máy theo thứ tự *sao lưu + flush → `Journal::record` → sửa*.
Việc phiên user (máy in, ổ mạng, VPN, chứng chỉ, Credential: P2-2/3/10/11/13) chạy trong tiến trình GUI quyền user.
Journal chỉ có một, nằm ở agent quyền admin. GUI chuyển `Journal::record` thành `Call::JournalRecord`, nhưng
`Journal::reserve_backup() -> PathBuf` không có lệnh IPC tương ứng, `Reply` cũng không có biến thể trả đường dẫn.
Ngoài ra thư mục sao lưu (`FileJournal`, thư mục `backups/` cạnh journal) do agent tạo; user thường không ghi vào được.
Kết quả: applier phiên user cần lưu bản gốc dạng file thì không hoàn tác được. Phát hiện khi phối hợp Phase 2 và Phase 3.

## Quyết định

1. **Ưu tiên `undo` dạng JSON.** Applier phiên user lưu được bản gốc gọn (vài KB: tên máy in, đường dẫn ổ mạng,
   giá trị cũ) thì để trong `JournalAction::Setting { undo }`, đi qua `JournalRecord` là đủ. Chỉ loại thật sự cần
   file (ví dụ PFX của chứng chỉ, `rasphone.pbk` cũ) mới dùng lệnh dưới đây. Giới hạn 16 lần giữ chỗ mỗi task.
2. **Lệnh mới** `Call::ReserveBackup { task_id }` → `Reply::BackupPath { path }`. `tos-model` và trait không đổi.
3. **Nguyên tắc an toàn: bản sao lưu của việc phiên user chỉ được dùng trong phiên của chính user đó.** Nội dung
   do tiến trình quyền user ghi, nên agent không bao giờ đọc nó để làm việc bằng quyền admin. Hoàn tác các mục này
   luôn đi qua `UserOp::Undo` (mục 7). Vì vậy đường dẫn nằm trong `undo` JSON có bị sửa thì cũng chỉ chạm tới thứ
   user đó vốn đã chạm được.
4. **Trạng thái task** (agent, `tos-agent`, làn C):
   - Agent xử lý request trên pipe **tuần tự**; `task_id` tăng dần, không dùng lại trong một lần chạy agent, không
     ghi vào journal. Sau khi agent khởi động lại không còn task nào mở.
   - Một task mở từ lúc agent gửi `Event::UserTask` tới lúc nhận `UserTaskDone`. `ReserveBackup` và `JournalRecord`
     chỉ hợp lệ trong task **`UserOp::Apply`** đang mở (không phải `Collect` trên máy nguồn, không phải `Undo`).
     Ngược lại trả `ErrorCode::InvalidState`.
   - `JournalRecord` trong task: `entry.user` phải bằng SID của task, `action` phải là `Setting` cùng `kind` với mục
     đang áp. Sai thì trả `BadRequest`, không ghi journal.
5. **Tạo file giữ chỗ**:
   - Thư mục journal và `backups/` có DACL được bảo vệ (`PROTECTED_DACL`): chỉ Administrators + SYSTEM. Thư mục
     mặc định trong ProgramData cho nhóm Users tạo file, nên agent phải đặt DACL này lúc mở journal.
   - Agent tạo file rỗng (`Journal::reserve_backup`; file mới chỉ thừa hưởng quyền admin), rồi thêm một ACE cho SID
     của task: đọc + ghi. Lỗi đặt ACL thì xóa file và trả lỗi, không trả đường dẫn.
   - User không có quyền gì trên thư mục: không liệt kê được, không tạo được hardlink hay junction trong đó; mở thẳng
     đường dẫn đầy đủ nhờ quyền "Bypass traverse checking" mặc định của Windows.
   - `path` là đường dẫn tuyệt đối (agent chuẩn hóa thư mục journal thành tuyệt đối khi mở), GUI dùng nguyên văn;
     `std::fs` của Rust tự xử lý đường dẫn dài.
6. **Niêm phong khi ghi journal.** GUI chép bản gốc vào file, flush, **đóng file**, rồi gửi `JournalRecord`. Trước
   khi ghi dòng journal, agent niêm phong mọi file đã giữ chỗ của task chưa niêm phong:
   - mở file bằng handle, không chia sẻ (`share_mode = 0`; còn handle nào đang mở thì lỗi `InvalidState`, GUI phải
     đóng file trước), với `FILE_FLAG_OPEN_REPARSE_POINT`; kiểm là file thường và số hardlink = 1;
   - đổi DACL: Administrators + SYSTEM toàn quyền, SID của task **chỉ đọc**; `FlushFileBuffers`; đóng;
   - rồi mới ghi + flush dòng journal và trả `Ok`. Lỗi ở bất kỳ bước nào thì không ghi journal.
   Sau khi niêm phong, user không ghi được nữa và không còn handle ghi nào, nên bản sao không đổi được sau khi
   journal đã ghi.
7. **Hoàn tác**: `rollback` của agent định tuyến theo applier. Bảng applier của agent ghi `RunContext` cho từng
   `owner`; mục của applier phiên user được gửi `Event::UserTask { op: Undo }` cho phiên của `entry.user`. Không có
   phiên đó (user chưa đăng nhập) thì rollback dừng, báo "cần đăng nhập user X", giữ journal ở trạng thái chưa xong;
   **không bao giờ** chạy thay bằng quyền admin. Bản sao lưu giữ nguyên tới khi rollback kết thúc bền (như
   `FileJournal` hiện tại: `finish` giữ mọi file sao lưu).

   **Bước lỗi không dừng cả rollback** (lead chính chốt 2026-12-10, khớp ADR 0014 mục 2.4). Một bước hoàn tác lỗi
   (kể cả "cần đăng nhập user X" ở trên) không chặn các bước khác: dữ liệu, cài đặt, app không phụ thuộc thứ hỏng
   vẫn phải gỡ được; dừng ngay để máy đích nửa vời nhiều hơn. Cụ thể:
   1. Chạy theo thứ tự ngược journal. Bước lỗi **không** bị xóa khỏi journal, nên chạy lại rollback được: mọi
      `undo` lặp lại được, bước đã xong chạy lại là no-op.
   2. `DirCreated` khi hoàn tác chỉ xóa thư mục **rỗng**, không bao giờ xóa đệ quy, để một bước file con lỗi không
      kéo theo xóa cả thư mục còn file.
   3. `UndoBlocked { keep }` (ADR 0014 mục 2.4) là ngoại lệ có chủ đích: bản ghi file cũ hơn dưới `keep` thì bỏ qua.
   4. Kết quả cuối báo "hoàn tác chưa xong" kèm đủ danh sách bước lỗi và lý do từng bước; journal giữ nguyên tới khi
      mọi bước xong. `ProfileCreated` giữ như ADR 0009.
8. **Dọn file thừa**: lúc `UserTaskDone`, file đã giữ chỗ mà chưa niêm phong bị agent xóa. Agent sập giữa chừng thì
   file rỗng hoặc dở còn lại trong `backups/`, chỉ admin đọc được, và bị dọn cùng thư mục journal.
9. **Phía GUI** (`apps/gui/src-tauri`, P3-6): một `IpcJournal` cài trait `Journal` của `tos-model`:
   `record` → `Call::JournalRecord`, `reserve_backup` → `Call::ReserveBackup`. Applier của Phase 2 giữ nguyên chữ ký
   `apply(item, data, ctx, &mut dyn Journal)`, không biết mình đang chạy trong agent hay GUI.
10. **`PROTOCOL_VERSION` giữ là 1.** Giao thức chưa phát hành, GUI và agent luôn build cùng nhau. Một bên cũ nhận
    `reserve_backup` sẽ trả lỗi giải mã như lệnh lạ (ADR 0001 mục 8), không sập.

## Hướng đã cân nhắc

- *GUI tự tạo file sao lưu trong hồ sơ user, gửi đường dẫn qua `JournalRecord`*: không cần lệnh mới, nhưng bản sao
  lưu nằm ngoài journal (user có thể xóa, journal không dọn được khi hoàn tất), và agent phải tin một đường dẫn
  do tiến trình quyền thấp hơn đưa lên rồi đọc/xóa nó bằng quyền admin. Loại.
- *Gửi nội dung sao lưu qua pipe (base64)*: một đường đi cho mọi thứ, nhưng PFX/pbk có thể vài MB, đẩy qua JSON
  từng dòng, và agent phải ghi hộ. Loại; đường dẫn + ACL rẻ hơn.

## Phản biện

Codex (chỉ đọc) nêu 8 điểm; cả 8 đã đưa vào quyết định: bản sao còn ghi được sau khi ghi journal (mục 6),
`JournalRecord` chưa gắn với task (4), TOCTOU/hardlink/junction (5, 6), ACL từ lúc tạo (5), trạng thái task (4),
hoàn tác phải đúng SID chứ không chạy bằng admin (3, 7), độ bền bản sao khi hoàn tác (7), dọn file thừa và đường dẫn
tuyệt đối (5, 8). Độ bền tên file khi mất điện vẫn theo giới hạn chung đã ghi ở đầu `tos-core/src/journal.rs`.

## Hệ quả

- Schema `docs/schema/ipc-frame.schema.json` tạo lại.
- Phase 2 không làm P2-2/3/10/11/13 trước khi ADR này được duyệt; vòng 1 (P2-1, P2-4, P2-12, P2-14) không bị ảnh hưởng.
- Chưa làm: agent cài lệnh này, bảng task và định tuyến hoàn tác (cùng lúc dựng vòng lặp pipe của `tos-agent`, làn C);
  hàm DACL theo SID, niêm phong bằng handle (làn W); `IpcJournal` phía GUI (P3-6). Test cho từng phần đi kèm phần đó.
