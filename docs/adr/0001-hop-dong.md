# ADR 0001 — Hợp đồng giữa các crate (P0-3)

Trạng thái: đề xuất · 2026-12-08

## Bối cảnh

Nhiều agent làm song song theo làn (xem `AGENTS.md`). Cần cố định kiểu dữ liệu và trait dùng chung trước, để làn W (API Windows), T (đường truyền), A (ứng dụng), C (lõi), U (giao diện) viết độc lập mà ghép được.

## Quyết định

1. **Manifest = "cái gì", Index = "nằm ở đâu".** `tos_model::Manifest` liệt kê mục (file, thư mục, khóa registry, cài đặt) và ứng dụng. `tos_package::PackageIndex` ghi vị trí dữ liệu trong các khối. Hai file riêng để quét xong là có manifest cho người dùng chọn, trước khi đóng gói.
2. **Đường dẫn logic** `LogicalPath { root, rel }` với gốc `Profile(SID)`, `ProgramFiles`, `ProgramFilesX86`, `ProgramData`, `Drive(X)`. Máy đích tự ánh xạ gốc → thư mục thật, nhờ vậy đổi được tên user. `validate()` chặn `..`, đường dẫn tuyệt đối, ký tự cấm, tên kết thúc bằng dấu chấm/cách, tên thiết bị (`CON`, `NUL.txt`...): manifest đến từ máy khác là dữ liệu không tin cậy. Applier còn phải mở từng cấp thư mục bằng handle, không đi theo junction có sẵn trên máy đích.
3. **Giữ dạng gốc của Windows**: thời gian là FILETIME, thuộc tính là `FILE_ATTRIBUTE_*`, ACL là chuỗi SDDL cho cả file, thư mục **và khóa registry**; giá trị registry giữ đủ kiểu. FILETIME và QWORD ghi **dạng chuỗi** trong JSON (vượt 2^53, JavaScript đọc số sẽ sai). Đổi SID bằng `remap_sddl`: chỉ khớp nguyên SID (`-1001` không khớp vào `-10010`).
4. **Gói = các blob có tên**: `manifest.json`, `index.json`, `chunks/NNNNNN.zst` (64 MB trước nén, zstd, blake3 trên blob đã nén). Tên blob kiểm bằng `tos_package::is_valid_blob_name` ở mọi chỗ nhận. `tos_package::validate(manifest, index)` chạy **trước khi** đọc khối hay ghi file: id không trùng, đường dẫn và tên ADS hợp lệ, đoạn nằm trong khối, không tràn số, mỗi luồng được phủ liền từ 0 đến đúng kích thước. Khi giải nén phải chặn ở `raw_size`.
5. **Đường truyền đồng bộ theo blob**: `PackageSink { put, has(name, blake3), finish }`, `PackageSource { list, get }`. Mỗi sink/source gắn với một `package_id`; `has` so cả băm nên khối cùng tên của lần đóng gói trước không được tính; `put` chỉ trả Ok khi bên nhận đã kiểm băm và flush. NetTransport tự chạy tokio bên trong; lõi không phải async.
6. **Collector / Applier / Journal** trong `tos-model`:
   - `Collector::collect(users) -> Vec<Collected { owner, kind }>`: chỉ đọc máy nguồn; mục của user nào ghi `owner = SID`.
   - `Applier::apply(item, data: ItemData, ctx, journal) -> ItemResult`: `ItemData::stream(None | Some("tên ADS"))` cho từng luồng riêng.
   - `undo(entry)` phải lặp lại được (mất điện giữa lúc hoàn tác, chạy lại vẫn đúng).
   - Thứ tự ghi trước: sao lưu + flush → `Journal::record` (chỉ Ok khi đã flush) → mới sửa máy. Dòng journal cuối bị cụt thì bỏ qua.
   - `ApplyContext { roots, sid_map, path_rewrites }`: lõi dựng từ `Plan`.
   - `JournalAction`: FileCreated, FileReplaced, DirCreated, DirMetadataChanged (ACL/thuộc tính cũ của thư mục có sẵn), RegistryKey (bản lưu RegSaveKeyEx, gồm ACL), Setting, AppInstalled. Mỗi bản ghi có `user` đích.
7. **Mỗi mục mang `RunContext`** (`Admin` / `User`) và `owner` (SID nguồn). Việc phiên user: agent gửi `Event::UserTask { task_id, user, op: Collect | Apply | Undo }` sang GUI; GUI gọi `Call::JournalRecord` (agent flush xong mới trả Ok) trước khi sửa máy, rồi trả `Call::UserTaskDone`. Journal chỉ có một, nằm ở agent.
8. **IPC**: mỗi dòng một `Frame` JSON (`request` / `response` / `event`), `PROTOCOL_VERSION = 1`, chào nhau bằng `hello`. `Response` là **hoặc** `result` **hoặc** `error` (có cả hai / không có gì → từ chối). Lỗi có `ErrorCode` + thông báo tiếng Việt. Dòng hỏng → lỗi, không sập agent.
9. **Schema JSON** sinh từ kiểu Rust (schemars) vào `docs/schema/`; test `tos-ipc/tests/schema.rs` hỏng nếu schema cũ. GUI dùng các schema này (hoặc `tauri-specta`) để không lệch kiểu.

## Phản biện

Codex (chỉ đọc) nêu 12 điểm; cả 12 đã sửa trong hợp đồng: chặn tên Windows mơ hồ và junction, kiểm index không tin cậy, owner cho mục của user, giao việc phiên user qua IPC, thứ tự journal bền khi mất điện, hoàn tác ACL thư mục có sẵn, ADS từng luồng riêng, `has` theo băm, ACL khóa registry, đổi SID nguyên token, số 64-bit dạng chuỗi, Response loại trừ nhau.

## Hệ quả

- Đổi bất kỳ kiểu công khai nào ở trên → ADR mới + tạo lại schema (`$env:UPDATE_SCHEMA=1; cargo test -p tos-ipc --test schema`).
- `SettingItem.payload` cố ý để `serde_json::Value`: từng loại cài đặt (Phase 2) tự định nghĩa và ghi tài liệu trong làn W.
- Chưa có: mã hóa gói (Phase 6), chuyển tăng dần (Phase 6), định dạng báo cáo HTML.
