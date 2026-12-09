# Transfer OS — giao diện (Tauri 2 + React)

Thiết kế và quyết định: `docs/adr/0005-gui-shell.md`.

```
npm install
npm run dev          # chỉ giao diện, trong trình duyệt: http://localhost:1420/#/chon
npm run tauri dev    # cửa sổ thật có Mica/Acrylic, gọi tos-agent thật (UAC; cần tos-agent.exe cạnh tos.exe)
$env:VITE_TOS_BACKEND="mock"; npm run tauri dev   # cửa sổ thật trên backend giả, không UAC
npm run build        # tsc + vite build
npm test             # test lớp IPC (backend giả), Node 24
npm run test:e2e     # test giao diện Playwright trên backend giả (tự chạy vite ở cổng 1430)
npm run gen:types    # sinh lại src/ipc/types.ts sau khi docs/schema đổi
cd src-tauri && cargo clippy -- -D warnings
```

## Test giao diện (Playwright)

Cài trình duyệt một lần sau `npm install`: `npx playwright install chromium` (thêm `--with-deps` trên Linux/CI).

- `e2e/flows.spec.ts`: 4 luồng (máy cũ/máy mới qua mạng, ổ rời chép ra/nhận vào) đi hết đến Hoàn tác, và cảnh báo
  gói chưa mã hóa hiện đúng 2 ca ghi gói xuống ổ.
- `e2e/a11y.spec.ts`: axe (`@axe-core/playwright`) không có lỗi mức serious/critical trên mọi màn và sheet, sáng và
  tối; Tab đi tới mọi điều khiển và thấy vòng focus; mã ghép đôi có bản đọc từng số; High Contrast
  (`forcedColors: "active"`). `SCREENSHOTS=1 npm run test:e2e -- a11y` ghi ảnh High Contrast vào
  `docs/screenshots/hc-*.png`.
- `e2e/keyboard.spec.ts`: mũi tên chọn radio/tab, Enter/Space bấm nút, Esc đóng sheet và trả focus.
- `e2e/agent.spec.ts`: các lệnh ADR 0009 trên backend giả: hủy ghép đôi, sự kiện `unpaired`, Check có mã/mức và lỗi
  chặn bắt đầu, dung lượng trống máy đích, cảnh báo lúc chuyển. Test đẩy sự kiện và đổi dung lượng trống qua
  `globalThis.__tosMock` (chỉ có ở chế độ dev).
- **Gom vào lượt VM** (cần Windows có UAC và `tos-agent.exe`, không chạy trên máy dev/CI): bấm "Có"/"Không" ở UAC lần
  gọi đầu; agent tắt giữa chừng thì lần gọi sau mở UAC lại; hộp chọn thư mục ổ rời; Preflight/TargetInfo/CancelPair
  với agent thật; `user_task` được trả `failed` kèm lý do (chưa có bộ áp phiên người dùng P2-2/3/10/11/13).
- Lỗi để lại trace trong `test-results/` (không đưa vào git): `npx playwright show-trace <đường dẫn>/trace.zip`.

## Phát hành

- Bản phát hành phải build bằng `npm run tauri build` (bật feature `custom-protocol`). `cargo build --release` trong
  `src-tauri` thiếu feature đó nên exe sẽ tải giao diện từ `http://localhost:1420`.
- File ghi công bên thứ ba (lucide-react, ISC, và các thư viện npm/crate khác) sinh lúc đóng gói, chưa có trong repo.
- Quyền cửa sổ (`src-tauri/capabilities/default.json`): `core:window:default`, `core:event:default`, 4 lệnh của
  thanh tiêu đề tự vẽ và `dialog:allow-open` (chọn thư mục ổ rời), không dùng cả `core:default`.
- `tos-agent.exe` phải nằm cùng thư mục với `tos.exe`: agent chỉ nhận client chạy từ thư mục của nó (ADR 0003).

## Quy ước

- Màn hình: `src/screens/<ten>/` (`index.tsx`, `style.css`, dữ liệu mẫu nếu chưa có lệnh agent). URL: `#/chao-mung`, `#/ket-noi`,
  `#/quet`, `#/chon`, `#/kiem-tra`, `#/dang-chuyen`, `#/hoan-tat`, `#/cai-dat`.
- Chữ: chỉ trong `src/i18n/vi.json`, gọi bằng `t("nhom.khoa")`.
- Token: `src/styles/tokens.css`. Không dùng SF Pro hay biểu tượng Apple.
- `?glass=off` trong trình duyệt để xem chế độ nền đặc (Tắt hiệu ứng trong suốt).
- Ảnh chụp: `docs/screenshots/`.
- Gọi agent: chỉ qua `src/ipc` (`call`, `expect`, `onEvent`, `useIpcEvent`, lỗi `IpcFailure` có `code` và thông báo
  tiếng Việt). `PROTOCOL` trong `src/ipc` phải bằng `tos_ipc::PROTOCOL_VERSION` (`npm test` kiểm). Kiểu dữ liệu sinh từ JSON Schema của `tos-ipc` (`docs/schema/ipc-frame.schema.json`), không viết tay,
  không dùng `tauri-specta` (đỡ phải thêm derive vào `tos-model`). Trong Tauri: `src/ipc/tauri.ts` gọi lệnh
  `ipc_call` của `src-tauri/src/agent.rs` (khởi động tos-agent qua UAC ở lần gọi đầu, ống có tên, ADR 0003/0007).
  Trong trình duyệt và Playwright (hoặc `VITE_TOS_BACKEND=mock`): backend giả `src/ipc/mock.ts` với dữ liệu mẫu
  `mock-data.ts` đúng hình dạng hợp đồng.
