# Transfer OS — giao diện (Tauri 2 + React)

Thiết kế và quyết định: `docs/adr/0005-gui-shell.md`.

```
npm install
npm run dev          # chỉ giao diện, trong trình duyệt: http://localhost:1420/#/chon
npm run tauri dev    # cửa sổ thật có Mica/Acrylic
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
- Lỗi để lại trace trong `test-results/` (không đưa vào git): `npx playwright show-trace <đường dẫn>/trace.zip`.

## Phát hành

- Bản phát hành phải build bằng `npm run tauri build` (bật feature `custom-protocol`). `cargo build --release` trong
  `src-tauri` thiếu feature đó nên exe sẽ tải giao diện từ `http://localhost:1420`.
- File ghi công bên thứ ba (lucide-react, ISC, và các thư viện npm/crate khác) sinh lúc đóng gói, chưa có trong repo.
- Quyền cửa sổ (`src-tauri/capabilities/default.json`): `core:window:default`, `core:event:default` và 4 lệnh của
  thanh tiêu đề tự vẽ, không dùng cả `core:default`.

## Quy ước

- Màn hình: `src/screens/<ten>/` (`index.tsx`, `style.css`, `mock.json`). URL: `#/chao-mung`, `#/ket-noi`,
  `#/quet`, `#/chon`, `#/kiem-tra`, `#/dang-chuyen`, `#/hoan-tat`, `#/cai-dat`.
- Chữ: chỉ trong `src/i18n/vi.json`, gọi bằng `t("nhom.khoa")`.
- Token: `src/styles/tokens.css`. Không dùng SF Pro hay biểu tượng Apple.
- `?glass=off` trong trình duyệt để xem chế độ nền đặc (Tắt hiệu ứng trong suốt).
- Ảnh chụp: `docs/screenshots/`.
- Gọi agent: chỉ qua `src/ipc` (`call`, `expect`, `onEvent`, `useIpcEvent`, lỗi `IpcFailure` có `code` và thông báo
  tiếng Việt). `PROTOCOL` trong `src/ipc` phải bằng `tos_ipc::PROTOCOL_VERSION` (`npm test` kiểm). Kiểu dữ liệu sinh từ JSON Schema của `tos-ipc` (`docs/schema/ipc-frame.schema.json`), không viết tay,
  không dùng `tauri-specta` (đỡ phải thêm derive vào `tos-model`). Hiện luôn chạy backend giả `src/ipc/mock.ts` với dữ
  liệu mẫu `mock-data.ts` đúng hình dạng hợp đồng; P3-6 nối agent thật trong Tauri.
