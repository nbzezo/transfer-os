# Transfer OS — giao diện (Tauri 2 + React)

Thiết kế và quyết định: `docs/adr/0005-gui-shell.md`.

```
npm install
npm run dev          # chỉ giao diện, trong trình duyệt: http://localhost:1420/#/chon
npm run tauri dev    # cửa sổ thật có Mica/Acrylic
npm run build        # tsc + vite build
npm test             # test lớp IPC (backend giả), Node 24
npm run gen:types    # sinh lại src/ipc/types.ts sau khi docs/schema đổi
cd src-tauri && cargo clippy -- -D warnings
```

- Màn hình: `src/screens/<ten>/` (`index.tsx`, `style.css`, `mock.json`). URL: `#/chao-mung`, `#/ket-noi`,
  `#/quet`, `#/chon`, `#/kiem-tra`, `#/dang-chuyen`, `#/hoan-tat`, `#/cai-dat`.
- Chữ: chỉ trong `src/i18n/vi.json`, gọi bằng `t("nhom.khoa")`.
- Token: `src/styles/tokens.css`. Không dùng SF Pro hay biểu tượng Apple.
- `?glass=off` trong trình duyệt để xem chế độ nền đặc (Tắt hiệu ứng trong suốt).
- Ảnh chụp: `docs/screenshots/`.
- Gọi agent: chỉ qua `src/ipc` (`call`, `expect`, `onEvent`, `useIpcEvent`, lỗi `IpcFailure` có `code` và thông báo
  tiếng Việt). Kiểu dữ liệu sinh từ JSON Schema của `tos-ipc` (`docs/schema/ipc-frame.schema.json`), không viết tay,
  không dùng `tauri-specta` (đỡ phải thêm derive vào `tos-model`). Hiện luôn chạy backend giả `src/ipc/mock.ts` với dữ
  liệu mẫu `mock-data.ts` đúng hình dạng hợp đồng; P3-6 nối agent thật trong Tauri.
