# ADR 0005: Khung giao diện (P0-7) và mockup tĩnh (P0-8)

- Trạng thái: đề xuất
- Làn: U (`apps/gui/`)
- Liên quan: `docs/KE-HOACH.md` mục "UI/UX theo macOS 26 (Liquid Glass) + Migration Assistant"

## Bối cảnh

Giao diện học ngôn ngữ thiết kế macOS 26 "Liquid Glass" và luồng Migration Assistant, nhưng chạy trên
Windows 10/11 cho người dùng Windows. Cần chốt stack, cách làm cửa sổ kính và bộ design token trước khi
các agent làm từng màn hình (P3-3..P3-5).

## Quyết định

### Stack

| Phần | Chọn | Ghi chú |
|---|---|---|
| Vỏ | Tauri 2 (`tauri` 2.x), WebView2 | `apps/gui/src-tauri` là Cargo workspace riêng; workspace gốc loại `apps/` |
| Giao diện | React 19 + TypeScript + Vite | `npm run build` = `tsc --noEmit` + `vite build` |
| Biểu tượng | `lucide-react` (ISC) | Không dùng SF Symbols hay tài sản Apple |
| Định tuyến | hash (`#/chon`) qua `useSyncExternalStore`, không thêm thư viện | Mỗi màn hình có URL riêng để duyệt và chụp |
| Chuỗi | `src/i18n/vi.json` + `t(key, vars)` | Khóa được kiểm tra lúc biên dịch: gõ sai khóa thì `tsc` báo lỗi |
| Chuyển động | CSS `linear()` mô phỏng spring | Chưa thêm thư viện Motion; thêm khi cần cử chỉ kéo |

Mỗi màn hình nằm trong `src/screens/<ten>/` (`index.tsx`, `style.css`, `mock.json`) để agent sau làm song song
theo thư mục. Thành phần dùng chung trong `src/ui/` (TitleBar, Panel, Sheet, Tag).

Dữ liệu giả để trong `mock.json` của từng màn hình. Chữ hiện cho người dùng luôn lấy từ `vi.json`; dữ liệu
giả chỉ chứa mã (`code`, `known`, `kind`) và tham số, giống cách lõi sẽ trả về. P3-2 thay `mock.json` bằng
lớp IPC (`tauri-specta`).

### Cửa sổ kính

- `tauri.conf.json`: `decorations: false`, `transparent: true`. Thanh tiêu đề tự vẽ (`data-tauri-drag-region`),
  nút thu nhỏ/phóng to/đóng kiểu Windows **ở bên phải**.
- `src-tauri/src/main.rs` lúc khởi động đọc registry HKCU (crate `winreg`, không `unsafe`):
  - `Themes\Personalize\EnableTransparency` (Hiệu ứng trong suốt),
  - `Control Panel\Accessibility\HighContrast\Flags` bit 1 (High Contrast),
  - `Explorer\Accent\AccentPalette` byte 12..15 (màu nhấn hệ thống).
- Trong suốt bật và không High Contrast → `window_vibrancy::apply_mica` (Win11), lỗi thì `apply_acrylic`
  (Win10 1809+). Kết quả gửi cho webview qua lệnh `appearance` → `<html data-glass="on|off">` và `--accent`.
- `data-glass="off"`: mọi lớp kính thành nền đặc (`--window-solid`, `--surface-2`).
- High Contrast: `@media (forced-colors: active)` chỉ dùng màu hệ thống, không kính, không bóng;
  phần tô `Highlight` có `forced-color-adjust: none` để chữ không bị nền phụ che.
- Sáng/tối theo `prefers-color-scheme` (WebView2 theo Windows); Mica theo theme cửa sổ, Tauri để theo hệ thống.
- Giảm chuyển động: `prefers-reduced-motion` (WebView2 theo "Hiệu ứng hoạt hình" của Windows) đặt thời lượng về 0.
- Chạy trong trình duyệt thường (`npm run dev`): không có Mica, `data-host="browser"` vẽ nền gradient thay thế;
  `?glass=off` xem chế độ nền đặc.

Giới hạn đã biết:
- Góc cửa sổ thật do Windows quyết định (8 px trên Win11, vuông trên Win10). Bán kính 28 px áp dụng cho
  panel nổi bên trong cửa sổ (nội dung, thanh bên, sheet), không phải viền cửa sổ.
- Acrylic trên Win10 bị giật khi kéo/đổi cỡ cửa sổ (giới hạn của DWM, ghi trong tài liệu `window-vibrancy`).
- Màu nhấn, độ trong suốt và High Contrast: `src-tauri` đọc lại registry mỗi 2 giây, đổi thì bật/tắt Mica và gửi
  sự kiện `appearance` cho webview (P3-1). `shortcut:` hỏi vòng thay vì `WM_SETTINGCHANGE`, vì móc thông điệp cửa sổ
  cần `unsafe` mà `unsafe` chỉ được nằm trong `tos-win`.
- Chưa có Snap Layouts khi rê chuột lên nút phóng to. WebView2 phủ kín vùng client nên `WM_NCHITTEST` của cửa sổ
  cha không nhận được chuột ở nút tự vẽ; cần cửa sổ phủ trong suốt hoặc API vùng non-client của WebView2, Tauri
  chưa hỗ trợ sẵn. Hoãn (P3-1 không làm); Win+Z vẫn mở Snap Layouts.

### Design token (`apps/gui/src/styles/tokens.css`)

| Nhóm | Token | Giá trị |
|---|---|---|
| Chữ | `--font-text`, `--font-display` | Segoe UI Variable Text/Display → Segoe UI (Win10). **Không** SF Pro |
| | `--font-mono` | Cascadia Mono → Consolas |
| | `--text-xs … --text-3xl` | 12, 13, 14, 17, 22, 28, 40 px |
| | `--weight-*` | 400, 500, 600, 700 |
| Khoảng cách | `--space-1 … --space-8` | 4, 8, 12, 16, 24, 32, 48, 64 px (lưới 4/8) |
| Bo góc đồng tâm | `--radius-window` / `--radius-card` / `--radius-control` | 28 / 20 / 12 px; `--inset` 8 px (trong = ngoài − inset) |
| | `--radius-pill` | 999 px |
| Kích thước | `--titlebar-height`, `--control-height`, `--sidebar-width` | 44, 36, 240 px |
| Chuyển động | `--ease-spring` | `linear(...)` spring nhẹ, vượt ~5% |
| | `--ease-out`, `--dur-fast/medium/slow` | 150 / 300 / 500 ms; 0 khi giảm chuyển động |
| Màu nhấn | `--accent`, `--accent-text`, `--accent-soft`, `--on-accent` | `--accent` lấy từ Windows; mặc định `#0067c0` |
| Bề mặt | `--surface`, `--surface-2`, `--surface-hover`, `--surface-pressed`, `--window-solid` | nền đặc |
| Kính | `--glass`, `--glass-border`, `--glass-edge`, `--glass-highlight`, `--glass-blur` | lớp nổi trong mờ |
| Chữ | `--text`, `--text-2`, `--text-3`, `--separator` | |
| Bóng | `--shadow-card`, `--shadow-float`, `--scrim` | |
| Trạng thái | `--green`, `--yellow`, `--red`, `--info` (+ `-soft`) | nhãn Xanh/Vàng/Đỏ luôn kèm chữ ("Tự động", "Cần lưu ý", "Làm tay") |

Mỗi token có bản sáng, tối, nền đặc (`data-glass="off"`) và High Contrast.

### Trợ năng

- Mọi thao tác dùng phần tử gốc: `button`, `input type=radio/checkbox`, `<dialog>` (sheet: bẫy tiêu điểm,
  Esc để đóng, trả tiêu điểm về nút mở), `<details>`.
- Nhóm thẻ lớn (vai trò máy, danh sách máy) là radio gốc nên phím mũi tên chạy sẵn.
- Tab Cài đặt/Nhật ký theo mẫu ARIA tabs (mũi tên chuyển tab).
- Viền tiêu điểm `:focus-visible` 2 px màu nhấn; đổi màn hình thì tiêu điểm về tiêu đề màn hình.

## Hệ quả

- Agent P3-3..P3-5 chỉ sửa thư mục `src/screens/<ten>/` của mình và (nếu thêm chữ) `vi.json`.
- P3-2 thay `mock.json` bằng IPC; hình dạng dữ liệu giả hiện tại **không** phải hợp đồng, hợp đồng là `tos-model`.
- **P0-7 mới đạt một phần**: có ảnh cửa sổ thật trên Win11 (Mica), **chưa có ảnh Win10** (Acrylic, và khi tắt hiệu ứng trong suốt). Chụp trên VM Win10 của testlab rồi mới đóng P0-7.
- **P0-8 chờ anh duyệt giao diện** qua ảnh trong `apps/gui/docs/screenshots/`.

## Từ review PR #5 (việc cho Phase 3)

- Đã sửa khi gộp: CSP thêm `connect-src ipc: http://ipc.localhost` cho IPC; `main.tsx` đặt nền đặc trước khi gọi `appearance` để lỗi IPC không làm cửa sổ trong suốt.
- `mock.json` còn chuỗi đã định dạng (`"112 MB/s"`, `"12,4 GB"`): đổi sang số byte thô, định dạng bằng `formatBytes`.
- Nút quay lại dùng `history.back()`: không có tác dụng khi Cài đặt là trang đầu; quay về màn luồng gần nhất hoặc `chao-mung`.
- Chỉ đọc giao diện Windows lúc khởi động; P3-1 xử lý `WM_SETTINGCHANGE` và `WM_NCHITTEST` (Snap Layouts).
- CI chưa build GUI (gốc loại `apps/`): làn Q thêm `npm ci && npm run build` và `cargo clippy` trong `apps/gui/src-tauri`.
- Bản phát hành phải build bằng `tauri build`; `cargo build --release` thiếu feature `custom-protocol` nên exe sẽ tải `http://localhost:1420`.
- Sinh file ghi công bên thứ ba (lucide-react, ISC) khi đóng gói. Có thể thu hẹp `core:default` còn `core:window:default` + `core:event:default`.
