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
  gói chưa mã hóa hiện đúng ca ghi gói rõ xuống ổ: máy mới nhận qua mạng (gói ra ổ rời mặc định mã hóa, ADR 0015).
- `e2e/package.spec.ts` (P6-1d, P6-2d): xuất mặc định mã hóa, mật khẩu ngắn/không khớp bị chặn, bỏ mã hóa thì cảnh báo
  và không gửi `password`; nhập gói mã hóa hỏi mật khẩu, sai 3 lần thì dừng hẳn; nhãn "Gói đã mã hóa"/"Gói KHÔNG mã
  hóa"; gói gửi trước hiện màn chờ, "Áp bản này" hỏi xác nhận; bàn giao gửi `base_dir`, lỗi `base_*` dùng lời của GUI
  (không lộ đường dẫn); qua mạng chỉ nêu bản gửi trước máy mới đang giữ khi người dùng chọn Bàn giao; mật khẩu không
  nằm trong storage, URL, trang hay console. Mật khẩu trong test sinh lúc chạy.
- `e2e/network-package.spec.ts` (P6-1b): máy cũ gửi qua mạng mặc định mã hóa (`start` mang `password`), bỏ mã hóa thì
  cảnh báo và `params: null`; gửi trước/bàn giao không bỏ mã hóa được; bàn giao chọn bản gửi trước theo ngày (tên máy
  chỉ khi agent có); lỗi `start` và `SendFailed` hiện nguyên lời agent. Máy mới: `package_locked` → "Đã nhận gói (đã
  mã hóa)", chỉ hỏi mật khẩu khi bấm "Mở gói" → `unlock` đúng/sai/sai 3 lần; mọi `invalid_state` (sai 3 lần, agent bận)
  chỉ hiện nguyên câu agent, GUI không tự khóa nút (bộ đếm nằm ở agent); tải lại trang thì `list_received` liệt kê lại;
  câu "Kết nối với máy cũ bị gián đoạn…" chỉ hiện khi 15 giây sau lần gián đoạn gần nhất chưa nối lại (đồng hồ giả).
- `e2e/drive-incremental.spec.ts` (P6-3 (a2)): gói bàn giao trên ổ rời. Xuất: gợi ý cùng mật khẩu, cùng thư mục; lỗi
  bản gửi trước là câu riêng, không đường dẫn. Nhập: bản gửi trước cạnh gói thì mở ngay, không có thì chọn thư mục
  (`base_dir`), mỗi lần thử lại phải nhập lại mật khẩu; sai mật khẩu bản gửi trước → `base_mismatch`, sai 3 lần thì khóa.
  Kiểm tra trước: ổ đổi sau khi mở → "Mở lại gói" (đi lại từ đầu); `base_already_applied` theo loại gói; bận thì thử lại
  bằng tay. Logic thuần ở `tests/drive-incremental.test.ts`.
- `e2e/a11y.spec.ts`: axe (`@axe-core/playwright`) không có lỗi mức serious/critical trên mọi màn và sheet, sáng và
  tối; Tab đi tới mọi điều khiển và thấy vòng focus; mã ghép đôi có bản đọc từng số; High Contrast
  (`forcedColors: "active"`). `SCREENSHOTS=1 npm run test:e2e -- a11y` ghi ảnh High Contrast vào
  `docs/screenshots/hc-*.png`.
- `e2e/keyboard.spec.ts`: mũi tên chọn radio/tab, Enter/Space bấm nút, Esc đóng sheet và trả focus.
- `e2e/agent.spec.ts`: các lệnh ADR 0009 và 0011 trên backend giả: hủy ghép đôi, sự kiện `unpaired`, Check có mã/mức
  và lỗi chặn bắt đầu, dung lượng trống máy đích, cảnh báo lúc chuyển (kể cả tới trước khi `start` trả lời); máy đích nhận theo byte gốc rồi
  `package_ready` → `get_manifest` → Chọn (ánh xạ, xử lý trùng, cách chuyển theo bảng ADR 0011); máy nguồn `set_plan`
  không có `user_map` → `package_sent`; ghi ra ổ rời sau khi chọn; tải lại trang ở Đang chuyển dựng lại bằng
  `get_manifest`; manifest không nằm trong `sessionStorage`/`localStorage`. Test điều khiển backend giả qua
  `globalThis.__tosMock` (chỉ có ở chế độ dev): `emit`, `setFree`, `hold`/`deliver` (giữ rồi giao gói), `plan`,
  `nextPackage` (gói tới sau là mã hóa/gửi trước/bàn giao, qua ổ rời hoặc mạng), `failNext` (lỗi của `export_to`,
  `import_from`, `unlock`, `start`), `exports`/`starts` (các `export_to`/`start` đã nhận, chỉ ghi có mật khẩu hay
  không), `setBaseCandidates`, `interrupt`/`reconnect` (máy cũ bỏ kết nối rồi nối lại), `sendFailed`, `relock` (sau
  khi tải lại trang: mật khẩu mở gói đã nhận; mock không giữ mật khẩu hay thứ gì suy từ nó trong storage).
- **Gom vào lượt VM** (cần Windows có UAC và `tos-agent.exe`, không chạy trên máy dev/CI): bấm "Có"/"Không" ở UAC lần
  gọi đầu; agent tắt giữa chừng thì lần gọi sau mở UAC lại; hộp chọn thư mục ổ rời; Preflight/TargetInfo/CancelPair
  với agent thật; `user_task` thật trong phiên user (Collect/Apply/Undo cho máy in, ổ mạng, VPN, Credential, PFX,
  font, hình nền; test `real_collect_in_this_session` đang `#[ignore]`). ADR 0011
  với hai máy thật (làn C nối ở C-4): ghép đôi trước rồi quét/chọn, chỗ trống máy đích ở máy nguồn, `package_ready`,
  `get_manifest` manifest lớn hơn 64 KiB qua cầu Tauri, `package_sent`, nối lại khi đứt. Gói mã hóa với agent thật:
  xuất/nhập có mật khẩu, sai 3 lần, hộp chọn thư mục bản gửi trước; gửi qua mạng có mật khẩu (máy cũ bỏ kết nối chạy
  Argon2 rồi nối lại), `package_locked` → `unlock`, gửi trước/bàn giao qua mạng, `list_received` sau khi mở lại app.
- Lỗi để lại trace trong `test-results/` (không đưa vào git): `npx playwright show-trace <đường dẫn>/trace.zip`.

## Gửi trước và bàn giao (ADR 0016)

Máy cũ chọn loại gói trong hộp "Ghi gói ra ổ rời": gói đầy đủ, gửi trước (máy mới giữ, chưa áp) hoặc bàn giao (chỉ
ghi phần đổi so với bản gửi trước, `base_dir` là thư mục bản gửi trước trong thư mục ghi gói). Mọi loại mặc định mã
hóa. Giới hạn (ADR 0016 mục 8), màn Bàn giao cũng ghi: tệp đổi nội dung mà giữ nguyên cỡ và ngày sửa bị coi là
không đổi, máy mới nhận bản cũ của tệp đó.

Qua mạng (P6-1b) hộp "Gửi sang máy mới" có cùng ba loại (sau hằng số `NETWORK_INCREMENTAL` trong
`src/screens/chon/export.ts`): `start { password }`, `start { presync, password }` hoặc `start { base, password }`
với `base` chọn từ `TargetInfo.base_candidates` (chỉ hiện khi chọn Bàn giao). Gửi trước và bàn giao qua mạng luôn
mã hóa; gói đầy đủ bỏ mã hóa thì `params: null` kèm cảnh báo. Máy mới nhận gói mã hóa thì hiện "Đã nhận gói (đã mã
hóa)" và chỉ hỏi mật khẩu khi người dùng bấm "Mở gói" (`Call::Unlock`); gói còn khóa được liệt kê lại bằng
`Call::ListReceived` sau khi tải lại trang hoặc mở lại app (Đang nhận, và lối tắt ở Kết nối).

## Phát hành

- Bản phát hành phải build bằng `npm run tauri build` (bật feature `custom-protocol`). `cargo build --release` trong
  `src-tauri` thiếu feature đó nên exe sẽ tải giao diện từ `http://localhost:1420`.
- Bản chạy thẳng từ USB: `scripts/New-Portable.ps1` hoặc workflow `release` (`docs/PHAT-HANH.md`).
- Trước khi tạo cửa sổ, `tos.exe` hỏi phiên bản WebView2 Runtime (`src-tauri/src/webview2.rs`); thiếu thì hiện hộp
  thoại tiếng Việt chỉ trang tải của Microsoft và thoát mã 3.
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
- Luồng màn theo vai (ADR 0011 mục 3, `flowFor` trong `src/nav.ts`): máy cũ Chào mừng → Kết nối → Quét → Chọn →
  Đang gửi (`#/dang-gui`); máy mới Chào mừng → Kết nối → Đang nhận (`#/dang-nhan`) → Chọn → Kiểm tra trước → Đang
  chuyển → Hoàn tất. Ổ rời bỏ bước Kết nối; máy cũ ghi gói (`export_to`) sau khi chọn.
- Manifest chỉ nằm trong bộ nhớ trang (`src/screens/quet/scan.ts`, `src/screens/dang-nhan/package.ts`), không ghi ra
  storage hay file (ADR 0008, ADR 0011 mục 5); `sessionStorage` chỉ giữ vai, đường đi, thư mục ổ và mã gói.
- Việc phiên user (`Event::UserTask`, ADR 0007, ADR 0010 mục 6; `src-tauri/src/user_task.rs`): GUI tự chạy, không
  gửi lên webview. Collect chạy collector phiên user cùng tên, chỉ cho tài khoản đang mở GUI và chỉ gửi lại mục của tài
  khoản đó. Apply chọn applier trong bảng dùng chung với agent (`tos_core::win::setting_appliers`), đọc dữ liệu đi kèm
  từ file staging của agent (mỗi file mở một lần, chỉ đọc, đóng trước khi trả lời), ghi journal về agent qua
  `IpcJournal`. Undo theo applier đã ghi bước đó. Task của SID khác với tài khoản đang mở GUI thì trả `failed` kèm
  hướng dẫn đăng nhập đúng tài khoản; agent cũng không gửi mục của user khác mà để thành việc làm tay. Không ghi log
  nội dung mục hay lỗi của applier/collector (ADR 0008).
