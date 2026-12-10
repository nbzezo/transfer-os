# ADR 0011 — Gói tới máy đích và lựa chọn đi từ máy cũ sang máy mới

Trạng thái: đã duyệt · 2026-12-09 (người duyệt: người dùng qua phiên điều phối) · làn M (+ cài đặt ở làn C, T, W, U) · mã: `crates/tos-ipc/src/lib.rs`,
`crates/tos-model/src/{manifest,plan}.rs`, `crates/tos-transport/src/net/`, `crates/tos-win/src/pipe.rs`

## Bối cảnh

PR #53 (làn C, C-2b 2/3) nối ghép đôi mạng thật vào agent máy đích. Khi nhận đủ gói, agent mở gói như `import_from`
rồi phát `Progress { phase: transferring }` với `done_items = total_items`, sau đó chờ GUI gọi `set_plan`,
`preflight`, `start`. PR ghi rõ hai chỗ hợp đồng chưa nói:

1. GUI máy đích biết gói đã tới đủ bằng sự kiện nào.
2. Lựa chọn (`Plan`) đi tới máy đích ra sao.

Đọc mã trên main (sau #51, #52) và nhánh `lane/c-2b-t2` của #53, thấy thêm:

- **GUI máy đích không lấy được manifest.** `import_from` trả `Reply::Ok`; manifest chỉ đi qua IPC trong
  `Reply::Manifest` của `scan`, mà `scan` chỉ chạy trên máy nguồn. Màn Chọn (`apps/gui/src/screens/chon`) lấy manifest
  bằng `scan()` rồi gọi `set_plan` trên cùng agent: chạy được với backend giả, không chạy được trên hai máy thật.
- **Pipe chỉ nhận khung 64 KiB.** `tos-win/src/pipe.rs` `DEFAULT_MAX_FRAME = 64 KiB` (ADR 0003), agent và cầu Tauri
  (`apps/gui/src-tauri/src/agent.rs`) đều dùng giới hạn này cho cả hai chiều. Manifest thật (hàng chục nghìn mục) và
  `Plan.selected` lớn đều vượt: hôm nay `scan` trên máy thật đã không trả được manifest.
- **Máy nguồn chưa có cách nói "gửi những mục này".** Doc `SetPlan` ghi "máy đích"; agent nguồn chưa có
  `scan`/`export_to`/gửi (TODO C-3). `tos-cli` chọn theo user ở máy nguồn (`export --users`), còn máy đích lấy hết
  mục trong gói rồi ánh xạ user (`target.rs`, `selected` = mọi mục).
- **Writer đóng gói mọi mục có dữ liệu trong manifest** (`tos-package::write_package`). Gói chỉ chứa dữ liệu của mục
  có trong manifest gói, nên "chọn gì" phải chốt **trước khi** đóng gói.
- **Giao thức mạng một chiều, mã gói nằm trong `open`.** Thông điệp (`proto.rs`, `VERSION = 2`): `hello`, `nonce`,
  `reveal` → người dùng so mã → máy gửi gửi `open { package_id, total_bytes }` (đây cũng là tín hiệu "máy gửi đã đồng
  ý") → `accept { have }` → `put`/`seal`/`ack`… → `finish`/`done`. Máy nhận chờ `open` trong cửa sổ so mã (`confirm`,
  300 s). Máy gửi chỉ ghim máy nhận sau `accept`; máy nhận chỉ ghim máy gửi (kèm `package_id`) sau blob đầu hoặc
  `finish`; kết nối lại của máy đã ghim phải gửi `open` trong `handshake` (5 s) và đúng gói đang nhận. Nghĩa là hôm
  nay **ghép đôi chỉ xảy ra khi đã có gói**: máy nguồn phải quét và chọn xong rồi mới hiện mã. `KE-HOACH.md` lại muốn
  thứ tự Ghép đôi → Quét → Chọn, và chân màn Chọn hiện "dung lượng trống máy mới".
- **`done` chưa có nghĩa "gói đủ và hợp lệ"**: `NetReceiver` gọi `FileSink::finish()` (chỉ `sync_all` nhật ký) rồi gửi
  `done`; manifest/index chỉ được kiểm khi agent mở gói sau đó.
- Máy đích không có tiến độ khi đang nhận: `NetReceiver::serve` chặn tới khi xong, không báo byte đã nhận.
- Trong #53, `import_from` đặt `accepted = true` ngay khi mở gói (khóa `cancel_pair`); `SetPlan` chỉ bị chặn khi có
  việc đang chạy. Khi pipe đóng, agent gọi `shutdown()` (dừng việc và ghép đôi).

## Các phương án

**Ai chọn nội dung gói**

| | A. Máy nguồn chọn nội dung, máy đích ánh xạ | B. Máy đích chọn (kiểu Migration Assistant) | C. Máy nguồn chọn hết, gửi `Plan` kèm gói |
|---|---|---|---|
| Cách làm | GUI nguồn chọn mục/ứng dụng; gói chỉ chứa mục đã chọn. GUI đích ánh xạ user, chọn cách xử lý trùng, chỉ được bỏ bớt | Máy nguồn gửi manifest quét được sang máy đích trước khi đóng gói; GUI đích chọn; gửi lựa chọn về; máy nguồn chụp, đóng gói, gửi | Như A, cộng `plan.json` trong gói chứa cả `user_map`, `on_conflict` |
| Ổ rời | Dùng nguyên (máy đích không có mặt lúc chọn) | Không dùng được: vẫn phải có đường A | Như A |
| Giao thức mạng | Không cần vòng hỏi | Thêm 2 thông điệp lớn (manifest đi, lựa chọn về) trước `open`; máy nguồn giữ bản chụp chờ | Không đổi |
| Tên tài khoản máy đích | Biết, vì ánh xạ ở máy đích | Biết | **Không biết** |
| Chỗ trống máy đích lúc chọn | Cần máy đích báo về (mục 3) | Có sẵn | Cần báo về |

**Biết gói đã tới**: (a) giữ `Progress { transferring }` với `done = total` như #53; (b) sự kiện riêng mang tóm tắt gói,
GUI lấy manifest bằng lệnh riêng; (c) sự kiện mang cả manifest.

**Thứ tự ghép đôi**: (i) máy nguồn Quét → Chọn → Ghép đôi → gửi (giao thức giữ nguyên, nhưng trái `KE-HOACH`, không
hiện được chỗ trống máy mới); (ii) Ghép đôi trước, phiên giữ mở trong lúc quét và chọn, máy đích báo chỗ trống về,
`open` gửi sau (đổi giao thức).

## Quyết định (đề xuất)

### 1. Lựa chọn: máy nguồn chọn nội dung, máy đích ánh xạ và chỉ được bỏ bớt (phương án A)

- **Máy nguồn** chọn mục (`selected`) và ứng dụng cùng cách chuyển (`apps`). Agent nguồn thu manifest về đúng lựa chọn
  đó (`Manifest::narrowed`) rồi mới đóng gói: **manifest trong gói chính là lựa chọn của máy cũ**. Không thêm
  `plan.json`, không thêm blob.
- **Máy đích** ánh xạ user (`user_map`), chọn cách xử lý trùng (`on_conflict`), và **chỉ được bỏ bớt**: bỏ mục, bỏ ứng
  dụng, hoặc đổi cách chuyển ứng dụng theo bảng dưới. Không thêm được mục ngoài gói.
- **Dữ liệu đi theo `selected`, hành động cài đặt đi theo `apps`.** Mục trong `selected` được chép dù ứng dụng của nó bị
  `Skip`/`ManualOnly`; muốn không chép thì bỏ khỏi `selected`. Khi người dùng đổi ứng dụng sang `Skip`/`ManualOnly`, GUI
  tự bỏ chọn các thành phần (`components`) không thuộc ứng dụng nào khác còn giữ (người dùng tích lại được).
- B bị loại vì ổ rời vẫn cần A, và B thêm một vòng hỏi lớn vào giao thức trong khi máy nguồn phải giữ bản chụp chờ
  người ở máy kia. C bị loại vì máy nguồn không biết tài khoản trên máy mới.

**Cách chuyển ứng dụng máy đích được chọn** (từ cách ghi trong gói):

| Trong gói | Máy đích được chọn |
|---|---|
| `CopyWhole` | `CopyWhole`, `Reinstall` (nếu có `winget_id`), `ManualOnly`, `Skip` |
| `Reinstall` | `Reinstall`, `ManualOnly`, `Skip` |
| `ManualOnly` | `ManualOnly`, `Skip` |

Ngoài bảng → planner trả `PlanInvalid` "Ứng dụng X không có dữ liệu cho cách chuyển này". Ứng dụng `CopyWhole` mà gói
hoặc `selected` thiếu thành phần nào trong `components` → planner thêm `Warning` "Ứng dụng X thiếu N thành phần; có thể
không chạy". Không tự suy dữ liệu từ `install_dir`.

**Hợp đồng IPC** — dùng lại `Call::SetPlan`, quy tắc theo vai của agent:

| | Máy nguồn | Máy đích |
|---|---|---|
| Gọi được khi | đã `scan` xong, chưa gửi/xuất | gói đã mở (`PackageReady`), chưa `start` |
| `plan.package_id` | bằng `package_id` của manifest `scan` | bằng gói đang mở |
| `selected` | tập con manifest quét | tập con manifest gói |
| `apps` | ứng dụng trong manifest quét, cách chuyển bất kỳ trừ không hợp lệ với bản ghi (`Reinstall` không có `winget_id`) | theo bảng trên |
| `user_map` | **phải rỗng** (sai → `BadRequest`) | bắt buộc với user liên quan tới mục đã chọn (như hôm nay) |
| `on_conflict` | bỏ qua | dùng |

Sai `package_id`, id hoặc ứng dụng lạ: máy nguồn trả `BadRequest` ngay ở `set_plan` (`narrowed` lỗi); máy đích giữ
nguyên cách hôm nay (planner `PlanInvalid` ở `preflight`/`start`, ADR 0009).

**Trạng thái agent theo vai** (thay cho việc dùng một cờ `accepted` cho mọi thứ):

| Vai | Trạng thái | `set_plan` | `cancel_pair` | Sang trạng thái sau khi |
|---|---|---|---|---|
| Nguồn | Chưa quét / Đã quét | được (sau `scan`) | được | `start` hoặc `export_to` trả `Ok` |
| Nguồn | Đang gửi / Đang xuất | `InvalidState` | `InvalidState` | `PackageSent`, lỗi, `cancel` |
| Nguồn | Gửi xong / Lỗi / Hủy | `InvalidState` (quét lại để chọn lại) | được | `scan` mới |
| Đích | Đang nhận | `InvalidState` | `InvalidState` từ blob đầu tiên (ADR 0009 mục 2) | gói mở xong |
| Đích | Gói đã mở | được, gọi lại nhiều lần | `InvalidState` | `start` trả `Ok` |
| Đích | Đang áp / Đã áp | `InvalidState` | `InvalidState` | — |

`accepted` của #53 giữ nghĩa "khóa `cancel_pair`"; khóa `set_plan` là trạng thái riêng.

**Mã gói gắn với một lựa chọn và một bản chụp**: một lần `scan` = một `package_id`. Từ `start`/`export_to`, agent nguồn
giữ nguyên bản chụp VSS, manifest đã thu hẹp và thứ tự đóng gói cho tới khi gửi xong, lỗi hẳn hoặc hủy; nối lại sau khi
đứt dùng đúng các thứ đó (không quét, không chụp lại), nên "cùng manifest → cùng khối" (ADR 0006) còn đúng. Agent nguồn
khởi động lại hoặc người dùng quét lại → mã gói mới, gửi lại từ đầu; máy nhận nhận gói mới từ máy đã ghim khi gói cũ
chưa xong và xóa thư mục gói cũ chưa xong (mục 3).

- **Lệch đã chấp nhận (2026-12-10, C-4 #82)**: agent nguồn chụp VSS lúc `scan`, không phải lúc `start`/`export_to`.
  Lý do: manifest người dùng chọn phải khớp đúng dữ liệu sẽ gửi (kích thước, băm, ACL); nếu chụp lúc `start`, máy cũ có
  thể đã đổi từ lúc quét. Bản chụp đi cùng bản quét và được bỏ trên mọi đường: quét lại, quét lỗi, dừng quét, gửi/xuất
  xong, gửi lỗi hẳn, máy đích hủy, dừng gửi, GUI đóng kết nối (`shutdown`). Agent tắt đột ngột thì Windows tự bỏ bản
  chụp không bền (`VSS_CTX_BACKUP`). Có test `source_scan_released_on_every_path`. Bảo đảm của mục này không đổi: từ
  `start`/`export_to` vẫn giữ nguyên bản chụp, manifest thu hẹp và thứ tự đóng gói qua các lần nối lại.

**Thu manifest theo lựa chọn** (máy nguồn, hàm thuần ở `tos-model`):

```rust
impl Manifest {
    /// Manifest của gói gửi đi:
    /// - `items`: mục trong `plan.selected`, cộng mục `Directory` là thư mục cha (cùng gốc) của mục đã chọn,
    ///   giữ thứ tự gốc. Thư mục cha mang ACL/thuộc tính nên không bỏ.
    /// - `apps`: ứng dụng trong `plan.apps` trừ `Skip`, `strategy` theo lựa chọn, `components` lọc theo `items`.
    /// - `users`: giữ nguyên (danh sách nhỏ; SID còn được nhắc trong SDDL, `RegHive::User`, `SettingStream.source`).
    /// - Giữ `schema_version`, `package_id`, `created_unix`, `source`.
    pub fn narrowed(&self, plan: &Plan) -> Result<Manifest, ModelError>;
}
```

`Err` khi `plan.package_id` khác, có id hoặc ứng dụng không có trong manifest, hoặc trùng id.

### 2. Gói đã tới: `Event::PackageReady` + `Call::GetManifest` (phương án b)

```rust
Event::PackageReady {
    package_id: String,
    /// `Manifest::source` của gói.
    source: MachineInfo,
    total_items: u64,
    /// Tổng byte dữ liệu gốc (file + luồng ADS + luồng cài đặt) theo manifest.
    total_bytes: u64,
}
Event::PackageSent { package_id: String }   // máy nguồn: máy đích đã nhận và kiểm gói
Call::GetManifest { package_id: String }    // → Reply::Manifest
```

```json
{"frame":"event","event":"package_ready","data":{"package_id":"7c1e0a52d9f04b1c","source":{"hostname":"MAY-CU",
  "os_product":"Windows 11 Pro","os_build":26100,"os_display_version":"24H2","arch":"x64","locale":"vi-VN"},
  "total_items":48211,"total_bytes":91834773504}}
{"frame":"request","id":12,"method":"get_manifest","params":{"package_id":"7c1e0a52d9f04b1c"}}
{"frame":"event","event":"package_sent","data":{"package_id":"7c1e0a52d9f04b1c"}}
```

- **Mức kiểm khi "gói tới"**: gói được coi là tới khi (1) `manifest.json`, `index.json` có, `PackageReader::open` qua
  (`validate`), `manifest.package_id` khớp; (2) mọi khối mà index nhắc tới có trong `received.jsonl` với đúng băm (đã
  kiểm khi nhận từng blob). Nội dung khối vẫn được kiểm lại khi đọc lúc áp (ADR 0006). Qua mạng, máy nhận kiểm (1)(2)
  **trước khi** gửi `done`; hỏng thì gửi `reject { msg }` thay cho `done`, máy gửi báo `Warning` + lỗi, không phát
  `PackageSent`. Ổ rời: `import_from` kiểm (1)(2) như vậy.
- **Thứ tự**: agent lưu gói đang mở (đường dẫn, manifest, trạng thái "Gói đã mở") **rồi mới** phát `PackageReady`, rồi
  (qua mạng) mới gửi `done`. Với `import_from`, `Reply::Ok` được gửi trước `PackageReady` (agent ghi trả lời rồi mới phát
  sự kiện); GUI không dựa vào thứ tự đó, mà dựa vào `PackageReady`.
- `PackageReady` phát **một lần cho mỗi gói được mở**. `import_from` khi đang có gói mở mà chưa `start`: thay gói (gói cũ
  không còn được dùng), phát `PackageReady` mới; khi đang áp: `InvalidState`. `import_from` lỗi giữ nguyên gói đang mở.
- `GetManifest { package_id }`: trả manifest gói đang mở nếu khớp mã; không có gói hoặc khác mã → `InvalidState`. GUI
  xử lý `PackageReady` của gói A không bao giờ nhận manifest gói B. Không sửa máy; thêm vào `allowed_while_busy` để
  webview tải lại (cùng kết nối pipe của cầu Tauri) dựng lại được màn Chọn/Đang áp. **Không** hứa phục hồi khi mất pipe:
  agent vẫn `shutdown()` như hôm nay.
- Mở gói lỗi vẫn là `Warning` như #53, không phát `PackageReady`. Bỏ `Progress { transferring }` giả của #53.

**Tiến độ khi gửi/nhận**: `Progress { phase: transferring, done_bytes, total_bytes, .. }` ở cả hai máy, **cùng đơn vị
byte dữ liệu gốc** (trước nén, không tính `manifest.json`/`index.json`):

- `total_bytes` = `open.total_bytes` = tổng kích thước luồng trong manifest gói = `PackageReady.total_bytes`. Gói rỗng:
  0, GUI hiện không xác định.
- Giao thức 3: `put` mang thêm `raw_len` (byte gốc của khối, máy gửi biết khi đóng khối); `received.jsonl` ghi thêm
  `raw_len`. Khối đã có khi tiếp tục được cộng vào `done_bytes` ngay sau `accept` (máy nhận đọc từ nhật ký, máy gửi từ
  `has`). Khối gửi lại không cộng hai lần (đếm theo tên khối). Cộng bằng `checked_add`/bão hòa; `done_bytes` không vượt
  `total_bytes`.
- Phát tối đa 4 lần/giây.

### 3. Ghép đôi trước, `open` sau; máy đích báo chỗ trống về (phương án ii)

Thứ tự màn theo `KE-HOACH.md`:

| Máy nguồn | Máy đích |
|---|---|
| Chào mừng → Kết nối (`pair { role: source }`, so mã) | Chào mừng → Kết nối (`pair { role: target }`, so mã) |
| Quét (`scan`) → Chọn (chân màn: chỗ trống máy mới qua `target_info`) → `set_plan` → `start` | Đang nhận (tiến độ) |
| Đang gửi → `PackageSent` → màn "tiếp tục trên máy mới" | `PackageReady` → `get_manifest` → Chọn (ánh xạ, bỏ bớt) → `set_plan` → Kiểm tra trước → `start` → Đang áp → Hoàn tất |

Ổ rời: máy nguồn Quét → Chọn (không có chỗ trống máy mới) → `set_plan` → `export_to`; máy đích `import_from` →
`PackageReady` → như trên.

**Giao thức mạng `VERSION` 2 → 3** (làn T):

```
R→S hello{version:3, commit}   S→R nonce   R→S reveal        (như cũ)
        — hai máy hiện mã; người dùng mỗi máy bấm Khớp/Không khớp —
S→R agreed                      (mới: người dùng máy gửi đồng ý; trước đây `open` kiêm việc này)
R→S info{target}                (mới: chỉ sau khi CẢ máy nhận đồng ý VÀ đã nhận `agreed`)
        — hai bên ghim nhau ở đây: máy gửi khi nhận `info`, máy nhận khi gửi xong `info` —
        — chờ: người dùng máy nguồn quét, chọn —
S→R open{package_id, total_bytes}   R→S accept{have} | reject{msg}
S→R put{name, len, raw_len} … seal … R→S ack | nack …
S→R finish   R→S done | reject{msg}   (done chỉ sau khi kiểm gói, mục 2)
R→S info{target}                (được gửi lại bất cứ lúc nào trước `open`; không bắt buộc ở bản đầu)
```

- **Đồng ý hai chiều**: máy nhận chỉ gửi `info` khi người dùng máy nhận đã bấm Khớp **và** đã nhận `agreed`; máy gửi
  trong lúc chờ người dùng của nó chỉ chấp nhận `cancel` (như hôm nay), nên `info` không bao giờ tới sớm. Một bên không
  đồng ý → `cancel` như ADR 0009 mục 2.
- **Ghim tách khỏi gói**: ghim là danh tính máy kia (vân tay chứng chỉ), không kèm `package_id`. Gói đang nhận là trạng
  thái riêng của máy nhận. `info` thất lạc (máy nhận đã ghim, máy gửi chưa): máy gửi kết nối lại với `commit` (ghép
  mới); máy nhận chấp nhận ghép lại **từ đúng vân tay đã ghim** (hỏi mã lại), từ vân tay khác → từ chối như hôm nay.
- **Kết nối lại của máy đã ghim** (`hello { commit: None }`): máy nhận gửi lại `info`, rồi chờ `open`.
  `open` mang gói đang nhận dở → tiếp tục như hôm nay; mang gói mới mà gói cũ chưa xong → nhận gói mới, xóa thư mục
  gói cũ chưa xong; gói cũ đã xong → nhận gói mới (giữ thư mục gói cũ tới khi agent đích dọn).
- **Thời gian chờ theo mức xác thực**: trước khi cả hai đồng ý và ghim, giữ `handshake`/`confirm` như hôm nay (máy lạ
  không chiếm được máy nhận lâu; giới hạn số lần ghép hỏng của ADR 0004 giữ nguyên). Chỉ sau `info` mới chờ `open` tới
  `idle` (30 phút); hết giờ → đóng kết nối, máy đích phát `Warning` "Máy cũ không gửi gì; đang chờ nối lại", vẫn giữ
  ghim và chờ kết nối lại. Máy nhận phục vụ tuần tự: trong lúc chờ `open` của máy đã ghim, kết nối khác nằm chờ ở
  hàng đợi TCP; máy lạ vẫn bị cắt bởi `handshake` khi tới lượt.
- `info.target` là JSON do agent đích dựng từ `Reply::TargetInfo` (ADR 0009 mục 3); `tos-transport` chuyển nguyên
  (`Vec<u8>`/`serde_json::Value`), không phụ thuộc `tos-ipc`. Khung nhỏ (64 KB) vẫn áp cho `info`. Lỗi giải `info` ở agent
  nguồn chỉ nêu loại lỗi, không trích JSON (ADR 0008 mục 2).
- Agent nguồn giữ `info` mới nhất; `Call::TargetInfo` trên **máy nguồn đã ghép đôi** trả `Reply::TargetInfo` của máy
  đích (chưa ghép → `InvalidState`). GUI màn Chọn không phải đổi lệnh.
- Sai phiên bản (một bên 2, một bên 3) → dừng ở `hello` với lỗi rõ.
- **Lệch đã chấp nhận (2026-12-10, C-4 #69)**: `NetReceiver::serve` (#64) tự kiểm gói (`FileSink::verify`) rồi gửi
  `done` trước khi trả thư mục gói cho agent, nên máy đích phát `PackageReady` **sau** khi máy nguồn đã nhận `done`,
  không trước như mục 2 viết. Bảo đảm an toàn không đổi: gói vẫn được kiểm đủ trước `done`, và `PackageReady` chỉ phát
  cho gói đã kiểm. Giao diện (#65) không phụ thuộc thứ tự này: máy nguồn chờ `PackageSent`, máy đích chờ `PackageReady`.

**API công khai `tos-transport`** (bản phác, làn T chốt tên khi cài):

```rust
impl NetSender {
    /// Ghép đôi (hoặc nối lại máy đã ghim) và giữ kết nối; trả `info` của máy nhận.
    pub fn pair(&mut self, addr: SocketAddr, confirm: &mut dyn FnMut(&str) -> bool) -> io::Result<PairedLink>;
}
impl PairedLink {
    pub fn target_info(&self) -> &[u8];
    /// Gửi `open`; sink dùng cho `write_package`. Đứt sau đó: `NetSender::pair` lại (không hỏi mã) rồi `open` lại.
    pub fn open(self, package_id: &str, total_bytes: u64) -> io::Result<NetSink>;
}
impl NetReceiver {
    /// `info()` dựng JSON gửi cho máy gửi; `verify(dir)` kiểm gói (mục 2) trước khi trả `done`.
    pub fn serve(&mut self, root: &Path, confirm: &mut dyn FnMut(&str) -> bool,
                 info: &mut dyn FnMut() -> Vec<u8>, verify: &mut dyn FnMut(&Path) -> Result<(), String>)
                 -> io::Result<PathBuf>;
    pub fn on_progress(&mut self, f: impl FnMut(u64, u64) + Send + 'static); // (done_bytes, total_bytes)
}
// NetSink/NetSender: on_progress tương tự.
```

### 4. Khung pipe lớn cho manifest và plan

- Agent → GUI: giới hạn khung **256 MiB** (như `BIG` của giao thức mạng). Agent là bên tin cậy (dịch vụ admin); cầu
  Tauri đọc tới giới hạn này.
- GUI → agent: giới hạn khung **16 MiB** (đủ `set_plan` với khoảng 2 triệu id). Pipe chỉ cho user tương tác và admin
  (ADR 0003); một kết nối giữ tối đa một khung đang đọc, nên bộ nhớ agent bị chặn ở 16 MiB cho mỗi kết nối.
- `DEFAULT_MAX_FRAME` (64 KiB) giữ cho các chỗ dùng khác; agent và cầu Tauri dùng hai hằng mới. ADR 0003 ghi thêm
  một dòng trỏ tới mục này.
- Cầu Tauri chuyển khung lớn cho webview như hôm nay (một sự kiện/lời trả); không ghi manifest ra đĩa.

### 5. Bảo mật (ADR 0008)

- Manifest (cả `scan` lẫn `get_manifest`) mang nguyên payload cài đặt và giá trị registry, có thể có bí mật (khóa Wi-Fi).
  Chỉ đi qua pipe (đã có ACL, ADR 0003). GUI **không** lưu manifest ra `sessionStorage`/`localStorage`/file, không log,
  không đưa vào thông báo lỗi; chỉ giữ trong bộ nhớ của trang.
- Agent chỉ log `package_id`, số mục, số byte; không log manifest, plan hay `info`.
- Thông điệp mạng mới (`agreed`, `info`, `raw_len`): lỗi giải chỉ nêu loại lỗi (theo ADR 0008 mục 2, như `DecodeError`
  của `tos-ipc`); `unexpected()` của `proto.rs` không in nội dung `info`.
- Cảnh báo gói chưa mã hóa (ADR 0008 mục 5) giữ nguyên ở cả đường mạng (máy đích ghi gói) và ổ rời.

## Ảnh hưởng

- **tos-ipc**: `Event::PackageReady`, `Event::PackageSent`, `Call::GetManifest { package_id }`; doc `SetPlan`,
  `TargetInfo` ghi quy tắc theo vai. `PROTOCOL_VERSION` giữ 1 (GUI và agent build cùng nhau, như ADR 0009). Schema
  `ipc-frame.schema.json` tạo lại.
- **tos-model**: `Manifest::narrowed`; doc `Plan` bỏ chữ "máy đích". Không đổi `SCHEMA_VERSION`.
- **tos-transport**: giao thức 3 (mục 3), API phiên ghép đôi, tiến độ, kiểm gói trước `done`.
- **tos-win**: hai hằng khung pipe mới.
- **Agent (C)**: trạng thái theo vai, vai nguồn, `PackageReady`/`PackageSent`/tiến độ, `GetManifest`, `TargetInfo` của
  máy đích, khung pipe.
- **GUI (U)**: hai chế độ màn Chọn, màn Đang nhận/Đang gửi, điều hướng theo vai, cầu Tauri khung lớn.

### Tương thích

| Thay đổi | Bên cũ gặp bên mới | Cần chuyển đổi |
|---|---|---|
| `Event::PackageReady`, `PackageSent`, `Call::GetManifest` | GUI và agent build cùng nhau; không có bên cũ ngoài lúc phát triển | không |
| `SetPlan` trên máy nguồn | agent cũ trả lỗi (chưa có vai nguồn) | không |
| `Manifest::narrowed` | — (hàm) | không |
| Khung pipe lớn | GUI cũ (64 KiB) không đọc được manifest lớn: đúng như hôm nay | không |
| Giao thức mạng `VERSION = 3` | dừng ở `hello`, báo khác phiên bản | không; hai máy dùng cùng bản |
| `received.jsonl` thêm `raw_len` | dòng cũ không có `raw_len`: khối đó không cộng vào tiến độ lúc tiếp tục | không |
| Gói đã nhận bằng bản cũ | mở bằng `import_from` như cũ, phát `PackageReady` | không |

## Việc cài đặt

- **M**: `Event::PackageReady`, `Event::PackageSent`, `Call::GetManifest`, doc `SetPlan`/`TargetInfo`/`Plan`, tạo lại
  schema; `Manifest::narrowed`; một dòng trong ADR 0003 trỏ mục 4. Test:
  - khứ hồi serde và ba JSON mẫu của ADR giải mã được;
  - `narrowed`: giữ thứ tự; tự thêm thư mục cha (cùng gốc, không thêm anh em); bỏ ứng dụng `Skip`; đổi `strategy`;
    lọc `components`; giữ `users`, `created_unix`, `package_id`, `source`; lỗi khi `package_id` khác, id lạ, ứng dụng
    lạ, id trùng;
  - `narrowed` rồi `write_package` rồi đọc lại: chỉ dữ liệu của mục đã chọn nằm trong gói;
  - `Debug` của frame `get_manifest`/`package_ready` không lộ bí mật giả trong payload.
- **C**:
  - Trạng thái theo vai (bảng mục 1); `accepted` chỉ khóa `cancel_pair`.
  - Agent đích: kiểm gói (mục 2) rồi lưu gói, phát `PackageReady`, rồi `done`; `import_from` cùng đường, thay gói khi
    chưa `start`; `GetManifest`; tiến độ nhận; bỏ `Progress` giả.
  - Agent nguồn: `scan`; `set_plan` theo bảng; `start` = chụp VSS, `narrowed`, đóng gói, `PairedLink::open`, giữ bản
    chụp và manifest qua các lần nối lại; `export_to`; `PackageSent`; `TargetInfo` trả `info` của máy đích.
  - Planner: `PlanInvalid` khi đổi cách chuyển ngoài bảng; `Warning` khi `CopyWhole` thiếu thành phần.
  - Khung pipe (mục 4) ở agent. `tos-cli send`/`export` dùng `narrowed` theo `--users`.
  - Test: hai agent trên loopback (như `tests/net.rs` của #53): ghép đôi → quét → `target_info` ở máy nguồn trả chỗ
    trống máy đích → `set_plan` → `start` → máy đích nhận `Progress` tăng dần rồi đúng một `PackageReady` →
    `get_manifest` bằng manifest thu hẹp → máy nguồn nhận `PackageSent`; `set_plan` nguồn có `user_map` →
    `BadRequest`; `set_plan` nguồn sau `start` → `InvalidState`; `set_plan` đích gọi lại nhiều lần trước `start`;
    `import_from` phát `PackageReady`, `import_from` lần hai thay gói, `import_from` lỗi giữ gói cũ;
    `get_manifest` sai mã / chưa có gói → `InvalidState`; đứt giữa chừng rồi nối lại không quét/chụp lại và không gửi
    lại khối đã có; gói hỏng ở máy nhận → máy gửi không có `PackageSent`; planner: ma trận cách chuyển (bảng mục 1),
    `CopyWhole` thiếu thành phần → `Warning`; manifest và plan > 64 KiB qua pipe thật (test pipe của agent).
- **T**: giao thức 3 và API mục 3; tiến độ; `verify` trước `done`; `raw_len` trong `put` và `received.jsonl`. Test:
  `agreed`/`info` theo đúng thứ tự cả khi người dùng hai máy bấm lệch nhau; máy gửi không nhận `info` trước khi người
  dùng của nó đồng ý; ghim sau `info`, mất `info` thì ghép lại được từ đúng vân tay, vân tay khác bị từ chối; `open` tới
  sau 2 × `confirm` vẫn nhận (timeout nhỏ trong test), sau `idle` thì đóng; máy lạ im lặng bị cắt ở `handshake`; máy đã
  ghim nối lại nhận `info` rồi `open`; gói mới khi gói cũ dở → gói cũ bị xóa; `info` > 64 KB bị từ chối; khác phiên
  bản dừng ở `hello`; `verify` lỗi → `reject` thay `done`; tiến độ: dữ liệu nén mạnh, có khối đã có khi tiếp tục, khối
  gửi lại, gói rỗng; lỗi giải `info` không trích nội dung.
- **W**: hằng khung pipe 256 MiB (agent → GUI) và 16 MiB (GUI → agent) trong `tos-win/src/pipe.rs`. Test: khung đúng
  giới hạn qua, vượt 1 byte bị từ chối và đóng kết nối.
- **U**:
  - Màn Chọn chế độ nguồn (`buildPlan` không dựng `user_map`; quét lại xóa cache `scan.ts`, lấy mã gói mới) và chế độ
    đích (lấy manifest bằng `get_manifest`, chỉ ánh xạ/bỏ bớt, đổi cách chuyển theo bảng, `Skip`/`ManualOnly` tự bỏ chọn
    thành phần riêng của ứng dụng; ánh xạ cả user chỉ được nhắc qua gốc `Profile`).
  - Màn Đang nhận, Đang gửi + "tiếp tục trên máy mới"; điều hướng theo vai (bảng mục 3); cầu Tauri khung lớn.
  - Không lưu manifest ra storage (mục 5). Backend giả phát `package_ready`, `package_sent`.
  - Test Playwright: đường máy đích từ `package_ready` tới `set_plan`; đường máy nguồn từ Chọn tới `package_sent`
    (`set_plan` không có `user_map`); tải lại trang ở màn Đang áp dựng lại bằng `get_manifest`; manifest không xuất hiện
    trong `sessionStorage`/`localStorage`.
- **Q**: chạy luồng hai máy trên VM khi gom lượt máy thật (ghép đôi, chọn, gửi, áp) — không chặn ADR này.
- `docs/KE-HOACH.md` (lead): ghi luồng màn hình theo vai (bảng mục 3).

## Hệ quả

- Hai máy có hai màn Chọn khác nhau; người dùng chọn nội dung ở máy cũ, máy mới chỉ ánh xạ và bỏ bớt.
- Phiên ghép đôi giữ mở trong lúc quét và chọn (tới 30 phút không gửi gì); máy nhận giữ cổng trong thời gian đó.
- Đổi lựa chọn sau khi bắt đầu gửi = quét lại, gửi lại từ đầu.
- `PackageReady` thay tín hiệu ngầm (`Progress` với `done = total`); `done`/`PackageSent` có nghĩa "gói đủ và qua kiểm".
- Mất pipe giữa chừng vẫn dừng việc (như hôm nay); phục hồi sau mất pipe cần ADR khác.

## Phản biện

Phản biện Codex (chỉ đọc, 2026-12-10) nêu 15 điểm trên bản nháp đầu; cả 15 đã đưa vào ADR:

- `GetManifest` vẫn vượt khung pipe 64 KiB, `Plan.selected` lớn cũng vậy → mục 4, việc làn W.
- Dời `open` mà không có tín hiệu "máy gửi đã đồng ý", và `info` có thể tới khi máy gửi còn đang so mã → `agreed`, thứ tự
  đồng ý hai chiều (mục 3).
- "Đã ghim nhau trước `open`" trái mã: hôm nay ghim sau `accept`/blob đầu, ghim máy nhận gắn `package_id` → ghim ở
  `info`, tách khỏi gói, cách ghép lại khi mất `info` (mục 3).
- Dùng `accepted` sẽ khóa `set_plan` máy đích ngay khi mở gói → bảng trạng thái theo vai (mục 1).
- `done` chưa có nghĩa "đã kiểm đủ gói" → mức kiểm (1)(2) trước `done`, `reject` thay `done` (mục 2).
- Thiếu ràng buộc ADR 0008 trên đường dữ liệu mới → mục 5.
- Race và phục hồi của `PackageReady`/`GetManifest` → thứ tự lưu rồi phát, `GetManifest { package_id }`, thay gói, không
  hứa phục hồi khi mất pipe (mục 2).
- Mã gói cố định chưa đủ cho tiếp tục → giữ bản chụp + manifest thu hẹp qua các lần nối lại, gói mới thay gói dở (mục 1, 3).
- `CopyWhole` chưa có điều kiện đủ dữ liệu → `Warning` khi thiếu thành phần, không suy từ `install_dir` (mục 1).
- `Skip`/`ManualOnly` không ngăn chép dữ liệu → "dữ liệu theo `selected`", GUI tự bỏ chọn thành phần riêng, bảng cách
  chuyển cho phép `CopyWhole` → `Reinstall` (mục 1).
- Quy tắc giữ `users` thiếu tham chiếu SID khác (`RegHive::User`, SDDL, `SettingStream.source`) và bỏ sót `created_unix`
  → giữ nguyên `users` và `created_unix` (mục 1).
- Bỏ thư mục cha làm mất ACL/thuộc tính → `narrowed` tự thêm thư mục cha (mục 1).
- Kéo timeout lên `idle` trước khi xác thực → `idle` chỉ sau `info`, máy lạ vẫn theo `handshake` (mục 3).
- Đơn vị tiến độ và `total_bytes` không khớp → byte gốc, `raw_len`, cách đếm khối đã có/gửi lại (mục 2).
- Thiếu việc GUI nguồn, API công khai transport, làn W, Q, `KE-HOACH` → mục Việc cài đặt, bản phác API (mục 3).

## Phương án đã loại

- **B (máy đích chọn)**: xem bảng; vẫn làm được sau bằng cách thêm vòng hỏi trước `open` mà không đổi mục 1–2.
- **C (`plan.json` trong gói)**: máy nguồn không biết tài khoản máy đích; ánh xạ vẫn phải làm ở máy đích.
- **Giữ `Progress { transferring }` làm tín hiệu gói tới**: không mang mã gói, lẫn với tiến độ thật, GUI phải đoán.
- **Manifest trong sự kiện**: sự kiện lớn hàng chục MB; GUI tải lại vẫn cần lệnh lấy lại.
- **Thứ tự Quét → Chọn → Ghép đôi (giữ giao thức 2)**: đơn giản hơn cho làn T, nhưng trái thứ tự màn đã chốt và không có
  chỗ trống máy mới khi chọn; thiếu chỗ chỉ biết khi bấm gửi.
- **Truyền manifest qua file tạm thay vì khung pipe lớn**: tránh khung lớn, nhưng thêm file chứa bí mật trên đĩa cần
  ACL/dọn như staging (ADR 0010); khung lớn đơn giản hơn và không để lại dữ liệu.
- **Manifest rút gọn cho GUI (bỏ payload, giá trị registry)**: giảm cỡ và bí mật đi qua pipe, nhưng đổi nghĩa
  `Reply::Manifest` của `scan` và GUI cần kiểu riêng; để ADR sau nếu khung lớn không đủ.
