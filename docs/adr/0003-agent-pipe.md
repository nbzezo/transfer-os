# ADR 0003: GUI quyền user ↔ agent admin qua named pipe

- Trạng thái: đề xuất; spike P0-5 đã chạy thật qua UAC (`spikes/p0-5-agent-pipe/`)
- Ngày: 2026-12-08
- Liên quan: `docs/KE-HOACH.md` Phụ lục A.10; giao thức thật sẽ nằm trong `crates/tos-ipc`

## Bối cảnh

Theo A.10, GUI (`tos.exe`) chạy quyền user thường để làm các việc trong phiên user (ổ mạng,
máy in mạng, Credential Manager, DPAPI, kéo-thả). Việc cần admin (VSS, HKLM, service, cài app,
tường lửa) do `tos-agent.exe` chạy quyền admin làm. Cần một kênh nối hai tiến trình mà
**chỉ đúng GUI đã khởi động agent** nói chuyện được với agent: agent có quyền admin, nên ai
nói được với nó là có quyền admin.

## Quyết định

### Khởi động

1. GUI tạo tên pipe ngẫu nhiên, lấy SID user của chính nó và PID của chính nó.
2. GUI gọi `ShellExecuteExW` verb `runas`, cờ `SEE_MASK_NOCLOSEPROCESS` →
   `tos-agent.exe --pipe <tên> --user-sid <SID> --client-pid <PID>`.
   Người dùng bấm "Không" ở UAC → `ShellExecuteExW` trả `ERROR_CANCELLED` (1223) →
   GUI báo bằng tiếng Việt, không coi là lỗi chương trình.
3. Mức quyền nằm trong **manifest nhúng** (`requireAdministrator` cho agent, `asInvoker`
   cho GUI), do `link.exe` sinh qua `/MANIFEST:EMBED /MANIFESTUAC:...` trong `build.rs`:
   không cần `rc.exe` hay crate thêm. Agent còn tự kiểm `TokenElevation` và thoát nếu
   không được nâng quyền.

### Tên pipe

`\\.\pipe\tos-<32 ký tự hex>` từ 128 bit `BCryptGenRandom`. Không đoán được nên tiến
trình khác không tạo sẵn để chặn đường. Agent kiểm tên theo đúng dạng `tos-<hex>` trước khi dùng.

### Bảo mật của pipe (SDDL)

```
D:P(A;;0x12008b;;;<SID user>)(A;;GA;;;SY)S:(ML;;NW;;;ME)
```

- `D:P`: DACL được bảo vệ, không kế thừa ACE nào từ nơi khác.
- User đã khởi động: `0x12008b` = `FILE_GENERIC_READ | FILE_WRITE_DATA`. Cố ý **bỏ
  `FILE_APPEND_DATA`**: với pipe, quyền này là `FILE_CREATE_PIPE_INSTANCE`, cho phép tạo
  thêm instance cùng tên để giả làm server. Client cũng mở pipe đúng bằng quyền này
  (`GENERIC_WRITE` sẽ đòi luôn `FILE_APPEND_DATA` và bị từ chối).
- SYSTEM: toàn quyền.
- Nhãn toàn vẹn **Medium** (`ML;;NW;;;ME`): đặt tường minh để GUI (Medium) chắc chắn mở
  được pipe do tiến trình High tạo.
- SID user lấy từ tham số dòng lệnh nên được kiểm chặt (`S-1-` + chữ số và `-`) trước khi
  ghép vào SDDL, tránh chèn ACE kiểu `)(A;;GA;;;WD`.
- Truyền SID qua dòng lệnh, không dùng SID của chính agent: khi user thường được admin khác
  nhập mật khẩu ở UAC ("over-the-shoulder"), agent chạy dưới tài khoản admin kia, nhưng pipe
  vẫn phải mở cho user đang dùng GUI.

Cờ khi tạo pipe: `FILE_FLAG_FIRST_PIPE_INSTANCE` (tên đã có người tạo → thất bại, không
dùng chung), `PIPE_REJECT_REMOTE_CLIENTS` (không nhận client qua mạng SMB), tối đa
**1 instance**, chế độ byte.

### Kiểm tra hai chiều

- **Agent kiểm client** sau mỗi lần có kết nối: `GetNamedPipeClientProcessId` phải đúng
  `--client-pid`, và SID trong token của tiến trình đó (`OpenProcessToken` + `TokenUser`)
  phải đúng `--user-sid`. Sai → `DisconnectNamedPipe`, chờ kết nối tiếp, không trả lời gì.
  So PID là chắc chắn vì agent mở handle tới tiến trình GUI ngay khi khởi động: còn giữ
  handle thì PID không bị cấp lại cho tiến trình khác.
- **GUI kiểm server**: `GetNamedPipeServerProcessId` phải đúng PID agent lấy từ
  `hProcess` của `ShellExecuteExW` (chống pipe giả cùng tên). Client mở pipe với
  `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` để server không mạo danh được client ở
  mức thực thi.

### Vòng đời

- Agent thoát khi client ngắt kết nối (đọc được EOF).
- Agent có luồng chờ handle GUI: GUI chết (kể cả trước khi kịp nối) → agent thoát, không để
  sót tiến trình admin chạy nền.
- GUI chờ pipe tối đa 30 s, báo lỗi ngay nếu tiến trình agent đã thoát.

### Khung tin nhắn

JSON mỗi dòng một tin (`\n`), mỗi yêu cầu một trả lời, mã lỗi theo JSON-RPC:
`{"id":1,"method":"ping"}` → `{"id":1,"result":{"pong":true,"elevated":true}}`;
JSON hỏng → `-32700` (id `null`), thiếu `method` → `-32600`, lệnh lạ → `-32601`. Dòng dài
quá 64 KiB → trả lỗi rồi đóng kết nối. Spike chỉ chứng minh đường truyền và bảo mật; danh
sách lệnh và kiểu tin nhắn thật thuộc `tos-ipc` (P0-3). Giới hạn khung giữa agent và GUI đổi
theo chiều ở ADR 0011 mục 4 (agent → GUI 256 MiB, GUI → agent 16 MiB).

## Vì sao không dùng TCP localhost

- Cổng TCP trên `127.0.0.1` thì **mọi tiến trình của mọi user** trên máy đều nối được, hệ
  điều hành không có ACL cho cổng. Phải tự làm xác thực (token bí mật truyền qua dòng lệnh,
  mà dòng lệnh thì user khác đọc được qua danh sách tiến trình).
- Không có API chắc chắn để biết tiến trình nào ở đầu bên kia (tra bảng TCP có độ trễ, dễ
  sai). Named pipe có sẵn `GetNamedPipeClientProcessId`/`ServerProcessId` và ACL kernel.
- Mở cổng nghe dễ làm tường lửa hỏi và EDR để ý; pipe với `PIPE_REJECT_REMOTE_CLIENTS` hoàn
  toàn cục bộ.

## Hệ quả

- Chỉ đúng một client cho mỗi agent: GUI và `tos-cli` mỗi cái tự khởi động agent riêng.
  Muốn GUI mở lại kết nối sau khi đứt thì phải khởi động agent mới (một lần UAC nữa).
- Tiến trình độc hại chạy cùng user, cùng mức Medium vẫn có thể chèn mã vào chính GUI; điều
  này nằm ngoài phạm vi (Microsoft không coi UAC là ranh giới bảo mật giữa các tiến trình
  cùng user). Pipe chặn được: user khác, client qua mạng, tiến trình khác của cùng user
  không phải GUI, và pipe giả.
- Khi chuyển sang mã thật: phần Win32 vào `tos-win` (luật `unsafe` chỉ ở đó), khung tin
  nhắn vào `tos-ipc`.

## Chế độ test `--no-elevate`

`front --no-elevate` khởi động agent bằng `CreateProcess` với biến môi trường
`__COMPAT_LAYER=RunAsInvoker` (Windows bỏ qua `requireAdministrator` cho riêng tiến trình
đó) và tham số `--no-elevate` (agent không đòi `TokenElevation`). Mọi phần khác (pipe, SDDL,
kiểm tra client/server, JSON) chạy y như thật. Không mở thêm quyền: agent chạy như vậy chỉ có
quyền của user.

Test tự động (`cargo test` trong `spikes/p0-5-agent-pipe/`):

| Test | Chứng minh |
|---|---|
| `front_launches_agent_and_pings` | front khởi động agent, ping khứ hồi, agent tự thoát mã 0 khi ngắt |
| `other_process_is_rejected` | tiến trình khác cùng user bị ngắt khi agent đang chờ, và không mở được pipe khi client đúng đang nối; client đúng vẫn chạy |
| `malformed_json_gets_error_not_crash` | JSON hỏng, không phải UTF-8, lệnh lạ → trả lỗi, kết nối vẫn dùng tiếp |
| `pipe_acl_allows_only_user_and_system` | SDDL thực tế đọc lại từ handle đúng như trên |
| `pipe_name_squatting_is_refused` | agent thứ hai không dùng chung tên pipe đã có |
| `agent_manifest_requires_admin` | chạy `agent.exe` không nâng quyền → `ERROR_ELEVATION_REQUIRED` (740), tức manifest đã nhúng |

### Chạy nâng quyền thật (người bấm UAC)

```powershell
cargo build --manifest-path spikes\p0-5-agent-pipe\Cargo.toml; .\spikes\p0-5-agent-pipe\target\debug\front.exe; "exit=$LASTEXITCODE"
```

**Đã kiểm 2026-12-08 (Win11 Pro 26300):** front chạy từ PowerShell 7 **không phải admin**
(`IsInRole(Administrator) = False`), UAC hiện, bấm "Có" →
`{"id":1,"result":{"elevated":true,"pong":true}}`, `exit=0`. Vậy front mức Medium mở được
pipe do agent mức High tạo (nhãn `ME` + ACE cho SID user đúng như thiết kế), agent nhận
đúng client theo PID + SID, và tự thoát sạch khi ngắt. Đường chính của mô hình 2 tiến trình
coi như đã chứng minh.

Chưa kiểm:
- Bấm "Không" ở UAC → mong đợi thông báo tiếng Việt, `exit=2` (mã đã có, chưa chạy thử).
- Tiến trình của user khác bị từ chối theo SID (cần tài khoản thứ hai).
- UAC over-the-shoulder: user thường nhập mật khẩu admin khác (làm trên testlab).

## Từ review PR #3 (phải sửa khi chuyển vào `tos-agent`/`tos-ipc`)

Spike đủ cho mục tiêu P0-5. Trước khi đưa vào sản phẩm:

- **Không tin tham số dòng lệnh**: agent lấy SID của user từ token của tiến trình gọi (client pipe), không từ `--user-sid`; dùng `EqualSid`, chỉ nhận SID user (`S-1-5-21-…`), không nhận SID nhóm. Kiểm PID client bằng cả thời điểm tạo tiến trình (chống tái dùng PID) và kiểm lỗi `GetProcessId`.
- **Chống thay exe**: cài `tos-agent.exe` dưới Program Files (user thường không ghi được); front kiểm đường dẫn ảnh của agent trước khi `runas`, agent kiểm đường dẫn ảnh của client; gọi `SetDefaultDllDirectories` sớm để chống DLL hijack.
- **Over-the-shoulder UAC** (user thường, admin khác nhập mật khẩu): `OpenProcess` tới tiến trình của user khác có thể cần thêm quyền; chưa thử, phải thử trên testlab.
- **DoS**: xử lý `ERROR_NO_DATA`/client ngắt sớm không làm chết vòng nghe; thêm nhãn toàn vẹn `(ML;;NWNR;;;ME)` vào SDDL.
- **Test còn thiếu**: chiếm tên pipe trước (squatting), kiểm PID server, từ chối client lạ, user bấm "No" ở UAC.
- `--no-elevate` và `--connect` chỉ cho test: đặt sau `#[cfg(test)]`/feature, không có trong bản phát hành.
- Watcher gọi `exit(0)` khi front chết sẽ cắt ngang thao tác đang ghi: đổi sang hủy có trật tự (journal đóng xong mới thoát).
