# ADR 0018 — Ghi trên máy nguồn: ngoại lệ và mở trễ theo vai

Trạng thái: đã duyệt · 2026-12-10 · lead chính · Lead-P6 (giao bởi lead chính; hai quyết định mục 1, 2 do người dùng chốt
2026-12-10) · đụng luật `AGENTS.md` nên lead chính duyệt · mã: `crates/tos-agent`, `crates/tos-win`, `apps/gui/src-tauri`,
`apps/gui/src`

## Bối cảnh

`AGENTS.md` cấm "ghi lên máy nguồn. Máy nguồn chỉ được đọc." Thực tế phần mềm vẫn ghi một số chỗ trên máy cũ, có chỗ
cần thiết (bản chụp VSS, ADR 0002), có chỗ do mở sớm trước khi biết vai. Hai câu hỏi đã đưa người dùng (thư mục dữ liệu
WebView2 của GUI, thư mục `staging` của tos-agent từ #67) được chốt ngày 2026-12-10. ADR này ghi hai quyết định đó và
kết quả rà soát mọi chỗ agent, CLI, GUI và tos-win tạo/ghi trên máy nguồn (main 787c40a, chỉ đọc mã, bỏ mã test).

"Máy nguồn" là máy đang ở vai gửi (`scan`, `export_to`, gửi qua mạng, `tos-cli scan/export/send`) **và** mọi bước chạy
trước khi biết vai (mở GUI, `hello`, khởi động agent), vì lúc đó máy có thể là máy cũ.

## Quyết định

### 1. WebView2: thư mục dữ liệu tạm riêng mỗi lần chạy (ngoại lệ hẹp duy nhất của GUI)

- GUI đặt thư mục dữ liệu WebView2 bằng `WebviewWindowBuilder::data_directory` (Tauri 2), không dùng thư mục mặc định
  `%LOCALAPPDATA%\com.transferos.gui\EBWebView`. Cửa sổ `main` **không** để `tauri.conf.json` tự tạo (`"create": false`):
  tạo thư mục trước, rồi dựng `main` bằng builder trong `setup`. Không webview nào được dựng trước khi có thư mục.
- Thư mục nằm trong `%TEMP%` của tài khoản đang chạy GUI, tên `tos-wv-<32 hex ngẫu nhiên>`, tạo mới bằng
  `CreateDirectoryW` (thất bại nếu tên đã có; không mở lại thư mục có sẵn), DACL đặt lúc tạo: tài khoản đang chạy +
  SYSTEM, không kế thừa từ cha, ACE kế thừa xuống file con. WebView2 chạy tiến trình sandbox (LowIL/AppContainer) và
  Microsoft cảnh báo siết ACL thư mục dữ liệu có thể gây màn trắng hoặc lỗi khởi tạo: nếu kiểm trên Win11 cho thấy cần,
  thêm đúng các ACE/nhãn integrity mà tài liệu WebView2 yêu cầu, không mở rộng hơn; tuyệt đối không cấp quyền ghi cho
  `Users`, `Everyone`, `Authenticated Users`. Làn U kiểm trên máy thật và ghi kết
  quả (ACL cuối cùng và nguồn tài liệu) trong PR.
- Mỗi lần chạy giữ một file khóa `tos-wv-<hex>\.lock` mở độc quyền (không chia sẻ) suốt thời gian chạy, để lần chạy khác
  biết thư mục còn chủ.
- Khi thoát: trong `RunEvent::ExitRequested` chặn thoát (`prevent_exit`), đăng ký `BrowserProcessExited`
  (`ICoreWebView2Environment5`) rồi đóng webview, **tiếp tục bơm sự kiện** tới khi tiến trình trình duyệt thoát hẳn (lúc
  đó WebView2 nhả thư mục), rồi xóa thư mục và thoát. Hạn chờ 10 giây; quá hạn thì thoát, để thư mục cho lần dọn sau.
- Dọn lúc khởi động: chỉ thư mục `tos-wv-*` trực tiếp trong `%TEMP%` của tài khoản đang chạy, **chủ sở hữu là SID của
  tài khoản đó**, và mở độc quyền được `.lock` (không phiên nào đang dùng). Xóa bằng duyệt tương đối theo handle, không
  theo reparse point (dùng `tos-win::nofollow`), không xóa lại theo chuỗi đường dẫn sau khi kiểm.
- Áp cho cả bản cài và bản chạy thẳng từ USB (P6-6).
- Đây là **ngoại lệ hẹp duy nhất** của GUI với luật máy nguồn: cache tạm của trình duyệt nhúng, không phải dữ liệu người
  dùng, tự xóa.
- Kèm theo: GUI không giữ trạng thái trong `sessionStorage` (vai, đường đi, thư mục ổ, mã gói đang lưu ở
  `screens/chao-mung/role.ts`, `dang-chuyen/index.tsx`, `dang-nhan/package.ts`, `hoan-tat/index.tsx`): chuyển sang trạng
  thái trong bộ nhớ JS, để thư mục WebView2 không chứa dữ liệu của lần chuyển. Không dùng `localStorage`, IndexedDB.

### 2. Staging: tos-agent mở trễ theo vai

- tos-agent **không** mở `staging` lúc khởi động (hôm nay `main.rs` gọi `Staging::open` trước khi biết vai: tạo
  `staging\`, đặt lại owner/DACL, xóa run cũ nếu `%ProgramData%\TransferOS` đã có).
- `Agent::role` hôm nay chỉ được gán trong `pair`; `ImportFrom` không gán vai; `SetPlan`/`Start` phân nhánh theo
  `source_active()`. Nên không lấy "vai" làm điểm mở. Điểm mở là **lần dùng đầu tiên trong nhánh áp của máy đích**:
  ngay trước lần `stage_user_item` đầu tiên của một lần áp (mục user có luồng, ADR 0010 mục 6). Lúc đó journal đã mở,
  nên gốc `%ProgramData%\TransferOS` đã được tạo an toàn (bước tạo journal); `Staging::open` không phải tự tạo gốc và
  không thất bại vì máy đích sạch. Lần áp không có mục user có luồng thì không mở staging.
- Mở một lần cho mỗi tiến trình agent, giữ tới khi agent thoát. Không mở được thì như hôm nay: mục đó thành việc làm tay.
- **Dọn run cũ** (`cleanup_stale`) chỉ khi đang giữ quyền áp độc quyền của máy: chỉ agent đang giữ journal mở cho lần áp
  này mới được dọn. Làn C kiểm journal hiện có giữ khóa độc quyền toàn máy hay không (file `journal.jsonl` mở không
  chia sẻ, hoặc mutex `Global\`); chưa có thì thêm khóa (bắt buộc, kèm test agent thứ hai), để agent thứ hai (GUI đích thứ hai) không xóa run của agent
  đang áp.
- `Rollback` không cần staging (hoàn tác hiện tại không dùng). `Hello`, `Scan`, `ExportTo`, `Pair`, `TargetInfo`,
  `Preflight`, `ImportFrom`, `SetPlan` không mở staging.

### 3. Bảng rà soát

| # | Chỗ ghi | Ai, lúc nào | Trên máy nguồn hôm nay | Quyết định |
|---|---|---|---|---|
| 1 | `%ProgramData%\TransferOS\staging\` (tạo, DACL, xóa run cũ) | agent, khởi động | Có, nếu `TransferOS\` đã có (máy từng làm đích); máy sạch thì không (`open_root` không tạo gốc) | **Mở trễ theo vai** (mục 2) |
| 2 | `%LOCALAPPDATA%\com.transferos.gui\EBWebView` (+ Session Storage) | GUI/WebView2, khởi động | Có | **Ngoại lệ hẹp** (mục 1) |
| 3 | Bản chụp VSS (vùng shadow trong System Volume Information) | agent: `Scan` (giữ tới khi gửi/xuất xong); CLI: `export`, `send` (`tos-cli scan` không chụp) | Có | **Ngoại lệ** (ADR 0002): cần để đọc file đang mở. Không bền (`VSS_CTX_BACKUP`), xóa khi xong; đường WMI có journal ShadowID đang tắt. Làn C xét chụp lúc `start`/`export_to` thay vì lúc `scan` để giữ bản chụp ngắn hơn (việc sau, không chặn). |
| 4 | `%TEMP%\tos-hive-<pid>-<n>\NTUSER.DAT` (+ `.LOG1/.LOG2`): bản chép hive của user không đăng nhập để nạp bằng `RegLoadAppKeyW`, hoặc `RegLoadKeyW` dưới `HKEY_USERS\TransferOS-copy-…` khi hàm đó từ chối (mục 4); cả bản chép `UsrClass.dat` (+ `.LOG1/.LOG2`) của user không đăng nhập (P5-1b, đăng ký lớp của app) | tos-win (`list_profiles`, collector cài đặt, `user_class_sources_from_snapshot`) qua agent, CLI: scan/export/send; **và trước khi biết vai**: `TargetInfo`, `Preflight` gọi `detect_target → list_profiles → UserHive::open` (GUI có thể gọi trước ghép đôi); kèm dọn bản chép sót | Có | **Ngoại lệ tạm**, kèm điều kiện (mục 4); về lâu dài **bỏ** bằng cách đọc hive offline thẳng từ bản chụp (làn W) |
| 5 | Gói xuất ra thư mục (`chunks\`, `received.jsonl`, `*.tmp`, `tos-export.log`) | CLI, agent: export | Không, khi là ổ rời. Ổ hệ thống và ổ đang chụp bị chặn; **ổ trong khác** (ví dụ `D:`) CLI chỉ cảnh báo, agent không cảnh báo | **Giữ**, siết ổ trong (mục 5) |
| 6 | Gói xuất vào thư mục OneDrive/Google Drive (P6-3, chưa nối ở máy nguồn) | agent, CLI: export qua đám mây | Chưa | **Ngoại lệ có điều kiện** (mục 6) |
| 7 | MRU của hộp chọn thư mục (HKCU `ComDlg32`) | Windows, khi GUI mở hộp chọn | Có | **Ngoại lệ của hệ điều hành**: không tránh được khi dùng hộp chọn chuẩn; không chứa dữ liệu chuyển |
| 8 | `%TEMP%\TransferOS-export` (`winget export`) | tos-apps, chưa nối vào agent/CLI | Chưa | **Bỏ** khi nối: ghi lên ổ đích của gói hoặc đọc qua stdout/ống, không ghi `%TEMP%` máy nguồn |
| 9 | `incoming\`, luật tường lửa, quảng bá mDNS, `journal\`, `package.txt`, `reports\`, `logs\tos.log`, `state.json` (ADR 0016) | agent, CLI | Không: chỉ vai đích | Giữ |
| 10 | Gửi qua mạng: ghim, mã ghép đôi | transport | Không: chỉ trong bộ nhớ | Giữ |
| 11 | Privilege trên token, `AwakeGuard`, named pipe, UAC | agent, CLI, GUI | Không ghi đĩa | — |

Log: agent ghi nhật ký **mở trễ theo vai** (mục 8): máy nguồn chỉ trong RAM. GUI chỉ `eprintln`; tos-cli vai gửi chỉ in
màn hình. Không có file log trên máy nguồn. Thêm log file cho vai gửi phải đặt trên ổ đích của gói hoặc qua ADR khác.

### 4. Điều kiện cho bản chép hive (ngoại lệ tạm, mục 3 dòng 4)

Hôm nay `TempDir::new` (`tos-win/src/lib.rs`) tạo `%TEMP%\tos-hive-<pid>-<n>` tên đoán được, quyền kế thừa từ `%TEMP%`,
trong khi file chứa bí mật của user khác (hive HKCU). Cho tới khi có trình đọc hive offline:

- Tên `tos-hive-<pid>-<32 hex ngẫu nhiên>`: giữ PID để cơ chế dọn hiện có (`remove_stale_copies` đọc PID trong tên)
  vẫn nhận ra; phần ngẫu nhiên thay số đếm để tên không đoán trước được. Tạo mới (thất bại nếu đã có), không theo
  reparse point.
- DACL đặt lúc tạo thư mục: Administrators + SYSTEM, không kế thừa từ cha, ACE **kế thừa xuống file và thư mục con**
  (OI|CI), để `NTUSER.DAT`, `.LOG1`, `.LOG2` do `copy_raw` (`File::create_new`) tạo ra nhận đúng DACL đó, không nhận DACL
  mặc định của token. Agent và CLI vai nguồn chạy elevated nên đọc và nạp không bị ảnh hưởng; đây là ACL
  của file, không đổi ACL khóa bên trong hive.
- **Nạp bản chép** (sửa 2027-01-01, R-P5-17): `RegLoadAppKeyW` trước (hive riêng của tiến trình, nhân tự gỡ). Hàm này
  từ chối (lỗi 1009) hive có khóa không cấp quyền cho người gọi. `NTUSER.DAT` của tài khoản đã đăng nhập tương tác có
  một khóa như vậy, `Software\Microsoft\SystemCertificates\Root\ProtectedRoots` (1 trong 602 khóa đo trên T14s; nhiều bộ mô
  tả bảo mật khác nhau thì không bị từ chối). Riêng lỗi đó thì nạp **bản chép** bằng `RegLoadKeyW` vào `HKEY_USERS\TransferOS-copy-<pid>-<lúc tiến trình khởi động>-<32 hex
  ngẫu nhiên>`. Đây vẫn là ngoại lệ hẹp, không đụng hive thật:
  - chỉ bản chép trong `%TEMP%`, không bao giờ nạp file gốc; mở chỉ đọc; khóa con mở từng cấp không theo liên kết
    registry (dưới `HKEY_USERS`, liên kết trong hồ sơ một user trỏ được sang hive của user khác);
  - `SeBackupPrivilege` và `SeRestorePrivilege` chỉ bật trên token của **luồng**, trong đúng lời gọi nạp hay gỡ; token
    tiến trình của máy nguồn không có `SeRestore`;
  - gỡ trước khi xóa bản chép. Tiến trình chết giữa chừng: lần chạy sau gỡ các tên đúng mẫu mà PID không còn sống hoặc
    nay là tiến trình khác (không xác định được thì giữ), rồi mới xóa thư mục sót; khởi động lại máy cũng hết. Tên không
    phải SID nên không ảnh hưởng lần đăng nhập của user nào.
- Xóa khi xong (Drop, như hôm nay). Dọn bản sót lúc chạy sau: PID trong tên không còn sống **hoặc** tiến trình mang PID đó
  khởi động sau thời điểm tạo thư mục (PID bị dùng lại); chủ sở hữu thư mục phải là Administrators/tài khoản đang chạy;
  xóa theo handle, không theo reparse point.
- Không log đường dẫn hay nội dung hive.
- Bản chép `UsrClass.dat` (+ `.LOG1`, `.LOG2`) của user không đăng nhập (P5-1b, chép từ bản chụp để đọc đăng ký lớp của
  app) theo đúng các điều kiện trên: cùng `HiveCopy`, cùng DACL, cùng cách xóa và dọn bản sót.

### 5. Ổ xuất gói: ổ trong khác

- Agent làm như CLI: ổ xuất là ổ cố định trong máy (không phải ổ hệ thống, không phải ổ đang chụp) → `Event::Warning`
  "Ổ <X> là ổ trong của máy cũ; gói sẽ nằm lại trên máy này. Nên dùng ổ cứng rời."
- Không chặn hẳn: ổ cứng USB thường báo là ổ cố định (`DRIVE_FIXED`), chặn theo loại ổ sẽ chặn nhầm. Chặn theo bus
  (USB/Thunderbolt so với SATA/NVMe trong) cần tos-win dò `BusType`; để việc sau (làn W) nếu thử thực tế cần.

### 6. Xuất gói vào thư mục đồng bộ đám mây (P6-3, phía máy nguồn)

Thư mục OneDrive/Google Drive nằm trên ổ của máy nguồn, nên xuất gói vào đó là ghi lên máy nguồn. Ngoại lệ có điều kiện,
áp khi làn C/U nối P6-3 ở máy nguồn:

- Chỉ vào thư mục đồng bộ người dùng chọn. Đường dẫn ghi **thực tế** phải giải được (canonicalize thành công) và nằm
  trong một gốc đồng bộ; nhánh dự phòng so chuỗi của `sync_root_of_resolved` (khi không giải được) **không** đủ cho việc
  ghi: không giải được thì từ chối. Kiểm ổ của `export_drive_ok` không áp cho đường này (thư mục đồng bộ thường nằm trên
  ổ hệ thống).
- Gói nằm trong thư mục con riêng `TransferOS\<mã gói>`. Thư mục `TransferOS\` đó, cùng gói cũ trong đó, bị loại khỏi
  phần quét **trước khi quét và chụp VSS**, để gói không tự chép chính nó.
- Mã hóa theo ADR 0015 mục 1: mặc định bật cho thư mục đồng bộ, người dùng tắt rõ ràng được, kèm cảnh báo ADR 0008. ADR
  này không đổi chính sách đó. (Riêng gói gửi trước dùng làm gói nền qua mạng phải mã hóa theo ADR 0016 mục 6.)
- Báo trước dung lượng sẽ chiếm trên ổ máy cũ. Máy nguồn không có cách biết máy đích đã nhận đủ (P6-3 chỉ chờ ở máy
  đích): khi xuất xong, GUI nhắc người dùng xóa thư mục gói sau khi máy mới đã nhận; máy nguồn không tự xóa.

### 7. `AGENTS.md`

Dòng cấm "Ghi lên máy nguồn. Máy nguồn chỉ được đọc." thêm: "Ngoại lệ và việc mở trễ theo vai: ADR 0018." Ngoại lệ mới
phải qua ADR sửa đổi ADR 0018.

### 8. Nhật ký agent mở trễ theo vai (CP-6, 2026-12-12)

Bổ sung ADR 0008 (không mật khẩu, không đường dẫn người dùng, không dữ liệu mục trong nhật ký). Trước CP-6 agent không
dựng subscriber nào, nên mọi dòng `tracing` của agent (kể cả thời gian Argon2) mất. tos-agent **không phải service**:
GUI mở nó qua UAC mỗi lần chạy, trước khi biết vai, nên không được mở file nhật ký lúc khởi động (như staging, mục 2).

- **Vùng đệm RAM trước.** Subscriber dựng ở đầu `win::run` (sau `take_env_var_at_startup`, `harden_dll_search` và đọc
  tham số), ghi vào vùng đệm RAM 256 KiB (đầy thì bỏ dòng cũ nhất). Mã: `tos_core::agent_log::AgentLog`.
- **File mở ở lần đầu agent làm việc của máy đích**, sau khi lệnh đã qua kiểm vai và trạng thái, trước lần ghi đĩa
  đầu của lệnh đó: `Pair { role: Target }` (trước khi `NetPairing::start` tạo `incoming`), `Unlock` (đã tìm thấy gói
  nhận qua mạng), `ImportFrom` (mở được gói, máy chưa ở vai nguồn), `Start` máy đích (đã có gói), `Rollback` (có
  journal của gói). Lệnh bị từ chối trước đó không mở file. Mở xong thì xả vùng đệm vào file theo thứ tự.
- **Vai nguồn khóa vĩnh viễn trong tiến trình.** `Scan`, `ExportTo` (sau kiểm mật khẩu, trước gói nền), `Pair { role:
  Source }` (sau kiểm của chúng): file đang mở thì ghi một dòng cố định "agent chuyển sang vai máy nguồn, ngừng ghi nhật
  ký" rồi đóng; chưa mở thì không mở chỉ để ghi dòng này. Dòng này qua cùng đường kiểm cỡ như mọi dòng. Luồng khác đang
  mở file thì chờ mở xong rồi mới đóng, nên sau khi chuyển vai không còn đường nào tạo file. Từ đó tới khi agent thoát
  chỉ RAM, kể cả khi sau đó có lệnh máy đích: dòng của vai nguồn đang trong RAM không bao giờ ra đĩa. Agent hôm nay
  không chặn đổi vai trong một tiến trình.
- **Vị trí và quyền.** `%ProgramData%\TransferOS\logs\agent.log` (`--data-dir` của bản debug thì dưới thư mục đó).
  Gốc và `logs` mở hay tạo bằng `open_data_root` (mục 9); rồi `logs` mở từ gốc ổ theo handle, không đi qua liên kết,
  không `create_dir_all`; chủ sở hữu Administrators, DACL được bảo vệ Administrators + SYSTEM (như `staging`). File mới tạo với security descriptor
  gắn lúc tạo, chủ sở hữu Administrators **tường minh**. File có sẵn chỉ dùng khi không phải liên kết, chủ sở hữu là
  Administrators hoặc SYSTEM, và có đúng một liên kết cứng; không thì chỉ RAM, không xóa, không sửa. Mở ghi nối, chia sẻ
  chỉ đọc: quản trị viên đọc được khi agent chạy; agent thứ hai (hai GUI) không mở được → chỉ RAM, không tạo file thứ
  hai. Mã: `tos_win::logfile`.
- **Cỡ.** Tối đa 3 file × 10 MiB (`agent.log`, `agent.1.log`, `agent.2.log`), xoay vòng lúc mở và trước khi một dòng
  làm vượt cỡ; mọi lần ghi (cả xả RAM) qua một đường kiểm cỡ. Mỗi dòng tối đa 4 KiB kể cả dấu cắt, cắt không giữa một
  ký tự UTF-8. Xoay không được (người khác đang mở file cũ không cho xóa) → chỉ RAM, không ghi vượt cỡ. File cũ khi xoay
  chỉ đổi tên/xóa (không ghi vào), nên không kiểm chủ sở hữu.
- **Mức cố định, không `RUST_LOG`.** Agent thừa hưởng môi trường của GUI (người dùng kiểm soát) và mức debug/trace của
  crate bên thứ ba có thể ghi dữ liệu khung hay header. Crate `tos-*` mức `info`, crate khác `warn`. `--log-debug` (chỉ
  bản debug, như `--no-elevate`) nâng `tos-*` lên `debug`. Không có đường nào từ GUI hay IPC đổi mức. tos-cli dùng cùng
  bộ lọc (`tos_core::agent_log::log_filter`): file `info`, màn hình `warn`, `--log-debug` (có ở bản phát hành vì
  tos-cli chạy bằng quyền người gõ lệnh và ghi ra nơi họ chọn) chỉ nâng `tos-*`.
- **Panic hook** thay hook mặc định: chỉ vị trí (file:dòng) và một câu cố định, không đọc payload (có thể chứa giá trị
  đã format). Panic ngay trong lúc giữ khóa nhật ký thì bỏ qua (tránh tự khóa).
- **Nội dung.** Dòng lỗi phía máy đích không ghi câu lỗi có đường dẫn: chỉ mã mục, mã gói, mã OS (rà ở CP-6:
  `applier` "apply failed", `journal` "undo failed", hoàn tác thư mục, `regkey` áp/hoàn tác khóa, staging, file sao lưu
  phiên user). Thời gian Argon2 máy đích: `Unlock` ("package unlocked") và `ImportFrom` ổ rời ("drive package
  unlocked"); máy nguồn vẫn đo bằng bấm giờ.
- **Ngoài phạm vi.** Lệnh "xuất nhật ký" ở máy nguồn ra thư mục người dùng chọn: nếu cần thì đưa người dùng quyết, như
  một ngoại lệ sửa ADR này.

### 9. Thư mục dữ liệu chỉ admin từ lần tạo đầu (CP-7, 2026-12-12)

Trước CP-7, `journal`, kho gói, báo cáo, `tos-cli receive` tạo `%ProgramData%\TransferOS` bằng `create_dir_all`: gốc
mang ACL kế thừa của `ProgramData`, nơi mọi user được tạo thư mục. Một user thường có thể tạo sẵn gốc hay mục con (hoặc
junction) trước khi agent chạy, hay mở handle trong lúc gốc còn ACL kế thừa và giữ quyền đó sau khi DACL bị đổi.

- **Một hàm mở gốc**: `tos_win::data_root::open_data_root(data_dir)`, qua `FsOps::open_data_root` (tos-core), gọi trước
  lần ghi đầu của máy đích: agent `enter_target` (`Pair { role: Target }`, `ImportFrom`, `Unlock`, `Start`, `Rollback`),
  `NetPairing::start`, `StagingRoot::open`, `LogDir::open`; `tos-cli` `Env::enter_data_dir` (`import`, `receive`,
  `rollback`, `accept`). Mở cha theo handle không đi theo liên kết, so `VolumeSerialNumber` + `FileId` với known folder;
  tạo gốc rồi sáu mục con (`incoming`, `packages`, `journal`, `logs`, `staging`, `reports`) bằng `NtCreateFile`
  `FILE_CREATE` với security descriptor gắn **lúc tạo**: `O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`. Bên dưới (journal,
  `packages\<mã>`, `reports\<mã>`) chỉ tạo từng cấp (`tos_core::create_one`), không bao giờ tạo gốc.
- **Có sẵn thì so đúng mẫu, lệch thì từ chối, không sửa**: chủ sở hữu BA hay SY; DACL có cờ `P` (chỉ thêm được `AI`,
  `AR`); đúng hai ACE allow BA và SY, `FA`, `OICI`; không ACE thừa, không deny, không ACE kế thừa. Gốc hay mục con là
  junction/symlink → từ chối **kể cả khi SD khớp**. Lý do không đặt lại DACL: handle mở từ trước giữ quyền đã cấp, và
  cháu của cây cũ vẫn mang ACL cũ. Tên lạ trong gốc để yên.
- **Báo lỗi**: `ModelError::DataDirUntrusted` / `WinError::DataDirUntrusted`, câu cố định
  `tos_model::DATA_DIR_UNTRUSTED` ("Thư mục dữ liệu của Transfer OS có quyền không đúng. Nhờ IT xóa thư mục bằng quyền
  quản trị rồi chạy lại."), không đường dẫn người dùng. IPC `ErrorCode::DataDirUntrusted` (`data_dir_untrusted`, không
  tăng `PROTOCOL_VERSION`, như ADR 0016); GUI hiện nguyên văn. `tos-cli` mã thoát 11 `EXIT_DATA_DIR`, câu có đường cố
  định `%ProgramData%\TransferOS` và việc IT phải làm (HUONG-DAN-IT mục 7.1).
- **Không đọc biến môi trường**: `ProgramData`, `PROGRAMDATA`, `ALLUSERSPROFILE` không được đọc ở mã phát hành (test
  `tos-win/tests/cp7_guard.rs` quét cả workspace); `SHGetKnownFolderPath(FOLDERID_ProgramData)` cờ mặc định, một hàm
  `tos_win::data_root::program_data_dir` cho cả ba nơi dùng: thư mục dữ liệu, `PathRoot::ProgramData` máy nguồn
  (`source_path`), `TargetMachine::program_data` máy đích. Hai nơi sau đổi hành vi chỉ khi biến môi trường từng bị
  sửa khác known folder.
- **Không chọn thư mục khác ở bản phát hành**: `tos-cli` không có `--data-dir`; `tos-agent --data-dir` chỉ bản debug
  (`cfg(debug_assertions)`), in cảnh báo stderr, tin thư mục cha như đã cho; bản phát hành gặp tham số này thoát mã 2
  (`Test-PortablePackage.ps1` kiểm trên gói portable).
- **Token không admin**: bản phát hành trả `WinError::NotElevated` (tos-cli mã 3), không bao giờ tạo gốc do user sở
  hữu. Chỉ test và bản debug (`cfg(any(test, debug_assertions))`) dùng mẫu chủ sở hữu = user hiện tại, thêm ACE của
  user đó (như `WinFs::protect_dir`).
- **Không dùng đường volume GUID**: rủi ro còn lại là `DosDevices` của phiên (user ánh xạ lại chữ ổ): agent chạy bằng
  token admin của cùng user nên thấy cùng ánh xạ; ghi nhận, chưa xử lý, vì FileId của cha phải khớp known folder.

Hệ quả: user thường chỉ gây được **từ chối dịch vụ** (tạo sẵn thư mục sai quyền thì Transfer OS dừng, IT xóa rồi chạy
lại), không nâng quyền được. Máy đã chạy bản thử trước CP-7 phải xóa thư mục một lần.

## Ảnh hưởng

| Làn | Việc |
|---|---|
| U (`apps/gui`) | WebView2 thư mục tạm (mục 1), bỏ `sessionStorage`. PR riêng sau #94, phiên P6-6. |
| C (`tos-agent`) | Staging mở trễ (mục 2); cảnh báo ổ trong (mục 5). PR riêng, phiên P6-5. Xuất vào thư mục đám mây (mục 6) khi nối P6-3. |
| W (`tos-win`) | Bản chép hive theo mục 4 (tên ngẫu nhiên, DACL); về lâu dài đọc hive offline từ bản chụp. Dò `BusType` nếu cần. |
| tos-apps | `winget export` không ghi `%TEMP%` máy nguồn khi nối (mục 3 dòng 8). |

Mục 1–8 không đổi hợp đồng `tos-model`, `tos-ipc`, schema. Mục 9 (CP-7, làn C) thêm `ModelError::DataDirUntrusted` và
hằng `DATA_DIR_UNTRUSTED` (`tos-model`), `ErrorCode::DataDirUntrusted` (`tos-ipc`, schema, `types.ts` sinh lại), phương
thức `FsOps::open_data_root` (`tos-core`).

## Kiểm tra

- Agent: test với máy giả: chạy `Hello`, `Scan`, `ExportTo`, `Pair`, `TargetInfo`, `Preflight`, `ImportFrom`, `SetPlan`
  trên thư mục dữ liệu có sẵn `TransferOS\staging\` (có run cũ) → không tạo, không sửa, không xóa gì trong `staging\`;
  lần áp có mục user có luồng mới mở staging, mở một lần; lần áp không có mục đó không mở.
- Agent: agent thứ hai không giữ quyền áp không dọn run của agent đang áp.
- Agent: xuất vào ổ cố định khác ổ hệ thống → có `Warning`.
- tos-win: thư mục chép hive và cả ba file trong đó có DACL Administrators + SYSTEM (kiểm DACL của từng file), tên có
  phần ngẫu nhiên, xóa sau Drop; bản sót của PID đã chết được dọn, của PID đang sống thì không.
- GUI (làn U): không còn `%LOCALAPPDATA%\com.transferos.gui\EBWebView` sau khi chạy từ máy sạch; thư mục dữ liệu nằm
  trong `%TEMP%\tos-wv-*` và bị xóa sau khi đóng app; giết tiến trình thì lần mở sau dọn; mở hai GUI cùng lúc không xóa
  thư mục của nhau (kiểm bằng tay trên máy thật, ghi trong PR); không còn `sessionStorage` trong mã.
- CP-6 (mục 8): `tos-core` `agent_log` (vùng đệm trước khi mở, xoay vòng ≤ 3 file, dòng dài bị cắt, agent thứ hai chỉ
  RAM, vai nguồn trước/sau vai đích, panic không ghi payload, `RUST_LOG=trace` không có tác dụng, `--log-debug` không
  nâng crate ngoài; panic và `RUST_LOG` chạy trong tiến trình con); `tos-win` `logfile` (junction ở `logs`, file có sẵn
  chủ khác, hardlink, agent thứ hai, xoay tên); `tos-agent` `log_tests` (máy đích: `ImportFrom` sai mật khẩu gói và gói
  nền rồi đúng, gói dưới thư mục đánh dấu → có dòng Argon2, không mật khẩu, không đường dẫn; máy nguồn: `Hello`, `Scan`,
  `ExportTo` có mật khẩu → không có `logs`, thư mục xuất không có `*.log`; đổi vai hai chiều; lệnh máy đích bị từ chối
  không mở file; hàm kiểm "không lộ" có test bắt lộ).

- CP-7 (mục 9): `tos-win` `data_root` (mẫu SD từng kiểu lệch; tạo mới đúng SD, không ACE kế thừa, gọi lại không đổi;
  gốc có sẵn kế thừa, thêm ACE, mục con kế thừa → từ chối, không sửa; gốc hay mục con là junction → từ chối, không tạo
  gì ở đích; cha không phải thư mục tin cậy; known folder); `tos-core` `win_fs_data_root_*` (admin: chủ sở hữu BA và
  đúng SDDL, gốc cũ/chủ lạ/ACE Users bị từ chối, junction ở gốc và từng mục con, staging và nhật ký cũng dừng);
  `tos-ipc` `cp7`; `tos-cli` mã 11; `cp7_guard` (biến môi trường, `create_dir_all`); gói portable: `tos-agent
  --data-dir` thoát 2.

## Hệ quả

- Máy nguồn sạch (chưa từng làm đích) sau một lần chuyển chỉ còn: MRU hộp chọn thư mục (của hệ điều hành), và gói nếu
  người dùng chọn xuất vào ổ trong hay thư mục đám mây (có cảnh báo/nhắc xóa).
- Luật máy nguồn có danh sách ngoại lệ đóng; thêm ngoại lệ phải sửa ADR này.

## Phương án đã loại

- **WebView2 `incognito`** (InPrivate): WebView2 vẫn cần và tạo thư mục dữ liệu người dùng (UDF), chỉ không lưu phiên, nên không bỏ được việc ghi
  vào `%LOCALAPPDATA%`; thư mục tạm riêng mỗi lần chạy kiểm soát được chỗ và việc xóa.
- **Giữ staging mở lúc khởi động nhưng chỉ khi `TransferOS\` đã có**: vẫn sửa DACL và xóa run cũ trên máy từng làm đích
  khi giờ nó là máy nguồn.
- **Chặn hẳn ổ trong khi xuất**: chặn nhầm ổ USB báo `DRIVE_FIXED` (mục 5).

## Phản biện

Codex (`codex exec -s read-only`, 2026-12-10) nêu 11 điểm, sửa cả 11:

1. Bảng sai thời điểm: `tos-cli scan` không chụp VSS; `TargetInfo`/`Preflight` chép hive trước khi biết vai → sửa dòng 3, 4.
2. `Agent::role` không phản ánh vai đích (`ImportFrom` không gán vai) → điểm mở staging là lần `stage_user_item` đầu tiên.
3. Máy đích sạch không có gốc `TransferOS` khi mở sớm → mở sau khi journal đã tạo gốc.
4. Hai agent cùng dọn staging → chỉ agent giữ quyền áp độc quyền mới dọn; thêm khóa nếu journal chưa có.
5. Cửa sổ `main` tự tạo từ `tauri.conf.json` dựng UDF mặc định trước → `"create": false`, dựng bằng builder.
6. DACL hai ACE có thể làm hỏng sandbox WebView2 → thêm đúng ACE/nhãn tài liệu yêu cầu, kiểm trên Win11.
7. Thiếu cơ chế chờ trình duyệt thoát → `prevent_exit`, `BrowserProcessExited`, bơm sự kiện, hạn 10 giây.
8. Dọn `tos-wv-*` chưa an toàn → kiểm chủ sở hữu SID, file khóa từng lần chạy, xóa theo handle.
9. Tên hive ngẫu nhiên phá cơ chế dọn theo PID → giữ PID kèm phần ngẫu nhiên, kiểm PID dùng lại.
10. File hive không nhận DACL của thư mục → ACE kế thừa OI|CI.
11. Mục 6 trái ADR 0015 (bắt buộc mã hóa) và tin nhánh so chuỗi → theo ADR 0015; đường ghi phải giải được; loại thư mục
    gói khỏi phần quét trước khi chụp; không có xác nhận "đã nhận" cho máy nguồn.

Mục 9 (CP-7): Codex phản biện ba vòng (2026-12-12). Vòng 1 chặn đặt lại DACL (handle mở trước, cháu của cây cũ), cha
`--data-dir` không tin được, biến môi trường `ProgramData` → từ chối thay vì sửa, known folder + FileId, `--data-dir` chỉ
debug. Vòng 2 chặn mẫu SD chưa chặt và so chuỗi đường dẫn → so đúng mẫu, so FileId. Vòng 3: `--data-dir` bản debug chạy
bằng admin vẫn hở → lead chính chấp nhận là ngoài mô hình đe dọa, kèm cảnh báo stderr và kiểm mã 2 ở bản phát hành.

Lead chính duyệt (2026-12-10): xác nhận hai chỗ lệch so với lời người dùng (ACL WebView2 chỉ thêm đúng ACE tài liệu yêu
cầu, không cấp quyền ghi cho `Users`/`Everyone`/`Authenticated Users`; staging mở ở lần `stage_user_item` đầu tiên, khóa
độc quyền cho dọn run cũ là bắt buộc). Phần bản chép hive ngắn hạn (mục 4) giao Lead-P4 sau P4-5; trình đọc hive offline
chưa giao.
