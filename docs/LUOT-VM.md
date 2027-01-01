# Lượt VM gom một lần

Mọi việc cần VM Hyper-V hay máy thật của Transfer OS, chạy **một lượt** (quyết định 2026-12-09: máy dev không đủ tài
nguyên chạy VM thường xuyên). Thứ tự dưới đây xếp theo **lượt dựng máy**, để một lần dựng hay khôi phục máy dùng được
cho nhiều mục. Cổng phát hành CP-1, phần máy thật của CP-6 và CP-7, và tồn đọng VM của P6-1, P6-7 đều chờ lượt
này.

Nguồn: `docs/TIEN-DO.md` (mục "Lượt chạy VM/máy thật", "Cổng phát hành", các dòng task "chờ máy thật"),
`docs/TON-DONG.md` (T0-x..T3-x), ghi chú VM của Lead-P6 và Lead-P5, các test `#[ignore]` trong mã. Dựng lab và cách
chạy từng script: [`testlab/README.md`](../testlab/README.md).

## Quy tắc chung

- Chỉ Windows 11 (Win10 ngoài phạm vi, P6-8).
- Bản thử là **bộ chạy** dựng bằng `testlab\Build-VmKit.ps1`. `target\vm-kit\vm-kit.json` ghi commit, cây làm việc có
  thay đổi chưa commit không, phiên bản `rustc`/`cargo`, và SHA-256 từng file. Kết quả của `Run-E2E.ps1` và
  `Invoke-VmTests.ps1` chép nguyên nội dung đó, nên mọi kết quả truy về đúng mã. Dựng bộ chạy từ cây sạch
  (`dirty = false`).
- **VC++ runtime:** `tos-cli`, `tos-agent` và binary test build **CRT tĩnh** (`-C target-feature=+crt-static`), đúng
  như bản phát hành (`scripts/New-Portable.ps1`). `tos.exe` (`-WithGui`) link vcruntime tĩnh, UCRT là của Windows.
  VM sạch không cần cài VC++ Redistributable. Binary nào báo thiếu DLL (`0xC0000135`) là lỗi của bộ chạy.
- **Bí mật thử:**
  - mật khẩu gói do `Run-E2E.ps1` sinh ngẫu nhiên mỗi lần chạy, chỉ trong bộ nhớ, truyền qua `TOS_PACKAGE_PASSWORD` cho
    riêng tiến trình `tos-cli`, không in, không ghi đĩa;
  - tài khoản `tosvmprof`, `tosvmnew` và chứng chỉ tự ký `CN=TransferOS VM test` do `Invoke-VmTests.ps1` tạo **chỉ trong
    VM**, xóa ở cuối lượt (cả khi lỗi). Dọn lỗi thì script in tên để xóa tay;
  - mục làm tay: gõ mật khẩu thử riêng cho lượt này, không dùng mật khẩu thật nào.
- Script ghi HKCU (`Test-Scripts.ps1`) chỉ chạy trong VM hay CI, không chạy trên máy thật.
- **Dọn đĩa:** `Build-VmKit.ps1` tự xóa thư mục build `target\x86_64-pc-windows-msvc` sau khi chép bộ chạy (trừ khi
  `-KeepBuild`). **Không** chạy `cargo clean` giữa lượt: lệnh đó xóa cả `target\vm-kit` (bộ chạy) lẫn
  `target\e2e`, `target\vm-tests` (kết quả). Hết lượt, PM chép kết quả xong, mới `cargo clean`.

## Ghi kết quả

- Mỗi mục có một dòng ở [bảng kết quả](#bảng-kết-quả) cuối tài liệu: ngày, **ĐẠT/HỎNG**, đường dẫn log, ghi chú.
- Log tự động:
  - `target\e2e\<giờ>\e2e-result.json` (`Run-E2E.ps1`);
  - `target\vm-tests\<giờ>\vm-tests-result.json` (`Invoke-VmTests.ps1`), mỗi test một file `.log`.

  Giữ các thư mục này tới khi PM chép kết quả.
- Sau lượt, PM chuyển kết quả:
  - cổng CP-x và dòng task vào `docs/TIEN-DO.md`;
  - mục T-x vào cột "Kết quả" của `docs/TON-DONG.md`.
- **HỎNG:** ghi dòng lỗi đầu tiên và log, rồi mở lại task ở cột "Hỏng thì". Dừng các mục sau **chỉ khi** mục đó có ghi
  "dừng lượt".

## Lượt 0. Chuẩn bị trên host

Máy dev có Hyper-V, Rust, Node 24. PowerShell admin, gốc repo.

### V-0.1 Dựng bộ chạy

- **Cách:** tự động.

  ```powershell
  .\testlab\Build-VmKit.ps1 -WithGui
  ```

  Bỏ `-WithGui` nếu không làm V-A7.
- **Mong đợi:** mã thoát 0. `target\vm-kit\bin\` có `tos-cli.exe`, `tos-agent.exe` (và `tos.exe`); `tests\` có 3
  binary; `vm-kit.json` ghi `dirty: false`.
- **Hỏng thì:** sửa trước khi đi tiếp (dừng lượt).

### V-0.2 Dựng testlab (T0-7) và tự kiểm script trong VM (T0-8)

- **Máy:** 2 VM Win11 24H2 **en-US**, ISO dùng chung, admin.
  - `TOS-SRC\olduser` là admin.
  - `TOS-DST\newuser` là admin.
  - `TOS-DST\olduser` đã đăng nhập một lần rồi đăng xuất.
- **Cách:** tay theo `testlab/README.md` mục "Dựng lab lần đầu":
  1. `New-Lab.ps1 -Win11Iso <iso>`;
  2. OOBE tay;
  3. `New-Lab.ps1 -Checkpoint`.

  Sau đó chép thư mục `testlab\` vào một VM và chạy `Test-Scripts.ps1` trong đó (bước 1b tự bỏ qua vì VM không có mã
  nguồn).
- **Mong đợi:**
  - dựng lại bằng `Restore-Lab.ps1` dưới 15 phút;
  - seed rồi verify ngay trên TOS-SRC ĐẠT;
  - `Test-Scripts.ps1` in "TỰ KIỂM TRA: PASS", mã 0.
- **Hỏng thì:** P0-9 / làn Q (dừng lượt).

### V-0.3 `New-Lab.ps1` trên host khác tiếng Anh (T1-8)

- **Máy:** host là Windows bản địa hóa. Host tiếng Anh thì ghi "không áp dụng".
- **Mong đợi:** Guest Service Interface được bật (tìm theo GUID).
- **Hỏng thì:** làn Q.

## Lượt A. Testlab en-US (TOS-SRC + TOS-DST, admin, checkpoint `clean`)

Chạy phần tự động trước: mỗi nhóm tự khôi phục checkpoint. Phần tay làm sau, trên lab vừa khôi phục.

### V-A1 E2E Phase 1 qua ổ rời và mạng (P1-12, T1-1..T1-5, T1-7)

- **Cách:** tự động.

  ```powershell
  .\testlab\Run-E2E.ps1 -Group Usb, Lan
  ```
- **Mong đợi:** bảng in ĐẠT mọi bước `U-0`, `T1-1a`..`T1-1e`, `T1-3`, `T1-4`, `L-0`, `T1-2a`..`T1-2g`, `T1-5a`..`T1-5c`;
  mã 0. Các dòng `junction`/`registry`/`env` FAIL là dự kiến (`-ExpectedFailTypes`).
- **Hỏng thì:** P1-12 (làn Q nếu lỗi script; làn C nếu `tos-cli` sai).

### V-A2 Gói tăng dần qua ổ rời và mạng (P6-1 (a2), CP-4, ADR 0016/0017)

- **Cách:** tự động.

  ```powershell
  .\testlab\Run-E2E.ps1 -Group IncUsb, IncLan
  ```

  Bước `I-U1`..`I-U7` và `I-L1`..`I-L3`, mô tả trong đầu `Run-E2E.ps1`.
- **Mong đợi:**
  - gói tăng dần Q nhỏ hơn hẳn gói nền P;
  - import Q có file mới;
  - rollback rồi import Q lại được;
  - sau `accept`, import R cùng nền P → **mã 2** (CP-4);
  - import P đã làm nền → **mã 2**;
  - qua mạng: bản gửi trước được giữ, chưa chép; `send --base` qua 2 lần ngắt mạng → mã 0, verify ĐẠT.
- **Hỏng thì:** P6-1 (mở lại, CLI → P6-3 làn C). Sai ở I-U6 → CP-4.

### V-A3 Test `#[ignore]` cần VM (T2-6, P5-1, P5-2, P5-3, P2-3, P2-10, P2-11, P2-13, R-P1-15, P4-1, P4-12)

- **Cách:** tự động. Danh sách ở `testlab/vm-tests.psd1`; CI kiểm danh sách khớp mã nguồn.

  ```powershell
  .\testlab\Invoke-VmTests.ps1 -Restore
  ```

  Mặc định chạy trên TOS-DST dưới `newuser`.
- **Mong đợi:**
  - 16 dòng `V-A3-01`..`V-A3-16` ĐẠT, mã 0;
  - 6 dòng TAY (máy in, OneDrive, UAC của pipe, `user_task`, 2 test `launch`) làm ở V-A6, V-A7, V-C5;
  - dòng BỎ QUA làm mã thoát 1. Lý do in kèm: thiếu Internet cho `real_winget_export`, hoặc fixture trỏ về ổ VM
    không có.
- **Ghi:** cột "Hỏng thì" của từng dòng lấy từ trường `Reopen` trong `vm-tests.psd1`.

### V-A4 Câu hỏi SCM và Task Scheduler của P5 (Lead-P5, #150)

- **Máy:** TOS-DST, admin, conhost.
- **Cách:** tay. Đọc **mã thoát** (`$LASTEXITCODE`), không dựa vào chữ in ra của công cụ.
  1. **Service đánh dấu xóa còn handle.**

     ```powershell
     sc.exe create TosProbe binPath= "C:\Windows\System32\cmd.exe"
     $sc = New-Object System.ServiceProcess.ServiceController 'TosProbe'; $null = $sc.ServiceHandle
     sc.exe delete TosProbe; $LASTEXITCODE
     sc.exe create TosProbe binPath= "C:\Windows\System32\cmd.exe"; $LASTEXITCODE
     ```

     Ghi:
     - mã của lần `create` thứ hai (1072 = `ERROR_SERVICE_MARKED_FOR_DELETE`);
     - `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\TosProbe` còn đọc được không, có `DeleteFlag` không.

     Rồi `$sc.Dispose()` và kiểm service biến mất.
  2. **`IRegisteredTask` cầm đối tượng cũ.**

     ```powershell
     schtasks /create /tn TosProbe /tr cmd.exe /sc onlogon /f
     $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
     $old = $svc.GetFolder('\').GetTask('TosProbe')
     schtasks /delete /tn TosProbe /f; schtasks /create /tn TosProbe /tr notepad.exe /sc onlogon /f
     $old.Enabled = $false; $old.Stop(0)
     $svc.GetFolder('\').GetTask('TosProbe').Enabled
     ```

     Ghi:
     - lệnh trên đối tượng cũ báo lỗi hay tác động lên task mới cùng đường dẫn;
     - `Enabled` của task mới.

     Dọn: `schtasks /delete /tn TosProbe /f`.
- **Mong đợi:** không có đạt/hỏng cố định. Đây là quan sát để Lead-P5 đối chiếu với giả định của `service.rs`
  (`recheck`, `DeleteService` đã đánh dấu xóa → Ok) và `task.rs`.
- **Hỏng thì:** khác giả định → báo Lead-P5, mở lại P5-2 / P5-3 (làn W).
- **Kết quả (T14s, 2027-01-01, một lần):** 1: khớp `service.rs` (1072, `DeleteFlag=1`, nhả handle thì mất). 2: lệnh
  trên đối tượng cũ tác động lên task mới cùng đường dẫn → R-P5-19 (`task.rs` đọc lại dấu sau mỗi lệnh ghi; test máy
  thật V-A3-19).

### V-A5 CP-1: mật khẩu không vào lịch sử lệnh của console (cổng phát hành)

- **Máy:** TOS-SRC, đăng nhập `olduser` (admin) qua cửa sổ VM, có một ổ không phải ổ hệ thống. Ví dụ trên host:

  ```powershell
  New-VHD C:\...\cp1.vhdx -SizeBytes 4GB -Dynamic
  Add-VMHardDiskDrive TOS-SRC -Path C:\...\cp1.vhdx
  ```

  Rồi định dạng trong VM.
- **Cách:** tay, làm **hai lần**: một lần trong **conhost** (`Win+R` → `conhost.exe cmd.exe`, chạy admin), một lần trong
  **Windows Terminal** (tab cmd và tab PowerShell). Mật khẩu thử: một chuỗi riêng dễ nhận ra, ví dụ `CP1-thu-…`.
  1. `C:\TOS\tos-cli.exe export --to E:\cp1 --user olduser`. Gõ mật khẩu, Enter. Ở câu **"Nhập lại mật khẩu"**: thử
     mũi tên lên, F7 (danh sách), F8 (tìm theo tiền tố); ghi thấy gì. Gõ lại đúng mật khẩu cho chạy xong, hoặc Ctrl+C.
  2. Chạy `tos-cli` lần nữa trong **cùng cửa sổ**, ví dụ `tos-cli import --from E:\cp1\<mã gói>`. Ở câu hỏi mật khẩu:
     mũi tên lên, F7.
  3. Sau khi `tos-cli` thoát: `doskey /history`. Ở tab PowerShell kiểm thêm file lịch sử PSReadLine:

     ```powershell
     Select-String -LiteralPath (Get-PSReadLineOption).HistorySavePath -SimpleMatch 'CP1-thu'
     ```

     Phải không có kết quả.
- **Mong đợi (ĐẠT):** ở **mọi** ca, mật khẩu không hiện lại: mũi tên lên, F7 và F8 chỉ cho dòng lệnh, `doskey /history`
  và file PSReadLine không có mật khẩu. Ctrl+C lúc đang gõ làm tiến trình thoát trước khi khôi phục chế độ hiện chữ:
  chấp nhận được, không tính hỏng.
- **Hỏng thì:** lộ ở **bất kỳ** ca nào → CP-1 HỎNG.
  - Làn W đổi `console.rs` sang đọc từng ký tự: tắt `ENABLE_LINE_INPUT`, đọc tới `\r`, tự xử lý Backspace, Ctrl+C hủy,
    bộ đệm `Zeroizing`.
  - **Không** dùng `SetConsoleHistoryInfo`.
  - Phát hành chờ tới khi qua.

### V-A6 UAC (T0-3, T0-4) và biến mật khẩu qua UAC (P6-2)

- **Máy:** TOS-DST, có thêm một tài khoản **user thường**. Cần GUI `tos.exe` từ V-0.1 `-WithGui`.
- **Cách:** tay.
  1. **T0-3:** user thường mở `tos.exe`, tới bước cần agent, bấm **No** ở UAC.
     - **Mong đợi:** câu báo tiếng Việt, app không treo, thoát gọn.
  2. **T0-4:** user thường mở `tos.exe`, UAC hỏi mật khẩu admin khác (over-the-shoulder), nhập đúng.
     - **Mong đợi:** GUI nói chuyện được với agent (tới màn kế).
  3. **`TOS_PACKAGE_PASSWORD` có lọt sang tiến trình nâng quyền không** (`tos_win::pipe::launch_agent`,
     `ShellExecuteExW` "runas"). Agent tự lấy rồi xóa biến này lúc khởi động (ADR 0015 mục 7), nên xem môi trường
     của `tos-agent.exe` không trả lời được câu hỏi. Thử cùng cơ chế "runas" với một chương trình không xóa biến:
     - user thường, trong một cmd: `set TOS_PACKAGE_PASSWORD=UAC-thu-123`, rồi
       `powershell -NoProfile -Command "Start-Process cmd -Verb RunAs"` (cũng là `ShellExecuteExW` "runas"); đồng
       ý UAC (over-the-shoulder như T0-4);
     - trong cửa sổ cmd nâng quyền vừa mở: `set TOS_PACKAGE_PASSWORD`. Ghi có hay không.
     - lặp lại với user đang chạy là admin (UAC chỉ hỏi Có/Không).
     - **Mong đợi:** ghi đúng hành vi. Có thừa hưởng thì lớp bảo vệ duy nhất là agent tự xóa lúc khởi động: kiểm
       thêm bằng Process Explorer (Sysinternals, người chạy tự tải từ trang Microsoft) rằng `tos-agent.exe` mở từ
       `tos.exe` trong cmd có biến đó **không** còn biến (Properties → Environment).
  4. Test TAY `pipe::tests::launches_agent_through_uac`: chạy binary `lib-tos_win.exe` của bộ chạy trong cửa sổ admin:

     ```powershell
     lib-tos_win.exe --ignored --exact pipe::tests::launches_agent_through_uac
     ```

     Bấm "Có" ở UAC → `1 passed`.
- **Hỏng thì:**
  - 1–2 → P3-6 (làn U/W);
  - 3 có biến → P6-2 (làn W: agent khởi động với môi trường sạch);
  - 4 → làn W.

### V-A7 GUI thật: mạng, gửi trước, bàn giao, ổ rời (P6-1, CP-2, CP-3, T3-1)

- **Máy:** TOS-SRC và TOS-DST khôi phục `clean`, seed nguồn (`seed-source.ps1`). `tos.exe` + `tos-agent.exe` của bộ
  chạy chép vào cả hai.
- **Cách:** tay theo `docs/HUONG-DAN-NGUOI-DUNG.md`. Mật khẩu gói thử riêng.
  1. **Qua mạng, Argon2 thật:** máy cũ gửi, máy mới nhận. Trong lúc máy mới mở khóa hoặc bàn giao, ngắt card mạng
     TOS-SRC **hai lần** trên host:

     ```powershell
     Disconnect-VMNetworkAdapter -VMName TOS-SRC; Start-Sleep 20
     Connect-VMNetworkAdapter -VMName TOS-SRC -SwitchName 'Default Switch'
     ```

     - **Thời gian Argon2, máy mới:** đọc nhật ký agent `C:\ProgramData\TransferOS\logs\agent.log` (cửa sổ admin;
       có từ CP-6, ADR 0018 mục 8): dòng `argon2: package unlocked` (`Unlock`, gói nhận qua mạng) hay `argon2: drive
       package unlocked` (`ImportFrom`, ổ rời), kèm mã gói và `ms`. Ghi số `ms` mỗi lần.
     - **Thời gian Argon2, máy cũ:** máy nguồn không giữ nhật ký trên đĩa (ADR 0018), nên bấm giờ trên GUI máy cũ: từ
       lúc bấm gửi/ghi tới lúc tiến độ bắt đầu chạy (phần lớn là Argon2), ba lần, ghi số giây.
     - **Mong đợi:** chuyển xong, verify ĐẠT; hạn 15 giây đủ cho cả hai lần nối lại.
  2. **Gửi trước rồi bàn giao:** "Gửi trước (chưa bàn giao)" → máy mới "Mở gói" + "Mở khóa" → "Đã nhận bản gửi trước".
     - **Đóng và mở lại app máy mới:** bản gửi trước vẫn có (`list_received`).
     - **Hôm sau, "Bàn giao":** chỉ gửi phần đổi, áp xong verify ĐẠT.
  3. **CLI gửi mã hóa, máy nhận là agent GUI:** máy cũ `tos-cli send --to <ip>:47820` (mật khẩu qua
     `--password-file`), máy mới đang mở GUI "Đây là máy mới". **Mong đợi:** GUI hiện gói mã hóa, mở khóa được, áp
     xong.
  4. **CP-2:** agent GUI máy mới đang giữ gói nền P (bản gửi trước); trong cửa sổ admin khác chạy
     `tos-cli import --from "C:\ProgramData\TransferOS\incoming\<mã gói tăng dần>"`. **Mong đợi:** áp xong, gói nền P
     vẫn còn nguyên (`incoming\<P>` còn, GUI vẫn thấy P).
  5. **CP-3:** chương trình A (GUI) đang nhận gói tăng dần trên nền P; chương trình B
     (`tos-cli import --from "...\incoming\<P>"`) áp chính P. **Mong đợi:** B thoát **mã 4**
     ("đang bận"/giữ làm nền), A nhận tiếp được.
  6. **Ổ rời (a2):** máy cũ "Ghi ra ổ rời" loại "Gửi trước", rồi loại "Bàn giao" (chọn gói nền). Máy mới "Mở gói",
     chọn "Thư mục bản gửi trước", nhập lại mật khẩu sau khi cố ý nhập sai, thử "Mở lại gói". **Mong đợi:** như
     `docs/HUONG-DAN-NGUOI-DUNG.md` mục 4.
  7. **Test TAY `user_task::tests::real_collect_in_this_session`:** đăng nhập tương tác `newuser`, chạy binary test
     của `apps/gui/src-tauri` (dựng riêng: `cargo test --no-run` trong `apps\gui\src-tauri`, cùng cờ CRT tĩnh), lệnh
     `--ignored --exact user_task::tests::real_collect_in_this_session`.
  8. **Test TAY chạy thử exe (P5-6, #161):** vẫn đăng nhập tương tác `newuser` (không elevated), chạy binary test
     `lib/tos_win` của bộ chạy với `--ignored --exact launch::tests::gui_app_gets_wm_close`, rồi
     `--ignored --exact launch::tests::public_launch_in_user_session`. **Mong đợi:** cả hai ĐẠT; `winver` tự đóng sau
     `WM_CLOSE` (không bị giết), `whoami` chạy và `launch_check` không từ chối token.
- **Hỏng thì:** 1–3, 6 → P6-1 (GUI làn U, agent làn C); 4 → CP-2; 5 → CP-3; 7 → làn U; 8 → P5-6 (làn W).

### V-A8 Ứng dụng trên máy cài thật (P4-1, P4-6, P4-7)

- **Máy:** TOS-SRC khôi phục `clean`, có Internet.
- **Cách:** tay.
  1. **winget** (P4-6, chỉ đo mã thoát): chạy đúng bộ tham số của `tos-apps::install`:

     ```powershell
     winget install --id 7zip.7zip --silent --accept-package-agreements --exact --source winget --accept-source-agreements --disable-interactivity --scope machine
     $LASTEXITCODE
     ```

     Chạy cho 4 ca: cài mới, cài lại (đã có), mã không tồn tại, ngắt mạng. Ghi mã (hex) và đối chiếu bảng mã trong
     `crates/tos-apps/src/install.rs` (ví dụ `0x8A150061` đã cài, `0x8A150014` không thấy, `0x8A150107` không
     mạng).
  2. **7-Zip, Foxit** (P4-7): cài bằng winget, dùng app một lần (đổi một cài đặt), kiểm từng đường dẫn và khóa trong
     `rules/apps/7-zip-settings.json`, `rules/apps/foxit-pdf-reader.json` có thật trên máy.
  3. **Đếm app có `~`** (8.3) trong đường dẫn cài:

     ```powershell
     Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
         Where-Object { "$($_.InstallLocation)$($_.DisplayIcon)" -match '~' } | Select-Object DisplayName, InstallLocation
     ```

     Chạy trên máy thật nhiều app hơn VM sạch, ở lượt C. Ghi số app / tổng.
  4. **SAP GUI** (Secure Login/SNC, `HKCU\SOFTWARE\SAP`): chỉ khi có bộ cài SAP; không thì ghi "chưa có bộ cài".
- **Hỏng thì:** 1 lệch bảng mã → P4-6 (làn A); 2–4 → P4-7 / P5-1 (làn A).

### V-A9 Tên hiển thị của iTaxViewer và phần mềm ký số cổng thuế (P4-7 đợt 2, #214)

- **Máy:** TOS-SRC (có thể dùng lại máy của V-A8), có Internet. Lặp ở lượt C nếu máy thật (máy kế toán) có sẵn các app
  này.
- **Cách:** tay.
  1. Tải và cài iTaxViewer và phần mềm ký số (eSigner, TCT SigningHub) **chỉ từ nguồn chính thức** của Tổng cục Thuế
     (gdt.gov.vn, mục hỗ trợ của dichvucong.gdt.gov.vn). Không cần token, không cài chứng thư.
  2. Đọc tên hiển thị thật trong khóa Uninstall:

     ```powershell
     Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
         Where-Object { $_.DisplayName -match 'iTax|eSigner|Signing|TCT' } | Select-Object DisplayName, DisplayVersion, Publisher
     ```

  3. Đối chiếu với `display_match` của `rules/apps/itaxviewer.json` (`iTaxViewer`, `iTaxViewer *`) và
     `rules/apps/tct-esigner.json` (`eSigner`, `eSigner 1.*`, `eSigner 2.*`, `TCT SigningHub`, `TCT SigningHub *`).
     Bộ cài kéo theo mục khác (Java, plugin trình duyệt) thì ghi cả tên đó.
- **Mong đợi:** mỗi app khớp đúng quy tắc của nó; không khớp HTKK, `VN CA Token Manager` hay quy tắc khác.
- **Hỏng thì:** tên iTaxViewer sai → sửa `rules/apps/itaxviewer.json` và `crates/tos-apps/tests/rule_itaxviewer.rs`;
  tên eSigner/TCT SigningHub sai → `rules/apps/tct-esigner.json` và `rule_tct_esigner.rs` (P4-7, làn A). Ghi tên thật
  vào test (thay tên giả định).

### V-A10 CP-6: nhật ký agent và tos-cli trên máy thật (ADR 0018 mục 8)

- **Máy:** TOS-SRC và TOS-DST khôi phục `clean`. Chạy cùng V-A7: bước 1 trước V-A7, bước 2–6 sau V-A7 bước 1. Mật
  khẩu thử là mật khẩu gói của V-A7.
- **Cách:** tay, cửa sổ PowerShell admin (trừ bước 5).
  1. **Trước V-A7**, trên cả hai máy:

     ```powershell
     Test-Path C:\ProgramData\TransferOS\logs
     ```

     **Mong đợi:** `False`.
  2. **Máy cũ, sau khi gửi xong** (V-A7 bước 1): lặp lệnh trên. **Mong đợi:** `False`, máy nguồn không có `logs`;
     `Get-ChildItem $env:TEMP -Filter 'agent*.log' -Recurse -ErrorAction SilentlyContinue` không có gì.
  3. **Máy mới: chỉ xuất hiện sau lần làm máy đích đầu tiên, quyền đúng.** Sau V-A7 bước 1:

     ```powershell
     Get-ChildItem C:\ProgramData\TransferOS\logs
     (Get-Acl C:\ProgramData\TransferOS\logs).Sddl
     (Get-Acl C:\ProgramData\TransferOS\logs\agent.log).Sddl
     ```

     **Mong đợi:**
     - có `agent.log`;
     - SDDL của `logs` bắt đầu bằng `O:BA`; phần sau `D:` có cờ `P` (được bảo vệ) và đúng hai ACE
       `(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`, tức chỉ Administrators và SYSTEM;
     - SDDL của `agent.log` bắt đầu bằng `O:BA` (chủ sở hữu Administrators); phần sau `D:` có cờ `P` và đúng hai ACE
       `(A;;FA;;;BA)(A;;FA;;;SY)`.

     So bằng SDDL, không theo tên tài khoản, nên đúng cả ở lượt B (vi-VN).
  4. **Nội dung:** không mật khẩu, không đường dẫn hồ sơ user, có thời gian Argon2. Gõ mật khẩu thử bằng `Read-Host`
     (không vào lịch sử lệnh):

     ```powershell
     $pw = Read-Host 'Mật khẩu thử của V-A7'
     $logs = 'C:\ProgramData\TransferOS\logs\agent*.log'
     Select-String -Path $logs -SimpleMatch -Pattern $pw, '\Users\'
     Select-String -Path $logs -SimpleMatch -Pattern 'argon2:'
     Remove-Variable pw
     ```

     **Mong đợi:** lệnh thứ nhất không in gì; lệnh thứ hai có dòng `argon2: package unlocked` hoặc `argon2: drive package
     unlocked` kèm `ms`.
  5. **User thường không ghi được:** đăng nhập `newuser` (không admin) trên TOS-DST, PowerShell thường:

     ```powershell
     [IO.File]::Open('C:\ProgramData\TransferOS\logs\agent.log', 'Append', 'Write')
     ```

     **Mong đợi:** lỗi từ chối truy cập (`UnauthorizedAccessException`); đọc thử bằng `Get-Content` cũng bị từ chối.
  6. **Xoay vòng ≤ 3 × 10 MiB** (kiểm tay; khó làm thì ghi BỎ QUA, test tự động `agent_log` đã kiểm): đóng GUI máy mới
     (agent thoát), trong cửa sổ admin làm đầy file rồi mở lại GUI và làm một việc máy đích ("Mở gói" hay nhận gói):

     ```powershell
     [IO.File]::AppendAllText('C:\ProgramData\TransferOS\logs\agent.log', ('x' * 1023 + "`n") * 10240)
     ```

     Lặp 3 lần. **Mong đợi:** chỉ có `agent.log`, `agent.1.log`, `agent.2.log`; mỗi file ≤ 10 MiB
     (`Get-ChildItem C:\ProgramData\TransferOS\logs | Select-Object Name, Length`).
  7. **tos-cli không đọc `RUST_LOG`, `--log-debug` chỉ nâng `tos-*`:** trên TOS-SRC, cửa sổ admin, thư mục bộ chạy:

     ```powershell
     .\tos-cli.exe scan 2>&1 | Out-File scan-thuong.txt
     $env:RUST_LOG = 'trace'; .\tos-cli.exe scan 2>&1 | Out-File scan-trace.txt; Remove-Item Env:RUST_LOG
     .\tos-cli.exe --log-debug scan 2>&1 | Out-File scan-debug.txt
     Select-String -Path scan-thuong.txt, scan-trace.txt -Pattern ' (DEBUG|TRACE) '
     Select-String -Path scan-debug.txt -Pattern ' DEBUG ' | Where-Object { $_.Line -notmatch ' tos_' }
     ```

     **Mong đợi:** hai lệnh `Select-String` cuối không in gì (không có dòng `DEBUG`/`TRACE` khi không có cờ, kể cả
     với `RUST_LOG=trace`; với `--log-debug` mọi dòng `DEBUG` đều của `tos_*`). `scan-debug.txt` thường có dòng
     ` DEBUG tos_` (ví dụ `tos_win::regkey`, `tos_win::settings::service`); máy sạch không có dòng nào thì ghi lại, không
     tính hỏng. Xóa ba file txt sau khi ghi kết quả.
- **Hỏng thì:** 1–6 → CP-6 (làn C, `tos-core::agent_log`, `tos-win::logfile`); 7 → CP-6 (`tos-core::run`, tos-cli).

### V-A11 CP-7: gốc dữ liệu `%ProgramData%\TransferOS`

- **Máy:** TOS-DST khôi phục `clean`. Chỉ chạy khi bộ chạy dựng từ commit **sau** khi PR CP-7 gộp (`vm-kit.json`);
  trước đó ghi "chưa có CP-7". Dùng gói portable bản phát hành (`tos-agent.exe`, `tos-cli.exe`), PowerShell **Run as
  administrator**.
- **Cách:** tay, theo thứ tự (mỗi bước bắt đầu bằng `rd /s /q "%ProgramData%\TransferOS"` trong cmd admin).
  1. **Gốc mới.** `tos-cli import --from <ổ rời>` một gói thử → xong. Kiểm:
     `icacls "%ProgramData%\TransferOS"` và từng mục con (`incoming`, `packages`, `journal`, `logs`, `staging`,
     `reports`) chỉ có `BUILTIN\Administrators:(OI)(CI)(F)` và `NT AUTHORITY\SYSTEM:(OI)(CI)(F)`, không dòng `(I)`;
     `Get-Acl` cho `Owner` là `BUILTIN\Administrators`.
  2. **Gốc cũ (giả lập bản thử trước CP-7).** Bằng user **thường** (không admin): `mkdir "%ProgramData%\TransferOS"`.
     Rồi bằng admin: `tos-cli import --from <ổ rời>` → **mã 11**, dòng `Lỗi:` nói `%ProgramData%\TransferOS` sai quyền
     và nhờ IT xóa; thư mục vẫn rỗng. GUI máy mới (nhập từ ổ rời) → câu "Thư mục dữ liệu của Transfer OS có quyền
     không đúng. Nhờ IT xóa thư mục bằng quyền quản trị rồi chạy lại." Xóa theo HUONG-DAN-IT mục 7.1 rồi chạy lại → xong.
  3. **Junction ở `incoming`.** Sau bước 1: `rd "%ProgramData%\TransferOS\incoming"`, rồi
     `mklink /J "%ProgramData%\TransferOS\incoming" C:\Users\Public\dich` (thư mục đích rỗng có sẵn). `tos-cli receive`
     và GUI "Nhận qua mạng" → mã 11 / câu cố định ở trên; `C:\Users\Public\dich` vẫn rỗng.
  4. **`--data-dir` bản phát hành.** `& .\tos-agent.exe --data-dir C:\x; $LASTEXITCODE` → **2**, stderr "tham số lạ";
     không có `C:\x`.
- **Hỏng thì:** CP-7 (P6-5).

## Lượt B. Win11 tiếng Việt (vi-VN)

Máy khách hàng thật dùng vi-VN, nên lượt này quan trọng nhất cho winget, tên task và chuỗi hệ thống. Sau khi ghi xong
kết quả lượt A, dựng lại lab bằng ISO Win11 24H2 **vi-VN**: `New-Lab.ps1 -Win11Iso <iso vi-VN>`, OOBE, checkpoint.
Hai VM vẫn tên `TOS-SRC`/`TOS-DST`; lab en-US bị thay.

`icacls` theo SID (`*S-1-5-18`, `*S-1-5-32-544`) đúng trên mọi ngôn ngữ, nên không cần dựng thêm máy fr/de chỉ để kiểm
tên tài khoản bị dịch. Nếu sau này có máy mà ngôn ngữ dịch tên tài khoản dựng sẵn, chạy lại V-B3 trên máy đó.

### V-B1 Tự động trên vi-VN

- **Cách:** tự động. Bộ chạy giữ nguyên từ V-0.1.

  ```powershell
  .\testlab\Run-E2E.ps1
  .\testlab\Invoke-VmTests.ps1 -Restore
  ```
- **Mong đợi:** như V-A1, V-A2, V-A3. Đặc biệt `V-A3-05` (service), `V-A3-06` (task, máy không tiếng Anh),
  `V-A3-13` (winget).
- **Hỏng thì:** như mục tương ứng của lượt A.

### V-B2 winget trên vi-VN (P4-6)

- **Cách:** tay, lặp V-A8 bước 1 trên TOS-SRC vi-VN.
- **Mong đợi:** mã thoát giống en-US (mã không phụ thuộc ngôn ngữ). `tos-apps` không đọc chữ in ra.
- **Hỏng thì:** P4-6 (làn A).

### V-B3 `icacls` theo SID như `docs/HUONG-DAN-IT.md` mục 3

- **Cách:** tay, trên TOS-DST vi-VN, chạy đúng 3 lệnh mẫu với `/grant:r "*S-1-5-18:(R)"`. Ghi thêm: thay bằng tên
  `SYSTEM` có báo lỗi không (để biết, không tính hỏng).
- **Mong đợi:** lệnh theo SID chạy được; danh sách cuối chỉ còn một dòng `NT AUTHORITY\SYSTEM`.
- **Hỏng thì:** sửa `docs/HUONG-DAN-IT.md` (P6-7).

### V-B4 CP-1 trên conhost tiếng Việt

- **Cách:** tay. Lặp V-A5 trên conhost vi-VN, bật bàn phím tiếng Việt (Telex có sẵn trong Windows) và gõ mật khẩu có
  dấu.
- **Mong đợi:** như V-A5. Mật khẩu có dấu nhập hai lần khớp, mở gói được.
- **Hỏng thì:** như V-A5 (CP-1).

## Lượt C. Máy thật (2 máy, mạng 1 GbE, có dữ liệu của người thử)

### V-C1 Đo LAN 1 GbE (T0-1)

- **Cách:** tay. `tos-cli send`/`receive` gói ≥ 20 GB; ngắt dây giữa chừng rồi cắm lại.
- **Mong đợi:** ≥ 90 MB/s; nối lại chỉ gửi phần thiếu.
- **Hỏng thì:** P1-6 (làn T).

### V-C2 Cáp USB bridge / Thunderbolt (T1-6, P6-4)

- **Mong đợi:** `net::adapters()` nhận đúng loại card (UsbNet/Thunderbolt); chuyển xong qua cáp.
- **Hỏng thì:** P6-4 (làn T/W).

### V-C3 Argon2 trên máy yếu nhất có

- **Cách:** lặp V-A7 bước 1 trên máy thật cấu hình thấp. Máy mới: đọc `ms` từ `agent.log`; máy cũ: bấm giờ (như V-A7
  bước 1).
- **Mong đợi:** mở khóa xong trong hạn 15 giây, kể cả hai lần nối lại.
- **Hỏng thì:** P6-2 / P6-1 (tham số Argon2 hay hạn chờ).

### V-C4 Trợ năng và cửa sổ Tauri thật (T3-2, R-P3-9)

- **Cách:** tay. Bàn phím, Narrator và NVDA, High Contrast, tắt hiệu ứng trong suốt; đổi màu nhấn khi app đang mở.
- **Mong đợi:** duyệt được hoặc ghi chỗ cần sửa.
- **Hỏng thì:** P3-7 (làn U).

### V-C5 OneDrive và máy in mạng thật (test TAY)

- **Cách:** tay, với binary `lib-tos_win.exe` của bộ chạy, cửa sổ admin:
  - máy có OneDrive đã đăng nhập: `--ignored --exact onedrive::tests::real_onedrive_summary`;
  - có máy in chia sẻ: đặt `TOS_VM_PRINTER=\\<máy chủ>\<máy in>`, rồi
    `--ignored --exact settings::printer::tests::connects_and_undoes_real_printer`.
- **Mong đợi:** mỗi lệnh `1 passed`.
- **Hỏng thì:** P2-14 / P2-2 (làn W).

### V-C6 P6-7 "thử nghiệm 10 máy" (khung; chạy sau khi lượt A, B ĐẠT)

- **Mục tiêu:** chuyển thật 10 máy của người dùng cuối, không mất dữ liệu, người dùng làm việc được ngay.
- **Chọn máy:**
  - đủ ba mẫu phòng ban (`chung`, `ke-toan`, `ky-thuat`);
  - đủ ba đường (mạng, ổ rời, gửi trước rồi bàn giao);
  - ít nhất 2 máy cũ cấu hình thấp;
  - ít nhất 1 máy có OneDrive.
- **Mỗi máy một phiếu:**
  - mã máy, Win11 bản và ngôn ngữ hai máy;
  - đường chuyển, dung lượng, thời gian, mã thoát hay kết quả GUI;
  - `report.html`, "Việc cần làm tay";
  - người dùng kiểm (tài liệu, Wi-Fi, máy in, ứng dụng chính);
  - lỗi, ý kiến.
- **Tiêu chí dừng:**
  - mất hay hỏng dữ liệu ở **bất kỳ** máy nào → dừng ngay, hoàn tác máy đó, mở lỗi;
  - cùng một lỗi ở 2 máy → dừng, sửa rồi chạy tiếp.
- **ĐẠT:**
  - 10/10 máy không mất dữ liệu;
  - mọi "việc làm tay" đúng như báo cáo;
  - thử hoàn tác trên ít nhất 1 máy ĐẠT.
- **Hỏng thì:** P6-7, cùng task của phần hỏng.

## Chặn bởi P5-1b (chưa chạy ở lượt này)

Luồng chuyển ứng dụng chưa nối: `crates/tos-core/src/source.rs` còn `apps: vec![]`. Hai mục dưới chỉ có khung, chạy ở
lượt sau khi P5-1b gộp.

- **P4-11 E2E 15 app mẫu:**
  1. chọn 15 app có quy tắc trong `rules/apps` và có mã winget; chốt danh sách khi P5-1b gộp;
  2. script cài 15 app trên TOS-SRC bằng `winget`, dùng mỗi app một lần để có cài đặt;
  3. chuyển bằng `Run-E2E.ps1` (nhóm mới, làn Q);
  4. script kiểm trên TOS-DST: app mở được (tiến trình chạy, không lỗi), file/khóa trong quy tắc có mặt.

  ĐẠT: 15/15. Hỏng → P4-11 và task của app.
- **P5-7 E2E 5 app không có trên winget:** như trên, cài từ bộ cài gốc. ĐẠT: 5/5 cài lại hoặc báo đúng "việc làm
  tay".
- Cài + hoàn tác winget thật qua luồng chuyển (P4-6) cũng chờ P5-1b. V-A8 chỉ đo mã thoát winget.

## Bảng kết quả

Điền sau mỗi mục: ngày, **ĐẠT/HỎNG**, đường dẫn log hoặc ghi chú ngắn.

| ID | Việc | Nguồn | Cách | Kết quả | Hỏng thì mở lại |
|---|---|---|---|---|---|
| V-0.1 | Dựng bộ chạy | — | tự động | | dừng lượt |
| V-0.2 | Dựng testlab, Test-Scripts trong VM | T0-7, T0-8 | tay | | P0-9 (làn Q) |
| V-0.3 | New-Lab trên host khác tiếng Anh | T1-8 | tay | | làn Q |
| V-A1 | E2E ổ rời + mạng | P1-12, T1-1..T1-5, T1-7 | tự động | | P1-12 |
| V-A2 | Gói tăng dần ổ rời + mạng, CP-4 | P6-1 (a2), CP-4 | tự động | | P6-1 / P6-3 |
| V-A3 | 16 test `#[ignore]` cần VM | T2-6, P2-x, P5-1, P5-2, P5-3, R-P1-15, P4-1, P4-12 | tự động | | theo `Reopen` |
| V-A4 | SCM đánh dấu xóa, `IRegisteredTask` | Lead-P5, #150 | tay | | P5-2, P5-3 |
| V-A5 | CP-1 lịch sử lệnh (conhost, Terminal) | CP-1, #144 | tay | | làn W, CP-1 |
| V-A6 | UAC No, over-the-shoulder, biến mật khẩu qua UAC | T0-3, T0-4, P6-2 | tay | | P3-6, P6-2 |
| V-A7 | GUI thật: Argon2, gửi trước, bàn giao, CP-2, CP-3, ổ rời | P6-1, CP-2, CP-3, T3-1 | tay | | P6-1, CP-2, CP-3 |
| V-A8 | winget, 7-Zip, Foxit, đếm `~`, SAP | P4-6, P4-7, P5-1 | tay | | P4-6, P4-7 |
| V-A9 | Tên hiển thị iTaxViewer, eSigner, TCT SigningHub | P4-7 đợt 2, #214 | tay | | P4-7 (quy tắc tương ứng) |
| V-A10 | CP-6 nhật ký agent, tos-cli `RUST_LOG`/`--log-debug` | CP-6, #211 | tay | | CP-6 |
| V-A11 | CP-7 gốc `ProgramData\TransferOS` | CP-7 | tay | | CP-7 (P6-5) |
| V-B1 | Tự động trên vi-VN | P4-6, P5-3 | tự động | | như lượt A |
| V-B2 | winget vi-VN | P4-6 | tay | | P4-6 |
| V-B3 | icacls theo SID | P6-7 | tay | | P6-7 |
| V-B4 | CP-1 tiếng Việt | CP-1 | tay | | CP-1 |
| V-C1 | LAN 1 GbE | T0-1 | tay | | P1-6 |
| V-C2 | Cáp USB/Thunderbolt | T1-6, P6-4 | tay | | P6-4 |
| V-C3 | Argon2 máy yếu | P6-1, P6-2 | tay | | P6-2 |
| V-C4 | Trợ năng, Tauri thật | T3-2, R-P3-9 | tay | | P3-7 |
| V-C5 | OneDrive, máy in thật | P2-14, P2-2 | tay | | làn W |
| V-C6 | Thử nghiệm 10 máy | P6-7 | tay | | P6-7 |
| — | E2E 15 app mẫu | P4-11 | chặn bởi P5-1b | | — |
| — | E2E 5 app không có trên winget | P5-7 | chặn bởi P5-1b | | — |
