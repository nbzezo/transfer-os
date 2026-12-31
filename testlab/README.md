# Testlab (P0-9)

Lab Hyper-V lặp lại được để chạy E2E cho Transfer OS: máy nguồn Win11 → máy đích Win11 (hỗ trợ
nguồn Win10 làm sau, P6-8: truyền thêm `-Win10Iso` cho `New-Lab.ps1`), cùng tên
user hoặc khác tên user, rồi kiểm tra tự động băm file, ADS, junction, registry (đã đổi đường dẫn hồ sơ
cũ → mới), biến môi trường, thời gian tạo/sửa và ACL (SID user mới, không còn SID máy cũ).

| File | Chạy ở đâu | Việc |
|---|---|---|
| `New-Lab.ps1` | Host, PowerShell **admin** | Tạo switch + 2 VM Gen2 `TOS-SRC`, `TOS-DST`; lượt 2 (`-Checkpoint`) chụp checkpoint `clean` |
| `Restore-Lab.ps1` | Host | Đưa 2 VM về `clean` và bật lại (khoảng 1 phút) |
| `seed-source.ps1` | Trong `TOS-SRC`, user `olduser`, **quyền admin** | Sinh dữ liệu mẫu + `Desktop\expected.json` |
| `verify-target.ps1` | Trong `TOS-DST`, user đích | Đọc `expected.json`, in bảng PASS/FAIL, ghi `Desktop\verify-result.json`, thoát mã 1 nếu có FAIL. Một file lỗi IO chỉ làm FAIL dòng đó |
| `Build-VmKit.ps1` | Host (máy dev có Rust) | Dựng bộ chạy `target\vm-kit\`: `tos-cli`/`tos-agent` CRT tĩnh (như bản phát hành), binary test của `vm-tests.psd1`, fixture, `vm-kit.json` (commit, toolchain, SHA-256) |
| `Run-E2E.ps1` | Host, PowerShell **admin** | Một lệnh chạy T1-1..T1-5 (`docs/TON-DONG.md`) và gói tăng dần (nhóm `IncUsb`, `IncLan`) qua PowerShell Direct, in bảng ĐẠT/KHÔNG ĐẠT, thoát mã 1 nếu có bước hỏng |
| `Invoke-VmTests.ps1` | Host, PowerShell **admin** | Chạy các test `#[ignore]` cần VM (`vm-tests.psd1`) bằng binary của bộ chạy, trong VM; dựng rồi xóa tài khoản thử, chứng chỉ tự ký |
| `vm-tests.psd1` | (dữ liệu) | Danh sách test VM: binary, tên `--exact`, biến môi trường, fixture, task mở lại khi hỏng; test làm tay |
| `Test-Scripts.ps1` | VM bất kỳ hoặc CI (ghi HKCU: **không** chạy trên máy thật) | Tự kiểm tra các script (parse, `vm-tests.psd1` khớp mã nguồn, seed → verify → giả lập đổi hồ sơ → làm hỏng 8 mục → phải FAIL đúng 8 mục đó) |

Mọi script chạy được trên Windows PowerShell 5.1 (có sẵn trong Win10/11) và phải lưu **UTF-8 có BOM**:
không BOM thì 5.1 đọc theo ANSI và làm hỏng tên file tiếng Việt. `Test-Scripts.ps1` kiểm tra điều này.

**Lượt VM** (thứ tự chạy, việc làm tay, nơi ghi kết quả, task mở lại khi hỏng): [`docs/LUOT-VM.md`](../docs/LUOT-VM.md).
README này chỉ giữ phần dựng lab và cách chạy từng script.

## Yêu cầu host

- Windows 10/11 Pro/Enterprise, đã bật Hyper-V
  (`Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`, khởi động lại).
- ISO Windows 11 24H2 (tải từ trang Microsoft). Dùng chung cho cả hai VM.
- RAM trống ≥ 8 GB (mỗi VM 4 GB), ổ đĩa trống ≥ 60 GB (VHDX động, tối đa 80 GB mỗi VM).

## Dựng lab lần đầu

### 1. Tạo VM

```powershell
.\testlab\New-Lab.ps1 -Win11Iso D:\iso\Win11_24H2.iso
```

Mặc định dùng `Default Switch` (NAT + DHCP + Internet, các VM thấy nhau). Truyền `-SwitchName TOS-LAB`
để tự tạo switch Internal riêng: không có DHCP/Internet, VM tự lấy IP 169.254.x.x và vẫn thấy nhau.
VM đã tồn tại sẽ được bỏ qua, chạy lại không sao.

### 2. Cài Windows và OOBE (làm tay)

Mở Hyper-V Manager → Connect từng VM, bấm phím bất kỳ khi hiện "Press any key to boot from CD or DVD".

**TOS-SRC (Win11 24H2)**
1. Cài Windows 11 Pro, chọn "I don't have a product key".
2. OOBE: tạo tài khoản cục bộ **`olduser`** bằng cách `Shift+F10` → `start ms-cxh:localonly` như TOS-DST bên dưới.
3. Tắt hết tùy chọn quyền riêng tư, bỏ qua OneDrive.
   (Khi làm hỗ trợ Win10: cài Windows 10 Pro, OOBE chọn "Offline account".)

**TOS-DST (Win11 24H2)**
1. Cài Windows 11 Pro.
2. OOBE bắt Internet và tài khoản Microsoft. Để tạo tài khoản cục bộ: ở màn hình chọn quốc gia bấm
   `Shift+F10`, gõ `start ms-cxh:localonly` rồi Enter. (Bản cũ hơn: `OOBE\BYPASSNRO`, máy khởi động lại,
   chọn "I don't have internet".)
3. Tạo tài khoản cục bộ **`newuser`** (kịch bản khác tên user).
4. Đăng nhập, tạo thêm tài khoản cục bộ **`olduser`** (kịch bản cùng tên user):
   `net user olduser * /add` (lệnh tự hỏi mật khẩu, không lưu vào lịch sử shell) trong PowerShell admin. Đăng nhập `olduser` một lần để Windows
   tạo hồ sơ `C:\Users\olduser`.

**Cả hai VM**
- Đặt mạng là Private: `Set-NetConnectionProfile -NetworkCategory Private`.
- Tạm dừng Windows Update 5 tuần (Settings → Windows Update) để checkpoint không bị cập nhật chen vào.
- Ghi mật khẩu các tài khoản vào nơi lưu riêng của bạn (không ghi vào repo); PowerShell Direct cần chúng.

### 3. Chụp checkpoint `clean`

```powershell
.\testlab\New-Lab.ps1 -Checkpoint
```

Tắt mềm từng VM, đặt khởi động từ ổ cứng, tháo ISO, chụp checkpoint `clean`. VM đã có checkpoint thì bỏ qua.

## Mỗi lần chạy E2E

Từ thư mục gốc repo, PowerShell admin trên host:

```powershell
.\testlab\Restore-Lab.ps1

# Đưa script vào VM qua Guest Service Interface (không cần mạng)
foreach ($vm in 'TOS-SRC', 'TOS-DST') {
    foreach ($f in 'seed-source.ps1', 'verify-target.ps1') {
        Copy-VMFile $vm -SourcePath ".\testlab\$f" -DestinationPath "C:\TOS\$f" -CreateFullPath -FileSource Host -Force
    }
}

# Sinh dữ liệu trên nguồn (PowerShell Direct, chạy như olduser)
$src = Get-Credential TOS-SRC\olduser
Invoke-Command -VMName TOS-SRC -Credential $src { powershell -ExecutionPolicy Bypass -File C:\TOS\seed-source.ps1 }

# ... chuyển bằng tos-cli send/receive (LAN hoặc ổ rời) ...

# Kiểm tra trên đích (newuser cho kịch bản khác tên, olduser cho kịch bản cùng tên)
$dst = Get-Credential TOS-DST\newuser
$s = New-PSSession -VMName TOS-DST -Credential $dst
$code = Invoke-Command $s { powershell -ExecutionPolicy Bypass -File C:\TOS\verify-target.ps1; $LASTEXITCODE }
Copy-Item -FromSession $s -Path 'C:\Users\newuser\Desktop\verify-result.json' -Destination .\verify-result.json
Remove-PSSession $s
if ($code -ne 0) { throw "verify-target báo lỗi (mã $code), xem verify-result.json" }
```

`seed-source.ps1` mặc định tạo file 2 GB (`-BigFileSizeMB` để đổi). `verify-target.ps1` mặc định đọc
`Desktop\expected.json` đã được chuyển sang cùng dữ liệu; dùng `-ExpectedPath` nếu để chỗ khác.

## Dữ liệu mẫu

Trong hồ sơ người dùng (`%USERPROFILE%`):

- File thường ở Desktop, Documents, Pictures, Downloads; thư mục lồng 5 cấp; file rỗng.
- Tên tiếng Việt có dấu (`Documents\Tài liệu\Báo cáo tháng 12 – đặc biệt.txt`, …).
- Một file có đường dẫn > 260 ký tự.
- File chỉ đọc (`Documents\TOSTest\readonly.txt`): kiểm tra cả thuộc tính ReadOnly.
- Chủ sở hữu: mọi file thuộc `olduser`, riêng `Documents\TOSTest\admin-owned.txt` thuộc Administrators
  (như file do bộ cài tạo trong hồ sơ). Vì đặt chủ Administrators cần quyền admin, seed từ chối chạy khi
  không có quyền admin; PowerShell Direct bằng tài khoản admin là đủ.
- ADS: `ads.txt:tos.meta` và Mark-of-the-Web `setup-mau.bin:Zone.Identifier`.
- File lớn `Downloads\big-2048MB.bin`, mỗi khối 1 MB khác nhau.
- Junction vòng lặp `Documents\TOSTest\Application Data` → `Documents\TOSTest`. Bản chuyển đúng phải
  **vẫn là junction** và trỏ tới đường dẫn đã đổi sang hồ sơ mới; nếu thành thư mục thường nghĩa là công cụ
  đã chép xuyên junction.
- `HKCU\Software\TOSTest`: `ProfilePath` (REG_SZ chứa đường dẫn hồ sơ), `DataDir` (REG_EXPAND_SZ dạng
  `%USERPROFILE%\…`), `LastFolder` (REG_EXPAND_SZ chứa đường dẫn tuyệt đối), `Count` (DWORD),
  `BigCount` (QWORD), `Blob` (BINARY), `RecentFiles` (MULTI_SZ chứa đường dẫn).
- Biến môi trường người dùng `TOS_TEST_DIR` (chứa đường dẫn hồ sơ) và `TOS_TEST_TEXT` (tiếng Việt).

## expected.json

```json
{
  "schema": 2,
  "sourceProfile": "C:\\Users\\olduser",
  "sourceUser": "olduser",
  "sourceUserSid": "S-1-5-21-…-1001",
  "sourceMachineSid": "S-1-5-21-…",
  "files":     [{ "path": "Desktop\\ghi-chu.txt", "sha256": "…", "size": 30, "readOnly": false,
                  "createdFt": 132593175670000000, "modifiedFt": 132594039670000000 }],
  "streams":   [{ "path": "Documents\\TOSTest\\ads.txt", "stream": "tos.meta", "sha256": "…" }],
  "junctions": [{ "path": "Documents\\TOSTest\\Application Data", "target": "Documents\\TOSTest" }],
  "registry":  [{ "key": "HKCU:\\Software\\TOSTest", "name": "Count", "kind": "DWord", "value": 42 }],
  "envVars":   [{ "name": "TOS_TEST_DIR", "value": "C:\\Users\\olduser\\Documents\\TOSTest" }]
}
```

Đường dẫn file tương đối với hồ sơ. Binary lưu dạng hex, MultiString dạng mảng. Mọi băm, thời gian
(FILETIME UTC) đọc lại từ đĩa sau khi ghi; seed đặt thời gian cố định năm 2021 nên bản chuyển không giữ
thời gian lộ ngay. Schema 2 thêm SID và thời gian; verify vẫn đọc được schema 1 (bỏ qua dòng time/acl).

Kiểm ACL (dòng `acl`, T1-4), theo `owner` của từng file trong expected.json:

- chủ sở hữu và mọi ACE của file đích phải có SID user đích (mặc định user chạy verify, đổi bằng
  `-TargetUserSid`) và không còn SID nào thuộc máy cũ (`sourceMachineSid`) hay của user cũ;
- file ở máy cũ do user cũ sở hữu thì ở máy đích phải do **user đích** sở hữu: Administrators, SYSTEM hay
  SID cũ đều FAIL;
- file vốn do Administrators, SYSTEM hoặc TrustedInstaller sở hữu thì phải **giữ nguyên** chủ đó.

Chạy trên cùng máy (tự kiểm tra) thì không coi SID máy này là SID lạ. Khi kiểm tra,
`verify-target.ps1` thay tiền tố `sourceProfile` bằng hồ sơ đích (không phân biệt hoa thường, không khớp nhầm
`C:\Users\olduser2`) trong các giá trị String, ExpandString, MultiString và biến môi trường.

## Tự kiểm tra script (máy dev)

```powershell
powershell -ExecutionPolicy Bypass -File .\testlab\Test-Scripts.ps1
```

Cần quyền admin (seed đặt chủ sở hữu Administrators). Ghi tạm `HKCU\Software\TOSTest` và `TOS_TEST_*` rồi xóa khi xong; dữ liệu ở `%TEMP%\tos-*user-*`. Vì ghi
HKCU nên chỉ chạy trong VM hoặc trên runner CI (job `testlab` trong `.github/workflows/ci.yml` chạy nó ở
mọi PR). Trên máy dev chỉ kiểm cú pháp bằng `[System.Management.Automation.Language.Parser]::ParseFile`.

## Chưa kiểm tra

- Wi-Fi, ứng dụng cài sẵn, file đang bị khóa (VSS): sẽ thêm khi các phase tương ứng có chức năng.

## Chạy E2E P1-12 bằng `tos-cli`

> **Chưa chạy, gom vào lượt chạy VM sau.** Máy dev hiện không đủ tài nguyên chạy VM; `Run-E2E.ps1` và
> `Test-Scripts.ps1` trong VM sẽ chạy cùng mọi việc cần VM/máy thật khác trong một lượt.

**Một lệnh** (host, PowerShell admin, gốc repo, sau `.\testlab\Build-VmKit.ps1`):

```powershell
.\testlab\Run-E2E.ps1                      # Usb (T1-1, T1-3, T1-4), Lan (T1-2, T1-5), IncUsb, IncLan
.\testlab\Run-E2E.ps1 -Group Lan -BigFileSizeMB 4096
.\testlab\Run-E2E.ps1 -Group IncUsb, IncLan  # gói tăng dần (ổ rời, mạng), CP-4
```

`tos-cli` mặc định lấy ở `target\vm-kit\bin\tos-cli.exe` (CRT tĩnh: VM sạch không cần VC++ Redistributable);
`e2e-result.json` ghi kèm `vm-kit.json` (commit, toolchain). `tos-cli` mã hóa gói mặc định: script sinh một
mật khẩu thử ngẫu nhiên mỗi lần chạy, chỉ trong bộ nhớ, đặt `TOS_PACKAGE_PASSWORD` cho riêng tiến trình
`tos-cli` rồi xóa khỏi phiên; không in, không ghi đĩa.

Script tự khôi phục checkpoint, chép `tos-cli.exe` và script vào VM, seed, chạy các kịch bản dưới đây
(ổ rời bằng VHDX gắn nóng, ngắt card mạng bằng `Disconnect-VMNetworkAdapter`), chạy `verify-target.ps1`
dưới quyền user đích, rồi in bảng ĐẠT/KHÔNG ĐẠT từng bước và thoát mã 1 nếu có bước hỏng. Log `tos-cli`,
`verify-*.json` và `e2e-result.json` nằm trong `.\target\e2e\<thời điểm>\`. Chạy trên host chứ không trong VM vì
chuyển ổ giữa hai VM và ngắt mạng chỉ host làm được. Cần `TOS-SRC\olduser` và `TOS-DST\newuser` là admin
(script hỏi mật khẩu bằng `Get-Credential`). Câu hỏi mã ghép đôi được trả lời qua stdin; script so mã hai
máy in ra. Các mục dưới là cách chạy tay từng kịch bản.

Phase 1 chỉ chuyển **file và thư mục** trong Desktop, Documents, Downloads, Pictures, Music, Videos,
Favorites của từng user. Vì vậy với `verify-target.ps1` hiện tại, các dòng sau **dự kiến FAIL** ở
Phase 1 và không tính là lỗi: `junctions` (Phase 1 bỏ qua liên kết, không tạo lại), `registry`
và `envVars` (Phase 2). Mọi dòng `files` và `streams` phải PASS.

### Chuẩn bị (host)

```powershell
.\testlab\Build-VmKit.ps1
foreach ($vm in 'TOS-SRC', 'TOS-DST') {
    Copy-VMFile $vm -SourcePath .\target\vm-kit\bin\tos-cli.exe -DestinationPath C:\TOS\tos-cli.exe -CreateFullPath -FileSource Host -Force
}
```

`tos-cli` phải chạy **quyền admin** (không thì thoát mã 3). Chạy trong cửa sổ VM (Hyper-V Connect)
bằng "Terminal (Admin)". Gói mã hóa mặc định: chạy tay thì gõ mật khẩu khi được hỏi (máy cũ hỏi hai lần), cùng
một mật khẩu ở hai máy. Bảng mã thoát đầy đủ: `docs/HUONG-DAN-IT.md` mục 7.
Nhật ký: `C:\ProgramData\TransferOS\logs\tos.log`; báo cáo: `C:\ProgramData\TransferOS\reports\<mã gói>\report.html`.

Trước mỗi kịch bản: `Restore-Lab.ps1`, chép lại `tos-cli.exe` và script, chạy `seed-source.ps1` (mục "Mỗi lần chạy E2E").

### Kịch bản 1: ổ rời, khác tên user (`olduser` → `newuser`)

Hyper-V không giả lập được ổ USB: dùng một VHDX gắn nóng (SCSI) làm "ổ rời". `export` sẽ cảnh báo
"không phải ổ rời (USB)", bình thường.

```powershell
# Host
New-VHD -Path C:\TOS-lab\usb.vhdx -SizeBytes 20GB -Dynamic
Add-VMHardDiskDrive TOS-SRC -Path C:\TOS-lab\usb.vhdx
```

Trong TOS-SRC (admin):

```powershell
Get-Disk | Where-Object PartitionStyle -eq RAW | Initialize-Disk -PassThru |
    New-Partition -DriveLetter E -UseMaximumSize | Format-Volume -FileSystem NTFS -NewFileSystemLabel TOSUSB
C:\TOS\tos-cli.exe scan
C:\TOS\tos-cli.exe export --to E:\ --user olduser
```

Thử đứt giữa chừng: trong lúc `export` đang ghi file 2 GB, bấm Ctrl+C rồi chạy lại đúng lệnh `export`:
phải in "Tiếp tục gói dở …" và chỉ ghi phần còn thiếu (đếm dòng `E:\<mã gói>\received.jsonl` không
có tên khối trùng).

```powershell
# Host: chuyển "ổ rời" sang máy mới
Get-VMHardDiskDrive TOS-SRC | Where-Object Path -eq C:\TOS-lab\usb.vhdx | Remove-VMHardDiskDrive
Add-VMHardDiskDrive TOS-DST -Path C:\TOS-lab\usb.vhdx
```

Trong TOS-DST (admin; nếu đĩa hiện Offline: `Get-Disk | Where-Object IsOffline | Set-Disk -IsOffline $false`):

```powershell
C:\TOS\tos-cli.exe import --from E:\ --map olduser=newuser
```

Kiểm: chạy `verify-target.ps1` như user `newuser` (mục "Mỗi lần chạy E2E"); `tos-cli report`.
Rồi hoàn tác và kiểm máy về như cũ:

```powershell
C:\TOS\tos-cli.exe rollback --yes
Test-Path C:\Users\newuser\Documents\TOSTest   # phải False
```

Thử thêm (không bắt buộc): `import` lần nữa với `--on-conflict overwrite` sau khi sửa một file đích,
rồi `rollback` phải trả lại đúng bản đã sửa.

### Kịch bản 2: LAN, cùng tên user (`olduser` → `olduser`)

Trong TOS-DST (admin): `C:\TOS\tos-cli.exe receive`. Lệnh mở luật tường lửa tạm cho cổng 47820
(gỡ khi xong) và in các lệnh `send` kèm địa chỉ của máy.

Trong TOS-SRC (admin): `C:\TOS\tos-cli.exe send --to <địa chỉ in ở máy mới>:47820 --user olduser`.

Hai máy hiện cùng **mã 6 số**: so rồi gõ `y` ở cả hai. Máy mới nhận xong thì hỏi "Bắt đầu chép
vào máy này?" → `y`. Kiểm bằng `verify-target.ps1` như user `olduser`, rồi `rollback --yes`.

Kiểm tra thêm: gõ `n` khi so mã ở máy cũ → máy cũ thoát mã 5, máy mới không nhận khối nào và
không chép gì vào hồ sơ (Ctrl+C để dừng `receive`).

### Kịch bản 3: ngắt mạng giữa chừng

Như kịch bản 2, khi `send` đang gửi file 2 GB:

```powershell
# Host
Disconnect-VMNetworkAdapter TOS-SRC
Start-Sleep 30
Connect-VMNetworkAdapter TOS-SRC -SwitchName 'Default Switch'   # hoặc tên switch đã dùng
```

Máy cũ phải in "Mất kết nối …; thử lại sau 5 giây" rồi gửi tiếp **không hỏi lại mã** (mặc định thử
trong 10 phút, đổi bằng `--retry-minutes`). Lặp lại 3 lần. Kiểm `received.jsonl` trong
`C:\ProgramData\TransferOS\incoming\<mã gói>\` của máy mới **trong lúc còn đang nhận** (áp xong không lỗi
thì `receive` xóa thư mục này): mỗi khối một dòng.

Dừng hẳn (Ctrl+C ở cả hai máy): chạy lại `receive` trên máy mới, rồi trên máy cũ
`send --to … --resume <mã gói in lúc bắt đầu>`. Phải so mã lại (chứng chỉ mới) nhưng chỉ khối
còn thiếu được gửi.

### Ghi kết quả

Điền dòng P1-12 trong `docs/TON-DONG.md`: kịch bản, PASS/FAIL của `verify-target` (hoặc bảng của
`Run-E2E.ps1`), tốc độ (MB/s) và lỗi nếu có (kèm `tos.log`, `report.json`, thư mục `target\e2e\…`).
