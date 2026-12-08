# Testlab (P0-9)

Lab Hyper-V lặp lại được để chạy E2E cho Transfer OS: máy nguồn Win11 → máy đích Win11 (hỗ trợ
nguồn Win10 làm sau, P6-8: truyền thêm `-Win10Iso` cho `New-Lab.ps1`), cùng tên
user hoặc khác tên user, rồi kiểm tra tự động băm file, ADS, junction, registry (đã đổi đường dẫn hồ sơ
cũ → mới) và biến môi trường.

| File | Chạy ở đâu | Việc |
|---|---|---|
| `New-Lab.ps1` | Host, PowerShell **admin** | Tạo switch + 2 VM Gen2 `TOS-SRC`, `TOS-DST`; lượt 2 (`-Checkpoint`) chụp checkpoint `clean` |
| `Restore-Lab.ps1` | Host | Đưa 2 VM về `clean` và bật lại (khoảng 1 phút) |
| `seed-source.ps1` | Trong `TOS-SRC`, user `olduser` | Sinh dữ liệu mẫu + `Desktop\expected.json` |
| `verify-target.ps1` | Trong `TOS-DST`, user đích | Đọc `expected.json`, in bảng PASS/FAIL, ghi `Desktop\verify-result.json`, thoát mã 1 nếu có FAIL |
| `Test-Scripts.ps1` | Máy dev, không cần VM | Tự kiểm tra 4 script trên (parse, seed → verify → giả lập đổi hồ sơ → làm hỏng → phải FAIL) |

Mọi script chạy được trên Windows PowerShell 5.1 (có sẵn trong Win10/11) và phải lưu **UTF-8 có BOM**:
không BOM thì 5.1 đọc theo ANSI và làm hỏng tên file tiếng Việt. `Test-Scripts.ps1` kiểm tra điều này.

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
  "schema": 1,
  "sourceProfile": "C:\\Users\\olduser",
  "sourceUser": "olduser",
  "files":     [{ "path": "Desktop\\ghi-chu.txt", "sha256": "…", "size": 30, "readOnly": false }],
  "streams":   [{ "path": "Documents\\TOSTest\\ads.txt", "stream": "tos.meta", "sha256": "…" }],
  "junctions": [{ "path": "Documents\\TOSTest\\Application Data", "target": "Documents\\TOSTest" }],
  "registry":  [{ "key": "HKCU:\\Software\\TOSTest", "name": "Count", "kind": "DWord", "value": 42 }],
  "envVars":   [{ "name": "TOS_TEST_DIR", "value": "C:\\Users\\olduser\\Documents\\TOSTest" }]
}
```

Đường dẫn file tương đối với hồ sơ. Binary lưu dạng hex, MultiString dạng mảng. Khi kiểm tra,
`verify-target.ps1` thay tiền tố `sourceProfile` bằng hồ sơ đích (không phân biệt hoa thường, không khớp nhầm
`C:\Users\olduser2`) trong các giá trị String, ExpandString, MultiString và biến môi trường.

## Tự kiểm tra script (máy dev)

```powershell
powershell -ExecutionPolicy Bypass -File .\testlab\Test-Scripts.ps1
```

Ghi tạm `HKCU\Software\TOSTest` và `TOS_TEST_*` của bạn rồi xóa khi xong; dữ liệu ở `%TEMP%\tos-*user-*`.
Sau khi sửa bất kỳ script nào, chạy lại lệnh này.

## Chưa kiểm tra

- ACL, chủ sở hữu, thời gian tạo/sửa file (cần khi test khác SID ở P1-12).
- Wi-Fi, ứng dụng cài sẵn, file đang bị khóa (VSS): sẽ thêm khi các phase tương ứng có chức năng.
