#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
<#
.SYNOPSIS
  Chạy tuần tự E2E Phase 1 (T1-1..T1-5 trong docs/TON-DONG.md) trên testlab bằng một lệnh, in bảng
  ĐẠT/KHÔNG ĐẠT từng bước, thoát mã 1 nếu có bước hỏng.

.DESCRIPTION
  Chạy trên HOST (PowerShell admin, thư mục gốc repo), không chạy trong VM: kịch bản cần chuyển ổ VHDX
  giữa hai VM và ngắt card mạng của TOS-SRC, hai việc chỉ host làm được. Mọi lệnh trong VM đi qua
  PowerShell Direct (không cần mạng), tos-cli chạy trong VM như ở README mục "Chạy E2E P1-12".

  Nhóm Usb (khôi phục checkpoint, seed, rồi):
    T1-1a  export ra "ổ rời" (VHDX gắn nóng), giết giữa chừng, chạy lại: vẫn một gói, không khối trùng
    T1-1b  import khác tên user (--map olduser=newuser), verify-target như newuser
    T1-4   ACL/SID từ kết quả T1-1b: mọi file có SID newuser, không còn SID máy cũ
    T1-1c  rollback: Documents\TOSTest của newuser biến mất
    T1-1d  import cùng tên user (olduser), verify như olduser
    T1-1e  rollback
    T1-3   tài khoản đích chưa đăng nhập lần nào: import tạo hồ sơ, verify như user đó
  Nhóm Lan (khôi phục checkpoint, seed, rồi):
    T1-5a  receive tạo luật tường lửa nhóm "Transfer OS"
    T1-2a  send: hai máy hiện cùng mã ghép đôi
    T1-2b  ngắt card mạng TOS-SRC 3 lần giữa chừng: send tự nối lại, không hỏi lại mã
    T1-2c  dừng hẳn cả hai, chạy lại receive và send --resume: mã mới khớp
    T1-5b  receive chạy lại sau khi bị giết: đúng một luật tường lửa
    T1-2d  xong: mã thoát 0, received.jsonl không khối nào nhận hai lần, incoming\<id> được dọn
    T1-5c  xong thì luật tường lửa bị gỡ
    T1-2e  verify như olduser
    T1-2f  rollback
    T1-2g  máy cũ từ chối mã (n): send thoát mã 5, máy mới không nhận khối nào, hồ sơ không đổi

  Nhóm IncUsb (gói tăng dần qua ổ rời, ADR 0016/0017, P6-1 (a2), CP-4; khôi phục checkpoint, seed, rồi):
    I-U1   export --presync: gói P (bản gửi trước)
    I-U2   thêm file trên nguồn, export --base P: gói Q nhỏ hơn hẳn P (không ghi lại file lớn)
    I-U3   thêm file nữa, export --base P lần hai: gói R (cùng nền P)
    I-U4   import Q --map olduser=newuser (gói nền P lấy cạnh Q), verify, có cả file thêm ở I-U2
    I-U5   rollback, import Q lần nữa: áp lại được (gói ổ rời đã hoàn tác vẫn áp lại, cố ý)
    I-U6   accept, import R (cùng nền P đã dùng cho Q): mã 2, không chép gì (CP-4)
    I-U7   import P (gói đầy đủ đã làm nền cho Q đã áp): mã 2
  Nhóm IncLan (gửi trước và bàn giao qua mạng; khôi phục checkpoint, seed, rồi):
    I-L1   receive + send --presync: máy mới giữ gói P trong incoming, không chép vào hồ sơ
    I-L2   thêm file lớn trên nguồn, receive + send --base P, ngắt card TOS-SRC 2 lần: mã 0, verify như olduser,
           có file mới
    I-L3   rollback

  Ở Phase 1, verify-target báo FAIL các dòng junction/registry/env (Phase 2 mới chuyển): coi là dự kiến
  (-ExpectedFailTypes). Mọi dòng file, time, acl, ads phải PASS.
  Kết quả, log tos-cli và verify-result từng bước nằm trong -OutDir.

  Mật khẩu gói: tos-cli mã hóa gói mặc định. Script sinh một mật khẩu thử ngẫu nhiên mỗi lần chạy (chỉ trong bộ
  nhớ), đặt biến TOS_PACKAGE_PASSWORD cho riêng tiến trình tos-cli rồi xóa khỏi phiên ngay; không in, không ghi
  đĩa. Mọi gói trong một lần chạy dùng chung mật khẩu đó (gói tăng dần phải cùng mật khẩu với gói nền).

  Chuẩn bị (một lần): lab dựng theo README (checkpoint 'clean'); bộ chạy dựng bằng testlab\Build-VmKit.ps1
  (tos-cli CRT tĩnh như bản phát hành: VM sạch không cần VC++ Redistributable). Kết quả ghi kèm vm-kit.json
  (commit, toolchain) nếu có cạnh -TosCli. Thứ tự cả lượt: docs/LUOT-VM.md.
  TOS-SRC\olduser và TOS-DST\newuser phải là admin; TOS-DST\olduser đã đăng nhập một lần.

.EXAMPLE
  .\testlab\Run-E2E.ps1
  .\testlab\Run-E2E.ps1 -Group Lan -BigFileSizeMB 4096
  .\testlab\Run-E2E.ps1 -Group IncUsb, IncLan
#>
[CmdletBinding()]
param(
    [ValidateSet('Usb', 'Lan', 'IncUsb', 'IncLan')]
    [string[]]$Group = @('Usb', 'Lan', 'IncUsb', 'IncLan'),
    # Bộ chạy của testlab\Build-VmKit.ps1 (CRT tĩnh, có vm-kit.json ghi commit và toolchain).
    [string]$TosCli = '.\target\vm-kit\bin\tos-cli.exe',
    # Admin trên máy cũ (chạy seed và tos-cli).
    [pscredential]$SrcCredential,
    # Admin trên máy mới (chạy tos-cli), cũng là user đích kịch bản khác tên.
    [pscredential]$DstCredential,
    # TOS-DST\olduser: user đích kịch bản cùng tên (chỉ chạy verify).
    [pscredential]$DstOldUserCredential,
    # File lớn phải đủ lâu để kịp ngắt giữa chừng; tăng nếu bước báo "xong trước khi kịp ngắt".
    [int]$BigFileSizeMB = 2048,
    [string]$SwitchName = 'Default Switch',
    [string]$UsbVhd = (Join-Path $env:PUBLIC 'Documents\Hyper-V\TOS-Lab\usb.vhdx'),
    [string[]]$ExpectedFailTypes = @('junction', 'registry', 'env'),
    [int]$TimeoutMinutes = 30,
    # Trong target\ (đã bị .gitignore bỏ qua) để kết quả không lẫn vào git.
    [string]$OutDir = (Join-Path (Get-Location) ("target\e2e\" + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Src = 'TOS-SRC'
$Dst = 'TOS-DST'
$FreshUser = 'tosfresh'
$TosRun = 'C:\TOS\run'

$TosCli = (Resolve-Path -LiteralPath $TosCli).Path
# vm-kit.json cạnh tos-cli (Build-VmKit.ps1): commit và toolchain của bản đang thử, ghi vào kết quả.
$kitFile = Join-Path (Split-Path -Parent (Split-Path -Parent $TosCli)) 'vm-kit.json'
$Kit = if (Test-Path -LiteralPath $kitFile) { [IO.File]::ReadAllText($kitFile) | ConvertFrom-Json } else { $null }
if (-not $Kit) { Write-Host "Không thấy $kitFile`: kết quả sẽ không ghi commit của bản thử." -ForegroundColor Yellow }
# Mật khẩu gói thử: ngẫu nhiên mỗi lần chạy, chỉ trong bộ nhớ, không in (xem .DESCRIPTION).
$rngBytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rngBytes)
$PackagePassword = [Convert]::ToBase64String($rngBytes)
$rngBytes = $null
if (-not $SrcCredential) { $SrcCredential = Get-Credential "$Src\olduser" -Message 'Admin trên TOS-SRC' }
if (-not $DstCredential) { $DstCredential = Get-Credential "$Dst\newuser" -Message 'Admin trên TOS-DST (user đích khác tên)' }
if (-not $DstOldUserCredential) { $DstOldUserCredential = Get-Credential "$Dst\olduser" -Message 'TOS-DST\olduser (user đích cùng tên)' }
[void][IO.Directory]::CreateDirectory($OutDir)
$utf8 = New-Object Text.UTF8Encoding $false

# ---------------------------------------------------------------- bảng kết quả
$steps = New-Object Collections.ArrayList
$script:groupFailed = $false

function Add-Step([string]$id, [string]$name, [string]$status, [string]$detail) {
    [void]$steps.Add([pscustomobject][ordered]@{ id = $id; name = $name; status = $status; detail = $detail })
    $color = switch ($status) { 'ĐẠT' { 'Green' } 'BỎ QUA' { 'Yellow' } default { 'Red' } }
    Write-Host ("[{0}] {1}: {2} {3}" -f $id, $name, $status, $detail) -ForegroundColor $color
}

# Bước -Critical hỏng thì các bước sau của nhóm bị BỎ QUA (máy không còn ở trạng thái bước sau cần).
function Invoke-Step([string]$id, [string]$name, [scriptblock]$body, [switch]$Critical) {
    if ($script:groupFailed) { Add-Step $id $name 'BỎ QUA' 'bước trước của nhóm hỏng'; return }
    Write-Host "`n--- $id $name" -ForegroundColor Cyan
    try {
        $detail = (@(& $body) | ForEach-Object { [string]$_ }) -join '; '
        Add-Step $id $name 'ĐẠT' $detail
    } catch {
        Add-Step $id $name 'KHÔNG ĐẠT' $_.Exception.Message
        if ($Critical) { $script:groupFailed = $true }
    }
}

function Assert-True([bool]$cond, [string]$msg) { if (-not $cond) { throw $msg } }

# ---------------------------------------------------------------- VM
function New-VmSession([string]$vm, [pscredential]$cred, [switch]$Admin) {
    # Ngay sau khi bật, heartbeat có trước khi máy khách nhận được PowerShell Direct: thử lại tới 5 phút.
    $deadline = (Get-Date).AddMinutes(5)
    while ($true) {
        try { $s = New-PSSession -VMName $vm -Credential $cred; break } catch {
            if ((Get-Date) -gt $deadline) { throw }
            Start-Sleep -Seconds 5
        }
    }
    if ($Admin) {
        $isAdmin = Invoke-Command -Session $s {
            ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        if (-not $isAdmin) { Remove-PSSession $s; throw "$($cred.UserName) không có quyền admin trong phiên PowerShell Direct tới $vm" }
    }
    $s
}

# Khởi động tos-cli trong VM, chạy nền trong phiên; stdin lấy từ $answers (ví dụ "y`r`n" cho câu hỏi mã ghép đôi).
# TOS_PACKAGE_PASSWORD chỉ có trong môi trường của phiên đúng lúc Start-Process (tiến trình con thừa hưởng; tos-cli
# tự xóa khỏi môi trường của nó lúc khởi động), xóa khỏi phiên ngay sau đó.
function Start-Tos($s, [string]$name, [string]$argLine, [string]$answers = '') {
    Invoke-Command -Session $s -ArgumentList $name, $argLine, $answers, $TosRun, $PackagePassword {
        param($name, $argLine, $answers, $dir, $pw)
        [void][IO.Directory]::CreateDirectory($dir)
        [IO.File]::WriteAllText("$dir\$name.in", $answers)
        if (-not (Get-Variable TosProcs -Scope Global -ErrorAction SilentlyContinue)) { $global:TosProcs = @{} }
        $env:TOS_PACKAGE_PASSWORD = $pw
        try {
            $p = Start-Process C:\TOS\tos-cli.exe -ArgumentList $argLine -NoNewWindow -PassThru `
                -RedirectStandardInput "$dir\$name.in" -RedirectStandardOutput "$dir\$name.out" -RedirectStandardError "$dir\$name.err"
        } finally { Remove-Item Env:\TOS_PACKAGE_PASSWORD -ErrorAction SilentlyContinue }
        $null = $p.Handle # giữ handle để đọc được ExitCode sau khi thoát
        $global:TosProcs[$name] = $p
    }
}

# Chờ tos-cli thoát, trả mã thoát (-1 nếu quá giờ, khi đó giết tiến trình).
function Wait-Tos($s, [string]$name, [int]$timeoutSec = $TimeoutMinutes * 60) {
    Invoke-Command -Session $s -ArgumentList $name, $timeoutSec {
        param($name, $t)
        $p = $global:TosProcs[$name]
        if (-not $p.WaitForExit($t * 1000)) { $p.Kill(); [void]$p.WaitForExit(10000); return -1 }
        $p.ExitCode
    }
}

function Test-TosRunning($s, [string]$name) {
    Invoke-Command -Session $s -ArgumentList $name { param($name) -not $global:TosProcs[$name].HasExited }
}

function Stop-Tos($s, [string]$name) {
    Invoke-Command -Session $s -ArgumentList $name {
        param($name)
        $p = $global:TosProcs[$name]
        if (-not $p.HasExited) { $p.Kill(); [void]$p.WaitForExit(10000) }
    }
}

function Get-TosOutput($s, [string]$name) {
    Invoke-Command -Session $s -ArgumentList $name, $TosRun {
        param($name, $dir)
        (@("$dir\$name.out", "$dir\$name.err") | Where-Object { Test-Path -LiteralPath $_ } |
            ForEach-Object { [IO.File]::ReadAllText($_, [Text.Encoding]::UTF8) }) -join "`n"
    }
}

# Mã ghép đôi 6 số do tos-cli in (chữ của chính tos-cli, không phải của công cụ Windows).
function Get-PairingCodes([string]$text) {
    @([regex]::Matches($text, 'ghép đôi: (\d{6})') | ForEach-Object { $_.Groups[1].Value })
}

# Tên khối trong received.jsonl của các thư mục gói dưới $root (một dòng mỗi khối đã nhận).
function Get-PackageState($s, [string]$root) {
    Invoke-Command -Session $s -ArgumentList $root {
        param($root)
        $dirs = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
                Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'received.jsonl') })
        $names = @()
        foreach ($d in $dirs) {
            # Đọc chung (FileShare ReadWrite): tos-cli đang ghi file này.
            $fs = New-Object IO.FileStream (Join-Path $d.FullName 'received.jsonl'), 'Open', 'Read', 'ReadWrite'
            try { $text = (New-Object IO.StreamReader $fs, ([Text.Encoding]::UTF8)).ReadToEnd() } finally { $fs.Dispose() }
            foreach ($line in ($text -split "`n")) {
                # Dòng cuối có thể đang ghi dở: chỉ lấy dòng JSON trọn vẹn.
                if ($line.Trim()) { try { $names += ($line | ConvertFrom-Json).name } catch { } }
            }
        }
        [pscustomobject]@{ packages = @($dirs | ForEach-Object { $_.Name }); names = $names }
    }
}

function Wait-Until([scriptblock]$cond, [int]$timeoutSec, [string]$what) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while (-not (& $cond)) {
        if ((Get-Date) -gt $deadline) { throw "quá $timeoutSec giây chờ: $what" }
        Start-Sleep -Seconds 1
    }
}

function Get-RuleCount($s) {
    Invoke-Command -Session $s { @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq 'Transfer OS' }).Count }
}

function Save-VmRun($s, [string]$vm) {
    $dest = Join-Path $OutDir $vm
    [void][IO.Directory]::CreateDirectory($dest)
    Copy-Item -FromSession $s -Path "$TosRun\*" -Destination $dest -Recurse -Force -ErrorAction SilentlyContinue
}

# Chạy verify-target trong VM dưới quyền user đích; trả verify-result (đối tượng) và lưu vào OutDir.
function Invoke-Verify([pscredential]$cred, [string]$label) {
    $s = New-VmSession $Dst $cred
    try {
        $r = Invoke-Command -Session $s -ArgumentList $label {
            param($label)
            $out = "$env:TEMP\verify-$label.json"
            $log = & powershell -NoProfile -ExecutionPolicy Bypass -File C:\TOS\verify-target.ps1 `
                -ExpectedPath C:\TOS\expected.json -ResultPath $out 2>&1 | Out-String
            [pscustomobject]@{ code = $LASTEXITCODE; json = [IO.File]::ReadAllText($out, [Text.Encoding]::UTF8); log = $log }
        }
    } finally { Remove-PSSession $s }
    [IO.File]::WriteAllText((Join-Path $OutDir "verify-$label.json"), $r.json, $utf8)
    [IO.File]::WriteAllText((Join-Path $OutDir "verify-$label.log"), $r.log, $utf8)
    $r.json | ConvertFrom-Json
}

# Mọi FAIL phải thuộc loại dự kiến của Phase 1; trả tóm tắt để ghi vào bảng.
function Assert-VerifyResult($res) {
    $rows = @($res.results)
    Assert-True (@($rows | Where-Object { $_.type -eq 'file' }).Count -gt 0) 'verify không có dòng file nào'
    $bad = @($rows | Where-Object { $_.status -eq 'FAIL' -and $ExpectedFailTypes -notcontains $_.type })
    $known = @($rows | Where-Object { $_.status -eq 'FAIL' -and $ExpectedFailTypes -contains $_.type })
    if ($bad.Count) {
        $first = ($bad | Select-Object -First 5 | ForEach-Object { "$($_.type) $($_.item): $($_.detail)" }) -join ' | '
        throw "$($bad.Count) mục sai: $first"
    }
    "$($rows.Count - $known.Count)/$($rows.Count) mục PASS, $($known.Count) FAIL dự kiến Phase 1 ($($ExpectedFailTypes -join ', '))"
}

function Assert-NoDuplicate([string[]]$names) {
    $dup = @($names | Group-Object | Where-Object { $_.Count -gt 1 })
    Assert-True ($dup.Count -eq 0) ("khối nhận hai lần: " + (($dup | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', '))
}

# Khôi phục checkpoint, chép tos-cli + script, seed trên nguồn, đưa expected.json sang C:\TOS của đích.
function Initialize-Lab {
    & (Join-Path $here 'Restore-Lab.ps1') -Confirm:$false
    foreach ($vm in $Src, $Dst) {
        foreach ($f in 'seed-source.ps1', 'verify-target.ps1') {
            Copy-VMFile $vm -SourcePath (Join-Path $here $f) -DestinationPath "C:\TOS\$f" -CreateFullPath -FileSource Host -Force
        }
        Copy-VMFile $vm -SourcePath $TosCli -DestinationPath 'C:\TOS\tos-cli.exe' -CreateFullPath -FileSource Host -Force
    }
    $s = New-VmSession $Src $SrcCredential -Admin
    try {
        $r = Invoke-Command -Session $s -ArgumentList $BigFileSizeMB {
            param($mb)
            & powershell -NoProfile -ExecutionPolicy Bypass -File C:\TOS\seed-source.ps1 -BigFileSizeMB $mb | Out-Host
            [pscustomobject]@{ code = $LASTEXITCODE; expected = "$env:USERPROFILE\Desktop\expected.json" }
        }
        if ($r.code -ne 0) { throw "seed-source.ps1 lỗi, mã $($r.code)" }
        Copy-Item -FromSession $s -Path $r.expected -Destination (Join-Path $OutDir 'expected.json') -Force
    } finally { Remove-PSSession $s }
    Copy-VMFile $Dst -SourcePath (Join-Path $OutDir 'expected.json') -DestinationPath 'C:\TOS\expected.json' -CreateFullPath -FileSource Host -Force
}

# "Ổ rời" là VHDX gắn nóng (Hyper-V không giả lập USB): tạo mới, gắn vào TOS-SRC, định dạng; trả "X:\".
function New-UsbOnSrc($srcS) {
    Get-VMHardDiskDrive -VMName $Src, $Dst | Where-Object Path -eq $UsbVhd | Remove-VMHardDiskDrive
    if (Test-Path -LiteralPath $UsbVhd) { Remove-Item -LiteralPath $UsbVhd }
    New-VHD -Path $UsbVhd -SizeBytes ([int64]($BigFileSizeMB + 4096) * 1MB) -Dynamic | Out-Null
    Add-VMHardDiskDrive -VMName $Src -Path $UsbVhd
    $letter = Invoke-Command -Session $srcS {
        $deadline = (Get-Date).AddSeconds(60)
        do { Update-HostStorageCache; $d = @(Get-Disk | Where-Object PartitionStyle -eq 'RAW'); if ($d.Count) { break }; Start-Sleep 2 }
        while ((Get-Date) -lt $deadline)
        if ($d.Count -ne 1) { throw "cần đúng 1 đĩa RAW trên TOS-SRC, thấy $($d.Count)" }
        $v = $d[0] | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter |
            Format-Volume -FileSystem NTFS -NewFileSystemLabel TOSUSB -Confirm:$false
        [string]$v.DriveLetter
    }
    "$($letter):\"
}

# Chuyển "ổ rời" từ TOS-SRC sang TOS-DST; trả "Y:\" trên TOS-DST.
function Move-UsbToDst($dstS) {
    Get-VMHardDiskDrive -VMName $Src | Where-Object Path -eq $UsbVhd | Remove-VMHardDiskDrive
    Add-VMHardDiskDrive -VMName $Dst -Path $UsbVhd
    $letter = Invoke-Command -Session $dstS {
        $deadline = (Get-Date).AddSeconds(60)
        do {
            Update-HostStorageCache
            Get-Disk | Where-Object { $_.IsOffline -or $_.IsReadOnly } | Set-Disk -IsOffline $false -ErrorAction SilentlyContinue
            Get-Disk | Where-Object IsReadOnly | Set-Disk -IsReadOnly $false -ErrorAction SilentlyContinue
            $v = @(Get-Volume | Where-Object FileSystemLabel -eq 'TOSUSB')
            if ($v.Count) { break }
            Start-Sleep 2
        } while ((Get-Date) -lt $deadline)
        if ($v.Count -ne 1) { throw "không thấy ổ TOSUSB trên TOS-DST" }
        if (-not $v[0].DriveLetter) { Get-Partition -Volume $v[0] | Add-PartitionAccessPath -AssignDriveLetter; $v = @(Get-Volume -FileSystemLabel TOSUSB) }
        [string]$v[0].DriveLetter
    }
    "$($letter):\"
}

# Thêm một file vào Documents\TOSTest của olduser trên TOS-SRC (ngoài expected.json của seed, để thấy gói tăng
# dần mang phần đổi); trả SHA-256 để so ở máy mới. $mb > 0: file ngẫu nhiên cỡ đó (đủ lâu để kịp ngắt mạng).
function Add-SourceFile($srcS, [string]$name, [int]$mb = 0) {
    Invoke-Command -Session $srcS -ArgumentList $name, $mb {
        param($name, $mb)
        $p = Join-Path 'C:\Users\olduser\Documents\TOSTest' $name
        if ($mb -gt 0) {
            $buf = New-Object byte[] (1MB); $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            $fs = [IO.File]::Create($p)
            try { for ($i = 0; $i -lt $mb; $i++) { $rng.GetBytes($buf); $fs.Write($buf, 0, $buf.Length) } } finally { $fs.Dispose() }
        } else {
            [IO.File]::WriteAllText($p, "Transfer OS gói tăng dần $name $(Get-Date -Format o)", [Text.Encoding]::UTF8)
        }
        (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
    }
}

# File $name trong Documents\TOSTest của $user trên TOS-DST có đúng SHA-256 $hash không.
function Assert-TargetFile($dstS, [string]$user, [string]$name, [string]$hash) {
    $got = Invoke-Command -Session $dstS -ArgumentList $user, $name {
        param($user, $name)
        $p = Join-Path "C:\Users\$user\Documents\TOSTest" $name
        if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } else { '' }
    }
    Assert-True ($got -eq $hash) "file $name của $user trên máy mới: $(if ($got) { 'khác nội dung' } else { 'không có' })"
}

# Dung lượng (byte) thư mục gói $id trên ổ rời của TOS-SRC.
function Get-PackageBytes($srcS, [string]$dir) {
    Invoke-Command -Session $srcS -ArgumentList $dir {
        param($dir)
        [int64](Get-ChildItem -LiteralPath $dir -Recurse -File -Force | Measure-Object -Property Length -Sum).Sum
    }
}

# Mã gói (tên thư mục) mới xuất hiện dưới $root so với danh sách $before; đúng một gói mới, không thì lỗi.
function Get-NewPackage($s, [string]$root, [string[]]$before) {
    $now = @((Get-PackageState $s $root).packages)
    $new = @($now | Where-Object { $before -notcontains $_ })
    Assert-True ($new.Count -eq 1) "cần đúng 1 gói mới trong $root, thấy $($new.Count)"
    $new[0]
}

# Chạy tos-cli tới khi thoát, trả mã thoát.
function Invoke-Tos($s, [string]$name, [string]$argLine, [string]$answers = '') {
    Start-Tos $s $name $argLine $answers
    Wait-Tos $s $name
}

# ================================================================ nhóm Usb: T1-1, T1-4, T1-3
function Invoke-UsbGroup {
    $script:groupFailed = $false
    $srcS = $null; $dstS = $null
    try {
        Invoke-Step 'U-0' 'Usb: khôi phục lab, seed nguồn' -Critical { Initialize-Lab; "file lớn $BigFileSizeMB MB" }
        if ($script:groupFailed) { return }
        $srcS = New-VmSession $Src $SrcCredential -Admin
        $dstS = New-VmSession $Dst $DstCredential -Admin

        Invoke-Step 'T1-1a' 'Ổ rời: export, giết giữa chừng, chạy lại chỉ ghi phần thiếu' -Critical {
            $script:usbSrc = New-UsbOnSrc $srcS
            Start-Tos $srcS 'export1' "export --to $script:usbSrc --user olduser"
            Wait-Until { (@((Get-PackageState $srcS $script:usbSrc).names).Count -ge 5) -or -not (Test-TosRunning $srcS 'export1') } 600 'export ghi 5 khối'
            if (-not (Test-TosRunning $srcS 'export1')) { throw "export xong trước khi kịp giết (tăng -BigFileSizeMB); mã $(Wait-Tos $srcS 'export1' 5)" }
            Stop-Tos $srcS 'export1'
            $before = @((Get-PackageState $srcS $script:usbSrc).names).Count
            Start-Tos $srcS 'export2' "export --to $script:usbSrc --user olduser"
            $code = Wait-Tos $srcS 'export2'
            Assert-True ($code -eq 0) "export chạy lại thoát mã $code"
            $st = Get-PackageState $srcS $script:usbSrc
            Assert-True (@($st.packages).Count -eq 1) "cần 1 gói trên ổ rời, thấy $(@($st.packages).Count) (không tiếp tục gói dở?)"
            Assert-NoDuplicate $st.names
            "gói $(@($st.packages)[0]): $before khối trước khi giết, $(@($st.names).Count) khối sau, không trùng"
        }

        Invoke-Step 'T1-1b' 'Ổ rời khác tên user: import --map olduser=newuser, verify' -Critical {
            $script:usbDst = Move-UsbToDst $dstS
            Start-Tos $dstS 'import-newuser' "import --from $script:usbDst --map olduser=newuser --yes"
            $code = Wait-Tos $dstS 'import-newuser'
            Assert-True ($code -eq 0) "import thoát mã $code (6 = có mục lỗi, xem report)"
            $script:resNew = Invoke-Verify $DstCredential 'T1-1b-newuser'
            Assert-VerifyResult $script:resNew
        }

        Invoke-Step 'T1-4' 'Khác SID: file đích có SID newuser, không còn SID máy cũ' {
            Assert-True $script:resNew.aclChecked 'verify không kiểm ACL (expected.json thiếu SID nguồn: seed cũ?)'
            $acl = @($script:resNew.results | Where-Object { $_.type -eq 'acl' })
            Assert-True ($acl.Count -gt 0) 'không có dòng acl'
            $bad = @($acl | Where-Object { $_.status -ne 'PASS' })
            Assert-True ($bad.Count -eq 0) ("$($bad.Count) file sai ACL: " + (($bad | Select-Object -First 3 | ForEach-Object { "$($_.item): $($_.detail)" }) -join ' | '))
            "$($acl.Count) file có SID $($script:resNew.targetUserSid), không còn SID máy cũ"
        }

        Invoke-Step 'T1-1c' 'Hoàn tác khác tên user: rollback --yes' -Critical {
            Start-Tos $dstS 'rollback-newuser' 'rollback --yes'
            $code = Wait-Tos $dstS 'rollback-newuser'
            Assert-True ($code -eq 0) "rollback thoát mã $code"
            $left = Invoke-Command -Session $dstS { Test-Path -LiteralPath 'C:\Users\newuser\Documents\TOSTest' }
            Assert-True (-not $left) 'C:\Users\newuser\Documents\TOSTest vẫn còn sau rollback'
            'máy đích về như cũ'
        }

        Invoke-Step 'T1-1d' 'Ổ rời cùng tên user: import (olduser), verify' -Critical {
            Start-Tos $dstS 'import-olduser' "import --from $script:usbDst --yes"
            $code = Wait-Tos $dstS 'import-olduser'
            Assert-True ($code -eq 0) "import thoát mã $code"
            Assert-VerifyResult (Invoke-Verify $DstOldUserCredential 'T1-1d-olduser')
        }

        Invoke-Step 'T1-1e' 'Hoàn tác cùng tên user: rollback --yes' -Critical {
            Start-Tos $dstS 'rollback-olduser' 'rollback --yes'
            $code = Wait-Tos $dstS 'rollback-olduser'
            Assert-True ($code -eq 0) "rollback thoát mã $code"
            $left = Invoke-Command -Session $dstS { Test-Path -LiteralPath 'C:\Users\olduser\Documents\TOSTest' }
            Assert-True (-not $left) 'C:\Users\olduser\Documents\TOSTest vẫn còn sau rollback'
            'máy đích về như cũ'
        }

        Invoke-Step 'T1-3' "Tài khoản đích chưa đăng nhập ($FreshUser): import tạo hồ sơ, verify" {
            # Mật khẩu ngẫu nhiên chỉ sống trong phiên này, không in, không ghi ra đĩa.
            $bytes = New-Object byte[] 18
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            $pw = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'aA1!') -AsPlainText -Force
            $sid = Invoke-Command -Session $dstS -ArgumentList $FreshUser, $pw {
                param($u, $pw)
                Get-LocalUser -Name $u -ErrorAction SilentlyContinue | Remove-LocalUser
                (New-LocalUser -Name $u -Password $pw -PasswordNeverExpires -AccountNeverExpires).SID.Value
            }
            $hadProfile = Invoke-Command -Session $dstS -ArgumentList $sid { param($sid) [bool](Get-CimInstance Win32_UserProfile | Where-Object SID -eq $sid) }
            Assert-True (-not $hadProfile) "$FreshUser đã có hồ sơ trước khi import"
            Start-Tos $dstS 'import-fresh' "import --from $script:usbDst --map olduser=$FreshUser --yes"
            $code = Wait-Tos $dstS 'import-fresh'
            Assert-True ($code -eq 0) "import thoát mã $code"
            $profPath = Invoke-Command -Session $dstS -ArgumentList $sid { param($sid) @(Get-CimInstance Win32_UserProfile | Where-Object SID -eq $sid | ForEach-Object { $_.LocalPath }) }
            Assert-True (@($profPath).Count -eq 1) "import không tạo hồ sơ cho $FreshUser"
            $cred = New-Object pscredential "$Dst\$FreshUser", $pw
            $summary = Assert-VerifyResult (Invoke-Verify $cred 'T1-3-fresh')
            Start-Tos $dstS 'rollback-fresh' 'rollback --yes'
            $rb = Wait-Tos $dstS 'rollback-fresh'
            Assert-True ($rb -eq 0) "rollback thoát mã $rb"
            "hồ sơ $($profPath[0]); $summary; hồ sơ còn lại sau rollback (biết trước)"
        }
    } finally {
        foreach ($p in @(@($srcS, $Src), @($dstS, $Dst))) {
            if ($p[0]) { Save-VmRun $p[0] "usb-$($p[1])"; Remove-PSSession $p[0] }
        }
    }
}

# ================================================================ nhóm Lan: T1-2, T1-5
function Invoke-LanGroup {
    $script:groupFailed = $false
    $srcS = $null; $dstS = $null
    $incoming = 'C:\ProgramData\TransferOS\incoming'
    try {
        Invoke-Step 'L-0' 'Lan: khôi phục lab, seed nguồn' -Critical { Initialize-Lab; "file lớn $BigFileSizeMB MB" }
        if ($script:groupFailed) { return }
        $srcS = New-VmSession $Src $SrcCredential -Admin
        $dstS = New-VmSession $Dst $DstCredential -Admin
        $ip = @((Get-VMNetworkAdapter -VMName $Dst).IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) | Select-Object -First 1
        $to = "$($ip):47820"

        Invoke-Step 'T1-5a' 'receive tạo luật tường lửa tạm' -Critical {
            Assert-True ([bool]$ip) 'không lấy được IPv4 của TOS-DST (Get-VMNetworkAdapter)'
            Assert-True ((Get-RuleCount $dstS) -eq 0) 'đã có luật "Transfer OS" trước khi receive'
            Start-Tos $dstS 'recv1' 'receive --yes' "y`r`n"
            Wait-Until { (Get-RuleCount $dstS) -ge 1 -or -not (Test-TosRunning $dstS 'recv1') } 60 'luật tường lửa'
            if (-not (Test-TosRunning $dstS 'recv1')) { throw "receive thoát sớm, mã $(Wait-Tos $dstS 'recv1' 5)" }
            "$(Get-RuleCount $dstS) luật nhóm 'Transfer OS', địa chỉ $to"
        }

        Invoke-Step 'T1-2a' 'send: hai máy hiện cùng mã ghép đôi' -Critical {
            Start-Tos $srcS 'send1' "send --to $to --user olduser" "y`r`n"
            Wait-Until { @(Get-PairingCodes (Get-TosOutput $srcS 'send1')).Count -ge 1 -and @(Get-PairingCodes (Get-TosOutput $dstS 'recv1')).Count -ge 1 } 120 'mã ghép đôi'
            $a = @(Get-PairingCodes (Get-TosOutput $srcS 'send1')); $b = @(Get-PairingCodes (Get-TosOutput $dstS 'recv1'))
            Assert-True ($a[0] -eq $b[0]) "mã khác nhau: máy cũ $($a[0]), máy mới $($b[0])"
            "mã $($a[0]) khớp"
        }

        Invoke-Step 'T1-2b' 'Ngắt card mạng TOS-SRC 3 lần: tự nối lại, không hỏi lại mã' -Critical {
            $lost = @()
            for ($i = 1; $i -le 3; $i++) {
                $n0 = @((Get-PackageState $dstS $incoming).names).Count
                Wait-Until { @((Get-PackageState $dstS $incoming).names).Count -ge $n0 + 3 -or -not (Test-TosRunning $srcS 'send1') } 600 "nhận thêm 3 khối (lần $i)"
                if (-not (Test-TosRunning $srcS 'send1')) { throw "send xong trước lần ngắt $i (tăng -BigFileSizeMB); mã $(Wait-Tos $srcS 'send1' 5)" }
                Disconnect-VMNetworkAdapter -VMName $Src
                Start-Sleep -Seconds 30
                Connect-VMNetworkAdapter -VMName $Src -SwitchName $SwitchName
                $lost += ([regex]::Matches((Get-TosOutput $srcS 'send1'), 'Mất kết nối')).Count
            }
            $codes = @(Get-PairingCodes (Get-TosOutput $srcS 'send1'))
            Assert-True ($codes.Count -eq 1) "máy cũ hỏi mã ghép đôi $($codes.Count) lần"
            "3 lần ngắt; dòng 'Mất kết nối' cộng dồn: $($lost -join '/'); chỉ hỏi mã 1 lần"
        }

        Invoke-Step 'T1-2c' 'Dừng hẳn cả hai, chạy lại receive và send --resume' -Critical {
            Assert-True (Test-TosRunning $srcS 'send1') 'send đã xong trước khi dừng hẳn (tăng -BigFileSizeMB)'
            Stop-Tos $srcS 'send1'; Stop-Tos $dstS 'recv1'
            $script:rulesAfterKill = Get-RuleCount $dstS
            $st = Get-PackageState $dstS $incoming
            Assert-True (@($st.packages).Count -eq 1) "cần 1 gói dở trong incoming, thấy $(@($st.packages).Count)"
            $script:pkg = @($st.packages)[0]
            Start-Tos $dstS 'recv2' 'receive --yes' "y`r`n"
            Wait-Until { (Get-RuleCount $dstS) -ge 1 -or -not (Test-TosRunning $dstS 'recv2') } 60 'luật tường lửa (lần 2)'
            $script:rulesOnRestart = Get-RuleCount $dstS
            Start-Tos $srcS 'send2' "send --to $to --user olduser --resume $script:pkg" "y`r`n"
            Wait-Until { @(Get-PairingCodes (Get-TosOutput $srcS 'send2')).Count -ge 1 -and @(Get-PairingCodes (Get-TosOutput $dstS 'recv2')).Count -ge 1 } 120 'mã ghép đôi (lần 2)'
            $a = @(Get-PairingCodes (Get-TosOutput $srcS 'send2')); $b = @(Get-PairingCodes (Get-TosOutput $dstS 'recv2'))
            Assert-True ($a[0] -eq $b[0]) "mã khác nhau: máy cũ $($a[0]), máy mới $($b[0])"
            "gói $script:pkg; $(@($st.names).Count) khối trước khi dừng; mã mới $($a[0]) khớp; luật còn sau khi giết receive: $script:rulesAfterKill"
        }

        Invoke-Step 'T1-5b' 'receive chạy lại sau khi bị giết: đúng một luật' {
            Assert-True ($script:rulesOnRestart -eq 1) "có $script:rulesOnRestart luật nhóm 'Transfer OS'"
            '1 luật'
        }

        Invoke-Step 'T1-2d' 'Gửi xong: mã thoát 0, không khối nào nhận hai lần' -Critical {
            # receive xóa incoming\<id> sau khi áp xong không lỗi: chụp received.jsonl lúc còn đang nhận.
            $last = $null
            $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
            while ((Test-TosRunning $dstS 'recv2') -and (Get-Date) -lt $deadline) {
                $st = Get-PackageState $dstS $incoming
                if (@($st.packages).Count) { $last = $st }
                Start-Sleep -Seconds 1
            }
            $cs = Wait-Tos $srcS 'send2'; $cr = Wait-Tos $dstS 'recv2'
            Assert-True ($cs -eq 0 -and $cr -eq 0) "send thoát mã $cs, receive thoát mã $cr"
            Assert-True ($null -ne $last) 'không chụp được received.jsonl lúc đang nhận'
            Assert-NoDuplicate $last.names
            $left = @((Get-PackageState $dstS $incoming).packages).Count
            Assert-True ($left -eq 0) "incoming còn $left gói sau khi áp xong"
            "$(@($last.names).Count) khối ở lần chụp cuối, không trùng; incoming đã dọn"
        }

        Invoke-Step 'T1-5c' 'Nhận xong thì luật tường lửa bị gỡ' {
            $n = Get-RuleCount $dstS
            Assert-True ($n -eq 0) "còn $n luật nhóm 'Transfer OS'"
            'không còn luật'
        }

        Invoke-Step 'T1-2e' 'LAN cùng tên user: verify như olduser' -Critical {
            Assert-VerifyResult (Invoke-Verify $DstOldUserCredential 'T1-2e-olduser')
        }

        Invoke-Step 'T1-2f' 'Hoàn tác: rollback --yes' -Critical {
            Start-Tos $dstS 'rollback-lan' 'rollback --yes'
            $code = Wait-Tos $dstS 'rollback-lan'
            Assert-True ($code -eq 0) "rollback thoát mã $code"
            $left = Invoke-Command -Session $dstS { Test-Path -LiteralPath 'C:\Users\olduser\Documents\TOSTest' }
            Assert-True (-not $left) 'C:\Users\olduser\Documents\TOSTest vẫn còn sau rollback'
            'máy đích về như cũ'
        }

        Invoke-Step 'T1-2g' 'Máy cũ từ chối mã: send thoát 5, máy mới không nhận gì' {
            $before = Get-PackageState $dstS $incoming
            Start-Tos $dstS 'recv3' 'receive --yes' "y`r`n"
            Wait-Until { (Get-RuleCount $dstS) -ge 1 -or -not (Test-TosRunning $dstS 'recv3') } 60 'luật tường lửa (lần 3)'
            Start-Tos $srcS 'send3' "send --to $to --user olduser" "n`r`n"
            $code = Wait-Tos $srcS 'send3' 300
            Start-Sleep -Seconds 5
            $after = Get-PackageState $dstS $incoming
            Stop-Tos $dstS 'recv3'
            $left = Invoke-Command -Session $dstS { Test-Path -LiteralPath 'C:\Users\olduser\Documents\TOSTest' }
            Assert-True ($code -eq 5) "send thoát mã $code, cần 5"
            Assert-True (@($after.names).Count -eq @($before.names).Count) "máy mới nhận thêm $(@($after.names).Count - @($before.names).Count) khối"
            Assert-True (-not $left) 'hồ sơ olduser trên máy mới có dữ liệu chép vào'
            "send thoát 5, không khối mới; luật còn sau khi giết receive: $(Get-RuleCount $dstS)"
        }
    } finally {
        # Không để TOS-SRC mất mạng nếu bước hỏng giữa lúc ngắt.
        Get-VMNetworkAdapter -VMName $Src | Where-Object { -not $_.SwitchName } | Connect-VMNetworkAdapter -SwitchName $SwitchName
        foreach ($p in @(@($srcS, $Src), @($dstS, $Dst))) {
            if ($p[0]) { Save-VmRun $p[0] "lan-$($p[1])"; Remove-PSSession $p[0] }
        }
    }
}

# ================================================================ nhóm IncUsb: gói tăng dần qua ổ rời, CP-4
function Invoke-IncUsbGroup {
    $script:groupFailed = $false
    $srcS = $null; $dstS = $null
    try {
        Invoke-Step 'I-U0' 'IncUsb: khôi phục lab, seed nguồn' -Critical { Initialize-Lab; "file lớn $BigFileSizeMB MB" }
        if ($script:groupFailed) { return }
        $srcS = New-VmSession $Src $SrcCredential -Admin
        $dstS = New-VmSession $Dst $DstCredential -Admin

        Invoke-Step 'I-U1' 'export --presync: gói P (bản gửi trước)' -Critical {
            $script:usbSrc = New-UsbOnSrc $srcS
            $script:incSrc = "$($script:usbSrc)TransferOS"
            Invoke-Command -Session $srcS -ArgumentList $script:incSrc { param($d) [void][IO.Directory]::CreateDirectory($d) }
            $code = Invoke-Tos $srcS 'inc-export-p' "export --to $script:incSrc --user olduser --presync"
            Assert-True ($code -eq 0) "export --presync thoát mã $code"
            $script:pkgP = Get-NewPackage $srcS $script:incSrc @()
            $script:bytesP = Get-PackageBytes $srcS "$script:incSrc\$script:pkgP"
            "gói P $script:pkgP, $script:bytesP byte"
        }

        Invoke-Step 'I-U2' 'Thêm file, export --base P: gói Q chỉ mang phần đổi' -Critical {
            $script:hashQ = Add-SourceFile $srcS 'inc-q.txt'
            $code = Invoke-Tos $srcS 'inc-export-q' "export --to $script:incSrc --user olduser --base $script:incSrc\$script:pkgP"
            Assert-True ($code -eq 0) "export --base thoát mã $code"
            $script:pkgQ = Get-NewPackage $srcS $script:incSrc @($script:pkgP)
            $bytesQ = Get-PackageBytes $srcS "$script:incSrc\$script:pkgQ"
            Assert-True ($bytesQ * 4 -lt $script:bytesP) "gói Q $bytesQ byte, không nhỏ hơn hẳn P ($script:bytesP byte): ghi lại cả gói?"
            "gói Q $script:pkgQ, $bytesQ byte"
        }

        Invoke-Step 'I-U3' 'Thêm file nữa, export --base P lần hai: gói R cùng nền P' -Critical {
            $script:hashR = Add-SourceFile $srcS 'inc-r.txt'
            $code = Invoke-Tos $srcS 'inc-export-r' "export --to $script:incSrc --user olduser --base $script:incSrc\$script:pkgP"
            Assert-True ($code -eq 0) "export --base (R) thoát mã $code"
            $script:pkgR = Get-NewPackage $srcS $script:incSrc @($script:pkgP, $script:pkgQ)
            "gói R $script:pkgR"
        }

        Invoke-Step 'I-U4' 'import Q khác tên user (nền P lấy cạnh Q), verify, có file của Q' -Critical {
            $script:usbDst = Move-UsbToDst $dstS
            $script:incDst = "$($script:usbDst)TransferOS"
            $code = Invoke-Tos $dstS 'inc-import-q' "import --from $script:incDst\$script:pkgQ --map olduser=newuser --yes"
            Assert-True ($code -eq 0) "import Q thoát mã $code (6 = có mục lỗi, xem report)"
            $summary = Assert-VerifyResult (Invoke-Verify $DstCredential 'I-U4-newuser')
            Assert-TargetFile $dstS 'newuser' 'inc-q.txt' $script:hashQ
            Assert-TargetFile $dstS 'newuser' 'inc-r.txt' ''
            "$summary; có inc-q.txt, không có inc-r.txt"
        }

        Invoke-Step 'I-U5' 'rollback rồi import Q lần nữa: gói ổ rời đã hoàn tác vẫn áp lại' -Critical {
            $code = Invoke-Tos $dstS 'inc-rollback-q' 'rollback --yes'
            Assert-True ($code -eq 0) "rollback thoát mã $code"
            $left = Invoke-Command -Session $dstS { Test-Path -LiteralPath 'C:\Users\newuser\Documents\TOSTest' }
            Assert-True (-not $left) 'C:\Users\newuser\Documents\TOSTest vẫn còn sau rollback'
            $code = Invoke-Tos $dstS 'inc-import-q2' "import --from $script:incDst\$script:pkgQ --map olduser=newuser --yes"
            Assert-True ($code -eq 0) "import Q lần hai thoát mã $code"
            Assert-TargetFile $dstS 'newuser' 'inc-q.txt' $script:hashQ
            'áp lại được'
        }

        Invoke-Step 'I-U6' 'accept, import R cùng nền P: mã 2, không chép (CP-4)' -Critical {
            $code = Invoke-Tos $dstS 'inc-accept' 'accept' "y`r`n"
            Assert-True ($code -eq 0) "accept thoát mã $code"
            $code = Invoke-Tos $dstS 'inc-import-r' "import --from $script:incDst\$script:pkgR --map olduser=newuser --yes"
            Assert-True ($code -eq 2) "import R thoát mã $code, cần 2"
            Assert-TargetFile $dstS 'newuser' 'inc-r.txt' ''
            'mã 2, không có inc-r.txt'
        }

        Invoke-Step 'I-U7' 'import P (gói đầy đủ đã làm nền cho Q đã áp): mã 2' {
            $code = Invoke-Tos $dstS 'inc-import-p' "import --from $script:incDst\$script:pkgP --map olduser=newuser --yes"
            Assert-True ($code -eq 2) "import P thoát mã $code, cần 2"
            'mã 2'
        }
    } finally {
        foreach ($p in @(@($srcS, $Src), @($dstS, $Dst))) {
            if ($p[0]) { Save-VmRun $p[0] "incusb-$($p[1])"; Remove-PSSession $p[0] }
        }
    }
}

# ================================================================ nhóm IncLan: gửi trước và bàn giao qua mạng
function Invoke-IncLanGroup {
    $script:groupFailed = $false
    $srcS = $null; $dstS = $null
    $incoming = 'C:\ProgramData\TransferOS\incoming'
    try {
        Invoke-Step 'I-L0' 'IncLan: khôi phục lab, seed nguồn' -Critical { Initialize-Lab; "file lớn $BigFileSizeMB MB" }
        if ($script:groupFailed) { return }
        $srcS = New-VmSession $Src $SrcCredential -Admin
        $dstS = New-VmSession $Dst $DstCredential -Admin
        $ip = @((Get-VMNetworkAdapter -VMName $Dst).IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) | Select-Object -First 1
        $to = "$($ip):47820"

        Invoke-Step 'I-L1' 'receive + send --presync: máy mới giữ P, chưa chép vào hồ sơ' -Critical {
            Assert-True ([bool]$ip) 'không lấy được IPv4 của TOS-DST (Get-VMNetworkAdapter)'
            Start-Tos $dstS 'inc-recv-p' 'receive --yes' "y`r`n"
            Wait-Until { (Get-RuleCount $dstS) -ge 1 -or -not (Test-TosRunning $dstS 'inc-recv-p') } 60 'luật tường lửa'
            Start-Tos $srcS 'inc-send-p' "send --to $to --user olduser --presync" "y`r`n"
            $cs = Wait-Tos $srcS 'inc-send-p'; $cr = Wait-Tos $dstS 'inc-recv-p'
            Assert-True ($cs -eq 0 -and $cr -eq 0) "send --presync thoát mã $cs, receive thoát mã $cr"
            $held = @((Get-PackageState $dstS $incoming).packages)
            Assert-True ($held.Count -eq 1) "cần 1 gói giữ trong incoming, thấy $($held.Count)"
            $script:pkgP = $held[0]
            $left = Invoke-Command -Session $dstS { Test-Path -LiteralPath 'C:\Users\olduser\Documents\TOSTest' }
            Assert-True (-not $left) 'bản gửi trước đã bị chép vào hồ sơ olduser'
            "gói P $script:pkgP giữ trong incoming, chưa chép"
        }

        Invoke-Step 'I-L2' 'Thêm file lớn, send --base P, ngắt card TOS-SRC 2 lần: mã 0, verify, có file mới' -Critical {
            $hash = Add-SourceFile $srcS 'inc-lan.bin' $BigFileSizeMB
            Start-Tos $dstS 'inc-recv-q' 'receive --yes' "y`r`n"
            Wait-Until { (Get-RuleCount $dstS) -ge 1 -or -not (Test-TosRunning $dstS 'inc-recv-q') } 60 'luật tường lửa (lần 2)'
            Start-Tos $srcS 'inc-send-q' "send --to $to --user olduser --base $script:pkgP" "y`r`n"
            Wait-Until { @(Get-PairingCodes (Get-TosOutput $srcS 'inc-send-q')).Count -ge 1 -or -not (Test-TosRunning $srcS 'inc-send-q') } 120 'mã ghép đôi'
            for ($i = 1; $i -le 2; $i++) {
                $n0 = @((Get-PackageState $dstS $incoming).names).Count
                Wait-Until { @((Get-PackageState $dstS $incoming).names).Count -ge $n0 + 3 -or -not (Test-TosRunning $srcS 'inc-send-q') } 600 "nhận thêm 3 khối (lần $i)"
                if (-not (Test-TosRunning $srcS 'inc-send-q')) { throw "send --base xong trước lần ngắt $i (tăng -BigFileSizeMB); mã $(Wait-Tos $srcS 'inc-send-q' 5)" }
                Disconnect-VMNetworkAdapter -VMName $Src
                Start-Sleep -Seconds 30
                Connect-VMNetworkAdapter -VMName $Src -SwitchName $SwitchName
            }
            $cs = Wait-Tos $srcS 'inc-send-q'; $cr = Wait-Tos $dstS 'inc-recv-q'
            Assert-True ($cs -eq 0 -and $cr -eq 0) "send --base thoát mã $cs, receive thoát mã $cr"
            $codes = @(Get-PairingCodes (Get-TosOutput $srcS 'inc-send-q'))
            Assert-True ($codes.Count -eq 1) "máy cũ hỏi mã ghép đôi $($codes.Count) lần"
            $summary = Assert-VerifyResult (Invoke-Verify $DstOldUserCredential 'I-L2-olduser')
            Assert-TargetFile $dstS 'olduser' 'inc-lan.bin' $hash
            "2 lần ngắt, hỏi mã 1 lần; $summary; có inc-lan.bin"
        }

        Invoke-Step 'I-L3' 'Hoàn tác: rollback --yes' {
            $code = Invoke-Tos $dstS 'inc-rollback-lan' 'rollback --yes'
            Assert-True ($code -eq 0) "rollback thoát mã $code"
            $left = Invoke-Command -Session $dstS { Test-Path -LiteralPath 'C:\Users\olduser\Documents\TOSTest' }
            Assert-True (-not $left) 'C:\Users\olduser\Documents\TOSTest vẫn còn sau rollback'
            'máy đích về như cũ'
        }
    } finally {
        Get-VMNetworkAdapter -VMName $Src | Where-Object { -not $_.SwitchName } | Connect-VMNetworkAdapter -SwitchName $SwitchName
        foreach ($p in @(@($srcS, $Src), @($dstS, $Dst))) {
            if ($p[0]) { Save-VmRun $p[0] "inclan-$($p[1])"; Remove-PSSession $p[0] }
        }
    }
}

# ================================================================ chạy
$started = Get-Date
if ($Group -contains 'Usb') { Invoke-UsbGroup }
if ($Group -contains 'Lan') { Invoke-LanGroup }
if ($Group -contains 'IncUsb') { Invoke-IncUsbGroup }
if ($Group -contains 'IncLan') { Invoke-IncLanGroup }
$PackagePassword = $null

$failed = @($steps | Where-Object { $_.status -ne 'ĐẠT' })
Write-Host "`n=== Kết quả E2E ($([int]((Get-Date) - $started).TotalMinutes) phút) ==="
$steps | Format-Table -AutoSize -Wrap @(
    @{ Label = 'Bước'; Expression = { $_.id } },
    @{ Label = 'Việc'; Expression = { $_.name } },
    @{ Label = 'Kết quả'; Expression = { $_.status } },
    @{ Label = 'Chi tiết'; Expression = { $_.detail } }
) | Out-String -Width 240 | Write-Host
$report = [ordered]@{
    pass     = ($failed.Count -eq 0)
    started  = $started.ToString('o')
    tosCli   = $TosCli
    bigMB    = $BigFileSizeMB
    expectedFailTypes = $ExpectedFailTypes
    kit      = $Kit
    steps    = $steps
}
[IO.File]::WriteAllText((Join-Path $OutDir 'e2e-result.json'), ($report | ConvertTo-Json -Depth 4), $utf8)
if ($failed.Count) {
    Write-Host "E2E: KHÔNG ĐẠT ($($failed.Count)/$($steps.Count) bước). Log: $OutDir" -ForegroundColor Red
    exit 1
}
Write-Host "E2E: ĐẠT tất cả $($steps.Count) bước. Log: $OutDir" -ForegroundColor Green
exit 0
