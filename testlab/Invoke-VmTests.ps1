#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
<#
.SYNOPSIS
  Chạy các test `#[ignore]` cần VM (testlab\vm-tests.psd1; docs/LUOT-VM.md mục V-A3) trong một VM của testlab bằng
  binary test dựng sẵn (Build-VmKit.ps1), in bảng ĐẠT/KHÔNG ĐẠT/BỎ QUA/TAY từng test, thoát 0 khi mọi test tự động
  ĐẠT, 1 khi có test KHÔNG ĐẠT hay BỎ QUA.

.DESCRIPTION
  Chạy trên HOST (PowerShell admin, thư mục gốc repo). Mọi lệnh trong VM đi qua PowerShell Direct; VM không cần
  Rust, không cần VC++ Redistributable (binary build CRT tĩnh).

  Dựng sẵn trong VM, chỉ khi test được chọn cần, và XÓA ở cuối lượt (khối finally, kể cả khi lỗi):
    - tài khoản cục bộ 'tosvmprof' (TOS_TEST_PROFILE_USER) và 'tosvmnew' (TOS_TEST_NEW_ACCOUNT), chưa có hồ sơ;
      mật khẩu ngẫu nhiên sinh ngay trong VM, không rời VM, không in; cuối lượt xóa cả tài khoản lẫn hồ sơ còn sót;
    - chứng chỉ tự ký 'CN=TransferOS VM test' có khóa xuất được trong CurrentUser\My của user chạy
      (TOS_VM_CERT_THUMBPRINT); cuối lượt xóa cả khóa;
    - file fixture (Fixtures) đặt đúng đường dẫn repo của host (compile_root trong vm-kit.json) vì test đọc theo
      env!("CARGO_MANIFEST_DIR"); VM không có ổ đó thì test BỎ QUA kèm lý do. File chỉ tạo khi chưa có, cuối lượt xóa.
  Thư mục C:\TOS\vm-tests trong VM bị xóa ở cuối; log từng test chép về -OutDir trước đó.

  Mỗi test chạy riêng: `<binary> --ignored --exact <tên> --test-threads=1 --nocapture`. ĐẠT chỉ khi mã thoát 0
  VÀ đầu ra có "1 passed": tên sai đường dẫn module (0 test chạy) là KHÔNG ĐẠT, không im lặng qua.
  Test trong Manual của vm-tests.psd1 không chạy, in dòng TAY kèm mục làm tay.

  Mặc định chạy trên TOS-DST với newuser (admin): TOS-DST\olduser đã đăng nhập một lần và không đăng nhập lúc
  chạy, nên là "user khác chưa nạp hive" cho các test hive.

.EXAMPLE
  .\testlab\Invoke-VmTests.ps1
  .\testlab\Invoke-VmTests.ps1 -Restore -Only V-A3-05, V-A3-06
#>
[CmdletBinding()]
param(
    [ValidatePattern('^TOS-')]
    [string]$VmName = 'TOS-DST',
    # Admin trong VM; các test chạy dưới user này.
    [pscredential]$Credential,
    [string]$KitDir = '.\target\vm-kit',
    # Chỉ chạy các Id này (V-A3-xx).
    [string[]]$Only,
    # Bỏ qua test cần Internet (ghi BỎ QUA, mã thoát 1).
    [switch]$NoNetwork,
    # Khôi phục checkpoint 'clean' của VM trước khi chạy.
    [switch]$Restore,
    [int]$TimeoutMinutes = 20,
    [string]$OutDir = (Join-Path (Get-Location) ("target\vm-tests\" + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dir = 'C:\TOS\vm-tests'
$utf8 = New-Object Text.UTF8Encoding $false

$KitDir = (Resolve-Path -LiteralPath $KitDir).Path
$kitFile = Join-Path $KitDir 'vm-kit.json'
if (-not (Test-Path -LiteralPath $kitFile)) { throw "Không thấy $kitFile`: chạy .\testlab\Build-VmKit.ps1 trước." }
$Kit = [IO.File]::ReadAllText($kitFile) | ConvertFrom-Json
foreach ($f in $Kit.files) {
    $p = Join-Path $KitDir $f.path
    if (-not (Test-Path -LiteralPath $p) -or (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $f.sha256) {
        throw "Bộ chạy không khớp vm-kit.json ở $($f.path): dựng lại bằng Build-VmKit.ps1."
    }
}
$list = Import-PowerShellDataFile (Join-Path $here 'vm-tests.psd1')
$tests = @($list.Tests | Where-Object { -not $Only -or $Only -contains $_.Id })
if (-not $tests.Count) { throw "Không có test nào khớp -Only $($Only -join ', ')" }
if (-not $Credential) { $Credential = Get-Credential "$VmName\newuser" -Message "Admin trên $VmName" }
[void][IO.Directory]::CreateDirectory($OutDir)

$results = New-Object Collections.ArrayList
function Add-Result($t, [string]$status, [string]$detail) {
    [void]$results.Add([pscustomobject][ordered]@{ id = $t.Id; name = $t.Name; status = $status; detail = $detail; reopen = $t.Reopen })
    $color = switch ($status) { 'ĐẠT' { 'Green' } 'TAY' { 'Gray' } 'BỎ QUA' { 'Yellow' } default { 'Red' } }
    Write-Host ("[{0}] {1}: {2} {3}" -f $t.Id, $t.Name, $status, $detail) -ForegroundColor $color
}
function Get-Field($t, [string]$key) { if ($t.ContainsKey($key)) { $t[$key] } else { $null } }

if ($Restore) { & (Join-Path $here 'Restore-Lab.ps1') -VmName $VmName -Confirm:$false }
$deadline = (Get-Date).AddMinutes(5)
while ($true) {
    try { $s = New-PSSession -VMName $VmName -Credential $Credential; break } catch {
        if ((Get-Date) -gt $deadline) { throw }
        Start-Sleep -Seconds 5
    }
}
$fixturesMade = @()
$setup = @{}
$started = Get-Date
try {
    $isAdmin = Invoke-Command -Session $s {
        ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    if (-not $isAdmin) { throw "$($Credential.UserName) không có quyền admin trong phiên PowerShell Direct tới $VmName" }

    # Binary test vào VM.
    Invoke-Command -Session $s -ArgumentList $Dir { param($d) [void][IO.Directory]::CreateDirectory($d) }
    foreach ($b in @($tests | ForEach-Object { $_.Binary } | Sort-Object -Unique)) {
        $prop = $Kit.tests.PSObject.Properties[$b]
        if (-not $prop) { throw "vm-kit.json thiếu binary $($b): dựng lại bằng Build-VmKit.ps1." }
        $rel = $prop.Value
        Copy-Item -ToSession $s -LiteralPath (Join-Path $KitDir $rel) -Destination "$Dir\$(Split-Path -Leaf $rel)" -Force
    }

    # Fixture: đúng đường dẫn repo của host (env!("CARGO_MANIFEST_DIR") lúc biên dịch).
    $fixtureSkip = @{}
    foreach ($rel in @($tests | ForEach-Object { Get-Field $_ 'Fixtures' } | Where-Object { $_ } | Sort-Object -Unique)) {
        $dest = Join-Path $Kit.compile_root ($rel -replace '/', '\')
        $made = Invoke-Command -Session $s -ArgumentList $dest {
            param($dest)
            $root = [IO.Path]::GetPathRoot($dest)
            if (-not (Test-Path -LiteralPath $root)) { return 'no-drive' }
            if (Test-Path -LiteralPath $dest) { return 'exists' }
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $dest))
            'made'
        }
        if ($made -eq 'no-drive') {
            $fixtureSkip[$rel] = "test đọc $dest (đường dẫn repo của host lúc biên dịch), VM không có ổ $([IO.Path]::GetPathRoot($dest))"
            continue
        }
        if ($made -eq 'made') {
            Copy-Item -ToSession $s -LiteralPath (Join-Path $KitDir ("fixtures\" + ($rel -replace '/', '\'))) -Destination $dest -Force
            $fixturesMade += $dest
        }
    }

    # Tài khoản thử và chứng chỉ tự ký: chỉ khi test được chọn cần; tạo và giữ bí mật trong VM.
    $need = @($tests | ForEach-Object { $e = Get-Field $_ 'Env'; if ($e) { $e.Values } } | Sort-Object -Unique)
    foreach ($token in $need) {
        $setup[$token] = Invoke-Command -Session $s -ArgumentList $token {
            param($token)
            switch ($token) {
                { $_ -in 'ProfileUser', 'NewAccount' } {
                    $name = if ($token -eq 'ProfileUser') { 'tosvmprof' } else { 'tosvmnew' }
                    Get-LocalUser -Name $name -ErrorAction SilentlyContinue | Remove-LocalUser
                    $bytes = New-Object byte[] 18
                    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
                    $pw = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'aA1!') -AsPlainText -Force
                    $sid = (New-LocalUser -Name $name -Password $pw -PasswordNeverExpires -AccountNeverExpires).SID.Value
                    if (Get-CimInstance Win32_UserProfile | Where-Object SID -eq $sid) { throw "$name đã có hồ sơ" }
                    $name
                }
                'CertThumbprint' {
                    (New-SelfSignedCertificate -Subject 'CN=TransferOS VM test' -CertStoreLocation Cert:\CurrentUser\My `
                        -KeyExportPolicy Exportable -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddDays(2)).Thumbprint
                }
                default { throw "vm-tests.psd1: giá trị Env lạ '$token'" }
            }
        }
    }

    foreach ($t in $tests) {
        Write-Host "`n--- $($t.Id) $($t.Name)" -ForegroundColor Cyan
        $fx = @(Get-Field $t 'Fixtures' | Where-Object { $_ -and $fixtureSkip.ContainsKey($_) })
        if ($fx.Count) { Add-Result $t 'BỎ QUA' $fixtureSkip[$fx[0]]; continue }
        if ($NoNetwork -and (Get-Field $t 'Network')) { Add-Result $t 'BỎ QUA' 'cần Internet, chạy với -NoNetwork'; continue }
        $envs = @{}
        $e = Get-Field $t 'Env'
        if ($e) { foreach ($k in $e.Keys) { $envs[$k] = $setup[$e[$k]] } }
        $exe = "$Dir\$(Split-Path -Leaf $Kit.tests.($t.Binary))"
        $log = "$Dir\$($t.Id)"
        $r = Invoke-Command -Session $s -ArgumentList $exe, $t.Name, $envs, $log, ($TimeoutMinutes * 60) {
            param($exe, $name, $envs, $log, $sec)
            foreach ($k in $envs.Keys) { Set-Item "Env:\$k" $envs[$k] }
            try {
                $p = Start-Process $exe -ArgumentList "--ignored --exact $name --test-threads=1 --nocapture" -NoNewWindow -PassThru `
                    -RedirectStandardOutput "$log.out" -RedirectStandardError "$log.err"
                $null = $p.Handle
            } finally { foreach ($k in $envs.Keys) { Remove-Item "Env:\$k" -ErrorAction SilentlyContinue } }
            $code = if ($p.WaitForExit($sec * 1000)) { $p.ExitCode } else { $p.Kill(); [void]$p.WaitForExit(10000); 'timeout' }
            $text = (@("$log.out", "$log.err") | Where-Object { Test-Path -LiteralPath $_ } |
                ForEach-Object { [IO.File]::ReadAllText($_, [Text.Encoding]::UTF8) }) -join "`n"
            [pscustomobject]@{ code = $code; text = $text }
        }
        [IO.File]::WriteAllText((Join-Path $OutDir "$($t.Id).log"), $r.text, $utf8)
        if ($r.code -eq 'timeout') { Add-Result $t 'KHÔNG ĐẠT' "quá $TimeoutMinutes phút, đã dừng"; continue }
        if ($r.code -eq -1073741515) { Add-Result $t 'KHÔNG ĐẠT' 'không chạy được: thiếu DLL (0xC0000135); binary không build CRT tĩnh?'; continue }
        if ($r.code -eq 0 -and $r.text -match 'test result: ok\. 1 passed') { Add-Result $t 'ĐẠT' ''; continue }
        if ($r.code -eq 0) { Add-Result $t 'KHÔNG ĐẠT' 'mã 0 nhưng không có test nào chạy: tên --exact sai?'; continue }
        $why = @($r.text -split "`n" | Where-Object { $_ -match 'panicked|assert|Error|lỗi' } | Select-Object -First 3) -join ' | '
        Add-Result $t 'KHÔNG ĐẠT' "mã $($r.code): $why"
    }
} finally {
    # Dọn mọi thứ đã dựng trong VM, kể cả khi lỗi giữa chừng.
    try {
        Invoke-Command -Session $s -ArgumentList $Dir, @($fixturesMade), $setup {
            param($dir, $fixtures, $setup)
            foreach ($name in 'tosvmprof', 'tosvmnew') {
                if (-not ($setup.Values -contains $name)) { continue }
                $u = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
                if ($u) {
                    Get-CimInstance Win32_UserProfile | Where-Object SID -eq $u.SID.Value | Remove-CimInstance
                    Remove-LocalUser -Name $name
                }
            }
            if ($setup.ContainsKey('CertThumbprint')) {
                Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($setup['CertThumbprint'])" -DeleteKey -ErrorAction SilentlyContinue
            }
            foreach ($f in $fixtures) { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } catch { Write-Host "Dọn trong VM lỗi: $($_.Exception.Message). Xóa tay tosvmprof, tosvmnew, chứng chỉ 'CN=TransferOS VM test'." -ForegroundColor Red }
    Remove-PSSession $s
}

foreach ($m in $list.Manual) {
    Add-Result @{ Id = '(tay)'; Name = $m.Name; Reopen = '' } 'TAY' "$($m.Why); làm ở $($m.Where)"
}
$bad = @($results | Where-Object { $_.status -eq 'KHÔNG ĐẠT' })
$skip = @($results | Where-Object { $_.status -eq 'BỎ QUA' })
$report = [ordered]@{
    pass    = ($bad.Count -eq 0 -and $skip.Count -eq 0)
    started = $started.ToString('o')
    vm      = $VmName
    kit     = $Kit
    results = $results
}
[IO.File]::WriteAllText((Join-Path $OutDir 'vm-tests-result.json'), ($report | ConvertTo-Json -Depth 6), $utf8)
Write-Host "`n=== Test VM ($([int]((Get-Date) - $started).TotalMinutes) phút, commit $($Kit.commit)) ==="
$results | Format-Table -AutoSize -Wrap id, status, name, detail | Out-String -Width 240 | Write-Host
if ($bad.Count -or $skip.Count) {
    Write-Host "Test VM: KHÔNG ĐẠT ($($bad.Count) hỏng, $($skip.Count) bỏ qua). Log: $OutDir" -ForegroundColor Red
    exit 1
}
Write-Host "Test VM: ĐẠT ($(@($results | Where-Object { $_.status -eq 'ĐẠT' }).Count) test). Log: $OutDir" -ForegroundColor Green
exit 0
