<#
.SYNOPSIS
  Tự kiểm tra testlab không cần VM lab (chạy trong một VM bất kỳ hoặc runner CI dùng một lần):
    1. parse mọi script + có BOM UTF-8 (PowerShell 5.1 đọc file không BOM theo ANSI, hỏng tên tiếng Việt);
    2. seed vào thư mục tạm; giả SID máy/user nguồn là của máy khác (để kiểm ACL như khi khác máy);
    3. verify cùng thư mục, không ánh xạ -> phải PASS hết;
    4. giả lập chuyển sang hồ sơ khác tên (đổi tên thư mục, đổi đường dẫn trong registry/biến môi trường,
       tạo lại junction) -> verify với ánh xạ cũ -> mới phải PASS hết;
    5. làm hỏng đúng 8 mục (xóa file, khóa file đang đọc, đổi thời gian sửa, thêm ACE của SID máy cũ,
       file của user thành của Administrators, file của Administrators thành của user, gỡ ADS, sửa registry)
       -> verify phải thoát mã khác 0 và FAIL ĐÚNG 8 mục đó, mọi mục khác PASS
       (lỗi IO ở một file không được làm dừng cả lượt).
  Ghi tạm HKCU\Software\TOSTest và biến TOS_TEST_* của người đang chạy, xóa lại khi xong.
  Cần quyền admin (seed đặt chủ sở hữu Administrators). KHÔNG chạy trên máy thật (ghi HKCU).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\testlab\Test-Scripts.ps1
#>
[CmdletBinding()]
param([int]$BigFileSizeMB = 8)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
# Luôn chạy script con bằng Windows PowerShell 5.1 (đích thật của lab), kể cả khi gọi từ pwsh 7.
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$RegKey = 'HKCU:\Software\TOSTest'
$fail = 0
# SID giả của "máy cũ": không tồn tại trên máy nào, chỉ để verify coi là SID lạ.
$FakeMachineSid = 'S-1-5-21-1111111111-2222222222-3333333333'
$FakeUserSid = "$FakeMachineSid-1001"

# Chạy verify rồi so tập mục FAIL (dạng 'loại|mục') với tập mong đợi; không mong FAIL nào thì mã thoát phải 0.
function Assert-Verify([string]$root, [string]$expectedPath, [string[]]$wantFail) {
    $resultPath = "$root-verify-result.json"
    & $ps -NoProfile -ExecutionPolicy Bypass -File "$here\verify-target.ps1" -Root $root `
        -ExpectedPath $expectedPath -ResultPath $resultPath
    $code = $LASTEXITCODE
    $res = [IO.File]::ReadAllText($resultPath) | ConvertFrom-Json
    $gotFail = @($res.results | Where-Object { $_.status -eq 'FAIL' } | ForEach-Object { "$($_.type)|$($_.item)" })
    $missing = @($wantFail | Where-Object { $gotFail -notcontains $_ })
    $extra = @($gotFail | Where-Object { $wantFail -notcontains $_ })
    $types = @($res.results | ForEach-Object { $_.type } | Select-Object -Unique)
    $codeOk = if ($wantFail.Count) { $code -ne 0 } else { $code -eq 0 }
    $ok = $codeOk -and -not $missing.Count -and -not $extra.Count -and $res.aclChecked -and
    ($types -contains 'time') -and ($types -contains 'acl')
    Write-Host ("Mã thoát {0}; {1} mục, {2} FAIL -> bước {3}" -f $code, $res.total, $gotFail.Count,
        $(if ($ok) { 'ĐẠT' } else { 'KHÔNG ĐẠT' }))
    $missing | ForEach-Object { Write-Host "   lẽ ra FAIL mà không: $_" -ForegroundColor Red }
    $extra | ForEach-Object { Write-Host "   FAIL ngoài dự kiến: $_" -ForegroundColor Red }
    if (-not $res.aclChecked) { Write-Host '   verify không kiểm ACL (expected.json thiếu SID nguồn)' -ForegroundColor Red }
    if (-not $ok) { $script:fail++ }
}

Write-Host '== 1. Parse =='
foreach ($f in Get-ChildItem -LiteralPath $here -File | Where-Object { '.ps1', '.psd1' -contains $_.Extension }) {
    $tok = $null; $err = $null
    [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$err)
    $bom = ([IO.File]::ReadAllBytes($f.FullName)[0..2] -join ',') -eq '239,187,191'
    $ok = ($err.Count -eq 0) -and $bom
    if (-not $ok) { $fail++ }
    Write-Host ("{0,-20} {1}  lỗi parse: {2}  BOM UTF-8: {3}" -f $f.Name, $(if ($ok) { 'PASS' } else { 'FAIL' }), $err.Count, $bom)
    $err | ForEach-Object { Write-Host "   $_" }
}

# Danh sách test VM của Invoke-VmTests.ps1 khớp mã nguồn: tên có thật và có #[ignore]; file đọc theo
# CARGO_MANIFEST_DIR/env! thì khai Fixtures; mọi test #[ignore] ghi "VM"/"máy thật" đều có trong danh sách.
Write-Host "`n== 1b. vm-tests.psd1 khớp mã nguồn =="
$repo = Split-Path -Parent $here
# Trong VM (T0-8) thường chỉ chép thư mục testlab: không có mã nguồn thì bỏ qua bước này (CI luôn chạy đủ).
if (-not (Test-Path -LiteralPath (Join-Path $repo 'crates'))) {
    Write-Host 'Bỏ qua: không có mã nguồn cạnh testlab (bước này chạy ở CI và máy dev).' -ForegroundColor Yellow
} else {
    $vmList = Import-PowerShellDataFile (Join-Path $here 'vm-tests.psd1')
    $listed = @{}
    foreach ($t in @($vmList.Tests) + @($vmList.Manual)) {
        $leaf = ($t.Name -split '::')[-1]
        $listed[$leaf] = $true
        $src = Join-Path $repo ($t.Source -replace '/', '\')
        $why = $null
        if (-not (Test-Path -LiteralPath $src)) { $why = "không có file $($t.Source)" } else {
            $lines = [IO.File]::ReadAllLines($src)
            $i = -1
            for ($k = 0; $k -lt $lines.Count; $k++) { if ($lines[$k] -match "^\s*fn $leaf\s*\(") { $i = $k; break } }
            if ($i -lt 1) { $why = "không có fn $leaf trong $($t.Source)" }
            elseif (-not (@($lines[[Math]::Max(0, $i - 6)..($i - 1)]) -match '#\[ignore')) { $why = "fn $leaf không có #[ignore]" }
            elseif ($t.ContainsKey('Binary') -and -not $t.ContainsKey('Fixtures') -and
                ([IO.File]::ReadAllText($src) -match 'CARGO_MANIFEST_DIR|env!\(')) {
                $why = "$($t.Source) đọc file theo đường dẫn lúc biên dịch (CARGO_MANIFEST_DIR/env!): khai Fixtures"
            }
        }
        if ($t.ContainsKey('Fixtures')) {
            foreach ($fx in $t.Fixtures) { if (-not (Test-Path -LiteralPath (Join-Path $repo ($fx -replace '/', '\')))) { $why = "không có fixture $fx" } }
        }
        if ($why) { $fail++; Write-Host "   FAIL $($t.Name): $why" -ForegroundColor Red }
    }
    $roots = @('crates', 'apps\gui\src-tauri\src' | ForEach-Object { Join-Path $repo $_ } | Where-Object { Test-Path -LiteralPath $_ })
    foreach ($f in Get-ChildItem -LiteralPath $roots -Recurse -File -Filter *.rs) {
        $lines = [IO.File]::ReadAllLines($f.FullName)
        for ($k = 0; $k -lt $lines.Count; $k++) {
            if ($lines[$k] -notmatch '#\[ignore\s*=\s*"[^"]*(VM|máy thật)') { continue }
            for ($j = $k + 1; $j -le [Math]::Min($k + 5, $lines.Count - 1); $j++) {
                if ($lines[$j] -match '^\s*fn (\w+)') {
                    if (-not $listed.ContainsKey($Matches[1])) {
                        $fail++
                        Write-Host "   FAIL $($f.FullName.Substring($repo.Length + 1)): test $($Matches[1]) ghi cần VM/máy thật mà không có trong vm-tests.psd1" -ForegroundColor Red
                    }
                    break
                }
            }
        }
    }
    Write-Host ("vm-tests.psd1: {0} test tự động, {1} test làm tay" -f @($vmList.Tests).Count, @($vmList.Manual).Count)
}

$tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
$old = Join-Path ([IO.Path]::GetTempPath()) "tos-olduser-$tag"
$new = Join-Path ([IO.Path]::GetTempPath()) "tos-newuser-$tag"
# expected.json để ngoài hồ sơ giả: verify không được thấy nó như một file dữ liệu.
$expPath = Join-Path ([IO.Path]::GetTempPath()) "tos-expected-$tag.json"
$lock = $null
try {
    Write-Host "`n== 2. Seed vào $old =="
    & $ps -NoProfile -ExecutionPolicy Bypass -File "$here\seed-source.ps1" -Root $old -ExpectedPath $expPath -BigFileSizeMB $BigFileSizeMB
    if ($LASTEXITCODE -ne 0) { throw "seed-source.ps1 lỗi, mã $LASTEXITCODE" }
    $exp = [IO.File]::ReadAllText($expPath) | ConvertFrom-Json
    if ($exp.schema -ne 2 -or -not $exp.sourceUserSid -or -not $exp.sourceMachineSid) { throw 'expected.json thiếu schema 2 / SID nguồn' }
    if (@($exp.files | Where-Object { -not $_.modifiedFt -or -not $_.createdFt }).Count) { throw 'expected.json thiếu thời gian file' }
    # Giả "máy cũ" khác máy này: file do user hiện tại sở hữu được ghi là của user cũ giả.
    $realSid = $exp.sourceUserSid
    foreach ($f in @($exp.files)) { if ($f.owner -eq $realSid) { $f.owner = $FakeUserSid } }
    if (@($exp.files | Where-Object { $_.owner -eq 'S-1-5-32-544' }).Count -eq 0) { throw 'seed không có file do Administrators sở hữu' }
    if (@($exp.files | Where-Object { $_.owner -eq $FakeUserSid }).Count -eq 0) { throw 'seed không có file do user sở hữu' }
    $exp.sourceUserSid = $FakeUserSid
    $exp.sourceMachineSid = $FakeMachineSid
    [IO.File]::WriteAllText($expPath, ($exp | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))

    Write-Host "`n== 3. Verify cùng thư mục, không ánh xạ (mong PASS hết) =="
    Assert-Verify $old $expPath @()

    Write-Host "`n== 4. Giả lập chuyển $old -> $new, verify có ánh xạ (mong PASS hết) =="
    [IO.Directory]::Move($old, $new)
    $j = "$new\Documents\TOSTest\Application Data"
    [IO.Directory]::Delete($j, $false)
    New-Item -ItemType Junction -Path $j -Target "$new\Documents\TOSTest" | Out-Null
    $key = Get-Item -LiteralPath $RegKey
    foreach ($n in $key.GetValueNames()) {
        $kind = $key.GetValueKind($n).ToString()
        if ($kind -notin 'String', 'ExpandString', 'MultiString') { continue }
        $v = $key.GetValue($n, $null, 'DoNotExpandEnvironmentNames') -replace [regex]::Escape($old), $new
        New-ItemProperty -Path $RegKey -Name $n -PropertyType $kind -Value $v -Force | Out-Null
    }
    [Environment]::SetEnvironmentVariable('TOS_TEST_DIR', "$new\Documents\TOSTest", 'User')
    Assert-Verify $new $expPath @()

    Write-Host "`n== 5. Làm hỏng 8 mục, verify lại (mong FAIL đúng 8 mục đó, mã khác 0) =="
    Remove-Item -LiteralPath "$new\Documents\TOSTest\report.txt"
    # Khóa độc quyền: verify (tiến trình khác) gặp lỗi IO khi băm file này và phải đi tiếp.
    $lock = [IO.File]::Open("$new\Pictures\TOSTest\photo-001.bin", 'Open', 'Read', 'None')
    [IO.File]::SetLastWriteTimeUtc("$new\Desktop\ghi-chu.txt", [DateTime]::UtcNow)
    $aclFile = "$new\Documents\TOSTest\empty.txt"
    $acl = Get-Acl -LiteralPath $aclFile
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (
                (New-Object Security.Principal.SecurityIdentifier $FakeUserSid), 'Read', 'Allow')))
    Set-Acl -LiteralPath $aclFile -AclObject $acl
    # Chủ sở hữu sai: file của user thành của Administrators, file của Administrators thành của user.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($o in @(@("$new\Documents\TOSTest\a\b\c\d\e\deep.txt", 'S-1-5-32-544'),
            @("$new\Documents\TOSTest\admin-owned.txt", $me.Value))) {
        $sec = New-Object Security.AccessControl.FileSecurity
        $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier $o[1]))
        [IO.File]::SetAccessControl($o[0], $sec)
    }
    Remove-Item -LiteralPath "$new\Documents\TOSTest\ads.txt" -Stream 'tos.meta'
    Set-ItemProperty -Path $RegKey -Name Count -Value 7 -Type DWord
    Assert-Verify $new $expPath @(
        'file|Documents\TOSTest\report.txt',
        'file|Pictures\TOSTest\photo-001.bin',
        'time|Desktop\ghi-chu.txt',
        'acl|Documents\TOSTest\empty.txt',
        'acl|Documents\TOSTest\a\b\c\d\e\deep.txt',
        'acl|Documents\TOSTest\admin-owned.txt',
        'ads|Documents\TOSTest\ads.txt:tos.meta',
        'registry|HKCU:\Software\TOSTest\Count'
    )
} finally {
    if ($lock) { $lock.Dispose() }
    Remove-Item -Path $RegKey -Recurse -ErrorAction SilentlyContinue
    'TOS_TEST_DIR', 'TOS_TEST_TEXT' | ForEach-Object { [Environment]::SetEnvironmentVariable($_, $null, 'User') }
    # rd /s không đi theo junction và chịu được đường dẫn > 260 ký tự; Directory.Delete của .NET Framework thì không.
    foreach ($d in $old, $new) { if (Test-Path -LiteralPath $d) { cmd /c rd /s /q "\\?\$d" } }
    foreach ($f in $expPath, "$old-verify-result.json", "$new-verify-result.json") {
        Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    }
}

if ($fail) { Write-Host "`nTỰ KIỂM TRA: FAIL ($fail bước sai)" -ForegroundColor Red; exit 1 }
Write-Host "`nTỰ KIỂM TRA: PASS" -ForegroundColor Green
exit 0
