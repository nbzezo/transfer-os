<#
.SYNOPSIS
  Tự kiểm tra testlab trên máy dev (không cần VM):
    1. parse mọi script + có BOM UTF-8 (PowerShell 5.1 đọc file không BOM theo ANSI, hỏng tên tiếng Việt);
    2. seed vào thư mục tạm;
    3. verify cùng thư mục, không ánh xạ -> phải PASS;
    4. giả lập chuyển sang hồ sơ khác tên (đổi tên thư mục, đổi đường dẫn trong registry/biến môi trường,
       tạo lại junction) -> verify với ánh xạ cũ -> mới phải PASS;
    5. xóa 1 file, gỡ 1 ADS, sửa 1 giá trị registry -> verify phải FAIL, mã thoát khác 0.
  Ghi tạm HKCU\Software\TOSTest và biến TOS_TEST_* của người đang chạy, xóa lại khi xong.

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

function Invoke-Verify([string]$root, [int]$wantExit) {
    & $ps -NoProfile -ExecutionPolicy Bypass -File "$here\verify-target.ps1" -Root $root
    $ok = if ($wantExit -eq 0) { $LASTEXITCODE -eq 0 } else { $LASTEXITCODE -ne 0 }
    Write-Host ("Mã thoát: {0} -> bước {1}" -f $LASTEXITCODE, $(if ($ok) { 'ĐẠT' } else { 'KHÔNG ĐẠT' }))
    if (-not $ok) { $script:fail++ }
}

Write-Host '== 1. Parse =='
foreach ($f in Get-ChildItem -LiteralPath $here -Filter *.ps1) {
    $tok = $null; $err = $null
    [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$err)
    $bom = ([IO.File]::ReadAllBytes($f.FullName)[0..2] -join ',') -eq '239,187,191'
    $ok = ($err.Count -eq 0) -and $bom
    if (-not $ok) { $fail++ }
    Write-Host ("{0,-20} {1}  lỗi parse: {2}  BOM UTF-8: {3}" -f $f.Name, $(if ($ok) { 'PASS' } else { 'FAIL' }), $err.Count, $bom)
    $err | ForEach-Object { Write-Host "   $_" }
}

$tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
$old = Join-Path ([IO.Path]::GetTempPath()) "tos-olduser-$tag"
$new = Join-Path ([IO.Path]::GetTempPath()) "tos-newuser-$tag"
try {
    Write-Host "`n== 2. Seed vào $old =="
    & $ps -NoProfile -ExecutionPolicy Bypass -File "$here\seed-source.ps1" -Root $old -BigFileSizeMB $BigFileSizeMB
    if ($LASTEXITCODE -ne 0) { throw "seed-source.ps1 lỗi, mã $LASTEXITCODE" }

    Write-Host "`n== 3. Verify cùng thư mục, không ánh xạ (mong PASS) =="
    Invoke-Verify $old 0

    Write-Host "`n== 4. Giả lập chuyển $old -> $new, verify có ánh xạ (mong PASS) =="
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
    Invoke-Verify $new 0

    Write-Host "`n== 5. Xóa 1 file, gỡ 1 ADS, sửa 1 registry, verify lại (mong FAIL, mã khác 0) =="
    Remove-Item -LiteralPath "$new\Documents\TOSTest\report.txt"
    Remove-Item -LiteralPath "$new\Documents\TOSTest\ads.txt" -Stream 'tos.meta'
    Set-ItemProperty -Path $RegKey -Name Count -Value 7 -Type DWord
    Invoke-Verify $new 1
} finally {
    Remove-Item -Path $RegKey -Recurse -ErrorAction SilentlyContinue
    'TOS_TEST_DIR', 'TOS_TEST_TEXT' | ForEach-Object { [Environment]::SetEnvironmentVariable($_, $null, 'User') }
    # rd /s không đi theo junction và chịu được đường dẫn > 260 ký tự; Directory.Delete của .NET Framework thì không.
    foreach ($d in $old, $new) { if (Test-Path -LiteralPath $d) { cmd /c rd /s /q "\\?\$d" } }
}

if ($fail) { Write-Host "`nTỰ KIỂM TRA: FAIL ($fail bước sai)" -ForegroundColor Red; exit 1 }
Write-Host "`nTỰ KIỂM TRA: PASS" -ForegroundColor Green
