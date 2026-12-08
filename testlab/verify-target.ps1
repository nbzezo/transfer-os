<#
.SYNOPSIS
  Kiểm tra máy đích sau khi chuyển. Chạy TRONG VM đích (TOS-DST), tài khoản newuser.

.DESCRIPTION
  Đọc expected.json do seed-source.ps1 sinh, ánh xạ hồ sơ cũ (sourceProfile) sang hồ sơ mới (-Root),
  rồi kiểm tra: băm SHA-256 và thuộc tính chỉ đọc của từng file, băm từng ADS, junction (vẫn là junction,
  trỏ đúng đích đã đổi đường dẫn), giá trị registry và biến môi trường người dùng (đường dẫn cũ -> mới).
  In bảng PASS/FAIL, ghi verify-result.json, thoát mã 1 nếu có mục FAIL.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\verify-target.ps1
  powershell -ExecutionPolicy Bypass -File .\verify-target.ps1 -ExpectedPath D:\expected.json
#>
[CmdletBinding()]
param(
    [string]$Root = $env:USERPROFILE,
    # Mặc định lấy bản expected.json đã được chuyển sang Desktop của máy đích.
    [string]$ExpectedPath,
    [string]$ResultPath
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$Root = [IO.Path]::GetFullPath($Root).TrimEnd('\')
if (-not $ExpectedPath) { $ExpectedPath = "$Root\Desktop\expected.json" }
if (-not $ResultPath) { $ResultPath = "$Root\Desktop\verify-result.json" }
$utf8 = New-Object Text.UTF8Encoding $false

$exp = [IO.File]::ReadAllText($ExpectedPath) | ConvertFrom-Json
if ($exp.schema -ne 1) { throw "expected.json schema $($exp.schema) không hỗ trợ" }
$OldProfile = ([string]$exp.sourceProfile).TrimEnd('\')
$NewProfile = $Root

# Đổi tiền tố hồ sơ cũ -> mới, không khớp nhầm 'C:\Users\old' trong 'C:\Users\old2'.
function Convert-ProfilePath([string]$s) {
    if ($OldProfile -ieq $NewProfile) { return $s }
    [regex]::Replace($s, [regex]::Escape($OldProfile) + '(?![\w.-])', $NewProfile.Replace('$', '$$'), 'IgnoreCase')
}

function Get-LongPath([string]$rel) { '\\?\' + "$NewProfile\$rel" }

function Get-Sha256Bytes([byte[]]$bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLower() } finally { $sha.Dispose() }
}

function Get-Sha256File([string]$path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    try { [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '').ToLower() } finally { $fs.Dispose(); $sha.Dispose() }
}

# Đưa giá trị registry về chuỗi để so sánh: Binary -> hex, MultiString -> nối bằng xuống dòng.
function Format-RegValue([string]$kind, $value) {
    switch ($kind) {
        'Binary' { if ($value -is [string]) { return $value } return [BitConverter]::ToString([byte[]]$value).Replace('-', '') }
        'MultiString' { return (@($value) -join "`n") }
        default { return [string]$value }
    }
}

$results = New-Object Collections.ArrayList
function Add-Result([string]$type, [string]$item, [bool]$ok, [string]$detail) {
    [void]$results.Add([pscustomobject][ordered]@{
            type   = $type
            item   = $item
            status = $(if ($ok) { 'PASS' } else { 'FAIL' })
            detail = $detail
        })
}

# --- File ---
foreach ($f in @($exp.files)) {
    $p = Get-LongPath $f.path
    if (-not [IO.File]::Exists($p)) { Add-Result 'file' $f.path $false 'thiếu file'; continue }
    $h = Get-Sha256File $p
    $ro = ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReadOnly) -ne 0
    if ($h -ne $f.sha256) { Add-Result 'file' $f.path $false "băm khác: $h" }
    elseif ($f.readOnly -and -not $ro) { Add-Result 'file' $f.path $false 'mất thuộc tính chỉ đọc' }
    else { Add-Result 'file' $f.path $true '' }
}

# --- Alternate data stream ---
foreach ($s in @($exp.streams)) {
    $label = "$($s.path):$($s.stream)"
    try {
        $bytes = Get-Content -LiteralPath "$NewProfile\$($s.path)" -Stream $s.stream -Encoding Byte -Raw
    } catch { Add-Result 'ads' $label $false 'thiếu luồng ADS'; continue }
    if ($null -eq $bytes) { $bytes = New-Object byte[] 0 }
    $h = Get-Sha256Bytes $bytes
    Add-Result 'ads' $label ($h -eq $s.sha256) $(if ($h -ne $s.sha256) { "băm khác: $h" } else { '' })
}

# --- Junction ---
foreach ($j in @($exp.junctions)) {
    $it = Get-Item -LiteralPath "$NewProfile\$($j.path)" -Force -ErrorAction SilentlyContinue
    $want = "$NewProfile\$($j.target)"
    if (-not $it) { Add-Result 'junction' $j.path $false 'thiếu junction'; continue }
    if (-not ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Add-Result 'junction' $j.path $false 'là thư mục thường (đã chép xuyên junction?)'; continue
    }
    $got = ([string]@($it.Target)[0]).TrimEnd('\')
    Add-Result 'junction' $j.path ($got -ieq $want) $(if ($got -ine $want) { "trỏ tới '$got', cần '$want'" } else { '' })
}

# --- Registry ---
foreach ($r in @($exp.registry)) {
    $label = "$($r.key)\$($r.name)"
    $key = Get-Item -LiteralPath $r.key -ErrorAction SilentlyContinue
    if (-not $key -or ($key.GetValueNames() -notcontains $r.name)) { Add-Result 'registry' $label $false 'thiếu giá trị'; continue }
    $kind = $key.GetValueKind($r.name).ToString()
    if ($kind -ne $r.kind) { Add-Result 'registry' $label $false "kiểu $kind, cần $($r.kind)"; continue }
    $want = Format-RegValue $r.kind $r.value
    if ($r.kind -in 'String', 'ExpandString', 'MultiString') { $want = Convert-ProfilePath $want }
    $got = Format-RegValue $kind $key.GetValue($r.name, $null, 'DoNotExpandEnvironmentNames')
    Add-Result 'registry' $label ($got -ceq $want) $(if ($got -cne $want) { "là '$got', cần '$want'" } else { '' })
}

# --- Biến môi trường người dùng ---
foreach ($e in @($exp.envVars)) {
    $got = [Environment]::GetEnvironmentVariable($e.name, 'User')
    $want = Convert-ProfilePath $e.value
    if ($null -eq $got) { Add-Result 'env' $e.name $false 'thiếu biến'; continue }
    Add-Result 'env' $e.name ($got -ceq $want) $(if ($got -cne $want) { "là '$got', cần '$want'" } else { '' })
}

# --- Báo cáo ---
$failed = @($results | Where-Object { $_.status -eq 'FAIL' })
$results | Format-Table -AutoSize -Wrap @(
    @{ Label = 'Loại'; Expression = { $_.type } },
    @{ Label = 'Mục'; Expression = { if ($_.item.Length -gt 70) { '...' + $_.item.Substring($_.item.Length - 67) } else { $_.item } } },
    @{ Label = 'Kết quả'; Expression = { $_.status } },
    @{ Label = 'Chi tiết'; Expression = { $_.detail } }
) | Out-String -Width 220 | Write-Host

$summary = [ordered]@{
    pass           = ($failed.Count -eq 0)
    total          = $results.Count
    failed         = $failed.Count
    sourceProfile  = $OldProfile
    targetProfile  = $NewProfile
    expectedPath   = $ExpectedPath
    results        = $results
}
[IO.File]::WriteAllText($ResultPath, ($summary | ConvertTo-Json -Depth 4), $utf8)

if ($failed.Count -gt 0) {
    Write-Host "FAIL: $($failed.Count)/$($results.Count) mục sai. Chi tiết: $ResultPath" -ForegroundColor Red
    exit 1
}
Write-Host "PASS: tất cả $($results.Count) mục khớp. Chi tiết: $ResultPath" -ForegroundColor Green
exit 0
