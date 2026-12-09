<#
.SYNOPSIS
  Kiểm tra máy đích sau khi chuyển. Chạy TRONG VM đích (TOS-DST), tài khoản đích (newuser hoặc olduser).

.DESCRIPTION
  Đọc expected.json do seed-source.ps1 sinh, ánh xạ hồ sơ cũ (sourceProfile) sang hồ sơ mới (-Root),
  rồi kiểm tra:
    file      băm SHA-256 và thuộc tính chỉ đọc;
    time      thời gian tạo và sửa (expected.json schema 2);
    acl       chủ sở hữu và ACE: có SID user đích, không còn SID của máy/user cũ; file của user cũ phải
              thuộc user đích, file của Administrators/SYSTEM/TrustedInstaller giữ nguyên chủ (schema 2, T1-4);
    ads       băm từng alternate data stream;
    junction  vẫn là junction và trỏ đúng đích đã đổi đường dẫn;
    registry  giá trị dưới HKCU (đường dẫn cũ -> mới);
    env       biến môi trường người dùng (đường dẫn cũ -> mới).
  Một mục lỗi (file bị khóa, lỗi IO, không đọc được ACL) chỉ làm mục đó FAIL, không dừng cả lượt.
  In bảng PASS/FAIL, ghi verify-result.json, thoát mã 1 nếu có mục FAIL.

.PARAMETER TargetUserSid
  SID user đích phải có trong ACL file (mặc định: user đang chạy script).

.PARAMETER TimeToleranceSeconds
  Lệch tối đa cho thời gian tạo/sửa. Bản chuyển đúng giữ nguyên FILETIME nên mặc định 1 giây là đủ rộng.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\verify-target.ps1
  powershell -ExecutionPolicy Bypass -File .\verify-target.ps1 -ExpectedPath D:\expected.json
#>
[CmdletBinding()]
param(
    [string]$Root = $env:USERPROFILE,
    # Mặc định lấy bản expected.json đã được chuyển sang Desktop của máy đích.
    [string]$ExpectedPath,
    [string]$ResultPath,
    [string]$TargetUserSid,
    [double]$TimeToleranceSeconds = 1
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$Root = [IO.Path]::GetFullPath($Root).TrimEnd('\')
if (-not $ExpectedPath) { $ExpectedPath = "$Root\Desktop\expected.json" }
if (-not $ResultPath) { $ResultPath = "$Root\Desktop\verify-result.json" }
$utf8 = New-Object Text.UTF8Encoding $false

$exp = [IO.File]::ReadAllText($ExpectedPath) | ConvertFrom-Json
if ($exp.schema -notin 1, 2) { throw "expected.json schema $($exp.schema) không hỗ trợ" }
$OldProfile = ([string]$exp.sourceProfile).TrimEnd('\')
$NewProfile = $Root

# Thuộc tính tùy chọn (schema 2) mà không vấp Set-StrictMode khi đọc expected.json schema 1.
function Get-Prop($obj, [string]$name) {
    if ($null -ne $obj -and $obj.PSObject.Properties.Name -contains $name) { return $obj.$name }
    $null
}

# --- SID cho kiểm ACL ---
$Sid = [Security.Principal.SecurityIdentifier]
$NewUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
if ($TargetUserSid) { $NewUserSid = New-Object Security.Principal.SecurityIdentifier $TargetUserSid }
$OldUserSid = Get-Prop $exp 'sourceUserSid'
$OldMachineSid = Get-Prop $exp 'sourceMachineSid'
$checkAcl = [bool]$OldUserSid
# Cùng máy (tự kiểm tra trên máy dev): SID máy cũ cũng là SID máy này, không coi là SID lạ.
$sameMachine = $checkAcl -and $OldMachineSid -and $NewUserSid.AccountDomainSid -and
($NewUserSid.AccountDomainSid.Value -ieq $OldMachineSid)

# Chủ sở hữu hệ thống, giống nhau trên mọi máy: Administrators, SYSTEM, TrustedInstaller.
$KeepOwnerSids = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

# SID "còn của máy cũ": user cũ (khi khác user đích) hoặc bất kỳ tài khoản nào thuộc máy cũ.
function Test-StaleSid([Security.Principal.SecurityIdentifier]$s) {
    if ($s -eq $NewUserSid) { return $false }
    if ($s.Value -ieq $OldUserSid) { return $true }
    if (-not $sameMachine -and $OldMachineSid -and $s.AccountDomainSid -and ($s.AccountDomainSid.Value -ieq $OldMachineSid)) {
        return $true
    }
    $false
}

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

function Format-FileTime([int64]$ft) { [DateTime]::FromFileTimeUtc($ft).ToString('yyyy-MM-dd HH:mm:ss.fffffff') + 'Z' }

$results = New-Object Collections.ArrayList
function Add-Result([string]$type, [string]$item, [bool]$ok, [string]$detail) {
    [void]$results.Add([pscustomobject][ordered]@{
            type   = $type
            item   = $item
            status = $(if ($ok) { 'PASS' } else { 'FAIL' })
            detail = $detail
        })
}

# Chạy một phép kiểm; lỗi bất ngờ (IO, quyền...) thành dòng FAIL của đúng mục đó rồi đi tiếp.
function Invoke-Check([string]$type, [string]$item, [scriptblock]$check) {
    try { & $check } catch {
        $msg = $_.Exception.Message
        if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
        Add-Result $type $item $false "lỗi đọc: $msg"
    }
}

function Test-FileTimes($f, [string]$p) {
    $wantC = Get-Prop $f 'createdFt'; $wantM = Get-Prop $f 'modifiedFt'
    if ($null -eq $wantC -or $null -eq $wantM) { return }
    $gotC = [IO.File]::GetCreationTimeUtc($p).ToFileTimeUtc()
    $gotM = [IO.File]::GetLastWriteTimeUtc($p).ToFileTimeUtc()
    $tol = [int64]($TimeToleranceSeconds * 1e7)
    $bad = @()
    if ([Math]::Abs($gotM - [int64]$wantM) -gt $tol) { $bad += "sửa $(Format-FileTime $gotM), cần $(Format-FileTime $wantM)" }
    if ([Math]::Abs($gotC - [int64]$wantC) -gt $tol) { $bad += "tạo $(Format-FileTime $gotC), cần $(Format-FileTime $wantC)" }
    Add-Result 'time' $f.path ($bad.Count -eq 0) ($bad -join '; ')
}

function Test-FileAcl($f, [string]$p) {
    if (-not $checkAcl) { return }
    $sec = New-Object Security.AccessControl.FileSecurity $p, ([Security.AccessControl.AccessControlSections]'Owner, Access')
    $owner = $sec.GetOwner($Sid)
    $sids = @($owner) + @($sec.GetAccessRules($true, $true, $Sid) | ForEach-Object { $_.IdentityReference })
    $stale = @($sids | Where-Object { Test-StaleSid $_ } | ForEach-Object { $_.Value } | Select-Object -Unique)
    $hasNew = @($sids | Where-Object { $_ -eq $NewUserSid }).Count -gt 0
    $bad = @()
    if ($stale.Count) { $bad += "còn SID máy cũ: $($stale -join ', ')" }
    if (-not $hasNew) { $bad += "không có SID user đích $($NewUserSid.Value)" }
    # Chủ sở hữu: file của user cũ phải thuộc user đích (Administrators/SYSTEM cũng sai);
    # file vốn của Administrators/SYSTEM/TrustedInstaller phải giữ nguyên chủ đó.
    $wantOwner = Get-Prop $f 'owner'
    if ($wantOwner) {
        if ($wantOwner -ieq $OldUserSid) {
            if ($owner -ne $NewUserSid) { $bad += "chủ sở hữu phải là user đích $($NewUserSid.Value)" }
        } elseif ($KeepOwnerSids -contains $wantOwner) {
            if ($owner.Value -ine $wantOwner) { $bad += "chủ sở hữu phải giữ nguyên $wantOwner" }
        }
    }
    if ($bad.Count) { $bad += "chủ sở hữu hiện là $($owner.Value)" }
    Add-Result 'acl' $f.path ($bad.Count -eq 0) ($bad -join '; ')
}

# --- File ---
foreach ($f in @($exp.files)) {
    $p = Get-LongPath $f.path
    if (-not [IO.File]::Exists($p)) { Add-Result 'file' $f.path $false 'thiếu file'; continue }
    Invoke-Check 'file' $f.path {
        $h = Get-Sha256File $p
        $ro = ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReadOnly) -ne 0
        if ($h -ne $f.sha256) { Add-Result 'file' $f.path $false "băm khác: $h" }
        elseif ($f.readOnly -and -not $ro) { Add-Result 'file' $f.path $false 'mất thuộc tính chỉ đọc' }
        else { Add-Result 'file' $f.path $true '' }
    }
    Invoke-Check 'time' $f.path { Test-FileTimes $f $p }
    Invoke-Check 'acl' $f.path { Test-FileAcl $f $p }
}

# --- Alternate data stream ---
foreach ($s in @($exp.streams)) {
    $label = "$($s.path):$($s.stream)"
    $bytes = $null
    try {
        $bytes = Get-Content -LiteralPath "$NewProfile\$($s.path)" -Stream $s.stream -Encoding Byte -Raw
    } catch { Add-Result 'ads' $label $false 'thiếu luồng ADS'; continue }
    if ($null -eq $bytes) { $bytes = New-Object byte[] 0 }
    $h = Get-Sha256Bytes $bytes
    Add-Result 'ads' $label ($h -eq $s.sha256) $(if ($h -ne $s.sha256) { "băm khác: $h" } else { '' })
}

# --- Junction ---
foreach ($j in @($exp.junctions)) {
    Invoke-Check 'junction' $j.path {
        $it = Get-Item -LiteralPath "$NewProfile\$($j.path)" -Force -ErrorAction SilentlyContinue
        $want = "$NewProfile\$($j.target)"
        if (-not $it) { Add-Result 'junction' $j.path $false 'thiếu junction'; return }
        if (-not ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Add-Result 'junction' $j.path $false 'là thư mục thường (đã chép xuyên junction?)'; return
        }
        $got = ([string]@($it.Target)[0]).TrimEnd('\')
        Add-Result 'junction' $j.path ($got -ieq $want) $(if ($got -ine $want) { "trỏ tới '$got', cần '$want'" } else { '' })
    }
}

# --- Registry ---
foreach ($r in @($exp.registry)) {
    $label = "$($r.key)\$($r.name)"
    Invoke-Check 'registry' $label {
        $key = Get-Item -LiteralPath $r.key -ErrorAction SilentlyContinue
        if (-not $key -or ($key.GetValueNames() -notcontains $r.name)) { Add-Result 'registry' $label $false 'thiếu giá trị'; return }
        $kind = $key.GetValueKind($r.name).ToString()
        if ($kind -ne $r.kind) { Add-Result 'registry' $label $false "kiểu $kind, cần $($r.kind)"; return }
        $want = Format-RegValue $r.kind $r.value
        if ($r.kind -in 'String', 'ExpandString', 'MultiString') { $want = Convert-ProfilePath $want }
        $got = Format-RegValue $kind $key.GetValue($r.name, $null, 'DoNotExpandEnvironmentNames')
        Add-Result 'registry' $label ($got -ceq $want) $(if ($got -cne $want) { "là '$got', cần '$want'" } else { '' })
    }
}

# --- Biến môi trường người dùng ---
foreach ($e in @($exp.envVars)) {
    Invoke-Check 'env' $e.name {
        $got = [Environment]::GetEnvironmentVariable($e.name, 'User')
        $want = Convert-ProfilePath $e.value
        if ($null -eq $got) { Add-Result 'env' $e.name $false 'thiếu biến'; return }
        Add-Result 'env' $e.name ($got -ceq $want) $(if ($got -cne $want) { "là '$got', cần '$want'" } else { '' })
    }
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
    pass          = ($failed.Count -eq 0)
    total         = $results.Count
    failed        = $failed.Count
    sourceProfile = $OldProfile
    targetProfile = $NewProfile
    targetUserSid = $NewUserSid.Value
    aclChecked    = $checkAcl
    expectedPath  = $ExpectedPath
    results       = $results
}
[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($ResultPath))
[IO.File]::WriteAllText($ResultPath, ($summary | ConvertTo-Json -Depth 4), $utf8)

if ($failed.Count -gt 0) {
    Write-Host "FAIL: $($failed.Count)/$($results.Count) mục sai. Chi tiết: $ResultPath" -ForegroundColor Red
    exit 1
}
Write-Host "PASS: tất cả $($results.Count) mục khớp. Chi tiết: $ResultPath" -ForegroundColor Green
exit 0
