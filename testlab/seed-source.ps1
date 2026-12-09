<#
.SYNOPSIS
  Sinh dữ liệu mẫu có băm biết trước trong hồ sơ người dùng. Chạy TRONG VM nguồn (TOS-SRC), tài khoản olduser.

.DESCRIPTION
  Tạo file (thư mục lồng nhau, đường dẫn > 260 ký tự, ADS, file chỉ đọc, tên tiếng Việt, file lớn),
  junction vòng lặp kiểu 'Application Data', giá trị registry dưới HKCU\Software\TOSTest và
  biến môi trường người dùng; rồi ghi expected.json (đường dẫn tương đối -> SHA-256, registry, biến môi trường).
  Nội dung cố định, chạy lại cho cùng kết quả.

.PARAMETER Root
  Gốc hồ sơ người dùng (mặc định %USERPROFILE%). Đặt thư mục tạm để tự kiểm tra trên máy dev.
  Registry và biến môi trường vẫn ghi vào HKCU của người đang chạy.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\seed-source.ps1
  powershell -ExecutionPolicy Bypass -File .\seed-source.ps1 -Root $env:TEMP\tos-seed -BigFileSizeMB 8
#>
[CmdletBinding()]
param(
    [string]$Root = $env:USERPROFILE,
    [string]$ExpectedPath,
    [int]$BigFileSizeMB = 2048
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

# Không có -Root là ghi thẳng vào hồ sơ thật: chỉ cho phép trong VM TOS-SRC (tên do dịch vụ Hyper-V Data Exchange ghi).
if (-not $PSBoundParameters.ContainsKey('Root')) {
    $vm = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
    if (-not $vm -or -not ($vm.PSObject.Properties.Name -contains 'VirtualMachineName') -or $vm.VirtualMachineName -ne 'TOS-SRC') {
        throw "Chỉ chạy không có -Root trong VM TOS-SRC. Trên máy khác hãy truyền -Root <thư mục tạm>."
    }
}

# File mẫu do Administrators sở hữu (kiểm chủ sở hữu được giữ nguyên) chỉ đặt được khi có quyền admin.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Cần chạy quyền admin (PowerShell Direct bằng tài khoản admin, hoặc cửa sổ admin): seed đặt chủ sở hữu file."
}
$MeSid = $identity.User
$AdminsSid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'

$Root =[IO.Path]::GetFullPath($Root).TrimEnd('\')
if ($Root.StartsWith('\\')) { throw "Root phải là ổ đĩa cục bộ, không phải UNC: $Root" }
if (-not $ExpectedPath) { $ExpectedPath = "$Root\Desktop\expected.json" }
$RegKey = 'HKCU:\Software\TOSTest'
$utf8 = New-Object Text.UTF8Encoding $false

# Tiền tố \\?\ để .NET đọc/ghi được đường dẫn > 260 ký tự trên PowerShell 5.1.
function Get-LongPath([string]$rel) { '\\?\' + "$Root\$rel" }

function Get-Sha256Bytes([byte[]]$bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLower() } finally { $sha.Dispose() }
}

function Get-Sha256File([string]$path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    try { [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '').ToLower() } finally { $fs.Dispose(); $sha.Dispose() }
}

# Byte giả ngẫu nhiên cố định theo seed: lặp mẫu 4093 byte (số nguyên tố để không khớp biên khối).
function New-Pattern([int]$size, [int]$seed) {
    $b = New-Object byte[] $size
    $n = [Math]::Min($size, 4093)
    for ($i = 0; $i -lt $n; $i++) { $b[$i] = [byte](($i * 31 + $seed * 7 + ($i -shr 3)) % 256) }
    for ($o = $n; $o -lt $size; $o += $n) { [Array]::Copy($b, 0, $b, $o, [Math]::Min($n, $size - $o)) }
    , $b
}

function Format-RegValue([string]$kind, $value) {
    switch ($kind) {
        'Binary' { return [BitConverter]::ToString([byte[]]$value).Replace('-', '') }
        'MultiString' { return , @($value) }
        default { return $value }
    }
}

$files = New-Object Collections.ArrayList
$streams = New-Object Collections.ArrayList
$junctions = New-Object Collections.ArrayList

function Initialize-Target([string]$p) {
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($p))
    # Chạy lại: file chỉ đọc của lần trước phải gỡ thuộc tính mới ghi đè được.
    if ([IO.File]::Exists($p)) { [IO.File]::SetAttributes($p, 'Normal') }
}

# Thời gian tạo/sửa cố định, cách xa "bây giờ": bản chuyển không giữ thời gian sẽ lộ ra ngay.
$TimeBase = New-Object DateTime 2021, 3, 4, 5, 6, 7, ([DateTimeKind]::Utc)

# Chỉ đổi phần chủ sở hữu (FileSecurity mới chỉ ghi phần đã đặt), giữ nguyên DACL kế thừa.
function Set-FileOwner([string]$p, [Security.Principal.SecurityIdentifier]$sid) {
    $sec = New-Object Security.AccessControl.FileSecurity
    $sec.SetOwner($sid)
    [IO.File]::SetAccessControl($p, $sec)
}

function Get-FileOwner([string]$p) {
    (New-Object Security.AccessControl.FileSecurity $p, ([Security.AccessControl.AccessControlSections]::Owner)).GetOwner(
        [Security.Principal.SecurityIdentifier]).Value
}

# Chủ sở hữu: user đang chạy (mặc định; tiến trình admin không đặt thì Windows gán Administrators)
# hoặc Administrators (-AdminOwned) như file do bộ cài/hệ thống tạo trong hồ sơ.
function Add-FileRecord([string]$rel, [switch]$ReadOnly, [switch]$AdminOwned) {
    $p = Get-LongPath $rel
    # Đặt thời gian trước thuộc tính chỉ đọc (.NET mở file để ghi khi đặt thời gian).
    $modified = $TimeBase.AddMinutes($files.Count)
    [IO.File]::SetCreationTimeUtc($p, $modified.AddDays(-1))
    [IO.File]::SetLastWriteTimeUtc($p, $modified)
    Set-FileOwner $p $(if ($AdminOwned) { $AdminsSid } else { $MeSid })
    if ($ReadOnly) { [IO.File]::SetAttributes($p, 'ReadOnly') }
    # Mọi giá trị đọc lại từ đĩa, không lấy từ thứ vừa ghi.
    [void]$files.Add([ordered]@{
            path       = $rel
            sha256     = Get-Sha256File $p
            size       = (New-Object IO.FileInfo $p).Length
            readOnly   = ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReadOnly) -ne 0
            createdFt  = [IO.File]::GetCreationTimeUtc($p).ToFileTimeUtc()
            modifiedFt = [IO.File]::GetLastWriteTimeUtc($p).ToFileTimeUtc()
            owner      = Get-FileOwner $p
        })
}

function Write-SeedFile([string]$rel, [byte[]]$bytes, [switch]$ReadOnly, [switch]$AdminOwned) {
    $p = Get-LongPath $rel
    Initialize-Target $p
    [IO.File]::WriteAllBytes($p, $bytes)
    Add-FileRecord $rel -ReadOnly:$ReadOnly -AdminOwned:$AdminOwned
}

function Write-SeedText([string]$rel, [string]$text, [switch]$ReadOnly, [switch]$AdminOwned) {
    Write-SeedFile $rel $utf8.GetBytes($text) -ReadOnly:$ReadOnly -AdminOwned:$AdminOwned
}

function Write-SeedStream([string]$rel, [string]$stream, [string]$text) {
    $bytes = $utf8.GetBytes($text)
    Set-Content -LiteralPath "$Root\$rel" -Stream $stream -Value $bytes -Encoding Byte
    # Băm bản đọc lại từ đĩa: Set-Content ghi sai (thêm xuống dòng, đổi mã hóa) phải lộ ngay ở đây.
    $disk = Get-Content -LiteralPath "$Root\$rel" -Stream $stream -Encoding Byte -Raw
    if ($null -eq $disk) { $disk = New-Object byte[] 0 }
    if ((Get-Sha256Bytes $disk) -ne (Get-Sha256Bytes $bytes)) { throw "ADS $rel`:$stream đọc lại khác dữ liệu đã ghi" }
    [void]$streams.Add([ordered]@{ path = $rel; stream = $stream; sha256 = Get-Sha256Bytes $disk })
    # Ghi ADS đổi thời gian sửa của file: đặt lại đúng giá trị đã ghi trong expected.
    $rec = @($files | Where-Object { $_.path -eq $rel })
    if ($rec.Count -eq 1) {
        $p = Get-LongPath $rel
        [IO.File]::SetLastWriteTimeUtc($p, [DateTime]::FromFileTimeUtc($rec[0].modifiedFt))
        [IO.File]::SetCreationTimeUtc($p, [DateTime]::FromFileTimeUtc($rec[0].createdFt))
    }
}

# --- File thường, thư mục lồng nhau ---
Write-SeedText 'Desktop\ghi-chu.txt' "Ghi chú trên Desktop`r`nDòng 2`r`n"
Write-SeedText 'Documents\TOSTest\report.txt' ("Báo cáo mẫu`r`n" * 50)
Write-SeedText 'Documents\TOSTest\a\b\c\d\e\deep.txt' 'Thư mục lồng 5 cấp'
Write-SeedFile 'Documents\TOSTest\empty.txt' (New-Object byte[] 0)
Write-SeedFile 'Pictures\TOSTest\photo-001.bin' (New-Pattern 65536 1)
Write-SeedFile 'Pictures\TOSTest\photo-002.bin' (New-Pattern 300000 2)

# --- Tên Unicode tiếng Việt ---
Write-SeedText 'Documents\Tài liệu\Báo cáo tháng 12 – đặc biệt.txt' 'Nội dung: Đường, Ước, Ở, Ữ, Ỹ'
Write-SeedFile 'Pictures\Ảnh chụp màn hình\Ảnh 01 — Hà Nội.bin' (New-Pattern 12345 3)
Write-SeedText 'Downloads\Thư mục tải về\hướng dẫn sử dụng.txt' 'Tải về từ mạng'

# --- Đường dẫn dài > 260 ký tự (tính cả gốc hồ sơ) ---
$seg = 'thu-muc-rat-dai-de-vuot-gioi-han-MAX_PATH-' + ('x' * 58)
$longRel = "Documents\TOSTest\long\$seg-1\$seg-2\$seg-3\tep-o-duong-dan-dai.txt"
Write-SeedText $longRel 'Đường dẫn vượt 260 ký tự'

# --- Chủ sở hữu là Administrators: máy đích phải giữ nguyên chủ này ---
Write-SeedText 'Documents\TOSTest\admin-owned.txt' 'File do Administrators sở hữu' -AdminOwned

# --- File chỉ đọc ---
Write-SeedText 'Documents\TOSTest\readonly.txt' 'Không được sửa' -ReadOnly

# --- Alternate data stream ---
Write-SeedText 'Documents\TOSTest\ads.txt' 'File có luồng dữ liệu phụ'
Write-SeedStream 'Documents\TOSTest\ads.txt' 'tos.meta' 'nguon=TOS-SRC;loai=ads;so=1'
Write-SeedFile 'Downloads\setup-mau.bin' (New-Pattern 4096 4)
# Mark-of-the-Web, như file tải từ Internet.
Write-SeedStream 'Downloads\setup-mau.bin' 'Zone.Identifier' "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://example.com/setup-mau.bin`r`n"

# --- File lớn: mỗi khối 1 MB đóng số thứ tự ở 8 byte đầu để không khối nào trùng ---
$bigRel = "Downloads\big-$($BigFileSizeMB)MB.bin"
$bigPath = Get-LongPath $bigRel
Initialize-Target $bigPath
$block = New-Pattern 1048576 5
$fs = [IO.File]::Open($bigPath, 'Create', 'Write', 'None')
try {
    for ($i = 0; $i -lt $BigFileSizeMB; $i++) {
        [Array]::Copy([BitConverter]::GetBytes([int64]$i), 0, $block, 0, 8)
        $fs.Write($block, 0, $block.Length)
    }
} finally { $fs.Dispose() }
Add-FileRecord $bigRel

# --- Junction vòng lặp (giống 'Application Data' trỏ ngược lên) ---
$jRel = 'Documents\TOSTest\Application Data'
$jTargetRel = 'Documents\TOSTest'
$jPath = "$Root\$jRel"
# Directory.Delete không đệ quy chỉ gỡ liên kết, không đụng vào thư mục đích.
if (Test-Path -LiteralPath $jPath) { [IO.Directory]::Delete($jPath, $false) }
New-Item -ItemType Junction -Path $jPath -Target "$Root\$jTargetRel" | Out-Null
[void]$junctions.Add([ordered]@{ path = $jRel; target = $jTargetRel })

# --- Registry người dùng ---
if (-not (Test-Path $RegKey)) { New-Item -Path $RegKey -Force | Out-Null }
$regDefs = @(
    @{ name = 'ProfilePath'; kind = 'String'; value = "$Root\Documents\TOSTest" },
    @{ name = 'DataDir'; kind = 'ExpandString'; value = '%USERPROFILE%\Documents\TOSTest' },
    @{ name = 'LastFolder'; kind = 'ExpandString'; value = "$Root\Documents\Tài liệu" },
    @{ name = 'Count'; kind = 'DWord'; value = 42 },
    @{ name = 'BigCount'; kind = 'QWord'; value = 1234567890123 },
    @{ name = 'Blob'; kind = 'Binary'; value = [byte[]]((0..15) + (250..255)) },
    @{ name = 'RecentFiles'; kind = 'MultiString'; value = [string[]]@("$Root\Desktop\ghi-chu.txt", "$Root\Documents\TOSTest\report.txt") }
)
$registry = New-Object Collections.ArrayList
foreach ($r in $regDefs) {
    New-ItemProperty -Path $RegKey -Name $r.name -PropertyType $r.kind -Value $r.value -Force | Out-Null
}
$key = Get-Item -LiteralPath $RegKey
foreach ($r in $regDefs) {
    # Ghi lại đúng giá trị đọc ra (không mở rộng %VAR%) để expected khớp với thứ thực sự nằm trong registry.
    $raw = $key.GetValue($r.name, $null, 'DoNotExpandEnvironmentNames')
    [void]$registry.Add([ordered]@{
            key   = $RegKey
            name  = $r.name
            kind  = $key.GetValueKind($r.name).ToString()
            value = Format-RegValue $r.kind $raw
        })
}

# --- Biến môi trường người dùng ---
$envDefs = [ordered]@{
    TOS_TEST_DIR  = "$Root\Documents\TOSTest"
    TOS_TEST_TEXT = 'xin chào – Transfer OS'
}
$envVars = New-Object Collections.ArrayList
foreach ($k in $envDefs.Keys) {
    [Environment]::SetEnvironmentVariable($k, $envDefs[$k], 'User')
    [void]$envVars.Add([ordered]@{ name = $k; value = $envDefs[$k] })
}

# --- expected.json ---
# SID user cũ và SID máy cũ (tài khoản cục bộ: SID máy = SID user bỏ RID) để máy đích kiểm ACL (T1-4).
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$expected = [ordered]@{
    schema           = 2
    createdBy        = 'testlab/seed-source.ps1'
    sourceProfile    = $Root
    sourceUser       = $env:USERNAME
    sourceUserSid    = $me.Value
    sourceMachineSid = $(if ($me.AccountDomainSid) { $me.AccountDomainSid.Value } else { $null })
    files         = $files
    streams       = $streams
    junctions     = $junctions
    registry      = $registry
    envVars       = $envVars
}
[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($ExpectedPath))
[IO.File]::WriteAllText($ExpectedPath, ($expected | ConvertTo-Json -Depth 6), $utf8)

Write-Host ("Đã sinh {0} file, {1} ADS, {2} junction, {3} giá trị registry, {4} biến môi trường." -f `
        $files.Count, $streams.Count, $junctions.Count, $registry.Count, $envVars.Count)
Write-Host "expected.json: $ExpectedPath"
