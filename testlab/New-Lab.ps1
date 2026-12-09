#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
<#
.SYNOPSIS
  Dựng lab Hyper-V cho Transfer OS: TOS-SRC (nguồn) và TOS-DST (đích), đều Win11 24H2.
  Hỗ trợ Win10 làm sau (P6-8): khi đó truyền -Win10Iso để TOS-SRC cài Win10 22H2.

.DESCRIPTION
  Chạy 2 lượt:
    1. .\New-Lab.ps1 -Win11Iso <iso>
       Tạo switch (nếu chưa có) và 2 VM Gen2 khởi động từ ISO. VM đã tồn tại thì bỏ qua.
       Sau đó cài Windows + OOBE bằng tay theo README.md.
    2. .\New-Lab.ps1 -Checkpoint
       Tắt VM, đặt khởi động từ ổ cứng, tháo ISO, chụp checkpoint 'clean'. Checkpoint đã có thì bỏ qua.
  Chạy lại bao nhiêu lần cũng được (idempotent).

.EXAMPLE
  .\New-Lab.ps1 -Win11Iso D:\iso\Win11_24H2.iso
  .\New-Lab.ps1 -Checkpoint
#>
[CmdletBinding()]
param(
    [string]$Win10Iso,
    [string]$Win11Iso,
    [string]$VmPath = (Join-Path $env:PUBLIC 'Documents\Hyper-V\TOS-Lab'),
    # 'Default Switch' có sẵn trên Win10/11 (NAT + DHCP + Internet, các VM thấy nhau).
    # Tên khác chưa tồn tại sẽ được tạo dạng Internal.
    [string]$SwitchName = 'Default Switch',
    [int64]$MemoryBytes = 4GB,
    [int64]$DiskBytes = 80GB,
    [int]$CpuCount = 2,
    [string]$CheckpointName = 'clean',
    [switch]$Checkpoint
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
# Id của integration service có dạng 'Microsoft:<VMId>\<GUID>'; GUID này là Guest Service Interface.
$GuestServiceInterfaceId = '6C09BB55-D683-4DA0-8931-C9BF705F6480'

$vms = @(
    $(if ($Win10Iso) { @{ Name = 'TOS-SRC'; Iso = $Win10Iso; Label = 'Windows 10 22H2' } }
      else { @{ Name = 'TOS-SRC'; Iso = $Win11Iso; Label = 'Windows 11 24H2' } }),
    @{ Name = 'TOS-DST'; Iso = $Win11Iso; Label = 'Windows 11 24H2' }
)

if ($Checkpoint) {
    foreach ($v in $vms) {
        $name = $v.Name
        $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
        if (-not $vm) { Write-Warning "$name chưa tồn tại, bỏ qua."; continue }
        if (Get-VMSnapshot -VMName $name -Name $CheckpointName -ErrorAction SilentlyContinue) {
            Write-Host "$name đã có checkpoint '$CheckpointName', bỏ qua."
            continue
        }
        if ($vm.State -ne 'Off') {
            Write-Host "Đang tắt $name (shutdown mềm)..."
            Stop-VM -Name $name -Force
        }
        $hdd = Get-VMHardDiskDrive -VMName $name | Select-Object -First 1
        Set-VMFirmware -VMName $name -FirstBootDevice $hdd
        Get-VMDvdDrive -VMName $name | Set-VMDvdDrive -Path $null
        Checkpoint-VM -Name $name -SnapshotName $CheckpointName
        Write-Host "Đã chụp checkpoint '$CheckpointName' cho $name."
    }
    return
}

if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name $SwitchName -SwitchType Internal | Out-Null
    Write-Warning ("Đã tạo switch Internal '$SwitchName': không có DHCP/Internet, VM tự lấy IP 169.254.x.x " +
        "và vẫn thấy nhau. OOBE Win11 cần bỏ qua bước mạng (xem README).")
}

foreach ($v in $vms) {
    $name = $v.Name
    if (Get-VM -Name $name -ErrorAction SilentlyContinue) {
        Write-Host "$name đã tồn tại, bỏ qua."
        continue
    }
    if (-not $v.Iso -or -not (Test-Path -LiteralPath $v.Iso)) {
        throw "Cần ISO $($v.Label) cho $name (tham số -Win11Iso, hoặc -Win10Iso cho nguồn Win10): '$($v.Iso)'"
    }
    $vhd = Join-Path $VmPath "$name\$name.vhdx"
    New-VM -Name $name -Generation 2 -MemoryStartupBytes $MemoryBytes -NewVHDPath $vhd `
        -NewVHDSizeBytes $DiskBytes -SwitchName $SwitchName -Path $VmPath | Out-Null
    Set-VMProcessor -VMName $name -Count $CpuCount
    Set-VMMemory -VMName $name -DynamicMemoryEnabled $false
    # Checkpoint chỉ chụp khi ta yêu cầu, không để Hyper-V tự chụp mỗi lần bật.
    Set-VM -Name $name -AutomaticCheckpointsEnabled $false -CheckpointType Standard
    $dvd = Add-VMDvdDrive -VMName $name -Path $v.Iso -Passthru
    Set-VMFirmware -VMName $name -FirstBootDevice $dvd
    # Win11 bắt buộc TPM 2.0; bật cho cả hai để giống máy thật.
    Set-VMKeyProtector -VMName $name -NewLocalKeyProtector
    Enable-VMTPM -VMName $name
    # Cho phép Copy-VMFile đưa script vào VM không cần mạng. Tìm theo GUID: tên hiển thị
    # ('Guest Service Interface') bị dịch theo ngôn ngữ của host.
    $gsi = @(Get-VMIntegrationService -VMName $name | Where-Object { $_.Id -like "*\$GuestServiceInterfaceId" })
    if ($gsi.Count -ne 1) { throw "Không tìm thấy Guest Service Interface ($GuestServiceInterfaceId) trên $name." }
    $gsi | Enable-VMIntegrationService
    Start-VM -Name $name
    Write-Host "Đã tạo và bật $name từ $($v.Label). Mở Hyper-V Manager > Connect, bấm phím để boot từ DVD."
}

Write-Host "`nTiếp theo: cài Windows + OOBE theo README.md, rồi chạy: .\New-Lab.ps1 -Checkpoint"
