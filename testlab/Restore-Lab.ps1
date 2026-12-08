#Requires -Modules Hyper-V
<#
.SYNOPSIS
  Đưa TOS-SRC và TOS-DST về checkpoint 'clean' rồi bật lại (cần quyền admin hoặc nhóm Hyper-V Administrators).

.EXAMPLE
  .\Restore-Lab.ps1
  .\Restore-Lab.ps1 -VmName TOS-DST -NoStart
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # Chỉ VM của lab: tránh tắt cứng và khôi phục nhầm VM khác trên máy.
    [ValidatePattern('^TOS-')]
    [string[]]$VmName = @('TOS-SRC', 'TOS-DST'),
    [string]$CheckpointName = 'clean',
    [switch]$NoStart
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

foreach ($name in $VmName) {
    $snap = Get-VMSnapshot -VMName $name -Name $CheckpointName -ErrorAction SilentlyContinue
    if (-not $snap) { throw "$name không có checkpoint '$CheckpointName'. Chạy .\New-Lab.ps1 -Checkpoint trước." }
    if (-not $PSCmdlet.ShouldProcess($name, "Tắt cứng và khôi phục về '$CheckpointName'")) { continue }
    # Trạng thái hiện tại sẽ bị bỏ nên tắt cứng cho nhanh.
    if ((Get-VM -Name $name).State -ne 'Off') { Stop-VM -Name $name -TurnOff -Force }
    Restore-VMSnapshot -VMSnapshot $snap -Confirm:$false
    Write-Host "Đã khôi phục $name về '$CheckpointName'."
    if (-not $NoStart) {
        Start-VM -Name $name
        # Chờ máy khách khởi động xong để Copy-VMFile / PowerShell Direct ngay sau đó không lỗi.
        Wait-VM -Name $name -For Heartbeat -Timeout 300
        Write-Host "Đã bật $name."
    }
}
