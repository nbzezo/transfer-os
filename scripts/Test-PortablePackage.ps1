<#
.SYNOPSIS
  Tự kiểm bước đóng gói của scripts/New-Portable.ps1 (-Step Package) với THIRD-PARTY-NOTICES (P6-5, CP-5 PR B).

.DESCRIPTION
  Dựng gói giả trong thư mục tạm: 3 exe là file PE tối thiểu (linker = major.minor của MSVC ghi trong notices),
  bản sao thư mục notices thật (kết quả của scripts/New-ThirdPartyNotices.ps1), bản sao rules\ như bước Build chép
  (rules/apps/*.json, excluded.json, winget-map.json của repo). Rồi chạy New-Portable.ps1 -Step Package ở tiến
  trình pwsh riêng cho từng ca:
    - đủ và đúng: thành công; gói có THIRD-PARTY-NOTICES.txt, RUST-STD-COPYRIGHT.html; SHA256SUMS.txt của gói có
      đúng 3 exe + 2 notices + từng file trong rules\, hash khớp; có file zip;
      zip giải nén ra có rules\ trùng rules/ của repo;
    - không có thư mục notices, thiếu từng file, sửa một byte notices, từng exe lệch linker; không có rules\,
      thiếu excluded.json/winget-map.json, rules\apps rỗng, thiếu một quy tắc, thừa một quy tắc, sửa một byte
      quy tắc: phải dừng với mã thoát khác 0, báo đúng lỗi rules và không tạo zip.
  Không build, không ký, không đụng repo (mọi thứ trong thư mục tạm). Cần Windows (Get-AuthenticodeSignature).

.EXAMPLE
  pwsh -File .\scripts\Test-PortablePackage.ps1 -NoticesDir .\target\notices
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$NoticesDir)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$NoticesDir = [IO.Path]::GetFullPath($NoticesDir)
$portable = Join-Path $PSScriptRoot 'New-Portable.ps1'
$repoRules = Join-Path (Split-Path -Parent $PSScriptRoot) 'rules'
$ruleFiles = 'excluded.json', 'winget-map.json'
$appRules = @(Get-ChildItem -LiteralPath (Join-Path $repoRules 'apps') -Filter *.json -File)
if (-not $appRules.Count) { throw "Không có quy tắc app trong $repoRules\apps" }
$pwsh = (Get-Process -Id $PID).Path
$exes = 'tos.exe', 'tos-agent.exe', 'tos-cli.exe'
$all = 'THIRD-PARTY-NOTICES.txt', 'RUST-STD-COPYRIGHT.html', 'third-party-notices.json', 'SHA256SUMS.txt'
$script:failed = [Collections.Generic.List[string]]::new()

function Check([string]$name, [scriptblock]$body) {
    try {
        $ok = & $body
        if ($ok -eq $false) { throw 'điều kiện sai' }
        Write-Host "ĐẠT  $name"
    } catch {
        Write-Host "HỎNG $name`n     $($_.Exception.Message)"
        $script:failed.Add($name)
    }
}

# File PE tối thiểu: MZ, e_lfanew = 0x80, "PE\0\0", optional header PE32+ với phiên bản linker cho trước.
function Write-FakePe([string]$path, [string]$linker) {
    $major, $minor = $linker -split '\.'
    $b = [byte[]]::new(0x200)
    $b[0] = 0x4D; $b[1] = 0x5A; $b[0x3C] = 0x80
    $b[0x80] = 0x50; $b[0x81] = 0x45
    $b[0x98] = 0x0B; $b[0x99] = 0x02; $b[0x9A] = [byte]$major; $b[0x9B] = [byte]$minor
    [IO.File]::WriteAllBytes($path, $b)
}

$sum = Get-Content -LiteralPath (Join-Path $NoticesDir 'third-party-notices.json') -Raw | ConvertFrom-Json
$msvc = [string](@($sum.native | Where-Object { $_.from -eq 'msvc' })[0].version)
if ($msvc -notmatch '^(\d+)\.(\d+)\.\d+$') { throw "third-party-notices.json không có phiên bản MSVC hợp lệ ('$msvc')." }
$linker = "$($Matches[1]).$($Matches[2])"
$wrong = "$($Matches[1]).$([int]$Matches[2] + 1)"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("tos-portable-test-" + [guid]::NewGuid().ToString('N'))
try {
    # Mỗi ca: thư mục out mới với 3 exe giả, bản sao notices; `$mutate` làm hỏng một thứ. Trả về mã thoát + out.
    function Invoke-Case([string]$name, [scriptblock]$mutate) {
        $out = Join-Path $tmp $name
        $stage = Join-Path $out 'TransferOS-portable'
        $notices = Join-Path $out 'notices'
        [void](New-Item -ItemType Directory -Force -Path $stage, $notices)
        # Tên biến vòng lặp khác $f/$e của ca gọi: `$mutate` đọc $f/$e theo phạm vi động.
        foreach ($exeName in $exes) { Write-FakePe (Join-Path $stage $exeName) $linker }
        foreach ($fileName in $all) { Copy-Item -LiteralPath (Join-Path $NoticesDir $fileName) -Destination $notices }
        # Như bước Build của New-Portable.ps1.
        [void](New-Item -ItemType Directory -Force -Path (Join-Path $stage 'rules\apps'))
        foreach ($ruleFile in $appRules) { Copy-Item -LiteralPath $ruleFile.FullName -Destination (Join-Path $stage 'rules\apps') }
        foreach ($ruleName in $ruleFiles) { Copy-Item -LiteralPath (Join-Path $repoRules $ruleName) -Destination (Join-Path $stage 'rules') }
        & $mutate $stage $notices
        $log = & $pwsh -NoProfile -NonInteractive -File $portable -Step Package -OutDir $out -NoticesDir $notices 2>&1
        [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out; Stage = $stage; Log = ($log | Out-String) }
    }
    function Assert-Refused($r) {
        if ($r.Code -eq 0) { throw "New-Portable thành công (mong đợi dừng). Log:`n$($r.Log)" }
        if (@(Get-ChildItem -LiteralPath $r.Out -Filter *.zip -File).Count) { throw 'đã tạo zip dù dừng' }
        $true
    }

    $r = Invoke-Case 'dung' { }
    Check 'đủ notices: đóng gói thành công' { if ($r.Code -ne 0) { throw "mã thoát $($r.Code). Log:`n$($r.Log)" }; $true }
    Check 'gói có THIRD-PARTY-NOTICES.txt và RUST-STD-COPYRIGHT.html trùng bản trong notices' {
        -not @('THIRD-PARTY-NOTICES.txt', 'RUST-STD-COPYRIGHT.html' | Where-Object {
                (Get-FileHash (Join-Path $r.Stage $_)).Hash -ne (Get-FileHash (Join-Path $NoticesDir $_)).Hash })
    }
    Check "SHA256SUMS.txt của gói: 3 exe + 2 notices + $($appRules.Count + $ruleFiles.Count) file rules, hash khớp" {
        $lines = @([IO.File]::ReadAllLines((Join-Path $r.Stage 'SHA256SUMS.txt')) | Where-Object { $_ })
        $names = @($lines | ForEach-Object { ($_ -split '  ', 2)[1] } | Sort-Object)
        $want = @(@($exes) + 'THIRD-PARTY-NOTICES.txt', 'RUST-STD-COPYRIGHT.html' +
            @($ruleFiles | ForEach-Object { "rules/$_" }) + @($appRules | ForEach-Object { "rules/apps/$($_.Name)" }) |
                Sort-Object)
        if (($names -join '|') -ne ($want -join '|')) { throw "có: $($names -join ', ')" }
        -not @($lines | Where-Object {
                $h, $f = $_ -split '  ', 2
                (Get-FileHash (Join-Path $r.Stage $f)).Hash.ToLowerInvariant() -ne $h })
    }
    Check 'README-USB.txt nhắc THIRD-PARTY-NOTICES.txt và rules\' {
        $text = [IO.File]::ReadAllText((Join-Path $r.Stage 'README-USB.txt'))
        $text.Contains('THIRD-PARTY-NOTICES.txt') -and $text.Contains('rules\')
    }
    Check 'có file zip' { @(Get-ChildItem -LiteralPath $r.Out -Filter *.zip -File).Count -eq 1 }
    Check 'zip giải nén ra có rules\ trùng rules/ của repo (tên và hash)' {
        $zip = @(Get-ChildItem -LiteralPath $r.Out -Filter *.zip -File)[0]
        $x = Join-Path $r.Out 'giai-nen'
        Expand-Archive -LiteralPath $zip.FullName -DestinationPath $x
        $got = Join-Path $x 'TransferOS-portable\rules'
        $list = {
            param($dir)
            Get-ChildItem -LiteralPath $dir -Recurse -File | Sort-Object FullName | ForEach-Object {
                '{0} {1}' -f [IO.Path]::GetRelativePath($dir, $_.FullName), (Get-FileHash -LiteralPath $_.FullName).Hash
            }
        }
        $want = @($ruleFiles | ForEach-Object { Join-Path $repoRules $_ }) + @($appRules.FullName) |
            ForEach-Object { '{0} {1}' -f [IO.Path]::GetRelativePath($repoRules, $_), (Get-FileHash -LiteralPath $_).Hash } |
            Sort-Object
        $have = & $list $got | Sort-Object
        if (($have -join '|') -ne ($want -join '|')) { throw "zip có $(@($have).Count) file rules, cần $(@($want).Count)" }
        $true
    }

    Check 'không có thư mục notices: dừng, báo thiếu' {
        $r = Invoke-Case 'khong-thu-muc' { param($s, $n) Remove-Item -LiteralPath $n -Recurse -Force }
        (Assert-Refused $r) -and $r.Log.Contains('Thiếu THIRD-PARTY-NOTICES')
    }
    foreach ($f in $all) {
        Check "thiếu $f`: dừng" { Assert-Refused (Invoke-Case "thieu-$f" { param($s, $n) Remove-Item -LiteralPath (Join-Path $n $f) }) }
    }
    Check 'sửa một byte THIRD-PARTY-NOTICES.txt: dừng (SHA-256)' {
        $r = Invoke-Case 'sua-txt' { param($s, $n) [IO.File]::AppendAllText((Join-Path $n 'THIRD-PARTY-NOTICES.txt'), 'x') }
        (Assert-Refused $r) -and $r.Log.Contains('HỎNG')
    }
    Check 'sửa SHA256SUMS.txt cho khớp file đã sửa vẫn dừng (nội dung/phiên bản)' {
        $r = Invoke-Case 'sua-json' {
            param($s, $n)
            $j = Join-Path $n 'third-party-notices.json'
            [IO.File]::WriteAllText($j, ([IO.File]::ReadAllText($j) -replace '"react"', '"react-gia"'))
            $lines = foreach ($k in 'THIRD-PARTY-NOTICES.txt', 'RUST-STD-COPYRIGHT.html', 'third-party-notices.json') {
                '{0}  {1}' -f (Get-FileHash (Join-Path $n $k)).Hash.ToLowerInvariant(), $k
            }
            [IO.File]::WriteAllText((Join-Path $n 'SHA256SUMS.txt'), ($lines -join "`n") + "`n")
        }
        Assert-Refused $r
    }
    Check 'không có rules\: dừng, báo thiếu bộ quy tắc' {
        $r = Invoke-Case 'khong-rules' { param($s, $n) Remove-Item -LiteralPath (Join-Path $s 'rules') -Recurse -Force }
        (Assert-Refused $r) -and $r.Log.Contains('Thiếu bộ quy tắc ứng dụng')
    }
    foreach ($rf in $ruleFiles) {
        Check "thiếu rules\$rf`: dừng" {
            $r = Invoke-Case "thieu-rules-$rf" { param($s, $n) Remove-Item -LiteralPath (Join-Path $s "rules\$rf") }
            (Assert-Refused $r) -and $r.Log.Contains($rf)
        }
    }
    Check 'rules\apps không có quy tắc nào: dừng' {
        $r = Invoke-Case 'rules-apps-rong' { param($s, $n) Remove-Item -Path (Join-Path $s 'rules\apps\*.json') }
        (Assert-Refused $r) -and $r.Log.Contains('Thiếu bộ quy tắc ứng dụng')
    }
    $one = $appRules[0].Name
    Check "thiếu một quy tắc (rules\apps\$one): dừng" {
        $r = Invoke-Case 'rules-thieu-mot' { param($s, $n) Remove-Item -LiteralPath (Join-Path $s "rules\apps\$one") }
        (Assert-Refused $r) -and $r.Log.Contains("rules/apps/$one")
    }
    Check 'thừa một quy tắc ngoài repo (rules\apps\zz-gia.json): dừng' {
        $r = Invoke-Case 'rules-thua' {
            param($s, $n)
            Copy-Item -LiteralPath (Join-Path $s "rules\apps\$one") -Destination (Join-Path $s 'rules\apps\zz-gia.json')
        }
        (Assert-Refused $r) -and $r.Log.Contains('rules/apps/zz-gia.json')
    }
    Check "sửa một quy tắc (JSON vẫn hợp lệ, rules\apps\$one thành {}): dừng" {
        $r = Invoke-Case 'rules-sua' { param($s, $n) [IO.File]::WriteAllText((Join-Path $s "rules\apps\$one"), '{}') }
        (Assert-Refused $r) -and $r.Log.Contains('khác rules/ của repo')
    }
    Check 'excluded.json thành {}: dừng' {
        $r = Invoke-Case 'rules-excluded-sua' { param($s, $n) [IO.File]::WriteAllText((Join-Path $s 'rules\excluded.json'), '{}') }
        (Assert-Refused $r) -and $r.Log.Contains('rules/excluded.json')
    }
    foreach ($e in 'tos.exe', 'tos-agent.exe', 'tos-cli.exe') {
        Check "$e lệch linker ($wrong so với MSVC $msvc): dừng" {
            Assert-Refused (Invoke-Case "lech-$e" { param($s, $n) Write-FakePe (Join-Path $s $e) $wrong })
        }
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failed.Count) {
    Write-Host "`n$($script:failed.Count) mục HỎNG: $($script:failed -join '; ')"
    exit 1
}
Write-Host "`nMọi mục ĐẠT."
# exit 0 tường minh: không thì mã thoát của bước Actions (pwsh) là $LASTEXITCODE còn sót từ lệnh ngoài cuối cùng
# (ví dụ ca thử đóng gói lỗi cố ý trả 1).
exit 0
