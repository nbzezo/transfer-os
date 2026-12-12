<#
.SYNOPSIS
  Đóng gói bản chạy thẳng từ USB (P6-6): tos.exe (GUI Tauri), tos-agent.exe, tos-cli.exe, x64, không cần cài.

.DESCRIPTION
  Hai bước, để workflow phát hành ký số các exe ở giữa (.github/workflows/release.yml):

    -Step Build    build bản release rồi gom exe vào <OutDir>\TransferOS-portable\ và kiểm từng exe chỉ nạp DLL
                   của Windows (không cần VC++ Redistributable, không cần WebView2Loader.dll).
                   Chép bộ quy tắc ứng dụng vào <OutDir>\TransferOS-portable\rules\ (rules\apps\*.json,
                   excluded.json, winget-map.json): tos-agent/tos-cli đọc thư mục `rules` cạnh exe khi quét app.
    -Step Package  kiểm và chép THIRD-PARTY-NOTICES từ -NoticesDir, kiểm rules\ trong gói trùng rules/ của repo
                   (đủ file, không thừa, cùng hash; lệch là dừng), ghi README-USB.txt,
                   SHA256SUMS.txt (exe, notices và từng file trong rules\) và nén
                   thành <OutDir>\<tên>.zip. Tên và README ghi "CHUA-KY"/"BẢN CHƯA KÝ" khi có exe chưa mang chữ ký
                   Authenticode hợp lệ. Thiếu notices hoặc notices không qua scripts/Test-ThirdPartyNotices.ps1
                   (-NoticesDir, -Exe với 3 exe của gói) thì dừng, không tạo gói.
    -Step All      (mặc định) Build rồi Package, không ký: dùng khi thử trên máy dev. Luôn sinh lại notices vào
                   -NoticesDir bằng scripts/New-ThirdPartyNotices.ps1 (cần cargo-about, xem
                   scripts/notices/README.md) để không dùng lại bản cũ lệch Cargo.lock/package-lock.json.

  THIRD-PARTY-NOTICES: workflow phát hành sinh ở job riêng không cầm secret (job `notices` của release.yml) rồi
  chuyển sang job ký bằng artifact; script này không bao giờ chạy cargo-about ở bước Package.

  Không đọc chữ in ra của công cụ Windows (AGENTS.md): chỉ mã thoát của cargo/npm, bảng import đọc thẳng từ file
  PE, trạng thái chữ ký lấy qua Get-AuthenticodeSignature.

  VC runtime:
    - tos-cli/tos-agent: build với `-C target-feature=+crt-static` (CRT tĩnh hoàn toàn). Cờ chỉ đặt cho lần build
      này qua CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS + --target, nên không đổi .cargo/config.toml, không làm
      build dev/test build lại, và không áp lên build script/proc-macro.
    - tos.exe: tauri-build tự link vcruntime tĩnh, UCRT động (`build.windows.staticVCRuntime`, mặc định bật;
      UCRT là thành phần của Windows 10/11).

  Cần: Rust stable (MSVC), Node 24 + npm; -Step All lần đầu cần thêm cargo-about và component rust-docs.

.EXAMPLE
  pwsh -File .\scripts\New-Portable.ps1
.EXAMPLE
  pwsh -File .\scripts\New-Portable.ps1 -Step Package -OutDir $env:RUNNER_TEMP\portable -NoticesDir $env:RUNNER_TEMP\notices
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'Build', 'Package')]
    [string]$Step = 'All',
    # Mặc định <repo>\target\portable (target\ đã nằm trong .gitignore).
    [string]$OutDir,
    # Thư mục kết quả của scripts/New-ThirdPartyNotices.ps1. Mặc định <OutDir>\notices.
    [string]$NoticesDir
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$Repo = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $Repo 'target\portable' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
$Stage = Join-Path $OutDir 'TransferOS-portable'
if (-not $NoticesDir) { $NoticesDir = Join-Path $OutDir 'notices' }
$NoticesDir = [IO.Path]::GetFullPath($NoticesDir)
# File notices chép vào gói (SHA256SUMS.txt và bản tóm tắt JSON của thư mục notices chỉ dùng để kiểm, không chép).
$NoticeFiles = 'THIRD-PARTY-NOTICES.txt', 'RUST-STD-COPYRIGHT.html'
$Triple = 'x86_64-pc-windows-msvc'
$Exes = 'tos.exe', 'tos-agent.exe', 'tos-cli.exe'
# Bộ quy tắc ứng dụng chép vào gói, cùng bố cục với rules/ của repo (AppScanConfig::in_rules_dir của tos-core):
# rules\apps\*.json và hai file dưới. runtimes.json nhúng sẵn trong exe (tos_apps::runtime), tools\ là script sinh.
$RuleFiles = 'excluded.json', 'winget-map.json'

function Invoke-Checked([string]$what, [scriptblock]$cmd) {
    Write-Host "== $what"
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$what thất bại (mã thoát $LASTEXITCODE)" }
}

# Phiên bản: [workspace.package] của Cargo.toml gốc; tauri.conf.json phải trùng để tên gói không lệch exe.
function Get-Version {
    $toml = [IO.File]::ReadAllText((Join-Path $Repo 'Cargo.toml'))
    $m = [regex]::Match($toml, '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"')
    if (-not $m.Success) { throw 'Không đọc được version trong [workspace.package] của Cargo.toml' }
    $conf = [IO.File]::ReadAllText((Join-Path $Repo 'apps\gui\src-tauri\tauri.conf.json')) | ConvertFrom-Json
    if ($conf.version -ne $m.Groups[1].Value) {
        throw "Lệch phiên bản: Cargo.toml $($m.Groups[1].Value), tauri.conf.json $($conf.version)"
    }
    $m.Groups[1].Value
}

# Tên DLL trong bảng import và delay-import của một file PE32+ (đọc thẳng file, không gọi dumpbin).
function Get-PeImports([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ([BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { throw "$path không phải file PE" }
    $coff = $pe + 4
    $sections = [BitConverter]::ToUInt16($b, $coff + 2)
    $optSize = [BitConverter]::ToUInt16($b, $coff + 16)
    $opt = $coff + 20
    if ([BitConverter]::ToUInt16($b, $opt) -ne 0x20B) { throw "$path không phải PE32+ (x64)" }
    $dirs = $opt + 112
    $secTable = $opt + $optSize
    $toOffset = {
        param([uint32]$rva)
        for ($i = 0; $i -lt $sections; $i++) {
            $s = $secTable + 40 * $i
            $va = [BitConverter]::ToUInt32($b, $s + 12)
            $size = [Math]::Max([BitConverter]::ToUInt32($b, $s + 8), [BitConverter]::ToUInt32($b, $s + 16))
            if ($rva -ge $va -and $rva -lt $va + $size) {
                return [int]($rva - $va + [BitConverter]::ToUInt32($b, $s + 20))
            }
        }
        throw ("RVA 0x{0:X} nằm ngoài mọi section của {1}" -f $rva, $path)
    }
    $readName = {
        param([uint32]$rva)
        $o = & $toOffset $rva
        $end = [Array]::IndexOf($b, [byte]0, $o)
        [Text.Encoding]::ASCII.GetString($b, $o, $end - $o)
    }
    $names = [Collections.Generic.List[string]]::new()
    # Thư mục 1: import (descriptor 20 byte, tên ở +12). Thư mục 13: delay-import (descriptor 32 byte, tên ở +4).
    foreach ($d in @(@{ Index = 1; Size = 20; NameAt = 12 }, @{ Index = 13; Size = 32; NameAt = 4 })) {
        $rva = [BitConverter]::ToUInt32($b, $dirs + 8 * $d.Index)
        if ($rva -eq 0) { continue }
        $o = & $toOffset $rva
        while ($true) {
            $nameRva = [BitConverter]::ToUInt32($b, $o + $d.NameAt)
            if ($nameRva -eq 0) { break }
            $names.Add((& $readName $nameRva))
            $o += $d.Size
        }
    }
    $names | Sort-Object -Unique
}

# Exe chạy từ USB trên Windows 11 sạch: chỉ được nạp DLL có sẵn trong System32 (hoặc API set api-ms-/ext-ms-).
# VC++ runtime có thể nằm trong System32 nhờ bản Redistributable của app khác, nên cấm theo tên.
function Test-SystemOnlyImports([string]$exe) {
    $sys = Join-Path $env:SystemRoot 'System32'
    $bad = @(Get-PeImports $exe | Where-Object {
            $n = $_.ToLowerInvariant()
            $n -match '^(vcruntime|msvcp|concrt|vccorlib|ucrtbased|webview2loader)' -or
            (-not ($n -match '^(api|ext)-ms-') -and -not (Test-Path -LiteralPath (Join-Path $sys $_)))
        })
    if ($bad.Count) { throw "$(Split-Path -Leaf $exe) cần DLL ngoài Windows: $($bad -join ', ')" }
}

# Giao diện nhúng trong tos.exe là apps\gui\dist (nén nên không quét được trong exe). Backend giả chỉ được bỏ ra
# khi build qua tauri CLI (src/ipc/index.ts); còn dấu của nó (kho tos.mock, máy và Wi-Fi mẫu) thì dừng.
function Test-NoMock([string]$dist) {
    $files = @(Get-ChildItem -LiteralPath $dist -Recurse -File -Include '*.js', '*.html')
    if (-not $files.Count) { throw "Không thấy giao diện đã build trong $dist" }
    $marks = 'tos.mock', '__tosMock', 'LAPTOP-KETOAN', 'VanPhong-5G'
    $hits = @($files | Select-String -SimpleMatch -Pattern $marks | ForEach-Object { "$($_.Filename): $($_.Pattern)" } |
            Sort-Object -Unique)
    if ($hits.Count) { throw "Giao diện có backend giả, không đóng gói: $($hits -join '; ')" }
}

function Invoke-Build {
    $version = Get-Version
    $old = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
    try {
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
        Push-Location $Repo
        try {
            Invoke-Checked 'cargo build tos-cli, tos-agent (release, +crt-static)' {
                cargo build --release --locked --target $Triple -p tos-cli -p tos-agent
            }
        } finally { Pop-Location }
    } finally { $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $old }

    # `tauri build` bật feature custom-protocol (giao diện nhúng trong exe) và chạy beforeBuildCommand
    # (`npm run build`). `cargo build --release` trong src-tauri thiếu feature đó (apps/gui/README.md).
    Push-Location (Join-Path $Repo 'apps\gui')
    try {
        if (-not (Test-Path -LiteralPath 'node_modules')) { Invoke-Checked 'npm ci' { npm ci } }
        Invoke-Checked 'tauri build (release, không installer)' { npx tauri build --no-bundle --ci }
        Test-NoMock (Join-Path $Repo 'apps\gui\dist')
    } finally { Pop-Location }

    if (Test-Path -LiteralPath $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $Stage | Out-Null
    $from = @{
        'tos.exe'       = Join-Path $Repo 'apps\gui\src-tauri\target\release\tos.exe'
        'tos-agent.exe' = Join-Path $Repo "target\$Triple\release\tos-agent.exe"
        'tos-cli.exe'   = Join-Path $Repo "target\$Triple\release\tos-cli.exe"
    }
    foreach ($e in $Exes) { Copy-Item -LiteralPath $from[$e] -Destination $Stage }
    # Giấy phép của dự án và ghi công dữ liệu Win11Migrator có trong repo. Giấy phép bên thứ ba
    # (THIRD-PARTY-NOTICES) chép ở bước Package, sau khi kiểm.
    Copy-Item -LiteralPath (Join-Path $Repo 'LICENSE') -Destination (Join-Path $Stage 'LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $Repo 'rules\NOTICE.md') -Destination (Join-Path $Stage 'NOTICE.md')
    $rules = Join-Path $Stage 'rules'
    New-Item -ItemType Directory -Force -Path (Join-Path $rules 'apps') | Out-Null
    Copy-Item -Path (Join-Path $Repo 'rules\apps\*.json') -Destination (Join-Path $rules 'apps')
    foreach ($f in $RuleFiles) { Copy-Item -LiteralPath (Join-Path $Repo "rules\$f") -Destination $rules }
    Write-Host ("rules\: {0} quy tắc app" -f @(Get-ChildItem -LiteralPath (Join-Path $rules 'apps') -Filter *.json -File).Count)

    foreach ($e in $Exes) {
        $p = Join-Path $Stage $e
        Test-SystemOnlyImports $p
        Write-Host ("{0,-14} {1,8:N0} KB  DLL: {2}" -f $e, ((Get-Item -LiteralPath $p).Length / 1KB),
            ((Get-PeImports $p) -join ', '))
    }
    Write-Host "Đã gom bản $version vào $Stage"
}

# Kiểm thư mục notices bằng scripts/Test-ThirdPartyNotices.ps1 ở chế độ chỉ đọc (-NoticesDir, -Exe với 3 exe của
# gói: SHA256SUMS, nội dung, MSVC trong notices khớp linker trong header PE). Chạy ở tiến trình pwsh riêng; mã thoát
# khác 0 là dừng. -Exe nhận một chuỗi "a,b,c" (pwsh -File không truyền được mảng), nên đường dẫn không được có dấu phẩy.
function Assert-Notices {
    $missing = @(@($NoticeFiles) + 'third-party-notices.json', 'SHA256SUMS.txt' |
            Where-Object { -not (Test-Path -LiteralPath (Join-Path $NoticesDir $_) -PathType Leaf) })
    if ($missing.Count) {
        throw ("Thiếu THIRD-PARTY-NOTICES trong {0} ({1}). Không đóng gói khi thiếu giấy phép bên thứ ba: chạy " +
            "scripts/New-ThirdPartyNotices.ps1 -OutDir '{0}' hoặc truyền -NoticesDir.") -f $NoticesDir, ($missing -join ', ')
    }
    $exePaths = @($Exes | ForEach-Object { Join-Path $Stage $_ })
    $bad = @($exePaths + $NoticesDir | Where-Object { $_.Contains(',') })
    if ($bad.Count) { throw "Đường dẫn có dấu phẩy, không truyền được cho -Exe: $($bad -join '; ')" }
    $pwsh = (Get-Process -Id $PID).Path
    Invoke-Checked 'Kiểm THIRD-PARTY-NOTICES (Test-ThirdPartyNotices.ps1 -NoticesDir -Exe)' {
        & $pwsh -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'Test-ThirdPartyNotices.ps1') `
            -NoticesDir $NoticesDir -Exe ($exePaths -join ',')
    }
}

# Các file của rules\ trong gói (đường dẫn tương đối, dấu `/`), sau khi đối chiếu với rules/ của repo (cùng checkout
# đã build): phải đúng tập file bước Build chép, không thiếu, không thừa (agent đọc mọi *.json trong rules\apps), từng
# file trùng hash. Agent gặp bộ quy tắc hỏng chỉ cảnh báo và bỏ qua mọi app (P5-1b), thiếu một quy tắc thì mất nhận
# diện app đó, nên gói lệch repo phải hỏng ở đây. Cấu trúc quy tắc của repo do test tos-apps (repo_rules.rs) kiểm
# bằng chính loader của agent.
function Get-PackagedRules {
    $rules = Join-Path $Stage 'rules'
    $repoRules = Join-Path $Repo 'rules'
    $want = @(@($RuleFiles | ForEach-Object { "rules/$_" }) +
        @(Get-ChildItem -LiteralPath (Join-Path $repoRules 'apps') -Filter *.json -File | ForEach-Object { "rules/apps/$($_.Name)" }) |
            Sort-Object)
    $have = @(if (Test-Path -LiteralPath $rules -PathType Container) {
            Get-ChildItem -LiteralPath $rules -Recurse -File |
                ForEach-Object { 'rules/' + [IO.Path]::GetRelativePath($rules, $_.FullName).Replace('\', '/') } | Sort-Object
        })
    $missing = @($want | Where-Object { $_ -notin $have })
    $extra = @($have | Where-Object { $_ -notin $want })
    if ($missing.Count) {
        throw ("Thiếu bộ quy tắc ứng dụng trong {0}: thiếu {1} file ({2}); chạy -Step Build trước" -f
            $rules, $missing.Count, (@($missing | Select-Object -First 5) -join ', '))
    }
    if ($extra.Count) { throw "rules\ trong gói có file không thuộc rules/ của repo: $($extra -join ', ')" }
    $changed = @($want | Where-Object {
            (Get-FileHash -LiteralPath (Join-Path $Stage $_)).Hash -ne (Get-FileHash -LiteralPath (Join-Path $Repo $_)).Hash
        })
    if ($changed.Count) { throw "Quy tắc ứng dụng trong gói khác rules/ của repo: $($changed -join ', ')" }
    $want
}

function Test-Signed([string]$path) {
    (Get-AuthenticodeSignature -LiteralPath $path).Status -eq [Management.Automation.SignatureStatus]::Valid
}

function Invoke-Package {
    $version = Get-Version
    foreach ($e in $Exes) {
        if (-not (Test-Path -LiteralPath (Join-Path $Stage $e))) { throw "Thiếu $e trong $Stage; chạy -Step Build trước" }
    }
    Assert-Notices
    $ruleFiles = Get-PackagedRules
    foreach ($f in $NoticeFiles) { Copy-Item -LiteralPath (Join-Path $NoticesDir $f) -Destination $Stage -Force }
    $signed = -not @($Exes | Where-Object { -not (Test-Signed (Join-Path $Stage $_)) }).Count
    $name = "TransferOS-portable-$version-x64" + $(if ($signed) { '' } else { '-CHUA-KY' })

    $signNote = if ($signed) {
        @('Các file .exe trong thư mục này đã được ký số (chuột phải > Properties > Digital Signatures để xem).')
    } else {
        @(
            '*** BẢN CHƯA KÝ SỐ ***',
            'Các file .exe trong thư mục này chưa được ký số, nên Windows SmartScreen hoặc Microsoft Defender có thể',
            'cảnh báo hoặc chặn.',
            'Chỉ dùng bản lấy từ nguồn nội bộ tin cậy, và chỉ bỏ qua cảnh báo khi IT cho phép.'
        )
    }
    $readme = @(
        "TRANSFER OS $version - BẢN CHẠY THẲNG TỪ USB (Windows 11, 64-bit)",
        ''
    ) + $signNote + @(
        '',
        'CÁCH DÙNG',
        '1. Chép cả thư mục này vào USB hoặc ổ cứng rời. Để các file .exe chung một thư mục, không tách riêng.',
        '2. Trên mỗi máy (máy cũ và máy mới), mở tos.exe từ thư mục này. Không cần cài đặt.',
        '3. Khi Windows hỏi quyền quản trị, chọn "Có" (Yes). Phần xử lý nền tos-agent.exe cần quyền này để đọc',
        '   và chép dữ liệu, cài đặt của mọi người dùng trên máy.',
        '4. Làm theo hướng dẫn trên màn hình.',
        '',
        'NẾU TOS.EXE BÁO THIẾU "WEBVIEW2"',
        'Windows 11 thường có sẵn Microsoft Edge WebView2 Runtime. Nếu máy thiếu, tải "Evergreen Bootstrapper" tại',
        'https://developer.microsoft.com/microsoft-edge/webview2/ , cài xong rồi mở lại tos.exe.',
        '',
        'MÁY CŨ',
        'Transfer OS không thay đổi hay xóa dữ liệu, cài đặt và ứng dụng của bạn trên máy cũ.',
        'Trên mỗi máy chạy nó, phần mềm chỉ tạo thêm hai thư mục riêng để làm việc:',
        '  %LOCALAPPDATA%\com.transferos.gui   phần hiển thị giao diện (WebView2)',
        '  %ProgramData%\TransferOS           tos-agent.exe',
        '',
        'TRONG THƯ MỤC',
        '  tos.exe          giao diện, mở file này',
        '  tos-agent.exe    phần xử lý nền; tos.exe tự mở khi cần, không mở tay',
        '  tos-cli.exe      công cụ dòng lệnh cho IT',
        '  SHA256SUMS.txt   mã SHA-256 của các file .exe, file giấy phép bên thứ ba và file quy tắc, để kiểm file',
        '                   không bị đổi',
        '  LICENSE.txt      giấy phép MIT của Transfer OS',
        '  rules\           bộ quy tắc nhận diện ứng dụng; tos-agent.exe đọc khi quét máy cũ, để nguyên cạnh các file .exe',
        '  NOTICE.md        ghi công bên thứ ba (dữ liệu quy tắc ứng dụng)',
        '  THIRD-PARTY-NOTICES.txt   giấy phép của các thành phần mã nguồn mở và của Microsoft nằm trong các file .exe',
        '  RUST-STD-COPYRIGHT.html   giấy phép của thư viện chuẩn Rust (THIRD-PARTY-NOTICES.txt dẫn tới)'
    )
    # UTF-8 có BOM, xuống dòng CRLF: Notepad nào cũng hiện đúng tiếng Việt.
    $utf8Bom = [Text.UTF8Encoding]::new($true)
    [IO.File]::WriteAllText((Join-Path $Stage 'README-USB.txt'), ($readme -join "`r`n") + "`r`n", $utf8Bom)
    $sums = foreach ($e in @($Exes) + $NoticeFiles + $ruleFiles) {
        '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Stage $e)).Hash.ToLowerInvariant(), $e
    }
    [IO.File]::WriteAllText((Join-Path $Stage 'SHA256SUMS.txt'), ($sums -join "`r`n") + "`r`n", [Text.UTF8Encoding]::new($false))

    $zip = Join-Path $OutDir "$name.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path $Stage -DestinationPath $zip
    Write-Host ("{0}: {1:N1} MB, {2}" -f $zip, ((Get-Item -LiteralPath $zip).Length / 1MB),
        $(if ($signed) { 'đã ký' } else { 'BẢN CHƯA KÝ' }))
    if ($env:GITHUB_OUTPUT) {
        $lines = "name=$name", "zip=$zip", "version=$version", "signed=$($signed.ToString().ToLowerInvariant())"
        [IO.File]::AppendAllLines($env:GITHUB_OUTPUT, [string[]]$lines, [Text.UTF8Encoding]::new($false))
    }
}

if ($Step -in 'All', 'Build') { Invoke-Build }
# Máy dev: luôn sinh lại notices (bản cũ có thể lệch Cargo.lock hay package-lock.json mà kiểm chỉ đọc không thấy).
# cargo-about chỉ chạy ở đây, không bao giờ ở -Step Package.
if ($Step -eq 'All') {
    Invoke-Checked 'Sinh THIRD-PARTY-NOTICES (New-ThirdPartyNotices.ps1)' {
        & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'New-ThirdPartyNotices.ps1') -OutDir $NoticesDir
    }
}
if ($Step -in 'All', 'Package') { Invoke-Package }
