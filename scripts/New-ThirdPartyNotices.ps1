<#
.SYNOPSIS
  Sinh THIRD-PARTY-NOTICES.txt: giấy phép của mọi crate Rust, gói npm và thành phần native nằm trong tos.exe,
  tos-agent.exe, tos-cli.exe (P6-5, xem scripts/notices/README.md).

.DESCRIPTION
  1. Đối chiếu about.toml với deny.toml: cùng danh sách giấy phép, cùng ngoại lệ theo crate; lệch là lỗi.
  2. cargo-about (phiên bản ghim, chạy offline) cho workspace gốc và apps/gui/src-tauri (feature tauri/custom-protocol
     như `tauri build`), đích x64 và ARM64. In nguyên văn file giấy phép của từng crate.
  3. Build lại giao diện vào <OutDir>\gui-dist với sourcemap ẩn (không đụng apps/gui/dist, nên file .map không vào
     gói phát hành), đọc `sources` để biết gói npm nào thực sự nằm trong bundle; nguồn lạ là lỗi.
  4. Thêm thành phần native từ scripts/notices/native.json (CRT, thư viện chuẩn Rust, WebView2 loader, Vite).
  Kết quả trong <OutDir>: THIRD-PARTY-NOTICES.txt (UTF-8 có BOM, CRLF), RUST-STD-COPYRIGHT.html (giấy phép thư viện
  chuẩn Rust, chép nguyên văn từ toolchain), third-party-notices.json (tóm tắt để scripts/Test-ThirdPartyNotices.ps1
  kiểm) và SHA256SUMS.txt của ba file đó. Phiên bản MSVC và WebView2 SDK là bản thật của máy sinh (chạy trên
  windows-latest như bản phát hành; trên máy không phải Windows phiên bản MSVC ghi "chưa xác định").
  Mọi lỗi dừng script với mã thoát khác 0.

  Cần: component rust-docs của rustup, cargo-about đúng phiên bản ghim
  (`cargo install cargo-about --version =0.9.3 --locked --features cli`), Node 24 + `npm ci` trong apps/gui.
  Không cần secret.

.EXAMPLE
  pwsh -File .\scripts\New-ThirdPartyNotices.ps1
#>
[CmdletBinding()]
param(
    # Mặc định <repo>\target\notices (target\ đã nằm trong .gitignore).
    [string]$OutDir
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$Repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'notices/Notices.psm1') -Force
if (-not $OutDir) { $OutDir = Join-Path $Repo 'target/notices' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
[void](New-Item -ItemType Directory -Force -Path $OutDir)
$Gui = Join-Path $Repo 'apps/gui'

function Invoke-Checked([string]$what, [scriptblock]$cmd) {
    Write-Host "== $what"
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$what thất bại (mã thoát $LASTEXITCODE)" }
}

# 1. Danh sách giấy phép.
$deny = Assert-LicenseListsMatch ([IO.File]::ReadAllText((Join-Path $Repo 'deny.toml'))) `
    ([IO.File]::ReadAllText((Join-Path $Repo 'about.toml')))
$mplCrates = @($deny.Exceptions.Keys | Where-Object { $deny.Exceptions[$_] -contains 'MPL-2.0' } | Sort-Object)
Write-Host "about.toml khớp deny.toml ($($deny.Allow.Count) giấy phép, ngoại lệ MPL-2.0: $($mplCrates -join ', '))."

# 2. Crate Rust.
$want = "cargo-about $(Get-CargoAboutVersion)"
$have = @(& cargo about --version 2>$null)[0]
if ($LASTEXITCODE -ne 0 -or "$have".Trim() -ne $want) {
    throw "Cần $want (có: '$have'). Cài: cargo install cargo-about --version =$(Get-CargoAboutVersion) --locked --features cli"
}
$aboutConfig = Join-Path $Repo 'about.toml'
$workspaces = @(
    @{ Key = 'root'; Name = 'workspace gốc'; Manifest = Join-Path $Repo 'Cargo.toml'; Extra = @() }
    @{ Key = 'gui'; Name = 'apps/gui/src-tauri'; Manifest = Join-Path $Gui 'src-tauri/Cargo.toml'; Extra = @('--features', 'tauri/custom-protocol') }
)
$aboutJson = foreach ($w in $workspaces) {
    $json = Join-Path $OutDir "cargo-about-$($w.Key).json"
    Invoke-Checked "cargo fetch ($($w.Name))" { cargo fetch --locked --manifest-path $w.Manifest }
    Invoke-Checked "cargo about ($($w.Name))" {
        cargo about generate --frozen --fail --workspace --manifest-path $w.Manifest --config $aboutConfig @($w.Extra) `
            --format json --output-file $json
    }
    Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
}
$rust = ConvertFrom-CargoAbout $aboutJson $mplCrates

# 3. Gói npm trong bundle giao diện.
if (-not (Test-Path -LiteralPath (Join-Path $Gui 'node_modules'))) { throw 'Chưa có apps/gui/node_modules: chạy npm ci trong apps/gui.' }
$native = Resolve-NativeComponents (Read-NativeComponents (Join-Path $PSScriptRoot 'notices/native.json')) $Repo $rust.Crates
# Mục có `sysroot_file`: chép nguyên văn file đó của toolchain đang dùng ra <OutDir>\<copy_as> (đi kèm notices).
$sysroot = @(& rustc --print sysroot)[0]
if ($LASTEXITCODE -ne 0 -or -not $sysroot) { throw 'Không chạy được rustc --print sysroot.' }
foreach ($n in $native | Where-Object { $_.PSObject.Properties['sysroot_file'] }) {
    $src = Join-Path $sysroot $n.sysroot_file
    if (-not (Test-Path -LiteralPath $src)) { throw "Không thấy ${src}: chạy rustup component add rust-docs." }
    Copy-Item -LiteralPath $src -Destination (Join-Path $OutDir $n.copy_as) -Force
}
$dist = Join-Path $OutDir 'gui-dist'
$saved = @{ TAURI_ENV_PLATFORM = $env:TAURI_ENV_PLATFORM; VITE_TOS_BACKEND = $env:VITE_TOS_BACKEND }
Push-Location $Gui
try {
    # Như `tauri build` trên Windows: TAURI_ENV_PLATFORM quyết định mock có vào bundle không (src/ipc/index.ts).
    $env:TAURI_ENV_PLATFORM = 'windows'
    $env:VITE_TOS_BACKEND = $null
    Invoke-Checked 'vite build (sourcemap ẩn, thư mục riêng)' {
        npx --no-install vite build --sourcemap hidden --outDir $dist --emptyOutDir --logLevel warn
    }
} finally {
    Pop-Location
    $env:TAURI_ENV_PLATFORM = $saved.TAURI_ENV_PLATFORM
    $env:VITE_TOS_BACKEND = $saved.VITE_TOS_BACKEND
}
$assets = Join-Path $dist 'assets'
Assert-CssSelfContained $assets
$bundled = Get-BundledNpmPackages $assets (Join-Path $Gui 'src') $native
$npm = @(Get-NpmNotices $bundled.Packages (Join-Path $Gui 'node_modules') $deny.Allow)
Write-Host "Bundle có $($npm.Count) gói npm: $($npm.Name -join ', ')."

# 4. Ghép văn bản. Khối giấy phép giống hệt nhau (crate và gói npm) gom một lần, kèm danh sách nơi dùng.
$blocks = [ordered]@{}
foreach ($b in $rust.Blocks) { $blocks[$b.Text] = [pscustomobject]@{ Title = $b.Title; Text = $b.Text; Users = $b.Users } }
foreach ($p in $npm) {
    foreach ($t in $p.Texts) {
        if (-not $blocks.Contains($t.Text)) {
            $blocks[$t.Text] = [pscustomobject]@{ Title = "$($t.File) (file của gói npm)"; Text = $t.Text; Users = [Collections.Generic.SortedSet[string]]::new() }
        }
        [void]$blocks[$t.Text].Users.Add("npm $($p.Name) $($p.Version)")
    }
}
foreach ($n in $native | Where-Object { $_.Text }) {
    if (-not $blocks.Contains($n.Text)) {
        $blocks[$n.Text] = [pscustomobject]@{ Title = "Giấy phép của $($n.name)"; Text = $n.Text; Users = [Collections.Generic.SortedSet[string]]::new() }
    }
    [void]$blocks[$n.Text].Users.Add("native: $($n.name)")
}

$crates = @($rust.Crates.Values | Sort-Object Name, Version)
$mpl = @($crates | Where-Object { $_.Ids -contains 'MPL-2.0' })
$sb = [Text.StringBuilder]::new()
function Add-Line([string]$s = '') { [void]$sb.Append($s).Append("`r`n") }
Add-Line 'TRANSFER OS: THÔNG BÁO VỀ PHẦN MỀM BÊN THỨ BA (THIRD-PARTY NOTICES)'
Add-Line '======================================================================'
Add-Line
Add-Line 'Transfer OS dùng các thành phần của bên thứ ba liệt kê dưới đây, mỗi thành phần theo giấy phép riêng của nó.'
Add-Line 'Giấy phép của chính Transfer OS nằm trong LICENSE.txt. File này do scripts/New-ThirdPartyNotices.ps1 sinh ra;'
Add-Line 'văn bản giấy phép được chép nguyên văn từ file của từng thành phần.'
Add-Line
Add-Line '1. DANH SÁCH THÀNH PHẦN'
Add-Line
Add-Line "1.1. Crate Rust ($($crates.Count))"
foreach ($c in $crates) { Add-Line ("  {0} {1}: {2}" -f $c.Name, $c.Version, $c.License) }
Add-Line
Add-Line "1.2. Gói npm trong giao diện ($($npm.Count))"
foreach ($p in $npm) { Add-Line ("  {0} {1}: {2}" -f $p.Name, $p.Version, $p.License) }
Add-Line
Add-Line "1.3. Thành phần native ($($native.Count))"
foreach ($n in $native) {
    Add-Line "  $($n.name)"
    Add-Line "    Phiên bản: $($n.ShownVersion)"
    Add-Line "    Nguồn: $($n.source)"
    Add-Line "    Giấy phép: $($n.license)"
    if ($n.PSObject.Properties['url']) { Add-Line "    Điều khoản: $($n.url)" }
    if ($n.PSObject.Properties['copy_as']) { Add-Line "    Văn bản đầy đủ: $($n.copy_as) (đi kèm file này)" }
}
Add-Line
Add-Line '2. MÃ NGUỒN CỦA CÁC THÀNH PHẦN THEO MPL-2.0'
Add-Line
Add-Line 'Các crate dưới đây theo Mozilla Public License 2.0 và được dùng nguyên, không sửa đổi. Theo mục 3.2 của giấy'
Add-Line 'phép, mã nguồn (Source Code Form) đúng phiên bản có trong tos.exe lấy được tại các địa chỉ sau:'
foreach ($c in $mpl) {
    Add-Line ("  {0} {1}: https://static.crates.io/crates/{0}/{0}-{1}.crate" -f $c.Name, $c.Version)
    if ($c.Repository) { Add-Line "    Kho mã: $($c.Repository)" }
}
Add-Line
Add-Line '3. VĂN BẢN GIẤY PHÉP'
$i = 0
foreach ($b in $blocks.Values) {
    $i++
    Add-Line
    Add-Line ('-' * 78)
    Add-Line "[$i] $($b.Title)"
    Add-Line "Dùng bởi: $(@($b.Users) -join ', ')"
    Add-Line ('-' * 78)
    Add-Line
    Add-Line ($b.Text -replace "`r?`n", "`r`n")
}

$txt = Join-Path $OutDir 'THIRD-PARTY-NOTICES.txt'
[IO.File]::WriteAllText($txt, $sb.ToString(), [Text.UTF8Encoding]::new($true))
$summary = [ordered]@{
    crates = @($crates | ForEach-Object { [ordered]@{ name = $_.Name; version = $_.Version; license = $_.License; ids = @($_.Ids) } })
    npm    = @($npm | ForEach-Object { [ordered]@{ name = $_.Name; version = $_.Version; license = $_.License } })
    native = @($native | ForEach-Object {
            [ordered]@{ name = $_.name; version = $_.ResolvedVersion; from = if ($_.PSObject.Properties['version_from']) { $_.version_from } else { $null } }
        })
    files  = @('THIRD-PARTY-NOTICES.txt') + @($native | Where-Object { $_.PSObject.Properties['copy_as'] } | ForEach-Object { $_.copy_as })
    mpl    = @($mpl | ForEach-Object { "$($_.Name) $($_.Version)" })
    blocks = @($blocks.Values | ForEach-Object { [ordered]@{ title = $_.Title; users = @($_.Users) } })
}
[IO.File]::WriteAllText((Join-Path $OutDir 'third-party-notices.json'), ($summary | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
# SHA-256 của mọi file đi kèm (cả bản tóm tắt), để job đóng gói kiểm lại sau khi nhận artifact.
Write-Sha256Sums $OutDir (@($summary.files) + 'third-party-notices.json')
Write-Host "Đã ghi $txt ($($crates.Count) crate, $($npm.Count) gói npm, $($native.Count) thành phần native, $($blocks.Count) văn bản)."
