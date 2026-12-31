<#
.SYNOPSIS
  Tự kiểm THIRD-PARTY-NOTICES (P6-5).

.DESCRIPTION
  Không tham số: kiểm các hàm của scripts/notices/Notices.psm1 bằng dữ liệu giả (không cần cargo-about hay npm),
  cộng đối chiếu about.toml với deny.toml, phiên bản cargo-about trong ci.yml, native.json.
  -NoticesDir <dir>: CHỈ kiểm kết quả của New-ThirdPartyNotices.ps1 trong thư mục đó (bỏ phần tự kiểm ở trên). Chỉ
  đọc thư mục đó và repo, không ghi file nào, không chạy công cụ ngoài; dùng ở job ký số sau khi nhận artifact:
  SHA256SUMS.txt khớp, react có, gói chỉ dùng lúc dev không có, crate MPL-2.0 có link mã nguồn, crate nào cũng có
  văn bản giấy phép, phiên bản native thật đã ghi (kể cả MSVC)...
  -Exe <exe,...> (cùng -NoticesDir): phiên bản linker trong header PE của từng exe phải trùng major.minor của phiên
  bản MSVC ghi trong notices. Truyền exe thật của gói phát hành.
  -AgainstToolchain (cùng -NoticesDir): đối chiếu thêm với máy đang chạy: RUST-STD-COPYRIGHT.html trùng bản trong
  sysroot, phiên bản WebView2 SDK trùng crate webview2-com-sys của apps/gui/src-tauri/Cargo.lock (và FileVersion của
  WebView2Loader.dll trên Windows). Chạy ở job sinh notices; có ghi đọc công cụ nên không dùng ở job ký số.
  Thoát mã 0 khi mọi mục đạt, khác 0 kèm danh sách mục hỏng.

.EXAMPLE
  pwsh -File .\scripts\Test-ThirdPartyNotices.ps1
.EXAMPLE
  pwsh -File .\scripts\Test-ThirdPartyNotices.ps1 -NoticesDir .\target\notices
.EXAMPLE
  pwsh -File .\scripts\Test-ThirdPartyNotices.ps1 -NoticesDir .\target\notices -AgainstToolchain
#>
[CmdletBinding()]
param([string]$NoticesDir, [switch]$AgainstToolchain, [string[]]$Exe)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$Repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'notices/Notices.psm1') -Force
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
function Throws([scriptblock]$body, [string]$like) {
    try { & $body | Out-Null } catch { return $_.Exception.Message -like "*$like*" }
    $false
}

$denyToml = [IO.File]::ReadAllText((Join-Path $Repo 'deny.toml'))
$aboutToml = [IO.File]::ReadAllText((Join-Path $Repo 'about.toml'))
$onWindows = $IsWindows -or $env:OS -eq 'Windows_NT'
if ($AgainstToolchain -and -not $NoticesDir) { throw '-AgainstToolchain cần -NoticesDir.' }
# `pwsh -File` truyền "a.exe,b.exe" thành một chuỗi: tách theo dấu phẩy.
$Exe = @($Exe | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
if ($Exe -and -not $NoticesDir) { throw '-Exe cần -NoticesDir.' }

# --- Tự kiểm bằng dữ liệu giả (chỉ khi không có -NoticesDir: chế độ kiểm artifact không ghi file nào) -----------------
if (-not $NoticesDir) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("tos-notices-test-" + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $tmp)
    try {
        # --- Danh sách giấy phép ---------------------------------------------------------------------------------------
        Check 'about.toml khớp deny.toml' { $null = Assert-LicenseListsMatch $denyToml $aboutToml; $true }
        Check 'deny.toml có đúng 5 ngoại lệ MPL-2.0 đã duyệt' {
            $d = Read-DenyLicenses $denyToml
            (@($d.Exceptions.Keys | Sort-Object) -join ',') -eq 'cssparser,cssparser-macros,dtoa-short,option-ext,selectors'
        }
        Check 'about.toml thiếu một giấy phép thì lỗi' {
            Throws { Assert-LicenseListsMatch $denyToml ($aboutToml -replace '\s*"Zlib",', '') } 'khác deny.toml'
        }
        Check 'about.toml thêm giấy phép thì lỗi' {
            Throws { Assert-LicenseListsMatch $denyToml ($aboutToml -replace '"MIT",', '"MIT", "GPL-3.0",') } 'khác deny.toml'
        }
        Check 'about.toml thêm ngoại lệ crate thì lỗi' {
            Throws { Assert-LicenseListsMatch $denyToml ($aboutToml + "`n[foo]`naccepted = [""MPL-2.0""]`n") } "crate 'foo'"
        }
        Check 'deny.toml bỏ một ngoại lệ thì lỗi' {
            $d = $denyToml -replace '(?m)^.*\{\s*crate\s*=\s*"selectors".*$', ''
            Throws { Assert-LicenseListsMatch $d $aboutToml } "crate 'selectors'"
        }
        Check 'dòng ngoại lệ bị comment trong deny.toml không còn được tính' {
            $d = $denyToml -replace '(?m)^(\s*)(\{\s*crate\s*=\s*"selectors")', '$1# $2'
            ($d -ne $denyToml) -and (Throws { Assert-LicenseListsMatch $d $aboutToml } "crate 'selectors'")
        }
        Check 'dòng giấy phép bị comment trong about.toml không còn được tính' {
            $a = $aboutToml -replace '(?m)^(\s*)"Zlib",', '$1# "Zlib",'
            ($a -ne $aboutToml) -and (Throws { Assert-LicenseListsMatch $denyToml $a } 'khác deny.toml')
        }
        Check 'dấu # trong chuỗi TOML không bị coi là chú thích' {
            (Remove-TomlComments 'a = ["x#y"] # c') -eq 'a = ["x#y"]'
        }
        # Bản MSI chưa bật (P6-6): khi bật bundle của Tauri, bộ cài phải mang hai file notices.
        Check 'tauri.conf.json: bundle bật thì bundle.resources có THIRD-PARTY-NOTICES.txt và RUST-STD-COPYRIGHT.html' {
            Assert-BundleHasNotices ([IO.File]::ReadAllText((Join-Path $Repo 'apps/gui/src-tauri/tauri.conf.json'))); $true
        }
        Check 'bundle bật mà thiếu notices trong resources thì lỗi; đủ thì đạt' {
            (Throws { Assert-BundleHasNotices '{"bundle":{"active":true,"resources":["a.txt"]}}' } 'thiếu') -and
                (Throws { Assert-BundleHasNotices '{"bundle":{"active":true}}' } 'thiếu') -and
                ($null -eq (Assert-BundleHasNotices '{"bundle":{"active":true,"resources":{"../../THIRD-PARTY-NOTICES.txt":"x","../../RUST-STD-COPYRIGHT.html":"y"}}}')) -and
                ($null -eq (Assert-BundleHasNotices '{"bundle":{"active":false}}'))
        }
        Check 'scripts/Test-*.ps1 kết thúc bằng exit 0 tường minh (không rò $LASTEXITCODE)' {
            $bad = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'Test-*.ps1' -File | Where-Object {
                    $last = @([IO.File]::ReadAllLines($_.FullName) | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') })[-1]
                    $last.Trim() -ne 'exit 0' })
            if ($bad) { throw "thiếu exit 0 ở cuối: $($bad.Name -join ', ')" }
            $true
        }
        Check 'ci.yml và release.yml cài đúng phiên bản cargo-about ghim' {
            $want = [regex]::Escape("cargo install cargo-about --version =$(Get-CargoAboutVersion) --locked")
            $bad = @('ci.yml', 'release.yml' | Where-Object {
                    [IO.File]::ReadAllText((Join-Path $Repo ".github/workflows/$_")) -notmatch $want })
            if ($bad) { throw "sai hoặc thiếu ở: $($bad -join ', ')" }
            $true
        }

        # --- native.json -----------------------------------------------------------------------------------------------
        Check 'native.json đủ trường và có CRT, thư viện chuẩn Rust, WebView2 loader, Vite' {
            $n = Read-NativeComponents (Join-Path $PSScriptRoot 'notices/native.json')
            $from = @($n | ForEach-Object { if ($_.PSObject.Properties['version_from']) { $_.version_from } }) -join ','
            $names = $n.name -join "`n"
            ($names -match 'Visual C\+\+ runtime') -and ($names -match 'Thư viện chuẩn Rust') -and
                ($names -match 'WebView2 Loader') -and ($names -match 'Vite') -and $from -eq 'msvc,rustc,webview2-sdk,npm:vite'
        }
        Check 'native.json: thiếu trường thì lỗi' {
            $f = Join-Path $tmp 'native-thieu.json'
            [IO.File]::WriteAllText($f, '{ "components": [ { "name": "x", "version": "1", "source": "s", "license": "MIT" } ] }')
            Throws { Read-NativeComponents $f } "thiếu 'reason'"
        }
        # webview2-com-sys giả: bindings.rs nói 145.0.3800.47 → SDK 1.0.3800.47. Không có DLL nên chỉ thử khi không phải
        # Windows (trên Windows hàm còn đòi WebView2Loader.dll cùng gói, xem ca dưới).
        $wv = Join-Path $tmp 'webview2-com-sys-9.9.9'
        [void](New-Item -ItemType Directory -Path (Join-Path $wv 'src'))
        [IO.File]::WriteAllText((Join-Path $wv 'src/bindings.rs'), 'pub const CORE_WEBVIEW_TARGET_PRODUCT_VERSION: windows_core::PCWSTR =' + "`n" + '    windows_core::w!("145.0.3800.47");')
        Check 'WebView2 SDK: đọc từ bindings.rs của crate; trên Windows thiếu WebView2Loader.dll thì lỗi' {
            if ($onWindows) { Throws { Get-WebView2SdkVersion $wv } 'WebView2Loader.dll' } else { (Get-WebView2SdkVersion $wv) -eq '1.0.3800.47' }
        }
        Check 'native: version_from webview2-sdk cần đúng một bản webview2-com-sys' {
            $one = @([pscustomobject]@{ name = 'w'; version = 'd'; version_from = 'webview2-sdk' })
            Throws { Resolve-NativeComponents $one $Repo @{} } 'đúng một bản'
        }
        Check 'native: version_from lạ thì lỗi' {
            Throws { Resolve-NativeComponents @([pscustomobject]@{ name = 'x'; version = 'd'; version_from = 'khac' }) $Repo @{} } 'không hỗ trợ'
        }
        $sumDir = Join-Path $tmp 'sums'
        [void](New-Item -ItemType Directory -Path $sumDir)
        'a', 'b' | ForEach-Object { [IO.File]::WriteAllText((Join-Path $sumDir "$_.txt"), "nội dung $_") }
        Write-Sha256Sums $sumDir @('a.txt', 'b.txt')
        Check 'SHA256SUMS: đúng thì đạt' { Assert-Sha256Sums $sumDir @('a.txt', 'b.txt'); $true }
        Check 'SHA256SUMS: thiếu file trong danh sách thì lỗi' { Throws { Assert-Sha256Sums $sumDir @('a.txt', 'b.txt', 'c.txt') } 'cần' }
        [IO.File]::WriteAllText((Join-Path $sumDir 'b.txt'), 'đã sửa')
        Check 'SHA256SUMS: file bị sửa thì lỗi' { Throws { Assert-Sha256Sums $sumDir @('a.txt', 'b.txt') } 'không khớp' }

        # --- cargo-about → văn bản ---------------------------------------------------------------------------------------
        # crate a: có file riêng (dòng bản quyền riêng) nhưng cargo-about trả văn bản chuẩn; crate b: không có file;
        # crate c: có giấy phép nhúng trong mã của chính nó; crate d: có NOTICE.
        $reg = Join-Path $tmp 'registry'
        foreach ($c in 'a-1.0.0', 'b-2.0.0', 'c-3.0.0', 'd-4.0.0', 'm-5.0.0') { [void](New-Item -ItemType Directory -Path (Join-Path $reg $c)) }
        [IO.File]::WriteAllText((Join-Path $reg 'a-1.0.0/LICENSE-MIT'), "MIT License`n`nCopyright (c) Tác giả A`n")
        [IO.File]::WriteAllText((Join-Path $reg 'c-3.0.0/LICENSE'), "Văn bản của c`n")
        [void](New-Item -ItemType Directory -Path (Join-Path $reg 'c-3.0.0/src'))
        [IO.File]::WriteAllText((Join-Path $reg 'c-3.0.0/src/nhung.rs'), "// giấy phép nhúng`n")
        [IO.File]::WriteAllText((Join-Path $reg 'd-4.0.0/LICENSE'), "Văn bản của d`n")
        [IO.File]::WriteAllText((Join-Path $reg 'd-4.0.0/NOTICE'), "NOTICE của d`n")
        [IO.File]::WriteAllText((Join-Path $reg 'm-5.0.0/LICENSE'), "MPL của m`n")
        function Krate($n, $v) {
            [pscustomobject]@{ name = $n; version = $v; manifest_path = (Join-Path $reg "$n-$v/Cargo.toml"); license = 'MIT'; repository = $null }
        }
        function Use($n, $v) { [pscustomobject]@{ crate = (Krate $n $v); path = $null } }
        $std = 'VĂN BẢN CHUẨN SPDX MIT'
        $about = [pscustomobject]@{
            crates   = @('a 1.0.0', 'b 2.0.0', 'c 3.0.0', 'd 4.0.0') | ForEach-Object { $n, $v = $_ -split ' '; [pscustomobject]@{ package = (Krate $n $v); license = 'MIT' } }
            licenses = @(
                [pscustomobject]@{ id = 'MIT'; name = 'MIT License'; text = $std; source_path = $null; used_by = @((Use a 1.0.0), (Use b 2.0.0)) }
                [pscustomobject]@{ id = 'MIT'; name = 'MIT License'; text = 'văn bản nhúng của c'; source_path = (Join-Path $reg 'c-3.0.0/src/nhung.rs'); used_by = @((Use c 3.0.0)) }
                [pscustomobject]@{ id = 'MIT'; name = 'MIT License'; text = 'văn bản lấy từ crate khác'; source_path = (Join-Path $reg 'x/LICENSE'); used_by = @((Use c 3.0.0)) }
                [pscustomobject]@{ id = 'MIT'; name = 'MIT License'; text = 'Văn bản của d'; source_path = (Join-Path $reg 'd-4.0.0/LICENSE'); used_by = @((Use d 4.0.0)) }
            )
        }
        $r = ConvertFrom-CargoAbout @($about) @('m')
        function UsersOf($text) { @($r.Blocks | Where-Object { $_.Text -eq $text } | ForEach-Object { @($_.Users) }) }
        Check 'crate có file riêng: in nguyên văn file, không dùng văn bản chuẩn' {
            ((UsersOf "MIT License`n`nCopyright (c) Tác giả A") -contains 'a 1.0.0') -and ((UsersOf $std) -notcontains 'a 1.0.0')
        }
        Check 'crate không có file: dùng văn bản cargo-about, ghi rõ' {
            $b = @($r.Blocks | Where-Object { $_.Text -eq $std })
            $b.Count -eq 1 -and (@($b[0].Users) -join ',') -eq 'b 2.0.0' -and $b[0].Title -match 'không kèm file'
        }
        Check 'giấy phép nhúng trong mã của chính crate được giữ; văn bản từ thư mục khác bị bỏ' {
            ((UsersOf 'văn bản nhúng của c') -contains 'c 3.0.0') -and -not (UsersOf 'văn bản lấy từ crate khác')
        }
        Check 'NOTICE của crate được chép' { (UsersOf 'NOTICE của d') -contains 'd 4.0.0' }
        Check 'MPL-2.0 ngoài danh sách thì lỗi' {
            $bad = [pscustomobject]@{
                crates   = @([pscustomobject]@{ package = (Krate 'b' '2.0.0'); license = 'MPL-2.0' })
                licenses = @([pscustomobject]@{ id = 'MPL-2.0'; name = 'MPL'; text = 'x'; source_path = $null; used_by = @((Use b 2.0.0)) })
            }
            Throws { ConvertFrom-CargoAbout @($bad) @('m') } 'MPL-2.0'
        }
        Check 'crate không có văn bản nào thì lỗi' {
            $bad = [pscustomobject]@{ crates = @([pscustomobject]@{ package = (Krate 'b' '2.0.0'); license = 'MIT' }); licenses = @() }
            Throws { ConvertFrom-CargoAbout @($bad) @() } 'không có văn bản'
        }

        # --- sourcemap → gói npm ------------------------------------------------------------------------------------------
        $gui = Join-Path $tmp 'gui'
        $assets = Join-Path $gui 'dist/assets'
        [void](New-Item -ItemType Directory -Path $assets)
        $native = @([pscustomobject]@{ name = 'vite runtime'; match = '^\u0000|^vite/' })
        function Write-Map([string[]]$sources) {
            Get-ChildItem $assets -Filter *.map | Remove-Item
            [IO.File]::WriteAllText((Join-Path $assets 'index.js.map'), (@{ version = 3; sources = $sources } | ConvertTo-Json))
        }
        Write-Map @('../../node_modules/react/index.js', '../../node_modules/@scope/pkg/x.js',
            '../../node_modules/a/node_modules/b/y.js', '../../src/App.tsx', "`u{0}vite/preload-helper.js")
        Check 'sourcemap: gói trong node_modules (kể cả lồng, có scope), bỏ src/, nhận module ảo Vite' {
            $b = Get-BundledNpmPackages $assets (Join-Path $gui 'src') $native
            ($b.Packages -join ',') -eq '@scope/pkg,a/node_modules/b,react' -and ($b.NativeHits -join ',') -eq 'vite runtime'
        }
        # Hai bản của b: bản ở gốc (1.0.0, MIT) và bản lồng trong a (2.0.0, ISC). Phải đọc đúng bản lồng.
        $nm = Join-Path $gui 'node_modules'
        foreach ($p in @(@('b', 'b', '1.0.0', 'MIT'), @('a/node_modules/b', 'b', '2.0.0', 'ISC'))) {
            $d = Join-Path $nm $p[0]
            [void](New-Item -ItemType Directory -Force -Path $d)
            [IO.File]::WriteAllText((Join-Path $d 'package.json'), (@{ name = $p[1]; version = $p[2]; license = $p[3] } | ConvertTo-Json))
            [IO.File]::WriteAllText((Join-Path $d 'LICENSE'), "giấy phép b $($p[2])")
        }
        Check 'npm lồng: đọc đúng phiên bản và giấy phép của bản lồng' {
            $b = Get-BundledNpmPackages $assets (Join-Path $gui 'src') $native
            $r = @(Get-NpmNotices @($b.Packages | Where-Object { $_ -like '*b' }) $nm @('MIT', 'ISC'))
            $r.Count -eq 1 -and $r[0].Name -eq 'b' -and $r[0].Version -eq '2.0.0' -and $r[0].Texts[0].Text -eq 'giấy phép b 2.0.0'
        }
        Write-Map @('../../src/App.tsx', '../../../khac/z.js')
        Check 'sourcemap: nguồn lạ thì lỗi' { Throws { Get-BundledNpmPackages $assets (Join-Path $gui 'src') $native } 'nguồn lạ' }
        Get-ChildItem $assets -Filter *.map | Remove-Item
        Check 'không có sourcemap thì lỗi' { Throws { Get-BundledNpmPackages $assets (Join-Path $gui 'src') $native } 'sourcemap' }
        [IO.File]::WriteAllText((Join-Path $assets 'a.css'), '@font-face { src: url(font.woff2) }')
        Check 'CSS kéo font/ảnh ngoài thì lỗi' { Throws { Assert-CssSelfContained $assets } '@font-face' }
        [IO.File]::WriteAllText((Join-Path $assets 'a.css'), '.x { background: url("data:image/svg+xml;utf8,<svg/>") }')
        Check 'CSS chỉ có data: URL thì đạt' { Assert-CssSelfContained $assets; $true }
        Check 'giấy phép npm: OR thì đủ một vế, AND/WITH phải khớp nguyên' {
            $allow = @('MIT', 'Apache-2.0', 'ISC')
            (Test-NpmLicenseAllowed 'MIT' $allow) -and (Test-NpmLicenseAllowed '(MIT OR Apache-2.0)' $allow) -and
                (Test-NpmLicenseAllowed 'GPL-3.0 OR ISC' $allow) -and -not (Test-NpmLicenseAllowed 'GPL-3.0' $allow) -and
                -not (Test-NpmLicenseAllowed 'MIT AND GPL-3.0' $allow)
        }

        $pe = Join-Path $tmp 'gia.exe'
        $bytes = [byte[]]::new(0x100)
        $bytes[0] = 0x4D; $bytes[1] = 0x5A; $bytes[0x3C] = 0x80
        $bytes[0x80] = 0x50; $bytes[0x81] = 0x45; $bytes[0x98] = 0x0B; $bytes[0x99] = 0x02; $bytes[0x9A] = 14; $bytes[0x9B] = 51
        [IO.File]::WriteAllBytes($pe, $bytes)
        Check 'PE: đọc phiên bản linker trong optional header' { (Get-PeLinkerVersion $pe) -eq '14.51' }
        Check 'PE: linker 14.51 khớp MSVC 14.51.36231' { Assert-ExeLinkerMatchesMsvc $pe '14.51.36231'; $true }
        Check 'PE: linker 14.51 với MSVC 14.50.35717 thì lỗi' { Throws { Assert-ExeLinkerMatchesMsvc $pe '14.50.35717' } 'linker 14.51' }
        Check 'PE: MSVC sai dạng thì lỗi' { Throws { Assert-ExeLinkerMatchesMsvc $pe 'chưa xác định' } 'sai dạng' }
        [IO.File]::WriteAllText((Join-Path $tmp 'khong-pe.exe'), 'không phải PE')
        Check 'PE: file không phải PE thì lỗi' { Throws { Get-PeLinkerVersion (Join-Path $tmp 'khong-pe.exe') } 'không phải file PE' }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --- Kết quả thật của New-ThirdPartyNotices.ps1 (chỉ đọc) ------------------------------------------------------
# Đọc được cả bộ file thì mới kiểm tiếp; thiếu hay hỏng file thì báo HỎNG như mọi mục khác (không ném lỗi thô).
$loaded = $false
if ($NoticesDir) {
    Check 'thư mục kết quả có đủ THIRD-PARTY-NOTICES.txt, third-party-notices.json, SHA256SUMS.txt' {
        $miss = @('THIRD-PARTY-NOTICES.txt', 'third-party-notices.json', 'SHA256SUMS.txt' |
                Where-Object { -not (Test-Path -LiteralPath (Join-Path $NoticesDir $_) -PathType Leaf) })
        if ($miss) { throw "thiếu: $($miss -join ', ') trong $NoticesDir" }
        $txtPath = Join-Path $NoticesDir 'THIRD-PARTY-NOTICES.txt'
        $script:bytes = [IO.File]::ReadAllBytes($txtPath)
        $script:txt = [IO.File]::ReadAllText($txtPath)
        $script:sum = Get-Content -LiteralPath (Join-Path $NoticesDir 'third-party-notices.json') -Raw | ConvertFrom-Json
        $script:loaded = $true
        $true
    }
}
if ($loaded) {
    $pkg = Get-Content -LiteralPath (Join-Path $Repo 'apps/gui/package.json') -Raw | ConvertFrom-Json
    $npmNames = @($sum.npm | ForEach-Object { $_.name })
    Check 'SHA256SUMS.txt khớp, đủ đúng các file đi kèm' {
        Assert-Sha256Sums $NoticesDir (@($sum.files) + 'third-party-notices.json'); $true
    }
    Check 'file có BOM UTF-8' { ($bytes[0..2] -join ',') -eq '239,187,191' }
    Check 'npm: react, react-dom, @tauri-apps/api có trong bundle' {
        -not @('react', 'react-dom', '@tauri-apps/api' | Where-Object { $npmNames -notcontains $_ })
    }
    Check 'npm: không có gói chỉ dùng lúc dev (devDependencies, vitest, typescript)' {
        $dev = @($pkg.devDependencies.PSObject.Properties.Name) + 'vitest', 'typescript', '@playwright/test'
        $hit = @($dev | Where-Object { $npmNames -contains $_ })
        if ($hit) { throw "có: $($hit -join ', ')" }
        $true
    }
    Check 'npm: mọi gói có trong danh sách 1.2 của file' {
        -not @($sum.npm | Where-Object { $txt -notmatch [regex]::Escape("  $($_.name) $($_.version): ") })
    }
    Check 'crate MPL-2.0: có link mã nguồn crates.io đúng phiên bản' {
        $mpl = @($sum.crates | Where-Object { $_.ids -contains 'MPL-2.0' })
        $mpl.Count -ge 1 -and -not @($mpl | Where-Object {
                $txt -notmatch [regex]::Escape("https://static.crates.io/crates/$($_.name)/$($_.name)-$($_.version).crate") })
    }
    Check 'crate nào cũng có ít nhất một văn bản giấy phép' {
        $users = @{}
        foreach ($b in $sum.blocks) { foreach ($u in $b.users) { $users[$u] = $true } }
        $miss = @($sum.crates | Where-Object { -not $users.ContainsKey("$($_.name) $($_.version)") })
        if ($miss) { throw "thiếu: $(($miss | ForEach-Object { "$($_.name) $($_.version)" }) -join ', ')" }
        $true
    }
    Check 'crate giấy phép phức tạp (aws-lc-sys, zstd-sys) và tauri có văn bản' {
        $users = @($sum.blocks | ForEach-Object { $_.users } | ForEach-Object { ($_ -split ' ')[0] })
        -not @('aws-lc-sys', 'zstd-sys', 'tauri' | Where-Object { $users -notcontains $_ })
    }
    Check 'crate của dự án (tos-*) không bị liệt kê' { -not @($sum.crates | Where-Object { $_.name -like 'tos-*' -or $_.name -eq 'tos' }) }
    $nat = @{}
    foreach ($n in $sum.native) { $nat[[string]$n.from] = $n }
    Check 'đủ 4 thành phần native, có trong file' {
        @($sum.native).Count -ge 4 -and -not @($sum.native | Where-Object { -not $txt.Contains($_.name) })
    }
    Check 'native: phiên bản thật đã ghi (WebView2 SDK 1.0.x.y, rustc, vite)' {
        ([string]$nat['webview2-sdk'].version -match '^1\.0\.\d+\.\d+$') -and
            ([string]$nat['rustc'].version -match '^rustc \d+\.\d+\.\d+') -and
            ([string]$nat['npm:vite'].version -match '^\d+\.\d+\.\d+') -and
            $txt.Contains("Phiên bản: $($nat['webview2-sdk'].version) ")
    }
    Check 'native: phiên bản MSVC thật đã ghi (notices phải sinh trên Windows)' {
        $v = [string]$nat['msvc'].version
        ($v -match '^\d+\.\d+\.\d+$') -and $txt.Contains("Phiên bản: $v ")
    }
    foreach ($e in $Exe) {
        Check "exe: linker của $(Split-Path -Leaf $e) trùng MSVC trong notices" {
            Assert-ExeLinkerMatchesMsvc $e ([string]$nat['msvc'].version); $true
        }
    }
    Check 'RUST-STD-COPYRIGHT.html đi kèm, là bản quyền thư viện chuẩn Rust' {
        $f = Join-Path $NoticesDir 'RUST-STD-COPYRIGHT.html'
        (@($sum.files) -contains 'RUST-STD-COPYRIGHT.html') -and (Test-Path $f) -and
            ([IO.File]::ReadAllText($f) -match 'Copyright notices for The Rust Standard Library')
    }
    if ($AgainstToolchain) {
        Check 'toolchain: RUST-STD-COPYRIGHT.html trùng từng byte với bản trong sysroot' {
            $src = Join-Path @(& rustc --print sysroot)[0] 'share/doc/rust/COPYRIGHT-library.html'
            (Get-FileHash -LiteralPath (Join-Path $NoticesDir 'RUST-STD-COPYRIGHT.html')).Hash -eq (Get-FileHash -LiteralPath $src).Hash
        }
        Check 'toolchain: phiên bản rustc trùng' { [string]$nat['rustc'].version -eq @(& rustc --version)[0] }
        Check 'toolchain: WebView2 SDK trùng crate webview2-com-sys trong Cargo.lock của src-tauri (và DLL trên Windows)' {
            $lock = [IO.File]::ReadAllText((Join-Path $Repo 'apps/gui/src-tauri/Cargo.lock'))
            $m = [regex]::Matches($lock, '(?m)^name = "webview2-com-sys"\r?\nversion = "([^"]+)"')
            if ($m.Count -ne 1) { throw "Cargo.lock có $($m.Count) bản webview2-com-sys" }
            $ver = $m[0].Groups[1].Value
            $home_ = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
            $dir = @(Get-ChildItem (Join-Path $home_ 'registry/src') -Directory | ForEach-Object { Join-Path $_.FullName "webview2-com-sys-$ver" } |
                    Where-Object { Test-Path $_ })[0]
            if (-not $dir) { throw "không thấy webview2-com-sys-$ver trong registry (cargo fetch)" }
            (Get-WebView2SdkVersion $dir) -eq [string]$nat['webview2-sdk'].version
        }
        Check 'toolchain: phiên bản vite trùng node_modules' {
            [string]$nat['npm:vite'].version -eq [string](Get-Content (Join-Path $Repo 'apps/gui/node_modules/vite/package.json') -Raw | ConvertFrom-Json).version
        }
    }
    Check 'npm: mỗi tên + phiên bản chỉ một lần' {
        $keys = @($sum.npm | ForEach-Object { "$($_.name)@$($_.version)" })
        $keys.Count -eq @($keys | Sort-Object -Unique).Count
    }
    Check 'thư mục build riêng: apps/gui/dist không bị ghi .map' {
        -not (Test-Path (Join-Path $Repo 'apps/gui/dist')) -or -not @(Get-ChildItem (Join-Path $Repo 'apps/gui/dist') -Recurse -Filter *.map)
    }
}

if ($script:failed.Count) {
    Write-Host "`n$($script:failed.Count) mục HỎNG: $($script:failed -join '; ')"
    exit 1
}
Write-Host "`nMọi mục ĐẠT."
# exit 0 tường minh: không thì mã thoát của bước Actions (pwsh) là $LASTEXITCODE còn sót từ lệnh ngoài cuối cùng
# (ví dụ ca thử đóng gói lỗi cố ý trả 1).
exit 0
