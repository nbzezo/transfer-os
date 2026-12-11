<#
.SYNOPSIS
  Tự kiểm THIRD-PARTY-NOTICES (P6-5).

.DESCRIPTION
  Không tham số: kiểm các hàm của scripts/notices/Notices.psm1 bằng dữ liệu giả (không cần cargo-about hay npm),
  cộng đối chiếu about.toml với deny.toml, phiên bản cargo-about trong ci.yml, native.json.
  -NoticesDir <dir>: kiểm thêm kết quả của New-ThirdPartyNotices.ps1 trong thư mục đó (react có, gói chỉ dùng lúc dev
  không có, crate MPL-2.0 có link mã nguồn, crate nào cũng có văn bản giấy phép...).
  Thoát mã 0 khi mọi mục đạt, khác 0 kèm danh sách mục hỏng.

.EXAMPLE
  pwsh -File .\scripts\Test-ThirdPartyNotices.ps1
.EXAMPLE
  pwsh -File .\scripts\Test-ThirdPartyNotices.ps1 -NoticesDir .\target\notices
#>
[CmdletBinding()]
param([string]$NoticesDir)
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
    Check 'ci.yml cài đúng phiên bản cargo-about ghim' {
        $ci = [IO.File]::ReadAllText((Join-Path $Repo '.github/workflows/ci.yml'))
        $ci -match [regex]::Escape("cargo install cargo-about --version =$(Get-CargoAboutVersion) --locked")
    }

    # --- native.json -----------------------------------------------------------------------------------------------
    Check 'native.json đủ trường và có CRT, thư viện chuẩn Rust, WebView2 loader, Vite' {
        $n = Read-NativeComponents (Join-Path $PSScriptRoot 'notices/native.json') $Repo
        $names = $n.name -join "`n"
        ($names -match 'Visual C\+\+ runtime') -and ($names -match 'Thư viện chuẩn Rust') -and
            ($names -match 'WebView2 Loader') -and ($names -match 'Vite') -and
            -not @($n | Where-Object { $_.PSObject.Properties['license_file'] -and -not $_.Text })
    }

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

    # --- Kết quả thật của New-ThirdPartyNotices.ps1 ------------------------------------------------------------------
    if ($NoticesDir) {
        $txtPath = Join-Path $NoticesDir 'THIRD-PARTY-NOTICES.txt'
        $bytes = [IO.File]::ReadAllBytes($txtPath)
        $txt = [IO.File]::ReadAllText($txtPath)
        $sum = Get-Content -LiteralPath (Join-Path $NoticesDir 'third-party-notices.json') -Raw | ConvertFrom-Json
        $pkg = Get-Content -LiteralPath (Join-Path $Repo 'apps/gui/package.json') -Raw | ConvertFrom-Json
        $npmNames = @($sum.npm | ForEach-Object { $_.name })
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
        Check 'đủ 4 thành phần native' { @($sum.native).Count -ge 4 -and -not @($sum.native | Where-Object { -not $txt.Contains($_) }) }
        Check 'RUST-STD-COPYRIGHT.html đi kèm, trùng từng byte với bản của toolchain đang dùng' {
            $f = Join-Path $NoticesDir 'RUST-STD-COPYRIGHT.html'
            $src = Join-Path @(& rustc --print sysroot)[0] 'share/doc/rust/COPYRIGHT-library.html'
            (@($sum.files) -contains 'RUST-STD-COPYRIGHT.html') -and (Test-Path $f) -and
                (Get-FileHash -LiteralPath $f).Hash -eq (Get-FileHash -LiteralPath $src).Hash
        }
        Check 'npm: mỗi tên + phiên bản chỉ một lần' {
            $keys = @($sum.npm | ForEach-Object { "$($_.name)@$($_.version)" })
            $keys.Count -eq @($keys | Sort-Object -Unique).Count
        }
        Check 'thư mục build riêng: apps/gui/dist không bị ghi .map' {
            -not (Test-Path (Join-Path $Repo 'apps/gui/dist')) -or -not @(Get-ChildItem (Join-Path $Repo 'apps/gui/dist') -Recurse -Filter *.map)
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
