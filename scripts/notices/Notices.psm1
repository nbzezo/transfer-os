# Hàm dùng chung của scripts/New-ThirdPartyNotices.ps1 và scripts/Test-ThirdPartyNotices.ps1 (xem scripts/notices/README.md).
# Mọi lỗi là `throw` kèm câu tiếng Việt: thiếu văn bản, giấy phép ngoài danh sách, nguồn lạ trong bundle đều phải đỏ.
Set-StrictMode -Version 3.0

# Phiên bản cargo-about đã duyệt (lead chính, 2026-12-12). Đổi phiên bản = sửa ở đây, ci.yml và README.
$script:CargoAboutVersion = '0.9.3'

# Tên file giấy phép trong thư mục gốc của một crate/gói npm (so không phân biệt hoa thường).
$script:LicenseFilePattern = '^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)([-_.].*)?$'

function Get-CargoAboutVersion { $script:CargoAboutVersion }

# Bỏ chú thích TOML (`#` đến hết dòng, trừ `#` nằm trong chuỗi "..."). Mọi hàm đọc TOML dưới đây gọi trước khi
# tìm, để dòng ngoại lệ bị comment không còn được tính (Codex, 2026-12-12).
function Remove-TomlComments([string]$Toml) {
    $lines = foreach ($line in ($Toml -replace "`r`n", "`n") -split "`n") {
        $inStr = $false; $cut = $line.Length
        for ($i = 0; $i -lt $line.Length; $i++) {
            $ch = $line[$i]
            if ($inStr -and $ch -eq '\') { $i++; continue }
            if ($ch -eq '"') { $inStr = -not $inStr; continue }
            if (-not $inStr -and $ch -eq '#') { $cut = $i; break }
        }
        $line.Substring(0, $cut).TrimEnd()
    }
    $lines -join "`n"
}

# Danh sách SPDX trong một mảng TOML `key = [ "A", "B" ]` (nhiều dòng được).
function Get-TomlStringArray([string]$Toml, [string]$Key) {
    $noComments = Remove-TomlComments $Toml
    $m = [regex]::Match($noComments, "(?ms)^\s*$([regex]::Escape($Key))\s*=\s*\[(.*?)\]")
    if (-not $m.Success) { throw "Không thấy mảng '$Key'." }
    @([regex]::Matches($m.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
}

# deny.toml: (allow chung, bảng crate → giấy phép ngoại lệ).
function Read-DenyLicenses([string]$DenyToml) {
    $DenyToml = Remove-TomlComments $DenyToml
    $section = [regex]::Match($DenyToml, '(?ms)^\[licenses\]\s*$(.*?)(?=^\[(?!licenses\])|\z)').Groups[1].Value
    if (-not $section) { throw 'deny.toml không có [licenses].' }
    $allow = Get-TomlStringArray $section 'allow'
    $exceptions = @{}
    foreach ($m in [regex]::Matches($section, '\{\s*crate\s*=\s*"([^"]+)"\s*,\s*allow\s*=\s*\[([^\]]*)\]\s*\}')) {
        $exceptions[$m.Groups[1].Value] = @([regex]::Matches($m.Groups[2].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
    }
    [pscustomobject]@{ Allow = $allow; Exceptions = $exceptions }
}

# about.toml: (accepted chung, bảng crate → accepted riêng).
function Read-AboutLicenses([string]$AboutToml) {
    $AboutToml = Remove-TomlComments $AboutToml
    $top = ($AboutToml -split '(?m)^\[')[0]
    $accepted = Get-TomlStringArray $top 'accepted'
    $crates = @{}
    foreach ($m in [regex]::Matches($AboutToml, '(?ms)^\[([A-Za-z0-9_-]+)\]\s*$(.*?)(?=^\[|\z)')) {
        $crates[$m.Groups[1].Value] = Get-TomlStringArray $m.Groups[2].Value 'accepted'
    }
    [pscustomobject]@{ Accepted = $accepted; Crates = $crates }
}

# about.toml phải khớp deny.toml: cùng danh sách chung, cùng ngoại lệ theo crate (thứ tự không tính).
function Assert-LicenseListsMatch([string]$DenyToml, [string]$AboutToml) {
    $deny = Read-DenyLicenses $DenyToml
    $about = Read-AboutLicenses $AboutToml
    $a = @($deny.Allow | Sort-Object); $b = @($about.Accepted | Sort-Object)
    if (($a -join '|') -ne ($b -join '|')) {
        throw "about.toml accepted ($($b -join ', ')) khác deny.toml allow ($($a -join ', '))."
    }
    $names = @(@($deny.Exceptions.Keys) + @($about.Crates.Keys) | Sort-Object -Unique)
    foreach ($n in $names) {
        $x = @($deny.Exceptions[$n] | Where-Object { $_ } | Sort-Object) -join '|'
        $y = @($about.Crates[$n] | Where-Object { $_ } | Sort-Object) -join '|'
        if ($x -ne $y) { throw "Ngoại lệ của crate '$n' lệch: deny.toml [$x], about.toml [$y]." }
    }
    $deny
}

# File giấy phép ở gốc thư mục `Dir`, sắp theo tên.
function Get-LicenseFiles([string]$Dir) {
    @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $script:LicenseFilePattern } | Sort-Object Name)
}

function Read-Text([string]$Path) {
    ([IO.File]::ReadAllText($Path) -replace "`r`n", "`n").TrimEnd()
}

# Kết quả `cargo about generate --format json` (một hoặc nhiều workspace) → khối văn bản { Title, Text, Users[] } (gom
# theo văn bản giống hệt) và bảng crate. Quy tắc (điều phối, 2026-12-12: in nguyên văn file của crate):
# - Mỗi crate: in nguyên văn MỌI file giấy phép ở gốc thư mục của chính nó (LICENSE*, COPYING*, NOTICE*...), cộng văn
#   bản cargo-about tìm thấy trong file khác của chính crate (giấy phép nhúng trong mã, ví dụ ring, schemars).
# - Văn bản cargo-about lấy từ thư mục crate khác hoặc văn bản chuẩn SPDX chỉ dùng khi crate không có file giấy phép
#   nào, và ghi rõ như vậy. cargo-about gán văn bản theo nhóm, không theo từng crate, nên không dùng cho crate có file.
# - Crate dùng MPL-2.0 phải nằm trong `MplCrates`.
function ConvertFrom-CargoAbout([object[]]$AboutJson, [string[]]$MplCrates) {
    $blocks = [ordered]@{}
    $crates = @{}
    $aboutTexts = @{}   # crate → danh sách { Id, Name, Text, SourcePath }
    foreach ($about in $AboutJson) {
        foreach ($c in $about.crates) {
            $p = $c.package
            $crates["$($p.name) $($p.version)"] = [pscustomobject]@{
                Name = $p.name; Version = $p.version; License = [string]$p.license; Repository = [string]$p.repository
                Dir = Split-Path -Parent $p.manifest_path; Ids = [Collections.Generic.SortedSet[string]]::new()
            }
        }
        foreach ($l in $about.licenses) {
            foreach ($u in $l.used_by) {
                $id = "$($u.crate.name) $($u.crate.version)"
                if (-not $aboutTexts.ContainsKey($id)) { $aboutTexts[$id] = [Collections.Generic.List[object]]::new() }
                $aboutTexts[$id].Add([pscustomobject]@{
                    Id = [string]$l.id; Name = [string]$l.name; SourcePath = [string]$l.source_path
                    Text = (([string]$l.text) -replace "`r`n", "`n").TrimEnd()
                })
            }
        }
    }
    $add = {
        param($title, $text, $user)
        if (-not $blocks.Contains($text)) {
            $blocks[$text] = [pscustomobject]@{ Title = $title; Text = $text; Users = [Collections.Generic.SortedSet[string]]::new() }
        }
        [void]$blocks[$text].Users.Add($user)
    }
    foreach ($id in @($crates.Keys | Sort-Object)) {
        $c = $crates[$id]
        if (-not $aboutTexts.ContainsKey($id)) { throw "Crate $id không có văn bản giấy phép nào trong kết quả cargo-about." }
        foreach ($t in $aboutTexts[$id]) {
            [void]$c.Ids.Add($t.Id)
            if ($t.Id -eq 'MPL-2.0' -and $MplCrates -notcontains $c.Name) {
                throw "Crate $id dùng MPL-2.0 nhưng không có trong danh sách ngoại lệ đã duyệt."
            }
        }
        $dir = [IO.Path]::GetFullPath($c.Dir).TrimEnd('\', '/')
        $own = @(Get-LicenseFiles $dir)
        $ownPaths = @($own | ForEach-Object { $_.FullName })
        if ($own) {
            foreach ($f in $own) { & $add "$($f.Name) (file của crate)" (Read-Text $f.FullName) $id }
            foreach ($t in $aboutTexts[$id]) {
                if (-not $t.SourcePath) { continue }
                $sp = [IO.Path]::GetFullPath($t.SourcePath)
                $inCrate = $sp.StartsWith($dir + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
                if ($inCrate -and $ownPaths -notcontains $sp) {
                    & $add "$($t.Id), trong $($sp.Substring($dir.Length + 1) -replace '\\', '/') của crate" $t.Text $id
                }
            }
        } else {
            foreach ($t in $aboutTexts[$id]) {
                & $add "$($t.Name) ($($t.Id)); crate không kèm file giấy phép, văn bản do cargo-about chọn" $t.Text $id
            }
        }
    }
    [pscustomobject]@{ Blocks = @($blocks.Values); Crates = $crates }
}

# Gói npm thực sự nằm trong bundle: đọc `sources` của mọi *.map trong `AssetsDir`. Nguồn của dự án (dưới `SrcDir`) bỏ
# qua; nguồn khác không thuộc node_modules phải khớp `match` của một mục native, không thì lỗi.
function Get-BundledNpmPackages([string]$AssetsDir, [string]$SrcDir, [object[]]$Native) {
    $maps = @(Get-ChildItem -LiteralPath $AssetsDir -Filter *.map -File)
    if (-not $maps) { throw "Không có sourcemap trong $AssetsDir (cần build với --sourcemap hidden)." }
    $srcNorm = ([IO.Path]::GetFullPath($SrcDir) -replace '\\', '/').TrimEnd('/') + '/'
    $pkgs = [Collections.Generic.SortedSet[string]]::new()
    $nativeHits = [Collections.Generic.SortedSet[string]]::new()
    foreach ($m in $maps) {
        $map = Get-Content -LiteralPath $m.FullName -Raw | ConvertFrom-Json
        foreach ($s in $map.sources) {
            $n = $s -replace '\\', '/'
            # Giữ cả chuỗi gói lồng ("a/node_modules/b") để đọc đúng bản của b nằm trong a, không phải bản ở gốc.
            $pm = [regex]::Match($n, 'node_modules/((?:@[^/]+/)?[^/]+(?:/node_modules/(?:@[^/]+/)?[^/]+)*)/')
            if ($pm.Success) { [void]$pkgs.Add($pm.Groups[1].Value); continue }
            # Module ảo (\0..., "rolldown:runtime") không phải đường dẫn: chỉ xét được qua `match` của native.json.
            if ($n -notmatch "`0" -and $n -notmatch '^[A-Za-z][A-Za-z0-9+.-]+:') {
                $abs = if ($n -match '^[A-Za-z]:/|^/') { $n } else { [IO.Path]::GetFullPath((Join-Path $m.DirectoryName $n)) -replace '\\', '/' }
                if ($abs.StartsWith($srcNorm, [StringComparison]::OrdinalIgnoreCase)) { continue }
            }
            $hit = $Native | Where-Object { $_.PSObject.Properties['match'] -and $n -match $_.match } | Select-Object -First 1
            if (-not $hit) { throw "Bundle có nguồn lạ '$n' (không thuộc src/ hay node_modules/, không khớp mục native nào)." }
            [void]$nativeHits.Add($hit.name)
        }
    }
    [pscustomobject]@{ Packages = @($pkgs); NativeHits = @($nativeHits) }
}

# CSS đã build không được kéo tài nguyên ngoài (font, ảnh của gói) mà sourcemap JS không thấy.
function Assert-CssSelfContained([string]$AssetsDir) {
    foreach ($css in Get-ChildItem -LiteralPath $AssetsDir -Filter *.css -File) {
        $t = Get-Content -LiteralPath $css.FullName -Raw
        if ($t -match '@font-face|url\((?!\s*["'']?data:)') { throw "CSS $($css.Name) có @font-face/url(...): cần rà giấy phép tài nguyên đó." }
    }
}

# Giấy phép SPDX của gói npm có thuộc danh sách cho phép không (biểu thức đơn hoặc "A OR B").
function Test-NpmLicenseAllowed([string]$License, [string[]]$Allow) {
    $parts = @($License.Trim('(', ')') -split '\s+OR\s+' | ForEach-Object { $_.Trim('(', ')', ' ') })
    if ($License -match '\sAND\s|\sWITH\s') { return @($License) -in @($Allow) }
    [bool](@($parts | Where-Object { $Allow -contains $_ }).Count)
}

# Thông tin và văn bản giấy phép của từng gói npm trong bundle. `Packages` là đường dẫn tính từ `NodeModules` (có thể
# lồng: "a/node_modules/b"); tên lấy từ package.json, gom theo tên + phiên bản.
function Get-NpmNotices([string[]]$Packages, [string]$NodeModules, [string[]]$Allow) {
    $seen = @{}
    foreach ($rel in $Packages) {
        $dir = Join-Path $NodeModules $rel
        $pj = Join-Path $dir 'package.json'
        if (-not (Test-Path -LiteralPath $pj)) { throw "Không thấy node_modules/$rel (chạy npm ci)." }
        $meta = Get-Content -LiteralPath $pj -Raw | ConvertFrom-Json
        $name = [string]$meta.name
        if ($seen.ContainsKey("$name@$($meta.version)")) { continue }
        $seen["$name@$($meta.version)"] = $true
        $lic = if ($meta.PSObject.Properties['license']) { [string]$meta.license } else { '' }
        if (-not $lic -or -not (Test-NpmLicenseAllowed $lic $Allow)) { throw "Gói npm $name có giấy phép '$lic' ngoài danh sách cho phép." }
        $files = Get-LicenseFiles $dir
        if (-not $files) { throw "Gói npm $name $($meta.version) không kèm file giấy phép." }
        [pscustomobject]@{
            Name = $name; Version = [string]$meta.version; License = $lic
            Texts = @($files | ForEach-Object { [pscustomobject]@{ File = $_.Name; Text = Read-Text $_.FullName } })
        }
    }
}

# scripts/notices/native.json: mỗi mục đủ name, version, source, license, reason. Chỉ đọc và kiểm trường, không chạy
# công cụ nào (dùng được ở job ký số); phiên bản thật và văn bản do Resolve-NativeComponents điền.
function Read-NativeComponents([string]$Path) {
    $data = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    foreach ($c in $data.components) {
        foreach ($f in 'name', 'version', 'source', 'license', 'reason') {
            if (-not $c.PSObject.Properties[$f] -or -not [string]$c.$f) { throw "native.json: mục '$($c.name)' thiếu '$f'." }
        }
    }
    @($data.components)
}

# Phiên bản WebView2 SDK mà crate webview2-com-sys mang theo (WebView2LoaderStatic.lib được link vào tos.exe):
# hằng CORE_WEBVIEW_TARGET_PRODUCT_VERSION "<edge>.0.<build>.<patch>" trong src/bindings.rs ứng với SDK
# 1.0.<build>.<patch>. Trên Windows đối chiếu thêm FileVersion của WebView2Loader.dll cùng gói; lệch là lỗi.
function Get-WebView2SdkVersion([string]$CrateDir) {
    $bindings = Join-Path $CrateDir 'src/bindings.rs'
    if (-not (Test-Path -LiteralPath $bindings)) { throw "Không thấy $bindings." }
    $m = [regex]::Match([IO.File]::ReadAllText($bindings), 'CORE_WEBVIEW_TARGET_PRODUCT_VERSION[^"]*"\d+\.0\.(\d+\.\d+)"')
    if (-not $m.Success) { throw "Không đọc được CORE_WEBVIEW_TARGET_PRODUCT_VERSION trong $bindings." }
    $ver = "1.0.$($m.Groups[1].Value)"
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        foreach ($arch in 'x64', 'arm64') {
            $dll = Join-Path $CrateDir "$arch/WebView2Loader.dll"
            if (-not (Test-Path -LiteralPath $dll)) { throw "Không thấy $dll." }
            $fv = [Diagnostics.FileVersionInfo]::GetVersionInfo((Resolve-Path -LiteralPath $dll).Path).FileVersion
            if ($fv -ne $ver) { throw "WebView2Loader.dll ($arch) có FileVersion $fv, bindings.rs nói $ver." }
        }
    }
    $ver
}

# Phiên bản bộ công cụ MSVC mà rustc/cc dùng để link (bản VS mới nhất có VC.Tools, giống find-msvc-tools):
# VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt. Không phải Windows hoặc không có VS: $null.
function Get-MsvcToolsVersion {
    if (-not ($IsWindows -or $env:OS -eq 'Windows_NT')) { return $null }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) { return $null }
    $vs = @(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)[0]
    if (-not $vs) { return $null }
    $f = Join-Path $vs 'VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt'
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    ([IO.File]::ReadAllText($f)).Trim()
}

# Phiên bản linker ghi trong optional header của một file PE ("14.51"): dùng để đối chiếu phiên bản MSVC ghi trong
# notices với exe thật được đóng gói (Test-ThirdPartyNotices.ps1 -Exe). Chỉ đọc 4 KB đầu file.
function Get-PeLinkerVersion([string]$Path) {
    $fs = [IO.File]::OpenRead($Path)
    try {
        $b = [byte[]]::new(4096)
        $n = $fs.Read($b, 0, $b.Length)
    } finally { $fs.Dispose() }
    if ($n -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { throw "$Path không phải file PE." }
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ($pe -lt 0 -or $pe + 28 -gt $n -or [BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { throw "$Path không phải file PE." }
    $opt = $pe + 24
    '{0}.{1}' -f $b[$opt + 2], $b[$opt + 3]
}

# Linker của exe (major.minor trong header PE) phải trùng major.minor của phiên bản MSVC ghi trong notices.
function Assert-ExeLinkerMatchesMsvc([string]$Exe, [string]$MsvcVersion) {
    if ($MsvcVersion -notmatch '^(\d+\.\d+)\.\d+$') { throw "Phiên bản MSVC '$MsvcVersion' sai dạng." }
    $got = Get-PeLinkerVersion $Exe
    if ($got -ne $Matches[1]) { throw "$(Split-Path -Leaf $Exe): linker $got, notices ghi MSVC $MsvcVersion." }
}

# tauri.conf.json: khi bundle bật (MSI...), bundle.resources phải mang hai file notices (P6-6).
function Assert-BundleHasNotices([string]$ConfJson) {
    $conf = $ConfJson | ConvertFrom-Json
    $b = if ($conf.PSObject.Properties['bundle']) { $conf.bundle } else { $null }
    if (-not $b -or -not $b.PSObject.Properties['active'] -or -not $b.active) { return }
    $res = if ($b.PSObject.Properties['resources']) { ($b.resources | ConvertTo-Json -Depth 5 -Compress) } else { '' }
    $miss = @('THIRD-PARTY-NOTICES.txt', 'RUST-STD-COPYRIGHT.html' | Where-Object { -not $res.Contains($_) })
    if ($miss) { throw "bundle.active = true nhưng bundle.resources thiếu: $($miss -join ', ')" }
}

# Điền phiên bản thật (`Version`) và văn bản (`Text`) cho từng mục native. `version_from`:
#   "npm:<gói>"   phiên bản đã cài trong apps/gui/node_modules;
#   "rustc"       `rustc --version`;
#   "webview2-sdk" Get-WebView2SdkVersion của crate webview2-com-sys trong cây crate (`Crates` của ConvertFrom-CargoAbout);
#   "msvc"        Get-MsvcToolsVersion; không xác định được (máy không phải Windows) thì ghi rõ "chưa xác định".
# `url` có thể chứa {version}. Mục có `license_file` (tính từ gốc repo) kèm văn bản đó, cắt trước
# `license_section_end` nếu có.
function Resolve-NativeComponents([object[]]$Native, [string]$Repo, [hashtable]$Crates) {
    foreach ($c in $Native) {
        $ver = [string]$c.version
        $resolved = $null
        if ($c.PSObject.Properties['version_from']) {
            $from = [string]$c.version_from
            $resolved = switch -Regex ($from) {
                '^npm:' {
                    $pj = Join-Path $Repo "apps/gui/node_modules/$($from.Substring(4))/package.json"
                    if (-not (Test-Path -LiteralPath $pj)) { throw "native.json: không thấy $pj (chạy npm ci trong apps/gui)." }
                    [string](Get-Content -LiteralPath $pj -Raw | ConvertFrom-Json).version
                }
                '^rustc$' { @(& rustc --version)[0] }
                '^webview2-sdk$' {
                    $k = @($Crates.Values | Where-Object { $_.Name -eq 'webview2-com-sys' })
                    if ($k.Count -ne 1) { throw "Cần đúng một bản webview2-com-sys trong cây crate (có $($k.Count))." }
                    $ver = "$ver, crate webview2-com-sys $($k[0].Version)"
                    Get-WebView2SdkVersion $k[0].Dir
                }
                '^msvc$' { Get-MsvcToolsVersion }
                default { throw "native.json: version_from '$from' không hỗ trợ." }
            }
            if (-not $resolved -and $from -ne 'msvc') { throw "native.json: không đọc được phiên bản cho '$($c.name)'." }
        }
        $c | Add-Member -NotePropertyName ResolvedVersion -NotePropertyValue $resolved -Force
        $shown = if ($resolved) { "$resolved ($ver)" } elseif ($c.PSObject.Properties['version_from']) { "chưa xác định ($ver)" } else { $ver }
        $c | Add-Member -NotePropertyName ShownVersion -NotePropertyValue $shown -Force
        if ($c.PSObject.Properties['url']) {
            $c.url = ([string]$c.url).Replace('{version}', [string]$resolved)
        }
        $text = $null
        if ($c.PSObject.Properties['license_file']) {
            $file = Join-Path $Repo $c.license_file
            if (-not (Test-Path -LiteralPath $file)) { throw "native.json: không thấy $($c.license_file) (chạy npm ci trong apps/gui)." }
            $text = Read-Text $file
            if ($c.PSObject.Properties['license_section_end']) {
                $i = $text.IndexOf([string]$c.license_section_end)
                if ($i -lt 1) { throw "native.json: không thấy '$($c.license_section_end)' trong $($c.license_file)." }
                $text = $text.Substring(0, $i).TrimEnd()
            }
        }
        $c | Add-Member -NotePropertyName Text -NotePropertyValue $text -Force
    }
    $Native
}

# SHA256SUMS.txt trong `Dir`: mỗi dòng "<sha256 chữ thường>  <tên file>", như sha256sum.
function Write-Sha256Sums([string]$Dir, [string[]]$Files) {
    $lines = foreach ($f in $Files) { "{0}  {1}" -f (Get-FileHash -LiteralPath (Join-Path $Dir $f) -Algorithm SHA256).Hash.ToLowerInvariant(), $f }
    [IO.File]::WriteAllText((Join-Path $Dir 'SHA256SUMS.txt'), (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
}

# Kiểm SHA256SUMS.txt: đúng tập file `Expected`, hash khớp. Chỉ đọc.
function Assert-Sha256Sums([string]$Dir, [string[]]$Expected) {
    $sums = Join-Path $Dir 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $sums)) { throw "Thiếu $sums." }
    $seen = @()
    foreach ($line in [IO.File]::ReadAllLines($sums) | Where-Object { $_ }) {
        $m = [regex]::Match($line, '^([0-9a-f]{64})  (.+)$')
        if (-not $m.Success) { throw "Dòng SHA256SUMS sai dạng: $line" }
        $f = $m.Groups[2].Value
        $path = Join-Path $Dir $f
        if (-not (Test-Path -LiteralPath $path)) { throw "SHA256SUMS nêu $f nhưng không có file." }
        $h = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($h -ne $m.Groups[1].Value) { throw "SHA-256 của $f không khớp." }
        $seen += $f
    }
    $a = @($seen | Sort-Object) -join '|'; $b = @($Expected | Sort-Object) -join '|'
    if ($a -ne $b) { throw "SHA256SUMS liệt kê [$a], cần [$b]." }
}
