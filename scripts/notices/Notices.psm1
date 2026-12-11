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

# scripts/notices/native.json: mỗi mục đủ name, version, source, license, reason. Mục có `license_file` (đường dẫn
# tính từ gốc repo) thì kèm văn bản đó, cắt trước dòng `license_section_end` nếu có.
function Read-NativeComponents([string]$Path, [string]$Repo) {
    $data = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    foreach ($c in $data.components) {
        foreach ($f in 'name', 'version', 'source', 'license', 'reason') {
            if (-not $c.PSObject.Properties[$f] -or -not [string]$c.$f) { throw "native.json: mục '$($c.name)' thiếu '$f'." }
        }
        # `version_from`: "npm:<gói>" đọc phiên bản đã cài trong apps/gui/node_modules; "rustc" đọc `rustc --version`.
        if ($c.PSObject.Properties['version_from']) {
            $from = [string]$c.version_from
            $ver = if ($from -like 'npm:*') {
                $pj = Join-Path $Repo "apps/gui/node_modules/$($from.Substring(4))/package.json"
                if (-not (Test-Path -LiteralPath $pj)) { throw "native.json: không thấy $pj (chạy npm ci trong apps/gui)." }
                [string](Get-Content -LiteralPath $pj -Raw | ConvertFrom-Json).version
            } elseif ($from -eq 'rustc') {
                @(& rustc --version)[0]
            } else { throw "native.json: version_from '$from' không hỗ trợ." }
            if (-not $ver) { throw "native.json: không đọc được phiên bản cho '$($c.name)'." }
            $c.version = "$ver ($($c.version))"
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
    @($data.components)
}
