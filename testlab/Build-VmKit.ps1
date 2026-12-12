<#
.SYNOPSIS
  Dựng bộ chạy cho lượt VM (docs/LUOT-VM.md, lượt 0) vào target\vm-kit: tos-cli/tos-agent bản release, binary test
  `#[ignore]` của testlab\vm-tests.psd1, file fixture của chúng, và vm-kit.json ghi commit + toolchain.

.DESCRIPTION
  Chạy trên máy dev (host), không chạy trong VM; VM không cần Rust.

  VC++ runtime: mọi exe build với `-C target-feature=+crt-static` qua CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
  + --target, đúng như bản phát hành (scripts/New-Portable.ps1): VM Windows 11 sạch không cần VC++ Redistributable.
  Cờ chỉ đặt cho lần chạy này, không đổi .cargo/config.toml. -WithGui thì dựng thêm tos.exe bằng
  scripts/New-Portable.ps1 -Step Build (cần Node 24 + npm), vcruntime tĩnh như bản phát hành.

  Binary test: `cargo test --no-run --message-format=json` cho tos-win, tos-core, tos-apps; chỉ chép các binary mà
  vm-tests.psd1 dùng (lib/tos_win, lib/tos_core, test/scan_windows), đặt tên '<kind>-<tên>.exe'.

  Test đọc file theo đường dẫn lúc biên dịch (env!("CARGO_MANIFEST_DIR")) trỏ về thư mục repo của máy này:
  file khai ở Fixtures được chép vào fixtures\, vm-kit.json ghi compile_root để Invoke-VmTests.ps1 đặt lại đúng
  đường dẫn đó trong VM.

  vm-kit.json: commit (git rev-parse HEAD), dirty (cây làm việc có thay đổi chưa commit), rustc -Vv, cargo -V,
  triple, cờ build, compile_root, SHA-256 từng file. Run-E2E.ps1 và Invoke-VmTests.ps1 ghi nội dung này vào kết
  quả để truy về đúng mã.

  Dọn đĩa: chép bộ chạy xong thì xóa thư mục build target\x86_64-pc-windows-msvc (lớn), trừ khi -KeepBuild.
  KHÔNG chạy `cargo clean` giữa lượt VM: lệnh đó xóa cả target\vm-kit và kết quả (target\e2e, target\vm-tests).

.EXAMPLE
  .\testlab\Build-VmKit.ps1
  .\testlab\Build-VmKit.ps1 -WithGui
#>
[CmdletBinding()]
param(
    [string]$OutDir,
    # Dựng thêm tos.exe (GUI) cho mục V-A7.
    [switch]$WithGui,
    # Giữ thư mục build target\x86_64-pc-windows-msvc (mặc định xóa sau khi chép bộ chạy).
    [switch]$KeepBuild
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent $here
if (-not $OutDir) { $OutDir = Join-Path $Repo 'target\vm-kit' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
$Triple = 'x86_64-pc-windows-msvc'
$RustFlags = '-C target-feature=+crt-static'
$utf8 = New-Object Text.UTF8Encoding $false

function Invoke-Checked([string]$what, [scriptblock]$cmd) {
    Write-Host "== $what" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$what thoát mã $LASTEXITCODE" }
}

$oldFlags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
try {
    $list = Import-PowerShellDataFile (Join-Path $here 'vm-tests.psd1')
    $binaries = @($list.Tests | ForEach-Object { $_.Binary } | Sort-Object -Unique)
    $fixtures = @($list.Tests | Where-Object { $_.ContainsKey('Fixtures') } | ForEach-Object { $_.Fixtures } | Sort-Object -Unique)

    if (Test-Path -LiteralPath $OutDir) { Remove-Item -LiteralPath $OutDir -Recurse -Force }
    foreach ($d in 'bin', 'tests', 'fixtures') { [void][IO.Directory]::CreateDirectory((Join-Path $OutDir $d)) }

    Push-Location $Repo
    try {
        $commit = (git rev-parse HEAD).Trim()
        if ($LASTEXITCODE -ne 0) { throw 'git rev-parse HEAD lỗi' }
        $dirty = [bool](git status --porcelain)
        if ($dirty) { Write-Host 'Cây làm việc có thay đổi chưa commit: vm-kit.json ghi dirty = true.' -ForegroundColor Yellow }
        $rustc = @(rustc -Vv)
        $cargo = (cargo -V)

        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $RustFlags
        Invoke-Checked 'cargo build tos-cli, tos-agent (release, +crt-static)' {
            cargo build --release --locked --target $Triple -p tos-cli -p tos-agent
        }
        foreach ($e in 'tos-cli.exe', 'tos-agent.exe') {
            Copy-Item -LiteralPath (Join-Path $Repo "target\$Triple\release\$e") -Destination (Join-Path $OutDir 'bin')
        }

        Write-Host '== cargo test --no-run (tos-win, tos-core, tos-apps; +crt-static)' -ForegroundColor Cyan
        $json = @(cargo test --no-run --locked --target $Triple -p tos-win -p tos-core -p tos-apps --message-format=json)
        if ($LASTEXITCODE -ne 0) { throw "cargo test --no-run thoát mã $LASTEXITCODE" }
        $built = @{}
        foreach ($line in $json) {
            if (-not $line.StartsWith('{')) { continue }
            $m = $line | ConvertFrom-Json
            if ($m.reason -ne 'compiler-artifact' -or -not $m.profile.test -or -not $m.executable) { continue }
            $built["$($m.target.kind[0])/$($m.target.name)"] = $m.executable
        }
        $tests = [ordered]@{}
        foreach ($b in $binaries) {
            if (-not $built.ContainsKey($b)) { throw "cargo không dựng binary test $b (vm-tests.psd1)" }
            $name = ($b -replace '/', '-') + '.exe'
            Copy-Item -LiteralPath $built[$b] -Destination (Join-Path $OutDir "tests\$name")
            $tests[$b] = "tests\$name"
        }
    } finally {
        Pop-Location
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $oldFlags
    }

    if ($WithGui) {
        $portable = Join-Path $OutDir 'portable'
        Invoke-Checked 'scripts\New-Portable.ps1 -Step Build (tos.exe)' {
            pwsh -NoProfile -File (Join-Path $Repo 'scripts\New-Portable.ps1') -Step Build -OutDir $portable
        }
        Copy-Item -LiteralPath (Join-Path $portable 'TransferOS-portable\tos.exe') -Destination (Join-Path $OutDir 'bin')
        Remove-Item -LiteralPath $portable -Recurse -Force
    }

    foreach ($f in $fixtures) {
        $dest = Join-Path $OutDir ("fixtures\" + ($f -replace '/', '\'))
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $dest))
        Copy-Item -LiteralPath (Join-Path $Repo ($f -replace '/', '\')) -Destination $dest
    }

    $files = @(Get-ChildItem -LiteralPath $OutDir -Recurse -File | Sort-Object FullName | ForEach-Object {
            [ordered]@{
                path   = $_.FullName.Substring($OutDir.Length + 1)
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
            }
        })
    $kit = [ordered]@{
        created      = (Get-Date).ToString('o')
        commit       = $commit
        dirty        = $dirty
        rustc        = $rustc
        cargo        = $cargo
        triple       = $Triple
        rustflags    = $RustFlags
        crt          = 'tĩnh (+crt-static, như scripts/New-Portable.ps1): VM không cần VC++ Redistributable'
        compile_root = $Repo
        tests        = $tests
        fixtures     = $fixtures
        files        = $files
    }
    [IO.File]::WriteAllText((Join-Path $OutDir 'vm-kit.json'), ($kit | ConvertTo-Json -Depth 5), $utf8)
    if (-not $KeepBuild) {
        $build = Join-Path $Repo "target\$Triple"
        if (Test-Path -LiteralPath $build) { Remove-Item -LiteralPath $build -Recurse -Force }
        Write-Host "Đã xóa thư mục build $build (giữ lại bằng -KeepBuild)."
    }
    Write-Host "Bộ chạy: $OutDir (commit $commit$(if ($dirty) { ', CÓ thay đổi chưa commit' }))." -ForegroundColor Green
} catch {
    Write-Host "Build-VmKit: LỖI: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
exit 0
