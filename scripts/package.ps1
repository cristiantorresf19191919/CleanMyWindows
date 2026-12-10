param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $project
if (-not $SkipBuild) {
    cargo test --locked
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
    cargo clippy --all-targets --locked -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'Lint failed' }
    cargo build --release --locked
    if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
}
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $project 'target' }
$binary = Join-Path $target 'release\cleanmywindows.exe'
if (-not (Test-Path -LiteralPath $binary)) { throw "Missing release binary: $binary" }
$destination = Join-Path $project 'dist\CleanMyWindows'
New-Item -ItemType Directory -Path $destination -Force | Out-Null
Copy-Item -LiteralPath $binary -Destination (Join-Path $destination 'CleanMyWindows.exe') -Force
Copy-Item -LiteralPath (Join-Path $project 'README.md'),(Join-Path $project 'ROADMAP.md') -Destination $destination -Force
Copy-Item -LiteralPath (Join-Path $project 'docs\INVESTIGATION.md') -Destination $destination -Force
Copy-Item -LiteralPath (Join-Path $project 'assets\app.ico') -Destination (Join-Path $destination 'app.ico') -Force
Compress-Archive -Path (Join-Path $destination '*') -DestinationPath (Join-Path $project 'dist\CleanMyWindows-Windows-x64.zip') -Force
Get-FileHash -LiteralPath (Join-Path $destination 'CleanMyWindows.exe') -Algorithm SHA256

