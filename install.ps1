# Install pq-doctor on Windows from GitHub Releases.
#
#   irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex
#
# Options (environment variables):
#   PQ_DOCTOR_VERSION   a version like 0.6.0 (default: the latest release)
#   PQ_DOCTOR_DIR       where to install (default: %LOCALAPPDATA%\pq-doctor\bin)
#   PQ_DOCTOR_INSTALL_QUIET set to 1 to keep only downloading, checksum, installed
#
# The download is checked against the release's SHA256SUMS before anything is
# installed. The install directory is added to your user PATH.

$ErrorActionPreference = 'Stop'
$repo = 'fakiolinho/pq-doctor'
$quiet = $env:PQ_DOCTOR_INSTALL_QUIET -in @('1', 'true', 'TRUE', 'yes', 'YES')

function Say($msg) { Write-Host "pq-doctor: $msg" }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { 'x86_64' }
    'ARM64' { 'aarch64' }
    default { throw "No prebuilt binary for $($env:PROCESSOR_ARCHITECTURE). Try: cargo install pq-doctor" }
}
$file = "pq-doctor-$arch-pc-windows-msvc.zip"

if ($env:PQ_DOCTOR_VERSION) {
    $base = "https://github.com/$repo/releases/download/v$($env:PQ_DOCTOR_VERSION.TrimStart('v'))"
} else {
    $base = "https://github.com/$repo/releases/latest/download"
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("pq-doctor-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Say "downloading $file"
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$file" -OutFile (Join-Path $tmp $file)
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')

    $line = Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { $_ -match "\s$([regex]::Escape($file))$" } | Select-Object -First 1
    if (-not $line) { throw "$file is not listed in SHA256SUMS" }
    $want = ($line -split '\s+')[0].ToLower()
    $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $file)).Hash.ToLower()
    if ($want -ne $got) { throw "checksum mismatch for $file (expected $want, got $got)" }
    Say 'checksum verified'

    $dir = if ($env:PQ_DOCTOR_DIR) { $env:PQ_DOCTOR_DIR } else { Join-Path $env:LOCALAPPDATA 'pq-doctor\bin' }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Expand-Archive -Force -Path (Join-Path $tmp $file) -DestinationPath $tmp
    Copy-Item -Force (Join-Path $tmp 'pq-doctor.exe') (Join-Path $dir 'pq-doctor.exe')

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not (($userPath -split ';') -contains $dir)) {
        [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ";$dir").TrimStart(';'), 'User')
        if (-not $quiet) { Say "added $dir to your user PATH (open a new terminal to use it)" }
    }
    $ver = & (Join-Path $dir 'pq-doctor.exe') --version
    Say "installed $ver to $dir"
    if (-not $quiet) { Say 'next: pq-doctor probe example.com   (and: pq-doctor docker, if you use Docker Desktop)' }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
