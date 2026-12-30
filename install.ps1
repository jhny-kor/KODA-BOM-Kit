# Install a versioned KODA BOM Kit release on Windows x64.
[CmdletBinding()]
param(
    [string]$Version,
    [string]$Prefix,
    [switch]$Replace,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This installer requires Windows. Use install.sh on Linux or macOS.'
}
if (-not $Prefix) {
    if (-not $env:LOCALAPPDATA) { throw 'Set LOCALAPPDATA or use -Prefix.' }
    $Prefix = Join-Path $env:LOCALAPPDATA 'Programs\KODA-BOM-Kit'
}
if ($Prefix -notmatch '^[a-z]:[\\/]') {
    throw 'Use an absolute installation prefix on a local drive.'
}
$binDirectory = Join-Path ([IO.Path]::GetFullPath($Prefix)) 'bin'
$target = Join-Path $binDirectory 'koda-bom.exe'

function Get-InstalledExecutable {
    try {
        $item = Get-Item -LiteralPath $target -Force -ErrorAction Stop
    } catch [System.Management.Automation.ItemNotFoundException] {
        return
    }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular file or unused path at $target"
    }
    $item
}

$existing = Get-InstalledExecutable
if ($Uninstall) {
    if ($Version -or $Replace) { throw 'Use -Uninstall with -Prefix only.' }
    if ($existing) {
        Remove-Item -LiteralPath $target
        Write-Output "Removed $target"
    } else {
        Write-Output "No installed executable at $target"
    }
    return
}
if ($existing -and -not $Replace) {
    throw "An executable exists at $target. Use -Replace to update it."
}

$architecture = $env:PROCESSOR_ARCHITEW6432
if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
if ($architecture -ne 'AMD64') { throw 'This installer requires Windows x64.' }

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    throw 'This installer requires curl.exe, included with current Windows versions.'
}
function Invoke-Download {
    & curl.exe -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 @args
    if ($LASTEXITCODE -ne 0) { throw "Download failed with curl exit code $LASTEXITCODE." }
}

$repository = 'https://github.com/jhny-kor/KODA-BOM-Kit'
if (-not $Version) {
    $latest = Invoke-Download --output NUL --write-out '%{url_effective}' "$repository/releases/latest"
    $tagPrefix = "$repository/releases/tag/"
    if (-not $latest.StartsWith($tagPrefix, [StringComparison]::Ordinal)) {
        throw 'Could not resolve the latest stable GitHub release.'
    }
    $Version = $latest.Substring($tagPrefix.Length)
}
if ($Version -cnotmatch '\Av(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z') {
    throw 'Expected a stable release version such as v1.2.3.'
}

$asset = 'koda-bom-windows-amd64.exe'
$url = "$repository/releases/download/$Version/$asset"
$null = [IO.Directory]::CreateDirectory($binDirectory)
$stage = Join-Path $binDirectory ('.koda-bom-install.' + [Guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($stage)
$checksumFile = Join-Path $stage 'checksum'
$binaryFile = Join-Path $stage 'binary'
try {
    try {
        Invoke-Download --output $checksumFile "$url.sha256"
    } catch {
        throw "Could not download the checksum for $asset. Release assets may still be building. $($_.Exception.Message)"
    }
    $checksum = [IO.File]::ReadAllText($checksumFile)
    if ($checksum -cnotmatch ('\A([0-9a-f]{64})  ' + [regex]::Escape($asset) + '(?:\r?\n)?\z')) {
        throw 'Invalid SHA-256 checksum file.'
    }
    $expected = $Matches[1]
    Invoke-Download --output $binaryFile $url
    $actual = (Get-FileHash -LiteralPath $binaryFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $expected) { throw 'SHA-256 checksum mismatch.' }

    if ((Get-InstalledExecutable) -and $Replace) {
        [IO.File]::Replace($binaryFile, $target, [NullString]::Value)
    } else {
        [IO.File]::Move($binaryFile, $target)
    }
} finally {
    [IO.File]::Delete($binaryFile)
    [IO.File]::Delete($checksumFile)
    [IO.Directory]::Delete($stage)
}

$quotedPath = "'" + $target.Replace("'", "''") + "'"
Write-Output "Installed $Version at $target"
Write-Output "Run: & $quotedPath platform-inventory --output-dir ./bom-output"
