# Exercise the Windows installer without contacting a GitHub release.
$ErrorActionPreference = 'Stop'
$repository = 'https://github.com/jhny-kor/KODA-BOM-Kit'
$installer = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$asset = 'koda-bom-windows-amd64.exe'
$root = Join-Path ([IO.Path]::GetTempPath()) ('koda-installer-test.' + [Guid]::NewGuid().ToString('N'))
$prefix = Join-Path $root 'prefix with spaces'
$target = Join-Path $prefix 'bin\koda-bom.exe'
$release = Join-Path $root 'release'
$null = [IO.Directory]::CreateDirectory($release)

function curl.exe {
    if ($args[0] -ne '-q' -or $args[([Array]::IndexOf($args, '--proto-redir') + 1)] -ne '=https') {
        throw 'Unsafe curl options.'
    }
    $global:LASTEXITCODE = 0
    $url = $args[-1]
    if ($url -ceq "$repository/releases/latest") {
        return "$repository/releases/tag/v9.8.7"
    }
    $downloadPrefix = "$repository/releases/download/v9.8.7/"
    if (-not $url.StartsWith($downloadPrefix, [StringComparison]::Ordinal)) {
        throw "Unexpected download URL $url"
    }
    $name = $url.Substring($downloadPrefix.Length)
    if ($name -notin @($asset, "$asset.sha256")) { throw "Unexpected asset $name" }
    $output = $args[([Array]::IndexOf($args, '--output') + 1)]
    [IO.File]::Copy((Join-Path $release $name), $output)
}

function Write-ReleaseFixture($Content, [switch]$CorruptDigest) {
    $binary = Join-Path $release $asset
    [IO.File]::WriteAllText($binary, $Content)
    $digest = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($CorruptDigest) { $digest = '0' * 64 }
    [IO.File]::WriteAllText((Join-Path $release "$asset.sha256"), "$digest  $asset`n")
}

function Expect-InstallFailure($Message, [switch]$WithReplace) {
    try {
        & $installer -Prefix $prefix -Replace:$WithReplace | Out-Null
    } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
        return
    }
    throw "Installation should have failed with $Message"
}

try {
    Write-ReleaseFixture 'first'
    & $installer -Prefix $prefix
    if ([IO.File]::ReadAllText($target) -cne 'first') { throw 'Unexpected installed file.' }
    Write-ReleaseFixture 'tampered' -CorruptDigest
    Expect-InstallFailure 'Use -Replace'
    Expect-InstallFailure 'checksum mismatch' -WithReplace
    if ([IO.File]::ReadAllText($target) -cne 'first') { throw 'Failed update modified the existing file.' }

    Write-ReleaseFixture 'second'
    & $installer -Version v9.8.7 -Prefix $prefix -Replace
    if ([IO.File]::ReadAllText($target) -cne 'second') { throw 'Unexpected updated file.' }
    if (Get-ChildItem -LiteralPath (Split-Path -Parent $target) -Filter '.koda-bom-install.*' -Force) {
        throw 'Installation left temporary files.'
    }
    & $installer -Prefix $prefix -Uninstall
    if (Test-Path -LiteralPath $target) { throw 'Uninstall left the executable.' }
    & $installer -Prefix $prefix -Uninstall
} finally {
    Remove-Item -LiteralPath $root -Recurse
}
