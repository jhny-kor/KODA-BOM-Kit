# Run on a disposable Windows x64 Actions runner.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$ArchiveSha256,
    [Parameter(Mandatory)][ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+$')][string]$Tag
)

$ErrorActionPreference = 'Stop'
$package = 'jhny-kor.KODA-BOM-Kit'
$version = $Tag.Substring(1)

function Assert-FileHash($Path, $Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Expected) {
        throw "SHA-256 mismatch for $Path"
    }
}

function Find-WinGet {
    $candidates = @((Get-Command winget.exe -CommandType Application -ErrorAction SilentlyContinue).Source)
    $candidates += @(Get-AppxPackage -Name Microsoft.DesktopAppInstaller | ForEach-Object {
        Join-Path $_.InstallLocation 'winget.exe'
    })
    foreach ($candidate in ($candidates | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            $reported = & $candidate --version 2>$null
            if ($LASTEXITCODE -eq 0 -and "$reported".Trim() -match '^v([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)$' -and
                [version]$Matches[1] -ge [version]'1.28.0') {
                return $candidate
            }
        } catch {
            Write-Verbose "WinGet could not start at $candidate"
        }
    }
}

function Install-PinnedWinGet($Directory) {
    # Microsoft maintains the installer and framework packages at this release.
    $origin = 'https://github.com/microsoft/winget-cli/releases/download/v1.30.320'
    $bundle = Join-Path $Directory 'app-installer.msixbundle'
    $deps = Join-Path $Directory 'app-installer-dependencies.zip'
    $expanded = Join-Path $Directory 'frameworks'
    Invoke-WebRequest -Uri "$origin/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle" -OutFile $bundle
    Invoke-WebRequest -Uri "$origin/DesktopAppInstaller_Dependencies.zip" -OutFile $deps
    Assert-FileHash $bundle 'b2e5161a4e767b18965712a709ddb1b9c01e277a315deb0e125637fa2e627a3c'
    Assert-FileHash $deps '30201a7a84d2204ec2f22729794f86f726cde5c6f33437d1e54a2bc113b500a0'
    Expand-Archive -LiteralPath $deps -DestinationPath $expanded
    $frameworks = @(Get-ChildItem -LiteralPath $expanded -File -Recurse | Where-Object {
        $_.Extension -in @('.appx', '.msix') -and
        ($_.FullName -match '[\\/]x64[\\/]' -or $_.Name -match '_x64[_.]')
    } | ForEach-Object { $_.FullName })
    if ($frameworks.Count -eq 0) { throw 'WinGet dependency archive is missing x64 framework packages.' }
    Add-AppxPackage -Path $bundle -DependencyPath $frameworks
}

function Invoke-WinGet {
    & $winget @args
    if ($LASTEXITCODE -ne 0) { throw "WinGet failed ($LASTEXITCODE) while running $($args[0])." }
}

Assert-FileHash $Archive $ArchiveSha256
$root = Join-Path $env:RUNNER_TEMP ('koda-winget-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -Path $root -ItemType Directory
$enabled = $false
$installed = $false
try {
    $winget = Find-WinGet
    if (-not $winget) {
        Install-PinnedWinGet $root
        $winget = Find-WinGet
        if (-not $winget) { throw 'A working WinGet 1.28 or newer executable could not be located.' }
    }
    Invoke-WinGet --version
    $expanded = Join-Path $root 'manifests'
    Expand-Archive -LiteralPath $Archive -DestinationPath $expanded
    $manifest = Join-Path $expanded "manifests/j/jhny-kor/KODA-BOM-Kit/$version"
    $installer = Get-Content -LiteralPath (Join-Path $manifest "$package.installer.yaml") -Raw
    $sha = [regex]::Match($installer, '(?m)^  InstallerSha256: ([0-9A-F]{64})$').Groups[1].Value
    if (-not $sha) { throw 'The installer manifest has no expected executable SHA-256.' }
    if (Get-Command koda-bom.exe -CommandType Application -ErrorAction SilentlyContinue) {
        throw 'This test requires a fresh runner without an existing koda-bom executable.'
    }
    Invoke-WinGet validate --manifest $manifest --disable-interactivity
    Invoke-WinGet settings --enable LocalManifestFiles
    $enabled = $true
    Invoke-WinGet install --manifest $manifest --scope user --silent --disable-interactivity --accept-package-agreements --accept-source-agreements
    $installed = $true

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$userPath;$env:Path"
    $command = (Get-Command koda-bom.exe -CommandType Application).Source
    Assert-FileHash $command $sha
    $reported = & $command version | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $reported.version -cne $version) {
        throw "The installed koda-bom command did not report version $version."
    }
    Write-Output "Verified koda-bom $version through its installed command alias."

    Invoke-WinGet uninstall --manifest $manifest --scope user --purge --silent --disable-interactivity --accept-source-agreements
    $installed = $false
    if (Test-Path -LiteralPath $command) { throw 'WinGet uninstall did not remove the installed command alias.' }
} finally {
    if ($installed) {
        & $winget uninstall --manifest $manifest --scope user --purge --silent --disable-interactivity --accept-source-agreements
        if ($LASTEXITCODE -ne 0) { Write-Warning "WinGet test cleanup could not uninstall $package" }
    }
    if ($enabled) {
        Invoke-WinGet settings --disable LocalManifestFiles
    }
    Remove-Item -LiteralPath $root -Recurse
}
