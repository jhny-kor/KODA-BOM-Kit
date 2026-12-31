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
$Prefix = [IO.Path]::GetFullPath($Prefix)
if ($Prefix -match '[;%]') {
    throw 'The installation prefix cannot contain semicolons or percent signs when added to PATH.'
}
$binDirectory = Join-Path $Prefix 'bin'
$target = Join-Path $binDirectory 'koda-bom.exe'
$pathReceipt = Join-Path $binDirectory '.koda-bom-path'
$userEnvironment = 'HKCU:\Environment'
$sessionPathKey = 'KODA-BOM-Kit PATH ' + $binDirectory.ToUpperInvariant()

function Get-RegularFile([string]$Path) {
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch [System.Management.Automation.ItemNotFoundException] {
        return
    }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular file or unused path at $Path"
    }
    $item
}

function Get-PathRegistration {
    if (-not (Get-RegularFile $pathReceipt)) { return }
    $registration = [IO.File]::ReadAllText($pathReceipt)
    if ($registration -cin 'created', 'added') { return $registration }
    throw "Expected a KODA BOM Kit PATH receipt or unused path at $pathReceipt"
}

function Get-UserPath {
    $path = @{ Value = $null; Kind = 'ExpandString' }
    $key = Get-Item -LiteralPath $userEnvironment -ErrorAction SilentlyContinue
    if ($key) {
        try {
            $path.Value = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -ne $path.Value) { $path.Kind = $key.GetValueKind('Path').ToString() }
        } finally {
            $key.Dispose()
        }
    }
    $path
}

function Test-BinOnPath([string]$PathValue, [switch]$Expand) {
    foreach ($entry in $PathValue.Split(';')) {
        $directory = $entry.Trim().Trim('"')
        if ($Expand) { $directory = [Environment]::ExpandEnvironmentVariables($directory) }
        if ($directory -notmatch '^[a-z]:[\\/]') { continue }
        try {
            $directory = [IO.Path]::GetFullPath($directory).TrimEnd('\', '/')
        } catch [ArgumentException], [NotSupportedException], [IO.PathTooLongException] {
            continue
        }
        if ([StringComparer]::OrdinalIgnoreCase.Equals($directory, $binDirectory)) { return $true }
    }
    return $false
}

function Add-BinToPath([string]$PathValue) {
    if ($PathValue.Length -eq 0) { return $binDirectory }
    return "$binDirectory;$PathValue"
}

function Remove-BinFromPath([string]$PathValue) {
    $entries = [Collections.Generic.List[string]]::new([string[]]$PathValue.Split(';'))
    $null = $entries.Remove($binDirectory)
    return [string]::Join(';', $entries)
}

function Update-SessionPath([switch]$Remove, [switch]$UserPathOwned) {
    $domain = [AppDomain]::CurrentDomain
    $sessionOwned = $domain.GetData($sessionPathKey)
    if ($Remove) {
        if ($sessionOwned -eq $true -or ($null -eq $sessionOwned -and $UserPathOwned)) {
            $env:Path = Remove-BinFromPath $env:Path
        }
        $domain.SetData($sessionPathKey, $null)
        return
    }
    if (-not (Test-BinOnPath $env:Path)) {
        $env:Path = Add-BinToPath $env:Path
        $domain.SetData($sessionPathKey, $true)
    } elseif ($null -eq $sessionOwned -and -not $UserPathOwned) {
        $domain.SetData($sessionPathKey, $false)
    }
}

function Send-EnvironmentChange {
    try {
        if (-not ('KodaBomInstaller.EnvironmentChange' -as [type])) {
            Add-Type -Namespace KodaBomInstaller -Name EnvironmentChange -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern System.IntPtr SendMessageTimeout(
    System.IntPtr window, uint message, System.UIntPtr wParam, string lParam,
    uint flags, uint timeout, out System.UIntPtr result);
'@
        }
        $result = [UIntPtr]::Zero
        $null = [KodaBomInstaller.EnvironmentChange]::SendMessageTimeout(
            [IntPtr]0xffff, 0x1a, [UIntPtr]::Zero, 'Environment', 2, 1000, [ref]$result)
    } catch {
        Write-Warning 'The user PATH was saved. Open a new sign-in session if new terminals do not pick it up.'
    }
}

function Invoke-WithInstallLock([scriptblock]$Action) {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $mutex = [Threading.Mutex]::new($false, "Local\KODA-BOM-Kit-Installer-$sid")
    $acquired = $false
    try {
        try {
            $acquired = $mutex.WaitOne([TimeSpan]::FromSeconds(30))
        } catch [Threading.AbandonedMutexException] {
            $acquired = $true
        }
        if (-not $acquired) { throw 'Another KODA BOM Kit installer is changing PATH.' }
        & $Action
    } finally {
        if ($acquired) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Assert-InstallDestination {
    if (((Get-RegularFile $target) -or (Get-PathRegistration)) -and -not $Replace) {
        throw "An installation exists at $Prefix. Use -Replace to update it."
    }
}

if ($Uninstall) {
    if ($Version -or $Replace) { throw 'Use -Uninstall with -Prefix only.' }
    Invoke-WithInstallLock {
        $existing = Get-RegularFile $target
        $registration = Get-PathRegistration
        $owned = $null -ne $registration
        if ($owned) {
            $path = Get-UserPath
            if ($path.Kind -in 'String', 'ExpandString' -and $null -ne $path.Value) {
                $remaining = Remove-BinFromPath $path.Value
                if ($remaining -cne $path.Value) {
                    if ($registration -eq 'created' -and $remaining.Length -eq 0 -and $path.Kind -eq 'ExpandString') {
                        Remove-ItemProperty -LiteralPath $userEnvironment -Name Path
                    } else {
                        Set-ItemProperty -LiteralPath $userEnvironment -Name Path -Value $remaining -Type $path.Kind
                    }
                    Send-EnvironmentChange
                }
            }
        }
        if ($existing) {
            Remove-Item -LiteralPath $target
            Write-Output "Removed $target"
        } else {
            Write-Output "No installed executable at $target"
        }
        if ($owned) { Remove-Item -LiteralPath $pathReceipt }
        Update-SessionPath -Remove -UserPathOwned:$owned
    }
    return
}
Assert-InstallDestination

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
$receiptFile = Join-Path $stage 'path-receipt'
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

    Invoke-WithInstallLock {
        Assert-InstallDestination
        $previouslyOwned = $null -ne (Get-PathRegistration)
        $path = Get-UserPath
        if ($path.Kind -notin 'String', 'ExpandString') {
            throw 'The user PATH registry value must be a string or expandable string.'
        }
        $addUserPath = -not (Test-BinOnPath $path.Value -Expand:($path.Kind -eq 'ExpandString'))
        if ($addUserPath) {
            $registration = if ($null -eq $path.Value) { 'created' } else { 'added' }
            [IO.File]::WriteAllText($receiptFile, $registration, [Text.Encoding]::ASCII)
        }

        if (Get-RegularFile $target) {
            [IO.File]::Replace($binaryFile, $target, [NullString]::Value)
        } else {
            [IO.File]::Move($binaryFile, $target)
        }
        if ($addUserPath) {
            if ($previouslyOwned) {
                [IO.File]::Replace($receiptFile, $pathReceipt, [NullString]::Value)
            } else {
                [IO.File]::Move($receiptFile, $pathReceipt)
            }
            if (-not (Test-Path -LiteralPath $userEnvironment)) {
                $null = New-Item -Path $userEnvironment
            }
            $newPath = Add-BinToPath $path.Value
            $null = New-ItemProperty -LiteralPath $userEnvironment -Name Path -Value $newPath -PropertyType $path.Kind -Force
            Send-EnvironmentChange
        }
        Update-SessionPath -UserPathOwned:$previouslyOwned
    }
} finally {
    [IO.File]::Delete($binaryFile)
    [IO.File]::Delete($checksumFile)
    [IO.File]::Delete($receiptFile)
    [IO.Directory]::Delete($stage)
}

Write-Output "Installed $Version at $target"
Write-Output 'Run koda-bom to collect into ./bom-output.'
