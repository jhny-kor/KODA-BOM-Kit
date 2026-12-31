# Exercise the Windows installer without contacting a GitHub release.
$ErrorActionPreference = 'Stop'
$repository = 'https://github.com/jhny-kor/KODA-BOM-Kit'
$installer = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$asset = 'koda-bom-windows-amd64.exe'
$root = Join-Path ([IO.Path]::GetTempPath()) ('koda-installer-test.' + [Guid]::NewGuid().ToString('N'))
$prefix = Join-Path $root 'prefix with spaces & symbols'
$binDirectory = Join-Path $prefix 'bin'
$target = Join-Path $binDirectory 'koda-bom.exe'
$pathReceipt = Join-Path $binDirectory '.koda-bom-path'
$release = Join-Path $root 'release'
$workDirectory = Join-Path $root 'caller directory'
$registryTestRoot = 'Software\KODA-BOM-Kit-Installer-Test-' + [Guid]::NewGuid().ToString('N')
$originalProcessPath = $env:Path
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$realUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$null = [IO.Directory]::CreateDirectory($release)
$null = [IO.Directory]::CreateDirectory($workDirectory)

function curl.exe {
    if ($args[0] -ne '-q' -or $args[([Array]::IndexOf($args, '--proto-redir') + 1)] -ne '=https') {
        throw 'Unsafe curl options.'
    }
    & $env:ComSpec /d /c exit 0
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

function Write-ReleaseFixture([string]$Build, [switch]$CorruptDigest) {
    $binary = Join-Path $release $asset
    [IO.File]::Delete($binary)
    $source = @"
using System;
using System.IO;

public static class KodaFixture$Build {
    public static int Main(string[] args) {
        if (args.Length == 1 && args[0] == "--version") {
            Console.WriteLine("v9.8.7-$Build");
            return 0;
        }
        if (args.Length == 1 && args[0] == "--fixture-error") {
            return 23;
        }
        string output;
        if (args.Length == 0) {
            output = "./bom-output";
        } else if (args.Length == 3 && args[0] == "platform-inventory" && args[1] == "--output-dir") {
            output = args[2];
        } else {
            return 41;
        }
        Directory.CreateDirectory(output);
        File.WriteAllText(Path.Combine(output, "fixture-result.json"), "v9.8.7-$Build");
        return 0;
    }
}
"@
    Add-Type -TypeDefinition $source -OutputAssembly $binary -OutputType ConsoleApplication
    $digest = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($CorruptDigest) { $digest = '0' * 64 }
    [IO.File]::WriteAllText((Join-Path $release "$asset.sha256"), "$digest  $asset`n")
}

function Assert-Equal($Actual, $Expected, [string]$Message) {
    if ($Actual -cne $Expected -or (($null -eq $Actual) -ne ($null -eq $Expected))) {
        throw "$Message Expected [$Expected], found [$Actual]."
    }
}

function Assert-UserPath([AllowNull()][string]$Value, [string]$Kind) {
    $actual = $environmentKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($Kind) {
        Assert-Equal $actual $Value 'Unexpected raw user PATH.'
        Assert-Equal $environmentKey.GetValueKind('Path').ToString() $Kind 'Unexpected user PATH registry type.'
    } else {
        Assert-Equal $actual $null 'Expected the user PATH registry value to be absent.'
    }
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
    $environmentKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$registryTestRoot\Environment")
    # This script-scoped drive isolates all installer registry writes from the real user PATH.
    $null = New-PSDrive -Name HKCU -PSProvider Registry -Root "HKEY_CURRENT_USER\$registryTestRoot" -Scope Local
    $shadowKey = Get-Item -LiteralPath 'HKCU:\Environment'
    try {
        Assert-Equal $shadowKey.Name "HKEY_CURRENT_USER\$registryTestRoot\Environment" 'The registry fixture is not isolated.'
    } finally {
        $shadowKey.Dispose()
    }
    $userPath = '%SystemRoot%\System32;;C:\Program Files\Other Tool\bin;'
    $environmentKey.SetValue('Path', $userPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    $processPath = $originalProcessPath
    $env:Path = $processPath

    Write-ReleaseFixture First
    & $installer -Prefix $prefix
    Assert-Equal (Get-Command koda-bom).Source $target 'Bare command did not select the installed executable.'
    Assert-Equal (& $target --version) 'v9.8.7-First' 'Direct executable invocation failed.'
    Assert-Equal (koda-bom --version) 'v9.8.7-First' 'PATH invocation did not accept --version.'
    Assert-UserPath "$binDirectory;$userPath" ExpandString
    Assert-Equal $env:Path "$binDirectory;$processPath" 'The current shell PATH was not updated.'

    Push-Location -LiteralPath $workDirectory
    try {
        koda-bom
        Assert-Equal $LASTEXITCODE 0 'Default collection failed.'
        Assert-Equal ([IO.File]::ReadAllText((Join-Path $workDirectory 'bom-output\fixture-result.json'))) 'v9.8.7-First' 'Default collection output was missing.'
        $customOutput = 'custom output & ! text'
        koda-bom platform-inventory --output-dir $customOutput
        Assert-Equal $LASTEXITCODE 0 'Collection with an explicit output directory failed.'
        Assert-Equal ([IO.File]::ReadAllText((Join-Path $workDirectory "$customOutput\fixture-result.json"))) 'v9.8.7-First' 'The quoted output directory was not used.'
        $global:LASTEXITCODE = -1
        koda-bom --fixture-error
        Assert-Equal $LASTEXITCODE 23 'The fixture executable did not return its expected error code.'
    } finally {
        Pop-Location
    }

    Write-ReleaseFixture Tampered -CorruptDigest
    Expect-InstallFailure 'Use -Replace'
    Expect-InstallFailure 'checksum mismatch' -WithReplace
    Assert-Equal (koda-bom --version) 'v9.8.7-First' 'Failed update modified the existing file.'
    Assert-UserPath "$binDirectory;$userPath" ExpandString

    Write-ReleaseFixture Second
    # Simulate a shell that inherited PATH after installation without running the installer itself.
    [AppDomain]::CurrentDomain.SetData(('KODA-BOM-Kit PATH ' + $binDirectory.ToUpperInvariant()), $null)
    & $installer -Version v9.8.7 -Prefix $prefix -Replace
    Assert-Equal (koda-bom --version) 'v9.8.7-Second' 'Unexpected updated executable.'
    Assert-UserPath "$binDirectory;$userPath" ExpandString
    Assert-Equal $env:Path "$binDirectory;$processPath" 'Update duplicated the current PATH entry.'
    if (Get-ChildItem -LiteralPath $binDirectory -Filter '.koda-bom-install.*' -Force) {
        throw 'Installation left temporary files.'
    }

    $userPath = "$userPath;C:\Another Tool\bin"
    $processPath = "$processPath;C:\Current Shell Edit\bin"
    $environmentKey.SetValue('Path', "C:\Added Later;$userPath;$binDirectory", [Microsoft.Win32.RegistryValueKind]::ExpandString)
    $env:Path = "C:\Added Later;$processPath;$binDirectory"
    & $installer -Prefix $prefix -Uninstall
    if (Test-Path -LiteralPath $target) { throw 'Uninstall left the executable.' }
    if (Test-Path -LiteralPath $pathReceipt) { throw 'Uninstall left the PATH receipt.' }
    Assert-UserPath "C:\Added Later;$userPath" ExpandString
    Assert-Equal $env:Path "C:\Added Later;$processPath" 'Uninstall lost an existing current PATH entry.'
    & $installer -Prefix $prefix -Uninstall
    Assert-UserPath "C:\Added Later;$userPath" ExpandString

    # A user-provided equivalent entry and its registry type survive install and removal.
    $userPath = '"{0}\";C:\Other' -f $binDirectory.ToUpperInvariant()
    $environmentKey.SetValue('Path', $userPath, [Microsoft.Win32.RegistryValueKind]::String)
    $env:Path = "$binDirectory;$originalProcessPath"
    & $installer -Prefix $prefix
    Assert-UserPath $userPath String
    & $installer -Prefix $prefix -Uninstall
    Assert-UserPath $userPath String
    Assert-Equal $env:Path "$binDirectory;$originalProcessPath" 'Uninstall removed a pre-existing current PATH entry.'

    # Also cover independent ownership when a shell has an entry and the user registry does not.
    $environmentKey.DeleteValue('Path')
    & $installer -Prefix $prefix
    Assert-UserPath $binDirectory ExpandString
    & $installer -Prefix $prefix -Uninstall
    Assert-UserPath
    Assert-Equal $env:Path "$binDirectory;$originalProcessPath" 'Uninstall removed the pre-existing shell entry.'

    # No persisted ownership is needed to remove a PATH entry added just to this shell.
    $environmentKey.SetValue('Path', $binDirectory, [Microsoft.Win32.RegistryValueKind]::String)
    $env:Path = $originalProcessPath
    & $installer -Prefix $prefix
    Assert-Equal $env:Path "$binDirectory;$originalProcessPath" 'Install failed to update the current shell independently of the registry.'
    & $installer -Prefix $prefix -Uninstall
    Assert-UserPath $binDirectory String
    Assert-Equal $env:Path $originalProcessPath 'Uninstall left the installer-added current shell entry.'

    Assert-Equal ([Environment]::GetEnvironmentVariable('Path', 'Machine')) $machinePath 'The machine PATH changed.'
    Assert-Equal ([Environment]::GetEnvironmentVariable('Path', 'User')) $realUserPath 'The real user PATH changed.'
} finally {
    $env:Path = $originalProcessPath
    if ($environmentKey) { $environmentKey.Dispose() }
    Remove-PSDrive -Name HKCU -Scope Local -ErrorAction SilentlyContinue
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($registryTestRoot, $false)
    Remove-Item -LiteralPath $root -Recurse
}
