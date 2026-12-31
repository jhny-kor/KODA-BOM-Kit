//go:build windows

package platforminventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"koda.local/security-sbom-linux/internal/model"
)

const windowsPrelude = `$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); $env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules'); `

const windowsScript = `$r=@();
Get-CimInstance Win32_ComputerSystem | ForEach-Object { $r += @{kind='device';name='Computer';identity='system';vendor=$_.Manufacturer;model=$_.Model} };
Get-CimInstance Win32_BIOS | ForEach-Object { $r += @{kind='firmware';name='BIOS';identity='bios';vendor=$_.Manufacturer;version=$_.SMBIOSBIOSVersion} };
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $r += @{kind='operating-system';name=$_.Caption;identity='windows';vendor='Microsoft';version=$_.Version;build=$_.BuildNumber;architecture=$_.OSArchitecture} };
$paths=@('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*');
foreach($p in $paths) { Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { $r += @{kind='application';name=$_.DisplayName;version=$_.DisplayVersion;vendor=$_.Publisher;identity=$_.PSPath} } };
ConvertTo-Json -InputObject @($r) -Depth 4 -Compress`

func Collect(ctx context.Context) ([]model.Asset, []model.Issue, error) {
	raw, err := nativePowerShell(ctx, windowsScript)
	if err != nil {
		return nil, nil, err
	}
	assets, err := parseWindows(raw)
	if err != nil {
		return nil, nil, err
	}
	issues := []model.Issue{issue("platform_scope", "Windows inventory covers CIM devices, signed drivers, current-user Store apps, registered applications and QuickFixEngineering updates; other profiles, non-QFE updates, arbitrary portable paths, packed embedded libraries and unavailable firmware require additional evidence")}
	for _, source := range windowsInventorySources {
		raw, err := nativePowerShell(ctx, source.script)
		if err != nil {
			issues = append(issues, issue("native_category_unavailable", source.name+" could not be collected"))
			continue
		}
		if strings.TrimSpace(string(raw)) == "[]" {
			continue
		}
		found, err := parseWindows(raw)
		if err != nil {
			issues = append(issues, issue("native_category_incomplete", source.name+" metadata was invalid or exceeded limits"))
			continue
		}
		assets = append(assets, found...)
	}
	paths := []string{}
	for _, key := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if path := os.Getenv(key); filepath.IsAbs(path) {
			paths = append(paths, path)
		}
	}
	if path := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(path) {
		paths = append(paths, filepath.Join(path, "Programs"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, "Applications"), filepath.Join(home, "PortableApps"))
	}
	found, partial := collectInstallMetadata(ctx, paths, "applications")
	assets = append(assets, found...)
	if partial {
		issues = append(issues, issue("native_metadata_incomplete", "Known installation directory metadata was unavailable or exceeded bounds"))
	}
	return assets, issues, nil
}

func nativePowerShell(ctx context.Context, script string) ([]byte, error) {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(systemDir) {
		return nil, errors.New("Windows system directory is unavailable")
	}
	executable := filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	return command(ctx, executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", windowsPrelude+script)
}
