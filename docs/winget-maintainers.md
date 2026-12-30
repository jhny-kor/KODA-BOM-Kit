# Maintain the WinGet package

After a successful binary distribution run, the WinGet workflow checks the latest stable release's Windows x64 binary SHA-256 against its checksum file. A Windows runner validates the manifests, installs from the manifest folder, runs the installed `koda-bom version`, and uninstalls the package. After those checks pass, the workflow attaches `KODA-BOM-Kit-winget.zip` to that release. [WinGet workflow](../.github/workflows/winget.yml)

Run the workflow on `main` to generate or check the archive for the current stable release without rebuilding binaries.

```sh
gh workflow run winget.yml --ref main
```

## Submit to the WinGet community repository

Adding an archive to a GitHub release makes local manifest installation available. Package discovery by ID uses the Microsoft community index after Microsoft accepts the manifest submission. [WinGet submission guide](https://learn.microsoft.com/en-us/windows/package-manager/package/repository)

To authorize automated community pull requests, complete these steps.

1. Use a GitHub account permitted to submit the manifests for this project and complete the Microsoft Contributor License Agreement when required. Fork `microsoft/winget-pkgs` under that account if it lacks a fork. [Community repository](https://github.com/microsoft/winget-pkgs)
2. Create a dedicated, expiring classic GitHub personal access token for that account with `public_repo` scope. Add it to the KODA BOM Kit repository as the Actions secret `WINGET_SUBMIT_TOKEN`. [Microsoft's WinGet Create token guide](https://github.com/microsoft/winget-create/blob/main/doc/token.md)
3. In the same repository, set the Actions variable `WINGET_SUBMIT_ENABLED` to `true`. This authorizes the workflow to open a pull request against `microsoft/winget-pkgs` for the latest validated stable release.
4. Run the workflow manually or wait for the next binary release. The submission job checks for a published version and open pull requests before contacting the community repository. Review the resulting pull request and any Microsoft validation or CLA requests.

Disable the Actions variable to stop automatic submissions. The archive publishing workflow continues independently.
