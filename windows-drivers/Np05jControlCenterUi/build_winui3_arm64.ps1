# build_winui3_arm64.ps1 — Build self-contained WinUI 3 ARM64 Control Center
param([string]$Configuration = "Release")
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    dotnet publish Np05jControlCenterUi.csproj `
        -c $Configuration `
        -r win-arm64 `
        -p:Platform=ARM64 `
        -p:WindowsAppSDKSelfContained=true `
        -p:SelfContained=true `
        -p:WindowsPackageType=None `
        -o (Join-Path $PSScriptRoot "publish\win-arm64")
    Write-Host "[OK] Published self-contained WinUI 3 ARM64 app to publish\win-arm64"
} finally {
    Pop-Location
}
