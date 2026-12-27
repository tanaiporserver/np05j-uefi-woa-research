<#
.SYNOPSIS
    Launch NP05J Gunyah-WSL2 Alpine Linux ARM64 (.vhdx) with SSH + HTTP/HTTPS VSOCK Proxy.
.DESCRIPTION
    Starts the localhost HTTP/HTTPS proxy (127.0.0.1:8118) for guest apk/curl networking and
    boots Alpine Linux ARM64 (np05j_alpine_aarch64.vhdx) under np05j_whp_vmm.exe with
    127.0.0.1:2222 -> Guest CID=3:2222 (OpenSSH sshd).
.EXAMPLE
    .\Start-Np05jAlpine.ps1
    # Then in another terminal:
    ssh -p 2222 root@127.0.0.1
#>
param(
    [string]$Kernel     = 'C:\Temp\trustedvm.b01',
    [string]$Disk       = (Join-Path $PSScriptRoot 'np05j_alpine_aarch64.vhdx'),
    [ValidateRange(64, 256)]
    [int]$RamMiB        = 64,
    [ValidateRange(1, 2)]
    [int]$Vcpus         = 2,
    [ValidateRange(1024, 65535)]
    [int]$SshPort       = 2222,
    [ValidateRange(1024, 65535)]
    [int]$ProxyPort     = 8118,
    [int]$TimeoutSec    = 0,
    [string]$ConsoleLog = (Join-Path $PSScriptRoot 'alpine_hvc0.log'),
    [switch]$NoProxy
)

$ErrorActionPreference = 'Stop'
$vmmExe    = Join-Path $PSScriptRoot 'np05j_whp_vmm.exe'
$proxyPs1  = Join-Path $PSScriptRoot 'Np05jVsockHttpProxy.ps1'

if (-not (Test-Path $vmmExe)) { throw "Missing $vmmExe" }
if (-not (Test-Path $Kernel)) { throw "Missing kernel image: $Kernel" }
if (-not (Test-Path $Disk))   { throw "Missing VHDX disk image: $Disk" }

$proxyProc = $null
try {
    if (-not $NoProxy -and (Test-Path $proxyPs1)) {
        $proxyProc = Start-Process -FilePath 'powershell.exe' -PassThru -NoNewWindow `
            -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $proxyPs1, '-Port', "$ProxyPort", '-Quiet')
        Start-Sleep -Milliseconds 400
        Write-Host "[NP05J-ALPINE] Started host VSOCK HTTP/CONNECT proxy on 127.0.0.1:$ProxyPort (pid=$($proxyProc.Id))"
    }

    Write-Host "[NP05J-ALPINE] Booting $Disk (RAM=${RamMiB}MiB vCPUs=$Vcpus)"
    Write-Host "[NP05J-ALPINE] Connect via: ssh -p $SshPort root@127.0.0.1 (default local password: alpine)"
    Write-Host "[NP05J-ALPINE] Inside guest: apk update && apk add <pkg> | poweroff (clean PSCI shutdown)"

    Push-Location $PSScriptRoot
    try {
        & $vmmExe $Kernel `
            --ram $RamMiB `
            --vcpus $Vcpus `
            --disk $Disk `
            --vsock `
            --vsock-tcp "${SshPort}:2222" `
            --timeout $TimeoutSec `
            --console-log $ConsoleLog
        $rc = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    exit $rc
} finally {
    if ($proxyProc -and -not $proxyProc.HasExited) {
        Stop-Process -Id $proxyProc.Id -Force -ErrorAction SilentlyContinue
        Write-Host "[NP05J-ALPINE] Stopped host VSOCK HTTP/CONNECT proxy."
    }
}
