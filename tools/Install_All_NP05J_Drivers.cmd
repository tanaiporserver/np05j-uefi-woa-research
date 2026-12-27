@echo off
setlocal EnableExtensions
title NP05J SM8750 (REDMAGIC Astra) Full Patched Drivers + HDR10 Color + Tablet Mode Installer

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please right-click and "Run as administrator"!
    pause
    exit /b 1
)

set "BASE=%~dp0"
echo ============================================================================
echo  REDMAGIC Astra (NP05J / SM8750) Full Patched SM8750 Driver Pack Installer
echo  - Stage 1: Np05jStubPep (EL1 SMEM/PEP, ZERO qcpep/qcppx/qcsyscache)
echo  - Stage 2: Core Bus/GPIO/UART/USB3 + Touch/Fan/RGB/Haptics/ButtonsHall
echo  - Stage 3: Wi-Fi 7 WCN7861 Peach (0x110E) + Bluetooth + ACX Audio
echo  - Stage 4: ADSP PD 56W+/Battery + Audio/DTS/ACDB + Pakala Sensors/IMU
echo  - Stage 5: Adreno 830 v2 HDR10 OLED + EL1 SMMUv2 + DPPS/QDCM/LTM + ICC v4.3
echo  - Native Windows 11 Tablet Mode (Layers 3 & 4) + DWM MPO Fix + 200%% DPI
echo ============================================================================
echo.

echo [1/7] Importing NP05J Test-Signing Certificates (Root CA + Leaf Signer)...
certutil -addstore -f ROOT "%BASE%certs\np05j_testsign.crt"
certutil -addstore -f TrustedPublisher "%BASE%certs\np05j_testsign.crt"
certutil -addstore -f TrustedPublisher "%BASE%certs\np05j_leaf.crt"

echo [2/7] Enabling Test-Signing & Disabling Windows Update Overwrites...
bcdedit /set testsigning on >nul 2>&1
bcdedit /set nointegritychecks on >nul 2>&1
sc stop wuauserv >nul 2>&1
sc config wuauserv start= disabled >nul 2>&1
sc stop UsoSvc >nul 2>&1
sc config UsoSvc start= disabled >nul 2>&1
sc stop WaaSMedicSvc >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /v ExcludeWUDriversInQualityUpdate /t REG_DWORD /d 1 /f >nul 2>&1

echo [3/7] Installing EL1 SMMUv2 Export Driver (Np05jSmmuv2.sys) & Panel XML...
if exist "%BASE%drivers\Stage5_GpuAdreno830Full\Np05jSmmuv2\Np05jSmmuv2.sys" (
    copy /Y "%BASE%drivers\Stage5_GpuAdreno830Full\Np05jSmmuv2\Np05jSmmuv2.sys" "%SystemRoot%\System32\drivers\Np05jSmmuv2.sys" >nul 2>&1
    if errorlevel 1 (
        del /F /Q "%SystemRoot%\System32\drivers\Np05jSmmuv2.sys.old" >nul 2>&1
        move /Y "%SystemRoot%\System32\drivers\Np05jSmmuv2.sys" "%SystemRoot%\System32\drivers\Np05jSmmuv2.sys.old" >nul 2>&1
        copy /Y "%BASE%drivers\Stage5_GpuAdreno830Full\Np05jSmmuv2\Np05jSmmuv2.sys" "%SystemRoot%\System32\drivers\Np05jSmmuv2.sys" >nul 2>&1
    )
)
if exist "%BASE%Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" (
    copy /Y "%BASE%Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" "%SystemRoot%\System32\drivers\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" >nul 2>&1
)

echo [4/7] Installing Stages 1-4 Drivers (PEP, Core, Custom WDF, Wi-Fi 7, BT, Audio/DTS, Sensors, PD)...
for %%S in (
    Stage1_Np05jStubPep
    Stage2_CoreBusGpioUsbCThermal
    Stage3_WlanBtPcie
    Stage4_SubsysPilAudioPower
) do (
    if exist "%BASE%drivers\%%S" (
        echo   Installing %%S...
        pnputil /add-driver "%BASE%drivers\%%S\*.inf" /subdirs /install >nul 2>&1
    )
)

echo [5/7] Installing Stage 5 Full Adreno 830 v2 HDR10 GPU + EL1 SMMUv2 + DPPS/QDCM/LTM...
if exist "%BASE%drivers\Stage5_GpuAdreno830Full" (
    pnputil /add-driver "%BASE%drivers\Stage5_GpuAdreno830Full\*.inf" /subdirs /install
)

echo [6/7] Installing 3 ICC v4.3 Color Profiles + Tablet Mode + Adaptive Heterogeneous DVFS...
if exist "%BASE%ColorProfiles\Install_NP05J_Color_And_Tablet.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%BASE%ColorProfiles\Install_NP05J_Color_And_Tablet.ps1" -Profile P3
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "if (((& pnputil /enum-drivers) -join \"`n\") -match 'Np05jStubPep\.inf[\s\S]{0,400}3\.0\.0\.0') { $P='54533251-82be-4824-96c1-47b60b740d00'; $E='501a4d13-42af-4429-9fd1-a8218c268e20'; $U='2a737441-1930-4402-8d77-b2bebba308a3'; @(@($P,'5d76a2ca-e8c0-402f-a133-2158492d58ad',0,0),@($P,'7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5',4,4),@($P,'93b8b6dc-0698-4d1c-9ee4-0644e900c85d',2,2),@($P,'bae08b81-2d5e-4688-ad6a-132433566544',5,3),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964c',5,5),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ec',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318583',50,25),@($P,'be337238-0d82-4146-a960-4f3749d470c7',2,1),@($E,'ee12f906-d277-404b-b6da-e5fa1a576df5',0,0),@($U,'48e6b7a6-50f5-4782-a5d4-53bb8f07e226',0,0)) | ForEach-Object { powercfg /setacvalueindex SCHEME_CURRENT $_[0] $_[1] $_[2]; powercfg /setdcvalueindex SCHEME_CURRENT $_[0] $_[1] $_[3] }; powercfg /setactive SCHEME_CURRENT }" >nul 2>&1

echo [7/7] Installing REDMAGIC Control Center (Native CLI + Np05jHwDaemon Service + Desktop Shortcut)...
mkdir "%ProgramFiles%\NP05J" >nul 2>&1
if exist "%BASE%np05jctl.exe" (
    copy /Y "%BASE%np05jctl.exe" "%ProgramFiles%\NP05J\np05jctl.exe" >nul 2>&1
    copy /Y "%BASE%np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul 2>&1
)
if exist "%BASE%Np05jHwDaemon.exe" (
    sc stop Np05jHwDaemon >nul 2>&1
    copy /Y "%BASE%Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul 2>&1
    sc query Np05jHwDaemon >nul 2>&1 || sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1
    sc start Np05jHwDaemon >nul 2>&1
)
if exist "%BASE%Np05jControlCenter.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('CommonDesktopDirectory')+'\REDMAGIC Astra Control Center.lnk'); $s.TargetPath='powershell.exe'; $s.Arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"'+$env:BASE+'Np05jControlCenter.ps1\"'; $s.Save()" >nul 2>&1
)

echo.
echo ============================================================================
echo  ALL NP05J SM8750 DRIVERS + HDR10 COLOR + TABLET MODE INSTALLED!
echo  Reboot with: fastboot boot boot-np05j-gpu.img
echo ============================================================================
pause
exit /b 0
