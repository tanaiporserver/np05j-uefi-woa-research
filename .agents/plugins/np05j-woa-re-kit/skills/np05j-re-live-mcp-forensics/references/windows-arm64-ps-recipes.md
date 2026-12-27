# Live NP05J Windows 11 ARM64 PowerShell Forensics Recipes

All commands are read-only, emit explicit `Write-Output`, and stay well under the `128 KiB` stdout ceiling.

## 1. Problem DevNodes (Code 10 / 28 / 31 / 43)
```powershell
Get-PnpDevice | Where-Object { $_.Status -ne 'OK' } | Select-Object Status,Class,FriendlyName,InstanceId,Problem | Format-Table -AutoSize | Out-String -Width 220 | Write-Output
```

## 2. Gunyah `vgic_list_irq` Protection Check (`INTSTEERMODE` + `CPMINCORES`)
```powershell
Write-Output (powercfg /q SCHEME_CURRENT SUB_INTSTEER INTSTEERMODE)
Write-Output (powercfg /q SCHEME_CURRENT SUB_PROCESSOR CPMINCORES)
Write-Output (reg query "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableAmuFeedback 2>&1)
```

## 3. Restart Hang Classification (Did Windows Finish Shutdown Before UEFI Reset?)
```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(12,13,41,1074)} -MaxEvents 20 | Select-Object TimeCreated,Id,ProviderName,Message | Format-List | Out-String -Width 200 | Write-Output
```
- **Event ID 13 present before Kernel-Power 41:** Windows reached `HalReturnToFirmware` -> hung in MU `ResetSystemRuntimeDxe` (`PSCI_SYSTEM_RESET2 0xC4000012` missing `0x84000009` / `PS_HOLD` fallback).
- **No Event ID 13 before Event 41:** Hung inside Windows S5 PnP teardown (`D0Exit` / `BugCheck 0x9F`).

## 4. Wi-Fi 5 GHz Disconnect Reason Codes
```powershell
Get-WinEvent -LogName "Microsoft-Windows-WLAN-AutoConfig/Operational" -MaxEvents 30 | Where-Object { $_.Id -in 8001,8002,8003,11004,11005 } | Select-Object TimeCreated,Id,Message | Format-List | Out-String -Width 200 | Write-Output
```

## 5. Display / Wake / Modern Standby State
```powershell
Write-Output (powercfg /a)
Write-Output (reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled 2>&1)
```
