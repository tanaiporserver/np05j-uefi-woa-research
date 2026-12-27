param(
    [switch]$Restart,
    [int]$GameMode = -1,
    [ValidateSet(0, 180, 240)]
    [int]$ReportRate = 0,
    [int]$Sensibility = -1,
    [int]$FollowHand = -1,
    [int]$Stability = -1,
    [int]$AxisMode = -1,
    [int]$JitterDeadbandPx = -1,
    [int]$NoDoze = -1,
    [int]$GpioSpiHalfTicks = 0,
    [int]$TurnaroundUs = 0,
    [int]$EnableAttnIrq = -1,
    [int]$EnableSplitRw = -1
)

$p = "HKLM:\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters"

if ($Restart) {
    $devs = Get-PnpDevice | Where-Object { $_.InstanceId -like '*SYNA8874*' }
    if (-not $devs) {
        Write-Host "WARNING: No ACPI\SYNA8874 device found! Scanning for hardware changes..."
        pnputil /scan-devices | Out-Null
        Start-Sleep -Milliseconds 1000
        $devs = Get-PnpDevice | Where-Object { $_.InstanceId -like '*SYNA8874*' }
    }
    foreach ($d in $devs) {
        Write-Host ("Restarting " + $d.InstanceId + " (Status=" + $d.Status + ", Problem=" + $d.Problem + ")")
        Disable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 600
        Enable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false -ErrorAction SilentlyContinue
    }
    exit 0
}

$tuneReq = ($GameMode -ge 0) -or ($ReportRate -gt 0) -or ($Sensibility -ge 0) -or
           ($FollowHand -ge 0) -or ($Stability -ge 0) -or ($AxisMode -ge 0) -or
           ($JitterDeadbandPx -ge 0) -or ($NoDoze -ge 0) -or
           ($GpioSpiHalfTicks -gt 0) -or ($TurnaroundUs -gt 0) -or
           ($EnableAttnIrq -ge 0) -or ($EnableSplitRw -ge 0)

if ($tuneReq) {
    if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
    $cur = Get-ItemProperty $p -ErrorAction SilentlyContinue
    $gen = if ($null -ne $cur.ConfigGeneration) { ([uint32]$cur.ConfigGeneration) + 1 } else { 2 }
    if ($GameMode -ge 0) {
        $gm = if ($GameMode -ne 0) { 1 } else { 0 }
        Set-ItemProperty -Path $p -Name "GameMode" -Type DWord -Value $gm
        Write-Host ("Set GameMode = {0} (ZTE DC 0xEF & 0xF8)" -f $gm)
    }
    if ($ReportRate -eq 180 -or $ReportRate -eq 240) {
        $rm = if ($ReportRate -eq 240) { 2 } else { 1 }
        Set-ItemProperty -Path $p -Name "ReportRateMode" -Type DWord -Value $rm
        Write-Host ("Set ReportRate = {0}Hz (ZTE DC 0xE6 = {1})" -f $ReportRate, $rm)
    }
    if ($Sensibility -ge 0 -and $Sensibility -le 4) { Set-ItemProperty -Path $p -Name "SensibilityLevel" -Type DWord -Value $Sensibility }
    if ($FollowHand  -ge 0 -and $FollowHand  -le 4) { Set-ItemProperty -Path $p -Name "FollowHandLevel"  -Type DWord -Value $FollowHand  }
    if ($Stability   -ge 0 -and $Stability   -le 4) { Set-ItemProperty -Path $p -Name "StabilityLevel"   -Type DWord -Value $Stability   }
    if ($AxisMode    -ge 0 -and $AxisMode    -le 4) {
        Set-ItemProperty -Path $p -Name "TouchAxisMode" -Type DWord -Value $AxisMode
        Write-Host ("Set TouchAxisMode = {0} (0=Auto, 1=Direct, 2=90CW, 3=90CCW, 4=180)" -f $AxisMode)
    }
    if ($JitterDeadbandPx -ge 0 -and $JitterDeadbandPx -le 10) {
        Set-ItemProperty -Path $p -Name "JitterDeadbandPx" -Type DWord -Value $JitterDeadbandPx
        Write-Host ("Set JitterDeadbandPx = {0}" -f $JitterDeadbandPx)
    }
    if ($NoDoze -ge 0) {
        $nd = if ($NoDoze -ne 0) { 1 } else { 0 }
        Set-ItemProperty -Path $p -Name "NoDoze" -Type DWord -Value $nd
        Write-Host ("Set NoDoze = {0} (DC 0x01)" -f $nd)
    }
    if ($GpioSpiHalfTicks -ge 1 -and $GpioSpiHalfTicks -le 20) {
        Set-ItemProperty -Path $p -Name "GpioSpiHalfTicks" -Type DWord -Value $GpioSpiHalfTicks
        Write-Host ("Set GpioSpiHalfTicks = {0}" -f $GpioSpiHalfTicks)
    }
    if ($TurnaroundUs -ge 20 -and $TurnaroundUs -le 250) {
        Set-ItemProperty -Path $p -Name "TurnaroundUs" -Type DWord -Value $TurnaroundUs
        Write-Host ("Set TurnaroundUs = {0} us" -f $TurnaroundUs)
    }
    if ($EnableAttnIrq -ge 0) {
        Set-ItemProperty -Path $p -Name "EnableAttnIrq" -Type DWord -Value ($(if ($EnableAttnIrq -ne 0) { 1 } else { 0 }))
    }
    if ($EnableSplitRw -ge 0) {
        Set-ItemProperty -Path $p -Name "EnableSplitRw" -Type DWord -Value ($(if ($EnableSplitRw -ne 0) { 1 } else { 0 }))
    }
    Set-ItemProperty -Path $p -Name "ConfigGeneration" -Type DWord -Value $gen
    Write-Host ("Triggered live hot-reload (ConfigGeneration={0}) - waiting 5.2s..." -f $gen)
    Start-Sleep -Milliseconds 5200
}

Write-Host "--- PnP Touch & HID Device Status ---"
$tpDevs = Get-PnpDevice | Where-Object {
    $_.InstanceId -like '*SYNA8874*' -or
    $_.InstanceId -like '*VID_06CB*' -or
    $_.FriendlyName -like '*touch*'
}
$tpDevs | Format-Table Status, Problem, Class, FriendlyName, InstanceId -AutoSize

foreach ($d in ($tpDevs | Where-Object { $_.InstanceId -like '*SYNA8874*' })) {
    $probStatus = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemStatus' -ErrorAction SilentlyContinue).Data
    $drvVer     = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
    $svc        = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue).Data
    $ufilt      = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_UpperFilters' -ErrorAction SilentlyContinue).Data
    $lfilt      = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_LowerFilters' -ErrorAction SilentlyContinue).Data
    Write-Host ("  SYNA8874 Detail: Service={0} DriverVer={1} UpperFilters={2} LowerFilters={3} Problem={4} ProblemStatus=0x{5:X8}" -f `
        $svc, $drvVer, ($ufilt -join ','), ($lfilt -join ','), $d.Problem, ([uint32]($probStatus -as [uint32])))
}

Write-Host "--- SynapticsTcmSpi v4.0.0.0 (WOA-SynapticsTouch mshidkmdf + TCM v2 Native) Telemetry ---"
if (Test-Path $p) {
    $props = Get-ItemProperty $p
    $names = @(
        'DiagDriverVer','DiagHidMiniportMode','DiagHidStatus','DiagProbeStage','DiagLastCmdStatus',
        'DiagFwRev','DiagIfDisable','DiagBusMode','DiagProto','DiagAttnIrqActive',
        'DiagInitGpio48Cfg','DiagInitGpio161Cfg','DiagInitGpio162Cfg','DiagIrqPinAfterReset',
        'DiagTcmVersion','DiagTcmMode','DiagTcmFlags','DiagSensorMaxX','DiagSensorMaxY',
        'DiagZteTuningMask','DiagReadbackReportRate','DiagReadbackPackedTuning',
        'DiagActivePollUs','DiagSpiHalfTicks','DiagTurnaroundUs',
        'DiagLastFrameReadUs','DiagAvgFrameReadUs','DiagMeasuredHz','DiagPredictedReadLen',
        'DiagCrcRetries','DiagEsdResets','DiagStuckReleases','DiagPalmRejects',
        'TouchAxisMode','DiagIrqHits','DiagTouchFrames','DiagLastX','DiagLastY','DiagLastActiveCount'
    )
    foreach ($name in $names) {
        if ($null -ne $props.$name) {
            $v = [uint32]$props.$name
            Write-Host ("  {0,-26} = 0x{1:X8} ({2})" -f $name, $v, $v)
        }
    }
    if ($null -ne $props.DiagProbeRx) {
        $hex = ($props.DiagProbeRx | ForEach-Object { "{0:X2}" -f $_ }) -join " "
        Write-Host ("  {0,-26} = {1}" -f "DiagProbeRx", $hex)
    }
} else {
    Write-Host "  Parameters key not created yet (reboot Windows once or check SYNA8874 ProblemStatus above)."
}
