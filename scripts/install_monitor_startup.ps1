<#
.SYNOPSIS
    Register FIXMATE Background Monitoring Agent as a user-level Windows Task Scheduler task.
    Requires explicit user consent (-Consent). Does NOT require Administrator privileges.
#>
param(
    [switch]$Consent
)
$ErrorActionPreference = 'Stop'
if (-not $Consent) {
    Write-Host "Explicit user consent is required to register Windows startup monitoring."
    Write-Host "Re-run with: .\scripts\install_monitor_startup.ps1 -Consent"
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$py = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command python.exe).Source }

$taskName = "FIXMATE_BackgroundMonitor"
$action = New-ScheduledTaskAction -Execute $py -Argument "-m monitoring.agent" -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Description "FIXMATE User-Level Background System & Security Monitor" -Force | Out-Null
Write-Host "[OK] Registered user-level startup task '$taskName' for $env:USERNAME."
