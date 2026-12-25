<#
.SYNOPSIS
    Cleanly unregister FIXMATE Background Monitoring Agent from Windows Task Scheduler.
#>
$ErrorActionPreference = 'Continue'
$taskName = "FIXMATE_BackgroundMonitor"
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Host "[OK] Removed startup task '$taskName'."
} else {
    Write-Host "Startup task '$taskName' is not registered."
}
