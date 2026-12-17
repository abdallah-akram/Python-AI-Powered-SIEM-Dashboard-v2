# Stop and remove the always-on Windows Scheduled Task.
$ErrorActionPreference = "SilentlyContinue"
Stop-ScheduledTask -TaskName "SIEM Dashboard"
Unregister-ScheduledTask -TaskName "SIEM Dashboard" -Confirm:$false
Write-Host "SIEM Dashboard task stopped and removed. Project files and .env were left untouched."
