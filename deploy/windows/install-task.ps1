# Install the SIEM dashboard as an always-on Windows Scheduled Task.
# Runs at logon, restarts on failure. No secrets in this script:
# configuration comes from the .env file next to the project (see
# docs/ALWAYS_ON.md). Run from the project root in PowerShell:
#   powershell -ExecutionPolicy Bypass -File deploy\windows\install-task.ps1
$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) {
    throw "Virtual environment not found at $Python. Create it first (see docs/ALWAYS_ON.md)."
}
if (-not (Test-Path (Join-Path $ProjectRoot ".env"))) {
    throw ".env not found in $ProjectRoot. Create .env manually (random SIEM_SECRET_KEY; SIEM_DOMAIN when ready; SIEM_COOKIE_SECURE=1 only with HTTPS) and fill it first."
}

# scripts\run_dashboard.py loads .env, then serves via waitress
# (gunicorn does not run on Windows).
$Action = New-ScheduledTaskAction -Execute $Python `
    -Argument "scripts\run_dashboard.py" `
    -WorkingDirectory $ProjectRoot
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName "SIEM Dashboard" -Action $Action `
    -Trigger $Trigger -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName "SIEM Dashboard"
Write-Host "Installed and started. Check: http://127.0.0.1:5000/health"
