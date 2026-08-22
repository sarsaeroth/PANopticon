# Register the diagnostics to run at every logon, reporting to COM1.
#
# Driving the guest GUI over QMP sendkey is slow and lossy -- the console
# renders lazily, drops characters, and under TCG needs PANOPT_TYPE_DELAY well
# above the default. Most of two sessions went into fighting stale framebuffers
# rather than reading results. With this installed, every boot reports itself to
# a host file and no interaction is needed at all, which matters most under TCG
# where interaction is worst.
#
# Scripts are copied to C:\panopticon so the task does not depend on the
# staging ISO still being mounted.
$ErrorActionPreference = 'Continue'
$dst = 'C:\panopticon'
New-Item -ItemType Directory -Force -Path $dst | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'precheck.ps1') $dst -Force
Copy-Item (Join-Path $PSScriptRoot 'diag-vgk.ps1')  $dst -Force -ErrorAction SilentlyContinue

$ps = 'powershell.exe'
$args = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\panopticon\precheck.ps1'
$action  = New-ScheduledTaskAction -Execute $ps -Argument $args
$trigger = New-ScheduledTaskTrigger -AtLogOn
# SYSTEM, because the checks read DeviceGuard WMI and the TPM, and because a
# logon task running as the user would prompt.
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

Register-ScheduledTask -TaskName 'PANopticonPrecheck' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null
Write-Host "registered PANopticonPrecheck (at logon, SYSTEM, reports to COM1)"
Get-ScheduledTask -TaskName 'PANopticonPrecheck' | Select-Object TaskName,State
