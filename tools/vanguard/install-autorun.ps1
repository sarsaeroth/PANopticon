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

# SYSTEM, because the checks read DeviceGuard WMI and the TPM, and because a
# logon task running as the user would prompt.
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$trigger   = New-ScheduledTaskTrigger -AtLogOn

# Both reports run at logon. Under TCG a boot costs the better part of an hour,
# so a boot that reports only half of what we need is an expensive mistake.
foreach ($t in @(
    @{ Name='PANopticonPrecheck'; Script='precheck.ps1' },
    @{ Name='PANopticonDiagVgk';  Script='diag-vgk.ps1' }
)) {
    $target = "C:\panopticon\" + $t.Script
    if (-not (Test-Path $target)) { Write-Host ("skip {0}: {1} not present" -f $t.Name, $target); continue }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File " + $target)
    Register-ScheduledTask -TaskName $t.Name -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host ("registered {0} -> {1}" -f $t.Name, $target)
}
Get-ScheduledTask -TaskName 'PANopticon*' | Select-Object TaskName,State
