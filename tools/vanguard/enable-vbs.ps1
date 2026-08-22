# Turn on VBS and HVCI, which on-demand Vanguard requires.
#
# Works the same on Windows 10 and 11, which is the point: the platform side of
# on-demand compliance can be built and debugged on the guest we already have,
# so moving to Windows 11 is a change of media rather than a change of method.
#
# RequirePlatformSecurityFeatures:
#   1 = Secure Boot
#   3 = Secure Boot AND DMA protection (IOMMU)
# On-demand lists IOMMU as a prerequisite, so 3 is the default here -- but the
# guest must then actually have an IOMMU (harness: --iommu amd-iommu), or VBS
# configures and refuses to run, which looks like a silent failure.
param([int]$PlatformSecurity = 3)

$ErrorActionPreference = 'Continue'
$port = $null
try { $port = New-Object System.IO.Ports.SerialPort 'COM1',115200,'None',8,'One'; $port.Open() } catch { }
function Emit($l) {
    if ($port -and $port.IsOpen) { $port.WriteLine($l) }
    Add-Content -Path 'C:\enable-vbs.log' -Value $l
    Write-Host $l
}

Emit "=== ENABLEVBS BEGIN $(Get-Date -Format o) ==="
Emit ("requested RequirePlatformSecurityFeatures = {0}" -f $PlatformSecurity)

$dg = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
$sc = "$dg\Scenarios\HypervisorEnforcedCodeIntegrity"
New-Item -Path $dg -Force | Out-Null
New-Item -Path $sc -Force | Out-Null

New-ItemProperty -Path $dg -Name EnableVirtualizationBasedSecurity -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $dg -Name RequirePlatformSecurityFeatures -Value $PlatformSecurity -PropertyType DWord -Force | Out-Null
# Locked=0 so the setting can be changed again without a clear-and-reboot dance;
# a locked policy is a nuisance to unwind on an experiment machine.
New-ItemProperty -Path $sc -Name Enabled -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $sc -Name Locked -Value 0 -PropertyType DWord -Force | Out-Null

# VBS needs the hypervisor to actually launch.
& bcdedit /set hypervisorlaunchtype auto | Out-Null
Emit ("bcdedit hypervisorlaunchtype auto -> {0}" -f $LASTEXITCODE)

foreach ($n in 'EnableVirtualizationBasedSecurity','RequirePlatformSecurityFeatures') {
    Emit ("{0} = {1}" -f $n, (Get-ItemProperty -Path $dg -Name $n).$n)
}
Emit ("HVCI Enabled = {0}" -f (Get-ItemProperty -Path $sc -Name Enabled).Enabled)
Emit "reboot required; run precheck.ps1 afterwards"
Emit "=== ENABLEVBS END ==="
if ($port -and $port.IsOpen) { $port.Close() }
