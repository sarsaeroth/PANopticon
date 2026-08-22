# Our equivalent of Vanguard's pre-check: report every on-demand prerequisite
# in one shot, to COM1.
#
# Riot's on-demand requirements (riotgames.com/en/news/vanguard-on-demand):
#   Windows 11 25H2, Secure Boot, TPM 2.0, VBS with HVCI, IOMMU.
#
# Written to run identically on the Windows 10 guest we have and the Windows 11
# guest we do not yet, so the transition is a change of media rather than a
# change of method. Everything it reports is a property of the platform, not of
# the OS version, except the version check itself.
#
# The CPUID hypervisor-present line is ours, not Riot's: it is the leading
# hypothesis for why vgk currently declines (pan-u0e.3), and it belongs in the
# same report as the things it will be correlated against.
$ErrorActionPreference = 'SilentlyContinue'

$port = $null
try { $port = New-Object System.IO.Ports.SerialPort 'COM1',115200,'None',8,'One'; $port.Open() } catch { }
function Emit($l) {
    if ($port -and $port.IsOpen) { $port.WriteLine($l) }
    Add-Content -Path 'C:\precheck.log' -Value $l
    Write-Host $l
}

Emit "=== PRECHECK BEGIN $(Get-Date -Format o) ==="

$os = Get-CimInstance Win32_OperatingSystem
Emit ("os.caption: {0}" -f $os.Caption)
Emit ("os.version: {0} build {1}" -f $os.Version, $os.BuildNumber)
# 25H2 is build 26200; anything below 22000 is Windows 10.
$b = [int]$os.BuildNumber
Emit ("req.win11_25h2: {0} (build {1}, need >= 26200)" -f ($b -ge 26200), $b)

try { Emit ("req.secureboot: {0}" -f (Confirm-SecureBootUEFI)) }
catch { Emit "req.secureboot: unavailable (not a UEFI boot?)" }

$t = Get-Tpm
Emit ("req.tpm2: {0} (present={1} ready={2} enabled={3})" -f ($t.TpmPresent -and $t.TpmReady), $t.TpmPresent, $t.TpmReady, $t.TpmEnabled)
$tv = Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm
if ($tv) { Emit ("tpm.spec: {0}  mfr: {1}" -f ($tv.SpecVersion -replace '\s',''), $tv.ManufacturerIdTxt) }

$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
if ($dg) {
    # VirtualizationBasedSecurityStatus: 0 off, 1 configured-not-running, 2 running
    Emit ("req.vbs: {0} (status={1})" -f ($dg.VirtualizationBasedSecurityStatus -eq 2), $dg.VirtualizationBasedSecurityStatus)
    # SecurityServicesRunning: 1 Credential Guard, 2 HVCI
    Emit ("req.hvci: {0} (running=[{1}] configured=[{2}])" -f ($dg.SecurityServicesRunning -contains 2), ($dg.SecurityServicesRunning -join ','), ($dg.SecurityServicesConfigured -join ','))
    # AvailableSecurityProperties: 2 Secure Boot, 3 DMA protection (IOMMU), 4 SMM
    Emit ("req.iommu_dma: {0} (available=[{1}])" -f ($dg.AvailableSecurityProperties -contains 3), ($dg.AvailableSecurityProperties -join ','))
    Emit ("dg.required_props: [{0}]" -f ($dg.RequiredSecurityProperties -join ','))
} else { Emit "req.vbs: DeviceGuard WMI class unavailable" }

foreach ($l in (& bcdedit /enum '{current}')) {
    if ($l -match 'hypervisorlaunchtype|vsmlaunchtype|testsigning|nointegritychecks') { Emit ("bcd: " + ($l -replace '\s+',' ').Trim()) }
}

$hv = Get-CimInstance Win32_ComputerSystem
Emit ("hyperv.present: {0}" -f $hv.HypervisorPresent)
Emit ("cpu: {0}" -f (Get-CimInstance Win32_Processor).Name)

# The tell we care about most: is the CPUID hypervisor-present bit visible?
# Win32_ComputerSystem.HypervisorPresent reflects it, and under a correctly
# configured TCG run it should be False even though we are in a VM.
Emit ("tell.hypervisor_bit: {0}" -f $hv.HypervisorPresent)
Emit ("tell.manufacturer: {0} / {1}" -f $hv.Manufacturer, $hv.Model)
Emit ("tell.bios: {0} / {1}" -f (Get-CimInstance Win32_BIOS).Manufacturer, (Get-CimInstance Win32_BIOS).SMBIOSBIOSVersion)

Emit "=== PRECHECK END ==="
if ($port -and $port.IsOpen) { $port.Close() }
