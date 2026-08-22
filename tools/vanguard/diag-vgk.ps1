# Why does vgk refuse to load?
#
# Output goes to COM1, which the harness redirects to $STATE/serial.log on the
# host. Reading results off a host file beats screenshotting a VGA console:
# the guest console renders lazily and drops characters, and the last session
# was spent fighting stale framebuffers rather than reading answers.
#
# The first question is binary and everything else depends on it:
#   did Windows refuse the load, or did vgk decline to load itself?
# CodeIntegrity logs the former and says nothing about the latter.
$ErrorActionPreference = 'SilentlyContinue'

$port = $null
try {
    $port = New-Object System.IO.Ports.SerialPort 'COM1',115200,'None',8,'One'
    $port.Open()
} catch { }

function Emit($line) {
    if ($port -and $port.IsOpen) { $port.WriteLine($line) }
    Add-Content -Path 'C:\vgdiag.log' -Value $line
    Write-Host $line
}

Emit "=== VGDIAG BEGIN $(Get-Date -Format o) ==="

# --- platform state vgk might be checking -------------------------------
try { Emit ("secureboot: " + (Confirm-SecureBootUEFI)) } catch { Emit "secureboot: unavailable" }
$tpm = Get-Tpm
Emit ("tpm: present={0} ready={1} enabled={2}" -f $tpm.TpmPresent, $tpm.TpmReady, $tpm.TpmEnabled)
Emit ("os: " + (Get-CimInstance Win32_OperatingSystem).Version + " build " + (Get-CimInstance Win32_OperatingSystem).BuildNumber)
Emit ("lastboot: " + (Get-CimInstance Win32_OperatingSystem).LastBootUpTime)
foreach ($l in (& bcdedit /enum '{current}')) {
    if ($l -match 'testsigning|nointegritychecks|hypervisorlaunchtype|flightsigning') { Emit ("bcd: " + $l.Trim()) }
}
Emit ("hvci: " + (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard).SecurityServicesRunning)

# --- the driver and its service -----------------------------------------
$vgk = 'C:\Program Files\Riot Vanguard\vgk.sys'
Emit ("vgk exists: " + (Test-Path $vgk))
if (Test-Path $vgk) {
    $s = Get-AuthenticodeSignature $vgk
    Emit ("vgk sig: {0} / {1}" -f $s.Status, $s.SignerCertificate.Subject)
    Emit ("vgk size: " + (Get-Item $vgk).Length)
}
foreach ($l in (& sc.exe qc vgk)) { if ($l.Trim()) { Emit ("qc: " + $l.Trim()) } }

# --- clear the CodeIntegrity log so the next start is unambiguous --------
# Without this, old entries from earlier attempts are indistinguishable from
# the one we are about to cause.
& wevtutil cl Microsoft-Windows-CodeIntegrity/Operational 2>$null
$t0 = Get-Date

# --- the attempt --------------------------------------------------------
Emit "--- sc start vgk ---"
foreach ($l in (& sc.exe start vgk 2>&1)) { if ("$l".Trim()) { Emit ("start: " + "$l".Trim()) } }
Emit ("lasterror: " + $LASTEXITCODE)
Start-Sleep -Seconds 3
foreach ($l in (& sc.exe query vgk)) { if ($l.Trim()) { Emit ("query: " + $l.Trim()) } }

# --- did Windows refuse it? ---------------------------------------------
# If CodeIntegrity is silent, the OS did not block the image and the refusal
# came from inside the driver.
$ci = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational'; StartTime=$t0} -ErrorAction SilentlyContinue
if ($ci) {
    foreach ($e in $ci) { Emit ("codeintegrity: [{0}] {1}" -f $e.Id, ($e.Message -replace "`r?`n"," ")) }
} else {
    Emit "codeintegrity: (no events since the start attempt)"
}
$sys = Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$t0; Level=1,2,3} -ErrorAction SilentlyContinue
if ($sys) {
    foreach ($e in ($sys | Select-Object -First 8)) {
        Emit ("system: [{0}/{1}] {2}" -f $e.ProviderName, $e.Id, ($e.Message -replace "`r?`n"," "))
    }
} else { Emit "system: (no warnings or errors since the start attempt)" }

Emit "=== VGDIAG END ==="
if ($port -and $port.IsOpen) { $port.Close() }
