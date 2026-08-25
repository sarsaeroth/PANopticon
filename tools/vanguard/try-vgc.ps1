# Start Vanguard the way the product does -- through vgc -- and see whether it
# brings the driver up.
#
# Every attempt so far has been `sc start vgk` from a shell, which is not how
# vgk is ever launched in the wild. The shipping product starts the driver
# through its own user-mode service, so this is the one path we have never
# tried, and it is cheap.
$ErrorActionPreference = 'Continue'
$port = $null
try { $port = New-Object System.IO.Ports.SerialPort 'COM1',115200,'None',8,'One'; $port.Open() } catch { }
function Emit($l) {
    if ($port -and $port.IsOpen) { $port.WriteLine($l) }
    Add-Content -Path 'C:\tryvgc.log' -Value $l
    Write-Host $l
}
Emit "=== TRYVGC BEGIN $(Get-Date -Format o) ==="

foreach ($l in (& sc.exe query vgk))  { if ($l.Trim()) { Emit ("vgk.before: " + $l.Trim()) } }
foreach ($l in (& sc.exe query vgc))  { if ($l.Trim()) { Emit ("vgc.before: " + $l.Trim()) } }

Emit "--- sc start vgc ---"
foreach ($l in (& sc.exe start vgc 2>&1)) { if ("$l".Trim()) { Emit ("svc: " + "$l".Trim()) } }
Start-Sleep -Seconds 10
foreach ($l in (& sc.exe query vgc)) { if ($l.Trim()) { Emit ("vgc.after: " + $l.Trim()) } }
foreach ($l in (& sc.exe query vgk)) { if ($l.Trim()) { Emit ("vgk.after: " + $l.Trim()) } }

# If the service route did nothing, run the binary directly and see what it says.
Emit "--- vgc.exe direct ---"
$exe = 'C:\Program Files\Riot Vanguard\vgc.exe'
if (Test-Path $exe) {
    $p = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden
    Emit ("launched pid " + $p.Id)
    Start-Sleep -Seconds 20
    if ($p.HasExited) { Emit ("vgc exited, code " + $p.ExitCode) }
    else { Emit "vgc still running" }
    foreach ($l in (& sc.exe query vgk)) { if ($l.Trim()) { Emit ("vgk.post: " + $l.Trim()) } }
} else { Emit "vgc.exe missing" }

Emit "--- log files produced ---"
foreach ($d in 'C:\Program Files\Riot Vanguard\Logs','C:\ProgramData\Riot Games') {
    if (Test-Path $d) {
        $fs = Get-ChildItem -Path $d -Recurse -File -ErrorAction SilentlyContinue
        Emit ("{0}: {1} files" -f $d, $fs.Count)
        foreach ($f in $fs) { Emit ("  {0}  {1} bytes" -f $f.Name, $f.Length) }
    } else { Emit ("{0}: absent" -f $d) }
}
Emit "=== TRYVGC END ==="
if ($port -and $port.IsOpen) { $port.Close() }
