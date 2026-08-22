# Send Vanguard's own logs back to the host over the lab network.
#
# There is no guest-additions channel and no shared folder, and the serial port
# is fine for a few lines of text but not for hundreds of KB of binary log. The
# lab network already exists, already terminates at our own responder, and
# already goes nowhere else, so it is the natural path out.
#
# Uploads land in tools/netlab/uploads/ on the host.
$ErrorActionPreference = 'Continue'
$dst = 'http://www.msftconnecttest.com/upload'

$dirs = @(
    'C:\Program Files\Riot Vanguard\Logs',
    'C:\ProgramData\Riot Games'
)
$sent = 0
foreach ($d in $dirs) {
    if (-not (Test-Path $d)) { Write-Host "absent: $d"; continue }
    foreach ($f in Get-ChildItem -Path $d -Recurse -File -ErrorAction SilentlyContinue) {
        # The upload endpoint takes a plain filename and rejects anything else,
        # so flatten the relative path into one.
        $name = ($f.FullName -replace '^[A-Za-z]:\\','' -replace '[\\/ ]','_')
        if ($name.Length -gt 120) { $name = $name.Substring($name.Length-120) }
        try {
            Invoke-WebRequest -Uri "$dst/$name" -Method Put -InFile $f.FullName `
                -ContentType 'application/octet-stream' -UseBasicParsing -TimeoutSec 30 | Out-Null
            Write-Host ("sent {0} ({1} bytes)" -f $name, $f.Length)
            $sent++
        } catch {
            Write-Host ("FAILED {0}: {1}" -f $name, $_.Exception.Message)
        }
    }
}
Write-Host "uploaded $sent files"
