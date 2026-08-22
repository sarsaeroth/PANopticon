# Stage Vanguard from files + registry, without the Riot Client installer.
#
# This is the discriminator for pan-u0e.2: if a file-and-registry stage brings
# vgk up, the installer is not needed for driver-level work. If it does not,
# what fails tells us what the installer actually does -- which is the same
# question as where machine_id comes from, since machine.cfg lives under
# ProgramData\Riot Games rather than the Vanguard directory.
$ErrorActionPreference = 'Continue'
$log = 'C:\vgstage.log'
function Say($m) { $m | Tee-Object -FilePath $log -Append | Out-Host }

Say "=== stage $(Get-Date -Format o) ==="
$dst = 'C:\Program Files\Riot Vanguard'
# Locate the payload relative to this script rather than by volume label:
# Get-Volume did not report the ISO label, and the script already knows where
# it is.
$src = Join-Path $PSScriptRoot 'vanguard'
if (-not (Test-Path $src)) { Say "FATAL: payload not at $src"; exit 1 }
Say "source $src"

New-Item -ItemType Directory -Force -Path $dst | Out-Null
Copy-Item "$src\*" $dst -Force
Say ("copied {0} files" -f (Get-ChildItem $dst).Count)

# vgk is the kernel driver. Start=3 (demand) rather than 0 (boot) on purpose:
# a boot-start driver that faults makes the guest unbootable, and we want to be
# able to start it deliberately and watch.
$vgk = 'C:\Program Files\Riot Vanguard\vgk.sys'
if (Test-Path $vgk) {
  $sig = Get-AuthenticodeSignature $vgk
  Say ("vgk.sys signature: {0} / {1}" -f $sig.Status, $sig.SignerCertificate.Subject)
  & sc.exe create vgk binPath= "\??\$vgk" type= kernel start= demand | Out-Null
  Say ("sc create vgk -> {0}" -f $LASTEXITCODE)
} else { Say "FATAL: vgk.sys missing after copy" }

$vgc = "$dst\vgc.exe"
if (Test-Path $vgc) {
  & sc.exe create vgc binPath= "`"$vgc`"" type= own start= demand | Out-Null
  Say ("sc create vgc -> {0}" -f $LASTEXITCODE)
}

Say "--- attempting to start vgk ---"
& sc.exe start vgk 2>&1 | ForEach-Object { Say $_ }
Say ("vgk state: " + ((& sc.exe query vgk) -join ' '))
Say "--- machine.cfg present? ---"
$mc = 'C:\ProgramData\Riot Games\Metadata\machine.cfg'
if (Test-Path $mc) { Say ("machine.cfg EXISTS, {0} bytes" -f (Get-Item $mc).Length) }
else { Say "machine.cfg absent (expected: installer artifact, not Vanguard's)" }
Say "=== done ==="
