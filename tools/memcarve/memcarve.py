#!/usr/bin/env python3
# Carve what analysis needs out of a full guest memory dump, so the dump itself
# (4 GB per pause) need not be kept.
#
#   memcarve.py DUMP.elf OUTDIR [--module NAME]... [--proc NAME]... [--keep-system]
#
# Writes to OUTDIR:
#   pslist.json, modules.json      Volatility's process and kernel module lists
#   modules/                       each --module NAME (substring match), as
#                                  Volatility rebuilds it from memory
#   <proc>-<pid>/vadinfo.json      the process's address space
#   <proc>-<pid>/pid.*.vad.*.dmp   every VAD of the process: private memory,
#                                  heaps, its own image and non-system DLLs.
#                                  VADs mapped from \Windows\ (system DLLs,
#                                  NLS files) are left out unless --keep-system.
# Module dumps and each process's own image go through tools/imgstore (page diff
# against a base of the same module), since they barely change between boots.
#
# Uses the Volatility 3 install of the analysis tools (scripts/setup-analysis-tools.sh);
# VOLATILITY_PY, VOLATILITY_DIR and VOLATILITY_SYMBOLS override its locations.
import json
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VOL_PY = os.environ.get('VOLATILITY_PY',
                        os.path.join(REPO, 'harness', 'state', 'mcp-venvs', 'volatility', 'bin', 'python'))
VOL_DIR = os.environ.get('VOLATILITY_DIR',
                         os.path.join(REPO, 'analysis', 'Volatility-MCP-Server', 'volatility3', 'volatility3-2.11.0'))
VOL_SYMBOLS = os.environ.get('VOLATILITY_SYMBOLS', '/home/peter/Agentic-RE/symbols')
IMGSTORE = os.path.join(REPO, 'tools', 'imgstore', 'imgstore.py')


def vol(dump, outdir, plugin_args):
    # Run one Volatility plugin with the JSON renderer; return its rows.
    cmd = [VOL_PY, os.path.join(VOL_DIR, 'vol.py'), '-q', '-r', 'json', '-s', VOL_SYMBOLS,
           '-f', dump, '-o', outdir]
    cmd.extend(plugin_args)
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        sys.stderr.write(res.stderr.decode(errors='replace'))
        raise SystemExit('memcarve: volatility %s failed' % ' '.join(plugin_args))
    rows = []
    stack = list(json.loads(res.stdout))
    while stack:
        row = stack.pop(0)
        children = row.pop('__children', [])
        rows.append(row)
        stack.extend(children)
    return rows


args = sys.argv[1:]
modules = []
procs = []
keep_system = False
positional = []
i = 0
while i < len(args):
    a = args[i]
    if a == '--module' and i + 1 < len(args):
        modules.append(args[i + 1])
        i = i + 2
        continue
    if a == '--proc' and i + 1 < len(args):
        procs.append(args[i + 1])
        i = i + 2
        continue
    if a == '--keep-system':
        keep_system = True
        i = i + 1
        continue
    positional.append(a)
    i = i + 1
if len(positional) != 2:
    sys.stderr.write('usage: memcarve.py DUMP.elf OUTDIR [--module NAME]... [--proc NAME]... [--keep-system]\n')
    sys.exit(2)
dump = os.path.abspath(positional[0])
outdir = os.path.abspath(positional[1])
os.makedirs(outdir, exist_ok=True)

# Process and module lists, kept whole: they are small and say what was running.
pslist = vol(dump, outdir, ['windows.pslist'])
with open(os.path.join(outdir, 'pslist.json'), 'w') as f:
    json.dump(pslist, f, indent=1)
modlist = vol(dump, outdir, ['windows.modules'])
with open(os.path.join(outdir, 'modules.json'), 'w') as f:
    json.dump(modlist, f, indent=1)

# Kernel modules.
moddir = os.path.join(outdir, 'modules')
for name in modules:
    os.makedirs(moddir, exist_ok=True)
    rows = vol(dump, moddir, ['windows.modules', '--dump', '--name', name])
    for row in rows:
        out = row.get('File output')
        if out is None or out == 'Disabled' or out.startswith('Error'):
            print('memcarve: module %s not dumped (%s)' % (row.get('Name'), out))
            continue
        subprocess.run([sys.executable, IMGSTORE, 'store', os.path.join(moddir, out),
                        '--name', row['Name']], check=True)

# Processes: every VAD, less the system-mapped ones.
for name in procs:
    for proc in pslist:
        if str(proc.get('ImageFileName', '')).lower() != name.lower()[:14]:
            continue
        pid = proc['PID']
        pdir = os.path.join(outdir, '%s-%d' % (name, pid))
        os.makedirs(pdir, exist_ok=True)
        rows = vol(dump, pdir, ['windows.vadinfo', '--pid', str(pid), '--dump'])
        with open(os.path.join(pdir, 'vadinfo.json'), 'w') as f:
            json.dump(rows, f, indent=1)
        kept = 0
        dropped = 0
        for row in rows:
            out = row.get('File output')
            if out is None or out == 'Disabled' or out.startswith('Error'):
                continue
            path = os.path.join(pdir, out)
            mapped = row.get('File') or ''
            if mapped.lower().startswith('\\windows\\') and not keep_system:
                os.remove(path)
                dropped = dropped + 1
                continue
            kept = kept + 1
            if mapped.lower().endswith('\\' + name.lower()):
                subprocess.run([sys.executable, IMGSTORE, 'store', path, '--name', name], check=True)
        print('memcarve: %s pid %d: kept %d VADs, left out %d system-mapped' % (name, pid, kept, dropped))
