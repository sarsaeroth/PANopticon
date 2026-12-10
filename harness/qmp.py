#!/usr/bin/env python3
"""Minimal QMP client for driving a running harness VM.

This is the scripted half of the inspection loop: snapshot, dump memory, read
guest state at a chosen moment. The gdbstub (--debug) covers breakpoints and
single-stepping; this covers everything QEMU exposes through its monitor.

Under PANDA these become replay operations rather than live ones, but the
vocabulary carries over, so scripts written against this keep working.

Usage:
    qmp.py SOCK status
    qmp.py SOCK screendump out.ppm         # watch an unattended install
    qmp.py SOCK savevm  <name>             # snapshot (needs a qcow2 disk)
    qmp.py SOCK loadvm  <name>
    qmp.py SOCK pmemsave <addr> <size> <file>   # guest *physical* memory
    qmp.py SOCK memsave  <addr> <size> <file>   # guest *virtual*, current CPU
    qmp.py SOCK type "text"                # type a string into the guest
    qmp.py SOCK hmp "<monitor command>"    # anything not wrapped above
    qmp.py SOCK raw '{"execute":"query-cpus-fast"}'
"""

import json
import socket
import sys
import os
import time

# QEMU sendkey names for characters that are not bare alphanumerics.
KEYMAP = {
    " ": "spc", "-": "minus", "=": "equal", "[": "bracket_left",
    "]": "bracket_right", ";": "semicolon", "'": "apostrophe",
    "`": "grave_accent", "\\": "backslash", ",": "comma", ".": "dot",
    "/": "slash", "\n": "ret", "\t": "tab",
    "!": "shift-1", "@": "shift-2", "#": "shift-3", "$": "shift-4",
    "%": "shift-5", "^": "shift-6", "&": "shift-7", "*": "shift-8",
    "(": "shift-9", ")": "shift-0", "_": "shift-minus", "+": "shift-equal",
    "{": "shift-bracket_left", "}": "shift-bracket_right",
    ":": "shift-semicolon", '"': "shift-apostrophe", "~": "shift-grave_accent",
    "|": "shift-backslash", "<": "shift-comma", ">": "shift-dot",
    "?": "shift-slash",
}


class QMP:
    def __init__(self, path: str, timeout: float = 10.0):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # Without a timeout any command that gets no reply hangs the caller
        # forever. 'quit' is exactly such a command: QEMU exits rather than
        # answering, and so does anything issued to a VM that has already died.
        self.s.settimeout(timeout)
        self.s.connect(path)
        self.f = self.s.makefile("rw", encoding="utf-8", newline="\n")
        self.greeting = json.loads(self.f.readline())
        self.cmd("qmp_capabilities")

    def cmd(self, execute: str, **args) -> dict:
        msg = {"execute": execute}
        if args:
            msg["arguments"] = args
        self.f.write(json.dumps(msg) + "\n")
        self.f.flush()
        # Commands that tear the VM down may close the connection instead of
        # replying, but the caller must still wait: QEMU discards requests it
        # has queued but not yet dispatched when the client disconnects, and
        # under record/replay the main loop often reads the command and the
        # EOF in the same pass, so a 'quit' sent and immediately closed is
        # silently dropped. Wait for the reply, EOF, or the timeout.
        if execute in ("quit", "system_powerdown"):
            while True:
                try:
                    line = self.f.readline()
                except (socket.timeout, TimeoutError, ConnectionResetError):
                    return {}
                if not line:
                    return {}
                r = json.loads(line)
                if "event" in r:
                    continue
                if "error" in r:
                    raise RuntimeError(str(r["error"]))
                return {}
        # Events may interleave with the reply; skip them.
        while True:
            try:
                line = self.f.readline()
            except (socket.timeout, TimeoutError):
                raise RuntimeError(f"no QMP reply to {execute!r} within timeout")
            if not line:
                raise RuntimeError("QMP connection closed")
            r = json.loads(line)
            if "event" in r:
                continue
            if "error" in r:
                err = r["error"]
                if "desc" in err:
                    raise RuntimeError(err["desc"])
                raise RuntimeError(str(err))
            if "return" in r:
                return r["return"]
            return {}

    def hmp(self, line: str) -> str:
        return self.cmd("human-monitor-command", **{"command-line": line})


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    sock = sys.argv[1]
    op = sys.argv[2]
    rest = sys.argv[3:]
    q = QMP(sock)

    if op == "status":
        st = q.cmd("query-status")
        print(f"running={st.get('running')}  status={st.get('status')}")
        for c in q.cmd("query-cpus-fast"):
            print(f"  cpu {c.get('cpu-index')}  {c.get('target')}  thread={c.get('thread-id')}")
        if st.get("status") == "paused":
            first_line = q.hmp("info registers").split("\n")[0]
            print(first_line, end="")
        else:
            print("", end="")
    elif op == "screendump":
        q.cmd("screendump", filename=rest[0])
        print(f"wrote {rest[0]}")
    elif op in ("savevm", "loadvm"):
        print(q.hmp(f"{op} {rest[0]}").strip() or f"{op} {rest[0]}: ok")
    elif op == "pmemsave":
        addr = int(rest[0], 0)
        size = int(rest[1], 0)
        path = rest[2]
        q.cmd("pmemsave", val=addr, size=size, filename=path)
        print(f"wrote {size} bytes of guest physical memory from 0x{addr:x} to {path}")
    elif op == "memsave":
        addr = int(rest[0], 0)
        size = int(rest[1], 0)
        path = rest[2]
        q.cmd("memsave", val=addr, size=size, filename=path)
        print(f"wrote {size} bytes of guest virtual memory from 0x{addr:x} to {path}")
    elif op == "type":
        # Driving a guest that has no network and no agent: the only input
        # channel is the emulated keyboard, so text has to be sent a keystroke
        # at a time. Shifted characters are sent as explicit chords.
        text = " ".join(rest)
        # Under TCG the guest consumes keystrokes far slower than under KVM;
        # 0.03s outruns the shell and characters get dropped. Tunable.
        delay = float(os.environ.get("PANOPT_TYPE_DELAY", "0.03"))
        for ch in text:
            if ch in KEYMAP:
                q.hmp("sendkey " + KEYMAP[ch])
            elif ch.isalnum():
                if ch.isupper():
                    q.hmp("sendkey shift-" + ch.lower())
                else:
                    q.hmp("sendkey " + ch)
            else:
                continue
            time.sleep(delay)
        print(f"typed {len(text)} chars")
    elif op == "hmp":
        line = " ".join(rest)
        if line.strip() in ("quit", "q"):
            q.cmd("quit")
            print("quit sent")
        else:
            print(q.hmp(line))
    elif op == "raw":
        msg = json.loads(rest[0])
        arguments = {}
        if "arguments" in msg:
            arguments = msg["arguments"]
        # ** is required here: QMP argument names are not Python identifiers
        reply = q.cmd(msg["execute"], **arguments)
        print(json.dumps(reply, indent=2))
    else:
        print(f"unknown op {op!r}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
