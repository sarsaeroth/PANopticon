#!/usr/bin/env python3
"""One definition of "angr recovered nothing useful for this function".

This lived in two places with two different rules, and they disagreed by a
factor of five. `redecomp` counted a unit improved when the new output had more
statements than the old; `closure` counted it recovered only when it stopped
meeting the under-recovery test, which additionally credits a body that calls
something. On vgm's `.grfn1` that was 1,329 against 253.

Both numbers were real and they answer different questions, but having them
computed by different code meant one tool targeted a superset of what the other
reported, and session totals got quoted as the larger while implying the
smaller. One predicate, imported by both.
"""
import re

HDR = re.compile(r'@ 0x[0-9a-f]+\s+(\d+) bytes')
CALL = re.compile(r'\bsub_[0-9a-fA-F]+\s*\(')


def body_of(text):
    if '{' in text:
        return text[text.index('{'):]
    return ''


def statements(text):
    return body_of(text).count(';')


def under_recovered(text):
    """True when the unit has machine code but no useful recovered body.

    Thresholds from cases that got through earlier versions:
      * an empty body against any non-zero size
      * >= 16 bytes with at most one statement -- sub_143db7798 is 21 bytes
        computing a 128-bit modulo and came back as `return 0;`
      * >= 32 bytes with at most two

    A body that calls another function is credited regardless of statement
    count: a tail-call thunk is legitimately one statement, and
    `sub_1402ebb60(a1, sub_14030a070() - 37);` is the complete correct recovery
    of 27 bytes.
    """
    m = HDR.search(text)
    if not m:
        return False
    nbytes = int(m.group(1))
    body = body_of(text)
    n = body.count(';')
    if CALL.search(body) and n >= 1:
        return False
    return ((nbytes > 0 and n == 0)
            or (nbytes >= 16 and n <= 1)
            or (nbytes >= 32 and n <= 2))
