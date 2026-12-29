# SPDX-License-Identifier: GPL-2.0-only
"""Bound both scanners to 2048 bytes and reconstruct field pointers by index."""
import re
from struct import iter_unpack, pack


def bound(sc, vc):
    # The input result slots start at zero, supplied with every frame.
    sc = sc.replace("r3 = 0\n\tr8 = r1", "w3 = *(u32 *)(r1 + 8)\n\tr8 = r1")
    vc = vc.replace("mov %r3, 0x0", "ldxw %r3, [%r1+8]")
    vc = vc.replace("add %r5, 4\n", "").replace("add %r5, 32\n", "")
    # Save the TCP payload base before r8 is reused for block boundaries.
    vc = vc.replace("add %r8, %r4", "add %r8, %r4\nstxdw [%r10-16], %r8")
    sc = sc.replace("r8 += r4", "r8 += r4\n\t*(u64 *)(r10 - 16) = r8")
    # may_goto checks appear on loop entries (assembler marker below).
    for label in ("user_block", "user_byte", "field_block", "field_byte",
                  "user_lane", "field_lane"):
        guard = "\njeq %r0, 1234567, forward\njge %r3, 2048, forward"
        if label in ("field_block", "field_byte"):
            guard += "\nldxdw %r5, [%r10-16]\nadd %r5, %r3\nadd %r5, 50"
        vc = vc.replace(label + ":", label + ":" + guard)
    for label in ("LBB0_13", "LBB0_27"):
        guard = "\n\tif r0 == 1234567 goto LBB0_38\n\tif r3 >= 2048 goto LBB0_38"
        if label == "LBB0_27":
            guard += "\n\tr5 = *(u64 *)(r10 - 16)\n\tr5 += r3\n\tr5 += 50"
        sc = re.sub(label + ":[^\n]*", label + ":" + guard, sc)
    return sc, vc


def may_goto(code):
    out = bytearray()
    for op, regs, off, imm in iter_unpack("<BBhI", code):
        if (op, regs, imm) == (0x15, 0, 1234567):
            op, imm = 0xe5, 0
        out += pack("<BBhI", op, regs, off, imm)
    return bytes(out)
