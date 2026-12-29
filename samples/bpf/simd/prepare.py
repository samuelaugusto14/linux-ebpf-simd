#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build paired Linux application images and expected results in the build dir."""
import os
from pathlib import Path
import re
from struct import pack, unpack_from, iter_unpack
from subprocess import check_call, check_output
import sys

from ubpf.assembler import assemble
from casos import recode

root = Path(os.environ["R"])
demos = root / "demos"
n = int(sys.argv[1]) if len(sys.argv) > 1 else 4096
assert 0 < n <= 32022


def frames(trace, limit):
    with (root / "traces" / trace).open("rb") as f:
        header = f.read(24)
        assert header[:4] == bytes.fromhex("d4c3b2a1") and header[20] == 1
        for _ in range(limit):
            size = unpack_from("<I", f.read(16), 8)[0]
            p = f.read(size)
            assert len(p) == size and p[12:15] == b"\x08\x00\x45"
            yield p


def scalar_code(src, name, text):
    if not text:
        c = (src / f"{name}_serial.bpf.c").read_text()
        c = c.replace("context->rule_count", "30u")
        Path("serial.c").write_text(c)
        check_call(["clang", "--target=bpfel", "-mcpu=v3", "-ffreestanding",
                    "-fno-addrsig", "-O2", "-I", src, "-S", "serial.c", "-o", "serial.s"])
    else:
        # LLVM 19 spells a zero-extending low-word copy with w on both sides.
        text = re.sub(r"r(\d+) = w", r"w\1 = w", text)
        Path("serial.s").write_text(text)
    check_call(["llvm-mc", "-triple=bpfel", "-filetype=obj", "serial.s", "-o", "serial.o"])
    assert b"There are no relocations" in check_output(["llvm-readelf", "-r", "serial.o"])
    check_call(["llvm-objcopy", "--only-section=.text", "-O", "binary", "serial.o", "serial.bin"])
    return Path("serial.bin").read_bytes()


def build(name, src, inputs, initial, off=0, count=0, scalar_initial=None):
    src = demos / src
    simd = (src / f"{name}_simd.asm").read_text()
    original = assemble(simd)
    path = src / f"{name}_serial.asm"
    scalar = path.read_text() if path.exists() else ""
    if name == "acl":
        simd = simd.replace("ldxw            %r3, [%r1+20]", "mov32 %r3, 30")
    elif name == "lb":
        scalar = scalar.replace("w2 = *(u32 *)(r1 + 8)", "w2 = 8")
        simd = simd.replace("ldxw %r2, [%r1+8]", "mov32 %r2, 8")
        # Vector stores require a map destination. Reserve bytes 320..351.
        simd = simd.replace("[%r10-40]", "[%r1+320]").replace(
            "add %r6, %r10\nldxw %r9, [%r6-40]", "add %r6, %r1\nldxw %r9, [%r6+320]")
    elif name == "rss":
        scalar = scalar.replace("w2 = *(u32 *)(r1 + 4)", "w2 = 8")
        simd = simd.replace("ldxw %r2, [%r1+4]", "mov32 %r2, 8")
        scalar = scalar.replace("*(u32 *)(r1 + 12)", "14")
        simd = re.sub(r"ldxw (%r[35]), \[%r1\+12\]", r"mov32 \1, 14", simd)
    elif name == "planb":
        # Materialize the intermediate index in reserved header space to
        # prevent verifier path explosion across the first five ranks.
        scalar = scalar.replace("w1 = w2", "*(u32 *)(r3 + 12) = w2\n\tw2 = *(u32 *)(r3 + 12)\n\tw1 = w2")
        simd = simd.replace("mov32 %r1, %r2", "stxw [%r3+12], %r2\nldxw %r2, [%r3+12]\nmov32 %r1, %r2")
        # Last complete node and upper bound for this tree's next-hop array.
        simd = simd.replace("lsh %r1, 0x3", "lsh %r1, 0x3\njgt %r1, 38263680, invalid")
        simd = simd.replace("ldxw %r1, [%r6+8]", "mov32 %r1, 1000000")
        simd += "\ninvalid:\nmov %r0, -1\nexit\n"
        scalar = scalar.replace("r1 <<= 3", "r1 <<= 3\n\tif r1 > 38263680 goto invalid")
        scalar = scalar.replace("w1 = *(u32 *)(r6 + 8)", "w1 = 1000000")
        scalar += "\ninvalid:\n\tr0 = -1\n\texit\n"
    elif name == "dpi":
        from dpi import bound
        scalar, simd = bound(scalar, simd)
    sc = scalar_code(src, name, scalar)
    vc = bytes(recode(assemble(simd), window=8192))
    if name == "dpi":
        from dpi import may_goto
        sc, vc = may_goto(sc), may_goto(vc)
    for code in (sc, vc):
        assert all(op != 0x85 for op, *_ in iter_unpack("<BBhI", code))
    assert len(inputs) == n and all(len(p) == len(inputs[0]) for p in inputs)
    stride = len(inputs[0])
    data = b"".join(inputs)
    size = len(initial)
    final = int(name == "cms")
    if name == "planb":
        expected = b"".join(hops)
    else:
        args = f"{len(original)} {size} {stride} {n} {off} {count} {final}\n"
        expected = check_output(["./oracle"], input=args.encode() + original + initial + data)
    assert len(expected) == n * (4 + count) + size * final
    print(name, "slots", len(sc)//8, len(vc)//8, "distinct outputs",
          len(set(iter_unpack(f"<{4+count}s", expected[:n*(4+count)]))), flush=True)
    with open(name + ".bench", "wb") as f:
        f.write(pack("<9I", size, stride, n, off, count, final, len(sc), len(vc),
                     int(scalar_initial is not None)))
        f.write(sc + vc)
        f.write(initial)
        if scalar_initial is not None:
            f.write(scalar_initial.ljust(size, b"\0"))
        f.write(data)
        f.write(expected)


packets = list(frames("processed/sample-100k.dump", n))
flows = []
for p in packets:
    assert p[23] in (6, 17) and 38 <= len(p) <= 96
    flows.append((*unpack_from(">IIHH", p, 26), p[23]))
selected = sys.argv[2:] or ["acl", "cms", "lb", "rss", "planb", "dpi"]
if "acl" in selected:
    policy = check_output(["./policy"])
    assert len(policy) == 1344 + 1448
    build("acl", "acl", [pack("<5I", a, b, proto, s, d) for a,b,s,d,proto in flows],
          policy[1344:], scalar_initial=policy[:1344])
if "cms" in selected:
    seeds = pack("<8I", 0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344,
                 0xa4093822, 0x299f31d0, 0x082efa98, 0xec4e6c89)
    build("cms", "cms", [pack("<5I", *x) for x in flows], bytes(32788) + seeds)
if "lb" in selected:
    mac = b"".join(bytes((2, 0x42, 0, 0, 0, 0x11+i)) for i in range(16))
    cfg = pack("<3I16I", 0, 8, 1, *([1]*16)) + mac + bytes(2)
    build("lb", "LoadBalancer", [pack("<I", len(p)) + cfg + p.ljust(96,b"\0")
                                for p in packets], bytes(352), 178, 12)
if "rss" in selected:
    key = pack("<10I", 0x2cc681d1, 0x5bdbf4f7, 0xfca28319, 0xdb1a3e94, 0x6b9e38d9,
               0x2c9c03d1, 0xad9944a7, 0xd9563d59, 0x063c25f3, 0xfc1fdc2a)
    cfg = key + pack("<I8I", 8, *range(8)) + bytes(56*4)
    build("rss", "RSS", [pack("<7I", 1, 8, 0, 14, len(p), 1, 10) + cfg +
                         p.ljust(96,b"\0") for p in packets], bytes(424), 8, 4)
if "planb" in selected:
    tree = Path("tree").read_bytes()
    size = 38263808 + (4782968-531440)*4 + 32  # alignas(64)
    keys, hops = zip(*list(iter_unpack("<8s4s", tree[size:]))[:n])
    build("planb", "IPF-PlanB", keys, tree[:size])
if "dpi" in selected:
    http = list(frames("processed/bigFlows-http.pcap", n))
    assert max(map(len, http)) <= 2048
    build("dpi", "DPI", [pack("<I12x", len(p)) + p.ljust(2048,b"\0")
                         for p in http], bytes(2200), 8, 8)
