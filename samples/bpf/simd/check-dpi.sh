#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
here=$(dirname "$(realpath "$0")")
src="$R/demos/DPI"
mkdir -p checks
cd checks
gcc -O2 -I"$src" "$here/dpi_cases.c" "$src/dpi_reference.c" "$src/dpi_tests.c" -o cases
./cases
python3 - <<'PY'
from pathlib import Path
import struct

frames = Path("frames").read_bytes()
results = Path("expected").read_bytes()
with open("../dpi.bench", "rb") as f:
    h = list(struct.unpack("<9I", f.read(36)))
    assert h[3:6] == [8, 8, 0] and not h[8]
    h[2], remainder = divmod(len(frames), h[1])
    assert not remainder and len(results) == 12*h[2]
    code_and_map = f.read(h[6]+h[7]+h[0])
Path("dpi.bench").write_bytes(struct.pack("<9I", *h) + code_and_map + frames + results)
PY
ROUNDS=1 bash "$here/run.sh" dpi
