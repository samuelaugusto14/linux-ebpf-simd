#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -eu
here=$(dirname "$(realpath "$0")")
flags=(-O2 -ffunction-sections -Wl,--gc-sections -I"$R/vm/inc" -I"$U/build/vm" -I"$R/demos/utils")
gcc "${flags[@]}" "$here/oracle.c" "$U/build/lib/libubpf.a" -lm -o oracle
gcc "${flags[@]}" -I"$R/demos/acl" "$here/acl/policy.c" -o policy
python3 "$R/demos/IPF-PlanB/reference.py" btree-ablation.cpp
g++ -std=c++17 "${flags[@]}" -I. -I"$R/demos/IPF-PlanB" -DPLANB_FIB="\"$R/demos/IPF-PlanB/isp2_6.fib\"" "$here/planb/tree.cpp" -o builder
./builder "${1:-4096}"
