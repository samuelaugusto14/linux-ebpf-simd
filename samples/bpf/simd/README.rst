Interpreted SIMD application experiments
========================================

This stand-alone host and guest harness exercises ACL, Count-Min Sketch,
DPI, IPF-PlanB, LoadBalancer and RSS from the simd-extension branch of uBPF
at 8f0f0a39f00b997f442e41d98acbf83a29d808aa. It is independent of the
samples/bpf Makefile. Keep generated binaries outside the source trees.

The three-way comparison needs the disposable x86-64 test image described
in kernel/aplicacoes/README.md in ebpf-simd-instructions-and-docs. Its
test-only.patch adds a scalar FPU control to XDP test runs and permits
variable-offset VLD after checking the entire 32-byte access. Apply the
patch only in a separate test checkout. The guest checks that an access
ending exactly at the map boundary is accepted and the next byte rejected.

Inputs and tools
----------------

Set R to the pinned uBPF sources, U to the same tree with a CMake build
in build/ (or another compatible build of that VM), D to the documentation
tree, H to this directory and KBUILD_OUTPUT to the test image build.
Use absolute paths. The host needs GCC/G++, a static C library, libpcap
headers, LLVM/Clang 19 with the BPF target, Python 3 with parcon and
QEMU x86-64. The uBPF scripts obtain the pinned PlanB builder and HTTP
trace on first use and check their hashes. Set TSC_KHZ to the calibrated
TSC frequency in kHz for this QEMU environment. QEMU_DATA and QEMU_BIOS
can override the default firmware paths.

Run in an empty scratch directory with the variables exported::

    export PYTHONPATH="$R:$D/kernel/validacao"
    export PYTHONDONTWRITEBYTECODE=1
    python3 "$R/demos/DPI/prepare_trace.py"
    bash "$H/host.sh" 12288
    python3 "$H/prepare.py" 12288
    bash "$H/run.sh"
    python3 "$H/results.py" guest.log > results.csv
    bash "$H/check-dpi.sh"

The first two preparation commands build the tree and the native tools.
prepare.py specializes the demo programs and translates SIMD slots via
the shared v0.7 encoder in kernel/validacao/casos.py. Each .bench contains
a little-endian header (struct header in guest.c), both instruction
streams, initial map images, a stream of input prefixes and expected
results. PlanB uses the upstream C++ lookup. The other expected results
come from the original uBPF SIMD bytecode. check-dpi.sh independently
checks the bounded scanner against the demo's C reference.

The guest shares one array value per application between all three modes,
loads the same scalar program once for both scalar modes and checks for
zero JIT bytes. Only the synthetic XDP frame's first byte selects the FPU
control. Application inputs reside in the map. The guest aborts a case on
any difference or zero duration. ROUNDS defaults to six and results.py
expects a complete multiple of the six orders. It writes rounds.csv and
prints median time per input and ratios of those medians. A ratio above
one favors SIMD. TCG timings include emulation costs and are exploratory.
