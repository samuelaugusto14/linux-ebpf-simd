# SPDX-License-Identifier: GPL-2.0-only
#
# Arch-specific network modules
#

ifeq ($(CONFIG_X86_32),y)
        obj-$(CONFIG_BPF_JIT) += bpf_jit_comp32.o
else
        obj-$(CONFIG_BPF_JIT) += bpf_jit_comp.o bpf_timed_may_goto.o
endif

obj-$(CONFIG_BPF_SIMD) += bpf_simd.o
CFLAGS_bpf_simd.o += $(CC_FLAGS_FPU) -mavx2
obj-$(CONFIG_BPF_SIMD_HELPERS) += bpf_simd_helpers.o
CFLAGS_bpf_simd_helpers.o += $(CC_FLAGS_FPU) -mavx2
