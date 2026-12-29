/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_BPF_SIMD_H
#define _UAPI_LINUX_BPF_SIMD_H

#include <linux/types.h>

/*
 * Experimental XDP interpreter encoding. Only scalar operands occupy
 * dst_reg and src_reg. off packs the v0.7 operation and two nibbles:
 * A is the primary vector, B is the second vector or VINSERT lane.
 * For memory, src_reg is always the base, including stores.
 */
#define BPF_SIMD_ALU	0xe0
#define BPF_SIMD_SGT	0xe8
#define BPF_SIMD_IN	0xf0
#define BPF_SIMD_OUT	0xf8
#define BPF_SIMD_OFF(op, a, b) ((__s16)((op) | ((a) << 8) | ((b) << 12)))

/* Indexed accesses declare a nonzero window in elements, starting at disp. */
#define BPF_SIMD_WINDOW(disp, count) ((__s32)((__u16)(disp) | ((__u32)(count) << 16)))

enum bpf_simd_op {
	BPF_VLD = 0xa1,
	BPF_VST = 0x83,
	BPF_VADD32_IMM = 0xe4,
	BPF_VADD32_REG = 0xec,
	BPF_VADD64_IMM = 0xe7,
	BPF_VADD64_REG = 0xef,
	BPF_VSUB32_IMM = 0xf4,
	BPF_VSUB32_REG = 0xfc,
	BPF_VSUB64_IMM = 0xf7,
	BPF_VSUB64_REG = 0xff,
	BPF_VMUL32_IMM = 0x82,
	BPF_VMUL32_REG = 0x8a,
	BPF_VMUL64_IMM = 0x92,
	BPF_VMUL64_REG = 0x9a,
	BPF_VMOV = 0x80,
	BPF_VMOV32_IMM = 0x60,
	BPF_VMOV32_REG = 0x68,
	BPF_VMOV64_IMM = 0x70,
	BPF_VMOV64_REG = 0x78,
	BPF_VEXTRACT32 = 0xc8,
	BPF_VEXTRACT64 = 0xd8,
	BPF_VINSERT32_IMM = 0x08,
	BPF_VINSERT32_REG = 0xe8,
	BPF_VINSERT64_IMM = 0x10,
	BPF_VINSERT64_REG = 0xf8,
	BPF_VREDUCE_ADD32 = 0xe0,
	BPF_VREDUCE_ADD64 = 0xf0,
	BPF_VAND = 0x0b,
	BPF_VAND32_IMM = 0x03,
	BPF_VAND64_IMM = 0x13,
	BPF_VOR = 0x2b,
	BPF_VOR32_IMM = 0x23,
	BPF_VOR64_IMM = 0x33,
	BPF_VXOR = 0x4b,
	BPF_VXOR32_IMM = 0x43,
	BPF_VXOR64_IMM = 0x53,
	BPF_VNOT = 0x5b,
	BPF_VLSH32_IMM = 0xa2,
	BPF_VLSH32_REG = 0xaa,
	BPF_VLSH64_IMM = 0xb2,
	BPF_VLSH64_REG = 0xba,
	BPF_VRSH32_IMM = 0xc2,
	BPF_VRSH32_REG = 0xca,
	BPF_VRSH64_IMM = 0xd2,
	BPF_VRSH64_REG = 0xda,
	BPF_VARSH32_IMM = 0xe2,
	BPF_VARSH32_REG = 0xea,
	BPF_VARSH64_IMM = 0xf2,
	BPF_VARSH64_REG = 0xfa,
	BPF_VTOBE32 = 0xa0,
	BPF_VTOBE64 = 0xb0,
	BPF_VTOLE32 = 0xa8,
	BPF_VTOLE64 = 0xb8,
	BPF_VCMP_EQ32_IMM = 0xe6,
	BPF_VCMP_EQ32_REG = 0xee,
	BPF_VCMP_EQ64_IMM = 0xe5,
	BPF_VCMP_EQ64_REG = 0xed,
	BPF_VCMP_GT32_IMM = 0xf6,
	BPF_VCMP_GT32_REG = 0xfe,
	BPF_VCMP_GT64_IMM = 0xf5,
	BPF_VCMP_GT64_REG = 0xfd,
	BPF_VMOVM32 = 0x88,
	BPF_VMOVM64 = 0x98,
	BPF_VMOVMSK32 = 0xc0,
	BPF_VMOVMSK64 = 0xd0,
	BPF_VLDM32 = 0xa9,
	BPF_VLDM64 = 0xb9,
	BPF_VSTM32 = 0x8b,
	BPF_VSTM64 = 0x9b,
	BPF_VGATHER32 = 0xc1,
	BPF_VGATHER64 = 0xd1,
	BPF_VSCATTER32 = 0xa3,
	BPF_VSCATTER64 = 0xb3,
};

#endif /* _UAPI_LINUX_BPF_SIMD_H */
