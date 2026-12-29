/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_BPF_SIMD_H
#define _LINUX_BPF_SIMD_H

#include <linux/bpf.h>
#include <uapi/linux/bpf_simd.h>

/* One list for the verifier, the public opcode table and interpreter. */
#define BPF_SIMD_OPS(F) \
	F(BPF_VLD, LOAD) \
	F(BPF_VST, STORE) \
	F(BPF_VADD32_IMM, IMM) \
	F(BPF_VADD32_REG, PAIR) \
	F(BPF_VADD64_IMM, IMM) \
	F(BPF_VADD64_REG, PAIR) \
	F(BPF_VSUB32_IMM, IMM) \
	F(BPF_VSUB32_REG, PAIR) \
	F(BPF_VSUB64_IMM, IMM) \
	F(BPF_VSUB64_REG, PAIR) \
	F(BPF_VMUL32_IMM, IMM) \
	F(BPF_VMUL32_REG, PAIR) \
	F(BPF_VMUL64_IMM, IMM) \
	F(BPF_VMUL64_REG, PAIR) \
	F(BPF_VMOV, PAIR) \
	F(BPF_VMOV32_IMM, IMM) \
	F(BPF_VMOV32_REG, SPLAT) \
	F(BPF_VMOV64_IMM, IMM) \
	F(BPF_VMOV64_REG, SPLAT) \
	F(BPF_VEXTRACT32, EXTRACT) \
	F(BPF_VEXTRACT64, EXTRACT) \
	F(BPF_VINSERT32_IMM, INSERT_IMM) \
	F(BPF_VINSERT32_REG, INSERT_REG) \
	F(BPF_VINSERT64_IMM, INSERT_IMM) \
	F(BPF_VINSERT64_REG, INSERT_REG) \
	F(BPF_VREDUCE_ADD32, REDUCE) \
	F(BPF_VREDUCE_ADD64, REDUCE) \
	F(BPF_VAND, PAIR) \
	F(BPF_VAND32_IMM, IMM) \
	F(BPF_VAND64_IMM, IMM) \
	F(BPF_VOR, PAIR) \
	F(BPF_VOR32_IMM, IMM) \
	F(BPF_VOR64_IMM, IMM) \
	F(BPF_VXOR, PAIR) \
	F(BPF_VXOR32_IMM, IMM) \
	F(BPF_VXOR64_IMM, IMM) \
	F(BPF_VNOT, UNARY) \
	F(BPF_VLSH32_IMM, IMM) \
	F(BPF_VLSH32_REG, PAIR) \
	F(BPF_VLSH64_IMM, IMM) \
	F(BPF_VLSH64_REG, PAIR) \
	F(BPF_VRSH32_IMM, IMM) \
	F(BPF_VRSH32_REG, PAIR) \
	F(BPF_VRSH64_IMM, IMM) \
	F(BPF_VRSH64_REG, PAIR) \
	F(BPF_VARSH32_IMM, IMM) \
	F(BPF_VARSH32_REG, PAIR) \
	F(BPF_VARSH64_IMM, IMM) \
	F(BPF_VARSH64_REG, PAIR) \
	F(BPF_VTOBE32, UNARY) \
	F(BPF_VTOBE64, UNARY) \
	F(BPF_VTOLE32, UNARY) \
	F(BPF_VTOLE64, UNARY) \
	F(BPF_VCMP_EQ32_IMM, IMM) \
	F(BPF_VCMP_EQ32_REG, PAIR) \
	F(BPF_VCMP_EQ64_IMM, IMM) \
	F(BPF_VCMP_EQ64_REG, PAIR) \
	F(BPF_VCMP_GT32_IMM, GT_IMM) \
	F(BPF_VCMP_GT32_REG, GT_REG) \
	F(BPF_VCMP_GT64_IMM, GT_IMM) \
	F(BPF_VCMP_GT64_REG, GT_REG) \
	F(BPF_VMOVM32, PAIR) \
	F(BPF_VMOVM64, PAIR) \
	F(BPF_VMOVMSK32, MASK) \
	F(BPF_VMOVMSK64, MASK) \
	F(BPF_VLDM32, LOAD) \
	F(BPF_VLDM64, LOAD) \
	F(BPF_VSTM32, STORE) \
	F(BPF_VSTM64, STORE) \
	F(BPF_VGATHER32, LOAD) \
	F(BPF_VGATHER64, LOAD) \
	F(BPF_VSCATTER32, STORE) \
	F(BPF_VSCATTER64, STORE)

/*
 * Private to the verifier. Generic analyses see only scalar operands.
 * off identifies the original instruction and imm its scalar effect.
 * This marker is never accepted from userspace or executed.
 */
#define BPF_SIMD_VERIFY 0x90
enum bpf_simd_effect {
	BPF_SIMD_NONE,
	BPF_SIMD_IN,
	BPF_SIMD_OUT,
};

static inline bool bpf_is_simd(const struct bpf_insn *insn)
{
	return IS_ENABLED(CONFIG_BPF_SIMD) && insn->code == BPF_SIMD_VERIFY;
}

struct bpf_simd_state {
	u8 v[16][32];
};

bool bpf_simd_exec(struct bpf_simd_state *state, u64 *regs, const struct bpf_insn *insn);

#ifdef CONFIG_BPF_SIMD_HELPERS
#define BPF_SIMD_WINDOW32_BYTES (8192 * sizeof(u32))
#define BPF_SIMD_CMS_BYTES (20 + BPF_SIMD_WINDOW32_BYTES + 32)

const struct bpf_func_proto *bpf_simd_helper_proto(enum bpf_func_id id);
int bpf_simd_helper_exec(enum bpf_func_id id, u8 *dst, u64 arg, u64 third, const u8 *mask);
#endif

#endif
