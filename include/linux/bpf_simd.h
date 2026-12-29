/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_BPF_SIMD_H
#define _LINUX_BPF_SIMD_H

#include <linux/bpf.h>
#include <uapi/linux/bpf_simd.h>

static inline bool bpf_is_simd(const struct bpf_insn *insn)
{
	return IS_ENABLED(CONFIG_BPF_SIMD) &&
	       (insn->code == BPF_SIMD_ALU || insn->code == BPF_SIMD_SGT ||
		insn->code == BPF_SIMD_IN || insn->code == BPF_SIMD_OUT);
}

static inline u8 bpf_simd_op(const struct bpf_insn *insn)
{
	return (u8)insn->off;
}

static inline u8 bpf_simd_a(const struct bpf_insn *insn)
{
	return ((u16)insn->off >> 8) & 15;
}

static inline u8 bpf_simd_b(const struct bpf_insn *insn)
{
	return (u16)insn->off >> 12;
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
