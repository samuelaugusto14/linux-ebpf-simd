// SPDX-License-Identifier: GPL-2.0-only
/* AVX2 backend. Call only inside a kernel FPU section. */
#include "bpf_simd_internal.h"

static bool masked_mem(struct bpf_simd_state *state, const u64 *regs,
		       const struct bpf_insn *insn)
{
	u8 op = insn->code;
	bool wide = op == BPF_VLDM64 || op == BPF_VSTM64 ||
		    op == BPF_VGATHER64 || op == BPF_VSCATTER64;
	bool indexed = op == BPF_VGATHER32 || op == BPF_VGATHER64 ||
		       op == BPF_VSCATTER32 || op == BPF_VSCATTER64;
	bool load = op == BPF_VLDM32 || op == BPF_VLDM64 ||
		    op == BPF_VGATHER32 || op == BPF_VGATHER64;
	u32 active = mask_bits(read_vec(state->v[15]), wide);
	u8 *vec = state->v[load ? insn->dst_reg : insn->src_reg];
	u32 count = insn->imm; /* verified element count for indexed accesses */
	u8 *base;

	if (!active)
		return true;
	base = (u8 *)(unsigned long)regs[load ? insn->src_reg : insn->dst_reg] + insn->off;
	return transfer_lanes(vec, base, read_vec(state->v[14]), active,
			      wide, indexed, load, count);
}

bool bpf_simd_exec(struct bpf_simd_state *state, u64 *regs, const struct bpf_insn *insn)
{
	u8 a = insn->dst_reg, b = insn->src_reg;
	u8 op = insn->code;
	union lanes x = read_vec(state->v[a]), y = read_vec(state->v[b]);
	bool sign = insn->off == 1;
	u64 k = (s64)insn->imm;
	union lanes m;
	int i;

	switch (op) {
	case BPF_VLD:
		x = read_vec((u8 *)(unsigned long)regs[b] + insn->off);
		break;
	case BPF_VST:
		write_vec((u8 *)(unsigned long)regs[a] + insn->off, y);
		return true;
	case BPF_VLDM32:
	case BPF_VLDM64:
	case BPF_VSTM32:
	case BPF_VSTM64:
	case BPF_VGATHER32:
	case BPF_VGATHER64:
	case BPF_VSCATTER32:
	case BPF_VSCATTER64:
		return masked_mem(state, regs, insn);
	case BPF_VMOV:
		x = y;
		break;
	case BPF_VMOV32_REG:
		k = regs[insn->src_reg];
		fallthrough;
	case BPF_VMOV32_IMM:
		x.w = (u32x8){} + (u32)k;
		break;
	case BPF_VMOV64_REG:
		k = regs[insn->src_reg];
		fallthrough;
	case BPF_VMOV64_IMM:
		x.d = (u64x4){} + k;
		break;
	case BPF_VINSERT32_REG:
		k = regs[insn->src_reg];
		fallthrough;
	case BPF_VINSERT32_IMM:
		x.word[insn->off] = k;
		break;
	case BPF_VINSERT64_REG:
		k = regs[insn->src_reg];
		fallthrough;
	case BPF_VINSERT64_IMM:
		x.dword[insn->off] = k;
		break;
	case BPF_VEXTRACT32:
		regs[a] = y.word[insn->imm];
		return true;
	case BPF_VEXTRACT64:
		regs[a] = y.dword[insn->imm];
		return true;
	case BPF_VREDUCE_ADD32:
		regs[a] = 0;
		for (i = 0; i < 8; i++)
			regs[a] = (u32)(regs[a] + y.word[i]);
		return true;
	case BPF_VREDUCE_ADD64:
		regs[a] = 0;
		for (i = 0; i < 4; i++)
			regs[a] += y.dword[i];
		return true;
	case BPF_VMOVMSK32:
	case BPF_VMOVMSK64:
		regs[a] = mask_bits(read_vec(state->v[15]), op == BPF_VMOVMSK64);
		return true;
	case BPF_VMOVM32:
	case BPF_VMOVM64:
		m = read_vec(state->v[15]);
		if (op == BPF_VMOVM32)
			m.w = (u32x8)((s32x8)m.w >> 31);
		else
			m.d = (u64x4)((s64x4)m.d >> 63);
		x.d = (m.d & y.d) | (~m.d & x.d);
		break;
	case BPF_VTOLE32:
	case BPF_VTOLE64:
		return true;
	case BPF_VTOBE32:
		for (i = 0; i < 8; i++)
			x.word[i] = __builtin_bswap32(x.word[i]);
		break;
	case BPF_VTOBE64:
		for (i = 0; i < 4; i++)
			x.dword[i] = __builtin_bswap64(x.dword[i]);
		break;
	case BPF_VAND:
		x.d &= y.d;
		break;
	case BPF_VOR:
		x.d |= y.d;
		break;
	case BPF_VXOR:
		x.d ^= y.d;
		break;
	case BPF_VNOT:
		x.d = ~x.d;
		break;
	case BPF_VAND32_IMM:
		x.w &= (u32)k;
		break;
	case BPF_VAND64_IMM:
		x.d &= k;
		break;
	case BPF_VOR32_IMM:
		x.w |= (u32)k;
		break;
	case BPF_VOR64_IMM:
		x.d |= k;
		break;
	case BPF_VXOR32_IMM:
		x.w ^= (u32)k;
		break;
	case BPF_VXOR64_IMM:
		x.d ^= k;
		break;
	case BPF_VADD32_IMM:
		x.w += (u32)k;
		break;
	case BPF_VADD64_IMM:
		x.d += k;
		break;
	case BPF_VSUB32_IMM:
		x.w -= (u32)k;
		break;
	case BPF_VSUB64_IMM:
		x.d -= k;
		break;
	case BPF_VMUL32_IMM:
		x.w *= (u32)k;
		break;
	case BPF_VMUL64_IMM:
		x.d *= k;
		break;
	case BPF_VADD32_REG:
		x.w += y.w;
		break;
	case BPF_VADD64_REG:
		x.d += y.d;
		break;
	case BPF_VSUB32_REG:
		x.w -= y.w;
		break;
	case BPF_VSUB64_REG:
		x.d -= y.d;
		break;
	case BPF_VMUL32_REG:
		x.w *= y.w;
		break;
	case BPF_VMUL64_REG:
		x.d *= y.d;
		break;
	case BPF_VLSH32_IMM:
		y.w = (u32x8){} + (u32)k;
		fallthrough;
	case BPF_VLSH32_REG:
		x.w = x.w << (y.w & 31);
		break;
	case BPF_VLSH64_IMM:
		y.d = (u64x4){} + k;
		fallthrough;
	case BPF_VLSH64_REG:
		x.d = x.d << (y.d & 63);
		break;
	case BPF_VRSH32_IMM:
		y.w = (u32x8){} + (u32)k;
		fallthrough;
	case BPF_VRSH32_REG:
		x.w = x.w >> (y.w & 31);
		break;
	case BPF_VRSH64_IMM:
		y.d = (u64x4){} + k;
		fallthrough;
	case BPF_VRSH64_REG:
		x.d = x.d >> (y.d & 63);
		break;
	case BPF_VARSH32_IMM:
		y.w = (u32x8){} + (u32)k;
		fallthrough;
	case BPF_VARSH32_REG:
		x.w = (u32x8)((s32x8)x.w >> (y.w & 31));
		break;
	case BPF_VARSH64_IMM:
		y.d = (u64x4){} + k;
		fallthrough;
	case BPF_VARSH64_REG:
		x.d = (u64x4)((s64x4)x.d >> (y.d & 63));
		break;
	case BPF_VCMP_EQ32_IMM:
		y.w = (u32x8){} + (u32)k;
		fallthrough;
	case BPF_VCMP_EQ32_REG:
		x.w = (u32x8)(x.w == y.w);
		a = 15;
		break;
	case BPF_VCMP_EQ64_IMM:
		y.d = (u64x4){} + k;
		fallthrough;
	case BPF_VCMP_EQ64_REG:
		x.d = (u64x4)(x.d == y.d);
		a = 15;
		break;
	case BPF_VCMP_GT32_IMM:
		y.w = (u32x8){} + (u32)k;
		fallthrough;
	case BPF_VCMP_GT32_REG:
		x.w = sign ? (u32x8)((s32x8)x.w > (s32x8)y.w) : (u32x8)(x.w > y.w);
		a = 15;
		break;
	case BPF_VCMP_GT64_IMM:
		y.d = (u64x4){} + k;
		fallthrough;
	case BPF_VCMP_GT64_REG:
		x.d = sign ? (u64x4)((s64x4)x.d > (s64x4)y.d) : (u64x4)(x.d > y.d);
		a = 15;
		break;
	default:
		return false;
	}
	write_vec(state->v[a], x);
	return true;
}
