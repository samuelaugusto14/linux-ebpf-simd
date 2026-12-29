// SPDX-License-Identifier: GPL-2.0-only
/* AVX2 backend. Call only inside a kernel FPU section. */
#include <linux/bpf_simd.h>
#include <linux/string.h>
#include <asm/barrier.h>

typedef u32 u32x8 __attribute__((vector_size(32)));
typedef s32 s32x8 __attribute__((vector_size(32)));
typedef u64 u64x4 __attribute__((vector_size(32)));
typedef s64 s64x4 __attribute__((vector_size(32)));

union lanes {
	u32x8 w;
	u64x4 d;
	u32 word[8];
	u64 dword[4];
};

static inline union lanes read_vec(const u8 *src)
{
	union lanes v;

	__builtin_memcpy(&v, src, sizeof(v));
	return v;
}

static inline void write_vec(u8 *dst, union lanes v)
{
	__builtin_memcpy(dst, &v, sizeof(v));
}

static u32 mask_bits(union lanes mask, bool wide)
{
	u32 bits = 0;
	int i;

	for (i = 0; i < (wide ? 4 : 8); i++)
		bits |= (wide ? mask.dword[i] >> 63 : mask.word[i] >> 31) << i;
	return bits;
}

/*
 * The verifier has checked the entire contiguous range or indexed window.
 * Snapshot indices and mask before modifying V14 or V15. In particular, a
 * failed index check cannot leave a partially updated destination or map.
 */
static bool transfer_lanes(u8 *vec, u8 *base, union lanes indices, u32 active,
			   bool wide, bool indexed, bool load, u32 count)
{
	int i, width = wide ? 8 : 4;
	u32 offsets[8] = {};

	for (i = 0; i < 32 / width; i++) {
		u64 index = i;

		if (!(active & BIT(i)))
			continue;
		if (indexed) {
			index = wide ? indices.dword[i] : indices.word[i];
			if (index >= count)
				return false;
		}
		offsets[i] = index * width;
	}
	if (indexed)
		barrier_nospec();
	for (i = 0; i < 32 / width; i++) {
		u8 *lane = vec + i * width;

		if (!(active & BIT(i)))
			continue;
		if (load)
			memcpy(lane, base + offsets[i], width);
		else
			memcpy(base + offsets[i], lane, width);
	}
	return true;
}

static bool masked_mem(struct bpf_simd_state *state, const u64 *regs,
		       const struct bpf_insn *insn)
{
	u8 op = bpf_simd_op(insn);
	bool wide = op == BPF_VLDM64 || op == BPF_VSTM64 ||
		    op == BPF_VGATHER64 || op == BPF_VSCATTER64;
	bool indexed = op == BPF_VGATHER32 || op == BPF_VGATHER64 ||
		       op == BPF_VSCATTER32 || op == BPF_VSCATTER64;
	bool load = op == BPF_VLDM32 || op == BPF_VLDM64 ||
		    op == BPF_VGATHER32 || op == BPF_VGATHER64;
	u32 active = mask_bits(read_vec(state->v[15]), wide);
	u8 *vec = state->v[bpf_simd_a(insn)];
	u32 count = (u32)insn->imm >> 16;
	u8 *base;

	if (!active)
		return true;
	base = (u8 *)(unsigned long)regs[insn->src_reg] + (s16)insn->imm;
	return transfer_lanes(vec, base, read_vec(state->v[14]), active,
			      wide, indexed, load, count);
}

bool bpf_simd_exec(struct bpf_simd_state *state, u64 *regs, const struct bpf_insn *insn)
{
	u8 a = bpf_simd_a(insn), b = bpf_simd_b(insn);
	u8 op = bpf_simd_op(insn);
	union lanes x = read_vec(state->v[a]), y = read_vec(state->v[b]);
	u64 *out = &regs[insn->dst_reg];
	bool sign = insn->code == BPF_SIMD_SGT;
	u64 k = (s64)insn->imm;
	union lanes m;
	int i;

	switch (op) {
	case BPF_VLD:
		x = read_vec((u8 *)(unsigned long)regs[insn->src_reg] + insn->imm);
		break;
	case BPF_VST:
		write_vec((u8 *)(unsigned long)regs[insn->src_reg] + insn->imm, x);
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
		x.word[b] = k;
		break;
	case BPF_VINSERT64_REG:
		k = regs[insn->src_reg];
		fallthrough;
	case BPF_VINSERT64_IMM:
		x.dword[b] = k;
		break;
	case BPF_VEXTRACT32:
		*out = x.word[insn->imm];
		return true;
	case BPF_VEXTRACT64:
		*out = x.dword[insn->imm];
		return true;
	case BPF_VREDUCE_ADD32:
		*out = 0;
		for (i = 0; i < 8; i++)
			*out = (u32)(*out + x.word[i]);
		return true;
	case BPF_VREDUCE_ADD64:
		*out = 0;
		for (i = 0; i < 4; i++)
			*out += x.dword[i];
		return true;
	case BPF_VMOVMSK32:
	case BPF_VMOVMSK64:
		*out = mask_bits(read_vec(state->v[15]), op == BPF_VMOVMSK64);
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

#ifdef CONFIG_BPF_SIMD_HELPERS
/* demos/cms layout: five words, eight rows of counters, eight seeds.
 * Each lane hashes the same key with a different seed. AVX2 has no
 * scatter instruction. The row offsets make the final stores disjoint.
 */
static void cms_update(u8 *ctx)
{
	u8 *rows = ctx + 20;
	union lanes h = read_vec(rows + BPF_SIMD_WINDOW32_BYTES);
	u32 word;
	int i;

	for (i = 0; i < 5; i++) {
		memcpy(&word, ctx + 4 * i, 4);
		word = rol32(word * 0xcc9e2d51U, 15) * 0x1b873593U;
		h.w ^= word;
		h.w = ((h.w << 13) | (h.w >> 19)) * 5U + 0xe6546b64U;
	}
	h.w ^= 20U;
	h.w = (h.w ^ (h.w >> 16)) * 0x85ebca6bU;
	h.w = (h.w ^ (h.w >> 13)) * 0xc2b2ae35U;
	h.w = (h.w ^ (h.w >> 16)) & 1023U;
	for (i = 0; i < 8; i++) {
		u8 *cell = rows + 4 * (1024 * i + h.word[i]);

		memcpy(&word, cell, 4);
		word++;
		memcpy(cell, &word, 4);
	}
}

/* The register arguments are typed by the per-ID helper prototypes.
 * Copy vector inputs before writes even when callers alias operands.
 */
int bpf_simd_helper_exec(enum bpf_func_id id, u8 *dst, u64 arg, u64 third, const u8 *mask)
{
	const u8 *src = (const u8 *)arg;
	union lanes x;
	u32 k = arg;

	if (id == BPF_FUNC_simd_cms_update) {
		cms_update(dst);
		return 0;
	}
	if (id == BPF_FUNC_simd_scatter32 || id == BPF_FUNC_simd_gather32) {
		bool load = id == BPF_FUNC_simd_gather32;
		u8 *base = load ? (u8 *)arg : dst;
		u32 active = mask_bits(read_vec(mask), false);

		x = read_vec(load ? dst : src);
		if (!transfer_lanes((u8 *)&x, base, read_vec((const u8 *)third),
				    active, false, true, load, BPF_SIMD_WINDOW32_BYTES / 4))
			return -ERANGE;
		if (load)
			write_vec(dst, x);
		return 0;
	}

	x = read_vec(dst);
	switch (id) {
	case BPF_FUNC_simd_copy:
		x = read_vec(src);
		break;
	case BPF_FUNC_simd_splat32:
		x.w = (u32x8) {} + k;
		break;
	case BPF_FUNC_simd_xor:
		x.w ^= read_vec(src).w;
		break;
	case BPF_FUNC_simd_lsh32:
		x.w <<= k & 31;
		break;
	case BPF_FUNC_simd_rsh32:
		x.w >>= k & 31;
		break;
	case BPF_FUNC_simd_or:
		x.w |= read_vec(src).w;
		break;
	case BPF_FUNC_simd_mul32_imm:
		x.w *= k;
		break;
	case BPF_FUNC_simd_add32_imm:
		x.w += k;
		break;
	case BPF_FUNC_simd_xor32_imm:
		x.w ^= k;
		break;
	case BPF_FUNC_simd_and32_imm:
		x.w &= k;
		break;
	case BPF_FUNC_simd_insert32:
		if (third >= 8)
			return -EINVAL;
		x.word[third & 7] = k;
		break;
	case BPF_FUNC_simd_add32:
		x.w += read_vec(src).w;
		break;
	case BPF_FUNC_simd_cmpeq32:
		x.w = (u32x8)(read_vec(src).w == read_vec((const u8 *)third).w);
		break;
	default:
		return -EINVAL;
	}
	write_vec(dst, x);
	return 0;
}
#endif
