// SPDX-License-Identifier: GPL-2.0-only
/* Optional helper experiments. Call only inside a kernel FPU section. */
#include "bpf_simd_internal.h"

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
