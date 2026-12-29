/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef X86_NET_BPF_SIMD_INTERNAL_H
#define X86_NET_BPF_SIMD_INTERNAL_H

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

#endif
