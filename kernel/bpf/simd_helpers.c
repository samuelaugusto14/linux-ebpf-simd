// SPDX-License-Identifier: GPL-2.0-only
/* Scalar ABI. Keep all compiler-generated AVX2 in arch/x86/net/bpf_simd_helpers.c. */
#include <linux/bpf_simd.h>
#include <asm/fpu/api.h>

static noinline u64 run_simd_helper(enum bpf_func_id id, u64 dst, u64 arg, u64 third, u64 mask)
{
	int ret;

	if (unlikely(in_nmi() || !irq_fpu_usable()))
		return -EBUSY;
	kernel_fpu_begin();
	ret = bpf_simd_helper_exec(id, (u8 *)dst, arg, third, (const u8 *)mask);
	kernel_fpu_end();
	return ret;
}

/* Each entry has its own helper ID, typed verifier prototype and CALL.
 * The AVX2 backend dispatches on the ID provided by the wrapper.
 */
#define SIMD_HELPER(name, ...)							\
static u64 name(u64 a, u64 b, u64 c, u64 d, u64 unused)			\
{										\
	return run_simd_helper(BPF_FUNC_##name, a, b, c, d);			\
}										\
static const struct bpf_func_proto name##_proto = {				\
	.func = name,								\
	.gpl_only = true,							\
	.ret_type = RET_INTEGER,						\
	__VA_ARGS__								\
}

#define PTR_ARG(n, bytes, flag) \
	.arg##n##_type = ARG_PTR_TO_FIXED_SIZE_MEM | (flag), .arg##n##_size = (bytes)
#define DST PTR_ARG(1, 32, MEM_WRITE)
#define SRC(n) PTR_ARG(n, 32, MEM_RDONLY)
#define NUM(n) .arg##n##_type = ARG_ANYTHING

SIMD_HELPER(simd_copy, DST, SRC(2));
SIMD_HELPER(simd_splat32, DST, NUM(2));
SIMD_HELPER(simd_xor, DST, SRC(2));
SIMD_HELPER(simd_lsh32, DST, NUM(2));
SIMD_HELPER(simd_rsh32, DST, NUM(2));
SIMD_HELPER(simd_or, DST, SRC(2));
SIMD_HELPER(simd_mul32_imm, DST, NUM(2));
SIMD_HELPER(simd_add32_imm, DST, NUM(2));
SIMD_HELPER(simd_xor32_imm, DST, NUM(2));
SIMD_HELPER(simd_and32_imm, DST, NUM(2));
SIMD_HELPER(simd_insert32, DST, NUM(2), NUM(3));
SIMD_HELPER(simd_add32, DST, SRC(2));
SIMD_HELPER(simd_cmpeq32, DST, SRC(2), SRC(3));
SIMD_HELPER(simd_gather32, DST, PTR_ARG(2, BPF_SIMD_WINDOW32_BYTES, MEM_RDONLY),
	    SRC(3), SRC(4));
SIMD_HELPER(simd_scatter32, PTR_ARG(1, BPF_SIMD_WINDOW32_BYTES, MEM_WRITE),
	    SRC(2), SRC(3), SRC(4));
SIMD_HELPER(simd_cms_update, PTR_ARG(1, BPF_SIMD_CMS_BYTES, MEM_WRITE));

const struct bpf_func_proto *bpf_simd_helper_proto(enum bpf_func_id id)
{
	if (!boot_cpu_has(X86_FEATURE_AVX2) || !boot_cpu_has(X86_FEATURE_OSXSAVE) ||
	    !cpu_has_xfeatures(XFEATURE_MASK_SSE | XFEATURE_MASK_YMM, NULL))
		return NULL;

	switch (id) {
	case BPF_FUNC_simd_copy:
		return &simd_copy_proto;
	case BPF_FUNC_simd_splat32:
		return &simd_splat32_proto;
	case BPF_FUNC_simd_xor:
		return &simd_xor_proto;
	case BPF_FUNC_simd_lsh32:
		return &simd_lsh32_proto;
	case BPF_FUNC_simd_rsh32:
		return &simd_rsh32_proto;
	case BPF_FUNC_simd_or:
		return &simd_or_proto;
	case BPF_FUNC_simd_mul32_imm:
		return &simd_mul32_imm_proto;
	case BPF_FUNC_simd_add32_imm:
		return &simd_add32_imm_proto;
	case BPF_FUNC_simd_xor32_imm:
		return &simd_xor32_imm_proto;
	case BPF_FUNC_simd_and32_imm:
		return &simd_and32_imm_proto;
	case BPF_FUNC_simd_insert32:
		return &simd_insert32_proto;
	case BPF_FUNC_simd_add32:
		return &simd_add32_proto;
	case BPF_FUNC_simd_cmpeq32:
		return &simd_cmpeq32_proto;
	case BPF_FUNC_simd_gather32:
		return &simd_gather32_proto;
	case BPF_FUNC_simd_scatter32:
		return &simd_scatter32_proto;
	case BPF_FUNC_simd_cms_update:
		return &simd_cms_update_proto;
	default:
		return NULL;
	}
}
