// SPDX-License-Identifier: Apache-2.0
#define main demo_main
#define ACL_BYTECODE_DIR "."
#include "main.c"
#undef main

int main(void)
{
	acl_serial_context_t scalar = {};
	acl_simd_context_t vector = {};

	prepare_policy(&scalar, &vector, (acl_options_t){.rule_count = ACL_MAX_RULES});
	return fwrite(&scalar, sizeof(scalar), 1, stdout) != 1 ||
	       fwrite(&vector, sizeof(vector), 1, stdout) != 1;
}
