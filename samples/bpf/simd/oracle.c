// SPDX-License-Identifier: GPL-2.0-only
/* Run the unmodified v0.8 application on the host before booting Linux. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ubpf.h>

int main(void)
{
	struct ubpf_vm *vm = ubpf_create();
	uint32_t len, size, stride, n, off, count, final;
	uint64_t result;
	char *error = NULL;
	unsigned char *code, *ctx;

	if (!vm || scanf("%u %u %u %u %u %u %u", &len, &size, &stride,
			 &n, &off, &count, &final) != 7 || getchar() != '\n' ||
	    stride > size || off > size || count > size - off)
		return 1;
	code = malloc(len);
	ctx = malloc(size);
	if (!code || !ctx || !fread(code, len, 1, stdin) || !fread(ctx, size, 1, stdin))
		return 1;
	if (ubpf_load(vm, code, len, &error)) {
		fprintf(stderr, "%s\n", error);
		return 1;
	}
	while (n--) {
		if (!fread(ctx, stride, 1, stdin) || ubpf_exec(vm, ctx, size, &result) ||
		    !fwrite(&result, 4, 1, stdout) ||
		    (count && !fwrite(ctx + off, count, 1, stdout)))
			return 1;
	}
	if (final && !fwrite(ctx, size, 1, stdout))
		return 1;
	ubpf_destroy(vm);
	free(code);
	free(ctx);
	return 0;
}
