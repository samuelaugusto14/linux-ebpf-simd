// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <inttypes.h>
#include <linux/bpf.h>
#include <linux/bpf_simd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PTR(x) ((unsigned long)(x))
#define CHECK(x) do { if (!(x)) { printf("FAIL %d %s (errno=%d)\n", __LINE__, #x, errno); return -1; } } while (0)
#ifndef ROUNDS
#define ROUNDS 6
#endif

struct header {
	uint32_t size, stride, n, offset, count, final, scalar, simd, separate;
};
static char logbuf[1048576];
static const char *modes[] = { "scalar", "fpu", "simd" };

static int bpf(int cmd, union bpf_attr *attr)
{
	return syscall(SYS_bpf, cmd, attr, sizeof(*attr));
}

/* Last byte at offset 63 is valid. Shifting the same read by one is not. */
static int check_vld(void)
{
	union bpf_attr m = {
		.map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4,
		.value_size = 64, .max_entries = 1,
	};
	int map = bpf(BPF_MAP_CREATE, &m);
	struct bpf_insn code[] = {
		{BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_VALUE, 0, map}, {},
		{BPF_LDX | BPF_MEM | BPF_B, 2, 1, 0, 0},
		{BPF_ALU | BPF_AND | BPF_K, 2, 0, 0, 31},
		{BPF_ALU64 | BPF_ADD | BPF_X, 1, 2, 0, 0},
		{BPF_VLD, 0, 1, 1, 0}, /* VLD v0, [r1+1] */
		{BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 2},
		{BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
	};
	union bpf_attr a = {
		.prog_type = BPF_PROG_TYPE_XDP, .insns = PTR(code),
		.insn_cnt = sizeof(code)/sizeof(code[0]), .license = PTR("GPL"),
	};

	CHECK(map >= 0);
	int fd = bpf(BPF_PROG_LOAD, &a);

	CHECK(fd >= 0);
	close(fd);
	code[5].off++;
	CHECK(bpf(BPF_PROG_LOAD, &a) < 0 && errno == EACCES);
	close(map);
	puts("VLD bounds PASS");
	return 0;
}

static int load(int map, FILE *in, uint32_t len, int mode)
{
	struct bpf_insn code[4096] = {
		{BPF_LD | BPF_DW | BPF_IMM, BPF_REG_1, BPF_PSEUDO_MAP_VALUE, 0, map}, {},
	};
	union bpf_attr a = {
		.prog_type = BPF_PROG_TYPE_XDP, .insns = PTR(code), .insn_cnt = 2 + len/8,
		.license = PTR("GPL"),
	};
	struct bpf_prog_info info = {};
	union bpf_attr query = { .info.info_len = sizeof(info), .info.info = PTR(&info) };
	int fd;

	CHECK(len && !(len % 8) && len <= sizeof(code)-16 && fread(code+2, len, 1, in));
	snprintf(a.prog_name, sizeof(a.prog_name), "bench_%s", modes[mode]);
	fd = bpf(BPF_PROG_LOAD, &a);
	if (fd < 0) {
		a.log_level = 1;
		a.log_buf = PTR(logbuf);
		a.log_size = sizeof(logbuf);
		fd = bpf(BPF_PROG_LOAD, &a);
		size_t n = strlen(logbuf);
		puts(logbuf + (n > 1200 ? n-1200 : 0));
	}
	CHECK(fd >= 0);
	query.info.bpf_fd = fd;
	CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &query));
	CHECK(!info.jited_prog_len && info.type == BPF_PROG_TYPE_XDP);
	printf("LOAD %s slots=%u jited_bytes=%u\n", modes[mode], a.insn_cnt, info.jited_prog_len);
	return fd;
}

static int run(const char *name, FILE *in)
{
	static const int order[][3] = {
		{0,1,2}, {2,0,1}, {1,2,0}, {2,1,0}, {0,2,1}, {1,0,2}
	};
	struct header h;
	int fd[3], map;
	unsigned char *ctx, *initial, *other, *data, *expected;

	CHECK(fread(&h, sizeof(h), 1, in));
	CHECK(h.size && h.stride <= h.size && h.offset <= h.size &&
	      h.count <= h.size-h.offset && h.n && h.n <= 32022);
	union bpf_attr attr = {
		.map_type = BPF_MAP_TYPE_ARRAY, .map_flags = BPF_F_MMAPABLE,
		.key_size = 4, .value_size = h.size, .max_entries = 1,
	};
	map = bpf(BPF_MAP_CREATE, &attr);
	CHECK(map >= 0);
	ctx = mmap(NULL, h.size, PROT_READ|PROT_WRITE, MAP_SHARED, map, 0);
	CHECK(ctx != MAP_FAILED);
	fd[0] = fd[1] = load(map, in, h.scalar, 0);
	fd[2] = load(map, in, h.simd, 2);
	CHECK(fd[0] >= 0 && fd[2] >= 0);
	size_t bytes = (size_t)h.n * h.stride, out = (size_t)h.n * (4+h.count);
	size_t total = h.size + bytes + out + h.size * (h.separate + h.final);
	initial = malloc(total);
	CHECK(initial && fread(initial, total, 1, in) && fgetc(in) == EOF);
	other = initial + h.separate*h.size;
	data = other + h.size;
	expected = data + bytes;
	memcpy(ctx, initial, h.size);
	for (int r = 0; r <= ROUNDS; r++) {
		for (int k = 0; k < 3; k++) {
			int m = order[r ? (r-1)%6 : 0][k];
			unsigned char packet[64] = { m == 1 };
			uint64_t ns = 0;
			uint32_t n = r || h.n < 256 ? h.n : 256;

			/* PlanB overwrites the key and scratch index before use. */
			if (h.separate || h.final)
				memcpy(ctx, m == 2 ? initial : other, h.size);
			for (uint32_t i = 0; i < n; i++) {
				union bpf_attr a = {
					.test.prog_fd = fd[m], .test.data_in = PTR(packet),
					.test.data_size_in = sizeof(packet), .test.repeat = 1,
				};
				unsigned char *want = expected + i*(4+h.count);
				uint32_t ret;

				memcpy(ctx, data + i*h.stride, h.stride);
				CHECK(!bpf(BPF_PROG_TEST_RUN, &a));
				memcpy(&ret, want, 4);
				if (ret != a.test.retval || memcmp(ctx+h.offset, want+4, h.count)) {
					printf("FAIL %s %s i=%u want=%u got=%u\n",
					       name, modes[m], i, ret, a.test.retval);
					return -1;
				}
				CHECK(a.test.duration);
				ns += a.test.duration;
			}
			if (h.final && n == h.n)
				CHECK(!memcmp(ctx, expected+out, h.size));
			printf("RUN %s %d %s %u %" PRIu64 "\n", name, r, modes[m], n, ns);
		}
	}
	free(initial);
	close(fd[0]);
	close(fd[2]);
	munmap(ctx, h.size);
	close(map);
	return 0;
}

int main(void)
{
	const char *names[] = {"acl","cms","lb","rss","dpi","planb"};
	int passed = 0;

	setbuf(stdout, NULL);
	if (check_vld())
		goto out;
	for (unsigned i = 0; i < sizeof(names)/sizeof(*names); i++) {
		char path[64];

		snprintf(path, sizeof(path), "/%s.bench", names[i]);
		FILE *in = fopen(path, "rb");

		if (!in)
			continue;
		printf("APP %s\n", names[i]);
		if (!run(names[i], in))
			passed++;
		fclose(in);
	}
	out:
	printf("DONE %d\n", passed);
	if (getpid() == 1)
		reboot(RB_AUTOBOOT);
	return 0;
}
