// SPDX-License-Identifier: GPL-2.0-only
/* Export the demo's regression cases that fit our bounded input adapter. */
#include <stdio.h>
#include <stdlib.h>
#include "dpi_tests.h"

static FILE *frames, *results;
static unsigned int kept, skipped, hits;

static void record(const uint8_t *frame, uint32_t n, uint8_t port,
		   const struct decision *d)
{
	uint8_t data[2048] = {};

	if (n > sizeof(data)) {
		skipped++;
		return;
	}
	for (uint32_t i = 0; i < n; i++)
		data[i] = frame[i];
	struct dpi_context ctx = { .caplen = n, .in_port = port };

	if (!fwrite(&ctx, sizeof(ctx), 1, frames) || !fwrite(data, sizeof(data), 1, frames) ||
	    !fwrite(&d->action, 4, 1, results) || !fwrite(&d->result, 8, 1, results))
		exit(1);
	kept++;
	hits += d->result.sleep != 0;
}

int main(void)
{
	frames = fopen("frames", "wb");
	results = fopen("expected", "wb");
	if (!frames || !results)
		return 1;
	dpi_tests(record);
	printf("DPI kernel cases=%u positive=%u oversized=%u\n", kept, hits, skipped);
	return !hits || fclose(frames) || fclose(results);
}
