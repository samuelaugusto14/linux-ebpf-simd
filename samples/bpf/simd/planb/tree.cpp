// SPDX-License-Identifier: GPL-2.0-only
#define main demo_main
#define PLANB_DIR "."
#include "main.cpp"
#undef main

int main(int argc, char **argv)
{
	auto fib = routes();
	fib.resize(500000);
	BPTree tree;
	tree.build(fib);
	assert(tree.DEPTH == DEPTH && tree.N == KEY_COUNT &&
	       tree.next_hop.size() == 2 * fib.size());
	auto image = std::make_unique<planb_image>();
	image->edges = tree.next_hop.size();
	std::copy_n(tree.keys, KEY_COUNT, image->keys);
	std::copy(tree.next_hop.begin(), tree.next_hop.end(), image->hops);
	std::ofstream data("tree", std::ios::binary);
	data.write((char *)image.get(), sizeof(*image));
	std::mt19937_64 rng(seed + 1);
	for (int i = 0; i < std::stoi(argv[1]); i++) {
		const auto &route = fib[rng() % fib.size()];
		uint64_t span = 1ULL << (64 - route.length);
		uint64_t x = route.prefix + (i % 2 ? span : rng() % span);
		int hop = tree.lookup_variant2(x);
		data.write((char *)&x, sizeof(x));
		data.write((char *)&hop, sizeof(hop));
	}
	return !data;
}
