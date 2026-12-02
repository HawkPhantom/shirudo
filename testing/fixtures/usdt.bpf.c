// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Reads the args of usdt-target.c's probes: seen[0] counts the runs of
 * test:hit, seen[1] to seen[3] sum its register args and its memory arg
 * plus its constant, and seen[4] sums the constant of test:twice.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/usdt.bpf.h>

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 5);
	__type(key, __u32);
	__type(value, __u64);
} seen SEC(".maps");

char _license[] SEC("license") = "Dual BSD/GPL";

static void add(__u32 slot, __u64 value)
{
	__u64 *sum = bpf_map_lookup_elem(&seen, &slot);

	if (sum)
		__sync_fetch_and_add(sum, value);
}

SEC("usdt//tmp/shirudo-test-usdt-target:test:hit")
int BPF_USDT(on_hit, int a, long b, int c, int k)
{
	add(0, 1);
	add(1, a);
	add(2, b);
	add(3, c + k);
	return 0;
}

SEC("usdt//tmp/shirudo-test-usdt-target:test:twice")
int BPF_USDT(on_twice, int k)
{
	add(4, k);
	return 0;
}
