// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A sleepable usdt.s program on usdt-target.c's test:hit: seen[0] counts
 * its runs, seen[1] sums its second arg.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/usdt.bpf.h>

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} seen SEC(".maps");

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("usdt.s//tmp/shirudo-test-usdt-target:test:hit")
int BPF_USDT(on_hit, int a, long b)
{
	__u32 runs = 0, sum = 1;
	__u64 *value;

	value = bpf_map_lookup_elem(&seen, &runs);
	if (value)
		__sync_fetch_and_add(value, 1);
	value = bpf_map_lookup_elem(&seen, &sum);
	if (value)
		__sync_fetch_and_add(value, b);
	return 0;
}
