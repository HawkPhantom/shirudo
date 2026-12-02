/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The values a usdt upatch's spec map takes on this host.
 */

#ifndef SHIRUDO_UPATCH_USDT_H
#define SHIRUDO_UPATCH_USDT_H

#include <shirudo/types.h>

#include "usdt.h"

/*
 * The value of libbpf's __bpf_usdt_specs map, struct __bpf_usdt_spec of
 * usdt.bpf.h: 12 args of 24 bytes, the cookie at 288 and the arg count at
 * 296. The BPF program reads it in the layout its compiler gave it, which
 * is the same little-endian layout on every architecture shirudo runs on.
 */
#define USDT_BPF_SPEC_SIZE	304u

/* The map's name as the kernel keeps it, cut to BPF_OBJ_NAME_LEN - 1. */
#define USDT_SPECS_MAP_NAME	"__bpf_usdt_spec"

/**
 * usdt_host_machine() - e_machine of the binaries this host runs
 *
 * Return: USDT_EM_X86_64, USDT_EM_AARCH64 or USDT_EM_RISCV, or 0 on a
 * host usdt does not support.
 */
__u16 usdt_host_machine(void);

/**
 * usdt_spec_encode() - write a spec as a value of libbpf's usdt spec map
 * @spec: the spec, with registers numbered as usdt.h numbers them
 * @out: the value, in the layout of struct __bpf_usdt_spec
 *
 * Each register becomes its offset in this host's struct pt_regs. The
 * value's cookie stays 0.
 *
 * Return: 0, -EOPNOTSUPP on a host whose machine usdt_host_machine() does
 * not know, or -EINVAL for more than USDT_ARGS_MAX arguments, a register
 * with no offset, or an index register or scale the value cannot hold.
 */
int usdt_spec_encode(const struct usdt_spec *spec, __u8 out[USDT_BPF_SPEC_SIZE]);

#endif /* SHIRUDO_UPATCH_USDT_H */
