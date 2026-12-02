// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <asm/ptrace.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>

#include "unit.h"
#include "upatch_usdt.h"

static __u16 get16(const __u8 *p)
{
	return (__u16)(p[0] | p[1] << 8);
}

static __s64 get64(const __u8 *p)
{
	__u64 v = 0;
	int i;

	for (i = 7; i >= 0; i--)
		v = v << 8 | p[i];
	return (__s64)v;
}

static void need_x86_64(void)
{
	if (usdt_host_machine() != USDT_EM_X86_64)
		unit_skip("the expected offsets are those of x86-64");
}

#ifdef __x86_64__
/*
 * The offsets struct __bpf_usdt_spec of libbpf's usdt.bpf.h has under
 * clang -target bpf: 24-byte args, the type at 8, the index register and
 * its scale at 10, the register at 14, the sign at 16 and the shift at
 * 17, the arg count at 296.
 */
static void args_land_where_usdt_bpf_h_reads_them(void)
{
	struct usdt_spec spec = {
		.nr_args = 2,
		.args = {
			{ .type = USDT_ARG_REG, .size = 4, .is_signed = true,
			  .reg = USDT_X86_RDI },
			{ .type = USDT_ARG_SIB, .size = 1, .scale_shift = 3, .val_off = -96,
			  .reg = USDT_X86_RBP, .idx_reg = USDT_X86_RAX },
		},
	};
	__u8 out[USDT_BPF_SPEC_SIZE];

	ASSERT_EQ(usdt_spec_encode(&spec, out), 0);
	EXPECT_EQ(out[8], USDT_ARG_REG);
	EXPECT_EQ(get16(out + 14), offsetof(struct pt_regs, rdi));
	EXPECT_EQ(out[16], 1);
	EXPECT_EQ(out[17], 32);
	EXPECT_EQ(get64(out + 24), -96);
	EXPECT_EQ(out[24 + 8], USDT_ARG_SIB);
	EXPECT_EQ(get16(out + 24 + 10), offsetof(struct pt_regs, rax) | 3 << 12);
	EXPECT_EQ(get16(out + 24 + 14), offsetof(struct pt_regs, rbp));
	EXPECT_EQ(out[24 + 16], 0);
	EXPECT_EQ(out[24 + 17], 56);
	EXPECT_EQ(get16(out + 296), 2);
	EXPECT_EQ(get64(out + 288), 0);
}
#endif

static void a_constant_names_no_register(void)
{
	struct usdt_spec spec = {
		.nr_args = 1,
		.args = { { .type = USDT_ARG_CONST, .size = 8, .val_off = 71 } },
	};
	__u8 out[USDT_BPF_SPEC_SIZE];

	need_x86_64();
	ASSERT_EQ(usdt_spec_encode(&spec, out), 0);
	EXPECT_EQ(get64(out), 71);
	EXPECT_EQ(out[8], USDT_ARG_CONST);
	EXPECT_EQ(get16(out + 14), 0);
	EXPECT_EQ(out[17], 0);
}

#ifdef __x86_64__
static void each_register_has_its_own_offset(void)
{
	struct usdt_spec spec = { .nr_args = 1 };
	__u8 out[USDT_BPF_SPEC_SIZE];
	__u16 seen[USDT_X86_NR_REGS];
	__u8 reg, i;

	spec.args[0].type = USDT_ARG_REG;
	spec.args[0].size = 8;
	for (reg = 0; reg < USDT_X86_NR_REGS; reg++) {
		spec.args[0].reg = reg;
		ASSERT_EQ(usdt_spec_encode(&spec, out), 0);
		seen[reg] = get16(out + 14);
		EXPECT_TRUE(seen[reg] < sizeof(struct pt_regs));
		for (i = 0; i < reg; i++)
			EXPECT_NE(seen[i], seen[reg]);
	}
	EXPECT_EQ(seen[USDT_X86_RIP], offsetof(struct pt_regs, rip));
	EXPECT_EQ(seen[USDT_X86_R15], offsetof(struct pt_regs, r15));
}
#endif

static void a_register_of_no_machine_is_refused(void)
{
	struct usdt_spec spec = {
		.nr_args = 1,
		.args = { { .type = USDT_ARG_REG, .size = 8, .reg = USDT_X86_NR_REGS } },
	};
	__u8 out[USDT_BPF_SPEC_SIZE];

	need_x86_64();
	EXPECT_EQ(usdt_spec_encode(&spec, out), -EINVAL);
	spec.nr_args = USDT_ARGS_MAX + 1;
	EXPECT_EQ(usdt_spec_encode(&spec, out), -EINVAL);
}

static const struct unit_case cases[] = {
#ifdef __x86_64__
	UNIT_CASE(args_land_where_usdt_bpf_h_reads_them),
#endif
	UNIT_CASE(a_constant_names_no_register),
#ifdef __x86_64__
	UNIT_CASE(each_register_has_its_own_offset),
#endif
	UNIT_CASE(a_register_of_no_machine_is_refused),
	{}
};

UNIT_SUITE(upatch_usdt, cases);
