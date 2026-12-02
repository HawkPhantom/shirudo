// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The values a usdt upatch's spec map takes on this host: its signed
 * specs, with each register at its offset in this host's struct pt_regs.
 */

#include <asm/ptrace.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>

#include "upatch_usdt.h"

#define BPF_ARG_SIZE		24u
#define BPF_ARG_TYPE		8u
#define BPF_ARG_IDX_REG		10u	/* 12 bits of offset, then 4 of scale */
#define BPF_ARG_REG		14u
#define BPF_ARG_SIGNED		16u
#define BPF_ARG_BITSHIFT	17u
#define BPF_SPEC_COOKIE		288u
#define BPF_SPEC_ARG_CNT	296u
#define BPF_IDX_REG_OFF_MAX	0xfffu

BUILD_BUG_ON(USDT_ARGS_MAX * BPF_ARG_SIZE != BPF_SPEC_COOKIE);

#if defined(__x86_64__)

__u16 usdt_host_machine(void)
{
	return USDT_EM_X86_64;
}

static int reg_off(__u8 reg)
{
	static const __u16 offs[USDT_X86_NR_REGS] = {
		[USDT_X86_RIP] = offsetof(struct pt_regs, rip),
		[USDT_X86_RAX] = offsetof(struct pt_regs, rax),
		[USDT_X86_RBX] = offsetof(struct pt_regs, rbx),
		[USDT_X86_RCX] = offsetof(struct pt_regs, rcx),
		[USDT_X86_RDX] = offsetof(struct pt_regs, rdx),
		[USDT_X86_RSI] = offsetof(struct pt_regs, rsi),
		[USDT_X86_RDI] = offsetof(struct pt_regs, rdi),
		[USDT_X86_RBP] = offsetof(struct pt_regs, rbp),
		[USDT_X86_RSP] = offsetof(struct pt_regs, rsp),
		[USDT_X86_R8] = offsetof(struct pt_regs, r8),
		[USDT_X86_R9] = offsetof(struct pt_regs, r9),
		[USDT_X86_R10] = offsetof(struct pt_regs, r10),
		[USDT_X86_R11] = offsetof(struct pt_regs, r11),
		[USDT_X86_R12] = offsetof(struct pt_regs, r12),
		[USDT_X86_R13] = offsetof(struct pt_regs, r13),
		[USDT_X86_R14] = offsetof(struct pt_regs, r14),
		[USDT_X86_R15] = offsetof(struct pt_regs, r15),
	};

	return reg < ARRAY_SIZE(offs) ? offs[reg] : -EINVAL;
}

#elif defined(__aarch64__)

__u16 usdt_host_machine(void)
{
	return USDT_EM_AARCH64;
}

static int reg_off(__u8 reg)
{
	if (reg == USDT_ARM64_SP)
		return offsetof(struct user_pt_regs, sp);
	if (reg < USDT_ARM64_SP)
		return (int)(offsetof(struct user_pt_regs, regs) + reg * sizeof(__u64));
	return -EINVAL;
}

#elif defined(__riscv) && __riscv_xlen == 64

__u16 usdt_host_machine(void)
{
	return USDT_EM_RISCV;
}

/* struct user_regs_struct holds pc, then x1 to x31 in their order. */
static int reg_off(__u8 reg)
{
	if (!reg || reg >= USDT_RISCV_NR_REGS)
		return -EINVAL;
	return (int)(offsetof(struct user_regs_struct, ra) + (reg - 1u) * sizeof(__u64));
}

#else

__u16 usdt_host_machine(void)
{
	return 0;
}

static int reg_off(__u8 reg)
{
	return -EOPNOTSUPP;
}

#endif

static int arg_encode(const struct usdt_arg *arg, __u8 *out)
{
	__le64 val_off = cpu_to_le64((__u64)arg->val_off);
	__le16 idx = 0, reg = 0;
	int off;

	if (arg->type != USDT_ARG_CONST) {
		off = reg_off(arg->reg);
		if (off < 0)
			return off;
		reg = cpu_to_le16((__u16)off);
	}
	if (arg->type == USDT_ARG_SIB) {
		off = reg_off(arg->idx_reg);
		if (off < 0)
			return off;
		if ((__u32)off > BPF_IDX_REG_OFF_MAX || arg->scale_shift > 3)
			return -EINVAL;
		idx = cpu_to_le16((__u16)(off | arg->scale_shift << 12));
	}
	memcpy(out, &val_off, sizeof(val_off));
	out[BPF_ARG_TYPE] = arg->type;
	memcpy(out + BPF_ARG_IDX_REG, &idx, sizeof(idx));
	memcpy(out + BPF_ARG_REG, &reg, sizeof(reg));
	out[BPF_ARG_SIGNED] = arg->is_signed;
	out[BPF_ARG_BITSHIFT] = (__u8)(64 - arg->size * 8);
	return 0;
}

int usdt_spec_encode(const struct usdt_spec *spec, __u8 out[USDT_BPF_SPEC_SIZE])
{
	__le16 cnt = cpu_to_le16((__u16)spec->nr_args);
	__u32 i;
	int ret;

	if (!usdt_host_machine())
		return -EOPNOTSUPP;
	if (spec->nr_args > USDT_ARGS_MAX)
		return -EINVAL;
	memset(out, 0, USDT_BPF_SPEC_SIZE);
	for (i = 0; i < spec->nr_args; i++) {
		ret = arg_encode(&spec->args[i], out + i * BPF_ARG_SIZE);
		if (ret)
			return ret;
	}
	memcpy(out + BPF_SPEC_ARG_CNT, &cnt, sizeof(cnt));
	return 0;
}
