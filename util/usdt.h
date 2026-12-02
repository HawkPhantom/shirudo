/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * USDT probe sites of an ELF binary and their argument specs.
 */

#ifndef SHIRUDO_USDT_H
#define SHIRUDO_USDT_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/types.h>
#include <shirudo/upatch.h>

#define USDT_ARGS_MAX	UPATCH_USDT_ARGS_MAX

/*
 * The e_machine values of the binaries usdt_parse_args() reads, EM_X86_64,
 * EM_AARCH64 and EM_RISCV, which <elf.h> would bring in above the headers
 * that poison its integer types.
 */
#define USDT_EM_X86_64	62u
#define USDT_EM_AARCH64	183u
#define USDT_EM_RISCV	243u

/* enum __bpf_usdt_arg_type of libbpf's usdt.bpf.h. */
enum usdt_arg_type {
	USDT_ARG_CONST = 0,
	USDT_ARG_REG = 1,
	USDT_ARG_REG_DEREF = 2,
	USDT_ARG_SIB = 3,
};

/*
 * Registers are numbered per architecture, never by their offset in
 * struct pt_regs, which only the target knows: x86-64 as below, arm64
 * x0 to x30 then sp, riscv64 by the register's number, x1 to x31.
 */
enum usdt_x86_reg {
	USDT_X86_RIP,
	USDT_X86_RAX,
	USDT_X86_RBX,
	USDT_X86_RCX,
	USDT_X86_RDX,
	USDT_X86_RSI,
	USDT_X86_RDI,
	USDT_X86_RBP,
	USDT_X86_RSP,
	USDT_X86_R8,
	USDT_X86_R9,
	USDT_X86_R10,
	USDT_X86_R11,
	USDT_X86_R12,
	USDT_X86_R13,
	USDT_X86_R14,
	USDT_X86_R15,
	USDT_X86_NR_REGS,
};

#define USDT_ARM64_SP		31u
#define USDT_ARM64_NR_REGS	32u
#define USDT_RISCV_NR_REGS	32u

struct usdt_arg {
	__u8	type;		/* enum usdt_arg_type */
	__u8	size;		/* 1, 2, 4 or 8 bytes */
	bool	is_signed;
	__u8	scale_shift;	/* SIB index scale, 0 to 3 */
	__u8	reg;
	__u8	idx_reg;
	__s64	val_off;	/* the constant, or the offset added to reg */
};

struct usdt_spec {
	__u32		nr_args;
	struct usdt_arg	args[USDT_ARGS_MAX];
};

struct usdt_site {
	__u64		offset;		/* file offset of the probe */
	__u64		ref_ctr_offset;	/* file offset of the semaphore, 0 without */
	struct usdt_spec spec;
};

struct usdt_target {
	__u8		build_id[UPATCH_BUILD_ID_MAX];
	__u32		build_id_len;
	__u16		machine;	/* e_machine of the binary */
	struct usdt_site *sites;	/* by ascending offset */
	__u32		nr_sites;
	__u32		sites_cap;
};

static inline bool usdt_machine_supported(__u16 machine)
{
	return machine == USDT_EM_X86_64 || machine == USDT_EM_AARCH64 || machine == USDT_EM_RISCV;
}

/* Whether reg names a register usdt_parse_args() can give for machine. */
static inline bool usdt_reg_valid(__u16 machine, __u8 reg)
{
	switch (machine) {
	case USDT_EM_X86_64:
		return reg < USDT_X86_NR_REGS;
	case USDT_EM_AARCH64:
		return reg < USDT_ARM64_NR_REGS;
	case USDT_EM_RISCV:
		return reg && reg < USDT_RISCV_NR_REGS;
	default:
		return false;
	}
}

/**
 * usdt_parse_args() - parse the argument string of a USDT note
 * @machine: e_machine of the binary the note is from
 * @args: the string, not NUL-terminated
 * @len: its length in bytes
 * @out: the arguments, written only on success
 *
 * The string holds blank-separated "<size>@<operand>" entries in the
 * assembler syntax of @machine.
 *
 * Return: 0, -EOPNOTSUPP for a machine or an operand form it cannot read,
 * -E2BIG for more than USDT_ARGS_MAX arguments, or -EINVAL for anything
 * else that is no such string.
 */
int usdt_parse_args(__u16 machine, const char *args, size_t len, struct usdt_spec *out);

/**
 * usdt_target_resolve() - find the sites of one USDT probe in an ELF file
 * @path: the binary, an absolute path
 * @provider: the probe's provider
 * @name: the probe's name
 * @out: build ID, machine and the sites by ascending file offset, freed
 *       with usdt_target_free()
 *
 * Each site has the file offset of the probe, the file offset of its
 * semaphore or 0, and its arguments. Only a little-endian 64-bit binary
 * of a machine usdt_machine_supported() knows is read.
 *
 * Return: 0, -ENOENT when the file has no such probe or no build ID,
 * -ERANGE for a site or semaphore outside the file's loadable segments,
 * -EEXIST for two notes at one site, -E2BIG for more than
 * UPATCH_UPROBE_OFFSETS_MAX sites, the errors of usdt_parse_args(), or
 * -errno.
 */
int usdt_target_resolve(const char *path, const char *provider, const char *name,
			struct usdt_target *out);

void usdt_target_free(struct usdt_target *target);

#endif /* SHIRUDO_USDT_H */
