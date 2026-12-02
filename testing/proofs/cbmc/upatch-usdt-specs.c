// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * parse_usdt_specs() of util/upatch.c on a usdt block of LEN bytes, for
 * one usdt program whose UPUT record held one offset: it reads nothing
 * outside the block, leaves what the program entry and its record set,
 * and accepts a block only with a machine it knows, args that name
 * registers of that machine, and a site whose spec is in the table.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/upatch.c"

/* The fields the entry and its UPUT record set, which the block leaves alone. */
static void entry_kept(const struct prog_spec *s, const struct prog_spec *e)
{
	__CPROVER_assert(s->role == e->role && s->kind == e->kind &&
			 s->offset == e->offset && s->target_fd == e->target_fd &&
			 s->uprobe_offsets == e->uprobe_offsets &&
			 s->nr_uprobe_offsets == e->nr_uprobe_offsets &&
			 !memcmp(s->target, e->target, sizeof(s->target)),
			 "the fields of the entry and its record unchanged");
}

static void arg_valid(__u16 machine, const struct usdt_arg *arg)
{
	__CPROVER_assert(arg->size == 1 || arg->size == 2 || arg->size == 4 || arg->size == 8,
			 "a size of 1, 2, 4 or 8 bytes");
	switch (arg->type) {
	case USDT_ARG_CONST:
		__CPROVER_assert(!arg->reg && !arg->idx_reg, "no register for a constant");
		break;
	case USDT_ARG_REG:
	case USDT_ARG_REG_DEREF:
		__CPROVER_assert(usdt_reg_valid(machine, arg->reg) && !arg->idx_reg,
				 "one register of the machine");
		break;
	case USDT_ARG_SIB:
		__CPROVER_assert(machine == USDT_EM_X86_64 && usdt_reg_valid(machine, arg->reg) &&
				 usdt_reg_valid(machine, arg->idx_reg) && arg->scale_shift <= 3,
				 "base and index of x86-64 and a scale up to 8");
		break;
	default:
		__CPROVER_assert(false, "a known arg type");
	}
}

static void usdt_valid(const struct prog_spec *s)
{
	__u32 i, j;

	__CPROVER_assert(usdt_machine_supported(s->usdt_machine), "a known machine");
	__CPROVER_assert(s->usdt_specs && s->nr_usdt_specs &&
			 s->nr_usdt_specs <= UPATCH_USDT_SPECS_MAX, "specs within the limit");
	for (i = 0; i < s->nr_usdt_specs; i++) {
		__CPROVER_assert(s->usdt_specs[i].nr_args <= UPATCH_USDT_ARGS_MAX,
				 "args within the limit");
		for (j = 0; j < s->usdt_specs[i].nr_args; j++)
			arg_valid(s->usdt_machine, &s->usdt_specs[i].args[j]);
	}
	__CPROVER_assert(s->usdt_spec_ids && s->usdt_ref_ctr_offsets, "a spec for the site");
	__CPROVER_assert(s->usdt_spec_ids[0] < s->nr_usdt_specs, "a spec of the table");
}

void harness(void)
{
	struct prog_spec entry, *specs;
	const __u8 *block, *pos;
	__u64 *offsets;
	int ret;

	/*
	 * One usdt program as parse_uprobe_targets() leaves it, with one
	 * offset, and its usdt fields as xcalloc() left them.
	 */
	offsets = xcalloc(1, sizeof(*offsets));
	if (!offsets)
		return;
	entry.kind = UPATCH_ATTACH_USDT;
	entry.uprobe_path = NULL;
	entry.uprobe_offsets = offsets;
	entry.nr_uprobe_offsets = 1;
	entry.kprobe_sym_buf = NULL;
	entry.kprobe_sym_buf_len = 0;
	entry.kprobe_syms = NULL;
	entry.nr_kprobe_syms = 0;
	entry.usdt_specs = NULL;
	entry.nr_usdt_specs = 0;
	entry.usdt_spec_ids = NULL;
	entry.usdt_ref_ctr_offsets = NULL;
	entry.target_fd = -1;
	specs = xcalloc(1, sizeof(*specs));
	if (!specs) {
		xfree(offsets, sizeof(*offsets));
		return;
	}
	*specs = entry;

	block = any_bytes(LEN);
	pos = block;
	ret = parse_usdt_specs(&pos, block + LEN, specs, 1, 1);
	if (ret) {
		__CPROVER_assert(ret < 0, "an error");
	} else {
		__CPROVER_assert(pos >= block && pos <= block + LEN, "an end within the block");
		entry_kept(specs, &entry);
		usdt_valid(specs);
	}
	prog_specs_free(specs, 1);
}
