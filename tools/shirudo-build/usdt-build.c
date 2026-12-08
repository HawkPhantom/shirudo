// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The usdt programs of a upatch on the builder: the sites of each probe,
 * the table of their argument specs and the UPUS block that carries both.
 */

#include <errno.h>
#include <stddef.h>
#include <string.h>

#include <linux/bpf.h>
#include <bpf/libbpf.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/upatch.h>

#include "log.h"
#include "malloc.h"
#include "package.h"
#include "upatch_usdt.h"
#include "usdt-build.h"

void free_build_usdt(struct build_usdt *bu, __u32 nr_progs)
{
	__u32 i;

	for (i = 0; i < bu->nr_targets; i++) {
		size_t nr_sites = bu->targets[i].nr_sites;

		xfree(bu->targets[i].spec_ids, nr_sites * sizeof(*bu->targets[i].spec_ids));
		xfree(bu->targets[i].ref_ctr_offsets,
		      nr_sites * sizeof(*bu->targets[i].ref_ctr_offsets));
	}
	xfree(bu->targets, (size_t)nr_progs * sizeof(*bu->targets));
	xfree(bu->specs, (size_t)bu->specs_cap * sizeof(*bu->specs));
	memset(bu, 0, sizeof(*bu));
}

static bool usdt_arg_equal(const struct usdt_arg *a, const struct usdt_arg *b)
{
	return a->type == b->type && a->size == b->size && a->is_signed == b->is_signed &&
	       a->scale_shift == b->scale_shift && a->reg == b->reg && a->idx_reg == b->idx_reg &&
	       a->val_off == b->val_off;
}

static bool usdt_spec_equal(const struct usdt_spec *a, const struct usdt_spec *b)
{
	__u32 i;

	if (a->nr_args != b->nr_args)
		return false;
	for (i = 0; i < a->nr_args; i++)
		if (!usdt_arg_equal(&a->args[i], &b->args[i]))
			return false;
	return true;
}

/* The id of spec in the upatch's table, which takes it if it is new. */
static int usdt_spec_id(struct build_usdt *bu, const struct usdt_spec *spec, __u32 *id)
{
	struct usdt_spec *grown;
	__u32 i, cap;

	for (i = 0; i < bu->nr_specs; i++) {
		if (usdt_spec_equal(&bu->specs[i], spec)) {
			*id = i;
			return 0;
		}
	}
	if (bu->nr_specs == UPATCH_USDT_SPECS_MAX)
		return -E2BIG;
	if (bu->nr_specs == bu->specs_cap) {
		cap = bu->specs_cap ? min(bu->specs_cap * 2, UPATCH_USDT_SPECS_MAX) : 8;
		grown = xreallocarray(bu->specs, bu->specs_cap, cap, sizeof(*bu->specs));
		if (!grown)
			return -ENOMEM;
		bu->specs = grown;
		bu->specs_cap = cap;
	}
	bu->specs[bu->nr_specs] = *spec;
	*id = bu->nr_specs++;
	return 0;
}

/* The sites found into elf's offsets and a new usdt target of prog_idx. */
static int usdt_sites_add(struct build_usdt *bu, const struct usdt_target *found, __u32 prog_idx,
			  struct elf_target *elf)
{
	struct build_usdt_target *t = &bu->targets[bu->nr_targets];
	__u32 i, n = found->nr_sites;
	int err;

	if (bu->machine && bu->machine != found->machine)
		return -EXDEV;
	bu->machine = found->machine;
	memcpy(elf->build_id, found->build_id, found->build_id_len);
	elf->build_id_len = found->build_id_len;
	elf->offsets = xcalloc(n, sizeof(*elf->offsets));
	if (!elf->offsets)
		return -ENOMEM;
	elf->offsets_cap = n;
	elf->nr_offsets = n;
	t->prog_idx = prog_idx;
	t->spec_ids = xcalloc(n, sizeof(*t->spec_ids));
	t->ref_ctr_offsets = xcalloc(n, sizeof(*t->ref_ctr_offsets));
	t->nr_sites = n;
	bu->nr_targets++;
	if (!t->spec_ids || !t->ref_ctr_offsets)
		return -ENOMEM;
	for (i = 0; i < n; i++) {
		elf->offsets[i] = found->sites[i].offset;
		t->ref_ctr_offsets[i] = found->sites[i].ref_ctr_offset;
		err = usdt_spec_id(bu, &found->sites[i].spec, &t->spec_ids[i]);
		if (err)
			return err;
	}
	return 0;
}

static void usdt_resolve_failed(const char *sec, const char *path, const char *probe, int err)
{
	switch (err) {
	case -ENOENT:
		pr_err("%s: usdt probe '%s' not found in %s (or the ELF has no GNU build ID)",
		       build_cmd, probe, path);
		break;
	case -EOPNOTSUPP:
		pr_err("%s: usdt probe '%s' in %s: the binary's machine or an argument form is unsupported",
		       build_cmd, probe, path);
		break;
	case -E2BIG:
		pr_err("%s: usdt probe '%s' in %s: too many sites, arguments or distinct argument specs",
		       build_cmd, probe, path);
		break;
	case -ERANGE:
		pr_err("%s: usdt probe '%s' in %s: a site or semaphore lies outside the loadable segments",
		       build_cmd, probe, path);
		break;
	case -EXDEV:
		pr_err("%s: usdt section '%s': %s is built for another machine than the binaries of the other usdt programs",
		       build_cmd, sec, path);
		break;
	default:
		pr_err("%s: cannot resolve usdt probe %s:%s: %s",
		       build_cmd, path, probe, strerror(-err));
		break;
	}
}

int resolve_usdt(const char *sec, const char *path, const char *probe,
		 struct uprobe_source *uprobe_src, __u32 prog_idx, struct elf_target *elf,
		 struct build_usdt *bu)
{
	char provider[UPATCH_ATTACH_TARGET_MAX];
	struct usdt_target found = {};
	struct uprobe_read rd;
	const char *name;
	size_t provider_len;
	int err;

	name = strchr(probe, ':');
	provider_len = name ? (size_t)(name - probe) : 0;
	if (!provider_len || provider_len >= sizeof(provider) || !name[1] ||
	    strchr(name + 1, ':')) {
		pr_err("%s: invalid usdt section '%s'; expected usdt[.s]//absolute/path:provider:name",
		       build_cmd, sec);
		return -EINVAL;
	}
	memcpy(provider, probe, provider_len);
	provider[provider_len] = '\0';
	err = uprobe_source_open(uprobe_src, path, &rd);
	if (err) {
		pr_err("%s: cannot open %s for usdt target %s: %s",
		       build_cmd, rd.shown[0] ? rd.shown : path, path, strerror(-err));
		return err;
	}
	err = usdt_target_resolve(rd.path, provider, name + 1, &found);
	if (!err)
		err = usdt_sites_add(bu, &found, prog_idx, elf);
	if (err)
		usdt_resolve_failed(sec, rd.shown, probe, err);
	uprobe_read_close(&rd);
	usdt_target_free(&found);
	return err;
}

size_t usdt_specs_block_len(const struct build_usdt *bu)
{
	size_t len = sizeof(struct upatch_usdt_specs);
	__u32 i;

	for (i = 0; i < bu->nr_specs; i++)
		len = size_add(len, size_add(sizeof(struct upatch_usdt_spec),
					     size_mul(bu->specs[i].nr_args,
						      sizeof(struct upatch_usdt_arg))));
	for (i = 0; i < bu->nr_targets; i++)
		len = size_add(len, size_add(sizeof(struct upatch_usdt_target),
					     size_mul(bu->targets[i].nr_sites,
						      sizeof(struct upatch_usdt_site))));
	return len;
}

static __u8 *write_usdt_spec(__u8 *cursor, const struct usdt_spec *spec)
{
	struct upatch_usdt_spec record = { .nr_args = cpu_to_le32(spec->nr_args) };
	__u32 i;

	memcpy(cursor, &record, sizeof(record));
	cursor += sizeof(record);
	for (i = 0; i < spec->nr_args; i++) {
		const struct usdt_arg *a = &spec->args[i];
		struct upatch_usdt_arg arg = {
			.type = a->type,
			.size = a->size,
			.is_signed = a->is_signed,
			.scale_shift = a->scale_shift,
			.reg = a->reg,
			.idx_reg = a->idx_reg,
			.val_off = cpu_to_le64((__u64)a->val_off),
		};

		memcpy(cursor, &arg, sizeof(arg));
		cursor += sizeof(arg);
	}
	return cursor;
}

__u8 *write_usdt_specs(__u8 *cursor, const struct build_usdt *bu)
{
	struct upatch_usdt_specs header = {
		.magic = cpu_to_le32(UPATCH_USDT_MAGIC),
		.version = cpu_to_le32(UPATCH_USDT_VERSION),
		.machine = cpu_to_le32(bu->machine),
		.nr_specs = cpu_to_le32(bu->nr_specs),
		.nr_targets = cpu_to_le32(bu->nr_targets),
	};
	__u32 i, j;

	memcpy(cursor, &header, sizeof(header));
	cursor += sizeof(header);
	for (i = 0; i < bu->nr_specs; i++)
		cursor = write_usdt_spec(cursor, &bu->specs[i]);
	for (i = 0; i < bu->nr_targets; i++) {
		const struct build_usdt_target *t = &bu->targets[i];
		struct upatch_usdt_target record = {
			.prog_idx = cpu_to_le32(t->prog_idx),
			.nr_sites = cpu_to_le32(t->nr_sites),
		};

		memcpy(cursor, &record, sizeof(record));
		cursor += sizeof(record);
		for (j = 0; j < t->nr_sites; j++) {
			struct upatch_usdt_site site = {
				.spec_id = cpu_to_le32(t->spec_ids[j]),
				.ref_ctr_offset = cpu_to_le64(t->ref_ctr_offsets[j]),
			};

			memcpy(cursor, &site, sizeof(site));
			cursor += sizeof(site);
		}
	}
	return cursor;
}

int usdt_specs_map_check(struct bpf_object *obj, __u32 nr_specs)
{
	struct bpf_map *m;

	bpf_object__for_each_map(m, obj) {
		const char *name = bpf_map__name(m);

		if (!name || strcmp(name, USDT_SPECS_MAP))
			continue;
		if (bpf_map__type(m) != BPF_MAP_TYPE_ARRAY ||
		    bpf_map__key_size(m) != sizeof(__u32) ||
		    bpf_map__value_size(m) != USDT_BPF_SPEC_SIZE) {
			pr_err("%s: map %s is not the one of libbpf's usdt.bpf.h",
			       build_cmd, USDT_SPECS_MAP);
			return -EINVAL;
		}
		if (bpf_map__max_entries(m) < nr_specs) {
			pr_err("%s: the usdt programs need %u argument specs; define BPF_USDT_MAX_SPEC_CNT to at least that before including usdt.bpf.h",
			       build_cmd, nr_specs);
			return -E2BIG;
		}
		return 0;
	}
	pr_err("%s: usdt programs need map %s; include usdt.bpf.h and read arguments with bpf_usdt_arg()",
	       build_cmd, USDT_SPECS_MAP);
	return -EINVAL;
}

int usdt_maps_rdonly(struct bpf_object *obj)
{
	struct bpf_map *m;

	bpf_object__for_each_map(m, obj) {
		const char *name = bpf_map__name(m);

		if (!name || (strcmp(name, USDT_SPECS_MAP) && strcmp(name, USDT_IP_MAP)))
			continue;
		if (bpf_map__set_map_flags(m, bpf_map__map_flags(m) | BPF_F_RDONLY_PROG)) {
			pr_err("%s: cannot make map %s read-only to BPF programs",
			       build_cmd, name);
			return -EINVAL;
		}
	}
	return 0;
}
