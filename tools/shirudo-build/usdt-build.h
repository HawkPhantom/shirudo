/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The usdt programs of a upatch on the builder.
 */

#ifndef SHIRUDO_BUILD_USDT_BUILD_H
#define SHIRUDO_BUILD_USDT_BUILD_H

#include <stddef.h>

#include <shirudo/misc.h>

#include "elf_target.h"
#include "uprobe-source.h"
#include "usdt.h"

struct bpf_object;

/* libbpf's maps of usdt.bpf.h, by the names the object gives them. */
#define USDT_SPECS_MAP	"__bpf_usdt_specs"
#define USDT_IP_MAP	"__bpf_usdt_ip_to_spec_id"

/* The spec id and semaphore of each site of one usdt program, in offset order. */
struct build_usdt_target {
	__u32 prog_idx;
	__u32 nr_sites;
	__u32 *spec_ids;
	__u64 *ref_ctr_offsets;
};

/*
 * Every usdt program of a upatch shares libbpf's one spec map, so spec ids
 * are given across the upatch, one per distinct spec.
 */
struct build_usdt {
	__u16 machine;
	struct usdt_spec *specs;
	__u32 nr_specs;
	__u32 specs_cap;
	struct build_usdt_target *targets;
	__u32 nr_targets;
};

/**
 * free_build_usdt() - free the usdt table of a upatch
 * @bu: the table
 * @nr_progs: the number of entries @bu->targets was allocated with
 */
void free_build_usdt(struct build_usdt *bu, __u32 nr_progs);

/**
 * resolve_usdt() - resolve the probe a usdt or usdt.s section names
 * @sec: the section name, for messages
 * @path: the binary the section names
 * @probe: the probe, "<provider>:<name>"
 * @uprobe_src: where to read the binary at @path, NULL for the path itself
 * @prog_idx: index of the program
 * @elf: the binary's build ID and the file offset of each site
 * @bu: the upatch's usdt table, which takes the sites' specs and semaphores
 *
 * Prints the reason for a failure.
 *
 * Return: 0, -EINVAL for a probe that is no "<provider>:<name>", -EXDEV for
 * a binary of another machine than the table's, -E2BIG for more distinct
 * specs than UPATCH_USDT_SPECS_MAX, or the errors of uprobe_source_open()
 * and usdt_target_resolve().
 */
int resolve_usdt(const char *sec, const char *path, const char *probe,
		 struct uprobe_source *uprobe_src, __u32 prog_idx, struct elf_target *elf,
		 struct build_usdt *bu);

/**
 * usdt_specs_block_len() - length of the UPUS block write_usdt_specs() writes
 * @bu: the upatch's usdt table
 *
 * Return: the length in bytes, SIZE_MAX when it overflows.
 */
size_t usdt_specs_block_len(const struct build_usdt *bu);

/**
 * write_usdt_specs() - write the UPUS block of a upatch
 * @cursor: where the block goes, with usdt_specs_block_len() bytes of room
 * @bu: the upatch's usdt table
 *
 * Return: the byte after the block.
 */
__u8 *write_usdt_specs(__u8 *cursor, const struct build_usdt *bu);

/**
 * usdt_specs_map_check() - check that libbpf's spec map takes every spec
 * @obj: the upatch's BPF object
 * @nr_specs: the number of distinct specs of the upatch
 *
 * The target fills the map. Prints the reason for a failure.
 *
 * Return: 0, or
 * * %-EINVAL - the object has no spec map, or not the one of usdt.bpf.h
 * * %-E2BIG - the map has fewer than @nr_specs entries
 */
int usdt_specs_map_check(struct bpf_object *obj, __u32 nr_specs);

/**
 * usdt_maps_rdonly() - make libbpf's usdt maps read-only to BPF programs
 * @obj: the upatch's BPF object
 *
 * No BPF program writes them: the target fills the spec map and freezes
 * it, and the ip map goes unused, as every site has a cookie. Prints the
 * reason for a failure.
 *
 * Return: 0, or -EINVAL when a map does not take BPF_F_RDONLY_PROG.
 */
int usdt_maps_rdonly(struct bpf_object *obj);

#endif /* SHIRUDO_BUILD_USDT_BUILD_H */
