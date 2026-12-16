/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_BUILD_TREE_MERGE_H
#define SHIRUDO_BUILD_TREE_MERGE_H

#include <stddef.h>

#include <shirudo/misc.h>

#include "util/bpm_tree.h"

/*
 * What a merged tree's publication says of the trees it copies, which
 * the publisher writes and reads and no node does: tree_parse() skips
 * both keys, so a node takes a merged tree as any other.
 */
/* A proof sets it lower: CBMC's cost grows with the table. */
#ifndef TREE_MERGE_MAX_SOURCES
#define TREE_MERGE_MAX_SOURCES	TREE_MAX_ACCEPTS
#endif
#define TREE_MERGE_ENDPOINT_MAX	512

/*
 * A source and how far the merged tree has read it: the seq of its head
 * at the last generation, 0 before the first, with the source's history
 * root there and the manifest of the publication it was read from, both
 * empty at 0.
 */
struct tree_merge_source {
	char	tree_id[TREE_STRING_MAX];
	char	endpoint[TREE_MERGE_ENDPOINT_MAX];
	__s64	seq;
	char	history_root[65];
	char	manifest_digest[128];
};

/* The "merge" key of a publication; no sources for a tree that merges none. */
struct tree_merge {
	struct tree_merge_source	sources[TREE_MERGE_MAX_SOURCES];
	int				n_sources;
};

/* The "from" key of an operation: the source's operation it copies. */
struct tree_merge_from {
	char	tree_id[TREE_STRING_MAX];
	__s64	seq;
	char	operation_digest[128];
};

/*
 * Add a source that is not read yet: 0, -EINVAL for what is
 * no tree ID or no oci:// endpoint, -EEXIST for a tree named twice,
 * -E2BIG past TREE_MERGE_MAX_SOURCES.
 */
int tree_merge_add_source(struct tree_merge *merge, const char *endpoint,
			  const char *tree_id);
/* The index of the source tree_id names, -1 for none. */
int tree_merge_source_index(const struct tree_merge *merge,
			    const char *tree_id);

/*
 * What holds of a publication that tree_publication_check() accepts,
 * with from[i] the key of pub->operations[i]. A tree that merges none
 * has no from. A merged tree names each source once, a tree ID other
 * than its own with an endpoint and a cursor. Every add of it copies
 * an operation of a source at or below that source's cursor, and so
 * does a delete, but one the merge made to unload an add it held, which
 * has no from. 0 or -EINVAL.
 */
int tree_merge_check(const struct tree_publication *pub,
		     const struct tree_merge *merge,
		     const struct tree_merge_from *from) __must_check;

/*
 * Read both keys from the document pub was parsed from, into merge and
 * the pub->n_operations entries at from: 0 for what tree_merge_check()
 * accepts, -EINVAL, or -ENOMEM.
 */
int tree_merge_parse(const char *body, size_t len,
		     const struct tree_publication *pub,
		     struct tree_merge *merge,
		     struct tree_merge_from *from) __must_check;

/*
 * The keys as tree_emit_publication() takes them through its
 * tree_emit_extra: "merge" into the publication, nothing for a tree
 * that merges none, and "from" into an operation, nothing for seq 0.
 */
void tree_merge_emit(struct json_emit *e, const struct tree_merge *merge);
void tree_merge_emit_from(struct json_emit *e,
			  const struct tree_merge_from *from);

/*
 * One operation a merge run appends: a copy of the operation at index
 * of the state of source, or, with source -1, a delete of the add at
 * index of what the tree holds. The steps of one upatch name follow
 * each other and share name, which counts the names from 0.
 */
struct tree_union_step {
	int	source;
	int	index;
	int	name;
};

struct tree_union_plan {
	struct tree_union_step	*steps;
	size_t			n_steps;
	size_t			cap;
	int			n_names;
};

/*
 * The comparisons a union may make, of strings in the selectors of the
 * sources and of classes of nodes, so that the merge of any sources ends
 * in bounded time.
 */
#define TREE_UNION_MAX_WORK	(1ULL << 32)

/*
 * Two operations of one name whose selectors share a node, or with
 * source_b -1, an operation of the name the union reached
 * TREE_UNION_MAX_WORK at.
 */
struct tree_union_clash {
	int	source_a;
	int	index_a;
	int	source_b;
	int	index_b;
};

/*
 * The steps that take a merged tree to the union of its sources.
 * states[k] holds the operations in effect in merge->sources[k], and
 * held those in effect in the merged tree, each in rising seq.
 *
 * Of one name, the operations a source holds are its block, and the
 * selectors of every block cut the nodes into the classes of
 * tree_classes_init(). By those classes, a block leaves out a delete
 * that finds nothing to unload on any class it reaches, and is cut into
 * parts after each operation where no class is reached by an operation
 * up to it and one after it. The union takes a part whole when no part
 * taken before reaches a class it reaches, and once, from the source
 * with the lowest tree ID, a part that reaches the classes of one taken
 * before and leaves each the same; any other pair is refused, whichever
 * of the two is named first, with -EEXIST and the first operation of
 * each that reaches the first class they share in clash, the lower tree
 * ID as a. A name of more than TREE_CLASSES_MAX classes is taken the
 * same way with each test on the selectors, which tells fewer parts
 * alike: a delete is left out when no add before it selects a node with
 * it, and two parts are alike when their operations are equal, which
 * they are when their op, id, selector and payload are. A merged tree
 * named as a source has the parts of its own sources, so it is refused
 * or taken as they would be in its place.
 *
 * The steps run by name. A name whose wanted block starts with the held
 * one gets the rest of it; any other gets a delete of each add held,
 * the newest first, then the whole wanted block. A tree that holds the union gets no
 * step. Shirudo.TreeClass and Shirudo.TreeUnion prove which sources
 * have a union and what a node holds of it.
 *
 * A name taken by its classes counts toward TREE_UNION_MAX_WORK each
 * value its selectors compare with the values of the classes and each
 * class each of its operations is tested on. A comparison of two
 * selectors with tree_selectors_disjoint() counts a * b, a selector
 * counting 1, and 1 for each architecture, build ID, kconfig or label
 * key and value, 2 for each release prefix. A union that would pass the
 * limit is refused with -E2BIG.
 *
 * 0 with a plan to free with tree_union_plan_free(), -EEXIST, -E2BIG or
 * -ENOMEM.
 *
 * tree_union_plan_fits() gives how many steps from the first a
 * generation with room for room operations takes without parting the
 * steps of a name: a node that syncs between two generations then
 * never has a upatch unloaded and nothing in its place. 0 when the
 * first name alone has more.
 */
int tree_union_plan(const struct tree_merge *merge,
		    const struct tree_publication *states,
		    const struct tree_publication *held,
		    struct tree_union_plan *plan,
		    struct tree_union_clash *clash) __must_check;
size_t tree_union_plan_fits(const struct tree_union_plan *plan, size_t room);
void tree_union_plan_free(struct tree_union_plan *plan);

#endif /* SHIRUDO_BUILD_TREE_MERGE_H */
