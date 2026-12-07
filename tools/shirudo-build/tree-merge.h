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
 * A source and how far the merged tree has copied it: the seq of the
 * last operation copied, 0 before the first, with the source's history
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
 * Add a source that nothing is copied from yet: 0, -EINVAL for what is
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
 * than its own with an endpoint and a cursor, and every operation
 * copies one of a source: its seq is one past the copy before it of
 * that source in the publication, and the last is the source's cursor.
 * 0 or -EINVAL.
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

#endif /* SHIRUDO_BUILD_TREE_MERGE_H */
