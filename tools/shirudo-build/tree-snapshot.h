/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_BUILD_TREE_SNAPSHOT_H
#define SHIRUDO_BUILD_TREE_SNAPSHOT_H

#include <shirudo/misc.h>

#include "bpm.h"
#include "util/bpm_tree.h"

/*
 * The snapshot of a tree at the head of segment, from snap, its snapshot
 * at the base of segment, which is empty at base 0. An operation is in
 * effect, and kept, while a node can end with another set of upatches
 * for leaving it out: an add until a later delete of its upatch reaches
 * every node the add reaches, and a delete while an add of its upatch
 * before it is kept. A node that applies the kept operations in order
 * loads what one that applied every operation has loaded.
 *
 * segment is a sealed one or the one a reference names, which holds any
 * number of operations, none included: the snapshot at its head is then
 * the one at the tree's head.
 *
 * A snapshot keeps the fixes of an operation with it. fixes holds those
 * of snap's operations, one entry each in TREE_MAX_LIVE_OPS, and
 * segment_fixes those of segment's; both NULL where the caller keeps
 * none.
 *
 * tree_snapshot_count() gives how many operations that snapshot holds,
 * or -EINVAL when snap is not the snapshot at the base of segment.
 * tree_snapshot_advance() makes snap that snapshot: 0, -EINVAL, -E2BIG
 * past TREE_MAX_LIVE_OPS with snap as it was, or -ENOMEM with a snap to
 * free. tree_snapshot_fits() is 0 when that snapshot has a document a
 * reader takes and -E2BIG when it has none, past TREE_MAX_LIVE_OPS or
 * with a document longer than JSON_MAX_BYTES; snap stays as it was.
 * tree_snapshot_emit_fixes() writes the document of snap as
 * tree_snapshot_emit() does, each operation with its fixes.
 * tree_snapshot_copy() makes copy a snapshot of its own with the
 * operations of snap: 0, or -ENOMEM with a copy to free.
 */
int tree_snapshot_copy(struct tree_publication *copy,
		       const struct tree_publication *snap) __must_check;
int tree_snapshot_count(const struct tree_publication *snap,
			const struct tree_publication *segment) __must_check;
int tree_snapshot_advance(struct tree_publication *snap,
			  struct bpm_fixes *fixes,
			  const struct tree_publication *segment,
			  const struct bpm_fixes *segment_fixes) __must_check;
int tree_snapshot_fits(const struct tree_publication *snap,
		       const struct bpm_fixes *fixes,
		       const struct tree_publication *segment,
		       const struct bpm_fixes *segment_fixes) __must_check;
int tree_snapshot_emit_fixes(const struct tree_publication *snap,
			     const struct bpm_fixes *fixes,
			     char **out, size_t *out_len) __must_check;

#endif /* SHIRUDO_BUILD_TREE_SNAPSHOT_H */
