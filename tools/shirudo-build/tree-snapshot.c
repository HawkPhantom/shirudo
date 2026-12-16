// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The snapshot of a upatch tree, which bpm tree append publishes with
 * each segment it starts: the operations of the segments before it that
 * are still in effect.
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include <shirudo/misc.h>

#include "tree-snapshot.h"
#include "util/bpm_tree.h"
#include "util/bpm_tree_overlap.h"
#include "util/hex.h"
#include "util/malloc.h"

/* The operations of snap, then those of segment, as one run. */
struct snapshot_run {
	const struct tree_publication	*snap;
	const struct tree_publication	*segment;
	bool				*kept;
	int				n;
};

static const struct tree_operation *run_at(const struct snapshot_run *run,
					   int i)
{
	int old = run->snap->n_operations;

	return i < old ? &run->snap->operations[i] :
			 &run->segment->operations[i - old];
}

static bool is_add(const struct tree_operation *op)
{
	return !strcmp(op->op, "add");
}

/* No delete after the add at i reaches every node the add reaches. */
static bool run_add_live(const struct snapshot_run *run, int i)
{
	const struct tree_publication *segment = run->segment;
	int old = run->snap->n_operations;

	if (i >= old)
		return tree_add_live(segment, i - old);
	return tree_add_live(run->snap, i) &&
	       !tree_add_withdrawn(&run->snap->operations[i],
				   segment->operations, segment->n_operations);
}

static bool run_keeps_add_before(const struct snapshot_run *run, int i)
{
	const char *id = run_at(run, i)->id;

	for (int j = 0; j < i; j++) {
		const struct tree_operation *op = run_at(run, j);

		if (run->kept[j] && is_add(op) && !strcmp(op->id, id))
			return true;
	}
	return false;
}

/* Marks what stays in effect, and returns how many operations do. */
static int run_mark(struct snapshot_run *run)
{
	int kept = 0;

	for (int i = 0; i < run->n; i++)
		run->kept[i] = is_add(run_at(run, i)) && run_add_live(run, i);
	for (int i = 0; i < run->n; i++) {
		if (!is_add(run_at(run, i)))
			run->kept[i] = run_keeps_add_before(run, i);
		kept += run->kept[i];
	}
	return kept;
}

static int run_start(struct snapshot_run *run,
		     const struct tree_publication *snap,
		     const struct tree_publication *segment)
{
	if (snap->base_seq != segment->base_seq ||
	    strcmp(snap->tree_id, segment->tree_id) ||
	    (!snap->base_seq && snap->n_operations))
		return -EINVAL;
	*run = (struct snapshot_run){
		.snap = snap, .segment = segment,
		.n = snap->n_operations + segment->n_operations,
	};
	run->kept = xcalloc((size_t)run->n + 1, sizeof(*run->kept));
	return run->kept ? 0 : -ENOMEM;
}

static void run_end(struct snapshot_run *run)
{
	xfree(run->kept, ((size_t)run->n + 1) * sizeof(*run->kept));
}

int tree_snapshot_count(const struct tree_publication *snap,
			const struct tree_publication *segment)
{
	struct snapshot_run run;
	int ret;

	ret = run_start(&run, snap, segment);
	if (ret)
		return ret;
	ret = run_mark(&run);
	run_end(&run);
	return ret;
}

/* Drops the operations of snap the run does not keep, in place. */
static void snapshot_compact(struct tree_publication *snap, const bool *kept)
{
	int n = 0;

	for (int i = 0; i < snap->n_operations; i++) {
		if (!kept[i]) {
			tree_selector_free(&snap->operations[i].selector);
			continue;
		}
		if (n != i) {
			snap->operations[n] = snap->operations[i];
			snap->operations[i].selector = (struct tree_selector){};
		}
		n++;
	}
	snap->n_operations = n;
}

int tree_snapshot_advance(struct tree_publication *snap,
			  const struct tree_publication *segment)
{
	int old = snap->n_operations, ret;
	struct snapshot_run run;
	__u8 root[32];

	ret = run_start(&run, snap, segment);
	if (ret)
		return ret;
	if (run_mark(&run) > TREE_MAX_LIVE_OPS)
		ret = -E2BIG;
	if (!ret)
		ret = tree_history_at(segment, segment->head_seq, root);
	if (ret)
		goto out;
	snapshot_compact(snap, run.kept);
	for (int i = 0; !ret && i < segment->n_operations; i++) {
		if (run.kept[old + i])
			ret = tree_snapshot_append(snap, &segment->operations[i]);
	}
	snap->schema = 1;
	snap->base_seq = segment->head_seq;
	snap->head_seq = segment->head_seq;
	hex_encode(root, sizeof(root), snap->history_root);
out:
	run_end(&run);
	return ret;
}

/* A copy of snap that owns its operations, to free whatever it returns. */
static int snapshot_copy(struct tree_publication *copy,
			 const struct tree_publication *snap)
{
	int ret = 0;

	*copy = *snap;
	copy->operations = NULL;
	copy->operations_capacity = 0;
	copy->n_operations = 0;
	for (int i = 0; !ret && i < snap->n_operations; i++)
		ret = tree_snapshot_append(copy, &snap->operations[i]);
	return ret;
}

int tree_snapshot_fits(const struct tree_publication *snap,
		       const struct tree_publication *segment)
{
	struct tree_publication next;
	size_t len;
	char *doc;
	int ret;

	ret = snapshot_copy(&next, snap);
	if (!ret)
		ret = tree_snapshot_advance(&next, segment);
	if (!ret)
		ret = tree_snapshot_emit(&next, &doc, &len);
	if (!ret)
		xfree(doc, len);
	tree_publication_free(&next);
	return ret;
}
