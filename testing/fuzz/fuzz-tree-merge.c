// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_merge_parse() on the document of a tree publication, as bpm tree
 * merge reads its own tree and its sources from a registry. What it
 * accepts passes tree_merge_check(), names no more sources than a
 * publication holds and a source for every copy, leaves only a delete
 * of a merged tree without one, and reads back the same
 * from the publication emitted again with both keys.
 */

#include <stdlib.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "json.h"
#include "malloc.h"
#include "tools/shirudo-build/tree-merge.h"

struct keys {
	struct tree_merge	merge;
	struct tree_merge_from	*from;
};

static int emit_merge(struct json_emit *e, void *ctx)
{
	tree_merge_emit(e, &((const struct keys *)ctx)->merge);
	return 0;
}

static int emit_from(struct json_emit *e, int index, void *ctx)
{
	tree_merge_emit_from(e, &((const struct keys *)ctx)->from[index]);
	return 0;
}

static void same_keys(const struct tree_publication *pub,
		      const struct keys *a, const struct keys *b)
{
	if (a->merge.n_sources != b->merge.n_sources)
		abort();
	for (int i = 0; i < a->merge.n_sources; i++) {
		const struct tree_merge_source *s = &a->merge.sources[i];
		const struct tree_merge_source *t = &b->merge.sources[i];

		if (strcmp(s->tree_id, t->tree_id) ||
		    strcmp(s->endpoint, t->endpoint) || s->seq != t->seq ||
		    strcmp(s->history_root, t->history_root) ||
		    strcmp(s->manifest_digest, t->manifest_digest))
			abort();
	}
	for (int i = 0; i < pub->n_operations; i++) {
		if (strcmp(a->from[i].tree_id, b->from[i].tree_id) ||
		    a->from[i].seq != b->from[i].seq ||
		    strcmp(a->from[i].operation_digest,
			   b->from[i].operation_digest))
			abort();
	}
}

static void holds(const struct tree_publication *pub, const struct keys *k)
{
	if (tree_merge_check(pub, &k->merge, k->from) ||
	    k->merge.n_sources < 0 ||
	    k->merge.n_sources > TREE_MERGE_MAX_SOURCES)
		abort();
	for (int i = 0; i < pub->n_operations; i++) {
		bool delete = !strcmp(pub->operations[i].op, "delete");

		/* Only a delete of a merged tree may copy nothing. */
		if ((!k->merge.n_sources && k->from[i].seq) ||
		    (k->merge.n_sources && !k->from[i].seq && !delete) ||
		    (k->from[i].seq &&
		     tree_merge_source_index(&k->merge,
					     k->from[i].tree_id) < 0))
			abort();
	}
}

static void read_back(const struct tree_publication *pub, struct keys *k)
{
	struct tree_emit_extra extra = { emit_from, k, emit_merge };
	struct tree_publication again;
	struct keys *back;
	size_t len;
	char *out;

	if (tree_emit_publication(pub, &extra, &out, &len))
		return;
	back = xcalloc(1, sizeof(*back));
	if (!back)
		abort();
	back->from = xcalloc((size_t)pub->n_operations + 1,
			     sizeof(*back->from));
	if (!back->from || tree_parse(out, len, &again) ||
	    again.n_operations != pub->n_operations ||
	    tree_merge_parse(out, len, &again, &back->merge, back->from))
		abort();
	same_keys(pub, k, back);
	tree_publication_free(&again);
	xfree(back->from, ((size_t)pub->n_operations + 1) * sizeof(*back->from));
	xfree(back, sizeof(*back));
	xfree(out, len);
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct tree_publication pub;
	struct keys *k;
	size_t n;

	if (tree_parse((const char *)data, size, &pub))
		return 0;
	n = (size_t)pub.n_operations + 1;
	k = xcalloc(1, sizeof(*k));
	if (!k)
		abort();
	k->from = xcalloc(n, sizeof(*k->from));
	if (!k->from)
		abort();
	if (!tree_merge_parse((const char *)data, size, &pub, &k->merge,
			      k->from)) {
		holds(&pub, k);
		read_back(&pub, k);
	}
	xfree(k->from, n * sizeof(*k->from));
	xfree(k, sizeof(*k));
	tree_publication_free(&pub);
	return 0;
}
