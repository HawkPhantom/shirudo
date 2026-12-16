// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The "merge" key of a merged tree's publication and the "from" key of
 * its operations, which bpm tree create and bpm tree merge write and
 * read back from a registry, and the union of its sources a merge run
 * brings the tree to.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "tree-classes.h"
#include "tree-merge.h"
#include "util/bpm_oci.h"
#include "util/bpm_tree.h"
#include "util/bpm_tree_overlap.h"
#include "util/hex.h"
#include "util/json.h"
#include "util/malloc.h"

/* oci:// and printable ASCII after it, without the '#' that ends one. */
static bool tree_merge_endpoint_ok(const char *endpoint)
{
	const char *p = endpoint;

	if (!str_skip_prefix(&p, "oci://") || !*p)
		return false;
	for (; *p; p++) {
		if (*p <= ' ' || *p > '~' || *p == '#')
			return false;
	}
	return true;
}

int tree_merge_source_index(const struct tree_merge *merge,
			    const char *tree_id)
{
	for (int i = 0; i < merge->n_sources; i++) {
		if (!strcmp(merge->sources[i].tree_id, tree_id))
			return i;
	}
	return -1;
}

int tree_merge_add_source(struct tree_merge *merge, const char *endpoint,
			  const char *tree_id)
{
	struct tree_merge_source *s;

	if (!bpm_package_name_ok(tree_id) || !tree_merge_endpoint_ok(endpoint))
		return -EINVAL;
	if (tree_merge_source_index(merge, tree_id) >= 0)
		return -EEXIST;
	if (merge->n_sources >= TREE_MERGE_MAX_SOURCES)
		return -E2BIG;
	s = &merge->sources[merge->n_sources];
	*s = (struct tree_merge_source){};
	if (strscpy(s->tree_id, tree_id, sizeof(s->tree_id)) < 0 ||
	    strscpy(s->endpoint, endpoint, sizeof(s->endpoint)) < 0)
		return -EINVAL;
	merge->n_sources++;
	return 0;
}

static bool tree_merge_source_valid(const struct tree_merge_source *s)
{
	__u8 digest[32];

	if (!bpm_package_name_ok(s->tree_id) ||
	    !tree_merge_endpoint_ok(s->endpoint) || s->seq < 0 ||
	    s->seq == INT64_MAX)
		return false;
	if (!s->seq)
		return !s->history_root[0] && !s->manifest_digest[0];
	return !hex_decode(s->history_root, digest, sizeof(digest)) &&
	       !sha256_digest_decode(s->manifest_digest, digest);
}

static bool tree_merge_sources_valid(const struct tree_publication *pub,
				     const struct tree_merge *merge)
{
	if (merge->n_sources < 0 || merge->n_sources > TREE_MERGE_MAX_SOURCES)
		return false;
	for (int i = 0; i < merge->n_sources; i++) {
		const struct tree_merge_source *s = &merge->sources[i];

		if (!tree_merge_source_valid(s) ||
		    !strcmp(s->tree_id, pub->tree_id))
			return false;
		for (int j = 0; j < i; j++) {
			if (!strcmp(s->tree_id, merge->sources[j].tree_id))
				return false;
		}
	}
	return true;
}

static bool tree_merge_from_empty(const struct tree_merge_from *from)
{
	return !from->seq && !from->tree_id[0] && !from->operation_digest[0];
}

int tree_merge_check(const struct tree_publication *pub,
		     const struct tree_merge *merge,
		     const struct tree_merge_from *from)
{
	__u8 digest[32];
	int i, k;

	if (!tree_merge_sources_valid(pub, merge))
		return -EINVAL;
	for (i = 0; i < pub->n_operations; i++) {
		if (tree_merge_from_empty(&from[i])) {
			/* Only a delete the merge made copies nothing. */
			if (merge->n_sources &&
			    strcmp(pub->operations[i].op, "delete"))
				return -EINVAL;
			continue;
		}
		k = tree_merge_source_index(merge, from[i].tree_id);
		if (k < 0 || from[i].seq <= 0 ||
		    from[i].seq > merge->sources[k].seq ||
		    sha256_digest_decode(from[i].operation_digest, digest))
			return -EINVAL;
	}
	return 0;
}

/* An operation of a source's state or of the merged tree's, in the plan. */
struct union_entry {
	const struct tree_operation	*op;
	/* The source by index and by the order of its tree ID; -1 if held. */
	int				source;
	int				rank;
	int				index;
	/* Which part of its source's block of the name, from 0. */
	int				part;
	/* What a comparison of its selector with another's costs. */
	__u64				cost;
	/* What tells two operations apart but their seq and their copy. */
	char				key[72];
};

/*
 * tree_selectors_disjoint() of two selectors costing a and b compares at
 * most a * b strings: the lists of a field with each other, release
 * prefixes both ways, and each pair of a key and its values with each.
 */
static __u64 union_cost(const struct tree_selector *s)
{
	__u64 cost = 1 + (__u64)s->n_architecture + s->n_kernel_build_id +
		     2 * (__u64)s->n_kernel_release_prefix;

	for (int i = 0; i < s->n_kconfig; i++)
		cost += 1 + (__u64)s->kconfig[i].n_values;
	for (int i = 0; i < s->n_labels; i++)
		cost += 1 + (__u64)s->labels[i].n_values;
	return cost;
}

/*
 * tree_selectors_disjoint() while the limit allows it. Past it the
 * answer is that the two share a node, which never cuts a part, leaves
 * out a delete or takes two parts apart, so that every loop ends at its
 * next comparison and the caller only has to look at w->out.
 */
static bool union_disjoint(struct tree_work *w, const struct union_entry *a,
			   const struct union_entry *b)
{
	return tree_work_take(w, a->cost * b->cost) &&
	       tree_selectors_disjoint(&a->op->selector, &b->op->selector);
}

static int union_key(const struct tree_operation *op, char key[72])
{
	struct tree_operation *bare;
	int ret;

	bare = xcalloc(1, sizeof(*bare));
	if (!bare)
		return -ENOMEM;
	/* The selector is read through the copy and stays the operation's. */
	bare->selector = op->selector;
	memcpy(bare->op, op->op, sizeof(bare->op));
	memcpy(bare->id, op->id, sizeof(bare->id));
	memcpy(bare->artifact.payload_sha256, op->artifact.payload_sha256,
	       sizeof(bare->artifact.payload_sha256));
	ret = tree_operation_digest(bare, key);
	xfree(bare, sizeof(*bare));
	return ret;
}

static int union_entry_compare(const void *a, const void *b)
{
	const struct union_entry *x = a, *y = b;
	int order = strcmp(x->op->id, y->op->id);

	if (order)
		return order;
	if (x->rank != y->rank)
		return x->rank < y->rank ? -1 : 1;
	return x->index < y->index ? -1 : x->index > y->index;
}

static int union_entries(const struct tree_publication *state, int source,
			 int rank, struct union_entry *out)
{
	int ret = 0;

	for (int i = 0; !ret && i < state->n_operations; i++) {
		out[i] = (struct union_entry){
			.op = &state->operations[i], .source = source,
			.rank = rank, .index = i,
			.cost = union_cost(&state->operations[i].selector),
		};
		ret = union_key(out[i].op, out[i].key);
	}
	return ret;
}

/* How many entries from e on share its name, and with same_source its source. */
static size_t union_run(const struct union_entry *e, size_t n, bool same_source)
{
	size_t len = 1;

	while (len < n && !strcmp(e[len].op->id, e->op->id) &&
	       (!same_source || e[len].source == e->source))
		len++;
	return len;
}

/* How many entries from e on are of its part of its source's block. */
static size_t union_part_run(const struct union_entry *e, size_t n)
{
	size_t len = 1;

	while (len < n && e[len].source == e->source && e[len].part == e->part)
		len++;
	return len;
}

/* The last of the n entries at e that shares a node with e[i], from i on. */
static size_t union_reach(struct tree_work *w, const struct union_entry *e,
			  size_t n, size_t i, size_t reach)
{
	for (size_t j = n - 1; j > i && j > reach; j--) {
		if (!union_disjoint(w, &e[i], &e[j]))
			return j;
	}
	return reach;
}

/*
 * Number the parts of a source's block, the n entries at e: a part ends
 * with an entry when no entry up to it shares a node with one after it.
 */
static void union_parts(struct tree_work *w, struct union_entry *e, size_t n)
{
	size_t reach = 0;
	int part = 0;

	for (size_t i = 0; i < n; i++) {
		reach = union_reach(w, e, n, i, reach);
		e[i].part = part;
		if (reach <= i)
			part++;
	}
}

static bool union_starts_with(const struct union_entry *a, size_t na,
			      const struct union_entry *b, size_t nb)
{
	if (nb > na)
		return false;
	for (size_t i = 0; i < nb; i++) {
		if (strcmp(a[i].key, b[i].key))
			return false;
	}
	return true;
}

/* Whether an add among the n entries at e selects a node op selects. */
static bool union_adds_meet(struct tree_work *w, const struct union_entry *e,
			    size_t n, const struct union_entry *op)
{
	for (size_t i = 0; i < n; i++) {
		if (!strcmp(e[i].op->op, "add") && !union_disjoint(w, &e[i], op))
			return true;
	}
	return false;
}

/*
 * The n entries at e of one source's block, in place, without a delete
 * no add before it selects a node with: a snapshot keeps the delete of a
 * build the source replaced or took back while it keeps an add of the
 * name for other nodes, though no node has anything of it to unload.
 */
static size_t union_drop_idle(struct tree_work *w, struct union_entry *e,
			      size_t n)
{
	size_t out = 0;

	for (size_t i = 0; i < n; i++) {
		if (strcmp(e[i].op->op, "add") &&
		    !union_adds_meet(w, e, out, &e[i]))
			continue;
		e[out++] = e[i];
	}
	return out;
}

/* No node is selected by an operation of a and by one of b. */
static bool union_apart(struct tree_work *w, const struct union_entry *a,
			size_t na, const struct union_entry *b, size_t nb,
			struct tree_union_clash *clash)
{
	for (size_t i = 0; i < na; i++) {
		for (size_t j = 0; j < nb; j++) {
			if (union_disjoint(w, &a[i], &b[j]))
				continue;
			*clash = (struct tree_union_clash){
				a[i].source, a[i].index, b[j].source,
				b[j].index,
			};
			return false;
		}
	}
	return true;
}

/*
 * Each source's block of the n entries at e of one name, without its idle
 * deletes and cut into parts, moved to the front of e: how many are left.
 */
static size_t union_blocks(struct tree_work *w, struct union_entry *e,
			   size_t n)
{
	size_t len, block, out = 0;

	for (size_t at = 0; at < n; at += len) {
		len = union_run(&e[at], n - at, true);
		block = union_drop_idle(w, &e[at], len);
		union_parts(w, &e[at], block);
		memmove(&e[out], &e[at], block * sizeof(*e));
		out += block;
	}
	return out;
}

/*
 * The union of the parts the sources hold of one name, which name has n
 * entries at e, moved to the front of e: a part another source holds
 * too is taken once, from the source of the lowest tree ID.
 */
static int union_by_selectors(struct tree_work *w, struct union_entry *e,
			      size_t n, size_t *kept,
			      struct tree_union_clash *clash)
{
	size_t len, out = 0;

	n = union_blocks(w, e, n);
	for (size_t at = 0; at < n; at += len) {
		bool twice = false;
		size_t had;

		len = union_part_run(&e[at], n - at);
		for (size_t b = 0; b < out && !twice; b += had) {
			had = union_part_run(&e[b], out - b);
			if (had == len && union_starts_with(&e[b], had, &e[at],
							    len))
				twice = true;
			else if (!union_apart(w, &e[b], had, &e[at], len,
					      clash))
				return -EEXIST;
		}
		if (twice)
			continue;
		memmove(&e[out], &e[at], len * sizeof(*e));
		out += len;
	}
	*kept = out;
	return 0;
}

/* An operation of a part, which outlives the entry's place in the plan. */
struct union_ref {
	const struct tree_operation	*op;
	int				source;
	int				index;
};

/*
 * The classes of a name, a set of them for each entry of the block at
 * hand, and what the union holds of each class: the part taken that
 * reaches it, -1 for none, and that part's first and last operation that
 * reach it.
 */
struct union_classes {
	struct tree_classes	tc;
	struct tree_work	*w;
	size_t			words;
	__u64			*rows;
	bool			*held;
	size_t			*last;
	int			*owner;
	struct union_ref	*owner_first;
	struct union_ref	*owner_last;
	struct union_ref	*first;
	struct union_ref	*end;
	__u64			*reach;
	/* How many classes each part taken reaches. */
	int			*owner_reach;
	int			n_taken;
};

static __u64 *union_row(const struct union_classes *u, size_t i)
{
	return &u->rows[i * u->words];
}

static bool union_has_class(const __u64 *set, int c)
{
	return set[c / 64] & 1ULL << (c % 64);
}

/*
 * union_drop_idle() by classes: a delete is left out when no class it
 * reaches holds the upatch after the operations kept before it.
 */
static size_t union_classes_drop_idle(struct union_classes *u,
				      struct union_entry *e, size_t n)
{
	size_t out = 0;
	bool add, idle;
	__u64 *row;

	tree_work_take(u->w, (__u64)n * (__u64)u->tc.n);
	memset(u->held, 0, (size_t)u->tc.n * sizeof(*u->held));
	for (size_t i = 0; i < n; i++) {
		row = union_row(u, i);
		add = !strcmp(e[i].op->op, "add");
		idle = !add;
		for (int c = 0; idle && c < u->tc.n; c++)
			idle = !union_has_class(row, c) || !u->held[c];
		if (idle)
			continue;
		for (int c = 0; c < u->tc.n; c++)
			if (union_has_class(row, c))
				u->held[c] = add;
		if (out != i)
			memcpy(union_row(u, out), union_row(u, i),
			       u->words * sizeof(*u->rows));
		e[out++] = e[i];
	}
	return out;
}

/* union_parts() by classes. */
static void union_classes_parts(struct union_classes *u, struct union_entry *e,
				size_t n)
{
	size_t reach = 0;
	int part = 0;

	tree_work_take(u->w, 2 * (__u64)n * (__u64)u->tc.n);
	for (size_t i = 0; i < n; i++)
		for (int c = 0; c < u->tc.n; c++)
			if (union_has_class(union_row(u, i), c))
				u->last[c] = i;
	for (size_t i = 0; i < n; i++) {
		for (int c = 0; c < u->tc.n; c++)
			if (union_has_class(union_row(u, i), c))
				reach = max(reach, u->last[c]);
		e[i].part = part;
		if (reach <= i)
			part++;
	}
}

static bool union_ends_alike(const struct tree_operation *a,
			     const struct tree_operation *b)
{
	bool add = !strcmp(a->op, "add");

	if (add != !strcmp(b->op, "add"))
		return false;
	return !add || !strcmp(a->artifact.payload_sha256,
			       b->artifact.payload_sha256);
}

/*
 * The first and the last operation of the part at e, rows from its first,
 * that reach each class, and the classes it reaches: how many.
 */
static int union_classes_replay(struct union_classes *u,
				const struct union_entry *e, size_t len,
				size_t row)
{
	int count = 0;

	tree_work_take(u->w, (__u64)(len + 1) * (__u64)u->tc.n);
	memset(u->reach, 0, u->words * sizeof(*u->reach));
	for (size_t i = 0; i < len; i++) {
		struct union_ref ref = { e[i].op, e[i].source, e[i].index };

		for (int c = 0; c < u->tc.n; c++) {
			if (!union_has_class(union_row(u, row + i), c))
				continue;
			if (!union_has_class(u->reach, c)) {
				u->reach[c / 64] |= 1ULL << (c % 64);
				u->first[c] = ref;
				count++;
			}
			u->end[c] = ref;
		}
	}
	return count;
}

/*
 * Whether the union takes the part at e, len entries whose sets start at
 * row: yes when no part taken reaches a class it reaches, no when one
 * reaches the same classes and holds after them what it holds, and
 * -EEXIST with the first operation of each that reaches the first class
 * they share of the first part taken otherwise.
 */
static int union_classes_take(struct union_classes *u,
			      const struct union_entry *e, size_t len,
			      size_t row, bool *take,
			      struct tree_union_clash *clash)
{
	int count, k = -1, kc = -1;
	bool alike = true;

	count = union_classes_replay(u, e, len, row);
	for (int c = 0; c < u->tc.n; c++) {
		int o = u->owner[c];

		if (!union_has_class(u->reach, c))
			continue;
		if (o < 0 || (k >= 0 && o != k))
			alike = false;
		if (o >= 0 && (k < 0 || o < k)) {
			k = o;
			kc = c;
		}
		if (o >= 0 && !union_ends_alike(u->owner_last[c].op,
						u->end[c].op))
			alike = false;
	}
	*take = k < 0;
	if (*take) {
		for (int c = 0; c < u->tc.n; c++) {
			if (!union_has_class(u->reach, c))
				continue;
			u->owner[c] = u->n_taken;
			u->owner_first[c] = u->first[c];
			u->owner_last[c] = u->end[c];
		}
		u->owner_reach[u->n_taken++] = count;
		return 0;
	}
	if (alike && count == u->owner_reach[k])
		return 0;
	*clash = (struct tree_union_clash){
		u->owner_first[kc].source, u->owner_first[kc].index,
		u->first[kc].source, u->first[kc].index,
	};
	return -EEXIST;
}

/* The longest block of the n entries at e. */
static size_t union_longest_block(const struct union_entry *e, size_t n)
{
	size_t len, longest = 0;

	for (size_t at = 0; at < n; at += len) {
		len = union_run(&e[at], n - at, true);
		longest = max(longest, len);
	}
	return longest;
}

static void union_classes_free(struct union_classes *u, size_t rows,
			       size_t parts)
{
	size_t nc = (size_t)u->tc.n;

	xfree(u->rows, rows * u->words * sizeof(*u->rows));
	xfree(u->held, nc * sizeof(*u->held));
	xfree(u->last, nc * sizeof(*u->last));
	xfree(u->owner, nc * sizeof(*u->owner));
	xfree(u->owner_first, nc * sizeof(*u->owner_first));
	xfree(u->owner_last, nc * sizeof(*u->owner_last));
	xfree(u->first, nc * sizeof(*u->first));
	xfree(u->end, nc * sizeof(*u->end));
	xfree(u->reach, u->words * sizeof(*u->reach));
	xfree(u->owner_reach, parts * sizeof(*u->owner_reach));
	tree_classes_free(&u->tc);
}

static int union_classes_alloc(struct union_classes *u, size_t rows,
			       size_t parts)
{
	size_t nc = (size_t)u->tc.n;

	u->words = tree_classes_words(&u->tc);
	u->rows = xcalloc(rows * u->words, sizeof(*u->rows));
	u->held = xcalloc(nc, sizeof(*u->held));
	u->last = xcalloc(nc, sizeof(*u->last));
	u->owner = xcalloc(nc, sizeof(*u->owner));
	u->owner_first = xcalloc(nc, sizeof(*u->owner_first));
	u->owner_last = xcalloc(nc, sizeof(*u->owner_last));
	u->first = xcalloc(nc, sizeof(*u->first));
	u->end = xcalloc(nc, sizeof(*u->end));
	u->reach = xcalloc(u->words, sizeof(*u->reach));
	u->owner_reach = xcalloc(parts, sizeof(*u->owner_reach));
	if (!u->rows || !u->held || !u->last || !u->owner ||
	    !u->owner_first || !u->owner_last || !u->first || !u->end ||
	    !u->reach || !u->owner_reach)
		return -ENOMEM;
	for (size_t c = 0; c < nc; c++)
		u->owner[c] = -1;
	return 0;
}

static int union_classes_of(struct union_classes *u, struct union_entry *e,
			    size_t n, struct tree_work *w)
{
	const struct tree_selector **sel;
	int ret;

	sel = xcalloc(n, sizeof(*sel));
	if (!sel)
		return -ENOMEM;
	for (size_t i = 0; i < n; i++)
		sel[i] = &e[i].op->selector;
	ret = tree_classes_init(&u->tc, sel, n, w);
	xfree(sel, n * sizeof(*sel));
	u->w = w;
	return ret;
}

/*
 * The block of a name the n entries at e start with, its sets of classes
 * made, its idle deletes left out and its parts numbered: how many
 * entries are left of it, *len how many it had.
 */
static int union_classes_block(struct union_classes *u, struct union_entry *e,
			       size_t n, size_t *len)
{
	int ret = 0;

	*len = union_run(e, n, true);
	for (size_t i = 0; !ret && !u->w->out && i < *len; i++)
		ret = tree_classes_reach(&u->tc, &e[i].op->selector,
					 union_row(u, i), u->w);
	if (ret)
		return ret;
	n = union_classes_drop_idle(u, e, *len);
	union_classes_parts(u, e, n);
	return (int)n;
}

/*
 * union_by_selectors() with each test decided on the classes of the
 * name's selectors: -E2BIG when they are more than TREE_CLASSES_MAX or
 * the work runs out, before any entry moves.
 */
static int union_by_classes(struct tree_work *w, struct union_entry *e,
			    size_t n, size_t *kept,
			    struct tree_union_clash *clash)
{
	size_t rows = union_longest_block(e, n), len, out = 0, plen;
	struct union_classes u = {};
	bool take;
	int ret, block;

	ret = union_classes_of(&u, e, n, w);
	if (ret)
		return ret;
	ret = union_classes_alloc(&u, rows, n);
	for (size_t at = 0; !ret && !w->out && at < n; at += len) {
		block = union_classes_block(&u, &e[at], n - at, &len);
		if (block < 0) {
			ret = block;
			break;
		}
		for (size_t p = 0; !ret && p < (size_t)block; p += plen) {
			plen = union_part_run(&e[at + p], (size_t)block - p);
			ret = union_classes_take(&u, &e[at + p], plen, p, &take,
						 clash);
			if (!ret && take) {
				memmove(&e[out], &e[at + p], plen * sizeof(*e));
				out += plen;
			}
		}
	}
	union_classes_free(&u, rows, n);
	*kept = out;
	return ret;
}

/*
 * The union of one name by its classes, and by its selectors where it
 * has more classes than TREE_CLASSES_MAX.
 */
static int union_of_name(struct tree_work *w, struct union_entry *e, size_t n,
			 size_t *kept, struct tree_union_clash *clash)
{
	int ret = union_by_classes(w, e, n, kept, clash);

	if (ret != -E2BIG || w->out)
		return ret;
	return union_by_selectors(w, e, n, kept, clash);
}

/*
 * The union of every name, in place: *n entries become those kept. A
 * name the limit stops at has its first entry in clash's a.
 */
static int union_of_sources(struct union_entry *e, size_t *n,
			    struct tree_union_clash *clash)
{
	struct tree_work w = { .left = TREE_UNION_MAX_WORK };
	size_t len, kept, out = 0;
	int ret;

	for (size_t at = 0; at < *n; at += len) {
		len = union_run(&e[at], *n - at, false);
		ret = union_of_name(&w, &e[at], len, &kept, clash);
		if (w.out) {
			*clash = (struct tree_union_clash){
				e[at].source, e[at].index, -1, -1,
			};
			return -E2BIG;
		}
		if (ret)
			return ret;
		memmove(&e[out], &e[at], kept * sizeof(*e));
		out += kept;
	}
	*n = out;
	return 0;
}

static void union_step(struct tree_union_plan *plan, int source, int index)
{
	plan->steps[plan->n_steps++] = (struct tree_union_step){
		source, index, plan->n_names,
	};
}

/*
 * What takes the tree from the block it holds of one name to the block
 * wanted: the rest of the wanted block when it starts with the held
 * one, and otherwise a delete of each add held, then the wanted block.
 * The deletes go from the newest add to the oldest. A node holds the
 * newest add that selects it, and a delete whose directive unloads
 * another payload than the one it holds stops its sync, so the first
 * delete to reach a node is the one of what it holds.
 */
static void union_steps_of_name(struct tree_union_plan *plan,
				const struct union_entry *held, size_t nh,
				const struct union_entry *want, size_t nw)
{
	size_t from = 0;

	if (union_starts_with(want, nw, held, nh)) {
		from = nh;
	} else {
		for (size_t i = nh; i-- > 0;) {
			if (!strcmp(held[i].op->op, "add"))
				union_step(plan, -1, held[i].index);
		}
	}
	for (size_t i = from; i < nw; i++)
		union_step(plan, want[i].source, want[i].index);
	plan->n_names++;
}

static void union_steps(struct tree_union_plan *plan,
			const struct union_entry *held, size_t nh,
			const struct union_entry *want, size_t nw)
{
	size_t h = 0, w = 0, lh, lw;
	int order;

	while (h < nh || w < nw) {
		lh = h < nh ? union_run(&held[h], nh - h, false) : 0;
		lw = w < nw ? union_run(&want[w], nw - w, false) : 0;
		order = !lh ? 1 : !lw ? -1 :
			strcmp(held[h].op->id, want[w].op->id);
		if (order < 0)
			lw = 0;
		else if (order > 0)
			lh = 0;
		union_steps_of_name(plan, &held[h], lh, &want[w], lw);
		h += lh;
		w += lw;
	}
}

size_t tree_union_plan_fits(const struct tree_union_plan *plan, size_t room)
{
	size_t n = 0;

	for (size_t i = 0; i < plan->n_steps; i++) {
		bool last = i + 1 == plan->n_steps ||
			    plan->steps[i + 1].name != plan->steps[i].name;

		if (i >= room)
			break;
		if (last)
			n = i + 1;
	}
	return n;
}

void tree_union_plan_free(struct tree_union_plan *plan)
{
	xfree(plan->steps, plan->cap * sizeof(*plan->steps));
	*plan = (struct tree_union_plan){};
}

int tree_union_plan(const struct tree_merge *merge,
		    const struct tree_publication *states,
		    const struct tree_publication *held,
		    struct tree_union_plan *plan,
		    struct tree_union_clash *clash)
{
	size_t nw = 0, nh = (size_t)held->n_operations, total;
	struct union_entry *e;
	int ret = 0;

	*plan = (struct tree_union_plan){};
	for (int k = 0; k < merge->n_sources; k++)
		nw += (size_t)states[k].n_operations;
	total = nw + nh;
	e = xcalloc(total + 1, sizeof(*e));
	plan->cap = total + 1;
	plan->steps = xcalloc(plan->cap, sizeof(*plan->steps));
	if (!e || !plan->steps)
		ret = -ENOMEM;
	nw = 0;
	for (int k = 0; !ret && k < merge->n_sources; k++) {
		int rank = 0;

		for (int j = 0; j < merge->n_sources; j++)
			rank += strcmp(merge->sources[j].tree_id,
				       merge->sources[k].tree_id) < 0;
		ret = union_entries(&states[k], k, rank, &e[nw]);
		nw += (size_t)states[k].n_operations;
	}
	if (!ret)
		ret = union_entries(held, -1, 0, &e[nw]);
	if (!ret) {
		qsort(e, nw, sizeof(*e), union_entry_compare);
		qsort(&e[nw], nh, sizeof(*e), union_entry_compare);
		ret = union_of_sources(e, &nw, clash);
	}
	if (!ret)
		union_steps(plan, &e[total - nh], nh, e, nw);
	xfree(e, (total + 1) * sizeof(*e));
	if (ret)
		tree_union_plan_free(plan);
	return ret;
}

/* What one parse fills; the scratch fields are cleared as they are taken. */
struct tree_merge_reader {
	const struct tree_publication	*pub;
	struct tree_merge		*merge;
	struct tree_merge_from		*from;
	int				n;
	struct json_field		*source_keys;
	struct json_field		*from_keys;
	const struct json_field		*from_key;
	struct tree_merge_source	source;
	struct tree_merge_from		op_from;
	__s64				seq;
};

static int tree_merge_take_source(void *ctx)
{
	struct tree_merge_reader *r = ctx;
	struct tree_merge *merge = r->merge;

	/* The ID, the endpoint and the cursor; the other two only past 0. */
	if (!r->source_keys[0].seen || !r->source_keys[1].seen ||
	    !r->source_keys[2].seen)
		return -EINVAL;
	if (merge->n_sources >= TREE_MERGE_MAX_SOURCES)
		return -E2BIG;
	merge->sources[merge->n_sources++] = r->source;
	r->source = (struct tree_merge_source){};
	return 0;
}

static int tree_merge_take_operation(void *ctx)
{
	struct tree_merge_reader *r = ctx;

	if (r->n >= r->pub->n_operations ||
	    r->seq != r->pub->operations[r->n].seq)
		return -EINVAL;
	if (r->from_key->seen &&
	    (!r->from_keys[0].seen || !r->from_keys[1].seen ||
	     !r->from_keys[2].seen || r->op_from.seq <= 0))
		return -EINVAL;
	r->from[r->n++] = r->op_from;
	r->op_from = (struct tree_merge_from){};
	r->seq = 0;
	return 0;
}

static int tree_merge_read(struct tree_merge_reader *r, const char *body,
			   size_t len)
{
	struct tree_merge_source *s = &r->source;
	struct tree_merge_from *f = &r->op_from;
	struct json_array source_sink = { tree_merge_take_source, r };
	struct json_array operation_sink = { tree_merge_take_operation, r };
	struct json_field source[] = {
		{ "tree_id", JSON_T_STRING, s->tree_id, sizeof(s->tree_id), 0,
		  NULL, 0 },
		{ "endpoint", JSON_T_STRING, s->endpoint, sizeof(s->endpoint),
		  0, NULL, 0 },
		{ "seq", JSON_T_INT, &s->seq, 0, 0, NULL, 0 },
		{ "history_root", JSON_T_STRING, s->history_root,
		  sizeof(s->history_root), 0, NULL, 0 },
		{ "manifest_digest", JSON_T_STRING, s->manifest_digest,
		  sizeof(s->manifest_digest), 0, NULL, 0 },
	};
	struct json_field merge[] = {
		{ "sources", JSON_T_ARRAY, &source_sink, 0, 0, source,
		  ARRAY_SIZE(source) },
	};
	struct json_field from[] = {
		{ "tree_id", JSON_T_STRING, f->tree_id, sizeof(f->tree_id), 0,
		  NULL, 0 },
		{ "seq", JSON_T_INT, &f->seq, 0, 0, NULL, 0 },
		{ "operation_digest", JSON_T_STRING, f->operation_digest,
		  sizeof(f->operation_digest), 0, NULL, 0 },
	};
	struct json_field operation[] = {
		{ "seq", JSON_T_INT, &r->seq, 0, 0, NULL, 0 },
		{ "from", JSON_T_OBJECT, NULL, 0, 0, from, ARRAY_SIZE(from) },
	};
	struct json_field root[] = {
		{ "merge", JSON_T_OBJECT, NULL, 0, 0, merge,
		  ARRAY_SIZE(merge) },
		{ "operations", JSON_T_ARRAY, &operation_sink, 0, 0,
		  operation, ARRAY_SIZE(operation) },
	};
	int ret;

	r->source_keys = source;
	r->from_keys = from;
	r->from_key = &operation[1];
	ret = json_parse(body, len, root, ARRAY_SIZE(root));
	r->source_keys = NULL;
	r->from_keys = NULL;
	r->from_key = NULL;
	if (ret)
		return ret;
	/* A "merge" names a source: a tree without one has no such key. */
	if (r->n != r->pub->n_operations ||
	    (root[0].seen && !r->merge->n_sources))
		return -EINVAL;
	return 0;
}

int tree_merge_parse(const char *body, size_t len,
		     const struct tree_publication *pub,
		     struct tree_merge *merge, struct tree_merge_from *from)
{
	struct tree_merge_reader *r;
	int ret;

	if (!body || len > JSON_MAX_BYTES)
		return -EINVAL;
	*merge = (struct tree_merge){};
	r = xcalloc(1, sizeof(*r));
	if (!r)
		return -ENOMEM;
	r->pub = pub;
	r->merge = merge;
	r->from = from;
	ret = tree_merge_read(r, body, len);
	xfree(r, sizeof(*r));
	if (!ret)
		ret = tree_merge_check(pub, merge, from);
	return ret && ret != -ENOMEM ? -EINVAL : ret;
}

void tree_merge_emit(struct json_emit *e, const struct tree_merge *merge)
{
	if (!merge->n_sources)
		return;
	json_obj_open_key(e, "merge");
	json_arr_open(e, "sources");
	for (int i = 0; i < merge->n_sources; i++) {
		const struct tree_merge_source *s = &merge->sources[i];

		json_obj_open(e);
		json_kv_string(e, "tree_id", s->tree_id);
		json_kv_string(e, "endpoint", s->endpoint);
		json_kv_int(e, "seq", s->seq);
		if (s->seq) {
			json_kv_string(e, "history_root", s->history_root);
			json_kv_string(e, "manifest_digest",
				       s->manifest_digest);
		}
		json_obj_close(e);
	}
	json_arr_close(e);
	json_obj_close(e);
}

void tree_merge_emit_from(struct json_emit *e,
			  const struct tree_merge_from *from)
{
	if (!from->seq)
		return;
	json_obj_open_key(e, "from");
	json_kv_string(e, "tree_id", from->tree_id);
	json_kv_int(e, "seq", from->seq);
	json_kv_string(e, "operation_digest", from->operation_digest);
	json_obj_close(e);
}
