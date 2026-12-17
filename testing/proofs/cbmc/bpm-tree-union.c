// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The steps union_by_classes() of tools/shirudo-build/tree-merge.c takes
 * on the classes of one upatch, against the definitions of
 * testing/proofs/lean4/Shirudo/TreeClass.lean they follow, on LEN
 * operations, each an add or a delete of a payload that reaches any set
 * of CLASSES classes: union_classes_drop_idle() keeps what dropB keeps,
 * union_classes_parts() cuts where partsFromB cuts, and
 * union_classes_take(), run on parts one after another as
 * unionBlocksB runs heldB, takes, skips or refuses each as heldB does,
 * naming in a refusal an operation of the first part taken that meets
 * the part and one of the part, which reach a class both.
 * bpm-tree-classes proves the classes; what joins the steps, the
 * tree_merge unit cases and the tree-union fuzz target run.
 */

#define MALLOC_INTERNAL
#define STRING_INTERNAL

#include "proof.h"
#include "../../../tools/shirudo-build/tree-merge.c"
#include "../../../util/malloc.c"
#include "../../../util/string.c"

/*
 * Four classes: an operation reaches any set of them, so that fewer
 * classes are these with some reached by none.
 */
#define CLASSES		4

#if LEN > 5
#error "the harness holds five operations"
#endif

static bool has_class(__u64 row, int c)
{
	return row >> c & 1;
}

static bool is_add(const struct union_entry *e)
{
	return e->op->op[0] == 'a';
}

/*
 * holds of TreeUnion on a class: the payload's byte the last of the n
 * entries at e, with their rows, that reaches c leaves; 0 for none.
 */
static char model_holds(const struct union_entry *e, const __u64 *rows,
			int n, int c)
{
	char held = 0;

	for (int i = 0; i < LEN; i++)
		if (i < n && has_class(rows[i], c))
			held = is_add(&e[i]) ?
			       e[i].op->artifact.payload_sha256[0] : 0;
	return held;
}

/*
 * dropB: a delete is left out when no class it reaches holds anything
 * after the operations kept before it.
 */
static void drop_holds(struct union_classes *u, const struct union_entry *in,
		       const __u64 *rows)
{
	struct union_entry e[LEN], kept[LEN];
	__u64 kept_rows[LEN];
	size_t out;
	int n = 0;

	for (int i = 0; i < LEN; i++) {
		e[i] = in[i];
		u->rows[i] = rows[i];
	}
	out = union_classes_drop_idle(u, e, LEN);
	for (int i = 0; i < LEN; i++) {
		bool idle = !is_add(&in[i]);

		for (int c = 0; c < CLASSES; c++)
			idle &= !has_class(rows[i], c) ||
				!model_holds(kept, kept_rows, n, c);
		if (idle)
			continue;
		kept[n] = in[i];
		kept_rows[n++] = rows[i];
	}
	__CPROVER_assert(out == (size_t)n, "dropB keeps as many");
	for (int i = 0; i < LEN; i++)
		if (i < n)
			__CPROVER_assert(e[i].index == kept[i].index &&
					 u->rows[i] == kept_rows[i],
					 "the operations dropB keeps, with "
					 "their classes");
}

/*
 * partsFromB: a part ends with an operation when no class is reached by
 * one of the part up to it and by one after it.
 */
static void parts_hold(struct union_classes *u, const struct union_entry *in,
		       const __u64 *rows)
{
	struct union_entry e[LEN];
	int part = 0, start = 0;

	for (int i = 0; i < LEN; i++) {
		e[i] = in[i];
		u->rows[i] = rows[i];
	}
	union_classes_parts(u, e, LEN);
	for (int i = 0; i < LEN; i++) {
		bool apart = true;

		__CPROVER_assert(e[i].part == part, "the part of partsFromB");
		for (int j = 0; j < LEN; j++)
			for (int k = 0; k < LEN; k++)
				if (j >= start && j <= i && k > i)
					apart &= !(rows[j] & rows[k]);
		if (apart) {
			part++;
			start = i + 1;
		}
	}
}

/* The parts the harness cuts: part a is the entries from start[a] on. */
struct parts {
	int	start[LEN + 1];
	int	n;
};

static bool in_part(const struct parts *p, int a, int i)
{
	return i >= p->start[a] && i < p->start[a + 1];
}

static bool model_apart(const struct parts *p, int a, int b,
			const __u64 *rows)
{
	bool apart = true;

	for (int i = 0; i < LEN; i++)
		for (int j = 0; j < LEN; j++)
			if (in_part(p, a, i) && in_part(p, b, j))
				apart &= !(rows[i] & rows[j]);
	return apart;
}

/* sameB: the parts reach the same classes and leave each the same. */
static bool model_same(const struct parts *p, int a, int b,
		       const struct union_entry *in, const __u64 *rows)
{
	bool same = true;

	for (int c = 0; c < CLASSES; c++) {
		bool meets_a = false, meets_b = false;
		char holds_a = 0, holds_b = 0;

		for (int i = 0; i < LEN; i++) {
			char leaves;

			if (!has_class(rows[i], c))
				continue;
			leaves = is_add(&in[i]) ?
				 in[i].op->artifact.payload_sha256[0] : 0;
			if (in_part(p, a, i)) {
				meets_a = true;
				holds_a = leaves;
			}
			if (in_part(p, b, i)) {
				meets_b = true;
				holds_b = leaves;
			}
		}
		same &= meets_a == meets_b && holds_a == holds_b;
	}
	return same;
}

/* heldB of part b against the parts taken: 1 held, 0 not, -1 refused. */
static int model_held(const struct parts *p, const int *taken, int n_taken,
		      int b, const struct union_entry *in, const __u64 *rows)
{
	for (int k = 0; k < LEN; k++) {
		if (k >= n_taken || model_apart(p, taken[k], b, rows))
			continue;
		return model_same(p, taken[k], b, in, rows) ? 1 : -1;
	}
	return 0;
}

/* The part of the operation at index, -1 for none. */
static int part_of(const struct parts *p, int index)
{
	int part = -1;

	for (int a = 0; a < LEN; a++)
		if (a < p->n && in_part(p, a, index))
			part = a;
	return part;
}

static void clash_holds(const struct parts *p, const int *taken,
			int n_taken, int b, const __u64 *rows,
			const struct tree_union_clash *clash)
{
	int a = -1;

	for (int k = LEN - 1; k >= 0; k--)
		if (k < n_taken && !model_apart(p, taken[k], b, rows))
			a = taken[k];
	__CPROVER_assert(clash->index_a >= 0 && clash->index_a < LEN &&
			 clash->index_b >= 0 && clash->index_b < LEN,
			 "a refusal names two operations");
	if (clash->index_a < 0 || clash->index_a >= LEN ||
	    clash->index_b < 0 || clash->index_b >= LEN)
		return;
	__CPROVER_assert(part_of(p, clash->index_a) == a &&
			 part_of(p, clash->index_b) == b &&
			 (rows[clash->index_a] & rows[clash->index_b]),
			 "of the first part taken that meets the part and of "
			 "the part, which reach a class both");
}

/* unionBlocksB: each part in turn, against the parts taken before it. */
static void take_holds(struct union_classes *u, const struct union_entry *in,
		       const __u64 *rows)
{
	struct tree_union_clash clash;
	int taken[LEN], n_taken = 0;
	struct parts p;
	bool take, cut[LEN];

	p.n = 0;
	for (int i = 0; i < LEN; i++) {
		u->rows[i] = rows[i];
		if (!i || cut[i])
			p.start[p.n++] = i;
	}
	p.start[p.n] = LEN;
	for (int b = 0; b < LEN; b++) {
		int len, held, ret;

		if (b >= p.n)
			break;
		len = p.start[b + 1] - p.start[b];
		ret = union_classes_take(u, &in[p.start[b]], (size_t)len,
					 (size_t)p.start[b], &take, &clash);
		held = model_held(&p, taken, n_taken, b, in, rows);
		if (held < 0) {
			__CPROVER_assert(ret == -EEXIST, "heldB refuses");
			if (ret == -EEXIST)
				clash_holds(&p, taken, n_taken, b, rows, &clash);
			return;
		}
		__CPROVER_assert(!ret && take == !held,
				 "heldB takes or holds already");
		if (take)
			taken[n_taken++] = b;
	}
}

void harness(void)
{
	/*
	 * Each operation an object of its own: a pointer into one array of
	 * them, at a place CBMC does not know, reads from all of them.
	 */
	struct tree_operation op0, op1, op2, op3, op4;
	struct tree_operation *ops[5] = { &op0, &op1, &op2, &op3, &op4 };
	struct tree_work w = { .left = TREE_UNION_MAX_WORK };
	struct union_ref owner_first[CLASSES], owner_last[CLASSES];
	struct union_ref first[CLASSES], end[CLASSES];
	__u64 rows[LEN], u_rows[LEN], reach;
	int owner[CLASSES], owner_reach[LEN];
	struct union_entry in[LEN];
	struct union_classes u = {};
	size_t last[CLASSES];
	bool held[CLASSES];
	bool add[LEN];
	int step;

	for (int i = 0; i < LEN; i++) {
		if (add[i])
			memcpy(ops[i]->op, "add", sizeof("add"));
		else
			memcpy(ops[i]->op, "delete", sizeof("delete"));
		__CPROVER_assume(ops[i]->artifact.payload_sha256[0] &&
				 !ops[i]->artifact.payload_sha256[1]);
		__CPROVER_assume(!(rows[i] >> CLASSES));
		in[i] = (struct union_entry){ .op = ops[i], .index = i };
	}
	u.tc.n = CLASSES;
	u.w = &w;
	u.words = 1;
	u.rows = u_rows;
	u.held = held;
	u.last = last;
	u.owner = owner;
	u.owner_first = owner_first;
	u.owner_last = owner_last;
	u.first = first;
	u.end = end;
	u.reach = &reach;
	u.owner_reach = owner_reach;
	for (int c = 0; c < CLASSES; c++)
		owner[c] = -1;
	__CPROVER_assume(step >= 0 && step <= 2);
	if (step == 0)
		drop_holds(&u, in, rows);
	else if (step == 1)
		parts_hold(&u, in, rows);
	else
		take_holds(&u, in, rows);
	__CPROVER_assert(!w.out, "the work does not run out");
}
