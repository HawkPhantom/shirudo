// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdint.h>

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "hex.h"
#include "json.h"
#include "malloc.h"
#include "tools/shirudo-build/tree-snapshot.h"
#include "unit.h"

#define DIGEST "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

static void set(char *dst, size_t cap, const char *src)
{
	ASSERT_TRUE(strscpy(dst, src, cap) >= 0);
}

/* The next operation of pub, kind of upatch id, for publish() to add. */
static struct tree_operation *operation(struct tree_publication *pub,
					const char *kind, const char *id)
{
	struct tree_operation *op = xcalloc(1, sizeof(*op));

	ASSERT_TRUE(op);
	op->seq = ++pub->head_seq;
	set(op->op, sizeof(op->op), kind);
	set(op->id, sizeof(op->id), id);
	set(op->artifact.repository, sizeof(op->artifact.repository),
	    "oci://registry.example/t");
	set(op->artifact.manifest_digest, sizeof(op->artifact.manifest_digest),
	    DIGEST);
	set(op->artifact.layer_digest, sizeof(op->artifact.layer_digest),
	    DIGEST);
	set(op->artifact.payload_sha256, sizeof(op->artifact.payload_sha256),
	    DIGEST);
	return op;
}

static void publish(struct tree_publication *pub, struct tree_operation *op)
{
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_publication_append(pub, op), 0);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/* The next operation of pub: kind of upatch id, at site unless NULL. */
static void then(struct tree_publication *pub, const char *kind,
		 const char *id, const char *site)
{
	struct tree_operation *op = operation(pub, kind, id);
	struct tree_selector_kv *label;

	if (site) {
		ASSERT_EQ(tree_selector_kv_add(&op->selector.labels,
					       &op->selector.n_labels,
					       TREE_MAX_LABELS, &label), 0);
		set(label->key, sizeof(label->key), "site");
		label->n_values = 1;
		set(label->values[0], sizeof(label->values[0]), site);
	}
	publish(pub, op);
}

/* A string as long as a tree takes one, told from the others by n. */
static void longest(char dst[TREE_STRING_MAX], int n)
{
	memset(dst, 'v', TREE_STRING_MAX - 1);
	dst[0] = (char)('a' + n / 26);
	dst[1] = (char)('a' + n % 26);
	dst[TREE_STRING_MAX - 1] = '\0';
}

/* An add of id to pub whose selector names every label it can. */
static void then_wide(struct tree_publication *pub, const char *id)
{
	struct tree_operation *op = operation(pub, "add", id);
	struct tree_selector_kv *label;

	for (int i = 0; i < TREE_MAX_LABELS; i++) {
		ASSERT_EQ(tree_selector_kv_add(&op->selector.labels,
					       &op->selector.n_labels,
					       TREE_MAX_LABELS, &label), 0);
		longest(label->key, i);
		label->n_values = TREE_MAX_SELECTOR_VALUES;
		for (int v = 0; v < TREE_MAX_SELECTOR_VALUES; v++)
			longest(label->values[v], v);
	}
	publish(pub, op);
}

static void tree_start(struct tree_publication *pub)
{
	*pub = (struct tree_publication){ .schema = 1, .generation = 1 };
	set(pub->tree_id, sizeof(pub->tree_id), "t");
}

/* The segment after sealed, as bpm tree append starts it. */
static void segment_after(const struct tree_publication *sealed,
			  struct tree_publication *pub)
{
	__u8 root[32];

	tree_start(pub);
	pub->base_seq = sealed->head_seq;
	pub->head_seq = sealed->head_seq;
	set(pub->segment_manifest_digest, sizeof(pub->segment_manifest_digest),
	    DIGEST);
	ASSERT_EQ(tree_history_at(sealed, sealed->head_seq, root), 0);
	hex_encode(root, sizeof(root), pub->history_root);
}

/* "1:add:a 3:delete:a" for the operations snap holds. */
static const char *held_ops(const struct tree_publication *snap)
{
	static char text[512];
	size_t len = 0;

	text[0] = '\0';
	for (int i = 0; i < snap->n_operations; i++) {
		const struct tree_operation *op = &snap->operations[i];
		int n = strsprintf(text + len, sizeof(text) - len,
				   "%s%lld:%s:%s", i ? " " : "",
				   (long long)op->seq, op->op, op->id);

		ASSERT_TRUE(n >= 0);
		len += (size_t)n;
	}
	return text;
}

static void a_snapshot_keeps_the_adds_no_delete_took_back(void)
{
	struct tree_publication first, snap;
	__u8 root[32];
	char hex[65];

	tree_start(&first);
	tree_start(&snap);
	then(&first, "add", "a", "x");
	then(&first, "add", "b", NULL);
	then(&first, "delete", "a", NULL);
	then(&first, "add", "c", "x");
	EXPECT_EQ(tree_snapshot_count(&snap, &first), 2);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &first, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "2:add:b 4:add:c");
	EXPECT_EQ(snap.base_seq, 4);
	EXPECT_EQ(snap.head_seq, 4);
	ASSERT_EQ(tree_history_at(&first, 4, root), 0);
	hex_encode(root, sizeof(root), hex);
	EXPECT_STREQ(snap.history_root, hex);
	EXPECT_EQ(tree_snapshot_verify(&snap, NULL), 0);
	EXPECT_STREQ(snap.operations[1].operation_digest,
		     first.operations[3].operation_digest);
	tree_publication_free(&snap);
	tree_publication_free(&first);
}

/*
 * A node at site x that applied every operation has a unloaded, so one
 * that applies the snapshot has to meet the delete as well.
 */
static void a_delete_of_some_nodes_stays_with_its_add(void)
{
	struct tree_publication first, second, third, snap;

	tree_start(&first);
	tree_start(&snap);
	then(&first, "add", "a", NULL);
	then(&first, "delete", "a", "x");
	then(&first, "delete", "b", NULL);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &first, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "1:add:a 2:delete:a");

	/* An add after the delete reaches site x again. */
	segment_after(&first, &second);
	then(&second, "add", "a", "x");
	EXPECT_EQ(tree_snapshot_count(&snap, &second), 3);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &second, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "1:add:a 2:delete:a 4:add:a");

	/* A delete of every node takes both adds, and then every delete. */
	segment_after(&second, &third);
	then(&third, "delete", "a", NULL);
	then(&third, "add", "c", NULL);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &third, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "6:add:c");
	EXPECT_EQ(snap.base_seq, 6);
	EXPECT_EQ(tree_snapshot_verify(&snap, NULL), 0);
	tree_publication_free(&snap);
	tree_publication_free(&third);
	tree_publication_free(&second);
	tree_publication_free(&first);
}

static void a_snapshot_advances_only_over_the_segment_at_its_seq(void)
{
	struct tree_publication first, second, other, snap;

	tree_start(&first);
	tree_start(&snap);
	then(&first, "add", "a", NULL);
	segment_after(&first, &second);
	then(&second, "add", "b", NULL);
	EXPECT_EQ(tree_snapshot_count(&snap, &second), -EINVAL);
	EXPECT_EQ(tree_snapshot_advance(&snap, NULL, &second, NULL), -EINVAL);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &first, NULL), 0);
	EXPECT_EQ(tree_snapshot_advance(&snap, NULL, &first, NULL), -EINVAL);
	tree_start(&other);
	set(other.tree_id, sizeof(other.tree_id), "u");
	other.base_seq = 1;
	other.head_seq = 1;
	EXPECT_EQ(tree_snapshot_advance(&snap, NULL, &other, NULL), -EINVAL);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &second, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "1:add:a 2:add:b");
	tree_publication_free(&snap);
	tree_publication_free(&second);
	tree_publication_free(&first);
}

/*
 * The segment a reference names is not sealed and holds any number of
 * operations, none included. A snapshot advanced over it is the one at
 * the tree's head, as a single segment of every operation gives it.
 */
static void a_snapshot_advances_over_a_segment_not_sealed(void)
{
	struct tree_publication first, current, whole, snap, at_head;
	__u8 root[32];
	char hex[65];

	tree_start(&first);
	tree_start(&snap);
	then(&first, "add", "a", "x");
	then(&first, "add", "b", NULL);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &first, NULL), 0);

	/* Just started, it leaves the snapshot it names as it is. */
	segment_after(&first, &current);
	EXPECT_EQ(tree_snapshot_count(&snap, &current), 2);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &current, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "1:add:a 2:add:b");
	EXPECT_EQ(snap.base_seq, 2);
	EXPECT_STREQ(snap.history_root, current.history_root);

	then(&current, "delete", "a", NULL);
	then(&current, "add", "c", NULL);
	EXPECT_EQ(tree_snapshot_count(&snap, &current), 2);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &current, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "2:add:b 4:add:c");
	EXPECT_EQ(snap.base_seq, 4);
	EXPECT_EQ(snap.head_seq, 4);
	ASSERT_EQ(tree_history_at(&current, 4, root), 0);
	hex_encode(root, sizeof(root), hex);
	EXPECT_STREQ(snap.history_root, hex);
	EXPECT_EQ(tree_snapshot_verify(&snap, NULL), 0);

	tree_start(&whole);
	tree_start(&at_head);
	then(&whole, "add", "a", "x");
	then(&whole, "add", "b", NULL);
	then(&whole, "delete", "a", NULL);
	then(&whole, "add", "c", NULL);
	ASSERT_EQ(tree_snapshot_advance(&at_head, NULL, &whole, NULL), 0);
	EXPECT_STREQ(held_ops(&at_head), "2:add:b 4:add:c");
	EXPECT_STREQ(at_head.history_root, snap.history_root);
	EXPECT_STREQ(at_head.operations[1].operation_digest,
		     snap.operations[1].operation_digest);
	tree_publication_free(&at_head);
	tree_publication_free(&whole);
	tree_publication_free(&snap);
	tree_publication_free(&current);
	tree_publication_free(&first);
}

/* Past the limit a snapshot stays as it was, and a delete makes room. */
static void a_snapshot_holds_no_more_than_its_limit(void)
{
	struct tree_publication segment, next, snap;
	__s64 seq = 0;

	tree_start(&snap);
	while (seq < TREE_MAX_LIVE_OPS) {
		tree_start(&segment);
		segment.base_seq = seq;
		segment.head_seq = seq;
		if (seq) {
			set(segment.segment_manifest_digest,
			    sizeof(segment.segment_manifest_digest), DIGEST);
			set(segment.history_root, sizeof(segment.history_root),
			    snap.history_root);
		}
		for (int i = 0; i < TREE_MAX_OPS; i++)
			then(&segment, "add", "a", "x");
		ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &segment, NULL), 0);
		seq = segment.head_seq;
		tree_publication_free(&segment);
	}
	ASSERT_EQ(snap.n_operations, TREE_MAX_LIVE_OPS);

	tree_start(&next);
	next.base_seq = seq;
	next.head_seq = seq;
	set(next.segment_manifest_digest, sizeof(next.segment_manifest_digest),
	    DIGEST);
	set(next.history_root, sizeof(next.history_root), snap.history_root);
	then(&next, "add", "b", NULL);
	EXPECT_EQ(tree_snapshot_count(&snap, &next), TREE_MAX_LIVE_OPS + 1);
	EXPECT_EQ(tree_snapshot_advance(&snap, NULL, &next, NULL), -E2BIG);
	EXPECT_EQ(snap.n_operations, TREE_MAX_LIVE_OPS);
	EXPECT_EQ(snap.base_seq, seq);
	then(&next, "delete", "a", "x");
	EXPECT_EQ(tree_snapshot_count(&snap, &next), 1);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &next, NULL), 0);
	EXPECT_STREQ(held_ops(&snap), "4097:add:b");
	tree_publication_free(&snap);
	tree_publication_free(&next);
}

/*
 * Operations with long selectors fill the document a reader takes long
 * before the snapshot holds as many as it may.
 */
static void a_snapshot_fits_while_a_reader_takes_its_document(void)
{
	struct tree_publication segment, shorter, next, snap;
	size_t len;
	char *doc;
	int ret;

	tree_start(&snap);
	tree_start(&segment);
	do {
		then_wide(&segment, "a");
		ret = tree_snapshot_fits(&snap, NULL, &segment, NULL);
	} while (!ret && segment.n_operations < TREE_MAX_OPS);
	ASSERT_EQ(ret, -E2BIG);
	ASSERT_TRUE(segment.n_operations > 1);
	EXPECT_EQ(tree_snapshot_count(&snap, &segment), segment.n_operations);
	EXPECT_EQ(snap.n_operations, 0);
	EXPECT_EQ(snap.base_seq, 0);

	tree_start(&shorter);
	while (shorter.n_operations < segment.n_operations - 1)
		then_wide(&shorter, "a");
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &shorter, NULL), 0);
	ASSERT_EQ(tree_snapshot_emit(&snap, NULL, &doc, &len), 0);
	EXPECT_TRUE(len <= JSON_MAX_BYTES);
	xfree(doc, len);
	tree_publication_free(&snap);

	tree_start(&snap);
	ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &segment, NULL), 0);
	EXPECT_EQ(tree_snapshot_emit(&snap, NULL, &doc, &len), -E2BIG);
	segment_after(&segment, &next);
	then_wide(&next, "b");
	EXPECT_EQ(tree_snapshot_fits(&snap, NULL, &next, NULL), -E2BIG);
	then(&next, "delete", "a", NULL);
	EXPECT_EQ(tree_snapshot_fits(&snap, NULL, &next, NULL), 0);
	EXPECT_EQ(snap.n_operations, segment.n_operations);
	tree_publication_free(&snap);
	tree_publication_free(&next);
	tree_publication_free(&shorter);
	tree_publication_free(&segment);
}

/*
 * Every run of up to RUN_MAX adds and deletes over two upatches and the
 * selectors of the sites x and y. Three nodes stand for every node there
 * is: one at each site and one at neither.
 */
enum {
	SITE_X = 1,
	SITE_Y = 2,
	SITES_ANY = 0,
	N_SITES = 4,
	N_NODES = 3,
	N_STEPS = 10,
	RUN_MAX = 4,
};

struct step {
	bool	add;
	int	upatch;
	int	sites;
};

static const char *const upatch_ids[] = { "a", "b" };
static const int node_sites[N_NODES] = { SITE_X, SITE_Y, SITES_ANY };

/* Upatch a at every selector, upatch b at the selector of every node. */
static struct step step_of(int n)
{
	if (n < 2 * N_SITES)
		return (struct step){ .add = n < N_SITES, .sites = n % N_SITES };
	return (struct step){ .add = n == 2 * N_SITES, .upatch = 1 };
}

static void then_step(struct tree_publication *pub, struct step step)
{
	struct tree_operation *op = operation(pub, step.add ? "add" : "delete",
					      upatch_ids[step.upatch]);
	struct tree_selector_kv *label;

	if (step.sites) {
		ASSERT_EQ(tree_selector_kv_add(&op->selector.labels,
					       &op->selector.n_labels,
					       TREE_MAX_LABELS, &label), 0);
		set(label->key, sizeof(label->key), "site");
		if (step.sites & SITE_X)
			set(label->values[label->n_values++],
			    sizeof(label->values[0]), "x");
		if (step.sites & SITE_Y)
			set(label->values[label->n_values++],
			    sizeof(label->values[0]), "y");
	}
	publish(pub, op);
}

static bool step_selects(struct step step, int node)
{
	return !step.sites || (step.sites & node_sites[node]);
}

/* What a node has loaded after it applied the steps kept, in order. */
static int loaded_after(const struct step *steps, const bool *kept, int n,
			int node)
{
	int loaded = 0;

	for (int i = 0; i < n; i++) {
		if (!kept[i] || !step_selects(steps[i], node))
			continue;
		if (steps[i].add)
			loaded |= 1 << steps[i].upatch;
		else
			loaded &= ~(1 << steps[i].upatch);
	}
	return loaded;
}

static bool sites_cover(int outer, int inner)
{
	return !outer || (inner && !(inner & ~outer));
}

/* The rule of the format page, step by step. */
static void expected_kept(const struct step *steps, int n, bool *kept)
{
	for (int i = 0; i < n; i++) {
		kept[i] = steps[i].add;
		for (int j = i + 1; kept[i] && j < n; j++) {
			if (!steps[j].add && steps[j].upatch == steps[i].upatch &&
			    sites_cover(steps[j].sites, steps[i].sites))
				kept[i] = false;
		}
	}
	for (int i = 0; i < n; i++) {
		for (int j = 0; !steps[i].add && j < i; j++) {
			if (kept[j] && steps[j].add &&
			    steps[j].upatch == steps[i].upatch)
				kept[i] = true;
		}
	}
}

/*
 * The snapshot of the steps, sealed after each step whose bit cuts has,
 * holds exactly the steps kept.
 */
static void snapshot_holds(const struct step *steps, int n, __u32 cuts,
			   const bool *kept)
{
	struct tree_publication segment, next, snap;
	int at = 0;

	tree_start(&segment);
	tree_start(&snap);
	for (int i = 0; i < n; i++) {
		then_step(&segment, steps[i]);
		if (i + 1 < n && !(cuts & (1U << i)))
			continue;
		ASSERT_EQ(tree_snapshot_count(&snap, &segment) >= 0, 1);
		ASSERT_EQ(tree_snapshot_advance(&snap, NULL, &segment, NULL), 0);
		segment_after(&segment, &next);
		tree_publication_free(&segment);
		segment = next;
	}
	for (int i = 0; i < n; i++) {
		if (!kept[i])
			continue;
		ASSERT_TRUE(at < snap.n_operations);
		ASSERT_EQ(snap.operations[at++].seq, i + 1);
	}
	ASSERT_EQ(snap.n_operations, at);
	ASSERT_EQ(snap.base_seq, n);
	ASSERT_EQ(tree_snapshot_verify(&snap, NULL), 0);
	tree_publication_free(&snap);
	tree_publication_free(&segment);
}

static void run_holds(const struct step *steps, int n)
{
	__u32 every = (1U << (n - 1)) - 1;
	bool kept[RUN_MAX], all[RUN_MAX];

	for (int i = 0; i < n; i++)
		all[i] = true;
	expected_kept(steps, n, kept);
	for (int node = 0; node < N_NODES; node++)
		ASSERT_EQ(loaded_after(steps, kept, n, node),
			  loaded_after(steps, all, n, node));
	/* The longest runs take a minute with every way to seal them. */
	if (n == RUN_MAX) {
		snapshot_holds(steps, n, 0, kept);
		snapshot_holds(steps, n, every, kept);
		return;
	}
	for (__u32 cuts = 0; cuts <= every; cuts++)
		snapshot_holds(steps, n, cuts, kept);
}

static void runs_hold(struct step *steps, int n, int len)
{
	if (n == len) {
		run_holds(steps, n);
		return;
	}
	for (int s = 0; s < N_STEPS; s++) {
		steps[n] = step_of(s);
		runs_hold(steps, n + 1, len);
	}
}

static void a_node_loads_from_a_snapshot_what_it_loads_from_every_operation(void)
{
	struct step steps[RUN_MAX];

	for (int len = 1; len <= RUN_MAX; len++)
		runs_hold(steps, 0, len);
}

/* The fixes of the operation at seq, one advisory named for the seq. */
static void fixes_of(struct bpm_fixes *fixes, __s64 seq)
{
	*fixes = (struct bpm_fixes){ .n = 1 };
	ASSERT_TRUE(strsprintf(fixes->ids[0], sizeof(fixes->ids[0]),
			       "CVE-2026-%lld", (long long)seq) >= 0);
}

/* The document names the advisory of seq 4 as the fixes of an operation. */
static bool strstr_fixes(const char *doc, size_t len)
{
	static const char want[] = "\"fixes\":[\"CVE-2026-4\"]";
	size_t n = sizeof(want) - 1;

	for (size_t i = 0; i + n <= len; i++) {
		if (!memcmp(doc + i, want, n))
			return true;
	}
	return false;
}

static void a_snapshot_keeps_the_fixes_of_the_operations_it_keeps(void)
{
	struct bpm_fixes *held = xcalloc(TREE_MAX_LIVE_OPS, sizeof(*held));
	struct tree_publication first, second, snap, back;
	struct bpm_fixes of_first[4], of_second[1] = {};
	size_t len;
	char *doc;

	ASSERT_TRUE(held);
	tree_start(&first);
	tree_start(&snap);
	then(&first, "add", "a", NULL);
	then(&first, "add", "b", NULL);
	then(&first, "delete", "a", NULL);
	then(&first, "add", "c", NULL);
	for (int i = 0; i < 4; i++)
		fixes_of(&of_first[i], i + 1);
	of_first[2].n = 0;
	ASSERT_EQ(tree_snapshot_advance(&snap, held, &first, of_first), 0);
	EXPECT_STREQ(held_ops(&snap), "2:add:b 4:add:c");
	EXPECT_STREQ(held[0].ids[0], "CVE-2026-2");
	EXPECT_STREQ(held[1].ids[0], "CVE-2026-4");

	/* The fixes move with their operation when one before it goes. */
	segment_after(&first, &second);
	then(&second, "delete", "b", NULL);
	EXPECT_EQ(tree_snapshot_fits(&snap, held, &second, of_second), 0);
	ASSERT_EQ(tree_snapshot_advance(&snap, held, &second, of_second), 0);
	EXPECT_STREQ(held_ops(&snap), "4:add:c");
	EXPECT_EQ(held[0].n, 1);
	EXPECT_STREQ(held[0].ids[0], "CVE-2026-4");

	/* A node's parser reads past the key. */
	ASSERT_EQ(tree_snapshot_emit_fixes(&snap, held, &doc, &len), 0);
	EXPECT_TRUE(strstr_fixes(doc, len));
	ASSERT_EQ(tree_snapshot_parse(doc, len, &back), 0);
	EXPECT_EQ(back.n_operations, 1);
	EXPECT_STREQ(back.operations[0].operation_digest,
		     snap.operations[0].operation_digest);
	xfree(doc, len);
	tree_publication_free(&back);
	tree_publication_free(&snap);
	tree_publication_free(&second);
	tree_publication_free(&first);
	xfree(held, TREE_MAX_LIVE_OPS * sizeof(*held));
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_snapshot_keeps_the_adds_no_delete_took_back),
	UNIT_CASE(a_delete_of_some_nodes_stays_with_its_add),
	UNIT_CASE(a_snapshot_advances_only_over_the_segment_at_its_seq),
	UNIT_CASE(a_snapshot_advances_over_a_segment_not_sealed),
	UNIT_CASE(a_snapshot_holds_no_more_than_its_limit),
	UNIT_CASE(a_snapshot_fits_while_a_reader_takes_its_document),
	UNIT_CASE(a_snapshot_keeps_the_fixes_of_the_operations_it_keeps),
	UNIT_CASE(a_node_loads_from_a_snapshot_what_it_loads_from_every_operation),
	{}
};

UNIT_SUITE(tree_snapshot, cases);
