// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdint.h>

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "json.h"
#include "malloc.h"
#include "tools/shirudo-build/tree-merge.h"
#include "unit.h"

#define DIGEST "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define ROOT "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define A "oci://registry.example/a"
#define B "oci://registry.example/b"
#define N_OPS 3

/* Tree c with three operations, copies of a's 1, b's 1 and a's 2. */
struct merged {
	struct tree_publication	pub;
	struct tree_merge	merge;
	struct tree_merge_from	from[N_OPS];
	/* Written in place of the "merge" key, unless NULL. */
	const char		*raw_merge;
	/* Written in place of the first operation's "from", unless NULL. */
	const char		*raw_from;
};

static void set(char *dst, size_t cap, const char *src)
{
	ASSERT_TRUE(strscpy(dst, src, cap) >= 0);
}

static void append(struct tree_publication *pub, __s64 seq)
{
	struct tree_operation *op = xcalloc(1, sizeof(*op));

	ASSERT_TRUE(op);
	op->seq = seq;
	set(op->op, sizeof(op->op), "add");
	set(op->id, sizeof(op->id), "t");
	set(op->artifact.repository, sizeof(op->artifact.repository), A);
	set(op->artifact.manifest_digest, sizeof(op->artifact.manifest_digest),
	    DIGEST);
	set(op->artifact.layer_digest, sizeof(op->artifact.layer_digest),
	    DIGEST);
	set(op->artifact.payload_sha256, sizeof(op->artifact.payload_sha256),
	    DIGEST);
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_publication_append(pub, op), 0);
	pub->head_seq = seq;
	xfree(op, sizeof(*op));
}

static void copy_of(struct tree_merge_from *from, const char *tree_id,
		    __s64 seq)
{
	set(from->tree_id, sizeof(from->tree_id), tree_id);
	set(from->operation_digest, sizeof(from->operation_digest), DIGEST);
	from->seq = seq;
}

static void cursor_at(struct tree_merge_source *s, __s64 seq)
{
	s->seq = seq;
	set(s->history_root, sizeof(s->history_root), ROOT);
	set(s->manifest_digest, sizeof(s->manifest_digest), DIGEST);
}

static struct merged *merged(void)
{
	struct merged *m = xcalloc(1, sizeof(*m));

	ASSERT_TRUE(m);
	m->pub.schema = 1;
	m->pub.generation = 2;
	set(m->pub.tree_id, sizeof(m->pub.tree_id), "c");
	for (int i = 0; i < N_OPS; i++)
		append(&m->pub, i + 1);
	ASSERT_EQ(tree_merge_add_source(&m->merge, A, "a"), 0);
	ASSERT_EQ(tree_merge_add_source(&m->merge, B, "b"), 0);
	cursor_at(&m->merge.sources[0], 2);
	cursor_at(&m->merge.sources[1], 1);
	copy_of(&m->from[0], "a", 1);
	copy_of(&m->from[1], "b", 1);
	copy_of(&m->from[2], "a", 2);
	return m;
}

static void merged_free(struct merged *m)
{
	tree_publication_free(&m->pub);
	xfree(m, sizeof(*m));
}

static int emit_merge(struct json_emit *e, void *ctx)
{
	const struct merged *m = ctx;

	if (m->raw_merge)
		json_kv_raw(e, "merge", m->raw_merge, strlen(m->raw_merge));
	else
		tree_merge_emit(e, &m->merge);
	return 0;
}

static int emit_from(struct json_emit *e, int index, void *ctx)
{
	const struct merged *m = ctx;

	if (m->raw_from && !index)
		json_kv_raw(e, "from", m->raw_from, strlen(m->raw_from));
	else
		tree_merge_emit_from(e, &m->from[index]);
	return 0;
}

/* The document of m read again: what tree_merge_parse() makes of it. */
static int reads(struct merged *m, struct tree_merge *merge,
		 struct tree_merge_from *from)
{
	struct tree_emit_extra extra = { emit_from, m, emit_merge };
	struct tree_publication back = {};
	char *doc = NULL;
	size_t len = 0;
	int ret;

	ASSERT_EQ(tree_emit_publication(&m->pub, &extra, &doc, &len), 0);
	/* A node reads past both keys. */
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	ASSERT_EQ(back.n_operations, m->pub.n_operations);
	EXPECT_EQ(tree_publication_verify(&back, NULL), 0);
	ret = tree_merge_parse(doc, len, &back, merge, from);
	tree_publication_free(&back);
	xfree(doc, len);
	return ret;
}

static int refused(struct merged *m)
{
	struct tree_merge *merge = xcalloc(1, sizeof(*merge));
	struct tree_merge_from from[N_OPS] = {};
	int ret;

	ASSERT_TRUE(merge);
	ret = reads(m, merge, from);
	xfree(merge, sizeof(*merge));
	return ret;
}

static void add_source_takes_each_tree_once(void)
{
	struct tree_merge *merge = xcalloc(1, sizeof(*merge));
	char id[8];

	ASSERT_TRUE(merge);
	EXPECT_EQ(tree_merge_add_source(merge, A, "a"), 0);
	EXPECT_EQ(tree_merge_add_source(merge, B, "a"), -EEXIST);
	EXPECT_EQ(tree_merge_add_source(merge, A, "a/b"), -EINVAL);
	EXPECT_EQ(tree_merge_add_source(merge, A, ""), -EINVAL);
	EXPECT_EQ(tree_merge_add_source(merge, "registry.example/b", "b"),
		  -EINVAL);
	EXPECT_EQ(tree_merge_add_source(merge, "oci://", "b"), -EINVAL);
	EXPECT_EQ(tree_merge_add_source(merge, "oci://r/b c", "b"), -EINVAL);
	EXPECT_EQ(tree_merge_add_source(merge, "oci://r/b#b", "b"), -EINVAL);
	EXPECT_EQ(merge->n_sources, 1);
	EXPECT_EQ(tree_merge_source_index(merge, "a"), 0);
	EXPECT_EQ(tree_merge_source_index(merge, "b"), -1);
	EXPECT_EQ(merge->sources[0].seq, 0);
	EXPECT_STREQ(merge->sources[0].endpoint, A);
	for (int i = 1; i < TREE_MERGE_MAX_SOURCES; i++) {
		ASSERT_TRUE(strsprintf(id, sizeof(id), "t%d", i) > 0);
		EXPECT_EQ(tree_merge_add_source(merge, B, id), 0);
	}
	EXPECT_EQ(tree_merge_add_source(merge, B, "last"), -E2BIG);
	EXPECT_EQ(merge->n_sources, TREE_MERGE_MAX_SOURCES);
	xfree(merge, sizeof(*merge));
}

static void merged_publication_reads_back(void)
{
	struct tree_merge *merge = xcalloc(1, sizeof(*merge));
	struct tree_merge_from from[N_OPS] = {};
	struct merged *m = merged();

	ASSERT_TRUE(merge);
	ASSERT_EQ(tree_merge_check(&m->pub, &m->merge, m->from), 0);
	ASSERT_EQ(reads(m, merge, from), 0);
	ASSERT_EQ(merge->n_sources, 2);
	for (int i = 0; i < 2; i++) {
		const struct tree_merge_source *s = &m->merge.sources[i];

		EXPECT_STREQ(merge->sources[i].tree_id, s->tree_id);
		EXPECT_STREQ(merge->sources[i].endpoint, s->endpoint);
		EXPECT_EQ(merge->sources[i].seq, s->seq);
		EXPECT_STREQ(merge->sources[i].history_root, ROOT);
		EXPECT_STREQ(merge->sources[i].manifest_digest, DIGEST);
	}
	for (int i = 0; i < N_OPS; i++) {
		EXPECT_STREQ(from[i].tree_id, m->from[i].tree_id);
		EXPECT_EQ(from[i].seq, m->from[i].seq);
		EXPECT_STREQ(from[i].operation_digest, DIGEST);
	}
	xfree(merge, sizeof(*merge));
	merged_free(m);
}

/* Before the first merge run: sources at 0, without a root or a manifest. */
static void new_merged_tree_reads_back(void)
{
	struct tree_merge *merge = xcalloc(1, sizeof(*merge));
	struct merged *m = xcalloc(1, sizeof(*m));

	ASSERT_TRUE(merge && m);
	m->pub.schema = 1;
	m->pub.generation = 1;
	set(m->pub.tree_id, sizeof(m->pub.tree_id), "c");
	ASSERT_EQ(tree_merge_add_source(&m->merge, A, "a"), 0);
	ASSERT_EQ(reads(m, merge, NULL), 0);
	EXPECT_EQ(merge->n_sources, 1);
	EXPECT_EQ(merge->sources[0].seq, 0);
	EXPECT_STREQ(merge->sources[0].history_root, "");
	set(m->merge.sources[0].history_root,
	    sizeof(m->merge.sources[0].history_root), ROOT);
	EXPECT_EQ(tree_merge_check(&m->pub, &m->merge, NULL), -EINVAL);
	m->raw_merge = "{\"sources\":[{\"tree_id\":\"a\",\"endpoint\":\"" A
		       "\",\"seq\":0,\"history_root\":\"" ROOT "\"}]}";
	EXPECT_EQ(refused(m), -EINVAL);
	xfree(merge, sizeof(*merge));
	merged_free(m);
}

static void tree_that_merges_none_has_no_from(void)
{
	struct tree_merge *merge = xcalloc(1, sizeof(*merge));
	struct tree_merge_from from[N_OPS] = {};
	struct merged *m = merged();

	ASSERT_TRUE(merge);
	m->merge.n_sources = 0;
	EXPECT_EQ(refused(m), -EINVAL);
	memset(m->from, 0, sizeof(m->from));
	ASSERT_EQ(reads(m, merge, from), 0);
	EXPECT_EQ(merge->n_sources, 0);
	EXPECT_EQ(from[0].seq, 0);
	m->raw_from = "{}";
	EXPECT_EQ(refused(m), -EINVAL);
	xfree(merge, sizeof(*merge));
	merged_free(m);
}

static void every_add_of_a_merged_tree_is_a_copy(void)
{
	struct merged *m = merged();

	m->from[1] = (struct tree_merge_from){};
	EXPECT_EQ(refused(m), -EINVAL);
	/* A delete the merge made to unload an add copies nothing. */
	set(m->pub.operations[1].op, sizeof(m->pub.operations[1].op),
	    "delete");
	ASSERT_EQ(tree_operation_digest(&m->pub.operations[1],
					m->pub.operations[1].operation_digest),
		  0);
	EXPECT_EQ(refused(m), 0);
	copy_of(&m->from[1], "other", 1);
	EXPECT_EQ(refused(m), -EINVAL);
	copy_of(&m->from[1], "b", 1);
	set(m->from[1].operation_digest, sizeof(m->from[1].operation_digest),
	    ROOT);
	EXPECT_EQ(refused(m), -EINVAL);
	merged_free(m);
}

static void a_copy_is_of_an_operation_up_to_its_source_s_cursor(void)
{
	struct merged *m = merged();

	/* Past the cursor. */
	m->merge.sources[0].seq = 1;
	EXPECT_EQ(refused(m), -EINVAL);
	/* The union takes what is in effect: any of them, in any order. */
	m->merge.sources[0].seq = 9;
	m->from[0].seq = 7;
	m->from[2].seq = 3;
	EXPECT_EQ(refused(m), 0);
	m->from[2].seq = 0;
	EXPECT_EQ(refused(m), -EINVAL);
	merged_free(m);
}

#define P1 "sha256:1111111111111111111111111111111111111111111111111111111111111111"
#define P2 "sha256:2222222222222222222222222222222222222222222222222222222222222222"

/* The next operation of a state, kind of id, to fill a selector into. */
static struct tree_operation *next_operation(struct tree_publication *state,
					     const char *kind, const char *id,
					     const char *payload)
{
	struct tree_operation *op = xcalloc(1, sizeof(*op));

	ASSERT_TRUE(op);
	op->seq = ++state->head_seq;
	set(op->op, sizeof(op->op), kind);
	set(op->id, sizeof(op->id), id);
	set(op->artifact.payload_sha256, sizeof(op->artifact.payload_sha256),
	    payload);
	return op;
}

static struct tree_selector_kv *label_of(struct tree_operation *op,
					 const char *key)
{
	struct tree_selector_kv *label;

	ASSERT_EQ(tree_selector_kv_add(&op->selector.labels,
				       &op->selector.n_labels, TREE_MAX_LABELS,
				       &label), 0);
	set(label->key, sizeof(label->key), key);
	return label;
}

static void take_operation(struct tree_publication *state,
			   struct tree_operation *op)
{
	ASSERT_EQ(tree_publication_append(state, op), 0);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/* The next operation of a state: kind of id, at site unless NULL. */
static void holds(struct tree_publication *state, const char *kind,
		  const char *id, const char *site, const char *payload)
{
	struct tree_operation *op = next_operation(state, kind, id, payload);
	struct tree_selector_kv *label;

	if (site) {
		label = label_of(op, "site");
		label->n_values = 1;
		set(label->values[0], sizeof(label->values[0]), site);
	}
	take_operation(state, op);
}

/*
 * An add of x at every label a selector can name, with every value a
 * label can take: only the values of k0 differ from one i to another.
 */
static void holds_wide(struct tree_publication *state, int i)
{
	struct tree_operation *op = next_operation(state, "add", "x", P1);
	struct tree_selector_kv *label;
	char key[8];

	for (int k = 0; k < TREE_MAX_LABELS; k++) {
		ASSERT_TRUE(strsprintf(key, sizeof(key), "k%d", k) >= 0);
		label = label_of(op, key);
		label->n_values = TREE_MAX_SELECTOR_VALUES;
		for (int v = 0; v < TREE_MAX_SELECTOR_VALUES; v++)
			ASSERT_TRUE(strsprintf(label->values[v],
					       sizeof(label->values[v]), "%d",
					       k ? v : i * 100 + v) >= 0);
	}
	take_operation(state, op);
}

/* Two sources, b named before a, what each holds and what the tree does. */
struct sources {
	struct tree_merge	merge;
	struct tree_publication	states[2];
	struct tree_publication	held;
};

enum { SOURCE_B, SOURCE_A, MADE = -1 };

static struct sources *sources(void)
{
	struct sources *s = xcalloc(1, sizeof(*s));

	ASSERT_TRUE(s);
	ASSERT_EQ(tree_merge_add_source(&s->merge, B, "b"), 0);
	ASSERT_EQ(tree_merge_add_source(&s->merge, A, "a"), 0);
	return s;
}

static void sources_free(struct sources *s)
{
	tree_publication_free(&s->states[0]);
	tree_publication_free(&s->states[1]);
	tree_publication_free(&s->held);
	xfree(s, sizeof(*s));
}

/* The plan as "<source>:<index> ...", a made delete as "-:<index>". */
static const char *planned(struct sources *s, int want)
{
	static char out[256];
	struct tree_union_clash clash = {};
	struct tree_union_plan plan;
	size_t len = 0;

	out[0] = '\0';
	ASSERT_EQ(tree_union_plan(&s->merge, s->states, &s->held, &plan,
				  &clash), want);
	if (want) {
		ASSERT_TRUE(strsprintf(out, sizeof(out), "%d:%d %d:%d",
				       clash.source_a, clash.index_a,
				       clash.source_b, clash.index_b) >= 0);
		return out;
	}
	for (size_t i = 0; i < plan.n_steps; i++) {
		const struct tree_union_step *step = &plan.steps[i];
		int n;

		n = strsprintf(out + len, sizeof(out) - len, "%s%c:%d",
			       i ? " " : "",
			       step->source == MADE ? '-' :
			       step->source == SOURCE_A ? 'a' : 'b',
			       step->index);
		ASSERT_TRUE(n >= 0);
		len += (size_t)n;
	}
	tree_union_plan_free(&plan);
	return out;
}

static void the_union_takes_names_in_order_and_a_shared_block_once(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_B], "add", "y", NULL, P1);
	holds(&s->states[SOURCE_B], "add", "x", NULL, P1);
	holds(&s->states[SOURCE_A], "add", "z", NULL, P1);
	holds(&s->states[SOURCE_A], "add", "x", NULL, P1);
	/* x from a, the lower tree ID, though b is named first. */
	EXPECT_STREQ(planned(s, 0), "a:1 b:0 a:0");
	sources_free(s);
}

static void blocks_that_share_no_node_are_both_taken(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_B], "add", "x", "east", P2);
	holds(&s->states[SOURCE_A], "add", "x", "west", P1);
	holds(&s->states[SOURCE_A], "delete", "x", "west", P2);
	EXPECT_STREQ(planned(s, 0), "a:0 a:1 b:0");
	sources_free(s);
}

static void blocks_that_share_a_node_are_refused_either_way_round(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_B], "add", "w", NULL, P1);
	holds(&s->states[SOURCE_B], "add", "x", "east", P2);
	holds(&s->states[SOURCE_A], "add", "x", NULL, P1);
	EXPECT_STREQ(planned(s, -EEXIST), "1:0 0:1");
	/* One payload under another selector is another block too. */
	tree_publication_free(&s->states[SOURCE_B]);
	s->states[SOURCE_B] = (struct tree_publication){};
	holds(&s->states[SOURCE_B], "add", "x", "east", P1);
	EXPECT_STREQ(planned(s, -EEXIST), "1:0 0:0");
	sources_free(s);
}

static void a_part_another_source_holds_is_taken_once(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", "west", P1);
	holds(&s->states[SOURCE_A], "add", "x", "east", P2);
	holds(&s->states[SOURCE_B], "add", "x", "west", P1);
	EXPECT_STREQ(planned(s, 0), "a:0 a:1");
	sources_free(s);
}

/* a replaced x on east; its snapshot keeps that delete, as it holds x on west. */
static void a_delete_no_add_before_it_meets_is_left_out(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", "west", P1);
	holds(&s->states[SOURCE_A], "delete", "x", "east", P1);
	holds(&s->states[SOURCE_A], "add", "x", "east", P2);
	holds(&s->states[SOURCE_B], "add", "x", "east", P2);
	EXPECT_STREQ(planned(s, 0), "a:0 a:2");
	sources_free(s);
}

/*
 * An add on east and its delete leave no node of east anything, so the
 * delete at 2 unloads nothing on any node and leaves the add on west a
 * part of its own.
 */
static void a_delete_that_unloads_nothing_after_its_add_is_left_out(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", "east", P1);
	holds(&s->states[SOURCE_A], "delete", "x", "east", P1);
	holds(&s->states[SOURCE_A], "delete", "x", NULL, P1);
	holds(&s->states[SOURCE_A], "add", "x", "west", P2);
	holds(&s->states[SOURCE_B], "add", "x", "west", P2);
	EXPECT_STREQ(planned(s, 0), "a:0 a:1 a:3");
	sources_free(s);
}

/*
 * b ran build 2 on east as a canary and took it back, a never did: no
 * node loads x from one and not the other, so the part of a, the lower
 * tree ID, is taken for both.
 */
static void parts_that_load_the_same_on_every_node_are_taken_once(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_B], "add", "x", NULL, P1);
	holds(&s->states[SOURCE_B], "delete", "x", "east", P1);
	holds(&s->states[SOURCE_B], "add", "x", "east", P2);
	holds(&s->states[SOURCE_B], "delete", "x", "east", P2);
	holds(&s->states[SOURCE_A], "add", "x", NULL, P1);
	holds(&s->states[SOURCE_A], "delete", "x", "east", P1);
	EXPECT_STREQ(planned(s, 0), "a:0 a:1");
	/* An add again after a delete is the add alone. */
	tree_publication_free(&s->states[SOURCE_A]);
	tree_publication_free(&s->states[SOURCE_B]);
	s->states[SOURCE_A] = (struct tree_publication){};
	s->states[SOURCE_B] = (struct tree_publication){};
	holds(&s->states[SOURCE_A], "add", "x", NULL, P1);
	holds(&s->states[SOURCE_A], "delete", "x", "east", P1);
	holds(&s->states[SOURCE_A], "add", "x", NULL, P1);
	holds(&s->states[SOURCE_B], "add", "x", NULL, P1);
	EXPECT_STREQ(planned(s, 0), "a:0 a:1 a:2");
	sources_free(s);
}

/* An add of x on west at labels k0 to k(n - 1) as well. */
static void holds_keys(struct tree_publication *state, int n)
{
	struct tree_operation *op = next_operation(state, "add", "x", P2);
	struct tree_selector_kv *label;
	char key[8];

	label = label_of(op, "site");
	label->n_values = 1;
	set(label->values[0], sizeof(label->values[0]), "west");
	for (int k = 0; k < n; k++) {
		ASSERT_TRUE(strsprintf(key, sizeof(key), "k%d", k) >= 0);
		label = label_of(op, key);
		label->n_values = 1;
		set(label->values[0], sizeof(label->values[0]), "1");
	}
	take_operation(state, op);
}

/*
 * Site and ten more keys make 3 * 2^10 classes, eleven 3 * 2^11, more
 * than 4,096: then the union compares operations, which b's add again
 * after a delete is not, and refuses it.
 */
static void a_name_of_too_many_classes_is_taken_by_its_selectors(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", "east", P1);
	holds_keys(&s->states[SOURCE_A], 10);
	holds(&s->states[SOURCE_B], "add", "x", "east", P1);
	holds(&s->states[SOURCE_B], "delete", "x", "east", P1);
	holds(&s->states[SOURCE_B], "add", "x", "east", P1);
	EXPECT_STREQ(planned(s, 0), "a:0 a:1");
	tree_publication_free(&s->states[SOURCE_A]);
	s->states[SOURCE_A] = (struct tree_publication){};
	holds(&s->states[SOURCE_A], "add", "x", "east", P1);
	holds_keys(&s->states[SOURCE_A], 11);
	EXPECT_STREQ(planned(s, -EEXIST), "1:0 0:0");
	sources_free(s);
}

/*
 * A source that adds x for both sites and one that adds it for each:
 * neither part of b reaches the classes of a's, though a is the union.
 */
static void an_add_for_both_sites_and_one_per_site_are_refused(void)
{
	struct sources *s = sources();
	struct tree_operation *op;
	struct tree_selector_kv *label;

	op = next_operation(&s->states[SOURCE_A], "add", "x", P1);
	label = label_of(op, "site");
	label->n_values = 2;
	set(label->values[0], sizeof(label->values[0]), "east");
	set(label->values[1], sizeof(label->values[1]), "west");
	take_operation(&s->states[SOURCE_A], op);
	holds(&s->states[SOURCE_B], "add", "x", "east", P1);
	holds(&s->states[SOURCE_B], "add", "x", "west", P1);
	EXPECT_STREQ(planned(s, -EEXIST), "1:0 0:0");
	sources_free(s);
}

/*
 * The nodes of the exhaustive case: east, west and a node of neither
 * site, which stands for every other node, one uname() fails on too.
 */
enum { NODE_EAST, NODE_WEST, NODE_OTHER, N_NODES };

#define EVERY_NODE	((1 << N_NODES) - 1)
#define RUN_MAX		3
#define SYMBOLS		12

/*
 * An operation of x is one of twelve symbols: an add of P1, an add of
 * P2 or a delete, for every node, east, west or both sites.
 */
static int symbol_nodes(int sym)
{
	static const int nodes[] = {
		EVERY_NODE, 1 << NODE_EAST, 1 << NODE_WEST,
		1 << NODE_EAST | 1 << NODE_WEST,
	};

	return nodes[sym / 3];
}

static bool symbol_add(int sym)
{
	return sym % 3 != 2;
}

/* What a node holds after the symbol: 1 for P1, 2 for P2, 0 for none. */
static int symbol_leaves(int sym)
{
	return symbol_add(sym) ? 1 + sym % 3 : 0;
}

static void holds_symbol(struct tree_publication *state, int sym)
{
	static const char *const sites[] = { "east", "west" };
	struct tree_operation *op;
	struct tree_selector_kv *label;
	int nodes = symbol_nodes(sym);

	op = next_operation(state, symbol_add(sym) ? "add" : "delete", "x",
			    sym % 3 == 1 ? P2 : P1);
	if (nodes != EVERY_NODE) {
		label = label_of(op, "site");
		for (int k = 0; k < 2; k++)
			if (nodes & 1 << k)
				set(label->values[label->n_values++],
				    sizeof(label->values[0]), sites[k]);
	}
	take_operation(state, op);
}

/* Operations of x as symbols: a run of a source, a part or a union. */
struct run {
	int	sym[2 * RUN_MAX];
	int	len;
};

/* What the run leaves a node: what its last symbol that reaches it does. */
static int run_leaves(const struct run *r, int node)
{
	for (int i = r->len - 1; i >= 0; i--)
		if (symbol_nodes(r->sym[i]) & 1 << node)
			return symbol_leaves(r->sym[i]);
	return 0;
}

static int run_nodes(const struct run *r)
{
	int nodes = 0;

	for (int i = 0; i < r->len; i++)
		nodes |= symbol_nodes(r->sym[i]);
	return nodes;
}

/*
 * The parts of a source by the definitions of Shirudo.TreeClass on the
 * nodes themselves: without a delete that finds nothing to unload on a
 * node it reaches, cut where no node is reached on both sides.
 */
static int run_parts(const struct run *r, struct run *parts)
{
	struct run kept = {}, cur = {};
	int n = 0, after;
	bool idle;

	for (int i = 0; i < r->len; i++) {
		idle = !symbol_add(r->sym[i]);
		for (int node = 0; node < N_NODES; node++)
			if (symbol_nodes(r->sym[i]) & 1 << node &&
			    run_leaves(&kept, node))
				idle = false;
		if (!idle)
			kept.sym[kept.len++] = r->sym[i];
	}
	for (int i = 0; i < kept.len; i++) {
		cur.sym[cur.len++] = kept.sym[i];
		after = 0;
		for (int j = i + 1; j < kept.len; j++)
			after |= symbol_nodes(kept.sym[j]);
		if (!(run_nodes(&cur) & after)) {
			parts[n++] = cur;
			cur = (struct run){};
		}
	}
	return n;
}

/* Two parts reach the same nodes and leave each the same. */
static bool parts_alike(const struct run *x, const struct run *y)
{
	if (run_nodes(x) != run_nodes(y))
		return false;
	for (int node = 0; node < N_NODES; node++)
		if (run_leaves(x, node) != run_leaves(y, node))
			return false;
	return true;
}

/*
 * unionOfNameB_defined: the union is refused exactly when two parts of
 * the sources share a node and do not reach the same nodes and leave
 * each the same.
 */
static bool union_defined(const struct run *a, const struct run *b)
{
	struct run parts[2 * RUN_MAX];
	int n;

	n = run_parts(a, parts);
	n += run_parts(b, &parts[n]);
	for (int i = 0; i < n; i++)
		for (int j = i + 1; j < n; j++)
			if (run_nodes(&parts[i]) & run_nodes(&parts[j]) &&
			    !parts_alike(&parts[i], &parts[j]))
				return false;
	return true;
}

/* The run of each index below SYMBOLS^RUN_MAX: len symbols in base 12. */
static struct run run_of(int len, int index)
{
	struct run r = { .len = len };

	for (int i = 0; i < len; i++, index /= SYMBOLS)
		r.sym[i] = index % SYMBOLS;
	return r;
}

/* The payload of a symbol, an add's or the one a delete's directive unloads. */
static int symbol_payload(int sym)
{
	return sym % 3 == 1 ? 2 : 1;
}

/*
 * What a node holds after an add or a delete of payload: the payload, 0
 * for none, or -1 where its sync stops, at an add or a delete of another
 * payload than the one it holds.
 */
static int follow(int holds, bool add, int payload)
{
	if (holds < 0 || (holds && holds != payload))
		return -1;
	return add ? payload : 0;
}

/* Whether the run stops the sync of a node. */
static bool run_stops(const struct run *r)
{
	for (int node = 0; node < N_NODES; node++) {
		int holds = 0;

		for (int i = 0; i < r->len; i++)
			if (symbol_nodes(r->sym[i]) & 1 << node)
				holds = follow(holds, symbol_add(r->sym[i]),
					       symbol_payload(r->sym[i]));
		if (holds < 0)
			return true;
	}
	return false;
}

/* An operation a node follows: one the merged tree holds, or a step. */
struct event {
	bool	add;
	int	payload;
	int	nodes;
};

static struct event symbol_event(int sym)
{
	return (struct event){
		symbol_add(sym), symbol_payload(sym), symbol_nodes(sym),
	};
}

/*
 * The steps of the plan after what the merged tree holds: a step of a or
 * b is its symbol, and a delete the merge made unloads the add of h it
 * names. -1 for a step that names no such operation.
 */
static int plan_events(const struct tree_union_plan *plan,
		       const struct run *a, const struct run *b,
		       const struct run *h, struct event *events)
{
	const struct run *runs[2] = { [SOURCE_A] = a, [SOURCE_B] = b };
	int n = 0;

	for (int i = 0; i < h->len; i++)
		events[n++] = symbol_event(h->sym[i]);
	for (size_t i = 0; i < plan->n_steps; i++) {
		const struct tree_union_step *step = &plan->steps[i];

		if (step->source == MADE) {
			if (step->index < 0 || step->index >= h->len ||
			    !symbol_add(h->sym[step->index]))
				return -1;
			events[n] = symbol_event(h->sym[step->index]);
			events[n++].add = false;
			continue;
		}
		if ((step->source != SOURCE_A && step->source != SOURCE_B) ||
		    step->index < 0 || step->index >= runs[step->source]->len)
			return -1;
		events[n++] = symbol_event(runs[step->source]->sym[step->index]);
	}
	return n;
}

/*
 * unionBy_on from what the merged tree holds: a node that follows h and
 * then the steps holds what a source gives it, and its sync stops only
 * where a, b or h stop one.
 */
static bool steps_hold(const struct tree_union_plan *plan,
		       const struct run *a, const struct run *b,
		       const struct run *h)
{
	struct event events[4 * RUN_MAX];
	int n, ha, hb, last, holds;

	if (plan->n_steps > (size_t)(a->len + b->len + h->len))
		return false;
	n = plan_events(plan, a, b, h, events);
	if (n < 0)
		return false;
	for (int node = 0; node < N_NODES; node++) {
		last = 0;
		holds = 0;
		for (int i = 0; i < n; i++) {
			if (!(events[i].nodes & 1 << node))
				continue;
			last = events[i].add ? events[i].payload : 0;
			holds = follow(holds, events[i].add, events[i].payload);
		}
		ha = run_leaves(a, node);
		hb = run_leaves(b, node);
		if ((ha && hb && ha != hb) || last != (ha ? ha : hb) ||
		    (holds < 0 && !run_stops(a) && !run_stops(b) &&
		     !run_stops(h)))
			return false;
	}
	return true;
}

/*
 * What the C makes of sources a and b for a merged tree that holds h: 0
 * when it holds to the theorems, else a line on standard error and -1.
 * The deletes the merge made go to *made, -1 for a refusal.
 */
static int union_holds_to_the_model(const struct tree_merge *merge,
				    const struct tree_publication *states,
				    const struct tree_publication *held,
				    const struct run *a, const struct run *b,
				    const struct run *h, int *made)
{
	struct tree_union_clash clash = {};
	struct tree_union_plan plan;
	bool ok = true;
	int ret;

	*made = -1;
	ret = tree_union_plan(merge, states, held, &plan, &clash);
	if (ret == -EEXIST) {
		/* A part of a and one of b that share a node. */
		ok = !union_defined(a, b) && clash.source_a == SOURCE_A &&
		     clash.source_b == SOURCE_B &&
		     symbol_nodes(a->sym[clash.index_a]) &
		     symbol_nodes(b->sym[clash.index_b]);
	} else if (!ret) {
		ok = union_defined(a, b) && steps_hold(&plan, a, b, h);
		*made = 0;
		for (size_t i = 0; i < plan.n_steps; i++)
			*made += plan.steps[i].source == MADE;
		tree_union_plan_free(&plan);
	} else {
		ok = false;
	}
	if (ok)
		return 0;
	fprintf(stderr, "a %d symbols, b %d symbols, held %d:", a->len,
		b->len, h->len);
	for (int i = 0; i < a->len; i++)
		fprintf(stderr, " a%d", a->sym[i]);
	for (int i = 0; i < b->len; i++)
		fprintf(stderr, " b%d", b->sym[i]);
	for (int i = 0; i < h->len; i++)
		fprintf(stderr, " h%d", h->sym[i]);
	fprintf(stderr, ": %d, clash %d:%d %d:%d\n", ret, clash.source_a,
		clash.index_a, clash.source_b, clash.index_b);
	return -1;
}

static int runs_of(int len)
{
	int n = 1;

	for (int i = 0; i < len; i++)
		n *= SYMBOLS;
	return n;
}

static bool run_adds(const struct run *r)
{
	for (int i = 0; i < r->len; i++)
		if (symbol_add(r->sym[i]))
			return true;
	return false;
}

/* The merges the exhaustive case makes, and how many went wrong. */
struct tally {
	int	failed;
	/* From a held tree with an add: none of it deleted, or some. */
	int	extended;
	int	retaken;
};

/*
 * Pairs of sources of ops operations of x between them, for a merged
 * tree that holds every run of held of them, one in step, each an add of
 * P1 or P2 or a delete for every node, east, west or both: a union the C
 * makes holds on each node what a source gives it, from what the merged
 * tree holds, and it refuses only sources with two parts that share a
 * node and differ on one, as Shirudo.TreeClass proves of its model.
 */
static void unions_hold_to_the_model(int ops, int held, int step,
				     struct tally *t)
{
	struct tree_publication *pubs[RUN_MAX + 1] = {};
	struct tree_publication pair[2];
	struct sources *s = sources();
	int n, made, count = 0;
	struct run a, b, h;

	for (int len = 0; len <= RUN_MAX; len++) {
		struct tree_publication *row = xcalloc((size_t)runs_of(len),
						       sizeof(*row));

		ASSERT_TRUE(row);
		pubs[len] = row;
		for (int i = 0; i < runs_of(len); i++) {
			a = run_of(len, i);
			for (int k = 0; k < len; k++)
				holds_symbol(&row[i], a.sym[k]);
		}
	}
	for (int la = 0; la <= RUN_MAX && la <= ops; la++) {
		if (ops - la > RUN_MAX)
			continue;
		n = runs_of(la) * runs_of(ops - la);
		for (int k = 0; k < n && t->failed < 5; k++) {
			a = run_of(la, k / runs_of(ops - la));
			b = run_of(ops - la, k % runs_of(ops - la));
			pair[SOURCE_A] = pubs[la][k / runs_of(ops - la)];
			pair[SOURCE_B] = pubs[ops - la][k % runs_of(ops - la)];
			for (int i = 0; i < runs_of(held); i++) {
				if (count++ % step)
					continue;
				h = run_of(held, i);
				if (union_holds_to_the_model(&s->merge, pair,
							     &pubs[held][i], &a,
							     &b, &h, &made))
					t->failed++;
				else if (run_adds(&h) && made == 0)
					t->extended++;
				else if (made > 0)
					t->retaken++;
			}
		}
	}
	for (int len = 0; len <= RUN_MAX; len++) {
		for (int i = 0; i < runs_of(len); i++)
			tree_publication_free(&pubs[len][i]);
		xfree(pubs[len], (size_t)runs_of(len) * sizeof(*pubs[len]));
	}
	sources_free(s);
}

/* Every pair of up to three operations between them, for a new tree. */
static void a_union_of_three_operations_holds_to_the_model(void)
{
	struct tally t = {};

	for (int ops = 0; ops <= 3; ops++)
		unions_hold_to_the_model(ops, 0, 1, &t);
	EXPECT_EQ(t.failed, 0);
}

/*
 * One pair in 13 of four operations: the 62,208 pairs take over a minute
 * under ASan, which maps memory for each digest union_key() takes.
 */
static void a_union_of_four_operations_holds_to_the_model(void)
{
	struct tally t = {};

	unions_hold_to_the_model(4, 0, 13, &t);
	EXPECT_EQ(t.failed, 0);
}

/*
 * Every pair of up to two operations for a merged tree that holds one,
 * one in 29 for one that holds two, and one in 13 of up to one operation
 * for one that holds three, the least where the order of the deletes
 * decides whether a node's sync stops: what the tree holds is extended,
 * deleted and taken again, or left as it is. The sampled runs keep the
 * case near 20 seconds under ASan.
 */
static void a_union_from_a_held_tree_holds_to_the_model(void)
{
	struct tally t = {};

	for (int ops = 0; ops <= 2; ops++) {
		unions_hold_to_the_model(ops, 1, 1, &t);
		unions_hold_to_the_model(ops, 2, 29, &t);
	}
	for (int ops = 0; ops <= 1; ops++)
		unions_hold_to_the_model(ops, 3, 13, &t);
	EXPECT_EQ(t.failed, 0);
	EXPECT_GT(t.extended, 0);
	EXPECT_GT(t.retaken, 0);
}

/* What a merged tree of two sources holds of x, as source b. */
static void a_merged_source_is_taken_by_the_parts_of_its_sources(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_B], "add", "x", "west", P1);
	holds(&s->states[SOURCE_B], "add", "x", "east", P2);
	holds(&s->states[SOURCE_A], "add", "x", "east", P2);
	EXPECT_STREQ(planned(s, 0), "a:0 b:0");
	sources_free(s);
}

static void operations_that_share_a_node_are_one_part(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", NULL, P1);
	holds(&s->states[SOURCE_A], "delete", "x", "west", P2);
	holds(&s->states[SOURCE_B], "add", "x", NULL, P1);
	EXPECT_STREQ(planned(s, -EEXIST), "1:0 0:0");
	/* The delete ties the add before it to the add after it. */
	tree_publication_free(&s->states[SOURCE_A]);
	tree_publication_free(&s->states[SOURCE_B]);
	s->states[SOURCE_A] = (struct tree_publication){};
	s->states[SOURCE_B] = (struct tree_publication){};
	holds(&s->states[SOURCE_A], "add", "x", "west", P1);
	holds(&s->states[SOURCE_A], "add", "x", "east", P2);
	holds(&s->states[SOURCE_A], "delete", "x", NULL, P2);
	holds(&s->states[SOURCE_B], "add", "x", "east", P2);
	EXPECT_STREQ(planned(s, -EEXIST), "1:1 0:0");
	sources_free(s);
}

static void a_tree_that_holds_the_union_gets_no_step(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", "west", P1);
	holds(&s->states[SOURCE_B], "add", "x", "east", P1);
	holds(&s->states[SOURCE_B], "add", "y", NULL, P1);
	holds(&s->held, "add", "x", "west", P1);
	holds(&s->held, "add", "y", NULL, P1);
	holds(&s->held, "add", "x", "east", P1);
	EXPECT_STREQ(planned(s, 0), "");
	sources_free(s);
}

static void a_held_block_the_union_extends_gets_the_rest(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", NULL, P1);
	holds(&s->states[SOURCE_A], "delete", "x", "west", P2);
	holds(&s->held, "add", "x", NULL, P1);
	EXPECT_STREQ(planned(s, 0), "a:1");
	sources_free(s);
}

static void any_other_held_block_is_deleted_add_by_add_and_taken_again(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", NULL, P2);
	holds(&s->held, "add", "x", "west", P1);
	holds(&s->held, "delete", "x", "west", P2);
	holds(&s->held, "add", "x", "east", P1);
	holds(&s->held, "add", "gone", NULL, P1);
	EXPECT_STREQ(planned(s, 0), "-:3 -:2 -:0 a:0");
	sources_free(s);
}

/*
 * A node of west holds the add at 2, which the delete of the add at 0,
 * whose directive unloads another payload, would stop at.
 */
static void the_deletes_of_a_block_start_from_its_newest_add(void)
{
	struct sources *s = sources();

	holds(&s->states[SOURCE_A], "add", "x", NULL, P2);
	holds(&s->held, "add", "x", NULL, P1);
	holds(&s->held, "delete", "x", "west", P1);
	holds(&s->held, "add", "x", "west", P2);
	EXPECT_STREQ(planned(s, 0), "-:2 -:0 a:0");
	sources_free(s);
}

static void a_generation_takes_the_steps_of_whole_names(void)
{
	struct tree_union_clash clash = {};
	struct sources *s = sources();
	struct tree_union_plan plan;

	holds(&s->states[SOURCE_A], "add", "b", NULL, P2);
	holds(&s->states[SOURCE_A], "add", "c", NULL, P1);
	holds(&s->held, "add", "a", NULL, P1);
	holds(&s->held, "add", "b", "west", P1);
	holds(&s->held, "add", "b", "east", P1);
	/* A delete of a, two of b and its add, the add of c. */
	ASSERT_EQ(tree_union_plan(&s->merge, s->states, &s->held, &plan,
				  &clash), 0);
	ASSERT_EQ(plan.n_steps, 5);
	EXPECT_EQ(plan.n_names, 3);
	EXPECT_EQ(tree_union_plan_fits(&plan, 0), 0);
	EXPECT_EQ(tree_union_plan_fits(&plan, 1), 1);
	EXPECT_EQ(tree_union_plan_fits(&plan, 3), 1);
	EXPECT_EQ(tree_union_plan_fits(&plan, 4), 4);
	EXPECT_EQ(tree_union_plan_fits(&plan, 5), 5);
	EXPECT_EQ(tree_union_plan_fits(&plan, 512), 5);
	tree_union_plan_free(&plan);
	sources_free(s);
}

/*
 * Operations of x that only k0 sets apart, whose selectors count
 * 1 + 64 * 17 each: n of them take n * (n - 1) comparisons of 1089 *
 * 1089 strings, to cut the parts and to set the parts apart. 50 stay
 * below the limit and 86 pass it, which reports the first add of x.
 */
static void a_union_past_its_limit_is_refused(void)
{
	struct tree_union_clash clash = {};
	struct sources *s = sources();
	struct tree_union_plan plan;

	for (int i = 0; i < 50; i++)
		holds_wide(&s->states[SOURCE_A], i);
	ASSERT_EQ(tree_union_plan(&s->merge, s->states, &s->held, &plan,
				  &clash), 0);
	EXPECT_EQ(plan.n_steps, 50);
	tree_union_plan_free(&plan);
	for (int i = 50; i < 86; i++)
		holds_wide(&s->states[SOURCE_A], i);
	EXPECT_STREQ(planned(s, -E2BIG), "1:0 -1:-1");
	sources_free(s);
}

static void sources_are_other_trees_named_once(void)
{
	struct merged *m = merged();

	set(m->merge.sources[1].tree_id, sizeof(m->merge.sources[1].tree_id),
	    "c");
	copy_of(&m->from[1], "c", 1);
	EXPECT_EQ(refused(m), -EINVAL);
	set(m->merge.sources[1].tree_id, sizeof(m->merge.sources[1].tree_id),
	    "a");
	copy_of(&m->from[1], "a", 1);
	EXPECT_EQ(refused(m), -EINVAL);
	set(m->merge.sources[1].tree_id, sizeof(m->merge.sources[1].tree_id),
	    "b");
	copy_of(&m->from[1], "b", 1);
	set(m->merge.sources[1].endpoint, sizeof(m->merge.sources[1].endpoint),
	    "registry.example/b");
	EXPECT_EQ(refused(m), -EINVAL);
	set(m->merge.sources[1].endpoint, sizeof(m->merge.sources[1].endpoint),
	    B);
	m->merge.sources[1].manifest_digest[0] = '\0';
	EXPECT_EQ(refused(m), -EINVAL);
	cursor_at(&m->merge.sources[1], 1);
	m->merge.sources[1].history_root[63] = '\0';
	EXPECT_EQ(refused(m), -EINVAL);
	cursor_at(&m->merge.sources[1], 1);
	m->merge.sources[1].seq = INT64_MAX;
	EXPECT_EQ(refused(m), -EINVAL);
	merged_free(m);
}

static void parse_refuses_a_key_that_is_not_whole(void)
{
	struct merged *m = merged();

	m->raw_merge = "{}";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_merge = "{\"sources\":[]}";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_merge = "[]";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_merge = "{\"sources\":[{\"tree_id\":\"a\",\"seq\":2}]}";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_merge = "{\"sources\":[{\"tree_id\":\"a\",\"endpoint\":\"" A
		       "\"}]}";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_merge = NULL;
	m->raw_from = "{\"tree_id\":\"a\",\"seq\":1}";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_from = "{\"tree_id\":\"a\",\"seq\":0,\"operation_digest\":\""
		      DIGEST "\"}";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_from = "\"a\"";
	EXPECT_EQ(refused(m), -EINVAL);
	m->raw_from = "{\"tree_id\":\"a\",\"seq\":1,\"operation_digest\":\""
		      DIGEST "\"}";
	EXPECT_EQ(refused(m), 0);
	merged_free(m);
}

/* The document names the operations the publication was parsed with. */
static void parse_wants_the_document_of_the_publication(void)
{
	struct tree_merge *merge = xcalloc(1, sizeof(*merge));
	struct tree_merge_from from[N_OPS] = {};
	struct merged *m = merged();
	static const char none[] = "{\"operations\":[]}";
	static const char other[] =
		"{\"operations\":[{\"seq\":1},{\"seq\":2},{\"seq\":4}]}";

	ASSERT_TRUE(merge);
	m->merge.n_sources = 0;
	EXPECT_EQ(tree_merge_parse(none, sizeof(none) - 1, &m->pub, merge,
				   from), -EINVAL);
	EXPECT_EQ(tree_merge_parse(other, sizeof(other) - 1, &m->pub, merge,
				   from), -EINVAL);
	EXPECT_EQ(tree_merge_parse("[", 1, &m->pub, merge, from), -EINVAL);
	EXPECT_EQ(tree_merge_parse(NULL, 0, &m->pub, merge, from), -EINVAL);
	xfree(merge, sizeof(*merge));
	merged_free(m);
}

static const struct unit_case cases[] = {
	UNIT_CASE(add_source_takes_each_tree_once),
	UNIT_CASE(merged_publication_reads_back),
	UNIT_CASE(new_merged_tree_reads_back),
	UNIT_CASE(tree_that_merges_none_has_no_from),
	UNIT_CASE(every_add_of_a_merged_tree_is_a_copy),
	UNIT_CASE(a_copy_is_of_an_operation_up_to_its_source_s_cursor),
	UNIT_CASE(the_union_takes_names_in_order_and_a_shared_block_once),
	UNIT_CASE(blocks_that_share_no_node_are_both_taken),
	UNIT_CASE(blocks_that_share_a_node_are_refused_either_way_round),
	UNIT_CASE(a_part_another_source_holds_is_taken_once),
	UNIT_CASE(a_delete_no_add_before_it_meets_is_left_out),
	UNIT_CASE(a_delete_that_unloads_nothing_after_its_add_is_left_out),
	UNIT_CASE(parts_that_load_the_same_on_every_node_are_taken_once),
	UNIT_CASE(a_name_of_too_many_classes_is_taken_by_its_selectors),
	UNIT_CASE(an_add_for_both_sites_and_one_per_site_are_refused),
	UNIT_CASE(a_union_of_three_operations_holds_to_the_model),
	UNIT_CASE(a_union_of_four_operations_holds_to_the_model),
	UNIT_CASE(a_union_from_a_held_tree_holds_to_the_model),
	UNIT_CASE(a_merged_source_is_taken_by_the_parts_of_its_sources),
	UNIT_CASE(operations_that_share_a_node_are_one_part),
	UNIT_CASE(a_tree_that_holds_the_union_gets_no_step),
	UNIT_CASE(a_held_block_the_union_extends_gets_the_rest),
	UNIT_CASE(any_other_held_block_is_deleted_add_by_add_and_taken_again),
	UNIT_CASE(the_deletes_of_a_block_start_from_its_newest_add),
	UNIT_CASE(a_generation_takes_the_steps_of_whole_names),
	UNIT_CASE(a_union_past_its_limit_is_refused),
	UNIT_CASE(sources_are_other_trees_named_once),
	UNIT_CASE(parse_refuses_a_key_that_is_not_whole),
	UNIT_CASE(parse_wants_the_document_of_the_publication),
	{}
};

UNIT_SUITE(tree_merge, cases);
