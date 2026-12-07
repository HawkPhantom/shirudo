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

static void every_operation_of_a_merged_tree_is_a_copy(void)
{
	struct merged *m = merged();

	m->from[1] = (struct tree_merge_from){};
	EXPECT_EQ(refused(m), -EINVAL);
	copy_of(&m->from[1], "other", 1);
	EXPECT_EQ(refused(m), -EINVAL);
	copy_of(&m->from[1], "b", 1);
	set(m->from[1].operation_digest, sizeof(m->from[1].operation_digest),
	    ROOT);
	EXPECT_EQ(refused(m), -EINVAL);
	merged_free(m);
}

static void copies_of_a_source_run_to_its_cursor(void)
{
	struct merged *m = merged();

	/* A gap: a's 1, then a's 3. */
	m->from[2].seq = 3;
	m->merge.sources[0].seq = 3;
	EXPECT_EQ(refused(m), -EINVAL);
	/* Out of order. */
	m->from[0].seq = 2;
	m->from[2].seq = 1;
	m->merge.sources[0].seq = 2;
	EXPECT_EQ(refused(m), -EINVAL);
	/* Past the cursor, and a cursor past the last copy. */
	m->from[0].seq = 1;
	m->from[2].seq = 2;
	m->merge.sources[0].seq = 1;
	EXPECT_EQ(refused(m), -EINVAL);
	m->merge.sources[0].seq = 3;
	EXPECT_EQ(refused(m), -EINVAL);
	m->merge.sources[0].seq = 2;
	EXPECT_EQ(refused(m), 0);
	/* A segment that starts past the source's first operation. */
	m->from[0].seq = 7;
	m->from[2].seq = 8;
	m->merge.sources[0].seq = 8;
	EXPECT_EQ(refused(m), 0);
	merged_free(m);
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
	UNIT_CASE(every_operation_of_a_merged_tree_is_a_copy),
	UNIT_CASE(copies_of_a_source_run_to_its_cursor),
	UNIT_CASE(sources_are_other_trees_named_once),
	UNIT_CASE(parse_refuses_a_key_that_is_not_whole),
	UNIT_CASE(parse_wants_the_document_of_the_publication),
	{}
};

UNIT_SUITE(tree_merge, cases);
