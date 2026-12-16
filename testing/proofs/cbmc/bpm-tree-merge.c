// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What tree_merge_check() of tools/shirudo-build/tree-merge.c accepts of
 * the keys of a merged tree, read from a registry or about to be signed:
 * up to two sources, each a tree ID, another tree's and named once, with
 * an oci:// endpoint and a cursor that is 0 without a root and a
 * manifest or past 0 with both, and LEN operations, each an add or a
 * delete: none a copy in a tree without sources, and in a merged tree
 * each the copy of an operation up to its source's cursor, or a delete
 * that copies none. And what tree_merge_take_operation()
 * keeps of the parser's operations: the one the publication holds at
 * that place, its "from" whole or absent. A tree ID is one byte here and
 * an endpoint one byte after oci://; bpm_package_name_ok(),
 * sha256_digest_decode() and hex_decode() are stubs that read the first
 * byte, which bpm-names and hex prove.
 */

/* util/malloc.c and util/string.c behind a file that includes their headers. */
#define MALLOC_INTERNAL
#define STRING_INTERNAL

#define TREE_MERGE_MAX_SOURCES	2

#include "proof.h"
#include "../../../tools/shirudo-build/tree-merge.c"
#include "../../../util/malloc.c"
#include "../../../util/string.c"

bool bpm_package_name_ok(const char *s)
{
	return s[0] && s[0] != '!';
}

int sha256_digest_decode(const char *digest, __u8 out[32])
{
	return digest[0] == 'd' ? 0 : -EINVAL;
}

int hex_decode(const char *hex, __u8 *out, size_t n)
{
	return hex[0] == 'r' ? 0 : -EINVAL;
}

static bool source_ok(const struct tree_merge_source *s, char own)
{
	const char *e = s->endpoint;

	if (!bpm_package_name_ok(s->tree_id) || s->tree_id[0] == own)
		return false;
	if (e[0] != 'o' || e[1] != 'c' || e[2] != 'i' || e[3] != ':' ||
	    e[4] != '/' || e[5] != '/' || e[6] <= ' ' || e[6] > '~' ||
	    e[6] == '#')
		return false;
	if (s->seq < 0 || s->seq == INT64_MAX)
		return false;
	if (!s->seq)
		return !s->history_root[0] && !s->manifest_digest[0];
	return s->history_root[0] == 'r' && s->manifest_digest[0] == 'd';
}

/* The source the copy names, -1 for none. */
static int source_of(const struct tree_merge *merge,
		     const struct tree_merge_from *from)
{
	for (int k = 0; k < merge->n_sources; k++)
		if (merge->sources[k].tree_id[0] == from->tree_id[0])
			return k;
	return -1;
}

static bool copies_ok(const struct tree_merge *merge,
		      const struct tree_merge_from *from, const bool *delete)
{
	for (int i = 0; i < LEN; i++) {
		int k = source_of(merge, &from[i]);

		if (!from[i].seq && !from[i].tree_id[0] &&
		    !from[i].operation_digest[0]) {
			if (merge->n_sources && !delete[i])
				return false;
			continue;
		}
		if (k < 0 || from[i].operation_digest[0] != 'd' ||
		    from[i].seq <= 0 || from[i].seq > merge->sources[k].seq)
			return false;
	}
	return true;
}

static void check(void)
{
	/* Only op is read: the rest is left out of the search. */
	static struct tree_operation operations[LEN + 1];
	struct tree_merge_from from[LEN + 1];
	struct tree_publication pub;
	struct tree_merge merge;
	bool delete[LEN + 1];
	bool sources;
	int n, ret;

	__CPROVER_assume(n >= -1 && n <= TREE_MERGE_MAX_SOURCES + 1);
	merge.n_sources = n;
	pub.n_operations = LEN;
	pub.tree_id[1] = '\0';
	for (int k = 0; k < TREE_MERGE_MAX_SOURCES; k++) {
		merge.sources[k].tree_id[1] = '\0';
		merge.sources[k].endpoint[7] = '\0';
	}
	pub.operations = operations;
	for (int i = 0; i < LEN; i++) {
		from[i].tree_id[1] = '\0';
		if (delete[i])
			memcpy(operations[i].op, "delete", sizeof("delete"));
		else
			memcpy(operations[i].op, "add", sizeof("add"));
	}
	ret = tree_merge_check(&pub, &merge, from);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "0 or -EINVAL");
	sources = n >= 0 && n <= TREE_MERGE_MAX_SOURCES &&
		  (n < 1 || source_ok(&merge.sources[0], pub.tree_id[0])) &&
		  (n < 2 || (source_ok(&merge.sources[1], pub.tree_id[0]) &&
			     merge.sources[1].tree_id[0] !=
			     merge.sources[0].tree_id[0]));
	__CPROVER_assert(!ret == (sources && copies_ok(&merge, from, delete)),
			 "sources that are other trees, each once, with an "
			 "endpoint and a cursor, and operations that are no "
			 "copies in a tree without sources and in a merged "
			 "tree copies up to their source's cursor, or "
			 "deletes that copy none");
}

static void take_operation(void)
{
	struct tree_operation operation;
	struct tree_merge_from kept[1];
	struct tree_publication pub = {};
	struct tree_merge_reader reader, *r = &reader;
	struct json_field from_keys[3], from_key;
	__s64 seq = r->seq, from_seq = r->op_from.seq;
	bool whole;
	int ret;

	pub.operations = &operation;
	pub.n_operations = 1;
	r->pub = &pub;
	r->from = kept;
	r->from_keys = from_keys;
	r->from_key = &from_key;
	__CPROVER_assume(r->n == 0 || r->n == 1);
	whole = !from_key.seen ||
		(from_keys[0].seen && from_keys[1].seen && from_keys[2].seen &&
		 from_seq > 0);
	ret = tree_merge_take_operation(r);
	if (ret) {
		__CPROVER_assert(reader.n || seq != operation.seq || !whole,
				 "refused past the publication's operations, "
				 "at another seq or with a from in part");
		return;
	}
	__CPROVER_assert(reader.n == 1 && seq == operation.seq && whole &&
			 kept[0].seq == from_seq,
			 "the operation the publication holds, its from kept");
	__CPROVER_assert(!r->seq && !r->op_from.seq &&
			 !r->op_from.tree_id[0] &&
			 !r->op_from.operation_digest[0],
			 "the next operation read into a cleared one");
}

void harness(void)
{
	check();
	take_operation();
}
