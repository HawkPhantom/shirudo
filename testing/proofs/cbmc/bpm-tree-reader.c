// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What tree_parse() of util/bpm_tree.c keeps of a publication from a
 * registry, as its parser hands it over: a kconfig or label key only once,
 * with a value and below its limit, and an operation only whole, with a
 * positive seq, no empty selector list and room in the publication. And
 * the publications tree_publication_check() then accepts: a parent that is
 * none or a "sha256:" digest, up to two trees it accepts nodes from, each
 * a tree ID, another tree's and named once, or a count out of range, a
 * base at 0 without the segment keys, past 0 with an operation, a
 * "sha256:" digest and a root of 64 hex digits each, a snapshot named
 * only past 0, by a "sha256:" digest and with TREE_MAX_LIVE_OPS operations
 * at most, and operations that run from the base to the head. A tree ID is one byte here, and
 * bpm_package_name_ok() a stub: bpm-names proves which names it takes.
 */

/* util/malloc.c and util/string.c behind a file that includes their headers. */
#define MALLOC_INTERNAL
#define STRING_INTERNAL

#include "proof.h"
#include "../../../util/hex.c"
#include "../../../util/bpm_tree.c"
#include "../../../util/malloc.c"
#include "../../../util/string.c"

#define TEXT_MAX	3

static void map_pair(void)
{
	struct tree_reader reader, *r = &reader;
	struct tree_selector_kv *kvs = NULL;
	struct tree_map m = { r, &kvs, NULL, 0 };
	int n = LEN, n_pair = r->n_pair, max;
	char *key = any_bytes(TEXT_MAX + 1);
	bool known = false;
	size_t i, j;
	int ret;

	m.n = &n;
	m.max = max;
	__CPROVER_assume(max >= 0 && n_pair >= 0 &&
			 n_pair <= TREE_MAX_SELECTOR_VALUES && !key[TEXT_MAX] &&
			 i < TREE_STRING_MAX && j < TREE_MAX_SELECTOR_VALUES);
	if (LEN) {
		kvs = __CPROVER_allocate(sizeof(*kvs), 0);
		__CPROVER_assume(kvs && !kvs[0].key[TEXT_MAX]);
		known = !strcmp(kvs[0].key, key);
	}
	ret = tree_map_pair(&m, key);
	if (ret) {
		__CPROVER_assert(!n_pair || known || max <= LEN ||
				 ret == -ENOMEM,
				 "refused without a value, twice or at the limit");
		__CPROVER_assert(n == LEN, "a refused key is not counted");
		return;
	}
	__CPROVER_assert(n_pair && !known && max > LEN,
			 "a new key with a value, below the limit");
	__CPROVER_assert(n == LEN + 1 && !strcmp(kvs[LEN].key, key) &&
			 kvs[LEN].n_values == n_pair &&
			 kvs[LEN].values[j][i] == r->pair[j][i] && !r->n_pair,
			 "the key with its values, the next pair empty");
}

static void take_operation(void)
{
	struct tree_reader reader, *r = &reader;
	struct tree_operation *o = &r->op;
	const struct tree_selector *s = &o->selector;
	struct tree_publication pub = {};
	struct json_field lists[3];
	bool whole, lists_ok;
	__s64 seq = o->seq;
	size_t i;
	char id;
	int ret;

	r->pub = &pub;
	r->max_operations = TREE_MAX_OPS;
	r->lists = lists;
	o->selector.kconfig = NULL;
	o->selector.n_kconfig = 0;
	o->selector.labels = NULL;
	o->selector.n_labels = 0;
	pub.n_operations = LEN ? TREE_MAX_OPS : 0;
	pub.operations_capacity = LEN ? TREE_MAX_OPS : 1;
	if (!LEN) {
		pub.operations = __CPROVER_allocate(sizeof(*pub.operations), 0);
		__CPROVER_assume(pub.operations);
	}
	__CPROVER_assume(s->n_kernel_release_prefix >= 0 &&
			 s->n_kernel_build_id >= 0 && s->n_architecture >= 0 &&
			 i < sizeof(o->id));
	id = o->id[i];
	whole = o->id[0] && o->op[0] && seq > 0 && o->operation_digest[0] &&
		o->artifact.repository[0] && o->artifact.manifest_digest[0] &&
		o->artifact.layer_digest[0] && o->artifact.payload_sha256[0];
	lists_ok = (!lists[0].seen || s->n_kernel_release_prefix) &&
		   (!lists[1].seen || s->n_kernel_build_id) &&
		   (!lists[2].seen || s->n_architecture);
	ret = tree_take_operation(r);
	if (ret) {
		__CPROVER_assert(!whole || !lists_ok || LEN || ret == -ENOMEM,
				 "only a broken operation or a full tree refused");
		__CPROVER_assert(pub.n_operations == (LEN ? TREE_MAX_OPS : 0),
				 "a refused operation is not counted");
		return;
	}
	__CPROVER_assert(whole && lists_ok && !LEN,
			 "a whole operation kept, while room");
	__CPROVER_assert(pub.n_operations == 1 &&
			 pub.operations[0].seq == seq &&
			 pub.operations[0].id[i] == id,
			 "the operation kept");
	__CPROVER_assert(!o->seq && !o->id[0] && !o->selector.kconfig &&
			 !o->selector.labels,
			 "the next operation read into a cleared one");
}

static bool hex_digits(const char *s)
{
	for (int i = 0; i < 64; i++)
		if (!((s[i] >= '0' && s[i] <= '9') ||
		      (s[i] >= 'a' && s[i] <= 'f') ||
		      (s[i] >= 'A' && s[i] <= 'F')))
			return false;
	return !s[64];
}

static bool sha256_named(const char *s)
{
	return str_skip_prefix(&s, "sha256:") && hex_digits(s);
}

bool bpm_package_name_ok(const char *s)
{
	return s[0] && s[0] != '!';
}

/* Each a tree ID, not the publication's own, and none twice. */
static bool accepts_distinct(const struct tree_publication *pub)
{
	const char *own = pub->tree_id, *a = pub->accepts[0];
	const char *b = pub->accepts[1];
	int n = pub->n_accepts;

	if (n < 0 || n > TREE_MAX_ACCEPTS)
		return false;
	if (n >= 1 && (!bpm_package_name_ok(a) || a[0] == own[0]))
		return false;
	if (n >= 2 && (!bpm_package_name_ok(b) || b[0] == own[0] ||
		       b[0] == a[0]))
		return false;
	return true;
}

/* LEN operations, any parent, any base and head, the first at any seq. */
static void check(void)
{
	struct tree_operation *op = any_bytes(sizeof(*op));
	struct tree_publication pub;
	bool named, keys, runs, parent, snapshot;
	__s64 base, head, first;
	int ret, n_accepts;

	__CPROVER_assume(base >= 0 && base < INT64_MAX);
	__CPROVER_assume(n_accepts == -1 || n_accepts == TREE_MAX_ACCEPTS + 1 ||
			 (n_accepts >= 0 && n_accepts <= 2));
	pub.n_accepts = n_accepts;
	pub.tree_id[1] = '\0';
	pub.accepts[0][1] = '\0';
	pub.accepts[1][1] = '\0';
	pub.base_seq = base;
	pub.operations = op;
	pub.n_operations = LEN;
	pub.head_seq = head;
	op->seq = first;
	/* As the parser leaves them. */
	pub.parent_manifest_digest[sizeof(pub.parent_manifest_digest) - 1] =
		'\0';
	pub.segment_manifest_digest[sizeof(pub.segment_manifest_digest) - 1] =
		'\0';
	pub.history_root[sizeof(pub.history_root) - 1] = '\0';
	pub.snapshot_manifest_digest[sizeof(pub.snapshot_manifest_digest) - 1] =
		'\0';
	ret = tree_publication_check(&pub);
	snapshot = pub.snapshot_manifest_digest[0] ?
		   base && sha256_named(pub.snapshot_manifest_digest) &&
		   pub.snapshot_operations >= 0 &&
		   pub.snapshot_operations <= TREE_MAX_LIVE_OPS :
		   !pub.snapshot_operations;
	parent = !pub.parent_manifest_digest[0] ||
		 sha256_named(pub.parent_manifest_digest);
	keys = pub.segment_manifest_digest[0] || pub.history_root[0];
	named = sha256_named(pub.segment_manifest_digest) &&
		hex_digits(pub.history_root);
	runs = LEN ? first == base + 1 && head == first : head == base;
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "0 or -EINVAL");
	__CPROVER_assert(!ret == (parent && runs && accepts_distinct(&pub) &&
				  snapshot && (base ? LEN && named : !keys)),
			 "a parent that is none or a digest, accepted trees "
			 "that are tree IDs of other trees, each once, the "
			 "first segment without the segment keys, a later one "
			 "with an operation and both keys well formed, a "
			 "snapshot only past the first and well formed, and "
			 "operations from the base to the head");
}

void harness(void)
{
	map_pair();
	take_operation();
	check();
}
