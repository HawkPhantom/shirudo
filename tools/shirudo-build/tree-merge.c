// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The "merge" key of a merged tree's publication and the "from" key of
 * its operations, which bpm tree create and bpm tree merge write and
 * read back from a registry.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "tree-merge.h"
#include "util/bpm_oci.h"
#include "util/bpm_tree.h"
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
	__s64 last[TREE_MERGE_MAX_SOURCES] = {};
	__u8 digest[32];
	int i, k;

	if (!tree_merge_sources_valid(pub, merge))
		return -EINVAL;
	for (i = 0; i < pub->n_operations; i++) {
		if (!merge->n_sources) {
			if (!tree_merge_from_empty(&from[i]))
				return -EINVAL;
			continue;
		}
		k = tree_merge_source_index(merge, from[i].tree_id);
		if (k < 0 || from[i].seq <= 0 ||
		    from[i].seq > merge->sources[k].seq ||
		    sha256_digest_decode(from[i].operation_digest, digest))
			return -EINVAL;
		/* A cursor is below INT64_MAX, and so is last[k]. */
		if (last[k] && from[i].seq != last[k] + 1)
			return -EINVAL;
		last[k] = from[i].seq;
	}
	for (k = 0; k < merge->n_sources; k++) {
		if (last[k] && last[k] != merge->sources[k].seq)
			return -EINVAL;
	}
	return 0;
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
