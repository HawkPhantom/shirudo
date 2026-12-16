// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree-leaving.json of util/bpm_tree_state.c: tree_leaving_parse() takes
 * exactly a whole record of schema 1 that names two different trees, a
 * generation and a cursor that are not negative, a root of 64 hex
 * digits and, of the tree joined, a generation and a head that are not
 * negative, a manifest digest and the snapshot of its join, which is a
 * seq above 0 and at most that head with a history root of 64 hex digits
 * and a manifest digest, or a seq of 0 with neither, and what
 * tree_leaving_write() writes of a leave reads back as that leave.
 * util/json.c is a stub that hands keys and values over; json-roundtrip
 * and json-field prove its bytes.
 */

/* util/string.c behind a file that includes its header. */
#define STRING_INTERNAL

/* CBMC's own memcpy() of a length it does not know runs out of memory. */
#define PROOF_MEMCPY_BYTEWISE

#include "proof.h"
#include "../../../util/bpm_tree_state.c"
#include "../../../util/hex.c"
#include "../../../util/string.c"

#define ID_MAX		8
#define ROOT_LEN	64
#define DIGEST_PREFIX	7
#define DIGEST_LEN	(DIGEST_PREFIX + ROOT_LEN)

enum {
	SCHEMA,
	TREE_ID,
	GENERATION,
	LAST_SEQ,
	ROOT,
	TO,
	JOIN_GENERATION,
	JOIN_MANIFEST,
	JOIN_HEAD,
	JOIN_SEQ,
	JOIN_HISTORY,
	JOIN_SNAPSHOT,
	MEMBERS,
};

/* What the emitter was given: a key and a number or a string. */
struct member {
	const char	*key;
	bool		number;
	__s64		value;
	const char	*text;
};

static struct member members[MEMBERS];
static int n_members, n_written;
static bool opened, closed, reading_back;
static int emit_error, mkdir_error, write_error, read_back_ret;
static struct tree_leaving read_back;
static const char *emitted;
static size_t emitted_len;

/* What json_parse() finds in a document that was not written here. */
struct found {
	int	ret;
	bool	seen[MEMBERS];
	__s64	schema;
	__s64	generation;
	__s64	last_seq;
	char	tree_id[TREE_STRING_MAX];
	char	root[ROOT_LEN + 1];
	char	to[TREE_STRING_MAX];
	__s64	join_generation;
	char	join_manifest[SHA256_DIGEST_STR_SIZE];
	__s64	join_head;
	__s64	join_seq;
	char	join_history[ROOT_LEN + 1];
	char	join_snapshot[SHA256_DIGEST_STR_SIZE];
};

static struct found found;

/* bpm-names proves which names it takes; the ones here are plain words. */
bool bpm_package_name_ok(const char *s)
{
	return s[0] && s[0] != '!';
}

void json_obj_open(struct json_emit *e)
{
	__CPROVER_assert(!opened && !n_members, "one object");
	opened = true;
}

void json_kv_int(struct json_emit *e, const char *key, __s64 val)
{
	__CPROVER_assert(opened && !closed && n_members < MEMBERS,
			 "a member of the open object");
	members[n_members++] = (struct member){ key, true, val, NULL };
}

void json_kv_string(struct json_emit *e, const char *key, const char *val)
{
	__CPROVER_assert(opened && !closed && n_members < MEMBERS,
			 "a member of the open object");
	members[n_members++] = (struct member){ key, false, 0, val };
}

void json_obj_close(struct json_emit *e)
{
	size_t len;

	__CPROVER_assert(opened && !closed, "the object closed once");
	__CPROVER_assume(len <= e->cap);
	closed = true;
	e->len = len;
	e->err = emit_error;
	emitted = e->buf;
	emitted_len = len;
}

int seal_mkdir_p(const char *path, mode_t mode)
{
	__CPROVER_assert(!n_written, "the directory before the file");
	return mkdir_error;
}

/* The record is read back while the buffer that holds it is there. */
int seal_write_file(const char *path, const void *data, size_t len,
		    mode_t mode)
{
	__CPROVER_assert(closed && !emit_error && data == emitted &&
			 len == emitted_len,
			 "the whole document, when the emitter took it");
	n_written++;
	reading_back = true;
	read_back_ret = tree_leaving_parse(data, len, &read_back);
	reading_back = false;
	return write_error;
}

/* The members that name a field, each once, of its type and fitting. */
static int members_read(struct json_field *f, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		for (int j = 0; j < n_members; j++) {
			const struct member *m = &members[j];
			bool number = f[i].type == JSON_T_INT;

			if (strcmp(f[i].key, m->key))
				continue;
			if (f[i].seen || m->number != number)
				return -EINVAL;
			if (m->number)
				*(__s64 *)f[i].dst = m->value;
			else if (strscpy(f[i].dst, m->text, f[i].dst_cap) < 0)
				return -ENOSPC;
			f[i].seen = 1;
		}
	}
	return 0;
}

static bool number_field(const struct json_field *f, const char *key)
{
	return !strcmp(f->key, key) && f->type == JSON_T_INT;
}

static bool string_field(const struct json_field *f, const char *key,
			 size_t cap)
{
	return !strcmp(f->key, key) && f->type == JSON_T_STRING &&
	       f->dst_cap == cap;
}

int json_parse(const char *data, size_t len, struct json_field *f, size_t n)
{
	__CPROVER_assert(n == MEMBERS && number_field(&f[SCHEMA], "schema") &&
			 string_field(&f[TREE_ID], "tree_id", TREE_STRING_MAX) &&
			 number_field(&f[GENERATION], "generation") &&
			 number_field(&f[LAST_SEQ], "last_seq") &&
			 string_field(&f[ROOT], "projection_root",
				      ROOT_LEN + 1) &&
			 string_field(&f[TO], "to", TREE_STRING_MAX) &&
			 number_field(&f[JOIN_GENERATION], "join_generation") &&
			 string_field(&f[JOIN_MANIFEST], "join_manifest_digest",
				      SHA256_DIGEST_STR_SIZE) &&
			 number_field(&f[JOIN_HEAD], "join_head_seq") &&
			 number_field(&f[JOIN_SEQ], "join_seq") &&
			 string_field(&f[JOIN_HISTORY], "join_history_root",
				      ROOT_LEN + 1) &&
			 string_field(&f[JOIN_SNAPSHOT], "join_snapshot_digest",
				      SHA256_DIGEST_STR_SIZE),
			 "the record's twelve fields, each with its room");
	if (reading_back)
		return members_read(f, n);
	if (found.seen[SCHEMA])
		*(__s64 *)f[SCHEMA].dst = found.schema;
	if (found.seen[TREE_ID])
		memcpy(f[TREE_ID].dst, found.tree_id, sizeof(found.tree_id));
	if (found.seen[GENERATION])
		*(__s64 *)f[GENERATION].dst = found.generation;
	if (found.seen[LAST_SEQ])
		*(__s64 *)f[LAST_SEQ].dst = found.last_seq;
	if (found.seen[ROOT])
		memcpy(f[ROOT].dst, found.root, sizeof(found.root));
	if (found.seen[TO])
		memcpy(f[TO].dst, found.to, sizeof(found.to));
	if (found.seen[JOIN_GENERATION])
		*(__s64 *)f[JOIN_GENERATION].dst = found.join_generation;
	if (found.seen[JOIN_MANIFEST])
		memcpy(f[JOIN_MANIFEST].dst, found.join_manifest,
		       sizeof(found.join_manifest));
	if (found.seen[JOIN_HEAD])
		*(__s64 *)f[JOIN_HEAD].dst = found.join_head;
	if (found.seen[JOIN_SEQ])
		*(__s64 *)f[JOIN_SEQ].dst = found.join_seq;
	if (found.seen[JOIN_HISTORY])
		memcpy(f[JOIN_HISTORY].dst, found.join_history,
		       sizeof(found.join_history));
	if (found.seen[JOIN_SNAPSHOT])
		memcpy(f[JOIN_SNAPSHOT].dst, found.join_snapshot,
		       sizeof(found.join_snapshot));
	for (int i = 0; i < MEMBERS; i++)
		f[i].seen = found.seen[i];
	return found.ret;
}

/* 64 hex digits of either case. */
static bool root_text(const char *s)
{
	bool digits = true;

	for (int i = 0; i < ROOT_LEN; i++)
		digits &= (s[i] >= '0' && s[i] <= '9') ||
			  (s[i] >= 'a' && s[i] <= 'f') ||
			  (s[i] >= 'A' && s[i] <= 'F');
	return digits && !s[ROOT_LEN];
}

/* "sha256:" and 64 hex digits of either case. */
static bool digest_text(const char *s)
{
	static const char prefix[] = "sha256:";
	bool named = true;

	for (int i = 0; i < DIGEST_PREFIX; i++)
		named &= s[i] == prefix[i];
	return named && root_text(s + DIGEST_PREFIX);
}

static bool same_text(const char *a, const char *b)
{
	bool same = true;

	for (int i = 0; i <= ID_MAX; i++) {
		same &= a[i] == b[i];
		if (!a[i] || !b[i])
			break;
	}
	return same;
}

/*
 * The snapshot of a join, whole and at a seq of the segment that names
 * it, or seq 0 and nothing of one.
 */
static bool snapshot_text(__s64 seq, __s64 head, const char *history,
			  const char *snapshot)
{
	if (!seq)
		return !history[0] && !snapshot[0];
	return seq > 0 && seq <= head && root_text(history) &&
	       digest_text(snapshot);
}

static void parsed(void)
{
	struct tree_leaving out;
	size_t len, i, r, d;
	struct found any;
	bool seen, whole;
	char body;
	int ret;

	/*
	 * A global starts as zeros to CBMC, a local as anything. Tree IDs
	 * of up to ID_MAX bytes and a root of up to the 64 a record has
	 * room for, each ended by a constant, where CBMC stops.
	 */
	found = any;
	found.tree_id[ID_MAX] = '\0';
	found.to[ID_MAX] = '\0';
	found.root[ROOT_LEN] = '\0';
	found.join_manifest[DIGEST_LEN] = '\0';
	found.join_history[ROOT_LEN] = '\0';
	found.join_snapshot[DIGEST_LEN] = '\0';
	__CPROVER_assume(found.ret <= 0 && i <= ID_MAX && r <= ROOT_LEN &&
			 d <= DIGEST_LEN);
	ret = tree_leaving_parse(&body, len, &out);
	/* && and not &: any byte but zero is true in a bool CBMC makes up. */
	seen = true;
	for (int k = 0; k < MEMBERS; k++)
		seen = seen && found.seen[k];
	whole = !found.ret && seen && found.schema == 1 &&
		found.generation >= 0 && found.last_seq >= 0 &&
		bpm_package_name_ok(found.tree_id) &&
		bpm_package_name_ok(found.to) &&
		!same_text(found.tree_id, found.to) && root_text(found.root) &&
		found.join_generation >= 0 && found.join_head >= 0 &&
		digest_text(found.join_manifest) &&
		snapshot_text(found.join_seq, found.join_head,
			      found.join_history, found.join_snapshot);
	__CPROVER_assert(!ret == whole,
			 "exactly a whole record of schema 1 is taken");
	if (ret) {
		__CPROVER_assert(ret == (found.ret ? found.ret : -EINVAL),
				 "the parser's error, or -EINVAL");
		return;
	}
	__CPROVER_assert(out.generation == found.generation &&
			 out.last_seq == found.last_seq &&
			 out.tree_id[i] == found.tree_id[i] &&
			 out.to[i] == found.to[i] &&
			 out.projection_root[r] == found.root[r] &&
			 out.join_generation == found.join_generation &&
			 out.join_head_seq == found.join_head &&
			 out.join_manifest_digest[d] == found.join_manifest[d] &&
			 out.join_seq == found.join_seq &&
			 out.join_history_root[r] == found.join_history[r] &&
			 out.join_snapshot_digest[d] == found.join_snapshot[d],
			 "the record as read");
}

/*
 * tree sync writes the record of a leave from the node's state, whose
 * tree ID, generation, cursor and root the state's parser checked, and
 * from the tree ID that the subscription or the tree service names, which
 * is another tree's or there is no leave, with the generation, head and
 * manifest digest of the segment the join of that tree starts at and the
 * snapshot that segment names, or none, as tree_join_check() gave them.
 * The tree IDs have up to ID_MAX bytes here; each NUL is a constant,
 * where CBMC stops.
 */
static void written(void)
{
	int any_emit, any_mkdir, any_write;
	struct tree_leaving l;
	size_t i, r, d;
	int ret;

	emit_error = any_emit;
	mkdir_error = any_mkdir;
	write_error = any_write;
	l.tree_id[ID_MAX] = '\0';
	l.to[ID_MAX] = '\0';
	l.projection_root[ROOT_LEN] = '\0';
	l.join_manifest_digest[DIGEST_LEN] = '\0';
	l.join_history_root[ROOT_LEN] = '\0';
	l.join_snapshot_digest[DIGEST_LEN] = '\0';
	__CPROVER_assume(emit_error <= 0 && mkdir_error <= 0 &&
			 write_error <= 0 && i <= ID_MAX && r <= ROOT_LEN &&
			 d <= DIGEST_LEN);
	__CPROVER_assume(l.generation >= 0 && l.last_seq >= 0 &&
			 bpm_package_name_ok(l.tree_id) &&
			 bpm_package_name_ok(l.to) &&
			 !same_text(l.tree_id, l.to) &&
			 root_text(l.projection_root) &&
			 l.join_generation >= 0 && l.join_head_seq >= 0 &&
			 digest_text(l.join_manifest_digest) &&
			 snapshot_text(l.join_seq, l.join_head_seq,
				       l.join_history_root,
				       l.join_snapshot_digest) &&
			 i <= strnlen(l.tree_id, ID_MAX) &&
			 i <= strnlen(l.to, ID_MAX));
	ret = tree_leaving_write(&l);
	__CPROVER_assert(closed && n_members == MEMBERS &&
			 !strcmp(members[SCHEMA].key, "schema") &&
			 members[SCHEMA].number && members[SCHEMA].value == 1 &&
			 !strcmp(members[TREE_ID].key, "tree_id") &&
			 members[TREE_ID].text == l.tree_id &&
			 !strcmp(members[GENERATION].key, "generation") &&
			 members[GENERATION].number &&
			 members[GENERATION].value == l.generation &&
			 !strcmp(members[LAST_SEQ].key, "last_seq") &&
			 members[LAST_SEQ].number &&
			 members[LAST_SEQ].value == l.last_seq &&
			 !strcmp(members[ROOT].key, "projection_root") &&
			 members[ROOT].text == l.projection_root &&
			 !strcmp(members[TO].key, "to") &&
			 members[TO].text == l.to &&
			 !strcmp(members[JOIN_GENERATION].key,
				 "join_generation") &&
			 members[JOIN_GENERATION].number &&
			 members[JOIN_GENERATION].value == l.join_generation &&
			 !strcmp(members[JOIN_MANIFEST].key,
				 "join_manifest_digest") &&
			 members[JOIN_MANIFEST].text ==
			 l.join_manifest_digest &&
			 !strcmp(members[JOIN_HEAD].key, "join_head_seq") &&
			 members[JOIN_HEAD].number &&
			 members[JOIN_HEAD].value == l.join_head_seq &&
			 !strcmp(members[JOIN_SEQ].key, "join_seq") &&
			 members[JOIN_SEQ].number &&
			 members[JOIN_SEQ].value == l.join_seq &&
			 !strcmp(members[JOIN_HISTORY].key,
				 "join_history_root") &&
			 members[JOIN_HISTORY].text == l.join_history_root &&
			 !strcmp(members[JOIN_SNAPSHOT].key,
				 "join_snapshot_digest") &&
			 members[JOIN_SNAPSHOT].text ==
			 l.join_snapshot_digest,
			 "schema 1, the leave's trees, generation, cursor and root, and the segment and the snapshot the join starts at");
	if (emit_error || mkdir_error) {
		int error = emit_error ? emit_error : mkdir_error;

		__CPROVER_assert(ret == error && !n_written,
				 "no file without the document and its room");
		return;
	}
	__CPROVER_assert(n_written == 1 && ret == write_error,
			 "written once, with the result of the write");
	__CPROVER_assert(!read_back_ret &&
			 read_back.generation == l.generation &&
			 read_back.last_seq == l.last_seq &&
			 read_back.tree_id[i] == l.tree_id[i] &&
			 read_back.to[i] == l.to[i] &&
			 read_back.projection_root[r] == l.projection_root[r] &&
			 read_back.join_generation == l.join_generation &&
			 read_back.join_head_seq == l.join_head_seq &&
			 read_back.join_manifest_digest[d] ==
			 l.join_manifest_digest[d] &&
			 read_back.join_seq == l.join_seq,
			 "what is written reads back as the leave");
	/* Past the NUL of an empty string, l holds anything. */
	if (l.join_seq)
		__CPROVER_assert(read_back.join_history_root[r] ==
				 l.join_history_root[r] &&
				 read_back.join_snapshot_digest[d] ==
				 l.join_snapshot_digest[d],
				 "with the snapshot of its join");
	else
		__CPROVER_assert(!read_back.join_history_root[0] &&
				 !read_back.join_snapshot_digest[0],
				 "or with none");
}

void harness(void)
{
	parsed();
	written();
}
