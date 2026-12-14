// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_leave_run() of builtin-bpm.c, which makes or finishes the leave of
 * a upatch tree, with the files, the TPM and the upatches below it stubs
 * that record what it does to them, or fail. From every state a stopped
 * leave can be in, with the tree's directory there or gone, a cache of two
 * artifacts each loaded as the tree loaded it, loaded otherwise, not
 * loaded, not loaded and still archived as the tree loaded it, an unload
 * directive, a blob that is no upatch or one that is no
 * longer the bytes its name addresses, and for every first failing call
 * or none, the read of an artifact and of what is loaded under its name
 * among them: it unloads exactly what the tree loaded, in name order,
 * and takes away an archive the tree left without a load, before it
 * measures the leave; it fails, with nothing unloaded or
 * measured, on an artifact that changed in the cache; it measures the
 * leave once, and not again when the leave is this boot's last tree
 * record; it marks the tree as left only once the leave is measured,
 * renames the tree's directory away only once it is marked, writes the
 * state of the tree joined, at the segment the record names and with
 * nothing applied, only once the left tree's directory is gone, and
 * removes the record of the leave last, with that state there; it does
 * nothing after a call that failed, and returns that failure. A run that
 * finds the state of the tree joined takes nothing away and removes the
 * record, and one that cannot read that state makes every step again. A
 * second run that nothing fails then ends with the left tree's directory
 * and the record gone, the node on the tree joined, nothing of the left
 * tree loaded, and the leave measured as often as one run would have. A
 * run that the TPM extended for and whose eventlog append then failed has
 * no second run here: the register is then ahead of the log, which every
 * command refuses on until the next boot.
 */

/* As proof.h, before the system headers can include <ctype.h>. */
#define __NO_CTYPE 1

#include <dirent.h>
#include <ftw.h>
#include <sys/file.h>
#include <zlib.h>
#include <curl/curl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "proof.h"
#include "../../../builtin-bpm.c"

#define ITEMS	2
#define JOIN_GENERATION	7
#define JOIN_HEAD	3

static __u32 fail_at, fail_call;
static bool failed;

/*
 * The node: the left tree's directory and the name it is renamed to, the
 * state of the tree joined, which is a directory under the first name
 * again, the record, the cache and the register.
 */
static bool dir_present, left_present, intent_present, joined;
static bool state_unreadable;
static bool loaded[ITEMS], other_payload[ITEMS], directive[ITEMS];
static bool garbage[ITEMS], changed[ITEMS], archived[ITEMS];
static bool swapped;
static bool leave_measured, marked, torn;
static int extends, last_unloaded;

/* A failed call stops the run before another one. */
static bool fail_here(void)
{
	bool fail;

	__CPROVER_assert(!failed, "nothing after a call that failed");
	fail = fail_call++ == fail_at;
	if (fail)
		failed = true;
	return fail;
}

/* Whether item k is loaded as the tree loaded it. */
static bool loaded_as(int k)
{
	return loaded[k] && !other_payload[k];
}

/* Whether the tree left item k on the node: loaded, or its archive alone. */
static bool of_the_tree(int k)
{
	return (loaded_as(k) || archived[k]) && !directive[k] && !garbage[k];
}

/* And the cache is there to say so. */
static bool is_item(int k)
{
	return dir_present && of_the_tree(k);
}

void pr_err(const char *fmt, ...)
{
}

void pr_audit(const char *fmt, ...)
{
}

char *strerror(int err)
{
	return "e";
}

int access(const char *path, int mode)
{
	if (dir_present || joined)
		return 0;
	errno = ENOENT;
	return -1;
}

/* The cache: a name that is no artifact, then the two, in either order. */
static int dir_object, entry_at, current;
static struct dirent dir_entry;

DIR *opendir(const char *name)
{
	/* The tree joined has fetched nothing yet. */
	if (joined) {
		errno = ENOENT;
		return NULL;
	}
	__CPROVER_assert(dir_present, "the cache is read while it is there");
	if (fail_here()) {
		errno = EIO;
		return NULL;
	}
	entry_at = 0;
	return (DIR *)&dir_object;
}

struct dirent *readdir(DIR *dir)
{
	int at = entry_at++;

	if (at > ITEMS)
		return NULL;
	if (!at) {
		dir_entry.d_name[0] = '.';
		dir_entry.d_name[1] = '\0';
		return &dir_entry;
	}
	current = swapped ? ITEMS - at : at - 1;
	dir_entry.d_name[0] = (char)('a' + current);
	memcpy(dir_entry.d_name + 1, ".upatch", sizeof(".upatch"));
	return &dir_entry;
}

int closedir(DIR *dir)
{
	return 0;
}

int strsprintf(char *buf, size_t size, const char *fmt, ...)
{
	buf[0] = 'p';
	buf[1] = '\0';
	return 1;
}

static struct tree_leave_item item_store[ITEMS];

void *xcalloc(size_t nmemb, size_t size)
{
	static struct tree_left left;

	if (fail_here())
		return NULL;
	if (nmemb == 1 && size == sizeof(left))
		return &left;
	__CPROVER_assert(nmemb == MEASURED_MAX &&
			 size == sizeof(struct tree_leave_item),
			 "the items and the record of trees left alone");
	return item_store;
}

void xfree(void *p, size_t size)
{
}

/* Two items at most reach the sort: the one compare decides their order. */
void qsort(void *base, size_t nmemb, size_t size,
	   int (*compar)(const void *, const void *))
{
	struct tree_leave_item *items = base, tmp;

	__CPROVER_assert(nmemb <= ITEMS && size == sizeof(*items),
			 "the items the cache gave");
	if (nmemb == 2 && compar(&items[0], &items[1]) > 0) {
		tmp = items[0];
		items[0] = items[1];
		items[1] = tmp;
	}
}

/* An artifact holds its index, and its address is its file's first letter. */
static __u8 blob_store[2];

int read_file(const char *path, size_t max, void *out, size_t *len)
{
	if (fail_here())
		return -EIO;
	blob_store[0] = (__u8)current;
	*(__u8 **)out = blob_store;
	*len = 1;
	return 0;
}

int bpm_sha256_hex(const void *data, size_t len, char *hex, size_t hex_sz)
{
	int k = *(const __u8 *)data;

	hex[0] = changed[k] ? '!' : (char)('a' + k);
	hex[1] = '\0';
	return 0;
}

int upatch_open_memory(const void *data, size_t size, struct upatch *u)
{
	int k = *(const __u8 *)data;

	__CPROVER_assert(!changed[k], "only an artifact as it was fetched");
	if (garbage[k])
		return -EINVAL;
	u->hdr.type = UPATCH_TYPE_BPF;
	memset(u->hdr.payload_sha256, 'a' + k, 32);
	return 0;
}

void upatch_close(struct upatch *u)
{
}

bool upatch_is_unload(const struct upatch *u)
{
	return directive[u->hdr.payload_sha256[0] - 'a'];
}

void upatch_header_name(const struct upatch *u, char out[UPATCH_NAME_MAX + 1])
{
	out[0] = (char)u->hdr.payload_sha256[0];
	out[1] = '\0';
}

bool upatch_name_valid(const char *name)
{
	return true;
}

int upatch_loaded_as(const char *name, __u32 type,
		     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	int k = name[0] - 'a';

	if (fail_here())
		return -EIO;
	return loaded_as(k);
}

int upatch_archived_as(const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	int k = name[0] - 'a';

	__CPROVER_assert(!loaded_as(k), "asked of what is not loaded alone");
	if (fail_here())
		return -EIO;
	return archived[k] ? 1 : 0;
}

int upatch_leave(const char *name, __u32 type,
		 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	int k = name[0] - 'a';

	__CPROVER_assert(k >= 0 && k < ITEMS && is_item(k) &&
			 payload[0] == (__u8)name[0] && payload[31] == payload[0],
			 "only what the tree loaded, with its payload");
	__CPROVER_assert(k > last_unloaded, "in name order, each once");
	__CPROVER_assert(!extends, "every unload before the leave is measured");
	if (fail_here())
		return -EIO;
	last_unloaded = k;
	archived[k] = false;
	if (!loaded_as(k))
		return 0;
	loaded[k] = false;
	return 1;
}

int eventlog_lock(void)
{
	return fail_here() ? -EIO : 3;
}

void eventlog_unlock(int fd)
{
}

int eventlog_tree_leave_last(const char *tree_id, __s64 last_seq,
			     const char *projection_root)
{
	if (fail_here())
		return -EIO;
	return leave_measured;
}

int hex_decode(const char *hex, __u8 *out, size_t n)
{
	return 0;
}

void hex_encode(const __u8 *in, size_t n, char *out)
{
	out[0] = '\0';
}

int chain_tree_leave_event(const char *tree_id, __s64 last_seq,
			   const __u8 projection_root[32], __u8 event[32])
{
	return 0;
}

void eventlog_record_open(struct json_emit *e, const char *type,
			  const __u8 digest[32])
{
}

void json_obj_open_key(struct json_emit *e, const char *key)
{
}

void json_obj_close(struct json_emit *e)
{
}

void json_kv_string(struct json_emit *e, const char *key, const char *val)
{
}

void json_kv_int(struct json_emit *e, const char *key, __s64 val)
{
}

int chain_extend(const __u8 event[CHAIN_DIGEST_LEN], __u8 chain[32])
{
	int k;

	for (k = 0; k < ITEMS; k++)
		__CPROVER_assert(!is_item(k),
				 "measured once nothing of the tree is loaded");
	__CPROVER_assert(!leave_measured, "not measured a second time");
	if (fail_here())
		return -EIO;
	extends++;
	torn = true;
	return 0;
}

int eventlog_append(const char *json_line)
{
	__CPROVER_assert(torn, "the record of an extend just made");
	if (fail_here())
		return -EIO;
	torn = false;
	leave_measured = true;
	return 0;
}

int tree_left_read(struct tree_left *out)
{
	out->n = 0;
	return fail_here() ? -EIO : 0;
}

int tree_left_add(struct tree_left *left, const struct tree_leaving *l)
{
	return 0;
}

int tree_left_write(const struct tree_left *left)
{
	__CPROVER_assert(leave_measured, "marked once the leave is measured");
	if (fail_here())
		return -EIO;
	marked = true;
	return 0;
}

int state_root_open(void)
{
	return fail_here() ? -EIO : 4;
}

int seal_open_child(int parent, const char *name, int flags)
{
	return fail_here() ? -EIO : 5;
}

int close(int fd)
{
	return 0;
}

int bpm_pkg_remove_at(int parent, const char *name)
{
	if (!left_present)
		return -ENOENT;
	if (fail_here())
		return -EIO;
	left_present = false;
	return 0;
}

/* bpm-oci-strings proves the copy; the strings here have one byte. */
void bpm_copy_string(char *dst, size_t dst_sz, const char *src)
{
	dst[0] = src[0];
	dst[1] = '\0';
}

int tree_state_read(struct tree_state *out)
{
	*out = (struct tree_state){};
	if ((!dir_present && !joined) || state_unreadable)
		return dir_present || joined ? -EIO : -ENOENT;
	out->tree_id[0] = joined ? 'b' : 'a';
	return 0;
}

int tree_state_write(const struct tree_state *s)
{
	__CPROVER_assert(!dir_present && !left_present,
			 "the tree joined is recorded once the left one's state is gone");
	__CPROVER_assert(s->schema == 1 && s->tree_id[0] == 'b' &&
			 !s->tree_id[1] && !s->last_seq &&
			 s->generation == JOIN_GENERATION &&
			 s->head_seq == JOIN_HEAD &&
			 s->manifest_digest[0] == 'm' &&
			 s->projection_root[0] == '0' &&
			 s->projection_root[63] == '0' &&
			 !s->projection_root[64],
			 "at the segment the record names, with nothing applied");
	if (fail_here())
		return -EIO;
	joined = true;
	return 0;
}

int renameat(int from_dir, const char *from, int to_dir, const char *to)
{
	if (!dir_present && !joined) {
		errno = ENOENT;
		return -1;
	}
	__CPROVER_assert(marked, "the tree's state goes once it is marked left");
	__CPROVER_assert(!left_present, "onto no leftover of an earlier leave");
	if (fail_here()) {
		errno = EIO;
		return -1;
	}
	dir_present = false;
	joined = false;
	left_present = true;
	return 0;
}

int fsync(int fd)
{
	if (fail_here()) {
		errno = EIO;
		return -1;
	}
	return 0;
}

int unlinkat(int dir, const char *name, int flags)
{
	__CPROVER_assert(!dir_present && !left_present && joined,
			 "the record of the leave goes last, with the node on the tree joined");
	if (!intent_present) {
		errno = ENOENT;
		return -1;
	}
	if (fail_here()) {
		errno = EIO;
		return -1;
	}
	intent_present = false;
	return 0;
}

/* Any state a leave that was recorded and then stopped can be in. */
static void any_leave(void)
{
	bool dir, left, measured, mark, join;
	int k;

	/* The rename moves the directory; both names never hold it. */
	__CPROVER_assume(!(dir && left));
	/* The state of the tree joined follows the removal of the left one's. */
	__CPROVER_assume(!join || (!dir && !left && measured && mark));
	/* The mark follows the measurement, and the rename the mark. */
	__CPROVER_assume(!mark || measured);
	__CPROVER_assume(dir || (measured && mark));
	dir_present = dir;
	left_present = left;
	joined = join;
	intent_present = true;
	leave_measured = measured;
	marked = mark;
	for (k = 0; k < ITEMS; k++) {
		bool is_loaded, other, unload, no_upatch, damaged, archive;

		loaded[k] = is_loaded;
		other_payload[k] = other;
		directive[k] = unload;
		garbage[k] = no_upatch;
		changed[k] = damaged;
		archived[k] = archive;
		/* What is measured as left has nothing of the tree loaded. */
		__CPROVER_assume(!measured || !of_the_tree(k));
	}
	last_unloaded = -1;
	extends = 0;
	torn = false;
}

void harness(void)
{
	struct tree_leaving l = { .tree_id = "a", .to = "b",
				  .join_generation = JOIN_GENERATION,
				  .join_manifest_digest = "m",
				  .join_head_seq = JOIN_HEAD };
	bool order, due, stuck, unreadable, unreadable_again;
	__u32 first_failure;
	int ret, k;

	any_leave();
	state_unreadable = unreadable;
	swapped = order;
	due = dir_present && !leave_measured;
	stuck = dir_present && (changed[0] || changed[1]);
	fail_at = first_failure;
	fail_call = 0;
	failed = false;
	ret = tree_leave_run(&l);
	if (stuck) {
		__CPROVER_assert(ret && dir_present && intent_present &&
				 last_unloaded == -1 && !extends,
				 "a cache that changed stops the leave whole");
		return;
	}
	__CPROVER_assert(failed == (ret != 0),
			 "fails exactly when a call below it failed");
	if (!failed) {
		__CPROVER_assert(!dir_present && !left_present &&
				 !intent_present && joined,
				 "a leave nothing stops is over, on the tree joined");
		__CPROVER_assert(extends == due,
				 "measured once, unless it was before");
		return;
	}
	__CPROVER_assume(!torn);

	/* The next sync finishes what this one left. */
	fail_at = UINT32_MAX;
	fail_call = 0;
	failed = false;
	last_unloaded = -1;
	state_unreadable = unreadable_again;
	ret = tree_leave_run(&l);
	__CPROVER_assert(!ret && !dir_present && !left_present &&
			 !intent_present && joined,
			 "a second run finishes the leave, on the tree joined");
	for (k = 0; k < ITEMS; k++)
		__CPROVER_assert(!of_the_tree(k),
				 "with nothing of the tree left on the node");
	__CPROVER_assert(extends == due, "and the leave measured once");
}
