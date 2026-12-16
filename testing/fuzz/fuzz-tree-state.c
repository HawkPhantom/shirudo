// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The upatch tree's state.json, its eventlog and its outcomes record, as
 * a target reads them back before a sync. The eventlog matches a state
 * only when the state was read, and replays the same either way.
 */

#include <stdlib.h>

#include "fuzz.h"
#include "paths.h"

static char fuzz_path[64];

#undef BPM_TREE_STATE_PATH
#define BPM_TREE_STATE_PATH fuzz_path
#undef BPM_TREE_EVENTLOG_PATH
#define BPM_TREE_EVENTLOG_PATH fuzz_path

#include "bpm_tree_state.c"

/*
 * Each line the reader takes lies within the record, follows the line
 * before it, only the first being the line of a join at any seq, and is
 * written again as a line it takes the same.
 */
static void outcomes_read_back_as_written(int fd, size_t size)
{
	struct outcomes o = { .fd = fd };
	struct outcome_line back;
	char buf[OUTCOME_LINE_MAX];
	__s64 seq = 0;
	size_t len;

	while (!outcomes_next(&o)) {
		bool join = o.line.outcome == TREE_OUTCOME_JOINED;

		if (join && seq)
			abort();
		seq = join ? o.line.seq : seq + 1;
		if ((size_t)o.end > size || o.line.seq != seq || seq <= 0 ||
		    (!join && !outcome_valid(o.line.outcome)) ||
		    outcome_emit(&o.line, buf, sizeof(buf), &len) ||
		    outcome_parse(buf, len, &back) ||
		    back.seq != o.line.seq || back.outcome != o.line.outcome ||
		    memcmp(back.projection_root, o.line.projection_root, 32) ||
		    memcmp(back.history_root, o.line.history_root, 32))
			abort();
	}
}

static void eventlog_matches_a_state_read(const struct tree_state *state,
					  int state_rc)
{
	__u8 root[32], again[32];
	bool matches = false;
	int ret;

	ret = tree_event_replay(root);
	if (tree_eventlog_matches(state, state_rc, again, &matches) != ret ||
	    (!ret && memcmp(root, again, sizeof(root))) ||
	    (state_rc && matches))
		abort();
}

/*
 * A record of a leave names two trees, where the first was left and the
 * snapshot the join of the second goes through, whole and within the
 * segment that names it, or none.
 */
static void leaving_names_two_trees(const __u8 *data, size_t size)
{
	struct tree_leaving l;
	__u8 root[32];

	if (tree_leaving_parse((const char *)data, size, &l))
		return;
	if (!bpm_package_name_ok(l.tree_id) || !bpm_package_name_ok(l.to) ||
	    !strcmp(l.tree_id, l.to) || l.generation < 0 || l.last_seq < 0 ||
	    hex_decode(l.projection_root, root, sizeof(root)))
		abort();
	if (!l.join_seq) {
		if (l.join_history_root[0] || l.join_snapshot_digest[0])
			abort();
		return;
	}
	if (l.join_seq < 0 || l.join_seq > l.join_head_seq ||
	    hex_decode(l.join_history_root, root, sizeof(root)) ||
	    sha256_digest_decode(l.join_snapshot_digest, root))
		abort();
}

/* A record of the trees a node left names each once, with its mark. */
static void left_names_each_tree_once(const __u8 *data, size_t size)
{
	static struct tree_left left;
	int i, j;

	if (tree_left_parse((const char *)data, size, &left)) {
		if (left.n)
			abort();
		return;
	}
	if (left.n < 0 || left.n > TREE_LEFT_MAX)
		abort();
	for (i = 0; i < left.n; i++) {
		if (!bpm_package_name_ok(left.marks[i].tree_id) ||
		    left.marks[i].generation < 0 || left.marks[i].last_seq < 0)
			abort();
		for (j = 0; j < i; j++) {
			if (!strcmp(left.marks[i].tree_id,
				    left.marks[j].tree_id))
				abort();
		}
	}
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct tree_state state;
	int fd, rc;

	fd = fuzz_file(data, size, fuzz_path, sizeof(fuzz_path));
	if (fd < 0)
		return 0;
	leaving_names_two_trees(data, size);
	left_names_each_tree_once(data, size);
	rc = tree_state_read(&state);
	eventlog_matches_a_state_read(&state, rc);
	outcomes_read_back_as_written(fd, size);
	close(fd);
	return 0;
}
