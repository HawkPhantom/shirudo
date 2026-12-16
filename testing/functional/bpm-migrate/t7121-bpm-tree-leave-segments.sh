#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7121 -- a node leaves its tree for one of several segments. For a tree
# whose segments name no snapshot, the leave walks back to the tree's
# first segment to check it, and records that segment as the state of the
# tree joined: a sync killed after the leave has the node on the new tree
# at that segment's generation and head, with nothing applied and the
# leave measured, and the next sync walks back to that segment again and
# applies every segment in order. For a tree whose newest segment names a
# snapshot, the leave fetches the snapshot to check it and records that
# segment and the snapshot: the killed sync leaves the state of a join
# through the snapshot that has processed nothing, and the next sync
# fetches the snapshot again and no sealed segment, and applies the
# snapshot's operations and the segment's.
# After t7120, on the tree it left the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SOURCE="$FIXTURES/segments-oci"
EVENTLOG=/var/lib/shirudo/eventlog
PINS=/run/shirudo/bpffs/upatches
WORK=$(mktemp -d)
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/segments"
LOG="$WORK/requests.log"
SERVER_PID=
STOPPED=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/segments/manifests/g2" \
	"$SOURCE/shirudo/segments/manifests/g4" \
	"$SOURCE/shirudo/segments/manifests/g6" \
	"$SOURCE/shirudo/segments/manifests/legacy-g6" \
	"$SOURCE/shirudo/empty/manifests/g3" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-empty.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments-named.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing segment fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-empty ] &&
	[ "$(tree_state_field last_seq)" = 2 ] ||
	test_skip_all "tree state is not where t7120 leaves it"
PORT=$(cat "$SOURCE/port")

cleanup()
{
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

# The digest of the manifest of generation $1.
digest_of()
{
	printf 'sha256:%s\n' "$(sha256sum <"$REPO/manifests/$1" | cut -d' ' -f1)"
}

# The digest of the manifest of the snapshot generation $1 names.
snapshot_of()
{
	python3 - "$REPO" "$1" <<-'PY'
	import json, pathlib, sys
	repo = pathlib.Path(sys.argv[1])
	layers = json.loads((repo / "manifests" / sys.argv[2]).read_bytes())["layers"]
	blob = [l for l in layers if l["mediaType"] ==
	        "application/vnd.shirudo.upatch.tree.v1+json"][0]
	doc = json.loads((repo / "blobs" / blob["digest"]).read_bytes())
	print(doc["base"]["snapshot"]["manifest_digest"])
	PY
}

# How often the registry was asked for the manifest $2 since its log had
# $1 lines.
manifest_gets()
{
	tail -n "+$(($1 + 1))" "$LOG" |
		grep -c "^GET	/v2/shirudo/segments/manifests/$2	" || :
}

# The tree_leave and tree_op records of the eventlog from line $1 on.
events_from() {
	python3 - "$EVENTLOG" "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if r["type"] == "tree_op":
	        print(r["type"], r["tree"]["seq"])
	    elif r["type"] == "tree_leave":
	        print(r["type"], r["leave"]["tree_id"], r["leave"]["last_seq"])
	PY
}

# Wait until the registry holds the request the file $1 marks.
request_held()
{
	for _ in $(seq 100); do
		[ -e "$1" ] && return 0
		sleep 0.1
	done
	return 1
}

# Run a sync that leaves for the segment tree and kill it after the
# leave. The leave fetches the manifest $1 once, to check the tree, and
# the sync that follows a second time: the registry holds that request,
# and the sync is killed with the leave done and nothing of the tree
# applied. A test body runs in a subshell, which could not reap the sync.
leave_stopped()
{
	STOPPED=
	echo 2 >"$REPO/manifests/$1.hold"
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/stopped.json" >/dev/null 2>&1 &
	SYNC_PID=$!
	request_held "$REPO/manifests/$1.held" && STOPPED=yes
	kill -9 "$SYNC_PID" 2>/dev/null || true
	wait "$SYNC_PID" 2>/dev/null || true
	rm -f "$REPO/manifests/$1.hold"
}

cp -R "$SOURCE" "$SERVED"
cp "$REPO/manifests/legacy-g6" "$REPO/manifests/segments"
cp "$SERVED/shirudo/empty/manifests/g3" "$SERVED/shirudo/empty/manifests/empty"
python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$PORT" \
	--log "$LOG" --ready-file "$WORK/ready" &
SERVER_PID=$!
for _ in 1 2 3 4 5; do
	[ -e "$WORK/ready" ] && break
	sleep 1
done
[ -e "$WORK/ready" ] || test_skip_all "the segment registry did not start"
G2=$(digest_of g2) && G4=$(digest_of g4) && G6=$(digest_of g6) &&
	S4=$(snapshot_of g6) && [ -s "$REPO/manifests/$S4" ] ||
	test_skip_all "cannot read the segment fixtures"
tree_configure segments-named >/dev/null ||
	test_skip_all "cannot activate config-tree-segments-named"

# The tree as its segments name no snapshot: the leave walks back.
BEFORE=$(wc -l <"$EVENTLOG")
leave_stopped segments

test_expect_success 'a leave for a tree of three segments has the node at its first segment, with nothing applied' '
	[ "$STOPPED" = yes ] &&
	[ ! -e "$WORK/stopped.json" ] &&
	[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field generation)" = 2 ] &&
	[ "$(tree_state_field manifest_digest)" = "$G2" ] &&
	[ "$(tree_state_field last_seq)" = 0 ] &&
	[ "$(tree_state_field segment_base_seq)" = 0 ] &&
	[ "$(tree_state_field head_seq)" = 2 ] &&
	[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ] &&
	[ -z "$(ls "$PINS")" ] &&
	[ "$(events_from "$BEFORE")" = "tree_leave shirudo-test-empty 2" ]
'

test_expect_success 'the next sync walks back to that segment and applies the three in order' '
	n=$(wc -l <"$LOG") &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_sync "$WORK/joined.json" &&
	[ "$(manifest_gets "$n" "$G2")" -ge 1 ] &&
	[ "$(report_field last_seq <"$WORK/joined.json")" = 6 ] &&
	[ "$(report_field selected <"$WORK/joined.json")" = 4 ] &&
	[ "$(report_field skipped <"$WORK/joined.json")" = 2 ] &&
	[ "$(report_field applied <"$WORK/joined.json")" = 4 ] &&
	[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field generation)" = 6 ] &&
	[ "$(tree_state_field last_seq)" = 6 ] &&
	[ "$(tree_state_field segment_base_seq)" = 4 ] &&
	[ -z "$(ls "$PINS")" ] &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	tree_op 1
	tree_op 3
	tree_op 4
	tree_op 6
	EOF
	diff -u "$WORK/expected" "$WORK/events" >&2
'

test_expect_success 'status holds on the tree joined' '
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'

test_expect_success 'the node goes back to the tree it came from' '
	tree_configure empty >/dev/null &&
	tree_sync "$WORK/back.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-empty ] &&
	[ "$(tree_state_field last_seq)" = 2 ] &&
	tree_configure segments-named >/dev/null
'

# The tree as bpm tree append published it: its newest segment names the
# snapshot at seq 4, which the leave fetches once and the join once more.
cp "$REPO/manifests/g6" "$REPO/manifests/segments"
BEFORE=$(wc -l <"$EVENTLOG")
leave_stopped "$S4"

test_expect_success 'a leave through a snapshot has the node at the segment that names it, with the join not begun' '
	[ "$STOPPED" = yes ] &&
	[ ! -e "$WORK/stopped.json" ] &&
	[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field generation)" = 6 ] &&
	[ "$(tree_state_field manifest_digest)" = "$G6" ] &&
	[ "$(tree_state_field last_seq)" = 0 ] &&
	[ "$(tree_state_field segment_base_seq)" = 4 ] &&
	[ "$(tree_state_field head_seq)" = 6 ] &&
	[ "$(tree_state_field join_seq)" = 4 ] &&
	[ "$(tree_state_field join_cursor)" = 0 ] &&
	[ "$(tree_state_field join_manifest_digest)" = "$S4" ] &&
	[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ] &&
	[ -z "$(ls "$PINS")" ] &&
	[ "$(events_from "$BEFORE")" = "tree_leave shirudo-test-empty 2" ]
'

test_expect_success 'the next sync joins through that snapshot and fetches no sealed segment' '
	n=$(wc -l <"$LOG") &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_sync "$WORK/snapshot.json" &&
	[ "$(manifest_gets "$n" "$S4")" = 1 ] &&
	[ "$(manifest_gets "$n" "$G2")" = 0 ] &&
	[ "$(manifest_gets "$n" "$G4")" = 0 ] &&
	[ "$(report_field last_seq <"$WORK/snapshot.json")" = 6 ] &&
	[ "$(report_field selected <"$WORK/snapshot.json")" = 2 ] &&
	[ "$(report_field skipped <"$WORK/snapshot.json")" = 2 ] &&
	[ "$(report_field applied <"$WORK/snapshot.json")" = 2 ] &&
	[ "$(tree_state_field generation)" = 6 ] &&
	[ "$(tree_state_field last_seq)" = 6 ] &&
	[ "$(tree_state_field segment_base_seq)" = 4 ] &&
	[ "$(tree_state_field join_cursor)" = 4 ] &&
	[ -z "$(ls "$PINS")" ] &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	tree_op 4
	tree_op 6
	EOF
	diff -u "$WORK/expected" "$WORK/events" >&2
'

test_expect_success 'status holds on the tree joined through its snapshot' '
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'

test_done
