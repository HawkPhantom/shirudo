#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7124 -- a node that joins a tree again takes no publication from before
# it left. The node leaves the segment tree at generation 6 and comes
# back to it as its segments name no snapshot, so by a walk from its
# first segment, and the registry stops its first sync in that segment
# by no longer serving an artifact: the state then names that sealed
# segment, of a lower generation than the one the node left at. The
# registry then serves generation 5 at the reference, which is newer
# than the state and older than the leave. The sync refuses it under
# tree_rejoin and changes nothing, and the node applies the tree to its
# head once the registry serves generation 6 again. A node that joins
# through a snapshot has a state of the generation its leave checked
# from the start, which refuses an older one as any state does.
# The node was on the tree through its snapshot at seq 4, which its state
# and its keepalive name in join_seq. While it is on the other tree, the
# leave for a publication from before it left is refused and the node
# stays. The walk it comes back by starts below that snapshot: its state
# names no join from the first segment on, and its keepalive at the
# tree's head has no join_seq.
# After t7122, on the tree it left the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SOURCE="$FIXTURES/segments-oci"
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)
SERVED="$WORK/registry"
OTHER="$SERVED/shirudo/empty"
TREE="$SERVED/shirudo/segments"
SERVER_PID=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/empty/manifests/g3" \
	"$SOURCE/shirudo/segments/manifests/g6" \
	"$SOURCE/shirudo/segments/manifests/legacy-g5" \
	"$SOURCE/shirudo/segments/manifests/legacy-g6" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-empty.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments-named.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field last_seq)" = 6 ] ||
	test_skip_all "tree state is not where t7122 leaves it"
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

# The manifest digest of the artifact of the operation $1 of generation 6,
# which its last segment holds.
artifact_manifest()
{
	python3 - "$TREE" "$1" <<-'PY'
	import json, pathlib, sys
	repo = pathlib.Path(sys.argv[1])
	layers = json.loads((repo / "manifests" / "g6").read_bytes())["layers"]
	blob = [l for l in layers if l["mediaType"] ==
	        "application/vnd.shirudo.upatch.tree.v1+json"][0]
	doc = json.loads((repo / "blobs" / blob["digest"]).read_bytes())
	print([op["artifact"]["manifest_digest"] for op in doc["operations"]
	       if op["seq"] == int(sys.argv[2])][0])
	PY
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

sync_err()
{
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/$1.json" >/dev/null 2>"$WORK/$1.err"
}

cp -R "$SOURCE" "$SERVED"
cp "$OTHER/manifests/g3" "$OTHER/manifests/empty"
cp "$TREE/manifests/legacy-g6" "$TREE/manifests/segments"
# The delete of seq 6 takes the unload directive the delete of seq 3 does.
DELETE=$(artifact_manifest 6) && [ -s "$TREE/manifests/$DELETE" ] ||
	test_skip_all "cannot find the artifact of the tree's deletes"
python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$PORT" \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
for _ in 1 2 3 4 5; do
	[ -e "$WORK/ready" ] && break
	sleep 1
done
[ -e "$WORK/ready" ] || test_skip_all "the registry did not start"

# Whether the keepalive body in the file $1 names the join $2, or no
# join for an empty $2.
keepalive_join_is()
{
	python3 - "$1" "$2" <<-'PY'
	import json, pathlib, sys
	body = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
	want = int(sys.argv[2]) if sys.argv[2] else None
	assert body.get("join_seq") == want, body
	assert body["tree_id"] == "shirudo-test-segments", body
	assert body["last_seq"] == 6, body
	PY
}

test_expect_success 'the node is on the tree through its snapshot at seq 4' '
	[ "$(tree_state_field join_seq)" = 4 ] &&
	"$SHIRUDO_BIN" status --keepalive >"$WORK/before-body.json" &&
	keepalive_join_is "$WORK/before-body.json" 4
'

test_expect_success 'the node leaves the tree at generation 6' '
	before=$(wc -l <"$EVENTLOG") &&
	tree_configure empty >/dev/null &&
	tree_sync "$WORK/left.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-empty ] &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	tree_leave shirudo-test-segments 6
	tree_op 1
	tree_op 2
	EOF
	diff -u "$WORK/expected" "$WORK/events" >&2
'

test_expect_success 'the node does not leave for a publication of the tree from before it left' '
	cp "$TREE/manifests/legacy-g5" "$TREE/manifests/segments" &&
	cp "$TREE_STATE_FILE" "$WORK/state-other" &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_configure segments-named >/dev/null &&
	! sync_err stays &&
	grep -q "leave_check failed: Numerical result out of range" "$WORK/stays.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state-other" &&
	[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	cp "$TREE/manifests/legacy-g6" "$TREE/manifests/segments"
'

test_expect_success 'a sync that joins it again stops in the first segment' '
	mv "$TREE/manifests/$DELETE" "$WORK/delete" &&
	! sync_err first &&
	grep -q "artifact_fetch_or_verify failed at seq " "$WORK/first.err" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field last_seq)" = 2 ] &&
	[ "$(tree_state_field generation)" -lt 5 ] &&
	[ -z "$(tree_state_field join_seq)" ]
'

test_expect_success 'a publication from before the leave is refused and changes nothing' '
	mv "$WORK/delete" "$TREE/manifests/$DELETE" &&
	cp "$TREE/manifests/legacy-g5" "$TREE/manifests/segments" &&
	cp "$TREE_STATE_FILE" "$WORK/state" &&
	before=$(wc -l <"$EVENTLOG") &&
	! sync_err old &&
	grep -q "tree_rejoin failed: " "$WORK/old.err" &&
	[ "$(report_field result <"$WORK/old.json")" = failed ] &&
	[ "$(report_field phase <"$WORK/old.json")" = tree_rejoin ] &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state" &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ]
'

test_expect_success 'the node applies the tree to its head at the generation it left at' '
	cp "$TREE/manifests/legacy-g6" "$TREE/manifests/segments" &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_sync "$WORK/head.json" &&
	[ "$(tree_state_field last_seq)" = 6 ] &&
	[ "$(tree_state_field generation)" = 6 ] &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	tree_op 3
	tree_op 4
	tree_op 6
	EOF
	diff -u "$WORK/expected" "$WORK/events" >&2 &&
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'

test_expect_success 'the node is on the tree by a walk, below the join it left with' '
	[ -z "$(tree_state_field join_seq)" ] &&
	"$SHIRUDO_BIN" status --keepalive >"$WORK/after-body.json" &&
	keepalive_join_is "$WORK/after-body.json" ""
'

test_done
