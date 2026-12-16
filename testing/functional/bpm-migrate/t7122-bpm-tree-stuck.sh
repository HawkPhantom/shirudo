#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7122 -- a node leaves a tree it cannot go on in. The registry no
# longer serves the artifact of the tree's first operation, so a node
# that joins the tree stops at that operation: every sync fails under
# artifact_fetch_or_verify with the cursor where it was and nothing
# loaded, the operation after it never reached. A signed config that
# names another tree takes the node off the stuck one, measured at the
# cursor it stopped at, and the node applies the other tree to its head,
# through the snapshot its newest segment names.
# After t7121, on the tree it left the node on.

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
STUCK="$SERVED/shirudo/empty"
GOOD="$SERVED/shirudo/segments"
SERVER_PID=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/empty/manifests/g3" \
	"$SOURCE/shirudo/segments/manifests/g6" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-empty.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments-named.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field last_seq)" = 6 ] ||
	test_skip_all "tree state is not where t7121 leaves it"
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

# The manifest digest of the artifact of the stuck tree's operation $1.
artifact_manifest()
{
	python3 - "$STUCK" "$1" <<-'PY'
	import json, pathlib, sys
	repo = pathlib.Path(sys.argv[1])
	layers = json.loads((repo / "manifests" / "g3").read_bytes())["layers"]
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
cp "$STUCK/manifests/g3" "$STUCK/manifests/empty"
cp "$GOOD/manifests/g6" "$GOOD/manifests/segments"
FIRST=$(artifact_manifest 1) && [ -s "$STUCK/manifests/$FIRST" ] ||
	test_skip_all "cannot find the artifact of the tree's first operation"
rm "$STUCK/manifests/$FIRST"
python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$PORT" \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
for _ in 1 2 3 4 5; do
	[ -e "$WORK/ready" ] && break
	sleep 1
done
[ -e "$WORK/ready" ] || test_skip_all "the registry did not start"
BEFORE=$(wc -l <"$EVENTLOG")

test_expect_success 'a node that joins a tree whose first artifact is gone stops at that operation' '
	tree_configure empty >/dev/null &&
	! sync_err join &&
	grep -q "artifact_fetch_or_verify failed at seq " "$WORK/join.err" &&
	[ "$(report_field result <"$WORK/join.json")" = failed ] &&
	[ "$(report_field phase <"$WORK/join.json")" = artifact_fetch_or_verify ] &&
	[ "$(tree_state_field tree_id)" = shirudo-test-empty ] &&
	[ "$(tree_state_field last_seq)" = 0 ] &&
	[ -z "$(ls "$PINS")" ] &&
	[ "$(events_from "$BEFORE")" = "tree_leave shirudo-test-segments 6" ]
'

test_expect_success 'every later sync stops there again and changes nothing' '
	cp "$TREE_STATE_FILE" "$WORK/state" &&
	before=$(wc -l <"$EVENTLOG") &&
	! sync_err again &&
	grep -q "artifact_fetch_or_verify failed at seq " "$WORK/again.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state" &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	[ -z "$(ls "$PINS")" ]
'

test_expect_success 'a config that names another tree takes the node off the stuck one' '
	before=$(wc -l <"$EVENTLOG") &&
	tree_configure segments-named >/dev/null &&
	tree_sync "$WORK/moved.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field last_seq)" = 6 ] &&
	[ "$(report_field last_seq <"$WORK/moved.json")" = 6 ] &&
	[ "$(report_field applied <"$WORK/moved.json")" = 2 ] &&
	[ "$(tree_state_field endpoint)" = "oci://127.0.0.1:$PORT/shirudo/segments" ] &&
	[ -n "$(tree_state_field reference)" ] &&
	[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ] &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	tree_leave shirudo-test-empty 0
	tree_op 4
	tree_op 6
	EOF
	diff -u "$WORK/expected" "$WORK/events" >&2
'

test_expect_success 'status holds on the tree the node moved to' '
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'

test_done
