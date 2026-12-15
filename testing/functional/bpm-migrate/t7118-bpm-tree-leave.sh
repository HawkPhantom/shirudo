#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7118 -- a node leaves its upatch tree for another one. A node without a
# tree is refused a publication of another tree than its subscription
# names. A signed config
# whose upatch-tree.conf names another tree with tree_id makes the next
# sync unload what the old tree loaded, each unload measured with the
# reason tree_leave, measure a tree_leave event, drop the old tree's state
# and join the new tree from its first operation. A dry run reports the
# leave and makes none; a subscription without tree_id is still refused
# another tree; the node does not leave for a tree it cannot join, which a
# publication older than the one it left that tree at is; and it joins a
# tree it left again at a publication that is not older. In a VM of its
# own, as the node starts without a tree.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
REGISTRY="$FIXTURES/tree-oci"
BPM=/var/lib/shirudo/bpm
EVENTLOG=/var/lib/shirudo/eventlog
MATCH=shirudo-test-tree-match
SKIP=shirudo-test-tree-skip
MATCH_PIN=/run/shirudo/bpffs/upatches/$MATCH/link
SKIP_PIN=/run/shirudo/bpffs/upatches/$SKIP/link
NONCE=0102030405060708
WORK=$(mktemp -d)

for fixture in \
	"$REGISTRY/shirudo/upatch-tree/manifests/updated" \
	"$REGISTRY/shirudo/upatch-tree-move/manifests/stable" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-migrate-a.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-migrate-a2.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-migrate-b.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-migrate-b-any.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-mispinned.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done
[ ! -e "$TREE_STATE_FILE" ] || test_skip_all "the node already follows a tree"

cleanup()
{
	tree_registry_stop
	for name in $MATCH $SKIP; do
		[ ! -e "/run/shirudo/bpffs/upatches/$name/link" ] ||
			"$SHIRUDO_BIN" upatch unload \
				"$FIXTURES/$name.unload.upatch" >/dev/null 2>&1 || true
	done
	rm -rf "$WORK"
}
trap cleanup EXIT

# tree_sync, with what it says kept in $2.
tree_sync_err() {
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync --report "$1" \
		2>"$2" >/dev/null
}

# The eventlog's records from line $1 on, one a line: the type, then what
# a upatch record names and why, or what a tree record names.
events_from() {
	python3 - "$EVENTLOG" "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if "upatch" in r:
	        print(r["type"], r["upatch"]["name"], r.get("reason", "-"))
	    elif "tree" in r:
	        print(r["type"], r["tree"]["seq"], r["tree"]["id"])
	    elif "leave" in r:
	        print(r["type"], r["leave"]["tree_id"], r["leave"]["last_seq"],
	              r["leave"]["projection_root"])
	    else:
	        print(r["type"])
	PY
}

# A field of upatch_tree in status --json, as Python prints it.
status_tree() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["upatch_tree"].get(sys.argv[1]))' "$1"
}

# The leave the report in file $1 names: the tree left, the cursor it is
# left at and the tree joined.
report_leaving() {
	python3 -c '
import json, sys
l = json.load(open(sys.argv[1]))["leaving"]
print(l["tree_id"], l["last_seq"], l["to"])' "$1"
}

left_marks() {
	python3 -c '
import json, sys
for m in json.load(open(sys.argv[1]))["trees"]:
    print(m["tree_id"], m["generation"], m["last_seq"])' "$BPM/tree-left.json"
}

tree_registry_start "$REGISTRY" "$WORK"

test_expect_success 'a node without a tree is refused a tree it was not told to follow' '
	tree_configure mispinned &&
	! tree_sync_err "$WORK/other.json" "$WORK/other.err" &&
	grep -q "the publication is of tree shirudo-test-tree, the subscription names shirudo-test-other" \
		"$WORK/other.err" &&
	grep -q "tree_identity failed: Invalid argument" "$WORK/other.err" &&
	[ ! -e "$TREE_STATE_FILE" ] &&
	[ ! -e "$MATCH_PIN" ]
'

test_expect_success 'the node joins the first tree and follows it' '
	tree_configure migrate-a &&
	tree_sync "$WORK/a.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(report_field last_seq <"$WORK/a.json")" = 2 ] &&
	[ "$(report_field assigned <"$WORK/a.json")" = None ] &&
	[ "$(report_field leaving <"$WORK/a.json")" = None ] &&
	tree_configure migrate-a2 &&
	tree_sync "$WORK/a2.json" &&
	[ "$(report_field last_seq <"$WORK/a2.json")" = 3 ] &&
	[ -e "$MATCH_PIN" ] && [ -e "$SKIP_PIN" ] &&
	[ "$(status_tree leaving)" = None ] &&
	[ ! -e "$BPM/tree-left.json" ]
'

test_expect_success 'a subscription without tree_id is refused another tree' '
	cp "$TREE_STATE_FILE" "$WORK/state-a" &&
	tree_configure migrate-b-any &&
	! tree_sync_err "$WORK/any.json" "$WORK/any.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state-a" &&
	[ -e "$MATCH_PIN" ] && [ -e "$SKIP_PIN" ] &&
	[ ! -e "$BPM/tree-leaving.json" ]
'

test_expect_success 'a dry run reports the leave and makes none' '
	tree_configure migrate-b &&
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync --dry-run \
		>"$WORK/dry.out" 2>"$WORK/dry.err" &&
	grep -q "would leave tree shirudo-test-tree at seq 3 for tree shirudo-test-move" \
		"$WORK/dry.err" &&
	[ "$(report_leaving "$WORK/dry.out")" = "shirudo-test-tree 3 shirudo-test-move" ] &&
	[ "$(report_field dry_run <"$WORK/dry.out")" = True ] &&
	[ "$(report_field assigned <"$WORK/dry.out")" = None ] &&
	[ "$(report_field applied <"$WORK/dry.out")" = 0 ] &&
	[ "$(report_field last_seq <"$WORK/dry.out")" = 3 ] &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state-a" &&
	[ -e "$MATCH_PIN" ] && [ -e "$SKIP_PIN" ] &&
	[ ! -e "$BPM/tree-leaving.json" ]
'

test_expect_success 'a sync leaves the old tree and joins the new one' '
	root=$(tree_state_field projection_root) &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_sync "$WORK/b.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-move ] &&
	[ "$(report_field last_seq <"$WORK/b.json")" = 1 ] &&
	[ "$(report_field applied <"$WORK/b.json")" = 1 ] &&
	[ ! -e "$MATCH_PIN" ] && [ -e "$SKIP_PIN" ] &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	upatch_unload $MATCH tree_leave
	upatch_unload $SKIP tree_leave
	tree_leave shirudo-test-tree 3 $root
	upatch_load $SKIP -
	tree_op 1 $SKIP
	EOF
	diff -u "$WORK/expected" "$WORK/events"
'

test_expect_success 'the leave is over, and recorded for a later rejoin' '
	[ ! -e "$BPM/tree-leaving.json" ] &&
	[ ! -e "$BPM/upatch-tree.left" ] &&
	[ "$(status_tree leaving)" = None ] &&
	"$SHIRUDO_BIN" status --show-full | grep -q "^  Leaving:  *none$" &&
	[ "$(left_marks)" = "shirudo-test-tree 2 3" ] &&
	[ ! -e "/var/lib/shirudo/upatches/$MATCH.upatch" ]
'

test_expect_success 'status and the evidence still hold after the leave' '
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ] &&
	"$SHIRUDO_BIN" attest --nonce="$NONCE" --output="$WORK/evidence.json" &&
	ak=$(python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"ak\"][\"name\"])" "$WORK/evidence.json") &&
	"$SHIRUDO_BIN" attest verify --evidence="$WORK/evidence.json" \
		--nonce="$NONCE" --ak-name="$ak" \
		--allow-runtime-events >"$WORK/report" &&
	grep -qx "Verdict: *OK" "$WORK/report" &&
	grep -q "tree shirudo-test-tree at seq 3" "$WORK/report"
'

test_expect_success 'the node does not leave for a publication older than it left' '
	cp "$TREE_STATE_FILE" "$WORK/state-b" &&
	tree_configure migrate-a &&
	! tree_sync_err "$WORK/old.json" "$WORK/old.err" &&
	grep -q "the node follows tree shirudo-test-move and cannot join tree shirudo-test-tree; it stays" \
		"$WORK/old.err" &&
	grep -q "leave_check failed: Numerical result out of range" "$WORK/old.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state-b" &&
	[ -e "$SKIP_PIN" ] && [ ! -e "$MATCH_PIN" ] &&
	[ ! -e "$BPM/tree-leaving.json" ]
'

test_expect_success 'it joins the tree it left again at the publication it left it at' '
	before=$(wc -l <"$EVENTLOG") &&
	tree_configure migrate-a2 &&
	tree_sync "$WORK/back.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(report_field last_seq <"$WORK/back.json")" = 3 ] &&
	[ -e "$MATCH_PIN" ] && [ -e "$SKIP_PIN" ] &&
	events_from "$before" | grep -q "^tree_leave shirudo-test-move 1 " &&
	left_marks | sort >"$WORK/marks" &&
	printf "%s\n" "shirudo-test-move 1 1" "shirudo-test-tree 2 3" |
		diff -u - "$WORK/marks" &&
	[ "$("$SHIRUDO_BIN" status --json | report_field status)" = ok ]
'

test_done
