#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7117 -- a subscription that names its tree with tree_id, on a node that
# follows a tree: tree sync does not leave that tree for a publication of
# another tree than the one named, takes the publication of the tree
# named, and refuses a file whose tree_id is no tree ID. Runs after t7112,
# on the publication it left the node at. t7118 has the refusal on a node
# without a tree.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
REGISTRY="$FIXTURES/tree-oci"
WORK=$(mktemp -d)

[ -s "$REGISTRY/shirudo/upatch-tree/manifests/java-deleted" ] ||
	test_skip_all "missing tree fixture: java-deleted"
for image in pinned mispinned nameless; do
	[ -s "$SHIRUDO_TEST_KEY_FIXTURES/config-tree-$image.img" ] ||
		test_skip_all "missing config fixture: config-tree-$image"
done
[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(tree_state_field last_seq)" = 24 ] ||
	test_skip_all "tree state is not where t7112 leaves it"

cleanup()
{
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT
tree_registry_start "$REGISTRY" "$WORK"
cp "$TREE_STATE_FILE" "$WORK/state"

# tree_sync, with what it says kept in $1.
tree_sync_err() {
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync 2>"$1" >/dev/null
}

test_expect_success 'the node stays when the tree named is not the one published' '
	tree_configure mispinned &&
	! tree_sync_err "$WORK/other.err" &&
	grep -q "the publication is of tree shirudo-test-tree, the subscription names shirudo-test-other" \
		"$WORK/other.err" &&
	grep -q "the node follows tree shirudo-test-tree and cannot join tree shirudo-test-other; it stays" \
		"$WORK/other.err" &&
	grep -q "leave_check failed: Invalid argument" "$WORK/other.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state" &&
	[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ]
'

test_expect_success 'the publication of the tree named is taken' '
	tree_configure pinned &&
	tree_sync "$WORK/named.json" &&
	[ "$(report_field applied <"$WORK/named.json")" = 0 ] &&
	[ "$(report_field last_seq <"$WORK/named.json")" = 24 ] &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state"
'

test_expect_success 'a tree_id that is no tree ID is refused before any fetch' '
	tree_configure nameless &&
	: >"$WORK/requests.log" &&
	! tree_sync_err "$WORK/nameless.err" &&
	grep -q "bpm tree sync: tree_config failed: Invalid argument" "$WORK/nameless.err" &&
	! grep -q "/v2/" "$WORK/requests.log" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state"
'

test_expect_success 'and the node follows its tree again after it' '
	tree_configure java-deleted &&
	tree_sync "$WORK/after.json" &&
	[ "$(report_field last_seq <"$WORK/after.json")" = 24 ]
'

test_done
